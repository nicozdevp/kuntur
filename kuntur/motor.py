"""Selecciona las fuentes, las consulta en paralelo y calcula el puntaje."""
from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from kuntur.almacen import TTL, Almacen
from kuntur.config import Config
from kuntur.fuentes import FUENTES, Contexto, Fuente
from kuntur.modelos import Indicador, Resultado
from kuntur.puntaje import calcular
from kuntur.red import ErrorFuente

BASE_S, TOPE_S, EN_PARALELO = 60, 300, 12


@dataclass
class Informe:
    indicador: Indicador
    resultados: list[Resultado] = field(default_factory=list)

    def puntaje(self) -> dict[str, Any]:
        p = calcular([{**r.dict(), "reports": r.facts.get("reports")} for r in self.resultados])
        vistos = [t for r in self.resultados for t in r.tags]
        return {**p, "tags": list(dict.fromkeys(vistos + p["tags"]))}


def impedimento(f: Fuente, cfg: Config) -> tuple[str, str, str] | None:
    """(status, error_code, explicación) si la fuente no puede consultarse."""
    if f.consultar is None:
        return "skipped", "not_implemented", "todavía no disponible en Kuntur"
    if f.id in cfg.desactivadas:
        return "skipped", "disabled", "desactivada en los ajustes"
    if cfg.perfil == "work" and f.uso == "restricted" and f.id not in cfg.licencias:
        return "skipped", "license", "apagada en el perfil work por sus términos de uso"
    if f.clave_obligatoria and not cfg.claves.get(f.clave or ""):
        return "no_key", "no_key", f"falta {f.clave}"
    return None


def limites(f: Fuente, cfg: Config) -> tuple[tuple[int, int], ...]:
    if f.limites_sin_clave is not None and not cfg.claves.get(f.clave or ""):
        return f.limites_sin_clave
    return f.limites


def estimar(indicadores: list[Indicador], elegidas: list[Fuente], cfg: Config, base: int = BASE_S) -> int:
    """Tiempo máximo: la base (60 s) más la espera que imponga la cuota más lenta, con tope de 300 s."""
    espera = 0
    for f in elegidas:
        if impedimento(f, cfg):
            continue
        n = sum(i.tipo in f.tipos for i in indicadores)
        for cantidad, ventana in limites(f, cfg):
            if n and ventana <= 60:
                espera = max(espera, (n - 1) // cantidad * ventana)
    return min(TOPE_S, base + espera)


def investigar(indicadores: list[Indicador], cfg: Config, almacen: Almacen, *,
               solo: frozenset[str] | None = None, usar_cache: bool = True,
               avance: Callable[[Indicador, Resultado, int, int], None] | None = None,
               al_iniciar: Callable[[Indicador, str], None] | None = None,
               detener: threading.Event | None = None, ttl: int = TTL,
               tiempo: float | None = None) -> tuple[list[Informe], bool]:
    """Devuelve (informes, interrumpido). Ctrl+C o `detener` conservan lo ya recibido."""
    elegidas = [f for f in FUENTES.values() if solo is None or f.id in solo]
    limite = time.monotonic() + (tiempo or estimar(indicadores, elegidas, cfg))
    informes = {i: Informe(i) for i in indicadores}
    cola: queue.Queue[tuple[Indicador, Resultado]] = queue.Queue()
    cancelado = threading.Event()
    turnos = {f.id: threading.Lock() for f in elegidas}  # una consulta a la vez por fuente
    cupos = threading.BoundedSemaphore(EN_PARALELO)
    pendientes: dict[Indicador, set[str]] = {i: set() for i in indicadores}
    segunda: dict[Indicador, list[Fuente]] = {i: [] for i in indicadores}
    hechos = 0

    def trabajar(f: Fuente, ind: Indicador) -> None:
        try:
            r = _consultar(f, ind)
        except ErrorFuente as e:
            r = Resultado(f.id, status=e.status, error_code=e.codigo, summary=e.codigo.replace("_", " "))
        except Exception as e:  # una fuente que falla no detiene a las demás
            # Solo el tipo: el mensaje podría contener la URL con la clave.
            r = Resultado(f.id, status="error", error_code="interno", summary=f"error {type(e).__name__}")
        r.module = f.id
        cola.put((ind, r))

    def _consultar(f: Fuente, ind: Indicador) -> Resultado:
        clave_cache = f"{f.id}|{ind.tipo}|{ind.valor}"
        if usar_cache and (guardado := almacen.leer(clave_cache)):
            return Resultado(**{**guardado, "from_cache": True})
        with turnos[f.id]:
            while (espera := almacen.reservar(f.id, limites(f, cfg))) > 0:
                if time.monotonic() + espera > limite:
                    raise ErrorFuente("cuota_agotada", "rate_limit")
                if cancelado.wait(espera):
                    raise ErrorFuente("cancelado", "timeout")
            with cupos:
                if cancelado.is_set():
                    raise ErrorFuente("cancelado", "timeout")
                assert f.consultar is not None
                r = f.consultar(Contexto(f, cfg.claves.get(f.clave or ""), almacen, cancelado), ind)
        r.module = f.id
        if r.status == "ok":
            almacen.guardar(clave_cache, r.dict(), ttl if r.cache_ttl_s is None else r.cache_ttl_s)
        return r

    def lanzar(f: Fuente, ind: Indicador) -> None:
        pendientes[ind].add(f.id)
        if al_iniciar:
            al_iniciar(ind, f.id)
        threading.Thread(target=trabajar, args=(f, ind), daemon=True).start()

    def segunda_etapa(ind: Indicador) -> None:
        if pendientes[ind]:
            return
        fuentes, segunda[ind] = segunda[ind], []
        senal = any(r.status == "ok" and r.verdict in ("malicious", "suspicious")
                    for r in informes[ind].resultados)
        for f in fuentes:
            # Pedirla por su nombre con --solo equivale a ejecutarla a mano.
            if senal or solo is not None:
                lanzar(f, ind)
            else:
                informes[ind].resultados.append(Resultado(
                    f.id, status="skipped", error_code="no_prior_signal",
                    summary="ninguna otra fuente dio una señal"))

    for ind in indicadores:
        for f in elegidas:
            if ind.tipo not in f.tipos:
                continue
            if motivo := impedimento(f, cfg):
                informes[ind].resultados.append(
                    Resultado(f.id, status=motivo[0], error_code=motivo[1], summary=motivo[2]))
            elif f.tras_senal:
                segunda[ind].append(f)
            else:
                lanzar(f, ind)
    interrumpido = False
    try:
        for ind in indicadores:
            segunda_etapa(ind)
        while any(pendientes.values()):
            restante = limite - time.monotonic()
            if restante <= 0:
                break
            if detener is not None and detener.is_set():
                interrumpido = True
                break
            try:
                ind, r = cola.get(timeout=min(restante, 0.5))
            except queue.Empty:
                continue
            pendientes[ind].discard(r.module)
            informes[ind].resultados.append(r)
            hechos += 1
            if avance:
                avance(ind, r, hechos, hechos + sum(map(len, pendientes.values())))
            segunda_etapa(ind)
    except KeyboardInterrupt:
        interrumpido = True
    cancelado.set()
    orden = list(FUENTES)
    for ind, informe in informes.items():
        for id_ in [*pendientes[ind], *(f.id for f in segunda[ind])]:
            informe.resultados.append(Resultado(
                id_, status="timeout", error_code="cancelado" if interrumpido else "timeout",
                summary="cancelada" if interrumpido else "no respondió a tiempo"))
        informe.resultados.sort(key=lambda r: orden.index(r.module))
    return list(informes.values()), interrumpido
