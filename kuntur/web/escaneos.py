"""Escaneos de la página local: usan el motor de la terminal y publican cada avance como evento."""
from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from kuntur import motor
from kuntur.clasificador import clasificar, defang
from kuntur.config import Config
from kuntur.fuentes import FUENTES
from kuntur.grafo import relaciones
from kuntur.modelos import FALLOS, Indicador, Resultado, ahora
from kuntur.motor import Informe, investigar
from kuntur.puntaje import PESOS
from kuntur.web.historial import Historial

MAX_LOGS = 1000


class Ocupado(Exception):
    def __init__(self, scan_id: str):
        self.scan_id = scan_id


def ver(inf: Informe) -> dict[str, Any]:
    """Un indicador con sus resultados, como lo recibe el navegador."""
    ind, p = inf.indicador, inf.puntaje()
    aportes = [{"module": r.module, "risk": r.risk, "weight": PESOS[r.module]} for r in inf.resultados
               if r.status == "ok" and r.module in PESOS and r.verdict in ("malicious", "suspicious", "clean")]
    return {"type": ind.tipo, "value": ind.valor, "value_defanged": defang(ind.valor, ind.tipo),
            "port": ind.puerto, "score": p["score"], "label": p["label"], "tags": p["tags"],
            "contributions": aportes, "notes": p["why"][len(aportes):],
            "relations": relaciones(ind, inf.resultados), "modules": [r.dict() for r in inf.resultados]}


def informes(scan: dict[str, Any]) -> list[Informe]:
    """Reconstruye los informes de un escaneo guardado."""
    return [Informe(Indicador(o["type"], o["value"], o["port"]), [Resultado(**m) for m in o["modules"]])
            for o in scan["observables"]]


def _hora() -> str:
    return ahora().isoformat(timespec="milliseconds")


class Escaneo:
    """Estado vivo de un escaneo. Los eventos llevan `seq` para reenviarlos al reconectar."""

    def __init__(self, scan: dict[str, Any], restantes: list[Informe]):
        self.scan, self.informes = scan, restantes
        self.detener = threading.Event()
        self.eventos: list[dict[str, Any]] = []
        self.terminado = False
        self.en_curso: set[tuple[str, str, str]] = set()
        self.candado = threading.RLock()

    def emitir(self, tipo: str, *, final: bool = False, **datos: Any) -> None:
        with self.candado:
            self.terminado = self.terminado or final
            self.eventos.append({"seq": len(self.eventos) + 1, "scan_id": self.scan["id"],
                                 "ts": _hora(), "type": tipo, **datos})

    def log(self, nivel: str, texto: str) -> None:
        linea = {"ts": _hora(), "level": nivel, "text": texto}
        with self.candado:
            self.scan["logs"] = [*self.scan["logs"], linea][-MAX_LOGS:]
            self.emitir("log", line=linea)

    def foto(self) -> dict[str, Any]:
        """El escaneo y el último evento que ya incluye."""
        with self.candado:
            scan, seq, curso = dict(self.scan), len(self.eventos), sorted(self.en_curso)
        return {**scan, "observables": [ver(i) for i in self.informes], "seq": seq, "in_progress": curso}


class Gestor:
    def __init__(self, almacen: motor.Almacen, historial: Historial):
        self.almacen, self.historial = almacen, historial
        self._candado = threading.Lock()
        self.actual: Escaneo | None = None

    def _ocupar(self, e: Escaneo) -> None:
        with self._candado:
            if self.actual and not self.actual.terminado:
                raise Ocupado(self.actual.scan["id"])
            self.actual = e

    @contextmanager
    def reposo(self) -> Iterator[None]:
        """Impide borrar el historial mientras un escaneo está por guardarse en él."""
        with self._candado:
            if self.actual and not self.actual.terminado:
                raise Ocupado(self.actual.scan["id"])
            yield
            self.actual = None

    def buscar(self, id_: str) -> Escaneo | None:
        e = self.actual
        return e if e and e.scan["id"] == id_ else None

    def leer(self, id_: str) -> dict[str, Any] | None:
        if e := self.buscar(id_):
            return e.foto()
        scan = self.historial.leer(id_)
        return {**scan, "seq": 0, "in_progress": []} if scan else None

    def crear(self, validos: list[Indicador], rechazados: list[tuple[str, str]], cfg: Config,
              *, base: int, ttl: int) -> tuple[str, int]:
        scan = {"id": uuid.uuid4().hex, "profile": cfg.perfil, "status": "running", "created_at": _hora(),
                "finished_at": None, "logs": [],
                "rejected": [{"input": e, "reason": m} for e, m in rechazados]}
        e = Escaneo(scan, [Informe(i) for i in validos])
        self._ocupar(e)
        estimado = motor.estimar(validos, list(FUENTES.values()), cfg, base)
        e.emitir("scan_started")
        e.log("INFO", f"escaneo iniciado: {len(validos)} indicadores, perfil {cfg.perfil}, máximo {estimado} s")
        for entrada, motivo in rechazados:
            e.log("WARN", f"omitido {entrada}: {motivo}")
        self._lanzar(e, validos, cfg, None, base, ttl)
        return scan["id"], estimado

    def repetir(self, id_: str, modulo: str, tipo: str, valor: str, cfg: Config, *, base: int, ttl: int) -> bool:
        """Consulta de nuevo una fuente, sin caché. Devuelve False si el escaneo no existe."""
        scan = self.leer(id_)
        if scan is None or not any((o["type"], o["value"]) == (tipo, valor) for o in scan["observables"]):
            return False
        # El indicador conserva la restricción más estricta: la del escaneo o la actual.
        if scan["profile"] == "work":
            cfg.perfil = "work"
        partes = informes(scan)
        base_scan = {k: v for k, v in scan.items() if k not in ("observables", "seq", "in_progress")}
        e = Escaneo({**base_scan, "status": "running"}, partes)
        self._ocupar(e)
        e.emitir("scan_started")
        ind = next(i.indicador for i in partes if (i.indicador.tipo, i.indicador.valor) == (tipo, valor))
        e.log("INFO", f"se consulta de nuevo {FUENTES[modulo].nombre}, sin caché")
        self._lanzar(e, [ind], cfg, modulo, base, ttl)
        return True

    def _lanzar(self, e: Escaneo, inds: list[Indicador], cfg: Config, modulo: str | None,
                base: int, ttl: int) -> None:
        threading.Thread(target=self._correr, args=(e, inds, cfg, modulo, base, ttl), daemon=True).start()

    def _correr(self, e: Escaneo, inds: list[Indicador], cfg: Config, modulo: str | None,
                base: int, ttl: int) -> None:
        estado = "failed"
        try:
            estado = self._investigar(e, inds, cfg, modulo, base, ttl)
        except Exception as err:
            # Solo el tipo: el mensaje podría contener datos de la consulta.
            e.log("ERROR", f"el escaneo falló: {type(err).__name__}")
        e.scan.update(status=estado, finished_at=_hora())
        nivel = {"completed": "OK", "failed": "ERROR"}.get(estado, "WARN")
        e.log(nivel, {"completed": "escaneo completo", "partial": "escaneo completo, con fuentes que fallaron",
                      "cancelled": "escaneo cancelado: se conserva lo recibido",
                      "failed": "escaneo interrumpido"}[estado])
        try:
            foto = e.foto()
            del foto["seq"], foto["in_progress"]
            self.historial.guardar(foto)
        except Exception as err:
            e.log("ERROR", f"no se pudo guardar en el historial: {type(err).__name__}")
        e.emitir("scan_completed" if estado != "cancelled" else "scan_cancelled", final=True, status=estado)

    def _investigar(self, e: Escaneo, inds: list[Indicador], cfg: Config, modulo: str | None,
                    base: int, ttl: int) -> str:
        vivos = {i.indicador: i for i in e.informes}
        orden = list(FUENTES)

        def poner(ind: Indicador, r: Resultado) -> None:
            inf = vivos[ind]
            # Se reemplaza la lista entera: otro hilo puede estar leyéndola.
            inf.resultados = sorted([x for x in inf.resultados if x.module != r.module] + [r],
                                    key=lambda x: orden.index(x.module))

        def publicar(ind: Indicador, r: Resultado) -> None:
            poner(ind, r)
            fallo = r.status in FALLOS
            omitida = r.status in ("skipped", "no_key", "not_installed")
            tipo = "module_error" if fallo else "module_skipped" if omitida else "module_result"
            vista = ver(vivos[ind])
            vista.pop("modules")
            with e.candado:
                e.en_curso.discard((ind.tipo, ind.valor, r.module))
                e.emitir(tipo, observable=[ind.tipo, ind.valor], result=r.dict())
            e.emitir("score_updated", observable=[ind.tipo, ind.valor], overview=vista)
            if r.error_code != "cancelado":  # cancelar no es una falla de la fuente
                self.historial.anotar(r.module, {"status": r.status, "error_code": r.error_code, "at": r.timestamp})

        def iniciar(ind: Indicador, id_: str) -> None:
            with e.candado:
                e.en_curso.add((ind.tipo, ind.valor, id_))
                e.emitir("module_started", observable=[ind.tipo, ind.valor], module=id_)

        def avance(ind: Indicador, r: Resultado, _hechos: int, _total: int) -> None:
            publicar(ind, r)
            nivel = "ERROR" if r.status in FALLOS else "OK" if r.status == "ok" else "WARN"
            e.log(nivel, f"{FUENTES[r.module].nombre}: {r.summary}" + (" (caché)" if r.from_cache else ""))

        solo = None if modulo is None else frozenset({modulo})
        finales, interrumpido = investigar(
            inds, cfg, self.almacen, solo=solo, usar_cache=modulo is None, al_iniciar=iniciar, avance=avance,
            detener=e.detener, ttl=ttl,
            tiempo=motor.estimar(inds, [f for f in FUENTES.values() if solo is None or f.id in solo], cfg, base))
        # Lo que el motor resolvió sin consultar: omitidas, sin clave y vencidas.
        for inf in finales:
            ya = {r.module: r for r in vivos[inf.indicador].resultados}
            for r in inf.resultados:
                if ya.get(r.module) is not r:
                    publicar(inf.indicador, r)
                    if r.status in FALLOS:
                        e.log("ERROR", f"{FUENTES[r.module].nombre}: {r.summary}")
        if interrumpido:
            return "cancelled"
        fallos = any(r.status in FALLOS for i in e.informes for r in i.resultados)
        return "partial" if fallos else "completed"


def comparar(scan: dict[str, Any], previo: dict[str, Any] | None, tipo: str, valor: str) -> dict[str, Any]:
    def de(s: dict[str, Any]) -> dict[str, Any]:
        return next(o for o in s["observables"] if (o["type"], o["value"]) == (tipo, valor))

    if previo is None:
        return {"previous": None}
    a, b = de(previo), de(scan)
    va, vb = ({m["module"]: m["verdict"] if m["status"] == "ok" else m["status"] for m in x["modules"]}
              for x in (a, b))
    return {"previous": {"id": previo["id"], "created_at": previo["created_at"], "profile": previo["profile"]},
            "score": [a["score"], b["score"]], "label": [a["label"], b["label"]],
            "tags_added": [t for t in b["tags"] if t not in a["tags"]],
            "tags_removed": [t for t in a["tags"] if t not in b["tags"]],
            "verdicts": [{"module": m, "before": va.get(m), "after": vb.get(m)}
                         for m in FUENTES if va.get(m) != vb.get(m)]}


# Indicadores de prueba, uno por clave. Son servicios o cuentas públicas conocidas.
PRUEBAS = {"ABUSECH_AUTH_KEY": ("threatfox", "8.8.8.8"), "VIRUSTOTAL_API_KEY": ("virustotal", "8.8.8.8"),
           "ABUSEIPDB_API_KEY": ("abuseipdb", "8.8.8.8"), "OTX_API_KEY": ("otx", "8.8.8.8"),
           "URLSCAN_API_KEY": ("urlscan", "example.com"), "GREYNOISE_API_KEY": ("greynoise", "8.8.8.8"),
           "IPINFO_TOKEN": ("ipinfo", "8.8.8.8"), "IPQS_API_KEY": ("ipqs", "8.8.8.8"),
           "PULSEDIVE_API_KEY": ("pulsedive", "8.8.8.8"), "GITHUB_TOKEN": ("github", "@octocat"),
           "ETHERSCAN_API_KEY": ("etherscan", "0x" + "0" * 40)}


def probar_clave(nombre: str, cfg: Config, almacen: motor.Almacen) -> tuple[bool, str]:
    modulo, entrada = PRUEBAS[nombre]
    (inf,), _ = investigar([clasificar(entrada)], cfg, almacen, solo=frozenset({modulo}), usar_cache=False)
    r = inf.resultados[0]
    return r.status == "ok", r.summary if r.status != "ok" else f"{FUENTES[modulo].nombre} respondió: {r.summary}"
