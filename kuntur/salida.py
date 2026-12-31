"""Presentación en terminal y exportación. Todo texto externo se trata como no confiable."""
from __future__ import annotations

import json
import os
import re
import shutil
import textwrap
import unicodedata
from pathlib import Path
from typing import Any

from kuntur import __version__
from kuntur.clasificador import defang
from kuntur.config import Config
from kuntur.fuentes import FUENTES
from kuntur.modelos import FALLOS, Indicador, Resultado, ahora
from kuntur.motor import Informe, impedimento

ROJO, NARANJA, AMBAR, VERDE, CELESTE, GRIS, NEGRITA = (
    "91", "38;5;208", "93", "92", "96", "90", "1")
COLOR_ETIQUETA = {"CRITICAL THREAT": ROJO, "HIGH RISK": NARANJA, "SUSPICIOUS": AMBAR, "LOW RISK": VERDE}
COLOR_VEREDICTO = {"malicious": ROJO, "suspicious": AMBAR, "clean": VERDE, "context": CELESTE}


def limpiar(texto: Any, maximo: int = 400) -> str:
    """Quita secuencias de control: una respuesta podría intentar manipular la terminal."""
    t = "".join(" " if c in "\n\r\t" else c for c in str(texto)
                if c in "\n\r\t" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Cn"))
    return t if len(t) <= maximo else t[:maximo - 1] + "…"


class Pantalla:
    def __init__(self, color: bool, con_defang: bool = True):
        self.color, self.con_defang = color, con_defang

    def tinte(self, texto: str, codigo: str) -> str:
        return f"\033[{codigo}m{texto}\033[0m" if self.color else texto

    def valor(self, ind: Indicador) -> str:
        return limpiar(defang(ind.valor, ind.tipo) if self.con_defang else ind.valor)

    def externo(self, texto: Any) -> str:
        """Texto de una fuente, sin enlaces en los que se pueda hacer clic."""
        t = limpiar(texto)
        return re.sub(r"(?i)\bhttp(?=s?://)", "hxxp", t) if self.con_defang else t

    def informe(self, inf: Informe) -> str:
        p = inf.puntaje()
        color = COLOR_ETIQUETA.get(p["label"], GRIS)
        lineas = ["", self.tinte(self.valor(inf.indicador), NEGRITA)
                  + self.tinte(f"  {inf.indicador.tipo}", CELESTE)]
        if p["score"] is None:
            lineas.append(self.tinte(f"RISK —  {p['label']}", color))
        else:
            llenos = round(p["score"] / 5)
            lineas.append(self.tinte(f"RISK {p['score']}/100  {'█' * llenos}{'░' * (20 - llenos)}  "
                                     f"{p['label']}", color))
        if p["tags"]:
            lineas.append("Tags: " + ", ".join(limpiar(self.externo(t), 60) for t in p["tags"]))
        lineas.append("")
        ancho = max(60, min(shutil.get_terminal_size().columns, 120))
        omitidas: dict[str, list[str]] = {}
        for r in inf.resultados:
            nombre = FUENTES[r.module].nombre
            if r.status in ("skipped", "no_key", "not_installed"):
                omitidas.setdefault(self.externo(r.summary), []).append(nombre)
                continue
            estado = r.verdict.upper() if r.status == "ok" else r.status.upper()
            tono = ROJO if r.status in FALLOS else COLOR_VEREDICTO.get(r.verdict, GRIS)
            texto = self.externo(r.summary) + (" (caché)" if r.from_cache else "")
            partes = textwrap.wrap(texto, ancho - 34) or [""]
            lineas.append(f"  {nombre:<19} {self.tinte(f'{estado:<11}', tono)} {partes[0]}")
            lineas += [" " * 33 + x for x in partes[1:]]
        if p["why"]:
            lineas += ["", self.tinte("Por qué este puntaje", NEGRITA)]
            lineas += [f"  {w}" for w in p["why"]]
        if omitidas:
            lineas += ["", self.tinte("No consultadas", GRIS)]
            for motivo, nombres in omitidas.items():
                lineas += textwrap.wrap(f"{', '.join(nombres)}: {motivo}", ancho - 4,
                                        initial_indent="  ", subsequent_indent="    ")
        return "\n".join(lineas)

    def fuentes(self, cfg: Config) -> str:
        lineas = [f"Perfil: {cfg.perfil}", "", f"{'ID':<16}{'FUENTE':<22}{'ESTADO':<11}DETALLE"]
        for f in FUENTES.values():
            motivo = impedimento(f, cfg)
            if motivo is None:
                falta = f.binario and not shutil.which(f.binario)
                estado, detalle = ("NO ESTÁ", "instala " + f.binario) if falta and f.binario else ("LISTA", "")
                if not falta and f.uso == "unverified" and cfg.perfil == "work":
                    detalle = "términos de uso laboral sin confirmar"
            else:
                estado = {"license": "LICENCIA", "no_key": "SIN CLAVE"}.get(motivo[1], "PENDIENTE")
                detalle = motivo[2]
                if motivo[1] == "no_key":
                    detalle += f" · {f.registro}"
            lineas.append(f"{f.id:<16}{f.nombre:<22}"
                          f"{self.tinte(f'{estado:<11}', VERDE if estado == 'LISTA' else GRIS)}{detalle}")
        return "\n".join(lineas)


def ordenar(informes: list[Informe]) -> list[Informe]:
    """De mayor a menor riesgo; los que no tienen puntaje van al final."""
    def clave(i: Informe) -> int:
        s = i.puntaje()["score"]
        return -1 if s is None else s
    return sorted(informes, key=clave, reverse=True)


def a_json(informes: list[Informe], invalidos: list[tuple[str, str]], cfg: Config) -> str:
    return json.dumps({
        "schema_version": 1, "generator": f"kuntur-cli {__version__}",
        "generated_at": ahora().isoformat(timespec="seconds"), "usage_profile": cfg.perfil,
        "observables": [{
            "type": i.indicador.tipo, "value": i.indicador.valor,
            "value_defanged": defang(i.indicador.valor, i.indicador.tipo), "port": i.indicador.puerto,
            **i.puntaje(), "modules": [r.dict() for r in i.resultados],
        } for i in informes],
        "rejected": [{"input": e, "reason": m} for e, m in invalidos],
    }, ensure_ascii=False, indent=2)


def _md(texto: Any) -> str:
    """Escapa Markdown y HTML para que un dato externo no agregue formato ni enlaces."""
    t = limpiar(texto).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]()|#!~])", r"\\\1", t)


def a_markdown(informes: list[Informe], cfg: Config, pantalla: Pantalla) -> str:
    fecha = ahora().strftime("%Y-%m-%d %H:%M UTC")
    lineas = ["# Informe de Kuntur", "", f"Generado: {fecha}. Perfil: {cfg.perfil}.", ""]

    def fila(r: Resultado) -> str:
        estado = r.verdict if r.status == "ok" else r.status
        return f"| {_md(FUENTES[r.module].nombre)} | {_md(estado)} | {_md(pantalla.externo(r.summary))} |"

    for i in informes:
        p = i.puntaje()
        # Entre acentos graves nada se interpreta, así que el indicador queda copiable.
        valor = pantalla.valor(i.indicador).replace("`", "'")
        lineas += [f"## `{valor}`", "",
                   f"- Tipo: {i.indicador.tipo}",
                   f"- Riesgo: {'—' if p['score'] is None else str(p['score']) + '/100'} ({p['label']})"]
        if p["tags"]:
            lineas.append(f"- Tags: {', '.join(_md(pantalla.externo(t)) for t in p['tags'])}")
        lineas += [f"- {_md(w)}" for w in p["why"]]
        lineas += ["", "| Fuente | Resultado | Detalle |", "|---|---|---|"]
        lineas += [fila(r) for r in i.resultados]
        lineas.append("")
    return "\n".join(lineas)


def escribir(ruta: str, texto: str) -> None:
    """Escribe solo para el usuario actual: un informe puede contener datos personales."""
    fd = os.open(Path(ruta).expanduser(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(texto + "\n")
