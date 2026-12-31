"""Rutas, claves y perfil de uso. Las variables de entorno mandan sobre el archivo."""
from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from kuntur.clasificador import SUFIJOS_INTERNOS

PLANTILLA = """\
# Configuración de Kuntur. Todas las claves son opcionales.
# Dónde obtener cada una: kuntur --fuentes

# work: apaga las fuentes cuyo plan gratuito no permite uso laboral.
# personal: laboratorio, estudio y casos propios.
USAGE_PROFILE=work

# Fuentes con licencia o permiso para el trabajo, separadas por coma. Ej.: virustotal,abuseipdb
KUNTUR_LICENSED=
# Dominios internos de tu organización, separados por coma. Nunca se envían a terceros.
KUNTUR_INTERNAL_DOMAINS=

ABUSECH_AUTH_KEY=
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
OTX_API_KEY=
URLSCAN_API_KEY=
GREYNOISE_API_KEY=
IPINFO_TOKEN=
IPQS_API_KEY=
PULSEDIVE_API_KEY=
GITHUB_TOKEN=
ETHERSCAN_API_KEY=
"""


AJUSTES = frozenset({"USAGE_PROFILE", "KUNTUR_LICENSED", "KUNTUR_INTERNAL_DOMAINS"})


class ErrorConfig(ValueError):
    pass


def ruta_config() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "kuntur" / ".env"


def ruta_cache() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "kuntur" / "kuntur.db"


def leer_env(texto: str) -> dict[str, str]:
    valores = {}
    for linea in texto.splitlines():
        if m := re.fullmatch(r"\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*", linea):
            valor = m[2]
            if len(valor) >= 2 and valor[0] == valor[-1] and valor[0] in "\"'":
                valor = valor[1:-1]
            valores[m[1]] = valor
    return valores


def _lista(texto: str) -> tuple[str, ...]:
    return tuple(p.strip().strip(".").lower() for p in texto.split(",") if p.strip().strip("."))


@dataclass
class Config:
    perfil: str = "work"
    licencias: frozenset[str] = frozenset()
    sufijos: tuple[str, ...] = SUFIJOS_INTERNOS
    claves: dict[str, str] = field(default_factory=dict, repr=False)
    desactivadas: frozenset[str] = frozenset()
    avisos: list[str] = field(default_factory=list)


def cargar(perfil: str | None = None) -> Config:
    ruta = ruta_config()
    valores: dict[str, str] = {}
    avisos = []
    if ruta.is_file():
        if os.name == "posix" and ruta.stat().st_mode & 0o077:
            avisos.append(f"Otros usuarios pueden leer tus claves. Corrígelo con: chmod 600 {ruta}")
        valores = leer_env(ruta.read_text(encoding="utf-8"))
    nombres = set(leer_env(PLANTILLA))
    valores |= {k: v for k, v in os.environ.items() if k in nombres and v}
    elegido = perfil or valores.get("USAGE_PROFILE") or "work"
    if elegido not in ("work", "personal"):
        raise ErrorConfig("USAGE_PROFILE debe ser work o personal")
    return Config(
        perfil=elegido,
        licencias=frozenset(_lista(valores.get("KUNTUR_LICENSED", ""))),
        sufijos=SUFIJOS_INTERNOS + _lista(valores.get("KUNTUR_INTERNAL_DOMAINS", "")),
        claves={k: v for k, v in valores.items() if k in nombres - AJUSTES and v},
        avisos=avisos,
    )


def crear_plantilla() -> tuple[Path, bool]:
    """Crea el archivo de claves con permisos 600. No toca uno existente."""
    ruta = ruta_config()
    ruta.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return ruta, False
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(PLANTILLA)
    return ruta, True


def nombres_de_claves() -> list[str]:
    return [n for n in leer_env(PLANTILLA) if n not in AJUSTES]


def fijada_por_entorno(nombre: str) -> bool:
    """Una variable de entorno manda sobre el archivo, así que cambiarlo no tendría efecto."""
    return bool(os.environ.get(nombre))


def actualizar(cambios: dict[str, str]) -> None:
    """Cambia valores en el archivo de configuración y conserva comentarios y permisos."""
    for nombre, valor in cambios.items():
        if nombre not in leer_env(PLANTILLA):
            raise ErrorConfig(f"ajuste desconocido: {nombre}")
        if not re.fullmatch(r"[!-~]{0,2000}", valor) or valor[:1] in ("'", '"'):
            raise ErrorConfig(f"{nombre} contiene espacios o caracteres no válidos")
    ruta, _ = crear_plantilla()
    lineas = ruta.read_text(encoding="utf-8").splitlines()
    for nombre, valor in cambios.items():
        # Si estaba repetida, vale la última: se deja una sola.
        patron = re.compile(rf"\s*(?:export\s+)?{nombre}\s*=")
        donde = [i for i, linea in enumerate(lineas) if patron.match(linea)]
        if donde:
            lineas[donde[0]] = f"{nombre}={valor}"
            lineas = [x for i, x in enumerate(lineas) if i not in donde[1:]]
        else:
            lineas.append(f"{nombre}={valor}")
    # mkstemp crea el archivo con permisos 600, y el reemplazo es atómico.
    fd, temporal = tempfile.mkstemp(dir=ruta.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lineas) + "\n")
        os.replace(temporal, ruta.resolve())
    except BaseException:
        Path(temporal).unlink(missing_ok=True)
        raise


def ruta_datos() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "kuntur" / "historial.db"
