"""Clasificación, defang y filtro de indicadores internos. No consulta la red."""
from __future__ import annotations

import ipaddress
import pkgutil
import re
from functools import lru_cache
from urllib.parse import parse_qsl, urldefrag, urlsplit

from kuntur.modelos import Indicador

SUFIJOS_INTERNOS = ("local", "localhost", "internal", "lan", "home", "corp", "intranet",
                    "home.arpa", "ts.net")
MAX_INDICADORES = 10
MOTIVOS = {
    "ip_no_publica": "IP no pública: no se envía a terceros",
    "ip_no_estandar": "IP escrita en forma no estándar",
    "dominio_interno": "dominio interno: no se envía a terceros",
    "nombre_de_una_etiqueta": "nombre interno de una sola etiqueta: no se envía a terceros",
}
_ETIQUETA = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")
_SENSIBLES = re.compile(r"(?i)token|key|secret|session|sid$|passw|pwd|auth|signature|^sig$|^code$")
_EMAIL_SUELTO = re.compile(r"[\w.+-]+(?:@|%40)[\w-]+\.[\w.-]+")


class Invalido(ValueError):
    """La entrada no se puede investigar. El texto explica por qué."""


@lru_cache(maxsize=1)
def tlds() -> frozenset[str]:
    return frozenset((pkgutil.get_data("kuntur", "data/tlds.txt") or b"").decode().split())


def refang(texto: str) -> str:
    t = re.sub(r"(?i)^h(?:xx|\*\*|tt)p(s?)(?=\[?:)", r"http\1", texto.strip())
    t = re.sub(r"\[(://|:|\.|@|/)\]", r"\1", t)
    return re.sub(r"\((\.|@)\)|\{(\.|@)\}", lambda m: m[1] or m[2], t)


def defang(valor: str, tipo: str) -> str:
    if tipo in ("ipv4", "domain"):
        return valor.replace(".", "[.]")
    if tipo == "ipv6":
        return valor.replace(":", "[:]")
    if tipo == "email":
        return valor.replace("@", "[@]").replace(".", "[.]")
    if tipo == "url":
        return re.sub(r"^http", "hxxp", valor).replace(".", "[.]")
    return valor


def motivo_rechazo(host: str, sufijos: tuple[str, ...] = SUFIJOS_INTERNOS) -> str | None:
    """Motivo por el que un host no debe salir a terceros, o None si puede."""
    h = host.strip().strip("[]").rstrip(".").lower()
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        ip = None
    if ip is not None:
        ip = getattr(ip, "ipv4_mapped", None) or ip
        # is_global solo no basta: algunas multicast figuran como globales.
        return None if ip.is_global and not ip.is_multicast else "ip_no_publica"
    etiquetas = h.split(".")
    if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", etiquetas[-1]):
        return "ip_no_estandar"
    for s in sufijos:
        partes = s.lower().split(".")
        if etiquetas[-len(partes):] == partes:
            return "dominio_interno"
    if len(etiquetas) == 1:
        return "nombre_de_una_etiqueta"
    return None


def _comprobar_host(host: str, sufijos: tuple[str, ...]) -> str:
    """Normaliza el host y lo rechaza si es interno o no es válido."""
    limpio = host.strip("[]").rstrip(".").lower()
    if "%" in limpio:
        raise Invalido("host no válido")
    try:
        ip = ipaddress.ip_address(limpio)
    except ValueError:
        ip = None
    if ip is None:
        try:
            limpio = limpio.encode("idna").decode("ascii")
        except UnicodeError:
            raise Invalido("nombre de dominio no válido") from None
    if motivo := motivo_rechazo(limpio, sufijos):
        raise Invalido(MOTIVOS[motivo])
    if ip is not None:
        return str(getattr(ip, "ipv4_mapped", None) or ip)
    etiquetas = limpio.split(".")
    if len(limpio) > 253 or not all(_ETIQUETA.fullmatch(e) for e in etiquetas):
        raise Invalido("nombre de dominio no válido")
    if etiquetas[-1] not in tlds():
        raise Invalido(f"«.{etiquetas[-1]}» no es un TLD público; si es un username, escribe @{host}")
    return limpio


def _sensible_url(url: str) -> str | None:
    p = urlsplit(url)
    if p.username is not None or p.password is not None:
        return "la URL contiene credenciales"
    for nombre, _ in parse_qsl(p.query, keep_blank_values=True):
        if _SENSIBLES.search(nombre):
            return f"la URL contiene el parámetro «{nombre}»"
    if _EMAIL_SUELTO.search(url):
        return "la URL contiene un email"
    return None


def clasificar(entrada: str, sufijos: tuple[str, ...] = SUFIJOS_INTERNOS) -> Indicador:
    """Devuelve el indicador normalizado o lanza Invalido con el motivo."""
    t = refang(entrada)
    if not t or not t.isprintable() or re.search(r"\s", t):
        raise Invalido("contiene espacios o caracteres no imprimibles")

    if t.startswith("@"):
        # No puede empezar con guion: llegaría como opción al programa sherlock.
        if re.fullmatch(r"@[A-Za-z0-9_.][A-Za-z0-9_.-]{1,39}", t):
            return Indicador("username", t[1:])
        raise Invalido("username no válido")

    host, puerto = t, None
    if m := re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", t) or re.fullmatch(
            r"([^:/@\s]+):(\d{1,5})", t):
        host, puerto = m[1], int(m[2]) if m[2] else None
        if puerto is not None and not 0 < puerto < 65536:
            raise Invalido("puerto fuera de rango")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        valor = _comprobar_host(host, sufijos)
        return Indicador("ipv6" if ":" in valor else "ipv4", valor, puerto)

    if re.match(r"(?i)https?://", t):
        url = urldefrag(t).url  # el fragmento nunca viaja al servidor y puede traer tokens
        try:
            p = urlsplit(url)
            p.port  # noqa: B018  valida el puerto
        except ValueError:
            raise Invalido("URL no válida") from None
        if not p.hostname:
            raise Invalido("URL sin host")
        limpio = _comprobar_host(p.hostname, sufijos)
        usuario, arroba, _ = p.netloc.rpartition("@")
        destino = f"[{limpio}]" if ":" in limpio else limpio
        netloc = f"{usuario}{arroba}{destino}" + (f":{p.port}" if p.port else "")
        url = p._replace(scheme=p.scheme.lower(), netloc=netloc).geturl()
        return Indicador("url", url, sensible=_sensible_url(url))
    if "://" in t:
        raise Invalido("solo se admiten URLs http y https")

    if "@" in t:
        local, _, dominio = t.partition("@")
        if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}", local):
            raise Invalido("email no válido")
        return Indicador("email", f"{local}@{_comprobar_host(dominio, sufijos)}")
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", t):
        return Indicador("crypto_address", t)
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", t):
        return Indicador("hash", t.lower())
    if re.fullmatch(r"\+[1-9]\d{7,14}", t):
        return Indicador("phone", t)
    if "/" in t:
        raise Invalido("si es una URL, agrega http:// o https://")
    if "." not in host.rstrip("."):
        # Un nombre suelto puede ser un equipo interno, así que no se adivina.
        raise Invalido(f"tipo no reconocido; si es un username, escribe @{t}")
    return Indicador("domain", _comprobar_host(host, sufijos), puerto)


def separar(texto: str) -> list[str]:
    """Separa por «|», saltos de línea o espacios. Ignora líneas vacías y comentarios con #."""
    lineas = (li for li in texto.splitlines() if not li.lstrip().startswith("#"))
    return [t for li in lineas for t in re.split(r"[|\s]+", li) if t]


def clasificar_todos(entradas: list[str], sufijos: tuple[str, ...] = SUFIJOS_INTERNOS
                     ) -> tuple[list[Indicador], list[tuple[str, str]]]:
    """Devuelve (válidos sin duplicados, [(entrada, motivo)])."""
    validos: dict[tuple[str, str], Indicador] = {}
    invalidos = []
    for e in entradas:
        try:
            ind = clasificar(e, sufijos)
        except Invalido as err:
            invalidos.append((e, str(err)))
            continue
        if (ind.tipo, ind.valor) in validos:
            continue
        if len(validos) >= MAX_INDICADORES:
            invalidos.append((e, f"máximo {MAX_INDICADORES} indicadores por consulta"))
            continue
        validos[ind.tipo, ind.valor] = ind
    return list(validos.values()), invalidos
