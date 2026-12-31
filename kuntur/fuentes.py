"""Las fuentes: un registro con sus límites y términos, y una función por cada una.

Cada función recibe (contexto, indicador) y devuelve un Resultado. Si la respuesta no tiene la
forma esperada se informa como error: nunca se confunde con "no encontrado".
"""
from __future__ import annotations

import base64
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlsplit

from kuntur import red
from kuntur.almacen import Almacen
from kuntur.clasificador import motivo_rechazo
from kuntur.modelos import Indicador, Resultado, ahora
from kuntur.red import ErrorFuente

IP = frozenset({"ipv4", "ipv6"})
DIA = 86400


@dataclass(frozen=True)
class Fuente:
    id: str
    nombre: str
    tipos: frozenset[str]
    consultar: Callable[[Contexto, Indicador], Resultado] | None = None
    hosts: frozenset[str] = frozenset()
    clave: str | None = None
    clave_obligatoria: bool = False
    limites: tuple[tuple[int, int], ...] = ()  # (cantidad, segundos)
    limites_sin_clave: tuple[tuple[int, int], ...] | None = None
    uso: str = "unverified"  # allowed, restricted o unverified: ver docs/MODULOS.md
    tras_senal: bool = False  # solo corre si otra fuente ya dio una señal
    binario: str | None = None
    timeout: float = 20
    registro: str = ""


@dataclass
class Contexto:
    fuente: Fuente
    clave: str | None
    almacen: Almacen
    cancelado: threading.Event

    def pedir(self, url: str, **kw: Any) -> Any:
        kw.setdefault("timeout", self.fuente.timeout)
        return red.pedir(url, kw.pop("hosts", self.fuente.hosts), **kw)


FUENTES: dict[str, Fuente] = {}


def fuente(id: str, nombre: str, tipos: Any, **kw: Any) -> Callable[[Any], Any]:
    def registrar(f: Any) -> Any:
        kw["hosts"] = frozenset(kw.get("hosts", ()))
        FUENTES[id] = Fuente(id, nombre, frozenset(tipos), f, **kw)
        return f
    return registrar


def _campo(d: Any, nombre: str, tipo: type | tuple[type, ...]) -> Any:
    """Lee un campo obligatorio. Si falta o cambió de tipo, la respuesta no sirve."""
    if not isinstance(d, dict) or not isinstance(d.get(nombre), tipo):
        raise ErrorFuente("respuesta_inesperada")
    return d[nombre]


def _opcional(d: Any, nombre: str, tipo: type | tuple[type, ...], defecto: Any = None) -> Any:
    valor = d.get(nombre) if isinstance(d, dict) else None
    return valor if isinstance(valor, tipo) else defecto


def _contexto(resumen: str, **kw: Any) -> Resultado:
    return Resultado("", verdict="context", summary=resumen, **kw)


def _desconocido(resumen: str = "sin registros") -> Resultado:
    return Resultado("", verdict="unknown", summary=resumen)


# --- Red e IP -------------------------------------------------------------------------------

@fuente("ripestat", "RIPE Stat", IP, hosts=["stat.ripe.net"])
def ripestat(ctx: Contexto, ind: Indicador) -> Resultado:
    red_ = _campo(ctx.pedir("https://stat.ripe.net/data/network-info/data.json",
                            params={"resource": ind.valor}), "data", dict)
    asns = [f"AS{a}" for a in _campo(red_, "asns", list)]
    prefijo = _opcional(red_, "prefix", str)
    abuso = _opcional(ctx.pedir("https://stat.ripe.net/data/abuse-contact-finder/data.json",
                                params={"resource": ind.valor}), "data", dict, {})
    contactos = _opcional(abuso, "abuse_contacts", list, [])
    if not asns:
        return _contexto("prefijo no anunciado")
    return _contexto(f"{', '.join(asns)} · {prefijo}",
                     facts={"asn": asns, "prefix": prefijo, "abuse_contacts": contactos})


@fuente("ipinfo", "IPinfo", IP, hosts=["ipinfo.io"], clave="IPINFO_TOKEN",
        limites=((50000, 30 * DIA),), limites_sin_clave=((1000, DIA),),
        registro="https://ipinfo.io/signup")
def ipinfo(ctx: Contexto, ind: Indicador) -> Resultado:
    cab = {"Authorization": f"Bearer {ctx.clave}"} if ctx.clave else {}
    d = ctx.pedir(f"https://ipinfo.io/{quote(ind.valor)}/json", headers=cab)
    _campo(d, "ip", str)
    hechos = {k: d[k] for k in ("hostname", "city", "region", "country", "loc", "org")
              if isinstance(d.get(k), str)}
    # AS de AWS, GCP y Azure. Otros AS de esas empresas no implican hosting de clientes.
    nube = re.match(r"AS(16509|14618|396982|8075)\b", hechos.get("org", ""))
    lugar = ", ".join(hechos[k] for k in ("city", "country") if hechos.get(k))
    return _contexto(" · ".join(x for x in (hechos.get("org"), lugar) if x) or "sin datos",
                     facts=hechos, tags=["CLOUD HOSTING"] if nube else [])


@fuente("internetdb", "Shodan InternetDB", IP, hosts=["internetdb.shodan.io"], uso="allowed")
def internetdb(ctx: Contexto, ind: Indicador) -> Resultado:
    d = ctx.pedir(f"https://internetdb.shodan.io/{quote(ind.valor)}", vacios=(404,))
    if d is None:
        return _contexto("sin datos de puertos")
    puertos = _campo(d, "ports", list)
    vulns = _campo(d, "vulns", list)
    texto = "puertos " + ", ".join(map(str, puertos[:12])) if puertos else "sin puertos vistos"
    if vulns:
        texto += f" · {len(vulns)} CVE posibles"
    return _contexto(texto, facts={"ports": puertos, "vulns": vulns[:50],
                                   "hostnames": _opcional(d, "hostnames", list, [])[:20],
                                   "shodan_tags": _opcional(d, "tags", list, [])})


_FEODO = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


@fuente("feodo", "Feodo Tracker", {"ipv4"}, hosts=["feodotracker.abuse.ch"], uso="allowed")
def feodo(ctx: Contexto, ind: Indicador) -> Resultado:
    # La lista completa se comparte entre consultas: se descarga como mucho cada 15 minutos.
    lista = ctx.almacen.leer("_feodo")
    if lista is None:
        lista = ctx.pedir(_FEODO)
        if not isinstance(lista, list) or not all(
                isinstance(x, dict) and "ip_address" in x for x in lista):
            raise ErrorFuente("respuesta_inesperada")
        ctx.almacen.guardar("_feodo", lista, 15 * 60)
    if not lista:
        return Resultado("", status="skipped", error_code="empty_dataset",
                         summary="la lista está vacía: no opina")
    for x in lista:
        if x["ip_address"] == ind.valor:
            return Resultado(
                "", verdict="malicious", risk=1, confirmed=True, cache_ttl_s=15 * 60,
                summary=f"servidor C2 de {x.get('malware')}, última vez {x.get('last_online')}",
                facts={k: x.get(k) for k in ("malware", "port", "status", "first_seen", "last_online")},
                tags=["C2"], source_url=f"https://feodotracker.abuse.ch/browse/host/{ind.valor}/")
    r = _desconocido("no está en la lista de C2")
    r.cache_ttl_s = 15 * 60
    return r


@fuente("abuseipdb", "AbuseIPDB", IP, hosts=["api.abuseipdb.com"], clave="ABUSEIPDB_API_KEY",
        clave_obligatoria=True, limites=((1000, DIA),), uso="restricted",
        registro="https://www.abuseipdb.com/register")
def abuseipdb(ctx: Contexto, ind: Indicador) -> Resultado:
    d = _campo(ctx.pedir("https://api.abuseipdb.com/api/v2/check", headers={"Key": ctx.clave or ""},
                         params={"ipAddress": ind.valor, "maxAgeInDays": 90}), "data", dict)
    puntos, reportes = _campo(d, "abuseConfidenceScore", int), _campo(d, "totalReports", int)
    hechos = {"abuse_score": puntos, "reports": reportes,
              **{k: d.get(k) for k in ("isp", "usageType", "countryCode", "isTor", "lastReportedAt")}}
    base: dict[str, Any] = {"facts": hechos, "source_url": f"https://www.abuseipdb.com/check/{ind.valor}"}
    if not reportes or not puntos:
        return Resultado("", verdict="unknown", summary=f"{reportes} reportes, confianza 0%", **base)
    return Resultado("", verdict="malicious" if puntos >= 75 else "suspicious", risk=puntos / 100,
                     summary=f"confianza {puntos}%, {reportes} reportes en 90 días", **base)


@fuente("greynoise", "GreyNoise", {"ipv4"}, hosts=["api.greynoise.io"], clave="GREYNOISE_API_KEY",
        limites=((50, 7 * DIA),), limites_sin_clave=((10, DIA), (50, 7 * DIA)), uso="restricted",
        tras_senal=True, registro="https://viz.greynoise.io/signup")
def greynoise(ctx: Contexto, ind: Indicador) -> Resultado:
    d = ctx.pedir(f"https://api.greynoise.io/v3/community/{ind.valor}",
                  headers={"key": ctx.clave} if ctx.clave else {}, vacios=(404,))
    if d is None:
        return _desconocido("no se la ha visto escaneando internet")
    riot, clase = _campo(d, "riot", bool), _opcional(d, "classification", str, "")
    hechos = {k: d.get(k) for k in ("noise", "riot", "classification", "name", "last_seen")}
    if clase == "malicious":
        return Resultado("", verdict="malicious", risk=1, facts=hechos, summary="escáner malicioso")
    if riot or clase == "benign":
        return Resultado("", verdict="clean", facts=hechos,
                         summary=f"benigna: {_opcional(d, 'name', str, 'servicio conocido')}")
    r = _desconocido("vista escaneando, sin clasificar")
    r.facts = hechos
    return r


@fuente("ipqs", "IPQualityScore", IP, hosts=["ipqualityscore.com"], clave="IPQS_API_KEY",
        clave_obligatoria=True, limites=((35, DIA),),
        registro="https://www.ipqualityscore.com/create-account")
def ipqs(ctx: Contexto, ind: Indicador) -> Resultado:
    # La clave va en la ruta: por eso ningún error muestra la URL.
    d = ctx.pedir("https://ipqualityscore.com/api/json/ip/"
                  f"{quote(ctx.clave or '', safe='')}/{quote(ind.valor)}")
    if not _campo(d, "success", bool):
        mensaje = str(d.get("message", "")).lower()
        if "credit" in mensaje or "quota" in mensaje:
            raise ErrorFuente("cuota_agotada", "rate_limit")
        raise ErrorFuente("consulta_rechazada")
    p = _campo(d, "fraud_score", (int, float))
    hechos = {"fraud_score": p, **{k: d.get(k) for k in ("proxy", "vpn", "tor", "ISP", "recent_abuse")}}
    verdict = "malicious" if p >= 85 else "suspicious" if p >= 60 else "clean"
    return Resultado("", verdict=verdict, risk=0 if verdict == "clean" else p / 100, facts=hechos,
                     summary=f"fraude {p}/100")


# --- Dominios y URLs ------------------------------------------------------------------------

def _candidatos(dominio: str) -> list[str]:
    """El dominio y sus padres: RDAP y WHOIS solo conocen el dominio registrado."""
    partes = dominio.split(".")
    return [".".join(partes[i:]) for i in range(max(1, len(partes) - 1))][-4:]


def _fecha(texto: Any) -> datetime | None:
    if not isinstance(texto, str):
        return None
    texto = texto.strip()
    f: datetime | None
    try:
        f = datetime.fromisoformat(texto.replace("Z", "+00:00"))
    except ValueError:
        m = re.match(r"\d{4}-\d{2}-\d{2}", texto)
        try:
            f = datetime.fromisoformat(m[0]) if m else None
        except ValueError:
            f = None
    return f.replace(tzinfo=f.tzinfo or UTC) if f else None


def _registro_dominio(dominio: str, creado: datetime | None, hechos: dict[str, Any]) -> Resultado:
    nuevo = creado is not None and ahora() - creado < timedelta(days=30)
    partes = [f"{dominio}: creado {creado.date()}" if creado else f"{dominio}: sin fecha de creación"]
    if hechos.get("registrar"):
        partes.append(str(hechos["registrar"]))
    return _contexto(" · ".join(partes), tags=["NEWLY REGISTERED"] if nuevo else [],
                     facts={"domain": dominio, "created": creado.isoformat() if creado else None,
                            **hechos})


def _whois(servidor: str, consulta: str, timeout: float = 10) -> str:
    """WHOIS por TCP 43. El servidor debe resolver a una IP pública."""
    limite = time.monotonic() + timeout
    try:
        ip = str(socket.getaddrinfo(servidor, 43, type=socket.SOCK_STREAM)[0][4][0])
        if motivo_rechazo(ip):
            raise ErrorFuente("servidor_whois_no_valido")
        with socket.create_connection((ip, 43), timeout=timeout) as s:
            s.sendall(consulta.encode("ascii") + b"\r\n")
            datos = b""
            while len(datos) < 200_000 and time.monotonic() < limite and (b := s.recv(8192)):
                datos += b
    except TimeoutError:
        raise ErrorFuente("timeout", "timeout") from None
    except OSError:
        raise ErrorFuente("sin_conexion") from None
    return datos.decode("utf-8", "replace")


def _por_whois(dominio: str) -> Resultado:
    tld = dominio.rsplit(".", 1)[-1]
    m = re.search(r"(?im)^(?:refer|whois):\s*([a-z0-9.-]+)\s*$", _whois("whois.iana.org", tld))
    if not m:
        return _contexto(f".{tld} no ofrece RDAP ni WHOIS")
    for d in _candidatos(dominio):
        texto = _whois(m[1], d)
        c = re.search(r"(?im)^\W*(?:creation date|created(?: on)?|registered(?: on)?)\W*[:\s]\s*"
                      r"(\d{4}-\d{2}-\d{2}\S*)", texto)
        r = re.search(r"(?im)^\s*(?:registrar(?: name)?|sponsoring registrar)\s*:\s*(\S.*)$", texto)
        if c or r:
            return _registro_dominio(d, _fecha(c[1]) if c else None,
                                     {"registrar": r[1].strip() if r else None, "via": "whois"})
    return _contexto("sin registro en WHOIS")


@fuente("rdap", "WHOIS/RDAP", {"domain"}, hosts=["data.iana.org"], timeout=15)
def rdap(ctx: Contexto, ind: Indicador) -> Resultado:
    servidores = ctx.almacen.leer("_rdap")
    if servidores is None:
        servicios = _campo(ctx.pedir("https://data.iana.org/rdap/dns.json"), "services", list)
        try:
            servidores = {t.lower(): u for tlds, urls in servicios for t in tlds
                          for u in urls if u.startswith("https://")}
        except (TypeError, ValueError, AttributeError):
            raise ErrorFuente("respuesta_inesperada") from None
        ctx.almacen.guardar("_rdap", servidores, DIA)
    base = servidores.get(ind.valor.rsplit(".", 1)[-1])
    if not base:
        return _por_whois(ind.valor)
    # Los hosts permitidos salen del registro de IANA, no de una lista escrita a mano.
    hosts = frozenset({urlsplit(base).hostname or ""})
    for d in _candidatos(ind.valor):
        datos = ctx.pedir(f"{base.rstrip('/')}/domain/{d}", hosts=hosts, vacios=(404,),
                          headers={"Accept": "application/rdap+json, application/json"})
        if datos is None:
            continue
        eventos = {e.get("eventAction"): e.get("eventDate")
                   for e in _campo(datos, "events", list) if isinstance(e, dict)}
        registrador = None
        for e in _opcional(datos, "entities", list, []):
            if "registrar" in (_opcional(e, "roles", list, [])):
                vcard = _opcional(e, "vcardArray", list, [])
                for item in vcard[1] if len(vcard) > 1 and isinstance(vcard[1], list) else []:
                    if isinstance(item, list) and len(item) > 3 and item[0] == "fn":
                        registrador = item[3]
        ns = [n.get("ldhName") for n in _opcional(datos, "nameservers", list, []) if isinstance(n, dict)]
        return _registro_dominio(d, _fecha(eventos.get("registration")), {
            "registrar": registrador, "expires": eventos.get("expiration"), "nameservers": ns,
            "status": _opcional(datos, "status", list, []), "via": "rdap"})
    return _contexto("sin registro en RDAP")


@fuente("crtsh", "crt.sh", {"domain"}, hosts=["crt.sh"], timeout=30)
def crtsh(ctx: Contexto, ind: Indicador) -> Resultado:
    d = ctx.pedir("https://crt.sh/", params={"q": ind.valor, "output": "json"})
    if not isinstance(d, list):
        raise ErrorFuente("respuesta_inesperada")
    nombres = sorted({n.lower() for x in d for n in _campo(x, "name_value", str).split("\n")
                      if ("." + n.lower()).endswith("." + ind.valor)})
    return _contexto(f"{len(d)} certificados, {len(nombres)} nombres" if d else "sin certificados",
                     facts={"certificates": len(d), "names": nombres[:50]})


@fuente("wayback", "Wayback Machine", {"domain", "url"}, hosts=["web.archive.org"], timeout=30)
def wayback(ctx: Contexto, ind: Indicador) -> Resultado:
    d = ctx.pedir("https://web.archive.org/cdx/search/cdx", params={
        "url": ind.valor, "output": "json", "limit": 50, "fl": "timestamp,original,statuscode"})
    if not isinstance(d, list) or not all(isinstance(x, list) and x for x in d):
        raise ErrorFuente("respuesta_inesperada")
    if len(d) < 2:
        return _contexto("sin capturas")
    primera = str(d[1][0])
    return _contexto(f"primera captura {primera[:4]}-{primera[4:6]}-{primera[6:8]}",
                     facts={"first_capture": primera, "captures_shown": len(d) - 1})


@fuente("urlscan", "URLScan", {"domain", "url"}, hosts=["urlscan.io"], clave="URLSCAN_API_KEY",
        clave_obligatoria=True, limites=((1000, DIA),), uso="allowed",
        registro="https://urlscan.io/user/signup")
def urlscan(ctx: Contexto, ind: Indicador) -> Resultado:
    # Solo busca escaneos existentes: enviar uno nuevo haría que visiten el objetivo.
    valor = ind.valor.replace("\\", "\\\\").replace('"', '\\"')
    campo = "page.domain" if ind.tipo == "domain" else "page.url"
    d = ctx.pedir("https://urlscan.io/api/v1/search/", headers={"api-key": ctx.clave or ""},
                  params={"q": f'{campo}:"{valor}"', "size": 100})
    clave = campo.split(".")[1]
    filas = [x for x in _campo(d, "results", list)
             if str(_opcional(_opcional(x, "page", dict, {}), clave, str, "")).rstrip("/").lower()
             == ind.valor.rstrip("/").lower()]
    if not filas:
        return _desconocido("sin escaneos previos")
    # TODO: verificar con una clave real que la búsqueda incluya verdicts.malicious.
    malos = [x for x in filas if _opcional(_opcional(x, "verdicts", dict, {}), "malicious", bool)]
    hechos = {"scans": len(filas), "malicious_scans": len(malos)}
    if malos:
        return Resultado("", verdict="malicious", risk=0.8, facts=hechos,
                         summary=f"{len(malos)} de {len(filas)} escaneos con veredicto malicioso")
    return Resultado("", verdict="unknown", facts=hechos,
                     summary=f"{len(filas)} escaneos previos, sin veredicto malicioso")


# --- Malware y agregadores ------------------------------------------------------------------

_ABUSECH: dict[str, Any] = {"clave": "ABUSECH_AUTH_KEY", "clave_obligatoria": True, "uso": "restricted",
            "registro": "https://auth.abuse.ch/"}


def _estado_abusech(d: Any, vacios: tuple[str, ...]) -> bool:
    """True si hay datos, False si no lo conoce. Cualquier otro estado es un error."""
    estado: str = _campo(d, "query_status", str)
    if estado == "ok":
        return True
    if estado in vacios:
        return False
    raise ErrorFuente("consulta_rechazada")


@fuente("urlhaus", "URLhaus", IP | {"domain", "url", "hash"}, hosts=["urlhaus-api.abuse.ch"], **_ABUSECH)
def urlhaus(ctx: Contexto, ind: Indicador) -> Resultado:
    if ind.tipo == "hash":
        if len(ind.valor) == 40:
            return Resultado("", status="skipped", error_code="unsupported_hash",
                             summary="no admite SHA-1")
        ruta, form = "payload", {("md5" if len(ind.valor) == 32 else "sha256") + "_hash": ind.valor}
    elif ind.tipo == "url":
        ruta, form = "url", {"url": ind.valor}
    else:
        ruta, form = "host", {"host": ind.valor}
    d = ctx.pedir(f"https://urlhaus-api.abuse.ch/v1/{ruta}/", form=form,
                  headers={"Auth-Key": ctx.clave or ""})
    if not _estado_abusech(d, ("no_results",)):
        return _desconocido()
    ref = _opcional(d, "urlhaus_reference", str)
    if ruta == "url":
        activa = _campo(d, "url_status", str) == "online"
        return Resultado("", verdict="malicious", risk=1 if activa else 0.7, confirmed=activa,
                         summary="URL exacta, " + ("activa" if activa else "inactiva"),
                         facts={"match": "url", "url_status": d["url_status"],
                                "threat": d.get("threat")}, source_url=ref)
    if ruta == "payload":
        return Resultado("", verdict="malicious", risk=1, summary="archivo distribuido por URLs maliciosas",
                         facts={"match": "hash", "signature": d.get("signature")}, source_url=ref)
    total = len(_campo(d, "urls", list))
    if not total:
        return _desconocido()
    return Resultado("", verdict="suspicious", risk=0.5, tags=["HOSTS MALWARE URLS"],
                     summary=f"aloja {total} URLs de malware registradas",
                     facts={"match": "host", "urls": total}, source_url=ref)


@fuente("malwarebazaar", "MalwareBazaar", {"hash"}, hosts=["mb-api.abuse.ch"], **_ABUSECH)
def malwarebazaar(ctx: Contexto, ind: Indicador) -> Resultado:
    d = ctx.pedir("https://mb-api.abuse.ch/api/v1/", form={"query": "get_info", "hash": ind.valor},
                  headers={"Auth-Key": ctx.clave or ""})
    if not _estado_abusech(d, ("hash_not_found",)):
        return _desconocido()
    muestras = _campo(d, "data", list)
    if not muestras or not isinstance(muestras[0], dict):
        raise ErrorFuente("respuesta_inesperada")
    m = muestras[0]
    return Resultado("", verdict="malicious", risk=1, confirmed=True,
                     summary=f"muestra de malware: {m.get('signature') or 'familia sin identificar'}",
                     facts={k: m.get(k) for k in ("signature", "file_name", "file_type", "first_seen",
                                                  "sha256_hash")},
                     tags=[str(m["signature"])] if m.get("signature") else [])


@fuente("threatfox", "ThreatFox", IP | {"domain", "url", "hash"}, hosts=["threatfox-api.abuse.ch"],
        **_ABUSECH)
def threatfox(ctx: Contexto, ind: Indicador) -> Resultado:
    # Las IP se publican como IP:puerto, así que se busca amplio y se filtra aquí.
    d = ctx.pedir("https://threatfox-api.abuse.ch/api/v1/", headers={"Auth-Key": ctx.clave or ""},
                  cuerpo={"query": "search_ioc", "search_term": ind.valor,
                          "exact_match": ind.tipo not in IP})
    if not _estado_abusech(d, ("no_result", "no_results")):
        return _desconocido()

    def coincide(x: Any) -> bool:
        ioc = _campo(x, "ioc", str).lower()
        if ind.tipo in IP and ioc != ind.valor:
            ioc = ioc.rpartition(":")[0].strip("[]")
        return bool(ioc == ind.valor.lower())

    exactas = [x for x in _campo(d, "data", list) if coincide(x)]
    if not exactas:
        return _desconocido()
    mejor = max(exactas, key=lambda x: int(_campo(x, "confidence_level", int)))
    confianza = mejor["confidence_level"]
    familia = mejor.get("malware_printable")
    return Resultado("", verdict="malicious", risk=min(1, confianza / 100), confirmed=confianza >= 75,
                     summary=f"{familia}, {mejor.get('threat_type')}, confianza {confianza}%",
                     facts={"malware": familia, "threat_type": mejor.get("threat_type"),
                            "confidence": confianza, "first_seen": mejor.get("first_seen")},
                     tags=[str(familia)] if familia else [])


@fuente("virustotal", "VirusTotal", IP | {"domain", "url", "hash"}, hosts=["www.virustotal.com"],
        clave="VIRUSTOTAL_API_KEY", clave_obligatoria=True, limites=((4, 60), (500, DIA)),
        uso="restricted", registro="https://www.virustotal.com/gui/join-us")
def virustotal(ctx: Contexto, ind: Indicador) -> Resultado:
    if ind.tipo == "url":
        ruta = "urls/" + base64.urlsafe_b64encode(ind.valor.encode()).decode().rstrip("=")
    else:
        ruta = {"domain": "domains", "hash": "files"}.get(ind.tipo, "ip_addresses") + "/" + ind.valor
    d = ctx.pedir(f"https://www.virustotal.com/api/v3/{ruta}", headers={"x-apikey": ctx.clave or ""},
                  vacios=(404,))
    if d is None:
        return _desconocido()
    atributos = _campo(_campo(d, "data", dict), "attributes", dict)
    stats = _campo(atributos, "last_analysis_stats", dict)
    malos = _campo(stats, "malicious", int)
    total = sum(v for v in stats.values() if isinstance(v, int))
    fecha = _opcional(atributos, "last_analysis_date", int, 0)
    base: dict[str, Any] = {"facts": {"malicious": malos, "engines": total, "last_analysis": fecha},
            "summary": f"{malos} de {total} motores"}
    if malos:
        return Resultado("", verdict="malicious" if malos >= 5 else "suspicious",
                         risk=min(1, malos / 10), confirmed=malos >= 10, **base)
    reciente = total > 0 and time.time() - fecha < 90 * DIA
    if not reciente:
        base["summary"] += ", análisis antiguo o vacío"
    return Resultado("", verdict="clean" if reciente else "unknown", **base)


@fuente("otx", "AlienVault OTX", IP | {"domain", "url", "hash"}, hosts=["otx.alienvault.com"],
        clave="OTX_API_KEY", clave_obligatoria=True, uso="restricted", timeout=30,
        registro="https://otx.alienvault.com/")
def otx(ctx: Contexto, ind: Indicador) -> Resultado:
    tipo = {"ipv4": "IPv4", "ipv6": "IPv6", "hash": "file"}.get(ind.tipo, ind.tipo)
    d = ctx.pedir(f"https://otx.alienvault.com/api/v1/indicators/{tipo}/"
                  f"{quote(ind.valor, safe='')}/general",
                  headers={"X-OTX-API-KEY": ctx.clave or ""}, vacios=(404,))
    if d is None:
        return _desconocido()
    info = _campo(d, "pulse_info", dict)
    total = _campo(info, "count", int)
    if not total:
        return _desconocido("sin pulsos")
    nombres = [_opcional(p, "name", str, "") for p in _opcional(info, "pulses", list, [])[:5]]
    return Resultado("", verdict="suspicious", risk=min(0.4, total / 10), summary=f"en {total} pulsos",
                     facts={"pulses": total, "pulse_names": nombres})


@fuente("pulsedive", "Pulsedive", IP | {"domain", "url"}, hosts=["pulsedive.com"],
        clave="PULSEDIVE_API_KEY", clave_obligatoria=True, limites=((1, 1), (50, DIA), (500, 30 * DIA)),
        registro="https://pulsedive.com/register")
def pulsedive(ctx: Contexto, ind: Indicador) -> Resultado:
    # indicator.php solo consulta; analyze.php visitaría el objetivo.
    d = ctx.pedir("https://pulsedive.com/api/indicator.php", vacios=(404,),
                  params={"indicator": ind.valor, "key": ctx.clave or ""})
    if d is None:
        return _desconocido()
    nivel = _campo(d, "risk", str)
    amenazas = [_opcional(t, "name", str, "") for t in _opcional(d, "threats", list, [])[:5]]
    riesgo = {"critical": 1, "high": 0.75, "medium": 0.5, "low": 0.25, "none": 0}.get(nivel)
    if riesgo is None:
        return _desconocido(f"riesgo «{nivel}»")
    verdict = "malicious" if riesgo >= 0.75 else "suspicious" if riesgo else "clean"
    return Resultado("", verdict=verdict, risk=riesgo, summary=f"riesgo {nivel}",
                     facts={"risk": nivel, "threats": amenazas})


# --- Personas y blockchain ------------------------------------------------------------------

@fuente("hudsonrock", "Hudson Rock", {"email", "domain", "username"}, hosts=["cavalier.hudsonrock.com"],
        limites=((1, 1),))
def hudsonrock(ctx: Contexto, ind: Indicador) -> Resultado:
    # Busca por dominio registrado: con «www.» respondería cero aunque haya víctimas.
    valor = ind.valor.removeprefix("www.") if ind.tipo == "domain" else ind.valor
    d = ctx.pedir("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-" + ind.tipo,
                  params={ind.tipo: valor})
    # Informa víctimas de robo de credenciales, no malicia. Solo en email mide a esa cuenta.
    if ind.tipo == "domain":
        empleados, usuarios = _campo(d, "employees", int), _campo(d, "users", int)
        hay = bool(empleados or usuarios)
        return _contexto(f"{empleados} empleados y {usuarios} usuarios con credenciales robadas",
                         facts={"employees": empleados, "users": usuarios},
                         tags=["COMPROMISED CREDENTIALS"] if hay else [])
    equipos = _campo(d, "stealers", list)
    fechas = [str(e.get("date_compromised")) for e in equipos if isinstance(e, dict)]
    hechos = {"infected_devices": len(equipos), "dates": fechas[:10]}
    if ind.tipo == "username":
        return _contexto(f"en {len(equipos)} equipos infectados", facts=hechos,
                         tags=["COMPROMISED CREDENTIALS"] if equipos else [])
    if not equipos:
        return _desconocido("sin infecciones conocidas")
    return Resultado("", verdict="suspicious", risk=1, facts=hechos, tags=["COMPROMISED CREDENTIALS"],
                     summary=f"credenciales robadas en {len(equipos)} equipos")


@fuente("xposedornot", "XposedOrNot", {"email"}, hosts=["api.xposedornot.com"],
        limites=((1, 1), (25, 3600), (100, DIA)), uso="restricted")
def xposedornot(ctx: Contexto, ind: Indicador) -> Resultado:
    d = ctx.pedir(f"https://api.xposedornot.com/v1/check-email/{quote(ind.valor, safe='@')}",
                  vacios=(404,))
    if d is None or (isinstance(d, dict) and d.get("Error") == "Not found"):
        return _contexto("sin filtraciones conocidas")
    grupos = _campo(d, "breaches", list)
    nombres = [str(n) for g in grupos for n in (g if isinstance(g, list) else [g])]
    return _contexto(f"en {len(nombres)} filtraciones: {', '.join(nombres[:5])}",
                     facts={"breaches": nombres}, tags=["BREACHED"] if nombres else [])


@fuente("github", "GitHub", {"username"}, hosts=["api.github.com"], clave="GITHUB_TOKEN",
        limites=((5000, 3600),), limites_sin_clave=((60, 3600),),
        registro="https://github.com/settings/tokens")
def github(ctx: Contexto, ind: Indicador) -> Resultado:
    cab = {"Authorization": f"Bearer {ctx.clave}"} if ctx.clave else {}
    d = ctx.pedir(f"https://api.github.com/users/{quote(ind.valor, safe='')}", headers=cab, vacios=(404,))
    if d is None:
        return _contexto("sin cuenta")
    creado = _campo(d, "created_at", str)
    return _contexto(f"posible cuenta, creada {creado[:10]}, {d.get('public_repos')} repos",
                     facts={k: d.get(k) for k in ("login", "name", "created_at", "public_repos", "followers")},
                     source_url=f"https://github.com/{quote(ind.valor, safe='')}")


@fuente("sherlock", "Sherlock Engine", {"username"}, binario="sherlock", uso="allowed", timeout=150)
def sherlock(ctx: Contexto, ind: Indicador) -> Resultado:
    binario = shutil.which("sherlock")
    if not binario:
        return Resultado("", status="not_installed", summary="instálalo con: pipx install sherlock-project")
    # Argumentos como lista y sin shell; "--" impide que el username se lea como una opción.
    with tempfile.TemporaryDirectory() as carpeta, tempfile.TemporaryFile() as salida:
        proceso = subprocess.Popen(
            [binario, "--no-color", "--print-all", "--timeout", "10", "--", ind.valor],
            stdin=subprocess.DEVNULL, stdout=salida, stderr=subprocess.DEVNULL, cwd=carpeta)
        limite = time.monotonic() + ctx.fuente.timeout
        try:
            while proceso.poll() is None:
                if ctx.cancelado.wait(0.2) or time.monotonic() > limite:
                    raise ErrorFuente("timeout", "timeout")
        finally:
            if proceso.poll() is None:
                proceso.kill()
            proceso.wait()
        if proceso.returncode:
            raise ErrorFuente(f"salida_{proceso.returncode}")
        salida.seek(0)
        texto = salida.read(red.MAX_BYTES).decode("utf-8", "replace")
    cuentas = dict(re.findall(r"(?m)^\[\+\] ([^:\n]+): (https?://\S+)", texto))
    ausentes = re.findall(r"(?m)^\[-\] ([^:\n]+): Not Found!", texto)
    sin_respuesta = len(re.findall(r"(?m)^\[-\] ", texto)) - len(ausentes)
    return _contexto(f"{len(cuentas)} posibles cuentas; el mismo nombre no prueba que sea la misma persona",
                     facts={"accounts": cuentas, "not_found": ausentes, "no_answer": sin_respuesta})


@fuente("etherscan", "Etherscan", {"crypto_address"}, hosts=["api.etherscan.io"], clave="ETHERSCAN_API_KEY",
        clave_obligatoria=True, limites=((3, 1), (100000, DIA)), uso="restricted",
        registro="https://etherscan.io/register")
def etherscan(ctx: Contexto, ind: Indicador) -> Resultado:
    d = ctx.pedir("https://api.etherscan.io/v2/api", params={
        "chainid": 1, "module": "account", "action": "balance", "address": ind.valor, "tag": "latest",
        "apikey": ctx.clave or ""})
    saldo = _campo(d, "result", str)
    if _campo(d, "status", str) != "1" or not saldo.isdigit():
        if "rate limit" in saldo.lower():
            raise ErrorFuente("cuota_agotada", "rate_limit")
        raise ErrorFuente("consulta_rechazada")
    return _contexto(f"saldo {int(saldo) / 10**18:.6f} ETH", facts={"balance_wei": saldo})


# Fuentes del catálogo que todavía no se consultan.
for _id, _nombre, _tipos, _uso in (
    ("cymru", "Team Cymru", IP, "unverified"),
    ("censys", "Censys", IP | {"domain"}, "restricted"),
    ("securitytrails", "SecurityTrails", {"domain"}, "unverified"),
    ("safebrowsing", "Google Safe Browsing", {"url"}, "restricted"),
    ("phishtank", "PhishTank", {"url"}, "unverified"),
    ("hybridanalysis", "Hybrid Analysis", {"hash"}, "unverified"),
    ("triage", "Triage", {"hash"}, "unverified"),
    ("emailrep", "EmailRep", {"email"}, "unverified"),
    ("numverify", "Numverify", {"phone"}, "unverified"),
):
    FUENTES[_id] = Fuente(_id, _nombre, frozenset(_tipos), uso=_uso)
