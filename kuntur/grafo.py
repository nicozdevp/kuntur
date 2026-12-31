"""Relaciones que afirman las fuentes. Nunca se infiere una: cada arista nombra quién la dice."""
from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from kuntur.clasificador import defang
from kuntur.modelos import Indicador, Resultado


def _textos(valor: Any) -> list[str]:
    lista = valor if isinstance(valor, list) else [valor]
    return [x for x in lista if isinstance(x, str) and x]


def _de(r: Resultado) -> Iterator[tuple[str, str, str]]:
    """(relación, tipo de destino, destino)"""
    f = r.facts
    match r.module:
        case "ripestat":
            for asn in _textos(f.get("asn")):
                yield "announced by", "asn", asn
        case "ipinfo":
            for org in _textos(f.get("org")):
                yield "owned by", "organization", org
            for nombre in _textos(f.get("hostname")):
                yield "reverse DNS", "domain", nombre
        case "internetdb":
            for nombre in _textos(f.get("hostnames")):
                yield "hostname", "domain", nombre
        case "rdap":
            for org in _textos(f.get("registrar")):
                yield "registered with", "organization", org
            for ns in _textos(f.get("nameservers")):
                yield "nameserver", "domain", ns.lower().rstrip(".")
        case "crtsh":
            for nombre in _textos(f.get("names")):
                yield "certificate for", "domain", nombre
        case "feodo" | "threatfox":
            for familia in _textos(f.get("malware")):
                yield "C2 of" if r.module == "feodo" else "linked to", "malware", familia
        case "malwarebazaar" | "urlhaus":
            for familia in _textos(f.get("signature")):
                yield "sample of", "malware", familia
            for sha in _textos(f.get("sha256_hash")):
                yield "same file as", "hash", sha
        case "pulsedive":
            for familia in _textos(f.get("threats")):
                yield "linked to", "malware", familia
        case "github":
            for login in _textos(f.get("login")):
                yield "possible account", "username", login


def relaciones(ind: Indicador, resultados: list[Resultado]) -> list[dict[str, str]]:
    vistas: dict[tuple[str, str, str], dict[str, str]] = {}
    for r in resultados:
        if r.status != "ok":
            continue
        for relacion, tipo, destino in _de(r):
            if destino == ind.valor:
                continue
            vistas.setdefault((r.module, relacion, destino), {
                "relation": relacion, "target_type": tipo, "target": destino,
                "target_defanged": defang(destino, tipo), "module": r.module})
    return list(vistas.values())
