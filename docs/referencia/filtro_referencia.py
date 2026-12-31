"""Implementacion de referencia del filtro de indicadores internos. Solo stdlib.

Uso: python docs/referencia/filtro_referencia.py
Lee casos_filtro.json y falla si un caso no da lo esperado. No consulta la red.
Recibe hosts ya extraidos y sin defang; clasificar la entrada es tarea de classifier.py.
"""
import ipaddress
import json
import re
import sys
from pathlib import Path

INTERNAL_SUFFIXES = ("local", "localhost", "internal", "lan", "home", "corp", "intranet",
                     "home.arpa", "ts.net")


def motivo_rechazo(host, sufijos=INTERNAL_SUFFIXES):
    """Devuelve el motivo por el que un host no debe salir a terceros, o None si puede."""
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
    # Un host cuya ultima etiqueta es numerica es una IPv4 en forma no estandar.
    if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", etiquetas[-1]):
        return "ip_no_estandar"
    for s in sufijos:
        partes = s.lower().split(".")
        if etiquetas[-len(partes):] == partes:
            return "dominio_interno"
    if len(etiquetas) == 1:
        return "nombre_de_una_etiqueta"
    return None


if __name__ == "__main__":
    casos = json.loads(Path(__file__).with_name("casos_filtro.json").read_text(encoding="utf-8"))
    for c in casos:
        res = motivo_rechazo(c["host"])
        if res != c["esperado"]:
            sys.exit(f"FALLA: {c['host']}: esperado {c['esperado']}, obtenido {res}")
        print(f"{res or 'permitido':<24} {c['host']}")
    print(f"{len(casos)} casos correctos")
