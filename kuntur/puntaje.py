"""Puntaje de riesgo 0 a 100. Las reglas están explicadas en docs/RIESGO.md."""
from __future__ import annotations

from typing import Any

from kuntur.modelos import FALLOS

PESOS = {
    "feodo": 1.0, "malwarebazaar": 0.9, "threatfox": 0.8, "abuseipdb": 0.7,
    "virustotal": 0.7, "hudsonrock": 0.7, "greynoise": 0.6, "urlhaus": 0.6,
    "hybridanalysis": 0.6, "triage": 0.6, "urlscan": 0.5, "ipqs": 0.5,
    "safebrowsing": 0.5, "phishtank": 0.5, "otx": 0.4, "pulsedive": 0.4,
    "emailrep": 0.4,
}
PISOS = {"feodo": 90, "malwarebazaar": 85, "threatfox": 75, "urlhaus": 75,
         "safebrowsing": 75, "phishtank": 75, "virustotal": 75}
PISO_VIRUSTOTAL_PARCIAL = 50


def etiqueta(score: int) -> str:
    for limite, nombre in ((75, "CRITICAL THREAT"), (50, "HIGH RISK"), (25, "SUSPICIOUS")):
        if score >= limite:
            return nombre
    return "LOW RISK"


def calcular(resultados: list[dict[str, Any]]) -> dict[str, Any]:
    """resultados: [{module, status, verdict, risk, confirmed?, reports?}]"""
    ok = [r for r in resultados if r["status"] == "ok"]
    if not ok:
        return {"score": None, "label": "NO DATA", "tags": [], "why": []}
    tags = (["PARTIAL"] if any(r["module"] in PESOS and r["status"] in FALLOS for r in resultados)
            else [])
    # Solo opinan las fuentes con veredicto: "unknown" y "context" no diluyen.
    senal = [r for r in ok if r["verdict"] in ("malicious", "suspicious", "clean")
             and r["module"] in PESOS]
    if not senal:
        if any(r["module"] in PESOS and r["verdict"] == "unknown" for r in ok):
            return {"score": 0, "label": "NO SIGNALS", "tags": tags, "why": [
                "Ninguna fuente tiene antecedentes. Eso no prueba que sea seguro."]}
        return {"score": None, "label": "INSUFFICIENT DATA", "tags": tags, "why": [
            "Ninguna fuente que opine sobre riesgo pudo responder."]}
    total = sum(PESOS[r["module"]] for r in senal)
    score = 100 * sum(r["risk"] * PESOS[r["module"]] for r in senal) / total
    why = [f"{r['module']}: riesgo {r['risk']:.2f} × peso {PESOS[r['module']]}" for r in senal]
    por_id = {r["module"]: r for r in senal}
    if por_id.get("greynoise", {}).get("verdict") == "clean":
        score *= 0.70
        why.append("GreyNoise lo conoce como benigno: × 0,70")
    if por_id.get("abuseipdb", {}).get("reports") == 1:
        score *= 0.80
        why.append("Un solo reporte en AbuseIPDB: × 0,80")
    # Los pisos van al final: un descuento no puede tapar un hallazgo confirmado.
    pisos = [(PISOS[r["module"]], r["module"]) for r in senal
             if r.get("confirmed") and r["module"] in PISOS]
    if por_id.get("virustotal", {}).get("verdict") == "malicious":
        pisos.append((PISO_VIRUSTOTAL_PARCIAL, "virustotal"))
    if pisos and max(pisos)[0] > score:
        score, fuente = max(pisos)
        why.append(f"Hallazgo confirmado por {fuente}: no baja de {score}")
    final = int(score + 0.5)
    return {"score": final, "label": etiqueta(final), "tags": tags, "why": why}
