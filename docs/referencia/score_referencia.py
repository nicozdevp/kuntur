"""Implementacion de referencia del risk score. Solo stdlib.

Uso: python docs/referencia/score_referencia.py            comprueba, no modifica nada
     python docs/referencia/score_referencia.py --escribir regenera casos_score.json
backend/scoring.py debe dar los mismos resultados para esos casos.
"""
import json
import sys
from pathlib import Path

PESOS = {
    "feodo": 1.0, "malwarebazaar": 0.9, "threatfox": 0.8, "abuseipdb": 0.7,
    "virustotal": 0.7, "hudsonrock": 0.7, "greynoise": 0.6, "urlhaus": 0.6,
    "hybridanalysis": 0.6, "triage": 0.6, "urlscan": 0.5, "ipqs": 0.5,
    "safebrowsing": 0.5, "phishtank": 0.5, "otx": 0.4, "pulsedive": 0.4,
    "emailrep": 0.4,
}
PISOS = {"feodo": 90, "malwarebazaar": 85, "threatfox": 75, "urlhaus": 75,
         "safebrowsing": 75, "phishtank": 75, "virustotal": 75}
PISO_VIRUSTOTAL_PARCIAL = 50  # veredicto malicious (5 a 9 motores) sin llegar a confirmed (10 o mas)
FALLOS = ("error", "rate_limit", "timeout")


def etiqueta(score):
    if score is None:
        return "NO DATA"
    for limite, nombre in ((75, "CRITICAL THREAT"), (50, "HIGH RISK"), (25, "SUSPICIOUS")):
        if score >= limite:
            return nombre
    return "LOW RISK"


def calcular(resultados):
    """resultados: [{module, status, verdict, risk, confirmed?, reports?}]"""
    ok = [r for r in resultados if r["status"] == "ok"]
    if not ok:
        return {"score": None, "label": "NO DATA", "tags": []}
    # Fuentes que opinan y fallaron: el puntaje se muestra, pero como parcial.
    tags = ["PARTIAL"] if any(r["module"] in PESOS and r["status"] in FALLOS for r in resultados) else []
    # Solo opinan las fuentes con veredicto. "unknown" y "context" no diluyen.
    senal = [r for r in ok if r["verdict"] in ("malicious", "suspicious", "clean")
             and r["module"] in PESOS]
    if not senal:
        # Que nadie lo conozca no es lo mismo que nadie haya podido responder. Ninguno es verde.
        if any(r["module"] in PESOS and r["verdict"] == "unknown" for r in ok):
            return {"score": 0, "label": "NO SIGNALS", "tags": tags}
        return {"score": None, "label": "INSUFFICIENT DATA", "tags": tags}
    total = sum(PESOS[r["module"]] for r in senal)
    score = 100 * sum(r["risk"] * PESOS[r["module"]] for r in senal) / total
    por_id = {r["module"]: r for r in senal}
    if por_id.get("greynoise", {}).get("verdict") == "clean":
        score *= 0.70
    if por_id.get("abuseipdb", {}).get("reports") == 1:
        score *= 0.80
    # Los pisos van al final: un descuento no puede tapar un hallazgo confirmado.
    pisos = [PISOS[r["module"]] for r in senal if r.get("confirmed") and r["module"] in PISOS]
    if por_id.get("virustotal", {}).get("verdict") == "malicious":
        pisos.append(PISO_VIRUSTOTAL_PARCIAL)
    score = int(max([score, *pisos]) + 0.5)
    return {"score": score, "label": etiqueta(score), "tags": tags}


def r(module, verdict, risk=0.0, **extra):
    return {"module": module, "status": "ok", "verdict": verdict, "risk": risk, **extra}


def fallo(module, status):
    return {"module": module, "status": status}


# (nombre, entrada, puntaje, etiqueta, tags)
CASOS = [
    ("ningun modulo respondio", [fallo("virustotal", "error")], None, "NO DATA"),
    ("todos responden sin hallazgos", [r("feodo", "unknown"), r("ipinfo", "context")], 0, "NO SIGNALS"),
    ("C2 confirmado, el resto no lo conoce",
     [r("feodo", "malicious", 1, confirmed=True), r("abuseipdb", "unknown"), r("ipinfo", "context")], 100, "CRITICAL THREAT"),
    ("C2 confirmado aunque GreyNoise diga benigno",
     [r("feodo", "malicious", 1, confirmed=True), r("greynoise", "clean")], 90, "CRITICAL THREAT"),
    ("muestra en MalwareBazaar, VirusTotal con 0 detecciones",
     [r("malwarebazaar", "malicious", 1, confirmed=True), r("virustotal", "clean")], 85, "CRITICAL THREAT"),
    ("un solo reporte en AbuseIPDB, VirusTotal limpio",
     [r("abuseipdb", "malicious", 1, reports=1), r("virustotal", "clean")], 40, "SUSPICIOUS"),
    ("escaner benigno conocido con reportes",
     [r("greynoise", "clean"), r("abuseipdb", "suspicious", .6, reports=30), r("virustotal", "suspicious", .1)], 17, "LOW RISK"),
    ("email en infostealer, EmailRep limpio",
     [r("hudsonrock", "suspicious", 1), r("emailrep", "clean")], 64, "HIGH RISK"),
    ("2 detecciones debiles en VirusTotal", [r("virustotal", "suspicious", .2)], 20, "LOW RISK"),
    ("dominio legitimo con victimas de infostealer, solo opina Hudson Rock",
     [r("hudsonrock", "context"), r("rdap", "context")], None, "INSUFFICIENT DATA"),
    ("dominio legitimo con victimas de infostealer, VirusTotal limpio",
     [r("hudsonrock", "context"), r("virustotal", "clean")], 0, "LOW RISK"),
    ("plataforma legitima que aloja un archivo activo segun URLhaus",
     [r("urlhaus", "suspicious", .5), r("virustotal", "clean"), r("pulsedive", "clean")], 18, "LOW RISK"),
    ("URL exacta activa en URLhaus, VirusTotal limpio",
     [r("urlhaus", "malicious", 1, confirmed=True), r("virustotal", "clean")], 75, "CRITICAL THREAT"),
    ("10 o mas motores de VirusTotal, IPQS y GreyNoise limpios",
     [r("virustotal", "malicious", 1, confirmed=True), r("ipqs", "clean"), r("greynoise", "clean")],
     75, "CRITICAL THREAT"),
    ("6 motores de VirusTotal, IPQS y GreyNoise limpios",
     [r("virustotal", "malicious", .6), r("ipqs", "clean"), r("greynoise", "clean")], 50, "HIGH RISK"),
    ("muchos pulsos de OTX y nada mas", [r("otx", "suspicious", .4)], 40, "SUSPICIOUS"),
    ("fallan todas las fuentes que opinan",
     [fallo("virustotal", "error"), fallo("abuseipdb", "rate_limit"), r("ipinfo", "context")],
     None, "INSUFFICIENT DATA", ["PARTIAL"]),
    ("lista de Feodo vacia y solo contexto",
     [fallo("feodo", "skipped"), r("internetdb", "context")], None, "INSUFFICIENT DATA"),
    ("una fuente no lo conoce y otra agota el tiempo",
     [r("abuseipdb", "unknown"), fallo("virustotal", "timeout")], 0, "NO SIGNALS", ["PARTIAL"]),
    ("hallazgo confirmado con otra fuente caida",
     [r("threatfox", "malicious", .9, confirmed=True), fallo("virustotal", "timeout")],
     90, "CRITICAL THREAT", ["PARTIAL"]),
]

if __name__ == "__main__":
    salida = []
    for nombre, entrada, puntaje, label, *resto in CASOS:
        res = calcular(entrada)
        esperado = {"score": puntaje, "label": label, "tags": resto[0] if resto else []}
        if res != esperado:
            sys.exit(f"FALLA: {nombre}\n  esperado {esperado}\n  obtenido {res}")
        salida.append({"caso": nombre, "entrada": entrada, "esperado": res})
        print(f"{str(res['score']):>5}  {res['label']:<16} {nombre}")
    destino = Path(__file__).with_name("casos_score.json")
    if "--escribir" in sys.argv:
        destino.write_text(json.dumps(salida, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    elif json.loads(destino.read_text(encoding="utf-8")) != salida:
        sys.exit("FALLA: casos_score.json no coincide. Regeneralo con --escribir.")
    print(f"{len(salida)} casos correctos")
