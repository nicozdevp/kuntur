"""Ningún test sale a internet: la red se reemplaza y cada respuesta es ficticia."""
import os
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from kuntur import fuentes, red
from kuntur.almacen import Almacen
from kuntur.clasificador import clasificar
from kuntur.fuentes import FUENTES, Contexto
from kuntur.red import ErrorFuente

SHA, MD5 = "a" * 64, "b" * 32
AHORA = int(time.time())


def vt(malos, fecha=AHORA):
    return {"data": {"attributes": {"last_analysis_date": fecha, "last_analysis_stats": {
        "malicious": malos, "suspicious": 0, "harmless": 60, "undetected": 10, "timeout": 0}}}}


# (fuente, indicador, respuesta, verdict, riesgo, confirmado). None = la fuente respondió 404.
CASOS = [
    ("ripestat", "8.8.8.8", {"data": {"asns": ["15169"], "prefix": "8.8.8.0/24"}}, "context", 0, False),
    ("ipinfo", "8.8.8.8", {"ip": "8.8.8.8", "org": "AS16509 Amazon", "city": "X"}, "context", 0, False),
    ("internetdb", "8.8.8.8", {"ports": [53], "vulns": []}, "context", 0, False),
    ("internetdb", "8.8.8.8", None, "context", 0, False),
    ("feodo", "8.8.8.8", [{"ip_address": "8.8.8.8", "malware": "X"}], "malicious", 1, True),
    ("feodo", "8.8.8.8", [{"ip_address": "8.8.8.80"}], "unknown", 0, False),
    ("abuseipdb", "8.8.8.8", {"data": {"abuseConfidenceScore": 80, "totalReports": 9}}, "malicious", .8, False),
    ("abuseipdb", "8.8.8.8", {"data": {"abuseConfidenceScore": 10, "totalReports": 1}}, "suspicious", .1, False),
    ("abuseipdb", "8.8.8.8", {"data": {"abuseConfidenceScore": 0, "totalReports": 0}}, "unknown", 0, False),
    ("greynoise", "8.8.8.8", {"noise": False, "riot": True, "classification": "benign"}, "clean", 0, False),
    ("greynoise", "8.8.8.8", {"noise": True, "riot": False, "classification": "malicious"}, "malicious", 1, False),
    ("greynoise", "8.8.8.8", None, "unknown", 0, False),
    ("ipqs", "8.8.8.8", {"success": True, "fraud_score": 90}, "malicious", .9, False),
    ("ipqs", "8.8.8.8", {"success": True, "fraud_score": 20}, "clean", 0, False),
    ("crtsh", "example.com", [{"name_value": "a.example.com\nexample.com"}], "context", 0, False),
    ("crtsh", "example.com", [], "context", 0, False),
    ("wayback", "example.com", [["timestamp"], ["20020120142510"]], "context", 0, False),
    ("wayback", "example.com", [], "context", 0, False),
    ("urlscan", "example.com", {"results": [{"page": {"domain": "example.com"},
                                             "verdicts": {"malicious": True}}]}, "malicious", .8, False),
    ("urlscan", "example.com", {"results": [{"page": {"domain": "otro.example.com"},
                                             "verdicts": {"malicious": True}}]}, "unknown", 0, False),
    ("urlhaus", "http://example.com/a", {"query_status": "ok", "url_status": "online"}, "malicious", 1, True),
    ("urlhaus", "http://example.com/a", {"query_status": "ok", "url_status": "offline"}, "malicious", .7, False),
    ("urlhaus", "example.com", {"query_status": "ok", "urls": [{}]}, "suspicious", .5, False),
    ("urlhaus", SHA, {"query_status": "ok"}, "malicious", 1, False),
    ("urlhaus", "example.com", {"query_status": "no_results"}, "unknown", 0, False),
    ("malwarebazaar", SHA, {"query_status": "ok", "data": [{"signature": "X"}]}, "malicious", 1, True),
    ("malwarebazaar", MD5, {"query_status": "hash_not_found"}, "unknown", 0, False),
    ("threatfox", "8.8.8.8", {"query_status": "ok", "data": [
        {"ioc": "8.8.8.8:443", "confidence_level": 90}]}, "malicious", .9, True),
    ("threatfox", "8.8.8.8", {"query_status": "ok", "data": [
        {"ioc": "8.8.8.80:443", "confidence_level": 90}]}, "unknown", 0, False),
    ("threatfox", "example.com", {"query_status": "ok", "data": [
        {"ioc": "example.com", "confidence_level": 50}]}, "malicious", .5, False),
    ("threatfox", "example.com", {"query_status": "no_result", "data": ""}, "unknown", 0, False),
    ("virustotal", SHA, vt(12), "malicious", 1, True),
    ("virustotal", SHA, vt(6), "malicious", .6, False),
    ("virustotal", "http://example.com/a", vt(2), "suspicious", .2, False),
    ("virustotal", "example.com", vt(0), "clean", 0, False),
    ("virustotal", "example.com", vt(0, 1_600_000_000), "unknown", 0, False),
    ("virustotal", "example.com", None, "unknown", 0, False),
    ("otx", "example.com", {"pulse_info": {"count": 50}}, "suspicious", .4, False),
    ("otx", "example.com", {"pulse_info": {"count": 0}}, "unknown", 0, False),
    ("pulsedive", "example.com", {"risk": "high"}, "malicious", .75, False),
    ("pulsedive", "example.com", {"risk": "none"}, "clean", 0, False),
    ("pulsedive", "example.com", {"risk": "unknown"}, "unknown", 0, False),
    ("hudsonrock", "a@example.com", {"stealers": [{"date_compromised": "2026-01-01"}]}, "suspicious", 1, False),
    ("hudsonrock", "a@example.com", {"stealers": []}, "unknown", 0, False),
    ("hudsonrock", "example.com", {"employees": 3, "users": 90}, "context", 0, False),
    ("hudsonrock", "@persona", {"stealers": [{}]}, "context", 0, False),
    ("xposedornot", "a@example.com", {"breaches": [["X", "Y"]]}, "context", 0, False),
    ("xposedornot", "a@example.com", None, "context", 0, False),
    ("github", "@persona", {"created_at": "2020-01-01T00:00:00Z"}, "context", 0, False),
    ("github", "@persona", None, "context", 0, False),
    ("etherscan", "0x" + "a" * 40, {"status": "1", "result": "1000000000000000000"}, "context", 0, False),
]


class Base(unittest.TestCase):
    def ctx(self, id_):
        return Contexto(FUENTES[id_], "CLAVE", Almacen(None), threading.Event())

    def correr(self, id_, valor, respuesta):
        with mock.patch.object(red, "pedir", return_value=respuesta) as pedir:
            return FUENTES[id_].consultar(self.ctx(id_), clasificar(valor)), pedir


class Veredictos(Base):
    def test_casos(self):
        for id_, valor, respuesta, verdict, riesgo, confirmado in CASOS:
            with self.subTest(id_, valor=valor, verdict=verdict):
                r, pedir = self.correr(id_, valor, respuesta)
                self.assertEqual((r.status, r.verdict, r.risk, r.confirmed),
                                 ("ok", verdict, riesgo, confirmado))
                self.assertNotIn("CLAVE", str(r.dict()))

    def test_todas_las_fuentes_http_tienen_casos(self):
        activas = {f.id for f in FUENTES.values() if f.consultar} - {"rdap", "sherlock"}
        self.assertEqual(activas, {c[0] for c in CASOS})
        self.assertEqual(len(FUENTES), 31)

    def test_respuesta_malformada_es_error(self):
        vistos = set()
        for id_, valor, *_ in CASOS:
            if id_ in vistos:
                continue
            vistos.add(id_)
            for basura in ({}, {"error": "x"}, "texto", 7, [1]):
                with self.subTest(id_, basura=basura), self.assertRaises(ErrorFuente):
                    self.correr(id_, valor, basura)

    def test_crtsh_solo_lista_nombres_del_dominio(self):
        r, _ = self.correr("crtsh", "example.com", [{"name_value": "a.example.com\nu@example.com\nx.miexample.com"}])
        self.assertEqual(r.facts["names"], ["a.example.com"])

    def test_hudsonrock_consulta_sin_www(self):
        _, pedir = self.correr("hudsonrock", "www.example.com", {"employees": 0, "users": 0})
        self.assertEqual(pedir.call_args.kwargs["params"], {"domain": "example.com"})

    def test_feodo_vacio_no_opina(self):
        r, _ = self.correr("feodo", "8.8.8.8", [])
        self.assertEqual((r.status, r.error_code), ("skipped", "empty_dataset"))


class Rdap(Base):
    def test_sube_al_dominio_registrado_y_marca_nuevo(self):
        creado = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(AHORA - 5 * 86400))
        datos = {"events": [{"eventAction": "registration", "eventDate": creado}],
                 "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "R Inc"]]]}]}

        def pedir(url, hosts, **kw):
            if "iana" in url:
                return {"services": [[["com"], ["https://rdap.ejemplo.com/v1/"]]]}
            self.assertEqual(hosts, {"rdap.ejemplo.com"})
            return datos if url.endswith("/domain/example.com") else None

        with mock.patch.object(red, "pedir", side_effect=pedir):
            r = FUENTES["rdap"].consultar(self.ctx("rdap"), clasificar("www.example.com"))
        self.assertEqual(r.facts["domain"], "example.com")
        self.assertEqual(r.facts["registrar"], "R Inc")
        self.assertEqual(r.tags, ["NEWLY REGISTERED"])

    def test_sin_rdap_usa_whois(self):
        respuestas = {"whois.iana.org": "whois: whois.nic.cl\n",
                      "whois.nic.cl": "Domain name: x.cl\nRegistrar name: NIC Chile\n"
                                      "Creation date: 2001-02-03 10:00:00 CLST\n"}
        with (mock.patch.object(red, "pedir", return_value={"services": []}),
              mock.patch.object(fuentes, "_whois", side_effect=lambda s, q: respuestas[s])):
            r = FUENTES["rdap"].consultar(self.ctx("rdap"), clasificar("x.cl"))
        self.assertEqual((r.facts["registrar"], r.facts["created"][:10]), ("NIC Chile", "2001-02-03"))


class Sherlock(Base):
    def programa(self, cuerpo):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        p = Path(d.name) / "sherlock"
        p.write_text("#!/bin/sh\n" + cuerpo)
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
        self.enterContext(mock.patch.dict(os.environ, PATH=f"{d.name}:{os.environ['PATH']}"))

    def test_lee_las_cuentas(self):
        self.programa('echo "[*] Checking username $6 on:"; echo "[+] GitLab: https://gitlab.com/$6"\n')
        r = FUENTES["sherlock"].consultar(self.ctx("sherlock"), clasificar("@persona"))
        self.assertEqual(r.facts["accounts"], {"GitLab": "https://gitlab.com/persona"})

    def test_cancelar_termina_el_proceso(self):
        self.programa("exec sleep 30\n")
        ctx = self.ctx("sherlock")
        ctx.cancelado.set()
        inicio = time.monotonic()
        with self.assertRaises(ErrorFuente):
            FUENTES["sherlock"].consultar(ctx, clasificar("@persona"))
        self.assertLess(time.monotonic() - inicio, 5)

    def test_sin_instalar(self):
        with mock.patch("shutil.which", return_value=None):
            r = FUENTES["sherlock"].consultar(self.ctx("sherlock"), clasificar("@persona"))
        self.assertEqual(r.status, "not_installed")
