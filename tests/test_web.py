"""Página local. Sin red: las fuentes son ficticias. Se omite si no están instaladas sus dependencias."""
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    from fastapi.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect

    from kuntur.web import servidor
    from kuntur.web.escaneos import PRUEBAS
    from kuntur.web.historial import Historial
except ImportError as e:
    raise unittest.SkipTest(f"faltan dependencias de la página local: {e.name}") from None

from kuntur import config, red
from kuntur.almacen import Almacen
from kuntur.fuentes import FUENTES, Fuente
from kuntur.modelos import Resultado

BASE = "http://127.0.0.1:8080"
CLAVE = "clave-super-secreta-1234"


def falsa(id_, r, **kw):
    def consultar(ctx, ind):
        return r(ctx, ind) if callable(r) else Resultado(**{**r.dict()})
    return Fuente(id_, id_, frozenset({"ipv4", "url"}), consultar, **kw)


class Web(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(d.cleanup)
        entorno = {k: v for k, v in os.environ.items() if k not in config.leer_env(config.PLANTILLA)}
        self.enterContext(mock.patch.dict(os.environ, {**entorno, "XDG_CONFIG_HOME": d.name}, clear=True))
        self.historial = Historial(None)
        self.app = servidor.crear_app(Almacen(None), self.historial)
        self.c = TestClient(self.app, base_url=BASE)
        self.c.headers.update({"Origin": BASE, "X-CSRF-Token": self.c.get("/api/session").json()["csrf"]})

    def fuentes(self, *fs):
        # El catálogo completo sigue presente, pero solo responden las ficticias.
        mudas = {i: Fuente(i, f.nombre, f.tipos) for i, f in FUENTES.items()}
        self.enterContext(mock.patch.dict(FUENTES, mudas | {f.id: f for f in fs}))

    def escanear(self, texto="8.8.8.8", **kw):
        r = self.c.post("/api/scans", json={"text": texto, **kw})
        self.assertEqual(r.status_code, 201, r.text)
        return self.esperar(r.json()["scan_id"])

    def esperar(self, id_):
        limite = time.monotonic() + 10
        while (s := self.c.get(f"/api/scans/{id_}").json())["status"] == "running" or self.app.state.gestor.buscar(
                id_) and not self.app.state.gestor.actual.terminado:
            self.assertLess(time.monotonic(), limite)
            time.sleep(.02)
        return s

    def ws(self, ruta, origen=BASE):
        return self.c.websocket_connect(ruta, headers={"Host": "127.0.0.1:8080", "Origin": origen})

    def eventos(self, ruta):
        vistos = []
        with self.ws(ruta) as ws:
            try:
                while True:
                    vistos.append(ws.receive_json())
            except WebSocketDisconnect:
                return vistos


class Proteccion(Web):
    def test_otra_web_no_puede_usar_la_api(self):
        for host in ("evil.com", "127.0.0.1:9999", "127.0.0.1", "localhost.evil.com:8080"):
            self.assertEqual(self.c.get("/api/session", headers={"Host": host}).status_code, 400)
        self.assertEqual(self.c.get("/api/scans", headers={"Origin": "https://evil.com"}).status_code, 403)
        for cab in ({"X-CSRF-Token": "x"}, {"X-CSRF-Token": "ñ".encode("latin-1")}, {"Origin": "https://evil.com"},
                    {"Origin": "null"}):
            self.assertEqual(self.c.post("/api/scans", json={"text": "8.8.8.8"}, headers=cab).status_code, 403)
        limpio = TestClient(self.app, base_url=BASE)
        self.assertEqual(limpio.delete("/api/history", headers={"X-CSRF-Token": self.app.state.token}).status_code, 403)
        self.assertEqual(limpio.delete("/api/history", headers={"Origin": BASE}).status_code, 403)
        for origen in ("https://evil.com", "null"):
            with self.assertRaises(WebSocketDisconnect), self.ws("/ws/scan/x", origen):
                pass

    def test_encabezados_y_archivos(self):
        r = self.c.get("/")
        self.assertEqual(r.status_code, 200)
        csp = r.headers["content-security-policy"]
        self.assertIn("default-src 'self'", csp)
        self.assertIn("ws://127.0.0.1:8080", csp)
        self.assertNotIn("access-control-allow-origin", r.headers)
        self.assertEqual(self.c.get("/api/scans").headers["cache-control"], "no-store")
        self.assertEqual(self.c.get("/api/nada").json()["error"]["code"], "not_found")
        for ruta in ("/docs", "/openapi.json", "/../servidor.py", "/%2e%2e/servidor.py"):
            self.assertEqual(self.c.get(ruta).status_code, 404)

    def test_solo_escucha_en_este_equipo(self):
        with (mock.patch.object(servidor.uvicorn.Server, "run") as correr,
              mock.patch.object(config, "ruta_datos", return_value=None),
              mock.patch.object(config, "ruta_cache", return_value=None)):
            libre = servidor.socket.socket()
            libre.bind(("127.0.0.1", 0))
            puerto = libre.getsockname()[1]
            self.assertEqual(servidor.servir(puerto, None, navegador=False), 1)
            libre.close()
            self.assertEqual(servidor.servir(puerto, None, navegador=False), 0)
        (enchufe,) = correr.call_args.kwargs["sockets"]
        self.addCleanup(enchufe.close)
        self.assertEqual(enchufe.getsockname(), ("127.0.0.1", puerto))


class Escaneos(Web):
    def test_recorrido_completo(self):
        self.fuentes(falsa("feodo", Resultado("", verdict="malicious", risk=1, confirmed=True, tags=["C2"],
                                              facts={"malware": "<script>alert(1)</script>"})),
                     falsa("ripestat", Resultado("", verdict="context", facts={"asn": ["AS1"]})))
        s = self.escanear("8[.]8[.]8[.]8 | 10.0.0.1")
        self.assertEqual((s["status"], len(s["rejected"])), ("completed", 1))
        (o,) = s["observables"]
        self.assertEqual((o["score"], o["value_defanged"]), (100, "8[.]8[.]8[.]8"))
        self.assertEqual(o["contributions"], [{"module": "feodo", "risk": 1, "weight": 1.0}])
        self.assertEqual({(r["module"], r["target"]) for r in o["relations"]},
                         {("feodo", "<script>alert(1)</script>"), ("ripestat", "AS1")})
        self.assertEqual(len(self.c.get("/api/scans").json()), 1)
        insignias = {m["id"]: m["badge"] for m in self.c.get("/api/modules").json()}
        self.assertEqual((len(insignias), insignias["feodo"]), (31, "OK"))
        for formato in ("json", "md", "html"):
            r = self.c.get(f"/api/scans/{s['id']}/export?format={formato}")
            self.assertEqual(r.status_code, 200)
            self.assertNotIn("8.8.8.8", r.headers["content-disposition"])
            if formato != "json":
                self.assertNotIn("<script>", r.text)
                self.assertNotIn("8.8.8.8", r.text)
        self.assertIn("8.8.8.8", self.c.get(f"/api/scans/{s['id']}/export?format=html&defang=false").text)

    def test_reconectar_no_pierde_ni_repite_eventos(self):
        self.fuentes(falsa("otx", Resultado("", verdict="suspicious", risk=.3)))
        s = self.escanear()
        todos = self.eventos(f"/ws/scan/{s['id']}")
        self.assertEqual([e["seq"] for e in todos], list(range(1, len(todos) + 1)))
        self.assertEqual((todos[0]["type"], todos[-1]["type"]), ("scan_started", "scan_completed"))
        self.assertEqual(self.eventos(f"/ws/scan/{s['id']}?since=3"), todos[3:])

    def test_cancelar_conserva_lo_recibido_y_solo_hay_uno_a_la_vez(self):
        soltar = threading.Event()
        self.addCleanup(soltar.set)
        self.fuentes(falsa("feodo", Resultado("", verdict="unknown")), falsa("otx", lambda c, i: soltar.wait(20)))
        id_ = self.c.post("/api/scans", json={"text": "8.8.8.8"}).json()["scan_id"]
        otro = self.c.post("/api/scans", json={"text": "1.1.1.1"})
        self.assertEqual((otro.status_code, otro.json()["error"]["scan_id"]), (409, id_))
        self.assertEqual(self.c.delete("/api/history").status_code, 409)
        self.assertEqual(self.c.get("/api/session").json()["active_scan"], id_)
        with self.ws(f"/ws/scan/{id_}") as ws:
            while ws.receive_json()["type"] != "module_result":
                pass
            ws.send_text("cancel")
        s = self.esperar(id_)
        self.assertEqual(s["status"], "cancelled")
        estados = {m["module"]: m["status"] for m in s["observables"][0]["modules"]}
        self.assertEqual((estados["feodo"], estados["otx"]), ("ok", "timeout"))

    def test_repetir_una_fuente_ignora_la_cache_y_recalcula(self):
        respuestas = [Resultado("", verdict="unknown"), Resultado("", verdict="suspicious", risk=.4)]
        self.fuentes(falsa("otx", lambda c, i: respuestas.pop(0)), falsa("feodo", Resultado("", verdict="unknown")))
        s = self.escanear()
        self.assertEqual(s["observables"][0]["label"], "NO SIGNALS")
        ruta = f"/api/scans/{s['id']}/modules/otx/retry"
        self.assertEqual(self.c.post(ruta, json={"type": "ipv4", "value": "1.1.1.1"}).status_code, 404)
        self.assertEqual(self.c.post(ruta, json={"type": "ipv4", "value": "8.8.8.8"}).status_code, 200)
        nuevo = self.esperar(s["id"])["observables"][0]
        self.assertEqual((nuevo["score"], len(nuevo["modules"])), (40, len(s["observables"][0]["modules"])))
        self.assertEqual(len(self.c.get("/api/scans").json()), 1)

    def test_comparar(self):
        respuestas = [Resultado("", verdict="unknown"), Resultado("", verdict="suspicious", risk=.4, tags=["X"])]
        self.fuentes(falsa("otx", lambda c, i: respuestas.pop(0)))
        a = self.escanear()
        self.c.delete("/api/cache")
        time.sleep(.01)
        b = self.escanear()
        ver = {"type": "ipv4", "value": "8.8.8.8"}
        self.assertIsNone(self.c.get(f"/api/scans/{a['id']}/diff", params=ver).json()["previous"])
        d = self.c.get(f"/api/scans/{b['id']}/diff", params=ver).json()
        self.assertEqual((d["score"], d["tags_added"], d["verdicts"]),
                         ([0, 40], ["X"], [{"module": "otx", "before": "unknown", "after": "suspicious"}]))

    def test_indicador_interno_o_sensible_no_sale(self):
        llamada = mock.Mock(return_value=Resultado(""))
        self.fuentes(falsa("otx", llamada))
        for texto in ("10.0.0.1", "100.64.0.1", "http://nas.lan/a", "servidor01", ""):
            self.assertEqual(self.c.post("/api/scans", json={"text": texto}).status_code, 422)
        r = self.c.post("/api/scans", json={"text": "https://a.com/?token=1"})
        self.assertEqual((r.status_code, r.json()["error"]["code"]), (409, "sensitive"))
        llamada.assert_not_called()
        self.escanear("https://a.com/?token=1", confirm_sensitive=True)
        llamada.assert_called_once()

    def test_historial(self):
        self.fuentes(falsa("otx", Resultado("", verdict="unknown")))
        s = self.escanear()
        self.assertEqual(self.c.delete(f"/api/scans/{s['id']}").json(), {"deleted": 1})
        self.assertEqual(self.c.get(f"/api/scans/{s['id']}").status_code, 404)
        s = self.escanear()
        self.historial.guardar({**s, "id": "viejo", "created_at": "2020-01-01T00:00:00.000+00:00"})
        self.historial.caducar(30)
        self.assertEqual([x["id"] for x in self.c.get("/api/scans").json()], [s["id"]])


class AjustesYClaves(Web):
    def test_work_no_llama_a_restringidas_ni_al_repetir(self):
        llamada = mock.Mock(return_value=Resultado("", verdict="unknown"))
        self.fuentes(falsa("virustotal", llamada, uso="restricted", clave="VIRUSTOTAL_API_KEY", clave_obligatoria=True))
        self.c.put("/api/keys/VIRUSTOTAL_API_KEY", json={"value": CLAVE})
        s = self.escanear()
        ruta = f"/api/scans/{s['id']}/modules/virustotal/retry"
        cuerpo = {"type": "ipv4", "value": "8.8.8.8"}
        self.assertEqual(self.c.post(ruta, json=cuerpo).json()["error"]["code"], "license")
        self.assertFalse(self.c.post("/api/keys/VIRUSTOTAL_API_KEY/test").json()["ok"])
        # Cambiar a personal no libera un indicador que se consultó como trabajo.
        self.c.patch("/api/settings", json={"usage_profile": "personal"})
        self.assertEqual(self.c.post(ruta, json=cuerpo).json()["error"]["code"], "license")
        llamada.assert_not_called()
        self.escanear()
        self.assertEqual(llamada.call_count, 1)
        self.c.patch("/api/settings", json={"usage_profile": "work"})
        self.c.patch("/api/modules/virustotal", json={"licensed": True})
        self.assertEqual(config.cargar().licencias, {"virustotal"})
        self.assertEqual(self.c.post(ruta, json=cuerpo).status_code, 200)
        self.esperar(s["id"])
        self.assertEqual(llamada.call_count, 2)

    def test_ninguna_respuesta_contiene_la_clave(self):
        self.fuentes(falsa("otx", lambda c, i: 1 / 0, clave="OTX_API_KEY"))
        textos = [self.c.put("/api/keys/OTX_API_KEY", json={"value": CLAVE}).text]
        s = self.escanear()
        textos += [self.c.get(r).text for r in (
            "/api/settings", "/api/modules", "/api/scans", f"/api/scans/{s['id']}",
            f"/api/scans/{s['id']}/export?format=json", f"/api/scans/{s['id']}/export?format=html")]
        textos += [json.dumps(self.eventos(f"/ws/scan/{s['id']}")),
                   self.c.put("/api/keys/OTX_API_KEY", json={"value": CLAVE + "\nX=1"}).text]
        self.assertNotIn(CLAVE, "".join(textos))
        self.assertIn('"last4":"1234"', textos[0].replace(" ", ""))
        # La terminal usa la misma clave, y sobrevive a un reinicio.
        self.assertEqual(config.cargar().claves, {"OTX_API_KEY": CLAVE})
        if os.name == "posix":
            self.assertEqual(config.ruta_config().stat().st_mode & 0o777, 0o600)
        self.c.delete("/api/keys/OTX_API_KEY")
        self.assertEqual(config.cargar().claves, {})

    def test_escribir_ajustes_conserva_el_archivo(self):
        config.crear_plantilla()
        ruta = config.ruta_config()
        ruta.write_text("# mío\nOTX_API_KEY=viejo\nexport OTX_API_KEY = otro\nX=1\n", encoding="utf-8")
        config.actualizar({"OTX_API_KEY": "nuevo", "USAGE_PROFILE": "personal"})
        self.assertEqual(ruta.read_text(encoding="utf-8"), "# mío\nOTX_API_KEY=nuevo\nX=1\nUSAGE_PROFILE=personal\n")
        for malo in ("a\nUSAGE_PROFILE=personal", "con espacio", '"x"'):
            with self.assertRaises(config.ErrorConfig):
                config.actualizar({"OTX_API_KEY": malo})
        with mock.patch.dict(os.environ, OTX_API_KEY="del-entorno"):
            r = self.c.put("/api/keys/OTX_API_KEY", json={"value": CLAVE})
            self.assertEqual(r.json()["error"]["code"], "environment")

    def test_dominios_internos_y_fuentes_apagadas(self):
        self.fuentes(falsa("otx", Resultado("")))
        self.assertEqual(self.c.patch("/api/settings", json={"internal_domains": ["miempresa.com"]}).status_code, 200)
        r = self.c.post("/api/classify", json={"text": "x.miempresa.com"}).json()
        self.assertEqual((len(r["observables"]), len(r["rejected"])), (0, 1))
        for malo in ({"internal_domains": ["a b"]}, {"base_s": 0}, {"otro": 1}):
            self.assertEqual(self.c.patch("/api/settings", json=malo).status_code, 422)
        self.c.patch("/api/modules/otx", json={"enabled": False})
        self.assertEqual({m["id"]: m["badge"] for m in self.c.get("/api/modules").json()}["otx"], "OFF")
        s = self.escanear()
        self.assertEqual({m["module"]: m["error_code"] for m in s["observables"][0]["modules"]}["otx"], "disabled")
        self.c.patch("/api/modules", json={"enabled": True})
        self.assertNotIn("OFF", {m["badge"] for m in self.c.get("/api/modules").json()})

    def test_catalogo_completo(self):
        self.assertEqual({m["id"] for m in self.c.get("/api/modules").json()}, set(FUENTES))
        self.assertEqual(set(PRUEBAS), set(config.nombres_de_claves()))
        for nombre, (modulo, _) in PRUEBAS.items():
            self.assertEqual(FUENTES[modulo].clave, nombre)
        with mock.patch.object(red, "pedir") as pedir:
            for ruta in ("/api/modules", "/api/settings", "/api/cache/stats", "/api/scans", "/"):
                self.assertEqual(self.c.get(ruta).status_code, 200)
        pedir.assert_not_called()


class Instalado(unittest.TestCase):
    def test_la_pagina_no_pide_nada_a_otros_sitios(self):
        html = (Path(servidor.ESTATICO) / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("//", html.replace("KUNTUR //", ""))


if __name__ == "__main__":
    unittest.main()
