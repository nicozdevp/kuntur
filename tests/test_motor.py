import dataclasses
import io
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
from pathlib import Path
from unittest import mock

from kuntur import cli, config, motor, red, salida
from kuntur.almacen import Almacen
from kuntur.clasificador import clasificar
from kuntur.config import Config
from kuntur.fuentes import FUENTES, Fuente
from kuntur.modelos import Indicador, Resultado
from kuntur.motor import Informe, investigar
from kuntur.red import ErrorFuente

IP4 = clasificar("8.8.8.8")


def falsa(id_, r, **kw):
    """Reemplaza una fuente. `r` es un Resultado, una excepción o una función."""
    def consultar(ctx, ind):
        if callable(r):
            return r(ctx, ind)
        if isinstance(r, Exception):
            raise r
        return dataclasses.replace(r)
    return Fuente(id_, id_, frozenset({"ipv4"}), consultar, **kw)


def con_fuentes(*fs):
    return mock.patch.dict(FUENTES, {f.id: f for f in fs}, clear=True)


def por_id(informe):
    return {r.module: r for r in informe.resultados}


class Motor(unittest.TestCase):
    def test_un_fallo_no_afecta_a_las_demas_ni_filtra_la_clave(self):
        with con_fuentes(falsa("feodo", Resultado("", verdict="malicious", risk=1, confirmed=True)),
                         falsa("otx", RuntimeError("https://x/?key=SECRETO")),
                         falsa("ipqs", ErrorFuente("cuota_agotada", "rate_limit"))):
            (inf,), _ = investigar([IP4], Config(), Almacen(None))
        r = por_id(inf)
        self.assertEqual([r[x].status for x in ("feodo", "otx", "ipqs")], ["ok", "error", "rate_limit"])
        self.assertEqual((inf.puntaje()["score"], inf.puntaje()["tags"]), (100, ["PARTIAL"]))
        self.assertNotIn("SECRETO", salida.a_json([inf], [], Config()))

    def test_work_no_llama_a_fuentes_restringidas_ni_usa_su_cache(self):
        restringidas = {f.id for f in FUENTES.values() if f.uso == "restricted"}
        self.assertEqual(len(restringidas), 11)
        llamada = mock.Mock(return_value=Resultado("", verdict="clean"))
        cfg, almacen = Config(claves={"K": "x"}), Almacen(None)
        with con_fuentes(falsa("virustotal", llamada, uso="restricted", clave="K")):
            investigar([IP4], Config(perfil="personal"), almacen)
            self.assertEqual(llamada.call_count, 1)
            for solo in (None, frozenset({"virustotal"})):
                (inf,), _ = investigar([IP4], cfg, almacen, solo=solo)
                self.assertEqual(inf.resultados[0].error_code, "license")
            self.assertEqual(llamada.call_count, 1)
            investigar([IP4], Config(licencias=frozenset({"virustotal"})), almacen, usar_cache=False)
            self.assertEqual(llamada.call_count, 2)

    def test_segunda_etapa_solo_tras_una_senal(self):
        for verdict, espera in (("unknown", "skipped"), ("suspicious", "ok")):
            with con_fuentes(falsa("otx", Resultado("", verdict=verdict, risk=.3)),
                             falsa("greynoise", Resultado("", verdict="clean"), tras_senal=True)):
                (inf,), _ = investigar([IP4], Config(), Almacen(None))
            self.assertEqual(por_id(inf)["greynoise"].status, espera)

    def test_cache(self):
        llamada = mock.Mock(return_value=Resultado("", verdict="clean"))
        almacen = Almacen(None)
        with con_fuentes(falsa("otx", llamada)):
            investigar([IP4], Config(), almacen)
            (inf,), _ = investigar([IP4], Config(), almacen)
            self.assertTrue(inf.resultados[0].from_cache)
            investigar([IP4], Config(), almacen, usar_cache=False)
        self.assertEqual(llamada.call_count, 2)

    def test_tiempo_agotado(self):
        soltar = threading.Event()
        self.addCleanup(soltar.set)
        with con_fuentes(falsa("otx", lambda c, i: soltar.wait(20)), falsa("feodo", Resultado(""))):
            (inf,), _ = investigar([IP4], Config(), Almacen(None), tiempo=0.5)
        self.assertEqual([por_id(inf)[x].status for x in ("feodo", "otx")], ["ok", "timeout"])

    def test_ctrl_c_conserva_lo_recibido(self):
        def interrumpir(*_):
            raise KeyboardInterrupt
        soltar = threading.Event()
        self.addCleanup(soltar.set)
        with con_fuentes(falsa("feodo", Resultado("")), falsa("otx", lambda c, i: soltar.wait(20))):
            (inf,), interrumpido = investigar([IP4], Config(), Almacen(None), avance=interrumpir)
        self.assertTrue(interrumpido)
        self.assertEqual([por_id(inf)[x].error_code for x in ("feodo", "otx")], [None, "cancelado"])

    def test_estimacion_virustotal(self):
        ips = [Indicador("ipv4", f"8.8.8.{n}") for n in range(10)]
        cfg = Config(perfil="personal", claves={"VIRUSTOTAL_API_KEY": "x"})
        self.assertEqual(motor.estimar(ips, [FUENTES["virustotal"]], cfg), 180)


class Cuotas(unittest.TestCase):
    def test_nunca_mas_de_4_por_minuto(self):
        reloj, salidas = [1000.0], []
        almacen = Almacen(None)
        with mock.patch("kuntur.almacen.time.time", side_effect=lambda: reloj[0]):
            while len(salidas) < 10:
                if espera := almacen.reservar("vt", ((4, 60), (500, 86400))):
                    reloj[0] += espera
                else:
                    salidas.append(reloj[0])
                    reloj[0] += 1
        self.assertTrue(all(b - a > 60 for a, b in zip(salidas, salidas[4:], strict=False)))
        self.assertLess(salidas[-1] - salidas[0], 180)

    def test_la_cuota_sobrevive_al_reinicio_y_al_borrado(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / "k" / "k.db"
            a = Almacen(ruta)
            self.assertEqual(a.reservar("x", ((1, 86400),)), 0)
            a.borrar_cache()
            self.assertGreater(Almacen(ruta).reservar("x", ((1, 86400),)), 86000)
            self.assertEqual(ruta.stat().st_mode & 0o777, 0o600)


class Respuesta(io.BytesIO):
    def __init__(self, estado, cuerpo=b"{}", cab=None):
        super().__init__(cuerpo)
        self.status, self.headers = estado, cab or {}


class Red(unittest.TestCase):
    HOSTS = frozenset({"api.ejemplo.com"})

    def pedir(self, *respuestas, url="https://api.ejemplo.com/x", **kw):
        with (mock.patch.object(red, "_abridor") as ab, mock.patch.object(red.time, "sleep")):
            ab.return_value.open.side_effect = respuestas
            try:
                return red.pedir(url, self.HOSTS, **kw), ab.return_value.open.call_count
            except ErrorFuente as e:
                return (e.codigo, e.status), ab.return_value.open.call_count

    def test_estados(self):
        casos = {401: ("acceso_denegado", "error"), 429: ("cuota_agotada", "rate_limit"),
                 302: ("redireccion_rechazada", "error"), 404: ("http_404", "error"),
                 500: ("http_500", "error")}
        for estado, esperado in casos.items():
            self.assertEqual(self.pedir(Respuesta(estado)), (esperado, 1))
        self.assertEqual(self.pedir(Respuesta(404), vacios=(404,)), (None, 1))
        self.assertEqual(self.pedir(Respuesta(200, b"<html>"))[0][0], "respuesta_no_valida")

    def test_reintenta_solo_lo_temporal(self):
        self.assertEqual(self.pedir(Respuesta(503), OSError(), Respuesta(200, b"[1]")), ([1], 3))
        self.assertEqual(self.pedir(*[Respuesta(502) for _ in range(3)]), (("http_502", "error"), 3))
        self.assertEqual(self.pedir(TimeoutError()), (("timeout", "timeout"), 1))

    def test_hosts_https_y_tamano(self):
        for url in ("http://api.ejemplo.com/", "https://otro.com/", "https://api.ejemplo.com@otro.com/"):
            self.assertEqual(self.pedir(url=url), (("host_no_permitido", "error"), 0))
        with mock.patch.object(red, "MAX_BYTES", 10):
            self.assertEqual(self.pedir(Respuesta(200, b"1" * 50))[0][0], "respuesta_demasiado_grande")

    def test_no_sigue_redirecciones(self):
        manejador = red._SinRedireccion()
        manejador.parent = mock.Mock()
        cab = Message()
        cab["Location"] = "https://otro.com/"
        peticion = red.urllib.request.Request("https://api.ejemplo.com/")
        self.assertIsNone(manejador.http_error_302(peticion, io.BytesIO(), 302, "", cab))
        manejador.parent.open.assert_not_called()
        self.assertTrue(issubclass(urllib.error.HTTPError, OSError))


class Salida(unittest.TestCase):
    def informe(self, texto):
        return Informe(IP4, [Resultado("otx", verdict="suspicious", risk=.3, summary=texto, tags=[texto])])

    def test_no_pasan_secuencias_de_control(self):
        texto = salida.Pantalla(color=False).informe(self.informe("a\x1b]0;x\x07b\x9b31mc\u202ed\nRISK 0"))
        self.assertFalse(set("\x1b\x07\x9b\u202e") & set(texto))

    def test_markdown_escapa(self):
        md = salida.a_markdown([self.informe("<script>x</script> [a](https://e.com) | z")], Config(),
                               salida.Pantalla(False))
        for malo in ("<script>", "[a](", "https://", " | z", "8.8.8.8"):
            self.assertNotIn(malo, md)


class Cli(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        limpio = {"PATH": os.environ["PATH"], "HOME": d.name, "XDG_CONFIG_HOME": d.name + "/c",
                  "XDG_CACHE_HOME": d.name + "/k"}
        self.enterContext(mock.patch.dict(os.environ, limpio, clear=True))

    def correr(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            codigo = cli.main(list(args))
        return codigo, out.getvalue(), err.getvalue()

    def test_json_y_exportacion(self):
        informe = self.dir / "i.md"
        with con_fuentes(falsa("otx", Resultado("", verdict="suspicious", risk=.4))):
            codigo, out, err = self.correr("8.8.8.8", "10.0.0.1", "--json", "-o", str(informe))
        d = json.loads(out)
        self.assertEqual((codigo, d["observables"][0]["score"], len(d["rejected"])), (0, 40, 1))
        self.assertIn("no pública", err)
        self.assertIn("8[.]8[.]8[.]8", informe.read_text())
        self.assertEqual(informe.stat().st_mode & 0o777, 0o600)

    def test_interno_no_genera_llamadas(self):
        with mock.patch.object(red, "pedir") as pedir:
            for x in ("10.0.0.1", "100.64.0.1", "dc01.empresa.local", "http://nas.lan/a", "servidor01"):
                self.assertEqual(self.correr(x)[0], 2)
        pedir.assert_not_called()

    def test_url_sensible_no_sale_sin_confirmar(self):
        llamada = mock.Mock(return_value=Resultado(""))
        f = dataclasses.replace(falsa("otx", llamada), tipos=frozenset({"url"}))
        with con_fuentes(f), mock.patch("sys.stdin", io.StringIO()):
            self.assertEqual(self.correr("https://a.com/?token=1")[0], 2)
            llamada.assert_not_called()
            self.assertEqual(self.correr("https://a.com/?token=1", "--si")[0], 0)
            llamada.assert_called_once()

    def test_configuracion(self):
        self.assertEqual(self.correr("--configurar")[0], 0)
        ruta = config.ruta_config()
        self.assertEqual(ruta.stat().st_mode & 0o777, 0o600)
        ruta.write_text('USAGE_PROFILE=personal\nOTX_API_KEY="abc"\nKUNTUR_INTERNAL_DOMAINS=miempresa.com\n')
        self.correr("--configurar")
        cfg = config.cargar()
        self.assertEqual((cfg.perfil, cfg.claves), ("personal", {"OTX_API_KEY": "abc"}))
        self.assertNotIn("abc", repr(cfg))
        self.assertEqual(self.correr("x.miempresa.com")[0], 2)
        self.assertEqual(config.cargar("work").perfil, "work")
        ruta.chmod(0o644)
        self.assertTrue(config.cargar().avisos)
        # Las claves disponibles y el ejemplo del repositorio no se desincronizan.
        ejemplo = (Path(__file__).parents[1] / ".env.example").read_text(encoding="utf-8")
        self.assertEqual(ejemplo, config.PLANTILLA)

    def test_errores_de_uso(self):
        self.assertEqual(self.correr("8.8.8.8", "--solo", "nada")[0], 2)
        self.assertEqual(self.correr("8.8.8.8", "-o", "x.txt")[0], 2)
        self.assertEqual(self.correr("-f", str(self.dir / "no-existe"))[0], 1)

    def test_consola(self):
        ordenes = ["", "ayuda", "fuentes", "guardar x.md", "perfil personal", "8.8.8.8",
                   f"guardar {self.dir}/s.json", "salir"]
        inicio = time.monotonic()
        with (con_fuentes(falsa("otx", Resultado("", verdict="clean"), uso="restricted")),
              mock.patch("builtins.input", side_effect=ordenes), mock.patch("sys.stdin") as entrada):
            entrada.isatty.return_value = True
            codigo, out, _ = self.correr()
        self.assertEqual(codigo, 0)
        self.assertIn("RISK 0/100", out)
        self.assertTrue((self.dir / "s.json").exists())
        self.assertLess(time.monotonic() - inicio, 5)
