import json
import unittest
from pathlib import Path

from kuntur.clasificador import Invalido, clasificar, clasificar_todos, defang, motivo_rechazo, refang, separar

REF = Path(__file__).parents[1] / "docs" / "referencia"


class Filtro(unittest.TestCase):
    def test_casos_de_referencia(self):
        for c in json.loads((REF / "casos_filtro.json").read_text(encoding="utf-8")):
            with self.subTest(c["host"]):
                self.assertEqual(motivo_rechazo(c["host"]), c["esperado"])


class Clasificar(unittest.TestCase):
    def test_tipos(self):
        casos = {
            "8.8.8.8": ("ipv4", "8.8.8.8", None),
            "8[.]8[.]8[.]8:53": ("ipv4", "8.8.8.8", 53),
            "2606:4700:4700::1111": ("ipv6", "2606:4700:4700::1111", None),
            "[2606:4700:4700::1111]:443": ("ipv6", "2606:4700:4700::1111", 443),
            "::ffff:8.8.8.8": ("ipv4", "8.8.8.8", None),
            "Example[.]COM": ("domain", "example.com", None),
            "example.com:8443": ("domain", "example.com", 8443),
            "bücher.com": ("domain", "xn--bcher-kva.com", None),
            "hxxps://Evil[.]com/A?b=C#frag": ("url", "https://evil.com/A?b=C", None),
            "hxxp[://]8.8.8.8:80/x": ("url", "http://8.8.8.8:80/x", None),
            "persona[@]example[.]com": ("email", "persona@example.com", None),
            "@john.smith": ("username", "john.smith", None),
            "0x" + "aB" * 20: ("crypto_address", "0x" + "aB" * 20, None),
            "AB" * 20: ("hash", "ab" * 20, None),
            "d" * 32: ("hash", "d" * 32, None),
            "e" * 64: ("hash", "e" * 64, None),
            "+56912345678": ("phone", "+56912345678", None),
        }
        for entrada, esperado in casos.items():
            with self.subTest(entrada):
                i = clasificar(entrada)
                self.assertEqual((i.tipo, i.valor, i.puerto), esperado)

    def test_internos_y_no_validos(self):
        for e in ("10.0.0.1", "10.0.0.1:80", "100.64.1.1", "[::1]:80", "servidor01", "srv.empresa.intra",
                  "dc01.empresa.local", "http://10.0.0.5/a", "http://2130706433/", "http://0x7f.1/",
                  "http://127.1/", "http://servidor01/", "http://[::ffff:10.0.0.1]/", "a@nas.lan",
                  "https://u:p@192.168.1.1/", "http://evil.com:99999/", "ftp://evil.com/", "evil.com/ruta",
                  "@-rf", "@--help", "8.8.8.8:0", "a@b@c.com", "", "http://", "2001:4860::1%eth0"):
            with self.subTest(e), self.assertRaises(Invalido):
                clasificar(e)

    def test_dominios_internos_propios(self):
        with self.assertRaises(Invalido):
            clasificar("intranet.miempresa.com", ("miempresa.com",))
        self.assertEqual(clasificar("otramiempresa.com", ("miempresa.com",)).tipo, "domain")

    def test_url_sensible(self):
        for u in ("https://a.com/?token=1", "https://u:p@a.com/", "https://a.com/?x=juan@b.com",
                  "https://a.com/?session_id=9"):
            self.assertIsNotNone(clasificar(u).sensible, u)
        self.assertIsNone(clasificar("https://a.com/?id=1").sensible)

    def test_defang_reversible(self):
        for v in ("8.8.8.8", "2606:4700:4700::1111", "example.com", "https://a.example.com:8443/x.php?a=1.2",
                  "a.b@example.com", "+56912345678", "f" * 64, "https://[2606:4700:4700::1111]/a"):
            with self.subTest(v):
                i = clasificar(v)
                d = defang(i.valor, i.tipo)
                self.assertEqual(refang(d), i.valor)
                self.assertEqual(clasificar(d), i)

    def test_varios(self):
        self.assertEqual(separar("a|b c\n\n# comentario\nd"), ["a", "b", "c", "d"])
        validos, malos = clasificar_todos(["8.8.8.8", "8[.]8.8.8", "10.0.0.1"])
        self.assertEqual((len(validos), len(malos)), (1, 1))
        validos, malos = clasificar_todos([f"8.8.8.{n}" for n in range(12)])
        self.assertEqual((len(validos), len(malos)), (10, 2))


if __name__ == "__main__":
    unittest.main()
