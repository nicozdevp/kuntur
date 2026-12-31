import json
import unittest
from pathlib import Path

from kuntur.puntaje import calcular

REF = Path(__file__).parents[1] / "docs" / "referencia"


class Puntaje(unittest.TestCase):
    def test_casos_de_referencia(self):
        casos = json.loads((REF / "casos_score.json").read_text(encoding="utf-8"))
        self.assertGreater(len(casos), 15)
        for c in casos:
            with self.subTest(c["caso"]):
                res = calcular(c["entrada"])
                res.pop("why")
                self.assertEqual(res, c["esperado"])
