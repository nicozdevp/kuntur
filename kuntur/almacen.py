"""Caché y cuotas en SQLite. Las cuotas se guardan porque cada consulta es un proceso nuevo."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

TTL = 6 * 3600


class Almacen:
    def __init__(self, ruta: Path | None):
        if ruta is None:
            destino = ":memory:"
        else:
            ruta.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.close(os.open(ruta, os.O_CREAT | os.O_RDWR, 0o600))
            destino = str(ruta)
        self._candado = threading.Lock()
        self._db = sqlite3.connect(destino, check_same_thread=False, timeout=10, isolation_level=None)
        self._db.executescript(
            "CREATE TABLE IF NOT EXISTS cache(clave TEXT PRIMARY KEY, dato TEXT, expira REAL);"
            "CREATE TABLE IF NOT EXISTS llamadas(proveedor TEXT, ts REAL);"
            "CREATE INDEX IF NOT EXISTS i_llamadas ON llamadas(proveedor, ts);")
        ahora = time.time()
        self._db.execute("DELETE FROM cache WHERE expira < ?", (ahora,))
        self._db.execute("DELETE FROM llamadas WHERE ts < ?", (ahora - 31 * 86400,))

    def leer(self, clave: str) -> Any | None:
        with self._candado:
            fila = self._db.execute("SELECT dato FROM cache WHERE clave=? AND expira>?",
                                    (clave, time.time())).fetchone()
        return json.loads(fila[0]) if fila else None

    def guardar(self, clave: str, dato: Any, ttl: int = TTL) -> None:
        with self._candado:
            self._db.execute("INSERT OR REPLACE INTO cache VALUES(?,?,?)",
                             (clave, json.dumps(dato), time.time() + ttl))

    def reservar(self, proveedor: str, limites: tuple[tuple[int, int], ...]) -> float:
        """Reserva una llamada. Devuelve 0 si puede salir, o los segundos que faltan.

        Ventana deslizante: nunca hay más de N llamadas en ningún tramo de V segundos.
        """
        with self._candado:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                ahora, espera = time.time(), 0.0
                for cantidad, ventana in limites:
                    fila = self._db.execute(
                        "SELECT ts FROM llamadas WHERE proveedor=? AND ts>? "
                        "ORDER BY ts DESC LIMIT 1 OFFSET ?",
                        (proveedor, ahora - ventana, cantidad - 1)).fetchone()
                    if fila:
                        espera = max(espera, fila[0] + ventana - ahora + 0.01)
                if not espera:
                    self._db.execute("INSERT INTO llamadas VALUES(?,?)", (proveedor, ahora))
                return espera
            finally:
                self._db.execute("COMMIT")

    def usadas(self, proveedor: str, ventana: int) -> int:
        """Llamadas hechas a un proveedor en los últimos segundos indicados."""
        with self._candado:
            return int(self._db.execute("SELECT COUNT(*) FROM llamadas WHERE proveedor=? AND ts>?",
                                        (proveedor, time.time() - ventana)).fetchone()[0])

    def entradas(self) -> int:
        """Resultados vigentes en la caché, sin contar las listas auxiliares."""
        with self._candado:
            return int(self._db.execute("SELECT COUNT(*) FROM cache WHERE expira>? AND substr(clave,1,1)<>'_'",
                                        (time.time(),)).fetchone()[0])

    def borrar_cache(self) -> int:
        """Borra los resultados guardados, no las cuotas: el proveedor no las reinicia."""
        with self._candado:
            total = self._db.execute("DELETE FROM cache").rowcount
            self._db.execute("VACUUM")
            return total
