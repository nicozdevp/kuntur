"""Historial y ajustes de la página local en SQLite."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import timedelta
from pathlib import Path
from typing import Any

from kuntur.modelos import ahora

MIGRACIONES = (
    """
    CREATE TABLE scans(id TEXT PRIMARY KEY, perfil TEXT, estado TEXT, creado TEXT, resumen TEXT, datos TEXT);
    CREATE INDEX i_scans ON scans(creado);
    CREATE TABLE observables(scan_id TEXT REFERENCES scans(id) ON DELETE CASCADE, tipo TEXT, valor TEXT);
    CREATE INDEX i_observables ON observables(tipo, valor);
    CREATE TABLE ajustes(clave TEXT PRIMARY KEY, valor TEXT);
    CREATE TABLE ultimos(modulo TEXT PRIMARY KEY, datos TEXT);
    """,
)


class Historial:
    def __init__(self, ruta: Path | None):
        if ruta is None:
            destino = ":memory:"
        else:
            ruta.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.close(os.open(ruta, os.O_CREAT | os.O_RDWR, 0o600))
            destino = str(ruta)
        self._candado = threading.RLock()
        self._db = sqlite3.connect(destino, check_same_thread=False, timeout=10, isolation_level=None)
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA secure_delete=ON")
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        for n, sql in enumerate(MIGRACIONES[version:], version + 1):
            self._db.executescript(f"BEGIN; {sql} PRAGMA user_version={n}; COMMIT;")

    def _pedir(self, sql: str, *args: Any) -> list[Any]:
        with self._candado:
            return self._db.execute(sql, args).fetchall()

    def guardar(self, scan: dict[str, Any]) -> None:
        resumen = {k: scan[k] for k in ("id", "profile", "status", "created_at", "finished_at")}
        resumen["observables"] = [{k: o[k] for k in ("type", "value", "value_defanged", "score", "label")}
                                  for o in scan["observables"]]
        with self._candado:
            self._db.execute("BEGIN")
            try:
                self._db.execute("DELETE FROM scans WHERE id=?", (scan["id"],))
                self._db.execute("INSERT INTO scans VALUES(?,?,?,?,?,?)", (
                    scan["id"], scan["profile"], scan["status"], scan["created_at"],
                    json.dumps(resumen), json.dumps(scan)))
                self._db.executemany("INSERT INTO observables VALUES(?,?,?)", [
                    (scan["id"], o["type"], o["value"]) for o in scan["observables"]])
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def leer(self, id_: str) -> dict[str, Any] | None:
        filas = self._pedir("SELECT datos FROM scans WHERE id=?", id_)
        return json.loads(filas[0][0]) if filas else None

    def listar(self, limite: int) -> list[dict[str, Any]]:
        return [json.loads(f[0]) for f in self._pedir(
            "SELECT resumen FROM scans ORDER BY creado DESC LIMIT ?", limite)]

    def anterior(self, scan: dict[str, Any], tipo: str, valor: str) -> dict[str, Any] | None:
        filas = self._pedir(
            "SELECT s.datos FROM scans s JOIN observables o ON o.scan_id=s.id WHERE o.tipo=? AND o.valor=? "
            "AND s.id<>? AND s.creado<? ORDER BY s.creado DESC LIMIT 1", tipo, valor, scan["id"], scan["created_at"])
        return json.loads(filas[0][0]) if filas else None

    def borrar(self, id_: str | None = None) -> int:
        with self._candado:
            if id_ is None:
                self._db.execute("DELETE FROM ultimos")
                return self._db.execute("DELETE FROM scans").rowcount
            return self._db.execute("DELETE FROM scans WHERE id=?", (id_,)).rowcount

    def caducar(self, dias: int) -> None:
        self._pedir("DELETE FROM scans WHERE creado<?",
                    (ahora() - timedelta(days=dias)).isoformat(timespec="milliseconds"))

    def ajuste(self, clave: str, defecto: Any) -> Any:
        filas = self._pedir("SELECT valor FROM ajustes WHERE clave=?", clave)
        return json.loads(filas[0][0]) if filas else defecto

    def ajustar(self, clave: str, valor: Any) -> None:
        self._pedir("INSERT OR REPLACE INTO ajustes VALUES(?,?)", clave, json.dumps(valor))

    def anotar(self, modulo: str, datos: dict[str, Any]) -> None:
        self._pedir("INSERT OR REPLACE INTO ultimos VALUES(?,?)", modulo, json.dumps(datos))

    def ultimos(self) -> dict[str, dict[str, Any]]:
        return {m: json.loads(d) for m, d in self._pedir("SELECT modulo, datos FROM ultimos")}
