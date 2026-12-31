"""Tipos compartidos por el clasificador, las fuentes y la presentación."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

FALLOS = ("error", "rate_limit", "timeout")


def ahora() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Indicador:
    tipo: str
    valor: str
    puerto: int | None = None
    # Motivo por el que conviene confirmar antes de enviarlo a terceros.
    sensible: str | None = None


@dataclass
class Resultado:
    """Respuesta de una fuente sobre un indicador.

    status:  ok, no_key, not_installed, rate_limit, error, skipped, timeout
    verdict: malicious, suspicious, clean, unknown (no lo conoce), context (no opina)
    """

    module: str
    status: str = "ok"
    verdict: str = "unknown"
    risk: float = 0.0
    confirmed: bool = False
    summary: str = ""
    tags: list[str] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    source_url: str | None = None
    error_code: str | None = None
    from_cache: bool = False
    cache_ttl_s: int | None = None
    timestamp: str = field(default_factory=lambda: ahora().isoformat(timespec="seconds"))

    def dict(self) -> dict[str, Any]:
        return asdict(self)
