"""Cliente HTTPS: hosts permitidos por fuente, sin redirecciones y con tamaño máximo."""
from __future__ import annotations

import http.client
import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlencode, urlsplit

from kuntur import __version__

MAX_BYTES = 10 * 1024 * 1024


class ErrorFuente(Exception):
    """Fallo de una fuente. El código nunca incluye la URL, que podría contener una clave."""

    def __init__(self, codigo: str, status: str = "error"):
        super().__init__(codigo)
        self.codigo, self.status = codigo, status


class _SinRedireccion(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _abridor() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        _SinRedireccion, urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def _una(peticion: urllib.request.Request, limite: float) -> tuple[int, bytes, Any]:
    restante = limite - time.monotonic()
    if restante <= 0:
        raise TimeoutError
    try:
        respuesta = _abridor().open(peticion, timeout=restante)
    except urllib.error.HTTPError as e:
        respuesta = e
    with respuesta:
        partes, total = [], 0
        while bloque := respuesta.read1(65536):
            total += len(bloque)
            if total > MAX_BYTES:
                raise ErrorFuente("respuesta_demasiado_grande")
            if time.monotonic() > limite:
                raise TimeoutError
            partes.append(bloque)
        return respuesta.status, b"".join(partes), respuesta.headers


def pedir(url: str, hosts: frozenset[str], *, params: dict[str, Any] | None = None,
          headers: dict[str, str] | None = None, form: dict[str, str] | None = None,
          cuerpo: Any = None, timeout: float = 20, vacios: tuple[int, ...] = ()) -> Any:
    """Devuelve el JSON, o None si el código HTTP está en `vacios` (la fuente no lo conoce)."""
    if params:
        url += "?" + urlencode(params)
    destino = urlsplit(url)
    if destino.scheme != "https" or destino.hostname not in hosts:
        raise ErrorFuente("host_no_permitido")
    cab = {"User-Agent": f"kuntur/{__version__}", "Accept": "application/json", **(headers or {})}
    datos = None
    if form is not None:
        datos = urlencode(form).encode()
    elif cuerpo is not None:
        datos = json.dumps(cuerpo).encode()
        cab["Content-Type"] = "application/json"
    limite = time.monotonic() + timeout
    for intento in range(3):
        try:
            estado, crudo, cabeceras = _una(
                urllib.request.Request(url, data=datos, headers=cab), limite)
        except TimeoutError:
            raise ErrorFuente("timeout", "timeout") from None
        except (OSError, http.client.HTTPException) as e:
            if isinstance(getattr(e, "reason", None), TimeoutError):
                raise ErrorFuente("timeout", "timeout") from None
            if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
                raise ErrorFuente("certificado_no_valido") from None
            fallo = "sin_conexion"
        else:
            if estado not in (502, 503, 504):
                break
            fallo = f"http_{estado}"
        if intento == 2 or time.monotonic() + 2 ** intento >= limite:
            raise ErrorFuente(fallo)
        time.sleep(2 ** intento)
    if estado in vacios:
        return None
    if estado == 429 or (estado == 403 and cabeceras.get("X-RateLimit-Remaining") == "0"):
        raise ErrorFuente("cuota_agotada", "rate_limit")
    if estado in (401, 403):
        raise ErrorFuente("acceso_denegado")
    if 300 <= estado < 400:
        raise ErrorFuente("redireccion_rechazada")
    if estado >= 400:
        raise ErrorFuente(f"http_{estado}")
    try:
        return json.loads(crudo)
    except ValueError:
        raise ErrorFuente("respuesta_no_valida") from None
