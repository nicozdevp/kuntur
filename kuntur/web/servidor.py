"""API y archivos de la página local. Solo escucha en 127.0.0.1."""
from __future__ import annotations

import asyncio
import secrets
import shutil
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Annotated, Any, Literal

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as ErrorHTTP
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from kuntur import __version__, config, salida
from kuntur.almacen import Almacen
from kuntur.clasificador import clasificar_todos, defang, separar
from kuntur.fuentes import FUENTES, Fuente
from kuntur.modelos import ahora
from kuntur.motor import impedimento, limites
from kuntur.puntaje import PESOS
from kuntur.web.escaneos import PRUEBAS, Gestor, Ocupado, comparar, informes, probar_clave
from kuntur.web.historial import Historial

ESTATICO = Path(__file__).parent / "estatico"
GRUPOS = (
    ("NETWORK & IP", ("cymru", "ripestat", "feodo", "abuseipdb", "greynoise", "ipinfo", "internetdb", "ipqs",
                      "censys")),
    ("DOMAIN & DNS", ("rdap", "crtsh", "wayback", "securitytrails")),
    ("URL", ("urlscan", "safebrowsing", "phishtank", "urlhaus")),
    ("HASH & MALWARE", ("virustotal", "malwarebazaar", "hybridanalysis", "triage")),
    ("AGGREGATORS", ("otx", "pulsedive", "threatfox")),
    ("USERNAME", ("sherlock", "github")),
    ("EMAIL", ("xposedornot", "emailrep", "hudsonrock")),
    ("PHONE", ("numverify",)),
    ("BLOCKCHAIN", ("etherscan",)),
)
AJUSTES = {"cache_ttl_h": 6, "base_s": 60, "retention_days": 30}


class Entrada(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Texto(Entrada):
    text: str = Field(max_length=20_000)


class NuevoEscaneo(Texto):
    confirm_sensitive: bool = False


class Objetivo(Entrada):
    type: str = Field(max_length=20)
    value: str = Field(max_length=5000)


class Modulo(Entrada):
    enabled: bool | None = None
    licensed: bool | None = None


class Modulos(Entrada):
    enabled: bool


class Ajustes(Entrada):
    usage_profile: Literal["work", "personal"] | None = None
    internal_domains: list[Annotated[str, Field(pattern=r"^[a-z0-9_-]+(\.[a-z0-9_-]+)*$", max_length=253)]] | None = (
        Field(None, max_length=50))
    cache_ttl_h: int | None = Field(None, ge=1, le=168)
    base_s: int | None = Field(None, ge=15, le=300)
    retention_days: int | None = Field(None, ge=1, le=365)


class Clave(Entrada):
    value: str = Field(min_length=8, max_length=500, pattern=r"^[!-~]+$")


class Proteccion:
    """Impide que otra web abierta en el navegador use la API local."""

    def __init__(self, app: ASGIApp, puerto: int, token: str):
        self.app, self.token = app, token
        self.hosts = {f"127.0.0.1:{puerto}", f"localhost:{puerto}"} | (
            {"127.0.0.1", "localhost"} if puerto == 80 else set())
        ws = " ".join(f"ws://{h}" for h in sorted(self.hosts))
        self.cabeceras = [(k.encode(), v.encode()) for k, v in {
            "content-security-policy": f"default-src 'self'; connect-src 'self' {ws}; img-src 'self' data:; "
                                       "style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; "
                                       "form-action 'self'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff", "referrer-policy": "no-referrer",
            "cross-origin-resource-policy": "same-origin", "cross-origin-opener-policy": "same-origin"}.items()]

    def _rechazo(self, scope: Scope) -> tuple[int, str, str] | None:
        cab = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        if cab.get("host") not in self.hosts:
            return 400, "host", "Host no permitido"
        modifica = scope["type"] == "websocket" or scope["method"] not in ("GET", "HEAD")
        origen = cab.get("origin")
        if (modifica or origen is not None) and origen not in {f"http://{h}" for h in self.hosts}:
            return 403, "origin", "Origen no permitido"
        # El WebSocket no admite encabezados propios: lo protege la validación de Origin.
        if scope["type"] == "http" and modifica and not secrets.compare_digest(
                cab.get("x-csrf-token", "").encode("latin-1"), self.token.encode()):
            return 403, "csrf", "Falta el token de sesión o venció. Recarga la página"
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        rechazo = self._rechazo(scope)
        if scope["type"] == "websocket":
            if rechazo:
                await receive()
                await send({"type": "websocket.close", "code": 1008})
            else:
                await self.app(scope, receive, send)
            return

        async def enviar(m: Message) -> None:
            if m["type"] == "http.response.start":
                m = {**m, "headers": [*m.get("headers", []), *self.cabeceras]}
                if scope["path"].startswith("/api/"):
                    m["headers"].append((b"cache-control", b"no-store"))
            await send(m)

        if rechazo:
            await _error(*rechazo)(scope, receive, enviar)
        else:
            await self.app(scope, receive, enviar)


def _error(estado: int, codigo: str, mensaje: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": {"code": codigo, "message": mensaje, **extra}}, status_code=estado)


def _fallo(estado: int, codigo: str, mensaje: str) -> HTTPException:
    return HTTPException(estado, {"code": codigo, "message": mensaje})


def _scan(scan_id: str, peticion: Request) -> dict[str, Any]:
    scan: dict[str, Any] | None = peticion.app.state.gestor.leer(scan_id)
    if scan is None:
        raise _fallo(404, "not_found", "Ese escaneo no existe")
    return scan


def _clave(key_name: str) -> str:
    if key_name not in config.nombres_de_claves():
        raise _fallo(404, "not_found", "Esa clave no existe")
    return key_name


Scan = Annotated[dict[str, Any], Depends(_scan)]
Nombre = Annotated[str, Depends(_clave)]


def crear_app(almacen: Almacen, historial: Historial, *, puerto: int = 8080, perfil: str | None = None) -> FastAPI:
    app = FastAPI(title="Kuntur", version=__version__, docs_url=None, redoc_url=None, openapi_url=None,
                  # Sin telemetría, aunque el entorno la tenga activada para otros programas.
                  telemetry={"tracing": False, "metrics": False, "logs": False, "operation_spans": False,
                             "auto_configure": False})
    token = secrets.token_urlsafe(32)
    gestor = Gestor(almacen, historial)
    app.state.gestor, app.state.token = gestor, token
    app.add_middleware(Proteccion, puerto=puerto, token=token)
    candado = threading.Lock()  # los cambios de ajustes leen y luego escriben

    def cargar() -> config.Config:
        cfg = config.cargar(perfil)
        cfg.desactivadas = frozenset(historial.ajuste("disabled", []))
        return cfg

    def valor(nombre: str) -> int:
        return int(historial.ajuste(nombre, AJUSTES[nombre]))

    def tiempos() -> dict[str, int]:
        return {"base": valor("base_s"), "ttl": valor("cache_ttl_h") * 3600}

    def cambiar(nombre: str, contenido: str) -> None:
        if config.fijada_por_entorno(nombre):
            raise _fallo(409, "environment", f"{nombre} está fijada por una variable de entorno")
        config.actualizar({nombre: contenido})

    @app.exception_handler(ErrorHTTP)
    async def al_fallar(_: Request, e: ErrorHTTP) -> JSONResponse:
        d: Any = e.detail
        return JSONResponse({"error": d if isinstance(d, dict) else {"code": "http", "message": str(d)}},
                            status_code=e.status_code)

    @app.exception_handler(RequestValidationError)
    async def al_validar(_: Request, e: RequestValidationError) -> JSONResponse:
        # Sin el valor recibido: podría ser una clave.
        campo = ".".join(str(x) for x in e.errors()[0]["loc"][1:])
        return _error(422, "invalid", f"Valor no válido: {campo or 'cuerpo de la petición'}")

    @app.exception_handler(config.ErrorConfig)
    async def al_configurar(_: Request, e: config.ErrorConfig) -> JSONResponse:
        return _error(400, "config", str(e))

    @app.exception_handler(Ocupado)
    async def al_ocupar(_: Request, e: Ocupado) -> JSONResponse:
        return _error(409, "busy", "Ya hay un escaneo en curso", scan_id=e.scan_id)

    @app.get("/api/session")
    def sesion() -> dict[str, Any]:
        e = gestor.actual
        return {"csrf": token, "version": __version__, "port": puerto,
                "active_scan": e.scan["id"] if e and not e.terminado else None}

    @app.get("/api/health")
    def salud() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/classify")
    def clasificar_texto(cuerpo: Texto) -> dict[str, Any]:
        validos, rechazados = clasificar_todos(separar(cuerpo.text), cargar().sufijos)
        return {"observables": [{"type": i.tipo, "value": i.valor, "value_defanged": defang(i.valor, i.tipo),
                                 "sensitive": i.sensible} for i in validos],
                "rejected": [{"input": e, "reason": m} for e, m in rechazados]}

    @app.post("/api/scans", status_code=201)
    def crear(cuerpo: NuevoEscaneo) -> Any:
        cfg = cargar()
        validos, rechazados = clasificar_todos(separar(cuerpo.text), cfg.sufijos)
        sensibles = [i for i in validos if i.sensible]
        if sensibles and not cuerpo.confirm_sensitive:
            return _error(409, "sensitive", "Hay URLs que podrían contener secretos",
                          items=[{"value": i.valor, "value_defanged": defang(i.valor, i.tipo),
                                  "reason": i.sensible} for i in sensibles])
        if not validos:
            raise _fallo(422, "no_valid", rechazados[0][1] if rechazados else "Escribe al menos un indicador")
        historial.caducar(valor("retention_days"))
        id_, estimado = gestor.crear(validos, rechazados, cfg, **tiempos())
        return {"scan_id": id_, "estimated_seconds": estimado}

    @app.get("/api/scans")
    def listar(limit: Annotated[int, Query(ge=1, le=100)] = 20) -> list[dict[str, Any]]:
        return historial.listar(limit)

    @app.get("/api/scans/{scan_id}")
    def leer(scan: Scan) -> dict[str, Any]:
        return scan

    @app.delete("/api/scans/{scan_id}")
    def borrar(scan_id: str, scan: Scan) -> dict[str, int]:
        with gestor.reposo():
            return {"deleted": historial.borrar(scan_id)}

    @app.get("/api/scans/{scan_id}/diff")
    def diferencia(scan: Scan, type: str, value: str) -> dict[str, Any]:
        if not any((o["type"], o["value"]) == (type, value) for o in scan["observables"]):
            raise _fallo(404, "not_found", "Ese indicador no está en el escaneo")
        return comparar(scan, historial.anterior(scan, type, value), type, value)

    @app.post("/api/scans/{scan_id}/cancel")
    def cancelar(scan_id: str) -> dict[str, bool]:
        e = gestor.buscar(scan_id)
        if e:
            e.detener.set()
        return {"cancelled": bool(e and not e.terminado)}

    @app.post("/api/scans/{scan_id}/modules/{module_id}/retry")
    def repetir(scan_id: str, module_id: str, cuerpo: Objetivo, scan: Scan) -> dict[str, str]:
        f = _fuente(module_id)
        cfg = cargar()
        if scan["profile"] == "work":
            cfg.perfil = "work"
        if motivo := impedimento(f, cfg):
            raise _fallo(409, motivo[1], f"{f.nombre}: {motivo[2]}")
        if cuerpo.type not in f.tipos:
            raise _fallo(409, "unsupported", f"{f.nombre} no admite este tipo de indicador")
        if not gestor.repetir(scan_id, module_id, cuerpo.type, cuerpo.value, cfg, **tiempos()):
            raise _fallo(404, "not_found", "Ese indicador no está en el escaneo")
        return {"scan_id": scan_id}

    @app.get("/api/scans/{scan_id}/export")
    def exportar(scan: Scan, format: Literal["json", "md", "html"], defang: bool = True) -> Response:
        cfg = config.Config(perfil=scan["profile"])
        partes = salida.ordenar(informes(scan))
        pantalla = salida.Pantalla(False, defang)
        if format == "json":
            texto = salida.a_json(partes, [(r["input"], r["reason"]) for r in scan["rejected"]], cfg)
        else:
            texto = {"md": salida.a_markdown, "html": salida.a_html}[format](partes, cfg, pantalla)
        tipo = partes[0].indicador.tipo if len(partes) == 1 else "multi"
        # Sin el indicador en el nombre: puede ser un dato personal.
        nombre = f"kuntur_{tipo}_{ahora():%Y%m%d-%H%M%S}.{format}"
        medio = {"json": "application/json", "md": "text/markdown", "html": "text/html"}[format]
        return Response(texto, media_type=f"{medio}; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{nombre}"'})

    def _fuente(id_: str) -> Fuente:
        if id_ not in FUENTES:
            raise _fallo(404, "not_found", "Esa fuente no existe")
        return FUENTES[id_]

    def _modulo(f: Fuente, grupo: str, cfg: config.Config, ultimo: dict[str, Any] | None,
                licencias: dict[str, str]) -> dict[str, Any]:
        motivo = impedimento(f, cfg)
        if motivo:
            estado = {"license": "LICENSE", "no_key": "NO KEY", "disabled": "OFF"}.get(motivo[1], "PENDING")
        elif f.binario and not shutil.which(f.binario):
            estado, motivo = "NOT INSTALLED", ("", "", f"instala {f.binario} con: pipx install sherlock-project")
        elif ultimo is None:
            estado = "READY"
        elif ultimo["error_code"] == "empty_dataset":
            estado = "NO DATA"
        else:
            estado = {"ok": "OK", "rate_limit": "LIMIT", "error": "ERROR", "timeout": "ERROR"}.get(
                ultimo["status"], "READY")
        return {"id": f.id, "name": f.nombre, "group": grupo, "types": sorted(f.tipos), "badge": estado,
                "detail": motivo[2] if motivo else "", "implemented": f.consultar is not None,
                "enabled": f.id not in cfg.desactivadas, "work_use": f.uso, "licensed": f.id in cfg.licencias,
                "licensed_at": licencias.get(f.id) if f.id in cfg.licencias else None,
                "key_name": f.clave, "key_required": f.clave_obligatoria, "signup_url": f.registro or None,
                "scores": f.id in PESOS, "last": ultimo,
                "quota": [{"limit": n, "window_s": v, "used": almacen.usadas(f.id, v)} for n, v in limites(f, cfg)]}

    @app.get("/api/modules")
    def modulos() -> list[dict[str, Any]]:
        cfg, ultimos, licencias = cargar(), historial.ultimos(), historial.ajuste("licensed_at", {})
        return [_modulo(FUENTES[i], grupo, cfg, ultimos.get(i), licencias) for grupo, ids in GRUPOS for i in ids]

    @app.patch("/api/modules")
    def todos(cuerpo: Modulos) -> list[dict[str, Any]]:
        with candado:
            historial.ajustar("disabled", [] if cuerpo.enabled else [f.id for f in FUENTES.values() if f.consultar])
        return modulos()

    @app.patch("/api/modules/{module_id}")
    def cambiar_modulo(module_id: str, cuerpo: Modulo) -> list[dict[str, Any]]:
        f = _fuente(module_id)
        with candado:
            if cuerpo.licensed is not None:
                licencias = set(cargar().licencias)
                (licencias.add if cuerpo.licensed else licencias.discard)(f.id)
                cambiar("KUNTUR_LICENSED", ",".join(sorted(licencias)))
                fechas = {k: v for k, v in historial.ajuste("licensed_at", {}).items() if k != f.id}
                if cuerpo.licensed:
                    fechas[f.id] = ahora().date().isoformat()
                historial.ajustar("licensed_at", fechas)
            if cuerpo.enabled is not None:
                apagadas = set(historial.ajuste("disabled", []))
                (apagadas.discard if cuerpo.enabled else apagadas.add)(f.id)
                historial.ajustar("disabled", sorted(apagadas))
        return modulos()

    @app.get("/api/settings")
    def ajustes() -> dict[str, Any]:
        cfg = cargar()
        propios = [s for s in cfg.sufijos if s not in config.SUFIJOS_INTERNOS]
        usos: dict[str, list[str]] = {}
        for f in FUENTES.values():
            if f.clave:
                usos.setdefault(f.clave, []).append(f.nombre)
        registro = {f.clave: f.registro for f in FUENTES.values() if f.clave}
        return {"usage_profile": cfg.perfil, "profile_locked": bool(perfil) or
                config.fijada_por_entorno("USAGE_PROFILE"),
                "internal_domains": propios, "default_internal_domains": list(config.SUFIJOS_INTERNOS),
                "config_path": str(config.ruta_config()), "warnings": cfg.avisos,
                **{k: valor(k) for k in AJUSTES},
                "keys": [{"name": n, "modules": usos.get(n, []), "signup_url": registro.get(n, ""),
                          "configured": n in cfg.claves,
                          "last4": cfg.claves[n][-4:] if len(cfg.claves.get(n, "")) >= 12 else None,
                          "from_environment": config.fijada_por_entorno(n)} for n in config.nombres_de_claves()]}

    @app.patch("/api/settings")
    def cambiar_ajustes(cuerpo: Ajustes) -> dict[str, Any]:
        with candado:
            if cuerpo.usage_profile is not None:
                if perfil:
                    raise _fallo(409, "locked", "El perfil quedó fijado con --perfil al abrir Kuntur")
                cambiar("USAGE_PROFILE", cuerpo.usage_profile)
            if cuerpo.internal_domains is not None:
                cambiar("KUNTUR_INTERNAL_DOMAINS", ",".join(cuerpo.internal_domains))
            for nombre in AJUSTES:
                if (nuevo := getattr(cuerpo, nombre)) is not None:
                    historial.ajustar(nombre, nuevo)
        return ajustes()

    @app.put("/api/keys/{key_name}")
    def guardar_clave(nombre: Nombre, cuerpo: Clave) -> dict[str, Any]:
        with candado:
            cambiar(nombre, cuerpo.value)
        return ajustes()

    @app.delete("/api/keys/{key_name}")
    def borrar_clave(nombre: Nombre) -> dict[str, Any]:
        with candado:
            cambiar(nombre, "")
        return ajustes()

    @app.post("/api/keys/{key_name}/test")
    def probar(nombre: Nombre) -> dict[str, Any]:
        cfg = cargar()
        if nombre not in cfg.claves:
            raise _fallo(409, "no_key", "Guarda la clave antes de probarla")
        bien, mensaje = probar_clave(nombre, cfg, almacen)
        return {"ok": bien, "message": mensaje, "module": PRUEBAS[nombre][0]}

    @app.get("/api/cache/stats")
    def cache() -> dict[str, int]:
        return {"entries": almacen.entradas(), "ttl_h": valor("cache_ttl_h")}

    @app.delete("/api/cache")
    def borrar_cache() -> dict[str, int]:
        return {"deleted": almacen.borrar_cache()}

    @app.delete("/api/history")
    def borrar_historial() -> dict[str, int]:
        with gestor.reposo():
            return {"deleted": historial.borrar()}

    @app.websocket("/ws/scan/{scan_id}")
    async def seguir(ws: WebSocket, scan_id: str, since: int = 0) -> None:
        await ws.accept()
        e = gestor.buscar(scan_id)
        if e is None:
            await ws.close(4404)
            return

        async def escuchar() -> None:
            while True:
                if await ws.receive_text() == "cancel":
                    e.detener.set()

        lector = asyncio.create_task(escuchar())
        try:
            siguiente = max(0, since)
            while not lector.done():
                terminado = e.terminado
                for evento in e.eventos[siguiente:]:
                    await ws.send_json(evento)
                    siguiente += 1
                if terminado:
                    await ws.close(1000)
                    break
                await asyncio.sleep(0.1)
        except (WebSocketDisconnect, RuntimeError):
            pass  # el escaneo sigue aunque el navegador se vaya
        finally:
            lector.cancel()
            await asyncio.gather(lector, return_exceptions=True)

    @app.api_route("/api/{resto:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    def no_existe(resto: str) -> None:
        raise _fallo(404, "not_found", "Ruta desconocida")

    app.mount("/", StaticFiles(directory=ESTATICO, html=True), name="estatico")
    return app


def _abrir_cuando_responda(puerto: int, url: str) -> None:
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", puerto), 0.2).close()
        except OSError:
            time.sleep(0.1)
        else:
            webbrowser.open(url)
            return


def servir(puerto: int, perfil: str | None, *, navegador: bool) -> int:
    for aviso in config.cargar(perfil).avisos:
        print(aviso, file=sys.stderr)
    enchufe = socket.socket()
    if sys.platform != "win32":  # en Windows permitiría que otro programa tome el mismo puerto
        enchufe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        enchufe.bind(("127.0.0.1", puerto))
    except OSError:
        otro = puerto + 1 if puerto < 65535 else 8080
        print(f"El puerto {puerto} está ocupado. Prueba con: kuntur --web --puerto {otro}", file=sys.stderr)
        return 1
    historial = Historial(config.ruta_datos())
    historial.caducar(int(historial.ajuste("retention_days", AJUSTES["retention_days"])))
    app = crear_app(Almacen(config.ruta_cache()), historial, puerto=puerto, perfil=perfil)
    url = f"http://127.0.0.1:{puerto}"
    print(f"Kuntur está abierto en {url}\nPara cerrarlo, pulsa Ctrl+C.")
    if navegador:
        threading.Thread(target=_abrir_cuando_responda, args=(puerto, url), daemon=True).start()
    # Sin registro de accesos: las rutas de comparación incluyen el indicador.
    uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False, server_header=False,
                                  timeout_graceful_shutdown=2)).run(sockets=[enchufe])
    return 0
