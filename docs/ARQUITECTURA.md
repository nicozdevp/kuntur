# Arquitectura de la aplicación web

Todavía sin construir. La versión de terminal vive en `kuntur/` y su estructura está en el README.

## 1. Estructura

```
kuntur/
  backend/
    main.py            app FastAPI, middlewares, archivos estáticos
    config.py          ajustes, límites, pesos, pisos
    secrets_store.py   keyring con respaldo en .env
    classifier.py      detección, normalización, defang y refang
    schemas.py         modelos Pydantic
    database.py        SQLite, migraciones, retención
    rate_limit.py      cuotas por proveedor
    orchestrator.py    selección, ejecución, cancelación, eventos
    scoring.py         puntaje
    graph.py           nodos y aristas
    exporters.py       JSON, Markdown, HTML
    api/               rutas REST y WebSocket
    modules/           base.py, registry.py y un archivo por fuente
    tests/             tests y fixtures/
  frontend/src/        components/, features/, stores/, api/, lib/, theme/
  data/                kuntur.db (ignorado por git)
  start.bat  start.sh  check.bat  check.sh  docker-compose.yml  Dockerfile
```

## 2. Contrato de un módulo

```python
class ModuleStatus(StrEnum):
    OK = "ok"; NO_KEY = "no_key"; NOT_INSTALLED = "not_installed"
    RATE_LIMIT = "rate_limit"; ERROR = "error"; SKIPPED = "skipped"; TIMEOUT = "timeout"

class Verdict(StrEnum):
    MALICIOUS = "malicious"; SUSPICIOUS = "suspicious"; CLEAN = "clean"
    UNKNOWN = "unknown"      # respondió, pero no conoce el indicador
    CONTEXT = "context"      # aporta datos, no opina

class ModuleResult(BaseModel):
    module_id: str
    observable_type: str
    observable_value: str
    status: ModuleStatus
    verdict: Verdict = Verdict.UNKNOWN
    risk: float = Field(0, ge=0, le=1)
    confirmed: bool = False
    summary: str = ""
    tags: list[str] = []
    facts: dict[str, JsonValue] = {}      # campos normalizados para la interfaz
    relations: list[Relation] = []        # origen, relación, destino
    raw_data: JsonValue | None = None     # tope 512 KB
    source_url: str | None = None         # sin claves
    error_code: str | None = None
    duration_ms: int = 0
    from_cache: bool = False
    cache_ttl_s: int | None = None        # si la fuente fija su propia vigencia
    timestamp: datetime

class BaseReconModule(ABC):
    id: str; name: str; group: str
    supported_types: frozenset[str]
    key_mode: Literal["required", "optional", "none"]
    key_name: str | None          # tres módulos comparten ABUSECH_AUTH_KEY
    requires_binary: str | None
    limits: list[Limit]           # cantidad + ventana
    work_use: Literal["allowed", "restricted", "unverified"]
    run_policy: Literal["always", "on_signal"] = "always"
    timeout: float
    signup_url: str | None
    async def analyze(self, observable: Observable, ctx: ModuleContext) -> ModuleResult: ...
```

`ctx` entrega cliente HTTP, clave, logger que oculta secretos y señal de cancelación. Los módulos no leen variables de entorno, no abren la base de datos y no calculan el puntaje final.

HTTP 404 de una fuente suele significar `ok` + `unknown`, no `error`. 401/403 es `error` con `error_code="auth"`. 429 es `rate_limit`.

## 3. Orquestador

1. Clasifica y valida. Los inválidos se informan y se apartan.
2. Selecciona módulos por tipo, activación, licencia, clave o binario. Con `USAGE_PROFILE=work`, un módulo `restricted` sin licencia confirmada queda `skipped` con `error_code="license"`, también al re-ejecutarlo o probar su clave, y tampoco se usa su resultado en caché. El perfil se fija al crear el escaneo: cambiarlo no afecta al que está en curso. Los omitidos quedan registrados con su motivo.
3. Busca en caché. Lo que falta se ejecuta en dos etapas, con un semáforo por proveedor:
   - **Etapa 1**: los módulos `always`, en paralelo.
   - **Etapa 2**: los `on_signal`, por indicador, cuando terminó su etapa 1 y algún veredicto fue `malicious` o `suspicious`. Si no, `skipped` con `error_code="no_prior_signal"`. "Re-ejecutar solo este módulo" ignora esta condición.
4. Reintenta solo errores de red, 502, 503 y 504: hasta 2 veces, con espera exponencial. Con 429 respeta `Retry-After` si cabe en el tiempo restante; si no, `rate_limit`.
5. Emite cada resultado al llegar y recalcula el puntaje.
6. Al vencer el tiempo máximo cancela lo pendiente y lo marca `timeout`. Estado final: `completed`, `partial`, `cancelled` o `failed`.

Un solo escaneo a la vez. Si llega otro, responde 409 con el `scan_id` activo.

### Tiempo máximo

`tiempo = min(300 s, base + espera)`, con base de 60 s configurable. `espera` es la mayor demora forzada por cuota entre los proveedores: para `n` consultas y un límite de `L` por ventana `V`, `floor((n - 1) / L) × V`. Ejemplo: 10 indicadores en VirusTotal (4 por minuto) esperan 120 s, así que el máximo es 180 s. Si `espera` no cabe en el tope, avisa antes de empezar.

- `POST /scans` devuelve `estimated_seconds` y la interfaz lo muestra. Los resultados aparecen a medida que llegan.
- El `timeout` de cada módulo empieza a contar cuando sale la petición, no mientras espera turno.
- crt.sh y Sherlock son lentos: que venzan no retiene a los demás, y se pueden re-ejecutar solos.

### Cuotas

Ventana deslizante en memoria para límites de segundos y minutos. No uses un token bucket con ráfaga completa: podría enviar más de 4 consultas a VirusTotal dentro de un mismo minuto. Las cuotas por día, semana y mes se guardan en `quota_usage`, porque reiniciar la app no reinicia la cuota del proveedor. Si la respuesta trae encabezados de cuota, esos mandan. La cuota se reserva antes de llamar.

## 4. API

Prefijo `/api`. Errores: `{"error": {"code", "message"}}`, sin trazas.

| Método y ruta | Uso |
|---|---|
| `GET /session` | Token CSRF y versión |
| `GET /health` | Estado local |
| `POST /classify` | Vista previa de tipos, sin llamadas externas |
| `POST /scans` | Crea un escaneo y devuelve `scan_id` |
| `GET /scans?limit=20`, `GET /scans/{id}`, `DELETE /scans/{id}` | Historial |
| `GET /scans/{id}/diff` | Contra el anterior del mismo indicador |
| `POST /scans/{id}/cancel` | Alternativa a cancelar por WebSocket |
| `POST /scans/{id}/modules/{module_id}/retry` | Re-ejecutar uno |
| `GET /scans/{id}/export?format=json\|md\|html&defang=true` | Exportar |
| `GET /modules`, `PATCH /modules/{id}` | Catálogo, activar o desactivar |
| `GET /settings`, `PATCH /settings` | Ajustes |
| `PUT /keys/{key_name}`, `DELETE /keys/{key_name}`, `POST /keys/{key_name}/test` | Claves. Solo escritura |
| `GET /cache/stats`, `DELETE /cache`, `DELETE /history` | Mantenimiento |

## 5. WebSocket `/ws/scan/{scan_id}?since={seq}`

Todo evento lleva `seq` creciente, `scan_id`, `ts` y `type`.

- Servidor: `scan_started`, `module_started`, `module_result`, `module_error`, `module_skipped`, `score_updated`, `log`, `scan_completed`, `scan_cancelled`.
- Cliente: `{"type":"cancel"}`, `{"type":"retry_module","module_id":"…"}`.

Los eventos se guardan durante el escaneo. Al conectar o reconectar, el servidor reenvía desde `since`: así no se pierden los que ocurren entre `POST /scans` y la conexión. Si el cliente se va, el escaneo sigue y queda guardado. La reconexión usa espera exponencial con tope de 10 s.

## 6. Base de datos

SQLite en modo WAL, `foreign_keys=ON`, migraciones numeradas con `PRAGMA user_version`.

- `cache(module_id, observable_type, observable_value, module_version, response_json, created_at, expires_at)`, clave única por los cuatro primeros.
- `scans(id, usage_profile, input_json, status, score, label, created_at, finished_at, result_json)`.
- `scan_observables(scan_id, type, value, score, label, tags_json)`, índice por `(type, value)`: lo necesita la comparación.
- `module_runs(scan_id, module_id, observable_value, status, verdict, duration_ms, from_cache, created_at)`.
- `quota_usage(provider, window, window_start, used)`.
- `settings(key, value_json)`.

Se guarda el indicador real; el defang es solo presentación. La caché dura 6 h, salvo que el módulo entregue `cache_ttl_s`, y solo guarda `status=ok`. La retención de 30 días se aplica al arrancar y una vez al día, borrando también la caché. Para respaldar con la app abierta usa `VACUUM INTO`; copiar `kuntur.db` solo es seguro con la app cerrada, porque WAL deja archivos aparte.

## 7. Seguridad

- **Red**: `127.0.0.1:8080`. En Docker el proceso debe escuchar en `0.0.0.0` dentro del contenedor, así que el puerto se publica como `127.0.0.1:8080:8080`. Solo se permite con `KUNTUR_IN_CONTAINER=1`.
- **Otras webs abiertas en el navegador**: valida `Host` contra `127.0.0.1:8080` y `localhost:8080` (frena DNS rebinding), valida `Origin` en el WebSocket y en toda petición que modifica, exige `X-CSRF-Token`, y no habilites CORS.
- **CSP**: `default-src 'self'; connect-src 'self' ws://127.0.0.1:8080 ws://localhost:8080; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`. Agrega `X-Content-Type-Options: nosniff` y `Referrer-Policy: no-referrer`.
- **Salida**: lista fija de hosts permitidos por módulo, HTTPS, sin seguir redirecciones a otros hosts, tamaño máximo de respuesta de 10 MB. Nunca se construye un host con el indicador. Hay tres excepciones, y ninguna contacta al objetivo:
  - RDAP: los hosts permitidos salen del registro de IANA, no de una lista escrita a mano.
  - WHOIS: TCP 43, solo hacia `whois.iana.org` y el servidor que este indique para el TLD.
  - Team Cymru: consultas DNS TXT solo bajo `asn.cymru.com`. El indicador va como etiqueta de esa zona.
- **Indicadores internos**: antes de cualquier llamada externa se aplica el filtro de ESPECIFICACION §3 a la IP, y también al host de URLs y emails. Se rechazan en el backend, no solo en la interfaz.
- **Claves**: `keyring` (Administrador de credenciales de Windows), con respaldo en `.env`. El frontend recibe `configured` y `last4`. Un filtro de logging las oculta también dentro de URLs.
- **Texto externo**: React escapa por defecto; prohíbe `dangerouslySetInnerHTML`. El HTML exportado usa Jinja2 con autoescape. Enlaces solo `https`, con `rel="noopener noreferrer"`.
- **Privacidad**: cada consulta le revela el indicador a terceros. Avísalo en el README y en la primera ejecución. Si una URL trae credenciales o parámetros tipo `token`, `key`, `session` o un email, pide confirmación antes de enviarla.
- **Dependencias**: versiones fijadas con lockfile. `pip-audit` y `npm audit` van en `check.bat`, no en `start.bat`, para que la app arranque sin internet.
- **Git**: ignora `.env`, `data/`, `*.db*`, `node_modules/`, `dist/`, `__pycache__/`, `.venv/`.
