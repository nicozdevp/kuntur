# Arquitectura

La terminal y la página local usan el mismo motor. La página agrega un servidor en `127.0.0.1`, eventos en vivo e historial.

## 1. Estructura

```
kuntur/
  clasificador.py  fuentes.py  motor.py  puntaje.py  grafo.py    núcleo, sin dependencias
  red.py  almacen.py  config.py  modelos.py
  cli.py  salida.py            terminal y exportación
  web/
    servidor.py                API, protección y archivos de la página
    escaneos.py                escaneo en curso, eventos y comparación
    historial.py               SQLite con migraciones
    estatico/                  página compilada: no se edita a mano
frontend/src/                  React, TypeScript, Tailwind, Zustand y TanStack Query
```

## 2. Contrato de una fuente

Una función con el decorador `@fuente(...)` en `fuentes.py`. Declara tipos, hosts permitidos, clave, límites y términos de uso. Recibe `(contexto, indicador)` y devuelve un `Resultado`.

- `status`: `ok`, `no_key`, `not_installed`, `rate_limit`, `error`, `skipped` o `timeout`.
- `verdict`: `malicious`, `suspicious`, `clean`, `unknown` (no lo conoce) o `context` (no opina).
- `facts` lleva los datos normalizados. De ahí salen las tarjetas, el mapa y las relaciones de `grafo.py`.

Una fuente no lee variables de entorno ni calcula el puntaje final. Un 404 suele ser `unknown`, no `error`.

## 3. Motor

1. Clasifica y valida. Los inválidos se informan y se apartan.
2. Omite las fuentes sin clave, apagadas o sin licencia en el perfil `work`. Tampoco usa sus resultados en caché.
3. Consulta el resto en paralelo, una llamada a la vez por fuente y 12 en total.
4. Las fuentes con `tras_senal` esperan a la primera etapa del indicador, y solo corren si alguna dio `malicious` o `suspicious`. Repetirlas a mano ignora esa condición.
5. Reintenta errores de red, 502, 503 y 504 hasta 2 veces.
6. Al vencer el tiempo máximo o al cancelar, conserva lo recibido y marca lo pendiente como `timeout`.

### Tiempo máximo

`tiempo = min(300 s, base + espera)`, con base de 60 s configurable. `espera` es la mayor demora forzada por cuota entre los proveedores: para `n` consultas y un límite de `L` por ventana `V`, `floor((n - 1) / L) × V`. Ejemplo: 10 indicadores en VirusTotal (4 por minuto) esperan 120 s, así que el máximo es 180 s. Una consulta que no cabe en el tiempo restante termina en `rate_limit`.

- `POST /api/scans` devuelve `estimated_seconds` y la interfaz lo muestra. Los resultados aparecen a medida que llegan.
- El `timeout` de cada módulo empieza a contar cuando sale la petición, no mientras espera turno.
- crt.sh y Sherlock son lentos: que venzan no retiene a los demás, y se pueden re-ejecutar solos.

### Cuotas

Ventana deslizante en SQLite, compartida por la terminal y la página. Se reserva antes de llamar, y sobrevive a los reinicios y al borrado de la caché.

## 4. API

Prefijo `/api`. Errores: `{"error": {"code", "message"}}`, sin trazas.

| Método y ruta | Uso |
|---|---|
| `GET /session`, `GET /health` | Token CSRF, versión y escaneo activo. Estado |
| `POST /classify` | Vista previa de tipos, sin llamadas externas |
| `POST /scans` | Crea un escaneo. 409 `sensitive` si una URL necesita confirmación, 409 `busy` si ya hay uno |
| `GET /scans?limit=20`, `GET /scans/{id}`, `DELETE /scans/{id}` | Historial |
| `GET /scans/{id}/diff?type=&value=` | Contra el anterior del mismo indicador |
| `POST /scans/{id}/cancel` | Cancela |
| `POST /scans/{id}/modules/{module_id}/retry` | Repite una fuente, sin caché |
| `GET /scans/{id}/export?format=json\|md\|html&defang=true` | Exporta |
| `GET /modules`, `PATCH /modules`, `PATCH /modules/{id}` | Catálogo, activar y confirmar licencia |
| `GET /settings`, `PATCH /settings` | Ajustes |
| `PUT /keys/{key_name}`, `DELETE /keys/{key_name}`, `POST /keys/{key_name}/test` | Claves. Solo escritura |
| `GET /cache/stats`, `DELETE /cache`, `DELETE /history` | Mantenimiento |

## 5. WebSocket `/ws/scan/{scan_id}?since={seq}`

Todo evento lleva `seq` creciente, `scan_id`, `ts` y `type`: `scan_started`, `module_started`, `module_result`, `module_error`, `module_skipped`, `score_updated`, `log`, `scan_completed` o `scan_cancelled`. El navegador puede enviar `cancel`.

Al conectar, el servidor reenvía desde `since`. `GET /scans/{id}` indica qué `seq` ya incluye, así que al recargar no se pierde ni se repite nada. Si el navegador se va, el escaneo sigue y queda guardado.

## 6. Datos

| Archivo | Contenido |
|---|---|
| `~/.config/kuntur/.env` | Claves, perfil, licencias y dominios internos |
| `~/.cache/kuntur/kuntur.db` | Caché y cuotas |
| `~/.local/share/kuntur/historial.db` | Escaneos, ajustes de la página y último estado de cada fuente |

Los tres se crean con permisos 600 y son compatibles con las variables `XDG_*`. Se guarda el indicador real: el defang es solo presentación. La retención se aplica al abrir la página y antes de cada escaneo.

## 7. Seguridad

- **Red**: solo `127.0.0.1`. No hay opción para cambiarlo.
- **Otras webs abiertas en el navegador**: se valida `Host` en todo, para frenar DNS rebinding; `Origin` en el WebSocket y en cada cambio; y `X-CSRF-Token` en cada cambio. No hay CORS.
- **CSP**: `default-src 'self'` y conexiones solo al propio servidor. Los estilos en línea están permitidos porque el grafo y el mapa los usan.
- **Salida**: lista de hosts por fuente, HTTPS, sin redirecciones y con un máximo de 10 MB. Hay dos excepciones, y ninguna contacta al objetivo: los hosts de RDAP salen del registro de IANA, y WHOIS usa TCP 43 hacia el servidor que IANA indica para el TLD.
- **Indicadores internos**: el filtro de ESPECIFICACION §3 se aplica en el servidor, también al host de URLs y emails.
- **Claves**: la API devuelve si están configuradas y sus últimos 4 caracteres. Los errores nunca incluyen la URL consultada ni el valor recibido.
- **Texto externo**: React lo escapa, y los informes lo escapan en Markdown y HTML. Los enlaces solo son `https` y desaparecen con DEFANGED en YES.
- **Registros**: el servidor no guarda accesos, porque las rutas pueden incluir el indicador.
