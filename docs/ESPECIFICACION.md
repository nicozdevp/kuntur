# Especificación funcional y visual

Diseño original de la página local. La terminal comparte la clasificación (§3), las fuentes y el puntaje. Donde lo construido difiere de este documento, vale [DECISIONES.md](DECISIONES.md).

## 1. Qué hace

La persona escribe uno o varios indicadores separados por `|` o por saltos de línea. La app los clasifica, consulta en paralelo las fuentes compatibles, muestra el avance en vivo y entrega por cada indicador: un puntaje de riesgo, etiquetas, detalle por fuente, un grafo de relaciones y su ubicación. Guarda el historial y exporta informes.

Nombre: `KUNTUR // OSINT & IOC INVESTIGATOR`. Subtítulo: `v2.0.0 — Local Instance`.

Fuera de alcance: login, roles, multiusuario, SIEM/SOAR, escaneo activo, subida de archivos, uso de modelos de lenguaje.

## 2. Stack

| Capa | Elección |
|---|---|
| Backend | Python 3.11+, FastAPI, asyncio, httpx, Pydantic v2, aiosqlite |
| Tiempo real | WebSockets |
| Frontend | React 18, Vite, TypeScript, Tailwind, Lucide React |
| Estado | Zustand |
| Datos | TanStack Query |
| Grafo | React Flow (paquete `@xyflow/react`) |
| Mapa | react-simple-maps, con el TopoJSON incluido en el proyecto |
| Fuentes | Inter y JetBrains Mono incluidas en el build (`@fontsource`) |
| Tests | pytest, pytest-asyncio, respx / vitest, @testing-library/react |
| Entrega | FastAPI sirve el build de Vite. `start.bat` (principal), `start.sh`, `docker-compose.yml` opcional |

## 3. Tipos de indicador

| Tipo | Detección |
|---|---|
| `ipv4`, `ipv6` | `ipaddress`. Acepta `IP:puerto` y `[IPv6]:puerto`: guarda el puerto aparte e investiga la IP. Solo IPs públicas (ver filtro) |
| `url` | Esquema `http` o `https` |
| `email` | Un `@` interno y dominio válido |
| `hash` | 32, 40 o 64 hexadecimales: MD5, SHA-1, SHA-256 |
| `crypto_address` | `0x` + 40 hexadecimales (Ethereum) |
| `phone` | E.164. Sin `+` solo se acepta si hay país por defecto en SETTINGS |
| `domain` | Nombre con TLD válido, admite IDN en punycode. Acepta `dominio:puerto`, igual que la IP |
| `username` | Prefijo `@`, o lo que quede sin clasificar y cumpla `[A-Za-z0-9_.-]{2,40}` |

- El orden de la tabla es el orden de evaluación. `0x…` se evalúa antes que `hash`.
- La entrada puede venir con defang (`hxxp`, `[.]`, `(.)`, `[@]`). Se normaliza antes de clasificar.
- `john.smith` puede ser dominio o username: si el final no es un TLD válido, es username. El chip permite cambiar el tipo a mano.
- El campo es de varias líneas. Se ignoran las líneas vacías. Una URL que contenga `|` debe traerlo como `%7C`.
- Máximo 10 indicadores por escaneo. Los duplicados se eliminan. Los inválidos se muestran con su motivo y no bloquean a los demás.

### Filtro de indicadores internos

Se rechaza, con su motivo y sin enviar nada a terceros:

- Toda IP que no sea global (`not ip.is_global`) o que sea multicast. No basta con `is_private`: `100.64.0.0/10`, el rango que usa Tailscale, devuelve `False`. Las IPv4 dentro de IPv6 (`::ffff:10.0.0.1`) se evalúan como IPv4.
- URLs y emails cuyo host sea una de esas IPs, y hosts IPv4 escritos en forma no estándar (`http://2130706433/`, `http://0x7f.1/`).
- Nombres de una sola etiqueta (`servidor01`) dentro de una URL o email. Escritos solos se clasifican como username: el chip lo muestra antes de ejecutar.
- Dominios bajo `INTERNAL_SUFFIXES`, en `config.py`. Por defecto: `local`, `localhost`, `internal`, `lan`, `home`, `corp`, `intranet`, `home.arpa`, `ts.net`. El usuario agrega en SETTINGS los dominios internos de su organización.

La comparación de sufijos es por etiquetas completas: `milocal.com` y `notts.net` no se bloquean. Los casos de prueba están en `docs/referencia/casos_filtro.json`.

## 4. Diseño visual

| Uso | Valor |
|---|---|
| Fondo base | `#0b0e14` |
| Sidebar | `#0f141c` |
| Cards | `#141a23`, borde `1px solid #232e3d`, radio 6–8px |
| Sub-cards / consola | `#18202c` / `#0c1017` |
| Acento / hover | `#0ea5e9` / `#0284c7` |
| Éxito | `#10b981`, `#22c55e`; pill `#0d2b24` borde `#166534` |
| Crítico | `#ef4444`; pill `#3b1219` borde `#7f1d1d` |
| Riesgo alto | `#f97316` |
| Advertencia | `#f59e0b` |
| Texto / atenuado | `#f1f5f9` / `#8b9bb4`, `#64748b` |

Inter para la interfaz. JetBrains Mono para IPs, hashes, logs, puntajes y nodos. Sobrio, sin neones. El color nunca es la única señal: cada estado lleva texto.

Define estos valores como tokens de Tailwind. No repitas hexadecimales en componentes.

## 5. Pantalla (escritorio)

`docs/referencia/mockup.png` y `mockup-detalle.png` muestran el aspecto buscado, con datos ficticios. Si difieren de este documento, vale el documento. No copies sus datos a la app.

**Header.** Izquierda: silueta de cóndor (ver mockup), título, subtítulo. Derecha: pill `LOCAL CACHE: ON (6h)` clickeable, toggle `DEFANGED: YES/NO`, pill `PROFILE: WORK | PERSONAL` que abre SETTINGS, historial, `EXPORT: JSON | MARKDOWN | HTML`, `SETTINGS`.

**Sidebar (~260px).** Título `API MODULES`, búsqueda por nombre, `Enable all configured` / `Disable all` (nunca activa los que están en `LICENSE`), 9 grupos colapsables (estado en `localStorage`) y pie fijo con `SQLite Cache: X entries` y botón para limpiarla.

| Grupo | Módulos |
|---|---|
| NETWORK & IP (9) | Team Cymru, RIPE Stat, Feodo Tracker, AbuseIPDB, GreyNoise, IPinfo, Shodan InternetDB, IPQualityScore, Censys |
| DOMAIN & DNS (4) | WHOIS/RDAP, crt.sh, Wayback Machine, SecurityTrails |
| URL (4) | URLScan, Google Safe Browsing, PhishTank, URLhaus |
| HASH & MALWARE (4) | VirusTotal, MalwareBazaar, Hybrid Analysis, Triage |
| AGGREGATORS (3) | AlienVault OTX, Pulsedive, ThreatFox |
| USERNAME (2) | Sherlock Engine, GitHub |
| EMAIL (3) | XposedOrNot, EmailRep, Hudson Rock |
| PHONE (1) | Numverify |
| BLOCKCHAIN (1) | Etherscan |

Los números se calculan del catálogo real. Las cifras de los bocetos (`164 SITES`, `400+`) son ejemplos: muestra la cantidad que informe la herramienta instalada.

Badges: `OK` verde, `NO KEY` ámbar, `NOT INSTALLED` gris, `ERROR` y `LIMIT` rojo, `OFF` atenuado, `LICENSE` atenuado (apagado por los términos de uso, ver MODULOS), `NO DATA` gris (la fuente funciona pero publica un conjunto vacío). `OK` solo aparece si la última consulta real funcionó; antes de la primera, `READY`.

**Panel principal, 4 filas.**

1. `SEARCH TARGET`: campo multi-IOC, botón `RUN MULTI-IOC RECON`, chips con el tipo detectado.
2. `INVESTIGATION OVERVIEW`: selector de indicador si hay varios, donut `RISK: XX/100` con etiqueta (gris y `RISK: —` si no hay puntaje), tags, ASN, ubicación, hosting y botón para comparar con el escaneo anterior.
3. Dos columnas: `SHERLOCK USERNAME CROSS-CHECK` (lista con scroll, filtro "solo encontrados", barra X/Y) y `MULTI-API THREAT REPUTATION` (sub-cards en 3 columnas; click abre el detalle con JSON).
4. Dos columnas: `LIVE RECON CONSOLE LOGS` (en vivo, niveles por color, copiar, limpiar) y `RELATIONSHIP GRAPH & GEOLOCATION` (grafo 65%, mapa 35%).

Cuando no hay username en el escaneo, la columna de Sherlock muestra un estado vacío breve y la reputación ocupa el ancho sobrante.

**Detalle de módulo (drawer).** Descripción, estado, última ejecución, cuota usada, resultado, JSON, "re-ejecutar solo este módulo" y enlace de registro si falta la clave.

**Varios indicadores.** Cada uno tiene su propio puntaje. El overview abre en el de mayor riesgo y el historial guarda ese máximo. Nunca se promedian entre sí.

## 6. Estados y comportamiento

- Carga: skeleton por card, spinner en RUN, progreso `X/Y` módulos.
- Cancelar: botón visible durante la ejecución. Conserva los resultados ya recibidos.
- Re-ejecutar módulo: ignora la caché solo para ese módulo y recalcula el puntaje.
- Errores: aviso no bloqueante con reintento. Si todo falla, card `NO DATA` con la causa y enlace a SETTINGS.
- Historial: últimos 20 escaneos. Abrir uno no consume cuota.
- Comparación: con el escaneo anterior del mismo indicador. Muestra cambios de puntaje, tags y veredictos.
- Atajos: `Ctrl+Enter` ejecutar, `Esc` cerrar, `Ctrl+K` búsqueda rápida. Para limpiar logs usa `Ctrl+Shift+L`, porque `Ctrl+L` es la barra de direcciones del navegador.
- Primera ejecución sin claves: banner "Configura tus API keys gratuitas" con enlace a SETTINGS, que se puede cerrar y no bloquea.
- Accesibilidad: todo usable con teclado, foco visible, `prefers-reduced-motion`.
- Bajo 1100px, las filas de dos columnas pasan a una y la sidebar se oculta tras un botón.

## 7. Grafo

- Nodos: indicador consultado, IP, dominio, ASN, hash, familia de malware, email, username, organización.
- Aristas solo de datos recibidos, con la relación y la fuente que la afirma. Nunca relaciones inferidas.
- Máximo 60 nodos; el resto se agrupa en "+N más". Click en un nodo ofrece copiarlo o investigarlo, sin lanzar el escaneo solo.

## 8. SETTINGS

Claves (estado y últimos 4 caracteres, botón de prueba que avisa que gasta una consulta, enlace de registro), TTL de caché (6 h), tiempo base por escaneo (60 s, ver ARQUITECTURA §3), dominios internos, perfil de uso (`work` o `personal`), confirmación de licencia por módulo con fecha ("Tengo licencia o permiso para usar esta fuente en el trabajo"), retención (30 días), país telefónico por defecto, módulos activos, borrar caché, borrar historial.

## 9. Exportación

- JSON: resultado completo con `schema_version`.
- Markdown y HTML: resumen, puntaje con la explicación de qué fuentes lo formaron, tabla por fuente, relaciones, fecha en UTC, módulos omitidos y su motivo.
- El HTML es un solo archivo, sin scripts ni recursos externos.
- Respetan el toggle DEFANGED en Markdown y HTML. El JSON incluye ambos valores, `value` y `value_defanged`.
- Con DEFANGED en NO, los indicadores tampoco salen como enlaces clickeables.
- Nunca incluyen claves.
- Nombre: `kuntur_<tipo>_<AAAAMMDD-HHMMSS>.<ext>`, sin el indicador, porque puede ser un dato personal.
