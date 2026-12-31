# Catálogo de módulos (31)

La versión de terminal consulta 22. Las otras 9 están pendientes: Team Cymru, Censys, SecurityTrails, Google Safe Browsing, PhishTank, Hybrid Analysis, Triage, EmailRep y Numverify.

Revisado el 30-12-2026. Columna **Rev.**: `sí` = límite contrastado con una fuente en línea ese día; `no` = dato sin contrastar, hay que confirmarlo antes de programar.

`Clave`: `sí` obligatoria, `opc` funciona sin ella con menos cuota, `no` no usa.
`Señal`: `sí` puede sumar riesgo, `ctx` solo aporta contexto y tags.

## Funcionan sin clave (11)

| Módulo (`id`) | Tipos | Clave | Señal | Límite | Rev. | Endpoint |
|---|---|---|---|---|---|---|
| WHOIS/RDAP (`rdap`) | domain | no | ctx | Uso moderado | parcial | Servidor del TLD según `https://data.iana.org/rdap/dns.json`; WHOIS (TCP 43) solo si el TLD no tiene RDAP. Ver Particularidades |
| crt.sh (`crtsh`) | domain | no | ctx | Lento e inestable: 1 a la vez, timeout 30 s | no | `https://crt.sh/?q={d}&output=json` |
| Wayback Machine (`wayback`) | domain, url | no | ctx | Uso moderado | no | `https://web.archive.org/cdx/search/cdx?url={u}&output=json&limit=50` |
| Feodo Tracker (`feodo`) | ipv4 | no | sí | Descargar la lista como mucho cada 15 min | sí | `https://feodotracker.abuse.ch/downloads/ipblocklist.json` |
| Team Cymru (`cymru`) | ip | no | ctx | Uso moderado | no | DNS TXT `{ip invertida}.origin.asn.cymru.com`; IPv6 en `origin6.asn.cymru.com` |
| RIPE Stat (`ripestat`) | ip | no | ctx | Uso moderado | no | `https://stat.ripe.net/data/{network-info,abuse-contact-finder}/data.json?resource={ip}` |
| Sherlock Engine (`sherlock`) | username | no | ctx | Local | no | Binario `sherlock`; revisar `sherlock --help` |
| Shodan InternetDB (`internetdb`) | ip | no | ctx | Sin clave, no comercial, datos semanales | sí | `https://internetdb.shodan.io/{ip}` |
| Hudson Rock (`hudsonrock`) | email, domain, username | no | sí en email; ctx en el resto | Sin publicar: 1 por segundo | parcial | `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-{email,domain,username}` |
| XposedOrNot (`xposedornot`) | email | no | ctx | 2 por segundo, 25 por hora, 100 al día | sí | `https://api.xposedornot.com/v1/check-email/{email}` |
| PhishTank (`phishtank`) | url | opc | sí | Pocas al día sin clave | sí | `POST https://checkurl.phishtank.com/checkurl/` |

## Requieren registro gratuito o rinden más con él (20)

| Módulo (`id`) | Tipos | Clave | Señal | Límite gratuito | Rev. | Endpoint |
|---|---|---|---|---|---|---|
| URLhaus (`urlhaus`) | url, domain, ip, hash | sí (abuse.ch) | sí | Uso razonable, no comercial | sí | `POST https://urlhaus-api.abuse.ch/v1/{url,host,payload}/` |
| MalwareBazaar (`malwarebazaar`) | hash | sí (abuse.ch) | sí | Uso razonable, no comercial | sí | `POST https://mb-api.abuse.ch/api/v1/` |
| ThreatFox (`threatfox`) | ip, domain, url, hash | sí (abuse.ch) | sí | Uso razonable, no comercial | sí | `POST https://threatfox-api.abuse.ch/api/v1/` |
| AbuseIPDB (`abuseipdb`) | ip | sí | sí | 1.000/día | no | `https://api.abuseipdb.com/api/v2/check` |
| VirusTotal (`virustotal`) | ip, domain, url, hash | sí | sí | 500/día y **4/min**, no comercial | sí | `https://www.virustotal.com/api/v3/{ip_addresses,domains,urls,files}/{id}` |
| GreyNoise (`greynoise`) | ipv4 | opc | sí | **50 por semana**; 10 al día sin clave | sí | `https://api.greynoise.io/v3/community/{ip}` |
| URLScan (`urlscan`) | url, domain | sí | sí | 1.000 búsquedas/día según un tercero; leer `/api/v1/quotas` | parcial | `https://urlscan.io/api/v1/search?q=…` **solo búsqueda** |
| IPinfo (`ipinfo`) | ip | opc | ctx | API heredada: 50.000/mes con token, 1.000/día sin él | sí | `https://ipinfo.io/{ip}/json` |
| AlienVault OTX (`otx`) | ip, domain, url, hash | sí | sí | Confirmar | no | `https://otx.alienvault.com/api/v1/indicators/{tipo}/{valor}/general` |
| Pulsedive (`pulsedive`) | ip, domain, url | sí | sí | 50/día, 500/mes, 1/s | sí | `https://pulsedive.com/api/indicator.php` **no `analyze.php`** |
| Google Safe Browsing (`safebrowsing`) | url | sí | sí | Solo uso no comercial; confirmar cuota | parcial | `GET https://safebrowsing.googleapis.com/v5/urls:search?urls=…` (v4 está obsoleta) |
| Hybrid Analysis (`hybridanalysis`) | hash | sí | sí | 200/min, 2.000/h. Puede exigir validación de la cuenta | parcial | `https://hybrid-analysis.com/api/v2/search/hash`, `User-Agent: Falcon Sandbox` |
| Triage (`triage`) | hash | sí | sí | Confirmar acceso gratuito | no | `https://tria.ge/api/v0/search?query=sha256:{h}` |
| Censys (`censys`) | ip, domain | sí | ctx | 100 créditos/mes, solo consultas directas | sí | `https://api.platform.censys.io/v3/global/asset/host/{ip}` |
| IPQualityScore (`ipqs`) | ip | sí | sí | 35/día | sí | `https://ipqualityscore.com/api/json/ip/{clave}/{ip}` |
| SecurityTrails (`securitytrails`) | domain | sí | ctx | **Plan gratuito dudoso**: su página de precios ya no lo lista. Nace en `OFF` | sí | `https://api.securitytrails.com/v1/domain/{d}` |
| EmailRep (`emailrep`) | email | opc | sí | 10/día, 250/mes con clave, según un tercero | parcial | `https://emailrep.io/{email}`, `User-Agent` obligatorio |
| Numverify (`numverify`) | phone | sí | ctx | 100/mes | sí | `https://apilayer.net/api/validate`; confirmar host y HTTPS |
| GitHub (`github`) | username | opc | ctx | 60/h sin token | no | `https://api.github.com/users/{u}` |
| Etherscan (`etherscan`) | crypto_address | sí | ctx | 100.000/día; usar 3 por segundo | sí | `https://api.etherscan.io/v2/api?chainid=1&…` |

## Uso en el trabajo

Cada módulo declara `work_use`. Revisado el 30-12-2026 en los términos publicados; no es asesoría legal.

| `work_use` | Módulos | Comportamiento con el perfil `work` |
|---|---|---|
| `restricted` (11) | VirusTotal, Google Safe Browsing, URLhaus, MalwareBazaar, ThreatFox, AbuseIPDB, GreyNoise, AlienVault OTX, Censys, Etherscan, XposedOrNot | Nace en `OFF` con motivo `LICENSE`. No hace ninguna llamada hasta que el usuario confirme en SETTINGS que tiene licencia o permiso |
| `allowed` (4) | Feodo Tracker, Shodan InternetDB, URLScan, Sherlock Engine | Activo. No permite vender un producto hecho con InternetDB; en URLScan, consultar antes si el volumen es alto |
| `unverified` (16) | Los demás | Activo si está configurado, con el aviso "Términos sin confirmar". Confirma sus términos antes de programarlo y muévelo a la fila que corresponda |

Motivos de `restricted`:

- **VirusTotal**: la API pública no se puede usar en flujos de negocio que no aporten archivos nuevos. [Términos](https://docs.virustotal.com/reference/public-vs-premium-api)
- **Safe Browsing**: solo uso no comercial; para lo demás Google ofrece Web Risk. [Términos](https://developers.google.com/safe-browsing/v4.md)
- **URLhaus, MalwareBazaar, ThreatFox**: gratis sin fines de lucro; el uso comercial puede requerir suscripción de Spamhaus. Feodo Tracker es CC0 y no tiene ese límite. [Términos](https://abuse.ch/terms-of-use/)
- **AbuseIPDB**: el plan gratuito no se puede usar con fines comerciales. [Términos](https://www.abuseipdb.com/legal)
- **GreyNoise**: la suscripción gratuita es para fines no comerciales. [Términos](https://greynoise.io/terms)
- **AlienVault OTX**: gratis para uso no comercial. [Términos](https://levelblue.com/terms/otx-eula)
- **Censys**: el plan gratuito excluye incluso los fines internos de una empresa. [Términos](https://censys.com/terms-of-service/)
- **Etherscan**: los planes gratuitos son solo para uso personal y de investigación. [Términos](https://etherscan.io/apiterms)
- **XposedOrNot**: su API gratuita se describe como de uso personal y bajo volumen. [Documentación](https://xon-beta.pages.dev/api_doc)

El perfil se elige con `USAGE_PROFILE` (`work` por defecto, o `personal`). Con `personal` ningún módulo se apaga por licencia. Una clave gratuita personal no cambia los términos, así que no cuenta como licencia en `work`.

## Registro de claves

| Variable | Sirve para | Dónde se obtiene |
|---|---|---|
| `ABUSECH_AUTH_KEY` | URLhaus, MalwareBazaar y ThreatFox | https://auth.abuse.ch/ |
| `VIRUSTOTAL_API_KEY` | VirusTotal | https://www.virustotal.com/gui/join-us |
| `ABUSEIPDB_API_KEY` | AbuseIPDB | https://www.abuseipdb.com/register |
| `OTX_API_KEY` | AlienVault OTX | https://otx.alienvault.com/ |
| `URLSCAN_API_KEY` | URLScan | https://urlscan.io/user/signup |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Safe Browsing | https://console.cloud.google.com/ |
| `GREYNOISE_API_KEY` | GreyNoise (opcional) | https://viz.greynoise.io/signup |
| `IPINFO_TOKEN` | IPinfo (opcional) | https://ipinfo.io/signup |
| `IPQS_API_KEY` | IPQualityScore | https://www.ipqualityscore.com/create-account |
| `PULSEDIVE_API_KEY` | Pulsedive | https://pulsedive.com/register |
| `HYBRID_ANALYSIS_API_KEY` | Hybrid Analysis | https://www.hybrid-analysis.com/signup |
| `TRIAGE_API_KEY` | Triage | https://tria.ge/signup |
| `CENSYS_PAT` | Censys | https://platform.censys.io/ |
| `EMAILREP_API_KEY` | EmailRep (opcional) | https://emailrep.io/key |
| `NUMVERIFY_API_KEY` | Numverify | https://numverify.com/signup |
| `GITHUB_TOKEN` | GitHub (opcional, sin permisos) | https://github.com/settings/tokens |
| `ETHERSCAN_API_KEY` | Etherscan | https://etherscan.io/register |
| `SECURITYTRAILS_API_KEY` | SecurityTrails (si logras una cuenta gratuita) | https://securitytrails.com/ |
| `PHISHTANK_APP_KEY` | PhishTank (solo cuentas antiguas; el registro está cerrado) | https://phishtank.org/ |

Comprueba que cada enlace abra antes de mostrarlo en la app.

## Particularidades

- **Feodo Tracker**: el 30-12-2026 su página avisaba que los conjuntos de datos estaban vacíos. Con lista vacía devuelve `skipped` con `error_code="empty_dataset"` y badge `NO DATA`: no opinó. Con datos y sin coincidencia, `ok` + `unknown`. Nunca digas que una IP está limpia por no aparecer ahí.
- **WHOIS/RDAP**: no uses `rdap.org`, que responde con un 302 hacia otro host y choca con la regla de no seguir redirecciones. Descarga el registro de IANA (formato en RFC 9224), guárdalo 24 h y elige el servidor por TLD. Solo se aceptan los hosts HTTPS que figuran en ese archivo. Si el TLD no está, usa WHOIS: consulta `whois.iana.org`, toma el servidor de su campo `refer` y valida que resuelva a una IP pública. Incluye una copia del registro para arrancar sin internet.
- **abuse.ch**: una sola clave (`Auth-Key` en el encabezado) sirve para tres módulos. En el trabajo puede requerir suscripción (ver Uso en el trabajo).
- **VirusTotal**: el límite que molesta es 4 por minuto. Con más de 4 indicadores se encola, y la interfaz muestra el tiempo estimado (ver ARQUITECTURA §3). Solo consultas; nunca subir archivos ni pedir análisis de una URL. El id de una URL es base64url sin relleno.
- **URLScan**: enviar un escaneo hace que visiten el objetivo y puede publicar la URL. Por eso solo se buscan escaneos existentes.
- **GreyNoise**: su documentación dice que las cuentas creadas con correos gratuitos (Gmail, Hotmail y similares) no tienen acceso por clave de API. Confirma si aún responde sin clave; si no, déjalo en `OFF`. Con 50 por semana, usa `run_policy="on_signal"`: corre en la segunda etapa, solo si otra fuente ya dio señal, o cuando el usuario lo pide desde el detalle. Un 404 significa "no visto", es decir `unknown`.
- **IPinfo**: usa la API heredada porque entrega ciudad y coordenadas. La versión Lite es ilimitada, pero solo da país. Si falla la heredada, usa Lite y marca el país en el mapa.
- **IPQS**: la clave va en la ruta. Ocúltala en logs y errores.
- **XposedOrNot** reemplaza a HIBP, cuya búsqueda por email exige suscripción pagada. Aporta el tag `BREACHED` y no suma riesgo.
- **Safe Browsing**: v5 responde HTTP 200 con `threats` vacío si no hay coincidencias. Respeta `cacheDuration` como vigencia de la caché, en lugar de las 6 h. Envía la URL completa a Google; `hashes:search` envía solo prefijos, pero obliga a canonicalizar la URL. Confirma el nombre exacto del parámetro repetido y la codificación de la respuesta antes de programar.
- **ThreatFox**: acepta solo coincidencias exactas. Para una IP compara la parte anterior al puerto. Descarta coincidencias parciales.
- **URLhaus**: guarda en `facts` si coincidió la URL exacta, el host o el hash, porque el veredicto cambia.
- **Hudson Rock**: informa víctimas de robo de credenciales, no malicia del dominio (ver RIESGO). Muestra la fecha de la infección. No muestres contraseñas, ni siquiera parciales.
- **Sherlock**: produce falsos positivos. Di "posible cuenta", no "cuenta confirmada", y no afirmes que cuentas con igual nombre son de la misma persona.
- **Etherscan**: tiene tipo propio, `crypto_address`.

## Mapa a veredicto

| Fuente | `malicious` | `suspicious` | `clean` | `risk` |
|---|---|---|---|---|
| Feodo, MalwareBazaar | aparece | – | nunca | 1, `confirmed` |
| ThreatFox | coincidencia exacta | – | nunca | confianza/100; `confirmed` si ≥ 75 |
| URLhaus, URL exacta | aparece | – | nunca | 1; `confirmed` si está en línea, 0,7 si no |
| URLhaus, hash | aparece | – | nunca | 1, sin `confirmed` |
| URLhaus, solo el host (dominio o IP) | – | aparece | nunca | 0,5, sin `confirmed` |
| Safe Browsing | coincide | – | nunca | 1, `confirmed` |
| PhishTank | en la base y verificado | en la base sin verificar | nunca | 1 `confirmed` / 0,4 |
| AbuseIPDB | puntaje ≥ 75 | 1–74 | nunca con 0 reportes: `unknown` | puntaje/100 |
| VirusTotal | ≥ 5 motores | 1–4 | 0 con análisis de menos de 90 días | min(1, detecciones/10); `confirmed` si ≥ 10 |
| GreyNoise | `malicious` | – | `benign` o RIOT | 1 / 0 |
| IPQS | ≥ 85 | 60–84 | < 60 | puntaje/100; 0 si `clean` |
| Hybrid Analysis, Triage | veredicto malicioso | sospechoso | sin amenaza | 1 / 0,5 / 0 |
| URLScan | veredicto malicioso en un escaneo previo | – | nunca | 0,8 |
| OTX | – | en 1 o más pulsos | nunca | min(0,4, pulsos/10) |
| Pulsedive | `critical`, `high` | `medium`, `low` | `none` | 1 / 0,75 / 0,5 / 0,25 / 0 |
| EmailRep | – | `suspicious` | reputación alta | 0,6 / 0 |
| Hudson Rock, email | – | aparece | nunca | 1 |
| Hudson Rock, domain y username | – | – | – | `context` siempre |

Todo lo que no calce es `unknown`. Las fuentes `ctx` devuelven `context`.
