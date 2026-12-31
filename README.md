# Kuntur

Investiga indicadores de compromiso (IOC) desde la terminal de Linux o desde una página local en tu navegador. Escribes una IP, un dominio, una URL, un hash, un email o un username; Kuntur consulta varias fuentes OSINT en paralelo y entrega un puntaje de riesgo con su explicación.

*Kuntur* es cóndor en quechua: observa desde lejos. La herramienta nunca contacta al objetivo, solo pregunta a terceros por él.

![Página local de Kuntur con una IP de la lista pública de Feodo Tracker](docs/referencia/web.png)

- **Dos formas de usarla:** la terminal es un solo archivo sin dependencias. La página local es opcional y comparte claves, perfil, caché y cuotas con ella.
- **Solo necesita Python 3.11 o superior.** La página viene compilada, así que no hace falta Node.
- **Funciona sin claves:** 12 fuentes no las exigen. Para tener un puntaje útil conviene agregar algunas, porque casi todas las que opinan sobre riesgo piden una.
- **Cuida tu red:** las IP privadas, los rangos de VPN y los dominios internos no salen de tu equipo.
- **Honesta con la duda:** "sin registros" nunca aparece como seguro.

## Estado

| Parte | Estado |
|---|---|
| Versión de terminal | Funciona, con 22 de las 31 fuentes del catálogo |
| Página local | Funciona, con las mismas 22 fuentes, historial, comparación, grafo y mapa |

Probadas con respuestas reales el 31-12-2026: RIPE Stat, IPinfo, Shodan InternetDB, Feodo Tracker, RDAP, crt.sh y Hudson Rock. Las otras 15 solo tienen tests con respuestas ficticias. Si una fuente devuelve algo inesperado, Kuntur lo muestra como error y sigue con las demás.

## Instalar

```bash
git clone https://github.com/nicozdevp/kuntur.git
cd kuntur
./install.sh --web
```

Eso instala la terminal y la página local. Si solo quieres la terminal, sin dependencias, usa `./install.sh`.

Queda en `~/.local/bin/kuntur`. Con `--web`, sus dependencias van a un entorno propio en `~/.local/share/kuntur/venv`. En Ubuntu puede hacer falta `sudo apt install python3-venv`.

**Actualizar:** `git pull` y repite el mismo comando. **Desinstalar:** borra `~/.local/bin/kuntur` y `~/.local/share/kuntur`, que también contiene el historial.

**Windows:** abre `start.bat`. Instala lo necesario la primera vez y abre la página local.

## Usar la página local

```bash
kuntur --web                      # abre http://127.0.0.1:8080
kuntur --web --puerto 9000        # si el 8080 está ocupado
kuntur --web --sin-navegador      # no abre el navegador
```

Solo se puede abrir desde tu propio equipo. Se cierra con Ctrl+C en la terminal.

- **Claves y perfil:** se configuran en SETTINGS y valen también para la terminal.
- **Fuentes:** elige una en la barra lateral para apagarla, ver su cuota o consultarla de nuevo.
- **Historial:** guarda los escaneos durante 30 días en `~/.local/share/kuntur`. Abrir uno no consulta nada.
- **Atajos:** `Ctrl+Enter` ejecuta, `Ctrl+K` busca, `Ctrl+Shift+L` limpia el registro y `Esc` cierra un panel.

## Usar la terminal

```bash
kuntur                                          # abre la consola interactiva
kuntur 8.8.8.8 example.com                      # consulta directa
kuntur 'hxxps://ejemplo[.]com/a' @usuario       # acepta defang; los usernames llevan @
kuntur -f iocs.txt -o informe.md                # desde un archivo, con informe
cat iocs.txt | kuntur -f - --json | jq '.observables[].score'
kuntur --fuentes                                # qué fuentes están listas
kuntur --help
```

Admite hasta 10 indicadores por consulta. Ejemplo de salida, con datos ficticios:

```
203[.]0[.]113[.]45  ipv4
RISK 93/100  ███████████████████░  CRITICAL THREAT
Tags: DemoStealer

  RIPE Stat           CONTEXT     AS64500 · 203.0.113.0/24
  AbuseIPDB           MALICIOUS   confianza 96%, 214 reportes en 90 días
  ThreatFox           MALICIOUS   DemoStealer, botnet_cc, confianza 90%

Por qué este puntaje
  abuseipdb: riesgo 0.96 × peso 0.7
  threatfox: riesgo 0.90 × peso 0.8
```

Códigos de salida: `0` consulta hecha, `1` error de archivo, `2` ningún indicador válido o uso incorrecto, `130` interrumpida con Ctrl+C.

## Claves y perfiles

```bash
kuntur --configurar      # crea ~/.config/kuntur/.env con permisos 600
```

Abre ese archivo y agrega las claves que tengas, o hazlo desde SETTINGS en la página local. `kuntur --fuentes` muestra dónde obtener cada una. También puedes usar variables de entorno con los mismos nombres.

| Perfil | Cuándo usarlo | Fuentes |
|---|---|---|
| `work` (por defecto) | Indicadores que vienen de tu trabajo | Apaga las que no permiten uso comercial gratuito, como VirusTotal y AbuseIPDB |
| `personal` | Laboratorio, estudio y casos propios | Todas las que tengan clave |

Cámbialo con `USAGE_PROFILE` en ese archivo o con `--perfil personal`. Si tu organización tiene licencia de una fuente, agrégala en `KUNTUR_LICENSED`.

Agrega los dominios de tu organización en `KUNTUR_INTERNAL_DOMAINS` para que nunca se envíen.

## Fuentes

| Grupo | Sin clave | Con clave gratuita |
|---|---|---|
| IP y red | RIPE Stat, IPinfo, Shodan InternetDB, Feodo Tracker, GreyNoise | AbuseIPDB, IPQualityScore |
| Dominio y URL | WHOIS/RDAP, crt.sh, Wayback Machine | URLScan |
| Malware y agregadores | | VirusTotal, URLhaus, MalwareBazaar, ThreatFox, AlienVault OTX, Pulsedive |
| Personas | Hudson Rock, XposedOrNot, GitHub, Sherlock* | |
| Blockchain | | Etherscan |

\* [Sherlock](https://github.com/sherlock-project/sherlock) es un programa aparte: `pipx install sherlock-project`.

Los límites y términos de cada fuente están en [docs/MODULOS.md](docs/MODULOS.md).

## Puntaje

| Puntaje | Etiqueta |
|---|---|
| 75 a 100 | `CRITICAL THREAT` |
| 50 a 74 | `HIGH RISK` |
| 25 a 49 | `SUSPICIOUS` |
| 0 a 24 | `LOW RISK` |
| 0 | `NO SIGNALS`: las fuentes respondieron y ninguna lo conoce |
| — | `INSUFFICIENT DATA` o `NO DATA`: no hubo con qué opinar |

Es un promedio ponderado de las fuentes que opinan. Un hallazgo confirmado fija un mínimo. Las reglas completas están en [docs/RIESGO.md](docs/RIESGO.md).

## Uso responsable y privacidad

Cada consulta le revela el indicador a servicios externos. Investiga emails y usernames solo cuando sean tuyos, de tu organización o parte de un caso autorizado, y confirma que la política de tu organización permite enviar indicadores a estos servicios.

Si una URL trae credenciales, tokens o un email, Kuntur pregunta antes de enviarla. Los resultados se guardan 6 horas en `~/.cache/kuntur`; bórralos con `kuntur --borrar-cache`. Más detalles en [SECURITY.md](SECURITY.md).

## Documentación

[Especificación](docs/ESPECIFICACION.md) · [Arquitectura](docs/ARQUITECTURA.md) · [Hoja de ruta](docs/HOJA-DE-RUTA.md) · [Decisiones](docs/DECISIONES.md)

## Desarrollo

```bash
pip install -e '.[web]' httpx
python3 -m unittest      # los tests no salen a internet
ruff check .

cd frontend              # solo para cambiar la página
npm ci
npm test -- --run
npm run build            # actualiza kuntur/web/estatico
```

| Archivo | Contenido |
|---|---|
| `kuntur/clasificador.py` | Tipos, defang y filtro de indicadores internos |
| `kuntur/fuentes.py` | Una función por fuente, con sus límites y términos |
| `kuntur/motor.py` | Consultas en paralelo, etapas y tiempo máximo |
| `kuntur/puntaje.py` | Puntaje de riesgo |
| `kuntur/red.py`, `almacen.py` | HTTPS, caché y cuotas |
| `kuntur/salida.py`, `cli.py` | Terminal, exportación y argumentos |
| `kuntur/grafo.py` | Relaciones que informan las fuentes |
| `kuntur/web/` | Servidor local, escaneos en vivo, historial y página compilada |
| `frontend/` | Código de la página, en React y TypeScript |

La lista de TLD proviene de la [Public Suffix List](https://publicsuffix.org/).

## Licencia

[MIT](LICENSE). Las licencias de lo que incluye la página están en [licencias.md](kuntur/web/estatico/licencias.md) y [licencias-fuentes.txt](kuntur/web/estatico/licencias-fuentes.txt). El grafo usa [React Flow](https://reactflow.dev/).
