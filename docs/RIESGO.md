# Puntaje de riesgo (0–100)

## Por qué no es un promedio simple

La primera versión promediaba todas las fuentes que respondieran, incluidas las que solo dan contexto y las que no conocen el indicador. Con una IP confirmada como servidor de comando y control por Feodo Tracker y las otras 12 fuentes sin hallazgos, daba **16/100, LOW RISK en verde**. Si además la confirmaba ThreatFox, 30/100.

## Fórmula vigente

1. Si ningún módulo terminó en `ok`: `score = null`, etiqueta `NO DATA`.
2. Toma solo los módulos con señal cuyo veredicto sea `malicious`, `suspicious` o `clean`. Los `unknown` y `context` no entran.
3. Si no queda ninguno, nunca se muestra verde:
   - Al menos una fuente con señal respondió `unknown`: `score = 0`, etiqueta `NO SIGNALS`, gris. La interfaz aclara: "Ninguna fuente tiene antecedentes. Eso no prueba que sea seguro".
   - Ninguna fuente con señal pudo responder (fallaron, faltan claves o su lista está vacía): `score = null`, etiqueta `INSUFFICIENT DATA`, gris. La interfaz muestra `RISK: —` y la causa.
4. `score = 100 × Σ(risk × peso) / Σ(peso)`.
5. Descuentos: GreyNoise `clean` (BENIGN o RIOT) × 0,70. Un solo reporte en AbuseIPDB × 0,80.
6. Pisos: si una fuente marca `confirmed`, el puntaje no baja de su piso. Se aplican después de los descuentos.
7. VirusTotal con veredicto `malicious` tiene piso 50 (5 a 9 motores) y 75 con `confirmed` (10 o más).
8. Si una fuente con señal terminó en `error`, `rate_limit` o `timeout`, agrega el tag `PARTIAL`. `skipped` no cuenta como fallo.
9. Redondea al entero más cercano, con ,5 hacia arriba.

La referencia ejecutable es `docs/referencia/score_referencia.py`. Sus casos están en `docs/referencia/casos_score.json` y los comprueban los tests de `kuntur/puntaje.py`. Si cambias una regla, cambia la referencia, los casos y este documento juntos.

## Pesos

| Peso | Fuentes |
|---|---|
| 1,0 | Feodo Tracker |
| 0,9 | MalwareBazaar |
| 0,8 | ThreatFox |
| 0,7 | AbuseIPDB, VirusTotal, Hudson Rock |
| 0,6 | GreyNoise, URLhaus, Hybrid Analysis, Triage |
| 0,5 | URLScan, IPQS, Safe Browsing, PhishTank |
| 0,4 | OTX, Pulsedive, EmailRep |

Censys, Shodan, SecurityTrails, Sherlock, GitHub, Numverify, IPinfo, Team Cymru, RIPE Stat, WHOIS, crt.sh, Wayback, Etherscan y XposedOrNot no pesan: tener puertos abiertos, aparecer en una filtración o existir en una red social no es malicia.

## Pisos

Feodo 90, MalwareBazaar 85, ThreatFox 75 (confianza ≥ 75), URLhaus 75 (en línea), Safe Browsing 75, PhishTank 75 (verificado), VirusTotal 75 (10 o más motores) o 50 (5 a 9).

## Víctima no es lo mismo que atacante

- **Hudson Rock**: aparecer significa que a alguien le robaron credenciales. En `domain` y `username` devuelve `context` con el tag `COMPROMISED CREDENTIALS`, sin sumar. Casi cualquier empresa grande aparece, y un username no identifica a una persona. Solo en `email` suma, como `suspicious`: ahí mide exposición de esa cuenta.
- **URLhaus**: si coincide la URL exacta, es `malicious`. Si solo coincide el host, es `suspicious` con riesgo 0,5, sin piso y con el tag `HOSTS MALWARE URLS`. Sitios legítimos como GitHub alojan archivos subidos por terceros.
- **OTX**: un pulso puede mencionar infraestructura legítima. Su riesgo máximo es 0,4.

## Etiquetas

0–24 `LOW RISK` verde · 25–49 `SUSPICIOUS` ámbar · 50–74 `HIGH RISK` naranja · 75–100 `CRITICAL THREAT` rojo · `NO SIGNALS`, `INSUFFICIENT DATA` y `NO DATA` gris.

Al ordenar indicadores por riesgo, los `null` van al final.

## Tags sin efecto en el puntaje

`NEWLY REGISTERED` (dominio de menos de 30 días), `CLOUD HOSTING` (AWS, GCP, Azure), `BREACHED` (XposedOrNot), `COMPROMISED CREDENTIALS` (Hudson Rock), `HOSTS MALWARE URLS` (URLhaus), `PARTIAL` (alguna fuente con señal falló).

## Transparencia

El overview tiene "Why this score?": lista cada fuente que contó, su aporte, los descuentos y el piso aplicado. En la versión de terminal, los pesos y pisos están en `kuntur/puntaje.py`.
