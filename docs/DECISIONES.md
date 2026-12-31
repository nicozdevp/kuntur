# Decisiones de diseño

| Decisión | Motivo |
|---|---|
| XposedOrNot en lugar de HIBP | La búsqueda por email de HIBP requiere suscripción pagada |
| Shodan InternetDB en lugar de la API de Shodan | Consultar IPs en la API principal exige membresía pagada |
| URLScan solo busca, Pulsedive solo consulta | Enviar un análisis visita el objetivo y rompe el modo pasivo |
| Solo puntúan las fuentes con veredicto, más pisos | Con un promedio total, una amenaza confirmada quedaba en verde |
| Hudson Rock solo suma en emails | Informa víctimas: un dominio legítimo salía como crítico |
| URLhaus tiene piso solo con la URL exacta | Un sitio legítimo que aloja un archivo ajeno salía como crítico |
| OTX suma 0,4 como máximo | Los pulsos también mencionan infraestructura legítima |
| Sin señales nunca es verde | Que nadie lo conozca, o que las fuentes fallen, no prueba que sea seguro |
| RDAP desde el registro de IANA | `rdap.org` redirige a otros hosts y las redirecciones se rechazan |
| Ventana deslizante para las cuotas | Un token bucket podía superar 4 consultas por minuto en VirusTotal |
| Solo salen indicadores con IP global | `is_private` no cubre `100.64.0.0/10`, el rango de Tailscale |
| Perfil `work` por defecto | 11 fuentes limitan el uso comercial de su plan gratuito |

## Propias de la versión de terminal

| Decisión | Motivo |
|---|---|
| Solo biblioteca estándar de Python | Se instala como un archivo, sin pip ni entornos virtuales |
| Los usernames llevan `@` | La consulta sale de inmediato: `servidor01` sin `@` podría ser un equipo interno |
| Un dominio con TLD no público se rechaza | `srv.empresa.intra` se habría buscado como username en sitios externos |
| Las cuotas se guardan en disco | Cada ejecución es un proceso nuevo |
| Una respuesta con forma inesperada es un error | Si una API cambia, no debe parecer "sin registros" |
| Se eliminan los caracteres de control | Una respuesta externa podría manipular la terminal |
| Las claves van en un archivo con permisos 600 | Funciona en servidores sin escritorio, donde no hay llavero del sistema |
| Sin historial, grafo ni mapa | Es la versión liviana. El informe se guarda con `-o` |


## Propias de la página local

| Decisión | Motivo |
|---|---|
| Usa el motor de la terminal, con hilos, en lugar de `httpx` y `aiosqlite` | Una sola implementación de las fuentes, las cuotas y el puntaje |
| La página compilada está en el repositorio | Para usar Kuntur no hace falta Node. CI comprueba que corresponda al código |
| Las claves van en el mismo `.env` de la terminal, no en el llavero del sistema | Se configuran una vez para las dos |
| Un escaneo hecho en `work` se repite siempre como `work` | Cambiar de perfil no debe liberar un indicador del trabajo hacia fuentes sin licencia |
| Títulos en inglés y explicaciones en español | Los títulos siguen el diseño. Los textos de las fuentes son los de la terminal |
| Las 9 fuentes sin programar muestran `PENDING` | `OFF` significa que la persona la apagó |
| El grafo muestra hasta 6 relaciones por fuente y agrupa el resto | crt.sh puede informar 50 nombres y taparía a las demás |
| Cada nodo dice la relación y la fuente que la afirma | En las aristas, los textos se superponían |
| El detalle muestra la respuesta normalizada, no la original | El motor solo conserva los campos que usa |
| El tipo de un indicador no se cambia a mano | Las reglas de la terminal ya son explícitas: un username lleva `@` |
| Sin opción para escuchar en la red | La página no tiene contraseña |
