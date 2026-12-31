# Seguridad

## Reportar una vulnerabilidad

Repórtala en privado desde la pestaña **Security** del repositorio, con **Report a vulnerability**. No abras un issue público ni incluyas claves o indicadores reales.

## Qué protege Kuntur

- **Modo pasivo:** no contacta al objetivo. Solo consulta a terceros sobre él.
- **Indicadores internos:** las IP no globales, los dominios internos y los nombres de una etiqueta se rechazan antes de cualquier llamada.
- **Salida de red:** HTTPS con una lista de hosts por fuente, sin seguir redirecciones y con un máximo de 10 MB por respuesta. WHOIS usa TCP 43, solo cuando el TLD no ofrece RDAP.
- **Claves:** se leen de variables de entorno o de un archivo con permisos 600. No aparecen en errores, caché ni informes.
- **Texto externo:** se eliminan los caracteres de control en la terminal y se escapa en Markdown y HTML.

## Página local

- **Solo en tu equipo:** escucha en `127.0.0.1`, sin opción para abrirla a la red.
- **Otras webs abiertas en el navegador:** se validan `Host` y `Origin`, y todo cambio exige un token que se renueva en cada inicio. No hay CORS.
- **Contenido:** la política CSP bloquea scripts y recursos de otros sitios. Las fuentes tipográficas y el mapa vienen incluidos, y no hay telemetría.
- **Claves:** se pueden guardar y borrar, pero la API solo devuelve los últimos 4 caracteres.

## Qué no protege

- Cada consulta le revela el indicador a los servicios consultados.
- La caché guarda los indicadores y resultados sin cifrar en `~/.cache/kuntur`, legibles solo por tu usuario.
- La página local no pide contraseña: otro usuario o programa del mismo equipo puede abrirla mientras esté en marcha. No la uses en un servidor compartido.
- El historial de la página se guarda sin cifrar en `~/.local/share/kuntur`, legible solo por tu usuario, durante 30 días.
- Un username con `@` se envía tal como lo escribes.
