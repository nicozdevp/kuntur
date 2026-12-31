# Seguridad

## Reportar una vulnerabilidad

Repórtala en privado desde la pestaña **Security** del repositorio, con **Report a vulnerability**. No abras un issue público ni incluyas claves o indicadores reales.

## Qué protege Kuntur

- **Modo pasivo:** no contacta al objetivo. Solo consulta a terceros sobre él.
- **Indicadores internos:** las IP no globales, los dominios internos y los nombres de una etiqueta se rechazan antes de cualquier llamada.
- **Salida de red:** HTTPS con una lista de hosts por fuente, sin seguir redirecciones y con un máximo de 10 MB por respuesta. WHOIS usa TCP 43, solo cuando el TLD no ofrece RDAP.
- **Claves:** se leen de variables de entorno o de un archivo con permisos 600. No aparecen en errores, caché ni informes.
- **Texto externo:** se eliminan los caracteres de control en la terminal y se escapa en Markdown.

## Qué no protege

- Cada consulta le revela el indicador a los servicios consultados.
- La caché guarda los indicadores y resultados sin cifrar en `~/.cache/kuntur`, legibles solo por tu usuario.
- Un username con `@` se envía tal como lo escribes.
