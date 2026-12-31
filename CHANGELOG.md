# Cambios

## 0.2.0 (2026-12-31)

Página local, con `kuntur --web`.

- Escaneo en vivo, puntaje explicado, detalle por fuente, grafo de relaciones, mapa, historial y comparación con el escaneo anterior.
- Claves, perfil, dominios internos y fuentes activas desde la página, compartidos con la terminal.
- `./install.sh --web` en Linux y `start.bat` en Windows.
- Informe en HTML, también desde la terminal con `-o informe.html`.
- Los informes incluyen las relaciones que afirma cada fuente.
- Sherlock informa también los sitios sin cuenta.

## 0.1.0 (2026-12-31)

Primera versión de terminal.

- 22 fuentes, consola interactiva y modo de un solo comando.
- Clasificación de IP, dominio, URL, email, hash, dirección Ethereum y username, con o sin defang.
- Puntaje explicado, caché de 6 horas, cuotas persistentes y perfiles `work` y `personal`.
- Exportación a JSON y Markdown.
