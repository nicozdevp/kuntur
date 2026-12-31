# Hoja de ruta

## Versión de terminal

- [x] Clasificador, defang y filtro de indicadores internos
- [x] Puntaje con los casos de referencia
- [x] 22 de las 31 fuentes, con caché y cuotas
- [x] Exportación a JSON y Markdown
- [x] Prueba con respuestas reales de 7 fuentes
- [ ] Prueba con respuestas reales de las otras 15
- [ ] Las 9 fuentes restantes: Team Cymru, Censys, SecurityTrails, Google Safe Browsing, PhishTank, Hybrid Analysis, Triage, EmailRep y Numverify

## Aplicación web

Todavía no hay código. El diseño está en [ESPECIFICACION.md](ESPECIFICACION.md) y [ARQUITECTURA.md](ARQUITECTURA.md).

1. **Base:** FastAPI en loopback, base de datos, validación de `Host`, `Origin`, CSRF y CSP.
2. **Clasificador:** `POST /api/classify` con los casos de `referencia/casos_filtro.json`.
3. **Primer recorrido completo:** orquestador, WebSocket con reenvío y tres módulos.
4. **Interfaz:** las cuatro filas del mockup, usable solo con teclado.
5. **Fuentes sin clave.**
6. **Ajustes y claves:** almacenamiento en el sistema operativo.
7. **Fuentes con clave.**
8. **Análisis:** grafo, mapa, historial y comparación.
9. **Exportación:** JSON, Markdown y HTML.
10. **Cierre:** Docker opcional y revisión de seguridad.
