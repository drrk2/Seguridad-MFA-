# Portal SIM Aliado Seguro — Login con 2FA

Proyecto integrador — Seguridad forense. Flask + SQLite, TOTP (RFC 6238) implementado con la librería estándar (`totp.py`).

## Ejecutar
```
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python app.py        # http://127.0.0.1:5000
.venv\Scripts\python -m unittest discover -s tests -v
```
Registra un usuario, escanea el QR con Google Authenticator/Authy y confirma el código. En los siguientes logins: clave → código.

## Módulos (Portal SIM Aliado Seguro)
Entregables, mesa de servicio + API de alertas, cadena de custodia, autorizaciones de pruebas, capacitación y administración, con 5 roles
(`client_admin`, `client_reader`, `consultant`, `forensic`, `sim_admin`). Detalle y API en [docs/despliegue-produccion.md](docs/despliegue-produccion.md).
Demo local: `python manage.py seed-demo` crea un cliente y un usuario por rol con contraseñas aleatorias.

## Entorno de demostración
Con `SIM_DEMO=1` el portal carga datos ficticios (dos clientes, siete usuarios, informes, tickets, evidencia con su cadena de custodia, autorizaciones y cursos) y la pantalla de entrada lista las cuentas de prueba (contraseña `Demo-Portal-2026`). Cada cuenta activa su app autenticadora la primera vez.
Con `SIM_DEMO_SHOW_CODE=1` el segundo paso muestra además el código vigente, para ensayar sin teléfono. **Solo para demostraciones: nunca en un servidor con datos reales.**
Con Docker: `python setup.py --demo` agrega esas dos variables al archivo de entorno y luego `docker compose up -d --build`.

## Presentación
`presentacion/presentacion.html`: sigue los cuatro bloques de la exposición de 10 minutos (flujo, arquitectura y estado de sesión, demostración y pruebas). Son 10 diapositivas principales, con tres videos reales de la demo (flujo exitoso, fallido y evasión), y un anexo para preguntas. Teclas: ← → para avanzar, N notas del orador con tiempos, D oculta los videos si prefieres hacer la demo en vivo, F pantalla completa. No avanza sola. `python presentacion/shots.py` regenera las capturas y `python presentacion/videos.py` los videos, ambos contra un servidor de demostración; `python presentacion/build.py` arma el archivo (necesita ffmpeg solo para los videos).

## Matriz de controles vs. PSI
[docs/matriz-controles-psi.md](docs/matriz-controles-psi.md): qué riesgo del PSI cubre cada control del portal, con su prueba o captura.

## Producción
Docker, secretos por entorno, semillas cifradas, códigos de recuperación y límite por IP: ver [docs/despliegue-produccion.md](docs/despliegue-produccion.md).

## Estructura / etapas
| Etapa | Entregable |
|---|---|
| 1 Análisis y diseño | [docs/01-analisis-y-diseno.md](docs/01-analisis-y-diseno.md) (secuencia, estados, wireframes) |
| 2 Primer factor | `app.py`: registro, login (scrypt), estados `pending_2fa`/`authenticated`, rutas protegidas |
| 3 Segundo factor | `totp.py` + `/enroll`, `/verify`: TOTP 6 dígitos, 30 s, ventana ±1, anti-reuso |
| 4 Pruebas | `tests/test_security.py`, [docs/reporte-pruebas.md](docs/reporte-pruebas.md) |

## Guion para la demo en vivo
1. `totp.py`: HMAC-SHA1 sobre el contador `tiempo/30`, truncado dinámico → 6 dígitos. `verify` aplica ventana y `last_step`.
2. `app.py`: `start_stage` (reconstruye sesión), `require_stage` (bloquea /panel), `register_fail` (bloqueo), `log` (bitácora forense).
3. Demo: login → intentar `/panel` directo (rebota) → código malo → código bueno → ver bitácora en el panel → reusar código (rechazado).
4. Correr las 50 pruebas.
