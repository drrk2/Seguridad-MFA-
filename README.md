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
