# Despliegue a producción — Portal SIM Aliado Seguro (módulo Identidad y acceso)

## Qué añade respecto al prototipo
| Control | Implementación | Riesgo / criterio que atiende |
|---|---|---|
| Semilla TOTP cifrada en reposo | Fernet (AES-128-CBC + HMAC), clave `SIM_ENC_KEY` fuera de la BD | Credenciales = activo AC03, clasificación Restringida |
| Secretos solo por entorno | `SIM_ENV=production` aborta si faltan `SIM_SECRET_KEY` / `SIM_ENC_KEY` | Sin claves en el repo |
| Cookie endurecida | `Secure`, `HttpOnly`, `SameSite=Lax`, prefijo `__Host-` | Robo/fijación de sesión |
| HSTS, CSP, Referrer-Policy, frame-ancestors | cabeceras en cada respuesta | Clickjacking, filtrado de URLs |
| Códigos de recuperación | 10 por usuario, un solo uso, guardados como SHA-256, canje atómico | Pérdida del teléfono sin saltarse el 2FA |
| Límite por IP | 20 fallos / 5 min (todas las cuentas) además del bloqueo por cuenta (5 fallos) | Fuerza bruta distribuida entre usuarios |
| Expiración por inactividad | 30 min en sesión autenticada, 5 min en `pending_2fa` | Sesiones abandonadas |
| Registro cerrado | en producción `/register` da 404; cuentas con `manage.py create-user` | Altas solo autorizadas |
| Bitácora a stdout | cada evento de auditoría también se emite por `logging` | Integración con el monitoreo / SIEM |
| `/healthz`, Waitress, Docker | servidor WSGI de producción, usuario no root | Operación |

## Módulos del portal (propuesta de la etapa 1)
| Módulo | Qué hace | Roles |
|---|---|---|
| Identidad y acceso | Login + 2FA TOTP, códigos de recuperación, cambio de contraseña, alta de usuarios/clientes, reinicio de 2FA, desbloqueo | todos / `sim_admin` administra |
| Bóveda de entregables | Publica informes (cifrados en reposo, SHA-256, versiones por título), descarga con verificación de integridad, acuse de recibo | publica: consultor, forense, admin; lee/acusa: usuarios del cliente |
| Mesa de servicio | Solicitudes con severidad, comentarios y estados; las alertas del monitoreo entran por `POST /api/v1/alerts` (token Bearer) | todos (el cliente solo ve lo suyo) |
| Cadena de custodia | Alta de evidencia con SHA-256, bitácora encadenada por hash (detecta alteraciones), transferencias, verificación y descarga | forense/admin operan; el cliente consulta lo suyo |
| Autorizaciones de pruebas | Alcance, activos, ventana, contacto de emergencia; aceptación electrónica del administrador del cliente con re-ingreso de contraseña y hash de los términos | consultor/admin crean; `client_admin` decide |
| Capacitación | Catálogo (Linux I/II, redes seguras, seguridad lógica, taller de virus), inscripción y cierre | todos / `sim_admin` |
| Auditoría | Bitácora forense de todos los eventos, con búsqueda | `sim_admin` |

Aislamiento: un usuario de cliente solo ve filas de su cliente; lo ajeno responde 404 (no revela existencia). Archivos: máx. 20 MB.

### API de alertas
Requiere `SIM_ALERT_TOKEN` (lo genera `setup.py`); sin él la API responde 503.
```
curl -X POST https://portal.ejemplo.mx/api/v1/alerts -H "Authorization: Bearer $SIM_ALERT_TOKEN"   -H "Content-Type: application/json"   -d '{"client":"Nombre exacto del cliente","severity":"high","title":"IDS: escaneo de puertos","detail":"origen 10.0.0.5"}'
```
`severity`: low | medium | high | critical. Responde 201 `{"id":N}`; 401 token inválido; 422 datos inválidos.

## Puesta en marcha (un comando)
```
python setup.py portal.ejemplo.mx     # genera los secretos en el archivo de entorno local (sin dominio: localhost)
docker compose up -d --build          # portal + Caddy con TLS automático (Let's Encrypt si hay dominio real, puertos 80/443)
docker compose exec portal python manage.py create-user admin --role sim_admin      # contraseña mín. 12
docker compose exec portal python manage.py create-client "Cliente SA"
docker compose exec portal python manage.py create-user ana --role client_admin --client "Cliente SA"
```
Los demás usuarios y clientes se gestionan desde el portal (rol `sim_admin`). El token de la API de alertas queda en el archivo de entorno (`SIM_ALERT_TOKEN`).
Con `localhost` Caddy usa su CA interna: el navegador mostrará una advertencia de certificado, normal en pruebas locales.
Para un dominio real, el DNS debe apuntar al servidor y los puertos 80/443 estar abiertos.
Sin Docker: `pip install -r requirements.txt`, exportar las variables y `python wsgi.py` (puerto `PORT`, 8000) detrás de tu propio proxy TLS con `SIM_TRUSTED_PROXIES=1`.

## Modo demostración
Variables `SIM_DEMO=1` (datos ficticios y cuentas de prueba en la pantalla de entrada) y `SIM_DEMO_SHOW_CODE=1` (muestra el código TOTP vigente). Se activan con `python setup.py --demo`. No usarlas con datos reales: muestran contraseñas y códigos en pantalla a propósito.

## Operación
- **Respaldos**: volumen `/data` (`portal.db`) y las dos claves por separado. Perder `SIM_ENC_KEY` invalida todas las semillas.
- **Rotación**: cambiar `SIM_SECRET_KEY` cierra todas las sesiones.
- **Primer login**: contraseña → QR → código → se muestran los 10 códigos de recuperación (una sola vez).

## Limitaciones conocidas (honestas)
- SQLite, una instancia: suficiente para el portal piloto; para varias réplicas migrar a MySQL/PostgreSQL (el límite por IP y la bitácora ya viven en la BD).
- Hay cambio de contraseña en /password. No hay recuperación por correo.
- No hay restablecimiento de contraseña por correo ni envío de correos: lo hace `sim_admin` (reinicio de 2FA / alta nueva).
- Los archivos viven en `/data/portal.db.files` (cifrados con `SIM_ENC_KEY`); respaldar junto con la BD.
- Este plan sigue siendo una propuesta de diseño: según el PSI, un control no está operando sin evidencia (ver reporte de pruebas).
