# Etapa 4 — Reporte de pruebas

Ejecución: `python -m unittest discover -s tests -v` → **50 pruebas, 50 OK** (15 de seguridad base + 8 de producción + 27 de módulos y control de acceso).
El reloj se inyecta (`create_app(clock=...)`), así se simula expiración sin esperar.

| # | Prueba | Resultado esperado | Estado |
|---|---|---|---|
| 1 | Login completo (clave + TOTP) | Llega a /panel (200); tras paso 1 sigue bloqueado | OK |
| 2 | Contraseña incorrecta | Sin sesión, /panel redirige | OK |
| 3 | Usuario inexistente vs. clave mala | Mismo mensaje (no enumera usuarios) | OK |
| 4 | Código incorrecto | Rechazado, sin acceso | OK |
| 5 | Código expirado (+120 s) | Rechazado | OK |
| 6 | Reutilización del mismo código | Rechazado la 2.ª vez | OK |
| 7 | Acceso directo a /panel tras solo paso 1 | 302 a /login | OK |
| 8 | Acceso directo sin login a /panel y /verify | 302 | OK |
| 9 | Cookie de sesión falsificada | Rechazada | OK |
| 10 | Sesión pendiente > 5 min | Expira, sin acceso | OK |
| 11 | 5 códigos erróneos | Cuenta bloqueada; se libera a los 5 min | OK |
| 12 | POST sin token CSRF | 400 | OK |
| 13 | Bitácora forense | Registra register, 2fa_enrolled, password_ok, 2fa_fail | OK |
| 14 | TOTP vs. vector RFC 6238 (T=59) | 287082 | OK |
| 15 | Código no numérico o de longitud errónea | Rechazado | OK |

## Hallazgo durante las pruebas
El contador de fallos se reiniciaba al volver a ingresar la contraseña, lo que permitía a un atacante con la clave
robada reintentar códigos indefinidamente. Corregido: solo se reinicia con un 2FA exitoso (prueba 11 lo cubre).

## Pruebas de producción (tests/test_production.py)
| # | Prueba | Resultado esperado | Estado |
|---|---|---|---|
| 16 | Semilla TOTP en la BD | Cifrada, no aparece en claro | OK |
| 17 | Fin del enrolamiento | Muestra 10 códigos de recuperación | OK |
| 18 | Código de recuperación | Entra una vez; reuso y código falso rechazados | OK |
| 19 | Inactividad > 30 min | Sesión autenticada expira | OK |
| 20 | 20 fallos desde una IP (usuarios distintos) | HTTP 429; se libera a los 5 min | OK |
| 21 | /healthz | `{"status":"ok"}` | OK |
| 22 | SIM_ENV=production | Cookie Secure, HSTS, /register 404 | OK |
| 23 | Producción sin secretos | La app se niega a arrancar | OK |

## Pruebas de módulos (tests/test_portal.py)
Aislamiento entre clientes (404 en entregables, tickets, evidencia y autorizaciones ajenas), permisos por rol (403), hash y cifrado en disco,
detección de archivo alterado, versionado, acuse de recibo, API de alertas (token, validación, deshabilitada sin token), cadena de custodia
(transferencia, verificación OK/MISMATCH, detección de bitácora alterada), aceptación electrónica (rol, contraseña, una sola decisión, ventana vencida),
capacitación, administración, cambio forzado de contraseña, CSRF en cargas, cuerpo excesivo (413) y escape de HTML (XSS).

## Limitaciones conocidas
Ver [despliegue-produccion.md](despliegue-produccion.md). Resueltas desde el prototipo: cookie Secure, semilla cifrada, límite por IP, códigos de recuperación.

## Evidencias del ensayo local

[Registro completo](pruebas.txt) • 33.430 segundos en Python 3.12.16. HTTPS temporal sin Docker.

![login](evidencias/login.png)

![verificar](evidencias/verificar.png)

![panel](evidencias/panel.png)

![clientes](evidencias/clientes.png)

![usuarios](evidencias/usuarios.png)

![rebote](evidencias/rebote.png)

![error](evidencias/error.png)

![acuse](evidencias/acuse.png)

![permiso](evidencias/permiso.png)

![custodia](evidencias/custodia.png)

![tickets](evidencias/tickets.png)

![curso](evidencias/curso.png)

![404](evidencias/404.png)

![reuso](evidencias/reuso.png)

![bloqueo](evidencias/bloqueo.png)

![audit](evidencias/audit.png)

![pruebas](evidencias/pruebas.png)
