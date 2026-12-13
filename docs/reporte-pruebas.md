# Etapa 4 — Reporte de pruebas

Ejecución: `python -m unittest discover -s tests -v` → **15 pruebas, 15 OK**.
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

## Limitaciones conocidas
- Sin HTTPS en desarrollo (en producción activar `SESSION_COOKIE_SECURE`).
- Semilla TOTP guardada en claro en SQLite (en producción, cifrarla).
- Sin códigos de recuperación ni límite por IP.
