# Tareas para Nico (continuar el proyecto)

Estado: el portal está terminado y probado (50 pruebas OK). Falta lo que requiere cuentas, servidor y tu entrega. Orden sugerido.

## 1. Levantarlo en tu equipo (15 min)
Requisitos: Docker Desktop y Python 3.12+.
```
cd proyecto-2fa
python setup.py                       # crea el archivo de entorno con secretos nuevos (no lo subas a git)
docker compose up -d --build
docker compose exec portal python manage.py create-user admin --role sim_admin
```
Abre https://localhost (acepta la advertencia del certificado local). Entra con `admin`, cambia la contraseña, escanea el QR con
Google Authenticator/Authy y **guarda los 10 códigos de recuperación**.

## 2. Datos de demostración (20 min)
Desde el panel de `admin` (menú Clientes / Usuarios) crea: 1 cliente, 1 consultor, 1 forense, 1 `client_admin`, 1 `client_reader`.
Cada usuario cambia su contraseña y activa su 2FA al primer ingreso (usa ventanas privadas distintas del navegador).

## 3. Ensayar la demo en vivo (30 min) — guion
1. Login → intentar `/panel` directo sin el código (rebota) → código malo → código bueno.
2. Consultor: publica un entregable (subir PDF) → cliente lo descarga y da acuse → mostrar el hash y los acuses.
3. Consultor: crea una autorización de pruebas → `client_admin` la acepta con su contraseña.
4. Forense: registra evidencia → la transfiere a otro forense → verifica el hash con el mismo archivo y con otro distinto.
5. Mesa de servicio: crear un ticket como cliente; enviar una alerta con la API (comando en `docs/despliegue-produccion.md`, el token está en el archivo de entorno bajo `SIM_ALERT_TOKEN`).
6. Seguridad: reusar un código TOTP (rechazado), 5 intentos fallidos (bloqueo), usuario de otro cliente abre una URL ajena (404). Mostrar la bitácora en Auditoría.
7. Correr las 50 pruebas: `python -m unittest discover -s tests`.

## 4. Capturas y evidencias (45 min)
Tomar capturas de: login, verificación 2FA, panel, cada módulo, bitácora de auditoría, resultado de las pruebas.
Pegarlas en el reporte breve (`docs/reporte-pruebas.md` ya tiene la tabla de pruebas; añadir las imágenes).

## 5. Documento para la materia (1-2 h)
- Etapa 1: ya están los diagramas (Mermaid) en `docs/01-analisis-y-diseno.md`; exportarlos a imagen (mermaid.live) y añadir los **wireframes** de Login, 2FA y Panel (pueden ser capturas reales del portal).
- Etapa 4: el reporte de pruebas está en `docs/reporte-pruebas.md`; añadir las capturas del punto 4.
- Vincular con el PSI (A8): cada control del portal ↔ riesgos R01-R20 y criterios ISO 27001 (tabla en `docs/despliegue-produccion.md`).
- Recordar la nota del PSI: un control solo "opera" con evidencia; la evidencia son las pruebas y capturas.

## 6. Publicarlo (solo si el profesor lo pide; necesita servidor)
Conseguir un VPS con Docker (cualquier proveedor), un dominio apuntando a su IP y puertos 80/443 abiertos. Luego:
```
python setup.py portal.tudominio.mx
docker compose up -d --build
```
Caddy obtiene el certificado de Let's Encrypt solo. **Respaldar aparte** el archivo de entorno (si se pierde `SIM_ENC_KEY` se pierden archivos y semillas 2FA) y el volumen `portal-data`.

## 7. Entrega
Subir el repositorio (sin `.venv`, sin archivos de claves ni el archivo de entorno), el zip del proyecto, el reporte de pruebas y preparar a los dos para explicar el código:
`totp.py` (algoritmo TOTP), `app.py` (estados de sesión `pending_2fa` → `authenticated`), `portal.py` (control de acceso por cliente y rol, cadena de custodia).

## Reglas
- Nunca subir a git ni compartir por chat el archivo de entorno, `*.key` ni `*.db`.
- No usar `SIM_ENV=production` con datos reales hasta tener TLS y respaldos.
- Si algo falla, revisar `docker compose logs portal` antes de tocar código.
