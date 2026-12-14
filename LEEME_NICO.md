# Ensayo local en Windows

En PowerShell, desde la carpeta que contiene docker-compose.yml, abre Docker Desktop y ejecuta una sola vez el alta de admin. La contraseña inicial debe tener al menos 12 caracteres.

    python setup.py
    docker compose up -d --build
    docker compose ps
    docker compose exec portal python manage.py create-user admin --role sim_admin

Abre https://localhost. El certificado de Caddy es local. Si el portal falla, revisa docker compose logs portal. Para reiniciar en otro momento basta docker compose up -d. Evita borrar el volumen.

## Primer acceso y datos

Activa el autenticador con el QR, confirma el código, guarda los diez códigos en privado y cambia la contraseña al entrar al panel. Repite por usuario. Las cuentas del ensayo fueron temporales. Usa perfiles independientes.

En Clientes crea Grupo Lago y Grupo Pino. En Usuarios utiliza estas cuentas con contraseñas iniciales distintas.

| Usuario | Rol | Cliente |
|---|---|---|
| lucia | consultant | (ninguno: el personal de SIM no lleva cliente) |
| diego y sofia (dos altas) | forensic | (ninguno) |
| ana | client_admin | Grupo Lago |
| leo | client_reader | Grupo Lago |
| ines | client_reader | Grupo Pino |

## Orden para presentar

1. Con Leo ya enrolado, salir y volver a entrar. Antes del segundo paso abrir /panel. Volver a iniciar sesión, presentar un código incorrecto y después uno válido de un intervalo nuevo.
2. Lucía publica docs/Informe_ejemplo.pdf para Grupo Lago. Leo descarga, acusa y muestra el detalle. Inés abre el mismo enlace desde su perfil y recibe 404.
3. Lucía solicita autorización con alcance, activos de laboratorio, contacto y ventana futura en UTC. Ana acepta con su propia contraseña.
4. Diego registra el PDF y transfiere a Sofía. Ella verifica primero el mismo PDF y luego otro archivo. Comparar los dos resultados de la bitácora.
5. Leo abre un ticket y se inscribe en Linux I. Para la alerta, desde PowerShell con el portal local activo, ejecutar el siguiente bloque. Usa el token del entorno sin imprimirlo. El certificado temporal se admite exclusivamente para localhost.

Antes de ejecutar el bloque carga la variable en esa ventana local con PowerShell, sin copiarla al portapapeles.

    $env:SIM_ALERT_TOKEN = ((Get-Content .env | Where-Object { $_ -like 'SIM_ALERT_TOKEN=*' }) -split '=',2)[1]

~~~powershell
@'
import json, os, ssl, urllib.request
body = dict(client="Grupo Lago", severity="high", title="Alerta de monitoreo local", detail="Prueba de integración")
r = urllib.request.Request("https://localhost/api/v1/alerts", data=json.dumps(body).encode(), headers={"Authorization":"Bearer "+os.environ["SIM_ALERT_TOKEN"],"Content-Type":"application/json"})
with urllib.request.urlopen(r,context=ssl._create_unverified_context(),timeout=10) as response:
    print(response.status,response.read().decode())
'@ | python -
~~~

Al finalizar elimina la variable de esa sesión con Remove-Item Env:SIM_ALERT_TOKEN. Se espera HTTP 201 y el identificador del ticket.

6. Dejar el bloqueo al final. Usar solo la cuenta de laboratorio. Mostrar el rechazo de un código repetido y el evento account_locked tras cinco fallos. Admin consulta Auditoría.
7. Ejecutar las pruebas fuera del contenedor, ya que la imagen del proyecto no copia tests. Usar una consola nueva sin variables SIM de producción.

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -m unittest discover -s tests -v

## Entrega

Consultar docs/pruebas.txt y docs/evidencias. La numeración de riesgos del informe es tentativa. Cotejar con el PSI A8 de SIM antes de usarla como oficial. Referencia ISO orientativa [ISACA Germany Chapter, anexo de correspondencias](https://isaca.de/images/Publikationen/Leitfaden/ISACA_Implementation_guide_ISOIEC_27001_2022_Englisch_final.pdf#page=46).

No subir el entorno, bases, claves, códigos ni archivos de usuarios. El ejemplo .env.example solo documenta la configuración. Publicar en VPS únicamente si se solicita, con dominio real y HTTPS. Guardar el entorno cifrado por separado de la copia consistente del volumen portal-data, que contiene la base y los archivos. Verificar la restauración en un entorno aislado.
