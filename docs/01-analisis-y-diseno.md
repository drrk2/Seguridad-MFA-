# Etapa 1 — Análisis y Diseño

## Flujo de inicio de sesión en dos pasos (secuencia)

```mermaid
sequenceDiagram
    actor U as Usuario
    participant W as App web (Flask)
    participant DB as SQLite (users + audit)
    participant A as App autenticadora
    U->>W: POST /login (usuario, contraseña)
    W->>DB: busca usuario, verifica hash PBKDF2
    alt contraseña incorrecta / usuario inexistente
        W->>DB: audit login_fail (+contador)
        W-->>U: "Usuario o contraseña incorrectos" (mismo mensaje)
    else contraseña correcta
        W->>W: session.clear() + stage = pending_2fa (TTL 5 min)
        W-->>U: redirect /verify
        U->>A: abre la app
        A-->>U: código TOTP de 6 dígitos (cambia cada 30 s)
        U->>W: POST /verify (código)
        W->>W: valida HMAC-SHA1, ventana ±1 paso, paso > último usado
        alt código malo / expirado / reutilizado
            W->>DB: audit 2fa_fail, fails+1 (5 fallos = bloqueo 5 min)
            W-->>U: "Código incorrecto, expirado o ya usado"
        else código válido
            W->>DB: last_step = paso usado, audit 2fa_ok
            W->>W: session.clear() + stage = authenticated
            W-->>U: redirect /panel
        end
    end
    U->>W: GET /panel directo (sin paso 2)
    W-->>U: 302 /login + audit blocked_access
```

## Estados de sesión

```mermaid
stateDiagram-v2
    [*] --> anonima
    anonima --> enroll: registro / login sin 2FA activado
    anonima --> pending_2fa: contraseña correcta
    enroll --> authenticated: código de activación válido
    pending_2fa --> authenticated: código TOTP válido
    pending_2fa --> anonima: expira (5 min) / bloqueo / código inválido x5
    authenticated --> anonima: logout
```

Solo el estado `authenticated` abre `/panel`. Cada transición reconstruye la sesión (`session.clear()`) para evitar fijación de sesión.

## Intentos de evasión contemplados

| Ataque | Defensa |
|---|---|
| Ir directo a `/panel` tras el paso 1 | Decorador `require_stage("authenticated")`, redirige a /login y registra `blocked_access` |
| Código incorrecto / fuerza bruta | 5 fallos ⇒ bloqueo 5 min; el contador no se reinicia al reingresar la contraseña |
| Código expirado | Solo se aceptan ±1 pasos de 30 s |
| Reutilización de código | Se guarda `last_step`; un paso ya usado se rechaza |
| Enumeración de usuarios | Mensaje idéntico y hash ficticio para usuarios inexistentes |
| Cookie manipulada | Cookie firmada (HttpOnly, SameSite=Lax) |
| CSRF | Token por sesión en todos los POST |
| Paso 2 abandonado | La sesión pendiente caduca a los 5 min |

## Wireframes

```
LOGIN (paso 1 de 2)            VERIFICACIÓN 2FA (paso 2 de 2)     PANEL PRINCIPAL
+----------------------+       +----------------------+          +--------------------------+
| Iniciar sesión       |       | Verificación 2 pasos |          | Panel principal          |
| Usuario  [_________] |       | Hola <usuario>       |          | Sesión completa de <u>   |
| Clave    [_________] |       | Código   [ _ _ _ _ _ _ ]        | Bitácora forense         |
| [   Continuar   ]    |       | [   Verificar   ]    |          | epoch | evento | detalle |
| Crear cuenta         |       | (cambia cada 30 s)   |          | ...                      |
+----------------------+       +----------------------+          | [ Cerrar sesión ]        |
                                                                  +--------------------------+
(Registro: usuario + clave -> pantalla de activación con QR y código de 6 dígitos)
```

## Diagramas exportados y pantallas del ensayo

![fig0](evidencias/fig0.png)

![fig1](evidencias/fig1.png)

![login](evidencias/login.png)

![verificar](evidencias/verificar.png)

![panel](evidencias/panel.png)
