# Rediseño del portal + entorno de demostración
Rediseño visual completo (identidad propia, no plantilla genérica), textos en español natural y datos de demostración. Todo debe funcionar al 100 %.

## Specs
- S1 "que uses diseños intuitivos, no uses los predeterminados por ia" — identidad visual propia, navegación clara.
- S2 "ni texto de ia solo palabras humanas usadas comunmente, nada argentino" — español neutral de México, tuteo, sin voseo.
- S3 "aun que sea demo todo debe funcionar al 100" — cada pantalla y acción operativa, con datos de ejemplo ficticios.
- S4 "listo para prd" — sigue pasando todas las pruebas; el modo demo se activa solo por variable de entorno.

## Tasks
- T1 Frontend: static/style.css, static/app.js, base + todas las plantillas (worker A)
- T2 Backend demo: demo.py (datos), filtros de texto, mensajes, páginas de error, panel pendientes, Docker (worker B)
- T3 Integración: pruebas, capturas en navegador, documentación, zip

## Log
- L1 (usuario): "bueno para produccion osea de que este listo todo usable y lindo, pero en usaremos entorno demo pero aun que sea demo todo debe funcionar al 100, ademas quiero que uses diseños intuitivos, no uses los predeterminados por ia puedes usar skills para la creatividad de la pagina, tienes creatividad ilimitada puedes diseñar lo que se te antoje, solo no uses ni texto de ia solo palabras humanas usadas comunmente, nada argentino puedes usar algo ficticio como una empresa, algun local o si no quieres poner nada relacionado puedes no hacerlo"
