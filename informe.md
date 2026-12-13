# INFORME — Auditoría de seguridad GymNebula
**Módulo:** 5023 · Puesta en Producción Segura
**Autor:** Rodrigo Subirats Mochales
**Estado:** auditoría en curso · actualización C10 · 13/12/2026
**Referencia de seguimiento:** CONTROL_GymNebula v0.46; fork `feature/separacion-admin`, commit C10 `119b2ef` publicado.
**Referencia inicial:** `11758aa80481ddc3c67360f22b35152350a220fa` (`baseline-original`)
**Alcance:** solo código y laboratorio autorizado; ningún objetivo externo.

> Estructura basada en INFORME_GestiFAc_FINAL_REVISADO.md (resumen, metodología, matriz, fichas, regresión, pendientes, trazabilidad). No se trasladan sus hallazgos, cifras ni resultados.

## 0. Resumen ejecutivo
La revisión estática inicial de ocho archivos (T03, 03/12/2026) registró trece candidatos C01–C13, incluidos C10 y C13 de lógica funcional con posible impacto de seguridad, y una incidencia funcional INC-01. Se mantiene la numeración original. A 13/12/2026 C10 cuenta con una corrección desplegada y verificada en el flujo de duplicados; los demás estados y límites se detallan en las fichas y la sección 5.

C01 y C02: eliminación de secretos fijos de la configuración activa, externalización y validación local; credencial de BD rotada y permisos comprobados. C06: plantilla fija y escape HTML, parche 04 versionado; prueba específica SSTI pendiente. C04: corrección de asignación de rol público, desplegada, probada en dos casos posteriores y registrada en el commit `a7f6b31`. La prueba anterior al parche y su limpieza fueron confirmadas por Rodrigo, pero falta su salida literal. No se acredita acceso administrativo mediante la cuenta de ensayo. INC-01: fallo de sintaxis reproducido y corregido. El resto de candidatos conserva el estado indicado en la matriz; no se presume explotación ni remediación.

El análisis inicial de dependencias informa de 11 entradas de paquetes afectados (2 críticas, 5 altas y 4 bajas), no de 11 CVE necesariamente. El parche 05 actualizó las cinco dependencias directas; npm audit posterior informa 0 entradas. Instalación offline y regresiones de ocho endpoints satisfactorias. Commit local acreditado. La API permanece en escucha local según la última comprobación; el recorrido completo y el aislamiento negativo están pendientes. No se declara cumplido íntegramente ninguno de los 15 requisitos.

## 1. Alcance, metodología y herramientas
Revisión estática de api y web; ocho rutas declaradas en README contrastadas por lectura de server.js. Preservar baseline y salidas originales. Validar candidatos de forma controlada y documentar causa, impacto y versión. No utilizar credenciales reales ni publicar secretos en informes. Pruebas dinámicas realizadas únicamente en APP-GYM, API local 127.0.0.1:3000 y BD de laboratorio. No se ha ejecutado la aplicación original completa debido al fallo de sintaxis; las pruebas posteriores se refieren a las versiones indicadas.

| Herramienta prevista | Inicial | Posterior |
|---|---|---|
| npm audit | Ejecutado 08/12, JSON, código 1 | Ejecutado 09/12, JSON, código 0, total 0 |
| Snyk SCA | No ejecutado | Pendiente |
| Snyk Code | No ejecutado | Pendiente |
| SonarQube | No ejecutado | Pendiente |
| OWASP ZAP | No ejecutado | Pendiente |
| Pruebas manuales | Sintaxis, configuración, permisos, integración local; C04 anterior confirmada sin salida literal | C04 posterior y regresión legítima acreditadas; resto pendiente |

Dependencias directas iniciales: cookie-parser 1.4.6, ejs 3.1.6, express 4.17.1, jsonwebtoken 8.5.1, mysql2 2.3.3. El baseline no tenía lockfile versionado. Instalación inicial de 86 paquetes con Node v24.23.0/npm 11.21.3; lockfile incorporado en `c9ccead` (sin actualizar dependencias como remediación).

### 1.1. Análisis inicial de dependencias (SCA)

| Severidad informada por npm audit | Entradas de paquetes afectados | Paquetes |
|---|---:|---|
| Crítica | 2 | ejs, mysql2 |
| Alta | 5 | body-parser, express, jsonwebtoken, path-to-regexp, qs |
| Baja | 4 | cookie, cookie-parser, send, serve-static |
| Moderada / informativa | 0 / 0 | — |
| Total | 11 | Cinco dependencias directas afectadas; otras seis transitivas |

- Evidencia T04-APP-08: `npm audit --json`, código de salida 1; resumen registrado en CONTROL §3.11. JSON original en APP-GYM `/home/adminhv/gymnebula-audit.COgq26/npm-audit-inicial.json` y copia Windows `../evidencias/npm-audit-inicial.json` (ruta relativa al fork), SHA-256 `d3ba96144034b14e63a81095b3ec8e1ca82211ef7731e3925438fbf436534006` comprobado durante la transferencia.
- Lockfile inicial: SHA-256 `12b016031084839f4243edea1101de3683180cb1356d2e570a23083a6b6e8da1`, commit `c9ccead`.
- El resumen indica fixAvailable verdadero para las 11 entradas; no demuestra que las actualizaciones sean compatibles ni que eliminen todos los riesgos. No se ha ejecutado npm audit fix.
- Limitación: los JSON inicial y final se han cotejado en el ZIP, con hashes y recuentos coincidentes. Pendiente analizar avisos individuales, identificadores, rangos, rutas de dependencia, aplicabilidad, severidad y remediación. No se inventan CVE, explotaciones ni resultados de reescaneo.
- Verificación SCA posterior realizada; quedan análisis individual de avisos y otros escáneres.

### 1.1.1. Parche 05 — actualización y reescaneo (09/12/2026)


| Dependencia | Inicial | Final |
|---|---|---|
| cookie-parser | 1.4.6 | 1.4.7 |
| ejs | 3.1.6 | 3.1.10 |
| express | 4.17.1 | 4.22.3 |
| jsonwebtoken | 8.5.1 | 9.0.3 |
| mysql2 | 2.3.3 | 3.26.1 |

Coherencia entre package.json y package-lock.json: 5/5 dependencias directas correctas.

| Severidad | Inicial | Final |
|---|---:|---:|
| Crítica | 2 | 0 |
| Alta | 5 | 0 |
| Moderada | 0 | 0 |
| Baja | 4 | 0 |
| Informativa | 0 | 0 |
| Total | 11 | 0 |


Auditoría inicial: 11 entradas de vulnerabilidad notificadas por paquete; no equivalen necesariamente a 11 CVE.

Archivo: npm-audit-inicial.json.

SHA256 original verificado nuevamente:
`d3ba96144034b14e63a81095b3ec8e1ca82211ef7731e3925438fbf436534006`

Auditoría final realizada en Windows el 09/12/2026, código npm 0.

Archivo: npm-audit-final.json.

SHA256:
`1a7ecc4da8f006db2d4741a1b6f4dc540ec30ee427ae7a054ca029d170e54d06`

JSON final validado: info 0, low 0, moderate 0, high 0, critical 0, total 0.

Reducción del 100 % de las vulnerabilidades notificadas por npm entre ambas auditorías. No acredita ausencia universal de vulnerabilidades.


Los hashes de ambos JSON y la coherencia de las cinco dependencias se han cotejado directamente en el ZIP. No se ha ejecutado un nuevo escaneo en esta revisión documental.

### 1.2. Criterio de clasificación
Las severidades de C01, C02 y C04 que se indican a continuación son valoraciones técnicas cualitativas propuestas por el tutor, justificadas por impacto y condiciones de acceso; no son puntuaciones CVSS ni resultados de un escáner. Pendiente revisión con Rodrigo. Las severidades SCA son las informadas por npm audit. El estado de una corrección se limita a las pruebas realizadas; la verificación integral y el reescaneo aplicable se registran por separado.

## 2. Matriz de candidatos
| ID | Observación | Evidencia inicial | Severidad | Estado |
|---|---|---|---|---|
| C01 | Secreto JWT incrustado | api/config.js, propiedad JWT_SECRET; T04-APP-07, 11, 14, 24 | Alta (propuesta) | Corregido en configuración activa; integración local positiva; verificación integral pendiente |
| C02 | Contraseña BD incrustada | api/config.js, propiedad DB.password; T04-APP-04, 07, 11, 14 | Alta (propuesta, condicionada al acceso) | Externalizada y rotada; permisos mínimos comprobados en casos ensayados |
| C03 | Hash de contraseña MD5 sin sal | HASH, registro y login | Pendiente de justificar | Candidato estático |
| C04 | Asignación de rol desde registro público | req.body.role → rolFinal → INSERT usuarios; T04-APP-17, 19–25 | Alta (propuesta) | Corregido, probado y versionado; evidencia previa literal y reescaneo pendientes |
| C05 | Autorización de reserva por objeto ausente | req.params.id → SELECT por r.id → res.json | Pendiente de justificar | Candidato estático |
| C06 | Entrada no confiable como plantilla y HTML | req.query.texto → concatenación → ejs.render → res.send | Pendiente de justificar | Corregido y versionado; prueba específica SSTI pendiente |
| C07 | Política CORS amplia e incoherente | app.use: origen *, credenciales true; cabeceras HTTP observadas T04-APP-11 | Pendiente de justificar | Configuración observada en ejecución; impacto en navegador no probado |
| C08 | Posible exposición de errores | middleware de errores: err.message y err.stack | Pendiente de justificar | Candidato estático |
| C09 | Gestión incompleta de errores de JWT | cabecera Authorization → jwt.verify sin captura explícita | Pendiente de justificar | Candidato estático |
| C10 | Integridad y lógica de reservas | api/setup.sql y POST /api/reservar: sin FK, unicidad de pareja ni control de plazas visible | Pendiente de justificar | Candidato funcional/seguridad estático |
| C11 | JWT en localStorage | web/app.js: datos.token → localStorage.setItem → cabecera() | Pendiente de justificar | Candidato estático; impacto depende de amenazas del mismo origen |
| C12 | Posible XSS en catálogo | respuesta /api/clases → propiedades de c → tr.innerHTML | Pendiente de justificar | Candidato estático; control de datos no demostrado |
| C13 | Cierre de sesión ineficaz | index.html: location.reload() → app.js: token en localStorage → mostrarApp() | Pendiente de justificar | Candidato funcional/seguridad estático |

## 3. Fichas técnicas preliminares
### C01 — Secreto JWT incrustado
- Ubicación: api/config.js, referencia baseline-original; valor fijo de JWT_SECRET observado en código versionado, omitido deliberadamente.
- Fuente/flujo: valor fijo exportado por config.js → CONFIG.JWT_SECRET → jwt.sign en login y jwt.verify en auth.
- Impacto: pérdida potencial de confianza en la autenticación si el secreto es conocido y se pueden alcanzar rutas protegidas. Severidad propuesta: alta, por afectar a la autenticidad de las sesiones y a decisiones de autorización basadas en JWT; no se ha demostrado una sesión falsificada.
- Evidencia/explotación: presencia estática del secreto acreditada; no se ha realizado explotación mediante falsificación de token.
- Corrección: `e749a33`, config.js exige JWT_SECRET por entorno y longitud mínima de 32 caracteres; rechaza valores ausentes o en blanco. Servicio systemd recibe secreto nuevo aleatorio de 32 bytes codificado en hexadecimal desde `/etc/gymnebula/api.env`, root 0600, directorio root 0700. Lectura directa denegada a cuenta gymnebula; el proceso sí recibe el valor por entorno. No publicar el fichero.
- Verificación: T04-APP-07 (configuración válida, JWT ausente/corto, DB_USER y DB_PASSWORD ausentes; sintaxis correcta; blanco no ensayado explícitamente), T04-APP-11/14 (integración y configuración del servicio), T04-APP-24 (login HTTP200 y token presente). SHA-256 histórico de config.js antes del parche 05 `959031b4e49a87f6243828609d71149212543332e9444004c4ebd75eecf147aa` coincidente entre copias.
- Riesgo residual: secreto original permanece en historial, no reutilizar. Pendientes reescaneo del código, validación de tokens válidos/inválidos/expirados y separación de confianza público/admin. No se ha probado rechazo de tokens firmados con el secreto anterior; no se declara cerrado el control de acceso completo.

### C02 — Contraseña de BD incrustada
- Ubicación: api/config.js, propiedad DB.password; evidencia estática de Get-Content. Flujo: CONFIG.DB → mysql.createPool.
- Impacto: exposición de una credencial a quien acceda al código; alcance condicionado a conectividad y permisos efectivos. Severidad propuesta: alta por el posible acceso a datos de usuarios y reservas; no se acredita acceso remoto ni explotación con la credencial original.
- Corrección: `e749a33`, DB_USER y DB_PASSWORD obligatorias por entorno. BD en APP-GYM, solo escucha TCP 127.0.0.1:3306 según ss; mysqlx deshabilitado. Cuenta `gymnebula_app`@`127.0.0.1`, SELECT/INSERT en usuarios y reservas, SELECT en clases, USAGE global. Credencial de aplicación rotada tras exposición accidental durante el laboratorio (INC-13 del CONTROL); no se reproduce el valor. Entorno del servicio protegido como en C01.
- Verificación: T04-APP-03/04, autenticación de cuenta de aplicación, SELECT clases correcto, SELECT mysql.user y UPDATE clases WHERE 1=0 denegados (ERROR1142). T04-APP-07, ausencia de variables rechazada; T04-APP-11, GET clases HTTP200 con datos de BD; T04-APP-24, registro/login y limpieza de cuentas de ensayo. Limpieza ejecutada con cuenta administrativa, no con la cuenta de aplicación.
- Riesgo residual: valores antiguos en historial, no reutilizar. Parche 05: autenticación local recuperada con clave RSA de confianza, sin cambiar credenciales ni privilegios. No se ha probado rechazo de la contraseña anterior tras la rotación ni aislamiento negativo desde otras máquinas; reescaneo pendiente. Revisar privilegios si la corrección transaccional de C10 exige cambios.

### C03 — Hash de contraseña MD5 sin sal
- Ubicación/flujo: api/server.js, HASH, registro y login. Evidencia: salida de Get-Content aportada en el hilo (lectura estática).
- Corrección y prueba propuestas: Migrar a hash adaptativo con sal; probar registro/login y migración de cuentas de prueba.
- Impacto y severidad definitiva, reproducción controlada, commit, reescaneo y verificación: pendientes.

### C04 — Asignación de rol desde registro público
- Ubicación: api/server.js, POST /api/registro; referencia inicial baseline-original. Fuente: `req.body.role` controlado por el cliente; flujo: `rolFinal = role || 'cliente'` → INSERT en usuarios, columna role. El login lee el rol almacenado y lo incorpora al JWT; la ruta administrativa comprueba el rol del usuario autenticado.
- Impacto: el registro público permite seleccionar un rol que debería decidir el servidor. Severidad propuesta: alta, por potencial elevación de privilegios sin autenticación previa en el registro. No se ha acreditado una cadena completa de acceso a ingresos administrativos.
- Evidencia anterior: lectura estática y diff T04-APP-17. Rodrigo confirmó la realización de T04.4.45c y la limpieza de la cuenta temporal (T04-APP-19); falta la salida literal anterior. No se reconstruyen código HTTP, rol almacenado ni recuentos anteriores. La prueba previa no debe repetirse solo por falta de exportación si se recupera su evidencia original.
- Corrección: eliminar role de la desestructuración de req.body y fijar `const rolFinal = 'cliente';`. El rol deja de depender de la petición. Alta administrativa separada pendiente de diseño/implementación. Commit local `a7f6b31`, `fix(auth): enforce client role on public registration`; solo api/server.js, 2 inserciones y 2 eliminaciones. Diff revisado, diff --check sin error. No se ha hecho push.
- Integridad/despliegue: sintaxis Windows Node v26.14.0 y APP Node v24.23.0, código 0; SHA-256 `f7cff1805456cda2f081c2a7c105211e7151908e81c9e5df15d3d43d896b53dc` coincidente entre Windows, staging y `/opt/gymnebula/api/server.js`. Copia previa `/var/backups/gymnebula-T04.4.52/server.js` con hash coincidente `8e6e72946d10c80312aa861b47c1c970b84a537586a9ba0557777a18e14714ca`; restauración no ensayada. Reinicio systemd, salud HTTP200 y active (T04-APP-20–23).

| Prueba posterior | Resultado real | Interpretación |
|---|---|---|
| T04.4.55: registro con role no autorizado `pps_prueba` | HTTP201, `{"ok":true}`; SELECT devuelve cliente | El rol recibido no determina el almacenado en este caso |
| T04.4.55: limpieza | eliminados 1, restantes 0 | Sin cuenta temporal residual de esa prueba |
| T04.4.56: registro sin role | HTTP201 | Registro legítimo conservado |
| T04.4.56: login | HTTP200, rol cliente, token recibido true | Login legítimo conservado; presencia del JWT, no prueba de firma/autorización |
| T04.4.56: limpieza | eliminados 1, restantes 0 | Sin cuenta temporal residual de esa prueba |

- Evidencias posteriores: T04-APP-24/25; `../evidencias/T04_08-12-2026_Parche03_registro.txt` (extracto literal de salidas aportadas, encabezados añadidos). Cuentas ficticias únicas y contraseñas aleatorias; no se incluyen contraseñas ni tokens.
- Verificación pendiente: recuperar evidencia anterior, reescaneo aplicable, reintento equivalente al caso anterior si la evidencia posterior no basta para acreditarlo, pruebas automatizadas y autorización en rutas protegidas. La prueba posterior usó `pps_prueba`, no el mismo valor de rol del ensayo previo; no se presenta como reintento idéntico ni como prueba de todos los roles. La constante fijada en el código elimina la dependencia de role en este flujo. C04 queda técnicamente corregido y validado en los casos probados, no toda la autorización.

### C05 — Autorización de reserva por objeto ausente
- Ubicación/flujo: api/server.js, req.params.id → SELECT por r.id → res.json. Evidencia: salida de Get-Content aportada en el hilo (lectura estática).
- Corrección y prueba propuestas: Restringir consulta al usuario autorizado; probar acceso propio y rechazo ajeno.
- Impacto y severidad definitiva, reproducción controlada, commit, reescaneo y verificación: pendientes.

### C06 — Entrada no confiable como plantilla y HTML
- Ubicación/flujo original: api/server.js, GET /api/diploma, req.query.texto → concatenación → ejs.render → res.send. Evidencia: revisión estática T04.4.59.
- Impacto potencial: interpretación de entrada no confiable como código de plantilla en servidor (SSTI, CWE-1336) y generación de HTML no escapado (XSS, CWE-79). No se ha demostrado explotación del código original. Severidad definitiva pendiente.
- Corrección aplicada (parche 04): plantilla EJS fija, paso de texto como dato independiente mediante ejs.render(plantilla, { texto }) y escape HTML mediante la expresión EJS de salida escapada. Diff limitado a dos inserciones y dos eliminaciones. Validación sintáctica correcta mediante node --check.
- Integridad anterior al parche: SHA256 `f7cff1805456cda2f081c2a7c105211e7151908e81c9e5df15d3d43d896b53dc`.
- Integridad posterior al parche: SHA256 `dbf2640762a50594ffddee9eeab44998ea6ab685bd088ac8ef8689fcb26c8cfb`. Coincidencia comprobada entre Windows, archivo transferido y archivo instalado en APP-GYM.
- Despliegue: respaldo verificado en `/var/backups/gymnebula-T04.4.68/server.js`, transferencia SCP, comprobación de integridad, instalación con propietario root:root y modo solicitado 0644. Reinicio de gymnebula-api.service y estado active. Evidencias T04.4.67–73.
- Regresión funcional (T04.4.74): GET /api/diploma con texto Rodrigo devuelve HTTP 200, Content-Type text/html y el diploma esperado.
- Verificación de escape HTML (T04.4.75): entrada de prueba `<b>Rodrigo</b>` devuelta como `&lt;b&gt;Rodrigo&lt;/b&gt;`, HTTP 200. Neutralización acreditada para la entrada ensayada.
- Verificación estática posterior (T04.4.76): el código desplegado confirma la separación entre plantilla y datos.
- Commit local: `cd0b058e4747f111f8e59ec0a322cea87e7841ea`, 08/12/2026. Repositorio limpio y siete commits por delante de origin/main en T04.4.79. Push pendiente.
- Estado: corrección de código aplicada, desplegada y verificada mediante regresión funcional, escape HTML y revisión estática. Pendientes prueba dinámica específica de SSTI (EJS ya actualizado en parche 05), reescaneos aplicables y valoración definitiva de severidad. No se declara seguridad integral del componente.

### C07 — Política CORS amplia e incoherente
- Ubicación/flujo: api/server.js, app.use: origen *, credenciales true. Evidencia: salida de Get-Content aportada en el hilo (lectura estática).
- Corrección y prueba propuestas: Revisar necesidad de CORS con proxy mismo origen y aplicar política mínima; probar navegador.
- Evidencia dinámica adicional: GET salud/clases devolvieron cabeceras Access-Control-Allow-Origin: * y Access-Control-Allow-Credentials: true (T04-APP-11). Esta combinación no autoriza por sí misma peticiones con credenciales en navegadores conformes. No se ha probado explotación ni comportamiento del frontend. Impacto, severidad, corrección, commit y verificación: pendientes.

### C08 — Posible exposición de errores
- Ubicación/flujo: api/server.js, middleware de errores: err.message y err.stack. Evidencia: salida de Get-Content aportada en el hilo (lectura estática).
- Corrección y prueba propuestas: Responder con errores genéricos, registrar internamente y colocar middleware tras rutas; comprobar JSON inválido y errores.
- Impacto y severidad definitiva, reproducción controlada, commit, reescaneo y verificación: pendientes.

### C09 — Gestión incompleta de errores de JWT
- Ubicación/flujo: api/server.js, cabecera Authorization → jwt.verify sin captura explícita. Evidencia: salida de Get-Content aportada en el hilo (lectura estática).
- Corrección y prueba propuestas: Gestionar tokens inválidos/expirados y devolver 401 sin información interna; comprobar respuesta.
- Impacto y severidad definitiva, reproducción controlada, commit, reescaneo y verificación: pendientes.


### C10 — Integridad y lógica de reservas
- Ubicación: `api/setup.sql` (tablas `clases`/`reservas`) y `api/server.js`, `POST /api/reservar`.
- Hallazgo original: el flujo recibía `clase_id`, descontaba una plaza y después insertaba la reserva sin comprobar si el usuario ya tenía una para esa clase. El esquema observado no declara FK ni UNIQUE sobre (`usuario_id`,`clase_id`); tampoco se acreditó una restricción de concurrencia a nivel de base de datos.
- Impacto: un mismo usuario podía generar reservas duplicadas y consumir plazas adicionales; siguen siendo riesgos separados las referencias huérfanas y la integridad estructural.
- Corrección: commit `119b2ef` (`fix(api): prevent duplicate class reservations`), publicado en `feature/separacion-admin`. La ruta bloquea la fila de la clase con `SELECT ... FOR UPDATE`, comprueba la reserva existente dentro de la transacción y responde HTTP 409 con rollback antes de descontar plazas cuando ya existe. Si no existe, continúa con el decremento condicional, INSERT y commit.
- Evidencia automatizada: `npm test`, 9/9, 0 fallos. La nueva prueba HTTP usa DB simulada y verifica 409, rollback, ausencia de commit y que el contador simulado no disminuye. No prueba MySQL real ni concurrencia.
- Evidencia desplegada: archivos `server.js` e `integration.test.js` transferidos por SFTP e instalados en APP-GYM con SHA-256 coincidente entre Windows, transferencia e instalación; `node --check` correcto; servicio reiniciado y activo, `NRestarts=0`; `/api/salud` HTTP 200.
- Reproducción real: POST `/api/reservar` autenticado para usuario ID 1 y clase ID 2, que ya tenía reserva, devolvió HTTP 409 `Ya tienes una reserva para esta clase`. Consulta posterior confirmó que las reservas históricas ID 2 y 11 seguían presentes y que `plazas_libres` observado después era 13. No se registró contador inmediatamente antes de la petición, por lo que la no disminución en MySQL real no se afirma como comparación pre/post.
- Estado: corregido y verificado para el flujo de duplicado ensayado. No se borraron registros. Pendientes: índice UNIQUE/FK, pruebas de concurrencia contra MySQL real y comprobación de otras vías de escritura; no declarar integridad completa del esquema.

**Evidencia adicional de C03:** setup.sql usa MD5 para cargar las cuentas de demostración; contraseñas conocidas presentes en el material original. No copiar valores a la documentación. Revisar migración y rotación antes de la entrega.

### C11 — JWT en localStorage
- Ubicación: web/app.js, entrar(), cabecera(), TOKEN_GUARDADO; respuesta del login de api/server.js; referencia base indicada. Evidencia: salida de Get-Content en hilo, lectura estática.
- Flujo: datos.token → localStorage.setItem('token', ...) → lectura mediante getItem → Authorization: Bearer. Persistencia entre visitas; JavaScript del mismo origen puede leerlo. No se ha demostrado robo de token ni una cadena de ataque.
- Propuesta: evaluar almacenamiento y ciclo de sesión (incluida caducidad y cierre de sesión), reducir superficie XSS y valorar alternativas como cookie HttpOnly/Secure/SameSite con protección CSRF si se cambia el mecanismo. No dar por elegida esta modificación sin contrastar alcance.
- Severidad, reproducción, commit y verificación: pendientes.

### C12 — Posible XSS en renderizado de catálogo
- Ubicación: web/app.js, mostrarApp(); api/server.js, GET /api/clases. Evidencia: salida de Get-Content en hilo, lectura estática.
- Flujo: SELECT de catálogo → JSON → propiedades c.nombre, c.horario, c.plazas_libres, c.aforo y c.id → concatenación → tr.innerHTML (incluido onclick). La interpretación de HTML es observable por lectura; no se ha probado que un atacante pueda controlar los datos de catálogo.
- Propuesta: crear elementos y asignar texto mediante textContent, validar identificadores y usar listeners de eventos; comprobar renderizado legítimo y que los datos de prueba se presentan como texto, sin interpretación de HTML.
- Severidad, reproducción, commit y verificación: pendientes. No confundir con C06, aunque ambos afectan al tratamiento de contenido.

### C13 — Cierre de sesión ineficaz
- Ubicación: web/index.html, botón Salir; web/app.js, TOKEN_GUARDADO y cabecera().
- Flujo: clic en Salir → location.reload() → localStorage.getItem('token') → mostrarApp(); no se borra el JWT. La cabecera Bearer sigue obteniendo el token almacenado.
- Impacto potencial: sesión persistente tras salida aparente, acceso posterior desde el mismo navegador mientras el token siga válido. No reproducido.
- Propuesta: implementar salida efectiva (limpiar datos locales de sesión y volver a login); valorar revocación del JWT o estrategia de caducidad según arquitectura. Borrado local no equivale a revocación en servidor.
- Verificación prevista: iniciar sesión, pulsar Salir, recargar, comprobar que no se reutiliza el token local y que una operación protegida requiere autenticación. Evaluar revocación si se implementa. Severidad, prueba, commit y regresión pendientes.

## 4. Otras observaciones
INC-01 (funcional, no vulnerabilidad por sí sola): `api/config.js` original comienza con `<?php`. T04-APP-05: node --check del baseline en APP-GYM, SyntaxError Unexpected token '<', código 1. T04-APP-06: retirada de la línea PHP, diff limitado a esa eliminación, hash coincidente `9acb1eb9ec4e772edf875279e4f6d3034315f72780e723465a1c42ad0f17e1bd`, node --check código 0, commit `0dfdc65`. Integración posterior positiva tras externalizar configuración e instalar dependencias. El fallo sintáctico original está reproducido, no se afirma haber arrancado la aplicación original. README en api/ en lugar de raíz: mejora de organización, no hallazgo de seguridad.

Observaciones de diseño y funcionamiento: el app.listen original no fija host (el log no prueba escucha local). Corregido provisionalmente para integración en `cadface`: escucha explícita 127.0.0.1, hash coincidente y ss local T04-APP-11/15; no prueba aislamiento por firewall. Las rutas administrativas y públicas siguen en el mismo listener local; separación pendiente antes de ampliar escucha. La revisión de SQL confirma que no se declaran restricciones o triggers que resuelvan los problemas de reservas observados en JS; ver C10. INSERT iniciales no idempotentes; el script original no crea cuenta ni concede permisos; mínimos de despliegue configurados y probados según C02. Express 4 y manejadores async: revisar tratamiento de promesas rechazadas. Las métricas administrativas son constantes en el código original. Las consultas SQL visibles están parametrizadas; no se concluye ausencia de inyecciones en toda la aplicación. C06 recoge tanto el riesgo de interpretar plantilla como el de salida HTML; separar fichas si la validación posterior lo requiere.

Frontend: base API por defecto localhost:3000 (puede existir override; HTML original no lo establece); adaptar a proxy del mismo origen y separar ingresos de SPA pública. La restauración automática basada en token guardado y catálogo público no valida sesión por sí sola. textContent y encodeURIComponent aparecen en otros flujos; la codificación de URL no evita el uso de entrada como plantilla EJS en C06. No se ha ejecutado el frontend ni probado estas hipótesis.

HTML usa eventos onclick en línea y enlace administrativo visible; adaptar a listeners y administración separada. CSS local sin recursos externos. .gitignore incluye .env, pero no protege secretos ya versionados; revisar exclusiones antes de incorporar configuraciones. Estado Git inicial comprobado sin cambios versionados y con informe.md no seguido. Estado observado 08/12/2026 (T04.4.79): main adelantada siete commits respecto a origin/main y árbol de trabajo limpio tras el commit del parche 04. El informe.md está versionado desde el commit ef994cb y actualmente en actualización documental. Push pendiente.

### Incidencia de compatibilidad del parche 05


La actualización de mysql2 provocó el error PUBLIC_KEY_RETRIEVAL_NOT_ALLOWED al consultar clases, con caída y reinicio del servicio.

Se evaluaron tres alternativas:

- Socket Unix: descartado por incompatibilidad con la cuenta existente gymnebula_app@127.0.0.1.
- TLS con certificados existentes: descartado para esta intervención por ausencia de identidad adecuada del servidor en el certificado disponible.
- Clave pública RSA de confianza: seleccionada y validada.

Se mantiene caching_sha2_password y la conexión TCP por loopback.

Clave pública original: `/var/lib/mysql/public_key.pem`.

Copia de confianza: `/etc/gymnebula-public/mysql-public-key.pem`.

Directorio root:root, modo 0755. Archivo root:gymnebula, modo 0640.

SHA256 coincidente entre original y copia:
`3eaa06b2f9fe3d5e6c10de1223a5993e4cda0f2e3a831c54d4fb266cc602848a`

Lectura permitida y escritura denegada al usuario gymnebula.

Se modificó api/config.js para cargar serverPublicKey desde dicho archivo y establecer allowPublicKeyRetrieval: false.

No se modificaron credenciales, cuentas MySQL ni permisos de la base de datos.

La solución protege el intercambio de contraseña durante la autenticación RSA, pero no cifra todo el tráfico SQL. Se mantiene la comunicación local por loopback.

En caso de renovación de la clave RSA de MySQL, deberá actualizarse la copia de confianza, verificar su integridad y permisos, y repetir las pruebas de autenticación.

La configuración nueva depende de la provisión previa de la clave pública local; no distribuir claves privadas ni secretos. La incidencia mostró además errores asíncronos no gestionados, pendientes de corrección. La prueba en frío respalda la compatibilidad, sin constituir captura del intercambio criptográfico.

## 5. Correcciones y pruebas de regresión

| Commit local | Cambio | Evidencia y alcance |
|---|---|---|
| `0dfdc65` | INC-01: eliminar prefijo PHP de config.js | Sintaxis 1 → 0; T04-APP-05/06 |
| `e749a33` | C01/C02: externalizar secretos y validar configuración | Cinco casos de configuración, integración y permisos; T04-APP-04/07/11/14 |
| `c9ccead` | Incorporar lockfile inicial | Hash verificado; T04-APP-08/10; no es remediación de dependencias |
| `cadface` | Restringir listener a loopback para integración | ss local, salud/clases HTTP200; T04-APP-11/12/15 |
| `a7f6b31` | C04: imponer rol cliente en registro público | Sintaxis, hash, despliegue, dos pruebas posteriores, limpieza; T04-APP-19–25 |
| `cd0b058` | C06: separar plantilla EJS de entrada no confiable y aplicar escape HTML | Sintaxis, respaldo, integridad, despliegue, regresión funcional, escape HTML y revisión estática; T04.4.59–79 |
| `119b2ef` | C10: rechazar nuevas reservas duplicadas mediante bloqueo de fila y comprobación dentro de transacción | Suite 9/9 (DB simulada), despliegue con SHA-256 coincidente y prueba MySQL real HTTP 409; reservas 2 y 11 conservadas. Sin prueba de concurrencia MySQL ni UNIQUE estructural |

Los commits históricos de esta tabla se observaron primero en el fork local; el parche C10 `119b2ef` tiene push confirmado a `origin/feature/separacion-admin`. No se modifica el original. Los cambios de configuración de servicios/BD se documentan aparte en la memoria técnica y el CONTROL; no se atribuyen a commits de código que no los contienen.

La API se ejecuta mediante systemd con cuenta gymnebula, sin capacidades efectivas y NoNewPrivs=1 en la comprobación estable T04-APP-15; enable acreditado T04-APP-16. No se ha ensayado reinicio completo de VM ni restauración. Las pruebas manuales y el script puntual de registro/login no constituyen todavía la suite versionada de pruebas unitarias e integración exigida por el requisito 11. Reescaneo npm realizado; otros reescaneos SCA/SAST/DAST aplicables pendientes.

### 5.1. Parche 05 — despliegue y regresión (commit local acreditado)


- FW-GYM y APP-GYM arrancadas. WAN desconectada. WEB-GYM apagada.
- Caché npm v2: 119858375 bytes. Validación tar correcta, código 0.
- SHA256 Windows y Debian coincidente:
  `121b819d717437dafc0051007ada3eefdef09450aae2248383fb6fff53f1aea`
- Extracción en `/home/adminhv/gymnebula-npm-offline-v2`, sin reutilizar la extracción parcial anterior.
- Instalación mediante npm ci offline, con PATH explícito, caché local y scripts deshabilitados.
- Resultado: 101 paquetes instalados en 4 segundos.
- Carga de las cinco dependencias como usuario gymnebula: correcta.
- Servicio gymnebula-api recuperado y endpoint de salud HTTP 200.


Validación sintáctica Windows: código 0.

Respaldo:
`/etc/gymnebula/config.js.pre-rsa-parche05`

SHA256 del respaldo y configuración anterior:
`959031b4e49a87f6243828609d71149212543332e9444004c4ebd75eecf147aa`

SHA256 de configuración nueva, coincidente en Windows, transferencia e instalación:
`2713d12d812c2fae8b2b354cc1a28856a80a9943bb89e88ba27e69e6413268e3`

Archivo instalado en `/opt/gymnebula/api/config.js`, root:root, modo 0644.

Prueba SELECT 1 satisfactoria mediante unidad temporal ejecutada como gymnebula.

Autenticación en frío comprobada tras detener API, ejecutar FLUSH PRIVILEGES autorizado y arrancar nuevamente el servicio.

GET /api/clases: HTTP 200. Journal posterior sin errores ni reinicios observados en el intervalo consultado.

#### 5.1.1. Regresiones funcionales

| Endpoint | Resultado observado |
|---|---|
| GET /api/salud | HTTP 200 |
| GET /api/clases | HTTP 200, cuatro clases |
| POST /api/registro | HTTP 201 |
| POST /api/login | JWT recibido y usuario cliente correcto |
| POST /api/reservar | HTTP 201 |
| GET /api/reservas/5 | HTTP 200, reserva propia |
| GET /api/diploma | HTTP 200, HTML esperado |
| GET /api/admin/ingresos | Cliente HTTP 403; administrador HTTP 200 |

Resultado funcional satisfactorio en los ocho endpoints.

No se registró directamente el código HTTP de login. No constituye una auditoría completa de seguridad ni de autorización.

#### 5.1.2. Limpieza de pruebas

Usuario temporal ID 9 y reserva ID 5 eliminados mediante transacción.

Filas eliminadas: una reserva y un usuario.

Consultas posteriores: cero registros restantes de la prueba.

Variables temporales TOKEN, TOKEN_ADMIN, RESP_LOGIN, RESP_ADMIN y ADMIN_PASS eliminadas de la sesión Bash y ausencia comprobada.

Eliminar variables no equivale a revocar los JWT emitidos.

Los hashes de config.js y ambos manifiestos del ZIP coinciden con los registrados en el hilo. La prueba de login no registró directamente el código HTTP. No se acredita aislamiento negativo ni seguridad integral. Commit local del parche 05: `d7dc0dc43bffc379fec4e48ef35c1e9d4edc87bb`; árbol limpio y nueve commits por delante de origin/main comprobados. Push pendiente. Esta revisión documental posterior aún no está versionada.


### 5.2. Actualización de correcciones y pruebas — 13/12/2026

Esta subsección actualiza el estado de las fichas históricas C01–C13 con las pruebas y commits comunicados posteriormente. Cuando exista discrepancia, esta actualización describe el estado más reciente; no elimina la descripción del hallazgo original ni convierte una prueba parcial en cierre integral.

| Candidato | Estado actualizado y evidencia | Límite / riesgo residual |
|---|---|---|
| C01 | Secretos externalizados de la configuración activa; configuración protegida y servicio usa cuenta `gymnebula`. | Revisión y rotación histórica completas no se deducen solo de la externalización. |
| C02 | Credencial de BD externalizada/rotada; permisos de archivo y usuario de servicio revisados en evidencias previas. | No afirmar protección frente al compromiso del proceso ni cifrado integral del tráfico SQL. |
| C03 | Scrypt incorporado para nuevas operaciones y pruebas unitarias de contraseña; esquema `password` ampliado a 255 caracteres. | El historial/esquema de cuentas antiguas y cualquier hash MD5 residual requieren migración/rotación controlada; no se declara migración universal. |
| C04 | Registro público fuerza rol cliente; cambio recogido en `a7f6b31` y correcciones posteriores de autenticación/rol en `d93df2d`. | Pruebas puntuales no equivalen a revisión exhaustiva de todas las rutas administrativas. |
| C05 | Consulta de reserva restringida por `r.usuario_id = ?`; reserva propia ID 1 HTTP 200 y reserva ajena ID 3 HTTP 404. Commit `d2358b1`. | Solo quedan acreditados los dos casos ensayados; revisar otras operaciones sobre objetos. |
| C06 | Plantilla EJS fija y entrada tratada como dato con escape. El 13/12 `/api/diploma?texto=<%= 7*7 %>` devolvió HTTP 200 y `&lt;%= 7*7 %&gt;`; una entrada `<script>` también se devolvió escapada. | La prueba demuestra escape/no evaluación para esos vectores; no es una auditoría exhaustiva de SSTI/XSS ni reescaneo completo. |
| C07 | La revisión del `server.js` desplegado no encontró middleware CORS permisivo y `HEAD /api/salud` no devolvió cabeceras `Access-Control-Allow-*` (CONTROL v0.44). | OPTIONS y prueba desde navegador/origen externo no acreditadas aquí. Estado parcial. |
| C08 | Middleware inspeccionado: respuestas genéricas para 400/413/500 y registro interno del nombre del error, sin enviar `err.message`/`err.stack`. JSON malformado al endpoint de diploma devolvió HTTP 400 genérico. | El resultado HTTP 400 fue observado en la API; ampliar pruebas a errores 413/500 no acreditado en esta sesión. |
| C09 | Rechazo sin token en ruta protegida HTTP 401; gestión de JWT inválido revisada en commit `d93df2d`. | No se conserva en esta actualización una matriz completa de tokens inválidos, expirados y firma incorrecta. |
| C10 | Commit inicial `5ed75b5` incorporó transacción; parche posterior `119b2ef` bloquea la fila de clase y rechaza duplicados con HTTP 409 antes de descontar plazas. Suite 9/9 y prueba real desplegada. | No hay UNIQUE/FK estructural ni prueba de concurrencia contra MySQL real; dos reservas históricas se conservan. |
| C11 | JWT mantenido en variable de memoria y enviado como Bearer; revisión estática no observó persistencia nueva en `localStorage`. | XSS durante sesión puede exponer el token en memoria; no equivale a cookie HttpOnly ni a revocación del JWT. |
| C12 | Frontend usa `createElement` y `textContent`; revisión estática sin coincidencias `innerHTML` en el archivo examinado. | Prueba dinámica con valores de catálogo controlados por atacante no acreditada. |
| C13 | Logout limpia `token` y `nombre` de almacenamiento heredado. Commit `d8902de`, publicado en `feature/separacion-admin`, desplegado en WEB-GYM con SHA-256 coincidente y prueba de interfaz posterior al despliegue. | Borrado local no revoca JWT ya emitidos en el servidor. |

#### 5.2.1. Commits del fork confirmados el 13/12/2026

| Commit | Cambio |
|---|---|
| `d93df2d` | Gestión de JWT inválidos y rol cliente. |
| `d2358b1` | Autorización de reserva por propietario. |
| `5ed75b5` | Contraseñas, errores y transacciones de reserva. |
| `e681203` | Pruebas unitarias y de integración HTTP. |
| `d8902de` | Limpieza de datos heredados de sesión en logout. |
| `119b2ef` | C10: prevención de reservas duplicadas mediante bloqueo de fila y comprobación transaccional. |

Antes de la actualización documental, Rodrigo comunicó `feature/separacion-admin...origin/feature/separacion-admin`, sin cambios pendientes. La comprobación posterior mostró `informe.md` modificado y sin errores de `git diff --check`; este cambio documental aún está pendiente de revisión y commit. El repositorio original no se modifica.

#### 5.2.2. Suite automatizada (R11)

`npm test` ejecutado con 9/9 pruebas satisfactorias y 0 fallos. La suite contiene pruebas unitarias de contraseña/scrypt y pruebas de integración HTTP con dependencias de BD simuladas. Cubre rutas y respuestas HTTP seleccionadas, no integra con una instancia MySQL real, no prueba concurrencia, aislamiento completo, todas las rutas administrativas ni recuperación. Las pruebas manuales contra MySQL real se documentan por separado y no deben confundirse con esta suite automatizada.

#### 5.2.3. WAF / ModSecurity (R14)

El 13/12 una petición de prueba SQLi recibió HTTP 403. La configuración inspeccionada en WEB-GYM indica `SecRuleEngine On`, `SecAuditEngine RelevantOnly` y registro serial en `/var/log/nginx/modsec_audit.log`. El registro de auditoría correlacionado identifica CRS 3.3.4: regla 942100 (detección SQLi/libinjection) y regla 949110 (bloqueo por puntuación de anomalía 8 frente a umbral 5), transacción `q7tbsvYv`. La regla 920350 aparece como advertencia por Host numérico, no como causa principal del bloqueo. Evidencia: salida HTTP y extracto del audit log aportados en la sesión guiada del 13/12.

#### 5.2.4. Parche C10 — prevención de reservas duplicadas (13/12/2026)

| Elemento | Evidencia |
|---|---|
| Commit | `119b2ef fix(api): prevent duplicate class reservations`, push confirmado a `origin/feature/separacion-admin`. |
| Archivos | `api/server.js` y `api/test/integration.test.js`. |
| Suite | `npm test`: 9 pruebas, 9 correctas, 0 fallidas. La prueba nueva utiliza DB simulada. |
| Integridad de transferencia | `server.js`: `9395d0a3388eb09cf5412c745b89223cc9d6d84da0811a303d5e6a20f3cd90b8`; `integration.test.js`: `c7110d9931c6391f0948fc3a7547374bb4c98ed5fdbf3478007942d3a938e573`; hashes coincidentes en Windows, `/home/adminhv` e instalación. |
| Instalación | APP-GYM, root:root, modo 0644; `node --check` de ambos archivos sin errores; respaldo previo de `server.js` conservado. |
| Servicio y salud | `gymnebula-api` active/running, `NRestarts=0`; `/api/salud` HTTP 200 en `10.77.30.10:3000`. |
| Prueba real | POST duplicado para usuario 1/clase 2: HTTP 409 y mensaje esperado. Consulta posterior confirmó reservas ID 2 y 11; plazas libres observadas: 13. |

**Límites:** no se midió el contador inmediatamente antes de la petición real; la ausencia de decremento se verifica en la prueba simulada y se infiere del flujo transaccional del código para el caso duplicado. No se añadió UNIQUE ni FK; no se ensayó concurrencia contra MySQL real. Las dos reservas históricas se conservaron porque no se pudo determinar si la ID 11 era de prueba.

### 5.3. Recuperación y copias — actualización 13/12/2026

- API y MySQL estaban `active (running)` y `enabled`; ambos tienen `Restart=on-failure`. API: `RestartUSec=5s`; MySQL: `100ms`. Esto acredita configuración de recuperación de proceso, no recuperación ante caída de VM.
- Existe `/var/backups/gymnebula-T04.4.706/gymnebula.sql`, 4,3 KB, `root:root`, modo 600. SHA-256 observado: `f61690b78723de4c69f5bc7ac05e7b1936153e27b7c5b325faef64a552b19c7d`.
- Los temporizadores consultados no incluyen un backup específico de GymNebula. La copia T04.4.706 no se restauró durante esta comprobación. El CONTROL registra una restauración aislada anterior de otra copia (T04.4.795), que recuperó tres tablas, cinco usuarios, cuatro clases y cuatro reservas; no atribuir ese ensayo a la copia T04.4.706.
- No se ha ensayado caída completa de WEB-GYM, APP-GYM o FW-GYM en esta actualización.

## 6. Riesgos residuales y tareas pendientes

1. **Infraestructura y flujos (R01–R07):** la aplicación y los servicios principales están desplegados; DNS/TLS/mTLS y reglas de segmentación tienen evidencias. La prueba desde WEB-GYM acredita acceso a API TCP/3000 y bloqueos correlacionados por OPNsense hacia MySQL TCP/3306 y administración TCP/8443. Falta integrar el esquema de red/tabla de flujos y el índice exacto de capturas; repetir en vivo un flujo permitido y uno denegado.
2. **Bastionado (R08):** hay controles Nginx/ModSecurity observados (`autoindex off`, límite de cuerpo, timeouts, TLS, cabeceras y WAF), pero el checklist completo de clase, servidor por servidor, con equivalencia Apache→Nginx/Node, justificación y prueba no queda cerrado en el informe aportado.
3. **Docker (R09):** no se usan contenedores en el despliegue principal. Decisión: instalación nativa con systemd para reducir capas y facilitar la defensa de procesos, permisos y red. No aplica experimento de puertos Docker porque no se despliegan contenedores; confirmar que ninguna herramienta auxiliar dentro del alcance use Docker antes de cerrar.
4. **Continuidad (R10):** systemd reinicia procesos ante fallos; hay backups protegidos y una restauración aislada histórica de otra copia. No hay timer específico de backup GymNebula acreditado, ni restauración de la copia T04.4.706, ni prueba de caída de VM.
5. **Testing (R11):** suite versionada `npm test` 9/9. Limitación: integración HTTP con BD simulada; no sustituye pruebas automatizadas contra MySQL real, concurrencia ni cobertura exhaustiva. Explicar esa limitación en defensa.
6. **Auditoría (R12):** `informe.md` contiene metodología, matriz y fichas C01–C13; esta actualización reconcilia evidencias posteriores. Sigue pendiente completar severidad, explotación controlada y evidencia por candidato conforme al formato de clase, sin inventar explotación ni CVSS.
7. **Fork y trazabilidad (R13):** fork `rodrigosubirats/findeval-gymnebula`, rama `feature/separacion-admin`; commits `d93df2d`, `d2358b1`, `5ed75b5`, `e681203`, `d8902de`. Último `status` comunicado limpio y sincronizado con origin.
8. **Remediación (R14):** C05, C06, C10 y C13 tienen pruebas concretas descritas; bloqueo CRS 942100/949110 correlacionado. C07/C08/C09/C11/C12 tienen evidencias parciales. Reescaneos SAST/DAST adicionales y reintentos específicos no están completos para todos los candidatos. Los hallazgos complejos se mantienen como riesgo residual propuesto y justificado, no como corregidos.
9. **Justificación (R15):** la documentación contiene decisiones y motivos de arquitectura, segmentación, TLS/mTLS, systemd y no uso de Docker. Falta consolidar una justificación trazable para cada flujo, puerto, regla y control en el PDF final y ensayar cambios en vivo.

**Conclusión de estado:** no se declara cumplimiento integral de los 15 requisitos. El proyecto presenta un avance técnico sustancial, pero varios requisitos están parcialmente acreditados y la defensa presencial sigue siendo obligatoria. La aceptación final depende de demostración en vivo, no solo de este informe.

## 7. Referencias y trazabilidad
- Original: https://github.com/andriufit/findeval-gymnebula
- Fork: https://github.com/rodrigosubirats/findeval-gymnebula
- Etiqueta: `baseline-original`.
- Evidencias originales: hilo de ejecución guiada; índice local en `../evidencias/INDICE.md`, CONTROL v0.22 §§3.11–3.13 y extracto del parche 03 indicado en C04. El informe se actualiza a partir del borrador aportado por Rodrigo en T04.4.58, las salidas de ejecución disponibles y el CONTROL; no se han exportado todas las salidas/capturas ni se ha accedido al laboratorio en esta revisión.
- La referencia de cada cambio corresponde al commit local observado, no a una publicación remota verificada. No publicar secretos ni evidencias privadas en Git.
- Evidencias del parche 04 (C06), 08/12/2026: revisión del código, corrección, validación sintáctica, hashes, respaldo, transferencia, despliegue, reinicio, regresión funcional, escape HTML, revisión estática y versionado local; T04.4.59–79 del hilo de ejecución guiada. Commit `cd0b058e4747f111f8e59ec0a322cea87e7841ea`. La huella SSH se verificó después de su aceptación inicial y coincidió con la del servidor. No se ha realizado push ni se ha ensayado la restauración del respaldo.

- Parche 05: T04-APP-28–37, índice y resumen `../evidencias/T04_09-12-2026_Parche05_Cierre_tecnico.txt`, SHA256 `3db0ee2d9609f9b54b3bc3b76b5129c80793008776f11deac283de68d857ce4e`. Índice guardado y verificado en el hilo. No se ha ensayado restauración.

- Actualización 13/12/2026: pruebas C05/C06/C08/C10/C13, auditoría WAF CRS y estado de systemd/backup documentados en §5.2–5.3; commits y rama sincronizada según salidas de Git comunicadas por Rodrigo.
- Evidencia WAF: transacción `q7tbsvYv`, CRS 3.3.4, reglas 942100 y 949110; salida HTTP 403 y audit log aportados en la sesión guiada. No se conserva en este paquete el archivo de log completo, por lo que la evidencia original debe mantenerse en el repositorio local de evidencias.
- Backup T04.4.706: SHA-256 `f61690b78723de4c69f5bc7ac05e7b1936153e27b7c5b325faef64a552b19c7d`; hash registrado como evidencia de integridad, no de restauración.
