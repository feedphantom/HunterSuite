# HunterSuite

Panel local de control para APTHunter, InfoHunter, WatchHunter, DetectionHunter y CaseHunter. Incluye lanzador, buscador común, seguimiento del recolector, bandeja de envíos y copias restaurables. Interfaz español/inglés.

## Arranque

Desde esta carpeta en PowerShell:

```powershell
.\run.ps1
```

También puedes iniciar Streamlit directamente desde esta carpeta, con tu entorno virtual activado y las dependencias de `requirements.txt` instaladas:

```shell
streamlit run app.py --server.address 127.0.0.1 --server.port 8500
```

Si el comando `streamlit` no está disponible, utiliza `python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8500`. Para instalar las dependencias en el entorno activo: `python -m pip install -r requirements.txt`.

Abre http://127.0.0.1:8500. El lanzador instala sus propias dependencias en `.venv` si faltan. Requiere Python 3.11 o posterior; el panel se ha comprobado en Windows con Python 3.14. Puedes descargar solo HunterSuite: el panel puede descargar y preparar las otras aplicaciones al pulsar sus botones de inicio. El panel reconoce los entornos `.venv` y `venv` que ya existan. `HunterSuite.code-workspace`, incluido en el paquete completo, permite abrir los seis proyectos desde VS Code.

## Descargar y preparar las aplicaciones

Para descargar aplicaciones desde el panel, instala **Git**, mantenlo disponible en el `PATH` y utiliza una conexión a Internet. Cada aplicación se descarga desde su repositorio público:

| Aplicación | Repositorio |
|---|---|
| APTHunter | https://github.com/feedphantom/APTHunter |
| InfoHunter | https://github.com/feedphantom/InfoHunter |
| WatchHunter | https://github.com/feedphantom/WatchHunter |
| DetectionHunter | https://github.com/feedphantom/DetectionHunter |
| CaseHunter | https://github.com/feedphantom/CaseHunter |

En **Aplicaciones**, el panel muestra si cada herramienta está lista, sin descargar o necesita un entorno. **Descargar e iniciar** obtiene una aplicación ausente; **Preparar e iniciar** crea el entorno que falta; **Iniciar** usa el entorno ya preparado. Todos estos botones comprueban primero si la aplicación está abierta o su puerto está ocupado.

**Preparar todas las aplicaciones** descarga y prepara las cinco sin abrirlas. **Preparar e iniciar todas** hace esos pasos y las inicia. Inspeccionar el estado o abrir el panel no realiza descargas. Durante cada preparación se muestran las etapas y los errores por aplicación.

La descarga utiliza la rama predeterminada de cada repositorio, sea `main` o `master`, y publica la carpeta solo después de comprobar `app.py` y `requirements.txt`. Las carpetas existentes se conservan: no se hace `git pull` ni se reemplazan sus archivos. Una carpeta con el nombre de una aplicación pero sin su estructura esperada muestra un conflicto. Las aplicaciones se guardan junto a HunterSuite o bajo la raíz indicada mediante `HUNTER_SUITE_APPS_ROOT`.

Cada entorno nuevo se crea en `.venv` con la versión de Python que está ejecutando HunterSuite, e instala únicamente su `requirements.txt`. Para que InfoHunter instale también theHarvester, inicia HunterSuite con **Python 3.14**. Las claves API se configuran después en la aplicación correspondiente. Los entornos existentes se reutilizan; una preparación interrumpida por el instalador se marca para poder reintentarla. Los registros de instalación están en `data/logs/install-<aplicación>.log` de HunterSuite.

Los repositorios deben estar publicados y ser públicos para esta descarga sin autenticación. Antes de distribuir HunterSuite, publica las cinco aplicaciones actualizadas bajo los nombres de la tabla. El instalador no crea repositorios ni sube cambios a GitHub.

En Linux/macOS, con Git y Python instalados, puedes iniciar el panel desde su carpeta con:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8500
```

| Componente | Puerto |
|---|---:|
| HunterSuite, panel central | 8500 |
| APTHunter | 8501 |
| InfoHunter | 8504 |
| WatchHunter | 8510 |
| DetectionHunter | 8511 |
| CaseHunter | 8512 |

El panel no modifica procesos que ya estén usando esos puertos. Para gestionarlos desde aquí, detén su ejecución anterior y pulsa Iniciar. En Windows, cada aplicación lanzada pertenece a un Job Object propio con nombre aleatorio: Detener termina ese grupo, nunca un proceso elegido únicamente por su PID. Un pequeño proceso contenedor mantiene el grupo disponible aunque se reinicie el panel. El panel y las herramientas escuchan en 127.0.0.1.

Cada aplicación y el control del recolector reciben su propio entorno de ejecución: se antepone la carpeta `Scripts`/`bin` de su Python al `PATH`, se ajusta `VIRTUAL_ENV` y se elimina `PYTHONHOME` únicamente en el proceso hijo. Así, las herramientas instaladas en InfoHunter se resuelven desde su entorno aunque el panel use otro. El entorno del panel y el de la terminal no se modifican.

## Uso de las seis mejoras

1. **Aplicaciones:** inicia, comprueba, abre y detén las herramientas disponibles. Se conserva un registro de los lanzamientos propios. Una aplicación iniciada desde una terminal externa se puede abrir mediante su enlace; su terminal sigue controlando la parada.
2. **Buscador global:** actualiza el índice desde los datos locales y busca por nombre, dominio, IP, alias, CVE o texto. También llegan al índice los resultados publicados por las cinco herramientas. Se muestran hasta 200 resultados por consulta, con filtro por aplicación, enlaces a la fuente y al expediente. Si buscas una IP pública, aparece **Consultar reputación de esta IP en InfoHunter**: abre su sección de reputación con la dirección e idioma rellenados, sin lanzar la consulta automáticamente. Allí elige AbuseIPDB o RIPEstat y pulsa Consultar; inicia InfoHunter desde Aplicaciones si está detenido. Cero coincidencias locales significa que no hay datos guardados en las aplicaciones seleccionadas, no que la IP sea segura. Los PDFs se indexan por nombre, sin extraer su contenido. El índice es una proyección consultable: conserva observaciones conocidas hasta que se limpian o se borra su ámbito; los datos originales permanecen en cada herramienta.
3. **Añadir al expediente:** crea primero un expediente en CaseHunter. En cualquiera de las cinco herramientas, selecciona el expediente desde el bloque Añadir al expediente y envía el resultado. Una cola SQLite guarda el bundle y su destino. CaseHunter importa los pendientes al abrir y mientras su interfaz permanece abierta, comprobando la bandeja cada cinco segundos. Cerrar CaseHunter deja los envíos pendientes guardados. La importación conserva IDs, fecha y procedencia, omite duplicados y empieza la valoración como no verificada. Un error queda visible y puede reintentarse desde Envíos.
4. **Grafo de investigación:** abre la pestaña Grafo de CaseHunter para explorar entidades, hallazgos y vínculos. Selecciona nodos/aristas para inspeccionar confianza, fuente y evidencia. El grafo funciona localmente, permite filtrar/arrastrar/acercar y muestra hasta 240 nodos para conservar legibilidad. Las relaciones son datos del expediente o coincidencias documentadas, no atribuciones automáticas.
5. **Vigilancia:** selecciona las fuentes e intervalo y pulsa Iniciar vigilancia. WatchHunter usa un proceso independiente, concesión SQLite, token y heartbeat; puede seguir consultando después de cerrar la pestaña o la interfaz. El intervalo mínimo es 60 segundos y el predeterminado 1800. Detener solicita una parada cooperativa: una consulta en curso finaliza antes de salir. No se crea un servicio ni una tarea al iniciar Windows. Tras apagar el equipo hay que volver a iniciar la vigilancia. La opción de demo prueba el flujo sin red.
6. **Copias:** prepara un ZIP con instantáneas de SQLite y los PDFs completos de InfoHunter. La API de copia de SQLite incluye datos confirmados en WAL sin borrar diarios. Las bases se copian individualmente; no es una transacción global entre aplicaciones. Antes de restaurar, detén las cinco aplicaciones, el recolector programado y cualquier recolector CLI manual. La restauración verifica rutas, tamaños, hashes y bases antes de escribir, usa SQLite para las sustituciones y prepara recuperación por si falla un paso. Un fallo de recuperación conserva archivos `hunter-rollback-*` junto a las bases y muestra el error.

Para gestionar la vigilancia, utiliza preferentemente la sección Vigilancia del panel central. También puede iniciarse desde WatchHunter: su trabajador se separa del grupo de la interfaz y continúa aunque esta se detenga. Si una política de Windows impide esa separación, se muestra un error y se indica iniciarlo desde el panel central; no se presenta como activa una vigilancia ligada a la interfaz.

## Fuentes OSINT ampliadas

| Herramienta | Integraciones nuevas | Alcance |
|---|---|---|
| APTHunter | MISP Galaxy Ransomware; CERT-EU Threat Intelligence RSS | Catálogo de familias/grupos y referencias; avisos consultados bajo demanda |
| InfoHunter | Google DNS-over-HTTPS; API pública de usuarios GitHub; RIPEstat; AbuseIPDB | DNS, perfiles públicos y sección de reputación de IPs |
| WatchHunter | CISA Advisories; CERT Polska; NCSC UK Reports; INCIBE-CERT; JPCERT/CC | Cinco feeds oficiales adicionales, nueve fuentes en total |
| DetectionHunter | CIRCL Hashlookup; RIPEstat Network Info; AbuseIPDB | Metadatos de hashes, prefijo/ASN y reputación comunitaria de IPs |
| CaseHunter | CIRCL Hashlookup; RIPEstat Network Info; AbuseIPDB | Consultas explícitas desde entidades y guardado de evidencia con fuente/fecha |

AbuseIPDB requiere una API key: en InfoHunter se guarda desde **Configuración**; en DetectionHunter y CaseHunter puede introducirse para la sesión o configurarse mediante `ABUSEIPDB_API_KEY` antes de iniciarlos. Las demás integraciones de esta tabla funcionan sin clave. Los servicios preexistentes de InfoHunter mantienen su configuración. La consulta de un indicador solo envía ese valor al proveedor seleccionado al pulsar el botón. RIPEstat aporta contexto de enrutamiento y CIRCL metadatos de archivos conocidos; AbuseIPDB aporta reputación comunitaria, no atribución. No se visitan URLs contenidas en indicadores ni se ejecutan comandos de registros.

Cada adaptador aplica límites de respuesta, espera y registros, TLS verificado y errores por fuente. Se muestran los fallos sin sustituirlos por datos ficticios. Las ventanas RSS y los 100 registros recientes de Ransomwhere no garantizan un histórico completo. Las referencias primarias y formatos están documentados en el README de cada herramienta.

## Datos y copias

`HUNTER_SUITE_DIR` cambia la carpeta compartida; usa una ruta absoluta y el mismo valor en todas las aplicaciones. El valor predeterminado es `HunterSuite/data` junto a las cinco carpetas. `HUNTER_SUITE_APPS_ROOT` cambia la carpeta raíz que busca el panel. Las variables `WATCHHUNTER_DATA_DIR`, `DETECTIONHUNTER_DATA_DIR` y `CASEHUNTER_DATA_DIR` permiten ubicar las bases originales. El panel resuelve rutas relativas respecto al proyecto correspondiente; para ejecutar desde terminales distintas conviene usar rutas absolutas.

El intercambio y el buscador residen en `data/exchange.sqlite3`; los procesos propios en `data/processes.json`; los logs de lanzamiento en `data/logs`. Las bases, entornos, logs, secretos y archivos de datos están excluidos de Git. La copia de datos incluye:

- `CaseHunter/casehunter.db`: expedientes, entidades, vínculos, hallazgos y notas.
- `WatchHunter/watchhunter.db`: objetivos, observaciones, revisión e historial de consultas.
- `DetectionHunter/history.sqlite3`: historial de hallazgos minimizados.
- `HunterSuite/exchange.sqlite3`: índice, directorio de expedientes y envíos.
- Hasta 1000 PDFs completos de `InfoHunter/reports`.

Las copias excluyen archivos `.env` y de configuración de claves API, configuración de procesos, concesiones/PIDs del recolector, archivos de logs de origen y entornos Python. El contenido de informes y evidencias guardadas se conserva íntegro. El catálogo ATT&CK y el código se conservan con sus repositorios o el paquete de código. No se restauran automáticamente archivos de secretos ni rutas de otro equipo. Máximo 256 MiB de ZIP, 512 MiB de contenido y 25 MiB por PDF. Solo se sustituyen los miembros incluidos; los demás datos permanecen. El archivo debe mantenerse bajo el control de quien realizó la investigación: los checksums comprueban integridad, no autentican al remitente.

## Desarrollo y validación

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -q
.\.venv\Scripts\python.exe -m pip check
```

Las pruebas usan temporales y mocks para fuentes externas. Cubren cola, aislamiento y reintentos, índices, interfaz ES/EN, snapshots WAL, PDF, restauración, rollback y control de procesos. Una prueba Windows abre una instancia de demostración en un puerto libre y la detiene por su Job Object, verificando que un PID ajeno queda intacto.

Las cinco herramientas conservan su independencia y llevan copias vendorizadas de `hunter_common.py` y `hunter_bridge.py`. No importan código de un repositorio hermano. El panel lee instantáneas locales para reconstruir el índice; la comunicación de resultados usa `hunter.bundle/v1`.
