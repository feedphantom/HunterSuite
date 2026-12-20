# CLI unificada `hunter`

Un solo punto de entrada para scriptar la suite sin abrir el panel.
Desde la carpeta de HunterSuite, con su entorno activado:

```shell
python hunter.py estado
python -m huntersuite.cli estado --json
```

## Subcomandos

### `estado` (alias `status`)

Versión de la suite, y por herramienta: si está descargada, versión
instalada (`VERSION`) frente a la fijada en `suite_versions.json`,
puerto y si está ocupado (sonda solo en localhost). Además, registros
por productor en el índice compartido y entregas pendientes, leídos
en solo lectura: si el índice no existe, lo dice y no lo crea.
`--json` para automatización.

### `update` (alias `actualizar`)

Compara la versión instalada de cada herramienta (su `VERSION`)
frente a la fijada en `suite_versions.json`, más HunterSuite frente
a `suite_version` y el pin por SHA de `hunter-shared` leído de
`requirements.txt`. **Sin red por defecto**: solo ficheros locales.
Estados por herramienta: al día, desactualizada (instalada por
debajo del pin), no descargada, por encima del pin (deriva a revisar
a mano; nunca se degrada) o versión desconocida.

```shell
python hunter.py update
python hunter.py update --check
python hunter.py update --check --write-pins --dry-run
python hunter.py update --check --write-pins
```

`--check` es la única red del comando: consulta la última release
estable (`vMAJOR.MINOR.PATCH`, ni draft ni prerelease) de cada repo
`feedphantom/*` en la API de GitHub y reporta si algún pin se ha
quedado atrás; un fallo de consulta se reporta como error, nunca
como «al día». `--write-pins` (exige `--check`; `--dry-run` muestra
sin escribir) refresca `suite_versions.json` a esos tags ya
verificados —solo subidas, nunca degradaciones, y nada si alguna
consulta falló—, dejando una nota con la fecha en el propio
manifiesto. Tras refrescar pins hay que actualizar la tabla del
README y re-ejecutar la demo end-to-end antes de dar la combinación
por probada (ver `RELEASING.md`).

Lo que el comando **no** hace: descargar, sustituir ni actualizar
checkouts, crear entornos o ejecutar git/pip. Las carpetas
existentes pueden tener datos y cambios locales, así que para cada
herramienta desactualizada o ausente imprime los comandos exactos
para hacerlo a mano (clon por tag + venv + `pip install`, o
`fetch`/`checkout` del tag fijado + `pip install`, comprobando
antes que `git status --porcelain` sale vacío); una ausente también
se puede descargar desde el panel, que instala los extras
opcionales. El pin de `hunter-shared` solo se reporta: subirlo es
una PR revisada. Código de salida: `0` si todo está al día con su
pin (y, con `--check`, sin releases más nuevas ni errores de
consulta), `1` si hay algo que actualizar o revisar, `2` uso
incorrecto. `--json` da el informe completo, comandos incluidos.

### `buscar <texto>` (alias `search`)

Busca en el índice compartido local con el motor FTS5 de
hunter-shared: términos con AND, `"frase exacta"`, prefijo con `*`,
acentos plegados y ranking BM25 con snippet. Filtros:
`--producer`, `--severidad`, `--tipo` (tipo de entidad: domain, ip,
cve…), `--kind`, `--caso` (id o título exacto único), `--desde` /
`--hasta` (`YYYY-MM-DD`, sobre la fecha observada) y `--entidad`
(solo filas con esa entidad exacta normalizada; acepta forma
defanged). `--severidad`/`--tipo`/`--kind` son repetibles o
separados por comas. Paginación con `--limit`/`--offset`; la salida
de texto muestra el total real y `--json` sigue siendo la lista de
filas. `--facetas` imprime conteos por productor/severidad/kind/
tipo de entidad/caso en JSON. Sin texto, lista según los filtros.
Una coincidencia previa no establece identidad ni atribución.

```shell
python hunter.py buscar ransomware hospital --severidad high,critical
python hunter.py buscar --entidad gateway[.]example[.]test --tipo domain
python hunter.py buscar CVE-2024-12345 --desde 2026-01-01 --facetas
```

### `indice refrescar|estado|podar` (alias `index`)

`refrescar` reindexa desde los datos locales de cada herramienta
(igual que el botón del panel; `--podar` poda después) y reporta
por productor los indexados por namespace y los saltados con su
motivo: APTHunter grupos/técnicas/software ATT&CK
(`attack-group:`/`attack-technique:`/`attack-software:`) desde el
dataset Enterprise local y CISA KEV (`kev:`) desde la caché local
que APTHunter escribe al cargar el catálogo (sin carga previa en
APTHunter, KEV se salta; HunterSuite nunca lo descarga);
InfoHunter informes PDF (`report:`) e historial local de consultas
(`info-history:`, hechos acotados sin claves); WatchHunter alertas
(`watchhunter:`); ReverseHunter entregas a casos más el conteo de
análisis indexados opt-in (`rh-index:`, que no se refrescan ni se
podan aquí). `estado` muestra registros por productor y total, sin
crear la base si aún no existe. `podar` retira solo las filas de
esos namespaces cuyo origen ya no existe, y solo cuando la fuente
se pudo enumerar completa: si falta, está corrupta o toca su tope,
ese namespace se salta (estado `partial`/`skipped` con el motivo)
en vez de podar a ciegas; los hallazgos indexados por otras vías se
conservan. CaseHunter sincroniza sus borrados al refrescar;
DetectionHunter no tiene namespace propio y ReverseHunter
`rh-index:` no tiene fuente local enumerable (retirada manual en
ReverseHunter): ambos se reportan como saltados. `--producer`
limita la poda a una herramienta y `--json` da el informe completo
en JSON (indexados/podados/saltados por productor y namespace).
La poda nunca toca los datos de origen, solo el índice compartido.

### `analizar <herramienta> ...` (alias `analyze`)

Reutiliza la CLI parcial de cada herramienta en su propio checkout e
intérprete (`.venv`/`venv` si existe):

```shell
python hunter.py analizar info -- -d gateway.example.test
python hunter.py analizar apt -- --country "Exampleland" --export-csv apt.csv
python hunter.py analizar watch -- --demo
python hunter.py analizar detection eventos.jsonl --indicators indicadores.txt --salida bundle.json
python hunter.py analizar reverse muestra.bin --salida bundle.json
```

InfoHunter/APTHunter/WatchHunter reciben sus argumentos tal cual
(tras `--` si empiezan por guion). DetectionHunter y ReverseHunter,
que no tenían CLI, corren mediante un runner interno en su propio
intérprete y devuelven un resumen JSON; con `--salida` escriben el
bundle `hunter.bundle/v1`. El triaje de ReverseHunter es estático: la
muestra se lee como bytes y nunca se ejecuta. CaseHunter no analiza
(usa `exportar caso`). `--dry-run` muestra el comando exacto sin
ejecutarlo. Si una herramienta no está descargada, error claro: la
CLI no descarga ni instala nada. La única red posible es la de la
herramienta delegada que invoques explícitamente (OSINT de
InfoHunter, colector de WatchHunter).

### `exportar` (alias `export`)

```shell
python hunter.py exportar bundle bundle.json --formato html --tlp AMBER -o informe.html
python hunter.py exportar caso --listar
python hunter.py exportar caso <id> --formato md --tlp GREEN -o caso.md
python hunter.py exportar indice --formato csv -o indice.csv
```

Formatos `html` (imprimible; «imprimir a PDF» del navegador es la vía
PDF), `md`, `csv` y `json`, con marca TLP (`CLEAR`, `GREEN`,
`AMBER` por defecto, `AMBER+STRICT`, `RED`) y aviso de registros sin
verificar / sin atribución en cada exportación. Sin `-o` escribe en
stdout; no sobrescribe sin `--force`. El caso se lee de la base de
CaseHunter en solo lectura.

## Notas

- Códigos de salida: `0` ok, `2` uso/herramienta ausente, `1` error
  de ejecución (en `update`, `1` también significa «hay algo que
  actualizar o revisar»).
- `HUNTER_SUITE_APPS_ROOT` y `HUNTER_SUITE_DIR` se respetan igual
  que en el panel.
- HunterSuite ya fija el paquete `hunter-shared` v0.3.0 por SHA
  completo (`4eccd9aa41dd5556f52fe4ef87e2fb65ab563c6e` en `requirements.txt`,
  `requirements-lock.txt` y `pyproject.toml`), y `hunter_common.py` /
  `hunter_bridge.py` son shims finos sobre `hunter_shared.*`.
  `huntersuite/reports.py` sigue siendo una copia transitoria de
  `hunter_shared.reports` pendiente de sustituir por el import del
  paquete en un cambio posterior.
