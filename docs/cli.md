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

### `buscar <texto>` (alias `search`)

Busca en el índice compartido local (`--producer`, `--limit`,
`--json`). Una coincidencia previa no establece identidad ni
atribución.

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
  de ejecución.
- `HUNTER_SUITE_APPS_ROOT` y `HUNTER_SUITE_DIR` se respetan igual
  que en el panel.
- HunterSuite ya fija el paquete `hunter-shared` v0.3.0 por SHA
  completo (`4eccd9aa41dd5556f52fe4ef87e2fb65ab563c6e` en `requirements.txt`,
  `requirements-lock.txt` y `pyproject.toml`), y `hunter_common.py` /
  `hunter_bridge.py` son shims finos sobre `hunter_shared.*`.
  `huntersuite/reports.py` sigue siendo una copia transitoria de
  `hunter_shared.reports` pendiente de sustituir por el import del
  paquete en un cambio posterior.
