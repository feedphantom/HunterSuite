# Hunter suite — demo de principio a fin / end-to-end demo

Un caso sintético que recorre las seis herramientas sin tocar la red: una alerta
ficticia sobre **Acme Gateway** y el dominio `gateway.example.test`
(`192.0.2.42`, rango de documentación TEST-NET-1) entra por WatchHunter, recibe
contexto ATT&CK, enriquecimiento OSINT simulado y detección en logs, y acaba
como caso en CaseHunter. Todo es inventado: no hay vulnerabilidad, víctima,
actor ni atribución reales. Tiempo estimado: **10–15 minutos**.

*A synthetic case that walks through all six tools without touching the
network: a fictional alert about **Acme Gateway** and the domain
`gateway.example.test` (`192.0.2.42`, TEST-NET-1 documentation range) enters
through WatchHunter, gets ATT&CK context, simulated OSINT enrichment and log
detection, and ends up as a case in CaseHunter. Everything is invented: no
real vulnerability, victim, actor or attribution. Estimated time:
**10–15 minutes**.*

## Artefactos / Artifacts

| Paso / Step | Archivo / File | Qué es / What it is |
|---|---|---|
| 1 WatchHunter | `01-watchhunter-feed.xml` | Feed RSS ficticio (1 aviso que coincide, 1 ajeno) / Fictional RSS feed (1 matching, 1 unrelated item) |
| 1 WatchHunter | `01-watchhunter.bundle.json` | Bundle `hunter.bundle/v1` exportado de la alerta / Bundle exported from the alert |
| 2 APTHunter | `02-apthunter.bundle.json` | Actor ficticio + técnicas genéricas T1566 y T1071.001 / Fictional actor + generic techniques |
| 3 InfoHunter | `03-infohunter.bundle.json` | Resultados DNS/WHOIS sintéticos del dominio / Synthetic DNS/WHOIS results |
| 4 DetectionHunter | `04-detectionhunter-events.jsonl` + `04-indicators.txt` | 5 eventos estilo Sysmon + indicadores / Sysmon-style events + indicators |
| 4 DetectionHunter | `04-detectionhunter.bundle.json` | Hallazgos esperados (5) / Expected findings (5) |
| — | `validate_demo.py` | Comprueba todos los artefactos sin red / Validates every artifact offline |

Los bundles se generaron con el código real de cada herramienta
(`export_alerts`, `groups_bundle`, `analysis_bundle`, `analyze` +
`results_bundle`), no a mano. / *The bundles were generated with each tool's
real code, not hand-written.*

## Guion / Walkthrough

0. **HunterSuite (1 min).** Arranca el panel (`run.ps1` o
   `streamlit run app.py`, puerto 8500) y lanza las aplicaciones desde ahí;
   o abre cada herramienta por su puerto (APTHunter 8501, InfoHunter 8504,
   WatchHunter 8510, DetectionHunter 8511, CaseHunter 8512).
   *Start the panel and launch the apps from it, or open each tool on its port.*
1. **WatchHunter (2 min).** En Resumen, «Cargar demo sin red» usa el feed
   ficticio propio de WatchHunter (equivalente a `01-watchhunter-feed.xml`) con
   la regla «DEMO · Acme»: genera 1 alerta y el elemento ajeno no alerta.
   Exporta/envía la alerta a un caso, o usa directamente
   `01-watchhunter.bundle.json`. La lección: una coincidencia es una mención,
   no una confirmación. / *Load the offline demo; 1 alert fires, the unrelated
   item does not. A match is a mention, not a confirmation.*
2. **APTHunter (2 min).** El actor de la demo es ficticio y no está en MITRE;
   en la UI busca las técnicas reales **T1566** (Phishing) y **T1071.001**
   (Web Protocols) para ver el contexto ATT&CK que un analista adjuntaría.
   El bundle `02-apthunter.bundle.json` es ese contexto ya empaquetado, sin
   atribución. / *The demo actor is fictional and not in MITRE; look up the
   real techniques in the UI. The bundle is that context, pre-packaged.*
3. **InfoHunter (2 min).** No consultes `gateway.example.test`: es un dominio
   `.test` reservado y no resuelve. `03-infohunter.bundle.json` contiene el
   resultado que produciría un análisis de dominio (DNS → `192.0.2.42`, WHOIS
   ficticio) con datos sintéticos marcados como tales. En un caso real aquí
   analizarías el dominio de la alerta. / *Do not query the `.test` domain;
   the bundle holds the synthetic result a domain analysis would produce.*
4. **DetectionHunter (3 min).** Sube `04-detectionhunter-events.jsonl` y los
   indicadores de `04-indicators.txt` (o importa `03-infohunter.bundle.json`
   como fuente de indicadores: extrae `gateway.example.test`). Resultado
   esperado: **5 hallazgos** — 3 coincidencias exactas de indicador (DNS,
   conexión a `192.0.2.42`, hostname) y 2 hipótesis (PowerShell codificado
   lanzado desde Word). Compara con `04-detectionhunter.bundle.json`.
   *Upload the events and indicators. Expect 5 findings: 3 exact indicator
   matches and 2 hypotheses.*
5. **CaseHunter (3 min).** Crea un caso «DEMO · Acme Gateway» e importa los
   cuatro bundles `01`–`04` (Importar → bundle). Total: **9 hallazgos**
   (1+1+2+5) y 5 entidades, todos como `unverified`: la validación es trabajo
   del analista. Reimportar no duplica. Revisa la línea temporal y exporta el
   caso. / *Create a case and import the four bundles: 9 findings, 5 entities,
   all unverified. Re-importing does not duplicate.*
6. **HunterSuite (1 min).** En la búsqueda compartida, busca
   `gateway.example.test`: el mismo indicador conecta la alerta, el OSINT y
   la detección. Ese hilo es la suite. / *Search the shared index for the
   domain: one indicator threads alert, OSINT and detection together.*

## Validación / Validation

```shell
python examples/demo/validate_demo.py
```

Comprueba sin red que cada bundle pasa `load_bundle` (el validador común
`hunter.bundle/v1`), que el dominio/IP sintéticos recorren los pasos, y que el
feed y los eventos son legibles. Los tests de HunterSuite incluyen esta
comprobación (`tests/test_demo_examples.py`).

*Offline check that every bundle passes the shared `load_bundle` validator,
that the synthetic domain/IP thread through the steps, and that the feed and
events parse. HunterSuite's test suite runs this check.*

## Límites honestos / Honest limits

- Los pasos 2 y 3 usan bundles pre-generados: el actor es ficticio (no existe
  en MITRE) y el dominio `.test` no debe consultarse, así que esos dos pasos
  no se pueden ejecutar «en vivo» contra fuentes reales sin romper el
  carácter sintético y seguro de la demo. / *Steps 2–3 use pre-generated
  bundles: the actor is fictional and the `.test` domain must not be queried,
  so they cannot run live against real sources.*
- WatchHunter carga su propio feed demo desde la UI; `01-watchhunter-feed.xml`
  es el artefacto equivalente de esta demo, no un archivo que la UI importe.
  / *WatchHunter loads its own demo feed in the UI; the XML here is this
  demo's equivalent artifact, not a UI import.*
- Nada de esto prueba una intrusión: es material de formación. / *None of
  this proves an intrusion: it is training material.*
