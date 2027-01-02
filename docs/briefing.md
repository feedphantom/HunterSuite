# Briefing CTI generator (week-1 MVP)

`huntersuite/briefing/` generates a daily CTI briefing draft in Spanish
from curated public sources. It is local-first and stdlib-only: no LLM,
no customer frontend, no multi-user in this tranche.

## Pipeline

1. Ingest each enabled source independently (RSS/Atom, CISA KEV JSON,
   ransomware.live JSON). A failing source is reported in the briefing
   and never aborts the run. Sources without a public RSS/API
   (CCN-CERT, AEPD, ENISA, CERT-EU, NCSC-UK) and brechas.es
   (consult-only MCP, max 100 searches/day per IP, never copy the
   registry) stay in the catalogue disabled, with the reason recorded.
2. Normalize: clean text; detect CVE, MITRE techniques named by the
   source, known actors, sectors and Spain/Europe geography.
3. Deduplicate by shared CVE, actor+target, or title similarity.
   Sharing an actor alone never merges two stories.
4. Rank with an explainable score (Spain/Europe relevance, exploited
   vulnerability, critical sector, state actor, novelty, independent
   sources; penalties for unconfirmed claims and vendor marketing).
   Marketing never enters the briefing.
5. Select 5-8 stories with category diversity.
6. Render with a deterministic Spanish template: number and emoji
   outside the bold, bold only on the short title and labels, no hyphen
   lists, sources with dates, closing «Qué debería vigilar hoy».
   Missing data is stated («no consta», «sin atribución»), never invented.
7. Archive in SQLite (`data/briefing.sqlite3`, override with
   `HUNTERSUITE_BRIEFING_DB` or `--db`): `sources`, `items`, `stories`,
   `briefings`, `briefing_stories`, `citations`. Briefings are born as
   `draft`; transitions are `draft -> reviewed -> published`
   (`reviewed -> draft` allowed). Nothing is published automatically.

## CLI

```bash
python -m huntersuite.briefing fuentes
python -m huntersuite.briefing generar --horas 24
python -m huntersuite.briefing generar --fuente incibe-avisos --fuente cisa-kev --json
python -m huntersuite.briefing listar
python -m huntersuite.briefing ver 1
python -m huntersuite.briefing estado 1 reviewed
```

## Limits

- Source terms must be re-checked before any commercial use; the
  catalogue records the current understanding per source.
- Ransomware victim claims are labelled unconfirmed and scored down.
- Attribution is always «según <fuente>» with a confidence level; the
  generator never attributes an incident by itself.
- Week 2 (not in this tranche): review view in the panel, APTHunter
  enrichment, Markdown/PDF export polish and scheduled runs.
