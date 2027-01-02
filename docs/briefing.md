# Briefing CTI generator

`huntersuite/briefing/` generates a daily CTI briefing draft in Spanish
from curated public sources. It is local-first and stdlib-only: no LLM,
no customer frontend, no multi-user. Week 2 adds the panel review
view, local APTHunter-style actor context and md/html/pdf export.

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
6b. Enrich known actors with local APTHunter-style context (aliases,
   habitual sectors, well-known techniques, MITRE group id where
   certain). APTHunter is a separate app and is not importable from
   HunterSuite, so this is a curated local subset, labelled as
   historical context; it never attributes the story itself.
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
python -m huntersuite.briefing exportar 1 --formato pdf --salida briefing.pdf
```

## Review in the panel

The HunterSuite panel has a «Briefing CTI» section: filter by status,
open a draft, move stories up/down, discard or restore them, edit the
Markdown text, transition draft -> reviewed -> published and download
md/html/pdf. Reordering or discarding regenerates the text from the
stored stories and overwrites manual edits. Published briefings are
read-only. Only reviewed/published briefings can be exported.

## Export

Markdown as stored; printable HTML; and a small stdlib-only PDF writer
(A4, Helvetica, paginated). HunterSuite has no PDF library in its
direct dependencies and week 2 deliberately adds none: emoji are
dropped in PDF because the base-14 fonts cannot render them, accents
survive via Latin-1. For a prettier PDF, print the HTML from a browser.

## Scheduled runs (example, not installed)

Nothing is scheduled by the suite itself. On a Linux host/LXC, a
systemd user timer can generate the draft every morning for review:

```ini
# ~/.config/systemd/user/huntersuite-briefing.service
[Unit]
Description=HunterSuite CTI briefing draft (Spanish, human review)

[Service]
Type=oneshot
WorkingDirectory=/opt/hunter-suite/HunterSuite
ExecStart=/opt/hunter-suite/HunterSuite/.venv/bin/python -m huntersuite.briefing generar --horas 24
```

```ini
# ~/.config/systemd/user/huntersuite-briefing.timer
[Unit]
Description=Daily HunterSuite CTI briefing draft

[Timer]
OnCalendar=*-*-* 07:30:00
Persistent=true

[Install]
WantedBy=timers.target
```

Enable with `systemctl --user enable --now huntersuite-briefing.timer`.
The generated briefing is a draft; review it in the panel before use.
Cron equivalent: `30 7 * * * cd /opt/hunter-suite/HunterSuite && .venv/bin/python -m huntersuite.briefing generar --horas 24`.

## Limits

- Source terms must be re-checked before any commercial use; the
  catalogue records the current understanding per source.
- Ransomware victim claims are labelled unconfirmed and scored down.
- Attribution is always «según <fuente>» with a confidence level; the
  generator never attributes an incident by itself.
- The actor-context table is a small local subset, not the full
  APTHunter/MITRE catalogue; unknown actors simply get no context line.
