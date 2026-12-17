# Hunter suite — end-to-end demo

A synthetic case that walks through all seven tools without touching the
network: a fictional alert about **Acme Gateway** and the domain
`gateway.example.test` (`192.0.2.42`, TEST-NET-1 documentation range) enters
through WatchHunter, gets ATT&CK context, simulated OSINT enrichment and log
detection, ends up as a case in CaseHunter, and is then joined by the static
triage of an inert synthetic PE whose strings point at the same fictional
gateway. The sample is never executed. Everything is invented: no
real vulnerability, victim, actor or attribution. Estimated time:
**18–25 minutes**.

## Artifacts

| Step | File | What it is |
|---|---|---|
| 1 WatchHunter | `01-watchhunter-feed.xml` | Fictional RSS feed (1 matching, 1 unrelated item) |
| 1 WatchHunter | `01-watchhunter.bundle.json` | `hunter.bundle/v1` bundle exported from the alert (high priority + relevance score in evidence) |
| 1 WatchHunter | `01-watchhunter-scoring.json` | Same story grouped across 2 fictional sources, score breakdown |
| 2 APTHunter | `02-apthunter.bundle.json` | Fictional actor + generic techniques T1566 and T1071.001 |
| 2 APTHunter | `02-attack-diff.json` | ATT&CK snapshot diff over synthetic mini-snapshots |
| 3 InfoHunter | `03-infohunter.bundle.json` | Synthetic DNS/WHOIS results for the domain |
| 3 InfoHunter | `03-infohunter-cross-enrichment.json` | Prior-mention lookup: the domain was already seen by WatchHunter |
| 4 DetectionHunter | `04-detectionhunter-events.jsonl` + `04-indicators.txt` | 5 Sysmon-style events + indicators |
| 4 DetectionHunter | `04-detectionhunter.bundle.json` | Expected findings (5) |
| 4 DetectionHunter | `04-sigma-rules/*.yml` | 5 experimental Sigma rules generated from those findings |
| 5 CaseHunter | `05-casehunter-report.html` | Printable case report generated after importing all five bundles, including step 6 (16 findings) |
| 6 ReverseHunter | `06-reversehunter.bundle.json` | `hunter.bundle/v1` bundle from static triage of the inert synthetic PE (`demo.exe`): 7 findings, `executed: false` |
| — | `validate_demo.py` | Validates every artifact offline |

The bundles were generated with each tool's real code (`export_alerts`,
`groups_bundle`, `analysis_bundle`, `analyze` + `results_bundle`, and
ReverseHunter's `analyze_bytes(synthetic_pe(), "demo.exe")` +
`static_bundle`), not hand-written. So were the new-feature artifacts: `group_alerts` scoring,
`attack_snapshot_diff`, `find_prior_mentions` over a temporary suite index,
`sigma_rules`, and CaseHunter `export_html` after importing the bundles.

## Walkthrough

0. **HunterSuite (1 min).** Start the panel (`run.ps1` or
   `streamlit run app.py`, port 8500) and launch the apps from it, or open
   each tool on its own port (APTHunter 8501, InfoHunter 8504,
   WatchHunter 8510, DetectionHunter 8511, ReverseHunter 8513,
   CaseHunter 8512).
1. **WatchHunter (2 min).** On the Summary page, "Load offline demo" uses
   WatchHunter's own fictional feed (equivalent to
   `01-watchhunter-feed.xml`) with the "DEMO · Acme" rule: it fires 1 alert
   and the unrelated item does not alert. Give the rule **high priority**:
   the alert gets a relevance score (priority, matched field, recency,
   corroboration) that orders your review queue — it is not a severity.
   `01-watchhunter-scoring.json` shows the same fictional story arriving
   from a second fictional source and being grouped into one row scoring
   90. Export/send the alert to a case, or use
   `01-watchhunter.bundle.json` directly (its evidence carries
   `watch_priority` and `relevance_score`). The lesson: a match is a
   mention, not a confirmation.
2. **APTHunter (2 min).** The demo actor is fictional and is not in MITRE;
   in the UI, look up the real techniques **T1566** (Phishing) and
   **T1071.001** (Web Protocols) to see the ATT&CK context an analyst would
   attach. The `02-apthunter.bundle.json` bundle is that context already
   packaged, with no attribution. Then open the **Changes** tab idea:
   when APTHunter downloads a newer ATT&CK snapshot it diffs it against
   the previous one. `02-attack-diff.json` is that diff run over two
   synthetic mini-snapshots (not MITRE data): T1071.001 and a fictional
   tool added, a fictional loader removed, the actor's description
   changed.
3. **InfoHunter (2 min).** Do not query `gateway.example.test`: it is a
   reserved `.test` domain and does not resolve.
   `03-infohunter.bundle.json` holds the result a domain analysis would
   produce (DNS → `192.0.2.42`, fictional WHOIS) with synthetic data marked
   as such. In a real case, this is where you would analyse the alert's
   domain. Before analysing, InfoHunter checks the shared suite index:
   `03-infohunter-cross-enrichment.json` is that lookup finding the
   domain already mentioned by the WatchHunter alert in the demo case.
   A prior mention is context, not identity or attribution.
4. **DetectionHunter (3 min).** Upload `04-detectionhunter-events.jsonl`
   and the indicators in `04-indicators.txt` (or import
   `03-infohunter.bundle.json` as an indicator source: it extracts
   `gateway.example.test`). Expected result: **5 findings** — 3 exact
   indicator matches (DNS, connection to `192.0.2.42`, hostname) and
   2 hypotheses (encoded PowerShell launched from Word). Compare with
   `04-detectionhunter.bundle.json`. Then generate **Sigma rules** from
   the findings: `04-sigma-rules/` holds the 5 experimental drafts
   DetectionHunter produces (3 indicator rules, DH-001 encoded
   PowerShell, DH-003 Office spawning PowerShell) — review and tune
   before any production use.
5. **CaseHunter (3 min).** Create a "DEMO · Acme Gateway" case and import
   the four bundles `01`–`04` (Import → bundle). Total: **9 findings**
   (1+1+2+5) and 5 entities, all `unverified`: validation is the analyst's
   job. Re-importing does not duplicate. Review the timeline, then
   export the **case report** (summary, findings with provenance, entities,
   timeline, sources), with unverified findings clearly marked. The shipped
   `05-casehunter-report.html` is that export taken at the end of step 6, so
   it already holds all 16 findings. Print it to PDF from the browser.
6. **ReverseHunter (3 min).** Load the **synthetic PE demo** (`demo.exe`):
   it is generated in code, contains no executable code, and is only read as
   bytes — never executed. Static triage finds the same
   `gateway.example.test` / `192.0.2.42` strings plus capability leads
   (T1055 process-injection imports, T1547.001 Run-key string, T1622
   debugger check, T1497.003 delay surface). A lead is not proof the code
   runs, not a malware verdict and not attribution; the APTHunter link only
   shows which known groups use those techniques. Send the bundle to the
   same case (**Add to case**) or import `06-reversehunter.bundle.json`:
   the case grows from 9 to **16 findings** (9+7) and 14 entities, still all
   `unverified`. Re-export the case report now and compare it with
   `05-casehunter-report.html`: that artifact is exactly this export,
   generated with CaseHunter's real `export_html` after importing the five
   bundles (generation timestamps aside).
   Because ReverseHunter keeps no database of its own, that delivery is also
   what HunterSuite's shared search and backup can see of it.
7. **HunterSuite (1 min).** Refresh the index and, in the shared search,
   look up `gateway.example.test`: the same indicator connects the alert,
   the OSINT, the detection and the static triage. That thread is the
   suite.

## Validation

```shell
python examples/demo/validate_demo.py
```

Offline check that every bundle passes `load_bundle` (the shared
`hunter.bundle/v1` validator), that the synthetic domain/IP thread through
the steps, and that the feed and events parse. HunterSuite's test suite
includes this check (`tests/test_demo_examples.py`).

## Honest limits

- Steps 2 and 3 use pre-generated bundles: the actor is fictional (it does
  not exist in MITRE) and the `.test` domain must not be queried, so those
  two steps cannot run "live" against real sources without breaking the
  demo's synthetic, safe nature.
- WatchHunter loads its own demo feed from the UI;
  `01-watchhunter-feed.xml` is this demo's equivalent artifact, not a file
  the UI imports. The scoring artifact's second source (`demo-mirror`) is
  synthetic, added only to show cross-source grouping.
- The ATT&CK diff artifact uses synthetic mini-snapshots, not real MITRE
  bundles, so it stays small and offline; in the app the diff runs on the
  real downloaded snapshots.
- `05-casehunter-report.html` was regenerated with CaseHunter's real code
  after importing all five bundles, so it shows the final 16 findings
  including the ReverseHunter step; it is kept as generated rather than
  hand-edited. Importing the ReverseHunter bundle needs a CaseHunter that
  accepts its entity types (`hash_md5`/`hash_sha1`/`hash_sha256`,
  `registry_key`, `mutex`).
- The synthetic PE's capability leads describe imports and strings in an
  inert file with no executable code: they demonstrate the triage surface,
  not behaviour.
- None of this proves an intrusion: it is training material.
