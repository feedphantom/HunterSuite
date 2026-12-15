# Hunter suite — end-to-end demo

A synthetic case that walks through all six tools without touching the
network: a fictional alert about **Acme Gateway** and the domain
`gateway.example.test` (`192.0.2.42`, TEST-NET-1 documentation range) enters
through WatchHunter, gets ATT&CK context, simulated OSINT enrichment and log
detection, and ends up as a case in CaseHunter. Everything is invented: no
real vulnerability, victim, actor or attribution. Estimated time:
**10–15 minutes**.

## Artifacts

| Step | File | What it is |
|---|---|---|
| 1 WatchHunter | `01-watchhunter-feed.xml` | Fictional RSS feed (1 matching, 1 unrelated item) |
| 1 WatchHunter | `01-watchhunter.bundle.json` | `hunter.bundle/v1` bundle exported from the alert |
| 2 APTHunter | `02-apthunter.bundle.json` | Fictional actor + generic techniques T1566 and T1071.001 |
| 3 InfoHunter | `03-infohunter.bundle.json` | Synthetic DNS/WHOIS results for the domain |
| 4 DetectionHunter | `04-detectionhunter-events.jsonl` + `04-indicators.txt` | 5 Sysmon-style events + indicators |
| 4 DetectionHunter | `04-detectionhunter.bundle.json` | Expected findings (5) |
| — | `validate_demo.py` | Validates every artifact offline |

The bundles were generated with each tool's real code (`export_alerts`,
`groups_bundle`, `analysis_bundle`, `analyze` + `results_bundle`), not
hand-written.

## Walkthrough

0. **HunterSuite (1 min).** Start the panel (`run.ps1` or
   `streamlit run app.py`, port 8500) and launch the apps from it, or open
   each tool on its own port (APTHunter 8501, InfoHunter 8504,
   WatchHunter 8510, DetectionHunter 8511, CaseHunter 8512).
1. **WatchHunter (2 min).** On the Summary page, "Load offline demo" uses
   WatchHunter's own fictional feed (equivalent to
   `01-watchhunter-feed.xml`) with the "DEMO · Acme" rule: it fires 1 alert
   and the unrelated item does not alert. Export/send the alert to a case,
   or use `01-watchhunter.bundle.json` directly. The lesson: a match is a
   mention, not a confirmation.
2. **APTHunter (2 min).** The demo actor is fictional and is not in MITRE;
   in the UI, look up the real techniques **T1566** (Phishing) and
   **T1071.001** (Web Protocols) to see the ATT&CK context an analyst would
   attach. The `02-apthunter.bundle.json` bundle is that context already
   packaged, with no attribution.
3. **InfoHunter (2 min).** Do not query `gateway.example.test`: it is a
   reserved `.test` domain and does not resolve.
   `03-infohunter.bundle.json` holds the result a domain analysis would
   produce (DNS → `192.0.2.42`, fictional WHOIS) with synthetic data marked
   as such. In a real case, this is where you would analyse the alert's
   domain.
4. **DetectionHunter (3 min).** Upload `04-detectionhunter-events.jsonl`
   and the indicators in `04-indicators.txt` (or import
   `03-infohunter.bundle.json` as an indicator source: it extracts
   `gateway.example.test`). Expected result: **5 findings** — 3 exact
   indicator matches (DNS, connection to `192.0.2.42`, hostname) and
   2 hypotheses (encoded PowerShell launched from Word). Compare with
   `04-detectionhunter.bundle.json`.
5. **CaseHunter (3 min).** Create a "DEMO · Acme Gateway" case and import
   the four bundles `01`–`04` (Import → bundle). Total: **9 findings**
   (1+1+2+5) and 5 entities, all `unverified`: validation is the analyst's
   job. Re-importing does not duplicate. Review the timeline and export
   the case.
6. **HunterSuite (1 min).** In the shared search, look up
   `gateway.example.test`: the same indicator connects the alert, the OSINT
   and the detection. That thread is the suite.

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
  the UI imports.
- None of this proves an intrusion: it is training material.
