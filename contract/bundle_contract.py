"""Cross-repo bundle contract check (hunter.bundle/v1), synthetic/offline.

Usage (sibling checkouts of the seven suite repositories):

    python HunterSuite/contract/bundle_contract.py --root .

For every producer tool it generates a synthetic bundle with the tool's
real producer function (in a subprocess, because each repo vendors its
own ``hunter_common.py``), then imports it into CaseHunter's ``Store``
(also a subprocess) and indexes/queues it through HunterSuite's
``hunter_bridge``. Any producer emitting an entity type, severity or
timestamp CaseHunter rejects fails the run. No network is used and all
data is fictional (example.test / 192.0.2.0/24 documentation ranges).

The per-repository slice of this contract runs in each repo's normal CI
as ``tests/test_bundle_contract.py``; this script is the between-repos
run and needs the ``bundle-contract`` workflow job (see
``docs/quality.md`` — workflow files are applied through the GitHub web
UI because the app token lacks the ``workflows`` permission).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

OBSERVED = "2026-12-18T09:00:00+00:00"
SHA256 = "6ef063c578295f35389c726da9ef474a6a3458d8903de6f8bd650a0eba8f7033"

# Each snippet prints exactly one bundle JSON document to stdout.
PRODUCERS = {
    "InfoHunter": f"""
import json
from osint.bundles import analysis_bundle
print(json.dumps(analysis_bundle(
    "Dominio", "gateway.example.test",
    {{"dns": {{"A": ["192.0.2.42"]}},
      "subdomains_crtsh": ["gateway.example.test"]}},
    observed_at="{OBSERVED}")))
""",
    "APTHunter": f"""
import json
from apt_hunter.bundles import groups_bundle
print(json.dumps(groups_bundle([{{
    "id": "intrusion-set--contract", "name": "DEMO Synthetic Actor",
    "aliases": ["Demo Alias", "gateway"], "description": "Synthetic fixture group.",
    "url": "https://attack.mitre.org/groups/G9999/",
    "techniques": ["T1059.001"], "malware": [], "tools": [],
    "campaigns": [],
}}], observed_at="{OBSERVED}")))
""",
    "DetectionHunter": f"""
import json
from detectionhunter.engine import results_bundle
from detectionhunter.indicators import Indicator
print(json.dumps(results_bundle([{{
    "id": "contract-1", "title": "Synthetic detection hypothesis",
    "summary": "Fixture only.", "source": "DetectionHunter fixture",
    "source_url": "", "observed_at": "{OBSERVED}", "event_at": "{OBSERVED}",
    "entity_values": ["gateway.example.test", "192.0.2.42"],
    "severity": "medium", "kind": "hypothesis",
    "evidence": {{"synthetic": True}},
}}], [Indicator("domain", "gateway.example.test"),
     Indicator("ip", "192.0.2.42"),
     Indicator("hash", "{SHA256}")])))
""",
    "WatchHunter": f"""
import json
from watchhunter.core import export_alerts, score_alert
alert = {{
    "id": "contract-alert", "rule_id": 1, "rule_name": "gateway",
    "rule_priority": "medium", "title": "CVE-2099-0001 in Acme Gateway",
    "summary": "bad.example.test 192.0.2.42 sha256 {SHA256}",
    "source": "Fixture feed", "source_url": "https://example.org/feed",
    "last_seen": "{OBSERVED}", "event_at": "{OBSERVED}",
    "first_seen": "{OBSERVED}", "severity": "high", "kind": "advisory",
    "evidence": {{}}, "is_demo": True, "status": "pending",
    "matches": [{{"term": "gateway"}}],
}}
alert["score"] = score_alert(alert)
print(json.dumps(export_alerts([alert])))
""",
    "ReverseHunter": """
import json
from reversehunter.bundle import static_bundle
print(json.dumps(static_bundle({
    "name": "demo-sample.bin", "format": "PE", "size": 1234,
    "entropy": 7.1, "sections": [], "imports": [], "strings": [],
    "notes": [], "capabilities": [], "deep_capabilities": [],
    "warnings": [],
    "hashes": {"sha256": "__SHA256__"},
    "iocs": {"domains": ["gateway.example.test"], "ips": ["192.0.2.42"],
             "urls": ["https://gateway.example.test/beacon"],
             "emails": ["demo@example.test"], "registry_keys": [],
             "mutexes": ["Global\\\\DemoMutex"]},
})))
""".replace("__SHA256__", SHA256),
    "CaseHunter": f"""
import json, os, tempfile
from casehunter.interchange import export_bundle
from casehunter.storage import Store
with tempfile.TemporaryDirectory() as tmp:
    store = Store(os.path.join(tmp, "casehunter.db"))
    case_id = store.create_case("Contract synthetic case")
    store.add_entity(case_id, "domain", "gateway.example.test", "fixture")
    store.add_finding(
        case_id, title="Synthetic CaseHunter finding",
        summary="Contract fixture.", source="CaseHunter fixture",
        source_url="https://example.org/fixture", observed_at="{OBSERVED}",
        event_at="", entity_values=["gateway.example.test"],
        severity="info", confidence="unknown", validation="unverified",
        kind="contract-fixture", evidence={{"synthetic": True}})
    print(export_bundle(store.snapshot(case_id)).decode("utf-8"))
""",
}

CASE_IMPORT = """
import json, os, sys, tempfile
from casehunter.storage import Store
bundle = json.load(open(sys.argv[1], encoding="utf-8"))
with tempfile.TemporaryDirectory() as tmp:
    store = Store(os.path.join(tmp, "casehunter.db"))
    case_id = store.create_case("Contract import case")
    result = store.import_bundle(case_id, bundle)
    findings = store.list_findings(case_id)
    assert result["added"] == len(bundle["findings"]), result
    assert all(f["validation"] == "unverified" for f in findings), findings
    print(json.dumps(result))
"""


def run_snippet(repo: Path, code: str, *args: str) -> str:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(repo))
    proc = subprocess.run(
        [sys.executable, "-c", code, *args], cwd=repo, env=env, capture_output=True, text=True, timeout=120, check=False
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"{repo.name} snippet failed ({proc.returncode}):\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}"
        )
    return proc.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="directory containing the seven repo checkouts")
    root = Path(parser.parse_args().root).resolve()
    suite = root / "HunterSuite"
    for name in [*PRODUCERS, "HunterSuite"]:
        if not (root / name).is_dir():
            print(f"missing checkout: {root / name}", file=sys.stderr)
            return 2

    bundles = {}
    for producer, snippet in PRODUCERS.items():
        bundles[producer] = json.loads(run_snippet(root / producer, snippet))
        bundle = bundles[producer]
        assert bundle["schema"] == "hunter.bundle/v1", producer
        assert bundle["producer"] == producer, (producer, bundle["producer"])
        assert bundle["findings"], producer
        print(
            f"{producer}: generated {len(bundle['findings'])} finding(s), {len(bundle.get('entities', []))} entit(ies)"
        )

    with tempfile.TemporaryDirectory() as tmp:
        for producer, bundle in bundles.items():
            path = Path(tmp) / f"{producer}.bundle.json"
            path.write_text(json.dumps(bundle), encoding="utf-8")
            result = json.loads(run_snippet(root / "CaseHunter", CASE_IMPORT, str(path)))
            print(f"CaseHunter imported {producer}: {result}")

        # HunterSuite side: index + queue every bundle, then search.
        sys.path.insert(0, str(suite))
        os.environ["HUNTER_SUITE_DIR"] = tmp
        import hunter_bridge as bridge

        bridge.upsert_cases(
            [
                {
                    "id": "contract-case",
                    "title": "Contract synthetic case",
                    "status": "open",
                    "priority": "medium",
                    "updated_at": OBSERVED,
                }
            ]
        )
        for producer, bundle in bundles.items():
            assert bridge.queue_bundle(bundle, "contract-case"), producer
        pending = bridge.pending_deliveries()
        assert {row["producer"] for row in pending} == set(bundles), pending
        hits = bridge.search_index("gateway")
        hit_producers = {hit["producer"] for hit in hits}
        missing = set(bundles) - hit_producers
        assert not missing, f"search missed producers: {missing}"
        print(f"HunterSuite queued/indexed all {len(bundles)} producers; search 'gateway' hits every producer")
    print("bundle contract OK / contrato del bundle correcto")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
