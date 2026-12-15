"""Validate the Hunter suite end-to-end demo artifacts (offline, stdlib only).

Comprueba los artefactos de la demo de principio a fin (sin red, solo stdlib).
Run from anywhere:  python examples/demo/validate_demo.py
"""
from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DEMO = Path(__file__).resolve().parent
sys.path.insert(0, str(DEMO.parents[1]))  # HunterSuite root, for hunter_common
from hunter_common import load_bundle  # noqa: E402

BUNDLES = {
    "01-watchhunter.bundle.json": "WatchHunter",
    "02-apthunter.bundle.json": "APTHunter",
    "03-infohunter.bundle.json": "InfoHunter",
    "04-detectionhunter.bundle.json": "DetectionHunter",
}
DOMAIN = "gateway.example.test"
IP = "192.0.2.42"


def check() -> list[str]:
    """Return a list of human-readable OK lines; raise ValueError on failure."""
    ok = []
    bundles = {}
    for filename, producer in BUNDLES.items():
        bundle = load_bundle((DEMO / filename).read_bytes())
        if bundle["producer"] != producer:
            raise ValueError(f"{filename}: producer {bundle['producer']!r} != {producer!r}")
        if not bundle["findings"]:
            raise ValueError(f"{filename}: no findings")
        bundles[producer] = bundle
        ok.append(f"{filename}: hunter.bundle/v1 OK, {len(bundle['findings'])} finding(s)")

    # Entity continuity: the same synthetic domain must thread the story.
    for producer in ("WatchHunter", "InfoHunter", "DetectionHunter"):
        values = {v for f in bundles[producer]["findings"] for v in f["entity_values"]}
        values |= {e["value"] for e in bundles[producer]["entities"]}
        if DOMAIN not in values:
            raise ValueError(f"{producer} bundle does not mention {DOMAIN}")
    ok.append(f"entity continuity: {DOMAIN} present in Watch/Info/Detection bundles")
    if IP not in json.dumps(bundles["InfoHunter"]) or IP not in json.dumps(bundles["DetectionHunter"]):
        raise ValueError(f"{IP} missing from InfoHunter/DetectionHunter bundle")
    ok.append(f"entity continuity: {IP} present in Info/Detection bundles")

    feed = ET.parse(DEMO / "01-watchhunter-feed.xml").getroot()
    items = feed.findall("./channel/item")
    if len(items) != 2 or DOMAIN not in ET.tostring(feed, encoding="unicode"):
        raise ValueError("demo feed must contain 2 items mentioning the demo domain")
    ok.append("01-watchhunter-feed.xml: RSS OK, 2 items (1 matching, 1 unrelated)")

    events = [json.loads(line) for line in
              (DEMO / "04-detectionhunter-events.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    indicators = [line.strip() for line in
                  (DEMO / "04-indicators.txt").read_text(encoding="utf-8").splitlines()
                  if line.strip() and not line.startswith("#")]
    if indicators != [DOMAIN, IP]:
        raise ValueError(f"unexpected indicators: {indicators}")
    blob = json.dumps(events)
    if DOMAIN not in blob or IP not in blob:
        raise ValueError("demo events do not contain both indicators")
    ok.append(f"04 events/indicators: {len(events)} Sysmon-style events, indicators {indicators}")

    # New-feature artifacts, each generated with the owning tool's real code.
    evidence = bundles["WatchHunter"]["findings"][0]["evidence"]
    if evidence.get("watch_priority") != "high" or not isinstance(
            evidence.get("relevance_score"), int):
        raise ValueError("WatchHunter bundle lacks priority/relevance score evidence")
    scoring = json.loads((DEMO / "01-watchhunter-scoring.json").read_text(encoding="utf-8"))
    if scoring["sources"] != ["demo", "demo-mirror"] or scoring["score"]["total"] != 90:
        raise ValueError("unexpected WatchHunter scoring artifact")
    ok.append("01 scoring: high priority, grouped across 2 fictional sources, score 90")

    diff = json.loads((DEMO / "02-attack-diff.json").read_text(encoding="utf-8"))
    if diff["totals"] != {"added": 2, "removed": 1, "changed": 1}:
        raise ValueError(f"unexpected ATT&CK diff totals: {diff['totals']}")
    ok.append("02 ATT&CK diff: 2 added, 1 removed, 1 changed (synthetic snapshots)")

    cross = json.loads((DEMO / "03-infohunter-cross-enrichment.json").read_text(encoding="utf-8"))
    mentions = cross["prior_mentions"]
    if cross["entity"] != DOMAIN or not any(
            m["producer"] == "WatchHunter" and m["match"] == "entity" for m in mentions):
        raise ValueError("cross-enrichment artifact lacks the WatchHunter prior mention")
    ok.append("03 cross-enrichment: InfoHunter finds the prior WatchHunter mention")

    rules = sorted((DEMO / "04-sigma-rules").glob("*.yml"))
    if len(rules) != 5:
        raise ValueError(f"expected 5 Sigma rules, found {len(rules)}")
    for rule in rules:
        text = rule.read_text(encoding="utf-8")
        for needle in ('status: "experimental"', "detection:", "condition:"):
            if needle not in text:
                raise ValueError(f"{rule.name}: missing {needle}")
    if not any(DOMAIN in rule.read_text(encoding="utf-8") for rule in rules):
        raise ValueError("no Sigma rule mentions the demo domain")
    ok.append("04 Sigma: 5 experimental rules generated from the demo findings")

    report = (DEMO / "05-casehunter-report.html").read_text(encoding="utf-8")
    for needle in ("DEMO · Acme Gateway", "Findings (9)", DOMAIN, "Unverified",
                   "@media print"):
        if needle not in report:
            raise ValueError(f"case report missing {needle!r}")
    if "<script" in report:
        raise ValueError("case report must not contain scripts")
    ok.append("05 case report: HTML with 9 findings, unverified marks, print CSS")
    return ok


if __name__ == "__main__":
    try:
        for line in check():
            print("OK", line)
    except (ValueError, FileNotFoundError, json.JSONDecodeError, ET.ParseError) as error:
        print("FAIL", error)
        raise SystemExit(1)
    print("Demo artifacts valid / Artefactos de la demo válidos.")
