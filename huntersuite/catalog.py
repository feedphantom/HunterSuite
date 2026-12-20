"""Index local snapshots without importing or executing sibling applications."""
from __future__ import annotations

import json
import os
import pathlib
import re
import sqlite3
from contextlib import contextmanager

from hunter_bridge import (
    index_bundle,
    prune_search_items,
    suite_data_dir,
    upsert_cases,
)
from hunter_common import make_bundle, utc_now

from .config import app_root, data_root


@contextmanager
def _readonly(path):
    db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=5); db.row_factory=sqlite3.Row
    try: yield db
    finally: db.close()


# Tanda 3 coverage: each refresh loader enumerates stable id
# namespaces from local files only (sibling apps are never imported
# or executed). An enumeration is (findings, complete, detail):
# findings None = source absent; complete False = corrupt/capped.
# Refresh indexes whatever exists and reports skipped namespaces;
# prune only touches namespaces whose enumeration is complete, so a
# missing/corrupt/capped source never causes a blind wipe.
_ATTACK_TYPES = {
    "intrusion-set": ("attack-group:", "threat-group-reference"),
    "attack-pattern": ("attack-technique:", "technique-reference"),
    "malware": ("attack-software:", "software-reference"),
    "tool": ("attack-software:", "software-reference"),
}
_MAX_PER_SOURCE = 20000
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


def _index_findings(producer, findings, entities=()):
    count = 0
    for start in range(0, len(findings), 100):
        batch = findings[start:start + 100]
        values = {value for row in batch
                  for value in row.get("entity_values", [])}
        related = [entity for entity in entities
                   if entity["value"] in values]
        count += index_bundle(make_bundle(producer, batch, related))
    return count


def _attack_enumeration():
    """{namespace: (findings, complete, detail)} for ATT&CK + KEV."""
    result = {}
    path = app_root("APTHunter") / "data" / "enterprise-attack.json"
    attack_namespaces = ("attack-group:", "attack-technique:",
                         "attack-software:")
    if not path.is_file() or path.is_symlink():
        for namespace in attack_namespaces:
            result[namespace] = (None, False,
                                 "dataset ATT&CK local ausente")
    else:
        try:
            if path.stat().st_size > 150 * 1024 * 1024:
                raise ValueError("ATT&CK snapshot too large")
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(data, dict) or not isinstance(
                    data.get("objects"), list):
                raise ValueError("dataset ATT&CK local ilegible")
        except (OSError, ValueError) as error:
            for namespace in attack_namespaces:
                result[namespace] = (
                    [], False, f"dataset ATT&CK local ilegible: {error}")
        else:
            grouped = {namespace: [] for namespace in attack_namespaces}
            now = utc_now()
            for item in data["objects"]:
                if not isinstance(item, dict):
                    continue
                mapping = _ATTACK_TYPES.get(item.get("type", ""))
                if (mapping is None or item.get("revoked")
                        or item.get("x_mitre_deprecated")
                        or not item.get("id")):
                    continue
                prefix, kind = mapping
                refs = [ref for ref in item.get("external_references", [])
                        if isinstance(ref, dict)
                        and ref.get("source_name") == "mitre-attack"]
                external = next((ref.get("external_id") for ref in refs
                                 if ref.get("external_id")), "")
                aliases = [alias for alias in item.get("aliases", [])
                           if isinstance(alias, str) and alias]
                name = str(item.get("name") or external or item["id"])
                grouped[prefix].append({
                    "id": prefix + str(item["id"]), "title": name,
                    "summary": str(item.get("description") or "")[:100000],
                    "source": "MITRE ATT&CK",
                    "source_url": next((ref.get("url") for ref in refs
                                        if ref.get("url")), ""),
                    "observed_at": now, "event_at": "",
                    "entity_values": list(dict.fromkeys(
                        [name, *([external] if external else []),
                         *aliases])),
                    "severity": "info", "kind": kind,
                    "evidence": {
                        "attack_id": external,
                        "object_type": item.get("type", ""),
                        "dataset_modified": item.get("modified", ""),
                        "aliases": aliases,
                        "tactics": [phase.get("phase_name") for phase
                                    in item.get("kill_chain_phases", [])
                                    if isinstance(phase, dict)
                                    and phase.get("phase_name")],
                        "platforms": [platform for platform in
                                      item.get("x_mitre_platforms", [])
                                      if isinstance(platform, str)],
                        "is_subtechnique": bool(
                            item.get("x_mitre_is_subtechnique")),
                    }})
            total = sum(len(rows) for rows in grouped.values())
            capped = total > _MAX_PER_SOURCE
            for namespace, rows in grouped.items():
                result[namespace] = (
                    rows, not capped,
                    "enumeración ATT&CK con tope" if capped else "")
    # CISA KEV: only the local cache APTHunter writes when the
    # analyst explicitly loads the catalog; never fetched here.
    kev_path = data_root("APTHunter") / "cisa-kev.json"
    if not kev_path.is_file() or kev_path.is_symlink():
        result["kev:"] = (None, False,
                          "sin caché KEV local; carga el catálogo en "
                          "APTHunter una vez")
    else:
        try:
            if kev_path.stat().st_size > 64 * 1024 * 1024:
                raise ValueError("KEV cache too large")
            catalog = json.loads(kev_path.read_text(encoding="utf-8-sig"))
            if not isinstance(catalog, dict) or not isinstance(
                    catalog.get("vulnerabilities"), list):
                raise ValueError("caché KEV local ilegible")
        except (OSError, ValueError) as error:
            result["kev:"] = ([], False,
                              f"caché KEV local ilegible: {error}")
        else:
            findings = []
            now = str(catalog.get("dateReleased") or "") or utc_now()
            for item in catalog["vulnerabilities"]:
                if not isinstance(item, dict):
                    continue
                cve = str(item.get("cveID") or "").strip().upper()
                if not _CVE_RE.fullmatch(cve):
                    continue
                vendor = str(item.get("vendorProject") or "")
                product = str(item.get("product") or "")
                name = str(item.get("vulnerabilityName") or cve)
                findings.append({
                    "id": "kev:" + cve, "title": f"{cve} · {name}",
                    "summary": " ".join(part for part in (
                        f"{vendor} {product}.".strip(),
                        str(item.get("shortDescription") or ""),
                        str(item.get("requiredAction") or ""))
                        if part.strip())[:100000],
                    "source": "CISA KEV",
                    "source_url": ("https://www.cisa.gov/known-exploited-"
                                   "vulnerabilities-catalog"),
                    "observed_at": now,
                    "event_at": str(item.get("dateAdded") or ""),
                    "entity_values": list(dict.fromkeys(
                        [cve, *[value for value in (vendor, product)
                               if value]])),
                    "severity": "high",
                    "kind": "known-exploited-vulnerability",
                    "evidence": {
                        "cve_id": cve, "vendor_project": vendor,
                        "product": product,
                        "date_added": item.get("dateAdded", ""),
                        "due_date": item.get("dueDate", ""),
                        "known_ransomware_campaign_use": item.get(
                            "knownRansomwareCampaignUse", ""),
                        "catalog_version": catalog.get(
                            "catalogVersion", ""),
                        "note": ("CISA lists this CVE as known "
                                 "exploited; that does not attribute "
                                 "any incident."),
                    }})
            capped = len(findings) > _MAX_PER_SOURCE
            result["kev:"] = (
                findings[:_MAX_PER_SOURCE], not capped,
                "enumeración KEV con tope" if capped else "")
    return result


def _apt():
    enumeration = _attack_enumeration()
    findings = [finding for rows, _complete, _detail
                in enumeration.values() if rows for finding in rows]
    return _index_findings("APTHunter", findings)


def _cases():
    path=data_root("CaseHunter")/"casehunter.db"
    if not path.exists(): return 0
    total=0
    with _readonly(path) as db:
        cases=[dict(row) for row in db.execute("SELECT * FROM cases")]; upsert_cases(cases)
        for case in cases:
            findings=[]
            for row in db.execute("SELECT * FROM findings WHERE case_id=?",(case["id"],)):
                finding=dict(row)
                for key in ("entity_values","evidence"): finding[key]=json.loads(finding[key])
                if len(json.dumps(finding,ensure_ascii=False).encode())>256*1024:
                    finding["evidence"]={"index_projection":"Full evidence is retained in the source case", "case_id":case["id"]}
                findings.append(finding)
            entities=[{key:row[key] for key in ("type","value","label")} for row in db.execute("SELECT * FROM entities WHERE case_id=?",(case["id"],))]
            for start in range(0,len(findings),25):
                chunk=findings[start:start+25]
                values={str(value).casefold() for item in chunk for value in item.get("entity_values",[])}
                related=[entity for entity in entities if entity["value"].casefold() in values]
                total+=index_bundle(make_bundle("CaseHunter",chunk,related),case_id=case["id"],case_label=case["title"])
            notes=[dict(row) for row in db.execute("SELECT * FROM notes WHERE case_id=?",(case["id"],))]
            meta=make_bundle("CaseHunter",[]); meta["case"]=case
            total+=index_bundle(meta,case_id=case["id"],case_label=case["title"])
            for start in range(0,len(notes),25):
                batch=make_bundle("CaseHunter",[]); batch["notes"]=notes[start:start+25]
                total+=index_bundle(batch,case_id=case["id"],case_label=case["title"])
            for start in range(0,len(entities),100):
                total+=index_bundle(make_bundle("CaseHunter",[],entities[start:start+100]),case_id=case["id"],case_label=case["title"])
    return total


def _watch_findings():
    """(findings, entities, capped) or None when the database is absent."""
    path=data_root("WatchHunter")/"watchhunter.db"
    if not path.exists(): return None
    with _readonly(path) as db:
        rows=[dict(row) for row in db.execute("""SELECT e.*,a.rule_id,a.matched_json,a.status,r.name AS rule_name
            FROM alerts a JOIN events e ON e.id=a.event_id JOIN rules r ON r.id=a.rule_id
            ORDER BY a.last_seen DESC LIMIT 5000""")]
    findings=[{"id":"watchhunter:"+row["id"]+":"+str(row["rule_id"]),"title":row["title"],"summary":row["summary"],"source":row["source"],
        "source_url":row["source_url"],"observed_at":row["last_seen"],"event_at":row["event_at"] or "", "entity_values":[],
        "severity":row["severity"],"kind":row["kind"],"evidence":json.loads(row["evidence_json"])|{
            "demo":bool(row["is_demo"]),"first_seen":row["first_seen"],"watch_rule":row["rule_name"],"status":row["status"],"matches":json.loads(row["matched_json"])}}
        for row in rows]
    for finding,row in zip(findings,rows,strict=False):
        finding["entity_values"]=list(dict.fromkeys(match["term"] for match in json.loads(row["matched_json"])))
    entities={term:{"type":"keyword","value":term,"label":"WatchHunter target"} for item in findings for term in item["entity_values"]}
    return findings,entities,len(rows)>=5000


def _watch():
    loaded=_watch_findings()
    if loaded is None: return 0
    findings,entities,_capped=loaded
    count=0
    for start in range(0,len(findings),100):
        batch=findings[start:start+100]
        related={value for row in batch for value in row["entity_values"]}
        count+=index_bundle(make_bundle("WatchHunter",batch,[entities[value] for value in related]))
    return count


def _detection():
    path=data_root("DetectionHunter")/"history.sqlite3"
    if not path.exists(): return 0
    with _readonly(path) as db:
        rows=[row[0] for row in db.execute("SELECT bundle FROM runs ORDER BY created_at DESC LIMIT 20")]
    total=0
    for raw in reversed(rows): total+=index_bundle(json.loads(raw))
    return total


_HISTORY_FILE_RE = re.compile(r"^[0-9a-f]{64}\.json$")
_HISTORY_SECRET = re.compile(
    r"(api[_-]?key|token|password|passwd|secret|authorization|cookie|"
    r"credential)", re.I)
_HISTORY_KINDS = {"domain", "email", "username", "ip"}


def _info_enumeration():
    """{namespace: (findings, complete, detail, entities)} for Info.

    ``report:`` PDF names plus ``info-history:`` findings projected
    from the local query history (same projection InfoHunter itself
    applies; facts were bounded/secret-filtered when recorded and
    secret-shaped paths are filtered again here).
    """
    result = {}
    reports = app_root("InfoHunter") / "reports"
    if not reports.is_dir():
        result["report:"] = (None, False,
                             "carpeta reports de InfoHunter ausente", ())
    else:
        files = [file for file in sorted(reports.glob("*.pdf"))
                 if file.is_file() and not file.is_symlink()]
        findings = [{
            "id": "report:" + file.name, "title": file.name,
            "summary": ("Informe PDF local de InfoHunter / Local "
                        "InfoHunter PDF report"),
            "source": "InfoHunter local reports",
            "observed_at": utc_now(), "kind": "report",
            "entity_values": [], "severity": "info",
            "evidence": {"filename": file.name}}
            for file in files[:1000]]
        capped = len(files) > 1000
        result["report:"] = (
            findings, not capped,
            "enumeración de informes con tope" if capped else "", ())
    override = os.environ.get("INFOHUNTER_QUERY_HISTORY_DIR", "").strip()
    history = (pathlib.Path(override).expanduser() if override
               else data_root("InfoHunter") / "query-history")
    if not history.is_dir():
        result["info-history:"] = (
            None, False, "historial local de InfoHunter ausente", ())
        return result
    findings, entities, complete = [], {}, True
    for path in sorted(history.iterdir()):
        if not (path.is_file() and not path.is_symlink()
                and _HISTORY_FILE_RE.fullmatch(path.name)):
            continue
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                raise ValueError("history file too large")
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            complete = False
            continue
        if (not isinstance(payload, dict)
                or payload.get("schema") != "infohunter.query-history/v1"
                or not isinstance(payload.get("entries"), list)):
            complete = False
            continue
        for entry in payload["entries"]:
            if not isinstance(entry, dict):
                complete = False
                continue
            entry_id = str(entry.get("id") or "").strip()
            target = str(entry.get("target") or "").strip()
            kind = str(entry.get("kind") or "").strip().casefold()
            if not entry_id or not target or kind not in _HISTORY_KINDS:
                complete = False
                continue
            sources = entry.get("sources") if isinstance(
                entry.get("sources"), dict) else {}
            facts, states = [], {}
            for source in sorted(sources, key=str):
                value = sources[source] if isinstance(
                    sources[source], dict) else {}
                states[str(source)] = str(value.get("state") or "")
                for fact in value.get("facts") or []:
                    text = str(fact)
                    if _HISTORY_SECRET.search(text.split("=", 1)[0]):
                        continue
                    facts.append(f"{source}: {text}")
            summary = "\n".join(facts)[:20000] or (
                "Consulta local sin hechos comparables registrados "
                f"({kind}: {target}).")
            findings.append({
                "id": "info-history:" + entry_id,
                "title": f"{kind} · {target}", "summary": summary,
                "source": "InfoHunter local query history",
                "source_url": "",
                "observed_at": str(entry.get("observed_at") or ""),
                "event_at": "", "entity_values": [target],
                "severity": "info", "kind": "query-history",
                "evidence": {
                    "history_entry_id": entry_id, "query_kind": kind,
                    "selected_sources": [str(source) for source in
                                         entry.get(
                                             "selected_sources") or []],
                    "source_states": states,
                    "fact_count": entry.get("fact_count", len(facts)),
                    "facts_indexed": len(facts),
                }})
            entities.setdefault((kind, target), {
                "type": kind, "value": target, "label": target})
            if len(findings) >= 5000:
                result["info-history:"] = (
                    findings, False, "enumeración de historial con tope",
                    list(entities.values()))
                return result
    result["info-history:"] = (
        findings, complete,
        "" if complete else "historial con ficheros ilegibles; "
                            "indexado sin podar ese namespace",
        list(entities.values()))
    return result


def _info():
    enumeration = _info_enumeration()
    count = 0
    for findings, _complete, _detail, entities in enumeration.values():
        if findings:
            count += _index_findings("InfoHunter", findings, entities)
    return count


def _reverse():
    # ReverseHunter is stateless: it stores no database or reports folder.
    # The only local record of its findings is the bundle copy kept with each
    # case delivery in the shared exchange database, so a refresh re-indexes
    # those (bounded, newest first). A bundle that was only downloaded, never
    # sent to a case, is not in the index and cannot be recovered here; the
    # sample itself is never read or copied by HunterSuite. Analyses the
    # analyst explicitly indexed from ReverseHunter (rh-index: opt-in)
    # already live in the index and survive refresh untouched; they are
    # counted in the refresh report, never pruned here (no local source
    # to enumerate a keep-set from -- removal is explicit in
    # ReverseHunter).
    path=suite_data_dir()/"exchange.sqlite3"
    if not path.exists(): return 0
    with _readonly(path) as db:
        rows=[row[0] for row in db.execute(
            "SELECT bundle FROM deliveries WHERE producer='ReverseHunter' "
            "ORDER BY created_at DESC LIMIT 100")]
    seen=set()
    for raw in reversed(rows):
        try: bundle=json.loads(raw)
        except (TypeError,json.JSONDecodeError): continue
        if not isinstance(bundle,dict) or bundle.get("producer")!="ReverseHunter": continue
        try: index_bundle(bundle)
        except ValueError: continue  # A damaged delivery must not block the rest.
        seen.update(finding["id"] for finding in bundle.get("findings",[])
                    if isinstance(finding,dict) and finding.get("id"))
    return len(seen)


def _watch_enumeration():
    loaded = _watch_findings()
    if loaded is None:
        return {"watchhunter:": (None, False,
                                 "base de WatchHunter ausente", ())}
    findings, entities, capped = loaded
    return {"watchhunter:": (
        findings, not capped,
        "enumeración de alertas con tope" if capped else "",
        list(entities.values()))}


# Producer -> enumeration of refresh-owned namespaces. Producers
# without one are reported skipped in prune instead of guessed at:
# CaseHunter deletions sync through upsert_cases on refresh,
# DetectionHunter has no refresh-owned prefix, and ReverseHunter
# rh-index: opt-in rows have no local source to enumerate.
_ENUMERATORS = {
    "APTHunter": lambda: {
        namespace: (rows, complete, detail, ())
        for namespace, (rows, complete, detail)
        in _attack_enumeration().items()},
    "InfoHunter": _info_enumeration,
    "WatchHunter": _watch_enumeration,
}
_PRUNE_SKIPPED = {
    "CaseHunter": "los borrados se sincronizan al refrescar (upsert_cases)",
    "DetectionHunter": "sin namespace propio del refresco; no se poda",
    "ReverseHunter": ("rh-index: es opt-in sin fuente local enumerable; "
                      "retirada manual en ReverseHunter, entregas a "
                      "casos no se podan"),
}


def _refresh_enumerated(name: str) -> dict:
    enumeration = _ENUMERATORS[name]()
    detail, skipped, records = {}, [], 0
    for namespace, (findings, complete, note, entities) \
            in enumeration.items():
        label = namespace.rstrip(":")
        if findings is None:
            detail[label] = 0
            skipped.append(f"{label}: {note}")
            continue
        indexed = _index_findings(name, findings, entities) \
            if findings else 0
        records += indexed
        detail[label] = indexed
        if not complete:
            skipped.append(f"{label}: {note}")
    return {"app": name, "records": records,
            "status": "partial" if skipped else "ok",
            "detail": detail, "skipped": skipped}


def refresh_index() -> list[dict]:
    """Re-index every producer from local data, with per-namespace
    counts (``detail``) and explicit ``skipped`` reasons. A producer
    whose source is absent/corrupt/capped is partial, never wiped.
    """
    result = []
    loaders = [("APTHunter", None), ("InfoHunter", None),
               ("WatchHunter", None), ("DetectionHunter", _detection),
               ("ReverseHunter", _reverse), ("CaseHunter", _cases)]
    for name, loader in loaders:
        try:
            if loader is None:
                result.append(_refresh_enumerated(name))
            elif name == "ReverseHunter":
                records = loader()
                opt_in = 0
                exchange = suite_data_dir() / "exchange.sqlite3"
                if exchange.is_file():
                    with _readonly(exchange) as db:
                        opt_in = db.execute(
                            "SELECT count(*) FROM search_items WHERE "
                            "producer='ReverseHunter' AND "
                            "id LIKE 'rh-index:%'").fetchone()[0]
                result.append({
                    "app": name, "records": records, "status": "ok",
                    "detail": {"deliveries": records,
                               "rh-index": opt_in},
                    "skipped": ["rh-index: opt-in sin fuente local; "
                                "no se refresca ni se poda"]})
            else:
                result.append({"app": name, "records": loader(),
                               "status": "ok", "detail": {},
                               "skipped": []})
        except (ValueError, OSError, sqlite3.Error, KeyError,
                TypeError) as error:
            result.append({"app": name, "records": 0, "status": "error",
                           "detail": str(error)[:400], "skipped": []})
    return result


def prune_index(producer: str | None = None) -> list[dict]:
    """Drop refresh-owned index rows whose source record is gone.

    Per namespace: only a complete enumeration (source present,
    parseable, uncapped) may prune; absent/corrupt/capped
    namespaces are skipped with the reason, and rows indexed
    through other routes always survive. Source data is never
    touched, only the shared search index.
    """
    names = [producer] if producer else [
        "APTHunter", "InfoHunter", "WatchHunter",
        "DetectionHunter", "ReverseHunter", "CaseHunter"]
    exchange = suite_data_dir() / "exchange.sqlite3"
    result = []
    for name in names:
        if name in _PRUNE_SKIPPED:
            result.append({"app": name, "removed": 0, "kept": 0,
                           "status": "skipped",
                           "detail": _PRUNE_SKIPPED[name],
                           "namespaces": {}, "skipped":
                           [_PRUNE_SKIPPED[name]]})
            continue
        if name not in _ENUMERATORS:
            raise ValueError(f"Productor desconocido: {name}")
        if not exchange.is_file():
            detail = "el índice compartido aún no existe"
            result.append({"app": name, "removed": 0, "kept": 0,
                           "status": "skipped", "detail": detail,
                           "namespaces": {}, "skipped": [detail]})
            continue
        try:
            enumeration = _ENUMERATORS[name]()
            with _readonly(exchange) as db:
                existing = {row[0] for row in db.execute(
                    "SELECT id FROM search_items WHERE producer=?",
                    (name,))}
            namespaces, skipped = {}, []
            prune_prefixes, keep_ids = [], set()
            for namespace, (findings, complete, note, _entities) \
                    in enumeration.items():
                label = namespace.rstrip(":")
                if findings is None or not complete:
                    reason = note or "enumeración incompleta"
                    namespaces[label] = {"removed": 0, "kept": 0,
                                         "status": "skipped",
                                         "detail": reason}
                    skipped.append(f"{label}: {reason}")
                    continue
                keep = {finding["id"] for finding in findings}
                stale = {item for item in existing
                         if item.startswith(namespace)} - keep
                namespaces[label] = {"removed": len(stale),
                                     "kept": len(keep),
                                     "status": "ok", "detail": ""}
                prune_prefixes.append(namespace)
                keep_ids |= keep
            removed = 0
            if prune_prefixes:
                keep_all = {item for item in existing
                            if not item.startswith(
                                tuple(prune_prefixes))} | keep_ids
                removed = prune_search_items(name, keep_ids=keep_all)
            status = ("skipped" if not prune_prefixes
                      else "partial" if skipped else "ok")
            result.append({
                "app": name, "removed": removed,
                "kept": sum(row["kept"] for row in namespaces.values()),
                "status": status,
                "detail": "; ".join(skipped),
                "namespaces": namespaces, "skipped": skipped})
        except (ValueError, OSError, sqlite3.Error, KeyError,
                TypeError) as error:
            result.append({"app": name, "removed": 0, "kept": 0,
                           "status": "error",
                           "detail": str(error)[:400],
                           "namespaces": {}, "skipped": []})
    return result
