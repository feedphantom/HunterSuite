"""Index local snapshots without importing or executing sibling applications."""
from __future__ import annotations
from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
from hunter_common import make_bundle,utc_now
from hunter_bridge import index_bundle,suite_data_dir,upsert_cases
from .config import app_root,data_root


@contextmanager
def _readonly(path):
    db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=5); db.row_factory=sqlite3.Row
    try: yield db
    finally: db.close()


def _apt():
    path=app_root("APTHunter")/"data"/"enterprise-attack.json"
    if not path.exists(): return 0
    if path.stat().st_size>150*1024*1024: raise ValueError("ATT&CK snapshot too large")
    data=json.loads(path.read_text(encoding="utf-8-sig")); findings=[]; now=utc_now()
    for item in data.get("objects",[]):
        if item.get("type")!="intrusion-set" or item.get("revoked") or item.get("x_mitre_deprecated"): continue
        refs=[ref for ref in item.get("external_references",[]) if ref.get("source_name")=="mitre-attack"]
        external=next((ref.get("external_id") for ref in refs if ref.get("external_id")),item["id"])
        findings.append({"id":"attack-group:"+item["id"],"title":item.get("name",external),"summary":item.get("description","")[:100000],
            "source":"MITRE ATT&CK","source_url":next((ref.get("url") for ref in refs if ref.get("url")),""),
            "observed_at":now,"event_at":"","entity_values":[item.get("name",external),external,*item.get("aliases",[])],
            "severity":"info","kind":"threat-group-reference","evidence":{"attack_id":external,"dataset_modified":item.get("modified", "")}})
    return index_bundle(make_bundle("APTHunter",findings))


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


def _watch():
    path=data_root("WatchHunter")/"watchhunter.db"
    if not path.exists(): return 0
    with _readonly(path) as db:
        rows=[dict(row) for row in db.execute("""SELECT e.*,a.rule_id,a.matched_json,a.status,r.name AS rule_name
            FROM alerts a JOIN events e ON e.id=a.event_id JOIN rules r ON r.id=a.rule_id
            ORDER BY a.last_seen DESC LIMIT 5000""")]
    findings=[{"id":"watchhunter:"+row["id"]+":"+str(row["rule_id"]),"title":row["title"],"summary":row["summary"],"source":row["source"],
        "source_url":row["source_url"],"observed_at":row["last_seen"],"event_at":row["event_at"] or "", "entity_values":[],
        "severity":row["severity"],"kind":row["kind"],"evidence":json.loads(row["evidence_json"])|{
            "demo":bool(row["is_demo"]),"first_seen":row["first_seen"],"watch_rule":row["rule_name"],"status":row["status"],"matches":json.loads(row["matched_json"])}}
        for row in rows]
    for finding,row in zip(findings,rows):
        finding["entity_values"]=list(dict.fromkeys(match["term"] for match in json.loads(row["matched_json"])))
    entities={term:{"type":"keyword","value":term,"label":"WatchHunter target"} for item in findings for term in item["entity_values"]}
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


def _info():
    path=app_root("InfoHunter")/"reports"
    findings=[{"id":"report:"+file.name,"title":file.name,"summary":"Informe PDF local de InfoHunter / Local InfoHunter PDF report",
        "source":"InfoHunter local reports","observed_at":utc_now(),"kind":"report","evidence":{"filename":file.name}}
        for file in sorted(path.glob("*.pdf"))[:1000] if file.is_file() and not file.is_symlink()]
    return index_bundle(make_bundle("InfoHunter",findings))


def _reverse():
    # ReverseHunter is stateless: it stores no database or reports folder.
    # The only local record of its findings is the bundle copy kept with each
    # case delivery in the shared exchange database, so a refresh re-indexes
    # those (bounded, newest first). A bundle that was only downloaded, never
    # sent to a case, is not in the index and cannot be recovered here; the
    # sample itself is never read or copied by HunterSuite.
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


def refresh_index() -> list[dict]:
    result=[]
    for name,loader in [("APTHunter",_apt),("InfoHunter",_info),("WatchHunter",_watch),("DetectionHunter",_detection),("ReverseHunter",_reverse),("CaseHunter",_cases)]:
        try: result.append({"app":name,"records":loader(),"status":"ok"})
        except (ValueError,OSError,sqlite3.Error,KeyError,TypeError) as error:
            result.append({"app":name,"records":0,"status":"error","detail":str(error)[:400]})
    return result
