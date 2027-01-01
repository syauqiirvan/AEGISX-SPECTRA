"""Rule berbasis perilaku (semua kondisi yang diisi harus cocok) dan log pemicunya."""
import json, uuid, html, re, pathlib, datetime
from typing import Literal
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from .db import db
from .auth import admin
from .intel import telegram
from . import store, sigma

router = APIRouter()
CONDS = ["process_name", "parent_name", "command_line", "path", "remote"]

class Rule(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    policy: str = Field(min_length=2, max_length=100)
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    event_type: Literal["PROCESS", "FILE", "NETWORK", "USB", "YARA"]
    conditions: dict[str, str]

USB_RULES = [("usbconnect", "USB connected", "MEDIUM", {"command_line": "usb-connected"}),
             ("usbexec", "Program run from USB", "HIGH", {"process_name": "."}),
             ("usbscan", "USB scan finished", "LOW", {"command_line": "usb-scan-done"})]

def table(c):
    c.execute("CREATE TABLE IF NOT EXISTS behavior_rules(id TEXT PRIMARY KEY, data TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS behavior_seeded(name TEXT PRIMARY KEY)")
    if c.execute("INSERT OR IGNORE INTO behavior_seeded VALUES('yara')").rowcount:
        data = {"name": "YARA match", "policy": "YARA", "severity": "HIGH", "event_type": "YARA", "conditions": {"command_line": "yara:"}, "enabled": True}
        c.execute("INSERT OR IGNORE INTO behavior_rules VALUES(?,?)", ("yaramatch", json.dumps(data)))
    if c.execute("INSERT OR IGNORE INTO behavior_seeded VALUES('usb')").rowcount:  # sekali saja, boleh dihapus user
        for rid, name, sev, cond in USB_RULES:
            data = {"name": name, "policy": "USB Guard", "severity": sev, "event_type": "USB", "conditions": cond, "enabled": True}
            c.execute("INSERT OR IGNORE INTO behavior_rules VALUES(?,?)", (rid, json.dumps(data)))

def rules():
    with db() as c:
        table(c)
        return [{"id": r["id"], **json.loads(r["data"])} for r in c.execute("SELECT * FROM behavior_rules")]

PROJECT = str(pathlib.Path(__file__).resolve().parents[2]).lower()

def own_process(p):
    """Proses EDR sendiri: python di .venv project yang menjalankan controller, backend, atau agent."""
    path, cmd = str(p.get("image_path") or "").lower(), str(p.get("command_line") or "").lower()
    return path.startswith(PROJECT) and ".venv" in path and any(k in cmd for k in ("controller.py", "agent.py", "uvicorn app.main:app"))

def matches(want, value):
    if re.fullmatch(r"[a-z]:\\.*", want):  # "e:\" hanya cocok sebagai huruf drive, bukan bagian dari "PortName:\"
        return re.search("(?<![a-z])" + re.escape(want), value) is not None
    return want in value

def check(agent, event_type, p):
    if own_process(p): return
    allowed = {x.lower() for x in store.items("allowlist")}
    if any(str(p.get(k) or "").lower() in allowed for k in ("sha256", "path")): return
    for r in rules():
        conds = {k: v.lower() for k, v in r["conditions"].items() if k in CONDS and v}
        if not (r["enabled"] and (conds or r.get("sigma")) and event_type.startswith(r["event_type"])): continue
        if r.get("sigma"):
            try:
                if not sigma.matches(r["sigma"], p): continue
            except (ValueError, KeyError, IndexError): continue
        if not all(matches(v, str(p.get(k) or "").lower()) for k, v in conds.items()): continue
        ioc = {k: p[k] for k in ("process_name", "pid", "parent_name", "parent_pid", "parent_path", "command_line",
                                 "image_path", "path", "sha256", "remote", "guid", "parent_guid") if p.get(k)}
        key = "bhv:" + r["id"] + ":" + str(p.get("command_line") or p.get("path") or p.get("remote") or p.get("process_name"))[:300]
        with db() as c:
            if c.execute("SELECT 1 FROM detections WHERE event_id=? AND endpoint_id=? AND created_at>datetime('now','-10 minutes')",
                         (key, agent["endpoint_id"])).fetchone(): continue
            did = "det-" + uuid.uuid4().hex[:12]
            ev = [{"source": "behavior", "rule": r["name"], "policy": r["policy"], "payload": ioc}]
            c.execute("INSERT INTO detections(detection_id,event_id,endpoint_id,rule_id,rule_version,classification,severity,evidence,decision) VALUES(?,?,?,'BEHAVIOR',1,'SUSPICIOUS',?,?,'ALERT')",
                      (did, key, agent["endpoint_id"], r["severity"], json.dumps(ev)))
            c.execute("INSERT INTO cases(case_id,title,severity,status,endpoint_id,detection_ids,notes) VALUES(?,?,?,'NEW',?,?,'[]')",
                      ("case-" + uuid.uuid4().hex[:10], r["name"], r["severity"], agent["endpoint_id"], json.dumps([did])))
        lines = [f"<b>AEGISX {r['severity']} - {html.escape(r['name'])}</b>", f"Policy: {html.escape(r['policy'])}", f"Endpoint: {html.escape(agent['hostname'])}",
                 "<b>Status: DETECTED ONLY (not blocked or quarantined)</b>", ""]
        lines += [f"{k}: <code>{html.escape(str(v)[:300])}</code>" for k, v in ioc.items()]
        buttons = None
        if ioc.get("pid") and ioc.get("image_path") and event_type.startswith(("PROCESS", "USB_EXEC")):
            buttons = [{"text": "Terminate process", "callback_data": "kill:" + did}, {"text": "Ignore", "callback_data": "ignore:" + did}]
        telegram("\n".join(lines), buttons)

@router.get("/api/behavior/rules", dependencies=[Depends(admin)])
def list_rules(): return rules()

@router.post("/api/behavior/rules", dependencies=[Depends(admin)])
def add_rule(x: Rule):
    with db() as c:
        table(c)
        c.execute("INSERT INTO behavior_rules VALUES(?,?)", (uuid.uuid4().hex[:10], json.dumps({**x.model_dump(), "enabled": True})))
    return rules()

@router.post("/api/behavior/rules/{rid}/toggle", dependencies=[Depends(admin)])
def toggle(rid: str):
    for r in rules():
        if r["id"] == rid:
            data = {k: v for k, v in r.items() if k != "id"} | {"enabled": not r["enabled"]}
            with db() as c: c.execute("UPDATE behavior_rules SET data=? WHERE id=?", (json.dumps(data), rid))
    return rules()

@router.delete("/api/behavior/rules/{rid}", dependencies=[Depends(admin)])
def remove(rid: str):
    with db() as c: c.execute("DELETE FROM behavior_rules WHERE id=?", (rid,))
    return rules()

def rows(sql):
    with db() as c: return c.execute(sql).fetchall()

@router.get("/api/behavior/alerts", dependencies=[Depends(admin)])
def alerts():
    return [{"id": r["detection_id"], "at": r["created_at"], "severity": r["severity"], **json.loads(r["evidence"])[0]}
            for r in rows("SELECT * FROM detections WHERE rule_id='BEHAVIOR' ORDER BY rowid DESC LIMIT 100")]

@router.get("/api/intel/scanlog", dependencies=[Depends(admin)])
def scanlog():
    return [json.loads(r["payload"]) for r in rows("SELECT payload FROM events WHERE event_type='TI_SCAN' ORDER BY rowid DESC LIMIT 200")]

@router.get("/api/behavior/tree/{guid}", dependencies=[Depends(admin)])
def tree(guid: str):
    """Leluhur dan anak sebuah proses, dari event Sysmon."""
    def find(field, value):
        sql = f"SELECT payload FROM events WHERE event_type='PROCESS_CREATE' AND json_extract(payload,'$.{field}')=? LIMIT 30"
        with db() as c: return [json.loads(r["payload"]) for r in c.execute(sql, (value,))]
    target = find("guid", guid)
    if not target: return []
    chain, node, seen = [target[0]], target[0], {guid}
    while len(chain) < 8 and node.get("parent_guid") not in seen:
        seen.add(node.get("parent_guid"))
        up = find("guid", node.get("parent_guid"))
        node = up[0] if up else {"process_name": node.get("parent_name"), "pid": node.get("parent_pid"), "command_line": node.get("parent_path")}
        chain.insert(0, node)
        if not up: break
    rows = [{**p, "depth": i, "target": p.get("guid") == guid} for i, p in enumerate(chain)]
    return rows + [{**p, "depth": len(chain)} for p in find("parent_guid", guid)]

def entities(p):
    """Hal yang membuat dua alert dianggap terkait."""
    keys = ["guid", "parent_guid", "indicator"] if p.get("guid") or p.get("indicator_type") else ["path", "sha256"]
    out = {str(p[k]).lower() for k in keys if p.get(k)}
    if p.get("path") and p.get("indicator_type") == "hash": out.add(str(p["path"]).lower())
    return out

@router.get("/api/behavior/incidents", dependencies=[Depends(admin)])
def incidents():
    """Alert di endpoint yang sama, berbagi proses/file/IOC, dan berjarak <= 30 menit jadi satu insiden."""
    rank = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    groups = []
    for r in reversed(rows("SELECT * FROM detections ORDER BY rowid DESC LIMIT 500")):
        try:
            ev = json.loads(r["evidence"])[0]; p = ev.get("payload") or {}
            at = datetime.datetime.fromisoformat(r["created_at"])
        except (ValueError, KeyError, IndexError, TypeError, AttributeError): continue
        title = ev.get("rule") or (f"Threat Intel: {p['indicator_type']}" if p.get("indicator_type") else r["rule_id"])
        item = {"id": r["detection_id"], "at": r["created_at"], "severity": r["severity"], "title": title, "status": r["decision"],
                "what": str(p.get("command_line") or p.get("indicator") or p.get("path") or "")[:300],
                "who": " → ".join(x for x in (p.get("parent_name"), p.get("process_name")) if x), "guid": p.get("guid")}
        keys = entities(p)
        near = [g for g in groups if g["endpoint"] == r["endpoint_id"] and keys & g["keys"] and (at - g["last"]).total_seconds() <= 1800]
        g = near[0] if near else {"endpoint": r["endpoint_id"], "keys": set(), "alerts": []}
        if not near: groups.append(g)
        for other in near[1:]:  # alert ini menyambungkan dua kelompok
            g["keys"] |= other["keys"]; g["alerts"] += other["alerts"]; groups.remove(other)
        g["keys"] |= keys; g["alerts"].append(item); g["last"] = at
    out = []
    for g in sorted(groups, key=lambda g: g["last"], reverse=True):
        alerts = sorted(g["alerts"], key=lambda a: a["at"])
        top = max((a["severity"] for a in alerts), key=lambda s: rank.index(s) if s in rank else 0)
        out.append({"id": alerts[0]["id"], "endpoint": g["endpoint"], "severity": top, "start": alerts[0]["at"], "end": alerts[-1]["at"], "alerts": alerts})
    return out
