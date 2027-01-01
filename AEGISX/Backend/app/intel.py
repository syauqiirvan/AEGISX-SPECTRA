import os, json, uuid, datetime, html, re, ipaddress
from typing import Literal
import requests
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from .db import db
from .auth import admin, agent_token
from . import auth, store, ai
from . import ti

router = APIRouter()

class Indicator(BaseModel):
    type: Literal["hash", "ip", "domain", "url"]
    value: str = Field(min_length=3, max_length=2048)
    context: dict = Field(default_factory=dict)  # path, sha256, process_name, ...

class Outcome(BaseModel):
    detection_id: str; action: str; success: bool; detail: str = ""

def telegram(text, buttons=None):
    token, chat = os.getenv("TELEGRAM_BOT_TOKEN", ""), os.getenv("TELEGRAM_CHAT_ID", "")
    if not (token and chat): return False
    try:
        ok = requests.post(f"https://api.telegram.org/bot{token}/sendMessage", json={"chat_id": chat, "text": text[:4000], "parse_mode": "HTML", **({"reply_markup": {"inline_keyboard": [buttons]}} if buttons else {})}, timeout=10).ok
    except requests.RequestException:
        ok = False
    if not ok: print("[telegram] gagal kirim")
    return ok

def defang(s): return s.replace("http", "hxxp").replace(".", "[.]")

SEVERITY_LABEL = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM"}
TODO = {"ALERT": "Review in the dashboard", "REVIEW": "Awaiting your decision: Block / Allow", "BLOCK": "Automatically blocked",
        "QUARANTINE": "Automatically quarantined", "DELETE": "Automatically deleted"}

SENT = {}  # detection_id -> isi alert, dipakai lagi saat hasil aksi masuk
STATUS = {"ALERT": "DETECTED ONLY (no action taken)", "REVIEW": "DETECTED - awaiting Block / Allow decision",
          "BLOCK": "IN PROGRESS (blocking)", "QUARANTINE": "IN PROGRESS (quarantining)"}
DONE = {"KILL": "PROCESS TERMINATED", "BLOCK": "BLOCKED", "QUARANTINE": "QUARANTINED", "ALLOW": "ALLOWED", "RESTORE": "RESTORED"}

def message(x, v, sev, host):
    e = html.escape
    value = v["value"] if v["type"] == "hash" else defang(v["value"])
    out = [f"<b>AEGISX {sev} - {v['type'].upper()} DETECTED</b>", "", f"<code>{e(value[:500])}</code>", "", f"Endpoint: {e(host)}"]
    if x.context.get("process_name"): out.append(f"Process: {e(str(x.context['process_name']))}")
    if x.context.get("path"): out.append(f"File: {e(str(x.context['path']))}")
    unit = f"{v['score']} engine" if v["type"] in ("domain", "url") else f"{v['score']}/100"
    out += [f"Reputation score: <b>{unit}</b>", "", "<b>Threat Intel</b>"]
    out += [f"• {r['source']}: {e(r['detail'])}" for r in v["sources"]]
    return "\n".join(out + ["", f"<b>Status: {STATUS.get(v['action'], v['action'])}</b>"])

def who(token):
    with db() as c: r = c.execute("SELECT * FROM agents WHERE token=?", (token,)).fetchone()
    if not r: raise HTTPException(401, "Unknown agent")
    return r

@router.post("/api/agent/intel")
def intel(x: Indicator, t: str = Depends(agent_token)):
    a = who(t); v = ti.check(x.type, x.value)
    if v["action"] == "ALLOW":
        if v["complete"]:  # tetap tercatat di Audit Logs
            if x.type == "hash" and os.getenv("SCAN_NOTIFY", "false").lower() == "true":
                telegram(f"<b>SCAN COMPLETED: NO THREAT DETECTED</b>\nFile: {html.escape(str(x.context.get('path')))}\nReputation score: {v['score']}/100")
            with db() as c:
                if not c.execute("SELECT 1 FROM audit_logs WHERE operation='TI_ALLOW' AND object_id=? AND created_at>datetime('now','-1 day')", (v["value"],)).fetchone():
                    c.execute("INSERT INTO audit_logs(actor,operation,object_type,object_id,details) VALUES(?,'TI_ALLOW',?,?,?)",
                              (a["endpoint_id"], x.type, v["value"], json.dumps({"score": v["score"]})))
        return v
    proposed = v["action"]
    manual = os.getenv("MANUAL_APPROVAL", "true").lower() == "true" and not any(r["source"] == "Blocklist lokal" for r in v["sources"])
    if manual and proposed in ("QUARANTINE", "DELETE", "BLOCK"): v = {**v, "action": "ALERT"}
    sev = {"DELETE": "CRITICAL", "BLOCK": "CRITICAL", "QUARANTINE": "HIGH", "REVIEW": "HIGH"}.get(proposed, "MEDIUM")
    payload = {**x.context, "indicator_type": x.type, "indicator": v["value"]}
    with db() as c:
        if (manual or x.type != "hash") and c.execute("SELECT 1 FROM detections WHERE rule_id='THREAT_INTEL' AND endpoint_id=? AND event_id=? AND created_at>datetime('now','-1 day')",
                                          (a["endpoint_id"], x.type + ":" + v["value"])).fetchone():
            return v
        did = "det-" + uuid.uuid4().hex[:12]
        ev = [{"source": "threat_intel", "score": v["score"], "verdicts": v["sources"], "payload": payload}]
        c.execute("INSERT INTO detections(detection_id,event_id,endpoint_id,rule_id,rule_version,classification,severity,evidence,decision) VALUES(?,?,?,'THREAT_INTEL',1,?,?,?,?)",
                  (did, x.type + ":" + v["value"], a["endpoint_id"], "MALICIOUS" if sev == "CRITICAL" else "SUSPICIOUS", sev, json.dumps(ev), v["action"]))
        c.execute("INSERT INTO cases(case_id,title,severity,status,endpoint_id,detection_ids,notes) VALUES(?,?,?,'NEW',?,?,'[]')",
                  ("case-" + uuid.uuid4().hex[:10], f"Threat Intel: {x.type}", sev, a["endpoint_id"], json.dumps([did])))
    SENT[did] = message(x, v, sev, a["hostname"])
    if not manual:
        telegram(SENT[did])
    else:
        text = SENT[did].rsplit("<b>Status:", 1)[0] + f"<b>Status: AWAITING YOUR DECISION</b>\nProposed action: {proposed}"
        SENT[did] = text
        first = ({"text": "Quarantine", "callback_data": "ti:QUARANTINE:" + did} if x.type == "hash"
                 else {"text": "Block", "callback_data": "ti:BLOCK:" + did})
        buttons = [first, {"text": "Allow", "callback_data": "ti:ALLOW:" + did}, {"text": "Ignore", "callback_data": "ti:IGNORE:" + did}]
        indicator = v["value"].split("?")[0] if x.type == "url" else v["value"]  # tanpa path, username, atau nama laptop
        ai.start(did, text, {"jenis": x.type, "indikator": indicator, "threat_intel": v["sources"], "usulan_rule": proposed,
                             "nama_proses": x.context.get("process_name"), "nama_file": x.context.get("file_name")}, buttons, telegram)
    return {**v, "detection_id": did}

@router.post("/api/agent/intel/outcome")
def outcome(x: Outcome, t: str = Depends(agent_token)):
    a = who(t)
    with db() as c:
        c.execute("INSERT INTO audit_logs(actor,operation,object_type,object_id,details) VALUES(?,?,?,?,?)",
                  (a["endpoint_id"], "AUTO_" + x.action[:20], "detection", x.detection_id, json.dumps(x.model_dump())))
    if x.success: status, code = DONE.get(x.action, x.action), {"BLOCK": "BLOCKED", "QUARANTINE": "QUARANTINED", "KILL": "KILLED"}.get(x.action)
    elif x.detail.startswith("dilewati"): status, code = "DETECTED ONLY (automatic response is disabled)", x.action + "_SKIPPED"
    else: status, code = f"{x.action} FAILED (threat may still be present)", x.action + "_FAILED"
    if code and x.detection_id.startswith("det-"):
        with db() as c: c.execute("UPDATE detections SET decision=? WHERE detection_id=?", (code, x.detection_id))
    first = SENT.pop(x.detection_id, f"Endpoint: {html.escape(a['hostname'])}").rsplit("<b>Status:", 1)[0].rstrip()
    telegram(f"{first}\n\n<b>Status: {status}</b>\n{html.escape(x.detail)}")
    return {"recorded": True}

@router.post("/api/intel/check", dependencies=[Depends(admin)])
def manual_check(x: Indicator): return ti.check(x.type, x.value)

@router.post("/api/intel/telegram-test", dependencies=[Depends(admin)])
def telegram_test(): return {"sent": telegram("AEGISX notification test")}

class Settings(BaseModel):
    ip_alert: int; ip_review: int; web_alert: int; web_block: int; file_quarantine: int; file_delete: int = 101

class Decision(BaseModel):
    detection_id: str; decision: Literal["BLOCK", "ALLOW", "QUARANTINE", "IGNORE"]

@router.get("/api/intel/settings", dependencies=[Depends(admin)])
def get_settings(): return ti.settings()

@router.put("/api/intel/settings", dependencies=[Depends(admin)])
def put_settings(x: Settings):
    d = x.model_dump()
    if min(d.values()) < 1 or d["ip_alert"] > d["ip_review"] or d["web_alert"] > d["web_block"]:
        raise HTTPException(400, "Batas harus >= 1 dan batas bawah tidak boleh melebihi batas atas")
    ti.settings()
    with db() as c:
        c.executemany("INSERT OR REPLACE INTO ti_settings VALUES(?,?)", d.items())
    return d

@router.get("/api/intel/pending", dependencies=[Depends(admin)])
def pending():
    with db() as c:
        rows = c.execute("SELECT * FROM detections WHERE rule_id='THREAT_INTEL' AND decision IN ('ALERT','REVIEW','BLOCK','BLOCKED','BLOCK_FAILED','BLOCK_SKIPPED') AND event_id NOT LIKE 'hash:%' ORDER BY created_at DESC LIMIT 50").fetchall()
    return [{"detection_id": r["detection_id"], "indicator": r["event_id"], "status": r["decision"], "score": json.loads(r["evidence"])[0]["score"]} for r in rows]

@router.post("/api/intel/decide", dependencies=[Depends(admin)])
def decide_action(x: Decision):
    with db() as c:
        r = c.execute("SELECT * FROM detections WHERE detection_id=? AND rule_id='THREAT_INTEL'", (x.detection_id,)).fetchone()
        if not r: raise HTTPException(404, "Deteksi tidak ditemukan")
        kind, value = r["event_id"].split(":", 1)
        if r["decision"] not in ("ALERT", "REVIEW", "BLOCK", "QUARANTINE", "BLOCKED", "BLOCK_FAILED", "BLOCK_SKIPPED"):
            raise HTTPException(409, "Sudah diputuskan")
        if (x.decision == "BLOCK" and kind == "hash") or (x.decision == "QUARANTINE" and kind != "hash"):
            raise HTTPException(400, "Aksi tidak cocok dengan jenis deteksi")
        action = None
        if x.decision == "QUARANTINE":
            p = json.loads(r["evidence"])[0]["payload"]
            action = ("QUARANTINE_FILE", p["path"], p["sha256"])
        elif x.decision == "BLOCK" or (x.decision == "ALLOW" and kind != "hash"):
            action = (x.decision, kind + ":" + value, "")
        if action:
            expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).isoformat()
            c.execute("INSERT INTO actions(action_id,endpoint_id,action_type,target,expected_sha256,status,expires_at) VALUES(?,?,?,?,?,'PENDING',?)",
                      ("act-" + uuid.uuid4().hex[:12], r["endpoint_id"], *action, expires))
        c.execute("UPDATE detections SET decision=? WHERE detection_id=?", (x.decision + ("_REQUESTED" if action else "D"), x.detection_id))
        c.execute("INSERT INTO audit_logs(actor,operation,object_type,object_id,details) VALUES('admin',?,'detection',?,'{}')", ("DECIDE_" + x.decision, x.detection_id))
    if x.decision == "ALLOW":
        store.add("allowlist", value)
    return {"queued": True}

class AllowItem(BaseModel):
    value: str = Field(min_length=3, max_length=2048, pattern=r"^[^\r\n#][^\r\n]*$")

def read_allow(): return store.items("allowlist")

def audit_list(operation, value):
    with db() as c:
        c.execute("INSERT INTO audit_logs(actor,operation,object_type,object_id,details) VALUES('admin',?,'list',?,'{}')", (operation, value))

@router.get("/api/intel/allowlist", dependencies=[Depends(admin)])
def list_allow(): return read_allow()

@router.post("/api/intel/allowlist", dependencies=[Depends(admin)])
def add_allow(x: AllowItem):
    v = x.value.strip(); items = read_allow()
    store.add("allowlist", v); audit_list("ALLOWLIST_ADD", v)
    return read_allow()

@router.delete("/api/intel/allowlist", dependencies=[Depends(admin)])
def remove_allow(x: AllowItem):
    store.remove("allowlist", x.value.strip()); audit_list("ALLOWLIST_REMOVE", x.value)
    return read_allow()

class QuarantineList(BaseModel):
    items: list[dict] = Field(max_length=5000)

class RestoreRequest(BaseModel):
    endpoint_id: str; id: str = Field(pattern=r"^[0-9a-f]{12}$")

def quarantine_table(c):
    c.execute("CREATE TABLE IF NOT EXISTS ti_quarantine(endpoint_id TEXT PRIMARY KEY, items TEXT)")

@router.post("/api/agent/quarantine")
def report_quarantine(x: QuarantineList, t: str = Depends(agent_token)):
    a = who(t)
    with db() as c:
        quarantine_table(c)
        c.execute("INSERT OR REPLACE INTO ti_quarantine VALUES(?,?)", (a["endpoint_id"], json.dumps(x.items)))
    return {"recorded": True}

@router.get("/api/intel/quarantine", dependencies=[Depends(admin)])
def list_quarantine():
    with db() as c:
        quarantine_table(c)
        rows = c.execute("SELECT * FROM ti_quarantine").fetchall()
    return [{**i, "endpoint_id": r["endpoint_id"]} for r in rows for i in json.loads(r["items"])]

@router.post("/api/intel/restore", dependencies=[Depends(admin)])
def request_restore(x: RestoreRequest):
    expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=10)).isoformat()
    with db() as c:
        c.execute("INSERT INTO actions(action_id,endpoint_id,action_type,target,expected_sha256,status,expires_at) VALUES(?,?,'RESTORE',?,'','PENDING',?)",
                  ("act-" + uuid.uuid4().hex[:12], x.endpoint_id, x.id, expires))
    return {"queued": True}

def queue_block(value, action):
    """Blacklist domain/IP/URL langsung diterapkan ke semua agent."""
    try:
        ipaddress.ip_address(value); kind = "ip"
    except ValueError:
        if value.startswith(("http://", "https://")): kind = "url"
        elif re.fullmatch(r"[0-9a-fA-F]{64}", value) or "." not in value: return
        else: kind = "domain"
    expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).isoformat()
    with db() as c:
        for a in c.execute("SELECT endpoint_id FROM agents").fetchall():
            c.execute("INSERT INTO actions(action_id,endpoint_id,action_type,target,expected_sha256,status,expires_at) VALUES(?,?,?,?,'','PENDING',?)",
                      ("act-" + uuid.uuid4().hex[:12], a["endpoint_id"], action, kind + ":" + value, expires))

def block_items(): return store.items("blocklist")

@router.get("/api/intel/blocklist", dependencies=[Depends(admin)])
def list_block(): return block_items()

@router.post("/api/intel/blocklist", dependencies=[Depends(admin)])
def add_block(x: AllowItem):
    v = x.value.strip(); items = block_items()
    if v.lower() in (i.lower() for i in read_allow()): raise HTTPException(400, "Ada di whitelist, hapus dulu dari sana")
    store.add("blocklist", v); queue_block(v, "BLOCK"); audit_list("BLOCKLIST_ADD", v)
    return block_items()

@router.delete("/api/intel/blocklist", dependencies=[Depends(admin)])
def remove_block(x: AllowItem):
    v = x.value.strip()
    store.remove("blocklist", v); queue_block(v, "ALLOW"); audit_list("BLOCKLIST_REMOVE", v)
    return block_items()

class Metrics(BaseModel):
    cpu: float; ram: float; edr_cpu: float; edr_ram_mb: float

def metrics_table(c):
    c.execute("CREATE TABLE IF NOT EXISTS ti_metrics(at TEXT DEFAULT CURRENT_TIMESTAMP, endpoint_id TEXT, data TEXT)")

@router.post("/api/agent/metrics")
def add_metrics(x: Metrics, t: str = Depends(agent_token)):
    a = who(t)
    with db() as c:
        metrics_table(c)
        c.execute("INSERT INTO ti_metrics(endpoint_id,data) VALUES(?,?)", (a["endpoint_id"], json.dumps(x.model_dump())))
        c.execute("DELETE FROM ti_metrics WHERE at<datetime('now','-1 day')")
    return {"recorded": True}

@router.get("/api/intel/monitor", dependencies=[Depends(admin)])
def monitor():
    with db() as c:
        metrics_table(c)
        m = c.execute("SELECT data FROM ti_metrics ORDER BY rowid DESC LIMIT 180").fetchall()
        hours = {}
        for name, table, col in (("events", "events", "timestamp"), ("detections", "detections", "created_at")):
            for r in c.execute(f"SELECT strftime('%Y-%m-%dT%H',{col}) h, COUNT(*) n FROM {table} WHERE datetime({col})>datetime('now','-1 day') GROUP BY h"):
                hours.setdefault(r["h"], {"events": 0, "detections": 0})[name] = r["n"]
    now = datetime.datetime.now(datetime.timezone.utc)
    keys = [(now - datetime.timedelta(hours=i)).strftime("%Y-%m-%dT%H") for i in range(23, -1, -1)]
    return {"metrics": [json.loads(r["data"]) for r in reversed(m)],
            "hours": [{"hour": k + ":00:00Z", **hours.get(k, {"events": 0, "detections": 0})} for k in keys]}

class Login(BaseModel):
    username: str = Field(max_length=100); password: str = Field(max_length=200)

@router.post("/api/login")
def do_login(x: Login): return {"token": auth.login(x.username, x.password)}

@router.post("/api/agent/allow")
def agent_allow(x: AllowItem, t: str = Depends(agent_token)):
    a = who(t)
    store.add("allowlist", x.value.strip()); audit_list("ALLOWLIST_RESTORE", x.value)
    return {"recorded": True}

@router.get("/api/intel/geo", dependencies=[Depends(admin)])
def geo():
    limit = ti.settings()["ip_alert"]
    with db() as c:
        ti.geo_table(c)
        countries = c.execute("SELECT country, COUNT(*) ips, SUM(score>=?) flagged, MAX(score) max_score FROM ti_geo GROUP BY country ORDER BY ips DESC", (limit,)).fetchall()
        top = c.execute("SELECT ip, country, score FROM ti_geo WHERE score>0 ORDER BY score DESC, seen DESC LIMIT 6").fetchall()
    return {"countries": [dict(r) for r in countries], "top": [dict(r) for r in top]}

class KillRequest(BaseModel):
    detection_id: str = Field(pattern=r"^det-[0-9a-f]{12}$")

@router.post("/api/intel/kill", dependencies=[Depends(admin)])
def request_kill(x: KillRequest):
    with db() as c:
        r = c.execute("SELECT * FROM detections WHERE detection_id=? AND rule_id='BEHAVIOR' AND created_at>datetime('now','-10 minutes')", (x.detection_id,)).fetchone()
        if not r: raise HTTPException(410, "Tombol sudah kedaluwarsa (lebih dari 10 menit)")
        if r["decision"] != "ALERT": raise HTTPException(409, "Alert ini sudah ditindak")
        p = json.loads(r["evidence"])[0]["payload"]
        if not (p.get("pid") and p.get("image_path")): raise HTTPException(400, "Alert ini tidak punya proses")
        alerted = datetime.datetime.fromisoformat(r["created_at"]).replace(tzinfo=datetime.timezone.utc).timestamp()
        target = json.dumps({"pid": p["pid"], "image": p["image_path"], "before": alerted + 2, "detection_id": x.detection_id})
        expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2)).isoformat()
        c.execute("INSERT INTO actions(action_id,endpoint_id,action_type,target,expected_sha256,status,expires_at) VALUES(?,?,'KILL',?,'','PENDING',?)",
                  ("act-" + uuid.uuid4().hex[:12], r["endpoint_id"], target, expires))
        c.execute("UPDATE detections SET decision='KILL_REQUESTED' WHERE detection_id=?", (x.detection_id,))
    return {"queued": True, "process": p.get("process_name"), "pid": p["pid"]}
