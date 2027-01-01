import os,json,uuid,secrets,datetime
from fastapi import FastAPI,Depends,HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel,Field
from typing import Any
from dotenv import load_dotenv
from .db import db,init
from .auth import admin,agent_token
load_dotenv()
app=FastAPI(title="Personal EDR API",version="1.0.0")
app.add_middleware(CORSMiddleware,allow_origins=["http://127.0.0.1:5173","http://localhost:5173"],allow_methods=["*"],allow_headers=["*"])
@app.on_event("startup")
def startup(): init()
def audit(actor,op,typ,oid,detail):
    with db() as c:c.execute("INSERT INTO audit_logs(actor,operation,object_type,object_id,details) VALUES(?,?,?,?,?)",(actor,op,typ,oid,json.dumps(detail)))
def agent(token):
    with db() as c:r=c.execute("SELECT * FROM agents WHERE token=?",(token,)).fetchone()
    if not r:raise HTTPException(401,"Unknown agent")
    return r
class Register(BaseModel):
    endpoint_id:str;hostname:str;os_name:str="Windows";agent_version:str="0.1.0";enrollment_token:str
class Event(BaseModel):
    event_id:str;endpoint_id:str;event_type:str;timestamp:str;payload:dict[str,Any]=Field(default_factory=dict)
class Rule(BaseModel):
    rule_id:str;name:str;target_type:str;severity:str="MEDIUM";enabled:bool=False;definition:dict[str,Any]
class Policy(BaseModel):
    policy_id:str;name:str;enabled:bool=False;definition:dict[str,Any]
class Result(BaseModel):
    status:str;result:dict[str,Any]=Field(default_factory=dict)
@app.get("/api/health")
def health():return {"status":"ok","service":"personal-edr-api","version":"1.0.0"}
@app.post("/api/agent/register")
def register(x:Register):
    expected=os.getenv("AGENT_ENROLLMENT_TOKEN","")
    if not expected or not secrets.compare_digest(expected,x.enrollment_token):raise HTTPException(401,"Bad enrollment token")
    tok=secrets.token_urlsafe(36)
    with db() as c:c.execute("INSERT OR REPLACE INTO agents VALUES(?,?,?,?,?,'ONLINE',?)",(x.endpoint_id,x.hostname,x.os_name,x.agent_version,tok,datetime.datetime.now(datetime.timezone.utc).isoformat()))
    return {"endpoint_id":x.endpoint_id,"agent_token":tok}
@app.post("/api/agent/heartbeat")
def heartbeat(t:str=Depends(agent_token)):
    a=agent(t);now=datetime.datetime.now(datetime.timezone.utc).isoformat()
    with db() as c:c.execute("UPDATE agents SET status='ONLINE',last_heartbeat=? WHERE endpoint_id=?",(now,a["endpoint_id"]))
    return {"status":"ok","time":now}
@app.get("/api/agent/config")
def get_agent_config(t: str = Depends(agent_token)):
    a = agent(t)

    with db() as c:
        rows = c.execute(
            """
            SELECT policy_id, name, enabled, version, definition
            FROM policies
            ORDER BY rowid ASC
            """
        ).fetchall()

    policies = []

    for row in rows:
        try:
            definition = json.loads(row["definition"] or "{}")
        except (json.JSONDecodeError, TypeError):
            definition = {}

        policies.append({
            "policy_id": row["policy_id"],
            "name": row["name"],
            "enabled": bool(row["enabled"]),
            "version": row["version"],
            "definition": definition
        })

    return {
        "endpoint_id": a["endpoint_id"],
        "policies": policies,
        "policy_count": len(policies),
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat()
    }

@app.post("/api/agent/events")
def event(x:Event,t:str=Depends(agent_token)):
    a=agent(t)
    if x.endpoint_id!=a["endpoint_id"]:raise HTTPException(403,"Endpoint mismatch")
    behavior.check(a,x.event_type,x.payload)
    notify=[]
    with db() as c:
        c.execute("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?)",(x.event_id,x.endpoint_id,x.event_type,x.timestamp,json.dumps(x.payload)))
        rules=c.execute("SELECT * FROM rules WHERE enabled=1").fetchall()
        for r in rules:
            d=json.loads(r["definition"]);conds=d.get("conditions",[])
            checks=[]
            for q in conds:
                v=x.payload.get(q.get("field")); op=q.get("operator"); want=q.get("value")
                checks.append((v==want) if op=="equals" else (want.lower() in v.lower() if op=="contains" and isinstance(v,str) and isinstance(want,str) else v is not None if op=="exists" else False))
            matched=bool(conds) and (all(checks) if d.get("logic","AND")=="AND" else any(checks))
            if matched:
                did="det-"+uuid.uuid4().hex[:12];cid="case-"+uuid.uuid4().hex[:10]
                ev=[{"source":"endpoint_event","event_id":x.event_id,"payload":x.payload}]
                c.execute("INSERT INTO detections(detection_id,event_id,endpoint_id,rule_id,rule_version,classification,severity,evidence,decision) VALUES(?,?,?,?,?,?,?,?,?)",(did,x.event_id,x.endpoint_id,r["rule_id"],r["version"],"SUSPICIOUS",r["severity"],json.dumps(ev),"INVESTIGATION_REQUIRED"))
                c.execute("INSERT INTO cases(case_id,title,severity,status,endpoint_id,detection_ids,notes) VALUES(?,?,?,'NEW',?,?, '[]')",(cid,"Detection: "+r["name"],r["severity"],x.endpoint_id,json.dumps([did])))
                notify.append(f"🔔 <b>Rule cocok: {html.escape(r['name'])}</b> ({r['severity']})\nStatus: 👁️ TERDETEKSI saja\n💻 {html.escape(a['hostname'])}\n<code>{html.escape(str(x.payload.get('path') or x.payload.get('process_name') or x.payload.get('remote'))[:500])}</code>")
    for m in notify: telegram(m)  # dikirim setelah database dilepas
    return {"accepted":True}
@app.get("/api/agent/actions")
def actions(t:str=Depends(agent_token)):
    a=agent(t);now=datetime.datetime.now(datetime.timezone.utc).isoformat()
    with db() as c:rows=c.execute("SELECT * FROM actions WHERE endpoint_id=? AND status='PENDING' AND expires_at>?",(a["endpoint_id"],now)).fetchall()
    return {"actions":[dict(r) for r in rows]}
@app.post("/api/agent/actions/{aid}/claim")
def claim(aid:str,t:str=Depends(agent_token)):
    a=agent(t);now=datetime.datetime.now(datetime.timezone.utc).isoformat()
    with db() as c:
        n=c.execute("UPDATE actions SET status='CLAIMED' WHERE action_id=? AND endpoint_id=? AND status='PENDING' AND expires_at>?",(aid,a["endpoint_id"],now)).rowcount
        r=c.execute("SELECT * FROM actions WHERE action_id=?",(aid,)).fetchone() if n else None
    return {"claimed":bool(n),"action":dict(r) if r else None}
@app.post("/api/agent/actions/{aid}/result")
def result(aid:str,x:Result,t:str=Depends(agent_token)):
    a=agent(t)
    if x.status not in ["SUCCEEDED","FAILED","REJECTED"]:raise HTTPException(400,"Bad status")
    with db() as c:
        r=c.execute("SELECT * FROM actions WHERE action_id=? AND endpoint_id=?",(aid,a["endpoint_id"])).fetchone()
        if not r:raise HTTPException(404,"Action missing")
        c.execute("UPDATE actions SET status=?,result=? WHERE action_id=?",(x.status,json.dumps(x.result),aid))
    audit(a["endpoint_id"],"ACTION_RESULT","action",aid,x.model_dump());return {"recorded":True}
@app.get("/api/{kind}",dependencies=[Depends(admin)])
def listing(kind:str):
    tables={"agents":"agents","events":"events","detections":"detections","rules":"rules","policies":"policies","cases":"cases","audit":"audit_logs"}
    if kind not in tables:raise HTTPException(404,"Unknown collection")
    with db() as c:return [dict(r) for r in c.execute(f"SELECT * FROM {tables[kind]} ORDER BY rowid DESC LIMIT 300").fetchall()]
@app.post("/api/rules",dependencies=[Depends(admin)])
def save_rule(x:Rule):
    if x.target_type not in ["FILE","PROCESS","NETWORK","URL","ANY"] or x.severity not in ["LOW","MEDIUM","HIGH","CRITICAL"]:raise HTTPException(400,"Invalid rule fields")
    if not x.definition.get("conditions"):raise HTTPException(400,"Rule requires conditions")
    with db() as c:
        old=c.execute("SELECT version FROM rules WHERE rule_id=?",(x.rule_id,)).fetchone();v=old["version"]+1 if old else 1
        c.execute("INSERT OR REPLACE INTO rules VALUES(?,?,?,?,?,?,?)",(x.rule_id,x.name,x.target_type,x.severity,int(x.enabled),v,json.dumps(x.definition)))
    audit("admin","UPSERT","rule",x.rule_id,{"version":v});return {"saved":True,"version":v}
@app.delete("/api/rules/{rule_id}", dependencies=[Depends(admin)])
def delete_rule(rule_id: str):
    with db() as c:
        old = c.execute(
            "SELECT rule_id, name FROM rules WHERE rule_id=?",
            (rule_id,)
        ).fetchone()

        if not old:
            raise HTTPException(404, "Rule not found")

        c.execute(
            "DELETE FROM rules WHERE rule_id=?",
            (rule_id,)
        )

    audit("admin", "DELETE", "rule", rule_id, {"name": old["name"]})

    return {"deleted": True, "rule_id": rule_id}



@app.post("/api/policies", dependencies=[Depends(admin)])
def save_policy(x: Policy):
    if not x.policy_id.strip():
        raise HTTPException(400, "Policy ID cannot be empty")

    if not x.name.strip():
        raise HTTPException(400, "Policy name cannot be empty")

    if not isinstance(x.definition, dict):
        raise HTTPException(400, "Invalid policy definition")

    with db() as c:
        old = c.execute(
            "SELECT version FROM policies WHERE policy_id=?",
            (x.policy_id,)
        ).fetchone()

        version = old["version"] + 1 if old else 1

        c.execute(
            "INSERT OR REPLACE INTO policies VALUES(?,?,?,?,?)",
            (
                x.policy_id,
                x.name,
                int(x.enabled),
                version,
                json.dumps(x.definition)
            )
        )

    audit(
        "admin",
        "UPSERT",
        "policy",
        x.policy_id,
        {"version": version}
    )

    return {
        "saved": True,
        "policy_id": x.policy_id,
        "version": version
    }


@app.delete("/api/policies/{policy_id}", dependencies=[Depends(admin)])
def delete_policy(policy_id: str):
    with db() as c:
        old = c.execute(
            "SELECT policy_id, name FROM policies WHERE policy_id=?",
            (policy_id,)
        ).fetchone()

        if not old:
            raise HTTPException(404, "Policy not found")

        c.execute(
            "DELETE FROM policies WHERE policy_id=?",
            (policy_id,)
        )

    audit(
        "admin",
        "DELETE",
        "policy",
        policy_id,
        {"name": old["name"]}
    )

    return {
        "deleted": True,
        "policy_id": policy_id
    }


@app.post("/api/actions/quarantine",dependencies=[Depends(admin)])
def quarantine(x:dict):
    aid="act-"+uuid.uuid4().hex[:12];exp=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=10)).isoformat()
    for k in ["endpoint_id","path","sha256"]:
        if not x.get(k):raise HTTPException(400,f"Missing {k}")
    with db() as c:
        if not c.execute("SELECT 1 FROM agents WHERE endpoint_id=?",(x["endpoint_id"],)).fetchone():raise HTTPException(404,"Endpoint missing")
        c.execute("INSERT INTO actions VALUES(?,?,?,?,?,'PENDING',?,NULL)",(aid,x["endpoint_id"],"QUARANTINE_FILE",x["path"],x["sha256"],exp))
    audit("admin","REQUEST","action",aid,{"type":"QUARANTINE_FILE"});return {"action_id":aid,"status":"PENDING"}
@app.post("/api/cases/{cid}/notes",dependencies=[Depends(admin)])
def note(cid:str,x:dict):
    with db() as c:
        r=c.execute("SELECT notes FROM cases WHERE case_id=?",(cid,)).fetchone()
        if not r:raise HTTPException(404,"Case missing")
        notes=json.loads(r["notes"]);notes.append({"text":str(x.get("text",""))[:4000],"at":datetime.datetime.now(datetime.timezone.utc).isoformat()})
        c.execute("UPDATE cases SET notes=? WHERE case_id=?",(json.dumps(notes),cid))
    audit("admin","ADD_NOTE","case",cid,x);return {"saved":True}
@app.patch("/api/cases/{cid}/status", dependencies=[Depends(admin)])
def update_case_status(cid: str, x: dict):
    allowed = {"NEW", "INVESTIGATING", "CLOSED"}
    status = str(x.get("status", "")).upper()
    if status not in allowed:
        raise HTTPException(400, "Invalid case status")
    with db() as c:
        old = c.execute("SELECT case_id, status FROM cases WHERE case_id=?", (cid,)).fetchone()
        if not old:
            raise HTTPException(404, "Case missing")
        c.execute("UPDATE cases SET status=? WHERE case_id=?", (status, cid))
    audit("admin", "UPDATE_STATUS", "case", cid, {"from": old["status"], "to": status})
    return {"updated": True, "case_id": cid, "status": status}


@app.get("/api/actions", dependencies=[Depends(admin)])
def list_actions():
    with db() as c:
        rows = c.execute("SELECT * FROM actions ORDER BY rowid DESC LIMIT 300").fetchall()
    return [dict(r) for r in rows]


from .intel import router as intel_router
app.include_router(intel_router)
import html
from .intel import telegram
from . import behavior
app.include_router(behavior.router)
from . import health
health.install(app)
