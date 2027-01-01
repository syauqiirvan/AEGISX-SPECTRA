"""Health check: heartbeat agent, sumber threat intel, hasil scan, dan error backend."""
import os, time, json, datetime, collections, threading
from fastapi import APIRouter, Depends
from .db import db
from .auth import admin
from . import ti

router = APIRouter()
fails, last_error = collections.Counter(), {}
errors500 = collections.deque(maxlen=100)

def watch(name, fn):
    def wrapped(*args):
        try: result = fn(*args)
        except Exception as e:
            if str(e) != "rate_limited":  # antre kuota per menit itu normal
                code = getattr(getattr(e, "response", None), "status_code", None)
                fails[name] += 1; last_error[name] = f"HTTP {code}" if code else type(e).__name__
            raise
        fails[name] = 0
        return result
    return wrapped

def install(app):
    ti.SOURCES[:] = [(n, watch(n, fn), key, kinds) for n, fn, key, kinds in ti.SOURCES]
    @app.middleware("http")
    async def count_errors(request, call_next):
        try: response = await call_next(request)
        except Exception:
            errors500.append(time.time()); raise
        if response.status_code >= 500: errors500.append(time.time())
        return response
    app.include_router(router)
    threading.Thread(target=retention, daemon=True).start()

def purge_events():
    """Hapus telemetry lama. Alert, case, audit, whitelist, dan akun tidak disentuh."""
    days = max(1, int(os.getenv("EVENT_RETENTION_DAYS", "30")))
    with db() as c:
        return c.execute("DELETE FROM events WHERE datetime(timestamp)<datetime('now',?)", (f"-{days} days",)).rowcount

def retention():
    while True:
        try:
            n = purge_events()
            if n: print(f"[retention] {n} event lama dihapus", flush=True)
        except Exception as e: print("[retention]", type(e).__name__, flush=True)
        time.sleep(6 * 3600)

@router.get("/api/intel/health", dependencies=[Depends(admin)])
def health():
    now = datetime.datetime.now(datetime.timezone.utc)
    problems = {}
    with db() as c:
        agents = c.execute("SELECT endpoint_id,last_heartbeat FROM agents").fetchall()
        def count(sql): return c.execute(sql).fetchone()[0]
        scans = [json.loads(r["payload"]) for r in c.execute("SELECT payload FROM events WHERE event_type='TI_SCAN' AND datetime(timestamp)>datetime('now','-30 minutes')")]
        files = count("SELECT COUNT(*) FROM events WHERE event_type='TI_SCAN' AND datetime(timestamp)>datetime('now','-1 day')")
        threats = count("SELECT COUNT(*) FROM detections WHERE datetime(created_at)>datetime('now','-1 day')")
    for a in agents:
        beat = a["last_heartbeat"]
        if not beat or (now - datetime.datetime.fromisoformat(beat)).total_seconds() > 180:
            problems["agent:" + a["endpoint_id"]] = f"Agent {a['endpoint_id']} tidak kirim heartbeat lebih dari 3 menit"
    for name, n in fails.items():
        if n >= 3: problems["ti:" + name] = f"{name} is repeatedly failing ({last_error[name]})"
    pending = sum(s["result"] == "BELUM LENGKAP" for s in scans)
    if len(scans) >= 20 and pending / len(scans) > 0.8:
        problems["scan"] = f"{pending} dari {len(scans)} pengecekan 30 menit terakhir belum lengkap"
    recent = sum(time.time() - t < 600 for t in errors500)
    if recent: problems["backend500"] = "Backend error (500) dalam 10 menit terakhir, cek logs\\backend.log"
    return {"problems": problems, "summary": f"Scans (last 24 hours): {files}\nDetections (last 24 hours): {threats}\nIncomplete scans (last 30 minutes): {pending}/{len(scans)}"}
