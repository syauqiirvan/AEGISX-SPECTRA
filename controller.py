"""Menjalankan backend + agent dan menerima perintah dari Telegram (hanya dari TELEGRAM_CHAT_ID)."""
import os, re, sys, time, shutil, subprocess, pathlib
import requests
from dotenv import load_dotenv

ROOT = pathlib.Path(__file__).resolve().parent
load_dotenv(ROOT / "AEGISX" / "Backend" / ".env")
TOKEN, CHAT = os.getenv("TELEGRAM_BOT_TOKEN", ""), os.getenv("TELEGRAM_CHAT_ID", "")
API = f"https://api.telegram.org/bot{TOKEN}/"
LOGS = ROOT / "logs"; LOGS.mkdir(exist_ok=True)
ENV = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"}
NOWINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
procs, wanted = {}, True
def python(folder): return str(ROOT / folder / ".venv" / "Scripts" / "python.exe")

CMDS = {"backend": ("AEGISX/Backend", [python("AEGISX/Backend"), "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"]),
        "agent": ("SPECTRA", [python("SPECTRA"), "agent.py"]),
        "dashboard": ("AEGISX/Dashboard", [shutil.which("npm.cmd") or "npm", "run", "dev"])}

def start():
    for name, (folder, cmd) in CMDS.items():
        if name in procs and procs[name].poll() is None: continue
        with open(LOGS / (name + ".log"), "ab") as log:
            procs[name] = subprocess.Popen(cmd, cwd=ROOT / folder, env=ENV,
                                           stdout=log, stderr=log, creationflags=NOWINDOW)
        time.sleep(4)  # backend siap dulu sebelum agent

def stop():
    for p in procs.values():
        if p.poll() is None: subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)
    procs.clear()

def agent_cli(*args):
    r = subprocess.run([python("SPECTRA"), "agent.py", *args], cwd=ROOT / "SPECTRA", env=ENV, capture_output=True,
                       encoding="utf-8", errors="replace", timeout=60, creationflags=NOWINDOW)
    return (r.stdout + r.stderr).strip()[-3500:] or "Kosong."

LABELS = {"agent": "spectra (agent)"}

def status():
    return "\n".join(f"{'RUNNING' if n in procs and procs[n].poll() is None else 'STOPPED'} - {LABELS.get(n, n)}" for n in CMDS)

known, last_report = {}, ""

def problems():
    found, summary = {}, ""
    for name in CMDS:
        if name in procs and procs[name].poll() is not None: found["proc:" + name] = f"{name} process stopped (automatic restart enabled)"
    try:
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin(): found["admin"] = "EDR is running without administrator privileges; IP/domain blocking may fail"
    except AttributeError: pass
    try:
        r = requests.get("http://127.0.0.1:8000/api/intel/health", headers={"Authorization": "Bearer " + os.getenv("EDR_ADMIN_TOKEN", "")}, timeout=10)
        r.raise_for_status(); data = r.json()
        found.update(data["problems"]); summary = data["summary"]
    except (requests.RequestException, KeyError, ValueError):
        found["backend"] = "Backend did not respond to the health check"
    return found, summary

def check_health():
    """Kirim notif hanya saat ada masalah baru atau masalah pulih, plus ringkasan harian."""
    global known, last_report
    found, summary = problems()
    for k in found.keys() - known.keys(): send("WARNING: " + found[k])
    for k in known.keys() - found.keys(): send("RECOVERED: " + known[k])
    known = found
    today = time.strftime("%Y-%m-%d")
    if last_report != today and time.localtime().tm_hour >= int(os.getenv("HEALTH_REPORT_HOUR", "8")):
        send("AEGISX - DAILY HEALTH REPORT\n" + ("All components are healthy" if not found else f"{len(found)} active issue(s)") + "\n" + summary)
        last_report = today

def handle(text):
    global wanted
    cmd, _, arg = text.strip().partition(" ")
    cmd = cmd.split("@")[0].lower()
    if cmd == "/status": return status()
    if cmd == "/health":
        found, summary = problems()
        return ("\n".join("WARNING: " + v for v in found.values()) or "All components are healthy") + "\n\n" + summary
    if cmd == "/stop": wanted = False; stop(); return "AEGISX has been stopped. Send /start to start it again."
    if cmd in ("/start", "/restart"):
        if cmd == "/restart": stop()
        wanted = True; start(); return status()
    if cmd == "/list": return agent_cli("list")
    if cmd == "/restore" and re.fullmatch(r"[0-9a-f]{12}", arg): return agent_cli("restore", arg)
    return "Commands: /status /health /start /stop /restart /list /restore <id>"

def button(q):
    """Tombol Kill / Abaikan di notif."""
    chat = str(q.get("message", {}).get("chat", {}).get("id"))
    if chat != CHAT or (not CHAT.startswith("-") and str(q["from"]["id"]) != CHAT): return
    action, _, det = q.get("data", "").partition(":")
    note = "Ignored"
    if action == "ti":  # keputusan alert threat intel
        decision, _, det = det.partition(":")
        r = requests.post("http://127.0.0.1:8000/api/intel/decide", headers={"Authorization": "Bearer " + os.getenv("EDR_ADMIN_TOKEN", "")},
                          json={"detection_id": det, "decision": decision}, timeout=15)
        note = f"Decision recorded: {decision}" if r.ok else str(r.json().get("detail", "Request failed"))
    if action == "kill":
        r = requests.post("http://127.0.0.1:8000/api/intel/kill", headers={"Authorization": "Bearer " + os.getenv("EDR_ADMIN_TOKEN", "")},
                          json={"detection_id": det}, timeout=15)
        note = "Termination command sent" if r.ok else str(r.json().get("detail", "Request failed"))
    requests.post(API + "answerCallbackQuery", json={"callback_query_id": q["id"], "text": note}, timeout=15)
    requests.post(API + "editMessageReplyMarkup", json={"chat_id": CHAT, "message_id": q["message"]["message_id"]}, timeout=15)
    send(note)

def send(text):
    requests.post(API + "sendMessage", json={"chat_id": CHAT, "text": text[:4000]}, timeout=15)

def main():
    if not (TOKEN and CHAT): sys.exit("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID is not configured")
    start()
    offset, hello, checked = None, False, time.time()  # cek pertama setelah 1 menit
    while True:
        try:
            if offset is None:  # abaikan perintah lama
                old = requests.get(API + "getUpdates", params={"offset": -1}, timeout=15).json()["result"]
                offset = old[-1]["update_id"] + 1 if old else 0
            if not hello: send("AEGISX is online\n" + status()); hello = True
            for u in requests.get(API + "getUpdates", params={"offset": offset, "timeout": 20}, timeout=30).json()["result"]:
                offset = u["update_id"] + 1
                if u.get("callback_query"):
                    try: button(u["callback_query"])
                    except Exception as e: send("Error: " + type(e).__name__)
                    continue
                m = u.get("message") or {}
                if str(m.get("chat", {}).get("id")) != CHAT or not m.get("text"): continue
                try: send(handle(m["text"]))
                except Exception as e: send("Error: " + type(e).__name__)
            if wanted and time.time() - checked >= 60:
                checked = time.time(); check_health()
            if wanted: start()  # nyalakan lagi kalau ada yang mati
        except (requests.RequestException, KeyError, ValueError):
            time.sleep(10)  # internet belum siap; jangan log URL berisi token

if __name__ == "__main__":
    main()
