"""Personal EDR agent (Windows). Perintah: python agent.py [run | scan | list | restore <id>]"""
import os, sys, time, json, uuid, hashlib, socket, shutil, platform, datetime, pathlib, threading, queue, subprocess, ipaddress, itertools
import re, sqlite3, tempfile
import xml.etree.ElementTree as ET
from urllib.parse import urlparse
import requests, psutil
from dotenv import load_dotenv
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

AGENT_DIR = pathlib.Path(__file__).resolve().parent
load_dotenv(AGENT_DIR / ".env")
BASE = os.getenv("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")
ENDPOINT = os.getenv("ENDPOINT_ID", "endpoint-001")
ENROLL = os.getenv("ENROLLMENT_TOKEN", "")
WATCH = [pathlib.Path(p).resolve() for p in os.getenv("WATCH_PATHS", "").split(";") if p and pathlib.Path(p).is_dir()]
QUAR = pathlib.Path(os.getenv("QUARANTINE_DIR", r"C:\ProgramData\PersonalEDR\Quarantine"))
ALL_DRIVES = os.getenv("WATCH_PATHS", "").strip().upper() == "ALL"
SKIP_DIRS = {"windows", "program files", "program files (x86)", "programdata", "appdata", "$recycle.bin",
             "system volume information", "recovery", "node_modules", ".venv", ".git"}
RISKY = ".exe .dll .sys .msi .scr .com .bat .cmd .ps1 .vbs .js .hta .jar .apk .lnk .iso .img .zip .rar .7z .doc .docm .xls .xlsm .ppt .pptm .pdf"
EXT = os.getenv("SCAN_EXT", RISKY).lower().split()  # SCAN_EXT=* untuk semua jenis file
SEEN_FILE = AGENT_DIR / "scanned.txt"

def wanted(p):
    """Filter untuk mode ALL: lewati folder sistem, folder project, dan jenis file di luar EXT."""
    if not ALL_DRIVES: return True
    p = pathlib.Path(p)
    if SKIP_DIRS & {x.lower() for x in p.parts[:-1]} or p.is_relative_to(AGENT_DIR.parent): return False
    return "*" in EXT or p.suffix.lower() in EXT

PARTIAL = {".tmp", ".crdownload", ".part", ".partial"}
TOKEN = None
Q = AGENT_DIR / "agent_queue.jsonl"
QLOCK = threading.Lock()
DEFAULT_POLICY = {"file_monitoring": True, "process_monitoring": True, "network_monitoring": True, "auto_quarantine": None}
POLICY = dict(DEFAULT_POLICY)  # auto_quarantine None = ikut setting backend
JOBS = queue.PriorityQueue(); _seq = itertools.count()  # prioritas 0 = file, 1 = network

def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat()

def api(method, path, body=None):
    global TOKEN
    for _ in range(2):
        if not TOKEN:
            r = requests.post(BASE + "/api/agent/register", json={"endpoint_id": ENDPOINT, "hostname": socket.gethostname(),
                              "os_name": platform.system(), "agent_version": "1.2.0", "enrollment_token": ENROLL}, timeout=15)
            r.raise_for_status(); TOKEN = r.json()["agent_token"]
        r = requests.request(method, BASE + path, json=body, headers={"Authorization": "Bearer " + TOKEN}, timeout=90)
        if r.status_code != 401: break
        TOKEN = None
    r.raise_for_status(); return r.json()

def event(kind, payload):
    item = {"event_id": str(uuid.uuid4()), "endpoint_id": ENDPOINT, "event_type": kind, "timestamp": now(), "payload": payload}
    try:
        api("POST", "/api/agent/events", item)
    except requests.RequestException:
        with QLOCK, Q.open("a", encoding="utf-8") as f: f.write(json.dumps(item) + "\n")

def flush():
    with QLOCK:
        lines = [l for l in Q.read_text(encoding="utf-8").splitlines() if l.strip()] if Q.exists() else []
        if not lines: return
        sent = 0
        try:
            for line in lines[:200]:
                api("POST", "/api/agent/events", json.loads(line)); sent += 1
        finally:
            Q.write_text("".join(l + "\n" for l in lines[sent:]), encoding="utf-8")

def fetch_policy():
    allp = api("GET", "/api/agent/config")["policies"]
    on = [p["definition"] for p in allp if p["enabled"] and isinstance(p["definition"], dict)]
    new = {k: any(bool(d.get(k)) for d in on) for k in DEFAULT_POLICY} if allp else dict(DEFAULT_POLICY)
    if new != POLICY:
        POLICY.update(new); print("[policy]", POLICY)

def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()

def allowed(p):
    """Aksi hanya untuk file biasa di dalam WATCH_PATHS, di luar folder agent/quarantine."""
    if p.is_symlink() or not p.is_file(): return False
    r = p.resolve()
    if r.is_relative_to(AGENT_DIR) or r.is_relative_to(QUAR.resolve()): return False
    return wanted(r) and any(r.is_relative_to(w) for w in WATCH)

def respond(action, path, expected):
    p = pathlib.Path(path)
    if not allowed(p): return False, f"ditolak: di luar folder pantauan atau bukan file: {p}"
    try:
        if sha256(p) != expected.lower(): return False, f"ditolak: isi file sudah berubah: {p}"
        QUAR.mkdir(parents=True, exist_ok=True)
        qid = uuid.uuid4().hex[:12]
        dest = QUAR / (qid + ".quar")
        shutil.move(str(p), dest)
        if sha256(dest) != expected.lower():
            if not p.exists(): shutil.move(str(dest), p)
            return False, f"verifikasi hash setelah dipindah gagal: {p}"
        (QUAR / (qid + ".json")).write_text(json.dumps({"path": str(p.resolve()), "sha256": expected, "at": now()}))
        return True, f"dikarantina (id {qid}): {p}\nPulihkan: python agent.py restore {qid}"
    except OSError as e:
        return False, f"{type(e).__name__}: {p} (file mungkin sedang dipakai / akses ditolak)"

HOSTS = pathlib.Path(os.getenv("SystemRoot", r"C:\Windows")) / "System32/drivers/etc/hosts"
NEVER = ("virustotal.com", "hybrid-analysis.com", "abuseipdb.com", "abuse.ch", "telegram.org")

def net_block(kind, value, block=True):
    """Butuh PowerShell/terminal Run as administrator."""
    try:
        if kind == "ip":
            if not ipaddress.ip_address(value).is_global: return False, "ditolak: IP lokal"
            rule = ["name=PersonalEDR-" + value]
            args = ["add", "rule", *rule, "dir=out", "action=block", "remoteip=" + value] if block else ["delete", "rule", *rule]
            ok = subprocess.run(["netsh", "advfirewall", "firewall", *args], capture_output=True).returncode == 0
            return ok or not block, f"{'blokir' if block else 'allow'} IP {value}" + ("" if ok or not block else " gagal (jalankan sebagai admin)")
        host = (value.split("//", 1)[-1].split("/")[0].split("@")[-1].split(":")[0] if kind == "url" else value).lower()
        if not re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", host) or any(host == n or host.endswith("." + n) for n in NEVER):
            return False, "ditolak: " + host
        bare = host.removeprefix("www.")
        names = {host, bare, "www." + bare}  # tanpa dan dengan www
        lines = [f"{ip} {n} # PersonalEDR" for n in sorted(names) for ip in ("0.0.0.0", "::")]
        kept = [l for l in HOSTS.read_text(encoding="utf-8", errors="surrogateescape").splitlines() if l not in lines]
        HOSTS.write_text("\n".join(kept + (lines if block else [])) + "\n", encoding="utf-8", errors="surrogateescape")
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True)
        return True, f"{'blokir' if block else 'allow'} {', '.join(sorted(names))}" + (" (tutup lalu buka lagi browser)" if block else "")
    except (OSError, ValueError) as e:
        return False, f"{type(e).__name__}: {value} (jalankan agent sebagai admin)"

def delete(qid):
    meta = json.loads((QUAR / (qid + ".json")).read_text())
    if input(f"Hapus PERMANEN {meta['path']}? ketik ya: ").strip().lower() != "ya": return print("Batal")
    (QUAR / (qid + ".quar")).unlink(); (QUAR / (qid + ".json")).unlink()
    print("Dihapus permanen")

def restore(qid):
    meta = json.loads((QUAR / (qid + ".json")).read_text())
    dest = pathlib.Path(meta["path"])
    if dest.exists(): sys.exit("Tujuan sudah ada: " + str(dest))
    try: api("POST", "/api/agent/allow", {"value": meta["sha256"]})  # whitelist dulu, supaya tidak dikarantina lagi
    except requests.RequestException: print("Backend mati. Tambahkan manual ke Whitelist:", meta["sha256"])
    shutil.move(str(QUAR / (qid + ".quar")), dest); (QUAR / (qid + ".json")).unlink()
    print("Dipulihkan:", dest)

def submit(kind, value, ctx=None, tries=0):
    JOBS.put((0 if kind in ("hash", "file") else 1, next(_seq), (kind, value, ctx or {}, tries)))

def later(kind, value, ctx, tries):
    if tries < 10:
        t = threading.Timer(min(65 * 2 ** tries, 3600), submit, (kind, value, ctx, tries + 1))  # jeda makin lama; t.daemon = True; t.start()

def load_yara():
    """Rule di Agent/rules/*.yar. File rule yang rusak dilewati, yang lain tetap dipakai."""
    try: import yara
    except ImportError:
        print("[yara] yara-python belum terpasang, dilewati"); return []
    loaded = []
    for f in sorted((AGENT_DIR / "rules").glob("*.yar*")):
        try: loaded.append(yara.compile(filepath=str(f)))
        except yara.Error as e: print("[yara] rule rusak", f.name, e)
    print(f"[yara] {len(loaded)} file rule dimuat", flush=True)
    return loaded

YARA = None

def yara_scan(p, digest):
    """Hasil YARA hanya jadi alert, tidak pernah mengarantina."""
    global YARA
    if YARA is None: YARA = load_yara()
    try:
        if not YARA or p.stat().st_size > 20 * 2**20: return []
        data = p.read_bytes()
        names = [m.rule for rules in YARA for m in rules.match(data=data, timeout=20)]
    except Exception as e:  # file terkunci / timeout
        print("[yara]", type(e).__name__, p); return []
    if names:
        print(f"[YARA] {', '.join(names)} | {p}", flush=True)
        event("YARA_MATCH", {"path": str(p), "sha256": digest, "command_line": f"yara:{','.join(names)} | {p}"})
    return names

def inspect_file(path, tries, kind="FILE_CREATED"):
    p = pathlib.Path(path)
    if not POLICY["file_monitoring"]: return
    if p.suffix.lower() in PARTIAL or not allowed(p): return
    try:
        a = p.stat().st_size; time.sleep(2)
        if p.stat().st_size != a:
            return later("file", path, {"event": kind}, tries)
        digest = sha256(p)
    except OSError:
        return later("file", path, {"event": kind}, tries)
    ctx = {"path": str(p), "sha256": digest, "file_name": p.name, "size": a}
    event(kind, ctx)
    yara_scan(p, digest)
    if a: submit("hash", digest, ctx)  # file kosong cukup untuk rule
    try:  # Windows menyimpan URL asal download di alternate data stream
        for line in open(str(p) + ":Zone.Identifier", encoding="utf-8", errors="ignore"):
            k, _, url = line.strip().partition("=")
            if k in ("HostUrl", "ReferrerUrl") and url.startswith("http"): submit("url", url, {"path": str(p)})
    except OSError:
        pass

def handle(kind, value, ctx):
    """Cek satu IOC lalu jalankan aksinya. False = verdict belum lengkap."""
    label = ctx.get("path") if kind == "hash" else value
    print(f"{time.strftime('%H:%M:%S')} [SCAN] {kind}: {label}", flush=True)
    v = api("POST", "/api/agent/intel", {"type": kind, "value": value, "context": ctx})
    act = v["action"]
    if act == "DELETE": act = "QUARANTINE"  # hapus hanya manual
    if act in ("QUARANTINE", "DELETE", "BLOCK") and v.get("detection_id"):
        if POLICY["auto_quarantine"] is False: ok, detail = False, "dilewati: auto_quarantine di policy OFF"
        elif act == "BLOCK": ok, detail = net_block(kind, v["value"])
        else: ok, detail = respond(act, ctx["path"], ctx["sha256"])
        api("POST", "/api/agent/intel/outcome", {"detection_id": v["detection_id"], "action": act, "success": ok, "detail": detail})
    done = v["complete"] or act != "ALLOW"
    event("TI_SCAN", {"time": now(), "kind": kind, "target": str(label), "result": act if done else "BELUM LENGKAP", "score": v["score"]})
    print(f"{time.strftime('%H:%M:%S')} [HASIL] {act if done else 'BELUM LENGKAP'} | skor {v['score']} | {label}", flush=True)
    return done

def worker():
    while True:
        kind, value, ctx, tries = JOBS.get()[2]
        try:
            if kind == "file": inspect_file(value, tries, ctx.get("event", "FILE_CREATED"))
            elif not handle(kind, value, ctx): later(kind, value, ctx, tries)
        except Exception as e:
            print("[worker]", type(e).__name__, e); later(kind, value, ctx, tries)

def walk(root):
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS and pathlib.Path(base, d) != AGENT_DIR.parent]
        for f in files: yield pathlib.Path(base, f)

BACKLOG = queue.Queue()  # drive / folder yang menunggu di-scan penuh
USB_Q = queue.Queue()    # antrean sendiri supaya USB tidak menunggu full scan
USB, usb_watches, known_drives = set(), {}, None

def drives():
    return {pathlib.Path(d.mountpoint): d.opts for d in psutil.disk_partitions() if d.fstype and "cdrom" not in d.opts}

def usb_guard(obs):
    """USB = drive removable, atau drive apa pun yang dicolok setelah agent jalan."""
    global known_drives
    now_ = drives()
    if known_drives is None: known_drives = {d for d, o in now_.items() if "removable" not in o}
    for d in set(now_) - known_drives - USB:
        USB.add(d)
        event("USB_CONNECTED", {"path": str(d), "command_line": f"usb-connected {d}"})
        if not ALL_DRIVES and d not in WATCH:
            try: usb_watches[d] = obs.schedule(Watcher(), str(d), recursive=True)
            except OSError as e:
                print("[usb]", d, e); continue
            WATCH.append(d); USB_Q.put(d)
    for d in USB - set(now_):
        USB.discard(d)
        if d in usb_watches:
            try: obs.unschedule(usb_watches.pop(d))
            except (OSError, KeyError): pass
            WATCH.remove(d)


def backlog(q=BACKLOG):
    seen = set(SEEN_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()) if SEEN_FILE.exists() else set()
    while True:
        root = q.get(); count = 0
        print("[FULL SCAN] mulai:", root, flush=True)
        for p in walk(root):
            try:
                st = p.stat()
                key = f"{p}|{st.st_size}|{st.st_mtime_ns}"
                if key in seen or not 0 < st.st_size < 500 * 2**20 or getattr(st, "st_file_attributes", 0) & 0x401000: continue
                if p.suffix.lower() in PARTIAL or not POLICY["file_monitoring"] or not allowed(p): continue
                digest = sha256(p)
            except OSError:
                continue
            yara_scan(p, digest)
            while True:
                try:
                    if handle("hash", digest, {"path": str(p), "sha256": digest, "file_name": p.name}): break
                except Exception as e:
                    print("[FULL SCAN]", type(e).__name__, e)
                time.sleep(600)  # kuota habis / backend mati: tunggu, jangan dilewati
            seen.add(key); count += 1
            with SEEN_FILE.open("a", encoding="utf-8", errors="ignore") as f: f.write(key + "\n")
            time.sleep(20)  # sisakan kuota untuk file baru
        print("[FULL SCAN] selesai:", root, flush=True)
        if root in USB: event("USB_SCAN_DONE", {"path": str(root), "command_line": f"usb-scan-done {root}: {count} file dicek"})

def sync_drives(obs, watches):
    """Mode ALL: pasang pantauan di drive baru, lepas drive yang dicabut."""
    now_ = {pathlib.Path(d.mountpoint) for d in psutil.disk_partitions() if d.fstype and "cdrom" not in d.opts}
    for d in now_ - set(watches):
        try: watches[d] = obs.schedule(Watcher(), str(d), recursive=True)
        except OSError as e:
            print("[drive]", d, e); continue
        WATCH.append(d); (USB_Q if d in USB else BACKLOG).put(d); print("[drive] dipantau:", d)
    for d in set(watches) - now_:
        try: obs.unschedule(watches.pop(d))
        except (OSError, KeyError): pass
        WATCH.remove(d); print("[drive] dicabut:", d)

class Watcher(FileSystemEventHandler):
    recent = {}
    def push(self, path, kind):
        if wanted(path) and time.time() - self.recent.get(path, 0) > 5:
            self.recent[path] = time.time(); submit("file", path, {"event": kind})
    def on_created(self, e):
        if not e.is_directory: self.push(e.src_path, "FILE_CREATED")
    def on_modified(self, e):
        if not e.is_directory: self.push(e.src_path, "FILE_MODIFIED")
    def on_moved(self, e):
        if not e.is_directory: self.push(e.dest_path, "FILE_RENAMED")
    def on_deleted(self, e):
        if not e.is_directory and POLICY["file_monitoring"] and wanted(e.src_path): event("FILE_DELETED", {"path": e.src_path})

seen_ip, seen_dns, seen_pid = set(), set(), set()

def poll_network():
    for c in psutil.net_connections(kind="tcp"):
        if not c.raddr or c.raddr.ip in seen_ip: continue
        ip = c.raddr.ip; seen_ip.add(ip)
        if not ipaddress.ip_address(ip).is_global: continue
        try: name = psutil.Process(c.pid).name()
        except (psutil.Error, ValueError): name = ""
        event("NETWORK_CONNECTION", {"pid": c.pid, "process_name": name, "local": str(c.laddr), "remote": f"{ip}:{c.raddr.port}", "state": c.status, "protocol": "TCP"})
        submit("ip", ip, {"process_name": name})

def poll_dns():
    if platform.system() != "Windows": return
    out = subprocess.run(["powershell", "-NoProfile", "-Command", "Get-DnsClientCache | Select-Object -ExpandProperty Entry"],
                         capture_output=True, text=True, timeout=30).stdout
    for d in {l.strip().lower() for l in out.splitlines() if "." in l} - seen_dns:
        seen_dns.add(d); submit("domain", d)

START = time.time()
last_visit = {}

def history_files():
    local, roaming = pathlib.Path(os.getenv("LOCALAPPDATA", "")), pathlib.Path(os.getenv("APPDATA", ""))
    for base in ("Google/Chrome", "Microsoft/Edge", "BraveSoftware/Brave-Browser"):
        for f in (local / base / "User Data").glob("*/History"):
            yield f, "SELECT url, last_visit_time FROM urls WHERE last_visit_time > ?", 11644473600
    for f in (roaming / "Mozilla/Firefox/Profiles").glob("*/places.sqlite"):
        yield f, "SELECT url, last_visit_date FROM moz_places WHERE last_visit_date > ?", 0

def poll_history():
    """Domain yang dibuka di browser sejak agent jalan (history lama tidak dibaca)."""
    for f, sql, epoch in history_files():
        since = last_visit.get(f, int((START + epoch) * 1_000_000))
        with tempfile.TemporaryDirectory() as tmp:  # database asli dikunci browser, jadi dibaca dari salinan
            copy = pathlib.Path(tmp) / "h.db"
            try:
                for suffix in ("", "-wal"):
                    src = pathlib.Path(str(f) + suffix)
                    if src.exists(): shutil.copy2(src, str(copy) + suffix)
                c = sqlite3.connect(copy)
                try: rows = c.execute(sql, (since,)).fetchall()
                finally: c.close()
            except (OSError, sqlite3.Error):
                continue
        for url, ts in rows:
            last_visit[f] = max(ts, last_visit.get(f, since))
            u = urlparse(url)
            host = (u.hostname or "").lower()
            if u.scheme in ("http", "https") and "." in host and host not in seen_dns:
                seen_dns.add(host)
                try: ipaddress.ip_address(host); submit("ip", host)
                except ValueError: submit("domain", host, {"process_name": "browser"})

def report_quarantine():
    items = []
    for m in QUAR.glob("*.json"):
        meta = json.loads(m.read_text())
        items.append({"id": m.stem, "path": meta["path"], "sha256": meta["sha256"], "at": meta["at"]})
    api("POST", "/api/agent/quarantine", {"items": items})

exe_hash = {}

def poll_processes():
    for p in psutil.process_iter(["pid", "name", "exe", "ppid", "create_time", "username", "cmdline"]):
        i = p.info
        key = (i["pid"], i["create_time"])
        if key in seen_pid: continue
        seen_pid.add(key)
        parent_name = parent_path = digest = None
        try:
            parent = psutil.Process(i["ppid"])
            parent_name = parent.name(); parent_path = parent.exe()
        except (psutil.Error, ValueError): pass
        if i["exe"]:
            try: digest = exe_hash.get(i["exe"]) or exe_hash.setdefault(i["exe"], sha256(i["exe"]))
            except OSError: pass
        for d in USB:
            if i["exe"] and pathlib.Path(i["exe"]).is_relative_to(d):
                event("USB_EXEC", {"path": i["exe"], "process_name": i["name"], "parent_name": parent_name, "sha256": digest,
                                   "command_line": " ".join(i["cmdline"] or [])[:500]})
        event("PROCESS_INVENTORY", {"pid": i["pid"], "process_name": i["name"], "image_path": i["exe"], "path": i["exe"], "sha256": digest,
                                    "parent_pid": i["ppid"], "parent_name": parent_name, "parent_path": parent_path, "user": i["username"],
                                    "command_line": " ".join(i["cmdline"] or [])[:2000], "start_time": i["create_time"]})

SYSMON = "Microsoft-Windows-Sysmon/Operational"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

def wevtutil(*args):
    r = subprocess.run(["wevtutil", "qe", SYSMON, "/f:xml", *args], capture_output=True, timeout=30,
                       encoding="oem" if os.name == "nt" else "utf-8", errors="replace", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode: raise OSError("wevtutil gagal (Sysmon belum aktif / bukan admin)")
    return re.findall(r"<Event[ >].*?</Event>", r.stdout, re.S)

def record_id(xml): return int(re.search(r"<EventRecordID>(\d+)<", xml)[1])

def parse_process(xml):
    try: d = {x.get("Name"): x.text or "" for x in ET.fromstring(xml).iter(NS + "Data")}
    except ET.ParseError: return None
    image, parent = d.get("Image", ""), d.get("ParentImage", "")
    base = lambda p: p.replace("/", "\\").rsplit("\\", 1)[-1]
    return {"pid": int(d.get("ProcessId") or 0), "process_name": base(image), "image_path": image, "path": image,
            "command_line": d.get("CommandLine", "")[:2000], "user": d.get("User"), "guid": d.get("ProcessGuid"),
            "sha256": d.get("Hashes", "").partition("SHA256=")[2].split(",")[0].lower() or None,
            "parent_pid": int(d.get("ParentProcessId") or 0), "parent_name": base(parent), "parent_path": parent,
            "parent_guid": d.get("ParentProcessGuid"), "source": "sysmon",
            "parent_command_line": d.get("ParentCommandLine", "")[:2000], "original_name": d.get("OriginalFileName")}

def poll_sysmon(last):
    for xml in wevtutil(f"/q:*[System[(EventID=1) and (EventRecordID>{last})]]", "/c:200"):
        last = max(last, record_id(xml))
        p = parse_process(xml)
        if not p or p["parent_pid"] == os.getpid(): continue  # abaikan perintah yang dijalankan agent sendiri
        if any(pathlib.Path(p["image_path"]).is_relative_to(d) for d in list(USB)): event("USB_EXEC", p)
        event("PROCESS_CREATE", p)
    return last

def process_loop():
    try:
        newest = wevtutil("/rd:true", "/c:1")
        last = record_id(newest[0]) if newest else 0
        print("[process] pakai Sysmon", flush=True)
        while True:
            try:
                if POLICY["process_monitoring"]: last = poll_sysmon(last)
            except Exception as e: print("[sysmon]", type(e).__name__, e)
            time.sleep(2)
    except (OSError, subprocess.SubprocessError) as e:
        print("[process] Sysmon tidak tersedia, pakai cek berkala:", e, flush=True)
    poll_loop()

def poll_loop():
    while True:
        try:
            if POLICY["process_monitoring"]: poll_processes()
        except Exception as e: print("[process]", type(e).__name__, e)
        time.sleep(2)

procs_seen = {}

def poll_metrics():
    """CPU/RAM laptop dan bagian yang dipakai proses EDR."""
    ram = cpu = 0
    for p in psutil.process_iter(["pid", "cmdline"]):
        line = " ".join(p.info["cmdline"] or [])
        if not any(k in line for k in ("agent.py", "uvicorn app.main", "controller.py", "vite")): continue
        try:
            proc = procs_seen.setdefault(p.pid, p)  # objek yang sama supaya cpu_percent punya pembanding
            ram += proc.memory_info().rss; cpu += proc.cpu_percent()
        except psutil.Error: pass
    api("POST", "/api/agent/metrics", {"cpu": psutil.cpu_percent(), "ram": psutil.virtual_memory().percent,
                                       "edr_cpu": round(cpu / psutil.cpu_count(), 1), "edr_ram_mb": round(ram / 2**20)})

PROTECTED = {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
             "svchost.exe", "explorer.exe", "dwm.exe", "fontdrvhost.exe", "sysmon.exe", "sysmon64.exe", "msmpeng.exe"}

def kill_process(target):
    """Matikan proses dari alert beserta anaknya, hanya kalau masih proses yang sama."""
    t = json.loads(target)
    try:
        p = psutil.Process(int(t["pid"]))
        if os.path.normcase(p.exe()) != os.path.normcase(t["image"]) or p.create_time() > t["before"]:
            return False, "ditolak: PID sudah dipakai proses lain (proses lama sudah selesai)"
        victims = p.children(recursive=True) + [p]
        for v in victims:
            own = v.pid == os.getpid() or any(k in " ".join(v.cmdline()) for k in ("agent.py", "controller.py", "uvicorn app.main"))
            if v.name().lower() in PROTECTED or own: return False, f"ditolak: {v.name()} dilindungi"
        names = [f"{v.name()} ({v.pid})" for v in victims]
        for v in victims:
            try: v.kill()
            except psutil.NoSuchProcess: pass
        _, alive = psutil.wait_procs(victims, timeout=5)
        return (not alive), "dimatikan: " + ", ".join(names)
    except psutil.NoSuchProcess:
        return False, "proses sudah selesai sendiri"
    except (psutil.AccessDenied, KeyError, ValueError) as e:
        return False, type(e).__name__

def poll_actions():
    for pending in api("GET", "/api/agent/actions")["actions"]:
        claim = api("POST", f"/api/agent/actions/{pending['action_id']}/claim")
        if not claim["claimed"]: continue
        a = claim["action"]
        detection = a["action_id"]
        if a["action_type"] == "KILL":
            ok, detail = kill_process(a["target"]); detection = json.loads(a["target"])["detection_id"]
        elif a["action_type"] == "RESTORE":
            try:
                restore(pathlib.Path(a["target"]).name); ok, detail = True, "dipulihkan: " + a["target"]
            except (SystemExit, OSError) as e:
                ok, detail = False, str(e)
        elif a["action_type"] in ("BLOCK", "ALLOW"):
            ok, detail = net_block(*a["target"].split(":", 1), block=a["action_type"] == "BLOCK")
        elif a["action_type"] != "QUARANTINE_FILE": ok, detail = False, "aksi tidak dikenal"
        else: ok, detail = respond("QUARANTINE", a["target"], a["expected_sha256"])
        api("POST", "/api/agent/intel/outcome", {"detection_id": detection, "action": a["action_type"].replace("_FILE", ""), "success": ok, "detail": detail})
        api("POST", f"/api/agent/actions/{a['action_id']}/result", {"status": "SUCCEEDED" if ok else "FAILED", "result": {"detail": detail}})

def run(scan=False):
    if not (WATCH or ALL_DRIVES): sys.exit("WATCH_PATHS kosong / folder tidak ada. Cek Agent/.env")
    try: fetch_policy()
    except Exception as e: print("[policy]", e)
    obs = Observer(); watches = {}
    usb_guard(obs)
    if ALL_DRIVES: sync_drives(obs, watches)
    else:
        for w in WATCH:
            obs.schedule(Watcher(), str(w), recursive=True); BACKLOG.put(w)
    if scan: SEEN_FILE.unlink(missing_ok=True)  # "scan" = ulang dari awal
    threading.Thread(target=worker, daemon=True).start()
    threading.Thread(target=backlog, daemon=True).start()
    threading.Thread(target=backlog, args=(USB_Q,), daemon=True).start()
    threading.Thread(target=process_loop, daemon=True).start()
    event("AGENT_HEALTH", {"status": "STARTED", "hostname": socket.gethostname()})
    obs.start(); print("Spectra (agent AegisX) jalan, memantau:", *WATCH)
    tick = 0
    while True:
        jobs = [fetch_policy] if tick % 6 == 0 else []
        jobs += [poll_metrics, flush, poll_actions, report_quarantine, lambda: api("POST", "/api/agent/heartbeat")]
        if POLICY["network_monitoring"]: jobs += [poll_network, poll_history] + ([poll_dns] if tick % 6 == 0 else [])
        jobs.append(lambda: usb_guard(obs))
        if ALL_DRIVES: jobs.append(lambda: sync_drives(obs, watches))
        for job in jobs:
            try: job()
            except Exception as e: print("[poll]", type(e).__name__, e)
        tick += 1; time.sleep(10)

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "restore" and sys.argv[2] == "all":
        for m in list(QUAR.glob("*.json")):
            try: restore(m.stem)
            except (SystemExit, OSError) as e: print("Lewati", m.stem, e)
    elif cmd == "restore": restore(pathlib.Path(sys.argv[2]).name)
    elif cmd == "yara":  # scan folder dengan YARA saja: lokal, tanpa kuota threat intel
        total = hits = 0
        for f in walk(pathlib.Path(sys.argv[2])):
            if f.is_relative_to(AGENT_DIR) or not f.is_file(): continue
            try: digest = sha256(f)
            except OSError: continue
            total += 1; hits += bool(yara_scan(f, digest))
        print(f"Selesai: {total} file, {hits} cocok")
    elif cmd == "delete": delete(pathlib.Path(sys.argv[2]).name)
    elif cmd == "list":
        for m in QUAR.glob("*.json"): print(m.stem, json.loads(m.read_text())["path"])
    else: run(scan=cmd == "scan")
