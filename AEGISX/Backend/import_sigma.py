"""python import_sigma.py <folder> [--all]   Default hanya level medium ke atas."""
import os, sys, json, pathlib, hashlib
import yaml
folder = pathlib.Path(sys.argv[1]).resolve()
os.chdir(pathlib.Path(__file__).resolve().parent)
from dotenv import load_dotenv
load_dotenv(".env")
from app.db import db
from app import sigma, behavior

added = skipped = 0
levels = {"low", "medium", "high", "critical"} if "--all" in sys.argv else {"medium", "high", "critical"}
for f in sorted(folder.rglob("*.yml")):
    try:
        r = yaml.safe_load(f.read_text(encoding="utf-8"))
        source = r["logsource"]
        if source.get("product") != "windows" or source.get("category") != "process_creation" or r.get("level") not in levels:
            raise ValueError("di luar cakupan")
        sigma.matches(r["detection"], {})  # tolak sekarang kalau ada sintaks yang belum didukung
    except Exception:
        skipped += 1; continue
    data = {"name": str(r["title"])[:100], "policy": "Sigma", "severity": r["level"].upper(), "event_type": "PROCESS",
            "conditions": {}, "sigma": r["detection"], "enabled": True}
    rid = "sig" + hashlib.sha1(str(r.get("id") or r["title"]).encode()).hexdigest()[:10]
    with db() as c:
        behavior.table(c)
        added += c.execute("INSERT OR IGNORE INTO behavior_rules VALUES(?,?)", (rid, json.dumps(data, default=str))).rowcount
print(f"{added} rule ditambahkan, {skipped} dilewati")
