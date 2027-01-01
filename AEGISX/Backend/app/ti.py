"""Lookup ke beberapa Threat Intel, bandingkan verdict, tentukan aksi. Hanya lookup: file tidak pernah di-upload."""
import os, json, time, base64, threading, ipaddress, pathlib, collections
from urllib.parse import urlparse
import requests
from .db import db
from . import store

ROOT = pathlib.Path(__file__).resolve().parent.parent
_vt_calls, _vt_lock = collections.deque(), threading.Lock()
_cooldown = {}  # sumber -> jangan dipanggil sebelum waktu ini

def env_num(k, d): return int(os.getenv(k, d))

def _listed(name, value):
    return value.lower() in {x.lower() for x in store.items(name)}

def _json(r):
    r.raise_for_status(); return r.json()

def virustotal(kind, v, key):
    with _vt_lock:  # kuota public API: 4 request/menit
        now = time.time()
        while _vt_calls and now - _vt_calls[0] > 60: _vt_calls.popleft()
        if len(_vt_calls) >= env_num("VT_PER_MINUTE", 4): raise RuntimeError("rate_limited")
        _vt_calls.append(now)
    path = {"hash": "files/" + v, "ip": "ip_addresses/" + v, "domain": "domains/" + v,
            "url": "urls/" + base64.urlsafe_b64encode(v.encode()).decode().rstrip("=")}[kind]
    r = requests.get("https://www.virustotal.com/api/v3/" + path, headers={"x-apikey": key}, timeout=15)
    if r.status_code == 404: return 0, "belum pernah dilihat"
    if r.status_code == 400: return 0, "input tidak bisa dicek VirusTotal"  # jangan diulang terus
    s = _json(r)["data"]["attributes"]["last_analysis_stats"]
    m, sus = s.get("malicious", 0), s.get("suspicious", 0)
    total = sum(s.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless")) or 1
    if kind == "hash": score = round(m * 100 / total)          # persen engine
    elif kind in ("domain", "url"): score = m                  # jumlah engine
    else: score = 95 if m >= 10 else 80 if m >= 5 else 55 if m >= 2 else 30 if m else 0
    return score, f"{m}/{total} engine malicious, {sus} suspicious"

def geo_table(c):
    if not c.execute("SELECT 1 FROM sqlite_master WHERE name='ti_geo'").fetchone():
        c.execute("CREATE TABLE ti_geo(ip TEXT PRIMARY KEY, country TEXT, score INTEGER, seen TEXT DEFAULT CURRENT_TIMESTAMP)")
        if c.execute("SELECT 1 FROM sqlite_master WHERE name='ti_cache3'").fetchone():  # sekali saja: IP lama dicek ulang biar dapat negaranya
            c.execute("DELETE FROM ti_cache3 WHERE k LIKE 'AbuseIPDB:%'")

def save_geo(ip, country, score):
    if not country: return
    with db() as c:
        geo_table(c)
        c.execute("INSERT OR REPLACE INTO ti_geo(ip,country,score) VALUES(?,?,?)", (ip, country, score))

def abuseipdb(kind, v, key):
    d = _json(requests.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": v, "maxAgeInDays": 90},
                           headers={"Key": key, "Accept": "application/json"}, timeout=15))["data"]
    save_geo(v, d.get("countryCode"), 0 if d.get("isWhitelisted") else d["abuseConfidenceScore"])
    if d.get("isWhitelisted"): return 0, "whitelisted"
    return d["abuseConfidenceScore"], f"confidence {d['abuseConfidenceScore']}%, {d['totalReports']} report"

def urlhaus(kind, v, key):
    ep, field = ("url", "url") if kind == "url" else ("host", "host")
    d = _json(requests.post(f"https://urlhaus-api.abuse.ch/v1/{ep}/", data={field: v}, headers={"Auth-Key": key}, timeout=15))
    st = d.get("query_status")
    if st == "no_results": return 0, "tidak ada"
    if st != "ok": raise RuntimeError(st)
    if kind == "url":
        return (95 if d.get("url_status") == "online" else 75), "url " + str(d.get("url_status"))
    online = any(u.get("url_status") == "online" for u in d.get("urls", []))
    return (80 if online else 50), "host pernah sebar malware" + (" (aktif)" if online else "")

def threatfox(kind, v, key):
    d = _json(requests.post("https://threatfox-api.abuse.ch/api/v1/", headers={"Auth-Key": key}, timeout=15,
                            json={"query": "search_ioc", "search_term": v, "exact_match": kind != "ip"}))
    st = d.get("query_status")
    if st == "no_result": return 0, "tidak ada"
    if st != "ok": raise RuntimeError(st)
    hits = [x for x in d["data"] if x["ioc"] == v or (kind == "ip" and x["ioc"].startswith(v + ":"))]
    if not hits: return 0, "tidak ada"
    best = max(hits, key=lambda x: int(x.get("confidence_level") or 0))
    return int(best.get("confidence_level") or 0), str(best.get("malware_printable"))

def malwarebazaar(kind, v, key):
    d = _json(requests.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": v},
                            headers={"Auth-Key": key}, timeout=15))
    st = d.get("query_status")
    if st == "hash_not_found": return 0, "tidak ada"
    if st != "ok": raise RuntimeError(st)
    return 95, "sample dikenal: " + str(d["data"][0].get("signature"))

def hybridanalysis(kind, v, key):
    r = requests.get("https://hybrid-analysis.com/api/v2/overview/" + v,
                     headers={"api-key": key, "User-Agent": "Falcon Sandbox"}, timeout=15)
    if r.status_code == 404: return 0, "belum pernah dianalisis"
    d = _json(r)
    verdict, ts = d.get("verdict"), d.get("threat_score") or 0
    score = (ts or 100) if verdict == "malicious" else ts if verdict == "suspicious" else 0
    return score, f"{verdict}, threat score {ts}"

def shodan(kind, v, key):
    if key == "-":  # tanpa API key: InternetDB gratis (non-komersial)
        r = requests.get(f"https://internetdb.shodan.io/{v}", timeout=15)
    else:
        r = requests.get(f"https://api.shodan.io/shodan/host/{v}", params={"key": key, "minify": "true"}, timeout=15)
    if r.status_code == 404: return 0, "tidak ada data"
    d = _json(r); tags = d.get("tags") or []
    bad = {"malware", "c2", "compromised"} & set(tags)
    return (75 if bad else 0), f"port {(d.get('ports') or [])[:8]}, tag {tags[:5]}, CVE {len(d.get('vulns') or [])}"

def urlscan(kind, v, key):
    field = "page.domain" if kind == "domain" else "page.url"
    h = {"api-key": key}
    safe = v.replace("\\", "").replace('"', "")
    found = _json(requests.get("https://urlscan.io/api/v1/search/", params={"q": f'{field}:"{safe}"', "size": 1}, headers=h, timeout=15)).get("results", [])
    if not found: return 0, "belum pernah di-scan"  # hanya mencari, tidak pernah submit
    d = _json(requests.get(f"https://urlscan.io/api/v1/result/{found[0]['_id']}/", headers=h, timeout=20))
    o = d.get("verdicts", {}).get("overall", {})
    return (80 if o.get("malicious") else 0), f"malicious={o.get('malicious')}, skor {o.get('score')}"

OPTIONAL = {"Shodan", "urlscan"}  # kalau gagal, verdict tetap dianggap lengkap

SOURCES = [("VirusTotal", virustotal, "VT_API_KEY", {"hash", "domain", "url"}),
           ("AbuseIPDB", abuseipdb, "ABUSEIPDB_API_KEY", {"ip"}),
           ("URLhaus", urlhaus, "ABUSECH_AUTH_KEY", {"url", "domain"}),
           ("ThreatFox", threatfox, "ABUSECH_AUTH_KEY", {"hash", "url", "domain"}),
           ("MalwareBazaar", malwarebazaar, "ABUSECH_AUTH_KEY", {"hash"}),
           ("HybridAnalysis", hybridanalysis, "HYBRID_API_KEY", {"hash"}),
           ("Shodan", shodan, "SHODAN_API_KEY", {"ip"}),
           ("urlscan", urlscan, "URLSCAN_API_KEY", {"domain", "url"})]

DEFAULTS = {"ip_alert": 41, "ip_review": 71, "web_alert": 2, "web_block": 10, "file_quarantine": 5, "file_delete": 31}

def settings():
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS ti_settings(k TEXT PRIMARY KEY, v INTEGER)")
        return {**DEFAULTS, **{r["k"]: r["v"] for r in c.execute("SELECT * FROM ti_settings")}}

def decide(kind, results, cfg):
    got = {r["source"]: r["score"] for r in results if r["score"] is not None}
    if "Blocklist lokal" in got: return 100, {"hash": "QUARANTINE", "ip": "REVIEW"}.get(kind, "BLOCK")
    if kind == "hash":  # aturan menentukan aksi; skor (VT 70% + Hybrid 30%) hanya informasi
        score = int(got.get("VirusTotal", 0) * 0.7 + got.get("HybridAnalysis", 0) * 0.3 + 0.5)
        engines = next((int(r["detail"].split("/")[0]) for r in results
                        if r["source"] == "VirusTotal" and r["score"] is not None and "/" in r.get("detail", "")), 0)
        if got.get("MalwareBazaar", 0) > 0 or engines >= cfg["file_quarantine"]:
            return max(score, got.get("MalwareBazaar", 0)), "QUARANTINE"      # Malicious
        if "VirusTotal" not in got: return score, "ALLOW"                      # belum lengkap, dicoba lagi
        if engines or got.get("HybridAnalysis", 0) > 0 or got.get("ThreatFox", 0) > 0:
            return score, "ALERT"                                              # Suspicious
        return score, "ALLOW"
    if kind == "ip":
        score = max(got.values(), default=0)
        return score, "REVIEW" if score >= cfg["ip_review"] else "ALERT" if score >= cfg["ip_alert"] else "ALLOW"
    score = got.get("VirusTotal", 0)
    if score >= cfg["web_block"]: return score, "BLOCK"
    others = max((v for k, v in got.items() if k != "VirusTotal"), default=0)
    return score, "ALERT" if score >= cfg["web_alert"] or others >= 70 else "ALLOW"

def _skip(kind, v):
    if kind == "ip": return not ipaddress.ip_address(v).is_global
    host = v if kind == "domain" else (urlparse(v).hostname or "") if kind == "url" else None
    return host is not None and ("." not in host or host.endswith((".local", ".lan", ".arpa", ".internal", ".mshome.net")))

def check(kind, value):
    v = value.strip()
    if kind in ("hash", "domain"): v = v.lower().rstrip(".")
    base = {"type": kind, "value": v, "complete": True}
    if _listed("allowlist", v) or _skip(kind, v):
        return {**base, "score": 0, "action": "ALLOW", "sources": []}
    results = None
    if _listed("blocklist", v):
        results = [{"source": "Blocklist lokal", "score": 100, "detail": "ada di blacklist"}]
    if results is None:
        results = []
        for name, fn, keyname, kinds in SOURCES[1:] + SOURCES[:1]:  # VirusTotal terakhir
            key = os.getenv(keyname, "") or ("-" if name == "Shodan" else "")
            if not key or kind not in kinds: continue
            if name == "VirusTotal" and kind == "ip" and any(r["source"] == "AbuseIPDB" and r["score"] == 0 for r in results): continue
            ck = f"{name}:{kind}:{v}"  # jawaban tiap sumber disimpan sendiri, yang diulang hanya yang gagal
            with db() as c:
                c.execute("CREATE TABLE IF NOT EXISTS ti_cache3(k TEXT PRIMARY KEY, result TEXT, ts REAL)")
                row = c.execute("SELECT * FROM ti_cache3 WHERE k=?", (ck,)).fetchone()
            if row and time.time() - row["ts"] < env_num("CACHE_HOURS", 24) * 3600:
                results.append(json.loads(row["result"])); continue
            if time.time() < _cooldown.get(name, 0):
                results.append({"source": name, "score": None, "detail": "kuota habis, menunggu"}); continue
            try:
                score, detail = fn(kind, v, key)
                results.append({"source": name, "score": score, "detail": detail})
                with db() as c: c.execute("INSERT OR REPLACE INTO ti_cache3 VALUES(?,?,?)", (ck, json.dumps(results[-1]), time.time()))
            except Exception as e:  # jangan log URL/key
                code = getattr(getattr(e, "response", None), "status_code", None)
                if code == 429: _cooldown[name] = time.time() + 900
                detail = f"HTTP {code}" if code else str(e) if isinstance(e, RuntimeError) else type(e).__name__
                results.append({"source": name, "score": None, "detail": detail})
                print(f"[ti] {name} gagal: {detail}")
    score, action = decide(kind, results, settings())
    complete = bool(results) and all(r["score"] is not None or r["source"] in OPTIONAL for r in results)
    return {**base, "score": score, "action": action, "sources": results, "complete": complete}
