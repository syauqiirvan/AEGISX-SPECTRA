"""Whitelist, blacklist, dan akun dashboard di edr.db. Data lama (.txt / .env) diimpor otomatis."""
import os, pathlib
from .db import db

ROOT = pathlib.Path(__file__).resolve().parent.parent

def tables(c):
    c.execute("CREATE TABLE IF NOT EXISTS ti_lists(kind TEXT, value TEXT COLLATE NOCASE, added_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(kind,value))")
    c.execute("CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, password_hash TEXT)")

def migrate(c, kind):
    f = ROOT / (kind + ".txt")
    if not f.is_file(): return
    for line in f.read_text(encoding="utf-8-sig").splitlines():
        if line.strip() and not line.startswith("#"):
            c.execute("INSERT OR IGNORE INTO ti_lists(kind,value) VALUES(?,?)", (kind, line.strip()))
    f.replace(f.with_suffix(".txt.migrated"))  # disimpan sebagai cadangan

def items(kind):
    with db() as c:
        tables(c); migrate(c, kind)
        return [r["value"] for r in c.execute("SELECT value FROM ti_lists WHERE kind=? ORDER BY rowid", (kind,))]

def add(kind, value):
    items(kind)
    with db() as c: c.execute("INSERT OR IGNORE INTO ti_lists(kind,value) VALUES(?,?)", (kind, value))

def remove(kind, value):
    items(kind)
    with db() as c: c.execute("DELETE FROM ti_lists WHERE kind=? AND value=?", (kind, value))

def get_user():
    with db() as c:
        tables(c)
        row = c.execute("SELECT * FROM users LIMIT 1").fetchone()
        if not row and os.getenv("DASHBOARD_USER") and os.getenv("DASHBOARD_PASSWORD_HASH"):  # akun lama di .env
            c.execute("INSERT INTO users VALUES(?,?)", (os.getenv("DASHBOARD_USER"), os.getenv("DASHBOARD_PASSWORD_HASH")))
            row = c.execute("SELECT * FROM users LIMIT 1").fetchone()
        return (row["username"], row["password_hash"]) if row else ("", "")

def set_user(username, password_hash):
    with db() as c:
        tables(c); c.execute("DELETE FROM users"); c.execute("INSERT INTO users VALUES(?,?)", (username, password_hash))
