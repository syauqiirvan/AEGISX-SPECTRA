import os, sqlite3
from dotenv import load_dotenv
load_dotenv()
DB=os.getenv("DATABASE_PATH","edr.db")
def db():
    c=sqlite3.connect(DB,check_same_thread=False,timeout=30); c.row_factory=sqlite3.Row  # antre sampai 30 detik, jangan langsung gagal
    c.execute("PRAGMA journal_mode=WAL")  # baca tidak terhalang oleh tulis
    return c
def init():
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS agents(endpoint_id TEXT PRIMARY KEY,hostname TEXT,os_name TEXT,agent_version TEXT,token TEXT,status TEXT,last_heartbeat TEXT);
        CREATE TABLE IF NOT EXISTS events(event_id TEXT PRIMARY KEY,endpoint_id TEXT,event_type TEXT,timestamp TEXT,payload TEXT);
        CREATE TABLE IF NOT EXISTS rules(rule_id TEXT PRIMARY KEY,name TEXT,target_type TEXT,severity TEXT,enabled INTEGER,version INTEGER,definition TEXT);
        CREATE TABLE IF NOT EXISTS policies(policy_id TEXT PRIMARY KEY,name TEXT,enabled INTEGER,version INTEGER,definition TEXT);
        CREATE TABLE IF NOT EXISTS detections(detection_id TEXT PRIMARY KEY,event_id TEXT,endpoint_id TEXT,rule_id TEXT,rule_version INTEGER,classification TEXT,severity TEXT,evidence TEXT,decision TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS actions(action_id TEXT PRIMARY KEY,endpoint_id TEXT,action_type TEXT,target TEXT,expected_sha256 TEXT,status TEXT,expires_at TEXT,result TEXT);
        CREATE TABLE IF NOT EXISTS cases(case_id TEXT PRIMARY KEY,title TEXT,severity TEXT,status TEXT,endpoint_id TEXT,detection_ids TEXT,notes TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY AUTOINCREMENT,actor TEXT,operation TEXT,object_type TEXT,object_id TEXT,details TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        ''')
