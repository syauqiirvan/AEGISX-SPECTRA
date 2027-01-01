import os,secrets,time,hashlib
from fastapi import Header,HTTPException
from dotenv import load_dotenv
load_dotenv()
SESSIONS={}   # token sesi -> waktu kedaluwarsa (restart backend = login ulang)
FAILS=[]
def hash_password(password,salt):
    return hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),600_000).hex()
def login(username,password):
    now=time.time(); FAILS[:]=[t for t in FAILS if now-t<300]
    if len(FAILS)>=5: raise HTTPException(429,"Terlalu banyak percobaan, tunggu 5 menit")
    from . import store
    user,stored=store.get_user(); salt,_,want=stored.partition(":")
    if not (user and want): raise HTTPException(503,"Akun belum dibuat: jalankan set_password.py")
    ok=secrets.compare_digest(hash_password(password,salt),want) & secrets.compare_digest(username.encode(),user.encode())
    if not ok: FAILS.append(now); raise HTTPException(401,"Username atau password salah")
    token=secrets.token_urlsafe(32); SESSIONS[token]=now+12*3600
    return token
def admin(authorization:str|None=Header(default=None)):
    want=os.getenv("EDR_ADMIN_TOKEN",""); got=(authorization or "").removeprefix("Bearer ").strip()
    if got and SESSIONS.get(got,0)>time.time(): return
    if not want or not secrets.compare_digest(want.encode(),got.encode()): raise HTTPException(401,"Invalid admin token")
def agent_token(authorization:str|None=Header(default=None)):
    got=(authorization or "").removeprefix("Bearer ").strip()
    if not got: raise HTTPException(401,"Missing agent token")
    return got
