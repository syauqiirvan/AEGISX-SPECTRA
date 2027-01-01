"""Buat / ganti akun dashboard (disimpan sebagai hash di edr.db)."""
import os, getpass, pathlib, secrets
os.chdir(pathlib.Path(__file__).resolve().parent)
from dotenv import load_dotenv
load_dotenv(".env")
from app.auth import hash_password
from app import store

user = input("Username: ").strip()
pw = getpass.getpass("Password (min 10 karakter, tidak tampil saat diketik): ")
if not user or len(pw) < 10 or pw != getpass.getpass("Ulangi password: "):
    raise SystemExit("Gagal: username kosong, password < 10, atau tidak sama")
salt = secrets.token_hex(16)
store.set_user(user, f"{salt}:{hash_password(pw, salt)}")
print("Akun tersimpan di database. Restart backend.")
