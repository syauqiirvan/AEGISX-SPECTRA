# Threat Intel + Telegram + Auto Response

## Setup
1. API key gratis: VirusTotal, AbuseIPDB, abuse.ch (auth.abuse.ch, satu key untuk URLhaus, ThreatFox, MalwareBazaar).
2. Telegram: chat @BotFather -> /newbot -> salin token. Kirim satu pesan ke bot lo, buka
   https://api.telegram.org/bot<TOKEN>/getUpdates dan ambil chat.id.
3. Tambahkan baris baru dari AEGISX/Backend/.env.example ke AEGISX/Backend/.env, lalu `pip install -r requirements.txt` di Backend.
4. Jalankan backend, lalu agent (`python agent.py`; `python agent.py scan` untuk cek file lama).
5. Tes Telegram: http://127.0.0.1:8000/docs -> POST /api/intel/telegram-test (header authorization: Bearer <admin token>).

## Tes quarantine tanpa malware
Buat tes.txt di luar folder pantauan, ambil hash (`Get-FileHash tes.txt`), taruh hash di AEGISX/Backend/blocklist.txt,
lalu copy file ke folder pantauan. Harus muncul alert dan file pindah ke quarantine.

## Keputusan
skor < 40 diabaikan | 40-69 alert | >= 70 quarantine (file) | >= 90 delete, hanya jika AUTO_DELETE=true
dan minimal 2 sumber >= 70. IP/domain/URL hanya alert. False positive: tambahkan ke AEGISX/Backend/allowlist.txt.
Restore: `python agent.py list`, `python agent.py restore <id>`. File yang sudah di-delete tidak bisa dikembalikan.

## Batasan
- Deteksi setelah file tertulis; tidak memblokir eksekusi dan tidak mematikan proses.
- URL hanya diambil dari info asal download (Zone.Identifier). Domain dari DNS cache Windows. Koneksi sangat singkat bisa lolos.
- Domain/IP/URL dan hash dikirim ke penyedia TI (URL bisa berisi token). File tidak pernah di-upload.
- Kuota VirusTotal gratis kecil (4/menit, 500/hari), jadi IP/domain baru ditanyakan ke VT kalau sumber lain curiga.
