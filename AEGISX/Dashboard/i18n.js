const PAIRS = `Overview|Ringkasan
Endpoint Activity|Aktivitas Endpoint
Threat Detection|Deteksi Ancaman
Investigation Center|Pusat Investigasi
Detection Rules|Rule Deteksi
Incidents|Insiden
Threat Response|Respons Ancaman
Response Policies|Policy Respons
Event Logs|Log Event
Audit Logs|Log Audit
Management Console|Konsol Manajemen
MANAGEMENT CONSOLE|KONSOL MANAJEMEN
Endpoint security management|Manajemen keamanan endpoint
Refresh|Muat Ulang
Log out|Keluar
Log in|Masuk
Theme|Tema
Gelap|Gelap
Language|Bahasa
Endpoint protected|Endpoint terlindungi
IP Country of Origin|Asal Negara IP
Top Countries|Negara Teratas
Detections by Severity|Deteksi per Severity
Scan Coverage|Cakupan Scan
Resource|Resource
24-Hour Activity|Aktivitas 24 Jam
30 minutes|30 menit
events (purple) and detections (orange)|event (ungu) dan deteksi (oranye)
countries|negara
Laptop CPU|CPU laptop
Laptop RAM|RAM laptop
Percentage of checks that were fully answered.|Persentase pengecekan yang dijawab lengkap.
Filled in once AbuseIPDB has checked some IPs.|Terisi setelah ada IP yang dicek AbuseIPDB.
Red dot: a suspicious IP. The country is where the IP is registered, not necessarily where an attacker is.|Titik merah: ada IP yang dicurigai. Negara tempat IP terdaftar, belum tentu lokasi penyerang.
Threat Intel Thresholds|Ambang Threat Intel
Threat Intel thresholds|Ambang Threat Intel
IP: alert from score|IP: alert mulai skor
IP: ask for decision from score|IP: minta keputusan mulai skor
Domain/URL: alert from (engines)|Domain/URL: alert mulai (engine)
Domain/URL: block from (engines)|Domain/URL: blokir mulai (engine)
File: quarantine from (VT engines)|File: karantina mulai (engine VT)
Save thresholds|Simpan Ambang
Saved|Tersimpan
Block or Allow|Blokir atau Izinkan
Block or allow|Blokir atau Izinkan
Block|Blokir
Allow|Izinkan
Nothing is waiting.|Tidak ada yang menunggu.
Quarantined Files|File Karantina
Quarantined files|File Karantina
No files in quarantine.|Tidak ada file di karantina.
Restore|Pulihkan
Whitelist|Whitelist
Blacklist|Blacklist
Add|Tambah
Remove|Hapus
Delete|Hapus
Enable|Aktifkan
Disable|Nonaktifkan
Enabled|Aktif
Disabled|Nonaktif
Edit|Ubah
Cancel|Batal
Behavior Rules|Rule Perilaku
Behavior rules|Rule Perilaku
Rule name|Nama rule
Policy name|Nama policy
Activity type|Jenis aktivitas
Add rule|Tambah Rule
Triggered Alerts|Alert Terpicu
Triggered alerts|Alert Terpicu
No rules have been triggered yet.|Belum ada rule yang terpicu.
Scan Log|Log Scan
Scan log|Log Scan
No scans yet.|Belum ada scan.
Incident Timeline|Linimasa Insiden
Incident timeline|Linimasa Insiden
Also show single alerts|Tampilkan juga alert tunggal
No incidents yet.|Belum ada insiden.
Process tree|Pohon Proses
Process data not found.|Data proses tidak ditemukan.
Create Rule|Buat Rule
Create Policy|Buat Policy
Total Rules|Total Rule
Total Policies|Total Policy
Monitoring Configuration|Konfigurasi Monitoring
No detections yet|Belum ada deteksi
No records yet.|Belum ada data.
Cases|Kasus
Events|Event
Detections|Deteksi
Endpoints|Endpoint
Agents|Agen`.split('\n').map(line => line.split('|'));

const PATTERNS = {
  en: [[/(\d+) hal perlu dicek/, '$1 item(s) need attention'], [/Scan 24 jam:/, 'Scans in 24h:'], [/Deteksi 24 jam:/, 'Detections in 24h:'],
    [/Belum lengkap \(30 menit\):/, 'Incomplete (30 min):'], [/Backend error \(500\) dalam 10 menit terakhir, cek/, 'Backend error (500) in the last 10 minutes, check'],
    [/Agent (\S+) tidak kirim heartbeat lebih dari 3 menit/, 'Agent $1 has sent no heartbeat for over 3 minutes'], [/gagal terus/, 'keeps failing'],
    [/(\d+) dari (\d+) pengecekan 30 menit terakhir belum lengkap/, '$1 of $2 checks in the last 30 minutes are incomplete']]
};

export function getLanguage() {
  try { return localStorage.getItem('edr_lang') || 'id'; }
  catch { return 'id'; }
}

export function setLanguage(lang) {
  try { localStorage.setItem('edr_lang', lang); } catch { return; }
  window.location.reload();
}

export function startTranslation() {
  const lang = getLanguage();
  const table = new Map(PAIRS.map(([en, id]) => (lang === 'en' ? [id, en] : [en, id])));
  const translate = text => {
    const key = text.trim();
    let out = table.has(key) ? text.replace(key, table.get(key)) : text;
    for (const [pattern, replacement] of PATTERNS[lang] || []) out = out.replace(pattern, replacement);
    return out;
  };
  const skip = element => !element || element.closest('code, textarea, script, style, .tr:not(.head), pre:not(.posture pre)');
  const apply = node => {
    if (node.nodeType === Node.TEXT_NODE) {
      if (skip(node.parentElement)) return;
      const out = translate(node.nodeValue);
      if (out !== node.nodeValue) node.nodeValue = out;
    } else if (node.nodeType === Node.ELEMENT_NODE) {
      if (node.placeholder) {
        const out = translate(node.placeholder);
        if (out !== node.placeholder) node.placeholder = out;
      }
      node.childNodes.forEach(apply);
    }
  };
  new MutationObserver(changes => changes.forEach(c => {
    if (c.type === 'characterData') apply(c.target);
    else c.addedNodes.forEach(apply);
  })).observe(document.body, { childList: true, subtree: true, characterData: true });
  apply(document.body);
}
