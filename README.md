# EDWscan V1

```
 ░░░░░ ░░░░░░  ░░░░░░░  ░░░░░░  ░░░░░░  ░░░░░░  ░░    ░░
 ▓▓    ▓▓   ▓▓ ▓▓      ▓▓      ▓▓      ▓▓   ▓▓ ▓▓▓   ▓▓
 ▓▓▓▓▓ ▓▓   ▓▓ ▓▓▓▓▓   ▓▓      ▓▓      ▓▓▓▓▓▓▓ ▓▓ ▓▓ ▓▓
 ██    ██   ██ ██      ██      ██      ██   ██ ██  ████
 ██████ ██████  ███████  ██████  ██████  ██   ██ ██   ███
              EDWscan V1 — by EDWARD
  Web Vuln Scanner · File Hunter · Wordlist · Full Recon
```

> ⚠️ **DISCLAIMER: Tools ini dibuat untuk keperluan testing & edukasi keamanan siber (ethical hacking) pada sistem yang kamu miliki atau sudah mendapat izin resmi untuk di-test. Penulis tidak bertanggung jawab atas penyalahgunaan tools ini.**

---

## Fitur

| Fitur | Deskripsi |
|---|---|
| `--paths` | Scan path & direktori tersembunyi |
| `--sqli` | Test SQL Injection error-based |
| `--lfi` | Test Local File Inclusion |
| `--redirect` | Test Open Redirect |
| `--ssti` | Test Server-Side Template Injection |
| `--headers` | Cek security header yang hilang |
| `--info` | Deteksi teknologi, email, komentar sensitif |
| `--crawl` | Crawl semua link internal dari target |
| `--full` | Aktifkan semua fitur sekaligus (kecuali crawl) |

---

## Cara Install

### Termux (Android)
```bash
# Update package
pkg update && pkg upgrade -y

# Install Python
pkg install python -y

# Install pip dependencies
pip install aiohttp colorama

# Clone repo
git clone https://github.com/edwardmaulananst123-afk/EDWscan.git
cd EDWscan
```

### Linux / Kali Linux
```bash
# Install dependencies
pip3 install aiohttp colorama

# Clone repo
git clone https://github.com/edwardmaulananst123-afk/EDWscan.git
cd EDWscan
```

### Windows (CMD / PowerShell)
```bash
pip install aiohttp colorama
git clone https://github.com/edwardmaulananst123-afk/EDWscan.git
cd EDWscan
```

---

## Cara Pakai

### Lihat menu bantuan
```bash
python3 EDWscan.py -h
```

### Scan path & file sensitif
```bash
python3 EDWscan.py -u https://target.com --paths --wl-type files
```

### Full scan semua teknik
```bash
python3 EDWscan.py -u https://target.com --full -c 30 -o hasil.json
```

### Scan SQLi + LFI + SSTI
```bash
python3 EDWscan.py -u "https://target.com/?id=1" --sqli --lfi --ssti -o hasil.json
```

### Scan dengan wordlist sendiri
```bash
python3 EDWscan.py -u https://target.com -w wordlist.txt --paths
```

### Scan pakai proxy
```bash
python3 EDWscan.py -u https://target.com --full -p http://127.0.0.1:8080
```

### Cek security header saja
```bash
python3 EDWscan.py -u https://target.com --headers --info
```

### Crawl link internal + scan
```bash
python3 EDWscan.py -u https://target.com --full --crawl -o hasil.json
```

### Generate wordlist ke file
```bash
python3 EDWscan.py --gen-wordlist mylist.txt --wl-type full
```

---

## Opsi Lengkap

```
TARGET
  -u, --url         URL target
  -l, --list        File daftar URL (satu per baris)

SCAN MODE (bisa digabung)
  --paths           Scan path/directory dari wordlist
  --sqli            Test SQL Injection error-based
  --lfi             Test Local File Inclusion
  --redirect        Test Open Redirect
  --ssti            Test Server-Side Template Injection
  --headers         Cek security header & info leak
  --info            Tech detection, email, komentar sensitif
  --crawl           Crawl semua link dari target (eksplisit)
  --full            Aktifkan SEMUA fitur scan sekaligus

WORDLIST
  -w, --wordlist    File wordlist custom (satu path per baris)
  --wl-type         Tipe wordlist bawaan:
    common          admin + file + api (default)
    admin           halaman admin & panel
    files           file sensitif & backup
    api             endpoint API
    vuln            path vuln klasik (cgi, shell, dll)
    full            semua digabung
  --gen-wordlist    Generate wordlist ke file lalu keluar

PROXY & PERFORMA
  -p, --proxy       http://host:port atau socks5://host:port
  -c, --concurrency Request paralel (default: 20)
  -d, --delay       Delay antar request dalam detik (default: 0)
  --timeout         Timeout per request (default: 12)
  --show-miss       Tampilkan juga path yang 404

OUTPUT
  -o, --output      Simpan laporan ke file JSON
  -h, --help        Tampilkan menu ini
```

---

## Contoh Output

```
[05:04:11] [★ FOUND   ] 307 https://target.com/admin → /login
[05:04:12] [★ FOUND   ] 200 https://target.com/login size=42310B
[05:04:17] [★ FOUND   ] 403 https://target.com/wp-config.php (diproteksi)
[05:04:21] [★ FOUND   ] 200 https://target.com/robots.txt size=512B
[05:04:31] [⚠ WARN    ] MISSING X-Frame-Options (Clickjacking protection)
[05:04:31] [★ FOUND   ] Teknologi terdeteksi: Redis, Apache, Cloudflare
```

---

## Requirements

```
aiohttp
colorama
```

Install:
```bash
pip install aiohttp colorama
```

---

## Legal

Tools ini hanya untuk digunakan pada:
- Sistem milik sendiri
- Sistem yang sudah mendapat izin tertulis dari pemilik
- Lab / environment testing (CTF, bug bounty resmi, dll)

**Penggunaan tanpa izin = ilegal dan tanggung jawab pengguna sendiri.**

---

## Author

**EDWARD** — edwardmaulananst123-afk  
GitHub: [github.com/edwardmaulananst123-afk](https://github.com/edwardmaulananst123-afk)

---

## License

MIT License — lihat file [LICENSE](LICENSE)
