# fiberhome-ontctl — kontrol ONT FiberHome milik sendiri (Termux / Linux)

Alat satu-perintah untuk **perangkat yang Anda miliki**: membuka akses CLI/telnet
ketika port 23 ditutup firmware, menjalankan **uplink PON → port LAN** yang tidak
ada di menu web (karena perangkat "terkunci" ISP), dan **membaca config backup
yang terlihat acak** untuk menelusuri password admin/superadmin.

Dibuat untuk **Android Termux** (Wi-Fi) dan **Linux/laptop** (kabel LAN), tanpa
root. Berbasis pada proyek `ont-inspector` / `FiberHome-HG6145F1-Password-Generator`.

> **Etika (wajib):** gunakan **hanya** pada perangkat yang Anda miliki / kelola
> resmi. Setiap aksi yang mengubah perangkat meminta konfirmasi kepemilikan
> (`--consent`). Bukan alat brute force massal, tidak memindai/membobol perangkat
> orang lain, tidak memasang backdoor. Kredensial yang dipakai adalah
> **kredensial pabrik perangkat Anda sendiri** (berbasis MAC-nya).

## Fitur

| Perintah | Fungsi |
|----------|--------|
| `ontctl detect [IP]` | Temukan ONT di LAN, baca fingerprint web + MAC |
| `ontctl status [IP]` | Cek port 23/22/80 + cara aktivasi bila tertutup |
| `ontctl pass --mac …` | Generate password perangkat sendiri: superadmin web + telnet `Fh@<MAC6>` |
| `ontctl enable [IP] --consent` | Panduan & polling aktifkan Telnet (menu resmi web admin) |
| `ontctl root [IP] --consent` | Probe kredensial pabrik lalu buka shell/CLI telnet interaktif |
| `ontctl uplink [lan] [IP] --consent` | **Uplink PON → port LAN** via CLI (`--revert` untuk kembali) |
| `ontctl wan show [IP]` | Baca status WAN / koneksi aktif (read-only) |
| `ontctl wan add <TYPE> ... --consent` | **Buat koneksi WAN** (PPPoE/DHCP/Static/Bridge) — **permanen** (`write memory`) |
| `ontctl wan del <NAME> [IP] --consent` | Hapus koneksi WAN tertentu (permanen) |
| `ont_fiberhome.py decode config.bin --dump out.txt` | Baca config terenkripsi (XOR 9527 + AES) → teks + password |

> **Log file terpisah per aksi** (Termux & Web UI): setiap aksi menulis
> lognya sendiri, mis. `logs/ontctl-wan-add-pppoe-*.log`, `logs/ontctl-uplink-*.log`,
> `logs/ontctl-wan-show-*.log` — tidak tercampur dalam satu log global.

## Instalasi (Termux)

```bash
pkg install git -y
git clone https://github.com/<USER>/fiberhome-ontctl
cd fiberhome-ontctl
bash install-ontctl.sh        # pasang paket + perintah `ontctl`
```

Tanpa git, cukup salin folder ini lalu jalankan `bash install-ontctl.sh`.

## Pemakaian

```bash
# 1) Temukan ONT
ontctl detect

# 2) Password perangkat sendiri (dari MAC stiker di belakang perangkat)
ontctl pass --mac A0:98:05:12:34:56
#    superadmin : ...   (untuk login web admin)
#    telnet(CLI): Fh@123456

# 3) Buka shell/CLI telnet (kalau port 23 sudah aktif)
ontctl root 192.168.1.1 --consent

# 4) Uplink PON -> LAN (menu web tidak menyediakannya)
ontctl uplink ge0/4 192.168.1.1 --consent
ontctl uplink ge0/4 192.168.1.1 --revert --consent

# 5) (FITUR BARU) Add WAN otomatis + Bridge — PERMANEN via write memory
ontctl wan show 192.168.1.1 --consent                 # baca status WAN
ontctl wan add pppoe  192.168.1.1 --vlan 50 --user user@isp --pass 'pass' --consent
ontctl wan add dhcp   192.168.1.1 --vlan 100 --consent
ontctl wan add static 192.168.1.1 --vlan 100 --ip 1.2.3.4 --mask 255.255.255.0 --gw 1.2.3.1 --consent
ontctl wan add bridge 192.168.1.1 --vlan 100 --ports ge0/3,ge0/4 --consent
ontctl wan del INTERNET_R_VID_50 192.168.1.1 --consent  # hapus koneksi

#   Bila CLI telnet model/ISP Anda berbeda sintaksnya, kirim perintah sendiri:
ontctl wan add pppoe 192.168.1.1 --cmds $'configure terminal\ninterface wan 1\n...' --consent

# 6) Decode config backup yang "acak"
python3 ont_fiberhome.py decode ~/Downloads/config.bin --dump config.txt
cat config.txt                 # teks terbaca; password superadmin ikut tertampil
python3 ont_fiberhome.py decode --hex <nilai_hex_di_config>
```

> Aksi WAN dijalankan **di dalam sesi telnet asli ke router** (login → `configure
> terminal` → perintah sesuai mode → `write memory` → verifikasi `show wan`), bukan
> simulasi. Semua aksi butuh `--consent` (perangkat milik Anda). Untuk kredensial
> telnet: isi otomatis lewat probe berbasis MAC, atau beri `--mac`, atau eksplisit
> `--teluser gpon --telpass 'Fh@XXXXXX'` (jangan tertukar dengan `--user/--pass`
> PPPoE).

## Detail kripto (terdokumentasi publik, diverifikasi)

Config backup FiberHome keluarga HG6145F1 / HG6245D / HG6246R / AN5506-04-F:

1. Lapis luar: **XOR dengan counter, konstanta `9527`**
   `start = len + 9527 - (len // 9527); plain[j] = data[j] ^ ((start + j) & 0xFF)`
2. Kredensial di dalam config: **AES-128-ECB, key `"ABCDEFGHIJKLMNOP"`** (PKCS7)
3. Login web `fhencrypt`: **AES-128-CBC, key == iv `"opqrstuvwxyz{|}~"`**

Vektor uji: enkripsi `user1234` (CBC) → `851AC19A19A523A64F361CEFD6908AAF`.
`ont_fiberhome.py --selftest` tidak ada; cukup `decode --hex 851AC…` sebagai uji.

## Catatan model

Alur yang paling teruji adalah **FiberHome HG6145F1 / HG6145F** (umum pada ISP
Indonesia, Aljazair, dst). Model lain (Huawei/ZTE) memakai alur serupa melalui
web admin; bila CLI-nya berbeda, sesuaikan perintah di `ont-cmd.exp`.

## Lisensi

MIT — lihat `LICENSE` (algoritma password & kripto diambil dari referensi publik
komunitas FiberHome).

## Web UI — DAFFIYANER ONT Controller (latar biru + logo)

Panel grafis yang sama di Termux, laptop, dan desktop:

```bash
python3 ont-web.py                 # default port 8080
#   Termux/Wi-Fi: buka di browser http://127.0.0.1:8080
#   HP lain :     http://<IP-ponsel>:8080   (lihat: ip -4 addr)
python3 ont-web.py --host 127.0.0.1 --port 9000
```

Menu: Deteksi ONT · Password perangkat · Uji Telnet · Aktifkan Telnet ·
Uplink PON→LAN · **WAN / Bridge** (PPPoE/DHCP/Static/Bridge + Hapus WAN) ·
Decode Config (upload file). Setiap aksi yang mengubah perangkat butuh centang
“perangkat milik saya” (consent).

**Log terpisah per aksi:** kartu WAN/Bridge menampilkan hasilnya di panel
lognya sendiri (`r-wan`); aksi uplink, detect, probe, dst masing-masing punya
panel sendiri — klik “uplink” → log uplink saja, klik “wan” → log wan saja,
tidak tercampur satu log global. Di terminal, log tiap aksi juga ditulis ke
file terpisah di folder `logs/`.

## Android — APK Standalone (tanpa Termux)

APK dibangun dari kode sumber di folder `apk/` (minSdk 21 = Android 5.0+;
self-signed, bisa di-sideload). **100% standalone — tidak perlu Termux**
maupun server `ont-web.py` terpisah; semua fitur (deteksi ONT, password MAC,
probe telnet, panduan/polling aktifkan telnet, uplink PON→LAN via TCP, **WAN /
Bridge PPPoE/DHCP/Static + hapus WAN (permanen)**, dan
decode config XOR 9527 + AES-128) berjalan langsung di dalam aplikasi.
Log per aksi juga tampil di panel log masing-masing (`r-wan`, `r-uplink`,
`r-enable`) di dalam APK.

- Sumber: folder `apk/` (`MainActivity.java`, `OntEngine.java`, manifest, resource, aset UI).
- Bangun ulang APK di Linux (dengan Android SDK) atau Termux: `bash apk/build-apk.sh`
  (butuh `aapt d8 apksigner openjdk-17 zip` dan `android.jar` SDK — lihat script).
- Update tanda tangan pakai `daffi.keystore` (password: `daffiyaner`, atau atur env `KEYSTORE`/`KEYSTORE_PASS`).
- Catatan: file `ont-web.py` tetap disimpan di repo untuk kebutuhan Windows `.exe` / launcher desktop.

## Windows — .exe / launcher

- **Launcher ringan:** `window/ontctl-web.bat` → klik dua kali, server + browser.
- **.exe asli:** `window/BUILD-WINDOWS-EXE.md` → build sekali dengan PyInstaller
  di komputer Windows (`python -m PyInstaller ...` menghasilkan `dist/DAFFIYANER-ONT.exe`).

## Build otomatis (.exe + .apk di GitHub Actions)

Repo ini punya **GitHub Actions** (`.github/workflows/build-exe.yml`):
setiap push ke `main` (atau lewat tab **Actions → Build Windows EXE & Android APK → Run workflow**),
output:
- **`DAFFIYANER-ONT.exe`** (Windows, PyInstaller 1-file) dipublish ke **Releases** tab;
- **`DAFFIYANER-ONT-v1.0.apk`** (Android standalone, tanpa Termux) ikut dibangun dari `apk/` dan dilampirkan ke rilis yang sama.

Unduh dari: repo → tab **Releases** → aset `DAFFIYANER-ONT.exe` / `.apk`.
