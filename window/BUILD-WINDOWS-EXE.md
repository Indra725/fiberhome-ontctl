# Membuat .exe Windows untuk DAFFIYANER ONT Controller

Catatan jujur: build `.exe` **harus dilakukan di komputer Windows**, bukan di
Termux/Android (PyInstaller tidak bisa cross-compile). Folder ini berisi semua
yang dibutuhkan supaya di Windows tinggal dua perintah.

## Cara (di Windows, sekali saja)

1. Install **Python 3.10–3.12** dari https://www.python.org/downloads/
   (centang **Add Python to PATH**).

2. Cek Python:
   ```
   python --version
   ```

3. Install pembungkus:
   ```
   python -m pip install --upgrade pip
   python -m pip install pyinstaller pycryptodome
   ```

4. Masuk ke folder proyek (tempat `ont-web.py`) lalu build:
   ```
   python -m PyInstaller --noconfirm --onefile --windowed ^
     --name "DAFFIYANER-ONT" ^
     --hidden-import ont_fiberhome ^
     --add-data "web;web" ^
     --icon daffiyaner.ico ^
     ont-web.py
   ```

5. Hasilnya: **`dist/DAFFIYANER-ONT.exe`**. Klik dua kali → server aktif dan
   jendela browser terbuka otomatis ke http://127.0.0.1:8080.

> Tanpa `--onefile` bisa juga (folder app) — lebih cepat dibuka.
> `--add-data "web;web"` wajib karena UI dimuat dari folder `web/`.

## Tentang ikon
Buat file `daffiyaner.ico` dengan Python:
```
python -m pip install pillow
python -c "from PIL import Image; im=Image.open('apk/res/mipmap/ic_launcher.png'); im.save('daffiyaner.ico')"
```
Jika tidak ada ikon, hapus baris `--icon ...` dari perintah di atas.

## Kalau tidak mau build .exe (cara paling ringan)
Cukup gunakan **`ontctl-web.bat`** di folder ini: klik dua kali → server menyala
+ browser terbuka. Sama fungsinya, bedanya butuh Python terpasang.
