#!/usr/bin/env python3
"""
ont_fiberhome - alat bantu untuk ONT FiberHome MILIK SENDIRI (Termux/Linux).

Subperintah:
  decode <file>        Baca config backup terenkripsi (XOR) -> teks terbaca,
                       lalu cari password admin super web (AES) -> plaintext.
  decode --hex <HEX>   Dekripsi SATU field password hex AES (quick).
  genpass <MAC>        Generate password admin web superadmin dari MAC
                       perangkat sendiri + password telnet Fh@<MAC6>.
  probe <IP> [--port]  Coba kredensial pabrik terdokumentasi perangkat sendiri
                       pada prompt Telnet, cetak user:pass yang diterima.

Etika: HANYA perangkat milik / dikelola resmi oleh Anda. Tidak ada wordlist
besar, pemindai massal, atau backdoor yang dipasang.
"""

from __future__ import annotations

import argparse
import binascii
import hashlib
import re
import socket
import sys
import time

# Kripto FiberHome (publik, satu keluarga: HG6145F1/HG6245D/HG6246R/AN5506-04-F).
AES_KEY_ECB = b"ABCDEFGHIJKLMNOP"   # kredensial di dalam config file
AES_KEY_CBC = b"opqrstuvwxyz{|}~"   # fhencrypt login web (key == iv)
XOR_CONST = 9527


def _pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    n = block - (len(data) % block)
    return data + bytes([n]) * n


def _pkcs7_unpad(data: bytes, block: int = 16) -> bytes:
    if not data or len(data) % block != 0:
        return data
    n = data[-1]
    if 1 <= n <= block and data.endswith(bytes([n]) * n):
        return data[:-n]
    return data


def _aes(data: bytes, key: bytes, iv: bytes | None, decrypt: bool = True) -> bytes:
    """AES-128 ECB/CBC PKCS7 via pycryptodome, fallback openssl CLI."""
    if not data:
        return b""
    if decrypt and len(data) % 16 != 0:
        return b""
    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import pad, unpad

        if not decrypt:
            data = pad(data, 16)
        mode = AES.MODE_CBC if iv is not None else AES.MODE_ECB
        cipher = AES.new(key, mode, iv=iv) if iv is not None else AES.new(key, mode)
        out = cipher.decrypt(data) if decrypt else cipher.encrypt(data)
        if decrypt:
            try:
                out = unpad(out, 16)
            except ValueError:
                pass
        return out
    except ImportError:
        import subprocess  # fallback openssl

        algo = "aes-128-cbc" if iv is not None else "aes-128-ecb"
        cmd = ["openssl", "enc"]
        if decrypt:
            cmd.append("-d")
        else:
            data = _pkcs7_pad(data, 16)
        cmd += ["-" + algo, "-K", key.hex().upper()]
        if iv is not None:
            cmd += ["-iv", iv.hex().upper()]
        cmd.append("-nopad")
        p = subprocess.run(cmd, input=data, capture_output=True)
        if p.returncode != 0:
            return b""
        return _pkcs7_unpad(p.stdout, 16) if decrypt else p.stdout


def xor_decrypt(data: bytes) -> bytes:
    """Lapis luar config backup FiberHome: XOR counter, konstanta 9527."""
    size = len(data)
    start = size + XOR_CONST - (size // XOR_CONST)
    return bytes(b ^ ((start + j) & 0xFF) for j, b in enumerate(data))


def fhencrypt(plain: str) -> str:
    """Wrapper enkripsi login web (AES-128-CBC key==iv), output hex upper."""
    c = _aes(plain.encode(), AES_KEY_CBC, AES_KEY_CBC, decrypt=False)
    return c.hex().upper() if c else ""


# --- Password berbasis MAC (algoritma pabrik FiberHome, punya generator.py) ---
_UPPER = "ACDFGHJMNPRSTUWXY"
_LOWER = "abcdfghjkmpstuwxy"
_DIGIT = "2345679"
_SYMBOL = "!@$&%"


def gen_superadmin(mac: str) -> str:
    """Password superadmin (web) dari MAC: MD5(mac + 'AEJLY') -> charset pabrik."""
    mac = mac.strip().upper()
    if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac):
        raise ValueError("format MAC salah, contoh: AA:BB:CC:DD:EE:FF")
    digest = hashlib.md5((mac + "AEJLY").encode()).hexdigest()  # replikasi pabrik
    vals = [int(digest[i], 16) for i in range(20)]
    pw = [""] * 16
    for i in range(16):
        v = vals[i]
        sel = v % 4
        if sel == 0:
            pw[i] = _UPPER[(v * 2) % 17]
        elif sel == 1:
            pw[i] = _LOWER[(v * 2 + 1) % 17]
        elif sel == 2:
            pw[i] = _DIGIT[6 - (v % 7)]
        else:
            pw[i] = _SYMBOL[4 - (v % 5)]
    pos = [(p + 1) % 16 for p in vals[16:20]]
    used, uniq = set(), []
    for p in pos:
        while p in used:
            p = (p + 1) % 16
        used.add(p)
        uniq.append(p)
    pw[uniq[0]] = _UPPER[(vals[16] * 2) % 17]
    pw[uniq[1]] = _LOWER[(vals[17] * 2 + 1) % 17]
    pw[uniq[2]] = _DIGIT[6 - (vals[18] % 7)]
    pw[uniq[3]] = _SYMBOL[4 - (vals[19] % 5)]
    return "".join(pw)


def gen_telnet(mac: str) -> str:
    """Password CLI telnet FiberHome: Fh@ + 6 karakter terakhir MAC."""
    mac = mac.strip().upper()
    if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac):
        raise ValueError("format MAC salah, contoh: AA:BB:CC:DD:EE:FF")
    return "Fh@" + mac.replace(":", "")[-6:]


# --- Decoder config backup --------------------------------------------------
_PW_RE = re.compile(
    r'(?i)((?:Web|SUser|Super|Config|VoIP|PP[Pp][Oo][Ee]|TR0?69|Cwmp|'
    r'WAN|SSID|WLAN|LAN)?(?:SuperAdmin|SuperUser|Admin|User)?'
    r'(?:Password|PassPhrase|KeyPassPhrase|TempPassphrase|Secret|'
    r'AuthPassword|PWD|Passwd))(?:[\s:=]+["\x27]?([^"\x27\s,;<>)]+|'
    r'[A-Fa-f0-9]{16,}))', re.IGNORECASE)


def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    n = sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13))
    return n / len(b)


def _pick_text(raw: bytes) -> bytes:
    """Pilih versi teks config: mentah atau hasil XOR 9527 (mana yang terbaca)."""
    cand = [raw, xor_decrypt(raw)]
    best, best_ratio = cand[0], 0.0
    for c in cand:
        r = _printable_ratio(c)
        if r > best_ratio:
            best, best_ratio = c, r
    return best


def _try_password_decode(value: str, mac6: str = "") -> dict:
    """Coba baca nilai password: plaintext, AES-ECB, atau AES-CBC."""
    v = value.strip()
    v = v.strip('"').strip("'")
    if not v or v.lower() in ("n/a", "null", "none", "-", "0"):
        return {"raw": value, "plain": ""}
    # sudah plaintext (ASCII normal tanpa karakter aneh)
    if re.fullmatch(r"[ -~]{4,64}", v) and not re.fullmatch(r"[A-Fa-f0-9]{16,}", v):
        return {"raw": value, "plain": v}
    if re.fullmatch(r"[A-Fa-f0-9]+", v) and len(v) >= 32 and len(v) % 32 == 0:
        try:
            data = binascii.unhexlify(v)
        except Exception:
            return {"raw": value, "plain": ""}
        for key in (AES_KEY_ECB, AES_KEY_CBC):
            out = _aes(data, key, None, decrypt=True)     # AES-ECB
            if _printable_ratio(out) > 0.9 and out:
                try:
                    return {"raw": value, "plain": out.decode("utf-8", "replace").strip()}
                except Exception:
                    continue
        out = _aes(data, AES_KEY_CBC, AES_KEY_CBC, decrypt=True)   # AES-CBC login
        if _printable_ratio(out) > 0.9 and out:
            try:
                return {"raw": value, "plain": out.decode("utf-8", "replace").strip()}
            except Exception:
                pass
        return {"raw": value, "plain": ""}
    return {"raw": value, "plain": ""}


def decode_text(text: bytes) -> list:
    """Ekstrak semua field password + hasil dekripsi dari teks config."""
    found = []
    s = text.decode("utf-8", "replace")
    for m in _PW_RE.finditer(s):
        name, val = m.group(1), m.group(2)
        if not val:
            continue
        if len(val) > 256:
            continue
        res = _try_password_decode(val)
        if res.get("plain"):
            found.append({"name": name, **res})
    # dedup
    seen, out = set(), []
    for it in found:
        k = (it["name"].lower(), it["plain"])
        if k in seen:
            continue
        seen.add(k)
        out.append(it)
    return out


def decode_file(path: str, dump_to: str | None = None) -> dict:
    with open(path, "rb") as f:
        raw = f.read()
    text = _pick_text(raw)
    readable = text.decode("utf-8", "replace")
    found = decode_text(text)
    if dump_to:
        with open(dump_to, "w", encoding="utf-8") as f:
            f.write(readable)
    return {
        "size": len(raw),
        "layered": text is not raw,          # True = XOR 9527 dipakai
        "printable_ratio": round(_printable_ratio(text), 3),
        "passwords": found,
        "dump": dump_to,
    }


# --- Probe Telnet (kredensial pabrik perangkat sendiri, bukan brute force) ---
TELNET_CANDIDATES = [
    ("gpon", ""),      # password diisi dari MAC (Fh@MAC6 / superadmin)
    ("root", ""),
    ("admin", ""),
    ("gepon", ""),
    ("user", ""),
]


def _recv_until(sock: socket.socket, patterns: dict, timeout: float = 2.5) -> tuple[str, str]:
    """Baca sampai salah satu pola cocok. Return (key, teks yang terbaca)."""
    sock.settimeout(0.3)
    buf = b""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            part = sock.recv(1024)
        except socket.timeout:
            continue
        except OSError:
            break
        if not part:
            break
        buf += part
        txt = buf.decode("utf-8", "replace")
        for key, rx in patterns.items():
            if re.search(rx, txt):
                return key, txt
    txt = buf.decode("utf-8", "replace")
    for key, rx in patterns.items():
        if re.search(rx, txt):
            return key, txt
    return "", txt


def _build_candidates(mac6: str, superadmin: str) -> list:
    pws = []
    if superadmin:
        pws.append(superadmin)
    if mac6:
        pws.append("Fh@" + mac6)
    pws.extend(["gpon", "root", "1234", "admin"])
    pairs = []
    for user in ("gpon", "root", "admin", "gepon", "user"):
        for pw in pws:
            pairs.append((user, pw))
    # versi yang paling mungkin didahulukan
    order = []
    preferred = {p for p in (f"Fh@{mac6}" if mac6 else "", superadmin, "gpon") if p}
    for user, pw in pairs:
        if user == "gpon" and pw in preferred:
            order.insert(0 if mac6 and pw == "Fh@" + mac6 else len(order), (user, pw))
    seen, uniq = set(), []
    for p in order + pairs:
        if p in seen:
            continue
        seen.add(p)
        uniq.append(p)
    return uniq


def probe_telnet(ip: str, port: int = 23, mac: str | None = None,
                 superadmin: str | None = None, timeout: float = 3.0) -> dict:
    """Coba kredensial; hentikan di kredensial pertama yang diterima."""
    mac6 = (mac or "").replace(":", "")[-6:]
    if superadmin is None and mac:
        try:
            superadmin = gen_superadmin(mac)
        except ValueError:
            superadmin = ""
    cands = _build_candidates(mac6 or "", superadmin or "")
    res = {"ip": ip, "port": port, "ok": False, "user": "", "password": "",
           "prompt": "", "tried": 0, "note": ""}
    LOGIN = {"login": r"(?i)(login|username|user name)\s*[:>]",
             "password": r"(?i)password\s*[:>]",
             "ready": r"(?i)(busybox|welcome|shell)"}
    for user, pw in cands:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((ip, port)) != 0:
                res["note"] = "port tidak terjangkau"
                break
            key, _b = _recv_until(sock, {"login": LOGIN["login"], "password": LOGIN["password"]}, 2.0)
            res["tried"] += 1
            if key == "login":
                sock.sendall((user + "\r\n").encode())
                key2, _b2 = _recv_until(sock, LOGIN, 2.0)
                if key2 == "password":
                    sock.sendall((pw + "\r\n").encode())
                else:
                    sock.sendall(("\r\n").encode())
            elif key == "password":
                sock.sendall((pw + "\r\n").encode())
            else:
                continue
            key3, out = _recv_until(sock, {
                "bad": r"(?i)(incorrect|invalid|failed|denied|wrong|password error|try again)",
                "ok": r"(?i)(Config\s*#|WAP[>-]|User[>-]|\b[#>]\s*$|busybox|welcome)"}, 3.0)
            if key3 == "ok":
                res.update({"ok": True, "user": user, "password": pw,
                            "prompt": out.strip().splitlines()[-1][:80] if out.strip() else ""})
                break
        except OSError as exc:
            res["note"] = str(exc)
            break
        finally:
            try:
                sock.close()
            except OSError:
                pass
    if not res["ok"] and not res["note"]:
        res["note"] = "tidak ada kredensial yang diterima di detik ini"
    return res


# --- CLI ---------------------------------------------------------------------
def _red(s: str) -> str:
    return s


def main() -> int:
    ap = argparse.ArgumentParser(prog="ont_fiberhome",
                                 description="Alat bantu ONT FiberHome milik sendiri.")
    sub = ap.add_subparsers(dest="cmd")

    p_decode = sub.add_parser("decode", help="baca config backup terenkripsi")
    p_decode.add_argument("file", nargs="?", help="path file config (atau -.hex untuk HEX)")
    p_decode.add_argument("--hex", dest="hexval", help="dekripsi satu nilai password hex AES")
    p_decode.add_argument("--dump", metavar="OUT", help="tulis teks config terbaca ke file")

    p_gen = sub.add_parser("genpass", help="generate password dari MAC")
    p_gen.add_argument("mac", help="MAC perangkat, contoh AA:BB:CC:DD:EE:FF")

    p_probe = sub.add_parser("probe", help="coba kredensial telnet pabrik perangkat sendiri")
    p_probe.add_argument("ip", help="IP ONT, contoh 192.168.1.1")
    p_probe.add_argument("--port", type=int, default=23)
    p_probe.add_argument("--mac", help="MAC 6 byte (opsional, biar password cocok)")
    p_probe.add_argument("--superadmin", help="password superadmin (opsional)")

    args = ap.parse_args()
    if args.cmd == "decode":
        if args.hexval:
            res = _try_password_decode(args.hexval)
            print("nilai HEX :", args.hexval)
            print("dekripsi  :", res.get("plain") or "(tidak dapat dibaca / bukan hex AES fiberhome)")
            return 0
        if not args.file:
            ap.error("decode butuh <file> atau --hex")
        res = decode_file(args.file, args.dump)
        print(f"file      : {args.file}")
        print(f"ukuran    : {res['size']} byte | lapis XOR 9527: {'ya' if res['layered'] else 'tidak'} "
              f"| printable: {res['printable_ratio']}")
        if args.dump:
            print(f"teks utuh -> {args.dump}")
        if not res["passwords"]:
            print("Tidak ada field password yang terbaca. Coba --dump lalu periksa teksnya,")
            print("atau pakai: decode --hex <nilai_di_config>")
        else:
            print("\nPassword yang bisa dibaca:")
            for it in res["passwords"]:
                print(f"  {it['name']:<24} -> {it['plain']}")
        return 0

    if args.cmd == "genpass":
        try:
            print("MAC        :", args.mac.strip().upper())
            print("superadmin :", gen_superadmin(args.mac))
            print("telnet(CLI):", gen_telnet(args.mac))
        except ValueError as e:
            print("error:", e)
            return 1
        return 0

    if args.cmd == "probe":
        mac = args.mac
        if not mac and sys.stdin.isatty():
            mac = input("MAC perangkat (opsional, contoh A0:98:05:12:34:56) [Enter=lewati]: ").strip()
            mac = mac or None
        su = args.superadmin
        r = probe_telnet(args.ip, args.port, mac=mac, superadmin=su)
        print(f"target   : {args.ip}:{args.port}")
        print(f"status   : {'BERHASIL' if r['ok'] else 'gagal'} (percobaan {r['tried']})")
        if r["ok"]:
            print(f"user/pass: {r['user']} / {r['password']}")
            print(f"prompt   : {r['prompt']}")
            print("Lanjut dengan perintah: ontctl root <IP> --user ... --pass ...")
        else:
            print("note     :", r["note"] or "-")
            print("Port 23 mungkin masih tertutup -> aktifkan dulu lewat web admin,")
            print("atau jalankan: ontctl enable <IP>")
        return 0

    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
