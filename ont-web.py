#!/usr/bin/env python3
"""
ont-web.py - Web UI (blue theme + DAFFIYANER) untuk ontctl.
Murni stdlib (tanpa pip tambahan): server HTTP lokal + API.
  Jalankan:  python3 ont-web.py            (default port 8080)
             python3 ont-web.py --port 9000 --host 0.0.0.0
Buka browser: http://127.0.0.1:8080  (di HP: http://<IP-ponsel>:8080)
Etika: hanya perangkat milik sendiri; tombol merubah perangkat butuh centang
kepemilikan (consent) di halaman.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

if getattr(sys, "frozen", False):
    BUNDLE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(sys.executable)))
    BASE = os.path.dirname(os.path.abspath(sys.executable))
else:
    BUNDLE_DIR = os.path.dirname(os.path.abspath(__file__))
    BASE = BUNDLE_DIR

for _p in (BUNDLE_DIR, BASE):
    if _p not in sys.path:
        sys.path.insert(0, _p)
try:
    import ont_fiberhome as fh
except Exception:  # pragma: no cover
    fh = None

GATEWAYS = ["192.168.1.1", "192.168.100.1", "192.168.8.1", "192.168.3.1", "10.0.0.1"]
UA = "Mozilla/5.0 (Linux; Android) AppleWebKit/537.36 Chrome/120 Mobile"

# ---- util jaringan -----------------------------------------------------------
def port_state(ip: str, port: int, timeout: float = 2.0) -> str:
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.close()
        return "open"
    except OSError:
        return "closed"


def banner(ip: str, port: int, wait: float = 1.2) -> str:
    try:
        s = socket.create_connection((ip, port), timeout=2.0)
        s.settimeout(0.3)
        buf = b""
        end = time.monotonic() + wait
        while time.monotonic() < end and len(buf) < 2048:
            try:
                part = s.recv(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            if not part:
                break
            buf += part
        s.close()
        return "".join(chr(b) if 32 <= b < 127 or b in (9, 10) else " " for b in buf).strip()[:180]
    except OSError:
        return ""


def http_title(ip: str, port: int = 80) -> dict:
    for scheme in ("http", "https"):
        url = f"{scheme}://{ip}:{port}/"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
            with urllib.request.urlopen(req, timeout=4) as r:
                body = r.read(200000).decode("utf-8", "replace")
                m = re.search(r"(?is)<title>(.*?)</title>", body)
                return {"ok": True, "scheme": scheme, "server": r.headers.get("Server") or "",
                        "title": (m.group(1).strip()[:120] if m else "")}
        except Exception:
            continue
    return {"ok": False, "scheme": "http", "server": "", "title": ""}


def local_gateway_candidates() -> list[str]:
    out = []
    try:
        r = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=3)
        for line in r.stdout.splitlines():
            if line.startswith("default"):
                parts = line.split()
                if len(parts) >= 3:
                    out.append(parts[2])
    except Exception:
        pass
    for g in out + GATEWAYS:
        if g not in out:
            out.append(g)
    return out[:8]


def arp_mac(ip: str) -> str:
    try:
        r = subprocess.run(["ip", "neigh", "show", ip], capture_output=True, text=True, timeout=3)
        m = re.search(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", r.stdout)
        return m.group(0).upper() if m else ""
    except Exception:
        return ""

# ---- task runner sederhana ---------------------------------------------------
class Task:
    def __init__(self, name: str):
        self.name = name
        self.log = []
        self.done = False
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        try:
            self.work()
        except Exception as e:  # noqa: BLE001
            self.write(f"[error] {e}")
        self.done = True

    def work(self):  # override
        pass

    def write(self, line: str):
        self.log.append(str(line))
        if len(self.log) > 400:
            self.log = self.log[-400:]

    def json(self):
        return {"name": self.name, "done": self.done,
                "log": "\n".join(self.log[-120:])}


class CmdTask(Task):
    def __init__(self, name, argv, env=None):
        self.argv, self.env = argv, env
        super().__init__(name)

    def work(self):
        e = dict(os.environ)
        if self.env:
            e.update(self.env)
        self.write("$ " + " ".join(str(a) for a in self.argv))
        p = subprocess.Popen(self.argv, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, env=e)
        for line in p.stdout:
            self.write(line.rstrip())
        p.wait()
        self.write(f"[selesai rc={p.returncode}]")


TASKS: dict[str, Task] = {}


def _run_task(t: Task) -> str:
    key = f"{int(time.time())}-{len(TASKS)}"
    TASKS[key] = t
    return key


# ---- aksi API ----------------------------------------------------------------
def action_detect(ip: str) -> dict:
    http = http_title(ip)
    t23, t22, t80 = (port_state(ip, p) for p in (23, 22, 80))
    mac = arp_mac(ip)
    return {"ip": ip, "web": http, "ports": {"23": t23, "22": t22, "80": t80},
            "mac": mac}


def action_pass(mac: str) -> dict:
    if fh is None:
        return {"ok": False, "error": "modul ont_fiberhome tidak tersedia"}
    mac = (mac or "").strip().upper()
    if not mac or not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac):
        return {"ok": False, "error": "format MAC salah, contoh AA:BB:CC:DD:EE:FF"}
    return {"ok": True, "mac": mac, "superadmin": fh.gen_superadmin(mac),
            "telnet": fh.gen_telnet(mac)}


def action_probe(ip: str, mac: str) -> dict:
    if fh is None:
        return {"ok": False, "user": "", "password": "", "prompt": "", "tried": 0,
                "note": "modul ont_fiberhome tidak tersedia"}
    r = fh.probe_telnet(ip, 23, mac=mac or None)
    return {"ok": r["ok"], "user": r["user"], "password": r["password"],
            "prompt": r["prompt"], "tried": r["tried"], "note": r["note"]}


class EnableTask(Task):
    def __init__(self, ip: str):
        self.ip = ip
        super().__init__("enable-telnet")

    def work(self):
        self.write(f"Target: {self.ip}")
        if port_state(self.ip, 23) == "open":
            self.write("Port 23 SUDAH terbuka. Langsung ke menu Shell/Uplink.")
            return
        self.write("Port 23 masih tertutup. Ikuti di browser web admin (superadmin):")
        self.write("  1) Buka http://{0} -> login admin (password: menu Password)".format(self.ip))
        self.write("  2) Menu: Security > ACL Settings / LAN Service")
        self.write("  3) Enable Telnet (LAN) lalu Apply.")
        self.write("  Menunggu port 23 terbuka (maks 120 detik) ...")
        for _ in range(40):
            if port_state(self.ip, 23) == "open":
                self.write("  -> Port 23 TERBUKA. Lanjut ke Shell / Uplink.")
                return
            time.sleep(3)
        self.write("  Waktu habis. Setelah switch aktif, buka kembali menu ini.")


def action_enable(ip: str) -> str:
    return _run_task(EnableTask(ip))


class MessageTask(Task):
    def __init__(self, name: str, msg: str):
        self.msg = msg
        super().__init__(name)

    def work(self):
        self.write(self.msg)


def action_uplink(ip: str, lan: str, revert: bool) -> str:
    name = "uplink-" + ("revert" if revert else "apply")
    sh = os.path.join(BASE, "ontctl.sh")
    if not os.path.isfile(sh):
        return _run_task(MessageTask(name, "[error] ontctl.sh tidak ditemukan di " + BASE +
                                     " (fitur uplink membutuhkan bash/expect/telnet di Termux/Linux)"))
    bash = shutil.which("bash")
    if not bash:
        return _run_task(MessageTask(name, "[error] bash tidak tersedia di sistem ini "
                                     "(jalankan fitur uplink dari Termux/Linux)"))
    cmd = [bash, sh, "uplink", lan, ip, "--consent"]
    if revert:
        cmd.append("--revert")
    return _run_task(CmdTask(name, cmd))


def action_wan_show(ip: str, mac: str = "") -> str:
    sh = os.path.join(BASE, "ontctl.sh")
    cmd = [sh, "wan", "show", ip, "--consent"]
    if mac:
        cmd += ["--mac", mac]
    return _run_task(CmdTask("wan-show", cmd))


def action_wan_add(ip: str, wtype: str, name: str, vlan: str, user: str,
                   pwd: str, ipa: str, mask: str, gw: str, dns: str,
                   ports: str, cmds: str, mac: str = "") -> str:
    sh = os.path.join(BASE, "ontctl.sh")
    cmd = [sh, "wan", "add", wtype, ip, "--consent"]
    for flag, val in (("--name", name), ("--vlan", vlan), ("--user", user),
                      ("--pass", pwd), ("--ip", ipa), ("--mask", mask),
                      ("--gw", gw), ("--dns", dns), ("--ports", ports)):
        if val:
            cmd += [flag, val]
    if cmds:
        cmd += ["--cmds", cmds]
    if mac:
        cmd += ["--mac", mac]
    return _run_task(CmdTask(f"wan-add-{wtype}", cmd))


def action_wan_del(ip: str, name: str, mac: str = "") -> str:
    sh = os.path.join(BASE, "ontctl.sh")
    cmd = [sh, "wan", "del", name, ip, "--consent"]
    if mac:
        cmd += ["--mac", mac]
    return _run_task(CmdTask("wan-del", cmd))


HANDLERS = {"detect": action_detect, "pass": action_pass, "probe": action_probe,
            "enable": action_enable, "uplink": action_uplink,
            "wan_show": action_wan_show, "wan_add": action_wan_add,
            "wan_del": action_wan_del}

_HTML = os.path.join(BUNDLE_DIR, "web", "index.html")
if os.path.isfile(_HTML):
    with open(_HTML, encoding="utf-8") as _f:
        PAGE = _f.read()
else:
    PAGE = "<h1>DAFFIYANER</h1>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send(self, data: bytes, ctype: str, code: int = 200):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/":
            return self._send(PAGE.encode("utf-8"), "text/html; charset=utf-8")
        if parsed.path == "/api/info":
            return self._json({"app": "DAFFIYANER ONT Controller", "ok": True,
                               "python": sys.version.split()[0],
                               "fh": bool(fh), "time": time.strftime("%H:%M:%S")})
        if parsed.path == "/api/log":
            qs = urllib.parse.parse_qs(parsed.query)
            key = (qs.get("t") or [""])[0]
            t = TASKS.get(key)
            return self._json(t.json() if t else {"error": "task tidak ada"})
        return self._send(b"404 Not Found", "text/plain; charset=utf-8", code=404)

    def do_POST(self):  # noqa
        try:
            ln = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._json({"error": "Content-Length tidak valid"}, 400)
        raw = self.rfile.read(ln)
        if self.path.startswith("/api/action"):
            try:
                data = json.loads(raw)
            except Exception:
                return self._json({"error": "json tidak valid"}, 400)
            action = data.get("action")
            ip = (data.get("ip") or "192.168.1.1").strip()
            if action == "detect":
                return self._json(action_detect(ip))
            if action == "pass":
                return self._json(action_pass(data.get("mac") or ""))
            if action == "probe":
                return self._json(action_probe(ip, data.get("mac") or ""))
            if action in ("enable", "uplink"):
                consent = bool(data.get("consent"))
                if not consent:
                    return self._json({"error": "centang dulu: perangkat ini milik saya",
                                       "need_consent": True}, 400)
                if action == "enable":
                    return self._json({"task": action_enable(ip)})
                lan = data.get("lan") or "ge0/1"
                revert = bool(data.get("revert"))
                return self._json({"task": action_uplink(ip, lan, revert)})
            if action == "wan_show":
                consent = bool(data.get("consent"))
                if not consent:
                    return self._json({"error": "centang dulu: perangkat ini milik saya",
                                       "need_consent": True}, 400)
                return self._json({"task": action_wan_show(ip, data.get("mac") or "")})
            if action == "wan_add":
                consent = bool(data.get("consent"))
                if not consent:
                    return self._json({"error": "centang dulu: perangkat ini milik saya",
                                       "need_consent": True}, 400)
                return self._json({"task": action_wan_add(
                    ip, data.get("wtype") or "pppoe", data.get("name") or "",
                    data.get("vlan") or "", data.get("user") or "",
                    data.get("pwd") or "", data.get("ipa") or "",
                    data.get("mask") or "", data.get("gw") or "",
                    data.get("dns") or "", data.get("ports") or "",
                    data.get("cmds") or "", data.get("mac") or "")})
            if action == "wan_del":
                consent = bool(data.get("consent"))
                if not consent:
                    return self._json({"error": "centang dulu: perangkat ini milik saya",
                                       "need_consent": True}, 400)
                return self._json({"task": action_wan_del(ip, data.get("name") or "", data.get("mac") or "")})
            return self._json({"error": f"aksi tak dikenal: {action}"}, 400)
        if self.path.startswith("/api/upload"):
            if fh is None:
                return self._json({"error": "modul ont_fiberhome tidak tersedia"}, 500)
            try:
                import email.parser
                import email.policy
                ct = self.headers.get("Content-Type") or "multipart/form-data; boundary=x"
                pre = ("MIME-Version: 1.0\r\nContent-Type: " + ct + "\r\n\r\n").encode()
                msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(pre + raw)
                payload = None
                filename = "config.bin"
                for part in msg.walk():
                    if part.get_content_maintype() == "application" or \
                       part.get_filename():
                        payload = part.get_payload(decode=True) or b""
                        filename = os.path.basename(part.get_filename() or "config.bin")
                if not payload:
                    return self._json({"error": "tidak ada file terkirim"}, 400)
                tmp = os.path.join(BASE, ".uploads")
                os.makedirs(tmp, exist_ok=True)
                p = os.path.join(tmp, f"upload_{int(time.time())}.bin")
                with open(p, "wb") as f:
                    f.write(payload)
                res = fh.decode_file(p)
                return self._json(res | {"file": filename})
            except Exception as e:  # noqa: BLE001
                return self._json({"error": str(e)}, 500)
        return self._json({"error": "not found"}, 404)


def main() -> int:
    ap = argparse.ArgumentParser(prog="ont-web",
                                 description="DAFFIYANER ONT Controller (Web UI)")
    ap.add_argument("--host", default="127.0.0.1" if getattr(sys, "frozen", False) else "0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--open", action="store_true", help="buka browser otomatis saat server aktif")
    ap.add_argument("--no-browser", action="store_true", help="jangan buka browser otomatis")
    a = ap.parse_args()
    url = f"http://127.0.0.1:{a.port}"
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    if sys.stdout is not None:
        print(f"DAFFIYANER ONT Controller berjalan di  {url}")
        print("Di HP lain di jaringan sama: http://<IP-ponsel>:8080  (lihat: ip -4 addr)")
    if (a.open or getattr(sys, "frozen", False)) and not a.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
