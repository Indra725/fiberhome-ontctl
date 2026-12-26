#!/data/data/com.termux/files/usr/bin/bash
# Installer ontctl (kontrol ONT milik sendiri) untuk Termux.
# Jalankan sekali: bash install-ontctl.sh
set -u
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
SHORTCUTS="$HOME/.shortcuts"

say() { printf '\n[+] %s\n' "$*"; }

say "Memasang paket dasar (telnet expect curl python) ..."
pkg update -y >/dev/null 2>&1 || true
pkg install -y telnet expect curl python >/dev/null 2>&1 || {
  echo "[!] sebagian gagal; coba manual: pkg install -y telnet expect curl python"; }

say "Memasang pycryptodome (untuk dekripsi config) ..."
pip install pycryptodome >/dev/null 2>&1 || echo "[!] pycryptodome belum terpasang (fungsi decode butuh ini atau openssl)"

chmod +x "$SELF_DIR/ontctl.sh" "$SELF_DIR/ont-cmd.exp" "$SELF_DIR/ont_fiberhome.py"

# Perintah `ontctl` tersedia di semua sesi Termux
mkdir -p "$PREFIX/bin"
cat > "$PREFIX/bin/ontctl" <<EOF
#!/data/data/com.termux/files/usr/bin/bash
exec "$SELF_DIR/ontctl.sh" "\$@"
EOF
chmod +x "$PREFIX/bin/ontctl"

# Widget satu-tap (opsional)
if [ -z "${1:-}" ] || [ "$1" != "--no-widget" ]; then
  mkdir -p "$SHORTCUTS"
  cat > "$SHORTCUTS/ontctl-detect.sh" <<EOF
#!/data/data/com.termux/files/usr/bin/bash
exec "$SELF_DIR/ontctl.sh" detect
EOF
  chmod +x "$SHORTCUTS/ontctl-detect.sh"
fi

say "Selesai. Coba:"
echo "    ontctl detect"
echo "    ontctl pass --mac <MAC_ONTEKAMU>"
echo "    ontctl status 192.168.1.1"
echo "    ontctl root   192.168.1.1 --consent"
echo "    ontctl uplink ge0/4 192.168.1.1 --consent"
echo "    python3 ont_fiberhome.py decode config.bin --dump config.txt"
