#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
# ontctl - kontrol ONT MILIK SENDIRI lewat Termux (Wi-Fi) / laptop (kabel LAN)
#
# Subperintah:
#   ontctl detect [IP]                temukan + fingerprint ONT, baca MAC
#   ontctl status [IP]                cek port 23/22/80 + banner
#   ontctl pass  --mac AA:BB:..:FF    generate password perangkat (web+telnet)
#   ontctl enable [IP] [--consent]    cek & panduan aktifkan Telnet di web admin
#   ontctl root   [IP] [--user U --pass P] [--mac ..] [--consent]
#                                     probe lalu buka shell/CLI telnet interaktif
#   ontctl uplink [PORT] [IP] [--revert] [--user U --pass P] [--mac ..] [--consent]
#                                     pindahkan uplink PON -> port LAN via CLI
#   ontctl wan show [IP] [--consent]
#   ontctl wan add <TYPE> [IP] [--name N] [--vlan V] [--user U] [--pass P]
#                         [--ip A] [--mask M] [--gw G] [--dns D] [--ports P1,P2]
#                         [--cmds "cli1\ncli2"] [--teluser U --telpass P] [--consent]
#                         TYPE = pppoe | dhcp | static | bridge
#   ontctl wan del <NAME> [IP] [--consent]
#                                     buat/hapus WAN (PERMANEN via write memory)
#   ontctl help
#
# Etika: HANYA untuk perangkat yang Anda miliki / kelola resmi. Tidak ada
# brute force massal / backdoor / pemindaian lintas-perangkat. Kredensial yang
# dipakai adalah kredensial pabrik perangkat Anda sendiri.
# =============================================================================
set -u
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
PY="$SELF_DIR/ont_fiberhome.py"
EXP="$SELF_DIR/ont-cmd.exp"
LOG_DIR="$SELF_DIR/logs"
mkdir -p "$LOG_DIR"

GATEWAYS="192.168.1.1 192.168.100.1 192.168.8.1 192.168.3.1 10.0.0.1 192.168.0.1"
CONSENT=0
MAC=""
UNAME=""
PW=""
export ONT_ACT=apply

say() { printf '\n[+] %s\n' "$*"; }
warn() { printf '\n[!] %s\n' "$*"; }
die()  { printf '\n[x] %s\n' "$*" >&2; exit 1; }

usage() { awk 'NR>1 && /^#/{print substr($0,3)} NR>1 && !/^#/{exit}' "$0"; }

need_prog() {
  for p in "$@"; do
    if ! command -v "$p" >/dev/null 2>&1; then
      if command -v pkg >/dev/null 2>&1; then
        say "Memasang $p ..."
        pkg install -y "$p" >/dev/null 2>&1 || die "gagal instal $p (jalankan: pkg install -y $p)"
      else
        die "program '$p' tidak ditemukan. Pasang dulu paket '$p' di sistem Anda."
      fi
    fi
  done
}

consent() {
  local why="$1"
  [ "$CONSENT" = "1" ] && return 0
  warn "Aksi ini mengakses/mengubah PERANGKAT MILIK ANDA: $why"
  read -r -p "Ketik 'ya' untuk konfirmasi kepemilikan: " ans
  [ "$ans" = "ya" ] || die "dibatalkan. Tambahkan --consent untuk non-interaktif."
}

pick_ip() {
  local want="${1:-}"
  if [ -n "$want" ]; then echo "$want"; return 0; fi
  # gateway default
  local gw
  gw="$(ip route 2>/dev/null | awk '/^default/{print $3; exit}')"
  if [ -n "$gw" ]; then
    # pastikan ada yang hidup
    for ip in "$gw" $GATEWAYS; do
      if timeout 1 bash -c "echo > /dev/tcp/$ip/80" 2>/dev/null; then echo "$ip"; return; fi
    done
    echo "$gw"
  else
    echo "192.168.1.1"
  fi
}

fingerprint() {
  local ip="$1"
  local title server
  title="$(curl -s -m 4 -H 'User-Agent: Mozilla/5.0' "http://$ip/" 2>/dev/null \
      | tr -d '\0' | grep -ioP '(?is)<title>.*?</title>' | head -1 \
      | sed -E 's/<[^>]+>//g' | cut -c1-120)"
  server="$(curl -s -m 4 -I "http://$ip/" 2>/dev/null | awk -F': ' 'tolower($1)=="server"{print $2; exit}' | tr -d '\r')"
  echo "  web       : http://$ip  (server: ${server:-?})"
  [ -n "$title" ] && echo "  judul     : $title"
  # model / vendor sederhana
  echo "$title$server" | grep -qiE 'fiberhome|hg6145|hg6245' && echo "  vendor    : FiberHome (kemungkinan)"
  echo "$title$server" | grep -qiE 'huawei|echolife' && echo "  vendor    : Huawei (kemungkinan)"
  echo "$title$server" | grep -qiE 'zte|zxhn' && echo "  vendor    : ZTE (kemungkinan)"
}

arp_mac() {
  local ip="$1"
  local mac
  mac="$(ip neigh show "$ip" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i ~ /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/){print $i; exit}}')"
  [ -n "$mac" ] && echo "$mac" | tr 'a-z' 'A-Z'
}

port_open() {
  local ip="$1" port="$2"
  timeout 2 bash -c "echo > /dev/tcp/$ip/$port" 2>/dev/null && echo open || echo closed
}

cmd_detect() {
  local ip; ip="$(pick_ip "${1:-}")"; [ -z "$ip" ] && ip=192.168.1.1
  say "Target ONT: $ip"
  fingerprint "$ip"
  local mac; mac="$(arp_mac "$ip")"
  if [ -n "$mac" ]; then
    echo "  MAC       : $mac  (pakai: ontctl pass --mac $mac)"
  else
    echo "  MAC       : (tidak terlihat di ARP; lihat stiker perangkat / cek status WAN)"
  fi
  local t23 t80 t22
  t23="$(port_open "$ip" 23)"; t80="$(port_open "$ip" 80)"; t22="$(port_open "$ip" 22)"
  echo "  port 23 (telnet) : $t23   | port 80 (web) : $t80   | port 22 (ssh) : $t22"
}

cmd_status() {
  local ip; ip="$(pick_ip "${1:-}")"
  say "Status $ip"
  local t23 t80 t22
  t23="$(port_open "$ip" 23)"; t80="$(port_open "$ip" 80)"; t22="$(port_open "$ip" 22)"
  echo "  port 23 (telnet): $t23"
  echo "  port 80 (web)   : $t80"
  echo "  port 22 (ssh)   : $t22"
  [ "$t23" = "open" ] && echo "  -> telnet terbuka: jalankan 'ontctl root $ip --consent'"
  if [ "$t23" = "closed" ]; then
    echo "  -> port 23 tertutup. Cara:"
    echo "       1) login web admin, buka menu Security > ACL Settings / LAN Service"
    echo "       2) aktifkan Telnet switch, lalu jalankan 'ontctl root $ip --consent'"
    echo "       atau jalankan 'ontctl enable $ip' untuk panduan + cek otomatis."
  fi
}

cmd_pass() {
  local mac=""
  while [ $# -gt 0 ]; do
    case "$1" in --mac) mac="${2:-}"; shift 2 ;; *) shift ;; esac
  done
  if [ -z "$mac" ]; then
    mac="$(arp_mac "$(pick_ip '')" 2>/dev/null)"
  fi
  if [ -z "$mac" ]; then
    warn "MAC belum diketahui. Pilih: 1) stiker di perangkat, 2) 'ontctl detect'"
    echo "contoh: ontctl pass --mac A0:98:05:12:34:56"
    return 1
  fi
  echo "  MAC perangkat : $mac"
  python3 "$PY" genpass "$mac" | sed 's/^/  /'
}

cmd_enable() {
  local ip; ip="$(pick_ip "${1:-}")"
  consent "membuka akses telnet di perangkat Anda"
  say "Memeriksa $ip ..."
  local t23; t23="$(port_open "$ip" 23)"
  if [ "$t23" = "open" ]; then
    say "Port 23 SUDAH terbuka. Langsung: ontctl root $ip --consent"
    return 0
  fi
  say "Port 23 masih tertutup. Ikuti panduan di web admin (login dgn admin super):"
  echo "   1) Buka http://$ip  -> login pakai user admin super"
  echo "      (password admin: ontctl pass --mac <MAC>  -> baris 'superadmin')"
  echo "   2) Menu  Security > ACL Settings  (atau: LAN Service / Remote Access)"
  echo "   3) Beri centang/Enable pada  Telnet  (LAN side), lalu Apply."
  echo "   4) Kembali ke Termux, jalankan:  ontctl root $ip --consent"
  say "Menunggu port 23 (maks 120 detik)... bisa Anda buka sekarang di browser."
  local n=0
  while [ "$n" -lt 40 ]; do
    if [ "$(port_open "$ip" 23)" = "open" ]; then
      say "Port 23 TERBUKA. Jalankan: ontctl root $ip --consent"
      return 0
    fi
    n=$((n+1)); sleep 3
  done
  warn "Waktu habis. Setelah switch aktif di webadmin, jalankan lagi."
}

resolve_creds() {
  # resolve_creds IP [--user U --pass P --mac M] ; set global ONT_USER/ONT_PASS
  local ip="$1"; shift
  local UNAME="" PW="" MAC=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --user) UNAME="${2:-}"; shift 2 ;;
      --pass) PW="${2:-}"; shift 2 ;;
      --mac)  MAC="${2:-}"; shift 2 ;;
      *) shift ;;
    esac
  done
  [ -z "$MAC" ] && MAC="$(arp_mac "$ip")"
  if [ -n "$UNAME" ] && [ -n "$PW" ]; then
    export ONT_USER="$UNAME" ONT_PASS="$PW"
    return 0
  fi
  say "Mencari kredensial pabrik perangkat (probe)..."
  local out
  out="$(python3 "$PY" probe "$ip" ${MAC:+--mac "$MAC"} 2>&1)"
  echo "$out" | sed 's/^/    /'
  export ONT_USER="$(echo "$out" | sed -n 's/^user\/pass: \([^ ]*\) \/ \(.*\)$/\1/p' | head -1)"
  export ONT_PASS="$(echo "$out"   | sed -n 's/^user\/pass: \([^ ]*\) \/ \(.*\)$/\2/p' | head -1)"
  if [ -z "${ONT_USER:-}" ] || [ -z "${ONT_PASS:-}" ]; then
    warn "Kredensial tidak ditemukan otomatis. Coba:"
    warn "  ontctl pass --mac <MAC>  lalu   ontctl root $ip --user gpon --pass 'Fh@XXXXXX'"
    return 1
  fi
}

cmd_root() {
  local ip="" rest=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --user|--pass|--mac) rest+=("$1" "${2:-}"); shift 2 ;;
      *)
        if [ -z "$ip" ]; then ip="$1"; fi
        shift ;;
    esac
  done
  ip="$(pick_ip "$ip")"
  consent "membuka shell/CLI telnet root di perangkat Anda"
  need_prog telnet expect python3
  resolve_creds "$ip" "${rest[@]}" || return 1
  export ONT_HOST="$ip" ONT_PORT=23 ONT_USER ONT_PASS ONT_MODE=root ONT_LAN=ge0/1
  say "Membuka shell telnet $ip sebagai ${ONT_USER} (ketik exit untuk keluar)..."
  expect -f "$EXP" 2>&1 | tee -a "$LOG_DIR/ontctl-$(date +%Y%m%d-%H%M%S).log"
}

cmd_uplink() {
  local lan="ge0/1" ip="" act="apply" rest=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --revert) act="revert"; shift ;;
      --lan) lan="${2:-ge0/1}"; shift 2 ;;
      --user|--pass|--mac) rest+=("$1" "${2:-}"); shift 2 ;;
      *)
        if [ -z "$ip" ] && [[ "$1" == *.* ]]; then ip="$1"
        else lan="$1"; fi
        shift ;;
    esac
  done
  [ -z "$ip" ] && ip="$(pick_ip '')"
  consent "memindahkan uplink PON->LAN ($act) di perangkat Anda"
  need_prog telnet expect python3
  resolve_creds "$ip" "${rest[@]}" || return 1

  export ONT_HOST="$ip" ONT_PORT=23 ONT_USER ONT_PASS ONT_MODE=uplink ONT_LAN="$lan" ONT_ACT="$act"
  say "Uplink $act -> port LAN $lan di $ip ..."
  expect -f "$EXP" 2>&1 | tee -a "$LOG_DIR/ontctl-uplink-$(date +%Y%m%d-%H%M%S).log"
}

cmd_wan() {
  local sub="${1:-show}"; shift
  local ip="" wtype="pppoe"
  local wname="" wvlan="0" wuser="" wpass=""
  local wip="" wmask="" wgw="" wdns="" wports="" wmtu="" wcmds=""
  local rest=()
  while [ $# -gt 0 ]; do
    case "$1" in
      show|add|del) sub="$1"; shift ;;
      --name)  wname="${2:-}";  shift 2 ;;
      --vlan)  wvlan="${2:-0}"; shift 2 ;;
      --user)  wuser="${2:-}";  shift 2 ;;
      --pass)  wpass="${2:-}";  shift 2 ;;
      --ip)    wip="${2:-}";    shift 2 ;;
      --mask)  wmask="${2:-}";  shift 2 ;;
      --gw)    wgw="${2:-}";    shift 2 ;;
      --dns)   wdns="${2:-}";   shift 2 ;;
      --mtu)   wmtu="${2:-}";   shift 2 ;;
      --ports) wports="${2:-}"; shift 2 ;;
      --cmds)  wcmds="${2:-}";  shift 2 ;;
      --mac)   rest+=("$1" "${2:-}"); shift 2 ;;
      --teluser) rest+=("--user" "${2:-}"); shift 2 ;;
      --telpass) rest+=("--pass" "${2:-}"); shift 2 ;;
      *)
        case "$sub" in
          add)
            if [[ "$1" =~ ^(pppoe|dhcp|static|bridge)$ ]]; then wtype="$1"
            elif [ -z "$ip" ] && [[ "$1" == *.* ]]; then ip="$1"
            else warn "argumen tak dikenal: $1"; fi ;;
          del) if [ -z "$wname" ]; then wname="$1"; elif [ -z "$ip" ] && [[ "$1" == *.* ]]; then ip="$1"; fi ;;
          show) if [ -z "$ip" ] && [[ "$1" == *.* ]]; then ip="$1"; fi ;;
        esac
        shift ;;
    esac
  done
  [ -z "$ip" ] && ip="$(pick_ip '')"
  need_prog telnet expect python

  case "$sub" in
    show)
      say "Membaca status WAN di $ip (read-only)..."
      resolve_creds "$ip" "${rest[@]}" || return 1
      export ONT_HOST="$ip" ONT_PORT=23 ONT_USER ONT_PASS ONT_MODE=wan ONT_WAN_ACT=show
      expect -f "$EXP" 2>&1 | tee "$LOG_DIR/ontctl-wan-show-$(date +%Y%m%d-%H%M%S).log"
      ;;
    add)
      consent "menambah/mengubah koneksi WAN type=$wtype di perangkat Anda"
      resolve_creds "$ip" "${rest[@]}" || return 1
      [ -z "$wname" ] && wname="INTERNET_R_VID_${wvlan}"
      export ONT_HOST="$ip" ONT_PORT=23 ONT_USER ONT_PASS ONT_MODE=wan \
             ONT_WAN_ACT=add ONT_WAN_TYPE="$wtype" ONT_WAN_NAME="$wname" \
             ONT_WAN_VLAN="$wvlan" ONT_WAN_USER="$wuser" ONT_WAN_PASS="$wpass" \
             ONT_WAN_IP="$wip" ONT_WAN_NETMASK="$wmask" ONT_WAN_GW="$wgw" \
             ONT_WAN_DNS="$wdns" ONT_WAN_MTU="$wmtu" ONT_WAN_PORTS="$wports"
      [ -n "$wcmds" ] && export ONT_WAN_CMDS="$wcmds"
      say "WAN add type=$wtype name=$wname vlan=$wvlan di $ip (permanen)..."
      expect -f "$EXP" 2>&1 | tee "$LOG_DIR/ontctl-wan-add-$wtype-$(date +%Y%m%d-%H%M%S).log"
      ;;
    del)
      [ -z "$wname" ] && { warn "tentukan nama WAN: ontctl wan del <NAME> [IP]"; return 1; }
      consent "menghapus koneksi WAN '$wname' di perangkat Anda"
      resolve_creds "$ip" "${rest[@]}" || return 1
      export ONT_HOST="$ip" ONT_PORT=23 ONT_USER ONT_PASS ONT_MODE=wan \
             ONT_WAN_ACT=del ONT_WAN_NAME="$wname"
      [ -n "$wcmds" ] && export ONT_WAN_CMDS="$wcmds"
      say "WAN del '$wname' di $ip (permanen)..."
      expect -f "$EXP" 2>&1 | tee "$LOG_DIR/ontctl-wan-del-$(date +%Y%m%d-%H%M%S).log"
      ;;
  esac
}



main() {
  [ $# -eq 0 ] && { usage; return 0; }
  local args=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --consent) CONSENT=1; shift ;;
      help|-h|--help) usage; return 0 ;;
      *) args+=("$1"); shift ;;
    esac
  done
  [ ${#args[@]} -eq 0 ] && { usage; return 0; }
  local cmd="${args[0]}"
  local rest=("${args[@]:1}")
  case "$cmd" in
    detect)  cmd_detect "${rest[@]}" ;;
    status)  cmd_status "${rest[@]}" ;;
    pass)    cmd_pass "${rest[@]}" ;;
    enable)  cmd_enable "${rest[@]}" ;;
    root)    cmd_root "${rest[@]}" ;;
    uplink)  cmd_uplink "${rest[@]}" ;;
    wan)     cmd_wan "${rest[@]}" ;;
    *)       usage ;;
  esac
}

main "$@"
