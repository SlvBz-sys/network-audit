#!/usr/bin/env bash
# Неинтрузивный первичный сетевой аудит на Nmap: обнаружение хостов, открытые
# порты top-100, версии сервисов и ограниченный набор «мягких» NSE-скриптов.
#
# Требует явного подтверждения авторизации: --i-am-authorized.
# С --dry-run только печатает команды, ничего не запускает.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: network-audit.sh --scope CIDR --out DIR --i-am-authorized [--rate N] [--dry-run]

  --scope CIDR         сеть для проверки, IPv4 CIDR не шире /16 (например, 192.0.2.0/24)
  --out DIR            каталог для XML/TXT-отчётов и commands.log
  --i-am-authorized    подтверждение, что проверка согласована с владельцем сети
  --rate N             ограничение интенсивности, пакетов/с (1..1000, по умолчанию 100)
  --dry-run            только показать команды, ничего не запускать

Скрипт не выполняет эксплуатацию уязвимостей, перебор паролей, DoS и
потенциально опасные NSE-скрипты.
EOF
}

die() { echo "network-audit: $*" >&2; exit 2; }

SCOPE=""
OUT=""
AUTHORIZED=0
RATE=100
DRY_RUN=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --scope) [[ $# -ge 2 ]] || die "--scope требует значение"; SCOPE=$2; shift 2 ;;
    --out) [[ $# -ge 2 ]] || die "--out требует значение"; OUT=$2; shift 2 ;;
    --i-am-authorized) AUTHORIZED=1; shift ;;
    --rate) [[ $# -ge 2 ]] || die "--rate требует значение"; RATE=$2; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "неизвестный аргумент: $1" ;;
  esac
done

[[ -n "$SCOPE" ]] || { usage >&2; die "не указан --scope"; }
[[ -n "$OUT" ]] || { usage >&2; die "не указан --out"; }
[[ "$AUTHORIZED" -eq 1 ]] || die "нужно подтверждение --i-am-authorized (проверка согласована с владельцем сети)"
[[ "$RATE" =~ ^[0-9]+$ ]] && (( RATE >= 1 && RATE <= 1000 )) || die "--rate: целое 1..1000"

# Проверка CIDR: IPv4/префикс, префикс не шире /16.
if [[ ! "$SCOPE" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]{1,2})$ ]]; then
  die "--scope должен быть IPv4 CIDR, например 192.0.2.0/24"
fi
IP=${SCOPE%/*}
PREFIX=${SCOPE#*/}
[[ "$PREFIX" -ge 16 && "$PREFIX" -le 32 ]] || die "слишком широкая область: префикс должен быть /16../32"
IFS=. read -r o1 o2 o3 o4 <<< "$IP"
for o in "$o1" "$o2" "$o3" "$o4"; do
  [[ "$o" =~ ^[0-9]+$ ]] && (( 10#$o <= 255 )) || die "некорректный IP в --scope: $IP"
done

# Только «мягкие» скрипты: баннеры, протоколы SMB, TLS/SSH-алгоритмы,
# HTTP-методы/заголовки, анонимный FTP (без записи), DNS recursion, NTLM-инфо RDP.
SAFE_SCRIPTS='banner,smb-protocols,smb2-security-mode,smb-os-discovery,ftp-anon,ftp-syst,http-methods,http-headers,ssl-enum-ciphers,ssh2-enum-algos,dns-recursion,rdp-ntlm-info'

mkdir -p "$OUT"
OUT=$(realpath "$OUT")
LOG="$OUT/commands.log"

run() {
  local -a cmd=("$@")
  echo "$ ${cmd[*]}" | tee -a "$LOG"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    return 0
  fi
  "${cmd[@]}" 2>&1 | tee -a "$LOG"
}

if [[ "$DRY_RUN" -eq 0 ]]; then
  command -v nmap >/dev/null || die "nmap не найден в PATH"
  {
    echo "# date: $(date -Is)"
    echo "# scope: $SCOPE"
    echo "# mode: non-intrusive, safe scripts only"
  } >> "$LOG"
fi

# 1. Обнаружение хостов (ICMP/ARP/TCP — по усмотрению nmap).
run nmap -sn "$SCOPE" -oX "$OUT/01-hosts.xml" -oN "$OUT/01-hosts.txt"

# 2. Открытые порты (connect-скан, top-100, вежливый тайминг, ограничение скорости).
run nmap -Pn -sT --top-ports 100 --open -T2 --max-rate "$RATE" \
  "$SCOPE" -oX "$OUT/02-ports.xml" -oN "$OUT/02-ports.txt"

# 3. Версии сервисов и мягкие NSE-проверки.
run nmap -Pn -sT --top-ports 100 --open -T2 --max-rate "$RATE" \
  -sV --version-light --script "$SAFE_SCRIPTS" \
  "$SCOPE" -oX "$OUT/03-services-safe.xml" -oN "$OUT/03-services-safe.txt"

echo "Done. Results: $OUT"
