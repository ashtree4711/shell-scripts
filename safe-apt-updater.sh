#!/usr/bin/env bash
set -Eeuo pipefail

# --- Config -------------------------------------------------
REBOOT_AFTER=false          # true = automatischer Reboot falls nötig
SECURITY_ONLY=false         # true = nur Sicherheitsupdates (unattended-upgrades)
BACKUP_CMD="echo 'TODO: Backup hier einhängen (restic/borg/mysqldump)'" 
LOG_DIR="/var/log/safe-update"
# ------------------------------------------------------------

usage(){ echo "Usage: $0 [--reboot] [--security-only]"; }
for arg in "$@"; do
  case "$arg" in
    --reboot) REBOOT_AFTER=true ;;
    --security-only) SECURITY_ONLY=true ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown arg: $arg"; usage; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Bitte als root ausführen."; exit 1; }
mkdir -p "$LOG_DIR"
LOGFILE="$LOG_DIR/update-$(date +%F-%H%M%S).log"
exec > >(tee -a "$LOGFILE") 2>&1

echo "== Safe Update startet: $(date)"
echo "Host: $(hostname -f)  Kernel: $(uname -r)  Distro: $(. /etc/os-release; echo $PRETTY_NAME)"
echo "RebootAfter=$REBOOT_AFTER  SecurityOnly=$SECURITY_ONLY"

trap 'echo "[!] Fehler in Zeile $LINENO. Abbruch." >&2' ERR

echo "== Schritt 1: Pre-Checks"
command -v apt >/dev/null || { echo "Dieses Skript ist für Debian/Ubuntu (apt)."; exit 1; }
command -v needrestart >/dev/null || echo "Tipp: apt install needrestart (zeigt Neustartbedarf)."
command -v systemctl >/dev/null || true

echo "== Schritt 2: Backups (Hook)"
$BACKUP_CMD || { echo "Backup fehlgeschlagen. Abbruch."; exit 1; }

echo "== Schritt 3: Paketindex + Dry-Run"
apt update
echo "-- Upgradable:"
apt list --upgradable || true
echo "-- Dry-Run upgrade:"
apt -s upgrade | sed -n '1,120p'

if $SECURITY_ONLY; then
  echo "== Schritt 4: Nur Sicherheitsupdates via unattended-upgrades"
  DEBIAN_FRONTEND=noninteractive unattended-upgrade -d || { echo "unattended-upgrade fehlgeschlagen."; exit 1; }
else
  echo "== Schritt 4: Normales Upgrade"
  DEBIAN_FRONTEND=noninteractive apt -y upgrade
  # Optional auch dist-upgrade:
  # DEBIAN_FRONTEND=noninteractive apt -y full-upgrade
fi

echo "== Schritt 5: Autoremove + Cleanup"
DEBIAN_FRONTEND=noninteractive apt -y autoremove
apt -y autoclean

echo "== Schritt 6: Neustart-Bedarf prüfen"
RESTART_NEEDED=0
if command -v needrestart >/dev/null; then
  needrestart -b || true
fi
[[ -f /var/run/reboot-required ]] && RESTART_NEEDED=1

echo "== Schritt 7: Dienste prüfen"
systemctl --failed || true
journalctl -p 3 -xb || true

# Falls Docker-Host: Container kurz auflisten (und optional neu starten)
if command -v docker >/dev/null; then
  echo "== Docker: laufende Container"
  docker ps --format "table {{.Names}}\t{{.Status}}" || true
  # Optional: bestimmte Container neu starten, z. B. php-fpm/nginx:
  # docker compose -f /path/to/compose.yml restart nginx php-fpm
fi

if (( RESTART_NEEDED == 1 )); then
  echo "== Ergebnis: Neustart empfohlen."
  if $REBOOT_AFTER; then
    echo "-> Reboot in 5 Sekunden..."
    sleep 5
    reboot
  else
    echo "-> Bitte geplanten Reboot durchführen."
  fi
else
  echo "== Ergebnis: Kein Neustart erforderlich."
fi

echo "== Fertig: $(date). Log: $LOGFILE"
