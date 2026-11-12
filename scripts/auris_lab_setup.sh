#!/bin/bash
# One-shot AURIS field lab installer, run ON the Kali box (as root or via sudo).
# Deploys: auris-guardian (systemd watchdog), auris-lab (root NOPASSWD ops CLI),
# sudoers pinned to those exact binaries and three desktop shortcuts for the
# xfce4 desktop of the user running this script (default kali).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_USER="${AURIS_LAB_USER:-kali}"
DESK="/home/${RUN_USER}/Desktop"
log() { echo "[auris-lab-setup] $*"; }

mkdir -p /var/log/auris /var/run/auris
chmod 755 /var/log/auris /var/run/auris
install -m 755 -o root -g root "$HERE/auris_guardian.sh" /usr/local/sbin/auris-guardian
install -m 755 -o root -g root "$HERE/auris_lab.sh" /usr/local/sbin/auris-lab
log "guardian + lab installed to /usr/local/sbin"

cat > /etc/systemd/system/auris-guardian.service <<'UNIT'
[Unit]
Description=AURIS field radio guardian (managed-mode restore)
After=NetworkManager.service

[Service]
Type=simple
ExecStart=/usr/local/sbin/auris-guardian
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now auris-guardian
log "guardian service enabled and started"

printf '%s ALL=(root) NOPASSWD: /usr/local/sbin/auris-lab, /usr/local/sbin/auris-guardian\n' "$RUN_USER" > /etc/sudoers.d/auris-lab
chmod 0440 /etc/sudoers.d/auris-lab
visudo -cf /etc/sudoers.d/auris-lab > /dev/null
log "sudoers pinned: ${RUN_USER} may run auris-lab and auris-guardian without password"

sudo -u "$RUN_USER" mkdir -p "$DESK"
mkdesk() {
  local name="$1" exec_cmd="$2" comment="$3" file="$4"
  cat > "$DESK/$file" <<EOF2
[Desktop Entry]
Type=Application
Name=$name
Comment=$comment
Exec=$exec_cmd
Icon=network-wireless
Terminal=true
Categories=Utility;System;
EOF2
  chown "${RUN_USER}:${RUN_USER}" "$DESK/$file"
  chmod 755 "$DESK/$file"
}
mkdesk "AURIS - Restaurar red" 'xfce4-terminal --hold -e "sudo /usr/local/sbin/auris-lab restore"' "Devuelve wlan0 a managed y NetworkManager" "auris-restore.desktop"
mkdesk "AURIS - Detener auditoria" 'xfce4-terminal --hold -e "sudo /usr/local/sbin/auris-lab stop"' "Mata la auditoria AURIS y restaura la red" "auris-stop.desktop"
mkdesk "AURIS - Estado y logs" 'xfce4-terminal --hold -e "sudo /usr/local/sbin/auris-lab status"' "Estado de la interfaz, lease, guardian y logs" "auris-status.desktop"
log "desktop shortcuts created in $DESK"

echo "--- bash syntax check ---"
bash -n /usr/local/sbin/auris-guardian && bash -n /usr/local/sbin/auris-lab && echo SYNTAX_OK
echo "--- service ---"
systemctl is-active auris-guardian
echo "--- verify as user ---"
sudo -u "$RUN_USER" /usr/local/sbin/auris-lab status
echo "=== AURIS field lab READY ==="
