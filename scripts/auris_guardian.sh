#!/bin/bash
# auris-guardian - AURIS field watchdog. Managed-mode restore, no SSH needed.
# Installed as /usr/local/sbin/auris-guardian (root), run by a systemd service.
# When wlan0 is in monitor mode and SSH is dead, this is the ONLY actor that
# can bring the link back. Everything is written to the log for post-mortem.
set -u

LOG=/var/log/auris/guardian.log
LEASE=/var/run/auris/radio.lease        # file containing "expire=<epoch>"
REQUEST=/var/run/auris/restore.request  # operator-forced restore flag
INTERVAL="${AURIS_GUARDIAN_INTERVAL:-10}"

log() { echo "$(date -Iseconds) [guardian] $*" >> "$LOG"; }

mkdir -p "$(dirname "$LEASE")" "$(dirname "$LOG")" 2>/dev/null || true

capture_alive() {
  pgrep -x hcxdumptool >/dev/null 2>&1 && return 0
  pgrep -x airodump-ng >/dev/null 2>&1 && return 0
  pgrep -x reaver >/dev/null 2>&1 && return 0
  pgrep -x bully >/dev/null 2>&1 && return 0
  return 1
}

find_monitors() {
  iw dev 2>/dev/null | awk '
    /^[[:space:]]*Interface/ { iface=$2 }
    /type[[:space:]]+monitor/ { print iface }'
}

lease_expire() {
  [ -f "$LEASE" ] || { echo 0; return; }
  local exp
  exp=$(sed -n 's/^expire=//p' "$LEASE" 2>/dev/null | head -1)
  [[ "$exp" =~ ^[0-9]+$ ]] && echo "$exp" || echo 0
}

restart_nm() {
  systemctl restart NetworkManager >> "$LOG" 2>&1 \
    || service NetworkManager restart >> "$LOG" 2>&1 || true
  sleep 5
  nmcli radio wifi on >> "$LOG" 2>&1 || true
  local i
  for i in 1 2 3 4 5 6; do
    if nmcli -t -f DEVICE,STATE dev status 2>/dev/null | grep -q '^wlan0:connected'; then
      log "network restored: wlan0 connected"
      return 0
    fi
    sleep 3
  done
  log "network NOT restored after restore attempt"
  return 1
}

restore_managed() {
  local ifaces iface orig
  ifaces=$(find_monitors)
  if [ -z "$ifaces" ]; then
    log "nothing in monitor mode; ensuring NetworkManager state"
    restart_nm
    return 0
  fi
  for iface in $ifaces; do
    orig=${iface%mon}
    if [ "$iface" != "$orig" ] && command -v airmon-ng >/dev/null 2>&1; then
      log "airmon-ng stop $iface"
      airmon-ng stop "$iface" >> "$LOG" 2>&1 || true
    fi
    log "restoring $iface to managed"
    ip link set "$iface" down >> "$LOG" 2>&1 || true
    iw dev "$iface" set type managed >> "$LOG" 2>&1 || true
    ip link set "$iface" up >> "$LOG" 2>&1 || true
  done
  restart_nm
}

log "started (interval=${INTERVAL}s lease=$LEASE request=$REQUEST)"
last_net_check=0
capture_defer=0
while true; do
  now=$(date +%s)

  # ── Salud del enlace de gestion ────────────────────────────────────────────
  # Si el modo monitor ya no esta (restore hecho) pero NetworkManager no
  # reasocia, NADIE devuelve el enlace: el watchdog tambien debe recuperar
  # ese caso, no solo el monitor colgado.
  ex_now=$(lease_expire)
  lease_active=0
  { [ "$ex_now" -gt 0 ] && [ "$now" -lt "$ex_now" ]; } && lease_active=1
  if [ $(( now - last_net_check )) -ge 60 ] && [ "$lease_active" -eq 0 ]; then
    last_net_check=$now
    if ! nmcli -t -f DEVICE,STATE dev status 2>/dev/null | grep -q "^wlan0:connected"; then
      if nmcli radio wifi 2>/dev/null | grep -q enabled; then
        log "wlan0 no connected -> recovery (NM restart + reconectar perfil)"
        restart_nm
        profile=$(nmcli -t -f NAME,TYPE con show 2>/dev/null | awk -F: '$2=="802-11-wireless"{print $1; exit}')
        if [ -n "$profile" ]; then
          log "reconectando perfil: $profile"
          nmcli con up "$profile" >> "$LOG" 2>&1 || true
        fi
      fi
    fi
  fi
  touch /var/run/auris/guardian.hb 2>/dev/null || true
  if [ -f "$REQUEST" ]; then
    log "restore.request flag present -> restore"
    if restore_managed; then rm -f "$REQUEST" "$LEASE"; log "restore OK (flag)"; fi
    sleep "$INTERVAL"
    continue
  fi
  ex=$(lease_expire)
  if [ "$ex" -gt 0 ] && [ "$now" -ge "$ex" ]; then
    if capture_alive && [ "$capture_defer" -lt 12 ]; then
      capture_defer=$(( capture_defer + 1 ))
      log "lease expired but a capture is alive -> deferring restore ($capture_defer/12)"
      sleep "$INTERVAL"
      continue
    fi
    capture_defer=0
    log "lease expired (expire=$ex now=$now) -> restore"
    if restore_managed; then rm -f "$LEASE"; log "restore OK (lease)"; fi
    sleep "$INTERVAL"
    continue
  fi
  if [ ! -f "$LEASE" ] && [ -n "$(find_monitors)" ]; then
    if capture_alive && [ "$capture_defer" -lt 12 ]; then
      capture_defer=$(( capture_defer + 1 ))
      log "failsafe deferred ($capture_defer/12): capture in progress without lease"
      sleep "$INTERVAL"
      continue
    fi
    capture_defer=0
    log "failsafe: monitor active with no lease -> restore"
    restore_managed && log "restore OK (failsafe)"
    sleep "$INTERVAL"
    continue
  fi
  sleep "$INTERVAL"
done
