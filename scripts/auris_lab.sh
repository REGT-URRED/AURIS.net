#!/bin/bash
# auris-lab - controlled AURIS field operations. Installed as /usr/local/sbin/auris-lab
# (root, 755), invoked by the kali user through a NOPASSWD sudoers entry pinned to
# this exact path. Restores radio state and reports; never edits anything else.
set -u

LAB_LOG=/var/log/auris/lab.log
G_LOG=/var/log/auris/guardian.log
log() { echo "$(date -Iseconds) [lab] $*" >> "$LAB_LOG"; }

usage() {
  echo "usage: auris-lab <restore|status|stop|log>" >&2; exit 2
}

case "${1:-}" in
  restore)
    touch /var/run/auris/restore.request
    log "operator requested restore"
    echo "restore flag posted; guardian executes within ${AURIS_GUARDIAN_INTERVAL:-10}s"
    for _ in $(seq 1 45); do
      if ! iw dev 2>/dev/null | grep -q "type monitor"; then
        nmcli -t -f DEVICE,STATE dev status
        tail -8 "$G_LOG"
        exit 0
      fi
      sleep 1
    done
    echo "guardian did not clear monitor mode within 45s; check: journalctl -u auris-guardian -n 20" >&2
    exit 1
    ;;
  stop)
    if pkill -f "auris.py run-all"; then echo "run-all terminated"; else echo "no running AURIS audit"; fi
    touch /var/run/auris/restore.request
    log "operator requested full stop"
    ;;
  status)
    echo "--- iw dev ---"; iw dev
    echo; echo "--- radio lease ---"
    cat /var/run/auris/radio.lease 2>/dev/null || echo "(no lease)"
    echo; echo "--- requests dir ---"
    ls -la /var/run/auris/ 2>/dev/null
    echo; echo "--- nmcli ---"
    nmcli -t -f DEVICE,TYPE,STATE,CONNECTION dev status
    echo; echo "--- guardian heartbeat ---"
    if [ -f /var/run/auris/guardian.hb ]; then
      hb=$(stat -c %Y /var/run/auris/guardian.hb 2>/dev/null || stat -f %m /var/run/auris/guardian.hb)
      echo "guardian.hb: $(date -d @$hb)"
    else
      echo "(sin heartbeat — guardian caido o no instalado)"
    fi
    echo; echo "--- guardian service ---"
    systemctl is-active auris-guardian 2>/dev/null
    echo; echo "--- guardian log (tail) ---"
    tail -20 "$G_LOG" 2>/dev/null || echo "(empty)"
    ;;
  log)
    tail -n 40 "$G_LOG" 2>/dev/null
    echo "--- auris-run journal ---"
    journalctl -u auris-run --no-pager -n 40 2>/dev/null || echo "(no unit)"
    ;;
  *)
    usage
    ;;
esac
