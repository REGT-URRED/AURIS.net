#!/bin/bash
# =============================================================================
# AURIS.net - Redeploy one-shot del laboratorio de campo (Kali USB live).
#
# El Kali de campo es USB live (RAM pura): un reinicio borra repo, venv,
# hcxdumptool/hcxtools, guardian y accesos de escritorio. Este script deja
# el equipo operativo de cero a listo en una sola pasada:
#   1) hcxtools + hcxdumptool (.deb directos del mirror; apt con firma rota)
#   2) repo (clone/pull) + venv + dependencias
#   3) scope.yml (desde el ejemplo; el operador lo personaliza)
#   4) guardian + auris-lab + accesos de escritorio (auris_lab_setup.sh)
#   5) verificacion con auris doctor
#
# Uso (en el Kali):  sudo bash scripts/auris_field_redeploy.sh
# Opciones por entorno: AURIS_REPO_URL, AURIS_DIR, AURIS_LAB_USER, AURIS_PIP_ARGS
# =============================================================================
set -euo pipefail

REPO_URL="${AURIS_REPO_URL:-https://github.com/REGT-URRED/AURIS.net.git}"
TARGET_DIR="${AURIS_DIR:-$HOME/Projects/AURIS.net}"
RUN_USER="${AURIS_LAB_USER:-$(id -un)}"
PIP_ARGS="${AURIS_PIP_ARGS:-}"
MIRROR="${AURIS_MIRROR:-http://http.kali.org/kali/pool/main/h}"

log() { echo "[auris-redeploy] $*"; }
die() { echo "[auris-redeploy][ERR] $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "ejecutar con sudo"

# ── 1) hcxtools / hcxdumptool ──────────────────────────────────────────────
install_hcx() {
  local pkg="$1"
  if command -v "$pkg" >/dev/null 2>&1; then
    log "$pkg ya instalado ($($pkg --version 2>/dev/null | head -1))"
    return 0
  fi
  local url ver deb
  ver=$(curl -sS --max-time 60 "$MIRROR/$pkg/" 2>/dev/null | grep -oE "${pkg}_[0-9][0-9a-zA-Z.+:~-]*_amd64\\.deb" | sort -uV | tail -1)
  [ -n "$ver" ] || die "no se pudo listar $pkg en $MIRROR"
  deb="/tmp/$ver"
  log "descargando $deb"
  curl -fsSL --max-time 300 -o "$deb" "$MIRROR/$pkg/$ver" || die "fallo la descarga de $ver"
  dpkg -i "$deb" || die "dpkg -i $ver"
  rm -f "$deb"
}
install_hcx hcxtools
install_hcx hcxdumptool

# rockyou comprimido -> usable (Kali lo trae comprimido en algunas imagenes)
if [ -f /usr/share/wordlists/rockyou.txt.gz ] && [ ! -f /usr/share/wordlists/rockyou.txt ]; then
  log "descomprimiendo rockyou.txt"
  gunzip -f /usr/share/wordlists/rockyou.txt.gz || true
fi

# ── 2) repo + venv ─────────────────────────────────────────────────────────
if [ -d "$TARGET_DIR/.git" ]; then
  log "actualizando repo en $TARGET_DIR"
  git -C "$TARGET_DIR" pull --ff-only || log "pull fallido: se conserva el estado local"
else
  log "clonando repo en $TARGET_DIR"
  mkdir -p "$(dirname "$TARGET_DIR")"
  git clone "$REPO_URL" "$TARGET_DIR" || die "git clone $REPO_URL"
fi

cd "$TARGET_DIR"
if [ ! -d venv ]; then
  log "creando venv"
  python3 -m venv venv
fi
if [ -f requirements.txt ]; then
  log "instalando dependencias"
  ./venv/bin/pip install --quiet --upgrade pip || true
  # shellcheck disable=SC2086
  ./venv/bin/pip install --quiet $PIP_ARGS -r requirements.txt || log "pip: fallo parcial (sigue en modo offline)"
fi

# ── 3) scope RoE ───────────────────────────────────────────────────────────
if [ ! -f config/scope.yml ] && [ -f config/scope.example.yml ]; then
  cp config/scope.example.yml config/scope.yml
  log "scope.yml creado desde el ejemplo: EDITAR con los BSSID/SSID autorizados"
fi

# ── 4) guardian + lab + accesos ───────────────────────────────────────────
if [ -f scripts/auris_lab_setup.sh ]; then
  log "instalando guardian + auris-lab + accesos de escritorio"
  AURIS_LAB_USER="$RUN_USER" bash scripts/auris_lab_setup.sh
else
  log "scripts/auris_lab_setup.sh no encontrado: se omite el lab"
fi

# ── 5) verificación ────────────────────────────────────────────────────────
log "verificando con auris doctor"
PYTHONPATH=src ./venv/bin/python auris.py doctor || log "doctor reportó problemas (revisar)"

log "listo. Estado: auris-lab status"
log "recuerda: el USB live es RAM -> esto se pierde en cada reinicio"
