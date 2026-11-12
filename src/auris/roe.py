"""
AURIS v2 — Reglas de enfrentamiento (RoE), persistencia de runs y cadena de custodia.

100% OFFLINE. Sin esta capa, el scope.yml era decorativo: time_window,
dry_run_default y forbid_mac_rotation existían pero nada los leía.
"""

import os
import hashlib
from datetime import date
from typing import Dict, List, Optional, Tuple


class RoEError(Exception):
    """Violación de reglas de enfrentamiento: la sesión NO debe continuar."""
    pass


PROJECT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))


# ─── Ventana temporal ─────────────────────────────────────────────────────────

def parse_time_window(tw: str) -> Optional[Tuple[date, date]]:
    """'2026-09-12/2026-12-15' → (date, date). None si ausente o malformado."""
    try:
        start_s, end_s = (tw or "").split("/")
        return (date.fromisoformat(start_s.strip()), date.fromisoformat(end_s.strip()))
    except (ValueError, AttributeError):
        return None


def check_time_window(scope: Dict, today: Optional[date] = None) -> Tuple[bool, str]:
    """¿Hoy está dentro de la ventana autorizada? Sin ventana = denegar."""
    tw = parse_time_window(scope.get("time_window", ""))
    if tw is None:
        return False, "scope sin time_window válida (formato 'AAAA-MM-DD/AAAA-MM-DD')"
    today = today or date.today()
    if not (tw[0] <= today <= tw[1]):
        return False, f"fuera de ventana autorizada {tw[0]}..{tw[1]} (hoy {today})"
    return True, f"ventana OK {tw[0]}..{tw[1]}"


# ─── Enforcement ─────────────────────────────────────────────────────────────

def read_iface_mac(iface: str) -> Optional[str]:
    """MAC actual de la interfaz (None si no existe). Solo lectura sysfs.

    El nombre viene del scope: se valida antes de tocar el filesystem
    (un valor como '../../etc/passwd' no debe leer nada)."""
    import re

    if not isinstance(iface, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", iface):
        return None
    try:
        with open(f"/sys/class/net/{iface}/address") as f:
            return f.read().strip().lower()
    except OSError:
        return None


def enforce_scope(scope: Dict, dry_run: bool, force_roe: bool = False,
                  selection_consent: bool = False) -> Dict[str, Optional[str]]:
    """
    Puerta obligatoria antes de tocar el aire. Retorna contexto verificado
    {"iface_mac": ..., "window": ..., "window_bypassed": bool,
     "selection_mode": bool}.
    Lanza RoEError si la sesión no puede continuar.

    Modelo wifite: NO se exige conocer los BSSIDs por adelantado. Si
    allowed_bssids está vacío (o con el placeholder de ejemplo), el scope
    opera en modo selección: el usuario marca los objetivos tras el escaneo
    y ESA selección explícita es la autorización de la sesión
    (selection_consent=True). La ventana temporal se exige siempre.
    """
    ok, msg = check_time_window(scope)
    bypassed = False
    if not ok:
        if force_roe:
            # Reloj muerto en campo (CMOS) o ventana desfasada: solo con flag
            # explícito. El bypass queda REGISTRADO en disco (append-only), no
            # solo en consola.
            bypassed = True
            try:
                log_dir = os.path.join(PROJECT_DIR, "data")
                os.makedirs(log_dir, exist_ok=True)
                with open(os.path.join(log_dir, "roe_bypass.log"), "a", encoding="utf-8") as f:
                    import json as _json
                    from datetime import datetime as _dt

                    f.write(_json.dumps({
                        "ts": _dt.utcnow().isoformat() + "Z",
                        "event": "force_roe_window_bypass",
                        "reason": msg,
                    }) + "\n")
            except OSError:
                pass
            msg = f"VENTANA OMITIDA CON --force-roe ({msg}) — registrado en data/roe_bypass.log; documenta la justificación en el acta"
        else:
            raise RoEError(f"RoE: {msg}")

    if scope.get("dry_run_default", False) and not dry_run \
            and not force_roe and not selection_consent:
        raise RoEError("RoE: scope exige dry_run_default — usa --dry-run, "
                       "--force-roe, o marca objetivos explícitos en el prompt/--targets")

    allowed = scope.get("allowed_bssids", []) or []
    selection_mode = (not allowed) or (allowed == ["aa:bb:cc:dd:ee:ff"])
    # Sin lista blanca no se bloquea: la selección explícita tras el scan
    # es la autorización (flujo wifite). Con lista real, el filtro sigue
    # intersectando en cli._apply_scope_filter.

    iface = scope.get("iface_red_team", "wlan0")
    return {"iface_mac": read_iface_mac(iface), "window": msg,
            "window_bypassed": bypassed, "selection_mode": selection_mode}


def verify_mac_stable(
    iface: str, mac_start: Optional[str], strict: bool = False
) -> Tuple[bool, str]:
    """forbid_mac_rotation: AURIS nunca rota MAC; verifica que nada externo lo hizo.

    strict=True (modo usado en producción): una MAC ilegible es FALLO, nunca
    éxito — un gate anti-rotación no debe hacerse fail-open."""
    if mac_start is None:
        msg = "MAC inicial no legible (entorno sin interfaz)"
        return (False, msg) if strict else (True, msg + " — sin verificación")
    now = read_iface_mac(iface)
    if now is None:
        msg = "interfaz ya no visible al cierre"
        return (False, msg) if strict else (True, msg + " — sin verificación")
    if now != mac_start:
        return False, f"MAC cambió durante la sesión ({mac_start} → {now})"
    return True, f"MAC estable ({mac_start})"


# ─── Evidencia: paths absolutos + manifiesto SHA256 ───────────────────────────

def evidence_dir(run_id: str) -> str:
    """Directorio de evidencia siempre bajo el proyecto (nunca CWD-dependiente)."""
    d = os.path.join(PROJECT_DIR, "evidence", run_id)
    os.makedirs(d, exist_ok=True)
    return d


def write_evidence_manifest(run_dir: str) -> Dict[str, str]:
    """SHA256 de cada archivo de evidence/<id>/ (incl. subdirectorios) → SHA256SUMS (+ dict).

    Devuelve {} si SHA256SUMS no puede escribirse: un manifiesto sin sello
    es peor que ninguno (falsa cadena de custodia). El caller trata {} como
    "no sellar" y no imprime el mensaje de sellado.
    """
    manifest: Dict[str, str] = {}
    try:
        for root, _dirs, files in os.walk(run_dir):
            for name in sorted(files):
                if name == "SHA256SUMS":
                    continue
                path = os.path.join(root, name)
                rel = os.path.relpath(path, run_dir).replace(os.sep, "/")
                try:
                    h = hashlib.sha256()
                    with open(path, "rb") as f:
                        for chunk in iter(lambda: f.read(65536), b""):
                            h.update(chunk)
                    manifest[rel] = h.hexdigest()
                except OSError:
                    continue
    except OSError:
        return {}
    sums_path = os.path.join(run_dir, "SHA256SUMS")
    tmp = sums_path + ".tmp"
    try:
        with open(tmp, "w") as f:
            for name, digest in sorted(manifest.items()):
                f.write(f"{digest}  {name}\n")
        os.replace(tmp, sums_path)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return {}
    return manifest


def db_path_for(scope: Dict) -> str:
    """Ruta absoluta de la BD (db_path del scope es relativo al proyecto)."""
    p = scope.get("db_path", "data/auris.db") or "data/auris.db"
    if not os.path.isabs(p):
        p = os.path.join(PROJECT_DIR, p)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p
