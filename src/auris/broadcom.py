"""
AURIS — broadcom.py
Integración de la investigación Broadcom WPS (research/broadcom-wps).

Tres capacidades, todas offline salvo el escaneo RF explícito:

1. Catálogo de equipos afectados/parcheados (data/seed/broadcom_affected.csv),
   generado desde la tabla del README upstream.
2. Fingerprinter vendorizado: distingue wps_monitor de hostapd. Corre como
   subproceso (uv o Python 3.11+ con scapy); AURIS nunca importa scapy.
3. Reglas YARA sobre firmware extraído (binario `yara` del sistema).

No se explota nada: el resultado es evidencia de familia de implementación.
"""

from __future__ import annotations

import csv
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable, List, Optional, Sequence, Tuple

PROJECT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
BROADCOM_DIR = os.path.join(PROJECT_DIR, "research", "broadcom-wps")
SCRIPT = os.path.join(BROADCOM_DIR, "broadcom_fingerprint.py")
YARA_RULES = os.path.join(BROADCOM_DIR, "broadcom_wps_monitor.yar")
CATALOG = os.path.join(PROJECT_DIR, "data", "seed", "broadcom_affected.csv")

AFFECTED = "affected"
PATCHED = "patched"


class BroadcomError(RuntimeError):
    """Fallo de entorno o de entrada visible para el operador."""


@dataclass(frozen=True)
class BroadcomMatch:
    status: str
    vendor: str
    product: str
    versions: str = ""
    isps: str = ""


@dataclass(frozen=True)
class FingerprintRun:
    assessment: str
    implementation: str
    target_health: str
    bssid: str
    channel: object
    vendor: str
    model: str
    warning: Optional[str]
    evidence: Tuple[str, ...]
    json_path: Optional[str]
    pcap_path: Optional[str]
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class YaraMatch:
    rule: str
    path: str


def _key(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").casefold()).strip()


@lru_cache(maxsize=1)
def _catalog_rows() -> Tuple[dict, ...]:
    if not os.path.isfile(CATALOG):
        raise BroadcomError(f"catálogo Broadcom ausente: {CATALOG}")
    with open(CATALOG, newline="", encoding="utf-8") as handle:
        return tuple(dict(row) for row in csv.DictReader(handle))


def lookup(vendor: str, model: str = "") -> List[BroadcomMatch]:
    """Busca fabricante/modelo en el catálogo offline. Vacío = sin coincidencia."""
    if not _key(vendor):
        raise BroadcomError("indicá un fabricante (--lookup)")
    wanted_vendor = _key(vendor)
    wanted_model = _key(model)
    found: List[BroadcomMatch] = []
    for row in _catalog_rows():
        row_vendor = _key(row.get("vendor", ""))
        row_product = _key(row.get("product", ""))
        if wanted_vendor not in row_vendor and row_vendor not in wanted_vendor:
            continue
        if (
            wanted_model
            and wanted_model not in row_product
            and row_product not in wanted_model
        ):
            continue
        found.append(
            BroadcomMatch(
                status=row.get("status", ""),
                vendor=row.get("vendor", ""),
                product=row.get("product", ""),
                versions=row.get("versions", ""),
                isps=row.get("isps", ""),
            )
        )
    found.sort(key=lambda item: (item.status != AFFECTED, item.vendor, item.product))
    return found


def _interpreter_command(arguments: Sequence[str]) -> List[str]:
    if not os.path.isfile(SCRIPT):
        raise BroadcomError(f"fingerprinter ausente: {SCRIPT}")
    if shutil.which("uv"):
        return ["uv", "run", "--with", "scapy", SCRIPT, *arguments]
    if sys.version_info >= (3, 11):
        try:
            import scapy  # noqa: F401
        except ImportError as exc:
            raise BroadcomError(
                "falta scapy: pip install scapy (o instalá uv para un entorno efímero)"
            ) from exc
        return [sys.executable, SCRIPT, *arguments]
    raise BroadcomError("el fingerprinter requiere Python 3.11+ o uv")


def _run(command: Sequence[str], cwd: str, timeout: float = 180.0):
    try:
        return subprocess.run(
            command, cwd=cwd, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired as exc:
        raise BroadcomError(
            "Evaluacion Broadcom supero el tiempo (%s s). Revisa la interfaz y el reporte."
            % timeout
        ) from exc


def _report_field(stdout: str, name: str) -> Optional[str]:
    match = re.search(rf"^{name}:\s+(\S.*)$", stdout, re.MULTILINE)
    return match.group(1).strip() if match else None


def _tail(text: str, lines: int = 3) -> str:
    chunks = [line for line in (text or "").strip().splitlines() if line.strip()]
    return " | ".join(chunks[-lines:])


def fingerprint(
    interface: str,
    ssid: str,
    debug_assoc: bool = False,
    cwd: Optional[str] = None,
    runner: Optional[Callable[[Sequence[str], str], object]] = None,
    timeout: float = 240.0,
) -> FingerprintRun:
    """
    Ejecuta el fingerprinter vendorizado y devuelve el assessment parseado.

    Los artefactos (result.json, traffic.pcap) quedan en un subdirectorio
    broadcom-fingerprint-<ts>/ dentro de `cwd` (por defecto evidence/).
    """
    if not interface or not ssid:
        raise BroadcomError("fingerprint requiere --interface y --ssid")
    encoded = ssid.encode("utf-8")
    if not 1 <= len(encoded) <= 32:
        raise BroadcomError("el SSID debe codificar entre 1 y 32 bytes UTF-8")

    workdir = cwd or os.path.join(PROJECT_DIR, "evidence")
    os.makedirs(workdir, exist_ok=True)
    arguments = ["--interface", interface, "--ssid", ssid]
    if debug_assoc:
        arguments.append("--debug-assoc")

    command = _interpreter_command(arguments)
    if runner is not None:
        process = runner(command, workdir)
    else:
        process = _run(command, workdir, timeout)
    stdout = getattr(process, "stdout", "") or ""
    stderr = getattr(process, "stderr", "") or ""
    returncode = int(getattr(process, "returncode", 2))

    json_path = _report_field(stdout, "JSON")
    pcap_path = _report_field(stdout, "PCAP")
    document: dict = {}
    if json_path and os.path.isfile(json_path):
        try:
            with open(json_path, encoding="utf-8") as handle:
                document = json.load(handle)
        except (OSError, ValueError):
            document = {}

    if not document and returncode not in (0, 1):
        raise BroadcomError(
            f"fingerprinter falló (rc={returncode}): {_tail(stderr) or _tail(stdout)}"
        )

    target = document.get("target") or {}
    identity = target.get("wps_identity") or {}
    assessment = (
        document.get("assessment")
        or _report_field(stdout, "Assessment")
        or "INCONCLUSIVE"
    )
    return FingerprintRun(
        assessment=str(assessment),
        implementation=str(document.get("implementation") or "INCONCLUSIVE"),
        target_health=str(document.get("target_health") or "UNKNOWN"),
        bssid=str(target.get("bssid") or _report_field(stdout, "BSSID") or "Unknown"),
        channel=target.get("channel", _report_field(stdout, "Channel") or "Unknown"),
        vendor=str(
            identity.get("vendor") or _report_field(stdout, "Vendor") or "Unknown"
        ),
        model=str(identity.get("model") or _report_field(stdout, "Model") or "Unknown"),
        warning=document.get("warning"),
        evidence=tuple(document.get("broadcom_sdk", {}).get("evidence") or ()),
        json_path=json_path,
        pcap_path=pcap_path,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def parse_yara_output(text: str) -> List[YaraMatch]:
    """Convierte la salida `regla ruta` de yara en objetos."""
    matches: List[YaraMatch] = []
    for line in (text or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        rule, path = parts
        if rule.startswith("error") or not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*", rule
        ):
            continue
        # shortcut: rutas con espacios no se reportan; yara imprime "regla ruta"
        # sin delimitador mejor. Upgrade: `yara -s`/JSON si hace falta.
        if not path or " " in path:
            continue
        matches.append(YaraMatch(rule=rule, path=path))
    return matches


def scan_firmware(target: str) -> List[YaraMatch]:
    """Escanea un directorio/archivo de firmware con las reglas vendorizadas."""
    if not os.path.exists(target):
        raise BroadcomError(f"ruta de firmware inexistente: {target}")
    if not os.path.isfile(YARA_RULES):
        raise BroadcomError(f"reglas YARA ausentes: {YARA_RULES}")
    yara = shutil.which("yara")
    if not yara:
        raise BroadcomError("yara no instalado (sudo apt install yara)")
    try:
        process = subprocess.run(
            [yara, "-w", "-r", YARA_RULES, target],
            capture_output=True,
            text=True,
            timeout=120.0,
        )
    except subprocess.TimeoutExpired as exc:
        raise BroadcomError("Escaneo YARA supero el tiempo (120 s).") from exc
    if process.returncode != 0:
        raise BroadcomError(
            f"yara falló (rc={process.returncode}): {_tail(process.stderr)}"
        )
    return parse_yara_output(process.stdout)

# ── Evaluacion pasiva desde capturas (sin inyeccion, sin asociacion) ─────────
#
# Constantes tomadas del upstream vendorizado (MIT), para que la evidencia se
# interprete con exactamente los mismos criterios que broadcom_fingerprint.py.
BROADCOM_IE_PREFIX = bytes.fromhex("00101802")
WPS_IE_PREFIX = b"\x00\x50\xf2\x04"
FIXED_WPS_UUID = bytes.fromhex("000102030405060708090a0b0c0d0ebb")
WPS_TEXT_ATTRIBUTES = {
    0x1011: "device_name",
    0x1021: "vendor",
    0x1023: "model",
    0x1024: "model_number",
    0x1042: "serial_number",
}


@dataclass(frozen=True)
class CaptureAssessment:
    """Veredicto pasivo sobre un AP visto en una captura."""

    bssid: str
    ssid: str
    channel: int
    wps_advertised: bool
    vendor: str
    model: str
    model_number: str
    device_name: str
    serial_number: str
    broadcom_evidence: Tuple[str, ...]
    rsn_present: bool
    wpa_present: bool

    @property
    def assessment(self) -> str:
        if self.broadcom_evidence:
            return "BROADCOM_SDK_EVIDENCE"
        if not self.wps_advertised:
            return "WPS_NOT_ADVERTISED"
        return "NO_BROADCOM_EVIDENCE"


def _parse_wps_attributes(data: bytes) -> Tuple[Dict[str, str], set]:
    """Atributos WPS del IE 221 (mismo criterio que upstream)."""
    identity: Dict[str, str] = {}
    evidence: set = set()
    offset = 0
    while offset + 4 <= len(data):
        kind = int.from_bytes(data[offset : offset + 2], "big")
        length = int.from_bytes(data[offset + 2 : offset + 4], "big")
        offset += 4
        end = offset + length
        if end > len(data):
            break
        value = data[offset:end]
        offset = end
        name = WPS_TEXT_ATTRIBUTES.get(kind)
        if name is not None:
            rendered = value.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
            if rendered:
                identity[name] = rendered
        if kind in {0x1047, 0x1048} and value == FIXED_WPS_UUID:
            evidence.add("broadcom_fixed_wps_uuid")
    characteristic = sum(
        (
            identity.get("vendor", "").casefold() == "broadcom",
            identity.get("model", "").casefold() in {"broadcom", "broadcomap"},
            identity.get("model_number") in {"1234", "123456"},
            identity.get("device_name", "").casefold() == "broadcomap",
        )
    )
    if characteristic >= 2:
        evidence.add("broadcom_wps_identity_defaults")
    return identity, evidence


def assess_capture(path: str) -> List[CaptureAssessment]:
    """Evalua pasivamente los APs de una captura (pcap radiotap).

    No toca el aire: lee IEs de beacons/probe-responses ya capturados y aplica
    los mismos criterios de evidencia que el upstream (IE Broadcom de 9 bytes,
    UUID WPS fijo, identidad WPS por defecto de Broadcom).
    """
    from .pcap_ie import iter_beacons

    assessments: Dict[str, CaptureAssessment] = {}
    best: Dict[str, Tuple[int, int]] = {}
    for frame in iter_beacons(path):
        # Un mismo AP puede emitir beacons con SSID oculto (SSID IE vacio):
        # nos quedamos con el frame mas rico (SSID presente + mas IEs).
        score = (1 if frame.ssid else 0, len(frame.elements))
        previous = best.get(frame.bssid)
        if previous is not None and previous >= score:
            continue
        best[frame.bssid] = score
        identity: Dict[str, str] = {}
        evidence: set = set()
        wps_advertised = False
        rsn_present = False
        wpa_present = False
        for element_id, contents in frame.elements:
            if element_id == 48:
                rsn_present = True
            elif element_id == 221:
                if len(contents) == 9 and contents.startswith(BROADCOM_IE_PREFIX):
                    evidence.add("broadcom_proprietary_ie")
                if contents.startswith(WPS_IE_PREFIX):
                    wps_advertised = True
                    parsed, wps_evidence = _parse_wps_attributes(
                        contents[len(WPS_IE_PREFIX) :]
                    )
                    identity.update(parsed)
                    evidence.update(wps_evidence)
                elif contents.startswith(b"\x00\x50\xf2\x01"):
                    wpa_present = True
        assessments[frame.bssid] = CaptureAssessment(
            bssid=frame.bssid,
            ssid=frame.ssid,
            channel=frame.channel,
            wps_advertised=wps_advertised,
            vendor=identity.get("vendor", "Unknown"),
            model=identity.get("model", "Unknown"),
            model_number=identity.get("model_number", "Unknown"),
            device_name=identity.get("device_name", "Unknown"),
            serial_number=identity.get("serial_number", "Unknown"),
            broadcom_evidence=tuple(sorted(evidence)),
            rsn_present=rsn_present,
            wpa_present=wpa_present,
        )
    return sorted(assessments.values(), key=lambda item: item.ssid.lower())
