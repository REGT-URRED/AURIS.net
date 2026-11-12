"""
Catálogo Broadcom, parser YARA y orquestación del fingerprint.

Todo offline: el runner del fingerprinter se inyecta, no se toca radio.
"""

import json
import os
import sys
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from auris import broadcom
from auris.broadcom import BroadcomError, fingerprint, lookup, parse_yara_output
from auris.cli import app

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def test_catalogo_afectados():
    matches = lookup("Askey")
    assert any(
        match.product == "TCG3000" and match.status == "affected" for match in matches
    )
    assert any(match.product == "RTF3505VW" for match in matches)


def test_catalogo_parcheados():
    matches = lookup("Sagemcom", "F5598T")
    assert matches and matches[0].status == "patched"


def test_catalogo_sin_coincidencias():
    assert lookup("NoExisteEstaMarca") == []


def test_catalogo_requiere_fabricante():
    with pytest.raises(BroadcomError):
        lookup("")


def test_catalogo_completo():
    rows = broadcom._catalog_rows()
    afectados = [row for row in rows if row["status"] == "affected"]
    parcheados = [row for row in rows if row["status"] == "patched"]
    assert len(afectados) >= 50
    assert len(parcheados) >= 4
    assert os.path.isfile(broadcom.YARA_RULES)


def test_parse_yara_output():
    salida = (
        "BRCM_WPS_Monitor_Generic_ELF /tmp/fw/usr/bin/wps_monitor\n"
        "VULN_BRCM_WPS_EAP_Fragment_Reassembly_ELF /tmp/fw/usr/bin/wpsmon\n"
        "basura sin ruta\n"
    )
    matches = parse_yara_output(salida)
    assert [match.rule for match in matches] == [
        "BRCM_WPS_Monitor_Generic_ELF",
        "VULN_BRCM_WPS_EAP_Fragment_Reassembly_ELF",
    ]


def _fake_runner(tmp_path, payload, returncode=0):
    result = tmp_path / "evidence" / "broadcom-fingerprint-test" / "result.json"
    result.parent.mkdir(parents=True)
    result.write_text(json.dumps(payload), encoding="utf-8")

    def runner(command, cwd):
        return SimpleNamespace(
            returncode=returncode,
            stdout=f"SSID: TEST\nJSON: {result}\nPCAP: {result.parent / 'traffic.pcap'}\n",
            stderr="",
        )

    return runner


def test_fingerprint_parsea_resultado(tmp_path, monkeypatch):
    monkeypatch.setattr(broadcom, "_interpreter_command", lambda args: ["fake", *args])
    payload = {
        "target": {
            "bssid": "20:0c:c8:16:76:dc",
            "channel": 1,
            "wps_identity": {"vendor": "Netgear", "model": "CG3100"},
        },
        "assessment": "LIKELY_VULNERABLE",
        "implementation": "BROADCOM_WPS_MONITOR",
        "target_health": "HEALTHY",
        "broadcom_sdk": {"evidence": ["broadcom_proprietary_ie"]},
        "warning": None,
    }
    run = fingerprint(
        "wlan0mon",
        "VOO-111317",
        cwd=str(tmp_path),
        runner=_fake_runner(tmp_path, payload),
    )
    assert run.assessment == "LIKELY_VULNERABLE"
    assert run.implementation == "BROADCOM_WPS_MONITOR"
    assert run.bssid == "20:0c:c8:16:76:dc"
    assert run.vendor == "Netgear"
    assert run.json_path and os.path.isfile(run.json_path)


def test_fingerprint_ssid_invalido(tmp_path):
    with pytest.raises(BroadcomError):
        fingerprint("wlan0mon", "x" * 33, cwd=str(tmp_path))


def test_fingerprint_falla_sin_json(tmp_path, monkeypatch):
    monkeypatch.setattr(broadcom, "_interpreter_command", lambda args: ["fake", *args])

    def runner(command, cwd):
        return SimpleNamespace(returncode=2, stdout="", stderr="no interface")

    with pytest.raises(BroadcomError):
        fingerprint("wlan0mon", "TEST", cwd=str(tmp_path), runner=runner)


def test_doctor_broadcom_assets():
    from auris.doctor import check_broadcom

    results = {result.name: result for result in check_broadcom(ROOT)}
    assert results["Broadcom intel"].status == "ok"
    assert results["yara"].status in {"ok", "warn"}
    assert results["uv"].status in {"ok", "warn"}


def test_cli_lookup_offline():
    result = CliRunner().invoke(app, ["broadcom", "--lookup", "Askey"])
    assert result.exit_code == 0, result.output
    assert "TCG3000" in result.output


def test_cli_sin_modo():
    result = CliRunner().invoke(app, ["broadcom"])
    assert result.exit_code == 1
    assert "Elegí un modo" in result.output


def test_cli_modos_excluyentes():
    result = CliRunner().invoke(
        app, ["broadcom", "--lookup", "Askey", "--firmware", "/tmp"]
    )
    assert result.exit_code == 1
    assert "mutuamente" in result.output
    assert "excluyentes" in result.output


# ── Evaluacion pasiva desde captura (broadcom --pcap) ──────────────────────

def _beacon_pcap(path, bssid, ssid, channel, extra_ies=b"", vendor_ies=None):
    """Escribe un pcap clasico con radiotap + un beacon 802.11."""
    import struct

    def ie(element_id, payload):
        return bytes([element_id, len(payload)]) + payload

    frame = bytearray()
    frame += struct.pack("<H", 0x0080)  # frame control: management / beacon
    frame += struct.pack("<H", 0)  # duration
    frame += b"\xff" * 6  # addr1 (broadcast)
    frame += bytes.fromhex(bssid.replace(":", ""))  # addr2
    frame += bytes.fromhex(bssid.replace(":", ""))  # addr3
    frame += struct.pack("<H", 0)  # sequence control
    frame += ie(0, ssid.encode())
    frame += ie(3, bytes([channel]))
    frame += extra_ies
    if vendor_ies:
        frame += vendor_ies

    radiotap = struct.pack("<BBHI", 0, 0, 8, 0)  # version, pad, len, present flags
    packet = radiotap + bytes(frame)

    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        handle.write(struct.pack("<IIII", 0, 0, len(packet), len(packet)))
        handle.write(packet)


def test_passive_assessment_detects_broadcom_ie(tmp_path):
    capture = tmp_path / "cap.pcap"
    vendor_ies = bytes([221, 9]) + bytes.fromhex("00101802") + b"\x01\x02\x03\x04\x05"
    _beacon_pcap(str(capture), "aa:bb:cc:dd:ee:ff", "EDWIN 3 2.4G", 11, vendor_ies=vendor_ies)

    items = broadcom.assess_capture(str(capture))
    assert len(items) == 1
    item = items[0]
    assert item.ssid == "EDWIN 3 2.4G"
    assert item.channel == 11
    assert "broadcom_proprietary_ie" in item.broadcom_evidence
    assert item.assessment == "BROADCOM_SDK_EVIDENCE"


def test_passive_assessment_without_broadcom_evidence(tmp_path):
    capture = tmp_path / "cap.pcap"
    wps_payload = b"\x00\x50\xf2\x04" + b"\x10\x21\x00\x0aRealtek AP"
    wps_ie = bytes([221, len(wps_payload)]) + wps_payload
    _beacon_pcap(str(capture), "7c:db:98:2a:1d:9f", "ALEXANDRA", 1, vendor_ies=wps_ie)

    items = broadcom.assess_capture(str(capture))
    assert len(items) == 1
    item = items[0]
    assert item.wps_advertised is True
    assert item.vendor == "Realtek AP"
    assert item.broadcom_evidence == ()
    assert item.assessment == "NO_BROADCOM_EVIDENCE"


def test_passive_assessment_rejects_non_radiotap(tmp_path):
    capture = tmp_path / "bad.pcap"
    import struct

    with open(capture, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    with pytest.raises(ValueError):
        broadcom.assess_capture(str(capture))


def test_cli_broadcom_pcap_mode(tmp_path):
    capture = tmp_path / "cap.pcap"
    _beacon_pcap(str(capture), "aa:bb:cc:dd:ee:ff", "TOPER", 6)

    result = CliRunner().invoke(app, ["broadcom", "--pcap", str(capture)])
    assert result.exit_code == 0
    assert "TOPER" in result.stdout
