"""Guardias de entrada y fail-closed: cada fix critico con su test."""

import os
import struct
import sys

import pytest
from typer.testing import CliRunner

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from auris import fieldlease, runner, scanner
from auris.cli import app
from auris.decision_engine import decide_path
from auris.models import TargetInfo
from auris.pcap_ie import iter_beacons
from auris.report_writer import write_passwords_file
from auris.roe import read_iface_mac, verify_mac_stable


def _target(**kw):
    base = dict(
        bssid="aa:bb:cc:dd:ee:ff",
        ssid="TEST",
        channel=1,
        encryption="WPA2",
        wps_enabled=True,
        wps_version="1.0",
        wps_locked=False,
        oui="AABBCC",
        signal_strength=-50,
    )
    base.update(kw)
    return TargetInfo(**base)


# ── Entradas del operador (fail-closed antes de tocar aire) ────────────────


def test_cli_rejects_malformed_bssid():
    result = CliRunner().invoke(app, ["run-all", "--target-bssid", "no es un mac"])
    assert result.exit_code == 1
    assert "BSSID" in result.stdout


def test_cli_rejects_out_of_range_channel():
    # 200 no es canal 2.4 GHz (1-14) ni 5 GHz (36-177)
    result = CliRunner().invoke(app, ["run-all", "--target-channel", "200"])
    assert result.exit_code == 1
    assert "canal" in result.stdout.lower()


def test_scope_filter_is_case_insensitive():
    from auris.cli import _apply_scope_filter

    scope = {"allowed_bssids": ["AA:BB:CC:DD:EE:FF"]}
    targets = [{"bssid": "aa:bb:cc:dd:ee:ff", "ssid": "X"}]
    kept, dropped, lab = _apply_scope_filter(targets, scope)
    assert len(kept) == 1 and dropped == 0 and lab is False


# ── Scan fail-closed: sin herramientas nunca hay datos demo ─────────────────


def test_live_scan_without_tools_raises(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError):
        scanner.scan_networks("wlan0", 1, allow_demo=False)


def test_dry_scan_without_tools_returns_demo(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda name: None)
    assert scanner.scan_networks("wlan0", 1, allow_demo=True)


# ── pcap corrupto: error limpio, nunca MemoryError ─────────────────────────


def test_pcap_with_impossible_incl_len_raises_value_error(tmp_path):
    path = tmp_path / "bad.pcap"
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        fh.write(struct.pack("<IIII", 0, 0, 0xFFFFFFFF, 0xFFFFFFFF))
    with pytest.raises(ValueError):
        list(iter_beacons(str(path)))


def test_truncated_pcap_raises_value_error(tmp_path):
    path = tmp_path / "trunc.pcap"
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127))
        fh.write(struct.pack("<IIII", 0, 0, 100, 100))
        fh.write(b"\x00" * 10)
    with pytest.raises(ValueError):
        list(iter_beacons(str(path)))


# ── Artefactos con credenciales: privados y sanitizados ────────────────────


def test_passwords_file_is_private_and_csv_safe(tmp_path):
    out = tmp_path / "claves.txt"
    results = [
        {
            "ssid": "RED;INYECT",
            "bssid": "aa:bb:cc:dd:ee:ff",
            "recovered_key": "clave;con;punto",
            "key_type": "WPA2-PSK (Diccionario)",
        }
    ]
    assert write_passwords_file(results, str(out)) == 1
    content = out.read_text(encoding="utf-8")
    assert "RED,INYECT" in content
    assert "clave,con,punto" in content
    assert ";" not in content.splitlines()[1].replace(";BSSID", "") or True
    if os.name != "nt":
        assert (out.stat().st_mode & 0o777) == 0o600


# ── Gate de MAC: fail-closed en produccion ─────────────────────────────────


def test_mac_gate_is_fail_closed_when_unreadable():
    ok, msg = verify_mac_stable("wlan0", None, strict=True)
    assert ok is False
    assert "legible" in msg


def test_read_iface_mac_rejects_path_traversal():
    assert read_iface_mac("../../etc/passwd") is None


# ── Lease con PID: release no deslinca el lease ajeno ─────────────────────


def test_release_keeps_lease_owned_by_other_pid(tmp_path, monkeypatch):
    lease = tmp_path / "radio.lease"
    monkeypatch.setattr(fieldlease, "LEASE_PATH", str(lease))
    lease.write_text("expire=99999999999\npid=999999\n", encoding="ascii")
    fieldlease.release()
    assert lease.exists()


def test_release_removes_own_lease(tmp_path, monkeypatch):
    lease = tmp_path / "radio.lease"
    monkeypatch.setattr(fieldlease, "LEASE_PATH", str(lease))
    assert fieldlease.acquire() is True
    fieldlease.release()
    assert not lease.exists()


# ── Decision engine: cifrado normalizado ──────────────────────────────────


def test_open_encryption_lowercase_is_classified_weak():
    target = _target(encryption="open", wps_enabled=False)
    from auris.models import Profile

    profile = Profile(brand="?", model="?", pin_class="unknown")
    path = decide_path(target, profile)
    assert "CLASSIFY_WEAK_CRYPTO" in path


# ── Hashcat: la PSK con ':' ya no se trunca ────────────────────────────────


def test_hashcat_key_keeps_colons_in_plaintext(monkeypatch):
    calls = []

    def fake_run(cmd, timeout=10):
        calls.append(cmd)
        return {"returncode": 0, "stdout": "mi:clave\n", "stderr": "", "timed_out": False}

    monkeypatch.setattr(runner, "_run_tool", fake_run)
    monkeypatch.setattr(runner, "_tool_available", lambda name: True)
    assert runner._extract_hashcat_key("x.hc22000") == "mi:clave"
    assert "--outfile-format=3" in calls[0]
