"""Guardia de resiliencia: cadena de custodia y orden de liberacion de lease."""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from auris.roe import write_evidence_manifest


def test_manifest_hashes_subdirectory_files(tmp_path):
    run_dir = tmp_path / "evidence" / "abc123"
    sub = run_dir / "capture"
    sub.mkdir(parents=True)
    (run_dir / "run.json").write_text('{"ok": true}', encoding="utf-8")
    (sub / "hs.pcapng").write_bytes(b"\x00" * 64)

    manifest = write_evidence_manifest(str(run_dir))

    assert "run.json" in manifest
    assert "capture/hs.pcapng" in manifest
    sums = (run_dir / "SHA256SUMS").read_text(encoding="utf-8")
    assert "capture/hs.pcapng" in sums
    assert "SHA256SUMS" not in manifest


def test_manifest_empty_when_run_dir_missing(tmp_path):
    assert write_evidence_manifest(str(tmp_path / "no-existe")) == {}


def test_manifest_empty_when_sums_unwritable(tmp_path, monkeypatch):
    run_dir = tmp_path / "evidence"
    run_dir.mkdir()
    (run_dir / "run.json").write_text('{"ok": true}', encoding="utf-8")

    import os as _os

    def _boom(src, dst):
        raise OSError(28, "No space left on device")

    # Directo al punto de fallo: el sello atomico (tmp -> SHA256SUMS) falla,
    # da igual que el disco sea RO, la fs sea FAT, o falte espacio.
    monkeypatch.setattr(_os, "replace", _boom)
    assert write_evidence_manifest(str(run_dir)) == {}
