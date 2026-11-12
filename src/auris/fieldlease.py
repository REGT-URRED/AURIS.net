"""
AURIS - fieldlease.py
Field lease for the AURIS radio.

The Windows<->Kali field lab runs an out-of-band guardian (systemd, root)
that restores managed mode when the lease expires: this is the only thing
that can bring SSH back after an airborne run with no Ethernet.

AURIS writes the lease at monitor-mode entry, refreshes it while alive and
deletes it on a clean finish. Hard death -> expiry -> the guardian restores.
The path is env-overridable for tests (AURIS_FIELD_LEASE). This module never
raises: an unleaseable root or read-only FS simply means the guardian will
rely on its own failsafe.
"""

import os
import threading
import time

LEASE_PATH = os.environ.get("AURIS_FIELD_LEASE", "/var/run/auris/radio.lease")
TTL_SEC = 300
_REFRESH_SEC = 30

_stop = threading.Event()
_thread = None


def _write(expire: int) -> bool:
    target = LEASE_PATH
    parent = os.path.dirname(target) or "."
    tmp = target + ".tmp"
    try:
        os.makedirs(parent, exist_ok=True)
        with open(tmp, "w", encoding="ascii") as handle:
            handle.write(f"expire={int(expire)}\n")
        os.replace(tmp, target)
        return True
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False


def _refresh_loop() -> None:
    while not _stop.wait(_REFRESH_SEC):
        _write(int(time.time()) + TTL_SEC)


def acquire() -> bool:
    """Write the initial lease and start the background refresher."""
    global _thread
    if not _write(int(time.time()) + TTL_SEC):
        return False
    _stop.clear()
    _thread = threading.Thread(target=_refresh_loop, daemon=True)
    _thread.start()
    return True


def release() -> None:
    """Stop the refresher and remove the lease file."""
    _stop.set()
    try:
        os.remove(LEASE_PATH)
    except OSError:
        pass
