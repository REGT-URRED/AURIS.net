"""
AURIS - pcap_ie.py
Pure-python reader of 802.11 information elements from a classic pcap.

AURIS never imports scapy: the vendored upstream fingerprinter owns that path.
This module reads the artifacts upstream produces (traffic.pcap) and airodump
captures, so WPS/Broadcom evidence can be assessed OFFLINE: no injection, no
association, nothing on the air.

Supported input: classic pcap with DLT 127 (IEEE802_11_RADIOTAP).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Tuple

DLT_IEEE802_11_RADIOTAP = 127
_PCAP_MAGICS = {0xA1B2C3D4: "<", 0xD4C3B2A1: ">", 0xA1B23C4D: "<"}
_MGMT_BEACON = 8
_MGMT_PROBE_RESP = 5


@dataclass
class BeaconFrame:
    """A beacon/probe-response seen in a capture."""

    bssid: str
    ssid: str
    channel: int
    elements: List[Tuple[int, bytes]] = field(default_factory=list)


def _read_exact(handle, size: int) -> bytes:
    data = handle.read(size)
    if len(data) != size:
        raise EOFError("pcap truncated")
    return data


def _parse_elements(frame: bytes, start: int) -> Tuple[List[Tuple[int, bytes]], int]:
    """Walk the IE chain starting at `start`; returns elements and end offset."""
    elements: List[Tuple[int, bytes]] = []
    offset = start
    limit = min(len(frame), start + 8192)
    while offset + 2 <= limit:
        element_id = frame[offset]
        length = frame[offset + 1]
        offset += 2
        if offset + length > len(frame):
            break
        elements.append((element_id, frame[offset : offset + length]))
        offset += length
    return elements, offset


def _ie_chain(frame: bytes) -> List[Tuple[int, bytes]]:
    """Locate the IE chain of a management frame.

    Two layouts exist in the wild:
      * raw kernel capture (airodump): IEs start right after the 24-byte header.
      * scapy re-serialization (upstream fingerprinter): Dot11Beacon/Dot11ProbeResp
        carry the fixed fields (timestamp 8 + interval 2 + capability 2) BEFORE
        the IE chain, so the chain starts at 36.
    The true chain is the one that closes exactly at the end of the frame
    (4 bytes of FCS tolerated)."""
    best: List[Tuple[int, bytes]] = []
    best_score = -1
    for start in (24, 36):
        elements, end = _parse_elements(frame, start)
        if not elements:
            continue
        tail = len(frame) - end
        if tail < 0 or tail > 4:
            continue
        score = 100 - tail
        if score > best_score:
            best_score = score
            best = elements
    return best


def iter_beacons(path: str) -> Iterator[BeaconFrame]:
    """Yield beacon/probe-response frames with their information elements."""
    with open(path, "rb") as handle:
        header = _read_exact(handle, 24)
        magic = struct.unpack("<I", header[:4])[0]
        endian = _PCAP_MAGICS.get(magic)
        if endian is None:
            raise ValueError("no es un pcap clasico (soporte pcapng no implementado)")
        linktype = struct.unpack(endian + "I", header[20:24])[0]
        if linktype != DLT_IEEE802_11_RADIOTAP:
            raise ValueError(f"pcap con linktype {linktype} (se espera 127 = radiotap)")

        while True:
            try:
                packet_header = _read_exact(handle, 16)
            except EOFError:
                return
            incl_len = struct.unpack(endian + "I", packet_header[8:12])[0]
            if incl_len > 262144:
                raise ValueError(
                    f"pcap corrupto (incl_len {incl_len} imposible)"
                )
            try:
                data = _read_exact(handle, incl_len)
            except EOFError as exc:
                raise ValueError("pcap truncated") from exc
            if len(data) < 8:
                continue
            radiotap_len = struct.unpack("<H", data[2:4])[0]
            if radiotap_len < 8 or radiotap_len > len(data):
                continue
            frame = data[radiotap_len:]
            if len(frame) < 24:
                continue
            control = struct.unpack("<H", frame[0:2])[0]
            # 802.11 frame control: bits 0-1 version, 2-3 type, 4-7 subtype
            frame_type = (control >> 2) & 0x03
            subtype = (control >> 4) & 0x0F
            if frame_type != 0 or subtype not in (_MGMT_BEACON, _MGMT_PROBE_RESP):
                continue
            bssid = ":".join(f"{byte:02x}" for byte in frame[16:22])
            elements = _ie_chain(frame)
            ssid = ""
            channel = 0
            for element_id, contents in elements:
                if element_id == 0 and not ssid:
                    ssid = contents.decode("utf-8", errors="replace")
                elif element_id == 3 and contents:
                    channel = contents[0]
            yield BeaconFrame(
                bssid=bssid,
                ssid=ssid,
                channel=channel,
                elements=elements,
            )
