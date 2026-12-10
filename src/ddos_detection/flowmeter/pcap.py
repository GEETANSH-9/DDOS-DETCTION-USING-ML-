"""Read packets from pcap and pcapng files (standard library only)."""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class RawPacket:
    ts_us: int          # capture time, microseconds since the epoch
    linktype: int       # LINKTYPE_* value of the interface
    data: bytes         # captured bytes, starting at the link-layer header


_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),     # microsecond
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),  # nanosecond
}
_PCAPNG_SHB = 0x0A0D0D0A


def iter_packets(path: str | Path) -> Iterator[RawPacket]:
    with open(path, "rb") as f:
        magic = f.read(4)
        f.seek(0)
        if magic in _PCAP_MAGIC:
            yield from _iter_pcap(f)
        elif struct.unpack("<I", magic)[0] == _PCAPNG_SHB:
            yield from _iter_pcapng(f)
        else:
            raise ValueError(f"{path}: not a pcap or pcapng file")


def _iter_pcap(f) -> Iterator[RawPacket]:
    head = f.read(24)
    endian, per_second = _PCAP_MAGIC[head[:4]]
    linktype = struct.unpack(endian + "I", head[20:24])[0] & 0x0FFFFFFF
    rec = struct.Struct(endian + "IIII")
    while True:
        h = f.read(16)
        if len(h) < 16:
            return
        sec, frac, incl, _orig = rec.unpack(h)
        data = f.read(incl)
        if len(data) < incl:
            return                                   # truncated last record
        frac_us = frac if per_second == 1_000_000 else frac // 1000
        yield RawPacket(sec * 1_000_000 + frac_us, linktype, data)


def _iter_pcapng(f) -> Iterator[RawPacket]:
    endian = "<"
    interfaces: list[tuple[int, tuple[str, int]]] = []   # (linktype, timestamp resolution)
    while True:
        head = f.read(8)
        if len(head) < 8:
            return
        btype = struct.unpack(endian + "I", head[:4])[0]
        if btype == _PCAPNG_SHB:
            bom = f.read(4)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            total = struct.unpack(endian + "I", head[4:8])[0]
            f.read(total - 12)
            interfaces = []
            continue
        total = struct.unpack(endian + "I", head[4:8])[0]
        body = f.read(total - 8)
        if len(body) < total - 8:
            return
        if btype == 1:                               # Interface Description Block
            linktype = struct.unpack(endian + "H", body[:2])[0]
            interfaces.append((linktype, _tsresol(body[8:-4], endian)))
        elif btype == 6:                             # Enhanced Packet Block
            iface, hi, lo, cap, _orig = struct.unpack(endian + "IIIII", body[:20])
            linktype, res = interfaces[iface]
            yield RawPacket(_to_us((hi << 32) | lo, res), linktype, body[20:20 + cap])
        elif btype == 2:                             # obsolete Packet Block
            iface, _drops, hi, lo, cap, _orig = struct.unpack(endian + "HHIIII", body[:20])
            linktype, res = interfaces[iface]
            yield RawPacket(_to_us((hi << 32) | lo, res), linktype, body[20:20 + cap])
        # Simple Packet Blocks carry no timestamp and other block types no packets: skipped


def _tsresol(options: bytes, endian: str) -> tuple[str, int]:
    """if_tsresol option: ("dec", v) means units of 10**-v s, ("bin", v) units of 2**-v s. Default 10**-6."""
    i = 0
    while i + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[i:i + 4])
        if code == 0:
            break
        if code == 9 and length >= 1:
            v = options[i + 4]
            return ("bin", v & 0x7F) if v & 0x80 else ("dec", v)
        i += 4 + ((length + 3) & ~3)
    return ("dec", 6)


def _to_us(ts: int, res: tuple[str, int]) -> int:
    """Exact integer conversion to microseconds (truncating, as libpcap does for nanosecond files)."""
    kind, v = res
    if kind == "dec":
        return ts * 10 ** (6 - v) if v <= 6 else ts // 10 ** (v - 6)
    return (ts * 1_000_000) >> v
