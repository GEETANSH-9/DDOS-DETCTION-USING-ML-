"""Decode link, IP and TCP/UDP headers into the fields CICFlowMeter uses.

Behaviour copied from CICFlowMeter's packet reader (2018), on which CIC-DDoS2019's CSVs are based:
  * packet length means transport payload bytes, taken from the IP length field (Ethernet padding is
    not payload);
  * a packet that is IPv4/IPv6 but neither TCP nor UDP (ICMP, or a non-first IP fragment, which has no
    transport header) becomes protocol 0 with ports 0 - CIC-DDoS2019 has such flows;
  * packets that are not IP are skipped.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .pcap import RawPacket

FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80

_ETH_IPV4, _ETH_IPV6 = 0x0800, 0x86DD
_VLAN = (0x8100, 0x88A8, 0x9100)
_IPV6_EXT = (0, 43, 60)          # hop-by-hop, routing, destination options


@dataclass(slots=True)
class Packet:
    ts: int            # microseconds
    src: bytes
    dst: bytes
    sport: int
    dport: int
    proto: int         # 6, 17, or 0 for anything else
    payload: int       # transport payload bytes
    header: int        # transport header bytes
    flags: int         # TCP flags byte, 0 for non-TCP
    window: int        # TCP window, -1 for non-TCP


def _ip_offset(raw: RawPacket) -> tuple[int, int] | None:
    """(offset of the IP header, ethertype) for the link types CICFlowMeter's reader handles."""
    d, lt = raw.data, raw.linktype
    if lt == 1:                                     # Ethernet
        off, et = 14, int.from_bytes(d[12:14], "big") if len(d) >= 14 else 0
        while et in _VLAN and len(d) >= off + 4:
            et = int.from_bytes(d[off + 2:off + 4], "big")
            off += 4
        return off, et
    if lt == 113:                                   # Linux cooked capture v1
        return 16, int.from_bytes(d[14:16], "big") if len(d) >= 16 else 0
    if lt == 276:                                   # Linux cooked capture v2
        return 20, int.from_bytes(d[0:2], "big") if len(d) >= 20 else 0
    if lt in (0, 108):                              # BSD loopback / OpenBSD loopback
        if len(d) < 4:
            return None
        fam = int.from_bytes(d[:4], "little" if lt == 0 else "big")
        if fam > 0xFFFF:                            # written on a machine of the other byte order
            fam = int.from_bytes(d[:4], "big" if lt == 0 else "little")
        return 4, _ETH_IPV4 if fam == 2 else (_ETH_IPV6 if fam in (10, 24, 28, 30) else 0)
    if lt in (101, 228, 229, 12, 14):               # raw IP
        if not d:
            return None
        v = d[0] >> 4
        return 0, _ETH_IPV4 if v == 4 else (_ETH_IPV6 if v == 6 else 0)
    return None


def parse(raw: RawPacket) -> Packet | None:
    loc = _ip_offset(raw)
    if loc is None:
        return None
    off, ethertype = loc
    d = raw.data
    if ethertype == _ETH_IPV4 and len(d) >= off + 20 and d[off] >> 4 == 4:
        ihl = (d[off] & 0x0F) * 4
        total = int.from_bytes(d[off + 2:off + 4], "big") or (len(d) - off)   # 0 with TCP segmentation offload
        frag_off = int.from_bytes(d[off + 6:off + 8], "big") & 0x1FFF
        proto = d[off + 9]
        src, dst = bytes(d[off + 12:off + 16]), bytes(d[off + 16:off + 20])
        l4, l4_len = off + ihl, total - ihl
        if frag_off:
            proto = -1                              # no transport header in this fragment
    elif ethertype == _ETH_IPV6 and len(d) >= off + 40 and d[off] >> 4 == 6:
        plen = int.from_bytes(d[off + 4:off + 6], "big")
        nxt = d[off + 6]
        src, dst = bytes(d[off + 8:off + 24]), bytes(d[off + 24:off + 40])
        l4, l4_len = off + 40, plen
        while nxt in _IPV6_EXT and len(d) >= l4 + 2:
            ext = (d[l4 + 1] + 1) * 8
            nxt, l4, l4_len = d[l4], l4 + ext, l4_len - ext
        if nxt == 44 and len(d) >= l4 + 8:          # fragment header
            frag = int.from_bytes(d[l4 + 2:l4 + 4], "big") >> 3
            nxt, l4, l4_len = d[l4], l4 + 8, l4_len - 8
            if frag:
                nxt = -1
        proto = nxt
    else:
        return None

    if proto == 6 and len(d) >= l4 + 20:
        hdr = (d[l4 + 12] >> 4) * 4
        sport, dport, win = struct.unpack("!HH", d[l4:l4 + 4]) + (int.from_bytes(d[l4 + 14:l4 + 16], "big"),)
        return Packet(raw.ts_us, src, dst, sport, dport, 6, max(0, l4_len - hdr), hdr, d[l4 + 13], win)
    if proto == 17 and len(d) >= l4 + 8:
        sport, dport = struct.unpack("!HH", d[l4:l4 + 4])
        return Packet(raw.ts_us, src, dst, sport, dport, 17, max(0, l4_len - 8), 8, 0, -1)
    return Packet(raw.ts_us, src, dst, 0, 0, 0, 0, 0, 0, -1)
