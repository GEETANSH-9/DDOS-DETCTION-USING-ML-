"""Bidirectional flows and their features, computed the way CIC-DDoS2019's CSVs were.

The rules below come from CICFlowMeter's 2018 source (BasicFlow.java, FlowGenerator.java) and were each
checked against the 277,302-flow day-1 sample; docs/feature_parity.md lists every rule with the check:

  * a flow ends when a packet arrives more than `flow_timeout` after the flow started (the old flow is
    kept only if it has 2+ packets) or with the first packet that carries FIN; at the end of a capture,
    flows with 2+ packets are written out;
  * the first packet is always forward; later packets are forward when their source IP equals the flow's;
  * packet lengths are TCP/UDP payload bytes, and the first packet's length is counted twice in
    Min/Max/Mean/Std/Variance Packet Length and Average Packet Size;
  * TCP flags are read from the first packet only, and the eight "... Flag Count" columns are permuted
    (Java HashMap order of the flag names, with CWR spelled "CWE"): the column named "ACK Flag Count"
    holds SYN, and so on - see CIC2019_FLAG_COLUMNS;
  * act_data_pkt_fwd skips the first packet; Down/Up Ratio is an integer division; subflow columns equal
    the totals; bulk columns are always 0; Init_Win_bytes_backward is the last backward packet's window;
  * standard deviations are sample standard deviations (n - 1), from Apache Commons Math's algorithm;
  * Flow Bytes/s and Flow Packets/s divide by a zero duration (inf, or NaN for 0/0); Fwd/Bwd Packets/s
    are 0 instead.
Header-length columns are the real header sizes here; in CIC-DDoS2019 they are corrupted for UDP.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone

from .packet import ACK, CWR, ECE, FIN, PSH, RST, SYN, URG, Packet

NAN = math.nan

# CSV column name -> TCP flag whose first-packet value CIC-DDoS2019 stores in it (verified on day 01-12:
# with this order every TCP flow's first packet has SYN, ACK or RST, and 99.98% of SYN-flood flows have SYN).
CIC2019_FLAG_COLUMNS = {
    "FIN Flag Count": CWR, "SYN Flag Count": RST, "RST Flag Count": PSH, "PSH Flag Count": ECE,
    "ACK Flag Count": SYN, "URG Flag Count": ACK, "CWE Flag Count": FIN, "ECE Flag Count": URG,
}


class Stats:
    """Running count, sum, mean, sample variance, min and max (Apache Commons Math SummaryStatistics)."""

    __slots__ = ("n", "m1", "m2", "total", "lo", "hi")

    def __init__(self) -> None:
        self.n, self.m1, self.m2, self.total, self.lo, self.hi = 0, 0.0, 0.0, 0.0, NAN, NAN

    def add(self, x: float) -> None:
        x = float(x)
        if self.n == 0:
            self.lo = self.hi = x
        else:
            if x < self.lo:
                self.lo = x
            if x > self.hi:
                self.hi = x
        self.n += 1
        dev = x - self.m1
        ndev = dev / self.n
        self.m1 += ndev
        self.m2 += (self.n - 1) * dev * ndev
        self.total += x

    @property
    def mean(self) -> float:
        return self.m1 if self.n else NAN

    @property
    def var(self) -> float:
        return NAN if self.n == 0 else (0.0 if self.n == 1 else self.m2 / (self.n - 1))

    @property
    def std(self) -> float:
        return NAN if self.n == 0 else math.sqrt(self.var)


def _signed(b: int) -> int:
    return b - 256 if b > 127 else b


def ip_str(addr: bytes) -> str:
    if len(addr) == 4:
        return ".".join(str(b) for b in addr)
    return ":".join(f"{int.from_bytes(addr[i:i + 2], 'big'):x}" for i in range(0, 16, 2))


def flow_id(p: Packet) -> str:
    """CICFlowMeter's flow key: lower address first, comparing bytes as Java's signed bytes."""
    forward = True
    for a, b in zip(p.src, p.dst, strict=False):
        if a != b:
            forward = _signed(a) < _signed(b)
            break
    if forward:
        return f"{ip_str(p.src)}-{ip_str(p.dst)}-{p.sport}-{p.dport}-{p.proto}"
    return f"{ip_str(p.dst)}-{ip_str(p.src)}-{p.dport}-{p.sport}-{p.proto}"


class Flow:
    __slots__ = ("fid", "src", "dst", "sport", "dport", "proto", "start", "last", "fwd", "bwd", "length", "iat",
                 "fwd_iat", "bwd_iat", "active", "idle", "fwd_last", "bwd_last", "fwd_hdr", "bwd_hdr",
                 "first_flags", "init_win_fwd", "init_win_bwd", "act_data_fwd", "min_seg_fwd", "start_active",
                 "end_active")

    def __init__(self, p: Packet, fid: str, inherit: Flow | None = None) -> None:
        self.fid = fid
        self.fwd, self.bwd, self.length, self.iat = Stats(), Stats(), Stats(), Stats()
        self.fwd_iat, self.bwd_iat, self.active, self.idle = Stats(), Stats(), Stats(), Stats()
        self.start = self.last = self.fwd_last = self.start_active = self.end_active = p.ts
        self.bwd_last = 0
        self.length.add(p.payload)                 # CICFlowMeter counts the first packet twice here
        self.length.add(p.payload)
        self.fwd.add(p.payload)                    # the first packet is always forward
        self.fwd_hdr, self.bwd_hdr = p.header, 0
        self.first_flags = p.flags
        self.init_win_fwd, self.init_win_bwd = p.window, -1
        self.act_data_fwd = 0
        self.min_seg_fwd = p.header
        self.proto = p.proto
        if inherit is None:
            self.src, self.dst, self.sport, self.dport = p.src, p.dst, p.sport, p.dport
        else:                                      # a flow restarted after the timeout keeps the old direction
            self.src, self.dst, self.sport, self.dport = inherit.src, inherit.dst, inherit.sport, inherit.dport

    @property
    def packets(self) -> int:
        return self.fwd.n + self.bwd.n

    def add(self, p: Packet) -> None:
        self.length.add(p.payload)
        if p.src == self.src:
            if p.payload >= 1:
                self.act_data_fwd += 1
            self.fwd.add(p.payload)
            self.fwd_hdr += p.header
            if self.fwd.n > 1:
                self.fwd_iat.add(p.ts - self.fwd_last)
            self.fwd_last = p.ts
            if p.header < self.min_seg_fwd:
                self.min_seg_fwd = p.header
        else:
            self.bwd.add(p.payload)
            self.init_win_bwd = p.window
            self.bwd_hdr += p.header
            if self.bwd.n > 1:
                self.bwd_iat.add(p.ts - self.bwd_last)
            self.bwd_last = p.ts
        self.iat.add(p.ts - self.last)
        self.last = p.ts

    def update_active_idle(self, ts: int, threshold: int) -> None:
        if ts - self.end_active > threshold:
            if self.end_active - self.start_active > 0:
                self.active.add(self.end_active - self.start_active)
            self.idle.add(ts - self.end_active)
            self.start_active = self.end_active = ts
        else:
            self.end_active = ts

    def features(self) -> dict:
        """One CSV row with CIC-DDoS2019's column names (identifier columns included, Label empty)."""
        dur = self.last - self.start
        n, nf, nb = self.packets, self.fwd.n, self.bwd.n
        fb, bb = self.fwd.total, self.bwd.total

        def per_s(x: float) -> float:                # Java double division: x/0.0 is inf, 0/0.0 is NaN
            if dur:
                return x / (dur / 1e6)
            return NAN if x == 0 else math.inf

        def four(s: Stats) -> list[float]:
            return [s.hi, s.lo, s.mean, s.std] if s.n else [0.0] * 4

        def five(s: Stats, count: int) -> list[float]:
            return [s.total, s.mean, s.std, s.hi, s.lo] if count > 1 else [0.0] * 5

        f_max, f_min, f_mean, f_std = four(self.fwd)
        b_max, b_min, b_mean, b_std = four(self.bwd)
        fi = five(self.fwd_iat, nf)
        bi = five(self.bwd_iat, nb)
        act = [self.active.mean, self.active.std, self.active.hi, self.active.lo] if self.active.n else [0.0] * 4
        idl = [self.idle.mean, self.idle.std, self.idle.hi, self.idle.lo] if self.idle.n else [0.0] * 4
        row = {
            "Flow ID": self.fid, "Source IP": ip_str(self.src), "Source Port": self.sport,
            "Destination IP": ip_str(self.dst), "Destination Port": self.dport, "Protocol": self.proto,
            "Timestamp": datetime.fromtimestamp(self.start / 1e6, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "Flow Duration": dur, "Total Fwd Packets": nf, "Total Backward Packets": nb,
            "Total Length of Fwd Packets": fb, "Total Length of Bwd Packets": bb,
            "Fwd Packet Length Max": f_max, "Fwd Packet Length Min": f_min, "Fwd Packet Length Mean": f_mean,
            "Fwd Packet Length Std": f_std, "Bwd Packet Length Max": b_max, "Bwd Packet Length Min": b_min,
            "Bwd Packet Length Mean": b_mean, "Bwd Packet Length Std": b_std,
            "Flow Bytes/s": per_s(fb + bb), "Flow Packets/s": per_s(n),
            "Flow IAT Mean": self.iat.mean, "Flow IAT Std": self.iat.std, "Flow IAT Max": self.iat.hi,
            "Flow IAT Min": self.iat.lo,
            "Fwd IAT Total": fi[0], "Fwd IAT Mean": fi[1], "Fwd IAT Std": fi[2], "Fwd IAT Max": fi[3],
            "Fwd IAT Min": fi[4],
            "Bwd IAT Total": bi[0], "Bwd IAT Mean": bi[1], "Bwd IAT Std": bi[2], "Bwd IAT Max": bi[3],
            "Bwd IAT Min": bi[4],
            "Fwd PSH Flags": int(bool(self.first_flags & PSH)), "Bwd PSH Flags": 0,
            "Fwd URG Flags": int(bool(self.first_flags & URG)), "Bwd URG Flags": 0,
            "Fwd Header Length": self.fwd_hdr, "Bwd Header Length": self.bwd_hdr,
            "Fwd Packets/s": nf / (dur / 1e6) if dur else 0.0, "Bwd Packets/s": nb / (dur / 1e6) if dur else 0.0,
            "Min Packet Length": self.length.lo, "Max Packet Length": self.length.hi,
            "Packet Length Mean": self.length.mean, "Packet Length Std": self.length.std,
            "Packet Length Variance": self.length.var,
        }
        for col, bit in CIC2019_FLAG_COLUMNS.items():
            row[col] = int(bool(self.first_flags & bit))
        row.update({
            "Down/Up Ratio": float(nb // nf) if nf else 0.0,
            "Average Packet Size": self.length.total / n,
            "Avg Fwd Segment Size": fb / nf if nf else 0.0, "Avg Bwd Segment Size": bb / nb if nb else 0.0,
            "Fwd Header Length.1": self.fwd_hdr,
            "Fwd Avg Bytes/Bulk": 0, "Fwd Avg Packets/Bulk": 0, "Fwd Avg Bulk Rate": 0,
            "Bwd Avg Bytes/Bulk": 0, "Bwd Avg Packets/Bulk": 0, "Bwd Avg Bulk Rate": 0,
            "Subflow Fwd Packets": nf, "Subflow Fwd Bytes": int(fb), "Subflow Bwd Packets": nb,
            "Subflow Bwd Bytes": int(bb),
            "Init_Win_bytes_forward": self.init_win_fwd, "Init_Win_bytes_backward": self.init_win_bwd,
            "act_data_pkt_fwd": self.act_data_fwd, "min_seg_size_forward": self.min_seg_fwd,
            "Active Mean": act[0], "Active Std": act[1], "Active Max": act[2], "Active Min": act[3],
            "Idle Mean": idl[0], "Idle Std": idl[1], "Idle Max": idl[2], "Idle Min": idl[3],
            "Label": "",
        })
        return row


class FlowGenerator:
    """Turns packets into finished flows with CICFlowMeter's rules (timeouts in microseconds)."""

    def __init__(self, flow_timeout_us: int = 120_000_000, activity_timeout_us: int = 5_000_000) -> None:
        self.flow_timeout = flow_timeout_us
        self.activity_timeout = activity_timeout_us
        self.flows: dict[str, Flow] = {}

    def add(self, p: Packet) -> Flow | None:
        """Add one packet; returns the flow it finished, if any."""
        fid = flow_id(p)
        flow = self.flows.get(fid)
        if flow is None:
            self.flows[fid] = Flow(p, fid)
            return None
        if p.ts - flow.start > self.flow_timeout:
            self.flows[fid] = Flow(p, fid, inherit=flow)
            return flow if flow.packets > 1 else None
        if p.flags & FIN:
            flow.add(p)
            del self.flows[fid]
            return flow
        flow.update_active_idle(p.ts, self.activity_timeout)
        flow.add(p)
        return None

    def expire(self, now_us: int) -> list[Flow]:
        """Finish flows that started more than flow_timeout before `now_us` (for live capture, where a flow
        may never see another packet). CICFlowMeter itself only checks the timeout when a packet arrives."""
        done = [f for f in self.flows.values() if now_us - f.start > self.flow_timeout]
        for f in done:
            del self.flows[f.fid]
        return [f for f in done if f.packets > 1]

    def expire_idle(self, now_us: int, idle_us: int) -> list[Flow]:
        """Finish flows with no packet for `idle_us` (live use only, like NetFlow's inactive timeout).

        CICFlowMeter has no such rule, so a flow that would have received more packets later is split here;
        flows that receive no further packet get exactly CICFlowMeter's features, only sooner."""
        done = [f for f in self.flows.values() if now_us - f.last > idle_us]
        for f in done:
            del self.flows[f.fid]
        return [f for f in done if f.packets > 1]

    def flush(self) -> list[Flow]:
        """Finish every open flow with 2+ packets (end of a capture file)."""
        done = [f for f in self.flows.values() if f.packets > 1]
        self.flows.clear()
        return done
