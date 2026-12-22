"""Per-destination context features: what a destination received just before a flow started.

One flow at a time cannot reveal a SYN flood: 74.5% of SYN-flood flows have exactly the same 59 feature
values as some benign flow. Real detectors look across flows. For each flow, these features describe the
flows to the same destination that started *before* it (never at the same time or later):

    ctx_flows_1s        flows started in the last 1 s
    ctx_flows_10s       flows started in the last 10 s
    ctx_src_ports_10s   distinct source ports among those 10 s of flows
    ctx_src_ips_10s     distinct source IPs among them
    ctx_syn_share_10s   share of them whose first packet is a SYN (NaN when there are none)

The windows are [t - 1 s, t) and [t - 10 s, t), where t is the flow's start time. In the CIC CSVs the
first-packet SYN flag is stored in the column named "ACK Flag Count" (see flowmeter.CIC2019_FLAG_COLUMNS).

Offline (training and evaluation), the values need every flow, not only the sample. `build_index` streams
the full CSVs once and keeps five compact columns in NumPy arrays: start time, source, destination, source
port and SYN. `ContextIndex.query` then computes the features at any (destination, start time). Live, a
`LiveContext` sees only flows that have finished, so a flow that is still open when another one finishes is
missing from that flow's context. This is the expected source of difference between live and offline values.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd

from .flowmeter.flow import CIC2019_FLAG_COLUMNS
from .flowmeter.packet import SYN
from .schema import CONTEXT as CONTEXT_COLUMNS

SHORT_US, LONG_US = 1_000_000, 10_000_000
SYN_COLUMN = next(col for col, bit in CIC2019_FLAG_COLUMNS.items() if bit == SYN)       # "ACK Flag Count"
INDEX_FILE = "index.npz"
_EPOCH = datetime(1970, 1, 1)


# --- parsing ------------------------------------------------------------------------------------------------

def ip_key(ip: str) -> int:
    """IPv4 address as its 32-bit number; anything else as a 32-bit hash (none occur in CIC-DDoS2019 day 01-12)."""
    ip = ip.strip()
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        addr = None
    if addr is not None and addr.version == 4:
        return int(addr)
    return int.from_bytes(hashlib.blake2b(ip.encode(), digest_size=4).digest(), "big")


_DAY_US: dict[str, int] = {}


def timestamp_us(ts: str) -> int:
    """'2018-12-01 13:30:30.741913' -> microseconds since 1970 (no time zone: the CSVs' local clock)."""
    ts = ts.strip()
    day = ts[:10]
    base = _DAY_US.get(day)
    if base is None:
        base = _DAY_US[day] = int((datetime.strptime(day, "%Y-%m-%d") - _EPOCH).total_seconds()) * 1_000_000
    clock, _, frac = ts[11:].partition(".")
    h, m, s = clock.split(":")
    return base + ((int(h) * 60 + int(m)) * 60 + int(s)) * 1_000_000 + int((frac + "000000")[:6])


def timestamps_us(series: pd.Series) -> np.ndarray:
    """Parsed datetime64 column (io.read_flows' `ts`) -> int64 microseconds since 1970."""
    return series.to_numpy("datetime64[us]").astype("int64")


def parse_segment(path: str | Path, start: int, end: int) -> dict[str, np.ndarray]:
    """Read the lines of a CICFlowMeter CSV that start in [start, end) and keep the five context columns."""
    path = Path(path)
    with open(path, "rb") as f:
        header = [h.strip() for h in f.readline().decode("utf-8", "replace").rstrip("\r\n").split(",")]
    n_commas = len(header) - 1
    i_src, i_dst = header.index("Source IP"), header.index("Destination IP")
    i_sport, i_ts, i_syn = header.index("Source Port"), header.index("Timestamp"), header.index(SYN_COLUMN)
    ips: dict[bytes, int] = {}
    ts, src, dst, sport, syn = [], [], [], [], []
    skipped = 0
    with open(path, "rb") as f:
        if start == 0:
            f.readline()
        else:
            f.seek(start - 1)
            f.readline()
        pos = f.tell()
        for raw in f:
            if pos >= end:
                break
            pos += len(raw)
            parts = raw.split(b",")
            if len(parts) != n_commas + 1:
                skipped += 1
                continue
            try:
                t = timestamp_us(parts[i_ts].decode())
                s_ip, d_ip = parts[i_src], parts[i_dst]
                s = ips.get(s_ip)
                if s is None:
                    s = ips[s_ip] = ip_key(s_ip.decode())
                d = ips.get(d_ip)
                if d is None:
                    d = ips[d_ip] = ip_key(d_ip.decode())
                p = int(parts[i_sport])
                y = int(float(parts[i_syn])) > 0
            except ValueError:
                skipped += 1
                continue
            ts.append(t)
            src.append(s)
            dst.append(d)
            sport.append(p)
            syn.append(y)
    return {"ts": np.array(ts, dtype=np.int64), "src": np.array(src, dtype=np.uint32),
            "dst": np.array(dst, dtype=np.uint32), "sport": np.array(sport, dtype=np.uint16),
            "syn": np.array(syn, dtype=np.uint8), "skipped": np.array(skipped)}


def _parse_to_file(args) -> dict:
    path, start, end, seg_file = args
    seg_file = Path(seg_file)
    if not seg_file.exists():
        arrays = parse_segment(path, start, end)
        tmp = seg_file.with_name(seg_file.name + ".tmp.npz")
        np.savez(tmp, **arrays)
        tmp.replace(seg_file)               # a killed run never leaves a half-written segment
    with np.load(seg_file) as z:
        return {"file": Path(path).name, "segment": seg_file.name, "rows": int(len(z["ts"])),
                "skipped": int(z["skipped"])}


# --- the index ----------------------------------------------------------------------------------------------

def _previous_same(group: np.ndarray, key: np.ndarray) -> np.ndarray:
    """For rows sorted by (group, time): index of the previous row with the same group and key, or -1."""
    combined = (group.astype(np.uint64) << np.uint64(32)) | key.astype(np.uint64)
    order = np.argsort(combined, kind="stable").astype(np.int32)        # stable: keeps time order within a key
    del combined
    k_sorted = (group[order].astype(np.uint64) << np.uint64(32)) | key[order].astype(np.uint64)
    same = np.empty(len(order), dtype=bool)
    same[0] = False
    np.equal(k_sorted[1:], k_sorted[:-1], out=same[1:])
    del k_sorted
    prev = np.full(len(order), -1, dtype=np.int32)
    prev[order[1:][same[1:]]] = order[:-1][same[1:]]
    return prev


class ContextIndex:
    """All flows sorted by (destination, start time), with what the window queries need."""

    def __init__(self, dst, ts, syn, prev_port, prev_ip):
        self.dst, self.ts = dst, ts
        self.syn_cum = np.concatenate([[0], np.cumsum(syn, dtype=np.int64)])
        self.prev_port, self.prev_ip = prev_port, prev_ip
        bounds = np.flatnonzero(np.diff(dst)) + 1
        self.starts = np.concatenate([[0], bounds]).astype(np.int64)
        self.ends = np.concatenate([bounds, [len(dst)]]).astype(np.int64)
        self.group_dst = dst[self.starts] if len(dst) else dst[:0]

    @classmethod
    def from_arrays(cls, ts, src, dst, sport, syn) -> ContextIndex:
        order = np.lexsort((ts, dst)).astype(np.int32)
        ts, src, dst, sport, syn = ts[order], src[order], dst[order], sport[order], syn[order]
        del order
        if len(ts) == 0:
            empty = np.zeros(0, dtype=np.int32)
            return cls(dst, ts, syn, empty, empty)
        return cls(dst, ts, syn, _previous_same(dst, sport), _previous_same(dst, src))

    @classmethod
    def from_frame(cls, flows: pd.DataFrame) -> ContextIndex:
        """From CICFlowMeter-format rows (a CSV read by io.read_flows, or flows from the extractor)."""
        ts = timestamps_us(flows["ts"]) if "ts" in flows.columns else \
            np.array([timestamp_us(str(t)) for t in flows["Timestamp"]], dtype=np.int64)
        return cls.from_arrays(ts, _ip_array(flows["Source IP"]), _ip_array(flows["Destination IP"]),
                               flows["Source Port"].to_numpy().astype(np.uint16),
                               (pd.to_numeric(flows[SYN_COLUMN]).to_numpy() > 0).astype(np.uint8))

    def save(self, out_dir: str | Path, info: dict | None = None) -> Path:
        out = Path(out_dir) / INDEX_FILE
        syn = np.diff(self.syn_cum).astype(np.uint8)
        np.savez(out, dst=self.dst, ts=self.ts, syn=syn, prev_port=self.prev_port, prev_ip=self.prev_ip)
        if info is not None:
            (Path(out_dir) / "index.json").write_text(json.dumps(info, indent=2))
        return out

    @classmethod
    def load(cls, out_dir: str | Path) -> ContextIndex:
        with np.load(Path(out_dir) / INDEX_FILE) as z:
            return cls(z["dst"], z["ts"], z["syn"], z["prev_port"], z["prev_ip"])

    def query(self, dst: np.ndarray, ts: np.ndarray) -> pd.DataFrame:
        """Context features for flows to DST starting at TS (int64 microseconds), from earlier flows only."""
        dst, ts = np.asarray(dst, dtype=np.uint32), np.asarray(ts, dtype=np.int64)
        n = len(dst)
        out = {c: np.zeros(n) for c in CONTEXT_COLUMNS}
        out["ctx_syn_share_10s"][:] = np.nan
        g = np.searchsorted(self.group_dst, dst)
        found = (g < len(self.group_dst)) & (self.group_dst[np.minimum(g, len(self.group_dst) - 1)] == dst)
        for qi in np.flatnonzero(found):
            lo, hi = self.starts[g[qi]], self.ends[g[qi]]
            t = self.ts[lo:hi]
            r = lo + np.searchsorted(t, ts[qi], "left")                 # strictly earlier than the flow
            l10 = lo + np.searchsorted(t, ts[qi] - LONG_US, "left")
            l1 = lo + np.searchsorted(t, ts[qi] - SHORT_US, "left")
            n10 = r - l10
            out["ctx_flows_1s"][qi] = r - l1
            out["ctx_flows_10s"][qi] = n10
            if n10:
                # a row is the first of its key inside [l10, r) when its previous same-key row is before l10
                out["ctx_src_ports_10s"][qi] = np.count_nonzero(self.prev_port[l10:r] < l10)
                out["ctx_src_ips_10s"][qi] = np.count_nonzero(self.prev_ip[l10:r] < l10)
                out["ctx_syn_share_10s"][qi] = (self.syn_cum[r] - self.syn_cum[l10]) / n10
        return pd.DataFrame(out)

    def query_frame(self, flows: pd.DataFrame) -> pd.DataFrame:
        ts = timestamps_us(flows["ts"]) if "ts" in flows.columns else \
            np.array([timestamp_us(str(t)) for t in flows["Timestamp"]], dtype=np.int64)
        res = self.query(_ip_array(flows["Destination IP"]), ts)
        res.index = flows.index
        return res


def _ip_array(series: pd.Series) -> np.ndarray:
    cache: dict[str, int] = {}
    out = np.empty(len(series), dtype=np.uint32)
    for i, ip in enumerate(series.astype(str)):
        v = cache.get(ip)
        if v is None:
            v = cache[ip] = ip_key(ip)
        out[i] = v
    return out


def build_index(files: list[Path], work_dir: str | Path, parallel: int = 4,
                segment_bytes: int = 500_000_000, log=print) -> dict:
    """Stream the CSVs once (resumable, per segment) and save the sorted index to WORK_DIR/index.npz."""
    from .sampling import plan_segments

    work = Path(work_dir)
    (work / "segments").mkdir(parents=True, exist_ok=True)
    jobs = [(str(p), s, e, str(work / "segments" / f"{Path(p).stem}.seg{i}.npz"))
            for p in files for i, s, e in plan_segments(p, segment_bytes)]
    done = []
    with ProcessPoolExecutor(max_workers=parallel) as ex:
        for r in ex.map(_parse_to_file, jobs):
            done.append(r)
            log(json.dumps(r))
    parts = {k: [] for k in ("ts", "src", "dst", "sport", "syn")}
    for job in jobs:
        with np.load(job[3]) as z:
            for k in parts:
                parts[k].append(z[k])
    arrays = {k: np.concatenate(v) for k, v in parts.items()}
    del parts
    log(f"sorting {len(arrays['ts']):,} flows")
    idx = ContextIndex.from_arrays(**arrays)
    info = {"files": [Path(p).name for p in files], "flows": int(len(idx.ts)),
            "skipped_malformed": int(sum(r["skipped"] for r in done)),
            "destinations": int(len(idx.group_dst)), "segments": done}
    idx.save(work, info)
    log(f"wrote {work / INDEX_FILE}")
    return info


def augment_samples(index: ContextIndex, sample_dir: str | Path, out_dir: str | Path, day: str = "01-12",
                    log=print) -> list[Path]:
    """Add the context columns to each *.sample.csv in SAMPLE_DIR and write them to OUT_DIR."""
    from .io import find_day_files, read_flows

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for path in find_day_files(sample_dir, day):
        raw = pd.read_csv(path, low_memory=False)
        flows = read_flows(path, day=day)
        ctx = index.query_frame(flows)
        for c in CONTEXT_COLUMNS:
            raw[c] = ctx[c].to_numpy()
        target = out / path.name
        raw.to_csv(target, index=False)
        counts = path.with_name(path.name.replace(".sample.csv", ".counts.json"))
        if counts.exists():
            (out / counts.name).write_text(counts.read_text())
        written.append(target)
        log(f"{target.name}: {len(raw):,} rows, median ctx_flows_10s {np.nanmedian(ctx['ctx_flows_10s']):.0f}")
    return written


# --- live ---------------------------------------------------------------------------------------------------

class LiveContext:
    """The same features from the stream of finished flows. A flow's context is computed when it finishes,
    from the finished flows that started before it; a flow still open at that moment is not counted.

    Each destination keeps its finished flows sorted by start time; a query looks only at the 10 s before the
    flow's start, so its cost is the number of flows in that window. Flows older than HORIZON (longer than the
    extractor's flow timeout plus the window) are dropped."""

    def __init__(self, horizon_us: int = 130_000_000):
        self.starts: dict[int, list[int]] = defaultdict(list)
        self.rows: dict[int, list[tuple[int, int, int]]] = defaultdict(list)     # (src, sport, syn), same order
        self.horizon = horizon_us
        self._latest = 0

    def observe(self, dst: int, start_us: int, src: int, sport: int, syn: bool) -> dict:
        """Features for a finished flow, then remember it for later flows."""
        from bisect import bisect_left, bisect_right

        starts, rows = self.starts[dst], self.rows[dst]
        r = bisect_left(starts, start_us)
        l10 = bisect_left(starts, start_us - LONG_US, 0, r)
        l1 = bisect_left(starts, start_us - SHORT_US, l10, r)
        window = rows[l10:r]
        n10 = len(window)
        feats = {"ctx_flows_1s": float(r - l1), "ctx_flows_10s": float(n10),
                 "ctx_src_ports_10s": float(len({w[1] for w in window})),
                 "ctx_src_ips_10s": float(len({w[0] for w in window})),
                 "ctx_syn_share_10s": sum(w[2] for w in window) / n10 if n10 else float("nan")}
        at = bisect_right(starts, start_us)
        starts.insert(at, start_us)
        rows.insert(at, (src, sport, int(syn)))
        self._latest = max(self._latest, start_us)
        cut = bisect_left(starts, self._latest - self.horizon)
        if cut > 4096:
            del starts[:cut], rows[:cut]
        return feats

    def observe_row(self, row: dict) -> dict:
        """From a flow's CICFlowMeter-format feature dict (Flow.features())."""
        return self.observe(ip_key(str(row["Destination IP"])), timestamp_us(str(row["Timestamp"])),
                            ip_key(str(row["Source IP"])), int(row["Source Port"]), float(row[SYN_COLUMN]) > 0)


def default_parallel() -> int:
    return max(1, min(4, (os.cpu_count() or 2) // 2))


# --- live against offline -----------------------------------------------------------------------------------

def compare_live_offline(pcap: str | Path, detector, **live_kwargs) -> dict:
    """Replay PCAP with live context features, then compute the offline values for the same flows (from every
    flow, finished or not) and report how often and by how much they differ, per feature."""
    from .live import replay

    rows: list[dict] = []
    stats = replay(pcap, detector, context=True, on_flow=rows.append, **live_kwargs)
    result = {"capture": Path(pcap).name, "packets": stats["packets"], "flows": len(rows), "features": {}}
    if not rows:
        return result
    flows = pd.DataFrame(rows)
    offline = ContextIndex.from_frame(flows).query_frame(flows)
    for c in CONTEXT_COLUMNS:
        live_v, off_v = flows[c].to_numpy(dtype=float), offline[c].to_numpy(dtype=float)
        both_nan = np.isnan(live_v) & np.isnan(off_v)
        diff = np.where(both_nan, 0.0, np.abs(live_v - off_v))
        diff = np.nan_to_num(diff, nan=1.0)                 # one side NaN (no flows), the other not: count as differing
        result["features"][c] = {"equal_share": float(np.mean(diff == 0)), "mean_abs_diff": float(diff.mean()),
                                 "max_abs_diff": float(diff.max()),
                                 "live_lower_share": float(np.mean(np.nan_to_num(live_v, nan=0)
                                                                   < np.nan_to_num(off_v, nan=0)))}
    return result
