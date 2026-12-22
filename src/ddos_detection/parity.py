"""Parity on the dataset's own packets: our extractor on a CIC-DDoS2019 PCAP against the published CSV rows.

    ddos-detect parity PCAP --csv-dir data/01-12 --out results/v2/parity/<name>.json [--max-packets N]

1. Extract flows from the capture with `flowmeter` (streaming; --max-packets stops early).
2. Find the clock offset between the CSVs (the lab's local time) and the capture (UTC): stream the CSVs once,
   keep the start times of rows whose Flow ID also occurs in the capture, and try offsets from -12 h to +14 h
   in 15-minute steps. For each offset, count our flows that have a CSV row with the same Flow ID starting
   within 1 ms. Keep the offset with the most matches.
3. Stream the CSVs again, keeping the rows whose Timestamp string falls inside the capture's time range after
   the offset (string comparison; no file is loaded whole).
4. Match those rows to our flows on Flow ID and start time (within 1 ms), one to one, and compare every column
   both sides have: exactly, or within a relative difference of 1e-9.
"""

from __future__ import annotations

import json
import math
import time
from collections import defaultdict
from collections.abc import Callable, Iterable
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from .context import timestamp_us
from .flowmeter import FlowGenerator, iter_packets, parse
from .schema import BEHAVIOURAL

MATCH_US = 1_000
OFFSET_STEP_US = 15 * 60 * 1_000_000
OFFSETS_US = range(-12 * 3600 * 1_000_000, 14 * 3600 * 1_000_000 + 1, OFFSET_STEP_US)
HEADER_COLUMNS = ("Fwd Header Length", "Bwd Header Length", "Fwd Header Length.1", "min_seg_size_forward")
SKIP_COLUMNS = {"Unnamed: 0", "Flow ID", "Timestamp", "Label", "SimillarHTTP", "Inbound"}
REL_TOL = 1e-9


def _fmt(us: int) -> str:
    return datetime.fromtimestamp(us / 1e6, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")


def extract(pcap: str | Path, max_packets: int | None = None, flow_timeout_s: float = 120.0,
            activity_timeout_s: float = 5.0, log: Callable[[str], None] = print) -> tuple[list[dict], dict]:
    """Flows from PCAP (each with `_start_us`) and a description of the capture."""
    gen = FlowGenerator(int(flow_timeout_s * 1e6), int(activity_timeout_s * 1e6))
    flows, packets, ip_packets, first, last = [], 0, 0, None, None
    t0 = time.perf_counter()

    def keep(f):
        row = f.features()
        row["_start_us"] = f.start
        flows.append(row)

    for raw in iter_packets(pcap):
        packets += 1
        first = raw.ts_us if first is None else first
        last = raw.ts_us
        p = parse(raw)
        if p is not None:
            ip_packets += 1
            done = gen.add(p)
            if done is not None:
                keep(done)
        if packets % 1_000_000 == 0:
            log(f"{packets:,} packets, {len(flows):,} flows, {time.perf_counter() - t0:.0f} s")
        if max_packets and packets >= max_packets:
            break
    for f in gen.flush():
        keep(f)
    info = {"capture": Path(pcap).name, "bytes": Path(pcap).stat().st_size, "packets_read": packets,
            "ip_packets": ip_packets, "first_packet_utc": _fmt(first) if first else None,
            "last_packet_utc": _fmt(last) if last else None, "first_us": first, "last_us": last,
            "flows": len(flows), "max_packets": max_packets, "extract_seconds": round(time.perf_counter() - t0, 1)}
    return flows, info


def _header(path: Path) -> list[str]:
    with open(path, "rb") as f:
        return [h.strip() for h in f.readline().decode("utf-8", "replace").rstrip("\r\n").split(",")]


def _scan_ids(args) -> dict[str, list[int]]:
    path, ids = args
    header = _header(Path(path))
    i_id, i_ts = header.index("Flow ID"), header.index("Timestamp")
    out: dict[str, list[int]] = defaultdict(list)
    with open(path, "rb") as f:
        f.readline()
        for raw in f:
            parts = raw.split(b",", i_ts + 1)
            if len(parts) <= i_ts:
                continue
            fid = parts[i_id].decode().strip()
            if fid in ids:
                try:
                    out[fid].append(timestamp_us(parts[i_ts].decode()))
                except ValueError:
                    continue
    return dict(out)


def scan_flow_ids(files: Iterable[Path], ids: set[str], parallel: int = 4) -> dict[str, list[int]]:
    """CSV start times (as microseconds, local clock) of every row whose Flow ID is in IDS."""
    merged: dict[str, list[int]] = defaultdict(list)
    with ProcessPoolExecutor(max_workers=parallel) as ex:
        for part in ex.map(_scan_ids, [(str(p), ids) for p in files]):
            for k, v in part.items():
                merged[k].extend(v)
    for v in merged.values():
        v.sort()
    return dict(merged)


def _has_within(sorted_ts: list[int], t: int, tol: int = MATCH_US) -> bool:
    from bisect import bisect_left

    i = bisect_left(sorted_ts, t - tol)
    return i < len(sorted_ts) and sorted_ts[i] <= t + tol


def offset_table(flows: list[dict], csv_starts: dict[str, list[int]],
                 offsets: Iterable[int] = OFFSETS_US) -> list[dict]:
    """For each candidate offset (CSV time - capture time), how many of our flows have a matching CSV row."""
    table = []
    for off in offsets:
        n = sum(1 for f in flows if (ts := csv_starts.get(f["Flow ID"])) and _has_within(ts, f["_start_us"] + off))
        table.append({"offset_h": off / 3.6e9, "offset_us": off, "matches": n})
    return table


def _read_range(args) -> list[list[str]]:
    path, lo, hi = args
    header = _header(Path(path))
    n_cols, i_ts = len(header), header.index("Timestamp")
    rows = []
    with open(path, "rb") as f:
        f.readline()
        for raw in f:
            parts = raw.decode("utf-8", "replace").rstrip("\r\n").split(",")
            if len(parts) != n_cols:
                continue
            ts = parts[i_ts].strip()
            if lo <= ts <= hi:
                rows.append([Path(path).name] + parts)
    return rows


def read_csv_range(files: list[Path], lo: str, hi: str, parallel: int = 4) -> tuple[list[str], list[dict]]:
    """Rows whose Timestamp string is in [LO, HI], from every file, as dicts (plus `_file`)."""
    header = _header(files[0])
    rows = []
    with ProcessPoolExecutor(max_workers=parallel) as ex:
        for part in ex.map(_read_range, [(str(p), lo, hi) for p in files]):
            for r in part:
                d = dict(zip(header, (v.strip() for v in r[1:]), strict=True))
                d["_file"] = r[0]
                rows.append(d)
    return header, rows


def _same(csv_value: str, ours) -> bool:
    if str(csv_value).strip() == "":            # the CSVs write NaN (0/0 rates) as an empty field
        csv_value = "nan"
    try:
        x = float(csv_value)
    except ValueError:
        return str(csv_value).strip() == str(ours).strip()
    y = float(ours)
    if math.isnan(x) or math.isnan(y):
        return math.isnan(x) and math.isnan(y)
    if math.isinf(x) or math.isinf(y):
        return x == y
    return x == y or abs(x - y) <= REL_TOL * max(abs(x), abs(y))


def match_and_compare(flows: list[dict], csv_rows: list[dict], offset_us: int, examples: int = 3) -> dict:
    """Match CSV rows to our flows (Flow ID, start within 1 ms after the offset), one to one, closest first."""
    by_id: dict[str, list[dict]] = defaultdict(list)
    for f in flows:
        by_id[f["Flow ID"]].append(f)
    used: set[int] = set()
    pairs = []
    for r in csv_rows:
        t = timestamp_us(r["Timestamp"])
        best, gap = None, MATCH_US + 1
        for f in by_id.get(r["Flow ID"], ()):
            d = abs(f["_start_us"] + offset_us - t)
            if d < gap and id(f) not in used:
                best, gap = f, d
        if best is not None:
            used.add(id(best))
            pairs.append((r, best))
    columns = [c for c in csv_rows[0] if c not in SKIP_COLUMNS and not c.startswith("_")
               and pairs and c in pairs[0][1]] if csv_rows else []
    agree = {c: 0 for c in columns}
    bad_examples: dict[str, list] = defaultdict(list)
    behav_cols = [c for c in BEHAVIOURAL if c in agree]
    by_proto: dict[str, dict[str, int]] = defaultdict(lambda: {"matched": 0, "any_behavioural_difference": 0})
    for r, f in pairs:
        differs = False
        for c in columns:
            if _same(r[c], f[c]):
                agree[c] += 1
            else:
                differs = differs or c in behav_cols
                if len(bad_examples[c]) < examples:
                    bad_examples[c].append({"flow_id": r["Flow ID"], "timestamp": r["Timestamp"], "csv": r[c],
                                            "ours": f[c]})
        proto = by_proto[str(r.get("Protocol", "?"))]
        proto["matched"] += 1
        proto["any_behavioural_difference"] += int(differs)
    unmatched_by_proto: dict[str, int] = defaultdict(int)
    for r in csv_rows:
        unmatched_by_proto[str(r.get("Protocol", "?"))] += 1
    for proto, v in by_proto.items():
        unmatched_by_proto[proto] -= v["matched"]
    n = len(pairs)
    share = {c: (agree[c] / n if n else None) for c in columns}
    behavioural = {c: share[c] for c in BEHAVIOURAL if c in share}
    return {
        "csv_rows_in_range": len(csv_rows), "our_flows": len(flows), "matched": n,
        "matched_share_of_csv": n / len(csv_rows) if csv_rows else None,
        "matched_share_of_ours": n / len(flows) if flows else None,
        "column_agreement": share,
        "behavioural_min_agreement": min(behavioural.values()) if behavioural else None,
        "behavioural_columns_below_99pct": sorted(c for c, v in behavioural.items() if v < 0.99),
        "header_columns_agreement": {c: share.get(c) for c in HEADER_COLUMNS},
        "by_protocol": {p: {**v, "csv_unmatched": unmatched_by_proto[p]} for p, v in sorted(by_proto.items())},
        "csv_unmatched_by_protocol": {p: n for p, n in sorted(unmatched_by_proto.items()) if n},
        "disagreement_examples": {c: v for c, v in bad_examples.items()},
    }


def run(pcap: str | Path, csv_files: list[Path], max_packets: int | None = None, parallel: int = 4,
        log: Callable[[str], None] = print) -> dict:
    flows, info = extract(pcap, max_packets=max_packets, log=log)
    log(f"extracted {info['flows']:,} flows from {info['packets_read']:,} packets "
        f"({info['first_packet_utc']} - {info['last_packet_utc']} UTC)")
    ids = {f["Flow ID"] for f in flows}
    t0 = time.perf_counter()
    starts = scan_flow_ids(csv_files, ids, parallel)
    log(f"{len(starts):,} of {len(ids):,} Flow IDs occur in the CSVs ({time.perf_counter() - t0:.0f} s)")
    table = offset_table(flows, starts)
    best = max(table, key=lambda r: r["matches"])
    log(f"offset {best['offset_h']:+.2f} h: {best['matches']:,} flows matched")
    lo, hi = _fmt(info["first_us"] + best["offset_us"]), _fmt(info["last_us"] + best["offset_us"])
    t0 = time.perf_counter()
    _, rows = read_csv_range(csv_files, lo, hi, parallel)
    log(f"{len(rows):,} CSV rows between {lo} and {hi} ({time.perf_counter() - t0:.0f} s)")
    res = match_and_compare(flows, rows, best["offset_us"])
    by_file: dict[str, int] = defaultdict(int)
    for r in rows:
        by_file[r["_file"]] += 1
    return {"capture": {k: v for k, v in info.items() if k not in ("first_us", "last_us")},
            "csv_files": [Path(p).name for p in csv_files], "csv_rows_in_range_by_file": dict(by_file),
            "offset": {"chosen_h": best["offset_h"], "chosen_us": best["offset_us"],
                       "csv_range": [lo, hi], "table": [r for r in table if r["matches"]]},
            **res}


def write(result: dict, out: str | Path) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    return out
