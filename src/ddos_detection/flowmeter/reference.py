"""Compare our flow rows with rows written by CICFlowMeter's Java BasicFlow.dumpFlowBasedFeatures()."""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timezone

# dumpFlowBasedFeatures() column order (CICFlowMeter, 2018). The eight flag positions are named as in the
# CSV header; what each holds is defined by flow.CIC2019_FLAG_COLUMNS.
JAVA_COLUMNS = [
    "Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp",
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
    "Total Length of Bwd Packets", "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max",
    "Flow IAT Min", "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Total",
    "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags",
    "Bwd URG Flags", "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "CWE Flag Count", "ECE Flag Count", "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size",
    "Avg Bwd Segment Size", "Fwd Header Length.1", "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate", "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate", "Subflow Fwd Packets",
    "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes", "Init_Win_bytes_forward",
    "Init_Win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward", "Active Mean", "Active Std",
    "Active Max", "Active Min", "Idle Mean", "Idle Std", "Idle Max", "Idle Min", "Label",
]
_TEXT = {"Flow ID", "Source IP", "Destination IP", "Timestamp", "Label"}


def java_time(start_us: int) -> str:
    """DateFormatter's "dd/MM/yyyy hh:mm:ss" (12-hour clock) for a JVM running in UTC."""
    return datetime.fromtimestamp(start_us // 1000 / 1000, tz=timezone.utc).strftime("%d/%m/%Y %I:%M:%S")


def _same(a, b) -> bool:
    x, y = float(a), float(b)
    if math.isnan(x) or math.isnan(y):
        return math.isnan(x) and math.isnan(y)
    if math.isinf(x) or math.isinf(y):
        return x == y
    return x == y or abs(x - y) <= 1e-12 * max(abs(x), abs(y))


def compare_rows(java_rows: list[list[str]], ours: list[dict]) -> dict:
    """Match flows on (Flow ID, start second, duration) and count value differences per column.
    `ours` rows need a "Timestamp" in java_time() format."""
    def key(r):
        return r["Flow ID"], r["Timestamp"], str(int(float(r["Flow Duration"])))

    pool = defaultdict(list)
    for r in ours:
        pool[key(r)].append(r)
    matched, unmatched, diffs = 0, 0, defaultdict(int)
    for line in java_rows:
        j = dict(zip(JAVA_COLUMNS, line, strict=True))
        cands = pool.get(key(j))
        if not cands:
            unmatched += 1
            continue
        p = cands.pop(0)
        matched += 1
        for c in JAVA_COLUMNS:
            if c not in _TEXT and not _same(j[c], p[c]):
                diffs[c] += 1
    return {"java_flows": len(java_rows), "ours": len(ours), "matched": matched, "java_unmatched": unmatched,
            "ours_unmatched": sum(len(v) for v in pool.values()), "columns_with_differences": dict(diffs)}
