"""CICFlowMeter-compatible flow features from pcap files, in pure Python.

    from ddos_detection.flowmeter import extract_flows
    for row in extract_flows("capture.pcap"):
        ...
"""

from __future__ import annotations

import csv
from collections.abc import Iterator
from pathlib import Path

from .flow import CIC2019_FLAG_COLUMNS, Flow, FlowGenerator, Stats, flow_id
from .packet import Packet, parse
from .pcap import RawPacket, iter_packets

__all__ = ["CIC2019_FLAG_COLUMNS", "Flow", "FlowGenerator", "Packet", "RawPacket", "Stats", "extract_flows",
           "extract_to_csv", "flow_id", "iter_packets", "parse"]


def extract_flows(path: str | Path, flow_timeout_s: float = 120.0, activity_timeout_s: float = 5.0) -> Iterator[dict]:
    gen = FlowGenerator(int(flow_timeout_s * 1e6), int(activity_timeout_s * 1e6))
    for raw in iter_packets(path):
        p = parse(raw)
        if p is None:
            continue
        done = gen.add(p)
        if done is not None:
            yield done.features()
    for f in gen.flush():
        yield f.features()


def extract_to_csv(path: str | Path, out: str | Path, flow_timeout_s: float = 120.0,
                   activity_timeout_s: float = 5.0) -> int:
    n = 0
    with open(out, "w", newline="") as fh:
        w = None
        for row in extract_flows(path, flow_timeout_s, activity_timeout_s):
            if w is None:
                w = csv.DictWriter(fh, fieldnames=list(row))
                w.writeheader()
            w.writerow(row)
            n += 1
    return n
