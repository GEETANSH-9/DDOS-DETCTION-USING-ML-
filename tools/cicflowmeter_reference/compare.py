"""Differential test: our Python flow features vs CICFlowMeter's own Java code on the same packets.

    python tools/cicflowmeter_reference/compare.py CLASSES_DIR OUT_DIR file1.pcap [file2.pcap ...]

CLASSES_DIR holds the compiled reference built by build.sh (CICFlowMeter 2018 + Apache Commons Math 3.6.1).
For each capture this writes OUT_DIR/<name>.packets.csv (decoded packets), OUT_DIR/<name>.java_flows.csv
(the reference output) and prints how many flows and values agree.
"""

from __future__ import annotations

import csv
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from ddos_detection.flowmeter import FlowGenerator, iter_packets, parse  # noqa: E402
from ddos_detection.flowmeter.reference import compare_rows, java_time  # noqa: E402


def write_packets(pcap: Path, out: Path, flow_timeout_us: int, activity_timeout_us: int) -> list[dict]:
    gen = FlowGenerator(flow_timeout_us, activity_timeout_us)
    flows = []
    with open(out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["ts_us", "src", "dst", "sport", "dport", "proto", "payload", "header", "flags", "window"])
        for raw in iter_packets(pcap):
            p = parse(raw)
            if p is None:
                continue
            w.writerow([p.ts, p.src.hex(), p.dst.hex(), p.sport, p.dport, p.proto, p.payload, p.header, p.flags,
                        p.window])
            done = gen.add(p)
            if done is not None:
                flows.append(done)
    flows.extend(gen.flush())
    rows = []
    for f in flows:
        r = f.features()
        r["Timestamp"] = java_time(f.start)
        rows.append(r)
    return rows


def compare(classes: Path, out_dir: Path, pcap: Path, flow_timeout_us=120_000_000, activity_timeout_us=5_000_000):
    out_dir.mkdir(parents=True, exist_ok=True)
    pk = out_dir / f"{pcap.name}.packets.csv"
    jf = out_dir / f"{pcap.name}.java_flows.csv"
    py_rows = write_packets(pcap, pk, flow_timeout_us, activity_timeout_us)
    subprocess.run(["java", "-Duser.timezone=UTC", "-cp", str(classes), "Harness", str(pk), str(jf),
                    str(flow_timeout_us), str(activity_timeout_us)], check=True, capture_output=True)
    res = compare_rows(list(csv.reader(open(jf))), py_rows)
    return {"file": pcap.name, **res}


if __name__ == "__main__":
    classes, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
    ok = True
    for f in sys.argv[3:]:
        res = compare(classes, out_dir, Path(f))
        ok &= res["java_unmatched"] == res["ours_unmatched"] == 0 and not res["columns_with_differences"]
        print(res)
    sys.exit(0 if ok else 1)
