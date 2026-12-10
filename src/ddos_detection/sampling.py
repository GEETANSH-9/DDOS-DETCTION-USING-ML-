"""Resumable, parallel sampler for CIC-DDoS2019 CSV files (standard library only, Python >= 3.10).

Keeps every BENIGN flow and a uniform reservoir sample of up to K flows per attack label, as the
original CSV lines with every column. Large files are read in byte ranges of about 0.9 GB
("segments"), several at a time. Each segment is written atomically, so a stopped run can be resumed
and the result does not depend on how many runs it took.

Random choices depend only on the file name, the file size and K, so the same files give the same
sample on any machine with the same Python version. The selection logic is identical to the audit
sampler (scripts/audit_v1/sample_fast.py), so both pick exactly the same flows.

    python -m ddos_detection.sampling run   DATA_DIR WORK_DIR [--k 20000] [--budget 150] [--parallel 3]
    python -m ddos_detection.sampling merge DATA_DIR WORK_DIR OUT_DIR [--k 20000]

This file has no imports from the rest of the package, so it can also be run as a plain script.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import random
import sys
import time
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from pathlib import Path

SEGMENT_BYTES = 900_000_000
BENIGN = "BENIGN"
# File names of the two CIC-DDoS2019 capture days (CSV-01-12 and CSV-03-11 folders).
DAY_FILES = {
    "01-12": ["DrDoS_DNS.csv", "DrDoS_LDAP.csv", "DrDoS_MSSQL.csv", "DrDoS_NTP.csv", "DrDoS_NetBIOS.csv",
              "DrDoS_SNMP.csv", "DrDoS_SSDP.csv", "DrDoS_UDP.csv", "Syn.csv", "TFTP.csv", "UDPLag.csv"],
    "03-11": ["LDAP.csv", "MSSQL.csv", "NetBIOS.csv", "Portmap.csv", "Syn.csv", "UDP.csv", "UDPLag.csv"],
}


def read_header(path: Path) -> list[str]:
    with open(path, "rb") as f:
        return [h.strip() for h in f.readline().decode("utf-8", "replace").rstrip("\r\n").split(",")]


def plan_segments(path: Path, segment_bytes: int = SEGMENT_BYTES) -> list[tuple[int, int, int]]:
    """Split a file into (segment_id, start_byte, end_byte) ranges of roughly equal size."""
    size = Path(path).stat().st_size
    n = max(1, round(size / segment_bytes))
    bounds = [size * i // n for i in range(n + 1)]
    return [(i, bounds[i], bounds[i + 1]) for i in range(n)]


def segment_path(work_dir: Path, csv_path: Path, seg_id: int) -> Path:
    return Path(work_dir) / f"{Path(csv_path).stem}.seg{seg_id}.json"


def sample_segment(path: Path, work_dir: Path, k: int, start: int, end: int, seg_id: int) -> dict:
    """Sample the lines that start inside [start, end) and write them to WORK_DIR atomically."""
    path = Path(path)
    header = read_header(path)
    n_commas = len(header) - 1
    label_idx = header.index("Label")
    rnd = random.Random(f"42-{path.name}-{seg_id}")
    counts: dict[bytes, int] = {}
    reservoirs: dict[bytes, list] = {}          # label -> [flows seen, kept lines]
    benign: list[str] = []
    skipped = 0
    with open(path, "rb") as f:
        if start == 0:
            f.readline()                        # header
        else:
            f.seek(start - 1)
            f.readline()                        # finish the line that crosses `start`
        pos = f.tell()
        for raw in f:
            if pos >= end:
                break
            pos += len(raw)
            if raw.count(b",") != n_commas:
                skipped += 1
                continue
            if label_idx == n_commas:
                label = raw[raw.rfind(b",") + 1:].strip()
            else:
                label = raw.split(b",")[label_idx].strip()
            counts[label] = counts.get(label, 0) + 1
            if label == b"BENIGN":
                benign.append(raw.decode("utf-8", "replace").rstrip("\r\n"))
                continue
            entry = reservoirs.get(label)
            if entry is None:
                entry = reservoirs[label] = [0, []]
            entry[0] += 1
            kept = entry[1]
            if len(kept) < k:
                kept.append(raw.decode("utf-8", "replace").rstrip("\r\n"))
            else:
                j = rnd.randrange(entry[0])
                if j < k:
                    kept[j] = raw.decode("utf-8", "replace").rstrip("\r\n")
    out = {
        "file": path.name, "start": start, "end": end, "k": k,
        "counts": {lab.decode(): n for lab, n in counts.items()},
        "skipped_malformed": skipped,
        "benign": benign,
        "reservoirs": {lab.decode(): {"n": n, "lines": kept} for lab, (n, kept) in reservoirs.items()},
    }
    final = segment_path(work_dir, path, seg_id)
    final.parent.mkdir(parents=True, exist_ok=True)
    tmp = final.with_suffix(".tmp")
    tmp.write_text(json.dumps(out))
    tmp.replace(final)                          # a killed run never leaves a half-written segment
    return {"file": path.name, "segment": seg_id, "rows": sum(counts.values())}


def run(files: list[Path], work_dir: Path, k: int, budget_s: float, parallel: int,
        segment_bytes: int = SEGMENT_BYTES) -> dict:
    """Sample every segment not yet on disk. New segments start only during the first `budget_s` seconds."""
    jobs = []
    for p in sorted(files, key=lambda p: -Path(p).stat().st_size):
        for seg_id, a, b in plan_segments(p, segment_bytes):
            if not segment_path(work_dir, p, seg_id).exists():
                jobs.append((p, seg_id, a, b))
    pending_at_start = len(jobs)
    t0 = time.monotonic()
    finished = 0
    # spawn, not fork: forking a process that already runs threads can deadlock
    with ProcessPoolExecutor(max_workers=parallel, mp_context=multiprocessing.get_context("spawn")) as ex:
        running: set = set()
        while True:
            while jobs and len(running) < parallel and time.monotonic() - t0 < budget_s:
                p, seg_id, a, b = jobs.pop(0)
                running.add(ex.submit(sample_segment, p, work_dir, k, a, b, seg_id))
            if not running:
                break
            done, running = wait(running, return_when=FIRST_COMPLETED)
            for fut in done:
                fut.result()
                finished += 1
    return {"pending_at_start": pending_at_start, "finished": finished, "still_pending": len(jobs),
            "elapsed_s": round(time.monotonic() - t0, 1)}


def merge(path: Path, work_dir: Path, out_dir: Path, k: int, segment_bytes: int = SEGMENT_BYTES) -> dict:
    """Combine a file's segments into one sample: all BENIGN lines plus up to K lines per attack label."""
    path = Path(path)
    plan = plan_segments(path, segment_bytes)
    segs = []
    for seg_id, a, b in plan:
        sp = segment_path(work_dir, path, seg_id)
        if not sp.exists():
            raise FileNotFoundError(f"{sp} is missing; finish `run` first")
        s = json.loads(sp.read_text())
        if (s["start"], s["end"], s["k"]) != (a, b, k):
            raise ValueError(f"{sp} was made with different settings")
        segs.append(s)
    rnd = random.Random(f"42-{path.name}-merge")
    counts: dict[str, int] = {}
    benign: list[str] = []
    skipped = 0
    for s in segs:
        for lab, n in s["counts"].items():
            counts[lab] = counts.get(lab, 0) + n
        benign.extend(s["benign"])
        skipped += s["skipped_malformed"]
    sample: list[str] = []
    kept_per_label = {BENIGN: len(benign)} if benign else {}
    for lab in sorted({lab for s in segs for lab in s["reservoirs"]}):
        pieces = [(s["reservoirs"][lab]["n"], s["reservoirs"][lab]["lines"])
                  for s in segs if lab in s["reservoirs"]]
        total = sum(n for n, _ in pieces)
        if total <= k:
            for _, lines in pieces:
                sample.extend(lines)
            kept_per_label[lab] = total
            continue
        picks = sorted(rnd.sample(range(total), k))   # uniform positions in the union, without replacement
        offset, p = 0, 0
        for n, lines in pieces:
            take = 0
            while p < len(picks) and picks[p] < offset + n:
                take += 1
                p += 1
            sample.extend(rnd.sample(lines, take))    # each reservoir is a uniform sample of its segment
            offset += n
        kept_per_label[lab] = k
    with open(path, "rb") as f:
        header_line = f.readline().decode("utf-8", "replace").rstrip("\r\n")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_csv = out_dir / f"{path.stem}.sample.csv"
    tmp = out_csv.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8", newline="") as g:
        g.write(header_line + "\n")
        for line in benign:
            g.write(line + "\n")
        for line in sample:
            g.write(line + "\n")
    tmp.replace(out_csv)
    summary = {"file": path.name, "bytes": path.stat().st_size, "segments": len(segs), "k": k,
               "flows_per_label": dict(sorted(counts.items())),
               "rows_in_sample_per_label": dict(sorted(kept_per_label.items())),
               "malformed_lines_skipped": skipped}
    (out_dir / f"{path.stem}.counts.json").write_text(json.dumps(summary, indent=2))
    return summary


def _resolve(data_dir: Path, names: list[str] | None, day: str | None) -> list[Path]:
    if names:
        files = [data_dir / n for n in names]
    elif day:
        files = [data_dir / n for n in DAY_FILES[day]]
    else:
        raise SystemExit("give --day or --files")
    missing = [str(p) for p in files if not p.exists()]
    if missing:
        raise SystemExit(f"missing files: {missing}")
    return files


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "merge"):
        sp = sub.add_parser(name)
        sp.add_argument("data_dir", type=Path)
        sp.add_argument("work_dir", type=Path)
        if name == "merge":
            sp.add_argument("out_dir", type=Path)
        sp.add_argument("--k", type=int, default=20000)
        sp.add_argument("--day", choices=sorted(DAY_FILES), default="01-12")
        sp.add_argument("--files", nargs="*")
        if name == "run":
            sp.add_argument("--budget", type=float, default=150.0,
                            help="seconds during which new segments may start")
            sp.add_argument("--parallel", type=int, default=3)
    args = ap.parse_args(argv)
    files = _resolve(args.data_dir, args.files, args.day)
    if args.cmd == "run":
        print(json.dumps(run(files, args.work_dir, args.k, args.budget, args.parallel)))
    else:
        for p in files:
            s = merge(p, args.work_dir, args.out_dir, args.k)
            print(json.dumps({"file": s["file"], "rows_in_sample_per_label": s["rows_in_sample_per_label"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
