"""Fast, resumable sampler for the CIC-DDoS2019 CSVs (standard library only).

Two modes, so a large file can be processed in byte-range segments on several cores:

  python3 sample_fast.py seg   <file.csv> <seg_dir> <K> <start_byte> <end_byte> <seg_id>
  python3 sample_fast.py merge <file.csv> <seg_dir> <out_dir> <K>

`seg` reads only the lines that START inside [start_byte, end_byte) and keeps every BENIGN flow,
a uniform reservoir sample of up to K flows per attack label, and exact per-label counts
(all flows, and flows passing the original pipeline's filters: no NaN/Infinity in any column and
Total Fwd Packets >= 3).
`merge` combines the segments into one uniform sample of up to K flows per attack label
(sizes drawn without replacement across segments), plus all BENIGN flows and the exact counts.
"""
import csv
import json
import random
import sys
from pathlib import Path

FEATURES = [
    "Min Packet Length", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Packet Length Mean",
    "Average Packet Size", "Avg Fwd Segment Size", "Fwd Packet Length Max", "Total Length of Fwd Packets",
    "Inbound", "Max Packet Length", "Bwd Packets/s", "Destination Port", "Protocol", "Bwd Header Length",
    "Init_Win_bytes_forward", "Packet Length Std", "Source Port", "Total Backward Packets",
    "Packet Length Variance", "URG Flag Count", "SYN Flag Count", "ACK Flag Count", "Fwd Packets/s",
]
KEEP = FEATURES + ["Total Fwd Packets", "Timestamp", "Label"]
BAD = {"", "nan", "NaN", "NAN", "inf", "-inf", "Infinity", "-Infinity", "INF"}
SKIP_FOR_FINITE = {"Flow ID", "Source IP", "Destination IP", "Timestamp", "SimillarHTTP", "Label"}


def read_header(path):
    with open(path, "rb") as f:
        return [h.strip() for h in f.readline().decode().rstrip("\r\n").split(",")]


def seg(path, seg_dir, K, start, end, seg_id):
    header = read_header(path)
    nh = len(header)
    idx = [header.index(c) for c in KEEP]
    li, tfp = header.index("Label"), header.index("Total Fwd Packets")
    numeric = [i for i, h in enumerate(header) if h not in SKIP_FOR_FINITE]
    rnd = random.Random(f"42-{Path(path).name}-{seg_id}")
    counts, passing, res, benign, skipped = {}, {}, {}, [], 0
    with open(path, "rb") as f:
        if start == 0:
            f.readline()                      # header
            pos = f.tell()
        else:
            f.seek(start - 1)
            f.readline()                      # finish the line that crosses `start`
            pos = f.tell()
        for line in f:
            if pos >= end:
                break
            pos += len(line)
            fields = line.decode("utf-8", "replace").rstrip("\r\n").split(",")
            if len(fields) != nh:
                skipped += 1
                continue
            lab = fields[li].strip()
            counts[lab] = counts.get(lab, 0) + 1
            if b"NaN" in line or b"nf" in line or b",," in line:
                finite = all(fields[i].strip() not in BAD for i in numeric)
            else:
                finite = True
            try:
                ok = finite and float(fields[tfp]) >= 3
            except ValueError:
                ok = False
            if ok:
                passing[lab] = passing.get(lab, 0) + 1
            if lab == "BENIGN":
                benign.append([fields[i].strip() for i in idx])
                continue
            n, rows = res.get(lab, (0, []))
            n += 1
            if len(rows) < K:
                rows.append([fields[i].strip() for i in idx])
            else:
                j = rnd.randrange(n)
                if j < K:
                    rows[j] = [fields[i].strip() for i in idx]
            res[lab] = (n, rows)
    out = {"file": Path(path).name, "start": start, "end": end, "counts": counts, "passing": passing,
           "skipped_malformed": skipped, "benign": benign,
           "reservoirs": {k: {"n": n, "rows": rows} for k, (n, rows) in res.items()}}
    Path(seg_dir).mkdir(parents=True, exist_ok=True)
    final = Path(seg_dir) / f"{Path(path).stem}.seg{seg_id}.json"
    tmp = final.with_suffix(".tmp")
    tmp.write_text(json.dumps(out))
    tmp.replace(final)                        # atomic: a killed run never leaves a half-written segment
    print(Path(path).name, "segment", seg_id, "rows", sum(counts.values()), counts)


def merge(path, seg_dir, out_dir, K):
    stem = Path(path).stem
    parts = sorted(Path(seg_dir).glob(f"{stem}.seg*.json"), key=lambda p: int(p.stem.split(".seg")[1]))
    segs = [json.loads(p.read_text()) for p in parts]
    # segments must tile the file without gaps
    spans = sorted((s["start"], s["end"]) for s in segs)
    assert spans[0][0] == 0 and all(a[1] == b[0] for a, b in zip(spans, spans[1:])), spans
    rnd = random.Random(f"42-{Path(path).name}-merge")
    counts, passing, benign, skipped = {}, {}, [], 0
    for s in segs:
        for k, v in s["counts"].items():
            counts[k] = counts.get(k, 0) + v
        for k, v in s["passing"].items():
            passing[k] = passing.get(k, 0) + v
        benign.extend(s["benign"])
        skipped += s["skipped_malformed"]
    sample = []
    labels = sorted({k for s in segs for k in s["reservoirs"]})
    for lab in labels:
        pieces = [(s["reservoirs"][lab]["n"], s["reservoirs"][lab]["rows"]) for s in segs if lab in s["reservoirs"]]
        N = sum(n for n, _ in pieces)
        if N <= K:
            for _, rows in pieces:
                sample.extend(rows)
            continue
        picks = sorted(rnd.sample(range(N), K))       # uniform positions in the union, without replacement
        offset, p = 0, 0
        for n, rows in pieces:
            k = 0
            while p < len(picks) and picks[p] < offset + n:
                k += 1
                p += 1
            sample.extend(rnd.sample(rows, k))         # each reservoir is a uniform sample of its segment
            offset += n
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    with open(Path(out_dir) / f"{stem}.sample.csv", "w", newline="") as g:
        w = csv.writer(g)
        w.writerow(KEEP + ["SourceFile"])
        for v in benign + sample:
            w.writerow(v + [Path(path).name])
    (Path(out_dir) / f"{stem}.counts.json").write_text(json.dumps(
        {"file": Path(path).name, "segments": len(segs), "flows_per_label": counts,
         "flows_passing_pipeline_filters": passing, "malformed_lines_skipped": skipped}, indent=2))
    print(Path(path).name, "merged", len(segs), "segments;", counts)


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "seg":
        seg(sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6]), int(sys.argv[7]))
    elif mode == "merge":
        merge(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]))
    else:
        raise SystemExit("mode must be seg or merge")
