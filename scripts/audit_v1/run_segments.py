"""Drive sample_fast.py over all CIC-DDoS2019 day-1 CSVs in ~0.9 GB byte-range segments, several at a time.

Safe to run repeatedly: segments already written are skipped, and new segments are only started
during the first `budget` seconds, so each run ends within a known time.

  python3 run_segments.py <data_dir> <seg_dir> <K> <budget_seconds> [max_parallel]
"""
import subprocess
import sys
import time
from pathlib import Path

data, seg_dir, K, budget = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], float(sys.argv[4])
MAX_PAR = int(sys.argv[5]) if len(sys.argv) > 5 else 4
SEG_BYTES = 900_000_000
here = Path(__file__).resolve().parent
files = sorted([p for p in list(data.glob("DrDoS_*.csv")) + [data / "Syn.csv", data / "TFTP.csv", data / "UDPLag.csv"]
                if p.exists()], key=lambda p: -p.stat().st_size)

jobs = []
for p in files:
    size = p.stat().st_size
    n = max(1, round(size / SEG_BYTES))
    bounds = [size * i // n for i in range(n + 1)]
    for i in range(n):
        if not (seg_dir / f"{p.stem}.seg{i}.json").exists():
            jobs.append((p, bounds[i], bounds[i + 1], i))
total = len(jobs)

t0, running = time.time(), []
seg_dir.mkdir(parents=True, exist_ok=True)
log = open(seg_dir / "run.log", "a")
while True:
    running = [r for r in running if r.poll() is None]
    while jobs and len(running) < MAX_PAR and time.time() - t0 < budget:
        p, a, b, i = jobs.pop(0)
        running.append(subprocess.Popen([sys.executable, str(here / "sample_fast.py"), "seg", str(p), str(seg_dir),
                                         K, str(a), str(b), str(i)], stdout=log, stderr=log))
    if not running and (not jobs or time.time() - t0 >= budget):
        break
    time.sleep(0.5)
print(f"pending at start: {total}; still pending: {len(jobs)}; elapsed {time.time() - t0:.0f}s")
