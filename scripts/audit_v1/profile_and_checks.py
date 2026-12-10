"""Small factual checks on the day-1 samples and counts (real data only).

  label_profile.csv      per label: flows in the file(s), UDP/TCP share, median Min Packet Length,
                         share of flows whose smallest packet carries no payload
  pipeline_checks.json   benign flows that pass the project's filters in the four files it used,
                         compared with the lab-benign rows that ended up in ddos_training_dataset.csv
"""
import glob
import json
import sys
from pathlib import Path

import pandas as pd

SAMPLES, DATA, OUT = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
day = pd.concat([pd.read_csv(p, low_memory=False) for p in sorted(SAMPLES.glob("*.sample.csv"))], ignore_index=True)
for c in ["Min Packet Length", "Protocol"]:
    day[c] = pd.to_numeric(day[c], errors="coerce")

counts = {}
for f in sorted(SAMPLES.glob("*.counts.json")):
    d = json.loads(f.read_text())
    for lab, n in d["flows_per_label"].items():
        counts[lab] = counts.get(lab, 0) + n

prof = day.groupby("Label").agg(
    flows_in_sample=("Protocol", "size"),
    udp_share=("Protocol", lambda s: round(float((s == 17).mean()), 3)),
    tcp_share=("Protocol", lambda s: round(float((s == 6).mean()), 3)),
    median_min_packet_length=("Min Packet Length", "median"),
    share_with_empty_packet=("Min Packet Length", lambda s: round(float((s == 0).mean()), 3)),
)
prof.insert(0, "flows_in_dataset", pd.Series(counts))
prof.to_csv(OUT / "label_profile.csv")

used = ["DrDoS_DNS", "DrDoS_LDAP", "DrDoS_UDP", "DrDoS_NetBIOS"]
passing_benign = sum(json.loads((SAMPLES / f"{u}.counts.json").read_text())
                     ["flows_passing_pipeline_filters"].get("BENIGN", 0) for u in used)
tr = pd.read_csv(DATA / "ddos_training_dataset.csv", low_memory=False)
tr.columns = tr.columns.str.strip()
lab_benign = int((tr["CaptureSource"] == "benign_lab").sum())
checks = {
    "dataset_total_flows": int(sum(counts.values())),
    "dataset_benign_flows": int(counts.get("BENIGN", 0)),
    "benign_flows_passing_filters_in_the_4_files_used": int(passing_benign),
    "lab_benign_rows_in_ddos_training_dataset_csv": lab_benign,
    "share_kept": round(lab_benign / passing_benign, 4),
    "expected_share_after_bootstrap_then_dedupe (1 - 1/e)": 0.6321,
}
(OUT / "pipeline_checks.json").write_text(json.dumps(checks, indent=2))
print(prof.to_string())
print(json.dumps(checks, indent=2))
