"""Phase 3a: benign false alarms at the busiest benign destinations, with and without context features.

    python scripts/context_report.py --data data/01-12-samples-context --out results/v2/context

For "random split" and "later in the day" (the settings of configs/evaluation.toml), trains hgb on each
feature set, sets the threshold at 0.1% of validation benign flows, and counts flagged test benign flows
for the TOP destinations with the most benign test flows. Writes OUT/busiest_benign.csv and .md.
Context features are rates towards one destination, so busy benign servers such as DNS resolvers are where
they could raise false alarms. Also writes OUT/context_profile.csv: per attack type, the median of each context
feature and the share of flows between the most common source and destination pair.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd

from ddos_detection.features import feature_frame
from ddos_detection.io import read_day
from ddos_detection.metrics import threshold_at_fpr
from ddos_detection.models import attack_score, make_model
from ddos_detection.protocols import make_splits
from ddos_detection.schema import BENIGN, CONTEXT

PROTOCOLS = {"random_split": {}, "temporal": {"cutoff": "2018-12-01 13:04:45.92"}}
FEATURE_SETS = ("behavioural", "behavioural+context")


def busiest_benign(df: pd.DataFrame, top: int = 5, target_fpr: float = 0.001, seed: int = 42) -> pd.DataFrame:
    y = df["is_attack"].to_numpy()
    rows = []
    for protocol, params in PROTOCOLS.items():
        split = make_splits(df, protocol, seed=seed, **params)[0]
        test = df.iloc[split.test]
        benign_test = test[test["attack_family"] == BENIGN]
        busiest = benign_test["Destination IP"].astype(str).str.strip().value_counts().head(top)
        for fs in FEATURE_SETS:
            X = feature_frame(df, fs)
            model = make_model("hgb", seed).fit(X.iloc[split.train], y[split.train])
            s_val = attack_score(model, X.iloc[split.val])
            thr = threshold_at_fpr(s_val[y[split.val] == 0], target_fpr)
            flagged = pd.Series(attack_score(model, X.iloc[split.test]) > thr, index=test.index)
            dst = test["Destination IP"].astype(str).str.strip()
            for ip, n in busiest.items():
                m = (dst == ip) & (test["attack_family"] == BENIGN)
                rows.append({"protocol": protocol, "feature_set": fs, "destination": ip, "benign_flows": int(n),
                             "flagged": int(flagged[m].sum())})
            m = test["attack_family"] == BENIGN
            rows.append({"protocol": protocol, "feature_set": fs, "destination": "all benign",
                         "benign_flows": int(m.sum()), "flagged": int(flagged[m].sum())})
    return pd.DataFrame(rows)


def context_profile(df: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for fam, g in df.groupby("attack_family"):
        pair = g["Source IP"].astype(str).str.strip() + " -> " + g["Destination IP"].astype(str).str.strip()
        top = pair.value_counts()
        rows.append({"attack_family": fam, "flows": len(g), **{f"median_{c}": g[c].median() for c in CONTEXT},
                     "top_pair": top.index[0], "top_pair_share": top.iloc[0] / len(g)})
    return pd.DataFrame(rows)


def to_markdown(t: pd.DataFrame) -> str:
    out = ["# Benign flows flagged at the busiest benign destinations (hgb, 0.1% false-alarm budget)\n"]
    for protocol, g in t.groupby("protocol", sort=False):
        out.append(f"## {protocol}\n")
        out.append("| destination | benign test flows | " + " | ".join(f"flagged, {fs}" for fs in FEATURE_SETS) + " |")
        out.append("| --- | ---: | " + " | ".join("---:" for _ in FEATURE_SETS) + " |")
        for dest, d in g.groupby("destination", sort=False):
            flagged = d.set_index("feature_set")["flagged"]
            vals = " | ".join(f"{int(flagged[fs]):,}" for fs in FEATURE_SETS)
            out.append(f"| {dest} | {int(d['benign_flows'].iloc[0]):,} | {vals} |")
        out.append("")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--top", type=int, default=5)
    ap.add_argument("--day", default="01-12")
    a = ap.parse_args(argv)
    df = read_day(a.data, a.day)
    t = busiest_benign(df, top=a.top)
    a.out.mkdir(parents=True, exist_ok=True)
    context_profile(df).to_csv(a.out / "context_profile.csv", index=False)
    t.to_csv(a.out / "busiest_benign.csv", index=False)
    (a.out / "busiest_benign.md").write_text(to_markdown(t))
    print(f"wrote {a.out / 'busiest_benign.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
