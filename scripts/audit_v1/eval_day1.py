"""Stricter evaluation of the DDoS model on CIC-DDoS2019 day 01-12 (real data only).

Inputs
  samples/ : *.sample.csv from sample_fast.py (every benign flow + a uniform sample of up to 20,000
             flows per attack label, drawn from ALL flows of each file)
  data/    : ddos_training_dataset.csv and final_features.csv from the project
Outputs (out/)
  short_flows_by_attack.csv        share of each attack's flows with fewer than 3 forward packets
  <regime>_e1_trained_like_3_retrain.csv   model trained exactly as 3_retrain.py, scored per label
  <regime>_e2_leave_one_attack_out.csv     recall when an attack type is held out of training
  <regime>_e3_random_split.json            the usual random 80/20 split on the same rows
regime = "min3" (flows with 3+ forward packets, as the project filters) or "all" (every flow)
"""
import json
import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, roc_auc_score
from sklearn.model_selection import train_test_split

warnings.filterwarnings("ignore")
SAMPLES, DATA, OUT = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
OUT.mkdir(parents=True, exist_ok=True)
FEATURES = pd.read_csv(DATA / "final_features.csv").iloc[:, 0].tolist()
IDENT = ["Source Port", "Destination Port", "Protocol", "Inbound", "Init_Win_bytes_forward"]
NO_ID = [f for f in FEATURES if f not in IDENT]
SEEN_FILES = {"DrDoS_DNS.csv", "DrDoS_LDAP.csv", "DrDoS_UDP.csv", "DrDoS_NetBIOS.csv"}
SEEN_LABELS = {"DrDoS_DNS", "DrDoS_LDAP", "DrDoS_UDP", "DrDoS_NetBIOS"}
PER_TYPE_TRAIN = 4000


def rf(seed=42):
    # identical settings to 3_retrain.py's regularised Random Forest
    return RandomForestClassifier(n_estimators=200, max_depth=20, min_samples_leaf=10, min_samples_split=20,
                                  max_features="sqrt", max_samples=0.7, class_weight="balanced",
                                  random_state=seed, n_jobs=-1)


day = pd.concat([pd.read_csv(p, low_memory=False) for p in sorted(SAMPLES.glob("*.sample.csv"))],
                ignore_index=True)
for c in FEATURES + ["Total Fwd Packets"]:
    day[c] = pd.to_numeric(day[c], errors="coerce")
day["y"] = (day["Label"] != "BENIGN").astype(int)

# Share of each attack's flows that the project's 3-packet minimum never looks at (uniform sample).
short = (day[day["y"] == 1].groupby("Label")["Total Fwd Packets"]
         .apply(lambda s: round(float((s < 3).mean()), 4)).rename("share_with_fewer_than_3_fwd_packets"))
short.to_csv(OUT / "short_flows_by_attack.csv")

day = day.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATURES + ["Total Fwd Packets"])

tr = pd.read_csv(DATA / "ddos_training_dataset.csv", low_memory=False)
tr.columns = tr.columns.str.strip()
tr = tr[tr["Total Fwd Packets"] >= 3]
Xtr = tr[FEATURES].replace([np.inf, -np.inf], np.nan).dropna()
ytr = tr.loc[Xtr.index, "Label"]
trained_like_yours = rf().fit(Xtr, ytr)

summary = {}
for regime, min_fwd in (("min3", 3), ("all", 1)):
    d = day[day["Total Fwd Packets"] >= min_fwd].copy()

    # E1: the model trained exactly as 3_retrain.py, on rows it never saw
    p = pd.Series(trained_like_yours.predict_proba(d[FEATURES])[:, 1], index=d.index)
    rows = []
    for lab, g in d.groupby("Label"):
        if lab == "BENIGN":
            g = g[~g["SourceFile"].isin(SEEN_FILES)]          # benign from files it never trained on
        rows.append({"label": lab, "seen_in_training": lab in SEEN_LABELS, "flows": len(g),
                     "share_flagged_p>0.5": round(float((p.loc[g.index] > 0.5).mean()), 4),
                     "share_flagged_p>0.8": round(float((p.loc[g.index] > 0.8).mean()), 4),
                     "tcp_share": round(float((g["Protocol"] == 6).mean()), 4)})
    pd.DataFrame(rows).to_csv(OUT / f"{regime}_e1_trained_like_3_retrain.csv", index=False)

    # E2: leave one attack type out (balanced attack types, benign split 50/50)
    ben = d[d["y"] == 0]
    ben_tr = ben.groupby("SourceFile", group_keys=False).apply(lambda g: g.sample(frac=0.5, random_state=42))
    ben_te = ben.drop(ben_tr.index)
    att = d[d["y"] == 1]
    counts = att["Label"].value_counts()
    types = sorted(counts[counts >= 50].index)              # need enough flows to measure recall

    def attacks(exclude=None):
        g = att[att["Label"].isin(types)]
        if exclude is not None:
            g = g[g["Label"] != exclude]
        return g.groupby("Label", group_keys=False).apply(
            lambda x: x.sample(min(len(x), PER_TYPE_TRAIN), random_state=42))

    rows = []
    for held in types:
        train = pd.concat([attacks(exclude=held), ben_tr])
        test_att = att[att["Label"] == held]
        for fs_name, cols in (("all_23_features", FEATURES), ("without_identifiers", NO_ID)):
            m = rf().fit(train[cols], train["y"])
            rows.append({"held_out_attack": held, "features": fs_name, "test_flows": len(test_att),
                         "recall": round(float((m.predict_proba(test_att[cols])[:, 1] > 0.5).mean()), 4),
                         "false_alarm_rate": round(float((m.predict_proba(ben_te[cols])[:, 1] > 0.5).mean()), 4)})
    pd.DataFrame(rows).to_csv(OUT / f"{regime}_e2_leave_one_attack_out.csv", index=False)

    # E3: the usual random split on the same rows, for comparison
    full = pd.concat([attacks(), ben])
    a, b = train_test_split(full, test_size=0.2, random_state=42, stratify=full["y"])
    e3 = {}
    for fs_name, cols in (("all_23_features", FEATURES), ("without_identifiers", NO_ID)):
        m = rf().fit(a[cols], a["y"])
        pp = m.predict_proba(b[cols])[:, 1]
        e3[fs_name] = {"test_rows": len(b), "accuracy": round(accuracy_score(b["y"], pp > 0.5), 4),
                       "roc_auc": round(roc_auc_score(b["y"], pp), 4),
                       "false_alarm_rate": round(float((pp[b["y"].values == 0] > 0.5).mean()), 4)}
    (OUT / f"{regime}_e3_random_split.json").write_text(json.dumps(e3, indent=2))
    summary[regime] = {"rows": int(len(d)), "benign_rows": int(len(ben)), "benign_test_rows": int(len(ben_te)),
                       "attack_types_in_e2": types, "attack_rows_per_label": counts.to_dict()}

(OUT / "eval_day1_summary.json").write_text(json.dumps(summary, indent=2))
print(json.dumps(summary, indent=2))
print("\nShort flows:\n", short.to_string())
for regime in ("min3", "all"):
    print(f"\n===== {regime} =====")
    print(pd.read_csv(OUT / f"{regime}_e1_trained_like_3_retrain.csv").to_string(index=False))
    print(pd.read_csv(OUT / f"{regime}_e2_leave_one_attack_out.csv").to_string(index=False))
    print((OUT / f"{regime}_e3_random_split.json").read_text())
