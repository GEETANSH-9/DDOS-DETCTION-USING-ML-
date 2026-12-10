"""Re-run the DDoS project's own training logic on its own training set, then stress-test it.

Input : ddos_training_dataset.csv  (written by 1_combinedataset.py on the user's Mac)
Output: results/training_set_*.csv  and a printed summary

Everything here uses only the user's real files. No synthetic rows are created.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, roc_auc_score, recall_score
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split

DATA = Path(sys.argv[1])
OUT = Path(sys.argv[2])
OUT.mkdir(parents=True, exist_ok=True)

# The 23 features exactly as listed in 3_retrain.py / final_features.csv
FEATURES = [
    "Min Packet Length", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Packet Length Mean",
    "Average Packet Size", "Avg Fwd Segment Size", "Fwd Packet Length Max", "Total Length of Fwd Packets",
    "Inbound", "Max Packet Length", "Bwd Packets/s", "Destination Port", "Protocol", "Bwd Header Length",
    "Init_Win_bytes_forward", "Packet Length Std", "Source Port", "Total Backward Packets",
    "Packet Length Variance", "URG Flag Count", "SYN Flag Count", "ACK Flag Count", "Fwd Packets/s",
]
IDENTIFIERS = ["Source Port", "Destination Port", "Protocol", "Inbound", "Init_Win_bytes_forward"]

ff = pd.read_csv(DATA / "final_features.csv").iloc[:, 0].tolist()
assert ff == FEATURES, "final_features.csv differs from the list in 3_retrain.py"

raw = pd.read_csv(DATA / "ddos_training_dataset.csv", low_memory=False)
raw.columns = raw.columns.str.strip()
summary = {"rows_in_training_csv": int(len(raw)),
           "rows_by_source_in_csv": raw["CaptureSource"].value_counts().to_dict()}

# ---- Step A: apply 3_retrain.py's own filters, in its order -------------------------
df = raw.drop(columns=["Flow ID", "Source IP", "Destination IP", "Timestamp", "Unnamed: 0"], errors="ignore")
df = df[df["Total Fwd Packets"] >= 3]                       # 3_retrain.py line 37
X = df[FEATURES].select_dtypes(include=[np.number]).copy()   # line 42
y = df["Label"]
X = X.replace([np.inf, -np.inf], np.nan).dropna()            # lines 44-45
y = y.loc[X.index]
src = df.loc[X.index, "CaptureSource"]
summary["rows_by_source_after_3_retrain_filters"] = src.value_counts().to_dict()
summary["rows_used_for_training_and_test"] = int(len(X))

# ---- Step B: reproduce the reported result (same split, same RF settings) -----------
weights = src.map({"attack_lab": 1.0, "benign_lab": 1.5, "benign_real": 4.0}).fillna(1.0)
Xtr, Xte, ytr, yte, wtr, wte = train_test_split(X, y, weights, test_size=0.2, random_state=42, stratify=y)


def rf():
    return RandomForestClassifier(n_estimators=200, max_depth=20, min_samples_leaf=10, min_samples_split=20,
                                  max_features="sqrt", max_samples=0.7, class_weight="balanced",
                                  random_state=42, n_jobs=-1)


m = rf().fit(Xtr, ytr, sample_weight=wtr)
p = m.predict_proba(Xte)[:, 1]
summary["reproduced_random_split"] = {
    "test_rows": int(len(Xte)),
    "test_accuracy": round(accuracy_score(yte, p > 0.5), 4),
    "test_roc_auc": round(roc_auc_score(yte, p), 4),
}

# ---- Step C: single-feature audit (how far can ONE column go on its own?) -----------
rows = []
cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
for f in FEATURES:
    auc_raw = roc_auc_score(y, X[f])
    acc = cross_val_score(RandomForestClassifier(n_estimators=50, max_depth=4, random_state=42, n_jobs=-1),
                          X[[f]], y, cv=cv, scoring="accuracy").mean()
    rows.append({"feature": f, "is_identifier": f in IDENTIFIERS,
                 "auc_of_raw_value": round(max(auc_raw, 1 - auc_raw), 4),
                 "cv_accuracy_using_only_this_feature": round(acc, 4)})
single = pd.DataFrame(rows).sort_values("cv_accuracy_using_only_this_feature", ascending=False)
single.to_csv(OUT / "training_set_single_feature_audit.csv", index=False)


# ---- Step D: ablations on the same split ---------------------------------------------
def score(cols):
    mm = rf().fit(Xtr[cols], ytr, sample_weight=wtr)
    pp = mm.predict_proba(Xte[cols])[:, 1]
    return {"n_features": len(cols), "test_accuracy": round(accuracy_score(yte, pp > 0.5), 4),
            "test_roc_auc": round(roc_auc_score(yte, pp), 4)}


no_id = [f for f in FEATURES if f not in IDENTIFIERS]
summary["ablation"] = {
    "all_23_features": score(FEATURES),
    "identifiers_only (ports, Protocol, Inbound, Init_Win)": score(IDENTIFIERS),
    "ports_only (Source Port, Destination Port)": score(["Source Port", "Destination Port"]),
    "without_identifiers (18 features)": score(no_id),
}

# ---- Step E: is the user's own Wi-Fi traffic separable from CIC's lab benign? -------
ben = raw[raw["Label"] == 0].copy()
bX = ben[FEATURES].replace([np.inf, -np.inf], np.nan)
ok = bX.notna().all(axis=1)
bX, bsrc = bX[ok], ben.loc[ok, "CaptureSource"]
is_real = (bsrc == "benign_real").astype(int)
acc_src = cross_val_score(RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1),
                          bX, is_real, cv=cv, scoring="roc_auc").mean()
summary["benign_source_separability_auc (lab benign vs your Wi-Fi)"] = round(acc_src, 4)
q = bX.groupby(bsrc)[["Min Packet Length", "Fwd Packet Length Min", "Bwd Header Length",
                      "Init_Win_bytes_forward"]].describe(percentiles=[0.05, 0.5, 0.95]).T
q.to_csv(OUT / "training_set_benign_source_distributions.csv")

# ---- Step F: how does a model trained the way the pipeline trains treat your Wi-Fi? ---
# (3_retrain.py's filter drops every Wi-Fi row, so the shipped model never saw them.)
lab = X[src != "benign_real"]
lab_y = y.loc[lab.index]
m_lab = rf().fit(lab, lab_y)
real = raw[raw["CaptureSource"] == "benign_real"][FEATURES].replace([np.inf, -np.inf], np.nan).dropna()
pr = m_lab.predict_proba(real)[:, 1]
summary["wifi_flows_scored_by_lab_only_model"] = {
    "wifi_flows": int(len(real)),
    "share_prob_over_0.5": round(float((pr > 0.5).mean()), 4),
    "share_prob_over_0.8_(ATTACK_THRESHOLD)": round(float((pr > 0.8).mean()), 4),
    "share_prob_over_0.97": round(float((pr > 0.97).mean()), 4),
}

(OUT / "training_set_summary.json").write_text(json.dumps(summary, indent=2))
print(json.dumps(summary, indent=2))
print("\nSingle-feature audit (top 12):")
print(single.head(12).to_string(index=False))
print("\nBenign distributions by source:")
print(q.round(1).to_string())
