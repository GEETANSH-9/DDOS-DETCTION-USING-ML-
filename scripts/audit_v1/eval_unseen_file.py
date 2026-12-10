"""Train exactly as 3_retrain.py does (same rows, same RF settings), then score a CIC-DDoS2019
file the model never saw. Reports recall per attack label and per protocol, and the false-alarm
rate on that file's benign flows. Real data only."""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

DATA, TEST_CSV, OUT = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
FEATURES = pd.read_csv(DATA / "final_features.csv").iloc[:, 0].tolist()
IDENT = ["Source Port", "Destination Port", "Protocol", "Inbound", "Init_Win_bytes_forward"]

tr = pd.read_csv(DATA / "ddos_training_dataset.csv", low_memory=False)
tr.columns = tr.columns.str.strip()
tr = tr[tr["Total Fwd Packets"] >= 3]
Xtr = tr[FEATURES].replace([np.inf, -np.inf], np.nan).dropna()
ytr = tr.loc[Xtr.index, "Label"]

te = pd.read_csv(TEST_CSV, low_memory=False)
te.columns = te.columns.str.strip()
te = te[te["Total Fwd Packets"] >= 3]
Xte = te[FEATURES].replace([np.inf, -np.inf], np.nan).dropna()
te = te.loc[Xte.index]

res = {"test_file": TEST_CSV.name, "train_rows": int(len(Xtr)), "test_rows": int(len(Xte))}
for name, cols in {"all_23_features": FEATURES, "without_identifiers": [f for f in FEATURES if f not in IDENT]}.items():
    m = RandomForestClassifier(n_estimators=200, max_depth=20, min_samples_leaf=10, min_samples_split=20,
                               max_features="sqrt", max_samples=0.7, class_weight="balanced",
                               random_state=42, n_jobs=-1).fit(Xtr[cols], ytr)
    p = m.predict_proba(Xte[cols])[:, 1]
    flagged = pd.Series(p > 0.5, index=Xte.index)
    rows = []
    for (lab, proto), g in te.groupby(["Label", "Protocol"]):
        rows.append({"label": lab, "protocol": int(proto), "flows": int(len(g)),
                     "share_flagged_as_attack": round(float(flagged.loc[g.index].mean()), 4)})
    res[name] = rows
(OUT / f"unseen_{TEST_CSV.stem}.json").write_text(json.dumps(res, indent=2))
print(json.dumps(res, indent=2))
