"""Train the detector on one capture day and save it with its threshold and model card."""

from __future__ import annotations

import hashlib
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.inspection import permutation_importance

from .evaluate import environment
from .features import feature_frame
from .io import find_day_files, read_day
from .metrics import detection_rates, ranking_metrics, threshold_at_fpr
from .model_io import Detector, save_detector
from .models import attack_score, make_model
from .protocols import _by_time, _family_split
from .schema import BENIGN, PROTOCOL, feature_columns


def _git_commit() -> str | None:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
                              cwd=Path(__file__).resolve().parent).stdout.strip()
    except Exception:
        return None


def train_detector(data_dir, out_dir, day: str = "01-12", model: str = "hgb", feature_set: str = "behavioural",
                   target_fpr: float = 0.001, seed: int = 42, val_fraction: float = 0.2,
                   importance: bool = True) -> dict:
    files = find_day_files(data_dir, day)
    df = read_day(data_dir, day, files=files)
    y = df["is_attack"].to_numpy()
    benign = np.flatnonzero(y == 0)
    attack = np.flatnonzero(y == 1)
    a_train, a_val = _family_split(df, attack, val_fraction, seed)
    b_train, b_val = _by_time(df, benign, val_fraction)          # validate on the latest benign traffic
    train = np.sort(np.concatenate([a_train, b_train]))
    val = np.sort(np.concatenate([a_val, b_val]))

    X = feature_frame(df, feature_set)
    m = make_model(model, seed)
    m.fit(X.iloc[train], y[train])
    s_val = attack_score(m, X.iloc[val])
    thr = threshold_at_fpr(s_val[y[val] == 0], target_fpr)
    det_val = detection_rates(df["attack_family"].iloc[val], s_val, thr)
    proto = df[PROTOCOL].map({6: "TCP", 17: "UDP"}).fillna("other").iloc[val]
    by_proto = detection_rates(proto[y[val] == 0], s_val[y[val] == 0], thr)

    rng = np.random.default_rng(seed)
    ref_rows = np.sort(rng.choice(val, size=min(256, len(val)), replace=False))
    ref_X = X.iloc[ref_rows].to_numpy()
    ref_scores = attack_score(m, X.iloc[ref_rows])

    top = []
    if importance:
        sub = np.sort(rng.choice(val, size=min(20000, len(val)), replace=False))
        pi = permutation_importance(m, X.iloc[sub], y[sub], scoring="average_precision", n_repeats=3,
                                    random_state=seed, n_jobs=1)
        order = np.argsort(pi.importances_mean)[::-1][:15]
        top = [{"feature": X.columns[i], "ap_drop_mean": float(pi.importances_mean[i]),
                "ap_drop_std": float(pi.importances_std[i])} for i in order]

    meta = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model": model, "model_params": {k: str(v) for k, v in m.get_params().items()},
        "feature_set": feature_set, "features": feature_columns(feature_set),
        "threshold": thr, "threshold_rule": f"attack if score > threshold; set so that at most {target_fpr:.2%} "
                                            "of validation benign flows exceed it",
        "target_fpr": target_fpr, "seed": seed, "git_commit": _git_commit(), "environment": environment(),
        "training_data": {
            "day": day,
            "files": [{"name": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in files],
            "flows_train": {k: int(v) for k, v in df["attack_family"].iloc[train].value_counts().sort_index().items()},
            "flows_validation": {k: int(v)
                                 for k, v in df["attack_family"].iloc[val].value_counts().sort_index().items()},
            "validation_rule": f"{val_fraction:.0%} of each attack family at random; the latest {val_fraction:.0%} "
                               "of benign flows by timestamp",
        },
        "validation": {
            "per_family": det_val.to_dict(orient="records"),
            "benign_by_protocol": by_proto.to_dict(orient="records"),
            **ranking_metrics(y[val], s_val),
        },
        "permutation_importance_top15": top,
        "intended_use": "Flow-level scoring of CICFlowMeter-V3 features in a lab setting; see docs/model_card.md.",
    }
    det = Detector(m, feature_columns(feature_set), thr, meta, ref_X, ref_scores)
    save_detector(det, out_dir)
    benign_val = det_val[det_val["group"] == BENIGN].iloc[0]
    return {"out_dir": str(out_dir), "threshold": thr, "validation_benign_fpr": float(benign_val["share_flagged"]),
            "validation_attack_recall": float(np.mean(s_val[y[val] == 1] > thr)), "files": [p.name for p in files]}
