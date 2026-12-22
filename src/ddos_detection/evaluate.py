"""Run evaluation protocols x models x feature sets and collect per-attack results."""

from __future__ import annotations

import json
import platform
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn

from . import __version__
from .features import feature_frame
from .metrics import (
    detection_rates,
    duplicate_share,
    protocol_name,
    ranking_metrics,
    row_hashes,
    threshold_at_fpr,
    wilson_interval,
)
from .models import attack_score, make_model, needs_features
from .protocols import make_splits
from .schema import BENIGN, PROTOCOL


@dataclass
class RunSpec:
    protocol: str
    models: list[str]
    feature_sets: list[str]
    params: dict = field(default_factory=dict)
    name: str | None = None

    @property
    def label(self) -> str:
        return self.name or self.protocol


def evaluate(df: pd.DataFrame, runs: list[RunSpec], target_fpr: float = 0.001, seed: int = 42,
             log: Callable[[str], None] = print) -> dict[str, pd.DataFrame]:
    y = df["is_attack"].to_numpy()
    family = df["attack_family"]
    proto = df[PROTOCOL].map(protocol_name) if PROTOCOL in df.columns else pd.Series("other", index=df.index)
    X_cache: dict[str, pd.DataFrame] = {}
    H_cache: dict[str, np.ndarray] = {}
    summary, detection, duplicates = [], [], []
    for run in runs:
        for split in make_splits(df, run.protocol, seed=seed, **run.params):
            for fs in run.feature_sets:
                if fs not in X_cache:
                    X_cache[fs] = feature_frame(df, fs)
                    H_cache[fs] = row_hashes(X_cache[fs])
                X, H = X_cache[fs], H_cache[fs]
                dup = duplicate_share(H[split.train], H[split.test], family.iloc[split.test])
                dup.insert(0, "feature_set", fs)
                dup.insert(0, "split", split.name)
                dup.insert(0, "run", run.label)
                duplicates.append(dup)
                for model_name in run.models:
                    if any(f not in X.columns for f in needs_features(model_name)):
                        continue
                    model = make_model(model_name, seed)
                    t0 = time.perf_counter()
                    model.fit(X.iloc[split.train], y[split.train])
                    fit_s = time.perf_counter() - t0
                    s_val = attack_score(model, X.iloc[split.val])
                    val_benign = s_val[y[split.val] == 0]
                    thr = threshold_at_fpr(val_benign, target_fpr)
                    s_test = attack_score(model, X.iloc[split.test])
                    y_test = y[split.test]
                    det = detection_rates(family.iloc[split.test], s_test, thr)
                    by_proto = detection_rates(proto.iloc[split.test][y_test == 0], s_test[y_test == 0], thr)
                    by_proto["group"] = "BENIGN/" + by_proto["group"].astype(str)
                    det = pd.concat([det, by_proto], ignore_index=True)
                    for col, val in (("model", model_name), ("feature_set", fs), ("split", split.name),
                                     ("run", run.label)):
                        det.insert(0, col, val)
                    detection.append(det)
                    flagged = s_test > thr
                    attacks = y_test == 1
                    fam_rates = det[(det["group"] != BENIGN) & ~det["group"].str.startswith("BENIGN/")]
                    fpr = wilson_interval(int(flagged[~attacks].sum()), int((~attacks).sum()))
                    rec = wilson_interval(int(flagged[attacks].sum()), int(attacks.sum()))
                    worst = fam_rates.loc[fam_rates["share_flagged"].idxmin()] if len(fam_rates) else None
                    summary.append({
                        "run": run.label, "split": split.name, "model": model_name, "feature_set": fs,
                        "n_train": len(split.train), "n_val": len(split.val), "n_test": len(split.test),
                        "threshold": thr, "val_benign_fpr": float(np.mean(val_benign > thr)),
                        "attack_recall": rec[0], "attack_recall_ci_low": rec[1], "attack_recall_ci_high": rec[2],
                        "family_mean_recall": float(fam_rates["share_flagged"].mean()) if len(fam_rates) else np.nan,
                        "worst_family": worst["group"] if worst is not None else None,
                        "worst_family_recall": float(worst["share_flagged"]) if worst is not None else np.nan,
                        "benign_fpr": fpr[0], "benign_fpr_ci_low": fpr[1], "benign_fpr_ci_high": fpr[2],
                        "benign_flagged": int(flagged[~attacks].sum()), "benign_test": int((~attacks).sum()),
                        **ranking_metrics(y_test, s_test),
                        "test_in_train_share": float(np.isin(H[split.test], np.unique(H[split.train])).mean()),
                        "fit_seconds": round(fit_s, 2),
                    })
                    log(f"{run.label:22s} {split.name:16s} {fs:20s} {model_name:28s} "
                        f"recall {rec[0]:.4f} fpr {fpr[0]:.4f} ({fit_s:.1f}s)")
    return {
        "summary": pd.DataFrame(summary),
        "detection": pd.concat(detection, ignore_index=True) if detection else pd.DataFrame(),
        "duplicates": pd.concat(duplicates, ignore_index=True).drop_duplicates() if duplicates else pd.DataFrame(),
    }


def environment() -> dict:
    return {"ddos_detection": __version__, "python": platform.python_version(), "sklearn": sklearn.__version__,
            "pandas": pd.__version__, "numpy": np.__version__, "platform": platform.platform()}


def save_results(results: dict[str, pd.DataFrame], out_dir: str | Path, config: dict, data_summary: dict) -> None:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, frame in results.items():
        frame.to_csv(out / f"{name}.csv", index=False, float_format="%.6g")
    meta = {"config": config, "data": data_summary, "environment": environment(),
            "runs": [asdict(r) if isinstance(r, RunSpec) else r for r in config.get("runs", [])]}
    (out / "run_info.json").write_text(json.dumps(meta, indent=2, default=str))


def data_summary(df: pd.DataFrame) -> dict:
    return {
        "flows": int(len(df)),
        "files": sorted(df["source_file"].unique().tolist()),
        "flows_per_family": {k: int(v) for k, v in df["attack_family"].value_counts().sort_index().items()},
        "first_timestamp": str(df["ts"].min()) if "ts" in df else None,
        "last_timestamp": str(df["ts"].max()) if "ts" in df else None,
    }
