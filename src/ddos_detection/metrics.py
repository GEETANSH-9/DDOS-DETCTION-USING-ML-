"""Detection metrics with confidence intervals."""

from __future__ import annotations

import math

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

Z95 = 1.959963984540054


def wilson_interval(k: int, n: int, z: float = Z95) -> tuple[float, float, float]:
    """Share k/n with its Wilson score 95% interval (sound near 0 and 1, unlike the normal approximation)."""
    if n == 0:
        return (math.nan, math.nan, math.nan)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (p, max(0.0, centre - half), min(1.0, centre + half))


def threshold_at_fpr(benign_scores, target_fpr: float) -> float:
    """Threshold t such that at most target_fpr of these benign flows score above t (rule: attack if score > t)."""
    s = np.sort(np.asarray(benign_scores, dtype="float64"))[::-1]
    if len(s) == 0:
        raise ValueError("no benign flows to set a threshold on")
    k = int(math.floor(target_fpr * len(s)))
    return float(s[min(k, len(s) - 1)])


def detection_rates(groups: pd.Series, scores: np.ndarray, threshold: float) -> pd.DataFrame:
    """Per group: flows, flows scored above the threshold, and that share with its Wilson interval."""
    flagged = np.asarray(scores) > threshold
    rows = []
    for g, idx in groups.groupby(groups.values).indices.items():
        k, n = int(flagged[idx].sum()), len(idx)
        p, lo, hi = wilson_interval(k, n)
        rows.append({"group": g, "flows": n, "flagged": k, "share_flagged": p, "ci_low": lo, "ci_high": hi})
    return pd.DataFrame(rows)


def ranking_metrics(y_true, scores) -> dict:
    """ROC-AUC and average precision (area under the precision-recall curve); NaN if one class is absent."""
    y = np.asarray(y_true)
    s = np.asarray(scores, dtype="float64")
    finite = s[np.isfinite(s)]
    lo = finite.min() - 1.0 if finite.size else 0.0
    hi = finite.max() + 1.0 if finite.size else 1.0
    s = np.clip(np.nan_to_num(s, nan=lo, neginf=lo, posinf=hi), lo, hi)
    if len(np.unique(y)) < 2:
        return {"roc_auc": math.nan, "average_precision": math.nan}
    return {"roc_auc": float(roc_auc_score(y, s)), "average_precision": float(average_precision_score(y, s))}


def protocol_name(proto) -> str:
    return {6: "TCP", 17: "UDP"}.get(int(proto), "other") if pd.notna(proto) else "other"


def duplicate_share(train_hashes: np.ndarray, test_hashes: np.ndarray, groups: pd.Series) -> pd.DataFrame:
    """Per group: share of test flows whose exact feature vector also occurs in the training data."""
    seen = np.isin(test_hashes, np.unique(train_hashes))
    out = []
    for g, idx in groups.groupby(groups.values).indices.items():
        out.append({"group": g, "flows": len(idx), "share_in_train": float(seen[idx].mean())})
    return pd.DataFrame(out)


def row_hashes(X: pd.DataFrame) -> np.ndarray:
    return pd.util.hash_pandas_object(X, index=False).to_numpy()
