"""Save and load a trained detector together with what it needs to be used safely.

A saved detector carries its feature list, alert threshold, library versions and 256 real reference
flows with their scores. Loading re-scores those flows and refuses to continue if the scores changed,
which catches the silent breakage v1 had (its pickle scored 98.6% instead of 100% on its own data
once loaded in a newer scikit-learn).

Detector files use pickle (through joblib): only load files you made or trust.
"""

from __future__ import annotations

import hashlib
import json
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn

from .features import feature_frame
from .models import attack_score

BUNDLE = "detector.joblib"
CARD = "model_card.json"
PASSTHROUGH = ("Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol",
               "Timestamp", "Label")


@dataclass
class Detector:
    model: Any
    features: list[str]
    threshold: float
    meta: dict = field(default_factory=dict)
    reference_X: np.ndarray | None = None
    reference_scores: np.ndarray | None = None

    def score(self, X: pd.DataFrame) -> np.ndarray:
        return attack_score(self.model, X[self.features])

    def score_frame(self, df: pd.DataFrame) -> pd.DataFrame:
        """Scores and alerts for a flows table (CICFlowMeter column names, extra columns ignored)."""
        X = feature_frame(df, self.features)
        s = self.score(X)
        out = df[[c for c in PASSTHROUGH if c in df.columns]].copy()
        out["attack_score"] = s
        out["alert"] = s > self.threshold
        return out

    def self_check(self, atol: float = 1e-9) -> float:
        if self.reference_X is None:
            return 0.0
        X = pd.DataFrame(self.reference_X, columns=self.features)
        diff = float(np.max(np.abs(self.score(X) - self.reference_scores)))
        if not diff <= atol:
            raise RuntimeError(
                f"saved detector scores its reference flows differently (max difference {diff:.3g}); it was "
                f"saved with scikit-learn {self.meta.get('environment', {}).get('sklearn')} and this is "
                f"{sklearn.__version__}. Retrain it or install the version it was saved with.")
        return diff


def save_detector(det: Detector, out_dir: str | Path) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": det.model, "features": det.features, "threshold": det.threshold, "meta": det.meta,
                 "reference_X": det.reference_X, "reference_scores": det.reference_scores},
                out / BUNDLE, compress=3)
    card = dict(det.meta)
    card["bundle_sha256"] = hashlib.sha256((out / BUNDLE).read_bytes()).hexdigest()
    (out / CARD).write_text(json.dumps(card, indent=2, default=str))
    return out


def load_detector(path: str | Path, check: bool = True) -> Detector:
    path = Path(path)
    bundle_path = path / BUNDLE if path.is_dir() else path
    b = joblib.load(bundle_path)
    det = Detector(b["model"], list(b["features"]), float(b["threshold"]), b["meta"], b["reference_X"],
                   b["reference_scores"])
    saved = det.meta.get("environment", {}).get("sklearn", "")
    if saved.split(".")[:2] != sklearn.__version__.split(".")[:2]:
        warnings.warn(f"detector saved with scikit-learn {saved}, running {sklearn.__version__}", stacklevel=2)
    if check:
        det.self_check()
    return det
