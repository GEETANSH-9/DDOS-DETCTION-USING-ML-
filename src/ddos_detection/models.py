"""Models compared in the evaluation, all behind one interface: fit(X, y) and attack_score(X)."""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from .features import signed_log1p


class ThresholdOnFeature(ClassifierMixin, BaseEstimator):
    """Baseline that scores a flow by one feature's value; the threshold is chosen later on validation data.

    A missing value (for example a rate of a zero-length flow) gets the lowest score.
    """

    def __init__(self, feature: str = "Flow Packets/s"):
        self.feature = feature

    def fit(self, X: pd.DataFrame, y=None):
        cols = list(X.columns)
        if self.feature not in cols:
            raise KeyError(f"{self.feature!r} is not in the feature set")
        self.index_ = cols.index(self.feature)
        self.classes_ = np.array([0, 1])
        return self

    def attack_score(self, X) -> np.ndarray:
        v = np.asarray(X, dtype="float64")[:, self.index_]
        return np.where(np.isnan(v), -np.inf, v)


def make_model(name: str, seed: int = 42):
    if name == "hgb":
        return HistGradientBoostingClassifier(
            learning_rate=0.1, max_iter=200, max_leaf_nodes=31, min_samples_leaf=20, l2_regularization=1.0,
            class_weight="balanced", early_stopping=False, random_state=seed)
    if name == "rf_v1":       # legacy/v1/3_retrain.py, lines 63-72
        return RandomForestClassifier(
            n_estimators=200, max_depth=20, min_samples_leaf=10, min_samples_split=20, max_features="sqrt",
            max_samples=0.7, class_weight="balanced", n_jobs=-1, random_state=seed)
    if name == "logreg":
        return Pipeline([
            ("log", FunctionTransformer(signed_log1p)),
            ("impute", SimpleImputer(strategy="constant", fill_value=0.0, add_indicator=True)),
            ("scale", StandardScaler()),
            ("clf", LogisticRegression(max_iter=3000, class_weight="balanced")),
        ])
    if name.startswith("threshold:"):
        return ThresholdOnFeature(name.split(":", 1)[1])
    raise KeyError(f"unknown model {name!r}")


def needs_features(name: str) -> list[str]:
    """Features a model cannot run without (used to skip impossible model/feature-set pairs)."""
    return [name.split(":", 1)[1]] if name.startswith("threshold:") else []


def attack_score(model, X) -> np.ndarray:
    """Higher means more likely an attack."""
    if hasattr(model, "attack_score"):
        return model.attack_score(X)
    proba = model.predict_proba(X)
    return proba[:, list(model.classes_).index(1)]
