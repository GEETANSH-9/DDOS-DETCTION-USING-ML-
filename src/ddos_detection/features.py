"""Turn a flows DataFrame into a numeric feature matrix."""

from __future__ import annotations

import numpy as np
import pandas as pd

from .schema import feature_columns


def feature_frame(df: pd.DataFrame, feature_set: str | list[str] | tuple[str, ...]) -> pd.DataFrame:
    """Numeric features with +/-inf turned into NaN.

    CICFlowMeter divides by the flow duration, so a flow lasting 0 microseconds gets Flow Bytes/s and
    Flow Packets/s of inf (or NaN for 0/0). Both mean "rate undefined" and become NaN here; the
    gradient-boosting and forest models handle NaN natively and the linear model imputes it.
    """
    cols = feature_columns(feature_set)
    missing = [c for c in cols if c not in df.columns]
    if missing:
        raise KeyError(f"columns missing from the data: {missing}")
    X = df[cols].apply(pd.to_numeric, errors="coerce").astype("float64")
    return X.replace([np.inf, -np.inf], np.nan)


def signed_log1p(X):
    """sign(x) * log(1 + |x|): compresses heavy-tailed counts and rates, keeps the sign."""
    return np.sign(X) * np.log1p(np.abs(X))
