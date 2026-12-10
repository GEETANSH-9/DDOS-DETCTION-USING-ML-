import numpy as np
import pytest

from ddos_detection import features, models


@pytest.mark.parametrize("name", ["hgb", "rf_v1", "logreg", "threshold:Min Packet Length"])
def test_models_fit_and_score(day1, name):
    X = features.feature_frame(day1, "behavioural")
    y = day1["is_attack"].to_numpy()
    m = models.make_model(name)
    if name == "hgb":
        m.set_params(max_iter=20)
    m.fit(X, y)
    s = models.attack_score(m, X)
    assert s.shape == (len(X),)
    assert not np.isnan(s).any()


def test_threshold_model_scores_missing_values_lowest(day1):
    X = features.feature_frame(day1, "behavioural")
    m = models.make_model("threshold:Flow Packets/s").fit(X, None)
    s = m.attack_score(X)
    missing = X["Flow Packets/s"].isna().to_numpy()
    assert missing.any() and np.isneginf(s[missing]).all()


def test_feature_frame_turns_infinite_rates_into_nan(day1):
    X = features.feature_frame(day1, "behavioural")
    assert np.isfinite(X.to_numpy()[~np.isnan(X.to_numpy())]).all()
    zero = (day1["Flow Duration"] == 0).to_numpy()
    assert zero.any() and X.loc[zero, "Flow Packets/s"].isna().all()
