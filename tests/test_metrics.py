import math

import numpy as np
import pandas as pd
import pytest

from ddos_detection import metrics


def test_wilson_interval_known_values():
    p, lo, hi = metrics.wilson_interval(5, 10)
    assert p == 0.5 and lo == pytest.approx(0.2366, abs=1e-4) and hi == pytest.approx(0.7634, abs=1e-4)
    p, lo, hi = metrics.wilson_interval(0, 10)
    assert lo == 0.0 and hi == pytest.approx(0.2775, abs=1e-4)
    assert all(math.isnan(v) for v in metrics.wilson_interval(0, 0))


@pytest.mark.parametrize("target", [0.0, 0.001, 0.01, 0.1, 0.5])
def test_threshold_keeps_benign_false_positives_within_target(target):
    rng = np.random.default_rng(0)
    scores = np.round(rng.random(5000), 2)          # many ties on purpose
    t = metrics.threshold_at_fpr(scores, target)
    assert np.mean(scores > t) <= target + 1e-12


def test_ranking_metrics_handle_infinite_scores():
    y = np.array([0, 0, 1, 1])
    out = metrics.ranking_metrics(y, np.array([-np.inf, 0.1, 0.9, np.inf]))
    assert out["roc_auc"] == 1.0
    assert math.isnan(metrics.ranking_metrics(np.array([1, 1]), np.array([0.2, 0.3]))["roc_auc"])


def test_detection_rates_per_group():
    groups = pd.Series(["a", "a", "b", "b", "b"])
    out = metrics.detection_rates(groups, np.array([0.9, 0.1, 0.9, 0.9, 0.2]), 0.5).set_index("group")
    assert out.loc["a", "flagged"] == 1 and out.loc["b", "flagged"] == 2 and out.loc["b", "flows"] == 3
