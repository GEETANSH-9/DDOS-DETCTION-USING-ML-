"""Day 03-11: registry, profile checks and the cross-day protocol, on real day-2 fixture flows."""

import json
from pathlib import Path

from ddos_detection.cli import main
from ddos_detection.io import read_day
from ddos_detection.labels import relabel_udplag_as_syn
from ddos_detection.profile import profile
from ddos_detection.registry import registry
from ddos_detection.sampling import DAY_FILES

FIX = Path(__file__).parent / "fixtures"


def test_registry_lists_every_day_03_11_file():
    entry = registry()["days"]["03-11"]
    assert [f["name"] for f in entry["files"]] == DAY_FILES["03-11"]
    assert sum(sum(f["flows_per_label"].values()) for f in entry["files"]) == entry["total_flows"] == 20_364_525
    assert sum(f["flows_per_label"].get("BENIGN", 0) for f in entry["files"]) == entry["benign_flows"]
    assert all(len(f["sha256"]) == 64 and f["bytes"] > 0 for f in entry["files"])


def test_day2_fixture_labels_map_to_families():
    df = read_day(FIX / "day2", "03-11")
    assert {"Portmap", "UDP-lag", "SYN", "BENIGN"} <= set(df["attack_family"])
    assert (df["day"] == "03-11").all() and df["ts"].dt.strftime("%Y-%m-%d").eq("2018-11-03").all()


def test_profile_flag_check_holds_on_both_days():
    for d, day in (("day1", "01-12"), ("day2", "03-11")):
        p = profile(read_day(FIX / d, day))["tcp_first_packet_flags"]
        assert p["share_starting_with_syn_ack_or_rst"] == 1.0
        assert p["syn_flood_share_starting_with_syn"] == 1.0


def test_udplag_relabel_only_touches_day_01_12():
    import pandas as pd

    both = pd.concat([read_day(FIX / "day1", "01-12"), read_day(FIX / "day2", "03-11")], ignore_index=True)
    out, n = relabel_udplag_as_syn(both, "11:00:00")       # day-2 UDP-lag flows are after 11:00 too
    day2 = both["day"] == "03-11"
    assert out.loc[day2, "attack_family"].equals(both.loc[day2, "attack_family"])
    assert n == int(((both["attack_family"] == "UDP-lag") & ~day2).sum())


def test_cli_evaluates_cross_day(tmp_path):
    cfg = tmp_path / "cross.toml"
    cfg.write_text('[evaluation]\ndays = ["01-12", "03-11"]\ntarget_fpr = 0.05\n\n[[run]]\nprotocol = "cross_day"\n'
                   'params = { train_day = "01-12", test_day = "03-11" }\nmodels = ["logreg"]\n'
                   'feature_sets = ["behavioural"]\n')
    out = tmp_path / "r"
    assert main(["evaluate", "--data", str(FIX / "day1"), str(FIX / "day2"), "--config", str(cfg),
                 "--out", str(out)]) == 0
    import pandas as pd

    det = pd.read_csv(out / "detection.csv")
    assert "Portmap" in set(det["group"])                  # only on day 03-11, so only in the test set
    info = json.loads((out / "run_info.json").read_text())
    assert info["data"]["flows"] == 432 + 384


def test_cli_rejects_a_missing_day_folder(tmp_path):
    cfg = tmp_path / "cross.toml"
    cfg.write_text('[evaluation]\ndays = ["01-12", "03-11"]\n\n[[run]]\nprotocol = "random_split"\n'
                   'models = ["logreg"]\nfeature_sets = ["behavioural"]\n')
    import pytest

    with pytest.raises(SystemExit):
        main(["evaluate", "--data", str(FIX / "day1"), "--config", str(cfg), "--out", str(tmp_path / "r")])
