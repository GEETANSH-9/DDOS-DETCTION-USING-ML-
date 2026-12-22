"""Per-destination context features, on the real day-1 fixture flows and real fixture captures."""

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from ddos_detection import context as C
from ddos_detection import model_io, train
from ddos_detection.io import find_day_files, read_day
from ddos_detection.schema import CONTEXT

FIX = Path(__file__).parent / "fixtures"
PCAPS = FIX / "pcap"


def brute_force(df: pd.DataFrame) -> pd.DataFrame:
    ts = C.timestamps_us(df["ts"])
    dst, src = df["Destination IP"].astype(str).to_numpy(), df["Source IP"].astype(str).to_numpy()
    sport, syn = df["Source Port"].to_numpy(), (df[C.SYN_COLUMN] > 0).to_numpy()
    rows = []
    for i in range(len(df)):
        w10 = (dst == dst[i]) & (ts >= ts[i] - 10_000_000) & (ts < ts[i])
        w1 = (dst == dst[i]) & (ts >= ts[i] - 1_000_000) & (ts < ts[i])
        rows.append([w1.sum(), w10.sum(), len(set(sport[w10])), len(set(src[w10])),
                     syn[w10].mean() if w10.any() else np.nan])
    return pd.DataFrame(rows, columns=list(CONTEXT), index=df.index, dtype=float)


def test_syn_column_is_ack_flag_count():
    assert C.SYN_COLUMN == "ACK Flag Count"


def test_timestamp_parsing_matches_pandas(day1):
    ours = np.array([C.timestamp_us(str(t)) for t in day1["Timestamp"]])
    assert (ours == C.timestamps_us(day1["ts"])).all()


def test_index_matches_brute_force(day1):
    got = C.ContextIndex.from_frame(day1).query_frame(day1)
    pd.testing.assert_frame_equal(got, brute_force(day1))
    assert got["ctx_flows_10s"].max() > 1              # the fixture does have busy destinations


def test_only_earlier_flows_count(day1):
    idx = C.ContextIndex.from_frame(day1)
    first = day1.loc[[C.timestamps_us(day1["ts"]).argmin()]]
    assert idx.query_frame(first)["ctx_flows_10s"].iloc[0] == 0


def test_build_index_from_csvs_equals_in_memory(tmp_path, day1):
    files = find_day_files(FIX / "day1", "01-12")
    info = C.build_index(files, tmp_path, parallel=2, segment_bytes=4_000, log=lambda _: None)
    assert info["flows"] == len(day1) and info["skipped_malformed"] == 0
    assert len(info["segments"]) > len(files)           # small segments: lines are split across them correctly
    loaded = C.ContextIndex.load(tmp_path).query_frame(day1)
    pd.testing.assert_frame_equal(loaded, C.ContextIndex.from_frame(day1).query_frame(day1))
    # resumable: a second run reuses the segment files
    assert C.build_index(files, tmp_path, parallel=1, segment_bytes=4_000, log=lambda _: None)["flows"] == len(day1)


def test_parse_segment_skips_a_truncated_line(tmp_path):
    src = FIX / "day1" / "Syn.sample.csv"
    lines = src.read_text().splitlines()
    bad = tmp_path / "Syn.truncated.csv"                   # hand-made: one line cut short
    bad.write_text("\n".join(lines[:3] + [lines[3][:40]] + lines[4:]) + "\n")
    arrays = C.parse_segment(bad, 0, bad.stat().st_size)
    assert int(arrays["skipped"]) == 1 and len(arrays["ts"]) == len(lines) - 2


def test_augment_samples_adds_context_columns(tmp_path, day1):
    idx = C.ContextIndex.from_frame(day1)
    written = C.augment_samples(idx, FIX / "day1", tmp_path, log=lambda _: None)
    assert len(written) == 11
    aug = read_day(tmp_path, "01-12")
    assert set(CONTEXT) <= set(aug.columns) and len(aug) == len(day1)
    pd.testing.assert_frame_equal(aug[list(CONTEXT)], brute_force(day1), check_names=False)


def test_live_context_equals_offline_when_flows_arrive_in_start_order(day1):
    order = day1.assign(_t=C.timestamps_us(day1["ts"])).sort_values("_t", kind="stable")
    live = C.LiveContext()
    rows = [live.observe_row(r) for r in order.to_dict("records")]
    got = pd.DataFrame(rows, index=order.index)[list(CONTEXT)]
    expected = brute_force(day1).loc[order.index]
    # flows with the same start time: offline excludes them, and so does live (strictly earlier)
    pd.testing.assert_frame_equal(got, expected, check_dtype=False)


def test_behavioural_context_feature_set_trains(tmp_path, day1):
    C.augment_samples(C.ContextIndex.from_frame(day1), FIX / "day1", tmp_path / "aug", log=lambda _: None)
    info = train.train_detector(tmp_path / "aug", tmp_path / "m", model="logreg", importance=False,
                                feature_set="behavioural+context")
    det = model_io.load_detector(tmp_path / "m")
    assert set(CONTEXT) <= set(det.features) and 0 <= info["validation_benign_fpr"] <= 1


@pytest.fixture(scope="module")
def detector(tmp_path_factory):
    out = tmp_path_factory.mktemp("det")
    train.train_detector(FIX / "day1", out, model="logreg", importance=False)
    return model_io.load_detector(out)


@pytest.mark.parametrize("idle", [1e9, 0.001])
def test_live_sees_a_subset_of_offline_on_a_real_capture(detector, idle):
    from ddos_detection.live import replay

    rows = []
    replay(PCAPS / "resp_3_malicious.pcap", detector, context=True, on_flow=rows.append, idle_emit_s=idle)
    flows = pd.DataFrame(rows)
    offline = C.ContextIndex.from_frame(flows).query_frame(flows)
    for c in ("ctx_flows_1s", "ctx_flows_10s", "ctx_src_ports_10s", "ctx_src_ips_10s"):
        assert (flows[c] <= offline[c]).all()            # live sees only flows that already finished
    res = C.compare_live_offline(PCAPS / "resp_3_malicious.pcap", detector, idle_emit_s=idle)
    assert res["flows"] == len(flows)
    assert res["features"]["ctx_flows_10s"]["equal_share"] < 1    # a flow still open is missed live
