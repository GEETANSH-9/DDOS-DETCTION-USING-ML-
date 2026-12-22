"""Parity matching and clock-offset search, on real fixture captures and CICFlowMeter's own Java output for them.

The Java output (tests/fixtures/pcap/expected) is rewritten in the CIC-DDoS2019 CSV layout: same columns, padded
header names, and a local-time Timestamp shifted by a known offset. Java writes start times to the second only,
so each row's microseconds are taken from our flow with the same Flow ID, start second and duration (the key
tests/test_flowmeter.py already matches on). Every value column comes from Java.
"""

import csv
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ddos_detection import parity
from ddos_detection.flowmeter.reference import JAVA_COLUMNS, java_time

PCAPS = Path(__file__).parent / "fixtures" / "pcap"
OFFSET_US = -4 * 3600 * 1_000_000          # the lab's local time is UTC-4


def _cic_csv(pcap: Path, out: Path, offset_us: int, drop: int = 0) -> int:
    flows, _ = parity.extract(pcap, log=lambda _: None)
    ours = defaultdict(list)
    for f in flows:
        ours[(f["Flow ID"], java_time(f["_start_us"]), str(int(f["Flow Duration"])))].append(f["_start_us"])
    java = list(csv.reader(open(PCAPS / "expected" / f"{pcap.name}.default.java_flows.csv")))
    header = ["Unnamed: 0"] + [c if i == 0 else f" {c}" for i, c in enumerate(JAVA_COLUMNS)]
    with open(out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        for i, line in enumerate(java[drop:]):
            row = dict(zip(JAVA_COLUMNS, line, strict=True))
            start = ours[(row["Flow ID"], row["Timestamp"], row["Flow Duration"])].pop(0)
            row["Timestamp"] = datetime.fromtimestamp((start + offset_us) / 1e6, tz=timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S.%f")
            w.writerow([i] + [row[c] for c in JAVA_COLUMNS])
    return len(java) - drop


@pytest.mark.parametrize("name", ["resp_3_malicious.pcap", "of13_ericsson.pcapng"])
def test_finds_the_offset_and_matches_every_flow(name, tmp_path):
    n = _cic_csv(PCAPS / name, tmp_path / "flows.csv", OFFSET_US)
    res = parity.run(PCAPS / name, [tmp_path / "flows.csv"], parallel=1, log=lambda _: None)
    assert res["offset"]["chosen_us"] == OFFSET_US
    assert res["csv_rows_in_range"] == n == res["matched"] == res["our_flows"]
    assert res["behavioural_min_agreement"] == 1.0 and res["behavioural_columns_below_99pct"] == []
    assert set(res["column_agreement"].values()) == {1.0}          # Java writes real header lengths too


def test_other_offsets_are_found(tmp_path):
    off = 5 * 3600 * 1_000_000 + 30 * 60 * 1_000_000               # +5:30, on the 15-minute grid
    _cic_csv(PCAPS / "resp_3_malicious.pcap", tmp_path / "flows.csv", off)
    res = parity.run(PCAPS / "resp_3_malicious.pcap", [tmp_path / "flows.csv"], parallel=1, log=lambda _: None)
    assert res["offset"]["chosen_us"] == off and res["matched_share_of_csv"] == 1.0


def test_rows_missing_from_the_csv_lower_our_matched_share(tmp_path):
    n = _cic_csv(PCAPS / "of13_ericsson.pcapng", tmp_path / "flows.csv", OFFSET_US, drop=5)
    res = parity.run(PCAPS / "of13_ericsson.pcapng", [tmp_path / "flows.csv"], parallel=1, log=lambda _: None)
    assert res["matched"] == n == res["our_flows"] - 5
    assert res["matched_share_of_csv"] == 1.0 and res["matched_share_of_ours"] < 1.0


def test_matching_is_one_to_one():
    flows = [{"Flow ID": "a", "_start_us": 1_000_000, "x": 1}, {"Flow ID": "a", "_start_us": 1_000_400, "x": 2}]
    rows = [{"Flow ID": "a", "Timestamp": f"1970-01-01 00:00:01.{us:06d}", "x": x, "Protocol": "6"}
            for us, x in ((500, "2"), (300, "1"), (200, "1"))]
    res = parity.match_and_compare(flows, rows, 0)
    assert res["matched"] == 2                     # three rows, two flows: no flow is used twice
    assert res["column_agreement"]["x"] == 1.0     # each row got its closest free flow
    late = [{"Flow ID": "a", "Timestamp": "1970-01-01 00:00:01.001500", "x": "2", "Protocol": "6"}]
    assert parity.match_and_compare(flows, late, 0)["matched"] == 0      # 1.1 ms from the nearest flow


def test_csv_empty_field_is_nan():
    assert parity._same("", float("nan")) and parity._same("Infinity", float("inf"))
    assert parity._same("1.0000000001", 1.0) and not parity._same("1.001", 1.0)
