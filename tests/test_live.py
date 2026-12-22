from pathlib import Path

import pytest

from ddos_detection import live, model_io, train
from ddos_detection.flowmeter import extract_flows, iter_packets, parse

PCAPS = Path(__file__).parent / "fixtures" / "pcap"


def test_incident_opens_once_and_closes_after_quiet():
    t = live.IncidentTracker(min_flows=3, window_s=10, quiet_s=30)
    events = []
    for i in range(5):                                   # five flagged flows, one second apart
        events += t.flagged("10.0.0.1", f"10.0.0.{i + 2}", i * 1_000_000, 0.9)
    assert [e["event"] for e in events] == ["opened"]
    assert events[0]["flagged_flows"] == 3 and events[0]["sources"] == 3
    assert t.close_quiet(20_000_000) == []               # 16 s after the last one: still open
    closed = t.close_quiet(40_000_000)
    assert [e["event"] for e in closed] == ["closed"] and closed[0]["flagged_flows"] == 5


def test_flagged_flows_spread_out_in_time_do_not_open_an_incident():
    t = live.IncidentTracker(min_flows=3, window_s=10, quiet_s=30)
    events = []
    for i in range(6):                                   # one flagged flow every 20 s
        events += t.flagged("10.0.0.1", "10.0.0.9", i * 20_000_000, 0.9)
    assert events == []


@pytest.fixture(scope="module")
def detector(tmp_path_factory):
    out = tmp_path_factory.mktemp("det")
    fixture_dir = Path(__file__).parent / "fixtures" / "day1"
    train.train_detector(fixture_dir, out, model="logreg", importance=False)
    return model_io.load_detector(out)


@pytest.mark.parametrize("name", ["resp_1_benchmark.pcap", "of13_ericsson.pcapng", "tftp.pcap"])
def test_replay_scores_every_flow_the_extractor_produces(detector, name, tmp_path):
    pcap = PCAPS / name
    res = live.replay(pcap, detector, out_jsonl=tmp_path / "events.jsonl", idle_emit_s=1e9)
    ip_packets = sum(1 for r in iter_packets(pcap) if parse(r) is not None)
    assert res["packets"] == ip_packets
    assert res["flows_scored"] == len(list(extract_flows(pcap)))
    assert (tmp_path / "events.jsonl").exists()


def test_idle_emission_scores_flows_earlier_without_losing_packets(detector):
    pcap = PCAPS / "resp_1_benchmark.pcap"
    late = live.replay(pcap, detector, idle_emit_s=1e9)
    early = live.replay(pcap, detector, idle_emit_s=0.001)
    assert early["packets"] == late["packets"]
    assert early["flows_scored"] >= late["flows_scored"]


def test_cli_extract_and_replay(tmp_path, detector):
    from ddos_detection import model_io as mio
    from ddos_detection.cli import main

    mio.save_detector(detector, tmp_path / "m")
    pcap = PCAPS / "resp_1_benchmark.pcap"
    assert main(["extract", str(pcap), "--out", str(tmp_path / "flows.csv")]) == 0
    assert main(["replay", str(pcap), "--model", str(tmp_path / "m"), "--out", str(tmp_path / "ev.jsonl")]) == 0
    assert main(["score", "--model", str(tmp_path / "m"), str(tmp_path / "flows.csv"),
                 "--out", str(tmp_path / "scored.csv")]) == 0


def test_flagged_events_count_every_flagged_flow(detector):
    res = live.replay(PCAPS / "bgp-4byte-asn.pcap", detector, idle_emit_s=1.0)
    flagged = [e for e in res["events"] if e["event"] == "flagged"]
    assert sum(sum(e["counts"].values()) for e in flagged) == res["flows_flagged"]
    times = [e["ts_us"] for e in flagged]
    assert times == sorted(times)
