"""Dashboard data functions, on events from replaying real fixture captures."""

from pathlib import Path

import pytest

from ddos_detection import dashboard, live, model_io, train

PCAPS = Path(__file__).parent / "fixtures" / "pcap"


@pytest.fixture(scope="module")
def events_file(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("dash")
    train.train_detector(Path(__file__).parent / "fixtures" / "day1", tmp / "m", model="logreg", importance=False)
    det = model_io.load_detector(tmp / "m")
    # min_flows=1 so that the few flows these small captures flag open real incidents
    tracker = live.IncidentTracker(min_flows=1, window_s=10, quiet_s=30)
    out = tmp / "events.jsonl"
    res = live.replay(PCAPS / "bgp-4byte-asn.pcap", det, out_jsonl=out, tracker=tracker, idle_emit_s=1.0)
    return out, res


def test_load_events_reads_every_line(events_file):
    out, res = events_file
    assert dashboard.load_events(out) == res["events"]


def test_load_events_skips_a_partly_written_last_line(events_file, tmp_path):
    out, res = events_file
    partial = tmp_path / "partial.jsonl"
    partial.write_text(out.read_text() + '{"event": "open')       # hand-made: a sniff still writing
    assert dashboard.load_events(partial) == res["events"]


def test_incidents_table_has_one_row_per_incident(events_file):
    out, res = events_file
    events = dashboard.load_events(out)
    inc = dashboard.incidents_table(events)
    assert len(inc) == res["incidents"] > 0
    assert set(inc["status"]) == {"closed"}                           # replay closes everything at the end
    assert (inc["duration_s"] >= 0).all()
    assert list(inc.columns) == dashboard.INCIDENT_COLUMNS


def test_open_incident_shows_as_open_until_closed(events_file):
    out, _ = events_file
    events = dashboard.load_events(out)
    first_close = next(i for i, e in enumerate(events) if e["event"] == "closed")
    inc = dashboard.incidents_table(events[:first_close])
    assert (inc["status"] == "open").all() and len(inc) > 0


def test_flagged_over_time_and_summary_agree_with_replay(events_file):
    out, res = events_file
    events = dashboard.load_events(out)
    series = dashboard.flagged_over_time(events)
    assert int(series.to_numpy().sum()) == res["flows_flagged"] > 0
    s = dashboard.summarise(events)
    assert s["flagged_flows"] == res["flows_flagged"]
    assert s["incidents"] == res["incidents"] == s["open"] + s["closed"]
    assert s["destinations_flagged"] == len(series.columns)


def test_empty_events():
    assert dashboard.flagged_over_time([]).empty
    assert dashboard.summarise([]) == {"incidents": 0, "open": 0, "closed": 0, "flagged_flows": 0,
                                       "destinations_flagged": 0}



def _page(path):
    from ddos_detection.dashboard import render

    render(path)


def test_page_renders_without_errors(events_file, monkeypatch):
    pytest.importorskip("streamlit")
    import sys

    from streamlit.testing.v1 import AppTest

    # AppTest replaces __main__ with its script; restore it, or later multiprocessing (spawn) re-runs that script
    monkeypatch.setitem(sys.modules, "__main__", sys.modules["__main__"])

    out, res = events_file
    at = AppTest.from_function(_page, args=(str(out),), default_timeout=30).run()
    assert not at.exception
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Incidents"] == str(res["incidents"])
    assert metrics["Flagged flows"] == str(res["flows_flagged"])
