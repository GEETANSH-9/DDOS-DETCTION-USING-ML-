"""Incident dashboard: a Streamlit page over the JSON-lines events written by `replay` and `sniff`.

Start it with `ddos-detect dashboard --events EVENTS.jsonl` (needs `pip install -e ".[dashboard]"`).

The data functions (load_events, incidents_table, flagged_over_time, summarise) don't depend on Streamlit
and are tested on their own. The page only draws what they return. It re-reads the file on every refresh,
so it can follow a running `sniff`. Each incident appears once, however often the page refreshes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

INCIDENT_COLUMNS = ["destination", "status", "opened", "last_flagged", "duration_s", "flagged_flows", "sources",
                    "max_score", "peak_packets_per_s"]


def load_events(path: str | Path) -> list[dict]:
    """Read events, one JSON object per line. A partly written last line (a running sniff) is skipped."""
    events = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def _ts(us) -> pd.Timestamp:
    return pd.to_datetime(int(us), unit="us", utc=True)


def incidents_table(events: list[dict]) -> pd.DataFrame:
    """One row per incident, keyed by destination and opening time. The closing record (if any) wins."""
    rows: dict[tuple, dict] = {}
    for e in events:
        if e.get("event") not in ("opened", "closed"):
            continue
        key = (e["destination"], e["opened_us"])
        rows[key] = {
            "destination": e["destination"],
            "status": "closed" if e["event"] == "closed" else "open",
            "opened": _ts(e["opened_us"]),
            "last_flagged": _ts(e["last_flagged_us"]),
            "duration_s": (e["last_flagged_us"] - e["opened_us"]) / 1e6,
            "flagged_flows": e["flagged_flows"],
            "sources": e["sources"],
            "max_score": e["max_score"],
            "peak_packets_per_s": e["peak_packets_per_s"],
        }
    df = pd.DataFrame(list(rows.values()), columns=INCIDENT_COLUMNS)
    return df.sort_values("opened", ignore_index=True)


def flagged_over_time(events: list[dict], freq: str = "1s") -> pd.DataFrame:
    """Flagged flows per destination per time bin: rows are bins, columns are destinations."""
    recs = [(_ts(e["ts_us"]), dst, n) for e in events if e.get("event") == "flagged"
            for dst, n in e["counts"].items()]
    if not recs:
        return pd.DataFrame()
    df = pd.DataFrame(recs, columns=["time", "destination", "flows"])
    df["time"] = df["time"].dt.floor(freq)
    return df.pivot_table(index="time", columns="destination", values="flows", aggfunc="sum", fill_value=0)


def summarise(events: list[dict]) -> dict:
    inc = incidents_table(events)
    flagged = sum(n for e in events if e.get("event") == "flagged" for n in e["counts"].values())
    dests = {d for e in events if e.get("event") == "flagged" for d in e["counts"]}
    return {
        "incidents": len(inc),
        "open": int((inc["status"] == "open").sum()),
        "closed": int((inc["status"] == "closed").sum()),
        "flagged_flows": int(flagged),
        "destinations_flagged": len(dests),
    }


def render(events_path: str | Path) -> None:  # pragma: no cover - drawn by Streamlit, data functions tested
    import streamlit as st

    st.set_page_config(page_title="DDoS incidents", layout="wide")
    st.title("DDoS incidents")
    st.caption(f"Events from `{events_path}`")
    if not Path(events_path).exists():
        st.warning("The events file doesn't exist yet. Start `ddos-detect replay` or `ddos-detect sniff` with --out.")
        return
    events = load_events(events_path)
    s = summarise(events)
    cols = st.columns(5)
    for col, (label, key) in zip(cols, [("Incidents", "incidents"), ("Open", "open"), ("Closed", "closed"),
                                        ("Flagged flows", "flagged_flows"),
                                        ("Destinations flagged", "destinations_flagged")], strict=True):
        col.metric(label, f"{s[key]:,}")
    inc = incidents_table(events)
    st.subheader("Open incidents")
    st.dataframe(inc[inc["status"] == "open"], hide_index=True, use_container_width=True)
    st.subheader("Closed incidents")
    st.dataframe(inc[inc["status"] == "closed"], hide_index=True, use_container_width=True)
    st.subheader("Flagged flows per destination")
    series = flagged_over_time(events)
    if series.empty:
        st.info("No flagged flows yet.")
    else:
        top = series.sum().sort_values(ascending=False).index[:10]
        st.line_chart(series[list(top)])
        if len(series.columns) > 10:
            st.caption(f"Top 10 of {len(series.columns)} destinations by flagged flows.")
    if st.button("Refresh"):
        st.rerun()


def launch(events_path: str | Path, port: int = 8501, headless: bool = False) -> int:  # pragma: no cover
    """Start `streamlit run` on this file, passing the events path through."""
    import subprocess

    cmd = [sys.executable, "-m", "streamlit", "run", __file__, "--server.port", str(port)]
    if headless:
        cmd += ["--server.headless", "true"]
    cmd += ["--", "--events", str(events_path)]
    return subprocess.call(cmd)


if __name__ == "__main__":  # pragma: no cover - run by streamlit
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    render(ap.parse_args().events)
