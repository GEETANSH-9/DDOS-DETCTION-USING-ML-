"""Detection on live traffic or a replayed capture: packets -> flows -> scores -> incidents.

v1 printed one alert line per flow on every refresh (one run logged a single flow 11,441 times). Here
flagged flows are grouped by destination into incidents: an incident opens when `min_flows` flagged flows
to one destination arrive within `window_s`, and closes after `quiet_s` without new flagged flows. Each
incident is reported once when it opens and once when it closes.

Between those, a compact `flagged` event is written at most once per second of traffic: the number of flagged
flows per destination since the previous one. The dashboard draws flagged flows over time from these.
"""

from __future__ import annotations

import json
from collections import defaultdict, deque
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field

import pandas as pd

from .context import LiveContext
from .flowmeter import FlowGenerator, iter_packets, parse
from .flowmeter.flow import ip_str
from .flowmeter.pcap import RawPacket
from .model_io import Detector
from .schema import CONTEXT


@dataclass
class Incident:
    destination: str
    opened_us: int
    last_flagged_us: int
    flagged_flows: int = 0
    sources: set = field(default_factory=set)
    max_score: float = 0.0
    peak_packets_per_s: int = 0

    def record(self, event: str) -> dict:
        d = asdict(self)
        d["sources"] = len(self.sources)
        d["event"] = event
        return d


class IncidentTracker:
    def __init__(self, min_flows: int = 20, window_s: float = 10.0, quiet_s: float = 30.0):
        self.min_flows, self.window, self.quiet = min_flows, int(window_s * 1e6), int(quiet_s * 1e6)
        self.recent: dict[str, deque] = defaultdict(deque)     # destination -> times of recent flagged flows
        self.open: dict[str, Incident] = {}
        self.pps: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))

    def count_packet(self, dst: str, ts_us: int) -> None:
        self.pps[dst][ts_us // 1_000_000] += 1

    def flagged(self, dst: str, src: str, ts_us: int, score: float) -> list[dict]:
        events = []
        inc = self.open.get(dst)
        if inc is None:
            q = self.recent[dst]
            q.append((ts_us, src, score))
            while q and ts_us - q[0][0] > self.window:
                q.popleft()
            if len(q) >= self.min_flows:
                inc = Incident(dst, q[0][0], ts_us)
                for _t, s, sc in q:
                    inc.flagged_flows += 1
                    inc.sources.add(s)
                    inc.max_score = max(inc.max_score, sc)
                self.open[dst] = inc
                q.clear()
                inc.peak_packets_per_s = max(self.pps[dst].values(), default=0)
                events.append(inc.record("opened"))
            return events
        inc.flagged_flows += 1
        inc.sources.add(src)
        inc.max_score = max(inc.max_score, score)
        inc.last_flagged_us = ts_us
        return events

    def close_quiet(self, now_us: int, force: bool = False) -> list[dict]:
        events = []
        for dst, inc in list(self.open.items()):
            if force or now_us - inc.last_flagged_us > self.quiet:
                inc.peak_packets_per_s = max(self.pps[dst].values(), default=0)
                events.append(inc.record("closed"))
                del self.open[dst]
        horizon = now_us // 1_000_000 - 300                    # keep five minutes of packet counts
        for dst in list(self.pps):
            for sec in [s for s in self.pps[dst] if s < horizon]:
                del self.pps[dst][sec]
            if not self.pps[dst]:
                del self.pps[dst]
        return events


class LiveDetector:
    """Feed packets in time order; finished flows are scored in batches and turned into incidents."""

    def __init__(self, detector: Detector, tracker: IncidentTracker | None = None, idle_emit_s: float = 5.0,
                 flow_timeout_s: float = 120.0, activity_timeout_s: float = 5.0, batch: int = 512,
                 on_event: Callable[[dict], None] | None = None, context: bool | None = None,
                 on_flow: Callable[[dict], None] | None = None):
        """context: compute the per-destination context features for every finished flow (context.py). By
        default only when the detector uses them. on_flow: called with each finished flow's row, context
        included, before it is scored."""
        self.det = detector
        if context is None:
            context = bool(set(CONTEXT) & set(detector.features))
        self.context = LiveContext() if context else None
        self.on_flow = on_flow
        self.tracker = tracker or IncidentTracker()
        self.gen = FlowGenerator(int(flow_timeout_s * 1e6), int(activity_timeout_s * 1e6))
        self.idle_emit = int(idle_emit_s * 1e6)
        self.batch = batch
        self.pending: list[dict] = []
        self.on_event = on_event or (lambda e: None)
        self.stats = {"packets": 0, "flows_scored": 0, "flows_flagged": 0, "incidents": 0}
        self._last_sweep = None
        self._flagged_since: dict[str, int] = defaultdict(int)
        self._last_ts = 0

    def _emit(self, events: Iterable[dict]) -> None:
        for e in events:
            if e["event"] == "opened":
                self.stats["incidents"] += 1
            self.on_event(e)

    def _score_pending(self) -> None:
        if not self.pending:
            return
        frame = pd.DataFrame(self.pending)
        scored = self.det.score_frame(frame)
        self.stats["flows_scored"] += len(frame)
        for row, (_, s) in zip(self.pending, scored.iterrows(), strict=True):
            if s["alert"]:
                self.stats["flows_flagged"] += 1
                self._flagged_since[row["Destination IP"]] += 1
                self._emit(self.tracker.flagged(row["Destination IP"], row["Source IP"], row["_end_us"],
                                                float(s["attack_score"])))
        self.pending.clear()

    def _emit_flagged_counts(self, ts_us: int) -> None:
        if self._flagged_since:
            self.on_event({"event": "flagged", "ts_us": ts_us, "counts": dict(self._flagged_since)})
            self._flagged_since.clear()

    def _queue(self, flow) -> None:
        row = flow.features()
        if self.context is not None:
            row.update(self.context.observe_row(row))
        if self.on_flow is not None:
            self.on_flow(row)
        row["_end_us"] = flow.last
        self.pending.append(row)
        if len(self.pending) >= self.batch:
            self._score_pending()

    def process(self, raw: RawPacket) -> None:
        p = parse(raw)
        if p is None:
            return
        self.stats["packets"] += 1
        self._last_ts = p.ts
        self.tracker.count_packet(ip_str(p.dst), p.ts)
        done = self.gen.add(p)
        if done is not None:
            self._queue(done)
        if self._last_sweep is None or p.ts - self._last_sweep >= 1_000_000:     # once per second of traffic
            self._last_sweep = p.ts
            for f in self.gen.expire_idle(p.ts, self.idle_emit) + self.gen.expire(p.ts):
                self._queue(f)
            self._score_pending()
            self._emit_flagged_counts(p.ts)
            self._emit(self.tracker.close_quiet(p.ts))

    def finish(self) -> dict:
        for f in self.gen.flush():
            self._queue(f)
        self._score_pending()
        self._emit_flagged_counts(self._last_ts)
        self._emit(self.tracker.close_quiet(0, force=True))
        return dict(self.stats)


def replay(pcap, detector: Detector, out_jsonl=None, **kwargs) -> dict:
    """Run a capture file through the live pipeline as fast as possible, using capture time as the clock."""
    fh = open(out_jsonl, "w") if out_jsonl else None
    events = []

    def sink(e):
        events.append(e)
        if fh:
            fh.write(json.dumps(e) + "\n")

    live = LiveDetector(detector, on_event=sink, **kwargs)
    for raw in iter_packets(pcap):
        live.process(raw)
    stats = live.finish()
    if fh:
        fh.close()
    return {**stats, "events": events}


def sniff(interface: str, detector: Detector, out_jsonl=None, **kwargs) -> None:  # pragma: no cover
    """Capture from a network interface with scapy (pip install scapy; needs root). Untested in CI: the
    replay path above exercises everything except this packet source."""
    from scapy.all import raw as scapy_raw
    from scapy.all import sniff as scapy_sniff

    fh = open(out_jsonl, "a") if out_jsonl else None

    def sink(e):
        print(json.dumps(e), flush=True)
        if fh:
            fh.write(json.dumps(e) + "\n")
            fh.flush()

    live = LiveDetector(detector, on_event=sink, **kwargs)
    try:
        scapy_sniff(iface=interface, store=False,
                    prn=lambda pkt: live.process(RawPacket(int(float(pkt.time) * 1e6), 1, scapy_raw(pkt))))
    finally:
        live.finish()
        if fh:
            fh.close()
