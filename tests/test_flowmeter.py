"""The extractor against two independent references, on real captures from tcpdump's test suite:
tcpdump's own decoding of each packet, and CICFlowMeter's Java code for every flow feature."""

import csv
import math
import re
from pathlib import Path

import pandas as pd
import pytest

from ddos_detection.flowmeter import FlowGenerator, extract_flows, extract_to_csv, iter_packets, parse
from ddos_detection.flowmeter.flow import CIC2019_FLAG_COLUMNS
from ddos_detection.flowmeter.packet import ACK, RST, SYN
from ddos_detection.flowmeter.reference import compare_rows, java_time

PCAPS = Path(__file__).parent / "fixtures" / "pcap"
CAPTURES = sorted(p for p in PCAPS.iterdir() if p.suffix in (".pcap", ".pcapng"))
TIMEOUTS = {"default": (120_000_000, 5_000_000), "short": (2_000_000, 200_000)}


def _flows(path, flow_timeout_us, activity_timeout_us):
    gen = FlowGenerator(flow_timeout_us, activity_timeout_us)
    done = []
    for raw in iter_packets(path):
        p = parse(raw)
        if p is not None and (f := gen.add(p)) is not None:
            done.append(f)
    done.extend(gen.flush())
    rows = []
    for f in done:
        r = f.features()
        r["Timestamp"] = java_time(f.start)
        rows.append(r)
    return rows


@pytest.mark.parametrize("timeouts", sorted(TIMEOUTS))
@pytest.mark.parametrize("pcap", CAPTURES, ids=lambda p: p.name)
def test_every_feature_matches_cicflowmeter_java(pcap, timeouts):
    expected = PCAPS / "expected" / f"{pcap.name}.{timeouts}.java_flows.csv"
    java_rows = list(csv.reader(open(expected)))
    res = compare_rows(java_rows, _flows(pcap, *TIMEOUTS[timeouts]))
    assert res["java_flows"] > 0
    assert res["matched"] == res["java_flows"] == res["ours"], res
    assert res["columns_with_differences"] == {}, res


_TCPDUMP = {"resp_1.out": "resp_1_benchmark.pcap", "resp_3.out": "resp_3_malicious.pcap",
            "mptcp-v0.out": "mptcp-v0.pcap", "ssh.out": "ssh.pcap", "of13_ericsson.out": "of13_ericsson.pcapng",
            "pptp.out": "pptp.pcap", "tftp.out": "tftp.pcap"}
_FLAG = {"S": 0x02, "F": 0x01, "P": 0x08, "R": 0x04, "U": 0x20, "E": 0x40, "W": 0x80, ".": 0x10}


def test_packet_decoding_matches_tcpdump():
    tcp = udp = 0
    for out, pcap in _TCPDUMP.items():
        pk = [parse(r) for r in iter_packets(PCAPS / pcap)]
        for line in open(PCAPS / "expected" / out):
            m0 = re.match(r"^\s*(\d+)\s+\S+ \S+ (.*)$", line)
            if not m0 or m0.group(2).count(" IP ") or "IP" not in m0.group(2)[:4]:
                continue                                  # not a packet line, or a tunnelled packet
            p = pk[int(m0.group(1)) - 1]
            m = re.search(r"IP6? \S+\.(\d+) > \S+\.(\d+): Flags \[([^\]]*)\].*?length (\d+)", m0.group(2))
            if m:
                flags = sum(_FLAG[c] for c in m.group(3) if c in _FLAG)
                assert (p.proto, p.sport, p.dport, p.flags, p.payload) == (
                    6, int(m.group(1)), int(m.group(2)), flags, int(m.group(4))), line
                tcp += 1
                continue
            m = re.search(r"IP6? \S+\.(\d+) > \S+\.(\d+): .*?length (\d+)", m0.group(2))
            if m and p.proto == 17:
                assert (p.sport, p.dport, p.payload) == (int(m.group(1)), int(m.group(2)), int(m.group(3))), line
                udp += 1
    assert tcp >= 800 and udp >= 1


def test_flows_obey_the_rules_measured_on_cic_ddos2019():
    df = pd.DataFrame([r for p in CAPTURES for r in extract_flows(p)])
    n = df["Total Fwd Packets"] + df["Total Backward Packets"]
    tot = df["Total Length of Fwd Packets"] + df["Total Length of Bwd Packets"]
    first_a = (n + 1) * df["Packet Length Mean"] - tot          # first packet counted twice
    first_b = df["Average Packet Size"] * n - tot
    assert ((first_a - first_b).abs() < 1e-6).all()
    assert (df["Down/Up Ratio"] == (df["Total Backward Packets"] // df["Total Fwd Packets"])).all()
    assert (df["Subflow Fwd Packets"] == df["Total Fwd Packets"]).all()
    no_bwd = df["Total Backward Packets"] == 0
    assert (df.loc[no_bwd, "Fwd IAT Total"] == df.loc[no_bwd, "Flow Duration"]).all()
    assert (n >= 2).all()
    tcp = df[df["Protocol"] == 6]
    col = {bit: name for name, bit in CIC2019_FLAG_COLUMNS.items()}
    assert ((tcp[col[SYN]] + tcp[col[ACK]] + tcp[col[RST]]) > 0).all()
    assert (df["Fwd PSH Flags"] == df["RST Flag Count"]).all()      # PSH sits in the RST column


def test_zero_duration_rates_follow_java_division():
    rows = [r for p in CAPTURES for r in extract_flows(p) if r["Flow Duration"] == 0]
    for r in rows:
        assert math.isinf(r["Flow Packets/s"]) and r["Fwd Packets/s"] == 0.0


def test_extract_to_csv_reads_back_with_the_loader(tmp_path):
    from ddos_detection.features import feature_frame

    out = tmp_path / "flows.csv"
    n = extract_to_csv(PCAPS / "resp_1_benchmark.pcap", out)
    df = pd.read_csv(out)
    assert n == len(df) == 30
    X = feature_frame(df, "behavioural")
    assert X.shape == (30, 59)
