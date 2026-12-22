"""Column names, feature sets and label names for CICFlowMeter-V3 CSVs (CIC-DDoS2019).

Feature sets are fixed lists, not computed from data, so a saved model always states exactly which
columns it expects.
"""

from __future__ import annotations

LABEL = "Label"
BENIGN = "BENIGN"
TIMESTAMP = "Timestamp"
PROTOCOL = "Protocol"

# Columns that identify hosts, ports, time or direction rather than describe a flow's behaviour.
# In CIC-DDoS2019 every attack flow runs between 172.16.0.5 and 192.168.50.1, so any of these lets a
# model recognise the lab instead of the attack.
IDENTIFIERS = (
    "Unnamed: 0", "Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port",
    PROTOCOL, TIMESTAMP, "SimillarHTTP", "Inbound",
)
# TCP window sizes chosen by the lab machines' operating systems; -1 for every non-TCP flow.
HOST_STACK = ("Init_Win_bytes_forward", "Init_Win_bytes_backward")
# Header-length columns as written by CICFlowMeter-V3. A UDP header is always 8 bytes, yet in 92.6% of
# sampled day-1 UDP flows these columns are not 8 bytes per packet, and in 8,650 flows they hold the
# address 192.168.50.1 read as a signed 32-bit integer (-1062718975). "Fwd Header Length.1" is a copy.
CORRUPT_IN_CICFLOWMETER_V3 = ("Fwd Header Length", "Bwd Header Length", "Fwd Header Length.1",
                              "min_seg_size_forward")
# Always zero in the 277,302-flow day-1 sample (CICFlowMeter-V3 never fills them).
CONSTANT_IN_DAY1 = (
    "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags", "FIN Flag Count", "PSH Flag Count", "ECE Flag Count",
    "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate", "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
)

# Every remaining numeric flow statistic: sizes, counts, timing, rates and flags (59 columns).
BEHAVIOURAL = (
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
    "Total Length of Bwd Packets", "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max",
    "Flow IAT Min", "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags",
    "Fwd Packets/s", "Bwd Packets/s", "Min Packet Length",
    "Max Packet Length", "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "SYN Flag Count", "RST Flag Count", "ACK Flag Count", "URG Flag Count", "CWE Flag Count", "Down/Up Ratio",
    "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size", "Subflow Fwd Packets",
    "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes", "act_data_pkt_fwd", "Active Mean",
    "Active Std", "Active Max", "Active Min", "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
)

# The 23 features v1 trained on (legacy/v1/3_retrain.py), identifiers included.
V1_23 = (
    "Min Packet Length", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Packet Length Mean",
    "Average Packet Size", "Avg Fwd Segment Size", "Fwd Packet Length Max", "Total Length of Fwd Packets",
    "Inbound", "Max Packet Length", "Bwd Packets/s", "Destination Port", "Protocol", "Bwd Header Length",
    "Init_Win_bytes_forward", "Packet Length Std", "Source Port", "Total Backward Packets",
    "Packet Length Variance", "URG Flag Count", "SYN Flag Count", "ACK Flag Count", "Fwd Packets/s",
)

# Per-destination context features (context.py): computed across flows, from earlier flows only.
CONTEXT = ("ctx_flows_1s", "ctx_flows_10s", "ctx_src_ports_10s", "ctx_src_ips_10s", "ctx_syn_share_10s")

FEATURE_SETS: dict[str, tuple[str, ...]] = {
    "behavioural": BEHAVIOURAL,
    "behavioural+context": BEHAVIOURAL + CONTEXT,
    "behavioural+protocol": BEHAVIOURAL + (PROTOCOL,),
    "v1_23": V1_23,
}

# CIC-DDoS2019 names the same attack differently on its two days ("DrDoS_LDAP" vs "LDAP",
# "UDP-lag" vs "UDPLag"). attack_family() maps both to one name so results can be compared.
_FAMILIES = {
    "benign": BENIGN, "dns": "DNS", "ldap": "LDAP", "mssql": "MSSQL", "ntp": "NTP", "netbios": "NetBIOS",
    "snmp": "SNMP", "ssdp": "SSDP", "udp": "UDP", "syn": "SYN", "tftp": "TFTP", "udplag": "UDP-lag",
    "webddos": "WebDDoS", "portmap": "Portmap",
}


def attack_family(label: str) -> str:
    key = str(label).strip().lower().replace("drdos_", "").replace("-", "").replace("_", "")
    return _FAMILIES.get(key, str(label).strip())


def feature_columns(feature_set: str | tuple[str, ...] | list[str]) -> list[str]:
    if isinstance(feature_set, str):
        try:
            return list(FEATURE_SETS[feature_set])
        except KeyError:
            raise KeyError(f"unknown feature set {feature_set!r}; known: {sorted(FEATURE_SETS)}") from None
    return list(feature_set)
