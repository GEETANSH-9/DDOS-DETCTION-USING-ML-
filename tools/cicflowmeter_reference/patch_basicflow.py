"""Apply to CICFlowMeter's 2018 BasicFlow.java the two behaviours the CIC-DDoS2019 CSVs prove their tool had.

1. The first packet of a flow is forward. The public code compares two copies of the source address
   with ==, which is never true, so it would count every first packet as backward; the CSVs show
   Total Backward Packets = 0 for most flows and act_data_pkt_fwd = Total Fwd Packets - 1.
2. The CWR flag's key is spelled "CWE" (as in the CSV header "CWE Flag Count"). Flag columns are written
   in Java HashMap order, which depends on the key names; only the "CWE" spelling gives an order in which
   every TCP flow's first packet has SYN, ACK or RST, and 99.98% of SYN-flood flows have SYN.
"""
import sys
from pathlib import Path

p = Path(sys.argv[1])
s = p.read_text()
n1 = s.count("if(this.src == packet.getSrc()){")
n2 = s.count('"CWR"')
assert n1 == 2 and n2 == 4, (n1, n2)
s = s.replace("if(this.src == packet.getSrc()){", "if(Arrays.equals(this.src, packet.getSrc())){")
s = s.replace('"CWR"', '"CWE"')
p.write_text(s)
print(f"patched {p}: {n1} direction checks, {n2} flag keys")
