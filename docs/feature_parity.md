# Feature parity with CICFlowMeter

A model is only as good live as the features it gets live. v1 trained on CIC-DDoS2019's CSVs but computed live
features its own way (whole-frame lengths, header means instead of sums, a 15-second window), so the live model
saw numbers it was never trained on. v2 computes live features with
[`ddos_detection.flowmeter`](../src/ddos_detection/flowmeter), a pure-Python re-implementation of the
CICFlowMeter version that produced the CSVs.

## How each rule was established

The rules come from CICFlowMeter's source as of June 2018 (commit `6833ccd` of
<https://github.com/ahlashkari/CICFlowMeter>; the next change to the flow code is from October 2019, after the
dataset was published). Where the source and the CSVs disagree, the CSVs win, because they are what the model
was trained on. Every rule below was checked on the 277,302-flow day-1 sample.

| Rule | Source | Check on the CIC-DDoS2019 CSVs |
| --- | --- | --- |
| Packet length = TCP/UDP payload bytes | `PacketReader` | Reflection flows show 1,472-byte payloads (1,500 MTU - 20 - 8) |
| First packet counted twice in Min/Max/Mean/Std/Variance Packet Length and Average Packet Size | `BasicFlow.firstPacket` | (n+1) x mean - total = Average Packet Size x n - total in 100% of flows |
| Standard deviations are sample (n - 1) | Commons Math `SummaryStatistics` | 2-packet flows: std = abs(a-b)/sqrt(2) in 100% of 2,764 flows |
| First packet is forward | contradicts the source* | `act_data_pkt_fwd` = Total Fwd Packets - 1 in 100% of 177,338 constant-size flows; most flows have 0 backward packets |
| Flags taken from the first packet only | `addPacket` skips `checkFlags` | every flag column has a maximum of 1 |
| Flag columns in Java `HashMap` order, CWR key spelled "CWE" | `dumpFlowBasedFeatures` | 100% of TCP flows start with SYN, ACK or RST; 99.98% of SYN-flood flows start with SYN; `Fwd PSH Flags` = column "RST Flag Count" in 100% of flows |
| `act_data_pkt_fwd` skips the first packet | `firstPacket` | as above |
| Down/Up Ratio is an integer division | `getDownUpRatio` | 100% of flows |
| Subflow columns equal the totals; bulk columns are 0 | `addPacket` skips the subflow and bulk updates | 100% of flows |
| Flow Bytes/s and Flow Packets/s divide by a zero duration; Fwd/Bwd Packets/s return 0 instead | `dumpFlowBasedFeatures`, `getfPktsPerSecond` | 8,520 zero-duration flows: infinite Flow Packets/s, Fwd Packets/s = 0 |
| Flow IAT over all gaps; Fwd/Bwd IAT start from the second packet in that direction | `addPacket` | Flow IAT Mean = duration/(n-1); Fwd IAT Total = duration when there is no backward packet; 100% |
| Idle periods are gaps over 5 s; the last active period is never recorded | `updateActiveIdleTime`; `endActiveIdleTime` is commented out | smallest non-zero Idle Min is 5,000,234 µs; every flow with idle time lasts over 5 s |
| A flow ends with the first FIN, or when a packet arrives more than 120 s after the flow started; flows with 1 packet are dropped | `FlowGenerator.addPacket` | no flow in the sample has fewer than 2 packets |
| ICMP packets and non-first IP fragments become protocol 0 with ports 0 | `PacketReader` | 1,635 protocol-0 flows, all with ports 0/0 |

\* The public 2018 code decides direction with `this.src == packet.getSrc()`, which compares two copies of the
address array and is never true, so it would count every first packet as backward. The CSVs show the first
packet as forward, so the tool that made them did not have that bug.

Not reproduced on purpose: the header-length columns, which CICFlowMeter-V3 corrupted for UDP (see the
[data card](data_card.md)). The extractor writes the real header sizes; the model does not use these columns.

## Verification

1. **Against CICFlowMeter's own Java code.** [`tools/cicflowmeter_reference/build.sh`](../tools/cicflowmeter_reference/build.sh)
   checks out CICFlowMeter at `6833ccd` and Apache Commons Math 3.6.1 from GitHub, applies the two changes the
   CSVs prove (first packet forward; "CWE" key), replaces only jnetpcap's IP formatter and the logger with
   stand-ins, and compiles. `compare.py` feeds the same decoded packets to the Java `FlowGenerator` and to ours
   and compares all 80 numeric output columns of every flow (and its Flow ID). On 14 real captures from tcpdump's test suite (TCP sessions,
   DNS, NTP, QUIC, OpenFlow, BGP; pcap and pcapng; Ethernet, Linux cooked and loopback link types), every flow
   matches in every column, both with CICFlowMeter's default timeouts (140 flows) and with 2 s / 0.2 s timeouts
   that exercise the timeout and idle paths (163 flows). A deliberately broken double count is caught in 30 of
   30 flows. The Java outputs are stored in `tests/fixtures/pcap/expected/`, so the test suite checks this
   without Java; CI also rebuilds the Java reference and re-runs the comparison.
2. **Against tcpdump's decoding.** Ports, TCP flags and payload lengths of 827 TCP packets and 201 UDP packets in
   7 captures match the expected outputs shipped with tcpdump's tests.
3. **Against the CSVs themselves.** `ddos-detect parity` extracts the flows of an original CIC-DDoS2019 PCAP,
   finds the clock offset by trying -12 h to +14 h in 15-minute steps, matches flows to the published CSV rows on
   Flow ID and start time (within 1 ms, one to one) and compares every column. Two files of day 01-12 were
   checked (SHA-256 in the dataset registry): `SAT-01-12-2018_0` (79 minutes of mostly benign traffic before the
   NTP attack) and `SAT-01-12-2018_050` (3 s inside the NTP attack). The CSV clock is the capture's UTC minus
   exactly 4 hours; no other offset matches more than one flow.

   | | `SAT-01-12-2018_0` | `SAT-01-12-2018_050` |
   | --- | ---: | ---: |
   | Packets / flows extracted | 267,138 / 15,959 | 404,062 / 6,323 |
   | CSV rows in the capture's time range | 15,884 | 6,327 |
   | Matched | 15,837 (99.7%) | 6,323 (99.9%) |
   | Lowest agreement over the 59 behavioural features | 99.85% | 99.98% |
   | TCP and UDP flows with any behavioural difference | 0 of 15,734 | 0 of 6,320 |
   | Protocol-0 flows with a behavioural difference | 23 of 103 | 1 of 3 |
   | Header-length columns (corrupt in the CSVs for UDP) | 68-69% | 5-100% |

   Every TCP and UDP flow matched agrees with the CSV on all 59 behavioural features. The differences are all in
   protocol-0 flows, which here are ICMP between the attacker (172.16.0.5) and the victim (192.168.50.1): echo
   requests and replies, each captured twice, and "destination unreachable" messages. The CSV makes an echo
   exchange a flow of its own (for example 4 packets over 160 µs), while our extractor adds an unreachable
   message 44 s later to the same flow and sometimes starts it from the other side. The rule CICFlowMeter used
   for these flows is not settled yet. The extractor is unchanged, and protocol-0 flows are 0.6% of the sample
   (1,635 flows). Unmatched CSV rows are mostly protocol 0 too (36 of 47 in the first file). Results:
   [`results/v2/parity/`](../results/v2/parity/). Each run takes 4-5 minutes, most of it streaming the 22 GB of
   CSVs.

## Known differences in live use

- `ddos-detect replay` and `sniff` also finish a flow after a few idle seconds (`--idle-emit`, default 5 s), so
  that attacks are scored within seconds instead of after CICFlowMeter's 120 s timeout. A flow that receives no
  further packets gets exactly the same features, only sooner; a flow that would have continued is split.
- CICFlowMeter stamps IPv6 packets in milliseconds instead of microseconds. CIC-DDoS2019's sample has no IPv6
  flows, and the extractor uses microseconds for both.
