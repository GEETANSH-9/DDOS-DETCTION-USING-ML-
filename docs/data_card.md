# Data card: CIC-DDoS2019, day 01-12

## Source

- **Dataset:** CIC-DDoS2019, Canadian Institute for Cybersecurity, University of New Brunswick.
  Page: <https://www.unb.ca/cic/datasets/ddos-2019.html>. Download: <http://cicresearch.ca//CICDataset/CICDDoS2019/>.
- **Terms:** the dataset page allows redistribution and requires a citation of the dataset and paper:
  Iman Sharafaldin, Arash Habibi Lashkari, Saqib Hakak and Ali A. Ghorbani, "Developing Realistic Distributed
  Denial of Service (DDoS) Attack Dataset and Taxonomy", IEEE 53rd International Carnahan Conference on Security
  Technology, Chennai, India, 2019.
- **Folders are day-month:** `CSV-01-12` holds 1 December 2018 (its timestamps read `2018-12-01`), the paper's
  training day with 12 attack types. `CSV-03-11` holds 3 November 2018, the testing day with 7 attack types.
  This project has used 01-12 so far.
- **Files used:** all 11 CSVs of day 01-12, 22.3 GB, 50,063,112 flows, of which 56,863 are benign. Sizes,
  SHA-256 and per-label counts are in
  [`src/ddos_detection/data/cic_ddos2019.json`](../src/ddos_detection/data/cic_ddos2019.json); check a local
  copy with `ddos-detect verify-data <folder>`. UNB publishes no checksums, so these identify the copies used
  here, not an official release.

## Sample used for training and evaluation

`ddos-detect sample` reads every file in about 0.9 GB byte ranges and keeps:

- every benign flow (56,863), because benign traffic is the scarce class, and
- a uniform random sample of 20,000 flows per attack label (all 439 for WebDDoS), with exact counts of
  everything it skipped.

That makes 277,302 flows with all 88 columns. The random choices depend only on file name, file size and K, so
the sample is reproducible. It contains exactly the same flows as the sample used in the v1 audit: all
277,302 rows were compared on the audit's columns, with no mismatches.

Because each attack label contributes 20,000 flows regardless of its size (TFTP has 20,082,580 flows, WebDDoS
439), "share of attack flows caught" in this project weights every attack type equally. Per-type rates are
reported alongside it.

## What is in the data

| Label | Flows in the 11 files | In the sample | Protocol in sample |
| --- | ---: | ---: | --- |
| BENIGN | 56,863 | 56,863 | 59.5% TCP, 37.6% UDP, 2.9% other |
| TFTP | 20,082,580 | 20,000 | 99.1% UDP |
| DrDoS_SNMP | 5,159,870 | 20,000 | UDP |
| DrDoS_DNS | 5,071,011 | 20,000 | UDP |
| DrDoS_MSSQL | 4,522,492 | 20,000 | UDP |
| DrDoS_NetBIOS | 4,093,279 | 20,000 | UDP |
| DrDoS_UDP | 3,134,645 | 20,000 | UDP |
| DrDoS_SSDP | 2,610,611 | 20,000 | UDP |
| DrDoS_LDAP | 2,179,930 | 20,000 | UDP |
| Syn | 1,582,289 | 20,000 | TCP |
| DrDoS_NTP | 1,202,642 | 20,000 | 99.7% UDP |
| UDP-lag | 366,461 | 20,000 | 86.7% TCP |
| WebDDoS | 439 | 439 | TCP |

Every attack flow in the sample runs between 172.16.0.5 and 192.168.50.1. Benign traffic comes from lab PCs
(mostly 192.168.50.6 to .8) to DNS resolvers and web servers. Any feature that identifies hosts, ports or
direction therefore identifies the lab, not the attack, which is why the `behavioural` feature set drops them.

## Problems found in the CSVs

Each finding below is computed on the 277,302-flow sample by `ddos-detect profile`
([`results/v2/data_profile_01-12.json`](../results/v2/data_profile_01-12.json)) or by the checks in
[feature_parity.md](feature_parity.md).

1. **Header-length columns are corrupt for UDP.** A UDP header is always 8 bytes, yet in 92.6% of the 203,791
   sampled UDP flows `Fwd Header Length` is not 8 bytes per packet. In 8,650 flows the header columns hold
   -1,062,718,975 or a multiple of it, which is the address 192.168.50.1 read as a signed 32-bit number. Most of
   those flows (8,369) are attacks, so the corruption is correlated with the label. `Fwd Header Length`,
   `Bwd Header Length`, `Fwd Header Length.1` and `min_seg_size_forward` are excluded from the model.
2. **The eight flag-count columns are permuted and count only the first packet.** Every flag column has a
   maximum of 1. Read with their header names, the columns say that no TCP flow ever starts with SYN, including
   the SYN flood. CICFlowMeter writes these counts in the iteration order of a Java `HashMap`; with the CWR key
   spelled "CWE", as in the header's "CWE Flag Count", Java 21 iterates CWE, RST, PSH, ECE, SYN, ACK, FIN, URG.
   Under that mapping, the column named `ACK Flag Count` holds SYN, every TCP flow's first packet has SYN, ACK
   or RST (100.0%), 99.98% of SYN-flood flows start with SYN, and URG, CWR and ECE are never set. Under the
   public code's "CWR" spelling only 66% of TCP flows would have any of SYN, ACK or RST. `Fwd PSH Flags` equals
   the column named `RST Flag Count` in 100% of flows, as this mapping predicts.
3. **The first packet's payload is counted twice** in `Min/Max Packet Length`, `Packet Length Mean/Std/Variance`
   and `Average Packet Size`: (n + 1) x mean - total equals Average Packet Size x n - total in 100% of flows.
4. **Smaller quirks, all in 100% of flows:** `act_data_pkt_fwd` skips the first packet; `Down/Up Ratio` is an
   integer division; the subflow columns equal the totals; the bulk columns and `Bwd PSH`, `Fwd URG`, `Bwd URG`
   and three flag columns are always 0; no flow has fewer than 2 packets.
5. **Zero-length flows.** 8,520 flows (3.1%) last 0 microseconds, so `Flow Packets/s` is infinite and
   `Flow Bytes/s` is infinite (3,833) or 0/0 (4,687). The loader turns these into missing values.
6. **Labels do not follow the published attack times for two attacks.** Each label covers a stretch of time that
   ends where the next label starts. For most labels 88-100% of flows fall inside the published attack window,
   but only 0.3% of flows labelled DNS (published 10:52-11:05; 99.7% are between 11:06 and 11:17) and 1.2% of
   flows labelled UDP-lag (published 13:11-13:15) do. WebDDoS: 49.7%.
7. **Most "UDP-lag" flows are very likely the start of the SYN flood.** 86.6% of flows labelled UDP-lag carry
   timestamps from 13:29:00 on, inside the published SYN window (13:29-13:34), while the `Syn` label only starts
   at 13:30:30.7. All of those flows are TCP, 99.98% start with a SYN packet, all go from 172.16.0.5 to
   192.168.50.1, and 78.0% have exactly the same 59 behavioural feature values as a flow labelled `Syn`. The
   remaining 13.4% (before 13:29) are 99.4% UDP, as a UDP-lag attack should be. Results reported for "UDP-lag"
   are therefore mostly results on SYN-flood traffic. The evaluation option `relabel_udplag_as_syn_from` relabels
   them; with it, the remaining UDP-lag flows are caught 99.4% of the time unseen, and the SYN flood 18.1%
   ([evaluation.md](evaluation.md#udp-lag-label-check)).
8. **Many flows are exact duplicates** in the 59 behavioural features: 99.1% of NetBIOS, 99.0% of LDAP and
   94.2% of DNS flows repeat an earlier flow of the same label, against 21.4% of benign flows. A random split
   therefore puts copies of training flows in the test set (65.0% of test flows with behavioural features).
9. **Some attacks are indistinguishable from benign traffic flow by flow.** 74.5% of SYN-flood flows, 57.1% of
   UDP-lag flows and 31.7% of WebDDoS flows have exactly the same 59 behavioural feature values as at least one
   benign flow. For the other attack types it is under 1%. No per-flow classifier can separate these flows from
   their benign twins; catching them needs context across flows, such as the number of new flows per second to
   one destination (roadmap, phase 3).
10. **Every attack has one source and one victim.** For every attack type except WebDDoS, 99.8-100% of sampled
    flows go from 172.16.0.5 to 192.168.50.1. The victim had received a median of 24,335 (NTP) to 224,607 (TFTP)
    flows in the 10 s before each attack flow, against 4 for the median benign flow's destination. WebDDoS is
    small and slow: 66.7% of its flows use that pair, with a median of 11 flows in the previous 10 s
    ([context_profile.csv](../results/v2/context/context_profile.csv)). Rate features towards a destination
    therefore separate attacks almost perfectly in this lab, and source-diversity features carry no information.
    Neither holds on a real network.

11. **Day 03-11 repeats some problems but not others** ([data_profile_03-11.json](../results/v2/data_profile_03-11.json)):
    - the flag columns are in the same order (100% of TCP flows start with SYN, ACK or RST; 99.96% of SYN-flood
      flows start with SYN);
    - UDP header lengths are corrupt again (79.5% of UDP flows don't have 8 header bytes per packet), but no
      header column holds 192.168.50.1 as an integer;
    - Portmap's labels don't match its published window (09:43-09:51): its flows run from 09:19 to 10:01, so only
      0.5% fall inside. MSSQL has 84.7% inside and UDP-lag 83.0%; the rest have 99.5-100%;
    - some files hold flows of other labels: `LDAP.csv` has 202,919 NetBIOS flows, `UDPLag.csv` has 606,749 Syn
      and 112,475 UDP flows but only 1,873 UDP-lag flows (registry, `src/ddos_detection/data/cic_ddos2019.json`);
    - no attack flow is identical to a benign flow in the 59 behavioural features (day 01-12: 74.5% of SYN-flood
      flows).

![Attack flows identical to at least one benign flow](../results/v2/fig_identical_to_benign.png)
