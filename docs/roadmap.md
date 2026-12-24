# Roadmap

## Phase 1: honest evaluation and a retrained detector (done)

- [x] Audit v1 on all 11 day-1 files ([audit_v1.md](audit_v1.md)).
- [x] Python package, CLI, configs, tests on real data, CI.
- [x] Reproducible sample of all 11 files with every column; dataset registry with SHA-256.
- [x] Reproduced from the raw CSVs on a second machine (macOS, Python 3.12), versions locked in
      `requirements/lock-py312-macos.txt`; see "Reproducing" in the README.
- [x] Data-quality profile: corrupt header lengths, permuted flag columns, mislabelled UDP-lag, flows
      identical to benign ([data_card.md](data_card.md)).
- [x] Four evaluation protocols at a fixed false-alarm budget, three models, two baselines
      ([evaluation.md](evaluation.md)).
- [x] Detector trained on behavioural features, saved with versions, threshold and a self-check
      ([model_card.md](model_card.md)).

## Phase 2: the same features live (in progress)

- [x] Pure-Python CICFlowMeter-compatible extractor; every feature matches CICFlowMeter's Java code on 14 real
      captures, packet decoding matches tcpdump ([feature_parity.md](feature_parity.md)).
- [x] Live and replay pipeline with per-destination incidents instead of per-flow alerts.
- [x] **Parity on the dataset's own packets.** Two day 01-12 PCAP files against the CSV rows: 99.7-99.9% of
      flows matched, every TCP and UDP flow equal on all 59 features ([feature_parity.md](feature_parity.md)).
      Open: how CICFlowMeter grouped protocol-0 (ICMP) flows; 24 such flows differ.
- [ ] **False alarms on real traffic.** Record an hour or two of normal use on your own machine
      (`sudo tcpdump -i en0 -w normal.pcap`), run `ddos-detect replay normal.pcap --model models/hgb_behavioural_01-12`,
      and report flagged flows and incidents per hour.
- [x] Dashboard over incidents (replaces v1's Streamlit page that re-logged alerts on every refresh):
      `ddos-detect dashboard --events FILE`.

## Phase 3: what per-flow detection cannot do

- [x] **Features across flows.** New flows per second, SYN share, distinct source ports and IPs per destination,
      computed over the full CSVs and in the live pipeline ([evaluation.md](evaluation.md#per-destination-context-features)).
      In the lab they catch almost everything (later in the day: 43.3% -> 99.7%), but the lab makes rate features
      easy. Still to do: check them on real traffic and on a CIC PCAP replay before the shipped model uses them.
- [x] **Second day.** Day 03-11 registered, profiled and tested with `cross_day`
      ([evaluation.md](evaluation.md#second-day-trained-on-01-12-tested-on-03-11)): 99.4% of attack flows caught,
      Portmap 99.9% unseen, but 6.06% of benign flows flagged against 0.07% on the training day.
- [x] **Label check.** Re-run the evaluation with UDP-lag flows from 13:29 onwards treated as SYN, and report
      both ([evaluation.md](evaluation.md#udp-lag-label-check)): real UDP-lag is caught 99.4% unseen; the SYN
      flood unseen drops to 18.1%.
- [ ] **Other datasets.** CIC-IDS2017 / CSE-CIC-IDS2018 DDoS days, with the same extractor.

## Phase 4: presentation

- [x] Container image (`Dockerfile`; CI builds it and replays a fixture capture in it) and a demo
      ([demo.md](demo.md)): replay a CIC-DDoS2019 attack capture and open the incident dashboard.
- [ ] Screen recording of the demo and the dashboard screenshot (to be recorded by the author).
- [x] Two-page write-up of the findings ([writeup.md](writeup.md)); README updated with phases 2 and 3.
- [ ] Release v2.0.0 with the model folder and its checksums, after the presentation PR is merged.
