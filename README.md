# DDoS detection on network flows

[![ci](https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/actions/workflows/ci.yml/badge.svg)](https://github.com/GEETANSH-9/DDOS-DETCTION-USING-ML-/actions/workflows/ci.yml)

Flow-based DDoS detection trained and tested on the CIC-DDoS2019 dataset, with an evaluation that does not
flatter the model, a feature extractor that computes live features exactly as the dataset's tool did, and a live
pipeline that reports incidents instead of floods of alerts.

v1 of this project reported 99.9% accuracy. An audit on the full dataset showed that the number came from features
that identify the lab's machines, and that v1 missed every SYN-flood flow ([audit](docs/audit_v1.md)). v2 is the
rebuild.

```mermaid
flowchart LR
    subgraph live [Live or replay]
        P[pcap file or network interface] --> D[packet decoder]
        D --> F[CICFlowMeter-compatible flows]
        F --> X[per-destination context, last 1 s and 10 s]
        X --> M[detector: gradient boosting]
        F --> M
        M --> I[incidents per destination] --> B[dashboard]
    end
    subgraph offline [Offline]
        C[CIC-DDoS2019 CSVs, 2 days] --> S[sampler] --> E[evaluation protocols] --> M
        C --> K[context index of every flow] --> E
        C -. parity check .- F
    end
```

## Results

Day 01-12 of CIC-DDoS2019 (50 million flows; a 277,302-flow sample keeps every benign flow and 20,000 flows per
attack type). Every number is at a fixed budget of 0.1% false alarms on validation benign traffic.

| Evaluation | Attack flows caught | Worst attack type | Benign flows flagged |
| --- | ---: | --- | --- |
| Random split (v1's method) | 90.1% | SYN 39.5% | 4 of 11,373 |
| Attack type never seen in training | 89.6% | WebDDoS 4.6% | at most 1 of 17,059 per fold |
| Trained on the morning, tested on the afternoon | 43.3% | SYN 9.8% | 25 of 29,344 |

- Reflection and UDP floods are caught at 97-100% even when their type was never in training.
- SYN floods, UDP-lag and WebDDoS are not detectable flow by flow: 74.5% of SYN-flood flows have exactly the
  same features as a benign flow. That is a property of the data, not a tuning problem, and it is why the next
  phase adds features across flows.
- With v1's features both tree models catch 100% of attack flows of every type, seen or unseen, because ports,
  direction and window sizes recognise the attacker's machine. The same features make v1's random forest flag
  up to 464 of 17,059 later benign flows.

![Attack flows flagged per attack type](results/v2/fig_recall_random_vs_unseen.png)

Details: [evaluation](docs/evaluation.md), [model card](docs/model_card.md).

### Features across flows, a second day, and the dataset's own captures

| Check | Result | Source |
| --- | --- | --- |
| Five context features per flow (flows to its destination in the last 1 s and 10 s) | attacks caught: random split 90.1% → 99.98%, unseen type 89.6% → 99.97%, later in the day 43.3% → 99.7%; benign flagged later in the day 25 → 13 of 29,344, but up to 20 of 17,059 per unseen fold (was 1) | [evaluation](docs/evaluation.md#per-destination-context-features) |
| Trained on day 01-12, tested on day 03-11 (hgb, behavioural) | 99.4% of attack flows caught, Portmap (never in training) 99.9%; 3,451 of 56,965 benign flows flagged (6.06%), against 0.07% on day 01-12 validation | [evaluation](docs/evaluation.md#second-day-trained-on-01-12-tested-on-03-11) |
| The same, with context features | 99.9% caught, 360 benign flagged (0.63%) | same |
| UDP-lag flows from 13:29 relabelled as SYN | real UDP-lag caught 99.4% when unseen; an unseen SYN flood 18.1%, not 38.7% | [evaluation](docs/evaluation.md#udp-lag-label-check) |
| Extractor vs the published CSVs, on two CIC-DDoS2019 PCAP files | 99.7% and 99.9% of CSV rows matched; 0 of 22,054 matched TCP and UDP flows differ in any of the 59 behavioural features; 24 ICMP (protocol 0) flows do | [feature parity](docs/feature_parity.md#verification) |

The context features make SYN floods, UDP-lag and most WebDDoS separable, but the lab makes rate features easy:
every attack hits one victim at tens of thousands of flows per 10 s. Day 03-11 shows that attacks transfer
between days and the false-alarm threshold does not.

## What was found in the dataset

- The header-length columns are corrupt for UDP flows; 8,650 sampled flows contain the address 192.168.50.1
  read as a 32-bit number.
- The eight TCP flag columns are permuted (Java `HashMap` order) and count only a flow's first packet: the
  column named "ACK Flag Count" holds the SYN flag.
- Most flows labelled UDP-lag are TCP flows that start with SYN, at the time of the SYN flood; they are very
  likely mislabelled.
- 65% of random-split test flows have an exact copy in the training set (in the 59 behavioural features).
- Almost every attack flow goes from 172.16.0.5 to 192.168.50.1.
- Day 03-11: the flag order holds and UDP header lengths are corrupt again; Portmap's flows lie outside its
  published time window; no attack flow is identical to a benign flow.

Each finding, with the check behind it: [data card](docs/data_card.md).

## v1 and v2

| | v1 | v2 |
| --- | --- | --- |
| Training data | 4 of 11 files, 4,680 rows after filtering | all 11 files, 277,302 flows |
| Features | 23, including ports, direction and window size | 59 behavioural; identifiers and corrupt columns removed |
| Evaluation | random split, accuracy | 5 protocols (4 run so far), per-attack rates with intervals, false alarms per protocol |
| Live features | computed differently from training | CICFlowMeter-compatible, checked against its Java code |
| Alerts | one line per flow, re-logged on every refresh | one record per incident and destination |
| Saved model | pickle that silently changed scores in newer scikit-learn | versions, threshold and a self-check stored with it |
| Tests | none | 110 tests on real flows and real captures, CI, Docker image |

## Quick start

```bash
pip install -e ".[dev]"
pytest

# score flows from a capture file
ddos-detect extract capture.pcap --out flows.csv
ddos-detect score --model models/hgb_behavioural_01-12 flows.csv --out scored.csv
ddos-detect replay capture.pcap --model models/hgb_behavioural_01-12 --out incidents.jsonl

# reproduce the evaluation (needs the day 01-12 CSVs from UNB, about 22 GB)
ddos-detect verify-data <CSV-01-12 folder>
make sample DATA=<CSV-01-12 folder>
make evaluate report train
```

With Docker, the image holds the package and the saved model:

```bash
docker build -t ddos-detect .
docker run --rm -v "$PWD/captures:/pcap:ro" ddos-detect replay /pcap/capture.pcap --model /app/models/hgb_behavioural_01-12
```

`ddos-detect sniff en0 --model ...` captures live traffic (needs `pip install scapy` and root).

The incident dashboard reads the events that `replay` and `sniff` write. It shows open and closed incidents, flagged
flows per destination over time, and counters. It replaces v1's Streamlit page:

```bash
pip install -e ".[dashboard]"
ddos-detect dashboard --events incidents.jsonl     # http://localhost:8501
```

[docs/demo.md](docs/demo.md) walks through it on a real attack capture.

## Reproducing

The published results were re-run from the raw CSVs on a second machine: macOS 27.2 (Apple silicon, 8 GB),
Python 3.12.11, with the versions in [requirements/lock-py312-macos.txt](requirements/lock-py312-macos.txt).

| Step | Command | Time on this Mac | Outcome |
| --- | --- | ---: | --- |
| Check the raw data | `ddos-detect verify-data data/01-12 --day 01-12` | 42 s | all 11 files match the registered sizes and SHA-256 |
| Rebuild the sample | `ddos-detect sample run data/01-12 work/segments --day 01-12 --k 20000 --budget 1e9 --parallel 4`, then `ddos-detect sample merge data/01-12 work/segments work/01-12-samples-rebuilt --day 01-12 --k 20000` | 1 min 32 s | every `*.sample.csv` byte-identical to the published sample (SHA-256 in the model card) |
| Re-run the evaluation | `ddos-detect evaluate --data data/01-12-samples --config configs/evaluation.toml --out work/eval-mac` (output copied to `results/v2/reproduce_macos/evaluation`) | 11 min 26 s | 132 of 145 rows give identical attack recall, 144 of 145 identical benign false alarms; one row differs by more than 0.5 points ([comparison](results/v2/reproduce_macos/comparison.md)) |
| Load the saved detector | `python -c "from ddos_detection.model_io import load_detector; load_detector('models/hgb_behavioural_01-12')"` | 7 s | self-check passes with scikit-learn 1.10.0 (saved with 1.9.1) |
| Java reference check | `make reference` (Java 21) | 28 s | all 14 captures match CICFlowMeter's Java code |

The comparison is written by `python scripts/compare_eval.py results/v2/evaluation
results/v2/reproduce_macos/evaluation --out results/v2/reproduce_macos`. The published run used scikit-learn 1.9.1,
Python 3.13 and Linux on x86-64, so exact equality was not expected. Of the 13 rows whose attack recall differs, 8 are the random forest
(`rf_v1`). The largest difference is attack type unseen, NTP, `rf_v1`: 59.2% against 57.9%. The headline rows (random
split and later in the day, `hgb`) agree to 0.01 points. The published results are kept.

Phases 2 and 3 each name their commands and run times in their section of [evaluation.md](docs/evaluation.md) and
[feature_parity.md](docs/feature_parity.md). On the Mac: the context index of day 01-12 takes 3 min 20 s
and day 03-11's 6 min 27 s, each parity run 4-5 minutes, the live-vs-offline context comparison 11 min 41 s, and
the cross-day evaluation 4 min 12 s.

## Limitations

- **One lab.** Both days come from the same testbed, attacker (172.16.0.5) and victim (192.168.50.1). Rate
  features look stronger here than they will on a network with many servers, spoofed sources and real reflectors.
- **The threshold doesn't transfer.** Set at 0.1% of day 01-12 validation benign flows, it flags 6.06% of day
  03-11's benign flows. It has to be set on the traffic of the network the detector watches; false alarms on
  real traffic outside the lab are not measured yet (roadmap, phase 2b).
- **Some labels are wrong.** Most UDP-lag flows on day 01-12 are SYN flood, and labels don't always match the
  published attack windows. Results with corrected UDP-lag labels are reported beside the defaults.
- **ICMP flows differ from CICFlowMeter's.** 24 protocol-0 flows in the two checked PCAP files don't match; the
  rule CICFlowMeter used for them is not settled.
- **Live context lags.** Live, a flow's context counts only flows that have finished; on a mostly benign capture
  84.8% of flows get exactly the offline value.
- **Per flow, not per packet.** A flow is scored when it ends or goes idle for 5 s, so an incident opens seconds
  after an attack starts.

## Documentation

- [docs/evaluation.md](docs/evaluation.md): protocols, results, label check, context features, second day
- [docs/data_card.md](docs/data_card.md): what is in CIC-DDoS2019 and what is wrong with it
- [docs/model_card.md](docs/model_card.md): the saved detector, its data, threshold and limits
- [docs/feature_parity.md](docs/feature_parity.md): how the extractor matches CICFlowMeter, and how it was checked
- [docs/demo.md](docs/demo.md): replay a capture and open the incident dashboard
- [docs/audit_v1.md](docs/audit_v1.md): what v1 got wrong
- [docs/writeup.md](docs/writeup.md): two-page summary
- [docs/roadmap.md](docs/roadmap.md): what is done and what is next

## Layout

```
src/ddos_detection/
  sampling.py       resumable sampler for the 22 GB of CSVs (standard library only)
  registry.py       sizes and SHA-256 of every dataset file used (data/cic_ddos2019.json)
  profile.py        data-quality checks behind the data card
  labels.py         optional label corrections (UDP-lag)
  context.py        per-destination context features, offline index and live
  parity.py         extractor vs the published CSVs on the dataset's PCAPs
  schema.py         feature sets and why each column is in or out
  protocols.py      random, unseen-attack, temporal, file and cross-day splits
  evaluate.py       runs protocols x models x feature sets
  train.py, model_io.py   training and safe saving/loading
  flowmeter/        pcap reader and CICFlowMeter-compatible flow features
  live.py           live/replay pipeline and incidents
  dashboard.py      Streamlit incident dashboard over replay/sniff events
configs/            evaluation grids (main, label check, context, cross-day)
results/v2/         evaluation outputs, data profile, figures
models/             trained detector and its card
Dockerfile          image with the package and the saved model
tools/cicflowmeter_reference/   builds CICFlowMeter's Java code to check the extractor against
legacy/v1/          the original scripts, unchanged
```

## Roadmap

Done: the evaluation and retrained detector, parity on the dataset's own PCAPs, the incident dashboard,
per-destination context features, the UDP-lag label check, the second capture day, and the Docker image. Next:
false alarms on real traffic outside the lab (phase 2b). See [docs/roadmap.md](docs/roadmap.md).

## Data and citation

CIC-DDoS2019, Canadian Institute for Cybersecurity: <https://www.unb.ca/cic/datasets/ddos-2019.html>.
Iman Sharafaldin, Arash Habibi Lashkari, Saqib Hakak and Ali A. Ghorbani, "Developing Realistic Distributed
Denial of Service (DDoS) Attack Dataset and Taxonomy", IEEE 53rd International Carnahan Conference on Security
Technology, 2019. Test captures in `tests/fixtures/pcap` come from tcpdump's test suite (BSD licence).
