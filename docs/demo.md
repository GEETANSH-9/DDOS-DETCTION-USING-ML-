# Demo: replay an attack capture and watch the incident

This walks through replaying a real CIC-DDoS2019 capture through the saved detector and opening the incident
dashboard on the result. Everything runs on a laptop. The capture is about 200 MB, and replaying it takes about
15 seconds.

<!-- Screen recording and dashboard screenshot go here when they are recorded (docs/img/). -->

## 1. Get one capture file

The day 01-12 packet captures are on the [dataset page](https://www.unb.ca/cic/datasets/ddos-2019.html) as the
archive `PCAP-01-12_0-0249`. Two of its files are used here. Both are in the registry
(`src/ddos_detection/data/cic_ddos2019.json`) with their sizes and SHA-256 hashes:

| File | Packets | Capture time (UTC) | What the CSVs label at that time |
| --- | ---: | --- | --- |
| `SAT-01-12-2018_050` | 404,062 | 14:38:07-14:38:09 | NTP reflection |
| `SAT-01-12-2018_0200` | 154,895 | 15:06:15-15:06:19 | DNS reflection |

The CSVs' clock is UTC-4, so 14:38 UTC is 10:38 in the CSVs ([feature parity](feature_parity.md)). Check the file
before using it:

```bash
shasum -a 256 SAT-01-12-2018_050      # bb3002bdd4056473279f7544c50b6ce243f5b463213725ea445f98edfe3fb4a9
```

## 2. Replay it through the detector

```bash
pip install -e ".[dashboard]"
ddos-detect replay SAT-01-12-2018_050 --model models/hgb_behavioural_01-12 --out incidents.jsonl
```

`replay` rebuilds flows from the packets with the project's CICFlowMeter port, scores each finished flow with the
saved model, and groups flagged flows by destination into incidents. An incident opens when 20 flagged flows reach
one destination within 10 seconds (`--min-flows`, `--window`). It closes after 30 seconds without a flagged flow
(`--quiet`) or at the end of the capture. The command prints a summary. These are the summaries saved in
[`results/v2/demo/`](../results/v2/demo/):

| File | Packets read | Flows scored | Flows flagged | Incidents |
| --- | ---: | ---: | ---: | ---: |
| `SAT-01-12-2018_050` (NTP) | 404,061 | 6,323 | 6,313 | 1 |
| `SAT-01-12-2018_0200` (DNS) | 154,893 | 27,489 | 27,453 | 1 |

`replay` counts the packets its parser accepts, one or two fewer than the registry's count of records in the file.

The events file has one line per event:

- `opened`, when an incident starts;
- `flagged`, once a second while flows are being flagged, with counts per destination;
- `closed`, when an incident ends, with its totals.

For the NTP file:

```json
{"destination": "192.168.50.1", "flagged_flows": 20, "sources": 1, "peak_packets_per_s": 147477, "event": "opened", ...}
{"event": "flagged", "ts_us": 1543675089911192, "counts": {"192.168.50.1": 6313}}
{"destination": "192.168.50.1", "flagged_flows": 6313, "sources": 1, "max_score": 0.9999992911671336, "event": "closed", ...}
```

The victim is the testbed's server, 192.168.50.1, and the attack comes from one source address. Almost every
attack flow in CIC-DDoS2019 goes from 172.16.0.5 to 192.168.50.1 ([data card](data_card.md), finding 10).

## 3. Open the dashboard

```bash
ddos-detect dashboard --events incidents.jsonl        # http://localhost:8501
```

The dashboard shows:

- totals (incidents, open and closed, flagged flows, destinations);
- a table of incidents with when each opened and closed, how many flows were flagged, how many sources sent them,
  the highest score and the peak packet rate;
- flagged flows per second for each destination.

The NTP file gives one closed incident against 192.168.50.1. It lasted 2.8 seconds, which is all of the capture
file, with 6,313 flagged flows and a peak of 147,477 packets per second.

To watch an incident open and close as it happens, point the dashboard at the events file while the replay is
still writing it: start the dashboard first, run `replay` with the same `--out`, and refresh the page. A live
interface works the same way with `ddos-detect sniff` (needs root; see the README).

## 4. In Docker

The image holds the package and the saved model. Mount the folder that holds the capture:

```bash
docker build -t ddos-detect .
docker run --rm -v "$PWD/captures:/pcap:ro" ddos-detect \
    replay /pcap/SAT-01-12-2018_050 --model /app/models/hgb_behavioural_01-12
```

CI builds the image and replays `tests/fixtures/pcap/resp_1_benchmark.pcap` in it on every push.

## What the demo does not show

- These captures are attack-heavy: 99.8% of the flows scored in each file are flagged. How often the detector
  raises false alarms on ordinary traffic is measured in [evaluation.md](evaluation.md). The same kind of model,
  trained on day 01-12, flagged 6.06% of day 03-11's benign flows, so the threshold needs setting on the network
  the detector runs on.
- Commands to reproduce the two summaries:
  `ddos-detect replay <file> --model models/hgb_behavioural_01-12 --out results/v2/demo/<file>.events.jsonl`.
