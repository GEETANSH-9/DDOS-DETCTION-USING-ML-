# Common tasks. DATA is the folder with the CIC-DDoS2019 day 01-12 CSVs (or the samples made from them).
DATA ?= data/01-12
SAMPLES ?= data/01-12-samples
PY ?= python3

.PHONY: install lint test verify-data sample profile evaluate report train reference

install:
	$(PY) -m pip install -e ".[dev]"

lint:
	ruff check src tests tools

test:
	pytest

verify-data:
	ddos-detect verify-data $(DATA) --day 01-12

sample:                      ## all benign flows + 20,000 per attack label, resumable
	ddos-detect sample run $(DATA) work/segments --day 01-12 --k 20000 --budget 1e9 --parallel 4
	ddos-detect sample merge $(DATA) work/segments $(SAMPLES) --day 01-12 --k 20000

profile:
	ddos-detect profile $(SAMPLES) --day 01-12 --out results/v2/data_profile_01-12.json

evaluate:
	ddos-detect evaluate --data $(SAMPLES) --config configs/evaluation.toml --out results/v2/evaluation

report:
	$(PY) -c "from ddos_detection.report import write_report as w; w('results/v2/evaluation', 'results/v2', 'results/v2/data_profile_01-12.json')"

train:
	ddos-detect train --data $(SAMPLES) --out models/hgb_behavioural_01-12

reference:                   ## rebuild CICFlowMeter's Java code and compare our extractor with it
	$(PY) tools/cicflowmeter_reference/compare.py $$(bash tools/cicflowmeter_reference/build.sh | tail -1) \
		work/reference tests/fixtures/pcap/*.pcap tests/fixtures/pcap/*.pcapng
