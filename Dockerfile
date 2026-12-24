# ddos-detect in a container: score flows, replay captures, extract features.
#   docker build -t ddos-detect .
#   docker run --rm -v "$PWD/tests/fixtures/pcap:/pcap:ro" ddos-detect \
#       replay /pcap/resp_1_benchmark.pcap --model /app/models/hgb_behavioural_01-12
FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home --uid 1000 ddos
COPY models ./models
USER ddos

ENTRYPOINT ["ddos-detect"]
CMD ["--help"]
