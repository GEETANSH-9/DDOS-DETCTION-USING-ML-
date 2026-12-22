# Test fixtures

`day1/*.sample.csv` are real flows from CIC-DDoS2019, day 01-12 (folder `CSV-01-12`), unchanged and with
every column. For each of the 11 files they hold the first 12 BENIGN rows and the first 25 rows of each
attack label from the project's sample of that file (`ddos-detect sample`, K = 20,000, seed scheme in
`src/ddos_detection/sampling.py`). The sample keeps all benign flows in file order, followed by a uniform
random sample of each attack label, so the attack rows here are a random subset of that label.

The dataset page allows redistribution with a citation:

> Iman Sharafaldin, Arash Habibi Lashkari, Saqib Hakak, and Ali A. Ghorbani, "Developing Realistic
> Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy", IEEE 53rd International Carnahan
> Conference on Security Technology, Chennai, India, 2019. https://www.unb.ca/cic/datasets/ddos-2019.html
