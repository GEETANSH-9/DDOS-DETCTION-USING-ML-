# Evaluation results

## All runs

| Evaluation                 | Model                       | Features             | Attack flows caught   | Worst attack type   | Benign flagged           |   ROC-AUC |
|:---------------------------|:----------------------------|:---------------------|:----------------------|:--------------------|:-------------------------|----------:|
| Random split (v1's method) | hgb                         | behavioural          | 90.1%                 | SYN 39.5%           | 4 of 11,373              |    0.9999 |
| Random split (v1's method) | rf_v1                       | behavioural          | 89.2%                 | WebDDoS 0.0%        | 2 of 11,373              |    0.9998 |
| Random split (v1's method) | logreg                      | behavioural          | 85.6%                 | WebDDoS 0.0%        | 4 of 11,373              |    0.9995 |
| Random split (v1's method) | threshold:Flow Packets/s    | behavioural          | 0.0%                  | DNS 0.0%            | 0 of 11,373              |    0.7734 |
| Random split (v1's method) | threshold:Min Packet Length | behavioural          | 70.1%                 | SYN 0.0%            | 0 of 11,373              |    0.8801 |
| Random split (v1's method) | hgb                         | v1_23                | 100.0%                | DNS 100.0%          | 11 of 11,373             |    1      |
| Random split (v1's method) | rf_v1                       | v1_23                | 100.0%                | DNS 100.0%          | 15 of 11,373             |    1      |
| Random split (v1's method) | logreg                      | v1_23                | 99.7%                 | WebDDoS 8.0%        | 11 of 11,373             |    0.9991 |
| Random split (v1's method) | threshold:Min Packet Length | v1_23                | 70.1%                 | SYN 0.0%            | 0 of 11,373              |    0.8801 |
| Attack type unseen         | hgb                         | behavioural          | 89.6%                 | WebDDoS 4.6%        | 0-1 of 17,059 per fold   |    0.999  |
| Attack type unseen         | rf_v1                       | behavioural          | 78.5%                 | WebDDoS 0.0%        | 0-0 of 17,059 per fold   |    0.9972 |
| Attack type unseen         | logreg                      | behavioural          | 75.9%                 | WebDDoS 0.0%        | 0-15 of 17,059 per fold  |    0.9877 |
| Attack type unseen         | threshold:Flow Packets/s    | behavioural          | 0.0%                  | DNS 0.0%            | 0-0 of 17,059 per fold   |    0.7675 |
| Attack type unseen         | threshold:Min Packet Length | behavioural          | 70.0%                 | SYN 0.0%            | 0-0 of 17,059 per fold   |    0.8282 |
| Attack type unseen         | hgb                         | v1_23                | 100.0%                | NTP 100.0%          | 4-16 of 17,059 per fold  |    1      |
| Attack type unseen         | rf_v1                       | v1_23                | 100.0%                | NTP 100.0%          | 5-464 of 17,059 per fold |    1      |
| Attack type unseen         | logreg                      | v1_23                | 99.5%                 | WebDDoS 7.3%        | 1-17 of 17,059 per fold  |    0.9558 |
| Attack type unseen         | threshold:Min Packet Length | v1_23                | 70.0%                 | SYN 0.0%            | 0-0 of 17,059 per fold   |    0.8282 |
| Later in the day           | hgb                         | behavioural          | 43.3%                 | SYN 9.8%            | 25 of 29,344             |    0.968  |
| Later in the day           | rf_v1                       | behavioural          | 37.2%                 | WebDDoS 0.0%        | 13 of 29,344             |    0.9229 |
| Later in the day           | logreg                      | behavioural          | 21.9%                 | SYN 0.0%            | 13 of 29,344             |    0.9402 |
| Later in the day           | threshold:Flow Packets/s    | behavioural          | 0.0%                  | SYN 0.0%            | 0 of 29,344              |    0.6232 |
| Later in the day           | threshold:Min Packet Length | behavioural          | 37.2%                 | SYN 0.0%            | 0 of 29,344              |    0.5618 |
| Later in the day           | hgb                         | v1_23                | 58.7%                 | SYN 34.8%           | 27 of 29,344             |    0.9898 |
| Later in the day           | rf_v1                       | v1_23                | 45.7%                 | SYN 13.3%           | 52 of 29,344             |    0.9689 |
| Later in the day           | logreg                      | v1_23                | 80.9%                 | WebDDoS 0.0%        | 4 of 29,344              |    0.9961 |
| Later in the day           | threshold:Min Packet Length | v1_23                | 37.2%                 | SYN 0.0%            | 0 of 29,344              |    0.5618 |
| v1's four files            | hgb                         | behavioural          | 75.3%                 | WebDDoS 0.7%        | 139 of 47,985            |    0.9754 |
| v1's four files            | rf_v1                       | behavioural          | 72.9%                 | WebDDoS 0.0%        | 201 of 47,985            |    0.9532 |
| v1's four files            | logreg                      | behavioural          | 72.9%                 | WebDDoS 0.0%        | 122 of 47,985            |    0.9318 |
| v1's four files            | hgb                         | v1_23                | 89.2%                 | WebDDoS 30.8%       | 202 of 47,985            |    0.999  |
| v1's four files            | rf_v1                       | v1_23                | 72.9%                 | WebDDoS 0.0%        | 77 of 47,985             |    0.9892 |
| v1's four files            | logreg                      | v1_23                | 89.9%                 | WebDDoS 22.6%       | 56 of 47,985             |    0.9951 |
| loao_with_protocol         | hgb                         | behavioural+protocol | 89.6%                 | WebDDoS 5.5%        | 0-1 of 17,059 per fold   |    0.9989 |
| temporal_with_protocol     | hgb                         | behavioural+protocol | 43.5%                 | SYN 10.4%           | 25 of 29,344             |    0.9717 |


## Per attack type (hgb, behavioural features)

| group   | Random split (v1's method)   | Attack type unseen   | Later in the day   | v1's four files   |
|:--------|:-----------------------------|:---------------------|:-------------------|:------------------|
| DNS     | 98.7%                        | 98.0%                | n/a                | n/a               |
| LDAP    | 100.0%                       | 100.0%               | n/a                | n/a               |
| MSSQL   | 100.0%                       | 100.0%               | n/a                | 100.0%            |
| NTP     | 99.4%                        | 97.2%                | n/a                | 99.7%             |
| NetBIOS | 99.9%                        | 99.7%                | n/a                | n/a               |
| SNMP    | 100.0%                       | 100.0%               | n/a                | 100.0%            |
| SSDP    | 100.0%                       | 100.0%               | n/a                | 100.0%            |
| SYN     | 39.5%                        | 38.7%                | 9.8%               | 9.6%              |
| TFTP    | 99.4%                        | 99.3%                | 99.2%              | 99.2%             |
| UDP     | 100.0%                       | 100.0%               | n/a                | n/a               |
| UDP-lag | 55.2%                        | 54.2%                | 20.5%              | 20.5%             |
| WebDDoS | 48.9%                        | 4.6%                 | 55.1%              | 0.7%              |


## Benign flows flagged, by protocol

| run                  | group        |   flows |   flagged | share   |
|:---------------------|:-------------|--------:|----------:|:--------|
| leave_one_attack_out | BENIGN/TCP   |  115452 |         0 | 0.00%   |
| leave_one_attack_out | BENIGN/UDP   |   86208 |         7 | 0.01%   |
| leave_one_attack_out | BENIGN/other |    3048 |         0 | 0.00%   |
| random_split         | BENIGN/TCP   |    6739 |         3 | 0.04%   |
| random_split         | BENIGN/UDP   |    4325 |         1 | 0.02%   |
| random_split         | BENIGN/other |     309 |         0 | 0.00%   |
| temporal             | BENIGN/TCP   |   17273 |        21 | 0.12%   |
| temporal             | BENIGN/UDP   |   11455 |         4 | 0.03%   |
| temporal             | BENIGN/other |     616 |         0 | 0.00%   |
| v1_files             | BENIGN/TCP   |   28350 |        96 | 0.34%   |
| v1_files             | BENIGN/UDP   |   18467 |        43 | 0.23%   |
| v1_files             | BENIGN/other |    1168 |         0 | 0.00%   |

