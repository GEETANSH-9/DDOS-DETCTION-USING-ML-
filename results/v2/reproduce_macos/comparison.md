# Evaluation re-run: `results/v2/reproduce_macos/evaluation` against `results/v2/evaluation`

| | A (published) | B (re-run) |
| --- | --- | --- |
| ddos_detection | 2.0.0.dev0 | 2.0.0.dev0 |
| numpy | 2.5.3 | 2.5.5 |
| pandas | 3.0.5 | 3.1.2 |
| platform | Linux-6.18.44-fc-v1478-x86_64-with-glibc2.39 | macOS-27.2.1-arm64-arm-64bit |
| python | 3.13.18 | 3.12.11 |
| sklearn | 1.9.1 | 1.10.0 |

Rows in A: 145; rows in B: 145; rows in both: 145.

| metric | rows identical | largest absolute difference | rows differing by more than 0.5 points |
| --- | ---: | ---: | ---: |
| attack_recall | 132 of 145 | 1.34 points | 1 |
| benign_fpr | 144 of 145 | 0.01 points | 0 |
| roc_auc | 118 of 145 | 0.02 points | 0 |

## Rows that differ

| run | split | model | features | attack_recall A | B | benign_fpr A | B |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| leave_one_attack_out | DNS | rf_v1 | behavioural | 97.28% | 97.26% | 0.0000% | 0.0000% |
| leave_one_attack_out | DNS | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| leave_one_attack_out | LDAP | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| leave_one_attack_out | MSSQL | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| leave_one_attack_out | NTP | logreg | behavioural | 38.16% | 38.17% | 0.0000% | 0.0000% |
| leave_one_attack_out | NTP | rf_v1 | behavioural | 59.22% | 57.88% | 0.0000% | 0.0000% |
| leave_one_attack_out | NTP | threshold:Flow Packets/s | behavioural | 0.03% | 0.03% | 0.0000% | 0.0000% |
| leave_one_attack_out | NetBIOS | rf_v1 | behavioural | 95.52% | 95.41% | 0.0000% | 0.0000% |
| leave_one_attack_out | NetBIOS | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| leave_one_attack_out | SNMP | rf_v1 | behavioural | 99.94% | 99.92% | 0.0000% | 0.0000% |
| leave_one_attack_out | SNMP | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| leave_one_attack_out | SSDP | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| leave_one_attack_out | SYN | rf_v1 | behavioural | 30.39% | 30.36% | 0.0000% | 0.0000% |
| leave_one_attack_out | SYN | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| leave_one_attack_out | TFTP | logreg | behavioural | 46.59% | 46.61% | 0.0000% | 0.0000% |
| leave_one_attack_out | TFTP | rf_v1 | behavioural | 46.84% | 46.84% | 0.0000% | 0.0000% |
| leave_one_attack_out | TFTP | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| leave_one_attack_out | UDP | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| leave_one_attack_out | UDP-lag | rf_v1 | behavioural | 36.55% | 36.55% | 0.0000% | 0.0000% |
| leave_one_attack_out | UDP-lag | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| leave_one_attack_out | WebDDoS | hgb | behavioural | 4.56% | 4.10% | 0.0059% | 0.0059% |
| leave_one_attack_out | WebDDoS | rf_v1 | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| loao_with_protocol | WebDDoS | hgb | behavioural+protocol | 5.47% | 5.01% | 0.0000% | 0.0000% |
| random_split | random_split | rf_v1 | behavioural | 89.19% | 89.22% | 0.0176% | 0.0176% |
| random_split | random_split | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| temporal | before_13:04:45 | hgb | behavioural | 43.27% | 43.27% | 0.0852% | 0.0852% |
| temporal | before_13:04:45 | rf_v1 | behavioural | 37.16% | 37.16% | 0.0443% | 0.0443% |
| temporal | before_13:04:45 | rf_v1 | v1_23 | 45.74% | 45.74% | 0.1772% | 0.1840% |
| temporal | before_13:04:45 | threshold:Flow Packets/s | behavioural | 0.00% | 0.00% | 0.0000% | 0.0000% |
| v1_files | file_holdout | hgb | behavioural | 75.34% | 75.34% | 0.2897% | 0.2897% |
| v1_files | file_holdout | rf_v1 | behavioural | 72.88% | 72.88% | 0.4189% | 0.4189% |
