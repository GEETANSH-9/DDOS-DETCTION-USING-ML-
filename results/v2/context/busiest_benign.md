# Benign flows flagged at the busiest benign destinations (hgb, 0.1% false-alarm budget)

## random_split

| destination | benign test flows | flagged, behavioural | flagged, behavioural+context |
| --- | ---: | ---: | ---: |
| 4.2.2.4 | 3,359 | 1 | 0 |
| 8.8.8.8 | 908 | 0 | 0 |
| 74.208.236.171 | 867 | 1 | 1 |
| 192.168.50.8 | 706 | 0 | 3 |
| 192.168.50.6 | 621 | 0 | 1 |
| all benign | 11,373 | 4 | 14 |

## temporal

| destination | benign test flows | flagged, behavioural | flagged, behavioural+context |
| --- | ---: | ---: | ---: |
| 4.2.2.4 | 9,119 | 2 | 0 |
| 74.208.236.171 | 2,410 | 1 | 0 |
| 8.8.8.8 | 2,197 | 0 | 0 |
| 192.168.50.8 | 1,877 | 0 | 1 |
| 192.168.50.6 | 1,585 | 1 | 1 |
| all benign | 29,344 | 25 | 13 |
