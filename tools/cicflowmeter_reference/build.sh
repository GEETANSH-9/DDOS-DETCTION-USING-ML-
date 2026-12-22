#!/usr/bin/env bash
# Build the Java reference: CICFlowMeter's flow code as of June 2018 (commit 6833ccd) with Apache Commons
# Math 3.6.1, plus the two changes the CIC-DDoS2019 CSVs show their tool had (see README.md here).
# Needs git and a JDK. Usage: tools/cicflowmeter_reference/build.sh [work_dir]   -> prints the classes dir
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
W="${1:-$HERE/build}"
mkdir -p "$W"
cd "$W"
[ -d cicflowmeter ] || git clone -q https://github.com/ahlashkari/CICFlowMeter cicflowmeter
git -C cicflowmeter checkout -q 6833ccd
[ -d commons-math ] || git clone -q --depth 1 --branch MATH_3_6_1 https://github.com/apache/commons-math commons-math
rm -rf src classes && mkdir -p src/cic/cs/unb/ca/jnetpcap/worker classes
cp -r commons-math/src/main/java/org src/
J=cicflowmeter/src/main/java/cic/cs/unb/ca/jnetpcap
cp $J/BasicFlow.java $J/BasicPacketInfo.java $J/FlowGenerator.java $J/IdGenerator.java $J/DateFormatter.java src/cic/cs/unb/ca/jnetpcap/
cp $J/worker/FlowGenListener.java src/cic/cs/unb/ca/jnetpcap/worker/
cp -r "$HERE/shims/"* src/
cp "$HERE/Harness.java" src/
python3 "$HERE/patch_basicflow.py" src/cic/cs/unb/ca/jnetpcap/BasicFlow.java
find src -name '*.java' > sources.txt
javac -nowarn -encoding UTF-8 -d classes @sources.txt 2>&1 | grep -v '^Note:' || true
echo "$W/classes"
