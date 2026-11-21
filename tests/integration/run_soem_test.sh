#!/usr/bin/env bash
# L3 SOEM + tshark End-to-End Integration Test (Run on WSL2 / Linux / Docker with CAP_NET_ADMIN)
set -euo pipefail

SIMUCAT_BIN="${1:-build/linux-release/apps/simucat_cli/simucat}"
PCAP_OUT="/tmp/simucat_soem_l3.pcap"

echo "[L3] Creating Linux veth pair (veth-master <-> veth-sim)..."
ip link del veth-master 2>/dev/null || true
ip link add veth-master type veth peer name veth-sim
ip link set veth-master up
ip link set veth-sim up

cleanup() {
    kill "${SIM_PID:-}" 2>/dev/null || true
    ip link del veth-master 2>/dev/null || true
}
trap cleanup EXIT

echo "[L3] Starting SimuCAT on veth-sim..."
"${SIMUCAT_BIN}" run \
    --topology devices/topologies/lexium18me_3axis_csp.yaml \
    --transport veth \
    --interface veth-sim \
    --pcap "${PCAP_OUT}" &
SIM_PID=$!
sleep 1

echo "[L3] Compiling SOEM 3-Axis Lexium 18ME CSP Master..."
gcc -O2 -I/usr/local/include/soem tests/integration/soem_lexium3_csp.c -lsoem -lpthread -lrt -lm -o /tmp/soem_lexium3_csp

echo "[L3] Running unmodified SOEM slaveinfo..."
slaveinfo veth-master -map -sdo

echo "[L3] Running SOEM 3-Axis Lexium 18ME CSP + 1ms DC SYNC0..."
/tmp/soem_lexium3_csp veth-master

kill "${SIM_PID}" 2>/dev/null || true
wait "${SIM_PID}" 2>/dev/null || true

echo "[L3] Auditing captured PCAP with Python auditor and tshark..."
python3 tests/integration/verify_pcap.py "${PCAP_OUT}"
if command -v tshark >/dev/null 2>&1; then
    MALFORMED=$(tshark -r "${PCAP_OUT}" -Y "_ws.malformed" | wc -l)
    echo "[L3] tshark malformed packets: ${MALFORMED}"
    test "${MALFORMED}" -eq 0
fi
echo "[L3] ALL SOEM + tshark checks PASSED!"
