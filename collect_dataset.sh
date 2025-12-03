#!/bin/bash
# Automated Data Collection Script
# Collects labeled features from benign processes and malware simulators

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_FILE="${SCRIPT_DIR}/dataset/real_collected_data.csv"
VENV="${SCRIPT_DIR}/venv"

echo "===================================="
echo "VMI Monitor - Data Collection"
echo "===================================="
echo ""

# Activate virtual environment
source "${VENV}/bin/activate"

# Remove old output file
rm -f "${OUTPUT_FILE}"

echo "[1/3] Collecting BENIGN process features..."
echo ""

# Collect from common benign processes
BENIGN_PROCESSES="bash systemd firefox chrome code python sleep"

for proc in $BENIGN_PROCESSES; do
    echo "[*] Collecting from: $proc"
    python "${SCRIPT_DIR}/collect_real_features.py" --name "$proc" --label benign --output "${OUTPUT_FILE}" 2>/dev/null || true
done

# Count benign samples
BENIGN_COUNT=$(grep -c "benign" "${OUTPUT_FILE}" 2>/dev/null || echo "0")
echo ""
echo "[+] Collected ${BENIGN_COUNT} benign samples"
echo ""

echo "[2/3] Running MALWARE SIMULATORS and collecting features..."
echo ""

# Malware types
MALWARE_TYPES="hollowing rootkit injection patching syscalls"

for mal_type in $MALWARE_TYPES; do
    echo "[*] Running malware simulator: $mal_type"
    
    # Start simulator in background
    "${SCRIPT_DIR}/tests/malware_simulator" "$mal_type" &
    SIM_PID=$!
    
    # Give it a moment to start
    sleep 2
    
    # Collect features
    echo "[*] Collecting features from PID $SIM_PID"
    python "${SCRIPT_DIR}/collect_real_features.py" --pid "$SIM_PID" --label malicious --type "$mal_type" --output "${OUTPUT_FILE}" 2>/dev/null || true
    
    # Kill simulator
    kill "$SIM_PID" 2>/dev/null || true
    wait "$SIM_PID" 2>/dev/null || true
    
    echo "[+] Completed: $mal_type"
    echo ""
done

# Collect from advanced simulator
echo "[*] Running advanced malware simulator..."
"${SCRIPT_DIR}/tests/advanced_malware_simulator" &
SIM_PID=$!
sleep 2
python "${SCRIPT_DIR}/collect_real_features.py" --pid "$SIM_PID" --label malicious --type "advanced" --output "${OUTPUT_FILE}" 2>/dev/null || true
kill "$SIM_PID" 2>/dev/null || true
wait "$SIM_PID" 2>/dev/null || true

MALICIOUS_COUNT=$(grep -c "malicious" "${OUTPUT_FILE}" 2>/dev/null || echo "0")
echo ""
echo "[+] Collected ${MALICIOUS_COUNT} malicious samples"
echo ""

echo "[3/3] Collecting additional benign samples..."

# Collect more benign samples for balance
for i in {1..10}; do
    # Run a benign sleep process
    sleep 60 &
    SLEEP_PID=$!
    python "${SCRIPT_DIR}/collect_real_features.py" --pid "$SLEEP_PID" --label benign --output "${OUTPUT_FILE}" 2>/dev/null || true
    kill "$SLEEP_PID" 2>/dev/null || true
    wait "$SLEEP_PID" 2>/dev/null || true
done

echo ""
echo "===================================="
echo "Data Collection Complete!"
echo "===================================="
echo ""

# Final statistics
TOTAL_COUNT=$(wc -l < "${OUTPUT_FILE}")
BENIGN_FINAL=$(grep -c "benign" "${OUTPUT_FILE}" || echo "0")
MALICIOUS_FINAL=$(grep -c "malicious" "${OUTPUT_FILE}" || echo "0")

echo "Output file: ${OUTPUT_FILE}"
echo "Total samples: $((TOTAL_COUNT - 1))"  # -1 for header
echo "Benign: ${BENIGN_FINAL}"
echo "Malicious: ${MALICIOUS_FINAL}"
echo ""
echo "Next step: Train ML models"
echo "  cd ml/"
echo "  python train.py --data ../dataset/real_collected_data.csv"
echo ""
