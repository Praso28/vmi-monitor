#!/bin/bash

# Performance Testing Script for VMI Monitor
# Measures CPU usage, memory consumption, and execution time

set -e

# Configuration
VMI_BINARY="../build/vmi_monitor"
TEST_VM="monitor-target"
RESULTS_DIR="performance_results"
TEST_DURATION=300  # 5 minutes
SAMPLE_INTERVAL=5  # 5 seconds

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Create results directory
mkdir -p "$RESULTS_DIR"

echo -e "${BLUE}VMI Monitor Performance Testing${NC}"
echo "=================================="
echo "Test VM: $TEST_VM"
echo "Test Duration: $TEST_DURATION seconds"
echo "Sample Interval: $SAMPLE_INTERVAL seconds"
echo "Results Directory: $RESULTS_DIR"
echo ""

# Check prerequisites
if [ ! -f "$VMI_BINARY" ]; then
    echo -e "${RED}Error: VMI binary not found at $VMI_BINARY${NC}"
    exit 1
fi

if ! virsh list --state-running | grep -q "$TEST_VM"; then
    echo -e "${YELLOW}Warning: Test VM '$TEST_VM' not running${NC}"
    echo "Starting VM..."
    if ! virsh start "$TEST_VM"; then
        echo -e "${RED}Error: Could not start test VM${NC}"
        exit 1
    fi
    sleep 10
fi

# Function to get process stats
get_process_stats() {
    local pid=$1
    local output_file=$2
    
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        # Get CPU and memory usage
        local stats=$(ps -p "$pid" -o pid,pcpu,pmem,vsz,rss --no-headers 2>/dev/null || echo "")
        if [ -n "$stats" ]; then
            echo "$(date '+%s'),$stats" >> "$output_file"
        fi
    fi
}

# Function to monitor system resources
monitor_system() {
    local output_file="$RESULTS_DIR/system_stats.csv"
    echo "timestamp,cpu_usage,memory_usage,load_avg" > "$output_file"
    
    while [ -f "/tmp/vmi_perf_test_running" ]; do
        local timestamp=$(date '+%s')
        local cpu_usage=$(top -bn1 | grep "Cpu(s)" | awk '{print $2}' | sed 's/%us,//')
        local memory_usage=$(free | grep Mem | awk '{printf "%.1f", $3/$2 * 100.0}')
        local load_avg=$(uptime | awk -F'load average:' '{print $2}' | awk '{print $1}' | sed 's/,//')
        
        echo "$timestamp,$cpu_usage,$memory_usage,$load_avg" >> "$output_file"
        sleep "$SAMPLE_INTERVAL"
    done
}

# Test 1: Single scan performance
echo -e "${BLUE}Test 1: Single Scan Performance${NC}"
echo "Running single scan with all detection methods..."

start_time=$(date +%s.%N)
timeout 60 "$VMI_BINARY" "$TEST_VM" --all > "$RESULTS_DIR/single_scan_output.txt" 2>&1
end_time=$(date +%s.%N)

single_scan_duration=$(echo "$end_time - $start_time" | bc)
echo "Single scan duration: ${single_scan_duration}s"

# Test 2: Memory usage analysis
echo -e "${BLUE}Test 2: Memory Usage Analysis${NC}"
echo "Analyzing memory consumption..."

# Run with valgrind if available
if command -v valgrind >/dev/null 2>&1; then
    echo "Running memory leak analysis with valgrind..."
    timeout 60 valgrind --tool=massif --massif-out-file="$RESULTS_DIR/massif.out" \
        "$VMI_BINARY" "$TEST_VM" --all > "$RESULTS_DIR/valgrind_output.txt" 2>&1
    
    if command -v ms_print >/dev/null 2>&1; then
        ms_print "$RESULTS_DIR/massif.out" > "$RESULTS_DIR/memory_profile.txt"
        echo "Memory profile saved to memory_profile.txt"
    fi
else
    echo "Valgrind not available, skipping detailed memory analysis"
fi

# Test 3: Continuous monitoring performance
echo -e "${BLUE}Test 3: Continuous Monitoring Performance${NC}"
echo "Running continuous monitoring for $TEST_DURATION seconds..."

# Create marker file for monitoring
touch /tmp/vmi_perf_test_running

# Start system monitoring in background
monitor_system &
MONITOR_PID=$!

# Start VMI monitor in background
"$VMI_BINARY" "$TEST_VM" --monitor --all > "$RESULTS_DIR/continuous_output.txt" 2>&1 &
VMI_PID=$!

# Monitor VMI process performance
echo "timestamp,pid,cpu_percent,memory_percent,vsz_kb,rss_kb" > "$RESULTS_DIR/vmi_process_stats.csv"

# Collect performance data
for ((i=0; i<$TEST_DURATION; i+=$SAMPLE_INTERVAL)); do
    get_process_stats "$VMI_PID" "$RESULTS_DIR/vmi_process_stats.csv"
    echo -ne "\rProgress: $((i*100/TEST_DURATION))% ($i/${TEST_DURATION}s)"
    sleep "$SAMPLE_INTERVAL"
done

echo -e "\n${GREEN}Stopping monitoring...${NC}"

# Stop monitoring
rm -f /tmp/vmi_perf_test_running
kill "$MONITOR_PID" 2>/dev/null || true
kill "$VMI_PID" 2>/dev/null || true
wait 2>/dev/null || true

# Test 4: Scalability test (multiple detection methods)
echo -e "${BLUE}Test 4: Scalability Analysis${NC}"
echo "Testing individual detection methods..."

methods=("" "--syscalls" "--rootkit" "--hollowing")
method_names=("basic" "syscalls" "rootkit" "hollowing")

echo "method,duration_seconds,cpu_peak,memory_peak" > "$RESULTS_DIR/scalability_results.csv"

for i in "${!methods[@]}"; do
    method="${methods[$i]}"
    name="${method_names[$i]}"
    
    echo "Testing $name method..."
    
    start_time=$(date +%s.%N)
    timeout 30 "$VMI_BINARY" "$TEST_VM" $method > "$RESULTS_DIR/${name}_output.txt" 2>&1 &
    test_pid=$!
    
    # Monitor this specific test
    max_cpu=0
    max_memory=0
    
    while kill -0 "$test_pid" 2>/dev/null; do
        if stats=$(ps -p "$test_pid" -o pcpu,pmem --no-headers 2>/dev/null); then
            cpu=$(echo "$stats" | awk '{print $1}')
            mem=$(echo "$stats" | awk '{print $2}')
            
            if (( $(echo "$cpu > $max_cpu" | bc -l) )); then
                max_cpu=$cpu
            fi
            if (( $(echo "$mem > $max_memory" | bc -l) )); then
                max_memory=$mem
            fi
        fi
        sleep 1
    done
    
    wait "$test_pid" 2>/dev/null || true
    end_time=$(date +%s.%N)
    
    duration=$(echo "$end_time - $start_time" | bc)
    echo "$name,$duration,$max_cpu,$max_memory" >> "$RESULTS_DIR/scalability_results.csv"
    echo "  Duration: ${duration}s, Peak CPU: ${max_cpu}%, Peak Memory: ${max_memory}%"
done

# Generate performance report
echo -e "${BLUE}Generating Performance Report${NC}"

cat > "$RESULTS_DIR/performance_report.md" << EOF
# VMI Monitor Performance Test Report

## Test Configuration
- Test VM: $TEST_VM
- Test Duration: $TEST_DURATION seconds
- Sample Interval: $SAMPLE_INTERVAL seconds
- Test Date: $(date)

## Test Results

### Single Scan Performance
- Duration: ${single_scan_duration}s
- Status: $([ $(echo "$single_scan_duration < 30" | bc) -eq 1 ] && echo "GOOD" || echo "NEEDS_OPTIMIZATION")

### Continuous Monitoring
- Test Duration: $TEST_DURATION seconds
- Output: See continuous_output.txt
- Process Stats: See vmi_process_stats.csv
- System Stats: See system_stats.csv

### Memory Analysis
$([ -f "$RESULTS_DIR/memory_profile.txt" ] && echo "- Memory Profile: Available in memory_profile.txt" || echo "- Memory Profile: Not available (valgrind not found)")

### Scalability Results
$(cat "$RESULTS_DIR/scalability_results.csv" | tail -n +2 | while IFS=, read method duration cpu memory; do
    echo "- $method: ${duration}s (CPU: ${cpu}%, Memory: ${memory}%)"
done)

## Recommendations

$(if [ $(echo "$single_scan_duration > 30" | bc) -eq 1 ]; then
    echo "- Single scan performance needs optimization (>30s)"
fi)

$(if [ -f "$RESULTS_DIR/vmi_process_stats.csv" ]; then
    avg_cpu=$(tail -n +2 "$RESULTS_DIR/vmi_process_stats.csv" | awk -F, '{sum+=$3; count++} END {if(count>0) print sum/count; else print 0}')
    if [ $(echo "$avg_cpu > 20" | bc) -eq 1 ]; then
        echo "- High CPU usage detected (avg: ${avg_cpu}%)"
    fi
fi)

## Files Generated
- performance_report.md (this file)
- single_scan_output.txt
- continuous_output.txt
- vmi_process_stats.csv
- system_stats.csv
- scalability_results.csv
$([ -f "$RESULTS_DIR/memory_profile.txt" ] && echo "- memory_profile.txt")
$([ -f "$RESULTS_DIR/massif.out" ] && echo "- massif.out")

EOF

echo -e "${GREEN}Performance testing completed!${NC}"
echo "Results saved in: $RESULTS_DIR/"
echo "View the report: cat $RESULTS_DIR/performance_report.md"

# Display summary
echo ""
echo -e "${BLUE}Performance Summary:${NC}"
echo "Single scan duration: ${single_scan_duration}s"
if [ -f "$RESULTS_DIR/scalability_results.csv" ]; then
    echo "Method performance:"
    tail -n +2 "$RESULTS_DIR/scalability_results.csv" | while IFS=, read method duration cpu memory; do
        printf "  %-10s: %6.2fs (CPU: %5.1f%%, Mem: %5.1f%%)\n" "$method" "$duration" "$cpu" "$memory"
    done
fi
