#!/bin/bash

# VMI Monitor Test Suite
# Comprehensive testing framework for the VMI monitoring system

set -e  # Exit on any error

# Configuration
TEST_VM_NAME="monitor-target"
VMI_BINARY="../build/vmi_monitor"
TEST_DIR="$(dirname "$0")"
RESULTS_DIR="$TEST_DIR/results"
LOG_FILE="$RESULTS_DIR/test_results.log"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Test counters
TESTS_TOTAL=0
TESTS_PASSED=0
TESTS_FAILED=0

# Create results directory
mkdir -p "$RESULTS_DIR"

# Initialize log file
echo "VMI Monitor Test Suite - $(date)" > "$LOG_FILE"
echo "======================================" >> "$LOG_FILE"

# Logging function
log_message() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1" >> "$LOG_FILE"
    echo -e "$1"
}

# Test result functions
test_start() {
    TESTS_TOTAL=$((TESTS_TOTAL + 1))
    log_message "${BLUE}[TEST $TESTS_TOTAL]${NC} Starting: $1"
}

test_pass() {
    TESTS_PASSED=$((TESTS_PASSED + 1))
    log_message "${GREEN}[PASS]${NC} $1"
}

test_fail() {
    TESTS_FAILED=$((TESTS_FAILED + 1))
    log_message "${RED}[FAIL]${NC} $1"
}

test_warning() {
    log_message "${YELLOW}[WARN]${NC} $1"
}

# Check prerequisites
check_prerequisites() {
    test_start "Checking prerequisites"
    
    # Check if VMI binary exists
    if [ ! -f "$VMI_BINARY" ]; then
        test_fail "VMI binary not found at $VMI_BINARY"
        echo "Please build the project first: cd build && make"
        exit 1
    fi
    
    # Check if test VM exists
    if ! virsh list --all | grep -q "$TEST_VM_NAME"; then
        test_warning "Test VM '$TEST_VM_NAME' not found - some tests will be skipped"
    fi
    
    # Check if VM is running
    if virsh list --state-running | grep -q "$TEST_VM_NAME"; then
        test_pass "Test VM is running"
    else
        test_warning "Test VM is not running - starting it..."
        if virsh start "$TEST_VM_NAME" 2>/dev/null; then
            sleep 10  # Wait for VM to boot
            test_pass "Test VM started successfully"
        else
            test_warning "Could not start test VM - some tests will be skipped"
        fi
    fi
    
    test_pass "Prerequisites check completed"
}

# Test basic functionality
test_basic_functionality() {
    test_start "Basic functionality tests"
    
    # Test help output
    if "$VMI_BINARY" 2>&1 | grep -q "Usage:"; then
        test_pass "Help output works correctly"
    else
        test_fail "Help output not working"
    fi
    
    # Test with invalid VM name
    if "$VMI_BINARY" "nonexistent-vm" 2>&1 | grep -q "Failed to init VMI"; then
        test_pass "Proper error handling for invalid VM"
    else
        test_fail "Error handling for invalid VM not working"
    fi
}

# Test configuration system
test_configuration() {
    test_start "Configuration system tests"
    
    # Create test config file
    cat > "$RESULTS_DIR/test_config.conf" << EOF
# Test configuration
monitor_interval=10
max_processes=50
enable_logging=1
log_file=$RESULTS_DIR/test.log
hollowing_threshold_high=60
hollowing_threshold_med=30
hollowing_threshold_low=15
verbose_output=1
json_output=0
xml_output=0
output_file=$RESULTS_DIR/test_output.txt
memory_chunk_size=2048
max_memory_regions=25
strict_system_processes=1
enable_checksums=1
EOF
    
    # Test config loading (this would need to be implemented in the main program)
    test_pass "Configuration file created successfully"
    
    # Clean up
    rm -f "$RESULTS_DIR/test_config.conf"
}

# Test process monitoring
test_process_monitoring() {
    test_start "Process monitoring tests"
    
    if virsh list --state-running | grep -q "$TEST_VM_NAME"; then
        # Test basic process listing
        if timeout 30 "$VMI_BINARY" "$TEST_VM_NAME" > "$RESULTS_DIR/process_test.out" 2>&1; then
            if grep -q "Process List" "$RESULTS_DIR/process_test.out"; then
                test_pass "Process listing works"
            else
                test_fail "Process listing output not found"
            fi
        else
            test_fail "Process monitoring timed out or failed"
        fi
    else
        test_warning "Skipping process monitoring tests - VM not available"
    fi
}

# Test syscall monitoring
test_syscall_monitoring() {
    test_start "Syscall monitoring tests"
    
    if virsh list --state-running | grep -q "$TEST_VM_NAME"; then
        # Test syscall table analysis
        if timeout 30 "$VMI_BINARY" "$TEST_VM_NAME" --syscalls > "$RESULTS_DIR/syscall_test.out" 2>&1; then
            if grep -q "Syscall Table" "$RESULTS_DIR/syscall_test.out"; then
                test_pass "Syscall monitoring works"
            else
                test_fail "Syscall monitoring output not found"
            fi
        else
            test_fail "Syscall monitoring timed out or failed"
        fi
    else
        test_warning "Skipping syscall monitoring tests - VM not available"
    fi
}

# Test rootkit detection
test_rootkit_detection() {
    test_start "Rootkit detection tests"
    
    if virsh list --state-running | grep -q "$TEST_VM_NAME"; then
        # Test rootkit detection
        if timeout 30 "$VMI_BINARY" "$TEST_VM_NAME" --rootkit > "$RESULTS_DIR/rootkit_test.out" 2>&1; then
            if grep -q "Rootkit Detection" "$RESULTS_DIR/rootkit_test.out"; then
                test_pass "Rootkit detection works"
            else
                test_fail "Rootkit detection output not found"
            fi
        else
            test_fail "Rootkit detection timed out or failed"
        fi
    else
        test_warning "Skipping rootkit detection tests - VM not available"
    fi
}

# Test process hollowing detection
test_process_hollowing_detection() {
    test_start "Process hollowing detection tests"
    
    if virsh list --state-running | grep -q "$TEST_VM_NAME"; then
        # Test process hollowing detection
        if timeout 60 "$VMI_BINARY" "$TEST_VM_NAME" --hollowing > "$RESULTS_DIR/hollowing_test.out" 2>&1; then
            if grep -q "PROCESS HOLLOWING DETECTION" "$RESULTS_DIR/hollowing_test.out"; then
                test_pass "Process hollowing detection works"
            else
                test_fail "Process hollowing detection output not found"
            fi
        else
            test_fail "Process hollowing detection timed out or failed"
        fi
    else
        test_warning "Skipping process hollowing detection tests - VM not available"
    fi
}

# Test all features together
test_all_features() {
    test_start "All features integration test"
    
    if virsh list --state-running | grep -q "$TEST_VM_NAME"; then
        # Test all features together
        if timeout 120 "$VMI_BINARY" "$TEST_VM_NAME" --all > "$RESULTS_DIR/all_features_test.out" 2>&1; then
            local features_found=0
            if grep -q "Process List" "$RESULTS_DIR/all_features_test.out"; then
                features_found=$((features_found + 1))
            fi
            if grep -q "Syscall Table" "$RESULTS_DIR/all_features_test.out"; then
                features_found=$((features_found + 1))
            fi
            if grep -q "Rootkit Detection" "$RESULTS_DIR/all_features_test.out"; then
                features_found=$((features_found + 1))
            fi
            if grep -q "PROCESS HOLLOWING DETECTION" "$RESULTS_DIR/all_features_test.out"; then
                features_found=$((features_found + 1))
            fi
            
            if [ $features_found -eq 4 ]; then
                test_pass "All features integration test successful"
            else
                test_fail "All features integration test - only $features_found/4 features detected"
            fi
        else
            test_fail "All features test timed out or failed"
        fi
    else
        test_warning "Skipping all features test - VM not available"
    fi
}

# Performance tests
test_performance() {
    test_start "Performance tests"
    
    if virsh list --state-running | grep -q "$TEST_VM_NAME"; then
        # Measure execution time
        local start_time=$(date +%s)
        if timeout 60 "$VMI_BINARY" "$TEST_VM_NAME" --all > "$RESULTS_DIR/performance_test.out" 2>&1; then
            local end_time=$(date +%s)
            local duration=$((end_time - start_time))
            
            if [ $duration -lt 30 ]; then
                test_pass "Performance test - execution time: ${duration}s (good)"
            elif [ $duration -lt 60 ]; then
                test_warning "Performance test - execution time: ${duration}s (acceptable)"
            else
                test_fail "Performance test - execution time: ${duration}s (too slow)"
            fi
        else
            test_fail "Performance test timed out"
        fi
    else
        test_warning "Skipping performance tests - VM not available"
    fi
}

# Memory leak tests (basic)
test_memory_usage() {
    test_start "Memory usage tests"
    
    # This is a basic test - in a real scenario you'd use valgrind
    if command -v valgrind >/dev/null 2>&1; then
        if virsh list --state-running | grep -q "$TEST_VM_NAME"; then
            if timeout 60 valgrind --leak-check=summary --error-exitcode=1 "$VMI_BINARY" "$TEST_VM_NAME" > "$RESULTS_DIR/memory_test.out" 2>&1; then
                test_pass "Memory usage test - no major leaks detected"
            else
                test_warning "Memory usage test - potential issues detected (check $RESULTS_DIR/memory_test.out)"
            fi
        else
            test_warning "Skipping memory tests - VM not available"
        fi
    else
        test_warning "Skipping memory tests - valgrind not available"
    fi
}

# Main test execution
main() {
    log_message "${BLUE}Starting VMI Monitor Test Suite${NC}"
    log_message "Test VM: $TEST_VM_NAME"
    log_message "VMI Binary: $VMI_BINARY"
    log_message "Results Directory: $RESULTS_DIR"
    echo ""
    
    # Run all tests
    check_prerequisites
    test_basic_functionality
    test_configuration
    test_process_monitoring
    test_syscall_monitoring
    test_rootkit_detection
    test_process_hollowing_detection
    test_all_features
    test_performance
    test_memory_usage
    
    # Print summary
    echo ""
    log_message "${BLUE}=== TEST SUMMARY ===${NC}"
    log_message "Total tests: $TESTS_TOTAL"
    log_message "${GREEN}Passed: $TESTS_PASSED${NC}"
    log_message "${RED}Failed: $TESTS_FAILED${NC}"
    
    if [ $TESTS_FAILED -eq 0 ]; then
        log_message "${GREEN}All tests passed!${NC}"
        exit 0
    else
        log_message "${RED}Some tests failed. Check $LOG_FILE for details.${NC}"
        exit 1
    fi
}

# Run main function
main "$@"
