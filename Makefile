.PHONY: all build clean check setup run help

all: build

build:
	@echo "Building VMI Monitor..."
	@cd build && $(MAKE)
	@echo "Build complete: build/vmi_monitor"

clean:
	@echo "Cleaning build files..."
	@cd build && $(MAKE) clean
	@rm -f build/vmi_monitor

rebuild: clean build

check:
	@./check.sh

setup:
	@./setup_vm.sh

run:
	@./run.sh

help:
	@echo "VMI Monitor - Makefile Commands"
	@echo ""
	@echo "  make build    - Build the VMI monitor"
	@echo "  make clean    - Clean build files"
	@echo "  make rebuild  - Clean and rebuild"
	@echo "  make check    - Verify system dependencies"
	@echo "  make setup    - Create a new VM"
	@echo "  make run      - Run VMI monitor"
	@echo "  make help     - Show this help"
	@echo ""
	@echo "Manual usage:"
	@echo "  ./check.sh              - Check system requirements"
	@echo "  ./setup_vm.sh [name]    - Setup VM"
	@echo "  ./run.sh [name]         - Run VMI monitor on VM"
	@echo "  ./build/vmi_monitor --help  - Show all options"
