# Convenience wrapper around CMake. `make help` lists targets.
BUILD ?= build
CMAKE_FLAGS ?=

.PHONY: all build test sanitize scenarios site clean help

all: build

build:
	cmake -S . -B $(BUILD) -DCMAKE_BUILD_TYPE=Release $(CMAKE_FLAGS)
	cmake --build $(BUILD) -j

test: build
	ctest --test-dir $(BUILD) --output-on-failure

sanitize:
	cmake -S . -B $(BUILD)-asan -DCMAKE_BUILD_TYPE=Debug -DVMIMON_SANITIZE=ON -DVMIMON_WERROR=ON $(CMAKE_FLAGS)
	cmake --build $(BUILD)-asan -j
	ctest --test-dir $(BUILD)-asan --output-on-failure

scenarios: build
	mkdir -p scenarios
	$(BUILD)/mkscenario --all scenarios

site: build
	python3 -I tools/build_site.py $(BUILD)/vmi-monitor $(BUILD)/mkscenario site _site
	@echo "Preview: python3 -m http.server -d _site 8000"

clean:
	rm -rf $(BUILD) $(BUILD)-asan scenarios _site

help:
	@echo "make build      configure and build (LibVMI backend if libvmi is installed)"
	@echo "make test       build and run unit + end-to-end tests"
	@echo "make sanitize   build and test with ASan/UBSan and -Werror"
	@echo "make scenarios  write synthetic snapshots to ./scenarios"
	@echo "make site       build the demo site into ./_site"
	@echo "make clean      remove build output"
