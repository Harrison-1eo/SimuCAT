# SimuCAT Zero-Dependency Offline Makefile (Linux / WSL2 / macOS)
# Mirrors CMakeLists.txt targets so Phase 1 can be built and tested natively
# without requiring CMake or internet access.

CXX ?= c++
AR  ?= ar

CXX20_OK := $(shell printf '\043include <span>\nint main(){}\n' | $(CXX) -std=c++20 -x c++ - -fsyntax-only >/dev/null 2>&1 && echo yes)
ifeq ($(CXX20_OK),)
$(error SimuCAT requires a C++20 compiler with <span>; GCC 10+/Clang 11+ recommended, Ubuntu 20.04 GCC 9 is unsupported)
endif

CXXFLAGS_BASE := -std=c++20 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -pthread -DSIMUCAT_VERSION=\"0.1.0\"
INCLUDES := \
	-Ilibs/ecat_proto/include \
	-Ilibs/ecat_esi/include \
	-Ilibs/ecat_sii/include \
	-Ilibs/ecat_sim/include \
	-Itests/unit

BUILD_MODE ?= debug
ifeq ($(BUILD_MODE),release)
	OPT_FLAGS := -O2 -DNDEBUG
	BUILD_DIR := build/make-release
else ifeq ($(BUILD_MODE),ubsan)
	OPT_FLAGS := -O1 -g -fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
	LDFLAGS_SAN := -fsanitize=undefined
	BUILD_DIR := build/make-ubsan
else ifeq ($(BUILD_MODE),asan)
	OPT_FLAGS := -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
	LDFLAGS_SAN := -fsanitize=address,undefined
	BUILD_DIR := build/make-asan
else
	OPT_FLAGS := -O0 -g
	BUILD_DIR := build/make-debug
endif

CXXFLAGS := $(CXXFLAGS_BASE) -MMD -MP $(OPT_FLAGS) $(INCLUDES)
LDFLAGS  := -pthread $(LDFLAGS_SAN)

PROTO_SRCS := $(wildcard libs/ecat_proto/src/*.cpp)
ESI_SRCS   := $(wildcard libs/ecat_esi/src/*.cpp)
SII_SRCS   := $(wildcard libs/ecat_sii/src/*.cpp)
SIM_SRCS   := $(wildcard libs/ecat_sim/src/*.cpp)
CLI_SRCS   := $(wildcard apps/simucat_cli/src/*.cpp)

PROTO_OBJS := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(PROTO_SRCS))
ESI_OBJS   := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(ESI_SRCS))
SII_OBJS   := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(SII_SRCS))
SIM_OBJS   := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(SIM_SRCS))
CLI_OBJS   := $(patsubst %.cpp,$(BUILD_DIR)/%.o,$(CLI_SRCS))

LIB_PROTO := $(BUILD_DIR)/libecat_proto.a
LIB_ESI   := $(BUILD_DIR)/libecat_esi.a
LIB_SII   := $(BUILD_DIR)/libecat_sii.a
LIB_SIM   := $(BUILD_DIR)/libecat_sim.a
CLI_BIN   := $(BUILD_DIR)/simucat

TEST_BINS := \
	$(BUILD_DIR)/test_ecat_proto \
	$(BUILD_DIR)/test_ecat_esi_sii \
	$(BUILD_DIR)/test_esc_fmmu_dc \
	$(BUILD_DIR)/test_coe_sdo \
	$(BUILD_DIR)/test_cia402_servo \
	$(BUILD_DIR)/test_transport_and_e2e \
	$(BUILD_DIR)/test_hardening \
	$(BUILD_DIR)/test_esc_hardening \
	$(BUILD_DIR)/test_release_gates \
	$(BUILD_DIR)/test_config_hardening \
	$(BUILD_DIR)/test_coe_servo_hardening \
	$(BUILD_DIR)/test_transport_hardening

.PHONY: all libs cli tests check check-local check-ubsan check-asan check-release clean

all: libs cli tests

libs: $(LIB_PROTO) $(LIB_ESI) $(LIB_SII) $(LIB_SIM)

cli: $(CLI_BIN)

tests: $(TEST_BINS)

DEPS := $(PROTO_OBJS:.o=.d) $(ESI_OBJS:.o=.d) $(SII_OBJS:.o=.d) $(SIM_OBJS:.o=.d) $(CLI_OBJS:.o=.d)

-include $(DEPS)

$(BUILD_DIR)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(LIB_PROTO): $(PROTO_OBJS)
	$(AR) rcs $@ $^

$(LIB_ESI): $(ESI_OBJS)
	$(AR) rcs $@ $^

$(LIB_SII): $(SII_OBJS)
	$(AR) rcs $@ $^

$(LIB_SIM): $(SIM_OBJS)
	$(AR) rcs $@ $^

$(CLI_BIN): $(CLI_OBJS) $(LIB_SIM) $(LIB_SII) $(LIB_ESI) $(LIB_PROTO)
	$(CXX) $(LDFLAGS) $(CLI_OBJS) $(LIB_SIM) $(LIB_SII) $(LIB_ESI) $(LIB_PROTO) -o $@

$(BUILD_DIR)/test_%: tests/unit/test_%.cpp $(LIB_SIM) $(LIB_SII) $(LIB_ESI) $(LIB_PROTO)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $< $(LIB_SIM) $(LIB_SII) $(LIB_ESI) $(LIB_PROTO) $(LDFLAGS) -o $@

check-local: all
	@set -e; \
	for t in $(TEST_BINS); do \
		echo "=== Running $$t ==="; \
		$$t; \
	done
	@echo "=== Running CLI demo-lexium3 & L2 PCAP Audit ==="
	python3 tests/integration/test_pcap_auditor.py
	bash tests/integration/cli_contract.sh $(CLI_BIN) $(CURDIR)
	$(CLI_BIN) demo-lexium3 --topology devices/topologies/lexium18me_3axis_csp.yaml --pcap $(BUILD_DIR)/lexium3_csp.pcap --force --cycles 60
	python3 tests/integration/verify_pcap.py $(BUILD_DIR)/lexium3_csp.pcap --expected-lrw-wkc 9 --expected-frmw-wkc 3 --min-lrw 40 --min-coe 1

check: check-local
	@if ! command -v tshark >/dev/null 2>&1; then \
		echo "ERROR: tshark is required for the L2 Wireshark validation; install Wireshark/tshark (or run 'make check-local')." >&2; \
		exit 1; \
	fi
	@tshark -r $(BUILD_DIR)/lexium3_csp.pcap -Y '_ws.malformed' -T fields -e frame.number > $(BUILD_DIR)/tshark_malformed.txt
	@MALFORMED=$$(wc -l < $(BUILD_DIR)/tshark_malformed.txt); \
	echo "=== tshark malformed packets: $$MALFORMED ==="; \
	test "$$MALFORMED" -eq 0

check-ubsan:
	$(MAKE) BUILD_MODE=ubsan check

check-asan:
	$(MAKE) BUILD_MODE=asan check

check-release:
	$(MAKE) BUILD_MODE=release check

clean:
	rm -rf build/make-debug build/make-release build/make-ubsan build/make-asan
