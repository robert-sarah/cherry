# Cherry - Advanced Binary Analysis Framework
# Portable Makefile (no external deps for the core engine).
# The professional build system is CMake (see CMakeLists.txt).

CXX      ?= g++
CXXFLAGS ?= -std=c++2b -O2 -Wall -Wextra -Iinclude
LDFLAGS  ?=

SRC := $(wildcard src/*.cpp src/bin/*.cpp src/disasm/*.cpp src/cfg/*.cpp src/analysis/*.cpp src/report/*.cpp src/emu/*.cpp src/sym/*.cpp src/taint/*.cpp)
# NOTE: src/db/signatures.cpp requires SQLite3; build it via CMake (CHERRY_BUILD_SQLITE).
OBJ := $(SRC:.cpp=.o)

BIN := cherry

.PHONY: all clean test check

all: $(BIN)

$(BIN): $(OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJ) $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

test: $(BIN)
	./$(BIN) selftest

check:
	CXX=$(CXX) bash scripts/run_tests.sh

clean:
	rm -f $(OBJ) $(BIN)
