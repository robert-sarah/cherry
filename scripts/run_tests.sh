#!/usr/bin/env bash
# Cherry - build and run all unit-test suites.
set -u
cd "$(dirname "$0")/.."
CXX=${CXX:-g++}
FLAGS="-std=c++2b -O2 -Iinclude"

pass=0; fail=0
run() {
  local name="$1"; shift
  echo "=== $name ==="
  if "$CXX" $FLAGS -o "/tmp/cherry_t_$name" "$@" 2>/tmp/cherry_t_$name.log; then
    if "/tmp/cherry_t_$name"; then
      echo "PASS: $name"; pass=$((pass+1))
    else
      echo "FAIL: $name (runtime)"; fail=$((fail+1)); sed -n '1,20p' /tmp/cherry_t_$name.log
    fi
  else
    echo "FAIL: $name (compile)"; fail=$((fail+1)); sed -n '1,30p' /tmp/cherry_t_$name.log
  fi
}

run decoder    tests/test_decoder.cpp    src/disasm/*.cpp src/analysis/*.cpp src/bin/*.cpp src/cfg/*.cpp src/report/*.cpp src/emu/*.cpp
run emulator   tests/test_emulator.cpp   src/emu/*.cpp src/disasm/*.cpp
run symbolic   tests/test_symbolic.cpp   src/sym/symbolic.cpp
run arm64emu   tests/test_arm64_emu.cpp  src/emu/*.cpp src/disasm/*.cpp
run taint      tests/test_taint.cpp      src/taint/*.cpp src/emu/*.cpp src/disasm/*.cpp
run symengine  tests/test_symengine.cpp  src/sym/*.cpp src/disasm/*.cpp src/bin/*.cpp

echo
echo "=================================="
echo "  TEST SUMMARY: $pass passed, $fail failed"
echo "=================================="
[ "$fail" -eq 0 ]
