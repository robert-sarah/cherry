#!/usr/bin/env bash
# Cherry - cross-compile a Windows cherry.exe from Linux using MinGW-w64.
# Requires: x86_64-w64-mingw32-g++ (apt install mingw-w64)
set -e
MINGW=${MINGW:-x86_64-w64-mingw32-g++}
if ! command -v "$MINGW" >/dev/null 2>&1; then
    echo "MinGW-w64 not found. Install it (e.g. apt install mingw-w64) and retry."
    exit 1
fi
echo "Building cherry.exe with $MINGW ..."
"$MINGW" -std=c++23 -O2 -static -static-libgcc -static-libstdc++ \
    -Iinclude \
    src/*.cpp src/bin/*.cpp src/disasm/*.cpp src/cfg/*.cpp \
    src/analysis/*.cpp src/report/*.cpp src/emu/*.cpp src/sym/*.cpp src/taint/*.cpp \
    -o cherry.exe
echo "Built: cherry.exe"
