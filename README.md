# 🍒 Cherry — Advanced Binary Analysis & Reverse-Engineering Framework

[![CI](https://github.com/robert-sarah/cherry/actions/workflows/ci.yml/badge.svg)](https://github.com/robert-sarah/cherry/actions/workflows/ci.yml)
[![Release](https://github.com/robert-sarah/cherry/actions/workflows/release.yml/badge.svg)](https://github.com/robert-sarah/cherry/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Language](https://img.shields.io/badge/language-C%2B%2B23-blue)
![Tests](https://img.shields.io/badge/tests-6%20suites-success)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)
[![Release](https://img.shields.io/github/v/release/robert-sarah/cherry?include_prereleases)](https://github.com/robert-sarah/cherry/releases)

Cherry is a professional-grade, multi-language reverse-engineering framework for
static analysis of executables. Give it a binary; it returns structure,
disassembly, control-flow, entropy, packing indicators and an exportable report —
**without ever executing the file**.

> **Defensive by design.** Cherry is an *analysis* tool: it parses, disassembles,
> and reasons about binaries for malware analysis, vulnerability research and
> interoperability work. It does not generate exploits or malware.

---

## Architecture

| Layer | Language | Role |
|---|---|---|
| **Core engine** | C++23 | Binary parsing (ELF/PE/Mach-O), x86-64 + AArch64 decoders, CFG, **dynamic-analysis emulator**, static analysis, reports |
| **Acceleration** | Rust (`extern "C"` FFI) | Entropy, byte histograms, string scanning, CRC-32, pattern search |
| **GUI** | C++ / Qt6 + OpenGL | Wireshark-like dockable workspace with GPU-rendered CFG (GLSL) |
| **Signature DB** | C / SQLite | YARA-like rules, malware families, MITRE ATT&CK correlation |
| **Build** | CMake (+ portable Makefile) | Professional build with optional feature toggles |

```
cherry/
├── include/cherry/         Public headers (core, bin, disasm, cfg, analysis, report, db)
├── src/                    Core engine implementation
│   ├── bin/                ELF / PE / Mach-O parsers
│   ├── disasm/             Table-driven x86-64 decoder (REX/ModRM/SIB/disp/imm)
│   ├── cfg/                Control-flow-graph recovery (recursive descent + edges)
│   ├── emu/                Dynamic-analysis emulator (x86-64 + ARM64)
│   ├── sym/                Symbolic execution (concolic + multi-state fork/merge)
│   ├── taint/              Advanced taint analysis (sources/sinks/flows)
│   ├── analysis/           Strings, entropy, packing, decompiler, xrefs, MITRE, anti-analysis
│   ├── report/             Text / Markdown / JSON rendering
│   └── db/                 SQLite signature database
├── gui/                    Qt6 GUI (dockable panes, OpenGL CFG widget)
│   └── resources/shaders/  GLSL vertex/fragment shaders for graph rendering
├── native-rs/              Rust FFI acceleration crate (staticlib)
├── tests/                  Unit tests (decoder, entropy, CRC, strings)
└── Makefile / CMakeLists.txt
```

---

## What works today (core — built and tested)

- **x86-64 decoder** — length-accurate across legacy prefixes, REX, ModRM, SIB,
  displacement and immediate. Covers the core integer set plus the extended
  two-byte map (`bt/bts/btr/btc`, `cmpxchg`, `xadd`, `bsf/bsr`, `ud2`, string
  ops, `loop`, common SSE) and resolves branch targets.
- **AArch64 (ARM64) decoder** — fixed-width 32-bit decode across the four
  integer groups: data-processing-immediate (`adr/adrp`, `add/sub`, logical,
  `mov` wide, bitfield, `extr`), branches (`b/bl`, `b.cond`, `cbz/cbnz`,
  `tbz/tbnz`, `br/blr/ret`, exceptions), loads/stores (`ldr/str`, `ldp/stp`,
  pre/post-index **and register-offset addressing**) and data-processing-register
  (logical incl. `bic/orn/eon/bics`, add/sub, `csel` family, mul/div, shifts).
  Rich aliases (`mov`, `neg/negs`, `mvn`, `tst`, `cmp`, `cmn`, `mul`).
  **SIMD/FP scalar** decode (`fmov/fadd/fsub/fmul/fdiv/fcmp/fabs/fneg/fsqrt/
  fmadd/fmsub/fnmadd/fnmsub`, `frint*`, `fcvt`, FMOV general) + a representative
  ASIMD vector subset. Branch targets resolved.
- **ELF / PE / Mach-O parsers** — headers, sections, symbols, imports, exports,
  relocations, VA↔offset mapping.
- **Dynamic-analysis emulator** — real decode-and-interpret engines for **x86-64
  and AArch64**: permission-checked virtual memory, byte-level taint, full
  dynamic trace (exec / mem / branch / call / return / syscall / fault),
  architecture flag semantics, call/ret stack model, and breakpoints.
- **Symbolic execution (concolic)** — expression DAG over bit-vectors,
  constant-folding/algebraic simplification, path-condition collection, a
  bounded solver, and a concolic executor that finds inputs flipping branches.
- **Multi-state symbolic engine (fork/merge)** — explores real decoded
  instructions, forks on every conditional branch, prunes infeasible paths with
  the solver, and merges states at join points using if-then-else expressions
  (bounded BFS exploration with path-signature dedup).
- **Anti-emulation / obfuscation detection** — flags timing checks (rdtsc),
  VM/debugger probes (cpuid, descriptor-table reads, ptrace, IsDebuggerPresent),
  exception obfuscation (int3, ud2, div0), opaque predicates, self-modifying
  (W^X) sections and packer stubs.
- **Advanced taint analysis** — labelled sources (inputs) and sinks (syscalls /
  stores / calls), propagation riding on the emulator, and source→sink flow
  reports with provenance.
- **Decompiler-lite** — lifts functions into C-like pseudocode.
- **Cross-reference analysis** — call/jump/string xrefs across executable code.
- **MITRE ATT&CK mapping** — maps imports/strings/indicators to techniques
  (T1055 Process Injection, T1059 Command Interpreter, T1071 C2, ...).
- **CFG recovery** — recursive-descent disassembly, basic-block splitting at
  leaders, typed edges (true/false/jump/fall-through), Graphviz DOT export.
  Works for both x86-64 and AArch64 via the `Disassembler` facade.
- **Static analysis** — ASCII + UTF-16 string extraction, per-section entropy,
  packing/obfuscation indicators (high-entropy exec, W^X violations, UPX).
- **Reports** — human text, Markdown, and JSON.
- **CLI** — `analyze`, `info`, `disasm`, `cfg`, `strings`, `entropy`, `selftest`.

### Quick start

```bash
cd cherry
make                 # build the core + CLI (no external deps)
./cherry selftest     # run built-in decoder tests
./cherry analyze /bin/ls
./cherry disasm /bin/ls 0x6d30
./cherry cfg /bin/ls 0x6d30 > cfg.dot
./cherry strings /bin/ls
./cherry emulate /bin/ls 0x6d30 --steps 25   # dynamic execution + trace
./cherry decompile /bin/ls 0x6d30            # C-like pseudocode
./cherry xrefs /bin/ls                      # cross-references
./cherry mitre /bin/ls                      # MITRE ATT&CK mapping
./cherry antianalysis /bin/ls                # anti-emulation / obfuscation
./cherry symexec /bin/ls 0x6d30              # multi-state symbolic execution
```

### Professional build (CMake)

```bash
cmake -B build -DCHERRY_BUILD_GUI=ON -DCHERRY_BUILD_RUST=ON -DCHERRY_BUILD_SQLITE=ON
cmake --build build -j
```

Feature toggles: `CHERRY_BUILD_GUI`, `CHERRY_BUILD_RUST`, `CHERRY_BUILD_SQLITE`,
`CHERRY_BUILD_TESTS`.

---

## Components requiring their toolchain

These are complete, real source — they compile against their SDK:

- **GUI (`gui/`)** — requires **Qt6 (Widgets, OpenGLWidgets)** + OpenGL.
  Build with `CHERRY_BUILD_GUI=ON`. The CFG widget loads `cfg.vert` / `cfg.frag`
  for GPU node/edge rendering with pan/zoom and block selection.
- **Rust FFI (`native-rs/`)** — requires **cargo**. Builds a `staticlib` linked
  into the core as `CHERRY_HAS_RUST`. Without it the core uses identical C++
  fallbacks (verified by unit tests).
- **SQLite DB (`src/db/`)** — requires **SQLite3**. Enables the signature /
  MITRE ATT&CK correlation layer (`CHERRY_HAS_SQLITE`).

---

## The decoder in one example

Input bytes `48 8B 45 F8` at `0x1000`:

```
0x000000001000  488b45f8    mov   rax, [rbp-0x8]
```

REX (`48`, W=1) + opcode `8B` (mov r64 ← r/m64) + ModRM `45` (mod=1, rm=5 →
`[rbp+disp8]`) + disp `F8` (−8). Length 4, two operands, memory base/disp
recovered — exactly what a real disassembler produces.

---

## Testing

```bash
make test                     # CLI selftest
g++ -std=c++23 -Iinclude -o t tests/test_decoder.cpp src/disasm/x86decoder.cpp \
    src/analysis/analysis.cpp src/bin/*.cpp src/cfg/cfg.cpp src/report/report.cpp && ./t
```

Unit tests cover: basic decode, SIB+displacement recovery, full-function decode
with branch-target resolution, entropy (uniform/constant), string counting, and
the CRC-32 reference vector `0xCBF43926` for `"123456789"`.

---

_Cherry — because understanding a binary shouldn't require trusting it._
