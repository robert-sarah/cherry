// Cherry - Advanced analysis: decompiler-lite, cross-references, MITRE mapping.
#pragma once

#include "../core/types.h"
#include "../bin/binary.h"
#include "../cfg/cfg.h"
#include "../disasm/disassembler.h"
#include "analysis.h"
#include <vector>
#include <string>

namespace cherry::analysis {

// A cross-reference (who points at what).
struct Xref {
    u64 from = 0;
    u64 to = 0;
    enum class Kind { Call, Jump, String, Data } kind;
    std::string detail;
};

// A MITRE ATT&CK mapping derived from imports / strings / syscalls.
struct MitreFinding {
    std::string techniqueId;   // e.g. T1055
    std::string tactic;        // e.g. Defense Evasion
    std::string name;
    std::string evidence;
    std::string severity;
};

// Lift a function into C-like pseudocode (decompiler-lite).
std::string decompile(const bin::Binary& bin, u64 funcAddr,
                      disasm::Arch arch, const std::string& funcName = "sub");

// Find call / branch / string cross-references in executable code.
std::vector<Xref> findXrefs(const bin::Binary& bin, disasm::Arch arch,
                            std::size_t maxScan = 1 << 20);

// Map observed indicators/imports to MITRE ATT&CK techniques.
std::vector<MitreFinding> mapMitre(const bin::Binary& bin, const Report& rep);

} // namespace cherry::analysis
