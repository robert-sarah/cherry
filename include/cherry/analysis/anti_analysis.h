// Cherry - Anti-emulation / anti-analysis / obfuscation detection.
// Scans code and structure for tricks malware uses to evade analysis:
// timing checks, VM/debugger detection, exception obfuscation, opaque
// predicates, self-modifying code, junk/dead code and packing stubs.
#pragma once

#include "../core/types.h"
#include "../bin/binary.h"
#include "../disasm/disassembler.h"
#include <vector>
#include <string>

namespace cherry::analysis {

struct AntiAnalysisFinding {
    std::string id;         // e.g. "ANTI.EMUL.RDTSC"
    std::string category;   // anti-debug / anti-vm / anti-emul / obfuscation / packing
    std::string severity;   // info | low | medium | high
    std::string detail;
    u64 address = 0;        // where observed (0 = structural)
};

// Detect anti-analysis behaviours in a binary.
std::vector<AntiAnalysisFinding> detectAntiAnalysis(const bin::Binary& bin,
                                                    disasm::Arch arch,
                                                    std::size_t maxScan = 1 << 20);

} // namespace cherry::analysis
