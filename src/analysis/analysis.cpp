// Cherry - Static analysis passes implementation.
#include "cherry/analysis/analysis.h"
#include "cherry/core/native_rs.h"

namespace cherry::analysis {

namespace {
bool isPrintable(u8 c) {
    return (c >= 0x20 && c < 0x7F) || c == '\t' || c == '\n' || c == '\r';
}
const char* formatName(bin::Format f) {
    switch (f) {
        case bin::Format::ELF: return "ELF";
        case bin::Format::PE:  return "PE";
        case bin::Format::MachO: return "Mach-O";
        default: return "Unknown";
    }
}
const char* machineName(bin::Machine m) {
    switch (m) {
        case bin::Machine::X86: return "x86";
        case bin::Machine::X64: return "x86-64";
        case bin::Machine::ARM: return "ARM";
        case bin::Machine::ARM64: return "ARM64";
        default: return "Unknown";
    }
}
} // namespace

std::vector<StringHit> extractStrings(const bin::Binary& bin, std::size_t minLen) {
    std::vector<StringHit> out;
    for (const auto& sec : bin.sections()) {
        if (sec.data.empty()) continue;
        const u8* d = sec.data.data();
        std::size_t n = sec.data.size();

        // ASCII runs
        std::size_t i = 0;
        while (i < n) {
            if (isPrintable(d[i])) {
                std::size_t j = i;
                std::string s;
                while (j < n && isPrintable(d[j])) s.push_back((char)d[j++]);
                if (s.size() >= minLen) {
                    StringHit h; h.address = sec.virtualAddress + i;
                    h.value = s; h.length = s.size(); h.ascii = true;
                    out.push_back(std::move(h));
                }
                i = j;
            } else {
                ++i;
            }
        }
        // UTF-16LE runs
        for (std::size_t k = 0; k + 1 < n; ++k) {
            if (d[k] == 0 && k + 1 < n) continue;
            if (isPrintable(d[k]) && d[k+1] == 0) {
                std::size_t j = k; std::string s;
                while (j + 1 < n && isPrintable(d[j]) && d[j+1] == 0) {
                    s.push_back((char)d[j]); j += 2;
                }
                if (s.size() >= minLen) {
                    StringHit h; h.address = sec.virtualAddress + k;
                    h.value = s; h.length = s.size(); h.ascii = false;
                    out.push_back(std::move(h));
                }
                k = j;
            }
        }
    }
    return out;
}

std::vector<Indicator> detectPacking(
        const bin::Binary& bin,
        const std::vector<std::pair<std::string,double>>& entropy) {
    std::vector<Indicator> ind;

    // High-entropy executable sections suggest packing / encryption.
    for (const auto& [name, e] : entropy) {
        const bin::Section* s = bin.sectionByName(name);
        if (!s) continue;
        if (e > 7.2 && s->executable) {
            ind.push_back({"PACKING.HIGH_ENTROPY", "high",
                "section '" + name + "' has entropy " + std::to_string(e) +
                " bits/byte and is executable (likely packed/encrypted)", name});
        } else if (e > 7.5) {
            ind.push_back({"PACKING.HIGH_ENTROPY", "medium",
                "section '" + name + "' has entropy " + std::to_string(e) +
                " bits/byte (likely compressed/encrypted)", name});
        }
    }

    // Writable + executable section (W^X violation) is suspicious.
    for (const auto& s : bin.sections()) {
        if (s.writable && s.executable) {
            ind.push_back({"MEMORY.WX_SECTION", "medium",
                "section '" + s.name + "' is both writable and executable", s.name});
        }
    }

    // Few sections but large raw size -> possible packer stub.
    if (bin.sections().size() <= 3) {
        for (const auto& s : bin.sections()) {
            if (s.rawSize > 100000 && s.executable) {
                ind.push_back({"PACKING.FEW_SECTIONS", "medium",
                    "very few sections with a large executable section (packer stub)", s.name});
            }
        }
    }

    // Unusual section names (UPX etc.)
    for (const auto& s : bin.sections()) {
        if (s.name.rfind("UPX", 0) == 0) {
            ind.push_back({"PACKING.UPX", "high",
                "UPX packer section detected: " + s.name, s.name});
        }
    }

    return ind;
}

Report analyze(const bin::Binary& bin, std::size_t maxStrings) {
    Report r;
    r.path = bin.path();
    r.format = bin.format();
    r.formatName = formatName(bin.format());
    r.machineName = machineName(bin.machine());
    r.is64 = bin.is64();
    r.entry = bin.entryPoint();
    r.imageBase = bin.imageBase();
    r.sections = bin.sections();
    r.imports = bin.imports();
    r.exports = bin.exports();

    // Entropy per section (via Rust FFI kernels when available, else native C++).
    for (const auto& s : bin.sections()) {
        double e = s.data.empty() ? 0.0 : native::entropy(s.data);
        r.sectionEntropy.push_back({s.name, e});
    }

    r.strings = extractStrings(bin);
    if (r.strings.size() > maxStrings) r.strings.resize(maxStrings);

    r.indicators = detectPacking(bin, r.sectionEntropy);

    // Quick CFG stat over the entry function.
    disasm::Arch arch = bin.machine() == bin::Machine::X64 ? disasm::Arch::X64
                     : bin.machine() == bin::Machine::ARM64 ? disasm::Arch::ARM64
                     : disasm::Arch::X86;
    cfg::CFGBuilder cb(bin, arch);
    if (bin.entryPoint()) {
        cfg::Function fn = cb.build(bin.entryPoint());
        r.functionCount = 1;
        r.blockCount = fn.blocks.size();
        for (const auto& b : fn.blocks) r.instructionCount += b.insns.size();
    }

    return r;
}

} // namespace cherry::analysis
