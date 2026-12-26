// Cherry - Anti-analysis detection implementation.
#include "cherry/analysis/anti_analysis.h"
#include "cherry/analysis/analysis.h"
#include <set>
#include <map>

namespace cherry::analysis {

namespace {
bool starts(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }
}

std::vector<AntiAnalysisFinding> detectAntiAnalysis(const bin::Binary& bin,
                                                    disasm::Arch arch,
                                                    std::size_t maxScan) {
    std::vector<AntiAnalysisFinding> out;
    disasm::Disassembler dec(arch);

    // ---- Structural checks ----
    for (const auto& s : bin.sections()) {
        if (s.executable && s.writable) {
            out.push_back({"STRUCT.WX_SECTION", "self-modifying", "medium",
                "section '" + s.name + "' is writable+executable (self-modifying code potential)",
                s.virtualAddress});
        }
    }
    // Packer stubs: few sections + large high-entropy executable.
    if (bin.sections().size() <= 3) {
        for (const auto& s : bin.sections()) {
            if (s.executable && s.rawSize > 100000) {
                out.push_back({"PACK.STUB", "packing", "medium",
                    "large executable section with few sections (packer stub)", s.virtualAddress});
            }
        }
    }

    // ---- Import-based anti-debug / anti-VM ----
    struct ImpRule { const char* needle; const char* id; const char* cat; const char* sev;
                     const char* desc; };
    static const ImpRule kImp[] = {
        {"ptrace", "ANTI.DEBUG.PTRACE", "anti-debug", "high", "ptrace self-attachment check"},
        {"IsDebuggerPresent", "ANTI.DEBUG.ISDEBUGGER", "anti-debug", "high", "IsDebuggerPresent call"},
        {"CheckRemoteDebuggerPresent", "ANTI.DEBUG.REMOTE", "anti-debug", "high", "remote debugger check"},
        {"NtQueryInformationProcess", "ANTI.DEBUG.NTQIP", "anti-debug", "medium", "process debug port query"},
        {"GetTickCount", "ANTI.EMUL.TICK", "anti-emul", "low", "timing-based emulation check"},
        {"QueryPerformanceCounter", "ANTI.EMUL.PERF", "anti-emul", "medium", "high-res timing check"},
        {"rdtsc", "ANTI.EMUL.RDTSC", "anti-emul", "medium", "RDTSC timing check"},
    };
    for (const auto& im : bin.imports()) {
        for (const auto& r : kImp) {
            if (im.name.find(r.needle) != std::string::npos) {
                out.push_back({r.id, r.cat, r.sev, r.desc, im.address});
            }
        }
    }

    // ---- Instruction-level anti-emulation / anti-debug ----
    std::map<std::string, int> hits;   // id -> count
    std::map<std::string, u64> first; // id -> first address
    std::map<std::string, std::string> meta;

    auto note = [&](const char* id, const char* cat, const char* sev,
                    const std::string& detail, u64 addr) {
        if (!hits.count(id)) first[id] = addr;
        ++hits[id];
        meta[id] = std::string(cat) + "|" + sev + "|" + detail;
    };

    // Track previous instruction for opaque-predicate heuristic.
    std::string prevMnem, prevPrevMnem;

    for (const auto& sec : bin.sections()) {
        if (!sec.executable || sec.data.empty()) continue;
        std::size_t n = std::min<std::size_t>(sec.data.size(), maxScan);
        std::size_t off = 0;
        while (off < n) {
            auto ins = dec.decode(sec.data.data() + off, n - off, sec.virtualAddress + off);
            if (!ins.valid || ins.length == 0) { ++off; continue; }
            const std::string& m = ins.mnemonic;
            u64 addr = ins.address;

            if (m == "rdtsc" || m == "rdtscp")
                note("ANTI.EMUL.RDTSC", "anti-emul", "medium", "timestamp counter timing check", addr);
            else if (m == "cpuid")
                note("ANTI.VM.CPUID", "anti-vm", "medium", "CPUID (vendor/hypervisor leaf) probe", addr);
            else if (m == "int3" || m == "icebp")
                note("ANTI.DEBUG.EXCEPTION", "anti-debug", "low", "software breakpoint / ICE trap", addr);
            else if (m == "ud2" || m == "hlt")
                note("OBFUS.TRAP", "obfuscation", "low", "illegal-instruction trap (exception obfuscation)", addr);
            else if (m == "in" || m == "out")
                note("ANTI.VM.PORT", "anti-vm", "medium", "I/O port access (VM detection)", addr);
            else if (m == "sgdt" || m == "sidt" || m == "sldt" || m == "smsw" || m == "str")
                note("ANTI.VM.DESCR", "anti-vm", "high", "descriptor-table read (VM detection)", addr);
            else if (m == "div" || m == "idiv")
                note("OBFUS.EXCEPTION", "obfuscation", "info", "possible divide-by-zero exception trick", addr);

            // Opaque predicate heuristic: xor r,r / test r,r followed by jcc.
            if ((starts(m, "xor") || starts(m, "test")) &&
                (prevMnem == "xor" || prevMnem == "test")) {
                // could be a constant-false/true branch setup
            }
            if (!m.empty() && m[0] == 'j' && (prevMnem == "test" || prevMnem == "xor") &&
                (prevPrevMnem == "xor" || prevPrevMnem == "mov")) {
                note("OBFUS.OPAQUE", "obfuscation", "low",
                     "possible opaque predicate (self-test branch)", addr);
            }

            prevPrevMnem = prevMnem;
            prevMnem = m;
            off += ins.length;
        }
    }

    for (const auto& [id, count] : hits) {
        const std::string& m = meta[id];
        std::string cat = m.substr(0, m.find('|'));
        std::string rest = m.substr(m.find('|') + 1);
        std::string sev = rest.substr(0, rest.find('|'));
        std::string desc = rest.substr(rest.find('|') + 1);
        out.push_back({id, cat, sev,
                       desc + "  (x" + std::to_string(count) + ")", first[id]});
    }

    return out;
}

} // namespace cherry::analysis
