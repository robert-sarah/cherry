// Cherry - Advanced Binary Analysis Framework : command-line front-end.
#include "cherry/bin/binary.h"
#include "cherry/disasm/disassembler.h"
#include "cherry/cfg/cfg.h"
#include "cherry/emu/x86_emulator.h"
#include "cherry/analysis/analysis.h"
#include "cherry/analysis/advanced.h"
#include "cherry/analysis/anti_analysis.h"
#include "cherry/sym/symengine.h"
#include "cherry/report/report.h"

#include <iostream>
#include <fstream>
#include <cstring>

using namespace cherry;

namespace {

void banner() {
    std::cout <<
    "   ____ _                                      \n"
    "  / ___| |__   __ _ _ __   __ _  ___ _ __      \n"
    " | |   | '_ \\ / _` | '_ \\ / _` |/ _ \\ '__| \n"
    " | |___| | | | (_| | | | | (_| |  __/ |        \n"
    "  \\____|_| |_|\\__,_|_| |_|\\__, |\\___|_|     \n"
    "                          |___/                 \n"
    "  Advanced Binary Analysis & RE Framework\n"
    "  --------------------------------------\n";
}

void usage() {
    banner();
    std::cout <<
    "usage: cherry <command> <file> [options]\n\n"
    "commands:\n"
    "  analyze <file>            full analysis report (default text)\n"
    "  analyze <file> --md       Markdown report\n"
    "  analyze <file> --json     JSON report\n"
    "  info <file>               headers / sections / imports summary\n"
    "  disasm <file> [addr]      disassemble at virtual address (default entry)\n"
    "  cfg <file> [addr]         recover CFG and emit DOT\n"
    "  strings <file>            extract strings\n"
    "  entropy <file>            per-section entropy\n"
    "  emulate <file> [addr] [--steps N]  dynamic execution + trace (x86-64)\n"
    "  decompile <file> [addr]   decompile function to C-like pseudocode\n"
    "  xrefs <file>              cross-reference (call/jump) analysis\n"
    "  mitre <file>              MITRE ATT&CK behavior mapping\n"
    "  antianalysis <file>       anti-emulation / obfuscation detection\n"
    "  symexec <file> [addr]     multi-state symbolic execution (fork/merge)\n"
    "  selftest                  run built-in decoder tests\n";
}

disasm::Arch archOf(const bin::Binary& b) {
    switch (b.machine()) {
        case bin::Machine::X64:   return disasm::Arch::X64;
        case bin::Machine::ARM64: return disasm::Arch::ARM64;
        case bin::Machine::ARM:   return disasm::Arch::ARM64;
        default: return disasm::Arch::X86;
    }
}

int cmdInfo(const std::string& path) {
    auto b = bin::Binary::load(path);
    auto r = analysis::analyze(*b);
    std::cout << report::toText(r);
    return 0;
}

int cmdAnalyze(const std::string& path, const std::string& mode) {
    auto b = bin::Binary::load(path);
    auto r = analysis::analyze(*b);
    if (mode == "json") std::cout << report::toJson(r);
    else if (mode == "md") std::cout << report::toMarkdown(r);
    else std::cout << report::toText(r);
    return 0;
}

int cmdStrings(const std::string& path) {
    auto b = bin::Binary::load(path);
    auto strs = analysis::extractStrings(*b);
    for (const auto& s : strs)
        std::cout << hex(s.address) << "  " << s.value << "\n";
    std::cout << "-- " << strs.size() << " strings\n";
    return 0;
}

int cmdEntropy(const std::string& path) {
    auto b = bin::Binary::load(path);
    for (const auto& s : b->sections()) {
        double e = s.data.empty() ? 0.0 : bin::entropy(s.data);
        std::cout << std::left << std::setw(22) << s.name
                  << " addr=" << hex(s.virtualAddress)
                  << "  size=" << std::right << std::setw(8) << s.rawSize
                  << "  entropy=" << std::fixed << std::setprecision(3) << e << "\n";
    }
    return 0;
}

int cmdDisasm(const std::string& path, u64 addr, std::size_t count) {
    auto b = bin::Binary::load(path);
    if (addr == 0) addr = b->entryPoint();
    disasm::Disassembler dec(archOf(*b));
    ByteSpan span = b->bytesAt(addr, 4096);
    if (span.empty()) {
        std::cerr << "no mapped bytes at " << hex(addr) << "\n";
        return 1;
    }
    auto insns = dec.decodeBlock(span.data(), span.size(), addr, count ? count : 64);
    for (const auto& i : insns) {
        std::cout << hex(i.address, 12) << "  "
                  << std::left << std::setw(22)
                  << hexBytes(i.bytes, i.bytes + i.length)
                  << std::left << std::setw(10) << i.mnemonic
                  << i.opStr << "\n";
    }
    return 0;
}

int cmdCfg(const std::string& path, u64 addr) {
    auto b = bin::Binary::load(path);
    if (addr == 0) addr = b->entryPoint();
    cfg::CFGBuilder cb(*b, archOf(*b));
    cfg::Function fn = cb.build(addr);
    std::cerr << "function " << hex(fn.start) << ": "
              << fn.blocks.size() << " blocks\n";
    std::cout << fn.toDOT(false);
    return 0;
}

int cmdEmulate(const std::string& path, u64 addr, std::size_t steps) {
    auto b = bin::Binary::load(path);
    emu::X86Emulator emu;
    // Map every data-bearing section into emulated memory with real permissions.
    for (const auto& s : b->sections()) {
        if (s.data.empty()) continue;
        u8 perm = emu::PermR | (s.executable ? emu::PermX : 0) | (s.writable ? emu::PermW : 0);
        emu.memory().mapBuffer(s.virtualAddress, s.data.data(), s.data.size(), perm);
    }
    if (addr == 0) addr = b->entryPoint();
    emu.setupStack(0x7F000000, 0x100000);
    emu.state().rip = addr;
    std::size_t n = emu.run(steps ? steps : 200);
    std::cout << "executed " << n << " instructions from " << hex(addr) << "\n";
    std::cout << "--------------------------------------------\n";
    std::cout << emu.trace().dump(120);
    std::cout << "--------------------------------------------\n";
    std::cout << emu.dumpState();
    return 0;
}

int cmdDecompile(const std::string& path, u64 addr) {
    auto b = bin::Binary::load(path);
    if (addr == 0) addr = b->entryPoint();
    disasm::Arch arch = b->machine() == bin::Machine::ARM64 ? disasm::Arch::ARM64
                        : (b->machine() == bin::Machine::X64 ? disasm::Arch::X64 : disasm::Arch::X86);
    std::cout << analysis::decompile(*b, addr, arch, "function");
    return 0;
}

int cmdXrefs(const std::string& path) {
    auto b = bin::Binary::load(path);
    disasm::Arch arch = b->machine() == bin::Machine::ARM64 ? disasm::Arch::ARM64
                        : (b->machine() == bin::Machine::X64 ? disasm::Arch::X64 : disasm::Arch::X86);
    auto xrefs = analysis::findXrefs(*b, arch);
    std::cout << "# cross-references (" << xrefs.size() << ")\n";
    std::size_t shown = 0;
    for (const auto& x : xrefs) {
        if (shown++ > 200) { std::cout << "  ... " << (xrefs.size()-200) << " more\n"; break; }
        std::cout << "  " << hex(x.from) << "  ->  " << hex(x.to)
                  << "   [" << (x.kind == analysis::Xref::Kind::Call ? "call" : "jump")
                  << "]  " << x.detail << "\n";
    }
    return 0;
}

int cmdMitre(const std::string& path) {
    auto b = bin::Binary::load(path);
    auto rep = analysis::analyze(*b);
    auto findings = analysis::mapMitre(*b, rep);
    std::cout << "# MITRE ATT&CK mapping (" << findings.size() << " findings)\n";
    for (const auto& f : findings) {
        std::cout << "  [" << f.severity << "] " << f.techniqueId << "  " << f.name
                  << "  (" << f.tactic << ")  evidence: " << f.evidence << "\n";
    }
    return 0;
}

int cmdAntiAnalysis(const std::string& path) {
    auto b = bin::Binary::load(path);
    disasm::Arch arch = b->machine() == bin::Machine::ARM64 ? disasm::Arch::ARM64
                        : (b->machine() == bin::Machine::X64 ? disasm::Arch::X64 : disasm::Arch::X86);
    auto findings = analysis::detectAntiAnalysis(*b, arch);
    std::cout << "# anti-analysis detection (" << findings.size() << " findings)\n";
    for (const auto& f : findings) {
        std::cout << "  [" << f.severity << "] " << f.id << "  (" << f.category << ")  "
                  << f.detail << (f.address ? "  @" + hex(f.address) : "") << "\n";
    }
    return 0;
}

int cmdSymExec(const std::string& path, u64 addr) {
    auto b = bin::Binary::load(path);
    if (addr == 0) addr = b->entryPoint();
    disasm::Arch arch = b->machine() == bin::Machine::ARM64 ? disasm::Arch::ARM64
                        : (b->machine() == bin::Machine::X64 ? disasm::Arch::X64 : disasm::Arch::X86);
    sym::SymEngine e(*b, arch);
    // Treat the first argument register as a symbolic input.
    e.addSymbolicInput((int)disasm::Reg::RDI, "input", 0);
    auto r = e.explore(addr, 128, 256, true);
    std::cout << r.dump();
    return 0;
}

int cmdSelfTest() {
    // Encode a small x86-64 function and verify the decoder.
    // sub_1000:
    //   55                push rbp
    //   48 89 e5          mov  rbp, rsp
    //   48 83 ec 10       sub  rsp, 0x10
    //   89 7d fc          mov  [rbp-4], edi
    //   83 7d fc 00       cmp  dword [rbp-4], 0
    //   75 07             jne  +7
    //   b8 01 00 00 00    mov  eax, 1
    //   eb 05             jmp  +5
    //   b8 00 00 00 00    mov  eax, 0
    //   c9                leave
    //   c3                ret
    const u8 code[] = {
        0x55,
        0x48, 0x89, 0xE5,
        0x48, 0x83, 0xEC, 0x10,
        0x89, 0x7D, 0xFC,
        0x83, 0x7D, 0xFC, 0x00,
        0x75, 0x07,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0xEB, 0x05,
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0xC9,
        0xC3
    };
    disasm::X86Decoder dec(disasm::Arch::X64);
    auto insns = dec.decodeBlock(code, sizeof code, 0x1000);
    std::cout << "selftest: decoded " << insns.size() << " instructions\n";
    int failures = 0;
    auto expect = [&](std::size_t idx, const char* mnem) {
        if (idx >= insns.size() || insns[idx].mnemonic != mnem) {
            std::cout << "  FAIL [" << idx << "] expected '" << mnem << "' got '"
                      << (idx < insns.size() ? insns[idx].mnemonic : "<none>") << "'\n";
            ++failures;
        }
    };
    expect(0, "push"); expect(1, "mov"); expect(2, "sub");
    expect(3, "mov"); expect(4, "cmp"); expect(5, "jne");
    expect(6, "mov"); expect(7, "jmp"); expect(8, "mov");
    expect(9, "leave"); expect(10, "ret");

    // Verify branch target resolution for the jne at 0x100f.
    // jne is at address 0x1000+15=0x100f? compute from lengths.
    u64 sum = 0;
    for (std::size_t i = 0; i < 5 && i < insns.size(); ++i) sum += insns[i].length;
    u64 jneAddr = 0x1000 + sum;
    // jne rel8 = +7 from end of jne (2 bytes) -> target = jneAddr+2+7 = jneAddr+9
    if (insns.size() > 5 && insns[5].targetValid) {
        u64 want = insns[5].address + insns[5].length + 7;
        if (insns[5].target != want) {
            std::cout << "  FAIL jne target " << hex(insns[5].target)
                      << " != " << hex(want) << "\n"; ++failures;
        }
    }
    (void)jneAddr;

    if (failures == 0) std::cout << "selftest: ALL TESTS PASSED\n";
    else std::cout << "selftest: " << failures << " FAILURES\n";
    return failures == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) { usage(); return 1; }
    std::string cmd = argv[1];

    try {
        if (cmd == "selftest") return cmdSelfTest();
        if (cmd == "help" || cmd == "-h" || cmd == "--help") { usage(); return 0; }
        if (argc < 3) { usage(); return 1; }
        std::string file = argv[2];

        if (cmd == "analyze") {
            std::string mode = (argc > 3 && std::string(argv[3]) == "--json") ? "json"
                             : (argc > 3 && std::string(argv[3]) == "--md")   ? "md" : "text";
            return cmdAnalyze(file, mode);
        } else if (cmd == "info") {
            return cmdInfo(file);
        } else if (cmd == "strings") {
            return cmdStrings(file);
        } else if (cmd == "entropy") {
            return cmdEntropy(file);
        } else if (cmd == "disasm") {
            u64 addr = (argc > 3) ? std::strtoull(argv[3], nullptr, 0) : 0;
            return cmdDisasm(file, addr, 64);
        } else if (cmd == "cfg") {
            u64 addr = (argc > 3) ? std::strtoull(argv[3], nullptr, 0) : 0;
            return cmdCfg(file, addr);
        } else if (cmd == "emulate") {
            u64 addr = 0; std::size_t steps = 0;
            for (int i = 3; i < argc; ++i) {
                std::string a = argv[i];
                if (a == "--steps" && i + 1 < argc) steps = std::strtoull(argv[++i], nullptr, 0);
                else addr = std::strtoull(a.c_str(), nullptr, 0);
            }
            return cmdEmulate(file, addr, steps);
        } else if (cmd == "decompile") {
            u64 addr = (argc > 3) ? std::strtoull(argv[3], nullptr, 0) : 0;
            return cmdDecompile(file, addr);
        } else if (cmd == "xrefs") {
            return cmdXrefs(file);
        } else if (cmd == "mitre") {
            return cmdMitre(file);
        } else if (cmd == "antianalysis") {
            return cmdAntiAnalysis(file);
        } else if (cmd == "symexec") {
            u64 addr = (argc > 3) ? std::strtoull(argv[3], nullptr, 0) : 0;
            return cmdSymExec(file, addr);
        } else {
            std::cerr << "unknown command: " << cmd << "\n";
            usage();
            return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
}
