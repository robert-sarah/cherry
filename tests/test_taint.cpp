// Cherry - Taint analysis tests: source -> sink flow detection.
#include <cstdio>
#include "cherry/taint/taint.h"

using namespace cherry;
using namespace cherry::emu;

static int g_fail = 0;
#define CHECK(cond, msg) do { if (!(cond)) { std::printf("  FAIL: %s\n", msg); ++g_fail; } } while (0)

int main() {
    std::printf("=== Cherry taint analysis tests ===\n");

    // Program: rbx = 0x5000; rax = rdi (tainted input); [rbx] = rax; ret
    //   48 BB 00 50 00 00 00 00 00 00   mov rbx, 0x5000
    //   48 89 F8                         mov rax, rdi
    //   48 89 03                         mov [rbx], rax
    //   C3                               ret
    const u8 code[] = {
        0x48,0xBB,0x00,0x50,0x00,0x00,0x00,0x00,0x00,0x00,
        0x48,0x89,0xF8,
        0x48,0x89,0x03,
        0xC3
    };

    X86Emulator emu;
    emu.loadCode(0x1000, code, sizeof code, 0x1000);
    emu.setupStack(0x7F000000, 0x10000);
    emu.memory().map(0x5000, 0x1000, PermW | PermR);   // output buffer (sink)

    taint::TaintAnalyzer ta(emu);
    ta.addSource("netbuf", (u64)disasm::Reg::RDI, false);   // input arrives in RDI
    ta.addStoreSink("outfile", 0x5000);                     // data leaves at [0x5000]

    emu.state().set(disasm::Reg::RDI, 0x4142434445464748ULL);
    std::size_t steps = ta.run(1000);

    std::printf("%s", ta.report().c_str());
    CHECK(steps > 0, "emulator stepped");
    CHECK(!ta.flows().empty(), "a taint flow was detected");
    if (!ta.flows().empty()) {
        CHECK(ta.flows()[0].source == "netbuf", "flow source is netbuf");
        CHECK(ta.flows()[0].sink == "outfile", "flow sink is outfile");
    }
    CHECK(emu.memory().taintAt(0x5000) != 0, "stored byte is tainted");

    if (g_fail == 0) std::printf("ALL TAINT TESTS PASSED\n");
    else std::printf("%d FAILURES\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
