// Cherry - AArch64 emulator tests: arithmetic, flags, conditional branch.
#include <cstdio>
#include "cherry/emu/arm64_emulator.h"

using namespace cherry;
using namespace cherry::emu;

static int g_fail = 0;
#define CHECK(cond, msg) do { if (!(cond)) { std::printf("  FAIL: %s\n", msg); ++g_fail; } } while (0)

static void run(u64 base, const u32* words, std::size_t n, Arm64Emulator& emu,
                std::size_t steps = 1000) {
    u8 bytes[64];
    for (std::size_t i = 0; i < n; ++i) {
        bytes[i*4+0] = (u8)(words[i] & 0xFF);
        bytes[i*4+1] = (u8)((words[i] >> 8) & 0xFF);
        bytes[i*4+2] = (u8)((words[i] >> 16) & 0xFF);
        bytes[i*4+3] = (u8)((words[i] >> 24) & 0xFF);
    }
    emu.loadCode(base, bytes, n * 4, base);
    emu.setupStack(0x7F000000, 0x10000);
    emu.run(steps);
}

static void test_arith() {
    std::printf("[arm64-emu] arithmetic\n");
    //   movz x0, #3
    //   add  x0, x0, #4
    //   ret
    const u32 code[] = { 0xD2800060, 0x91001000, 0xD65F03C0 };
    Arm64Emulator emu;
    run(0x1000, code, 3, emu);
    CHECK(emu.state().x[0] == 7, "x0 = 3 + 4 = 7");
    CHECK(emu.halted(), "returned to sentinel");
    CHECK(!emu.faulted(), "no fault");
}

static void test_branch() {
    std::printf("[arm64-emu] conditional branch\n");
    //   movz x0, #5
    //   cmp  x0, #5        -> Z=1
    //   b.eq +8            -> skip movz x1,#0xAA (target 0x2010 = ret)
    //   movz x1, #0xAA     (skipped when taken, so x1 stays 0)
    //   ret
    const u32 code[] = {
        0xD28000A0,      // movz x0, #5
        0xF100141F,      // cmp x0, #5
        0x54000040,      // b.eq +8  -> 0x2010
        0x0D281541,      // movz x1, #0xAA  (skipped)
        0xD65F03C0       // ret
    };
    Arm64Emulator emu;
    run(0x2000, code, 5, emu);
    CHECK(emu.state().x[0] == 5, "x0 = 5");
    CHECK(emu.state().x[1] == 0, "branch taken, x1 unchanged (skipped 0xAA)");
    CHECK(emu.state().z, "Z flag set by cmp");
}

static void test_load_store() {
    std::printf("[arm64-emu] load/store + trace\n");
    //   movz x0, #0x11
    //   mov  x1, sp
    //   str  x0, [x1, #16]     (store to stack)
    //   ldr  x2, [x1, #16]     (load back)
    //   ret
    // mov x1, sp -> add x1, sp, #0  (0x910003E1? ) use movz-free path:
    // Simpler: str x0,[sp,#16]; ldr x2,[sp,#16]
    const u32 code[] = {
        0xD2800220,      // movz x0, #0x11
        0xF9000FE0,      // str x0, [sp, #24]
        0xF9400FE2,      // ldr x2, [sp, #24]
        0xD65F03C0       // ret
    };
    Arm64Emulator emu;
    run(0x3000, code, 4, emu);
    CHECK(emu.state().x[0] == 0x11, "x0 = 0x11");
    CHECK(emu.state().x[2] == 0x11, "loaded value matches store");
    CHECK(emu.trace().size() > 3, "trace captured events");
}

int main() {
    std::printf("=== Cherry ARM64 emulator tests ===\n");
    test_arith();
    test_branch();
    test_load_store();
    if (g_fail == 0) std::printf("ALL ARM64 EMU TESTS PASSED\n");
    else std::printf("%d FAILURES\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
