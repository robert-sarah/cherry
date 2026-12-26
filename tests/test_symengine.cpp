// Cherry - Multi-state symbolic engine tests: fork, multi-path, merge.
#include <cstdio>
#include "cherry/sym/symengine.h"

using namespace cherry;
using namespace cherry::sym;

static int g_fail = 0;
#define CHECK(cond, msg) do { if (!(cond)) { std::printf("  FAIL: %s\n", msg); ++g_fail; } } while (0)

// Diamond CFG (byte-accurate):
//   0x1000  mov eax, edi
//   0x1002  cmp eax, 0
//   0x1005  je +4        -> taken 0x100B
//   0x1007  mov eax, ecx   (fall arm)
//   0x1009  jmp +4        -> 0x100F
//   0x100B  mov eax, edx   (taken arm)
//   0x100D  jmp +0        -> 0x100F
//   0x100F  ret             (join)
static const u8 kDiamond[] = {
    0x89,0xF8,
    0x83,0xF8,0x00,
    0x74,0x04,
    0x89,0xC8,
    0xEB,0x04,
    0x89,0xD0,
    0xEB,0x00,
    0xC3
};

static void test_fork_paths() {
    std::printf("[symengine] fork + multi-path exploration\n");
    SymEngine e(kDiamond, sizeof kDiamond, 0x1000, disasm::Arch::X64);
    e.addSymbolicInput((int)disasm::Reg::RDI, "x", 0);
    SymResult r = e.explore(0x1000, 64, 64, /*enableMerge=*/false);
    std::printf("%s", r.dump().c_str());
    CHECK(r.forks >= 1, "branch forked");
    CHECK(r.terminated == 2, "two distinct terminal paths explored");
    CHECK(r.finals.size() == 2, "two final states");
}

static void test_merge() {
    std::printf("[symengine] state merge at join point\n");
    SymEngine e(kDiamond, sizeof kDiamond, 0x1000, disasm::Arch::X64);
    e.addSymbolicInput((int)disasm::Reg::RDI, "x", 0);
    SymResult r = e.explore(0x1000, 64, 64, /*enableMerge=*/true);
    std::printf("%s", r.dump().c_str());
    CHECK(r.merges >= 1, "states merged at the diamond join");
    CHECK(r.forks >= 1, "fork still occurred before merge");
}

int main() {
    std::printf("=== Cherry symbolic engine tests ===\n");
    test_fork_paths();
    test_merge();
    if (g_fail == 0) std::printf("ALL SYMENGINE TESTS PASSED\n");
    else std::printf("%d FAILURES\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
