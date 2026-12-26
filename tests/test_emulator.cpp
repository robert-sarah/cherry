// Cherry - Emulator tests: dynamic execution, flags, branch, taint, trace.
#include <cstdio>
#include <cstring>
#include "cherry/emu/x86_emulator.h"

using namespace cherry;
using namespace cherry::emu;
using disasm::Reg;

static int g_fail = 0;
#define CHECK(cond, msg) do { if (!(cond)) { std::printf("  FAIL: %s\n", msg); ++g_fail; } } while (0)

// isZero(arg): returns 1 if arg == 0 else 0.
//   55                   push rbp
//   48 89 e5             mov  rbp, rsp
//   48 83 ec 10          sub  rsp, 0x10
//   89 7d fc             mov  [rbp-4], edi
//   83 7d fc 00          cmp  dword [rbp-4], 0
//   75 07                jne  +7
//   b8 01 00 00 00       mov  eax, 1
//   eb 05                jmp  +5
//   b8 00 00 00 00       mov  eax, 0
//   c9                   leave
//   c3                   ret
static const u8 kIsZero[] = {
    0x55, 0x48,0x89,0xE5, 0x48,0x83,0xEC,0x10, 0x89,0x7D,0xFC,
    0x83,0x7D,0xFC,0x00, 0x75,0x07, 0xB8,0x01,0x00,0x00,0x00,
    0xEB,0x05, 0xB8,0x00,0x00,0x00,0x00, 0xC9, 0xC3
};

static u64 runIsZero(u64 arg, Trace* out = nullptr) {
    X86Emulator emu;
    emu.loadCode(0x1000, kIsZero, sizeof kIsZero, 0x1000);
    emu.setupStack(0x7F000000, 0x10000);
    emu.state().set(Reg::RDI, arg);
    emu.run(10000);
    if (out) *out = emu.trace();
    return emu.state().get(Reg::RAX);
}

static void test_branching() {
    std::printf("[emu] conditional execution (isZero)\n");
    CHECK(runIsZero(0) == 1, "isZero(0) == 1");
    CHECK(runIsZero(5) == 0, "isZero(5) == 0");
    CHECK(runIsZero(0xFFFFFFFF) == 0, "isZero(-1) == 0");
}

static void test_flags_and_arith() {
    std::printf("[emu] arithmetic + flags\n");
    // add eax, imm; then jz over a mov that sets 0xAA.
    //   83 c0 05    add eax, 5
    //   74 05       jz  +5         (not taken when eax != -5)
    //   b8 aa 00 00 00  mov eax, 0xAA
    //   c3          ret
    const u8 code[] = {
        0x83,0xC0,0x05, 0x74,0x05,
        0xB8,0xAA,0x00,0x00,0x00, 0xC3
    };
    X86Emulator emu;
    emu.loadCode(0x2000, code, sizeof code, 0x2000);
    emu.setupStack(0x7F000000, 0x10000);
    emu.state().set(Reg::RAX, 3);        // 3 + 5 = 8 != 0 -> jz not taken
    emu.run(1000);
    CHECK(emu.state().get(Reg::RAX) == 0xAA, "fall-through mov executed");

    // Now eax = -5 so result is 0 -> jz taken -> ret with eax=0
    X86Emulator emu2;
    emu2.loadCode(0x2000, code, sizeof code, 0x2000);
    emu2.setupStack(0x7F000000, 0x10000);
    emu2.state().set(Reg::RAX, (u64)-5);
    emu2.run(1000);
    CHECK(emu2.state().get(Reg::RAX) == 0, "jz taken, add result is zero");
    CHECK(emu2.state().zf, "ZF set on zero result");
}

static void test_memory_and_taint() {
    std::printf("[emu] memory write + taint propagation\n");
    // mov rax, rdi; ret   -> propagate taint from RDI to RAX
    const u8 code[] = { 0x48,0x89,0xF8, 0xC3 };
    X86Emulator emu;
    emu.loadCode(0x3000, code, sizeof code, 0x3000);
    emu.setupStack(0x7F000000, 0x10000);
    emu.state().set(Reg::RDI, 0x1122334455667788ULL);
    emu.taintRegister(Reg::RDI, 7);
    emu.run(100);
    CHECK(emu.state().get(Reg::RAX) == 0x1122334455667788ULL, "mov rax, rdi value");
    CHECK(emu.regTaint(Reg::RAX) == 7, "taint propagated RDI -> RAX");
    CHECK(!emu.faulted(), "no fault");
}

static void test_call_stack() {
    std::printf("[emu] call/ret and stack\n");
    // main:  e8 01 00 00 00   call +1 (to 0x4006, i.e. skips one byte)
    //        c3               ret
    //        90               nop (skipped)
    //  sub:  b8 37 13 00 00   mov eax, 0x1337
    //        c3               ret
    // Layout: 0x4000 call(5) -> target 0x4006
    //         0x4005 ret
    //         0x4006 nop? Actually call +1 => 0x4005+1 = 0x4006.
    const u8 code[] = {
        0xE8,0x01,0x00,0x00,0x00,  // 0x4000 call -> 0x4006
        0xC3,                       // 0x4005 ret (return point)
        0xB8,0x37,0x13,0x00,0x00,  // 0x4006 mov eax, 0x1337
        0xC3                        // 0x400b ret
    };
    X86Emulator emu;
    emu.loadCode(0x4000, code, sizeof code, 0x4000);
    emu.setupStack(0x7F000000, 0x10000);
    emu.run(1000);
    CHECK(emu.state().get(Reg::RAX) == 0x1337, "callee set eax");
    CHECK(emu.halted(), "returned to sentinel");
}

static void test_trace() {
    std::printf("[emu] trace recording\n");
    Trace t;
    runIsZero(0, &t);
    CHECK(t.size() > 5, "trace has events");
    bool hasExec = false, hasBranch = false;
    for (auto& e : t.events) {
        if (e.kind == TraceEvent::Kind::Exec) hasExec = true;
        if (e.kind == TraceEvent::Kind::Branch) hasBranch = true;
    }
    CHECK(hasExec, "trace has exec events");
    CHECK(hasBranch, "trace has branch events");
}

int main() {
    std::printf("=== Cherry emulator tests ===\n");
    test_branching();
    test_flags_and_arith();
    test_memory_and_taint();
    test_call_stack();
    test_trace();
    if (g_fail == 0) std::printf("ALL EMULATOR TESTS PASSED\n");
    else std::printf("%d FAILURES\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
