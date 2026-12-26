// Cherry - Unit tests (decoder, entropy, CFG, ELF parsing).
#include <cassert>
#include <cstdio>
#include <string>
#include "cherry/disasm/x86decoder.h"
#include "cherry/disasm/arm64decoder.h"
#include "cherry/disasm/disassembler.h"
#include "cherry/core/native_rs.h"
#include "cherry/cfg/cfg.h"

using namespace cherry;

static int g_failures = 0;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::printf("  FAIL: %s\n", msg);                                \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

static void test_decoder_basic() {
    std::printf("[decoder] basic instruction decode\n");
    disasm::X86Decoder dec(disasm::Arch::X64);

    // mov rax, [rbp-0x8]  -> 48 8B 45 F8
    const u8 a[] = {0x48, 0x8B, 0x45, 0xF8};
    auto i = dec.decode(a, sizeof a, 0x1000);
    CHECK(i.valid, "mov valid");
    CHECK(i.mnemonic == "mov", "mov mnemonic");
    CHECK(i.length == 4, "mov length");
    CHECK(i.nOps == 2, "mov two operands");

    // call rel32 -> E8 00 00 00 00 (target = next)
    const u8 c[] = {0xE8, 0x00, 0x00, 0x00, 0x00};
    auto ci = dec.decode(c, sizeof c, 0x2000);
    CHECK(ci.valid, "call valid");
    CHECK(ci.isCall, "call isCall");
    CHECK(ci.length == 5, "call length");
    CHECK(ci.target == 0x2005, "call target");

    // ret -> C3
    const u8 r[] = {0xC3};
    auto ri = dec.decode(r, sizeof r, 0x3000);
    CHECK(ri.isReturn, "ret isReturn");
    CHECK(ri.length == 1, "ret length");
}

static void test_decoder_sib_disp() {
    std::printf("[decoder] SIB + displacement recovery\n");
    disasm::X86Decoder dec(disasm::Arch::X64);
    // mov [rsp+0x10], rax -> 48 89 44 24 10
    const u8 a[] = {0x48, 0x89, 0x44, 0x24, 0x10};
    auto i = dec.decode(a, sizeof a, 0x4000);
    CHECK(i.valid, "sib valid");
    CHECK(i.length == 5, "sib length");
    CHECK(i.nOps == 2, "sib operands");
}

static void test_decoder_function() {
    std::printf("[decoder] full function decode\n");
    const u8 code[] = {
        0x55,                         // push rbp
        0x48, 0x89, 0xE5,             // mov rbp, rsp
        0x48, 0x83, 0xEC, 0x10,       // sub rsp, 0x10
        0x89, 0x7D, 0xFC,             // mov [rbp-4], edi
        0x83, 0x7D, 0xFC, 0x00,       // cmp dword [rbp-4], 0
        0x75, 0x07,                   // jne +7
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0xEB, 0x05,                   // jmp +5
        0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax, 0
        0xC9,                         // leave
        0xC3                          // ret
    };
    disasm::X86Decoder dec(disasm::Arch::X64);
    auto insns = dec.decodeBlock(code, sizeof code, 0x1000);
    CHECK(insns.size() == 11, "function has 11 instructions");
    CHECK(insns[0].mnemonic == "push", "push");
    CHECK(insns[5].mnemonic == "jne", "jne");
    CHECK(insns[5].isConditional, "jne conditional");
    CHECK(insns[10].isReturn, "ret return");

    // Validate jne target resolution.
    if (insns.size() > 5 && insns[5].targetValid) {
        u64 want = insns[5].address + insns[5].length + 7;
        CHECK(insns[5].target == want, "jne target resolution");
    }
}

static void test_entropy() {
    std::printf("[entropy] fallback + uniform\n");
    u8 uniform[256];
    for (int i = 0; i < 256; ++i) uniform[i] = (u8)i;
    double e = native::entropy(ByteSpan(uniform, 256));
    CHECK(e > 7.99 && e <= 8.0, "uniform entropy ~8");

    u8 constant[256];
    for (int i = 0; i < 256; ++i) constant[i] = 0xAA;
    double e2 = native::entropy(ByteSpan(constant, 256));
    CHECK(e2 < 0.001, "constant entropy ~0");
}

static void test_strings() {
    std::printf("[strings] counting\n");
    const char* s = "hello\x00world!\x00ab\x00";
    std::size_t n = native::countStrings(ByteSpan((const u8*)s, 15), 4);
    CHECK(n == 2, "count strings >=4 (hello, world! -> 2)");
}

static void test_x86_extended() {
    std::printf("[decoder] x86 extended opcode set\n");
    disasm::X86Decoder dec(disasm::Arch::X64);

    auto chk = [&](const u8* b, std::size_t n, u64 addr, const char* mnem, std::size_t len) {
        auto i = dec.decode(b, n, addr);
        CHECK(i.valid, "ext valid");
        CHECK(i.mnemonic == mnem, (std::string("ext mnemonic ") + mnem).c_str());
        CHECK(i.length == len, (std::string("ext length ") + mnem).c_str());
    };

    const u8 cmpxchg[] = {0x48, 0x0F, 0xB1, 0x08}; chk(cmpxchg, 4, 0x1000, "cmpxchg", 4);
    const u8 xadd[]    = {0x48, 0x0F, 0xC1, 0x08}; chk(xadd, 4, 0x1000, "xadd", 4);
    const u8 bt[]      = {0x48, 0x0F, 0xA3, 0xC8}; chk(bt, 4, 0x1000, "bt", 4);
    const u8 bts[]     = {0x48, 0x0F, 0xAB, 0xC8}; chk(bts, 4, 0x1000, "bts", 4);
    const u8 bsf[]     = {0x48, 0x0F, 0xBC, 0xC1}; chk(bsf, 4, 0x1000, "bsf", 4);
    const u8 ud2[]     = {0x0F, 0x0B};             chk(ud2, 2, 0x1000, "ud2", 2);
    const u8 btimm[]   = {0x48, 0x0F, 0xBA, 0xE0, 0x03}; chk(btimm, 5, 0x1000, "bt", 5); // bt rax, #3

    // loop +0 -> E2 00 (branch)
    const u8 loop[] = {0xE2, 0x00};
    auto li = dec.decode(loop, 2, 0x5000);
    CHECK(li.mnemonic == "loop", "loop mnemonic");
    CHECK(li.isBranch && li.isConditional, "loop is conditional branch");
    CHECK(li.target == 0x5002, "loop target");
}

static void test_arm64() {
    std::printf("[decoder] AArch64 decode\n");
    disasm::Arm64Decoder dec;

    auto dec32 = [&](u32 raw, u64 addr) {
        u8 b[4] = {(u8)(raw & 0xFF), (u8)((raw >> 8) & 0xFF),
                   (u8)((raw >> 16) & 0xFF), (u8)((raw >> 24) & 0xFF)};
        return dec.decode(b, 4, addr);
    };

    // movz x0, #1  -> 0xD2800020
    auto i = dec32(0xD2800020, 0x1000);
    CHECK(i.valid, "movz valid");
    CHECK(i.mnemonic == "movz", "movz mnemonic");
    CHECK(i.length == 4, "arm64 length 4");

    // add x0, x0, #1 -> 0x91000400
    auto a = dec32(0x91000400, 0x1000);
    CHECK(a.mnemonic == "add", "add mnemonic");

    // cmp x0, x1 -> 0xEB01001F
    auto c = dec32(0xEB01001F, 0x1000);
    CHECK(c.mnemonic == "cmp", "cmp mnemonic");
    CHECK(c.category == cherry::disasm::MnemCat::CmpTest, "cmp category");

    // b #8 -> 0x14000002 (target = addr + 8)
    auto b = dec32(0x14000002, 0x1000);
    CHECK(b.mnemonic == "b", "b mnemonic");
    CHECK(b.isBranch && !b.isConditional, "b unconditional");
    CHECK(b.target == 0x1008, "b target");

    // bl -> 0x97FFFFFF (target = addr - 4)
    auto bl = dec32(0x97FFFFFF, 0x1000);
    CHECK(bl.mnemonic == "bl", "bl mnemonic");
    CHECK(bl.isCall, "bl isCall");
    CHECK(bl.target == 0x0FFC, "bl target");

    // ret -> 0xD65F03C0
    auto r = dec32(0xD65F03C0, 0x1000);
    CHECK(r.mnemonic == "ret", "ret mnemonic");
    CHECK(r.isReturn, "ret isReturn");

    // cbz w0, +0 -> 0x34000000
    auto cb = dec32(0x34000000, 0x1000);
    CHECK(cb.mnemonic == "cbz", "cbz mnemonic");
    CHECK(cb.isConditional, "cbz conditional");
}

static void test_arm64_extended() {
    std::printf("[decoder] AArch64 FP / aliases / register-offset\n");
    disasm::Arm64Decoder dec;
    auto dec32 = [&](u32 raw) {
        u8 b[4] = {(u8)(raw & 0xFF), (u8)((raw >> 8) & 0xFF),
                   (u8)((raw >> 16) & 0xFF), (u8)((raw >> 24) & 0xFF)};
        return dec.decode(b, 4, 0x1000);
    };

    // fmov d0, d1  (FP 1-source, double)
    auto f1 = dec32(0x1E604020);
    CHECK(f1.mnemonic == "fmov", "fmov mnemonic");
    CHECK(f1.opStr.find("d0") != std::string::npos, "fmov dst d0");

    // fadd d0, d1, d2  (FP 2-source, double)
    auto f2 = dec32(0x1E622820);
    CHECK(f2.mnemonic == "fadd", "fadd mnemonic");
    CHECK(f2.category == cherry::disasm::MnemCat::Arith, "fadd arith");
    CHECK(f2.opStr.find("d2") != std::string::npos, "fadd src d2");

    // neg x0, x1  (SUB x0, xzr, x1 alias)
    auto n = dec32(0xCB0203E0);
    CHECK(n.mnemonic == "neg", "neg alias");

    // ldr x0, [x1, x2]  (load/store register, register-offset addressing)
    auto l = dec32(0xF8426820);
    CHECK(l.mnemonic.rfind("ldr", 0) == 0, "ldr mnemonic");
    CHECK(l.opStr.find("[x1, x2]") != std::string::npos, "register-offset addressing");
    CHECK(l.length == 4, "ldr length");
}

static void test_crc32() {
    std::printf("[crc32] known vector\n");
    const char* s = "123456789";
    u32 crc = native::crc32(ByteSpan((const u8*)s, 9));
    CHECK(crc == 0xCBF43926u, "crc32 of '123456789'");
}

int main() {
    std::printf("=== Cherry unit tests ===\n");
    test_decoder_basic();
    test_decoder_sib_disp();
    test_decoder_function();
    test_entropy();
    test_strings();
    test_x86_extended();
    test_arm64();
    test_arm64_extended();
    test_crc32();
    if (g_failures == 0) std::printf("ALL TESTS PASSED\n");
    else std::printf("%d FAILURES\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
