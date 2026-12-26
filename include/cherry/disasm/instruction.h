// Cherry - x86 / x86-64 instruction representation.
#pragma once

#include "../core/types.h"
#include <string>

namespace cherry::disasm {

enum class Arch { X86, X64, ARM64 };

enum class Reg : u8 {
    NONE = 0xFF,
    // 64-bit names; width handled separately.
    RAX=0, RCX, RDX, RBX, RSP, RBP, RSI, RDI,
    R8, R9, R10, R11, R12, R13, R14, R15,
    RIP,
    // Segment / flags pseudo
    EFLAGS
};

// Operand kinds.
enum class OpKind : u8 {
    None,
    Reg,        // register operand
    Mem,        // memory operand [base + index*scale + disp]
    Imm,        // immediate
    Rel,        // relative branch target (resolved to address)
    Ptr         // far pointer (rare)
};

struct MemOperand {
    Reg  base  = Reg::NONE;
    Reg  index = Reg::NONE;
    u8   scale = 1;
    i64  disp  = 0;
    bool rip_relative = false;
    u8   seg_override = 0; // 0 = none
};

struct Operand {
    OpKind kind = OpKind::None;
    u8     size = 0;          // operand size in bytes
    Reg    reg  = Reg::NONE;
    MemOperand mem;
    i64    imm = 0;           // immediate or resolved rel target
    bool   isSigned = false;

    static Operand makeReg(Reg r, u8 sz) { Operand o; o.kind=OpKind::Reg; o.reg=r; o.size=sz; return o; }
    static Operand makeMem(const MemOperand& m, u8 sz) { Operand o; o.kind=OpKind::Mem; o.mem=m; o.size=sz; return o; }
    static Operand makeImm(i64 v, u8 sz, bool sign=false) { Operand o; o.kind=OpKind::Imm; o.imm=v; o.size=sz; o.isSigned=sign; return o; }
    static Operand makeRel(i64 target, u8 sz) { Operand o; o.kind=OpKind::Rel; o.imm=target; o.size=sz; return o; }
};

// Broad semantic category used by the CFG / analysis passes.
enum class MnemCat : u8 {
    Other, Nop, Move, Arith, Logic, Shift, MulDiv, CmpTest,
    Push, Pop, LoadEffective, SetFlag,
    Call, Ret, Jmp, CondJmp, Loop, Int, Syscall, Priv, StringOp, Unknown
};

struct Instruction {
    u64  address = 0;        // virtual address of first byte
    u32  length  = 0;        // total length in bytes
    u8   bytes[15] = {0};    // raw encoding (max x86 len = 15)

    std::string mnemonic;    // "mov", "jmp", ...
    std::string opStr;       // rendered operands (AT&T-ish)

    MnemCat category = MnemCat::Unknown;
    bool isBranch = false;
    bool isConditional = false;
    bool isCall = false;
    bool isReturn = false;
    bool hasModRM = false;

    // Prefix state
    bool lock = false, rep = false, repne = false;
    bool opSizeOverride = false, addrSizeOverride = false;
    bool rex = false, rexW = false, rexR = false, rexX = false, rexB = false;
    u8   segmentOverride = 0;

    u8   opcode = 0;
    u8   opcode2 = 0;        // second byte for 0F escapes
    u8   modrm = 0;

    Operand ops[3];
    int     nOps = 0;

    // For branches: resolved target virtual address (0 if not applicable)
    u64  target = 0;
    bool targetValid = false;

    bool valid = false;      // successfully decoded
};

} // namespace cherry::disasm
