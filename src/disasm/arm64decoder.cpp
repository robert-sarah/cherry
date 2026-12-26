// Cherry - AArch64 decoder implementation.
#include "cherry/disasm/arm64decoder.h"

namespace cherry::disasm {

namespace {
// condition codes
const char* kCond[16] = {"eq","ne","cs","cc","mi","pl","vs","vc",
                          "hi","ls","ge","lt","gt","le","al","nv"};
inline u32 bits(u32 v, int hi, int lo) { return (v >> lo) & ((1u << (hi - lo + 1)) - 1); }
// FP/SIMD register name: scalar size prefix (h/s/d) or vector 'v'.
inline std::string freg(u32 r, const std::string& pfx) { return pfx + std::to_string(r); }
} // namespace

i64 Arm64Decoder::signExtend(u64 value, int bits) {
    u64 m = 1ULL << (bits - 1);
    return (i64)((value ^ m) - m);
}

std::string Arm64Decoder::xreg(u32 r, bool w, bool spAllowed) {
    const char* pfx = w ? "w" : "x";
    if (r == 31) {
        if (spAllowed) return w ? "wsp" : "sp";
        return w ? "wzr" : "xzr";
    }
    return std::string(pfx) + std::to_string(r);
}

std::string Arm64Decoder::imm(i64 v) {
    return (v < 0) ? "-" + hex((u64)(-v)) : hex((u64)v);
}

// ----------------------------------------------------------------------------
void Arm64Decoder::classify(Instruction& ins) {
    const std::string& m = ins.mnemonic;
    auto pre = [&](const char* p) { return m.rfind(p, 0) == 0; };
    if (m == "nop") ins.category = MnemCat::Nop;
    else if (pre("mov") || pre("ldr") || pre("ldp") || pre("adr") || pre("fmov")) ins.category = MnemCat::Move;
    else if (pre("str") || pre("stp")) ins.category = MnemCat::Move;
    else if (pre("add") || pre("sub") || pre("neg") || pre("fadd") || pre("fsub") ||
             pre("fmul") || pre("fdiv") || pre("fmadd")) ins.category = MnemCat::Arith;
    else if (pre("and") || pre("orr") || pre("eor") || pre("tst") || pre("bic") || pre("eon"))
        ins.category = MnemCat::Logic;
    else if (pre("lsl") || pre("lsr") || pre("asr") || pre("ror")) ins.category = MnemCat::Shift;
    else if (pre("mul") || pre("div") || pre("madd") || pre("msub") || pre("smul") || pre("umul"))
        ins.category = MnemCat::MulDiv;
    else if (pre("cmp") || pre("cmn") || pre("tst") || pre("fcmp")) ins.category = MnemCat::CmpTest;
    else if (m == "ret") { ins.category = MnemCat::Ret; ins.isReturn = true; }
    else if (m == "blr") { ins.category = MnemCat::Call; ins.isCall = true; ins.isBranch = true; }
    else if (m == "br")  { ins.category = MnemCat::Jmp; ins.isBranch = true; }
    else if (m == "b")   { ins.category = MnemCat::Jmp; ins.isBranch = true; }
    else if (m == "bl")  { ins.category = MnemCat::Call; ins.isCall = true; ins.isBranch = true; }
    else if (m == "b.cond" || pre("cb") || pre("tb")) {
        ins.category = MnemCat::CondJmp; ins.isBranch = true; ins.isConditional = true;
    }
    else if (m == "svc" || m == "brk" || m == "hlt" || m == "sys") ins.category = MnemCat::Syscall;
    else ins.category = MnemCat::Other;
}

// ----------------------------------------------------------------------------
void Arm64Decoder::decodeBranch(State& s, u32 insn) {
    Instruction& ins = s.ins;
    u32 op0 = bits(insn, 31, 26);

    // Unconditional branch (immediate): B / BL
    if (op0 == 0b000101 || op0 == 0b100101) {
        bool isBl = (op0 == 0b100101);
        i64 imm26 = signExtend(bits(insn, 25, 0), 26);
        u64 target = s.address + (u64)(imm26 << 2);
        ins.mnemonic = isBl ? "bl" : "b";
        ins.opStr = hex(target);
        ins.target = target; ins.targetValid = true;
        ins.ops[ins.nOps++] = Operand::makeRel(target, 4);
        return;
    }

    // Conditional branch: B.cond
    if (bits(insn, 31, 24) == 0b01010100 && bits(insn, 4, 4) == 0) {
        i64 imm19 = signExtend(bits(insn, 23, 5), 19);
        u64 target = s.address + (u64)(imm19 << 2);
        u32 cond = bits(insn, 3, 0);
        ins.mnemonic = std::string("b.") + kCond[cond];
        ins.opStr = hex(target);
        ins.target = target; ins.targetValid = true;
        ins.ops[ins.nOps++] = Operand::makeRel(target, 4);
        return;
    }

    // Compare and branch: CBZ / CBNZ
    if (bits(insn, 30, 25) == 0b011010) {
        bool is64 = bits(insn, 31, 31) == 1;
        bool nz = bits(insn, 24, 24) == 1;
        i64 imm19 = signExtend(bits(insn, 23, 5), 19);
        u64 target = s.address + (u64)(imm19 << 2);
        ins.mnemonic = nz ? "cbnz" : "cbz";
        ins.opStr = xreg(bits(insn, 4, 0), !is64, false) + ", " + hex(target);
        ins.target = target; ins.targetValid = true;
        ins.ops[ins.nOps++] = Operand::makeRel(target, 4);
        return;
    }

    // Test and branch: TBZ / TBNZ
    if (bits(insn, 30, 25) == 0b011011) {
        bool nz = bits(insn, 24, 24) == 1;
        u32 bit = (bits(insn, 31, 31) << 5) | bits(insn, 23, 19);
        i64 imm14 = signExtend(bits(insn, 18, 5), 14);
        u64 target = s.address + (u64)(imm14 << 2);
        ins.mnemonic = nz ? "tbnz" : "tbz";
        ins.opStr = xreg(bits(insn, 4, 0), false, false) + ", #" +
                    std::to_string(bit) + ", " + hex(target);
        ins.target = target; ins.targetValid = true;
        ins.ops[ins.nOps++] = Operand::makeRel(target, 4);
        return;
    }

    // Unconditional branch (register): BR / BLR / RET
    if (bits(insn, 31, 25) == 0b1101011) {
        u32 opc = bits(insn, 24, 21);
        u32 rn = bits(insn, 9, 5);
        if (opc == 0b0000) { ins.mnemonic = "br";  ins.opStr = xreg(rn, false, false); }
        else if (opc == 0b0001) { ins.mnemonic = "blr"; ins.opStr = xreg(rn, false, false); }
        else if (opc == 0b0010) {
            ins.mnemonic = "ret";
            ins.opStr = (rn == 31) ? "" : xreg(rn, false, false);
        }
        else { ins.mnemonic = "sys"; ins.opStr = imm(opc); }
        return;
    }

    // Exception generation: BRK / HLT / SVC / HVC / SMC
    if (bits(insn, 31, 24) == 0b11010100) {
        u32 opc = bits(insn, 24, 21);
        u32 imm16 = bits(insn, 20, 5);
        switch (opc) {
            case 0b0000: ins.mnemonic = "svc"; break;
            case 0b0001: ins.mnemonic = "hvc"; break;
            case 0b0010: ins.mnemonic = "smc"; break;
            case 0b0100: ins.mnemonic = "brk"; break;
            case 0b0101: ins.mnemonic = "hlt"; break;
            default: ins.mnemonic = "sys"; break;
        }
        ins.opStr = imm(imm16);
        return;
    }

    ins.mnemonic = "udf";
    ins.opStr = imm(insn);
}

// ----------------------------------------------------------------------------
void Arm64Decoder::decodeDPImm(State& s, u32 insn) {
    Instruction& ins = s.ins;
    u32 op0 = bits(insn, 28, 23);

    // ADR / ADRP
    if (op0 == 0b100000) {
        bool isAdrp = bits(insn, 31, 31) == 1;
        u64 immlo = bits(insn, 30, 29);
        u64 immhi = bits(insn, 23, 5);
        i64 offset = signExtend((immhi << 2) | immlo, 21);
        u64 target = isAdrp ? ((s.address & ~0xFFFULL) + (u64)(offset << 12))
                            : (s.address + (u64)offset);
        u32 rd = bits(insn, 4, 0);
        ins.mnemonic = isAdrp ? "adrp" : "adr";
        ins.opStr = xreg(rd, false) + ", " + hex(target);
        ins.target = target; ins.targetValid = true;
        return;
    }

    // Add / subtract (immediate)
    if (op0 == 0b100010) {
        bool is64 = bits(insn, 31, 31) == 1;
        bool sub = bits(insn, 30, 30) == 1;
        bool setflags = bits(insn, 29, 29) == 1;
        u64 imm12 = bits(insn, 21, 10);
        if (bits(insn, 22, 22)) imm12 <<= 12;   // sh
        u32 rn = bits(insn, 9, 5), rd = bits(insn, 4, 0);
        if (sub && setflags && rd == 31) {
            ins.mnemonic = "cmp";
            ins.opStr = xreg(rn, !is64) + ", " + imm(imm12);
        } else if (!sub && setflags && rd == 31) {
            ins.mnemonic = "cmn";
            ins.opStr = xreg(rn, !is64) + ", " + imm(imm12);
        } else {
            ins.mnemonic = sub ? (setflags ? "subs" : "sub")
                               : (setflags ? "adds" : "add");
            ins.opStr = xreg(rd, !is64) + ", " + xreg(rn, !is64) + ", " + imm(imm12);
        }
        return;
    }

    // Logical (immediate): AND / ORR / EOR / ANDS
    if (op0 == 0b100100) {
        bool is64 = bits(insn, 31, 31) == 1;
        u32 opc = bits(insn, 30, 29);
        u32 rn = bits(insn, 9, 5), rd = bits(insn, 4, 0);
        u32 immr = bits(insn, 21, 16), imms = bits(insn, 15, 10);
        const char* names[4] = {"and", "orr", "eor", "ands"};
        ins.mnemonic = names[opc];
        // MOV (to/from SP) is ORR Rd, ZR, #imm / ORR Rd, Rn, #0 alias; keep generic.
        ins.opStr = xreg(rd, !is64) + ", " + xreg(rn, !is64) + ", #0x" +
                    hex(((u64)imms << 6) | immr).substr(2);
        return;
    }

    // Move wide (immediate): MOVN / MOVZ / MOVK
    if (op0 == 0b100101) {
        bool is64 = bits(insn, 31, 31) == 1;
        u32 opc = bits(insn, 30, 29);
        u32 hw = bits(insn, 22, 21);
        u64 imm16 = bits(insn, 20, 5);
        u32 rd = bits(insn, 4, 0);
        const char* names[4] = {"movn", "?", "movz", "movk"};
        ins.mnemonic = names[opc];
        u64 value = imm16 << (hw * 16);
        ins.opStr = xreg(rd, !is64) + ", " + hex(value);
        return;
    }

    // Bitfield: SBFM / BFM / UBFM
    if (op0 == 0b100110) {
        bool is64 = bits(insn, 31, 31) == 1;
        u32 opc = bits(insn, 30, 29);
        u32 rn = bits(insn, 9, 5), rd = bits(insn, 4, 0);
        u32 immr = bits(insn, 21, 16), imms = bits(insn, 15, 10);
        const char* names[4] = {"sbfm", "?", "ubfm", "bfm"};
        ins.mnemonic = names[opc];
        ins.opStr = xreg(rd, !is64) + ", " + xreg(rn, !is64) + ", " +
                    std::to_string(immr) + ", " + std::to_string(imms);
        return;
    }

    // Extract: EXTR
    if (op0 == 0b100111) {
        bool is64 = bits(insn, 31, 31) == 1;
        u32 rn = bits(insn, 9, 5), rm = bits(insn, 20, 16), rd = bits(insn, 4, 0);
        u32 lsb = bits(insn, 15, 10);
        ins.mnemonic = "extr";
        ins.opStr = xreg(rd, !is64) + ", " + xreg(rn, !is64) + ", " +
                    xreg(rm, !is64) + ", " + std::to_string(lsb);
        return;
    }

    ins.mnemonic = "dp_imm?";
    ins.opStr = hex(insn);
}

// ----------------------------------------------------------------------------
void Arm64Decoder::decodeLoadStore(State& s, u32 insn) {
    Instruction& ins = s.ins;
    u32 size = bits(insn, 31, 30);
    u32 v    = bits(insn, 26, 26);
    u32 opc  = bits(insn, 23, 22);
    u32 rn   = bits(insn, 9, 5), rt = bits(insn, 4, 0);

    // Load/store pair (bit 25 == 0 and not the register-offset forms).
    if (bits(insn, 25, 25) == 0 && bits(insn, 28, 27) == 0b101) {
        bool load = bits(insn, 22, 22) == 1;
        u32 rt2 = bits(insn, 14, 10);
        i64 imm7 = signExtend(bits(insn, 21, 15), 7);
        u32 scale = (size == 0) ? 2 : 3;   // 32-bit vs 64-bit slots
        i64 offset = imm7 << scale;
        bool w = (size != 3);
        ins.mnemonic = load ? "ldp" : "stp";
        ins.opStr = xreg(rt, !w) + ", " + xreg(rt2, !w) + ", [" +
                    xreg(rn, false) + (offset ? ", " + imm(offset) : "") + "]";
        return;
    }

    // Load/store register (unsigned immediate) and (unscaled/pre/post index).
    bool load = (opc & 1) != 0;
    bool signedLoad = (opc == 2);
    (void)signedLoad;
    const char* sizeSuffix[4] = {"b", "h", "", ""};   // width shown by register name (w/x)
    bool w = (size != 3);
    std::string reg = xreg(rt, v ? false : w, false);

    // unsigned immediate: imm12 scaled (identified by bit 24 == 1)
    if (bits(insn, 24, 24) == 1) {
        u64 imm12 = bits(insn, 21, 10);
        u64 offset = imm12 << size;
        ins.mnemonic = std::string(load ? "ldr" : "str") + sizeSuffix[size];
        ins.opStr = reg + ", [" + xreg(rn, false) + ", " + imm(offset) + "]";
        return;
    }

    // unscaled / pre/post index: imm9   OR   register-offset addressing (mode 10).
    u32 mode = bits(insn, 11, 10);
    if (mode == 0b10) {
        // Load/store register (register offset): [Xn, Xm{, extend/shift}]
        u32 rm = bits(insn, 20, 16);
        u32 option = bits(insn, 15, 13);
        bool sh = bits(insn, 12, 12) == 1;
        const char* extNames[8] = {"uxtb","uxth","uxtw","uxtx","sxtb","sxth","sxtw","sxtx"};
        std::string idx = xreg(rm, false, false);
        if (option != 0b011 && option != 0b111) {
            idx += std::string(", ") + extNames[option & 7] + " #" + (sh ? std::to_string(size) : "0");
        } else if (sh) {
            idx += std::string(", lsl #") + std::to_string(size);
        }
        ins.mnemonic = std::string(load ? "ldr" : "str") + sizeSuffix[size];
        ins.opStr = reg + ", [" + xreg(rn, false) + ", " + idx + "]";
        return;
    }

    i64 imm9 = signExtend(bits(insn, 20, 12), 9);
    ins.mnemonic = std::string(load ? "ldr" : "str") + sizeSuffix[size];
    if (mode == 0b01)      ins.opStr = reg + ", [" + xreg(rn, false) + "], " + imm(imm9);
    else if (mode == 0b11) ins.opStr = reg + ", [" + xreg(rn, false) + ", " + imm(imm9) + "]!";
    else                   ins.opStr = reg + ", [" + xreg(rn, false) + ", " + imm(imm9) + "]";
}

// ----------------------------------------------------------------------------
void Arm64Decoder::decodeDPReg(State& s, u32 insn) {
    Instruction& ins = s.ins;
    u32 rd = bits(insn, 4, 0), rn = bits(insn, 9, 5), rm = bits(insn, 20, 16);
    bool is64 = bits(insn, 31, 31) == 1;

    // Logical (shifted register): AND/ORR/EOR/ANDS + N-bit variants BIC/ORN/EON/BICS
    if (bits(insn, 28, 24) == 0b01010) {
        u32 opc = bits(insn, 30, 29);
        bool nBit = bits(insn, 21, 21) == 1;
        const char* base[4] = {"and", "orr", "eor", "ands"};
        const char* nbase[4] = {"bic", "orn", "eon", "bics"};
        ins.mnemonic = nBit ? nbase[opc] : base[opc];
        std::string dst = xreg(rd, !is64), lhs = xreg(rn, !is64, false), rhs = xreg(rm, !is64, false);
        // Aliases
        if (!nBit && opc == 1 && rn == 31) {          // MOV (register)
            ins.mnemonic = "mov"; ins.opStr = dst + ", " + rhs;
        } else if (nBit && opc == 1 && rn == 31) {    // MVN
            ins.mnemonic = "mvn"; ins.opStr = dst + ", " + rhs;
        } else if (!nBit && opc == 3 && rd == 31) {   // TST
            ins.mnemonic = "tst"; ins.opStr = lhs + ", " + rhs;
        } else {
            ins.opStr = dst + ", " + lhs + ", " + rhs;
        }
        return;
    }

    // Add/sub (shifted register) with NEG/NEGS/CMN aliases
    if (bits(insn, 28, 24) == 0b01011) {
        bool sub = bits(insn, 30, 30) == 1;
        bool sf = bits(insn, 29, 29) == 1;
        std::string dst = xreg(rd, !is64), lhs = xreg(rn, !is64, false), rhs = xreg(rm, !is64, false);
        if (sub && sf && rd == 31) {
            ins.mnemonic = "cmp"; ins.opStr = lhs + ", " + rhs;
        } else if (!sub && sf && rd == 31) {
            ins.mnemonic = "cmn"; ins.opStr = lhs + ", " + rhs;
        } else if (sub && rn == 31) {
            ins.mnemonic = sf ? "negs" : "neg"; ins.opStr = dst + ", " + rhs;
        } else {
            ins.mnemonic = sub ? (sf ? "subs" : "sub") : (sf ? "adds" : "add");
            ins.opStr = dst + ", " + lhs + ", " + rhs;
        }
        return;
    }

    // Add/sub (with carry)
    if (bits(insn, 30, 21) == 0b11010000) {
        bool sub = bits(insn, 30, 30) == 1; (void)sub;
        bool op = bits(insn, 30, 30) == 1;
        bool sf = bits(insn, 29, 29) == 1;
        ins.mnemonic = op ? (sf ? "sbc" : "sbc") : (sf ? "adc" : "adc");
        ins.opStr = xreg(rd, !is64) + ", " + xreg(rn, !is64, false) + ", " + xreg(rm, !is64, false);
        return;
    }

    // Conditional select: CSEL/CSINC/CSINV/CSNEG
    if (bits(insn, 30, 21) == 0b11010100) {
        u32 op = bits(insn, 30, 30);
        u32 op2 = bits(insn, 11, 10);
        u32 cond = bits(insn, 15, 12);
        const char* name = "csel";
        if (op == 0 && op2 == 0) name = "csel";
        else if (op == 0 && op2 == 1) name = "csinc";
        else if (op == 1 && op2 == 0) name = "csinv";
        else if (op == 1 && op2 == 1) name = "csneg";
        ins.mnemonic = name;
        ins.opStr = xreg(rd, !is64) + ", " + xreg(rn, !is64, false) + ", " +
                    xreg(rm, !is64, false) + ", " + kCond[cond];
        return;
    }

    // Data processing (2 source): UDIV/SDIV/LSLV/LSRV/ASRV/RORV
    if (bits(insn, 30, 21) == 0b00110110) {
        u32 opcode = bits(insn, 15, 10);
        const char* name = "dp2";
        switch (opcode) {
            case 0b000010: name = "udiv"; break;
            case 0b000011: name = "sdiv"; break;
            case 0b001000: name = "lsl";  break;
            case 0b001001: name = "lsr";  break;
            case 0b001010: name = "asr";  break;
            case 0b001011: name = "ror";  break;
        }
        ins.mnemonic = name;
        ins.opStr = xreg(rd, !is64) + ", " + xreg(rn, !is64, false) + ", " + xreg(rm, !is64, false);
        return;
    }

    // Data processing (1 source): RBIT/REV/CLZ/CLS
    if (bits(insn, 30, 21) == 0b11010110) {
        u32 opcode = bits(insn, 15, 10);
        const char* name = "dp1";
        switch (opcode) {
            case 0b000000: name = "rbit"; break;
            case 0b000001: name = "rev16"; break;
            case 0b000010: name = "rev";  break;
            case 0b000100: name = "clz";  break;
            case 0b000101: name = "cls";  break;
        }
        ins.mnemonic = name;
        ins.opStr = xreg(rd, !is64) + ", " + xreg(rn, !is64, false);
        return;
    }

    // Multiply (MADD/MSUB) -> MUL/SMULH/UMULH aliases
    if (bits(insn, 28, 24) == 0b11011) {
        bool op = bits(insn, 15, 15) == 1;
        u32 ra = bits(insn, 14, 10);
        ins.mnemonic = op ? "msub" : "madd";
        if (!op && ra == 31) ins.mnemonic = "mul";
        ins.opStr = xreg(rd, !is64) + ", " + xreg(rn, !is64, false) + ", " +
                    xreg(rm, !is64, false) + (ra == 31 ? "" : ", " + xreg(ra, !is64, false));
        return;
    }

    ins.mnemonic = "dp_reg?";
    ins.opStr = hex(insn);
}

// ----------------------------------------------------------------------------
void Arm64Decoder::decodeSIMD(State& s, u32 insn) {
    Instruction& ins = s.ins;
    u32 rd = bits(insn, 4, 0), rn = bits(insn, 9, 5), rm = bits(insn, 20, 16);
    u32 type = bits(insn, 23, 22);
    // FP type: 00 = single (s), 01 = double (d), 10 = half (h).
    std::string fsz = (type == 1) ? "d" : (type == 0 ? "s" : "h");

    // FP data-processing (3 source): FMADD/FMSUB/FNMADD/FNMSUB
    if (bits(insn, 28, 24) == 0b11111) {
        bool M = bits(insn, 31, 31) == 1;
        bool o0 = bits(insn, 15, 15) == 1;
        u32 ra = bits(insn, 14, 10);
        const char* name = (M ? (o0 ? "fnmsub" : "fnmadd") : (o0 ? "fmsub" : "fmadd"));
        ins.mnemonic = name;
        ins.opStr = freg(rd, fsz) + ", " + freg(rn, fsz) + ", " +
                    freg(rm, fsz) + ", " + freg(ra, fsz);
        return;
    }

    if (bits(insn, 30, 24) != 0x1E && bits(insn, 30, 24) != 0x0E && bits(insn, 30, 24) != 0x0F) {
        ins.mnemonic = "simd"; ins.opStr = hex(insn); return;
    }

    // FP scalar: 1-source / 2-source / compare / immediate / FMOV general
    if (bits(insn, 30, 24) == 0x1E) {
        if (bits(insn, 21, 21) == 1 && bits(insn, 14, 10) == 0b10000) {
            u32 opcode = bits(insn, 20, 15);
            const char* nm = "funary";
            switch (opcode) {
                case 0b000000: nm = "fmov";  break;
                case 0b000001: nm = "fabs";  break;
                case 0b000010: nm = "fneg";  break;
                case 0b000011: nm = "fsqrt"; break;
                case 0b000100: case 0b000101: nm = "fcvt"; break;
                case 0b001100: nm = "frintn"; break;
                case 0b001101: nm = "frintp"; break;
                case 0b001110: nm = "frintm"; break;
                case 0b001111: nm = "frintz"; break;
                default: break;
            }
            ins.mnemonic = nm;
            ins.opStr = freg(rd, fsz) + ", " + freg(rn, fsz);
            return;
        }
        if (bits(insn, 21, 21) == 1 && bits(insn, 11, 10) == 0b10) {
            u32 opcode = bits(insn, 15, 12);
            const char* nm = "fbinary";
            switch (opcode) {
                case 0b0000: nm = "fmul"; break;
                case 0b0001: nm = "fdiv"; break;
                case 0b0010: nm = "fadd"; break;
                case 0b0011: nm = "fsub"; break;
                case 0b0100: nm = "fmax"; break;
                case 0b0101: nm = "fmin"; break;
                case 0b1000: nm = "fnmul"; break;
                default: break;
            }
            ins.mnemonic = nm;
            ins.opStr = freg(rd, fsz) + ", " + freg(rn, fsz) +
                        ", " + freg(rm, fsz);
            return;
        }
        if (bits(insn, 21, 21) == 1 && bits(insn, 15, 10) == 0b001000) {
            bool cmpE = bits(insn, 4, 4) == 1;
            ins.mnemonic = cmpE ? "fcmpe" : "fcmp";
            ins.opStr = freg(rn, fsz) + ", " + freg(rm, fsz);
            return;
        }
        if (bits(insn, 21, 21) == 1 && bits(insn, 12, 10) == 0b100) {
            u32 imm8 = bits(insn, 20, 13);
            ins.mnemonic = "fmov";
            ins.opStr = freg(rd, fsz) + ", #" + std::to_string(imm8);
            return;
        }
        if (bits(insn, 21, 16) == 0b100100) {
            bool fromGpr = bits(insn, 31, 31) == 0;
            ins.mnemonic = "fmov";
            if (fromGpr) ins.opStr = freg(rd, fsz) + ", " + xreg(rn, true, false);
            else         ins.opStr = xreg(rd, true, false) + ", " + freg(rn, fsz);
            return;
        }
        ins.mnemonic = "fscalar?"; ins.opStr = hex(insn); return;
    }

    // Advanced SIMD (vector): representative three-same integer/FP subset
    if (bits(insn, 30, 24) == 0x0E) {
        u32 u = bits(insn, 29, 29);
        u32 opcode = bits(insn, 15, 11);
        const char* nm = nullptr;
        if (u == 0 && opcode == 0b10001) nm = "add";
        else if (u == 1 && opcode == 0b10001) nm = "sub";
        else if (u == 0 && opcode == 0b01001) nm = "and";
        else if (u == 0 && opcode == 0b01011) nm = "bic";
        else if (u == 0 && opcode == 0b11011) nm = "orn";
        else if (u == 1 && opcode == 0b11011) nm = "eor";
        if (nm) {
            ins.mnemonic = nm;
            ins.opStr = freg(rd, "v") + ", " + freg(rn, "v") + ", " + freg(rm, "v");
        } else {
            ins.mnemonic = "simd"; ins.opStr = hex(insn);
        }
        return;
    }

    ins.mnemonic = "simd"; ins.opStr = hex(insn);
}

// ----------------------------------------------------------------------------
Instruction Arm64Decoder::decode(const u8* code, std::size_t size, u64 address) const {
    State s{code, size, 0, address, Instruction{}, 0};
    s.ins.address = address;
    if (!s.hasMore()) {
        // Not a full instruction: emit as data.
        s.ins.valid = false;
        s.ins.mnemonic = "byte";
        s.ins.opStr = size ? hex(code[0]) : "";
        s.ins.length = 1;
        s.ins.category = MnemCat::Unknown;
        return s.ins;
    }

    u32 insn = s.fetch32();
    s.raw = insn;

    u32 group = bits(insn, 25, 25); (void)group;
    u32 op0 = (insn >> 25) & 0xF;
    switch (op0) {
        case 0x8: case 0x9: decodeDPImm(s, insn); break;
        case 0xA: case 0xB: decodeBranch(s, insn); break;
        case 0x4: case 0x6: case 0xC: case 0xE: decodeLoadStore(s, insn); break;
        case 0x5: case 0xD: decodeDPReg(s, insn); break;
        case 0x7: case 0xF: decodeSIMD(s, insn); break;
        default:
            s.ins.mnemonic = "udf";
            s.ins.opStr = hex(insn);
            break;
    }

    s.ins.length = 4;
    s.ins.bytes[0] = code[0]; s.ins.bytes[1] = code[1];
    s.ins.bytes[2] = code[2]; s.ins.bytes[3] = code[3];
    classify(s.ins);
    s.ins.valid = true;
    return s.ins;
}

std::vector<Instruction> Arm64Decoder::decodeBlock(const u8* code, std::size_t size,
                                                   u64 address, std::size_t maxCount) const {
    std::vector<Instruction> out;
    std::size_t off = 0;
    while (off + 4 <= size) {
        Instruction ins = decode(code + off, size - off, address + off);
        out.push_back(ins);
        off += ins.length ? ins.length : 4;
        if (maxCount && out.size() >= maxCount) break;
    }
    return out;
}

std::vector<Instruction> Arm64Decoder::decodeLinear(const u8* code, std::size_t size,
                                                    u64 address, std::size_t maxCount) const {
    std::vector<Instruction> out;
    std::size_t off = 0;
    while (off + 4 <= size && (maxCount == 0 || out.size() < maxCount)) {
        Instruction ins = decode(code + off, size - off, address + off);
        out.push_back(ins);
        off += ins.length ? ins.length : 4;
        if (ins.isBranch || ins.isReturn) break;
    }
    return out;
}

} // namespace cherry::disasm
