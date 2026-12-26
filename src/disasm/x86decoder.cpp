// Cherry - x86 / x86-64 decoder implementation (single pass, length-accurate).
#include "cherry/disasm/x86decoder.h"

namespace cherry::disasm {

// ----------------------------------------------------------------------------
// Register naming
// ----------------------------------------------------------------------------
namespace {
const char* kR64[16] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                        "r8","r9","r10","r11","r12","r13","r14","r15"};
const char* kR32[16] = {"eax","ecx","edx","ebx","esp","ebp","esi","edi",
                        "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"};
const char* kR16[16] = {"ax","cx","dx","bx","sp","bp","si","di",
                        "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"};
const char* kR8rex[16] = {"al","cl","dl","bl","spl","bpl","sil","dil",
                          "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"};
const char* kR8norex[8] = {"al","cl","dl","bl","ah","ch","dh","bh"};
const char* kSeg[8] = {"es","cs","ss","ds","fs","gs","?","?"};

inline bool isBranchMnem(const std::string& m) {
    return (!m.empty() && m[0] == 'j') || m == "call" || m.rfind("loop",0)==0;
}
} // namespace

Reg X86Decoder::gp(u8 idx) { return static_cast<Reg>(idx & 0x0F); }

std::string X86Decoder::regName(Reg r, u8 size, bool rex) {
    unsigned idx = static_cast<unsigned>(r);
    if (idx > 15) return "?";
    switch (size) {
        case 8: return kR64[idx];
        case 4: return kR32[idx];
        case 2: return kR16[idx];
        case 1:
            if (!rex && idx >= 4 && idx <= 7) return kR8norex[idx];
            return kR8rex[idx];
        default: return kR64[idx];
    }
}

std::string X86Decoder::render(const Operand& o) {
    switch (o.kind) {
        case OpKind::Reg: return regName(o.reg, o.size, true);
        case OpKind::Imm:
            return o.isSigned && o.imm < 0 ? "-" + hex((u64)(-o.imm)) : hex((u64)o.imm);
        case OpKind::Rel: return hex((u64)o.imm);
        case OpKind::Mem: {
            std::string s = "[";
            bool first = true;
            if (o.mem.rip_relative) { s += "rip"; first = false; }
            if (o.mem.base != Reg::NONE) {
                s += regName(o.mem.base, 8, true); first = false;
            }
            if (o.mem.index != Reg::NONE) {
                if (!first) s += "+";
                s += regName(o.mem.index, 8, true);
                if (o.mem.scale > 1) { s += "*"; s += std::to_string(o.mem.scale); }
                first = false;
            }
            if (o.mem.disp != 0 || first) {
                if (o.mem.disp < 0) s += "-" + hex((u64)(-o.mem.disp));
                else { if (!first) s += "+"; s += hex((u64)o.mem.disp); }
            }
            return s + "]";
        }
        case OpKind::Ptr: return "far";
        default: return "";
    }
}

// ----------------------------------------------------------------------------
// Prefixes
// ----------------------------------------------------------------------------
bool X86Decoder::parsePrefixes(DecodeState& s) {
    while (s.hasMore()) {
        u8 b = s.peek();
        switch (b) {
            case 0xF0: s.ins.lock = true; s.fetch(); break;
            case 0xF2: s.ins.repne = true; s.fetch(); break;
            case 0xF3: s.ins.rep = true; s.fetch(); break;
            case 0x26: case 0x2E: case 0x36: case 0x3E: case 0x64: case 0x65:
                s.ins.segmentOverride = b; s.fetch(); break;
            case 0x66: s.ins.opSizeOverride = true; s.fetch(); break;
            case 0x67: s.ins.addrSizeOverride = true; s.fetch(); break;
            default:
                if (b >= 0x40 && b <= 0x4F) {
                    s.ins.rex = true;
                    s.ins.rexW = (b & 0x8) != 0;
                    s.ins.rexR = (b & 0x4) != 0;
                    s.ins.rexX = (b & 0x2) != 0;
                    s.ins.rexB = (b & 0x1) != 0;
                    s.fetch();
                    return true; // REX is the last prefix
                }
                return true;
        }
    }
    return true;
}

// ----------------------------------------------------------------------------
// Opcode
// ----------------------------------------------------------------------------
bool X86Decoder::parseOpcode(DecodeState& s) {
    if (!s.hasMore()) return false;
    s.ins.opcode = s.fetch();
    if (s.ins.opcode == 0x0F) {
        if (!s.hasMore()) return false;
        s.ins.opcode2 = s.fetch();
    }
    return true;
}

// ----------------------------------------------------------------------------
// ModRM + SIB + displacement  (fills s.mem / s.rmIsReg)
// ----------------------------------------------------------------------------
bool X86Decoder::parseModRM(DecodeState& s) {
    if (!s.hasMore()) return false;
    u8 m = s.fetch();
    s.ins.modrm = m;
    s.ins.hasModRM = true;
    s.mod = (m >> 6) & 0x3;
    u8 reg = (m >> 3) & 0x7;
    u8 rm  = m & 0x7;
    s.groupSel = reg;               // raw opcode-extension field (never REX-extended)
    if (s.ins.rexR) reg |= 0x8;
    s.reg = reg;

    if (s.mod == 3) {
        s.rmIsReg = true;
        u8 r = rm | (s.ins.rexB ? 0x8 : 0);
        s.rm = r;
        return true;
    }

    s.rmIsReg = false;
    s.mem = MemOperand{};
    u8 rmLow = rm & 0x7;

    if (rmLow == 0x4) {
        if (!s.hasMore()) return false;
        u8 sib = s.fetch();
        s.sib = sib; s.hasSIB = true;
        u8 scale = (sib >> 6) & 0x3;
        u8 index = (sib >> 3) & 0x7;
        u8 base  = sib & 0x7;
        if (s.ins.rexX) index |= 0x8;
        if (s.ins.rexB) base |= 0x8;
        s.mem.scale = (u8)(1u << scale);
        if (index != 0x4) s.mem.index = gp(index);   // index==100b means none
        // base==101b with mod==0 -> disp32 with no base
        if (base == 0x5 && s.mod == 0) {
            s.mem.base = Reg::NONE;
        } else {
            s.mem.base = gp(base);
        }
    } else if (rmLow == 0x5 && s.mod == 0) {
        // RIP-relative in long mode; disp32 absolute otherwise.
        s.mem.rip_relative = (s.arch == Arch::X64);
        if (!s.mem.rip_relative) s.mem.base = Reg::NONE;
    } else {
        u8 base = rm | (s.ins.rexB ? 0x8 : 0);
        s.mem.base = gp(base);
    }

    // Displacement
    if (s.mod == 1) {
        if (!s.hasMore()) return false;
        s.mem.disp = (i8)s.fetch();
    } else if (s.mod == 2) {
        if (!s.hasMore(4)) return false;
        s.mem.disp = (i32)s.readLE<u32>(s.pos); s.pos += 4;
    } else if (s.mod == 0 && (rmLow == 0x5 || (s.hasSIB && (s.sib & 0x7) == 0x5))) {
        if (!s.hasMore(4)) return false;
        s.mem.disp = (i32)s.readLE<u32>(s.pos); s.pos += 4;
    }
    return true;
}

// ----------------------------------------------------------------------------
// Opcode description table
// ----------------------------------------------------------------------------
X86Decoder::OpDesc X86Decoder::describe(const DecodeState& s) {
    OpDesc d;
    u8 op = s.ins.opcode;
    bool two = (op == 0x0F);
    u8 op2 = s.ins.opcode2;

    // ---- two-byte (0F) map ----
    if (two) {
        if (op2 >= 0x80 && op2 <= 0x8F) {
            d.mnem = "j"; d.pat = Pattern::REL; d.imm = ImmForm::Id;
            d.isBranch = true; d.isConditional = true; return d;
        }
        if (op2 >= 0x90 && op2 <= 0x9F) {
            d.mnem = "set"; d.pat = Pattern::RM; d.modrm = true; d.byteOp = true; return d;
        }
        if (op2 >= 0x40 && op2 <= 0x4F) {
            d.mnem = "cmov"; d.pat = Pattern::R_RM; d.modrm = true; return d;
        }
        switch (op2) {
            case 0x05: d.mnem="syscall"; d.pat=Pattern::None; return d;
            case 0x0B: d.mnem="ud2"; d.pat=Pattern::None; return d;
            case 0x1E: d.mnem="endbr"; d.modrm=true; d.pat=Pattern::None; return d;
            case 0x1F: d.mnem="nop"; d.modrm=true; d.pat=Pattern::RM; return d;
            case 0xA0: d.mnem="push"; d.pat=Pattern::None; return d; // push fs
            case 0xA1: d.mnem="pop"; d.pat=Pattern::None; return d;  // pop fs
            case 0xA8: d.mnem="push"; d.pat=Pattern::None; return d; // push gs
            case 0xA9: d.mnem="pop"; d.pat=Pattern::None; return d;  // pop gs
            case 0xA2: d.mnem="cpuid"; d.pat=Pattern::None; return d;
            case 0x31: d.mnem="rdtsc"; d.pat=Pattern::None; return d;
            case 0xA3: d.mnem="bt";  d.modrm=true; d.pat=Pattern::RM_R; return d;
            case 0xAB: d.mnem="bts"; d.modrm=true; d.pat=Pattern::RM_R; return d;
            case 0xB3: d.mnem="btr"; d.modrm=true; d.pat=Pattern::RM_R; return d;
            case 0xBB: d.mnem="btc"; d.modrm=true; d.pat=Pattern::RM_R; return d;
            case 0xBA: d.mnem="bt";  d.modrm=true; d.pat=Pattern::RM_I; d.imm=ImmForm::Ib; return d; // grp8
            case 0xB0: d.mnem="cmpxchg"; d.modrm=true; d.pat=Pattern::RM_R; d.byteOp=true; return d;
            case 0xB1: d.mnem="cmpxchg"; d.modrm=true; d.pat=Pattern::RM_R; return d;
            case 0xC0: d.mnem="xadd"; d.modrm=true; d.pat=Pattern::RM_R; d.byteOp=true; return d;
            case 0xC1: d.mnem="xadd"; d.modrm=true; d.pat=Pattern::RM_R; return d;
            case 0xBC: d.mnem="bsf"; d.modrm=true; d.pat=Pattern::R_RM; return d;
            case 0xBD: d.mnem="bsr"; d.modrm=true; d.pat=Pattern::R_RM; return d;
            case 0xAF: d.mnem="imul"; d.pat=Pattern::R_RM; d.modrm=true; return d;
            case 0xB6: case 0xB7: d.mnem="movzx"; d.pat=Pattern::R_RM; d.modrm=true; return d;
            case 0xBE: case 0xBF: d.mnem="movsx"; d.pat=Pattern::R_RM; d.modrm=true; return d;
            case 0xB8: d.mnem="popcnt"; d.pat=Pattern::R_RM; d.modrm=true; return d;
            default: break;
        }
        if (op2 >= 0xC8 && op2 <= 0xCF) {
            d.mnem = "bswap"; d.pat = Pattern::R; return d;
        }
        d.mnem = "db"; d.pat = Pattern::None;
        return d;
    }

    // ---- one-byte map ----
    auto grp1 = [&](const char* base) {
        d.mnem = base; d.modrm = true;
    };
    switch (op) {
        case 0x00: grp1("add"); d.pat=Pattern::RM_R; d.byteOp=true; return d;
        case 0x01: grp1("add"); d.pat=Pattern::RM_R; return d;
        case 0x02: grp1("add"); d.pat=Pattern::R_RM; d.byteOp=true; return d;
        case 0x03: grp1("add"); d.pat=Pattern::R_RM; return d;
        case 0x04: d.mnem="add"; d.pat=Pattern::AL_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0x05: d.mnem="add"; d.pat=Pattern::AX_I; d.imm=ImmForm::Iz; return d;

        case 0x08: grp1("or"); d.pat=Pattern::RM_R; d.byteOp=true; return d;
        case 0x09: grp1("or"); d.pat=Pattern::RM_R; return d;
        case 0x0A: grp1("or"); d.pat=Pattern::R_RM; d.byteOp=true; return d;
        case 0x0B: grp1("or"); d.pat=Pattern::R_RM; return d;
        case 0x0C: d.mnem="or"; d.pat=Pattern::AL_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0x0D: d.mnem="or"; d.pat=Pattern::AX_I; d.imm=ImmForm::Iz; return d;

        case 0x10: grp1("adc"); d.pat=Pattern::RM_R; d.byteOp=true; return d;
        case 0x11: grp1("adc"); d.pat=Pattern::RM_R; return d;
        case 0x12: grp1("adc"); d.pat=Pattern::R_RM; d.byteOp=true; return d;
        case 0x13: grp1("adc"); d.pat=Pattern::R_RM; return d;
        case 0x14: d.mnem="adc"; d.pat=Pattern::AL_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0x15: d.mnem="adc"; d.pat=Pattern::AX_I; d.imm=ImmForm::Iz; return d;

        case 0x18: grp1("sbb"); d.pat=Pattern::RM_R; d.byteOp=true; return d;
        case 0x19: grp1("sbb"); d.pat=Pattern::RM_R; return d;
        case 0x1A: grp1("sbb"); d.pat=Pattern::R_RM; d.byteOp=true; return d;
        case 0x1B: grp1("sbb"); d.pat=Pattern::R_RM; return d;
        case 0x1C: d.mnem="sbb"; d.pat=Pattern::AL_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0x1D: d.mnem="sbb"; d.pat=Pattern::AX_I; d.imm=ImmForm::Iz; return d;

        case 0x20: grp1("and"); d.pat=Pattern::RM_R; d.byteOp=true; return d;
        case 0x21: grp1("and"); d.pat=Pattern::RM_R; return d;
        case 0x22: grp1("and"); d.pat=Pattern::R_RM; d.byteOp=true; return d;
        case 0x23: grp1("and"); d.pat=Pattern::R_RM; return d;
        case 0x24: d.mnem="and"; d.pat=Pattern::AL_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0x25: d.mnem="and"; d.pat=Pattern::AX_I; d.imm=ImmForm::Iz; return d;

        case 0x28: grp1("sub"); d.pat=Pattern::RM_R; d.byteOp=true; return d;
        case 0x29: grp1("sub"); d.pat=Pattern::RM_R; return d;
        case 0x2A: grp1("sub"); d.pat=Pattern::R_RM; d.byteOp=true; return d;
        case 0x2B: grp1("sub"); d.pat=Pattern::R_RM; return d;
        case 0x2C: d.mnem="sub"; d.pat=Pattern::AL_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0x2D: d.mnem="sub"; d.pat=Pattern::AX_I; d.imm=ImmForm::Iz; return d;

        case 0x30: grp1("xor"); d.pat=Pattern::RM_R; d.byteOp=true; return d;
        case 0x31: grp1("xor"); d.pat=Pattern::RM_R; return d;
        case 0x32: grp1("xor"); d.pat=Pattern::R_RM; d.byteOp=true; return d;
        case 0x33: grp1("xor"); d.pat=Pattern::R_RM; return d;
        case 0x34: d.mnem="xor"; d.pat=Pattern::AL_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0x35: d.mnem="xor"; d.pat=Pattern::AX_I; d.imm=ImmForm::Iz; return d;

        case 0x38: grp1("cmp"); d.pat=Pattern::RM_R; d.byteOp=true; return d;
        case 0x39: grp1("cmp"); d.pat=Pattern::RM_R; return d;
        case 0x3A: grp1("cmp"); d.pat=Pattern::R_RM; d.byteOp=true; return d;
        case 0x3B: grp1("cmp"); d.pat=Pattern::R_RM; return d;
        case 0x3C: d.mnem="cmp"; d.pat=Pattern::AL_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0x3D: d.mnem="cmp"; d.pat=Pattern::AX_I; d.imm=ImmForm::Iz; return d;

        case 0x50: case 0x51: case 0x52: case 0x53:
        case 0x54: case 0x55: case 0x56: case 0x57:
            d.mnem="push"; d.pat=Pattern::R; d.force64=true; return d;
        case 0x58: case 0x59: case 0x5A: case 0x5B:
        case 0x5C: case 0x5D: case 0x5E: case 0x5F:
            d.mnem="pop"; d.pat=Pattern::R; d.force64=true; return d;

        case 0x63: d.mnem="movsxd"; d.pat=Pattern::R_RM; d.modrm=true; return d;
        case 0x68: d.mnem="push"; d.pat=Pattern::I; d.imm=ImmForm::Iz; d.force64=true; return d;
        case 0x69: d.mnem="imul"; d.pat=Pattern::R_RM; d.modrm=true; d.imm=ImmForm::Iz; return d;
        case 0x6A: d.mnem="push"; d.pat=Pattern::I; d.imm=ImmForm::Ib; d.force64=true; return d;
        case 0x6B: d.mnem="imul"; d.pat=Pattern::R_RM; d.modrm=true; d.imm=ImmForm::Ib; return d;

        case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75: case 0x76: case 0x77:
        case 0x78: case 0x79: case 0x7A: case 0x7B: case 0x7C: case 0x7D: case 0x7E: case 0x7F:
            d.mnem="j"; d.pat=Pattern::REL; d.imm=ImmForm::Ib;
            d.isBranch=true; d.isConditional=true; return d;

        case 0x80: d.mnem="grp1"; d.modrm=true; d.pat=Pattern::RM_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0x81: d.mnem="grp1"; d.modrm=true; d.pat=Pattern::RM_I; d.imm=ImmForm::Iz; return d;
        case 0x83: d.mnem="grp1"; d.modrm=true; d.pat=Pattern::RM_I; d.imm=ImmForm::Ib; return d;

        case 0x84: d.mnem="test"; d.modrm=true; d.pat=Pattern::RM_R; d.byteOp=true; return d;
        case 0x85: d.mnem="test"; d.modrm=true; d.pat=Pattern::RM_R; return d;
        case 0x86: d.mnem="xchg"; d.modrm=true; d.pat=Pattern::RM_R; d.byteOp=true; return d;
        case 0x87: d.mnem="xchg"; d.modrm=true; d.pat=Pattern::RM_R; return d;

        case 0x88: d.mnem="mov"; d.modrm=true; d.pat=Pattern::RM_R; d.byteOp=true; return d;
        case 0x89: d.mnem="mov"; d.modrm=true; d.pat=Pattern::RM_R; return d;
        case 0x8A: d.mnem="mov"; d.modrm=true; d.pat=Pattern::R_RM; d.byteOp=true; return d;
        case 0x8B: d.mnem="mov"; d.modrm=true; d.pat=Pattern::R_RM; return d;
        case 0x8D: d.mnem="lea"; d.modrm=true; d.pat=Pattern::R_RM; return d;
        case 0x8F: d.mnem="pop"; d.modrm=true; d.pat=Pattern::RM; d.force64=true; return d;

        case 0x90: d.mnem = (s.ins.rep ? "pause" : "nop"); d.pat=Pattern::None; return d;
        case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97:
            d.mnem="xchg"; d.pat=Pattern::R; return d;
        case 0x98: d.mnem="cwde"; d.pat=Pattern::None; return d;
        case 0x99: d.mnem="cdq"; d.pat=Pattern::None; return d;
        case 0x9C: d.mnem="pushf"; d.pat=Pattern::None; return d;
        case 0x9D: d.mnem="popf"; d.pat=Pattern::None; return d;
        case 0x9E: d.mnem="sahf"; d.pat=Pattern::None; return d;
        case 0x9F: d.mnem="lahf"; d.pat=Pattern::None; return d;
        case 0x9B: d.mnem="fwait"; d.pat=Pattern::None; return d;

        case 0xA8: d.mnem="test"; d.pat=Pattern::AL_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0xA9: d.mnem="test"; d.pat=Pattern::AX_I; d.imm=ImmForm::Iz; return d;

        case 0xB0: case 0xB1: case 0xB2: case 0xB3:
        case 0xB4: case 0xB5: case 0xB6: case 0xB7:
            d.mnem="mov"; d.pat=Pattern::R_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0xB8: case 0xB9: case 0xBA: case 0xBB:
        case 0xBC: case 0xBD: case 0xBE: case 0xBF:
            d.mnem="mov"; d.pat=Pattern::R_I; d.imm=ImmForm::Iv; return d;

        case 0xC0: d.mnem="shift"; d.modrm=true; d.pat=Pattern::SHIFT; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0xC1: d.mnem="shift"; d.modrm=true; d.pat=Pattern::SHIFT; d.imm=ImmForm::Ib; return d;
        case 0xC2: d.mnem="ret"; d.pat=Pattern::I; d.imm=ImmForm::Iw; d.isReturn=true; return d;
        case 0xC3: d.mnem="ret"; d.pat=Pattern::None; d.isReturn=true; return d;
        case 0xC6: d.mnem="mov"; d.modrm=true; d.pat=Pattern::RM_I; d.byteOp=true; d.imm=ImmForm::Ib; return d;
        case 0xC7: d.mnem="mov"; d.modrm=true; d.pat=Pattern::RM_I; d.imm=ImmForm::Iz; return d;
        case 0xC9: d.mnem="leave"; d.pat=Pattern::None; return d;
        case 0xCC: d.mnem="int3"; d.pat=Pattern::None; return d;
        case 0xCD: d.mnem="int"; d.pat=Pattern::I; d.imm=ImmForm::Ib; return d;
        case 0xF4: d.mnem="hlt"; d.pat=Pattern::None; return d;
        case 0xF5: d.mnem="cmc"; d.pat=Pattern::None; return d;
        case 0xF1: d.mnem="icebp"; d.pat=Pattern::None; return d;

        case 0xD0: case 0xD1: d.mnem="shift"; d.modrm=true; d.pat=Pattern::SHIFT; return d;
        case 0xD2: case 0xD3: d.mnem="shift"; d.modrm=true; d.pat=Pattern::SHIFT; return d;

        case 0xE8: d.mnem="call"; d.pat=Pattern::REL; d.imm=ImmForm::Id; d.isBranch=true; d.isCall=true; return d;
        case 0xE9: d.mnem="jmp"; d.pat=Pattern::REL; d.imm=ImmForm::Id; d.isBranch=true; return d;
        case 0xEB: d.mnem="jmp"; d.pat=Pattern::REL; d.imm=ImmForm::Ib; d.isBranch=true; return d;
        case 0xE0: d.mnem="loopnz"; d.pat=Pattern::REL; d.imm=ImmForm::Ib; d.isBranch=true; d.isConditional=true; return d;
        case 0xE1: d.mnem="loopz"; d.pat=Pattern::REL; d.imm=ImmForm::Ib; d.isBranch=true; d.isConditional=true; return d;
        case 0xE2: d.mnem="loop"; d.pat=Pattern::REL; d.imm=ImmForm::Ib; d.isBranch=true; d.isConditional=true; return d;
        case 0xE3: d.mnem="jcxz"; d.pat=Pattern::REL; d.imm=ImmForm::Ib; d.isBranch=true; d.isConditional=true; return d;

        case 0xF6: d.mnem="grp3"; d.modrm=true; d.pat=Pattern::GRP3; d.byteOp=true; return d;
        case 0xF7: d.mnem="grp3"; d.modrm=true; d.pat=Pattern::GRP3; return d;
        case 0xF8: d.mnem="clc"; d.pat=Pattern::None; return d;
        case 0xF9: d.mnem="stc"; d.pat=Pattern::None; return d;
        case 0xFA: d.mnem="cli"; d.pat=Pattern::None; return d;
        case 0xFB: d.mnem="sti"; d.pat=Pattern::None; return d;
        case 0xFC: d.mnem="cld"; d.pat=Pattern::None; return d;
        case 0xFD: d.mnem="std"; d.pat=Pattern::None; return d;
        case 0xFE: d.mnem="grp4"; d.modrm=true; d.pat=Pattern::RM; d.byteOp=true; return d;
        case 0xFF: d.mnem="grp5"; d.modrm=true; d.pat=Pattern::GRP5; return d;

        default: d.mnem="db"; d.pat=Pattern::None; return d;
    }
}

// ----------------------------------------------------------------------------
// Immediates
// ----------------------------------------------------------------------------
i64 X86Decoder::readImmediate(DecodeState& s, ImmForm f, u8 opSize) {
    auto need = [&](std::size_t n) { return s.pos + n <= s.size; };
    switch (f) {
        case ImmForm::Ib:
            if (!need(1)) return 0;
            return (i8)s.fetch();
        case ImmForm::Iw: {
            if (!need(2)) return 0;
            i16 v = (i16)s.readLE<u16>(s.pos); s.pos += 2; return v;
        }
        case ImmForm::Id: {
            if (!need(4)) return 0;
            i32 v = (i32)s.readLE<u32>(s.pos); s.pos += 4; return v;
        }
        case ImmForm::Iz: {
            if (opSize == 2) {
                if (!need(2)) return 0;
                i16 v = (i16)s.readLE<u16>(s.pos); s.pos += 2; return v;
            }
            if (!need(4)) return 0;
            i32 v = (i32)s.readLE<u32>(s.pos); s.pos += 4; return v;
        }
        case ImmForm::Iv: {
            if (opSize == 8) {
                if (!need(8)) return 0;
                i64 v = (i64)s.readLE<u64>(s.pos); s.pos += 8; return v;
            }
            if (opSize == 2) {
                if (!need(2)) return 0;
                i16 v = (i16)s.readLE<u16>(s.pos); s.pos += 2; return v;
            }
            if (!need(4)) return 0;
            i32 v = (i32)s.readLE<u32>(s.pos); s.pos += 4; return v;
        }
        case ImmForm::Iw_Ib: {
            if (!need(3)) return 0;
            i16 v = (i16)s.readLE<u16>(s.pos); s.pos += 2; s.pos += 1; return v;
        }
        default: return 0;
    }
}

// ----------------------------------------------------------------------------
// Operand construction
// ----------------------------------------------------------------------------
void X86Decoder::buildOperands(DecodeState& s, const OpDesc& d) {
    Instruction& ins = s.ins;
    ins.nOps = 0;
    auto push = [&](const Operand& o) { if (ins.nOps < 3) ins.ops[ins.nOps++] = o; };

    // operand size in bytes
    u8 sz = d.byteOp ? 1 : (d.force64 ? (ins.rexW ? 8 : (ins.opSizeOverride ? 2 : 4))
                                      : (ins.rexW ? 8 : (ins.opSizeOverride ? 2 : 4)));
    if (d.force64 && !ins.rexW && !ins.opSizeOverride) sz = 8; // push/pop default 64
    s.opSize = sz;

    auto rmOp = [&]() -> Operand {
        if (s.rmIsReg) return Operand::makeReg(gp(s.rm), sz);
        return Operand::makeMem(s.mem, sz);
    };
    auto regOp = [&]() -> Operand { return Operand::makeReg(gp(s.reg), sz); };
    auto accOp = [&]() -> Operand { return Operand::makeReg(Reg::RAX, sz); };

    // Special-case group mnemonics resolved via /reg field.
    auto resolveGroup = [&](const char* const* names, int n) {
        int idx = s.groupSel;
        if (idx < n) ins.mnemonic = names[idx];
    };

    switch (d.pat) {
        case Pattern::RM_R: push(rmOp()); push(regOp()); break;
        case Pattern::R_RM: push(regOp()); push(rmOp()); break;
        case Pattern::RM_I: {
            push(rmOp());
            i64 imm = readImmediate(s, d.imm, sz);
            push(Operand::makeImm(imm, (d.imm==ImmForm::Ib?1:(d.imm==ImmForm::Iz?(sz==2?2:4):4)), true));
            break;
        }
        case Pattern::R_I: {
            u8 ridx = (ins.opcode & 0x7) | (ins.rexB ? 0x8 : 0);
            push(Operand::makeReg(gp(ridx), sz));
            i64 imm = readImmediate(s, d.imm, sz);
            u8 isz = (d.imm==ImmForm::Ib)?1:(d.imm==ImmForm::Iv?sz:(sz==2?2:4));
            push(Operand::makeImm(imm, isz, d.imm==ImmForm::Ib));
            break;
        }
        case Pattern::AL_I: case Pattern::AX_I: {
            push(accOp());
            i64 imm = readImmediate(s, d.imm, sz);
            push(Operand::makeImm(imm, (d.imm==ImmForm::Ib?1:(sz==2?2:4)), d.imm==ImmForm::Ib));
            break;
        }
        case Pattern::REL: {
            i64 rel = readImmediate(s, d.imm, 4);
            // target = end-of-instruction + rel. pos is now at end of rel bytes.
            u64 target = s.address + s.pos + rel;
            ins.target = target; ins.targetValid = true;
            push(Operand::makeRel(target, (d.imm==ImmForm::Ib?1:4)));
            break;
        }
        case Pattern::RM: push(rmOp()); break;
        case Pattern::I: {
            i64 imm = readImmediate(s, d.imm, sz);
            push(Operand::makeImm(imm, (d.imm==ImmForm::Ib?1:(d.imm==ImmForm::Iw?2:4)), d.imm==ImmForm::Ib));
            break;
        }
        case Pattern::R: {
            u8 ridx = (ins.opcode & 0x7) | (ins.rexB ? 0x8 : 0);
            push(Operand::makeReg(gp(ridx), sz));
            break;
        }
        case Pattern::SHIFT: {
            // shift group: /reg selects the operation
            static const char* kShift[8] = {"rol","ror","rcl","rcr","shl","shr","sal","sar"};
            int idx = s.groupSel;
            if (idx < 8) ins.mnemonic = kShift[idx];
            push(rmOp());
            if (d.imm != ImmForm::None) {
                i64 imm = readImmediate(s, d.imm, 1);
                push(Operand::makeImm(imm, 1, false));
            } else if (ins.opcode == 0xD2 || ins.opcode == 0xD3) {
                push(Operand::makeReg(Reg::RCX, 1)); // cl
            }
            break;
        }
        case Pattern::GRP3: {
            static const char* k3[8] = {"test","test","not","neg","mul","imul","div","idiv"};
            int idx = s.groupSel;
            if (idx < 8) ins.mnemonic = k3[idx];
            push(rmOp());
            if (idx <= 1 && d.imm == ImmForm::None) {
                // test r/m, imm  (0xF6/0 F7 /0) -> has imm
                u8 isz = (ins.opcode==0xF6)?1:(ins.rexW?4:(ins.opSizeOverride?2:4));
                // For grp3 test, imm follows ModRM
                ImmForm f = (ins.opcode==0xF6)?ImmForm::Ib:ImmForm::Iz;
                i64 imm = readImmediate(s, f, sz);
                push(Operand::makeImm(imm, isz, f==ImmForm::Ib));
            }
            break;
        }
        case Pattern::GRP5: {
            static const char* k5[8] = {"inc","dec","call","callf","jmp","jmpf","push","?"};
            int idx = s.groupSel;
            if (idx < 8) ins.mnemonic = k5[idx];
            if (idx == 2 || idx == 4) { ins.isBranch = true; ins.isCall = (idx==2); }
            if (idx == 2 || idx == 4 || idx == 6) sz = 8; // call/jmp/push rm default 64
            push(rmOp());
            break;
        }
        default: break;
    }

    // Resolve "grp1" (0x80/0x81/0x83) via /reg
    if (ins.mnemonic == "grp1") {
        static const char* k1[8] = {"add","or","adc","sbb","and","sub","xor","cmp"};
        resolveGroup(k1, 8);
    }
    // Resolve grp8 (0F BA) : bt/bts/btr/btc via /reg
    if (ins.opcode == 0x0F && ins.opcode2 == 0xBA) {
        static const char* k8[4] = {"bt","bts","btr","btc"};
        int idx = s.groupSel;
        if (idx < 4) ins.mnemonic = k8[idx];
    }
    // Resolve "setcc" / "jcc" / "cmovcc" condition suffix
    if (ins.mnemonic.size() >= 1 && (ins.mnemonic == "set" || ins.mnemonic == "j" || ins.mnemonic == "cmov")) {
        static const char* kCond[16] = {"o","no","b","ae","e","ne","be","a",
                                         "s","ns","p","np","l","ge","le","g"};
        int cc = 0;
        if (ins.mnemonic == "j") cc = ins.opcode2 ? (ins.opcode2 & 0xF) : (ins.opcode & 0xF);
        else if (ins.mnemonic == "cmov") cc = ins.opcode2 & 0xF;
        else cc = ins.opcode2 & 0xF; // setcc (0F 90-9F)
        if (cc < 16) ins.mnemonic += kCond[cc];
    }
}

// ----------------------------------------------------------------------------
void X86Decoder::classify(Instruction& ins) {
    const std::string& m = ins.mnemonic;
    auto pre = [&](const char* p) { return m.rfind(p, 0) == 0; };
    if (m == "nop" || m == "pause") ins.category = MnemCat::Nop;
    else if (pre("mov") || m == "lea" || m == "xchg") ins.category = MnemCat::Move;
    else if (pre("add")||pre("sub")||pre("inc")||pre("dec")||pre("neg")||pre("adc")||pre("sbb")) ins.category = MnemCat::Arith;
    else if (pre("and")||pre("or")||pre("xor")||pre("not")) ins.category = MnemCat::Logic;
    else if (pre("shl")||pre("shr")||pre("sar")||pre("rol")||pre("ror")||pre("sal")||pre("rcl")||pre("rcr")) ins.category = MnemCat::Shift;
    else if (pre("mul")||pre("div")||pre("imul")||pre("idiv")) ins.category = MnemCat::MulDiv;
    else if (pre("cmp")||pre("test")) ins.category = MnemCat::CmpTest;
    else if (m == "push") ins.category = MnemCat::Push;
    else if (m == "pop") ins.category = MnemCat::Pop;
    else if (pre("ret")) { ins.category = MnemCat::Ret; ins.isReturn = true; }
    else if (m == "call") { ins.category = MnemCat::Call; ins.isCall = true; ins.isBranch = true; }
    else if (m == "jmp") { ins.category = MnemCat::Jmp; ins.isBranch = true; }
    else if (pre("j") && m != "jmp") { ins.category = MnemCat::CondJmp; ins.isBranch = true; ins.isConditional = true; }
    else if (pre("loop")) { ins.category = MnemCat::Loop; ins.isBranch = true; ins.isConditional = true; }
    else if (m == "syscall" || m == "sysenter" || m == "int" || m == "int3") ins.category = MnemCat::Syscall;
    else ins.category = MnemCat::Other;
}

void X86Decoder::finish(DecodeState& s) {
    s.ins.length = static_cast<u32>(s.pos);
    for (u32 i = 0; i < s.ins.length && i < 15; ++i) s.ins.bytes[i] = s.code[i];
    classify(s.ins);
    // Build the textual operand string.
    s.ins.opStr.clear();
    for (int i = 0; i < s.ins.nOps; ++i) {
        if (i) s.ins.opStr += ", ";
        s.ins.opStr += render(s.ins.ops[i]);
    }
}

Instruction X86Decoder::decode(const u8* code, std::size_t size, u64 address) const {
    DecodeState s{code, size, 0, address, arch_, Instruction{}};
    s.ins.address = address;

    if (!parsePrefixes(s)) { s.ins.valid = false; s.ins.length = 1; return s.ins; }
    if (!parseOpcode(s))   { s.ins.valid = false; s.ins.length = (u32)s.pos; return s.ins; }

    OpDesc d = describe(s);
    if (d.modrm || d.pat == Pattern::RM_R || d.pat == Pattern::R_RM ||
        d.pat == Pattern::RM_I || d.pat == Pattern::RM || d.pat == Pattern::SHIFT ||
        d.pat == Pattern::GRP3 || d.pat == Pattern::GRP5) {
        if (!parseModRM(s)) { s.ins.valid = false; s.ins.length = (u32)s.pos; return s.ins; }
    }

    s.ins.mnemonic = d.mnem;
    s.ins.isBranch = d.isBranch;
    s.ins.isConditional = d.isConditional;
    s.ins.isCall = d.isCall;
    s.ins.isReturn = d.isReturn;

    buildOperands(s, d);
    finish(s);
    s.ins.valid = (s.ins.length > 0);
    return s.ins;
}

std::vector<Instruction> X86Decoder::decodeBlock(const u8* code, std::size_t size,
                                                 u64 address, std::size_t maxCount) const {
    std::vector<Instruction> out;
    std::size_t off = 0;
    while (off < size) {
        Instruction ins = decode(code + off, size - off, address + off);
        if (!ins.valid || ins.length == 0) {
            ins.valid = false; ins.length = 1; ins.mnemonic = "db";
            ins.opStr = hex(code[off]); ins.address = address + off;
            ins.bytes[0] = code[off]; ins.category = MnemCat::Unknown;
        }
        out.push_back(ins);
        off += ins.length;
        if (maxCount && out.size() >= maxCount) break;
    }
    return out;
}

std::vector<Instruction> X86Decoder::decodeLinear(const u8* code, std::size_t size,
                                                   u64 address, std::size_t maxCount) const {
    std::vector<Instruction> out;
    std::size_t off = 0;
    while (off < size && (maxCount == 0 || out.size() < maxCount)) {
        Instruction ins = decode(code + off, size - off, address + off);
        if (!ins.valid || ins.length == 0) break;
        out.push_back(ins);
        off += ins.length;
        if (ins.isBranch || ins.isReturn) break; // stop at control flow
    }
    return out;
}

} // namespace cherry::disasm
