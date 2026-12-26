// Cherry - Table-driven x86 / x86-64 instruction decoder.
// Single-pass decoder with correct length recovery across legacy prefixes, REX,
// ModRM, SIB, displacement and immediate. Decodes the core integer instruction
// set and gracefully degrades to data bytes for undecoded encodings.
#pragma once

#include "instruction.h"

namespace cherry::disasm {

class X86Decoder {
public:
    explicit X86Decoder(Arch arch = Arch::X64) : arch_(arch) {}

    // Decode one instruction at `address`. valid=true on success.
    Instruction decode(const u8* code, std::size_t size, u64 address) const;

    // Decode a linear run starting at `address`.
    std::vector<Instruction> decodeBlock(const u8* code, std::size_t size,
                                         u64 address, std::size_t maxCount = 0) const;

    // Decode up to a target address or `maxCount`, stopping at control flow.
    std::vector<Instruction> decodeLinear(const u8* code, std::size_t size,
                                          u64 address, std::size_t maxCount = 512) const;

private:
    Arch arch_;

    // How the immediate is encoded for an opcode form.
    enum class ImmForm : u8 { None, Ib, Iw, Id, Iw_Ib, Iz, Iv };
    // How operands are wired.
    enum class Pattern : u8 {
        None, RM_R, R_RM, RM_I, R_I, AL_I, AX_I, REL, RELAXED,
        RM, I, R, ACC_RM, MOFFS, SHIFT, GRP3, GRP5
    };

    struct OpDesc {
        const char* mnem = "db";
        bool     modrm = false;
        ImmForm  imm = ImmForm::None;
        Pattern  pat = Pattern::None;
        bool     force64 = false;   // default operand size is 64 (push/pop/call/jmp/ret)
        bool     byteOp = false;    // fixed 8-bit operand
        bool     isBranch = false;
        bool     isConditional = false;
        bool     isCall = false;
        bool     isReturn = false;
    };

    struct DecodeState {
        const u8* code = nullptr;
        std::size_t size = 0;
        std::size_t pos = 0;
        u64 address = 0;
        Arch arch = Arch::X64;
        Instruction ins;

        // Decoded encoding fields.
        u8 mod = 0, reg = 0, rm = 0, sib = 0;
        u8 groupSel = 0;            // raw 3-bit /reg opcode extension (not REX-extended)
        bool hasSIB = false;
        MemOperand mem;
        bool rmIsReg = false;
        u8 opSize = 4;              // GP operand size in bytes
        u8 rmSize = 4;

        bool hasMore(std::size_t n = 1) const { return pos + n <= size; }
        u8 peek(std::size_t off = 0) const { return code[pos + off]; }
        u8 fetch() { return code[pos++]; }
        template <typename T> T readLE(std::size_t off) const {
            T v = 0; std::memcpy(&v, code + off, sizeof(T)); return v;
        }
    };

    static bool  parsePrefixes(DecodeState& s);
    static bool  parseOpcode(DecodeState& s);
    static bool  parseModRM(DecodeState& s);
    static OpDesc describe(const DecodeState& s);
    static void  buildOperands(DecodeState& s, const OpDesc& d);
    static i64   readImmediate(DecodeState& s, ImmForm f, u8 opSize);
    static void  classify(Instruction& ins);
    static void  finish(DecodeState& s);

    static Reg  gp(u8 idx);
    static std::string regName(Reg r, u8 size, bool rex);
    static std::string render(const Operand& o);
};

} // namespace cherry::disasm
