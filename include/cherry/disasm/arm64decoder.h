// Cherry - AArch64 (ARM64) instruction decoder.
// Fixed-width 32-bit instruction set. Decodes the integer core:
//   - Data Processing (immediate): ADR/ADRP, ADD/SUB, logical, MOV wide, bitfield
//   - Branches / exception / system: B/BL, B.cond, CBZ/CBNZ, TBZ/TBNZ, BR/BLR/RET
//   - Loads and stores: LDR/STR (imm), LDP/STP, pre/post index
//   - Data Processing (register): logical, add/sub, CSEL family, mul/div, shifts
#pragma once

#include "instruction.h"

namespace cherry::disasm {

class Arm64Decoder {
public:
    Arm64Decoder() = default;

    Instruction decode(const u8* code, std::size_t size, u64 address) const;
    std::vector<Instruction> decodeBlock(const u8* code, std::size_t size,
                                         u64 address, std::size_t maxCount = 0) const;
    std::vector<Instruction> decodeLinear(const u8* code, std::size_t size,
                                          u64 address, std::size_t maxCount = 512) const;

private:
    struct State {
        const u8* code; std::size_t size; std::size_t pos = 0; u64 address;
        Instruction ins; u32 raw = 0;
        bool hasMore() const { return pos + 4 <= size; }
        u32 fetch32() {
            u32 v = (u32)code[pos] | (u32)code[pos+1] << 8 |
                    (u32)code[pos+2] << 16 | (u32)code[pos+3] << 24;
            pos += 4;
            return v;
        }
    };

    static void decodeDPImm(State& s, u32 insn);
    static void decodeBranch(State& s, u32 insn);
    static void decodeLoadStore(State& s, u32 insn);
    static void decodeDPReg(State& s, u32 insn);
    static void decodeSIMD(State& s, u32 insn);

    // Helpers
    static i64 signExtend(u64 value, int bits);
    static std::string xreg(u32 r, bool w, bool spAllowed = true);
    static std::string imm(i64 v);
    static void classify(Instruction& ins);
};

} // namespace cherry::disasm
