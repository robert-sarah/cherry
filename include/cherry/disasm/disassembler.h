// Cherry - Architecture-dispatching disassembler facade.
// Selects the correct backend (x86-64 or AArch64) and exposes a uniform API
// used by the CFG builder, the analyser and the GUI.
#pragma once

#include "instruction.h"
#include "x86decoder.h"
#include "arm64decoder.h"

namespace cherry::disasm {

class Disassembler {
public:
    explicit Disassembler(Arch arch = Arch::X64) : arch_(arch), x86_(arch), arm64_() {}

    Arch arch() const { return arch_; }
    bool isARM() const { return arch_ == Arch::ARM64; }

    Instruction decode(const u8* code, std::size_t size, u64 address) const {
        return isARM() ? arm64_.decode(code, size, address)
                       : x86_.decode(code, size, address);
    }

    std::vector<Instruction> decodeBlock(const u8* code, std::size_t size,
                                         u64 address, std::size_t maxCount = 0) const {
        return isARM() ? arm64_.decodeBlock(code, size, address, maxCount)
                       : x86_.decodeBlock(code, size, address, maxCount);
    }

    std::vector<Instruction> decodeLinear(const u8* code, std::size_t size,
                                          u64 address, std::size_t maxCount = 512) const {
        return isARM() ? arm64_.decodeLinear(code, size, address, maxCount)
                       : x86_.decodeLinear(code, size, address, maxCount);
    }

private:
    Arch arch_;
    X86Decoder x86_;
    Arm64Decoder arm64_;
};

} // namespace cherry::disasm
