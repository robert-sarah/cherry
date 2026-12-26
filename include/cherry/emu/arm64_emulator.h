// Cherry - AArch64 dynamic-analysis emulator.
// Decodes with the Cherry ARM64 decoder and interprets the integer core against
// the permission-checked memory model with taint and a full trace.
#pragma once

#include "../core/types.h"
#include "../disasm/arm64decoder.h"
#include "memory.h"
#include "cpu.h"
#include <functional>
#include <set>

namespace cherry::emu {

class Arm64Emulator {
public:
    Arm64Emulator();

    void loadCode(u64 base, const u8* code, std::size_t size, u64 entry);
    void setupStack(u64 stackBase, u64 stackSize, u64 sentinelReturn = 0xDEADC0DE0000);
    void taintRegister(u32 reg, u8 tag);

    bool step();
    std::size_t run(std::size_t maxSteps = 1000000);
    void reset();

    Arm64State& state() { return state_; }
    const Arm64State& state() const { return state_; }
    Memory& memory() { return mem_; }
    const Memory& memory() const { return mem_; }
    const Trace& trace() const { return trace_; }
    Trace& trace() { return trace_; }

    bool halted() const { return halted_; }
    bool faulted() const { return mem_.faulted; }
    u64  lastPc() const { return lastPc_; }
    std::size_t steps() const { return steps_; }
    u8   regTaint(u32 reg) const;
    std::string dumpState() const;

    std::function<bool(u64 nr, Arm64Emulator&)> onSyscall;

private:
    Memory mem_;
    Arm64State state_;
    Trace trace_;
    disasm::Arm64Decoder dec_;

    u64 sentinel_ = 0xDEADC0DE0000;
    u64 lastPc_ = 0;
    std::size_t steps_ = 0;
    bool halted_ = false;
    u8  regTaint_[32] = {0};
    std::set<u64> breakpoints_;

    // GPR access with SP/ZR semantics (reg 31 is SP when spAllowed, else XZR).
    u64  getGpr(u32 i, bool is64, bool spAllowed) const;
    void setGpr(u32 i, u64 val, bool is64, bool spAllowed);
    u64  readMem(u64 addr, u32 size);
    void writeMem(u64 addr, u64 val, u32 size, u8 taint);

    void execute(const disasm::Instruction& ins, u32 raw, bool& branched);
    bool evalCond(u32 cond) const;
};

} // namespace cherry::emu
