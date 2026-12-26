// Cherry - x86-64 dynamic-analysis emulator.
// Decodes with the Cherry disassembler and interprets instructions against a
// permission-checked memory model with byte-level taint and a full trace.
#pragma once

#include "../core/types.h"
#include "../disasm/disassembler.h"
#include "memory.h"
#include "cpu.h"
#include <functional>
#include <set>

namespace cherry::emu {

class X86Emulator {
public:
    X86Emulator();

    // Map a code blob at `base` and reset the CPU to `entry`.
    void loadCode(u64 base, const u8* code, std::size_t size, u64 entry);
    // Provide an explicit stack region; the sentinel return address is pushed.
    void setupStack(u64 stackBase, u64 stackSize, u64 sentinelReturn = 0xDEADC0DE0000);
    // Seed input taint on a register (dynamic-analysis input tracking).
    void taintRegister(disasm::Reg r, u8 tag);

    // Execute one instruction. Returns false when halted.
    bool step();
    // Run until return-to-sentinel, fault, breakpoint or maxSteps.
    std::size_t run(std::size_t maxSteps = 1000000);

    void reset();
    void setBreakpoint(u64 addr) { breakpoints_.insert(addr); }

    // Observability.
    const X86State& state() const { return state_; }
    X86State& state() { return state_; }
    Memory& memory() { return mem_; }
    const Memory& memory() const { return mem_; }
    const Trace& trace() const { return trace_; }
    Trace& trace() { return trace_; }

    bool halted() const { return halted_; }
    bool faulted() const { return mem_.faulted; }
    u64  lastPc() const { return lastPc_; }
    std::size_t steps() const { return steps_; }
    u8   regTaint(disasm::Reg r) const;

    // Optional syscall hook: return true to continue, false to stop.
    std::function<bool(u64 nr, X86Emulator&)> onSyscall;

    std::string dumpState() const;

private:
    Memory mem_;
    X86State state_;
    Trace trace_;
    disasm::Disassembler dec_;

    u64 base_ = 0, codeSize_ = 0;
    u64 sentinel_ = 0xDEADC0DE0000;
    u64 lastPc_ = 0;
    std::size_t steps_ = 0;
    bool halted_ = false;
    u8  regTaint_[16] = {0};
    std::set<u64> breakpoints_;

    // Operand access with taint propagation.
    u64  readOperand(const disasm::Operand& o, u8& taintOut);
    void writeOperand(const disasm::Operand& o, u64 value, u8 taint);
    u64  effectiveAddress(const disasm::Operand& o, const disasm::Instruction& ins);
    u64  readReg(disasm::Reg r, u8 size) const;
    void writeReg(disasm::Reg r, u8 size, u64 value);

    disasm::Instruction lastInstruction_;   // instruction currently executing

    bool evalCondition(const std::string& mnem) const;
    void execute(const disasm::Instruction& ins, bool& branched);
    void push64(u64 v);
    u64  pop64();
};

} // namespace cherry::emu
