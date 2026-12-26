// Cherry - CPU state and dynamic trace for emulation.
#pragma once

#include "../core/types.h"
#include "../disasm/instruction.h"
#include <vector>

namespace cherry::emu {

// ---- x86-64 architectural state ----
struct X86State {
    u64 regs[16] = {0};   // index matches disasm::Reg (RAX..R15)
    u64 rip = 0;
    u64 rflags = 0x202;

    // Individual flags (kept in sync with rflags bits).
    bool cf = false, zf = false, sf = false, of = false, pf = false;

    u64  get(disasm::Reg r) const {
        unsigned i = (unsigned)r;
        return i < 16 ? regs[i] : 0;
    }
    void set(disasm::Reg r, u64 v) {
        unsigned i = (unsigned)r;
        if (i < 16) regs[i] = v;
    }

    void setFlagsLogical(u64 result, u8 size);
    void setFlagsAdd(u64 a, u64 b, u64 result, u8 size);
    void setFlagsSub(u64 a, u64 b, u64 result, u8 size);
    void setFlagRegister();

private:
    static u64 mask(u8 size) {
        return size >= 8 ? ~0ULL : ((1ULL << (size * 8)) - 1);
    }
    static bool sign(u64 v, u8 size) {
        return (v >> (size * 8 - 1)) & 1;
    }
};

// ---- AArch64 architectural state ----
struct Arm64State {
    u64 x[32] = {0};      // X0-X30 + XZR/SP slot 31
    u64 sp = 0;           // dedicated stack pointer
    u64 pc = 0;
    u64 simd[32][2] = {{0}}; // 128-bit SIMD/FP registers (V0-V31)

    // NZCV condition flags.
    bool n = false, z = false, c = false, v = false;

    u64  getReg(u32 i, bool is64) const {
        if (i == 31) return 0;            // XZR
        return is64 ? x[i] : (x[i] & 0xFFFFFFFFu);
    }
    void setReg(u32 i, u64 val, bool is64) {
        if (i == 31) return;              // XZR write discarded
        x[i] = is64 ? val : (val & 0xFFFFFFFFu);
    }

    void setFlagsAdd(u64 a, u64 b, u64 result, bool is64);
    void setFlagsSub(u64 a, u64 b, u64 result, bool is64);
    void setFlagsLogical(u64 result, bool is64);
};

// ---- Dynamic trace ----
struct TraceEvent {
    enum class Kind { Exec, MemRead, MemWrite, Branch, Call, Return, Syscall, Fault } kind;
    u64 pc = 0;
    u64 addr = 0;         // memory address / branch target / fault address
    u64 value = 0;        // value read/written
    std::string disasm;   // rendered instruction
    u8  taint = 0;
};

struct Trace {
    std::vector<TraceEvent> events;
    std::size_t maxEvents = 100000;

    void record(const TraceEvent& e) {
        if (events.size() < maxEvents) events.push_back(e);
    }
    void clear() { events.clear(); }
    std::size_t size() const { return events.size(); }
    std::string dump(std::size_t limit = 200) const;
};

} // namespace cherry::emu
