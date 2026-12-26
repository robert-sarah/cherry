// Cherry - CPU flag computation and trace rendering.
#include "cherry/emu/cpu.h"
#include <sstream>
#include <iomanip>

namespace cherry::emu {

// ---- x86 flags ----
namespace {
inline u64 sizeMask(u8 size) { return size >= 8 ? ~0ULL : ((1ULL << (size * 8)) - 1); }
inline bool sizeSign(u64 v, u8 size) { return (v >> (size * 8 - 1)) & 1; }
inline bool parity8(u8 v) { return __builtin_parity(v) == 0; }
}

void X86State::setFlagsLogical(u64 result, u8 size) {
    u64 m = sizeMask(size);
    u64 r = result & m;
    cf = false; of = false;
    zf = (r == 0);
    sf = sizeSign(r, size);
    pf = parity8((u8)r);
    setFlagRegister();
}

void X86State::setFlagsAdd(u64 a, u64 b, u64 result, u8 size) {
    u64 m = sizeMask(size);
    u64 aa = a & m, bb = b & m, rr = result & m;
    u64 wide = aa + bb;
    cf = (wide & ~m) != 0;
    of = (sizeSign(aa, size) == sizeSign(bb, size)) && (sizeSign(rr, size) != sizeSign(aa, size));
    zf = (rr == 0);
    sf = sizeSign(rr, size);
    pf = parity8((u8)rr);
    setFlagRegister();
}

void X86State::setFlagsSub(u64 a, u64 b, u64 result, u8 size) {
    u64 m = sizeMask(size);
    u64 aa = a & m, bb = b & m, rr = result & m;
    cf = aa < bb;
    of = (sizeSign(aa, size) != sizeSign(bb, size)) && (sizeSign(rr, size) != sizeSign(aa, size));
    zf = (rr == 0);
    sf = sizeSign(rr, size);
    pf = parity8((u8)rr);
    setFlagRegister();
}

void X86State::setFlagRegister() {
    rflags = 0x202;
    if (cf) rflags |= 1u << 0;
    if (pf) rflags |= 1u << 2;
    if (zf) rflags |= 1u << 6;
    if (sf) rflags |= 1u << 7;
    if (of) rflags |= 1u << 11;
}

// ---- ARM64 flags ----
namespace {
inline bool aSign(u64 v, bool is64) { return is64 ? (v >> 63) & 1 : (v >> 31) & 1; }
inline u64 aMask(bool is64) { return is64 ? ~0ULL : 0xFFFFFFFFULL; }
}

void Arm64State::setFlagsAdd(u64 a, u64 b, u64 result, bool is64) {
    u64 m = aMask(is64);
    u64 aa = a & m, bb = b & m, rr = result & m;
    u128 wide = (u128)aa + (u128)bb;
    c = (wide >> (is64 ? 64 : 32)) != 0;
    v = (aSign(aa, is64) == aSign(bb, is64)) && (aSign(rr, is64) != aSign(aa, is64));
    n = aSign(rr, is64);
    z = (rr == 0);
}

void Arm64State::setFlagsSub(u64 a, u64 b, u64 result, bool is64) {
    u64 m = aMask(is64);
    u64 aa = a & m, bb = b & m, rr = result & m;
    c = aa >= bb;   // ARM: C = NOT borrow
    v = (aSign(aa, is64) != aSign(bb, is64)) && (aSign(rr, is64) != aSign(aa, is64));
    n = aSign(rr, is64);
    z = (rr == 0);
}

void Arm64State::setFlagsLogical(u64 result, bool is64) {
    u64 rr = result & aMask(is64);
    n = aSign(rr, is64);
    z = (rr == 0);
    // ARM logical ops leave C and V unchanged.
}

// ---- Trace rendering ----
std::string Trace::dump(std::size_t limit) const {
    std::ostringstream os;
    os << "# Cherry dynamic trace (" << events.size() << " events)\n";
    std::size_t shown = 0;
    for (const auto& e : events) {
        if (shown++ >= limit) { os << "... " << (events.size() - limit) << " more\n"; break; }
        os << std::hex << std::setfill('0');
        switch (e.kind) {
            case TraceEvent::Kind::Exec:
                os << "  [exec]  " << std::setw(12) << e.pc << "  " << e.disasm;
                if (e.taint) os << "   <taint=" << (int)e.taint << ">";
                break;
            case TraceEvent::Kind::MemRead:
                os << "  [read]  " << std::setw(12) << e.pc << "  [" << e.addr << "] = " << e.value;
                break;
            case TraceEvent::Kind::MemWrite:
                os << "  [write] " << std::setw(12) << e.pc << "  [" << e.addr << "] = " << e.value;
                break;
            case TraceEvent::Kind::Branch:
                os << "  [br]    " << std::setw(12) << e.pc << "  -> " << e.addr;
                break;
            case TraceEvent::Kind::Call:
                os << "  [call]  " << std::setw(12) << e.pc << "  -> " << e.addr;
                break;
            case TraceEvent::Kind::Return:
                os << "  [ret]   " << std::setw(12) << e.pc << "  -> " << e.addr;
                break;
            case TraceEvent::Kind::Syscall:
                os << "  [sys]   " << std::setw(12) << e.pc << "  nr=" << e.value;
                break;
            case TraceEvent::Kind::Fault:
                os << "  [FAULT] " << std::setw(12) << e.pc << "  @ " << e.addr;
                break;
        }
        os << "\n";
    }
    return os.str();
}

} // namespace cherry::emu
