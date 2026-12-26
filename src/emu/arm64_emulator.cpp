// Cherry - AArch64 emulator implementation (integer core execution).
#include "cherry/emu/arm64_emulator.h"
#include <sstream>

namespace cherry::emu {

using disasm::Instruction;
using disasm::MnemCat;

namespace {
inline u32 bits(u32 v, int hi, int lo) { return (v >> lo) & ((1u << (hi - lo + 1)) - 1); }
inline u64 wmask(bool is64) { return is64 ? ~0ULL : 0xFFFFFFFFULL; }
inline bool wsign(u64 v, bool is64) { return is64 ? (v >> 63) & 1 : (v >> 31) & 1; }

// ARM logical (bitmask) immediate decode.
u64 decodeBitmask(bool N, u32 immr, u32 imms, bool is64) {
    u32 x = (N ? 0x40u : 0u) | ((~imms) & 0x3Fu);
    int len = -1;
    for (int i = 6; i >= 0; --i) if ((x >> i) & 1) { len = i; break; }
    if (len < 1) return 0;
    u32 size = 1u << len;
    u32 r = immr & (size - 1);
    u32 s = imms & (size - 1);
    if (s == size - 1) return 0;
    u64 welem = (s + 1 >= 64) ? ~0ULL : ((1ULL << (s + 1)) - 1);
    u64 elemMask = (size >= 64) ? ~0ULL : ((1ULL << size) - 1);
    u64 elem = (r == 0) ? welem
                        : (((welem >> r) | (welem << (size - r))) & elemMask);
    u64 result = 0;
    for (u32 i = 0; i < 64; i += size) result |= (elem << i);
    return result;
}
} // namespace

Arm64Emulator::Arm64Emulator() { reset(); }

void Arm64Emulator::reset() {
    state_ = Arm64State{};
    trace_.clear();
    halted_ = false;
    mem_.faulted = false;
    steps_ = 0;
    lastPc_ = 0;
    for (auto& t : regTaint_) t = 0;
}

void Arm64Emulator::loadCode(u64 base, const u8* code, std::size_t size, u64 entry) {
    mem_.map(base, size, PermR | PermX);
    mem_.write(base, code, size);
    state_.pc = entry;
}

void Arm64Emulator::setupStack(u64 stackBase, u64 stackSize, u64 sentinelReturn) {
    sentinel_ = sentinelReturn;
    mem_.map(stackBase, stackSize, PermR | PermW);
    // Place SP with headroom above (positive offsets) and below (stack growth).
    state_.sp = stackBase + stackSize / 2;
    state_.x[30] = sentinel_;   // LR = sentinel so `ret` halts
}

void Arm64Emulator::taintRegister(u32 reg, u8 tag) { if (reg < 32) regTaint_[reg] = tag; }
u8 Arm64Emulator::regTaint(u32 reg) const { return reg < 32 ? regTaint_[reg] : 0; }

u64 Arm64Emulator::getGpr(u32 i, bool is64, bool spAllowed) const {
    u64 v;
    if (i == 31) v = spAllowed ? state_.sp : 0;   // SP vs XZR
    else v = state_.x[i];
    return is64 ? v : (v & 0xFFFFFFFFu);
}

void Arm64Emulator::setGpr(u32 i, u64 val, bool is64, bool spAllowed) {
    val &= wmask(is64);
    if (i == 31) { if (spAllowed) state_.sp = val; return; }  // XZR writes discarded
    state_.x[i] = is64 ? val : (val & 0xFFFFFFFFu);
    if (i < 32) regTaint_[i] = 0;   // simple taint model (value-derived)
}

u64 Arm64Emulator::readMem(u64 addr, u32 size) {
    u64 v = 0;
    switch (size) {
        case 1: v = mem_.load8(addr); break;
        case 2: v = mem_.load16(addr); break;
        case 4: v = mem_.load32(addr); break;
        default: v = mem_.load64(addr); break;
    }
    trace_.record({TraceEvent::Kind::MemRead, state_.pc, addr, v, "", 0});
    return v;
}

void Arm64Emulator::writeMem(u64 addr, u64 val, u32 size, u8 taint) {
    switch (size) {
        case 1: mem_.store8(addr, (u8)val); break;
        case 2: mem_.store16(addr, (u16)val); break;
        case 4: mem_.store32(addr, (u32)val); break;
        default: mem_.store64(addr, val); break;
    }
    mem_.taintRange(addr, size, taint);
    trace_.record({TraceEvent::Kind::MemWrite, state_.pc, addr, val, "", taint});
}

bool Arm64Emulator::evalCond(u32 cond) const {
    bool n = state_.n, z = state_.z, c = state_.c, v = state_.v;
    switch (cond & 0xF) {
        case 0x0: return z;            // eq
        case 0x1: return !z;           // ne
        case 0x2: return c;            // cs/hs
        case 0x3: return !c;           // cc/lo
        case 0x4: return n;            // mi
        case 0x5: return !n;           // pl
        case 0x6: return v;            // vs
        case 0x7: return !v;           // vc
        case 0x8: return c && !z;      // hi
        case 0x9: return !c || z;      // ls
        case 0xA: return n == v;       // ge
        case 0xB: return n != v;       // lt
        case 0xC: return !z && (n == v); // gt
        case 0xD: return z || (n != v);  // le
        default: return true;          // al
    }
}

void Arm64Emulator::execute(const Instruction& ins, u32 raw, bool& branched) {
    const std::string& m = ins.mnemonic;
    u32 rd = bits(raw, 4, 0), rn = bits(raw, 9, 5), rm = bits(raw, 20, 16);
    bool is64 = bits(raw, 31, 31) == 1;

    // ---- Move wide (movz/movn/movk) + MOV (register alias) ----
    if (m == "mov") {
        u64 v = getGpr(rm, is64, true);
        setGpr(rd, v, is64, true);
        return;
    }
    if (m == "movz" || m == "movn" || m == "movk") {
        u32 hw = bits(raw, 22, 21);
        u64 imm16 = bits(raw, 20, 5);
        u64 shifted = imm16 << (hw * 16);
        if (m == "movz") setGpr(rd, shifted, is64, true);
        else if (m == "movn") setGpr(rd, ~shifted, is64, true);
        else { // movk: keep other half-words
            u64 cur = getGpr(rd, true, true);
            u64 halfMask = 0xFFFFULL << (hw * 16);
            setGpr(rd, (cur & ~halfMask) | shifted, true, true);
        }
        return;
    }

    // ---- Add / subtract (immediate or shifted register) ----
    if (m == "add" || m == "adds" || m == "sub" || m == "subs" ||
        m == "cmp" || m == "cmn") {
        bool sub = (m == "sub" || m == "subs" || m == "cmp");
        bool setflags = (m == "adds" || m == "subs" || m == "cmp" || m == "cmn");
        bool isImm = (bits(raw, 28, 23) == 0b100010);
        u64 a = getGpr(rn, is64, true);           // Rn may be SP
        u64 b;
        if (isImm) {
            u64 imm12 = bits(raw, 21, 10);
            if (bits(raw, 22, 22)) imm12 <<= 12;
            b = imm12;
        } else {
            b = getGpr(rm, is64, false);
        }
        u64 r = sub ? (a - b) : (a + b);
        if (m == "cmp" || m == "cmn") {
            if (sub) state_.setFlagsSub(a, b, r, is64);
            else     state_.setFlagsAdd(a, b, r, is64);
            return;   // cmp/cmn write no register
        }
        setGpr(rd, r, is64, true);
        if (setflags) {
            if (sub) state_.setFlagsSub(a, b, r, is64);
            else     state_.setFlagsAdd(a, b, r, is64);
        }
        return;
    }

    // ---- Logical (register or immediate) with N-bit variants + aliases ----
    if (m == "and" || m == "orr" || m == "eor" || m == "ands" ||
        m == "bic" || m == "orn" || m == "eon" || m == "bics" ||
        m == "mvn" || m == "tst") {
        u64 a = getGpr(rn, is64, false);
        u64 b;
        bool isImm = (bits(raw, 28, 23) == 0b100100);
        if (isImm) {
            b = decodeBitmask(bits(raw, 22, 22), bits(raw, 21, 16), bits(raw, 15, 10), is64);
        } else {
            b = getGpr(rm, is64, false);
        }
        bool nBit = (!isImm) && bits(raw, 21, 21) == 1;
        if (nBit) b = ~b;   // BIC/ORN/EON/BICS invert Rm
        u64 r = 0;
        bool setflags = (m == "ands" || m == "bics" || m == "tst");
        if (m == "and" || m == "ands" || m == "bic" || m == "bics" || m == "tst") r = a & b;
        else if (m == "orr" || m == "orn" || m == "mvn") r = (m == "mvn") ? b : (a | b);
        else if (m == "eor" || m == "eon") r = a ^ b;
        if (m == "tst" || m == "mvn") {
            // tst: flags only; mvn: Rd = ~Rm (a unused)
            if (m == "tst") { state_.setFlagsLogical(a & b, is64 ? 8 : 4); return; }
            setGpr(rd, ~getGpr(rm, is64, false), is64, false); return;
        }
        setGpr(rd, r, is64, false);
        if (setflags) state_.setFlagsLogical(r, is64 ? 8 : 4);
        return;
    }

    // ---- Neg / Negs (sub zr) ----
    if (m == "neg" || m == "negs") {
        u64 b = getGpr(rm, is64, false);
        u64 r = (u64)(-(i64)b);
        setGpr(rd, r, is64, false);
        if (m == "negs") state_.setFlagsSub(0, b, r, is64 ? 8 : 4);
        return;
    }

    // ---- Shifts (dp2: lsl/lsr/asr/ror) ----
    if (m == "lsl" || m == "lsr" || m == "asr" || m == "ror") {
        u64 a = getGpr(rn, is64, false), b = getGpr(rm, is64, false);
        u32 sh = (u32)(b & (is64 ? 63 : 31));
        u64 r = a;
        if (m == "lsl") r = a << sh;
        else if (m == "lsr") r = a >> sh;
        else if (m == "asr") r = (u64)((i64)a >> sh);
        else r = (a >> sh) | (a << ((is64 ? 64 : 32) - sh));
        setGpr(rd, r, is64, false);
        return;
    }

    // ---- Multiply / divide ----
    if (m == "mul" || m == "madd" || m == "msub" || m == "udiv" || m == "sdiv") {
        u64 a = getGpr(rn, is64, false), b = getGpr(rm, is64, false);
        if (m == "udiv") { setGpr(rd, b ? a / b : 0, is64, false); return; }
        if (m == "sdiv") { setGpr(rd, b ? (u64)((i64)a / (i64)b) : 0, is64, false); return; }
        u64 prod = a * b;
        if (m == "mul") { setGpr(rd, prod, is64, false); return; }
        u32 ra = bits(raw, 14, 10);
        u64 addend = getGpr(ra, is64, false);
        setGpr(rd, (m == "madd") ? (prod + addend) : (addend - prod), is64, false);
        return;
    }

    // ---- Load / store ----
    if (m.rfind("ldr", 0) == 0 || m.rfind("str", 0) == 0) {
        u32 sizeBits = bits(raw, 31, 30);
        u32 size = 1u << sizeBits;   // 1,2,4,8
        bool load = m[1] == 'd';
        u64 base = getGpr(rn, true, true);   // base may be SP
        i64 offset = 0;
        bool writeback = false;
        u64 newBase = base;
        if (bits(raw, 24, 24) == 1) {
            offset = (i64)(bits(raw, 21, 10) << sizeBits);   // unsigned scaled imm (bit 24 == 1)
        } else {
            u32 mode = bits(raw, 11, 10);
            if (mode == 0b10) {
                offset = (i64)getGpr(rm, true, false);       // register offset
            } else {
                i64 imm9 = (i64)(u64)(i32)(bits(raw, 20, 12) << 23) >> 23;  // sign-extend 9
                if (mode == 0b01) { offset = imm9; writeback = true; newBase = base + imm9; }
                else if (mode == 0b11) { offset = imm9; writeback = true; newBase = base + imm9; }
                else offset = imm9;
            }
        }
        u64 addr = base + offset;
        if (load) {
            u64 v = readMem(addr, size);
            setGpr(rd, v, is64, false);
        } else {
            u64 v = getGpr(rd, is64, false);
            writeMem(addr, v, size, regTaint(rd));
        }
        if (writeback) setGpr(rn, newBase, true, true);
        return;
    }

    // ---- Load / store pair ----
    if (m == "ldp" || m == "stp") {
        bool is64p = bits(raw, 31, 31) == 1;
        u32 slot = is64p ? 8 : 4;
        u32 rt2 = bits(raw, 14, 10);
        i64 imm7 = (i64)(u64)(i32)(bits(raw, 21, 15) << 26) >> 26;  // sign-extend 7
        i64 offset = imm7 * (i64)slot;
        u64 base = getGpr(rn, true, true);
        u64 addr = base + offset;
        if (m == "ldp") {
            u64 a = readMem(addr, slot);
            u64 b = readMem(addr + slot, slot);
            setGpr(rd, a, is64p, false);
            setGpr(rt2, b, is64p, false);
        } else {
            writeMem(addr, getGpr(rd, is64p, false), slot, regTaint(rd));
            writeMem(addr + slot, getGpr(rt2, is64p, false), slot, regTaint(rt2));
        }
        // writeback variants (post/pre-index) ignored for brevity
        return;
    }

    // ---- Branches ----
    if (m == "b" || m == "bl") {
        if (m == "bl") state_.x[30] = state_.pc;   // LR = next insn
        trace_.record({m == "bl" ? TraceEvent::Kind::Call : TraceEvent::Kind::Branch,
                       lastPc_, ins.target, 0, m, 0});
        state_.pc = ins.target;
        branched = true;
        return;
    }
    if (m.rfind("b.", 0) == 0) {                 // b.cond
        u32 cond = bits(raw, 3, 0);
        bool taken = evalCond(cond);
        trace_.record({TraceEvent::Kind::Branch, lastPc_,
                       taken ? ins.target : lastPc_ + 4, 0, m, 0});
        if (taken) state_.pc = ins.target;
        branched = true;
        return;
    }
    if (m == "cbz" || m == "cbnz") {
        u64 v = getGpr(rd, is64, false);
        bool taken = (m == "cbz") ? (v == 0) : (v != 0);
        trace_.record({TraceEvent::Kind::Branch, lastPc_,
                       taken ? ins.target : lastPc_ + 4, 0, m, 0});
        if (taken) state_.pc = ins.target;
        branched = true;
        return;
    }
    if (m == "tbz" || m == "tbnz") {
        u32 bitIdx = (bits(raw, 31, 31) << 5) | bits(raw, 23, 19);
        u64 v = getGpr(rd, false, false);
        bool set = ((v >> bitIdx) & 1) != 0;
        bool taken = (m == "tbz") ? !set : set;
        if (taken) state_.pc = ins.target;
        branched = true;
        return;
    }
    if (m == "ret") {
        u64 target = getGpr(rn, true, false);   // Rn (default X30 = LR)
        trace_.record({TraceEvent::Kind::Return, lastPc_, target, 0, "ret", 0});
        state_.pc = target;
        if (target == sentinel_) halted_ = true;
        branched = true;
        return;
    }
    if (m == "br" || m == "blr") {
        u64 target = getGpr(rn, true, false);
        if (m == "blr") state_.x[30] = state_.pc;
        state_.pc = target;
        branched = true;
        return;
    }

    // ---- System ----
    if (m == "svc" || m == "brk" || m == "hlt" || m == "sys") {
        u64 nr = getGpr(8, true, false);   // X8 = syscall number (Linux AArch64)
        trace_.record({TraceEvent::Kind::Syscall, lastPc_, 0, nr, m, 0});
        if (m == "svc" && onSyscall && !onSyscall(nr, *this)) halted_ = true;
        else if (m == "brk" || m == "hlt") halted_ = true;
        return;
    }

    if (m == "nop" || m.rfind("fmov", 0) == 0 || m == "simd") { return; }

    // Unimplemented: stop honestly.
    trace_.record({TraceEvent::Kind::Fault, lastPc_, 0, 0, "unimplemented:" + m, 0});
    halted_ = true;
}

bool Arm64Emulator::step() {
    if (halted_) return false;
    u64 pc = state_.pc;
    if (pc == sentinel_) { halted_ = true; return false; }

    u8 buf[4] = {0};
    if (!mem_.read(pc, buf, 4)) {
        trace_.record({TraceEvent::Kind::Fault, pc, pc, 0, "fetch fault", 0});
        halted_ = true; return false;
    }
    Instruction ins = dec_.decode(buf, 4, pc);
    if (!ins.valid) {
        trace_.record({TraceEvent::Kind::Fault, pc, pc, 0, "decode fault", 0});
        halted_ = true; return false;
    }
    u32 raw = (u32)buf[0] | (u32)buf[1] << 8 | (u32)buf[2] << 16 | (u32)buf[3] << 24;

    lastPc_ = pc;
    state_.pc = pc + 4;   // default fall-through

    std::string rendered = ins.mnemonic + (ins.opStr.empty() ? "" : " " + ins.opStr);
    trace_.record({TraceEvent::Kind::Exec, pc, 0, 0, rendered, 0});

    bool branched = false;
    execute(ins, raw, branched);
    ++steps_;
    return !halted_;
}

std::size_t Arm64Emulator::run(std::size_t maxSteps) {
    std::size_t n = 0;
    while (n < maxSteps && !halted_) {
        if (steps_ > 0 && breakpoints_.count(state_.pc)) break;
        if (!step()) break;
        ++n;
    }
    return n;
}

std::string Arm64Emulator::dumpState() const {
    std::ostringstream os;
    os << std::hex;
    for (int i = 0; i < 31; ++i) {
        os << "  x" << i << " = 0x" << state_.x[i];
        if (regTaint_[i]) os << " (taint=" << (int)regTaint_[i] << ")";
        os << "\n";
    }
    os << "  sp = 0x" << state_.sp << "\n";
    os << "  pc = 0x" << state_.pc << "\n";
    os << "  flags = " << (state_.n ? "N" : "-") << (state_.z ? "Z" : "-")
       << (state_.c ? "C" : "-") << (state_.v ? "V" : "-") << "\n";
    return os.str();
}

} // namespace cherry::emu
