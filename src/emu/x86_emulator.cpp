// Cherry - x86-64 emulator implementation.
#include "cherry/emu/x86_emulator.h"
#include <sstream>
#include <set>

namespace cherry::emu {

using disasm::Instruction;
using disasm::Operand;
using disasm::OpKind;
using disasm::Reg;

namespace {
inline u64 maskFor(u8 size) { return size >= 8 ? ~0ULL : ((1ULL << (size * 8)) - 1); }
inline i64 sext(u64 v, u8 from, u8 to) {
    u64 m = 1ULL << (from * 8 - 1);
    u64 x = (v ^ m) - m;                 // sign-extend
    return (i64)(x & maskFor(to));       // then truncate to target
}
} // namespace

X86Emulator::X86Emulator() : dec_(disasm::Arch::X64) {
    state_.set(Reg::RSP, 0x7FFFF000);
}

void X86Emulator::reset() {
    state_ = X86State{};
    trace_.clear();
    halted_ = false;
    mem_.faulted = false;
    steps_ = 0;
    lastPc_ = 0;
    for (auto& t : regTaint_) t = 0;
}

void X86Emulator::loadCode(u64 base, const u8* code, std::size_t size, u64 entry) {
    base_ = base; codeSize_ = size;
    mem_.map(base, size, PermR | PermX);
    mem_.write(base, code, size);
    state_.rip = entry;
}

void X86Emulator::setupStack(u64 stackBase, u64 stackSize, u64 sentinelReturn) {
    sentinel_ = sentinelReturn;
    mem_.map(stackBase, stackSize, PermR | PermW);
    u64 top = stackBase + stackSize - 16;
    state_.set(Reg::RSP, top);
    // Push the sentinel return address so a top-level `ret` halts the run.
    push64(sentinel_);
}

void X86Emulator::taintRegister(Reg r, u8 tag) {
    unsigned i = (unsigned)r;
    if (i < 16) regTaint_[i] = tag;
}

u8 X86Emulator::regTaint(Reg r) const {
    unsigned i = (unsigned)r;
    return i < 16 ? regTaint_[i] : 0;
}

// ---- Register access ----
u64 X86Emulator::readReg(Reg r, u8 size) const {
    if (r == Reg::RIP) return state_.rip;
    u64 v = state_.get(r);
    return v & maskFor(size);
}

void X86Emulator::writeReg(Reg r, u8 size, u64 value) {
    if (r == Reg::RIP) { state_.rip = value; return; }
    unsigned i = (unsigned)r;
    if (i >= 16) return;
    if (size == 4) {
        state_.set(r, value & 0xFFFFFFFFu);   // 32-bit writes zero-extend to 64
    } else if (size == 8) {
        state_.set(r, value);
    } else {
        u64 cur = state_.get(r);
        u64 m = maskFor(size);
        state_.set(r, (cur & ~m) | (value & m));
    }
}

u64 X86Emulator::effectiveAddress(const Operand& o, const Instruction& ins) {
    if (o.mem.rip_relative) return (ins.address + ins.length) + o.mem.disp;
    u64 ea = (u64)o.mem.disp;
    if (o.mem.base != Reg::NONE)  ea += readReg(o.mem.base, 8);
    if (o.mem.index != Reg::NONE) ea += readReg(o.mem.index, 8) * o.mem.scale;
    return ea;
}

u64 X86Emulator::readOperand(const Operand& o, u8& taintOut) {
    switch (o.kind) {
        case OpKind::Imm:
        case OpKind::Rel: taintOut = 0; return (u64)o.imm;
        case OpKind::Reg: taintOut = regTaint(o.reg); return readReg(o.reg, o.size);
        case OpKind::Mem: {
            u64 ea = effectiveAddress(o, lastInstruction_);
            u64 val = 0;
            switch (o.size) {
                case 1: val = mem_.load8(ea); break;
                case 2: val = mem_.load16(ea); break;
                case 4: val = mem_.load32(ea); break;
                default: val = mem_.load64(ea); break;
            }
            u8 t = 0;
            for (u8 k = 0; k < o.size; ++k) t |= mem_.taintAt(ea + k);
            taintOut = t;
            TraceEvent e{TraceEvent::Kind::MemRead, state_.rip, ea, val, "", t};
            trace_.record(e);
            return val;
        }
        default: taintOut = 0; return 0;
    }
}

void X86Emulator::writeOperand(const Operand& o, u64 value, u8 taint) {
    switch (o.kind) {
        case OpKind::Reg:
            writeReg(o.reg, o.size, value);
            { unsigned i = (unsigned)o.reg; if (i < 16) regTaint_[i] = taint; }
            break;
        case OpKind::Mem: {
            u64 ea = effectiveAddress(o, lastInstruction_);
            switch (o.size) {
                case 1: mem_.store8(ea, (u8)value); break;
                case 2: mem_.store16(ea, (u16)value); break;
                case 4: mem_.store32(ea, (u32)value); break;
                default: mem_.store64(ea, value); break;
            }
            mem_.taintRange(ea, o.size, taint);
            TraceEvent e{TraceEvent::Kind::MemWrite, state_.rip, ea, value, "", taint};
            trace_.record(e);
            break;
        }
        default: break;
    }
}

// ---- Stack ----
void X86Emulator::push64(u64 v) {
    u64 rsp = state_.get(Reg::RSP) - 8;
    state_.set(Reg::RSP, rsp);
    mem_.write(rsp, &v, 8);
}
u64 X86Emulator::pop64() {
    u64 rsp = state_.get(Reg::RSP);
    u64 v = mem_.load64(rsp);
    state_.set(Reg::RSP, rsp + 8);
    return v;
}

// ---- Conditions ----
bool X86Emulator::evalCondition(const std::string& mnem) const {
    std::string c;
    if (mnem.rfind("cmov", 0) == 0) c = mnem.substr(4);
    else if (mnem.rfind("set", 0) == 0) c = mnem.substr(3);
    else if (!mnem.empty() && mnem[0] == 'j') c = mnem.substr(1);
    else c = mnem;

    const bool cf = state_.cf, zf = state_.zf, sf = state_.sf, of = state_.of, pf = state_.pf;
    if (c == "e"  || c == "z")  return zf;
    if (c == "ne" || c == "nz") return !zf;
    if (c == "b"  || c == "c"  || c == "nae") return cf;
    if (c == "ae" || c == "nb" || c == "nc") return !cf;
    if (c == "be" || c == "na") return cf || zf;
    if (c == "a"  || c == "nbe") return !cf && !zf;
    if (c == "s")  return sf;
    if (c == "ns") return !sf;
    if (c == "p"  || c == "pe") return pf;
    if (c == "np" || c == "po") return !pf;
    if (c == "o")  return of;
    if (c == "no") return !of;
    if (c == "l"  || c == "nge") return sf != of;
    if (c == "ge" || c == "nl") return sf == of;
    if (c == "le" || c == "ng") return zf || (sf != of);
    if (c == "g"  || c == "nle") return !zf && (sf == of);
    return false;
}

// ---- Execution ----
void X86Emulator::execute(const Instruction& ins, bool& branched) {
    const std::string& m = ins.mnemonic;
    u8 t0 = 0, t1 = 0;

    auto arith = [&](bool sub, bool withCarry) {
        u64 a = readOperand(ins.ops[0], t0);
        u64 b = readOperand(ins.ops[1], t1);
        u64 r = sub ? (a - b) : (a + b);
        if (withCarry) r += sub ? (state_.cf ? 1 : 0) : (state_.cf ? 1 : 0);
        writeOperand(ins.ops[0], r, t0 | t1);
        if (sub) state_.setFlagsSub(a, b, r, ins.ops[0].size);
        else     state_.setFlagsAdd(a, b, r, ins.ops[0].size);
    };
    auto logic = [&](u64 r, u8 t) {
        writeOperand(ins.ops[0], r, t);
        state_.setFlagsLogical(r, ins.ops[0].size);
    };

    if (m == "mov" || m == "movsxd") {
        u64 v = readOperand(ins.ops[1], t1);
        if (m == "movsxd") v = (u64)sext(v, 4, ins.ops[0].size);
        writeOperand(ins.ops[0], v, t1);
    } else if (m == "lea") {
        u64 ea = effectiveAddress(ins.ops[1], ins);
        writeOperand(ins.ops[0], ea, t1);
    } else if (m == "movzx") {
        u64 v = readOperand(ins.ops[1], t1);       // already zero-extended
        writeOperand(ins.ops[0], v, t1);
    } else if (m == "movsx") {
        u64 v = readOperand(ins.ops[1], t1);
        v = (u64)sext(v, ins.ops[1].size, ins.ops[0].size);
        writeOperand(ins.ops[0], v, t1);
    } else if (m == "add") arith(false, false);
    else if (m == "sub") arith(true, false);
    else if (m == "adc") arith(false, true);
    else if (m == "sbb") arith(true, true);
    else if (m == "cmp") {
        u64 a = readOperand(ins.ops[0], t0);
        u64 b = readOperand(ins.ops[1], t1);
        state_.setFlagsSub(a, b, a - b, ins.ops[0].size);
    } else if (m == "test") {
        u64 a = readOperand(ins.ops[0], t0);
        u64 b = readOperand(ins.ops[1], t1);
        state_.setFlagsLogical(a & b, ins.ops[0].size);
    } else if (m == "and") {
        u64 a = readOperand(ins.ops[0], t0), b = readOperand(ins.ops[1], t1);
        logic(a & b, t0 | t1);
    } else if (m == "or") {
        u64 a = readOperand(ins.ops[0], t0), b = readOperand(ins.ops[1], t1);
        logic(a | b, t0 | t1);
    } else if (m == "xor") {
        u64 a = readOperand(ins.ops[0], t0), b = readOperand(ins.ops[1], t1);
        logic(a ^ b, t0 | t1);
    } else if (m == "not") {
        u64 a = readOperand(ins.ops[0], t0);
        writeOperand(ins.ops[0], ~a, t0);
    } else if (m == "neg") {
        u64 a = readOperand(ins.ops[0], t0);
        u64 r = (u64)(-(i64)a);
        writeOperand(ins.ops[0], r, t0);
        state_.setFlagsSub(0, a, r, ins.ops[0].size);
    } else if (m == "inc" || m == "dec") {
        u64 a = readOperand(ins.ops[0], t0);
        u64 r = (m == "inc") ? a + 1 : a - 1;
        bool cf = state_.cf;
        writeOperand(ins.ops[0], r, t0);
        if (m == "inc") state_.setFlagsAdd(a, 1, r, ins.ops[0].size);
        else            state_.setFlagsSub(a, 1, r, ins.ops[0].size);
        state_.cf = cf;   // inc/dec preserve CF
    } else if (m == "shl" || m == "sal" || m == "shr" || m == "sar" ||
               m == "rol" || m == "ror" || m == "rcl" || m == "rcr") {
        u64 a = readOperand(ins.ops[0], t0);
        u64 cnt = readOperand(ins.ops[1], t1) & 0x3F;
        u8 sz = ins.ops[0].size;
        u64 r = a;
        if (cnt) {
            if (m == "shl" || m == "sal") r = (u64)(a << cnt);
            else if (m == "shr") r = a >> cnt;
            else if (m == "sar") r = (u64)((i64)sext(a, sz, 8) >> cnt);
            else if (m == "rol") r = (a << cnt) | (a >> (sz * 8 - cnt));
            else if (m == "ror") r = (a >> cnt) | (a << (sz * 8 - cnt));
            else r = a; // rcl/rcr approximated as identity for simplicity
            writeOperand(ins.ops[0], r, t0);
            state_.setFlagsLogical(r, sz);
            if (m == "shl" || m == "sal") state_.cf = (a >> (sz * 8 - cnt)) & 1;
            else if (m == "shr" || m == "sar") state_.cf = (a >> (cnt - 1)) & 1;
        }
    } else if (m == "imul") {
        if (ins.nOps == 3) {
            u64 a = readOperand(ins.ops[1], t0), b = readOperand(ins.ops[2], t1);
            writeOperand(ins.ops[0], a * b, t0 | t1);
        } else if (ins.nOps == 2) {
            u64 a = readOperand(ins.ops[0], t0), b = readOperand(ins.ops[1], t1);
            writeOperand(ins.ops[0], a * b, t0 | t1);
        } else {
            u64 a = readOperand(ins.ops[0], t0);
            u64 rax = state_.get(Reg::RAX);
            u128 r = (u128)(i64)rax * (u128)(i64)a;
            state_.set(Reg::RAX, (u64)r);
            state_.set(Reg::RDX, (u64)(r >> 64));
        }
    } else if (m == "mul") {
        u64 a = readOperand(ins.ops[0], t0);
        u128 r = (u128)state_.get(Reg::RAX) * (u128)a;
        state_.set(Reg::RAX, (u64)r);
        state_.set(Reg::RDX, (u64)(r >> 64));
    } else if (m == "div" || m == "idiv") {
        u64 a = readOperand(ins.ops[0], t0);
        if (a) {
            u128 num = ((u128)state_.get(Reg::RDX) << 64) | state_.get(Reg::RAX);
            if (m == "div") { state_.set(Reg::RAX, (u64)(num / a)); state_.set(Reg::RDX, (u64)(num % a)); }
            else {
                i128 n = (i128)num, d = (i64)a;
                state_.set(Reg::RAX, (u64)(n / d)); state_.set(Reg::RDX, (u64)(n % d));
            }
        }
    } else if (m == "xchg") {
        u64 a = readOperand(ins.ops[0], t0), b = readOperand(ins.ops[1], t1);
        writeOperand(ins.ops[0], b, t1);
        writeOperand(ins.ops[1], a, t0);
    } else if (m == "push") {
        u64 v = readOperand(ins.ops[0], t0);
        push64(v);
    } else if (m == "pop") {
        u64 v = pop64();
        writeOperand(ins.ops[0], v, 0);
    } else if (m == "leave") {
        state_.set(Reg::RSP, state_.get(Reg::RBP));
        state_.set(Reg::RBP, pop64());
    } else if (m == "nop" || m == "endbr" || m == "pause" || m == "hlt" ||
               m == "cwde" || m == "cdq" || m == "clc" || m == "stc" ||
               m == "cld" || m == "std" || m == "fwait") {
        // no state change (subset)
    } else if (m == "jmp") {
        u64 target = (ins.ops[0].kind == OpKind::Rel) ? (u64)ins.ops[0].imm
                                                      : readOperand(ins.ops[0], t0);
        TraceEvent e{TraceEvent::Kind::Branch, ins.address, target, 0, ins.mnemonic, 0};
        trace_.record(e);
        state_.rip = target;
        branched = true;
    } else if (m.rfind("j", 0) == 0 && m != "jmp") {
        bool cond = evalCondition(m);
        u64 target = (ins.ops[0].kind == OpKind::Rel) ? (u64)ins.ops[0].imm
                                                     : readOperand(ins.ops[0], t0);
        TraceEvent e{TraceEvent::Kind::Branch, ins.address, cond ? target : ins.address + ins.length,
                     0, ins.mnemonic, 0};
        trace_.record(e);
        if (cond) { state_.rip = target; }
        branched = true;
    } else if (m == "call") {
        u64 target = (ins.ops[0].kind == OpKind::Rel) ? (u64)ins.ops[0].imm
                                                     : readOperand(ins.ops[0], t0);
        push64(ins.address + ins.length);
        TraceEvent e{TraceEvent::Kind::Call, ins.address, target, 0, "call", 0};
        trace_.record(e);
        state_.rip = target;
        branched = true;
    } else if (m.rfind("ret", 0) == 0) {
        u64 target = pop64();
        TraceEvent e{TraceEvent::Kind::Return, ins.address, target, 0, "ret", 0};
        trace_.record(e);
        state_.rip = target;
        if (target == sentinel_) halted_ = true;
        branched = true;
    } else if (m.rfind("set", 0) == 0) {
        bool v = evalCondition(m);
        writeOperand(ins.ops[0], v ? 1 : 0, 0);
    } else if (m.rfind("cmov", 0) == 0) {
        if (evalCondition(m)) {
            u64 v = readOperand(ins.ops[1], t1);
            writeOperand(ins.ops[0], v, t1);
        }
    } else if (m == "syscall") {
        u64 nr = state_.get(Reg::RAX);
        TraceEvent e{TraceEvent::Kind::Syscall, ins.address, 0, nr, "syscall", 0};
        trace_.record(e);
        if (onSyscall && !onSyscall(nr, *this)) halted_ = true;
    } else {
        // Unimplemented opcode: record and stop (honest, avoids silent corruption).
        TraceEvent e{TraceEvent::Kind::Fault, ins.address, 0, 0,
                     "unimplemented:" + m, 0};
        trace_.record(e);
        halted_ = true;
    }
}

bool X86Emulator::step() {
    if (halted_) return false;
    u64 pc = state_.rip;
    if (pc == sentinel_) { halted_ = true; return false; }

    u8 buf[15] = {0};
    if (!mem_.read(pc, buf, 15)) {
        trace_.record({TraceEvent::Kind::Fault, pc, pc, 0, "fetch fault", 0});
        halted_ = true;
        return false;
    }
    Instruction ins = dec_.decode(buf, 15, pc);
    if (!ins.valid || ins.length == 0) {
        trace_.record({TraceEvent::Kind::Fault, pc, pc, 0, "decode fault", 0});
        halted_ = true;
        return false;
    }
    lastInstruction_ = ins;
    lastPc_ = pc;
    state_.rip = pc + ins.length;   // default fall-through

    std::string rendered = ins.mnemonic + (ins.opStr.empty() ? "" : " " + ins.opStr);
    trace_.record({TraceEvent::Kind::Exec, pc, 0, 0, rendered, regTaint(Reg::RAX)});

    bool branched = false;
    execute(ins, branched);
    ++steps_;
    return !halted_;
}

std::size_t X86Emulator::run(std::size_t maxSteps) {
    std::size_t n = 0;
    while (n < maxSteps && !halted_) {
        if (steps_ > 0 && breakpoints_.count(state_.rip)) break;
        if (!step()) break;
        ++n;
    }
    return n;
}

std::string X86Emulator::dumpState() const {
    std::ostringstream os;
    static const char* names[16] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                                    "r8","r9","r10","r11","r12","r13","r14","r15"};
    os << std::hex;
    for (int i = 0; i < 16; ++i) {
        os << "  " << names[i] << " = 0x" << state_.regs[i];
        if (regTaint_[i]) os << "  (taint=" << (int)regTaint_[i] << ")";
        os << "\n";
    }
    os << "  rip = 0x" << state_.rip << "\n";
    os << "  flags = " << (state_.zf ? "Z" : "-") << (state_.sf ? "S" : "-")
       << (state_.cf ? "C" : "-") << (state_.of ? "O" : "-")
       << (state_.pf ? "P" : "-") << "\n";
    return os.str();
}

} // namespace cherry::emu
