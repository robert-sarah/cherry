// Cherry - Multi-state symbolic execution engine implementation.
#include "cherry/sym/symengine.h"
#include <sstream>
#include <set>
#include <cstring>

namespace cherry::sym {

using disasm::Instruction;
using disasm::Operand;
using disasm::OpKind;
using disasm::MnemCat;

SymEngine::SymEngine(const bin::Binary& bin, disasm::Arch arch)
    : bin_(&bin), dec_(arch) {}
SymEngine::SymEngine(const u8* code, std::size_t size, u64 base, disasm::Arch arch)
    : raw_(code), rawSize_(size), rawBase_(base), dec_(arch) {}

bool SymEngine::fetch(u64 pc, u8* out, std::size_t n) const {
    std::memset(out, 0, n);
    if (bin_) {
        ByteSpan s = bin_->bytesAt(pc, n);
        if (s.empty()) return false;
        for (std::size_t i = 0; i < s.size(); ++i) out[i] = s[i];
        return true;
    }
    if (raw_ && pc >= rawBase_ && pc < rawBase_ + rawSize_) {
        std::size_t avail = rawBase_ + rawSize_ - pc;
        std::memcpy(out, raw_ + (pc - rawBase_), std::min(n, avail));
        return true;
    }
    return false;
}

void SymEngine::addSymbolicInput(int reg, const std::string& name, int varId, u8 width) {
    inputs_[reg] = {name, varId};
    (void)width;
}

ExprPtr SymEngine::regExpr(SymState& s, int i) {
    auto it = s.regs.find(i);
    if (it != s.regs.end() && it->second) return it->second;
    return mkConst(0, 64);
}

void SymEngine::setReg(SymState& s, int i, ExprPtr e) {
    if (i < 0) return;
    s.regs[i] = simplify(e);
}

ExprPtr SymEngine::loadExpr(SymState& s, u64 addr, u8 width) {
    (void)width;
    auto it = s.mem.find(addr);
    if (it != s.mem.end() && it->second) return it->second;
    // Unconstrained load: fresh constant 0 (memory not tracked symbolically here).
    return mkConst(0, 64);
}

void SymEngine::storeExpr(SymState& s, u64 addr, ExprPtr e) {
    s.mem[addr] = simplify(e);
}

// Build a symbolic operand expression; resolves memory to a concrete address
// when possible (via a lightweight concrete evaluation).
ExprPtr operandExpr(SymState& s, const Operand& o,
                    ExprPtr (*regE)(SymState&, int),
                    void (*storeE)(SymState&, u64, ExprPtr),
                    ExprPtr (*loadE)(SymState&, u64, u8),
                    int (*regIdx)(const Operand&)) {
    switch (o.kind) {
        case OpKind::Imm: return mkConst((u64)o.imm, o.size ? o.size * 8 : 64);
        case OpKind::Rel: return mkConst((u64)o.imm, 64);
        case OpKind::Reg: return regE(s, regIdx(o));
        case OpKind::Mem: {
            // address = base + index*scale + disp (concrete-ized for indexing)
            ExprPtr base = (o.mem.base != disasm::Reg::NONE) ? regE(s, (int)o.mem.base) : mkConst(0,64);
            u64 addr = 0;
            bool ok = true;
            std::map<int,u64> empty;
            addr = eval(base, empty, ok);
            if (o.mem.index != disasm::Reg::NONE) {
                ExprPtr idx = regE(s, (int)o.mem.index);
                u64 iv = eval(idx, empty, ok);
                addr += iv * o.mem.scale;
            }
            addr += (u64)o.mem.disp;
            return loadE(s, addr, o.size);
        }
        default: return mkConst(0, 64);
    }
}

// (operandExpr helper removed - logic is inlined in stepState)


bool SymEngine::feasible(const std::vector<Constraint>& pc) {
    std::set<int> vars;
    for (const auto& c : pc) collectVars(c.expr, vars);
    // Restrict solving to declared input variables; others are unconstrained.
    std::set<int> inputVars;
    std::map<int, std::pair<u64,u64>> domains;
    for (const auto& [reg, namevar] : inputs_) {
        (void)reg;
        if (vars.count(namevar.second)) {
            inputVars.insert(namevar.second);
            domains[namevar.second] = {0, 255};
        }
    }
    // If no declared inputs participate, assume feasible (conservative).
    if (inputVars.empty()) {
        return solver_.satisfiable(pc, {});
    }
    std::map<int,u64> out;
    return solver_.solve(pc, inputVars, domains, out);
}

// Build the boolean branch condition from the symbolic last-comparison.
static ExprPtr branchCondition(const std::string& mnem, const SymState& s) {
    std::string c = mnem.size() > 1 ? mnem.substr(1) : "";
    ExprPtr A = s.lastA ? s.lastA : mkConst(0,64);
    ExprPtr B = s.lastB ? s.lastB : mkConst(0,64);
    ExprPtr Z = s.lastZF ? s.lastZF : mkConst(0,64);
    if (c == "e"  || c == "z")  return mkCmp(Op::Eq, Z, mkConst(0,64));
    if (c == "ne" || c == "nz") return mkCmp(Op::Ne, Z, mkConst(0,64));
    if (c == "b"  || c == "c"  || c == "nae") return mkCmp(Op::Ult, A, B);
    if (c == "ae" || c == "nb" || c == "nc") return mkCmp(Op::Uge, A, B);
    if (c == "a"  || c == "nbe") return mkCmp(Op::Ugt, A, B);
    if (c == "be" || c == "na") return mkCmp(Op::Ule, A, B);
    if (c == "l"  || c == "nge") return mkCmp(Op::Slt, A, B);
    if (c == "ge" || c == "nl") return mkCmp(Op::Sle, B, A);
    if (c == "g"  || c == "nle") return mkCmp(Op::Slt, B, A);
    if (c == "le" || c == "ng") return mkCmp(Op::Sle, A, B);
    return nullptr;   // unknown condition -> fork both (over-approx)
}

int SymEngine::stepState(SymState& s, std::vector<SymState>& outForks) {
    u8 buf[15] = {0};
    if (!fetch(s.pc, buf, 15)) { s.terminated = true; s.reason = "unmapped"; return 2; }
    ByteSpan span(buf, 15);
    Instruction ins = dec_.decode(span.data(), span.size(), s.pc);
    if (!ins.valid || ins.length == 0) { s.terminated = true; s.reason = "decode"; return 2; }

    const std::string& m = ins.mnemonic;
    auto R = [&](int i) { return regExpr(s, i); };
    auto opx = [&](int k) -> ExprPtr {
        if (k >= ins.nOps) return mkConst(0,64);
        const Operand& o = ins.ops[k];
        if (o.kind == OpKind::Imm || o.kind == OpKind::Rel) return mkConst((u64)o.imm,64);
        if (o.kind == OpKind::Reg) return regExpr(s, (int)o.reg);
        if (o.kind == OpKind::Mem) {
            // resolve address concretely (stack/global) then load
            std::map<int,u64> empty; bool ok=true;
            u64 addr = o.mem.disp;
            if (o.mem.base != disasm::Reg::NONE) addr += eval(regExpr(s,(int)o.mem.base), empty, ok);
            if (o.mem.index != disasm::Reg::NONE) addr += eval(regExpr(s,(int)o.mem.index), empty, ok) * o.mem.scale;
            return loadExpr(s, addr, o.size);
        }
        return mkConst(0,64);
    };
    auto dstIdx = [&]() -> int {
        return (ins.nOps > 0 && ins.ops[0].kind == OpKind::Reg) ? (int)ins.ops[0].reg : -1;
    };
    auto storeDstMem = [&](ExprPtr v) {
        if (ins.nOps > 0 && ins.ops[0].kind == OpKind::Mem) {
            const Operand& o = ins.ops[0];
            std::map<int,u64> empty; bool ok=true;
            u64 addr = o.mem.disp;
            if (o.mem.base != disasm::Reg::NONE) addr += eval(regExpr(s,(int)o.mem.base), empty, ok);
            if (o.mem.index != disasm::Reg::NONE) addr += eval(regExpr(s,(int)o.mem.index), empty, ok) * o.mem.scale;
            storeExpr(s, addr, v);
        }
    };

    // Arithmetic / logic / move
    if (m == "mov" || m == "lea" || m == "movzx" || m == "movsx" || m == "movsxd") {
        ExprPtr v = (m == "lea") ? opx(1) : opx(1);
        if (dstIdx() >= 0) setReg(s, dstIdx(), v);
        else storeDstMem(v);
    } else if (m == "add") {
        ExprPtr r = mkBin(Op::Add, opx(0), opx(1));
        if (dstIdx() >= 0) setReg(s, dstIdx(), r); else storeDstMem(r);
    } else if (m == "sub") {
        ExprPtr r = mkBin(Op::Sub, opx(0), opx(1));
        if (dstIdx() >= 0) setReg(s, dstIdx(), r); else storeDstMem(r);
    } else if (m == "and") {
        ExprPtr r = mkBin(Op::And, opx(0), opx(1));
        if (dstIdx() >= 0) setReg(s, dstIdx(), r); else storeDstMem(r);
    } else if (m == "or") {
        ExprPtr r = mkBin(Op::Or, opx(0), opx(1));
        if (dstIdx() >= 0) setReg(s, dstIdx(), r); else storeDstMem(r);
    } else if (m == "xor") {
        ExprPtr r = mkBin(Op::Xor, opx(0), opx(1));
        if (dstIdx() >= 0) setReg(s, dstIdx(), r); else storeDstMem(r);
    } else if (m == "neg") {
        ExprPtr r = mkUnary(Op::Neg, opx(0));
        if (dstIdx() >= 0) setReg(s, dstIdx(), r);
    } else if (m == "not") {
        ExprPtr r = mkUnary(Op::Not, opx(0));
        if (dstIdx() >= 0) setReg(s, dstIdx(), r);
    } else if (m == "inc") {
        if (dstIdx() >= 0) setReg(s, dstIdx(), mkBin(Op::Add, opx(0), mkConst(1,64)));
    } else if (m == "dec") {
        if (dstIdx() >= 0) setReg(s, dstIdx(), mkBin(Op::Sub, opx(0), mkConst(1,64)));
    } else if (m == "imul") {
        ExprPtr r = mkBin(Op::Mul, opx(0), ins.nOps == 3 ? opx(2) : opx(1));
        if (dstIdx() >= 0) setReg(s, dstIdx(), r);
    } else if (m == "cmp") {
        s.lastA = opx(0); s.lastB = opx(1);
        s.lastZF = simplify(mkBin(Op::Sub, s.lastA, s.lastB));
    } else if (m == "test") {
        s.lastA = opx(0); s.lastB = opx(1);
        s.lastZF = simplify(mkBin(Op::And, s.lastA, s.lastB));
    } else if (m == "push") {
        // stack: treat as memory write at rsp (concrete-ized); skip full fidelity
    } else if (m == "pop") {
        if (dstIdx() >= 0) setReg(s, dstIdx(), mkConst(0,64));
    } else if (m == "call") {
        // Do not follow into callee; continue at fall-through (summary-free).
    } else if (m == "ret" || m == "retn") {
        s.terminated = true; s.reason = "return"; return 2;
    } else if (m == "jmp") {
        u64 target = ins.targetValid ? ins.target : 0;
        s.pc = target; return 0;
    } else if (!m.empty() && m[0] == 'j' && m != "jmp") {
        ExprPtr cond = branchCondition(m, s);
        u64 target = ins.targetValid ? ins.target : s.pc + ins.length;
        u64 fall = s.pc + ins.length;
        if (!cond) {
            // Unknown condition: fork both, unconstrained.
            SymState taken = s;
            taken.pc = target; taken.depth = s.depth + 1;
            outForks.push_back(taken);
            s.pc = fall; s.depth += 1;
            return 1;
        }
        // Taken branch state.
        SymState taken = s;
        taken.pc = target; taken.depth = s.depth + 1;
        Constraint tc{cond, true};
        taken.path.push_back(tc);
        // Fall-through state.
        s.pc = fall; s.depth += 1;
        s.path.push_back({cond, false});

        // Prune infeasible sides.
        bool takenFeasible = feasible(taken.path);
        bool fallFeasible  = feasible(s.path);
        if (takenFeasible && fallFeasible) {
            outForks.push_back(taken);
            return 1;
        } else if (takenFeasible) {
            s = taken;
            return 0;
        } else if (fallFeasible) {
            return 0;
        } else {
            s.terminated = true; s.reason = "infeasible"; return 2;
        }
    } else if (m == "hlt" || m == "ud2" || m == "int3") {
        s.terminated = true; s.reason = "trap"; return 2;
    }

    s.pc += ins.length;
    return 0;
}

SymState SymEngine::merge(const SymState& a, const SymState& b) {
    SymState out;
    out.pc = a.pc;
    out.id = (std::size_t)mergeCounter_++;
    out.merged = true;
    out.parentA = a.id; out.parentB = b.id;
    out.depth = std::max(a.depth, b.depth) + 1;

    // Fresh selector: 0 = came from a, 1 = came from b.
    ExprPtr sel = mkVar("merge" + std::to_string(out.id), 100000 + (int)out.id, 64);

    // Merge registers: Ite(sel, b, a).
    std::set<int> keys;
    for (auto& [k, v] : a.regs) keys.insert(k);
    for (auto& [k, v] : b.regs) keys.insert(k);
    for (int k : keys) {
        ExprPtr ea = a.regs.count(k) ? a.regs.at(k) : mkConst(0,64);
        ExprPtr eb = b.regs.count(k) ? b.regs.at(k) : mkConst(0,64);
        out.regs[k] = simplify(mkIte(sel, eb, ea));
    }
    // Merge memory similarly.
    std::set<u64> mkeys;
    for (auto& [k, v] : a.mem) mkeys.insert(k);
    for (auto& [k, v] : b.mem) mkeys.insert(k);
    for (u64 k : mkeys) {
        ExprPtr ea = a.mem.count(k) ? a.mem.at(k) : mkConst(0,64);
        ExprPtr eb = b.mem.count(k) ? b.mem.at(k) : mkConst(0,64);
        out.mem[k] = simplify(mkIte(sel, eb, ea));
    }

    // Merged path condition: (sel -> A.path) && (!sel -> B.path).
    for (const auto& c : a.path) {
        // sel==0 implies c  <=>  Or(sel, c)
        out.path.push_back({mkCmp(Op::Lor, sel, c.expr), true});
    }
    for (const auto& c : b.path) {
        // sel==1 implies c  <=>  Or(Not(sel), c)
        out.path.push_back({mkCmp(Op::Lor, mkUnary(Op::Lnot, sel), c.expr), true});
    }
    return out;
}

SymResult SymEngine::explore(u64 entry, std::size_t maxStates,
                             std::size_t maxDepth, bool enableMerge) {
    SymResult res;
    SymState init;
    init.pc = entry;
    init.id = 0;
    for (const auto& [reg, namevar] : inputs_) {
        init.regs[reg] = mkVar(namevar.first, namevar.second, 64);
    }

    std::vector<SymState> wave{init};
    std::set<std::string> visited;   // (pc + polarity signature) dedup

    while (!wave.empty() && res.explored < maxStates) {
        // Group this wave's states by PC and merge co-located states.
        std::map<u64, std::vector<SymState>> byPc;
        for (auto& s : wave) byPc[s.pc].push_back(s);

        std::vector<SymState> next;
        for (auto& [pc, group] : byPc) {
            // States to process at this PC: merge them, or keep each.
            std::vector<SymState> toProcess;
            if (enableMerge && group.size() > 1) {
                SymState rep = group[0];
                for (std::size_t i = 1; i < group.size(); ++i) {
                    rep = merge(rep, group[i]);
                    ++res.merges;
                }
                toProcess.push_back(rep);
            } else {
                for (auto& s : group) toProcess.push_back(s);
            }

            for (auto& rep : toProcess) {
                // Dedup by (pc + depth + path polarity signature).
                std::string sig = std::to_string(rep.pc) + "|" +
                                  std::to_string(rep.depth) + "|";
                for (const auto& c : rep.path) sig += c.taken ? "1" : "0";
                if (visited.count(sig)) continue;
                visited.insert(sig);

                ++res.explored;
                res.maxDepthReached = std::max(res.maxDepthReached, rep.depth);

                if (rep.depth >= maxDepth) {
                    rep.terminated = true; rep.reason = "max-depth";
                    res.finals.push_back(rep); ++res.terminated;
                    continue;
                }

                std::vector<SymState> forks;
                int r = stepState(rep, forks);
                if (r == 2) {
                    ++res.terminated;
                    res.finals.push_back(rep);
                } else {
                    if (r == 1) {
                        ++res.forks;
                        for (auto& f : forks) next.push_back(f);
                    }
                    next.push_back(rep);
                }
            }
        }
        wave = std::move(next);
    }
    return res;
}

std::string SymResult::dump() const {
    std::ostringstream os;
    os << "# Cherry symbolic execution result\n";
    os << "  states explored : " << explored << "\n";
    os << "  branch forks    : " << forks << "\n";
    os << "  state merges    : " << merges << "\n";
    os << "  infeasible pruned: " << pruned << "\n";
    os << "  terminated      : " << terminated << "\n";
    os << "  max depth       : " << maxDepthReached << "\n";
    for (const auto& f : finals) {
        os << "  [path " << f.id << "] pc=0x" << std::hex << f.pc << std::dec
           << " depth=" << f.depth << "  (" << f.reason << ")  constraints=" << f.path.size()
           << (f.merged ? "  [merged]" : "") << "\n";
    }
    return os.str();
}

} // namespace cherry::sym
