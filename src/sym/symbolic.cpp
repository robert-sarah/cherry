// Cherry - Symbolic execution engine implementation.
#include "cherry/sym/symbolic.h"
#include <sstream>
#include <functional>

namespace cherry::sym {

// ---- Constructors ----
ExprPtr mkConst(u64 v, u8 width) {
    auto e = std::make_shared<Expr>();
    e->op = Op::Const; e->value = v; e->width = width;
    return e;
}
ExprPtr mkVar(const std::string& name, int id, u8 width) {
    auto e = std::make_shared<Expr>();
    e->op = Op::Var; e->name = name; e->varId = id; e->width = width;
    return e;
}
ExprPtr mkUnary(Op op, ExprPtr a) {
    auto e = std::make_shared<Expr>();
    e->op = op; e->width = a->width; e->args = {std::move(a)};
    return e;
}
ExprPtr mkBin(Op op, ExprPtr a, ExprPtr b) {
    auto e = std::make_shared<Expr>();
    e->op = op; e->width = a->width; e->args = {std::move(a), std::move(b)};
    return e;
}
ExprPtr mkCmp(Op op, ExprPtr a, ExprPtr b) {
    auto e = mkBin(op, std::move(a), std::move(b));
    e->width = 1;
    return e;
}
ExprPtr mkIte(ExprPtr cond, ExprPtr a, ExprPtr b) {
    auto e = std::make_shared<Expr>();
    e->op = Op::Ite; e->width = a->width;
    e->args = {std::move(cond), std::move(a), std::move(b)};
    return e;
}

// ---- Evaluation ----
static u64 mask(u8 w) { return w >= 64 ? ~0ULL : ((1ULL << w) - 1); }

u64 eval(const ExprPtr& e, const std::map<int, u64>& assign, bool& ok) {
    if (!e) { ok = false; return 0; }
    switch (e->op) {
        case Op::Const: return e->value & mask(e->width);
        case Op::Var: {
            auto it = assign.find(e->varId);
            if (it == assign.end()) { ok = false; return 0; }
            return it->second & mask(e->width);
        }
        case Op::Not:  return (~eval(e->args[0], assign, ok)) & mask(e->width);
        case Op::Neg:  return (u64)(-(i64)eval(e->args[0], assign, ok)) & mask(e->width);
        case Op::Lnot: return eval(e->args[0], assign, ok) ? 0 : 1;
        case Op::Ite: {
            u64 c = eval(e->args[0], assign, ok); if (!ok) return 0;
            return c ? eval(e->args[1], assign, ok) : eval(e->args[2], assign, ok);
        }
        default: break;
    }
    u64 a = eval(e->args[0], assign, ok); if (!ok) return 0;
    u64 b = e->args.size() > 1 ? eval(e->args[1], assign, ok) : 0; if (!ok) return 0;
    switch (e->op) {
        case Op::Add: return (a + b) & mask(e->width);
        case Op::Sub: return (a - b) & mask(e->width);
        case Op::Mul: return (a * b) & mask(e->width);
        case Op::UDiv: return b ? (a / b) : 0;
        case Op::SDiv: return b ? (u64)((i64)a / (i64)b) : 0;
        case Op::And: return (a & b) & mask(e->width);
        case Op::Or:  return (a | b) & mask(e->width);
        case Op::Xor: return (a ^ b) & mask(e->width);
        case Op::Shl: return (a << (b & 63)) & mask(e->width);
        case Op::Shr: return (a >> (b & 63)) & mask(e->width);
        case Op::Sar: return (u64)((i64)a >> (b & 63)) & mask(e->width);
        case Op::Eq:  return a == b;
        case Op::Ne:  return a != b;
        case Op::Ult: return a < b;
        case Op::Ule: return a <= b;
        case Op::Ugt: return a > b;
        case Op::Uge: return a >= b;
        case Op::Slt: return (i64)a < (i64)b;
        case Op::Sle: return (i64)a <= (i64)b;
        case Op::Land: return (a && b);
        case Op::Lor:  return (a || b);
        default: return 0;
    }
}

// ---- Simplification ----
ExprPtr simplify(const ExprPtr& e) {
    if (!e) return e;
    for (auto& a : e->args) a = simplify(a);

    auto isC = [&](const ExprPtr& x, u64 v) { return x->isConst() && x->value == v; };

    if (e->op == Op::Ite) {
        const auto& C = e->args[0];
        if (C->isConst()) return simplify(C->value ? e->args[1] : e->args[2]);
        return e;
    }
    if (e->args.size() == 2) {
        const auto& A = e->args[0]; const auto& B = e->args[1];
        bool ca = A->isConst(), cb = B->isConst();
        switch (e->op) {
            case Op::Add:
                if (isC(A, 0)) return B;
                if (isC(B, 0)) return A;
                if (ca && cb) return mkConst((A->value + B->value) & mask(e->width), e->width);
                break;
            case Op::Sub:
                if (isC(B, 0)) return A;
                if (ca && cb) return mkConst((A->value - B->value) & mask(e->width), e->width);
                break;
            case Op::Mul:
                if (isC(A, 1)) return B;
                if (isC(B, 1)) return A;
                if (isC(A, 0) || isC(B, 0)) return mkConst(0, e->width);
                break;
            case Op::And:
                if (isC(A, 0) || isC(B, 0)) return mkConst(0, e->width);
                if (ca && cb) return mkConst(A->value & B->value, e->width);
                break;
            case Op::Or:
                if (isC(A, 0)) return B;
                if (isC(B, 0)) return A;
                break;
            case Op::Xor:
                if (isC(A, 0)) return B;
                if (isC(B, 0)) return A;
                if (A.get() == B.get()) return mkConst(0, e->width);
                break;
            case Op::Eq: case Op::Ne:
                if (ca && cb) return mkConst(e->op == Op::Eq ? (A->value == B->value)
                                                             : (A->value != B->value), 1);
                break;
            default: break;
        }
    }
    return e;
}

void collectVars(const ExprPtr& e, std::set<int>& out) {
    if (!e) return;
    if (e->isVar()) { out.insert(e->varId); return; }
    for (const auto& a : e->args) collectVars(a, out);
}

std::string toStr(const ExprPtr& e) {
    if (!e) return "?";
    switch (e->op) {
        case Op::Const: { std::ostringstream os; os << "0x" << std::hex << e->value; return os.str(); }
        case Op::Var:   return e->name;
        case Op::Not:   return "(~" + toStr(e->args[0]) + ")";
        case Op::Neg:   return "(-" + toStr(e->args[0]) + ")";
        case Op::Lnot:  return "(!" + toStr(e->args[0]) + ")";
        case Op::Ite:   return "(ite " + toStr(e->args[0]) + " " + toStr(e->args[1]) + " " + toStr(e->args[2]) + ")";
        default: break;
    }
    // Index must match Op enum order exactly.
    static const char* names[] = {
        "?","?",                        // Const, Var (handled above)
        "+","-","*","/","%",        // Add, Sub, Mul, UDiv, SDiv
        "&","|","^","<<",">>",">>", // And, Or, Xor, Shl, Shr, Sar
        "~","-",                        // Not, Neg (handled above)
        "==","!=","<","<=",">",">=", // Eq, Ne, Ult, Ule, Ugt, Uge
        "<","<=",                        // Slt, Sle
        "&&","||","!"                  // Land, Lor, Lnot
    };
    std::string opName = names[(int)e->op];
    return "(" + toStr(e->args[0]) + " " + opName + " " +
           (e->args.size() > 1 ? toStr(e->args[1]) : std::string("")) + ")";
}

// ---- Solver ----
bool Solver::solve(const std::vector<Constraint>& constraints,
                   const std::set<int>& vars,
                   const std::map<int, std::pair<u64, u64>>& domain,
                   std::map<int, u64>& out) {
    // Enumerate candidate assignments within each variable's domain.
    std::vector<int> varlist(vars.begin(), vars.end());
    if (varlist.empty()) {
        bool ok = true;
        for (const auto& c : constraints) {
            bool eok = true;
            u64 v = eval(c.expr, out, eok);
            if (!eok || (v != 0) != c.taken) { ok = false; break; }
        }
        return ok;
    }

    // Build per-var domain ranges (default 0..255).
    std::vector<std::pair<u64,u64>> ranges;
    for (int v : varlist) {
        auto it = domain.find(v);
        ranges.push_back(it != domain.end() ? it->second : std::pair<u64,u64>{0, 255});
    }

    // Iterative product enumeration with a global iteration cap.
    std::vector<u64> cur(varlist.size());
    for (std::size_t i = 0; i < varlist.size(); ++i) cur[i] = ranges[i].first;

    const u64 kMaxIters = 2000000;
    u64 iters = 0;
    while (true) {
        if (++iters > kMaxIters) return false;
        std::map<int, u64> assign;
        for (std::size_t i = 0; i < varlist.size(); ++i) assign[varlist[i]] = cur[i];

        bool all = true;
        for (const auto& c : constraints) {
            bool eok = true;
            u64 v = eval(c.expr, assign, eok);
            if (!eok || (v != 0) != c.taken) { all = false; break; }
        }
        if (all) { out = assign; return true; }

        // increment odometer
        std::size_t k = 0;
        while (k < cur.size()) {
            if (cur[k] < ranges[k].second) { ++cur[k]; break; }
            cur[k] = ranges[k].first; ++k;
        }
        if (k == cur.size()) return false;
    }
}

bool Solver::satisfiable(const std::vector<Constraint>& constraints,
                         const std::map<int, u64>& concreteHint) {
    bool ok = true;
    for (const auto& c : constraints) {
        bool eok = true;
        u64 v = eval(c.expr, concreteHint, eok);
        if (!eok) return true;           // unconstrained vars: assume possibly satisfiable
        if ((v != 0) != c.taken) return false;
    }
    (void)ok;
    return true;
}

// ---- Concolic executor ----
ConcolicExecutor::ConcolicExecutor() { reset(); }

void ConcolicExecutor::reset() {
    for (auto& r : regs_) { r.concrete = 0; r.sym = nullptr; }
    path_.clear();
    inputs_.clear();
    domains_.clear();
}

int ConcolicExecutor::declareInput(const std::string& name, u64 concreteValue, u8 width) {
    int id = (int)inputs_.size();
    inputs_[id] = concreteValue;
    domains_[id] = {0, 255};
    (void)name; (void)width;
    return id;
}

void ConcolicExecutor::bindInput(int varId, int regIndex) {
    if (regIndex < 0 || regIndex >= 16) return;
    regs_[regIndex].concrete = inputs_.count(varId) ? inputs_[varId] : 0;
    regs_[regIndex].sym = mkVar("in" + std::to_string(varId), varId, 64);
}

ExprPtr ConcolicExecutor::regExpr(int i) {
    if (regs_[i].sym) return regs_[i].sym;
    return mkConst(regs_[i].concrete, 64);
}

void ConcolicExecutor::setReg(int i, u64 concrete, ExprPtr sym) {
    if (i < 0 || i >= 16) return;
    regs_[i].concrete = concrete;
    regs_[i].sym = sym;
}

void ConcolicExecutor::runProgram(const std::vector<SymOp>& program) {
    ExprPtr lastCmp = nullptr;
    u64 lastCmpConcrete = 0;

    int pc = 0;
    std::size_t guard = 0;
    while (pc >= 0 && pc < (int)program.size() && guard++ < 100000) {
        const SymOp& s = program[pc];
        switch (s.op) {
            case SOp::Set:
                setReg(s.a, s.imm, mkConst(s.imm, 64));
                ++pc; break;
            case SOp::Input: {
                auto it = inputs_.find(s.b);
                u64 cv = it != inputs_.end() ? it->second : 0;
                setReg(s.a, cv, mkVar("in" + std::to_string(s.b), s.b, 64));
                ++pc; break;
            }
            case SOp::Mov:
                setReg(s.a, regs_[s.b].concrete, regExpr(s.b));
                ++pc; break;
            case SOp::Add: {
                u64 cv = regs_[s.a].concrete + regs_[s.b].concrete;
                setReg(s.a, cv, simplify(mkBin(Op::Add, regExpr(s.a), regExpr(s.b))));
                ++pc; break;
            }
            case SOp::Sub: {
                u64 cv = regs_[s.a].concrete - regs_[s.b].concrete;
                setReg(s.a, cv, simplify(mkBin(Op::Sub, regExpr(s.a), regExpr(s.b))));
                ++pc; break;
            }
            case SOp::Cmp:
                lastCmpConcrete = regs_[s.a].concrete - regs_[s.b].concrete;
                lastCmp = simplify(mkBin(Op::Sub, regExpr(s.a), regExpr(s.b)));
                ++pc; break;
            case SOp::JumpIf: {
                ExprPtr zero = mkConst(0, 64);
                ExprPtr cond = simplify(mkCmp(s.jumpIfZero ? Op::Eq : Op::Ne, lastCmp, zero));
                bool taken = s.jumpIfZero ? (lastCmpConcrete == 0)
                                          : (lastCmpConcrete != 0);
                path_.push_back({cond, taken});
                if (taken) pc = s.label;
                else ++pc;
                break;
            }
        }
    }
}

std::vector<Constraint> ConcolicExecutor::negateBranch(std::size_t branchIndex) const {
    std::vector<Constraint> out;
    for (std::size_t i = 0; i < path_.size(); ++i) {
        Constraint c = path_[i];
        if (i == branchIndex) c.taken = !c.taken;
        out.push_back(c);
    }
    return out;
}

bool ConcolicExecutor::solveForBranchFlip(std::size_t branchIndex,
                                          std::map<int, u64>& resultInputs) {
    auto flipped = negateBranch(branchIndex);
    std::set<int> vars;
    for (const auto& c : flipped) collectVars(c.expr, vars);
    std::map<int, u64> out;
    if (solver_.solve(flipped, vars, domains_, out)) {
        resultInputs = out;
        return true;
    }
    return false;
}

std::string ConcolicExecutor::dumpPath() const {
    std::ostringstream os;
    os << "# path condition (" << path_.size() << " branches)\n";
    for (std::size_t i = 0; i < path_.size(); ++i) {
        os << "  [" << i << "] " << (path_[i].taken ? "TAKEN " : "NOT   ")
           << toStr(path_[i].expr) << "\n";
    }
    return os.str();
}

} // namespace cherry::sym
