// Cherry - Symbolic execution engine (concolic).
// Expression DAG over bit-vectors, path-condition collection, a lightweight
// bounded solver, and a concolic executor that drives branch exploration.
#pragma once

#include "../core/types.h"
#include <memory>
#include <map>
#include <set>
#include <vector>
#include <string>

namespace cherry::sym {

// ---- Expression nodes (bit-vector over `width` bits) ----
enum class Op : u8 {
    Const, Var,
    Add, Sub, Mul, UDiv, SDiv, And, Or, Xor, Shl, Shr, Sar, Not, Neg,
    Eq, Ne, Ult, Ule, Ugt, Uge, Slt, Sle,
    Land, Lor, Lnot,
    Ite                    // if-then-else: args[0]=cond, args[1]=true, args[2]=false
};

struct Expr {
    Op op = Op::Const;
    u64 value = 0;                 // Const payload
    int varId = -1;                // Var id
    std::string name;              // Var name
    u8 width = 64;                 // bit-width (8/16/32/64)
    std::vector<std::shared_ptr<Expr>> args;

    bool isConst() const { return op == Op::Const; }
    bool isVar()   const { return op == Op::Var; }
};

using ExprPtr = std::shared_ptr<Expr>;

// Constructors
ExprPtr mkConst(u64 v, u8 width = 64);
ExprPtr mkVar(const std::string& name, int id, u8 width = 64);
ExprPtr mkUnary(Op op, ExprPtr a);
ExprPtr mkBin(Op op, ExprPtr a, ExprPtr b);
ExprPtr mkCmp(Op op, ExprPtr a, ExprPtr b);
ExprPtr mkIte(ExprPtr cond, ExprPtr a, ExprPtr b);

// Concrete evaluation under an assignment (varId -> value).
// ok=false if an unassigned variable is encountered.
u64 eval(const ExprPtr& e, const std::map<int, u64>& assign, bool& ok);

// Algebraic + constant-folding simplification.
ExprPtr simplify(const ExprPtr& e);

// Collect variable ids used in an expression.
void collectVars(const ExprPtr& e, std::set<int>& out);

// Render as text (for reports).
std::string toStr(const ExprPtr& e);

// ---- Path condition ----
struct Constraint {
    ExprPtr expr;        // boolean expression (evaluates to 0/1)
    bool taken = true;   // whether this polarity held on the path
};

// ---- Lightweight bounded solver ----
// Finds concrete assignments for `vars` satisfying all constraints by
// domain enumeration + expression evaluation (bounded, deterministic).
class Solver {
public:
    // domain: varId -> [lo, hi] inclusive search range.
    bool solve(const std::vector<Constraint>& constraints,
               const std::set<int>& vars,
               const std::map<int, std::pair<u64, u64>>& domain,
               std::map<int, u64>& out);

    // Check satisfiability of a conjunction (no witness needed).
    bool satisfiable(const std::vector<Constraint>& constraints,
                     const std::map<int, u64>& concreteHint);
};

// ---- Concolic executor ----
// Tracks concrete register values alongside symbolic expressions. On each
// conditional branch it records the path constraint; afterwards you can ask
// for inputs that flip individual branches (classic DART/concolic loop).
struct SymReg {
    u64 concrete = 0;
    ExprPtr sym;      // nullptr == fully concrete
};

class ConcolicExecutor {
public:
    ConcolicExecutor();

    // Declare an input variable and bind it to a register.
    int declareInput(const std::string& name, u64 concreteValue, u8 width = 64);
    void bindInput(int varId, int regIndex);

    void reset();
    // Execute a tiny straight-line/branching program (IR-level, x86-ish).
    void runProgram(const std::vector<struct SymOp>& program);

    const std::vector<Constraint>& pathCondition() const { return path_; }
    std::vector<Constraint> negateBranch(std::size_t branchIndex) const;

    // Find a concrete input assignment that reaches a target branch outcome.
    bool solveForBranchFlip(std::size_t branchIndex, std::map<int, u64>& inputs);

    u64 regConcrete(int i) const { return regs_[i].concrete; }
    ExprPtr regSym(int i) const { return regs_[i].sym; }
    std::string dumpPath() const;

private:
    SymReg regs_[16];
    std::vector<Constraint> path_;
    std::map<int, u64> inputs_;        // varId -> concrete
    std::map<int, std::pair<u64,u64>> domains_;
    Solver solver_;

    ExprPtr regExpr(int i);            // symbolic expr for register i
    void setReg(int i, u64 concrete, ExprPtr sym);
};

// ---- Simple IR for symbolic programs ----
// This keeps the symbolic core independent of any particular ISA encoding
// while remaining expressive enough to model branchy computation.
enum class SOp : u8 { Set, Mov, Add, Sub, Cmp, JumpIf, Input };
struct SymOp {
    SOp op = SOp::Mov;
    int a = 0, b = 0;      // register indices / input var
    u64 imm = 0;
    int label = -1;        // jump target (instruction index) for JumpIf
    bool jumpIfZero = true;
};

} // namespace cherry::sym
