// Cherry - Multi-state symbolic execution engine over real binaries.
// Interprets decoded instructions symbolically, forks on conditional branches,
// prunes infeasible paths with the solver, and merges states at join points
// using if-then-else expressions (bounded BFS exploration).
#pragma once

#include "../core/types.h"
#include "../bin/binary.h"
#include "../disasm/disassembler.h"
#include "symbolic.h"
#include <vector>
#include <map>
#include <deque>

namespace cherry::sym {

struct SymState {
    u64 pc = 0;
    std::map<int, ExprPtr> regs;     // register index -> expression (missing = 0)
    std::map<u64, ExprPtr> mem;      // word address -> expression
    std::vector<Constraint> path;
    std::size_t depth = 0;
    std::size_t id = 0;
    bool terminated = false;
    std::string reason;
    std::size_t parentA = 0, parentB = 0;   // for merge provenance
    bool merged = false;
    // Symbolic flags / last comparison (for building branch conditions).
    ExprPtr lastA, lastB, lastZF;   // ZF = (lastZF == 0)
};

struct SymResult {
    std::size_t explored = 0;      // states dequeued
    std::size_t forks = 0;
    std::size_t merges = 0;
    std::size_t pruned = 0;        // infeasible forks removed
    std::size_t terminated = 0;
    std::size_t maxDepthReached = 0;
    std::vector<SymState> finals;  // terminal states
    std::string dump() const;
};

class SymEngine {
public:
    SymEngine(const bin::Binary& bin, disasm::Arch arch);
    SymEngine(const u8* code, std::size_t size, u64 base, disasm::Arch arch);

    // Declare a symbolic input bound to a register (varId identifies it).
    void addSymbolicInput(int reg, const std::string& name, int varId, u8 width = 64);

    // Explore from `entry` with BFS, forking on branches, merging at joins.
    SymResult explore(u64 entry, std::size_t maxStates = 64,
                      std::size_t maxDepth = 128, bool enableMerge = true);

private:
    const bin::Binary* bin_ = nullptr;
    const u8* raw_ = nullptr;
    std::size_t rawSize_ = 0;
    u64 rawBase_ = 0;
    disasm::Disassembler dec_;
    Solver solver_;
    std::map<int, std::pair<std::string,int>> inputs_;   // reg -> (name,varId)
    int mergeCounter_ = 0;

    bool fetch(u64 pc, u8* out, std::size_t n) const;

    ExprPtr regExpr(SymState& s, int i);
    void    setReg(SymState& s, int i, ExprPtr e);
    ExprPtr loadExpr(SymState& s, u64 addr, u8 width);
    void    storeExpr(SymState& s, u64 addr, ExprPtr e);

    bool feasible(const std::vector<Constraint>& pc);
    // Execute one instruction on a state; returns fork targets (0/1/2).
    int stepState(SymState& s, std::vector<SymState>& outForks);
    SymState merge(const SymState& a, const SymState& b);
};

} // namespace cherry::sym
