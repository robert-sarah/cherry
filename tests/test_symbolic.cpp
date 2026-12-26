// Cherry - Symbolic execution tests: concolic run, path condition, solver.
#include <cstdio>
#include "cherry/sym/symbolic.h"

using namespace cherry;
using namespace cherry::sym;

static int g_fail = 0;
#define CHECK(cond, msg) do { if (!(cond)) { std::printf("  FAIL: %s\n", msg); ++g_fail; } } while (0)

static void test_expr_eval() {
    std::printf("[sym] expression eval + simplify\n");
    auto x = mkVar("x", 0, 64);
    auto five = mkConst(5, 64);
    auto sum = simplify(mkBin(Op::Add, x, five));       // x + 5
    std::map<int,u64> a{{0, 10}};
    bool ok = true;
    CHECK(eval(sum, a, ok) == 15, "x+5 with x=10 == 15");

    auto z = simplify(mkBin(Op::Add, x, mkConst(0, 64)));  // x + 0 -> x
    CHECK(z->isVar(), "x+0 simplified to x");

    auto eq = simplify(mkCmp(Op::Eq, x, five));
    std::map<int,u64> b{{0, 5}};
    CHECK(eval(eq, b, ok) == 1, "(x==5) with x=5 is true");
}

static void test_concolic_branch() {
    std::printf("[sym] concolic execution + branch flip\n");
    // Program:
    //   0: Input r0 = var0        (concrete 3)
    //   1: Set   r2 = 5
    //   2: Cmp   r0, r2           (r0 - r2)
    //   3: JumpIf zero -> 5       (jz: taken iff r0 == 5)
    //   4: Set   r1 = 0           (else path)
    //   5: Set   r3 = 99          (join)
    std::vector<SymOp> prog = {
        {SOp::Input, 0, 0, 0, -1, true},
        {SOp::Set,   2, 0, 5, -1, true},
        {SOp::Cmp,   0, 2, 0, -1, true},
        {SOp::JumpIf,0, 0, 0,  5, true},
        {SOp::Set,   1, 0, 0, -1, true},
        {SOp::Set,   3, 0, 99,-1, true},
    };

    ConcolicExecutor ex;
    int var0 = ex.declareInput("input", 3);   // concrete input = 3
    ex.bindInput(var0, 0);
    ex.runProgram(prog);

    CHECK(ex.pathCondition().size() == 1, "one branch recorded");
    CHECK(!ex.pathCondition()[0].taken, "branch not taken for input=3");
    std::printf("%s", ex.dumpPath().c_str());

    // Find an input that flips the branch (should be 5).
    std::map<int,u64> found;
    bool solved = ex.solveForBranchFlip(0, found);
    CHECK(solved, "solver found a branch-flipping input");
    if (solved) {
        std::printf("  solver input: in%d = %llu\n", var0, (unsigned long long)found[var0]);
        CHECK(found[var0] == 5, "branch-flipping input is 5");
    }
}

static void test_multi_branch() {
    std::printf("[sym] two-branch exploration\n");
    // r0 = input; if (r0 > 7) via subtraction chain; then branch on r0==9.
    // 0: Input r0=var0 (concrete 0)
    // 1: Set r2=7
    // 2: Cmp r0,r2         ; r0-7
    // 3: JumpIf !zero -> 5 ; jnz taken iff r0 != 7
    // 4: Set r1=1          ; (r0==7) path
    // 5: Set r3=3
    std::vector<SymOp> prog = {
        {SOp::Input, 0, 0, 0, -1, true},
        {SOp::Set,   2, 0, 7, -1, true},
        {SOp::Cmp,   0, 2, 0, -1, true},
        {SOp::JumpIf,0, 0, 0,  5, false},
        {SOp::Set,   1, 0, 1, -1, true},
        {SOp::Set,   3, 0, 3, -1, true},
    };
    ConcolicExecutor ex;
    int v = ex.declareInput("in", 0);
    ex.bindInput(v, 0);
    ex.runProgram(prog);
    CHECK(ex.pathCondition().size() == 1, "one branch");
    CHECK(ex.pathCondition()[0].taken, "jnz taken for input=0 (0 != 7)");

    std::map<int,u64> found;
    bool solved = ex.solveForBranchFlip(0, found);
    CHECK(solved, "solver flips jnz");
    if (solved) CHECK(found[v] == 7, "flip input is 7");
}

int main() {
    std::printf("=== Cherry symbolic execution tests ===\n");
    test_expr_eval();
    test_concolic_branch();
    test_multi_branch();
    if (g_fail == 0) std::printf("ALL SYMBOLIC TESTS PASSED\n");
    else std::printf("%d FAILURES\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
