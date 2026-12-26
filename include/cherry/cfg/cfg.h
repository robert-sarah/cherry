// Cherry - Control-flow graph recovery from a disassembled function.
#pragma once

#include "../core/types.h"
#include "../disasm/disassembler.h"
#include "../bin/binary.h"

namespace cherry::cfg {

using disasm::Instruction;

struct BasicBlock {
    u64 start = 0;
    u64 end = 0;                       // address one past last instruction
    std::vector<Instruction> insns;
    bool isEntry = false;

    // Successor edge kinds.
    enum class Edge { FallThrough, Jump, CondTrue, CondFalse, Call, Return, Indirect };
    std::vector<std::pair<u64, Edge>> succs;
    std::vector<u64> preds;

    bool contains(u64 addr) const { return addr >= start && addr < end; }
};

struct Function {
    u64 start = 0;
    std::string name;
    std::size_t size = 0;
    std::vector<BasicBlock> blocks;
    std::map<u64, std::size_t> blockIndex;   // start addr -> index

    const BasicBlock* blockAt(u64 addr) const;
    std::string toDOT(bool withBytes = false) const;
};

class CFGBuilder {
public:
    CFGBuilder(const bin::Binary& bin, disasm::Arch arch);

    // Recover the control-flow graph of the function beginning at `start`.
    Function build(u64 start, std::size_t maxBlocks = 4096);

    // Discover function entry points (symbols + call targets + prologues).
    std::vector<u64> discoverFunctions(std::size_t max = 4096) const;

private:
    const bin::Binary& bin_;
    disasm::Disassembler dec_;

    // Split a linear instruction stream into basic blocks at leaders.
    void splitBlocks(Function& fn, const std::vector<Instruction>& insns);
    void linkEdges(Function& fn);
};

} // namespace cherry::cfg
