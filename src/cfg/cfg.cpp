// Cherry - CFG recovery implementation.
#include "cherry/cfg/cfg.h"
#include <set>
#include <sstream>

namespace cherry::cfg {

using disasm::Instruction;
using disasm::MnemCat;

const BasicBlock* Function::blockAt(u64 addr) const {
    for (const auto& b : blocks)
        if (b.contains(addr)) return &b;
    return nullptr;
}

std::string Function::toDOT(bool withBytes) const {
    std::ostringstream os;
    os << "digraph \"sub_" << std::hex << start << "\" {\n";
    os << "  node [shape=box,fontname=\"monospace\",fontsize=10];\n";
    for (const auto& b : blocks) {
        os << "  \"bb_" << std::hex << b.start << "\" [label=\"";
        os << "bb_" << std::hex << b.start << "\\n";
        for (const auto& i : b.insns) {
            if (withBytes) {
                os << hexBytes(i.bytes, i.bytes + i.length) << "  ";
            }
            os << i.mnemonic;
            if (!i.opStr.empty()) os << " " << i.opStr;
            os << "\\l";
        }
        os << "\"];\n";
    }
    for (const auto& b : blocks) {
        for (const auto& [succ, kind] : b.succs) {
            const char* style = "";
            const char* lbl = "";
            switch (kind) {
                case BasicBlock::Edge::CondTrue:  style = "color=green"; lbl = "true"; break;
                case BasicBlock::Edge::CondFalse: style = "color=red";   lbl = "false"; break;
                case BasicBlock::Edge::Jump:      style = "color=black"; lbl = "jmp"; break;
                case BasicBlock::Edge::FallThrough: style = "color=gray"; lbl = ""; break;
                case BasicBlock::Edge::Call:      style = "color=blue,dashed"; lbl = "call"; break;
                case BasicBlock::Edge::Return:    style = "color=orange"; lbl = "ret"; break;
                default: style = "color=black"; break;
            }
            os << "  \"bb_" << std::hex << b.start << "\" -> \"bb_" << std::hex << succ
               << "\" [" << style << ",label=\"" << lbl << "\"];\n";
        }
    }
    os << "}\n";
    return os.str();
}

CFGBuilder::CFGBuilder(const bin::Binary& bin, disasm::Arch arch)
    : bin_(bin), dec_(arch) {}

Function CFGBuilder::build(u64 start, std::size_t maxBlocks) {
    Function fn;
    fn.start = start;

    std::map<u64, Instruction> insns;
    std::set<u64> leaders;
    std::set<u64> decoded;
    std::vector<u64> worklist;

    leaders.insert(start);
    worklist.push_back(start);

    std::size_t guard = 0;
    while (!worklist.empty() && insns.size() < maxBlocks * 64 && guard++ < 100000) {
        u64 addr = worklist.back();
        worklist.pop_back();
        if (decoded.count(addr)) continue;

        u64 cur = addr;
        while (true) {
            if (decoded.count(cur)) break;
            ByteSpan span = bin_.bytesAt(cur, 15);
            if (span.empty()) break;
            Instruction ins = dec_.decode(span.data(), span.size(), cur);
            if (!ins.valid || ins.length == 0) break;

            insns[cur] = ins;
            decoded.insert(cur);

            bool isTerm = ins.isReturn || (ins.isBranch && !ins.isCall);
            if (ins.isBranch && !ins.isCall && ins.targetValid) {
                leaders.insert(ins.target);
                worklist.push_back(ins.target);
            }
            if (isTerm) {
                u64 next = cur + ins.length;
                if (ins.isConditional) {
                    leaders.insert(next);
                    worklist.push_back(next);
                }
                break;
            }
            cur += ins.length;
        }
    }

    // Convert the address-indexed map into an address-ordered instruction list.
    std::vector<Instruction> ordered;
    ordered.reserve(insns.size());
    for (const auto& [addr, ins] : insns) ordered.push_back(ins);

    splitBlocks(fn, ordered);
    linkEdges(fn);

    fn.size = insns.size();
    return fn;
}

void CFGBuilder::splitBlocks(Function& fn, const std::vector<Instruction>& insns) {
    // insns passed as sorted-by-address vector; rebuild leaders split.
    if (insns.empty()) return;

    std::set<u64> leaderSet;
    leaderSet.insert(fn.start);
    for (const auto& i : insns) {
        if (i.isBranch && !i.isCall && i.targetValid) leaderSet.insert(i.target);
    }
    // fallthrough after conditional branch is a leader
    for (std::size_t k = 0; k < insns.size(); ++k) {
        const auto& i = insns[k];
        bool isTerm = i.isReturn || (i.isBranch && !i.isCall);
        if (isTerm && i.isConditional && k + 1 < insns.size()) {
            leaderSet.insert(insns[k + 1].address);
        }
        // also: any instruction immediately after an unconditional jmp/ret that is
        // otherwise targeted is handled by target leaders above.
    }

    BasicBlock cur;
    bool open = false;
    for (std::size_t k = 0; k < insns.size(); ++k) {
        const auto& i = insns[k];
        if (!open || leaderSet.count(i.address)) {
            if (open) { fn.blocks.push_back(cur); }
            cur = BasicBlock{};
            cur.start = i.address;
            cur.isEntry = (i.address == fn.start);
            open = true;
        }
        cur.insns.push_back(i);
        cur.end = i.address + i.length;

        bool isTerm = i.isReturn || (i.isBranch && !i.isCall);
        if (isTerm && k + 1 < insns.size()) {
            // close block after terminator
            fn.blocks.push_back(cur);
            open = false;
        }
    }
    if (open) fn.blocks.push_back(cur);

    for (std::size_t idx = 0; idx < fn.blocks.size(); ++idx)
        fn.blockIndex[fn.blocks[idx].start] = idx;
}

void CFGBuilder::linkEdges(Function& fn) {
    for (std::size_t idx = 0; idx < fn.blocks.size(); ++idx) {
        BasicBlock& b = fn.blocks[idx];
        if (b.insns.empty()) continue;
        const Instruction& last = b.insns.back();

        auto addEdge = [&](u64 target, BasicBlock::Edge kind) {
            b.succs.push_back({target, kind});
            auto it = fn.blockIndex.find(target);
            if (it != fn.blockIndex.end()) fn.blocks[it->second].preds.push_back(b.start);
        };

        if (last.isReturn) {
            continue; // terminal
        }
        if (last.isBranch && !last.isCall) {
            if (last.targetValid) {
                // resolve to the block that owns the target
                u64 t = last.target;
                // snap to nearest block start containing t or exactly t
                if (fn.blockIndex.count(t)) {
                    addEdge(t, last.isConditional ? BasicBlock::Edge::CondTrue
                                                  : BasicBlock::Edge::Jump);
                } else {
                    const BasicBlock* tb = fn.blockAt(t);
                    if (tb) addEdge(tb->start, last.isConditional ? BasicBlock::Edge::CondTrue
                                                                  : BasicBlock::Edge::Jump);
                }
            }
            if (last.isConditional && idx + 1 < fn.blocks.size()) {
                addEdge(fn.blocks[idx + 1].start, BasicBlock::Edge::CondFalse);
            }
        } else {
            // fall-through to next block
            if (idx + 1 < fn.blocks.size())
                addEdge(fn.blocks[idx + 1].start, BasicBlock::Edge::FallThrough);
        }
    }
}

std::vector<u64> CFGBuilder::discoverFunctions(std::size_t max) const {
    std::set<u64> entries;
    // Symbol-based
    for (const auto& s : bin_.symbols())
        if (s.isFunction && s.address) entries.insert(s.address);
    // Entry point
    if (bin_.entryPoint()) entries.insert(bin_.entryPoint());

    // Prologue scan in executable sections (endbr64 / push rbp / mov rbp,rsp)
    for (const auto& sec : bin_.sections()) {
        if (!sec.executable || sec.data.empty()) continue;
        for (std::size_t i = 0; i + 4 <= sec.data.size() && entries.size() < max; ++i) {
            // endbr64: F3 0F 1E FA
            if (sec.data[i] == 0xF3 && sec.data[i+1] == 0x0F &&
                sec.data[i+2] == 0x1E && sec.data[i+3] == 0xFA) {
                entries.insert(sec.virtualAddress + i);
            }
        }
    }

    std::vector<u64> out(entries.begin(), entries.end());
    if (out.size() > max) out.resize(max);
    return out;
}

} // namespace cherry::cfg
