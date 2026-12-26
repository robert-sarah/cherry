// Cherry - Advanced taint analysis implementation.
#include "cherry/taint/taint.h"
#include <sstream>
#include <algorithm>

namespace cherry::taint {

using emu::TraceEvent;

u8 TaintAnalyzer::addSource(const std::string& name, u64 location, bool isMemory,
                            std::size_t length) {
    u8 tag = (u8)(sources_.size() + 1);   // tags 1..255
    sources_.push_back({name, tag, location, isMemory, length});
    tagToSource_[tag] = name;
    return tag;
}

void TaintAnalyzer::addSyscallSink(const std::string& name, u64 nr) {
    sinks_.push_back({name, Sink::Kind::Syscall, nr});
}
void TaintAnalyzer::addStoreSink(const std::string& name, u64 address) {
    sinks_.push_back({name, Sink::Kind::Store, address});
}
void TaintAnalyzer::addCallSink(const std::string& name, u64 address) {
    sinks_.push_back({name, Sink::Kind::Call, address});
}

void TaintAnalyzer::seed() {
    for (const auto& s : sources_) {
        if (s.isMemory) emu_.memory().taintRange(s.location, s.length, s.tag);
        else            emu_.taintRegister((disasm::Reg)s.location, s.tag);
    }
}

u8 TaintAnalyzer::tagAtRegister(disasm::Reg r) const { return emu_.regTaint(r); }

u8 TaintAnalyzer::tagAtMemory(u64 addr, std::size_t n) const {
    u8 t = 0;
    for (std::size_t i = 0; i < n; ++i) t |= emu_.memory().taintAt(addr + i);
    return t;
}

static void recordFlow(std::vector<Flow>& flows, std::set<std::string>& seen,
                       const std::map<u8, std::string>& tagToSource,
                       u8 tag, const Sink& sink, std::size_t step) {
    if (!tag) return;
    std::string srcName = "?";
    auto it = tagToSource.find(tag);
    if (it != tagToSource.end()) srcName = it->second;
    std::string key = srcName + ">" + sink.name;
    if (seen.count(key)) return;
    seen.insert(key);
    flows.push_back({srcName, sink.name, sink.selector, tag, step});
}

std::size_t TaintAnalyzer::run(std::size_t maxSteps) {
    seed();
    std::size_t steps = 0;
    while (steps < maxSteps && !emu_.halted()) {
        std::size_t before = emu_.trace().size();
        if (!emu_.step()) { ++steps; break; }
        ++steps;

        const auto& evs = emu_.trace().events;
        for (std::size_t i = before; i < evs.size(); ++i) {
            const auto& e = evs[i];
            if (e.kind == TraceEvent::Kind::MemWrite) {
                for (const auto& sink : sinks_) {
                    if (sink.kind != Sink::Kind::Store) continue;
                    if (e.addr == sink.selector) {
                        recordFlow(flows_, seen_, tagToSource_, e.taint, sink, steps);
                    }
                }
            } else if (e.kind == TraceEvent::Kind::Syscall) {
                for (const auto& sink : sinks_) {
                    if (sink.kind != Sink::Kind::Syscall) continue;
                    if (e.value == sink.selector) {
                        // Taint of the argument registers (RDI, RSI, RDX).
                        u8 t = tagAtRegister(disasm::Reg::RDI) |
                               tagAtRegister(disasm::Reg::RSI) |
                               tagAtRegister(disasm::Reg::RDX);
                        recordFlow(flows_, seen_, tagToSource_, t, sink, steps);
                    }
                }
            } else if (e.kind == TraceEvent::Kind::Call) {
                for (const auto& sink : sinks_) {
                    if (sink.kind != Sink::Kind::Call) continue;
                    if (e.addr == sink.selector) {
                        u8 t = tagAtRegister(disasm::Reg::RDI);
                        recordFlow(flows_, seen_, tagToSource_, t, sink, steps);
                    }
                }
            }
        }
    }
    return steps;
}

std::string TaintAnalyzer::report() const {
    std::ostringstream os;
    os << "# Cherry taint-flow report\n";
    os << "sources: " << sources_.size() << "   sinks: " << sinks_.size()
       << "   flows: " << flows_.size() << "\n";
    if (flows_.empty()) {
        os << "  (no tainted flow to a monitored sink detected)\n";
    }
    for (const auto& f : flows_) {
        os << "  [FLOW] " << f.source << "  ->  " << f.sink
           << "  (selector=0x" << std::hex << f.sinkSelector << std::dec
           << ", tag=" << (int)f.tag << ", step=" << f.firstStep << ")\n";
    }
    os << "\n# sources\n";
    for (const auto& s : sources_) {
        os << "  " << s.name << "  tag=" << (int)s.tag << "  "
           << (s.isMemory ? "mem" : "reg") << "@0x" << std::hex << s.location << std::dec
           << "\n";
    }
    os << "# sinks\n";
    for (const auto& k : sinks_) {
        const char* kind = k.kind == Sink::Kind::Syscall ? "syscall"
                         : k.kind == Sink::Kind::Store   ? "store" : "call";
        os << "  " << k.name << "  (" << kind << " 0x" << std::hex << k.selector << std::dec << ")\n";
    }
    return os.str();
}

void TaintAnalyzer::clear() {
    sources_.clear(); sinks_.clear(); flows_.clear();
    tagToSource_.clear(); seen_.clear();
}

} // namespace cherry::taint
