// Cherry - Advanced taint analysis engine.
// Labels data-flow sources (inputs) and sinks (syscalls / stores / calls),
// rides on the emulator's byte-level taint propagation, and reports which
// inputs reach which sinks with per-flow provenance.
#pragma once

#include "../core/types.h"
#include "../emu/x86_emulator.h"
#include <string>
#include <vector>
#include <map>
#include <set>

namespace cherry::taint {

// A labelled taint source (e.g. a network buffer, file read, argv).
struct Source {
    std::string name;
    u8 tag = 0;          // propagation tag (1..255)
    u64 location = 0;    // register index or memory address
    bool isMemory = false;
    std::size_t length = 0;
};

// A monitored sink where tainted data "leaves" (syscall arg, store, call target).
struct Sink {
    std::string name;
    enum class Kind { Syscall, Store, Call } kind;
    u64 selector = 0;    // syscall nr / address
};

// A detected source -> sink flow.
struct Flow {
    std::string source;
    std::string sink;
    u64 sinkSelector = 0;
    u8  tag = 0;
    std::size_t firstStep = 0;
};

class TaintAnalyzer {
public:
    explicit TaintAnalyzer(emu::X86Emulator& emu) : emu_(emu) {}

    // Register sources/sinks before running.
    u8 addSource(const std::string& name, u64 location, bool isMemory,
                 std::size_t length = 8);
    void addSyscallSink(const std::string& name, u64 syscallNr);
    void addStoreSink(const std::string& name, u64 address);
    void addCallSink(const std::string& name, u64 address);

    // Seed the taint tags onto the emulator state (registers + memory ranges).
    void seed();

    // Run the emulator to completion (or maxSteps) while watching sinks.
    std::size_t run(std::size_t maxSteps = 1000000);

    const std::vector<Flow>& flows() const { return flows_; }
    std::string report() const;
    void clear();

private:
    emu::X86Emulator& emu_;
    std::vector<Source> sources_;
    std::vector<Sink>   sinks_;
    std::vector<Flow>   flows_;
    std::map<u8, std::string> tagToSource_;
    std::set<std::string> seen_;     // dedup (source,sink) pairs

    void watchStep();
    u8   tagAtRegister(disasm::Reg r) const;
    u8   tagAtMemory(u64 addr, std::size_t n) const;
};

} // namespace cherry::taint
