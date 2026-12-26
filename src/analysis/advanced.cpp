// Cherry - Advanced analysis implementation: decompiler-lite, xrefs, MITRE.
#include "cherry/analysis/advanced.h"
#include <sstream>
#include <set>
#include <map>

namespace cherry::analysis {

namespace {

// Split an operand string on top-level commas.
std::vector<std::string> splitOps(const std::string& s) {
    std::vector<std::string> out;
    std::string cur; int depth = 0;
    for (char c : s) {
        if (c == '[') ++depth;
        if (c == ']') --depth;
        if (c == ',' && depth == 0) { out.push_back(cur); cur.clear(); }
        else cur += c;
    }
    if (!cur.empty()) out.push_back(cur);
    for (auto& x : out) { // trim
        std::size_t a = x.find_first_not_of(" \t");
        std::size_t b = x.find_last_not_of(" \t");
        x = (a == std::string::npos) ? "" : x.substr(a, b - a + 1);
    }
    return out;
}

// Lift a single instruction to a C-like statement.
std::string lift(const disasm::Instruction& ins) {
    auto ops = splitOps(ins.opStr);
    const std::string& m = ins.mnemonic;
    auto op = [&](std::size_t i) { return i < ops.size() ? ops[i] : std::string("?"); };

    auto bin = [&](const char* o) {
        return op(0) + " = " + op(0) + " " + o + " " + op(1) + ";";
    };
    auto cmp = [&](const char* o) {
        return "if (" + op(0) + " " + o + " " + op(1) + ") { /* branch */ }";
    };

    if (m == "mov" || m == "movzx" || m == "movsx" || m == "movsxd" || m == "lea")
        return op(0) + " = " + op(1) + ";";
    if (m == "add") return bin("+");
    if (m == "sub") return bin("-");
    if (m == "and") return bin("&");
    if (m == "or")  return bin("|");
    if (m == "xor") return bin("^");
    if (m == "shl" || m == "sal") return op(0) + " = " + op(0) + " << " + op(1) + ";";
    if (m == "shr") return op(0) + " = " + op(0) + " >> " + op(1) + ";";
    if (m == "neg") return op(0) + " = -" + op(0) + ";";
    if (m == "not") return op(0) + " = ~" + op(0) + ";";
    if (m == "inc") return op(0) + " = " + op(0) + " + 1;";
    if (m == "dec") return op(0) + " = " + op(0) + " - 1;";
    if (m == "imul") {
        if (ops.size() == 3) return op(0) + " = " + op(1) + " * " + op(2) + ";";
        return op(0) + " = " + op(0) + " * " + op(1) + ";";
    }
    if (m == "cmp")  return cmp("==");
    if (m == "test") return "(void)(" + op(0) + " & " + op(1) + ");";
    if (m == "push") return "push(" + op(0) + ");";
    if (m == "pop")  return op(0) + " = pop();";
    if (m == "call") return "call(" + op(0) + ");";
    if (m == "ret" || m == "retn") return "return;";
    if (m == "leave") return "leave();";
    if (m == "jmp") return "goto " + op(0) + ";";
    if (!m.empty() && m[0] == 'j') return "if (" + m + ") goto " + op(0) + ";";
    return m + (ins.opStr.empty() ? "" : " " + ins.opStr) + ";";
}

std::string jccToCond(const std::string& m) {
    if (m == "je" || m == "jz") return "== 0";
    if (m == "jne" || m == "jnz") return "!= 0";
    return "/* " + m + " */";
}

} // namespace

std::string decompile(const bin::Binary& bin, u64 funcAddr,
                      disasm::Arch arch, const std::string& funcName) {
    cfg::CFGBuilder cb(bin, arch);
    cfg::Function fn = cb.build(funcAddr);

    std::ostringstream os;
    os << "// Cherry decompiler-lite output\n";
    os << "void " << funcName << "_" << std::hex << funcAddr << "() {\n";
    for (const auto& bb : fn.blocks) {
        os << "  // ---- basic block @ 0x" << std::hex << bb.start << " ----\n";
        for (const auto& ins : bb.insns) {
            std::string line = lift(ins);
            // refine conditional branches
            if (!ins.mnemonic.empty() && ins.mnemonic[0] == 'j' && ins.mnemonic != "jmp") {
                std::string cond = jccToCond(ins.mnemonic);
                (void)cond;
                std::ostringstream js;
                js << "  if (" << ins.mnemonic << ") goto loc_" << std::hex << ins.target << ";";
                os << js.str() << "\n";
            } else if (ins.mnemonic == "jmp") {
                os << "  goto loc_" << std::hex << ins.target << ";\n";
            } else {
                os << "  " << line << "\n";
            }
        }
    }
    os << "}\n";
    return os.str();
}

std::vector<Xref> findXrefs(const bin::Binary& bin, disasm::Arch arch, std::size_t maxScan) {
    std::vector<Xref> out;
    disasm::Disassembler dec(arch);
    for (const auto& sec : bin.sections()) {
        if (!sec.executable || sec.data.empty()) continue;
        std::size_t n = std::min<std::size_t>(sec.data.size(), maxScan);
        std::size_t off = 0;
        while (off < n) {
            disasm::Instruction ins = dec.decode(sec.data.data() + off, n - off,
                                                 sec.virtualAddress + off);
            if (!ins.valid || ins.length == 0) { ++off; continue; }
            if (ins.isBranch && ins.targetValid) {
                Xref x;
                x.from = ins.address;
                x.to = ins.target;
                x.kind = ins.isCall ? Xref::Kind::Call : Xref::Kind::Jump;
                x.detail = ins.mnemonic;
                out.push_back(x);
            }
            off += ins.length;
        }
    }
    return out;
}

std::vector<MitreFinding> mapMitre(const bin::Binary& bin, const Report& rep) {
    (void)bin;
    // Evidence table: substring -> ATT&CK technique.
    struct Rule { const char* needle; const char* id; const char* tactic;
                  const char* name; const char* sev; };
    static const Rule kRules[] = {
        {"socket",     "T1071", "Command and Control", "Application Layer Protocol", "medium"},
        {"connect",    "T1071", "Command and Control", "Application Layer Protocol", "medium"},
        {"WinExec",    "T1059", "Execution",           "Command and Scripting Interpreter", "high"},
        {"ShellExecute","T1059","Execution",           "Command and Scripting Interpreter", "high"},
        {"execve",     "T1059", "Execution",           "Command and Scripting Interpreter", "high"},
        {"system",     "T1059", "Execution",           "Command and Scripting Interpreter", "high"},
        {"CreateRemoteThread","T1055","Defense Evasion","Process Injection","high"},
        {"WriteProcessMemory","T1055","Defense Evasion","Process Injection","high"},
        {"VirtualAllocEx","T1055","Defense Evasion",   "Process Injection","high"},
        {"ptrace",     "T1055", "Defense Evasion",     "Process Injection", "medium"},
        {"mprotect",   "T1027","Defense Evasion",      "Obfuscated Files or Information", "medium"},
        {"RegSetValue","T1112","Defense Evasion",      "Modify Registry", "medium"},
        {"RegCreateKey","T1112","Defense Evasion",     "Modify Registry", "medium"},
        {"CreateFile", "T1105","Command and Control",  "Ingress Tool Transfer", "low"},
        {"WriteFile",  "T1105","Command and Control",  "Ingress Tool Transfer", "low"},
        {"http://",    "T1071","Command and Control",  "Web Protocol", "medium"},
        {"https://",   "T1071","Command and Control",  "Web Protocol", "medium"},
        {"/bin/sh",    "T1059","Execution",            "Unix Shell", "high"},
        {"cmd.exe",    "T1059","Execution",            "Windows Command Shell", "high"},
        {"ransom",     "T1486","Impact",               "Data Encrypted for Impact", "high"},
        {"password",   "T1555","Credential Access",    "Credentials from Password Stores", "medium"},
    };

    std::vector<MitreFinding> findings;
    std::set<std::string> seen;

    auto consider = [&](const std::string& text) {
        for (const auto& r : kRules) {
            if (text.find(r.needle) != std::string::npos) {
                std::string key = std::string(r.id) + ":" + text;
                if (seen.count(key)) continue;
                seen.insert(key);
                findings.push_back({r.id, r.tactic, r.name, text, r.sev});
            }
        }
    };

    for (const auto& im : rep.imports) {
        consider(im.name);
        consider(im.library);
    }
    for (const auto& s : rep.strings) consider(s.value);
    for (const auto& ind : rep.indicators) consider(ind.id);

    return findings;
}

} // namespace cherry::analysis
