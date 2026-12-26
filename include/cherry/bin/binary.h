// Cherry - Unified binary abstraction over ELF / PE / Mach-O.
#pragma once

#include "../core/types.h"
#include <memory>
#include <map>

namespace cherry::bin {

enum class Format { Unknown, ELF, PE, MachO };

enum class Machine : u8 {
    Unknown, X86, X64, ARM, ARM64, Other
};

struct Section {
    std::string name;
    u64 virtualAddress = 0;
    u64 virtualSize = 0;
    u64 fileOffset = 0;
    u64 rawSize = 0;
    u32 characteristics = 0;
    bool executable = false;
    bool writable = false;
    bool readable = true;
    ByteSpan data;
};

struct Symbol {
    std::string name;
    u64 address = 0;
    u64 size = 0;
    bool isImport = false;
    bool isExport = false;
    bool isFunction = false;
};

struct Import {
    std::string name;      // symbol name
    std::string library;   // shared object / DLL
    u64 address = 0;       // IAT / GOT slot VA (if known)
    u64 hint = 0;
};

struct Relocation {
    u64 offset = 0;
    u64 symbolValue = 0;
    std::string symbolName;
    u32 type = 0;
};

// A parsed binary: headers + sections + symbols + imports, with VA<->offset mapping.
class Binary {
public:
    virtual ~Binary() = default;

    Format format() const { return format_; }
    Machine machine() const { return machine_; }
    bool is64() const { return is64_; }
    u64 entryPoint() const { return entry_; }
    u64 imageBase() const { return base_; }
    const std::string& path() const { return path_; }

    const std::vector<Section>&  sections()  const { return sections_; }
    const std::vector<Symbol>&   symbols()   const { return symbols_; }
    const std::vector<Import>&   imports()   const { return imports_; }
    const std::vector<Import>&   exports()   const { return exports_; }
    const std::vector<Relocation>& relocs()  const { return relocs_; }

    // Translate a virtual address to a raw file offset (returns nullopt if unmapped).
    std::optional<u64> vaToOffset(u64 va) const;
    // Fetch a byte span of `n` bytes at virtual address `va`.
    ByteSpan bytesAt(u64 va, std::size_t n) const;

    const Section* sectionAt(u64 va) const;
    const Section* sectionByName(const std::string& name) const;

    // Factory: detect format and parse. Throws std::runtime_error on failure.
    static std::unique_ptr<Binary> load(const std::string& path);
    static std::unique_ptr<Binary> parse(const Buffer& buf, const std::string& path);

protected:
    Format format_ = Format::Unknown;
    Machine machine_ = Machine::Unknown;
    bool is64_ = false;
    u64 entry_ = 0;
    u64 base_ = 0;
    std::string path_;
    Buffer raw_;

    std::vector<Section> sections_;
    std::vector<Symbol>  symbols_;
    std::vector<Import>  imports_;
    std::vector<Import>  exports_;
    std::vector<Relocation> relocs_;

    void buildSectionSpans();
};

// Format-specific parsers.
std::unique_ptr<Binary> parseELF(const Buffer& buf, const std::string& path);
std::unique_ptr<Binary> parsePE(const Buffer& buf, const std::string& path);
std::unique_ptr<Binary> parseMachO(const Buffer& buf, const std::string& path);

// Simple entropy computation over a byte span (0..8 bits/byte).
double entropy(const ByteSpan& s);

} // namespace cherry::bin
