// Cherry - PE / PE32+ parser (headers, sections, imports, exports).
#include "cherry/bin/binary.h"

namespace cherry::bin {

namespace {
struct R { const u8* d; std::size_t n;
    bool has(std::size_t o, std::size_t l) const { return o + l <= n; }
    u8  u8_(std::size_t o) const { return d[o]; }
    u16 u16_(std::size_t o) const { return (u16)(d[o] | d[o+1] << 8); }
    u32 u32_(std::size_t o) const { return (u32)d[o] | (u32)d[o+1]<<8 | (u32)d[o+2]<<16 | (u32)d[o+3]<<24; }
    u64 u64_(std::size_t o) const { return (u64)u32_(o) | (u64)u32_(o+4) << 32; }
};
} // namespace

std::unique_ptr<Binary> parsePE(const Buffer& buf, const std::string& path) {
    class PE : public Binary {
    public:
        using Binary::format_; using Binary::machine_; using Binary::is64_;
        using Binary::entry_; using Binary::base_; using Binary::path_;
        using Binary::raw_; using Binary::sections_; using Binary::symbols_;
        using Binary::imports_; using Binary::exports_; using Binary::relocs_;
        using Binary::buildSectionSpans;
    };
    auto b = std::make_unique<PE>();
    b->format_ = Format::PE;
    b->path_ = path;
    b->raw_ = buf;

    const u8* d = buf.data(); std::size_t n = buf.size();
    R r{d, n};
    if (n < 0x40 || d[0] != 'M' || d[1] != 'Z') throw std::runtime_error("bad MZ");

    u32 peOff = r.u32_(0x3C);
    if (!r.has(peOff, 4) || r.u32_(peOff) != 0x00004550) throw std::runtime_error("bad PE sig");
    u64 coff = peOff + 4;
    if (!r.has(coff, 20)) throw std::runtime_error("truncated COFF");

    u16 machine = r.u16_(coff);
    u16 numSections = r.u16_(coff + 2);
    u16 optSize = r.u16_(coff + 16);
    u64 opt = coff + 20;

    b->machine_ = (machine == 0x8664) ? Machine::X64
                : (machine == 0x14C)  ? Machine::X86
                : (machine == 0xAA64) ? Machine::ARM64
                : (machine == 0x1C0)  ? Machine::ARM : Machine::Other;

    u16 magic = r.u16_(opt);
    bool pe32plus = (magic == 0x20B);
    b->is64_ = pe32plus;

    b->entry_ = r.u32_(opt + 16) + (pe32plus ? r.u32_(opt + 24) : r.u32_(opt + 28));
    b->base_  = pe32plus ? r.u64_(opt + 24) : r.u32_(opt + 28);

    // Data directories
    u32 ddOff = (u32)(opt + (pe32plus ? 112u : 96u));
    u32 numDirs = r.u32_(opt + (pe32plus ? 108u : 92u));
    u64 importRVA = 0, importSize = 0, exportRVA = 0, exportSize = 0;
    if (numDirs > 1) { importRVA = r.u32_(ddOff + 8);  importSize = r.u32_(ddOff + 12); }
    if (numDirs > 0) { exportRVA = r.u32_(ddOff);      exportSize = r.u32_(ddOff + 4); }

    // Section table
    u64 secOff = opt + optSize;
    auto rvaToOff = [&](u64 rva) -> std::optional<u64> {
        for (const auto& s : b->sections_) {
            u64 vsz = s.virtualSize ? s.virtualSize : s.rawSize;
            if (rva >= s.virtualAddress && rva < s.virtualAddress + vsz)
                return s.fileOffset + (rva - s.virtualAddress);
        }
        return std::nullopt;
    };

    for (u16 i = 0; i < numSections; ++i) {
        u64 so = secOff + (u64)i * 40;
        if (!r.has(so, 40)) break;
        Section s;
        char name[9] = {0};
        for (int k = 0; k < 8; ++k) name[k] = (char)d[so + k];
        s.name = name;
        s.virtualSize = r.u32_(so + 8);
        s.virtualAddress = r.u32_(so + 12);
        s.rawSize = r.u32_(so + 16);
        s.fileOffset = r.u32_(so + 20);
        s.characteristics = r.u32_(so + 36);
        s.executable = (s.characteristics & 0x20000000) != 0;
        s.readable   = (s.characteristics & 0x40000000) != 0;
        s.writable   = (s.characteristics & 0x80000000) != 0;
        b->sections_.push_back(s);
    }

    // Imports
    if (importRVA) {
        u64 descOff = 0;
        if (auto o = rvaToOff(importRVA)) descOff = *o;
        for (int di = 0; di < 256; ++di) {
            u64 e = descOff + (u64)di * 20;
            if (!r.has(e, 20)) break;
            u32 oft = r.u32_(e);
            u32 nameRva = r.u32_(e + 12);
            u32 ft = r.u32_(e + 16);
            if (oft == 0 && nameRva == 0 && ft == 0) break;
            std::string dll;
            if (auto o = rvaToOff(nameRva)) {
                std::size_t p = *o; while (p < n && d[p]) dll.push_back((char)d[p++]);
            }
            u32 thunkRva = oft ? oft : ft;
            u64 thunkOff = 0;
            if (auto o = rvaToOff(thunkRva)) thunkOff = *o;
            for (int ti = 0; ti < 4096; ++ti) {
                u64 te = thunkOff + (u64)ti * (pe32plus ? 8 : 4);
                if (!r.has(te, pe32plus ? 8 : 4)) break;
                u64 entry = pe32plus ? r.u64_(te) : r.u32_(te);
                if (entry == 0) break;
                bool byOrdinal = pe32plus ? (entry & (1ULL << 63)) != 0
                                          : (entry & 0x80000000u) != 0;
                Import imp; imp.library = dll;
                if (byOrdinal) {
                    imp.name = "#" + std::to_string(entry & 0xFFFF);
                } else {
                    u64 hintOff = 0;
                    u64 nameR = entry; // RVA to IMAGE_IMPORT_BY_NAME
                    if (auto o = rvaToOff(nameR)) {
                        hintOff = *o;
                        std::size_t p = hintOff + 2;
                        while (p < n && d[p]) imp.name.push_back((char)d[p++]);
                    }
                }
                imp.address = b->base_ + (pe32plus ? r.u32_(e + 16) : r.u32_(e + 16)) + (u64)ti * (pe32plus?8:4);
                b->imports_.push_back(imp);
            }
        }
    }

    // Exports
    if (exportRVA) {
        u64 expOff = 0;
        if (auto o = rvaToOff(exportRVA)) expOff = *o;
        if (r.has(expOff, 40)) {
            u32 numNames = r.u32_(expOff + 24);
            u32 namesRva = r.u32_(expOff + 32);
            u64 namesOff = 0;
            if (auto o = rvaToOff(namesRva)) namesOff = *o;
            for (u32 i = 0; i < numNames && i < 65536; ++i) {
                u64 ne = namesOff + (u64)i * 4;
                if (!r.has(ne, 4)) break;
                u32 nrva = r.u32_(ne);
                Import e;
                if (auto o = rvaToOff(nrva)) {
                    std::size_t p = *o; while (p < n && d[p]) e.name.push_back((char)d[p++]);
                }
                e.address = b->base_ + nrva;
                b->exports_.push_back(e);
            }
        }
    }

    b->buildSectionSpans();
    return b;
}

} // namespace cherry::bin
