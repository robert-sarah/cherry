// Cherry - ELF parser (32/64-bit, little/big endian).
#include "cherry/bin/binary.h"

namespace cherry::bin {

namespace {

// ELF constants
constexpr u32 ELF_MAGIC = 0x464C457F;
constexpr u8  ELFCLASS32 = 1, ELFCLASS64 = 2;
constexpr u8  ELFDATA2LSB = 1, ELFDATA2MSB = 2;

constexpr u32 SHT_SYMTAB = 2, SHT_STRTAB = 3, SHT_RELA = 4,
              SHT_DYNAMIC = 6, SHT_NOTE = 7, SHT_NOBITS = 8,
              SHT_REL = 9, SHT_DYNSYM = 11;

constexpr u32 SHF_WRITE = 0x1, SHF_ALLOC = 0x2, SHF_EXECINSTR = 0x4;

constexpr u32 PT_DYNAMIC = 2, PT_INTERP = 3, PT_LOAD = 1;

// DT_* tags
constexpr i64 DT_NEEDED = 1, DT_STRTAB = 5, DT_SYMTAB = 6,
              DT_STRSZ = 10, DT_SYMENT = 11, DT_REL = 17, DT_RELSZ = 18,
              DT_RELENT = 19, DT_PLTREL = 20, DT_JMPREL = 23,
              DT_RELA = 7, DT_RELASZ = 8, DT_RELAENT = 9, DT_PLTRELSZ = 2;

// Endian-aware readers.
struct Reader {
    const u8* d; std::size_t n; bool be;
    bool has(std::size_t off, std::size_t len) const { return off + len <= n; }
    u8  u8_(std::size_t o) const { return d[o]; }
    u16 u16_(std::size_t o) const {
        return be ? (u16)(d[o] << 8 | d[o+1]) : (u16)(d[o] | d[o+1] << 8);
    }
    u32 u32_(std::size_t o) const {
        if (be) return (u32)d[o]<<24 | (u32)d[o+1]<<16 | (u32)d[o+2]<<8 | d[o+3];
        return (u32)d[o] | (u32)d[o+1]<<8 | (u32)d[o+2]<<16 | (u32)d[o+3]<<24;
    }
    u64 u64_(std::size_t o) const {
        if (be) return (u64)u32_(o) << 32 | u32_(o+4);
        return (u64)u32_(o) | (u64)u32_(o+4) << 32;
    }
};

std::string cstr(const u8* base, std::size_t n, std::size_t off) {
    if (off >= n) return "";
    std::size_t e = off;
    while (e < n && base[e]) ++e;
    return std::string((const char*)base + off, e - off);
}

} // namespace

std::unique_ptr<Binary> parseELF(const Buffer& buf, const std::string& path) {
    class ELF : public Binary {
    public:
        using Binary::format_; using Binary::machine_; using Binary::is64_;
        using Binary::entry_; using Binary::base_; using Binary::path_;
        using Binary::raw_; using Binary::sections_; using Binary::symbols_;
        using Binary::imports_; using Binary::exports_; using Binary::relocs_;
        using Binary::buildSectionSpans;
    };

    auto b = std::make_unique<ELF>();
    b->format_ = Format::ELF;
    b->path_ = path;
    b->raw_ = buf;

    const u8* d = buf.data();
    std::size_t n = buf.size();
    Reader r{d, n, false};

    if (n < 16 || d[0] != 0x7F || d[1] != 'E' || d[2] != 'L' || d[3] != 'F')
        throw std::runtime_error("bad ELF magic");

    u8 cls = d[4];                 // EI_CLASS
    u8 dataEnc = d[5];             // EI_DATA
    r.be = (dataEnc == ELFDATA2MSB);
    bool is64 = (cls == ELFCLASS64);
    b->is64_ = is64;

    // e_machine at offset 18 (both classes)
    if (!r.has(0x30, 8)) throw std::runtime_error("truncated ELF header");
    u16 machine = r.u16_(0x12);
    u16 phoff_off = is64 ? 0x20 : 0x1C;
    u16 shoff_off = is64 ? 0x28 : 0x20;
    u16 phentsize_off = is64 ? 0x36 : 0x2A;
    u16 phnum_off = is64 ? 0x38 : 0x2C;
    u16 shentsize_off = is64 ? 0x3A : 0x2E;
    u16 shnum_off = is64 ? 0x3C : 0x30;
    u16 shstrndx_off = is64 ? 0x3E : 0x32;

    b->entry_ = is64 ? r.u64_(0x18) : r.u32_(0x18);

    switch (machine) {
        case 3:  b->machine_ = Machine::X86;   break;
        case 62: b->machine_ = Machine::X64;   break;
        case 40: b->machine_ = Machine::ARM;   break;
        case 183: b->machine_ = Machine::ARM64; break;
        default: b->machine_ = Machine::Other; break;
    }

    u64 phoff = is64 ? r.u64_(0x20) : r.u32_(0x1C);
    u64 shoff = is64 ? r.u64_(shoff_off) : r.u32_(shoff_off);
    u16 phentsize = r.u16_(phentsize_off);
    u16 phnum = r.u16_(phnum_off);
    u16 shentsize = r.u16_(shentsize_off);
    u16 shnum = r.u16_(shnum_off);
    u16 shstrndx = r.u16_(shstrndx_off);

    // ---- Section headers ----
    struct Shdr { u32 name; u32 type; u64 flags; u64 addr; u64 offset; u64 size;
                  u32 link; u32 info; u64 addralign; u64 entsize; };
    std::vector<Shdr> shdrs;
    shdrs.reserve(shnum);
    for (u16 i = 0; i < shnum; ++i) {
        u64 off = shoff + (u64)i * shentsize;
        if (!r.has(off, shentsize)) break;
        Shdr s{};
        if (is64) {
            s.name = r.u32_(off); s.type = r.u32_(off+4); s.flags = r.u64_(off+8);
            s.addr = r.u64_(off+16); s.offset = r.u64_(off+24); s.size = r.u64_(off+32);
            s.link = r.u32_(off+40); s.info = r.u32_(off+44);
            s.addralign = r.u64_(off+48); s.entsize = r.u64_(off+56);
        } else {
            s.name = r.u32_(off); s.type = r.u32_(off+4); s.flags = r.u32_(off+8);
            s.addr = r.u32_(off+12); s.offset = r.u32_(off+16); s.size = r.u32_(off+20);
            s.link = r.u32_(off+24); s.info = r.u32_(off+28);
            s.addralign = r.u32_(off+32); s.entsize = r.u32_(off+36);
        }
        shdrs.push_back(s);
    }

    // Section-name string table
    const u8* shstr = nullptr; std::size_t shstrLen = 0;
    if (shstrndx < shdrs.size()) {
        const Shdr& t = shdrs[shstrndx];
        if (t.offset + t.size <= n) { shstr = d + t.offset; shstrLen = (std::size_t)t.size; }
    }

    // Base address = lowest PT_LOAD vaddr (for ET_DYN use 0).
    b->base_ = 0;

    for (const auto& sh : shdrs) {
        if (sh.type == SHT_NOBITS && sh.size > 0 && sh.name == 0) continue;
        Section sec;
        sec.name = shstr ? cstr(shstr, shstrLen, sh.name) : "";
        sec.virtualAddress = sh.addr;
        sec.virtualSize = sh.size;
        sec.fileOffset = sh.offset;
        sec.rawSize = (sh.type == SHT_NOBITS) ? 0 : sh.size;
        sec.characteristics = sh.flags;
        sec.executable = (sh.flags & SHF_EXECINSTR) != 0;
        sec.writable = (sh.flags & SHF_WRITE) != 0;
        sec.readable = (sh.flags & SHF_ALLOC) != 0;
        b->sections_.push_back(sec);
    }

    // ---- Symbol tables ----
    auto loadSymtab = [&](const Shdr& sym, const Shdr& str) {
        std::size_t ent = sym.entsize ? (std::size_t)sym.entsize
                                      : (is64 ? 24u : 16u);
        std::size_t count = (std::size_t)(sym.size / ent);
        const u8* strtab = (str.offset + str.size <= n) ? d + str.offset : nullptr;
        std::size_t strn = (std::size_t)str.size;
        for (std::size_t i = 0; i < count; ++i) {
            u64 off = sym.offset + i * ent;
            if (!r.has(off, ent)) break;
            Symbol s;
            u32 nameOff, info; u64 value, size;
            if (is64) {
                nameOff = r.u32_(off); info = r.u8_(off+4);
                value = r.u64_(off+8); size = r.u64_(off+16);
            } else {
                nameOff = r.u32_(off); value = r.u32_(off+4); size = r.u32_(off+8);
                info = r.u8_(off+12);
            }
            s.name = strtab ? cstr(strtab, strn, nameOff) : "";
            s.address = value; s.size = size;
            s.isFunction = ((info & 0xF) == 2);
            b->symbols_.push_back(s);
        }
    };

    for (std::size_t i = 0; i < shdrs.size(); ++i) {
        if (shdrs[i].type == SHT_SYMTAB || shdrs[i].type == SHT_DYNSYM) {
            u32 link = shdrs[i].link;
            if (link < shdrs.size()) loadSymtab(shdrs[i], shdrs[link]);
        }
    }

    // ---- Dynamic section -> NEEDED + relocations ----
    std::string dynStrName;
    for (const auto& sh : shdrs) {
        if (sh.type != SHT_DYNAMIC) continue;
        std::size_t ent = sh.entsize ? (std::size_t)sh.entsize : (is64 ? 16u : 8u);
        std::size_t count = (std::size_t)(sh.size / ent);
        // Find the string table linked by DT_STRTAB.
        const u8* dynstr = nullptr; std::size_t dynstrn = 0;
        std::vector<std::pair<i64,u64>> tags;
        for (std::size_t j = 0; j < count; ++j) {
            u64 off = sh.offset + j * ent;
            if (!r.has(off, ent)) break;
            i64 tag = is64 ? (i64)r.u64_(off) : (i32)r.u32_(off);
            u64 val = is64 ? r.u64_(off+8) : r.u32_(off+4);
            tags.push_back({tag, val});
        }
        // Resolve DT_STRTAB VA to offset via sections.
        for (auto& [tag,val] : tags) {
            if (tag == DT_STRTAB) {
                for (const auto& s : b->sections_) {
                    if (s.virtualAddress == val && s.rawSize) {
                        dynstr = d + s.fileOffset; dynstrn = (std::size_t)s.rawSize;
                    }
                }
            }
        }
        for (auto& [tag,val] : tags) {
            if (tag == DT_NEEDED && dynstr) {
                Import imp; imp.library = cstr(dynstr, dynstrn, (std::size_t)val);
                imp.name = "";
                b->imports_.push_back(imp);
            }
        }
    }

    // Resolve PLT/dynsym function imports from .rela.plt / .rel.plt relocations.
    // The symbol name lives in dynsym; map relocation offset -> symbol.
    auto loadRelocs = [&](const Shdr& rel, bool rela, std::size_t symEnt, u32 symIdx) {
        std::size_t ent = rel.entsize ? (std::size_t)rel.entsize
                                      : (rela ? (is64?24u:12u) : (is64?16u:8u));
        std::size_t count = (std::size_t)(rel.size / ent);
        const Shdr* symsh = (symIdx < shdrs.size()) ? &shdrs[symIdx] : nullptr;
        const Shdr* strsh = nullptr;
        if (symsh && symsh->link < shdrs.size()) strsh = &shdrs[symsh->link];
        const u8* strtab = (strsh && strsh->offset + strsh->size <= n) ? d + strsh->offset : nullptr;
        std::size_t strn = strsh ? (std::size_t)strsh->size : 0;
        std::size_t symEntSz = symEnt ? symEnt : (is64 ? 24u : 16u);
        for (std::size_t i = 0; i < count; ++i) {
            u64 off = rel.offset + i * ent;
            if (!r.has(off, ent)) break;
            u64 r_off, r_info;
            if (rela) {
                r_off = is64 ? r.u64_(off) : r.u32_(off);
                r_info = is64 ? r.u64_(off+8) : r.u32_(off+4);
            } else {
                r_off = is64 ? r.u64_(off) : r.u32_(off);
                r_info = is64 ? r.u64_(off+8) : r.u32_(off+4);
            }
            u32 symIndex = is64 ? (u32)(r_info >> 32) : (u32)(r_info >> 8);
            // Read symbol name from dynsym
            std::string symName;
            if (symsh && strtab) {
                u64 soff = symsh->offset + (u64)symIndex * symEntSz;
                if (r.has(soff, symEntSz)) {
                    u32 nameOff = r.u32_(soff);
                    symName = cstr(strtab, strn, nameOff);
                }
            }
            Relocation rr; rr.offset = r_off; rr.symbolName = symName;
            rr.type = is64 ? (u32)(r_info & 0xFFFFFFFF) : (u32)(r_info & 0xFF);
            b->relocs_.push_back(rr);
            if (!symName.empty()) {
                Import imp; imp.name = symName; imp.address = r_off;
                b->imports_.push_back(imp);
            }
        }
    };

    for (std::size_t i = 0; i < shdrs.size(); ++i) {
        const Shdr& sh = shdrs[i];
        if (sh.type == SHT_RELA || sh.type == SHT_REL) {
            loadRelocs(sh, sh.type == SHT_RELA, sh.entsize, sh.link);
        }
    }

    // Exports: dynsym symbols with a value (defined symbols).
    for (const auto& s : b->symbols_) {
        if (!s.name.empty() && s.address != 0) {
            Import e; e.name = s.name; e.address = s.address;
            b->exports_.push_back(e);
        }
    }

    b->buildSectionSpans();
    return b;
}

} // namespace cherry::bin
