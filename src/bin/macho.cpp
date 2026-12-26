// Cherry - Mach-O parser (64-bit little-endian focus; segments, symtab, imports).
#include "cherry/bin/binary.h"

namespace cherry::bin {

namespace {
struct R { const u8* d; std::size_t n; bool be;
    bool has(std::size_t o, std::size_t l) const { return o + l <= n; }
    u32 u32_(std::size_t o) const {
        return be ? (u32)d[o]<<24|(u32)d[o+1]<<16|(u32)d[o+2]<<8|d[o+3]
                  : (u32)d[o]|(u32)d[o+1]<<8|(u32)d[o+2]<<16|(u32)d[o+3]<<24;
    }
    u64 u64_(std::size_t o) const {
        return be ? (u64)u32_(o)<<32|u32_(o+4) : (u64)u32_(o)|(u64)u32_(o+4)<<32;
    }
};
constexpr u32 LC_SEGMENT_64 = 0x19, LC_SYMTAB = 0x2,
              LC_DYSYMTAB = 0xB, LC_LOAD_DYLIB = 0xC, LC_ID_DYLIB = 0xD;
} // namespace

std::unique_ptr<Binary> parseMachO(const Buffer& buf, const std::string& path) {
    class MO : public Binary {
    public:
        using Binary::format_; using Binary::machine_; using Binary::is64_;
        using Binary::entry_; using Binary::base_; using Binary::path_;
        using Binary::raw_; using Binary::sections_; using Binary::symbols_;
        using Binary::imports_; using Binary::exports_; using Binary::relocs_;
        using Binary::buildSectionSpans;
    };
    auto b = std::make_unique<MO>();
    b->format_ = Format::MachO;
    b->path_ = path;
    b->raw_ = buf;

    const u8* d = buf.data(); std::size_t n = buf.size();
    R r{d, n, false};
    u32 magic = r.u32_(0);
    bool is64 = (magic == 0xFEEDFACF || magic == 0xCFFAEDFE);
    bool be = (magic == 0xFEEDFACF || magic == 0xFEEDFACE);
    r.be = be;
    b->is64_ = is64;

    u32 cputype = r.u32_(4);
    b->machine_ = (cputype == 0x01000007) ? Machine::X64
                : (cputype == 0x0100000C) ? Machine::ARM64
                : (cputype == 7) ? Machine::X86
                : (cputype == 12) ? Machine::ARM : Machine::Other;

    u32 ncmds = r.u32_(16);
    u32 sizeofcmds = r.u32_(20);
    std::size_t off = is64 ? 32 : 28;

    for (u32 i = 0; i < ncmds && off + 8 <= n; ++i) {
        u32 cmd = r.u32_(off);
        u32 cmdsize = r.u32_(off + 4);
        if (cmdsize < 8) break;

        if (cmd == LC_SEGMENT_64 && is64) {
            char segname[17] = {0};
            for (int k = 0; k < 16; ++k) segname[k] = (char)d[off + 8 + k];
            u64 vmaddr = r.u64_(off + 24), vmsize = r.u64_(off + 32);
            u64 fileoff = r.u64_(off + 40), filesize = r.u64_(off + 48);
            u32 nsects = r.u32_(off + 64);
            Section seg;
            seg.name = segname;
            seg.virtualAddress = vmaddr; seg.virtualSize = vmsize;
            seg.fileOffset = fileoff; seg.rawSize = filesize;
            seg.readable = true;
            b->sections_.push_back(seg);
            // sections within segment
            std::size_t so = off + 72;
            for (u32 s = 0; s < nsects && so + 80 <= n; ++s) {
                char secname[17] = {0};
                for (int k = 0; k < 16; ++k) secname[k] = (char)d[so + k];
                Section sc;
                sc.name = std::string(segname) + "," + secname;
                sc.virtualAddress = r.u64_(so + 32);
                sc.virtualSize = r.u64_(so + 40);
                sc.fileOffset = r.u64_(so + 48);
                sc.rawSize = r.u64_(so + 40);
                u32 flags = r.u32_(so + 64);
                sc.executable = (flags & 0x80000000) != 0;
                b->sections_.push_back(sc);
                so += 80;
            }
        } else if (cmd == LC_SYMTAB) {
            u32 symoff = r.u32_(off + 8), nsyms = r.u32_(off + 12);
            u32 stroff = r.u32_(off + 16);
            (void)r.u32_(off + 20);
            std::size_t ent = is64 ? 16 : 12;
            for (u32 s = 0; s < nsyms; ++s) {
                std::size_t e = symoff + (std::size_t)s * ent;
                if (!r.has(e, ent)) break;
                u32 strx = r.u32_(e);
                u64 value = is64 ? r.u64_(e + 8) : r.u32_(e + 8);
                Symbol sym;
                if (stroff + strx < n) {
                    std::size_t p = stroff + strx;
                    while (p < n && d[p]) sym.name.push_back((char)d[p++]);
                }
                sym.address = value;
                sym.isExport = (value != 0);
                b->symbols_.push_back(sym);
                if (value != 0) {
                    Import ex; ex.name = sym.name; ex.address = value;
                    b->exports_.push_back(ex);
                }
            }
        } else if (cmd == LC_LOAD_DYLIB) {
            u32 nameOff = r.u32_(off + 8);
            std::size_t p = off + nameOff;
            Import imp;
            while (p < n && d[p]) imp.library.push_back((char)d[p++]);
            b->imports_.push_back(imp);
        }
        off += cmdsize;
    }
    (void)sizeofcmds;

    b->buildSectionSpans();
    return b;
}

} // namespace cherry::bin
