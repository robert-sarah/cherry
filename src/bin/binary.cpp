// Cherry - Binary base class, factory and shared helpers.
#include "cherry/bin/binary.h"
#include <fstream>
#include <cmath>

namespace cherry::bin {

std::optional<u64> Binary::vaToOffset(u64 va) const {
    for (const auto& s : sections_) {
        u64 vsize = s.virtualSize ? s.virtualSize : s.rawSize;
        if (va >= s.virtualAddress && va < s.virtualAddress + vsize) {
            u64 delta = va - s.virtualAddress;
            if (delta < s.rawSize) return s.fileOffset + delta;
            return std::nullopt; // in virtual tail (BSS), not in file
        }
    }
    return std::nullopt;
}

ByteSpan Binary::bytesAt(u64 va, std::size_t n) const {
    auto off = vaToOffset(va);
    if (!off) return ByteSpan();
    if (*off + n > raw_.size()) n = raw_.size() - *off;
    return ByteSpan(raw_.data() + *off, n);
}

const Section* Binary::sectionAt(u64 va) const {
    for (const auto& s : sections_) {
        u64 vsize = s.virtualSize ? s.virtualSize : s.rawSize;
        if (va >= s.virtualAddress && va < s.virtualAddress + vsize) return &s;
    }
    return nullptr;
}

const Section* Binary::sectionByName(const std::string& name) const {
    for (const auto& s : sections_)
        if (s.name == name) return &s;
    return nullptr;
}

void Binary::buildSectionSpans() {
    for (auto& s : sections_) {
        if (s.fileOffset + s.rawSize <= raw_.size() && s.rawSize > 0)
            s.data = ByteSpan(raw_.data() + s.fileOffset, (std::size_t)s.rawSize);
        else
            s.data = ByteSpan();
    }
}

std::unique_ptr<Binary> Binary::load(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open file: " + path);
    std::vector<u8> bytes((std::istreambuf_iterator<char>(f)),
                          std::istreambuf_iterator<char>());
    Buffer buf(std::move(bytes));
    return parse(buf, path);
}

std::unique_ptr<Binary> Binary::parse(const Buffer& buf, const std::string& path) {
    if (buf.size() < 4) throw std::runtime_error("file too small: " + path);
    const u8* d = buf.data();

    // ELF: 0x7F 'E' 'L' 'F'
    if (d[0] == 0x7F && d[1] == 'E' && d[2] == 'L' && d[3] == 'F')
        return parseELF(buf, path);
    // PE: 'MZ' ... PE\0\0
    if (d[0] == 'M' && d[1] == 'Z')
        return parsePE(buf, path);
    // Mach-O magic (32/64, endian variants)
    u32 magic = (u32)d[0] << 24 | (u32)d[1] << 16 | (u32)d[2] << 8 | d[3];
    if (magic == 0xFEEDFACF || magic == 0xFEEDFACE ||
        magic == 0xCFFAEDFE || magic == 0xCEFAEDFE ||
        magic == 0xCAFEBABE || magic == 0xBEBAFECA)
        return parseMachO(buf, path);

    throw std::runtime_error("unrecognized binary format: " + path);
}

double entropy(const ByteSpan& s) {
    if (s.empty()) return 0.0;
    std::array<u64, 256> freq{};
    for (std::size_t i = 0; i < s.size(); ++i) freq[s[i]]++;
    double ent = 0.0;
    double n = (double)s.size();
    for (int b = 0; b < 256; ++b) {
        if (freq[b] == 0) continue;
        double p = freq[b] / n;
        ent -= p * std::log2(p);
    }
    return ent;
}

} // namespace cherry::bin
