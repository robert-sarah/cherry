// Cherry - C++ bindings to the Rust FFI acceleration crate (cherry-native).
// When CHERRY_HAS_RUST is defined the static library provides these symbols;
// otherwise the inline fallbacks keep the core dependency-free.
#pragma once

#include "types.h"
#include <cmath>
#include <cstddef>
#include <cstdint>

extern "C" {
double      cherry_entropy(const std::uint8_t* data, std::size_t len);
void        cherry_byte_histogram(const std::uint8_t* data, std::size_t len, std::uint64_t* out256);
std::size_t cherry_count_strings(const std::uint8_t* data, std::size_t len, std::size_t minLen);
std::uint32_t cherry_crc32(const std::uint8_t* data, std::size_t len);
std::size_t cherry_find_pattern(const std::uint8_t* data, std::size_t len,
                                const std::uint8_t* pat, std::size_t patLen, std::size_t* firstOut);
}

namespace cherry::native {

#ifdef CHERRY_HAS_RUST

inline double entropy(const ByteSpan& s) {
    return cherry_entropy(s.data(), s.size());
}
inline std::size_t countStrings(const ByteSpan& s, std::size_t minLen) {
    return cherry_count_strings(s.data(), s.size(), minLen);
}
inline u32 crc32(const ByteSpan& s) {
    return cherry_crc32(s.data(), s.size());
}

#else // pure C++ fallbacks (identical semantics)

inline double entropy(const ByteSpan& s) {
    if (s.empty()) return 0.0;
    u64 freq[256] = {0};
    for (std::size_t i = 0; i < s.size(); ++i) freq[s[i]]++;
    double n = (double)s.size(), e = 0.0;
    for (int b = 0; b < 256; ++b) {
        if (!freq[b]) continue;
        double p = freq[b] / n;
        e -= p * std::log2(p);
    }
    return e;
}

inline std::size_t countStrings(const ByteSpan& s, std::size_t minLen) {
    std::size_t count = 0, run = 0;
    for (std::size_t i = 0; i < s.size(); ++i) {
        u8 b = s[i];
        bool printable = (b >= 0x20 && b < 0x7F) || b == '\t' || b == '\n' || b == '\r';
        if (printable) ++run;
        else { if (run >= minLen) ++count; run = 0; }
    }
    if (run >= minLen) ++count;
    return count;
}

inline u32 crc32(const ByteSpan& s) {
    u32 crc = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < s.size(); ++i) {
        crc ^= s[i];
        for (int k = 0; k < 8; ++k) {
            u32 mask = (u32)(-(i32)(crc & 1));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

#endif

} // namespace cherry::native
