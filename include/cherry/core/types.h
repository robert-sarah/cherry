// Cherry - Advanced Binary Analysis Framework
// Core scalar types and lightweight containers.
#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <array>
#include <optional>
#include <stdexcept>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cstring>

namespace cherry {

using u8  = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using u128 = unsigned __int128;   // wide carry/overflow arithmetic (GCC/Clang)
using i128 = __int128;
using i8  = std::int8_t;
using i16 = std::int16_t;
using i32 = std::int32_t;
using i64 = std::int64_t;

// A raw, immutable view over a byte range owned elsewhere.
class ByteSpan {
public:
    ByteSpan() = default;
    ByteSpan(const u8* d, std::size_t n) : data_(d), size_(n) {}

    const u8* data() const { return data_; }
    std::size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }

    bool contains(u64 off) const { return off < size_; }

    u8  operator[](std::size_t i) const { return data_[i]; }
    u8  at(std::size_t i) const {
        if (i >= size_) throw std::out_of_range("ByteSpan::at");
        return data_[i];
    }

    ByteSpan subspan(std::size_t off, std::size_t n) const {
        if (off > size_) return ByteSpan();
        return ByteSpan(data_ + off, std::min(n, size_ - off));
    }

    // Little-endian scalar readers with bounds checking.
    template <typename T> T readLE(std::size_t off) const {
        if (off + sizeof(T) > size_) throw std::out_of_range("readLE");
        T v = 0;
        std::memcpy(&v, data_ + off, sizeof(T));
        return v;
    }

private:
    const u8* data_ = nullptr;
    std::size_t size_ = 0;
};

// Owned mutable byte buffer.
class Buffer {
public:
    Buffer() = default;
    explicit Buffer(std::vector<u8> v) : bytes_(std::move(v)) {}

    std::vector<u8>&       bytes()       { return bytes_; }
    const std::vector<u8>& bytes() const { return bytes_; }
    std::size_t size() const { return bytes_.size(); }
    bool empty() const { return bytes_.empty(); }
    u8* data() { return bytes_.data(); }
    const u8* data() const { return bytes_.data(); }

    ByteSpan span() const { return ByteSpan(bytes_.data(), bytes_.size()); }

private:
    std::vector<u8> bytes_;
};

inline std::string hex(u64 v, int width = 0) {
    std::ostringstream os;
    os << "0x" << std::hex << std::nouppercase;
    if (width) os << std::setw(width) << std::setfill('0');
    os << v;
    return os.str();
}

template <typename It>
inline std::string hexBytes(It b, It e) {
    std::ostringstream os;
    os << std::hex << std::setfill('0');
    for (; b != e; ++b) os << std::setw(2) << (unsigned)(*b);
    return os.str();
}

} // namespace cherry
