// Cherry - Emulation memory model with permissions, hooks and byte-level taint.
#pragma once

#include "../core/types.h"
#include <map>
#include <functional>
#include <memory>

namespace cherry::emu {

// Page permission bits.
enum Perm : u8 { PermNone = 0, PermR = 1, PermW = 2, PermX = 4 };

// Access kind reported to hooks.
enum class Access { Read, Write, Execute };

class Memory {
public:
    static constexpr u64 kPageSize = 4096;

    // Map `size` bytes at `vaddr` (page-aligned internally) with `perm`.
    void map(u64 vaddr, u64 size, u8 perm);
    // Map a whole buffer copied into freshly allocated memory.
    void mapBuffer(u64 vaddr, const u8* data, u64 size, u8 perm);

    bool isMapped(u64 addr) const;
    u8   permAt(u64 addr) const;

    // Raw access (no permission enforcement; used by loader).
    bool read(u64 addr, void* out, std::size_t n) const;
    bool write(u64 addr, const void* in, std::size_t n);

    // Permission-checked access (raises a fault flag on violation).
    bool readChecked(u64 addr, void* out, std::size_t n, Access kind = Access::Read);
    bool writeChecked(u64 addr, const void* in, std::size_t n);

    // Convenience scalar loads/stores.
    u8  load8(u64 a)  const { u8 v=0;  read(a,&v,1);  return v; }
    u16 load16(u64 a) const { u16 v=0; read(a,&v,2); return v; }
    u32 load32(u64 a) const { u32 v=0; read(a,&v,4); return v; }
    u64 load64(u64 a) const { u64 v=0; read(a,&v,8); return v; }
    void store8(u64 a, u8 v)   { write(a,&v,1); }
    void store16(u64 a, u16 v) { write(a,&v,2); }
    void store32(u64 a, u32 v) { write(a,&v,4); }
    void store64(u64 a, u64 v) { write(a,&v,8); }

    // ---- Taint tracking (tag 0 = clean) ----
    void taintRange(u64 addr, std::size_t n, u8 tag);
    void clearTaint(u64 addr, std::size_t n);
    u8   taintAt(u64 addr) const;
    bool isTainted(u64 addr) const { return taintAt(addr) != 0; }

    // Hooks.
    std::function<void(u64, std::size_t, Access)> onAccess;

    // Fault state (set by permission-checked access).
    bool faulted = false;
    u64  faultAddr = 0;

    std::size_t mappedPages() const { return pages_.size(); }

private:
    struct Page {
        std::array<u8, kPageSize> data{};
        std::array<u8, kPageSize> taint{};
        u8 perm = PermNone;
    };
    std::map<u64, std::unique_ptr<Page>> pages_;

    Page* pageFor(u64 addr);
    const Page* pageFor(u64 addr) const;
};

} // namespace cherry::emu
