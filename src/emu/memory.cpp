// Cherry - Emulation memory model implementation.
#include "cherry/emu/memory.h"

namespace cherry::emu {

Memory::Page* Memory::pageFor(u64 addr) {
    auto it = pages_.find(addr & ~(kPageSize - 1));
    return it == pages_.end() ? nullptr : it->second.get();
}

const Memory::Page* Memory::pageFor(u64 addr) const {
    auto it = pages_.find(addr & ~(kPageSize - 1));
    return it == pages_.end() ? nullptr : it->second.get();
}

void Memory::map(u64 vaddr, u64 size, u8 perm) {
    u64 start = vaddr & ~(kPageSize - 1);
    u64 end = (vaddr + size + kPageSize - 1) & ~(kPageSize - 1);
    for (u64 a = start; a < end; a += kPageSize) {
        auto& p = pages_[a];
        if (!p) p = std::make_unique<Page>();
        p->perm |= perm;
    }
}

void Memory::mapBuffer(u64 vaddr, const u8* data, u64 size, u8 perm) {
    map(vaddr, size, perm);
    write(vaddr, data, size);
}

bool Memory::isMapped(u64 addr) const { return pageFor(addr) != nullptr; }

u8 Memory::permAt(u64 addr) const {
    const Page* p = pageFor(addr);
    return p ? p->perm : (u8)PermNone;
}

bool Memory::read(u64 addr, void* out, std::size_t n) const {
    u8* dst = (u8*)out;
    for (std::size_t i = 0; i < n; ++i) {
        const Page* p = pageFor(addr + i);
        if (!p) return false;
        dst[i] = p->data[(addr + i) & (kPageSize - 1)];
    }
    return true;
}

bool Memory::write(u64 addr, const void* in, std::size_t n) {
    const u8* src = (const u8*)in;
    for (std::size_t i = 0; i < n; ++i) {
        Page* p = pageFor(addr + i);
        if (!p) return false;
        p->data[(addr + i) & (kPageSize - 1)] = src[i];
    }
    return true;
}

bool Memory::readChecked(u64 addr, void* out, std::size_t n, Access kind) {
    for (std::size_t i = 0; i < n; ++i) {
        const Page* p = pageFor(addr + i);
        u8 need = (kind == Access::Execute) ? PermX : PermR;
        if (!p || !(p->perm & need)) {
            faulted = true; faultAddr = addr + i; return false;
        }
    }
    bool ok = read(addr, out, n);
    if (onAccess) onAccess(addr, n, kind);
    return ok;
}

bool Memory::writeChecked(u64 addr, const void* in, std::size_t n) {
    for (std::size_t i = 0; i < n; ++i) {
        const Page* p = pageFor(addr + i);
        if (!p || !(p->perm & PermW)) {
            faulted = true; faultAddr = addr + i; return false;
        }
    }
    bool ok = write(addr, in, n);
    if (onAccess) onAccess(addr, n, Access::Write);
    return ok;
}

void Memory::taintRange(u64 addr, std::size_t n, u8 tag) {
    for (std::size_t i = 0; i < n; ++i) {
        Page* p = pageFor(addr + i);
        if (p) p->taint[(addr + i) & (kPageSize - 1)] = tag;
    }
}

void Memory::clearTaint(u64 addr, std::size_t n) {
    taintRange(addr, n, 0);
}

u8 Memory::taintAt(u64 addr) const {
    const Page* p = pageFor(addr);
    return p ? p->taint[addr & (kPageSize - 1)] : 0;
}

} // namespace cherry::emu
