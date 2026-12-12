// core/buffer.c — shared heap-grow helper.
//
// The implant and several modules (socks5, portfwd, sysinfo, etc.) each
// re-implement the same doubling-realloc pattern with subtle off-by-one
// or signed/unsigned confusions. The easy mistakes — `DWORD` wrap
// when `new_cap = capacity * 2` pasts 2 GB, or copying past the end of a
// new allocation because the overflow check used `DWORD` arithmetic —
// all show up the same way: the implant crashes on a big directory
// listing, or a big lsass dump section silently truncates.
//
// Review finding #10.
#include "../../include/prism.h"

BOOL buf_grow(DWORD* capacity, PBYTE* buf, DWORD needed) {
    if (needed == 0) return TRUE;
    DWORD cap = *capacity;
    if (cap >= needed) return TRUE;
    // Guard against the DWORD wrap. SIZE_T math catches the 2 GB+ case
    // even on 32-bit builds; on 64-bit DWORD is the same as size_t for
    // anything we'd reasonably allocate.
    while (cap < needed) {
        if (cap > 0x7FFFFFFFLL) return FALSE; // won't double without wrap
        DWORD next = cap * 2;
        if (next < cap) return FALSE;
        cap = next;
    }
    PBYTE tmp = (PBYTE)HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, *buf, cap);
    if (!tmp) return FALSE;
    *buf = tmp;
    *capacity = cap;
    return TRUE;
}
