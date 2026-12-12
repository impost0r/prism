#ifndef MODULE_INTERFACE_H
#define MODULE_INTERFACE_H

/*
 * Prism Module Interface
 *
 * Every module exposes three entry points:
 *   <prefix>_ModuleGetInfo  - returns module metadata
 *   <prefix>_ModuleEntry    - main execution entry point
 *   <prefix>_ModuleCleanup  - frees output buffer allocated by ModuleEntry
 *
 * Two build modes are supported:
 *
 *   1) DLL (default): symbols are exported with the bare names
 *      ModuleGetInfo / ModuleEntry / ModuleCleanup via __declspec(dllexport).
 *      The implant's reflective loader finds them in the export directory.
 *
 *   2) STATIC (PRISM_STATIC defined): the module is compiled directly into
 *      the implant binary. To avoid symbol collisions between multiple
 *      statically-linked modules, each one MUST pass a unique
 *      -DPRISM_MODULE_PREFIX=<name>_ on the command line.  The macros below
 *      rewrite the three entry points to <prefix>ModuleGetInfo /
 *      <prefix>ModuleEntry / <prefix>ModuleCleanup so the linker sees one
 *      symbol per module. The implant's prism_builtin_modules.c table holds
 *      the per-module extern declarations.
 *
 * Generate the builtin registration table from builder.go via
 *   --core-modules sysinfo,keylogger,...
 *
 * Reflectively-loaded DLLs build with:
 *   cl /LD /Fe:module.dll module.c
 *   x86_64-w64-mingw32-gcc -shared -o module.dll module.c
 */

/* Ensure modern Win32 APIs are visible and the legacy winsock.h doesn't
 * get pulled in by windows.h (which would clash with winsock2.h in modules
 * that use GetAdaptersAddresses / WSAAddressToString / etc.). These guards
 * are harmless if the implant core or another header already defines them. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif

#include <windows.h>

#define MODULE_API __declspec(dllexport)
#define MODULE_VERSION 1

/* --- Static-link prefix machinery ------------------------------------- */

#define PRISM_GLUE2(a, b) a##b
#define PRISM_GLUE(a, b)  PRISM_GLUE2(a, b)

#ifdef PRISM_MODULE_PREFIX
  #define PRISM_GETINFO  PRISM_GLUE(PRISM_MODULE_PREFIX, ModuleGetInfo)
  #define PRISM_ENTRY    PRISM_GLUE(PRISM_MODULE_PREFIX, ModuleEntry)
  #define PRISM_CLEANUP  PRISM_GLUE(PRISM_MODULE_PREFIX, ModuleCleanup)
#else
  #define PRISM_GETINFO  ModuleGetInfo
  #define PRISM_ENTRY    ModuleEntry
  #define PRISM_CLEANUP  ModuleCleanup
#endif

#ifdef PRISM_STATIC
  /* When compiled into the implant binary we don't want dllexport — the
   * symbols live in the host EXE's image and are referenced directly by the
   * builtin-module registration table. */
  #undef  MODULE_API
  #define MODULE_API
#endif

typedef struct {
    DWORD version;
    char  name[64];
    char  description[256];
} MODULE_INFO;

// Return codes
#define MOD_SUCCESS  0
#define MOD_ERROR    1
#define MOD_NOTIMPL  2

#ifdef __cplusplus
extern "C" {
#endif

MODULE_API MODULE_INFO* WINAPI PRISM_GETINFO(void);
MODULE_API DWORD        WINAPI PRISM_ENTRY(PBYTE args, DWORD args_len, PBYTE* output, DWORD* output_len);
MODULE_API void         WINAPI PRISM_CLEANUP(PBYTE output);

// fmt_into: vsnprintf-style helper that ALLOCATES a heap buffer of the
// right size and writes the formatted string into it. Returns the buffer
// in *out and the length (excluding the NUL) in *out_len. On OOM
// returns FALSE with *out = NULL. The buffer is allocated with
// HeapAlloc(GetProcessHeap(), 0, ...) and the caller is expected to
// hand it to PRISM_CLEANUP.
//
// Why this exists: review #24 — the codebase has ~25 spots that use
// `int n = wsprintfA(buf, ...)` against stack buffers 128–1024 bytes
// and the return value is often cast straight to DWORD or used to
// size a HeapAlloc. wsprintfA returns -1 on overflow (or worse, the
// count of chars that *would* have been written, depending on the
// runtime). Truncating the operator-visible status string is
// cosmetic, but truncating a filename or path silently changes
// downstream behaviour. The right pattern is to size first, allocate,
// then format.
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static inline BOOL fmt_into(PBYTE* out, DWORD* out_len, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int needed = _vscprintf(fmt, ap);
    va_end(ap);
    if (needed < 0) { *out = NULL; *out_len = 0; return FALSE; }
    DWORD cap = (DWORD)needed + 1;
    PBYTE buf = (PBYTE)HeapAlloc(GetProcessHeap(), 0, cap);
    if (!buf) { *out = NULL; *out_len = 0; return FALSE; }
    va_start(ap, fmt);
    int n = _vsnprintf((char*)buf, cap, fmt, ap);
    va_end(ap);
    if (n < 0) { HeapFree(GetProcessHeap(), 0, buf); *out = NULL; *out_len = 0; return FALSE; }
    *out = buf;
    *out_len = (DWORD)n;
    return TRUE;
}

#ifdef __cplusplus
}
#endif

#endif // MODULE_INTERFACE_H
