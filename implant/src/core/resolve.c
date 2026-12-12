#include "../../include/prism.h"
#include <winternl.h>

// API-free module resolution via PEB walking.
// Finds ntdll by traversing InMemoryOrderModuleList, then resolves
// LdrLoadDll and LdrGetDllHandle from its export table. All subsequent
// module lookups go through these ntdll natives — never touching
// GetModuleHandleA or LoadLibraryA.

typedef NTSTATUS(NTAPI* LdrGetDllHandle_t)(PWCHAR, PULONG, PUNICODE_STRING, HMODULE*);
typedef NTSTATUS(NTAPI* LdrLoadDll_t)(PWCHAR, PULONG, PUNICODE_STRING, HMODULE*);
typedef FARPROC (WINAPI* LdrGetProcedureAddress_t)(HMODULE, PANSI_STRING, ULONG, PVOID*);

static LdrGetDllHandle_t        g_pLdrGetDllHandle = NULL;
static LdrLoadDll_t             g_pLdrLoadDll = NULL;
static LdrGetProcedureAddress_t g_pLdrGetProcAddr = NULL;
static HMODULE                  g_ntdll = NULL;

// Walk PEB to find ntdll base address — zero API calls
static HMODULE find_ntdll_via_peb(void) {
#ifdef _WIN64
    PPEB peb = (PPEB)__readgsqword(0x60);
#else
    PPEB peb = (PPEB)__readfsdword(0x30);
#endif

    PLIST_ENTRY head = &peb->Ldr->InMemoryOrderModuleList;
    PLIST_ENTRY entry = head->Flink;

    while (entry != head) {
        PLDR_DATA_TABLE_ENTRY mod = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);

        if (mod->FullDllName.Buffer) {
            // ntdll.dll is always the second entry (after the exe itself)
            // but we match by name to be safe
            PWCHAR name = mod->FullDllName.Buffer;
            int len = mod->FullDllName.Length / sizeof(WCHAR);

            // Find the filename portion
            PWCHAR filename = name;
            for (int i = 0; i < len; i++) {
                if (name[i] == L'\\' || name[i] == L'/')
                    filename = &name[i + 1];
            }

            // Case-insensitive compare to "ntdll.dll"
            if ((filename[0] == L'n' || filename[0] == L'N') &&
                (filename[1] == L't' || filename[1] == L'T') &&
                (filename[2] == L'd' || filename[2] == L'D') &&
                (filename[3] == L'l' || filename[3] == L'L') &&
                (filename[4] == L'l' || filename[4] == L'L') &&
                filename[5] == L'.' &&
                (filename[6] == L'd' || filename[6] == L'D') &&
                (filename[7] == L'l' || filename[7] == L'L') &&
                (filename[8] == L'l' || filename[8] == L'L')) {
                return (HMODULE)mod->DllBase;
            }
        }
        entry = entry->Flink;
    }
    return NULL;
}

// Manually resolve an export from a module's export table — no API calls
static PVOID manual_get_proc(HMODULE hMod, const char* func_name) {
    PBYTE base = (PBYTE)hMod;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    PIMAGE_DATA_DIRECTORY exp_dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir->Size == 0) return NULL;

    PIMAGE_EXPORT_DIRECTORY exports = (PIMAGE_EXPORT_DIRECTORY)(base + exp_dir->VirtualAddress);
    PDWORD names    = (PDWORD)(base + exports->AddressOfNames);
    PWORD  ordinals = (PWORD)(base + exports->AddressOfNameOrdinals);
    PDWORD funcs    = (PDWORD)(base + exports->AddressOfFunctions);

    for (DWORD i = 0; i < exports->NumberOfNames; i++) {
        const char* name = (const char*)(base + names[i]);
        // strcmp without CRT
        const char* a = func_name;
        const char* b = name;
        while (*a && *b && *a == *b) { a++; b++; }
        if (*a == *b) {
            return (PVOID)(base + funcs[ordinals[i]]);
        }
    }
    return NULL;
}

BOOL resolve_init(void) {
    g_ntdll = find_ntdll_via_peb();
    if (!g_ntdll) return FALSE;

    g_pLdrGetDllHandle = (LdrGetDllHandle_t)manual_get_proc(g_ntdll, "LdrGetDllHandle");
    g_pLdrLoadDll      = (LdrLoadDll_t)manual_get_proc(g_ntdll, "LdrLoadDll");
    g_pLdrGetProcAddr  = (LdrGetProcedureAddress_t)manual_get_proc(g_ntdll, "LdrGetProcedureAddress");

    return (g_pLdrGetDllHandle && g_pLdrLoadDll && g_pLdrGetProcAddr);
}

// Drop-in replacement for GetModuleHandleA — uses LdrGetDllHandle
HMODULE resolve_get_module(const char* name) {
    if (!g_pLdrGetDllHandle) return NULL;

    if (!name) {
        // NULL = get own module base, read from PEB
#ifdef _WIN64
        return (HMODULE)((PPEB)__readgsqword(0x60))->Reserved3[1]; // ImageBaseAddress
#else
        return (HMODULE)((PPEB)__readfsdword(0x30))->Reserved3[1];
#endif
    }

    WCHAR wname[256];
    int i = 0;
    while (name[i] && i < 255) { wname[i] = (WCHAR)name[i]; i++; }
    wname[i] = L'\0';

    UNICODE_STRING uName;
    uName.Length = (USHORT)(i * sizeof(WCHAR));
    uName.MaximumLength = uName.Length + sizeof(WCHAR);
    uName.Buffer = wname;

    HMODULE hMod = NULL;
    NTSTATUS status = g_pLdrGetDllHandle(NULL, NULL, &uName, &hMod);
    return (status == 0) ? hMod : NULL;
}

// Drop-in replacement for LoadLibraryA — uses LdrLoadDll
HMODULE resolve_load_module(const char* name) {
    if (!g_pLdrLoadDll) return NULL;

    // Try get handle first (already loaded)
    HMODULE hMod = resolve_get_module(name);
    if (hMod) return hMod;

    WCHAR wname[256];
    int i = 0;
    while (name[i] && i < 255) { wname[i] = (WCHAR)name[i]; i++; }
    wname[i] = L'\0';

    UNICODE_STRING uName;
    uName.Length = (USHORT)(i * sizeof(WCHAR));
    uName.MaximumLength = uName.Length + sizeof(WCHAR);
    uName.Buffer = wname;

    hMod = NULL;
    NTSTATUS status = g_pLdrLoadDll(NULL, NULL, &uName, &hMod);
    return (status == 0) ? hMod : NULL;
}

// Drop-in replacement for GetProcAddress — uses LdrGetProcedureAddress
PVOID resolve_get_proc(HMODULE hMod, const char* name) {
    if (!g_pLdrGetProcAddr) return NULL;

    ANSI_STRING aName;
    aName.Length = (USHORT)strlen(name);
    aName.MaximumLength = aName.Length + 1;
    aName.Buffer = (PCHAR)name;

    PVOID addr = NULL;
    g_pLdrGetProcAddr(hMod, &aName, 0, &addr);
    return addr;
}

// Get the cached ntdll handle
HMODULE resolve_ntdll(void) {
    return g_ntdll;
}
