#include "elev_helpers.h"
#include <tlhelp32.h>
#include <stdio.h>

// Read the PID out of a window's title bar. Payload sets
// `title PRISM_ELEV_<pid>` so we don't have to ship a custom helper
// exe just to learn its own PID. Returns 0 on failure.
static DWORD elev_pid_from_window_title(const char* needle) {
    HWND hwnd = FindWindowA(NULL, NULL);
    while (hwnd) {
        char title[256] = {0};
        GetWindowTextA(hwnd, title, sizeof(title));
        if (title[0]) {
            const char* p = strstr(title, needle);
            if (p) {
                p += strlen(needle);
                DWORD pid = 0;
                while (*p >= '0' && *p <= '9') {
                    pid = pid * 10 + (*p - '0');
                    p++;
                }
                if (pid) return pid;
            }
        }
        hwnd = GetWindow(hwnd, GW_HWNDNEXT);
    }
    return 0;
}

// Enumerate processes, find any recent (kernel+user time small) process
// matching child_name with TokenIntegrityLevel >= High. Return its PID.
//
// Process32First/Next gives us a snapshot; we filter by image name, open
// each candidate with PROCESS_QUERY_LIMITED_INFORMATION, query the
// integrity level via OpenProcessToken+GetTokenInformation, and pick
// the youngest (lowest total CPU time).
static DWORD elev_find_recent_high_integrity(const char* child_name, DWORD timeout_ms) {
    DWORD deadline = GetTickCount() + timeout_ms;
    DWORD our_pid = GetCurrentProcessId();

    while (GetTickCount() < deadline) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) {
            Sleep(250); continue;
        }

        PROCESSENTRY32 pe;
        pe.dwSize = sizeof(pe);

        DWORD candidate_pid = 0;
        DWORD candidate_age_ticks = (DWORD)-1;

        if (Process32First(snap, &pe)) {
            do {
                if (pe.th32ProcessID == our_pid) continue;
                // pe.szExeFile is WCHAR on x64 — compare as wide.
                WCHAR target_w[MAX_PATH];
                mbstowcs(target_w, child_name, MAX_PATH);
                if (_wcsicmp(pe.szExeFile, target_w) != 0) continue;

                HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (!hProc) continue;

                // GetTokenInformation needs a TOKEN handle, not a process
                // handle. Passing the process handle dereferences the
                // process object as a token and AVs in advapi32.
                HANDLE hToken = NULL;
                if (!OpenProcessToken(hProc, TOKEN_QUERY, &hToken)) {
                    CloseHandle(hProc);
                    continue;
                }

                DWORD needed = 0;
                GetTokenInformation(hToken, TokenIntegrityLevel, NULL, 0, &needed);
                if (needed == 0) { CloseHandle(hToken); CloseHandle(hProc); continue; }
                BYTE* buf = (BYTE*)HeapAlloc(GetProcessHeap(), 0, needed);
                if (!buf) { CloseHandle(hToken); CloseHandle(hProc); continue; }

                if (GetTokenInformation(hToken, TokenIntegrityLevel, buf, needed, &needed)) {
                    TOKEN_MANDATORY_LABEL* tml = (TOKEN_MANDATORY_LABEL*)buf;
                    DWORD sac = *GetSidSubAuthorityCount(tml->Label.Sid);
                    DWORD integrity = *GetSidSubAuthority(tml->Label.Sid, sac - 1);

                    if (integrity >= SECURITY_MANDATORY_HIGH_RID) {
                        // Lowest kernel+user time = youngest process.
                        FILETIME ct, xt, kt, ut;
                        if (GetProcessTimes(hProc, &ct, &xt, &kt, &ut)) {
                            ULARGE_INTEGER k, u;
                            k.LowPart = kt.dwLowDateTime; k.HighPart = kt.dwHighDateTime;
                            u.LowPart = ut.dwLowDateTime; u.HighPart = ut.dwHighDateTime;
                            DWORD total = (DWORD)((k.QuadPart + u.QuadPart) / 10000);
                            if (total < candidate_age_ticks) {
                                candidate_pid = pe.th32ProcessID;
                                candidate_age_ticks = total;
                            }
                        }
                    }
                }
                HeapFree(GetProcessHeap(), 0, buf);
                CloseHandle(hToken);
                CloseHandle(hProc);
                if (candidate_pid) break;
            } while (Process32Next(snap, &pe));
        }
        CloseHandle(snap);

        if (candidate_pid) return candidate_pid;
        Sleep(500);
    }
    return 0;
}

static void elev_write_pid_file(DWORD pid) {
    DeleteFileA(ELEV_PID_FILE);
    HANDLE hFile = CreateFileA(ELEV_PID_FILE, GENERIC_WRITE, 0, NULL,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return;
    DWORD written;
    WriteFile(hFile, &pid, sizeof(pid), &written, NULL);
    CloseHandle(hFile);
}

static BOOL elev_capture(DWORD pid) {
    elev_write_pid_file(pid);
    return TRUE;
}

BOOL elev_wait_and_capture_token(const char* child_name, DWORD timeout_ms) {
    DWORD pid = elev_find_recent_high_integrity(child_name, timeout_ms);
    if (!pid) return FALSE;
    return elev_capture(pid);
}

BOOL elev_wait_and_capture_token_with_cmd(const char* child_name,
                                          const char* elev_cmd,
                                          DWORD timeout_ms) {
    (void)elev_cmd;
    DWORD pid = elev_find_recent_high_integrity(child_name, timeout_ms);
    if (!pid) return FALSE;
    return elev_capture(pid);
}
