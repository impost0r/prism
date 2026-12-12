#include <winsock2.h>
#include "../../module_interface.h"
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")

static MODULE_INFO g_info = {
    .version     = MODULE_VERSION,
    .name        = "portfwd",
    .description = "TCP port forwarding — local-to-remote and reverse"
};

MODULE_API MODULE_INFO* WINAPI PRISM_GETINFO(void) { return &g_info; }
MODULE_API void WINAPI PRISM_CLEANUP(PBYTE output) { if (output) HeapFree(GetProcessHeap(), 0, output); }

#define MAX_FORWARDS 16
#define RELAYS_PER_FWD 64

typedef struct {
    USHORT local_port;
    char   remote_host[256];
    USHORT remote_port;
    char   bind_addr[64];   // bind address for the listener (default 127.0.0.1)
    SOCKET listen_sock;
    HANDLE thread;
    BOOL   active;
    // relay-thread tracking so `remove` joins in-flight pairs instead of
    // orphaning them (M11).
    HANDLE relays[RELAYS_PER_FWD];
    DWORD  relay_count;
    CRITICAL_SECTION lock;
    BOOL   lock_init;
} PORT_FWD;

static PORT_FWD g_fwds[MAX_FORWARDS] = { 0 };

static void fwd_add_relay(PORT_FWD* f, HANDLE h) {
    if (!f->lock_init) { InitializeCriticalSection(&f->lock); f->lock_init = TRUE; }
    EnterCriticalSection(&f->lock);
    if (f->relay_count < RELAYS_PER_FWD) f->relays[f->relay_count++] = h;
    else CloseHandle(h);
    LeaveCriticalSection(&f->lock);
}

static void fwd_join_relays(PORT_FWD* f) {
    if (!f->lock_init) return;
    EnterCriticalSection(&f->lock);
    for (DWORD i = 0; i < f->relay_count; i++) {
        if (f->relays[i]) {
            WaitForSingleObject(f->relays[i], 2000);
            CloseHandle(f->relays[i]);
            f->relays[i] = NULL;
        }
    }
    f->relay_count = 0;
    LeaveCriticalSection(&f->lock);
}

static DWORD WINAPI relay_thread(LPVOID param) {
    SOCKET* pair = (SOCKET*)param;
    SOCKET a = pair[0], b = pair[1];
    HeapFree(GetProcessHeap(), 0, pair);

    BYTE buf[4096];
    fd_set fds;

    while (1) {
        FD_ZERO(&fds);
        FD_SET(a, &fds);
        FD_SET(b, &fds);

        struct timeval tv = { 5, 0 };
        SOCKET max_fd = (a > b) ? a : b;
        if (select((int)max_fd + 1, &fds, NULL, NULL, &tv) <= 0) continue;

        if (FD_ISSET(a, &fds)) {
            int n = recv(a, (char*)buf, sizeof(buf), 0);
            if (n <= 0) break;
            send(b, (char*)buf, n, 0);
        }
        if (FD_ISSET(b, &fds)) {
            int n = recv(b, (char*)buf, sizeof(buf), 0);
            if (n <= 0) break;
            send(a, (char*)buf, n, 0);
        }
    }

    closesocket(a);
    closesocket(b);
    return 0;
}

static DWORD WINAPI fwd_listener(LPVOID param) {
    PORT_FWD* fwd = (PORT_FWD*)param;

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    fwd->listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    // Bind to the configured address — default loopback so forwards aren't
    // exposed on every interface of the target (M10). Operator can pass
    // 0.0.0.0 for a reverse pivot. inet_pton is the modern replacement
    // for the deprecated inet_addr; it returns 1 on success, 0/-1 on bad
    // input / error, and we surface both as a bind failure.
    const char* bind_target = fwd->bind_addr[0] ? fwd->bind_addr : "127.0.0.1";
    if (inet_pton(AF_INET, bind_target, &addr.sin_addr) != 1) {
        closesocket(fwd->listen_sock);
        fwd->active = FALSE;
        return 1;
    }
    addr.sin_port = htons(fwd->local_port);

    if (bind(fwd->listen_sock, (struct sockaddr*)&addr, sizeof(addr)) != 0 ||
        listen(fwd->listen_sock, 5) != 0) {
        closesocket(fwd->listen_sock);
        fwd->active = FALSE;
        return 1;
    }

    while (fwd->active) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(fwd->listen_sock, &fds);
        struct timeval tv = { 1, 0 };

        if (select(0, &fds, NULL, NULL, &tv) <= 0) continue;

        SOCKET client = accept(fwd->listen_sock, NULL, NULL);
        if (client == INVALID_SOCKET) continue;

        // Connect to remote
        struct addrinfo hints = { 0 }, *res = NULL;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        char port_str[8];
        wsprintfA(port_str, "%u", fwd->remote_port);

        if (getaddrinfo(fwd->remote_host, port_str, &hints, &res) != 0) {
            closesocket(client);
            continue;
        }

        SOCKET remote = socket(res->ai_family, SOCK_STREAM, IPPROTO_TCP);
        if (connect(remote, res->ai_addr, (int)res->ai_addrlen) != 0) {
            closesocket(remote);
            closesocket(client);
            freeaddrinfo(res);
            continue;
        }
        freeaddrinfo(res);

        SOCKET* pair = (SOCKET*)HeapAlloc(GetProcessHeap(), 0, sizeof(SOCKET) * 2);
        pair[0] = client;
        pair[1] = remote;
        HANDLE h = CreateThread(NULL, 0, relay_thread, pair, 0, NULL);
        if (h) fwd_add_relay(fwd, h);
        else HeapFree(GetProcessHeap(), 0, pair);
    }

    closesocket(fwd->listen_sock);
    fwd->listen_sock = INVALID_SOCKET;
    return 0;
}

// Args: "add <local_port> <remote_host> <remote_port>" | "remove <local_port>" | "list"
MODULE_API DWORD WINAPI PRISM_ENTRY(PBYTE args, DWORD args_len, PBYTE* output, DWORD* output_len) {
    if (!args || args_len == 0) {
        const char* err = "usage: add <lport> <rhost> <rport> | remove <lport> | list";
        *output_len = (DWORD)strlen(err);
        *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, err, *output_len);
        return MOD_ERROR;
    }

    char input[512];
    DWORD copy_len = min(args_len, sizeof(input) - 1);
    memcpy(input, args, copy_len);
    input[copy_len] = '\0';

    char *cmd = strtok(input, " ");

    if (_stricmp(cmd, "add") == 0) {
        char *lp = strtok(NULL, " ");
        char *rh = strtok(NULL, " ");
        char *rp = strtok(NULL, " ");
        if (!lp || !rh || !rp) {
            const char* err = "usage: add <lport> <rhost> <rport>";
            *output_len = (DWORD)strlen(err);
            *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
            memcpy(*output, err, *output_len);
            return MOD_ERROR;
        }

        int slot = -1;
        for (int i = 0; i < MAX_FORWARDS; i++) {
            if (!g_fwds[i].active) { slot = i; break; }
        }
        if (slot < 0) {
            const char* err = "max forwards reached";
            *output_len = (DWORD)strlen(err);
            *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
            memcpy(*output, err, *output_len);
            return MOD_ERROR;
        }

        g_fwds[slot].local_port = (USHORT)atoi(lp);
        strncpy(g_fwds[slot].remote_host, rh, 255);
        g_fwds[slot].remote_host[255] = '\0';          // explicit null (M15)
        g_fwds[slot].remote_port = (USHORT)atoi(rp);
        // Optional bind address (5th token). Default loopback.
        char* bind = strtok(NULL, " ");
        if (bind) {
            strncpy(g_fwds[slot].bind_addr, bind, sizeof(g_fwds[slot].bind_addr) - 1);
            g_fwds[slot].bind_addr[sizeof(g_fwds[slot].bind_addr) - 1] = '\0';
        } else {
            g_fwds[slot].bind_addr[0] = '\0';
        }
        g_fwds[slot].active = TRUE;
        g_fwds[slot].thread = CreateThread(NULL, 0, fwd_listener, &g_fwds[slot], 0, NULL);

        char result[256];
        int len = wsprintfA(result, "forwarding %s:%s -> %s:%s",
                            g_fwds[slot].bind_addr[0] ? g_fwds[slot].bind_addr : "127.0.0.1",
                            lp, rh, rp);
        *output_len = len;
        *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, result, *output_len);
        return MOD_SUCCESS;

    } else if (_stricmp(cmd, "remove") == 0) {
        char *lp = strtok(NULL, " ");
        USHORT port = lp ? (USHORT)atoi(lp) : 0;
        for (int i = 0; i < MAX_FORWARDS; i++) {
            if (g_fwds[i].active && g_fwds[i].local_port == port) {
                g_fwds[i].active = FALSE;
                closesocket(g_fwds[i].listen_sock);
                fwd_join_relays(&g_fwds[i]);             // collect relay threads (M11)
                WaitForSingleObject(g_fwds[i].thread, 3000);
                CloseHandle(g_fwds[i].thread);
                if (g_fwds[i].lock_init) DeleteCriticalSection(&g_fwds[i].lock);
                memset(&g_fwds[i], 0, sizeof(PORT_FWD));
                const char* msg = "forward removed";
                *output_len = (DWORD)strlen(msg);
                *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
                memcpy(*output, msg, *output_len);
                return MOD_SUCCESS;
            }
        }
        const char* err = "forward not found";
        *output_len = (DWORD)strlen(err);
        *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, err, *output_len);
        return MOD_ERROR;

    } else if (_stricmp(cmd, "list") == 0) {
        char result[2048];
        int pos = 0;
        for (int i = 0; i < MAX_FORWARDS; i++) {
            if (g_fwds[i].active)
                pos += wsprintfA(result + pos, "  %u -> %s:%u\r\n",
                                g_fwds[i].local_port, g_fwds[i].remote_host, g_fwds[i].remote_port);
        }
        if (pos == 0) pos = wsprintfA(result, "no active forwards");
        *output_len = pos;
        *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, result, *output_len);
        return MOD_SUCCESS;
    }

    const char* err = "unknown command";
    *output_len = (DWORD)strlen(err);
    *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
    memcpy(*output, err, *output_len);
    return MOD_ERROR;
}
