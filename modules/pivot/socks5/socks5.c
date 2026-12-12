#include <winsock2.h>
#include "../../module_interface.h"
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")

static MODULE_INFO g_info = {
    .version     = MODULE_VERSION,
    .name        = "socks5",
    .description = "SOCKS5 proxy server for tunneling traffic through the implant"
};

MODULE_API MODULE_INFO* WINAPI PRISM_GETINFO(void) { return &g_info; }
MODULE_API void WINAPI PRISM_CLEANUP(PBYTE output) { if (output) HeapFree(GetProcessHeap(), 0, output); }

static BOOL   g_running = FALSE;
static HANDLE g_thread = NULL;
static SOCKET g_listen_sock = INVALID_SOCKET;

// Client-thread tracking so `stop` can join in-flight relays instead of
// orphaning them (and leaking their handles) like the old code did.
#define MAX_CLIENTS 256
static HANDLE g_client_threads[MAX_CLIENTS];
static DWORD  g_client_count = 0;
static CRITICAL_SECTION g_client_lock;
static BOOL g_client_lock_init = FALSE;

static void register_client(HANDLE h) {
    if (!g_client_lock_init) { InitializeCriticalSection(&g_client_lock); g_client_lock_init = TRUE; }
    EnterCriticalSection(&g_client_lock);
    if (g_client_count < MAX_CLIENTS) g_client_threads[g_client_count++] = h;
    else CloseHandle(h);  // table full — let it run detached
    LeaveCriticalSection(&g_client_lock);
}

static void join_clients(void) {
    if (!g_client_lock_init) return;
    EnterCriticalSection(&g_client_lock);
    for (DWORD i = 0; i < g_client_count; i++) {
        if (g_client_threads[i]) {
            WaitForSingleObject(g_client_threads[i], 2000);
            CloseHandle(g_client_threads[i]);
            g_client_threads[i] = NULL;
        }
    }
    g_client_count = 0;
    LeaveCriticalSection(&g_client_lock);
}

static DWORD WINAPI socks5_client(LPVOID param) {
    SOCKET client = (SOCKET)(ULONG_PTR)param;
    BYTE buf[4096];
    int n;

    // SOCKS5 greeting
    n = recv(client, (char*)buf, sizeof(buf), 0);
    if (n < 2 || buf[0] != 0x05) goto done;

    // Reply: no auth required
    BYTE greeting_reply[] = { 0x05, 0x00 };
    send(client, (char*)greeting_reply, 2, 0);

    // Connection request
    n = recv(client, (char*)buf, sizeof(buf), 0);
    if (n < 7 || buf[0] != 0x05 || buf[1] != 0x01) goto done; // only CONNECT

    // Per-atype length validation: the old code only checked n>=7, so a short
    // IPv6/domain packet read garbage ports/hostnames out of the buffer.
    char target_host[256] = { 0 };
    USHORT target_port;
    int addr_end = 0;
    (void)addr_end;

    switch (buf[3]) {
    case 0x01: // IPv4 — needs 10 bytes (4 addr + 2 port + 4 header)
        if (n < 10) goto done;
        wsprintfA(target_host, "%u.%u.%u.%u", buf[4], buf[5], buf[6], buf[7]);
        target_port = (buf[8] << 8) | buf[9];
        addr_end = 10;
        break;
    case 0x03: // Domain — needs 7 + dlen
    {
        int dlen = buf[4];
        if (n < 7 + dlen) goto done;            // bounds-check before memcpy
        if (dlen >= sizeof(target_host)) goto done;
        memcpy(target_host, buf + 5, dlen);
        target_host[dlen] = '\0';
        target_port = (buf[5 + dlen] << 8) | buf[6 + dlen];
        addr_end = 7 + dlen;
        break;
    }
    case 0x04: // IPv6 — needs 22 bytes
    {
        if (n < 22) goto done;
        struct in6_addr addr6;
        memcpy(&addr6, buf + 4, 16);
        inet_ntop(AF_INET6, &addr6, target_host, sizeof(target_host));
        target_port = (buf[20] << 8) | buf[21];
        addr_end = 22;
        break;
    }
    default:
        goto done;
    }

    // Connect to target
    struct addrinfo hints = { 0 }, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[8];
    wsprintfA(port_str, "%u", target_port);

    if (getaddrinfo(target_host, port_str, &hints, &res) != 0) {
        BYTE fail_reply[] = { 0x05, 0x04, 0x00, 0x01, 0,0,0,0, 0,0 };
        send(client, (char*)fail_reply, sizeof(fail_reply), 0);
        goto done;
    }

    SOCKET remote = socket(res->ai_family, SOCK_STREAM, IPPROTO_TCP);
    if (remote == INVALID_SOCKET || connect(remote, res->ai_addr, (int)res->ai_addrlen) != 0) {
        freeaddrinfo(res);
        BYTE fail_reply[] = { 0x05, 0x05, 0x00, 0x01, 0,0,0,0, 0,0 };
        send(client, (char*)fail_reply, sizeof(fail_reply), 0);
        goto done;
    }
    freeaddrinfo(res);

    // Success reply
    BYTE ok_reply[] = { 0x05, 0x00, 0x00, 0x01, 0,0,0,0, 0,0 };
    send(client, (char*)ok_reply, sizeof(ok_reply), 0);

    // Bidirectional relay
    fd_set fds;
    while (g_running) {
        FD_ZERO(&fds);
        FD_SET(client, &fds);
        FD_SET(remote, &fds);

        struct timeval tv = { 1, 0 };
        SOCKET max_fd = (client > remote) ? client : remote;
        int sel = select((int)max_fd + 1, &fds, NULL, NULL, &tv);
        if (sel <= 0) continue;

        if (FD_ISSET(client, &fds)) {
            n = recv(client, (char*)buf, sizeof(buf), 0);
            if (n <= 0) break;
            send(remote, (char*)buf, n, 0);
        }
        if (FD_ISSET(remote, &fds)) {
            n = recv(remote, (char*)buf, sizeof(buf), 0);
            if (n <= 0) break;
            send(client, (char*)buf, n, 0);
        }
    }

    closesocket(remote);
done:
    closesocket(client);
    return 0;
}

static DWORD WINAPI socks5_server(LPVOID param) {
    USHORT port = (USHORT)(ULONG_PTR)param;

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    g_listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_listen_sock == INVALID_SOCKET) return 1;

    struct sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);

    if (bind(g_listen_sock, (struct sockaddr*)&addr, sizeof(addr)) != 0 ||
        listen(g_listen_sock, 10) != 0) {
        closesocket(g_listen_sock);
        return 1;
    }

    while (g_running) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(g_listen_sock, &fds);
        struct timeval tv = { 1, 0 };

        if (select(0, &fds, NULL, NULL, &tv) > 0) {
            SOCKET client = accept(g_listen_sock, NULL, NULL);
            if (client != INVALID_SOCKET) {
                HANDLE h = CreateThread(NULL, 0, socks5_client, (LPVOID)(ULONG_PTR)client, 0, NULL);
                if (h) register_client(h);
                else closesocket(client);
            }
        }
    }

    closesocket(g_listen_sock);
    g_listen_sock = INVALID_SOCKET;
    WSACleanup();
    return 0;
}

// Args: "start [port]" | "stop"
MODULE_API DWORD WINAPI PRISM_ENTRY(PBYTE args, DWORD args_len, PBYTE* output, DWORD* output_len) {
    if (!args || args_len == 0) {
        const char* err = "usage: <start [port]|stop>";
        *output_len = (DWORD)strlen(err);
        *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, err, *output_len);
        return MOD_ERROR;
    }

    char input[64];
    DWORD copy_len = min(args_len, sizeof(input) - 1);
    memcpy(input, args, copy_len);
    input[copy_len] = '\0';

    char *cmd = strtok(input, " ");
    char *port_str = strtok(NULL, " ");

    if (_stricmp(cmd, "start") == 0) {
        if (g_running) {
            const char* msg = "already running";
            *output_len = (DWORD)strlen(msg);
            *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
            memcpy(*output, msg, *output_len);
            return MOD_SUCCESS;
        }

        USHORT port = port_str ? (USHORT)atoi(port_str) : 1080;
        g_running = TRUE;
        g_thread = CreateThread(NULL, 0, socks5_server, (LPVOID)(ULONG_PTR)port, 0, NULL);

        char result[128];
        int len = wsprintfA(result, "SOCKS5 proxy started on 127.0.0.1:%u", port);
        *output_len = len;
        *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, result, *output_len);
        return MOD_SUCCESS;

    } else if (_stricmp(cmd, "stop") == 0) {
        g_running = FALSE;
        if (g_listen_sock != INVALID_SOCKET)
            closesocket(g_listen_sock);
        if (g_thread) {
            WaitForSingleObject(g_thread, 5000);
            CloseHandle(g_thread);
            g_thread = NULL;
        }
        join_clients();   // collect relay threads + their handles
        const char* msg = "SOCKS5 proxy stopped";
        *output_len = (DWORD)strlen(msg);
        *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
        memcpy(*output, msg, *output_len);
        return MOD_SUCCESS;
    }

    const char* err = "unknown command";
    *output_len = (DWORD)strlen(err);
    *output = (PBYTE)HeapAlloc(GetProcessHeap(), 0, *output_len);
    memcpy(*output, err, *output_len);
    return MOD_ERROR;
}
