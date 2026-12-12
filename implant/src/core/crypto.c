#include "../../include/prism.h"

BOOL crypto_rand_bytes(PBYTE buf, DWORD len) {
    return BCRYPT_SUCCESS(BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

BOOL crypto_aes_encrypt(PBYTE key, PBYTE plaintext, DWORD pt_len, PBYTE* ciphertext, DWORD* ct_len) {
    BCRYPT_ALG_HANDLE  hAlg = NULL;
    BCRYPT_KEY_HANDLE  hKey = NULL;
    NTSTATUS status;
    BOOL ret = FALSE;

    BYTE iv[AES_IV_SIZE];
    BYTE tag[AES_TAG_SIZE];
    DWORD total_len = AES_IV_SIZE + pt_len + AES_TAG_SIZE;

    if (!crypto_rand_bytes(iv, AES_IV_SIZE))
        return FALSE;

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(status)) goto cleanup;

    status = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                               (PBYTE)BCRYPT_CHAIN_MODE_GCM,
                               sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (!BCRYPT_SUCCESS(status)) goto cleanup;

    status = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, key, AES_KEY_SIZE, 0);
    if (!BCRYPT_SUCCESS(status)) goto cleanup;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce    = iv;
    authInfo.cbNonce    = AES_IV_SIZE;
    authInfo.pbTag      = tag;
    authInfo.cbTag      = AES_TAG_SIZE;

    PBYTE enc_buf = (PBYTE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total_len);
    if (!enc_buf) goto cleanup;

    DWORD enc_len = 0;
    status = BCryptEncrypt(hKey, plaintext, pt_len, &authInfo,
                           NULL, 0, enc_buf + AES_IV_SIZE, pt_len, &enc_len, 0);
    if (!BCRYPT_SUCCESS(status)) {
        HeapFree(GetProcessHeap(), 0, enc_buf);
        goto cleanup;
    }

    memcpy(enc_buf, iv, AES_IV_SIZE);
    memcpy(enc_buf + AES_IV_SIZE + enc_len, tag, AES_TAG_SIZE);

    *ciphertext = enc_buf;
    *ct_len = AES_IV_SIZE + enc_len + AES_TAG_SIZE;
    ret = TRUE;

cleanup:
    if (hKey) BCryptDestroyKey(hKey);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return ret;
}

BOOL crypto_aes_decrypt(PBYTE key, PBYTE ciphertext, DWORD ct_len, PBYTE* plaintext, DWORD* pt_len) {
    BCRYPT_ALG_HANDLE  hAlg = NULL;
    BCRYPT_KEY_HANDLE  hKey = NULL;
    NTSTATUS status;
    BOOL ret = FALSE;

    if (ct_len < AES_IV_SIZE + AES_TAG_SIZE)
        return FALSE;

    DWORD enc_len = ct_len - AES_IV_SIZE - AES_TAG_SIZE;
    PBYTE iv  = ciphertext;
    PBYTE enc = ciphertext + AES_IV_SIZE;
    PBYTE tag = ciphertext + AES_IV_SIZE + enc_len;

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(status)) goto cleanup;

    status = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                               (PBYTE)BCRYPT_CHAIN_MODE_GCM,
                               sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (!BCRYPT_SUCCESS(status)) goto cleanup;

    status = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, key, AES_KEY_SIZE, 0);
    if (!BCRYPT_SUCCESS(status)) goto cleanup;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = iv;
    authInfo.cbNonce = AES_IV_SIZE;
    authInfo.pbTag   = tag;
    authInfo.cbTag   = AES_TAG_SIZE;

    PBYTE dec_buf = (PBYTE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, enc_len);
    if (!dec_buf) goto cleanup;

    DWORD dec_len = 0;
    status = BCryptDecrypt(hKey, enc, enc_len, &authInfo,
                           NULL, 0, dec_buf, enc_len, &dec_len, 0);
    if (!BCRYPT_SUCCESS(status)) {
        HeapFree(GetProcessHeap(), 0, dec_buf);
        goto cleanup;
    }

    *plaintext = dec_buf;
    *pt_len = dec_len;
    ret = TRUE;

cleanup:
    if (hKey) BCryptDestroyKey(hKey);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return ret;
}
