/*
 * Minimal HSM provider test: keygen -> sign -> verify only.
 * All logging goes to stdout (no stderr). Very verbose for debugging.
 *
 * Usage: ./keygen_sign_verify [path-to-hsm-provider.so]
 * Prerequisite: HSM daemon running, provider built.
 */

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

#include <openssl/evp.h>
#include <openssl/core.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/crypto.h>

#define HSM_ALG_NAME    "HSM-Provider"
#define HSM_PROPS       "provider=HSM-Provider"
#define HSM_PARAM_HANDLE "handle"

static OSSL_LIB_CTX *libctx = NULL;
static OSSL_PROVIDER *hsm_prov = NULL;

static void plog(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

static void hexdump(const char *label, const unsigned char *buf, size_t len, size_t max_show)
{
    size_t n = len;
    if (max_show > 0 && n > max_show)
        n = max_show;
    printf("[%s] %zu bytes (showing %zu): ", label, len, n);
    for (size_t i = 0; i < n; i++)
        printf("%02x", buf[i]);
    if (len > max_show && max_show > 0)
        printf("...");
    printf("\n");
    fflush(stdout);
}

static int load_provider(const char *provider_path)
{
    plog("Loading provider: %s", provider_path);
    libctx = OSSL_LIB_CTX_new();
    if (libctx == NULL) {
        plog("ERROR: OSSL_LIB_CTX_new failed");
        return -1;
    }
    plog("  OSSL_LIB_CTX_new OK");

    hsm_prov = OSSL_PROVIDER_load(libctx, provider_path);
    if (hsm_prov == NULL) {
        plog("ERROR: OSSL_PROVIDER_load failed");
        OSSL_LIB_CTX_free(libctx);
        libctx = NULL;
        return -1;
    }
    plog("  OSSL_PROVIDER_load OK");
    return 0;
}

static void unload_provider(void)
{
    if (hsm_prov) {
        OSSL_PROVIDER_unload(hsm_prov);
        hsm_prov = NULL;
        plog("Provider unloaded");
    }
    if (libctx) {
        OSSL_LIB_CTX_free(libctx);
        libctx = NULL;
    }
}

static int get_handle(EVP_PKEY *pkey, uint64_t *handle_out)
{
    unsigned char buf[8];
    OSSL_PARAM params[2];

    if (pkey == NULL || handle_out == NULL)
        return -1;
    params[0] = OSSL_PARAM_construct_octet_string(HSM_PARAM_HANDLE, buf, sizeof(buf));
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_get_params(pkey, params) != 1)
        return -1;
    memcpy(handle_out, buf, sizeof(uint64_t));
    return 0;
}

static EVP_PKEY *keygen_new(void)
{
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;

    plog("--- KEYGEN ---");
    plog("  EVP_PKEY_CTX_new_from_name(libctx, \"%s\", \"%s\")", HSM_ALG_NAME, HSM_PROPS);
    ctx = EVP_PKEY_CTX_new_from_name(libctx, HSM_ALG_NAME, HSM_PROPS);
    if (ctx == NULL) {
        plog("  ERROR: EVP_PKEY_CTX_new_from_name failed");
        return NULL;
    }
    plog("  EVP_PKEY_CTX_new_from_name OK");

    plog("  EVP_PKEY_keygen_init(ctx)");
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        plog("  ERROR: EVP_PKEY_keygen_init failed");
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    plog("  EVP_PKEY_keygen_init OK");

    plog("  EVP_PKEY_keygen(ctx, &pkey)");
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        plog("  ERROR: EVP_PKEY_keygen failed");
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    plog("  EVP_PKEY_keygen OK");

    EVP_PKEY_CTX_free(ctx);

    if (pkey) {
        uint64_t h = 0;
        if (get_handle(pkey, &h) == 0)
            plog("  Key handle from EVP_PKEY_get_params: %lu", (unsigned long)h);
    }
    plog("--- KEYGEN done ---");
    return pkey;
}

static int sign_message(EVP_PKEY *pkey, const unsigned char *msg, size_t msg_len,
                       unsigned char *sig, size_t *sig_len, size_t sig_cap)
{
    EVP_MD_CTX *md_ctx = NULL;
    int ok = 0;
    uint64_t h = 0;

    plog("--- SIGN ---");
    if (pkey && get_handle(pkey, &h) == 0)
        plog("  Key handle: %lu", (unsigned long)h);
    plog("  Message length: %zu", msg_len);
    hexdump("  Message (hex)", msg, msg_len, 64);
    plog("  Signature buffer capacity: %zu", sig_cap);

    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL) {
        plog("  ERROR: EVP_MD_CTX_new failed");
        return 0;
    }

    plog("  EVP_DigestSignInit(md_ctx, NULL, NULL, NULL, pkey)");
    if (EVP_DigestSignInit(md_ctx, NULL, NULL, NULL, pkey) != 1) {
        plog("  ERROR: EVP_DigestSignInit failed");
        goto out;
    }
    plog("  EVP_DigestSignInit OK");

    plog("  EVP_DigestSign(md_ctx, sig, sig_len, msg, msg_len) [sig_len before: %zu]", *sig_len);
    if (EVP_DigestSign(md_ctx, sig, sig_len, msg, msg_len) != 1) {
        plog("  ERROR: EVP_DigestSign failed");
        goto out;
    }
    plog("  EVP_DigestSign OK, sig_len after: %zu", *sig_len);

    if (*sig_len > sig_cap) {
        plog("  ERROR: signature length %zu > capacity %zu", *sig_len, sig_cap);
        goto out;
    }
    ok = 1;
    hexdump("  Signature (first bytes)", sig, *sig_len, 32);
out:
    EVP_MD_CTX_free(md_ctx);
    plog("--- SIGN done (ok=%d) ---", ok);
    return ok;
}

static int verify_signature(EVP_PKEY *pkey, const unsigned char *msg, size_t msg_len,
                           const unsigned char *sig, size_t sig_len)
{
    EVP_MD_CTX *md_ctx = NULL;
    int ok = 0;
    uint64_t h = 0;

    plog("--- VERIFY ---");
    if (pkey && get_handle(pkey, &h) == 0)
        plog("  Key handle: %lu", (unsigned long)h);
    plog("  Message length: %zu", msg_len);
    hexdump("  Message (hex)", msg, msg_len, 64);
    plog("  Signature length: %zu", sig_len);
    hexdump("  Signature (first bytes)", sig, sig_len, 32);

    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL) {
        plog("  ERROR: EVP_MD_CTX_new failed");
        return -1;
    }

    plog("  EVP_DigestVerifyInit(md_ctx, NULL, NULL, NULL, pkey)");
    if (EVP_DigestVerifyInit(md_ctx, NULL, NULL, NULL, pkey) != 1) {
        plog("  ERROR: EVP_DigestVerifyInit failed");
        goto out;
    }
    plog("  EVP_DigestVerifyInit OK");

    plog("  EVP_DigestVerify(md_ctx, sig, sig_len, msg, msg_len)");
    ok = EVP_DigestVerify(md_ctx, sig, sig_len, msg, msg_len);
    plog("  EVP_DigestVerify returned: %d (1=success, 0=invalid, -1=error)", ok);
out:
    EVP_MD_CTX_free(md_ctx);
    plog("--- VERIFY done ---");
    return ok;
}

int main(int argc, char **argv)
{
    const char *provider_path;
    char default_path[1024];
    EVP_PKEY *pkey = NULL;
    const unsigned char msg[] = "Hello, HSM provider!";
    size_t msg_len = sizeof(msg) - 1;
    unsigned char sig[2500];
    size_t sig_len = 0;
    int verify_ret;

    if (argc >= 2) {
        provider_path = argv[1];
    } else {
        snprintf(default_path, sizeof(default_path), "%s/lib/hsm-provider.so",
                 getenv("HSM_PROVIDER_DIR") ? : "..");
        provider_path = default_path;
    }

    printf("=== keygen_sign_verify (provider: %s) ===\n", provider_path);
    fflush(stdout);

    if (load_provider(provider_path) != 0) {
        plog("Failed to load provider. Exiting.");
        return 1;
    }

    plog("");

    pkey = keygen_new();
    if (pkey == NULL) {
        plog("KEYGEN failed. Exiting.");
        unload_provider();
        return 1;
    }

    plog("");

    if (!sign_message(pkey, msg, msg_len, sig, &sig_len, sizeof(sig))) {
        plog("SIGN failed. Exiting.");
        EVP_PKEY_free(pkey);
        unload_provider();
        return 1;
    }

    plog("");

    verify_ret = verify_signature(pkey, msg, msg_len, sig, sig_len);
    if (verify_ret != 1) {
        plog("VERIFY failed: got %d (expected 1). Exiting.", verify_ret);
        EVP_PKEY_free(pkey);
        unload_provider();
        return 1;
    }

    plog("");
    plog("=== SUCCESS: keygen -> sign -> verify OK ===");

    EVP_PKEY_free(pkey);
    unload_provider();
    return 0;
}
