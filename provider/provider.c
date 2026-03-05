/*
 * HSM OpenSSL 3 Provider (test / reference implementation).
 *
 * Key type: PROV_KEY with HSM handle (uint64_t) and has_public/has_private.
 * Key generation creates a new key via the HSM daemon or uses an existing handle
 * via the "handle" param. Sign and verify are performed by the HSM daemon over TCP/IP.
 */
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/crypto.h>

/* Custom parameter name for exporting/importing the HSM key handle (8-byte octet string). */
#define HSM_PARAM_KEY_HANDLE "handle"

/* Daemon communication constants */
#define DAEMON_PORT 8888
#define DAEMON_HOST "127.0.0.1"
#define PACKET_VERSION 1

/* Operation codes matching daemon */
#define OP_KEYGEN 1
#define OP_SIGN 2
#define OP_VERIFY 3
#define OP_SUCCESS 0
#define OP_ERROR 255

/* Packet structure matching daemon. data must fit:
 * - sign response: 8 + 2420
 * - verify request: 16 + message + 2420 (use 16 + 2420 + 1024 for up to 1KB message)
 */
#define DAEMON_DATA_SIZE (16 + 2420 + 1024)

/* ML-DSA-44 signature size (bytes). Must match daemon/OQS. */
#define HSM_MAX_SIGNATURE_SIZE 2420

/* Packet structure matching daemon; packed so data[] offset is identical on both sides. */
typedef struct __attribute__((packed)) {
    uint8_t version;
    uint8_t code;
    uint8_t handle;
    char data[DAEMON_DATA_SIZE];
} daemon_packet;

typedef struct {
    uint64_t handle;       /* HSM daemon's identifier for this key */
    uint8_t has_private;   /* 1 if key can sign */
    uint8_t has_public;    /* 1 if key can verify */
} PROV_KEY;

/* Context for key generation: holds selection and optional handle until gen() runs. */
typedef struct {
    void *provctx;
    int selection;           /* OSSL_KEYMGMT_SELECT_* from gen_init */
    uint64_t handle_given;   /* if set_handle is 1, use this handle instead of generating */
    int set_handle;
} PROV_GEN_CTX;

typedef struct {
    PROV_KEY *key;          /* Key for this sign/verify operation */

    uint8_t *msg_buf;       /* Accumulated message for digest-sign/verify */
    size_t msg_len;
    size_t msg_cap;

    uint8_t mode;           /* 1 = sign, 0 = verify */
} PROV_SIG_CTX;

//--------------------------------------- Forward declaration----------------------

//Provider Function
static const OSSL_PARAM *prov_gettable_params(void *provctx);

static int prov_get_params(void *provctx, OSSL_PARAM params[]);

static const OSSL_ALGORITHM *query(void *provctx,
                                   int operation_id,
                                   int *no_store);

static void teardown(void *provctx);

// Key management
static void *keymgmt_new(void *provctx);
static void keymgmt_free(void *keydata);
static int keymgmt_has(const void *keydata, int selection);
static int keymgmt_match(const void *keydata1, const void *keydata2, int selection);

static int keymgmt_get_params(void *keydata, OSSL_PARAM params[]);
static const OSSL_PARAM *keymgmt_gettable_params(void *provctx);

static void *keymgmt_gen_init(void *provctx, int selection,
                              const OSSL_PARAM params[]);
static int keymgmt_gen_set_params(void *genctx, const OSSL_PARAM params[]);
static const OSSL_PARAM *keymgmt_gen_settable_params(void *genctx,
                                                     void *provctx);
static void *keymgmt_gen(void *genctx, OSSL_CALLBACK *cb, void *cbarg);
static void keymgmt_gen_cleanup(void *genctx);

// Signature 
static void *sig_newctx(void *provctx, const char *propq);
static void sig_freectx(void *ctx);

static int sig_sign_init(void *ctx, void *provkey,
                         const OSSL_PARAM params[]);
static int sig_sign(void *ctx,
                    unsigned char *sig, size_t *siglen, size_t sigsize,
                    const unsigned char *tbs, size_t tbslen);

static int sig_verify_init(void *ctx, void *provkey,
                           const OSSL_PARAM params[]);
static int sig_verify(void *ctx,
                      const unsigned char *sig, size_t siglen,
                      const unsigned char *tbs, size_t tbslen);

static int sig_digest_sign_init(void *ctx, const char *mdname,
                                void *provkey, const OSSL_PARAM params[]);
static int sig_digest_sign_update(void *ctx,
                                  const unsigned char *data, size_t datalen);
static int sig_digest_sign_final(void *ctx,
                                 unsigned char *sig, size_t *siglen,
                                 size_t sigsize);

static int sig_digest_verify_init(void *ctx, const char *mdname,
                                  void *provkey, const OSSL_PARAM params[]);
static int sig_digest_verify_update(void *ctx,
                                    const unsigned char *data, size_t datalen);
static int sig_digest_verify_final(void *ctx,
                                   const unsigned char *sig, size_t siglen);

static int sig_get_ctx_params(void *ctx, OSSL_PARAM params[]);
static const OSSL_PARAM *sig_gettable_ctx_params(void *ctx,
                                                 void *provctx);

//------------------------------- Dispatch Tables ---------------------------

static const OSSL_DISPATCH provider_dispatch[] = {
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))prov_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))prov_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))query },
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))teardown },
    { 0, NULL }
};

static const OSSL_DISPATCH keymgmt_functions[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))keymgmt_new },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))keymgmt_free },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))keymgmt_has },
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))keymgmt_match },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (void (*)(void))keymgmt_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (void (*)(void))keymgmt_gettable_params },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))keymgmt_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (void (*)(void))keymgmt_gen_set_params },
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (void (*)(void))keymgmt_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))keymgmt_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))keymgmt_gen_cleanup },
    { 0, NULL }
};

static const OSSL_DISPATCH signature_functions[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))sig_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))sig_freectx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (void (*)(void))sig_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN, (void (*)(void))sig_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (void (*)(void))sig_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY, (void (*)(void))sig_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))sig_digest_sign_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (void (*)(void))sig_digest_sign_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (void (*)(void))sig_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))sig_digest_verify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (void (*)(void))sig_digest_verify_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, (void (*)(void))sig_digest_verify_final },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (void (*)(void))sig_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (void (*)(void))sig_gettable_ctx_params },
    { 0, NULL }
};

//------------------------- Provider core (gettable_params, get_params, query, teardown) --------

static const OSSL_PARAM prov_param_types[] = {
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_NAME, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_VERSION, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_BUILDINFO, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_STATUS, OSSL_PARAM_INTEGER, NULL, 0),
    OSSL_PARAM_END
};

/** prov_gettable_params: Return list of provider-level parameter names we support. */
static const OSSL_PARAM *prov_gettable_params(void *provctx)
{
    return prov_param_types;
}

/** prov_get_params: Fill name, version, buildinfo, status when requested. */
static int prov_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "HSM-Provider"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "1.0"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "1.0"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return 0;
    return 1;
}

/*
 * typedef struct ossl_algorithm_st {
    const char *algorithm_names;
    const char *property_definition;
    const OSSL_DISPATCH *implementation;
    const char *algorithm_description;
} OSSL_ALGORITHM;
*/

static const OSSL_ALGORITHM keymgmt_algs[] = {
    { "HSM-Provider", "provider=HSM-Provider", keymgmt_functions, "HSM-Provider key management" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM signature_algs[] = {
    { "HSM-Provider", "provider=HSM-Provider", signature_functions, "HSM-Provider signature" },
    { NULL, NULL, NULL, NULL }
};

/** query: Return algorithm tables for KEYMGMT and SIGNATURE for our provider. */
static const OSSL_ALGORITHM *query(void *provctx, int operation_id, int *no_store)
{
    if (no_store != NULL)
        *no_store = 0;

    switch (operation_id) {
    case OSSL_OP_KEYMGMT:
        return keymgmt_algs;
    case OSSL_OP_SIGNATURE:
        return signature_algs;
    default:
        return NULL;
    }
}

/** teardown: Optional cleanup when provider is unloaded; we have nothing to free. */
static void teardown(void *provctx)
{
    /* Nothing to clean up */
}

//------------------------------- Daemon communication functions -----------------

/* Connect to the HSM daemon */
static int daemon_connect(void)
{
    int sockfd;
    struct sockaddr_in server_addr;

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        fprintf(stderr, "ERROR: Failed to create socket: %s\n", strerror(errno));
        return -1;
    }

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(DAEMON_PORT);
    
    if (inet_pton(AF_INET, DAEMON_HOST, &server_addr.sin_addr) <= 0) {
        fprintf(stderr, "ERROR: Invalid address/Address not supported\n");
        close(sockfd);
        return -1;
    }

    if (connect(sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        fprintf(stderr, "ERROR: Connection to daemon failed: %s\n", strerror(errno));
        close(sockfd);
        return -1;
    }

    return sockfd;
}

/* Send packet to daemon (full buffer; handle short writes). */
static int daemon_send(int sockfd, daemon_packet *pkt)
{
    size_t total = sizeof(daemon_packet);
    const unsigned char *buf = (const unsigned char *)pkt;
    while (total > 0) {
        ssize_t sent = send(sockfd, buf, total, 0);
        if (sent <= 0) {
            fprintf(stderr, "ERROR: Failed to send packet: %s\n", strerror(errno));
            return -1;
        }
        total -= (size_t)sent;
        buf += (size_t)sent;
    }
    return 0;
}

/* Receive packet from daemon (full buffer; handle short reads). */
static int daemon_recv(int sockfd, daemon_packet *pkt)
{
    size_t total = sizeof(daemon_packet);
    unsigned char *buf = (unsigned char *)pkt;
    while (total > 0) {
        ssize_t received = recv(sockfd, buf, total, 0);
        if (received == 0) {
            fprintf(stderr, "ERROR: Daemon disconnected\n");
            return -1;
        }
        if (received < 0) {
            fprintf(stderr, "ERROR: Failed to receive packet: %s\n", strerror(errno));
            return -1;
        }
        total -= (size_t)received;
        buf += (size_t)received;
    }
    return 0;
}

/* Verbose debug: hex dump at most max bytes of buf */
static void log_hex(const char *prefix, const unsigned char *buf, size_t len, size_t max)
{
    size_t n = len < max ? len : max;
    fprintf(stderr, "%s", prefix);
    for (size_t i = 0; i < n; i++)
        fprintf(stderr, "%02x", buf[i]);
    if (len > max)
        fprintf(stderr, "...");
    fprintf(stderr, " (%zu bytes)\n", len);
}

/* Request key generation from daemon */
static int daemon_keygen(uint64_t *handle_out)
{
    int sockfd = daemon_connect();
    if (sockfd < 0)
        return -1;

    daemon_packet req, resp;
    memset(&req, 0, sizeof(daemon_packet));
    req.version = PACKET_VERSION;
    req.code = OP_KEYGEN;
    req.handle = 0;

    int result = -1;
    if (daemon_send(sockfd, &req) == 0 && daemon_recv(sockfd, &resp) == 0) {
        if (resp.version == PACKET_VERSION && resp.code == OP_KEYGEN) {
            if (resp.handle == OP_SUCCESS) {
                *handle_out = (uint64_t)resp.data[0];
                result = 0;
                fprintf(stderr, "[HSM] keygen -> handle=%" PRIu64 " (resp.data[0]=%u)\n",
                        *handle_out, (unsigned)resp.data[0]);
            } else {
                fprintf(stderr, "ERROR: Daemon keygen failed\n");
            }
        } else {
            fprintf(stderr, "ERROR: Invalid response from daemon\n");
        }
    }

    close(sockfd);
    return result;
}

/* Request signature from daemon */
static int daemon_sign(uint8_t handle, const unsigned char *message, size_t message_len,
                       unsigned char *signature, size_t *signature_len, size_t sigsize)
{
    int sockfd = daemon_connect();
    if (sockfd < 0)
        return 0;

    daemon_packet req, resp;
    memset(&req, 0, sizeof(daemon_packet));
    req.version = PACKET_VERSION;
    req.code = OP_SIGN;
    req.handle = (uint8_t)handle;

    // Pack message length and message into data field
    if (message_len + sizeof(size_t) > sizeof(req.data)) {
        fprintf(stderr, "ERROR: Message too large for packet\n");
        close(sockfd);
        return 0;
    }

    memcpy(req.data, &message_len, sizeof(size_t));
    memcpy(req.data + sizeof(size_t), message, message_len);

    fprintf(stderr, "[HSM] sign: handle=%u message_len=%zu ", (unsigned)handle, message_len);
    log_hex("message_hex=", message, message_len, 32);

    int result = 0;
    if (daemon_send(sockfd, &req) == 0 && daemon_recv(sockfd, &resp) == 0) {
        if (resp.version == PACKET_VERSION && resp.code == OP_SIGN) {
            if (resp.handle == OP_SUCCESS) {
                // Extract signature length and signature from response
                size_t sig_len;
                memcpy(&sig_len, resp.data, sizeof(size_t));
                
                if (sig_len <= sigsize) {
                    memcpy(signature, resp.data + sizeof(size_t), sig_len);
                    *signature_len = sig_len;
                    result = 1;
                    fprintf(stderr, "[HSM] sign -> success sig_len=%zu\n", (size_t)sig_len);
                } else {
                    fprintf(stderr, "ERROR: Signature buffer too small (sigsize=%zu, sig_len=%zu)\n",
                            (size_t)sigsize, sig_len);
                }
            } else {
                fprintf(stderr, "ERROR: Daemon sign failed\n");
            }
        } else {
            fprintf(stderr, "ERROR: Invalid response from daemon\n");
        }
    }

    close(sockfd);
    return result;
}

/* Request verification from daemon */
static int daemon_verify(uint8_t handle, const unsigned char *message, size_t message_len,
                         const unsigned char *signature, size_t signature_len)
{
    int sockfd = daemon_connect();
    if (sockfd < 0)
        return 0;

    daemon_packet req, resp;
    memset(&req, 0, sizeof(daemon_packet));
    req.version = PACKET_VERSION;
    req.code = OP_VERIFY;
    req.handle = (uint8_t)handle;

    // Pack message length, signature length, message, and signature (uint32_t lengths for wire compatibility)
    const size_t len_prefix = 2 * sizeof(uint32_t);
    if (len_prefix + message_len + signature_len > sizeof(req.data)) {
        fprintf(stderr, "ERROR: Message or signature too large for packet\n");
        close(sockfd);
        return 0;
    }
    uint32_t msg_len_u32 = (uint32_t)message_len;
    uint32_t sig_len_u32 = (uint32_t)signature_len;
    size_t offset = 0;
    memcpy(req.data + offset, &msg_len_u32, sizeof(uint32_t));
    offset += sizeof(uint32_t);
    memcpy(req.data + offset, &sig_len_u32, sizeof(uint32_t));
    offset += sizeof(uint32_t);
    memcpy(req.data + offset, message, message_len);
    offset += message_len;
    memcpy(req.data + offset, signature, signature_len);

    fprintf(stderr, "[HSM] verify: handle=%u message_len=%zu sig_len=%zu ",
            (unsigned)handle, message_len, signature_len);
    log_hex("message_hex=", message, message_len, 32);
    fprintf(stderr, "[HSM] verify: sig_first4=");
    if (signature_len >= 4)
        fprintf(stderr, "%02x%02x%02x%02x\n", signature[0], signature[1], signature[2], signature[3]);
    else
        log_hex("", signature, signature_len, 4);

    int result = 0;
    if (daemon_send(sockfd, &req) == 0 && daemon_recv(sockfd, &resp) == 0) {
        if (resp.version != PACKET_VERSION || resp.code != OP_VERIFY) {
            fprintf(stderr, "[HSM verify] invalid response: version=%u code=%u (expected %u %u)\n",
                    (unsigned)resp.version, (unsigned)resp.code, (unsigned)PACKET_VERSION, (unsigned)OP_VERIFY);
        } else if (resp.handle != OP_SUCCESS) {
            fprintf(stderr, "[HSM verify] daemon error: resp.handle=%u (OP_SUCCESS=0)\n", (unsigned)resp.handle);
        } else {
            result = (resp.data[0] == 1) ? 1 : 0;
            fprintf(stderr, "[HSM] verify response: resp.handle=%u resp.data[0]=%u => %s\n",
                    (unsigned)resp.handle, (unsigned)resp.data[0], result ? "OK" : "INVALID");
            if (result == 0)
                fprintf(stderr, "[HSM verify] signature invalid: resp.data[0]=%u (expected 1 for success)\n",
                        (unsigned)resp.data[0]);
        }
    } else {
        fprintf(stderr, "[HSM verify] send/recv failed or connection error\n");
    }

    close(sockfd);
    return result;
}

//------------------------------- Key management implementation -----------------

/** keymgmt_new: Create a new, empty key object. Allocate PROV_KEY; callers fill via import/gen. */
static void *keymgmt_new(void *provctx)
{
    (void)provctx;
    return OPENSSL_zalloc(sizeof(PROV_KEY));
}

/** keymgmt_free: Destroy key object and free memory. */
static void keymgmt_free(void *keydata)
{
    OPENSSL_free(keydata);
}

/** keymgmt_has: Return 1 if key has all requested components (public/private), 0 otherwise. */
static int keymgmt_has(const void *keydata, int selection)
{
    const PROV_KEY *key = keydata;

    if (key == NULL)
        return 0;

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && !key->has_private)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && !key->has_public)
        return 0;

    return 1;
}

//Cmp 2 key obj
static int keymgmt_match(const void *keydata1, const void *keydata2, int selection)
{
    const PROV_KEY *key1 = keydata1;
    const PROV_KEY *key2 = keydata2;

    if (key1 == NULL || key2 == NULL)
        return 0;

    return key1->handle == key2->handle;
}

static const OSSL_PARAM keymgmt_gettable_params_list[] = {
    OSSL_PARAM_DEFN(HSM_PARAM_KEY_HANDLE, OSSL_PARAM_OCTET_STRING, NULL, 0),
    OSSL_PARAM_END
};

/** keymgmt_gettable_params: Declare which parameters are supported for get. */
static const OSSL_PARAM *keymgmt_gettable_params(void *provctx)
{
    (void)provctx;
    return keymgmt_gettable_params_list;
}

//Export key data from your internal key object into OpenSSL’s OSSL_PARAM format.
static int keymgmt_get_params(void *keydata, OSSL_PARAM params[])
{
    PROV_KEY *key = keydata;
    OSSL_PARAM *p;

    if (key == NULL || params == NULL)
        return 0;

    p = OSSL_PARAM_locate(params, HSM_PARAM_KEY_HANDLE);
    if (p != NULL) {
        if (p->data_type != OSSL_PARAM_OCTET_STRING)
            return 0;
        p->return_size = sizeof(uint64_t);
        if (p->data != NULL && p->data_size >= sizeof(uint64_t)) {
            memcpy(p->data, &key->handle, sizeof(uint64_t));
        }
    }

    return 1;
}

/** keymgmt_gen_init: Start key generation. Store provctx and selection; optionally handle from params. */
static void *keymgmt_gen_init(void *provctx, int selection, const OSSL_PARAM params[])
{
    PROV_GEN_CTX *gctx = OPENSSL_zalloc(sizeof(PROV_GEN_CTX));
    if (gctx == NULL)
        return NULL;

    gctx->provctx = provctx;
    gctx->selection = selection;

    if (params != NULL)
        keymgmt_gen_set_params(gctx, params);

    return gctx;
}

/** keymgmt_gen_set_params: Accept optional "handle" (8-byte octet string) to use existing HSM key. */
static int keymgmt_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    PROV_GEN_CTX *gctx = genctx;
    const OSSL_PARAM *p;

    if (gctx == NULL || params == NULL)
        return 1;

    p = OSSL_PARAM_locate(params, HSM_PARAM_KEY_HANDLE);
    if (p != NULL && p->data_type == OSSL_PARAM_OCTET_STRING
        && p->data != NULL && p->data_size >= sizeof(uint64_t)) {
        memcpy(&gctx->handle_given, p->data, sizeof(uint64_t));
        gctx->set_handle = 1;
    }

    return 1;
}

static const OSSL_PARAM keymgmt_gen_settable_params_list[] = {
    OSSL_PARAM_DEFN(HSM_PARAM_KEY_HANDLE, OSSL_PARAM_OCTET_STRING, NULL, 0),
    OSSL_PARAM_END
};

/** keymgmt_gen_settable_params: Declare settable params for generation. */
static const OSSL_PARAM *keymgmt_gen_settable_params(void *genctx, void *provctx)
{
    (void)genctx;
    (void)provctx;
    return keymgmt_gen_settable_params_list;
}

/** keymgmt_gen: Create PROV_KEY with handle from set_params or by calling daemon; set has_public/has_private from selection. */
static void *keymgmt_gen(void *genctx, OSSL_CALLBACK *cb, void *cbarg)
{
    PROV_GEN_CTX *gctx = genctx;
    PROV_KEY *key;

    (void)cb;
    (void)cbarg;

    if (gctx == NULL)
        return NULL;

    key = OPENSSL_zalloc(sizeof(PROV_KEY));
    if (key == NULL)
        return NULL;

    if (gctx->set_handle) {
        // Use existing handle provided via set_params
        key->handle = gctx->handle_given;
    } else {
        // Generate new key via daemon
        uint64_t new_handle;
        if (daemon_keygen(&new_handle) != 0) {
            OPENSSL_free(key);
            return NULL;
        }
        key->handle = new_handle;
    }

    if (gctx->selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
        key->has_public = 1;
    if (gctx->selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
        key->has_private = 1;

    return key;
}

/** keymgmt_gen_cleanup: Free generation context. */
static void keymgmt_gen_cleanup(void *genctx)
{
    OPENSSL_free(genctx);
}

//------------------------------- Signature implementation ----------------------

/** sig_newctx: Allocate and return a new signature context (PROV_SIG_CTX). */
static void *sig_newctx(void *provctx, const char *propq)
{
    (void)provctx;
    (void)propq;
    return OPENSSL_zalloc(sizeof(PROV_SIG_CTX));
}

/** sig_freectx: Free message buffer and context. */
static void sig_freectx(void *ctx)
{
    PROV_SIG_CTX *sctx = (PROV_SIG_CTX *)ctx;
    if (sctx != NULL) {
        OPENSSL_free(sctx->msg_buf);
        OPENSSL_free(sctx);
    }
}

/** sig_sign_init: Store key and set mode to sign; key must have private component. */
static int sig_sign_init(void *vctx,
                         void *provkey,
                         const OSSL_PARAM params[])
{
    PROV_SIG_CTX *sctx = vctx;
    PROV_KEY *key = provkey;

    (void)params;

    if (sctx == NULL || key == NULL)
        return 0;
    if (!key->has_private)
        return 0;

    sctx->key = key;
    sctx->mode = 1;  /* sign */

    return 1;
}

/* Sign using HSM daemon via TCP/IP. */
static int sig_sign(void *ctx, unsigned char *sig, size_t *siglen, size_t sigsize,
                    const unsigned char *tbs, size_t tbslen)
{
    PROV_SIG_CTX *sctx = ctx;

    if (sctx == NULL || siglen == NULL || (tbs == NULL && tbslen > 0))
        return 0;
    if (sctx->key == NULL || !sctx->key->has_private)
        return 0;

    /* Size query: when sig is NULL, only return required buffer size (no daemon call). */
    if (sig == NULL) {
        *siglen = HSM_MAX_SIGNATURE_SIZE;
        fprintf(stderr, "[HSM] sign: size-query only (sig=NULL) -> return max size %u\n",
                (unsigned)HSM_MAX_SIGNATURE_SIZE);
        return 1;
    }

    /* If caller passed sigsize=0, treat buffer as having at least max size (EVP may pass 0 on first call). */
    size_t buf_size = (sigsize > 0) ? sigsize : HSM_MAX_SIGNATURE_SIZE;
    if (buf_size < HSM_MAX_SIGNATURE_SIZE) {
        *siglen = HSM_MAX_SIGNATURE_SIZE;
        fprintf(stderr, "[HSM] sign: buffer too small (sigsize=%zu) -> return required %u\n",
                (size_t)sigsize, (unsigned)HSM_MAX_SIGNATURE_SIZE);
        return 1;
    }

    /* Call daemon to sign */
    fprintf(stderr, "[HSM] sign: calling daemon handle=%u buf_size=%zu\n",
            (unsigned)sctx->key->handle, (size_t)buf_size);
    if (!daemon_sign(sctx->key->handle, tbs, tbslen, sig, siglen, buf_size)) {
        return 0;
    }

    return 1;
}

/** sig_verify_init: Store key and set mode to verify; key must have public component. */
static int sig_verify_init(void *vctx, void *provkey, const OSSL_PARAM params[])
{
    PROV_SIG_CTX *sctx = vctx;
    PROV_KEY *key = provkey;

    (void)params;

    if (sctx == NULL || key == NULL)
        return 0;
    if (!key->has_public)
        return 0;

    sctx->key = key;
    sctx->mode = 0;  /* verify */

    return 1;
}

/* Verify signature using HSM daemon via TCP/IP. */
static int sig_verify(void *ctx, const unsigned char *sig, size_t siglen,
                      const unsigned char *tbs, size_t tbslen)
{
    PROV_SIG_CTX *sctx = ctx;

    if (sctx == NULL || sig == NULL || tbs == NULL)
        return 0;
    if (sctx->key == NULL || !sctx->key->has_public)
        return 0;
    if (siglen == 0)
        return (tbslen == 0) ? 1 : 0;

    // Call daemon to verify the signature
    return daemon_verify(sctx->key->handle, tbs, tbslen, sig, siglen);
}

/** Ensure sctx->msg_buf has at least msg_len + need bytes; grow if necessary. */
static int sig_ensure_msg_cap(PROV_SIG_CTX *sctx, size_t need)
{
    size_t new_cap;
    uint8_t *new_buf;

    if (sctx->msg_len + need <= sctx->msg_cap)
        return 1;

    new_cap = sctx->msg_cap ? sctx->msg_cap * 2 : 4096;
    while (new_cap < sctx->msg_len + need)
        new_cap *= 2;

    new_buf = OPENSSL_realloc(sctx->msg_buf, new_cap);
    if (new_buf == NULL)
        return 0;

    sctx->msg_buf = new_buf;
    sctx->msg_cap = new_cap;
    return 1;
}

/** sig_digest_sign_init: Clear accumulated message and delegate to sign_init (key + mode). */
static int sig_digest_sign_init(void *vctx, const char *mdname, void *provkey,
                               const OSSL_PARAM params[])
{
    PROV_SIG_CTX *sctx = vctx;

    (void)mdname;

    if (sctx != NULL)
        sctx->msg_len = 0;

    return sig_sign_init(vctx, provkey, params);
}

/** sig_digest_sign_update: Append data to the message to be signed (for digest-then-sign). */
static int sig_digest_sign_update(void *ctx, const unsigned char *data, size_t datalen)
{
    PROV_SIG_CTX *sctx = ctx;

    if (sctx == NULL || (datalen > 0 && data == NULL))
        return 0;
    if (sctx->key == NULL || sctx->mode != 1)
        return 0;
    if (datalen == 0)
        return 1;
    if (!sig_ensure_msg_cap(sctx, datalen))
        return 0;

    memcpy(sctx->msg_buf + sctx->msg_len, data, datalen);
    sctx->msg_len += datalen;

    return 1;
}

/** sig_digest_sign_final: Sign the accumulated message (msg_buf/msg_len) and write signature. */
static int sig_digest_sign_final(void *ctx, unsigned char *sig, size_t *siglen,
                                 size_t sigsize)
{
    PROV_SIG_CTX *sctx = ctx;

    if (sctx == NULL || sig == NULL || siglen == NULL)
        return 0;

    return sig_sign(ctx, sig, siglen, sigsize, sctx->msg_buf, sctx->msg_len);
}

/** sig_digest_verify_init: Clear accumulated message and delegate to verify_init. */
static int sig_digest_verify_init(void *vctx, const char *mdname, void *provkey,
                                  const OSSL_PARAM params[])
{
    PROV_SIG_CTX *sctx = vctx;

    (void)mdname;

    if (sctx != NULL)
        sctx->msg_len = 0;

    return sig_verify_init(vctx, provkey, params);
}

/** sig_digest_verify_update: Append data to the message to be verified. */
static int sig_digest_verify_update(void *ctx, const unsigned char *data, size_t datalen)
{
    PROV_SIG_CTX *sctx = ctx;

    if (sctx == NULL || (datalen > 0 && data == NULL))
        return 0;
    if (sctx->key == NULL || sctx->mode != 0)
        return 0;
    if (datalen == 0)
        return 1;
    if (!sig_ensure_msg_cap(sctx, datalen))
        return 0;

    memcpy(sctx->msg_buf + sctx->msg_len, data, datalen);
    sctx->msg_len += datalen;

    return 1;
}

/** sig_digest_verify_final: Verify the signature against the accumulated message. */
static int sig_digest_verify_final(void *ctx, const unsigned char *sig, size_t siglen)
{
    PROV_SIG_CTX *sctx = ctx;

    if (sctx == NULL || sig == NULL)
        return 0;

    return sig_verify(ctx, sig, siglen, sctx->msg_buf, sctx->msg_len);
}

/** sig_gettable_ctx_params: Declare which context parameters we support. */
static const OSSL_PARAM sig_gettable_ctx_params_list[] = {
    OSSL_PARAM_size_t("max-signature-size", NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *sig_gettable_ctx_params(void *ctx, void *provctx)
{
    (void)ctx;
    (void)provctx;
    return sig_gettable_ctx_params_list;
}

/** sig_get_ctx_params: Fill requested context params (e.g. max signature size for buffer allocation). */
static int sig_get_ctx_params(void *ctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, "max-signature-size");
    if (p != NULL && !OSSL_PARAM_set_size_t(p, HSM_MAX_SIGNATURE_SIZE))
        return 0;
    return 1;
}

//------------------------------- Provider Init -----------------------------

/** OSSL_provider_init: Entry point; set provctx and dispatch table, return 1 on success. */
int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out,
                       void **provctx)
{
    *provctx = (void *)handle;
    *out = provider_dispatch;

    printf("HSM-Provider initialized\n");
    return 1;
}

