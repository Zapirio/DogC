// The few mbedTLS calls of nas_link_proto.h, done with the system's OpenSSL
// libcrypto (real X25519, AES-128-GCM, SHA-256, HMAC). The OpenSSL headers are
// not installed here, so the needed functions are declared by hand.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

extern "C" {
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef struct engine_st ENGINE;
typedef struct evp_cipher_st EVP_CIPHER;
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct evp_md_st EVP_MD;
EVP_PKEY* EVP_PKEY_new_raw_private_key(int type, ENGINE* e, const unsigned char* k, size_t len);
EVP_PKEY* EVP_PKEY_new_raw_public_key(int type, ENGINE* e, const unsigned char* k, size_t len);
int EVP_PKEY_get_raw_public_key(const EVP_PKEY* p, unsigned char* out, size_t* len);
void EVP_PKEY_free(EVP_PKEY* p);
EVP_PKEY_CTX* EVP_PKEY_CTX_new(EVP_PKEY* p, ENGINE* e);
void EVP_PKEY_CTX_free(EVP_PKEY_CTX* c);
int EVP_PKEY_derive_init(EVP_PKEY_CTX* c);
int EVP_PKEY_derive_set_peer(EVP_PKEY_CTX* c, EVP_PKEY* peer);
int EVP_PKEY_derive(EVP_PKEY_CTX* c, unsigned char* out, size_t* len);
unsigned char* SHA256(const unsigned char* d, size_t n, unsigned char* md);
const EVP_MD* EVP_sha256(void);
unsigned char* HMAC(const EVP_MD* md, const void* key, int klen, const unsigned char* d, size_t n, unsigned char* out, unsigned int* olen);
EVP_CIPHER_CTX* EVP_CIPHER_CTX_new(void);
void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX* c);
const EVP_CIPHER* EVP_aes_128_gcm(void);
int EVP_EncryptInit_ex(EVP_CIPHER_CTX* c, const EVP_CIPHER* t, ENGINE* e, const unsigned char* key, const unsigned char* iv);
int EVP_EncryptUpdate(EVP_CIPHER_CTX* c, unsigned char* out, int* outl, const unsigned char* in, int inl);
int EVP_EncryptFinal_ex(EVP_CIPHER_CTX* c, unsigned char* out, int* outl);
int EVP_DecryptInit_ex(EVP_CIPHER_CTX* c, const EVP_CIPHER* t, ENGINE* e, const unsigned char* key, const unsigned char* iv);
int EVP_DecryptUpdate(EVP_CIPHER_CTX* c, unsigned char* out, int* outl, const unsigned char* in, int inl);
int EVP_DecryptFinal_ex(EVP_CIPHER_CTX* c, unsigned char* out, int* outl);
int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX* c, int type, int arg, void* ptr);
}
static const int SIM_NID_X25519 = 1034;
static const int SIM_GCM_SET_IVLEN = 0x9, SIM_GCM_GET_TAG = 0x10, SIM_GCM_SET_TAG = 0x11;

// ---------- SHA-256 / HMAC ----------
typedef enum { MBEDTLS_MD_SHA256 = 6 } mbedtls_md_type_t;
typedef struct { int t; } mbedtls_md_info_t;
inline const mbedtls_md_info_t* mbedtls_md_info_from_type(mbedtls_md_type_t) { static mbedtls_md_info_t i{6}; return &i; }
inline int mbedtls_md_hmac(const mbedtls_md_info_t*, const unsigned char* key, size_t klen, const unsigned char* in, size_t n, unsigned char* out) {
    unsigned int ol = 0;
    return HMAC(EVP_sha256(), key, (int)klen, in, n, out, &ol) ? 0 : -1;
}
inline int mbedtls_sha256(const unsigned char* in, size_t n, unsigned char out[32], int) { return SHA256(in, n, out) ? 0 : -1; }

// ---------- AES-128-GCM ----------
#define MBEDTLS_GCM_ENCRYPT 1
#define MBEDTLS_GCM_DECRYPT 0
typedef enum { MBEDTLS_CIPHER_ID_AES = 2 } mbedtls_cipher_id_t;
typedef struct { unsigned char key[16]; } mbedtls_gcm_context;
inline void mbedtls_gcm_init(mbedtls_gcm_context* c) { memset(c, 0, sizeof *c); }
inline void mbedtls_gcm_free(mbedtls_gcm_context* c) { memset(c, 0, sizeof *c); }
inline int mbedtls_gcm_setkey(mbedtls_gcm_context* c, mbedtls_cipher_id_t, const unsigned char* k, unsigned bits) {
    if (bits != 128) return -1;
    memcpy(c->key, k, 16);
    return 0;
}
inline int mbedtls_gcm_crypt_and_tag(mbedtls_gcm_context* g, int mode, size_t n, const unsigned char* iv, size_t ivl,
                                     const unsigned char* aad, size_t al, const unsigned char* in, unsigned char* out,
                                     size_t tl, unsigned char* tag) {
    if (mode != MBEDTLS_GCM_ENCRYPT) return -1;
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    int l = 0, ok = EVP_EncryptInit_ex(c, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) &&
                    EVP_CIPHER_CTX_ctrl(c, SIM_GCM_SET_IVLEN, (int)ivl, nullptr) &&
                    EVP_EncryptInit_ex(c, nullptr, nullptr, g->key, iv) &&
                    EVP_EncryptUpdate(c, nullptr, &l, aad, (int)al) &&
                    (n == 0 || EVP_EncryptUpdate(c, out, &l, in, (int)n)) &&
                    EVP_EncryptFinal_ex(c, out + n, &l) &&
                    EVP_CIPHER_CTX_ctrl(c, SIM_GCM_GET_TAG, (int)tl, tag);
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}
inline int mbedtls_gcm_auth_decrypt(mbedtls_gcm_context* g, size_t n, const unsigned char* iv, size_t ivl,
                                    const unsigned char* aad, size_t al, const unsigned char* tag, size_t tl,
                                    const unsigned char* in, unsigned char* out) {
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    int l = 0, ok = EVP_DecryptInit_ex(c, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) &&
                    EVP_CIPHER_CTX_ctrl(c, SIM_GCM_SET_IVLEN, (int)ivl, nullptr) &&
                    EVP_DecryptInit_ex(c, nullptr, nullptr, g->key, iv) &&
                    EVP_DecryptUpdate(c, nullptr, &l, aad, (int)al) &&
                    (n == 0 || EVP_DecryptUpdate(c, out, &l, in, (int)n)) &&
                    EVP_CIPHER_CTX_ctrl(c, SIM_GCM_SET_TAG, (int)tl, (void*)tag) &&
                    EVP_DecryptFinal_ex(c, out + n, &l) > 0;
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}

// ---------- X25519 (mbedTLS "ECP" API, Curve25519 only) ----------
typedef enum { MBEDTLS_ECP_DP_NONE = 0, MBEDTLS_ECP_DP_CURVE25519 = 9 } mbedtls_ecp_group_id;
#define MBEDTLS_ECP_PF_UNCOMPRESSED 0
typedef struct { int id; } mbedtls_ecp_group;
typedef struct { unsigned char b[32]; } mbedtls_mpi;          // A private key or a shared secret (RFC 7748 bytes)
typedef struct { unsigned char b[32]; } mbedtls_ecp_point;    // A public key (RFC 7748 bytes)
inline void mbedtls_ecp_group_init(mbedtls_ecp_group* g) { g->id = 0; }
inline void mbedtls_ecp_group_free(mbedtls_ecp_group* g) { g->id = 0; }
inline int mbedtls_ecp_group_load(mbedtls_ecp_group* g, mbedtls_ecp_group_id id) { g->id = id; return id == MBEDTLS_ECP_DP_CURVE25519 ? 0 : -1; }
inline void mbedtls_mpi_init(mbedtls_mpi* m) { memset(m, 0, sizeof *m); }
inline void mbedtls_mpi_free(mbedtls_mpi* m) { memset(m, 0, sizeof *m); }
inline void mbedtls_ecp_point_init(mbedtls_ecp_point* p) { memset(p, 0, sizeof *p); }
inline void mbedtls_ecp_point_free(mbedtls_ecp_point* p) { memset(p, 0, sizeof *p); }
inline int mbedtls_ecp_gen_keypair(mbedtls_ecp_group* g, mbedtls_mpi* d, mbedtls_ecp_point* q,
                                   int (*rng)(void*, unsigned char*, size_t), void* p) {
    if (g->id != MBEDTLS_ECP_DP_CURVE25519 || rng(p, d->b, 32)) return -1;
    EVP_PKEY* k = EVP_PKEY_new_raw_private_key(SIM_NID_X25519, nullptr, d->b, 32);
    size_t n = 32;
    int ok = k && EVP_PKEY_get_raw_public_key(k, q->b, &n) && n == 32;
    EVP_PKEY_free(k);
    return ok ? 0 : -1;
}
inline int mbedtls_ecp_point_write_binary(const mbedtls_ecp_group*, const mbedtls_ecp_point* p, int, size_t* olen, unsigned char* buf, size_t bl) {
    if (bl < 32) return -1;
    memcpy(buf, p->b, 32);
    *olen = 32;
    return 0;
}
inline int mbedtls_ecp_point_read_binary(const mbedtls_ecp_group*, mbedtls_ecp_point* p, const unsigned char* buf, size_t n) {
    if (n != 32) return -1;
    memcpy(p->b, buf, 32);
    return 0;
}
inline int mbedtls_ecdh_compute_shared(mbedtls_ecp_group*, mbedtls_mpi* z, const mbedtls_ecp_point* q, const mbedtls_mpi* d,
                                       int (*)(void*, unsigned char*, size_t), void*) {
    EVP_PKEY* own = EVP_PKEY_new_raw_private_key(SIM_NID_X25519, nullptr, d->b, 32);
    EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(SIM_NID_X25519, nullptr, q->b, 32);
    EVP_PKEY_CTX* c = own ? EVP_PKEY_CTX_new(own, nullptr) : nullptr;
    size_t n = 32;
    int ok = c && peer && EVP_PKEY_derive_init(c) > 0 && EVP_PKEY_derive_set_peer(c, peer) > 0 &&
             EVP_PKEY_derive(c, z->b, &n) > 0 && n == 32;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(own);
    return ok ? 0 : -1;
}
inline int mbedtls_mpi_write_binary_le(const mbedtls_mpi* x, unsigned char* buf, size_t n) {
    if (n < 32) return -1;
    memcpy(buf, x->b, 32);
    memset(buf + 32, 0, n - 32);
    return 0;
}
