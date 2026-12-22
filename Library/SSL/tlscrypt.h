/*
 * tlscrypt.h - portable crypto primitives for the TLS 1.3 client.
 *
 * Written from the RFCs for this fork (FIPS 180-4, RFC 2104, RFC 5869,
 * RFC 7539/8439, RFC 7748). Plain C with 32-bit arithmetic only: no 64-bit
 * integers, and nothing that assumes "int" is more than 16 bits, so the
 * same source builds for 16-bit real-mode GEOS and for the host test rig.
 */
#ifndef TLSCRYPT_H
#define TLSCRYPT_H

#include "tlsport.h"

/* length of a plain 8-bit string (GEOS strlen is TCHAR based) */
uint32_t TlsStrLen(const char *s);

/* ---- supplied by the platform (the host test rig or GEOS) ---- */
void *TlsAlloc(uint32_t n);                    /* NULL when out of memory */
void  TlsFree(void *p);
void  TlsRandom(uint8_t *buf, uint32_t n);     /* cryptographically strong */
uint32_t TlsNow(void);                         /* Unix time (UTC) in seconds, 0 if the clock is unknown */

#define SHA256_LEN 32
#define SHA256_BLOCK 64

typedef struct {
    uint32_t h[8];
    uint32_t nlo, nhi;          /* bytes hashed so far, 64-bit as two words */
    uint8_t  buf[SHA256_BLOCK];
    uint8_t  n;                 /* bytes waiting in buf */
} Sha256;

void Sha256Init(Sha256 *c);
void Sha256Update(Sha256 *c, const uint8_t *data, uint32_t len);
void Sha256Final(Sha256 *c, uint8_t out[SHA256_LEN]);
void Sha256Hash(const uint8_t *data, uint32_t len, uint8_t out[SHA256_LEN]);

void HmacSha256(const uint8_t *key, uint32_t keyLen,
                const uint8_t *data, uint32_t len, uint8_t out[SHA256_LEN]);

/* RFC 5869 */
void HkdfExtract(const uint8_t *salt, uint32_t saltLen,
                 const uint8_t *ikm, uint32_t ikmLen, uint8_t prk[SHA256_LEN]);
void HkdfExpand(const uint8_t prk[SHA256_LEN], const uint8_t *info,
                uint32_t infoLen, uint8_t *out, uint16_t outLen);
/* RFC 8446 section 7.1: label is given without the "tls13 " prefix */
void HkdfExpandLabel(const uint8_t secret[SHA256_LEN], const char *label,
                     const uint8_t *context, uint8_t contextLen,
                     uint8_t *out, uint16_t outLen);

/* RFC 8439 */
#define CHACHA_KEY_LEN 32
#define CHACHA_NONCE_LEN 12
#define POLY1305_TAG_LEN 16

void ChaCha20Xor(const uint8_t key[32], const uint8_t nonce[12],
                 uint32_t counter, const uint8_t *in, uint8_t *out,
                 uint32_t len);
void Poly1305(const uint8_t key[32], const uint8_t *msg, uint32_t len,
              uint8_t tag[16]);
/* out must have room for len + 16 (ciphertext then tag) */
void ChaChaPolyEncrypt(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *aad, uint32_t aadLen,
                       const uint8_t *in, uint32_t len, uint8_t *out);
/* in is ciphertext then tag (len includes the 16 tag bytes).
 * Returns 1 and writes len-16 bytes to out if the tag verifies, else 0. */
int ChaChaPolyDecrypt(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *aad, uint32_t aadLen,
                      const uint8_t *in, uint32_t len, uint8_t *out);

/* RFC 7748. Returns 0 if the result is all zero (invalid peer value) or when
 * memory for the working numbers is not available. */
int X25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void X25519Base(uint8_t out[32], const uint8_t scalar[32]);


/* ---- SHA-384 / SHA-512 (64-bit words as pairs of 32-bit words) ---- */
typedef struct { uint32_t hi, lo; } U64;

typedef struct {
    U64 h[8];
    uint32_t nlo, nhi;          /* bytes hashed so far */
    uint8_t  buf[128];
    uint8_t  n;
    uint8_t  outLen;            /* 48 for SHA-384, 64 for SHA-512 */
} Sha512;

void Sha384Init(Sha512 *c);
void Sha512Init(Sha512 *c);
void Sha512Update(Sha512 *c, const uint8_t *data, uint32_t len);
void Sha512Final(Sha512 *c, uint8_t *out);      /* outLen bytes */

/* One interface over the three hashes used in certificates */
#define HASH_SHA256 1
#define HASH_SHA384 2
#define HASH_SHA512 3
#define HASH_MAX_LEN 64

typedef struct {
    uint8_t alg;
    union { Sha256 a; Sha512 b; } u;
} HashCtx;

uint8_t HashLen(uint8_t alg);                   /* 0 if unknown */
void HashInit(HashCtx *c, uint8_t alg);
void HashUpdate(HashCtx *c, const uint8_t *data, uint32_t len);
void HashFinal(HashCtx *c, uint8_t *out);

/* Constant-time compare: returns 1 if equal */
int TlsMemEq(const uint8_t *a, const uint8_t *b, uint32_t len);

#endif
