/* chachapoly.c - ChaCha20, Poly1305 and the AEAD built from them (RFC 8439) */
#include "tlsport.h"
#include "tlscrypt.h"

#define ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define QR(a, b, c, d) \
    a += b; d ^= a; d = ROL(d, 16); \
    c += d; b ^= c; b = ROL(b, 12); \
    a += b; d ^= a; d = ROL(d, 8);  \
    c += d; b ^= c; b = ROL(b, 7);

static uint32_t Le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void Put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void ChaChaBlock(const uint32_t in[16], uint8_t out[64])
{
    uint32_t x[16];
    uint16_t i;

    memcpy(x, in, sizeof(x));
    for (i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8],  x[12])
        QR(x[1], x[5], x[9],  x[13])
        QR(x[2], x[6], x[10], x[14])
        QR(x[3], x[7], x[11], x[15])
        QR(x[0], x[5], x[10], x[15])
        QR(x[1], x[6], x[11], x[12])
        QR(x[2], x[7], x[8],  x[13])
        QR(x[3], x[4], x[9],  x[14])
    }
    for (i = 0; i < 16; i++) Put32(out + i * 4, x[i] + in[i]);
}

void ChaCha20Xor(const uint8_t key[32], const uint8_t nonce[12],
                 uint32_t counter, const uint8_t *in, uint8_t *out,
                 uint32_t len)
{
    uint32_t st[16];
    uint8_t ks[64];
    uint16_t i, n;

    st[0] = 0x61707865UL; st[1] = 0x3320646eUL;
    st[2] = 0x79622d32UL; st[3] = 0x6b206574UL;
    for (i = 0; i < 8; i++) st[4 + i] = Le32(key + i * 4);
    st[12] = counter;
    st[13] = Le32(nonce); st[14] = Le32(nonce + 4); st[15] = Le32(nonce + 8);

    while (len) {
        ChaChaBlock(st, ks);
        st[12]++;
        n = len < 64 ? (uint16_t)len : 64;
        for (i = 0; i < n; i++) out[i] = (uint8_t)(in[i] ^ ks[i]);
        in += n; out += n; len -= n;
    }
}

/*
 * Poly1305 with 17 limbs of 8 bits held in 32-bit words, so the biggest
 * intermediate value is about 17 * 255 * 255 * 320 (< 2^32). Slow but it
 * needs no 64-bit arithmetic and no memory allocation.
 */
typedef struct {
    uint32_t r[17], h[17];
    uint8_t  key[32];
    uint8_t  buf[16];
    uint8_t  n;
} Poly;

static void P17Add(uint32_t *a, const uint32_t *b)
{
    uint32_t u = 0;
    uint16_t j;
    for (j = 0; j < 17; j++) {
        u += a[j] + b[j];
        a[j] = u & 255;
        u >>= 8;
    }
}

static void PolyInit(Poly *p, const uint8_t key[32])
{
    uint16_t i;

    memcpy(p->key, key, 32);
    for (i = 0; i < 17; i++) p->h[i] = 0;
    for (i = 0; i < 16; i++) p->r[i] = key[i];
    p->r[3] &= 15; p->r[4] &= 252; p->r[7] &= 15; p->r[8] &= 252;
    p->r[11] &= 15; p->r[12] &= 252; p->r[15] &= 15;
    p->r[16] = 0;
    p->n = 0;
}

/* process one block of n (1..16) bytes; a 1 bit is appended after them */
static void PolyBlock(Poly *p, const uint8_t *m, uint16_t n)
{
    uint32_t c[17], x[17], u;
    uint16_t i, j;

    for (j = 0; j < 17; j++) c[j] = 0;
    for (j = 0; j < n; j++) c[j] = m[j];
    c[n] = 1;
    P17Add(p->h, c);
    for (i = 0; i < 17; i++) {
        x[i] = 0;
        for (j = 0; j <= i; j++) x[i] += p->h[j] * p->r[i - j];
        for (j = (uint16_t)(i + 1); j < 17; j++)
            x[i] += p->h[j] * (p->r[i + 17 - j] * 320UL);
    }
    for (i = 0; i < 17; i++) p->h[i] = x[i];
    u = 0;
    for (j = 0; j < 16; j++) { u += p->h[j]; p->h[j] = u & 255; u >>= 8; }
    u += p->h[16]; p->h[16] = u & 3;
    u = 5 * (u >> 2);
    for (j = 0; j < 16; j++) { u += p->h[j]; p->h[j] = u & 255; u >>= 8; }
    u += p->h[16]; p->h[16] = u;
}

static void PolyUpdate(Poly *p, const uint8_t *m, uint32_t len)
{
    while (len) {
        uint32_t room = 16 - p->n;
        uint32_t take = len < room ? len : room;
        memcpy(p->buf + p->n, m, (size_t)take);
        p->n = (uint8_t)(p->n + take);
        m += take; len -= take;
        if (p->n == 16) { PolyBlock(p, p->buf, 16); p->n = 0; }
    }
}

/* AEAD padding: zero-fill the pending partial block and process it whole */
static void PolyPad16(Poly *p)
{
    if (p->n) {
        memset(p->buf + p->n, 0, (size_t)(16 - p->n));
        PolyBlock(p, p->buf, 16);
        p->n = 0;
    }
}

static void PolyFinal(Poly *p, uint8_t tag[16])
{
    static const uint32_t minusp[17] = {5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,252};
    uint32_t g[17], c[17], s;
    uint16_t j;

    if (p->n) PolyBlock(p, p->buf, p->n);
    for (j = 0; j < 17; j++) g[j] = p->h[j];
    P17Add(p->h, minusp);
    s = (uint32_t)0 - (p->h[16] >> 7);
    for (j = 0; j < 17; j++) p->h[j] ^= s & (g[j] ^ p->h[j]);
    for (j = 0; j < 16; j++) c[j] = p->key[j + 16];
    c[16] = 0;
    P17Add(p->h, c);
    for (j = 0; j < 16; j++) tag[j] = (uint8_t)p->h[j];
}

void Poly1305(const uint8_t key[32], const uint8_t *msg, uint32_t len,
              uint8_t tag[16])
{
    Poly p;
    PolyInit(&p, key);
    PolyUpdate(&p, msg, len);
    PolyFinal(&p, tag);
}

/* The Poly1305 input of RFC 8439 section 2.8, streamed */
static void AeadTag(const uint8_t polyKey[32], const uint8_t *aad, uint32_t aadLen,
                    const uint8_t *ct, uint32_t ctLen, uint8_t tag[16])
{
    Poly p;
    uint8_t lens[16];

    PolyInit(&p, polyKey);
    PolyUpdate(&p, aad, aadLen);
    PolyPad16(&p);
    PolyUpdate(&p, ct, ctLen);
    PolyPad16(&p);
    Put32(lens, aadLen); Put32(lens + 4, 0);
    Put32(lens + 8, ctLen); Put32(lens + 12, 0);
    PolyUpdate(&p, lens, 16);
    PolyFinal(&p, tag);
}

void ChaChaPolyEncrypt(const uint8_t key[32], const uint8_t nonce[12],
                       const uint8_t *aad, uint32_t aadLen,
                       const uint8_t *in, uint32_t len, uint8_t *out)
{
    uint8_t polyKey[32], zero[32];

    memset(zero, 0, sizeof(zero));
    ChaCha20Xor(key, nonce, 0, zero, polyKey, 32);
    ChaCha20Xor(key, nonce, 1, in, out, len);
    AeadTag(polyKey, aad, aadLen, out, len, out + len);
}

int ChaChaPolyDecrypt(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *aad, uint32_t aadLen,
                      const uint8_t *in, uint32_t len, uint8_t *out)
{
    uint8_t polyKey[32], zero[32], tag[16];

    if (len < 16) return 0;
    len -= 16;
    memset(zero, 0, sizeof(zero));
    ChaCha20Xor(key, nonce, 0, zero, polyKey, 32);
    AeadTag(polyKey, aad, aadLen, in, len, tag);
    if (!TlsMemEq(tag, in + len, 16)) return 0;
    ChaCha20Xor(key, nonce, 1, in, out, len);
    return 1;
}
