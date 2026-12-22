/* sha512.c - SHA-384 and SHA-512 (FIPS 180-4) using only 32-bit arithmetic */
#include "tlsport.h"
#include "tlscrypt.h"
#include "sha512_consts.h"

static U64 Add(U64 a, U64 b)
{
    U64 r;
    r.lo = a.lo + b.lo;
    r.hi = a.hi + b.hi + (r.lo < a.lo);
    return r;
}

static U64 Xor(U64 a, U64 b) { a.hi ^= b.hi; a.lo ^= b.lo; return a; }
static U64 And(U64 a, U64 b) { a.hi &= b.hi; a.lo &= b.lo; return a; }
static U64 Not(U64 a) { a.hi = ~a.hi; a.lo = ~a.lo; return a; }

/* rotate right by n, 0 < n < 64 */
static U64 Ror(U64 a, uint16_t n)
{
    U64 r;
    if (n >= 32) { uint32_t t = a.hi; a.hi = a.lo; a.lo = t; n = (uint16_t)(n - 32); }
    if (n == 0) return a;
    r.hi = (a.hi >> n) | (a.lo << (32 - n));
    r.lo = (a.lo >> n) | (a.hi << (32 - n));
    return r;
}

static U64 Shr(U64 a, uint16_t n)       /* 0 < n < 32 */
{
    U64 r;
    r.hi = a.hi >> n;
    r.lo = (a.lo >> n) | (a.hi << (32 - n));
    return r;
}

static void Block(Sha512 *c, const uint8_t *p)
{
    U64 w[16], a, b, cc, d, e, f, g, h, t1, t2, s0, s1, wi;
    uint16_t i;

    for (i = 0; i < 16; i++) {
        w[i].hi = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
        w[i].lo = ((uint32_t)p[4] << 24) | ((uint32_t)p[5] << 16) | ((uint32_t)p[6] << 8) | p[7];
        p += 8;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 80; i++) {
        if (i < 16) {
            wi = w[i];
        } else {                            /* 16-word rolling schedule */
            U64 w15 = w[(i + 1) & 15], w2 = w[(i + 14) & 15];
            s0 = Xor(Xor(Ror(w15, 1), Ror(w15, 8)), Shr(w15, 7));
            s1 = Xor(Xor(Ror(w2, 19), Ror(w2, 61)), Shr(w2, 6));
            wi = Add(Add(w[i & 15], s0), Add(w[(i + 9) & 15], s1));
            w[i & 15] = wi;
        }
        s1 = Xor(Xor(Ror(e, 14), Ror(e, 18)), Ror(e, 41));
        t1 = Add(Add(h, s1), Add(Xor(And(e, f), And(Not(e), g)), Add(K512[i], wi)));
        s0 = Xor(Xor(Ror(a, 28), Ror(a, 34)), Ror(a, 39));
        t2 = Add(s0, Xor(Xor(And(a, b), And(a, cc)), And(b, cc)));
        h = g; g = f; f = e; e = Add(d, t1);
        d = cc; cc = b; b = a; a = Add(t1, t2);
    }
    c->h[0] = Add(c->h[0], a); c->h[1] = Add(c->h[1], b);
    c->h[2] = Add(c->h[2], cc); c->h[3] = Add(c->h[3], d);
    c->h[4] = Add(c->h[4], e); c->h[5] = Add(c->h[5], f);
    c->h[6] = Add(c->h[6], g); c->h[7] = Add(c->h[7], h);
}

static void Init(Sha512 *c, const U64 *iv, uint8_t outLen)
{
    memcpy(c->h, iv, sizeof(c->h));
    c->nlo = c->nhi = 0;
    c->n = 0;
    c->outLen = outLen;
}

void Sha512Init(Sha512 *c) { Init(c, H512init, 64); }
void Sha384Init(Sha512 *c) { Init(c, H384init, 48); }

void Sha512Update(Sha512 *c, const uint8_t *data, uint32_t len)
{
    uint32_t old = c->nlo;

    c->nlo += len;
    if (c->nlo < old) c->nhi++;
    while (len) {
        uint32_t room = 128 - c->n;
        uint32_t take = len < room ? len : room;
        memcpy(c->buf + c->n, data, (size_t)take);
        c->n = (uint8_t)(c->n + take);
        data += take;
        len -= take;
        if (c->n == 128) { Block(c, c->buf); c->n = 0; }
    }
}

void Sha512Final(Sha512 *c, uint8_t *out)
{
    uint32_t bitsLo = c->nlo << 3;
    uint32_t bitsHi = (c->nhi << 3) | (c->nlo >> 29);
    uint8_t pad[128 + 16];
    uint16_t padLen, i;
    uint8_t full[64];

    pad[0] = 0x80;
    memset(pad + 1, 0, sizeof(pad) - 1);
    padLen = (c->n < 112) ? (uint16_t)(112 - c->n) : (uint16_t)(240 - c->n);
    Sha512Update(c, pad, padLen);
    /* 128-bit length: the top 64 bits are zero for anything we hash */
    memset(pad, 0, 8);
    pad[8]  = (uint8_t)(bitsHi >> 24); pad[9]  = (uint8_t)(bitsHi >> 16);
    pad[10] = (uint8_t)(bitsHi >> 8);  pad[11] = (uint8_t)bitsHi;
    pad[12] = (uint8_t)(bitsLo >> 24); pad[13] = (uint8_t)(bitsLo >> 16);
    pad[14] = (uint8_t)(bitsLo >> 8);  pad[15] = (uint8_t)bitsLo;
    Sha512Update(c, pad, 16);
    for (i = 0; i < 8; i++) {
        full[i*8]   = (uint8_t)(c->h[i].hi >> 24); full[i*8+1] = (uint8_t)(c->h[i].hi >> 16);
        full[i*8+2] = (uint8_t)(c->h[i].hi >> 8);  full[i*8+3] = (uint8_t)c->h[i].hi;
        full[i*8+4] = (uint8_t)(c->h[i].lo >> 24); full[i*8+5] = (uint8_t)(c->h[i].lo >> 16);
        full[i*8+6] = (uint8_t)(c->h[i].lo >> 8);  full[i*8+7] = (uint8_t)c->h[i].lo;
    }
    memcpy(out, full, c->outLen);
}

uint8_t HashLen(uint8_t alg)
{
    switch (alg) {
    case HASH_SHA256: return 32;
    case HASH_SHA384: return 48;
    case HASH_SHA512: return 64;
    }
    return 0;
}

void HashInit(HashCtx *c, uint8_t alg)
{
    c->alg = alg;
    if (alg == HASH_SHA256) Sha256Init(&c->u.a);
    else if (alg == HASH_SHA384) Sha384Init(&c->u.b);
    else Sha512Init(&c->u.b);
}

void HashUpdate(HashCtx *c, const uint8_t *data, uint32_t len)
{
    if (c->alg == HASH_SHA256) Sha256Update(&c->u.a, data, len);
    else Sha512Update(&c->u.b, data, len);
}

void HashFinal(HashCtx *c, uint8_t *out)
{
    if (c->alg == HASH_SHA256) Sha256Final(&c->u.a, out);
    else Sha512Final(&c->u.b, out);
}
