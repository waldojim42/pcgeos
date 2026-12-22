/*
 * x25519.c - Curve25519 Diffie-Hellman (RFC 7748).
 *
 * Field elements are 32 limbs of 8 bits kept in 32-bit words, mod 2^255-19.
 * A limb product is below 2^16, a column sum below 2^21, and the fold of
 * 2^256 = 38 keeps everything under 2^32, so no 64-bit type is needed.
 * About 1000 limb multiplies per field multiply; a handshake needs two
 * X25519 operations, so this is a fraction of a second on a Pentium.
 */
#include "tlsport.h"
#include "tlscrypt.h"

typedef uint32_t fe[32];

/* 4*p as loose limbs: added before a subtraction so nothing goes negative */
static uint32_t Bias(uint16_t i) { return i == 0 ? 436UL : 510UL; }

/* Bring limbs back to <= 255 (limb 0 may stay a little above), folding the
 * carry out of limb 31 back into limb 0 as 38 */
static void Carry(uint32_t *t)
{
    uint32_t c;
    uint16_t i, pass;

    for (pass = 0; pass < 4; pass++) {
        c = 0;
        for (i = 0; i < 32; i++) {
            t[i] += c;
            c = t[i] >> 8;
            t[i] &= 255;
        }
        t[0] += 38 * c;
    }
}

static void FeCopy(fe o, const fe a) { memcpy(o, a, sizeof(fe)); }

static void FeAdd(fe o, const fe a, const fe b)
{
    uint16_t i;
    for (i = 0; i < 32; i++) o[i] = a[i] + b[i];
    Carry(o);
}

static void FeSub(fe o, const fe a, const fe b)
{
    uint16_t i;
    for (i = 0; i < 32; i++) o[i] = a[i] + Bias(i) - b[i];
    Carry(o);
}

static void FeMul(fe o, const fe a, const fe b)
{
    uint32_t t[63];
    uint16_t i, j;

    memset(t, 0, sizeof(t));
    for (i = 0; i < 32; i++)
        for (j = 0; j < 32; j++)
            t[i + j] += a[i] * b[j];
    for (i = 0; i < 31; i++) t[i] += 38 * t[i + 32];
    for (i = 0; i < 32; i++) o[i] = t[i];
    Carry(o);
}

static void FeMulSmall(fe o, const fe a, uint32_t k)
{
    uint16_t i;
    for (i = 0; i < 32; i++) o[i] = a[i] * k;
    Carry(o);
}

static void FeSwap(fe a, fe b, uint32_t bit)
{
    uint32_t mask = (uint32_t)0 - bit, t;
    uint16_t i;
    for (i = 0; i < 32; i++) {
        t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

/* z^(p-2) = z^(2^255-21) */
static void FeInvert(fe o, const fe z)
{
    fe c;
    int a;

    FeCopy(c, z);
    for (a = 253; a >= 0; a--) {
        FeMul(c, c, c);
        if (a != 2 && a != 4) FeMul(c, c, z);
    }
    FeCopy(o, c);
}

static void FeUnpack(fe o, const uint8_t in[32])
{
    uint16_t i;
    for (i = 0; i < 32; i++) o[i] = in[i];
    o[31] &= 127;               /* RFC 7748: mask the top bit */
}

/* Fully reduce and write 32 little-endian bytes */
static void FePack(uint8_t out[32], const fe n)
{
    uint32_t t[32], g[32], c, mask;
    uint16_t i, k;

    FeCopy(t, n);
    Carry(t);
    for (k = 0; k < 3; k++) {
        c = t[31] >> 7;
        t[31] &= 127;
        t[0] += 19 * c;
        for (i = 0; i < 31; i++) {
            t[i + 1] += t[i] >> 8;
            t[i] &= 255;
        }
    }
    /* t < 2^255 here. If t >= p then t - p = t + 19 - 2^255 */
    FeCopy(g, t);
    g[0] += 19;
    for (i = 0; i < 31; i++) {
        g[i + 1] += g[i] >> 8;
        g[i] &= 255;
    }
    c = g[31] >> 7;             /* 1 if t >= p */
    g[31] &= 127;
    mask = (uint32_t)0 - c;
    for (i = 0; i < 32; i++) out[i] = (uint8_t)(t[i] ^ (mask & (t[i] ^ g[i])));
}

int X25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    uint8_t k[32];
    uint32_t (*v)[32];                  /* the 15 field elements, on the heap */
#define x1 v[0]
#define x2 v[1]
#define z2 v[2]
#define x3 v[3]
#define z3 v[4]
#define a  v[5]
#define aa v[6]
#define b  v[7]
#define bb v[8]
#define e  v[9]
#define c  v[10]
#define d  v[11]
#define da v[12]
#define cb v[13]
#define t  v[14]
    uint32_t swap = 0, bit;
    int i;
    uint8_t acc = 0;

    v = (uint32_t (*)[32])TlsAlloc(15UL * sizeof(fe));
    if (v == NULL) { memset(out, 0, 32); return 0; }

    memcpy(k, scalar, 32);
    k[0] &= 248; k[31] &= 127; k[31] |= 64;

    FeUnpack(x1, point);
    memset(x2, 0, sizeof(fe)); x2[0] = 1;
    memset(z2, 0, sizeof(fe));
    FeCopy(x3, x1);
    memset(z3, 0, sizeof(fe)); z3[0] = 1;

    for (i = 254; i >= 0; i--) {
        bit = (k[i >> 3] >> (i & 7)) & 1;
        swap ^= bit;
        FeSwap(x2, x3, swap);
        FeSwap(z2, z3, swap);
        swap = bit;

        FeAdd(a, x2, z2);
        FeMul(aa, a, a);
        FeSub(b, x2, z2);
        FeMul(bb, b, b);
        FeSub(e, aa, bb);
        FeAdd(c, x3, z3);
        FeSub(d, x3, z3);
        FeMul(da, d, a);
        FeMul(cb, c, b);
        FeAdd(t, da, cb);
        FeMul(x3, t, t);
        FeSub(t, da, cb);
        FeMul(t, t, t);
        FeMul(z3, x1, t);
        FeMul(x2, aa, bb);
        FeMulSmall(t, e, 121665UL);
        FeAdd(t, aa, t);
        FeMul(z2, e, t);
    }
    FeSwap(x2, x3, swap);
    FeSwap(z2, z3, swap);

    FeInvert(z2, z2);
    FeMul(x2, x2, z2);
    FePack(out, x2);
    for (i = 0; i < 32; i++) acc |= out[i];
    memset(v, 0, 15UL * sizeof(fe));
    TlsFree(v);
    return acc != 0;
#undef x1
#undef x2
#undef z2
#undef x3
#undef z3
#undef a
#undef aa
#undef b
#undef bb
#undef e
#undef c
#undef d
#undef da
#undef cb
#undef t
}

void X25519Base(uint8_t out[32], const uint8_t scalar[32])
{
    uint8_t nine[32];
    memset(nine, 0, sizeof(nine));
    nine[0] = 9;
    X25519(out, scalar, nine);
}
