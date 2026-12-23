/*
 * x25519.c - Curve25519 Diffie-Hellman (RFC 7748).
 *
 * Field elements are 8 limbs of 32 bits, mod 2^255-19, kept "loose": any value
 * below 2^256, not necessarily below p. Since 2^256 = 38 (mod p), a carry out of
 * the top limb is folded back in as 38. A field multiply is 64 limb products
 * (eight BnMulAddRow rows of 8) plus one more row for the fold.
 */
#include "tlsport.h"
#include "tlscrypt.h"
#include "bn.h"

#define NL 8
typedef uint32_t fe[NL];

/* r += c * 38, carrying through all limbs; repeats if that wraps past 2^256 */
static void FeFold(uint32_t *r, uint32_t c)
{
    uint32_t cy, s;
    uint16_t i;

    while (c) {
        cy = c * 38UL;
        for (i = 0; i < NL && cy; i++) {
            s = r[i] + cy;
            cy = (s < cy);
            r[i] = s;
        }
        c = cy;
    }
}

static void FeCopy(fe o, const fe a) { memcpy(o, a, sizeof(fe)); }

static void FeAdd(fe o, const fe a, const fe b)
{
    FeFold(o, BnAdd(o, a, b, NL));
}

static void FeSub(fe o, const fe a, const fe b)
{
    uint32_t br = BnSub(o, a, b, NL);       /* a - b + 2^256 when it borrows */
    uint32_t d, nb;
    uint16_t i;

    while (br) {                            /* 2^256 = 38: take 38 back off */
        nb = 38UL;
        for (i = 0; i < NL; i++) {
            d = o[i] - nb;
            nb = (o[i] < nb);
            o[i] = d;
            if (!nb) break;
        }
        br = nb;
    }
}

static void FeMul(fe o, const fe a, const fe b)
{
    uint32_t t[2 * NL];
    uint16_t i;

    memset(t, 0, sizeof(t));
    for (i = 0; i < NL; i++) t[i + NL] = BnMulAddRow(&t[i], a, b[i], NL);
    FeFold(t, BnMulAddRow(t, &t[NL], 38UL, NL));
    memcpy(o, t, sizeof(fe));
}

static void FeMulSmall(fe o, const fe a, uint32_t k)
{
    fe r;
    uint32_t c;

    memset(r, 0, sizeof(r));
    c = BnMulAddRow(r, a, k, NL);
    FeFold(r, c);
    memcpy(o, r, sizeof(fe));
}

static void FeSwap(fe a, fe b, uint32_t bit)
{
    uint32_t mask = (uint32_t)0 - bit, t;
    uint16_t i;
    for (i = 0; i < NL; i++) {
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
    for (i = 0; i < NL; i++)
        o[i] = (uint32_t)in[4 * i] | ((uint32_t)in[4 * i + 1] << 8) |
               ((uint32_t)in[4 * i + 2] << 16) | ((uint32_t)in[4 * i + 3] << 24);
    o[NL - 1] &= 0x7FFFFFFFUL;  /* RFC 7748: mask the top bit */
}

/* t += c, carrying through all limbs (c small, no wrap past 2^256 here) */
static void AddSmall(uint32_t *t, uint32_t c)
{
    uint16_t i;
    uint32_t s;
    for (i = 0; i < NL && c; i++) {
        s = t[i] + c;
        c = (s < c);
        t[i] = s;
    }
}

/* Fully reduce and write 32 little-endian bytes */
static void FePack(uint8_t out[32], const fe n)
{
    uint32_t t[NL], g[NL], c, mask;
    uint16_t i, k;

    FeCopy(t, n);
    for (k = 0; k < 2; k++) {               /* fold bit 255: 2^255 = 19 */
        c = t[NL - 1] >> 31;
        t[NL - 1] &= 0x7FFFFFFFUL;
        AddSmall(t, 19UL * c);
    }
    /* t < 2^255 here. If t >= p then t - p = t + 19 - 2^255 */
    FeCopy(g, t);
    AddSmall(g, 19UL);
    c = g[NL - 1] >> 31;                    /* 1 if t >= p */
    g[NL - 1] &= 0x7FFFFFFFUL;
    mask = (uint32_t)0 - c;
    for (i = 0; i < NL; i++) {
        uint32_t v = t[i] ^ (mask & (t[i] ^ g[i]));
        out[4 * i]     = (uint8_t)v;
        out[4 * i + 1] = (uint8_t)(v >> 8);
        out[4 * i + 2] = (uint8_t)(v >> 16);
        out[4 * i + 3] = (uint8_t)(v >> 24);
    }
}

int X25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    uint8_t k[32];
    uint32_t (*v)[NL];                  /* the 15 field elements, on the heap */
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

    v = (uint32_t (*)[NL])TlsAlloc(15UL * sizeof(fe));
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
