/* bn.c - Montgomery big numbers on 32-bit limbs (see bn.h) */
#include "tlsport.h"
#include "bn.h"
#include "mulrow.h"

uint32_t BnMulAddRow(uint32_t *t, const uint32_t *a, uint32_t b, uint16_t n)
{
    return MulAddRowSafe(t, a, b, n);
}

void BnFromBytes(Limb *out, uint16_t n, const uint8_t *be, uint16_t len)
{
    uint16_t i;
    memset(out, 0, (size_t)n * sizeof(Limb));
    for (i = 0; i < len; i++) {
        uint16_t pos = (uint16_t)(len - 1 - i);         /* byte weight 256^i */
        if ((uint16_t)(i >> 2) >= n) break;             /* caller trims to fit */
        out[i >> 2] |= (Limb)be[pos] << (8 * (i & 3));
    }
}

void BnToBytes(uint8_t *out, uint16_t outLen, const Limb *a, uint16_t n)
{
    uint16_t i;
    for (i = 0; i < outLen; i++) {
        uint16_t limb = (uint16_t)(i >> 2);
        uint8_t v = 0;
        if (limb < n) v = (uint8_t)((a[limb] >> (8 * (i & 3))) & 0xFF);
        out[outLen - 1 - i] = v;
    }
}

int BnCmp(const Limb *a, const Limb *b, uint16_t n)
{
    uint16_t i = n;
    while (i--) {
        if (a[i] != b[i]) return a[i] > b[i] ? 1 : -1;
    }
    return 0;
}

int BnIsZero(const Limb *a, uint16_t n)
{
    uint16_t i;
    for (i = 0; i < n; i++) if (a[i]) return 0;
    return 1;
}

Limb BnAdd(Limb *r, const Limb *a, const Limb *b, uint16_t n)
{
    uint32_t c = 0, s, u;
    uint16_t i;
    for (i = 0; i < n; i++) {
        s = a[i] + c;
        c = (s < c);
        u = s + b[i];
        c += (u < s);
        r[i] = u;
    }
    return c;
}

Limb BnSub(Limb *r, const Limb *a, const Limb *b, uint16_t n)
{
    uint32_t borrow = 0, d, nb;
    uint16_t i;
    for (i = 0; i < n; i++) {
        d = a[i] - b[i];
        nb = (a[i] < b[i]);
        r[i] = d - borrow;
        nb |= (d < borrow);
        borrow = nb;
    }
    return borrow;
}

uint16_t BnBits(const Limb *a, uint16_t n)
{
    uint16_t i = n, b;
    while (i && a[i - 1] == 0) i--;
    if (i == 0) return 0;
    b = 32;
    while (!(a[i - 1] & (1UL << (b - 1)))) b--;
    return (uint16_t)((i - 1) * 32 + b);
}

int MontSetup(Mont *mt, const uint8_t *modBE, uint16_t modLen)
{
    uint16_t n, i, steps;
    uint32_t x, carry, v;
    Limb *xv;

    memset(mt, 0, sizeof(*mt));
    while (modLen && modBE[0] == 0) { modBE++; modLen--; }
    if (modLen == 0 || modLen > BN_MAX_LIMBS * 4) return 0;
    if (!(modBE[modLen - 1] & 1)) return 0;                 /* must be odd */
    n = (uint16_t)((modLen + 3) / 4);
    mt->n = n;
    mt->m = (Limb *)TlsAlloc((uint32_t)n * 2 * sizeof(Limb));
    mt->rr = mt->m ? mt->m + n : NULL;
    mt->t = (Limb *)TlsAlloc((uint32_t)(n + 2) * sizeof(Limb));
    if (mt->m == NULL || mt->t == NULL) { MontFree(mt); return 0; }
    BnFromBytes(mt->m, n, modBE, modLen);
    if (n == 1 && mt->m[0] <= 1) { MontFree(mt); return 0; }

    /* m0inv: Newton iteration for the inverse of m[0] mod 2^32 (3 bits right
     * to start, doubling each step: 4 steps give 48) */
    x = mt->m[0];
    for (i = 0; i < 4; i++) x = x * (2UL - mt->m[0] * x);
    mt->m0inv = (Limb)(0UL - x);

    /* R^2 mod m by doubling 1, 64n times */
    xv = mt->rr;
    memset(xv, 0, (size_t)n * sizeof(Limb));
    xv[0] = 1;
    steps = (uint16_t)(64 * n);
    while (steps--) {
        carry = 0;
        for (i = 0; i < n; i++) {
            v = xv[i];
            xv[i] = (v << 1) | carry;
            carry = v >> 31;
        }
        if (carry || BnCmp(xv, mt->m, n) >= 0) BnSub(xv, xv, mt->m, n);
    }
    return 1;
}

void MontFree(Mont *mt)
{
    if (mt->m) TlsFree(mt->m);          /* m and rr share one block */
    if (mt->t) TlsFree(mt->t);
    memset(mt, 0, sizeof(*mt));
}

void MontMul(const Mont *mt, Limb *out, const Limb *a, const Limb *b)
{
    uint16_t n = mt->n, i, j;
    Limb *t = mt->t;
    const Limb *m = mt->m;
    uint32_t c, c2, s, mm;

    for (j = 0; j < (uint16_t)(n + 2); j++) t[j] = 0;
    for (i = 0; i < n; i++) {
        /* t += a * b[i] */
        c = BnMulAddRow(t, a, b[i], n);
        s = t[n] + c;
        t[n] = s;
        t[n + 1] = (s < c);

        /* t += m * mm makes limb 0 zero; then drop it (divide by 2^32) */
        mm = t[0] * mt->m0inv;
        c = BnMulAddRow(t, m, mm, n);
        s = t[n] + c;
        c2 = (s < c);
        for (j = 0; (uint16_t)(j + 1) < n; j++) t[j] = t[j + 1];
        t[n - 1] = s;
        t[n] = t[n + 1] + c2;
    }
    /* result is t[0..n] < 2m; subtract m once if needed */
    {
        int ge = (t[n] != 0);
        if (!ge) {
            j = n;
            while (j--) {
                if (t[j] != m[j]) { ge = t[j] > m[j]; break; }
                if (j == 0) ge = 1;                      /* equal */
            }
        }
        if (ge) {
            uint32_t borrow = 0, d, nb;
            for (i = 0; i < n; i++) {
                d = t[i] - m[i];
                nb = (t[i] < m[i]);
                out[i] = d - borrow;
                nb |= (d < borrow);
                borrow = nb;
            }
        } else {
            for (i = 0; i < n; i++) out[i] = t[i];
        }
    }
}

void MontExp(const Mont *mt, Limb *out, const Limb *baseMont,
             const uint8_t *expBE, uint16_t expLen)
{
    uint16_t n = mt->n, i;
    int8_t bit;
    int started = 0;
    Limb *onePlain;

    onePlain = (Limb *)TlsAlloc((uint32_t)n * sizeof(Limb));
    if (onePlain == NULL) { memset(out, 0, (size_t)n * sizeof(Limb)); return; }
    memset(onePlain, 0, (size_t)n * sizeof(Limb));
    onePlain[0] = 1;
    MontMul(mt, out, onePlain, mt->rr);                     /* 1 in Montgomery form */
    TlsFree(onePlain);

    for (i = 0; i < expLen; i++) {
        for (bit = 7; bit >= 0; bit--) {
            int set = (expBE[i] >> bit) & 1;
            if (started) MontMul(mt, out, out, out);
            if (set) {
                MontMul(mt, out, out, baseMont);
                started = 1;
            }
        }
    }
}

void MontAddMod(const Mont *mt, Limb *r, const Limb *a, const Limb *b)
{
    Limb carry = BnAdd(r, a, b, mt->n);
    if (carry || BnCmp(r, mt->m, mt->n) >= 0) BnSub(r, r, mt->m, mt->n);
}

void MontSubMod(const Mont *mt, Limb *r, const Limb *a, const Limb *b)
{
    Limb borrow = BnSub(r, a, b, mt->n);
    if (borrow) BnAdd(r, r, mt->m, mt->n);
}
