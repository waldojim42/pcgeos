/* bn.c - Montgomery big numbers on 16-bit limbs (see bn.h) */
#include "tlsport.h"
#include "bn.h"

void BnFromBytes(Limb *out, uint16_t n, const uint8_t *be, uint16_t len)
{
    uint16_t i;
    memset(out, 0, (size_t)n * sizeof(Limb));
    for (i = 0; i < len; i++) {
        uint16_t pos = (uint16_t)(len - 1 - i);         /* byte weight 256^i */
        if ((uint16_t)(i >> 1) >= n) break;             /* caller trims to fit */
        out[i >> 1] |= (Limb)((uint32_t)be[pos] << ((i & 1) ? 8 : 0));
    }
}

void BnToBytes(uint8_t *out, uint16_t outLen, const Limb *a, uint16_t n)
{
    uint16_t i;
    for (i = 0; i < outLen; i++) {
        uint16_t limb = (uint16_t)(i >> 1);
        uint8_t v = 0;
        if (limb < n) v = (uint8_t)((a[limb] >> ((i & 1) ? 8 : 0)) & 0xFF);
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
    uint32_t c = 0;
    uint16_t i;
    for (i = 0; i < n; i++) {
        c += (uint32_t)a[i] + (uint32_t)b[i];
        r[i] = (Limb)(c & 0xFFFF);
        c >>= 16;
    }
    return (Limb)c;
}

Limb BnSub(Limb *r, const Limb *a, const Limb *b, uint16_t n)
{
    uint32_t borrow = 0, d;
    uint16_t i;
    for (i = 0; i < n; i++) {
        d = (uint32_t)a[i] - (uint32_t)b[i] - borrow;
        r[i] = (Limb)(d & 0xFFFF);
        borrow = (d >> 16) & 1;
    }
    return (Limb)borrow;
}

uint16_t BnBits(const Limb *a, uint16_t n)
{
    uint16_t i = n, b;
    while (i && a[i - 1] == 0) i--;
    if (i == 0) return 0;
    b = 16;
    while (!(a[i - 1] & (1u << (b - 1)))) b--;
    return (uint16_t)((i - 1) * 16 + b);
}

int MontSetup(Mont *mt, const uint8_t *modBE, uint16_t modLen)
{
    uint16_t n, i, steps;
    uint32_t x;
    Limb *xv;

    memset(mt, 0, sizeof(*mt));
    while (modLen && modBE[0] == 0) { modBE++; modLen--; }
    if (modLen == 0 || modLen > BN_MAX_LIMBS * 2) return 0;
    if (!(modBE[modLen - 1] & 1)) return 0;                 /* must be odd */
    n = (uint16_t)((modLen + 1) / 2);
    mt->n = n;
    mt->m = (Limb *)TlsAlloc((uint32_t)n * 2 * sizeof(Limb));
    mt->rr = mt->m ? mt->m + n : NULL;
    mt->t = (uint32_t *)TlsAlloc((uint32_t)(n + 2) * sizeof(uint32_t));
    if (mt->m == NULL || mt->t == NULL) { MontFree(mt); return 0; }
    BnFromBytes(mt->m, n, modBE, modLen);
    if (n == 1 && mt->m[0] <= 1) { MontFree(mt); return 0; }

    /* m0inv: Newton iteration for the inverse of m[0] mod 2^16 */
    x = mt->m[0];
    for (i = 0; i < 4; i++) x = (x * (2UL - (uint32_t)mt->m[0] * x)) & 0xFFFFUL;
    mt->m0inv = (Limb)((0UL - x) & 0xFFFFUL);

    /* R^2 mod m by doubling 1, 32n times */
    xv = mt->rr;
    memset(xv, 0, (size_t)n * sizeof(Limb));
    xv[0] = 1;
    steps = (uint16_t)(32 * n);
    while (steps--) {
        uint32_t carry = 0, v;
        for (i = 0; i < n; i++) {
            v = ((uint32_t)xv[i] << 1) | carry;
            xv[i] = (Limb)(v & 0xFFFF);
            carry = v >> 16;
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
    uint32_t *t = mt->t, s, c, bi, mm;
    const Limb *m = mt->m;

    for (j = 0; j < (uint16_t)(n + 2); j++) t[j] = 0;
    for (i = 0; i < n; i++) {
        bi = b[i];
        c = 0;
        for (j = 0; j < n; j++) {
            s = t[j] + (uint32_t)a[j] * bi + c;
            t[j] = s & 0xFFFF;
            c = s >> 16;
        }
        s = t[n] + c;
        t[n] = s & 0xFFFF;
        t[n + 1] = s >> 16;

        mm = (t[0] * (uint32_t)mt->m0inv) & 0xFFFF;
        s = t[0] + mm * (uint32_t)m[0];
        c = s >> 16;
        for (j = 1; j < n; j++) {
            s = t[j] + mm * (uint32_t)m[j] + c;
            t[j - 1] = s & 0xFFFF;
            c = s >> 16;
        }
        s = t[n] + c;
        t[n - 1] = s & 0xFFFF;
        c = s >> 16;
        t[n] = t[n + 1] + c;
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
            uint32_t borrow = 0, d;
            for (i = 0; i < n; i++) {
                d = t[i] - (uint32_t)m[i] - borrow;
                out[i] = (Limb)(d & 0xFFFF);
                borrow = (d >> 16) & 1;
            }
        } else {
            for (i = 0; i < n; i++) out[i] = (Limb)t[i];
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
