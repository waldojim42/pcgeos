/*
 * bn.h - big numbers for RSA and elliptic curves.
 *
 * Numbers are little-endian arrays of 16-bit limbs. All modular work uses
 * Montgomery multiplication so a limb product (< 2^32) never overflows the
 * 32-bit accumulator. Only public values are processed (signature checks),
 * so none of this is constant-time.
 */
#ifndef BN_H
#define BN_H

#include "tlscrypt.h"
#include "tls13.h"      /* TlsAlloc / TlsFree */

typedef uint16_t Limb;
#define BN_MAX_LIMBS 256            /* 4096 bits */

typedef struct {
    uint16_t n;                     /* limbs in the modulus */
    Limb *m;                        /* modulus */
    Limb *rr;                       /* R^2 mod m, R = 2^(16n) */
    uint32_t *t;                    /* scratch for MontMul, n + 2 words */
    Limb m0inv;                     /* -m^-1 mod 2^16 */
} Mont;

/* modulus must be odd and > 1. Returns 1 on success, 0 on bad input / no memory */
int  MontSetup(Mont *mt, const uint8_t *modBE, uint16_t modLen);
void MontFree(Mont *mt);

void BnFromBytes(Limb *out, uint16_t n, const uint8_t *be, uint16_t len);
void BnToBytes(uint8_t *out, uint16_t outLen, const Limb *a, uint16_t n);
int  BnCmp(const Limb *a, const Limb *b, uint16_t n);       /* -1, 0, 1 */
int  BnIsZero(const Limb *a, uint16_t n);
Limb BnAdd(Limb *r, const Limb *a, const Limb *b, uint16_t n);   /* carry out */
Limb BnSub(Limb *r, const Limb *a, const Limb *b, uint16_t n);   /* borrow out */
uint16_t BnBits(const Limb *a, uint16_t n);                 /* index of top set bit + 1 */

/* out = a * b / R mod m. out may alias a or b. */
void MontMul(const Mont *mt, Limb *out, const Limb *a, const Limb *b);
/* out = base^exp (both in Montgomery form for base, result too). out != base */
void MontExp(const Mont *mt, Limb *out, const Limb *baseMont,
             const uint8_t *expBE, uint16_t expLen);
/* modular add / sub, inputs < m */
void MontAddMod(const Mont *mt, Limb *r, const Limb *a, const Limb *b);
void MontSubMod(const Mont *mt, Limb *r, const Limb *a, const Limb *b);

#endif
