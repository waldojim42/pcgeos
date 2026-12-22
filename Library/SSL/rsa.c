/* rsa.c - RSASSA-PKCS1-v1_5 and RSASSA-PSS verification (RFC 8017) */
#include "tlsport.h"
#include "bn.h"
#include "rsa.h"

#define RSA_MIN_BITS 2048

static const uint8_t PrefixSha256[19] = {
    0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20 };
static const uint8_t PrefixSha384[19] = {
    0x30,0x41,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02,0x05,0x00,0x04,0x30 };
static const uint8_t PrefixSha512[19] = {
    0x30,0x51,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03,0x05,0x00,0x04,0x40 };

/* em = sig^e mod n as k bytes (k = modulus length in bytes). Returns k, or 0. */
static uint16_t PublicOp(const uint8_t *n, uint16_t nLen, const uint8_t *e, uint16_t eLen,
                         const uint8_t *sig, uint16_t sigLen, uint8_t *em, uint16_t emCap)
{
    Mont mt;
    Limb *s = NULL, *sm = NULL, *r = NULL;
    uint16_t k, limbs, bits;
    uint32_t eVal = 0;
    uint16_t i;

    while (nLen && n[0] == 0) { n++; nLen--; }
    while (eLen && e[0] == 0) { e++; eLen--; }
    if (nLen == 0 || eLen == 0 || eLen > 4) return 0;
    for (i = 0; i < eLen; i++) eVal = (eVal << 8) | e[i];
    if (eVal < 3 || !(eVal & 1)) return 0;
    k = nLen;
    if (sigLen != k || k > emCap) return 0;
    if (!MontSetup(&mt, n, nLen)) return 0;
    limbs = mt.n;
    bits = BnBits(mt.m, limbs);
    if (bits < RSA_MIN_BITS) { MontFree(&mt); return 0; }

    s = (Limb *)TlsAlloc((uint32_t)limbs * 3 * sizeof(Limb));
    if (s == NULL) { MontFree(&mt); return 0; }
    sm = s + limbs; r = sm + limbs;
    BnFromBytes(s, limbs, sig, sigLen);
    if (BnCmp(s, mt.m, limbs) >= 0) { TlsFree(s); MontFree(&mt); return 0; }
    MontMul(&mt, sm, s, mt.rr);                 /* to Montgomery form */
    MontExp(&mt, r, sm, e, eLen);
    {                                            /* back to plain: multiply by 1 */
        Limb *one = s;                           /* reuse s */
        memset(one, 0, (size_t)limbs * sizeof(Limb));
        one[0] = 1;
        MontMul(&mt, r, r, one);
    }
    BnToBytes(em, k, r, limbs);
    TlsFree(s);
    MontFree(&mt);
    return k;
}

int RsaVerifyPkcs1(const uint8_t *n, uint16_t nLen, const uint8_t *e, uint16_t eLen,
                   uint8_t hashAlg, const uint8_t *hash,
                   const uint8_t *sig, uint16_t sigLen)
{
    uint8_t *em, *want;
    const uint8_t *prefix;
    uint16_t k, hl = HashLen(hashAlg), tLen, i;
    int ok;

    if (hl == 0) return 0;
    prefix = hashAlg == HASH_SHA256 ? PrefixSha256 :
             hashAlg == HASH_SHA384 ? PrefixSha384 : PrefixSha512;
    while (nLen && n[0] == 0) { n++; nLen--; }
    em = (uint8_t *)TlsAlloc((uint32_t)nLen * 2);
    if (em == NULL) return 0;
    want = em + nLen;
    k = PublicOp(n, nLen, e, eLen, sig, sigLen, em, nLen);
    if (k == 0) { TlsFree(em); return 0; }

    /* 00 01 FF..FF 00 DigestInfo */
    tLen = (uint16_t)(19 + hl);
    memset(want, 0xFF, k);
    want[0] = 0; want[1] = 1;
    want[k - tLen - 1] = 0;
    memcpy(want + k - tLen, prefix, 19);
    memcpy(want + k - hl, hash, hl);
    ok = (k >= tLen + 11);
    for (i = 0; i < k; i++) if (em[i] != want[i]) ok = 0;
    TlsFree(em);
    return ok;
}

/* MGF1 (RFC 8017 B.2.1): mask = Hash(seed||0) || Hash(seed||1) ... */
static void Mgf1(uint8_t alg, const uint8_t *seed, uint16_t seedLen,
                 uint8_t *mask, uint16_t maskLen)
{
    uint8_t digest[HASH_MAX_LEN], ctr[4];
    uint16_t hl = HashLen(alg), done = 0, take;
    uint32_t counter = 0;
    HashCtx h;

    while (done < maskLen) {
        ctr[0] = (uint8_t)(counter >> 24); ctr[1] = (uint8_t)(counter >> 16);
        ctr[2] = (uint8_t)(counter >> 8);  ctr[3] = (uint8_t)counter;
        HashInit(&h, alg);
        HashUpdate(&h, seed, seedLen);
        HashUpdate(&h, ctr, 4);
        HashFinal(&h, digest);
        take = (uint16_t)(maskLen - done);
        if (take > hl) take = hl;
        memcpy(mask + done, digest, take);
        done = (uint16_t)(done + take);
        counter++;
    }
}

int RsaVerifyPss(const uint8_t *n, uint16_t nLen, const uint8_t *e, uint16_t eLen,
                 uint8_t hashAlg, const uint8_t *hash,
                 const uint8_t *sig, uint16_t sigLen)
{
    uint8_t *em, *db, mp[8 + HASH_MAX_LEN + HASH_MAX_LEN], h2[HASH_MAX_LEN];
    uint16_t k, hl = HashLen(hashAlg), emLen, dbLen, modBits, emBits, i, topBits;
    uint8_t first;
    HashCtx hc;
    int ok = 0;

    if (hl == 0) return 0;
    while (nLen && n[0] == 0) { n++; nLen--; }
    if (nLen == 0) return 0;
    for (first = n[0], modBits = (uint16_t)((nLen - 1) * 8); first; first >>= 1) modBits++;
    em = (uint8_t *)TlsAlloc((uint32_t)nLen * 2);
    if (em == NULL) return 0;
    db = em + nLen;
    k = PublicOp(n, nLen, e, eLen, sig, sigLen, em, nLen);
    if (k == 0) { TlsFree(em); return 0; }

    emBits = (uint16_t)(modBits - 1);
    emLen = (uint16_t)((emBits + 7) / 8);
    if (emLen < k) { /* leading byte(s) must be zero when emLen == k - 1 */
        for (i = 0; i < (uint16_t)(k - emLen); i++) if (em[i] != 0) goto done;
    }
    {
        uint8_t *emp = em + (k - emLen);
        if (emLen < (uint16_t)(2 * hl + 2)) goto done;
        if (emp[emLen - 1] != 0xBC) goto done;
        dbLen = (uint16_t)(emLen - hl - 1);
        topBits = (uint16_t)(8 * emLen - emBits);
        if (topBits && (emp[0] >> (8 - topBits))) goto done;
        Mgf1(hashAlg, emp + dbLen, hl, db, dbLen);
        for (i = 0; i < dbLen; i++) db[i] ^= emp[i];
        if (topBits) db[0] &= (uint8_t)(0xFF >> topBits);
        /* DB = 00..00 01 salt, with salt as long as the hash */
        for (i = 0; i < (uint16_t)(dbLen - hl - 1); i++) if (db[i] != 0) goto done;
        if (db[dbLen - hl - 1] != 1) goto done;
        memset(mp, 0, 8);
        memcpy(mp + 8, hash, hl);
        memcpy(mp + 8 + hl, db + dbLen - hl, hl);
        HashInit(&hc, hashAlg);
        HashUpdate(&hc, mp, (uint32_t)(8 + 2 * hl));
        HashFinal(&hc, h2);
        ok = TlsMemEq(h2, emp + dbLen, hl);
    }
done:
    TlsFree(em);
    return ok;
}
