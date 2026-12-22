/* x509.c - DER walking and certificate fields */
#include "tlsport.h"
#include "x509.h"
#include "rsa.h"
#include "ecdsa.h"

/* ---- DER ---- */

static int DerRead(const uint8_t **pp, const uint8_t *end, uint8_t *tag,
                   const uint8_t **val, uint32_t *vlen)
{
    const uint8_t *p = *pp;
    uint32_t l, hdr = 2;
    uint8_t nb, i;

    if (end - p < 2) return 0;
    *tag = p[0];
    l = p[1];
    if (l & 0x80) {
        nb = (uint8_t)(l & 0x7f);
        if (nb == 0 || nb > 3 || end - p < 2 + nb) return 0;
        l = 0;
        for (i = 0; i < nb; i++) l = (l << 8) | p[2 + i];
        hdr = 2 + nb;
    }
    if ((uint32_t)(end - p) < hdr || (uint32_t)(end - p) - hdr < l) return 0;
    *val = p + hdr;
    *vlen = l;
    *pp = p + hdr + l;
    return 1;
}

/* Expect a specific tag */
static int DerExpect(const uint8_t **pp, const uint8_t *end, uint8_t want,
                     const uint8_t **val, uint32_t *vlen)
{
    uint8_t tag;
    if (!DerRead(pp, end, &tag, val, vlen) || tag != want) return 0;
    return 1;
}

/* ---- OIDs (content bytes) ---- */

static int OidIs(const uint8_t *v, uint32_t l, const uint8_t *oid, uint8_t n)
{
    return l == n && memcmp(v, oid, n) == 0;
}

static const uint8_t OidRsa[9]      = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01};
static const uint8_t OidRsa256[9]   = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b};
static const uint8_t OidRsa384[9]   = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0c};
static const uint8_t OidRsa512[9]   = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0d};
static const uint8_t OidEcKey[7]    = {0x2a,0x86,0x48,0xce,0x3d,0x02,0x01};
static const uint8_t OidP256[8]     = {0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
static const uint8_t OidP384[5]     = {0x2b,0x81,0x04,0x00,0x22};
static const uint8_t OidEcdsa256[8] = {0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02};
static const uint8_t OidEcdsa384[8] = {0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x03};
static const uint8_t OidEcdsa512[8] = {0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x04};
static const uint8_t OidBasic[3]    = {0x55,0x1d,0x13};
static const uint8_t OidKeyUsage[3] = {0x55,0x1d,0x0f};
static const uint8_t OidSan[3]      = {0x55,0x1d,0x11};
static const uint8_t OidEku[3]      = {0x55,0x1d,0x25};
static const uint8_t OidSki[3]      = {0x55,0x1d,0x0e};
static const uint8_t OidAki[3]      = {0x55,0x1d,0x23};
static const uint8_t OidPolicies[3] = {0x55,0x1d,0x20};
static const uint8_t OidCrlDp[3]    = {0x55,0x1d,0x1f};
static const uint8_t OidNameCons[3] = {0x55,0x1d,0x1e};
static const uint8_t OidAia[8]      = {0x2b,0x06,0x01,0x05,0x05,0x07,0x01,0x01};
static const uint8_t OidSct[10]     = {0x2b,0x06,0x01,0x04,0x01,0xd6,0x79,0x02,0x04,0x02};
static const uint8_t OidServerAuth[8] = {0x2b,0x06,0x01,0x05,0x05,0x07,0x03,0x01};
static const uint8_t OidAnyEku[4]   = {0x55,0x1d,0x25,0x00};

static uint8_t SigAlgFromOid(const uint8_t *v, uint32_t l)
{
    if (OidIs(v, l, OidRsa256, 9)) return SIG_RSA_SHA256;
    if (OidIs(v, l, OidRsa384, 9)) return SIG_RSA_SHA384;
    if (OidIs(v, l, OidRsa512, 9)) return SIG_RSA_SHA512;
    if (OidIs(v, l, OidEcdsa256, 8)) return SIG_ECDSA_SHA256;
    if (OidIs(v, l, OidEcdsa384, 8)) return SIG_ECDSA_SHA384;
    if (OidIs(v, l, OidEcdsa512, 8)) return SIG_ECDSA_SHA512;
    return SIG_NONE;
}

/* ---- time ---- */

static int Dig2(const uint8_t *p, uint8_t *out)
{
    if (p[0] < '0' || p[0] > '9' || p[1] < '0' || p[1] > '9') return 0;
    *out = (uint8_t)((p[0] - '0') * 10 + (p[1] - '0'));
    return 1;
}

/* days since 1970-01-01 of a civil date (Howard Hinnant's algorithm) */
static uint32_t DaysFromCivil(uint32_t y, uint32_t m, uint32_t d)
{
    uint32_t era, yoe, doy, doe;
    y -= m <= 2;
    era = y / 400;
    yoe = y - era * 400;
    doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static int ParseTime(uint8_t tag, const uint8_t *v, uint32_t l, uint32_t *out)
{
    uint8_t a, b, mo, d, h, mi, s = 0;
    uint32_t year;

    if (tag == 0x17) {                              /* UTCTime YYMMDDHHMM[SS]Z */
        if (l != 13 && l != 11) return 0;
        if (!Dig2(v, &a) || !Dig2(v + 2, &mo) || !Dig2(v + 4, &d) ||
            !Dig2(v + 6, &h) || !Dig2(v + 8, &mi)) return 0;
        if (l == 13 && !Dig2(v + 10, &s)) return 0;
        if (v[l - 1] != 'Z') return 0;
        year = a < 50 ? 2000UL + a : 1900UL + a;
    } else if (tag == 0x18) {                       /* GeneralizedTime */
        if (l != 15) return 0;
        if (!Dig2(v, &a) || !Dig2(v + 2, &b) || !Dig2(v + 4, &mo) || !Dig2(v + 6, &d) ||
            !Dig2(v + 8, &h) || !Dig2(v + 10, &mi) || !Dig2(v + 12, &s)) return 0;
        if (v[14] != 'Z') return 0;
        year = (uint32_t)a * 100 + b;
    } else return 0;
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return 0;
    if (year >= 2106) { *out = 0xFFFFFFFFUL; return 1; }     /* "never expires" */
    *out = DaysFromCivil(year, mo, d) * 86400UL + h * 3600UL + mi * 60UL + s;
    return 1;
}

/* ---- public keys ---- */

int X509ParseSpki(PubKey *k, const uint8_t *der, uint32_t len)
{
    const uint8_t *p = der, *end = der + len, *seq, *alg, *bits, *oid, *par;
    uint32_t seqL, algL, bitsL, oidL, parL;
    const uint8_t *q, *qe, *iv;
    uint32_t il;
    uint8_t tag;

    memset(k, 0, sizeof(*k));
    if (!DerExpect(&p, end, 0x30, &seq, &seqL)) return 0;
    p = seq; end = seq + seqL;
    if (!DerExpect(&p, end, 0x30, &alg, &algL)) return 0;
    if (!DerExpect(&p, end, 0x03, &bits, &bitsL) || bitsL < 2 || bits[0] != 0) return 0;
    bits++; bitsL--;
    q = alg; qe = alg + algL;
    if (!DerExpect(&q, qe, 0x06, &oid, &oidL)) return 0;
    if (OidIs(oid, oidL, OidRsa, 9)) {
        const uint8_t *rs = bits, *re = bits + bitsL, *body;
        uint32_t bl;
        if (!DerExpect(&rs, re, 0x30, &body, &bl)) return 0;
        q = body; qe = body + bl;
        if (!DerExpect(&q, qe, 0x02, &iv, &il)) return 0;
        k->n = iv; k->nLen = (uint16_t)il;
        if (il > 600) return 0;
        if (!DerExpect(&q, qe, 0x02, &iv, &il)) return 0;
        k->e = iv; k->eLen = (uint16_t)il;
        if (il > 8) return 0;
        k->type = KEY_RSA;
        return 1;
    }
    if (OidIs(oid, oidL, OidEcKey, 7)) {
        if (!DerRead(&q, qe, &tag, &par, &parL) || tag != 0x06) return 0;
        if (OidIs(par, parL, OidP256, 8)) k->type = KEY_P256;
        else if (OidIs(par, parL, OidP384, 5)) k->type = KEY_P384;
        else return 0;
        if (bitsL != (k->type == KEY_P256 ? 65U : 97U) || bits[0] != 4) return 0;
        k->point = bits;
        k->pointLen = (uint16_t)bitsL;
        return 1;
    }
    return 0;
}

/* ---- the certificate ---- */

static int ParseExtensions(X509 *c, const uint8_t *p, const uint8_t *end)
{
    const uint8_t *ext, *e2, *oid, *val, *crit, *inner, *ie, *s, *sb, *z, *ze, *v;
    uint32_t extL, oidL, valL, critL, sl, vl;

    while (p < end) {
        int critical = 0;
        if (!DerExpect(&p, end, 0x30, &ext, &extL)) return 0;
        e2 = ext;
        if (!DerExpect(&e2, ext + extL, 0x06, &oid, &oidL)) return 0;
        if (e2 < ext + extL && *e2 == 0x01) {
            if (!DerExpect(&e2, ext + extL, 0x01, &crit, &critL) || critL != 1) return 0;
            critical = crit[0] != 0;
        }
        if (!DerExpect(&e2, ext + extL, 0x04, &val, &valL) || e2 != ext + extL) return 0;
        inner = val; ie = val + valL;

        if (OidIs(oid, oidL, OidBasic, 3)) {
            s = inner;
            if (!DerExpect(&s, ie, 0x30, &sb, &sl)) return 0;
            c->hasBasic = 1;
            c->pathLen = -1;
            z = sb; ze = sb + sl;
            if (z < ze && *z == 0x01) {
                if (!DerExpect(&z, ze, 0x01, &v, &vl) || vl != 1) return 0;
                c->isCa = v[0] != 0;
            }
            if (z < ze) {
                if (!DerExpect(&z, ze, 0x02, &v, &vl) || vl != 1) return 0;
                c->pathLen = v[0];
            }
        } else if (OidIs(oid, oidL, OidKeyUsage, 3)) {
            s = inner;
            if (!DerExpect(&s, ie, 0x03, &sb, &sl) || sl < 2) return 0;
            c->hasKeyUsage = 1;
            c->keyUsage = 0;
            if (sb[1] & 0x80) c->keyUsage |= KU_DIGITAL_SIGNATURE;   /* bit 0 */
            if (sb[1] & 0x04) c->keyUsage |= KU_KEY_CERT_SIGN;       /* bit 5 */
        } else if (OidIs(oid, oidL, OidSan, 3)) {
            s = inner;
            if (!DerExpect(&s, ie, 0x30, &sb, &sl)) return 0;
            c->san = sb; c->sanLen = (uint16_t)sl;
        } else if (OidIs(oid, oidL, OidEku, 3)) {
            s = inner;
            if (!DerExpect(&s, ie, 0x30, &sb, &sl)) return 0;
            c->hasEku = 1;
            z = sb; ze = sb + sl;
            while (z < ze) {
                if (!DerExpect(&z, ze, 0x06, &v, &vl)) return 0;
                if (OidIs(v, vl, OidServerAuth, 8) || OidIs(v, vl, OidAnyEku, 4))
                    c->ekuServerAuth = 1;
            }
        } else if (OidIs(oid, oidL, OidNameCons, 3)) {
            if (critical) c->critNameConstraints = 1;
        } else if (OidIs(oid, oidL, OidSki, 3) || OidIs(oid, oidL, OidAki, 3) ||
                   OidIs(oid, oidL, OidPolicies, 3) || OidIs(oid, oidL, OidCrlDp, 3) ||
                   OidIs(oid, oidL, OidAia, 8) || OidIs(oid, oidL, OidSct, 10)) {
            /* understood and not needed */
        } else if (critical) {
            c->critUnknown = 1;
        }
    }
    return 1;
}

int X509Parse(X509 *c, const uint8_t *der, uint32_t len)
{
    const uint8_t *p = der, *end = der + len, *cert, *q, *qe, *tbsStart, *tbs, *v, *sa, *sa2;
    uint32_t certL, tbsL, vl, saL, sa2L;
    uint8_t tag;
    const uint8_t *tbsEnd, *item, *ee;
    uint32_t il;

    memset(c, 0, sizeof(*c));
    c->pathLen = -1;
    if (!DerExpect(&p, end, 0x30, &cert, &certL) || p != end) return 0;
    q = cert; qe = cert + certL;
    tbsStart = q;
    if (!DerExpect(&q, qe, 0x30, &tbs, &tbsL)) return 0;
    c->tbs = tbsStart;
    c->tbsLen = (uint32_t)(q - tbsStart);
    if (!DerExpect(&q, qe, 0x30, &sa, &saL)) return 0;
    if (!DerExpect(&q, qe, 0x03, &v, &vl) || vl < 2 || v[0] != 0 || q != qe) return 0;
    c->sig = v + 1; c->sigLen = (uint16_t)(vl - 1);
    if (vl > 1000) return 0;
    {
        const uint8_t *a = sa, *ao; uint32_t al;
        if (!DerExpect(&a, sa + saL, 0x06, &ao, &al)) return 0;
        c->sigAlg = SigAlgFromOid(ao, al);
        if (c->sigAlg == SIG_NONE) return 0;
    }

    q = tbs; tbsEnd = tbs + tbsL;
    c->version = 1;
    if (q < tbsEnd && *q == 0xA0) {
        const uint8_t *vi;
        if (!DerExpect(&q, tbsEnd, 0xA0, &item, &il)) return 0;
        vi = item;
        if (!DerExpect(&vi, item + il, 0x02, &v, &vl) || vl != 1) return 0;
        c->version = (uint8_t)(v[0] + 1);
    }
    if (!DerExpect(&q, tbsEnd, 0x02, &v, &vl)) return 0;                  /* serial */
    if (!DerExpect(&q, tbsEnd, 0x30, &sa2, &sa2L)) return 0;              /* signature alg */
    if (sa2L != saL || memcmp(sa2, sa, saL) != 0) return 0;
    {   /* issuer */
        const uint8_t *s = q;
        if (!DerExpect(&q, tbsEnd, 0x30, &v, &vl)) return 0;
        c->issuer = s; c->issuerLen = (uint16_t)(q - s);
    }
    {   /* validity */
        const uint8_t *vb; uint32_t vbl, tl;
        const uint8_t *tv, *tp;
        if (!DerExpect(&q, tbsEnd, 0x30, &vb, &vbl)) return 0;
        tp = vb;
        if (!DerRead(&tp, vb + vbl, &tag, &tv, &tl) || !ParseTime(tag, tv, tl, &c->notBefore)) return 0;
        if (!DerRead(&tp, vb + vbl, &tag, &tv, &tl) || !ParseTime(tag, tv, tl, &c->notAfter)) return 0;
    }
    {   /* subject */
        const uint8_t *s = q;
        if (!DerExpect(&q, tbsEnd, 0x30, &v, &vl)) return 0;
        c->subject = s; c->subjectLen = (uint16_t)(q - s);
    }
    {   /* SubjectPublicKeyInfo */
        const uint8_t *s = q;
        if (!DerExpect(&q, tbsEnd, 0x30, &v, &vl)) return 0;
        if (!X509ParseSpki(&c->key, s, (uint32_t)(q - s))) return 0;
    }
    while (q < tbsEnd) {
        if (!DerRead(&q, tbsEnd, &tag, &item, &il)) return 0;
        if (tag == 0xA3) {
            const uint8_t *s = item, *sb; uint32_t sl;
            if (!DerExpect(&s, item + il, 0x30, &sb, &sl)) return 0;
            ee = sb + sl;
            if (!ParseExtensions(c, sb, ee)) return 0;
        } else if (tag != 0xA1 && tag != 0xA2) {
            return 0;
        }
    }
    return 1;
}

/* ---- signatures ---- */

static uint8_t HashOfSig(uint8_t s)
{
    switch (s) {
    case SIG_RSA_SHA256: case SIG_ECDSA_SHA256: return HASH_SHA256;
    case SIG_RSA_SHA384: case SIG_ECDSA_SHA384: return HASH_SHA384;
    default: return HASH_SHA512;
    }
}

static int VerifyHashed(const PubKey *key, uint8_t isRsa, uint8_t isPss, uint8_t hashAlg,
                        const uint8_t *hash, const uint8_t *sig, uint32_t sigLen)
{
    uint8_t hl = HashLen(hashAlg);

    if (sigLen > 1024) return 0;
    if (isRsa) {
        if (key->type != KEY_RSA) return 0;
        return isPss ? RsaVerifyPss(key->n, key->nLen, key->e, key->eLen, hashAlg, hash, sig, (uint16_t)sigLen)
                     : RsaVerifyPkcs1(key->n, key->nLen, key->e, key->eLen, hashAlg, hash, sig, (uint16_t)sigLen);
    }
    if (key->type == KEY_P256)
        return EcdsaVerifyDer(EC_P256, key->point, key->pointLen, hash, hl, sig, (uint16_t)sigLen);
    if (key->type == KEY_P384)
        return EcdsaVerifyDer(EC_P384, key->point, key->pointLen, hash, hl, sig, (uint16_t)sigLen);
    return 0;
}

int X509VerifySig(const X509 *c, const PubKey *key)
{
    uint8_t alg = HashOfSig(c->sigAlg), hash[HASH_MAX_LEN];
    HashCtx h;
    uint8_t isRsa = c->sigAlg >= SIG_RSA_SHA256 && c->sigAlg <= SIG_RSA_SHA512;

    HashInit(&h, alg);
    HashUpdate(&h, c->tbs, c->tbsLen);
    HashFinal(&h, hash);
    return VerifyHashed(key, isRsa, 0, alg, hash, c->sig, c->sigLen);
}

int TlsVerifyScheme(const PubKey *key, uint16_t scheme, const uint8_t *data, uint32_t dataLen,
                    const uint8_t *sig, uint32_t sigLen)
{
    uint8_t alg, isRsa, hash[HASH_MAX_LEN];
    HashCtx h;

    switch (scheme) {
    case 0x0403: alg = HASH_SHA256; isRsa = 0; if (key->type != KEY_P256) return 0; break;
    case 0x0503: alg = HASH_SHA384; isRsa = 0; if (key->type != KEY_P384) return 0; break;
    case 0x0804: alg = HASH_SHA256; isRsa = 1; break;     /* rsa_pss_rsae_* */
    case 0x0805: alg = HASH_SHA384; isRsa = 1; break;
    case 0x0806: alg = HASH_SHA512; isRsa = 1; break;
    default: return 0;
    }
    HashInit(&h, alg);
    HashUpdate(&h, data, dataLen);
    HashFinal(&h, hash);
    return VerifyHashed(key, isRsa, isRsa, alg, hash, sig, sigLen);
}

/* ---- host names ---- */

static char Lower(char ch) { return (ch >= 'A' && ch <= 'Z') ? (char)(ch + 32) : ch; }

static int ParseIpv4(const char *s, uint8_t out[4])
{
    uint8_t i;
    for (i = 0; i < 4; i++) {
        uint32_t v = 0; uint8_t digits = 0;
        while (*s >= '0' && *s <= '9') { v = v * 10 + (uint32_t)(*s - '0'); s++; digits++; if (v > 255) return 0; }
        if (!digits) return 0;
        out[i] = (uint8_t)v;
        if (i < 3) { if (*s != '.') return 0; s++; }
    }
    return *s == 0;
}

static int NameMatches(const uint8_t *pat, uint16_t pl, const char *host)
{
    uint16_t hl = (uint16_t)TlsStrLen(host), i;

    if (pl == 0 || hl == 0) return 0;
    if (pat[pl - 1] == '.') pl--;                 /* trailing dot */
    if (pl >= 2 && pat[0] == '*' && pat[1] == '.') {
        /* wildcard stands for exactly one whole left-most label */
        uint16_t dot = 0;
        while (dot < hl && host[dot] != '.') dot++;
        if (dot == 0 || dot >= hl) return 0;
        pat += 1; pl--;                            /* ".example.com" */
        host += dot; hl = (uint16_t)(hl - dot);
        if (pl < 3) return 0;                      /* *.com style is not allowed */
    }
    if (pl != hl) return 0;
    for (i = 0; i < pl; i++) if (Lower((char)pat[i]) != Lower(host[i])) return 0;
    for (i = 0; i < pl; i++) if (pat[i] == '*') return 0;   /* no other wildcards */
    return 1;
}

int X509MatchHost(const X509 *c, const char *host)
{
    const uint8_t *p = c->san, *end = c->san + c->sanLen, *v;
    uint32_t vl;
    uint8_t tag, ip[4];
    int isIp = ParseIpv4(host, ip);

    if (c->san == NULL) return 0;                 /* no SAN: refuse (CN is not used) */
    while (p < end) {
        if (!DerRead(&p, end, &tag, &v, &vl)) return 0;
        if (tag == 0x82 && !isIp && NameMatches(v, (uint16_t)vl, host)) return 1;
        if (tag == 0x87 && isIp && vl == 4 && memcmp(v, ip, 4) == 0) return 1;
    }
    return 0;
}
