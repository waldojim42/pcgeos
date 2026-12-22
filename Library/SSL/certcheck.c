/* certcheck.c - server certificate chain validation (see certcheck.h) */
#include "tlsport.h"
#include "certcheck.h"

#define MAX_CERTS 8
#define MAX_DEPTH 7
#define SPKI_MAX 640
/* No machine running this has a clock older than the code. 2026-12-01 */
#ifdef SSL_TRACE
void SslTraceNum(const char *what, long v);
#define CTRACE(w, v) SslTraceNum(w, (long)(v))
#else
#define CTRACE(w, v)
#endif
#define CLOCK_FLOOR 1796083200UL

const char *CertReasonText(uint8_t r)
{
    switch (r) {
    case CERT_OK: return "ok";
    case CERT_BAD_FORMAT: return "certificate could not be read or uses an unsupported algorithm";
    case CERT_HOST_MISMATCH: return "certificate is for a different host name";
    case CERT_EXPIRED: return "certificate has expired";
    case CERT_NOT_YET_VALID: return "certificate is not valid yet";
    case CERT_CLOCK_WRONG: return "the computer's date is wrong";
    case CERT_UNTRUSTED: return "certificate is not signed by a trusted authority";
    case CERT_BAD_SIGNATURE: return "a certificate signature is invalid";
    case CERT_NOT_ALLOWED: return "certificate is not allowed for this use";
    case CERT_PROOF_FAILED: return "server could not prove it owns the certificate";
    }
    return "unknown";
}

static uint32_t Be24(const uint8_t *p) { return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2]; }

static int TimeOk(CertCtx *cx, const X509 *c, uint32_t now)
{
    if (now < c->notBefore) { cx->reason = CERT_NOT_YET_VALID; return 0; }
    if (now > c->notAfter) { cx->reason = CERT_EXPIRED; return 0; }
    return 1;
}

static int NameEq(const X509 *a, const X509 *b)
{
    return a->subjectLen == b->issuerLen && memcmp(a->subject, b->issuer, a->subjectLen) == 0;
}

int TlsCertCheckChain(void *ctx, const char *serverName,
                      const uint8_t *certMsg, uint32_t certLen, uint16_t sigAlg,
                      const uint8_t *sig, uint32_t sigLen,
                      const uint8_t transcriptHash[32])
{
    CertCtx *cx = (CertCtx *)ctx;
    X509 *c = NULL;
    uint8_t *spki = NULL, used[MAX_CERTS];
    uint8_t content[64 + 33 + 1 + 32];
    uint32_t now = TlsNow(), p, listLen, n = 0, certEnd;
    uint16_t i, nth;
    uint8_t depth, below = 0, trusted = 0;
    int cur, ok = 0;

    cx->reason = CERT_BAD_FORMAT;
    c = (X509 *)TlsAlloc(sizeof(X509) * MAX_CERTS);
    spki = (uint8_t *)TlsAlloc(SPKI_MAX);
    if (c == NULL || spki == NULL) goto out;

    /* Certificate message: context<1>, certificate_list<3>{ cert<3>, ext<2> }... */
    if (certLen < 4) goto out;
    p = 1 + certMsg[0];
    if (p + 3 > certLen) goto out;
    listLen = Be24(certMsg + p); p += 3;
    if (p + listLen != certLen) goto out;
    while (p < certLen) {
        uint32_t cl, el;
        if (n == MAX_CERTS || p + 3 > certLen) goto out;
        cl = Be24(certMsg + p); p += 3;
        if (cl == 0 || p + cl + 2 > certLen) goto out;
        if (!X509Parse(&c[n], certMsg + p, cl)) goto out;
        p += cl;
        el = ((uint32_t)certMsg[p] << 8) | certMsg[p + 1]; p += 2;
        if (p + el > certLen) goto out;
        p += el;
        n++;
    }
    certEnd = p;
    (void)certEnd;
    if (n == 0) goto out;

    /* the clock must be plausible, else every date check would be noise */
    if (now < CLOCK_FLOOR) { cx->reason = CERT_CLOCK_WRONG; goto out; }

    for (i = 0; i < n; i++)
        if (c[i].critUnknown || c[i].critNameConstraints) { cx->reason = CERT_NOT_ALLOWED; goto out; }

    /* leaf: name, purpose, dates */
    if (!X509MatchHost(&c[0], serverName)) { cx->reason = CERT_HOST_MISMATCH; goto out; }
    if (c[0].version != 3) goto out;
    if (c[0].hasEku && !c[0].ekuServerAuth) { cx->reason = CERT_NOT_ALLOWED; goto out; }
    if (c[0].hasKeyUsage && !(c[0].keyUsage & KU_DIGITAL_SIGNATURE)) { cx->reason = CERT_NOT_ALLOWED; goto out; }
    if (!TimeOk(cx, &c[0], now)) goto out;

    /* proof of possession: the signature over the handshake transcript */
    memset(content, 0x20, 64);
    memcpy(content + 64, "TLS 1.3, server CertificateVerify", 33);
    content[97] = 0;
    memcpy(content + 98, transcriptHash, 32);
    CTRACE("cert: chain length", n);
    CTRACE("cert: sigAlg", sigAlg);
    CTRACE("cert: key type", c[0].key.type);
    CTRACE("cert: key point len", c[0].key.pointLen);
    CTRACE("cert: sigLen", sigLen);
    CTRACE("cert: hash0", ((long)transcriptHash[0] << 8) | transcriptHash[1]);
    CTRACE("cert: sig0", ((long)sig[0] << 8) | sig[1]);
    if (!TlsVerifyScheme(&c[0].key, sigAlg, content, sizeof(content), sig, sigLen)) {
        cx->reason = CERT_PROOF_FAILED;
        goto out;
    }

    CTRACE("cert: leaf proof ok", 1);
    /* walk up to a trusted root */
    memset(used, 0, sizeof(used));
    used[0] = 1;
    cur = 0;
    cx->reason = CERT_UNTRUSTED;
    CTRACE("chain: walk start", n);
    for (depth = 0; depth < MAX_DEPTH && !trusted; depth++) {
        int found = 0;
        uint8_t sawBadSig = 0;

        for (nth = 0; ; nth++) {
            int sl = CertRootLookup(cx->lookupUser, c[cur].issuer, c[cur].issuerLen, nth, spki, SPKI_MAX);
            PubKey pk;
            if (sl == 0) break;
            if (!X509ParseSpki(&pk, spki, (uint32_t)sl)) continue;
            CTRACE("chain: root candidate", nth);
            if (X509VerifySig(&c[cur], &pk)) { trusted = 1; found = 1; break; }
            sawBadSig = 1;
        }
        if (trusted) break;
        for (i = 1; i < n && !found; i++) {
            if (used[i] || !NameEq(&c[i], &c[cur])) continue;
            if (c[i].version != 3 || !c[i].hasBasic || !c[i].isCa) continue;
            if (c[i].hasKeyUsage && !(c[i].keyUsage & KU_KEY_CERT_SIGN)) continue;
            if (c[i].pathLen >= 0 && below > c[i].pathLen) continue;
            CTRACE("chain: intermediate", i);
            if (!X509VerifySig(&c[cur], &c[i].key)) { sawBadSig = 1; continue; }
            CTRACE("chain: intermediate ok", i);
            if (!TimeOk(cx, &c[i], now)) goto out;
            used[i] = 1;
            cur = i;
            below++;
            found = 1;
        }
        if (!found) {
            cx->reason = sawBadSig ? CERT_BAD_SIGNATURE : CERT_UNTRUSTED;
            goto out;
        }
    }
    if (!trusted) { cx->reason = CERT_UNTRUSTED; goto out; }
    cx->reason = CERT_OK;
    ok = 1;
out:
    if (c) TlsFree(c);
    if (spki) TlsFree(spki);
    return ok;
}

/* ---- root store in memory ---- */

int RootStoreMemLookup(void *user, const uint8_t *subject, uint16_t subjectLen,
                       uint16_t nth, uint8_t *spki, uint16_t spkiCap)
{
    const RootStoreMem *rs = (const RootStoreMem *)user;
    const uint8_t *p = rs->data, *end = rs->data + rs->len;
    uint16_t count, i;

    if (rs->len < 12 || memcmp(p, "TLSROOT1", 8) != 0) return 0;
    count = (uint16_t)(((uint16_t)p[8] << 8) | p[9]);
    p += 12;
    for (i = 0; i < count; i++) {
        uint16_t sl, kl;
        if (end - p < 4) return 0;
        sl = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
        kl = (uint16_t)(((uint16_t)p[2] << 8) | p[3]);
        p += 4;
        if ((uint32_t)(end - p) < (uint32_t)sl + kl) return 0;
        if (sl == subjectLen && memcmp(p, subject, sl) == 0) {
            if (nth == 0) {
                if (kl > spkiCap) return 0;
                memcpy(spki, p + sl, kl);
                return kl;
            }
            nth--;
        }
        p += sl + kl;
    }
    return 0;
}
