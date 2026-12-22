/* tls13.c - TLS 1.3 client handshake and record layer (RFC 8446) */
#include "tlsport.h"

/* Everyone else sees Tls as an incomplete type; the GEOS linker rejects a type
 * that is complete in one object file and not in another, so inside this file
 * it has a different name. */
#define Tls TlsImpl
#include "tls13.h"
#include "certcheck.h"

#define REC_MAX_CT   (16384UL + 256)   /* largest ciphertext a peer may send */
#define SEND_FRAG    1024              /* we send small records: less memory */
#define RECORD_LIMIT 4097              /* what we ask servers to keep to (record_size_limit) */
#define HS_MAX       65535UL           /* refuse bigger handshake messages */

#define CT_CCS       20
#define CT_ALERT     21
#define CT_HANDSHAKE 22
#define CT_APPDATA   23

#define HS_CLIENT_HELLO   1
#define HS_SERVER_HELLO   2
#define HS_NEW_TICKET     4
#define HS_ENC_EXT        8
#define HS_CERT          11
#define HS_CERT_REQUEST  13
#define HS_CERT_VERIFY   15
#define HS_FINISHED      20
#define HS_KEY_UPDATE    24

#ifdef SSL_TRACE
void SslTraceNum(const char *what, long v);
#define HTRACE(w, v) SslTraceNum(w, (long)(v))
#else
#define HTRACE(w, v)
#endif

struct Tls {
    void *conn;
    char serverName[256];
    uint8_t idleOk;                        /* TlsRead may return TLS_ERR_AGAIN */
    uint8_t flags;
    void *certCtx;

    uint8_t cKey[32], cIv[12], sKey[32], sIv[12];
    uint8_t cSecret[32], sSecret[32];      /* current traffic secrets */
    uint32_t cSeqLo, cSeqHi, sSeqLo, sSeqHi;
    uint8_t cEnc, sEnc;                    /* record protection on? */

    Sha256 transcript;

    uint8_t *rbuf;                         /* one received record, sized to fit it */
    uint32_t rcap;
    uint16_t rlen, rpos;
    uint8_t rtype;
    uint8_t *sbuf;                         /* one record being sent */

    uint8_t *hbuf;                         /* handshake reassembly */
    uint32_t hcap, hlen, hpos;

    uint8_t closed;
    uint8_t noCompact;                     /* handshake: keep messages where they are */
};

/* ------------------------------------------------------------------ */
/* key helpers                                                        */

static void SetKeys(const uint8_t secret[32], uint8_t key[32], uint8_t iv[12])
{
    HkdfExpandLabel(secret, "key", NULL, 0, key, 32);
    HkdfExpandLabel(secret, "iv", NULL, 0, iv, 12);
}

static void MakeNonce(uint8_t nonce[12], const uint8_t iv[12],
                      uint32_t seqHi, uint32_t seqLo)
{
    uint16_t i;
    memcpy(nonce, iv, 12);
    for (i = 0; i < 4; i++) {
        nonce[11 - i] ^= (uint8_t)(seqLo >> (8 * i));
        nonce[7 - i]  ^= (uint8_t)(seqHi >> (8 * i));
    }
}

static void HashSnapshot(const Sha256 *c, uint8_t out[32])
{
    Sha256 copy = *c;
    Sha256Final(&copy, out);
}

/* ------------------------------------------------------------------ */
/* transport                                                          */

static int SendAll(Tls *t, const uint8_t *p, uint32_t n)
{
    return TlsNetSend(t->conn, p, n) ? TLS_OK : TLS_ERR_IO;
}

/* atBoundary: the first byte starts a record, so an orderly end of stream
 * there is TLS_ERR_EOF (a peer that skipped close_notify), not a fault */
static int RecvExact(Tls *t, uint8_t *p, uint32_t n, int atBoundary)
{
    uint16_t idle = 0;
    int first = atBoundary;

    while (n) {
        int32_t got = TlsNetRecv(t->conn, p, n, first && t->idleOk);
        if (got == TLS_RECV_TIMEOUT) {
            /* an idle connection between records is fine for TlsRead, which
             * hands control back; anywhere else the peer has stalled */
            if (first && t->idleOk) return TLS_ERR_AGAIN;
            if (++idle > TLS_MAX_IDLE) return TLS_ERR_IO;
            continue;
        }
        idle = 0;
        if (got == 0 && atBoundary) return TLS_ERR_EOF;
        if (got <= 0) return TLS_ERR_IO;
        atBoundary = 0;
        first = 0;
        p += got;
        n -= (uint32_t)got;
    }
    return TLS_OK;
}

/* ------------------------------------------------------------------ */
/* record layer                                                       */

/* Send one record of at most SEND_FRAG bytes of content */
static int SendRecord1(Tls *t, uint8_t type, const uint8_t *data, uint16_t len)
{
    uint8_t *s = t->sbuf;
    uint16_t outLen;

    if (!t->cEnc) {
        s[0] = type; s[1] = 3; s[2] = 3;
        s[3] = (uint8_t)(len >> 8); s[4] = (uint8_t)len;
        memcpy(s + 5, data, len);
        return SendAll(t, s, (uint32_t)len + 5);
    } else {
        uint8_t nonce[12];
        uint8_t *inner = s + 5;

        memcpy(inner, data, len);
        inner[len] = type;
        outLen = (uint16_t)(len + 1 + 16);
        s[0] = CT_APPDATA; s[1] = 3; s[2] = 3;
        s[3] = (uint8_t)(outLen >> 8); s[4] = (uint8_t)outLen;
        MakeNonce(nonce, t->cIv, t->cSeqHi, t->cSeqLo);
        if (++t->cSeqLo == 0) t->cSeqHi++;
        ChaChaPolyEncrypt(t->cKey, nonce, s, 5, inner, (uint32_t)len + 1, inner);
        return SendAll(t, s, (uint32_t)outLen + 5);
    }
}

static int SendRecord(Tls *t, uint8_t type, const uint8_t *data, uint32_t len)
{
    int rc;
    if (t->sbuf == NULL) {
        t->sbuf = (uint8_t *)TlsAlloc(5 + SEND_FRAG + 1 + 16);
        if (t->sbuf == NULL) return TLS_ERR_MEM;
    }
    do {
        uint16_t n = len > SEND_FRAG ? SEND_FRAG : (uint16_t)len;
        rc = SendRecord1(t, type, data, n);
        if (rc != TLS_OK) return rc;
        data += n; len -= n;
    } while (len);
    return TLS_OK;
}

/* Read the next record into rbuf. Sets rtype / rlen / rpos. Skips the
 * middlebox-compatibility change_cipher_spec records. */
/* make rbuf able to hold len bytes: no bigger than the record needs, so
 * a small machine pays for a big record only when the server sends one */
static int RecEnsure(Tls *t, uint32_t len)
{
    uint32_t cap;

    if (t->rbuf && t->rcap >= len && (t->rcap <= 2048 || len > t->rcap / 2))
        return TLS_OK;
    if (t->rbuf) { TlsFree(t->rbuf); t->rbuf = NULL; t->rcap = 0; }
    t->rlen = t->rpos = 0;
    cap = len < 512 ? 512 : len;
    t->rbuf = (uint8_t *)TlsAlloc(cap);
    if (t->rbuf == NULL) return TLS_ERR_MEM;
    t->rcap = cap;
    return TLS_OK;
}

static int RecvRecord(Tls *t)
{
    uint8_t h[5];
    uint32_t len;
    int rc;

    for (;;) {
        rc = RecvExact(t, h, 5, 1);
        if (rc != TLS_OK) return rc;
        len = ((uint32_t)h[3] << 8) | h[4];
        if (len > REC_MAX_CT) return TLS_ERR_PROTOCOL;
        rc = RecEnsure(t, len);
        if (rc != TLS_OK) return rc;
        rc = RecvExact(t, t->rbuf, len, 0);
        if (rc != TLS_OK) return rc;

        if (h[0] == CT_CCS) {
            if (len == 1 && t->rbuf[0] == 1) continue;
            return TLS_ERR_PROTOCOL;
        }
        if (!t->sEnc) {
            if (len > 16384) return TLS_ERR_PROTOCOL;
            t->rtype = h[0];
            t->rlen = (uint16_t)len;
            t->rpos = 0;
            return TLS_OK;
        } else {
            uint8_t nonce[12];
            if (h[0] != CT_APPDATA || len < 17) return TLS_ERR_PROTOCOL;
            MakeNonce(nonce, t->sIv, t->sSeqHi, t->sSeqLo);
            if (++t->sSeqLo == 0) t->sSeqHi++;
            if (!ChaChaPolyDecrypt(t->sKey, nonce, h, 5, t->rbuf, len, t->rbuf))
                return TLS_ERR_PROTOCOL;
            len -= 16;
            while (len > 0 && t->rbuf[len - 1] == 0) len--;   /* padding */
            if (len == 0) return TLS_ERR_PROTOCOL;
            t->rtype = t->rbuf[len - 1];
            len--;
            if (len > 16384) return TLS_ERR_PROTOCOL;
            t->rlen = (uint16_t)len;
            t->rpos = 0;
            return TLS_OK;
        }
    }
}

static int AlertResult(Tls *t)
{
    /* rbuf holds level, description */
    if (t->rlen >= 2 && t->rbuf[1] == 0) { t->closed = 1; return TLS_OK; }
    return TLS_ERR_ALERT;
}

static void SendAlert(Tls *t, uint8_t level, uint8_t desc)
{
    uint8_t a[2];
    a[0] = level; a[1] = desc;
    SendRecord(t, CT_ALERT, a, 2);
}

/* ------------------------------------------------------------------ */
/* handshake message reassembly                                       */

static int HsEnsure(Tls *t, uint32_t need)
{
    uint8_t *nb;
    uint32_t cap;

    if (t->hpos && !t->noCompact) {        /* compact */
        memmove(t->hbuf, t->hbuf + t->hpos, t->hlen - t->hpos);
        t->hlen -= t->hpos;
        t->hpos = 0;
    }
    need += t->hpos;                       /* not compacted: bytes before hpos still occupy space */
    if (need <= t->hcap) return TLS_OK;
    cap = need < 2048 ? 2048 : need;
    nb = (uint8_t *)TlsAlloc(cap);
    if (nb == NULL) return TLS_ERR_MEM;
    if (t->hbuf) { memcpy(nb, t->hbuf, t->hlen); TlsFree(t->hbuf); }
    t->hbuf = nb;
    t->hcap = cap;
    return TLS_OK;
}

/* Get the next whole handshake message. *msg points at the 4 byte header. */
static int NextHs(Tls *t, uint8_t *type, uint8_t **msg, uint32_t *bodyLen)
{
    int rc;

    for (;;) {
        uint32_t avail = t->hlen - t->hpos;
        if (avail >= 4) {
            uint8_t *m = t->hbuf + t->hpos;
            uint32_t bl = ((uint32_t)m[1] << 16) | ((uint32_t)m[2] << 8) | m[3];
            if (bl > HS_MAX) return TLS_ERR_PROTOCOL;
            if (avail >= 4 + bl) {
                *type = m[0];
                *msg = m;
                *bodyLen = bl;
                t->hpos += 4 + bl;         /* consumed; bytes stay valid */
                return TLS_OK;
            }
            rc = HsEnsure(t, 4 + bl);
            if (rc != TLS_OK) return rc;
        }
        rc = RecvRecord(t);
        if (rc != TLS_OK) return rc;
        if (t->rtype == CT_ALERT) { AlertResult(t); return TLS_ERR_ALERT; }
        if (t->rtype != CT_HANDSHAKE) return TLS_ERR_PROTOCOL;
        rc = HsEnsure(t, t->hlen - t->hpos + t->rlen);
        if (rc != TLS_OK) return rc;
        memcpy(t->hbuf + t->hlen, t->rbuf, t->rlen);
        t->hlen += t->rlen;
        /* the record now lives in hbuf: give its buffer back (up to 4 KB) */
        TlsFree(t->rbuf); t->rbuf = NULL; t->rcap = 0; t->rlen = t->rpos = 0;
    }
}

/* ------------------------------------------------------------------ */
/* ClientHello                                                        */

static uint32_t Put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
    return 2;
}

static int LooksLikeIp(const char *s)
{
    uint16_t dots = 0;
    for (; *s; s++) {
        if (*s == ':') return 1;
        if (*s == '.') dots++;
        else if (*s < '0' || *s > '9') return 0;
    }
    return dots == 3;
}

static uint32_t BuildClientHello(Tls *t, uint8_t *out, const uint8_t pub[32],
                                 const uint8_t sessId[32])
{
    uint8_t *p = out, *extLen;
    uint16_t nameLen = (uint16_t)TlsStrLen(t->serverName);
    uint8_t *start;

    p[0] = HS_CLIENT_HELLO;
    p += 4;                                /* length filled in at the end */
    start = p;
    *p++ = 3; *p++ = 3;                    /* legacy_version */
    TlsRandom(p, 32); p += 32;
    *p++ = 32; memcpy(p, sessId, 32); p += 32;
    p += Put16(p, 2); p += Put16(p, 0x1303);    /* TLS_CHACHA20_POLY1305_SHA256 */
    *p++ = 1; *p++ = 0;                    /* null compression */

    extLen = p; p += 2;
    if (nameLen && !LooksLikeIp(t->serverName)) {          /* server_name */
        p += Put16(p, 0);
        p += Put16(p, (uint16_t)(nameLen + 5));
        p += Put16(p, (uint16_t)(nameLen + 3));
        *p++ = 0;
        p += Put16(p, nameLen);
        memcpy(p, t->serverName, nameLen); p += nameLen;
    }
    p += Put16(p, 43); p += Put16(p, 3);                   /* supported_versions */
    *p++ = 2; p += Put16(p, 0x0304);
    p += Put16(p, 10); p += Put16(p, 4);                   /* supported_groups */
    p += Put16(p, 2); p += Put16(p, 0x001d);
    p += Put16(p, 13); p += Put16(p, 12);                  /* signature_algorithms */
    p += Put16(p, 10);                                      /* (CertificateVerify) */
    p += Put16(p, 0x0403); p += Put16(p, 0x0503);           /* ecdsa P-256/SHA256, P-384/SHA384 */
    p += Put16(p, 0x0804); p += Put16(p, 0x0805); p += Put16(p, 0x0806);   /* rsa_pss_rsae */
    p += Put16(p, 50); p += Put16(p, 18);                  /* signature_algorithms_cert */
    p += Put16(p, 16);                                      /* (signatures on certificates) */
    p += Put16(p, 0x0403); p += Put16(p, 0x0503);
    p += Put16(p, 0x0804); p += Put16(p, 0x0805); p += Put16(p, 0x0806);
    p += Put16(p, 0x0401); p += Put16(p, 0x0501); p += Put16(p, 0x0601);   /* rsa_pkcs1 */
    p += Put16(p, 28); p += Put16(p, 2);                   /* record_size_limit */
    p += Put16(p, RECORD_LIMIT);                            /* (RFC 8449) fewer bytes to buffer */
    p += Put16(p, 51); p += Put16(p, 38);                  /* key_share */
    p += Put16(p, 36); p += Put16(p, 0x001d); p += Put16(p, 32);
    memcpy(p, pub, 32); p += 32;
    Put16(extLen, (uint16_t)(p - extLen - 2));

    {
        uint32_t bodyLen = (uint32_t)(p - start);
        out[1] = (uint8_t)(bodyLen >> 16);
        out[2] = (uint8_t)(bodyLen >> 8);
        out[3] = (uint8_t)bodyLen;
    }
    return (uint32_t)(p - out);
}

/* ------------------------------------------------------------------ */
/* ServerHello                                                        */

static const uint8_t HelloRetryRandom[32] = {
    0xCF,0x21,0xAD,0x74,0xE5,0x9A,0x61,0x11,0xBE,0x1D,0x8C,0x02,0x1E,0x65,0xB8,0x91,
    0xC2,0xA2,0x11,0x16,0x7A,0xBB,0x8C,0x5E,0x07,0x9E,0x09,0xE2,0xC8,0xA8,0x33,0x9C
};

/* body = ServerHello body. Gets the server's x25519 public value. */
static int ParseServerHello(const uint8_t *b, uint32_t n, const uint8_t sessId[32],
                            uint8_t serverPub[32])
{
    uint32_t i = 0, extEnd;
    int gotVersion = 0, gotShare = 0;

    if (n < 2 + 32 + 1) return TLS_ERR_PROTOCOL;
    if (memcmp(b + 2, HelloRetryRandom, 32) == 0) return TLS_ERR_PROTOCOL;
    i = 2 + 32;
    if (b[i] != 32 || n < i + 1 + 32 + 2 + 1 + 2) return TLS_ERR_PROTOCOL;
    if (memcmp(b + i + 1, sessId, 32) != 0) return TLS_ERR_PROTOCOL;
    i += 1 + 32;
    if (b[i] != 0x13 || b[i + 1] != 0x03) return TLS_ERR_PROTOCOL;   /* suite */
    i += 2;
    if (b[i] != 0) return TLS_ERR_PROTOCOL;                           /* compression */
    i += 1;
    extEnd = i + 2 + (((uint32_t)b[i] << 8) | b[i + 1]);
    i += 2;
    if (extEnd != n) return TLS_ERR_PROTOCOL;
    while (i + 4 <= extEnd) {
        uint16_t et = (uint16_t)(((uint16_t)b[i] << 8) | b[i + 1]);
        uint32_t el = ((uint32_t)b[i + 2] << 8) | b[i + 3];
        i += 4;
        if (i + el > extEnd) return TLS_ERR_PROTOCOL;
        if (et == 43) {
            if (el != 2 || b[i] != 3 || b[i + 1] != 4) return TLS_ERR_PROTOCOL;
            gotVersion = 1;
        } else if (et == 51) {
            if (el != 36 || b[i] != 0x00 || b[i + 1] != 0x1d ||
                b[i + 2] != 0 || b[i + 3] != 32) return TLS_ERR_PROTOCOL;
            memcpy(serverPub, b + i + 4, 32);
            gotShare = 1;
        } else {
            return TLS_ERR_PROTOCOL;       /* an extension we never offered */
        }
        i += el;
    }
    return (gotVersion && gotShare) ? TLS_OK : TLS_ERR_PROTOCOL;
}

/* ------------------------------------------------------------------ */
/* handshake driver                                                   */

static void Wipe(void *p, uint32_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

Tls *TlsNew(void *conn, const char *serverName, uint8_t flags)
{
    Tls *t = (Tls *)TlsAlloc(sizeof(Tls));
    if (t == NULL) return NULL;
    memset(t, 0, sizeof(Tls));
    t->conn = conn;
    t->flags = flags;
    if (serverName) {
        strncpy(t->serverName, serverName, sizeof(t->serverName) - 1);
    }
    return t;
}

void TlsSetCertCtx(Tls *t, void *certCtx)
{
    t->certCtx = certCtx;
}

int TlsHandshake(Tls *t)
{
    static const uint8_t ccs[6] = {20, 3, 3, 0, 1, 1};
    uint8_t priv[32], pub[32], shared[32], sessId[32];
    uint8_t zeros[32], early[32], hsSecret[32], master[32], derived[32];
    uint8_t emptyHash[32], hash[32], hashCert[32], hashApp[32];
    uint8_t cHsSecret[32], sHsSecret[32], sFinKey[32], cFinKey[32];
    uint8_t type, *msg, *body, serverPub[32];
    uint32_t certOff = 0, certLen = 0, bodyLen, chLen;
    uint16_t cvAlg = 0;
    uint8_t *cvSig = NULL;
    uint32_t cvSigLen = 0;
    uint8_t ctxLen = 0, reqCtx[255];
    int rc, certRequested = 0, sawCert = 0, sawCv = 0;
    uint8_t *ch;
    Sha256 emptyCtx;

    t->noCompact = 1;                      /* the certificate is checked where it arrived */

    /* ephemeral key and ClientHello */
    TlsRandom(priv, 32);
    X25519Base(pub, priv);
    TlsRandom(sessId, 32);
    ch = (uint8_t *)TlsAlloc(600 + TlsStrLen(t->serverName));
    if (ch == NULL) return TLS_ERR_MEM;
    chLen = BuildClientHello(t, ch, pub, sessId);
    Sha256Init(&t->transcript);
    Sha256Update(&t->transcript, ch, chLen);
    rc = SendRecord(t, CT_HANDSHAKE, ch, chLen);
    TlsFree(ch);
    if (rc != TLS_OK) goto fail;
    rc = SendAll(t, ccs, sizeof(ccs));          /* compatibility CCS */
    if (rc != TLS_OK) goto fail;

    /* ServerHello */
    rc = NextHs(t, &type, &msg, &bodyLen);
    if (rc != TLS_OK) goto fail;
    if (type != HS_SERVER_HELLO) { rc = TLS_ERR_PROTOCOL; goto fail; }
    rc = ParseServerHello(msg + 4, bodyLen, sessId, serverPub);
    if (rc != TLS_OK) goto fail;
    Sha256Update(&t->transcript, msg, 4 + bodyLen);
    if (t->hpos != t->hlen) { rc = TLS_ERR_PROTOCOL; goto fail; }  /* keys change here */

    HTRACE("hs: server hello parsed", 0);
    if (!X25519(shared, priv, serverPub)) { rc = TLS_ERR_PROTOCOL; goto fail; }
    HTRACE("hs: x25519 done", 0);
    Wipe(priv, 32);

    /* key schedule: handshake secrets */
    memset(zeros, 0, 32);
    Sha256Init(&emptyCtx);
    Sha256Final(&emptyCtx, emptyHash);
    HkdfExtract(zeros, 32, zeros, 32, early);
    HkdfExpandLabel(early, "derived", emptyHash, 32, derived, 32);
    HkdfExtract(derived, 32, shared, 32, hsSecret);
    Wipe(shared, 32);
    HashSnapshot(&t->transcript, hash);
    HkdfExpandLabel(hsSecret, "c hs traffic", hash, 32, cHsSecret, 32);
    HkdfExpandLabel(hsSecret, "s hs traffic", hash, 32, sHsSecret, 32);
    HkdfExpandLabel(sHsSecret, "finished", NULL, 0, sFinKey, 32);
    HkdfExpandLabel(cHsSecret, "finished", NULL, 0, cFinKey, 32);
    memcpy(t->sSecret, sHsSecret, 32);
    SetKeys(sHsSecret, t->sKey, t->sIv);
    t->sSeqLo = t->sSeqHi = 0;
    t->sEnc = 1;

    /* EncryptedExtensions, [CertificateRequest], Certificate, CertificateVerify, Finished */
    rc = NextHs(t, &type, &msg, &bodyLen);
    if (rc != TLS_OK) goto fail;
    if (type != HS_ENC_EXT) { rc = TLS_ERR_PROTOCOL; goto fail; }
    Sha256Update(&t->transcript, msg, 4 + bodyLen);

    for (;;) {
        rc = NextHs(t, &type, &msg, &bodyLen);
        if (rc != TLS_OK) goto fail;
        body = msg + 4;

        if (type == HS_CERT_REQUEST && !sawCert) {
            if (bodyLen < 1 || body[0] > bodyLen - 1) { rc = TLS_ERR_PROTOCOL; goto fail; }
            ctxLen = body[0];
            memcpy(reqCtx, body + 1, ctxLen);
            certRequested = 1;
            Sha256Update(&t->transcript, msg, 4 + bodyLen);
        } else if (type == HS_CERT && !sawCert) {
            certOff = (uint32_t)(body - t->hbuf);      /* stays put: no compaction yet */
            certLen = bodyLen;
            sawCert = 1;
            Sha256Update(&t->transcript, msg, 4 + bodyLen);
            HashSnapshot(&t->transcript, hashCert);
        } else if (type == HS_CERT_VERIFY && sawCert && !sawCv) {
            if (bodyLen < 4) { rc = TLS_ERR_PROTOCOL; goto fail; }
            cvAlg = (uint16_t)(((uint16_t)body[0] << 8) | body[1]);
            cvSigLen = ((uint32_t)body[2] << 8) | body[3];
            if (4 + cvSigLen != bodyLen) { rc = TLS_ERR_PROTOCOL; goto fail; }
            cvSig = (uint8_t *)TlsAlloc(cvSigLen ? cvSigLen : 1);
            if (cvSig == NULL) { rc = TLS_ERR_MEM; goto fail; }
            memcpy(cvSig, body + 4, cvSigLen);
            sawCv = 1;
            Sha256Update(&t->transcript, msg, 4 + bodyLen);
            HashSnapshot(&t->transcript, hash);     /* covers up to CertificateVerify */
        } else if (type == HS_FINISHED && sawCv) {
            uint8_t expect[32];
            if (bodyLen != 32) { rc = TLS_ERR_PROTOCOL; goto fail; }
            HmacSha256(sFinKey, 32, hash, 32, expect);
            if (!TlsMemEq(expect, body, 32)) { rc = TLS_ERR_PROTOCOL; goto fail; }
            Sha256Update(&t->transcript, msg, 4 + bodyLen);
            break;
        } else {
            rc = TLS_ERR_PROTOCOL;
            goto fail;
        }
    }
    if (t->hpos != t->hlen) { rc = TLS_ERR_PROTOCOL; goto fail; }

    /* authenticate the server (certificate hook) */
    HTRACE("hs: certificate verify start", 0);
    if (t->certCtx) {
        if (!TlsCertCheckChain(t->certCtx, t->serverName, t->hbuf + certOff, certLen, cvAlg,
                          cvSig, cvSigLen, hashCert)) { rc = TLS_ERR_CERT; goto fail; }
    } else if (!(t->flags & TLS_FLAG_INSECURE)) {
        rc = TLS_ERR_CERT;
        goto fail;
    }
    t->noCompact = 0;
    TlsFree(cvSig); cvSig = NULL;

    /* application secrets come from the transcript through server Finished */
    HashSnapshot(&t->transcript, hashApp);
    HkdfExpandLabel(hsSecret, "derived", emptyHash, 32, derived, 32);
    HkdfExtract(derived, 32, zeros, 32, master);
    Wipe(hsSecret, 32);

    /* client messages, protected with the client handshake keys */
    SetKeys(cHsSecret, t->cKey, t->cIv);
    t->cSeqLo = t->cSeqHi = 0;
    t->cEnc = 1;
    if (certRequested) {
        uint8_t m[4 + 1 + 255 + 3];
        uint32_t n = 0;
        m[0] = HS_CERT;
        m[4] = ctxLen; memcpy(m + 5, reqCtx, ctxLen);
        n = 5 + ctxLen;
        m[n++] = 0; m[n++] = 0; m[n++] = 0;     /* empty certificate_list */
        m[1] = 0; m[2] = (uint8_t)((n - 4) >> 8); m[3] = (uint8_t)(n - 4);
        Sha256Update(&t->transcript, m, n);
        rc = SendRecord(t, CT_HANDSHAKE, m, n);
        if (rc != TLS_OK) goto fail;
    }
    {
        uint8_t fin[4 + 32];
        HashSnapshot(&t->transcript, hash);
        fin[0] = HS_FINISHED; fin[1] = 0; fin[2] = 0; fin[3] = 32;
        HTRACE("hs: sending client finished", 0);
        HmacSha256(cFinKey, 32, hash, 32, fin + 4);
        rc = SendRecord(t, CT_HANDSHAKE, fin, sizeof(fin));
        if (rc != TLS_OK) goto fail;
    }

    HkdfExpandLabel(master, "c ap traffic", hashApp, 32, t->cSecret, 32);
    HkdfExpandLabel(master, "s ap traffic", hashApp, 32, t->sSecret, 32);
    Wipe(master, 32); Wipe(cHsSecret, 32); Wipe(sHsSecret, 32);
    Wipe(cFinKey, 32); Wipe(sFinKey, 32);
    SetKeys(t->cSecret, t->cKey, t->cIv);
    SetKeys(t->sSecret, t->sKey, t->sIv);
    t->cSeqLo = t->cSeqHi = t->sSeqLo = t->sSeqHi = 0;

    if (t->hbuf) { TlsFree(t->hbuf); t->hbuf = NULL; t->hcap = t->hlen = t->hpos = 0; }
    return TLS_OK;

fail:
    if (cvSig) TlsFree(cvSig);
    if (rc == TLS_ERR_PROTOCOL) SendAlert(t, 2, 10);   /* unexpected_message */
    else if (rc == TLS_ERR_CERT) SendAlert(t, 2, 42);  /* bad_certificate */
    Wipe(priv, 32);
    return rc;
}

/* ------------------------------------------------------------------ */
/* application data                                                   */

int TlsWrite(Tls *t, const uint8_t *data, uint32_t len)
{
    if (len == 0) return TLS_OK;
    return SendRecord(t, CT_APPDATA, data, len);
}

/* A post-handshake message inside one record: tickets and key updates */
static int PostHandshake(Tls *t)
{
    uint16_t i = 0;

    while (i + 4 <= t->rlen) {
        uint8_t type = t->rbuf[i];
        uint32_t bl = ((uint32_t)t->rbuf[i + 1] << 16) |
                      ((uint32_t)t->rbuf[i + 2] << 8) | t->rbuf[i + 3];
        if (i + 4 + bl > t->rlen) return TLS_ERR_PROTOCOL;  /* fragmented: unsupported */
        if (type == HS_KEY_UPDATE) {
            uint8_t req;
            if (bl != 1) return TLS_ERR_PROTOCOL;
            req = t->rbuf[i + 4];
            HkdfExpandLabel(t->sSecret, "traffic upd", NULL, 0, t->sSecret, 32);
            SetKeys(t->sSecret, t->sKey, t->sIv);
            t->sSeqLo = t->sSeqHi = 0;
            if (req == 1) {
                static const uint8_t ku[5] = {HS_KEY_UPDATE, 0, 0, 1, 0};
                int rc = SendRecord(t, CT_HANDSHAKE, ku, 5);
                if (rc != TLS_OK) return rc;
                HkdfExpandLabel(t->cSecret, "traffic upd", NULL, 0, t->cSecret, 32);
                SetKeys(t->cSecret, t->cKey, t->cIv);
                t->cSeqLo = t->cSeqHi = 0;
            }
        } else if (type != HS_NEW_TICKET) {
            return TLS_ERR_PROTOCOL;
        }
        i = (uint16_t)(i + 4 + bl);
    }
    return TLS_OK;
}

int32_t TlsRead(Tls *t, uint8_t *buf, uint32_t max)
{
    int rc;

    if (max == 0) return 0;
    t->idleOk = 1;
    for (;;) {
        if (t->rpos < t->rlen && t->rtype == CT_APPDATA) {
            uint32_t n = (uint32_t)(t->rlen - t->rpos);
            if (n > max) n = max;
            memcpy(buf, t->rbuf + t->rpos, (size_t)n);
            t->rpos = (uint16_t)(t->rpos + n);
            return (int32_t)n;
        }
        if (t->closed) return 0;
        rc = RecvRecord(t);
        if (rc != TLS_OK) {
            /* TLS_ERR_EOF: the peer closed without close_notify. The caller
             * decides if that is acceptable (e.g. the body length is known). */
            return rc;
        }
        if (t->rtype == CT_ALERT) {
            rc = AlertResult(t);
            if (rc == TLS_OK) return 0;
            return rc;
        }
        if (t->rtype == CT_HANDSHAKE) {
            rc = PostHandshake(t);
            if (rc != TLS_OK) return rc;
            t->rpos = t->rlen;
            continue;
        }
        if (t->rtype != CT_APPDATA) return TLS_ERR_PROTOCOL;
    }
}

void TlsClose(Tls *t)
{
    if (t == NULL) return;
    if (t->cEnc && !t->closed) SendAlert(t, 1, 0);      /* close_notify */
    Wipe(t->cKey, sizeof(t->cKey)); Wipe(t->sKey, sizeof(t->sKey));
    Wipe(t->cSecret, 32); Wipe(t->sSecret, 32);
    if (t->rbuf) TlsFree(t->rbuf);
    if (t->sbuf) TlsFree(t->sbuf);
    if (t->hbuf) TlsFree(t->hbuf);
    TlsFree(t);
}
