/*
 * x509.h - just enough X.509 (RFC 5280) to check a TLS server's chain.
 * Supports RSA and ECDSA (P-256/P-384) keys and signatures with SHA-256/384/512.
 * Everything points into the caller's DER buffers; nothing is copied.
 */
#ifndef X509_H
#define X509_H

#include "tlscrypt.h"

#define KEY_NONE 0
#define KEY_RSA  1
#define KEY_P256 2
#define KEY_P384 3

typedef struct {
    uint8_t type;
    const uint8_t *n, *e;           /* RSA: big-endian, as in the DER */
    uint16_t nLen, eLen;
    const uint8_t *point;           /* EC: 04 || X || Y */
    uint16_t pointLen;
} PubKey;

#define SIG_NONE 0
#define SIG_RSA_SHA256 1
#define SIG_RSA_SHA384 2
#define SIG_RSA_SHA512 3
#define SIG_ECDSA_SHA256 4
#define SIG_ECDSA_SHA384 5
#define SIG_ECDSA_SHA512 6

#define KU_DIGITAL_SIGNATURE 0x0001
#define KU_KEY_CERT_SIGN     0x0004

typedef struct {
    const uint8_t *tbs; uint32_t tbsLen;        /* the signed part, with header */
    const uint8_t *issuer; uint16_t issuerLen;  /* Name TLV */
    const uint8_t *subject; uint16_t subjectLen;
    uint32_t notBefore, notAfter;               /* Unix time, UTC */
    PubKey key;
    uint8_t sigAlg;
    const uint8_t *sig; uint16_t sigLen;
    uint8_t version;                            /* 1..3 */
    uint8_t hasBasic, isCa;
    int16_t pathLen;                            /* -1 = none */
    uint8_t hasKeyUsage; uint16_t keyUsage;
    uint8_t hasEku, ekuServerAuth;
    const uint8_t *san; uint16_t sanLen;        /* GeneralNames contents */
    uint8_t critUnknown;                        /* unknown critical extension */
    uint8_t critNameConstraints;
} X509;

/* Returns 1 on success. Fails on anything malformed or unsupported. */
int X509Parse(X509 *c, const uint8_t *der, uint32_t len);
/* Parse a SubjectPublicKeyInfo (used for the root store too) */
int X509ParseSpki(PubKey *k, const uint8_t *der, uint32_t len);
/* Does the signature on c verify under key? */
int X509VerifySig(const X509 *c, const PubKey *key);
/* Verify a raw signature over a hash with a public key (TLS CertificateVerify).
 * tlsSigAlg is the TLS SignatureScheme (0x0403, 0x0503, 0x0804..0x0806). */
int TlsVerifyScheme(const PubKey *key, uint16_t tlsSigAlg,
                    const uint8_t *data, uint32_t dataLen,
                    const uint8_t *sig, uint32_t sigLen);

/* RFC 6125 style: SAN dNSName with a leftmost-label wildcard, or iPAddress */
int X509MatchHost(const X509 *c, const char *host);

#endif
