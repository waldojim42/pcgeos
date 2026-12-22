/*
 * certcheck.h - decide whether to trust a TLS server's certificate chain.
 *
 * Checks, in order: the host name against the leaf's subjectAltName; that the
 * server holds the leaf's private key (CertificateVerify); the chain up to a
 * trusted root, with validity dates, CA flags, key usage and path length; and
 * the signature of every link. Revocation (CRL / OCSP) is NOT checked and
 * name constraints are not enforced (a chain using them is refused).
 */
#ifndef CERTCHECK_H
#define CERTCHECK_H

#include "tls13.h"
#include "x509.h"

/* Supplies the trusted roots (the platform provides it, and it is called
 * directly, not through a pointer): the nth root whose subject name equals the
 * given DER Name. Copies its SubjectPublicKeyInfo to spki and returns the
 * length, or 0 when there is no nth match.  user is CertCtx.lookupUser. */
int CertRootLookup(void *user, const uint8_t *subject, uint16_t subjectLen,
                   uint16_t nth, uint8_t *spki, uint16_t spkiCap);

#define CERT_OK            0
#define CERT_BAD_FORMAT    1    /* undecodable or unsupported certificate */
#define CERT_HOST_MISMATCH 2
#define CERT_EXPIRED       3
#define CERT_NOT_YET_VALID 4
#define CERT_CLOCK_WRONG   5    /* the machine's date is not plausible */
#define CERT_UNTRUSTED     6    /* no path to a trusted root */
#define CERT_BAD_SIGNATURE 7
#define CERT_NOT_ALLOWED   8    /* wrong key usage, not a CA, name constraints... */
#define CERT_PROOF_FAILED  9    /* CertificateVerify did not check out */

typedef struct {
    void *lookupUser;
    uint8_t reason;             /* set to a CERT_* code by the check */
} CertCtx;

/* A TlsCertCheck for TlsSetCertCheck: pass a CertCtx as the user pointer */
int TlsCertCheckChain(void *ctx, const char *serverName,
                      const uint8_t *certMsg, uint32_t certLen, uint16_t sigAlg,
                      const uint8_t *sig, uint32_t sigLen,
                      const uint8_t transcriptHash[32]);

const char *CertReasonText(uint8_t reason);

/* Root store held in memory (the ROOTS.DAT format of tools/build_rootstore.py) */
typedef struct { const uint8_t *data; uint32_t len; } RootStoreMem;
int RootStoreMemLookup(void *user, const uint8_t *subject, uint16_t subjectLen,
                       uint16_t nth, uint8_t *spki, uint16_t spkiCap);

#endif
