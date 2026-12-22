/*
 * tls13.h - TLS 1.3 client (RFC 8446), portable C.
 *
 * Offers one suite (TLS_CHACHA20_POLY1305_SHA256) and one group (x25519).
 * The caller supplies the transport, memory and random numbers, so the same
 * code runs on the host test rig and inside GEOS.
 *
 * Certificate checking is done by a hook (TlsSetCertCheck). With no hook the
 * handshake FAILS with TLS_ERR_CERT, unless TLS_FLAG_INSECURE is set, which
 * exists only for protocol testing.
 */
#ifndef TLS13_H
#define TLS13_H

#include "tlscrypt.h"

/* ---- supplied by the platform ---- */
void *TlsAlloc(uint32_t n);                    /* NULL when out of memory */
void  TlsFree(void *p);
void  TlsRandom(uint8_t *buf, uint32_t n);     /* cryptographically strong */
uint32_t TlsNow(void);                         /* Unix time (UTC) in seconds, 0 if the clock is unknown */

typedef struct {
    /* send all bytes; returns 1 on success, 0 on failure */
    int     (*send)(void *user, const uint8_t *data, uint32_t len);
    /* receive 1..max bytes; returns count, 0 on end of stream, <0 on error */
    int32_t (*recv)(void *user, uint8_t *buf, uint32_t max);
    void *user;
} TlsIo;

#define TLS_OK            0
#define TLS_ERR_IO       (-1)
#define TLS_ERR_PROTOCOL (-2)
#define TLS_ERR_ALERT    (-3)   /* the server sent a fatal alert */
#define TLS_ERR_CERT     (-4)   /* certificate not accepted */
#define TLS_ERR_MEM      (-5)
#define TLS_ERR_EOF      (-6)   /* TCP closed between records, no close_notify */

#define TLS_FLAG_INSECURE 1     /* TESTING ONLY: accept any certificate */

typedef struct Tls Tls;

/* Called with the Certificate message body, the CertificateVerify algorithm
 * and signature, and the transcript hash the signature covers. Return 1 to
 * accept the server, 0 to reject. */
typedef int (*TlsCertCheck)(void *user, const char *serverName,
                            const uint8_t *certMsg, uint32_t certLen,
                            uint16_t sigAlg,
                            const uint8_t *sig, uint32_t sigLen,
                            const uint8_t transcriptHash[32]);

Tls *TlsNew(const TlsIo *io, const char *serverName, uint8_t flags);
void TlsSetCertCheck(Tls *t, TlsCertCheck fn, void *user);
int  TlsHandshake(Tls *t);                              /* TLS_OK or error */
int  TlsWrite(Tls *t, const uint8_t *data, uint32_t len);  /* TLS_OK or error */
/* >0 bytes, 0 = server closed cleanly, <0 error */
int32_t TlsRead(Tls *t, uint8_t *buf, uint32_t max);
void TlsClose(Tls *t);                    /* sends close_notify, frees all */

#endif
