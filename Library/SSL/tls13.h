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

/*
 * The connection is reached through two platform routines, called directly
 * (never through a function pointer: in GEOS a pointer into a movable code
 * resource cannot be called).  conn is whatever the platform passed to TlsNew.
 *
 *   TlsNetSend: send all the bytes; 1 on success, 0 on failure.
 *   TlsNetRecv: receive 1..max bytes; returns the count, 0 on end of stream,
 *     TLS_RECV_TIMEOUT when nothing arrived in time (the caller may call
 *     again), other <0 on error.  idleOk is set while waiting for the first
 *     byte of a record on an idle connection: a short wait is wanted then,
 *     a patient one otherwise.
 */
int     TlsNetSend(void *conn, const uint8_t *data, uint32_t len);
int32_t TlsNetRecv(void *conn, uint8_t *buf, uint32_t max, int idleOk);

#define TLS_RECV_TIMEOUT (-100)   /* returned by TlsNetRecv only */

#define TLS_OK            0
#define TLS_ERR_IO       (-1)
#define TLS_ERR_PROTOCOL (-2)
#define TLS_ERR_ALERT    (-3)   /* the server sent a fatal alert */
#define TLS_ERR_CERT     (-4)   /* certificate not accepted */
#define TLS_ERR_MEM      (-5)
#define TLS_ERR_EOF      (-6)   /* TCP closed between records, no close_notify */
#define TLS_ERR_AGAIN    (-7)   /* TlsRead only: no complete record yet, call again */

#define TLS_MAX_IDLE 180        /* consecutive TLS_RECV_TIMEOUTs before a stalled peer is dropped */

#define TLS_FLAG_INSECURE 1     /* TESTING ONLY: accept any certificate */

typedef struct Tls Tls;

Tls *TlsNew(void *conn, const char *serverName, uint8_t flags);

/* Check the server's certificate with TlsCertCheckChain (certcheck.h), using
 * this context.  Without one the handshake fails unless TLS_FLAG_INSECURE. */
void TlsSetCertCtx(Tls *t, void *certCtx);
int  TlsHandshake(Tls *t);                              /* TLS_OK or error */
int  TlsWrite(Tls *t, const uint8_t *data, uint32_t len);  /* TLS_OK or error */
/* >0 bytes, 0 = server closed cleanly, <0 error */
int32_t TlsRead(Tls *t, uint8_t *buf, uint32_t max);
void TlsClose(Tls *t);                    /* sends close_notify, frees all */

#endif
