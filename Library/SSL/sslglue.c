/***********************************************************************
 *
 * PROJECT:	SSL library (TLS 1.3 client)
 * FILE:	sslglue.c
 *
 * DESCRIPTION:
 *	The SSL_* interface of CInclude/ssl.h, implemented on the portable
 *	TLS 1.3 client in tls13.c.  Everything the portable code needs from
 *	the machine is supplied here: sockets, memory, the clock, random
 *	numbers and the trusted root file.  Nothing depends on the emulator
 *	host interface.
 *
 *	The TLS code keeps arrays on the stack, and callers (HTTP threads)
 *	have small stacks, so all TLS work runs on one worker thread with a
 *	large stack.  The exported routines hand a request to it and wait.
 *
 ***********************************************************************/

#include <geos.h>
#include <resource.h>
#include <geode.h>
#include <heap.h>
#include <library.h>
#include <thread.h>
#include <sem.h>
#include <sysstats.h>
#include <timer.h>
#include <timedate.h>
#include <file.h>
#include <Ansi/string.h>
#include <Ansi/stdlib.h>
#define SOCKET_C_API
#include <socket.goh>
#include "ssl.h"
#include "tlscrypt.h"
#include "tls13.h"
#include "certcheck.h"

#ifndef SSL_WORKER_PRIO
#define SSL_WORKER_PRIO PRIORITY_HIGH
#endif
#ifndef SSL_WORKER_STACK
#define SSL_WORKER_STACK 8192
#endif
#define SSL_RECV_TICKS   30             /* half a second per attempt when a record is under way */
#define SSL_RECV_CHUNK   16384
#define ROOTS_FILE       _TEXT("SSLROOTS.DAT")    /* in SP_PRIVATE_DATA */
#define SEED_FILE        _TEXT("SSLSEED.DAT")     /* in SP_PRIVATE_DATA */

/* ---- debugging aid: -DSSL_TRACE appends progress marks to SSLLOG.TXT ---- */

#ifdef SSL_TRACE
static void Trace(const char *msg)
{
    FileHandle fh;
    word n = (word)TlsStrLen(msg);

    FilePushDir();
    FileSetStandardPath(SP_PRIVATE_DATA);
    fh = FileOpen(_TEXT("SSLLOG.TXT"), FILE_ACCESS_RW | FILE_DENY_W);
    if (!fh) fh = FileCreate(_TEXT("SSLLOG.TXT"), FILE_CREATE_TRUNCATE | FILE_ACCESS_RW | FILE_DENY_W, 0);
    if (fh) {
        FilePos(fh, 0L, FILE_POS_END);
        FileWrite(fh, msg, n, TRUE);
        FileWrite(fh, "\r\n", 2, TRUE);
        FileClose(fh, TRUE);
    }
    FilePopDir();
}
void SslTraceNum(const char *what, long v)
{
    char buf[64];
    word i = 0, j;
    unsigned long u = (unsigned long)v, tk = (unsigned long)TimerGetCount();
    static const char hex[] = "0123456789ABCDEF";

    while (what[i] && i < 30) { buf[i] = what[i]; i++; }
    buf[i++] = '=';
    for (j = 0; j < 8; j++) buf[i++] = hex[(u >> (28 - 4 * j)) & 15];
    buf[i++] = ' '; buf[i++] = '@';                  /* clock ticks (1/60 s) */
    for (j = 0; j < 8; j++) buf[i++] = hex[(tk >> (28 - 4 * j)) & 15];
    buf[i] = 0;
    Trace(buf);
}
#define TRACE(s) Trace(s)
#define STACK_PAINT()
#define STACK_REPORT(w)
#define TRACEN(w, v) SslTraceNum(w, (long)(v))
#else
#define TRACE(s)
#define TRACEN(w, v)
#define STACK_PAINT()
#define STACK_REPORT(w)
#endif

/* ---- what an SSL * is ---- */

typedef struct {
    Socket   sock;
    char     host[256];
    Tls     *tls;
    CertCtx  cc;
    FileHandle roots;           /* open only during the handshake */
    word     err;               /* SocketError to report from the last call */
    word     certReason;        /* CERT_* of the last refused handshake */
} SslConn;

static word dummyMethod, dummyCtx;      /* only their addresses matter */

/* ---- port I/O for the entropy gatherer ---- */

unsigned char SslInb(unsigned short port);
#pragma aux SslInb = "in al, dx" parm [dx] value [al];
void SslOutb(unsigned short port, unsigned char v);
#pragma aux SslOutb = "out dx, al" parm [dx] [al];

/* ---- platform hooks for the TLS code ---- */

void *TlsAlloc(uint32_t n)
{
    void *p;

    if (n > 60000UL) return NULL;
    p = malloc((size_t)n);
    TRACEN("alloc", n);
    TRACEN(p ? "  ok, largest free" : "  FAILED, largest free", SysGetInfo(SGIT_LARGEST_FREE_BLOCK));
    return p;
}

void TlsFree(void *p)
{
    if (p) free(p);
}

/* seconds since 1970-01-01 from the machine's date and time (taken as UTC:
 * there is no time zone on this platform) */
uint32_t TlsNow(void)
{
    TimerDateAndTime t;
    uint32_t y, m, d, days;

    TimerGetDateAndTime(&t);
    y = t.TDAT_year;
    m = t.TDAT_month;
    d = t.TDAT_day;
    if (y < 1970 || m < 1 || m > 12) return 0;
    if (m <= 2) y--;
    {   /* days from civil, March-based years */
        uint32_t era = y / 400, yoe = y - era * 400;
        uint32_t mp = (m + 9) % 12;
        uint32_t doy = (153UL * mp + 2) / 5 + d - 1;
        uint32_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        days = era * 146097UL + doe - 719468UL;
    }
    return days * 86400UL + (uint32_t)t.TDAT_hours * 3600UL +
           (uint32_t)t.TDAT_minutes * 60UL + t.TDAT_seconds;
}

/* ---- random numbers ----
 *
 * No hardware generator is assumed.  The pool is stirred with the timer chip's
 * counter sampled many times (interrupts and bus timing make it jitter), the
 * tick count, the clock, and a seed file carried from the previous run (so a
 * machine that has connected once starts the next run with that history too).
 * A ChaCha20 generator with key erasure runs on top.  This is adequate for
 * session keys on a closed machine; it is not as strong as an operating
 * system generator.
 */

static Sha256   pool;
static Boolean  poolOn;
static uint8_t  rngKey[32];
static uint32_t rngCount;
static Boolean  rngReady;

static void Stir(const void *p, uint32_t n)
{
    if (!poolOn) { Sha256Init(&pool); poolOn = TRUE; }
    Sha256Update(&pool, (const uint8_t *)p, n);
}

static void StirTiming(void)
{
    word v, ticks;

    SslOutb(0x43, 0x00);                        /* latch timer 0 */
    v = SslInb(0x40);
    v |= (word)SslInb(0x40) << 8;
    ticks = TimerGetCount();
    Stir(&v, sizeof(v));
    Stir(&ticks, sizeof(ticks));
}

static void SeedFileLoad(void)
{
    FileHandle fh;
    uint8_t buf[32];
    word n;

    FilePushDir();
    FileSetStandardPath(SP_PRIVATE_DATA);
    fh = FileOpen(SEED_FILE, FILE_ACCESS_R | FILE_DENY_W);
    if (fh) {
        n = FileRead(fh, buf, sizeof(buf), TRUE);
        FileClose(fh, TRUE);
        Stir(buf, n);
    }
    FilePopDir();
}

static void SeedFileSave(void)
{
    FileHandle fh;
    uint8_t buf[32];

    TlsRandom(buf, sizeof(buf));
    FilePushDir();
    FileSetStandardPath(SP_PRIVATE_DATA);
    fh = FileCreate(SEED_FILE, FILE_CREATE_TRUNCATE | FILE_ACCESS_W | FILE_DENY_RW, 0);
    if (fh) {
        FileWrite(fh, buf, sizeof(buf), TRUE);
        FileClose(fh, TRUE);
    }
    FilePopDir();
    memset(buf, 0, sizeof(buf));
}

static void RngSeed(void)
{
    TimerDateAndTime now;
    uint8_t h[SHA256_LEN];
    word i, junk;

    SeedFileLoad();
    for (i = 0; i < 256; i++) {
        StirTiming();
        for (junk = (word)(i & 15) + 1; junk; junk--)   /* varying gaps between samples */
            StirTiming();
    }
    TimerGetDateAndTime(&now);
    Stir(&now, sizeof(now));
    Sha256Final(&pool, h);
    poolOn = FALSE;
    memcpy(rngKey, h, 32);
    memset(h, 0, sizeof(h));
    rngCount = 0;
    rngReady = TRUE;
}

void TlsRandom(uint8_t *buf, uint32_t n)
{
    static const uint8_t zero[64] = {0};
    uint8_t nonce[12], block[64], h[SHA256_LEN];
    uint32_t done, chunk;

    if (!rngReady) RngSeed();
    StirTiming();                               /* fold in what happened since the last call */
    Sha256Final(&pool, h);
    poolOn = FALSE;
    for (done = 0; done < 32; done++) rngKey[done] ^= h[done];
    memset(nonce, 0, sizeof(nonce));
    nonce[0] = (uint8_t)rngCount;
    nonce[1] = (uint8_t)(rngCount >> 8);
    nonce[2] = (uint8_t)(rngCount >> 16);
    nonce[3] = (uint8_t)(rngCount >> 24);
    rngCount++;
    /* key erasure: block 0 becomes the next key, the output comes from the
     * blocks after it, and the key is replaced once more before returning */
    ChaCha20Xor(rngKey, nonce, 0, zero, block, 64);
    memcpy(rngKey, block, 32);
    for (done = 0; done < n; done += chunk) {
        chunk = n - done;
        if (chunk > 64) chunk = 64;
        ChaCha20Xor(rngKey, nonce, 1 + done / 64, zero, block, chunk);
        memcpy(buf + done, block, (size_t)chunk);
    }
    ChaCha20Xor(rngKey, nonce, 0x7FFFFFFFUL, zero, block, 32);
    memcpy(rngKey, block, 32);
    memset(block, 0, sizeof(block));
    memset(h, 0, sizeof(h));
}

/* ---- the transport ---- */

int TlsNetSend(void *user, const uint8_t *data, uint32_t len)
{
    SslConn *c = (SslConn *)user;
    SocketError e;

    TRACEN("send, bytes", len);
    TRACEN("  socket", c->sock);
    e = SocketSend(c->sock, (void *)data, (int)len, 0, 0);
    TRACEN("  send result", e);

    if (e != SE_NORMAL) { c->err = e; return 0; }
    return 1;
}

int32_t TlsNetRecv(void *user, uint8_t *buf, uint32_t max, int idleOk)
{
    SslConn *c = (SslConn *)user;
    int n;
    word e;

    if (max > SSL_RECV_CHUNK) max = SSL_RECV_CHUNK;
    TRACEN("recv, max", max);
    n = SocketRecv(c->sock, buf, (int)max, idleOk ? 1 : SSL_RECV_TICKS, 0, 0);
    TRACEN("  recv result", n);
    if (n > 0) {
        StirTiming();                           /* arrival times are good noise */
        return n;
    }
    e = ThreadGetError();
    if (e == SE_TIMED_OUT || e == SE_NORMAL) return TLS_RECV_TIMEOUT;
    if (e == SE_CONNECTION_CLOSED) return 0;
    c->err = e;
    return -1;
}

/* ---- the trusted roots, read from the file as needed ---- */

int CertRootLookup(void *user, const uint8_t *subject, uint16_t subjectLen,
                       uint16_t nth, uint8_t *spki, uint16_t spkiCap)
{
    SslConn *c = (SslConn *)user;
    FileHandle fh = c->roots;
    uint8_t h[12], rec[4], name[400];
    uint16_t count, i, sl, kl;

    if (!fh) return 0;
    FilePos(fh, 0L, FILE_POS_START);
    if (FileRead(fh, h, 12, TRUE) != 12 || memcmp(h, "TLSROOT1", 8) != 0) return 0;
    count = (uint16_t)(((uint16_t)h[8] << 8) | h[9]);
    for (i = 0; i < count; i++) {
        if (FileRead(fh, rec, 4, TRUE) != 4) return 0;
        sl = (uint16_t)(((uint16_t)rec[0] << 8) | rec[1]);
        kl = (uint16_t)(((uint16_t)rec[2] << 8) | rec[3]);
        if (sl == subjectLen && sl <= sizeof(name)) {
            if (FileRead(fh, name, sl, TRUE) != sl) return 0;
            if (memcmp(name, subject, sl) == 0) {
                if (nth == 0) {
                    if (kl > spkiCap) return 0;
                    if (FileRead(fh, spki, kl, TRUE) != kl) return 0;
                    return kl;
                }
                nth--;
            }
            FilePos(fh, (dword)kl, FILE_POS_RELATIVE);
        } else {
            FilePos(fh, (dword)sl + kl, FILE_POS_RELATIVE);
        }
    }
    return 0;
}

/* ---- the work, on the big stack ---- */

static word DoConnect(SslConn *c)
{
    int rc;

    TRACE("connect: start");
    c->err = SE_CONNECTION_ERROR;
    c->certReason = CERT_OK;
    c->tls = TlsNew(c, c->host, 0);
    if (!c->tls) { c->err = SE_INTERNAL_ERROR; return 0; }

    FilePushDir();
    FileSetStandardPath(SP_PRIVATE_DATA);
    c->roots = FileOpen(ROOTS_FILE, FILE_ACCESS_R | FILE_DENY_W);
    FilePopDir();
    c->cc.lookupUser = c;
    c->cc.reason = CERT_OK;
    TlsSetCertCtx(c->tls, &c->cc);

    TRACE(c->roots ? "connect: roots opened, handshake" : "connect: NO ROOTS FILE");
    rc = c->roots ? TlsHandshake(c->tls) : TLS_ERR_CERT;   /* no root file: nothing can be trusted */
    TRACEN("handshake rc", rc);
    TRACEN("cert reason", c->cc.reason);
    TRACEN("sock err", c->err);
    STACK_REPORT("worker stack used");
    if (c->roots) { FileClose(c->roots, TRUE); c->roots = 0; }
    if (rc != TLS_OK) {
        c->certReason = c->cc.reason;
        TlsClose(c->tls);
        c->tls = NULL;
        return 0;
    }
    c->err = SE_NORMAL;
    SeedFileSave();
    return 1;
}

static int DoRead(SslConn *c, uint8_t *buf, int num, word *err)
{
    int32_t n = TlsRead(c->tls, buf, (uint32_t)num);

    *err = SE_NORMAL;
    if (n > 0) return (int)n;
    if (n == 0 || n == TLS_ERR_EOF) { *err = SE_CONNECTION_CLOSED; return 0; }
    if (n == TLS_ERR_AGAIN) { *err = SE_TIMED_OUT; return 0; }
    *err = c->err != SE_NORMAL ? c->err : SE_CONNECTION_ERROR;
    return -1;
}

typedef enum { OP_CONNECT = 1, OP_READ, OP_WRITE, OP_CLOSE, OP_EXIT } SslOp;

static struct {
    SslOp    op;
    SslConn *c;
    uint8_t *buf;
    int      num;
    int      result;
    word     err;
} req;

static SemaphoreHandle semReq, semDone, semLock;
static ThreadHandle    worker;

#pragma code_seg(FixedCallbacks)

word far __loadds SslWorker(word unused)
{
    TRACE("worker: started");
    STACK_PAINT();
    for (;;) {
        ThreadPSem(semReq);
        req.err = SE_NORMAL;
        switch (req.op) {
        case OP_CONNECT:
            req.result = DoConnect(req.c);
            req.err = req.c->err;
            break;
        case OP_READ:
            req.result = DoRead(req.c, req.buf, req.num, &req.err);
            break;
        case OP_WRITE:
            if (TlsWrite(req.c->tls, req.buf, (uint32_t)req.num) == TLS_OK) {
                req.result = req.num;
            } else {
                req.result = -1;
                req.err = req.c->err != SE_NORMAL ? req.c->err : SE_CONNECTION_ERROR;
            }
            break;
        case OP_CLOSE:
            if (req.c->tls) { TlsClose(req.c->tls); req.c->tls = NULL; }
            req.result = 1;
            break;
        case OP_EXIT:
            req.result = 1;
            ThreadVSem(semDone);
            ThreadDestroy(0, 0, 0);          /* never return into the kernel */
            return 0;
        }
        ThreadVSem(semDone);
    }
}

#pragma code_seg()

/* call the worker and wait; creates it on first use */
static int Call(SslOp op, SslConn *c, uint8_t *buf, int num)
{
    int result;
    word err;
    static word (far *entry)(word) = SslWorker;     /* static: gets the right fixup */

    TRACE("call: lock");
    ThreadPSem(semLock);
    if (!worker) {
        TRACE("call: creating worker");
        worker = ThreadCreate(SSL_WORKER_PRIO, 0, entry, SSL_WORKER_STACK,
                              GeodeGetCodeProcessHandle());
        if (!worker) {
            ThreadVSem(semLock);
            ThreadSetError(SE_INTERNAL_ERROR);
            return -1;
        }
    }
    req.op = op; req.c = c; req.buf = buf; req.num = num;
    TRACE("call: request sent");
    ThreadVSem(semReq);
    ThreadPSem(semDone);
    TRACE("call: done");
    result = req.result;
    err = req.err;
    if (op == OP_EXIT) worker = NullHandle;
    ThreadVSem(semLock);
    ThreadSetError(err);
    return result;
}

/* ---- library entry ---- */

int _far _pascal SSLLIBRARYENTRY(LibraryCallType ty, GeodeHandle client)
{
    if (ty == LCT_ATTACH) {
        semReq = ThreadAllocSem(0);
        semDone = ThreadAllocSem(0);
        semLock = ThreadAllocSem(1);
        HandleModifyOwner(semReq, GeodeGetCodeProcessHandle());
        HandleModifyOwner(semDone, GeodeGetCodeProcessHandle());
        HandleModifyOwner(semLock, GeodeGetCodeProcessHandle());
    } else if (ty == LCT_DETACH) {
        /* The kernel may already have stopped the worker (it belongs to this
         * geode), so never wait for it here: a wait that is never answered
         * hangs the shutdown.  Ask it to leave, give it a moment, and let the
         * kernel free the semaphores with their owner. */
        if (worker) {
            req.op = OP_EXIT;
            ThreadVSem(semReq);
            TimerSleep(3);
            worker = NullHandle;
        }
    }
    return 0;
}

/* ---- the SSL_* interface (CInclude/ssl.h) ---- */

void _pascal _export SSLeay_add_ssl_algorithms(void) {}

SSL_METHOD* _pascal _export SSLv2_client_method(void)  { return (SSL_METHOD *)&dummyMethod; }
SSL_METHOD* _pascal _export SSLv3_client_method(void)  { return (SSL_METHOD *)&dummyMethod; }
SSL_METHOD* _pascal _export SSLv23_client_method(void) { return (SSL_METHOD *)&dummyMethod; }

SSL_CTX* _pascal _export SSL_CTX_new(SSL_METHOD *meth) { TRACE("SSL_CTX_new"); return (SSL_CTX *)&dummyCtx; }
void _pascal _export SSL_CTX_free(SSL_CTX *ctx) {}

SSL* _pascal _export SSL_new(SSL_CTX *ctx)
{
    SslConn *c;

    TRACE("SSL_new");
    c = (SslConn *)malloc(sizeof(SslConn));
    if (c) memset(c, 0, sizeof(SslConn));
    return (SSL *)c;
}

void _pascal _export SSL_free(SSL *ssl)
{
    SslConn *c = (SslConn *)ssl;

    if (!c) return;
    if (c->tls) Call(OP_CLOSE, c, NULL, 0);
    free(c);
}

int _pascal _export SSL_set_fd(SSL *ssl, int fd)
{
    TRACE("SSL_set_fd");
    ((SslConn *)ssl)->sock = (Socket)fd;
    return 1;
}

int _pascal _export SSL_set_tlsext_host_name(SSL *ssl, char *name)
{
    SslConn *c = (SslConn *)ssl;
    word n;

    TRACE("SSL_set_tlsext_host_name");
    n = (word)TlsStrLen(name);

    if (n >= sizeof(c->host)) return 0;
    memcpy(c->host, name, n + 1);
    return 1;
}

/* Why the last SSL_connect refused the server's certificate (NULL if it did not) */
const char* _pascal _export SSL_get_cert_failure(SSL *ssl)
{
    SslConn *c = (SslConn *)ssl;

    return c->certReason == CERT_OK ? NULL : CertReasonText((uint8_t)c->certReason);
}

SSL_METHOD* _pascal _export SSL_get_ssl_method(SSL *s) { return (SSL_METHOD *)&dummyMethod; }
int _pascal _export SSL_set_ssl_method(SSL *s, SSL_METHOD *meth) { return 1; }

int _pascal _export SSL_connect(SSL *ssl)
{
    SslConn *c = (SslConn *)ssl;

    TRACE("SSL_connect");
    if (!c->host[0]) { ThreadSetError(SE_CONNECTION_ERROR); return -1; }   /* the name is needed to check the certificate */
    return Call(OP_CONNECT, c, NULL, 0) ? 1 : -1;
}

int _pascal _export SSL_read(SSL *ssl, char *buf, int num)
{
    SslConn *c = (SslConn *)ssl;

    if (!c->tls) { ThreadSetError(SE_CONNECTION_ERROR); return -1; }
    return Call(OP_READ, c, (uint8_t *)buf, num);
}

int _pascal _export SSL_write(SSL *ssl, char *buf, int num)
{
    SslConn *c = (SslConn *)ssl;

    if (!c->tls) { ThreadSetError(SE_CONNECTION_ERROR); return -1; }
    if (num <= 0) return 0;
#ifdef SSL_TRACE
    {   /* what the application writes, with control characters made visible */
        char line[130];
        int i, k = num > 120 ? 120 : num;
        for (i = 0; i < k; i++)
            line[i] = (buf[i] == '\r') ? '~' : (buf[i] == '\n') ? '|' : (buf[i] < 32 ? '?' : buf[i]);
        line[k] = 0;
        TRACE("write:");
        TRACE(line);
    }
#endif
    return Call(OP_WRITE, c, (uint8_t *)buf, num);
}

int _pascal _export SSL_shutdown(SSL *ssl)
{
    SslConn *c = (SslConn *)ssl;

    if (c->tls) Call(OP_CLOSE, c, NULL, 0);
    return 1;
}
