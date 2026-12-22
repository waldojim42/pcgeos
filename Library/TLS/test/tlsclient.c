/*
 * tlsclient.c - host test client for tls13.c.
 *   tlsclient HOST PORT [PATH] [-k]
 * Fetches PATH over TLS 1.3 and prints the response head. -k skips the
 * certificate check (protocol testing only).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <time.h>
#include "../../SSL/tls13.h"
#include "../../SSL/certcheck.h"

void *TlsAlloc(uint32_t n) { return malloc(n); }
void TlsFree(void *p) { free(p); }
void TlsRandom(uint8_t *b, uint32_t n) { arc4random_buf(b, n); }
uint32_t TlsNow(void) { return (uint32_t)time(NULL); }

int TlsNetSend(void *u, const uint8_t *d, uint32_t n)
{
    int fd = *(int *)u;
    while (n) {
        ssize_t w = write(fd, d, n);
        if (w <= 0) return 0;
        d += w; n -= (uint32_t)w;
    }
    return 1;
}

int32_t TlsNetRecv(void *u, uint8_t *b, uint32_t max, int idleOk)
{
    ssize_t r = read(*(int *)u, b, max);
    return r < 0 ? -1 : (int32_t)r;
}

/* the host test rig keeps its roots in memory */
int CertRootLookup(void *user, const uint8_t *subject, uint16_t subjectLen,
                   uint16_t nth, uint8_t *spki, uint16_t spkiCap)
{
    return RootStoreMemLookup(user, subject, subjectLen, nth, spki, spkiCap);
}

int main(int argc, char **argv)
{
    struct addrinfo hints, *ai;
    int fd, i, rc;
    const char *path = "/", *rootsFile = NULL, *name = NULL;
    static uint8_t rootsBuf[200000];
    RootStoreMem roots;
    CertCtx cc;
    uint8_t flags = 0;
    Tls *t;
    char req[600];
    uint8_t buf[4096];
    int32_t n;
    long total = 0;

    if (argc < 3) { fprintf(stderr, "usage: tlsclient HOST PORT [PATH] [-k] [-r SSLROOTS.DAT] [-n SERVERNAME]\n"); return 2; }
    for (i = 3; i < argc; i++) {
        if (!strcmp(argv[i], "-k")) flags |= TLS_FLAG_INSECURE;
        else if (!strcmp(argv[i], "-r") && i + 1 < argc) rootsFile = argv[++i];
        else if (!strcmp(argv[i], "-n") && i + 1 < argc) name = argv[++i];
        else path = argv[i];
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(argv[1], argv[2], &hints, &ai)) { fprintf(stderr, "resolve failed\n"); return 1; }
    fd = socket(ai->ai_family, SOCK_STREAM, 0);
    if (connect(fd, ai->ai_addr, ai->ai_addrlen)) { perror("connect"); return 1; }

    t = TlsNew(&fd, name ? name : argv[1], flags);
    if (rootsFile) {
        FILE *f = fopen(rootsFile, "rb");
        if (!f) { perror(rootsFile); return 1; }
        roots.len = (uint32_t)fread(rootsBuf, 1, sizeof(rootsBuf), f);
        roots.data = rootsBuf;
        fclose(f);
        memset(&cc, 0, sizeof(cc));
        cc.lookupUser = &roots;
        TlsSetCertCtx(t, &cc);
    }
    rc = TlsHandshake(t);
    if (rc != TLS_OK) {
        fprintf(stderr, "handshake failed: %d%s%s\n", rc, rc == TLS_ERR_CERT ? " - " : "",
                rc == TLS_ERR_CERT && rootsFile ? CertReasonText(cc.reason) : "");
        return 1;
    }
    fprintf(stderr, "handshake ok\n");
    snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n"
             "User-Agent: tlsclient\r\n\r\n", path, argv[1]);
    if (TlsWrite(t, (const uint8_t *)req, (uint32_t)strlen(req)) != TLS_OK) { fprintf(stderr, "write failed\n"); return 1; }
    while ((n = TlsRead(t, buf, sizeof(buf))) > 0) {
        if (total < 600) fwrite(buf, 1, (size_t)(n > 600 - total ? 600 - total : n), stdout);
        total += n;
    }
    fprintf(stderr, "\nread ended with %d after %ld bytes\n", (int)n, total);
    TlsClose(t);
    return n == 0 ? 0 : 1;
}
