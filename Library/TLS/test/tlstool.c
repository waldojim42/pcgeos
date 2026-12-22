/*
 * tlstool.c - host test tool for the TLS primitives. Every command takes and
 * prints hex so a script can compare it with OpenSSL / Python.
 *   sha256 DATA | hmac KEY DATA | hkdf SALT IKM INFO LEN
 *   chacha KEY NONCE COUNTER DATA | poly KEY DATA
 *   aead-enc KEY NONCE AAD DATA | aead-dec KEY NONCE AAD DATA
 *   x25519 SCALAR POINT | x25519-base SCALAR
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../SSL/tlscrypt.h"
#include "../../SSL/rsa.h"
#include "../../SSL/ecdsa.h"

void *TlsAlloc(uint32_t n) { return malloc(n); }
void TlsFree(void *p) { free(p); }
void TlsRandom(uint8_t *b, uint32_t n) { arc4random_buf(b, n); }

static uint32_t Unhex(const char *s, uint8_t *out)
{
    uint32_t n = 0;
    while (s[0] && s[1]) {
        unsigned v;
        sscanf(s, "%2x", &v);
        out[n++] = (uint8_t)v;
        s += 2;
    }
    return n;
}

static void Hex(const uint8_t *p, uint32_t n)
{
    while (n--) printf("%02x", *p++);
    printf("\n");
}

int main(int argc, char **argv)
{
    static uint8_t a[70000], b[70000], c[70000], d[70000], out[70000];
    uint32_t la, lb, lc, ld;

    if (argc < 2) return 2;
    la = argc > 2 ? Unhex(argv[2], a) : 0;
    lb = argc > 3 ? Unhex(argv[3], b) : 0;
    lc = argc > 4 ? Unhex(argv[4], c) : 0;
    ld = argc > 5 ? Unhex(argv[5], d) : 0;
    (void)lb; (void)lc;

    if (!strcmp(argv[1], "sha256")) { Sha256Hash(a, la, out); Hex(out, 32); }
    else if (!strcmp(argv[1], "sha384")) { Sha512 s; Sha384Init(&s); Sha512Update(&s, a, la); Sha512Final(&s, out); Hex(out, 48); }
    else if (!strcmp(argv[1], "sha512")) { Sha512 s; Sha512Init(&s); Sha512Update(&s, a, la); Sha512Final(&s, out); Hex(out, 64); }
    else if (!strcmp(argv[1], "hmac")) { HmacSha256(a, la, b, lb, out); Hex(out, 32); }
    else if (!strcmp(argv[1], "hkdf")) {
        uint8_t prk[32];
        HkdfExtract(a, la, b, lb, prk);
        HkdfExpand(prk, c, lc, out, (uint16_t)atoi(argv[5]));
        Hex(out, (uint32_t)atoi(argv[5]));
    }
    else if (!strcmp(argv[1], "label")) {   /* SECRET LABEL CONTEXT LEN */
        char lab[256];
        memcpy(lab, argv[3], strlen(argv[3]) + 1);
        HkdfExpandLabel(a, lab, c, (uint8_t)lc, out, (uint16_t)atoi(argv[5]));
        Hex(out, (uint32_t)atoi(argv[5]));
    }
    else if (!strcmp(argv[1], "chacha")) { ChaCha20Xor(a, b, (uint32_t)atol(argv[4]), d, out, ld); Hex(out, ld); }
    else if (!strcmp(argv[1], "poly")) { Poly1305(a, b, lb, out); Hex(out, 16); }
    else if (!strcmp(argv[1], "aead-enc")) { ChaChaPolyEncrypt(a, b, c, lc, d, ld, out); Hex(out, ld + 16); }
    else if (!strcmp(argv[1], "aead-dec")) {
        if (!ChaChaPolyDecrypt(a, b, c, lc, d, ld, out)) { printf("FAIL\n"); return 1; }
        Hex(out, ld - 16);
    }
    else if (!strcmp(argv[1], "x25519")) { if (!X25519(out, a, b)) printf("ZERO "); Hex(out, 32); }
    else if (!strcmp(argv[1], "x25519-base")) { X25519Base(out, a); Hex(out, 32); }
    else if (!strcmp(argv[1], "rsa-pkcs1") || !strcmp(argv[1], "rsa-pss")) {
        /* N E ALG(256|384|512) HASH SIG  -> uses argv 2..6 */
        uint8_t n[600], e[8], h[64], s[600];
        uint16_t nl = (uint16_t)Unhex(argv[2], n), el = (uint16_t)Unhex(argv[3], e);
        int alg = atoi(argv[4]) == 256 ? HASH_SHA256 : atoi(argv[4]) == 384 ? HASH_SHA384 : HASH_SHA512;
        uint32_t hl = Unhex(argv[5], h), sl = Unhex(argv[6], s);
        (void)hl;
        int ok = argv[1][4] == 'p' && argv[1][5] == 'k' ?
            RsaVerifyPkcs1(n, nl, e, el, (uint8_t)alg, h, s, (uint16_t)sl) :
            RsaVerifyPss(n, nl, e, el, (uint8_t)alg, h, s, (uint16_t)sl);
        printf(ok ? "OK\n" : "BAD\n");
    }
    else if (!strcmp(argv[1], "ecdsa")) {
        /* CURVE(256|384) PUBHEX HASHHEX SIGDERHEX */
        uint8_t pub[200], h[64], s[200];
        uint16_t pl = (uint16_t)Unhex(argv[3], pub), hl = (uint16_t)Unhex(argv[4], h), sl = (uint16_t)Unhex(argv[5], s);
        printf(EcdsaVerifyDer(atoi(argv[2]) == 256 ? EC_P256 : EC_P384, pub, pl, h, hl, s, sl) ? "OK\n" : "BAD\n");
    }
    else return 2;
    return 0;
}
