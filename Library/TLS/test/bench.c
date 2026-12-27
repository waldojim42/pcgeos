/* bench.c - time the TLS 1.3 handshake public-key primitives.
   Self-calibrating: loops each op until >= 1 second, prints raw ticks. */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>
#include "../../SSL/tlscrypt.h"
#include "../../SSL/rsa.h"
#include "../../SSL/ecdsa.h"
#include "../../SSL/x509.h"
#include "selftest_vectors.h"

void *TlsAlloc(uint32_t n) { return malloc((size_t)n); }
void TlsFree(void *p) { free(p); }

static const uint8_t E[3] = { 0x01, 0x00, 0x01 };

#define BENCH(name, CALL) do { \
    clock_t _t0, _t1; long _it = 1, _i; int _r = 0; \
    for (;;) { _t0 = clock(); for (_i = 0; _i < _it; _i++) { _r = (int)(CALL); } _t1 = clock(); \
        if ((long)(_t1 - _t0) >= (long)CLOCKS_PER_SEC || _it >= 4000000L) break; _it <<= 1; } \
    printf("%-16s iters=%ld ticks=%ld cps=%ld ok=%d\n", name, _it, (long)(_t1 - _t0), (long)CLOCKS_PER_SEC, _r); \
} while (0)

int main(void)
{
    uint8_t out[32], k[32], p[32];
    static X509 leaf, root;
    memcpy(k, "\x77\x07\x6d\x0a\x73\x18\xa5\x7d\x3c\x16\xc1\x72\x51\xb2\x66\x45\xdf\x4c\x2f\x87\xeb\xc0\x99\x2a\xb1\x77\xfb\xa5\x1d\xb9\x2c\x2a", 32);
    memcpy(p, "\xe6\xdb\x68\x67\x58\x30\x30\xdb\x35\x94\xc1\xa4\x24\xb1\x5f\x7c\x72\x66\x24\xec\x26\xb3\x35\x3b\x10\xa9\x03\xa6\xd0\xab\x1c\x4c", 32);
    X509Parse(&leaf, Chain_leaf, sizeof(Chain_leaf));
    X509Parse(&root, Chain_root, sizeof(Chain_root));
    printf("=== TLS 1.3 handshake crypto benchmark ===\n");
    BENCH("x25519",        X25519(out, k, p));
    BENCH("rsa2048_pkcs1", RsaVerifyPkcs1(RSA_n, sizeof(RSA_n), E, 3, HASH_SHA256, RSA_hash, RSA_sig_pkcs1, sizeof(RSA_sig_pkcs1)));
    BENCH("rsa2048_pss",   RsaVerifyPss(RSA_n, sizeof(RSA_n), E, 3, HASH_SHA256, RSA_hash, RSA_sig_pss, sizeof(RSA_sig_pss)));
    BENCH("ecdsa_p256",    EcdsaVerifyDer(EC_P256, EC256_pub, sizeof(EC256_pub), EC256_hash, sizeof(EC256_hash), EC256_sig, sizeof(EC256_sig)));
    BENCH("ecdsa_p384",    EcdsaVerifyDer(EC_P384, EC384_pub, sizeof(EC384_pub), EC384_hash, sizeof(EC384_hash), EC384_sig, sizeof(EC384_sig)));
    BENCH("x509_verifysig", X509VerifySig(&leaf, &root.key));
    printf("=== done ===\n");
    return 0;
}
