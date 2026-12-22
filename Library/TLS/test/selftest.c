/*
 * selftest.c - known-answer self test for the TLS primitives. Needs no
 * network, so it also builds for 16-bit DOS to check that the code behaves
 * with 16-bit ints. Prints PASS/FAIL lines and a timing for X25519.
 */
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

static int fails;

static void Report(const char *name, int ok)
{
    if (ok) printf("PASS %s\n", name);
    else { printf("FAIL %s\n", name); fails++; }
}

static void Unhex(const char *s, uint8_t *out)
{
    unsigned v;
    while (s[0] && s[1]) { sscanf(s, "%2x", &v); *out++ = (uint8_t)v; s += 2; }
}

static void Check(const char *name, const uint8_t *got, const char *wantHex, int n)
{
    uint8_t want[128];
    Unhex(wantHex, want);
    if (memcmp(got, want, (size_t)n) == 0) printf("PASS %s\n", name);
    else { printf("FAIL %s\n", name); fails++; }
}

#ifdef __DOS__
/* how deep did the stack go?  (16-bit DOS only) */
static unsigned char far *stkTop;
static void StackPaint(void)
{
    unsigned char probe;
    unsigned off;
    unsigned i;

    stkTop = (unsigned char far *)&probe;
    off = (unsigned)(unsigned long)stkTop;
    for (i = 100; i < 14000 && i < off - 64; i++) stkTop[-(long)i] = 0xA5;
}
static unsigned StackUsed(void)
{
    unsigned i;
    for (i = 13999; i >= 100; i--) if (stkTop[-(long)i] != 0xA5) break;
    return i;
}
#endif

int main(void)
{
    uint8_t out[160], k[32], nonce[12], p[32], q[32], sh1[32], sh2[32];
    uint8_t aad[12], prk[32];
    static const char pt[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    uint8_t ct[200];
    clock_t t0, t1;
    uint16_t i;

#ifdef __DOS__
    StackPaint();
#endif
    Sha256Hash((const uint8_t *)"abc", 3, out);
    Check("sha256 abc", out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32);
    Sha256Hash((const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out);
    Check("sha256 2-block", out, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", 32);

    memset(k, 0x0b, 20);
    HmacSha256(k, 20, (const uint8_t *)"Hi There", 8, out);
    Check("hmac rfc4231 #1", out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32);

    {   /* RFC 5869 test case 1 */
        uint8_t ikm[22], salt[13], info[10];
        memset(ikm, 0x0b, 22);
        Unhex("000102030405060708090a0b0c", salt);
        Unhex("f0f1f2f3f4f5f6f7f8f9", info);
        HkdfExtract(salt, 13, ikm, 22, prk);
        Check("hkdf extract", prk, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", 32);
        HkdfExpand(prk, info, 10, out, 42);
        Check("hkdf expand", out, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", 42);
    }

    Unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", k);
    Poly1305(k, (const uint8_t *)"Cryptographic Forum Research Group", 34, out);
    Check("poly1305 rfc8439 2.5.2", out, "a8061dc1305136c6c22b8baf0c0127a9", 16);

    for (i = 0; i < 32; i++) k[i] = (uint8_t)(0x80 + i);
    Unhex("070000004041424344454647", nonce);
    Unhex("50515253c0c1c2c3c4c5c6c7", aad);
    ChaChaPolyEncrypt(k, nonce, aad, 12, (const uint8_t *)pt, (uint32_t)strlen(pt), ct);
    Check("aead rfc8439 2.8.2 tag", ct + strlen(pt), "1ae10b594f09e26a7e902ecbd0600691", 16);
    Check("aead rfc8439 2.8.2 first bytes", ct, "d31a8d34648e60db7b86afbc53ef7ec2", 16);
    if (ChaChaPolyDecrypt(k, nonce, aad, 12, ct, (uint32_t)strlen(pt) + 16, out) &&
        memcmp(out, pt, strlen(pt)) == 0) printf("PASS aead decrypt\n");
    else { printf("FAIL aead decrypt\n"); fails++; }
    ct[5] ^= 1;
    if (!ChaChaPolyDecrypt(k, nonce, aad, 12, ct, (uint32_t)strlen(pt) + 16, out)) printf("PASS aead tamper rejected\n");
    else { printf("FAIL aead tamper accepted\n"); fails++; }

    Unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", k);
    Unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", p);
    t0 = clock();
    X25519(out, k, p);
    t1 = clock();
    Check("x25519 rfc7748 5.2", out, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", 32);
    printf("x25519 took %ld ms\n", (long)((t1 - t0) * 1000L / CLOCKS_PER_SEC));

    Unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", k);
    {
        uint8_t kb[32];
        Unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", kb);
        X25519Base(p, k);  X25519Base(q, kb);
        Check("x25519 alice pub", p, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", 32);
        X25519(sh1, k, q); X25519(sh2, kb, p);
        Check("x25519 shared (alice)", sh1, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", 32);
        Check("x25519 shared (bob)", sh2, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", 32);
    }
    {   /* SHA-384 / SHA-512 */
        Sha512 sx;
        Sha512Init(&sx); Sha512Update(&sx, (const uint8_t *)"abc", 3); Sha512Final(&sx, out);
        Check("sha512 abc", out, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", 64);
        Sha384Init(&sx); Sha512Update(&sx, (const uint8_t *)"abc", 3); Sha512Final(&sx, out);
        Check("sha384 abc", out, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", 48);
    }
    t0 = clock();
    Report("rsa2048 pkcs1 sha256", RsaVerifyPkcs1(RSA_n, sizeof(RSA_n), (const uint8_t *)"\x01\x00\x01", 3, HASH_SHA256, RSA_hash, RSA_sig_pkcs1, sizeof(RSA_sig_pkcs1)));
    Report("rsa2048 pss sha256", RsaVerifyPss(RSA_n, sizeof(RSA_n), (const uint8_t *)"\x01\x00\x01", 3, HASH_SHA256, RSA_hash, RSA_sig_pss, sizeof(RSA_sig_pss)));
    Report("rsa rejects the wrong digest", !RsaVerifyPkcs1(RSA_n, sizeof(RSA_n), (const uint8_t *)"\x01\x00\x01", 3, HASH_SHA256, EC384_hash, RSA_sig_pkcs1, sizeof(RSA_sig_pkcs1)));
    t1 = clock();
    printf("two rsa checks took %ld ms\n", (long)((t1 - t0) * 1000L / CLOCKS_PER_SEC));
    t0 = clock();
    Report("ecdsa p256", EcdsaVerifyDer(EC_P256, EC256_pub, sizeof(EC256_pub), EC256_hash, sizeof(EC256_hash), EC256_sig, sizeof(EC256_sig)));
    t1 = clock();
    printf("ecdsa p256 took %ld ms\n", (long)((t1 - t0) * 1000L / CLOCKS_PER_SEC));
    t0 = clock();
    Report("ecdsa p384", EcdsaVerifyDer(EC_P384, EC384_pub, sizeof(EC384_pub), EC384_hash, sizeof(EC384_hash), EC384_sig, sizeof(EC384_sig)));
    t1 = clock();
    printf("ecdsa p384 took %ld ms\n", (long)((t1 - t0) * 1000L / CLOCKS_PER_SEC));
    {
        uint8_t bad[200];
        memcpy(bad, EC256_sig, sizeof(EC256_sig));
        bad[10] ^= 1;
        Report("ecdsa rejects a bad signature", !EcdsaVerifyDer(EC_P256, EC256_pub, sizeof(EC256_pub), EC256_hash, sizeof(EC256_hash), bad, sizeof(EC256_sig)));
    }
    {   /* certificate parsing and signature check */
        static X509 leaf, root;
        Report("x509 parse leaf", X509Parse(&leaf, Chain_leaf, sizeof(Chain_leaf)));
        Report("x509 parse root", X509Parse(&root, Chain_root, sizeof(Chain_root)));
        Report("x509 leaf signed by root", X509VerifySig(&leaf, &root.key));
        Report("x509 leaf is not signed by itself", !X509VerifySig(&leaf, &leaf.key));
        Report("x509 host match", X509MatchHost(&leaf, "selftest.example") && X509MatchHost(&leaf, "x.wild.example"));
        Report("x509 host mismatch", !X509MatchHost(&leaf, "other.example") && !X509MatchHost(&leaf, "wild.example"));
        Report("x509 root is a CA", root.isCa && root.hasBasic && !leaf.isCa);
    }
#ifdef __DOS__
    printf("deepest stack use below main: %u bytes\n", StackUsed());
#endif
    printf(fails ? "SELFTEST FAILED: %d\n" : "SELFTEST ALL OK\n", fails);
    return fails != 0;
}
