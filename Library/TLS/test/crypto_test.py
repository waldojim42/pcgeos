#!/usr/bin/env python3
"""Differential and known-answer tests for the TLS primitives.
Run from this directory:  python3 -I crypto_test.py"""
import hashlib, hmac, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "tlstool")
fails = 0

def run(*args):
    r = subprocess.run([BIN, *args], capture_output=True, text=True)
    return r.stdout.strip()

def check(name, got, want):
    global fails
    if got != want:
        fails += 1
        print(f"FAIL {name}\n  got  {got}\n  want {want}")

def rb(n): return os.urandom(n)

# SHA-256 / HMAC: lengths around the block boundaries
for n in list(range(0, 130)) + [1000, 4096, 65000]:
    d = rb(n)
    check(f"sha256 len {n}", run("sha256", d.hex()), hashlib.sha256(d).hexdigest())
for kl in (0, 1, 31, 32, 64, 65, 200):
    k, d = rb(kl), rb(77)
    check(f"hmac keylen {kl}", run("hmac", k.hex(), d.hex()),
          hmac.new(k, d, hashlib.sha256).hexdigest())

# SHA-384 / SHA-512: sizes around the 128 byte block and the 112 byte padding edge
for n in list(range(0, 300)) + [1000, 5000, 65000]:
    d = rb(n)
    check(f"sha384 len {n}", run("sha384", d.hex()), hashlib.sha384(d).hexdigest())
    check(f"sha512 len {n}", run("sha512", d.hex()), hashlib.sha512(d).hexdigest())

# HKDF vs a reference built from hmac (RFC 5869)
def hkdf(salt, ikm, info, n):
    prk = hmac.new(salt or b"\0" * 32, ikm, hashlib.sha256).digest()
    t, out, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t; i += 1
    return out[:n]
for _ in range(20):
    s, ikm, info, n = rb(rb(1)[0] % 40), rb(22), rb(rb(1)[0] % 60), 1 + rb(1)[0] % 100
    check("hkdf", run("hkdf", s.hex(), ikm.hex(), info.hex(), str(n)), hkdf(s, ikm, info, n).hex())
# RFC 5869 test case 1
check("hkdf rfc5869 #1",
      run("hkdf", "000102030405060708090a0b0c", "0b" * 22, "f0f1f2f3f4f5f6f7f8f9", "42"),
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
# HKDF-Expand-Label against the formula in RFC 8446
def label(secret, lab, ctx, n):
    full = b"tls13 " + lab.encode()
    info = n.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(ctx)]) + ctx
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(secret, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]
for lab, ctx, n in (("derived", hashlib.sha256(b"").digest(), 32), ("key", b"", 32), ("iv", b"", 12)):
    s = rb(32)
    check("expand-label " + lab, run("label", s.hex(), lab, ctx.hex(), str(n)), label(s, lab, ctx, n).hex())

# ChaCha20 vs OpenSSL (openssl takes counter||nonce as a 16 byte IV)
for n in (1, 63, 64, 65, 200, 1000):
    k, nonce, d = rb(32), rb(12), rb(n)
    ctr = rb(1)[0]
    iv = ctr.to_bytes(4, "little") + nonce
    ref = subprocess.run(["openssl", "enc", "-chacha20", "-K", k.hex(), "-iv", iv.hex()],
                         input=d, capture_output=True).stdout
    check(f"chacha20 len {n}", run("chacha", k.hex(), nonce.hex(), str(ctr), d.hex()), ref.hex())

# Poly1305: RFC 8439 2.5.2 and OpenSSL's mac
check("poly1305 rfc8439 2.5.2",
      run("poly", "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
          b"Cryptographic Forum Research Group".hex()),
      "a8061dc1305136c6c22b8baf0c0127a9")
for n in (0, 1, 15, 16, 17, 31, 32, 33, 100, 1000):
    k, d = rb(32), rb(n)
    ref = subprocess.run(["openssl", "mac", "-macopt", "hexkey:" + k.hex(), "-binary", "Poly1305"],
                         input=d, capture_output=True).stdout
    check(f"poly1305 len {n}", run("poly", k.hex(), d.hex()), ref.hex())

# AEAD: RFC 8439 2.8.2 known answer, round trip and tamper detection
pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
key = bytes(range(0x80, 0xa0)); nonce = bytes.fromhex("070000004041424344454647")
aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
enc = run("aead-enc", key.hex(), nonce.hex(), aad.hex(), pt.hex())
check("aead rfc8439 2.8.2 tag", enc[-32:], "1ae10b594f09e26a7e902ecbd0600691")
check("aead rfc8439 2.8.2 decrypt", run("aead-dec", key.hex(), nonce.hex(), aad.hex(), enc), pt.hex())
for n in (0, 1, 16, 17, 300):
    k, nn, a, d = rb(32), rb(12), rb(rb(1)[0] % 30), rb(n)
    e = run("aead-enc", k.hex(), nn.hex(), a.hex(), d.hex())
    check(f"aead roundtrip {n}", run("aead-dec", k.hex(), nn.hex(), a.hex(), e), d.hex())
    bad = bytearray(bytes.fromhex(e)); bad[len(bad) // 2] ^= 1
    check(f"aead tamper {n}", run("aead-dec", k.hex(), nn.hex(), a.hex(), bad.hex()), "FAIL")

# X25519: RFC 7748 vectors, then random pairs against OpenSSL
check("x25519 rfc7748 5.2 #1",
      run("x25519", "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
          "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
      "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
a = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
b = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
pa, pb = run("x25519-base", a), run("x25519-base", b)
check("x25519 alice pub", pa, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
check("x25519 bob pub", pb, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
check("x25519 shared A", run("x25519", a, pb), shared)
check("x25519 shared B", run("x25519", b, pa), shared)

def openssl_key():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "k.der")
        subprocess.run(["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER", "-out", p], check=True)
        der = open(p, "rb").read()
        priv = der[-32:]
        pub = subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", p, "-pubout", "-outform", "DER"],
                             capture_output=True, check=True).stdout[-32:]
        return priv, pub, der
for i in range(8):
    priv, pub, privDer = openssl_key()
    mine = rb(32)
    check(f"x25519 pub {i}", run("x25519-base", priv.hex()),
          pub.hex())
    theirs_pub = bytes.fromhex(run("x25519-base", mine.hex()))
    with tempfile.TemporaryDirectory() as d:
        peer = os.path.join(d, "peer.der")
        path = os.path.join(d, "priv.der")
        open(path, "wb").write(privDer)
        open(peer, "wb").write(bytes.fromhex("302a300506032b656e032100") + theirs_pub)
        ref = subprocess.run(["openssl", "pkeyutl", "-derive", "-inkey", path, "-keyform", "DER",
                              "-peerkey", peer, "-peerform", "DER"], capture_output=True)
        check(f"x25519 derive vs openssl {i}", run("x25519", priv.hex(), theirs_pub.hex()), ref.stdout.hex())

# RSA signatures made by OpenSSL: PKCS#1 v1.5 and PSS, several sizes and hashes
def rsa_tests():
    with tempfile.TemporaryDirectory() as d:
        for bits in (2048, 3072, 4096):
            key = os.path.join(d, f"k{bits}.pem")
            subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}",
                            "-out", key], check=True, capture_output=True)
            mod = subprocess.run(["openssl", "rsa", "-in", key, "-noout", "-modulus"], capture_output=True,
                                 text=True, check=True).stdout.strip().split("=")[1].lower()
            for h in (256, 384, 512):
                msg = rb(200); mf = os.path.join(d, "m"); open(mf, "wb").write(msg)
                dig = getattr(hashlib, f"sha{h}")(msg).hexdigest()
                for mode in ("pkcs1", "pss"):
                    opts = [] if mode == "pkcs1" else ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:-1",
                                                       "-sigopt", f"rsa_mgf1_md:sha{h}"]
                    sig = subprocess.run(["openssl", "dgst", f"-sha{h}", "-sign", key, *opts, mf],
                                         capture_output=True, check=True).stdout
                    check(f"rsa {mode} {bits} sha{h}", run("rsa-" + mode, mod, "010001", str(h), dig, sig.hex()), "OK")
                    bad = bytearray(sig); bad[len(bad) // 2] ^= 4
                    check(f"rsa {mode} {bits} sha{h} tampered sig", run("rsa-" + mode, mod, "010001", str(h), dig, bad.hex()), "BAD")
                    wrong = hashlib.sha256(b"other").hexdigest() if h == 256 else getattr(hashlib, f"sha{h}")(b"other").hexdigest()
                    check(f"rsa {mode} {bits} sha{h} wrong digest", run("rsa-" + mode, mod, "010001", str(h), wrong, sig.hex()), "BAD")
rsa_tests()

# ECDSA signatures made by OpenSSL on P-256 and P-384, with every hash size
def ec_tests():
    with tempfile.TemporaryDirectory() as d:
        for bits, name in ((256, "prime256v1"), (384, "secp384r1")):
            for trial in range(3):
                key = os.path.join(d, f"ec{bits}.pem")
                subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{name}",
                                "-out", key], check=True, capture_output=True)
                pubder = subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"],
                                        capture_output=True, check=True).stdout
                pub = pubder[-(1 + 2 * bits // 8):]
                assert pub[0] == 4
                for h in (256, 384, 512):
                    msg = rb(100); mf = os.path.join(d, "m"); open(mf, "wb").write(msg)
                    dig = getattr(hashlib, f"sha{h}")(msg).hexdigest()
                    sig = subprocess.run(["openssl", "dgst", f"-sha{h}", "-sign", key, mf],
                                         capture_output=True, check=True).stdout
                    check(f"ecdsa p{bits} sha{h} #{trial}", run("ecdsa", str(bits), pub.hex(), dig, sig.hex()), "OK")
                    bad = bytearray(sig); bad[len(bad) // 2] ^= 1
                    check(f"ecdsa p{bits} sha{h} tampered #{trial}", run("ecdsa", str(bits), pub.hex(), dig, bad.hex()), "BAD")
                    other = getattr(hashlib, f"sha{h}")(b"other").hexdigest()
                    check(f"ecdsa p{bits} sha{h} wrong digest #{trial}", run("ecdsa", str(bits), pub.hex(), other, sig.hex()), "BAD")
                # a different key must not verify
                key2 = os.path.join(d, "other.pem")
                subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{name}",
                                "-out", key2], check=True, capture_output=True)
                pub2 = subprocess.run(["openssl", "pkey", "-in", key2, "-pubout", "-outform", "DER"],
                                      capture_output=True, check=True).stdout[-(1 + 2 * bits // 8):]
                check(f"ecdsa p{bits} wrong key #{trial}", run("ecdsa", str(bits), pub2.hex(), dig, sig.hex()), "BAD")
                # point not on the curve
                off = bytearray(pub); off[-1] ^= 1
                check(f"ecdsa p{bits} off-curve key #{trial}", run("ecdsa", str(bits), bytes(off).hex(), dig, sig.hex()), "BAD")
ec_tests()

print("ALL PASSED" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
