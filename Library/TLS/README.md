# TLS 1.3 client for GEOS

A TLS 1.3 client written for this fork. It replaces the emulator-only host call
that `Library/SSL` used, so HTTPS can work on real hardware and 86Box.
Status and plan: `../../FORK-NOTES.md`.

Plain C, 32-bit arithmetic only, no 64-bit integers, no allocation except through
the `TlsAlloc`/`TlsFree` hooks. The same sources build for the host test rig and
for 16-bit DOS (Open Watcom).

| File | What it does |
| --- | --- |
| `sha256.c` `sha512.c` | SHA-256, SHA-384, SHA-512, HMAC, HKDF |
| `chachapoly.c` | ChaCha20-Poly1305 |
| `x25519.c` | key exchange |
| `bn.c` `rsa.c` `ecdsa.c` | big numbers, RSA (PKCS#1, PSS), ECDSA P-256 / P-384 verification |
| `x509.c` `certcheck.c` | certificate parsing, chain, host name and date checks |
| `tls13.c` | handshake and record layer |
| `roots/` | trusted roots: `cacert.pem` (Mozilla, via curl.se), `ROOTS.DAT` (built from it), `ROOTS.TXT` (list) |
| `tools/` | generators: SHA-512 constants, curve parameters, root store, test vectors |

## Platform hooks (`tls13.h`)

`TlsAlloc`, `TlsFree`, `TlsRandom`, `TlsNow` and a `TlsIo` for the connection.
`TlsNow` must return the real UTC time: certificate dates are checked against it
and a clock earlier than 2026-12-01 is refused as wrong.

## What is not checked

Revocation (CRL, OCSP) and name constraints. A chain whose certificate carries a
critical name constraint is refused. Root certificates' own path-length limits are
not enforced (the root file keeps only the name and public key).

## Updating the trusted roots

    curl -o roots/cacert.pem https://curl.se/ca/cacert.pem
    python3 -I tools/build_rootstore.py roots/cacert.pem roots/ROOTS.DAT roots/ROOTS.TXT

## Tests (on the host; need OpenSSL 3.4+ and Python 3)

    # primitives against OpenSSL, Python and the RFC vectors
    cc -O2 -o test/tlstool test/tlstool.c sha256.c sha512.c chachapoly.c x25519.c bn.c rsa.c ecdsa.c
    python3 -I test/crypto_test.py

    # a TLS client for the host, then the certificate cases (builds a test authority)
    cc -O2 -o /tmp/tlsclient test/tlsclient.c tls13.c sha256.c sha512.c chachapoly.c \
       x25519.c bn.c rsa.c ecdsa.c x509.c certcheck.c
    python3 -I test/pki_test.py /tmp/tlsclient
    /tmp/tlsclient example.com 443 / -r roots/ROOTS.DAT        # a real site

    # known-answer self test; also builds for 16-bit DOS with Open Watcom
    cc -O2 -o /tmp/selftest test/selftest.c sha256.c sha512.c chachapoly.c x25519.c \
       bn.c rsa.c ecdsa.c x509.c && /tmp/selftest
    wcl -bt=dos -ml -k16384 -fe=st.exe test/selftest.c sha256.c sha512.c chachapoly.c \
       x25519.c bn.c rsa.c ecdsa.c x509.c

`tlsclient` flags: `-r ROOTS.DAT` checks certificates, `-k` skips the check (protocol
testing only), `-n NAME` sets the server name when connecting to an address.
