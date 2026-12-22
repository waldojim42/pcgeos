# TLS 1.3 client for GEOS

A TLS 1.3 client written for this fork. It replaces the emulator-only host call
that `Library/SSL` used, so HTTPS can work on real hardware and 86Box.
Status and plan: `../../FORK-NOTES.md`.

Plain C, 32-bit arithmetic only, no 64-bit integers, no allocation except through
the `TlsAlloc`/`TlsFree` hooks. The same sources build for the host test rig and
for 16-bit DOS (Open Watcom).

The portable code lives in `../SSL/` (the GEOS library `ssl.lib` is built from it);
this directory holds the tests, generators and the trusted-root data. Commands below
are run from this directory and use the paths `../SSL/*.c`.

| File (in `../SSL/`) | What it does |
| --- | --- |
| `sha256.c` `sha512.c` | SHA-256, SHA-384, SHA-512, HMAC, HKDF |
| `chachapoly.c` | ChaCha20-Poly1305 |
| `x25519.c` | key exchange |
| `bn.c` `rsa.c` `ecdsa.c` | big numbers, RSA (PKCS#1, PSS), ECDSA P-256 / P-384 verification |
| `x509.c` `certcheck.c` | certificate parsing, chain, host name and date checks |
| `tls13.c` | handshake and record layer |
| `sslglue.c` | GEOS only: the `SSL_*` interface of `CInclude/ssl.h`, sockets, clock, random numbers, root file, worker thread |
| `roots/` (here) | trusted roots: `cacert.pem` (Mozilla, via curl.se), `SSLROOTS.DAT` (built from it), `ROOTS.TXT` (list) |
| `tools/` (here) | generators: SHA-512 constants, curve parameters, root store, test vectors |

## Platform hooks (`tls13.h`)

`TlsAlloc`, `TlsFree`, `TlsRandom` and `TlsNow` (declared in `tlscrypt.h`) and a `TlsIo`
for the connection (`tls13.h`). `sslglue.c` supplies them in GEOS: `malloc`, a timer-jitter
plus seed-file ChaCha20 generator, the machine clock, and the Socket library. TLS runs
on its own thread with a 12 KB stack, because the code keeps arrays on the stack.
`TlsNow` must return the real UTC time: certificate dates are checked against it
and a clock earlier than 2026-12-01 is refused as wrong.

## What is not checked

Revocation (CRL, OCSP) and name constraints. A chain whose certificate carries a
critical name constraint is refused. Root certificates' own path-length limits are
not enforced (the root file keeps only the name and public key).

## Updating the trusted roots

    curl -o roots/cacert.pem https://curl.se/ca/cacert.pem
    python3 -I tools/build_rootstore.py roots/cacert.pem roots/SSLROOTS.DAT roots/ROOTS.TXT

## Tests (on the host; need OpenSSL 3.4+ and Python 3)

    # primitives against OpenSSL, Python and the RFC vectors
    cc -O2 -o test/tlstool test/tlstool.c ../SSL/sha256.c ../SSL/sha512.c ../SSL/chachapoly.c ../SSL/x25519.c ../SSL/bn.c ../SSL/rsa.c ../SSL/ecdsa.c
    python3 -I test/crypto_test.py

    # a TLS client for the host, then the certificate cases (builds a test authority)
    cc -O2 -o /tmp/tlsclient test/tlsclient.c ../SSL/tls13.c ../SSL/sha256.c ../SSL/sha512.c ../SSL/chachapoly.c \
       ../SSL/x25519.c ../SSL/bn.c ../SSL/rsa.c ../SSL/ecdsa.c ../SSL/x509.c ../SSL/certcheck.c
    python3 -I test/pki_test.py /tmp/tlsclient
    /tmp/tlsclient example.com 443 / -r roots/SSLROOTS.DAT        # a real site

    # known-answer self test; also builds for 16-bit DOS with Open Watcom
    cc -O2 -o /tmp/selftest test/selftest.c ../SSL/sha256.c ../SSL/sha512.c ../SSL/chachapoly.c ../SSL/x25519.c \
       ../SSL/bn.c ../SSL/rsa.c ../SSL/ecdsa.c ../SSL/x509.c && /tmp/selftest
    wcl -bt=dos -ml -k16384 -fe=st.exe test/selftest.c ../SSL/sha256.c ../SSL/sha512.c ../SSL/chachapoly.c \
       ../SSL/x25519.c ../SSL/bn.c ../SSL/rsa.c ../SSL/ecdsa.c ../SSL/x509.c

`tlsclient` flags: `-r SSLROOTS.DAT` checks certificates, `-k` skips the check (protocol
testing only), `-n NAME` sets the server name when connecting to an address.
