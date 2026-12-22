#!/usr/bin/env python3
"""Certificate validation tests: build a small test authority with OpenSSL, make
good and deliberately broken server certificates, serve each with
`openssl s_server` (TLS 1.3, ChaCha20 only) and check what tlsclient decides.

  python3 -I pki_test.py PATH/TO/tlsclient
"""
import os, re, subprocess, sys, time, base64

CLIENT = os.path.abspath(sys.argv[1])
HERE = os.path.dirname(os.path.abspath(__file__))
BUILDER = os.path.join(HERE, "..", "tools", "build_rootstore.py")
WORK = os.path.join(os.environ.get("TMPDIR", "/tmp"), "pki_test_%d" % os.getpid())
os.mkdir(WORK)
made = []
fails = 0
port = 15000 + os.getpid() % 2000

def path(name):
    p = os.path.join(WORK, name); made.append(p); return p

def sh(*a, **kw):
    return subprocess.run(a, check=True, capture_output=True, **kw)

def genkey(name, kind):
    k = path(name + ".key")
    if kind == "p256": sh("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", k)
    elif kind == "p384": sh("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-out", k)
    else: sh("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:" + kind[3:], "-out", k)
    return k

serial = [100]
def issue(name, subj, kind, ext, issuer=None, not_before=None, not_after=None, days=30):
    """create key + cert. issuer=(certfile, keyfile) or None for self-signed"""
    key = genkey(name, kind)
    csr = path(name + ".csr"); crt = path(name + ".pem"); cnf = path(name + ".cnf")
    open(cnf, "w").write(ext + "\n")
    sh("openssl", "req", "-new", "-key", key, "-subj", "/CN=" + subj, "-out", csr)
    serial[0] += 1
    args = ["openssl", "x509", "-req", "-in", csr, "-out", crt, "-extfile", cnf, "-set_serial", str(serial[0])]
    if issuer: args += ["-CA", issuer[0], "-CAkey", issuer[1]]
    else: args += ["-signkey", key]
    if not_before: args += ["-not_before", not_before]
    if not_after: args += ["-not_after", not_after]
    else: args += ["-days", str(days)]
    sh(*args)
    return crt, key

CA = "basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\n"
def leaf_ext(san="DNS:localhost", extra="", ku="digitalSignature", eku="serverAuth"):
    s = "basicConstraints=CA:false\nkeyUsage=%s\nextendedKeyUsage=%s\nsubjectAltName=%s\n" % (ku, eku, san)
    return s + extra

# --- the authority ---
rootEC = issue("rootEC", "Test Root EC", "p384", CA, days=3650)
rootRSA = issue("rootRSA", "Test Root RSA", "rsa3072", CA, days=3650)
rootX = issue("rootX", "Untrusted Root", "p256", CA, days=3650)
interEC = issue("interEC", "Test Inter EC", "p256", "basicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign\n", issuer=rootEC, days=1000)
interRSA = issue("interRSA", "Test Inter RSA", "rsa2048", CA, issuer=rootRSA, days=1000)
interX = issue("interX", "Untrusted Inter", "p256", CA, issuer=rootX, days=1000)
inter0 = issue("inter0", "Test Inter Pathlen0", "p256", "basicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign\n", issuer=rootEC, days=1000)
inter2 = issue("inter2", "Test Inter Below Pathlen0", "p256", CA, issuer=inter0, days=500)
notCa = issue("notCa", "Leaf Pretending To Be CA", "p256", leaf_ext(), issuer=interEC)

# trusted roots file: build with the real builder from a PEM bundle
bundle = path("roots.pem")
open(bundle, "w").write(open(rootEC[0]).read() + open(rootRSA[0]).read())
rootsDat = path("ROOTS.DAT"); rootsTxt = path("ROOTS.TXT")
sh(sys.executable, "-I", BUILDER, bundle, rootsDat, rootsTxt)

def chainfile(name, certs):
    p = path(name + ".chain"); open(p, "w").write("".join(open(c).read() for c in certs)); return p

def tamper(src, dst):
    """flip a bit inside the signature (the last bytes of the DER)"""
    pem = open(src).read()
    der = bytearray(base64.b64decode(re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END", pem, re.S).group(1)))
    der[-5] ^= 1
    b64 = base64.b64encode(bytes(der)).decode()
    open(dst, "w").write("-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i:i+64] for i in range(0, len(b64), 64)) + "\n-----END CERTIFICATE-----\n")
    return dst

def run_case(label, leaf, extra_chain, expect, name="localhost"):
    """leaf=(cert,key); extra_chain = certs the server sends after the leaf"""
    global fails, port
    port += 1
    chain = chainfile("c%d" % port, extra_chain) if extra_chain else None
    cmd = ["openssl", "s_server", "-accept", str(port), "-cert", leaf[0], "-key", leaf[1], "-tls1_3",
           "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-www", "-quiet"]
    if chain: cmd += ["-cert_chain", chain]
    srv = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    try:
        r = subprocess.run([CLIENT, "localhost", str(port), "/", "-r", rootsDat, "-n", name],
                           capture_output=True, text=True, timeout=60)
    finally:
        srv.terminate(); srv.wait()
    out = (r.stderr or "")
    got = "OK" if "handshake ok" in out else (re.search(r"failed: -?\d+( - (.*))?", out).group(0) if "failed" in out else out.strip()[:80])
    good = (expect == "OK" and got == "OK") or (expect != "OK" and expect in got)
    print(("PASS " if good else "FAIL ") + label + ("" if good else "\n     expected: %s\n     got:      %s" % (expect, got)))
    if not good: fails += 1

E = lambda *a, **k: issue(*a, **k)
# --- good chains ---
run_case("EC leaf, EC chain", E("l1", "x", "p256", leaf_ext(), issuer=interEC), [interEC[0]], "OK")
run_case("RSA leaf (PSS), RSA chain", E("l2", "x", "rsa2048", leaf_ext(), issuer=interRSA), [interRSA[0]], "OK")
run_case("P-384 leaf", E("l3", "x", "p384", leaf_ext(), issuer=interEC), [interEC[0]], "OK")
run_case("server also sends the root", E("l4", "x", "p256", leaf_ext(), issuer=interEC), [interEC[0], rootEC[0]], "OK")
run_case("intermediates out of order", E("l5", "x", "p256", leaf_ext(), issuer=interEC), [rootEC[0], interEC[0]], "OK")
run_case("leaf signed directly by the root", E("l6", "x", "p256", leaf_ext(), issuer=rootEC), [], "OK")
run_case("wildcard *.example.test matches foo.example.test",
         E("w1", "x", "p256", leaf_ext(san="DNS:*.example.test"), issuer=interEC), [interEC[0]], "OK", name="foo.example.test")
run_case("IP address in the certificate",
         E("ip1", "x", "p256", leaf_ext(san="IP:127.0.0.1"), issuer=interEC), [interEC[0]], "OK", name="127.0.0.1")
# --- must be refused ---
run_case("wrong host name", E("b1", "x", "p256", leaf_ext(san="DNS:other.example"), issuer=interEC), [interEC[0]], "different host name")
run_case("wildcard does not match two labels",
         E("w2", "x", "p256", leaf_ext(san="DNS:*.example.test"), issuer=interEC), [interEC[0]], "different host name", name="a.b.example.test")
run_case("wildcard does not match the bare domain",
         E("w3", "x", "p256", leaf_ext(san="DNS:*.example.test"), issuer=interEC), [interEC[0]], "different host name", name="example.test")
run_case("no subjectAltName (common name only)",
         E("b1b", "localhost", "p256", "basicConstraints=CA:false\nkeyUsage=digitalSignature\n", issuer=interEC), [interEC[0]], "different host name")
run_case("expired", E("b2", "x", "p256", leaf_ext(), issuer=interEC, not_before="20200101000000Z", not_after="20210101000000Z"), [interEC[0]], "expired")
run_case("not valid yet", E("b3", "x", "p256", leaf_ext(), issuer=interEC, not_before="20990101000000Z", not_after="21000101000000Z"), [interEC[0]], "not valid yet")
run_case("server forgot the intermediate", E("b4", "x", "p256", leaf_ext(), issuer=interEC), [], "not signed by a trusted")
run_case("self-signed", E("b5", "x", "p256", leaf_ext()), [], "not signed by a trusted")
run_case("chain to an untrusted root", E("b6", "x", "p256", leaf_ext(), issuer=interX), [interX[0], rootX[0]], "not signed by a trusted")
run_case("leaf certificate used as a CA", E("b7", "x", "p256", leaf_ext(), issuer=notCa), [notCa[0], interEC[0]], "not signed by a trusted")
run_case("path length constraint violated", E("b8", "x", "p256", leaf_ext(), issuer=inter2), [inter2[0], inter0[0]], "not signed by a trusted")
run_case("extended key usage without serverAuth", E("b9", "x", "p256", leaf_ext(eku="clientAuth"), issuer=interEC), [interEC[0]], "not allowed")
run_case("key usage without digitalSignature", E("b10", "x", "p256", leaf_ext(ku="keyEncipherment"), issuer=interEC), [interEC[0]], "not allowed")
run_case("unknown critical extension",
         E("b11", "x", "p256", leaf_ext(extra="1.2.3.4=critical,ASN1:UTF8String:hello\n"), issuer=interEC), [interEC[0]], "not allowed")
good = E("b12", "x", "p256", leaf_ext(), issuer=interEC)
bad = tamper(good[0], path("b12bad.pem"))
run_case("leaf signature tampered", (bad, good[1]), [interEC[0]], "signature is invalid")
# (A server holding the wrong private key cannot be built here: s_server refuses to
# start with a mismatched key. That failure is the "wrong key" case in crypto_test.py.)

print("ALL PASSED" if not fails else "%d FAILED" % fails)
for p in made:
    try: os.remove(p)
    except FileNotFoundError: pass
if os.path.exists(path("roots.pem") + ".srl"): pass
for f in os.listdir(WORK): os.remove(os.path.join(WORK, f))
os.rmdir(WORK)
sys.exit(1 if fails else 0)
