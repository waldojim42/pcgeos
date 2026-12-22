#!/usr/bin/env python3
"""Build roots/SSLROOTS.DAT from Mozilla's CA list (curl.se/ca/cacert.pem).

Usage: python3 -I tools/build_rootstore.py roots/cacert.pem roots/SSLROOTS.DAT roots/ROOTS.TXT

Only what the TLS client needs is kept per root: the subject name (to match a
server chain's issuer) and the SubjectPublicKeyInfo (to check the signature).
Roots with key types the client cannot verify (anything but RSA >= 2048 bits,
P-256, P-384) or that have already expired are left out and listed in ROOTS.TXT.

File format (all numbers big-endian):
  8 bytes   "TLSROOT1"
  u16       record count
  u16       0
  record:   u16 subjectLen, u16 spkiLen, subject DER (Name SEQUENCE), SPKI DER
"""
import base64, re, struct, sys, time

def tlv(b, i):
    tag = b[i]; l = b[i + 1]; hdr = 2
    if l & 0x80:
        nb = l & 0x7f; l = int.from_bytes(b[i + 2:i + 2 + nb], "big"); hdr = 2 + nb
    return tag, hdr, l

def children(b, i):
    """yield (start, end, tag) for each element inside the constructed element at i"""
    tag, hdr, l = tlv(b, i)
    p, end = i + hdr, i + hdr + l
    while p < end:
        t, h, ll = tlv(b, p)
        yield p, p + h + ll, t
        p += h + ll

def parse_time(b, s, e):
    tag, hdr, l = tlv(b, s)
    v = b[s + hdr:s + hdr + l].decode()
    if tag == 0x17:
        y = int(v[:2]); y += 2000 if y < 50 else 1900; v = v[2:]
    else:
        y = int(v[:4]); v = v[4:]
    mo, d, h, mi = int(v[0:2]), int(v[2:4]), int(v[4:6]), int(v[6:8])
    import calendar
    return calendar.timegm((y, mo, d, h, mi, 0))

def name_of(b, s, e):
    """readable CN (or O) of a Name, for the listing only"""
    out = {}
    for rs, re_, _ in children(b, s):
        for as_, ae, _ in children(b, rs):
            kids = list(children(b, as_))
            oid = b[kids[0][0] + 2:kids[0][1]]
            ts, te, _ = kids[1]
            t, h, l = tlv(b, ts)
            out[oid.hex()] = b[ts + h:ts + h + l].decode("utf-8", "replace")
    return out.get("550403") or out.get("55040a") or "?"

OID_RSA = bytes.fromhex("2a864886f70d010101")
OID_EC = bytes.fromhex("2a8648ce3d0201")
CURVES = {bytes.fromhex("2a8648ce3d030107"): "P-256", bytes.fromhex("2b81040022"): "P-384"}

def key_kind(b, s, e):
    """returns a short description when supported, else None / reason"""
    kids = list(children(b, s))
    alg = kids[0]
    akids = list(children(b, alg[0]))
    oid = b[akids[0][0] + 2:akids[0][1]]
    if oid == OID_RSA:
        bs = kids[1][0]; t, h, l = tlv(b, bs)
        seq = bs + h + 1                                   # skip unused-bits byte
        n_el = list(children(b, seq))[0]
        t, h, l = tlv(b, n_el[0])
        n = b[n_el[0] + h:n_el[0] + h + l].lstrip(b"\0")
        bits = len(n) * 8
        return ("RSA-%d" % bits) if bits >= 2048 and bits <= 4096 else None
    if oid == OID_EC:
        par = b[akids[1][0] + 2:akids[1][1]]
        return CURVES.get(par)
    return None

def main(src, dat, txt):
    pem = open(src).read()
    ders = [base64.b64decode(m) for m in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S)]
    header = [l for l in pem.splitlines() if l.startswith("## Certificate data")]
    now = time.time()
    recs, listing, skipped = [], [], []
    for d in ders:
        cert = list(children(d, 0))[0]                       # tbsCertificate
        items = list(children(d, cert[0]))
        if d[items[0][0]] == 0xA0: items = items[1:]         # version
        _serial, _alg, _issuer, validity, subject, spki = items[:6]
        nb, na = [parse_time(d, s, e) for s, e, _ in children(d, validity[0])]
        name = name_of(d, subject[0], subject[1])
        kind = key_kind(d, spki[0], spki[1])
        if kind is None:
            skipped.append("%s (unsupported key)" % name); continue
        if na < now:
            skipped.append("%s (expired)" % name); continue
        recs.append(struct.pack(">HH", subject[1] - subject[0], spki[1] - spki[0]) + d[subject[0]:subject[1]] + d[spki[0]:spki[1]])
        listing.append("%-8s %s" % (kind, name))
    blob = b"TLSROOT1" + struct.pack(">HH", len(recs), 0) + b"".join(recs)
    open(dat, "wb").write(blob)
    with open(txt, "w") as f:
        f.write("Trusted root certificates for the TLS 1.3 client\n")
        f.write("Source: https://curl.se/ca/cacert.pem  (%s)\n" % (header[0][3:] if header else "Mozilla CA list"))
        f.write("Built by tools/build_rootstore.py. %d roots kept, %d left out, %d bytes.\n\n" % (len(recs), len(skipped), len(blob)))
        f.write("\n".join(sorted(listing, key=lambda s: s[9:].lower())) + "\n")
        if skipped:
            f.write("\nLeft out:\n  " + "\n  ".join(skipped) + "\n")
    print("%d roots, %d skipped, %d bytes" % (len(recs), len(skipped), len(blob)))

main(*sys.argv[1:4])
