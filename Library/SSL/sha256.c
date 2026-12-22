/* sha256.c - SHA-256 (FIPS 180-4), HMAC (RFC 2104), HKDF (RFC 5869) */
#include "tlsport.h"
#include "tlscrypt.h"

static const uint32_t K[64] = {
    0x428a2f98UL,0x71374491UL,0xb5c0fbcfUL,0xe9b5dba5UL,0x3956c25bUL,0x59f111f1UL,0x923f82a4UL,0xab1c5ed5UL,
    0xd807aa98UL,0x12835b01UL,0x243185beUL,0x550c7dc3UL,0x72be5d74UL,0x80deb1feUL,0x9bdc06a7UL,0xc19bf174UL,
    0xe49b69c1UL,0xefbe4786UL,0x0fc19dc6UL,0x240ca1ccUL,0x2de92c6fUL,0x4a7484aaUL,0x5cb0a9dcUL,0x76f988daUL,
    0x983e5152UL,0xa831c66dUL,0xb00327c8UL,0xbf597fc7UL,0xc6e00bf3UL,0xd5a79147UL,0x06ca6351UL,0x14292967UL,
    0x27b70a85UL,0x2e1b2138UL,0x4d2c6dfcUL,0x53380d13UL,0x650a7354UL,0x766a0abbUL,0x81c2c92eUL,0x92722c85UL,
    0xa2bfe8a1UL,0xa81a664bUL,0xc24b8b70UL,0xc76c51a3UL,0xd192e819UL,0xd6990624UL,0xf40e3585UL,0x106aa070UL,
    0x19a4c116UL,0x1e376c08UL,0x2748774cUL,0x34b0bcb5UL,0x391c0cb3UL,0x4ed8aa4aUL,0x5b9cca4fUL,0x682e6ff3UL,
    0x748f82eeUL,0x78a5636fUL,0x84c87814UL,0x8cc70208UL,0x90befffaUL,0xa4506cebUL,0xbef9a3f7UL,0xc67178f2UL
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void Block(Sha256 *c, const uint8_t *p)
{
    uint32_t w[16], a, b, cc, d, e, f, g, h, t1, t2;
    uint16_t i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | (uint32_t)p[3];
        p += 4;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        uint32_t wi;
        if (i < 16) {
            wi = w[i];
        } else {                            /* 16-word rolling schedule */
            uint32_t w15 = w[(i + 1) & 15], w2 = w[(i + 14) & 15];
            uint32_t s0 = ROR(w15, 7) ^ ROR(w15, 18) ^ (w15 >> 3);
            uint32_t s1 = ROR(w2, 17) ^ ROR(w2, 19) ^ (w2 >> 10);
            wi = w[i & 15] + s0 + w[(i + 9) & 15] + s1;
            w[i & 15] = wi;
        }
        t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + wi;
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

uint32_t TlsStrLen(const char *s)
{
    uint32_t n = 0;
    while (s[n]) n++;
    return n;
}

void Sha256Init(Sha256 *c)
{
    c->h[0] = 0x6a09e667UL; c->h[1] = 0xbb67ae85UL; c->h[2] = 0x3c6ef372UL; c->h[3] = 0xa54ff53aUL;
    c->h[4] = 0x510e527fUL; c->h[5] = 0x9b05688cUL; c->h[6] = 0x1f83d9abUL; c->h[7] = 0x5be0cd19UL;
    c->nlo = c->nhi = 0;
    c->n = 0;
}

void Sha256Update(Sha256 *c, const uint8_t *data, uint32_t len)
{
    uint32_t old = c->nlo;

    c->nlo += len;
    if (c->nlo < old) c->nhi++;
    while (len) {
        uint32_t room = SHA256_BLOCK - c->n;
        uint32_t take = len < room ? len : room;
        memcpy(c->buf + c->n, data, (size_t)take);
        c->n = (uint8_t)(c->n + take);
        data += take;
        len -= take;
        if (c->n == SHA256_BLOCK) {
            Block(c, c->buf);
            c->n = 0;
        }
    }
}

void Sha256Final(Sha256 *c, uint8_t out[SHA256_LEN])
{
    uint32_t bitsLo = c->nlo << 3;
    uint32_t bitsHi = (c->nhi << 3) | (c->nlo >> 29);
    uint8_t pad[SHA256_BLOCK + 8];
    uint16_t padLen, i;

    pad[0] = 0x80;
    memset(pad + 1, 0, sizeof(pad) - 1);
    padLen = (c->n < 56) ? (uint16_t)(56 - c->n) : (uint16_t)(120 - c->n);
    Sha256Update(c, pad, padLen);
    pad[0] = (uint8_t)(bitsHi >> 24); pad[1] = (uint8_t)(bitsHi >> 16);
    pad[2] = (uint8_t)(bitsHi >> 8);  pad[3] = (uint8_t)bitsHi;
    pad[4] = (uint8_t)(bitsLo >> 24); pad[5] = (uint8_t)(bitsLo >> 16);
    pad[6] = (uint8_t)(bitsLo >> 8);  pad[7] = (uint8_t)bitsLo;
    Sha256Update(c, pad, 8);
    for (i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(c->h[i] >> 24);
        out[i*4+1] = (uint8_t)(c->h[i] >> 16);
        out[i*4+2] = (uint8_t)(c->h[i] >> 8);
        out[i*4+3] = (uint8_t)c->h[i];
    }
}

void Sha256Hash(const uint8_t *data, uint32_t len, uint8_t out[SHA256_LEN])
{
    Sha256 c;
    Sha256Init(&c);
    Sha256Update(&c, data, len);
    Sha256Final(&c, out);
}

void HmacSha256(const uint8_t *key, uint32_t keyLen,
                const uint8_t *data, uint32_t len, uint8_t out[SHA256_LEN])
{
    uint8_t k[SHA256_BLOCK], pad[SHA256_BLOCK], inner[SHA256_LEN];
    Sha256 c;
    uint16_t i;

    memset(k, 0, sizeof(k));
    if (keyLen > SHA256_BLOCK) Sha256Hash(key, keyLen, k);
    else memcpy(k, key, (size_t)keyLen);

    for (i = 0; i < SHA256_BLOCK; i++) pad[i] = (uint8_t)(k[i] ^ 0x36);
    Sha256Init(&c);
    Sha256Update(&c, pad, SHA256_BLOCK);
    Sha256Update(&c, data, len);
    Sha256Final(&c, inner);

    for (i = 0; i < SHA256_BLOCK; i++) pad[i] = (uint8_t)(k[i] ^ 0x5c);
    Sha256Init(&c);
    Sha256Update(&c, pad, SHA256_BLOCK);
    Sha256Update(&c, inner, SHA256_LEN);
    Sha256Final(&c, out);
}

void HkdfExtract(const uint8_t *salt, uint32_t saltLen,
                 const uint8_t *ikm, uint32_t ikmLen, uint8_t prk[SHA256_LEN])
{
    static const uint8_t zeros[SHA256_LEN] = {0};

    if (salt == NULL || saltLen == 0) {
        salt = zeros;
        saltLen = SHA256_LEN;
    }
    HmacSha256(salt, saltLen, ikm, ikmLen, prk);
}

void HkdfExpand(const uint8_t prk[SHA256_LEN], const uint8_t *info,
                uint32_t infoLen, uint8_t *out, uint16_t outLen)
{
    uint8_t t[SHA256_LEN];
    uint8_t msg[SHA256_LEN + 80 + 1];   /* previous T, info (<=80 here), counter */
    uint8_t counter = 1;
    uint16_t tLen = 0, done = 0, take;

    /* info is limited to 80 bytes: enough for every TLS 1.3 label */
    if (infoLen > 80) infoLen = 80;
    while (done < outLen) {
        uint32_t m = 0;
        memcpy(msg, t, tLen);
        m = tLen;
        memcpy(msg + m, info, (size_t)infoLen);
        m += infoLen;
        msg[m++] = counter++;
        HmacSha256(prk, SHA256_LEN, msg, m, t);
        tLen = SHA256_LEN;
        take = (uint16_t)(outLen - done);
        if (take > SHA256_LEN) take = SHA256_LEN;
        memcpy(out + done, t, take);
        done = (uint16_t)(done + take);
    }
}

void HkdfExpandLabel(const uint8_t secret[SHA256_LEN], const char *label,
                     const uint8_t *context, uint8_t contextLen,
                     uint8_t *out, uint16_t outLen)
{
    uint8_t info[2 + 1 + 6 + 20 + 1 + 48];       /* labels <= 20 chars, contexts <= 48 bytes */
    uint8_t labelLen = (uint8_t)TlsStrLen(label);
    uint32_t n = 0;

    if (labelLen > 20 || contextLen > 48) { memset(out, 0, outLen); return; }   /* cannot happen */
    info[n++] = (uint8_t)(outLen >> 8);
    info[n++] = (uint8_t)outLen;
    info[n++] = (uint8_t)(6 + labelLen);
    memcpy(info + n, "tls13 ", 6); n += 6;
    memcpy(info + n, label, labelLen); n += labelLen;
    info[n++] = contextLen;
    if (contextLen) { memcpy(info + n, context, contextLen); n += contextLen; }
    HkdfExpand(secret, info, n, out, outLen);
}

int TlsMemEq(const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint8_t diff = 0;
    while (len--) diff |= (uint8_t)(*a++ ^ *b++);
    return diff == 0;
}
