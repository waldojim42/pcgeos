/* rsa.h - RSA signature verification (public key operations only) */
#ifndef RSA_H
#define RSA_H
#include "tlscrypt.h"

/* n and e are big-endian, as found in a DER RSAPublicKey (leading zeros are
 * tolerated). hash is the digest of the signed data, computed with hashAlg
 * (HASH_SHA256/384/512). Return 1 if the signature is valid. */
int RsaVerifyPkcs1(const uint8_t *n, uint16_t nLen, const uint8_t *e, uint16_t eLen,
                   uint8_t hashAlg, const uint8_t *hash,
                   const uint8_t *sig, uint16_t sigLen);

/* RSASSA-PSS with MGF1 using the same hash and a salt as long as the hash
 * (what TLS 1.3 requires) */
int RsaVerifyPss(const uint8_t *n, uint16_t nLen, const uint8_t *e, uint16_t eLen,
                 uint8_t hashAlg, const uint8_t *hash,
                 const uint8_t *sig, uint16_t sigLen);

#endif
