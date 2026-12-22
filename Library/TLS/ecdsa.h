/* ecdsa.h - ECDSA signature verification on NIST P-256 and P-384 */
#ifndef ECDSA_H
#define ECDSA_H
#include "tlscrypt.h"

#define EC_P256 1
#define EC_P384 2

/* pub: uncompressed point 04 || X || Y. hash: digest of the signed data (any
 * length; it is truncated to the curve size as ECDSA specifies). sigDer: the
 * DER SEQUENCE { INTEGER r, INTEGER s } used in X.509 and TLS. Returns 1 if valid. */
int EcdsaVerifyDer(uint8_t curve, const uint8_t *pub, uint16_t pubLen,
                   const uint8_t *hash, uint16_t hashLen,
                   const uint8_t *sigDer, uint16_t sigLen);
#endif
