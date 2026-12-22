/*
 * tlsport.h - integer types and string functions for the TLS code, on the
 * host (for the tests) and in GEOS (define __GEOS__; Watcom, 16-bit large model).
 */
#ifndef TLSPORT_H
#define TLSPORT_H

#ifdef __GEOS__
#include <Ansi/string.h>
typedef unsigned char  uint8_t;
typedef unsigned short uint16_t;
typedef unsigned long  uint32_t;
typedef signed char    int8_t;
typedef short          int16_t;
typedef long           int32_t;
#else
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

#endif
