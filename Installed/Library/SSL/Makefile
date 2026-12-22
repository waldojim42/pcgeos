#
# THIS FILE HAS BEEN GENERATED AUTOMATICALLY.
#
# If you edit it, you will lose your changes, should it be regenerated.
#
GEODE           = ssl
ASM_TO_OBJS     =
UI_TO_RDFS      =
SRCS            = x509.c chachapoly.c sha256.c bn.c certcheck.c sha512.c\
                  rsa.c ecdsa.c x25519.c tls13.c sslglue.c ecdsa.h\
                  tlscrypt.h rsa.h x509.h tls13.h certcheck.h bn.h\
                  ec_curves.h sha512_consts.h tlsport.h
OBJS            = x509.obj chachapoly.obj sha256.obj bn.obj certcheck.obj\
                  sha512.obj rsa.obj ecdsa.obj x25519.obj tls13.obj\
                  sslglue.obj
LOBJS           =
LIBOBJ          = $(DEVEL_DIR)/Include/$(GEODE).ldf
LIBNAME         = ssl

SYSMAKEFILE     = geode.mk

#include <geos.mk>
#include <gpath.mk>

#if exists(local.mk)
#include "local.mk"
#else
#include <$(SYSMAKEFILE)>
#endif

#if exists($(DEPFILE))
#include "$(DEPFILE)"
#endif
