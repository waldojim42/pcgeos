x509.obj \
x509.eobj: tlsport.h Ansi/string.h geos.h x509.h tlscrypt.h rsa.h \
                ecdsa.h
chachapoly.obj \
chachapoly.eobj: tlsport.h Ansi/string.h geos.h tlscrypt.h
sha256.obj \
sha256.eobj: tlsport.h Ansi/string.h geos.h tlscrypt.h
bn.obj \
bn.eobj: tlsport.h Ansi/string.h geos.h bn.h tlscrypt.h tls13.h \
                mulrow.h
certcheck.obj \
certcheck.eobj: tlsport.h Ansi/string.h geos.h certcheck.h tls13.h \
                tlscrypt.h x509.h
sha512.obj \
sha512.eobj: tlsport.h Ansi/string.h geos.h tlscrypt.h sha512_consts.h
rsa.obj \
rsa.eobj: tlsport.h Ansi/string.h geos.h bn.h tlscrypt.h tls13.h \
                rsa.h
ecdsa.obj \
ecdsa.eobj: tlsport.h Ansi/string.h geos.h bn.h tlscrypt.h tls13.h \
                ecdsa.h ec_curves.h
x25519.obj \
x25519.eobj: tlsport.h Ansi/string.h geos.h tlscrypt.h bn.h tls13.h
tls13.obj \
tls13.eobj: tlsport.h Ansi/string.h geos.h tls13.h tlscrypt.h \
                certcheck.h x509.h
sslglue.obj \
sslglue.eobj: geos.h resource.h geode.h heap.h library.h thread.h \
                object.h lmem.h sem.h sysstats.h timer.h timedate.h \
                file.h Ansi/string.h Ansi/stdlib.h medium.h ssl.h \
                tlscrypt.h tlsport.h tls13.h certcheck.h x509.h

sslEC.geo ssl.geo : geos.ldf ansic.ldf socket.ldf 