##############################################################################
#
# PROJECT:	SSL library (TLS 1.3 client)
# FILE:		local.mk
#
# compiler options
# -ecp		Pascal calling convention by default
# -zu		DS != SS
# -zc		put strings in the code segment
#
##############################################################################

CCOMFLAGS	+= -ecp -zu -zc -D__GEOS__

#include        <$(SYSMAKEFILE)>

# Debug log: add -DSSL_TRACE to CCOMFLAGS above to write SSLLOG.TXT (private data dir)
