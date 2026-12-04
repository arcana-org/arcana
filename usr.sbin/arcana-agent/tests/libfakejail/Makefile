# libfakejail.so: the jail system calls answered from a file of the
# test's, preloaded into the agent the tests start (fakejail.c).  For
# the tests alone: installed beside them, never where rtld(1) looks.

SHLIB_NAME=	libfakejail.so
SRCS=		fakejail.c
LDADD+=		-lutil
MAN=

.include "${.CURDIR}/../../../../share/mk/arcana.mk"

SHLIBDIR=	${TESTSBASE}/arcana/arcana-agent
# It defines libc's own functions (gethostname(3) and the rest) to stand
# in for them: _FORTIFY_SOURCE's inline wrappers of those would be
# defined twice.
FORTIFY_SOURCE=	0

# No mtree(8) hierarchy outside the tree: create the directory first.
beforeinstall: .PHONY
	${INSTALL} -d -o ${BINOWN} -g ${BINGRP} -m 0755 ${DESTDIR}${SHLIBDIR}

.include <bsd.lib.mk>
