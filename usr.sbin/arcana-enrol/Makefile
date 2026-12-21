PROG=		arcana-enrol
SRCS=		arcana-enrol.c
MAN=		arcana-enrol.8

.include "${.CURDIR}/../../share/mk/arcana.mk"

CFLAGS+=	${UCL_CFLAGS} ${SSL_CFLAGS} -DPREFIX='"${PREFIX}"'
LDADD+=		${UCL_LIBS} ${SSL_LDFLAGS} -lcrypto -lfetch

DEVICE_PAIRING?=	no
.if ${DEVICE_PAIRING} == "yes"
CURL_CFLAGS?=	-I${LOCALBASE}/include
CURL_LIBS?=	-L${LOCALBASE}/lib -lcurl
SRCS+=		device.c
CFLAGS+=	${CURL_CFLAGS} -DARCANA_ENROL_DEVICE
LDADD+=		${CURL_LIBS}
.endif

.include <bsd.prog.mk>
