PORTNAME=	arcana
DISTVERSIONPREFIX=	v
DISTVERSION=	0.95.0
CATEGORIES=	sysutils www

MAINTAINER=	pouria@FreeBSD.org
COMMENT=	Agent and web console for a fleet of FreeBSD hosts
WWW=		https://github.com/arcana-org/arcana

LICENSE=	BSD2CLAUSE
LICENSE_FILE=	${WRKSRC}/LICENSE

BUILD_DEPENDS=	cblink-gen:devel/cblink
LIB_DEPENDS=	libcblink.so:devel/cblink

USES=		uidfix

USE_GITHUB=	yes
GH_ACCOUNT=	arcana-org
GH_PROJECT=	arcana
# The submodules, at the commits the tree's are at, which a GitHub
# tarball does not carry: jailconf(8) and libjailconf; libipfeeds and
# libwebpush, linked in; stamp: stampd(8), the STAMP reflector the agent
# runs in the FIBs of its services, built and installed with the rest.
GH_TUPLE=	arcana-org:jailconf:b0e9d5db52594b38382d61c1febb2036994a02bb:jailconf/jailconf \
		arcana-org:ipfeeds:14b8f4b50046babc0d2582c27c2852ea7eeee5f4:ipfeeds/ipfeeds \
		arcana-org:libwebpush:6b2c1c42761d67b88c547867fd7a90851e4e8e84:libwebpush/libwebpush \
		arcana-org:stamp:052c098738611a2999e313569d2a5fd8797e364b:stamp/stamp

# stampd gives up root to its own user once bound; the agent builds
# itself as a user nothing else is (arcana-agent(8), BUILDS); not in
# the ports' UIDs and GIDs yet, so in this port's.
USERS=		_stampd _arcanabuild
GROUPS=		_stampd _arcanabuild
UID_FILES=	${PORTSDIR}/UIDs ${FILESDIR}/UIDs
GID_FILES=	${PORTSDIR}/GIDs ${FILESDIR}/GIDs

MAKE_ARGS=	LOCALBASE=${LOCALBASE} \
		PREFIX=${PREFIX} \
		WWWDIR=${WWWDIR}
# The test suite is built only by "make test".
MAKE_ENV=	WITHOUT_DEBUG_FILES=yes \
		WITHOUT_TESTS=yes

OPTIONS_DEFINE=		CLUSTER CONSOLE DEVICE_PAIRING WEBGPU
OPTIONS_DEFAULT=	CONSOLE
OPTIONS_SUB=		yes

CLUSTER_DESC=	Console cluster replicated by Raft (no effect without CONSOLE)
CONSOLE_DESC=	Web console: its server and the PWA (else only the jail host's programs)
DEVICE_PAIRING_DESC=	Enable HTTPS device authorization in arcana-enrol
DEVICE_PAIRING_LIB_DEPENDS=	libcurl.so:ftp/curl
DEVICE_PAIRING_MAKE_ARGS=	DEVICE_PAIRING=yes
WEBGPU_DESC=	Network map drawn with WebGPU where the browser has it (else WebGL 2)
WEBGPU_IMPLIES=	CONSOLE
# The console's HTTP server is on libwebsockets; the PWA compiles libucl
# and libyaml, the releases base imports, to wasm: their sources, as
# /usr/src has them, fetched here (a package build has no /usr/src).
# libyang for ydescgen, which writes what the console's module
# descriptions take of Arcana's modules at the build.
CONSOLE_BUILD_DEPENDS=	emcc:devel/emscripten \
			libyang3>0:net/libyang3
CONSOLE_LIB_DEPENDS=	libwebsockets.so:net/libwebsockets
CONSOLE_USES=		ssl
CONSOLE_GH_TUPLE=	vstakhov:libucl:0.10.0:libucl/libucl \
			yaml:libyaml:0.2.5:libyaml/libyaml
# arcana-console's libcrypto must be the one libwebsockets uses.
CONSOLE_MAKE_ARGS=	LIBUCL_SRC=${WRKSRC_libucl} \
			LIBYAML_SRC=${WRKSRC_libyaml} \
			SSL_CFLAGS="-I${OPENSSLINC}" \
			SSL_LDFLAGS="-L${OPENSSLLIB}"
CONSOLE_MAKE_ENV_OFF=	WITHOUT_CONSOLE=yes
# The console's cluster: nodes.c and its Raft, craft.c; off unless
# chosen ("make config").
CLUSTER_MAKE_ENV=	WITH_CLUSTER=yes
# The map's WebGPU is emscripten's emdawnwebgpu port, its package taken
# here so that the build fetches nothing.
EMDAWN_V=		v20260423.175430
WEBGPU_MASTER_SITES=	https://github.com/google/dawn/releases/download/${EMDAWN_V}/:dawn
WEBGPU_DISTFILES=	emdawnwebgpu_pkg-${EMDAWN_V}.zip:dawn
WEBGPU_MAKE_ARGS=	EMDAWN=${WRKDIR}/emdawnwebgpu_pkg/emdawnwebgpu.port.py
WEBGPU_MAKE_ENV=	WITH_WEBGPU=yes

SUB_FILES=	pkg-message

# Build everything with the tests and run them with kyua(1) in the build
# tree, as "make check" does.  Cases needing root, or Chromium for the
# PWA, are skipped without them.
do-test:
	cd ${WRKSRC} && ${SETENV} ${MAKE_ENV:NWITHOUT_TESTS=*} ${MAKE_CMD} \
	    ${MAKE_ARGS} check

.include <bsd.port.pre.mk>

# FreeBSD 16.0 and later alone (16-CURRENT among them).
.if ${OSVERSION} < 1600000
IGNORE=		needs FreeBSD 16.0 or later
.endif

.include <bsd.port.post.mk>
