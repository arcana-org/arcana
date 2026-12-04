# Common settings, included by every Makefile in the tree:
#
#	.include "${.CURDIR}/<path to top>/share/mk/arcana.mk"

.if !target(__<arcana.mk>__)
__<arcana.mk>__:

ARC_TOP:=	${.PARSEDIR:tA:H:H}

# Build products go to ${ARC_TOP}/obj, mirroring the tree, unless
# MAKEOBJDIRPREFIX or MAKEOBJDIR in the environment says where else.
.if !defined(MAKEOBJDIRPREFIX) && !defined(MAKEOBJDIR)
.if ${.CURDIR:tA} == ${ARC_TOP}
ARC_OBJDIR=	${ARC_TOP}/obj
.else
ARC_OBJDIR=	${ARC_TOP}/obj/${.CURDIR:tA:S,^${ARC_TOP}/,,}
.endif
.if ${.OBJDIR:tA} != ${ARC_OBJDIR}
.if !exists(${ARC_OBJDIR}/.)
__objdir!=	mkdir -p ${ARC_OBJDIR} && echo ${ARC_OBJDIR}
.endif
.OBJDIR:	${ARC_OBJDIR}
.endif
# make obj: that directory, made already, not bsd.obj.mk's /usr/obj.
obj: .PHONY
	@mkdir -p ${.OBJDIR} ${SRCS:M*/*:H:O:u:S,^,${.OBJDIR}/,}
.endif

# Per-machine overrides (linker, where cblink lives) and the options make
# config keeps; see config.mk.sample.  Read before the options are
# decided, so that its WITH_ and WITHOUT_ lines count as the command
# line's do.
.sinclude "${ARC_TOP}/config.mk"

# Hardened, every program and library: full RELRO (bsd.prog.mk's and
# bsd.lib.mk's RELRO, on by default, with BIND_NOW's -z now) and
# _FORTIFY_SOURCE=2 (bsd.sys.mk's FORTIFY_SOURCE, 0 unless set).
# WITHOUT_BIND_NOW and FORTIFY_SOURCE=0 turn them off.  The page's
# WebAssembly is emcc's, and none of this.
.if !defined(WITHOUT_BIND_NOW)
WITH_BIND_NOW=	yes
.endif
FORTIFY_SOURCE?=	2

.include <bsd.opts.mk>

# WITHOUT_CONSOLE builds only what a jail host runs (arcana-agent, jailconf,
# arcanactl), with no need for libwebsockets or emcc.  WITH_WEBGPU draws
# the network map's moving layer with WebGPU where the browser has it,
# with Dawn's emdawnwebgpu ("make depends"); without it, WebGL 2 alone.
# WITH_CLUSTER builds the console with its cluster (nodes.c and its
# Raft, craft.c, the consoles' family): without it, the default, a
# console that is never one of several, nothing of the cluster in it.
__DEFAULT_YES_OPTIONS=	CONSOLE
__DEFAULT_NO_OPTIONS=	CLUSTER WEBGPU
.include <bsd.mkopt.mk>

PREFIX?=	/usr/local
LOCALBASE?=	/usr/local
BINDIR?=	${PREFIX}/sbin
MANDIR?=	${PREFIX}/share/man/man
TESTSBASE?=	${PREFIX}/tests

CSTD?=		c17
WARNS?=		6

# The generated schema contains tables and codec adapters. The
# implementation of the codec is compiled with the usual flags.
CFLAGS.ymodel_schema.c+=	-O0

# cblink: the transport between arcana-agent and its clients.  It comes
# with the tree as the submodule cblink/ (git submodule update --init):
# the top-level make builds it first, in its own object directory, and
# the programs use it from there, finding libcblink.so by an rpath, so
# nothing of it need be installed to build or to test; make install
# installs it with the rest.  Without the submodule (a release tarball,
# the port) an installed cblink is used, devel/cblink's at CBLINK_PREFIX.
.if !defined(CBLINK_PREFIX) && exists(${ARC_TOP}/cblink/share/cblink/cblink.mk)
CBLINK_SUBMODULE=	yes
.if defined(MAKEOBJDIRPREFIX)
CBLINK_OBJ?=	${MAKEOBJDIRPREFIX}${ARC_TOP}/cblink
.else
CBLINK_OBJ?=	${ARC_TOP}/cblink/obj
.endif
CBLINK_MK?=	${ARC_TOP}/cblink/share/cblink/cblink.mk
CBLINK_GEN?=	${CBLINK_OBJ}/usr.bin/cblink-gen/cblink-gen
CBLINK_CFLAGS?=	-I${ARC_TOP}/cblink/lib/libcblink
.if defined(CBLINK_STATIC)
# A program shipped to other hosts (the agent, by agent-update) carries
# its own libcblink, the submodule's: a host's may be older, and the
# program would not run there.  libcbor and OpenSSL stay shared.
CBLINK_LIBS?=	${CBLINK_OBJ}/lib/libcblink/libcblink_pic.a \
		${LOCALBASE}/lib/libcbor.so -lssl -lcrypto -lm
DPADD+=		${CBLINK_OBJ}/lib/libcblink/libcblink_pic.a
.else
CBLINK_LIBS?=	-L${CBLINK_OBJ}/lib/libcblink -lcblink
LDFLAGS+=	-Wl,-rpath,${CBLINK_OBJ}/lib/libcblink
.endif
.else
CBLINK_SUBMODULE=	no
CBLINK_PREFIX?=	${LOCALBASE}
CBLINK_MK?=	${CBLINK_PREFIX}/share/cblink/cblink.mk
.if !exists(${CBLINK_MK})
.error cblink is not at CBLINK_PREFIX=${CBLINK_PREFIX} (no ${CBLINK_MK}): \
check out the submodule (git submodule update --init), install \
devel/cblink, or set CBLINK_PREFIX in ${ARC_TOP}/config.mk, where \
the top of the tree is $${ARC_TOP}
.endif
CBLINK_GEN?=	${CBLINK_PREFIX}/bin/cblink-gen
CBLINK_CFLAGS?=	-I${CBLINK_PREFIX}/include
CBLINK_LIBS?=	-L${CBLINK_PREFIX}/lib -lcblink
.endif

# libwebpush(3): Web Push's encryption (RFC 8291) and VAPID tokens
# (RFC 8292), for the console's notifications (push.c).  It comes with
# the tree as the submodule libwebpush/: the top-level make builds it
# first, in its own object directory, and the console links it in whole
# (libwebpush_pic.a), so nothing of it is installed.  Without the
# submodule an installed one is used, at WEBPUSH_PREFIX.
.if !defined(WEBPUSH_PREFIX) && exists(${ARC_TOP}/libwebpush/webpush.h)
WEBPUSH_SUBMODULE=	yes
.if defined(MAKEOBJDIRPREFIX)
WEBPUSH_OBJ?=	${MAKEOBJDIRPREFIX}${ARC_TOP}/libwebpush
.else
WEBPUSH_OBJ?=	${ARC_TOP}/libwebpush/obj
.endif
WEBPUSH_CFLAGS?=	-I${ARC_TOP}/libwebpush
WEBPUSH_LIBS?=	${WEBPUSH_OBJ}/libwebpush_pic.a
.else
WEBPUSH_SUBMODULE=	no
WEBPUSH_PREFIX?=	${LOCALBASE}
WEBPUSH_CFLAGS?=	-I${WEBPUSH_PREFIX}/include
WEBPUSH_LIBS?=	-L${WEBPUSH_PREFIX}/lib -lwebpush
.endif
# libipfeeds: the threat feeds' generic work (formats, presets, parsing,
# the safe HTTPS fetch, ipfw's table swapped in), the submodule
# ipfeeds/, built by the top-level make before anything that links it,
# in its own object directory, and linked in: the agent is shipped to
# hosts that have none.  Without the submodule an installed one, at
# IPFEEDS_PREFIX, is linked in the same way.
.if !defined(IPFEEDS_PREFIX) && exists(${ARC_TOP}/ipfeeds/lib/libipfeeds/ipfeeds.h)
IPFEEDS_SUBMODULE=	yes
.if defined(MAKEOBJDIRPREFIX)
IPFEEDS_OBJ?=	${MAKEOBJDIRPREFIX}${ARC_TOP}/ipfeeds
.else
IPFEEDS_OBJ?=	${ARC_TOP}/ipfeeds/obj
.endif
IPFEEDS_CFLAGS?=	-I${ARC_TOP}/ipfeeds/lib/libipfeeds
IPFEEDS_LIBA?=	${IPFEEDS_OBJ}/lib/libipfeeds/libipfeeds_pic.a
.else
IPFEEDS_SUBMODULE=	no
IPFEEDS_PREFIX?=	${LOCALBASE}
IPFEEDS_CFLAGS?=	-I${IPFEEDS_PREFIX}/include
IPFEEDS_LIBA?=	${IPFEEDS_PREFIX}/lib/libipfeeds_pic.a
.endif
IPFEEDS_LIBS?=	${IPFEEDS_LIBA} -lfetch -lssl -lcrypto -lpthread

# libwebsockets(3), the console's HTTP server (net/libwebsockets).
LWS_CFLAGS?=	-I${LOCALBASE}/include
LWS_LIBS?=	-L${LOCALBASE}/lib -lwebsockets

# The C libraries the console's page compiles to WebAssembly: their
# sources, not a built library, the system's (pkgbase's FreeBSD-src
# installs them); LIBUCL_SRC and LIBYAML_SRC name other trees.
LIBUCL_SRC?=	/usr/src/contrib/libucl
LIBYAML_SRC?=	/usr/src/contrib/libyaml

# The map's WebGPU (WITH_WEBGPU), emscripten's emdawnwebgpu port: Dawn's
# package, the release emscripten pins, which "make depends" fetches into
# ${EMDAWN_DIR} (or takes from the zip put there by hand), so that the
# build itself fetches nothing.  EMDAWN names its port file;
# EMDAWN=emdawnwebgpu has emcc fetch it instead, at build time.
EMDAWN_V=	v20260423.175430
EMDAWN_SHA512=	42784f70b67197c614322f9fabb0f1dc64228a0de10e88f99941fa9d29bee9ad6683f4651d4eefd5a7a9fbd1f976eb522b190b683219ed1793e9b531c602ffa6
EMDAWN_ZIP=	emdawnwebgpu_pkg-${EMDAWN_V}.zip
EMDAWN_URL=	https://github.com/google/dawn/releases/download/${EMDAWN_V}/${EMDAWN_ZIP}
EMDAWN_DIR?=	${ARC_TOP}/build/emdawnwebgpu
EMDAWN?=	${EMDAWN_DIR}/emdawnwebgpu_pkg/emdawnwebgpu.port.py

# OpenSSL's libcrypto, for WebAuthn signatures: base's unless these name
# another one, which must be the one libwebsockets uses.
SSL_CFLAGS?=
SSL_LDFLAGS?=

# libucl from base, private but installed with its header.
UCL_CFLAGS=	-I/usr/include/private/ucl
UCL_LIBS=	-lprivateucl

# The family spec shared by arcana-agent, arcanactl and the web backend.
ARC_SPEC=	${ARC_TOP}/share/arcana/arcana.yaml

# jailconf (libjailconf, jailconf(8)): the submodule jailconf/, its own
# repository.  The top-level make builds it first, in its own object
# directory, without its tests; the agent links libjailconf from there
# (an internal library: nothing of it is installed), make install
# installs jailconf(8).  The port fetches the same tree into jailconf/.
.if !exists(${ARC_TOP}/jailconf/lib/libjailconf/jailconf.h)
.error jailconf/ is empty: git submodule update --init
.endif
.if defined(MAKEOBJDIRPREFIX)
JAILCONF_OBJ?=	${MAKEOBJDIRPREFIX}${ARC_TOP}/jailconf
.else
JAILCONF_OBJ?=	${ARC_TOP}/jailconf/obj
.endif
JAILCONF_CFLAGS=	-I${ARC_TOP}/jailconf/lib/libjailconf
JAILCONF_LIBS=	${JAILCONF_OBJ}/lib/libjailconf/libjailconf_pie.a

# libstamp: STAMP's packets and its sender's core, the submodule stamp/
# (with stampd(8) and stamp(1)), built by the top-level make before the
# agent (stamp-build) in its own object directory; the agent's prober
# links it in for its STAMP sender (gula/probe.c).
.if !exists(${ARC_TOP}/stamp/lib/libstamp/stamp.h)
.error stamp/ is empty: git submodule update --init
.endif
.if defined(MAKEOBJDIRPREFIX)
STAMP_OBJ?=	${MAKEOBJDIRPREFIX}${ARC_TOP}/stamp
.else
STAMP_OBJ?=	${ARC_TOP}/stamp/obj
.endif
STAMP_CFLAGS=	-I${ARC_TOP}/stamp/lib/libstamp
STAMP_LIBS=	${STAMP_OBJ}/lib/libstamp/libstamp.a

# No mtree(8) hierarchy outside the source tree: make the directories
# before installing.
jg-dirs: .PHONY
	${INSTALL} -d ${DESTDIR}${BINDIR} ${DESTDIR}${MANDIR}8 \
	    ${DESTDIR}${PREFIX}/etc/rc.d
beforeinstall: jg-dirs

# The files and directories FILESGROUPS install belong to root unless
# told otherwise; follow SHAREOWN, which an unprivileged staging sets.
.for _d in CONFDIR RCDIR
${_d}_OWN?=	${SHAREOWN}
${_d}_GRP?=	${SHAREGRP}
.endfor
.for _g in CONF RC
${_g}OWN?=	${SHAREOWN}
${_g}GRP?=	${SHAREGRP}
.endfor

# atf.test.mk only knows LDADD_atf_c inside the source tree; base ships
# atf-c as a private library with its header in /usr/include.
LDADD_atf_c=	-lprivateatf-c

.endif
