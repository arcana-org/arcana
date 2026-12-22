.include "${.CURDIR}/../../../share/mk/arcana.mk"

TESTSDIR=	${TESTSBASE}/arcana/console
ATF_TESTS_C=	pwa_test \
		pairing_test \
		dashboard_test \
		console_test \
		profile_test \
		yaml_test \
		altmark_test

# Render the dashboard offline with a fixture for browser storage.
SRCS.dashboard_test=	dashboard_test.c html.c json.c monitors.c
CFLAGS.dashboard_test.c+= -ffunction-sections -fdata-sections
CFLAGS.json.c+=		-ffunction-sections
CFLAGS.monitors.c+=	-ffunction-sections
LDFLAGS.dashboard_test+= -Wl,--gc-sections

# The page's YANG-CBOR reader, for the pass-through's case.
SRCS.console_test=	console_test.c harness.c ycbor.c
# The HTTP test driver is expensive to optimize in a default Clang build.
# Set CONSOLE_TEST_OPT= to use the inherited optimization flags.
.if "${CFLAGS:ts,}" == "-O2,-pipe" && empty(.MAKEOVERRIDES:MCFLAGS) && \
    !defined(CFLAGS.console_test.c) && empty(COPTS) && empty(CFLAGS_LAST) && \
    empty(CFLAGS.clang) && empty(CFLAGS.gcc) && \
    empty(CFLAGS.console_test) && empty(CFLAGS_console_test)
_CONSOLE_TEST_MODE=	${COMPILER_TYPE}-${MK_ASAN}-${MK_UBSAN}
CONSOLE_TEST_OPT?=	${_CONSOLE_TEST_MODE:Mclang-no-no:S/clang-no-no/-O0/}
.endif
CFLAGS.console_test.c+=	${CONSOLE_TEST_OPT:U}
# The permits nacm-sync writes with deny, as the console's build made
# them (nacmallow.h).
CFLAGS.console_test.c+=	-I${.OBJDIR}/..
SRCS.profile_test=	profile_test.c harness.c
SRCS.pairing_test=	pairing_test.c harness.c
SRCS.pwa_test=		pwa_test.c harness.c qrcodegen.c
.PATH:			${.CURDIR}/../../arcana-ui/vendor/qrcodegen
CFLAGS.pwa_test.c+=	-I${.CURDIR}/../../arcana-ui/vendor/qrcodegen
# The cluster's Raft (craft.c), built WITH_CLUSTER alone: without it the
# cluster's cases skip, and arcana-console:cluster says the build has
# none.
.if ${MK_CLUSTER} != "no"
ATF_TESTS_C+=		raft_test
SRCS.raft_test=		raft_test.c craft.c
CFLAGS.console_test.c+=	-DARCANA_CLUSTER
CFLAGS.pairing_test.c+=	-DARCANA_CLUSTER
CFLAGS.pwa_test.c+=	-DARCANA_CLUSTER
.endif
# Alternate marking's loss and RFC 9342's clusters (amclust.c), alone.
SRCS.altmark_test=	altmark_test.c amclust.c
# The panel's YAML, natively: base's libucl and libyaml.
SRCS.yaml_test=		yaml_test.c yaml.c
CFLAGS.yaml_test.c+=	-DDISTDIR='"${.OBJDIR}/../../arcana-ui/dist"'
CFLAGS.yaml.c+=		-I/usr/include/private/yaml
LDADD.yaml_test+=	-lprivateyaml
.PATH:			${.CURDIR}/.. ${.CURDIR}/../../arcana-ui/src

CFLAGS+=	${UCL_CFLAGS} ${SSL_CFLAGS} ${CBLINK_CFLAGS} -DTESTSRC='"${.CURDIR}"'
# pwa_mapgpu: the page's WebGPU backend, built only WITH_WEBGPU.
.if ${MK_WEBGPU} != "no"
CFLAGS.pwa_test.c+=	-DARC_WEBGPU
.endif
LDADD+=		${UCL_LIBS} ${SSL_LDFLAGS} -lssl -lcrypto -lm

# No mtree(8) hierarchy outside the tree: create the directory first.
beforeinstall: .PHONY
	${INSTALL} -d -o ${BINOWN} -g ${BINGRP} -m 0755 ${DESTDIR}${TESTSDIR}

.include <bsd.test.mk>
