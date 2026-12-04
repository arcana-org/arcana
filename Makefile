# arcana, built with base make(1) and bsd.*.mk:
#
#	make && make check
#	make install [DESTDIR=dir] [PREFIX=/usr/local]
#
# Build products go to obj/, mirroring the tree (share/mk/arcana.mk).
# cblink (libcblink, cblink-gen, cblink.mk) is the submodule cblink/,
# checked out with git submodule update --init and built first, in its
# own obj/; devel/libcbor is what it needs.  jailconf (libjailconf,
# jailconf(8)) is the submodule jailconf/, built the same way.
# libipfeeds, the threat feeds' library, is the submodule ipfeeds/,
# built first the same way and linked in.  libwebpush (Web Push's
# encryption and VAPID) is the submodule libwebpush/, built before the
# console and linked into it.  stamp (stampd, stamp, libstamp) is the
# submodule stamp/, built and installed with the rest.  The console
# needs net/libwebsockets and emcc(1); see config.mk.sample to point at
# copies not installed in ${LOCALBASE}.  WITHOUT_CONSOLE=yes builds only
# the jail host's programs; WITH_CLUSTER=yes the console with its
# cluster (Raft), which it is built without otherwise; WITH_WEBGPU=yes the map's WebGPU too, with Dawn's
# emdawnwebgpu package, which "make depends" fetches, not the build.  "make check" runs the tests in the build tree: those
# that need root are skipped unless it runs as root, the browser test
# unless Chromium and chromedriver are installed.

.include "share/mk/arcana.mk"

# Parallelize the build graph when jobs were requested. Pass the setting
# to the submodule builds alone, so install and clean keep their order.
.if !defined(SUBDIR_PARALLEL) && !defined(WITHOUT_PARALLEL_BUILD) && \
    !defined(MAKEOBJDIR) && ${.MAKE.JOBS:U1} > 1 && \
    empty(.TARGETS:Nall:Nkyuafile) && \
    (make(all) || empty(.TARGETS))
SUBDIR_PARALLEL=	yes
_BUILD_SUBDIR_PARALLEL=	SUBDIR_PARALLEL=yes
.endif

# cblink from the submodule, built before anything made from its spec,
# without its tests; installed with the rest, since the programs need
# libcblink.so.2 at run time and a host that builds the agent cblink-gen
# (which needs net/libyang3 there).
.if ${CBLINK_SUBMODULE} == "yes"
_CBLINK_MAKE=	${MAKE} -C ${.CURDIR}/cblink WITH_AUTO_OBJ=yes WITHOUT_TESTS=yes
cblink-build: .PHONY
	@${_CBLINK_MAKE} ${_BUILD_SUBDIR_PARALLEL} all
beforeinstall: .PHONY
	@${_CBLINK_MAKE} install DESTDIR=${DESTDIR} PREFIX=${PREFIX}
.endif

# jailconf from the submodule, before the agent, which links
# libjailconf, without its tests; make install installs jailconf(8).
# It needs nothing beyond base, so not _deps-build either.
_JAILCONF_MAKE=	${MAKE} -C ${.CURDIR}/jailconf WITH_AUTO_OBJ=yes WITHOUT_TESTS=yes
jailconf-build: .PHONY
	@${_JAILCONF_MAKE} ${_BUILD_SUBDIR_PARALLEL} all
jailconf-install: .PHONY
	@${_JAILCONF_MAKE} install DESTDIR=${DESTDIR} PREFIX=${PREFIX}
beforeinstall: jailconf-install

# libipfeeds from the submodule, before the agent and the console that
# link it in; nothing of it installed.
.if ${IPFEEDS_SUBMODULE} == "yes"
ipfeeds-build: .PHONY
	@${MAKE} -C ${.CURDIR}/ipfeeds WITH_AUTO_OBJ=yes WITHOUT_TESTS=yes \
	    ${_BUILD_SUBDIR_PARALLEL} all
.endif

# stamp from the submodule stamp/: stampd(8), the STAMP reflector the
# agent runs by rc.conf in the FIBs its services use, stamp(1) and
# libstamp, whose sender the agent links in; built before the agent,
# without its tests (its own make check runs them), installed with the
# rest.  The agent's root cases answer and measure with them.
_STAMP_MAKE=	${MAKE} -C ${.CURDIR}/stamp WITH_AUTO_OBJ=yes WITHOUT_TESTS=yes
stamp-build: .PHONY
	@${_STAMP_MAKE} ${_BUILD_SUBDIR_PARALLEL} all
stamp-install: .PHONY
	@${_STAMP_MAKE} install DESTDIR=${DESTDIR} PREFIX=${PREFIX}
beforeinstall: stamp-install
all_subdir_usr.sbin/arcana-agent: stamp-build

SUBDIR=		lib/libvarconf \
		usr.sbin/arcana-enrol \
		usr.sbin/arcana-agent \
		usr.sbin/arcanactl
SUBDIR.${MK_CONSOLE}+= www/arcana-ui \
		www/arcana-console
SUBDIR.${MK_TESTS}+= tests
SUBDIR_DEPEND_usr.sbin/arcana-agent=	lib/libvarconf

# libwebpush from the submodule, before the console, without its tests:
# linked into the console in whole, it is not installed.
.if ${MK_CONSOLE} != "no" && ${WEBPUSH_SUBMODULE} == "yes"
webpush-build: .PHONY
	@${MAKE} -C ${.CURDIR}/libwebpush WITH_AUTO_OBJ=yes WITHOUT_TESTS=yes \
	    ${_BUILD_SUBDIR_PARALLEL} all
all_subdir_www/arcana-console: webpush-build
.endif

.for _d in ${SUBDIR} ${SUBDIR.yes}
all_subdir_${_d}: jailconf-build
.endfor
.if ${IPFEEDS_SUBMODULE} == "yes"
.for _d in ${SUBDIR} ${SUBDIR.yes}
all_subdir_${_d}: ipfeeds-build
.endfor
ipfeeds-build: _deps-build
.endif
.if ${CBLINK_SUBMODULE} == "yes"
.for _d in ${SUBDIR} ${SUBDIR.yes}
all_subdir_${_d}: cblink-build
.endfor
cblink-build: _deps-build
.else
.for _d in ${SUBDIR} ${SUBDIR.yes}
all_subdir_${_d}: _deps-build
.endfor
.endif

# What the build needs, said before it starts, and stopped with a list
# rather than a compiler's error when something is missing: check-deps
# says it alone, with the tests' tools too, asking pkg(8) what is
# installed; install-missing-packages installs what is missing with
# pkg(8), as root (WITH_TEST_TOOLS=yes: the tests' too), the system's
# sources being pkgbase's FreeBSD-src.
_DEPS_ENV=	CONSOLE=${MK_CONSOLE} WEBGPU=${MK_WEBGPU} LOCALBASE=${LOCALBASE} \
		LIBUCL_SRC=${LIBUCL_SRC} LIBYAML_SRC=${LIBYAML_SRC} \
		LWS_CFLAGS=${LWS_CFLAGS:Q} EMDAWN=${EMDAWN} \
		EMDAWN_DEFAULT=${EMDAWN_DIR}/emdawnwebgpu_pkg/emdawnwebgpu.port.py \
		EMDAWN_ZIP=${EMDAWN_DIR}/${EMDAWN_ZIP}
# The build's options (CONSOLE, CLUSTER, WEBGPU), as the ports' make
# config has them: config chooses them with bsddialog(1) and keeps them
# in config.mk, showconfig says how they are set.
_CONFIG_ENV=	ARC_TOP=${ARC_TOP} CONSOLE=${MK_CONSOLE} CLUSTER=${MK_CLUSTER} \
		WEBGPU=${MK_WEBGPU}
config: .PHONY
	@env ${_CONFIG_ENV} sh ${.CURDIR}/share/mk/config.sh config
showconfig: .PHONY
	@env ${_CONFIG_ENV} sh ${.CURDIR}/share/mk/config.sh show
check-deps: .PHONY
	@env ${_DEPS_ENV} TESTS=yes sh ${.CURDIR}/share/mk/deps.sh check
install-missing-packages: .PHONY
	@env ${_DEPS_ENV} TESTS=${WITH_TEST_TOOLS:Dyes:Uno} \
	    sh ${.CURDIR}/share/mk/deps.sh install
# What no package has, fetched here and not by the build: with
# WITH_WEBGPU, Dawn's emdawnwebgpu package.  A zip already in
# ${EMDAWN_DIR} (copied there on a host without the network) is used as
# it is; either way it must be the release emscripten pins, by its
# SHA-512.
depends: .PHONY
.if ${MK_CONSOLE} == "no" || ${MK_WEBGPU} == "no"
	@echo "depends: nothing to fetch without WITH_WEBGPU"
.else
	@z=${EMDAWN_DIR}/${EMDAWN_ZIP}; mkdir -p ${EMDAWN_DIR} && \
	if [ ! -f "$$z" ]; then \
	    fetch -o "$$z.part" ${EMDAWN_URL} && mv "$$z.part" "$$z" || \
	    { rm -f "$$z.part"; echo "depends: cannot fetch ${EMDAWN_URL};" \
		"without the network, copy ${EMDAWN_ZIP} to ${EMDAWN_DIR}" >&2; \
		exit 1; }; \
	fi && \
	if [ "$$(sha512 -q "$$z")" != ${EMDAWN_SHA512} ]; then \
	    echo "depends: $$z is not ${EMDAWN_ZIP} (SHA-512)" >&2; exit 1; \
	fi && \
	rm -rf ${EMDAWN_DIR}/emdawnwebgpu_pkg && tar -xf "$$z" -C ${EMDAWN_DIR} && \
	echo "emdawnwebgpu ${EMDAWN_V}: ${EMDAWN}"
.endif
_deps-build: .PHONY
	@env ${_DEPS_ENV} TESTS=no sh ${.CURDIR}/share/mk/deps.sh check > \
	    ${.OBJDIR}/deps.out 2>&1 || { cat ${.OBJDIR}/deps.out; \
	    echo "The build needs what is missing above." >&2; exit 1; }

# The longest first: kyua starts the cases in this order.
TESTDIRS=
.if ${MK_CONSOLE} != "no"
TESTDIRS+=	www/arcana-console/tests
.endif
TESTDIRS+=	usr.sbin/arcana-agent/tests \
		lib/libvarconf/tests

# Every suite under one kyua, its Kyuafile in obj/ including theirs:
# CHECK_PARALLEL cases side by side, each with a directory and sockets
# of its own; one that needs the machine to itself says so
# (is.exclusive).  The build before is made with CHECK_JOBS jobs.  A
# failed or broken test fails the target, with kyua's report on it
# (less the environment, which can hold secrets).  Each line names its
# suite's directory, then its case.  One case a CPU: at one and a half
# the load went past twice the CPUs and cases ran out of time.  Default
# to one case per CPU up to 12 to limit contention on the shared host.
CHECK_JOBS?=	12
.if !defined(CHECK_PARALLEL)
CHECK_PARALLEL!=	n=$$(sysctl -n hw.ncpu); [ $$n -gt 12 ] && n=12; echo $$n
.endif
# check-root's cases: those of the host's shared state are exclusive.
CHECK_ROOT_PARALLEL?=	6
# kyua's work directories under CHECK_TMPDIR when it is set, else
# TMPDIR: a tmpfs(5) there spares the cases the pool's fsync(2), which
# on a busy pool outlasts the seconds a confirmed commit's case waits.
.if defined(CHECK_TMPDIR)
_KYUA_ENV=	TMPDIR=${CHECK_TMPDIR}
.endif
# How long the console's cases wait for a server to come up, in
# seconds (half a minute unless said): more on a loaded host.
.if defined(CHECK_WAIT)
_KYUA_ENV+=	ARCANA_TEST_WAIT=${CHECK_WAIT}
.endif
_KYUA_TOP=	${.OBJDIR}/Kyuafile
_KYUA_OUT=	sed -n '/->/p;$$p' | sed -E 's|^([^ ]*/tests)/|\1: |'
_KYUA_FAIL=	kyua report --results-file="$$db" --verbose \
		    --results-filter broken,failed | awk '/^===> /{ \
		    ctx = $$0 == "===> Execution context" } !ctx'
kyuafile: .PHONY
	@{ echo 'syntax(2)'; echo 'test_suite("arcana")'; \
	    for d in ${TESTDIRS}; do echo "include(\"$$d/Kyuafile\")"; \
	    done; } > ${_KYUA_TOP}
# The wire: the YANG modules share/arcana/wire.awk writes from the specs
# and their .sid files, committed in share/yang; regen-wire remakes them
# (a new item gets the next SID, nothing is renumbered) and check-wire
# fails when they are not what the specs make.
ARC_WIRE_REV=	2026-10-22
_wire_dir=	${.CURDIR}/share/yang
_wire_gen=	${CBLINK_GEN} -p ${_wire_dir} -p ${.CURDIR}/cblink/share/yang
# Stage both modules before replacing any checked-in file.
regen-wire: .PHONY
	@set -e; stage=$$(mktemp -d "${_wire_dir}/.regen-wire.XXXXXX"); \
	trap 'rm -rf "$$stage"' EXIT; trap 'exit 1' HUP INT TERM; \
	for m in arcana arcana-cluster; do \
	    s=$${m#arcana-}; file=$$m@${ARC_WIRE_REV}; \
	    awk -v out=yang -v rev=${ARC_WIRE_REV} -f ${.CURDIR}/share/arcana/wire.awk \
	        ${.CURDIR}/share/arcana/$$s.yaml > "$$stage/$$file.yang"; \
	    cp -p "${_wire_dir}/$$file.sid" "$$stage/"; \
	    ${_wire_gen} -n -a -s "$$stage/$$file.sid" \
	        "$$stage/$$file.yang" > /dev/null; \
	done; \
	for m in arcana arcana-cluster; do \
	    for ext in yang sid; do \
	        file=$$m@${ARC_WIRE_REV}.$$ext; \
	        cmp -s "$$stage/$$file" "${_wire_dir}/$$file" || \
	            mv "$$stage/$$file" "${_wire_dir}/$$file"; \
	    done; \
	done
check-wire: .PHONY
	@t=$$(mktemp -d) && trap 'rm -rf "$$t"' EXIT && \
	for s in arcana cluster; do \
	    m=$$s; [ $$s = cluster ] && m=arcana-cluster; \
	    awk -v out=yang -v rev=${ARC_WIRE_REV} -f ${.CURDIR}/share/arcana/wire.awk \
	        ${.CURDIR}/share/arcana/$$s.yaml > "$$t/$$m@${ARC_WIRE_REV}.yang" && \
	    cp ${_wire_dir}/$$m@${ARC_WIRE_REV}.sid "$$t/" && chmod 644 "$$t/$$m@${ARC_WIRE_REV}.sid" && \
	    ${_wire_gen} -n -a -s "$$t/$$m@${ARC_WIRE_REV}.sid" "$$t/$$m@${ARC_WIRE_REV}.yang" > /dev/null && \
	    cmp -s "$$t/$$m@${ARC_WIRE_REV}.yang" ${_wire_dir}/$$m@${ARC_WIRE_REV}.yang && \
	    cmp -s "$$t/$$m@${ARC_WIRE_REV}.sid" ${_wire_dir}/$$m@${ARC_WIRE_REV}.sid || \
	    { echo "share/yang/$$m@${ARC_WIRE_REV}: not what share/arcana/$$s.yaml makes: make regen-wire" >&2; exit 1; }; \
	done
# NACM: every action and rpc of Arcana's modules is nacm:default-deny-all
# or in share/arcana/nacm-allow with why it only reads.
check-nacm: .PHONY
	@awk -f ${.CURDIR}/share/arcana/nacm.awk \
	    ${.CURDIR}/share/arcana/nacm-allow ${.CURDIR}/share/yang/arcana-*.yang
# Who may touch the console's own nodes: every top-level node and action
# of arcana-console has a row in www/arcana-console/cnodes.c's table.
check-cnodes: .PHONY
	@awk -f ${.CURDIR}/share/arcana/cnodes.awk \
	    ${.CURDIR}/www/arcana-console/cnodes.c \
	    ${.CURDIR}/share/yang/arcana-console@*.yang
# The port's submodule tuples at the tree's pins (share/mk/check-port.sh).
check-port: .PHONY
	@sh ${.CURDIR}/share/mk/check-port.sh ${.CURDIR}
# The page's markup: h_rawf()'s arguments this program's own markup,
# h_strf() never markup (www/arcana-ui/tools/check-html.awk).
check-html: .PHONY
	@awk -f ${.CURDIR}/www/arcana-ui/tools/check-html.awk \
	    ${.CURDIR}/www/arcana-ui/src/*.c
# The console as the other build of it would be, as to its cluster
# (WITH_CLUSTER or not), compiled alone in an object directory of its own
# (obj/variant), so that the one the configuration does not choose does
# not rot unseen: one more compile of www/arcana-console, not its tests.
.if ${MK_CLUSTER} != "no"
_VARIANT_CLUSTER=	no
.else
_VARIANT_CLUSTER=	yes
.endif
_VARIANT_OBJDIR=	${.OBJDIR}/variant/www/arcana-console
check-variant: .PHONY
.if ${MK_CONSOLE} != "no"
	@mkdir -p ${_VARIANT_OBJDIR} && \
	    env MAKEOBJDIR=${_VARIANT_OBJDIR} \
	    ${MAKE} -j${CHECK_JOBS} -C ${.CURDIR}/www/arcana-console \
	    _CONSOLE_VARIANT_OBJDIR=${_VARIANT_OBJDIR} \
	    MK_CLUSTER=${_VARIANT_CLUSTER} MK_TESTS=no all > \
	    ${.OBJDIR}/variant/build.log 2>&1 || { tail -40 \
	    ${.OBJDIR}/variant/build.log; echo "check-variant: the console" \
	    "with MK_CLUSTER=${_VARIANT_CLUSTER} does not build" >&2; exit 1; }
.endif
# "all" as a dependency would not recurse: bsd.subdir.mk only descends
# for targets named on the command line.
check: .PHONY
	@${MAKE} -j${CHECK_JOBS} -C ${.CURDIR} all
.if ${CBLINK_SUBMODULE} == "yes"
	@${MAKE} -C ${.CURDIR}/www/arcana-ui check-yang
.endif
	@${MAKE} -C ${.CURDIR} check-wire check-nacm check-cnodes check-html \
	    check-port check-variant kyuafile
	@db=${.OBJDIR}/check.db; rm -f "$$db"; set -o pipefail; \
	cd ${.OBJDIR} && env ${_KYUA_ENV} kyua -v parallelism=${CHECK_PARALLEL} test \
	    --results-file="$$db" -k Kyuafile 2>&1 | ${_KYUA_OUT} || \
	    { ${_KYUA_FAIL}; exit 1; }

# The cases that need root (vnet jails, routes, carp), as root through
# mdo(1), side by side as check's: each names its jails, epairs and
# addresses for itself.  tools/closefds runs kyua with no descriptor
# above stderr: jail_attach(2) refuses a process holding an open
# directory.
_ROOT_CASES=	usr.sbin/arcana-agent/tests/agent_root_test
.if ${MK_CONSOLE} != "no"
_ROOT_CASES+=	www/arcana-console/tests/console_test:sdwan_lab
_ROOT_CASES+=	www/arcana-console/tests/console_test:sdwan_l3nm_lab
.endif
check-root: .PHONY
	@${MAKE} -j${CHECK_JOBS} -C ${.CURDIR} all kyuafile
	@${CC} -O2 -Wall -Werror -o ${.OBJDIR}/closefds \
	    ${.CURDIR}/tools/closefds.c
	@db=${.OBJDIR}/check-root.db; mdo rm -f "$$db"*; set -o pipefail; \
	cd ${.OBJDIR} && mdo ${.OBJDIR}/closefds env ${_KYUA_ENV} kyua \
	    -v parallelism=${CHECK_ROOT_PARALLEL} test --results-file="$$db" \
	    -k Kyuafile ${_ROOT_CASES} 2>&1 | ${_KYUA_OUT} || \
	    { ${_KYUA_FAIL}; exit 1; }

# Everything built is under obj/, each submodule's under its own.
clean cleandir: .PHONY
	rm -rf ${ARC_TOP}/obj ${ARC_TOP}/cblink/obj ${ARC_TOP}/jailconf/obj \
	    ${ARC_TOP}/ipfeeds/obj ${ARC_TOP}/libwebpush/obj ${ARC_TOP}/stamp/obj

.include <bsd.subdir.mk>
