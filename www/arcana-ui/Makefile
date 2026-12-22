# The console's web application: C compiled to WebAssembly with emcc(1),
# plus its static files, written to ${.OBJDIR}/dist.
#
#	make && make install [DESTDIR=dir] [WWWDIR=/usr/local/www/arcana-console]

.include "${.CURDIR}/../../share/mk/arcana.mk"

EMCC?=		emcc
# JSON and YAML: libucl and libyaml, compiled to wasm from their source
# trees, LIBUCL_SRC and LIBYAML_SRC (share/mk/arcana.mk: the system's).
# emcc links at -O2 and above only with its JS optimizer's npm modules
# (acorn); the FreeBSD package lacks them.  The C is -O2 either way.
EMLDOPT?=	-O1
WWWDIR?=	${PREFIX}/www/arcana-console

DIST=		${.OBJDIR}/dist

APP_SRCS=	cron.c sslinspect.c kernfix.c cfgfiles.c cluster.c plugins.c glmap.c users.c pfxlists.c feeds.c iflabels.c templates.c main.c actions.c ca.c carp.c api.c bird.c ecmp.c mtr.c fleet.c ipfw.c l2.c kernel.c crashes.c storage.c sysctl.c procs.c logs.c usage.c tbl.c topo.c vpn.c jailmk.c certs.c sshd.c span.c ipsec.c ipsecbase.c workflow.c sdwan.c graph.c html.c json.c netview.c \
		schema.c view.c live.c yaml.c export.c hostconf.c trouble.c routing.c birdform.c help.c secpage.c surules.c idsown.c idsstats.c nas.c sysview.c developer.c builder.c res.c mail.c relay.c monitors.c nacm.c drift.c ra.c ycommit.c ycbor.c archive.c macdo.c hosttab.c rc.c netread.c sdread.c sse.c virtualization.c yform.c term.c
UCL_SRCS=	ucl_emitter_streamline.c ucl_emitter_utils.c ucl_emitter.c \
		ucl_hash.c ucl_msgpack.c ucl_parser.c ucl_schema.c ucl_sexp.c \
		ucl_util.c
# A libucl that reads and writes CBOR has it in a file of its own, which
# the parser and the emitter then call.
.if exists(${LIBUCL_SRC}/src/ucl_cbor.c)
UCL_SRCS+=	ucl_cbor.c
.endif
# The tree's own sources held to that list when it is read: one libucl
# gained, or lost, said here by its name, not as a link error after.
.if exists(${LIBUCL_SRC}/src)
_UCL_TREE!=	cd ${LIBUCL_SRC}/src && ls *.c 2>/dev/null || true
.for _s in ${UCL_SRCS}
.if empty(_UCL_TREE:M${_s})
.error ${LIBUCL_SRC}/src/${_s} is gone from this libucl (LIBUCL_SRC): UCL_SRCS in ${.CURDIR}/Makefile is to follow it
.endif
.endfor
.for _s in ${_UCL_TREE}
.if empty(UCL_SRCS:M${_s})
.error ${LIBUCL_SRC}/src/${_s} is new in this libucl (LIBUCL_SRC): UCL_SRCS in ${.CURDIR}/Makefile is to follow it
.endif
.endfor
.endif
YAML_SRCS=	api.c dumper.c emitter.c loader.c parser.c reader.c scanner.c \
		writer.c

# -Werror covers emcc's own warnings too: the emscripten package can
# expect another LLVM major than the llvm-devel it depends on, and only
# a clean cache (a port build, a container) runs that check.
EMCFLAGS=	-O2 -std=gnu17 -Wall -Wextra -Wno-unused-parameter \
		-Werror -Wno-version-check -I${LIBUCL_SRC}/include \
		-I${LIBYAML_SRC}/include \
		-I${.CURDIR}/vendor/qrcodegen
UCLFLAGS=	-O2 -w -I${LIBUCL_SRC}/include -I${LIBUCL_SRC}/src \
		-I${LIBUCL_SRC}/uthash -I${LIBUCL_SRC}/klib
EMLDFLAGS=	-sENVIRONMENT=web \
		-sDYNAMIC_EXECUTION=0 \
		-sALLOW_MEMORY_GROWTH=1 \
		-sSTACK_SIZE=524288 \
		-sMIN_WEBGL_VERSION=2 -sMAX_WEBGL_VERSION=2 \
		-sEXPORTED_FUNCTIONS=_main,_malloc,_free,_arc_on_action,_arc_on_http,_arc_on_webauthn,_arc_on_net,_arc_on_visible \
		--js-library ${.CURDIR}/js/bridge.js
# WITH_WEBGPU: the map's WebGPU backend (glmap.c), emscripten's
# emdawnwebgpu port, webgpu.h and the JavaScript behind it, from the
# port file EMDAWN names (share/mk/arcana.mk: what "make depends"
# unpacked; the port's is its distfile's).
_WEBGPU_CONFIG=	${.OBJDIR}/.webgpu-config
_WEBGPU_MODE=	${MK_WEBGPU}
.if ${MK_WEBGPU} != "no"
_WEBGPU_MODE+=	${EMDAWN}
# EMDAWN can also name an Emscripten port by name, without a local file.
.if exists(${EMDAWN})
_WEBGPU_PORT_SHA!= sha256 -q ${EMDAWN:Q}
_WEBGPU_MODE+=	${_WEBGPU_PORT_SHA}
.endif
_WEBGPU_CFLAGS.glmap.c= -DARC_WEBGPU --use-port=${EMDAWN}
EMLDFLAGS+=	--use-port=${EMDAWN}
.endif

FONTS=		jetbrains-mono-latin-400-normal.woff2 \
		jetbrains-mono-latin-500-normal.woff2 \
		jetbrains-mono-latin-700-normal.woff2 \
		orbitron-latin-700-normal.woff2
ICONS=		icon.svg icon-192.png icon-512.png icon-maskable-512.png
# xterm.js and its fit addon, for a host's terminal (vendor/README).
XTERM=		xterm.js xterm.css addon-fit.js
STATIC=		index.html style.css pair.css pair.js manifest.webmanifest fx.js

# Objects by their full path, so none is picked up from the source
# directory through .PATH.  Each with the headers it read, as the native
# objects have them (emcc -MD into .depend.<object>, read below): a
# libucl or libyaml of a base source update, or another tree named,
# rebuilds what read its headers.
_EMDEP=		-MD -MF ${.OBJDIR}/.depend.${.TARGET:T} -MT ${.TARGET}
OBJS=
.for _s in ${APP_SRCS}
OBJS+=		${.OBJDIR}/${_s:R}.wo
${.OBJDIR}/${_s:R}.wo: ${.CURDIR}/src/${_s} ${.CURDIR}/src/app.h
	${EMCC} ${EMCFLAGS} ${_WEBGPU_CFLAGS.${_s}} ${_EMDEP} \
	    -c ${.CURDIR}/src/${_s} -o ${.TARGET}
.endfor
.for _s in ${UCL_SRCS}
OBJS+=		${.OBJDIR}/${_s:R}.wo
${.OBJDIR}/${_s:R}.wo: ${LIBUCL_SRC}/src/${_s}
	${EMCC} ${UCLFLAGS} ${_EMDEP} -c ${LIBUCL_SRC}/src/${_s} -o ${.TARGET}
.endfor
# libyaml's api.c and the panel's would have one object: its are
# yaml-*.wo.  The defines are lib/libyaml's.
YAMLFLAGS=	-O2 -w -I${LIBYAML_SRC}/include -I${LIBYAML_SRC}/src \
		-DYAML_VERSION_STRING=\"0.2.5\" -DYAML_VERSION_MAJOR=0 \
		-DYAML_VERSION_MINOR=2 -DYAML_VERSION_PATCH=5
.for _s in ${YAML_SRCS}
OBJS+=		${.OBJDIR}/yaml-${_s:R}.wo
${.OBJDIR}/yaml-${_s:R}.wo: ${LIBYAML_SRC}/src/${_s}
	${EMCC} ${YAMLFLAGS} ${_EMDEP} -c ${LIBYAML_SRC}/src/${_s} -o ${.TARGET}
.endfor

# Project Nayuki's QR code generator, unmodified (vendor/README).
OBJS+=		${.OBJDIR}/qrcodegen.wo
${.OBJDIR}/qrcodegen.wo: ${.CURDIR}/vendor/qrcodegen/qrcodegen.c
	${EMCC} -O2 -std=gnu17 -w ${_EMDEP} \
	    -c ${.CURDIR}/vendor/qrcodegen/qrcodegen.c -o ${.TARGET}

# What each object read, as emcc said; a header since gone ignored
# (.dinclude), as bsd.dep.mk reads the native objects'.
.for _o in ${OBJS}
.dinclude "${.OBJDIR}/.depend.${_o:T}"
.endfor

all: ${DIST}/sw.js

# WebGPU settings may change without a source timestamp change. Clear
# the record before changing any output, so retrying or reverting a
# partial build rebuilds the renderer and shell.
_WEBGPU_PREV!=	cat ${_WEBGPU_CONFIG:Q} 2>/dev/null || true
.if "${_WEBGPU_PREV}" != "${_WEBGPU_MODE}"
${.OBJDIR}/glmap.wo ${DIST}/arcana.js ${DIST}/sw.js: _webgpu_changed .PHONY
_webgpu_changed: .PHONY
	@rm -f "${_WEBGPU_CONFIG}"
.endif

# emcc writes the JS loader and its WASM module together.
.PRECIOUS: ${DIST}/arcana.js
.if !exists(${DIST}/arcana.wasm)
${DIST}/arcana.js: .PHONY
.endif
${DIST}/arcana.wasm: ${DIST}/arcana.js
	@test -s ${.TARGET}

# Keep the old pair while linking. Publish the loader last so an
# interrupted replacement leaves a missing target for the next build.
${DIST}/arcana.js: ${OBJS} ${.CURDIR}/js/bridge.js ${.CURDIR}/Makefile
	mkdir -p ${DIST}
	set -e; stage=$$(mktemp -d "${DIST}/.arcana-link.XXXXXX"); \
	trap 'rm -rf "$$stage"' EXIT; trap 'exit 1' HUP INT TERM; \
	${EMCC} ${EMLDOPT} ${EMLDFLAGS} ${OBJS} -o "$$stage/arcana.js"; \
	test -s "$$stage/arcana.js"; test -s "$$stage/arcana.wasm"; \
	touch -r "$$stage/arcana.js" "$$stage/arcana.wasm"; \
	rm -f "${.TARGET}"; \
	mv "$$stage/arcana.wasm" "${DIST}/arcana.wasm"; \
	mv "$$stage/arcana.js" "${.TARGET}"

# The icon, drawn by a small native program.
MKICON=		${.OBJDIR}/mkicon
${MKICON}: ${.CURDIR}/tools/mkicon.c
	${CC} -O2 ${LDFLAGS} -o ${.TARGET} ${.CURDIR}/tools/mkicon.c -lz -lm

${DIST}/icons/icon-192.png: ${MKICON}
	mkdir -p ${DIST}/icons
	${MKICON} 192 ${.TARGET}
${DIST}/icons/icon-512.png: ${MKICON}
	mkdir -p ${DIST}/icons
	${MKICON} 512 ${.TARGET}
${DIST}/icons/icon-maskable-512.png: ${MKICON}
	mkdir -p ${DIST}/icons
	${MKICON} -m 512 ${.TARGET}

# The kinds of job, for the workflows' forms: share/arcana/jobs.yaml.
${DIST}/jobs.json: ${ARC_TOP}/share/arcana/jobs.yaml \
    ${ARC_TOP}/share/arcana/jobs.awk ${ARC_TOP}/share/arcana/arcana.yaml
	mkdir -p ${DIST}
	awk -v out=json -f ${ARC_TOP}/share/arcana/jobs.awk \
	    ${ARC_TOP}/share/arcana/arcana.yaml \
	    ${ARC_TOP}/share/arcana/jobs.yaml > ${.TARGET}.tmp
	mv ${.TARGET}.tmp ${.TARGET}

# The YANG model of each operation (share/arcana/yang-ops), shown beside
# it: the module's RFC 8340 tree.
# The trees are committed in yang/, as the agent's tables are: building
# needs no libyang, only "make regen-yang" does, and make check fails
# when they are not what it makes.
YANG_TREES!=	ls ${.CURDIR}/yang/*.tree 2>/dev/null || true
${DIST}/yang.json: ${ARC_TOP}/share/arcana/yang-ops ${.CURDIR}/tools/yang.sh \
    ${YANG_TREES}
	mkdir -p ${DIST}
	sh ${.CURDIR}/tools/yang.sh json ${ARC_TOP}/share/arcana/yang-ops \
	    ${.CURDIR}/yang > ${.TARGET}.tmp
	mv ${.TARGET}.tmp ${.TARGET}
YANG_OUT?=	${.CURDIR}/yang
# The kinds of job as arcana-jobs's submodule, from jobs.yaml too.
YANG_KINDS=	arcana-jobs-kinds@2026-10-14.yang
YANG_KINDS_OUT?=	${ARC_TOP}/share/yang
regen-yang: .PHONY
	@set -e; kinds=; trees=; \
	trap 'rm -rf "$$kinds" "$$trees"' EXIT; trap 'exit 1' HUP INT TERM; \
	kinds=$$(mktemp -d "${YANG_KINDS_OUT}/.regen-yang.XXXXXX"); \
	mkdir -p "${YANG_OUT}"; \
	trees=$$(mktemp -d "${YANG_OUT}/.regen-yang.XXXXXX"); \
	awk -v out=yang -f ${ARC_TOP}/share/arcana/jobs.awk \
	    ${ARC_TOP}/share/arcana/arcana.yaml ${ARC_TOP}/share/arcana/jobs.yaml \
	    > "$$kinds/${YANG_KINDS}"; \
	sh ${.CURDIR}/tools/yang.sh trees "${CBLINK_GEN}" "${ARC_TOP}/share/yang" \
	    "${ARC_TOP}/share/arcana/yang-ops" "$$trees" "$$kinds"; \
	cmp -s "$$kinds/${YANG_KINDS}" "${YANG_KINDS_OUT}/${YANG_KINDS}" || \
	    mv "$$kinds/${YANG_KINDS}" "${YANG_KINDS_OUT}/${YANG_KINDS}"; \
	for tree in "$$trees"/*.tree; do \
	    [ -f "$$tree" ] || continue; \
	    dest="${YANG_OUT}/$${tree##*/}"; \
	    cmp -s "$$tree" "$$dest" || mv "$$tree" "$$dest"; \
	done
check-yang: .PHONY
	@set -e; t=$$(mktemp -d); trap 'rm -rf "$$t"' EXIT; \
	    trap 'exit 1' HUP INT TERM; mkdir "$$t/k"; \
	    ${MAKE} -C ${.CURDIR} regen-yang YANG_OUT="$$t" \
	    YANG_KINDS_OUT="$$t/k" >/dev/null; \
	    for f in $$(cd ${.CURDIR}/yang && ls) $$(cd "$$t" && ls | \
		grep -v '^k$$'); do \
		cmp -s "$$t/$$f" ${.CURDIR}/yang/$$f || { echo \
		    "www/arcana-ui: yang/$$f is not what make regen-yang makes" >&2; \
		    exit 1; }; \
	    done; \
	    cmp -s "$$t/k/${YANG_KINDS}" ${ARC_TOP}/share/yang/${YANG_KINDS} || { \
		echo "share/yang/${YANG_KINDS} is not what make regen-yang makes" >&2; \
		exit 1; }; \
	    echo "www/arcana-ui: yang/ is what make regen-yang makes"

SHELL_FILES=	${STATIC:S,^,${DIST}/,} ${DIST}/arcana.js \
		${DIST}/jsQR.js ${DIST}/jsQR-LICENSE.txt \
		${DIST}/yang.json ${DIST}/jobs.json \
		${DIST}/morphdom-umd.min.js ${FONTS:S,^,${DIST}/fonts/,} \
		${ICONS:S,^,${DIST}/icons/,} ${XTERM:S,^,${DIST}/,} ${DIST}/arcana.wasm

.for _f in ${STATIC}
${DIST}/${_f}: ${.CURDIR}/web/${_f}
	mkdir -p ${DIST}
	cp ${.ALLSRC} ${.TARGET}
.endfor
${DIST}/jsQR.js: ${.CURDIR}/vendor/jsqr/jsQR.js
	mkdir -p ${DIST}
	cp ${.ALLSRC} ${.TARGET}
${DIST}/jsQR-LICENSE.txt: ${.CURDIR}/vendor/jsqr/LICENSE
	mkdir -p ${DIST}
	cp ${.ALLSRC} ${.TARGET}
${DIST}/morphdom-umd.min.js: ${.CURDIR}/vendor/morphdom/morphdom-umd.min.js
	mkdir -p ${DIST}
	cp ${.ALLSRC} ${.TARGET}
.for _x in ${XTERM}
${DIST}/${_x}: ${.CURDIR}/vendor/xterm/${_x}
	mkdir -p ${DIST}
	cp ${.ALLSRC} ${.TARGET}
.endfor
.for _f in ${FONTS}
${DIST}/fonts/${_f}: ${.CURDIR}/vendor/fonts/${_f}
	mkdir -p ${DIST}/fonts
	cp ${.ALLSRC} ${.TARGET}
.endfor
${DIST}/icons/icon.svg: ${.CURDIR}/web/icon.svg
	mkdir -p ${DIST}/icons
	cp ${.ALLSRC} ${.TARGET}

# The service worker caches the shell under a name that changes with it.
.PRECIOUS: ${DIST}/sw.js
${DIST}/sw.js: ${.CURDIR}/web/sw.js ${SHELL_FILES}
	set -e -o pipefail; cd ${DIST}; \
	stage=$$(mktemp -d .arcana-sw.XXXXXX); \
	trap 'rm -rf "$$stage"' EXIT; trap 'exit 1' HUP INT TERM; \
	id=`cat ${SHELL_FILES:S,^${DIST}/,,} | \
	    cksum | cut -d' ' -f1` && \
	files="[\"./\"`for f in ${SHELL_FILES:S,^${DIST}/,,}; \
	    do printf ',"%s"' $$f; done`]" && \
	sed -e "s/__BUILD__/$$id/" -e "s|__FILES__|$$files|" \
	    ${.CURDIR}/web/sw.js > "$$stage/sw.js" && \
	mv "$$stage/sw.js" "${.TARGET}" && \
	printf '%s\n' ${_WEBGPU_MODE:Q} > "$$stage/webgpu-config" && \
	{ cmp -s "$$stage/webgpu-config" "${_WEBGPU_CONFIG}" || \
	    mv "$$stage/webgpu-config" "${_WEBGPU_CONFIG}"; }

install: .PHONY
	${INSTALL} -d ${DESTDIR}${WWWDIR}/icons ${DESTDIR}${WWWDIR}/fonts
	cd ${DIST} && for f in ${SHELL_FILES:S,^${DIST}/,,} \
	    sw.js; do ${INSTALL} -m 0444 $$f ${DESTDIR}${WWWDIR}/$$f; done

clean: .PHONY
	rm -rf ${OBJS} ${MKICON} ${DIST} ${.OBJDIR}/arcana.md ${_WEBGPU_CONFIG}

.include <bsd.obj.mk>
