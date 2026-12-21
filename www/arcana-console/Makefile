# arcana-console: the console, its API and its pages, served on
# libwebsockets(3) (web.c).

PROG=		arcana-console
SRCS=		web.c keymgr.c routes.c api.c auth.c config.c hosts.c pki.c push.c servers.c settings.c troubleshoot.c \
		stream.c terminal.c watch.c tokens.c pairing.c transfers.c workflows.c sdwan.c \
		sdwan_edge.c amclust.c \
		store.c update.c audit.c sen.c mail.c templates.c ldap.c labels.c notif.c prefixlists.c feeds.c users.c \
		ytrans.c yjsonin.c restconf.c rcstream.c idsfiles.c drift.c \
		l3nm.c l3nm_mef.c l3nm_plan.c vn.c vpnpm.c cyang.c \
		ycache.c sapnet.c \
		cplug.c cnodes.c pendcommit.c
# A program compressed for agent-update, and one agent-build sent so:
# the agent's.
SRCS+=		zprog.c
.PATH:		${.CURDIR}/../../usr.sbin/arcana-agent/ira
BINDIR?=	${PREFIX}/sbin
MAN=		arcana-console.8

.include "${.CURDIR}/../../share/mk/arcana.mk"

# check-variant keeps the configured dependency paths. Override the object
# directory after make's MAKEOBJDIRPREFIX lookup selected the normal one.
.if defined(_CONSOLE_VARIANT_OBJDIR)
.OBJDIR:	${_CONSOLE_VARIANT_OBJDIR}
.endif

# The consoles of a cluster to each other (nodes.c, its Raft craft.c):
# a family served and asked both, built with WITH_CLUSTER alone; without
# it nocluster.c answers as a console that is not one of a cluster, and
# nothing of the family is built or listens.
.if ${MK_CLUSTER} != "no"
SRCS+=		craft.c nodes.c
CFLAGS+=	-DARCANA_CLUSTER
ARC_CLUSTER=	yes
.else
SRCS+=		nocluster.c
.endif
.include "${.CURDIR}/../../share/mk/arcana.wire.mk"
# The standard models, asked of the agents by cblink's YANG family: the
# Network tab's interfaces (ytrans.c), RESTCONF's reads (restconf.c);
# the console's own datastore, the services as L3NM (l3nm.c).
ARC_YANG_CONSOLE=	yes
.include "${.CURDIR}/../../share/mk/arcana.yang.mk"

CFLAGS+=	-I${.CURDIR}/../../usr.sbin/arcana-agent/ira
CFLAGS+=	${LWS_CFLAGS} ${UCL_CFLAGS} ${SSL_CFLAGS} ${WEBPUSH_CFLAGS} \
		-DARCW_WEBROOT=\"${PREFIX}/www/arcana-console\" \
		-DARCW_PLUGINS=\"${PREFIX}/share/arcana-console/plugins\" \
		-DARCW_CONF=\"${PREFIX}/etc/arcana/web.conf\"
LDADD+=		${LWS_LIBS} ${UCL_LIBS} ${WEBPUSH_LIBS} ${SSL_LDFLAGS} -lssl -lcrypto -lfetch \
		-lcrypt -lutil -lm -lpthread -lz
.if ${WEBPUSH_SUBMODULE} == "yes"
DPADD+=		${WEBPUSH_LIBS}
.endif
# The threat feeds' fetching and parsing (feeds.c), libipfeeds' (arcana.mk).
CFLAGS+=	${IPFEEDS_CFLAGS}
LDADD+=		${IPFEEDS_LIBS}
DPADD+=		${IPFEEDS_LIBA}

# The configuration's sample and the rc.d(8) script.
FILESGROUPS+=	CONF RC
CONF=		conf/web.conf.sample
CONFDIR=	${PREFIX}/etc/arcana
RC=		arcana_console.sh
RCDIR=		${PREFIX}/etc/rc.d
RCNAME=		arcana_console
RCMODE=		0555
CLEANFILES+=	arcana_console.sh
arcana_console.sh: conf/arcana_console.in
	sed -e 's|%%PREFIX%%|${PREFIX}|g' -e 's|%%LOCALBASE%%|${LOCALBASE}|g' \
	    ${.ALLSRC} > ${.TARGET}
beforeinstall: .PHONY
	${INSTALL} -d ${DESTDIR}${BINDIR} ${DESTDIR}${CONFDIR}

# The kinds of job, as share/arcana/jobs.yaml says: a workflow's steps
# are checked against it, and it against arcana.yaml's job-kind and
# job-spec, which stops the build where they differ.
DPSRCS+=	jobs_table.h
CLEANFILES+=	jobs_table.h jobs_table.h.tmp
jobs_table.h: ${ARC_TOP}/share/arcana/jobs.yaml ${ARC_TOP}/share/arcana/jobs.awk \
    ${ARC_TOP}/share/arcana/arcana.yaml
	awk -v out=c -f ${ARC_TOP}/share/arcana/jobs.awk \
	    ${ARC_TOP}/share/arcana/arcana.yaml \
	    ${ARC_TOP}/share/arcana/jobs.yaml > ${.TARGET}.tmp
	mv ${.TARGET}.tmp ${.TARGET}
workflows.o: jobs_table.h
# The actions the hosts run by NACM's exec-default, share/arcana/
# nacm-allow's held to the modules as make check-nacm holds them: the
# permits nacm-sync writes for every user when the hosts' default for
# actions is deny (ytrans.c), so that the list and the permits are one.
DPSRCS+=	nacmallow.h
CLEANFILES+=	nacmallow.h nacmallow.h.tmp
_NACM_YANG!=	ls ${ARC_TOP}/share/yang/arcana-*.yang
nacmallow.h: ${ARC_TOP}/share/arcana/nacm-allow ${ARC_TOP}/share/arcana/nacm.awk \
    ${_NACM_YANG}
	awk -v out=h -f ${ARC_TOP}/share/arcana/nacm.awk \
	    ${ARC_TOP}/share/arcana/nacm-allow ${_NACM_YANG} > ${.TARGET}.tmp
	mv ${.TARGET}.tmp ${.TARGET}
ytrans.o ytrans.pieo: nacmallow.h
# The parser of a job as the API takes it: the kinds' names and each
# field's member, from the same files.
DPSRCS+=	jobs_spec.h
CLEANFILES+=	jobs_spec.h jobs_spec.h.tmp
jobs_spec.h: ${ARC_TOP}/share/arcana/jobs.yaml ${ARC_TOP}/share/arcana/jobs.awk \
    ${ARC_TOP}/share/arcana/arcana.yaml
	awk -v out=spec -f ${ARC_TOP}/share/arcana/jobs.awk \
	    ${ARC_TOP}/share/arcana/arcana.yaml \
	    ${ARC_TOP}/share/arcana/jobs.yaml > ${.TARGET}.tmp
	mv ${.TARGET}.tmp ${.TARGET}
hosts.o: jobs_spec.h
# arcana-jobs over the YANG family (yqueue.c): a job-spec made the
# change submit takes as jobs.yaml says, by jobs.awk over the wire's
# header (which members have a has_); arcana-storage's parts as the
# pages read them (ystore.c); arcana-processes' and the others of what
# runs and was written down (ygula.c); packets and paths followed
# (ytshoot.c); the plugins' programs through their modules, the network
# operation's kinds as the pages read them (yplug.c); an SD-WAN edge's
# probes in arcana-probe's candidate (yprobes.c), its other parts in
# arcana-sdwan's and the sdwan read made of both (ysdwan.c); the host and
# its agent through arcana-host (yhostjson.c); sshd, poudriere and the
# notices through their modules (yreads.c); the network through
# arcana-network (ynet.c).  arcanactl builds the same.  An edge's
# steering pinned in arcana-steer (ysteer.c), the console's alone.
SRCS+=		yqueue.c ychange.c ystore.c ygula.c yevjson.c ytshoot.c \
		ytsjson.c yplug.c yprobes.c yhostjson.c ysdwan.c yreads.c \
		yflat.c ystream.c ynet.c ysteer.c
CFLAGS.ychange.c+= -I${.CURDIR}
CLEANFILES+=	ychange.c ychange.c.tmp
ychange.c: ${ARC_TOP}/share/arcana/jobs.awk ${ARC_TOP}/share/arcana/jobs.yaml \
    ${ARC_TOP}/share/arcana/arcana.yaml arcana_v2.h ymodel.h
	awk -v out=ychange -f ${ARC_TOP}/share/arcana/jobs.awk \
	    ${ARC_TOP}/share/arcana/arcana.yaml \
	    ${ARC_TOP}/share/arcana/jobs.yaml ${.OBJDIR}/arcana_v2.h \
	    > ${.TARGET}.tmp
	mv ${.TARGET}.tmp ${.TARGET}

# A module described for forms (ymodule.c): the tables' nodes with what
# they leave out, written of Arcana's modules at the build by ydescgen,
# a tool of the build host's compiled over libyang as cblink-gen is.
SRCS+=		ymodule.c ydesc.c
YDESCGEN=	${.OBJDIR}/ydescgen
CLEANFILES+=	ydescgen ydesc.c ydesc.c.tmp
${YDESCGEN}: ${.CURDIR}/ydescgen.c
	${CC} -O2 -Wall -Wextra -Werror -I${LOCALBASE}/include \
	    -o ${.TARGET} ${.CURDIR}/ydescgen.c -L${LOCALBASE}/lib \
	    -Wl,-rpath,${LOCALBASE}/lib -lyang
ydesc.c: ${YDESCGEN} ${ARC_YMODS:@m@${ARC_YANG_DIR}/${m}.yang@} \
    ${ARC_TOP}/share/mk/arcana.yang.mk
	cd ${ARC_YANG_DIR} && ${YDESCGEN} ${_arc_yfeats:@f@'${f}'@} \
	    -p ${CBLINK_YANG_DIR} -o ${.OBJDIR}/ydesc.c \
	    ${ARC_YMODS:S/$/.yang/}
ymodule.o: ymodel.h
CFLAGS.ydesc.c+=	-I${.CURDIR}

HAS_TESTS=
SUBDIR.${MK_TESTS}+= tests

.if ${MK_TESTS} != "no"
all_subdir_${DIRPRFX}tests: nacmallow.h
.endif

.include <bsd.prog.mk>
