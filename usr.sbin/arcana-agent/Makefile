PROG=		arcana-agent
# The Agent itself, then what it does by Archive (docs/NAMING.md).
SRCS=		main.c handlers.c work.c textfit.c
# The standard models and Arcana's, served by cblink's YANG family:
# what the collectors (y*.c) read into their structs.
SRCS+=		yjson.c
# Superbia: identity, configuration, what is true of the host.
SRCS+=		admit.c ynacm.c secrets.c certs.c ssh.c tlsfiles.c confedit.c confread.c host.c kernel.c ntp.c rtadvd.c sysctl.c transport.c bundle.c l2.c ipfw.c netstore.c sysfiles.c cron.c geomjob.c bootenv.c \
		yagent.c yhost.c yhw.c ysshd.c ysystem.c ysysedit.c yboot.c yreads.c
# Invidia: the network.
SRCS+=		sa.c pfkey.c sadb.c address.c interfaces.c netgraph.c netflow.c network.c netdump.c nlroute.c fwmatch.c pathcheck.c neigh.c carp.c capture.c parts.c pcb.c rcconf.c geneve_store.c \
		routes.c rtimes.c nat64lsn.c ipfw_input.c scope.c sdwan.c vnet.c wireguard.c wgbase.c feeds.c \
		yif.c yip.c yni.c yrt.c rcroutes.c rcarcana.c ynetconf.c yifedit.c rtadv.c ylne.c lneroot.c yfw.c yng.c ysd.c \
		yts.c ywg.c yserve.c yarcana.c ynotif.c ynet.c ysap.c cfgfiles.c acl.c ikeless.c
# Luxuria: what is not FreeBSD's own, the plugins.
SRCS+=		bird.c birdwatch.c ipsec.c ipsec_route.c ipsec_watch.c \
		ipsec_watch_store.c ipsec_notify.c ipsec_vici.c \
		ipsec_inventory.c ipsec_sources.c ipsec_overlay.c \
		ipsec_control.c ipsec_guard.c ipsec_address.c \
		plugins.c sdbird.c sddhcp.c sddns.c sdproxy.c sdblock.c sdconf.c sdids.c idsconf.c idsfw.c idsfiles.c surules.c smtpd.c speeder.c sslproxy.c telegram.c poudriere.c clamav.c \
		pd_image.c bhyve.c \
		ybird.c ybuilder.c
# Ira: action and execution.
SRCS+=		build.c exec.c jail.c jails.c jailwatch.c jobs.c lifecycle.c jailmake.c jailallow.c packages.c pkgbase.c \
		services.c service_guard.c service_broker.c service_receipt.c update.c zprog.c yflat.c ystream.c live.c terminal.c yjailedit.c yjails.c yjf.c yjobs.c \
		ypackages.c yservices.c ysvcedit.c testprofile.c netperf.c
# Acedia: storage.  Avaritia: resources.  Gula: observation.
SRCS+=		record.c \
		pools.c storage.c zfskey.c xfer.c health.c resources.c stats.c trace.c procs.c log.c \
		history.c archive.c events.c faults.c kmsg.c probe.c probe_echo.c \
		probe_engine.c probe_icmp.c probe_link.c probe_mon.c probe_pm.c \
		probe_stamp.c probe_view.c stampd.c hostwatch.c crashes.c altmark.c bmp.c \
		ystorage.c yev.c yhist.c yarchive.c ylog.c ysyslog.c yprobe.c yprocs.c yalarms.c
.PATH:		${.CURDIR}/superbia ${.CURDIR}/invidia ${.CURDIR}/ira \
		${.CURDIR}/acedia ${.CURDIR}/avaritia ${.CURDIR}/gula \
		${.CURDIR}/luxuria
CFLAGS+=	-I${.CURDIR} -I${.CURDIR}/ira
MAN=		arcana-agent.8

# Shipped to the hosts by agent-update: libcblink linked in (arcana.mk).
CBLINK_STATIC=	yes
.include "${.CURDIR}/../../share/mk/arcana.mk"

.include "${.CURDIR}/../../share/mk/arcana.wire.mk"
ARC_YANG_SERVER= yes
.include "${.CURDIR}/../../share/mk/arcana.yang.mk"
# arcana-jobs' submit: a change made a job-spec as jobs.yaml says, by
# jobs.awk over the wire's header (which members have a has_).
SRCS+=		yjobs_spec.c
CLEANFILES+=	yjobs_spec.c yjobs_spec.c.tmp
yjobs_spec.c: ${ARC_TOP}/share/arcana/jobs.awk ${ARC_TOP}/share/arcana/jobs.yaml \
    ${ARC_TOP}/share/arcana/arcana.yaml arcana_v2.h ymodel.h
	awk -v out=yspec -f ${ARC_TOP}/share/arcana/jobs.awk \
	    ${ARC_TOP}/share/arcana/arcana.yaml \
	    ${ARC_TOP}/share/arcana/jobs.yaml ${.OBJDIR}/arcana_v2.h \
	    > ${.TARGET}.tmp
	mv ${.TARGET}.tmp ${.TARGET}

CFLAGS+=	${JAILCONF_CFLAGS} ${UCL_CFLAGS}
LDADD+=		${JAILCONF_LIBS}
LDADD+=		${.OBJDIR}/../../lib/libvarconf/libvarconf_pie.a
DPADD+=		${.OBJDIR}/../../lib/libvarconf/libvarconf_pie.a
CFLAGS+=	-I${.CURDIR}/../../lib/libvarconf
DPADD+=		${JAILCONF_LIBS}
# The STAMP sender (gula/probe_stamp.c): libstamp linked in (arcana.mk).
CFLAGS+=	${STAMP_CFLAGS}
LDADD+=		${STAMP_LIBS}
DPADD+=		${STAMP_LIBS}
# The feeds' tables (invidia/feeds.c): libipfeeds linked in (arcana.mk).
CFLAGS+=	${IPFEEDS_CFLAGS}
LDADD+=		${IPFEEDS_LIBA}
DPADD+=		${IPFEEDS_LIBA}
LDADD+=		-lfetch -ljail -lgeom -lmemstat -lprocstat -ldevstat -lnv -lutil -lpthread -lcrypto -lz ${UCL_LIBS}

# Every symbol bound when the agent starts (BIND_NOW, arcana.mk): with a
# libcblink older than the agent, it stops there, rtld(1) saying what
# is missing, not at the first call to it, detached, its stderr closed.

# The agent's rc.d(8) script, the one that runs its FEC relays
# (share/rc.d/arcana_relay, as it is) and SSLproxy's for SSL inspection
# (share/rc.d/arcana_sslproxy).
FILESGROUPS+=	RC
RC=		arcana_agent.sh arcana_wireguard.sh arcana_ipsec.sh arcana_geneve.sh \
		${ARC_TOP}/share/rc.d/arcana_relay \
		${ARC_TOP}/share/rc.d/arcana_sslproxy
RCDIR=		${PREFIX}/etc/rc.d
RCNAME_arcana_agent.sh=	arcana_agent
RCNAME_arcana_wireguard.sh=	arcana_wireguard
RCNAME_arcana_ipsec.sh=	arcana_ipsec
RCNAME_arcana_geneve.sh=	arcana_geneve
RCMODE=		0555
CLEANFILES+=	arcana_agent.sh arcana_wireguard.sh arcana_ipsec.sh arcana_geneve.sh
arcana_agent.sh: arcana_agent.in
	sed -e 's|%%PREFIX%%|${PREFIX}|g' ${.ALLSRC} > ${.TARGET}

arcana_wireguard.sh: ${ARC_TOP}/share/rc.d/arcana_wireguard
	sed -e 's|%%PREFIX%%|${PREFIX}|g' ${.ALLSRC} > ${.TARGET}

arcana_ipsec.sh: ${ARC_TOP}/share/rc.d/arcana_ipsec
	sed -e 's|%%PREFIX%%|${PREFIX}|g' ${.ALLSRC} > ${.TARGET}

arcana_geneve.sh: ${ARC_TOP}/share/rc.d/arcana_geneve
	sed -e 's|%%PREFIX%%|${PREFIX}|g' ${.ALLSRC} > ${.TARGET}

HAS_TESTS=
SUBDIR.${MK_TESTS}+= tests

.if ${MK_TESTS} != "no"
# The test tools build from the parent's generated schema and headers.
all_subdir_${DIRPRFX}tests: arcana.h ymodel.h ymodel_schema.c
.endif

.include <bsd.prog.mk>
