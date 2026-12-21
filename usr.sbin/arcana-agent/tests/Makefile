.include "${.CURDIR}/../../../share/mk/arcana.mk"

TESTSDIR=	${TESTSBASE}/arcana/arcana-agent
ATF_TESTS_SH=	agent_test \
		agent_tls_test \
		agent_root_test \
		pd_image_test \
		bhyve_test

# Exercise the real snapshot reader with a full history and no probe sockets.
ATF_TESTS_C=	monitor_test
SRCS.monitor_test=	monitor_test.c probe_view.c probe_pm.c
.for _s in ${SRCS.monitor_test}
CFLAGS.${_s}+=	-I${.CURDIR}/.. -I${.CURDIR}/../gula -I${.OBJDIR}/.. \
		-I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS} ${STAMP_CFLAGS} \
		-ffunction-sections -fdata-sections
.endfor
LDFLAGS.monitor_test+= -Wl,--gc-sections
LDADD.monitor_test+= ${STAMP_LIBS} ${UCL_LIBS} -lpthread -lm -lcrypto

# Verify the IPsec clone rollback guard on in-memory route dumps.
ATF_TESTS_C+=	unused_test
SRCS.unused_test=	unused_test.c
CFLAGS.unused_test.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. \
		-I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS} \
		-ffunction-sections -fdata-sections
LDFLAGS.unused_test+=	-Wl,--gc-sections

# A single-use review, with jail and service calls confined to the fixture.
ATF_TESTS_C+=	service_guard_test
SRCS.service_guard_test= service_guard_test.c service_guard.c service_receipt.c services.c work.c
.for _s in service_guard_test.c service_guard.c service_receipt.c services.c
CFLAGS.${_s}+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. \
		-I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS} \
		-ffunction-sections -fdata-sections
.endfor
LDFLAGS.service_guard_test+= -Wl,--gc-sections
LDADD.service_guard_test+= ${UCL_LIBS} -lpthread -ljail -lcrypto

# Verify the named IPsec control guard against synthetic kernel snapshots.
ATF_TESTS_C+=	ipsec_guard_test
SRCS.ipsec_guard_test=	ipsec_guard_test.c ipsec_guard.c work.c
.for _s in ${SRCS.ipsec_guard_test}
CFLAGS.${_s}+=	-I${.CURDIR}/.. -I${.CURDIR}/../luxuria -I${.OBJDIR}/.. \
		-I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS} \
		-ffunction-sections -fdata-sections
.endfor
LDFLAGS.ipsec_guard_test+=	-Wl,--gc-sections
LDADD.ipsec_guard_test+=	${UCL_LIBS} -lpthread

# Check named VICI packets and transport with local socket pairs.
ATF_TESTS_C+=	ipsec_control_test
SRCS.ipsec_control_test=	ipsec_control_test.c
CFLAGS.ipsec_control_test.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. \
		-I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS} \
		-ffunction-sections -fdata-sections
LDFLAGS.ipsec_control_test+=	-Wl,--gc-sections
LDADD.ipsec_control_test+=	${UCL_LIBS}

# Check the local clone retirement proof without an interface or daemon.
ATF_TESTS_C+=	ipsec_retire_test
SRCS.ipsec_retire_test=	ipsec_retire_test.c ipsec_control.c
.for _s in ${SRCS.ipsec_retire_test}
CFLAGS.${_s}+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. \
		-I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS} \
		-ffunction-sections -fdata-sections
.endfor
LDFLAGS.ipsec_retire_test+=	-Wl,--gc-sections

# libfakejail.so: the jails agent_test.sh's agent finds by name, from a
# file of the case's, through libjail's jail_getv(3) preloaded.
SUBDIR+=	libfakejail

# The relay and SSLproxy tests use the system rc.subr. The IPsec
# test substitutes its own service environment and network stack.
${PACKAGE}FILES+=	arcana_relay arcana_sslproxy arcana_ipsec
CLEANFILES+=	arcana_relay arcana_sslproxy arcana_ipsec
# bsd.progs.mk's all builds the programs alone.
all: arcana_relay arcana_sslproxy arcana_ipsec
arcana_ipsec: ${.CURDIR}/../../../share/rc.d/arcana_ipsec
	cp -f ${.ALLSRC} ${.TARGET}
arcana_relay: ${.CURDIR}/../../../share/rc.d/arcana_relay
	cp -f ${.ALLSRC} ${.TARGET}
arcana_sslproxy: ${.CURDIR}/../../../share/rc.d/arcana_sslproxy
	cp -f ${.ALLSRC} ${.TARGET}

# The collectors of the standard models (invidia/y*.c), run alone over
# the structs and tables the agent's build made (its ymodel.h and
# ymodel_schema.c), for agent_root_test.sh's yang_* cases.
YOBJ=		${.OBJDIR}/..
# ycollect: what the collectors find: interfaces, routes, vnet jails.
PROGS=		ycollect
SRCS.ycollect=	ycollect.c yif.c yip.c yni.c ylne.c yrt.c rtimes.c textfit.c \
		ymodel_schema.c
LDADD.ycollect+=	${CBLINK_LIBS} -ljail -lnv \
		${.OBJDIR}/../../../lib/libvarconf/libvarconf_pie.a
# yni: FIBs as network instances, names in fibs.conf.
PROGS+=		yni
SRCS.yni=	yni_test.c yni.c yif.c yip.c textfit.c ymodel_schema.c
LDADD.yni+=	${CBLINK_LIBS} -lnv \
		${.OBJDIR}/../../../lib/libvarconf/libvarconf_pie.a
# yrtadv: rtadvd.conf as the router advertisement submodule has it.
PROGS+=		yrtadv
SRCS.yrtadv=	yrtadv.c rtadv.c ymodel_schema.c
LDADD.yrtadv+=	${CBLINK_LIBS} \
		${.OBJDIR}/../../../lib/libvarconf/libvarconf_pie.a
# yrcroutes: rc.conf's static routes as ietf-routing has them.
PROGS+=		yrcroutes
SRCS.yrcroutes=	yrcroutes.c rcroutes.c ymodel_schema.c
LDADD.yrcroutes+=	${CBLINK_LIBS} \
		${.OBJDIR}/../../../lib/libvarconf/libvarconf_pie.a
CFLAGS+=	-I${.CURDIR}/.. -I${YOBJ} -I${.CURDIR}/../../../lib/libvarconf
# Arcana's own modules: each operation's reply as its module has it
# (the collectors of yarcana.c's reads), from JSON a case gives.
CFLAGS+=	${UCL_CFLAGS}
# ynacmw: access rules written as the agent keeps them, as a host may
# have from before; whether the rules the agent writes compile.
PROGS+=		ynacmw
SRCS.ynacmw=	ynacmw.c ymodel_schema.c
CFLAGS.ynacmw.c+=	-I${.CURDIR}/../ira
LDADD.ynacmw+=	${CBLINK_LIBS}
# yjails: the jails read as arcana-jails has it.
PROGS+=		yjails
SRCS.yjails=	yjails_test.c yjails.c ymodel_schema.c
LDADD.yjails+=	${CBLINK_LIBS}
# ysystem: the sysctl and kernel operations' replies as arcana-sysctl
# and arcana-kernel have them, their configuration written.
PROGS+=		ysystem
SRCS.ysystem=	ysystem_test.c ysystem.c yjson.c ymodel_schema.c
LDADD.ysystem+=	${CBLINK_LIBS} ${UCL_LIBS} \
		${.OBJDIR}/../../../lib/libvarconf/libvarconf_pie.a
# yhw: a host's hardware as ietf-hardware has it.
PROGS+=		yhw
SRCS.yhw=	yhw_test.c yhw.c yjson.c ymodel_schema.c
LDADD.yhw+=	${CBLINK_LIBS} ${UCL_LIBS} -lgeom
# ysap: interfaces as RFC 9408's SAP network.
PROGS+=		ysap
SRCS.ysap=	ysap_test.c ysap.c yjson.c ymodel_schema.c
LDADD.ysap+=	${CBLINK_LIBS} ${UCL_LIBS}
# ylog: the log operation's replies as arcana-log has them, and
# syslog.conf as ietf-syslog.
PROGS+=		ylog
SRCS.ylog=	ylog_test.c ylog.c yjson.c ymodel_schema.c
LDADD.ylog+=	${CBLINK_LIBS} ${UCL_LIBS}
# yfw: the firewall as arcana-firewall has it: the ipfw read, the kept
# file, a kernel trace.
PROGS+=		yfw
SRCS.yfw=	yfw_test.c yfw.c yjson.c ymodel_schema.c
LDADD.yfw+=	${CBLINK_LIBS} ${UCL_LIBS}
# yts: path-check, traceroute and capture as arcana-troubleshoot has them.
PROGS+=		yts
SRCS.yts=	yts_test.c yts.c yjson.c ymodel_schema.c ytsjson.c
CFLAGS.yts_test.c+= -I${.CURDIR}/../../../www/arcana-console
LDADD.yts+=	${CBLINK_LIBS} ${UCL_LIBS}
# yhist: the history operation's reply as arcana-history has it.
PROGS+=		yhist
SRCS.yhist=	yhist_test.c yhist.c yjson.c ymodel_schema.c
LDADD.yhist+=	${CBLINK_LIBS} ${UCL_LIBS}
# yev: the events operation's reply, and one event, as arcana-events
# has them; and made the operation's JSON again, as the console makes it
# (its yevjson.c).
PROGS+=		yev
SRCS.yev=	yev_test.c yev.c yjson.c ymodel_schema.c yevjson.c
CFLAGS.yev_test.c+= -I${.CURDIR}/../../../www/arcana-console
LDADD.yev+=	${CBLINK_LIBS} ${UCL_LIBS}
# yplug: BIRD, WireGuard and netgraph as their modules have them.
PROGS+=		yplug
SRCS.yplug=	yplug_test.c ybird.c ywg.c yng.c yjson.c ymodel_schema.c
LDADD.yplug+=	${CBLINK_LIBS} ${UCL_LIBS}
# ymisc: the host, the agent and the jails' files as their modules
# have them.
PROGS+=		ymisc
SRCS.ymisc=	ymisc_test.c yhost.c yagent.c yjf.c ysshd.c ybuilder.c yjson.c \
		ymodel_schema.c
LDADD.ymisc+=	${CBLINK_LIBS} ${UCL_LIBS}
# ysd: the probes and the SD-WAN edge as arcana-probe and arcana-sdwan
# have them.
PROGS+=		ysd
SRCS.ysd=	ysd_test.c yprobe.c ysd.c yjson.c ymodel_schema.c
LDADD.ysd+=	${CBLINK_LIBS} ${UCL_LIBS}
# yprocs: the processes operation's replies as arcana-processes has them.
PROGS+=		yprocs
SRCS.yprocs=	yprocs_test.c yprocs.c yjson.c ymodel_schema.c
LDADD.yprocs+=	${CBLINK_LIBS} ${UCL_LIBS}
# ystorage: the storage operation's replies as arcana-storage has them.
PROGS+=		ystorage
SRCS.ystorage=	ystorage_test.c ystorage.c yjson.c ymodel_schema.c
LDADD.ystorage+=	${CBLINK_LIBS} ${UCL_LIBS}
# ypackages: pkg's reads as arcana-packages has
# them.
PROGS+=		ypackages
SRCS.ypackages=	ypackages_test.c ypackages.c ymodel_schema.c
LDADD.ypackages+=	${CBLINK_LIBS}
# yservices: the services as arcana-services has them.
PROGS+=		yservices
SRCS.yservices=	yservices_test.c yservices.c ymodel_schema.c
LDADD.yservices+=	${CBLINK_LIBS}
# ysubmit: arcana-jobs' submit over the YANG family.
PROGS+=		ysubmit
SRCS.ysubmit=	ysubmit.c ymodel_schema.c
LDADD.ysubmit+=	${CBLINK_LIBS}
# kmsg: the kernel's line for a crash, as the event and fault of it.
PROGS+=		kmsg
SRCS.kmsg=	kmsg_test.c kmsg.c
CFLAGS.kmsg_test.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
CFLAGS.kmsg.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
LDADD.kmsg+=	${CBLINK_LIBS} -ljail -lpthread
# crash: crashes.c alone, the host stood in for: which cores a
# backtrace reads, and how its debugger runs.
PROGS+=		crash
SRCS.crash=	crash_test.c crashes.c
CFLAGS.crash_test.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
CFLAGS.crashes.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
LDADD.crash+=	${CBLINK_LIBS} ${UCL_LIBS}
# faults: faults.c and events.c alone, the files and the YANG side
# stood in for: objects whole, the list full, the writer, the control's
# types, an owner's faults held to what it watches, events checked.
PROGS+=		faults
SRCS.faults=	faults_test.c faults.c events.c
CFLAGS.faults_test.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
CFLAGS.faults.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
CFLAGS.events.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
LDADD.faults+=	${CBLINK_LIBS} ${UCL_LIBS} -lpthread
# hist: history.c's looks over interfaces that come and go (its places
# given back, its totals of every one).
PROGS+=		hist
SRCS.hist=	hist_test.c history.c archive.c
CFLAGS.hist_test.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
CFLAGS.history.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
CFLAGS.archive.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
LDADD.hist+=	${CBLINK_LIBS} -ldevstat -ljail -lpthread -lz -lm
# arch: archive.c alone, the clock the test's: a week of samples of
# every class at the sampler's widest, against the budget; what is read
# back; a file cut short at its end; retention and the budget.
PROGS+=		arch
SRCS.arch=	arch_test.c archive.c
CFLAGS.arch_test.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
LDADD.arch+=	${CBLINK_LIBS} -lz -lm -lpthread
# echoid: gula/probe_echo.c alone: an echo reply told to its target by
# its id, to its probe by its sequence.
PROGS+=		echoid
SRCS.echoid=	echoid_test.c probe_echo.c
CFLAGS.echoid_test.c+=	-I${.CURDIR}/.. -I${.CURDIR}/../gula -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS} ${STAMP_CFLAGS}
CFLAGS.probe_echo.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS} ${STAMP_CFLAGS}
# fakevici: a local strongSwan event socket and simulated VNET helper.
PROGS+=		fakevici
SRCS.fakevici=	fakevici.c

# fakepfkey: a stand-in for the kernel's PF_KEY, for the SA cases.
PROGS+=		fakepfkey
SRCS.fakepfkey=	fakepfkey.c
# notifrecv: a stand-in HTTPS-notif receiver, for the configured
# subscriptions of agent_tls_test.sh.
PROGS+=		notifrecv
SRCS.notifrecv=	notifrecv.c
LDADD.notifrecv+=	-lssl -lcrypto
# ystreamc: an arcana-stream stream opened as a certificate's peer.
PROGS+=		ystreamc
SRCS.ystreamc=	ystreamc.c ystream.c ymodel_schema.c
LDADD.ystreamc+=	${CBLINK_LIBS}
# ytermc: arcana-stream's terminal driven by a script.
PROGS+=		ytermc
SRCS.ytermc=	ytermc.c ystream.c ymodel_schema.c
LDADD.ytermc+=	${CBLINK_LIBS}
# ylane: notifications timed while dumps fill the association.
PROGS+=		ylane
SRCS.ylane=	ylane.c ymodel_schema.c
LDADD.ylane+=	${CBLINK_LIBS}
# zupdate: arcana-agent's update with what a sender lies about (an
# inflate bomb).
PROGS+=		zupdate
SRCS.zupdate=	zupdate.c ymodel_schema.c
LDADD.zupdate+=	${CBLINK_LIBS}
# mask: secrets.c's masking of a text, a URL, alone.
PROGS+=		mask
SRCS.mask=	mask_test.c secrets.c
CFLAGS.mask_test.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
CFLAGS.secrets.c+=	-I${.CURDIR}/.. -I${.OBJDIR}/.. -I${.CURDIR}/../../../lib/libvarconf ${UCL_CFLAGS}
LDADD.mask+=	${CBLINK_LIBS} ${UCL_LIBS}
# fwmatch: a packet walked through an ipfw ruleset.
PROGS+=		fwmatch
SRCS.fwmatch=	fwmatch_test.c fwmatch.c
CFLAGS.fwmatch_test.c+=	-I${.CURDIR}/../invidia
.PATH:		${.CURDIR}/../invidia ${.CURDIR}/../ira ${.CURDIR}/../acedia \
		${.CURDIR}/../luxuria \
		${.CURDIR}/../superbia ${.CURDIR}/../gula ${.CURDIR}/.. ${YOBJ} \
		${.CURDIR}/../../../www/arcana-console
CFLAGS+=	-I${.CURDIR}/../invidia -I${.CURDIR}/../ira ${CBLINK_CFLAGS}
MAN=

# No mtree(8) hierarchy outside the tree: create the directory first.
beforeinstall: .PHONY
	${INSTALL} -d -o ${BINOWN} -g ${BINGRP} -m 0755 ${DESTDIR}${TESTSDIR}

.include <bsd.test.mk>

# The agent's own sources, built here for several programs, keep no
# .depend of their own: each made again when agent.h changes, or one
# reads struct opts as it was laid out before.
.for _p in ${PROGS}
${SRCS.${_p}:M*.c:R:S/$/.pieo/}: ${.CURDIR}/../agent.h
.endfor
