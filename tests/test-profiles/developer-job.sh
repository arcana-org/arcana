#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# End-to-end job wiring for a disposable FreeBSD guest.
set -eu

[ "$#" -eq 1 ] && [ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" -eq 0 ] ||
    { echo "usage: run as root in a disposable FreeBSD guest with the Arcana source path" >&2; exit 1; }

src=$(realpath "$1")
agent="$src/obj/usr.sbin/arcana-agent/arcana-agent"
ctl="$src/obj/usr.sbin/arcanactl/arcanactl"
submit="$src/obj/usr.sbin/arcana-agent/tests/ysubmit"
etc=/usr/local/etc/arcana
mode="$etc/developer-mode"
netperf=/usr/local/bin/netperf
for path in "$mode" "$netperf" /usr/src/Makefile; do
	[ ! -e "$path" ] && [ ! -L "$path" ] ||
	    { echo "fixture path already in use: $path" >&2; exit 1; }
done

work=$(mktemp -d /tmp/arcana-dev.XXXXXXXX)
chmod 0755 "$work"
pid=
cleanup()
{
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || :
		wait "$pid" 2>/dev/null || :
	fi
	rm -f "$mode" "$netperf" /usr/src/Makefile
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

mkdir -p "$etc" /usr/src /usr/local/bin
cat >/usr/src/Makefile <<'MAKE'
.PHONY: buildworld buildkernel packages
buildworld buildkernel packages:
	@test "$$(id -u)" -ne 0
	@test "${KERNCONF}" = GENERIC-NODEBUG
	@test -n "$$MAKEOBJDIRPREFIX"
	@echo ${.TARGET} >> "${REPODIR}/fixture.log"
MAKE
cat >"$netperf" <<'BENCH'
#!/bin/sh
[ "$(id -u)" -ne 0 ] || exit 1
[ "$*" = "-6 -H ::1 -p 12865 -l 1 -P 0 -t omni -- -T tcp -d send -o THROUGHPUT,THROUGHPUT_UNITS" ] || exit 2
printf '987.25,10^6bits/s\n'
BENCH
chmod 0555 "$netperf"
chmod 0444 /usr/src/Makefile
cd "$work"
mkdir jail.d
touch jail.conf
sock="unix:$work/agent.sock"
"$agent" -F -l "$sock" -f "$work/jail.conf" -D "$work/jail.d" \
    -1 "$work/history.conf" --nacm "$work/nacm.cbor" \
    --jobs-conf "$work/jobs.conf" -B "$work/build" >agent.log 2>&1 &
pid=$!
for n in $(seq 1 100); do
	[ -S "$work/agent.sock" ] &&
	    timeout 3 "$ctl" -c "$sock" jobs >/dev/null 2>&1 && break
	kill -0 "$pid" 2>/dev/null || break
	sleep 0.1
done
if ! timeout 3 "$ctl" -c "$sock" jobs >/dev/null 2>&1; then
	cat agent.log >&2
	exit 1
fi

if timeout 15 "$submit" "$sock" --netperf ::1 >denied.log 2>&1; then
	echo "benchmark accepted while Developer Mode was disabled" >&2
	exit 1
fi
grep -F 'Developer Mode is disabled' denied.log
install -m 0600 /dev/null "$mode"
if timeout 15 "$submit" "$sock" --netperf 224.0.0.1 >peer.log 2>&1; then
	echo "benchmark accepted a multicast destination" >&2
	exit 1
fi
grep -F 'enter one unicast' peer.log

id=$(timeout 15 "$submit" "$sock" --netperf ::1)
if ! timeout 60 "$ctl" -c "$sock" job -w "$id" >bench.log; then
	cat bench.log agent.log
	exit 1
fi
grep -F '987.25,10^6bits/s' bench.log
id=$(timeout 15 "$submit" "$sock" --freebsd-build GENERIC-NODEBUG)
if ! timeout 60 "$ctl" -c "$sock" job -w "$id" >build.log; then
	cat build.log agent.log
	exit 1
fi
printf 'buildworld\nbuildkernel\npackages\n' >stages
cmp stages "$work/build/freebsd-packages/fixture.log"
grep -F "$work/build/freebsd-packages" build.log
