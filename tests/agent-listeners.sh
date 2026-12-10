#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Run in the dedicated FreeBSD test guest.
set -eu

src=$(realpath "${1:?Arcana source tree required}")
agent="$src/obj/usr.sbin/arcana-agent/arcana-agent"
ctl="$src/obj/usr.sbin/arcanactl/arcanactl"
work=$(mktemp -d)
pid=
stop_agent()
{
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" || true
		pid=
	fi
}
trap 'stop_agent; rm -rf "$work"' EXIT
cd "$work"
sock="unix:$work/agent.sock"

for protocol in tcp sctp; do
	uri="$protocol://127.0.0.1:8444"
	status=0
	timeout 5 "$agent" -F -l "$uri" --jobs-conf "$work/jobs.conf" \
	    > "$work/start.log" 2>&1 || status=$?
	if [ "$status" -ne 1 ] ||
	    ! grep -Fq 'network listeners need -A, -C and -K' "$work/start.log"; then
		cat "$work/start.log" >&2
		exit 1
	fi
done

start_agent()
{
	rm -f "${sock#unix:}"
	"$agent" -F -l "$sock" --jobs-conf "$work/jobs.conf" \
	    --nacm "$work/nacm.cbor" "$@" > "$work/agent.log" 2>&1 &
	pid=$!
	i=0
	until [ -S "${sock#unix:}" ] &&
	    timeout 3 "$ctl" -c "$sock" transport > /dev/null 2>&1; do
		i=$((i + 1))
		if [ "$i" -ge 50 ] || ! kill -0 "$pid" 2>/dev/null; then
			cat "$work/agent.log" >&2
			exit 1
		fi
		sleep 0.1
	done
}

start_agent
for protocol in tcp sctp; do
	uri="$protocol://127.0.0.1:8444"
	status=0
	timeout 5 "$ctl" -c "$sock" transport listen "$uri" > "$work/add.log" 2>&1 ||
	    status=$?
	if [ "$status" -ne 1 ] ||
	    ! grep -Fq 'network listeners need -A, -C and -K' "$work/add.log"; then
		cat "$work/add.log" >&2
		exit 1
	fi
done
stop_agent

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout ca.key -out ca.pem -days 1 -subj /CN=arcana-test-ca \
    -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign > /dev/null 2>&1
issue_cert()
{
	name=$1
	printf 'subjectAltName=%s\nextendedKeyUsage=%s\n' "$2" "$3" > "$name.ext"
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	    -keyout "$name.key" -out "$name.csr" -subj "/CN=$name" \
	    > /dev/null 2>&1
	openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
	    -days 1 -extfile "$name.ext" -out "$name.pem" > /dev/null 2>&1
}
issue_cert host 'DNS:localhost,URI:urn:arcana:role:agent' serverAuth
issue_cert console URI:urn:arcana:role:console clientAuth
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout untrusted.key -out untrusted.pem -days 1 -subj /CN=untrusted \
    -addext subjectAltName=URI:urn:arcana:role:console \
    -addext extendedKeyUsage=clientAuth > /dev/null 2>&1

sctp=no
if sysctl -n net.inet.sctp.auth_enable > /dev/null 2>&1 ||
    kldload sctp 2>/dev/null; then
	sctp=yes
fi
set -- -A "$work/ca.pem" -C "$work/host.pem" -K "$work/host.key" \
    -l tcp://127.0.0.1:8444
if [ "$sctp" = yes ]; then
	set -- "$@" -l sctp://127.0.0.1:8445
fi
start_agent "$@"

check_peer()
{
	timeout 8 "$ctl" -c "$1" -N localhost -A ca.pem \
	    -C console.pem -K console.key transport > /dev/null
	if timeout 8 "$ctl" -c "$1" -N localhost -A ca.pem \
	    -C untrusted.pem -K untrusted.key transport > /dev/null 2>&1; then
		echo "Expected $1 to refuse an untrusted client certificate" >&2
		exit 1
	fi
	echo "Mutual authentication verified on $1."
}

check_peer tcp://127.0.0.1:8444
if [ "$sctp" = yes ]; then
	check_peer sctp://127.0.0.1:8444
	check_peer sctp://127.0.0.1:8445
fi
