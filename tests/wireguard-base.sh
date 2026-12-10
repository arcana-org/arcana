#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Run as root inside a dedicated FreeBSD test VM.
set -eu

src=$(realpath "${1:?Arcana source tree required}")
agent="$src/obj/usr.sbin/arcana-agent/arcana-agent"
ctl="$src/obj/usr.sbin/arcanactl/arcanactl"
work=$(mktemp -d)
sock=unix:$work/agent.sock
iface=
config=
pid=

cleanup()
{
	rc=$?
	trap - EXIT
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" || true
	fi
	[ -z "$iface" ] || ifconfig "$iface" destroy 2>/dev/null || true
	[ -z "$config" ] || rm -f "$config"
	if [ "$rc" -ne 0 ]; then
		cat "$work/agent.log" 2>/dev/null || true
	fi
	rm -rf "$work"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

test -x /usr/bin/wg
touch "$work/rc.conf"
cat > "$work/sysrc" <<EOF
#!/bin/sh
exec /usr/sbin/sysrc -f "$work/rc.conf" "\$@"
EOF
chmod 700 "$work/sysrc"
"$agent" -F -l "$sock" -y "$work/sysrc" --jobs-conf "$work/jobs.conf" \
    --nacm "$work/nacm.cbor" >"$work/agent.log" 2>&1 &
pid=$!
i=0
until [ -S "${sock#unix:}" ] && timeout 3 "$ctl" -c "$sock" jobs >/dev/null 2>&1; do
	i=$((i + 1))
	test "$i" -lt 100
	sleep 0.1
done

# This interface has no package configuration to fall back to.
iface=$(ifconfig wg create)
test ! -e "/etc/arcana.wg.$iface"
config="/etc/arcana.wg.$iface"
"$ctl" -c "$sock" -p wg "$iface" init
test "$(stat -f '%Lp' "$config")" = 600
public=$(/usr/bin/wg show "$iface" public-key)
test -n "$public"
peer=$(openssl rand -base64 32)
"$ctl" -c "$sock" -p wg "$iface" peer "$peer" allowed-ips 192.0.2.0/24
test "$(/usr/bin/wg show "$iface" peers)" = "$peer"
test "$("$work/sysrc" -n cloned_interfaces)" = "$iface"

# Repeat netif creation and the boot service's apply in the disposable VM.
ifconfig "$iface" destroy
ifconfig "$iface" create
"$agent" --wireguard-boot "$iface"
test "$(/usr/bin/wg show "$iface" public-key)" = "$public"
test "$(/usr/bin/wg show "$iface" allowed-ips | awk '{ print $1, $2 }')" = "$peer 192.0.2.0/24"
ifconfig "$iface" | grep -Eq 'flags=.*<([^>]*,)?UP[,>]'
"$ctl" -c "$sock" -p wg "$iface" unpeer "$peer"
test -z "$(/usr/bin/wg show "$iface" peers)"
echo "Base WireGuard creation, persistence, boot restore and peer changes passed."
