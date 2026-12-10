#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Run in the fresh, dedicated FreeBSD test guest before starting any Agent.
set -eu

src=$(realpath "${1:?Arcana source tree required}")
agent="$src/obj/usr.sbin/arcana-agent/arcana-agent"
ctl="$src/obj/usr.sbin/arcanactl/arcanactl"
work=$(mktemp -d)
pid=
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi; rm -rf "$work"' EXIT
chmod 755 "$work"
sock="unix:$work/agent.sock"

if pw usershow _arcanabuild >/dev/null 2>&1; then
	echo 'The test guest must start without the Arcana build account.' >&2
	exit 1
fi

# The repository and compiler are stand-ins. Require the real build
# subprocesses to run with the service account's complete credentials.
cat > "$work/git" <<'GIT'
#!/bin/sh
test "$(id -u):$(id -g):$(id -G)" = 863:863:863 || exit 1
case "$1" in
-C) [ "$3" != rev-parse ] || echo 1234567890123456789012345678901234567890 ;;
clone) for dir do :; done; mkdir -p "$dir/jailconf" "$dir/lib/libvarconf" "$dir/usr.sbin/arcana-agent" ;;
*) exit 1 ;;
esac
GIT
cat > "$work/make" <<'MAKE'
#!/bin/sh
test "$(id -u):$(id -g):$(id -G)" = 863:863:863 || exit 1
dir=$2
case " $* " in
*" -V .OBJDIR "*) echo "$dir/obj" ;;
*/usr.sbin/arcana-agent*) mkdir -p "$dir/obj" && cp "$HOME/fixture-agent" "$dir/obj/arcana-agent" ;;
esac
MAKE
chmod 755 "$work/git" "$work/make"

"$agent" -F -l "$sock" -B "$work/build" -c "$work/config.mk" \
    -G "$work/git" -M "$work/make" --jobs-conf "$work/jobs.conf" \
    --nacm "$work/nacm.cbor" > "$work/agent.log" 2>&1 &
pid=$!
i=0
until [ -S "${sock#unix:}" ] && grep -q 'ready' "$work/agent.log"; do
	i=$((i + 1))
	if [ "$i" -ge 100 ] || ! kill -0 "$pid" 2>/dev/null; then
		cat "$work/agent.log" >&2
		exit 1
	fi
	sleep 0.1
done

pw usershow _arcanabuild -7 |
    grep -Fx '_arcanabuild:*:863:863:Arcana agent builds:/nonexistent:/usr/sbin/nologin'
pw groupshow _arcanabuild | grep -Fx '_arcanabuild:*:863:'
mkdir -m 700 "$work/build"
install -o _arcanabuild -g _arcanabuild -m 0755 "$agent" "$work/build/fixture-agent"
"$ctl" -c "$sock" agent-build -o "$work/program" https://example.invalid/arcana.git
cmp "$agent" "$work/program"
