#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# End-to-end test for a disposable FreeBSD guest.
set -eu

fail()
{
	echo "smoke-job: $*" >&2
	exit 1
}

[ "$#" -eq 1 ] || fail "usage: $0 arcana-source-tree"
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] ||
    fail "run as root inside the disposable FreeBSD guest"
src=$(realpath "$1")
example=$(cd "$(dirname "$0")" && pwd)
agent="$src/obj/usr.sbin/arcana-agent/arcana-agent"
ctl="$src/obj/usr.sbin/arcanactl/arcanactl"
submit="$src/obj/usr.sbin/arcana-agent/tests/ysubmit"
console_test="$src/obj/www/arcana-console/tests/profile_test"
mode=/usr/local/etc/arcana/developer-mode
options=/usr/local/etc/arcana/kyua-options
[ ! -e "$options" ] && [ ! -L "$options" ] || fail "Kyua options already exist"
[ ! -e "$mode" ] && [ ! -L "$mode" ] || fail "Developer Mode marker already exists"
for program in "$agent" "$ctl" "$submit" /usr/bin/kyua /usr/libexec/atf-sh; do
	[ -x "$program" ] || fail "missing executable $program"
done
for file in Kyuafile smoke_test smoke.conf; do
	[ -f "$example/$file" ] || fail "missing fixture $example/$file"
done

umask 077
work=$(mktemp -d /tmp/arcana-smoke.XXXXXXXX)
root="$work/root"
jname=arcsmoke_$$
profile=smoke
host_suite="/usr/tests/$jname"
host_profiles=/usr/local/etc/arcana/test-profiles/@host
host_installed=no
profiles=/usr/local/etc/arcana/test-profiles/$jname
mounted=''
created_dirs=''
installed=no
jail_created=no
daemon=''
cleanup()
{
	status=$?
	trap - EXIT HUP INT TERM
	set +e
	if [ -n "$daemon" ]; then
		kill "$daemon" 2>/dev/null
		for i in 1 2 3 4 5 6 7 8 9 10; do
			kill -0 "$daemon" 2>/dev/null || break
			sleep 0.1
		done
		kill -KILL "$daemon" 2>/dev/null
		wait "$daemon" 2>/dev/null
	fi
	if [ "$jail_created" = yes ]; then
		jail -f "$work/jail.conf" -r "$jname" || status=1
	fi
	for d in $mounted; do
		umount "$root/$d" || status=1
	done
	if [ "$installed" = yes ]; then
		rm -f "$profiles/$profile.conf" "$profiles/hold.conf" \
		    "$profiles/configurable.conf" || status=1
	fi
	[ -z "${staged_profile:-}" ] || rm -f "$staged_profile"
	if [ "$host_installed" = yes ]; then
		rm -f "$host_suite/Kyuafile" "$host_suite/smoke_test" \
		    "$host_profiles/$jname.conf" || status=1
	fi
	rm -f "$mode" "$options" || status=1
	for d in $created_dirs; do
		rmdir "$d" 2>/dev/null || :
	done
	# A failed unmount must never turn removal of the fixture into a
	# traversal of a mounted guest system directory.
	if mount -p | awk -v p="$root/" 'index($2,p)==1 {m=1} END {exit !m}'; then
		echo "smoke-job: mounts remain below $root" >&2
		status=1
	else
		cd /
		rm -rf "$work"
	fi
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

if jls -j "$jname" >/dev/null 2>&1; then
	fail "jail $jname already exists"
fi
cd "$work"
mkdir -p "$root" "$work/jail.conf.d"
chmod 0755 "$root"
# Use the guest's base tools read-only. No mount exposes its profiles,
# password hashes, network configuration, or writable host directories.
for d in bin sbin lib libexec usr/bin usr/lib usr/libexec usr/share; do
	install -d -o root -g wheel -m 0755 "$root/$d"
	mount -t nullfs -o ro "/$d" "$root/$d"
	mounted="$d $mounted"
done
for d in usr usr/local usr/local/tests usr/local/tests/arcana-mcp etc dev var var/run; do
	install -d -o root -g wheel -m 0755 "$root/$d"
done
install -d -o root -g wheel -m 1777 "$root/tmp"
for f in /etc/passwd /etc/pwd.db /etc/group /etc/nsswitch.conf /var/run/ld-elf.so.hints; do
	[ ! -f "$f" ] || install -m 0444 "$f" "$root$f"
done
install -m 0444 "$example/Kyuafile" "$root/usr/local/tests/arcana-mcp/Kyuafile"
install -m 0555 "$example/smoke_test" "$root/usr/local/tests/arcana-mcp/smoke_test"

for d in /usr/local/etc/arcana "${profiles%/*}" "$profiles"; do
	if [ ! -d "$d" ]; then
		mkdir -m 0755 "$d"
		created_dirs="$d $created_dirs"
	fi
done
# Publish without replacing an administrator's or another run's profile.
staged_profile=$(mktemp "$profiles/.arcana-smoke.XXXXXXXX")
install -m 0644 "$example/smoke.conf" "$staged_profile"
ln "$staged_profile" "$profiles/$profile.conf"
installed=yes
rm "$staged_profile"
staged_profile=''

cat >jail.conf <<CONF
$jname {
	path = "$root";
	host.hostname = "$jname";
	ip4 = disable;
	ip6 = disable;
	mount.devfs;
	devfs_ruleset = 4;
	persist;
}
CONF
jail -f "$work/jail.conf" -c "$jname"
jail_created=yes
sock="unix:$work/agent.sock"
"$agent" -F -l "$sock" -f "$work/jail.conf" -D "$work/jail.conf.d" \
    -1 "$work/history.conf" --nacm "$work/nacm.cbor" --jobs-conf "$work/jobs.conf" >agent.log 2>&1 &
daemon=$!
# The socket can appear before the agent is ready to serve YANG requests.
i=0
until [ -S "$work/agent.sock" ] && timeout 3 "$ctl" -c "$sock" jobs >/dev/null 2>&1; do
	i=$((i+1))
	if [ "$i" -ge 100 ] || ! kill -0 "$daemon" 2>/dev/null; then
		cat agent.log >&2
		fail "agent failed to become ready"
	fi
	sleep 0.1
done

"$ctl" -c "$sock" jobs >before.log
if timeout 15 "$submit" "$sock" --run-test-profile "$jname" "$profile" >refused.log 2>&1; then
	fail "disabled Agent accepted a test job"
fi
grep -F 'Developer Mode is disabled' refused.log
"$ctl" -c "$sock" jobs >after.log
cmp before.log after.log

install -m 0600 /dev/null "$mode"
id=$(timeout 15 "$submit" "$sock" --run-test-profile "$jname" "$profile") ||
    fail "agent rejected the smoke job"
case "$id" in ''|0|*[!0-9]*) fail "invalid job ID: $id";; esac
if ! timeout 100 "$ctl" -c "$sock" job -w "$id" >job.log; then
	cat job.log agent.log >&2
	fail "smoke job failed or timed out"
fi
cat job.log
awk -v id="$id" '$1==id && $2=="done" {ok=1} END {exit !ok}' job.log ||
    fail "job did not reach done"
grep -Eq '[|] smoke_test:smoke[[:space:]]+->[[:space:]]+passed[[:space:]]*$' job.log ||
    fail "job trace did not contain the passing Kyua result"
[ -z "$(ls -A "$root/tmp")" ] || fail "runner left files in the jail's tmp"
echo "Arcana job $id passed its in-jail UID, GID and jail assertions."

# Execute a single trusted host case that requires root.
[ -d /usr/tests ] || fail "the base test suite is missing"
mkdir -m 0755 "$host_suite"
created_dirs="$host_suite $created_dirs"
if [ ! -d "$host_profiles" ]; then
	mkdir -m 0755 "$host_profiles"
	created_dirs="$host_profiles $created_dirs"
fi
host_installed=yes
install -m 0444 "$example/Kyuafile" "$host_suite/Kyuafile"
sed -e 's/65534/0/g' -e 's/inline:"1/inline:"0/' \
    -e '/atf_set descr/c\
	atf_set require.user root
' "$example/smoke_test" > "$host_suite/smoke_test"
chmod 0555 "$host_suite/smoke_test"
printf 'kyuafile=%s/Kyuafile\ncase=smoke_test:smoke\n' "$host_suite" \
    > "$host_profiles/$jname.conf"
id=$(timeout 15 "$submit" "$sock" --kyua-select @host "$jname" debug smoke_test:smoke)
if ! timeout 100 "$ctl" -c "$sock" job -w "$id" >host.log; then
	cat host.log agent.log >&2
	fail "host profile job failed or timed out"
fi
grep -E '[|] smoke_test:smoke[[:space:]]+->[[:space:]]+passed[[:space:]]*$' host.log
echo "Arcana job $id passed its host root and jail assertions."

id=$(timeout 15 "$submit" "$sock" --kyua-select @host "$jname" list smoke_test:hold)
if timeout 100 "$ctl" -c "$sock" job -w "$id" >selection.log 2>&1; then
	fail "a selection escaped its provisioned profile"
fi
grep -F 'selection is outside this profile or operation' selection.log

# Run the same case through the suite and report entry points.
id=$(timeout 15 "$submit" "$sock" --kyua "$jname" smoke list)
timeout 100 "$ctl" -c "$sock" job -w "$id" >list.log
grep -F 'smoke_test:smoke' list.log
id=$(timeout 15 "$submit" "$sock" --kyua "$jname" smoke report parallelism=2)
timeout 100 "$ctl" -c "$sock" job -w "$id" >report.log
grep -F 'Kyua report' report.log
grep -F 'smoke_test:smoke' report.log
id=$(timeout 15 "$submit" "$sock" --kyua "$jname" smoke report-junit)
timeout 100 "$ctl" -c "$sock" job -w "$id" >junit.log
grep -F '<testsuite' junit.log

# An explicit profile opt-in is required for FreeBSD policy variables.
cat "$profiles/$profile.conf" > "$profiles/configurable.conf"
printf 'allow-overrides=yes\n' >> "$profiles/configurable.conf"
option=test_suites.FreeBSD.allow_network_access=true
id=$(timeout 15 "$submit" "$sock" --kyua "$jname" smoke config "$option")
if timeout 100 "$ctl" -c "$sock" job -w "$id" >denied.log 2>&1; then
	fail "the profile accepted an unauthorized policy override"
fi
grep -F 'does not permit the requested Kyua overrides' denied.log
id=$(timeout 15 "$submit" "$sock" --kyua "$jname" configurable config "$option")
timeout 100 "$ctl" -c "$sock" job -w "$id" >config.log
grep -F 'test_suites.FreeBSD.allow_network_access = true' config.log

id=$(timeout 15 "$submit" "$sock" --run-test-profile "$jname" missing)
if timeout 100 "$ctl" -c "$sock" job -w "$id" >missing.log 2>&1; then
	fail "an unprovisioned test job passed"
fi
grep -F 'cannot load test profile' missing.log
sed 's/case=smoke_test:smoke/case=smoke_test:hold/' "$profiles/$profile.conf" \
    > "$profiles/hold.conf"
holding=$(timeout 15 "$submit" "$sock" --run-test-profile "$jname" hold)
for i in $(seq 1 100); do
	[ ! -f "$root/tmp/arcana-profile-started" ] || break
	sleep 0.1
done
[ -f "$root/tmp/arcana-profile-started" ] || fail "hold job did not start"
waiting=$(timeout 15 "$submit" "$sock" --run-test-profile "$jname" "$profile")
rm "$mode"
touch "$root/tmp/arcana-profile-release"
timeout 100 "$ctl" -c "$sock" job -w "$holding" >hold.log || { cat hold.log; exit 1; }
if timeout 100 "$ctl" -c "$sock" job -w "$waiting" >waiting.log 2>&1; then
	fail "a queued profile ran after Developer Mode was turned off"
fi
grep -F 'Developer Mode is disabled' waiting.log

if [ -x "$console_test" ]; then
	mkdir "$work/console"
	(
		cd "$work/console"
		ARCANA_PROFILE_TEST_AGENT="$sock" ARCANA_PROFILE_TEST_JAIL="$jname" \
		    "$console_test" developer_mode
	)
	install -m 0600 /dev/null "$mode"
	id=$(timeout 15 "$submit" "$sock" --kyua @host base config)
	timeout 100 "$ctl" -c "$sock" job -w "$id" >host-config.log
	grep -F 'parallelism = 4' host-config.log
fi
