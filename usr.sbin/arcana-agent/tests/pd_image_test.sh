#
# SPDX-License-Identifier: BSD-2-Clause
#
# Poudriere image jobs through arcanactl and the agent's real job queue.
# The fake emits small GPT partitions inside a sparse raw disk.
#

setup()
{
	local d i

	d=$(pwd)
	AGENT="$(atf_get_srcdir)/../arcana-agent"
	CTL="$(atf_get_srcdir)/../../arcanactl/arcanactl"
	[ -x "$AGENT" ] ||
	    AGENT=$(atf_config_get arcana-agent /usr/local/sbin/arcana-agent)
	[ -x "$CTL" ] ||
	    CTL=$(atf_config_get arcanactl /usr/local/sbin/arcanactl)
	SOCK="unix:$d/arcana.sock"
	IMAGES="$d/builder-images/host"
	mkdir -p root dev pe/poudriere.d/jails/build build/boot/kernel \
	    data part/EFI/BOOT etc/jail.conf.d
	touch etc/jail.conf
	printf 'BASEFS="%s"\nPOUDRIERE_DATA="%s/data"\nNO_ZFS=yes\n' \
	    "$d" "$d" > pe/poudriere.conf
	printf '%s\n' "$d/build" > pe/poudriere.d/jails/build/mnt
	printf 'amd64\n' > pe/poudriere.d/jails/build/arch
	printf '16.0-CURRENT\n' > pe/poudriere.d/jails/build/version
	for i in boot/kernel/kernel boot/loader.efi boot/pmbr boot/gptboot; do
		printf 'fixture\n' > "build/$i"
	done
	mv build/boot/loader.efi build/boot/loader_lua.efi
	ln build/boot/loader_lua.efi build/boot/loader.efi
	cp build/boot/loader.efi part/EFI/BOOT/BOOTX64.efi
	cat > fake-poudriere <<'SH'
#!/bin/sh
set -eu
d=${0%/*}
[ "$#" -eq 13 ] && [ "$1" = -e ] && [ "$2" = "$d/pe" ] &&
    [ "$3" = image ] && [ "$4" = -t ] && [ "$5" = usb ] &&
    [ "$6" = -j ] && [ "$7" = build ] && [ "$8" = -n ] &&
    [ "${10}" = -s ] && [ "${11}" = 1033m ] && [ "${12}" = -o ] ||
    exit 125
[ "${mnt-}" = "$d/build" ]
name=$9
out=${13}
printf '%s\n' "$name" >> "$d/ran"
case "$name" in
failure)
	printf 'partial\n' > "$out/$name.img"
	exit 23
	;;
link)
	ln -s "$d/untouched" "$out/$name.img"
	exit 0
	;;
short)
	printf 'short\n' > "$out/$name.img"
	exit 0
	;;
badformat)
	truncate -s 1g "$out/$name.img"
	exit 0
	;;
cancel)
	trap 'touch "$d/caught-term"; exit 1' TERM INT
	printf '%s\n' "$$" > "$d/active.pid"
	while [ ! -f "$d/release" ]; do sleep .1; done
	;;
esac
/usr/sbin/makefs -t msdos -o fat_type=16 -o sectors_per_cluster=1 \
    -s 10m "$d/efi" "$d/part"
/usr/sbin/makefs -B little -o version=2 -s 8m "$d/ufs" "$d/part"
exec /usr/bin/mkimg -s gpt --capacity 1g -p efi:="$d/efi" \
    -p freebsd-ufs:="$d/ufs" -o "$out/$name.img"
SH
	chmod 700 fake-poudriere
	printf 'keep\n' > untouched
	"$AGENT" -F -l "$SOCK" -f "$d/etc/jail.conf" -D "$d/etc/jail.conf.d" \
	    --root "$d/root" --dev "$d/dev" --poudriere "$d/fake-poudriere" \
	    --poudriere-etc "$d/pe" -1 "$d/history.conf" \
	    --jobs-conf "$d/jobs.conf" --nacm "$d/nacm.cbor" \
	    --bird-watch 0 --ipsec-watch 0 --sslproxy-watch 0 \
	    --smtpd-watch 0 > daemon.out 2>&1 &
	echo $! > daemon.pid
	for i in $(seq 1 100); do
		[ -S arcana.sock ] && return
		sleep .05
	done
	atf_fail "agent startup failed: $(cat daemon.out)"
}

stop()
{
	touch release
	[ ! -f daemon.pid ] || kill "$(cat daemon.pid)" 2>/dev/null || :
}

atf_test_case preview cleanup
preview_head()
{
	atf_set descr "Image preflight checks the build jail without writing or running Poudriere"
}
preview_body()
{
	setup
	atf_check -o match:'usb|GPT' "$CTL" -n -c "$SOCK" poudriere image \
	    jail=build name=preview size=1
	atf_check -s exit:1 test -e builder-images
	atf_check -s exit:1 test -e ran
	atf_check -o match:'would fail: no trusted Poudriere inventory entry' \
	    "$CTL" -n -c "$SOCK" poudriere image jail=missing name=preview size=1
	rm build/boot/kernel/kernel
	atf_check -o match:'would fail: .*needs its kernel' \
	    "$CTL" -n -c "$SOCK" poudriere image jail=build name=preview size=1
	atf_check -s exit:1 test -e builder-images
	atf_check -s exit:1 test -e ran
}
preview_cleanup()
{
	stop
}

atf_test_case config_overrides cleanup
config_overrides_head()
{
	atf_set descr "Image preflight follows Poudriere's last configuration assignment"
}
config_overrides_body()
{
	local jailconf

	setup
	jailconf=pe/poudriere.d/build-poudriere.conf
	printf 'USE_TMPFS=no\n' >> pe/poudriere.conf
	printf 'USE_TMPFS=no\n' > pe/poudriere.d/poudriere.conf
	printf 'USE_TMPFS=all\n' > "$jailconf"
	atf_check -o match:'would fail: .*disk-backed' \
	    "$CTL" -n -c "$SOCK" poudriere image jail=build name=preview size=1

	printf 'USE_TMPFS=no\nUSE_TMPFS="wrkdir\timage"\n' > "$jailconf"
	atf_check -o match:'would fail: .*disk-backed' \
	    "$CTL" -n -c "$SOCK" poudriere image jail=build name=preview size=1

	cat > "$jailconf" <<'CONF'
USE_TMPFS=image
USE_TMPFS=yes
POUDRIERE_DATA="${BASEFS}/missing"
POUDRIERE_DATA="${BASEFS}/data"
CONF
	atf_check -o match:'usb|GPT' "$CTL" -n -c "$SOCK" poudriere image \
	    jail=build name=preview size=1
	cat >> "$jailconf" <<'CONF'
POUDRIERE_DATA="${BASEFS}/missing"
CONF
	atf_check -o match:'would fail: .*trusted local data directory' \
	    "$CTL" -n -c "$SOCK" poudriere image jail=build name=preview size=1
	printf 'POUDRIERE_DATA=\n' >> "$jailconf"
	atf_check -o match:'usb|GPT' "$CTL" -n -c "$SOCK" poudriere image \
	    jail=build name=preview size=1
	atf_check -s exit:1 test -e builder-images
	atf_check -s exit:1 test -e ran
}
config_overrides_cleanup()
{
	stop
}

atf_test_case invalid cleanup
invalid_head()
{
	atf_set descr "Image jobs reject unknown, duplicate and unsafe arguments"
}
invalid_body()
{
	local word

	setup
	for word in path=/tmp/input type=rawdisk size=2 jail=build name=other; do
		atf_check -s not-exit:0 -o ignore -e ignore "$CTL" -c "$SOCK" \
		    poudriere image jail=build name=bad size=1 "$word"
	done
	for word in 0 17 +1 1g 1.0 10000000000000000000000; do
		atf_check -s not-exit:0 -o ignore -e ignore "$CTL" -c "$SOCK" \
		    poudriere image jail=build name=bad size="$word"
	done
	atf_check -s not-exit:0 -o ignore -e ignore "$CTL" -c "$SOCK" \
	    poudriere image jail=build name=../bad size=1
	atf_check -s not-exit:0 -o ignore -e ignore "$CTL" -c "$SOCK" -j outer \
	    poudriere image jail=build name=bad size=1
	atf_check -s exit:1 test -e ran
	atf_check -s exit:1 test -e builder-images
}
invalid_cleanup()
{
	stop
}

atf_test_case publish cleanup
publish_head()
{
	atf_set descr "A queued image publishes a private, digested disk and refuses replacement"
}
publish_body()
{
	local disk hash

	setup
	atf_check -o match:'done.*poudriere image.*bootable' "$CTL" -c "$SOCK" \
	    poudriere image jail=build name=bootable size=1
	disk="$IMAGES/bootable/disk.raw"
	atf_check -o inline:'600\n' stat -f %Lp "$disk"
	atf_check -o inline:'700\n' stat -f %Lp "$IMAGES/bootable"
	hash=$(sha256 -q "$disk")
	atf_check -o match:'bootable' -o match:"$hash" -o match:'ready' \
	    -o match:'1073741824' "$CTL" -c "$SOCK" poudriere images
	atf_check -s not-exit:0 -o ignore -e ignore "$CTL" -c "$SOCK" \
	    poudriere image jail=build name=bootable size=1
	atf_check -o inline:'bootable\n' cat ran
	atf_check -o inline:"$hash\n" sha256 -q "$disk"
}
publish_cleanup()
{
	stop
}

atf_test_case rejected_output cleanup
rejected_output_head()
{
	atf_set descr "Failed, linked, undersized, malformed and cancelled outputs remain unpublished"
}
rejected_output_body()
{
	local i id name

	setup
	for name in failure link short badformat; do
		atf_check -s not-exit:0 -o ignore -e ignore "$CTL" -c "$SOCK" \
		    poudriere image jail=build name="$name" size=1
		atf_check -s exit:1 test -e "$IMAGES/$name"
	done
	atf_check -o save:queued "$CTL" -q -c "$SOCK" poudriere image \
	    jail=build name=cancel size=1
	id=$(awk 'NR == 1 {print $1}' queued)
	for i in $(seq 1 100); do
		[ -f active.pid ] && break
		sleep .05
	done
	atf_check -o inline:'cancel\n' grep '^cancel$' ran
	atf_check -o ignore "$CTL" -c "$SOCK" job-cancel "$id"
	atf_check -s not-exit:0 -o ignore -e ignore "$CTL" -c "$SOCK" job -w "$id"
	atf_check test -f caught-term
	atf_check -s not-exit:0 -o ignore -e ignore kill -0 "$(cat active.pid)"
	atf_check -s exit:1 test -e "$IMAGES/cancel"
	atf_check -o inline:'keep\n' cat untouched
	atf_check -o not-match:'ready' "$CTL" -c "$SOCK" poudriere images
	atf_check -o empty find "$IMAGES" -mindepth 1 -maxdepth 1
}
rejected_output_cleanup()
{
	stop
}

atf_test_case host_administrator cleanup
host_administrator_head()
{
	atf_set descr "Image and VM jobs require host admin even when NACM permits submit"
}
host_administrator_body()
{
	local operation option rule

	setup
	atf_check -o ignore "$CTL" -c "$SOCK" set \
	    /ietf-netconf-acm:nacm/groups/group=operator \
	    '{"user-name":["fixture-op"]}'
	for operation in submit dry-run; do
		rule=$(printf '{"module-name":"arcana-jobs","rpc-name":"%s","access-operations":"exec","action":"permit"}' \
		    "$operation")
		atf_check -o ignore "$CTL" -c "$SOCK" set \
		    "/ietf-netconf-acm:nacm/rule-list=operator/rule=fixture-$operation" \
		    "$rule"
	done
	for option in -n -q; do
		atf_check -s exit:1 -e match:'require a host administrator' \
		    "$CTL" -c "$SOCK" -u fixture-op "$option" poudriere image \
		    jail=build name=demo size=1
		atf_check -s exit:1 -e match:'require a host administrator' \
		    "$CTL" -c "$SOCK" -u fixture-op "$option" bhyve create \
		    name=VM image=demo cpus=1 memory=512
	done
	atf_check -o inline:'{"images":[]}\n' "$CTL" -c "$SOCK" \
	    -u fixture-op poudriere images
	atf_check -o inline:'{"vms":[]}\n' "$CTL" -c "$SOCK" \
	    -u fixture-op bhyve status
	atf_check -s exit:1 test -e builder-images
	atf_check -s exit:1 test -e vms
}
host_administrator_cleanup()
{
	stop
}

atf_init_test_cases()
{
	atf_add_test_case host_administrator
	atf_add_test_case preview
	atf_add_test_case config_overrides
	atf_add_test_case invalid
	atf_add_test_case publish
	atf_add_test_case rejected_output
}
