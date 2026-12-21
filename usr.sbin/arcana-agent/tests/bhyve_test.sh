#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
#

programs()
{
	JGD="$(atf_get_srcdir)/../arcana-agent"
	[ -x "$JGD" ] ||
	    JGD=$(atf_config_get arcana-agent /usr/local/sbin/arcana-agent)
	JGC="$(atf_get_srcdir)/../../arcanactl/arcanactl"
	[ -x "$JGC" ] ||
	    JGC=$(atf_config_get arcanactl /usr/local/sbin/arcanactl)
}

start_daemon()
{
	local d="$(pwd)" i

	programs
	SOCK="unix:$d/agent.sock"
	mkdir -p root dev tools pe etc/jail.conf.d
	: > dev/vmmctl
	: > etc/jail.conf
	"$JGD" -F -l "$SOCK" -f "$d/etc/jail.conf" -D "$d/etc/jail.conf.d" \
	    --root "$d/root" -2 "$d/tools" --dev "$d/dev" \
	    --poudriere "$d/fake-poudriere" --poudriere-etc "$d/pe" -1 "$d/history.conf" \
	    --jobs-conf "$d/jobs.conf" --nacm "$d/nacm.cbor" \
	    --bird-watch 0 --ipsec-watch 0 --sslproxy-watch 0 --smtpd-watch 0 \
	    > daemon.out 2>&1 &
	echo "$!" > daemon.pid
	for i in $(seq 1 300); do
		[ -S agent.sock ] && return
		sleep .05
	done
	atf_fail "agent did not start: $(cat daemon.out)"
}

stop_daemon()
{
	local i pid

	[ -f daemon.pid ] || return 0
	pid=$(cat daemon.pid)
	kill "$pid" 2>/dev/null || :
	for i in $(seq 1 300); do
		if ! ps -o state= -p "$pid" 2>/dev/null | grep -qv Z; then
			rm -f daemon.pid agent.sock
			return
		fi
		sleep .05
	done
	atf_fail "agent did not stop"
}

write_image()
{
	local d="$(pwd)" file

	mkdir -p pe/poudriere.d/jails/build build/boot/kernel data contents/EFI/BOOT
	printf 'BASEFS="%s"\nPOUDRIERE_DATA="%s/data"\nNO_ZFS=yes\n' \
	    "$d" "$d" > pe/poudriere.conf
	printf '%s\n' "$d/build" > pe/poudriere.d/jails/build/mnt
	printf 'amd64\n' > pe/poudriere.d/jails/build/arch
	printf '16.0-CURRENT\n' > pe/poudriere.d/jails/build/version
	for file in boot/kernel/kernel boot/loader.efi boot/pmbr boot/gptboot; do
		printf 'fixture\n' > "build/$file"
	done
	cat > fake-poudriere <<'EOS'
#!/bin/sh
set -eu
d=${0%/*}
[ "$#" -eq 13 ] && [ "$3" = image ] && [ "$5" = usb ]
printf 'fixture\n' > "$d/contents/EFI/BOOT/BOOTX64.efi"
/usr/sbin/makefs -t msdos -o fat_type=16,sectors_per_cluster=1 -s 10m "$d/efi" "$d/contents"
/usr/sbin/makefs -B little -o version=2 -s 8m "$d/ufs" "$d/contents"
exec /usr/bin/mkimg -s gpt --capacity 1g -p efi:="$d/efi" \
    -p freebsd-ufs:="$d/ufs" -o "${13}/$9.img"
EOS
	chmod 700 fake-poudriere
	atf_check -o match:done "$JGC" -c "$SOCK" \
	    poudriere image jail=build name=IMAGE size=1
}

write_bhyve()
{
	printf 'test firmware\n' > tools/BHYVE_UEFI.fd
	cat > tools/bhyve <<'EOS'
#!/bin/sh
dir=${0%/tools/bhyve}
printf '%s\n' "$@" > "$dir/bhyve.args"
for name; do :; done
dev="$dir/dev/vmm/$name"
mkdir -p "${dev%/*}"
[ ! -e "$dev" ] || exit 1
: > "$dev"
if [ -e "$dir/leave-device" ]; then
	exit 4
fi
finish()
{
	rm -f "$dev"
	rmdir "${dev%/*}" 2>/dev/null || :
}
trap 'finish; exit 1' TERM
for i in $(seq 1 600); do
	if [ -e "$dir/finish" ]; then
		finish
		exit 0
	fi
	if [ -e "$dir/boot" ]; then
		rm -f "$dir/boot"
		yes x | head -c 131072
		printf '\nFreeBSD/amd64 (fixture) (ttyu0)\n\nlogin: '
	fi
	sleep .1
done
finish
EOS
	chmod 700 tools/bhyve
}

wait_status()
{
	local i

	for i in $(seq 1 200); do
		if "$JGC" -c "$SOCK" bhyve status | grep -Eq "$1"; then
			return
		fi
		sleep .05
	done
	"$JGC" -c "$SOCK" bhyve status >&2
	atf_fail "VM status did not match $1"
}

atf_test_case preview cleanup
preview_head()
{
	atf_set require.user unprivileged
	atf_set descr "VM preview and validation leave local state alone"
}
preview_body()
{
	start_daemon
	atf_check -o match:'would fail: no verified host image' "$JGC" -c "$SOCK" \
	    -n bhyve create name=VM image=IMAGE cpus=1 memory=512
	write_image
	atf_check -o match:'create VM' -o not-match:'would fail' "$JGC" -c "$SOCK" -n \
	    bhyve create name=VM image=IMAGE cpus=1 memory=512
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve create name=../outside image=IMAGE cpus=1 memory=512
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve create name=VM image=IMAGE cpus=5 memory=512
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve create name=VM image=IMAGE cpus=1 memory=512 nic=tap0
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve create name=VM name=OTHER image=IMAGE cpus=1 memory=512
	atf_check test ! -e vms
	atf_check -o match:'"vms":\[\]' "$JGC" -c "$SOCK" bhyve
}
preview_cleanup()
{
	stop_daemon
}

atf_test_case lifecycle cleanup
lifecycle_head()
{
	atf_set require.user unprivileged
	atf_set descr "Offline guests own independent disks, observed launches and serial boot evidence"
}
lifecycle_body()
{
	local image vm name metadata

	start_daemon
	write_image
	write_bhyve
	image=builder-images/host/IMAGE/disk.raw
	vm=vms/VM
	metadata=${image%/*}/metadata.ucl
	cp "$metadata" clean-metadata
	sed 's/^sha256 = .*/sha256 = "0000000000000000000000000000000000000000000000000000000000000000";/' \
	    clean-metadata > "$metadata"
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve create name=VM image=IMAGE cpus=1 memory=512
	atf_check test ! -e "$vm"
	cat clean-metadata > "$metadata"

	atf_check -o match:done "$JGC" -c "$SOCK" \
	    bhyve create name=VM image=IMAGE cpus=1 memory=512
	atf_check cmp "$image" "$vm/disk.raw"
	atf_check test ! "$image" -ef "$vm/disk.raw"
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve create name=VM image=IMAGE cpus=1 memory=512
	wait_status '"state":"stopped".*"booted":false'
	mv dev/vmmctl dev/control-away
	atf_check -o match:'would fail: bhyve vmm control is unavailable' \
	    "$JGC" -c "$SOCK" -n bhyve start name=VM
	mv dev/control-away dev/vmmctl
	mv tools/BHYVE_UEFI.fd tools/firmware-away
	atf_check -o match:'would fail: bhyve and trusted.*firmware are required' \
	    "$JGC" -c "$SOCK" -n bhyve start name=VM
	mv tools/firmware-away tools/BHYVE_UEFI.fd
	: > "$vm/control"
	atf_check -o match:'would fail: bhyve control path is already in use' \
	    "$JGC" -c "$SOCK" -n bhyve start name=VM
	atf_check -s not-exit:0 -o ignore -e ignore "$JGC" -c "$SOCK" \
	    bhyve start name=VM
	atf_check test -f "$vm/control"
	rm "$vm/control"
	ln -s "$(pwd)/$image" "$vm/serial.log"
	atf_check -o match:'would fail: bhyve serial capture is unverified' \
	    "$JGC" -c "$SOCK" -n bhyve start name=VM
	atf_check -s not-exit:0 -o ignore -e ignore "$JGC" -c "$SOCK" \
	    bhyve start name=VM
	atf_check test -L "$vm/serial.log"
	rm "$vm/serial.log"
	atf_check -o match:'start VM' -o not-match:'would fail' \
	    "$JGC" -c "$SOCK" -n bhyve start name=VM
	atf_check test ! -e bhyve.args
	atf_check test ! -e dev/vmm
	atf_check cmp "$image" "$vm/disk.raw"
	wait_status '"state":"stopped".*"booted":false'

	atf_check -o match:done "$JGC" -c "$SOCK" bhyve start name=VM
	wait_status '"state":"running".*"booted":false'
	atf_check -o match:'^3,ahci-hd,.*/vms/VM/disk.raw$' \
	    -o match:'^bootrom,.*/BHYVE_UEFI.fd$' -o match:'^com1,stdio$' \
	    -o not-match:'(^|[, ])(tap|virtio-net|e1000|bridge|passthru)' \
	    cat bhyve.args
	name=$(tail -n 1 bhyve.args)
	atf_check test -f "dev/vmm/$name"
	atf_check -o match:'stop VM' -o not-match:'would fail' \
	    "$JGC" -c "$SOCK" -n bhyve stop name=VM
	atf_check test -f "dev/vmm/$name"
	wait_status '"state":"running".*"booted":false'
	touch boot
	wait_status '"state":"running".*"booted":true'
	[ "$(stat -f %z "$vm/serial.log")" -le 65536 ] ||
	    atf_fail "serial capture was not bounded"
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve remove name=VM

	stop_daemon
	start_daemon
	wait_status '"state":"running".*"booted":true'
	atf_check -o match:done "$JGC" -c "$SOCK" bhyve stop name=VM
	wait_status '"state":"stopped"'
	atf_check test ! -e dev/vmm
	mkdir dev/vmm
	touch "dev/vmm/$name"
	wait_status '"state":"unknown"'
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve stop name=VM
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve remove name=VM
	atf_check test -f "dev/vmm/$name"
	rm "dev/vmm/$name"

	atf_check -o match:'remove VM' -o not-match:'would fail' \
	    "$JGC" -c "$SOCK" -n bhyve remove name=VM
	atf_check test -f "$vm/disk.raw"
	wait_status '"state":"stopped"'
	atf_check -o match:done "$JGC" -c "$SOCK" bhyve remove name=VM
	atf_check test -f "$image"
	atf_check test ! -e "$vm"
	wait_status '"vms":\[\]'

	atf_check -o match:done "$JGC" -c "$SOCK" \
	    bhyve create name=VM image=IMAGE cpus=1 memory=512
	mv "$vm/disk.raw" "$vm/original.raw"
	ln -s "$(pwd)/$image" "$vm/disk.raw"
	wait_status '"state":"unknown"'
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve start name=VM
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve remove name=VM
	atf_check test -L "$vm/disk.raw"
	atf_check test -f "$image"
}
lifecycle_cleanup()
{
	touch finish
	stop_daemon
}

atf_test_case interrupted cleanup
interrupted_head()
{
	atf_set require.user unprivileged
	atf_set descr "An unverified execution that leaves a device refuses further changes"
}
interrupted_body()
{
	local name

	start_daemon
	write_image
	write_bhyve
	touch leave-device
	atf_check -o match:done "$JGC" -c "$SOCK" \
	    bhyve create name=VM image=IMAGE cpus=1 memory=512
	atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
	    bhyve start name=VM
	name=$(tail -n 1 bhyve.args)
	atf_check test -f "dev/vmm/$name"
	wait_status '"state":"unknown"'
	for verb in start stop remove; do
		atf_check -s not-exit:0 -e ignore -o ignore "$JGC" -c "$SOCK" \
		    bhyve "$verb" name=VM
	done
	atf_check test -f "dev/vmm/$name"
}
interrupted_cleanup()
{
	touch finish
	stop_daemon
}

atf_init_test_cases()
{
	atf_add_test_case preview
	atf_add_test_case lifecycle
	atf_add_test_case interrupted
}
