#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
set -eu

src=$(realpath "${1:?Arcana source tree required}")
console="$src/obj/www/arcana-console/arcana-console"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for address in '0.0.0.0:8443' '[::]:8443'; do
	printf 'server { listen = ["%s"]; };\n' "$address" > "$work/web.conf"
	status=0
	timeout 5 "$console" -n -c "$work/web.conf" > "$work/log" 2>&1 ||
	    status=$?
	if [ "$status" -ne 78 ] ||
	    ! grep -Fq 'TLS is required for non-loopback HTTP' "$work/log"; then
		cat "$work/log" >&2
		echo "Expected the Console to refuse cleartext on $address" >&2
		exit 1
	fi
done
echo "Console rejects cleartext on IPv4 and IPv6 wildcard listeners."
