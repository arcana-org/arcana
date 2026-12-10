#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
set -eu

src=$(realpath "${1:?Arcana source tree required}")
console="$src/obj/www/arcana-console/arcana-console"
work=$(mktemp -d)
pid=
cleanup()
{
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT

for address in '0.0.0.0:8443' '[::]:8443' +    '127.0.0.1:8443' '[::1]:8443' ''; do
	{
		printf 'server { allow_remote_http = true;\n'
		[ -z "$address" ] || printf 'listen = ["%s"];\n' "$address"
		printf '};\n'
	} > "$work/web.conf"
	status=0
	timeout 5 "$console" -n -c "$work/web.conf" > "$work/log" 2>&1 ||
	    status=$?
	if [ "$status" -ne 78 ] ||
	    ! grep -Fq 'TLS is required for all TCP listeners' "$work/log"; then
		cat "$work/log" >&2
		echo "Expected the Console to refuse cleartext on $address" >&2
		exit 1
	fi
done

mkdir -m 700 "$work/data"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$work/key.pem" -out "$work/cert.pem" -days 1 \
    -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 \
    > /dev/null 2>&1
cat > "$work/web.conf" <<EOF
server {
    listen = ["127.0.0.1:8443"];
    certfile = "$work/cert.pem";
    certkey = "$work/key.pem";
    user = "";
};
datadir = "$work/data";
rp_id = "localhost";
origin = "https://localhost:8443";
EOF
"$console" -n -c "$work/web.conf" > "$work/log" 2>&1 &
pid=$!
i=0
until SSL_CA_CERT_FILE="$work/cert.pem" timeout 3 fetch -q -o \
    "$work/health.json" https://127.0.0.1:8443/api/health &&
    grep -Eq '"ok"[[:space:]]*:[[:space:]]*true' "$work/health.json"; do
	i=$((i + 1))
	if [ "$i" -ge 20 ] || ! kill -0 "$pid" 2>/dev/null; then
		cat "$work/log" >&2
		exit 1
	fi
	sleep 0.1
done
if timeout 3 fetch -q -o /dev/null http://127.0.0.1:8443/api/health; then
	echo "Expected HTTPS listener to refuse HTTP" >&2
	exit 1
fi
echo "Console requires TLS on loopback, wildcard and default TCP listeners."
