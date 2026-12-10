#!/bin/sh
# Executed as root by the upstream FreeBSD CI image's firstboot service.
set -eu
exec >/dev/cuau0 2>&1
stty -f /dev/cuau0 115200
cd /meta
printf 'failed\n' > result

build()
{
    echo "+ $*"
    "$@" > /tmp/arcana-build.log 2>&1 || {
        tail -80 /tmp/arcana-build.log
        return 1
    }
}

native_checks()
{
    freebsd-version -kru
    test "$(freebsd-version -r)" = 16.0-CURRENT
    test "$(uname -K)" = "$(uname -U)"
    # QEMU user networking supplies a gateway and resolver on 10.0.2.0/24.
    ifconfig vtnet0 inet 10.0.2.15/24 up
    route -n get default >/dev/null 2>&1 || route add default 10.0.2.2
    printf 'nameserver 10.0.2.3\n' > /etc/resolv.conf
    pkg install -y libcbor libyang3 libwebsockets curl
    mkdir -p /var/tmp/arcana
    tar -xf /meta/arcana.tgz -C /var/tmp/arcana
    cd /var/tmp/arcana
    # The test covers the native Agent, CLI, Console and generated schemas.
    # This avoids requiring Emscripten solely to build browser assets.
    build make -j4 WITHOUT_DEBUG_FILES=yes WITHOUT_CONSOLE=yes all
    build make -C libwebpush -j4 WITH_AUTO_OBJ=yes WITHOUT_TESTS=yes all
    build make -C www/arcana-console -j4 WITHOUT_DEBUG_FILES=yes all
    make check-wire check-nacm check-cnodes
    make -C www/arcana-ui check-yang
    test -x obj/www/arcana-console/tests/profile_test
    sh tests/agent-build-account.sh /var/tmp/arcana
    sh tests/console-listeners.sh /var/tmp/arcana
    sh tests/agent-listeners.sh /var/tmp/arcana
    sh tests/test-profiles/smoke-job.sh /var/tmp/arcana
    sh tests/wireguard-base.sh /var/tmp/arcana
    workflow_tests=$(mktemp -d)
    chown nobody "$workflow_tests"
    su -m nobody -c "cd '$workflow_tests' && HOME='$workflow_tests' kyua test \
      -r '$workflow_tests/results.db' \
      -k /var/tmp/arcana/obj/www/arcana-console/tests/Kyuafile \
      console_test:workflows_agent_install"
}

# FreeBSD CI always packs /meta back into the second drive before shutdown.
# Run under a separate error-exiting shell so every failed command is fatal
# even though the firstboot script must return control for that final copy.
if [ "${1:-}" = --check ]; then
    native_checks
    printf 'passed\n' > /meta/result
else
    sh -ex /meta/run.sh --check </dev/null || echo 'Native verification failed.'
fi
