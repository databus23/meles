#!/bin/bash
# Starts a clamd in Docker for the reload tests of meles clamd-proxy
# (internal/clamdproxy/reload_integration_test.go): its database directory
# is <dir>/db on this machine and writable by the tests, the database holds
# only test signatures (no ClamAV signatures, no EICAR). SelfCheck is set as
# in the chart (3600 s), so clamd does not notice changed files by itself
# during a test.
#
#   CLAMAV_IMAGE=... hack/ci/reload-clamd.sh <dir> [port]
#   MELES_TEST_CLAMD_RELOAD=tcp://127.0.0.1:<port> MELES_TEST_CLAMD_RELOAD_DB=<dir>/db \
#     go test -tags integration -run Reload ./internal/clamdproxy/
#   docker rm -f meles-reload-clamd
set -euo pipefail
dir=${1:?usage: reload-clamd.sh <dir> [port]}
port=${2:-3312}
: "${CLAMAV_IMAGE:?}"
name=meles-reload-clamd

mkdir -p "$dir/db"
# A daily database of our own, so that VERSION looks as in production
# ("ClamAV 1.4.7/<daily version>/<date>"). Unsigned, hence .cud: clamd
# checks the signature of .cvd files. The tests replace it.
seed=$(mktemp -d)
printf 'Meles.Test.Daily1:0:*:%s\n' "$(printf MELES-DAILY-1 | od -An -tx1 | tr -d ' \n')" > "$seed/daily.ndb"
hdr="ClamAV-VDB:01 Jan 2026 00-00 +0000:1:1:90:X:X:meles-test:1767225600"
{ echo "$hdr"; echo "daily.ndb:$(stat -c %s "$seed/daily.ndb"):$(sha256sum "$seed/daily.ndb" | cut -c1-64)"; } > "$seed/daily.info"
{ printf '%-512s' "$hdr"; tar -C "$seed" -cf - daily.info daily.ndb; } > "$dir/db/daily.cud"
rm -r "$seed"
cat > "$dir/clamd.conf" <<EOF
DatabaseDirectory /clamd/db
TCPSocket 3310
TCPAddr 0.0.0.0
Foreground yes
SelfCheck 3600
ConcurrentDatabaseReload yes
TemporaryDirectory /tmp
EOF

docker rm -f "$name" >/dev/null 2>&1 || true
# As the calling user, so that clamd reads what the tests write and the
# tests can replace what clamd reads.
docker run -d --name "$name" --user "$(id -u):$(id -g)" -p "127.0.0.1:$port:3310" \
  -v "$dir:/clamd" --entrypoint clamd "$CLAMAV_IMAGE" --config-file=/clamd/clamd.conf >/dev/null
for i in $(seq 60); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port" && printf 'zPING\0' >&3 && head -c4 <&3 | grep -q PONG) 2>/dev/null; then
    echo "reload clamd ready after ${i}s"
    exit 0
  fi
  sleep 1
done
docker logs "$name"
exit 1
