#!/bin/sh
# Runs the mirror image as the pod does (an unprivileged user, a read-only root, no capabilities) against an origin and
# a certificate authority of the test's own. Nothing reaches the ClamAV CDN.
#   deploy/mirror/test.sh IMAGE
# Needs docker, curl, openssl and cmp.
set -eu
image=${1:?usage: test.sh IMAGE}
work=$(mktemp -d)
net=mirror-test-$$
restrict="--user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp"
cleanup() {
	docker rm -f "$net-origin" "$net-update" "$net-serve" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT
fail() {
	echo "FAIL: $*" >&2
	docker logs "$net-update" >&2 2>&1 || true
	docker logs "$net-serve" >&2 2>&1 || true
	exit 1
}

mkdir -p "$work/origin" "$work/data/db" "$work/data/log" "$work/tls"
# A file in the databases' directory that is not a database.
echo "not a database" >"$work/data/db/other.txt"
# A database the origin has: cvdupdate reads the header of a .cvd for its version.
head -c 512 /dev/zero | tr '\0' 'x' >"$work/origin/test.cvd"
printf 'ClamAV-VDB:20 Dec 2026 10-00 +0000:1:0:0:0:0:0:0:builder' | dd of="$work/origin/test.cvd" conv=notrunc 2>/dev/null
cat >"$work/data/config.json" <<'J'
{"nameserver": "", "max retry": 3, "log directory": "/data/log", "rotate logs": true, "# logs to keep": 30,
 "db directory": "/data/db", "rotate cdiffs": true, "# cdiffs to keep": 30, "state file": "/data/state.json"}
J
cat >"$work/data/state.json" <<J
{"dbs": {"test.cvd": {"url": "http://$net-origin:8000/test.cvd", "retry after": 0, "last modified": 0, "last checked": 0,
 "DNS field": 0, "local version": 0, "CDIFFs": []}}, "uuid": "00000000-0000-0000-0000-000000000000"}
J

# A certificate authority and a server certificate for mirror.test.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test-ca -keyout "$work/ca.key" -out "$work/tls/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=mirror.test -keyout "$work/tls/tls.key" -out "$work/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:mirror.test\n' >"$work/san"
openssl x509 -req -in "$work/server.csr" -CA "$work/tls/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 1 \
	-extfile "$work/san" -out "$work/tls/tls.crt" 2>/dev/null
chmod -R a+rX "$work/origin" "$work/tls"
chmod -R a+rwX "$work/data"

docker network create "$net" >/dev/null
# shellcheck disable=SC2086
docker run -d --name "$net-origin" --network "$net" $restrict -v "$work/origin":/origin:ro -w /origin \
	--entrypoint python3 "$image" -m http.server 8000 >/dev/null

# mirror-update fetches the database into the volume, and keeps going after it.
# shellcheck disable=SC2086
docker run -d --name "$net-update" --network "$net" $restrict -e MIRROR_INTERVAL=2 -v "$work/data":/data \
	--entrypoint mirror-update "$image" >/dev/null
for _ in $(seq 1 60); do
	cmp -s "$work/origin/test.cvd" "$work/data/db/test.cvd" && break
	sleep 1
done
cmp "$work/origin/test.cvd" "$work/data/db/test.cvd" || fail "mirror-update did not fetch the database"
echo "ok: mirror-update fetched the database"
sleep 6
[ "$(docker inspect -f '{{.State.Running}}' "$net-update")" = true ] || fail "mirror-update ended"
[ "$(docker logs "$net-update" 2>&1 | grep -c 'is up-to-date')" -ge 1 ] || fail "mirror-update did not update again"
echo "ok: mirror-update keeps going"
# An origin that is gone is a failed update, which the container waits out.
docker stop "$net-origin" >/dev/null
sleep 6
[ "$(docker inspect -f '{{.State.Running}}' "$net-update")" = true ] || fail "mirror-update ended when the origin was gone"
echo "ok: mirror-update waits out a failed update"
code=0
# shellcheck disable=SC2086
timeout 30 docker run --rm $restrict -e MIRROR_INTERVAL=soon -v "$work/data":/data --entrypoint mirror-update "$image" \
	>/dev/null 2>&1 || code=$?
[ "$code" = 2 ] || fail "mirror-update did not refuse an interval that is not a number (exit $code)"
echo "ok: mirror-update refuses a bad interval"

# mirror-serve answers over TLS, from the volume, read-only.
# shellcheck disable=SC2086
docker run -d --name "$net-serve" --network "$net" $restrict -p 127.0.0.1:18443:8443 -v "$work/data":/data:ro \
	-v "$work/tls":/tls:ro --entrypoint mirror-serve "$image" >/dev/null
curl_mirror() { curl -sS --max-time 10 --cacert "$work/tls/ca.crt" --resolve mirror.test:18443:127.0.0.1 "$@"; }
for _ in $(seq 1 30); do
	curl_mirror -o /dev/null https://mirror.test:18443/test.cvd 2>/dev/null && break
	sleep 1
done
curl_mirror -o "$work/got.cvd" https://mirror.test:18443/test.cvd || fail "mirror-serve does not answer"
cmp "$work/origin/test.cvd" "$work/got.cvd" || fail "mirror-serve answered with other bytes"
echo "ok: mirror-serve answers the database, byte for byte"
status() { curl_mirror -o /dev/null -w '%{http_code}' "$@" || true; }
[ "$(status -I https://mirror.test:18443/test.cvd)" = 200 ] || fail "HEAD is not answered"
[ "$(status -X PUT -d x https://mirror.test:18443/test.cvd)" = 405 ] || fail "PUT is not refused with 405"
[ "$(status https://mirror.test:18443/nothing.cvd)" = 404 ] || fail "a missing database is not 404"
[ "$(status https://mirror.test:18443/)" = 404 ] || fail "the listing is not refused with 404"
[ "$(status https://mirror.test:18443/other.txt)" = 404 ] || fail "a file that is not a database is not 404"
code=$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:18443/test.cvd 2>/dev/null || true)
[ "$code" != 200 ] || fail "plain HTTP is answered"
echo "ok: mirror-serve refuses what it should"
