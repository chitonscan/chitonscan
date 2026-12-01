#!/bin/sh
# The project's checks, in one place. Run it before you push; CI runs the same script,
# so there is one definition of "passes".
#
#   scripts/check.sh        Go (format, vet, tests, tidy), the API document
#   scripts/check.sh all    the above, plus the image build
#
# Starts a throwaway Valkey, a real ClamAV (with one test signature) and a Garage object store for the integration tests.
# BIG=1 adds the size tests (a 2.2 GiB file, a 3 GiB tarball): minutes, and several gigabytes of scratch space.
# Needs Docker. RACE=0 skips the race detector, which some kernels cannot run.
set -eu
cd "$(dirname "$0")/.."
mode="${1:-core}"

goimage="golang:$(awk '/^go /{split($2,v,"."); print v[1] "." v[2]}' go.mod)"
valkey=valkey/valkey:7.2-alpine
engineimage=clamav/clamav-debian:stable
garageimage=dxflrs/garage:v2.6.0
name="chitonscan-check-$$"
gdir="$(mktemp -d)"
trap 'docker rm -f "$name" "$name-clamd" "$name-garage" >/dev/null 2>&1 || true; docker volume rm -f "$name-scan" >/dev/null 2>&1 || true; rm -rf "$gdir"' EXIT INT TERM

echo "== Go: format, vet, tests, tidy"
# The queue's tests need a throwaway Valkey; every test empties its own database.
docker run -d --rm --name "$name" "$valkey" >/dev/null
tries=0
until docker exec "$name" valkey-cli ping >/dev/null 2>&1; do
	tries=$((tries + 1))
	[ "$tries" -lt 30 ] || { echo "Valkey did not start" >&2; exit 1; }
	sleep 1
done
# The engine shares the Valkey container's network, so both answer on 127.0.0.1, and a volume
# with the test container, which is where a scan by path finds its files. It loads only the
# signature in internal/engine/testdata/db: no live database, no updates.
docker volume create "$name-scan" >/dev/null
docker run -d --rm --name "$name-clamd" --network "container:$name" \
	-v "$PWD/internal/engine/testdata/clamd.conf:/conf/clamd.conf:ro" \
	-v "$PWD/internal/engine/testdata/db:/db:ro" -v "$name-scan:/scan" \
	"$engineimage" clamd --foreground -c /conf/clamd.conf >/dev/null
tries=0
until docker exec "$name-clamd" clamdscan --config-file=/conf/clamd.conf --ping 1:1 >/dev/null 2>&1; do
	tries=$((tries + 1))
	[ "$tries" -lt 60 ] || { echo "the scan engine did not start" >&2; docker logs "$name-clamd" >&2; exit 1; }
	sleep 1
done
# An S3-compatible store (Garage, which the deployment uses) for the spool's own tests, in the same network.
hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
cat >"$gdir/garage.toml" <<EOF
metadata_dir = "/var/lib/garage/meta"
data_dir = "/var/lib/garage/data"
db_engine = "lmdb"
replication_factor = 1
rpc_bind_addr = "[::]:3901"
rpc_secret = "$(hex 32)"
[s3_api]
s3_region = "garage"
api_bind_addr = "[::]:3900"
[admin]
api_bind_addr = "[::]:3903"
admin_token = "$(hex 16)"
EOF
docker run -d --rm --name "$name-garage" --network "container:$name" -v "$gdir/garage.toml:/etc/garage.toml:ro" \
	"$garageimage" /garage -c /etc/garage.toml server --single-node >/dev/null
s3key="GK$(hex 12)"; s3secret="$(hex 32)"
tries=0
until docker exec "$name-garage" /garage -c /etc/garage.toml key import --yes -n check "$s3key" "$s3secret" >/dev/null 2>&1; do
	tries=$((tries + 1))
	[ "$tries" -lt 30 ] || { echo "the object store did not start" >&2; docker logs "$name-garage" >&2; exit 1; }
	sleep 1
done
docker exec "$name-garage" /garage -c /etc/garage.toml key allow --create-bucket check >/dev/null
race=-race
[ "${RACE:-1}" = 0 ] && race=
docker run --rm --network "container:$name" -v "$PWD:/src" -w /src -v "$name-scan:/scan" \
	-v chitonscan-gomod:/go/pkg/mod -v chitonscan-gocache:/root/.cache/go-build \
	-e GOFLAGS=-buildvcs=false -e CHITOND_TEST_VALKEY=127.0.0.1:6379 -e RACEFLAG="$race" -e BIG="${BIG:-}" \
	-e CHITOND_TEST_S3=127.0.0.1:3900 -e CHITOND_TEST_S3_KEY="$s3key" -e CHITOND_TEST_S3_SECRET="$s3secret" \
	"$goimage" sh -c '
		unformatted="$(gofmt -l .)"
		if [ -n "$unformatted" ]; then echo "gofmt needed on:"; echo "$unformatted"; exit 1; fi
		go vet ./... && go test -count=1 $RACEFLAG ./... &&
		echo "-- again against the real scan engine" &&
		CHITOND_TEST_CLAMD=tcp://127.0.0.1:3310 CHITOND_TEST_CLAMD_DIR=/scan \
			go test -count=1 $RACEFLAG ./internal/engine ./internal/pipeline ./internal/app &&
		echo "-- what the real scan engine does with a bomb sent to it whole" &&
		CHITOND_TEST_CLAMD=tcp://127.0.0.1:3310 CHITOND_TEST_CLAMD_DIR=/scan CHITOND_TEST_BOMB_ENGINE=1 \
			go test -count=1 -v -timeout 20m -run TestBombWholeToTheEngine ./internal/pipeline >/tmp/bomb.out 2>&1
		bomb=$?
		grep -E "^(=== RUN|--- |    bomb_test|ok|FAIL)" /tmp/bomb.out
		[ "$bomb" = 0 ] &&
		if [ -n "$BIG" ]; then
			echo "-- the size tests: a 2.2 GiB file and a 3 GiB tarball, against the real engine (minutes)" &&
			CHITOND_TEST_BIG=1 CHITOND_TEST_CLAMD=tcp://127.0.0.1:3310 CHITOND_TEST_CLAMD_DIR=/scan \
				go test -count=1 -timeout 3h -v -run "TestBig" ./internal/pipeline || exit 1
		fi &&
		for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
			GOOS="${t%/*}" GOARCH="${t#*/}" go build -o /dev/null ./cmd/chitonscan || { echo "chitonscan does not build for $t"; exit 1; }
		done &&
		go mod tidy -diff'
docker rm -f "$name-clamd" "$name-garage" "$name" >/dev/null 2>&1 || true

echo "== API document: valid OpenAPI (api/openapi.yaml)"
docker run --rm -v "$PWD/api:/api:ro" ghcr.io/astral-sh/uv:python3.13-bookworm-slim uvx openapi-spec-validator /api/openapi.yaml

if [ "$mode" = all ]; then
	echo "== Image builds"
	docker build -q -t chitond:check . >/dev/null
fi
echo "All checks passed."
