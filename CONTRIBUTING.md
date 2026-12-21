# Contributing

ChitonScan is Apache-2.0. By sending a change you agree it is licensed the same way.

## Before you send a change

```sh
gofmt -l .                     # prints nothing
go vet ./...
go test -race ./...            # unit tests; no services needed
```

The client's types in `cmd/chitonscan` are generated from `api/openapi.yaml`. After changing that file, run
`go generate ./...` and commit the result; CI fails on any difference.

Integration tests need the compose stack (PostgreSQL, Valkey, SeaweedFS, clamd with a test signature, and Dex):

```sh
docker compose -f deploy/compose/compose.yaml up -d --wait --wait-timeout 300
go test -race -tags integration ./...
docker compose -f deploy/compose/compose.yaml down -v
```

The environment variables the integration tests read are listed in `.github/workflows/ci.yml`. A test whose service is
not configured is skipped.

The deployed tests build the service's images, run them as they are deployed (the compose file's `deployed` profile)
and scan with the real `chitonscan`. Each uses a project of its own but the same ports, so stop the stack above first,
and run one at a time (`TestDeployed`, `TestDeployedWebhooks`, `TestDeployedSignIn`, `TestDeployedStorage`):

```sh
go test -tags deployed -timeout 30m -run '^TestDeployed$' -v ./cmd/chitond
```

The signature mirror image is tested against an origin and a certificate authority the test makes, so nothing reaches the
ClamAV CDN. It needs docker, curl and openssl:

```sh
docker build -t chitonscan-mirror -f deploy/mirror/Dockerfile .
deploy/mirror/test.sh chitonscan-mirror
```

The inspector's tool tests need binwalk-pipe and magika-pipe, so they run inside the inspector image, as its pod runs it,
and the tests of its seccomp filter run there too:

```sh
docker build --build-arg VERSION="$(deploy/version.sh)" -t chitonscan-inspector -f deploy/inspector/Dockerfile .
CGO_ENABLED=0 go test -c -tags inspector -o inspect.test ./internal/inspect
CGO_ENABLED=0 go test -c -o inspect-exec.test ./cmd/inspect-exec
docker run --rm --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  -v "$PWD":/src:ro -w /src/internal/inspect --entrypoint /src/inspect.test chitonscan-inspector -test.v
docker run --rm --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  -v "$PWD":/src:ro -w /src/cmd/inspect-exec --entrypoint /src/inspect-exec.test chitonscan-inspector -test.v
```

The RAR command's tests need `unrar`, which is RARLAB's freeware from Debian's non-free section. The shipped inspector
image does not hold it, so they run in a test image built on the inspector's, with the `rar` tag. The second run scans a
program with a RAR appended, through the inspector and a clamd with the test signatures, which the compose stack starts:

```sh
docker build -t chitonscan-inspector:rar -f deploy/inspector/Dockerfile.rar-test .   # on the image built above
docker compose -f deploy/compose/compose.yaml up -d --wait clamd
CGO_ENABLED=0 go test -c -tags inspector,rar -o inspect-rar.test ./internal/inspect
CGO_ENABLED=0 go test -c -tags integration,inspector,rar -o pipeline-rar.test ./internal/pipeline
docker run --rm --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  -v "$PWD":/src:ro -w /src/internal/inspect --entrypoint /src/inspect-rar.test chitonscan-inspector:rar -test.v -test.run RAR
docker run --rm --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  -v "$PWD":/src:ro -v "$PWD/deploy/compose/run":/run/clamav -e CHITOND_TEST_CLAMD=/run/clamav/clamd.sock \
  -w /src/internal/pipeline --entrypoint /src/pipeline-rar.test chitonscan-inspector:rar -test.v -test.run AppendedRAR
docker compose -f deploy/compose/compose.yaml down -v
```

The archives these use are in `internal/inspect/testdata/rar`, with how they were made.

The engine's hash sets are tested against ClamAV's real databases, inside the ClamAV image, which also reports how much
memory the set takes:

```sh
CGO_ENABLED=0 go test -c -tags clamavdb -o pipeline.test ./internal/pipeline
docker run --rm --user clamav --tmpfs /tmp:size=1g,mode=1777 -v "$PWD":/src:ro --entrypoint /src/pipeline.test \
  clamav/clamav-debian:1.5 -test.v -test.run ImageDatabases
```

CI runs all of this on amd64 and arm64, plus `golangci-lint`.

**The race detector on a Raspberry Pi 5.** `-race` aborts at start (`ThreadSanitizer: unsupported VMA range`) on arm64
kernels with 16 KB pages, which is the Pi 5's default (`getconf PAGESIZE` prints 16384). Drop `-race` there; CI runs
with it on hosted runners, and a change to concurrent code must pass it there before it is merged.

## The dashboard

The dashboard is in `internal/web/ui`: Svelte 5, Vite and TypeScript, with no component library. A Go build needs no Node,
because only a placeholder is embedded until the application is built. Node 24 is needed to work on it:

```sh
cd internal/web/ui
npm ci
npm run types   # regenerate src/api from the two OpenAPI files; commit the result
npm run check   # types
npm test        # component tests (Vitest)
npm run build   # into dist, which the Go build embeds
```

The end-to-end tests (Playwright) run through a Go test that starts the web role over the compose stack's PostgreSQL and
Valkey, with seeded users and scans. Build the application first, install the browser once, then:

```sh
npx playwright install chromium
CHITOND_TEST_POSTGRES=127.0.0.1:5432 CHITOND_TEST_VALKEY=127.0.0.1:6379 \
  go test -tags 'integration uie2e' -run UIEndToEnd -v -count=1 ./internal/web
```

The page's policy allows only the application's own files, so there is no inline script or style: a component that
sets a style attribute fails the end-to-end run.

## Rules the build checks

- **Dependencies.** `architecture_test.go` checks the design's dependency rule, and that each library is imported only
  by the module that owns it, so any part can be replaced in one place.
- **Standard library first.** Use Go's standard library where it does the job simply; add a library only where it does
  not, only if it is maintained, and say why in the pull request.
- **Contracts.** Responses are checked against `api/` and `schemas/`; a change to either is a change to the design.
