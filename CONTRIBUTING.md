# Contributing

ChitonScan is Apache-2.0. By sending a change you agree it is licensed the same way.

## Before you send a change

```sh
gofmt -l .                     # prints nothing
go vet ./...
go test -race ./...            # unit tests; no services needed
```

Integration tests need the compose stack (PostgreSQL, Valkey, SeaweedFS, clamd with a test signature, and Dex):

```sh
docker compose -f deploy/compose/compose.yaml up -d --wait --wait-timeout 300
go test -race -tags integration ./...
docker compose -f deploy/compose/compose.yaml down -v
```

The environment variables the integration tests read are listed in `.github/workflows/ci.yml`. A test whose service is
not configured is skipped.

CI runs all of this on amd64 and arm64, plus `golangci-lint`.

**The race detector on a Raspberry Pi 5.** `-race` aborts at start (`ThreadSanitizer: unsupported VMA range`) on arm64
kernels with 16 KB pages, which is the Pi 5's default (`getconf PAGESIZE` prints 16384). Drop `-race` there; CI runs
with it on hosted runners, and a change to concurrent code must pass it there before it is merged.

## Rules the build checks

- **Dependencies.** `architecture_test.go` checks the design's dependency rule, and that each library is imported only
  by the module that owns it, so any part can be replaced in one place.
- **Standard library first.** Use Go's standard library where it does the job simply; add a library only where it does
  not, only if it is maintained, and say why in the pull request.
- **Contracts.** Responses are checked against `api/` and `schemas/`; a change to either is a change to the design.
