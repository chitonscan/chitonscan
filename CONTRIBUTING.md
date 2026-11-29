# Contributing

ChitonScan is Apache-2.0. Contributions are welcome; by sending one you agree it is licensed the same way.

## Before you send a change

Docker is all you need; there is no Go toolchain to install.

```sh
scripts/check.sh        # Go format, vet, tests and go.mod tidiness; the API document
scripts/check.sh all    # the same, plus the image build
```

CI runs `scripts/check.sh`, so what passes here passes there. The script starts a throwaway Valkey for the queue's tests.
It also starts a real ClamAV that loads one test signature (`internal/engine/testdata`) and no live database, and runs the
engine, pipeline and app tests against it a second time, so the scan path is exercised by the real engine and not only by the
fake. To run those tests yourself, set `CHITOND_TEST_CLAMD` to the engine's address (`tcp://host:3310`) and
`CHITOND_TEST_CLAMD_DIR` to a directory the engine sees at the same path, for scans by path.
`RACE=0 scripts/check.sh` skips the race detector. Use it only where the detector cannot run: it aborts at start with
`ThreadSanitizer: unsupported VMA range`, which happens on arm64 kernels with 16 KB pages, such as the default Raspberry Pi 5
kernel (`getconf PAGESIZE` prints 16384). Nothing a flag can change; a kernel with 4 KB pages, or another machine, works.

The race detector matters: the worker, the queue client and the front door are concurrent, and it is the only check that finds
a data race nobody thought of. It is safe to skip locally, because CI runs the full script on a hosted runner, but a change
to those packages should not be merged without it having passed there.

To run just the Go tests against a Valkey of your own, set `CHITOND_TEST_VALKEY` to its `host:port`; without it the tests that
need one are skipped. Each test empties its own database (0 for the queue, 1 for the worker, 2 for ingress, 3 for the whole
process), so use an instance you do not mind emptying.

## What runs where

`scripts/check.sh` is the single definition of "passing". Contributors run it before pushing, and CI runs it as its only job.
`scripts/check.sh all` adds the image build; run it when you touch the Dockerfile. The deployment has its own checks, in chitonscan-helm.

Some checks need more than a laptop or a hosted runner and are not part of that script. They run locally or in a test cluster,
before a release rather than on every change:

- load tests: `python3 deploy/load/run.py` runs the scenarios that fit one Docker host (a burst of 100 jobs a slot, throughput as
  workers are added, sustained load, mixed sizes, a worker, an ingress and Valkey killed under load, the memory a job costs, and the
  cache's hit rate), about ten minutes. `--record docs/load-baseline.md` writes the baseline for the machine it ran on. KEDA scaling
  is a cluster scenario, below;
- failure injection: `python3 deploy/failure/run.py` builds the image, starts it beside a Valkey and a ClamAV, and kills, stops
  and restarts workers, ingress, Valkey and the engine, checking each row of the failure-handling table it can provoke. It needs
  Docker and python3, takes about five minutes (the lease cannot be shorter than 30 seconds), and `python3 deploy/failure/run.py
  worker_kill` runs one scenario;
- scale on a cluster: with the autoscaling in chitonscan-helm applied and the workers at their minimum, send a burst larger than the
  minimum workers can take at once (for example 400 jobs against 2 workers of 2 slots) with the load script's sender. Pass
  when the workers scale out while jobs wait, every job gets a verdict, the workers scale back in after the demand falls
  (slowly: 15 minutes of lower demand, one worker every 5 minutes), and no job is lost or finished twice in scale-in (a
  worker removed mid-scan hands its job back, which starts again elsewhere). Record the peak worker count, the oldest wait and
  the time to the first scale-out;
- end-to-end runs against a real cluster;
- tests that need a live scanning engine with current signatures.

None of these is allowed to make `scripts/check.sh` depend on an external service: the checks it runs are deterministic, and
any test that would need an outside service uses a fake.

## Releases

Versions are not chosen by hand. On every push to `main`, `.github/workflows/semantic-release.yml` reads the Conventional Commits since the last
tag: a `fix` or `perf` makes a patch release, a `feat` a minor one, and a `BREAKING CHANGE:` footer (or `!` after the type) a major one. Other types
make no release. It tags the commit, publishes the GitHub release with generated notes, and then calls the release workflow for that tag. So the commit
type matters: it is what decides whether a merge ships. Squash-merge with a message that follows the format below.

Images are pinned by digest and carry a bill of materials. The release workflow (`.github/workflows/release.yml`) scans the
built image with Trivy for known vulnerabilities before it pushes (any fixed HIGH or CRITICAL finding stops the release), and
publishes the bill of materials with the image. The scan belongs to the release process, not to the per-change check.

## Rules for every change

1. `scripts/check.sh` passes.
2. New or changed behaviour has a test, named after the requirement it proves (`TestRule4...`, `TestSeal...`).
3. A new setting is documented with its default and its start-up rule.
4. A change to behaviour that metrics, log events or alerts describe updates them.
5. No credentials, host names or addresses of any real environment anywhere in the repository, tests and examples
   included. Use `example.com` and the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
6. Logs never contain an artefact address, a callback address, a token or a secret. Use the logger from `internal/obs`,
   which redacts those attributes as a second line of defence; do not rely on it.

## Alert rules

The alert rules, and their `promtool` tests, are in the chitonscan-helm repository. The metric names they may use are in `api/metrics.txt`, which a test here keeps equal to what the processes export: run it with `UPDATE_METRICS=1` after adding or renaming a metric, and copy the file to chitonscan-helm.

## Commits

Conventional Commits: `type(scope): short description` (72 characters at most, imperative), a blank line, then a body that
explains why. Types: feat, fix, chore, docs, refactor, test, ci, perf, style. Add `BREAKING CHANGE:` in the footer if one applies.

## Layout

The standard Go layout: `cmd/` for the programs, `internal/` for packages, `api/` for the OpenAPI document and the metric names, `deploy/` for the load and failure harnesses.
Tests sit beside the code they test.
