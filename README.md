# ChitonScan

Scalable, webhook-driven malware scanning for Kubernetes, built on ClamAV.

* `chitond` (this repo): the server. It receives signed scan jobs, downloads the
  artifact, scans it with clamd (including inside archives, and files larger than
  libclamav's 2 GiB per-file limit, via overlapping chunks) and calls back with a
  verdict. It exposes Prometheus metrics, structured JSON logs and health endpoints.
* `chitonscan` (this repo, `cmd/chitonscan`): the scanner CLI. `chitonctl` (admin CLI) is planned.

The webhook protocol is compatible with [Entrepot](https://github.com/entrepotproj/entrepot)'s
`webhook` scanner type, but nothing here depends on Entrepot: any service that can
send a signed job and accept a callback can use it.

## Status

Release 1 of the design is built: a queue in Valkey, an ingress role, a worker role,
alert rules and manifests. Working: authenticated webhook jobs with
per-consumer secrets, shares and lanes; sealed credentials; leases, redelivery and
burial of poison jobs; whole-file scanning through clamd and overlapping-chunk scanning of
files over libclamav's 2 GiB limit; limit-exceeded classification; callbacks with retries;
metrics, structured logs, health endpoints and Prometheus alerts; and a
verdict cache, in its own Valkey, that skips the scan of content a consumer has already sent.

Lanes with weighted polling (each consumer can have its own lane) and heavy slots (a few big scans
cannot take every slot of a worker) are built.

Autoscaling is part of the reference deployment ([chitonscan-helm](https://github.com/chitonscan/chitonscan-helm)): a KEDA ScaledObject
scales the workers on the backlog and an HPA scales ingress. KEDA is required, and nothing else: the scaler reads the queue's
demand from ingress's own `/status`, so no Prometheus is needed to scale. The Deployments must not set `replicas` once autoscaled, or a GitOps tool
will fight the autoscaler. What to do when an alert fires is in [docs/runbooks.md](docs/runbooks.md).

An archive over the engine's largest file is not given to the engine and not scanned by the worker that took it. That worker reads its first
bytes and, when it is a tar, gzip, zstd, xz, bzip2, zip, 7z or OCI layout (or a RAR, when `CHITOND_RAR_COMMAND` is set) and an **unpacker** is alive, hands it over and lets go of its slot without downloading the rest. An
unpacker is a role of `chitond` (`CHITOND_ROLE=unpacker`) in its own Deployment, with no engine and no scratch disk: it fetches the archive afresh, opens
it (nested to a depth limit), writes its entries to the **spool** as items (a plain tar of entries, or a chunk of an entry too large to be one), and queues
a bundle job for each. Any worker takes a bundle job and streams the item from the spool into its engine, with nothing written to its own disk, checking the
item's SHA-256 as it goes: bytes that are not what the unpacker queued fail the bundle, and nothing found in them is reported. The unpacker waits for every
bundle, builds the verdict, calls back, and deletes the archive's items. A detection names the path inside the archive. An unpacker walks as many archives at
once as the pod has processors (so its pod needs a CPU limit), and a pool of unpackers is scaled on `queue.unpackDemand` of ingress's `/status`, separately from the workers.
Where there is no spool (`CHITOND_SPOOL` empty), or no unpacker is alive, a worker scans an archive's entries itself, one after another, as a direct scan always does.

The spool is a store that every worker and unpacker can reach, and the design names no product: it needs to write an item of unknown size that no reader sees until it is
complete, read one whole or by range, delete, list by prefix, find and discard writes begun and never completed, and expire by age, with read-only credentials for
workers and write access, in the service's own area, for unpackers. The first implementation is on an S3-compatible API
(`CHITOND_SPOOL=s3://host:port/bucket/prefix`). The space it takes is accounted in Valkey by the byte, for the service as a whole, up to `CHITOND_SPOOL_LIMIT`: an archive
reserves a minimum of 2 x L + 1 MiB (L is the largest item an unpacker writes) and, for an archive that has to be staged in the spool, its size as well, and an archive
the ledger cannot cover yet is put back before anything is downloaded. Each unpacker also runs a janitor that removes what a lost unpacker left behind.

Every job also reserves the scratch space it will use on its worker's disk, by the byte, at the response headers, before it downloads
anything, in the worker's *scratch ledger* (the smaller of `CHITOND_SCRATCH_LIMIT` and the volume, less 64 MiB). A job the ledger cannot cover yet is put back
(`chitond_scratch_deferrals_total`, not a failure); one that could never fit fails with `no scratch space`. A tar, a gzip, a zstd, an xz, a bzip2 and an OCI layout above the
largest file are never staged by a worker that scans them itself: they are walked as they stream in, and a zip or a 7z is read by range requests when the server says `Accept-Ranges: bytes` and staged when it does not. A RAR is copied to the scratch directory for the operator's command.
An artefact whose size is not stated is staged as it arrives, up to the largest file: if it ends within it, it is an ordinary artefact and is scanned whole, as fast as one that
stated its size; if it runs past, it is handed over (or, with no unpacker, a tar or a compressed stream is walked from the staged part and the rest of the stream, and anything else is staged on).
Below `CHITOND_SCRATCH_FLOOR` of real free space a worker is
*scratch-low*: it takes no new lane job and answers a direct scan with 503, and when every worker is, for 30 seconds, ingress answers `busy`.

A password-protected archive cannot be inspected, so it is rejected. With `CHITOND_WAIVERS=true`, a privileged approver can accept one
archive on record, for one consumer, for a limited time, in the **approval console**: a role of `chitond` of its own
(`CHITOND_ROLE=console`) with a web interface. People sign in through your OpenID Connect provider (authorisation code with PKCE); a person is
an approver if the claim `CHITOND_APPROVER_CLAIM` holds `CHITOND_APPROVER_VALUE`, and the name on the record is taken from the token. An
approver reviews a rejected archive, accepts a fixed risk statement and gives a reference, a reason and a number of days. The exception is the
Valkey key `chitonw:{consumer}:{sha256}`, outside the `chiton:` prefix, so that no account that works the queue can write one: the
workers' account gets read-only access to `chitonw:*` and read and write access to `chitonr:*` (the notes of rejected archives), and the
console has an account of its own (`queue.WaiverACLRules`, `queue.ConsoleACLRules`). An excepted archive is scanned as far as it can be: the encrypted
entries are skipped and an infection beside them is still found; the result is `clean` with one `ChitonScan.EncryptedArchiveAccepted`
finding that names the exception.

**Direct scans.** A worker with `CHITOND_API_TOKENS_FILE` also takes files straight from a person or a pipeline
(`POST /v1/scan` with the bytes as the body, synchronous for a small file and `async=1` for a large one, with a result to poll at
`/v1/results/{id}`). A token is held by its SHA-256, has a number of scans it may run at once, and the worker has `CHITOND_API_SLOTS` slots for direct
scans so webhook work is never starved. `chitonscan` is the command-line client, modelled on `clamscan`: `chitonscan -r dir`,
`chitonscan -` for standard input, exit 0 for nothing found, 1 for an infected, rejected (password-protected) file, 2 for an error;
the server and the token come from `--server`/`CHITONSCAN_SERVER` and `--token-file`/`CHITONSCAN_TOKEN_FILE` (never the command line).
It is built for Linux, macOS and Windows on amd64 and arm64 (`go build ./cmd/chitonscan`).

Not yet built: `chitonctl`.

With `CHITOND_ROLE` unset, `chitond` still runs the original single-process prototype
(`CHITOND_WEBHOOK_SECRET`). That mode is deprecated and will be removed.

## Develop

No Go toolchain is needed on the host; Docker is enough. See [CONTRIBUTING.md](CONTRIBUTING.md)
for the tests (the queue's need a throwaway Valkey), and the alert-rule tests.

```sh
docker run --rm -v "$PWD:/src" -w /src -e GOFLAGS=-buildvcs=false golang:1.26 \
  sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./...'
docker build -t chitond:dev .
```

`docker build --build-arg BASE_REGISTRY=registry.example.com/dockerhub/ ...` pulls the
base images through a mirror.

## Deploy

This repository holds the application and publishes its images. The deployment is in its own repository,
[chitonscan-helm](https://github.com/chitonscan/chitonscan-helm). What a deployment needs from the application:

* **Cluster.** Kubernetes 1.29 or later: the worker's scan engine is a native sidecar, so that it outlives the worker while a removed
  pod drains. A worker pod runs the refresher, clamd and `chitond` side by side; ingress runs `chitond` alone.
* **Secrets**, which are in no manifest:

| Secret | Keys | Holds |
|---|---|---|
| `chitond-consumers` | `consumers.json` | `[{"name":"...","secret":"...","lane":"..."}]`: one entry per sender, each secret at least 32 characters and all different |
| `chitond-seal` | `keys` | Lines of `<version>:<base64 of 32 random bytes>`; the highest version seals, every version opens |
| `chitonscan-valkey-auth` | `password`, `users.acl` | The queue account's password, and Valkey's ACL file: the default account off, and `chitonscan` with `~chiton:*` and the commands in `queue.ACLRules` |
| `chitonscan-valkey-cache-auth` | `password`, `users.acl` | The verdict cache account (`chitonscan-cache`): its password, and an ACL file with the default account off and `chitonscan-cache` with `~chiton:v:*` and the commands in `cache.ACLRules`. Leave it out, with the cache, to run without one |

* **Ports, probes, settings.** `8080` (the webhook on ingress; health, status and metrics on both), `/healthz` and `/readyz`; the settings below. A worker's
  pod needs a termination grace period longer than `CHITOND_SHUTDOWN_GRACE`, an unpacker's longer than `CHITOND_UNPACK_GRACE`, by at least 10 seconds, and a worker's work
  volume at least `CHITOND_MAX_TOTAL_BYTES` (jobs share what the volume holds by reservation, so more volume stages more at once). Set `CHITOND_SCRATCH_LIMIT` to the volume's
  size limit in the deployment: an `emptyDir` reports the node's disk as its size. An unpacker needs no volume, a CPU limit (its walks at once are its processors), and memory of
  at least, for each of them, a chunk (`CHITOND_STREAM_CHUNK` + `CHITOND_CHUNK_OVERLAP`) plus the spool's write buffers (one part per write open at once) plus 128 MiB.
* **The spool**, when unpacking is on: a bucket (or the store's equivalent) and two credentials, a read-only one for the workers and one for the unpackers that may also write and
  delete in the service's area, each in a file (`CHITOND_SPOOL_CREDENTIALS_FILE`: JSON with `accessKey` and `secretKey`); and a lifecycle rule that expires what nothing removed, after a few days.

Label the namespaces whose senders may call ingress `chitonscan-consumer: "true"`, then register a
`webhook` scanner in your consumer pointing at `http://chitond-ingress.chitonscan.svc:8080/v1/webhook`

## Configuration

Settings are environment variables, checked when the process starts: a process that breaks a rule
exits with status 1 and a log line (`config.invalid`) naming it. Secrets are never environment
variables; each is a file, and the setting is its path. Sizes take `K`, `M`, `G` (binary), durations
Go's form (`30s`, `2h`).

Every setting, with its default and meaning, is in [docs/settings.md](docs/settings.md); the common ones are below.

| Variable | Default | Meaning |
|---|---|---|
| `CHITOND_ROLE` | required | `ingress`, `worker` or `console` |
| `CHITOND_LISTEN` | `:8080` | HTTP listener: the webhook (ingress); health, status and metrics (both) |
| `CHITOND_VALKEY_ADDR`, `_USER`, `_PASSWORD_FILE`, `_TLS`, `_CA_FILE` | required, `chitonscan`, required | The queue's Valkey and its account |
| `CHITOND_SEAL_KEYS_FILE` | required | The keys that seal the credentials in the queue |
| `CHITOND_CONSUMERS_FILE` | required (ingress) | The senders and their secrets |
| `CHITOND_QUEUE_LIMIT`, `CHITOND_CONSUMER_SHARE` | `10000`, `auto` | Waiting jobs at which admission refuses, and one sender's share of them |
| `CHITOND_ALLOWED_HOSTS`, `CHITOND_DENY_NETS` | empty, loopback and link-local | Where artefact and callback addresses may point |
| `CHITOND_SLOTS` | `2` | Jobs one worker runs at once |
| `CHITOND_MAX_FILE_BYTES` | `2047M` | Scan whole up to this size; hard maximum 2 GiB less one byte |
| `CHITOND_CHUNK_SIZE`, `CHITOND_CHUNK_OVERLAP` | `1G`, `16M` | Stride between chunks for larger files, and how far each reaches into the next (at least the longest signature span) |
| `CHITOND_MAX_TOTAL_BYTES` | `4G` | Larger artefacts are reported unsupported; disk per worker is slots times this |
| `CHITOND_JOB_TIMEOUT`, `CHITOND_LEASE`, `CHITOND_MAX_ATTEMPTS` | `2h`, `90s`, `3` | The job deadline, the lease, and the takes after which a job is buried |
| `CHITOND_WAIVERS`, `CHITOND_WAIVER_MAX_DAYS` | `false`, `30` | Look up exceptions for password-protected archives, and the longest one may last |
| Console: `CHITOND_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET_FILE`, `_REDIRECT_URL` | required | The identity provider and the client registered for the console; the redirect address ends `/auth/callback` |
| Console: `CHITOND_APPROVER_CLAIM`, `_VALUE`, `_NAME_CLAIM` | `groups`, required, `email` | Who is an approver, and which claim names them on a record |
| Console: `CHITOND_SESSION_KEY_FILE`, `CHITOND_CONSOLE_SESSION`, `CHITOND_CONSOLE_FRESH_AUTH` | required, `30m`, `5m` | The key that signs the session cookie (32 bytes or more), how long a session lasts, and how recent a sign-in a grant or revocation needs |
| `CHITOND_MAX_LOST` | `10` | Times a worker may be lost with its pod while holding a job before the job is set aside. A loss with the pod is not an attempt; a container that restarts in place is |
| `CHITOND_SPOOL`, `CHITOND_SPOOL_CREDENTIALS_FILE`, `CHITOND_SPOOL_LIMIT` | empty, required with a spool, required on an unpacker | How to reach the spool (`s3://host:port/bucket/prefix?tls=&region=&addressing=&ca=`), the file of its credentials, and the most the service may hold in it. Empty turns unpacking off |
| `CHITOND_SCRATCH_LIMIT`, `CHITOND_SCRATCH_FLOOR` | empty (the volume), `1G` | The most scratch space the worker reserves, and the real free space under which it is scratch-low |
| `CHITOND_BUNDLE_BYTES`, `CHITOND_BUNDLE_ENTRIES` | `256M`, `2000` | A bundle is closed at this size or entry count |
| `CHITOND_BUNDLE_TIMEOUT` | `30m` | A bundle job's deadline |
| `CHITOND_UNPACK_GRACE` | `2h` | How long a stopping unpacker lets its archives finish, handing back any it cannot; the pod's `terminationGracePeriodSeconds` must exceed it by 10 seconds |
| `CHITOND_ARCHIVES`, `CHITOND_ARCHIVE_DEPTH`, `_ENTRIES`, `_SIZE`, `_RATIO`, `_RATIO_AFTER` | `open`, `6`, `100000`, `32G`, `1000`, `1G` | Whether archives are opened, and the budgets that end an extraction (reported as not fully scanned). The ratio is all bytes expanded over the artefact's size, applied once more than `_RATIO_AFTER` has expanded. A password-protected archive is rejected |
| `CHITOND_ON_LIMIT`, `CHITOND_ON_NOT_OPENED` | `warn`, `note` | How a limit hit and content that was not opened are reported |
| `CHITOND_DECODER_MEMORY` | `256M` | The most memory one xz, zstd or bzip2 stream may use; more ends the archive with a `limit` naming `decoder` |
| `CHITOND_RAR_COMMAND`, `CHITOND_RAR_ENCRYPTED_EXIT`, `CHITOND_RAR_TIMEOUT` | unset, `11`, `30m` | The operator's own RAR tooling, run on the staged archive without a shell, writing a tar to standard output; the exit status for a password; its time limit. ChitonScan ships none, and a RAR above the largest file with no command is reported as not opened |
| `CHITOND_CLAMD_ADDR`, `CHITOND_CLAMD_CONF` | socket, empty | The engine, and its configuration file, cross-checked at start |

The HTTP interfaces (the webhook, the callback, and the endpoints below) are described by the OpenAPI document `api/openapi.yaml`;
`internal/app/openapi_test.go` fails when the code and the document differ on a route, a status code or a field.

Endpoints on every process: `GET /healthz` (liveness), `GET /readyz` (ready), `GET /status`
(JSON) and `GET /metrics` (Prometheus). Ingress also serves `POST /v1/webhook`.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
