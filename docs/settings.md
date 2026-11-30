# Settings

Every setting of `chitond` is an environment variable. The defaults and meanings are those of the design's configuration page; a test
(`TestEverySettingIsDocumented` in `internal/config`) fails when a variable the code reads is missing from this file or from the README. Secrets are
never environment variables: each is a file, whose path is the setting.

The rules checked at start are in the design's configuration page; a process that breaks one exits with status 1 and a log line that names the rule.

## Common

| Variable | Role | Default | Meaning |
|---|---|---|---|
| `CHITOND_ROLE` | B | required | `ingress`, `worker` or `unpacker` |
| `CHITOND_LISTEN` | B | `:8080` | The HTTP listener: the webhook on ingress; health, status and metrics on both |
| `CHITOND_LOG_LEVEL` | B | `info` | `debug`, `info`, `warn` or `error` |
| `CHITOND_VALKEY_ADDR` | B | required | `host:port` of the primary |
| `CHITOND_VALKEY_USER` | B | `chitonscan` | The account name |
| `CHITOND_VALKEY_PASSWORD_FILE` | B | required | File holding the account's password |
| `CHITOND_VALKEY_TLS` | B | `false` | Use TLS to Valkey |
| `CHITOND_VALKEY_CA_FILE` | B | system roots | CA bundle for Valkey's certificate |
| `CHITOND_SEAL_KEYS_FILE` | B | required | File with one key per line as `<version>:<base64 of 32 bytes>`, version 1 to 255. The highest version seals; every version opens |
| `CHITOND_LANES` | B | `default:1` | Lane names and their weights, `name:weight`, weights 1 to 100 |

## Ingress

| Variable | Default | Meaning |
|---|---|---|
| `CHITOND_CONSUMERS_FILE` | required | A JSON list of consumers: `[{"name":"…","secret":"…","lane":"…","groups":["…"],"allowed_groups":["…"],"allowed_users":["…"]}]`. `name` is 1 to 32 characters from `a-z 0-9 -`; `secret` is at least 32 characters; `lane` is optional and, if given, must be a configured lane; `groups` is optional, a list of up to 8 dashboard groups (each 1 to 64 characters from `A-Z a-z 0-9 . _ : -`) the consumer's scans belong to when a job names none (`group`, a single name, is read as a one-item list); `allowed_groups` is optional, a list of the groups the consumer may name in the job's `group` option, each exact or ending in `*` to mean any group that starts so; without it the option is refused; `allowed_users` is optional, a list of the users the consumer may name in the job's `user` option, each exact or starting with `*` to mean any name that ends so (`*@example.org`), or `["*"]` for any; without it the option is refused |
| `CHITOND_MAX_BODY` | `1M` | The largest request body |
| `CHITOND_QUEUE_LIMIT` | `10000` | Waiting jobs, across all lanes, at which admission refuses |
| `CHITOND_CONSUMER_SHARE` | `auto` | The most unfinished jobs (queued, delayed, running or reported) one consumer may have, as a percentage of `CHITOND_QUEUE_LIMIT`, 1 to 100. At it, admission refuses that consumer alone. `auto` is the smaller of 40 and 90 ÷ (the number of consumers less one), but at least 1, or 100 for one consumer |
| `CHITOND_ADMIT_TIMEOUT` | `500ms` | How long a call to `admit` may take before the job is refused with 503 |
| `CHITOND_RETRY_AFTER` | `30s` | The retry hint on a 503, rounded up to whole seconds |
| `CHITOND_REPLICA_WAIT` | `false` | Wait for one replica to acknowledge an admitted job before answering 202 |
| `CHITOND_REPLICA_WAIT_TIMEOUT` | `200ms` | How long that wait may take |
| `CHITOND_ALLOWED_HOSTS` | empty | A list of host names, each exact or `*.suffix`. When not empty, the host of both the artefact address and the callback address must match one |
| `CHITOND_DRAIN_TIMEOUT` | `10s` | How long a stopping ingress lets running requests finish |
| `CHITOND_MAX_EXPIRY` | `24h` | The furthest ahead a job's `expiresAt` may be |
| `CHITOND_DENY_NETS` | loopback, link-local, unspecified | Networks ChitonScan will not connect to for an artefact or a callback, checked on the address dialled. Applies on ingress (literal addresses) and on workers (all addresses). Private ranges are not in the default, so with `CHITOND_ALLOWED_HOSTS` empty a worker can reach them; both roles log a warning at start in that case |

## Worker

| Variable | Default | Meaning |
|---|---|---|
| `CHITOND_CLAMD_ADDR` | `unix:///run/clamd/clamd.sock` | The engine: `unix://<path>` or `tcp://<host>:<port>` |
| `CHITOND_CLAMD_CONF` | empty | The engine's own configuration file, read at start to cross-check limits. Empty skips the check |
| `CHITOND_SCAN_MODE` | `path` | `path`: the engine reads the staged file; `stream`: a file within the whole-file limit is also sent over the socket, for when the volume is not shared |
| `CHITOND_WORK_DIR` | `/work` | The scratch directory |
| `CHITOND_SCRATCH_LIMIT` | empty | The most scratch space the worker reserves, in bytes. Empty means the volume's size. The scratch ledger's total is this, or the volume's size if smaller, less 64 MiB. Set it below the volume's size to leave room for other users of the same disk, and at or below the volume's size limit in the deployment |
| `CHITOND_SCRATCH_FLOOR` | `1G` | If the volume's real free space, read every 10 seconds, falls below this the worker is scratch-low: it takes no new lane jobs, answers a direct scan with 503 and says so in its status, whatever its ledger says. Bundle jobs go on, because they use no scratch space. It recovers when free space is back above the floor |
| `CHITOND_ENGINE_TMP_DIR` | empty | The engine's temporary directory, mounted read-only, so the worker can check its free space before streaming. Empty skips the check |
| Variable | Default | Meaning |
|---|---|---|
| `CHITOND_SLOTS` | `2` | Jobs one worker runs at once. This is per worker; the system's capacity is this multiplied by the number of workers |
| `CHITOND_HEAVY_SLOTS` | `1` | Heavy jobs one worker runs at once; 0 turns the feature off |
| `CHITOND_HEAVY_THRESHOLD` | `1G` | An artefact over this is heavy |
| `CHITOND_HEAVY_DEFER` | `30s` | How long a deferred job waits: a heavy one, or one the worker's scratch space cannot cover yet |
| `CHITOND_SPOOL` | empty | How to reach the spool, where an unpacker writes the entries of an archive and any worker scans them. For an S3-compatible store it is `s3://host[:port]/bucket[/prefix]` with the optional parameters `tls` (default `true`), `region`, `addressing` (`path`, the default, or `virtual`) and `ca` (a file of certificates that the store's certificate is checked against). Empty turns unpacking off: the worker scans an archive's entries itself, one after another. Turn it on only once every worker and unpacker runs a release that has it |
| `CHITOND_SPOOL_CREDENTIALS_FILE` | required when `CHITOND_SPOOL` is set | A file holding the credentials for the spool: JSON with `accessKey` and `secretKey`. A worker's must allow reading only; an unpacker's allows reading, writing and deleting in the service's area. It is never logged |
| `CHITOND_SPOOL_LIMIT` | required on an unpacker | The most the service may hold in the spool, in bytes, so that it cannot starve others of the store. The store's own quota, if it has one, is a second line. At least `CHITOND_MAX_FILE_BYTES` + 2 x L + 1 MiB, where L is the largest of `CHITOND_BUNDLE_BYTES`, `CHITOND_STREAM_WHOLE_MAX` and `CHITOND_STREAM_CHUNK` + `CHITOND_CHUNK_OVERLAP` |
| `CHITOND_BUNDLE_BYTES` | `256M` | A bundle is closed at this size. An entry larger than this and no larger than `CHITOND_MAX_FILE_BYTES` is a bundle of its own |
| `CHITOND_BUNDLE_ENTRIES` | `2000` | A bundle is closed at this many entries |
| `CHITOND_BUNDLE_TIMEOUT` | `30m` | The deadline of a bundle job, counted from its take |
| `CHITOND_LEASE` | `90s` | The lease length. Renewed every third of it |
| `CHITOND_REAP_INTERVAL` | `15s` | The reaper cycle, and its lock's lifetime |
| `CHITOND_MAX_ATTEMPTS` | `3` | Takes after which an abandoned job is buried |
| `CHITOND_MAX_LOST` | `10` | Times a worker may be lost while holding a job, because its pod vanished, before the job is set aside. A lost take is not counted in `CHITOND_MAX_ATTEMPTS`, so a fleet that is withdrawn often does not set good jobs aside; this bound only stops a job that is lost every time, which is more likely the cause |
| `CHITOND_MAX_YIELDS` | `10` | Stops of a worker that hand a job back without counting an attempt; further ones count |
| `CHITOND_JOB_TIMEOUT` | `2h` | The job deadline |
| `CHITOND_SHUTDOWN_GRACE` | `2m` | How long a stopping worker lets running jobs finish |
| `CHITOND_UNPACK_GRACE` | `2h` | How long a stopping worker lets an unpacker finish its archive, while it keeps serving the bundles and taking bundle jobs. The pod's termination grace period must exceed it by at least 10 seconds |
| `CHITOND_BLOCK` | `2s` | How long a read of an empty queue blocks |
| Variable | Default | Meaning |
|---|---|---|
| `CHITOND_MAX_FILE_BYTES` | `2047M` | Scan whole at or below this size |
| `CHITOND_CHUNK_SIZE` | `1G` | The stride between window starts for a larger file |
| `CHITOND_CHUNK_OVERLAP` | `16M` | How far each chunk reaches into the next |
| `CHITOND_MAX_TOTAL_BYTES` | `4G` | An artefact above this is unsupported. It is a safeguard on disk and time, not a limit of the method: chunks have no inherent upper size, so raise it together with the scratch volume |
| `CHITOND_STREAM_CHUNK` | `128M` | The chunk for an oversized entry inside an archive |
| `CHITOND_STREAM_WHOLE_MAX` | `512M` | An archive entry up to this size is streamed to the engine whole; a larger one is streamed in chunks. This bounds the engine's temporary space per scan |
| `CHITOND_PARALLEL_CHUNKS` | `1` | Chunks of one file sent at once; 1 is sequential |
| Variable | Default | Meaning |
|---|---|---|
| `CHITOND_ON_LIMIT` | `warn` | What a limit hit is reported as: `warn` (a medium finding), `fail` (a critical finding) or `ignore` (none). A job's `onlimit` option overrides it |
| `CHITOND_ON_NOT_OPENED` | `note` | What content that was not opened is reported as: `note` (an info finding), `warn` (a medium finding) or `fail` (a critical finding). It applies to a RAR above the largest file, or inside an archive, when no `CHITOND_RAR_COMMAND` is set, and to a zip or a 7z inside an archive that did not fit. Content scanned in chunks is plainly clean and is not covered by it. It is the operator's setting alone: a job cannot override it |
| `CHITOND_ARCHIVES` | `open` | `open` or `skip`. A job's `archives` option overrides it |
| `CHITOND_ARCHIVE_DEPTH` | `6` | Nesting depth budget |
| `CHITOND_ARCHIVE_ENTRIES` | `100000` | Entry budget |
| `CHITOND_ARCHIVE_SIZE` | `32G` | Total expanded size budget |
| `CHITOND_ARCHIVE_RATIO` | `1000` | Expansion ratio: the bytes expanded so far at every depth, over the size of the artefact as fetched |
| `CHITOND_ARCHIVE_RATIO_AFTER` | `1G` | The ratio is applied once more than this has expanded. Tests lower it |
| `CHITOND_DECODER_MEMORY` | `256M` | The most memory one decompression stream (xz, zstd or bzip2) may use. A stream that needs more ends the archive with outcome `limit`, naming `decoder`. A 7z's decoders are not capped by it |
| `CHITOND_RAR_COMMAND` | unset | The operator's own RAR tooling, as a command line run without a shell, in which `{file}` is replaced by the path of the staged archive. It must write the entries to standard output as a tar stream. Unset: a RAR above the largest file is not opened, and is reported as content not opened. ChitonScan ships no RAR tooling, and the operator is responsible for the right to use theirs. The command runs in an empty working directory, with an environment that carries none of the service's secrets, in a network namespace of its own where the kernel allows one (the log says when it does not), and under `CHITOND_RAR_TIMEOUT`. An unpacker that is to open RARs needs a scratch volume (`CHITOND_WORK_DIR`) sized for the largest one |
| `CHITOND_RAR_ENCRYPTED_EXIT` | `11` | The exit status by which the command says the archive needs a password. The archive is then rejected, as any encrypted archive is. Any other non-zero status ends the archive `failed` |
| `CHITOND_RAR_TIMEOUT` | `30m` | How long the command may run for one archive. A timeout ends the archive `failed` |
| Variable | Default | Meaning |
|---|---|---|
| `CHITOND_FETCH_ATTEMPTS` | `3` | Tries for the artefact |
| `CHITOND_FETCH_TIMEOUT` | `30s` | Time allowed for the response headers |
| `CHITOND_CALLBACK_ATTEMPTS` | `4` | Callback tries, 1, 2 and 4 seconds apart |
| `CHITOND_CALLBACK_TIMEOUT` | `30s` | Time allowed for each callback attempt |
| Variable | Default | Meaning |
|---|---|---|
| `CHITOND_CACHE` | `on` | Use the verdict cache, kept in the queue's Valkey under `chiton:cache:`. `off` scans every repeat |
| `CHITOND_CACHE_MEMORY_CEILING` | `60` | The percentage of Valkey's `maxmemory` in use above which no cache entry is written (read with `INFO memory` at most every 15 seconds). From 1 to 79: below the 80% at which ingress refuses jobs |
| `CHITOND_CACHE_TIMEOUT` | `200ms` | The most any call to the cache may take; beyond it the call counts as a miss or a skipped write. Three failures in a row bypass the cache for 30 seconds |
| `CHITOND_CACHE_CLEAN_TTL` | `24h` | Lifetime of a clean verdict |
| `CHITOND_CACHE_INFECTED_TTL` | `168h` | Lifetime of an infected verdict |
| `CHITOND_CACHE_CLEAN_REUSE` | `6h` | A clean verdict from another signature version is reused up to this age; a signature published within it is not applied. `0` reuses a clean verdict only on the same signature version |
| Variable | Default | Meaning |
|---|---|---|
| `CHITOND_API` | `off` | Serve the direct scan API. API keys are those of service accounts, read from the mirror the admin console keeps in Valkey (`chitona:{sha256}`) |
| `CHITOND_API_RESULT_TTL` | `1h` | How long a stored result of an asynchronous scan is kept |
| `CHITOND_API_SLOTS` | `1` | The most direct scans one worker runs at once, so webhook work is never starved. At most `CHITOND_SLOTS` |
| `CHITOND_API_SYNC_MAX` | `256M` | The largest artefact a synchronous scan accepts; larger ones must use `async=1` |

## Also read by the code

| Variable | Default | Meaning |
|---|---|---|
| `CHITOND_STOP_DELAY` | `5s` | How long ingress keeps listening, not ready, after it is told to stop, so the Service stops sending it requests before the listener closes |
