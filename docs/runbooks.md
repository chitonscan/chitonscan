# Runbooks

What to do when an alert fires, or something looks wrong. Each entry says what the alert means, what to check first and
what to do. The alert rules are in chitonscan-helm (`kustomize/monitoring/monitoring.yaml`); the metrics are listed in `api/metrics.txt`.

The commands assume the namespace `chitonscan` and the default object names. Two helpers keep them short:

```sh
# A worker's or ingress pod's own view: readiness, queue depth, engine and cache state.
kubectl -n chitonscan port-forward deploy/chitond-worker 8080:8080 &
curl -s localhost:8080/status

# Ask the queue's Valkey. The chitonscan account may run only the commands in queue.ACLRules.
vk() { kubectl -n chitonscan exec chitonscan-valkey-0 -- sh -c 'valkey-cli --no-auth-warning --user chitonscan -a "$(cat /auth/password)" '"$*"; }
```

A job is named by its key: the first 32 hexadecimal characters of the SHA-256 of the consumer's name, a zero byte and the
consumer's job id. Its record is `chiton:job:<key>`.

## Nothing is being scanned

### ChitonavNoWorkers (critical)

No worker pod is available. Jobs wait in the queue and ingress still accepts them.

1. `kubectl -n chitonscan get pods -l app.kubernetes.io/name=chitond-worker` and `describe` one: events, init containers.
2. A worker waits in its init step for the signature mirror. `kubectl -n chitonscan get pods -l app.kubernetes.io/name=chitonscan-db-mirror`
   and its log. If the mirror has never had a signature set, seed its volume (see the signature mirror page).
3. An engine killed for memory shows as `OOMKilled` in the last state. Raise the engine container's limit: it needs headroom
   for a reload.

### ChitonavEngineDown (critical)

A worker cannot reach its engine. A job it is scanning is handed back after 60 seconds (no attempt is counted), and the worker
reports not ready and takes no more work until the engine answers. The sender is told nothing: the job is scanned by this worker
once its engine is back, or by another.

1. `kubectl -n chitonscan logs <pod> -c clamd`. A pod that restarts in a loop is usually the memory limit.
2. `curl -s localhost:8080/status` through the port-forward: `engine.up`.
3. Once the engine answers, the worker is ready again without a restart.

### ChitonavBacklogStuck (critical)

Jobs are waiting and none has finished for ten minutes.

1. Are workers ready? `kubectl -n chitonscan get pods`. If not, see ChitonavNoWorkers.
2. Is one very large file occupying every slot? `chitond_jobs_running` against `chitond_slots`, and the workers' `job.finished`
   lines for a large `bytes`. With heavy slots on, at most `CHITOND_HEAVY_SLOTS` heavy jobs run at once per worker.
3. Can the workers reach Valkey? `curl -s localhost:8080/status`: `valkey.up`. Look at `chitond_requeued_total` and
   `chitond_dead_total`: jobs that fail and come back are not finishing.

## The queue

### ChitonavQueueUnreachable (critical)

Ingress answers 503 and workers cannot take, report or complete jobs. Jobs are on Valkey's append-only file.

1. `kubectl -n chitonscan get pod chitonscan-valkey-0` and its volume. Restore the primary.
2. On its return each worker renews the jobs it holds within a few seconds, and a reaper waits one lease length after its own
   last failed call, so an outage shorter than the lease requeues nothing. Jobs no worker holds are requeued.
3. After a restart with a lost volume the queue is empty. The senders' retries and the consumers' own resends admit the jobs
   again.

### ChitonavQueueFull (warning), ChitonavConsumerRefused (warning)

Ingress refuses with 503 and `Retry-After`. The reason is in `chitond_admissions_total{result}`: `full` is the whole queue,
`consumer_full` one consumer's share, `memory` the ceiling below.

1. Are the workers keeping up? `chitond_queue_waiting`, `chitond_queue_oldest_wait_seconds`, `chitond_jobs_running`.
2. One consumer at its share: `chitond_consumer_refused_total{consumer}` names it. It is sending faster than its share drains;
   the others are unaffected. Raise `CHITOND_CONSUMER_SHARE` only if the others have room.
3. Add workers. Raise `CHITOND_QUEUE_LIMIT` only if Valkey has the memory.

### ChitonavQueueMemoryHigh (warning)

Valkey is over 70% of `maxmemory`; ingress stops admitting new jobs at 80% and still accepts a repeat of a job already queued.

1. `vk INFO memory` for `used_memory` and `maxmemory`.
2. What fills it: finished jobs leave a marker for 24 hours, and a result that could not be delivered is kept. Many jobs a day, or
   many `undelivered` results (ChitonavCallbackFailures), fill it.
3. Raise `maxmemory` and the pod's memory limit together. Nothing is ever evicted from the queue's Valkey, so over `maxmemory`
   every write fails.

### ChitonavBacklogGrowing (warning), ChitonavNoCapacity (critical), ChitonavJobsExpired (warning)

The oldest job has waited over five minutes; every slot is busy; or credentials ran out before a worker took a job (the
sender gets nothing, since its credential no longer works).

1. Add workers. KEDA should do this (it is required; the autoscaling is in chitonscan-helm): `kubectl -n chitonscan get scaledobject chitond-worker` and the KEDA operator's log, and
   that ingress's `/status` answers the ScaledObject's url with `queue.demand`.
2. If workers are free but nothing starts, check Valkey reachability and the workers' credentials.
3. A burst of large files: raise `CHITOND_SLOTS` only if the nodes have the memory.

### ChitonavJobsBuried (warning)

A job was set aside after three failed attempts, or its credentials could not be opened. Its sender was told with an error
callback where that was possible.

```sh
vk ZRANGEBYSCORE chiton:dead -inf +inf WITHSCORES      # the keys, with the time each was set aside
vk HGETALL chiton:job:<key>                             # error, attempts, consumer, job id, name, version
```

1. `error` of `cannot open credentials`: a seal key is missing on this worker, or the value was altered. Restore the key; the
   job needs its sender to send it again.
2. A job that keeps killing workers: look at the pods' restart count (`kube_pod_container_status_restarts_total`) and last termination, and at the artefact the record names, and fix
   the cause (a memory limit, a huge chunk).
3. To make the sender's resend admissible, remove the record: `vk DEL chiton:job:<key>` and `vk ZREM chiton:dead <key>`. A dead
   job keeps its record for 7 days; until it is removed a resend is answered 202 and ignored.

## Scanning

### ChitonavScanErrors (warning)

More than 10% of jobs fail. The `job.finished` line of each carries the `stage` and the error text.

| Stage and text | Cause |
|---|---|
| `fetch`: `artefact fetch: HTTP 4xx` | The artefact's credential is wrong or expired |
| `fetch`: `artefact fetch failed`, `HTTP 5xx` | The artefact host; retried three times |
| `fetch`: `checksum mismatch` | The host stated a digest that is not the file's |
| `jobs_yielded_total` rising with `clamd_up` 0 | See ChitonavEngineDown |
| `scan`: `scan failed` | The engine answered `ERROR`; its own log has the message |
| `scan`: `scan timed out` | The job's deadline passed: the engine's throughput, or `CHITOND_JOB_TIMEOUT` |
| `disk`: `no scratch space` | See ChitonavWorkDiskLow |

### ChitonavWorkDiskLow (warning)

A worker's scratch volume or the engine's temporary volume has less than 1 GiB free. The worker waits up to 60 seconds for
space, then the job fails with `no scratch space`. Lower `CHITOND_SLOTS` or `CHITOND_MAX_TOTAL_BYTES`, or grow the volume.

### A large archive keeps restarting, or is slow

An archive over the engine's largest file is handed to an unpacker, which writes its entries to the spool, and the workers scan them. A rollout or a scale-in of an unpacker
does not restart the scan: a stopping unpacker leaves the set of unpackers, finishes the archives it has within `CHITOND_UNPACK_GRACE` (the workers keep scanning their bundles), and hands back
any it cannot with `yield`, which counts no attempt up to `CHITOND_MAX_YIELDS`; the next unpacker walks the archive again and does not scan again what was already scanned. A crash or a lost node
restarts it at the cost of an attempt. `chitond_unpackers_running` shows how many archives an unpacker is reading, `queue.unpackDemand` on ingress's `/status` how many are waiting or being read (what the unpackers
scale on), and `chitond_bundles_waiting` the bundles waiting for a worker. If archives wait and no unpacker is alive for 60 seconds, the reaper moves them back and a worker scans them inline: check the
unpackers are running and ready (`/readyz` is not ready while the spool does not answer, and the unpacker leaves the set), and that the spool's credentials and `CHITOND_SPOOL` are right (the start-up
check names the call that failed). `chitond_spool_reserved_bytes` against `chitond_spool_limit_bytes` shows the ledger; `chitond_spool_waits_total` rising is archives waiting for room (they free it as
their bundles are scanned, so look at the workers first); `chitond_spool_errors_total` counts failed calls to the spool by operation. A bundle that cannot be read (`bundle.fetch_failed`) is an item gone
from the spool or a spool out of reach: check that the workers' credentials may read and that the janitor or a lifecycle rule has not removed items of a live archive (`janitor.removed` in an unpacker's log).

### Jobs are deferred, or ingress answers 503 and the workers say scratch-low

A worker reserves scratch space for every job before it downloads. `chitond_scratch_deferrals_total` rising is jobs put back because the ledger
(`chitond_scratch_reserved_bytes` of `chitond_scratch_total_bytes`) could not cover them yet: they are delayed, not lost, and any worker with room takes them, so look first
at whether the autoscaler is adding workers, and whether senders state `Content-Length` (an artefact of unknown size reserves `CHITOND_MAX_TOTAL_BYTES` and the
minimum spool until it ends within the largest file or is recognised as an archive to walk). A worker is *scratch-low* (`chitond_scratch_low` is 1) when the volume's real free space (`chitond_scratch_free_bytes`) is below
`CHITOND_SCRATCH_FLOOR`: it takes no new lane jobs and answers a direct scan with 503 while it still runs bundle jobs, which use none. Something other than the ledger is
using the disk (leftover `job-*`, `bundle-*` and `unpack-*` files are removed at start; look for anything else on the volume), or `CHITOND_SCRATCH_LIMIT` is above the
volume's real limit. When every worker has been scratch-low for 30 seconds ingress answers new jobs 503 `busy` (`admissions_total{result="scratch"}`) until one recovers; a
repeat of a job already queued still gets 202. Grow the volume, lower `CHITOND_SLOTS` or `CHITOND_MAX_TOTAL_BYTES`, or add workers.

### An approver cannot sign in to the console, or a grant has no effect

The console (`CHITOND_ROLE=console`) is ready only while Valkey answers and the identity provider's configuration was loaded at start; the
pod does not start if the provider cannot be reached. A person who signs in but gets "You are not an approver" does not have the claim
`CHITOND_APPROVER_CLAIM` holding `CHITOND_APPROVER_VALUE` in their identity token: check what the provider releases (some need a scope or a client mapping
for groups), and `console.not_approver` in the console's log. A grant that a worker does not honour: the record needs `ack` (the console writes it), must not
have expired, must last no longer than the worker's `CHITOND_WAIVER_MAX_DAYS`, and the workers' `CHITOND_WAIVERS` must be on. The exception is for the exact digest and consumer on the
rejection page; a different file, a new build of the same package, is a different archive. Every grant and revocation is in the console's audit page.

### ChitonavScanLimitExceeded (info)

Some artefacts were not fully scanned because the engine hit a limit. They are reported by the operator's policy (`warn`,
`fail` or `ignore`), never as malware. Which limit is in the finding's title. Raise the engine's scan-time limit, lower the chunk
size, or choose the policy deliberately.

### ChitonavMalwareDetected (warning)

The `job.finished` lines with `outcome` of `infected` name the package, version and signature. The verdict has already been
sent to the consumer; nothing is needed from the operator unless the detection is a false positive.

## Callbacks

### ChitonavCallbackFailures (warning)

`failed` means the consumer never got the verdict: the callback address could not be reached after four attempts. The verdict
is kept for 24 hours, and a resend of the job delivers it to the new address without a scan. `rejected` is a 4xx: the
credential was refused, which usually means it expired while the job waited.

1. The `callback.undelivered` log line names the job and the last status, never the address.
2. Check the consumer's receiver, then have the consumer send the jobs again.

## Signatures

### ChitonavSignaturesStale (warning), ChitonavSignaturesVeryStale (critical)

The newest loaded signature set is more than 2 (7) days old. Scanning continues on the old set; recent malware is not detected.

1. The mirror's updater log: a refusal (HTTP 429 or 403) from the content network means a cool-down. Wait it out.
2. Or seed the mirror's volume from another copy; see the signature mirror page.
3. Only the mirror contacts the content network. A pod killed for memory in the refresher needs about 1.5 GiB.

## Pods

### ChitonavContainerRestarting (warning)

`kubectl -n chitonscan describe pod <pod>`: the last termination reason. `OOMKilled` means the limit is too low for the engine's
reload, the refresher's test of a signature set, or a huge chunk or archive entry. A start-up rule that is broken exits with
status 1 and a log line that names the rule.

## The verdict cache

### ChitonavCacheErrors (warning)

Lookups count as misses and jobs scan as usual, so nothing fails, but the cache is not helping. After three failures in a row a
worker leaves the cache alone for 30 seconds (`chitond_cache_up` is 0 meanwhile). Check the cache's Valkey
(`kubectl -n chitonscan get pod -l app.kubernetes.io/name=chitonscan-valkey-cache`); it has no volume, so a restart empties it, which
costs rescans and nothing else. To run without a cache, remove the `CHITOND_CACHE_*` settings from the workers.

## Before maintenance

To take a worker out without losing work, delete its pod: it stops pulling, waits up to its grace period for running jobs, and
hands the rest back to the queue without counting an attempt. A rollout does the same. The pod's engine is a native sidecar and is stopped only after the worker has exited, so a job still
scanning during the drain keeps its engine. A job handed back about 60 seconds after a
removal, with the engine unreachable, means the engine was stopped first: check that `clamd` is under `initContainers` with `restartPolicy: Always`. Avoid rolling every worker during a burst
of large files: each hands its scans back and they start again from the beginning on another worker.
