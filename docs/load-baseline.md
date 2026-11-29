# Load test baseline

Recorded by `python3 deploy/load/run.py --record`. The numbers describe the machine and rig below: one Docker host, one shared
engine, a Python sender and receiver. They are a baseline to compare a later run on the same machine against, not a capacity figure
for a cluster. KEDA scaling out and back in needs a cluster and is not run here (see CONTRIBUTING.md).

- Recorded: 2026-11-27
- Rig: aarch64, 4 CPUs, 8062 MiB memory, Docker 26.1.5+dfsg1 arm64, one shared ClamAV, Python sender
- Slots per worker: 4; a slow job takes 1 s

## burst

Result: ok

| Measure | Value |
|---|---|
| jobs | 800 |
| slots | 8 |
| refused | 0 |
| post seconds | 0.9063 |
| accepted per second | 882.7 |
| admission p50 ms | 16.01 |
| admission p99 ms | 47.27 |
| drained seconds | 4.816 |
| finished per second | 166.1 |

## admission_latency

Result: 

| Measure | Value |
|---|---|
| rate per second | 100 |
| jobs | 1000 |
| p50 ms | 1.133 |
| p99 ms | 3.502 |
| max ms | 17.51 |

## scaling

Result: ok

| Measure | Value |
|---|---|
| workers 1 jobs per second | 4.129 |
| workers 1 efficiency | 1 |
| workers 2 jobs per second | 7.982 |
| workers 2 efficiency | 0.9666 |
| workers 4 jobs per second | 15.89 |
| workers 4 efficiency | 0.9951 |

## sustained

Result: ok

| Measure | Value |
|---|---|
| seconds | 120 |
| rate per second | 6.4 |
| capacity per second | 8 |
| queue wait p50 s | 0 |
| queue wait p95 s | 0 |
| mean wait first half s | 1.834e-05 |
| mean wait second half s | 1.979e-05 |

## mixed_sizes

Result: 

| Measure | Value |
|---|---|
| small jobs | 100 |
| small seconds | 1.719 |
| heavy running peak | 1 |
| large finished meanwhile | 0 |

## worker_kill

Result: ok

| Measure | Value |
|---|---|
| jobs | 800 |
| killed workers | 2 |
| recovered seconds | 86.54 |
| jobs reported twice | 0 |

## ingress_kill

Result: ok

| Measure | Value |
|---|---|
| jobs | 600 |
| accepted | 600 |

## valkey_restart

Result: ok

| Measure | Value |
|---|---|
| gap seconds | 0.7172 |
| jobs | 400 |
| jobs not reported once | 0 |

## memory

Result: ok

| Measure | Value |
|---|---|
| jobs | 3000 |
| bytes per waiting job | 2041 |
| bytes per finished job | 180.8 |
| finished jobs per day in 256mb | 1484512 |

## cache

Result: ok

| Measure | Value |
|---|---|
| artefacts | 200 |
| rounds | 10 |
| hits | 1800 |
| misses | 200 |
| hit ratio | 0.9 |
| cache bytes per entry | 1081 |
