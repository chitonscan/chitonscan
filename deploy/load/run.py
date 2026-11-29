#!/usr/bin/env python3
"""Load test: show that ChitonScan scales, and record a baseline for the machine it ran on.

Runs the built image's ingress and workers beside a Valkey and a ClamAV (the failure-injection
rig, deploy/failure/run.py), with this script as the sender, the artefact host and the callback
receiver. The scenarios are those of the test plan that fit one Docker host: a burst of at least
100 jobs for every slot, throughput as workers are added, a sustained load, mixed sizes, a worker
killed, an ingress killed and Valkey restarted under load, the memory a job costs, and the
cache's hit rate. What needs a cluster (KEDA scaling out and back in) does not run here: see "Scale on a cluster" in CONTRIBUTING.md.

    python3 deploy/load/run.py                       # every scenario
    python3 deploy/load/run.py burst scaling         # some
    python3 deploy/load/run.py --record docs/load-baseline.md   # also write the baseline

The numbers describe this machine and this rig: one Docker host, one shared engine, a Python
sender. They are a baseline to compare a later run on the same machine against, not a capacity
figure for a cluster. SKIP_BUILD=1 reuses an image built earlier (IMAGE=...). Needs Docker and python3.
"""
import concurrent.futures as cf
import importlib.util
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("rig", os.path.join(HERE, "..", "failure", "run.py"))
rig_mod = importlib.util.module_from_spec(spec)
sys.modules["rig"] = rig_mod
spec.loader.exec_module(rig_mod)
Rig, expect, wait_for, Fail, sh, job_key, RUN, PASSWORD = (
    rig_mod.Rig, rig_mod.expect, rig_mod.wait_for, rig_mod.Fail, rig_mod.sh, rig_mod.job_key, rig_mod.RUN, rig_mod.PASSWORD)

SLOTS = 4
JOB_SECONDS = 1  # how long a "slow" job's artefact takes to download: the job's duration
# One consumer may use the whole queue, and the queue is deep enough for a burst.
LOAD_ENV = {"CHITOND_QUEUE_LIMIT": "200000", "CHITOND_CONSUMER_SHARE": "100", "CHITOND_SLOTS": str(SLOTS),
            "CHITOND_HEAVY_SLOTS": "1"}
RESULTS = {}


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p / 100))] if xs else float("nan")


def record(scenario, **kw):
    RESULTS.setdefault(scenario, {}).update(kw)
    print("   " + ", ".join(f"{k}={v:.3g}" if isinstance(v, float) else f"{k}={v}" for k, v in kw.items()), flush=True)


def start_workers(r, n, env=None):
    names = []
    for i in range(n):
        name = f"w{i + 1}"
        r.role("worker", name, {**LOAD_ENV, **(env or {})})
        names.append(name)
    for name in names:
        wait_for(f"{name} ready", 90, lambda n=name: r.http(n, "/readyz")[0] == 200)
    return names


def start_ingress(r, n=1, env=None):
    names = []
    for i in range(n):
        name = f"in{i + 1}"
        r.role("ingress", name, {**LOAD_ENV, **(env or {})})
        names.append(name)
    for name in names:
        wait_for(f"{name} ready", 90, lambda n=name: r.http(n, "/readyz")[0] == 200)
    return names


def post_all(r, ingresses, jobs, threads=16, retry=False):
    """Post every (id, art, secs) job. Returns {id: (status, seconds, posted_at)}. With retry, a
    refusal or a dead ingress is retried on the next one, as a load balancer would."""
    out = {}

    def one(i, spec_):
        jid, art, secs = spec_
        body = r.job(jid, art, secs)
        t0 = time.time()
        code, tries = 0, 0
        while True:
            code = r.post(ingresses[(i + tries) % len(ingresses)], body)
            tries += 1
            if code == 202 or not retry or tries > 60:
                break
            time.sleep(0.25)
        return jid, (code, time.time() - t0, t0)

    with cf.ThreadPoolExecutor(threads) as ex:
        for jid, res in ex.map(lambda a: one(*a), enumerate(jobs)):
            out[jid] = res
    return out


def wait_callbacks(r, ids, within):
    wait_for(f"{len(ids)} callbacks", within, lambda: all(r.sink.got(i) for i in ids), every=0.5)


def callback_times(r, ids):
    return {i: r.sink.got(i)[0][3] for i in ids if r.sink.got(i)}


# ---- scenarios ------------------------------------------------------------------------

def burst(r):
    """Burst: 100 jobs for every slot, posted as fast as the sender can. Every one gets 202, none is refused, the queue drains."""
    (_,) = start_ingress(r)
    workers = start_workers(r, 2)
    n = 100 * SLOTS * len(workers)
    ids = [f"bu{i}" for i in range(n)]
    t0 = time.time()
    res = post_all(r, ["in1"], [(i, "clean", 0) for i in ids], threads=16)
    posting = time.time() - t0
    codes = [c for c, _, _ in res.values()]
    refused = sum(1 for c in codes if c != 202)
    lat = [s * 1000 for _, s, _ in res.values()]
    record("burst", jobs=n, slots=SLOTS * len(workers), refused=refused, post_seconds=posting, accepted_per_second=n / posting,
           admission_p50_ms=pct(lat, 50), admission_p99_ms=pct(lat, 99))
    wait_callbacks(r, ids, 300)
    done = max(callback_times(r, ids).values()) - t0
    record("burst", drained_seconds=done, finished_per_second=n / done)
    expect(refused == 0, f"{refused} jobs were refused")


def admission_latency(r):
    """Admission latency at a steady rate, with the queue filling: p99 of the time ingress takes to accept a job."""
    (_,) = start_ingress(r)
    rate, seconds = 100, 10
    ids = [f"al{i}" for i in range(rate * seconds)]
    lat, t0 = [], time.time()
    for i, jid in enumerate(ids):
        due = t0 + i / rate
        time.sleep(max(0.0, due - time.time()))
        s = time.time()
        code = r.post("in1", r.job(jid, "clean", 0))
        lat.append((time.time() - s) * 1000)
        expect(code == 202, f"{jid}: status {code}")
    record("admission_latency", rate_per_second=rate, jobs=len(ids), p50_ms=pct(lat, 50), p99_ms=pct(lat, 99), max_ms=max(lat))


def scaling(r):
    """Throughput as workers are added: at least 85% of the added workers at each doubling."""
    (_,) = start_ingress(r)
    prev = None
    for n in (1, 2, 4):
        r.sink.reset()
        r.vcli("FLUSHALL")
        names = start_workers(r, n)
        jobs = 15 * SLOTS * n  # fifteen seconds of work for every slot
        ids = [f"sc{n}-{i}" for i in range(jobs)]
        t0 = time.time()
        post_all(r, ["in1"], [(i, "clean", JOB_SECONDS) for i in ids], threads=16)
        wait_callbacks(r, ids, 300)
        t = max(callback_times(r, ids).values()) - t0
        thr = jobs / t
        eff = thr / (2 * prev) if prev else 1.0
        record("scaling", **{f"workers_{n}_jobs_per_second": thr, f"workers_{n}_efficiency": eff})
        prev = thr
        for name in names:
            r.remove(name)
    eff = [RESULTS["scaling"][f"workers_{n}_efficiency"] for n in (2, 4)]
    expect(min(eff) >= 0.85, f"efficiency per doubling {eff}, want at least 0.85 (the rig may have saturated)")


def sustained(r):
    """Sustained load at 80% of capacity: queue wait p95 under 30 seconds and no growth in the backlog."""
    (_,) = start_ingress(r)
    workers = start_workers(r, 2)
    capacity = len(workers) * SLOTS / JOB_SECONDS
    rate = 0.8 * capacity
    seconds = int(os.environ.get("SUSTAIN_SECONDS", "120"))
    ids = [f"su{i}" for i in range(int(rate * seconds))]
    posted = {}
    t0 = time.time()
    for i, jid in enumerate(ids):
        due = t0 + i / rate
        time.sleep(max(0.0, due - time.time()))
        posted[jid] = time.time()
        r.post("in1", r.job(jid, "clean", JOB_SECONDS))
    wait_callbacks(r, ids, 120)
    ct = callback_times(r, ids)
    # A job takes about JOB_SECONDS to download; what is left of its time is waiting. Never below 0.
    wait = [max(0.0, ct[i] - posted[i] - JOB_SECONDS) for i in ids]
    half = len(ids) // 2
    first, second = statistics.mean(wait[:half]), statistics.mean(wait[half:])
    record("sustained", seconds=seconds, rate_per_second=rate, capacity_per_second=capacity, queue_wait_p50_s=pct(wait, 50),
           queue_wait_p95_s=pct(wait, 95), mean_wait_first_half_s=first, mean_wait_second_half_s=second)
    expect(pct(wait, 95) < 30, f"queue wait p95 {pct(wait, 95):.1f}s")
    expect(second < first + 5, f"the backlog grew: mean wait {first:.1f}s then {second:.1f}s")


def mixed_sizes(r):
    """Mixed sizes: a few large artefacts do not hold every slot; small jobs keep flowing."""
    (_,) = start_ingress(r)
    (w,) = start_workers(r, 1, {"CHITOND_HEAVY_THRESHOLD": "1M", "CHITOND_HEAVY_DEFER": "5s"})
    big = [f"mxbig{i}" for i in range(4)]
    post_all(r, ["in1"], [(i, "big", 25) for i in big])  # 12 MB each, 25 seconds
    time.sleep(3)
    small = [f"mxs{i}" for i in range(100)]
    t0 = time.time()
    post_all(r, ["in1"], [(i, "clean", 0) for i in small])
    peak = 0.0
    while not all(r.sink.got(i) for i in small) and time.time() - t0 < 60:
        peak = max(peak, r.metric(w, "chitond_heavy_jobs_running") or 0)
        time.sleep(0.2)
    took = time.time() - t0
    big_done = sum(1 for i in big if r.sink.got(i))
    record("mixed_sizes", small_jobs=len(small), small_seconds=took, heavy_running_peak=peak, large_finished_meanwhile=big_done)
    expect(all(r.sink.got(i) for i in small), "small jobs did not finish while large ones ran")
    expect(took < 20, f"small jobs took {took:.0f}s behind large ones")
    expect(peak <= 1, f"{peak} heavy jobs at once with one heavy slot")
    wait_callbacks(r, big, 240)
    expect(all(len(r.sink.got(i)) == 1 for i in big), "a large job was reported other than once")


def worker_kill(r):
    """Worker kill: half the workers killed mid-burst. No job is lost; every killed job finishes once its lease lapses."""
    (_,) = start_ingress(r)
    workers = start_workers(r, 4)
    n = 50 * SLOTS * len(workers)
    ids = [f"wk{i}" for i in range(n)]
    post_all(r, ["in1"], [(i, "clean", JOB_SECONDS) for i in ids])
    time.sleep(6)
    for name in workers[:2]:
        r.kill(name)
    t0 = time.time()
    wait_callbacks(r, ids, 400)
    dup = [i for i in ids if len(r.sink.got(i)) > 1]
    record("worker_kill", jobs=n, killed_workers=2, recovered_seconds=time.time() - t0, jobs_reported_twice=len(dup))
    expect(len(dup) <= 2 * SLOTS, f"{len(dup)} jobs were reported more than once; at most the {2 * SLOTS} that were running can be")


def ingress_kill(r):
    """Ingress kill: one of two ingress pods killed mid-burst. Every accepted job finishes."""
    ing = start_ingress(r, 2)
    start_workers(r, 2)
    ids = [f"ik{i}" for i in range(600)]

    def killer():
        time.sleep(1.0)
        r.kill("in1")
    with cf.ThreadPoolExecutor(1) as ex:
        ex.submit(killer)
        res = post_all(r, ing, [(i, "clean", 0) for i in ids], threads=8, retry=True)
    accepted = [i for i, (c, _, _) in res.items() if c == 202]
    wait_callbacks(r, accepted, 200)
    record("ingress_kill", jobs=len(ids), accepted=len(accepted))
    expect(len(accepted) == len(ids), f"{len(ids) - len(accepted)} jobs were never accepted")


def valkey_restart(r):
    """Valkey restart under load: ingress answers 503 for the gap, running jobs complete, the backlog drains."""
    (_,) = start_ingress(r)
    start_workers(r, 2)
    first = [f"vr{i}" for i in range(300)]
    post_all(r, ["in1"], [(i, "clean", JOB_SECONDS) for i in first])
    time.sleep(2)  # past the append-only file's sync interval
    t0 = time.time()
    sh("restart", "-t", "10", f"{RUN}-valkey")
    wait_for("Valkey", 60, lambda: r.vcli("PING", check=False).stdout.strip() == "PONG")
    gap = time.time() - t0
    second = [f"vs{i}" for i in range(100)]
    post_all(r, ["in1"], [(i, "clean", 0) for i in second], retry=True)
    wait_callbacks(r, first + second, 300)
    dup = [i for i in first + second if len(r.sink.got(i)) != 1]
    record("valkey_restart", gap_seconds=gap, jobs=len(first) + len(second), jobs_not_reported_once=len(dup))
    expect(not dup, f"{len(dup)} jobs not reported exactly once")


def memory(r):
    """Memory: what a waiting job and a finished job cost in the queue's Valkey, and a cache entry."""
    (_,) = start_ingress(r)
    used = lambda: int(re.search(r"used_memory:(\d+)", r.vcli("INFO", "memory").stdout).group(1))
    base = used()
    n = 3000
    waiting = [f"mw{i}" for i in range(n)]
    post_all(r, ["in1"], [(i, "clean", 0) for i in waiting], threads=16)
    per_waiting = (used() - base) / n
    start_workers(r, 1)
    wait_callbacks(r, waiting, 400)
    time.sleep(2)
    per_finished = (used() - base) / n
    record("memory", jobs=n, bytes_per_waiting_job=per_waiting, bytes_per_finished_job=per_finished,
           finished_jobs_per_day_in_256mb=int(256 * 2**20 / per_finished))


def cache_hit_rate(r):
    """Cache: the same artefacts posted ten times. Nine in ten are served from the cache with no scan."""
    r.cache_valkey()
    (_,) = start_ingress(r)
    (w,) = start_workers(r, 1, rig_mod.CACHE_ENV)
    names = 200
    cache_used = lambda: int(re.search(r"used_memory:(\d+)", sh("exec", f"{RUN}-vcache", "valkey-cli", "-a", PASSWORD, "--no-auth-warning", "INFO", "memory").stdout).group(1))
    empty = cache_used()
    for rnd in range(10):
        ids = [f"ch{rnd}-{i}" for i in range(names)]
        post_all(r, ["in1"], [(j, f"clean-{i}", 0) for i, j in enumerate(ids)])
        wait_callbacks(r, ids, 200)
    hits = r.metric(w, 'chitond_cache_lookups_total{result="hit"}')
    misses = r.metric(w, 'chitond_cache_lookups_total{result="miss"}')
    record("cache", artefacts=names, rounds=10, hits=hits, misses=misses, hit_ratio=hits / (hits + misses),
           cache_bytes_per_entry=(cache_used() - empty) / names)
    expect(hits / (hits + misses) >= 0.89, f"hit ratio {hits / (hits + misses):.2f}")


SCENARIOS = {"burst": burst, "latency": admission_latency, "scaling": scaling, "sustained": sustained, "mixed": mixed_sizes,
             "worker_kill": worker_kill, "ingress_kill": ingress_kill, "valkey_restart": valkey_restart,
             "memory": memory, "cache": cache_hit_rate}


def rig_description():
    cpu = os.cpu_count()
    mem = ""
    try:
        mem = f"{int(re.search(r'MemTotal:\s+(\d+)', open('/proc/meminfo').read()).group(1)) // 1024} MiB"
    except OSError:
        pass
    ver = sh("version", "--format", "{{.Server.Version}} {{.Server.Arch}}", check=False).stdout.strip()
    return f"{platform.machine()}, {cpu} CPUs, {mem} memory, Docker {ver}, one shared ClamAV, Python sender"


def write_baseline(path, results, status, rig):
    lines = ["# Load test baseline", "",
             "Recorded by `python3 deploy/load/run.py --record`. The numbers describe the machine and rig below: one Docker host, one shared",
             "engine, a Python sender and receiver. They are a baseline to compare a later run on the same machine against, not a capacity figure",
             "for a cluster. KEDA scaling out and back in needs a cluster and is not run here (see CONTRIBUTING.md).", "",
             f"- Recorded: {time.strftime('%Y-%m-%d', time.gmtime())}", f"- Rig: {rig}", f"- Slots per worker: {SLOTS}; a slow job takes {JOB_SECONDS} s", ""]
    for name, kv in results.items():
        lines += [f"## {name}", "", f"Result: {status.get(name, '')}", "", "| Measure | Value |", "|---|---|"]
        for k, v in kv.items():
            lines.append(f"| {k.replace('_', ' ')} | {v:.4g} |" if isinstance(v, float) else f"| {k.replace('_', ' ')} | {v} |")
        lines.append("")
    open(path, "w").write("\n".join(lines))


def main():
    args = sys.argv[1:]
    out = None
    if "--record" in args:
        i = args.index("--record")
        out = args[i + 1]
        del args[i:i + 2]
    todo = [n for n in SCENARIOS if not args or n in args]
    if args and len(todo) != len(args):
        sys.exit(f"unknown scenario in {args}; have {list(SCENARIOS)}")
    if not os.environ.get("SKIP_BUILD"):
        print(f"== building {rig_mod.IMAGE}", flush=True)
        subprocess.run(["docker", "build", "-q", "-t", rig_mod.IMAGE, rig_mod.ROOT], check=True, stdout=subprocess.DEVNULL)
    r = Rig()
    status = {}
    try:
        r.up()
        for name in todo:
            fn = SCENARIOS[name]
            print(f"== {name}: {(fn.__doc__ or '').strip()}", flush=True)
            t = time.time()
            try:
                r.flush()
                for c in list(r.ports):
                    r.remove(c)
                if sh("inspect", "-f", "{{.State.Running}}", f"{RUN}-vcache", check=False).stdout.strip() == "true":
                    sh("rm", "-f", "-v", f"{RUN}-vcache", check=False)
                fn(r)
                status[name] = "ok"
            except (Fail, RuntimeError) as e:
                status[name] = f"FAIL: {e}"
                print(f"   FAIL: {e}", flush=True)
            print(f"   ({time.time() - t:.0f}s)", flush=True)
        rig = rig_description()
    finally:
        r.done()
    print("\n== summary")
    for n in todo:
        print(f"{'ok  ' if status[n] == 'ok' else 'FAIL'} {n:16s} {'' if status[n] == 'ok' else status[n]}")
    print(f"rig: {rig}")
    print(json.dumps(RESULTS, indent=1))
    if out:
        write_baseline(out, RESULTS, status, rig)
    sys.exit(0 if all(v == "ok" for v in status.values()) else 1)


if __name__ == "__main__":
    main()
