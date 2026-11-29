#!/usr/bin/env python3
"""Failure injection: provoke the rows of the failure-handling table against the built image.

Starts the image's ingress and workers beside a Valkey and a ClamAV, with this script
as the artefact host and the callback receiver, then kills, stops and restarts parts
and checks what the system did. Run it before a release, not on every change:

    python3 deploy/failure/run.py              # build the image, run every scenario
    python3 deploy/failure/run.py worker_kill  # one scenario, by name
    SKIP_BUILD=1 python3 deploy/failure/run.py # reuse an image built earlier (IMAGE=...)

Needs Docker and python3 (standard library only). The containers reach this script's
servers through host.docker.internal. Every scenario names the row it provokes.
"""
import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
IMAGE = os.environ.get("IMAGE", "chitond:failure")
VALKEY_IMAGE = "valkey/valkey:7.2-alpine"
ENGINE_IMAGE = "clamav/clamav-debian:stable"
RUN = f"fi{os.getpid()}"
NET = f"chiton-{RUN}"
SECRET = "failure-test-secret-0123456789-abcdefgh"
PASSWORD = "failure-test-password"
LEASE = 30  # the smallest the start-up rules allow, in seconds


def sh(*args, check=True, input=None, timeout=300):
    r = subprocess.run(["docker", *args], capture_output=True, text=True, input=input, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)}: {r.stderr.strip() or r.stdout.strip()}")
    return r


class Fail(Exception):
    pass


def expect(cond, what):
    if not cond:
        raise Fail(what)


def wait_for(what, within, cond, every=0.25):
    deadline = time.time() + within
    while time.time() < deadline:
        v = cond()
        if v:
            return v
        time.sleep(every)
    raise Fail(f"timed out after {within}s waiting for {what}")


# ---- the artefact host and the callback receiver -------------------------------------

class Sink:
    """Serves artefacts and records callbacks. /art/<kind>?s=<seconds> streams slowly."""

    def __init__(self):
        self.lock = threading.Lock()
        self.fetches = {}      # artefact name -> count
        self.callbacks = []    # (job id, authorization, body, time received)
        self.by_job = {}       # job id -> its callbacks
        self.mode = "ok"       # what a callback gets: ok, 503, drop
        sink = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_GET(self):
                name = self.path.split("?")[0]
                q = dict(re.findall(r"[?&]([^=&]+)=([^&]*)", self.path))
                with sink.lock:
                    sink.fetches[name] = sink.fetches.get(name, 0) + 1
                if "clean" in name:  # distinct content for each name, so each has its own digest
                    body = (b"clean content of " + name.encode() + b"\n") * 16
                elif "big" in name:
                    body = b"y" * 262144
                else:
                    body = b"x" * 100 + b"CHITONSCAN-TEST-MARKER-7f3a9c41" + b"y" * 100
                secs = float(q.get("s", "0"))
                self.send_response(200)
                self.send_header("Content-Length", str(len(body) * max(1, int(secs * 2)) if secs else len(body)))
                self.end_headers()
                try:
                    if secs:
                        for _ in range(max(1, int(secs * 2))):
                            self.wfile.write(body)
                            self.wfile.flush()
                            time.sleep(0.5)
                    else:
                        self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                data = self.rfile.read(n).decode()
                with sink.lock:
                    mode = sink.mode
                    if mode == "ok":
                        cb = (self.path.rsplit("/", 1)[-1], self.headers.get("Authorization", ""), data, time.time())
                        sink.callbacks.append(cb)
                        sink.by_job.setdefault(cb[0], []).append(cb)
                if mode == "drop":
                    self.connection.close()
                    return
                code = 200 if mode == "ok" else 503
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()

        class Quiet(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass  # a killed worker drops its connection mid-response: expected

        self.srv = Quiet(("0.0.0.0", 0), H)
        self.srv.daemon_threads = True
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def url(self, path):
        return f"http://host.docker.internal:{self.port}{path}"

    def got(self, job):
        with self.lock:
            return list(self.by_job.get(job, ()))

    def fetched(self, name):
        with self.lock:
            return self.fetches.get(name, 0)

    def reset(self):
        with self.lock:
            self.fetches.clear()
            self.callbacks.clear()
            self.by_job.clear()
            self.mode = "ok"


# ---- the rig -------------------------------------------------------------------------

class Rig:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="chiton-fi-")
        os.chmod(self.dir, 0o755)
        self.sink = Sink()
        self.started = []
        self.ports = {}

    def file(self, name, content):
        p = os.path.join(self.dir, name)
        with open(p, "w") as f:
            f.write(content)
        os.chmod(p, 0o644)

    def up(self):
        sh("network", "create", NET)
        self.file("pw", PASSWORD)
        self.file("keys", "1:" + base64.b64encode(secrets.token_bytes(32)).decode())
        self.file("consumers", json.dumps([{"name": "entrepot", "secret": SECRET}]))
        self.valkey()
        self.engine()

    def valkey(self):
        sh("run", "-d", "--name", f"{RUN}-valkey", "--network", NET, "--network-alias", "valkey", VALKEY_IMAGE,
           "valkey-server", "--requirepass", PASSWORD, "--appendonly", "yes", "--maxmemory-policy", "noeviction",
           "--maxmemory", "256mb")
        self.started.append(f"{RUN}-valkey")
        wait_for("Valkey", 30, lambda: self.vcli("PING", check=False).stdout.strip() == "PONG")

    def engine(self):
        name = f"{RUN}-clamd"
        sh("create", "--name", name, "--network", NET, "--network-alias", "clamd", ENGINE_IMAGE,
           "clamd", "--foreground", "-c", "/clamd.conf")
        testdata = os.path.join(ROOT, "internal", "engine", "testdata")
        sh("cp", os.path.join(testdata, "clamd.conf"), f"{name}:/clamd.conf")
        sh("cp", os.path.join(testdata, "db"), f"{name}:/db")
        sh("start", name)
        self.started.append(name)
        wait_for("the engine", 90, lambda: sh("exec", name, "clamdscan", "--config-file=/clamd.conf", "--ping", "1:1", check=False).returncode == 0)

    def cache_valkey(self):
        """The verdict cache's own Valkey: no persistence, least recently used out first."""
        name = f"{RUN}-vcache"
        sh("run", "-d", "--name", name, "--network", NET, "--network-alias", "vcache", VALKEY_IMAGE,
           "valkey-server", "--requirepass", PASSWORD, "--save", "", "--appendonly", "no",
           "--maxmemory", "64mb", "--maxmemory-policy", "allkeys-lru")
        self.started.append(name)
        wait_for("the cache's Valkey", 30, lambda: sh("exec", name, "valkey-cli", "-a", PASSWORD, "--no-auth-warning", "PING", check=False).stdout.strip() == "PONG")

    def engine_up(self):
        name = f"{RUN}-clamd"
        sh("start", name)
        wait_for("the engine", 90, lambda: sh("exec", name, "clamdscan", "--config-file=/clamd.conf", "--ping", "1:1", check=False).returncode == 0)

    def vcli(self, *args, check=True):
        return sh("exec", f"{RUN}-valkey", "valkey-cli", "-a", PASSWORD, "--no-auth-warning", *args, check=check)

    def role(self, role, name, env=None, publish=True):
        cname = f"{RUN}-{name}"
        e = {
            "CHITOND_ROLE": role, "CHITOND_LISTEN": ":8080", "CHITOND_VALKEY_ADDR": "valkey:6379",
            "CHITOND_VALKEY_USER": "default", "CHITOND_VALKEY_PASSWORD_FILE": "/cfg/pw",
            "CHITOND_SEAL_KEYS_FILE": "/cfg/keys", "CHITOND_CONSUMERS_FILE": "/cfg/consumers",
            "CHITOND_CLAMD_ADDR": "tcp://clamd:3310", "CHITOND_SCAN_MODE": "stream", "CHITOND_WORK_DIR": "/work",
            "CHITOND_DENY_NETS": "169.254.0.0/16", "CHITOND_MAX_FILE_BYTES": "200M", "CHITOND_CHUNK_SIZE": "100M",
            "CHITOND_CHUNK_OVERLAP": "16M", "CHITOND_STREAM_CHUNK": "64M", "CHITOND_STREAM_WHOLE_MAX": "150M",
            "CHITOND_MAX_TOTAL_BYTES": "256M", "CHITOND_LEASE": f"{LEASE}s", "CHITOND_REAP_INTERVAL": "2s",
            "CHITOND_JOB_TIMEOUT": "10m", "CHITOND_SHUTDOWN_GRACE": "3s", "CHITOND_BLOCK": "500ms",
            "CHITOND_STOP_DELAY": "0s", "CHITOND_SLOTS": "4",
        }
        e.update(env or {})
        args = ["run", "-d", "--name", cname, "--network", NET, "--add-host", "host.docker.internal:host-gateway",
                "--tmpfs", "/work:rw,mode=1777,size=1g", "-v", f"{self.dir}:/cfg:ro"]
        if publish:
            args += ["-p", "127.0.0.1::8080"]
        for k, v in e.items():
            args += ["-e", f"{k}={v}"]
        sh(*args, IMAGE)
        self.started.append(cname)
        if publish:
            out = sh("port", cname, "8080/tcp").stdout.strip().splitlines()[0]
            self.ports[name] = int(out.rsplit(":", 1)[1])
        return cname

    def worker(self, name, env=None):
        self.role("worker", name, env)
        wait_for(f"{name} ready", 60, lambda: self.http(name, "/readyz")[0] == 200)

    def ingress(self, name, env=None):
        self.role("ingress", name, env)
        wait_for(f"{name} ready", 60, lambda: self.http(name, "/readyz")[0] == 200)

    def http(self, name, path):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.ports[name]}{path}", timeout=3) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()
        except Exception as e:  # connection refused while it is down
            return 0, str(e)

    def metric(self, name, prefix):
        """The sum of the samples of a metric whose line starts with prefix."""
        code, body = self.http(name, "/metrics")
        if code != 200:
            return None
        return sum(float(line.rsplit(" ", 1)[1]) for line in body.splitlines() if line.startswith(prefix))

    def logs(self, name):
        r = sh("logs", f"{RUN}-{name}", check=False)
        return r.stdout + r.stderr

    def kill(self, name):
        sh("kill", f"{RUN}-{name}")

    def stop(self, name, t=30):
        sh("stop", "-t", str(t), f"{RUN}-{name}", timeout=t + 60)

    def remove(self, name):
        sh("rm", "-f", f"{RUN}-{name}", check=False)
        self.ports.pop(name, None)

    def job(self, job_id, art, secs=0):
        body = json.dumps({
            "type": "scan", "jobId": job_id, "scanner": "chitonscan", "repository": "repo",
            "component": {"name": "lodash", "version": "4.17.20", "format": "npm"},
            "artifactUrl": self.sink.url(f"/art/{art}?s={secs}&token=SENTINEL-TOKEN"),
            "callbackUrl": self.sink.url(f"/cb/{job_id}"), "token": f"tok-{job_id}",
            "expiresAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3600)),
        }).encode()
        return body

    def post(self, ingress, body):
        sig = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
        req = urllib.request.Request(f"http://127.0.0.1:{self.ports[ingress]}/v1/webhook", data=body,
                                     headers={"X-Entrepot-Signature": "sha256=" + sig})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return 0

    def flush(self):
        for n in [n for n in list(self.ports) if n != "x"]:
            self.remove(n)
        self.vcli("FLUSHALL")
        self.sink.reset()

    def done(self):
        for c in reversed(self.started):
            sh("rm", "-f", "-v", c, check=False)
        sh("network", "rm", NET, check=False)
        shutil.rmtree(self.dir, ignore_errors=True)


# ---- the scenarios -------------------------------------------------------------------
# Each is named after the failure-handling row it provokes.

def worker_kill(r):
    """Workers: a worker dies mid-job. The lease lapses, the reaper requeues, another worker finishes it, once."""
    r.worker("w1")
    r.ingress("in1")
    expect(r.post("in1", r.job("kill1", "clean", secs=40)) == 202, "job not accepted")
    wait_for("the fetch to start", 30, lambda: r.sink.fetched("/art/clean") >= 1)
    r.kill("w1")
    r.worker("w2")
    # The slow artefact is fetched again by the second worker; make it quick for that attempt.
    wait_for("the lease to lapse and the job to be taken again", LEASE + 60, lambda: r.sink.fetched("/art/clean") >= 2)
    wait_for("the callback", 150, lambda: r.sink.got("kill1"))
    time.sleep(3)
    expect(len(r.sink.got("kill1")) == 1, f"callbacks: {len(r.sink.got('kill1'))}")
    expect(r.metric("w2", "chitond_requeued_total") >= 1, "the reaper's requeue was not counted")


def worker_stop(r):
    """Workers: stopped (rolled or scaled in). It hands the job back without counting an attempt; another worker finishes it."""
    r.worker("w1")
    r.ingress("in1")
    expect(r.post("in1", r.job("stop1", "clean", secs=60)) == 202, "job not accepted")
    wait_for("the fetch to start", 30, lambda: r.sink.fetched("/art/clean") >= 1)
    r.stop("w1", t=30)
    out = sh("inspect", "-f", "{{.State.ExitCode}}", f"{RUN}-w1").stdout.strip()
    expect(out == "0", f"w1 exit code {out}")
    expect('"event":"process.stopped"' in r.logs("w1"), "w1 did not log process.stopped")
    rec = r.vcli("--raw", "HGETALL", "chiton:job:" + job_key("entrepot", "stop1")).stdout.split("\n")
    d = dict(zip(rec[0::2], rec[1::2]))
    expect(d.get("yields") == "1" and d.get("state") == "queued" and d.get("attempts") == "0", f"record after the stop: {d}")
    r.worker("w2")
    wait_for("the callback", 150, lambda: r.sink.got("stop1"))
    expect(len(r.sink.got("stop1")) == 1, "callback count")


def valkey_restart(r):
    """Valkey: restarts. Ingress answers 503 for the gap; running and queued jobs are kept and finish; none twice."""
    r.worker("w1")
    r.ingress("in1")
    ids = [f"vr{i}" for i in range(12)]
    for i in ids:
        expect(r.post("in1", r.job(i, "clean", secs=2)) == 202, f"{i} not accepted")
    time.sleep(2)  # past the append-only file's sync interval
    sh("restart", "-t", "10", f"{RUN}-valkey")
    wait_for("Valkey", 30, lambda: r.vcli("PING", check=False).stdout.strip() == "PONG")
    wait_for("every callback", 180, lambda: all(r.sink.got(i) for i in ids))
    time.sleep(3)
    dup = [i for i in ids if len(r.sink.got(i)) != 1]
    expect(not dup, f"jobs with other than one callback: {dup}")
    expect(r.post("in1", r.job("vr-after", "clean")) == 202, "ingress did not recover")
    wait_for("the job after the restart", 60, lambda: r.sink.got("vr-after"))


def valkey_down_ingress(r):
    """Valkey: down. Ingress answers 503 (admissions unavailable) and recovers when it returns."""
    r.ingress("in1")
    sh("stop", "-t", "5", f"{RUN}-valkey")
    wait_for("503 while Valkey is down", 30, lambda: r.post("in1", r.job("vd1", "clean")) == 503)
    sh("start", f"{RUN}-valkey")
    wait_for("Valkey", 30, lambda: r.vcli("PING", check=False).stdout.strip() == "PONG")
    wait_for("202 again", 60, lambda: r.post("in1", r.job("vd2", "clean")) == 202)


def engine_down_short(r):
    """The scan engine: unreachable for a few seconds, then back. The job waits and succeeds."""
    r.worker("w1")
    r.ingress("in1")
    sh("stop", "-t", "2", f"{RUN}-clamd")
    expect(r.post("in1", r.job("es1", "clean")) == 202, "job not accepted")
    time.sleep(6)
    r.engine_up()
    wait_for("the callback", 120, lambda: r.sink.got("es1"))
    body = r.sink.got("es1")[0][2]
    expect('"findings":[]' in body and "error" not in body, f"callback body {body}")


def engine_down_long(r):
    """The scan engine: unreachable for over a minute. The job is handed back with no attempt counted and the worker reports not ready; the job is scanned when the engine is back."""
    r.worker("w1")
    r.ingress("in1")
    sh("stop", "-t", "2", f"{RUN}-clamd")
    expect(r.post("in1", r.job("el1", "clean")) == 202, "job not accepted")
    wait_for("the worker to report not ready", 150, lambda: r.http("w1", "/readyz")[0] == 503)
    expect(not r.sink.got("el1"), "the sender was told something while the engine was down")
    r.engine_up()
    wait_for("the worker to be ready again", 90, lambda: r.http("w1", "/readyz")[0] == 200)
    wait_for("the first job's clean callback", 90, lambda: r.sink.got("el1") and '"findings":[]' in r.sink.got("el1")[0][2])
    expect(r.post("in1", r.job("el2", "clean")) == 202, "job not accepted after recovery")
    wait_for("a clean callback after recovery", 60, lambda: r.sink.got("el2") and '"findings":[]' in r.sink.got("el2")[0][2])


def callback_unreachable(r):
    """Senders: the callback address cannot be reached. Retried, then undelivered; sent again, it delivers the kept verdict with no rescan."""
    r.worker("w1")
    r.ingress("in1")
    r.sink.mode = "503"
    expect(r.post("in1", r.job("cu1", "bad")) == 202, "job not accepted")
    key = job_key("entrepot", "cu1")
    wait_for("the undelivered marker", 60, lambda: r.vcli("EXISTS", "chiton:undel:" + key).stdout.strip() == "1")
    expect(r.metric("w1", 'chitond_callbacks_total{outcome="failed"}') == 1, "failed callback not counted")
    fetched = r.sink.fetched("/art/bad")
    r.sink.mode = "ok"
    expect(r.post("in1", r.job("cu1", "bad")) == 202, "the resend was not accepted")
    wait_for("the callback after the resend", 60, lambda: r.sink.got("cu1"))
    expect('"vulnId":"ChitonScan.Test.Marker.UNOFFICIAL"' in r.sink.got("cu1")[0][2], f"body {r.sink.got('cu1')[0][2]}")
    expect(r.sink.fetched("/art/bad") == fetched, "the artefact was fetched again")
    for needle in ("SENTINEL-TOKEN", "tok-cu1", "host.docker.internal"):
        for n in ("w1", "in1"):
            expect(needle not in r.logs(n), f"{n} logged {needle}")


def ingress_kill(r):
    """Ingress: a pod dies. Jobs it accepted are not lost."""
    r.worker("w1")
    r.ingress("in1")
    ids = [f"ik{i}" for i in range(10)]
    for i in ids:
        expect(r.post("in1", r.job(i, "clean", secs=1)) == 202, f"{i} not accepted")
    r.kill("in1")
    wait_for("every callback", 120, lambda: all(r.sink.got(i) for i in ids))
    expect(all(len(r.sink.got(i)) == 1 for i in ids), "a job was reported other than once")


def seal_key_missing(r):
    """Ingress, workers: a seal key is missing. The process refuses to start and the log names the rule."""
    for role in ("ingress", "worker"):
        name = f"sk-{role}"
        r.role(role, name, {"CHITOND_SEAL_KEYS_FILE": "/cfg/no-such-keys"}, publish=False)
        wait_for(f"{role} to exit", 30, lambda: sh("inspect", "-f", "{{.State.Running}}", f"{RUN}-{name}").stdout.strip() == "false")
        code = sh("inspect", "-f", "{{.State.ExitCode}}", f"{RUN}-{name}").stdout.strip()
        expect(code == "1", f"{role} exit code {code}")
        expect("rule 1" in r.logs(name), f"{role} log does not name the rule:\n{r.logs(name)}")


def memory_ceiling(r):
    """Valkey: memory above the ceiling. New jobs get 503; a repeat of a queued job gets 202; nothing is evicted."""
    r.ingress("in1")  # no worker: jobs stay queued
    used = lambda: int(re.search(r"used_memory:(\d+)", r.vcli("INFO", "memory").stdout).group(1))
    limit = used() + 600_000
    r.vcli("CONFIG", "SET", "maxmemory", str(limit))
    # Fill Valkey. Ingress reads the memory every 15 seconds, so the refusal can come while this
    # loop is still filling (a slow host) or after it has finished (a fast one): take either.
    refused_id, sent = None, 0
    while refused_id is None and used() < 0.85 * limit:
        code = r.post("in1", r.job(f"mc{sent}", "clean"))
        if code == 503:
            refused_id = f"mc{sent}"
        else:
            expect(code == 202, f"job {sent}: status {code}")
            sent += 1
            expect(sent < 20000, "memory did not fill")
    n = 0
    while refused_id is None:
        n += 1
        expect(n < 400, "no new job was refused after memory filled")
        if r.post("in1", r.job(f"mc-new{n}", "clean")) == 503:
            refused_id = f"mc-new{n}"
        else:
            time.sleep(0.1)
    expect(r.metric("in1", 'chitond_admissions_total{result="memory"}') >= 1, "the refusal was not counted as memory")
    expect(r.post("in1", r.job("mc0", "clean")) == 202, "a repeat of a queued job was refused")
    expect(r.vcli("EXISTS", "chiton:job:" + job_key("entrepot", "mc0")).stdout.strip() == "1", "a job record was lost")
    expect(r.vcli("EXISTS", "chiton:job:" + job_key("entrepot", refused_id)).stdout.strip() == "0", "a refused job was stored")
    r.vcli("CONFIG", "SET", "maxmemory", "256mb")


CACHE_ENV = {"CHITOND_CACHE_ADDR": "vcache:6379", "CHITOND_CACHE_USER": "default", "CHITOND_CACHE_PASSWORD_FILE": "/cfg/pw"}


def verdict_cache(r):
    """The verdict cache: a repeat is served from it; losing it costs a rescan, never a job; the breaker closes when it returns."""
    r.cache_valkey()
    r.worker("w1", CACHE_ENV)
    r.ingress("in1")
    hits = lambda: r.metric("w1", 'chitond_cache_lookups_total{result="hit"}')
    for i in ("ca1", "ca2"):  # the same content from the same consumer, twice
        expect(r.post("in1", r.job(i, "bad")) == 202, f"{i} not accepted")
        wait_for(f"the callback of {i}", 60, lambda: r.sink.got(i))
    expect(hits() == 1, f"cache hits {hits()}")
    expect(r.sink.got("ca1")[0][2] == r.sink.got("ca2")[0][2], "the served verdict differs from the scan")
    # Lose the cache. Jobs still finish, as misses; after three failures the breaker opens.
    sh("stop", "-t", "2", f"{RUN}-vcache")
    for i in ("ca3", "ca4", "ca5", "ca6"):
        expect(r.post("in1", r.job(i, "bad")) == 202, f"{i} not accepted")
        wait_for(f"the callback of {i} with the cache down", 60, lambda: r.sink.got(i))
        expect('"vulnId"' in r.sink.got(i)[0][2], f"{i}: {r.sink.got(i)[0][2]}")
    wait_for("the breaker to open", 20, lambda: r.metric("w1", "chitond_cache_up") == 0)
    expect(r.http("w1", "/readyz")[0] == 200, "a down cache made the worker not ready")
    expect('"cache.down"' in r.logs("w1"), "no cache.down event")
    expect(r.metric("w1", "chitond_cache_errors_total") >= 3, "cache errors not counted")
    # It returns empty. After the 30-second pause a call is tried, the breaker closes, and a
    # repeat is served from the cache again once one scan has refilled it.
    sh("start", f"{RUN}-vcache")
    wait_for("the cache's Valkey", 30, lambda: sh("exec", f"{RUN}-vcache", "valkey-cli", "-a", PASSWORD, "--no-auth-warning", "PING", check=False).stdout.strip() == "PONG")
    time.sleep(31)
    before = hits()
    for i in ("ca7", "ca8"):
        expect(r.post("in1", r.job(i, "bad")) == 202, f"{i} not accepted")
        wait_for(f"the callback of {i}", 60, lambda: r.sink.got(i))
    wait_for("the breaker to close", 20, lambda: r.metric("w1", "chitond_cache_up") == 1)
    expect(hits() == before + 1, f"hits {before} then {hits()}")


def job_key(consumer, job_id):
    """The queue's key for a job: see queue.KeyOf (the first 16 bytes of the SHA-256 of 'consumer\\0jobId', in hex)."""
    return hashlib.sha256(f"{consumer}\x00{job_id}".encode()).hexdigest()[:32]


SCENARIOS = [worker_kill, worker_stop, valkey_restart, valkey_down_ingress, engine_down_short, engine_down_long,
             callback_unreachable, ingress_kill, seal_key_missing, memory_ceiling, verdict_cache]


def main():
    names = sys.argv[1:]
    todo = [s for s in SCENARIOS if not names or s.__name__ in names]
    if names and len(todo) != len(names):
        sys.exit(f"unknown scenario in {names}; have {[s.__name__ for s in SCENARIOS]}")
    if not os.environ.get("SKIP_BUILD"):
        print(f"== building {IMAGE}", flush=True)
        subprocess.run(["docker", "build", "-q", "-t", IMAGE, ROOT], check=True, stdout=subprocess.DEVNULL)
    rig = Rig()
    results = []
    try:
        rig.up()
        for s in todo:
            print(f"== {s.__name__}: {(s.__doc__ or '').strip()}", flush=True)
            started = time.time()
            try:
                rig.flush()
                s(rig)
                results.append((s.__name__, "ok", time.time() - started))
            except (Fail, RuntimeError) as e:
                results.append((s.__name__, f"FAIL: {e}", time.time() - started))
                print(f"   FAIL: {e}", flush=True)
            finally:
                # leave the engine and Valkey as every scenario expects to find them
                sh("start", f"{RUN}-valkey", check=False)
                if sh("inspect", "-f", "{{.State.Running}}", f"{RUN}-clamd", check=False).stdout.strip() != "true":
                    rig.engine_up()
    finally:
        rig.done()
    print("\n== summary")
    for n, r_, t in results:
        print(f"{'ok  ' if r_ == 'ok' else 'FAIL'} {n:22s} {t:5.0f}s  {'' if r_ == 'ok' else r_}")
    sys.exit(0 if all(r_ == "ok" for _, r_, _ in results) else 1)


if __name__ == "__main__":
    main()
