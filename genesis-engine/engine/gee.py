#!/usr/bin/env python3
"""Genesis Execution Engine (GEE) v0.1.

A job queue that lives in a directory of a git repository. `git push` atomicity is
the lock. The engine does all deterministic administration (claiming, hashing,
sealing, receipts); only the reasoning step is delegated to an executor.
Python 3 stdlib only, plus the `git` and `openssl` binaries.
"""
import argparse, datetime as dt, hashlib, hmac, io, json, os, random, re, secrets
import shutil, signal, socket, subprocess, sys, tarfile, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

SUBDIRS = ("requests", "claims", "attempts", "receipts", "artifacts", "bundles", "commitments",
           "released", "freezes", "ledger", "inbox", "kick")
ALLOWED_TYPES = ("codex_review_request", "ping", "analysis_task", "document_review_request", "seal_request",
                 "release_request", "synthetic_task")
EXCLUSIVE_TYPES = ("seal_request", "release_request")
EXECUTOR_TYPES = ("ping", "analysis_task", "document_review_request", "seal_request")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,80}$")
ORDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
CIPHER = "openssl aes-256-cbc pbkdf2 iter 200000 md sha256"
SCRUBBED_ENV = ("SEAL_MASTER_KEY", "REVIEW_TOKEN", "GEE_PASS", "GH_TOKEN", "GITHUB_TOKEN", "ENGINE_TOKEN", "DOORBELL_TOKEN",
                "CODEX_AUTH_JSON", "QUEUE_TOKEN")
ABANDONED = "abandoned (lease expired, worker presumed dead)"
STUB_TAG = "[STUB - not an OpenAI answer]"
STUB_MARKER = "GEE-STUB-SEALED-TEST-MARKER-5d1c"


class EngineFault(Exception):
    """The engine itself could not do its work (exit code non-zero)."""


class Superseded(Exception):
    """Our claim is no longer the live one; discard the result."""


class ExecError(Exception):
    """A retryable failed attempt (an attempt record is written)."""
    def __init__(self, code, message, exit_code=None, log_tail=None, outcome="error"):
        super().__init__(message)
        self.outcome = outcome
        self.diag = {"code": code, "message": message, "exit_code": exit_code, "log_tail": log_tail}


class JobFinal(Exception):
    """A final non-done result (blocked / failed); no retry."""
    def __init__(self, status, code, message, exit_code=None, log_tail=None, out=None, halt=False):
        super().__init__(message)
        self.status, self.out, self.halt = status, out or {}, halt
        self.diag = {"code": code, "message": message, "exit_code": exit_code, "log_tail": log_tail}


# ---------------------------------------------------------------- small helpers
def now():
    return dt.datetime.now(dt.timezone.utc)


def ts(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (t.microsecond // 1000)


def parse_ts(s):
    t = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_bytes(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def write_json(path, obj):
    write_bytes(path, (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode())


def log(msg):
    print("[gee] " + msg, file=sys.stderr, flush=True)


def new_id():
    return "Q" + now().strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)


def redact(text):
    key = os.environ.get("SEAL_MASTER_KEY")
    if key:
        text = text.replace(key, "[REDACTED]")
    text = re.sub(r"(?i)bearer\s+\S+", "Bearer [REDACTED]", text)
    text = re.sub(r"\b(sk-|gh[pousr]_|eyJ)[A-Za-z0-9_\-.]{8,}", "[REDACTED]", text)
    return re.sub(r"[A-Za-z0-9_\-+=]{32,}", "[REDACTED]", text)


def log_tail(text, lines=20):
    return "\n".join(redact(l[:300]) for l in text.strip().splitlines()[-lines:])


def child_env(extra=None):
    env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
    env.update(extra or {})
    return env


def worker_user():
    """Optional OS-level wall: when GEE_WORKER_USER names another unix account, every process that runs
    model-written or model-driven code (codex exec, calibration) runs as that account, with an empty
    environment. It then cannot read the engine's environment (/proc/<pid>/environ), tokens or queue clone."""
    return os.environ.get("GEE_WORKER_USER") or None


def open_to_worker(path):
    """Make a work folder usable by the worker account (no-op without one)."""
    if worker_user():
        subprocess.run(["chmod", "-R", "a+rwX", path], check=False)


def remove_tree(path):
    shutil.rmtree(path, ignore_errors=True)
    if worker_user() and os.path.exists(path):   # files owned by the worker account
        subprocess.run(["sudo", "-n", "rm", "-rf", path], check=False)


def as_worker(cmd, timeout, extra_env=None):
    """Wrap cmd to run as the worker account with a minimal, explicit environment."""
    w = worker_user()
    if not w:
        return cmd
    env = {"PATH": os.environ.get("GEE_WORKER_PATH") or os.environ.get("PATH", ""), "HOME": "/home/" + w,
           "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    if os.environ.get("GEE_WORKER_CODEX_HOME"):
        env["CODEX_HOME"] = os.environ["GEE_WORKER_CODEX_HOME"]
    env.update(extra_env or {})
    return (["sudo", "-n", "-u", w, "-H", "env", "-i"] + ["%s=%s" % kv for kv in sorted(env.items())]
            + ["timeout", "--signal=KILL", str(int(timeout))] + cmd)


def run_child(cmd, cwd, timeout, env=None, worker=False):
    """Run a child in its own process group; kill the whole group on timeout."""
    if worker and worker_user():
        open_to_worker(cwd)
        cmd, timeout_outer = as_worker(cmd, timeout), timeout + 20
    else:
        timeout_outer = timeout
    p = subprocess.Popen(cmd, cwd=cwd, env=env if env is not None else child_env(), stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout_outer)
        if worker and worker_user() and p.returncode == 137:   # killed by the inner `timeout`
            raise ExecError("TIMEOUT", "executor exceeded timeout of %ss" % timeout, outcome="timeout")
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.communicate()
        raise ExecError("TIMEOUT", "executor exceeded timeout of %ss" % timeout, outcome="timeout")
    return p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


# ---------------------------------------------------------------- git-backed queue
class Ctx:
    def __init__(self, queue, worker_id=None, run_id=None, branch=None, remote="origin"):
        if not os.path.isdir(queue):
            raise EngineFault("queue directory not found: %s" % queue)
        self.queue = os.path.realpath(queue)
        r = subprocess.run(["git", "-C", self.queue, "rev-parse", "--show-toplevel"], capture_output=True, text=True)
        if r.returncode != 0:
            raise EngineFault("queue is not inside a git working tree")
        self.root = os.path.realpath(r.stdout.strip())
        self.qrel = os.path.relpath(self.queue, self.root)
        self.remote = remote
        self.branch = branch or self.git("rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
        if self.branch == "HEAD":
            self.branch = os.environ.get("GITHUB_REF_NAME") or ""
        if not self.branch:
            raise EngineFault("cannot determine branch (detached HEAD); pass --branch")
        self.worker_id = worker_id or "%s-%d-%s" % (socket.gethostname(), os.getpid(), secrets.token_hex(3))
        self.run_id = str(run_id or self.worker_id)
        self.lock = threading.RLock()   # guards the shared working tree
        self.halt_codex = False
        self.ident = []
        if not self.git("config", "user.name", check=False).stdout.strip():
            self.ident = ["-c", "user.name=genesis-engine", "-c", "user.email=genesis-engine@invalid"]

    def git(self, *args, check=True):
        r = subprocess.run(["git", "-C", self.root, *args], capture_output=True, text=True)
        if check and r.returncode != 0:
            raise EngineFault("git %s failed: %s" % (args[0], r.stderr.strip()[-300:]))
        return r

    def p(self, *parts):
        return os.path.join(self.queue, *parts)

    def fetch(self):
        self.git("fetch", "-q", self.remote, "+refs/heads/%s:refs/remotes/%s/%s" % (self.branch, self.remote, self.branch))

    def sync(self):
        self.fetch()
        self.git("reset", "-q", "--hard", "%s/%s" % (self.remote, self.branch))
        self.git("clean", "-fdq", "--", self.qrel)

    def preflight(self):
        """Refuse to run where `reset --hard` would destroy somebody's work."""
        self.fetch()
        dirty = self.git("status", "--porcelain", "--untracked-files=no").stdout.strip() \
            or self.git("status", "--porcelain", "--", self.qrel).stdout.strip()
        ahead = self.git("rev-list", "--count", "%s/%s..HEAD" % (self.remote, self.branch)).stdout.strip()
        if dirty or ahead != "0":
            raise EngineFault("working tree has uncommitted changes or unpushed commits; "
                              "the engine hard-resets to the remote, so run it in a clean, dedicated clone")

    def mutate(self, fn, message):
        """The only way the queue is changed: sync -> fn() writes files -> commit -> push.
        On push rejection: hard reset to the remote and re-evaluate fn from scratch."""
        with self.lock:
            last = ""
            for attempt in range(1, 9):
                try:
                    self.sync()
                except EngineFault as e:
                    last = str(e)
                    time.sleep(random.uniform(0.05, 0.3) * attempt)
                    continue
                value = fn()
                self.git("add", "-A", "--", self.qrel)
                if self.git("diff", "--cached", "--quiet", check=False).returncode == 0:
                    return value
                self.git(*self.ident, "commit", "-q", "-m", message)
                r = self.git("push", "-q", self.remote, "HEAD:refs/heads/%s" % self.branch, check=False)
                if r.returncode == 0:
                    return value
                last = r.stderr.strip()[-300:]
                time.sleep(random.uniform(0.05, 0.3) * attempt)
            try:
                self.sync()
            except EngineFault:
                pass
            raise EngineFault("could not push queue change after 8 tries: %s" % last)


def validate(stem, obj):
    if not isinstance(obj, dict):
        return "request is not a JSON object"
    for k in ("id", "created_at", "requested_by", "type"):
        if not isinstance(obj.get(k), str) or not obj[k]:
            return "missing or non-string required field: %s" % k
    if obj["id"] != stem or not ID_RE.match(stem):
        return "filename must equal id + .json (id: letters, digits, _ and - only)"
    try:
        parse_ts(obj["created_at"])
    except ValueError:
        return "created_at is not an ISO-8601 timestamp"
    deps = obj.get("depends_on", [])
    if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
        return "depends_on must be a list of ids"
    if obj.get("priority", "normal") not in ("normal", "high"):
        return "priority must be normal or high"
    for k in ("timeout_s", "max_attempts", "lease_s"):
        if k in obj and (isinstance(obj[k], bool) or not isinstance(obj[k], (int, float)) or obj[k] <= 0):
            return "%s must be a positive number" % k
    if not isinstance(obj.get("test_hooks", {}), dict):
        return "test_hooks must be an object"
    return None


class State:
    """Snapshot of the queue as found in the working tree."""
    def __init__(self, ctx):
        self.valid, self.invalid, self.receipts, self.claims, self.attempts = {}, [], {}, {}, {}
        for name in self._ls(ctx, "receipts"):
            try:
                self.receipts[name[:-5]] = read_json(ctx.p("receipts", name))
            except (ValueError, OSError):
                self.receipts[name[:-5]] = {"status": "unreadable"}
        for name in self._ls(ctx, "requests"):
            stem = name[:-5]
            try:
                obj, why = read_json(ctx.p("requests", name)), None
            except (ValueError, OSError):
                obj, why = None, "request is not valid JSON"
            why = why or validate(stem, obj)
            if why:
                self.invalid.append((stem, why))
            else:
                self.valid[stem] = obj
        for sub, store in (("claims", self.claims), ("attempts", self.attempts)):
            for name in self._ls(ctx, sub):
                m = re.match(r"^(.+)\.a(\d+)\.json$", name)
                if m:
                    try:
                        store.setdefault(m.group(1), {})[int(m.group(2))] = read_json(ctx.p(sub, name))
                    except (ValueError, OSError):
                        store.setdefault(m.group(1), {})[int(m.group(2))] = {}

    @staticmethod
    def _ls(ctx, sub):
        d = ctx.p(sub)
        return sorted(n for n in os.listdir(d) if n.endswith(".json")) if os.path.isdir(d) else []

    def classify(self, rid, t):
        if rid in self.receipts:
            return "final", self.receipts[rid]
        req = self.valid[rid]
        if req["type"] not in ALLOWED_TYPES:
            return "unsupported", None
        for d in req.get("depends_on", []):
            if d not in self.receipts:
                return "waiting-deps", d
            if self.receipts[d].get("status") != "done":
                return "dep-failed", d
        claims = self.claims.get(rid, {})
        top = max(claims, default=0)
        if top and top not in self.attempts.get(rid, {}):
            try:
                live = parse_ts(claims[top].get("lease_expires_at")) > t
            except ValueError:
                live = False
            if live:
                return "claimed", claims[top]
        if top + 1 > int(req.get("max_attempts", 3)):
            return "exhausted", top
        return "eligible", top + 1

    def history(self, rid, skip=None):
        h = []
        for n in sorted(self.claims.get(rid, {})):
            if n == skip:
                continue
            a = self.attempts.get(rid, {}).get(n)
            h.append({"attempt": n, "worker_id": self.claims[rid][n].get("worker_id"),
                      "outcome": a.get("outcome") if a else ABANDONED,
                      "diagnostic": a.get("diagnostic") if a else None})
        return h


def founder_note(status, diag):
    if status not in ("blocked", "failed"):
        return None
    return {"question": "Job ended %s (%s): %s. How should this proceed?" % (status, diag["code"], diag["message"]),
            "options": ["fix the cause and queue a new request under a new id", "drop the job"]}


def base_receipt(ctx, rid, typ, status, attempt, history, diag=None):
    return {"id": rid, "type": typ, "status": status, "attempt": attempt, "attempts_history": history,
            "worker_id": ctx.worker_id, "run_id": ctx.run_id, "executor": "none", "model": None,
            "claimed_at": None, "started_at": None, "finished_at": ts(now()), "queue_wait_s": None,
            "run_s": None, "usage": None, "result": None, "artifacts": [], "diagnostic": diag,
            "needs_founder": founder_note(status, diag) if diag else None}


def write_inbox(ctx):
    lines = []
    for rid, r in sorted(State(ctx).receipts.items()):
        if r.get("status") in ("blocked", "failed") or r.get("needs_founder"):
            d = r.get("diagnostic") or {}
            lines.append("- `%s` (%s): **%s** %s - %s" % (rid, r.get("type"), r.get("status"), d.get("code", ""),
                                                        (d.get("message") or "").replace("\n", " ")[:200]))
    body = "# Founder inbox\n\n" + ("\n".join(lines) if lines else "Nothing waiting") + "\n"
    write_bytes(ctx.p("inbox", "founder-inbox.md"), body.encode())


def fenced(ctx, st, claim):
    """True only while our claim is the highest attempt and no receipt exists."""
    claims = st.claims.get(claim["id"], {})
    mine = claims.get(claim["attempt"], {})
    return (claim["id"] not in st.receipts and max(claims, default=0) == claim["attempt"]
            and mine.get("worker_id") == ctx.worker_id and mine.get("run_id") == ctx.run_id)


def claim_wave(ctx, limit, uses_codex=False):
    """One atomic mutation: housekeeping receipts for jobs that will never run, plus up to `limit` claims."""
    out = {}

    def fn():
        claimed, house = [], []

        def final(rid, typ, status, attempt, history, code, msg):
            write_json(ctx.p("receipts", rid + ".json"),
                       base_receipt(ctx, rid, typ, status, attempt, history,
                                    {"code": code, "message": msg, "exit_code": None, "log_tail": None}))
            house.append({"id": rid, "type": typ, "status": status, "attempt": attempt, "executor": "none",
                          "run_s": None, "code": code})

        while True:  # repeat until stable, so DEPENDENCY_FAILED propagates down a chain
            st, t, before = State(ctx), now(), len(house)
            for stem, why in st.invalid:
                if stem not in st.receipts and ID_RE.match(stem):
                    final(stem, None, "invalid_request", 0, [], "INVALID_REQUEST", why)
            for rid, req in st.valid.items():
                state, d = st.classify(rid, t)
                if state == "unsupported":
                    final(rid, req["type"], "skipped_unsupported_type", 0, [], "UNSUPPORTED_TYPE",
                          "type is not on the allow-list; not executed")
                elif state == "dep-failed":
                    final(rid, req["type"], "blocked", 0, [], "DEPENDENCY_FAILED",
                          "dependency %s ended with status %s" % (d, st.receipts[d].get("status")))
                elif state == "exhausted":
                    final(rid, req["type"], "failed", d, st.history(rid), "MAX_ATTEMPTS_EXHAUSTED",
                          "all %d attempt(s) used without a result" % d)
            if len(house) == before:
                break
        elig = [(req, st.classify(rid, t)[1]) for rid, req in st.valid.items() if st.classify(rid, t)[0] == "eligible"]
        elig.sort(key=lambda e: (e[0].get("priority") != "high", parse_ts(e[0]["created_at"]), e[0]["id"]))
        picks = []
        for req, n in elig:
            if len(picks) >= limit:
                break
            if uses_codex and ctx.halt_codex and req["type"] in EXECUTOR_TYPES:
                continue
            if req["type"] in EXCLUSIVE_TYPES:
                if not picks:   # seal/release run alone
                    picks = [(req, n)]
                    break
                continue
            picks.append((req, n))
        for req, n in picks:
            t = now()
            claim = {"id": req["id"], "attempt": n, "worker_id": ctx.worker_id, "run_id": ctx.run_id,
                     "claimed_at": ts(t), "lease_expires_at": ts(t + dt.timedelta(seconds=float(req.get("lease_s", 900))))}
            write_json(ctx.p("claims", "%s.a%d.json" % (req["id"], n)), claim)
            claimed.append((req, claim))
        write_inbox(ctx)
        out["claimed"], out["house"] = claimed, house

    ctx.mutate(fn, "gee: claim wave by %s" % ctx.worker_id)
    return out["claimed"], out["house"]


# ---------------------------------------------------------------- sealing primitives
def build_tar(directory):
    """Reproducible tar of the regular files below `directory` (sorted, mtime 0, uid/gid 0, mode 0644)."""
    names = []
    for base, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for f in files:
            full = os.path.join(base, f)
            if os.path.isfile(full) and not os.path.islink(full):
                names.append(os.path.relpath(full, directory).replace(os.sep, "/"))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(names):
            with open(os.path.join(directory, name), "rb") as f:
                data = f.read()
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode, info.uid, info.gid, info.uname, info.gname = len(data), 0, 0o644, 0, 0, "", ""
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def derive_passphrase(key, order, nonce):
    return hmac.new(key.encode(), ("%s|%s" % (order, nonce)).encode(), hashlib.sha256).hexdigest()


def openssl_crypt(data, passphrase, decrypt=False):
    """Returns the output bytes, or None on failure. The passphrase only travels in the child's environment."""
    cmd = ["openssl", "enc"] + (["-d"] if decrypt else []) + \
          ["-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-md", "sha256", "-salt", "-pass", "env:GEE_PASS"]
    r = subprocess.run(cmd, input=data, capture_output=True, env={"PATH": os.environ.get("PATH", ""), "GEE_PASS": passphrase})
    return r.stdout if r.returncode == 0 else None


def verify_bundle(queue, order):
    """E-check only: ciphertext sha256 equals the commitment's E. No key needed."""
    try:
        c = read_json(os.path.join(queue, "commitments", order + ".json"))
        with open(os.path.join(queue, "bundles", order + "-bundle.enc"), "rb") as f:
            actual = sha256_hex(f.read())
    except (OSError, ValueError) as e:
        return {"order": order, "ok": False, "error": type(e).__name__}
    return {"order": order, "ok": actual == c.get("E"), "E": c.get("E"), "actual": actual}


def calibrate(bundle):
    """Deterministic: good.py must pass the sealed tests, bad.py must fail them."""
    rcs, count = {}, 0
    for name in ("good", "bad"):
        scratch = tempfile.mkdtemp(prefix="gee-cal-")
        try:
            shutil.copytree(os.path.join(bundle, "tests"), scratch, dirs_exist_ok=True)
            shutil.copy(os.path.join(bundle, "calibration", name + ".py"), os.path.join(scratch, "candidate.py"))
            env = {"PATH": os.environ.get("PATH", ""), "HOME": scratch, "PYTHONDONTWRITEBYTECODE": "1"}
            try:
                rc, _, err = run_child([sys.executable, "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py"],
                                       scratch, 120, env, worker=True)
            except ExecError:
                rc, err = 124, ""
            rcs[name] = rc
            if name == "good":
                m = re.search(r"Ran (\d+) test", err)
                count = int(m.group(1)) if m else 0
        finally:
            remove_tree(scratch)
    if rcs["good"] != 0 or rcs["bad"] == 0 or count == 0:
        raise JobFinal("failed", "CALIBRATION_FAILED", "good.py exit %s (must be 0), bad.py exit %s (must be non-zero), "
                       "%d test(s); nothing sealed" % (rcs["good"], rcs["bad"], count))
    return {"good": "pass", "bad": "fail", "tests_count": count}


def retrieval_check(ctx, order, commitment, key):
    """Fresh clone of the remote; ciphertext must hash to E and decrypt to P."""
    tmp = tempfile.mkdtemp(prefix="gee-retr-")
    try:
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
        hdrs = [l.split(" ", 1) for l in ctx.git("config", "--get-regexp", r"^http\..*extraheader$", check=False).stdout.splitlines() if " " in l]
        env["GIT_CONFIG_COUNT"] = str(len(hdrs))   # hand checkout credentials to the clone via env, not argv
        for i, (k, v) in enumerate(hdrs):
            env["GIT_CONFIG_KEY_%d" % i], env["GIT_CONFIG_VALUE_%d" % i] = k, v
        url = ctx.git("remote", "get-url", ctx.remote).stdout.strip()
        r = subprocess.run(["git", "clone", "-q", "--depth", "1", "--single-branch", "--branch", ctx.branch, url,
                            os.path.join(tmp, "c")], cwd=ctx.root, capture_output=True, text=True, env=env)
        if r.returncode != 0:
            raise ExecError("RETRIEVAL_CLONE_FAILED", "fresh clone for the retrieval check failed", r.returncode)
        try:
            with open(os.path.join(tmp, "c", ctx.qrel, "bundles", order + "-bundle.enc"), "rb") as f:
                blob = f.read()
        except OSError:
            blob = b""
        e_ok = sha256_hex(blob) == commitment["E"]
        plain = openssl_crypt(blob, derive_passphrase(key, order, commitment["nonce"]), decrypt=True) if e_ok else None
        return {"e_check": e_ok, "p_check": plain is not None and sha256_hex(plain) == commitment["P"], "checked_at": ts(now())}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- executors
def write_stub_bundle(workdir):
    files = {
        "bundle/tests/test_sealed.py":
            "# %s\nimport unittest\nfrom candidate import clamp\n\n\nclass ClampTest(unittest.TestCase):\n"
            "    def test_inside(self):\n        self.assertEqual(clamp(5, 0, 10), 5)\n\n"
            "    def test_below(self):\n        self.assertEqual(clamp(-3, 0, 10), 0)\n\n"
            "    def test_above(self):\n        self.assertEqual(clamp(42, 0, 10), 10)\n" % STUB_MARKER,
        "bundle/calibration/good.py": "def clamp(x, lo, hi):\n    return max(lo, min(hi, x))\n",
        "bundle/calibration/bad.py": "def clamp(x, lo, hi):\n    return max(lo, x)  # mutant: upper bound ignored\n",
    }
    for rel, text in files.items():
        write_bytes(os.path.join(workdir, rel), text.encode())


class StubExecutor:
    """Deterministic stand-in. Every answer is labelled as not coming from OpenAI."""
    name = "stub"

    def run(self, job, workdir, timeout):
        t = job["type"]
        if t == "ping":
            answer = "%s PONG %s" % (STUB_TAG, job.get("nonce"))
        elif t == "seal_request":
            write_stub_bundle(workdir)
            answer = "%s wrote a toy bundle for clamp(x, lo, hi)" % STUB_TAG
        elif t == "document_review_request":
            answer = "%s no real review was performed of %d document(s)." % (STUB_TAG, len(job.get("documents") or []))
        else:
            answer = "%s no reasoning was performed. prompt sha256=%s" % (STUB_TAG, sha256_hex(str(job.get("prompt")).encode()))
        return {"answer": answer, "usage": None, "model": "stub"}


def codex_prompt(job):
    t = job["type"]
    if t == "ping":
        return "Reply with exactly: PONG %s" % job.get("nonce")
    if t == "analysis_task":
        files = "\n".join("- inputs/%s" % (i.get("path") if isinstance(i, dict) else i) for i in job.get("inputs") or [])
        return ("You are a verification worker. %s Do the task below and give your complete answer as your final "
                "message.\n\nTASK:\n%s" % (("The input files are at these exact paths, relative to the current "
                                             "directory:\n%s\n" % files) if files else "There are no input files.",
                                            job.get("prompt")))
    if t == "document_review_request":
        docs = "\n".join("- inputs/%s" % d.get("path") for d in job.get("documents") or [])
        return ("You are an independent reviewer. Read these documents (already hash-verified):\n%s\n\nRequest:\n%s\n\n"
                "Give your full review in Markdown as your final message. Cite file and section for each finding. "
                "Do not modify any file." % (docs, job.get("ask")))
    if t == "seal_request":
        return ("Read the specification at ./inputs/%s. Create exactly these three files in the current directory and "
                "nothing else:\n"
                "1. bundle/tests/test_sealed.py - Python unittest tests that check an implementation against the "
                "specification. The tests must import the implementation as the module `candidate` (for example "
                "`from candidate import ...`) and use only the standard library.\n"
                "2. bundle/calibration/good.py - a correct reference implementation; all tests must PASS when it is "
                "copied to candidate.py next to the tests.\n"
                "3. bundle/calibration/bad.py - a subtly wrong mutant; at least one test must FAIL for it.\n"
                "Check both by running `python3 -m unittest`, then remove any scratch files. Final message: one line "
                "saying how many tests you wrote. Do not put test contents in the final message."
                % (job.get("spec") or {}).get("path"))
    return str(job.get("prompt", ""))


def parse_codex_jsonl(text):
    """-> (summed usage or None, last agent message or None, error lines). Tolerant of unknown shapes."""
    usage, last, errors = {}, None, []
    for line in text.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            if line.strip():
                errors.append(line)
            continue
        if not isinstance(ev, dict):
            continue
        typ = str(ev.get("type", ""))
        if typ == "turn.completed" and isinstance(ev.get("usage"), dict):
            for k, v in ev["usage"].items():
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    usage[k] = usage.get(k, 0) + v
        elif typ == "item.completed" and isinstance(ev.get("item"), dict):
            if "message" in str(ev["item"].get("type")) and isinstance(ev["item"].get("text"), str):
                last = ev["item"]["text"]
        elif "error" in typ or "failed" in typ:
            errors.append(line)
    return usage or None, last, errors


class CodexExecutor:
    """Runs the OpenAI Codex CLI non-interactively inside the job's isolated workdir."""
    name = "codex"

    def run(self, job, workdir, timeout):
        model = os.environ.get("GEE_CODEX_MODEL") or None
        last_path = os.path.join(workdir, ".last_message.txt")
        cmd = ["codex", "exec", "--json", "--skip-git-repo-check", "--ephemeral", "--sandbox", "workspace-write",
               "-C", workdir, "-o", last_path]
        if job["type"] == "analysis_task" and isinstance(job.get("output_schema"), dict):
            write_json(os.path.join(workdir, ".output_schema.json"), job["output_schema"])
            cmd += ["--output-schema", os.path.join(workdir, ".output_schema.json")]
        if model:
            cmd += ["-m", model]
        try:
            rc, out, err = run_child(cmd + [codex_prompt(job)], workdir, timeout, worker=True)
        except FileNotFoundError:
            raise JobFinal("blocked", "CODEX_NOT_INSTALLED", "the codex binary is not on PATH", halt=True)
        write_bytes(os.path.join(workdir, ".codex_log.jsonl"), out.encode())   # stays in the temp workdir
        usage, last, errors = parse_codex_jsonl(out)
        if rc != 0:
            text = err + "\n" + "\n".join(errors)
            tail = "[withheld for seal_request]" if job["type"] == "seal_request" else log_tail(text)
            if re.search(r"usage limit|rate limit|429", text, re.I):
                raise JobFinal("blocked", "OPENAI_USAGE_LIMIT", "codex reported a usage or rate limit", rc, tail, halt=True)
            if re.search(r"401|not logged in|login|auth", text, re.I):
                raise JobFinal("blocked", "OPENAI_AUTH_MISSING", "codex is not logged in or its login was rejected", rc, tail, halt=True)
            raise ExecError("CODEX_EXIT_%d" % rc, "codex exec exited with code %d" % rc, rc, tail)
        if os.path.isfile(last_path):
            with open(last_path, encoding="utf-8", errors="replace") as f:
                last = f.read().strip() or last
        if last is None:
            raise ExecError("CODEX_NO_ANSWER", "codex exec exited 0 but produced no final message", rc)
        return {"answer": last, "usage": usage, "model": model}


def resolve_executor(spec):
    if not isinstance(spec, str):
        return spec
    if spec == "auto":
        home = os.environ.get("CODEX_HOME") or os.path.join(os.path.expanduser("~"), ".codex")
        spec = "codex" if shutil.which("codex") and os.path.isfile(os.path.join(home, "auth.json")) else "stub"
    return CodexExecutor() if spec == "codex" else StubExecutor()


# ---------------------------------------------------------------- job handlers
def blocked(code, message):
    return JobFinal("blocked", code, message)


def copy_inputs(ctx, workdir, items):
    """Deterministic input check: inside QUEUE, present, sha256 as stated. Copies to <workdir>/inputs/."""
    with ctx.lock:
        for item in items:
            rel = item.get("path") if isinstance(item, dict) else item
            if not isinstance(rel, str) or not rel:
                raise blocked("INPUT_MISSING", "input without a path")
            src = os.path.realpath(ctx.p(rel))
            if not src.startswith(ctx.queue + os.sep):
                raise blocked("INPUT_PATH_ESCAPE", "input path leaves the queue: %s" % rel)
            if not os.path.isfile(src):
                raise blocked("INPUT_MISSING", "input not found: %s" % rel)
            with open(src, "rb") as f:
                data = f.read()
            want = item.get("sha256") if isinstance(item, dict) else None
            if want and sha256_hex(data) != str(want).lower():
                raise blocked("INPUT_HASH_MISMATCH", "sha256 of %s is %s, request says %s" % (rel, sha256_hex(data), want))
            write_bytes(os.path.join(workdir, "inputs", os.path.relpath(src, ctx.queue)), data)


def h_ping(ctx, job, claim, wd, ex):
    r = ex.run(job, wd, job.get("timeout_s", 600))
    return {"result": {"echo": job.get("nonce"), "answer": r["answer"]}, "usage": r.get("usage"), "model": r.get("model")}


NO_ACCESS = re.compile(r"(could ?n.?t|can ?not|unable to) (access|read|open|find)|sandbox (failed|setup)|"
                       r"please (upload|paste|attach)", re.I)


def answer_job(ctx, job, wd, ex, inputs, name):
    copy_inputs(ctx, wd, inputs)
    r = ex.run(job, wd, job.get("timeout_s", 600))
    answer = r["answer"] if isinstance(r["answer"], str) else json.dumps(r["answer"], indent=2)
    if inputs and NO_ACCESS.search(answer[:600]):
        # The worker answered, but says it could not read its inputs: a non-answer must never pass as "done".
        raise JobFinal("failed", "WORKER_COULD_NOT_READ_INPUTS",
                       "the worker reported it could not read its inputs: %s" % redact(answer[:300]))
    if name == "answer.md" and isinstance(job.get("output_schema"), dict):
        try:
            json.loads(answer)
            name = "answer.json"
        except ValueError:
            pass
    return {"result": {"answer": answer[:4000], "truncated": len(answer) > 4000, "full_answer": "artifacts/%s/%s" % (job["id"], name)},
            "files": {"artifacts/%s/%s" % (job["id"], name): (answer + "\n").encode()},
            "usage": r.get("usage"), "model": r.get("model")}


def h_analysis(ctx, job, claim, wd, ex):
    if not isinstance(job.get("prompt"), str):
        raise blocked("INVALID_FIELDS", "analysis_task needs a string `prompt`")
    return answer_job(ctx, job, wd, ex, job.get("inputs") or [], "answer.md")


def h_review(ctx, job, claim, wd, ex):
    docs = job.get("documents")
    if not isinstance(docs, list) or not docs or not isinstance(job.get("ask"), str):
        raise blocked("INVALID_FIELDS", "document_review_request needs `documents` and `ask`")
    return answer_job(ctx, job, wd, ex, docs, "review.md")


def h_synthetic(ctx, job, claim, wd, ex):
    work = float(job.get("work_s", 0))
    run_child([sys.executable, "-c", "import sys,time; time.sleep(float(sys.argv[1]))", str(work)], wd, job.get("timeout_s", 600))
    return {"result": {"sha256": sha256_hex(json.dumps(job.get("payload"), sort_keys=True).encode()), "slept": work}}


# ---------------------------------------------------------------- codex_review_request (deterministic, no AI)
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REVIEW_PHRASE = "@codex review"


def github_api(method, path, body=None):
    """Tiny GitHub REST client for the review token. The token never leaves this process."""
    import urllib.request, urllib.error
    tok = os.environ.get("REVIEW_TOKEN")
    if not tok:
        raise blocked("REVIEW_TOKEN_MISSING", "no review token is configured for this engine")
    req = urllib.request.Request("https://api.github.com" + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + tok, "Accept": "application/vnd.github+json",
                                          "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "genesis-engine"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode() or "null")
    except urllib.error.HTTPError as e:
        if e.code in (401, 403, 404):
            raise blocked("REVIEW_TOKEN_NO_ACCESS", "GitHub answered %d for %s %s" % (e.code, method, path.split("?")[0]))
        raise ExecError("GITHUB_HTTP_%d" % e.code, "GitHub answered %d" % e.code)
    except OSError as e:
        raise ExecError("GITHUB_UNREACHABLE", type(e).__name__)


def h_codex_review(ctx, job, claim, wd, ex):
    """Post one "@codex review" on an open PR whose head is exactly the expected commit. Never anything else."""
    repo, pr, want = job.get("repo"), job.get("pr"), str(job.get("expected_head_sha", "")).lower()
    allowed = [r.strip() for r in os.environ.get("GEE_REVIEW_REPOS", "").split(",") if r.strip()]
    if not isinstance(repo, str) or not isinstance(pr, int) or isinstance(pr, bool) or not SHA_RE.match(want):
        raise blocked("INVALID_FIELDS", "codex_review_request needs repo (owner/name), pr (number), expected_head_sha (40 hex)")
    if repo not in allowed:
        raise blocked("REPO_NOT_ALLOWED", "%s is not on this engine's review allow-list" % repo)
    p = github_api("GET", "/repos/%s/pulls/%d" % (repo, pr))
    head = (p.get("head") or {}).get("sha")
    if p.get("state") != "open" or p.get("merged"):
        raise blocked("PR_NOT_OPEN", "pull request %s#%d is %s" % (repo, pr, "merged" if p.get("merged") else p.get("state")))
    if head != want:
        raise blocked("HEAD_MOVED", "head is %s, request expects %s" % (head, want))
    commit = github_api("GET", "/repos/%s/commits/%s" % (repo, head))
    head_time = parse_ts(((commit.get("commit") or {}).get("committer") or {}).get("date"))
    for page in range(1, 11):
        cs = github_api("GET", "/repos/%s/issues/%d/comments?per_page=100&page=%d" % (repo, pr, page))
        for c in cs:
            if c.get("body", "").strip().lower().startswith(REVIEW_PHRASE) and parse_ts(c["created_at"]) >= head_time:
                return {"result": {"repo": repo, "pr": pr, "head_sha": head, "posted": False,
                                   "already_requested_by_comment": c.get("id"), "url": c.get("html_url")}}
        if len(cs) < 100:
            break
    c = github_api("POST", "/repos/%s/issues/%d/comments" % (repo, pr), {"body": REVIEW_PHRASE})
    return {"result": {"repo": repo, "pr": pr, "head_sha": head, "posted": True, "comment_id": c.get("id"),
                       "url": c.get("html_url")}}


def order_of(job):
    order = job.get("order")
    if not isinstance(order, str) or not ORDER_RE.match(order):
        raise blocked("INVALID_FIELDS", "`order` must be a simple name such as WO-SYN1")
    return order


def h_seal(ctx, job, claim, wd, ex):
    order, spec = order_of(job), job.get("spec")
    if not isinstance(spec, dict) or not spec.get("sha256"):
        raise blocked("INVALID_FIELDS", "seal_request needs spec {path, sha256}")
    copy_inputs(ctx, wd, [spec])
    key = os.environ.get("SEAL_MASTER_KEY")
    if not key:
        raise blocked("SEAL_KEY_MISSING", "SEAL_MASTER_KEY is not set for this worker")
    cpath, bpath = ctx.p("commitments", order + ".json"), ctx.p("bundles", order + "-bundle.enc")
    with ctx.lock:
        commitment = read_json(cpath) if os.path.exists(cpath) else None
    if commitment and commitment.get("request_id") != job["id"]:
        raise blocked("ALREADY_SEALED", "order %s already has a commitment; it is never re-sealed" % order)
    r = {"usage": None, "model": None}
    if commitment is None:   # otherwise: an earlier attempt of this same request sealed, then died; only re-check
        r = ex.run(job, wd, job.get("timeout_s", 600))
        bundle = os.path.join(wd, "bundle")
        for rel in ("tests/test_sealed.py", "calibration/good.py", "calibration/bad.py"):
            if not os.path.isfile(os.path.join(bundle, rel)):
                raise ExecError("BUNDLE_INCOMPLETE", "executor did not produce bundle/%s" % rel)
        calibration = calibrate(bundle)
        plain = build_tar(bundle)
        nonce = secrets.token_hex(8)
        blob = openssl_crypt(plain, derive_passphrase(key, order, nonce))
        if blob is None:
            raise ExecError("ENCRYPT_FAILED", "openssl enc failed")
        commitment = {"order": order, "P": sha256_hex(plain), "E": sha256_hex(blob), "nonce": nonce, "cipher": CIPHER,
                      "bytes": len(blob), "sealed_at": ts(now()), "sealed_by": ctx.worker_id, "request_id": job["id"],
                      "custody": os.environ.get("GEE_CUSTODY", "unspecified"), "calibration": calibration}

        def fn():
            if not fenced(ctx, State(ctx), claim):
                return "superseded"
            if os.path.exists(cpath) or os.path.exists(bpath):
                return "exists"
            write_bytes(bpath, blob)
            write_json(cpath, commitment)
            return "ok"

        res = ctx.mutate(fn, "gee: seal %s (%s)" % (order, job["id"]))
        if res == "superseded":
            raise Superseded()
        if res == "exists":
            raise blocked("ALREADY_SEALED", "order %s was sealed by another worker meanwhile" % order)
    check = retrieval_check(ctx, order, commitment, key)
    out = {"result": {"order": order, "P": commitment["P"], "E": commitment["E"], "calibration": commitment.get("calibration"),
                      "retrieval_check": check},
           "artifacts": [{"path": "bundles/%s-bundle.enc" % order, "sha256": commitment["E"], "bytes": commitment["bytes"]}],
           "usage": r.get("usage"), "model": r.get("model")}
    if not (check["e_check"] and check["p_check"]):
        raise JobFinal("failed", "RETRIEVAL_CHECK_FAILED", "bundle fetched from a fresh clone did not verify", out=out)
    return out


def h_release(ctx, job, claim, wd, ex):
    order = order_of(job)
    with ctx.lock:
        try:
            freeze = read_json(ctx.p("freezes", order + ".json"))
        except (OSError, ValueError):
            raise blocked("NO_FREEZE_RECORD", "freezes/%s.json does not exist or is unreadable" % order)
        want = (job.get("frozen_candidate") or {}).get("head_sha")
        if not want or freeze.get("head_sha") != want:
            raise blocked("FREEZE_SHA_MISMATCH", "freeze record head_sha differs from the request's frozen_candidate")
        try:
            c = read_json(ctx.p("commitments", order + ".json"))
        except (OSError, ValueError):
            c = {}
        if not c.get("P") or c.get("P") != job.get("commitment_sha256"):
            raise blocked("COMMITMENT_MISMATCH", "no commitment for this order, or its P differs from commitment_sha256")
        try:
            with open(ctx.p("bundles", order + "-bundle.enc"), "rb") as f:
                blob = f.read()
        except OSError:
            blob = b""
    if sha256_hex(blob) != c.get("E"):
        raise blocked("CIPHERTEXT_HASH_MISMATCH", "sha256 of the stored ciphertext differs from the commitment's E")
    key = os.environ.get("SEAL_MASTER_KEY")
    if not key:
        raise blocked("SEAL_KEY_MISSING", "SEAL_MASTER_KEY is not set for this worker")
    plain = openssl_crypt(blob, derive_passphrase(key, order, c.get("nonce")), decrypt=True)
    if plain is None or sha256_hex(plain) != c["P"]:
        raise blocked("PLAINTEXT_HASH_MISMATCH", "decryption failed or the plaintext does not hash to P (wrong key?)")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(plain)) as tar:
        for m in tar.getmembers():
            parts = m.name.split("/")
            if m.isfile() and not m.name.startswith("/") and ".." not in parts and "" not in parts:
                files["released/%s/%s" % (order, m.name)] = tar.extractfile(m).read()
    return {"result": {"order": order, "P": c["P"], "E": c["E"], "frozen_head_sha": want, "p_check": True,
                       "released_to": "released/%s/" % order, "files_count": len(files)}, "files": files}


HANDLERS = {"codex_review_request": h_codex_review, "ping": h_ping, "analysis_task": h_analysis, "document_review_request": h_review,
            "seal_request": h_seal, "release_request": h_release, "synthetic_task": h_synthetic}


# ---------------------------------------------------------------- run loop
def process(ctx, ex, job, claim):
    """Execute one claimed job in a fresh temp workdir and publish its outcome (fenced)."""
    rid, n, typ = job["id"], claim["attempt"], job["type"]
    started, out, status, diag, final = now(), {}, "done", None, True
    wd = tempfile.mkdtemp(prefix="gee-job-")
    try:
        if n in (job.get("test_hooks") or {}).get("fail_on_attempts", []):
            raise ExecError("TEST_HOOK_FAIL", "test hook: forced failure on attempt %d" % n)
        out = HANDLERS[typ](ctx, job, claim, wd, ex)
    except Superseded:
        log("%s attempt %d superseded before publishing; result discarded" % (rid, n))
        return {"id": rid, "type": typ, "status": "superseded", "attempt": n, "executor": "none", "run_s": None, "code": None}
    except JobFinal as e:
        status, diag, out = e.status, e.diag, e.out
        ctx.halt_codex = ctx.halt_codex or e.halt
    except ExecError as e:
        status, diag, final = e.outcome, e.diag, False
    except Exception as e:   # never let one job take the sweep down; class name only (no secrets)
        status, final = "error", False
        diag = {"code": "ENGINE_EXCEPTION", "message": type(e).__name__, "exit_code": None, "log_tail": None}
    finally:
        remove_tree(wd)
    finished = now()
    run_s = round((finished - started).total_seconds(), 3)
    ex_name = getattr(ex, "name", "custom") if typ in EXECUTOR_TYPES else "none"
    entry = {"id": rid, "type": typ, "status": status if final else "retry:" + status, "attempt": n,
             "executor": ex_name, "run_s": run_s, "code": diag["code"] if diag else None}

    def fn():
        st = State(ctx)
        if not fenced(ctx, st, claim):
            return False
        arts = list(out.get("artifacts") or [])
        for rel, data in sorted((out.get("files") or {}).items()):
            write_bytes(ctx.p(rel), data)
            arts.append({"path": rel, "sha256": sha256_hex(data), "bytes": len(data)})
        if final:
            rec = base_receipt(ctx, rid, typ, status, n, st.history(rid, skip=n) + [
                {"attempt": n, "worker_id": ctx.worker_id, "outcome": status, "diagnostic": diag}], diag)
            rec.update({"executor": ex_name, "model": out.get("model"), "claimed_at": claim["claimed_at"],
                        "started_at": ts(started), "finished_at": ts(finished), "run_s": run_s,
                        "queue_wait_s": round((parse_ts(claim["claimed_at"]) - parse_ts(job["created_at"])).total_seconds(), 3),
                        "usage": out.get("usage"), "result": out.get("result"), "artifacts": arts})
            write_json(ctx.p("receipts", rid + ".json"), rec)
        else:
            write_json(ctx.p("attempts", "%s.a%d.json" % (rid, n)),
                       {"id": rid, "attempt": n, "worker_id": ctx.worker_id, "outcome": status, "diagnostic": diag})
        line = {"time": ts(finished), "id": rid, "type": typ, "attempt": n, "executor": ex_name, "status": status,
                "run_s": run_s, "tokens": out.get("usage")}
        os.makedirs(ctx.p("ledger"), exist_ok=True)
        with open(ctx.p("ledger", "usage.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(line, sort_keys=True) + "\n")
        write_inbox(ctx)
        return True

    if not ctx.mutate(fn, "gee: %s %s a%d %s" % ("receipt" if final else "attempt", rid, n, status)):
        log("%s attempt %d superseded; result discarded (receipts are write-once)" % (rid, n))
        entry.update(status="superseded", code=None)
    return entry


def run_engine(queue, worker_id=None, run_id=None, max_parallel=2, executor="auto", max_jobs=None, drain=False, branch=None):
    ctx = Ctx(queue, worker_id, run_id, branch)
    ctx.preflight()
    ex = resolve_executor(executor)
    uses_codex = getattr(ex, "name", "") == "codex"
    jobs, claimed_total, waves = [], 0, 0
    while True:
        limit = max_parallel if max_jobs is None else min(max_parallel, max_jobs - claimed_total)
        claimed, house = claim_wave(ctx, max(limit, 0), uses_codex)
        jobs += house
        claimed_total += len(claimed)
        for job, claim in claimed:
            if claim["attempt"] in (job.get("test_hooks") or {}).get("crash_on_attempts", []):
                log("test hook: simulating a killed runner for %s attempt %d" % (job["id"], claim["attempt"]))
                sys.stderr.flush()
                os._exit(137)
        if claimed:
            waves += 1
            log("wave %d: %s" % (waves, ", ".join("%s a%d" % (j["id"], c["attempt"]) for j, c in claimed)))
            with ThreadPoolExecutor(max_workers=len(claimed)) as pool:
                jobs += list(pool.map(lambda jc: process(ctx, ex, *jc), claimed))
        if not drain or (not claimed and not house):
            break
    counts = {}
    for j in jobs:
        counts[j["status"]] = counts.get(j["status"], 0) + 1
    return {"engine": "gee 0.1", "worker_id": ctx.worker_id, "run_id": ctx.run_id, "executor": getattr(ex, "name", "custom"),
            "codex_halted": ctx.halt_codex, "waves": waves, "jobs_processed": len(jobs), "statuses": counts, "jobs": jobs}


def status_rows(queue):
    class Q:   # read-only view; no git needed
        def p(self, *parts):
            return os.path.join(queue, *parts)
    st, t, rows = State(Q()), now(), []
    for stem, why in st.invalid:
        rows.append((stem, "?", st.receipts.get(stem, {}).get("status") or "invalid (no receipt yet)", why))
    for rid, req in sorted(st.valid.items()):
        state, d = st.classify(rid, t)
        detail = ""
        if state == "final":
            state, detail = d.get("status"), (d.get("diagnostic") or {}).get("code") or ""
        elif state == "claimed":
            detail = "attempt %s by %s, lease until %s" % (d.get("attempt"), d.get("worker_id"), d.get("lease_expires_at"))
        elif state == "eligible":
            detail = "next attempt %s" % d
        elif state in ("waiting-deps", "dep-failed"):
            detail = "on %s" % d
        rows.append((rid, req["type"], state, detail))
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(prog="gee.py", description="Genesis Execution Engine v0.1")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--queue", required=True)
    r.add_argument("--worker-id")
    r.add_argument("--run-id")
    r.add_argument("--branch")
    r.add_argument("--max-parallel", type=int, default=2)
    r.add_argument("--executor", choices=("stub", "codex", "auto"), default="auto")
    r.add_argument("--max-jobs", type=int)
    r.add_argument("--drain", action="store_true")
    r.add_argument("--summary-file")
    s = sub.add_parser("status")
    s.add_argument("--queue", required=True)
    v = sub.add_parser("verify-bundle")
    v.add_argument("--queue", required=True)
    v.add_argument("--order", required=True)
    sub.add_parser("new-id")
    a = ap.parse_args(argv)
    if a.cmd == "new-id":
        print(new_id())
        return 0
    if a.cmd == "status":
        rows = [("ID", "TYPE", "STATE", "DETAIL")] + status_rows(a.queue)
        widths = [max(len(str(row[i])) for row in rows) for i in range(3)]
        for row in rows:
            print("  ".join(str(c).ljust(w) for c, w in zip(row, widths)) + "  " + str(row[3]))
        return 0
    if a.cmd == "verify-bundle":
        res = verify_bundle(a.queue, a.order)
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    try:
        summary = run_engine(a.queue, a.worker_id, a.run_id, max(1, a.max_parallel), a.executor, a.max_jobs, a.drain, a.branch)
    except EngineFault as e:
        log("ENGINE FAULT: %s" % e)
        return 2
    text = json.dumps(summary, indent=2, sort_keys=True)
    if a.summary_file:
        with open(a.summary_file, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
