#!/usr/bin/env python3
"""Genesis Execution Engine (GEE) v0.6.

A job queue that lives in a directory of a git repository. `git push` atomicity is
the lock. The engine does all deterministic administration (claiming, hashing,
sealing, receipts); only the reasoning step is delegated to an executor.
Python 3 stdlib only, plus the `git` and `openssl` binaries.
"""
import argparse, datetime as dt, hashlib, hmac, io, json, os, random, re, secrets
import pwd, shutil, signal, socket, stat, subprocess, sys, tarfile, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

SUBDIRS = ("requests", "claims", "attempts", "receipts", "artifacts", "bundles", "commitments",
           "released", "freezes", "ledger", "inbox", "kick")
ALLOWED_TYPES = ("codex_review_request", "ping", "analysis_task", "document_review_request", "research_request",
                 "seal_request", "release_request", "synthetic_task")
EXCLUSIVE_TYPES = ("seal_request", "release_request")
EXECUTOR_TYPES = ("ping", "analysis_task", "document_review_request", "research_request", "seal_request")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,80}$")
ORDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
CIPHER = "openssl aes-256-cbc pbkdf2 iter 200000 md sha256"
SCRUBBED_ENV = ("SEAL_MASTER_KEY", "REVIEW_TOKEN", "GEE_PASS", "GH_TOKEN", "GITHUB_TOKEN", "ENGINE_TOKEN", "DOORBELL_TOKEN",
                "CODEX_AUTH_JSON", "QUEUE_TOKEN")
ENGINE_VERSION = "gee 0.7.2"
# The worker signs in with the founder's ChatGPT account. Codex then offers that account's connected apps
# (GitHub incl. review/merge, Gmail, Drive, ...) and other agentic surfaces. None of that may reach a worker:
# every one is switched off on each call, and a run whose log shows any app/MCP tool call is discarded.
CODEX_DISABLED_FEATURES = ("apps", "plugins", "remote_plugin", "plugin_sharing", "computer_use", "browser_use",
                           "browser_use_external", "browser_use_full_cdp_access", "in_app_browser",
                           "in_app_local_automation", "image_generation", "hooks", "multi_agent", "goals",
                           "tool_suggest", "skill_mcp_dependency_install", "daemon_auto_start", "daemon_updates")


RAW_TOOL_MARK = re.compile(r'(?<!\\)"(?:type|server|tool|name)"\s*:\s*"(?:mcp_tool_call|codex_apps|mcp__[^"]*)"', re.I)


def forbidden_tool_events(text):
    """Structured check of the Codex event log (not of answer text): any item whose type mentions mcp/app, or that
    names an MCP server or the codex_apps connector."""
    hits = 0
    for line in text.splitlines():
        # structural markers (unescaped quotes: never inside an answer's text), whatever the event shape
        if RAW_TOOL_MARK.search(line):
            hits += 1
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        item = ev.get("item") if isinstance(ev, dict) else None
        if not isinstance(item, dict):
            continue
        typ = str(item.get("type", "")).lower()
        meta = " ".join(str(item.get(k, "")) for k in ("server", "tool", "name", "connector")).lower()
        if "mcp" in typ or "app" in typ or "codex_apps" in meta or meta.startswith("mcp__"):
            hits += 1
    return hits
INPUT_BUDGET = 64 * 1024 * 1024
USAGE_KEYS = ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens")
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


def test_mode():
    """Test hooks, tiny leases and the stub-as-real shortcuts exist only for the test suite and the public stub bench."""
    return os.environ.get("GEE_TEST_MODE") == "1"


def write_bytes(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def read_nofollow(path, limit=None):
    """Read a file the engine did not write itself, refusing symlinks and non-regular files."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)   # O_NONBLOCK: a FIFO cannot stall the engine
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file: %s" % os.path.basename(path))
        os.set_blocking(fd, True)
        with os.fdopen(fd, "rb") as f:
            fd = None
            return f.read() if limit is None else f.read(limit)
    finally:
        if fd is not None:
            os.close(fd)


def safe_path(base, rel):
    """Path below `base` whose every existing component is a real directory or file, never a symlink."""
    parts = [p for p in rel.replace(os.sep, "/").split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise EngineFault("unsafe queue path: %r" % rel)
    cur = base
    for p in parts:
        cur = os.path.join(cur, p)
        if os.path.islink(cur):
            raise EngineFault("refusing to write through a symlink in the queue: %s" % rel)
    return cur


def safe_write(base, rel, data, append=False):
    path = safe_path(base, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    safe_path(base, rel)   # re-check after creating directories
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | (os.O_APPEND if append else os.O_TRUNC)
    fd = os.open(path, flags, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def git_env(extra=None):
    """Git never needs the sealing key or any token in its environment (the queue credential lives in the
    clone's own config, or is handed over explicitly through GIT_CONFIG_* for the retrieval clone)."""
    env = {k: v for k, v in os.environ.items()
           if k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "GIT_TERMINAL_PROMPT", "GIT_AUTHOR_NAME",
                    "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_CONFIG_GLOBAL",
                    "GIT_CONFIG_NOSYSTEM")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.update(extra or {})
    return env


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


def shared_worker_allowed():
    """Several Codex jobs in one wave share the single worker account, so each could read or alter the others'
    work folders. Off unless the founder's workflow sets GEE_SHARED_WORKER=allow (test mode: allowed)."""
    return test_mode() or not worker_user() or os.environ.get("GEE_SHARED_WORKER") == "allow"


def worker_user():
    """OS-level wall: every process that runs model-driven code (codex exec) runs as this unix account, with an
    empty environment, so it cannot read the engine's environment, tokens or queue clone. Required outside tests."""
    return os.environ.get("GEE_WORKER_USER") or None


def calib_user():
    """Second account for running generated calibration tests: no network, no access to the Codex sign-in."""
    return os.environ.get("GEE_CALIB_USER") or None


def wall_problem(user):
    """A wall account must exist, be unprivileged and be different from the engine and from the other wall."""
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return "account %s does not exist" % user
    if pw.pw_uid == 0 or pw.pw_gid == 0:
        return "account %s is root-equivalent" % user
    if pw.pw_uid == os.getuid():
        return "account %s is the engine's own account" % user
    if worker_user() and worker_user() == calib_user():
        return "the worker and calibration walls are the same account"
    others = [u for u in (worker_user(), calib_user()) if u and u != user]
    for o in others:
        try:
            if pwd.getpwnam(o).pw_uid == pw.pw_uid:
                return "accounts %s and %s share a uid" % (user, o)
        except KeyError:
            pass
    return None


def require_wall(user, what):
    if not user:
        if not test_mode():
            raise JobFinal("blocked", "WORKER_WALL_MISSING", "refusing to run %s without a separate unix account" % what,
                           halt=True)
        return
    why = wall_problem(user)
    if why:
        raise JobFinal("blocked", "WORKER_WALL_INVALID", "refusing to run %s: %s" % (what, why), halt=True)


def _sudo(*cmd):
    try:
        return subprocess.run(["sudo", "-n", *cmd], capture_output=True, env=git_env(), check=False, timeout=60)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, b"", b"timeout")


def _sudo_ok(what, *cmd):
    r = _sudo(*cmd)
    if r.returncode != 0:
        raise JobFinal("blocked", "WALL_OPERATION_FAILED", "%s failed (exit %d); the engine stops using the wall for "
                       "this run" % (what, r.returncode), halt=True)


def hand_to(user, path):
    """Give a work folder to `user` only (0700). -h/-P: never follow a symlink found inside. The folder sits in an
    engine-owned parent (work_root), so the account cannot rename or replace the folder itself."""
    if user:
        _sudo_ok("handing the work folder to the wall account", "chown", "-R", "-h", "-P", "%s:%s" % (user, user), path)
        _sudo_ok("restricting the work folder", "chmod", "-R", "u+rwX,go-rwx", path)


def take_back(path):
    """Return a work folder to the engine account. Callers only do this after kill_user() has verified that the
    wall account has no process left, so nothing can change the tree while (or after) it is taken back."""
    if worker_user() or calib_user():
        _sudo_ok("taking the work folder back", "chown", "-R", "-h", "-P", "%d:%d" % (os.getuid(), os.getgid()), path)


def kill_user(user):
    """Kill every process of a wall account and verify that none is left (bounded). Raises if any survives."""
    if not user:
        return
    end = time.monotonic() + 30
    while time.monotonic() < end:
        _sudo("pkill", "-KILL", "-u", user)
        r = _sudo("pgrep", "-u", user)
        if r.returncode == 1:   # 1 = no process matched (0 = some left, other = pgrep failed: not "empty")
            return
        time.sleep(0.25)
    raise JobFinal("blocked", "WORKER_TEARDOWN_FAILED", "processes of %s survived 30 s of kill attempts; the engine "
                   "reads nothing from it and stops" % user, halt=True)


_WORK_ROOT = []
_WORK_LOCK = threading.Lock()


def work_root():
    """Engine-owned parent (0711) for every work folder: a wall account can enter its own folder but cannot rename,
    delete or replace the folder entry, which it could do in a shared sticky /tmp once it owns the entry."""
    with _WORK_LOCK:
        if not _WORK_ROOT:
            d = tempfile.mkdtemp(prefix="gee-run-")
            os.chmod(d, 0o711)
            _WORK_ROOT.append(d)
        return _WORK_ROOT[0]


def work_dir(prefix):
    return tempfile.mkdtemp(prefix=prefix, dir=work_root())


_wave = threading.local()


class WaveGate:
    """Parallel Codex jobs share one worker account, so no single job can kill that account's processes. Each job
    arrives here after its Codex process ends; the last one to arrive kills and verifies the whole account, takes
    every folder back, then releases all of them. Only then does any job read what the worker wrote."""

    def __init__(self, n, user):
        self.n, self.user, self.dirs, self.cv, self.done, self.error = n, user, [], threading.Condition(), False, None

    def arrive(self, path=None):
        with self.cv:
            if path:
                self.dirs.append(path)
            self.n -= 1
            if self.n <= 0 and not self.done:
                try:
                    kill_user(self.user)
                    for d in self.dirs:
                        take_back(d)
                except JobFinal as e:
                    self.error = e
                except Exception as e:   # never strand the other jobs of the wave
                    self.error = JobFinal("blocked", "WORKER_TEARDOWN_FAILED", "teardown raised %s" % type(e).__name__,
                                          halt=True)
                self.done = True
                self.cv.notify_all()
            while not self.done:
                self.cv.wait()
            if self.error and path:
                raise self.error


def remove_tree(path):
    shutil.rmtree(path, ignore_errors=True)
    if (worker_user() or calib_user()) and os.path.exists(path):   # files still owned by a wall account
        _sudo("rm", "-rf", "--one-file-system", path)


def as_user(user, cmd, timeout, extra_env=None, net=True, cwd=None):
    """Wrap cmd to run as `user` with a minimal, explicit environment (and optionally no network)."""
    env = {"PATH": os.environ.get("GEE_WORKER_PATH") or os.environ.get("PATH", ""), "HOME": "/home/" + user,
           "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    if user == worker_user() and os.environ.get("GEE_WORKER_CODEX_HOME"):
        env["CODEX_HOME"] = os.environ["GEE_WORKER_CODEX_HOME"]
    env.update(extra_env or {})
    inner = ["env", "-i"] + (["-C", cwd] if cwd else []) + ["%s=%s" % kv for kv in sorted(env.items())] + ["timeout", "--signal=KILL", str(int(timeout))] + cmd
    if net:
        return ["sudo", "-n", "-u", user, "-H"] + inner
    return ["sudo", "-n", "unshare", "--net", "--", "runuser", "-u", user, "--"] + inner


CHILD_OUT_CAP = 64 * 1024 * 1024   # stdout (Codex's JSONL log); more than this is refused, never cut silently
CHILD_ERR_CAP = 4 * 1024 * 1024


def _reader(stream, cap, box):
    """Read a pipe to its end; keep at most `cap` bytes, count the rest (the child never blocks on a full pipe)."""
    buf, total = bytearray(), 0
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if len(buf) < cap:
                buf += chunk[:cap - len(buf)]
    except (OSError, ValueError):
        pass
    box.append((bytes(buf), total > cap))


def _communicate(p, timeout):
    """Like Popen.communicate, but with bounded memory. Returns (out, err, truncated) or raises TimeoutExpired."""
    boxes = ([], [])
    ts_ = [threading.Thread(target=_reader, args=(p.stdout, CHILD_OUT_CAP, boxes[0]), daemon=True),
           threading.Thread(target=_reader, args=(p.stderr, CHILD_ERR_CAP, boxes[1]), daemon=True)]
    for t in ts_:
        t.start()
    p.wait(timeout=timeout)
    for t in ts_:
        t.join(15)   # bounded: a surviving descendant holding a pipe must not hang the engine
    for f in (p.stdout, p.stderr):
        try:
            f.close()
        except OSError:
            pass
    (out, t1), (err, t2) = (boxes[0] or [(b"", True)])[0], (boxes[1] or [(b"", True)])[0]
    return out, err, t1 or t2


def run_child(cmd, cwd, timeout, env=None, user=None, net=True, extra_env=None):
    """Run a child in its own process group; kill the whole group on timeout. With `user`, the child runs as
    that account inside a folder only it can use, and the folder is handed back before this returns."""
    if user:
        hand_to(user, cwd)
        cmd, timeout_outer = as_user(user, cmd, timeout, extra_env, net, cwd), timeout + 20
    else:
        timeout_outer = timeout
    gate = getattr(_wave, "gate", None) if user and user == worker_user() and not getattr(_wave, "arrived", False) else None
    arrived = False
    try:
        p = subprocess.Popen(cmd, cwd="/" if user else cwd, env=env if env is not None else child_env(), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            out, err, truncated = _communicate(p, timeout_outer)
            if user and p.returncode == 137:   # killed by the inner `timeout`
                raise ExecError("TIMEOUT", "executor exceeded timeout of %ss" % timeout, outcome="timeout")
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            if user and not gate:
                kill_user(user)
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                pass
            for f in (p.stdout, p.stderr):
                try:
                    f.close()
                except OSError:
                    pass
            raise ExecError("TIMEOUT", "executor exceeded timeout of %ss" % timeout, outcome="timeout")
    finally:
        if gate:
            arrived = True
            _wave.arrived = True
            gate.arrive(cwd)
        elif user:
            kill_user(user)   # nothing else of this account may run now: verify it is empty before taking back
            take_back(cwd)
    if truncated:   # the log is incomplete, so checks that read it (forbidden tools, usage) cannot be trusted
        raise JobFinal("failed", "CHILD_OUTPUT_TOO_LARGE", "the child wrote more than %d MiB of output; result "
                       "discarded and Codex stops for this run" % (CHILD_OUT_CAP // 1048576), halt=bool(user))
    return p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


# ---------------------------------------------------------------- git-backed queue
class Ctx:
    def __init__(self, queue, worker_id=None, run_id=None, branch=None, remote="origin"):
        if not os.path.isdir(queue):
            raise EngineFault("queue directory not found: %s" % queue)
        self.queue = os.path.realpath(queue)
        r = subprocess.run(["git", "-C", self.queue, "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                           env=git_env())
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
        r = subprocess.run(["git", "-C", self.root, *args], capture_output=True, text=True, env=git_env())
        if check and r.returncode != 0:
            raise EngineFault("git %s failed: %s" % (args[0], redact(r.stderr.strip()[-300:])))
        return r

    def p(self, *parts):
        return os.path.join(self.queue, *parts)

    def write(self, rel, data, append=False):
        """Every queue write goes through here: no symlink anywhere on the path, opened with O_NOFOLLOW."""
        safe_write(self.queue, rel, data, append)

    def write_json(self, rel, obj):
        self.write(rel, (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode())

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
                mine = self.git("rev-parse", "HEAD").stdout.strip()
                r = self.git("push", "-q", self.remote, "HEAD:refs/heads/%s" % self.branch, check=False)
                if r.returncode == 0:
                    return value
                last = redact(r.stderr.strip()[-300:])
                try:   # ambiguous result: the remote may have accepted the push although the client saw a failure
                    self.fetch()
                    if self.git("merge-base", "--is-ancestor", mine, "%s/%s" % (self.remote, self.branch),
                                check=False).returncode == 0:
                        return value
                except EngineFault:
                    pass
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
    if any(str(k).startswith("_") for k in obj):
        return "fields starting with _ are reserved for the engine"
    if stem in deps:
        return "a request cannot depend on itself"
    bounds = {"timeout_s": (1, 3600), "max_attempts": (1, 5), "lease_s": (60, 7200)}
    for k, (lo, hi) in bounds.items():
        if k in obj:
            v = obj[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or v <= 0:
                return "%s must be a positive number" % k
            if not test_mode() and not lo <= v <= hi:
                return "%s must be between %s and %s" % (k, lo, hi)
    if "test_hooks" in obj:
        if not test_mode():
            return "test_hooks are only accepted by an engine running in test mode"
        if not isinstance(obj["test_hooks"], dict):
            return "test_hooks must be an object"
    return None


def request_digest(obj):
    return sha256_hex(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


def lease_seconds(req):
    """A lease always outlives the job's own timeout, so a live job is never presumed dead."""
    if test_mode():
        return float(req.get("lease_s", 900))
    margin = (5 if test_mode() else 120) + (0 if test_mode() or req.get("type") not in EXCLUSIVE_TYPES else 600)
    return max(float(req.get("lease_s", 900)), float(req.get("timeout_s", 600)) + margin)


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
        self.cyclic = self._cycles()
        for sub, store in (("claims", self.claims), ("attempts", self.attempts)):
            for name in self._ls(ctx, sub):
                m = re.match(r"^(.+)\.a(\d+)\.json$", name)
                if m:
                    try:
                        store.setdefault(m.group(1), {})[int(m.group(2))] = read_json(ctx.p(sub, name))
                    except (ValueError, OSError):
                        store.setdefault(m.group(1), {})[int(m.group(2))] = {}

    def _cycles(self):
        """Ids that sit on (or depend on) a dependency cycle: they can never run."""
        # Iterative (no recursion limit): a node is bad if it is on a cycle or depends on a bad node.
        deps = {r: [d for d in self.valid[r].get("depends_on", []) if d in self.valid] for r in self.valid}
        WHITE, GREY, BLACK = 0, 1, 2
        color, bad = {r: WHITE for r in deps}, set()
        for root in sorted(deps):
            if color[root] != WHITE:
                continue
            stack, path = [(root, iter(deps[root]))], [root]
            color[root] = GREY
            while stack:
                node, it = stack[-1]
                nxt = next(it, None)
                if nxt is None:
                    stack.pop()
                    path.pop()
                    color[node] = BLACK
                    if any(d in bad for d in deps[node]):
                        bad.add(node)
                    continue
                if color[nxt] == GREY:
                    bad.update(path[path.index(nxt):])
                elif color[nxt] == WHITE:
                    color[nxt] = GREY
                    stack.append((nxt, iter(deps[nxt])))
                    path.append(nxt)
        changed = True
        while changed:   # propagate to everything that depends on a bad node
            changed = False
            for r, ds in deps.items():
                if r not in bad and any(d in bad for d in ds):
                    bad.add(r)
                    changed = True
        return bad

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
        if rid in self.cyclic:
            return "cycle", None
        for d in req.get("depends_on", []):
            if d not in self.receipts:
                return "waiting-deps", d
            if self.receipts[d].get("status") != "done":
                return "dep-failed", d
            if not test_mode() and self.receipts[d].get("type") in EXECUTOR_TYPES and \
                    self.receipts[d].get("executor") != "codex":
                return "dep-stub", d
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
    ctx.write("inbox/founder-inbox.md", body.encode())


def fenced(ctx, st, claim):
    """True only while our claim is the highest attempt, its lease is still running, no receipt or attempt
    record exists for it, and the request file still says exactly what we claimed."""
    rid, n = claim["id"], claim["attempt"]
    claims = st.claims.get(rid, {})
    mine = claims.get(n, {})
    try:
        live = parse_ts(mine.get("lease_expires_at")) > now()
    except (TypeError, ValueError):
        live = False
    req = st.valid.get(rid)
    return (rid not in st.receipts and max(claims, default=0) == n and live
            and n not in st.attempts.get(rid, {}) and req is not None
            and request_digest(req) == mine.get("request_sha256") == claim.get("request_sha256")
            and mine.get("worker_id") == ctx.worker_id and mine.get("run_id") == ctx.run_id)


def claim_wave(ctx, limit, uses_codex=False):
    """One atomic mutation: housekeeping receipts for jobs that will never run, plus up to `limit` claims."""
    out = {}

    def fn():
        claimed, house = [], []

        def final(rid, typ, status, attempt, history, code, msg):
            ctx.write_json("receipts/%s.json" % rid,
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
                elif state == "cycle":
                    final(rid, req["type"], "blocked", 0, [], "DEPENDENCY_CYCLE",
                          "depends_on forms a cycle; the request can never run")
                elif state == "dep-stub":
                    final(rid, req["type"], "blocked", 0, [], "DEPENDENCY_NOT_REAL",
                          "dependency %s was answered by the stub, not by OpenAI" % d)
                elif state == "exhausted":
                    final(rid, req["type"], "failed", d, st.history(rid), "MAX_ATTEMPTS_EXHAUSTED",
                          "all %d attempt(s) used without a result" % d)
            if len(house) == before:
                break
        elig = [(req, st.classify(rid, t)[1]) for rid, req in st.valid.items() if st.classify(rid, t)[0] == "eligible"]
        elig.sort(key=lambda e: (e[0].get("priority") != "high", parse_ts(e[0]["created_at"]), e[0]["id"]))
        picks, prs = [], set()
        for req, n in elig:
            if len(picks) >= limit:
                break
            if req["type"] == "codex_review_request":   # at most one review job per pull request at a time
                key = (str(req.get("repo")), str(req.get("pr")))
                if key in prs:
                    continue
                prs.add(key)
            if uses_codex and ctx.halt_codex and req["type"] in EXECUTOR_TYPES:
                continue
            if uses_codex and req["type"] in EXECUTOR_TYPES and not shared_worker_allowed() and \
                    any(r["type"] in EXECUTOR_TYPES for r, _ in picks):
                continue   # one worker account: two Codex jobs at once could read or change each other's folder
            if req["type"] in EXCLUSIVE_TYPES:
                if not picks:   # seal/release run alone
                    picks = [(req, n)]
                    break
                continue
            picks.append((req, n))
        # Codex jobs of one wave wait for each other at the WaveGate, so each gets the wave's longest lease
        wave_lease = max([lease_seconds(r) for r, _ in picks if r["type"] in EXECUTOR_TYPES] or [0])
        for req, n in picks:
            t = now()
            lease = max(lease_seconds(req), wave_lease) if req["type"] in EXECUTOR_TYPES and not test_mode() else lease_seconds(req)
            claim = {"id": req["id"], "attempt": n, "worker_id": ctx.worker_id, "run_id": ctx.run_id,
                     "request_sha256": request_digest(req), "engine": ENGINE_VERSION,
                     "claimed_at": ts(t), "lease_expires_at": ts(t + dt.timedelta(seconds=lease))}
            ctx.write_json("claims/%s.a%d.json" % (req["id"], n), claim)
            claimed.append((req, claim))
        write_inbox(ctx)
        out["claimed"], out["house"] = claimed, house

    ctx.mutate(fn, "gee: claim wave by %s" % ctx.worker_id)
    return out["claimed"], out["house"]


# ---------------------------------------------------------------- sealing primitives
REQUIRED_BUNDLE = ("calibration/bad.py", "calibration/good.py", "tests/test_sealed.py")
SCENARIO_NAME_RE = re.compile(r"^scenarios/[A-Za-z0-9][A-Za-z0-9._-]{0,100}\.json$")
SCENARIO_LIMITS = {"min_files": (1, 1000), "max_files": (1, 2000), "max_total_bytes": (1024, 16 * 1024 * 1024)}


def scenario_contract(job):
    """The request's bundle_contract, bounded and normalised. Raises blocked(INVALID_FIELDS)."""
    c = job.get("bundle_contract")
    if not isinstance(c, dict):
        raise blocked("INVALID_FIELDS", "scenarios mode needs bundle_contract {min_files, ...}")
    out = {"min_files": c.get("min_files"), "max_files": c.get("max_files", 500),
           "max_total_bytes": c.get("max_total_bytes", 4 * 1024 * 1024)}
    for k, (lo, hi) in SCENARIO_LIMITS.items():
        v = out[k]
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            raise blocked("INVALID_FIELDS", "bundle_contract.%s must be a whole number from %d to %d" % (k, lo, hi))
    if out["min_files"] > out["max_files"]:
        raise blocked("INVALID_FIELDS", "bundle_contract.min_files exceeds max_files")
    keys = c.get("required_keys", [])
    if not isinstance(keys, list) or len(keys) > 20 or not all(isinstance(k, str) and 0 < len(k) <= 60 for k in keys):
        raise blocked("INVALID_FIELDS", "bundle_contract.required_keys must be a short list of names")
    idk = c.get("id_key")
    if idk is not None and not (isinstance(idk, str) and 0 < len(idk) <= 60):
        raise blocked("INVALID_FIELDS", "bundle_contract.id_key must be a name")
    out.update(required_keys=keys, id_key=idk)
    return out


def _strict_json(data):
    def pairs(items):
        d = {}
        for k, v in items:
            if k in d:
                raise ValueError("duplicate key")
            d[k] = v
        return d

    def no_const(x):
        raise ValueError("non-standard number %s" % x)

    def finite(x):
        v = float(x)
        if v != v or v in (float("inf"), float("-inf")):
            raise ValueError("number out of range")
        return v
    text = data.decode("utf-8")
    if re.search(r"\\u[dD][89abAB][0-9a-fA-F]{2}(?!\\u[dD][c-fC-F])|(?<!\\u[dD][89abAB][0-9a-fA-F]{2})\\u[dD][c-fC-F][0-9a-fA-F]{2}", text):
        raise ValueError("lone surrogate escape")
    return json.loads(text, object_pairs_hook=pairs, parse_constant=no_const, parse_float=finite)


def check_scenarios(bundle, names, contract):
    """Deterministic well-formedness gate for a scenario bundle: exactly scenarios/*.json, count and size within
    the contract, every file a strict JSON object (UTF-8, no duplicate keys, no NaN) with the required keys and,
    if an id key is named, a unique non-empty string id. Says nothing about whether the expectations are right:
    the observer's reference run after release binds (E1 condition 2)."""
    bad = [n for n in names if not SCENARIO_NAME_RE.fullmatch(n)]
    if bad:
        raise ExecError("BUNDLE_EXTRA_FILES", "scenarios mode allows only scenarios/<name>.json (%d other file(s))" % len(bad))
    if not contract["min_files"] <= len(names) <= contract["max_files"]:
        raise ExecError("BUNDLE_INCOMPLETE", "bundle holds %d scenario file(s); the contract needs %d to %d"
                        % (len(names), contract["min_files"], contract["max_files"]))
    total, ids, problems = 0, set(), {}
    for n in names:
        data = read_nofollow(os.path.join(bundle, n), contract["max_total_bytes"] + 1)
        total += len(data)
        try:
            obj = _strict_json(data)
        except (ValueError, UnicodeDecodeError):
            problems["not strict JSON"] = problems.get("not strict JSON", 0) + 1
            continue
        if not isinstance(obj, dict):
            problems["not an object"] = problems.get("not an object", 0) + 1
            continue
        if any(obj.get(k) is None for k in contract["required_keys"]):
            problems["missing a required key"] = problems.get("missing a required key", 0) + 1
        if contract["id_key"]:
            v = obj.get(contract["id_key"])
            if not isinstance(v, str) or not v or v in ids:
                problems["missing or repeated id"] = problems.get("missing or repeated id", 0) + 1
            ids.add(v)
    if total > contract["max_total_bytes"]:
        raise ExecError("BUNDLE_TOO_LARGE", "scenario files total %d bytes; the contract allows %d" % (total, contract["max_total_bytes"]))
    if problems:   # counts only: never a file name or content of a sealed file
        raise ExecError("BUNDLE_MALFORMED", "scenario files failed the well-formedness gate: %s"
                        % ", ".join("%s: %d" % kv for kv in sorted(problems.items())))
    return {"mode": "scenarios", "files_count": len(names), "total_bytes": total, "required_keys": contract["required_keys"],
            "id_key": contract["id_key"], "gate": "well-formedness only (strict JSON objects, required keys, unique ids, "
            "count and size within the contract); the specification's reference run by the observer after release binds"}


def verbatim_binding(ctx, job, spec, inputs):
    """E1 condition 1: the seal is made from the observer's seal request verbatim. The original request file is a
    hash-checked input; its `content` must equal `instructions` byte for byte, and its spec (and public pack, if
    named) must be inputs of this job with the same sha256."""
    src = job.get("source_request")
    if not isinstance(src, dict) or not isinstance(src.get("path"), str) or not SHA64_RE.match(str(src.get("sha256", "")).lower()):
        raise blocked("INVALID_FIELDS", "scenarios mode needs source_request {path, sha256} (the original seal request)")
    if not any(isinstance(i, dict) and i.get("path") == src["path"] for i in inputs):
        raise blocked("INVALID_FIELDS", "source_request must also be listed in inputs")
    with ctx.lock:
        full = os.path.realpath(ctx.p(src["path"]))
        if not full.startswith(ctx.queue + os.sep):
            raise blocked("INPUT_PATH_ESCAPE", "source_request path leaves the queue")
        try:
            raw = read_nofollow(full, 1024 * 1024)
        except OSError:
            raise blocked("INPUT_MISSING", "source_request not found")
    if sha256_hex(raw) != src["sha256"].lower():
        raise blocked("INPUT_HASH_MISMATCH", "source_request sha256 differs from the request")
    try:
        orig = _strict_json(raw)
    except (ValueError, UnicodeDecodeError):
        raise blocked("SOURCE_REQUEST_INVALID", "source_request is not strict JSON")
    if not isinstance(orig, dict) or orig.get("type") != "seal_request":
        raise blocked("SOURCE_REQUEST_INVALID", "source_request is not a seal_request")
    if orig.get("content") != job.get("instructions"):
        raise blocked("NOT_VERBATIM", "instructions differ from the source request's content")
    have = {str(i.get("sha256", "")).lower() for i in inputs if isinstance(i, dict)}
    for field in ("spec", "public_pack"):
        want = (orig.get(field) or {}).get("sha256") if isinstance(orig.get(field), dict) else None
        if field == "spec" and not want:
            raise blocked("SOURCE_REQUEST_INVALID", "source request names no spec sha256")
        if want and str(want).lower() not in have:
            raise blocked("NOT_VERBATIM", "the source request's %s (sha256 %s) is not an input of this job" % (field, want))
    if str(spec.get("sha256", "")).lower() != str(orig["spec"]["sha256"]).lower():
        raise blocked("NOT_VERBATIM", "spec sha256 differs from the source request's spec")
    allowed = {src["sha256"].lower(), str(orig["spec"]["sha256"]).lower()}
    if isinstance(orig.get("public_pack"), dict) and orig["public_pack"].get("sha256"):
        allowed.add(str(orig["public_pack"]["sha256"]).lower())
    if have != allowed or len(inputs) != len(allowed):
        raise blocked("NOT_VERBATIM", "inputs must be exactly the source request, its spec and its public pack")
    m = re.search(r"\bat least (\d{1,4})\b", str(orig.get("content")), re.I)
    contract = job.get("bundle_contract") or {}
    if m and not (isinstance(contract.get("min_files"), int) and contract["min_files"] >= int(m.group(1))):
        raise blocked("NOT_VERBATIM", "bundle_contract.min_files is below the source request's 'at least %s'" % m.group(1))
    sid = str(orig.get("id", ""))
    if not re.fullmatch(r"Q\d{8}T\d{6}Z-[0-9a-f]{4}", sid) or not str(job.get("order", "")).lower().endswith("-" + sid[-4:]):
        raise blocked("NOT_VERBATIM", "order must end with '-<last 4 characters of the source request id>'")
    jd, od = job.get("depends_on") or [], orig.get("depends_on") or []
    if len(jd) != len(od) or not all(j == o or dep_original_id(ctx, j) == o for j, o in zip(jd, od)):
        raise blocked("NOT_VERBATIM", "depends_on must equal the source request's depends_on (its review), or name the "
                                      "engine runs of those reviews (their requests' original_id), in the same order")
    return {"source_request_id": str(orig.get("id"))[:100], "source_request_sha256": src["sha256"].lower(),
            "spec_sha256": str(orig["spec"]["sha256"]).lower(),
            "public_pack_sha256": str((orig.get("public_pack") or {}).get("sha256") or "").lower() or None}


def bundle_files(directory):
    """Exactly the regular files below `directory` (relative names). Refuses symlinks and special files;
    drops Python byte-code caches, which carry no test content."""
    names = []
    for base, dirs, files in os.walk(directory, followlinks=False):
        for d in list(dirs):
            full = os.path.join(base, d)
            if os.path.islink(full):
                raise ExecError("BUNDLE_HAS_LINK", "bundle contains a symbolic link")
            if d == "__pycache__":
                shutil.rmtree(full, ignore_errors=True)
                dirs.remove(d)
        dirs.sort()
        for f in files:
            full = os.path.join(base, f)
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ExecError("BUNDLE_HAS_LINK", "bundle contains a link or special file")
            if f.endswith(".pyc"):
                os.unlink(full)
                continue
            names.append(os.path.relpath(full, directory).replace(os.sep, "/"))
    return sorted(names)


def build_tar(directory, names=None):
    """Reproducible tar of the given regular files (sorted, mtime 0, uid/gid 0, mode 0644). Never follows links."""
    names = bundle_files(directory) if names is None else sorted(names)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in names:
            data = read_nofollow(os.path.join(directory, name))
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode, info.uid, info.gid, info.uname, info.gname = len(data), 0, 0o644, 0, 0, "", ""
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def derive_passphrase(key, order, nonce):
    return hmac.new(key.encode(), ("%s|%s" % (order, nonce)).encode(), hashlib.sha256).hexdigest()


def openssl_crypt(data, passphrase, decrypt=False):
    """Returns the output bytes, or None on failure. The passphrase travels through a private pipe (fd), never
    through an environment variable or command line."""
    rfd, wfd = os.pipe()
    try:
        os.write(wfd, passphrase.encode() + b"\n")
        os.close(wfd)
        wfd = None
        cmd = ["openssl", "enc"] + (["-d"] if decrypt else []) + \
              ["-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-md", "sha256", "-salt", "-pass", "fd:%d" % rfd]
        r = subprocess.run(cmd, input=data, capture_output=True, env={"PATH": os.environ.get("PATH", "")}, pass_fds=(rfd,))
    finally:
        os.close(rfd)
        if wfd is not None:
            os.close(wfd)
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


CAL_RUNNER = r"""
import json, sys, unittest
sys.path.insert(0, ".")
suite = unittest.defaultTestLoader.discover(".", pattern="test_*.py")
res = unittest.TestResult()
suite.run(res)
imp = sum(1 for t, _ in res.errors if type(t).__name__ == "_FailedTest") + len(getattr(unittest.defaultTestLoader, "errors", []))
print("GEE-CAL " + json.dumps({"run": res.testsRun, "failures": len(res.failures), "errors": len(res.errors),
                                "skipped": len(res.skipped), "import_errors": imp}))
sys.exit(0 if res.wasSuccessful() and not res.skipped else 1)
"""


def _cal_counts(out):
    lines = [l for l in out.splitlines() if l.startswith("GEE-CAL ")]
    try:
        raw = json.loads(lines[-1][8:]) if lines else {}
    except ValueError:
        raw = {}
    return {k: min(max(int(raw.get(k, -1)) if isinstance(raw.get(k), int) else -1, -1), 100000)
            for k in ("run", "failures", "errors", "skipped", "import_errors")}


def calibrate(bundle):
    """Deterministic gate (well-formedness only): every sealed test must load and pass on good.py; on bad.py the
    same number of tests must load and at least one must fail by assertion. Runs as the calibration account,
    with no network, in a folder only that account can use."""
    user = calib_user()
    require_wall(user, "calibration")
    res = {}
    tests = {n: read_nofollow(os.path.join(bundle, n)) for n in bundle_files(bundle) if n.startswith("tests/")}
    for name in ("good", "bad"):
        scratch = work_dir("gee-cal-")
        try:
            for rel, data in tests.items():
                write_bytes(os.path.join(scratch, rel[len("tests/"):]), data)
            write_bytes(os.path.join(scratch, "candidate.py"), read_nofollow(os.path.join(bundle, "calibration", name + ".py")))
            write_bytes(os.path.join(scratch, "gee_cal_runner.py"), CAL_RUNNER.encode())
            env = {"PATH": os.environ.get("PATH", ""), "HOME": scratch, "PYTHONDONTWRITEBYTECODE": "1"}
            try:
                rc, out, _ = run_child([sys.executable, "-I", "gee_cal_runner.py"], scratch, 120, env, user=user, net=False)
                res[name] = dict(_cal_counts(out), rc=rc)
            except ExecError:
                res[name] = {"timeout": True}
        finally:
            kill_user(user)
            remove_tree(scratch)
    g, b = res["good"], res["bad"]
    good_ok = not g.get("timeout") and g.get("rc") == 0 and g.get("run", 0) > 0 and g.get("import_errors") == 0 and \
        g.get("failures") == 0 and g.get("errors") == 0 and g.get("skipped") == 0
    bad_ok = not b.get("timeout") and b.get("rc") == 1 and b.get("errors") == 0 and b.get("skipped") == 0 and \
        b.get("run") == g.get("run") and b.get("import_errors") == 0 and b.get("failures", 0) >= 1
    if not (good_ok and bad_ok):
        raise JobFinal("failed", "CALIBRATION_FAILED",
                       "good.py: %s (must load all tests and pass them all); bad.py: %s (same tests must load and at least "
                       "one must fail by assertion); nothing sealed" % (json.dumps(g, sort_keys=True), json.dumps(b, sort_keys=True)))
    return {"good": "pass", "bad": "fail", "tests_count": g["run"], "bad_failures": b["failures"], "bad_errors": b["errors"],
            "gate": "well-formedness only; the specification's reference run is what binds",
            "trust": "advisory: these counts are reported by the sealed tests' own process (untrusted code), so they "
                     "cannot prove what ran; the observer's reference run is the binding evidence"}


def retrieval_check(ctx, order, commitment, key):
    """Fresh clone of the remote; ciphertext must hash to E and decrypt to P."""
    tmp = tempfile.mkdtemp(prefix="gee-retr-")
    try:
        env = git_env()
        hdrs = [l.split(" ", 1) for l in ctx.git("config", "--get-regexp", r"^http\..*extraheader$", check=False).stdout.splitlines() if " " in l]
        env["GIT_CONFIG_COUNT"] = str(len(hdrs))   # hand checkout credentials to the clone via env, not argv
        for i, (k, v) in enumerate(hdrs):
            env["GIT_CONFIG_KEY_%d" % i], env["GIT_CONFIG_VALUE_%d" % i] = k, v
        url = ctx.git("remote", "get-url", ctx.remote).stdout.strip()
        url = re.sub(r"//[^/@]*@", "//", url)   # never put credentials on a command line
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
        elif t == "seal_request" and job.get("seal_mode") == "scenarios":
            n = int((job.get("test_hooks") or {}).get("stub_scenarios", (job.get("bundle_contract") or {}).get("min_files") or 1))
            for i in range(n):
                write_bytes(os.path.join(workdir, "bundle", "scenarios", "s%03d.json" % i),
                            json.dumps({"id": "s%03d" % i, "marker": STUB_MARKER, "expect": {"value": i}}).encode())
            answer = "%s wrote %d toy scenarios" % (STUB_TAG, n)
        elif t == "seal_request":
            write_stub_bundle(workdir)
            answer = "%s wrote a toy bundle for clamp(x, lo, hi)" % STUB_TAG
        elif t == "document_review_request":
            answer = "%s no real review was performed of %d document(s)." % (STUB_TAG, len(job.get("documents") or []))
        else:
            answer = "%s no reasoning was performed. prompt sha256=%s" % (STUB_TAG, sha256_hex(str(job.get("prompt")).encode()))
        return {"answer": answer, "usage": None, "model": "stub", "executor_version": "stub"}


def file_list(paths, cap=150):
    """Input list for the prompt. The prompt is one command-line argument (128 KiB at most on Linux), so a long
    list is cut: the rest is named by count and the worker lists the folder itself."""
    lines = ["- inputs/%s" % p for p in paths[:cap]]
    if len(paths) > cap:
        lines.append("- ... and %d more files under inputs/ (all were copied and hash-checked; run `find inputs -type f` "
                     "to list them)" % (len(paths) - cap))
    return "\n".join(lines)


def codex_prompt(job):
    t = job["type"]
    if t == "ping":
        return "Reply with exactly: PONG %s" % job.get("nonce")
    if t == "analysis_task":
        files = file_list([i.get("path") if isinstance(i, dict) else i for i in job.get("inputs") or []])
        return ("You are a verification worker. %s Do the task below and give your complete answer as your final "
                "message.\n\nTASK:\n%s" % (("The input files are at these exact paths, relative to the current "
                                             "directory:\n%s\n" % files) if files else "There are no input files.",
                                            job.get("prompt")))
    if t == "document_review_request":
        ds = job.get("documents") or []
        docs = file_list([d.get("path") for d in ds])
        verified = "sha256-checked against the request" if ds and all(d.get("sha256") for d in ds) else "NOT hash-checked"
        return ("You are an independent reviewer. Read these documents (" + verified + "):\n%s\n\nRequest:\n%s\n\n"
                "Give your full review in Markdown as your final message. Cite file and section for each finding. "
                "Do not modify any file." % (docs, job.get("ask")))
    if t == "research_request":
        files = file_list([i.get("path") if isinstance(i, dict) else i for i in job.get("inputs") or []])
        return ("You are an independent researcher with live web search. Use web search yourself; do not rely on memory "
                "for anything that can change. Cite every claim with its URL and the page's date (or 'undated'). Say "
                "plainly what you could not find. %s Give your complete answer in Markdown as your final message, ending "
                "with a 'Sources' list.\n\nQUESTIONS:\n%s" % (("Context files (read them, but they are not sources):\n%s\n"
                                                                   % files) if files else "", job.get("prompt")))
    if t == "seal_request" and job.get("seal_mode") == "scenarios":
        c = job.get("bundle_contract") or {}
        files = file_list([i.get("path") if isinstance(i, dict) else i for i in job.get("inputs") or []])
        return ("You are writing a SEALED hidden-test bundle. Nobody who builds the software may ever see it, so never "
                "print, quote or summarise any scenario in your messages.\n\n"
                "Input files (sha256-checked), relative to the current directory:\n%s\n"
                "The specification is ./inputs/%s. Archives (.zip) are public packs: extract them into a scratch folder "
                "OUTSIDE ./bundle (for example ./scratch) and read their README and examples to learn the exact "
                "scenario JSON schema.\n\n"
                "THE SEAL REQUEST, VERBATIM (follow it exactly):\n<<<\n%s\n>>>\n\n"
                "Output rules (checked by a program; anything else makes the seal fail):\n"
                "- Write each scenario as ONE JSON object in its own file ./bundle/scenarios/<name>.json "
                "(name: letters, digits, '.', '_' or '-').\n"
                "- At least %s and at most %s files; nothing else anywhere under ./bundle.\n"
                "- Strict JSON (UTF-8, no comments, no duplicate keys, no NaN)%s%s.\n"
                "- Validate every file before you finish (python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "
                "<file>), then delete ./scratch.\n"
                "Final message: one line with the number of scenario files you wrote, and nothing else."
                % (files, (job.get("spec") or {}).get("path"), job.get("instructions"), c.get("min_files"),
                   c.get("max_files", 500),
                   ("; every object has the keys " + ", ".join(c.get("required_keys"))) if c.get("required_keys") else "",
                   ("; the value of '%s' is a non-empty string, unique across files" % c["id_key"]) if c.get("id_key") else ""))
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


def clean_usage(usage):
    if not isinstance(usage, dict):
        return None
    out = {k: int(usage[k]) for k in USAGE_KEYS
           if isinstance(usage.get(k), (int, float)) and not isinstance(usage.get(k), bool) and 0 <= usage[k] < 10 ** 9}
    return out or None


def reported_model(text):
    for line in text.splitlines():
        m = re.search(r'"model"\s*:\s*"([A-Za-z0-9._:-]{1,60})"', line)
        if m:
            return m.group(1)
    return None


class CodexExecutor:
    """Runs the OpenAI Codex CLI non-interactively, as the worker account, inside the job's own folder."""
    name = "codex"
    _version = None

    @classmethod
    def version(cls):
        if cls._version is None:
            try:
                r = subprocess.run([codex_bin(), "--version"], capture_output=True, text=True, timeout=30, env=child_env())
                m = re.search(r"\d+\.\d+\.\d+[\w.-]*", r.stdout + r.stderr)
                cls._version = m.group(0) if m else "unknown"
            except (OSError, subprocess.SubprocessError):
                cls._version = "unknown"
        return cls._version

    def run(self, job, workdir, timeout):
        require_wall(worker_user(), "Codex")
        model = os.environ.get("GEE_CODEX_MODEL") or None
        last_path = os.path.join(workdir, ".last_message.txt")
        flags = [a for f in CODEX_DISABLED_FEATURES for a in ("--disable", f)]
        cmd = [codex_bin()] + flags + (["--search"] if job["type"] == "research_request" else []) + ["exec", "--json", "--skip-git-repo-check", "--ephemeral", "--sandbox", "workspace-write",
               "-C", workdir, "-o", last_path]
        if job["type"] == "analysis_task" and isinstance(job.get("output_schema"), dict):
            write_json(os.path.join(workdir, ".output_schema.json"), job["output_schema"])
            cmd += ["--output-schema", os.path.join(workdir, ".output_schema.json")]
        for img in job.get("_images") or []:   # set by the engine from checked inputs only
            cmd += ["-i", os.path.join(workdir, "inputs", img)]
        if model:
            cmd += ["-m", model]
        try:
            # "--" ends the options: `-i` takes several values and would otherwise swallow the prompt
            rc, out, err = run_child(cmd + ["--", codex_prompt(job)], workdir, timeout, user=worker_user())
        except FileNotFoundError:
            raise JobFinal("blocked", "CODEX_NOT_INSTALLED", "the codex binary is not on PATH", halt=True)
        finally:
            if job["type"] in EXCLUSIVE_TYPES:   # nothing else runs beside a seal: stop every worker process
                kill_user(worker_user())
        if forbidden_tool_events(out):
            raise JobFinal("failed", "FORBIDDEN_TOOL_USED", "the worker's log shows an app or MCP tool call; answer "
                           "discarded and the engine stops using Codex for this run", halt=True)
        usage, last, errors = parse_codex_jsonl(out)
        info = {"usage": clean_usage(usage), "model": model or reported_model(out) or "default (not reported by codex)",
                "executor_version": "codex-cli " + self.version(), "web_search": job["type"] == "research_request",
                "web_search_calls": out.count('"web_search') if job["type"] == "research_request" else 0}
        if rc != 0:
            text = err + "\n" + "\n".join(errors)
            tail = "[withheld for seal_request]" if job["type"] == "seal_request" else log_tail(text)
            if re.search(r"usage limit|rate limit|429", text, re.I):
                raise JobFinal("blocked", "OPENAI_USAGE_LIMIT", "codex reported a usage or rate limit", rc, tail, halt=True)
            if re.search(r"401|not logged in|login|auth", text, re.I):
                raise JobFinal("blocked", "OPENAI_AUTH_MISSING", "codex is not logged in or its login was rejected", rc, tail, halt=True)
            raise ExecError("CODEX_EXIT_%d" % rc, "codex exec exited with code %d" % rc, rc, tail)
        try:
            text = read_nofollow(last_path, 2 * 1024 * 1024).decode("utf-8", "replace").strip()
            last = text or last
        except OSError:
            pass
        if last is None:
            raise ExecError("CODEX_NO_ANSWER", "codex exec exited 0 but produced no final message", rc)
        return dict(info, answer=last)


def codex_bin():
    """Absolute path of the codex binary the runner installed and verified (GEE_CODEX_BIN); bare name in tests."""
    return os.environ.get("GEE_CODEX_BIN") or "codex"


def resolve_executor(spec):
    if not isinstance(spec, str):
        return spec
    if spec == "auto":
        home = os.environ.get("GEE_WORKER_CODEX_HOME") or os.environ.get("CODEX_HOME") or \
            os.path.join(os.path.expanduser("~"), ".codex")
        spec = "codex" if shutil.which("codex") and os.path.isfile(os.path.join(home, "auth.json")) else "stub"
    return CodexExecutor() if spec == "codex" else StubExecutor()


# ---------------------------------------------------------------- job handlers
def blocked(code, message):
    return JobFinal("blocked", code, message)


def copy_inputs(ctx, workdir, items):
    """Deterministic input check: inside QUEUE, present, sha256 as stated. Copies to <workdir>/inputs/."""
    seen = []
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
            if os.path.getsize(src) > INPUT_BUDGET:
                raise blocked("INPUT_TOO_LARGE", "input %s is larger than %d bytes" % (rel, INPUT_BUDGET))
            with open(src, "rb") as f:
                data = f.read(INPUT_BUDGET + 1)
            want = item.get("sha256") if isinstance(item, dict) else None
            if want and sha256_hex(data) != str(want).lower():
                raise blocked("INPUT_HASH_MISMATCH", "sha256 of %s is %s, request says %s" % (rel, sha256_hex(data), want))
            write_bytes(os.path.join(workdir, "inputs", os.path.relpath(src, ctx.queue)), data)
            seen.append({"path": os.path.relpath(src, ctx.queue), "sha256": sha256_hex(data), "bytes": len(data),
                         "sha256_checked_against_request": bool(want)})
    return seen


def h_ping(ctx, job, claim, wd, ex):
    r = ex.run(job, wd, job.get("timeout_s", 600))
    return {"result": {"echo": job.get("nonce"), "answer": r["answer"]}, "usage": r.get("usage"), "model": r.get("model"),
            "executor_version": r.get("executor_version")}


NO_ACCESS = re.compile(r"(could ?n.?t|can ?not|unable to) (access|read|open|find)|sandbox (failed|setup)|"
                       r"please (upload|paste|attach)", re.I)


def answer_job(ctx, job, wd, ex, inputs, name):
    seen = copy_inputs(ctx, wd, inputs)
    r = ex.run(job, wd, job.get("timeout_s", 600))
    answer = r["answer"] if isinstance(r["answer"], str) else json.dumps(r["answer"], indent=2)
    flagged = bool(inputs and NO_ACCESS.search(answer))
    if flagged and len(answer) < 1500:
        # The worker answered, but says it could not read its inputs: a non-answer must never pass as "done".
        raise JobFinal("failed", "WORKER_COULD_NOT_READ_INPUTS",
                       "the worker reported it could not read its inputs: %s" % redact(answer[:300]))
    if name == "answer.md" and isinstance(job.get("output_schema"), dict):
        try:
            json.loads(answer)
            name = "answer.json"
        except ValueError:
            pass
    return {"result": {"answer": answer[:4000], "truncated": len(answer) > 4000, "mentions_missing_inputs": flagged,
                       "web_search_calls": r.get("web_search_calls") if job["type"] == "research_request" else None, "full_answer": "artifacts/%s/%s" % (job["id"], name)},
            "files": {"artifacts/%s/%s" % (job["id"], name): (answer + "\n").encode()},
            "usage": r.get("usage"), "model": r.get("model"), "executor_version": r.get("executor_version"), "inputs": seen}


def h_analysis(ctx, job, claim, wd, ex):
    if not isinstance(job.get("prompt"), str):
        raise blocked("INVALID_FIELDS", "analysis_task needs a string `prompt`")
    return answer_job(ctx, job, wd, ex, job.get("inputs") or [], "answer.md")


def h_research(ctx, job, claim, wd, ex):
    if not isinstance(job.get("prompt"), str):
        raise blocked("INVALID_FIELDS", "research_request needs a string `prompt`")
    out = answer_job(ctx, job, wd, ex, job.get("inputs") or [], "research.md")
    full = next(iter((out.get("files") or {}).values()), b"").decode("utf-8", "replace")
    if not re.search(r"https?://", full):
        raise JobFinal("failed", "RESEARCH_WITHOUT_SOURCES", "the answer cites no web source; a research job must")
    if not (out["result"].get("web_search_calls") or 0) > 0:
        raise JobFinal("failed", "RESEARCH_WITHOUT_SEARCH", "the worker's log shows no web search; links cannot be "
                       "from live research")
    return out


def h_review(ctx, job, claim, wd, ex):
    docs = job.get("documents")
    if not isinstance(docs, list) or not docs or not isinstance(job.get("ask"), str):
        raise blocked("INVALID_FIELDS", "document_review_request needs `documents` and `ask`")
    imgs = [d.get("path") for d in docs if isinstance(d, dict) and re.search(r"\.(png|jpe?g|webp)$", str(d.get("path")), re.I)]
    # images go to Codex as attachments; the list is always rebuilt here, never taken from the request
    job = dict(job, _images=[os.path.relpath(os.path.realpath(ctx.p(p)), ctx.queue) for p in imgs])
    return answer_job(ctx, job, wd, ex, docs, "review.md")


def h_synthetic(ctx, job, claim, wd, ex):
    work = float(job.get("work_s", 0))
    if test_mode():
        work = float(((job.get("test_hooks") or {}).get("work_s_on_attempt") or {}).get(str(claim["attempt"]), work))
    run_child([sys.executable, "-c", "import sys,time; time.sleep(float(sys.argv[1]))", str(work)], wd, job.get("timeout_s", 600))
    return {"result": {"sha256": sha256_hex(json.dumps(job.get("payload"), sort_keys=True).encode()), "slept": work}}


# ---------------------------------------------------------------- codex_review_request (deterministic, no AI)
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
REVIEW_PHRASE = "@codex review"


def github_api(method, path, body=None):
    """Tiny GitHub REST client for the review token. The token never leaves this process. Only GET and the one
    comment POST are ever called; the reviews and merge endpoints are never used."""
    import urllib.request, urllib.error
    if method not in ("GET", "POST") or (method == "POST" and not re.match(r"^/repos/[^/]+/[^/]+/issues/\d+/comments$", path)):
        raise EngineFault("github_api: call outside the allow-list refused")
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
        try:
            why = str(json.loads(e.read(4096).decode("utf-8", "replace")).get("message", ""))[:200]
        except (ValueError, AttributeError, OSError):
            why = ""
        accepted = (e.headers.get("X-Accepted-GitHub-Permissions") or "")[:200] if e.headers else ""
        detail = "GitHub answered %d for %s %s%s%s" % (e.code, method, path.split("?")[0],
                                                       (": " + redact(why)) if why else "",
                                                       (" (needs: %s)" % accepted) if accepted else "")
        if e.code in (401, 403, 404):
            raise blocked("REVIEW_TOKEN_NO_ACCESS", detail)
        raise ExecError("GITHUB_HTTP_%d" % e.code, detail)
    except OSError as e:
        raise ExecError("GITHUB_UNREACHABLE", type(e).__name__)


def trusted_review_logins():
    """Only "@codex review" comments by these accounts count as an existing request (Codex ignores the agent
    account's own requests, so those must never suppress a real one). Default: the review token's own account."""
    env = [l.strip().lower() for l in os.environ.get("GEE_REVIEW_TRUSTED_LOGINS", "").split(",") if l.strip()]
    if env:
        return env
    me = github_api("GET", "/user")
    return [str((me or {}).get("login", "")).lower()] if (me or {}).get("login") else []


def _pr_state(repo, pr, want):
    p = github_api("GET", "/repos/%s/pulls/%d" % (repo, pr))
    head = (p.get("head") or {}).get("sha")
    if p.get("state") != "open" or p.get("merged"):
        raise blocked("PR_NOT_OPEN", "pull request %s#%d is %s" % (repo, pr, "merged" if p.get("merged") else p.get("state")))
    if head != want:
        raise blocked("HEAD_MOVED", "head is %s, request expects %s" % (head, want))
    return head


def h_codex_review(ctx, job, claim, wd, ex):
    """Post one "@codex review" on an open PR whose head is exactly the expected commit. Never anything else."""
    repo, pr, want = job.get("repo"), job.get("pr"), str(job.get("expected_head_sha", "")).lower()
    allowed = [r.strip() for r in os.environ.get("GEE_REVIEW_REPOS", "").split(",") if r.strip()]
    if not isinstance(repo, str) or not isinstance(pr, int) or isinstance(pr, bool) or not SHA_RE.match(want):
        raise blocked("INVALID_FIELDS", "codex_review_request needs repo (owner/name), pr (number), expected_head_sha (40 hex)")
    if repo not in allowed:
        raise blocked("REPO_NOT_ALLOWED", "%s is not on this engine's review allow-list" % repo)
    head = _pr_state(repo, pr, want)
    commit = github_api("GET", "/repos/%s/commits/%s" % (repo, head))
    head_time = parse_ts(((commit.get("commit") or {}).get("committer") or {}).get("date"))
    trusted = trusted_review_logins()
    for page in range(1, 31):
        cs = github_api("GET", "/repos/%s/issues/%d/comments?per_page=100&page=%d" % (repo, pr, page))
        for c in cs:
            if c.get("body", "").strip().lower() == REVIEW_PHRASE and parse_ts(c["created_at"]) >= head_time \
                    and str((c.get("user") or {}).get("login", "")).lower() in trusted:
                return {"result": {"repo": repo, "pr": pr, "head_sha": head, "posted": False,
                                   "already_requested_by_comment": c.get("id"), "url": c.get("html_url")}}
        if len(cs) < 100:
            break
    # Last checks immediately before the one write: head unchanged, our lease still has a safe margin.
    _pr_state(repo, pr, want)
    if parse_ts(claim["lease_expires_at"]) - now() < dt.timedelta(seconds=60):
        raise ExecError("LEASE_TOO_SHORT", "lease nearly expired before posting; not posted")
    c = github_api("POST", "/repos/%s/issues/%d/comments" % (repo, pr), {"body": REVIEW_PHRASE})
    return {"result": {"repo": repo, "pr": pr, "head_sha": head, "posted": True, "comment_id": c.get("id"),
                       "url": c.get("html_url")}}


def order_of(job):
    order = job.get("order")
    if not isinstance(order, str) or not ORDER_RE.match(order):
        raise blocked("INVALID_FIELDS", "`order` must be a simple name such as WO-SYN1")
    return order


def seals_enabled():
    """Seal creation is a founder decision: only the founder's workflow can switch it on (GEE_SEALS=on)."""
    return test_mode() or os.environ.get("GEE_SEALS") == "on"


def dep_original_id(ctx, rid):
    """original_id of an engine request (the Drive id it was run for), or None."""
    if not isinstance(rid, str) or not ID_RE.match(rid):
        return None
    path = ctx.p("requests", rid + ".json")
    try:
        with ctx.lock:
            req = read_json(path)
    except (OSError, ValueError):
        return None
    oid = req.get("original_id") if isinstance(req, dict) else None
    return oid if isinstance(oid, str) and ID_RE.match(oid) else None

def h_seal(ctx, job, claim, wd, ex):
    if not seals_enabled():
        raise blocked("SEALS_DISABLED", "seal creation is switched off in the founder's engine workflow (GEE_SEALS)")
    order, spec, mode = order_of(job), job.get("spec"), job.get("seal_mode", "unittest")
    if not isinstance(spec, dict) or not spec.get("sha256"):
        raise blocked("INVALID_FIELDS", "seal_request needs spec {path, sha256}")
    if mode not in ("unittest", "scenarios"):
        raise blocked("INVALID_FIELDS", "seal_mode must be unittest or scenarios")
    if mode == "unittest" and not test_mode() and "unittest" not in os.environ.get("GEE_SEAL_MODES", "").split(","):
        raise blocked("SEAL_MODE_NOT_ALLOWED", "real seals must use seal_mode scenarios (bound to the observer's request); "
                      "unittest seals need GEE_SEAL_MODES=unittest in the founder's workflow")
    binding, contract = None, None
    if mode == "scenarios":
        inputs = job.get("inputs")
        if not isinstance(inputs, list) or not all(isinstance(i, dict) and i.get("sha256") for i in inputs) or \
                not any(i.get("path") == spec.get("path") and str(i.get("sha256")).lower() == str(spec["sha256"]).lower() for i in inputs):
            raise blocked("INVALID_FIELDS", "scenarios mode needs inputs [{path, sha256}] including the spec")
        if not isinstance(job.get("instructions"), str) or not job["instructions"].strip() or len(job["instructions"]) > 20000:
            raise blocked("INVALID_FIELDS", "scenarios mode needs the seal request's content as `instructions`")
        contract = scenario_contract(job)
        binding = verbatim_binding(ctx, job, spec, inputs)
        seen = copy_inputs(ctx, wd, inputs)
    else:
        seen = copy_inputs(ctx, wd, [spec])
    key = os.environ.get("SEAL_MASTER_KEY")
    if not key:
        raise blocked("SEAL_KEY_MISSING", "SEAL_MASTER_KEY is not set for this worker")
    digest = request_digest(job)
    cpath, bpath = ctx.p("commitments", order + ".json"), ctx.p("bundles", order + "-bundle.enc")
    with ctx.lock:
        commitment = read_json(cpath) if os.path.exists(cpath) else None
        ever = ctx.git("log", "--format=%H", "-1", "--", os.path.relpath(cpath, ctx.root), check=False).stdout.strip()
    if commitment is None and ever:
        raise blocked("ALREADY_SEALED", "order %s had a commitment earlier in the queue history (now missing); it is "
                      "never re-sealed" % order)
    if commitment and not (isinstance(commitment.get("commit_mac"), str)
                           and hmac.compare_digest(commitment["commit_mac"], commit_mac(key, commitment))):
        raise blocked("COMMITMENT_NOT_AUTHENTIC", "commitments/%s.json was not written by this engine's sealing step "
                      "(or was edited); it is never resumed or signed" % order)
    if commitment and (commitment.get("request_id") != job["id"] or commitment.get("request_sha256") != digest):
        raise blocked("ALREADY_SEALED", "order %s already has a commitment from another request (or another version "
                                        "of this request); it is never re-sealed" % order)
    r = {"usage": None, "model": None, "executor_version": None}
    if commitment is None:   # otherwise: an earlier attempt of this same request sealed, then died; only re-check
        t0 = ts(now())
        r = dict(ex.run(job, wd, job.get("timeout_s", 600)), started_at=t0)
        r["finished_at"] = ts(now())
        bundle = os.path.join(wd, "bundle")
        if not os.path.isdir(bundle) or os.path.islink(bundle):
            raise ExecError("BUNDLE_INCOMPLETE", "executor did not produce a bundle folder")
        names = bundle_files(bundle)
        if mode == "scenarios":
            calibration = check_scenarios(bundle, names, contract)
        else:
            missing = [n for n in REQUIRED_BUNDLE if n not in names]
            extra = [n for n in names if n not in REQUIRED_BUNDLE]
            if missing or extra:
                raise ExecError("BUNDLE_INCOMPLETE" if missing else "BUNDLE_EXTRA_FILES",
                                "bundle must hold exactly %s (missing %d, extra %d)" % (", ".join(REQUIRED_BUNDLE), len(missing), len(extra)))
            calibration = calibrate(bundle)
        plain = build_tar(bundle, names)
        nonce = secrets.token_hex(8)
        blob = openssl_crypt(plain, derive_passphrase(key, order, nonce))
        if blob is None:
            raise ExecError("ENCRYPT_FAILED", "openssl enc failed")
        commitment = {"order": order, "P": sha256_hex(plain), "E": sha256_hex(blob), "nonce": nonce, "cipher": CIPHER,
                      "bytes": len(blob), "sealed_at": ts(now()), "sealed_by": ctx.worker_id, "request_id": job["id"],
                      "request_sha256": digest, "spec_sha256": str(spec.get("sha256")).lower(), "engine": ENGINE_VERSION,
                      "executor_version": r.get("executor_version"), "model": r.get("model"),
                      "custody": os.environ.get("GEE_CUSTODY", "unspecified"), "calibration": calibration,
                      "seal_mode": mode, "source": binding, "codex_started_at": r.get("started_at"),
                      "codex_finished_at": r.get("finished_at")}
        # written only by the transaction that actually ran Codex, layout checks and calibration; a resume (or a
        # relabelled commitment) must carry it, and nobody without the sealing key can make it
        commitment["commit_mac"] = commit_mac(key, commitment)

        def fn():
            if not fenced(ctx, State(ctx), claim):
                return "superseded"
            if os.path.lexists(cpath) or os.path.lexists(bpath):
                return "exists"
            ctx.write("bundles/%s-bundle.enc" % order, blob)
            ctx.write_json("commitments/%s.json" % order, commitment)
            return "ok"

        res = ctx.mutate(fn, "gee: seal %s (%s)" % (order, job["id"]))
        if res == "superseded":
            raise Superseded()
        if res == "exists":
            with ctx.lock:
                again = read_json(cpath) if os.path.exists(cpath) else {}
            if again.get("E") != commitment["E"]:   # not our own push arriving late
                raise blocked("ALREADY_SEALED", "order %s was sealed by another worker meanwhile" % order)
    check = retrieval_check(ctx, order, commitment, key)
    out = {"result": {"order": order, "P": commitment["P"], "E": commitment["E"], "nonce": commitment["nonce"],
                      "calibration": commitment.get("calibration"), "retrieval_check": check,
                      "seal_mode": commitment.get("seal_mode", "unittest"), "source": commitment.get("source"),
                      "codex_model": commitment.get("model"), "codex_version": commitment.get("executor_version"),
                      "codex_started_at": commitment.get("codex_started_at"),
                      "codex_finished_at": commitment.get("codex_finished_at")},
           "artifacts": [{"path": "bundles/%s-bundle.enc" % order, "sha256": commitment["E"], "bytes": commitment["bytes"]}],
           "usage": r.get("usage"), "model": r.get("model") or commitment.get("model"),
           "executor_version": r.get("executor_version") or commitment.get("executor_version"), "inputs": seen}
    if not (check["e_check"] and check["p_check"]):
        raise JobFinal("failed", "RETRIEVAL_CHECK_FAILED", "bundle fetched from a fresh clone did not verify", out=out)
    out["result"]["engine_mac"] = seal_mac(key, order, job["id"], digest, commitment["P"], commitment["E"])
    return out


def commit_mac(key, c):
    msg = "gee-commit-v1|" + "|".join(str(c.get(k)) for k in ("order", "request_id", "request_sha256", "spec_sha256",
                                                               "P", "E", "nonce", "engine"))
    if c.get("seal_mode", "unittest") != "unittest" or c.get("source"):   # v0.6+: every recorded field is covered
        msg += "|v061|" + json.dumps({k: v for k, v in c.items() if k != "commit_mac"}, sort_keys=True, separators=(",", ":"))
    return hmac.new(hashlib.sha256(("gee-commit-mac|" + key).encode()).digest(), msg.encode(), hashlib.sha256).hexdigest()


def seal_mac(key, order, request_id, request_sha256, P, E):
    """Proof that THIS engine (holder of the founder-only sealing key) sealed and retrieval-checked the bundle.
    Anyone who can write the queue can write a receipt, but nobody without the key can produce this value."""
    msg = "gee-seal-v1|%s|%s|%s|%s|%s|retrieval-ok" % (order, request_id, request_sha256, P, E)
    return hmac.new(hashlib.sha256(("gee-receipt-mac|" + key).encode()).digest(), msg.encode(), hashlib.sha256).hexdigest()


def freeze_line(order, P, repo, pr, head):
    """The exact line a founder freeze comment must contain: it binds the authorisation to this one release."""
    return "GENESIS FREEZE order=%s commitment=%s repo=%s pr=%d head=%s" % (order, P, repo, pr, head)


FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")


def plain_lines(body):
    """Body lines a reader sees as ordinary text: not inside a code fence (``` or ~~~, up to 3 spaces of indent,
    closed only by the same character at least as long), not indented code (4+ spaces or a tab), not quoted
    (> ...), not inside an HTML comment or a <pre>/<code>/<details> block. A pasted example is never a freeze."""
    body = re.sub(r"<!--.*?(-->|\Z)", "", body.replace("\r\n", "\n").replace("\r", "\n"), flags=re.S)
    body = re.sub(r"<(pre|code|details)\b.*?(</\1\s*>|\Z)", "", body, flags=re.S | re.I)
    out, fence = [], None
    for l in body.split("\n"):
        m = FENCE_RE.match(l)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not l.strip()[len(m.group(1)):].strip():
                fence = None
            continue
        if m:
            fence = m.group(1)
            continue
        if l.startswith("\t") or l.startswith("    "):
            continue
        t = l.strip()
        if t.startswith(">"):
            continue
        out.append(t)
    return out


# The Claude Code GitHub layer appends this exact footer to every comment a Claude thread posts and it cannot be
# switched off; a freeze comment may end with it, byte for byte, and nothing else.
CLAUDE_COMMENT_FOOTER = "\n\n---\n_Generated by [Claude Code](https://claude.ai/code)_"


def freeze_authors():
    return [l.strip().lower() for l in os.environ.get("GEE_FREEZE_AUTHORS", "").split(",") if l.strip()]


RELEASE_TARGET_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,80})=([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]{0,6})$")


def release_targets():
    """Founder-pinned mapping order -> (repo, pr) from GEE_RELEASE_TARGETS ("ORDER=owner/repo#pr,..."). Orders match
    exactly (case-sensitive, as seal storage does). A malformed or empty entry, or the same order twice in any letter
    case, disables every release (fail closed)."""
    raw = os.environ.get("GEE_RELEASE_TARGETS", "").strip()
    if not raw:
        return {}
    out, seen = {}, set()
    for part in [x.strip() for x in raw.split(",")]:
        m = RELEASE_TARGET_RE.match(part)
        if not m or m.group(1).lower() in seen:
            return {}
        seen.add(m.group(1).lower())
        out[m.group(1)] = (m.group(2).lower(), int(m.group(3)))
    return out


def release_gate(ctx, job):
    """Everything a release must satisfy, read fresh each time it is called (also inside the publish step).
    Returns (order, commitment, frozen head) or raises blocked(...)."""
    order = order_of(job)
    fc = job.get("frozen_candidate") or {}
    want = str(fc.get("head_sha") or "").lower()
    if not SHA_RE.match(want):
        raise blocked("INVALID_FIELDS", "release_request needs frozen_candidate.head_sha (40 hex)")
    with ctx.lock:
        try:
            freeze = read_json(ctx.p("freezes", order + ".json"))
        except (OSError, ValueError):
            raise blocked("NO_FREEZE_RECORD", "freezes/%s.json does not exist or is unreadable" % order)
        if str(freeze.get("head_sha", "")).lower() != want:
            raise blocked("FREEZE_SHA_MISMATCH", "freeze record head_sha differs from the request's frozen_candidate")
        try:
            c = read_json(ctx.p("commitments", order + ".json"))
        except (OSError, ValueError):
            c = {}
        if not c.get("P") or c.get("P") != job.get("commitment_sha256"):
            raise blocked("COMMITMENT_MISMATCH", "no commitment for this order, or its P differs from commitment_sha256")
        try:
            seal = read_json(ctx.p("receipts", "%s.json" % c.get("request_id")))
        except (OSError, ValueError, TypeError):
            seal = {}
    rc = (seal.get("result") or {}).get("retrieval_check") or {}
    if seal.get("status") != "done" or not (rc.get("e_check") and rc.get("p_check")) or seal.get("executor") == "stub" and not test_mode():
        raise blocked("SEAL_NOT_VERIFIED", "the seal of %s has no successful, retrieval-checked receipt" % order)
    key = os.environ.get("SEAL_MASTER_KEY") or ""
    if not key:
        raise blocked("SEAL_KEY_MISSING", "SEAL_MASTER_KEY is not set for this worker")
    sr = seal.get("result") or {}
    want_mac = seal_mac(key, order, str(c.get("request_id")), str(c.get("request_sha256")), str(c.get("P")), str(c.get("E")))
    if not (isinstance(c.get("commit_mac"), str) and hmac.compare_digest(c["commit_mac"], commit_mac(key, c))):
        raise blocked("SEAL_RECEIPT_NOT_AUTHENTIC", "commitment of %s was not written by this engine's sealing step" % order)
    if not key or not isinstance(sr.get("engine_mac"), str) or not hmac.compare_digest(sr["engine_mac"], want_mac) \
            or sr.get("P") != c.get("P") or sr.get("E") != c.get("E"):
        raise blocked("SEAL_RECEIPT_NOT_AUTHENTIC", "the seal receipt of %s does not carry this engine's proof for this "
                      "commitment (written by someone else, or by an engine before v0.5)" % order)
    if test_mode() and not fc.get("repo"):
        return order, c, want, "skipped (test mode)"
    repo, pr, cid = fc.get("repo"), fc.get("pr"), fc.get("freeze_comment_id")
    allowed = [r.strip() for r in os.environ.get("GEE_REVIEW_REPOS", "").split(",") if r.strip()]
    if repo not in allowed or not isinstance(pr, int) or isinstance(pr, bool) or not isinstance(cid, int) or isinstance(cid, bool):
        raise blocked("INVALID_FIELDS", "frozen_candidate needs repo (allow-listed), pr and freeze_comment_id (numbers)")
    authors = freeze_authors()
    if not authors:
        raise blocked("NO_FREEZE_AUTHORS", "GEE_FREEZE_AUTHORS is not configured; releases are refused")
    target = release_targets().get(order)
    if target is None:
        raise blocked("NO_RELEASE_TARGET", "the founder's workflow names no release target for order %s "
                      "(GEE_RELEASE_TARGETS); releases of it are refused" % order)
    if (repo.lower(), pr) != target:
        raise blocked("RELEASE_TARGET_MISMATCH", "order %s may only be released for %s#%d" % (order, target[0], target[1]))
    _pr_state(repo, pr, want)
    com = github_api("GET", "/repos/%s/issues/comments/%d" % (repo, cid))
    login = str((com.get("user") or {}).get("login", "")).lower()
    body = (com.get("body") or "").replace("\r\n", "\n")
    line = freeze_line(order, c["P"], repo, pr, want)
    # v0.7.1: the RAW comment must be exactly the freeze line, optionally followed by one newline (no indentation,
    # quoting, code or prose around it can hide or fake it)
    if login not in authors or not str(com.get("issue_url", "")).endswith("/issues/%d" % pr) or body not in (line, line + "\n", line + CLAUDE_COMMENT_FOOTER):
        raise blocked("FREEZE_COMMENT_INVALID", "comment %s is not a freeze of %s on %s#%d by an allowed account (its "
                      "whole body must be exactly the freeze line)" % (cid, want, repo, pr))
    return order, c, want, "PR %s#%d head %s, freeze comment %d by %s" % (repo, pr, want[:12], cid, login)


def h_release(ctx, job, claim, wd, ex):
    order, c, want, gh = release_gate(ctx, job)
    with ctx.lock:
        try:
            blob = read_nofollow(ctx.p("bundles", order + "-bundle.enc"))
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
                       "verification": "pending: see verifications/<this id>.json (verified, mismatch or inconclusive)",
                       "freeze_check": gh, "released_to": "released/%s/" % order, "files_count": len(files)},
            "files": files, "regate": (order, c["P"], c["E"], want)}


HANDLERS = {"codex_review_request": h_codex_review, "ping": h_ping, "analysis_task": h_analysis, "document_review_request": h_review,
            "research_request": h_research,
            "seal_request": h_seal, "release_request": h_release, "synthetic_task": h_synthetic}


# ---------------------------------------------------------------- run loop
MISMATCH_CODES = ("HEAD_MOVED", "PR_NOT_OPEN", "FREEZE_COMMENT_INVALID", "FREEZE_SHA_MISMATCH", "COMMITMENT_MISMATCH",
                  "RELEASE_TARGET_MISMATCH", "STAGED_BYTES_DIFFER")


def post_release_check(ctx, job, rid):
    """After plaintext is public: check the frozen head and freeze comment again, and that the published commit holds
    exactly the released bytes the receipt lists. Writes verifications/<id>.json with outcome verified | mismatch |
    inconclusive. A release counts as verified only with a 'verified' record; until then it is pending. Publication
    cannot be undone, so a mismatch is recorded loudly for the observer and the founder."""
    diag, outcome = None, "verified"
    try:
        release_gate(ctx, job)
        with ctx.lock:
            rec = read_json(ctx.p("receipts", rid + ".json"))
            commit = ctx.git("log", "-1", "--format=%H", "--", os.path.relpath(ctx.p("receipts", rid + ".json"), ctx.root),
                             check=False).stdout.strip()
            for art in rec.get("artifacts") or []:
                rel = os.path.relpath(ctx.p(art["path"]), ctx.root)
                got = subprocess.run(["git", "-C", ctx.root, "show", "%s:%s" % (commit, rel)], capture_output=True,
                                     env=git_env()).stdout
                if not commit or sha256_hex(got) != art.get("sha256"):
                    raise blocked("STAGED_BYTES_DIFFER", "published commit %s does not hold the released bytes of %s"
                                  % (commit[:12], art.get("path")))
    except JobFinal as e:
        diag = e.diag
        outcome = "mismatch" if diag.get("code") in MISMATCH_CODES else "inconclusive"
    except Exception as e:
        diag, outcome = {"code": "POST_RELEASE_CHECK_ERROR", "message": type(e).__name__}, "inconclusive"
    rec = {"id": rid, "time": ts(now()), "outcome": outcome, "diagnostic": diag, "engine": ENGINE_VERSION,
           "meaning": {"verified": "frozen head, freeze comment and published bytes all still match",
                       "mismatch": "something changed or differs; treat the sealed run of this order as unverified",
                       "inconclusive": "the check could not be completed; the release stays unverified"}[outcome]}
    ctx.mutate(lambda: (ctx.write_json("verifications/%s.json" % rid, rec), True)[1], "gee: verification %s %s" % (rid, outcome))
    if outcome != "verified":
        log("RELEASE %s: %s (%s)" % (rid, outcome.upper(), (diag or {}).get("code")))
    return outcome


def reconcile_releases(ctx):
    """Releases published without a verification record (runner died after the push, or an earlier check was
    inconclusive) are checked again at the start of every run."""
    st = State(ctx)
    for rid, rec in sorted(st.receipts.items()):
        if rec.get("type") != "release_request" or rec.get("status") != "done" or rid not in st.valid:
            continue
        try:
            v = read_json(ctx.p("verifications", rid + ".json"))
        except (OSError, ValueError):
            v = {}
        if v.get("outcome") in ("verified", "mismatch"):
            continue
        post_release_check(ctx, st.valid[rid], rid)


def process(ctx, ex, job, claim, gate=None):
    """Execute one claimed job in a fresh temp workdir and publish its outcome (fenced)."""
    rid, n, typ = job["id"], claim["attempt"], job["type"]
    _wave.gate = gate if typ in EXECUTOR_TYPES else None
    _wave.arrived = False
    started, out, status, diag, final = now(), {}, "done", None, True
    wd = None
    try:
        wd = work_dir("gee-job-")
        if test_mode() and n in (job.get("test_hooks") or {}).get("fail_on_attempts", []):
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
        gate = getattr(_wave, "gate", None)
        if gate and not getattr(_wave, "arrived", False):
            _wave.arrived = True
            gate.arrive(None)
        if gate and gate.error:   # a failed teardown stops Codex for the rest of the run, whoever saw it
            ctx.halt_codex = True
        if wd:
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
        files, st_status, st_diag, result = out.get("files") or {}, status, diag, out.get("result")
        if out.get("regate"):   # a release is re-checked inside the same transaction that publishes it
            try:
                o2, c2, w2, _ = release_gate(ctx, job)
                if (o2, c2.get("P"), c2.get("E"), w2) != tuple(out["regate"]):
                    raise blocked("RELEASE_STATE_CHANGED", "the commitment or frozen head changed between the release "
                                  "check and publication; nothing released")
            except JobFinal as e:
                files, st_status, st_diag, result = {}, e.status, e.diag, None
            out["_published_status"] = st_status
        arts = list(out.get("artifacts") or [])
        for rel, data in sorted(files.items()):
            ctx.write(rel, data)
            arts.append({"path": rel, "sha256": sha256_hex(data), "bytes": len(data)})
        if final:
            rec = base_receipt(ctx, rid, typ, st_status, n, st.history(rid, skip=n) + [
                {"attempt": n, "worker_id": ctx.worker_id, "outcome": st_status, "diagnostic": st_diag}], st_diag)
            rec.update({"executor": ex_name, "model": out.get("model"), "claimed_at": claim["claimed_at"],
                        "executor_version": out.get("executor_version"), "engine": ENGINE_VERSION,
                        "request_sha256": claim.get("request_sha256"),
                        "inputs": out.get("inputs"),
                        "started_at": ts(started), "finished_at": ts(finished), "run_s": run_s,
                        "queue_wait_s": round((parse_ts(claim["claimed_at"]) - parse_ts(job["created_at"])).total_seconds(), 3),
                        "usage": out.get("usage"), "result": result, "artifacts": arts})
            ctx.write_json("receipts/%s.json" % rid, rec)
        else:
            ctx.write_json("attempts/%s.a%d.json" % (rid, n),
                       {"id": rid, "attempt": n, "worker_id": ctx.worker_id, "outcome": status, "diagnostic": diag})
        line = {"time": ts(finished), "id": rid, "type": typ, "attempt": n, "executor": ex_name,
                "status": out.get("_published_status", status),
                "run_s": run_s, "tokens": out.get("usage")}
        ctx.write("ledger/usage.jsonl", (json.dumps(line, sort_keys=True) + "\n").encode(), append=True)
        write_inbox(ctx)
        return True

    if not ctx.mutate(fn, "gee: %s %s a%d %s" % ("receipt" if final else "attempt", rid, n, status)):
        log("%s attempt %d superseded; result discarded (receipts are write-once)" % (rid, n))
        entry.update(status="superseded", code=None)
    else:
        if out.get("regate") and out.get("_published_status") == "done":
            post_release_check(ctx, job, rid)
        if out.get("_published_status") and out["_published_status"] != status:
            entry.update(status=out["_published_status"])
    return entry


def run_engine(queue, worker_id=None, run_id=None, max_parallel=2, executor="auto", max_jobs=None, drain=False, branch=None):
    ctx = Ctx(queue, worker_id, run_id, branch)
    ctx.preflight()
    try:
        reconcile_releases(ctx)
    except Exception as e:   # never block the run; the next run tries again
        log("release reconciliation skipped: %s" % type(e).__name__)
    ex = resolve_executor(executor)
    if getattr(ex, "name", "") == "stub" and not test_mode():
        raise EngineFault("the stub executor is only allowed in test mode (GEE_TEST_MODE=1)")
    uses_codex = getattr(ex, "name", "") == "codex"
    jobs, claimed_total, waves = [], 0, 0
    while True:
        limit = max_parallel if max_jobs is None else min(max_parallel, max_jobs - claimed_total)
        claimed, house = claim_wave(ctx, max(limit, 0), uses_codex)
        jobs += house
        claimed_total += len(claimed)
        for job, claim in claimed:
            if test_mode() and claim["attempt"] in (job.get("test_hooks") or {}).get("crash_on_attempts", []):
                log("test hook: simulating a killed runner for %s attempt %d" % (job["id"], claim["attempt"]))
                sys.stderr.flush()
                os._exit(137)
        if claimed:
            waves += 1
            log("wave %d: %s" % (waves, ", ".join("%s a%d" % (j["id"], c["attempt"]) for j, c in claimed)))
            n_codex = sum(1 for j, _ in claimed if j["type"] in EXECUTOR_TYPES)
            gate = WaveGate(n_codex, worker_user()) if uses_codex and worker_user() and n_codex else None
            with ThreadPoolExecutor(max_workers=len(claimed)) as pool:
                jobs += list(pool.map(lambda jc: process(ctx, ex, *jc, gate=gate), claimed))
            if gate and gate.error:
                ctx.halt_codex = True
        if any(j["type"] in EXCLUSIVE_TYPES for j, _ in claimed) and not test_mode():
            log("a seal or release ran: this run stops so no later job shares the runner with its plaintext")
            break
        if not drain or (not claimed and not house):
            break
    counts = {}
    for j in jobs:
        counts[j["status"]] = counts.get(j["status"], 0) + 1
    return {"engine": ENGINE_VERSION, "worker_id": ctx.worker_id, "run_id": ctx.run_id, "executor": getattr(ex, "name", "custom"),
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
    ap = argparse.ArgumentParser(prog="gee.py", description="Genesis Execution Engine v0.6")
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
