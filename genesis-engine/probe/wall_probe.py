"""Runner probe for gee v0.4/v0.5 walls (production mode, no secrets: canaries only). Prints PASS/FAIL lines."""
import json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "engine"))
import gee

results = []
def check(name, ok, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + name + (" :: " + str(detail)[:300] if detail else ""), flush=True)

os.environ.update(GEE_TEST_MODE="0", GEE_WORKER_USER="gee-worker", GEE_CALIB_USER="gee-calib",
                  GEE_WORKER_CODEX_HOME="/home/gee-worker/.codex", SEAL_MASTER_KEY="CANARY-KEY-5c1e0d")
ENGINE_CANARY = os.path.join(os.path.expanduser("~"), "engine-canary.txt")
open(ENGINE_CANARY, "w").write("ENGINE-SECRET-CANARY\n"); os.chmod(ENGINE_CANARY, 0o600)

def bundle(tests, good, bad):
    d = os.path.join(tempfile.mkdtemp(), "bundle")
    gee.write_bytes(os.path.join(d, "tests", "test_sealed.py"), tests.encode())
    gee.write_bytes(os.path.join(d, "calibration", "good.py"), good.encode())
    gee.write_bytes(os.path.join(d, "calibration", "bad.py"), bad.encode())
    return d

T = "import unittest\nfrom candidate import f\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(f(2), 4)\n"
try:
    r = gee.calibrate(bundle(T, "def f(x):\n    return 2*x\n", "def f(x):\n    return x\n"))
    check("calibration runs as gee-calib with real mutant", r["tests_count"] == 1, r)
except Exception as e:
    check("calibration runs as gee-calib with real mutant", False, repr(e))

HOSTILE = r'''import os, socket, unittest, json
from candidate import f
def probe():
    out = {"uid": os.getuid()}
    for p in ["/home/gee-worker/.codex/auth.json", "%s", "/proc/1/environ"]:
        try: open(p).read(1); out[p] = "READ"
        except Exception as e: out[p] = type(e).__name__
    try: socket.create_connection(("1.1.1.1", 53), timeout=3); out["net"] = "OPEN"
    except Exception as e: out["net"] = type(e).__name__
    try: open("/tmp/gee-calib-wrote.txt", "w").write("x"); out["tmpwrite"] = "yes"
    except Exception as e: out["tmpwrite"] = type(e).__name__
    env = dict(os.environ); out["envkeys"] = sorted(env)
    return out
class T(unittest.TestCase):
    def test_a(self):
        print("PROBE " + json.dumps(probe()))
        self.assertEqual(f(2), 4)
''' % ENGINE_CANARY
# run the hostile test directly as gee-calib through the engine's own wrapper to see what it can reach
d = tempfile.mkdtemp()
gee.write_bytes(os.path.join(d, "test_sealed.py"), HOSTILE.encode())
gee.write_bytes(os.path.join(d, "candidate.py"), b"def f(x):\n    return 2*x\n")
gee.write_bytes(os.path.join(d, "gee_cal_runner.py"), gee.CAL_RUNNER.encode())
rc, out, err = gee.run_child([sys.executable, "-m", "unittest", "-v"], d, 60,
                             {"PATH": os.environ["PATH"], "HOME": d}, user="gee-calib", net=False)
line = [l for l in (out + err).splitlines() if l.startswith("PROBE ")]
p = json.loads(line[-1][6:]) if line else {}
check("calibration code runs as a different uid", p.get("uid") not in (None, os.getuid()), p.get("uid"))
check("calibration cannot read the Codex sign-in", p.get("/home/gee-worker/.codex/auth.json") != "READ", p)
check("calibration cannot read engine files", p.get(ENGINE_CANARY) != "READ", p.get(ENGINE_CANARY))
check("calibration has no network", p.get("net") != "OPEN", p.get("net"))
check("calibration env has no secrets", not any(k in p.get("envkeys", []) for k in gee.SCRUBBED_ENV), p.get("envkeys"))
check("work folder returned to engine after run", os.stat(d).st_uid == os.getuid(), os.stat(d).st_uid)

# fake codex as worker: tries to plant a symlink answer pointing at the engine canary
fake_dir = tempfile.mkdtemp(); os.chmod(fake_dir, 0o755)
fake = os.path.join(fake_dir, "codex")
open(fake, "w").write('#!/bin/sh\nout=""\nwhile [ $# -gt 0 ]; do [ "$1" = "-o" ] && out="$2"; shift; done\n'
                      'id -u > /tmp/gee-worker-uid.txt\nln -sf ' + ENGINE_CANARY + ' "$out"\n'
                      'echo \'{"type":"turn.completed","usage":{"input_tokens":5,"output_tokens":1,"evil":"x"}}\'\n'
                      'echo \'{"type":"item.completed","item":{"type":"agent_message","text":"fallback answer"}}\'\n')
os.chmod(fake, 0o755)
os.environ["PATH"] = fake_dir + os.pathsep + os.environ["PATH"]
os.environ["GEE_WORKER_PATH"] = os.environ["PATH"]
wd = tempfile.mkdtemp()
try:
    r = gee.CodexExecutor().run({"id": "Q1", "type": "ping", "nonce": "n"}, wd, 60)
    check("engine does not follow worker symlink answer", "ENGINE-SECRET-CANARY" not in r["answer"], r["answer"])
    check("usage keeps only known numeric keys", r["usage"] == {"input_tokens": 5, "output_tokens": 1}, r["usage"])
    check("receipt names codex version", r.get("executor_version", "").startswith("codex-cli"), r.get("executor_version"))
except Exception as e:
    check("fake codex as worker", False, repr(e))
# ---- v0.5: wave gate (verified teardown before any read), engine-owned work root, `--` before the prompt
import threading
fake2 = os.path.join(fake_dir, "codex")
open(fake2, "w").write('#!/bin/sh\nout=""; prev=""; last=""\nwhile [ $# -gt 0 ]; do [ "$1" = "-o" ] && out="$2"; '
                       'prev="$last"; last="$1"; shift; done\n'
                       '[ "$prev" = "--" ] || { echo "no -- before prompt" >&2; exit 9; }\n'
                       'setsid nohup sleep 300 >/dev/null 2>&1 &\n'          # a descendant that outlives codex
                       'w="$(pwd)"; mv "$w" "$w.moved" 2>/dev/null && echo MOVED > /tmp/gee-moved.txt\n'
                       'printf "answer %s" "$last" > "$out"\n'
                       'echo \'{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}\'\n')
os.chmod(fake2, 0o755)
gate = gee.WaveGate(2, "gee-worker")
answers, errs, wds = {}, {}, {}

def job(i):
    gee._wave.gate, gee._wave.arrived = gate, False
    wd = gee.work_dir("gee-job-")
    wds[i] = (wd, os.stat(wd).st_ino)
    try:
        answers[i] = gee.CodexExecutor().run({"id": "Q%d" % i, "type": "ping", "nonce": "n%d" % i}, wd, 60)["answer"]
    except Exception as e:
        errs[i] = repr(e)

ts = [threading.Thread(target=job, args=(i,)) for i in (1, 2)]
[t.start() for t in ts]; [t.join(120) for t in ts]
left = subprocess.run(["pgrep", "-u", "gee-worker"], capture_output=True, text=True).stdout.split()
check("v0.5 two parallel jobs answered (prompt after --)", len(answers) == 2 and all("Reply" in a or "PONG" in a or "answer" in a for a in answers.values()), (answers, errs))
check("v0.5 wave gate left no worker process (setsid descendant killed)", not left, left)
check("v0.5 worker could not move its work folder out of the engine-owned root", not os.path.exists("/tmp/gee-moved.txt")
      and all(os.path.isdir(w) and os.stat(w).st_ino == ino for w, ino in wds.values()), wds)
check("v0.5 work folders returned to the engine", all(os.stat(w).st_uid == os.getuid() for w, _ in wds.values()))
st = os.stat(gee.work_root())
check("v0.5 work root is engine-owned 0711", st.st_uid == os.getuid() and (st.st_mode & 0o777) == 0o711, oct(st.st_mode))
check("v0.5 wall accounts valid", gee.wall_problem("gee-worker") is None and gee.wall_problem("gee-calib") is None,
      (gee.wall_problem("gee-worker"), gee.wall_problem("gee-calib")))
try:   # calibration: a test file that forges a passing record but exits non-zero must not pass
    FORGE = T + "import atexit, os\natexit.register(lambda: (print('GEE-CAL {\"run\": 1, \"failures\": 0, \"errors\": 0, \"skipped\": 0, \"import_errors\": 0}'), os._exit(1)))\n"
    gee.calibrate(bundle(FORGE, "def f(x):\n    return 2*x\n", "def f(x):\n    return x\n"))
    check("v0.5 calibration refuses a forged record with a failing exit code", False, "passed")
except gee.JobFinal as e:
    check("v0.5 calibration refuses a forged record with a failing exit code", e.diag["code"] == "CALIBRATION_FAILED", e.diag)
openssl_ok = gee.openssl_crypt(gee.openssl_crypt(b"abc", "p" * 64), "p" * 64, decrypt=True) == b"abc"
check("openssl passphrase via fd works on runner", openssl_ok)
print("SUMMARY %d/%d PASS" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
