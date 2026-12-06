"""Runner probe for gee v0.4 walls (production mode, no secrets: canaries only). Prints PASS/FAIL lines."""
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
openssl_ok = gee.openssl_crypt(gee.openssl_crypt(b"abc", "p" * 64), "p" * 64, decrypt=True) == b"abc"
check("openssl passphrase via fd works on runner", openssl_ok)
print("SUMMARY %d/%d PASS" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
