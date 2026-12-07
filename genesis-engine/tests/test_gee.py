"""Tests for the Genesis Execution Engine. Temp bare repos + clones only; no network; synthetic data only.

Run: python3 -m unittest discover -s genesis-engine/tests -v
"""
import contextlib, hashlib, io, json, os, re, shutil, stat, subprocess, sys, tempfile, threading, time, unittest
from unittest import mock

ENGINE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "engine")
sys.path.insert(0, ENGINE_DIR)
import gee  # noqa: E402

GEE_PY = os.path.join(ENGINE_DIR, "gee.py")
KEY = "unit-test-master-key-0f9e8d7c6b5a"
SPEC = b"# Spec (synthetic)\nclamp(x, lo, hi) returns x limited to the closed range [lo, hi].\n"
FAKE_CODEX = r"""#!/bin/sh
out=""; last=""; prev=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; fi
  prev="$last"; last="$1"; shift
done
[ "$prev" = "--" ] || { echo "prompt not after --" >&2; exit 9; }
case "$FAKE_CODEX_MODE" in
  ok)
    echo '{"type":"thread.started","thread_id":"t1"}'
    echo '{"type":"turn.completed","usage":{"input_tokens":100,"cached_input_tokens":10,"output_tokens":7}}'
    echo 'this line is not json'
    echo '{"type":"turn.completed","usage":{"input_tokens":50,"output_tokens":3,"weird":{"x":1}}}'
    printf 'FAKE-CODEX saw: %s' "$last" > "$out"; exit 0;;
  auth) echo "ERROR: 401 Unauthorized - Not logged in (key sk-abcdefghijklmnop1234)" >&2; exit 1;;
  limit) echo '{"type":"error","message":"You have hit your usage limit"}'; exit 1;;
  *) echo "boom" >&2; exit 3;;
esac
"""


def sh(*cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True).stdout


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gee-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = {k: v for k, v in os.environ.items() if k not in ("SEAL_MASTER_KEY", "GEE_CUSTODY", "GEE_CODEX_MODEL")}
        env["GEE_TEST_MODE"] = "1"
        p = mock.patch.dict(os.environ, env, clear=True)
        p.start()
        self.addCleanup(p.stop)
        self.remote = os.path.join(self.tmp, "remote.git")
        sh("git", "init", "-q", "--bare", "-b", "main", self.remote)
        seed = os.path.join(self.tmp, "seed")
        sh("git", "init", "-q", "-b", "main", seed)
        for d in gee.SUBDIRS:
            gee.write_bytes(os.path.join(seed, "queue", d, ".gitkeep"), b"")
        self._ident(seed)
        sh("git", "add", "-A", cwd=seed)
        sh("git", "commit", "-q", "-m", "seed", cwd=seed)
        sh("git", "push", "-q", self.remote, "main", cwd=seed)
        self.rq = self.clone("requester")
        self.n = 0

    def _ident(self, path):
        sh("git", "config", "user.name", "tester", cwd=path)
        sh("git", "config", "user.email", "tester@example.invalid", cwd=path)

    def clone(self, name):
        path = os.path.join(self.tmp, name)
        sh("git", "clone", "-q", self.remote, path)
        self._ident(path)
        return os.path.join(path, "queue")

    def req(self, typ, **fields):
        self.n += 1
        rid = "Q20261206T2030%02dZ-%04x" % (self.n % 60, self.n)
        r = {"id": rid, "created_at": "2026-12-06T20:30:%02dZ" % (self.n % 60), "requested_by": "claude-test", "type": typ}
        r.update(fields)
        return r

    def submit(self, *reqs, files=None):
        sh("git", "pull", "-q", cwd=self.rq)
        for r in reqs:
            gee.write_json(os.path.join(self.rq, "requests", r["id"] + ".json"), r)
        for rel, data in (files or {}).items():
            gee.write_bytes(os.path.join(self.rq, rel), data)
        sh("git", "add", "-A", cwd=self.rq)
        sh("git", "commit", "-q", "-m", "requests", cwd=self.rq)
        sh("git", "push", "-q", cwd=self.rq)
        return reqs[0]["id"] if len(reqs) == 1 else [r["id"] for r in reqs] or None

    def pull(self):
        sh("git", "pull", "-q", cwd=self.rq)
        return self.rq

    def receipt(self, rid):
        path = os.path.join(self.pull(), "receipts", rid + ".json")
        return gee.read_json(path) if os.path.exists(path) else None

    def claims(self, rid):
        return sorted(n for n in os.listdir(os.path.join(self.pull(), "claims")) if n.startswith(rid + "."))

    def ledger(self, rid):
        path = os.path.join(self.pull(), "ledger", "usage.jsonl")
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return [l for l in map(json.loads, f) if l["id"] == rid]

    def work(self, queue, **kw):
        kw.setdefault("executor", "stub")
        kw.setdefault("drain", True)
        with contextlib.redirect_stderr(io.StringIO()):
            return gee.run_engine(queue, **kw)

    def cli(self, *args, env=None):
        e = dict(os.environ)
        e.update(env or {})
        return subprocess.run([sys.executable, GEE_PY, *args], capture_output=True, text=True, env=e)

    def seal(self, order, worker=None):
        sha = hashlib.sha256(SPEC).hexdigest()
        rid = self.submit(self.req("seal_request", order=order, spec={"path": "specs/%s.md" % order, "sha256": sha}),
                          files={"specs/%s.md" % order: SPEC})
        with mock.patch.dict(os.environ, {"SEAL_MASTER_KEY": KEY}):
            self.work(worker or self.clone("sealer-" + order))
        return rid


class ClaimTests(Base):
    def test_01_race_exactly_one_claim(self):
        a, b = self.clone("a"), self.clone("b")
        for i in range(10):
            rid = self.submit(self.req("synthetic_task", work_s=0.1, payload={"i": i}))
            barrier, res = threading.Barrier(2), {}

            def go(name, queue):
                barrier.wait()
                res[name] = self.work(queue, worker_id=name)

            ts_ = [threading.Thread(target=go, args=(n, q)) for n, q in (("A", a), ("B", b))]
            [t.start() for t in ts_]
            [t.join() for t in ts_]
            self.assertEqual(self.claims(rid), [rid + ".a1.json"], "exactly one claim file")
            self.assertEqual(len(self.ledger(rid)), 1, "executed exactly once")
            rec = self.receipt(rid)
            self.assertEqual((rec["status"], rec["attempt"]), ("done", 1))
            ran = [n for n in res for j in res[n]["jobs"] if j["id"] == rid]
            self.assertEqual(len(ran), 1, "only one worker processed the job")
            self.assertEqual(rec["worker_id"], ran[0])

    def test_02_dependencies(self):
        x = self.req("synthetic_task", work_s=0.3, payload=1)
        y = self.req("synthetic_task", work_s=0, payload=2, depends_on=[x["id"]], priority="high")
        y["created_at"] = "2026-12-06T10:00:00Z"   # older and high priority, but must still wait for x
        bad = self.req("not_a_real_type")
        d1 = self.req("ping", nonce="n", depends_on=[bad["id"]])
        d2 = self.req("ping", nonce="n", depends_on=[d1["id"]])
        orphan = self.req("ping", nonce="n", depends_on=["Q-does-not-exist"])
        self.submit(x, y, bad, d1, d2, orphan)
        w = self.clone("w")
        rows = {r[0]: r[2] for r in gee.status_rows(w)}
        self.assertEqual((rows[x["id"]], rows[y["id"]]), ("eligible", "waiting-deps"))
        self.work(w)
        rx, ry = self.receipt(x["id"]), self.receipt(y["id"])
        self.assertEqual((rx["status"], ry["status"]), ("done", "done"))
        self.assertGreaterEqual(gee.parse_ts(ry["claimed_at"]), gee.parse_ts(rx["finished_at"]))
        for d in (d1, d2):
            r = self.receipt(d["id"])
            self.assertEqual((r["status"], r["diagnostic"]["code"]), ("blocked", "DEPENDENCY_FAILED"))
            self.assertEqual(self.claims(d["id"]), [], "never claimed or executed")
        self.assertIsNone(self.receipt(orphan["id"]))
        with open(os.path.join(self.rq, "inbox", "founder-inbox.md")) as f:
            inbox = f.read()
        self.assertIn(d1["id"], inbox)
        self.assertNotIn(x["id"], inbox)

    def test_02b_priority_order(self):
        lo = self.req("synthetic_task", work_s=0, payload=1)
        hi = self.req("synthetic_task", work_s=0, payload=2, priority="high")
        self.submit(lo, hi)
        s = self.work(self.clone("w"), max_parallel=1, max_jobs=1, drain=False)
        self.assertEqual([j["id"] for j in s["jobs"]], [hi["id"]])
        self.assertIsNone(self.receipt(lo["id"]))
        with open(os.path.join(self.rq, "inbox", "founder-inbox.md")) as f:
            self.assertIn("Nothing waiting", f.read())

    def test_03_crash_recovery(self):
        rid = self.submit(self.req("synthetic_task", work_s=0, payload="p", lease_s=3,
                                   test_hooks={"crash_on_attempts": [1]}))
        a, b = self.clone("a"), self.clone("b")
        t0 = time.time()
        r = self.cli("run", "--queue", a, "--executor", "stub", "--worker-id", "A", "--drain")
        self.assertEqual(r.returncode, 137)
        self.assertEqual(self.claims(rid), [rid + ".a1.json"])
        self.assertIsNone(self.receipt(rid))
        s = self.work(b, worker_id="B")           # lease still live: B must not take it
        self.assertLess(time.time() - t0, 3, "test precondition: still inside the lease")
        self.assertEqual(s["jobs_processed"], 0)
        self.assertEqual(self.claims(rid), [rid + ".a1.json"])
        self.assertIn("claimed", {row[0]: row[2] for row in gee.status_rows(self.pull())}[rid])
        time.sleep(max(0, 3.3 - (time.time() - t0)))
        self.work(b, worker_id="B")
        rec = self.receipt(rid)
        self.assertEqual((rec["status"], rec["attempt"], rec["worker_id"]), ("done", 2, "B"))
        self.assertEqual(rec["attempts_history"][0], {"attempt": 1, "worker_id": "A", "outcome": gee.ABANDONED, "diagnostic": None})
        self.assertEqual(rec["attempts_history"][1]["outcome"], "done")
        self.assertEqual(len(self.ledger(rid)), 1, "side effect counted exactly once")

    def test_04_fencing(self):
        rid = self.submit(self.req("synthetic_task", work_s=0, payload="p", lease_s=2,
                                   test_hooks={"work_s_on_attempt": {"1": 4}}))
        a, b, res = self.clone("a"), self.clone("b"), {}
        ta = threading.Thread(target=lambda: res.update(A=self.work(a, worker_id="A", drain=False)))
        ta.start()
        time.sleep(2.6)                           # A's lease has expired while A is still working
        res["B"] = self.work(b, worker_id="B")
        ta.join()
        rec = self.receipt(rid)
        self.assertEqual((rec["status"], rec["attempt"], rec["worker_id"]), ("done", 2, "B"))
        self.assertEqual(rec["attempts_history"][0]["outcome"], gee.ABANDONED)
        self.assertEqual(res["A"]["statuses"], {"superseded": 1})
        self.assertEqual(len(self.ledger(rid)), 1)
        self.assertFalse(os.path.exists(os.path.join(self.rq, "attempts", rid + ".a1.json")))
        # direct check too: a stale claim can never publish over an existing receipt
        ctx = gee.Ctx(a, "A", "A")
        stale = gee.read_json(os.path.join(self.rq, "claims", rid + ".a1.json"))
        with contextlib.redirect_stderr(io.StringIO()):
            entry = gee.process(ctx, gee.StubExecutor(), gee.read_json(os.path.join(self.rq, "requests", rid + ".json")), stale)
        self.assertEqual(entry["status"], "superseded")
        self.assertEqual(self.receipt(rid), rec)

    def test_05_retry_then_success_and_exhaustion(self):
        ok = self.req("synthetic_task", work_s=0, payload=1, test_hooks={"fail_on_attempts": [1]})
        bad = self.req("synthetic_task", work_s=0, payload=2, max_attempts=2, test_hooks={"fail_on_attempts": [1, 2]})
        self.submit(ok, bad)
        self.work(self.clone("w"), worker_id="W")
        r = self.receipt(ok["id"])
        self.assertEqual((r["status"], r["attempt"]), ("done", 2))
        self.assertEqual([h["outcome"] for h in r["attempts_history"]], ["error", "done"])
        self.assertEqual(r["attempts_history"][0]["diagnostic"]["code"], "TEST_HOOK_FAIL")
        r = self.receipt(bad["id"])
        self.assertEqual((r["status"], r["diagnostic"]["code"], r["attempt"]), ("failed", "MAX_ATTEMPTS_EXHAUSTED", 2))
        self.assertEqual([(h["attempt"], h["outcome"], h["diagnostic"]["code"]) for h in r["attempts_history"]],
                         [(1, "error", "TEST_HOOK_FAIL"), (2, "error", "TEST_HOOK_FAIL")])
        self.assertEqual(self.claims(bad["id"]), [bad["id"] + ".a1.json", bad["id"] + ".a2.json"])
        with open(os.path.join(self.rq, "inbox", "founder-inbox.md")) as f:
            self.assertIn(bad["id"], f.read())

    def test_06_timeout(self):
        rid = self.submit(self.req("synthetic_task", work_s=30, payload=1, timeout_s=1, max_attempts=1))
        t0 = time.time()
        self.work(self.clone("w"))
        self.assertLess(time.time() - t0, 10, "child was killed, not waited for")
        r = self.receipt(rid)
        self.assertEqual((r["status"], r["diagnostic"]["code"]), ("failed", "MAX_ATTEMPTS_EXHAUSTED"))
        self.assertEqual(r["attempts_history"][0]["outcome"], "timeout")
        self.assertEqual(r["attempts_history"][0]["diagnostic"]["code"], "TIMEOUT")
        self.assertEqual(self.ledger(rid)[0]["status"], "timeout")

    def test_07_unsupported_and_invalid(self):
        unsup = self.req("deploy_to_production", cmd="rm -rf /")
        wrong_name = self.req("ping", nonce="n")
        missing = self.req("ping", nonce="n")
        del missing["requested_by"]
        self.submit(unsup, missing)
        gee.write_json(os.path.join(self.rq, "requests", "misnamed.json"), wrong_name)
        gee.write_bytes(os.path.join(self.rq, "requests", "garbage.json"), b"{not json")
        sh("git", "add", "-A", cwd=self.rq)
        sh("git", "commit", "-q", "-m", "bad", cwd=self.rq)
        sh("git", "push", "-q", cwd=self.rq)
        s = self.work(self.clone("w"))
        r = self.receipt(unsup["id"])
        self.assertEqual((r["status"], r["executor"]), ("skipped_unsupported_type", "none"))
        self.assertEqual(self.claims(unsup["id"]), [])
        self.assertEqual(self.ledger(unsup["id"]), [], "never executed")
        for stem in (missing["id"], "misnamed", "garbage"):
            self.assertEqual(self.receipt(stem)["status"], "invalid_request", stem)
        self.assertIsNone(self.receipt(wrong_name["id"]))
        self.assertEqual(s["statuses"], {"skipped_unsupported_type": 1, "invalid_request": 3})
        self.assertEqual(self.work(self.clone("w2"))["jobs_processed"], 0, "reported once, then ignored")

    def test_10_parallelism(self):
        ids = self.submit(self.req("synthetic_task", work_s=2, payload=1), self.req("synthetic_task", work_s=2, payload=2))
        w = self.clone("w")
        t0 = time.time()
        self.work(w, max_parallel=2)
        wall = time.time() - t0
        self.assertLess(wall, 3.5, "two 2 s jobs ran concurrently")
        r1, r2 = (self.receipt(i) for i in ids)
        self.assertEqual((r1["status"], r2["status"]), ("done", "done"))
        self.assertLess(gee.parse_ts(r1["started_at"]), gee.parse_ts(r2["finished_at"]))
        self.assertLess(gee.parse_ts(r2["started_at"]), gee.parse_ts(r1["finished_at"]))

    def test_12_misc_types_and_guards(self):
        doc = b"synthetic document body\n"
        good = self.req("document_review_request", ask="review", documents=[{"path": "docs/d.md", "sha256": hashlib.sha256(doc).hexdigest()}])
        bad = self.req("document_review_request", ask="review", documents=[{"path": "docs/d.md", "sha256": "0" * 64}])
        esc = self.req("analysis_task", prompt="p", inputs=["../outside.txt"])
        ana = self.req("analysis_task", prompt="what is 2+2", inputs=["docs/d.md"])
        ping = self.req("ping", nonce="abc123")
        self.submit(good, bad, esc, ana, ping, files={"docs/d.md": doc})
        w = self.clone("w")
        gee.write_bytes(os.path.join(os.path.dirname(w), "outside.txt"), b"secret-ish")
        self.work(w)
        gee.write_bytes(os.path.join(w, "requests", "uncommitted.json"), b"{}")   # dirty clone: refuse, never reset it away
        self.assertRaises(gee.EngineFault, self.work, w)
        self.assertTrue(os.path.exists(os.path.join(w, "requests", "uncommitted.json")))
        r = self.receipt(good["id"])
        self.assertEqual((r["status"], r["executor"]), ("done", "stub"))
        with open(os.path.join(self.rq, "artifacts", good["id"], "review.md"), "rb") as f:
            body = f.read()
        self.assertTrue(body.decode().startswith(gee.STUB_TAG))
        self.assertEqual(r["artifacts"], [{"path": "artifacts/%s/review.md" % good["id"],
                                           "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}])
        r = self.receipt(bad["id"])
        self.assertEqual((r["status"], r["diagnostic"]["code"]), ("blocked", "INPUT_HASH_MISMATCH"))
        self.assertEqual(self.receipt(esc["id"])["diagnostic"]["code"], "INPUT_PATH_ESCAPE")
        self.assertTrue(os.path.exists(os.path.join(self.rq, "artifacts", ana["id"], "answer.md")))
        r = self.receipt(ping["id"])
        self.assertEqual(r["result"], {"echo": "abc123", "answer": gee.STUB_TAG + " PONG abc123"})
        self.assertGreater(r["queue_wait_s"], 0)
        self.assertRegex(self.cli("new-id").stdout.strip(), r"^Q\d{8}T\d{6}Z-[0-9a-f]{4}$")
        out = self.cli("status", "--queue", self.rq).stdout
        self.assertIn(ping["id"], out)
        self.assertIn("INPUT_HASH_MISMATCH", out)


class SealTests(Base):
    def test_08_seal_roundtrip_and_secrecy(self):
        sha = hashlib.sha256(SPEC).hexdigest()
        rid = self.submit(self.req("seal_request", order="WO-SYN1", spec={"path": "specs/s.md", "sha256": sha}),
                          files={"specs/s.md": SPEC})
        w = self.clone("w")
        run = self.cli("run", "--queue", w, "--executor", "stub", "--drain", "--worker-id", "W",
                       env={"SEAL_MASTER_KEY": KEY, "GEE_CUSTODY": "unit-test custody"})
        self.assertEqual(run.returncode, 0, run.stderr)
        rec = self.receipt(rid)
        self.assertEqual(rec["status"], "done", rec)
        c = gee.read_json(os.path.join(self.rq, "commitments", "WO-SYN1.json"))
        with open(os.path.join(self.rq, "bundles", "WO-SYN1-bundle.enc"), "rb") as f:
            blob = f.read()
        passphrase = gee.derive_passphrase(KEY, "WO-SYN1", c["nonce"])
        plain = gee.openssl_crypt(blob, passphrase, decrypt=True)
        self.assertEqual(hashlib.sha256(blob).hexdigest(), c["E"])
        self.assertEqual(hashlib.sha256(plain).hexdigest(), c["P"])
        self.assertIn(gee.STUB_MARKER.encode(), plain, "marker really is part of the sealed plaintext")
        self.assertEqual({k: c["calibration"][k] for k in ("good", "bad", "tests_count", "bad_failures")},
                         {"good": "pass", "bad": "fail", "tests_count": 3, "bad_failures": 1})
        self.assertEqual((c["custody"], c["cipher"], c["bytes"], c["request_id"], c["sealed_by"]),
                         ("unit-test custody", gee.CIPHER, len(blob), rid, "W"))
        self.assertRegex(c["nonce"], r"^[0-9a-f]{16}$")
        chk = rec["result"]["retrieval_check"]
        self.assertEqual((chk["e_check"], chk["p_check"]), (True, True))
        self.assertEqual(rec["result"]["calibration"]["tests_count"], 3)
        # secrecy: queue tree, full git history, stdout and stderr
        haystacks = [run.stdout.encode(), run.stderr.encode(),
                     subprocess.run(["git", "log", "-p", "--all", "--binary"], cwd=self.remote, capture_output=True).stdout]
        for base, _, files in os.walk(self.rq):
            for name in files:
                with open(os.path.join(base, name), "rb") as f:
                    haystacks.append(f.read())
        for secret in (KEY, passphrase, gee.STUB_MARKER, "def clamp"):
            for h in haystacks:
                self.assertNotIn(secret.encode(), h)
        # verify-bundle: E-check without a key, and tamper detection
        self.assertEqual(self.cli("verify-bundle", "--queue", self.rq, "--order", "WO-SYN1").returncode, 0)
        with open(os.path.join(self.rq, "bundles", "WO-SYN1-bundle.enc"), "wb") as f:
            f.write(blob[:-1] + bytes([blob[-1] ^ 1]))
        v = self.cli("verify-bundle", "--queue", self.rq, "--order", "WO-SYN1")
        self.assertEqual((v.returncode, json.loads(v.stdout)["ok"]), (1, False))
        sh("git", "checkout", "--", ".", cwd=self.rq)
        # ALREADY_SEALED: a second request for the same order never re-seals
        rid2 = self.seal("WO-SYN1", worker=w)
        r2 = self.receipt(rid2)
        self.assertEqual((r2["status"], r2["diagnostic"]["code"]), ("blocked", "ALREADY_SEALED"))
        self.assertEqual(gee.read_json(os.path.join(self.rq, "commitments", "WO-SYN1.json")), c)

    def test_08b_key_missing_and_calibration_failed(self):
        sha = hashlib.sha256(SPEC).hexdigest()
        rid = self.submit(self.req("seal_request", order="WO-NOKEY", spec={"path": "specs/s.md", "sha256": sha}),
                          files={"specs/s.md": SPEC})
        w = self.clone("w")
        self.work(w)
        r = self.receipt(rid)
        self.assertEqual((r["status"], r["diagnostic"]["code"]), ("blocked", "SEAL_KEY_MISSING"))

        class BadBundle:
            name = "stub"

            def run(self, job, workdir, timeout):
                gee.write_stub_bundle(workdir)   # then make the mutant identical to the reference: tests cannot tell
                shutil.copy(os.path.join(workdir, "bundle/calibration/good.py"), os.path.join(workdir, "bundle/calibration/bad.py"))
                return {"answer": "x", "usage": None, "model": None}

        rid = self.submit(self.req("seal_request", order="WO-CAL", spec={"path": "specs/s.md", "sha256": sha}))
        with mock.patch.dict(os.environ, {"SEAL_MASTER_KEY": KEY}):
            self.work(w, executor=BadBundle())
        r = self.receipt(rid)
        self.assertEqual((r["status"], r["diagnostic"]["code"], r["attempt"]), ("failed", "CALIBRATION_FAILED", 1))
        self.assertFalse(os.path.exists(os.path.join(self.rq, "commitments", "WO-CAL.json")))
        self.assertFalse(os.path.exists(os.path.join(self.rq, "bundles", "WO-CAL-bundle.enc")))
        rid = self.submit(self.req("seal_request", order="WO-HASH", spec={"path": "specs/s.md", "sha256": "1" * 64}))
        with mock.patch.dict(os.environ, {"SEAL_MASTER_KEY": KEY}):
            self.work(w)
        self.assertEqual(self.receipt(rid)["diagnostic"]["code"], "INPUT_HASH_MISMATCH")

    def test_08c_seal_resumes_after_crash_between_seal_and_receipt(self):
        w, real = self.clone("w"), gee.retrieval_check
        calls = []

        def flaky(*a):
            calls.append(1)
            if len(calls) == 1:
                raise gee.ExecError("RETRIEVAL_CLONE_FAILED", "simulated")
            return real(*a)

        with mock.patch.object(gee, "retrieval_check", flaky):
            rid = self.seal("WO-RES", worker=w)
        r = self.receipt(rid)
        self.assertEqual((r["status"], r["attempt"]), ("done", 2))
        self.assertEqual(r["result"]["retrieval_check"]["p_check"], True)
        self.assertEqual(gee.read_json(os.path.join(self.rq, "commitments", "WO-RES.json"))["P"], r["result"]["P"])

    def test_09_release(self):
        self.seal("WO-REL")
        w = self.clone("w")
        c = gee.read_json(os.path.join(self.pull(), "commitments", "WO-REL.json"))
        head = "a" * 40

        def release(expect_status, expect_code, env=None, **over):
            fields = {"order": "WO-REL", "commitment_sha256": c["P"], "frozen_candidate": {"head_sha": head}}
            fields.update(over)
            rid = self.submit(self.req("release_request", **fields))
            with mock.patch.dict(os.environ, {"SEAL_MASTER_KEY": KEY} if env is None else env):
                self.work(w)
            r = self.receipt(rid)
            self.assertEqual((r["status"], (r["diagnostic"] or {}).get("code")), (expect_status, expect_code))
            return r

        release("blocked", "NO_FREEZE_RECORD")
        self.submit(files={"freezes/WO-REL.json": json.dumps({"order": "WO-REL", "head_sha": head}).encode()})
        release("blocked", "FREEZE_SHA_MISMATCH", frozen_candidate={"head_sha": "b" * 40})
        release("blocked", "COMMITMENT_MISMATCH", commitment_sha256="0" * 64)
        release("blocked", "SEAL_KEY_MISSING", env={})
        release("blocked", "SEAL_RECEIPT_NOT_AUTHENTIC", env={"SEAL_MASTER_KEY": "wrong-key"})
        # a queue writer edits the seal receipt: its engine proof no longer matches
        sr_path = os.path.join(self.rq, "receipts", c["request_id"] + ".json")
        orig = open(sr_path, "rb").read()
        forged = json.loads(orig)
        forged["result"]["engine_mac"] = "0" * 64
        self.submit(files={"receipts/%s.json" % c["request_id"]: json.dumps(forged).encode()})
        release("blocked", "SEAL_RECEIPT_NOT_AUTHENTIC")
        self.submit(files={"receipts/%s.json" % c["request_id"]: orig})
        self.assertFalse(os.path.exists(os.path.join(self.pull(), "released", "WO-REL")))
        r = release("done", None)
        rel = os.path.join(self.pull(), "released", "WO-REL")
        self.assertEqual(sorted(a["path"] for a in r["artifacts"]),
                         ["released/WO-REL/calibration/bad.py", "released/WO-REL/calibration/good.py", "released/WO-REL/tests/test_sealed.py"])
        self.assertEqual(hashlib.sha256(gee.build_tar(rel)).hexdigest(), c["P"], "released files are hash-consistent with P")
        with open(os.path.join(rel, "tests", "test_sealed.py")) as f:
            self.assertIn(gee.STUB_MARKER, f.read())
        self.assertEqual(r["executor"], "none")
        # tampered ciphertext in the repository blocks a release
        with open(os.path.join(self.rq, "bundles", "WO-REL-bundle.enc"), "ab") as f:
            f.write(b"x")
        self.submit()
        release("blocked", "CIPHERTEXT_HASH_MISMATCH")


    def test_10_release_v07_founder_target_and_exact_freeze(self):
        self.seal("WO-R7")
        w = self.clone("w7")
        c = gee.read_json(os.path.join(self.pull(), "commitments", "WO-R7.json"))
        head, repo, pr, cid = "c" * 40, "o/r", 5, 77
        self.submit(files={"freezes/WO-R7.json": json.dumps({"order": "WO-R7", "head_sha": head}).encode()})
        line = gee.freeze_line("WO-R7", c["P"], repo, pr, head)
        state = {"pull_calls": 0, "move_after": None, "body": line, "login": "observer-bot"}

        def api(method, path, *a, **k):
            if path == "/repos/o/r/pulls/5":
                state["pull_calls"] += 1
                moved = state["move_after"] is not None and state["pull_calls"] > state["move_after"]
                return {"state": "open", "merged": False, "head": {"sha": "d" * 40 if moved else head}}
            if path == "/repos/o/r/issues/comments/77":
                return {"user": {"login": state["login"]}, "issue_url": "https://api.github.com/repos/o/r/issues/5",
                        "body": state["body"]}
            raise AssertionError(path)

        base = {"SEAL_MASTER_KEY": KEY, "GEE_REVIEW_REPOS": "o/r", "GEE_FREEZE_AUTHORS": "observer-bot",
                "GEE_RELEASE_TARGETS": "WO-R7=o/r#5"}

        def release(code, env=None, fc=None):
            f = {"head_sha": head, "repo": repo, "pr": pr, "freeze_comment_id": cid}
            f.update(fc or {})
            rid = self.submit(self.req("release_request", order="WO-R7", commitment_sha256=c["P"], frozen_candidate=f))
            e = dict(base, **(env or {}))
            with mock.patch.dict(os.environ, e), mock.patch.object(gee, "github_api", api):
                self.work(w)
            r = self.receipt(rid)
            self.assertEqual((r["diagnostic"] or {}).get("code"), code, r)
            return rid, r

        release("NO_FREEZE_AUTHORS", env={"GEE_FREEZE_AUTHORS": ""})
        release("NO_RELEASE_TARGET", env={"GEE_RELEASE_TARGETS": ""})
        release("NO_RELEASE_TARGET", env={"GEE_RELEASE_TARGETS": "WO-R7=o/r#5,bad entry"})
        release("NO_RELEASE_TARGET", env={"GEE_RELEASE_TARGETS": "WO-R7=o/r#5,,X=o/r#6"})
        release("NO_RELEASE_TARGET", env={"GEE_RELEASE_TARGETS": "wo-r7=o/r#5,WO-R7=o/r#5"})
        release("NO_RELEASE_TARGET", env={"GEE_RELEASE_TARGETS": "wo-r7=o/r#5"})
        release("RELEASE_TARGET_MISMATCH", env={"GEE_RELEASE_TARGETS": "WO-R7=o/r#6"})
        state["body"] = "Frozen.\n" + line
        release("FREEZE_COMMENT_INVALID")
        state["body"] = "```\n" + line + "\n```"
        release("FREEZE_COMMENT_INVALID")
        state["body"] = "    " + line
        release("FREEZE_COMMENT_INVALID")
        state["body"] = line + "\n\n"
        release("FREEZE_COMMENT_INVALID")
        for bad in (line + gee.CLAUDE_COMMENT_FOOTER + "\n", line + gee.CLAUDE_COMMENT_FOOTER + " more",
                    line + "\n\n---\n_Generated by Claude_", "x" + line + gee.CLAUDE_COMMENT_FOOTER):
            state["body"] = bad
            release("FREEZE_COMMENT_INVALID")
        state["body"], state["login"] = line, "someone-else"
        release("FREEZE_COMMENT_INVALID")
        state["login"], state["move_after"] = "observer-bot", 0
        release("HEAD_MOVED")
        self.assertFalse(os.path.exists(os.path.join(self.pull(), "released", "WO-R7")))
        state["pull_calls"], state["move_after"] = 0, 2     # gate + in-transaction re-gate pass, head moves right after
        rid, r = release(None)
        self.assertEqual(r["status"], "done")
        ver = os.path.join(self.pull(), "verifications", rid + ".json")
        v = gee.read_json(ver)
        self.assertEqual((v["outcome"], v["diagnostic"]["code"]), ("mismatch", "HEAD_MOVED"))
        # a clean release: verified, with the published bytes checked against the receipt
        state["pull_calls"], state["move_after"], state["body"] = 0, None, line + gee.CLAUDE_COMMENT_FOOTER
        rid2, r2 = release(None)
        self.assertEqual(gee.read_json(os.path.join(self.pull(), "verifications", rid2 + ".json"))["outcome"], "verified")
        # observation failure: inconclusive, and the next run re-checks it (runner died after push, too)
        def broken(*a, **k):
            raise gee.blocked("GITHUB_UNAVAILABLE", "x")
        with mock.patch.dict(os.environ, base), mock.patch.object(gee, "github_api", broken):
            ctx = gee.Ctx(w, "W", "W")
            self.assertEqual(gee.post_release_check(ctx, gee.read_json(os.path.join(self.rq, "requests", rid2 + ".json")), rid2),
                             "inconclusive")
        with mock.patch.dict(os.environ, base), mock.patch.object(gee, "github_api", api):
            self.work(w)
        self.assertEqual(gee.read_json(os.path.join(self.pull(), "verifications", rid2 + ".json"))["outcome"], "verified")


class CodexTests(Base):
    def setUp(self):
        super().setUp()
        bindir = os.path.join(self.tmp, "bin")
        gee.write_bytes(os.path.join(bindir, "codex"), FAKE_CODEX.encode())
        os.chmod(os.path.join(bindir, "codex"), os.stat(os.path.join(bindir, "codex")).st_mode | stat.S_IEXEC)
        self.path = bindir + os.pathsep + os.environ["PATH"]

    def codex(self, mode, queue, **kw):
        with mock.patch.dict(os.environ, {"PATH": self.path, "FAKE_CODEX_MODE": mode}):
            return self.work(queue, executor="codex", **kw)

    def test_11_codex_success_with_usage(self):
        rid = self.submit(self.req("ping", nonce="n-77"))
        self.codex("ok", self.clone("w"))
        r = self.receipt(rid)
        self.assertEqual((r["status"], r["executor"]), ("done", "codex"))
        self.assertEqual(r["usage"], {"input_tokens": 150, "cached_input_tokens": 10, "output_tokens": 10})
        self.assertEqual(r["result"]["answer"], "FAKE-CODEX saw: Reply with exactly: PONG n-77")
        self.assertEqual(self.ledger(rid)[0]["tokens"]["output_tokens"], 10)

    def test_11b_codex_auth_missing_is_final_blocked(self):
        first, second = self.submit(self.req("ping", nonce="1"), self.req("ping", nonce="2"))
        s = self.codex("auth", self.clone("w"), max_parallel=1)
        r = self.receipt(first)
        self.assertEqual((r["status"], r["diagnostic"]["code"], r["attempt"]), ("blocked", "OPENAI_AUTH_MISSING", 1))
        self.assertEqual(r["diagnostic"]["exit_code"], 1)
        self.assertIn("401", r["diagnostic"]["log_tail"])
        self.assertNotIn("sk-abcdefgh", json.dumps(r), "token-looking text is redacted")
        self.assertEqual(self.claims(first), [first + ".a1.json"], "no retries burned")
        self.assertTrue(s["codex_halted"])
        self.assertIsNone(self.receipt(second))
        self.assertEqual(self.claims(second), [])

    def test_11c_codex_usage_limit_stops_claiming(self):
        first, second = self.submit(self.req("ping", nonce="1"), self.req("ping", nonce="2"))
        syn = self.submit(self.req("synthetic_task", work_s=0, payload=1))
        s = self.codex("limit", self.clone("w"), max_parallel=1)
        r = self.receipt(first)
        self.assertEqual((r["status"], r["diagnostic"]["code"]), ("blocked", "OPENAI_USAGE_LIMIT"))
        self.assertTrue(s["codex_halted"])
        self.assertIsNone(self.receipt(second), "no further codex job claimed in this run")
        self.assertEqual(self.claims(second), [])
        self.assertEqual(self.receipt(syn)["status"], "done", "jobs that need no executor still run")

    def test_11d_codex_other_failure_is_retried(self):
        rid = self.submit(self.req("ping", nonce="1", max_attempts=2))
        self.codex("crash", self.clone("w"))
        r = self.receipt(rid)
        self.assertEqual((r["status"], r["diagnostic"]["code"]), ("failed", "MAX_ATTEMPTS_EXHAUSTED"))
        self.assertEqual([h["diagnostic"]["code"] for h in r["attempts_history"]], ["CODEX_EXIT_3", "CODEX_EXIT_3"])
        self.assertIn("boom", r["attempts_history"][0]["diagnostic"]["log_tail"])

    def test_11e_auto_selection(self):
        home = os.path.join(self.tmp, "codexhome")
        os.makedirs(home)
        with mock.patch.dict(os.environ, {"PATH": self.path, "CODEX_HOME": home}):
            self.assertEqual(gee.resolve_executor("auto").name, "stub")
            gee.write_bytes(os.path.join(home, "auth.json"), b"{}")
            self.assertEqual(gee.resolve_executor("auto").name, "codex")




class CodexReviewRequestTest(unittest.TestCase):
    """codex_review_request is deterministic: exact head, allow-list, no duplicate, one comment, nothing else."""
    SHA = "a" * 40

    def run_job(self, job, pulls=None, comments=(), allowed="o/r"):
        import gee
        calls = []
        pulls = pulls or {"state": "open", "merged": False, "head": {"sha": self.SHA}}

        def fake(method, path, body=None):
            calls.append((method, path, body))
            if path == "/user":
                return {"login": "founder"}
            if "/pulls/" in path:
                return pulls
            if "/commits/" in path:
                return {"commit": {"committer": {"date": "2026-12-06T20:00:00Z"}}}
            if method == "GET" and "/comments" in path:
                return list(comments)
            return {"id": 99, "html_url": "u"}
        old, gee.github_api = gee.github_api, fake
        os.environ["GEE_REVIEW_REPOS"] = allowed
        try:
            claim = {"lease_expires_at": gee.ts(gee.now() + gee.dt.timedelta(seconds=900))}
            return gee.h_codex_review(None, job, claim, None, None), calls
        finally:
            gee.github_api = old
            os.environ.pop("GEE_REVIEW_REPOS", None)

    def job(self, **kw):
        j = {"id": "Q1", "type": "codex_review_request", "repo": "o/r", "pr": 7, "expected_head_sha": self.SHA}
        j.update(kw)
        return j

    def test_posts_exactly_one_comment(self):
        out, calls = self.run_job(self.job())
        posts = [c for c in calls if c[0] != "GET"]
        self.assertEqual(posts, [("POST", "/repos/o/r/issues/7/comments", {"body": "@codex review"})])
        self.assertTrue(out["result"]["posted"])

    def test_no_duplicate_after_head(self):
        out, calls = self.run_job(self.job(), comments=[{"id": 5, "body": "@codex review", "created_at": "2026-12-06T21:00:00Z",
                                                                 "user": {"login": "founder"}}])
        self.assertFalse(out["result"]["posted"])
        self.assertEqual([c for c in calls if c[0] != "GET"], [])

    def test_agent_account_request_does_not_count(self):
        # Codex ignores "@codex review" from the agent account, so such a comment must not suppress a real one.
        out, _ = self.run_job(self.job(), comments=[{"id": 5, "body": "@codex review", "created_at": "2026-12-06T21:00:00Z",
                                                     "user": {"login": "sixstiches"}}])
        self.assertTrue(out["result"]["posted"])

    def test_api_allow_list(self):
        import gee
        for m, p in (("POST", "/repos/o/r/pulls/7/reviews"), ("PUT", "/repos/o/r/pulls/7/merge"), ("DELETE", "/repos/o/r")):
            with self.assertRaises(gee.EngineFault):
                gee.github_api(m, p, {})

    def test_older_request_does_not_count(self):
        out, _ = self.run_job(self.job(), comments=[{"id": 5, "body": "@codex review", "created_at": "2026-12-06T19:00:00Z"}])
        self.assertTrue(out["result"]["posted"])

    def test_refusals(self):
        import gee
        cases = [(self.job(repo="x/y"), {}, "REPO_NOT_ALLOWED"),
                 (self.job(expected_head_sha="b" * 40), {}, "HEAD_MOVED"),
                 (self.job(), {"pulls": {"state": "closed", "merged": True, "head": {"sha": self.SHA}}}, "PR_NOT_OPEN"),
                 (self.job(pr="7"), {}, "INVALID_FIELDS")]
        for job, kw, code in cases:
            with self.assertRaises(gee.JobFinal) as cm:
                self.run_job(job, **kw)
            self.assertEqual(cm.exception.diag["code"], code)


class HardeningV04Test(Base):
    """Fixes for the Codex security review Q20261206T230919Z-052f."""

    def test_production_refuses_test_hooks_and_bad_bounds(self):
        with mock.patch.dict(os.environ, {"GEE_TEST_MODE": "0"}):
            base = {"id": "Q1", "created_at": "2026-12-06T00:00:00Z", "requested_by": "x", "type": "ping"}
            self.assertIn("test mode", gee.validate("Q1", dict(base, test_hooks={})))
            self.assertIn("between", gee.validate("Q1", dict(base, lease_s=1)))
            self.assertIn("itself", gee.validate("Q1", dict(base, depends_on=["Q1"])))
            self.assertIsNone(gee.validate("Q1", dict(base)))

    def test_dependency_cycle_is_blocked(self):
        a = self.req("synthetic_task", work_s=0, payload=1)
        b = self.req("synthetic_task", work_s=0, payload=2)
        a["depends_on"], b["depends_on"] = [b["id"]], [a["id"]]
        self.submit(a)
        self.submit(b)
        self.work(self.clone("w"))
        for r in (a, b):
            rec = self.receipt(r["id"])
            self.assertEqual((rec["status"], rec["diagnostic"]["code"]), ("blocked", "DEPENDENCY_CYCLE"))

    def test_queue_symlink_refused(self):
        q = os.path.join(self.tmp, "q")
        os.makedirs(os.path.join(q, "receipts"))
        os.symlink(os.path.join(self.tmp), os.path.join(q, "artifacts"))
        with self.assertRaises(gee.EngineFault):
            gee.safe_write(q, "artifacts/x.json", b"{}")
        gee.safe_write(q, "receipts/ok.json", b"{}")
        os.symlink(os.path.join(self.tmp, "victim"), os.path.join(q, "receipts", "evil.json"))
        with self.assertRaises(gee.EngineFault):
            gee.safe_write(q, "receipts/evil.json", b"{}")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "victim")))

    def test_openssl_fd_compatible_with_v03_env_encryption(self):
        r = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-md", "sha256", "-salt",
                            "-pass", "env:GEE_PASS"], input=b"hello", capture_output=True,
                           env={"PATH": os.environ["PATH"], "GEE_PASS": "abc123"})
        self.assertEqual(gee.openssl_crypt(r.stdout, "abc123", decrypt=True), b"hello")
        blob = gee.openssl_crypt(b"world", "k" * 64)
        self.assertEqual(gee.openssl_crypt(blob, "k" * 64, decrypt=True), b"world")
        self.assertIsNone(gee.openssl_crypt(blob, "wrong", decrypt=True))

    def _bundle(self, good, bad, tests=None):
        d = os.path.join(tempfile.mkdtemp(dir=self.tmp), "bundle")
        gee.write_bytes(os.path.join(d, "tests", "test_sealed.py"), (tests or
            "import unittest\nfrom candidate import f\n\nclass T(unittest.TestCase):\n"
            "    def test_a(self):\n        self.assertEqual(f(2), 4)\n\n    def test_b(self):\n        self.assertEqual(f(3), 6)\n").encode())
        gee.write_bytes(os.path.join(d, "calibration", "good.py"), good.encode())
        gee.write_bytes(os.path.join(d, "calibration", "bad.py"), bad.encode())
        return d

    def test_calibration_rejects_import_error_mutant_and_accepts_real_one(self):
        good = "def f(x):\n    return 2 * x\n"
        ok = gee.calibrate(self._bundle(good, "def f(x):\n    return x + 2\n"))
        self.assertEqual((ok["tests_count"], ok["bad_failures"]), (2, 1))
        for bad in ("import nonexistent_module_xyz\ndef f(x):\n    return 0\n", "def g(x):\n    return 0\n"):
            with self.assertRaises(gee.JobFinal) as cm:
                gee.calibrate(self._bundle(good, bad))
            self.assertEqual(cm.exception.diag["code"], "CALIBRATION_FAILED")

    def test_bundle_rejects_links(self):
        d = self._bundle("def f(x):\n    return 2 * x\n", "def f(x):\n    return x\n")
        os.symlink("/etc/hostname", os.path.join(d, "calibration", "extra.py"))
        with self.assertRaises(gee.ExecError):
            gee.bundle_files(d)

    def test_codex_refuses_without_worker_wall_in_production(self):
        with mock.patch.dict(os.environ, {"GEE_TEST_MODE": "0"}):
            os.environ.pop("GEE_WORKER_USER", None)
            with self.assertRaises(gee.JobFinal) as cm:
                gee.CodexExecutor().run({"id": "Q1", "type": "ping", "nonce": "n"}, self.tmp, 10)
            self.assertEqual(cm.exception.diag["code"], "WORKER_WALL_MISSING")

    def test_git_children_do_not_get_secrets(self):
        with mock.patch.dict(os.environ, {"SEAL_MASTER_KEY": KEY, "REVIEW_TOKEN": "tok"}):
            env = gee.git_env()
        self.assertNotIn("SEAL_MASTER_KEY", env)
        self.assertNotIn("REVIEW_TOKEN", env)


if __name__ == "__main__":
    unittest.main()


class ResearchAndImagesTest(unittest.TestCase):
    def test_research_prompt_and_flag(self):
        p = gee.codex_prompt({"type": "research_request", "prompt": "Q?", "inputs": []})
        self.assertIn("web search", p)
        self.assertIn("Q?", p)

    def test_reserved_fields_refused(self):
        base = {"id": "Q1", "created_at": "2026-12-06T00:00:00Z", "requested_by": "x", "type": "ping", "_images": ["../x"]}
        self.assertIn("reserved", gee.validate("Q1", base))


class ForbiddenToolTest(unittest.TestCase):
    def test_detects_mcp_items_not_answer_text(self):
        ok = '{"type":"item.completed","item":{"type":"agent_message","text":"mcp__codex_apps__github_merge_pull_request"}}'
        bad = '{"type":"item.started","item":{"type":"mcp_tool_call","server":"codex_apps","tool":"github_merge_pull_request"}}'
        self.assertEqual(gee.forbidden_tool_events(ok), 0)
        self.assertEqual(gee.forbidden_tool_events(ok + "\n" + bad), 1)


class HardeningV05Test(unittest.TestCase):
    def test_cycles_iterative_deep_chain(self):
        st = gee.State.__new__(gee.State)
        st.valid = {"Q%05d" % i: {"depends_on": ["Q%05d" % (i - 1)] if i else []} for i in range(6000)}
        self.assertEqual(st._cycles(), set())
        st.valid["Q00000"]["depends_on"] = ["Q00003"]   # cycle 0-1-2-3, everything after depends on it
        bad = st._cycles()
        self.assertEqual(len(bad), 6000)
        st.valid = {"A": {"depends_on": ["B"]}, "B": {"depends_on": ["A"]}, "C": {"depends_on": []},
                    "D": {"depends_on": ["C", "A"]}}
        self.assertEqual(st._cycles(), {"A", "B", "D"})

    def test_read_nofollow_refuses_fifo_without_blocking(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        f = os.path.join(d, "fifo")
        os.mkfifo(f)
        t = time.time()
        with self.assertRaises(OSError):
            gee.read_nofollow(f)
        self.assertLess(time.time() - t, 2)

    def test_non_answer_check_only_for_short_answers(self):
        self.assertTrue(gee.NO_ACCESS.search("I couldn't access the file."))
        long_ok = "VERDICT: pass.\n" + "x" * 2000 + "\nI could not open the original Drive documents."
        self.assertGreaterEqual(len(long_ok), 1500)   # answer_job ignores the pattern in answers this long

    def test_wall_problem(self):
        self.assertIn("does not exist", gee.wall_problem("no-such-user-gee-xyz"))
        self.assertIn("root", gee.wall_problem("root"))
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        if os.getuid() != 0:
            self.assertIn("engine's own", gee.wall_problem(me))

    def test_wave_gate_tears_down_once_after_all_arrive(self):
        calls = []
        with mock.patch.object(gee, "kill_user", lambda u: calls.append(("kill", u))), \
                mock.patch.object(gee, "take_back", lambda p: calls.append(("take", p))):
            g = gee.WaveGate(3, "w")
            ts_ = [threading.Thread(target=g.arrive, args=(p,)) for p in ("a", "b")]
            for t in ts_:
                t.start()
            time.sleep(0.2)
            self.assertEqual(calls, [], "nothing is taken back while a job is still running")
            g.arrive(None)
            for t in ts_:
                t.join(5)
        self.assertEqual(calls[0], ("kill", "w"))
        self.assertEqual(sorted(calls[1:]), [("take", "a"), ("take", "b")])

    def test_wave_gate_failure_blocks_readers(self):
        def boom(u):
            raise gee.JobFinal("blocked", "WORKER_TEARDOWN_FAILED", "x", halt=True)
        with mock.patch.object(gee, "kill_user", boom):
            g = gee.WaveGate(1, "w")
            with self.assertRaises(gee.JobFinal):
                g.arrive("a")

    def test_freeze_line_and_mac(self):
        line = gee.freeze_line("WO-X", "p" * 64, "o/r", 5, "a" * 40)
        self.assertEqual(line, "GENESIS FREEZE order=WO-X commitment=%s repo=o/r pr=5 head=%s" % ("p" * 64, "a" * 40))
        m = gee.seal_mac("k", "WO-X", "Q1", "d", "P", "E")
        self.assertNotEqual(m, gee.seal_mac("k2", "WO-X", "Q1", "d", "P", "E"))
        self.assertNotEqual(m, gee.seal_mac("k", "WO-X", "Q1", "d", "P", "E2"))

    def test_raw_tool_marker(self):
        self.assertEqual(gee.forbidden_tool_events('not json "server": "codex_apps"'), 1)
        self.assertEqual(gee.forbidden_tool_events('{"item":{"type":"agent_message","text":"\\"server\\": \\"codex_apps\\""}}'), 0)


class HardeningV051Test(unittest.TestCase):
    def test_commit_mac_detects_relabel(self):
        c = {"order": "WO-X", "request_id": "Q1", "request_sha256": "d", "spec_sha256": "s", "P": "p", "E": "e",
             "nonce": "n", "engine": "gee"}
        m = gee.commit_mac("k", c)
        self.assertEqual(m, gee.commit_mac("k", dict(c)))
        self.assertNotEqual(m, gee.commit_mac("k", dict(c, request_id="Q2")))
        self.assertNotEqual(m, gee.commit_mac("k", dict(c, request_sha256="d2")))

    def test_freeze_line_not_in_code_or_quote(self):
        line = gee.freeze_line("WO-X", "p" * 64, "o/r", 5, "a" * 40)
        self.assertIn(line, gee.plain_lines("ok\n" + line + "\n"))
        self.assertNotIn(line, gee.plain_lines("```\n" + line + "\n```"))
        self.assertNotIn(line, gee.plain_lines("> " + line))

    def test_wave_gate_unexpected_exception_releases_peers(self):
        def boom(u):
            raise OSError("sudo vanished")
        with mock.patch.object(gee, "kill_user", boom):
            g = gee.WaveGate(2, "w")
            errs = []
            t = threading.Thread(target=lambda: errs.append(self._arrive(g, "a")))
            t.start()
            time.sleep(0.1)
            g.arrive(None)   # the job that never reached Codex
            t.join(5)
        self.assertFalse(t.is_alive(), "peer is not stranded")
        self.assertEqual(errs, ["WORKER_TEARDOWN_FAILED"])

    @staticmethod
    def _arrive(g, p):
        try:
            g.arrive(p)
            return None
        except gee.JobFinal as e:
            return e.diag["code"]


class HardeningV052Test(unittest.TestCase):
    def test_seals_need_founder_switch(self):
        with mock.patch.dict(os.environ, {"GEE_TEST_MODE": "0"}, clear=False):
            os.environ.pop("GEE_SEALS", None)
            self.assertFalse(gee.seals_enabled())
            os.environ["GEE_SEALS"] = "on"
            self.assertTrue(gee.seals_enabled())
            os.environ.pop("GEE_SEALS", None)

    def test_long_input_list_is_capped_in_prompt(self):
        j = {"type": "document_review_request", "documents": [{"path": "x/%05d" % i} for i in range(5000)], "ask": "a"}
        p = gee.codex_prompt(j)
        self.assertLess(len(p), 20000)
        self.assertIn("4850 more files", p)

    def test_gate_error_visible_to_pathless_arrivals(self):
        def boom(u):
            raise gee.JobFinal("blocked", "WORKER_TEARDOWN_FAILED", "x", halt=True)
        with mock.patch.object(gee, "kill_user", boom):
            g = gee.WaveGate(1, "w")
            g.arrive(None)
        self.assertIsNotNone(g.error)


class SealScenariosV06Test(Base):
    """v0.6: verbatim scenario seals (SB-1 E1 condition 1), plus the residual fixes."""
    CONTENT = "At least 3 sealed scenarios in the public driver's JSON schema covering K1-K2."

    def _scen(self, order="C3B-6EB1", content=None, instructions=None, spec_sha=None, n=None, contract=None,
              src_deps=None, extra_input=False, job_deps=None):
        spec_sha = spec_sha or hashlib.sha256(SPEC).hexdigest()
        pack = b"PK-fake-public-pack"
        orig = {"id": "Q20261207T153525Z-6eb1", "type": "seal_request", "content": content or self.CONTENT,
                "spec": {"name": "s.md", "sha256": hashlib.sha256(SPEC).hexdigest()},
                "public_pack": {"name": "p.zip", "sha256": hashlib.sha256(pack).hexdigest()}}
        if src_deps is not None:
            orig["depends_on"] = src_deps
        src = json.dumps(orig, indent=2).encode()
        ins = [{"path": "inputs/x/s.md", "sha256": hashlib.sha256(SPEC).hexdigest()},
               {"path": "inputs/x/p.zip", "sha256": hashlib.sha256(pack).hexdigest()},
               {"path": "inputs/x/src.json", "sha256": hashlib.sha256(src).hexdigest()}]
        files = {"inputs/x/s.md": SPEC, "inputs/x/p.zip": pack, "inputs/x/src.json": src}
        if extra_input:
            ins.append({"path": "inputs/x/extra.txt", "sha256": hashlib.sha256(b"extra").hexdigest()})
            files["inputs/x/extra.txt"] = b"extra"
        hooks = {"stub_scenarios": n} if n is not None else {}
        r = self.req("seal_request", order=order, seal_mode="scenarios", spec={"path": "inputs/x/s.md", "sha256": spec_sha},
                     inputs=ins, instructions=instructions if instructions is not None else (content or self.CONTENT),
                     source_request={"path": "inputs/x/src.json", "sha256": hashlib.sha256(src).hexdigest()},
                     bundle_contract=contract or {"min_files": 3, "required_keys": ["id", "expect"], "id_key": "id"},
                     max_attempts=1, **({"test_hooks": hooks} if hooks else {}),
                     **({"depends_on": job_deps} if job_deps is not None else {}))
        rid = self.submit(r, files=files)
        with mock.patch.dict(os.environ, {"SEAL_MASTER_KEY": KEY}):
            self.work(self.clone("sealer-%s-%d" % (order, self.n)))
        return rid

    def test_scenario_seal_roundtrip_verbatim_and_secret(self):
        rid = self._scen()
        rec = self.receipt(rid)
        self.assertEqual(rec["status"], "done", rec)
        res = rec["result"]
        self.assertEqual((res["seal_mode"], res["calibration"]["files_count"]), ("scenarios", 3))
        self.assertEqual(res["source"]["source_request_id"], "Q20261207T153525Z-6eb1")
        self.assertTrue(res["retrieval_check"]["e_check"] and res["retrieval_check"]["p_check"])
        for k in ("codex_started_at", "codex_finished_at", "codex_version"):
            self.assertIn(k, res)
        c = gee.read_json(os.path.join(self.rq, "commitments", "C3B-6EB1.json"))
        self.assertEqual(c["commit_mac"], gee.commit_mac(KEY, c))
        forged = dict(c, source=dict(c["source"], spec_sha256="0" * 64))
        self.assertNotEqual(gee.commit_mac(KEY, forged), c["commit_mac"])
        for k in [k for k in c if k != "commit_mac"]:   # v0.6.1: every field (audit ones too) is under the MAC
            self.assertNotEqual(gee.commit_mac(KEY, dict(c, **{k: "edited"})), c["commit_mac"], k)
        hay = subprocess.run(["git", "log", "-p", "--all", "--binary"], cwd=self.remote, capture_output=True).stdout
        self.assertNotIn(gee.STUB_MARKER.encode(), hay)
        with open(os.path.join(self.rq, "bundles", "C3B-6EB1-bundle.enc"), "rb") as f:
            plain = gee.openssl_crypt(f.read(), gee.derive_passphrase(KEY, "C3B-6EB1", c["nonce"]), decrypt=True)
        self.assertIn(b"scenarios/s000.json", plain)

    def test_not_verbatim_refused(self):
        rec = self.receipt(self._scen(order="C3B-NV-6eb1", instructions="something else"))
        self.assertEqual((rec["status"], rec["diagnostic"]["code"]), ("blocked", "NOT_VERBATIM"))
        rec = self.receipt(self._scen(order="C3B-NV2-6eb1", spec_sha="a" * 64))
        self.assertEqual(rec["status"], "blocked")
        self.assertIn(rec["diagnostic"]["code"], ("INVALID_FIELDS", "NOT_VERBATIM"))
        self.assertFalse(os.path.exists(os.path.join(self.rq, "commitments", "C3B-NV-6eb1.json")))

    def test_binding_v061(self):
        cases = [dict(order="C3B-0000"), dict(order="C3B-MIN-6eb1", contract={"min_files": 2, "required_keys": ["id"], "id_key": "id"}),
                 dict(order="C3B-EXT-6eb1", extra_input=True),
                 dict(order="C3B-DEP-6eb1", src_deps=["Q20261207T153525Z-eec1"])]
        for kw in cases:
            rec = self.receipt(self._scen(**kw))
            self.assertEqual((rec["status"], rec["diagnostic"]["code"]), ("blocked", "NOT_VERBATIM"), kw)
            self.assertFalse(os.path.exists(os.path.join(self.rq, "commitments", kw["order"] + ".json")))

    def test_depends_on_maps_engine_run_of_review(self):
        rev = self.req("ping", nonce="r", original_id="Q20261207T153525Z-eec1")
        other = self.req("ping", nonce="o", original_id="Q20261207T153525Z-ffff")
        self.submit(rev, other)
        self.work(self.clone("revs"))
        rec = self.receipt(self._scen(order="C3B-OTH-6eb1", src_deps=["Q20261207T153525Z-eec1"], job_deps=[other["id"]]))
        self.assertEqual((rec["status"], rec["diagnostic"]["code"]), ("blocked", "NOT_VERBATIM"))
        rec = self.receipt(self._scen(src_deps=["Q20261207T153525Z-eec1"], job_deps=[rev["id"]]))
        self.assertEqual(rec["status"], "done", rec)

    def test_never_resealed_after_commitment_removed(self):
        self.assertEqual(self.receipt(self._scen())["status"], "done")
        sh("git", "pull", "-q", cwd=self.rq)
        sh("git", "rm", "-q", "commitments/C3B-6EB1.json", "bundles/C3B-6EB1-bundle.enc", cwd=self.rq)
        sh("git", "commit", "-q", "-m", "drop", cwd=self.rq)
        sh("git", "push", "-q", cwd=self.rq)
        rec = self.receipt(self._scen())
        self.assertEqual((rec["status"], rec["diagnostic"]["code"]), ("blocked", "ALREADY_SEALED"))

    def test_strict_json_v061(self):
        for bad in (b'{"id":"a","x":1e999}', b'{"id":"a","x":Infinity}', b'{"id":"\\ud800"}', b'{"id":"a","x":-Infinity}'):
            with self.assertRaises(ValueError, msg=bad):
                gee._strict_json(bad)
        self.assertEqual(gee._strict_json(b'{"id":"\\ud83d\\ude00"}')["id"], "\U0001F600")

    def test_unittest_seal_refused_in_production(self):
        job = {"id": "Q20261207T000000Z-0001", "type": "seal_request", "order": "X-1", "spec": {"path": "s", "sha256": "a" * 64}}
        with mock.patch.object(gee, "seals_enabled", lambda: True), mock.patch.object(gee, "test_mode", lambda: False), \
                mock.patch.dict(os.environ, {"GEE_SEAL_MODES": ""}):
            with self.assertRaises(gee.JobFinal) as e:
                gee.h_seal(None, job, None, self.tmp, None)
        self.assertEqual(e.exception.diag["code"], "SEAL_MODE_NOT_ALLOWED")

    def test_too_few_scenarios_never_sealed(self):
        rec = self.receipt(self._scen(order="C3B-FEW-6eb1", n=2))
        self.assertNotEqual(rec["status"], "done")
        self.assertFalse(os.path.exists(os.path.join(self.rq, "commitments", "C3B-FEW-6eb1.json")))
        self.assertIn("BUNDLE_INCOMPLETE", json.dumps(rec))

    def test_check_scenarios_rules(self):
        d = tempfile.mkdtemp(dir=self.tmp)
        con = {"min_files": 2, "max_files": 5, "max_total_bytes": 4096, "required_keys": ["id"], "id_key": "id"}
        gee.write_bytes(os.path.join(d, "scenarios", "a.json"), b'{"id":"a"}')
        gee.write_bytes(os.path.join(d, "scenarios", "b.json"), b'{"id":"a"}')
        with self.assertRaises(gee.ExecError) as e:
            gee.check_scenarios(d, gee.bundle_files(d), con)
        self.assertEqual(e.exception.diag["code"], "BUNDLE_MALFORMED")
        self.assertNotIn("a.json", e.exception.diag["message"])
        gee.write_bytes(os.path.join(d, "scenarios", "b.json"), b'{"id":"b","id":"c"}')
        with self.assertRaises(gee.ExecError):
            gee.check_scenarios(d, gee.bundle_files(d), con)
        gee.write_bytes(os.path.join(d, "scenarios", "b.json"), b'{"id":"b","x":NaN}')
        with self.assertRaises(gee.ExecError):
            gee.check_scenarios(d, gee.bundle_files(d), con)
        gee.write_bytes(os.path.join(d, "scenarios", "b.json"), b'{"id":"b"}')
        self.assertEqual(gee.check_scenarios(d, gee.bundle_files(d), con)["files_count"], 2)
        gee.write_bytes(os.path.join(d, "notes.txt"), b"x")
        with self.assertRaises(gee.ExecError) as e:
            gee.check_scenarios(d, gee.bundle_files(d), con)
        self.assertEqual(e.exception.diag["code"], "BUNDLE_EXTRA_FILES")

    def test_contract_bounds(self):
        for bad in ({"min_files": 0}, {"min_files": 5, "max_files": 3}, {"min_files": True}, {"min_files": 3, "required_keys": "id"}):
            with self.assertRaises(gee.JobFinal):
                gee.scenario_contract({"bundle_contract": bad})

    def test_freeze_parser_gaps_closed(self):
        line = gee.freeze_line("WO-X", "p" * 64, "o/r", 5, "a" * 40)
        self.assertIn(line, gee.plain_lines("intro\r\n" + line + "\r\n"))
        for body in ("    " + line, "\t" + line, "<!-- " + line + " -->", "<!--\n" + line + "\n-->",
                     "~~~~\n" + line + "\n~~~\n~~~~", "  ```\n" + line + "\n  ```", "<pre>\n" + line + "\n</pre>",
                     "<details><summary>x</summary>\n" + line + "\n</details>", "   > " + line,
                     "````\n```\n" + line + "\n````"):
            self.assertNotIn(line, gee.plain_lines(body), body)
        self.assertIn(line, gee.plain_lines("```\ncode\n```\n" + line))

    def test_child_output_is_bounded(self):
        with mock.patch.object(gee, "CHILD_OUT_CAP", 1000):
            with self.assertRaises(gee.JobFinal) as e:
                gee.run_child([sys.executable, "-c", "import sys; sys.stdout.write('x' * 200000)"], self.tmp, 30)
        self.assertEqual(e.exception.diag["code"], "CHILD_OUTPUT_TOO_LARGE")
        rc, out, _ = gee.run_child([sys.executable, "-c", "print('hi')"], self.tmp, 30)
        self.assertEqual((rc, out.strip()), (0, "hi"))

    def test_one_codex_job_per_wave_unless_allowed(self):
        a = self.submit(self.req("ping", nonce="1"), self.req("ping", nonce="2"))
        w = self.clone("wave")
        ctx = gee.Ctx(w)
        ctx.preflight()
        with mock.patch.object(gee, "shared_worker_allowed", lambda: False):
            claimed, _ = gee.claim_wave(ctx, 2, uses_codex=True)
        self.assertEqual(len(claimed), 1)
        with mock.patch.dict(os.environ, {"GEE_TEST_MODE": "0", "GEE_WORKER_USER": "w"}):
            self.assertFalse(gee.shared_worker_allowed())
            os.environ["GEE_SHARED_WORKER"] = "allow"
            self.assertTrue(gee.shared_worker_allowed())
