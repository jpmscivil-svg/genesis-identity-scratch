# Genesis Execution Engine (GEE) v0.1

A small job engine. One AI vendor (Claude) queues verification jobs; workers of another vendor
(OpenAI Codex CLI, `codex exec`) execute them inside GitHub Actions. The queue is a directory in
this git repository and `git push` atomicity is the lock. The engine script does every
deterministic step (claiming, hashing, encryption, receipts); only the reasoning step goes to an
executor. Today that executor is a labelled stub; no OpenAI credentials are configured yet.

Python 3 standard library only, plus the `git` and `openssl` binaries. Synthetic data only.

## Layout

    engine/gee.py        the engine (CLI and importable functions)
    tests/test_gee.py    unittest suite (temp bare repos + clones, no network)
    queue/               the queue
      requests/<id>.json         written by requesters
      claims/<id>.a<N>.json      one file per attempt; creating it IS the claim
      attempts/<id>.a<N>.json    outcome of a failed, non-final attempt (error / timeout)
      receipts/<id>.json         write-once final record
      artifacts/<id>/            answers and reviews
      bundles/<order>-bundle.enc sealed (encrypted) test bundles
      commitments/<order>.json   P (plaintext hash), E (ciphertext hash), nonce, calibration
      freezes/<order>.json       freeze record {order, head_sha}, written by the requester
      released/<order>/          decrypted bundle, only after a matching freeze
      ledger/usage.jsonl         one line per executed attempt
      inbox/founder-inbox.md     everything that needs a human decision
      kick/                      touch a file here to trigger a sweep without a new request

## Commands

    python3 genesis-engine/engine/gee.py new-id
    python3 genesis-engine/engine/gee.py status --queue genesis-engine/queue
    python3 genesis-engine/engine/gee.py verify-bundle --queue genesis-engine/queue --order WO-SYN1
    python3 genesis-engine/engine/gee.py run --queue DIR [--worker-id ID] [--run-id ID]
        [--max-parallel 2] [--executor stub|codex|auto] [--max-jobs M] [--drain]
        [--summary-file FILE] [--branch NAME]
    python3 -m unittest discover -s genesis-engine/tests -v

`run` hard-resets its working tree to the remote branch on every queue operation. It refuses to
start in a clone with uncommitted changes or unpushed commits. Run it in a dedicated clean clone
(the workflow does), never in a tree you are editing.

Exit codes of `run`: 0 = sweep completed (job failures live in receipts), 2 = engine fault.
`verify-bundle`: 0 = ciphertext matches E, 1 = it does not. The crash test hook exits 137.

## Request

Required: `id`, `created_at`, `requested_by`, `type`. Optional: `depends_on`, `priority`
(`normal`|`high`), `timeout_s` (600), `max_attempts` (3), `lease_s` (900), `test_hooks`.
The file name must be `<id>.json`. Ids contain letters, digits, `_` and `-` only.

Job types (fixed allow-list): `ping`, `analysis_task`, `document_review_request`, `seal_request`,
`release_request`, `synthetic_task`. Field details are in the docstrings and handlers of `gee.py`.

## Receipt status

| status | meaning |
|---|---|
| `done` | finished successfully |
| `failed` | final failure: `MAX_ATTEMPTS_EXHAUSTED`, `CALIBRATION_FAILED`, `RETRIEVAL_CHECK_FAILED` |
| `blocked` | cannot proceed without a human or a different request (codes below) |
| `skipped_unsupported_type` | type not on the allow-list; never executed |
| `invalid_request` | bad JSON, missing field, or file name differs from id |

Diagnostic codes for `blocked`: `DEPENDENCY_FAILED`, `INPUT_HASH_MISMATCH`, `INPUT_MISSING`,
`INPUT_PATH_ESCAPE`, `INVALID_FIELDS`, `SEAL_KEY_MISSING`, `ALREADY_SEALED`, `NO_FREEZE_RECORD`,
`FREEZE_SHA_MISMATCH`, `COMMITMENT_MISMATCH`, `CIPHERTEXT_HASH_MISMATCH`, `PLAINTEXT_HASH_MISMATCH`,
`OPENAI_AUTH_MISSING`, `OPENAI_USAGE_LIMIT`, `CODEX_NOT_INSTALLED`.
Attempt-level (retried) codes: `TIMEOUT`, `CODEX_EXIT_<n>`, `CODEX_NO_ANSWER`, `BUNDLE_INCOMPLETE`,
`ENCRYPT_FAILED`, `RETRIEVAL_CLONE_FAILED`, `TEST_HOOK_FAIL`, `ENGINE_EXCEPTION`.

Receipts are write-once. A request that ended `blocked` or `failed` is re-queued under a new id.

## How duplicates are prevented

Every queue change is: sync to the remote, write files, commit, push. If the push is rejected the
worker resets to the remote and decides again from scratch. Two workers racing for attempt N both
create `claims/<id>.a<N>.json`; only one push can win. A claim is live until its lease expires or
an attempt record exists. Before publishing, a worker checks that its claim is still the highest
attempt and that no receipt exists; otherwise it discards its result ("superseded").

## Sealing

`seal_request`: the executor writes `bundle/` (sealed tests, a good and a bad calibration
implementation) in a temp directory. The engine checks that good passes and bad fails, builds a
reproducible tar, encrypts it with `openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -md sha256`,
and publishes only the ciphertext and the commitment. The passphrase is
HMAC-SHA256(`SEAL_MASTER_KEY`, `"<order>|<nonce>"`) and is passed to openssl only through the
child's environment. A fresh clone then confirms that the stored ciphertext hashes to E and
decrypts to P. `release_request` decrypts into `released/<order>/` only when a freeze record with
the same `head_sha` exists.

In this scratch repository the workflow uses a public constant as `SEAL_MASTER_KEY`. That proves
the mechanics and gives no secrecy; the commitment's `custody` field says so.
