#!/usr/bin/env bash
# Genesis Execution Engine: runner script for the founder-only engine repository.
# Modes (env MODE): setup | run.  Secrets arrive as environment variables of THIS process only; the
# OpenAI worker runs as a separate unix account (gee-worker) with an empty environment, so it cannot
# read them. Nothing here prints a secret. Fetched at a pinned commit and sha256-checked by the workflow.
set -euo pipefail
umask 077
MODE="${MODE:-run}"
QUEUE_REPO="${GEE_QUEUE_REPO:?}"
QUEUE_BRANCH="${GEE_QUEUE_BRANCH:?}"
QUEUE_DIR="${GEE_QUEUE_DIR:-gee-queue}"
ENGINE_REPO="${GITHUB_REPOSITORY:?}"
CODEX_VERSION="${GEE_CODEX_VERSION:-0.174.0}"
HERE="$(cd "$(dirname "$0")" && pwd)"
W=gee-worker
WH="/home/$W/.codex"
say() { echo "[gee-ci $(date -u +%H:%M:%SZ)] $*"; }
fail() { echo "::error::$*"; say "FAILED: $*"; exit 1; }

[ -n "${ENGINE_TOKEN:-}" ] || fail "ENGINE_TOKEN secret is missing in $ENGINE_REPO (step 2 of the setup)."

say "mode=$MODE engine_repo=$ENGINE_REPO queue=$QUEUE_REPO@$QUEUE_BRANCH"
id "$W" >/dev/null 2>&1 || sudo useradd -m -s /bin/bash "$W"
C=gee-calib   # runs generated calibration tests: no network, no Codex sign-in, separate from the worker
id "$C" >/dev/null 2>&1 || sudo useradd -m -s /bin/bash "$C"
for u in "$W" "$C"; do
  if sudo -n -u "$u" sudo -n true 2>/dev/null; then fail "account $u has sudo rights; refusing to continue"; fi
done
sudo chmod 700 "/home/$W" "/home/$C"
command -v runuser >/dev/null && command -v unshare >/dev/null || fail "runuser/unshare missing on this runner"
# Ubuntu 24.04 runners block unprivileged user namespaces by default, which stops Codex's own sandbox
# (bubblewrap) from starting: Codex then cannot read or write its work folder. Allow them for this
# throw-away machine so Codex's sandbox works inside the worker-account wall (two layers, not one).
sudo sysctl -q -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 || say "note: could not relax the user-namespace restriction"
# Install with a normal umask: this script runs with umask 077, and files installed that way would be
# unreadable by the worker account ("Permission denied" when the worker starts codex).
command -v codex >/dev/null 2>&1 || (umask 022; npm install -g "@openai/codex@$CODEX_VERSION" >/dev/null 2>&1 || sudo npm install -g "@openai/codex@$CODEX_VERSION" >/dev/null)
say "codex: $(codex --version 2>&1 | head -1)"
sudo -n -u "$W" -H env -i PATH="$PATH" HOME="/home/$W" codex --version >/dev/null 2>&1 || fail "the worker account cannot start codex (file permissions); nothing was attempted"
say "worker account can start codex"
sudo -u "$W" -H mkdir -p "$WH"
{ printf 'cli_auth_credentials_store = "file"\n\n[features]\n'
  for f in apps plugins remote_plugin plugin_sharing computer_use browser_use browser_use_external browser_use_full_cdp_access in_app_browser in_app_local_automation image_generation hooks multi_agent goals tool_suggest skill_mcp_dependency_install daemon_auto_start daemon_updates; do printf '%s = false\n' "$f"; done
} | sudo -u "$W" -H tee "$WH/config.toml" >/dev/null
# The worker signs in with the founder's ChatGPT account; its connected apps (GitHub, Gmail, Drive...) must
# never be reachable. Refuse to run unless Codex itself reports them off under the worker's own config.
feat="$(sudo -n -u "$W" -H env -i PATH="$PATH" HOME="/home/$W" CODEX_HOME="$WH" codex features list 2>&1 || true)"
for f in apps plugins computer_use browser_use; do
  echo "$feat" | grep -Eq "^$f[[:space:]].*false[[:space:]]*$" || fail "Codex feature '$f' is not switched off for the worker; refusing to run"
done
say "Codex connected apps, plugins, browser and computer use are switched off for the worker"
wcodex() { sudo -n -u "$W" -H env -i PATH="$PATH" HOME="/home/$W" CODEX_HOME="$WH" LANG=C.UTF-8 "$@"; }
auth_sha() { sudo cat "$WH/auth.json" 2>/dev/null | sha256sum | cut -d' ' -f1; }
put_secret() { # name repo  (value on stdin)
  GH_TOKEN="$ENGINE_TOKEN" gh secret set "$1" -R "$2" >/dev/null || fail "could not store secret $1 in $2 (does ENGINE_TOKEN have 'Secrets: read and write' on it?)"; say "secret $1 stored in $2"; }
restore_auth() {
  [ -n "${CODEX_AUTH_JSON:-}" ] || return 1
  printf '%s' "$CODEX_AUTH_JSON" | sudo -u "$W" -H tee "$WH/auth.json" >/dev/null
  sudo chmod 600 "$WH/auth.json"; }
save_auth_if_changed() { # $1 = sha before
  local now; now="$(auth_sha)"
  if sudo test -s "$WH/auth.json" && [ "$now" != "$1" ]; then sudo cat "$WH/auth.json" | put_secret CODEX_AUTH_JSON "$ENGINE_REPO"; say "refreshed sign-in written back"; fi; }
githdr() {
  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.https://github.com/.extraheader"
  GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$ENGINE_TOKEN" | base64 -w0)"; export GIT_CONFIG_VALUE_0; }
smoke() {
  local d out; d="$(mktemp -d)"; chmod 777 "$d"; out="$d/last.txt"
  if (cd "$d" && wcodex timeout --signal=KILL 180 codex exec --json --skip-git-repo-check --ephemeral --sandbox read-only -C "$d" -o "$out" "Reply with exactly: PONG smoke" </dev/null >"$d/log.jsonl" 2>"$d/err.txt"); then
    say "SMOKE TEST: OpenAI answered: $(sudo head -c 60 "$out" 2>/dev/null | tr -d '\n')"
    say "usage events: $(grep -c '"turn.completed"' "$d/log.jsonl" || true)"
  else
    say "SMOKE TEST FAILED. Last error lines (no secrets):"; grep -h '"error"' "$d/log.jsonl" | tail -2 | cut -c1-300 || true; tail -2 "$d/err.txt" | cut -c1-300 || true
    sudo rm -rf "$d"; return 1
  fi
  sudo rm -rf "$d"; }

if [ "$MODE" = "setup" ]; then
  before="none"
  if restore_auth; then say "a Codex sign-in is already stored; keeping it"; before="$(auth_sha)"
  else
    say "No Codex sign-in stored yet. Starting sign-in by code."
    say ">>> Below, the Codex tool prints a web address and a one-time code. Open the address on your phone, sign in to ChatGPT, enter the code. This job waits up to 15 minutes. <<<"
    wcodex timeout "${GEE_LOGIN_TIMEOUT:-900}" codex login --device-auth </dev/null || fail "sign-in by code did not complete (not approved in time, or device-code sign-in is switched off for this ChatGPT account)."
    sudo test -s "$WH/auth.json" || fail "sign-in finished but no credential file was written."
    sudo grep -q '"refresh_token"' "$WH/auth.json" || say "WARNING: the sign-in file has no refresh token; it may stop working after some days"
    if sudo grep -Eq '"OPENAI_API_KEY"[[:space:]]*:[[:space:]]*"' "$WH/auth.json"; then fail "this is an API-key sign-in (billed), not a ChatGPT-plan sign-in; nothing saved."; fi
    sudo cat "$WH/auth.json" | put_secret CODEX_AUTH_JSON "$ENGINE_REPO"; before="$(auth_sha)"
  fi
  if [ -z "${SEAL_MASTER_KEY:-}" ]; then openssl rand -hex 32 | put_secret SEAL_MASTER_KEY "$ENGINE_REPO"; else say "sealing master key already stored; keeping it"; fi
  githdr; git ls-remote --exit-code "https://github.com/$QUEUE_REPO" "refs/heads/$QUEUE_BRANCH" >/dev/null 2>&1 && say "queue branch reachable" || say "WARNING: cannot read $QUEUE_REPO@$QUEUE_BRANCH with ENGINE_TOKEN (needs 'Contents: read and write' on $QUEUE_REPO)"
  smoke || { save_auth_if_changed "$before"; fail "setup stored the secrets but the OpenAI smoke test failed"; }
  save_auth_if_changed "$before"
  sudo rm -f "$WH/auth.json"
  pr="$(GH_TOKEN="$ENGINE_TOKEN" gh api "repos/$QUEUE_REPO/pulls?head=${QUEUE_REPO%%/*}:${QUEUE_BRANCH}&state=open" --jq '.[0].number // empty' 2>/dev/null || true)"
  if [ -n "$pr" ]; then GH_TOKEN="$ENGINE_TOKEN" gh api "repos/$QUEUE_REPO/issues/$pr/comments" -f body="genesis-engine setup complete: sign-in stored, sealing key stored, OpenAI smoke test passed (engine run ${GITHUB_RUN_ID:-0})." --silent && say "told the queue channel that setup is complete" || say "WARNING: could not comment on the queue pull request (needs 'Issues: read and write' on $QUEUE_REPO)"; fi
  say "SETUP COMPLETE. Nothing else is needed from the founder."
  exit 0
fi

# ---- run mode ----
restore_auth || fail "no Codex sign-in stored; run this workflow once with mode=setup"
before="$(auth_sha)"
[ -n "${SEAL_MASTER_KEY:-}" ] || say "note: no sealing key; seal and release jobs will be reported as blocked"
work="$(mktemp -d)"; chmod 700 "$work"
githdr   # token reaches git through the environment, never through a command line (command lines are world-readable)
git clone -q --branch "$QUEUE_BRANCH" "https://github.com/$QUEUE_REPO" "$work/q" || fail "cannot clone the queue"
printf '[http "https://github.com/"]\n\textraheader = %s\n' "$GIT_CONFIG_VALUE_0" >> "$work/q/.git/config"
unset GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0
git -C "$work/q" config user.name "genesis-engine[bot]"; git -C "$work/q" config user.email "genesis-engine@users.noreply.github.com"
export GEE_WORKER_USER="$W" GEE_CALIB_USER="$C" GEE_WORKER_CODEX_HOME="$WH" GEE_WORKER_PATH="$PATH"
export GEE_FREEZE_AUTHORS="${GEE_FREEZE_AUTHORS:-}"   # set in the founder's workflow; empty = releases refused
export GEE_REVIEW_REPOS="${GEE_REVIEW_REPOS:-}"
export GEE_CUSTODY="founder-only repository secret in $ENGINE_REPO; Claude has no access to that repository"
rc=0
python3 "$HERE/gee.py" run --queue "$work/q/$QUEUE_DIR" --executor codex --max-parallel "${GEE_PARALLEL:-2}" --drain \
  --branch "$QUEUE_BRANCH" --worker-id "gha-${GITHUB_RUN_ID:-0}-${GITHUB_RUN_ATTEMPT:-0}" --run-id "${GITHUB_RUN_ID:-0}" || rc=$?
save_auth_if_changed "$before" || true
sudo rm -f "$WH/auth.json"
# Receipt comment on the queue pull request (this is what wakes the Claude thread). Built from git, not memory.
git -C "$work/q" fetch -q origin "$QUEUE_BRANCH" && git -C "$work/q" reset -q --hard "origin/$QUEUE_BRANCH" || true
RUN="${GITHUB_RUN_ID:-0}" RC="$rc" python3 - "$work/q/$QUEUE_DIR" > "$work/comment.md" <<'PY' || true
import glob, json, os, sys
run, n = os.environ["RUN"], 0
print("genesis-engine receipt\n")
for f in sorted(glob.glob(os.path.join(sys.argv[1], "receipts", "*.json"))):
    try:
        j = json.load(open(f))
    except (OSError, ValueError):
        continue
    if str(j.get("run_id")) != run:
        continue
    n += 1
    code = (j.get("diagnostic") or {}).get("code")
    u = j.get("usage") or {}
    print("- `%s` %s: **%s** (attempt %s, worker %s, %s s, tokens in/out %s/%s)%s" % (
        j.get("id"), j.get("type"), j.get("status"), j.get("attempt"), j.get("executor"), j.get("run_s"),
        u.get("input_tokens"), u.get("output_tokens"), " code `%s`" % code if code else ""))
if not n:
    print("- no job finished in this run")
print("\nengine run %s, exit code %s" % (run, os.environ["RC"]))
PY
pr="$(tr -cd '0-9' < "$work/q/$QUEUE_DIR/CHANNEL_PR" 2>/dev/null || true)"   # queue says where to report
[ -n "$pr" ] || pr="$(GH_TOKEN="$ENGINE_TOKEN" gh api "repos/$QUEUE_REPO/pulls?head=${QUEUE_REPO%%/*}:${QUEUE_BRANCH}&state=open" --jq '.[0].number // empty' 2>/dev/null || true)"
if [ -n "$pr" ] && [ -s "$work/comment.md" ]; then GH_TOKEN="$ENGINE_TOKEN" gh api "repos/$QUEUE_REPO/issues/$pr/comments" -F body=@"$work/comment.md" --silent && say "receipt comment posted on pull request $pr" || say "WARNING: could not post the receipt comment"; fi
rm -rf "$work"
say "engine exit code $rc"
exit "$rc"
