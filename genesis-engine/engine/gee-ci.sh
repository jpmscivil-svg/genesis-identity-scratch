#!/usr/bin/env bash
# Genesis Execution Engine: runner script for the founder-only engine repository.
# Modes (env MODE): setup | run.  Secrets arrive as environment variables of THIS process only; the
# OpenAI worker runs as a separate unix account (gee-worker) with an empty environment, so it cannot
# read them. Nothing here prints a secret. Fetched at a pinned commit and sha256-checked by the workflow.
set -euo pipefail
umask 077
# Secrets move into unexported shell variables before anything else runs: no child process (git, gh, npm,
# codex, sudo, even dirname) inherits them. A command that needs one gets it as a prefix assignment, which
# goes into that child's environment only, never into any process's argument list.
S_ENGINE="${ENGINE_TOKEN:-}"; S_AUTH="${CODEX_AUTH_JSON:-}"; S_SEAL="${SEAL_MASTER_KEY:-}"; S_REVIEW="${REVIEW_TOKEN:-}"
unset ENGINE_TOKEN CODEX_AUTH_JSON SEAL_MASTER_KEY REVIEW_TOKEN GH_TOKEN GITHUB_TOKEN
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

BASEPATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
NODE_DIR="$(dirname "$(command -v node)")"
clean() { env -i PATH="$BASEPATH:$NODE_DIR" HOME="$HOME" LANG=C.UTF-8 GIT_TERMINAL_PROMPT=0 "$@"; }
ghx() { GH_TOKEN="$S_ENGINE" gh "$@"; }   # prefix assignment: environment only, never argv
B64AUTH="$(printf 'x-access-token:%s' "$S_ENGINE" | base64 -w0)"   # printf is a builtin; base64 reads stdin
gitauth() { # git with the queue credential in its own environment only (prefix assignments, not argv)
  GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.https://github.com/.extraheader" \
    GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $B64AUTH" git "$@"; }

[ -n "$S_ENGINE" ] || [ "$MODE" = "check" ] || fail "ENGINE_TOKEN secret is missing in $ENGINE_REPO (step 2 of the setup)."

say "mode=$MODE engine_repo=$ENGINE_REPO queue=$QUEUE_REPO@$QUEUE_BRANCH"
C=gee-calib   # runs generated calibration tests: no network, no Codex sign-in, separate from the worker
for u in "$W" "$C"; do   # wall accounts are created fresh on this throw-away runner, never reused
  id "$u" >/dev/null 2>&1 && fail "account $u already exists on this runner; refusing to reuse it"
  sudo useradd -m -U -s /usr/sbin/nologin "$u"
  uid="$(id -u "$u")"; [ "$uid" -ge 1000 ] && [ "$uid" != "$(id -u)" ] || fail "account $u got an unexpected uid $uid"
  sudo -n -l -U "$u" 2>&1 | grep -q "not allowed to run sudo" || fail "account $u has sudo rules; refusing to continue"
done
[ "$(id -u "$W")" != "$(id -u "$C")" ] || fail "wall accounts share a uid"
sudo chmod 700 "/home/$W" "/home/$C"
command -v runuser >/dev/null && command -v unshare >/dev/null || fail "runuser/unshare missing on this runner"
# Ubuntu 24.04 runners block unprivileged user namespaces by default, which stops Codex's own sandbox
# (bubblewrap) from starting: Codex then cannot read or write its work folder. Allow them for this
# throw-away machine so Codex's sandbox works inside the worker-account wall (two layers, not one).
sudo sysctl -q -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 || say "note: could not relax the user-namespace restriction"
# Install with a normal umask: this script runs with umask 077, and files installed that way would be
# unreadable by the worker account ("Permission denied" when the worker starts codex).
# Codex is always installed fresh at the pinned version into a root-owned prefix and run by absolute path;
# whatever `codex` the runner image has on PATH is never used.
CX=/opt/gee-codex
sudo rm -rf "$CX"; (umask 022; sudo env -i PATH="$BASEPATH:$NODE_DIR" HOME=/root npm install -g --prefix "$CX" "@openai/codex@$CODEX_VERSION" >/dev/null 2>&1) || fail "could not install codex $CODEX_VERSION"
CODEX="$CX/bin/codex"
WPATH="$CX/bin:$NODE_DIR:/usr/bin:/bin"
v="$(clean "$CODEX" --version 2>&1 | head -1)"
case "$v" in *" $CODEX_VERSION"*) say "codex: $v (installed at $CX)";; *) fail "installed codex reports '$v', expected $CODEX_VERSION";; esac
sudo -n -u "$W" -H env -i PATH="$WPATH" HOME="/home/$W" "$CODEX" --version >/dev/null 2>&1 || fail "the worker account cannot start codex (file permissions); nothing was attempted"
say "worker account can start codex"
DISABLED="apps plugins remote_plugin plugin_sharing computer_use browser_use browser_use_external browser_use_full_cdp_access in_app_browser in_app_local_automation image_generation hooks multi_agent goals tool_suggest skill_mcp_dependency_install daemon_auto_start daemon_updates"
DFLAGS=""; for f in $DISABLED; do DFLAGS="$DFLAGS --disable $f"; done
sudo -u "$W" -H mkdir -p "$WH"
{ printf 'cli_auth_credentials_store = "file"\n\n[features]\n'
  for f in $DISABLED; do printf '%s = false\n' "$f"; done
} | sudo -u "$W" -H tee "$WH/config.toml" >/dev/null
# The worker signs in with the founder's ChatGPT account; its connected apps (GitHub, Gmail, Drive...) must
# never be reachable. Refuse to run unless Codex itself reports them off under the worker's own config.
wcodex() { sudo -n -u "$W" -H env -i PATH="$WPATH" HOME="/home/$W" CODEX_HOME="$WH" LANG=C.UTF-8 "$@"; }
# Every one of the switched-off features must read false under the worker's own account and config, with the
# exact binary and flags the engine uses; a failing or unreadable listing stops the run.
feat="$(wcodex "$CODEX" $DFLAGS features list 2>&1)" || fail "codex features list failed for the worker; refusing to run"
[ "$MODE" = "check" ] && { echo "--- mcp list"; wcodex "$CODEX" $DFLAGS mcp list 2>&1 | head -5 || true; } || true
# Features that can reach outside the job (apps/connectors, plugins, browser, computer use, hooks, sub-agents,
# MCP installs) MUST read false. Housekeeping features (e.g. daemon_updates) are asked off but only reported.
REQUIRED_OFF="apps plugins remote_plugin plugin_sharing computer_use browser_use browser_use_external browser_use_full_cdp_access in_app_browser in_app_local_automation hooks multi_agent skill_mcp_dependency_install"
for f in $DISABLED; do
  case " $REQUIRED_OFF " in *" $f "*) ;; *) echo "$feat" | grep -Eq "^$f[[:space:]].*false[[:space:]]*$" || say "note: housekeeping feature $f still reads on (not security-relevant)"; continue;; esac
  echo "$feat" | grep -Eq "^$f[[:space:]].*false[[:space:]]*$" || fail "Codex feature '$f' is missing or not switched off for the worker: '$(echo "$feat" | grep -E "^$f[[:space:]]" | tr -s ' ' | head -1 || true)'; refusing to run"
done
for f in apps plugins computer_use browser_use; do
  echo "$feat" | grep -Eq "^$f[[:space:]].*false[[:space:]]*$" || fail "Codex feature '$f' is missing from the listing; refusing to run"
done
mcp="$(wcodex "$CODEX" $DFLAGS mcp list 2>&1)" || fail "codex mcp list failed for the worker; refusing to run"
echo "$mcp" | grep -Eq "^No MCP servers configured" || fail "the worker has MCP servers configured; refusing to run"
say "Codex connected apps, plugins, browser, computer use and MCP servers are off for the worker ($(echo "$DISABLED" | wc -w) features checked)"
if [ "$MODE" = "check" ]; then say "CHECK COMPLETE (accounts, pinned codex, switched-off features, no MCP servers); no secrets used"; exit 0; fi
quiesce() { # no worker process may exist before the runner touches the worker's files
  local rc
  for _ in $(seq 120); do sudo pkill -KILL -u "$W" || true; rc=0; sudo pgrep -u "$W" >/dev/null || rc=$?; [ "$rc" = 1 ] && return 0; sleep 0.25; done
  fail "worker processes survived teardown"; }
read_auth() { # bounded, no-follow, regular-file read of the worker's sign-in file, validated; prints it
  sudo env -i PATH="$BASEPATH" python3 -I - "$WH/auth.json" "$(id -u "$W")" "${1:-}" <<'PY'
import json, os, stat, sys
path, uid, want_acct = sys.argv[1], int(sys.argv[2]), sys.argv[3]
parts = path.split("/")
for i in range(2, len(parts)):   # no symlink anywhere on the path
    if os.path.islink("/".join(parts[:i])):
        sys.exit("symlink in path")
fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
st = os.fstat(fd)
if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_size > 65536:
    sys.exit("not the worker's regular sign-in file")
data = os.read(fd, 65537)
j = json.loads(data)
if not isinstance(j, dict) or not isinstance(j.get("tokens"), dict) or j.get("OPENAI_API_KEY"):
    sys.exit("not a ChatGPT-plan sign-in file")
import base64, re
def ident(j):   # account id + the id token's subject, email and ChatGPT account claim, which must agree
    t = j["tokens"]; acct = t.get("account_id")
    if not isinstance(acct, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{6,200}", acct):
        return None
    sub = email = "-"
    tok = t.get("id_token")
    if isinstance(tok, str) and tok.count(".") == 2:
        try:
            seg = tok.split(".")[1]; c = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
        except ValueError:
            return None
        claim = (c.get("https://api.openai.com/auth") or {}).get("chatgpt_account_id") if isinstance(c, dict) else None
        if claim is not None and claim != acct:
            return None
        sub, email = str(c.get("sub", "-")), str(c.get("email", "-"))
    return "%s|%s|%s" % (acct, sub, email)
got = ident(j)
if got is None or (want_acct != "BOOTSTRAP-FIRST-SIGN-IN" and got != want_acct):
    sys.exit("sign-in file is for a different or unknown account")   # never promote someone else's sign-in
sys.stdout.buffer.write(data)
PY
}
ACCT=""   # the approved account: taken from the stored founder sign-in, never from the worker's copy
auth_sha() { quiesce; read_auth "$ACCT" 2>/dev/null | sha256sum | cut -d' ' -f1; }
put_secret() { # name repo  (value on stdin)
  ghx secret set "$1" -R "$2" >/dev/null || fail "could not store secret $1 in $2 (does ENGINE_TOKEN have 'Secrets: read and write' on it?)"; say "secret $1 stored in $2"; }
IDENT_PY='
import base64, json, re, sys
j = json.load(sys.stdin); t = j["tokens"]; acct = t["account_id"]
assert isinstance(acct, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{6,200}", acct)
sub = email = "-"
tok = t.get("id_token")
if isinstance(tok, str) and tok.count(".") == 2:
    seg = tok.split(".")[1]; c = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    claim = (c.get("https://api.openai.com/auth") or {}).get("chatgpt_account_id")
    assert claim is None or claim == acct
    sub, email = str(c.get("sub", "-")), str(c.get("email", "-"))
print("%s|%s|%s" % (acct, sub, email))'
restore_auth() {
  [ -n "$S_AUTH" ] || return 1
  # identity pinned from the STORED founder sign-in: account id + id-token subject + email (never from the worker)
  ACCT="$(printf '%s' "$S_AUTH" | clean python3 -I -c "$IDENT_PY" 2>/dev/null)" \
    || { ACCT="no-identity-in-stored-sign-in"; say "WARNING: stored sign-in has no usable identity; refreshed sign-ins will NOT be written back"; }
  printf '%s' "$S_AUTH" | sudo -u "$W" -H tee "$WH/auth.json" >/dev/null
  sudo chmod 600 "$WH/auth.json"; }
save_auth_if_changed() { # $1 = sha before
  local now data; quiesce; data="$(read_auth "$ACCT")" || { say "WARNING: sign-in file failed validation; not written back"; return 0; }
  now="$(printf '%s' "$data" | sha256sum | cut -d' ' -f1)"
  if [ "$now" != "$1" ]; then printf '%s' "$data" | put_secret CODEX_AUTH_JSON "$ENGINE_REPO"; say "refreshed sign-in written back"; fi; }
smoke() {
  local d out lg le; d="$(sudo -u "$W" -H mktemp -d)"; out="$d/last.txt"; lg="$(mktemp)"; le="$(mktemp)"
  if (wcodex timeout --signal=KILL 180 "$CODEX" $DFLAGS exec --json --skip-git-repo-check --ephemeral --sandbox read-only -C "$d" -o "$out" -- "Reply with exactly: PONG smoke" </dev/null >"$lg" 2>"$le"); then
    local ans; ans="$(wcodex timeout 10 head -c 60 "$out" 2>/dev/null | tr -d '\n' || true)"
    case "$ans" in *"PONG smoke"*) ;; *) say "SMOKE TEST FAILED: answer was '$ans'"; quiesce; sudo rm -rf "$d"; return 1;; esac
    grep -q '"turn.completed"' "$lg" || { say "SMOKE TEST FAILED: no completed turn"; quiesce; sudo rm -rf "$d"; return 1; }
    say "SMOKE TEST: OpenAI answered: $ans"
  else
    say "SMOKE TEST FAILED. Last error lines (no secrets):"; grep -h '"error"' $lg | tail -2 | cut -c1-300 || true; tail -2 $le | cut -c1-300 || true
    quiesce; sudo rm -rf "$d"; return 1
  fi
  quiesce; sudo rm -rf "$d"; }

if [ "$MODE" = "setup" ]; then
  before="none"
  if restore_auth; then say "a Codex sign-in is already stored; keeping it"; before="$(auth_sha)"
  else
    say "No Codex sign-in stored yet. Starting sign-in by code."
    say ">>> Below, the Codex tool prints a web address and a one-time code. Open the address on your phone, sign in to ChatGPT, enter the code. This job waits up to 15 minutes. <<<"
    wcodex timeout "${GEE_LOGIN_TIMEOUT:-900}" "$CODEX" login --device-auth </dev/null || fail "sign-in by code did not complete (not approved in time, or device-code sign-in is switched off for this ChatGPT account)."
    quiesce; data="$(read_auth BOOTSTRAP-FIRST-SIGN-IN)" || fail "sign-in finished but the credential file is missing, or is an API-key (billed) sign-in; nothing saved."
    printf '%s' "$data" | grep -q '"refresh_token"' || say "WARNING: the sign-in file has no refresh token; it may stop working after some days"
    ACCT="$(printf '%s' "$data" | clean python3 -I -c "$IDENT_PY" 2>/dev/null)" \
      || fail "the new sign-in has no valid identity; nothing saved"
    printf '%s' "$data" | put_secret CODEX_AUTH_JSON "$ENGINE_REPO"; before="$(auth_sha)"
  fi
  if [ -z "$S_SEAL" ]; then clean openssl rand -hex 32 | put_secret SEAL_MASTER_KEY "$ENGINE_REPO"; else say "sealing master key already stored; keeping it"; fi
  gitauth ls-remote --exit-code "https://github.com/$QUEUE_REPO" "refs/heads/$QUEUE_BRANCH" >/dev/null 2>&1 && say "queue branch reachable" || say "WARNING: cannot read $QUEUE_REPO@$QUEUE_BRANCH with ENGINE_TOKEN (needs 'Contents: read and write' on $QUEUE_REPO)"
  smoke || { save_auth_if_changed "$before"; fail "setup stored the secrets but the OpenAI smoke test failed"; }
  save_auth_if_changed "$before"
  sudo rm -f "$WH/auth.json"
  pr="$(printf '%s' "${GEE_CHANNEL_PR:-}" | tr -cd '0-9')"
  if [ -n "$pr" ]; then ghx api "repos/$QUEUE_REPO/issues/$pr/comments" -f body="genesis-engine setup complete: sign-in stored, sealing key stored, OpenAI smoke test passed (engine run ${GITHUB_RUN_ID:-0})." --silent && say "told the queue channel that setup is complete" || say "WARNING: could not comment on the queue pull request (needs 'Issues: read and write' on $QUEUE_REPO)"; fi
  say "SETUP COMPLETE. Nothing else is needed from the founder."
  exit 0
fi

# ---- run mode ----
restore_auth || fail "no Codex sign-in stored; run this workflow once with mode=setup"
before="$(auth_sha)"
[ -n "$S_SEAL" ] || say "note: no sealing key; seal and release jobs will be reported as blocked"
work="$(mktemp -d)"; chmod 700 "$work"
# token reaches git through that one command's environment, never through a command line (world-readable)
gitauth clone -q --branch "$QUEUE_BRANCH" "https://github.com/$QUEUE_REPO" "$work/q" || fail "cannot clone the queue"
printf '[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic %s\n' "$B64AUTH" >> "$work/q/.git/config"
git -C "$work/q" config user.name "genesis-engine[bot]"; git -C "$work/q" config user.email "genesis-engine@users.noreply.github.com"
export GEE_WORKER_USER="$W" GEE_CALIB_USER="$C" GEE_WORKER_CODEX_HOME="$WH" GEE_WORKER_PATH="$WPATH" GEE_CODEX_BIN="$CODEX"
export GEE_FREEZE_AUTHORS="${GEE_FREEZE_AUTHORS:-}"   # set in the founder's workflow; empty = releases refused
export GEE_RELEASE_TARGETS="${GEE_RELEASE_TARGETS:-}" # founder-pinned ORDER=owner/repo#pr list; empty = releases refused
export GEE_REVIEW_REPOS="${GEE_REVIEW_REPOS:-}"
export GEE_SEALS="${GEE_SEALS:-off}"                 # founder switch: seal creation only when the workflow says on
export GEE_SHARED_WORKER="${GEE_SHARED_WORKER:-}"   # empty = one Codex job at a time (no shared worker account)
[ -n "${GEE_CODEX_MODEL:-}" ] && export GEE_CODEX_MODEL   # optional pinned model name, recorded in receipts
export GEE_CUSTODY="founder-only repository secret in $ENGINE_REPO; Claude has no access to that repository"
rc=0
SEAL_MASTER_KEY="$S_SEAL" REVIEW_TOKEN="$S_REVIEW" python3 -I "$HERE/gee.py" run --queue "$work/q/$QUEUE_DIR" --executor codex --max-parallel "${GEE_PARALLEL:-2}" --drain \
  --branch "$QUEUE_BRANCH" --worker-id "gha-${GITHUB_RUN_ID:-0}-${GITHUB_RUN_ATTEMPT:-0}" --run-id "${GITHUB_RUN_ID:-0}" || rc=$?
save_auth_if_changed "$before" || true
sudo rm -f "$WH/auth.json"
# Receipt comment on the queue pull request (this is what wakes the Claude thread). Built from git, not memory.
clean git -C "$work/q" fetch -q origin "$QUEUE_BRANCH" && clean git -C "$work/q" reset -q --hard "origin/$QUEUE_BRANCH" || true
RUN="${GITHUB_RUN_ID:-0}" RC="$rc" clean env RUN="${GITHUB_RUN_ID:-0}" RC="$rc" python3 -I - "$work/q/$QUEUE_DIR" > "$work/comment.md" <<'PY' || true
import glob, json, os, re, sys
run, n = os.environ["RUN"], 0
# Queue files are written by agents too: only validated, engine-shaped values reach the comment.
ok = lambda v, rx: str(v) if v is not None and re.fullmatch(rx, str(v)) else "?"
ID, TYP, ST = r"Q\d{8}T\d{6}Z-[0-9a-f]{4}|Q\d{4}", r"[a-z_]{1,40}", r"[a-z_:]{1,40}"
NUM, CODE, WK = r"\d{1,9}(\.\d{1,3})?", r"[A-Z0-9_]{1,60}", r"codex|stub|none|custom"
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
    if not isinstance(u, dict):
        u = {}
    print("- `%s` %s: **%s** (attempt %s, worker %s, %s s, tokens in/out %s/%s)%s" % (
        ok(j.get("id"), ID), ok(j.get("type"), TYP), ok(j.get("status"), ST), ok(j.get("attempt"), NUM),
        ok(j.get("executor"), WK), ok(j.get("run_s"), NUM), ok(u.get("input_tokens"), NUM), ok(u.get("output_tokens"), NUM),
        " code `%s`" % ok(code, CODE) if code else ""))
if not n:
    print("- no job finished in this run")
print("\nengine run %s, exit code %s" % (run, os.environ["RC"]))
PY
pr="$(printf '%s' "${GEE_CHANNEL_PR:-}" | tr -cd '0-9')"   # set in the founder's workflow, never read from the queue
if [ -n "$pr" ] && [ -s "$work/comment.md" ]; then ghx api "repos/$QUEUE_REPO/issues/$pr/comments" -F body=@"$work/comment.md" --silent && say "receipt comment posted on pull request $pr" || say "WARNING: could not post the receipt comment"; fi
rm -rf "$work"
say "engine exit code $rc"
exit "$rc"
