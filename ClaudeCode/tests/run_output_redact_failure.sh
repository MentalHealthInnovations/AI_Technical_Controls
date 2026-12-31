#!/usr/bin/env bash
# Failure tests for output-redact.sh.
#
# The hook must reply with a notice in place of the scanned text when it cannot redact.
# A case file cannot make redaction fail, so this script copies the hook into a temporary
# directory beside a stub lib/redact.sh, or puts a stub jq first on PATH, and checks the
# reply and the audit record. The stubs are in stubs/output-redact/. HOME points at the
# temporary directory, so the audit records stay out of ~/.claude/debug. Every value here
# is made up.
#
# Exit non-zero if any case fails.
set -u

here="$(cd "$(dirname "$0")" && pwd)"
hooks_src="$(cd "$here/../opt/claude/hooks" && pwd)"
stubs="$here/stubs/output-redact"
# The stub jq hands calls on to the real one, which it finds through REAL_JQ. The stub is
# on the hook's PATH only, so this script's own jq calls reach the real one.
REAL_JQ="$(command -v jq)"
export REAL_JQ

tmp_root="${TMPDIR:-/tmp}"
mkdir -p "$tmp_root"
work="$(mktemp -d "$tmp_root/output-redact-failure-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT

hook="$work/hooks/output-redact.sh"
audit_log="$work/home/.claude/debug/output-redact.jsonl"
mkdir -p "$work/hooks/lib" "$work/home/.claude/debug" "$work/bin"
cp "$hooks_src/output-redact.sh" "$hook"
cp "$hooks_src/lib/audit-log.sh" "$hooks_src/lib/output-redact.jq" "$work/hooks/lib/"
chmod +x "$hook"

notice="[output withheld by output-redact.sh]"
pat="ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"
text="MARKER-TEXT line one\nline two $pat\nline three"

# One payload for each form the withhold reply takes, and the updatedToolOutput it must get.
payload_bash="{\"tool_name\":\"Bash\",\"tool_input\":{},\"tool_response\":{\"stdout\":\"$text\",\"stderr\":\"\",\"interrupted\":false,\"isImage\":false}}"
payload_string="{\"tool_name\":\"Bash\",\"tool_input\":{},\"tool_response\":\"$text\"}"
payload_mcp="{\"tool_name\":\"mcp__github__get_file_contents\",\"tool_input\":{},\"tool_response\":[{\"type\":\"text\",\"text\":\"$text\"}]}"
want_bash="{\"stdout\":\"$notice\",\"stderr\":\"\",\"interrupted\":false,\"isImage\":false}"
want_string="\"$notice\""
want_mcp="[{\"type\":\"text\",\"text\":\"$notice\"}]"

fail=0
total=0

# use_redact FILE puts FILE in place as the hook's lib/redact.sh.
use_redact() {
  cp "$1" "$work/hooks/lib/redact.sh"
}

# use_jq FILE puts the stub FILE first on the hook's PATH as jq. With no FILE the hook
# runs the real jq.
use_jq() {
  rm -f "$work/bin/jq"
  if [[ $# -eq 1 ]]; then
    cp "$1" "$work/bin/jq"
    chmod +x "$work/bin/jq"
  fi
}

# run_case NAME PAYLOAD WANT AUDIT runs the hook and checks its reply. WANT is the
# updatedToolOutput the reply must hold, as JSON. AUDIT is the decision the audit record
# must hold, or empty where the hook cannot write one.
run_case() {
  local name="$1" payload="$2" want="$3" audit="$4" out actual="ok"
  : > "$audit_log"
  out="$(printf '%s' "$payload" | HOME="$work/home" PATH="$work/bin:$PATH" "$hook" 2>/dev/null || true)"

  if ! printf '%s' "$out" | jq -e --argjson want "$want" \
    '.decision == "block" and (.reason | type) == "string" and .hookSpecificOutput.updatedToolOutput == $want' \
    >/dev/null 2>&1; then
    actual="reply is not the withhold reply"
  elif [[ "$out" == *MARKER-TEXT* || "$out" == *"$pat"* ]]; then
    actual="reply holds scanned text"
  elif [[ -n "$audit" ]] && ! tail -n 1 "$audit_log" \
    | jq -e --arg decision "$audit" '.decision == $decision' >/dev/null 2>&1; then
    actual="audit record is not $audit"
  fi

  total=$((total+1))
  if [[ "$actual" == "ok" ]]; then
    printf 'PASS  %s\n' "$name"
  else
    printf 'FAIL  %-55s %s\n' "$name" "$actual"
    printf '%s\n' "$out" | sed 's/^/      | /'
    fail=$((fail+1))
  fi
}

# run_forms NAME runs each payload against the stubs in place.
run_forms() {
  run_case "$1, bash response" "$payload_bash" "$want_bash" withheld
  run_case "$1, string response" "$payload_string" "$want_string" withheld
  run_case "$1, mcp block list" "$payload_mcp" "$want_mcp" withheld
}

# The real jq, with a redact_text that fails in each way the hook checks for.
use_jq
use_redact "$stubs/redact-no-output.sh"
run_forms "redact_text returns no output"
use_redact "$stubs/redact-line-short.sh"
run_forms "redact_text returns one line too few"
use_redact "$stubs/redact-line-long.sh"
run_forms "redact_text returns one line too many"

# The real redact_text, with a jq that fails where the hook rebuilds the response.
use_redact "$hooks_src/lib/redact.sh"
use_jq "$stubs/jq-fails-at-rebuild.sh"
run_forms "jq fails at the rebuild"

# A payload jq cannot read, and a jq that fails on every call, get the fixed reply.
use_jq
run_case "stdin is not JSON" "MARKER-TEXT not json" "$want_string" withheld
use_jq "$stubs/jq-fails.sh"
run_case "jq fails on every call" "$payload_bash" "$want_string" ""

echo
echo "Total: $total, Failed: $fail"
exit "$fail"
