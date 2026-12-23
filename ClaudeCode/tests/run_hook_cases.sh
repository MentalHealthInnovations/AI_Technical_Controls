#!/usr/bin/env bash
# Runs a JSONL case file against a hook script and reports pass/fail.
#
# Usage:
#   run_hook_cases.sh <hook-path> <cases.jsonl>
#
# Case file format: one JSON object per line with fields:
#   name      — short label
#   input     — object passed as tool_input to the hook
#   expect    — "deny", "allow", or "unset" for a PreToolUse hook; "block" or
#               "unset" for a PostToolUse hook, which answers with a top-level
#               decision field
#   response  — optional; passed as tool_response in whatever shape the tool
#               produces (object, array or string), for PostToolUse hooks
#   session_id — optional; passed as the payload's session_id
#   seen      — optional; a list of objects, each written as one line of the
#               record of Confluence content a session has read, before the hook
#               runs (see lib/confluence-spaces.sh)
#   expect_seen — optional; "id type space" that the last line of that record must
#               hold for the case's session after the hook has run, or "none" for a
#               record with no line for the session
#   grants    — optional; a value for CONFLUENCE_SPACE_GRANTS in place of the real one
#               (see lib/confluence-spaces.sh), so that a listed space with no grant
#               can be tested. The case runs against a copy of the hook's directory
#   tool_name — optional; the hook's tool_name field (e.g. "Write", "Edit",
#               "MultiEdit"). Omit for Read-shaped cases that only carry a
#               file_path — that's how the payload has always been built, and
#               most cases still don't need it. Hooks that branch on
#               tool_name (e.g. pii-content-sniff.sh, which scans on-disk
#               content for Read but the inline write payload for
#               Write/Edit/MultiEdit) need this set to exercise those branches
#               at all — without it, the payload has no tool_name and every
#               case silently falls through to the Read branch.
#
# A case is "unset" when the hook exits 0 without emitting a hookSpecificOutput
# decision (e.g. our PII path hook lets the harness's default permission flow
# handle non-matching paths).
set -u

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <hook-path> <cases.jsonl>" >&2
  exit 2
fi

hook="$1"
cases="$2"

if [[ ! -x "$hook" ]]; then
  echo "Hook not executable: $hook" >&2
  exit 2
fi
if [[ ! -f "$cases" ]]; then
  echo "Cases file not found: $cases" >&2
  exit 2
fi

fail=0
total=0
while IFS= read -r line; do
  [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
  name=$(printf '%s' "$line" | jq -r '.name')
  expect=$(printf '%s' "$line" | jq -r '.expect')
  input=$(printf '%s' "$line" | jq -c '.input')
  tool_name=$(printf '%s' "$line" | jq -r '.tool_name // empty')
  response=$(printf '%s' "$line" | jq -c 'if has("response") then .response else empty end')

  if [[ -n "$tool_name" ]]; then
    payload=$(jq -n --argjson i "$input" --arg tn "$tool_name" '{tool_name: $tn, tool_input: $i}')
  else
    payload=$(jq -n --argjson i "$input" '{tool_input: $i}')
  fi
  if [[ -n "$response" ]]; then
    payload=$(printf '%s' "$payload" | jq -c --argjson r "$response" '. + {tool_response: $r}')
  fi
  session_id=$(printf '%s' "$line" | jq -r '.session_id // empty')
  if [[ -n "$session_id" ]]; then
    payload=$(printf '%s' "$payload" | jq -c --arg s "$session_id" '. + {session_id: $s}')
  fi

  # A case that names a session, or seeds or checks the record of content read, runs
  # with HOME set to a directory of its own. The record lives under HOME, so the case
  # starts from the lines it seeds and nothing else, and leaves the real one alone.
  seen=$(printf '%s' "$line" | jq -c 'if has("seen") then .seen[] else empty end')
  expect_seen=$(printf '%s' "$line" | jq -r '.expect_seen // empty')
  case_home=""
  if [[ -n "$session_id" || -n "$seen" || -n "$expect_seen" ]]; then
    case_home=$(mktemp -d)
    mkdir -p "$case_home/.claude/debug"
    if [[ -n "$seen" ]]; then
      printf '%s\n' "$seen" > "$case_home/.claude/debug/confluence-seen.jsonl"
    fi
  fi

  hook_home="${case_home:-$HOME}"

  # A case that sets grants runs against a copy of the hook's directory, with the
  # case's value assigned at the end of the copied list file. The deployed list is
  # never read from the environment, so this is the one way to vary it.
  case_hook="$hook"
  case_hooks=""
  if [[ "$(printf '%s' "$line" | jq -r 'has("grants")')" == true ]]; then
    grants=$(printf '%s' "$line" | jq -r '.grants')
    case_hooks=$(mktemp -d)
    cp -R "$(dirname "$hook")/." "$case_hooks"
    printf 'CONFLUENCE_SPACE_GRANTS=%q\n' "$grants" >> "$case_hooks/lib/confluence-spaces.sh"
    case_hook="$case_hooks/$(basename "$hook")"
  fi

  out=$(printf '%s' "$payload" | HOME="$hook_home" "$case_hook" 2>/dev/null || true)

  if [[ -z "$out" ]]; then
    actual="unset"
  else
    actual=$(printf '%s' "$out" | jq -r '.hookSpecificOutput.permissionDecision // .decision // "unset"' 2>/dev/null || echo "error")
  fi

  # The record check folds into the one result, so a wrong record fails the case.
  if [[ -n "$expect_seen" ]]; then
    actual_seen=$(jq -rR --arg s "$session_id" '
      fromjson? | select(.session_id == $s) | "\(.content_id) \(.type) \(.space_id)"' \
      "$case_home/.claude/debug/confluence-seen.jsonl" 2>/dev/null | tail -n 1)
    [[ -n "$actual_seen" ]] || actual_seen="none"
    if [[ "$actual_seen" != "$expect_seen" ]]; then
      actual="$actual, seen=$actual_seen"
    fi
  fi

  total=$((total+1))
  if [[ "$actual" == "$expect" ]]; then
    printf 'PASS  %-45s %s\n' "$name" "$actual"
  else
    printf 'FAIL  %-45s expected=%s actual=%s\n' "$name" "$expect" "$actual"
    # Re-run with stderr visible so environment failures (missing tools, cwd
    # mismatches, awk dialect quirks) are diagnosable from the log.
    printf '%s' "$payload" | HOME="$hook_home" "$case_hook" 2>&1 | sed 's/^/      | /' || true
    fp="$(printf '%s' "$input" | jq -r '.file_path // empty')"
    if [[ -n "$fp" && ! -e "$fp" && "$fp" != /* ]]; then
      printf '      diag: %s does not exist relative to cwd %s\n' "$fp" "$PWD"
    fi
    fail=$((fail+1))
  fi
  if [[ -n "$case_home" ]]; then
    rm -r "$case_home"
  fi
  if [[ -n "$case_hooks" ]]; then
    rm -r "$case_hooks"
  fi
done < "$cases"

echo
echo "Total: $total, Failed: $fail"
exit "$fail"
