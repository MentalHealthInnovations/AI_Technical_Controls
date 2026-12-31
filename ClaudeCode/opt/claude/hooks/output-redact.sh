#!/usr/bin/env bash
# PostToolUse hook that replaces secrets in tool output before the output reaches Claude.
#
# Registered for Bash, Read, WebFetch and every MCP tool (matcher mcp__.*). The hook scans
# the strings that hold a response's text for the patterns in lib/redact.sh. On a match it
# returns the response with each match replaced by [REDACTED], as updatedToolOutput, and
# every other field as it arrived. When it cannot redact, it returns a notice in place of
# the text. lib/output-redact.jq says which strings are scanned, and the README's entry for
# this hook gives the limits.
#
# Patterns are shared with prompt-submit.sh. To add one, edit lib/redact.sh.
#
# Audit: one JSON Lines record per call in ~/.claude/debug/output-redact.jsonl, holding
# the decision (observe, redact or withheld), the names of the patterns matched and the
# length of the text scanned, and no output.

set -u

HOOK_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/audit-log.sh
source "$HOOK_DIR/lib/audit-log.sh"
# shellcheck source=lib/redact.sh
source "$HOOK_DIR/lib/redact.sh"
audit_init "output-redact"

NOTICE="[output withheld by output-redact.sh]"
WITHHELD_REASON="output-redact.sh could not redact this tool output, so its text is withheld."
# The reply for a payload that jq cannot read. It names no tool, so the notice is a string.
FIXED_REPLY="{\"decision\":\"block\",\"reason\":\"$WITHHELD_REASON\",\"hookSpecificOutput\":{\"hookEventName\":\"PostToolUse\",\"updatedToolOutput\":\"$NOTICE\"}}"

payload="$(cat)"
output_len=0

# withhold CAUSE replies with the notice in place of the scanned text and ends the hook.
withhold() {
  local reply
  audit_emit "$payload" withheld reason "$1" output_len:json "$output_len"
  if reply="$(printf '%s' "$payload" | jq -c -L "$HOOK_DIR/lib" \
    --arg notice "$NOTICE" --arg reason "$WITHHELD_REASON" \
    'include "output-redact"; reply($reason; withheld($notice))' 2>/dev/null)" \
    && [[ -n "$reply" ]]; then
    printf '%s\n' "$reply"
  else
    printf '%s\n' "$FIXED_REPLY"
  fi
  exit 0
}

# The scanned strings are joined with newlines into one text, so the patterns run once.
# $(...) removes the text's trailing newlines.
if ! text="$(printf '%s' "$payload" | jq -r -L "$HOOK_DIR/lib" \
  'include "output-redact";
   .tool_response as $response | [scanned[] as $path | $response | getpath($path)] | join("\n")' \
  2>/dev/null)"; then
  withhold payload_unreadable
fi
output_len="${#text}"

if [[ -z "$text" ]]; then
  audit_emit "$payload" observe matched:json '[]' output_len:json "$output_len"
  exit 0
fi

# redact_text prints the matched pattern names on line 1 and the redacted text after it.
result="$(redact_text "$text")"
if [[ "$result" != *$'\n'* ]]; then
  withhold redaction_returned_no_text
fi
matched_names="${result%%$'\n'*}"
redacted="${result#*$'\n'}"

# A pattern can change the text without its name being reported, so the text decides.
if [[ "$redacted" == "$text" ]]; then
  audit_emit "$payload" observe matched:json '[]' output_len:json "$output_len"
  exit 0
fi

reason="output-redact.sh replaced secret-shaped values in this tool output with [REDACTED]. Patterns matched: ${matched_names:-not named}. The source is unchanged, so do not write [REDACTED] back to it."

if ! reply="$(printf '%s' "$payload" | jq -c -L "$HOOK_DIR/lib" --arg reason "$reason" \
  --rawfile redacted <(printf '%s' "$redacted") \
  'include "output-redact"; reply($reason; rebuilt($redacted))' 2>/dev/null)" \
  || [[ -z "$reply" ]]; then
  withhold rebuild_failed
fi

# shellcheck disable=SC2086  # word-splitting matched_names into separate args is intended
audit_emit "$payload" redact matched:json "$(redact_matched_json $matched_names)" output_len:json "$output_len"
printf '%s\n' "$reply"
