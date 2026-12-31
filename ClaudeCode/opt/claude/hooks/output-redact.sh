#!/usr/bin/env bash
# PostToolUse hook that replaces secrets in tool output before the output reaches Claude.
#
# Registered for Bash, Read, WebFetch and every MCP tool (matcher mcp__.*). Every string
# under tool_response is scanned for the patterns in lib/redact.sh. On a match the hook
# returns the same response with each match replaced by [REDACTED], as updatedToolOutput.
#
# The Claude Code hooks reference (https://code.claude.com/docs/en/hooks.md, PostToolUse
# decision control) says updatedToolOutput "Replaces the tool's output with the provided
# value before it is sent to Claude. The value must match the tool's output shape." It
# says of decision "block" that it "adds the `reason` next to the tool result. Claude
# still sees the original output". So the reason names the patterns and carries no tool
# output.
#
# Patterns are shared with prompt-submit.sh. To add one, edit lib/redact.sh.
#
# Audit: one JSON Lines record per call in ~/.claude/debug/output-redact.jsonl, holding
# the names of the patterns matched and the output's byte length, and no output.

set -u

HOOK_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/audit-log.sh
source "$HOOK_DIR/lib/audit-log.sh"
# shellcheck source=lib/redact.sh
source "$HOOK_DIR/lib/redact.sh"
audit_init "output-redact"

payload="$(cat)"

# The strings are joined into one text, so the patterns run once. A line holding only
# the unit separator character stands between two strings. The patterns match within a
# line, so no match can cross from one string into the next.
SEP=$'\x1e'

# Line 1 is the byte length of the strings. The rest is the joined text, which ends
# with "end" so that trailing newlines of the last string survive $(...).
scan="$(printf '%s' "$payload" | jq -r --arg sep "$SEP" '
  [.tool_response | .. | strings] as $s
  | ($s | join("\n") | utf8bytelength) as $len
  | "\($len)\n" + (if $len == 0 then "" else ($s + ["end"] | join("\n" + $sep + "\n")) end)
' 2>/dev/null)"
output_len="${scan%%$'\n'*}"
joined="${scan#*$'\n'}"

if [[ -z "$scan" || "$output_len" == 0 ]]; then
  audit_emit "$payload" observe matched:json '[]' output_len:json "${output_len:-0}"
  exit 0
fi

# redact_text prints the matched pattern names on line 1 and the redacted text after it.
result="$(redact_text "$joined")"
matched_names="${result%%$'\n'*}"
redacted="${result#*$'\n'}"
# shellcheck disable=SC2086  # word-splitting matched_names into separate args is intended
matched_json="$(redact_matched_json $matched_names)"

if [[ -z "$matched_names" ]]; then
  audit_emit "$payload" observe matched:json "$matched_json" output_len:json "$output_len"
  exit 0
fi

audit_emit "$payload" redact matched:json "$matched_json" output_len:json "$output_len"

reason="output-redact.sh replaced secret-shaped values in this tool output with [REDACTED]. Patterns matched: $matched_names."

# Each redacted string goes back to the path it came from, so the reply has the shape of
# the original. If the pieces do not line up with the paths, every string of 8 or more
# characters is replaced instead. Fixed values such as "text" are shorter and keep their
# value.
out="$(printf '%s' "$payload" | jq -c --arg sep "$SEP" --arg reason "$reason" \
  --rawfile red <(printf '%s' "$redacted") '
  .tool_response as $r
  | [$r | paths(strings)] as $paths
  | ($red | split("\n" + $sep + "\n")) as $parts
  | (if ($parts | length) == ($paths | length) + 1 and $parts[-1] == "end"
     then reduce range(0; $paths | length) as $i ($r; setpath($paths[$i]; $parts[$i]))
     else $r | (.. | strings | select(length >= 8)) |= "[REDACTED]"
     end) as $out
  | {
      decision: "block",
      reason: $reason,
      hookSpecificOutput: {
        hookEventName: "PostToolUse",
        updatedToolOutput: $out
      }
    }' 2>/dev/null)"

if [[ -n "$out" ]]; then
  printf '%s\n' "$out"
  exit 0
fi

# jq could not build the reply. The session receives the original output, and the reason
# says so.
jq -cn --arg names "$matched_names" '{
  decision: "block",
  reason: ("output-redact.sh matched secret patterns in this tool output and could not replace them, so the output above is unredacted. Do not repeat it. Patterns matched: " + $names + ".")
}'
