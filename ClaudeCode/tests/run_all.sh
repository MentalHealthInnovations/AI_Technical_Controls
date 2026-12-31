#!/usr/bin/env bash
# Run every hook's case file. Exits non-zero if any case fails.
set -u

here="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$here/../.." && pwd)"
runner="$here/run_hook_cases.sh"

# Hooks resolve relative file_path values against $PWD. Case fixtures live
# under $repo_root/ClaudeCode/tests/cases/fixtures/..., so the suite must run
# with $repo_root as cwd regardless of where the runner was invoked from
# (CI workflow without working-directory, local cd into tests/, etc.).
cd "$repo_root" || exit 1

declare -a suites=(
  "pii-path-policy-check.sh|pii-path-policy.jsonl"
  "pii-content-sniff.sh|pii-content-sniff.jsonl"
  "mcp-policy-check.sh|mcp-policy.jsonl"
  "output-redact.sh|output-redact.jsonl"
  "bash-policy-check.sh|bash-policy.jsonl"
)

overall_fail=0
for suite in "${suites[@]}"; do
  hook_name="${suite%%|*}"
  cases_name="${suite##*|}"
  hook_path="$repo_root/ClaudeCode/opt/claude/hooks/$hook_name"
  cases_path="$here/cases/$cases_name"

  echo "=== $hook_name ==="
  if ! "$runner" "$hook_path" "$cases_path"; then
    overall_fail=1
  fi
  echo
done

# Staged-scan tests use their own runner because the scanner needs a real
# git index, not a JSONL payload feed.
echo "=== pii-staged-scan.sh ==="
if ! "$here/run_staged_scan_cases.sh"; then
  overall_fail=1
fi
echo

# Wild-corpus: real-world-shaped files that must not trip any detector.
# Catches threshold drift — see fixtures/pii-content-wild/MANIFEST.md.
echo "=== pii-content-sniff.sh (wild corpus) ==="
if ! "$here/run_wild_corpus_cases.sh"; then
  overall_fail=1
fi
echo

# Redaction library. Pattern and guard cases run directly against redact_text()
# in lib/redact.sh rather than through a hook payload.
echo "=== lib/redact.sh ==="
if ! "$here/run_redact_cases.sh"; then
  overall_fail=1
fi
echo

# Failure tests for output-redact.sh. They run the hook against a stub library and a
# stub jq, which a JSONL case cannot set up.
echo "=== output-redact.sh (failures) ==="
if ! "$here/run_output_redact_failure.sh"; then
  overall_fail=1
fi
echo

exit "$overall_fail"
