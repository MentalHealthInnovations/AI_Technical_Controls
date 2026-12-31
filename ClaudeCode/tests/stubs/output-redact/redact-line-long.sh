# shellcheck shell=bash
# Stub lib/redact.sh for run_output_redact_failure.sh. redact_text names a pattern and
# returns the text with a line added.
redact_text() { printf 'STUB\n%s\nextra line' "$1"; }
redact_matched_json() { printf '[]'; }
