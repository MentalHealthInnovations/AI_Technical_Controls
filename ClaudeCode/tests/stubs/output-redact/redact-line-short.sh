# shellcheck shell=bash
# Stub lib/redact.sh for run_output_redact_failure.sh. redact_text names a pattern and
# returns the text without its last line.
redact_text() {
  printf 'STUB\n'
  printf '%s' "$1" | sed '$d'
}
redact_matched_json() { printf '[]'; }
