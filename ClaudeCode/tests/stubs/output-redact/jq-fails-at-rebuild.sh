#!/bin/sh
# Stub jq for run_output_redact_failure.sh. It fails on the call that carries --rawfile,
# which is the call where output-redact.sh rebuilds the response, and hands every other
# call to the real jq named in REAL_JQ.
for arg in "$@"; do
  [ "$arg" = "--rawfile" ] && exit 5
done
exec "$REAL_JQ" "$@"
