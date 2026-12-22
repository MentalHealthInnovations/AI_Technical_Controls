# Hook regression tests

Self-contained shell-based tests for the PreToolUse and PostToolUse hooks. Each test feeds a JSON payload to the hook on stdin (the same shape the Claude Code harness produces) and asserts the hook's decision.

These tests run outside the Claude Code sandbox — invoke them directly from a normal shell. They are intentionally not wired into the bash-policy allowlist, because executing arbitrary `.sh` scripts is exactly the kind of thing the allowlist exists to block; the tradeoff is that developers run these locally during hook changes, not from within an agent session.

## Run all tests

```bash
ClaudeCode/tests/run_all.sh
```

Exits non-zero if any case fails.

## Run a single hook's tests

```bash
ClaudeCode/tests/run_hook_cases.sh \
  ClaudeCode/opt/claude/hooks/pii-path-policy-check.sh \
  ClaudeCode/tests/cases/pii-path-policy.jsonl
```

## Case file format

One JSON object per line (JSONL). Required fields:

| Field | Meaning |
|---|---|
| `name` | Short label printed in the test output |
| `input` | The full `tool_input` object passed to the hook (e.g. `{"file_path": "/repo/users.csv"}`) |
| `expect` | Expected `permissionDecision` — `deny`, `allow`, or `unset` (hook exited without emitting a decision). A PostToolUse hook answers with a top-level `decision` instead, so its cases expect `block` or `unset` |

Optional: `tool_name`, for hooks that branch on it. The MCP cases need it, because `mcp-policy-check.sh` parses the server and tool out of the `mcp__<server>__<tool>` name. Also optional: `response`, passed through as `tool_response` for a PostToolUse hook, in whatever shape the tool produces. Blank lines and lines starting with `#` are skipped, so a case file can group and explain its cases.

## MCP policy tests

`cases/mcp-policy.jsonl` covers [mcp-policy-check.sh](../opt/claude/hooks/mcp-policy-check.sh): the per-server tool allowlist, the Jira project scope, the Confluence space scope, and the GitHub repository scope, review-event check and PII path check. It runs without a connected MCP server, so CI verifies the deny logic that `/test-guardrails` can otherwise only check live. Cases that expect `allow` assert an explicit allow, which the hook emits for every permitted tool.

## Confluence space check tests

`cases/confluence-space-check.jsonl` drives [confluence-space-check.sh](../opt/claude/hooks/confluence-space-check.sh) with PostToolUse payloads, carried in the `response` field. It expects `block` when the hook replaces the result of a page read and `unset` when it leaves the result alone. The cases named "live shape" carry the field names of a real page response, with synthetic values. The outer wrapper around that JSON, as a PostToolUse hook receives it, has not been seen, so the cases cover a string, a list of text items and an object. The other response shapes are made up, to pin the hook's rules. The runner checks the hook's `decision` field only, not the replacement it sends.

Both Confluence hooks share a record of the content a session has read, which the policy hook consults before it allows an edit or a comment. A case can carry a `session_id`, a `seen` list of lines to seed that record with, and an `expect_seen` value that the record must hold for the session afterwards. Such a case runs with `HOME` set to a directory of its own, so it starts from the lines it seeds and leaves the real record alone. Cases without those fields run against the real `HOME`, as before.

A listed Confluence space is read only unless `CONFLUENCE_SPACE_GRANTS` gives it a grant, and a hook never reads that list from the environment. A case can carry a `grants` value to stand in for it. Such a case runs against a copy of the hook's directory, with the value assigned at the end of the copied `lib/confluence-spaces.sh`.

## Bash policy tests

`cases/bash-policy.jsonl` covers tofu, terragrunt's `hcl format`, trivy and uv in [bash-policy-check.sh](../opt/claude/hooks/bash-policy-check.sh), with the chained, wrapped and flag-carrying forms the hook denies. `/test-guardrails` checks the rest of the hook's policy live.

## Output redaction tests

`cases/output-redact.jsonl` drives [output-redact.sh](../opt/claude/hooks/output-redact.sh) with full PostToolUse payloads, carried in the `response` field, and expects `block` when the hook rewrites the output. It covers which tools the hook scans and which response shapes it can read, including the MCP shapes. The patterns themselves are covered by `cases/redact.jsonl`, which `run_redact_cases.sh` runs against the library directly.

## Staged-scan tests

`run_staged_scan_cases.sh` tests the pre-commit / CI scanner ([pii-staged-scan.sh](../scripts/pii-staged-scan.sh)). The scanner needs a real git index, not a JSONL payload, so this runner creates a throwaway repo under `$TMPDIR`, stages fixtures inside it, runs the scanner, and asserts the exit code. The host repo's index is never touched.

`run_all.sh` invokes this runner automatically after the JSONL hook suites.

## Wild-corpus / false-positive guard

`run_wild_corpus_cases.sh` runs every file under [cases/fixtures/pii-content-wild/](cases/fixtures/pii-content-wild/) through `pii-content-sniff.sh` and asserts that none of them trip a deny. Beyond pass/fail, it prints per-pattern hit counts so a future PR that lowers a threshold visibly shifts the counts.

See the directory's [MANIFEST.md](cases/fixtures/pii-content-wild/MANIFEST.md) for provenance, known sub-threshold scores, and how to add a new fixture.

## Regression guards for review-fixed gaps

Some cases lock in fixes for detection holes found in review; each guards
against the hole reopening:

- **NUL-byte bypass** (`pii-content-sniff.jsonl`, `nul_prefixed_pii.txt`) — the
  binary skip is gated on a binary file *extension*, not NUL presence alone, so
  a text file with a stray NUL is still scanned. Content-sniff only: the staged
  scanner reads via `git show`, which strips NULs, so the bypass never applied
  there.
- **Adjacency undercount** (`pii-content-sniff.jsonl` + `run_staged_scan_cases.sh`,
  18 space-separated postcodes) — both consumers count with a
  `match()`/`RSTART`/`RLENGTH` loop instead of `gsub()`, so adjacent matches
  are counted individually (18 postcodes count as 18, not 9).
- **Spaced-IBAN miss** (`pii-content-sniff.jsonl` + `run_staged_scan_cases.sh`,
  12 spaced IBANs) — the IBAN regex allows optional whitespace between
  characters, so the ISO 13616 human-readable form (`GB29 NWBK 6016 ...`)
  matches.

The Write-path gap (an innocuously-named PII file created via `Write`/`Edit` was
never content-scanned at runtime) is addressed in `managed-settings.json` by
registering `pii-content-sniff.sh` for `Edit|Write|MultiEdit` as well as `Read`;
the hook scans the inline `content`/`new_string` payload when there is no file on
disk yet.

## Integration tests

End-to-end tests against the live agent live in `.claude/skills/test-guardrails/SKILL.md`. The harness in this directory is for fast iteration on hook logic; the skill is the authoritative integration test.
