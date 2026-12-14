#!/usr/bin/env bash
# PreToolUse hook for Bash commands. Enforces an allowlist policy: blocks network tools,
# pipe-to-shell patterns, base64 decode-and-execute, excessive command chaining, and
# any command not explicitly permitted. Outputs Claude Code hookSpecificOutput JSON.
#
# Audit: every invocation (allow or deny) is appended as a single JSON Lines
# record to ~/.claude/debug/bash-policy.jsonl via the shared audit-log helper.
set -u

# Load the shared JSONL audit helper. Resolve relative to this script so it
# works whether the hook is run from /opt/claude/hooks/ or a test directory.
HOOK_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/audit-log.sh
source "$HOOK_DIR/lib/audit-log.sh"
audit_init "bash-policy"

payload="$(cat)"
cmd="$(printf '%s' "$payload" | jq -r '.tool_input.command // empty')"

if [[ -z "$cmd" ]]; then
  exit 0
fi

# Helper: emit a deny decision via JSON to stdout AND record the audit line.
emit_deny() {
  local reason_short="$1"   # short label for the audit log (e.g. "sudo_su")
  local reason_user="$2"    # user-facing reason returned to Claude
  audit_emit "$payload" deny cmd "$cmd" reason "$reason_short"
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$reason_user"
  exit 0
}

# strip_quoted_strings removes everything inside "..." or '...' (including multi-line values)
# so that words like "exec" in a commit message body — or regex alternation operators like
# `grep "a\|b\|c"` — don't trigger false positives. The full $cmd is still used where
# quoted values must be inspected (e.g. --exec="curl ...").
strip_quoted_strings() {
  local full_command="$1"
  local result="" current_char="" open_quote=""
  local position=0
  while [[ $position -lt ${#full_command} ]]; do
    current_char="${full_command:$position:1}"
    if [[ -n "$open_quote" ]]; then
      # Inside a quoted string — skip until the matching closing quote
      [[ "$current_char" == "$open_quote" ]] && open_quote=""
    else
      if [[ "$current_char" == '"' || "$current_char" == "'" ]]; then
        open_quote="$current_char"   # entering a quoted string
      else
        result+="$current_char"     # outside any quotes — keep this character
      fi
    fi
    (( position++ ))
  done
  printf '%s' "$result"
}
stripped_cmd="$(strip_quoted_strings "$cmd")"

# Count chain operators outside quoted strings only. Operators inside quotes are literal
# argument text (e.g. a grep regex), not shell-level chaining, so they must not count.
separators=$(printf '%s' "$stripped_cmd" | grep -oE '(\&\&|;|\|\||\|)' | wc -l | tr -d ' ')
if [[ "${separators:-0}" -gt 2 ]]; then
  emit_deny "chaining" "Command chaining exceeds policy threshold"
fi

if printf '%s' "$stripped_cmd" | grep -Eqi '(^|\s)(sudo|su)(\s|$)'; then
  emit_deny "sudo_su" "Privilege escalation (sudo/su) blocked by policy"
fi

if printf '%s' "$cmd" | grep -Eqi '\b(curl|wget|nc|netcat|ncat|socat)\b'; then
  emit_deny "network_tool" "Network tool usage blocked by policy"
fi

# Match shell/interpreter invocation as a command token, not as a substring.
# Anchors: start of string, after pipe (|), after semicolon, after &&/||, or after backtick.
# Catches: sh, bash, zsh, fish, dash, ksh, csh, tcsh, python, python3, perl, ruby, node,
#          nodejs, php, lua, exec, eval. The \b word-boundary prevents matching branch names
#          like "fish-fix" or arguments that contain these strings.
# shellcheck disable=SC2016  # single-quoted regex: $ is a literal char, not a variable
if printf '%s' "$stripped_cmd" | grep -Eqi '(^|[|;&`$( ])(sh|bash|zsh|fish|dash|ksh|csh|tcsh|python3?|perl|ruby|node(js)?|php|lua|exec|eval)\b'; then
  emit_deny "shell_invocation" "Shell or interpreter invocation blocked by policy"
fi

if printf '%s' "$cmd" | grep -Eqi 'base64\s+(-d|--decode)'; then
  emit_deny "base64_decode" "Decode-and-execute pattern blocked"
fi

if printf '%s' "$cmd" | grep -Eqi '(^|\s)(--force|--force-delete|--no-verify)\b'; then
  emit_deny "dangerous_flag" "Dangerous flag blocked by policy"
fi

# -D is checked case-sensitively and on its own. The target is `git branch -D`.
# Folding it into the case-insensitive check above also matched lowercase -d,
# blocking read-only commands such as `ls -d`, `sort -d` and `find -d`. Keep the
# two greps separate.
if printf '%s' "$cmd" | grep -Eq '(^|\s)-D\b'; then
  emit_deny "dangerous_flag" "Dangerous flag blocked by policy"
fi

if printf '%s' "$cmd" | grep -Eq '^git\s+.*\s(-f|--hard)\b'; then
  emit_deny "git_force_flag" "Dangerous flag blocked by policy"
fi

# find -exec/-execdir bypasses the shell-invocation check because "-exec" is
# preceded by "-", which is not in the anchor character class used on line 72.
# Block it explicitly before reaching the allowlist so that "^find\b" cannot
# be used to launder arbitrary subprocess execution.
if printf '%s' "$cmd" | grep -Eqi '^find\b.*[[:space:]]-exec(dir)?\b'; then
  emit_deny "find_exec" "find -exec/-execdir blocked by policy"
fi

# find -delete is a built-in mass-deletion action that bypasses the shell-invocation
# check for the same reason as -exec. Block it here for defense-in-depth even though
# the FS sandbox limits write scope.
if printf '%s' "$cmd" | grep -Eqi '^find\b.*[[:space:]]-delete\b'; then
  emit_deny "find_delete" "find -delete blocked by policy"
fi

# pre-commit subcommands that fetch or execute arbitrary code from network or
# .pre-commit-config.yaml escape the bash-policy boundary: pre-commit spawns
# hook binaries via execve, so the shell-invocation check on line ~71 is not
# consulted. Block the dangerous subcommands ahead of the allowlist so a
# future broadening of "^pre-commit\b" can't launder them.
if printf '%s' "$cmd" | grep -Eqi '^pre-commit\s+(try-repo|autoupdate|install-hooks|install|migrate-config|init-templatedir)\b'; then
  emit_deny "pre_commit_subcommand" "pre-commit try-repo/autoupdate/install-hooks blocked by policy"
fi

# terraform mutating/credential subcommands. Block ahead of the allowlist so a
# future broadening of "^terraform\b" can't launder them. Plain `terraform init`
# is blocked because it fetches providers and modules from the registry; the
# `-backend=false` form used by the terraform_validate pre-commit hook is
# explicitly allowed in the allowlist below.
if printf '%s' "$cmd" | grep -Eqi '^terraform\s+(apply|destroy|import|taint|untaint|state|login|logout|console|workspace\s+(delete|new))\b'; then
  emit_deny "terraform_subcommand" "terraform apply/destroy/import/state/login/console blocked by policy"
fi
if printf '%s' "$cmd" | grep -Eqi '^terraform\s+init\b' && ! printf '%s' "$cmd" | grep -Eqi '\-backend=false\b'; then
  emit_deny "terraform_init_backend" "terraform init requires -backend=false under policy"
fi

# terragrunt is a terraform wrapper with the same mutating surface plus run-all
# (executes against every module) and hooks (arbitrary shell from terragrunt.hcl).
if printf '%s' "$cmd" | grep -Eqi '^terragrunt\s+(apply|destroy|import|taint|untaint|state|login|console|run-all|aws-provider-patch|workspace\s+(delete|new))\b'; then
  emit_deny "terragrunt_subcommand" "terragrunt apply/destroy/import/state/run-all blocked by policy"
fi
if printf '%s' "$cmd" | grep -Eqi '^terragrunt\s+init\b' && ! printf '%s' "$cmd" | grep -Eqi '\-backend=false\b'; then
  emit_deny "terragrunt_init_backend" "terragrunt init requires -backend=false under policy"
fi

# tflint --init downloads plugins from GitHub at runtime; tfsec --update refreshes
# its rule database from the network. Both are setup-time operations that the
# pre-commit hooks do not need at runtime — block them ahead of the allowlist.
if printf '%s' "$cmd" | grep -Eqi '^tflint\b.*\s--init\b'; then
  emit_deny "tflint_init" "tflint --init blocked by policy"
fi
if printf '%s' "$cmd" | grep -Eqi '^tfsec\b.*\s--update\b'; then
  emit_deny "tfsec_update" "tfsec --update blocked by policy"
fi

# Local check tools: tofu, trivy and uv. Each runs only as a single command in
# a named shape, matched against the whole command. Unlike the ^-anchored checks
# above, this check finds the tool after a chain operator, a newline or a
# wrapper such as `env`. It runs before the allowlist, whose unanchored entries
# such as "\bls\b" pass any segment that carries one of those words. An argument
# can hold no `$`, space or second command, and a path cannot start with `-`,
# so it cannot carry a short option such as -p<path>.
#   tofu   fmt and version, with an optional -chdir=<dir> before them.
#   trivy  config, the infrastructure-as-code scan of a local path, and version.
#          config takes only --severity, --exit-code, --format table|json and
#          --skip-dirs. Its other flags can load Rego checks or WebAssembly
#          modules from a path, run an installed plugin, or write the report to
#          any path. A trivy.yaml in the working directory can set the same
#          options, so config must carry --config '' (or ""), which stops
#          trivy loading one.
#   uv     venv, and pip install of pinned packages, which together set up a
#          virtual environment for a repository's tests. `uv run`, `uv tool`
#          and uvx run whatever command or package they are given.
#          --no-config stops uv reading uv.toml, pyproject.toml settings and
#          .python-version, which can set the package index or name an
#          interpreter to run. --no-python-downloads stops venv fetching a
#          Python. --no-build stops a source distribution's build code running
#          at install time, but not an editable requirement's, which a
#          requirements file can name. So packages are named on the command
#          line as name==version, with any extras in single quotes. uv runs the
#          interpreter --python names, so it takes a version number for venv
#          and a path ending in /bin/python for pip install.
check_tool_arg='[A-Za-z0-9._/=:,@-]+'
check_tool_path='[A-Za-z0-9._/][A-Za-z0-9._/-]*'
check_tool_pin="('[A-Za-z0-9][A-Za-z0-9._-]*\[[A-Za-z0-9,._-]+\]==[A-Za-z0-9.+!-]+'|[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9.+!-]+)"
tofu_shape='^tofu( +-chdir='"$check_tool_path"')? +(fmt|version)( +'"$check_tool_arg"')*$'
trivy_flag='--severity +[A-Z,]+|--exit-code +[0-9]+|--format +(table|json)|--skip-dirs +'"$check_tool_path"
trivy_shape='^trivy +(config +--config +(""|'"''"')( +('"$trivy_flag"'))* +'"$check_tool_path"'( +('"$trivy_flag"'))*|version( +--format +(table|json))?)$'
uv_venv_shape='^uv +venv +--no-config +--no-python-downloads( +--python +[0-9]+(\.[0-9]+)*)? +'"$check_tool_path"'$'
uv_install_shape='^uv +pip +install +--no-config +--no-build +--python +'"$check_tool_path"'/bin/python( +'"$check_tool_pin"')+$'
# shellcheck disable=SC2016  # single-quoted regex: $ is a literal char, not a variable
check_tool_anchor='(^|[|;&`$( ])'
if printf '%s' "$stripped_cmd" | grep -Eqi "${check_tool_anchor}tofu([[:space:]]|\$)" && [[ ! "$cmd" =~ $tofu_shape ]]; then
  emit_deny "tofu_shape" "tofu is allowed only as a single command: tofu [-chdir=<dir>] fmt|version"
fi
if printf '%s' "$stripped_cmd" | grep -Eqi "${check_tool_anchor}trivy([[:space:]]|\$)" && [[ ! "$cmd" =~ $trivy_shape ]]; then
  emit_deny "trivy_shape" "trivy is allowed only as a single command: trivy config --config '' [--severity <levels>] [--exit-code <n>] [--format table|json] [--skip-dirs <dir>] <path>, or trivy version [--format table|json]"
fi
if printf '%s' "$stripped_cmd" | grep -Eqi "${check_tool_anchor}uvx?([[:space:]]|\$)" && [[ ! "$cmd" =~ $uv_venv_shape && ! "$cmd" =~ $uv_install_shape ]]; then
  emit_deny "uv_shape" "uv is allowed only as a single command: uv venv --no-config --no-python-downloads [--python <version>] <path>, or uv pip install --no-config --no-build --python <path>/bin/python <name>==<version> ..."
fi

# pandoc's filter/engine flags execute external scripts or binaries as part of
# conversion (--filter/--lua-filter run arbitrary Lua or executables; -F is the
# short form of --filter; --pdf-engine invokes an external PDF toolchain). The
# allowlist below only needs read-only text conversion, so block the flags that
# turn pandoc into a general-purpose code-execution vector ahead of it.
if printf '%s' "$cmd" | grep -Eqi '^pandoc\b.*\s(--filter|--lua-filter|-F|--pdf-engine)\b'; then
  emit_deny "pandoc_filter" "pandoc --filter/--lua-filter/-F/--pdf-engine blocked by policy"
fi

# unzip without -l (list) or -p (extract to stdout) writes extracted files to
# disk, which risks path-traversal or symlink entries from a crafted archive
# landing outside the intended directory. The allowlist below only needs
# read-only inspection, so block plain/disk extraction ahead of it.
if printf '%s' "$cmd" | grep -Eqi '^unzip\b' && ! printf '%s' "$cmd" | grep -Eqi '^unzip\b.*\s-[a-zA-Z]*[lp]'; then
  emit_deny "unzip_extract" "unzip requires -l or -p (read-only) under policy"
fi

# gh's config dir (~/.config/gh) is readable by the OS sandbox so the gh binary
# can authenticate (see _comment_ghConfig in managed-settings.json). gh itself
# never takes its config path as an argument, so any command text naming that
# path is an attempt to read the OAuth token with an allowlisted text tool
# (cat/grep/sed/...). Checked against the raw command so quoted paths are
# caught too. Glob-evasion variants that dodge this literal match are still
# covered by output-redact.sh (GITHUB_PAT pattern in lib/redact.sh).
if printf '%s' "$cmd" | grep -Eqi '\.config/gh(/|[[:space:]]|$)|gh/hosts\.ya?ml'; then
  emit_deny "gh_config_path" "Direct access to gh config/auth files blocked by policy"
fi

# gh subcommands that exfiltrate data off-repo in one command (gist create,
# release asset upload), mutate or create remote repos, or bypass branch
# protection (--admin merge). Blocked ahead of the allowlist so the broad
# "^gh\s+(issue|pr|repo|gist|label|release)" entry below can't launder them.
# Plain `gh pr merge` stays allowed: unapproved merges are rejected server-side
# by branch protection, which is the intended control locus for push-to-main.
# gh auth/api/secret/etc. are denied by the default-deny allowlist as before —
# notably `gh auth token`, which prints the live credential.
if printf '%s' "$cmd" | grep -Eqi '^gh\s+(gist\s+(create|edit)|repo\s+(delete|archive|rename|edit|create|fork)|release\s+(create|upload|delete|edit)|pr\s+merge\b.*--admin)'; then
  emit_deny "gh_subcommand" "gh gist create/repo delete/release upload/admin merge blocked by policy"
fi

# gh's credential surface. These are already outside the allowlist (default-deny),
# but the final-segment loop bug fixed below showed how a subtle parsing defect can
# silently disable the allowlist, so the commands that print or manage the live
# credential get an explicit deny with their own audit reason: `gh auth token`
# prints the OAuth token; `gh api` is arbitrary authenticated API access; the rest
# manage secrets and keys.
if printf '%s' "$cmd" | grep -Eqi '^gh\s+(auth|api|secret|ssh-key|gpg-key|codespace)\b'; then
  emit_deny "gh_credential_surface" "gh auth/api/secret/key subcommands blocked by policy"
fi

# Array of allowed command patterns (regex format)
# Safe git commands: read-only, safe modifications, but blocks dangerous operations
allowed_patterns=(
  # basic commands - read-only/safe anywhere in pipeline
  "\bls\b"
  "\becho\b"
  "\bcat\b"
  "\btr\b"
  "\bsed\b"
  "\bawk\b"
  "\bgrep\b"
  "\bhead\b"
  "\btail\b"
  "\bwc\b"
  "\bsort\b"
  "\buniq\b"
  "\bcut\b"
  "\bpaste\b"
  "\bdiff\b"
  "\bdate\b"
  "\bpwd\b"
  "\bwhoami\b"
  "\buname\b"
  "\bwhich\b"
  "\btype\b"
  "\bjq\b"
  "\btee\b"
  "\bprintf\b"
  "\bshellcheck\b"

  # basic commands - anchored because they modify filesystem/env.
  # Not matched as bare \bword\b tokens because they must be the leading command,
  # not a segment after && in a chain (chaining threshold already limits this, but
  # anchoring here adds a second constraint for single-command uses).
  "^find\b"
  "^mkdir\b"
  "^cp\b"
  "^mv\b"
  "^touch\b"
  "^env\b"
  "^export\b"

  # Git read-only commands
  "^git status"
  "^git diff"
  "^git log"
  "^git show"
  "^git blame"
  "^git grep"
  "^git remote"

  # Git safe modifications
  "^git add"
  "^git commit"
  "^git tag"
  "^git stash"
  "^git fetch"
  "^git pull"
  "^git checkout"
  "^git switch"
  "^git branch"
  "^git worktree"  # add/list/prune; remove --force and branch -D are caught above
  "^git merge"
  "^git rebase"   # --onto and non-hard rebases are allowed; --hard is caught above
  "^git push"
  "^git rm"
  "^git mv"
  "^git reset"    # non-destructive modes (--soft, HEAD~N) allowed; --hard caught above
  "^git clone"
  "^git help"

  # GitHub CLI
  "^gh\s+(issue|pr|repo|gist|label|release)"

  # npm/pnpm/yarn - safe operations
  "^npm\s+(ci|test|lint|list|search|view|info|outdated)"
  "^pnpm\s+(test|lint|list|search|view|outdated)"
  "^yarn\s+(test|lint|audit|list|info)"

  # Python package managers
  "^pip\s+(list|show|search|check)"
  "^pip3\s+(list|show|search|check)"
  "^poetry\s+(show|search|lock|lock.*--no-update|update)"

  # Python testing and linting
  "^pytest"
  "^ruff\s+(check|format|format.*--check|lint)"
  "^mypy"

  # Docker - safe operations
  "^docker\s+(build|ps|logs|pull|images|inspect)"

  # pre-commit and the binaries its hooks invoke. Anchored at ^ because they
  # modify the filesystem (write per-language envs under ~/.cache/pre-commit,
  # provider plugins under ~/.terraform.d, .terraform/ inside the repo, etc.).
  # Paired sandbox allowances live in managed-settings.json under
  # sandbox.filesystem.{allowRead,allowWrite}.
  #
  # Each subcommand allowlist is paired with a pre-block above the allowlist
  # that denies the dangerous subcommands of the same tool, so a future
  # broadening of any pattern here can't launder them.
  #
  # pre-commit: only subcommands that do not fetch or execute network-supplied
  # hook repos. try-repo/autoupdate/install-hooks are pre-blocked above.
  "^pre-commit\s+(run|gc|sample-config|validate-config|validate-manifest|help|--version|hook-impl)\b"
  # terraform: lint/inspect subcommands plus `init -backend=false` for the
  # terraform_validate pre-commit hook. apply/destroy/import/state/login/console
  # are pre-blocked above; plain `init` (without -backend=false) is also blocked.
  "^terraform\s+(fmt|validate|plan|show|output|providers|graph|version|test|init)\b"
  # tofu, trivy and uv: the shapes the local check tools pre-block above names
  # and checks against the whole command.
  "^tofu(\s+-chdir=[^[:space:]]+)?\s+(fmt|version)\b"
  "^trivy\s+(config|version)\b"
  "^uv\s+(venv|pip\s+install)\b"
  # terragrunt: same shape as terraform. run-all/aws-provider-patch are pre-blocked.
  # `hcl format`, and its alias `hcl fmt`, replace hclfmt. It parses and
  # reformats without evaluating the configuration.
  "^terragrunt\s+(fmt|validate|plan|show|output|providers|graph|version|init|hclfmt|hclvalidate|hcl\s+(format|fmt))\b"
  # tflint: lint runs only. --init (plugin download) is pre-blocked above.
  "^tflint\b"
  # tfsec: scanner runs only. --update (rule DB refresh) is pre-blocked above.
  "^tfsec\b"
  # terraform-docs: pure stdout generator, no network or state side-effects.
  "^terraform-docs\b"
  # gitleaks: scanner subcommands only. No `gitleaks generate` (writes config).
  "^gitleaks\s+(detect|protect|dir|version|help)\b"

  # pandoc: read-only conversion to text-based formats only, for reading .docx/
  # .odt/etc. contents. --filter/--lua-filter/-F/--pdf-engine are pre-blocked
  # above so this entry cannot be used to launder arbitrary code execution.
  "^pandoc\b.*\s(-t|--to)[= ](markdown|plain|gfm)\b"
  # unzip: listing (-l) or stream-to-stdout (-p) only, so archive contents can
  # be inspected without writing extracted files to disk. Plain/disk extraction
  # is pre-blocked above.
  "^unzip\b.*\s-[a-zA-Z]*[lp]"
)

# Split command on chain operators (&&, ||, ;, |) and check each segment individually.
# This prevents allowlisted tokens mid-chain from laundering a blocked lead command,
# e.g. "rm -rf /tmp && cat file" must not pass just because \bcat\b is in the allowlist.
segment_allowed() {
  local seg
  seg="$(printf '%s' "$1" | sed 's/^[[:space:]]*//' | sed 's/[[:space:]]*$//')"
  [[ -z "$seg" ]] && return 0  # empty segment (e.g. trailing operator) is fine
  # A session started outside a repository reaches one with `git -C <path>`.
  # Drop the option so the subcommand meets the same ^git <subcommand> entries
  # as a bare git call. The pre-blocks above already run on the full command.
  seg="$(printf '%s' "$seg" | sed -E 's/^git([[:space:]]+-C[[:space:]]+[^[:space:]]+)+/git/')"
  for pattern in "${allowed_patterns[@]}"; do
    if printf '%s' "$seg" | grep -Eqi "$pattern"; then
      return 0
    fi
  done
  return 1
}

# Split on &&, ||, ;, | (all chain operators) using sed to normalise to newlines.
# Split the quote-stripped command so that operators inside quotes (e.g. a grep regex
# `"a\|b\|c"`) are not treated as segment boundaries. The allowlist only needs to see
# each segment's leading verb, which lives outside any quoted argument.
#
# printf '%s\n' (not '%s'): the trailing newline is what lets `read` see the final
# segment. `read` returns non-zero on an unterminated final line, so with '%s' the
# while loop never ran for the last segment, meaning any single command with no
# chain operators bypassed the allowlist entirely (verified 2026-08-05:
# `basename /tmp/x` was allowed while `basename /tmp/x && ls` was denied on its
# first segment).
while IFS= read -r segment; do
  if ! segment_allowed "$segment"; then
    audit_emit "$payload" deny \
      cmd          "$cmd" \
      reason       "not_in_allowlist" \
      bad_segment  "$segment"
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Command not in policy allowlist"}}'
    exit 0
  fi
done < <(printf '%s\n' "$stripped_cmd" | sed 's/&&/\n/g; s/||/\n/g; s/;/\n/g; s/|/\n/g')

audit_emit "$payload" allow cmd "$cmd" segs:json "${separators:-0}"
echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}'
