#!/usr/bin/env bash
# PreToolUse hook for MCP tools (matcher mcp__.*). Default-deny per server: a call is
# allowed only when its tool is listed for its server in `is_allowed` below. Everything
# else denies — unlisted tools, unknown servers, unparseable names. The allowlist lives
# here (this hook is its only consumer), not in managed-settings.json, which only governs
# which servers may connect (allowedMcpServers). Audits each decision to
# ~/.claude/debug/mcp-policy.jsonl.
set -u

# Resolve relative to this script so it works from /opt/claude/hooks/ or a test dir.
HOOK_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/audit-log.sh
source "$HOOK_DIR/lib/audit-log.sh"
audit_init "mcp-policy"

# Allowlist of permitted tools, keyed by server. To grant a tool, add its bare <tool>
# segment to its server's list. Jira write tools (createJiraIssue, editJiraIssue,
# transitionJiraIssue, addOrEditJiraIssueComment, addOrEditJiraIssueWorklog,
# createJiraIssueLink) are allowed here but bound to ATLASSIAN_PROJECTS by
# project_scope_ok below, so a write outside the allowlisted projects is still denied.
# The github write tools are bound the same way to GITHUB_REPOS by repo_scope_ok. Other state-changing tools stay omitted,
# which denies them before the call reaches the server.
#
# A misspelt tool name is inert, because the call denies either way. A tool that should
# work but reports not_in_allowlist has the wrong name here, and `/mcp` lists the real
# ones. A github tool must also sit in a toolset named by X-MCP-Toolsets in
# managed-mcp.json, or the server never registers it. The header decides what loads and
# this list decides what may run.
#
# The github write tools, listed once so a tool cannot be granted in is_allowed and left
# unscoped in repo_scope_ok.
GITHUB_WRITE_TOOLS="add_issue_comment issue_write \
                    create_branch push_files \
                    create_pull_request update_pull_request \
                    pull_request_review_write add_comment_to_pending_review \
                    add_reply_to_pull_request_comment"

is_allowed() {
  local server="$1" tool="$2" allowed="" t
  case "$server" in
    atlassian)
      # Names as the v2 endpoint lists them. managed-mcp.json connects with ?tools=all,
      # which Atlassian documents as exposing every tool by name "without discover and
      # execute tooling". discover, executeRead, executeWrite and executeDestructive stay
      # omitted, because they run another tool named in their arguments and so would
      # pass any tool this list does not name.
      #
      # The Confluence tools listed are the ones whose arguments name a space, so that
      # confluence_scope_ok below can bind each call to CONFLUENCE_SPACES. Confluence
      # access is therefore partial. In a listed space Claude Code can look up the
      # space, search it, list its content, and create pages, live docs, blog posts and
      # folders at the space root. It cannot open or edit an existing page. Omitted on
      # purpose:
      #   The tools that take only a content id (getConfluenceContent,
      #     updateConfluenceContent, the version, comment, descendant and ancestor
      #     tools), because the arguments do not say which space the content is in and
      #     this hook cannot ask Atlassian. More work is required before page edits can
      #     be allowed. The hook needs a way to tie a content id to a listed space, and
      #     the edits should then go through the Confluence version model.
      #   archiveConfluenceContent, unarchiveConfluenceContent and any delete tool,
      #     because archiving and deleting stay with a person in the Confluence space.
      #   moveConfluenceContent and copyConfluenceContent, because either can carry
      #     content across a space boundary.
      allowed="getAccessibleAtlassianResources atlassianUserInfo getJiraIssue \
               listJiraIssueRemoteIssueLinks getJiraIssueTypeMetaWithFields \
               listJiraProjectIssueTypesMetadata listJiraIssueLinkTypes \
               listJiraIssueTransitions listJiraProjects \
               lookupJiraAccountId searchJiraIssuesUsingJql \
               createJiraIssue editJiraIssue transitionJiraIssue \
               addOrEditJiraIssueComment addOrEditJiraIssueWorklog createJiraIssueLink \
               getConfluenceSpace searchConfluence listConfluenceContent \
               createConfluenceContent"
      ;;
    github)
      # Reads, plus the issue and pull request writes, which repo_scope_ok binds to
      # GITHUB_REPOS. Omitted on purpose:
      #   get_secret_scanning_alert and list_secret_scanning_alerts, because they locate
      #     live secrets, which CLAUDE.md forbids reading.
      #   get_teams, get_team_members and list_repository_collaborators, because they
      #     return personal data, the same rule as the PII file hooks.
      #   merge_pull_request and update_pull_request_branch, because landing or moving a
      #     branch is a human decision.
      #   create_or_update_file and delete_file, because push_files is the one content
      #     write route and path_policy_ok below binds it. create_branch and push_files
      #     are how a branch reaches GitHub for a pull request, since the sandbox gives
      #     git no route to the remote. Branch protection keeps them off main, the same
      #     server-side control the README relies on for git push and gh pr merge.
      #   create_repository, delete_repository, fork_repository, actions_run_trigger,
      #     label_write and the governance writes, because none of them are review work.
      #   list_issue_types and list_issue_fields, because MHI does not use issue types
      #     and the first needs an organisation permission nobody grants.
      #   The notification reads, discussions, gists, projects and search_orgs, because
      #     nothing needs them yet.
      # pull_request_review_write is further checked by review_event_ok and
      # get_file_contents by path_policy_ok, below.
      allowed="get_me get_file_contents get_repository_tree \
               get_commit list_commits search_commits \
               list_branches list_tags get_tag \
               list_releases get_latest_release get_release_by_tag \
               search_code search_repositories \
               issue_read list_issues search_issues get_label \
               pull_request_read list_pull_requests search_pull_requests \
               actions_get actions_list get_job_logs \
               get_code_scanning_alert list_code_scanning_alerts \
               get_dependabot_alert list_dependabot_alerts \
               $GITHUB_WRITE_TOOLS"
      ;;
    *)
      return 1
      ;;
  esac
  # Unquoted $allowed word-splits on whitespace; match the tool name exactly.
  for t in $allowed; do
    [[ "$t" == "$tool" ]] && return 0
  done
  return 1
}

# --- Jira project allowlist ---------------------------------------------------
# Tools that name a Jira project or issue — reads and writes alike — are scoped
# to these project keys; every other project is denied. Keys are compared
# case-insensitively. EDIT THIS LIST to change which projects Claude Code may
# read or write. An empty list denies all project-scoped calls. Cross-project
# tools that take no project key (listJiraProjects, lookupJiraAccountId,
# listJiraIssueLinkTypes, and the two shared tools getAccessibleAtlassianResources /
# atlassianUserInfo) are not bound by this list — a project allowlist cannot
# express "list only these projects".
ATLASSIAN_PROJECTS="PLAN DENGS DATA MJB DE DSD ED DAR KPR RI"

# project_allowed <key> — true iff <key> (any case) is an alphanumeric Jira key
# present in ATLASSIAN_PROJECTS. Numeric ids fail the key shape and are denied,
# since the hook cannot resolve an id to a key without calling Atlassian.
project_allowed() {
  local want p
  want="$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')"
  [[ "$want" =~ ^[A-Z][A-Z0-9_]*$ ]] || return 1
  for p in $ATLASSIAN_PROJECTS; do
    [[ "$(printf '%s' "$p" | tr '[:lower:]' '[:upper:]')" == "$want" ]] && return 0
  done
  return 1
}

# issue_key_project <issueIdOrKey> — echo the project key of a PROJ-123 issue
# key, or nothing if the argument is not in KEY-NUMBER form (e.g. a bare numeric
# issue id, which cannot be mapped to a project here).
issue_key_project() {
  [[ "$1" =~ ^([A-Za-z][A-Za-z0-9_]*)-[0-9]+$ ]] && printf '%s' "${BASH_REMATCH[1]}"
}

# jql_scope_ok <jql> — true iff the JQL is bounded to allowlisted projects.
# Accepts an AND-only query (no OR, no NOT — so every clause is conjunctive and a
# positive project restriction bounds the whole result set) that carries a
# `project = KEY` or `project in (KEY, ...)` clause naming only allowlisted keys.
# Everything else (OR/NOT, project negation, numeric project ids, no project
# clause, anything unparseable) is denied. This is deliberately conservative:
# it rejects some safe-but-complex queries rather than risk allowing one that
# escapes the allowlist.
jql_scope_ok() {
  local jql="$1" inside k found=0
  [[ -n "$jql" ]] || return 1
  # OR/NOT can broaden or invert the project restriction; reject both. -w so that
  # "ORDER", "reporter", "cannot" etc. do not match as substrings.
  printf '%s' "$jql" | grep -iqwE 'or|not' && return 1
  # Explicit project negation (project != / project < / project >).
  printf '%s' "$jql" | grep -iqE 'project[[:space:]]*(!=|<|>)' && return 1

  # project = KEY
  while IFS= read -r k; do
    k="${k#\"}"; k="${k%\"}"
    project_allowed "$k" || return 1
    found=1
  done < <(printf '%s' "$jql" \
             | grep -oiE 'project[[:space:]]*=[[:space:]]*"?[A-Za-z0-9_]+"?' \
             | sed -E 's/.*=[[:space:]]*//')

  # project in (KEY, KEY, ...)
  while IFS= read -r inside; do
    inside="${inside#*\(}"; inside="${inside%\)}"
    inside="${inside//,/ }"
    for k in $inside; do
      k="${k#\"}"; k="${k%\"}"
      project_allowed "$k" || return 1
      found=1
    done
  done < <(printf '%s' "$jql" | grep -oiE 'project[[:space:]]+in[[:space:]]*\([^)]*\)')

  [[ "$found" -eq 1 ]]
}

# --- Confluence space allowlist ----------------------------------------------
# Confluence tools that name a space are bound to these spaces, and every other space is
# denied. This list is separate from ATLASSIAN_PROJECTS because Jira project keys and
# Confluence space keys are different namespaces, so one shared list would grant a Jira
# project and a Confluence space that happen to share a key. An empty list denies every
# space-scoped Confluence call.
#
# Each entry is KEY:ID, with no spaces. Both halves are needed, because the tools do not
# agree on which one they take. getConfluenceSpace and a searchConfluence query name the
# key, and listConfluenceContent and createConfluenceContent name the numeric space id.
#
# To add a space, look its id up by opening this address in a browser while signed in to
# Confluence, with the space key in place of KEY:
#   https://mentalhealthinnovations.atlassian.net/wiki/rest/api/space/KEY
# The response is JSON. Take the top-level "id" (a number) and check that "key" and
# "name" are the space you meant. Then add KEY:ID below and a line to this table.
#
# A renamed space can answer to two names. Renaming a space in Confluence can leave the
# "key" as it was and set an "alias", which is what the space's web address then shows.
# The response carries both. This list matches names exactly, so a name is allowed only
# if it has its own entry, and a space with a key and an alias needs one entry for each,
# both with the same id. The first space below is an example. After it was renamed, the
# response still gave the key APAD and the same id, with the alias PMQMS and the address
# /spaces/PMQMS, and the lookup address with PMQMS in place of KEY returned that same
# id. Whether a search accepts the alias in a space clause has not been tested.
#
#   Entry              Space name
#   PMQMS:5447614474   Product Management & QMS (alias, set when the space was renamed)
#   APAD:5447614474    The same space by its key (was AI Product & App Development)
#   COUNS:5415796780   Counselling
#
# The id is held here on the assumption that Confluence keeps it fixed for the life of
# the space, which has not been checked against Atlassian's documentation. A changed id
# fails closed, because the calls that name it are then denied.
CONFLUENCE_SPACES="PMQMS:5447614474 APAD:5447614474 COUNS:5415796780"

# confluence_key_allowed <key>. True iff <key> (any case) is an alphanumeric space key
# with an entry in CONFLUENCE_SPACES. A personal space key (~accountId) fails the key
# shape and is denied.
confluence_key_allowed() {
  local want entry
  want="$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')"
  [[ "$want" =~ ^[A-Z][A-Z0-9_]*$ ]] || return 1
  for entry in $CONFLUENCE_SPACES; do
    [[ "$(printf '%s' "${entry%%:*}" | tr '[:lower:]' '[:upper:]')" == "$want" ]] && return 0
  done
  return 1
}

# confluence_space_id_allowed <id>. True iff <id> is all digits and is the id half of an
# entry in CONFLUENCE_SPACES.
confluence_space_id_allowed() {
  local entry
  [[ "$1" =~ ^[0-9]+$ ]] || return 1
  for entry in $CONFLUENCE_SPACES; do
    [[ "$entry" == *:* && "${entry#*:}" == "$1" ]] && return 0
  done
  return 1
}

# cql_scope_ok <cql>. True iff the Confluence Query Language (CQL) query is bounded to
# allowlisted spaces. The rule is the one jql_scope_ok applies: an AND-only query (no OR,
# no NOT) carrying a `space = KEY` or `space in (KEY, ...)` clause that names only
# allowlisted keys. Everything else is denied.
#
# Quoted strings are taken out before the query is examined, so that a clause written
# inside a search term, as in title ~ "space = APAD", cannot stand in for a real one. A
# quoted bare key, as in space = "APAD", is kept as the key. A single quote or a
# backslash denies the query, because either could make this function pair up the
# quotes differently from the way Confluence does.
cql_scope_ok() {
  local cql="$1" norm inside k found=0
  [[ -n "$cql" ]] || return 1
  [[ "$cql" != *"'"* && "$cql" != *\\* ]] || return 1
  norm="$(printf '%s' "$cql" | jq -Rrs '
    gsub("\"(?<s>[^\"]*)\""; if (.s | test("^[A-Za-z0-9_]+$")) then .s else " " end)
  ' 2>/dev/null)" || return 1
  # A quote left over is unbalanced.
  [[ -n "$norm" && "$norm" != *\"* ]] || return 1
  printf '%s' "$norm" | grep -iqwE 'or|not' && return 1
  # Explicit space negation.
  printf '%s' "$norm" | grep -iqE '(^|[^A-Za-z0-9_.])space[[:space:]]*!=' && return 1

  # space = KEY
  while IFS= read -r k; do
    confluence_key_allowed "$k" || return 1
    found=1
  done < <(printf '%s' "$norm" \
             | grep -oiE '(^|[^A-Za-z0-9_.])space[[:space:]]*=[[:space:]]*[A-Za-z0-9_]+' \
             | sed -E 's/.*=[[:space:]]*//')

  # space in (KEY, KEY, ...)
  while IFS= read -r inside; do
    inside="${inside#*\(}"; inside="${inside%\)}"
    inside="${inside//,/ }"
    for k in $inside; do
      confluence_key_allowed "$k" || return 1
      found=1
    done
  done < <(printf '%s' "$norm" \
             | grep -oiE '(^|[^A-Za-z0-9_.])space[[:space:]]+in[[:space:]]*\([^)]*\)')

  [[ "$found" -eq 1 ]]
}

# confluence_scope_ok <server> <tool> <payload>. True unless a Confluence call names a
# space outside CONFLUENCE_SPACES. Each branch denies when its argument is absent, so a
# call that carries the space under another name is denied instead of passed unscoped.
confluence_scope_ok() {
  local server="$1" tool="$2" pl="$3" v
  [[ "$server" == atlassian ]] || return 0
  case "$tool" in
    getConfluenceSpace)
      v="$(printf '%s' "$pl" | jq -r '.tool_input.spaceIdOrKey // empty | tostring')"
      confluence_key_allowed "$v" || confluence_space_id_allowed "$v"
      ;;
    searchConfluence)
      # cqlcontext is a second way to set the scope of a search. It is denied so that
      # the cql clause is the only one to check.
      printf '%s' "$pl" | jq -e '.tool_input | has("cqlcontext") | not' >/dev/null || return 1
      v="$(printf '%s' "$pl" | jq -r '.tool_input.cql // empty')"
      cql_scope_ok "$v"
      ;;
    listConfluenceContent)
      v="$(printf '%s' "$pl" | jq -r '.tool_input.spaceId // empty | tostring')"
      confluence_space_id_allowed "$v"
      ;;
    createConfluenceContent)
      # The parent must be the space itself, named by id and nothing else. A parent
      # page (parentContentId or parentContentUrl) is denied, because a content id does
      # not say which space it is in.
      printf '%s' "$pl" | jq -e '.tool_input.parent | type == "object" and keys == ["spaceId"]' >/dev/null || return 1
      v="$(printf '%s' "$pl" | jq -r '.tool_input.parent.spaceId // empty | tostring')"
      confluence_space_id_allowed "$v" || return 1
      # Only the types that keep a version history, plus folders. The Confluence version
      # tools cover pages, live docs and blog posts, not whiteboards or databases.
      v="$(printf '%s' "$pl" | jq -r '.tool_input.contentType // empty')"
      [[ "$v" == page || "$v" == live_doc || "$v" == blogpost || "$v" == folder ]]
      ;;
    *)
      return 0
      ;;
  esac
}

# --- GitHub repository allowlist ---------------------------------------------
# Every github write tool is bound to these repositories, compared case-insensitively as
# owner/repo with no wildcards. EDIT THIS LIST to change where Claude Code may write. An
# empty list denies every github write. Reads are not bound by it, because the token's
# repository selection already limits them and several read tools name no repository.
# A repository joins the list once mhi-infra manages its branch protections, so that an
# allowed write cannot land without review.
GITHUB_REPOS="MentalHealthInnovations/AI_Technical_Controls MentalHealthInnovations/counselling-schema MentalHealthInnovations/learn MentalHealthInnovations/mhi-frontends MentalHealthInnovations/mhi-infra MentalHealthInnovations/mhi-integration-flows MentalHealthInnovations/translation"

# repo_allowed <owner> <repo>. True iff owner/repo (any case) is in GITHUB_REPOS.
repo_allowed() {
  local want r
  [[ -n "$1" && -n "$2" ]] || return 1
  want="$(printf '%s/%s' "$1" "$2" | tr '[:upper:]' '[:lower:]')"
  for r in $GITHUB_REPOS; do
    [[ "$(printf '%s' "$r" | tr '[:upper:]' '[:lower:]')" == "$want" ]] && return 0
  done
  return 1
}

# repo_scope_ok <server> <tool> <payload>. True unless a github write names a
# repository outside GITHUB_REPOS. Only the github server is repository-scoped.
# Each write branch ends in repo_allowed, so a call whose owner or repo is missing
# or unparseable is denied rather than passed through.
repo_scope_ok() {
  local server="$1" tool="$2" pl="$3" owner repo t
  [[ "$server" == github ]] || return 0
  for t in $GITHUB_WRITE_TOOLS; do
    [[ "$t" == "$tool" ]] || continue
    owner="$(printf '%s' "$pl" | jq -r '.tool_input.owner // empty')"
    repo="$(printf '%s' "$pl" | jq -r '.tool_input.repo // empty')"
    repo_allowed "$owner" "$repo"
    return
  done
  return 0
}

# --- GitHub review events ----------------------------------------------------
# review_event_ok <server> <tool> <payload>. True unless a github review write carries
# event APPROVE (the enum is APPROVE, REQUEST_CHANGES and COMMENT, per github-mcp-server
# pkg/github/pullrequests.go). An approval is the review decision branch protection
# counts, so it stays with a person whatever repository the call names. The comparison
# folds case.
review_event_ok() {
  local server="$1" tool="$2" pl="$3" event
  [[ "$server" == github && "$tool" == pull_request_review_write ]] || return 0
  event="$(printf '%s' "$pl" | jq -r '.tool_input.event // empty' | tr '[:lower:]' '[:upper:]')"
  [[ "$event" != APPROVE ]]
}

# --- GitHub file paths -------------------------------------------------------
# path_policy_ok <server> <tool> <payload>. True unless a github get_file_contents or
# push_files names a path that pii-path-policy-check.sh would deny for the Read tool.
# A read returns file content straight into context, past the Read tool's rules, and a
# push lands content on GitHub past the Write tool's rules, so each path is handed to
# that hook as a Read-shaped payload (tool_name Read, so its Read rules apply whatever
# it keys on). The path hook audits each synthesised call and this hook audits the real
# tool name with reason pii_path. A missing or failing path hook denies the call, and so
# does a pushed file with no path. A read with no path is a directory listing.
path_policy_ok() {
  local server="$1" tool="$2" pl="$3" path paths out
  [[ "$server" == github ]] || return 0
  [[ "$tool" == get_file_contents || "$tool" == push_files ]] || return 0
  printf '%s' "$pl" | jq -e '[.tool_input.files[]? | (.path // "") != ""] | all' >/dev/null || return 1
  # One path per line: the read's path, or each pushed file's path.
  paths="$(printf '%s' "$pl" | jq -r '.tool_input | (.path // empty), (.files[]? | .path)')"
  [[ -n "$paths" ]] || return 0
  [[ -x "$HOOK_DIR/pii-path-policy-check.sh" ]] || return 1
  while IFS= read -r path; do
    out="$(printf '%s' "$pl" \
          | jq -c --arg p "$path" '.tool_name = "Read" | .tool_input = {file_path: $p}' \
          | "$HOOK_DIR/pii-path-policy-check.sh" 2>/dev/null)" || return 1
    [[ "$(printf '%s' "$out" | jq -r '.hookSpecificOutput.permissionDecision // empty' 2>/dev/null)" != deny ]] || return 1
  done <<< "$paths"
}

# project_scope_ok <server> <tool> <payload> — true unless the call names a
# Jira project/issue outside ATLASSIAN_PROJECTS. Only the atlassian server is
# project-scoped; tools that take no project key are unaffected. Each branch denies
# when its argument is absent, so a tool whose argument carries another name than
# the one read here is denied rather than passed unscoped.
project_scope_ok() {
  local server="$1" tool="$2" pl="$3" v proj in_v out_v in_proj out_proj
  [[ "$server" == atlassian ]] || return 0
  case "$tool" in
    getJiraIssue | listJiraIssueRemoteIssueLinks | listJiraIssueTransitions | \
    editJiraIssue | transitionJiraIssue | \
    addOrEditJiraIssueComment | addOrEditJiraIssueWorklog)
      v="$(printf '%s' "$pl" | jq -r '.tool_input.issueIdOrKey // empty')"
      proj="$(issue_key_project "$v")"
      [[ -n "$proj" ]] && project_allowed "$proj"
      ;;
    getJiraIssueTypeMetaWithFields|listJiraProjectIssueTypesMetadata)
      v="$(printf '%s' "$pl" | jq -r '.tool_input.projectIdOrKey // empty')"
      project_allowed "$v"
      ;;
    createJiraIssue)
      v="$(printf '%s' "$pl" | jq -r '.tool_input.projectKey // empty')"
      project_allowed "$v"
      ;;
    createJiraIssueLink)
      # Both ends must resolve to an allowlisted project — one out-of-scope
      # issue is enough to deny, so a link write cannot touch an issue outside
      # ATLASSIAN_PROJECTS via its other end.
      in_v="$(printf '%s' "$pl" | jq -r '.tool_input.inwardIssue // empty')"
      out_v="$(printf '%s' "$pl" | jq -r '.tool_input.outwardIssue // empty')"
      in_proj="$(issue_key_project "$in_v")"
      out_proj="$(issue_key_project "$out_v")"
      [[ -n "$in_proj" && -n "$out_proj" ]] && project_allowed "$in_proj" && project_allowed "$out_proj"
      ;;
    searchJiraIssuesUsingJql)
      v="$(printf '%s' "$pl" | jq -r '.tool_input.jql // empty')"
      jql_scope_ok "$v"
      ;;
    *)
      return 0
      ;;
  esac
}

payload="$(cat)"
tool_name="$(printf '%s' "$payload" | jq -r '.tool_name // empty')"

# Defensive: the matcher should keep this hook MCP-only, but ignore anything else.
if [[ "$tool_name" != mcp__* ]]; then
  exit 0
fi

# Emit a deny decision to stdout and record the audit line.
emit_deny() {
  local reason_short="$1"   # audit-log label (e.g. "not_in_allowlist")
  local reason_user="$2"    # reason returned to Claude
  audit_emit "$payload" deny tool_name "$tool_name" reason "$reason_short"
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' "$reason_user"
  exit 0
}

# Parse mcp__<server>__<tool>. Split on the FIRST __ — tool names may contain single
# underscores (e.g. create_entities).
rest="${tool_name#mcp__}"          # <server>__<tool>
server="${rest%%__*}"              # <server>
tool="${rest#*__}"                 # <tool>

# Malformed: no __ separator, or an empty segment. Deny rather than guess.
if [[ "$rest" != *__* || -z "$server" || -z "$tool" ]]; then
  emit_deny "malformed_tool_name" "MCP tool name not in mcp__<server>__<tool> form"
fi

if is_allowed "$server" "$tool"; then
  # Tool is permitted; now scope project-bearing reads to ATLASSIAN_PROJECTS.
  if ! project_scope_ok "$server" "$tool" "$payload"; then
    emit_deny "project_not_in_allowlist" "Jira project not in the policy allowlist for this server"
  fi
  # And space-bearing Confluence calls to CONFLUENCE_SPACES.
  if ! confluence_scope_ok "$server" "$tool" "$payload"; then
    emit_deny "space_not_in_allowlist" "Confluence space not in the policy allowlist for this server"
  fi
  # A pull request approval stays with a person. Checked before the repository
  # scope so the deny reason names this layer even for an out-of-scope repository.
  if ! review_event_ok "$server" "$tool" "$payload"; then
    emit_deny "review_approve_blocked" "Approving a pull request is reserved for a person. Use event COMMENT or REQUEST_CHANGES"
  fi
  # And scope github writes to GITHUB_REPOS.
  if ! repo_scope_ok "$server" "$tool" "$payload"; then
    emit_deny "repo_not_in_allowlist" "GitHub repository not in the policy allowlist for this server"
  fi
  # A github file read or content push answers to the same path policy as the Read tool.
  if ! path_policy_ok "$server" "$tool" "$payload"; then
    emit_deny "pii_path" "File path matches the PII path policy, the same rule the Read tool applies"
  fi
  audit_emit "$payload" allow tool_name "$tool_name" server "$server" tool "$tool"
  echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}'
  exit 0
fi

emit_deny "not_in_allowlist" "MCP tool not in the policy allowlist for this server"
