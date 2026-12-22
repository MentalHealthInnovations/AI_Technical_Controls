# shellcheck shell=bash
# Confluence space allowlist. Sourced by mcp-policy-check.sh, which checks the space a
# call names before the call is made, and by confluence-space-check.sh, which checks the
# space a page turned out to be in after it was read.

# Guard against multiple sourcing.
[[ -n "${__CONFLUENCE_SPACES_LOADED:-}" ]] && return 0
__CONFLUENCE_SPACES_LOADED=1

# --- Confluence space allowlist ----------------------------------------------
# Confluence tools are bound to these spaces, and every other space is denied. Being on
# this list gives read access only. Creating, editing and commenting are turned on space
# by space in CONFLUENCE_SPACE_GRANTS below. This list
# is separate from ATLASSIAN_PROJECTS because Jira project keys and Confluence space
# keys are different namespaces, so one shared list would grant a Jira project and a
# Confluence space that happen to share a key. An empty list denies every space-scoped
# Confluence call.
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

# --- What may be done in each space -----------------------------------------------
# A space on CONFLUENCE_SPACES is read only unless it also has an entry here. Reading
# covers looking the space up, searching it, listing its content, reading a page and
# listing the comments on a page. Each entry below is ID:GRANT,GRANT with no spaces,
# keyed by the numeric space id so that a space with a key and an alias needs one entry.
# The grants are:
#   create    create content at the space root (createConfluenceContent)
#   edit      update a page or blog post (updateConfluenceContent)
#   comment   add a comment to a page or blog post (createConfluenceComment)
#
# To turn a grant on for a space, add it to that space's entry, or add an entry for the
# space. A new space added to CONFLUENCE_SPACES alone gets none of them. An entry for a
# space that is not on CONFLUENCE_SPACES grants nothing.
#
#   Entry                            Space name
#   5447614474:create,edit,comment   Product Management & QMS
#   5415796780:create,edit,comment   Counselling
CONFLUENCE_SPACE_GRANTS="5447614474:create,edit,comment 5415796780:create,edit,comment"

# confluence_space_grants <id> <grant>. True iff <id> is the id of a space on
# CONFLUENCE_SPACES and its entry in CONFLUENCE_SPACE_GRANTS names <grant>.
confluence_space_grants() {
  local entry g
  confluence_space_id_allowed "$1" || return 1
  [[ "$2" =~ ^[a-z]+$ ]] || return 1
  for entry in $CONFLUENCE_SPACE_GRANTS; do
    [[ "$entry" == *:* && "${entry%%:*}" == "$1" ]] || continue
    entry="${entry#*:}"
    for g in ${entry//,/ }; do
      [[ "$g" == "$2" ]] && return 0
    done
  done
  return 1
}

# --- Content a session has read ---------------------------------------------------
# The tools that write to existing content name a content id and not a space, and a
# hook cannot ask Atlassian which space an id is in. The one place a hook sees an id
# beside its space is the response to a read. So confluence-space-check.sh records each
# read here, and mcp-policy-check.sh allows a write only to content the same session has
# read and found in a listed space.
#
# The record is a JSON Lines file. Each line carries session_id, content_id, type and
# space_id. The last line for a session and content id is the one that counts, so a
# later read that finds the content in another space withdraws the earlier one.
#
# The file sits beside the audit logs. A session that could write to it could grant
# itself any content id, so managed-settings.json denies the Edit and Write tools on
# that directory. Bash is kept out of it by the sandbox's write list.
confluence_seen_file() {
  printf '%s' "$HOME/.claude/debug/confluence-seen.jsonl"
}

# confluence_seen_record <session_id> <content_id> <type> <space_id>. Appends one line.
# False, with nothing written, unless every field has the shape expected of it. The
# space is not checked against CONFLUENCE_SPACES here, because a read that lands in an
# unlisted space must be recorded too, to withdraw an earlier record.
confluence_seen_record() {
  local sid="$1" id="$2" type="$3" space="$4" f
  [[ -n "$sid" ]] || return 1
  [[ "$id" =~ ^[0-9]+$ && "$space" =~ ^[0-9]+$ && "$type" =~ ^[a-z_]+$ ]] || return 1
  f="$(confluence_seen_file)"
  mkdir -p "$(dirname "$f")" 2>/dev/null || return 1
  jq -cn --arg s "$sid" --arg i "$id" --arg t "$type" --arg p "$space" \
    '{session_id: $s, content_id: $i, type: $t, space_id: $p}' >> "$f" 2>/dev/null
}

# confluence_seen_space <session_id> <content_id> <type>... True iff the last record for
# this session and content id puts it in a space that is on CONFLUENCE_SPACES now, with
# one of the given types. When true, the id of that space is printed, for the caller to
# check against CONFLUENCE_SPACE_GRANTS. A missing file, an empty session id, an id that
# is not all digits and a line that is not JSON all end in false, with nothing printed.
confluence_seen_space() {
  local sid="$1" id="$2" f last type space t
  shift 2
  [[ -n "$sid" && "$id" =~ ^[0-9]+$ ]] || return 1
  f="$(confluence_seen_file)"
  [[ -r "$f" ]] || return 1
  last="$(jq -rR --arg s "$sid" --arg i "$id" '
    fromjson? | select(type == "object" and .session_id == $s and .content_id == $i)
    | "\(.type) \(.space_id)"' "$f" 2>/dev/null | tail -n 1)"
  [[ -n "$last" ]] || return 1
  type="${last%% *}"
  space="${last#* }"
  confluence_space_id_allowed "$space" || return 1
  for t in "$@"; do
    if [[ "$t" == "$type" ]]; then
      printf '%s' "$space"
      return 0
    fi
  done
  return 1
}

# confluence_seen_ok <session_id> <content_id> <type>... The same test with nothing
# printed, for a call that needs only read access to the space.
confluence_seen_ok() {
  confluence_seen_space "$@" >/dev/null
}
