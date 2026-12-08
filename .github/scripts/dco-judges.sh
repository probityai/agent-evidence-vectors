#!/usr/bin/env bash
# Name every branch whose copy of dco-check.sh could judge a pull request more
# leniently than the default branch's does.
#
# dco.yml checks out the base branch's dco-check.sh and runs it. Since the
# script refuses a base other than the default branch (base_is_default), a
# branch whose copy holds that refusal, or that holds no copy at all (the
# workflow's self-test step then fails), cannot pass a pull request into it.
# A branch that still carries an older copy can: an older dco.yml chosen by a
# pull request's head runs that copy and posts its verdict on the head commit.
# So every branch tip must carry no dco-check.sh, or a blob the default
# branch's first-parent history has held since the refusal landed.
#
# The allowlist is computed from a full clone of the default branch (the
# current directory): S is the oldest first-parent commit whose dco-check.sh
# contains the line `base_is_default() {`, and the allowlist is the script's
# blob at S and at every later first-parent commit that changed it. With no
# such commit the sweep cannot judge anything and exits 2.
#
# Usage:
#   dco-judges.sh OWNER/REPO   sweep every branch (needs gh and jq,
#                              authenticated through GH_TOKEN, run in a full
#                              clone of the default branch)
#   dco-judges.sh --selftest   run the allowlist rule against fixtures
#
# Exit status: 0 every tip is allowed; 1 at least one tip carries a script not
# on the allowlist (each is named in an ::error:: line); 2 the sweep could not
# read something it needs, so nothing was judged. A failed read is never taken
# for an empty answer.

set -uo pipefail

SCRIPT_PATH=.github/scripts/dco-check.sh
MARKER='base_is_default() {'
BATCH=40

# allowlist_from_git: the allowed blob ids, one per line, from the default
# branch's first-parent history in the current directory. Exit 2 when the
# history holds no script with the refusal, or git fails.
allowlist_from_git() {
  local commits c s="" blob
  commits=$(git log --first-parent --reverse --format=%H HEAD -- "$SCRIPT_PATH") || return 2
  for c in $commits; do
    if [ -z "$s" ]; then
      if git show "$c:$SCRIPT_PATH" 2>/dev/null | grep -qF -- "$MARKER"; then s=$c; else continue; fi
    fi
    # A commit that deleted the script has no blob; ABSENT is allowed anyway.
    if blob=$(git rev-parse --verify --quiet "$c:$SCRIPT_PATH"); then
      printf '%s\n' "$blob"
    fi
  done
  if [ -z "$s" ]; then
    echo "::error::no first-parent commit on the default branch has a $SCRIPT_PATH containing '$MARKER'; nothing was judged" >&2
    return 2
  fi
  echo "allowlist starts at $s" >&2
}

# list_branches REPO: every branch as "name<TAB>sha", paginated. A failed page
# fails the whole read.
list_branches() {
  gh api --paginate "repos/$1/branches?per_page=100" --jq '.[] | [.name, .commit.sha] | @tsv'
}

# graphql_blobs REPO SHA...: the raw GraphQL answer for one batch of tips. For
# tip j, alias c<j> proves the commit exists and s<j> is the script's blob (null
# when the tip has no script).
graphql_blobs() {
  local repo=$1 owner name q="" j=0 sha
  shift
  owner=${repo%%/*} name=${repo#*/}
  for sha in "$@"; do
    q+="c$j: object(oid: \"$sha\") { oid } s$j: object(expression: \"$sha:$SCRIPT_PATH\") { oid } "
    j=$((j + 1))
  done
  gh api graphql -f "query=query { repository(owner: \"$owner\", name: \"$name\") { $q} }"
}

# parse_blobs COUNT: read one GraphQL answer on stdin and print one blob id per
# tip (or ABSENT), in order. Exit 2 when the answer is not JSON, carries
# errors, lacks an alias, or names a tip that does not exist.
parse_blobs() {
  jq -r --argjson n "$1" '
    if (.errors // null) != null then error("the answer carries errors") else . end
    | .data.repository as $r
    | if ($r | type) != "object" then error("no repository") else . end
    | range(0; $n) as $j
    | if ($r | has("c\($j)") and has("s\($j)")) | not then error("alias \($j) is missing")
      elif $r["c\($j)"] == null then error("tip \($j) is not a commit")
      elif $r["s\($j)"] == null then "ABSENT"
      elif ($r["s\($j)"].oid | type) != "string" then error("blob \($j) has no id")
      else $r["s\($j)"].oid end' 2>/dev/null
}

# norm ID: lower case, surrounding white space removed.
norm() {
  local v=$1
  v=${v,,}
  v=${v#"${v%%[![:space:]]*}"}
  v=${v%"${v##*[![:space:]]}"}
  printf '%s' "$v"
}

# judge DEFAULT ALLOWLIST BRANCHES BLOBS: BRANCHES is "name<TAB>sha" lines,
# BLOBS one blob id (or ABSENT) per branch in the same order. Print an
# ::error:: line per tip whose blob is not allowed. Exit 1 on a finding, 2 when
# the input is malformed or the default branch is not listed.
judge() {
  local default=$1 allow_text=$2 branches=$3 blobs=$4 name sha blob findings=0 seen_default=0 n_b n_s
  declare -A allow=()
  local a
  while IFS= read -r a; do
    a=$(norm "$a")
    [ -n "$a" ] || continue
    [[ "$a" =~ ^[0-9a-f]{40}$ ]] || { echo "::error::allowlist entry '$a' is not a blob id; nothing was judged" >&2; return 2; }
    allow[$a]=1
  done <<<"$allow_text"
  [ "${#allow[@]}" -gt 0 ] || { echo "::error::the allowlist is empty; nothing was judged" >&2; return 2; }
  n_b=$(grep -c '' <<<"$branches")
  n_s=$(grep -c '' <<<"$blobs")
  if [ -z "$branches" ] || [ "$n_b" != "$n_s" ]; then
    echo "::error::$n_b branches and $n_s blob answers; nothing was judged" >&2
    return 2
  fi
  local -a oids
  mapfile -t oids <<<"$blobs"
  local i=0
  while IFS=$'\t' read -r name sha; do
    if [ -z "$name" ] || ! [[ "$sha" =~ ^[0-9a-f]{40}$ ]]; then
      echo "::error::branch row $((i + 1)) ('$name', '$sha') is malformed; nothing was judged" >&2
      return 2
    fi
    [ "$name" = "$default" ] && seen_default=1
    blob=$(norm "${oids[$i]}")
    # norm lowered ABSENT to absent.
    if [ "$blob" != absent ] && [ -z "${allow[$blob]:-}" ]; then
      echo "::error::branch $name at $sha carries dco-check.sh blob $blob, which can judge a pull request more leniently than $default; delete or update it"
      findings=$((findings + 1))
    fi
    i=$((i + 1))
  done <<<"$branches"
  if [ "$seen_default" != 1 ]; then
    echo "::error::the branch list does not name the default branch '$default', so it is incomplete; nothing was judged" >&2
    return 2
  fi
  if [ "$findings" -gt 0 ]; then
    echo "$findings of $i branch tips carry a dco-check.sh that is not on the default branch's allowlist"
    return 1
  fi
  echo "all $i branch tips carry no dco-check.sh or one on the default branch's allowlist"
}

sweep() {
  local repo=$1 default=$2 allow branches shas blobs="" chunk out
  allow=$(allowlist_from_git) || return 2
  if ! branches=$(list_branches "$repo"); then
    echo "::error::could not list the branches of $repo; nothing was judged" >&2
    return 2
  fi
  [ -n "$branches" ] || { echo "::error::$repo lists no branches; nothing was judged" >&2; return 2; }
  mapfile -t shas < <(cut -f2 <<<"$branches")
  local i
  for ((i = 0; i < ${#shas[@]}; i += BATCH)); do
    chunk=("${shas[@]:i:BATCH}")
    if ! out=$(graphql_blobs "$repo" "${chunk[@]}" | parse_blobs "${#chunk[@]}"); then
      echo "::error::could not read the script blobs of branches $((i + 1)) to $((i + ${#chunk[@]})); nothing was judged" >&2
      return 2
    fi
    blobs+="$out"$'\n'
  done
  judge "$default" "$allow" "$branches" "${blobs%$'\n'}"
}

selftest() {
  local failed=0
  local A=1111111111111111111111111111111111111111 B=2222222222222222222222222222222222222222
  local OLD=efb7e290aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  local T1=0123456789abcdef0123456789abcdef01234567 T2=89abcdef0123456789abcdef0123456789abcdef
  jexpect() {
    local want=$1 want_text=$2 label=$3 got out
    shift 3
    out=$(judge "$@" 2>&1)
    got=$?
    if [ "$got" = "$want" ] && [[ "$out" == *"$want_text"* ]]; then echo "ok    $label"
    else echo "FAIL  $label: expected status $want and '$want_text', got $got: $out"; failed=1; fi
  }
  jexpect 0 "all 3 branch tips" "every tip allowed, ABSENT included" \
    main "$A"$'\n'"$B" "main"$'\t'"$T1"$'\n'"x"$'\t'"$T2"$'\n'"badges"$'\t'"$T2" "$A"$'\n'"$B"$'\n'"ABSENT"
  jexpect 1 "branch old/lane at $T2 carries dco-check.sh blob $OLD" "a tip on an older script is named" \
    main "$A" "main"$'\t'"$T1"$'\n'"old/lane"$'\t'"$T2" "$A"$'\n'"$OLD"
  jexpect 1 "branch gh-readonly-queue/main/pr-5-$T1 at" "a stale queue branch is judged like any other" \
    main "$A" "main"$'\t'"$T1"$'\n'"gh-readonly-queue/main/pr-5-$T1"$'\t'"$T2" "$A"$'\n'"$OLD"
  jexpect 0 "all 2 branch tips" "a blob id in upper case with white space is normalised" \
    main "$A" "main"$'\t'"$T1"$'\n'"x"$'\t'"$T2" "$A"$'\n'"  ${A^^} "
  jexpect 1 "carries dco-check.sh blob 3333333333333333333333333333333333333333" "an unknown blob is named" \
    main "$A" "main"$'\t'"$T1"$'\n'"x"$'\t'"$T2" "$A"$'\n'" 3333333333333333333333333333333333333333"
  jexpect 2 "nothing was judged" "an empty branch list is not a pass" \
    main "$A" "" ""
  jexpect 2 "does not name the default branch" "a list without the default branch is incomplete" \
    main "$A" "x"$'\t'"$T2" "$A"
  jexpect 2 "nothing was judged" "fewer blob answers than branches" \
    main "$A" "main"$'\t'"$T1"$'\n'"x"$'\t'"$T2" "$A"
  jexpect 2 "malformed" "an abbreviated tip sha" \
    main "$A" "main"$'\t'"${T1:0:12}" "$A"
  jexpect 2 "the allowlist is empty" "an empty allowlist" \
    main "" "main"$'\t'"$T1" "ABSENT"

  # parse_blobs: a missing alias, a missing commit, errors and junk all fail.
  pexpect() {
    local want=$1 n=$2 json=$3 label=$4 got out
    out=$(parse_blobs "$n" <<<"$json")
    got=$?
    [ "$got" != 0 ] && got=2
    if [ "$want" = 2 ] && [ "$got" = 2 ]; then echo "ok    $label"
    elif [ "$want" != 2 ] && [ "$got" = 0 ] && [ "$out" = "$want" ]; then echo "ok    $label"
    else echo "FAIL  $label: expected $want, got status $got '$out'"; failed=1; fi
  }
  pexpect "$A"$'\n'"ABSENT" 2 "{\"data\":{\"repository\":{\"c0\":{\"oid\":\"$T1\"},\"s0\":{\"oid\":\"$A\"},\"c1\":{\"oid\":\"$T2\"},\"s1\":null}}}" \
    "a blob and an absent script"
  pexpect 2 2 "{\"data\":{\"repository\":{\"c0\":{\"oid\":\"$T1\"},\"s0\":{\"oid\":\"$A\"}}}}" \
    "an answer missing an alias"
  pexpect 2 1 "{\"data\":{\"repository\":{\"c0\":null,\"s0\":null}}}" \
    "a tip that is not a commit is not an absent script"
  pexpect 2 1 "{\"errors\":[{\"message\":\"rate limited\"}],\"data\":{\"repository\":{\"c0\":{\"oid\":\"$T1\"},\"s0\":null}}}" \
    "an answer with errors"
  pexpect 2 1 "{\"data\":{\"repository\":null}}" "no repository"
  pexpect 2 1 "not json" "an unreadable answer"

  # sweep: a reader that fails, even after printing a good page, fails the run.
  sexpect() {
    local want=$1 label=$2 got
    shift 2
    (
      allowlist_from_git() { echo "$A"; }
      list_branches() {
        case "$LIST" in
          good) printf 'main\t%s\n' "$T1" ;;
          fail-after-page) printf 'main\t%s\n' "$T1"; return 1 ;;
          fail) return 1 ;;
          empty) : ;;
        esac
      }
      graphql_blobs() { printf '{"data":{"repository":{"c0":{"oid":"%s"},"s0":{"oid":"%s"}}}}' "$T1" "$A"; }
      sweep owner/repo main >/dev/null 2>&1
    )
    got=$?
    if [ "$got" = "$want" ]; then echo "ok    $label"; else echo "FAIL  $label: expected status $want, got $got"; failed=1; fi
  }
  LIST=good sexpect 0 "a sweep that reads one good page passes (control)"
  LIST=fail-after-page sexpect 2 "a failed page after a good one fails the sweep"
  LIST=fail sexpect 2 "a failed first page fails the sweep"
  LIST=empty sexpect 2 "an empty branch list fails the sweep"

  allow_selftest || failed=1
  return "$failed"
}

# allowlist_from_git on a fixture history: the blobs from the first commit with
# the refusal onward, never an older one, and exit 2 when no commit has it.
allow_selftest() {
  local dir failed=0 got want
  dir=$(mktemp -d) || return 1
  (
    set -e
    cd "$dir"
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
    c() { git -c user.name=A -c user.email=a@example.org "$@"; }
    git init -q -b main .
    mkdir -p .github/scripts
    printf 'old judge\n' >"$SCRIPT_PATH"; git add .; c commit -q -m old
    git tag nomarker
    printf 'judge\nbase_is_default() {\n}\n' >"$SCRIPT_PATH"; c commit -q -am r4
    printf 'other\n' >other; git add other; c commit -q -m unrelated
    printf 'judge 2\nbase_is_default() {\n}\n' >"$SCRIPT_PATH"; c commit -q -am later
  ) || { rm -rf "$dir"; echo "FAIL  allowlist fixture could not be built"; return 1; }
  want=$(cd "$dir" && git rev-parse HEAD~2:"$SCRIPT_PATH" && git rev-parse HEAD:"$SCRIPT_PATH")
  got=$(cd "$dir" && allowlist_from_git 2>/dev/null)
  if [ "$got" = "$want" ]; then echo "ok    the allowlist starts at the refusal and keeps every later script"
  else echo "FAIL  allowlist: expected '$want', got '$got'"; failed=1; fi
  (cd "$dir" && git checkout -q nomarker && allowlist_from_git >/dev/null 2>&1)
  got=$?
  if [ "$got" = 2 ]; then echo "ok    a history with no refusal judges nothing (exit 2)"
  else echo "FAIL  no-refusal history: expected status 2, got $got"; failed=1; fi
  rm -rf "$dir"
  return "$failed"
}

case "${1:-}" in
  --selftest) selftest ;;
  "") echo "usage: dco-judges.sh OWNER/REPO | --selftest" >&2; exit 2 ;;
  *)
    if [ -z "${DCO_DEFAULT_BRANCH:-}" ]; then
      echo "::error::DCO_DEFAULT_BRANCH is not set; nothing was judged" >&2
      exit 2
    fi
    sweep "$1" "$DCO_DEFAULT_BRANCH"
    ;;
esac
