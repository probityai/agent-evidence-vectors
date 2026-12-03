#!/usr/bin/env bash
# Developer Certificate of Origin check for one pull request.
#
# Every commit the pull request adds must carry a trailer of the form
#
#     Signed-off-by: Full Name <email>
#
# whose email is the commit author's email (compared without regard to case).
# CONTRIBUTING.md says what the sign-off certifies and how to add one.
#
# Exemptions rest only on facts the commit's author cannot set. The GitHub
# login of a commit's author is not such a fact: GitHub derives it from the
# author email, and git lets anyone write any email, including a maintainer's
# or a bot's noreply address. So which exemptions apply depends first on where
# the pull request's head branch lives, which GitHub reports from the account
# that pushed it:
#
# A pull request from a branch of this repository (head repository id equal to
# the base repository id; only someone with write access can push there) does
# not ask for a sign-off on
#
#   - merge commits;
#   - commits whose author login is a GitHub bot account (ends in "[bot]");
#   - commits by a maintainer: a login listed in DCO_MAINTAINERS (space
#     separated, set in the workflow on the base branch), or the pull request's
#     own author when GitHub reports that author as an owner, member or
#     collaborator. Maintainers license their own work under the repository
#     licence by publishing it;
#   - history imported from another public repository: every commit reachable
#     from the second parent of a merge whose subject is
#     "chore(<dir>): import <owner>/<repo> with its history" and whose author
#     is a maintainer (scripts/consolidation/repo_import.py writes that merge).
#
# The login is trusted there because the person who pushed the branch has
# write access and answers for every commit on it, whoever it names.
#
# A pull request from any other repository (a fork, or a head repository
# GitHub no longer reports) is judged on the trailer alone: no login, author,
# association or subject exempts anything. The one exemption left is a merge
# commit whose tree is exactly the tree git computes when it merges the
# commit's two parents, which `git merge-tree --write-tree` recomputes from the
# commits themselves; such a merge adds no change of its own. A merge that
# carries anything else (a conflict resolution or an extra change) needs a
# sign-off like any other commit.
#
# The commits are read with git from the pull request's head ref, which the
# script fetches, so a pull request of any size is checked (the pulls API
# lists at most 250 commits). Nothing from the pull request is run.
#
# Usage:
#   dco-check.sh OWNER/REPO PR_NUMBER   check a pull request (needs gh and jq,
#                                       authenticated through GH_TOKEN)
#   dco-check.sh --selftest             run the sign-off rule against fixtures
#
# Exit status: 0 every commit passes; 1 at least one commit lacks a valid
# sign-off; 2 the check could not run, so nothing was verified.

set -uo pipefail

# has_signoff EMAIL MESSAGE: succeed when MESSAGE has a Signed-off-by trailer
# naming EMAIL.
has_signoff() {
  local want
  want=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  [ -n "$want" ] || return 1
  printf '%s\n' "$2" | tr '[:upper:]' '[:lower:]' | awk -v want="<$want>" '
    /^signed-off-by: [^<]*[^<[:space:]][^<]* <[^>]+>[[:space:]]*$/ {
      sub(/[[:space:]]+$/, "")
      if (substr($0, length($0) - length(want) + 1) == want) found = 1
    }
    END { exit found ? 0 : 1 }'
}

selftest() {
  local failed=0
  expect() {
    local verdict=$1 email=$2 message=$3 label=$4 got=fail
    if has_signoff "$email" "$message"; then got=pass; fi
    if [ "$got" = "$verdict" ]; then
      echo "ok    $label"
    else
      echo "FAIL  $label: expected $verdict, got $got"
      failed=1
    fi
  }
  expect pass a@example.org $'Fix a typo\n\nSigned-off-by: Ada Lovelace <a@example.org>' \
    "trailer naming the author"
  expect pass A@Example.org $'Fix\n\nSigned-off-by: Ada Lovelace <a@EXAMPLE.org>  ' \
    "case and trailing space are ignored"
  expect pass a@example.org $'Fix\n\nCo-authored-by: B <b@example.org>\nSigned-off-by: Ada <a@example.org>' \
    "one of several trailers"
  expect fail a@example.org $'Fix a typo' \
    "no trailer"
  expect fail a@example.org $'Fix\n\nSigned-off-by: Bob Jones <b@example.org>' \
    "trailer naming someone else"
  expect fail a@example.org $'Fix\n\nSigned-off-by: <a@example.org>' \
    "trailer without a name"
  expect fail a@example.org $'Fix\n\nSigned-off-by: Ada <xa@example.org>' \
    "an email that only ends with the author email"
  expect fail a@example.org $'Fix\n\n  Signed-off-by: Ada <a@example.org>' \
    "an indented line is not a trailer"
  expect fail a@example.org $'Fix\n\nsigned-off-by Ada <a@example.org>' \
    "missing colon"
  expect fail "" $'Fix\n\nSigned-off-by: Ada <>' \
    "an author with no email"
  import_selftest || failed=1
  head_selftest || failed=1
  origin_selftest || failed=1
  exempt_selftest || failed=1
  merge_selftest || failed=1
  return "$failed"
}

# Where the head branch lives: the repository ids decide, never a name, and
# anything unreadable is a fork or a refusal, never this repository.
origin_selftest() {
  local failed=0
  oexpect() {
    local want=$1 json=$2 label=$3 got rc
    got=$(same_repo_of "owner/repo" "$json" 2>/dev/null)
    rc=$?
    [ "$rc" = 2 ] && got=refused
    if [ "$got" = "$want" ]; then echo "ok    $label"; else echo "FAIL  $label: expected $want, got $got"; failed=1; fi
  }
  oexpect 1 '{"base":{"repo":{"id":7,"full_name":"owner/repo"}},"head":{"repo":{"id":7,"full_name":"owner/repo"}}}' \
    "a branch of this repository"
  oexpect 1 '{"base":{"repo":{"id":7,"full_name":"Owner/Repo"}},"head":{"repo":{"id":7,"full_name":"OWNER/REPO"}}}' \
    "the name's case does not matter, the id decides"
  oexpect 0 '{"base":{"repo":{"id":7,"full_name":"owner/repo"}},"head":{"repo":{"id":8,"full_name":"owner/repo"}}}' \
    "a fork that took this repository's name is a fork"
  oexpect 0 '{"base":{"repo":{"id":7,"full_name":"owner/repo"}},"head":{"repo":null}}' \
    "a deleted head repository is a fork"
  oexpect 0 '{"base":{"repo":{"id":7,"full_name":"owner/repo"}},"head":{}}' \
    "a head with no repository is a fork"
  oexpect 0 '{"base":{"repo":{"id":7,"full_name":"owner/repo"}},"head":{"repo":{"id":"7","full_name":"owner/repo"}}}' \
    "a head id that is a string, not a number, is a fork"
  oexpect 0 '{"base":{"repo":{"id":7,"full_name":"owner/repo"}},"head":{"repo":{"id":7.0,"full_name":"owner/repo"}}}' \
    "a fractional head id is a fork"
  oexpect refused '{"base":{"repo":{"id":0,"full_name":"owner/repo"}},"head":{"repo":{"id":0,"full_name":"owner/repo"}}}' \
    "a zero base id is refused"
  oexpect refused '{"base":{"repo":null},"head":{"repo":null}}' \
    "a missing base repository is refused"
  oexpect refused '{"base":{"repo":{"id":7,"full_name":"other/repo"}},"head":{"repo":{"id":7,"full_name":"other/repo"}}}' \
    "a base that is not the repository asked for is refused"
  oexpect refused 'not json' \
    "an unreadable answer is refused"
  return "$failed"
}

# The exemption table: the same commits that are exempt on a branch of this
# repository are judged on their trailer on a fork.
exempt_selftest() {
  local failed=0
  eexpect() {
    local want=$1 label=$2 got
    shift 2
    if got=$(DCO_MAINTAINERS="maint other" exempt_reason "$@"); then :; else got=none; fi
    case "$want" in
      none) [ "$got" = none ] ;;
      *) [ "$got" != none ] ;;
    esac && { echo "ok    $label"; return; }
    echo "FAIL  $label: expected $want, got '$got'"
    failed=1
  }
  #       want   label                                                        same parents clean login               pr_author pr_maint
  eexpect exempt "same repo: a merge commit"                                    1 2 0 someone "" 0
  eexpect exempt "same repo: a bot login"                                       1 1 0 "github-actions[bot]" "" 0
  eexpect exempt "same repo: a listed maintainer"                               1 1 0 maint "" 0
  eexpect exempt "same repo: the maintainer who opened the pull request"         1 1 0 alice alice 1
  eexpect none   "same repo: the author of a pull request opened by a non-member" 1 1 0 alice alice 0
  eexpect none   "same repo: a login that only contains a maintainer's"         1 1 0 maintx "" 0
  eexpect none   "same repo: a value spanning two listed names"                1 1 0 "maint other" "" 0
  eexpect none   "same repo: an empty login"                                    1 1 0 "" "" 1
  eexpect none   "fork: a forged maintainer login"                              0 1 0 maint "" 0
  eexpect none   "fork: a forged bot login"                                     0 1 0 "dependabot[bot]" "" 0
  eexpect none   "fork: the pull request's maintainer author"                   0 1 0 alice alice 1
  eexpect none   "fork: a merge that carries its own change"                    0 2 0 maint "" 1
  eexpect none   "fork: an octopus merge"                                       0 3 1 maint "" 1
  eexpect exempt "fork: a merge whose tree is the clean merge of its parents"   0 2 1 someone "" 0
  eexpect none   "an unknown origin value is a fork"                            x 1 0 maint "" 1
  return "$failed"
}

# merge_is_clean recomputes a merge from its parents: a plain merge passes, a
# merge that adds a file or resolves a conflict its own way does not.
merge_selftest() {
  local dir failed=0 rc
  dir=$(mktemp -d) || return 1
  (
    set -e
    cd "$dir"
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
    c() { git -c user.name=A -c user.email=a@example.org "$@"; }
    git init -q -b main .
    printf 'one\n' >f; git add f; c commit -q -m base
    git checkout -q -b side; printf 'side\n' >g; git add g; c commit -q -m side
    git checkout -q main; printf 'main\n' >h; git add h; c commit -q -m main
    c merge -q --no-edit side; git update-ref refs/tags/clean HEAD
    git reset -q --hard clean~1
    c merge -q --no-commit side >/dev/null 2>&1; printf 'extra\n' >evil; git add evil; c commit -q -m "Merge side"; git update-ref refs/tags/evil HEAD
    git checkout -q -b c1 main~1; printf 'x\n' >f; c commit -q -am x
    git checkout -q -b c2 main~1; printf 'y\n' >f; c commit -q -am y
    c merge -q --no-edit c1 >/dev/null 2>&1 || true
    printf 'x and y\n' >f; git add f; c commit -q --no-edit; git update-ref refs/tags/conflict HEAD
    git checkout -q main; c merge -q --no-edit --allow-unrelated-histories "$(c commit-tree -m orphan "$(git hash-object -t tree /dev/null)")" >/dev/null 2>&1; git update-ref refs/tags/unrelated HEAD
  ) || { rm -rf "$dir"; echo "FAIL  merge fixture could not be built"; return 1; }
  mexpect() {
    local want=$1 ref=$2 label=$3
    (cd "$dir" && merge_is_clean "$(git rev-parse "$ref")")
    rc=$?
    if [ "$rc" = "$want" ]; then echo "ok    $label"; else echo "FAIL  $label: expected status $want, got $rc"; failed=1; fi
  }
  mexpect 0 clean "a plain merge is the clean merge of its parents"
  mexpect 1 evil "a merge that adds a file is not"
  mexpect 1 conflict "a merge that resolves a conflict is not"
  mexpect 0 unrelated "a clean merge of unrelated histories is"
  mexpect 1 'clean~1' "a commit with one parent is not a clean merge"
  rm -rf "$dir"
  return "$failed"
}

# A maintainer's import merge exempts the history behind its second parent and
# nothing else; the same merge by someone else exempts nothing.
import_selftest() {
  local dir got want
  dir=$(mktemp -d) || return 1
  (
    set -e
    cd "$dir"
    git init -q -b main .
    git -c user.name=A -c user.email=a@example.org commit -q --allow-empty -m base
    git checkout -q --orphan src
    git -c user.name=B -c user.email=b@example.org commit -q --allow-empty -m "imported, unsigned"
    git checkout -q main
    git -c user.name=A -c user.email=a@example.org merge -q --allow-unrelated-histories --no-edit src       -m "chore(packages/x): import owner/x with its history"
    git -c user.name=C -c user.email=c@example.org commit -q --allow-empty -m "new, unsigned"
  ) || { rm -rf "$dir"; echo "FAIL  import fixture could not be built"; return 1; }
  commit_login() { if [ "$(git log -1 --format=%ae "$1")" = a@example.org ]; then echo maint; else echo other; fi; }
  want=$(git -C "$dir" rev-parse src)
  got=$(cd "$dir" && DCO_MAINTAINERS=maint imported_commits 1 main~2 main 2>/dev/null)
  if [ "$got" = "$want" ]; then echo "ok    a maintainer's import merge exempts its imported history"
  else echo "FAIL  import exemption: expected $want, got '$got'"; rm -rf "$dir"; return 1; fi
  got=$(cd "$dir" && DCO_MAINTAINERS=someone imported_commits 1 main~2 main 2>/dev/null)
  if [ -z "$got" ]; then echo "ok    an import merge by a non-maintainer exempts nothing"
  else echo "FAIL  a non-maintainer import merge exempted '$got'"; rm -rf "$dir"; return 1; fi
  # On a fork the author's login is never read: the merge's email can name
  # a maintainer, so the same merge exempts nothing there.
  got=$(cd "$dir" && DCO_MAINTAINERS=maint imported_commits 0 main~2 main 2>/dev/null)
  rm -rf "$dir"
  if [ -z "$got" ]; then echo "ok    a maintainer's import merge on a fork exempts nothing"
  else echo "FAIL  an import merge on a fork exempted '$got'"; return 1; fi
}

# The head binding: a run judges only the head it reports on.
head_selftest() {
  local a b failed=0
  a=0123456789abcdef0123456789abcdef01234567
  b=89abcdef0123456789abcdef0123456789abcdef
  hexpect() {
    local verdict=$1 want=$2 got=$3 label=$4 res=fail
    if head_matches "$want" "$got"; then res=pass; fi
    if [ "$res" = "$verdict" ]; then echo "ok    $label"; else echo "FAIL  $label: expected $verdict, got $res"; failed=1; fi
  }
  hexpect pass "" "$a" "no expected head (merge queue) binds nothing"
  hexpect pass "$a" "$a" "the expected head"
  hexpect fail "$a" "$b" "a newer head is refused"
  hexpect fail "${a^^}" "$a" "an upper-case expected head is refused"
  hexpect fail "${a:0:12}" "$a" "an abbreviated expected head is refused"
  hexpect fail " $a" "$a" "a padded expected head is refused"
  hexpect fail "$a" "" "an empty actual head is refused"
  hexpect fail "$a" "$a " "a padded actual head is refused"
  return "$failed"
}

IMPORT_SUBJECT='^chore\([^)]+\): import [A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+ with its history$'

# commit_login SHA: the GitHub login of a commit's author, or "" when none.
commit_login() {
  gh api "repos/$DCO_REPO/commits/$1" --jq '.author.login // ""'
}

# head_matches EXPECTED ACTUAL: succeed when no head is expected, or when
# ACTUAL is exactly the expected 40-hex commit. The workflow passes the head it
# reports on as DCO_EXPECT_HEAD, so a verdict read after a newer push never
# lands on the older head. An expected value that is not a full lowercase sha
# never matches.
head_matches() {
  [ -z "$1" ] && return 0
  [[ "$1" =~ ^[0-9a-f]{40}$ ]] && [ "$1" = "$2" ]
}

# is_maintainer LOGIN: LOGIN is a well-formed GitHub login listed in
# DCO_MAINTAINERS. A value with a space or any other character no login has
# never matches, so it cannot span two listed names.
is_maintainer() {
  local maintainers=" ${DCO_MAINTAINERS:-} "
  [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9-]*$ ]] && [[ "$maintainers" == *" $1 "* ]]
}

# same_repo_of REPO PR_JSON: print 1 when the pull request's head branch lives
# in this repository (head repository id equal to the base repository id) and
# 0 otherwise, including a head repository GitHub no longer reports. Only
# someone with write access can push a branch here, which a fork's author
# cannot fake; the ids are compared, never the names. Exit 2 when the base is
# not REPO or its id is unreadable: nothing is then decided.
same_repo_of() {
  local repo=$1 json=$2 out base_id base_name head_id
  if ! out=$(jq -r '[(.base.repo.id // "" | tostring),
                     (.base.repo.full_name // "" | ascii_downcase),
                     (.head.repo.id | if type == "number" then tostring else "" end)] | @tsv' <<<"$json" 2>/dev/null); then
    echo "::error::could not read the pull request's repositories; nothing was verified" >&2
    return 2
  fi
  IFS=$'\t' read -r base_id base_name head_id <<<"$out"
  if ! [[ "$base_id" =~ ^[1-9][0-9]*$ ]] || [ "$base_name" != "${repo,,}" ]; then
    echo "::error::the pull request's base repository ('$base_name', id '$base_id') is not $repo; nothing was verified" >&2
    return 2
  fi
  if [ "$head_id" = "$base_id" ]; then echo 1; else echo 0; fi
}

# exempt_reason SAME_REPO PARENTS CLEAN_MERGE LOGIN PR_AUTHOR PR_MAINTAINER:
# print why a commit needs no sign-off and succeed, or fail when it needs one.
# SAME_REPO is 1 only for a branch of this repository; any other value is a
# fork. CLEAN_MERGE is 1 when merge_is_clean held for the commit. LOGIN is the
# author login GitHub derives from the author email, which the author sets, so
# it is consulted only when SAME_REPO is 1.
exempt_reason() {
  local same=$1 parents=$2 clean=$3 login=$4 pr_author=$5 pr_maint=$6
  if [ "$same" = 1 ]; then
    if [ "$parents" -gt 1 ]; then echo "merge commit"; return 0; fi
    if [[ "$login" =~ ^[A-Za-z0-9][A-Za-z0-9-]*\[bot\]$ ]]; then echo "bot account $login"; return 0; fi
    if is_maintainer "$login"; then echo "maintainer $login"; return 0; fi
    if [ "$pr_maint" = 1 ] && [ -n "$login" ] && [ "$login" = "$pr_author" ]; then
      echo "maintainer $login (the pull request's author)"; return 0
    fi
    return 1
  fi
  if [ "$parents" = 2 ] && [ "$clean" = 1 ]; then
    echo "merge commit whose tree is the clean merge of its parents"; return 0
  fi
  return 1
}

# merge_is_clean SHA: succeed when SHA has exactly two parents and its tree is
# the tree git computes when it merges them, so the merge adds no change of its
# own. Fail (1) for any other commit; exit 2 when git could not compute it.
merge_is_clean() {
  local sha=$1 line parents tree rc
  line=$(git rev-list --parents -n 1 "$sha") || return 2
  read -r -a parents <<<"$line"
  [ "${#parents[@]}" = 3 ] || return 1
  tree=$(git merge-tree --write-tree --allow-unrelated-histories "${parents[1]}" "${parents[2]}" 2>/dev/null)
  rc=$?
  [ "$rc" = 1 ] && return 1
  [ "$rc" = 0 ] || return 2
  [ "${tree%%$'\n'*}" = "$(git rev-parse "$sha^{tree}")" ]
}

# imported_commits SAME_REPO BASE HEAD: every commit reachable from the second
# parent of a maintainer-authored import merge in BASE..HEAD, one per line.
# On a fork (SAME_REPO not 1) it lists nothing: the merge's author login comes
# from an email the fork's author chose.
imported_commits() {
  local same=$1 base=$2 head=$3 merge subject login
  [ "$same" = 1 ] || return 0
  while read -r merge; do
    [ -n "$merge" ] || continue
    subject=$(git log -1 --format=%s "$merge")
    [[ "$subject" =~ $IMPORT_SUBJECT ]] || continue
    login=$(commit_login "$merge") || return 2
    if is_maintainer "$login"; then
      echo "import ${merge:0:12}  $subject (by $login)" >&2
      git rev-list "$merge^2" "^$base"
    else
      echo "::warning::${merge:0:12} looks like an import merge but its author '$login' is not a maintainer" >&2
    fi
  done < <(git rev-list --merges "$base..$head")
}

check_pr() {
  local repo=$1 pr=$2 pr_json pr_author association expected base head listed
  DCO_REPO=$repo
  # The API can trail a push by a few seconds, so a head that differs from the
  # expected one is read again before the run refuses (exit 2): a lag alone
  # never leaves a failed check on the current head.
  local attempt
  for attempt in 1 2 3 4; do
    if ! pr_json=$(gh api "repos/$repo/pulls/$pr"); then
      echo "::error::could not read pull request $repo#$pr; nothing was verified"
      return 2
    fi
    head_matches "${DCO_EXPECT_HEAD:-}" "$(jq -r '.head.sha' <<<"$pr_json")" && break
    [ "$attempt" -lt 4 ] && sleep "$((attempt * 5))"
  done
  pr_author=$(jq -r '.user.login' <<<"$pr_json")
  association=$(jq -r '.author_association' <<<"$pr_json")
  expected=$(jq -r '.commits' <<<"$pr_json")
  base=$(jq -r '.base.sha' <<<"$pr_json")
  head=$(jq -r '.head.sha' <<<"$pr_json")
  if ! head_matches "${DCO_EXPECT_HEAD:-}" "$head"; then
    echo "::error::$repo#$pr is at $head, not at $DCO_EXPECT_HEAD, the head this run reports on; nothing was verified"
    return 2
  fi
  if ! git fetch --quiet --no-tags origin "+refs/pull/$pr/head:refs/dco/head" "$base"; then
    echo "::error::could not fetch the commits of $repo#$pr; nothing was verified"
    return 2
  fi
  listed=$(git rev-list --count "$base..$head") || return 2
  if [ "$listed" != "$expected" ]; then
    echo "::error::$repo#$pr has $expected commits and git lists $listed between its base and head; nothing was verified"
    return 2
  fi

  local maintainer=0 same_repo
  case "$association" in OWNER | MEMBER | COLLABORATOR) maintainer=1 ;; esac
  same_repo=$(same_repo_of "$repo" "$pr_json") || return 2
  echo "pull request $repo#$pr by $pr_author ($association), $expected commits"
  if [ "$same_repo" = 1 ]; then
    echo "the head branch is in $repo: merge, bot, maintainer and import exemptions apply"
  else
    echo "the head branch is not in $repo: every commit is judged on its own sign-off"
    echo "(only a merge whose tree is the clean merge of its two parents is exempt)"
  fi

  local imported
  imported=$(imported_commits "$same_repo" "$base" "$head") || {
    echo "::error::could not read an import merge's author; nothing was verified"
    return 2
  }
  declare -A skip_import=()
  local sha
  for sha in $imported; do skip_import[$sha]=1; done
  echo "${#skip_import[@]} commit(s) are imported history"

  local failures=0 login email parents short line clean reason rc
  local -a ids
  while read -r sha; do
    short=${sha:0:12}
    if [ -n "${skip_import[$sha]:-}" ]; then
      continue
    fi
    if ! line=$(git rev-list --parents -n 1 "$sha"); then
      echo "::error::could not read the parents of $short; nothing was verified"
      return 2
    fi
    read -r -a ids <<<"$line"
    parents=$((${#ids[@]} - 1))
    clean=0 login=""
    if [ "$same_repo" = 1 ]; then
      if [ "$parents" -le 1 ] && ! login=$(commit_login "$sha"); then
        echo "::error::could not read the author of $short; nothing was verified"
        return 2
      fi
    elif [ "$parents" -gt 1 ]; then
      merge_is_clean "$sha"
      rc=$?
      if [ "$rc" = 0 ]; then clean=1
      elif [ "$rc" != 1 ]; then
        echo "::error::could not recompute the merge $short from its parents; nothing was verified"
        return 2
      fi
    fi
    if reason=$(exempt_reason "$same_repo" "$parents" "$clean" "$login" "$pr_author" "$maintainer"); then
      echo "skip  $short  $reason"
      continue
    fi
    email=$(git log -1 --format=%ae "$sha")
    if has_signoff "$email" "$(git log -1 --format=%B "$sha")"; then
      echo "ok    $short  signed off by $email"
    elif [ "$parents" -gt 1 ]; then
      echo "::error::merge $short changes more than merging its parents does and has no 'Signed-off-by: Name <$email>' trailer matching its author"
      failures=$((failures + 1))
    else
      echo "::error::commit $short has no 'Signed-off-by: Name <$email>' trailer matching its author"
      failures=$((failures + 1))
    fi
  done < <(git rev-list --reverse "$base..$head")

  if [ "$failures" -gt 0 ]; then
    echo "$failures commit(s) lack a sign-off. Add one with 'git commit --amend --signoff'"
    echo "(or 'git rebase --signoff' for several), then force-push the branch."
    return 1
  fi
  echo "every commit that needs a sign-off has one"
}

case "${1:-}" in
  --selftest) selftest ;;
  "") echo "usage: dco-check.sh OWNER/REPO PR_NUMBER | --selftest" >&2; exit 2 ;;
  *)
    if [ -z "${2:-}" ]; then
      echo "usage: dco-check.sh OWNER/REPO PR_NUMBER | --selftest" >&2
      exit 2
    fi
    check_pr "$1" "$2"
    ;;
esac
