#!/bin/sh
# curl, run again while the server is busy or unreachable, and only then. Usage:
#   curl-retry.sh <curl arguments ...>
# The policy is scripts/_fetch_retry.py's: connection faults, timeouts and HTTP 429,
# 500, 502, 503 and 504 are retried with full-jitter backoff, so the many jobs of one
# run do not come back together; a Retry-After header is the least wait; six attempts
# and 240 seconds of waiting are the bounds. Every other answer is curl's own result
# from the first attempt. Do not pass curl's --retry flags: they retry a 404.
#
# Standard output is held until the final attempt. An answer still busy after the last
# attempt exits non-zero even without --fail.
set -u

attempts=6
base=10
cap=90
budget=240

work=$(mktemp -d) || exit 70
trap 'rm -rf "$work"' EXIT HUP INT TERM

# The caller's own header dump is read where the caller asked for one, since curl keeps
# only one.
headers=
url=
previous=
for arg in "$@"; do
    case "$previous" in -D | --dump-header) headers=$arg ;; esac
    case "$arg" in *://*) url=${arg%%\?*} ;; esac
    previous=$arg
done
own=
[ -n "$headers" ] || { headers=$work/headers; own=1; }

n=1
waited=0
ceiling=$base
while :; do
    : >"$headers"
    if [ -n "$own" ]; then
        curl --dump-header "$headers" "$@" >"$work/out"
    else
        curl "$@" >"$work/out"
    fi
    rc=$?
    status=$(awk '/^HTTP\// { s = $2 } END { print s }' "$headers")
    busy=
    case "$status" in
        429 | 500 | 502 | 503 | 504) busy="HTTP $status" ;;
        4??) ;;
        *)
            case "$rc" in
                5 | 6 | 7 | 16 | 18 | 28 | 35 | 52 | 55 | 56 | 92) busy="curl exit $rc" ;;
            esac
            ;;
    esac
    [ -n "$busy" ] || break
    if [ "$n" -ge "$attempts" ] || [ "$waited" -ge "$budget" ]; then
        [ "$rc" -ne 0 ] || rc=22
        cat "$work/out"
        echo "curl-retry: giving up on $url after $n attempts; last answer $busy" >&2
        exit "$rc"
    fi
    asked=$(awk '/^HTTP\// { v = "" }
        tolower($1) == "retry-after:" { sub(/^[^:]*:[ \t]*/, ""); sub(/\r$/, ""); v = $0 }
        END { print v }' "$headers")
    case "$asked" in
        '') ;;
        *[!0-9]*)
            # A date. GNU date reads it; where date cannot, the backoff stands.
            if then_s=$(date -d "$asked" +%s 2>/dev/null); then
                asked=$((then_s - $(date +%s)))
                [ "$asked" -ge 0 ] || asked=0
            else
                asked=
            fi
            ;;
    esac
    draw=$(od -An -N2 -tu2 /dev/urandom | tr -d ' ')
    if [ -z "$asked" ]; then
        wait=$((draw * (ceiling + 1) / 65536))
    else
        # Capped before the sum, so a huge header cannot overflow the arithmetic.
        [ "${#asked}" -le 6 ] || asked=$budget
        wait=$((asked + draw * (base + 1) / 65536))
    fi
    [ "$wait" -le $((budget - waited)) ] || wait=$((budget - waited))
    echo "curl-retry: $url failed with $busy; attempt $n of $attempts, waiting ${wait}s" >&2
    sleep "$wait"
    waited=$((waited + wait))
    ceiling=$((ceiling * 2))
    [ "$ceiling" -le "$cap" ] || ceiling=$cap
    n=$((n + 1))
done
cat "$work/out"
exit "$rc"
