#!/bin/sh
# Run one dependency-fetching command; retry it with backoff only when it failed
# because a public registry answered HTTP 429 or 5xx. Usage:
#   fetch-retry.sh <command> [args ...]
# Never wrap a test runner or a corpus comparison: a failure that does not carry a
# registry throttle or outage signature is returned at once, unretried, so a real
# divergence is never retried away.
#
# The command's stdin is /dev/null and everything it prints goes to stderr, so a
# caller that reads this process's stdout (the harness driver counts its lines)
# never sees a retry. The exit status is the command's own last status.
#
# Bounds (environment, all integers):
#   FETCH_RETRY_ATTEMPTS    total runs, default 4
#   FETCH_RETRY_BASE_DELAY  seconds before the first retry, doubled each time, default 10
#   FETCH_RETRY_MAX_DELAY   cap on one delay, default 60
#   FETCH_RETRY_DEADLINE    seconds of waiting allowed in total, default 150
set -u

attempts=${FETCH_RETRY_ATTEMPTS:-4}
base=${FETCH_RETRY_BASE_DELAY:-10}
cap=${FETCH_RETRY_MAX_DELAY:-60}
deadline=${FETCH_RETRY_DEADLINE:-150}

if [ "$#" -eq 0 ]; then
    echo "usage: fetch-retry.sh <command> [args ...]" >&2
    exit 64
fi

work=$(mktemp -d) || exit 70
trap 'rm -rf "$work"' EXIT HUP INT TERM

# HTTP-anchored signatures only: a bare 429 or 503 in a test's output does not match.
transient='(HTTP[/ 0-9.]*|status( code)?[: =]+|status of |returned |error[: ]+|response[: ]+|code[: ]+|GET [^ ]+ )(429|500|502|503|504)([^0-9]|$)|Too Many Requests|toomanyrequests|Service Unavailable|Bad Gateway|Gateway Time-?out|rate limit(ed)? exceeded'

n=1
waited=0
delay=$base
while :; do
    { "$@" </dev/null 2>&1; echo "$?" >"$work/rc"; } | tee "$work/log" >&2
    rc=$(cat "$work/rc")
    [ "$rc" -eq 0 ] && exit 0
    if ! grep -Eiq "$transient" "$work/log"; then
        exit "$rc"
    fi
    if [ "$n" -ge "$attempts" ]; then
        echo "fetch-retry: still failing with a registry 429/5xx after $n attempts; giving up" >&2
        exit "$rc"
    fi
    wait=$((delay + $$ % 5))
    if [ $((waited + wait)) -gt "$deadline" ]; then
        echo "fetch-retry: waiting budget of ${deadline}s spent after $n attempts; giving up" >&2
        exit "$rc"
    fi
    echo "fetch-retry: attempt $n failed with a registry 429/5xx; retrying in ${wait}s" >&2
    sleep "$wait"
    waited=$((waited + wait))
    delay=$((delay * 2))
    [ "$delay" -gt "$cap" ] && delay=$cap
    n=$((n + 1))
done
