#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
export XFER
XFER=$(realpath "${1:-$root/target/debug/xfer}")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -m 700 "$tmp/local" "$tmp/peer"
printf 'fixture:x:%s:%s::%s:/bin/sh\n' "$(id -u)" "$(id -g)" "$tmp/peer" > "$tmp/passwd"
cd "$tmp/local"
export HOME=$PWD
run() {
    bwrap --ro-bind / / --dev /dev --proc /proc --bind "$tmp" "$tmp" --ro-bind "$tmp/passwd" /etc/passwd \
        --setenv PATH "$root/tests/fixtures" "$XFER" "$@"
}
snapshot() {
    find "$tmp/local" "$tmp/peer" -printf '%p %m %i %T@\n' | sort
    find "$tmp/local" "$tmp/peer" -type f -exec sha256sum {} + | sort
}
check() {
    local expected=$1 message=$2 status=0
    shift 2
    snapshot > "$tmp/before"
    run "$@" > "$tmp/out" 2> "$tmp/err" || status=$?
    snapshot > "$tmp/after"
    diff -u "$tmp/before" "$tmp/after"
    cat "$tmp/err"
    [[ $status == "$expected" && ! -s $tmp/out ]]
    grep -Fq -- "$message" "$tmp/err"
}

printf local > source
check 8 'no setup' push --dry-run source lab:new
run setup --access read-create <<< yes
run setup --import lab <<< yes
printf remote > "$tmp/peer/.xfer-agent/root/source"
check 0 'size=5 access=allowed collision=none reuse=unknown' push --dry-run source lab:new
check 0 'size=6 access=allowed collision=none reuse=unknown' pull --dry-run lab:source new
check 6 'conflict' push --dry-run source lab:source
check 6 'conflict' pull --dry-run lab:source source
check 9 'Windows' push --dry-run source lab:missing/new
grep -Fq 'mode 0700' "$tmp/err"
grep -Fq 'protected DACL' "$tmp/err"
check 9 'missing' pull --dry-run lab:missing new
mkdir -m 755 shared
check 9 "destination" pull --dry-run lab:source shared/new
check 8 "unsupported" push --dry-run shared lab:new
printf 'read\n' > "$tmp/peer/.xfer-agent/access"
check 3 'denied' push --dry-run source lab:source
