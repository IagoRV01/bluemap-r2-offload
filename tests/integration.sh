#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# End-to-end tests against tests/fake_s3.py (needs Python 3 with botocore).
#   PYTHON=/path/to/python ./tests/integration.sh
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-$HERE/../bluemap-r2-offload}
PYTHON=${PYTHON:-python3}

if ! "$PYTHON" -c 'import botocore' 2>/dev/null; then
    echo "SKIP: integration tests need Python with botocore (pip install botocore, then set PYTHON=...)"
    exit 77
fi
[ -x "$BIN" ] || { echo "binary $BIN not found; run make first"; exit 1; }

# Never send test traffic through a proxy, and never pick up real settings.
unset http_proxy HTTP_PROXY https_proxy HTTPS_PROXY all_proxy ALL_PROXY
unset R2_ACCOUNT_ID R2_ENDPOINT R2_REGION R2_PREFIX R2_CA_BUNDLE JOURNAL_STREAM
unset R2_MAX_BUCKET_SIZE R2_STATE_DIR STATE_DIRECTORY
export NO_PROXY='*' no_proxy='*'
export R2_ACCESS_KEY_ID=test-access-key R2_SECRET_ACCESS_KEY=test-secret-key R2_BUCKET=tiles

WORK=$(mktemp -d)
export XDG_STATE_HOME=$WORK/state
SRV_PID=
cleanup() {
    [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() { echo "  ok   - $1"; PASS=$((PASS + 1)); }
ko() { echo "  FAIL - $1"; FAIL=$((FAIL + 1)); }
check() {
    local desc=$1
    shift
    if "$@"; then ok "$desc"; else ko "$desc"; echo "------ program output ------"; cat "$WORK/out"; echo "----------------------------"; fi
}

start_server() {
    local id=$RANDOM$RANDOM
    STORE=$WORK/store-$id
    LOG=$WORK/log-$id
    local portf=$WORK/port-$id
    touch "$LOG"
    "$PYTHON" "$HERE/fake_s3.py" --port-file "$portf" --store "$STORE" --log "$LOG" "$@" &
    SRV_PID=$!
    for _ in $(seq 200); do [ -s "$portf" ] && break; sleep 0.05; done
    PORT=$(cat "$portf")
}
stop_server() {
    kill "$SRV_PID" 2>/dev/null
    wait "$SRV_PID" 2>/dev/null
    SRV_PID=
}

# run [args...]: runs the program against the current server.
run() {
    R2_ENDPOINT=http://127.0.0.1:$PORT "$BIN" "$@" >"$WORK/out" 2>&1
    RC=$?
}

old() { touch -h -d '3 days ago' "$@"; }

# Creates a BlueMap-like web root in $W and copies originals to $ORIG.
make_tree() {
    local id=$RANDOM$RANDOM
    W=$WORK/web-$id
    ORIG=$WORK/orig-$id
    mkdir -p "$W" "$ORIG"
    mkf() { # mkf relpath size
        mkdir -p "$(dirname "$W/$1")" "$(dirname "$ORIG/$1")"
        head -c "$2" /dev/urandom >"$W/$1"
        cp "$W/$1" "$ORIG/$1"
    }
    mkf maps/world/tiles/0/x1/z2.prbm.gz 3000
    mkf maps/world/tiles/0/x-1/2/z-3.prbm.gz 2000
    mkf maps/nether/tiles/0/x0/z0.prbm 1500
    mkf maps/world/tiles/0/x2/z2.prbm 0                   # empty tile
    mkf maps/world/tiles/0/x5/z5.prbm.gz 1000             # recent
    mkf maps/world/tiles/1/x0/z0.png 4000                 # lowres
    mkf maps/world/tiles/0/x1/z9.prbm.gz.filepart 500     # BlueMap write in progress
    mkf maps/world/rstate/x0/z0.tiles.dat 700
    mkf maps/world/settings.json 100
    mkf maps/world/live/markers.json 100
    mkf maps/world/textures.json.gz 100
    ln -s /etc/hostname "$W/maps/world/tiles/0/x1/z7.prbm.gz"
    mkfifo "$W/maps/world/tiles/0/x1/z8.prbm.gz"
    # leftover of an interrupted run whose original name is free again
    mkf maps/world/tiles/0/x3/z3.prbm.gz.r2offload-999999-1.tmp 800
    # leftover whose original was re-rendered meanwhile: the leftover is stale
    mkf maps/world/tiles/0/x4/z4.prbm.gz 600
    mkf maps/world/tiles/0/x4/z4.prbm.gz.r2offload-999999-1.tmp 601

    find "$W" -mindepth 1 -exec touch -h -d '3 days ago' {} +
    touch -d '1 hour ago' "$W/maps/world/tiles/0/x5/z5.prbm.gz" "$W/maps/world/tiles/0/x4/z4.prbm.gz"
}

same() { cmp -s "$1" "$2"; }
differs() { ! cmp -s "$1" "$2"; }
exists() { [ -e "$1" ] || [ -L "$1" ]; }
gone() { ! exists "$1"; }
out_has() { grep -q -- "$1" "$WORK/out"; }
nputs() { grep -c '"PUT"' "$LOG" || true; }
ngets() { grep -c '"GET"' "$LOG" || true; }
store_bytes() { find "$STORE" -path "$STORE/.meta" -prune -o -type f -printf '%s\n' | awk '{s+=$1} END {print s+0}'; }
statef() { echo "$XDG_STATE_HOME/bluemap-r2-offload/usage-tiles.state"; }
seed() { # seed relpath size: an object already in the bucket
    mkdir -p "$(dirname "$STORE/$1")"
    head -c "$2" /dev/urandom >"$STORE/$1"
}
# Every tile either is still local and intact, or is in the bucket intact.
consistent() {
    local t
    for t in maps/world/tiles/0/x1/z2.prbm.gz maps/world/tiles/0/x-1/2/z-3.prbm.gz \
             maps/nether/tiles/0/x0/z0.prbm maps/world/tiles/0/x2/z2.prbm; do
        if [ -e "$W/$t" ]; then
            cmp -s "$W/$t" "$ORIG/$t" || return 1
        else
            cmp -s "$STORE/$t" "$ORIG/$t" || return 1
        fi
    done
}
nobjects() { find "$STORE" -path "$STORE/.meta" -prune -o -type f -print | wc -l; }
rc_is() { [ "$RC" = "$1" ]; }

echo "# dry run"
start_server
make_tree
run -n "$W"
check "dry run exits 0" rc_is 0
check "dry run reports the candidates" out_has "would upload maps/world/tiles/0/x1/z2.prbm.gz"
check "dry run sends no request (not even a listing)" [ ! -s "$LOG" ]
check "dry run deletes nothing" exists "$W/maps/world/tiles/0/x1/z2.prbm.gz"
check "dry run leaves leftovers alone" exists "$W/maps/world/tiles/0/x3/z3.prbm.gz.r2offload-999999-1.tmp"
check "dry run needs no credentials" env -u R2_SECRET_ACCESS_KEY -u R2_ACCESS_KEY_ID "$BIN" -n "$W" >/dev/null 2>&1

echo "# offload run"
run -j 3 "$W"
check "run exits 0" rc_is 0
for t in maps/world/tiles/0/x1/z2.prbm.gz maps/world/tiles/0/x-1/2/z-3.prbm.gz \
         maps/nether/tiles/0/x0/z0.prbm maps/world/tiles/0/x2/z2.prbm; do
    check "uploaded intact: $t" same "$STORE/$t" "$ORIG/$t"
    check "deleted locally: $t" gone "$W/$t"
done
for t in maps/world/tiles/0/x5/z5.prbm.gz maps/world/tiles/1/x0/z0.png \
         maps/world/tiles/0/x1/z9.prbm.gz.filepart maps/world/rstate/x0/z0.tiles.dat \
         maps/world/settings.json maps/world/live/markers.json maps/world/textures.json.gz; do
    check "kept locally: $t" same "$W/$t" "$ORIG/$t"
    check "not uploaded: $t" gone "$STORE/$t"
done
check "symlink kept and not followed" [ -L "$W/maps/world/tiles/0/x1/z7.prbm.gz" ]
check "symlink not uploaded" gone "$STORE/maps/world/tiles/0/x1/z7.prbm.gz"
check "fifo kept" [ -p "$W/maps/world/tiles/0/x1/z8.prbm.gz" ]
check "leftover temp file restored or uploaded" gone "$W/maps/world/tiles/0/x3/z3.prbm.gz.r2offload-999999-1.tmp"
check "stale leftover discarded" gone "$W/maps/world/tiles/0/x4/z4.prbm.gz.r2offload-999999-1.tmp"
check "newer tile kept over stale leftover" same "$W/maps/world/tiles/0/x4/z4.prbm.gz" "$ORIG/maps/world/tiles/0/x4/z4.prbm.gz"
check "content type of .prbm.gz" grep -q '"application/gzip"' "$STORE/.meta/maps/world/tiles/0/x1/z2.prbm.gz.json"
check "no content encoding by default" grep -q '"content-encoding": null' "$STORE/.meta/maps/world/tiles/0/x1/z2.prbm.gz.json"

echo "# second run picks up the restored leftover"
run "$W"
check "second run exits 0" rc_is 0
check "restored leftover uploaded intact" same "$STORE/maps/world/tiles/0/x3/z3.prbm.gz" \
    "$ORIG/maps/world/tiles/0/x3/z3.prbm.gz.r2offload-999999-1.tmp"
check "restored leftover deleted" gone "$W/maps/world/tiles/0/x3/z3.prbm.gz"
check "no temporary files left" [ -z "$(find "$W" -name '*.r2offload-*')" ]
stop_server

echo "# prefix with special characters (signature over encoded path)"
start_server
make_tree
run --prefix '/my bluemap+tiles/' "$W"
check "prefixed run exits 0" rc_is 0
check "object stored under prefix" same "$STORE/my bluemap+tiles/maps/world/tiles/0/x1/z2.prbm.gz" \
    "$ORIG/maps/world/tiles/0/x1/z2.prbm.gz"
stop_server

echo "# content encoding metadata"
start_server
make_tree
run --content-encoding "$W"
check "encoding run exits 0" rc_is 0
check "Content-Encoding gzip stored" grep -q '"content-encoding": "gzip"' "$STORE/.meta/maps/world/tiles/0/x1/z2.prbm.gz.json"
stop_server

echo "# lowres only when asked"
start_server
make_tree
run --include-lowres "$W"
check "lowres run exits 0" rc_is 0
check "lowres warning printed" out_has "include-lowres"
check "lowres uploaded intact" same "$STORE/maps/world/tiles/1/x0/z0.png" "$ORIG/maps/world/tiles/1/x0/z0.png"
check "lowres content type" grep -q '"image/png"' "$STORE/.meta/maps/world/tiles/1/x0/z0.png.json"
stop_server

echo "# transient server errors are retried"
start_server --fail-first 2
make_tree
run -j 1 "$W"
check "retry run exits 0" rc_is 0
check "two 500 responses were seen" [ "$(grep -c '"status": 500' "$LOG")" = 2 ]
check "file uploaded after retries" same "$STORE/maps/world/tiles/0/x1/z2.prbm.gz" "$ORIG/maps/world/tiles/0/x1/z2.prbm.gz"
stop_server

echo "# a permanently rejected object is kept, the rest proceeds"
start_server --reject-substr x-1/
make_tree
run "$W"
check "partial failure exits 1" rc_is 1
check "rejected tile kept" same "$W/maps/world/tiles/0/x-1/2/z-3.prbm.gz" "$ORIG/maps/world/tiles/0/x-1/2/z-3.prbm.gz"
check "other tiles still offloaded" gone "$W/maps/world/tiles/0/x1/z2.prbm.gz"
stop_server

echo "# wrong credentials stop everything and delete nothing"
start_server
make_tree
R2_SECRET_ACCESS_KEY=wrong run "$W"
check "auth failure exits 3" rc_is 3
check "auth failure is explained" out_has "SignatureDoesNotMatch"
check "nothing deleted on auth failure" same "$W/maps/world/tiles/0/x1/z2.prbm.gz" "$ORIG/maps/world/tiles/0/x1/z2.prbm.gz"
check "stopped after the first failures" [ "$(nputs)" -le 4 ]
stop_server

echo "# wrong bucket is fatal"
start_server
make_tree
R2_BUCKET=other-bucket run "$W"
check "missing bucket exits 3" rc_is 3
stop_server

echo "# unreachable endpoint"
make_tree
PORT=1 run --retries 2 "$W"
check "network failure exits 1" rc_is 1
check "nothing deleted when unreachable" same "$W/maps/world/tiles/0/x1/z2.prbm.gz" "$ORIG/maps/world/tiles/0/x1/z2.prbm.gz"

for mode in atomic inplace delete; do
    echo "# tile modified by BlueMap during upload ($mode)"
    make_tree
    start_server --mutate-substr x1/z2 --mutate-root "$W" --mutate-mode "$mode"
    run "$W"
    check "[$mode] run exits 0" rc_is 0
    case $mode in
    atomic)
        check "[$mode] re-rendered tile kept" grep -q "re-rendered by bluemap" "$W/maps/world/tiles/0/x1/z2.prbm.gz"
        check "[$mode] change reported" out_has "modified during upload" ;;
    inplace)
        check "[$mode] modified tile kept" exists "$W/maps/world/tiles/0/x1/z2.prbm.gz"
        check "[$mode] modified content intact" differs "$W/maps/world/tiles/0/x1/z2.prbm.gz" "$ORIG/maps/world/tiles/0/x1/z2.prbm.gz"
        check "[$mode] change reported" out_has "modified during upload" ;;
    delete)
        check "[$mode] vanished tile reported" out_has "removed locally in the meantime" ;;
    esac
    check "[$mode] no temporary files left" [ -z "$(find "$W" -name '*.r2offload-*')" ]
    check "[$mode] other tiles offloaded" gone "$W/maps/world/tiles/0/x-1/2/z-3.prbm.gz"
    stop_server
done

echo "# larger file and many files"
start_server
make_tree
mkdir -p "$W/maps/world/tiles/0/x9"
head -c $((5 * 1024 * 1024 + 7)) /dev/urandom >"$W/maps/world/tiles/0/x9/z9.prbm"
cp "$W/maps/world/tiles/0/x9/z9.prbm" "$WORK/big"
for i in $(seq 1 300); do
    mkdir -p "$W/maps/big/tiles/0/x$i"
    head -c 200 /dev/urandom >"$W/maps/big/tiles/0/x$i/z$i.prbm.gz"
done
find "$W/maps/big" "$W/maps/world/tiles/0/x9" -type f -exec touch -d '3 days ago' {} +
run -j 8 "$W"
check "bulk run exits 0" rc_is 0
check "5 MiB tile uploaded intact" same "$STORE/maps/world/tiles/0/x9/z9.prbm" "$WORK/big"
check "300 small tiles offloaded" [ "$(find "$W/maps/big" -type f | wc -l)" = 0 ]
check "300 small tiles stored" [ "$(find "$STORE/maps/big" -type f | wc -l)" = 300 ]
stop_server

echo "# unreachable endpoint with many files: scan abandoned quickly"
start_server --fail-first 100000
make_tree
for i in $(seq 1 100); do
    mkdir -p "$W/maps/big/tiles/0/x$i"
    head -c 100 /dev/urandom >"$W/maps/big/tiles/0/x$i/z$i.prbm.gz"
    old "$W/maps/big/tiles/0/x$i/z$i.prbm.gz"
done
run --retries 1 -j 2 "$W"
check "abandoned scan exits 1" rc_is 1
check "abandon reported" out_has "uploads failed in a row"
check "stopped after about 10 attempts" [ "$(nputs)" -le 14 ]
check "nothing deleted" [ "$(find "$W/maps/big" -type f | wc -l)" = 100 ]
stop_server

echo "# daemon mode"
start_server
make_tree
R2_ENDPOINT=http://127.0.0.1:$PORT "$BIN" -d -i 1h "$W" >"$WORK/out" 2>&1 &
pid=$!
for _ in $(seq 100); do grep -q "next scan in" "$WORK/out" && break; sleep 0.1; done
kill -TERM "$pid"
wait "$pid"
RC=$?
check "daemon exits 0 on SIGTERM" rc_is 0
check "daemon offloaded during first scan" gone "$W/maps/world/tiles/0/x1/z2.prbm.gz"
check "daemon waits for next scan" out_has "next scan in 3600s"
stop_server

echo "# no tiles found"
start_server
mkdir -p "$WORK/empty"
run "$WORK/empty"
check "empty root exits 0" rc_is 0
check "empty root warns" out_has "no BlueMap tiles found"
make_tree
run "$W/maps"
check "maps dir as root exits 0" rc_is 0
check "maps dir as root works" gone "$W/maps/world/tiles/0/x1/z2.prbm.gz"
check "keys relative to maps dir" same "$STORE/world/tiles/0/x1/z2.prbm.gz" "$ORIG/maps/world/tiles/0/x1/z2.prbm.gz"
stop_server

echo "# bucket size limit"
start_server
make_tree
seed other/object.bin 5000
run --max-bucket-size 9000 -j 1 "$W"
check "limited run exits 0" rc_is 0
check "bucket listed first" [ "$(ngets)" = 1 ]
check "bucket stays under the limit" [ "$(store_bytes)" -le 9000 ]
check "limit reached reported" out_has "bucket size limit reached"
check "some tiles kept locally" exists "$W/maps/world/tiles/0/x1/z2.prbm.gz"
check "every tile local or uploaded, intact" consistent
check "state file written" grep -q '^clean=1$' "$(statef)"
check "state remembers the usage" grep -q "^bytes=$(store_bytes)\$" "$(statef)"
: >"$LOG"
run --max-bucket-size 9000 "$W"
check "second limited run exits 0" rc_is 0
check "saved state reused: no listing" [ "$(ngets)" = 0 ]
check "still under the limit after the second run" [ "$(store_bytes)" -le 9000 ]
check "estimate still matches the bucket" grep -q "^bytes=$(store_bytes)\$" "$(statef)"
check "tiles still consistent" consistent
: >"$LOG"
run --max-bucket-size 1MB --resync "$W"
check "--resync lists the bucket" [ "$(ngets)" = 1 ]
check "raised limit uploads the rest" gone "$W/maps/world/tiles/0/x1/z2.prbm.gz"
check "all tiles accounted for" consistent
check "estimate matches the bucket" grep -q "^bytes=$(store_bytes)\$" "$(statef)"
: >"$LOG"
sed -i 's/^clean=1$/clean=0/' "$(statef)"
run --max-bucket-size 1MB "$W"
check "dirty state forces a listing" [ "$(ngets)" = 1 ]
: >"$LOG"
run --max-bucket-size 1MB --resync-interval 0 "$W"
check "--resync-interval 0 lists every scan" [ "$(ngets)" = 1 ]
: >"$LOG"
run --max-bucket-size 0 "$W"
check "no limit: no listing" [ "$(ngets)" = 0 ]
stop_server

echo "# bucket already over the limit"
start_server
make_tree
seed big.bin 20000
run --max-bucket-size 10000 "$W"
check "over-limit run exits 0" rc_is 0
check "over-limit: nothing uploaded" [ "$(nputs)" = 0 ]
check "over-limit: nothing deleted" same "$W/maps/world/tiles/0/x1/z2.prbm.gz" "$ORIG/maps/world/tiles/0/x1/z2.prbm.gz"
stop_server

echo "# paginated listing with tricky keys and tokens"
start_server --page-size 2
make_tree
total=0
for k in "a b.bin" "c&d<e>.bin" "x/y'z\".bin" "plus+eq=.bin" "ñ.bin" "z1.bin" "z2.bin"; do
    seed "$k" 1000
    total=$((total + 1000))
done
run --max-bucket-size 9.5GB "$W"
check "paginated run exits 0" rc_is 0
check "every page requested" [ "$(ngets)" = 4 ]
check "listed size is the sum of all objects" out_has "measuring bucket usage"
check "estimate equals real bucket size" grep -q "^bytes=$(store_bytes)\$" "$(statef)"
check "objects counted across pages" grep -q '^objects=7$' "$(statef)"
stop_server

echo "# default limit and config key"
start_server
make_tree
run "$W"
check "default limit is 9.5 GB" out_has "of 8.8 GiB"
R2_MAX_BUCKET_SIZE='9,5GB' run "$W"
check "comma decimal accepted" rc_is 0
R2_MAX_BUCKET_SIZE='lots' run "$W"
check "invalid limit rejected" rc_is 2
stop_server

echo "# listing failures upload nothing"
start_server --list-status 500
make_tree
run --retries 2 "$W"
check "listing 5xx exits 1" rc_is 1
check "listing 5xx: no upload" [ "$(nputs)" = 0 ]
check "listing 5xx: nothing deleted" same "$W/maps/world/tiles/0/x1/z2.prbm.gz" "$ORIG/maps/world/tiles/0/x1/z2.prbm.gz"
stop_server
start_server --list-status 403
make_tree
run "$W"
check "listing 403 is fatal" rc_is 3
check "listing 403: no upload" [ "$(nputs)" = 0 ]
stop_server

echo "# one process per bucket"
if command -v flock >/dev/null; then
    start_server
    make_tree
    mkdir -p "$XDG_STATE_HOME/bluemap-r2-offload"
    flock "$XDG_STATE_HOME/bluemap-r2-offload/usage-tiles.lock" sleep 3 &
    lock_pid=$!
    sleep 0.5
    run "$W"
    check "second writer to the same bucket refused" rc_is 4
    check "bucket lock message" out_has "already uploading to bucket tiles"
    wait "$lock_pid"
    stop_server
else
    echo "  skip - flock(1) not installed"
fi

echo "# --max-size and --max-files"
start_server
make_tree
run --max-size 1000 "$W"
check "max-size run exits 0" rc_is 0
check "file above max-size kept" exists "$W/maps/world/tiles/0/x1/z2.prbm.gz"
check "file below max-size offloaded" gone "$W/maps/world/tiles/0/x2/z2.prbm"
stop_server
start_server
make_tree
run --max-files 1 -j 1 "$W"
check "max-files run exits 0" rc_is 0
check "exactly one file uploaded" [ "$(nobjects)" = 1 ]
check "limit reported" out_has "max-files limit"
stop_server

echo "# single instance lock"
start_server
make_tree
if command -v flock >/dev/null; then
    flock "$W" sleep 3 &
    lock_pid=$!
    sleep 0.5
    run "$W"
    check "second instance refused" rc_is 4
    check "lock message" out_has "already working"
    wait "$lock_pid"
else
    echo "  skip - flock(1) not installed"
fi
stop_server

echo "# graceful stop on SIGTERM"
start_server --fail-first 1000
make_tree
R2_ENDPOINT=http://127.0.0.1:$PORT "$BIN" --retries 20 -j 1 "$W" >"$WORK/out" 2>&1 &
pid=$!
sleep 2
kill -TERM "$pid"
t0=$(date +%s)
wait "$pid"
RC=$?
check "stops promptly" [ $(($(date +%s) - t0)) -le 3 ]
check "interrupted run exits 0" rc_is 0
check "stop logged" out_has "stopped by signal 15"
check "nothing deleted when interrupted" same "$W/maps/world/tiles/0/x1/z2.prbm.gz" "$ORIG/maps/world/tiles/0/x1/z2.prbm.gz"
stop_server

echo "# configuration handling"
start_server
make_tree
CFG=$WORK/cfg
cat >"$CFG" <<EOF
# comment
access_key_id = test-access-key
secret_access_key = "test-secret-key"
bucket = tiles
endpoint = http://127.0.0.1:$PORT/
EOF
chmod 600 "$CFG"
env -u R2_ACCESS_KEY_ID -u R2_SECRET_ACCESS_KEY -u R2_BUCKET "$BIN" -c "$CFG" "$W" >"$WORK/out" 2>&1
RC=$?
check "config file run exits 0" rc_is 0
check "config file run uploads" gone "$W/maps/world/tiles/0/x1/z2.prbm.gz"
chmod 644 "$CFG"
env -u R2_ACCESS_KEY_ID -u R2_SECRET_ACCESS_KEY -u R2_BUCKET "$BIN" -n -c "$CFG" "$W" >"$WORK/out" 2>&1
check "world-readable secret warned" out_has "chmod 600"
printf 'bukcet = x\n' >"$CFG"
"$BIN" -c "$CFG" "$W" >"$WORK/out" 2>&1
RC=$?
check "unknown key rejected" rc_is 2
check "unknown key named" out_has "unknown setting 'bukcet'"
"$BIN" -c "$WORK/missing.conf" "$W" >"$WORK/out" 2>&1
RC=$?
check "missing explicit config rejected" rc_is 2
R2_BUCKET='Bad_Bucket' run "$W"
check "invalid bucket rejected" rc_is 2
R2_ENDPOINT=ftp://x "$BIN" "$W" >"$WORK/out" 2>&1
RC=$?
check "invalid endpoint rejected" rc_is 2
run --min-age 10s "$W"
check "too small min-age rejected" rc_is 2
run "$WORK/does-not-exist"
check "missing root rejected" rc_is 2
run /
check "root / rejected" rc_is 2
stop_server

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
