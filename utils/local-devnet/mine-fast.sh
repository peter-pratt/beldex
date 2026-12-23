#!/usr/bin/env bash
# mine-fast.sh — mine the devnet as fast as the bridge allows: one block every FAST seconds,
# slower where the signers need wall-clock time, and not at all while a key is being generated.
#
#     . demo/common.sh; MINER_ADDR=$(wallet_address Mike) ./mine-fast.sh
#
# Why the pauses: the bridge's key-generation windows are counted in blocks (a standby round
# has 10 blocks to check in, generate and attest its key; an epoch's key attempt is every 40
# blocks), but a key generation takes minutes of wall-clock time. Mining through one makes it
# miss its window. So this miner:
#   - pauses while any dkg-auto signer reports `dkg_running`, or a standby signer's log shows
#     a standby key generation that has not ended (capped at MAX_PAUSE seconds);
#   - mines every SLOW seconds while a standby round is open (check-ins and the attestation
#     need a few signer polls each), and around each 40-block key attempt and epoch boundary;
#   - mines every FAST seconds otherwise.
#
# Env:
#   RPC         daemon RPC base (default http://127.0.0.1:19191)
#   MINER_ADDR  address to mine to (required: use the line above)
#   FAST        seconds between blocks when nothing is due (default 5)
#   SLOW        seconds between blocks near a key generation (default 15)
#   MAX_PAUSE   longest pause for one key generation, in seconds (default 360)

set -uo pipefail
cd "$(dirname "$0")"

RPC="${RPC:-http://127.0.0.1:19191}"
FAST="${FAST:-5}"
SLOW="${SLOW:-15}"
MAX_PAUSE="${MAX_PAUSE:-360}"
EPOCH_BLOCKS=120   # bridge_epoch_blocks on the devnet
ATTEMPT_BLOCKS=40  # dkg-auto: an attempt every 40 blocks from block 2 of the epoch

[ -n "${MINER_ADDR:-}" ] || { echo "usage: . demo/common.sh; MINER_ADDR=\$(wallet_address Mike) $0" >&2; exit 1; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }

height() { curl -s -m 5 "$RPC/get_height" | jq -r '.height // empty'; }

mine_one() {
  curl -s -m 5 "$RPC/start_mining" -H 'Content-Type: application/json' \
    -d "{\"miner_address\":\"$MINER_ADDR\",\"threads_count\":1,\"num_blocks\":1,\"slow_mining\":true}" >/dev/null
  local w=0
  while [ "$(curl -s -m 5 "$RPC/mining_status" | jq -r '.active // false')" = "true" ] && [ $w -lt 60 ]; do
    sleep 0.5; w=$((w + 1))
  done
}

# Why a key generation is running now, or nothing.
dkg_busy() {
  local d port s f last
  for d in testdata/beldex-127.0.0.1-*/; do
    d=${d%/}; port=${d##*-}
    s=$(curl -s -m 2 "http://127.0.0.1:$((31000 + port - 19000))/status" 2>/dev/null | jq -r '.dkg_running // empty' 2>/dev/null)
    [ -n "$s" ] && { echo "epoch key generation on ${d#testdata/} ($s)"; return; }
  done
  for f in testdata/serve-standby-*.log; do
    [ -f "$f" ] || continue
    last=$(tail -n 3000 "$f" | grep -E "^NO STANDBY: |standby key generated|standby key generation (failed|left no)" | tail -1)
    case "$last" in "NO STANDBY: "*) echo "standby key generation on ${f#testdata/serve-standby-}"; return ;; esac
  done
}

# Why the next block should come slowly, or nothing.
slow_reason() {
  local h=$1 view open
  view=$(curl -s -m 5 "$RPC/json_rpc" -d '{"jsonrpc":"2.0","id":"0","method":"bridge_get_standby"}' | jq -c '.result // {}')
  open=$(echo "$view" | jq -r --argjson h "$h" '
      (.standby_round_window // 10) as $w
      | if ((.standby_key // null) != null) and ((.standby_stale // false) | not) then empty
        else [.standby_rounds[]? | select(.round_height <= $h and $h < .round_height + $w)] | last
             | select(. != null) | "standby round \(.round_height) open (\(.checked_in | length)/\(.members | length) checked in)"
        end' 2>/dev/null)
  [ -n "$open" ] && { echo "$open"; return; }
  local e=$((h % EPOCH_BLOCKS)) a=$((h % ATTEMPT_BLOCKS))
  [ $e -ge $((EPOCH_BLOCKS - 2)) ] || [ $e -lt 6 ] && { echo "epoch boundary"; return; }
  [ $a -ge 1 ] && [ $a -lt 5 ] && { echo "key attempt opening"; return; }
}

echo "mining to $MINER_ADDR: every ${FAST}s, every ${SLOW}s near a key generation, paused during one (Ctrl-C to stop)"
paused_since=0
while true; do
  busy=$(dkg_busy)
  if [ -n "$busy" ]; then
    now=$(date +%s)
    [ $paused_since -eq 0 ] && { paused_since=$now; echo "  paused: $busy"; }
    if [ $((now - paused_since)) -lt "$MAX_PAUSE" ]; then sleep 3; continue; fi
    echo "  paused ${MAX_PAUSE}s and it is still running: mining on"
  elif [ $paused_since -ne 0 ]; then
    echo "  resumed after $(( $(date +%s) - paused_since ))s"
  fi
  [ -z "$busy" ] && paused_since=0
  h=$(height); [ -n "$h" ] || { echo "  no answer from $RPC; retrying"; sleep 5; continue; }
  why=$(slow_reason "$h")
  mine_one
  echo "  height $h → $(height)${why:+   (slow: $why)}"
  sleep "$([ -n "$why" ] && echo "$SLOW" || echo "$FAST")"
done
