#!/usr/bin/env bash
# slash-env.sh — one place for the slashing drill settings (SLASH_IMPLEMENTATION_GUIDE.md 10).
#
#     ./slash-env.sh ./serve-live.sh                      # every signer: wire v2, slashing on
#     FROM_NOW=1 FAULT=conflicting-approvals FAULT_DIR=beldex-127.0.0.1-19210 \
#         ./slash-env.sh ./serve-live.sh                  # one node cheats (needs fault-injection)
#     ./slash-env.sh status                               # signers, slashes, forfeited seats
#     FROM_NOW=1 SLASH_REASONS=invalid-share FAULT=bad-share FAULT_DIR=beldex-127.0.0.1-19210 \
#         ./slash-env.sh ./serve-live.sh                  # R1: one node sends a bad signature share
#
# Sets, unless already given:
#   BRIDGE_SIGNER_GENESIS_HASH   from the daemon (block 0)
#   BRIDGE_SIGNER_WIRE_V2=on     (evidence is only ever wire v2)
#   SLASH_MODE=submit, SLASH_REASONS=tier1, STARTUP_QUIET_SECS=30
#   ACK_WALLET_RPC               the funded devnet wallet, which pays for the slash transactions
#   START_HEIGHT=top+15          with FROM_NOW=1: a restarted signer otherwise rescans deposits from
#                                block 0, reopens old duties, and its protection record rightly
#                                refuses every attempt it used, so a drill spends its time on them
# and sources devnet-bridge.env (written by bootstrap-bridge.sh).
#
# dkg-init.sh / dkg-next.sh pass the same wire and slash settings to `dkg` and `dkg-auto`, so a
# key generation run under this script accuses a bad package (R3) on its own mesh.
#
# FAULT reaches only the node directory named by FAULT_DIR (serve-live.sh sees to it); any
# BRIDGE_SIGNER_FAULT inherited from the shell is dropped. Fault injection needs a debug build:
#     cargo build -p beldex-bridge-signer --features serve-live,fault-injection   (never --release)
#
# Between drills: use another cheater and wait for a new bridge epoch (120 blocks): one slash per
# epoch. Committee indices change on every fresh chain: read them from serve-live.sh's
# `start ...: committee index N` lines.
set -euo pipefail
cd "$(dirname "$0")"

RPC="${RPC:-http://127.0.0.1:19191/json_rpc}"
rpc() { curl -s "$RPC" -H 'Content-Type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"$1\",\"params\":${2:-{\}}}"; }

if [ "${1:-}" = status ]; then
  echo "== running signers"
  pgrep -af 'beldex-bridge-signer serve' || echo "(none)"
  echo "== wire mode and slashing, from the signers' logs"
  grep -h "slashing:" testdata/serve-*.log 2>/dev/null | tail -n 12 || true
  echo "== proof and reports, from the signers' logs"
  grep -hE "EQUIVOCATION|SIGNING STOPPED|slash report|proof against|FAULT INJECTION|fail their check|bad signature share" testdata/serve-*.log 2>/dev/null | tail -n 20 || true
  echo "== key generation: bad packages (R3) and split round 1 (R4), from the dkg logs"
  grep -hE "EQUIVOCATION PROOF|bad key-generation package|slash report" testdata/dkg-*.log 2>/dev/null | tail -n 12 || true
  echo "== chain"
  rpc bridge_get_seats | python3 -c '
import json, sys
r = json.load(sys.stdin).get("result", {})
print("slashes_this_epoch:", r.get("slashes_this_epoch"), "of", r.get("slashes_per_epoch"))
print("key committees:", [(k.get("committee_epoch"), k.get("round_height")) for k in r.get("key_committees", [])])
gone = [s["master_node_pubkey"] for s in r.get("seats", []) if s.get("forfeited")]
gone += [b["master_node"] + " (departed)" for b in r.get("departed_bonds", []) if b.get("forfeited")]
print("forfeited:", gone or "none")'
  exit 0
fi
[ $# -gt 0 ] || { echo "usage: $0 <command> [args...] | status" >&2; exit 2; }

[ -f devnet-bridge.env ] && . ./devnet-bridge.env

if [ -z "${BRIDGE_SIGNER_GENESIS_HASH:-}" ]; then
  BRIDGE_SIGNER_GENESIS_HASH=$(rpc get_block_header_by_height '{"height":0}' \
    | sed -n 's/.*"hash": *"\([0-9a-f]*\)".*/\1/p' | head -1)
fi
[ -n "$BRIDGE_SIGNER_GENESIS_HASH" ] || { echo "!! could not read the genesis hash from $RPC" >&2; exit 1; }
export BRIDGE_SIGNER_GENESIS_HASH
export BRIDGE_SIGNER_WIRE_V2="${BRIDGE_SIGNER_WIRE_V2:-on}"
export SLASH_MODE="${SLASH_MODE:-submit}"
export SLASH_REASONS="${SLASH_REASONS:-tier1}"
export STARTUP_QUIET_SECS="${STARTUP_QUIET_SECS:-30}"
unset BRIDGE_SIGNER_FAULT
export FAULT="${FAULT:-}" FAULT_DIR="${FAULT_DIR:-}"
if [ -n "$FAULT" ] && [ -z "$FAULT_DIR" ]; then
  echo "!! FAULT=$FAULT needs FAULT_DIR=<node dir>: the fault goes to one node only" >&2
  exit 2
fi

if [ -z "${ACK_WALLET_RPC:-}" ]; then
  for p in $(ls -d testdata/wallet-127.0.0.1-* 2>/dev/null | grep -v stderr | sed 's/.*-//' | sort -n); do
    BAL=$(curl -s "http://127.0.0.1:$p/json_rpc" -H 'Content-Type: application/json' \
      -d '{"jsonrpc":"2.0","id":"0","method":"get_balance","params":{"account_index":0}}' \
      | python3 -c 'import sys,json; print(json.load(sys.stdin).get("result",{}).get("unlocked_balance",0))' 2>/dev/null || echo 0)
    if [ "${BAL:-0}" -gt 100000000000 ] 2>/dev/null; then ACK_WALLET_RPC="http://127.0.0.1:$p/json_rpc"; break; fi
  done
fi
[ -n "${ACK_WALLET_RPC:-}" ] || echo "!! no funded wallet-rpc found: slash reports will only be printed" >&2
export ACK_WALLET_RPC="${ACK_WALLET_RPC:-}"

if [ "${FROM_NOW:-0}" = 1 ]; then
  top=$(rpc get_info | python3 -c 'import sys,json; print(json.load(sys.stdin)["result"]["height"])')
  export START_HEIGHT=$(( top + 15 ))
  echo "FROM_NOW: deposits are watched from height $START_HEIGHT"
fi

echo "slashing drill settings: wire $BRIDGE_SIGNER_WIRE_V2, mode $SLASH_MODE, reasons $SLASH_REASONS, quiet ${STARTUP_QUIET_SECS}s${FAULT:+, FAULT $FAULT on $FAULT_DIR}"
exec "$@"
