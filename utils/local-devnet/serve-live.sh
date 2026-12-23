#!/usr/bin/env bash
# serve-live.sh — start the COORDINATED autonomous signer (`serve --live`) on exactly
# the signer-set nodes of the local devnet (bridge/test/e2e/AUTONOMOUS_ROUNDTRIP.md).
#
#     GATEWAY_ID=<64-char hex id> VIEW_SECRET=<64hex> RELEASE_GATEWAY=<gwB…|hex> \
#     WBDX=<0x…20-byte> EVM_RPC=http://127.0.0.1:8545 CHAIN_ID=31337 \
#     runlog ./serve-live.sh
#
# Which nodes run: by default EVERY node that holds dkg shares (each node dir's own
# devnet/shares/pgw-<i>.keypackage carries its committee index). Each duty's signing
# round runs among the session's canonical ACK set — the lowest t+1 committee indices
# that independently verified that duty — so more nodes serving just means more
# failover headroom. Set NODES=0,1,2 to start a subset (needs >= t+1 for liveness).
#
# Two devnet-only knobs this script sets for you, both of which a local chain needs and
# a real network does not — see the block above each in the launch env below:
#   * BRIDGE_SIGNER_BELDEX_CONFIRMATIONS — deposit finality on a chain that never
#     checkpoints (every devnet). Without it NO deposit can ever mint, silently.
#   * BRIDGE_SIGNER_SIGN_SIGNERS — lets committee indices >= t+1 start at all.
#
# ROLE=standby starts STANDBY signers instead, alongside the live ones, on every node that
# holds SHARE_SUBDIR (default shares-standby there) with MESH_PORT_BASE (default 7000 there):
# they sign only a takeover's begin and complete, once they see the live key failing
# (OUTAGE_WINDOW_SECS, default 60 here; minutes on a public network). They keep their own
# logs (serve-standby-<node>.log), cursors and settings (serve-standby.last), and stopping or
# restarting them never touches the live signers. PROBE_* passes the optional probe deposit
# through (BRIDGE_SIGNER_PROBE_*).
#
# SUPERVISE=1 runs each signer the way a production supervisor (systemd Restart=always) would:
# restarted whenever it exits with 75. With it, the signers follow a hand-over themselves: a
# node with no share set waits for one (every node gets a live signer), a standby signer whose
# key every chain answers to promotes its shares into the node's live directory, and a live
# signer whose key was replaced everywhere for RETIRE_AFTER_SECS (default 60 here) archives
# its set and waits. No promote-shares.sh, no restart by hand.
#
# Every signer attests on L1 that its committee generated the key it serves, and a live
# signer names the newest attested key whose committee shares at most 2 members with its own
# as the standby, on both chains. A standby signer with no share set generates that key when
# a standby round draws it: while no standby works, consensus draws a committee every 10 blocks
# here (60 on mainnet). Each drawn member checks in on L1 in the round's first 2 blocks (4 on
# mainnet); the members that did, if at least 5 of 6 here (17 of 20), then run the DKG, which
# has DKG_TIMEOUT_SECS (default 240 here, 900 by default) to finish inside the round's window.
# The check-in blocks plus the timeout must stay below a round's length (10 blocks of about
# 30 s here, 60 on mainnet): a failed attempt that outlasts its round keeps its members from
# checking in to the next one. A key takes about 2 to 3 minutes here. AUTO_DKG=0 turns that off.
# Attestations and namings are paid for by ACK_WALLET_RPC. Standby signers prove on L1, every
# 10 blocks here (120 on mainnet), that their key can still sign; a standby that has not for
# 120 blocks here (a day on mainnet) is stale. The live signers then name another, and with
# SUPERVISE=1 the stale set's signers archive it and rejoin the pool to help generate it.
#
# Stop with:  pkill -f 'beldex-bridge-signer serve'
# Logs:       testdata/serve-<node>.log   (watch the `tick N: opened/acked/...` lines)

set -euo pipefail
cd "$(dirname "$0")"

# GATEWAY_ID must be the 32-byte HEX id, not the gwB… address: the signer parses it
# with parse_hex32 (bridge/signer/src/config.rs:127) and a base58 address dies at
# startup with "config key gateway_id is not 32-byte hex". simplewallet prints the
# hex next to the address at registration, on the `Gateway id  :` line.
: "${GATEWAY_ID:?set GATEWAY_ID (64-char hex gateway id — the gwB… address is rejected)}"
: "${VIEW_SECRET:?set VIEW_SECRET (64-char hex gateway view secret — decrypts A.5 memos)}"
# Single-gateway model (the intended one): one account registered as
#   register_gateway_address <view_secret> eddsa <Pgw group vk>
# receives deposits (id = view pubkey) AND pays releases (owner = threshold key),
# so RELEASE_GATEWAY defaults to GATEWAY_ID. Override only for a split setup.
# Unlike GATEWAY_ID this one accepts EITHER form — it is passed through as the RPC
# `source` field, and core_rpc_server.cpp:3771 tries get_gateway_address_from_str
# first and falls back to hex_to_type.
RELEASE_GATEWAY="${RELEASE_GATEWAY:-$GATEWAY_ID}"
: "${WBDX:?set WBDX (deployed WrappedBDX address, 0x…)}"
EVM_RPC="${EVM_RPC:-http://127.0.0.1:8545}"
CHAIN_ID="${CHAIN_ID:-31337}"
ROLE="${ROLE:-live}"
if [ "$ROLE" = standby ]; then
  SHARE_SUBDIR="${SHARE_SUBDIR:-shares-standby}"; MESH_PORT_BASE="${MESH_PORT_BASE:-7000}"
  TAG=serve-standby; SUFFIX=-standby
else
  TAG=serve; SUFFIX=
fi
NODES="${NODES:-all}"          # which committee indices to start (default: all with shares)
THRESHOLD="${THRESHOLD:-4}"    # t+1, for the liveness warning below

# Genesis hash: binds release canonical ids (S6) and the mint-bus publish signatures.
# Auto-fetched from the pinned daemon when not provided.
if [ -z "${BRIDGE_SIGNER_GENESIS_HASH:-}" ]; then
  BRIDGE_SIGNER_GENESIS_HASH=$(curl -s http://127.0.0.1:19191/json_rpc \
    -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":"0","method":"get_block_header_by_height","params":{"height":0}}' \
    | sed -n 's/.*"hash": *"\([0-9a-f]*\)".*/\1/p' | head -1)
fi
if [ -n "$BRIDGE_SIGNER_GENESIS_HASH" ]; then
  echo "genesis: $BRIDGE_SIGNER_GENESIS_HASH"
else
  echo "!! could not fetch the genesis hash — mint-bus publications will not verify" >&2
fi
# Signers take the release fee from the wBDX contract (configureRedemptionFee, set by
# bridge-contract's devnet/01-deploy.sh). This only cross-checks it: a mismatch stops them.
RELEASE_FEE="${RELEASE_FEE:-100000000}"
# Mint hand-off: which node(s) auto-broadcast the signed mint payload, and with what.
# Releases self-submit from every signer; MINTS need a gas key, which the signer never holds
# — so a relayer command is piped the payload instead. Default: only committee index 0 does
# it (one broadcaster = no duplicate-revert gas). Set RELAY_NODES=all for redundancy, and
# then RELAY_STAGGER_MS so they don't fire simultaneously. Empty RELAY_CMD = log only.
RELAY_CMD="${RELAY_CMD:-}"
RELAY_NODES="${RELAY_NODES:-0}"
RELAY_STAGGER_MS="${RELAY_STAGGER_MS:-2000}"
START_HEIGHT="${START_HEIGHT:-0}"
POLL_SECS="${POLL_SECS:-5}"

# Deposit finality. The signer's production rule is `get_info.immutable_height` — the
# master-node checkpoint below which the chain cannot reorg. beldexd emits that field
# only when `db.get_immutable_checkpoint` succeeds (core_rpc_server.cpp), and a
# checkpointing quorum is only generated once the network has CHECKPOINT_QUORUM_SIZE
# active masternodes — 20 in a normal build (master_node_rules.h; the value is 5 only
# under BELDEX_ENABLE_INTEGRATION_TEST_HOOKS, i.e. -DBUILD_INTEGRATION=ON). This devnet
# runs 6, so it never checkpoints, the field is absent from every get_info, and the
# watcher's finality gate never opens: deposits confirm on chain, gateway_get_history is
# never called, and no mint duty is ever created — with no error in the serve log,
# because service.rs treats a poll error as transient. See DEVNET_FINALITY_BLOCKER.md.
#
# BRIDGE_SIGNER_BELDEX_CONFIRMATIONS=N falls back to `top_height - N` in exactly that
# case. It is a strict either/or, not a max: a daemon that DOES report a checkpoint
# ignores this outright, so it can never widen finality on a real network. Unset it
# (BELDEX_CONFIRMATIONS= ) to restore strict behaviour and watch the gate stay shut.
BELDEX_CONFIRMATIONS="${BELDEX_CONFIRMATIONS-10}"

# Startup signer-set gate. `build_live_signers` (main.rs) refuses to start a node whose
# committee index is not in BRIDGE_SIGNER_SIGN_SIGNERS, and the default when the variable
# is unset is `0..threshold` — so on a 6-of-4 devnet indices 4 and 5 die instantly with
#   serve: this node (4) is not in the signer set [0, 1, 2, 3]
# and this script then exits 1 with two dead children. That default is a leftover from the
# one-shot `sign` subcommand: under coordinated autonomy the participants of each signing
# round are the session's canonical ACK set, passed per duty into pgw_sign/pevm_sign — the
# LiveSigners.signers field is never read again after this check. Listing the whole
# committee here therefore only widens the startup gate; it does not change who signs, and
# it is what AUTONOMOUS_ROUNDTRIP.md §1 describes.
SIGN_SIGNERS="${SIGN_SIGNERS:-0,1,2,3,4,5}"

# Chain registry for the EVM watcher. The keys are exactly the ones
# evm_watcher.rs::parse_evm_chains reads: chain_id, contract, confirmations, rpc,
# per_tx_max, per_epoch_cap, and the optional start_block. Two traps here, both of
# which cost a devnet run:
#   * the endpoint key is `rpc`, NOT `rpc_url` — the wrong spelling aborts every
#     signer at startup with "chain[0]: missing/invalid `rpc`";
#   * unrecognised keys are silently dropped, so a typo'd or invented key (this
#     block used to carry an `epoch_blocks` that nothing ever read) looks applied
#     and is not. `start_block` is the real name for "skip ahead".
# ACK_WALLET_RPC: a funded wallet RPC (beldex-wallet-rpc --disable-rpc-login, bound to
# 127.0.0.1) that pays for rotation acknowledgements, e.g. http://127.0.0.1:19092/json_rpc.
# Without it each completed ack is printed for someone to submit by hand, and departing
# operators' bonds stay locked until they do.
# Caps gate resolve_mint, not the contract — adjust to taste.
#
# depth_only_finality: anvil has no finality of its own. Its `finalized` tag names genesis
# until the chain is 64 blocks long, and burns settle on `confirmations` alone until then;
# after that the tag trails the tip by 64 blocks and signers wait for it, so with the 12 s
# blocks of bridge-contract/devnet/01-deploy.sh a release waits about 13 minutes. Signers
# refuse a dev chain without it. Never set it for a real chain: a reorg deeper than the
# depth reverses a burn after its BDX was released.
EVM_START_BLOCK="${EVM_START_BLOCK:-0}"
# The caps the signers pre-check sessions against. They must be the contract's own
# perTxMax / windowMintCap: signers refuse to start otherwise, since a pre-check that
# disagrees with the contract passes sessions it will refuse. Same variables and defaults
# as bridge-contract/devnet/01-deploy.sh, so a deploy with other caps carries over.
PER_TX_MAX="${PER_TX_MAX:-1000000000000}"          # 1,000 BDX
WINDOW_MINT_CAP="${WINDOW_MINT_CAP:-10000000000000}" # 10,000 BDX / window
# The contract code the signers sign for (M-05). wBDX is a UUPS proxy, and an upgrade
# changes what a signature authorises, so each signer pins the implementation its operator
# reviewed: the address in the proxy's EIP-1967 slot and the keccak256 of its code. A
# signer with no pin refuses to start, and one whose proxy is upgraded stops signing.
# In production each operator sets these from the audited deployment. On this devnet,
# where the contract was deployed a minute ago by bootstrap-bridge.sh, they default to
# what the proxy points at now; set WBDX_IMPLEMENTATION / WBDX_IMPLEMENTATION_CODEHASH to
# pin something else (or to see a signer refuse a pin that does not match).
if [ -z "${WBDX_IMPLEMENTATION:-}" ] || [ -z "${WBDX_IMPLEMENTATION_CODEHASH:-}" ]; then
  [ -d "$HOME/.foundry/bin" ] && PATH="$HOME/.foundry/bin:$PATH"
  command -v cast >/dev/null || { echo "!! cast (foundry) is needed to read the wBDX implementation pin; or set WBDX_IMPLEMENTATION and WBDX_IMPLEMENTATION_CODEHASH"; exit 1; }
  slot="$(cast storage "$WBDX" 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url "$EVM_RPC")" \
    || { echo "!! could not read the wBDX implementation slot from $EVM_RPC"; exit 1; }
  WBDX_IMPLEMENTATION="${WBDX_IMPLEMENTATION:-0x${slot: -40}}"
  WBDX_IMPLEMENTATION_CODEHASH="${WBDX_IMPLEMENTATION_CODEHASH:-$(cast keccak "$(cast code "$WBDX_IMPLEMENTATION" --rpc-url "$EVM_RPC")")}"
fi
echo "  wBDX implementation pin: $WBDX_IMPLEMENTATION (code $WBDX_IMPLEMENTATION_CODEHASH)"
# A real chain (BSC testnet): EVM_DEPTH_ONLY_FINALITY=0, so burns settle on its own
# `finalized` block, and EVM_CONFIRMATIONS as its deployment says (15 on BSC).
EVM_CONFIRMATIONS="${EVM_CONFIRMATIONS:-1}"
EVM_DEPTH_ONLY_FINALITY="${EVM_DEPTH_ONLY_FINALITY:-1}"
EVM_CHAINS=$(cat <<EOF
[{"chain_id":${CHAIN_ID},"rpc":"${EVM_RPC}","contract":"${WBDX}","confirmations":${EVM_CONFIRMATIONS},
  "per_epoch_cap":"${WINDOW_MINT_CAP}","per_tx_max":"${PER_TX_MAX}",
  "implementation":"${WBDX_IMPLEMENTATION}","implementation_codehash":"${WBDX_IMPLEMENTATION_CODEHASH}",
  "start_block":${EVM_START_BLOCK}$( [ "$EVM_DEPTH_ONLY_FINALITY" = 1 ] && echo ',"depth_only_finality":true' )}]
EOF
)

cd testdata
. ../sockbase.sh   # we are in testdata/; the helper lives one level up
sockbase_init || exit 1

SIGNER="${SIGNER:-$(git rev-parse --show-toplevel)/bridge/signer/target/debug/beldex-bridge-signer}"
[ -x "$SIGNER" ] || { echo "build first: cargo build -p beldex-bridge-signer --features serve-live"; exit 1; }
ANY32=$(printf '11%.0s' {1..32})

if [ "$ROLE" = standby ]; then
  # Only this script's earlier standby signers (each a restart loop and its signer): the
  # live ones keep running.
  # (A loop already gone is fine: under errexit a failed kill would end this script silently.)
  if [ -s serve-standby.pids ]; then
    for p in $(cat serve-standby.pids); do pkill -P "$p" 2>/dev/null || true; kill "$p" 2>/dev/null || true; done
  fi
  sleep 1
  rm -f serve-standby-*.log serve-standby.pids
else
  pkill -f 'beldex-bridge-signer serve' 2>/dev/null || true
  sleep 1
  rm -f serve-*.log serve-standby.pids
fi

started=0
PIDS=()
for d in beldex-127.0.0.1-*/; do
  sock="$SOCKBASE/${d}devnet/beldexd.sock"; key="$SOCKBASE/${d}devnet/key_ed25519"
  # Each signer reads its own daemon, as on a real network. The node's directory names its RPC port,
  # which also numbers its status port.
  rpc_port="${d%/}"; rpc_port="${rpc_port##*-}"
  # SHARE_SUBDIR: which per-node share tree the signer loads from (default `shares`).
  # `shares-pool` is the devnet-only workaround for EPOCH_RESHUFFLE_ORPHANS_SHARES.md —
  # a symlinked pool holding every node's share, so a node whose live committee index no
  # longer matches its dkg index can still open the share for the seat it now occupies.
  # Same knob name as sign-pevm.sh, deliberately.
  share="$SOCKBASE/${d}devnet/${SHARE_SUBDIR:-shares}"
  [ -S "$sock" ] && [ -f "$key" ] || continue

  # This node's committee index, from its own dkg share filename.
  # `|| true` is load-bearing: under `set -euo pipefail` the failing `ls` in this
  # command substitution aborts the whole script, so a node dir with no pgw share
  # killed the loop before the guard below could skip it — and every node after it
  # in glob order never started.
  # NB: read from the node's OWN `shares` tree, never from $share — under SHARE_SUBDIR=shares-pool
  # every node sees all six keypackages and `head -1` would report index 0 for all of them,
  # silently collapsing the NODES filter and handing RELAY_CMD to the whole fleet.
  # (A standby signer reads it from its own standby tree: the node may hold no live share.)
  own="$SOCKBASE/${d}devnet/shares"; [ "$ROLE" = standby ] && own="$share"
  idx=$(ls "$own"/pgw-*.keypackage 2>/dev/null | sed -E 's/.*pgw-([0-9]+)\.keypackage/\1/' | head -1) || true
  if [ -z "$idx" ] && { [ "${SUPERVISE:-0}" = 1 ] || { [ "${SHARE_SUBDIR:-shares}" = shares ] && [ "$NODES" = all ]; }; }; then
    # Supervised: it waits for this node's first share set. A standby signer waiting with
    # the rest of the current committee generates the next standby key itself (AUTO_DKG).
    # A seat with no live share yet still gets a signer, as every seat does in production: it
    # waits for its successor key to go live, installs it and serves it (serve, A26).
    idx=waiting
  fi
  [ -n "$idx" ] || { echo "skip ${d%/}: no pgw share (did dkg run here?)"; continue; }
  if [ "$NODES" != "all" ] && [ "$idx" != waiting ]; then
    case ",$NODES," in
      *",$idx,"*) ;;
      *) echo "skip ${d%/}: committee index $idx not in NODES={$NODES}"; continue ;;
    esac
  fi

  # Give the relay hook only to the chosen node(s).
  node_relay=""
  if [ -n "$RELAY_CMD" ]; then
    case "$RELAY_NODES" in
      all) node_relay="$RELAY_CMD" ;;
      *) case ",$RELAY_NODES," in *",$idx,"*) node_relay="$RELAY_CMD" ;; esac ;;
    esac
  fi

  # Slashing drills (slash-env.sh): only the node named in FAULT_DIR gets the fault; every other
  # node gets it empty, so a stray exported FAULT can never make every node cheat. Needs a
  # `--features serve-live,fault-injection` debug build (a release build refuses that feature).
  fault=""
  if [ -n "${FAULT_DIR:-}" ] && [ "${d%/}" = "${FAULT_DIR%/}" ]; then
    fault="${FAULT:-}"
    if [ -n "$fault" ]; then echo "!! ${d%/}: FAULT INJECTION ($fault): this node will equivocate and be slashed"; fi
  fi
  echo "start ${d%/}: committee index $idx${node_relay:+  (relays mints)}"
  # (A waiting node still needs its own share key: it seals whatever set arrives later.)
  share_key_ready "$SOCKBASE/${d}devnet" "$share" || exit 1
  : > "$TAG-${d%/}.log"
  (
  # The script runs under errexit; the loop must not, or a signer's exit would end it
  # before the status could be looked at.
  set +e
  while :; do
  BRIDGE_SIGNER_SHARE_KEY_FILE="$SHARE_KEY_FILE" \
  BRIDGE_SIGNER_GENESIS_HASH="$BRIDGE_SIGNER_GENESIS_HASH" \
  BRIDGE_SIGNER_MINT_BUS_ENDPOINT="ipc://$SOCKBASE/beldex-127.0.0.1-19191/devnet/beldexd.sock,ipc://$SOCKBASE/beldex-127.0.0.1-19205/devnet/beldexd.sock" \
  BRIDGE_SIGNER_RELAY_CMD="$node_relay" \
  BRIDGE_SIGNER_RELAY_STAGGER_MS="$RELAY_STAGGER_MS" \
  BRIDGE_SIGNER_SERVE_LIVE=1 \
  BRIDGE_SIGNER_BELDEXD_RPC_URL="http://127.0.0.1:$rpc_port" \
  BRIDGE_SIGNER_OXENMQ_ENDPOINT="ipc://$sock" \
  BRIDGE_SIGNER_SELF_MN_PUBKEY="$ANY32" \
  BRIDGE_SIGNER_BRIDGE_EPOCH_BLOCKS=120 BRIDGE_SIGNER_COMMITTEE_THRESHOLD=4 \
  BRIDGE_SIGNER_MN_KEY_FILE="$key" BRIDGE_SIGNER_SHARE_DIR="$share" \
  BRIDGE_SIGNER_MESH_PORT_BASE="${MESH_PORT_BASE:-6000}" BRIDGE_SIGNER_MESH_PEVM_OFFSET=100 \
  BRIDGE_SIGNER_MESH_COORD_OFFSET=200 BRIDGE_SIGNER_MESH_USE_CURVE="${MESH_USE_CURVE:-true}" \
  BRIDGE_SIGNER_SIGN_TIMEOUT_SECS="${BRIDGE_SIGNER_SIGN_TIMEOUT_SECS:-600}" \
  BRIDGE_SIGNER_STAGE_TIMEOUT_TICKS="${STAGE_TIMEOUT_TICKS:-4}" \
  BRIDGE_SIGNER_SIGN_SIGNERS="$SIGN_SIGNERS" \
  BRIDGE_SIGNER_GATEWAY_ID="$GATEWAY_ID" \
  BRIDGE_SIGNER_GATEWAY_VIEW_SECRET="$VIEW_SECRET" \
  BRIDGE_SIGNER_BELDEX_START_HEIGHT="$START_HEIGHT" \
  BRIDGE_SIGNER_BELDEX_CONFIRMATIONS="$BELDEX_CONFIRMATIONS" \
  BRIDGE_SIGNER_EVM_CHAINS="$EVM_CHAINS" \
  BRIDGE_SIGNER_EVM_FINALITY_DIR="$SOCKBASE/${d}devnet/evm-finality${SUFFIX}" \
  BRIDGE_SIGNER_WATCH_CURSOR_DIR="$SOCKBASE/${d}devnet/watch-cursors${SUFFIX}" \
  BRIDGE_SIGNER_ROLE="$ROLE" \
  BRIDGE_SIGNER_SUPERVISED="${SUPERVISE:-0}" BRIDGE_SIGNER_RETIRE_AFTER_SECS="${RETIRE_AFTER_SECS:-60}" \
  BRIDGE_SIGNER_PROMOTE_TO="$( [ "$ROLE" = standby ] && [ "${SUPERVISE:-0}" = 1 ] && echo "$SOCKBASE/${d}devnet/shares" )" \
  BRIDGE_SIGNER_OUTAGE_WINDOW_SECS="${OUTAGE_WINDOW_SECS:-60}" \
  BRIDGE_SIGNER_AUTO_DKG="${AUTO_DKG:-1}" BRIDGE_SIGNER_DKG_TIMEOUT_SECS="${DKG_TIMEOUT_SECS:-240}" \
  BRIDGE_SIGNER_PROBE_WALLET_RPC="${PROBE_WALLET_RPC:-}" BRIDGE_SIGNER_PROBE_EVERY_SECS="${PROBE_EVERY_SECS:-}" \
  BRIDGE_SIGNER_PROBE_CHAIN_ID="${PROBE_CHAIN_ID:-}" BRIDGE_SIGNER_PROBE_EVM_ADDRESS="${PROBE_EVM_ADDRESS:-}" \
  BRIDGE_SIGNER_ACK_WALLET_RPC="${ACK_WALLET_RPC:-}" \
  BRIDGE_SIGNER_HANDOVER_BUILDER="${HANDOVER_BUILDER:-}" \
  BRIDGE_SIGNER_STATUS_LISTEN="127.0.0.1:$(( $( [ "$ROLE" = standby ] && echo 32000 || echo 30000 ) + rpc_port - 19000 ))" \
  BRIDGE_SIGNER_WATCH_POLL_SECS="$POLL_SECS" \
  BRIDGE_SIGNER_RELEASE_GATEWAY="$RELEASE_GATEWAY" \
  BRIDGE_SIGNER_RELEASE_FEE="$RELEASE_FEE" \
  BRIDGE_SIGNER_WIRE_V2="${BRIDGE_SIGNER_WIRE_V2:-}" \
  BRIDGE_SIGNER_SLASH_MODE="${SLASH_MODE:-}" BRIDGE_SIGNER_SLASH_REASONS="${SLASH_REASONS:-}" \
  BRIDGE_SIGNER_STARTUP_QUIET_SECS="${STARTUP_QUIET_SECS:-30}" \
  BRIDGE_SIGNER_FIRST_START="${FIRST_START:-}" \
  BRIDGE_SIGNER_FAULT="$fault" \
    "$SIGNER" serve >> "$TAG-${d%/}.log" 2>&1
  rc=$?
  # Supervised like systemd's Restart=always: 75 (the signer's share set moved) restarts at
  # once, any other failure after a pause (on this one host a port can still be held by the
  # signer it replaces). Killed by a signal (>= 128) means stopped on purpose: end the loop.
  # Unsupervised, serve still restarts on 75 (both legs of its key handed over and this node's
  # successor key live: started again, it installs and serves it) and on 0 (it retired a key
  # no longer live: started again, it waits for a later one). Any other exit is final there,
  # so a fault shows.
  case "$rc" in
    0|75) ;;
    *) [ "${SUPERVISE:-0}" = 1 ] && [ "$rc" -lt 128 ] || exit "$rc" ;;
  esac
  echo "-- supervisor: restarting after exit $rc" >> "$TAG-${d%/}.log"
  [ "$rc" -eq 75 ] || [ "$rc" -eq 0 ] && sleep 2 || sleep 10
  done
  ) </dev/null >/dev/null 2>&1 &
  PIDS+=("$!:${d%/}")
  [ "$ROLE" = standby ] && echo "$!" >> serve-standby.pids
  started=$((started + 1))
done

# Launching is not running. A bad GATEWAY_ID or a malformed BRIDGE_SIGNER_EVM_CHAINS
# kills every child within a second, and without this check the script still exits 0
# and reports "6 signer(s) serving" over six dead processes. Give them a moment, then
# ask the kernel rather than guessing from log text.
sleep 2
alive=0; dead=()
# `${PIDS[@]+...}` guard: under `set -u`, bash 3.2 — which is what /bin/bash is on
# macOS — treats "${EMPTY[@]}" as an unbound variable and aborts.
for entry in ${PIDS[@]+"${PIDS[@]}"}; do
  pid="${entry%%:*}"; node="${entry#*:}"
  if kill -0 "$pid" 2>/dev/null; then alive=$((alive + 1)); else dead+=("$node"); fi
done

echo
if [ "${#dead[@]}" -gt 0 ]; then
  echo "!! $alive of $started still alive after 2s — these exited immediately:"
  for node in ${dead[@]+"${dead[@]}"}; do
    echo "   $node: $(grep -v '^(no .env file' "$TAG-${node}.log" | head -2 | tr '\n' ' ')"
  done
  echo "   full output: testdata/$TAG-<node>.log"
  exit 1
fi

# The settings this fleet runs with, so a restart (rotate-ceremony.sh, after it promotes the
# share trees) brings it back exactly as configured, relay hook and ack wallet included.
# The caps and the implementation pin are kept too: without the pin, a restart would read
# whatever the proxy runs now and pin that, accepting an upgrade nobody reviewed.
{
  for v in GATEWAY_ID VIEW_SECRET RELEASE_GATEWAY WBDX EVM_RPC CHAIN_ID NODES THRESHOLD \
           RELEASE_FEE RELAY_CMD RELAY_NODES RELAY_STAGGER_MS START_HEIGHT POLL_SECS \
           BELDEX_CONFIRMATIONS SIGN_SIGNERS EVM_START_BLOCK \
           PER_TX_MAX WINDOW_MINT_CAP WBDX_IMPLEMENTATION WBDX_IMPLEMENTATION_CODEHASH \
           EVM_CONFIRMATIONS EVM_DEPTH_ONLY_FINALITY; do
    printf '%s=%q\n' "$v" "${!v}"
  done
  printf 'ACK_WALLET_RPC=%q\nHANDOVER_BUILDER=%q\nMESH_PORT_BASE=%q\nSHARE_SUBDIR=%q\nSTAGE_TIMEOUT_TICKS=%q\n' \
    "${ACK_WALLET_RPC:-}" "${HANDOVER_BUILDER:-}" "${MESH_PORT_BASE:-6000}" "${SHARE_SUBDIR:-shares}" "${STAGE_TIMEOUT_TICKS:-4}"
  printf 'ROLE=%q\nOUTAGE_WINDOW_SECS=%q\n' "$ROLE" "${OUTAGE_WINDOW_SECS:-60}"
} > "$( [ "$ROLE" = standby ] && echo serve-standby.last || echo serve-live.last )"

echo "$alive signer(s) serving (need >= $THRESHOLD observing the same event to sign)"
echo "watch:  tail -f testdata/serve-*.log"
echo "stop:   pkill -f 'beldex-bridge-signer serve'"
[ "$alive" -ge "$THRESHOLD" ] || \
  echo "!! only $alive started — below t+1=$THRESHOLD, duties will stay pending"
