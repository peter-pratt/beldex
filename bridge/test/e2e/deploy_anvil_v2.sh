#!/usr/bin/env bash
#
# Deploy wBDX to a local anvil the way the current contract needs it, with the committee's
# Pevm address as the mint signer. v2 of deploy_anvil.sh, which no longer runs: the current
# Deploy.s.sol also needs a GUARDIAN, and redemption stays closed until the Beldex network
# and the redemption fee are configured.
#
#   INITIAL_SIGNER=0x<Pevm address> ./deploy_anvil_v2.sh
#
# Get the Pevm address from the first attested key:
#   curl -s http://127.0.0.1:19191/json_rpc -d '{"jsonrpc":"2.0","id":"0","method":"bridge_get_standby"}' \
#     | jq -r '.result as $r | [$r.attestations[] | select(.round_height==0 and (.voters|length) >= $r.threshold)] | last | "0x\(.pevm_address)"'
#
# Env (all optional except INITIAL_SIGNER):
#   CONTRACTS_DIR   the bridge-contract checkout (default: ../../../../bridge-contract)
#   RPC             anvil endpoint (default http://127.0.0.1:8545)
#   DEPLOYER_KEY    gas key and admin (default anvil account #0; NEVER on a real chain)
#   GUARDIAN        pause / veto authority (default anvil account #9)
#   WINDOW_MINT_CAP PER_TX_MAX BOND_BACKING_CAP_LIMIT EPOCH_SECONDS ROTATE_TIMELOCK
#   MIN_REDEEM_AMOUNT BELDEX_NETWORK REDEMPTION_FEE TAKEOVER_DELAY
#   OUT             file to append WBDX=, EVM_START_BLOCK=, PER_TX_MAX=, WINDOW_MINT_CAP= and
#                   RELEASE_FEE= to, so the signers start with the caps and fee deployed here
#                   (default: print only)
set -euo pipefail
export PATH="$HOME/.foundry/bin:$PATH"

: "${INITIAL_SIGNER:?set INITIAL_SIGNER to the Pevm address of the first attested key}"
command -v jq >/dev/null || { echo "ERROR: jq is needed" >&2; exit 1; }

# anvil account #0 / #9 — well-known, value-less local dev keys. NEVER use on a real chain.
ANVIL_KEY0=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
DEPLOYER_KEY="${DEPLOYER_KEY:-$ANVIL_KEY0}"
RPC="${RPC:-http://127.0.0.1:8545}"
ADMIN="$(cast wallet address --private-key "$DEPLOYER_KEY")"
export ADMIN
export GUARDIAN="${GUARDIAN:-0xa0Ee7A142d267C1f36714E4a8F75612F20a79720}"

# The anvil keys are public and swept on every real chain: refuse them anywhere but anvil.
CHAIN_ID="$(cast chain-id --rpc-url "$RPC")"
if [ "$DEPLOYER_KEY" = "$ANVIL_KEY0" ] && [ "$CHAIN_ID" != 31337 ]; then
  echo "ERROR: $RPC is chain $CHAIN_ID, not anvil (31337); set DEPLOYER_KEY to your own key" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${CONTRACTS_DIR:-}" ]; then
  for d in "$SCRIPT_DIR/../../../../bridge-contract" "$SCRIPT_DIR/../../../../../../bridge-contract" "$HOME/Desktop/beldex/bridge-contract"; do
    [ -f "$d/script/Deploy.s.sol" ] && { CONTRACTS_DIR="$d"; break; }
  done
fi
[ -f "${CONTRACTS_DIR:-}/script/Deploy.s.sol" ] || { echo "ERROR: set CONTRACTS_DIR to the bridge-contract checkout" >&2; exit 1; }

# 9-decimal units (1 unit == 1 atomic BDX). WINDOW_MINT_CAP <= BOND_BACKING_CAP_LIMIT / 2: the
# backing covers the two full windows a key can mint across a window boundary.
export INITIAL_SIGNER
export WINDOW_MINT_CAP="${WINDOW_MINT_CAP:-10000000000000}"           # 10,000 wBDX per window
export PER_TX_MAX="${PER_TX_MAX:-1000000000000}"                     # 1,000 wBDX per mint / burn
export BOND_BACKING_CAP_LIMIT="${BOND_BACKING_CAP_LIMIT:-100000000000000}"  # 100,000 wBDX
export EPOCH_SECONDS="${EPOCH_SECONDS:-86400}"
export ROTATE_TIMELOCK="${ROTATE_TIMELOCK:-600}"                     # 10 min challenge window
MIN_REDEEM_AMOUNT="${MIN_REDEEM_AMOUNT:-1000000}"                    # 0.001 BDX
BELDEX_NETWORK="${BELDEX_NETWORK:-2}"                                # 0 mainnet, 1 testnet, 2 devnet
REDEMPTION_FEE="${REDEMPTION_FEE:-100000000}"                        # 0.1 BDX
TAKEOVER_DELAY="${TAKEOVER_DELAY:-600}"                              # standby takeover delay, s

lc() { echo "$1" | tr '[:upper:]' '[:lower:]'; }
[ "$(lc "$INITIAL_SIGNER")" != "$(lc "$ADMIN")" ] && [ "$(lc "$INITIAL_SIGNER")" != "$(lc "$GUARDIAN")" ] || {
  echo "ERROR: INITIAL_SIGNER must differ from the admin and the guardian" >&2; exit 1; }

echo "Deploying wBDX to $RPC"
echo "  admin          : $ADMIN"
echo "  guardian       : $GUARDIAN"
echo "  initial signer : $INITIAL_SIGNER   (Pevm committee address)"
echo

cd "$CONTRACTS_DIR"
START=$(cast block-number --rpc-url "$RPC")
LOG=$(forge script script/Deploy.s.sol --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" --broadcast --sig 'run()' 2>&1) || {
  echo "$LOG" >&2; echo "ERROR: forge script failed" >&2; exit 1; }
WBDX=$(echo "$LOG" | sed -nE 's/.*WrappedBDX proxy: *(0x[0-9a-fA-F]{40}).*/\1/p' | tail -1)
[ -n "$WBDX" ] || { echo "$LOG" >&2; echo "ERROR: no proxy address in the forge output" >&2; exit 1; }
echo "WrappedBDX proxy : $WBDX"

# Each setting must land: redemption stays closed without the network and the fee, and the
# takeover drill's timings assume the delay. A failure inside "echo $(...)" would not stop
# the script under set -e, so each status is captured and checked on its own.
configure() {
  local label=$1 status
  shift
  status=$(cast send "$WBDX" "$@" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" --json | jq -r .status) || status=
  printf '%-26s%s\n' "$label" "${status:-failed}"
  [ "$status" = 0x1 ] || { echo "ERROR: $label did not succeed; nothing was saved to OUT" >&2; exit 1; }
}
configure setMinRedeemAmount      'setMinRedeemAmount(uint256)' "$MIN_REDEEM_AMOUNT"
configure configureBeldexNetwork  'configureBeldexNetwork(uint8)' "$BELDEX_NETWORK"
configure configureRedemptionFee  'configureRedemptionFee(uint256)' "$REDEMPTION_FEE"
configure setStandbyTakeoverDelay 'setStandbyTakeoverDelay(uint256)' "$TAKEOVER_DELAY"
echo "currentSigner             $(cast call "$WBDX" 'currentSigner()(address)' --rpc-url "$RPC")"
echo "keyEpoch                  $(cast call "$WBDX" 'keyEpoch()(uint64)' --rpc-url "$RPC")"

if [ -n "${OUT:-}" ]; then
  # The signers check their caps and release fee against the contract at startup and refuse
  # to run on a mismatch, so they must start with the values deployed here.
  { echo "WBDX=$WBDX"; echo "EVM_START_BLOCK=$START"
    echo "PER_TX_MAX=$PER_TX_MAX"; echo "WINDOW_MINT_CAP=$WINDOW_MINT_CAP"
    echo "RELEASE_FEE=$REDEMPTION_FEE"; } >> "$OUT"
  echo "appended WBDX, EVM_START_BLOCK, PER_TX_MAX, WINDOW_MINT_CAP and RELEASE_FEE to $OUT"
fi
