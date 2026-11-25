#!/usr/bin/env bash
# register-seats.sh — the operators' part of a bridge launch: bond bridge seats one at a time,
# each from the operator wallet that runs that master node, as operators do on a public
# network. Run against a devnet started with DEVNET_BRIDGE_BOND_LATER=1 (operators funded,
# master nodes registered, no seat bonded).
#
#     ./register-seats.sh status          seats, the activation floor, the committee
#     ./register-seats.sh wallets         fund Alice (the user) and Bob (the signers' fee wallet)
#     ./register-seats.sh next            bond the next operator's seat
#     ./register-seats.sh <n>             bond seats until n are registered
#     ./register-seats.sh to-epoch        mine to the next epoch boundary (devnet only: the
#                                         committee is drawn there; otherwise wait for it)
#
# Once the seats reach the floor, the next epoch boundary draws the first committee and its
# dkg-auto watchers make the first key and attest it on chain: read it with bridge_get_standby,
# then deploy wBDX and register the gateway by hand.
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/demo/common.sh"
cd "$LOCAL"

# Blocks go to Mike, whatever wallet this shell would pick: the devnet's block signature
# accepts only the harness's miner address, and a stalled chain says nothing.
mine() { MINER_ADDR="${MINER_ADDR:-$(wallet_address Mike)}" ./mine.sh "$1" >/dev/null; }
# Mine when nothing else does; with `mine.sh loop` running, wait for its blocks instead.
blocks() {
  if pgrep -f 'mine.sh loop' >/dev/null; then
    local to=$(( $(height) + $1 )); while [ "$(height)" -lt "$to" ]; do sleep 5; done
  else
    mine "$1"
  fi
}

seats_json() { jrpc bridge_get_seats; }

status() {
  seats_json | python3 -c "import sys,json
r=json.load(sys.stdin)['result']
print('  seats registered : %d  (seated %d, queued %d, %d operators)' % (len(r.get('seats',[])), r['seated_count'], r['queued_count'], r['distinct_operators']))
print('  activation floor : %d  -> bridge %s' % (r['activation_floor'], 'ACTIVE' if r['active'] else 'dormant'))"
  local h; h=$(height)
  jrpc bridge_get_standby | python3 -c "import sys,json
r=json.load(sys.stdin)['result']; h=$h; E=$EPOCH_BLOCKS
print('  height %d, epoch %d, next epoch boundary in %d blocks' % (h, h//E, E - h%E))
att=[a for a in r.get('attestations',[]) if a.get('round_height',0)==0]
if att:
    a=att[-1]; t=r.get('threshold',99); done=len(a.get('voters',[]))>=t
    print('  newest epoch key : epoch %s, %d members attested, %s needed%s' % (a['epoch'], len(a.get('voters',[])), t, ' (ATTESTED)' if done else ''))
else:
    print('  no epoch key attested yet')"
}

# Operator wallets in harness order; Op<i> runs the i-th master node.
operators() {
  harness_state | python3 -c "import sys,json
s=json.load(sys.stdin); ops=[w for w in s['wallets'] if w['name'].startswith('Op')]
for i,w in enumerate(ops): print(w['name'], w['rpc_port'], s['mns'][i]['rpc_port'])"
}
bonded() {   # bonded <mn rpc port> — 0 if that master node already has a seat
  local pk; pk=$(rpc_at "$1" get_master_keys | jget "r['master_node_pubkey']")
  seats_json | python3 -c "import sys,json
r=json.load(sys.stdin)['result']; sys.exit(0 if any(s['master_node_pubkey']=='$pk' for s in r.get('seats',[])) else 1)"
}

bond_one() {
  while read -r name wport nport; do
    bonded "$nport" && continue
    rpc_at "$wport" refresh >/dev/null
    local reg; reg=$(rpc_at "$nport" get_bridge_registration_cmd | jget "r['registration_hex']")
    local out; out=$(rpc_at "$wport" bridge_register "{\"registration_hex\":\"$reg\"}")
    echo "$out" | grep -q '"tx_hash"' || die "$name could not bond the seat of node $nport: $out"
    ok "$name bonded the seat of master node $nport (tx $(echo "$out" | jget "r['tx_hash']"))"
    blocks 2
    return 0
  done < <(operators)
  warn "every operator's seat is already bonded"; return 1
}

case "${1:-status}" in
  status) say "bridge seats"; status ;;
  wallets)
    say "funding Alice (user) and Bob (signers' fee wallet) from Mike"
    MIKE_PORT=$(wallet_port Mike); ALICE=$(wallet_address Alice); BOB=$(wallet_address Bob)
    # Bob pays every attestation, check-in, ack and standby step, each its own transaction,
    # and change stays locked for a few blocks: so many separate outputs (16 per tx at most,
    # change included: Alice + 14 for Bob + change in the first, 15 for Bob + change after).
    BOB15=$(for _ in $(seq 1 15); do printf ',{"address":"%s","amount":60000000000}' "$BOB"; done)
    rpc_at "$MIKE_PORT" refresh >/dev/null
    out=$(rpc_at "$MIKE_PORT" transfer "{\"destinations\":[{\"address\":\"$ALICE\",\"amount\":50000000000000}${BOB15%,\{*}],\"priority\":1}")
    echo "$out" | grep -q '"tx_hash"' || die "funding failed: $out"
    blocks 12
    for _ in 1 2 3 4 5 6; do
      rpc_at "$MIKE_PORT" refresh >/dev/null
      out=$(rpc_at "$MIKE_PORT" transfer "{\"destinations\":[${BOB15#,}],\"priority\":1}")
      echo "$out" | grep -q '"tx_hash"' && break
      blocks 4
    done
    echo "$out" | grep -q '"tx_hash"' || die "funding Bob failed: $out"
    blocks 12
    ok "Alice 50,000 BDX (wallet port $(wallet_port Alice)); Bob 29 x 60 BDX (port $(wallet_port Bob))" ;;
  next) say "bonding the next seat"; bond_one; status ;;
  to-epoch)
    h=$(height); pad=$(( EPOCH_BLOCKS - h % EPOCH_BLOCKS + 1 ))
    pgrep -f 'mine.sh loop' >/dev/null && die "stop the miner loop first (Ctrl-C in its terminal), then start it again after"
    say "mining $pad blocks to the next epoch boundary"; mine "$pad"; status ;;
  ''|*[!0-9]*) sed -n '2,14p' "$0"; exit 1 ;;
  *)
    say "bonding seats until $1 are registered"
    while [ "$(seats_json | jget "len(r.get('seats',[]))")" -lt "$1" ]; do bond_one || break; done
    status ;;
esac
