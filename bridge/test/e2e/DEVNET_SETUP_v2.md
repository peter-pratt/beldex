# Devnet Setup v2 — fresh checkout to a fully automatic bridge (all local: devnet + anvil)

**v2 of `DEVNET_SETUP.md`**, which is kept unchanged. The original drove the first DKG, deploy and gateway with `bootstrap-bridge.sh` and signers that needed restarts by hand. Today:
- the first key is made **by the signers themselves** (`dkg-auto`) once the seats reach the activation floor;
- deploy and gateway registration are short manual steps, as the TL wants for a real launch;
- after that, rotation, hand-over, standby and takeover run on their own.

Everything here is local, so no RPC key, MetaMask or test BNB is needed. To bridge the same devnet to the real **BSC testnet** instead, follow `bridge/docs/docs V2/BRIDGE_RUNBOOK.md`. Verified flow: the anvil rehearsal of 2026-11-19 and the BSC demos of 2026-11-25/26 (the same steps with BSC settings).

Paths: the L1 repo at `~/Desktop/beldex/beldex/dkg-tss/beldex` (`$R` below), the contract repo at `~/Desktop/beldex/bridge-contract`, settings in `~/.beldex-bridge/anvil/`.

---

## 0. Build (once)

```
R=~/Desktop/beldex/beldex/dkg-tss/beldex
cd $R/build/Linux/dkg-tss-implementation/release && make -j3 daemon simplewallet wallet_rpc_server
cd $R/bridge/signer && cargo build --release --features serve-live
cd $R/bridge/relayer && cargo build --features submit-http
cd ~/Desktop/beldex/bridge-contract && forge build
```

- `make -j3` at most on a 15 GiB machine.
- The relayer must have `submit-http`, or it cannot broadcast.
- Never ship a signer built with `--all-features`: that includes the test-only trusted dealer.

## 1. Start the devnet and anvil

**Terminal 1:** anvil. Blocks every 2 s give the EVM watcher depth.

```
anvil --block-time 2
```

**Terminal 2:** the devnet, 11 master nodes, seats not bonded yet. Leave it running; it takes 5–7 min until `Use Ctrl-C to exit`.

```
cd ~/Desktop/beldex/beldex/dkg-tss/beldex/utils/local-devnet
DEVNET_MNS=11 DEVNET_BRIDGE_SEATS=11 DEVNET_BRIDGE_BOND_LATER=1 ./.venv/bin/python master_node_network.py --fresh
```

Use 11 nodes at most: 12 or more switch the devnet to POS block production (about one block a minute, epochs of 1–2 h). Each node uses about 330 MB.

Wallet RPC ports, in creation order:

| Port | Wallet | Role |
|---|---|---|
| 19260 | Alice | the user |
| 19261 | Bob | the signers' fee wallet |
| 19262 | Mike | miner address; registers the gateway; pays the hand-over |
| 19263… | Op1… | operators, one per seat |

## 2. Bond the seats; the first key makes itself

**Terminal 3.** Run the whole block **before** starting the miner:

```
{
mkdir -p ~/.beldex-bridge/anvil && chmod 700 ~/.beldex-bridge/anvil
cd ~/Desktop/beldex/beldex/dkg-tss/beldex/utils/local-devnet
./register-seats.sh wallets
R=$HOME/Desktop/beldex/beldex/dkg-tss/beldex
ACK_WALLET_RPC=http://127.0.0.1:19261/json_rpc SIGNER=$R/bridge/signer/target/release/beldex-bridge-signer ./dkg-init.sh --auto
./register-seats.sh 6
./register-seats.sh 11
./register-seats.sh to-epoch
}
```

Expect `seats registered : 11`, `bridge ACTIVE`, `height 361, epoch 3`.

What each step does:
- `wallets` funds Alice and Bob.
- `dkg-init.sh --auto` leaves `dkg-auto` running beside every node.
- `register-seats.sh <n>` bonds seats one at a time from each operator's own wallet, as operators would.
- `to-epoch` mines to the boundary where the first committee is drawn.

**Terminal 4:** the miner. Start it only after `height 361`:

```
cd ~/Desktop/beldex/beldex/dkg-tss/beldex/utils/local-devnet
. demo/common.sh; MINER_ADDR=$(wallet_address Mike) BATCH=1 INTERVAL=30 ./mine.sh loop
```

**Terminal 3.** Wait for the first key to be attested (8–10 min), then save it:

```
{
cd ~/Desktop/beldex/beldex/dkg-tss/beldex/utils/local-devnet
until ./register-seats.sh status | grep -q ATTESTED; do sleep 30; done
V=$(curl -s http://127.0.0.1:19191/json_rpc -d '{"jsonrpc":"2.0","id":"0","method":"bridge_get_standby"}' | jq -r '.result as $r | [$r.attestations[] | select(.round_height==0 and (.voters|length) >= $r.threshold)] | last | "PGW=\(.pgw_vk)\nPEVM=0x\(.pevm_address)"')
if echo "$V" | grep -qE '^PGW=[0-9a-f]{64}$' && echo "$V" | grep -qE '^PEVM=0x[0-9a-f]{40}$'; then echo "$V" | tee ~/.beldex-bridge/anvil/bridge.env; else echo "ERROR: no first key read: nothing saved"; fi
}
```

## 3. Deploy wBDX on anvil

```
{
set -a; . ~/.beldex-bridge/anvil/bridge.env; set +a
cd ~/Desktop/beldex/beldex/dkg-tss/beldex/bridge/test/e2e
INITIAL_SIGNER=$PEVM OUT=$HOME/.beldex-bridge/anvil/bridge.env ./deploy_anvil_v2.sh
}
```

Expect `WrappedBDX proxy : 0x…`, `0x1` four times, `currentSigner` = `PEVM`, `keyEpoch 1`.

`deploy_anvil_v2.sh`:
- deploys with the guardian (anvil account #9);
- sets the redemption minimum, network 2 (devnet), the 0.1 BDX fee, and a 600 s takeover delay;
- uses a `rotateTimelock` of 600 s;
- appends `WBDX`, `EVM_START_BLOCK`, `PER_TX_MAX`, `WINDOW_MINT_CAP` and `RELEASE_FEE` to `bridge.env`, so the signers start with the deployed caps and fee;
- stops with an error if any setting fails to land, and refuses the default anvil key on any chain other than anvil (31337).

The old `deploy_anvil.sh` fails on today's `Deploy.s.sol`: it sets no `GUARDIAN`.

## 4. Register the bridge gateway

```
{
cd ~/.beldex-bridge/anvil
set -a; . ./bridge.env; set +a
VIEW_SECRET=$(openssl rand -hex 31)00
(umask 077; echo "VIEW_SECRET=$VIEW_SECRET" >> bridge.env)
curl -s http://127.0.0.1:19262/json_rpc -d "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"register_gateway_address\",\"params\":{\"gateway_secret\":\"$VIEW_SECRET\",\"owner_key_type\":\"eddsa\",\"owner_key\":\"$PGW\",\"bridge_reserve\":true,\"meta_info\":\"bridge reserve\",\"priority\":1}}" | jq -c '.result.tx_hash // .error'
G='{"jsonrpc":"2.0","id":"0","method":"get_all_gateways"}'
until [ "$(curl -s http://127.0.0.1:19191/json_rpc -d "$G" | jq .result.total)" != 0 ]; do echo waiting for a block...; sleep 10; done
GW=$(curl -s http://127.0.0.1:19191/json_rpc -d "$G" | jq '.result.gateways[-1]')
echo "GATEWAY_ID=$(echo "$GW" | jq -r .gateway_id)" >> bridge.env
echo "GATEWAY_ADDR=$(echo "$GW" | jq -r .address)" >> bridge.env
set -a; . ./bridge.env; set +a
echo "PGW   $PGW"
echo "owner $(curl -s http://127.0.0.1:19191/json_rpc -d "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"get_gateway_info\",\"params\":{\"gateway_address\":\"$GATEWAY_ADDR\"}}" | jq -r .result.owner_key)"
}
```

`PGW` and `owner` must match. `bridge_reserve: true` is sticky: every withdrawal from this gateway must name the burn it pays.

## 5. Start the services

**Terminal 3: live signers, key maker, standby signers.** Repeat all three lines on any restart: the live `serve-live.sh` stops every signer, standby included.

```
cd ~/Desktop/beldex/beldex/dkg-tss/beldex/utils/local-devnet
set -a; . ~/.beldex-bridge/anvil/bridge.env; set +a
R=$HOME/Desktop/beldex/beldex/dkg-tss/beldex
export SIGNER=$R/bridge/signer/target/release/beldex-bridge-signer BELDEX_CONFIRMATIONS=2
export ACK_WALLET_RPC=http://127.0.0.1:19261/json_rpc HANDOVER_BUILDER=http://127.0.0.1:18090
export SUPERVISE=1 RETIRE_AFTER_SECS=60 POLL_SECS=5 BRIDGE_SIGNER_SIGN_TIMEOUT_SECS=120
./serve-live.sh
./dkg-init.sh --auto
ROLE=standby SHARE_SUBDIR=shares-standby MESH_PORT_BASE=7000 OUTAGE_WINDOW_SECS=300 ./serve-live.sh
```

Defaults that fit anvil:
- `CHAIN_ID=31337`, `EVM_RPC=http://127.0.0.1:8545`;
- `EVM_CONFIRMATIONS=1`;
- `EVM_DEPTH_ONLY_FINALITY=1`: anvil has no finalized block, and this is refused off devnet.

The script pins the wBDX implementation it finds behind the proxy. Never put process names on the same command line as `serve-live.sh`: its `pkill -f` would kill your shell.

**Terminal 5: relay-watch** (EVM gas; anvil account #1 as the gas key):

```
cd ~/Desktop/beldex/beldex/dkg-tss/beldex
mkdir -p ~/.beldex-bridge/anvil && (umask 077; echo 59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d > ~/.beldex-bridge/anvil/relayer-gas.key)
B=/tmp/bdx-devnet-$(id -u); export BRIDGE_SIGNER_OXENMQ_ENDPOINT=ipc://$B/beldex-127.0.0.1-19191/devnet/beldexd.sock,ipc://$B/beldex-127.0.0.1-19205/devnet/beldexd.sock
export BRIDGE_SIGNER_RELAY_CMD="$PWD/bridge/relayer/target/debug/beldex-bridge-relayer relay -"
export RELAYER_GAS_KEY_FILE=$HOME/.beldex-bridge/anvil/relayer-gas.key
export RELAYER_STATE_DIR=$HOME/.beldex-bridge/anvil/relayer-state
export RELAYER_CHAINS='[{"chain_id":31337,"rpc_url":"http://127.0.0.1:8545"}]'
./bridge/signer/target/release/beldex-bridge-signer relay-watch
```

(That key is anvil's public dev key #1 and has no value anywhere else. Never use it on a real chain.)

**Terminal 6: handover-submit** (pays the gateway hand-over from Mike's wallet):

```
cd ~/Desktop/beldex/beldex/dkg-tss/beldex
set -a; . ~/.beldex-bridge/anvil/bridge.env; set +a
B=/tmp/bdx-devnet-$(id -u); export BRIDGE_SIGNER_OXENMQ_ENDPOINT=ipc://$B/beldex-127.0.0.1-19191/devnet/beldexd.sock,ipc://$B/beldex-127.0.0.1-19205/devnet/beldexd.sock
export BRIDGE_SIGNER_BELDEXD_RPC_URL=http://127.0.0.1:19191
export BRIDGE_SIGNER_HANDOVER_WALLET_RPC=http://127.0.0.1:19262/json_rpc
export BRIDGE_SIGNER_RELEASE_GATEWAY=$GATEWAY_ID
export BRIDGE_SIGNER_EVM_CHAINS=$(jq -cn --arg c $WBDX '[{chain_id:31337, rpc:"http://127.0.0.1:8545", contract:$c, confirmations:1, per_epoch_cap:"10000000000000", per_tx_max:"1000000000000", depth_only_finality:true}]')
export BRIDGE_SIGNER_HANDOVER_LISTEN=127.0.0.1:18090 BRIDGE_SIGNER_STATUS_LISTEN=127.0.0.1:30090
export BRIDGE_SIGNER_HANDOVER_DIR=$HOME/.beldex-bridge/anvil/handovers
./bridge/signer/target/release/beldex-bridge-signer handover-submit
```

The bridge now runs by itself. Continue with `AUTONOMOUS_ROUNDTRIP_v2.md`.

## 6. Stop

Ctrl-C in Terminals 4, 5 and 6, then:

```
{
cd ~/Desktop/beldex/beldex/dkg-tss/beldex/utils/local-devnet
pkill -f 'serve-live.s[h]'
sleep 1
pkill -f 'beldex-bridge-signe[r]'
sleep 3
./stop-devnet.sh
}
```

Then Ctrl-C anvil. anvil keeps its state in memory only; a fresh devnet needs a fresh anvil, from Part 1.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `bind … Address already in use` in a dkg log | an earlier attempt still holds the port; the next attempt opens on its own |
| no `ATTESTED` after 15 min | `to-epoch` skipped or run twice; check `./register-seats.sh status` |
| height frozen, "Found block" spam | the miner was started without `MINER_ADDR=$(wallet_address Mike)` |
| no standby ever named | blocks too fast for the standby DKG: keep `BATCH=1 INTERVAL=30` |
| signer refuses to start: "test-network setting" | a devnet-only setting on a non-devnet daemon; check `BRIDGE_SIGNER_OXENMQ_ENDPOINT` |
| deposit never minted | no memo (a memo-less deposit is held for ever); otherwise wait: a devnet deposit counts after `BELDEX_CONFIRMATIONS` blocks (2 as exported above, 10 if unset) |
