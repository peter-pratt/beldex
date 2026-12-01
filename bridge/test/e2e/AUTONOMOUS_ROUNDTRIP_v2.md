# Hands-Off Round Trip v2 — mint, burn, rotation, takeover (devnet + anvil)

**v2 of `AUTONOMOUS_ROUNDTRIP.md`**, which is kept unchanged. Since that version:
- `bridge_deposit` no longer exists: a deposit is a plain `transfer` to the gateway with a `<chain>:0x<address>` memo;
- `redeemToNative` takes a `string`;
- the fee comes from the contract;
- the signers run as live, standby and key-maker services, under supervision;
- rotation and takeover happen by themselves.

Start from a running setup per `DEVNET_SETUP_v2.md` (devnet, anvil, all services up). Settings are read from `~/.beldex-bridge/anvil/bridge.env`.

EVM accounts used (anvil's public dev keys; worthless anywhere else):

| Account | Address | Use |
|---|---|---|
| #0 | `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266` | admin |
| #1 | `0x70997970C51812dc3A010C7d01b50e0d17dc79C8` | relayer gas |
| #2 | `0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC` | the user who receives and burns wBDX; key `0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a` |
| #9 | `0xa0Ee7A142d267C1f36714E4a8F75612F20a79720` | guardian; key `0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6` |

---

## 1. Status at a glance (paste once in Terminal 3, then type `st`)

```
st() {
set -a; . ~/.beldex-bridge/anvil/bridge.env; set +a
E=http://127.0.0.1:8545
q() { curl -s -m 5 http://127.0.0.1:19191/json_rpc -d "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"$1\",\"params\":$2}" | jq -r "$3"; }
c() { cast call $WBDX "$1" --rpc-url $E 2>/dev/null | cut -d' ' -f1; }
H=$(q get_info '{}' .result.height)
echo "beldex block $H   epoch $((H/120))   next rotation at block $(( (H/120+1)*120 ))"
echo "wBDX supply $(awk -v n="$(c 'totalSupply()(uint256)')" 'BEGIN{printf "%.2f", n/1e9}')   key epoch $(c 'keyEpoch()(uint64)')"
echo "  Pevm    $(c 'currentSigner()(address)')"
echo "  pending $(c 'pendingSigner()(address)')"
echo "  standby $(c 'standbySigner()(address)')   takeover started $(c 'takeoverStartedAt()(uint256)')"
q get_gateway_info "{\"gateway_address\":\"$GATEWAY_ADDR\"}" '.result|"gateway BDX \((.balances[0].amount // 0)/1000000000)   standby \(.has_standby)   takeover running \(.takeover_started_height != 0)\n  Pgw     \(.owner_key)"'
}
```

Backing check: `wBDX supply` must never exceed `gateway BDX`. Every signer also checks this and holds signing if it is broken.

## 2. Mint (BDX → wBDX)

**Terminal 7:** a user wallet, funded by Alice.

```
mkdir -p ~/.beldex-bridge/anvil/user && cd ~/.beldex-bridge/anvil/user
~/Desktop/beldex/beldex/dkg-tss/beldex/build/Linux/dkg-tss-implementation/release/bin/beldex-wallet-cli --devnet --daemon-address 127.0.0.1:19191 --generate-new-wallet user-wallet
```

**Terminal 3:**

```
{
set -a; . ~/.beldex-bridge/anvil/bridge.env; set +a
USER_ADDR=$(cat ~/.beldex-bridge/anvil/user/user-wallet.address.txt)
curl -s http://127.0.0.1:19260/json_rpc -d "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"transfer\",\"params\":{\"destinations\":[{\"address\":\"$USER_ADDR\",\"amount\":1000000000000}],\"priority\":1}}" | jq -c '.result.tx_hash // .error'
echo "transfer unimportant $GATEWAY_ADDR 50 31337:0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
}
```

**Terminal 7:**
1. Type `refresh` until 1,000 is unlocked.
2. Paste the printed `transfer …` line, then confirm with `y`.

What happens next, by itself:
- the deposit reaches the devnet's confirmation depth;
- each live member decrypts the memo and builds the 7-word mint preimage (with `outputIndex`);
- the session signs;
- the payload goes to the mint outbox and the bus;
- relay-watch sends `mint(...)`.

Check:

```
cast call $(grep ^WBDX= ~/.beldex-bridge/anvil/bridge.env | cut -d= -f2) 'balanceOf(address)(uint256)' 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC --rpc-url http://127.0.0.1:8545
```

Expect `50000000000` (50 wBDX, 9 decimals) in about 1–3 min. In the logs (`testdata/serve-beldex-*.log`): `MINT-PAYLOAD`. In relay-watch: the mint sent.

## 3. Burn (wBDX → BDX)

```
{
set -a; . ~/.beldex-bridge/anvil/bridge.env; set +a
USER_ADDR=$(cat ~/.beldex-bridge/anvil/user/user-wallet.address.txt)
cast send $WBDX 'redeemToNative(uint256,string)' 10000000000 "$USER_ADDR" --rpc-url http://127.0.0.1:8545 --private-key 0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a --json | jq -r .status
}
```

What happens next:
- once the burn is `confirmations` deep, the leader builds the release with the release ref;
- each member checks R1–R6 with its own daemon;
- FROST signs; the release goes to the release outbox and is submitted.

In the logs: `RELEASE submitted`. The user's wallet gets **9.9 BDX** (10 − the contract's 0.1 fee) after `refresh`. Other members' copies show `Double spend TX` / `already submitted (ok)`: harmless.

Refusals to try, each refused **before** burning:
- an amount ≤ 0.1 (`BelowMinRedeem`);
- a wrong-network or mistyped address (`BadRedeemAddress`);
- more than `PER_TX_MAX` (`PerTxCap`).

## 4. Rotation (nothing to type)

At each 120-block boundary a new committee is drawn and makes a key. Watch `st`:

| From the boundary | You see |
|---|---|
| ~block 13 | `pending` = the new address; relay-watch sent `rotateSigner` |
| ~block 33 (after `rotateTimelock` 600 s) | `Pevm` changed, `key epoch` +1; relay-watch logged `activate … 0x0f1f7e1a` (`RotationNotReady`) until then: normal |
| ~1 min later | `Pgw` changed (handover-submit sent the hand-over once wBDX moved) |
| ~block 53–55 | `standby` named again for the new owner |

Rotation acks land on L1 from Bob's wallet. `bridge_get_seats` / `bridge_get_standby` show the observed key epochs. Then mint and burn again: the new key signs.

## 5. Takeover drill

Needs a standby named on both sides (`standby` ≠ 0x0, `standby true`).

1. Stop the live signers of **3 of the 6** holders of the current key: the 2026-11-26 block in `bridge/docs/docs V2/BRIDGE_RUNBOOK.md` Part 8b. Only 3 remain and 4 are needed, so nothing can be minted.
2. Make a deposit (§2).
3. After `OUTAGE_WINDOW_SECS` (300 s here), a standby log shows `LIVE KEY NOT MINTING`; the standby begins on wBDX and the gateway. `st` shows `takeover started` ≠ 0 and `takeover running true`.
4. After the delay (600 s on wBDX, 10 blocks on the gateway), it completes on both:
   - `Pevm` = the former standby, `key epoch` +1;
   - `Pgw` = the standby's Pgw;
   - standby shares promoted;
   - **the deposit mints**.
5. Restart the stopped signers (Part 5 of DEVNET_SETUP_v2). At the next boundary, rotation continues from the new owner.

**Variant — cancel:** stop the live signers only after the begin, then start them again before the delay ends. The live key cancels, and the next begin waits a full delay (cooldown).

**Variant — guardian veto:**

```
cast send $WBDX 'vetoStandbyTakeover()' --rpc-url http://127.0.0.1:8545 --private-key 0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6
```

## 6. Absence drill (pause, then resume)

1. Find two members of the **next** committee shortly after a boundary (`bridge_get_committee`).
2. Stop their `dkg-auto` (`./dkg-init.sh --stop-auto` stops all of them; for two only, stop those processes by PID).
3. After two failed attempts, the present members report them. `bridge_get_seats` shows `paused_height` and `paused_until = (epoch+2)·120`, and the next draw leaves them out.
4. Start `dkg-auto` again (`./dkg-init.sh --auto`). Each restarted member sends `bridge_resume` once and the pause ends.

Verified 2026-11-17: exactly one report mined, and both seats resumed before the pause ended.

## 7. Leave drill (bond release after two hand-overs)

1. Get an unbond blob from a seated node: daemon RPC `get_bridge_unbond_cmd` on that node's RPC port.
2. Submit it from that seat's operator wallet: `bridge_unbond <hex>`. This is refused until the first rotation ack has landed.
3. Watch `bridge_get_seats`:
   - the seat is not drawn again;
   - it is unseated after **two** hand-overs on chain 31337 **and** the gateway;
   - the bond unlocks 360 blocks after the request (devnet window), not before the second hand-over.

## 8. What this proves, and what it does not

**Proves:**
- the whole automatic lifecycle on one machine, with real FROST and CGGMP21 and real consensus rules;
- the contract's checks, on the code that would ship.

**Does not prove:**
- separate machines and firewalls;
- systemd units;
- checkpoint finality (the devnet uses `BELDEX_CONFIRMATIONS`);
- EVM finality (anvil uses depth only);
- the 20/14 mainnet committee size;
- governance re-point (needs a 20-node checkpoint quorum).

See `bridge/docs/docs V2/PRODUCTION_CHECKLIST.md` §B.
