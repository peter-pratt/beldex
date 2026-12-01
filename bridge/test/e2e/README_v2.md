# Bridge end-to-end harness v2

**v2 of `README.md`**, which is kept unchanged. The original (July 2026) was a manual walk-through: sign a mint by hand, `cast send` it, and the release loop "not yet runnable". All of that now runs by itself. This file is the index of the harness as it is today, plus the manual path kept for checking the cryptography on its own.

| File | Use |
|---|---|
| `DEVNET_SETUP_v2.md` | fresh checkout → devnet + anvil → first key (automatic) → deploy → gateway → all services running |
| `AUTONOMOUS_ROUNDTRIP_v2.md` | with the services running: mint, burn, refusals, rotation, takeover, absence and leave drills |
| `deploy_anvil_v2.sh` | deploy wBDX on anvil with guardian, network, fee, minimum, takeover delay (the old `deploy_anvil.sh` fails: no `GUARDIAN`) |
| `bridge/docs/docs V2/BRIDGE_RUNBOOK.md` | the same devnet against **BSC testnet** (the 25–26 Nov 2026 demos) |
| `DUAL_KEY_HANDOVER_VERIFICATION.md` | record of the 2026-10-06 hand-over run (driven by the older `rotate-ceremony.sh`) |
| `README.md`, `AUTONOMOUS_ROUNDTRIP.md`, `DEVNET_SETUP.md`, `deploy_anvil.sh` | the originals, for history |

## What changed since the originals

| Then | Now |
|---|---|
| `bridge_deposit <gw> <amt> <chain> <addr>` | `transfer <gw> <amt> <chain>:0x<addr>` (the memo rides on an ordinary transfer) |
| mint digest of 6 words; replay by txid | 7 words: `(MINT_TAG, chainid, contract, to, amount, beldexTxid, outputIndex)`; replay by (txid, outputIndex) |
| `redeemToNative(uint256,bytes)` | `redeemToNative(uint256,string)`, refused before burning on a bad address or amount, or while network or fee are unset |
| release fee chosen by the signer (`RELEASE_FEE`) | the contract's `redemptionFee`, set once |
| first DKG by `dkg-init.sh` / `bootstrap-bridge.sh` | `dkg-auto` makes the first key itself when seats reach the floor (`dkg-init.sh --auto` starts it) |
| rotation by `rotate-ceremony.sh` + restarts | automatic every epoch (live, next and standby services; `SUPERVISE=1`) |
| relayer piped by hand | `relay-watch` on the bus; `handover-submit` for the gateway |
| `MESH_USE_CURVE=false` everywhere | CURVE by default; plaintext and depth-only settings refused off devnet |

## Manual crypto-path check (optional)

Use this only to check that a committee signature verifies under the contract, without the services. It needs a devnet with an active committee and `pevm-*` shares on each node. **Stop the live signers first**: they hold the mesh ports.

1. **Preimage** for a mint. `--output-index` is the gateway output within the deposit transaction; it defaults to 0.

```
beldex-bridge-relayer mint-digest --chain-id 31337 --contract <wBDX> --to <recipient> \
    --amount 1000000000 --txid <64 hex> --output-index 0
# preimage: 2add0af7…   (448 hex = 7 words)  → sign this, not the digest
# digest:   1f7900eb…   keccak256(preimage), what the contract ecrecovers
```

2. **Sign it** across the committee: `utils/local-devnet/sign-mint.sh 0x<preimage hex>`. It runs `sign` with `BRIDGE_SIGNER_SIGN_LEG=pevm` on every node and prints `ecrecover : VERIFIED` and the signature.

3. **Payload and broadcast.** Every field is required, including `output_index`:

```
{ "kind": "mint", "contract": "<40hex>", "chain_id": 31337, "to": "<40hex>",
  "amount": "1000000000", "beldex_txid": "<64hex>", "output_index": 0, "sig": "<130hex r‖s‖v>" }
```

```
beldex-bridge-relayer prepare payload.json      # prints chain_id, to, data
cast send <to> <data> --rpc-url http://127.0.0.1:8545 --private-key <any funded anvil key>
```

A second send reverts with `Replay()`. An amount over `perTxMax` reverts with `PerTxCap()`, and over the window with `WindowCap()`.

The release leg has no separate manual path any more: a bridge-reserve gateway refuses a withdrawal without a release ref, and the `serve` signers build, check and submit it (see `bridge/docs/docs V2/WITHDRAWAL_FLOW.md`).
