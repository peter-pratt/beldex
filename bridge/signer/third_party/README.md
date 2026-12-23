# Vendored cggmp21 (slashing R5a)

`cggmp21 0.6.3` and `cggmp21-keygen 0.5.0`, copied from crates.io and used through
`[patch.crates-io]` in `../Cargo.toml`, with **one read-only change**: the keygen and key-refresh
errors say which check failed and which parties they blame, with the ids of the messages that
show it. The signer uses that to accuse a member that broadcast an invalid proof during Pevm key
generation or aux-info generation (SLASH_IMPLEMENTATION_GUIDE.md, R5a).

No check, message, round, or output of either protocol changes.

## Provenance

Both crates were checked against the published checksums before copying, and the copies were
diffed against a fresh extraction of those `.crate` files (identical):

| crate | version | sha256 of the `.crate` |
|---|---|---|
| cggmp21 | 0.6.3 | `3309aeafc6311b8823faa1ee73e2e776b7fd5a0b3531ee72ec7f1acf40136ffc` |
| cggmp21-keygen | 0.5.0 | `aaa8c850290c494f951abe0350e56c31e4f5664863490197490ff48cb825447d` |

The copied `cggmp21/Cargo.lock` and the `.cargo-ok` markers were removed.

## The change (`cggmp21-blame.patch`)

- `cggmp21-keygen/src/lib.rs`: `BlameCheck { InvalidDecommitment, InvalidSchnorrProof }`,
  `Blame { faulty_party, data_message, proof_message }` (a copy of the crate's own `AbortBlame`
  fields), and `KeygenError::blame() -> Option<(BlameCheck, Vec<Blame>)>`: `Some` for those two
  aborts, `None` for every other error (Feldman, data size, round 1 not reliable, i/o, bugs).
- `cggmp21/src/key_refresh.rs`: `BlameCheck` with one variant per abort reason
  (`InvalidDecommitment`, `InvalidSchnorrProof`, `InvalidModProof`, `InvalidFacProof`,
  `InvalidRingPedersenParameters`, `InvalidX`, `InvalidXShare`, `InvalidDataSize`, `PaillierDec`,
  `Round1NotReliable`), `Blame` re-exported, and `KeyRefreshError::blame()` of the same shape
  (`None` for i/o and internal errors).
- `cggmp21/src/lib.rs`: `cggmp21::keygen` re-exports `Blame` and `BlameCheck`; and
  `use ::key_share as _;`, build only: as a path dependency the crate's own
  `forbid(unused_crate_dependencies)` applies (a registry build caps lints), and `key-share` is
  used only with the `spof` feature.

The ids in `Blame` are the ones the caller gave to each `round_based::Incoming` message.

## Updating

Do not bump either version without redoing all of the above: check the new checksums, copy, apply
`cggmp21-blame.patch` (it must apply without fuzz), and re-run the R5a tests. A version with its
own identifiable abort would replace this patch; that is a decision for the maintainers, not an
update.
