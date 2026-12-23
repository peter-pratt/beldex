// Copyright (c) 2024, The Beldex Project
//
// Gateway address (HF22) consensus-state helpers. Mirrors the layout of the
// confidential-asset branch's asset_history_utils so the two sit side by side
// after merge. Descriptor history is append-only (like the CA asset op history);
// balances are materialized with exact-inverse rewind (deposits/withdrawals are
// unbounded, so no replay-from-history). This milestone covers the register /
// update descriptor operations; deposit/withdrawal balance mutation is layered
// on in later milestones.

#pragma once

#include <array>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "blockchain_db/blockchain_db.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/tx_extra.h"
#include "cryptonote_config.h"
#include "ringct/rctTypes.h"

namespace cryptonote
{

// Sovereign Bridge (HF23) governance-authorizing quorum resolver. Given a
// height, fills `validators` with the checkpoint quorum's validator pubkeys at
// that height (the set whose supermajority authorizes a freeze/re-point).
// Injected by the caller (blockchain.cpp wraps master_node_list.get_quorum) so
// this leaf util stays free of master-node headers. Returns false if no quorum
// exists for that height.
using checkpoint_quorum_resolver =
    std::function<bool(uint64_t height, std::vector<crypto::public_key>& validators)>;

// Materialized account state <-> blob.
bool load_gateway_account(BlockchainDB& db, const crypto::public_key& gateway_addr, gateway_account_data& acct);
void store_gateway_account(BlockchainDB& db, const crypto::public_key& gateway_addr, const gateway_account_data& acct);

// True if the owner key is well-formed for its variant type.
bool is_valid_gateway_owner_key(const gateway_owner_key_v& owner_key);

// Verify a gateway owner signature over `msg`, dispatching on the stored owner
// key variant and requiring the matching signature alternative (native Schnorr /
// secp256k1 ETH ECDSA / RFC-8032 EdDSA).
bool verify_gateway_owner_signature(const gateway_owner_key_v& owner_key,
                                    const gateway_owner_sig_v& sig,
                                    const crypto::hash& msg);

// Domain-separated message an update tx's ownership proof signs:
//   H(GW_OWNERSHIP || genesis_hash || tx_prefix_hash). The prefix hash (not the
// full tx id) is used so the message doesn't depend on the proof itself (which
// lives in the prunable gateway_proofs), avoiding circularity. genesis_hash
// binds it to a specific chain (see gateway_input_message).
crypto::hash gateway_ownership_message(network_type nettype, const transaction& tx);

// Validate a single descriptor operation against current DB state.
//  register: tx type matches; address id is a valid unused pubkey; owner key
//            well-formed; tx burns >= GATEWAY_ADDRESS_REGISTRATION_FEE.
//  update:   tx type matches; gateway exists and is NOT frozen (HF23); exactly
//            one ownership proof that verifies against the LATEST owner key.
// `hf_version` gates the descriptor format: v0 only until HF23, v1 (which adds the
// `flags` byte — see gateway_descriptor_flags) from HF23 onward.
bool validate_gateway_descriptor_operation(BlockchainDB& db, network_type nettype, const transaction& tx,
                                           const tx_extra_gateway_descriptor_operation& op,
                                           hf hf_version, std::string& reason);

// ---- Sovereign Bridge governance (HF23) ------------------------------------

// Domain-separated, chain-bound messages a governance supermajority signs.
// `governance_seq` is the gateway's current monotonic governance nonce, making
// each attestation set single-use (anti-replay).
crypto::hash gateway_freeze_message(network_type nettype, const crypto::public_key& gateway_id,
                                    bool freeze, uint64_t governance_seq, uint64_t epoch_height);
crypto::hash gateway_repoint_message(network_type nettype, const crypto::public_key& gateway_id,
                                     const gateway_descriptor_base& new_owner_descriptor,
                                     uint64_t governance_seq, uint64_t epoch_height);

// What a gateway's OWNER signs to cancel the standby takeover that began at
// `started_height` (a version-1 tx_extra_gateway_takeover). Bound to the chain, the gateway
// and that takeover, not to any tx, so the owner committee can sign it from chain state
// alone and any wallet can carry it.
crypto::hash gateway_takeover_cancel_message(network_type nettype, const crypto::public_key& gateway_id,
                                             uint64_t started_height);

// What the STANDBY signs to begin a takeover of a gateway whose descriptor is `current`,
// when the gateway has recorded `step_count` takeover steps (its takeover_log size). Bound to
// that descriptor and that count, so a begin cancelled once can never be replayed.
crypto::hash gateway_takeover_begin_message(network_type nettype, const crypto::public_key& gateway_id,
                                            const gateway_descriptor_base& current, uint64_t step_count);
// What the OWNER signs to name `standby` as the standby of a gateway with
// `descriptor_count` descriptors (the step applies to exactly that state).
crypto::hash gateway_standby_name_message(network_type nettype, const crypto::public_key& gateway_id,
                                          uint64_t descriptor_count, const gateway_owner_key_v& standby);

// What the STANDBY signs to prove it can still sign: bound to the standby key and to the
// hash of block `proof_height`, so it cannot be signed before that block exists.
crypto::hash gateway_standby_alive_message(network_type nettype, const crypto::public_key& gateway_id,
                                           const gateway_owner_key_v& standby, uint64_t proof_height,
                                           const crypto::hash& block_hash);
// The block a standby proves itself over now: the latest slot boundary a few blocks behind
// the tip (so members reading a block apart agree, and a tip reorg does not void it).
uint64_t gateway_standby_alive_height(network_type nettype, uint64_t chain_height);

// The bytes a committee member signs to attest that its committee generated a key, and the
// check of one member's signature against that committee's signer keys.
std::string bridge_key_attestation_message(network_type nettype, const tx_extra_bridge_key_attestation& att);
bool verify_bridge_key_attestation(const tx_extra_bridge_key_attestation& att,
                                   const std::vector<crypto::ed25519_public_key>& signer_keys,
                                   network_type nettype, std::string& reason);

// What every reporter of an absence report signs (the reporters are not in it: all sign the
// same statement): DOMAIN || genesis(32) || version(u8) || epoch(u64 LE) || count(u16 LE) ||
// each absent index (u16 LE).
std::string bridge_absence_message(network_type nettype, const tx_extra_bridge_absence& report);
// An absence report against its committee's signer keys (by committee index): 1 to
// size - threshold absent members, ascending and distinct; at least `threshold` reporters,
// ascending, distinct, none of them absent, each signature valid.
bool verify_bridge_absence_report(const tx_extra_bridge_absence& report,
                                  const std::vector<crypto::ed25519_public_key>& signer_keys,
                                  size_t threshold, network_type nettype, std::string& reason);
// What a paused seat's signer key signs to end its pause: DOMAIN || genesis(32) ||
// master node pubkey(32) || paused_height(u64 LE).
std::string bridge_resume_message(network_type nettype, const tx_extra_bridge_resume& resume);
bool verify_bridge_resume(const tx_extra_bridge_resume& resume, const crypto::ed25519_public_key& signer_key,
                          network_type nettype, std::string& reason);

// What the STANDBY signs to complete the takeover that began at `started_height`.
crypto::hash gateway_takeover_complete_message(network_type nettype, const crypto::public_key& gateway_id,
                                               uint64_t started_height);

// A version-1 (standalone) takeover step against the stored state at the chain tip:
//  - begin:    a standby, no takeover running or cooling down, the right step count, and the
//              standby's signature;
//  - complete: the named takeover running and ready, new_owner the standby, and the
//              standby's signature;
//  - cancel:   the named takeover running, and the owner's signature.
bool validate_gateway_takeover_step(BlockchainDB& db, network_type nettype,
                                    const tx_extra_gateway_takeover& t, std::string& reason);

// Verify a supermajority attestation set (`evidence`) over `msg` against the
// checkpoint quorum resolved for `epoch_height`. Requires at least
// ceil(SUPERMAJORITY_NUM/DEN · quorum_size) signatures, each from a distinct,
// in-range, strictly-ascending voter index, verifying against that voter's
// quorum pubkey. Deliberately a larger set than the t+1 bridge committee so a
// compromised committee cannot self-authorize (plan §G.1).
bool verify_gateway_governance_evidence(const std::vector<gateway_governance_signature>& evidence,
                                        uint64_t epoch_height, const crypto::hash& msg,
                                        const checkpoint_quorum_resolver& resolve_quorum,
                                        std::string& reason);

// ---- Bridge accountability slash (HF23, plan §10 Phase F) ------------------
// The **raw** canonical bytes the bridge committee signs (ed25519) and consensus
// re-verifies for a slash report. Domain-separated (hashkey::BRIDGE_SLASH) and
// genesis-bound (no cross-net replay). MUST match the off-chain signer's
// `slash::SlashReport::canonical` byte-for-byte:
//   BRIDGE_SLASH ‖ genesis ‖ scheme(1) ‖ transcript_root(32) ‖ failing_check(1)
//                ‖ accused_index(u16 LE) ‖ epoch(u64 LE) ‖ height(u64 LE)
// Note: ed25519 signs the message directly, so this returns the bytes, not a hash.
std::string bridge_slash_message(network_type nettype, const tx_extra_bridge_slash& slash);

// ---- Bridge mesh wire v2: the signed messages slashing evidence is made of ----------
// (bridge/docs/V2/spec/slash_ref/WIRE_V2_SPEC.md; the signer's wire.rs and wire_auth.rs.)
// A mesh message's canonical bytes, all integers little-endian:
//   leg(1: 0 Pevm, 1 Pgw) ‖ epoch(8) ‖ payload_hash(32) ‖ attempt(4) ‖ from(2) ‖ type(1) ‖ body
// A v2 signature is ed25519 over "BRIDGE_WIRE_V2" ‖ genesis(32) ‖ key_id(8) ‖ canonical,
// under the sender's bridge-seat signer_ed25519. Only v2 messages are ever evidence.
// The genesis hash every bridge signature on `nettype` is bound to.
const crypto::hash& bridge_chain_genesis(network_type nettype);
constexpr uint8_t BRIDGE_LEG_PEVM = 0;
constexpr uint8_t BRIDGE_LEG_PGW  = 1;
namespace bridge_wire_type
{
  // 0-7 as the signer's wire.rs (7 = Ready, this tree's), then wire v2's 8-12.
  enum : uint8_t { propose = 0, ack = 1, nack = 2, round = 3, signature = 4, distribute_ack = 5,
                   rotation_ack_sig = 6, ready = 7, ack_for = 8, slash_accuse_sig = 9, probe = 10,
                   probe_answer = 11, forward = 12 };
}
// One parsed mesh message. `body` is the type's body: for a length-prefixed body (Propose,
// Round, Signature, RotationAckSig, SlashAccuseSig) its bytes without the length; for a
// fixed one (Nack 1, AckFor 32, Probe 16, ProbeAnswer 17 bytes) those bytes; else empty.
struct bridge_wire_msg
{
  uint8_t      leg = 0;
  uint64_t     epoch = 0;
  crypto::hash payload_hash{};
  uint32_t     attempt = 0;
  uint16_t     from = 0;
  uint8_t      type = 0;
  std::string  body;
};
// Parse a message's canonical bytes: its one encoding only. Refuses an unknown leg or type
// (a Forward frame is never evidence, so it is unknown here), a Nack reason other than 0-2, a
// ProbeAnswer flag other than 0-1, a short body, and any byte after the body.
bool parse_bridge_wire_msg(std::string_view canonical, bridge_wire_msg& out);

using bridge_key_id = std::array<uint8_t, 8>;
// The key id of a key-generation run, which has no key yet.
inline constexpr bridge_key_id BRIDGE_NO_KEY_ID{};
// SHA-256("BRIDGE_KEY_ID_V1" ‖ leg ‖ key)[0..8]: `key` is the 32-byte gateway group key
// (Pgw) or the 20-byte wBDX signer address (Pevm).
bridge_key_id bridge_wire_key_id(uint8_t leg, std::string_view key);
// Whether `sig` is a v2 signature of `canonical` on network `genesis` for `key_id`.
bool verify_bridge_wire_v2(const crypto::hash& genesis, const bridge_key_id& key_id, std::string_view canonical,
                           const crypto::ed25519_signature& sig, const crypto::ed25519_public_key& signer);

// The messages a member may send only once per slot, and the check a second, different one
// proves (the signer's detect::once_only must be the same list):
//   Propose → 4; AckFor → 5; Pgw Round sub-kind 1 (FROST commitment, key-generation
//   round 1) → 1; Pgw Round sub-kind 3 (key-generation echo) → 7; Pevm Round sub-kind 9
//   with a body (a signing HELLO's contribution) → 6. Everything else may differ: nullopt.
std::optional<uint8_t> bridge_once_only_check(const bridge_wire_msg& m);

// A frame as evidence carries it: the canonical bytes and the v2 signature.
struct bridge_signed_frame
{
  std::string               canonical;
  crypto::ed25519_signature sig{};
};
// Evidence kinds 1 and 3: for each frame `u32 LE len ‖ canonical(len) ‖ sig(64)`.
bool parse_bridge_frame_list(std::string_view evidence, std::vector<bridge_signed_frame>& out);
std::string encode_bridge_frame_list(const std::vector<bridge_signed_frame>& frames);

// What a slash report's evidence is (tx_extra_bridge_slash version 3).
namespace bridge_slash_evidence_kind
{
  enum : uint8_t { frames = 1, bundle = 2, mint_approval = 3 };
}
// The largest evidence a report may carry (the signer's MAX_EVIDENCE_BYTES).
inline constexpr size_t MAX_BRIDGE_SLASH_EVIDENCE = 16 * 1024;

// The keys a committee generated and attested (bridge_key_attestation_record): a v2 message
// of a signing run of that committee is bound to the key id of one of them.
struct bridge_committee_key
{
  crypto::eddsa_public_key pgw_vk{};
  crypto::eth_address      pevm_address{};
};

// A deposit as the chain holds it, for judging a mint approval (R10a).
struct bridge_deposit
{
  bool     found = false;             // the transaction exists
  uint64_t height = 0;                // its block
  bool     to_bridge_gateway = false; // the output is a native-asset gateway output to THE bridge gateway
  uint64_t amount = 0;                // that output's amount
};
// The chain view a mint approval is judged against: the deposits, and the height before the
// block being judged (so every node judges against the same chain).
struct bridge_mint_view
{
  std::function<bridge_deposit(const crypto::hash& txid, uint32_t output_index)> resolve;
  uint64_t chain_height = 0;
};
// The wBDX mint domain tag, word 0 of every mint preimage: keccak256 of this string. MUST be
// the tag the signer (watch.rs MINT_TAG), the relayer (digest.rs) and the wBDX contract use, or
// a contradicted mint is never recognised.
inline constexpr std::string_view BRIDGE_MINT_TAG_STRING = "BELDEX_BRIDGE_MINT_V1";
crypto::hash bridge_mint_tag();

// Verify a bridge slash report.
//
// Versions 0 and 2 carry no evidence: an **attributed** fault co-signed by ≥ `threshold`
// distinct, strictly-ascending committee members (not the accused), each ed25519 signature
// valid over `bridge_slash_message` under that member's `signer_ed25519`. Only the checks a
// member must judge for itself (0 bad FROST share, 2 bad key-generation package, 8 bad Pevm
// key-generation proof) are taken on a vote.
//
// Version 3 carries its evidence; `transcript_root` must be SHA-256(evidence):
//   kind 1, two conflicting frames: two different signed messages of one once-only slot from
//     the accused, both v2 for one key id of its committee (`keys`), or NO_KEY_ID for the
//     key-generation checks 1 and 7. No accusers: the accused's own signatures prove it.
//   kind 2, a bundle the accusers checked: as versions 0/2 (checks 0, 2, 8 only).
//   kind 3, a mint approval (R10a, check 9, Pevm): the leader's Propose of a mint preimage
//     and the accused's AckFor of it, both v2 for the committee's Pevm key id, citing a
//     deposit that exists, is BRIDGE_SLASH_DEPOSIT_DEPTH deep (`mint`), and contradicts it.
//     No accusers: the chain is the judge. Never on DEVNET (no checkpoint finality there).
//
// `signer_keys` is the committee's per-member signer_ed25519, by committee index (all-zero
// for a member that cannot be keyed, which can then never count). Unattributed faults
// (check 3) are never slashable.
bool verify_bridge_slash_evidence(const tx_extra_bridge_slash& slash,
                                  const std::vector<crypto::ed25519_public_key>& signer_keys,
                                  size_t threshold, network_type nettype, std::string& reason,
                                  const std::vector<bridge_committee_key>* keys = nullptr,
                                  const bridge_mint_view* mint = nullptr);

// The canonical, genesis-bound bytes an observing committee signs to attest a wBDX
// signer rotation (HF23, plan §12 H.6.3). MUST match the off-chain signer's
// `rotation_ack.rs::RotationAck::canonical` byte-for-byte:
//   BRIDGE_ROTATION_ACK ‖ genesis ‖ version(u8) ‖ chain_id(u64 LE) ‖ contract(20) ‖
//   key_epoch(u64 LE) ‖ new_signer(20) ‖ evm_txid(32) ‖ log_index(u32 LE)
// The observing committee's L1 `epoch` is NOT part of these bytes. ed25519 signs the
// message directly.
std::string bridge_rotation_ack_message(network_type nettype, const tx_extra_bridge_rotation_ack& ack);

// Verify a bridge rotation ack: the current version, a 20-byte contract and new_signer,
// co-signed by ≥ `threshold` distinct, strictly-ascending
// committee members, each ed25519 signature valid over `bridge_rotation_ack_message`
// under that member's `signer_ed25519`. `signer_keys` is the observing committee's
// per-member signer_ed25519, ordered by committee index. Returns false (with `reason`)
// on a malformed new_signer, out-of-range/non-ascending index, too few/many signatures,
// or any bad signature. The consensus intake check `beldexd` runs before advancing its
// observed key epoch.
bool verify_bridge_rotation_evidence(const tx_extra_bridge_rotation_ack& ack,
                                     const std::vector<crypto::ed25519_public_key>& signer_keys,
                                     size_t threshold, network_type nettype, std::string& reason);

// Release replay guard (HF23, GATEWAY_RELEASE_REPLAY_GUARD.md).
// The canonical per-burn ref a bridge release discharges:
//   H(GW_RELEASE_REF ‖ chain_id (u64 LE) ‖ evm_txid (32) ‖ log_index (u32 LE))
// Always derived from the carried raw fields — a stored hash is never trusted.
crypto::hash gateway_release_ref_hash(uint64_t chain_id, const crypto::hash& evm_txid, uint32_t log_index);

// All tx_extra_gateway_release_ref fields on a tx (validation enforces at most one).
std::vector<tx_extra_gateway_release_ref> extract_gateway_release_refs(const transaction& tx);

// The (source gateway, ref hash) pairs a bridge-era tx discharges: each carried release
// ref, against every gateway the tx withdraws from. Block apply, rewind and the permanent
// index backfill all record exactly these.
std::vector<std::pair<crypto::public_key, crypto::hash>> gateway_release_ref_records(const transaction& tx);

// Phase I mint bus: the bytes a publishing committee member signs with its
// `signer_ed25519` so the daemon can authenticate the publisher of a mint payload:
//   BRIDGE_MINT_PUBLISH ‖ genesis ‖ payload
// (ed25519 signs the message directly, as with bridge_rotation_ack_message.)
std::string bridge_mint_publish_message(network_type nettype, std::string_view payload);

// Validate a freeze / re-point op against current DB state + governance
// evidence. Gated on HF23 by the caller. Freeze: gateway exists; op.governance_seq
// == the gateway's current nonce; evidence is a valid supermajority over the
// freeze message. Re-point: gateway exists; op.governance_seq == current nonce;
// new owner key well-formed; evidence valid over the re-point message.
bool validate_gateway_freeze_operation(BlockchainDB& db, network_type nettype, const transaction& tx,
                                       const tx_extra_gateway_freeze& op,
                                       const checkpoint_quorum_resolver& resolve_quorum, std::string& reason);
// Governance is signed by the checkpoint quorum of a recent block: below the tip and no more
// than gateway_governance_max_age_blocks back.
bool governance_height_is_recent(BlockchainDB& db, network_type nettype, uint64_t epoch_height, std::string& reason);
bool validate_gateway_repoint_operation(BlockchainDB& db, network_type nettype, const transaction& tx,
                                        const tx_extra_gateway_repoint& op,
                                        const checkpoint_quorum_resolver& resolve_quorum, std::string& reason);

// Message a withdrawal input signature signs:
//   H(GW_INPUT_SIG || genesis_hash || tx_prefix_hash).
// One gateway_input_sig per txin_gateway, order-matched to the gateway inputs.
// genesis_hash binds the signature to a specific chain (no key image ⇒
// otherwise cross-chain replayable, even across forks sharing a nettype);
// signer and verifier MUST pass the same nettype.
crypto::hash gateway_input_message(network_type nettype, const transaction& tx);

// What a gateway owner (or its external signer) can independently verify about
// an unsigned withdrawal BEFORE signing, so a compromised daemon cannot trick
// the owner into authorizing a theft. For gateway→wallet withdrawals the
// recipient outputs are stealth (amounts hidden in commitments), so the
// recoverable facts are the source gateway, the exact total debit
// (txin_gateway.amount — how much leaves this gateway), and the fee. For
// gateway→gateway withdrawals each destination gateway id and amount is also
// transparent and returned in `gateway_dests`.
struct gateway_withdraw_summary
{
  crypto::public_key source_gateway_id{};
  uint64_t           total_debit = 0;   // amount removed from the source gateway
  uint64_t           fee         = 0;
  bool               to_wallet   = false; // true: stealth outputs; false: gateway outputs
  std::vector<std::pair<crypto::public_key, uint64_t>> gateway_dests; // only for gateway→gateway
  crypto::hash       hash_to_sign{};     // recomputed from the blob, NOT trusted from the daemon
};

// Checks on a bridge release beyond "every output pays the recipient this much".
// Signing policy for automatic payouts, not consensus: locked transfers stay valid
// elsewhere.
//
// verify_gateway_release_unlocks: a standard v4 tx whose outputs all unlock at once.
// A payout locked for years still opens to the right recipient and amount.
//
// verify_gateway_release_tx_key: the tx's single public key is the disclosed secret's.
// Outputs are checked by deriving them from the disclosed secret; a wallet finds them by
// deriving from the public key in tx extra. If the two differ the check passes and the
// recipient's wallet never sees the payment.
bool verify_gateway_release_unlocks(const transaction& tx, std::string& reason);
bool verify_gateway_release_tx_key(const transaction& tx, const crypto::secret_key& tx_key,
                                   std::string& reason);

// Decode an unsigned withdrawal tx into the facts above and recompute
// hash_to_sign locally. The signer compares the summary against its intent and
// signs `summary.hash_to_sign` — never a bare hash handed over by the daemon.
// Returns false (with reason) if the tx is not a well-formed single-source
// gateway withdrawal.
bool summarize_gateway_withdraw(network_type nettype, const transaction& tx,
                                gateway_withdraw_summary& out, std::string& reason);

// Convenience: does the tx contain any gateway construct (in/out/descriptor op)?
bool tx_has_gateway_constructs(const transaction& tx);

// Full per-tx gateway validation against current DB state (called from
// check_tx_inputs): descriptor ops (register/update), deposits (tx_out_gateway)
// and withdrawals (txin_gateway sig + balance). `hf_version` gates HF22 rules
// (e.g. asset_id == null_aid). Order-matched gateway_input_sig verification and
// a pre-apply balance-sufficiency check are done here; the authoritative
// under/overflow check happens in append at block-apply time.
bool validate_tx_gateway_operations_against_db(BlockchainDB& db, network_type nettype, const transaction& tx,
                                               hf hf_version, const checkpoint_quorum_resolver& resolve_quorum,
                                               std::string& reason);

// Message both legs of a gw→wallet withdrawal balance proof sign:
//   H(GW_BALANCE || genesis_hash || tx_prefix_hash).
crypto::hash gateway_balance_message(network_type nettype, const transaction& tx);

// The tx's balance proof, or nullptr if none. At most one is valid (enforced
// during validation).
const gateway_balance_proof* get_gateway_balance_proof(const transaction& tx);

// Build / verify the gw→wallet withdrawal balance proof. mask_sum is the sum
// of the output commitment masks (mask_point = mask_sum·G); tx_key is the tx
// secret key (binds the proof to this tx). Verification enforces canonical
// scalars via crypto::check_signature, so the proof is non-malleable.
bool generate_gateway_balance_proof(network_type nettype, const transaction& tx,
                                    const crypto::secret_key& mask_sum,
                                    const crypto::secret_key& tx_key,
                                    gateway_balance_proof& proof);
bool verify_gateway_balance_proof(network_type nettype, const transaction& tx,
                                  const gateway_balance_proof& proof, std::string& reason);

// Connection-time commitment-sum check for a gateway→wallet withdrawal
// (Σ outPk.mask + fee·H − Σgw_in·H − mask_point == 0). Guarantees amount
// balance at block connection, not only at pool ingress.
bool verify_gateway_wallet_balance(const transaction& tx, std::string& reason);

// Net transparent gateway commitment for the native RCT balance equation:
//   Σ gw_out·H − Σ gw_in·H − mask_point (mask_point only on gw→wallet
// withdrawals; generator from asset_id; null_aid → H).
// Added to the output side so sum(pseudoOuts) == sum(outPk) + fee·H + offset.
rct::key gateway_balance_offset(const transaction& tx);

// Plain-arithmetic balance check for a pure-gateway tx (RCTType::Null, only
// gateway in/out): Σ gw_in == Σ gw_out + fee, with fee = Σgw_in − Σgw_out.
bool verify_pure_gateway_balance(const transaction& tx, uint64_t& fee, std::string& reason);

// Dry-run of append against a block-local running balance (seeded from DB,
// deposits applied before withdrawals per tx, txs processed in block order)
// WITHOUT writing anything. Called from handle_block_to_main_chain BEFORE
// m_db->add_block() so an over-withdrawal (or any other block-invalidating
// gateway op — including cross-tx aggregate overdraw that per-tx validation
// cannot see) is rejected while the chain is still untouched. This makes
// append a true invariant-assert that cannot fail on a block that has already
// been written — closing the non-atomic-append defect where a post-add_block
// failure was "undone" by a rewind that assumed append had applied.
bool simulate_gateways_from_transactions(BlockchainDB& db, const std::vector<transaction>& txs,
                                         uint64_t block_height, bool bridge_active, std::string* reason = nullptr);

// Read the transaction history for a gateway (height-ascending, paginated).
std::vector<crypto::hash> get_gateway_history(BlockchainDB& db, const crypto::public_key& gateway_addr, uint64_t offset, uint64_t count);

// Apply / exact-inverse rewind of ALL gateway state changes (descriptor ops,
// deposit/withdrawal balance mutations, and HF23 governance freeze/re-point +
// per-window release-cap accounting) at block add / pop. `block_height` is the
// height of the block being applied/popped; it drives the fixed-calendar release
// window (floor(height / GATEWAY_RELEASE_WINDOW_BLOCKS)) and is authoritative for
// the cap check (which cannot be finalized at tx-validation time — plan §A.3).
// `bridge_active` (hf_version >= feature::BRIDGE) gates the release-cap
// accounting so HF22 withdrawals are not cap-accounted; it must be passed
// identically at append and the matching rewind.
bool append_gateways_from_transactions(BlockchainDB& db, const std::vector<transaction>& txs,
                                       uint64_t block_height, bool bridge_active, std::string* reason = nullptr);
bool rewind_gateways_from_transactions(BlockchainDB& db, const std::vector<transaction>& txs,
                                       uint64_t block_height, bool bridge_active, std::string* reason = nullptr);

// Decoded plaintext of a gateway bridge memo (see tx_extra_gateway_bridge_memo).
struct gateway_bridge_memo_plaintext
{
  uint64_t chain_id = 0;   // destination chain's real EIP-155 id
  crypto::eth_address evm_addr{};
};

// Mirror-image of encrypt_gateway_bridge_memo (cryptonote_tx_utils.cpp):
// recomputes the same DH mask using the gateway's view secret key and the tx's
// public key (pulled from tx_extra_pub_key), then XORs it against the memo's
// ciphertext. gateway_view_secret_key is the secret key paired with the
// gateway's identity (gateway_addr / tx_out_gateway.gateway_addr), NOT the
// gateway_owner_key_v spend-authorization key -- these are separate keys.
// Gateway outputs always use the tx's single main key (never
// additional_tx_public_keys, see the construct_tx_with_tx_key guard in
// cryptonote_tx_utils.cpp), so there is no per-output key ambiguity here.
// Only memos addressed to this gateway are decrypted: the referenced output's
// gateway_addr must equal the public key of gateway_view_secret_key. A tx can
// carry outputs (and memos) for several gateways, and skipping that check would
// mean wrong-key decrypt attempts on other gateways' memos, caught only by the
// 4-byte zero padding (i.e. with probability 1 - 2^-32).
// Returns false if memo.output_index doesn't name a tx_out_gateway in tx, if
// that output belongs to a different gateway, or if the zero-padding integrity
// check fails (wrong key / not a real memo).
bool decrypt_gateway_bridge_memo(const transaction& tx, const tx_extra_gateway_bridge_memo& memo,
                                 const crypto::secret_key& gateway_view_secret_key,
                                 gateway_bridge_memo_plaintext& out);

// Structural consensus check for every tx_extra_gateway_bridge_memo in tx:
// version supported, output_index in range and names a tx_out_gateway, no
// duplicate output_index across memos. Content (chain_id/evm_addr) is
// never inspected -- it's inside the ciphertext, invisible to validators.
bool validate_gateway_bridge_memos(const transaction& tx, std::string& reason);

} // namespace cryptonote
