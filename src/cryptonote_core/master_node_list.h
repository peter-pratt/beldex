// Copyright (c)      2018, The Beldex Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#pragma once

#include <optional>
#include <chrono>
#include <functional>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <string_view>
#include "cryptonote_basic/hardfork.h"
#include "serialization/serialization.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_core/master_node_rules.h"
#include "cryptonote_core/master_node_voting.h"
#include "cryptonote_core/master_node_quorum_cop.h"
#include "common/util.h"

namespace cryptonote
{
class Blockchain;
class BlockchainDB;
struct checkpoint_t;
struct bridge_mint_view;     // gateway_utils.h
struct bridge_committee_key; // gateway_utils.h
}; // namespace cryptonote

namespace uptime_proof
{
  class Proof;
}

namespace master_nodes
{
  constexpr uint64_t INVALID_HEIGHT = static_cast<uint64_t>(-1);

  // HF23: how many bridge epochs a committee stays resolvable after its state leaves the
  // short-term history. Rotation acks, slash reports, the mint bus and a restarting signer
  // all look up the committee of an epoch that may have started many hours earlier, and the
  // short-term history (12h) is shorter than one mainnet epoch (24h).
  inline constexpr uint64_t BRIDGE_COMMITTEE_HISTORY_EPOCHS = 7;

  // HF23: the oldest committee epoch a transaction may name, counted back from the epoch the
  // transaction is checked in. Every node keeps a committee at least this long (the archive
  // keeps BRIDGE_COMMITTEE_HISTORY_EPOCHS behind the short-term history), so every node can
  // judge such a transaction, whatever its --store-quorum-history setting. A transaction
  // naming an older epoch is refused by every node alike.
  inline constexpr uint64_t BRIDGE_COMMITTEE_CONSENSUS_EPOCHS = BRIDGE_COMMITTEE_HISTORY_EPOCHS - 1;
  static_assert(BRIDGE_COMMITTEE_CONSENSUS_EPOCHS >= 1 && BRIDGE_COMMITTEE_CONSENSUS_EPOCHS < BRIDGE_COMMITTEE_HISTORY_EPOCHS,
                "the consensus window must stay inside the committee history every node keeps");

  // How long, in blocks behind the short-term history, every node keeps a bridge epoch's committee
  // in its state archive (which a consensus lookup reads, unlike the optional quorum history):
  // the history above, or as long as a fault stays slashable and one epoch more, whichever is
  // longer. Slash reports are judged against committees kept this long and are not held to the
  // shorter window below: a cheater's bond stays locked for the whole evidence window, so a
  // report about it must be able to land for as long. Rotation acks and key attestations use
  // the window below.
  constexpr uint64_t bridge_committee_retention_blocks(cryptonote::network_type nettype)
  {
    const uint64_t history = BRIDGE_COMMITTEE_HISTORY_EPOCHS * cryptonote::bridge_epoch_blocks(nettype);
    const uint64_t slashable = cryptonote::bridge_slash_evidence_blocks(nettype) + cryptonote::bridge_epoch_blocks(nettype);
    return history > slashable ? history : slashable;
  }

  // Whether a transaction checked at `height` (the height of the block it would be in) may name
  // committee `epoch`: no more than BRIDGE_COMMITTEE_CONSENSUS_EPOCHS before the current epoch,
  // and not after it. Sets `reason` when it may not. Not used for slash reports (see above).
  bool bridge_epoch_recent_enough(uint64_t epoch, uint64_t height, cryptonote::network_type nettype, std::string& reason);

  // G1-2: what a network that takes its bridge identities only from pins
  // (cryptonote::bridge_requires_pins) is missing once HF23 is scheduled on it; empty when
  // nothing is. Unpinned there, no gateway owner change and no rotation ack would ever count,
  // so every departing seat's bond would stay locked with nothing saying why. A daemon
  // refuses to start on such a build. The first overload takes its inputs for tests.
  std::string bridge_missing_pins(cryptonote::network_type nettype,
                                  bool hf23_scheduled,
                                  std::string_view gateway_pin,
                                  const std::vector<cryptonote::BridgeChain>& chains);
  std::string bridge_missing_pins(cryptonote::network_type nettype);

  struct checkpoint_participation_entry
  {
    uint64_t height = INVALID_HEIGHT;
    bool voted      = true;

    bool pass() const { return voted; };
  };

  struct POS_participation_entry
  {
    uint64_t height = INVALID_HEIGHT;
    uint8_t round = 0;
    bool voted = true;

    bool pass() const { return voted; }
  };
  struct timestamp_participation_entry
  {
    bool participated = true;

    bool pass() const { return participated; }; 
  };

  struct timesync_entry
  {
    bool in_sync = true;

    bool pass() const { return in_sync; }
  };

  template <typename ValueType, size_t Count = QUORUM_VOTE_CHECK_COUNT>
  struct participation_history {
    std::array<ValueType, Count> history;
    size_t write_index = 0;

    void reset() { write_index = 0; }

    void add(const ValueType& entry) { history[write_index++ % history.size()] = entry; }
    void add(ValueType&& entry) { history[write_index++ % history.size()] = std::move(entry); }

    // Returns the number of failures we have stored (of the last Count records).
    size_t failures() const {
      return std::count_if(begin(), end(), [](auto& e) { return !e.pass(); });
    }
    size_t passes() const { return size() - failures(); }

    bool empty() const { return write_index == 0; }
    size_t size() const { return std::min(history.size(), write_index); }
    constexpr size_t max_size() const noexcept { return Count; }

    ValueType* begin() { return history.data(); }
    ValueType* end() { return history.data() + size(); }
    const ValueType* begin() const { return history.data(); }
    const ValueType* end() const { return history.data() + size(); }
  };

  inline constexpr auto NEVER = std::chrono::steady_clock::time_point::min();

  struct proof_info
  {
    proof_info();
    // proof_info holds a std::unique_ptr<uptime_proof::Proof> to a forward-declared
    // type, so its special members must be defined out-of-line (in master_node_list.cpp,
    // where uptime_proof::Proof is complete). Otherwise every TU that emits proof_info's
    // machinery (e.g. a BaseTestDB vtable's inline proof map) would need the complete
    // type. Move-only (the unique_ptr deletes copy); moves are used by the proofs map.
    proof_info(proof_info&&);
    proof_info& operator=(proof_info&&);
    ~proof_info();

    participation_history<POS_participation_entry> POS_participation;
    participation_history<checkpoint_participation_entry> checkpoint_participation;
    participation_history<timestamp_participation_entry> timestamp_participation;
    participation_history<timesync_entry> timesync_status;

    uint64_t timestamp           = 0; // The actual time we last received an uptime proof (serialized)
    uint64_t effective_timestamp = 0; // Typically the same, but on recommissions it is set to the recommission block time to fend off instant obligation checks
    std::array<std::pair<uint32_t, uint64_t>, 2> public_ips = {}; // (not serialized)

    // See set_storage_server_peer_reachable(...) and set_belnet_peer_reachable(...)
    struct reachable_stats {
        std::chrono::steady_clock::time_point
            last_reachable = NEVER,
            first_unreachable = NEVER,
            last_unreachable = NEVER;

        // Returns whether or not this stats indicates a node that is currently (probably) reachable:
        // - true if the last test was a pass (regardless of how long ago)
        // - false if the last test was a recent fail (i.e. less than REACHABLE_MAX_FAILURE_VALIDITY ago)
        // - nullopt if the last test was a failure, but is considered stale.
        // Both true and nullopt are considered a pass for master node testing.
        std::optional<bool> reachable(const std::chrono::steady_clock::time_point& now = std::chrono::steady_clock::now()) const;

        // Returns true if this stats indicates a node that has recently failed reachability (see
        // above) *and* has been unreachable for at least the given grace time (that is: there is
        // both a recent failure and a failure more than `grace` ago, with no intervening
        // reachability pass reports).
        bool unreachable_for(std::chrono::seconds threshold, const std::chrono::steady_clock::time_point& now = std::chrono::steady_clock::now()) const;

    };
    reachable_stats ss_reachable{};
    reachable_stats belnet_reachable{};

    // Unlike all of the above (except for timestamp), these values *do* get serialized
    std::unique_ptr<uptime_proof::Proof> proof{};

    // Derived from pubkey_ed25519, not serialized
    crypto::x25519_public_key pubkey_x25519 = crypto::x25519_public_key::null();

              // Updates pubkey_ed25519 to the given key, re-deriving the x25519 key if it actually changes
    // (does nothing if the key is the same as the current value).  If x25519 derivation fails then
    // both pubkeys are set to null.
    void update_pubkey(const crypto::ed25519_public_key &pk);

    // Called to update data received from a proof is received, updating values in the local object.
    // Returns true if serializable data is changed (in which case `store()` should be called).
    // Note that this does not update the m_x25519_to_pub map if the x25519 key changes (that's the
    // caller's responsibility).
    bool update(uint64_t ts, std::unique_ptr<uptime_proof::Proof> new_proof, const crypto::x25519_public_key &pk_x2);
    // TODO: remove after HF18
    bool update(uint64_t ts, uint32_t ip, uint16_t s_https_port, uint16_t s_omq_port, uint16_t q_port, std::array<uint16_t, 3> ver, const crypto::ed25519_public_key &pk_ed, const crypto::x25519_public_key &pk_x2);

    // Stores this record in the database.
    void store(const crypto::public_key &pubkey, cryptonote::Blockchain &blockchain);
  };

  struct POS_sort_key
  {
    uint64_t last_height_validating_in_quorum = 0;
    uint8_t quorum_index                      = 0;

    bool operator==(POS_sort_key const &other) const
    {
      return last_height_validating_in_quorum == other.last_height_validating_in_quorum && quorum_index == other.quorum_index;
    }
    bool operator<(POS_sort_key const &other) const
    {
      bool result = std::make_pair(last_height_validating_in_quorum, quorum_index) < std::make_pair(other.last_height_validating_in_quorum, other.quorum_index);
      return result;
    }

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(last_height_validating_in_quorum)
      FIELD(quorum_index)
    END_SERIALIZE()
  };

  // Resolves the bridge committee in effect for `epoch_height` (HF23, Phase F):
  // the ordered committee `members` (masternode pubkeys, indexed by committee
  // index) and their parallel bridge-signer `signer_keys`, plus the signing
  // `threshold` (t+1). Injected by the caller so state processing stays free of
  // historical-quorum lookup details — mirroring `checkpoint_quorum_resolver`,
  // which the gateway governance evidence check uses for the same reason.
  using bridge_committee_resolver =
      std::function<bool(uint64_t epoch_height, std::vector<crypto::public_key>& members,
                         std::vector<crypto::ed25519_public_key>& signer_keys, size_t& threshold)>;

  // One (EVM chain id -> wBDX contract key epoch) entry (HF23, H.6.3). Used for both the
  // global observed-key-epoch table (consensus's per-chain view of how far each wBDX
  // contract has rotated, learned from committee-attested `Rotated` events) and for a
  // bridge seat's per-chain baseline snapshot taken at unbond time. Serialized as a small
  // vector rather than a map (the serialization framework has no map serializer; chains
  // are few, so linear lookup is fine).
  struct bridge_chain_epoch
  {
    uint64_t chain_id  = 0;
    uint64_t key_epoch = 0;

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(chain_id)
      VARINT_FIELD(key_epoch)
    END_SERIALIZE()
  };

  // A bridge-reserve gateway's current owner key, as consensus last saw it set by a
  // register / update / re-point op. Kept so an owner CHANGE — the gateway handed to a new
  // committee key — can be told apart from an update that leaves the owner as it was: the
  // ops themselves carry only the new descriptor. `owner` is H(serialized owner key).
  struct bridge_gateway_owner
  {
    crypto::public_key gateway_id{};
    crypto::hash       owner{};

    BEGIN_SERIALIZE_OBJECT()
      FIELD(gateway_id)
      FIELD(owner)
    END_SERIALIZE()
  };

  // The wBDX contract a chain's rotation acks are about, recorded by the first ack consensus
  // accepts for that chain. Every later ack for the chain must name the same contract, so
  // signatures over another deployment (a test contract, a redeploy, an attacker's look-
  // alike emitting `Rotated`) can never move this chain's observed key epoch.
  struct bridge_chain_contract
  {
    uint64_t             chain_id = 0;
    std::vector<uint8_t> contract; // 20 bytes

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(chain_id)
      FIELD(contract)
    END_SERIALIZE()
  };

  // The bridge bond of a seat DEREGISTERED while it could still hold a share of a live key.
  // Deregistration erases the master node, and with it the seat whose hand-over gate holds
  // the bond, so the bond would otherwise come back on the unbonding window alone while the
  // share still signs. This keeps that gate: the bond's key images stay blacklisted until
  // every chain in `serving_key_epoch` has rotated past it AND `unlock_height` is reached,
  // as for a seat that asked to leave.
  struct bridge_departed_bond
  {
    crypto::public_key              master_node{};
    std::vector<crypto::key_image>  key_images;
    std::vector<bridge_chain_epoch> serving_key_epoch;
    uint64_t                        unlock_height = 0;

    // A slashed bond, or one slashed after its member left: never released.
    bool is_forfeited() const { return unlock_height == std::numeric_limits<uint64_t>::max(); }

    BEGIN_SERIALIZE_OBJECT()
      FIELD(master_node)
      FIELD(key_images)
      FIELD(serving_key_epoch)
      VARINT_FIELD(unlock_height)
    END_SERIALIZE()
  };

  // A seat that left while its bond was held (bridge_departed_bond), kept while that bond is:
  // a report about a fault it committed before it left is checked against the key it signed
  // with then, and forfeits the bond of that seat only. A node that left more than once has
  // one of these per seat; the one that sat in a committee is the latest registered by the
  // committee's height. (Slashing, HF23.)
  struct bridge_departed_signer
  {
    crypto::public_key             master_node{};
    crypto::ed25519_public_key     signer_ed25519{};
    // The seat's registration height, and its bond's key images (bridge_departed_bond::key_images).
    // Both zero/empty for a seat kept before they were (state version 11): such a seat matches
    // any committee height, and answers with the held bonds no other seat of its node claims.
    uint64_t                       registration_height = 0;
    std::vector<crypto::key_image> key_images;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(master_node)
      FIELD(signer_ed25519)
      VARINT_FIELD(registration_height)
      FIELD(key_images)
    END_SERIALIZE()
  };
  // bridge_departed_signer as state version 11 kept it: read only, to load such a state.
  struct bridge_departed_signer_v11
  {
    crypto::public_key         master_node{};
    crypto::ed25519_public_key signer_ed25519{};

    BEGIN_SERIALIZE_OBJECT()
      FIELD(master_node)
      FIELD(signer_ed25519)
    END_SERIALIZE()
  };

  // HF23: a key some committee says it generated (tx_extra_bridge_key_attestation), with
  // the distinct members who have said so. Attested once the epoch's threshold have.
  struct bridge_key_attestation_record
  {
    crypto::eddsa_public_key pgw_vk{};
    crypto::eth_address      pevm_address{};
    uint64_t                 epoch = 0;
    std::vector<uint32_t>    voters;
    uint64_t                 attested_height = 0; // 0 until `threshold` members attested
    // The committee that generated it: a standby round's (round_height, its start) or, for 0,
    // epoch `epoch`'s, and its members. Kept here because a round's committee is dropped once
    // its window closes, while naming, overlap and slashing still need it. Serialized beside
    // the record (bridge_key_attestation_committee), so the record's own layout is unchanged.
    uint64_t                        round_height = 0;
    std::vector<crypto::public_key> members;

    // The height whose committee generated the key: later means a newer committee.
    uint64_t committee_height(cryptonote::network_type nettype) const
    {
      return round_height ? round_height : epoch * cryptonote::bridge_epoch_blocks(nettype);
    }

    BEGIN_SERIALIZE_OBJECT()
      FIELD(pgw_vk)
      FIELD(pevm_address)
      VARINT_FIELD(epoch)
      FIELD(voters)
      VARINT_FIELD(attested_height)
    END_SERIALIZE()
  };

  // The committee part of a bridge_key_attestation_record, serialized in a list parallel to the
  // records (state version 8 on).
  struct bridge_key_attestation_committee
  {
    uint64_t                        round_height = 0;
    std::vector<crypto::public_key> members;

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(round_height)
      FIELD(members)
    END_SERIALIZE()
  };

  // HF23: a standby round's committee, drawn at the round's start (round_height) while the
  // bridge gateway has no working standby. Kept until its attestation window closes.
  struct bridge_standby_round
  {
    uint64_t                        round_height = 0;
    std::vector<crypto::public_key> members; // sorted
    // The members that checked in within bridge_standby_round_checkin_blocks of the start
    // (sorted): the ones that generate the key. Serialized beside the round
    // (bridge_standby_round_checkin_set), so the round's own layout is unchanged.
    std::vector<crypto::public_key> checked_in;

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(round_height)
      FIELD(members)
    END_SERIALIZE()
  };

  // The check-ins of a bridge_standby_round, serialized in a list parallel to the rounds
  // (state version 9 on).
  struct bridge_standby_round_checkin_set
  {
    uint64_t                        round_height = 0;
    std::vector<crypto::public_key> checked_in;

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(round_height)
      FIELD(checked_in)
    END_SERIALIZE()
  };

  // HF23: a seat drawn into standby round `round_height` that did not check in. It is drawn
  // last for bridge_standby_missed_checkin_blocks after that round.
  struct bridge_standby_missed_checkin
  {
    crypto::public_key mn{};
    uint64_t           round_height = 0;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(mn)
      VARINT_FIELD(round_height)
    END_SERIALIZE()
  };

  // HF23: when the bridge gateway's standby last showed it could sign: named (named_height)
  // or proved itself (a standby_alive step over block alive_height). One that has done
  // neither for gateway_standby_stale_blocks is treated as gone, and replaced.
  struct bridge_standby_liveness_record
  {
    crypto::public_key       gateway_id{};
    crypto::eddsa_public_key standby{};
    uint64_t                 named_height = 0;
    uint64_t                 alive_height = 0;

    uint64_t last_seen() const { return std::max(named_height, alive_height); }

    BEGIN_SERIALIZE_OBJECT()
      FIELD(gateway_id)
      FIELD(standby)
      VARINT_FIELD(named_height)
      VARINT_FIELD(alive_height)
    END_SERIALIZE()
  };

  // HF23: the gateway takeover steps of a block that an earlier transaction of it made void. A
  // block's transactions are all checked against the state before it, so a step can follow an op
  // that ended its takeover or moved the descriptor it was signed for. The gateway ignores such a
  // step (compute_gateway_changes), so the master node state must too. One per block.
  class bridge_gateway_block_steps
  {
  public:
    // Whether `tx`, the block's next transaction, is such a void step.
    bool is_void(const cryptonote::transaction& tx);

  private:
    struct gateway_ops
    {
      bool descriptor_moved = false; // a naming is bound to the descriptor count
      bool begun            = false; // a takeover begun in this block is running
      bool log_moved        = false; // a begin is bound to the takeover step count
      bool ended            = false; // a takeover running before this block has ended
    };
    std::unordered_map<crypto::public_key, gateway_ops> m_gateways;
  };

  // HF23: a bridge seat paused by an absence report (tx_extra_bridge_absence): it is not drawn
  // for a committee, of an epoch or a standby round, at a height below `until_height`, unless
  // there are too few other seats. Its resume (tx_extra_bridge_resume) ends the pause early.
  struct bridge_pause_record
  {
    crypto::public_key master_node_pubkey{};
    uint64_t           paused_height = 0; // the height of the report that paused it
    uint64_t           until_height = 0;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(master_node_pubkey)
      VARINT_FIELD(paused_height)
      VARINT_FIELD(until_height)
    END_SERIALIZE()
  };

  // How exposed committee `b` is to a failure of committee `a`: the members of `b` whose
  // operator (`operator_of`) also runs a member of `a`. One operator's trouble (an outage, a
  // bad upgrade, a compromise) takes all of its nodes at once, so that is how many of `b`'s
  // holders the failure silencing `a` can also take.
  size_t bridge_committee_operator_overlap(const std::vector<crypto::public_key>& a,
                                           const std::vector<crypto::public_key>& b,
                                           const std::function<std::string(const crypto::public_key&)>& operator_of);

  // The record of the committee that holds gateway key `pgw_vk`: the first to have attested it.
  std::optional<bridge_key_attestation_record> find_attested_bridge_key(const std::vector<bridge_key_attestation_record>& records,
                                                                        const crypto::eddsa_public_key& pgw_vk);
  // How many members two records' committees share (operators of the first running members of
  // the second), or nullopt if either committee is unknown.
  using bridge_record_overlap_fn = std::function<std::optional<size_t>(const bridge_key_attestation_record&,
                                                                       const bridge_key_attestation_record&)>;
  // The key waiting to be named at `height`, the first attested if several: a standby round's
  // key (an epoch committee's key is the owner's successor, never a standby), attested in the last
  // gateway_standby_stale_blocks (older, and its holders are presumed to have moved on), from a
  // committee newer than the owner's and than the last named standby's (`liveness`; a gateway
  // never names a key twice, and named standbys only get newer) and within the overlap limit.
  std::optional<bridge_key_attestation_record> first_waiting_bridge_key(
      const std::vector<bridge_key_attestation_record>& records,
      const bridge_key_attestation_record& owner,
      const std::vector<bridge_standby_liveness_record>& liveness,
      uint64_t height,
      cryptonote::network_type nettype,
      const bridge_record_overlap_fn& overlap);
  // The owner-change rule for the bridge gateway over attestation `records`: a new owner is a
  // committee (eddsa) key consensus counts as attested, by a committee newer than the current
  // owner's when that one is attested too. So the gateway only ever moves to a key a committee
  // made and every node can see, never to one only its outgoing owner vouches for, and never
  // back to an older committee's.
  bool check_bridge_owner_change(const std::vector<bridge_key_attestation_record>& records,
                                 const cryptonote::gateway_owner_key_v& current,
                                 const cryptonote::gateway_owner_key_v& next,
                                 cryptonote::network_type nettype,
                                 std::string& reason);
  // The standby-naming rule over attestation `records`: owner and standby are attested keys, the
  // standby a standby round's, whose committees share at most size - threshold members, and it is named only if
  // it is the first waiting (first_waiting_bridge_key): rounds racing do not get to choose.
  bool check_bridge_standby_naming(const std::vector<bridge_key_attestation_record>& records,
                                   const cryptonote::gateway_owner_key_v& owner,
                                   const cryptonote::gateway_owner_key_v& standby,
                                   cryptonote::network_type nettype,
                                   const bridge_record_overlap_fn& overlap,
                                   const std::vector<bridge_standby_liveness_record>& liveness,
                                   uint64_t height,
                                   std::string& reason);

  // The number (within its epoch) of the standby round that starts at `height`, if one does.
  std::optional<uint64_t> bridge_standby_round_at(cryptonote::network_type nettype, uint64_t height);
  // The seed of the standby round starting at the block `block_hash`. Domain-separated from the
  // epoch committee's, which round 0 draws from the same block.
  crypto::hash bridge_standby_round_seed(const crypto::hash& block_hash);
  // A bridge seat a standby committee may be drawn from, and the operator that runs it.
  struct bridge_standby_candidate
  {
    crypto::public_key mn;
    std::string        op;
    bool               missed_checkin = false; // drawn into a recent round and did not check in
  };
  // A standby round's committee: one seat per operator, shuffled by `seed`, from operators not
  // in `exclude` (the owner committee's). Only when too few of those remain is it topped up
  // from `exclude`, with at most size - threshold of them, the overlap a standby may have.
  // Within each of the two, seats that missed a recent check-in come after all the others.
  // Sorted, like the epoch committee. Empty if that still leaves it short of a full committee.
  std::vector<crypto::public_key> draw_bridge_standby_committee(const std::vector<bridge_standby_candidate>& candidates,
                                                                const std::unordered_set<std::string>& exclude,
                                                                const crypto::hash& seed,
                                                                cryptonote::hf hf_version,
                                                                cryptonote::network_type nettype);

  struct master_node_info // registration information
  {
    enum class version_t : uint8_t
    {
      v0_checkpointing,               // versioning reset in 4.0.0 (data structure storage changed)
      v1_add_registration_hf_version,
      v2_ed25519,
      v3_quorumnet,
      v4_noproofs,
      v5_POS_recomm_credit,
      v6_reassign_sort_keys,
      v7_decommission_reason,
      v8_bridge,                      // HF23: bonded bridge-seat state
      _count
    };

    struct contribution_t
    {
      enum class version_t : uint8_t {
        v0,

        _count
      };

      version_t          version{version_t::v0};
      crypto::public_key key_image_pub_key{};
      crypto::key_image  key_image{};
      uint64_t           amount = 0;

      contribution_t() = default;
      contribution_t(version_t version, const crypto::public_key &pubkey, const crypto::key_image &key_image, uint64_t amount)
        : version{version}, key_image_pub_key{pubkey}, key_image{key_image}, amount{amount} {}

      BEGIN_SERIALIZE_OBJECT()
        ENUM_FIELD(version, version < version_t::_count)
        FIELD(key_image_pub_key)
        FIELD(key_image)
        VARINT_FIELD(amount)
      END_SERIALIZE()
    };

    struct contributor_t
    {
      uint8_t  version = 0;
      uint64_t amount = 0;
      uint64_t reserved = 0;
      cryptonote::account_public_address address{};
      std::vector<contribution_t> locked_contributions;

      contributor_t() = default;
      contributor_t(uint64_t reserved_, const cryptonote::account_public_address& address_) : reserved(reserved_), address(address_)
      {
        *this    = {};
        reserved = reserved_;
        address  = address_;
      }

      BEGIN_SERIALIZE_OBJECT()
        VARINT_FIELD(version)
        VARINT_FIELD(amount)
        VARINT_FIELD(reserved)
        FIELD(address)
        FIELD(locked_contributions)
      END_SERIALIZE()
    };

    // HF23 bonded bridge-seat state (plan §6.1). Present on every master_node_info
    // once HF23 is active (version >= v8_bridge); `registered == false` means the
    // operator has not opted into the bridge set. The bond is tracked separately
    // from the base stake (its own locked_contributions / key images) so it can be
    // unlocked or slashed independently (the slashing target — Phase F). Seat vs
    // queue and the activation floor are decided by master_node_list processing;
    // `seated` is the materialized result for the current state.
    struct bridge_seat_info
    {
      uint8_t                     version = 0;
      bool                        registered = false;       // operator opted into the bridge set
      bool                        seated = false;           // holds a seat (vs waiting in the FIFO queue)
      uint64_t                    bond_amount = 0;          // locked bridge bond (atomic units)
      std::vector<contribution_t> bond_contributions;       // key images locking the bond (independent of base stake)
      crypto::ed25519_public_key  signer_ed25519{};         // TSS transport / bridge-signer identity
      uint64_t                    registration_height = 0;  // FIFO order key (registration acceptance height)
      crypto::hash                registration_txid{};      // FIFO tie-break within a block
      uint64_t                    requested_unbond_height = 0; // 0 = active; else the height an exit/eject was requested
      uint64_t                    bond_unlock_height = 0;      // height at which a released bond becomes spendable
      // H.6.3 rotation gate: a per-chain snapshot of the global observed key epoch taken at
      // unbond-request time — "where each EVM chain stood when I asked to leave". The bond
      // is released only once every chain here has rotated strictly past its baseline (see
      // finalize_bridge_unbonds). Present only for seats serialized at bridge_seat version
      // >= 1 (a seat that never unbonded stays version 0 and omits it).
      std::vector<bridge_chain_epoch> serving_key_epoch;

      // Holding a slot and eligible for the committee. An EXITING seat is neither: the next
      // key must be generated without it, so it is never selected again. It still serves
      // the key it already holds a share of — its signer signs from the committee saved
      // beside that share, not from its seat — so it keeps `seated` until the key has
      // actually rotated, when `finalize_bridge_unbonds` clears it.
      bool is_active_seat() const { return registered && seated && requested_unbond_height == 0; }
      // Asked to leave, but still serving until its key is retired.
      bool is_exiting_seat() const { return registered && seated && requested_unbond_height != 0; }
      // Runs a bridge signer: waiting for a seat, seated, or leaving but still serving its key.
      // From HF23 its uptime proofs need one (see bridge_signer_proof_ok).
      bool runs_signer() const { return registered && (seated || requested_unbond_height == 0); }

      // Phase F forfeiture: a slashed seat is recorded as an unbond that **never
      // unlocks** (bond_unlock_height == UINT64_MAX). This reuses the existing
      // unbonding semantics exactly — the seat stops being committee-eligible
      // (requested_unbond_height != 0), the bond's key images stay blacklisted for
      // as long as the seat is `registered`, and `finalize_bridge_unbonds` can never
      // reach the unlock height — so the 100k bond is permanently unspendable, i.e.
      // burned. Deliberately no new serialized field (no state-format change).
      bool is_forfeited() const
      {
        return registered && bond_unlock_height == std::numeric_limits<uint64_t>::max();
      }

      BEGIN_SERIALIZE_OBJECT()
        VARINT_FIELD(version)
        FIELD(registered)
        FIELD(seated)
        VARINT_FIELD(bond_amount)
        FIELD(bond_contributions)
        FIELD(signer_ed25519)
        VARINT_FIELD(registration_height)
        FIELD(registration_txid)
        VARINT_FIELD(requested_unbond_height)
        VARINT_FIELD(bond_unlock_height)
        if (version >= 1)
          FIELD(serving_key_epoch)
      END_SERIALIZE()
    };

    uint64_t                           registration_height = 0;
    uint64_t                           requested_unlock_height = 0;
    // block_height and transaction_index are to record when the master node last received a reward.
    uint64_t                           last_reward_block_height = 0;
    uint32_t                           last_reward_transaction_index = 0;
    uint32_t                           decommission_count = 0; // How many times this master node has been decommissioned
    int64_t                            active_since_height = 0; // if decommissioned: equal to the *negative* height at which you became active before the decommission
    uint64_t                           last_decommission_height = 0; // The height at which the last (or current!) decommissioning started, or 0 if never decommissioned
    uint16_t                           last_decommission_reason_consensus_all = 0; // The reason which the last (or current!) decommissioning occurred as voted by all MNs, or 0 if never decommissioned
    uint16_t                           last_decommission_reason_consensus_any = 0; // The reason which the last (or current!) decommissioning occurred as voted by any of the MNs, or 0 if never decommissioned
    int64_t                            recommission_credit = 0; // The number of blocks of credit you started with or kept when you were last activated (i.e. as of `active_since_height`)
    std::vector<contributor_t>         contributors;
    uint64_t                           total_contributed = 0;
    uint64_t                           total_reserved = 0;
    uint64_t                           staking_requirement = 0;
    uint64_t                           portions_for_operator = 0;
    swarm_id_t                         swarm_id = 0;
    cryptonote::account_public_address operator_address{};
    uint64_t                           last_ip_change_height = 0; // The height of the last quorum penalty for changing IPs
    version_t                          version = tools::enum_top<version_t>;
    cryptonote::hf                     registration_hf_version = cryptonote::hf::none;
    POS_sort_key                     POS_sorter;
    bridge_seat_info                   bridge_seat{}; // HF23 (version >= v8_bridge)

    master_node_info() = default;
    bool is_fully_funded() const { return total_contributed >= staking_requirement; }
    bool is_decommissioned() const { return active_since_height < 0; }
    bool is_active() const { return is_fully_funded() && !is_decommissioned(); }
    // Holds an active bridge committee-eligible seat: an active MN that opted in,
    // is seated (not merely queued), and is not exiting.
    bool is_bridge_seated() const { return is_active() && bridge_seat.is_active_seat(); }

    bool can_transition_to_state(cryptonote::hf hf_version, uint64_t block_height, new_state proposed_state) const;
    bool can_be_voted_on        (uint64_t block_height) const;
    size_t total_num_locked_contributions() const;

    BEGIN_SERIALIZE_OBJECT()
      ENUM_FIELD(version, version < version_t::_count)
      VARINT_FIELD(registration_height)
      VARINT_FIELD(requested_unlock_height)
      VARINT_FIELD(last_reward_block_height)
      VARINT_FIELD(last_reward_transaction_index)
      VARINT_FIELD(decommission_count)
      VARINT_FIELD(active_since_height)
      VARINT_FIELD(last_decommission_height)
      FIELD(contributors)
      VARINT_FIELD(total_contributed)
      VARINT_FIELD(total_reserved)
      VARINT_FIELD(staking_requirement)
      VARINT_FIELD(portions_for_operator)
      FIELD(operator_address)
      VARINT_FIELD(swarm_id)
      if (version < version_t::v4_noproofs) {
        uint32_t fake_ip = 0;
        uint16_t fake_port = 0;
        VARINT_FIELD_N("public_ip", fake_ip)
        VARINT_FIELD_N("storage_port", fake_port)
      }
      VARINT_FIELD(last_ip_change_height)
      if (version >= version_t::v1_add_registration_hf_version)
        VARINT_FIELD(registration_hf_version);
      if (version >= version_t::v2_ed25519 && version < version_t::v4_noproofs) {
        crypto::ed25519_public_key fake_pk = crypto::ed25519_public_key::null();
        FIELD_N("pubkey_ed25519", fake_pk)
        if (version >= version_t::v3_quorumnet) {
          uint16_t fake_port = 0;
          VARINT_FIELD_N("quorumnet_port", fake_port)
        }
      }
      if (version >= version_t::v5_POS_recomm_credit)
      {
        VARINT_FIELD(recommission_credit)
        FIELD(POS_sorter)
      }
      if (version >= version_t::v7_decommission_reason)
      {
        VARINT_FIELD(last_decommission_reason_consensus_all)
        VARINT_FIELD(last_decommission_reason_consensus_any)
      }
      if (version >= version_t::v8_bridge)
        FIELD(bridge_seat)
    END_SERIALIZE()
  };

  using pubkey_and_mninfo     =          std::pair<crypto::public_key, std::shared_ptr<const master_node_info>>;
  using master_nodes_infos_t = std::unordered_map<crypto::public_key, std::shared_ptr<const master_node_info>>;

  struct master_node_pubkey_info
  {
    crypto::public_key pubkey;
    std::shared_ptr<const master_node_info> info;

    master_node_pubkey_info() = default;
    master_node_pubkey_info(const pubkey_and_mninfo &pair) : pubkey{pair.first}, info{pair.second} {}

    BEGIN_SERIALIZE_OBJECT()
      FIELD(pubkey)
      if (Archive::is_deserializer)
        info = std::make_shared<master_node_info>();
      FIELD_N("info", const_cast<master_node_info &>(*info))
    END_SERIALIZE()
  };

  struct key_image_blacklist_entry
  {
    enum struct version_t : uint8_t { version_0, version_1_serialize_amount, count, };
    version_t           version{version_t::version_1_serialize_amount};
    crypto::key_image key_image;
    uint64_t          unlock_height = 0;
    uint64_t          amount        = 0;

    key_image_blacklist_entry() = default;
    key_image_blacklist_entry(version_t version, const crypto::key_image &key_image, uint64_t unlock_height, uint64_t amount)
  : version{version}, key_image{key_image}, unlock_height{unlock_height}, amount(amount) {}

    bool operator==(const key_image_blacklist_entry &other) const { return key_image == other.key_image; }
    bool operator==(const crypto::key_image &image) const { return key_image == image; }

    BEGIN_SERIALIZE()
      ENUM_FIELD(version, version < version_t::count)
      FIELD(key_image)
      VARINT_FIELD(unlock_height)
      if (version >= version_t::version_1_serialize_amount)
        VARINT_FIELD(amount)
    END_SERIALIZE()
  };

  struct payout_entry
  {
    cryptonote::account_public_address address;
    uint64_t portions;

    constexpr bool operator==(const payout_entry& x) const { return portions == x.portions && address == x.address; }
  };

  struct payout
  {
    crypto::public_key key;
    std::vector<payout_entry> payouts;
  };

  /// Collection of keys used by a master node
  struct master_node_keys {
    /// The master node key pair used for registration-related data on the chain; is
    /// curve25519-based but with Monero-specific changes that make it useless for external tools
    /// supporting standard ed25519 or x25519 keys.
    /// TODO(beldex) - eventually drop this key and just do everything with the ed25519 key.
    crypto::secret_key key;
    crypto::public_key pub;

    /// A secondary MN key pair used for ancillary operations by tools (e.g. libsodium) that rely
    /// on standard cryptography keypair signatures.
    crypto::ed25519_secret_key key_ed25519;
    crypto::ed25519_public_key pub_ed25519;

    /// A x25519 key computed from the ed25519 key, above, that is used for MN-to-MN encryption.
    /// (Unlike this above two keys this is not stored to disk; it is generated on the fly from the
    /// ed25519 key).
    crypto::x25519_secret_key key_x25519;
    crypto::x25519_public_key pub_x25519;
  };

  class master_node_list
  {
  public:
    explicit master_node_list(cryptonote::Blockchain& blockchain);
    // non-copyable:
    master_node_list(const master_node_list &) = delete;
    master_node_list &operator=(const master_node_list &) = delete;

    void block_add(const cryptonote::block& block, const std::vector<cryptonote::transaction>& txs, const cryptonote::checkpoint_t* checkpoint);
    void blockchain_detached(uint64_t height);
    void init();
    void validate_miner_tx(const cryptonote::miner_tx_info& info) const;
    void alt_block_add(const cryptonote::block_add_info& info);
    payout get_block_leader() const { std::lock_guard lock{m_mn_mutex}; return m_state.get_block_leader(); }

    /// HF23 H.6.3: the per-chain wBDX key epoch this chain has *observed*, as advanced by
    /// mined rotation acknowledgements. A departing operator's bond is not released until
    /// this has moved past the baseline recorded when it asked to leave, so it is the one
    /// value that says whether bond release is currently possible — and it was previously
    /// readable only from inside consensus, which left operators no way to tell a pending
    /// unbond from a stuck one.
    std::vector<bridge_chain_epoch> get_observed_key_epoch() const
    {
      std::lock_guard lock{m_mn_mutex};
      return m_state.observed_key_epoch;
    }
    /// HF23 H.6.3: the wBDX contract each chain's rotation acks are bound to.
    std::vector<bridge_chain_contract> get_bridge_chain_contracts() const
    {
      std::lock_guard lock{m_mn_mutex};
      return m_state.bridge_chain_contracts;
    }
    /// HF23: bonds of deregistered seats still waiting on their keys' retirement.
    std::vector<bridge_departed_bond> get_bridge_departed_bonds() const
    {
      std::lock_guard lock{m_mn_mutex};
      return m_state.bridge_departed_bonds;
    }
    /// HF23: THE bridge gateway (at most one entry) and its last seen owner.
    std::vector<bridge_gateway_owner> get_bridge_gateway_owners() const
    {
      std::lock_guard lock{m_mn_mutex};
      return m_state.bridge_gateway_owners;
    }
    /// HF23: keys committees have attested to generating (attested or still collecting).
    std::vector<bridge_key_attestation_record> get_bridge_key_attestations() const
    {
      std::lock_guard lock{m_mn_mutex};
      return m_state.bridge_key_attestations;
    }
    /// HF23: when the bridge gateway's standby last showed it could sign (at most one entry).
    std::vector<bridge_standby_liveness_record> get_bridge_standby_liveness() const
    {
      std::lock_guard lock{m_mn_mutex};
      return m_state.bridge_standby_liveness;
    }
    /// HF23: standby rounds whose attestation window is still open.
    std::vector<bridge_standby_round> get_bridge_standby_rounds() const
    {
      std::lock_guard lock{m_mn_mutex};
      return m_state.bridge_standby_rounds;
    }
    /// HF23: seats drawn into a recent round that did not check in (drawn last).
    std::vector<bridge_standby_missed_checkin> get_bridge_standby_missed_checkins() const
    {
      std::lock_guard lock{m_mn_mutex};
      return m_state.bridge_standby_missed_checkins;
    }
    /// HF23: whether this member's attestation of this key is already recorded.
    bool has_bridge_key_attestation_vote(const cryptonote::tx_extra_bridge_key_attestation& att) const;
    /// HF23: the attested record of a gateway (Pgw) key, if a committee has attested it.
    std::optional<bridge_key_attestation_record> attested_bridge_key(const crypto::eddsa_public_key& pgw_vk) const;
    /// HF23: whether `gateway_id` is THE bridge gateway (whose owner changes are hand-overs).
    bool is_bridge_gateway(const crypto::public_key& gateway_id) const;
    /// HF23: the bridge seats an absence report paused, with the heights their pauses end.
    std::vector<bridge_pause_record> get_bridge_pauses() const
    {
      std::lock_guard lock{m_mn_mutex};
      return m_state.bridge_pauses;
    }
    /// HF23: whether `resume` ends a current pause of its seat, signed by the seat's signer key.
    bool check_bridge_resume(const cryptonote::tx_extra_bridge_resume& resume, std::string& reason) const;
    /// HF23: whether a new bridge seat may register: fewer than BRIDGE_SEAT_CAP seats are
    /// registered and not leaving. Past the cap a registration is refused, not queued.
    bool bridge_seat_open() const;
    /// HF23: whether a registered seat other than `except`'s already uses this signer key. A
    /// signer key belongs to one seat only, or a slash report could not tell who signed.
    bool bridge_signer_key_in_use(const crypto::ed25519_public_key& key, const crypto::public_key& except) const;
    /// HF23: the checks block processing applies to a slash report, against the current state,
    /// for the next block: its committee and evidence (state_t::check_bridge_slash, with the
    /// chain as the mint view), the accused not already slashed (a reason containing "is
    /// already slashed (idempotent)"), and the per-epoch cap. Used before relay and by the
    /// `bridge.slash_report` intake. Fills `accused` when the committee resolves.
    bool check_bridge_slash(const cryptonote::tx_extra_bridge_slash& slash, std::string& reason,
                            crypto::public_key* accused = nullptr) const;
    /// HF23: slashes applied in the current bridge epoch (at most BRIDGE_SLASHES_PER_EPOCH).
    uint64_t bridge_slashes_this_epoch() const;
    /// HF23: departed members' signer keys kept while their bonds are held.
    std::vector<bridge_departed_signer> get_bridge_departed_signers() const
    {
      std::lock_guard lock{m_mn_mutex};
      return m_state.bridge_departed_signers;
    }
    /// HF23: may the bridge gateway's owner move from `current` to `next`? (check_bridge_owner_change)
    bool check_owner_change(const cryptonote::gateway_owner_key_v& current,
                            const cryptonote::gateway_owner_key_v& next,
                            std::string& reason) const;
    /// HF23: may the bridge gateway, owned by `owner`, name `standby`? Both must be attested
    /// keys, and their committees may share at most size - threshold members: then losing
    /// enough of the live key's holders to silence it can never also silence the standby.
    bool check_standby_naming(const cryptonote::gateway_owner_key_v& owner,
                              const cryptonote::gateway_owner_key_v& standby, std::string& reason) const;
    /// How many members of committee `epoch_b` an operator of committee `epoch_a` also runs
    /// (bridge_committee_operator_overlap), or nullopt if either epoch's committee is unknown.
    std::optional<size_t> bridge_committee_overlap(uint64_t epoch_a, uint64_t epoch_b) const;
    /// The same for the committees that generated two attested keys, whichever kind they are.
    std::optional<size_t> bridge_committee_overlap(const bridge_key_attestation_record& a,
                                                   const bridge_key_attestation_record& b) const;
    /// HF23: the key waiting to be named under owner record `owner` (first_waiting_bridge_key).
    std::optional<bridge_key_attestation_record> first_waiting_standby_key(const bridge_key_attestation_record& owner) const;
    /// HF23: may this standby round's attestation land on the next block? On success, the round's
    /// committee. See state_t::check_bridge_standby_attestation.
    bool check_bridge_standby_attestation(const cryptonote::tx_extra_bridge_key_attestation& att,
                                          std::vector<crypto::public_key>& members,
                                          std::vector<crypto::ed25519_public_key>& signer_keys,
                                          std::string& reason) const;
    /// HF23: may this standby round check-in land on the next block? On success, the round's
    /// drawn committee. See state_t::check_bridge_standby_checkin.
    bool check_bridge_standby_checkin(const cryptonote::tx_extra_bridge_key_attestation& att,
                                      std::vector<crypto::public_key>& members,
                                      std::vector<crypto::ed25519_public_key>& signer_keys,
                                      std::string& reason) const;
    /// HF23: the committee of a standby round: an open round's or an attested key's, or with
    /// `attested_only` just the latter: only a key's holders may vouch for what they observed.
    /// An open round's committee is its drawn one while it takes check-ins and, once it stops
    /// (`checkin_closed`), the members that checked in (state_t::bridge_round_committee).
    bool get_bridge_round_committee(uint64_t round_height,
                                    std::vector<crypto::public_key>& members,
                                    std::vector<crypto::ed25519_public_key>& signer_keys,
                                    size_t& threshold,
                                    bool attested_only = false,
                                    bool* checkin_closed = nullptr) const;
    /// Whether a rotation ack (whose signatures have already been verified) may advance the
    /// current state: see state_t::check_bridge_rotation_ack.
    bool check_bridge_rotation_ack(const cryptonote::tx_extra_bridge_rotation_ack& ack, std::string& reason) const;
    bool is_master_node(const crypto::public_key& pubkey, bool require_active = true) const;
    bool is_key_image_locked(crypto::key_image const &check_image, uint64_t *unlock_height = nullptr, master_node_info::contribution_t *the_locked_contribution = nullptr) const;
    uint64_t height() const { return m_state.height; }

    /// Note(maxim): this should not affect thread-safety as the returned object is const
    ///
    /// For checkpointing, quorums are only generated when height % CHECKPOINT_INTERVAL == 0 (and
    /// the actual internal quorum used is for `height - REORG_SAFETY_BUFFER_BLOCKS_POST_HF12`, i.e.
    /// do no subtract off the buffer in advance).
    /// Similarly for flash (but on FLASH_QUORUM_INTERVAL, but without any buffer offset applied here).
    /// return: nullptr if the quorum is not cached in memory (pruned from memory).
    std::shared_ptr<const quorum> get_quorum(quorum_type type, uint64_t height, bool include_old = false, std::vector<std::shared_ptr<const quorum>> *alt_states = nullptr) const;
    bool                          get_quorum_pubkey(quorum_type type, quorum_group group, uint64_t height, size_t quorum_index, crypto::public_key &key) const;

    /// HF23 Phase F: the bridge committee in effect at `epoch_height` — the ordered
    /// `members` (from that height's stored bridge quorum) and their parallel
    /// bridge-signer `signer_keys`, plus the signing `threshold` (t+1). This is the
    /// concrete [bridge_committee_resolver] for callers *outside* block processing
    /// (tx validation, the `bridge.slash_report` OMQ intake); inside
    /// `state_t::update_from_block` the resolver is built against the in-flight
    /// state_history/state_archive instead, to avoid reading a half-updated m_state.
    ///
    /// A member whose seat is no longer in the current list gets a zero signer key
    /// rather than failing the whole lookup: a zero ed25519 key is a small-order
    /// point that libsodium rejects, so such a member simply cannot be counted as an
    /// accuser, while the rest of the historical committee stays verifiable.
    /// include_old: also look in the optional quorum history that only nodes started with
    /// --store-quorum-history keep. Never for consensus: nodes with and without that history
    /// would then judge the same transaction differently. Informational lookups only.
    /// return: false if that height's bridge quorum is not available (pruned/absent).
    bool get_bridge_committee(uint64_t epoch_height,
                              std::vector<crypto::public_key>& members,
                              std::vector<crypto::ed25519_public_key>& signer_keys,
                              size_t& threshold,
                              bool include_old = false) const;

    size_t get_master_node_count() const;
    std::vector<master_node_pubkey_info> get_master_node_list_state(const std::vector<crypto::public_key> &master_node_pubkeys = {}) const;
    const std::vector<key_image_blacklist_entry> &get_blacklisted_key_images() const { return m_state.key_image_blacklist; }

    /// Accesses a proof with the required lock held; used to extract needed proof values.  Func
    /// should be callable with a single `const proof_info &` argument.  If there is no proof info
    /// at all for the given pubkey then Func will not be called.
    template <typename Func>
    void access_proof(const crypto::public_key &pubkey, Func f) const {
      std::unique_lock lock{m_mn_mutex};
      auto it = proofs.find(pubkey);
      if (it != proofs.end())
        f(it->second);
    }

    /// Returns the (monero curve) pubkey associated with a x25519 pubkey.  Returns a null public
    /// key if not found.  (Note: this is just looking up the association, not derivation).
    crypto::public_key get_pubkey_from_x25519(const crypto::x25519_public_key &x25519) const;

    // Returns a pubkey of a random master node in the master node list
    crypto::public_key get_random_pubkey();

    /// Initializes the x25519 map from current pubkey state; called during initialization
    void initialize_x25519_map();

    /// Remote MN lookup address function for OxenMQ: given a string_view of a x25519 pubkey, this
    /// returns that master node's quorumnet contact information, if we have it, else empty string.
    std::string remote_lookup(std::string_view x25519_pk);

    /// Does something read-only for each registered master node in the range of pubkeys.  The MN
    /// lock is held while iterating, so the "something" should be quick.  Func should take
    /// arguments:
    ///     (const crypto::public_key&, const master_node_info&, const proof_info&)
    /// Unknown public keys are skipped.
    template <typename It, typename Func>
    void for_each_master_node_info_and_proof(It begin, It end, Func f) const {
      static const proof_info empty_proof{};
      std::lock_guard lock{m_mn_mutex};
      for (auto mni_end = m_state.master_nodes_infos.end(); begin != end; ++begin) {
        auto it = m_state.master_nodes_infos.find(*begin);
        if (it != mni_end) {
          auto pit = proofs.find(it->first);
          f(it->first, *it->second, (pit != proofs.end() ? pit->second : empty_proof));
        }
      }
    }

    /// Copies x25519 pubkeys (as strings) of all currently active MNs into the given output iterator
    template <typename OutputIt>
    void copy_active_x25519_pubkeys(OutputIt out) const {
      std::lock_guard lock{m_mn_mutex};
      for (const auto& pk_info : m_state.master_nodes_infos) {
        if (!pk_info.second->is_active())
          continue;
        auto it = proofs.find(pk_info.first);
        if (it == proofs.end())
          continue;
        if (const auto& x2_pk = it->second.pubkey_x25519)
          *out++ = std::string{reinterpret_cast<const char*>(&x2_pk), sizeof(x2_pk)};
      }
    }

    std::vector<pubkey_and_mninfo> active_master_nodes_infos() const {
      return m_state.active_master_nodes_infos();
    }

    void set_my_master_node_keys(const master_node_keys *keys);
    void set_quorum_history_storage(uint64_t hist_size); // 0 = none (default), 1 = unlimited, N = # of blocks
    bool store();

    //TODO: remove after HF18
    crypto::hash hash_uptime_proof(const cryptonote::NOTIFY_UPTIME_PROOF::request &proof) const;
    /// Record public ip and storage port and add them to the master node list
    //TODO: remove after HF18
    cryptonote::NOTIFY_UPTIME_PROOF::request generate_uptime_proof(uint32_t public_ip,
                                                                   uint16_t storage_https_port,
                                                                   uint16_t storage_omq_port,
                                                                   uint16_t quorumnet_port) const;

    uptime_proof::Proof generate_uptime_proof(uint32_t public_ip, uint16_t storage_port, uint16_t storage_omq_port, std::array<uint16_t, 3> ss_version, uint16_t quorumnet_port, std::array<uint16_t, 3> belnet_version, std::array<uint16_t, 3> bridge_signer_version) const;

    //TODO: remove after HF18
    bool handle_uptime_proof(cryptonote::NOTIFY_UPTIME_PROOF::request const &proof, bool &my_uptime_proof_confirmation, crypto::x25519_public_key &x25519_pkey);


    bool handle_btencoded_uptime_proof(std::unique_ptr<uptime_proof::Proof> proof, bool &my_uptime_proof_confirmation, crypto::x25519_public_key &x25519_pkey);

    void record_checkpoint_participation(crypto::public_key const &pubkey, uint64_t height, bool participated);

    // Called every hour to remove proofs for expired MNs from memory and the database.
    void cleanup_proofs();

    // Called via RPC from storage server/belnet to report a ping test result for a remote storage
    // server/belnet.
    //
    // How this works:
    // - SS randomly picks probably-good nodes to test every 10s (with fuzz), and pings
    //   known-failing nodes to re-test them.
    // - SS re-tests nodes with a linear backoff: 10s+fuzz after the first failure, then 20s+fuzz,
    //   then 30s+fuzz, etc. (up to ~2min retest intervals)
    // - Whenever SS gets *any* ping result at all it notifies us via RPC (which lands here), and it
    //   is (as of 9.x) our responsibility to decide when too many bad pings should be penalized.
    //
    // Our rules are as follows:
    // - if we have received only failures for more than 1h5min *and* we have at least one failure
    //   in the last 10min then we consider SS reachability to be failing.
    // - otherwise we consider it good.  (Which means either it passed a reachability test at least
    //   once in the last 1h5min *or* SS stopped pinging it, perhaps because it restarted).
    //
    // Belnet works essentially the same, except that its concept of a "ping" is being able to
    // successfully establish a bchat with the given remote belnet mnode.
    //
    // We do all this by tracking three values:
    // - last_reachable
    // - first_unreachable
    // - last_unreachable
    //
    // On a good ping, we set last_reachable to the current time and clear first_unreachable.  On a
    // bad ping we set last_unreachable to the current time and, if first_unreachable is empty, set
    // it to current time as well.
    //
    // This then lets us figure out:
    // - current status can be good (first_unreachable == 0), passable (last_unreachable < 10min ago), or failing.
    // - current *failing* status (current status == failing && first_unreachable more than 1h5min ago)
    // - last test time (max(last_reachable, last_unreachable), "not yet" if this is 0)
    // - last test result (last_reachable >= last_unreachable)
    // - how long it has been unreachable (now - first_unreachable, if first_unreachable is set)
    //
    // (Also note that the actual times references here are for convenience, 10min is actually
    // REACHABLE_MAX_FAILURE_VALIDITY, and 1h5min is actually
    // UPTIME_PROOF_VALIDITY-UPTIME_PROOF_FREQUENCY (which is actually 11min on testnet rather than
    // 1h5min)).
    bool set_storage_server_peer_reachable(crypto::public_key const &pubkey, bool value);
    bool set_belnet_peer_reachable(crypto::public_key const &pubkey, bool value);
  private:
    bool set_peer_reachable(bool storage_server, crypto::public_key const &pubkey, bool value);
  public:

    struct quorum_for_serialization
    {
      uint8_t        version;
      uint64_t       height;
      quorum         quorums[tools::enum_count<quorum_type>];

      BEGIN_SERIALIZE()
        FIELD(version)
        FIELD(height)
        FIELD_N("obligations_quorum", quorums[static_cast<uint8_t>(quorum_type::obligations)])
        FIELD_N("checkpointing_quorum", quorums[static_cast<uint8_t>(quorum_type::checkpointing)])
        if (version >= 1) // HF23: persist the bridge committee for historical (slashing) verification
          FIELD_N("bridge_quorum", quorums[static_cast<uint8_t>(quorum_type::bridge)])
      END_SERIALIZE()
    };

    struct state_serialized
    {
      enum struct version_t : uint8_t { version_0, version_1_serialize_hash, version_2_bridge_rotation, version_3_bridge_gateway_owner, version_4_bridge_chain_contract, version_5_bridge_departed_bond, version_6_bridge_key_attestation, version_7_bridge_standby_liveness, version_8_bridge_standby_rounds, version_9_bridge_standby_checkins, version_10_bridge_pauses, version_11_bridge_slash, version_12_bridge_departed_seats, count, };
      static version_t get_version(cryptonote::hf /*hf_version*/) { return version_t::version_12_bridge_departed_seats; }

      version_t                              version;
      uint64_t                               height;
      std::vector<master_node_pubkey_info>  infos;
      std::vector<key_image_blacklist_entry> key_image_blacklist;
      quorum_for_serialization               quorums;
      bool                                   only_stored_quorums;
      crypto::hash                           block_hash;
      std::vector<bridge_chain_epoch>        observed_key_epoch; // HF23 H.6.3
      std::vector<bridge_gateway_owner>      bridge_gateway_owners; // HF23: gateway hand-over
      std::vector<bridge_chain_contract>     bridge_chain_contracts; // HF23: rotation-ack binding
      std::vector<bridge_departed_bond>      bridge_departed_bonds; // HF23: deregistered key holders' bonds
      std::vector<bridge_key_attestation_record> bridge_key_attestations; // HF23: who generated which key
      std::vector<bridge_standby_liveness_record> bridge_standby_liveness;      // HF23: the standby's last sign of life
      std::vector<bridge_key_attestation_committee> bridge_key_attestation_committees; // HF23: parallel to bridge_key_attestations
      std::vector<bridge_standby_round>      bridge_standby_rounds;   // HF23: open standby rounds
      std::vector<bridge_standby_round_checkin_set> bridge_standby_round_checkins; // HF23: parallel to bridge_standby_rounds
      std::vector<bridge_standby_missed_checkin> bridge_standby_missed_checkins; // HF23: seats drawn last
      std::vector<bridge_pause_record>       bridge_pauses;           // HF23: seats paused by an absence report
      uint64_t                               bridge_slash_epoch = 0;  // HF23: the bridge epoch bridge_slash_count counts in
      uint64_t                               bridge_slash_count = 0;  // HF23: slashes applied in bridge_slash_epoch
      std::vector<bridge_departed_signer>    bridge_departed_signers; // HF23: departed members' signer keys

      BEGIN_SERIALIZE()
        ENUM_FIELD(version, version < version_t::count)
        VARINT_FIELD(height)
        FIELD(infos)
        FIELD(key_image_blacklist)
        FIELD(quorums)
        FIELD(only_stored_quorums)

        if (version >= version_t::version_1_serialize_hash)
          FIELD(block_hash);
        if (version >= version_t::version_2_bridge_rotation)
          FIELD(observed_key_epoch);
        if (version >= version_t::version_3_bridge_gateway_owner)
          FIELD(bridge_gateway_owners);
        if (version >= version_t::version_4_bridge_chain_contract)
          FIELD(bridge_chain_contracts);
        if (version >= version_t::version_5_bridge_departed_bond)
          FIELD(bridge_departed_bonds);
        if (version >= version_t::version_6_bridge_key_attestation)
          FIELD(bridge_key_attestations);
        if (version >= version_t::version_7_bridge_standby_liveness)
          FIELD(bridge_standby_liveness);
        if (version >= version_t::version_8_bridge_standby_rounds)
        {
          FIELD(bridge_key_attestation_committees);
          FIELD(bridge_standby_rounds);
        }
        if (version >= version_t::version_9_bridge_standby_checkins)
        {
          FIELD(bridge_standby_round_checkins);
          FIELD(bridge_standby_missed_checkins);
        }
        if (version >= version_t::version_10_bridge_pauses)
          FIELD(bridge_pauses);
        if (version >= version_t::version_11_bridge_slash)
        {
          VARINT_FIELD(bridge_slash_epoch);
          VARINT_FIELD(bridge_slash_count);
        }
        if (version >= version_t::version_12_bridge_departed_seats)
        {
          FIELD(bridge_departed_signers);
        }
        else if (version == version_t::version_11_bridge_slash)
        {
          // The version-11 layout: no seat heights or bond key images. Loaded as seats kept
          // without them (see bridge_departed_signer).
          std::vector<bridge_departed_signer_v11> v11;
          if constexpr (Archive::is_serializer)
            for (const auto &d : bridge_departed_signers)
              v11.push_back(bridge_departed_signer_v11{d.master_node, d.signer_ed25519});
          FIELD_N("bridge_departed_signers", v11);
          if constexpr (Archive::is_deserializer)
          {
            bridge_departed_signers.clear();
            for (const auto &d : v11)
              bridge_departed_signers.push_back(bridge_departed_signer{d.master_node, d.signer_ed25519, 0, {}});
          }
        }
      END_SERIALIZE()
    };

    struct data_for_serialization
    {
      enum struct version_t : uint8_t { version_0, count, };
      static version_t get_version(cryptonote::hf /*hf_version*/) { return version_t::version_0; }

      version_t version;
      std::vector<quorum_for_serialization> quorum_states;
      std::vector<state_serialized>         states;
      void clear() { quorum_states.clear(); states.clear(); version = {}; }

      BEGIN_SERIALIZE()
        ENUM_FIELD(version, version < version_t::count)
        FIELD(quorum_states)
        FIELD(states)
      END_SERIALIZE()
    };

    struct state_t;
    using state_set = std::set<state_t, std::less<>>;
    using block_height = uint64_t;
    struct state_t
    {
      crypto::hash                           block_hash{crypto::null_hash};
      bool                                   only_loaded_quorums{false};
      master_nodes_infos_t                  master_nodes_infos;
      std::vector<key_image_blacklist_entry> key_image_blacklist;
      block_height                           height{0};
      mutable quorum_manager                 quorums;          // Mutable because we are allowed to (and need to) change it via std::set iterator
      // H.6.3: the per-chain highest observed wBDX contract key epoch, advanced by a
      // committee-attested rotation-ack tx. Carried block-to-block like the other state
      // and snapshotted per height into state_history, so it is reorg-safe for free.
      std::vector<bridge_chain_epoch>        observed_key_epoch;
      // The owner key of THE bridge gateway (at most one entry: the pinned gateway, or the
      // first bridge-reserve gateway registered), as last set on chain. A change of it
      // advances `observed_key_epoch` for BRIDGE_GATEWAY_CHAIN_ID — the gateway's side of a
      // rotation, which a departing seat's bond waits for alongside the wBDX chains'.
      std::vector<bridge_gateway_owner>      bridge_gateway_owners;
      // The contract each chain's rotation acks are bound to (first accepted ack pins it).
      std::vector<bridge_chain_contract>     bridge_chain_contracts;
      // Bonds of seats deregistered while they could still hold a live key share, held
      // until those keys are retired (see bridge_departed_bond).
      std::vector<bridge_departed_bond>      bridge_departed_bonds;
      // Keys committees have attested to generating (tx_extra_bridge_key_attestation).
      std::vector<bridge_key_attestation_record> bridge_key_attestations;
      // When the bridge gateway's standby last showed it could sign (at most one entry).
      std::vector<bridge_standby_liveness_record>   bridge_standby_liveness;
      // Standby rounds whose attestation window is still open (bridge_standby_round).
      std::vector<bridge_standby_round>      bridge_standby_rounds;
      // Seats drawn into a recent round that did not check in (bridge_standby_missed_checkin).
      std::vector<bridge_standby_missed_checkin> bridge_standby_missed_checkins;
      // Seats an absence report paused (bridge_pause_record), until their pause ends.
      std::vector<bridge_pause_record>       bridge_pauses;
      // Slashing (HF23): at most BRIDGE_SLASHES_PER_EPOCH apply per bridge epoch; these count
      // the applied ones in the epoch `bridge_slash_epoch` (block height / epoch blocks).
      uint64_t                               bridge_slash_epoch = 0;
      uint64_t                               bridge_slash_count = 0;
      // The signer keys of members that left while a bond of theirs is held (see
      // bridge_departed_signer).
      std::vector<bridge_departed_signer>    bridge_departed_signers;
      master_node_list*                     mn_list;

      state_t(master_node_list* mnl) : mn_list{mnl} {}
      state_t(master_node_list* mnl, state_serialized &&state);

      friend bool operator<(const state_t &a, const state_t &b) { return a.height < b.height; }
      friend bool operator<(const state_t &s, block_height h)   { return s.height < h; }
      friend bool operator<(block_height h, const state_t &s)   { return        h < s.height; }

      std::vector<pubkey_and_mninfo>  active_master_nodes_infos() const;
      std::vector<pubkey_and_mninfo>  decommissioned_master_nodes_infos() const; // return: All nodes that are fully funded *and* decommissioned.
      std::vector<crypto::public_key> get_expired_nodes(cryptonote::BlockchainDB const &db, cryptonote::network_type nettype, cryptonote::hf hf_version, uint64_t block_height) const;
      void update_from_block(
          cryptonote::BlockchainDB const &db,
          cryptonote::network_type nettype,
          state_set const &state_history,
          state_set const &state_archive,
          std::unordered_map<crypto::hash, state_t> const &alt_states,
          const cryptonote::block& block,
          const std::vector<cryptonote::transaction>& txs,
          const master_node_keys *my_keys);

      // Returns true if there was a registration:
      bool process_registration_tx(cryptonote::network_type nettype, cryptonote::block const &block, const cryptonote::transaction& tx, uint32_t index, const master_node_keys *my_keys);
      // Returns true if there was a successful contribution that fully funded a master node:
      bool process_contribution_tx(cryptonote::network_type nettype, cryptonote::block const &block, const cryptonote::transaction& tx, uint32_t index);
      // Returns true if a master node changed state (deregistered, decommissioned, or recommissioned)
      bool process_state_change_tx(
          state_set const &state_history,
          state_set const &state_archive,
          std::unordered_map<crypto::hash, state_t> const &alt_states,
          cryptonote::network_type nettype,
          const cryptonote::block &block,
          const cryptonote::transaction& tx,
          const master_node_keys *my_keys);
      bool process_key_image_unlock_tx(cryptonote::network_type nettype, uint64_t block_height, const cryptonote::transaction &tx,cryptonote::hf version);
      // Returns true if a bridge seat/queue entry was added (HF23):
      bool process_bridge_registration_tx(cryptonote::network_type nettype, cryptonote::block const &block, const cryptonote::transaction& tx, uint32_t index);
      // Returns true if a bridge seat was moved into the unbonding state (HF23):
      bool process_bridge_unbond_tx(cryptonote::network_type nettype, cryptonote::block const &block, const cryptonote::transaction& tx);
      // Returns true if a bridge seat was slashed and its bond forfeited (HF23,
      // Phase F). `resolve_committee` supplies the committee in effect for the
      // report's epoch (see bridge_committee_resolver).
      bool process_bridge_slash_tx(cryptonote::network_type nettype, cryptonote::block const &block,
                                   const cryptonote::transaction& tx,
                                   const bridge_committee_resolver& resolve_committee,
                                   const cryptonote::bridge_mint_view* mint = nullptr);
      // Everything a slash report needs to be applied to this state, short of the per-epoch
      // cap: its committee resolves (`resolve_committee` for an epoch's, the attestation
      // records for a standby round's), the accused's key is the one it held for that
      // committee (bridge_accused_signer_key), and its evidence verifies against the
      // committee's attested keys and `mint`. Fills the accused. False with `reason` otherwise.
      bool check_bridge_slash(const cryptonote::tx_extra_bridge_slash& op, cryptonote::network_type nettype,
                              const bridge_committee_resolver& resolve_committee,
                              const cryptonote::bridge_mint_view* mint, crypto::public_key& accused,
                              std::string& reason) const;
      // The signer key a report about committee member `accused` is checked against, for the
      // committee selected at `committee_height`: its seat's, if that seat already existed then
      // (all-zero once forfeited); else the key of its departed seat that sat in that committee
      // (bridge_departed_seat), while that seat's bond is held and not forfeited; else all-zero
      // (it can no longer be slashed, and cannot accuse).
      crypto::ed25519_public_key bridge_accused_signer_key(const crypto::public_key& accused,
                                                           uint64_t committee_height) const;
      // The signer key member `pk` held in the committee selected at `committee_height`, whatever
      // has become of it since: its seat's, if that seat already existed then (forfeited or not);
      // else that of its departed seat that sat in that committee (bridge_departed_seat), while
      // that seat is kept; else all-zero. Authenticates a message it sent then, as a mint
      // approval's proposal; never makes it answer or count as an accuser.
      crypto::ed25519_public_key bridge_member_signer_key(const crypto::public_key& pk,
                                                          uint64_t committee_height) const;
      // The departed seat of `accused` that sat in the committee selected at `committee_height`:
      // the latest of its departed seats registered by then. Null if it has none.
      const bridge_departed_signer* bridge_departed_seat(const crypto::public_key& accused,
                                                         uint64_t committee_height) const;
      // Whether held bond `b` is the bond of `accused`'s departed seat `seat` (bridge_departed_seat).
      // With no seat, or one kept without its key images, the bonds of `accused` no recorded seat
      // claims.
      bool bridge_bond_of_seat(const bridge_departed_bond& b, const crypto::public_key& accused,
                               const bridge_departed_signer* seat) const;
      // The keys the committee of `epoch` (or of standby round `round_height`, if not 0)
      // generated and attested: what its signing runs' messages are bound to.
      std::vector<cryptonote::bridge_committee_key> bridge_committee_keys(uint64_t epoch, uint64_t round_height) const;
      // Whether a slash may still apply at `block_height`: fewer than BRIDGE_SLASHES_PER_EPOCH
      // applied in its bridge epoch.
      bool check_bridge_slash_cap(cryptonote::network_type nettype, uint64_t block_height) const;
      // Count an applied slash at `block_height`.
      void count_bridge_slash(cryptonote::network_type nettype, uint64_t block_height);
      // Whether a registered seat other than `except`'s uses bridge signer key `key`.
      bool bridge_signer_key_in_use(const crypto::ed25519_public_key& key, const crypto::public_key& except) const;
      // Returns true if a committee-attested wBDX rotation observation advanced this
      // state's observed key epoch for some chain (HF23, H.6.3). `resolve_committee`
      // supplies the committee that observed + signed the ack (its L1 epoch).
      bool process_bridge_rotation_ack_tx(cryptonote::network_type nettype, cryptonote::block const &block,
                                          const cryptonote::transaction& tx,
                                          const bridge_committee_resolver& resolve_committee);
      // Whether a rotation ack whose signatures verified may advance this state: a
      // supported chain, the contract the chain is bound to, and exactly the next key
      // epoch once the chain has one. False with `reason` otherwise.
      bool check_bridge_rotation_ack(const cryptonote::tx_extra_bridge_rotation_ack& ack,
                                     cryptonote::network_type nettype, std::string& reason) const;
      bool process_bridge_key_attestation_tx(cryptonote::network_type nettype, const cryptonote::block& block,
                                             const cryptonote::transaction& tx,
                                             const bridge_committee_resolver& resolve_committee);
      // Returns true if the bridge gateway's owner key changed (the gateway was handed to a
      // new key), which advances observed_key_epoch for BRIDGE_GATEWAY_CHAIN_ID (HF23).
      bool process_bridge_gateway_owner_tx(cryptonote::network_type nettype, const cryptonote::transaction& tx);
      // HF23: track the bridge gateway's standby, and when it last showed it could sign.
      void process_bridge_standby_liveness_tx(const cryptonote::transaction& tx, uint64_t block_height);
      // HF23: whether the bridge gateway needs a standby generated at `height`: its owner key is
      // attested, it names no standby or one gone stale, and no attested key is waiting to be
      // named (one from a committee newer than the owner's and than the last named standby's,
      // within the overlap limit). Fills `owner_members` with the owner key's committee. False
      // with `reason` otherwise.
      bool bridge_standby_due(cryptonote::network_type nettype, uint64_t height,
                              const bridge_committee_resolver& resolve_committee,
                              std::vector<crypto::public_key>& owner_members, std::string& reason) const;
      // HF23: whether standby round attestation `att` may land at `height`: within the round's
      // window, from an open round, and not this member's attestation of a second key in that
      // round (a round runs one DKG, and otherwise one member could flood the record cap). Fills
      // the round's committee. False with `reason` otherwise.
      bool check_bridge_standby_attestation(const cryptonote::tx_extra_bridge_key_attestation& att, uint64_t height,
                                            cryptonote::network_type nettype,
                                            std::vector<crypto::public_key>& members,
                                            std::vector<crypto::ed25519_public_key>& signer_keys,
                                            std::string& reason) const;
      // HF23: whether standby round check-in `att` (key attestation version 2) may land at
      // `height`: within the round's check-in blocks, from an open round, and this member's first.
      // Fills the round's drawn committee: the check-in's voter_index is a place in it.
      bool check_bridge_standby_checkin(const cryptonote::tx_extra_bridge_key_attestation& att, uint64_t height,
                                        cryptonote::network_type nettype,
                                        std::vector<crypto::public_key>& members,
                                        std::vector<crypto::ed25519_public_key>& signer_keys,
                                        std::string& reason) const;
      // HF23: a standby round's committee: the open round's (unless `attested_only`), or that
      // kept by an attested key's record. For an open round that is the drawn committee while it
      // takes check-ins, and the members that checked in once it stops (`checkin_closed`), or
      // none if fewer than bridge_standby_round_min_members did: they generate the key.
      bool bridge_round_committee(uint64_t round_height, cryptonote::network_type nettype,
                                  std::vector<crypto::public_key>& members,
                                  std::vector<crypto::ed25519_public_key>& signer_keys,
                                  bool attested_only = false, bool* checkin_closed = nullptr) const;
      // HF23: drop standby rounds whose window has closed and, at a round's start while a
      // standby is due, draw that round's committee from this state's seats.
      void update_bridge_standby_rounds(cryptonote::network_type nettype, cryptonote::hf hf_version,
                                        uint64_t height, const bridge_committee_resolver& resolve_committee);
      // Release (clear) any bridge seat whose bond unlock height has been reached.
      void finalize_bridge_unbonds(uint64_t block_height);
      // The per-chain baseline a departing SEATED member's bond waits on: two hand-overs past
      // where every wBDX chain and the bridge gateway stand now.
      std::vector<bridge_chain_epoch> bridge_exit_baseline(cryptonote::network_type nettype) const;
      // Blacklist the bridge bond of a seat being deregistered: until its keys are retired
      // and the window has passed if it may still hold a share of a live key, and on the
      // window alone otherwise.
      void hold_bridge_bond_on_deregister(cryptonote::network_type nettype, const crypto::public_key& pubkey,
                                          const master_node_info& info, uint64_t block_height);
      // Number of currently seated (not merely queued) bridge operators.
      size_t bridge_seated_count() const;
      // Number of registered seats not leaving, seated or queued: what the cap counts.
      size_t bridge_active_seat_count() const;
      // Whether `pk`'s seat is paused for a draw at `at_height` (bridge_pause_record).
      bool bridge_paused(const crypto::public_key& pk, uint64_t at_height) const;
      // HF23: an absence report pauses the seats it names; a seat's resume ends its pause.
      bool process_bridge_absence_tx(cryptonote::network_type nettype, const cryptonote::block& block,
                                     const cryptonote::transaction& tx, const bridge_committee_resolver& resolve_committee);
      bool process_bridge_resume_tx(cryptonote::network_type nettype, const cryptonote::block& block,
                                    const cryptonote::transaction& tx);
      // Deterministically (re)assign seats from the registered set: the first
      // BRIDGE_SEAT_CAP entries in FIFO order (registration height, then txid —
      // never by stake) are seated, the rest queued. Idempotent and reorg-safe;
      // run each block after tx processing so a freed seat promotes the queue head.
      void refresh_bridge_seats();
      payout get_block_leader() const;
      payout get_block_producer(uint8_t POS_round) const;
      master_node_info get_master_node_details(crypto::public_key mnode_key);
    };

    // Can be set to true (via --dev-allow-local-ips) for debugging a new testnet on a local private network.
    bool debug_allow_local_ips = false;
    void record_timestamp_participation(crypto::public_key const &pubkey, bool participated);
    void record_timesync_status(crypto::public_key const &pubkey, bool synced);
    master_node_info get_master_node_details(crypto::public_key mnode_key){return m_state.get_master_node_details(mnode_key);}
  private:
    // Note(maxim): private methods don't have to be protected the mutex
    bool m_rescanning = false; /* set to true when doing a rescan so we know not to reset proofs */
    void process_block(const cryptonote::block& block, const std::vector<cryptonote::transaction>& txs);
    void record_POS_participation(crypto::public_key const &pubkey, uint64_t height, uint8_t round, bool participated);

    // Verify block against Master Node state that has just been called with 'state.update_from_block(block)'.
    void verify_block(const cryptonote::block& block, bool alt_block, cryptonote::checkpoint_t const *checkpoint);

    void reset(bool delete_db_entry = false);
    bool load(uint64_t current_height);

    mutable std::recursive_mutex  m_mn_mutex;
    cryptonote::Blockchain&       m_blockchain;
    const master_node_keys      *m_master_node_keys;
    uint64_t                      m_store_quorum_history = 0;
    mutable std::shared_mutex     m_x25519_map_mutex;

    /// Maps x25519 pubkeys to registration pubkeys + last block seen value (used for expiry)
    std::unordered_map<crypto::x25519_public_key, std::pair<crypto::public_key, time_t>> x25519_to_pub;
    std::chrono::system_clock::time_point x25519_map_last_pruned = std::chrono::system_clock::from_time_t(0);
    std::unordered_map<crypto::public_key, proof_info> proofs;

    struct quorums_by_height
    {
      quorums_by_height() = default;
      quorums_by_height(uint64_t height, quorum_manager quorums) : height(height), quorums(std::move(quorums)) {}
      uint64_t       height;
      quorum_manager quorums;
    };

    struct
    {
      std::deque<quorums_by_height>             old_quorum_states; // Store all old quorum history only if run with --store-full-quorum-history
      state_set                                 state_history; // Store state_t's from MIN(2nd oldest checkpoint | height - DEFAULT_SHORT_TERM_STATE_HISTORY) up to the block height
      state_set                                 state_archive; // Store state_t's where ((height < m_state_history.first()) && (height % STORE_LONG_TERM_STATE_INTERVAL))
      std::unordered_map<crypto::hash, state_t> alt_state;
      bool                                      state_added_to_archive;
      data_for_serialization                    cache_long_term_data;
      data_for_serialization                    cache_short_term_data;
      std::string                               cache_data_blob;
    } m_transient = {};

    state_t m_state; // NOTE: Not in m_transient due to the non-trivial constructor. We can't blanket initialise using = {}; needs to be reset in ::reset(...) manually
  };

  struct staking_components
  {
    crypto::public_key                             master_node_pubkey;
    cryptonote::account_public_address             address;
    uint64_t                                       transferred;
    crypto::secret_key                             tx_key;
    std::vector<master_node_info::contribution_t> locked_contributions;
  };
  bool tx_get_staking_components            (cryptonote::transaction_prefix const &tx_prefix, staking_components *contribution, crypto::hash const &txid);
  bool tx_get_staking_components            (cryptonote::transaction const &tx, staking_components *contribution);
  bool tx_get_staking_components_and_amounts(cryptonote::network_type nettype, cryptonote::hf hf_version, cryptonote::transaction const &tx, uint64_t block_height, staking_components *contribution);

  struct contributor_args_t
  {
    bool                                            success;
    std::vector<cryptonote::account_public_address> addresses;
    std::vector<uint64_t>                           portions;
    uint64_t                                        portions_for_operator;
    std::string                                     err_msg; // if (success == false), this is set to the err msg otherwise empty
  };

  bool     is_registration_tx   (cryptonote::network_type nettype, cryptonote::hf hf_version, const cryptonote::transaction& tx, uint64_t block_timestamp, uint64_t block_height, uint32_t index, crypto::public_key& key, master_node_info& info);
  bool     reg_tx_extract_fields(const cryptonote::transaction& tx, contributor_args_t &contributor_args, uint64_t& expiration_timestamp, crypto::public_key& master_node_key, crypto::signature& signature, crypto::public_key& tx_pub_key);
  uint64_t offset_testing_quorum_height(quorum_type type, uint64_t height);

  contributor_args_t convert_registration_args(cryptonote::network_type nettype,
                                               const std::vector<std::string> &args,
                                               uint64_t staking_requirement,
                                               cryptonote::hf hf_version);

  // validate_contributors_* functions throws invalid_contributions exception
  struct invalid_contributions : std::invalid_argument { using std::invalid_argument::invalid_argument; };
  void validate_contributor_args(cryptonote::hf hf_version, contributor_args_t const &contributor_args);
  void validate_contributor_args_signature(contributor_args_t const &contributor_args, uint64_t const expiration_timestamp, crypto::public_key const &master_node_key, crypto::signature const &signature);

  bool make_registration_cmd(cryptonote::network_type nettype,
      cryptonote::hf hf_version,
      uint64_t staking_requirement,
      const std::vector<std::string>& args,
      const master_node_keys &keys,
      std::string &cmd,
      bool make_friendly);

  // HF23 Sovereign Bridge: the messages the operating masternode key signs to
  // authorize a bridge-seat registration / voluntary unbond. Shared between
  // consensus validation (process_bridge_registration_tx / process_bridge_unbond_tx)
  // and the daemon RPC that produces the signed registration for the wallet.
  crypto::hash bridge_registration_message(const cryptonote::tx_extra_bridge_registration &reg);
  crypto::hash bridge_unbond_message(const cryptonote::tx_extra_bridge_unbond &op);

  master_nodes::quorum generate_POS_quorum(cryptonote::network_type nettype,
                                              crypto::public_key const &leader,
                                              cryptonote::hf hf_version,
                                              std::vector<pubkey_and_mninfo> const &active_mnode_list,
                                              std::vector<crypto::hash> const &POS_entropy,
                                              uint8_t POS_round);

  // The POS entropy is generated for the next block after the top_block passed in.
  std::vector<crypto::hash> get_POS_entropy_for_next_block(cryptonote::BlockchainDB const &db, cryptonote::block const &top_block, uint8_t POS_round);
  std::vector<crypto::hash> get_POS_entropy_for_next_block(cryptonote::BlockchainDB const &db, crypto::hash const &top_hash, uint8_t POS_round);
  // Same as above, but uses the current blockchain top block and defaults to round 0 if not
  // specified.
  std::vector<crypto::hash> get_POS_entropy_for_next_block(cryptonote::BlockchainDB const &db, uint8_t POS_round = 0);

  payout master_node_info_to_payout(crypto::public_key const &key, master_node_info const &info);

  const static payout_entry null_payout_entry = {cryptonote::null_address, cryptonote::old::STAKING_PORTIONS};
  const static payout null_payout             = {crypto::null_pkey, {null_payout_entry}};
}
