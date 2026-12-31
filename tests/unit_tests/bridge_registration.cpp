// Copyright (c) 2024, The Beldex Project
//
// Unit tests for the HF23 "Sovereign Bridge" Phase B wire formats:
//   - tx_extra_bridge_registration round-trips through the tx_extra machinery
//     (exercises the variant tag registration + the add_*_to_tx_extra helper);
//   - master_node_info::bridge_seat_info round-trips through the master-node
//     state serializer at info version v8_bridge, and is absent at v7.
//
// The seat/queue/cap/committee-selection consensus behaviour lives on state_t
// (which needs a master_node_list + Blockchain to construct) and is exercised by
// the master-node core tests; these unit tests pin the new serialized formats,
// which cannot otherwise be compile-checked in isolation.

#include <gtest/gtest.h>

#include <cstring>

#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/tx_extra.h"
#include "cryptonote_core/master_node_list.h"
#include "cryptonote_core/uptime_proof.h" // complete uptime_proof::Proof for proof_info's unique_ptr dtor
#include "cryptonote_config.h"
#include "crypto/crypto.h"
#include "serialization/binary_utils.h"
#include <oxenc/bt_serialize.h>

using namespace cryptonote;

namespace
{
  crypto::public_key rand_pk()
  {
    crypto::public_key pk; crypto::secret_key sk;
    crypto::generate_keys(pk, sk);
    return pk;
  }
}

// --- tx_extra_bridge_registration survives a tx_extra encode/decode ----------
TEST(BridgeRegistration, tx_extra_roundtrip)
{
  tx_extra_bridge_registration reg{};
  reg.master_node_pubkey  = rand_pk();
  reg.signer_ed25519      = crypto::ed25519_public_key::null();
  // fill the ed25519 identity with recognizable bytes
  for (size_t i = 0; i < sizeof(reg.signer_ed25519.data); ++i)
    reg.signer_ed25519.data[i] = static_cast<unsigned char>(i + 1);
  reg.expiration_timestamp = 1790000123;
  reg.signature            = crypto::signature{}; // zeroed; content is opaque to serialization

  std::vector<uint8_t> extra;
  ASSERT_TRUE(add_bridge_registration_to_tx_extra(extra, reg));

  tx_extra_bridge_registration got{};
  ASSERT_TRUE(get_field_from_tx_extra(extra, got));
  EXPECT_EQ(got.master_node_pubkey, reg.master_node_pubkey);
  EXPECT_EQ(0, std::memcmp(got.signer_ed25519.data, reg.signer_ed25519.data, sizeof(reg.signer_ed25519.data)));
  EXPECT_EQ(got.expiration_timestamp, reg.expiration_timestamp);
}

// --- tx_extra_bridge_unbond survives a tx_extra encode/decode ----------------
TEST(BridgeRegistration, unbond_tx_extra_roundtrip)
{
  tx_extra_bridge_unbond op{};
  op.master_node_pubkey = rand_pk();
  op.signature          = crypto::signature{}; // zeroed; opaque to serialization

  std::vector<uint8_t> extra;
  ASSERT_TRUE(add_bridge_unbond_to_tx_extra(extra, op));

  tx_extra_bridge_unbond got{};
  ASSERT_TRUE(get_field_from_tx_extra(extra, got));
  EXPECT_EQ(got.master_node_pubkey, op.master_node_pubkey);
}

// --- bridge_seat_info round-trips as part of a v8 master_node_info ------------
TEST(BridgeRegistration, mn_info_bridge_seat_roundtrip)
{
  using version_t = master_nodes::master_node_info::version_t;

  master_nodes::master_node_info info{};
  info.version             = version_t::v8_bridge;
  info.registration_height = 1000;
  info.staking_requirement = 10000;
  info.operator_address    = {};

  auto &bs = info.bridge_seat;
  bs.registered              = true;
  bs.seated                  = true;
  bs.bond_amount             = cryptonote::BRIDGE_BOND;
  bs.signer_ed25519          = crypto::ed25519_public_key::null();
  bs.registration_height     = 1000;
  bs.registration_txid       = crypto::hash{};
  bs.requested_unbond_height = 0;
  bs.bond_unlock_height      = 0;

  const std::string blob = serialization::dump_binary(info);

  master_nodes::master_node_info got{};
  ASSERT_NO_THROW(serialization::parse_binary(blob, got)); // parse_binary returns void, throws on malformed input
  EXPECT_EQ(got.version, version_t::v8_bridge);
  EXPECT_TRUE(got.bridge_seat.registered);
  EXPECT_TRUE(got.bridge_seat.seated);
  EXPECT_EQ(got.bridge_seat.bond_amount, cryptonote::BRIDGE_BOND);
  EXPECT_EQ(got.bridge_seat.registration_height, 1000u);
  EXPECT_TRUE(got.is_bridge_seated() == false || got.is_active() == false); // sanity: helper is callable
}

// --- a v7 master_node_info does NOT carry bridge_seat (backward compatible) ---
TEST(BridgeRegistration, mn_info_v7_has_no_bridge_seat)
{
  using version_t = master_nodes::master_node_info::version_t;

  master_nodes::master_node_info info{};
  info.version             = version_t::v7_decommission_reason;
  info.registration_height = 500;
  info.staking_requirement = 10000;

  const std::string blob = serialization::dump_binary(info);

  master_nodes::master_node_info got{};
  ASSERT_NO_THROW(serialization::parse_binary(blob, got)); // parse_binary returns void, throws on malformed input
  EXPECT_EQ(got.version, version_t::v7_decommission_reason);
  // bridge_seat was not serialized at v7, so it stays default (unregistered).
  EXPECT_FALSE(got.bridge_seat.registered);
}

// --- an exiting seat keeps serving until its key is retired -------------------
//
// A seat's share is the only thing that can sign under the current key. Unseating it
// the moment it asks to leave removes the members who can still sign while leaving the
// key they hold live — and if enough leave at once, nothing can reach threshold, not
// even to authorize the rotation that would fix it.
//
// But it must not be selected again either: the next committee runs the DKG for the next
// key, and a member that asked to leave must hold no share of that. It keeps serving the
// key it holds from that key's saved committee, which needs neither a slot nor selection.
TEST(BridgeRegistration, exiting_seat_keeps_serving_until_its_key_retires)
{
  master_nodes::master_node_info info{};
  auto &bs = info.bridge_seat;
  bs.registered          = true;
  bs.seated              = true;
  bs.bond_amount         = cryptonote::BRIDGE_BOND;
  bs.registration_height = 1000;

  EXPECT_TRUE(bs.is_active_seat())  << "a registered, seated member is serving";
  EXPECT_FALSE(bs.is_exiting_seat()) << "it has not asked to leave";

  // It asks to leave. The bond starts unbonding, but the seat keeps serving.
  bs.requested_unbond_height = 2000;
  bs.bond_unlock_height      = 2000 + 30 * 2880;

  EXPECT_FALSE(bs.is_active_seat())
      << "an exiting seat must never be selected again — the next key is generated without it";
  EXPECT_TRUE(bs.is_exiting_seat())
      << "but it STILL serves the key it holds — it has the only usable share";

  // Its key is retired. The seat stops serving AT THAT POINT — the reason to keep it was
  // that it held the only usable share, and that reason is gone. It stays `registered`,
  // so the bond's key images are still locked and the operator is still slashable for the
  // rest of the ≥30-day window.
  bs.seated = false;
  EXPECT_FALSE(bs.is_active_seat()) << "a seat whose key has retired stops serving";
  EXPECT_FALSE(bs.is_exiting_seat()) << "and is no longer an exiting SEAT — it holds none";
  EXPECT_TRUE(bs.registered)
      << "but it is still registered: the bond stays locked and slashable until the window "
         "closes, which is a separate milestone from standing down";

  // The window closes and the bond is released: the seat resets completely.
  bs = master_nodes::master_node_info::bridge_seat_info{};
  EXPECT_FALSE(bs.is_active_seat()) << "released seats stop serving";
  EXPECT_FALSE(bs.is_exiting_seat());
  EXPECT_FALSE(bs.registered) << "and only now do the bond's key images become spendable";
}

// --- the bond waits for the gateway key too, not just the wBDX keys -----------
//
// A departing seat holds a share of the NATIVE gateway owner key as well as the wBDX
// keys. Releasing its bond once only the wBDX side has rotated hands the stake back
// while the gateway share still signs — the very thing the bond exists to prevent.
TEST(BridgeRegistration, bond_baseline_covers_the_gateway_key)
{
  // A baseline snapshotted while one EVM chain was at key epoch 3.
  std::vector<master_nodes::bridge_chain_epoch> serving;
  {
    master_nodes::bridge_chain_epoch evm{};
    evm.chain_id  = 56;
    evm.key_epoch = 3;
    serving.push_back(evm);
    master_nodes::bridge_chain_epoch gw{};
    gw.chain_id  = cryptonote::BRIDGE_GATEWAY_CHAIN_ID;
    gw.key_epoch = 1;
    serving.push_back(gw);
  }

  // The gateway slot must be distinct from every EVM chain id, or the two would
  // overwrite each other in the same list.
  EXPECT_EQ(cryptonote::BRIDGE_GATEWAY_CHAIN_ID, 0u);
  EXPECT_NE(cryptonote::BRIDGE_GATEWAY_CHAIN_ID, 56u);

  // Both entries survive serialization as part of the seat.
  master_nodes::master_node_info info{};
  info.version                       = master_nodes::master_node_info::version_t::v8_bridge;
  info.bridge_seat.registered        = true;
  info.bridge_seat.version           = 1;
  info.bridge_seat.serving_key_epoch = serving;

  const std::string blob = serialization::dump_binary(info);
  master_nodes::master_node_info got{};
  ASSERT_NO_THROW(serialization::parse_binary(blob, got));

  ASSERT_EQ(got.bridge_seat.serving_key_epoch.size(), 2u)
      << "both the wBDX chain and the gateway must be in the baseline";
  bool saw_gateway = false;
  for (const auto &e : got.bridge_seat.serving_key_epoch)
    if (e.chain_id == cryptonote::BRIDGE_GATEWAY_CHAIN_ID)
    {
      saw_gateway = true;
      EXPECT_EQ(e.key_epoch, 1u) << "the gateway baseline is preserved";
    }
  EXPECT_TRUE(saw_gateway) << "the gateway must gate the bond alongside the wBDX chains";
}

// --- G1-8: the committee epochs a transaction may name are the ones every node keeps ----
// A node without --store-quorum-history keeps a bridge committee for the short-term history
// plus BRIDGE_COMMITTEE_HISTORY_EPOCHS epochs. Consensus must not look further back, or a
// history node and a plain node judge the same slash/ack/attestation differently.
TEST(BridgeRegistration, committee_epoch_window_is_what_every_node_keeps)
{
  EXPECT_LT(master_nodes::BRIDGE_COMMITTEE_CONSENSUS_EPOCHS, master_nodes::BRIDGE_COMMITTEE_HISTORY_EPOCHS);

  for (auto nettype : {network_type::MAINNET, network_type::TESTNET, network_type::DEVNET})
  {
    const uint64_t E = bridge_epoch_blocks(nettype);
    const uint64_t W = master_nodes::BRIDGE_COMMITTEE_CONSENSUS_EPOCHS;
    const uint64_t current = 20;
    std::string reason;

    // Anywhere inside the current epoch: the current epoch and the W before it are allowed.
    for (uint64_t height : {current * E, current * E + E / 2, current * E + E - 1})
    {
      for (uint64_t epoch = current - W; epoch <= current; ++epoch)
      {
        reason.clear();
        EXPECT_TRUE(master_nodes::bridge_epoch_recent_enough(epoch, height, nettype, reason))
            << "epoch " << epoch << " at height " << height << ": " << reason;
        EXPECT_TRUE(reason.empty());
      }
      reason.clear();
      EXPECT_FALSE(master_nodes::bridge_epoch_recent_enough(current - W - 1, height, nettype, reason))
          << "one epoch past the window must be refused at height " << height;
      EXPECT_NE(reason.find("not every node keeps"), std::string::npos) << reason;

      reason.clear();
      EXPECT_FALSE(master_nodes::bridge_epoch_recent_enough(current + 1, height, nettype, reason))
          << "a future epoch must be refused";
      EXPECT_NE(reason.find("after the current epoch"), std::string::npos) << reason;
    }

    // Near genesis there is nothing to underflow: epoch 0 is fine in the first epochs.
    for (uint64_t height : {uint64_t{0}, uint64_t{1}, E - 1, E * W})
    {
      reason.clear();
      EXPECT_TRUE(master_nodes::bridge_epoch_recent_enough(0, height, nettype, reason)) << reason;
    }
  }
}

// Slash reports are not held to the window above: a report about a cheater must be able to land
// for as long as its bond stays locked (the evidence window). Every node keeps each committee in
// its state archive that long and one epoch more, which consensus lookups read whatever a node's
// --store-quorum-history setting, so every node judges such a report alike.
TEST(BridgeRegistration, slash_committees_are_kept_for_the_whole_evidence_window)
{
  for (auto nettype : {network_type::MAINNET, network_type::TESTNET, network_type::DEVNET, network_type::FAKECHAIN})
  {
    const uint64_t E = bridge_epoch_blocks(nettype);
    const uint64_t keep = master_nodes::bridge_committee_retention_blocks(nettype);
    EXPECT_GE(keep, bridge_slash_evidence_blocks(nettype) + E) << "nettype " << static_cast<int>(nettype);
    EXPECT_GE(keep, master_nodes::BRIDGE_COMMITTEE_HISTORY_EPOCHS * E) << "nettype " << static_cast<int>(nettype);
    EXPECT_GE(bridge_slash_evidence_blocks(nettype), bridge_bond_unlock_blocks(nettype))
        << "a member must not be able to take its bond back before a report about it can land";
  }
  // On the public networks that is far longer than the acks' and attestations' window.
  for (auto nettype : {network_type::MAINNET, network_type::TESTNET})
    EXPECT_GT(master_nodes::bridge_committee_retention_blocks(nettype),
              (master_nodes::BRIDGE_COMMITTEE_CONSENSUS_EPOCHS + 1) * bridge_epoch_blocks(nettype));
}

// --- G1-2: a pinned network refuses HF23 without its pins ---------------------------------
TEST(BridgeRegistration, missing_pins_refuse_a_pinned_network)
{
  using master_nodes::bridge_missing_pins;
  const std::string gw(64, 'a');
  const std::vector<BridgeChain> unpinned{BridgeChain{97, TESTNET, "bsc-testnet"}};
  const std::vector<BridgeChain> pinned{BridgeChain{97, TESTNET, "bsc-testnet", "0123456789abcdef0123456789abcdef01234567"}};
  const std::vector<BridgeChain> pinned_elsewhere{BridgeChain{56, MAINNET, "bsc", "0123456789abcdef0123456789abcdef01234567"}};

  // Not scheduled yet: nothing to refuse, whatever the pins.
  EXPECT_TRUE(bridge_missing_pins(network_type::TESTNET, false, "", unpinned).empty());
  // Scheduled with nothing pinned: both are named.
  const auto both = bridge_missing_pins(network_type::TESTNET, true, "", unpinned);
  EXPECT_NE(both.find("gateway"), std::string::npos) << both;
  EXPECT_NE(both.find("wBDX contract"), std::string::npos) << both;
  // Only the contract missing, only the gateway missing, and fully pinned.
  EXPECT_EQ(bridge_missing_pins(network_type::TESTNET, true, gw, unpinned).find("gateway"), std::string::npos);
  EXPECT_NE(bridge_missing_pins(network_type::TESTNET, true, gw, unpinned).find("wBDX contract"), std::string::npos);
  EXPECT_EQ(bridge_missing_pins(network_type::TESTNET, true, "", pinned).find("wBDX contract"), std::string::npos);
  EXPECT_TRUE(bridge_missing_pins(network_type::TESTNET, true, gw, pinned).empty());
  // A contract pinned for another network does not count.
  EXPECT_NE(bridge_missing_pins(network_type::TESTNET, true, gw, pinned_elsewhere).find("wBDX contract"), std::string::npos);
  EXPECT_NE(bridge_missing_pins(network_type::MAINNET, true, "", unpinned).find("gateway"), std::string::npos);

  // Local networks bind to the first gateway and contract seen, so they never need pins.
  EXPECT_TRUE(bridge_missing_pins(network_type::DEVNET, true, "", unpinned).empty());
  EXPECT_TRUE(bridge_missing_pins(network_type::FAKECHAIN, true, "", unpinned).empty());

  // This build: every network it would start on passes (HF23 is not scheduled on
  // mainnet/testnet yet). When G1-1 schedules it, this fails until the pins land.
  for (auto n : {network_type::MAINNET, network_type::TESTNET, network_type::DEVNET})
    EXPECT_TRUE(bridge_missing_pins(n).empty()) << "nettype " << int(n) << ": " << bridge_missing_pins(n);

  // The gateway pin format check that guards cryptonote_config.h.
  EXPECT_TRUE(bridge_gateway_pin_well_formed(""));
  EXPECT_TRUE(bridge_gateway_pin_well_formed(gw));
  EXPECT_FALSE(bridge_gateway_pin_well_formed(std::string(64, 'A')));
  EXPECT_FALSE(bridge_gateway_pin_well_formed(std::string(63, 'a')));
  EXPECT_FALSE(bridge_gateway_pin_well_formed("0x" + std::string(62, 'a')));
}

// --- G2-13: only a bridge seat's uptime proof needs a bridge signer -----------------------
TEST(BridgeRegistration, only_a_bridge_seat_runs_a_signer)
{
  master_nodes::master_node_info::bridge_seat_info bs{};
  EXPECT_FALSE(bs.runs_signer()) << "a master node without a bridge seat runs no signer";

  bs.registered = true;
  EXPECT_TRUE(bs.runs_signer()) << "waiting in the queue: it must be ready when it is seated";
  bs.seated = true;
  EXPECT_TRUE(bs.runs_signer()) << "seated";
  bs.requested_unbond_height = 2000;
  EXPECT_TRUE(bs.runs_signer()) << "leaving, but still holds a share of the live key";
  bs.seated = false;
  EXPECT_FALSE(bs.runs_signer()) << "left, its key retired: only the bond is still locked";
}

TEST(BridgeRegistration, signer_version_is_required_only_of_bridge_seats)
{
  using master_nodes::bridge_signer_proof_ok;
  using master_nodes::min_bridge_signer_version;
  const std::pair<hf, uint8_t> hf22{hf::hf22_gateway_addresses, 0}, hf23{hf::hf23_bridge, 0};
  const std::array<uint16_t, 3> none{}, old_signer{0, 9, 9}, v1{1, 0, 0}, newer{1, 2, 0};

  EXPECT_EQ(min_bridge_signer_version(hf22), none) << "no signer before the bridge fork";
  EXPECT_EQ(min_bridge_signer_version(hf23), v1);

  for (auto n : {network_type::MAINNET, network_type::TESTNET})
  {
    // A node without a bridge seat is never held to it, whatever it sends.
    EXPECT_TRUE(bridge_signer_proof_ok(n, hf23, false, none));
    EXPECT_TRUE(bridge_signer_proof_ok(n, hf23, false, old_signer));
    // A bridge seat needs a signer at least as new as the fork's minimum.
    EXPECT_FALSE(bridge_signer_proof_ok(n, hf23, true, none)) << "a seat with no signer running";
    EXPECT_FALSE(bridge_signer_proof_ok(n, hf23, true, old_signer)) << "a seat with an old signer";
    EXPECT_TRUE(bridge_signer_proof_ok(n, hf23, true, v1));
    EXPECT_TRUE(bridge_signer_proof_ok(n, hf23, true, newer));
    // Before the fork nothing is required.
    EXPECT_TRUE(bridge_signer_proof_ok(n, hf22, true, none));
  }
  // A local devnet does not check it: its drills stop signers on purpose.
  for (auto n : {network_type::DEVNET, network_type::FAKECHAIN})
    EXPECT_TRUE(bridge_signer_proof_ok(n, hf23, true, none));
}

TEST(BridgeRegistration, signer_version_is_in_a_seats_proof_only)
{
  uptime_proof::Proof proof{};
  proof.version = {7, 0, 0};
  proof.timestamp = 1700000000;
  proof.qnet_port = 1;
  std::memset(proof.pubkey_ed25519.data, 7, sizeof(proof.pubkey_ed25519.data));
  std::memcpy(proof.pubkey.data, proof.pubkey_ed25519.data, 32);

  // A node without a seat: exactly the fields an older daemon signs and checks, so its
  // proof's bytes and signature are unchanged.
  const auto plain = proof.bt_encode_uptime_proof();
  std::vector<std::string> keys;
  for (const auto &kv : plain) keys.push_back(kv.first);
  EXPECT_EQ(keys, (std::vector<std::string>{"ip", "lv", "pke", "q", "shp", "sop", "sv", "t", "v"}));
  EXPECT_EQ(uptime_proof::Proof{oxenc::bt_serialize(plain)}, proof);

  // A bridge seat: its signer's version is signed and survives the trip.
  proof.bridge_signer_version = {1, 0, 0};
  const auto seat = proof.bt_encode_uptime_proof();
  ASSERT_EQ(seat.count("bv"), 1u);
  const uptime_proof::Proof parsed{oxenc::bt_serialize(seat)};
  EXPECT_EQ(parsed.bridge_signer_version, proof.bridge_signer_version);
  EXPECT_EQ(parsed, proof);
  EXPECT_NE(oxenc::bt_serialize(seat), oxenc::bt_serialize(plain)) << "so it is covered by the signature";

  // A malformed version is refused, not read as zero.
  auto bad = seat;
  bad["bv"] = oxenc::bt_list{{1, 0}};
  EXPECT_THROW(uptime_proof::Proof{oxenc::bt_serialize(bad)}, std::invalid_argument);
}
