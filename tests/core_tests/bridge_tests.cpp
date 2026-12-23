// Copyright (c) 2026, The Beldex Project
//
// Core tests for HF23 bridge slashing (SLASH_IMPLEMENTATION_GUIDE section 11). Every test
// forms a real committee on chain: six operators, each with its own funded wallet, register a
// master node and bond a bridge seat; the next epoch boundary selects them. Slash reports and
// key attestations then go through the pool and block processing of a real core, which the
// callbacks inspect.

#include "bridge_tests.h"

#include <cstring>
#include <limits>
#include <sodium/crypto_hash_sha256.h>
#include <sodium/crypto_sign.h>

#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "cryptonote_core/gateway_utils.h"
#include "cryptonote_core/master_node_list.h"
#include "cryptonote_core/master_node_rules.h"

using namespace cryptonote;

namespace
{
  constexpr auto NET = network_type::FAKECHAIN;
  constexpr uint64_t FEE = TESTS_DEFAULT_FEE * 5;

  struct bridge_seat
  {
    account_base               op;  // the operator's wallet: stakes the node and bonds the seat
    keypair                    mn;  // the master node's key
    crypto::ed25519_public_key signer_pub{};
    crypto::ed25519_secret_key signer_sec{};
    transaction                stake_tx; // the master node registration (the operator's stake)
  };

  struct bridge_committee
  {
    std::vector<bridge_seat> seats; // by committee index (sorted by master node key, as consensus keeps it)
    uint64_t epoch = 0;
    uint64_t epoch_height = 0;
  };

  void put_u32_le(std::string& s, uint32_t v)
  {
    for (int i = 0; i < 4; ++i) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
  }
  void put_u64_le(std::string& s, uint64_t v)
  {
    for (int i = 0; i < 8; ++i) s.push_back(static_cast<char>((v >> (8 * i)) & 0xff));
  }

  // One tx from the miner paying each operator `amount`. The miner's coins are one premine
  // output and small block rewards, so every operator is paid from one input at once.
  transaction fund_operators(std::vector<test_event_entry>& events, beldex_chain_generator& gen,
                             const account_base& miner, const std::vector<bridge_seat>& seats, uint64_t amount)
  {
    std::vector<tx_source_entry> sources;
    const uint64_t total = amount * seats.size() + FEE;
    if (!fill_tx_sources(sources, events, gen.top().block, miner, total, 9))
      throw std::runtime_error("bridge tests: the miner cannot fund the operators");
    uint64_t in = 0;
    for (const auto& s : sources) in += s.amount;

    std::vector<tx_destination_entry> dsts;
    for (const auto& s : seats)
    {
      tx_destination_entry de;
      fill_tx_destination(de, s.op.get_keys().m_account_address, amount);
      dsts.push_back(de);
    }
    tx_destination_entry change{in - total, miner.get_keys().m_account_address, false};
    dsts.push_back(change);

    transaction tx;
    beldex_construct_tx_params params{};
    params.hf_version = gen.hardfork();
    if (!construct_tx(miner.get_keys(), sources, dsts, change, {}, tx, 0, params))
      throw std::runtime_error("bridge tests: could not build the funding tx");
    return tx;
  }

  // The operator bonds a bridge seat for its master node, as wallet2::create_bridge_registration_tx.
  transaction bond_seat(std::vector<test_event_entry>& events, beldex_chain_generator& gen, const bridge_seat& s)
  {
    tx_extra_bridge_registration reg{};
    reg.master_node_pubkey   = s.mn.pub;
    reg.signer_ed25519       = s.signer_pub;
    reg.expiration_timestamp = static_cast<uint64_t>(time(nullptr)) + 86400;
    crypto::generate_signature(master_nodes::bridge_registration_message(reg), s.mn.pub, s.mn.sec, reg.signature);

    std::vector<uint8_t> extra;
    add_master_node_pubkey_to_tx_extra(extra, s.mn.pub);
    add_master_node_contributor_to_tx_extra(extra, s.op.get_keys().m_account_address);
    add_bridge_registration_to_tx_extra(extra, reg);

    transaction tx;
    beldex_tx_builder(events, tx, gen.top().block, s.op, s.op.get_keys().m_account_address, bridge_bond(NET), gen.hardfork())
        .with_tx_type(txtype::bridge_registration)
        .with_extra(extra)
        .with_fee(FEE)
        .build();
    return tx;
  }

  // A bridge command (slash report, key attestation): its extra is all that counts, and any
  // wallet may send it. Since HF17 a tx needs two outputs, so it pays a coin back to the sender
  // beside its change.
  transaction command_tx(std::vector<test_event_entry>& events, beldex_chain_generator& gen, const account_base& from,
                         const std::vector<uint8_t>& extra)
  {
    transaction tx;
    beldex_tx_builder(events, tx, gen.top().block, from, from.get_keys().m_account_address, MK_COINS(1), gen.hardfork())
        .with_tx_type(txtype::bridge_registration)
        .with_extra(extra)
        .with_fee(FEE)
        .build();
    return tx;
  }

  void add_blocks_until_epoch_boundary(beldex_chain_generator& gen)
  {
    const uint64_t epoch_blocks = bridge_epoch_blocks(NET);
    do
      gen.create_and_add_next_block();
    while (gen.height() % epoch_blocks != 0);
  }

  // Six operators register a master node each and bond a bridge seat; the next epoch boundary
  // selects the committee. Returns it by committee index.
  bridge_committee form_committee(std::vector<test_event_entry>& events, beldex_chain_generator& gen)
  {
    const account_base& miner = gen.first_miner();
    gen.add_blocks_until_version(gen.hardfork() < hf::hf23_bridge ? hf::hf23_bridge : gen.hardfork());
    gen.add_mined_money_unlock_blocks();

    const size_t n = bridge_committee_size(NET);
    std::vector<bridge_seat> seats(n);
    for (auto& s : seats)
    {
      s.op = gen.add_account();
      s.mn = keypair{hw::get_device("default")};
      crypto_sign_ed25519_keypair(s.signer_pub.data, s.signer_sec.data);
    }

    // Stake + bond + fees, each operator its own coins.
    const uint64_t stake = master_nodes::get_staking_requirement(NET, gen.height() + 1);
    const transaction funding = fund_operators(events, gen, miner, seats, stake + bridge_bond(NET) + MK_COINS(1000));
    gen.add_tx(funding, true, "funding the bridge operators");
    gen.create_and_add_next_block({funding});
    gen.add_transfer_unlock_blocks(gen.hardfork());

    std::vector<transaction> regs;
    for (auto& s : seats)
    {
      s.stake_tx = gen.create_and_add_registration_tx(s.op, s.mn);
      regs.push_back(s.stake_tx);
    }
    gen.create_and_add_next_block(regs);
    gen.add_transfer_unlock_blocks(gen.hardfork());

    std::vector<transaction> bonds;
    for (const auto& s : seats)
    {
      bonds.push_back(bond_seat(events, gen, s));
      gen.add_tx(bonds.back(), true, "a bridge seat bond");
    }
    gen.create_and_add_next_block(bonds);

    add_blocks_until_epoch_boundary(gen);

    bridge_committee c;
    c.epoch_height = gen.height();
    c.epoch        = c.epoch_height / bridge_epoch_blocks(NET);
    const auto q   = gen.get_quorum(master_nodes::quorum_type::bridge, c.epoch_height);
    if (!q || q->validators.size() != n)
      throw std::runtime_error("bridge tests: the generator formed no bridge committee");
    for (const auto& pk : q->validators)
      for (const auto& s : seats)
        if (s.mn.pub == pk)
          c.seats.push_back(s);
    if (c.seats.size() != n)
      throw std::runtime_error("bridge tests: the committee is not the bonded seats");
    return c;
  }

  // An attested (kind 2) report: `accusers` sign it with their seats' signer keys. Consensus
  // does not read a bundle's bytes; the accusers vouch they checked them.
  tx_extra_bridge_slash attested_report(const bridge_committee& c, uint16_t accused, const std::vector<uint16_t>& accusers)
  {
    tx_extra_bridge_slash s{};
    s.version       = tx_extra_bridge_slash::EVIDENCE_VERSION;
    s.scheme        = BRIDGE_LEG_PGW;
    s.failing_check = 0; // a bad FROST signature share (R1)
    s.evidence_kind = bridge_slash_evidence_kind::bundle;
    s.accused_index = accused;
    s.epoch         = c.epoch;
    s.height        = c.epoch_height + 1;
    s.evidence      = "a signing bundle the accusers checked";
    crypto_hash_sha256(reinterpret_cast<unsigned char*>(s.transcript_root.data),
                       reinterpret_cast<const unsigned char*>(s.evidence.data()), s.evidence.size());
    const std::string msg = bridge_slash_message(NET, s);
    for (uint16_t i : accusers)
    {
      bridge_slash_signature sig{};
      sig.voter_index = i;
      crypto_sign_detached(sig.signature.data, nullptr, reinterpret_cast<const unsigned char*>(msg.data()), msg.size(),
                           c.seats[i].signer_sec.data);
      s.accusers.push_back(sig);
    }
    return s;
  }

  std::vector<uint8_t> slash_extra(const tx_extra_bridge_slash& s)
  {
    std::vector<uint8_t> extra;
    add_bridge_slash_to_tx_extra(extra, s);
    return extra;
  }

  // The keys the committee generated: Pgw a0..., Pevm b0....
  tx_extra_bridge_key_attestation attestation(const bridge_committee& c, uint16_t voter)
  {
    tx_extra_bridge_key_attestation a{};
    a.version = 0;
    a.epoch   = c.epoch;
    std::memset(a.pgw_vk.data, 0xa0, sizeof(a.pgw_vk.data));
    std::memset(a.pevm_address.data, 0xb0, sizeof(a.pevm_address.data));
    a.voter_index = voter;
    const std::string msg = bridge_key_attestation_message(NET, a);
    crypto_sign_detached(a.signature.data, nullptr, reinterpret_cast<const unsigned char*>(msg.data()), msg.size(),
                         c.seats[voter].signer_sec.data);
    return a;
  }

  // A Pgw mesh message's canonical bytes, as the signer's WireMsg::encode writes them.
  std::string wire_msg(uint64_t epoch, uint16_t from, uint8_t type, std::string_view body)
  {
    std::string s(1, static_cast<char>(BRIDGE_LEG_PGW));
    put_u64_le(s, epoch);
    s.append(32, static_cast<char>(0x44)); // the duty's payload hash
    put_u32_le(s, 0);                      // attempt
    s.push_back(static_cast<char>(from & 0xff));
    s.push_back(static_cast<char>(from >> 8));
    s.push_back(static_cast<char>(type));
    put_u32_le(s, static_cast<uint32_t>(body.size()));
    s.append(body);
    return s;
  }

  bridge_signed_frame sign_v2(const crypto::ed25519_secret_key& sk, const bridge_key_id& kid, std::string canonical)
  {
    std::string m = "BRIDGE_WIRE_V2";
    m.append(bridge_chain_genesis(NET).data, 32);
    m.append(reinterpret_cast<const char*>(kid.data()), kid.size());
    m.append(canonical);
    bridge_signed_frame f;
    f.canonical = std::move(canonical);
    crypto_sign_detached(f.sig.data, nullptr, reinterpret_cast<const unsigned char*>(m.data()), m.size(), sk.data);
    return f;
  }

  // Two different Proposes for one slot from `accused`, signed under the committee's attested
  // Pgw key: a self-proving (kind 1) report, no accusers (R7, check 4).
  tx_extra_bridge_slash conflicting_proposals_report(const bridge_committee& c, uint16_t accused)
  {
    const auto att = attestation(c, 0);
    const bridge_key_id kid =
        bridge_wire_key_id(BRIDGE_LEG_PGW, {reinterpret_cast<const char*>(att.pgw_vk.data), sizeof(att.pgw_vk.data)});
    const auto& sk = c.seats[accused].signer_sec;
    tx_extra_bridge_slash s{};
    s.version       = tx_extra_bridge_slash::EVIDENCE_VERSION;
    s.scheme        = BRIDGE_LEG_PGW;
    s.failing_check = 4;
    s.evidence_kind = bridge_slash_evidence_kind::frames;
    s.accused_index = accused;
    s.epoch         = c.epoch;
    s.height        = c.epoch_height + 1;
    s.evidence      = encode_bridge_frame_list({sign_v2(sk, kid, wire_msg(c.epoch, accused, bridge_wire_type::propose, "release-a")),
                                                sign_v2(sk, kid, wire_msg(c.epoch, accused, bridge_wire_type::propose, "release-b"))});
    crypto_hash_sha256(reinterpret_cast<unsigned char*>(s.transcript_root.data),
                       reinterpret_cast<const unsigned char*>(s.evidence.data()), s.evidence.size());
    return s;
  }

  const master_nodes::master_node_info* node_info(const master_nodes::master_node_list& list, const crypto::public_key& pk)
  {
    auto state = list.get_master_node_list_state({pk});
    return state.empty() ? nullptr : state.front().info.get();
  }

  // The operator asks to unlock its stake (wallet2::request_stake_unlock): the node then expires.
  transaction stake_unlock_tx(const beldex_chain_generator& gen, const bridge_seat& s)
  {
    const auto& info = *gen.top().master_node_state.master_nodes_infos.at(s.mn.pub);
    const auto& contribution = info.contributors.at(0).locked_contributions.at(0);

    keypair eph;
    crypto::key_image ki;
    bool found = false;
    std::unordered_map<crypto::public_key, subaddress_index> subaddresses{{s.op.get_keys().m_account_address.m_spend_public_key, {0, 0}}};
    for (size_t i = 0; i < s.stake_tx.vout.size() && !found; ++i)
    {
      const auto& out_key = var::get<txout_to_key>(s.stake_tx.vout[i].target).key;
      if (out_key != contribution.key_image_pub_key)
        continue;
      found = generate_key_image_helper(s.op.get_keys(), subaddresses, out_key, get_tx_pub_key_from_extra(s.stake_tx),
                                        get_additional_tx_pub_keys_from_extra(s.stake_tx), i, eph, ki, hw::get_device("default"));
    }
    if (!found || ki != contribution.key_image)
      throw std::runtime_error("bridge tests: the stake output is not the operator's");

    tx_extra_tx_key_image_unlock unlock{};
    unlock.key_image = contribution.key_image;
    unlock.nonce     = tx_extra_tx_key_image_unlock::FAKE_NONCE;
    crypto::generate_signature(master_nodes::generate_request_stake_unlock_hash(unlock.nonce), eph.pub, eph.sec, unlock.signature);

    transaction tx{};
    tx.version = txversion::v4_tx_types;
    tx.type    = txtype::key_image_unlock;
    add_master_node_pubkey_to_tx_extra(tx.extra, s.mn.pub);
    add_tx_key_image_unlock_to_tx_extra(tx.extra, unlock);
    return tx;
  }
} // namespace

// Six bonded seats of six operators form the committee at the next epoch boundary, with the
// signer keys they registered and the local network's threshold.
bool beldex_bridge_seats_form_a_committee::generate(std::vector<test_event_entry>& events)
{
  auto hard_forks = beldex_generate_hard_fork_table(hf::hf23_bridge);
  beldex_chain_generator gen(events, hard_forks);
  const bridge_committee c = form_committee(events, gen);

  std::vector<crypto::public_key> mns;
  std::vector<crypto::ed25519_public_key> keys;
  for (const auto& s : c.seats)
  {
    mns.push_back(s.mn.pub);
    keys.push_back(s.signer_pub);
  }
  const uint64_t epoch_height = c.epoch_height;
  beldex_register_callback(events, "check_committee", [=](cryptonote::core& core, size_t)
  {
    DEFINE_TESTS_ERROR_CONTEXT("check_committee");
    const auto& list = core.get_master_node_list();
    std::vector<crypto::public_key> members;
    std::vector<crypto::ed25519_public_key> signer_keys;
    size_t threshold = 0;
    CHECK_TEST_CONDITION(list.get_bridge_committee(epoch_height, members, signer_keys, threshold));
    CHECK_EQ(members.size(), bridge_committee_size(NET));
    CHECK_TEST_CONDITION(members == mns);
    CHECK_TEST_CONDITION(signer_keys == keys);
    CHECK_EQ(threshold, bridge_committee_threshold(NET));
    for (const auto& pk : mns)
    {
      const auto* info = node_info(list, pk);
      CHECK_TEST_CONDITION(info && info->bridge_seat.is_active_seat());
      CHECK_EQ(info->bridge_seat.bond_amount, bridge_bond(NET));
    }
    // Between boundaries there is no committee.
    CHECK_TEST_CONDITION(!list.get_bridge_committee(epoch_height + 1, members, signer_keys, threshold));
    return true;
  });
  return true;
}

// t+1 members co-sign a report of a fault each checked for itself (R1): mined, the accused's
// bond is forfeited, its seat freed, and it counts as the epoch's one slash.
bool beldex_bridge_slash_attested::generate(std::vector<test_event_entry>& events)
{
  auto hard_forks = beldex_generate_hard_fork_table(hf::hf23_bridge);
  beldex_chain_generator gen(events, hard_forks);
  const bridge_committee c = form_committee(events, gen);

  const uint16_t accused = 2;
  const auto report = attested_report(c, accused, {0, 1, 3, 4});
  const transaction tx = command_tx(events, gen, gen.first_miner(), slash_extra(report));
  gen.add_tx(tx, true, "an attested slash report with t+1 accusers");
  gen.create_and_add_next_block({tx});

  const crypto::public_key accused_pk = c.seats[accused].mn.pub;
  const crypto::public_key other_pk   = c.seats[0].mn.pub;
  const uint64_t epoch_height = c.epoch_height;
  beldex_register_callback(events, "check_slashed", [=](cryptonote::core& core, size_t)
  {
    DEFINE_TESTS_ERROR_CONTEXT("check_slashed");
    const auto& list = core.get_master_node_list();
    const auto* info = node_info(list, accused_pk);
    CHECK_TEST_CONDITION(info);
    CHECK_TEST_CONDITION(info->bridge_seat.is_forfeited());
    CHECK_TEST_CONDITION(!info->bridge_seat.seated);
    // The penalty is the bond only: the master node stays registered and active.
    CHECK_TEST_CONDITION(info->is_active());
    const auto* other = node_info(list, other_pk);
    CHECK_TEST_CONDITION(other && other->bridge_seat.is_active_seat());
    CHECK_EQ(list.bridge_slashes_this_epoch(), 1u);
    // A slashed member no longer counts in its committee.
    std::vector<crypto::public_key> members;
    std::vector<crypto::ed25519_public_key> signer_keys;
    size_t threshold = 0;
    CHECK_TEST_CONDITION(list.get_bridge_committee(epoch_height, members, signer_keys, threshold));
    CHECK_TEST_CONDITION(signer_keys[accused] == crypto::ed25519_public_key::null());
    return true;
  });
  return true;
}

// The same report with only t accusers proves nothing: the pool refuses it, a block that
// carries it is refused, and no bond is touched.
bool beldex_bridge_slash_too_few_accusers::generate(std::vector<test_event_entry>& events)
{
  auto hard_forks = beldex_generate_hard_fork_table(hf::hf23_bridge);
  beldex_chain_generator gen(events, hard_forks);
  const bridge_committee c = form_committee(events, gen);

  const uint16_t accused = 2;
  const auto report = attested_report(c, accused, {0, 1, 3}); // t = threshold - 1
  const transaction tx = command_tx(events, gen, gen.first_miner(), slash_extra(report));
  gen.add_tx(tx, false, "a slash report with fewer than t+1 accusers");
  gen.create_and_add_next_block({tx}, nullptr, false, "a block carrying a slash report with fewer than t+1 accusers");

  const crypto::public_key accused_pk = c.seats[accused].mn.pub;
  beldex_register_callback(events, "check_not_slashed", [=](cryptonote::core& core, size_t)
  {
    DEFINE_TESTS_ERROR_CONTEXT("check_not_slashed");
    const auto& list = core.get_master_node_list();
    const auto* info = node_info(list, accused_pk);
    CHECK_TEST_CONDITION(info && info->bridge_seat.is_active_seat());
    CHECK_TEST_CONDITION(!info->bridge_seat.is_forfeited());
    CHECK_EQ(list.bridge_slashes_this_epoch(), 0u);
    return true;
  });
  return true;
}

// The committee attests its key through block processing; then two different Proposes of one
// slot, both signed by the accused under that key, slash it with no accusers (R7, check 4).
bool beldex_bridge_slash_conflicting_frames::generate(std::vector<test_event_entry>& events)
{
  auto hard_forks = beldex_generate_hard_fork_table(hf::hf23_bridge);
  beldex_chain_generator gen(events, hard_forks);
  const bridge_committee c = form_committee(events, gen);

  const uint16_t accused = 1;
  const auto report = conflicting_proposals_report(c, accused);

  // Before the key is attested the frames are bound to no key of the committee.
  {
    const transaction early = command_tx(events, gen, gen.first_miner(), slash_extra(report));
    gen.add_tx(early, false, "conflicting frames under a key the chain has not attested");
  }

  std::vector<transaction> atts;
  for (uint16_t i = 0; i < bridge_committee_threshold(NET); ++i)
  {
    std::vector<uint8_t> extra;
    add_bridge_key_attestation_to_tx_extra(extra, attestation(c, i));
    atts.push_back(command_tx(events, gen, gen.first_miner(), extra));
    gen.add_tx(atts.back(), true, "a key attestation");
  }
  gen.create_and_add_next_block(atts);
  gen.add_transfer_unlock_blocks(gen.hardfork()); // the courier's change, still within the epoch

  const transaction tx = command_tx(events, gen, gen.first_miner(), slash_extra(report));
  gen.add_tx(tx, true, "two conflicting proposals from one member");
  gen.create_and_add_next_block({tx});

  const crypto::public_key accused_pk = c.seats[accused].mn.pub;
  const uint64_t epoch = c.epoch;
  beldex_register_callback(events, "check_slashed_by_frames", [=](cryptonote::core& core, size_t)
  {
    DEFINE_TESTS_ERROR_CONTEXT("check_slashed_by_frames");
    const auto& list = core.get_master_node_list();
    bool attested = false;
    for (const auto& r : list.get_bridge_key_attestations())
      attested |= r.epoch == epoch && r.attested_height != 0;
    CHECK_TEST_CONDITION(attested);
    const auto* info = node_info(list, accused_pk);
    CHECK_TEST_CONDITION(info && info->bridge_seat.is_forfeited());
    CHECK_EQ(list.bridge_slashes_this_epoch(), 1u);
    return true;
  });
  return true;
}

// A slashed node that then leaves (its operator unlocks the stake and the node expires) does
// not take its bond with it: the bond's key images stay blacklisted forever, well past the
// unlock period an honest departed seat waits.
bool beldex_bridge_slashed_node_expires_bond_stays_locked::generate(std::vector<test_event_entry>& events)
{
  auto hard_forks = beldex_generate_hard_fork_table(hf::hf23_bridge);
  beldex_chain_generator gen(events, hard_forks);
  const bridge_committee c = form_committee(events, gen);

  const uint16_t accused = 3;
  const bridge_seat& s = c.seats[accused];
  std::vector<crypto::key_image> bond_images;
  for (const auto& contribution : gen.top().master_node_state.master_nodes_infos.at(s.mn.pub)->bridge_seat.bond_contributions)
    bond_images.push_back(contribution.key_image);

  const transaction slash = command_tx(events, gen, gen.first_miner(), slash_extra(attested_report(c, accused, {0, 1, 2, 4})));
  gen.add_tx(slash, true, "an attested slash report");
  gen.create_and_add_next_block({slash});

  const transaction unlock = stake_unlock_tx(gen, s);
  gen.add_tx(unlock, true, "the slashed node's operator unlocks its stake");
  gen.create_and_add_next_block({unlock});

  // The node expires at its unlock height; then wait out the bond unlock period and more.
  const uint64_t expiry = gen.top().master_node_state.master_nodes_infos.at(s.mn.pub)->requested_unlock_height;
  while (gen.height() <= expiry)
    gen.create_and_add_next_block();
  if (gen.top().master_node_state.master_nodes_infos.count(s.mn.pub))
    throw std::runtime_error("bridge tests: the slashed node did not expire");
  const uint64_t expired_at = gen.height();
  gen.add_n_blocks(static_cast<int>(bridge_bond_unlock_blocks(NET) + 10));

  const crypto::public_key accused_pk = s.mn.pub;
  beldex_register_callback(events, "check_bond_stays_locked", [=](cryptonote::core& core, size_t)
  {
    DEFINE_TESTS_ERROR_CONTEXT("check_bond_stays_locked");
    const auto& list = core.get_master_node_list();
    CHECK_TEST_CONDITION(core.get_current_blockchain_height() > expired_at + bridge_bond_unlock_blocks(NET));
    CHECK_TEST_CONDITION(node_info(list, accused_pk) == nullptr);
    CHECK_TEST_CONDITION(!bond_images.empty());

    bool departed = false;
    for (const auto& b : list.get_bridge_departed_bonds())
      if (b.master_node == accused_pk)
      {
        departed = true;
        CHECK_TEST_CONDITION(b.is_forfeited());
      }
    CHECK_TEST_CONDITION(departed);

    const auto& blacklist = list.get_blacklisted_key_images();
    for (const auto& ki : bond_images)
    {
      auto it = std::find_if(blacklist.begin(), blacklist.end(), [&](const auto& e) { return e.key_image == ki; });
      CHECK_TEST_CONDITION(it != blacklist.end());
      CHECK_EQ(it->unlock_height, std::numeric_limits<uint64_t>::max());
    }
    return true;
  });
  return true;
}
