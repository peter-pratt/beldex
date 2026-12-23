// Copyright (c) 2014-2019, The Monero Project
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
//
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#pragma once


#include <cstddef>
#include <stdexcept>
#include <string>
#include <string_view>
#include <stdexcept>
#include <chrono>
#include <array>
#include <ratio>
#include <array>

using namespace std::literals;
namespace cryptonote {

/// Cryptonote protocol related constants:

inline constexpr uint64_t EMISSION_SPEED_FACTOR_PER_MINUTE     = 28;

inline constexpr uint64_t MAX_BLOCK_NUMBER                     = 500000000;
inline constexpr size_t   MAX_TX_SIZE                          = 1000000;
inline constexpr uint64_t MAX_TX_PER_BLOCK                     = 0x10000000;
inline constexpr uint64_t MINED_MONEY_UNLOCK_WINDOW            = 60;
inline constexpr uint64_t DEFAULT_TX_SPENDABLE_AGE_V17         = 2;
inline constexpr uint64_t TX_OUTPUT_DECOYS                     = 9;
inline constexpr size_t   TX_BULLETPROOF_MAX_OUTPUTS           = 16;
inline constexpr size_t   TX_BULLETPROOF_PLUS_MAX_OUTPUTS      = 16;
inline constexpr uint64_t PUBLIC_ADDRESS_TEXTBLOB_VER          = 0;

// Gateway address (HF22) registration fee, burned via the coin_burn /
// TX_EXTRA_TAG_BURN machinery. 100 BDX (COIN = 10^9 atomic units). Spelled as a
// literal here because beldex_economy.h (which defines COIN) includes this file.
inline constexpr uint64_t GATEWAY_ADDRESS_REGISTRATION_FEE     = UINT64_C(100000000000); // 100 * pow(10, 9)

// ---- Sovereign Bridge (HF23) Phase A parameters ----------------------------
// All values are atomic units (COIN = 10^9). These are the initial/default
// consensus parameters; the plan (§7-bis) treats caps as governance-adjustable
// and sized by C·φ·β < (t+1)·B. They are chosen conservatively for the mainnet
// canary (§13 staged schedule, "Mainnet canary" row: 100–250k BDX/epoch).
//
// GATEWAY_RELEASE_WINDOW_BLOCKS is a FIXED calendar window (β=1). A withdrawal
// is accounted to floor(height / WINDOW); the cumulative released amount resets
// to zero on the window boundary. It must NOT be a rolling window (a rolling
// window admits a back-to-back 2× burst — §7-bis). 2880 blocks = 24h at
// TARGET_BLOCK_TIME (30s).
inline constexpr uint64_t GATEWAY_RELEASE_WINDOW_BLOCKS        = 2880;                       // 24h fixed calendar window
inline constexpr uint64_t GATEWAY_RELEASE_CAP_PER_WINDOW       = UINT64_C(250000000000000);  // 250,000 BDX per window (canary ceiling)
inline constexpr uint64_t GATEWAY_RELEASE_PER_TX_MAX           = UINT64_C(50000000000000);   // 50,000 BDX per withdrawal tx

// Governance supermajority: a freeze/re-point attestation is authorized only if
// at least this fraction (numerator/denominator) of the checkpoint quorum at the
// target height signed the governance message. Deliberately a LARGER quorum than
// the t+1 bridge signing committee (plan §G.1), so a compromised committee cannot
// self-authorize a re-point. 4/5 of the checkpoint quorum (≥16 of 20 on mainnet).
inline constexpr uint32_t GATEWAY_GOVERNANCE_SUPERMAJORITY_NUM = 4;
inline constexpr uint32_t GATEWAY_GOVERNANCE_SUPERMAJORITY_DEN = 5;

// ---- Sovereign Bridge (HF23) Phase B: bonded bridge set --------------------
// The bridge committee is drawn per epoch from an opt-in, separately-bonded
// subset of masternodes (whitepaper §3.3, plan §6). All amounts are atomic
// units (COIN = 10^9). These are governance-adjustable chain parameters; the
// plan's hard rule is "raise the bond/seats before the caps" (§7-bis).
//
// BRIDGE_BOND is 10× the base masternode stake (base ≈ 10,000 BDX post the
// MODIFIED_STAKING_REQUIREMENT height) and is *additional* to that base stake.
// It is the amount slashed on a provable signing fault (Phase F) — never the
// base stake.
inline constexpr uint64_t BRIDGE_BOND                         = UINT64_C(100000000000000); // 100,000 BDX per seat
// Hard cap on the number of bonded bridge seats. Registrations past the cap
// enter a FIFO waiting queue that no stake amount can jump (ordered by
// registration height then txid — never by stake).
inline constexpr uint64_t BRIDGE_SEAT_CAP                     = 100;
// The bridge activates (a committee can be selected / signing can occur) only
// once at least this many seats are held by DISTINCT operator identities. Below
// the floor the bridge is dormant (no committee), which is fail-safe.
inline constexpr uint64_t BRIDGE_ACTIVATION_FLOOR             = 60;
// Committee size n and threshold t+1 (shared by both Pevm and Pgw). Larger t
// shrinks the detection-to-freeze exposure but raises latency/liveness cost.
inline constexpr uint64_t BRIDGE_COMMITTEE_SIZE               = 20; // n
inline constexpr uint64_t BRIDGE_COMMITTEE_THRESHOLD          = 14; // t+1
// Bridge epoch length: the committee (and both keys) are epoch-scoped. 2880
// blocks = 24h at TARGET_BLOCK_TIME (30s).
inline constexpr uint64_t BRIDGE_EPOCH_BLOCKS                 = 2880;
// Minimum unbonding period before a released bridge bond unlocks: ≥ 30 days and
// must span ≥ 1 refresh (plan §6.1 B.2). Expressed in blocks.
inline constexpr uint64_t BRIDGE_BOND_UNLOCK_BLOCKS           = 30 * 2880; // ~30 days

// Reserved `chain_id` for the NATIVE gateway owner key inside a seat's
// `serving_key_epoch` / the state's `observed_key_epoch`. Those lists are keyed by EVM
// chain id, and no EVM chain uses 0, so the gateway takes that slot.
//
// It has to be in the same list as the EVM chains: a departing seat holds a share of the
// gateway key as well as the wBDX keys, and releasing its bond once only the wBDX side
// has rotated would hand back the stake while the gateway share still signs — exactly
// what the bond exists to prevent. Its "key epoch" is the gateway's descriptor count,
// which advances only on a re-point, i.e. only when the owner key actually changes.
inline constexpr uint64_t BRIDGE_GATEWAY_CHAIN_ID              = 0;
// Max length (bytes) of a gateway descriptor's meta_info string. The descriptor
// is persisted append-only into the consensus DB and an update tx pays only a
// normal fee (no 100 BDX burn), so an unbounded meta_info would let a gateway
// owner bloat consensus state cheaply. Cap it to a small label/URL-sized field.
inline constexpr size_t   GATEWAY_DESCRIPTOR_MAX_META_INFO_SIZE = 255;

// Per-tx caps on gateway constructs. Each gateway input/output mutates persisted
// consensus balance state, so bound how many a single tx may carry (defence in
// depth on top of the general MAX_TX_SIZE / block-weight limits). Generous enough
// for legitimate batch deposits/withdrawals; a rise would need a hard fork.
inline constexpr size_t   GATEWAY_TX_MAX_INPUTS                 = 1;
inline constexpr size_t   GATEWAY_TX_MAX_OUTPUTS                = 15;

inline constexpr uint64_t FINAL_SUBSIDY_PER_MINUTE             = 500000000; // 3 * pow(10, 7)

inline constexpr uint64_t BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW    = 11;

        // #define MAX_NUMBER_OF_CONTRIBUTORS                      4
        // #define MIN_PORTIONS                                    (STAKING_PORTIONS / MAX_NUMBER_OF_CONTRIBUTORS)

        // static_assert(STAKING_PORTIONS % 12 == 0, "Use a multiple of twelve, so that it divides evenly by two, three, or four contributors.");


inline constexpr uint64_t REWARD_BLOCKS_WINDOW                 = 100;
inline constexpr uint64_t BLOCK_GRANTED_FULL_REWARD_ZONE_V1    = 20000;  // NOTE(oxen): For testing suite, //size of block (bytes) after which reward for block calculated using block size - before first fork
inline constexpr uint64_t BLOCK_GRANTED_FULL_REWARD_ZONE_V5    = 300000;  //size of block (bytes) after which reward for block calculated using block size - second change, from v5
inline constexpr uint64_t LONG_TERM_BLOCK_WEIGHT_WINDOW_SIZE   = 100000;  // size in blocks of the long term block weight median window
inline constexpr uint64_t SHORT_TERM_BLOCK_WEIGHT_SURGE_FACTOR = 50;
inline constexpr uint64_t COINBASE_BLOB_RESERVED_SIZE          = 600;
        
inline constexpr uint64_t LOCKED_TX_ALLOWED_DELTA_BLOCKS       = 1;

        // #define CRYPTONOTE_DISPLAY_DECIMAL_POINT                9
        #define DIFFICULTY_TARGET_V2                            120  // seconds
        #define DIFFICULTY_TARGET_V1                            60  // seconds - before first fork

inline constexpr auto TARGET_BLOCK_TIME     = 30s;
inline constexpr uint64_t BLOCKS_PER_HOUR   = 1h / TARGET_BLOCK_TIME;
inline constexpr uint64_t BLOCKS_PER_DAY    = 24h / TARGET_BLOCK_TIME;

inline constexpr auto MEMPOOL_TX_LIVETIME                    = 3 * 24h;
inline constexpr auto MEMPOOL_TX_FROM_ALT_BLOCK_LIVETIME     = 7 * 24h;
inline constexpr auto MEMPOOL_PRUNE_NON_STANDARD_TX_LIFETIME = 2h;
inline constexpr size_t DEFAULT_MEMPOOL_MAX_WEIGHT           = 72h / TARGET_BLOCK_TIME * 300'000;  // 3 days worth of full 300kB blocks

inline constexpr uint64_t FEE_PER_BYTE                         = 215;   // Fallback used in wallet if no fee is available from RPC
inline constexpr uint64_t FEE_PER_OUTPUT_V17                   = 100000; // 0.0001 BDX per tx output 
inline constexpr uint64_t DYNAMIC_FEE_REFERENCE_TRANSACTION_WEIGHT      = 300000;
inline constexpr uint64_t FEE_QUANTIZATION_DECIMALS                     = 8;

inline constexpr size_t BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT = 10000;  // by default, blocks ids count in synchronizing
inline constexpr size_t BLOCKS_SYNCHRONIZING_DEFAULT_COUNT     = 100;    // by default, blocks count in blocks downloading
inline constexpr size_t BLOCKS_SYNCHRONIZING_MAX_COUNT         = 2048;   //must be a power of 2, greater than 128, equal to SEEDHASH_EPOCH_BLOCKS in rx-slow-hash.c

inline constexpr size_t HASH_OF_HASHES_STEP = 256;

// Hash domain separators
namespace hashkey {
  inline constexpr std::string_view BULLETPROOF_EXPONENT = "bulletproof"sv;
  inline constexpr std::string_view BULLETPROOF_PLUS_EXPONENT  = "bulletproof_plus"sv;
  inline constexpr std::string_view BULLETPROOF_PLUS_TRANSCRIPT = "bulletproof_plus_transcript"sv;
  inline constexpr std::string_view RINGDB = "ringdsb\0"sv;
  inline constexpr std::string_view SUBADDRESS = "SubAddr\0"sv;
  inline constexpr unsigned char ENCRYPTED_PAYMENT_ID = 0x8d;
  inline constexpr unsigned char WALLET = 0x8c;
  inline constexpr unsigned char WALLET_CACHE = 0x8d;
  inline constexpr unsigned char RPC_PAYMENT_NONCE = 0x58;
  inline constexpr unsigned char MEMORY = 'k';
  inline constexpr std::string_view MULTISIG = "Multisig\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"sv;
  inline constexpr std::string_view CLSAG_ROUND = "CLSAG_round"sv;
  inline constexpr std::string_view CLSAG_AGG_0 = "CLSAG_agg_0"sv;
  inline constexpr std::string_view CLSAG_AGG_1 = "CLSAG_agg_1"sv;
  // Gateway address (HF22) domain separators.
  inline constexpr std::string_view GW_INPUT_SIG    = "gateway_input_sig"sv;    // withdrawal input signature message
  inline constexpr std::string_view GW_OWNERSHIP    = "gateway_ownership"sv;    // descriptor-update ownership proof message
  inline constexpr std::string_view GW_OUT_PID_MASK = "gateway_out_pid_mask"sv; // integrated-address payment-id encryption mask
  inline constexpr std::string_view GW_BALANCE      = "gateway_balance"sv;      // gw→wallet withdrawal balance-proof message
  // Gateway bridge deposit-routing memo (HF22+) encryption mask.
  inline constexpr std::string_view GW_BRIDGE_MEMO_MASK = "gateway_bridge_memo_mask"sv; // bridge-memo (chain+evm_addr) encryption mask
  // Sovereign Bridge governance (HF23) domain separators. Each governance
  // attestation message is H(tag || genesis_hash || …) — the genesis binding
  // (same rationale as GW_INPUT_SIG) prevents cross-chain/fork replay of a
  // supermajority attestation, and the distinct tags keep freeze and re-point
  // evidence non-interchangeable.
  inline constexpr std::string_view GW_FREEZE       = "gateway_freeze"sv;       // supermajority freeze/unfreeze attestation message
  inline constexpr std::string_view GW_REPOINT      = "gateway_repoint"sv;      // supermajority owner re-point attestation message
  // Standby takeover (HF23): the owner's standalone cancel of a running takeover.
  inline constexpr std::string_view GW_TAKEOVER_CANCEL = "gateway_takeover_cancel"sv;
  // ...and the standby's standalone begin and complete.
  inline constexpr std::string_view GW_TAKEOVER_BEGIN    = "gateway_takeover_begin"sv;
  inline constexpr std::string_view GW_TAKEOVER_COMPLETE = "gateway_takeover_complete"sv;
  inline constexpr std::string_view GW_STANDBY_NAME      = "gateway_standby_name"sv;
  // A committee member's word that its committee generated a key (tx_extra_bridge_key_attestation).
  inline constexpr std::string_view BRIDGE_KEY_ATTESTATION = "bridge_key_attestation_v1"sv;
  // Committee members naming the members absent from their DKG (tx_extra_bridge_absence).
  inline constexpr std::string_view BRIDGE_ABSENCE = "bridge_absence_report_v1"sv;
  // A paused bridge seat saying it is back (tx_extra_bridge_resume).
  inline constexpr std::string_view BRIDGE_RESUME = "bridge_resume_v1"sv;
  inline constexpr std::string_view GW_STANDBY_ALIVE     = "gateway_standby_alive"sv;
  // Phase F accountability: the bridge-committee slash-report domain. MUST match the
  // off-chain signer's `slash::SLASH_REPORT_DOMAIN` byte-for-byte.
  inline constexpr std::string_view BRIDGE_SLASH    = "bridge_slash_report_v1"sv; // bridge accountability slash report
  inline constexpr std::string_view BRIDGE_ROTATION_ACK = "bridge_rotation_ack_v2"sv; // H.6.3 rotation observation, contract + log bound (MUST match rotation_ack.rs)
  // Release replay guard (HF23, GATEWAY_RELEASE_REPLAY_GUARD.md): the per-burn ref
  // recorded on a bridge release. ref = H(tag || chain_id_le || evm_txid || log_index_le).
  // Consensus-internal (the tx carries the raw tuple; signers compare raw fields, R6),
  // so no cross-language byte-mirroring is required — but versioned all the same.
  inline constexpr std::string_view GW_RELEASE_REF  = "gateway_release_ref_v1"sv;
  // Phase I mint bus: a committee member signs the payload it publishes to
  // `bridge.mint_payload` with its `signer_ed25519`, so the daemon can prove the publisher
  // is a seated member before fanning it out. Genesis-bound like every other bridge
  // attestation, so a publication cannot be replayed onto another chain/fork.
  // MUST match the signer's `omq_client` publisher byte-for-byte.
  inline constexpr std::string_view BRIDGE_MINT_PUBLISH = "bridge_mint_publish_v1"sv;
}

// Maximum allowed stake contribution, as a fraction of the available contribution room.  This
// should generally be slightly larger than 1.  This is used to disallow large overcontributions
// which can happen when there are competing stakes submitted at the same time for the same
// master node.
using MAXIMUM_ACCEPTABLE_STAKE = std::ratio<101, 100>;

        // #define CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_BLOCKS       1
        // #define CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_SECONDS_V2   old::TARGET_BLOCK_TIME_12 * CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_BLOCKS
        // #define CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_SECONDS_V3   TARGET_BLOCK_TIME * CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_BLOCKS

// see src/cryptonote_protocol/levin_notify.cpp
inline constexpr auto     NOISE_MIN_EPOCH   = 5min;
inline constexpr auto     NOISE_EPOCH_RANGE = 30s;
inline constexpr auto     NOISE_MIN_DELAY   = 10s;
inline constexpr auto     NOISE_DELAY_RANGE = 5s;
inline constexpr uint64_t NOISE_BYTES       = 3 * 1024;  // 3 kiB
inline constexpr size_t   NOISE_CHANNELS    = 2;
inline constexpr size_t   MAX_FRAGMENTS     = 20;  // ~20 * NOISE_BYTES max payload size for covert/noise send


// p2p-specific constants:
namespace p2p {

  inline constexpr size_t LOCAL_WHITE_PEERLIST_LIMIT             = 1000;
  inline constexpr size_t LOCAL_GRAY_PEERLIST_LIMIT              = 5000;

  inline constexpr int64_t DEFAULT_CONNECTIONS_COUNT_OUT         = 8;
  inline constexpr int64_t DEFAULT_CONNECTIONS_COUNT_IN          = 32;
  inline constexpr auto DEFAULT_HANDSHAKE_INTERVAL               = 60s;
  inline constexpr uint32_t DEFAULT_PACKET_MAX_SIZE              = 50000000;
  inline constexpr uint32_t DEFAULT_PEERS_IN_HANDSHAKE           = 250;
  inline constexpr auto DEFAULT_CONNECTION_TIMEOUT               = 5s;
  inline constexpr auto DEFAULT_SOCKS_CONNECT_TIMEOUT            = 45s;
  inline constexpr auto DEFAULT_PING_CONNECTION_TIMEOUT          = 2s;
  inline constexpr auto DEFAULT_INVOKE_TIMEOUT                   = 2min;
  inline constexpr auto DEFAULT_HANDSHAKE_INVOKE_TIMEOUT         = 5s;
  inline constexpr int DEFAULT_WHITELIST_CONNECTIONS_PERCENT     = 70;
  inline constexpr size_t DEFAULT_ANCHOR_CONNECTIONS_COUNT       = 2;
  inline constexpr size_t DEFAULT_SYNC_SEARCH_CONNECTIONS_COUNT  = 2;
  inline constexpr int64_t DEFAULT_LIMIT_RATE_UP                 = 2048;  // kB/s
  inline constexpr int64_t DEFAULT_LIMIT_RATE_DOWN               = 8192;  // kB/s
  inline constexpr auto FAILED_ADDR_FORGET                       = 1h;
  inline constexpr auto IP_BLOCK_TIME                            = 24h;
  inline constexpr size_t IP_FAILS_BEFORE_BLOCK                  = 10;
  inline constexpr auto IDLE_CONNECTION_KILL_INTERVAL            = 5min;
}  // namespace p2p

// filename constants:
inline constexpr auto DATA_DIRNAME =
#ifdef _WIN32
    "beldex"sv; // Buried in some windows filesystem maze location
#else
    ".beldex"sv; // ~/.beldex
#endif

inline constexpr auto CONF_FILENAME                 = "beldex.conf"sv;
inline constexpr auto SOCKET_FILENAME               = "beldexd.sock"sv;
inline constexpr auto LOG_FILENAME                  = "beldex.log"sv;
inline constexpr auto POOLDATA_FILENAME             = "poolstate.bin"sv;
inline constexpr auto BLOCKCHAINDATA_FILENAME       = "data.mdb"sv;
inline constexpr auto BLOCKCHAINDATA_LOCK_FILENAME  = "lock.mdb"sv;
inline constexpr auto P2P_NET_DATA_FILENAME         = "p2pstate.bin"sv;

inline constexpr uint64_t PRUNING_STRIPE_SIZE      = 4096;  // the smaller, the smoother the increase
inline constexpr uint64_t PRUNING_LOG_STRIPES      = 3;     // the higher, the more space saved
inline constexpr uint64_t PRUNING_TIP_BLOCKS       = 5500;  // the smaller, the more space saved
inline constexpr bool     PRUNING_DEBUG_SPOOF_SEED = false;  // For debugging only

// Constants for hardfork versions:
enum class hf : uint8_t
{   hf1 = 1,
    hf7 = 7,
    hf8,
    hf9_master_nodes, // Proof Of Stake w/ Master Nodes
    hf10_bulletproofs, // Bulletproofs, Master Node Grace Registration Period,
    hf11_infinite_staking, // Infinite Staking, CN-Turtle
    hf12_security_signature,
    hf13_checkpointing, // Checkpointing, RandomXL
    hf14_enforce_checkpoints,
    hf15_flash, // Beldex Storage Server, Belnet
    hf16,
    hf17_POS, // Proof Of Stake, Batched Governance
    hf18_bns,
    hf19_enhance_bns, // provided EVM address in BNS
    hf20_bulletproof_plus,
    hf21_bulletproof_plus,
    hf22_gateway_addresses, // Account-model gateway addresses for exchanges/bridges/DEXes
    hf23_bridge, // Sovereign Bridge: gateway governance (freeze/re-point), release cap, deposit-routing memo

    _next,
    none = 0

    // `hf` serialization is in cryptonote_basic/cryptonote_basic.h
};

constexpr auto hf_max = static_cast<hf>(static_cast<uint8_t>(hf::_next) - 1);
constexpr auto hf_prev(hf x) {
    if (x <= hf::hf7 || x > hf_max) return hf::none;
    return static_cast<hf>(static_cast<uint8_t>(x) - 1);
}

// Constants for which hardfork activates various features:
namespace feature {
  constexpr auto PER_BYTE_FEE                 = hf::hf10_bulletproofs;
  constexpr auto SMALLER_BP                   = hf::hf11_infinite_staking;
  constexpr auto LONG_TERM_BLOCK_WEIGHT        = hf::hf11_infinite_staking;
  constexpr auto PER_OUTPUT_FEE               = hf::hf15_flash;
  constexpr auto ED25519_KEY                  = hf::hf15_flash;
  constexpr auto FEE_BURNING                  = hf::hf15_flash;
  constexpr auto FLASH                        = hf::hf15_flash;
  constexpr auto REDUCE_FEE                   = hf::hf17_POS;
  constexpr auto MIN_2_OUTPUTS                = hf::hf17_POS;
  constexpr auto REJECT_SIGS_IN_COINBASE      = hf::hf17_POS;
  constexpr auto ENFORCE_MIN_AGE              = hf::hf17_POS;
  constexpr auto EFFECTIVE_SHORT_TERM_MEDIAN_IN_PENALTY = hf::hf17_POS;
  constexpr auto POS                          = hf::hf17_POS;
  constexpr auto CLSAG                        = hf::hf15_flash;
  constexpr auto PROOF_BTENC                  = hf::hf18_bns;
  constexpr auto BULLETPROOF_PLUS             = hf::hf20_bulletproof_plus;
  constexpr auto GATEWAY_ADDRESSES            = hf::hf22_gateway_addresses;
  constexpr auto BRIDGE                       = hf::hf23_bridge;
}

enum network_type : uint8_t
{
  MAINNET = 0,
  TESTNET,
  DEVNET,
  FAKECHAIN,
  UNDEFINED = 255
};

// ---- Sovereign Bridge Phase B: per-network parameter accessors -------------
// Local devnet/fakechain committees are tiny (the plan's Phase C definition of
// done is a 4-of-6 devnet committee), so the committee shape, epoch length and
// bond-unlock period scale down there. BRIDGE_BOND and BRIDGE_SEAT_CAP are
// deliberately NOT scaled: the height-1 premine makes the 100k bond affordable
// on devnet, so devnet exercises the real bond rule. Mainnet uses the
// governance-approved constants above.
//
// Testnet runs the whole automation at a small scale before mainnet: ~25 seats with a
// committee of 10 that signs with 6, an epoch of 360 blocks (~3 h) so a day sees several
// rotations, a 1k bond, and standby and takeover timings shrunk to fit that epoch. Its floor
// is the committee plus the threshold: a standby takes at most n - t members of the live
// committee, so it needs t operators outside it.
constexpr bool is_local_bridge_net(network_type n)
{
  return n == network_type::DEVNET || n == network_type::FAKECHAIN;
}
constexpr bool is_testnet_bridge(network_type n)
{
  return n == network_type::TESTNET;
}
constexpr uint64_t bridge_activation_floor(network_type n)
{
  return is_local_bridge_net(n) ? 6 : is_testnet_bridge(n) ? 16 : BRIDGE_ACTIVATION_FLOOR;
}
constexpr uint64_t bridge_committee_size(network_type n) // n
{
  return is_local_bridge_net(n) ? 6 : is_testnet_bridge(n) ? 10 : BRIDGE_COMMITTEE_SIZE;
}
constexpr uint64_t bridge_committee_threshold(network_type n) // t+1
{
  return is_local_bridge_net(n) ? 4 : is_testnet_bridge(n) ? 6 : BRIDGE_COMMITTEE_THRESHOLD;
}
constexpr uint64_t bridge_epoch_blocks(network_type n)
{
  return is_local_bridge_net(n) ? 120 : is_testnet_bridge(n) ? 360 : BRIDGE_EPOCH_BLOCKS;
}
// The bond a bridge seat locks. Testnet's is a hundredth of mainnet's.
constexpr uint64_t bridge_bond(network_type n)
{
  return is_testnet_bridge(n) ? BRIDGE_BOND / 100 : BRIDGE_BOND;
}
// Blocks a standby owner's takeover of the bridge gateway must wait after it begins, so a
// live owner can cancel it: an hour at 30s blocks on public networks, a few minutes on
// local ones so the failover can be exercised.
constexpr uint64_t gateway_standby_takeover_blocks(network_type n)
{
  return is_local_bridge_net(n) ? 10 : is_testnet_bridge(n) ? 20 : 120;
}
// Standby liveness (HF23): the standby proves it can still sign once per slot, over a block
// at a slot boundary no older than the window; one that has not for `stale` blocks since it
// was named or last proved itself is treated as gone, and replaced.
constexpr uint64_t gateway_standby_alive_slot_blocks(network_type n)
{
  return is_local_bridge_net(n) ? 10 : is_testnet_bridge(n) ? 40 : 120; // ~1 hour (testnet ~20 min)
}
constexpr uint64_t gateway_standby_alive_window_blocks(network_type n)
{
  return is_local_bridge_net(n) ? 40 : is_testnet_bridge(n) ? 120 : 360; // three slots
}
// Governance (HF23): a freeze or re-point is signed by the checkpoint quorum of a height no
// older than this, so a quorum whose operators have since left cannot be dug up to sign one.
constexpr uint64_t gateway_governance_max_age_blocks(network_type n)
{
  return is_local_bridge_net(n) ? 120 : is_testnet_bridge(n) ? 360 : 2880; // ~1 day: time to collect the signatures
}
constexpr uint64_t gateway_standby_stale_blocks(network_type n)
{
  return is_local_bridge_net(n) ? 120 : is_testnet_bridge(n) ? 360 : 2880; // ~1 day (testnet: one epoch)
}
// Standby rounds (HF23): while the bridge gateway has no working standby, consensus draws a
// fresh standby committee at the start of every round, so a committee that cannot generate
// the key (a member offline) costs a round, not an epoch. A round's committee attests its key
// only within the window from the round's start, and an epoch has at most max_rounds rounds.
constexpr uint64_t bridge_standby_round_blocks(network_type n)
{
  return is_local_bridge_net(n) ? 10 : is_testnet_bridge(n) ? 30 : 60; // ~30 min: a 20-member DKG takes minutes
}
constexpr uint64_t bridge_standby_round_window_blocks(network_type n)
{
  return is_local_bridge_net(n) ? 10 : is_testnet_bridge(n) ? 30 : 60;
}
constexpr uint64_t bridge_standby_max_rounds(network_type n)
{
  const uint64_t fit = bridge_epoch_blocks(n) / bridge_standby_round_blocks(n);
  return fit < 24 ? fit : 24;
}
// Check-in: a round's members first say on chain, each in its own transaction signed with its
// bridge signer key, that their signer is running. Only the blocks (round, round + checkin]
// take check-ins; the key is then generated by the members who checked in, so one member
// offline no longer costs the round. Two blocks on the devnet (a node seeing the round's block
// gets its check-in into the next), four on mainnet (two minutes, for propagation).
constexpr uint64_t bridge_standby_round_checkin_blocks(network_type n)
{
  return is_local_bridge_net(n) ? 2 : 4;
}
// The fewest members that may generate a round's key: the threshold plus half the members it
// can lose. Fewer and the key would hold too little slack to keep signing (17 of 20; 5 of 6).
constexpr size_t bridge_standby_round_min_members(network_type n)
{
  return bridge_committee_threshold(n) + (bridge_committee_size(n) - bridge_committee_threshold(n)) / 2;
}
// A seat drawn into a round that did not check in is drawn last, after every seat that did
// not miss one, for this long after that round: an epoch (about a day on mainnet).
constexpr uint64_t bridge_standby_missed_checkin_blocks(network_type n)
{
  return bridge_epoch_blocks(n);
}
constexpr uint64_t bridge_bond_unlock_blocks(network_type n)
{
  return is_local_bridge_net(n) ? 360 : BRIDGE_BOND_UNLOCK_BLOCKS;
}
// How long a fault stays slashable: at least the bond's unlock window, so a member cannot
// leave and take its bond back before a report about it lands. Committees, their key
// attestations and departed members' signer keys are kept this long.
constexpr uint64_t bridge_slash_evidence_blocks(network_type n)
{
  return bridge_bond_unlock_blocks(n);
}
static_assert(BRIDGE_BOND_UNLOCK_BLOCKS >= 30 * BRIDGE_EPOCH_BLOCKS);
// At most this many slashes apply per bridge epoch; a later valid report waits for the next
// epoch. A refused report does not use one up.
inline constexpr uint64_t BRIDGE_SLASHES_PER_EPOCH = 1;
// A mint approval (slash reason R10a) is judged only against a deposit at least this deep:
// twice the watchers' finality depth (REORG_SAFETY_BUFFER_BLOCKS_POST_HF12, 11), so the
// deposit a member saw is the one the chain holds.
inline constexpr uint64_t BRIDGE_SLASH_DEPOSIT_DEPTH = 24;

// Destination chains accepted for gateway bridge memos (HF22+).
//
// This is an INPUT-SIDE allow-list only, never consensus: the memo itself
// carries the raw EIP-155 chain id (see tx_extra_gateway_bridge_memo), which
// only exists once decrypted, so no node ever validates it. The list exists so
// a wallet/daemon rejects a typo'd or unsupported chain at the point the user
// submits it, rather than silently encrypting a routing hint the bridge
// operator cannot honour.
//
// Consequences of it being input-side only:
//  - Decoding is unaffected: an operator whose build predates a chain being
//    added still reads the id out of the memo correctly, it just won't have a
//    friendly name for it. Nothing breaks, nothing forks.
//  - Adding a chain is a plain code change here; no wire format changes.
//
// `nettype` is the Beldex network the chain may be used from, so a mainnet
// chain id typed into a testnet wallet is rejected as the mistake it is.
struct BridgeChain
{
  uint64_t         chain_id;   // real EIP-155 chain id
  network_type     nettype;    // Beldex network this chain is accepted on
  std::string_view name;
  // The wBDX contract (40 hex chars, no 0x) whose rotation acknowledgements count on this
  // chain. On MAINNET and TESTNET an ack is accepted only for this exact contract, so a
  // chain stays closed to acks until its contract is deployed and pinned here. Empty = not
  // pinned yet. (Local networks bind each chain to the first contract an ack names.)
  std::string_view wbdx_contract = {};
  // How the chain is named to a person confirming a deposit ("BSC testnet").
  std::string_view label = {};
  // The most one deposit may mint on this chain, in atomic units: the wBDX contract's
  // perTxMax, pinned with the contract once it is deployed. A larger deposit is never minted,
  // so the wallet refuses it. 0 = not pinned: only the gateway's own per-tx maximum
  // (GATEWAY_RELEASE_PER_TX_MAX) applies. See bridge_deposit_max.
  uint64_t mint_per_tx_max = 0;
};

// Whether this network takes the bridge's identities only from pins in this file: the
// reserve gateway (master_node_list.cpp bridge_gateway_id) and each chain's wBDX contract
// (BridgeChain::wbdx_contract). On a public network "the first one registered" would let
// whoever registers first decide which gateway's owner changes count as committee
// hand-overs, and so when departing members' bonds come back. Unpinned there means
// nothing counts, which holds those bonds until the pins land; it never means first-come.
constexpr bool bridge_requires_pins(network_type n)
{
  return n == network_type::MAINNET || n == network_type::TESTNET;
}

// The bridge reserve gateway a network's bridge pays out of: its gateway id as 64 lowercase
// hex characters. Anyone may register a gateway carrying the bridge_reserve flag, so only THIS
// one's owner changes count as the gateway's side of a committee rotation, the hand-over a
// departing seat's bond waits for. Empty = not pinned. On a local network the first
// bridge-reserve gateway registered is then the one. On MAINNET and TESTNET
// (bridge_requires_pins) an unpinned gateway is never tracked, and a daemon refuses to start
// once HF23 is scheduled there without it (master_nodes::bridge_missing_pins).
constexpr std::string_view bridge_gateway_pin(network_type n)
{
  switch (n)
  {
    case network_type::MAINNET: return "";
    case network_type::TESTNET: return "";
    default:                    return "";
  }
}

// A pinned gateway id is compared as lowercase hex, so a pin in any other form would never
// match and would hold every departing bond with nothing saying why. Refuse it at build.
constexpr bool bridge_gateway_pin_well_formed(std::string_view pin)
{
  if (pin.empty()) return true;
  if (pin.size() != 64) return false;
  for (char ch : pin)
    if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
  return true;
}
static_assert(bridge_gateway_pin_well_formed(bridge_gateway_pin(network_type::MAINNET))
              && bridge_gateway_pin_well_formed(bridge_gateway_pin(network_type::TESTNET))
              && bridge_gateway_pin_well_formed(bridge_gateway_pin(network_type::DEVNET))
              && bridge_gateway_pin_well_formed(bridge_gateway_pin(network_type::FAKECHAIN)),
              "a bridge_gateway_pin must be 64 lowercase hex characters (the gateway id), without 0x");

// The bridge runs on BNB Smart Chain only: wBDX is deployed there, and the signers and
// relayer watch and send to it alone. A deposit memo naming any other chain would take the
// user's BDX into the reserve with nowhere to mint it, so the wallet and the RPCs refuse it
// up front. Add a chain here only once wBDX is deployed on it and the bridge serves it.
inline constexpr std::array SUPPORTED_BRIDGE_CHAINS = {
  //          chain id  network  name             wbdx_contract  label
  BridgeChain{56,       MAINNET, "bsc",           "",            "BSC"},
  BridgeChain{97,       TESTNET, "bsc-testnet",   "",            "BSC testnet"},

  // Local bridge devnet: the hardhat/anvil default chain id, used by
  // utils/local-devnet (bootstrap-bridge.sh / serve-live.sh) against a wBDX
  // contract on 127.0.0.1:8545. Scoped to DEVNET so it can never be selected
  // from a mainnet or testnet wallet.
  BridgeChain{31337,    DEVNET,  "devnet-hardhat", "",           "local devnet chain"},
};

// Looks up a chain id in the allow-list, ignoring which network it belongs to.
// Returns nullptr if the chain is not supported at all. Callers that need the
// network check should compare the returned entry's `nettype` with their own,
// so they can tell "unknown chain" apart from "wrong network for this chain".
// A pinned contract is compared as lowercase hex, so a pin in any other form would never
// match and would leave its chain closed to acks with nothing saying why. Refuse it at build.
constexpr bool bridge_contract_pins_well_formed()
{
  for (const auto& c : SUPPORTED_BRIDGE_CHAINS)
  {
    if (c.wbdx_contract.empty()) continue;
    if (c.wbdx_contract.size() != 40) return false;
    for (char ch : c.wbdx_contract)
      if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
  }
  return true;
}
static_assert(bridge_contract_pins_well_formed(),
              "a BridgeChain::wbdx_contract pin must be 40 lowercase hex characters, without 0x");

inline constexpr const BridgeChain* find_bridge_chain(uint64_t chain_id)
{
  for (const auto& c : SUPPORTED_BRIDGE_CHAINS)
    if (c.chain_id == chain_id)
      return &c;
  return nullptr;
}

// Whether `c` may be used on `nettype`. A devnet may also bridge to the public test chains
// (e.g. BSC testnet 97), so a local Beldex devnet can be run against a real EVM test network.
inline constexpr bool bridge_chain_usable_on(const BridgeChain& c, network_type nettype)
{
  return c.nettype == nettype || (nettype == network_type::DEVNET && c.nettype == network_type::TESTNET);
}

// The most one bridge deposit may carry to `c`: the chain's pinned mint maximum when set,
// never more than the gateway's per-tx maximum. Above it the deposit is never minted (and
// could never be released back in one withdrawal either), so the wallet refuses it.
inline constexpr uint64_t bridge_deposit_max(const BridgeChain& c)
{
  return c.mint_per_tx_max != 0 && c.mint_per_tx_max < GATEWAY_RELEASE_PER_TX_MAX
       ? c.mint_per_tx_max : GATEWAY_RELEASE_PER_TX_MAX;
}

// Comma-separated "name(id)" list of the chains usable on `nettype`, for error
// messages that tell the user what they *can* pick.
inline std::string supported_bridge_chains_str(network_type nettype)
{
  std::string out;
  for (const auto& c : SUPPORTED_BRIDGE_CHAINS)
  {
    if (!bridge_chain_usable_on(c, nettype)) continue;
    if (!out.empty()) out += ", ";
    out += std::string(c.name) + "(" + std::to_string(c.chain_id) + ")";
  }
  return out;
}

// Constants for older hard-forks that are mostly irrelevant now, but are still needed to sync the
// older parts of the blockchain:
namespace old {

  // block time future time limit used in the mining difficulty algorithm:
  inline constexpr uint64_t BLOCK_FUTURE_TIME_LIMIT_V2 = 60*10;
  // Re-registration grace period (not used since HF11 infinite staking):
  inline constexpr uint64_t STAKING_REQUIREMENT_LOCK_BLOCKS_EXCESS = 20;
  // Before HF19, staking portions and fees (in SN registrations) are encoded as a numerator value
  // with this implied denominator:
  inline constexpr uint64_t STAKING_PORTIONS = UINT64_C(0xfffffffffffffffc);
  // Before HF19 signed registrations were only valid for two weeks:
  // TODO: After HF19 we eliminate the window-checking code entirely (as long as no expired
  // registration has ever been sent to the blockchain then it should still sync fine).
  inline constexpr std::chrono::seconds STAKING_AUTHORIZATION_EXPIRATION_WINDOW = 14 * 24h;

  inline constexpr uint64_t DEFAULT_TX_SPENDABLE_AGE                     = 10;

  inline constexpr uint64_t FEE_PER_BYTE_V12                             = 17200; // Higher fee (and fallback) in v12 (only, v13 switches back)
  inline constexpr uint64_t FEE_PER_OUTPUT                               = 20000000; // 0.02 BDX per tx output (in addition to the per-byte fee), starting in v13
  inline constexpr uint64_t DYNAMIC_FEE_REFERENCE_TRANSACTION_WEIGHT_V17 = 30000; // Only v17 (v18 switches back)

  // Dynamic fee calculations used before HF10:
  inline constexpr uint64_t DYNAMIC_FEE_PER_KB_BASE_BLOCK_REWARD = UINT64_C(10000000000); // 10 * pow(10,9)
  inline constexpr uint64_t DYNAMIC_FEE_PER_KB_BASE_FEE_V5       = 400000000;

  inline constexpr uint64_t DIFFICULTY_WINDOW       = 59;
  inline constexpr uint64_t DIFFICULTY_BLOCKS_COUNT(bool before_hf16)
  {
    // NOTE: We used to have a different setup here where,
    // DIFFICULTY_WINDOW       = 60
    // DIFFICULTY_BLOCKS_COUNT = 61
    // next_difficulty_v2's  N = DIFFICULTY_WINDOW - 1
    //
    // And we resized timestamps/difficulties to (N+1) (chopping off the latest timestamp).
    //
    // Now we re-adjust DIFFICULTY_WINDOW to 59. To preserve the old behaviour we
    // add +2. After HF16 we avoid trimming the top block and just add +1.
    //
    // Ideally, we just set DIFFICULTY_BLOCKS_COUNT to DIFFICULTY_WINDOW
    // + 1 for before and after HF16 (having one unified constant) but this
    // requires some more investigation to get it working with pre HF16 blocks and
    // alt chain code without bugs.
    uint64_t result = (before_hf16) ? DIFFICULTY_WINDOW + 2 : DIFFICULTY_WINDOW + 1;
    return result;
  }
  
  inline constexpr auto TARGET_BLOCK_TIME_12     = 2min;
  inline constexpr uint64_t BLOCKS_PER_HOUR_12   = 1h / TARGET_BLOCK_TIME_12;
  inline constexpr uint64_t BLOCKS_PER_DAY_12    = 24h / TARGET_BLOCK_TIME_12;

}  // namespace old

// New constants are intended to go here
namespace config
{
  inline constexpr uint64_t DEFAULT_DUST_THRESHOLD = 2000000000; // 2 * pow(10, 9)

  // Used to estimate the blockchain height from a timestamp, with some grace time.  This can drift
  // slightly over time (because average block time is not typically *exactly*
  // DIFFICULTY_TARGET_V2).
  inline constexpr uint64_t HEIGHT_ESTIMATE_HEIGHT = 742421;
  inline constexpr uint64_t BNS_VALIDATION_HEIGHT = 2068850;
  inline constexpr time_t HEIGHT_ESTIMATE_TIMESTAMP = 1639187815;

  inline constexpr uint64_t PUBLIC_ADDRESS_BASE58_PREFIX = 0xd1;
  inline constexpr uint64_t PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX = 19;
  inline constexpr uint64_t PUBLIC_SUBADDRESS_BASE58_PREFIX = 42;
  // Gateway address (HF22) prefixes. The numeric tag drives the leading base58
  // glyphs; these were computed so every mainnet gateway address renders with a
  // provably-stable `gwB…` / `gwiB…` prefix (the first base58 block is
  // varint(tag)+pubkey-prefix, and fixed-width base58 preserves order).
  inline constexpr uint64_t PUBLIC_GATEWAY_ADDRESS_BASE58_PREFIX = 0x606e; // gwB…
  inline constexpr uint64_t PUBLIC_INTEGRATED_GATEWAY_ADDRESS_BASE58_PREFIX = 0x9276e; // gwiB…
  inline constexpr uint16_t P2P_DEFAULT_PORT = 19090;
  inline constexpr uint16_t RPC_DEFAULT_PORT = 19091;
  inline constexpr uint16_t ZMQ_RPC_DEFAULT_PORT = 19092;
  inline constexpr uint16_t QNET_DEFAULT_PORT = 19095;
  inline constexpr std::array<unsigned char, 16> const NETWORK_ID = { {
        0x12 ,0x30, 0xF1, 0x71 , 0x61, 0x04 , 0x41, 0x61, 0x17, 0x31, 0x00, 0x82, 0x17, 0xA1, 0xB5, 0x90
    } }; // Bender's nightmare
  inline constexpr std::string_view GENESIS_TX = "013c01ff0005978c390224a302c019c844f7141f35bf7f0fc5b02ada055e4ba897557b17ac6ccf88f0a2c09fab030276d443549feee11fe325048eeea083fcb7535312572d255ede1ecb58f84253b480e89226023b7d7c5e6eff4da699393abf12b6e3d04eae7909ae21932520fb3166b8575bb180cab5ee0102e93beb645ce7d5574d6a5ed5d9b8aadec7368342d08a7ca7b342a428353a10df80e497d01202b6e6844c1e9a478d0e4f7f34e455b26077a51f0005357aa19a49ca16eb373f622101f7c2a3a2ed7011b61998b1cd4f45b4d3c1daaa82908a10ca191342297eef1cf8"sv;
  inline constexpr uint32_t GENESIS_NONCE = 11011;

  inline constexpr uint64_t GOVERNANCE_REWARD_INTERVAL_IN_BLOCKS = 7 * old::BLOCKS_PER_DAY_12;//Governance added from V17
  inline constexpr std::array GOVERNANCE_WALLET_ADDRESS =
  {
    "bxcguQiBhYaDW5wAdPLSwRHA6saX1nCEYUF89SPKZfBY1BENdLQWjti59aEtAEgrVZjnCJEVFoCDrG1DCoz2HeeN2pxhxL9xa"sv, // hardfork v7-v16
    "bxdwQ4ruRpW9QTfBpStRAMNKgdt7Rr39UcThNZ7mwsfxH7StmykPe9ah1KgJL2LwEAgqRXHLvZYBm1aaUVR8mLtB1u3WauV6P"sv, // hardfork v17
  };

  inline constexpr auto UPTIME_PROOF_TOLERANCE = 5min; // How much an uptime proof timestamp can deviate from our timestamp before we refuse it
  inline constexpr auto UPTIME_PROOF_STARTUP_DELAY = 30s; // How long to wait after startup before broadcasting a proof
  inline constexpr auto UPTIME_PROOF_CHECK_INTERVAL = 30s; // How frequently to check whether we need to broadcast a proof
  inline constexpr auto UPTIME_PROOF_FREQUENCY = 1h; // How often to send proofs out to the network since the last proof we successfully sent.  (Approximately; this can be up to CHECK_INTERFACE/2 off in either direction).  The minimum accepted time between proofs is half of this.
  inline constexpr auto UPTIME_PROOF_VALIDITY = 2h + 5min; // The maximum time that we consider an uptime proof to be valid (i.e. after this time since the last proof we consider the MN to be down)
  inline constexpr auto REACHABLE_MAX_FAILURE_VALIDITY = 5min; // If we don't hear any SS ping/belnet bchat test failures for more than this long then we start considering the MN as passing for the purpose of obligation testing until we get another test result.  This should be somewhat larger than SS/belnet's max re-test backoff (2min).
  namespace testnet
  {
    inline constexpr uint64_t HEIGHT_ESTIMATE_HEIGHT = 169960;
    inline constexpr uint64_t BNS_VALIDATION_HEIGHT = 1028065;
    inline constexpr time_t HEIGHT_ESTIMATE_TIMESTAMP = 1668622463;
    inline constexpr uint64_t PUBLIC_ADDRESS_BASE58_PREFIX = 53;
    inline constexpr uint64_t PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX = 54;
    inline constexpr uint64_t PUBLIC_SUBADDRESS_BASE58_PREFIX = 63;
    // Gateway address (HF22) prefixes — render `gwT…` / `gwiT…` (network-distinct
    // from mainnet to prevent cross-network address confusion).
    inline constexpr uint64_t PUBLIC_GATEWAY_ADDRESS_BASE58_PREFIX = 0xf63ee; // gwT…
    inline constexpr uint64_t PUBLIC_INTEGRATED_GATEWAY_ADDRESS_BASE58_PREFIX = 0x11276e; // gwiT…
    inline constexpr uint16_t P2P_DEFAULT_PORT = 29090;
    inline constexpr uint16_t RPC_DEFAULT_PORT = 29091;
    inline constexpr uint16_t ZMQ_RPC_DEFAULT_PORT = 29092;
    inline constexpr uint16_t QNET_DEFAULT_PORT = 29095;
    inline constexpr std::array<unsigned char, 16> const NETWORK_ID = { {
        0x12 ,0x30, 0xF1, 0x71 , 0x61, 0x04 , 0x41, 0x61, 0x17, 0x31, 0x00, 0x82, 0x17, 0xA1, 0xB6, 0x91
      } }; // Bender's daydream
    inline constexpr std::string_view GENESIS_TX = "023c01ff0001d7c1c4e81402a4b3be74714906edf0d798d22083d36983e80086d62436302684ca5bea0f312b420195937f9cb7005504052c96bf73d65d55f611c141876e5e519cef59fcb041d90872000000000000000000000000000000000000000000000000000000000000000000"sv;
    inline constexpr uint32_t GENESIS_NONCE = 11012;

    inline constexpr uint64_t GOVERNANCE_REWARD_INTERVAL_IN_BLOCKS = 500;
    inline constexpr std::array GOVERNANCE_WALLET_ADDRESS =
    {
      "A1cuNRow8sMLmKCwTWvBM2EsNUNLdkrVLLqjdagqA7XQbRcrVKNo1Cbedk1iK2b1rPFj36Jv6RKhV7J72Rs7SSL7HKFMwva"sv,
      "9zjbG8Pcv3YGXxpRaDtmApCaNRHkTwizaDBS7SXtf9AndKfxVZhPki23sFTsnJcBhuKzBgTipNtMyFzzG13ax5MFUmmLmcW"sv, // hardfork >=V17
    };

    inline constexpr auto UPTIME_PROOF_FREQUENCY = 10min;
    inline constexpr auto UPTIME_PROOF_VALIDITY = 21min;
  }

  namespace devnet
  {
    inline constexpr uint64_t HEIGHT_ESTIMATE_HEIGHT = 0;
    inline constexpr uint64_t BNS_VALIDATION_HEIGHT = 0;
    inline constexpr time_t HEIGHT_ESTIMATE_TIMESTAMP = 1668622463;
    inline constexpr uint64_t PUBLIC_ADDRESS_BASE58_PREFIX = 24; // ~ dV1 .. dV3
    inline constexpr uint64_t PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX = 25; // ~ dVA .. dVC
    inline constexpr uint64_t PUBLIC_SUBADDRESS_BASE58_PREFIX = 36; // ~dVa .. dVc
    // Gateway address (HF22) prefixes — render `gwD…` / `gwiD…` (network-distinct
    // from mainnet to prevent cross-network address confusion).
    inline constexpr uint64_t PUBLIC_GATEWAY_ADDRESS_BASE58_PREFIX = 0x60ee; // gwD…
    inline constexpr uint64_t PUBLIC_INTEGRATED_GATEWAY_ADDRESS_BASE58_PREFIX = 0xa276e; // gwiD…
    inline constexpr uint16_t P2P_DEFAULT_PORT = 39090;
    inline constexpr uint16_t RPC_DEFAULT_PORT = 39091;
    inline constexpr uint16_t ZMQ_RPC_DEFAULT_PORT = 39092;
    inline constexpr uint16_t QNET_DEFAULT_PORT = 39095;
    inline constexpr std::array<unsigned char, 16>  const NETWORK_ID = { {
        0x12 ,0x30, 0xF1, 0x71 , 0x61, 0x04 , 0x41, 0x61, 0x17, 0x31, 0x00, 0x82, 0x17, 0xA1, 0xB7, 0x92
      } };
    inline constexpr std::string_view GENESIS_TX = "023c01ff0001d7c1c4e81402a25ba172ed7bca3b35e0be2f097b743973cf3c26777342032bed1036b19ab7a4420145706ec71eec5d57962c225b0615c172f8429984ec4954ba8b05bdad3f454f0472000000000000000000000000000000000000000000000000000000000000000000"sv;
    inline constexpr uint32_t GENESIS_NONCE = 11013;

    inline constexpr uint64_t GOVERNANCE_REWARD_INTERVAL_IN_BLOCKS = 7 * old::BLOCKS_PER_DAY_12;//governance added from V17
    inline constexpr std::array GOVERNANCE_WALLET_ADDRESS =
    {
      "59XZKiAFwAKVyWN1CuuyFqMTTFLu9PEjpb3WhXfVuStgdoCZM1MtyJ2C41qijqfbdnY844F3boaW29geb8pT3mfrV9QQSRB"sv, // hardfork v7-9
      "59XZKiAFwAKVyWN1CuuyFqMTTFLu9PEjpb3WhXfVuStgdoCZM1MtyJ2C41qijqfbdnY844F3boaW29geb8pT3mfrV9QQSRB"sv, // hardfork v10
    };
        inline constexpr auto UPTIME_PROOF_STARTUP_DELAY = 5s;
  }
    namespace fakechain {
    // Fakechain uptime proofs are 60x faster than mainnet, because this really only runs on a
    // hand-crafted, typically local temporary network.
    inline constexpr auto UPTIME_PROOF_STARTUP_DELAY = 5s;
    inline constexpr auto UPTIME_PROOF_CHECK_INTERVAL = 5s;
    inline constexpr auto UPTIME_PROOF_FREQUENCY = 1min;
    inline constexpr auto UPTIME_PROOF_VALIDITY = 2min + 5s;
  }
} // namespace config

  struct network_config
  {
    network_type NETWORK_TYPE;
    uint64_t HEIGHT_ESTIMATE_HEIGHT;
    uint64_t BNS_VALIDATION_HEIGHT;
    time_t HEIGHT_ESTIMATE_TIMESTAMP;
    uint64_t PUBLIC_ADDRESS_BASE58_PREFIX;
    uint64_t PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX;
    uint64_t PUBLIC_SUBADDRESS_BASE58_PREFIX;
    uint64_t PUBLIC_GATEWAY_ADDRESS_BASE58_PREFIX;
    uint64_t PUBLIC_INTEGRATED_GATEWAY_ADDRESS_BASE58_PREFIX;
    uint16_t P2P_DEFAULT_PORT;
    uint16_t RPC_DEFAULT_PORT;
    uint16_t ZMQ_RPC_DEFAULT_PORT;
    uint16_t QNET_DEFAULT_PORT;
    const std::array<unsigned char, 16> NETWORK_ID;
    std::string_view GENESIS_TX;
    uint32_t GENESIS_NONCE;
    uint64_t GOVERNANCE_REWARD_INTERVAL_IN_BLOCKS;
    std::array<std::string_view, 2> GOVERNANCE_WALLET_ADDRESS;

    std::chrono::seconds UPTIME_PROOF_TOLERANCE;
    std::chrono::seconds UPTIME_PROOF_STARTUP_DELAY;
    std::chrono::seconds UPTIME_PROOF_CHECK_INTERVAL;
    std::chrono::seconds UPTIME_PROOF_FREQUENCY;
    std::chrono::seconds UPTIME_PROOF_VALIDITY;

    inline constexpr std::string_view governance_wallet_address(hf hard_fork_version) const {
      return GOVERNANCE_WALLET_ADDRESS[hard_fork_version >= hf::hf17_POS ? 1 : 0];
    }
  };

  inline constexpr network_config mainnet_config{
    MAINNET,
    config::HEIGHT_ESTIMATE_HEIGHT,
    config::BNS_VALIDATION_HEIGHT,
    config::HEIGHT_ESTIMATE_TIMESTAMP,
    config::PUBLIC_ADDRESS_BASE58_PREFIX,
    config::PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX,
    config::PUBLIC_SUBADDRESS_BASE58_PREFIX,
    config::PUBLIC_GATEWAY_ADDRESS_BASE58_PREFIX,
    config::PUBLIC_INTEGRATED_GATEWAY_ADDRESS_BASE58_PREFIX,
    config::P2P_DEFAULT_PORT,
    config::RPC_DEFAULT_PORT,
    config::ZMQ_RPC_DEFAULT_PORT,
    config::QNET_DEFAULT_PORT,
    config::NETWORK_ID,
    config::GENESIS_TX,
    config::GENESIS_NONCE,
    config::GOVERNANCE_REWARD_INTERVAL_IN_BLOCKS,
    config::GOVERNANCE_WALLET_ADDRESS,
    config::UPTIME_PROOF_TOLERANCE,
    config::UPTIME_PROOF_STARTUP_DELAY,
    config::UPTIME_PROOF_CHECK_INTERVAL,
    config::UPTIME_PROOF_FREQUENCY,
    config::UPTIME_PROOF_VALIDITY,
  };
  inline constexpr network_config testnet_config{
    TESTNET,
    config::testnet::HEIGHT_ESTIMATE_HEIGHT,
    config::testnet::BNS_VALIDATION_HEIGHT,
    config::testnet::HEIGHT_ESTIMATE_TIMESTAMP,
    config::testnet::PUBLIC_ADDRESS_BASE58_PREFIX,
    config::testnet::PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX,
    config::testnet::PUBLIC_SUBADDRESS_BASE58_PREFIX,
    config::testnet::PUBLIC_GATEWAY_ADDRESS_BASE58_PREFIX,
    config::testnet::PUBLIC_INTEGRATED_GATEWAY_ADDRESS_BASE58_PREFIX,
    config::testnet::P2P_DEFAULT_PORT,
    config::testnet::RPC_DEFAULT_PORT,
    config::testnet::ZMQ_RPC_DEFAULT_PORT,
    config::testnet::QNET_DEFAULT_PORT,
    config::testnet::NETWORK_ID,
    config::testnet::GENESIS_TX,
    config::testnet::GENESIS_NONCE,
    config::testnet::GOVERNANCE_REWARD_INTERVAL_IN_BLOCKS,
    config::testnet::GOVERNANCE_WALLET_ADDRESS,
    config::UPTIME_PROOF_TOLERANCE,
    config::UPTIME_PROOF_STARTUP_DELAY,
    config::UPTIME_PROOF_CHECK_INTERVAL,
    config::testnet::UPTIME_PROOF_FREQUENCY,
    config::testnet::UPTIME_PROOF_VALIDITY,
  };
  inline constexpr network_config devnet_config{
    DEVNET,
    config::devnet::HEIGHT_ESTIMATE_HEIGHT,
    config::devnet::BNS_VALIDATION_HEIGHT,
    config::devnet::HEIGHT_ESTIMATE_TIMESTAMP,
    config::devnet::PUBLIC_ADDRESS_BASE58_PREFIX,
    config::devnet::PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX,
    config::devnet::PUBLIC_SUBADDRESS_BASE58_PREFIX,
    config::devnet::PUBLIC_GATEWAY_ADDRESS_BASE58_PREFIX,
    config::devnet::PUBLIC_INTEGRATED_GATEWAY_ADDRESS_BASE58_PREFIX,
    config::devnet::P2P_DEFAULT_PORT,
    config::devnet::RPC_DEFAULT_PORT,
    config::devnet::ZMQ_RPC_DEFAULT_PORT,
    config::devnet::QNET_DEFAULT_PORT,
    config::devnet::NETWORK_ID,
    config::devnet::GENESIS_TX,
    config::devnet::GENESIS_NONCE,
    config::devnet::GOVERNANCE_REWARD_INTERVAL_IN_BLOCKS,
    config::devnet::GOVERNANCE_WALLET_ADDRESS,
    config::UPTIME_PROOF_TOLERANCE,
    config::UPTIME_PROOF_STARTUP_DELAY,
    config::UPTIME_PROOF_CHECK_INTERVAL,
    config::testnet::UPTIME_PROOF_FREQUENCY,
    config::testnet::UPTIME_PROOF_VALIDITY,
  };
  inline constexpr network_config fakenet_config{
    FAKECHAIN,
    config::HEIGHT_ESTIMATE_HEIGHT,
    config::BNS_VALIDATION_HEIGHT,
    config::HEIGHT_ESTIMATE_TIMESTAMP,
    config::PUBLIC_ADDRESS_BASE58_PREFIX,
    config::PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX,
    config::PUBLIC_SUBADDRESS_BASE58_PREFIX,
    config::PUBLIC_GATEWAY_ADDRESS_BASE58_PREFIX,
    config::PUBLIC_INTEGRATED_GATEWAY_ADDRESS_BASE58_PREFIX,
    config::P2P_DEFAULT_PORT,
    config::RPC_DEFAULT_PORT,
    config::ZMQ_RPC_DEFAULT_PORT,
    config::QNET_DEFAULT_PORT,
    config::NETWORK_ID,
    config::GENESIS_TX,
    config::GENESIS_NONCE,
    100, //config::GOVERNANCE_REWARD_INTERVAL_IN_BLOCKS,
    config::GOVERNANCE_WALLET_ADDRESS,
    config::UPTIME_PROOF_TOLERANCE,
    config::fakechain::UPTIME_PROOF_STARTUP_DELAY,
    config::fakechain::UPTIME_PROOF_CHECK_INTERVAL,
    config::fakechain::UPTIME_PROOF_FREQUENCY,
    config::fakechain::UPTIME_PROOF_VALIDITY,
  };

inline constexpr const network_config& get_config(network_type nettype)
{
  switch (nettype)
  {
    case MAINNET: return mainnet_config;
    case TESTNET: return testnet_config;
    case DEVNET: return devnet_config;
    case FAKECHAIN: return fakenet_config;
    default: throw std::runtime_error{"Invalid network type"};
  }
}

}