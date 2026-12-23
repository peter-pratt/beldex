// Copyright (c) 2026, The Beldex Project
//
// Core tests for HF23 bridge slashing (SLASH_IMPLEMENTATION_GUIDE section 11): a bonded
// committee formed on chain, and slash reports mined through block processing.

#pragma once

#include "chaingen.h"

struct beldex_bridge_seats_form_a_committee                : public test_chain_unit_base { bool generate(std::vector<test_event_entry>& events); };
struct beldex_bridge_slash_attested                        : public test_chain_unit_base { bool generate(std::vector<test_event_entry>& events); };
struct beldex_bridge_slash_too_few_accusers                : public test_chain_unit_base { bool generate(std::vector<test_event_entry>& events); };
struct beldex_bridge_slash_conflicting_frames              : public test_chain_unit_base { bool generate(std::vector<test_event_entry>& events); };
struct beldex_bridge_slashed_node_expires_bond_stays_locked : public test_chain_unit_base { bool generate(std::vector<test_event_entry>& events); };
