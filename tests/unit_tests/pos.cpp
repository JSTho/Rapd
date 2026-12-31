// Copyright (c) 2026, The Rapd Project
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

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <set>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>
#include <boost/multiprecision/cpp_int.hpp>
#include "gtest/gtest.h"
#include "pos_test_rules.h"
#include "cryptonote_config.h"
#include "cryptonote_basic/connection_context.h"
#include "cryptonote_protocol/cryptonote_protocol_defs.h"
#include "storages/portable_storage_template_helper.h"
#include "pos/pos_state.h"
#include "pos/pos_tax.h"
#include "pos/fork_choice.h"
#include "pos_vectors.h"

namespace
{
  const uint64_t GENESIS_TIME = 1700000000;
  const uint64_t GENESIS_SUPPLY = UINT64_C(100000000000000000);

  crypto::hash tag_hash(const std::string &tag, uint64_t n = 0, uint64_t m = 0)
  {
    return pos::sha256(tag + ":" + std::to_string(n) + ":" + std::to_string(m));
  }

  template<typename T> T from_bytes(const char *bytes)
  {
    T t;
    memcpy(t.data, bytes, sizeof(t.data));
    return t;
  }

  typedef std::function<bool(uint64_t)> index_filter;
  const index_filter everyone = [](uint64_t) { return true; };

  struct sim_block
  {
    pos::block_info info;
    std::shared_ptr<pos::block_body> body;
    std::shared_ptr<const pos::state> post;
    pos::block_payouts payouts;
  };

  // The rules with the network tax on the coins at stake switched off, for the tests that count what the rewards and
  // the penalties alone do to a balance, to the fraction of an atomic unit. The tax has its own tests, with it on.
  pos::config untaxed(pos::config c)
  {
    c.tax_rate_per_trillion = 0;
    return c;
  }

  // A chain of test validators: makes the blocks and votes that honest validators would make,
  // and checks every block the way a node that receives it does.
  struct simulation
  {
    pos::config c;
    bool sign;
    std::vector<pos::bls_secret_key> sks;
    std::vector<pos::bls_public_key> pks;
    std::unordered_map<pos::bls_public_key, size_t> key_index;

    pos::state head;                          // the state after the newest block
    uint64_t slot;                            // the slot that was simulated last
    std::vector<pos::attestation> pool;       // votes that no block carries yet
    std::vector<sim_block> blocks;
    std::map<uint64_t, uint64_t> withdrawn;   // by validator: what its withdrawals paid
    uint64_t stake_tax_paid;                  // what the blocks paid out of the tax on the coins at stake
    uint64_t empty_slots;
    std::string err;

    explicit simulation(size_t keys, bool sign = true, const pos::config &config = pos::test_config()): c(config), sign(sign), slot(0), stake_tax_paid(0), empty_slots(0)
    {
      sks.resize(keys);
      pks.resize(keys);
      for (size_t i = 0; i < keys; ++i)
      {
        const crypto::hash seed = tag_hash("rapd unit test validator", i);
        if (!pos::bls::derive_secret_key((const unsigned char*)seed.data, sizeof(seed.data), sks[i]) || !pos::bls::secret_key_to_public_key(sks[i], pks[i]))
          throw std::runtime_error("key derivation failed");
        key_index[pks[i]] = i;
      }
    }

    pos::withdrawal_address address(size_t key) const
    {
      pos::withdrawal_address a;
      memcpy(&a.spend, tag_hash("spend", key).data, sizeof(a.spend));
      memcpy(&a.view, tag_hash("view", key).data, sizeof(a.view));
      return a;
    }

    pos::deposit make_deposit(size_t key, uint64_t amount) const
    {
      pos::deposit d;
      d.pubkey = pks[key];
      d.withdrawal = address(key);
      d.amount = amount;
      if (!pos::bls::sign(sks[key], pos::deposit_signing_root(d.pubkey, d.withdrawal, c), d.signature))
        throw std::runtime_error("signing failed");
      return d;
    }

    void start(size_t validators, uint64_t amount, const index_filter &online = everyone)
    {
      std::vector<pos::deposit> deposits;
      for (size_t i = 0; i < validators; ++i)
        deposits.push_back(make_deposit(i, amount));
      start(deposits, online);
    }

    void start(const std::vector<pos::deposit> &deposits, const index_filter &online = everyone)
    {
      head = pos::initialize_state(tag_hash("genesis"), GENESIS_TIME, GENESIS_SUPPLY, deposits, c);
      slot = 0;
      // the committee of slot 0 votes for the block that proof of stake starts from
      pos::attestation a;
      if (make_attestation(head, online, a))
        pool.push_back(a);
    }

    const pos::bls_secret_key &key_of(const pos::state &s, uint64_t validator_index) const
    {
      return sks[key_index.at(s.validators().at(validator_index).pubkey)];
    }

    uint64_t epoch() const { return c.epoch_at_slot(slot); }

    uint64_t total_balance(const pos::state &s) const
    {
      uint64_t sum = 0;
      for (uint64_t b: s.balances)
        sum += b;
      return sum;
    }

    uint64_t total_withdrawn() const
    {
      uint64_t sum = 0;
      for (const auto &w: withdrawn)
        sum += w.second;
      return sum;
    }

    // A block on the given parent state (the state after the parent block). `salt` makes
    // different blocks for the same slot and parent.
    bool make_block(const pos::state &parent, uint64_t block_slot, const pos::block_body &body, sim_block &b, uint64_t salt = 0)
    {
      pos::state s = parent;
      if (!pos::process_slots(s, block_slot, c, err))
        return false;
      b.body = std::make_shared<pos::block_body>(body);
      b.info.slot = block_slot;
      b.info.proposer_index = pos::get_beacon_proposer_index(s, c);
      b.info.parent_root = parent.latest_block_root;
      b.info.root = pos::sha256(std::string(parent.latest_block_root.data, 32) + ":" + std::to_string(block_slot) + ":" + std::to_string(salt));
      b.info.body = b.body.get();
      memset(b.info.signature.data, 0, sizeof(b.info.signature.data));
      if (sign && !pos::bls::sign(key_of(s, b.info.proposer_index), pos::randao_signing_root(s.current_epoch(c), c, s.genesis_root), b.body->randao_reveal))
        return false;
      // the state after the block gives the state root that the block names
      if (!pos::process_block(s, b.info, c, false, NULL, err))
        return false;
      b.info.state_root = pos::state_root_for_block(s);
      if (sign)
      {
        pos::block_proposal proposal;
        proposal.slot = b.info.slot;
        proposal.proposer_index = b.info.proposer_index;
        proposal.block_root = b.info.root;
        if (!pos::bls::sign(key_of(s, b.info.proposer_index), pos::block_signing_root(proposal, c, s.genesis_root), b.info.signature))
          return false;
      }
      // the block as a node that receives it checks it
      pos::state check = parent;
      if (!pos::state_transition(check, b.info, c, sign, &b.payouts, err))
        return false;
      if (check.root() != s.root())
      {
        err = "the checked state differs from the proposer's state";
        return false;
      }
      b.post = std::make_shared<pos::state>(check);
      return true;
    }

    // The vote of the committee of the state's slot for the chain whose newest block is the state's.
    bool make_attestation(const pos::state &at, const index_filter &votes, pos::attestation &a) const
    {
      std::vector<uint64_t> committee;
      if (!pos::get_beacon_committee(at, at.slot, c, committee) || committee.empty())
        return false;
      const uint64_t target_epoch = c.epoch_at_slot(at.slot);
      const uint64_t start_slot = c.start_slot_at_epoch(target_epoch);
      a = pos::attestation();
      a.data.slot = at.slot;
      a.data.beacon_block_root = at.latest_block_root;
      a.data.source = at.current_justified_checkpoint;
      a.data.target.epoch = target_epoch;
      if (start_slot == at.slot)
        a.data.target.root = at.latest_block_root;
      else if (!pos::get_block_root_at_slot(at, start_slot, c, a.data.target.root))
        return false;
      a.aggregation_bits.count = committee.size();
      a.aggregation_bits.bytes.assign((committee.size() + 7) / 8, 0);
      memset(a.signature.data, 0, sizeof(a.signature.data));
      const crypto::hash signing_root = pos::attestation_signing_root(a.data, c, at.genesis_root);
      std::vector<pos::bls_signature> signatures;
      bool any = false;
      for (size_t i = 0; i < committee.size(); ++i)
      {
        if (!votes(committee[i]))
          continue;
        a.aggregation_bits.set(i);
        any = true;
        if (sign)
        {
          pos::bls_signature signature;
          if (!pos::bls::sign(key_of(at, committee[i]), signing_root, signature))
            return false;
          signatures.push_back(signature);
        }
      }
      if (!any)
        return false;
      if (sign && !pos::bls::aggregate_signatures(signatures, a.signature))
        return false;
      return true;
    }

    // One slot: the proposer, if it is online, makes a block with the votes that wait and with
    // whatever `extra` holds; then the committee of the slot votes.
    bool step(const index_filter &online = everyone, const pos::block_body &extra = pos::block_body())
    {
      ++slot;
      pos::state at = head;
      if (!pos::process_slots(at, slot, c, err))
        return false;
      const uint64_t proposer = pos::get_beacon_proposer_index(at, c);
      if (proposer < at.validators().size() && online(proposer))
      {
        pos::block_body body = extra;
        std::vector<pos::attestation> left;
        const uint64_t current_epoch = c.epoch_at_slot(slot);
        for (const pos::attestation &a: pool)
        {
          if (a.data.target.epoch + 1 < current_epoch)
            continue;
          if (body.attestations.size() < c.max_attestations && a.data.slot + c.min_attestation_inclusion_delay <= slot)
            body.attestations.push_back(a);
          else
            left.push_back(a);
        }
        sim_block b;
        if (!make_block(head, slot, body, b))
          return false;
        pool.swap(left);
        head = *b.post;
        for (const pos::withdrawal &w: b.payouts.withdrawals)
          withdrawn[w.validator_index] += w.amount;
        stake_tax_paid += b.payouts.stake_tax;
        blocks.push_back(b);
        at = head;
      }
      else
        ++empty_slots;
      pos::attestation a;
      if (make_attestation(at, online, a))
        pool.push_back(a);
      return true;
    }

    bool run_to_slot(uint64_t last_slot, const index_filter &online = everyone)
    {
      while (slot < last_slot)
        if (!step(online))
          return false;
      return true;
    }

    // runs until the last slot of the given epoch
    bool run_to_end_of_epoch(uint64_t e, const index_filter &online = everyone)
    {
      return run_to_slot(c.start_slot_at_epoch(e + 1) - 1, online);
    }
  };

  // a * b / divisor, with room for the product (not every compiler has a type of its own for that)
  uint64_t share_of(uint64_t a, uint64_t b, uint64_t divisor)
  {
    return (boost::multiprecision::uint128_t(a) * b / divisor).convert_to<uint64_t>();
  }

  // what the reward rule gives a validator with this effective balance for one epoch of full duty,
  // rounded down to an atomic unit
  uint64_t base_reward(const pos::config &c, uint64_t effective_balance)
  {
    return share_of(effective_balance, c.reward_numerator * c.seconds_per_epoch(), c.reward_denominator * c.seconds_per_year);
  }

  typedef boost::multiprecision::uint128_t u128;

  // the same exactly, in units of 1 / fraction_denominator(), as the rules count it
  u128 base_units(const pos::config &c, uint64_t effective_balance)
  {
    return u128(effective_balance) * (c.reward_numerator * c.seconds_per_epoch()) * (pos::WEIGHT_DENOMINATOR * (pos::WEIGHT_DENOMINATOR - pos::PROPOSER_WEIGHT));
  }

  // a validator's balance with its fraction of an atomic unit, in units of 1 / fraction_denominator()
  u128 held(const pos::state &s, uint64_t index, const pos::config &c)
  {
    return u128(s.balances[index]) * c.fraction_denominator() + s.balance_fractions[index];
  }

  // every reward credited so far, in units of 1 / fraction_denominator()
  u128 exact_rewards(const pos::state &s, const pos::config &c)
  {
    return u128(s.rewards_paid) * c.fraction_denominator() + s.rewards_paid_fraction;
  }

  // Every coin of a simulation, in units of 1 / fraction_denominator(): what the validators hold and
  // have been paid out, and what the mother wallet is owed and has been paid of the network tax on
  // the coins at stake. As long as no penalty has been taken, it is the deposits and the rewards.
  u128 all_coins(const simulation &sim)
  {
    const pos::state &s = sim.head;
    const u128 d = sim.c.fraction_denominator();
    u128 sum = u128(sim.total_withdrawn()) * d + u128(sim.stake_tax_paid) * d + u128(s.stake_tax) * d + s.stake_tax_fraction;
    for (size_t i = 0; i < s.balances.size(); ++i)
      sum += held(s, i, sim.c);
    return sum;
  }

  typedef boost::multiprecision::uint256_t u256;

  // What the network tax leaves after `seconds` of an amount in units of 1 / fraction_denominator(),
  // worked out here with numbers that hold the whole product.
  u128 after_tax(const u128 &units, uint64_t seconds, const pos::config &c)
  {
    const pos::tax_factor f = pos::tax_factor_after(seconds, c.tax_rate_per_trillion);
    const u256 factor = (u256((uint64_t)(f >> 64)) << 64) + (uint64_t)f;
    return ((u256(units) * factor) >> 64).convert_to<u128>();
  }

  // the tax of one epoch on every balance of a state, done here: what process_stake_tax has to do
  void tax_balances(pos::state &s, const pos::config &c)
  {
    const u128 d = c.fraction_denominator();
    u128 owed = u128(s.stake_tax) * d + s.stake_tax_fraction;
    for (size_t i = 0; i < s.balances.size(); ++i)
    {
      const u128 before = held(s, i, c), left = after_tax(before, c.seconds_per_epoch(), c);
      owed += before - left;
      s.balances[i] = (left / d).convert_to<uint64_t>();
      s.balance_fractions[i] = (left % d).convert_to<uint64_t>();
    }
    s.stake_tax = (owed / d).convert_to<uint64_t>();
    s.stake_tax_fraction = (owed % d).convert_to<uint64_t>();
  }

  // what a state holds for the mother wallet, in units of 1 / fraction_denominator()
  u128 tax_owed(const pos::state &s, const pos::config &c)
  {
    return u128(s.stake_tax) * c.fraction_denominator() + s.stake_tax_fraction;
  }

  // slashings[index] of the specification
  uint64_t slashed_in(const pos::state &s, uint64_t index)
  {
    for (const pos::slashed_amount &e: s.slashings)
      if (e.index == index)
        return e.amount;
    return 0;
  }
}

//---------------------------------------------------------------------------
TEST(pos_config, presets_are_consistent)
{
  std::string err;
  ASSERT_TRUE(pos::check_config(pos::mainnet_config(), err)) << err;
  ASSERT_TRUE(pos::check_config(pos::test_config(), err)) << err;
  const pos::config c = pos::mainnet_config();
  // off until a start height is set
  ASSERT_FALSE(c.enabled());
  ASSERT_EQ(c.seconds_per_slot, 1);
  ASSERT_EQ(c.seconds_per_epoch(), 32);
  ASSERT_EQ(c.epoch_at_slot(63), 1);
  // the numbers that were asked for: one stake size for every validator, and no other amount is a deposit
  ASSERT_EQ(c.min_activation_balance, 10 * COIN);
  ASSERT_EQ(c.min_deposit_amount, 10 * COIN);
  ASSERT_EQ(c.max_deposit_amount, 10 * COIN);
  ASSERT_EQ(c.max_effective_balance, 10 * COIN);
  ASSERT_EQ(c.ejection_balance, 5 * COIN);
  // (the rules of test chains follow them, with their own slot length)
  {
    const pos::config t = pos::test_config();
    ASSERT_EQ(t.min_activation_balance, c.min_activation_balance);
    ASSERT_EQ(t.min_deposit_amount, c.min_deposit_amount);
    ASSERT_EQ(t.max_deposit_amount, c.max_deposit_amount);
    ASSERT_EQ(t.max_effective_balance, c.max_effective_balance);
    ASSERT_EQ(t.ejection_balance, c.ejection_balance);
  }
  // (and the rules with a range of amounts, which the tests of the general rules use, are the numbers
  // that the main network had before: deposits from 1 coin, a largest stake of 100)
  {
    const pos::config r = ranged_stakes(c);
    ASSERT_TRUE(pos::check_config(r, err)) << err;
    ASSERT_EQ(r.min_deposit_amount, 1 * COIN);
    ASSERT_EQ(r.max_effective_balance, 100 * COIN);
    ASSERT_EQ(r.min_activation_balance, c.min_activation_balance);
    ASSERT_NE(pos::config_hash(r), pos::config_hash(c));
  }
  ASSERT_EQ(c.min_genesis_active_validator_count, 5);
  ASSERT_EQ(c.min_per_epoch_churn_limit, 1 * c.min_activation_balance);
  ASSERT_EQ(c.max_per_epoch_activation_exit_churn_limit, 2 * c.min_activation_balance);
  // a full stake is 32 increments, as in Ethereum, and so are the other amounts as many as there
  ASSERT_EQ(c.min_activation_balance / c.effective_balance_increment, 32);
  ASSERT_EQ(c.max_effective_balance / c.effective_balance_increment, 32);
  ASSERT_EQ(c.ejection_balance / c.effective_balance_increment, 16);
  // what Ethereum means as hours and days stays so: 27 hours 18 minutes, 36 days 10 hours
  ASSERT_EQ(c.min_validator_withdrawability_delay * c.seconds_per_epoch(), 256 * 384);
  ASSERT_EQ(c.shard_committee_period * c.seconds_per_epoch(), 256 * 384);
  ASSERT_EQ(c.epochs_per_slashings_vector * c.seconds_per_epoch(), 8192 * 384);
  // the same leak per day: the quotient grows with the square of the number of epochs in a day
  ASSERT_EQ(c.inactivity_penalty_quotient, UINT64_C(16777216) * 144);
  // a day's reward of a full stake is the smallest payout, and Ethereum's share of a slot is the clock difference that is allowed
  ASSERT_EQ(c.min_partial_withdrawal, COIN / 20);
  ASSERT_EQ(c.maximum_clock_disparity_ms, 41);
  ASSERT_EQ(c.start_slot_at_epoch(3), 96);
  ASSERT_EQ(c.activation_exit_epoch(10), 15);
  // the four parts of the reward add up to the whole
  ASSERT_EQ(pos::TIMELY_SOURCE_WEIGHT + pos::TIMELY_TARGET_WEIGHT + pos::TIMELY_HEAD_WEIGHT + pos::PROPOSER_WEIGHT, pos::WEIGHT_DENOMINATOR);
}

TEST(pos_config, overrides)
{
  pos::config c = pos::test_config();
  std::string err;
  ASSERT_TRUE(pos::apply_config_overrides(c, "seconds_per_slot=2,slots_per_epoch=4,deposit_start_height=10", err)) << err;
  ASSERT_EQ(c.seconds_per_slot, 2);
  ASSERT_EQ(c.slots_per_epoch, 4);
  ASSERT_EQ(c.deposit_start_height, 10);
  ASSERT_TRUE(c.enabled());
  ASSERT_TRUE(pos::apply_config_overrides(c, "", err));
  ASSERT_FALSE(pos::apply_config_overrides(c, "no_such_parameter=1", err));
  ASSERT_FALSE(pos::apply_config_overrides(c, "seconds_per_slot", err));
  ASSERT_FALSE(pos::apply_config_overrides(c, "seconds_per_slot=", err));
  ASSERT_FALSE(pos::apply_config_overrides(c, "seconds_per_slot=abc", err));
  ASSERT_FALSE(pos::apply_config_overrides(c, "seconds_per_slot=1x", err));
  ASSERT_FALSE(pos::apply_config_overrides(c, "seconds_per_slot=99999999999999999999999", err));
  // values that the rules cannot work with
  pos::config bad = pos::test_config();
  ASSERT_FALSE(pos::apply_config_overrides(bad, "slots_per_epoch=0", err));
  bad = pos::test_config();
  bad.max_supply = UINT64_MAX;
  ASSERT_FALSE(pos::check_config(bad, err));
  bad = pos::test_config();
  bad.min_activation_balance += 1;
  ASSERT_FALSE(pos::check_config(bad, err));
  bad = pos::test_config();
  bad.shuffle_round_count = 256;
  ASSERT_FALSE(pos::check_config(bad, err));
}

// What a stored state is checked against: every value of the rules counts.
TEST(pos_config, the_hash_of_the_rules_covers_every_value)
{
  const pos::config c = pos::test_config();
  const crypto::hash h = pos::config_hash(c);
  ASSERT_EQ(pos::config_hash(pos::test_config()), h);
  ASSERT_NE(pos::config_hash(pos::mainnet_config()), h);
  pos::config other = c;
  other.network_id[15] ^= 1;
  ASSERT_NE(pos::config_hash(other), h);
  // (the configuration is the network's name and numbers of 64 bits, see pos_config.cpp)
  const size_t numbers = (sizeof(pos::config) - sizeof(c.network_id)) / sizeof(uint64_t);
  ASSERT_GE(numbers, 40u);
  std::set<crypto::hash> seen = {h};
  for (size_t i = 0; i < numbers; ++i)
  {
    other = c;
    uint64_t value;
    unsigned char *at = reinterpret_cast<unsigned char*>(&other) + sizeof(other.network_id) + i * sizeof(uint64_t);
    memcpy(&value, at, sizeof(value));
    ++value;
    memcpy(at, &value, sizeof(value));
    ASSERT_TRUE(seen.insert(pos::config_hash(other)).second) << "value " << i;
  }
}

// The rule that was asked for: a validator that does all its duties earns twice its stake in a year.
TEST(pos_config, yearly_reward_is_twice_the_stake)
{
  for (const pos::config &c: {pos::mainnet_config(), pos::test_config()})
  {
    // a year is a whole number of epochs, and their base rewards add up to twice the stake, exactly
    ASSERT_EQ(c.seconds_per_year % c.seconds_per_epoch(), 0);
    const uint64_t epochs_per_year = c.seconds_per_year / c.seconds_per_epoch();
    for (const uint64_t stake: {c.min_activation_balance, c.min_activation_balance + c.effective_balance_increment, c.max_effective_balance})
      ASSERT_EQ(base_units(c, stake) * epochs_per_year, u128(stake) * c.reward_numerator * (c.fraction_denominator() / c.reward_denominator));
    // and each of its parts is a whole number of the fraction's units
    ASSERT_EQ(c.fraction_denominator() % c.reward_denominator, 0);
    ASSERT_EQ(base_units(c, 1) % (pos::WEIGHT_DENOMINATOR * (pos::WEIGHT_DENOMINATOR - pos::PROPOSER_WEIGHT) / pos::PROPOSER_WEIGHT), 0);
  }
  // Rounded down to atomic units every epoch, the reward of a full stake (20.28 units an epoch)
  // would be less than 1.98 times the stake in a year.
  const pos::config c = pos::mainnet_config();
  ASSERT_EQ(base_reward(c, c.min_activation_balance), 20);
  ASSERT_LT(20.0 * (double)(c.seconds_per_year / c.seconds_per_epoch()), 1.98 * (double)c.min_activation_balance);
}

//---------------------------------------------------------------------------
TEST(pos_bls, known_answers)
{
  std::vector<pos::bls_signature> signatures;
  std::vector<pos::bls_public_key> keys;
  crypto::hash message = crypto::null_hash;
  for (const pos_bls_vector &v: pos_bls_vectors)
  {
    pos::bls_secret_key sk;
    ASSERT_TRUE(pos::bls::derive_secret_key((const unsigned char*)v.ikm, 32, sk));
    ASSERT_EQ(0, memcmp(sk.data, v.secret_key, 32));
    ASSERT_TRUE(pos::bls::secret_key_valid(sk));
    pos::bls_public_key pk;
    ASSERT_TRUE(pos::bls::secret_key_to_public_key(sk, pk));
    ASSERT_EQ(0, memcmp(pk.data, v.public_key, 48));
    ASSERT_TRUE(pos::bls::public_key_valid(pk));
    memcpy(message.data, v.message, 32);
    pos::bls_signature signature;
    ASSERT_TRUE(pos::bls::sign(sk, message, signature));
    ASSERT_EQ(0, memcmp(signature.data, v.signature, 96));
    ASSERT_TRUE(pos::bls::verify(pk, message, signature));
    signatures.push_back(signature);
    keys.push_back(pk);
  }
  pos::bls_signature aggregate;
  ASSERT_TRUE(pos::bls::aggregate_signatures(signatures, aggregate));
  ASSERT_EQ(0, memcmp(aggregate.data, pos_bls_aggregate, 96));
  std::vector<const pos::bls_public_key*> pointers;
  for (const pos::bls_public_key &k: keys)
    pointers.push_back(&k);
  ASSERT_TRUE(pos::bls::fast_aggregate_verify(pointers, message, aggregate));
  // one signer missing, one signer twice, another message
  pointers.pop_back();
  ASSERT_FALSE(pos::bls::fast_aggregate_verify(pointers, message, aggregate));
  pointers.push_back(&keys[0]);
  ASSERT_FALSE(pos::bls::fast_aggregate_verify(pointers, message, aggregate));
  pointers.back() = &keys[2];
  ASSERT_TRUE(pos::bls::fast_aggregate_verify(pointers, message, aggregate));
  ASSERT_FALSE(pos::bls::fast_aggregate_verify(pointers, tag_hash("another message"), aggregate));
  ASSERT_FALSE(pos::bls::fast_aggregate_verify(std::vector<const pos::bls_public_key*>(), message, aggregate));
}

TEST(pos_bls, rejects_what_is_not_valid)
{
  pos::bls_secret_key sk, sk2;
  pos::bls_public_key pk, pk2;
  const crypto::hash seed = tag_hash("a key"), seed2 = tag_hash("another key");
  ASSERT_TRUE(pos::bls::derive_secret_key((const unsigned char*)seed.data, 32, sk));
  ASSERT_TRUE(pos::bls::derive_secret_key((const unsigned char*)seed2.data, 32, sk2));
  ASSERT_FALSE(pos::bls::derive_secret_key((const unsigned char*)seed.data, 31, sk2));
  ASSERT_TRUE(pos::bls::derive_secret_key((const unsigned char*)seed2.data, 32, sk2));
  ASSERT_TRUE(pos::bls::secret_key_to_public_key(sk, pk));
  ASSERT_TRUE(pos::bls::secret_key_to_public_key(sk2, pk2));
  ASSERT_NE(pk, pk2);
  const crypto::hash message = tag_hash("message");
  pos::bls_signature signature, signature2;
  ASSERT_TRUE(pos::bls::sign(sk, message, signature));
  ASSERT_TRUE(pos::bls::sign(sk2, message, signature2));
  ASSERT_TRUE(pos::bls::verify(pk, message, signature));
  ASSERT_FALSE(pos::bls::verify(pk2, message, signature));
  ASSERT_FALSE(pos::bls::verify(pk, tag_hash("message", 1), signature));
  // every single bit matters
  for (size_t i = 0; i < sizeof(signature.data); i += 7)
  {
    pos::bls_signature changed = signature;
    changed.data[i] ^= 4;
    ASSERT_FALSE(pos::bls::verify(pk, message, changed));
  }
  for (size_t i = 0; i < sizeof(pk.data); i += 5)
  {
    pos::bls_public_key changed = pk;
    changed.data[i] ^= 4;
    ASSERT_FALSE(pos::bls::verify(changed, message, signature));
  }

  // the secret key zero and numbers from the order of the curve up
  pos::bls_secret_key zero;
  memset(zero.data, 0, sizeof(zero.data));
  ASSERT_FALSE(pos::bls::secret_key_valid(zero));
  ASSERT_FALSE(pos::bls::secret_key_to_public_key(zero, pk2));
  ASSERT_FALSE(pos::bls::sign(zero, message, signature2));
  pos::bls_secret_key high;
  memset(high.data, 0xff, sizeof(high.data));
  ASSERT_FALSE(pos::bls::secret_key_valid(high));
  // r, the order of the curve
  static const unsigned char order[32] = {0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01};
  pos::bls_secret_key r;
  memcpy(r.data, order, 32);
  ASSERT_FALSE(pos::bls::secret_key_valid(r));
  r.data[31] = 0;
  ASSERT_TRUE(pos::bls::secret_key_valid(r));

  // the point at infinity is no public key, and no signature of anything
  pos::bls_public_key infinity_key;
  memset(infinity_key.data, 0, sizeof(infinity_key.data));
  infinity_key.data[0] = 0xc0;
  ASSERT_FALSE(pos::bls::public_key_valid(infinity_key));
  pos::bls_signature infinity_signature;
  memset(infinity_signature.data, 0, sizeof(infinity_signature.data));
  infinity_signature.data[0] = 0xc0;
  ASSERT_FALSE(pos::bls::verify(infinity_key, message, infinity_signature));
  ASSERT_FALSE(pos::bls::verify(pk, message, infinity_signature));
  ASSERT_FALSE(pos::bls::fast_aggregate_verify({&infinity_key}, message, infinity_signature));
  // bytes that are no point at all
  pos::bls_public_key garbage_key;
  memset(garbage_key.data, 0x11, sizeof(garbage_key.data));
  ASSERT_FALSE(pos::bls::public_key_valid(garbage_key));
  ASSERT_FALSE(pos::bls::verify(garbage_key, message, signature));
  pos::bls_signature garbage_signature;
  memset(garbage_signature.data, 0x11, sizeof(garbage_signature.data));
  ASSERT_FALSE(pos::bls::verify(pk, message, garbage_signature));
  ASSERT_FALSE(pos::bls::aggregate_signatures({signature, garbage_signature}, signature2));
  ASSERT_FALSE(pos::bls::aggregate_signatures(std::vector<pos::bls_signature>(), signature2));

  // two signers, two orders, one sum
  pos::bls_signature a, b, sum1, sum2;
  ASSERT_TRUE(pos::bls::sign(sk, message, a));
  ASSERT_TRUE(pos::bls::sign(sk2, message, b));
  ASSERT_TRUE(pos::bls::secret_key_to_public_key(sk2, pk2));
  ASSERT_TRUE(pos::bls::aggregate_signatures({a, b}, sum1));
  ASSERT_TRUE(pos::bls::aggregate_signatures({b, a}, sum2));
  ASSERT_EQ(sum1, sum2);
  ASSERT_TRUE(pos::bls::fast_aggregate_verify({&pk, &pk2}, message, sum1));
  ASSERT_TRUE(pos::bls::fast_aggregate_verify({&pk2, &pk}, message, sum1));
  ASSERT_FALSE(pos::bls::fast_aggregate_verify({&pk}, message, sum1));

  // new keys differ
  pos::bls_secret_key g1, g2;
  pos::bls::generate_secret_key(g1);
  pos::bls::generate_secret_key(g2);
  ASSERT_TRUE(pos::bls::secret_key_valid(g1));
  ASSERT_NE(0, memcmp(g1.data, g2.data, 32));
}

//---------------------------------------------------------------------------
TEST(pos_bls, keys_that_look_alike_do_not_meet_in_a_table)
{
  // Keys are the choice of those who deposit. Whatever they have in common, a table that finds
  // validators by their keys has to spread them.
  std::unordered_map<pos::bls_public_key, uint64_t> table;
  pos::bls_public_key common;
  memset(common.data, 0x5a, sizeof(common.data));
  for (size_t word = 0; word < sizeof(common.data) / sizeof(uint64_t); ++word)
  {
    for (uint64_t i = 1; i <= 1000; ++i)
    {
      pos::bls_public_key k = common;
      memcpy(k.data + sizeof(uint64_t) * word, &i, sizeof(i));
      table[k] = i;
    }
  }
  ASSERT_EQ(table.size(), 6000u);
  size_t most = 0;
  for (size_t place = 0; place < table.bucket_count(); ++place)
    most = std::max(most, table.bucket_size(place));
  ASSERT_LT(most, 25u);
}

TEST(pos_shuffle, known_answers)
{
  const pos::config c = pos::test_config();
  for (const pos_shuffle_vector &v: pos_shuffle_vectors)
  {
    crypto::hash seed;
    memcpy(seed.data, v.seed, 32);
    const std::vector<uint64_t> permutation = pos::compute_shuffled_permutation(v.count, seed, c);
    ASSERT_EQ(permutation.size(), v.count);
    std::string bytes;
    for (uint64_t x: permutation)
      for (int i = 0; i < 8; ++i)
        bytes.push_back((char)(x >> (8 * i)));
    ASSERT_EQ(0, memcmp(pos::sha256(bytes).data, v.permutation_sha256, 32)) << "count " << v.count;
    for (size_t i = 0; i < v.first.size(); ++i)
      ASSERT_EQ(permutation[i], v.first[i]);
    // one index at a time gives the same
    for (uint64_t i = 0; i < v.count; i += (v.count > 300 ? 97 : 1))
      ASSERT_EQ(pos::compute_shuffled_index(i, v.count, seed, c), permutation[i]);
  }
  ASSERT_TRUE(pos::compute_shuffled_permutation(0, crypto::null_hash, c).empty());
  ASSERT_THROW(pos::compute_shuffled_index(3, 3, crypto::null_hash, c), std::runtime_error);
}

TEST(pos_shuffle, proposers_known_answers)
{
  // (the answers are the specification's, worked out with its largest stake of 2048 increments)
  pos::config c = pos::test_config();
  c.max_effective_balance = 2048 * c.effective_balance_increment;
  for (const pos_proposer_vector &v: pos_proposer_vectors)
  {
    pos::state s;
    crypto::hash mix;
    memcpy(mix.data, v.mix, 32);
    s.randao_mixes.assign(c.epochs_per_historical_vector, mix);
    for (size_t i = 0; i < v.effective_increments.size(); ++i)
    {
      pos::validator val;
      val.effective_balance = v.effective_increments[i] * c.effective_balance_increment;
      val.staked = val.effective_balance;
      val.activation_epoch = v.activation_epochs[i];
      val.exit_epoch = v.exit_epochs[i];
      s.validators_mut().push_back(val);
    }
    ASSERT_EQ(pos::get_beacon_proposer_indices(s, v.epoch, c), v.proposers) << "epoch " << v.epoch;
  }
}

TEST(pos_arithmetic, squareroot_and_mul_div)
{
  ASSERT_EQ(pos::integer_squareroot(0), 0);
  ASSERT_EQ(pos::integer_squareroot(1), 1);
  ASSERT_EQ(pos::integer_squareroot(3), 1);
  ASSERT_EQ(pos::integer_squareroot(4), 2);
  ASSERT_EQ(pos::integer_squareroot(8), 2);
  ASSERT_EQ(pos::integer_squareroot(32), 5);
  ASSERT_EQ(pos::integer_squareroot(UINT64_C(1) << 62), UINT64_C(1) << 31);
  ASSERT_EQ(pos::integer_squareroot(UINT64_MAX), UINT64_C(4294967295));
  ASSERT_EQ(pos::integer_squareroot(UINT64_MAX - 1), UINT64_C(4294967295));
  ASSERT_EQ(pos::mul_div(UINT64_MAX, UINT64_MAX, UINT64_MAX), UINT64_MAX);
  ASSERT_EQ(pos::mul_div(UINT64_C(1) << 63, 6, 4), UINT64_C(3) << 62);
  ASSERT_EQ(pos::mul_div(7, 3, 2), 10);
  ASSERT_THROW(pos::mul_div(1, 1, 0), std::runtime_error);
  ASSERT_THROW(pos::mul_div(UINT64_MAX, 2, 1), std::runtime_error);
}

TEST(pos_types, bitlist)
{
  pos::bitlist b;
  ASSERT_TRUE(b.well_formed());
  b.count = 10;
  b.bytes.assign(2, 0);
  ASSERT_TRUE(b.well_formed());
  b.set(0);
  b.set(9);
  b.set(10);          // outside: ignored
  ASSERT_TRUE(b.get(0));
  ASSERT_FALSE(b.get(1));
  ASSERT_TRUE(b.get(9));
  ASSERT_FALSE(b.get(10));
  ASSERT_EQ(b.popcount(), 2);
  ASSERT_TRUE(b.well_formed());
  std::string blob;
  ASSERT_TRUE(::serialization::dump_binary(b, blob));
  pos::bitlist parsed;
  ASSERT_TRUE(::serialization::parse_binary(blob, parsed));
  ASSERT_TRUE(parsed == b);
  // a bit above the count, a missing byte, a count that no committee can have
  pos::bitlist bad = b;
  bad.bytes[1] |= 0x80;
  ASSERT_FALSE(bad.well_formed());
  ASSERT_TRUE(::serialization::dump_binary(bad, blob));
  ASSERT_FALSE(::serialization::parse_binary(blob, parsed));
  bad = b;
  bad.bytes.pop_back();
  ASSERT_FALSE(bad.well_formed());
  bad = pos::bitlist();
  bad.count = pos::MAX_VALIDATORS_PER_SLOT + 1;
  bad.bytes.assign((bad.count + 7) / 8, 0);
  ASSERT_TRUE(::serialization::dump_binary(bad, blob));
  ASSERT_FALSE(::serialization::parse_binary(blob, parsed));
}

//---------------------------------------------------------------------------
TEST(pos_state, genesis)
{
  // (rules with a range of deposit amounts: what a start makes of deposits of every kind)
  simulation sim(24, true, ranged_stakes(pos::test_config()));
  const pos::config &c = sim.c;
  std::vector<pos::deposit> deposits;
  for (size_t i = 0; i < 16; ++i)
    deposits.push_back(sim.make_deposit(i, c.min_activation_balance));
  // too small to be active; two deposits that add up; one with a bad signature; one above the largest stake
  deposits.push_back(sim.make_deposit(16, c.min_activation_balance - c.effective_balance_increment));
  deposits.push_back(sim.make_deposit(17, c.min_activation_balance / 2));
  deposits.push_back(sim.make_deposit(17, c.min_activation_balance / 2 + 12345));
  pos::deposit forged = sim.make_deposit(18, c.min_activation_balance);
  forged.withdrawal = sim.address(19);
  deposits.push_back(forged);
  deposits.push_back(sim.make_deposit(20, c.max_effective_balance + 5 * c.effective_balance_increment));
  ASSERT_EQ(pos::count_genesis_validators(deposits, c), 18);

  sim.start(deposits);
  const pos::state &s = sim.head;
  ASSERT_EQ(s.validators().size(), 19);
  ASSERT_EQ(pos::get_active_validator_indices(s, 0).size(), 18);
  ASSERT_EQ(s.slot, 0);
  ASSERT_EQ(s.genesis_time, GENESIS_TIME);
  ASSERT_EQ(s.latest_block_root, tag_hash("genesis"));
  ASSERT_EQ(s.proposer_lookahead.size(), (c.min_seed_lookahead + 1) * c.slots_per_epoch);
  for (uint64_t proposer: s.proposer_lookahead)
    ASSERT_TRUE(s.validators()[proposer].is_active(0));
  // the small one waits, with all its coins
  ASSERT_FALSE(s.validators()[16].is_active(0));
  ASSERT_EQ(s.validators()[16].activation_epoch, pos::FAR_FUTURE_EPOCH);
  ASSERT_EQ(s.balances[16], c.min_activation_balance - c.effective_balance_increment);
  // two deposits of one validator are one stake
  ASSERT_EQ(s.balances[17], c.min_activation_balance + 12345);
  ASSERT_EQ(s.validators()[17].staked, c.min_activation_balance + 12345);
  ASSERT_EQ(s.validators()[17].effective_balance, c.min_activation_balance);
  ASSERT_TRUE(s.validators()[17].is_active(0));
  // a stake above the largest counts as the largest, the rest is paid back with the first payouts
  ASSERT_EQ(s.validators()[18].pubkey, sim.pks[20]);
  ASSERT_EQ(s.validators()[18].staked, c.max_effective_balance);
  ASSERT_EQ(s.validators()[18].effective_balance, c.max_effective_balance);
  ASSERT_EQ(s.balances[18], c.max_effective_balance + 5 * c.effective_balance_increment);
  ASSERT_EQ(s.rewards_paid, 0);
  ASSERT_EQ(s.genesis_supply, GENESIS_SUPPLY);
}

TEST(pos_state, full_participation_finalizes_and_pays_twice_the_stake_per_year)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  const uint64_t stake = c.min_activation_balance;
  const uint64_t base = base_reward(c, stake) + 1;
  ASSERT_EQ(pos::get_base_reward(sim.head, 0, c), base - 1);

  ASSERT_TRUE(sim.run_to_end_of_epoch(5)) << sim.err;
  ASSERT_EQ(sim.empty_slots, 0);
  // the state at the last slot of epoch 5 knows epoch 4 as justified and epoch 3 as final
  ASSERT_EQ(sim.head.current_justified_checkpoint.epoch, 4);
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 3);
  crypto::hash root;
  ASSERT_TRUE(pos::get_block_root(sim.head, 4, c, root));
  ASSERT_EQ(sim.head.current_justified_checkpoint.root, root);

  // one more epoch, measured
  const u128 paid_before = exact_rewards(sim.head, c);
  ASSERT_TRUE(sim.run_to_end_of_epoch(6)) << sim.err;
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 4);
  const u128 paid = exact_rewards(sim.head, c) - paid_before;
  // attesters: the three parts of the base reward; proposers: an eighth of what the votes in their
  // blocks earn (two voters per slot). Every vote is in a block in time, so the epoch pays each
  // validator one base reward, to the fraction of an atomic unit.
  const u128 exact_base = base_units(c, stake);
  ASSERT_EQ(paid, 16 * exact_base * 56 / 64 + c.slots_per_epoch * 2 * exact_base * 8 / 64);
  ASSERT_EQ(paid, 16 * exact_base);
  // which is the yearly rate that was asked for
  ASSERT_EQ(paid * (c.seconds_per_year / c.seconds_per_epoch()), u128(16) * stake * 2 * c.fraction_denominator());

  // no coin is lost or made on the way: balances and payouts are the deposits and the rewards
  ASSERT_EQ(all_coins(sim), u128(16 * stake) * c.fraction_denominator() + exact_rewards(sim.head, c));
  // rewards do not earn rewards: nobody's stake has grown, and the rewards were paid out
  for (size_t i = 0; i < 16; ++i)
  {
    ASSERT_EQ(sim.head.validators()[i].effective_balance, stake);
    ASSERT_EQ(sim.head.validators()[i].staked, stake);
    ASSERT_GE(sim.head.balances[i], stake);
    ASSERT_LT(sim.head.balances[i] - stake, c.min_partial_withdrawal + 2 * base);
    ASSERT_GT(sim.withdrawn[i], 0);
    ASSERT_EQ(sim.head.inactivity_scores[i], 0);
  }
  // payouts are numbered without gaps
  uint64_t next_index = 0;
  for (const sim_block &b: sim.blocks)
    for (const pos::withdrawal &w: b.payouts.withdrawals)
    {
      ASSERT_EQ(w.index, next_index++);
      ASSERT_TRUE(w.address == sim.address(w.validator_index));
      ASSERT_GE(w.amount, c.min_partial_withdrawal);
    }
  ASSERT_EQ(sim.head.next_withdrawal_index, next_index);
}

// The same under the rules of the main network: the 5 validators it starts with, each with a full
// stake of 10 coins, slots of 1 second, 32 of them per epoch.
TEST(pos_state, mainnet_rules_finalize_and_pay_twice_the_stake_per_year)
{
  simulation sim(5, true, pos::mainnet_config());
  const pos::config &c = sim.c;
  ASSERT_EQ(c.min_genesis_active_validator_count, 5);
  ASSERT_EQ(c.slots_per_epoch, 32);
  const uint64_t stake = c.min_activation_balance;
  ASSERT_EQ(stake, UINT64_C(10000000));                 // 10 coins
  sim.start(5, stake);
  ASSERT_EQ(pos::get_active_validator_indices(sim.head, 0).size(), 5);
  // 10 coins x 2 x 32 s / 31,557,600 s: 20.28 atomic units per epoch, counted exactly
  ASSERT_EQ(base_reward(c, stake), 20);
  const u128 base = base_units(c, stake);
  ASSERT_EQ(base, u128(stake) * 2 * 32 * 3584);
  ASSERT_EQ(c.fraction_denominator(), UINT64_C(31557600) * 3584);

  ASSERT_TRUE(sim.run_to_end_of_epoch(5)) << sim.err;
  ASSERT_EQ(sim.empty_slots, 0);
  ASSERT_EQ(sim.head.current_justified_checkpoint.epoch, 4);
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 3);

  // one more epoch, measured: one vote per validator in five of the 32 slots, each in the next block
  const u128 paid_before = exact_rewards(sim.head, c);
  ASSERT_TRUE(sim.run_to_end_of_epoch(6)) << sim.err;
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 4);
  const u128 paid = exact_rewards(sim.head, c) - paid_before;
  ASSERT_EQ(paid, 5 * base);
  ASSERT_EQ(paid * (c.seconds_per_year / c.seconds_per_epoch()), u128(5) * stake * 2 * c.fraction_denominator());
  // nothing has been paid out yet: the smallest payout is 0.05 coins, about a day's reward
  ASSERT_EQ(c.min_partial_withdrawal, UINT64_C(50000));
  ASSERT_EQ(sim.total_withdrawn(), 0);
  ASSERT_EQ(all_coins(sim), u128(5 * stake) * c.fraction_denominator() + exact_rewards(sim.head, c));
  for (size_t i = 0; i < 5; ++i)
  {
    ASSERT_EQ(sim.head.validators()[i].effective_balance, stake);
    ASSERT_EQ(sim.head.validators()[i].staked, stake);
    ASSERT_GE(sim.head.balances[i], stake);
    ASSERT_EQ(sim.head.inactivity_scores[i], 0);
  }
}

// The first payout under the rules of the main network comes after a day: no signatures here, the
// run is a day of slots.
TEST(pos_state, mainnet_rules_the_first_payout_comes_after_a_day)
{
  simulation sim(5, false, pos::mainnet_config());
  const pos::config &c = sim.c;
  const uint64_t stake = c.min_activation_balance;
  sim.start(5, stake);
  const u128 base = base_units(c, stake);
  const u128 d = c.fraction_denominator();
  // 0.05 coins at 20.28 atomic units an epoch would take 2,466 epochs, 21 hours 55 minutes. The
  // network tax takes 1.07 of them from a full stake (a little more as the balance grows, here
  // counted for the stake alone): 2,604 epochs, 23 hours 9 minutes.
  ASSERT_EQ((c.min_partial_withdrawal * c.seconds_per_year + 2 * stake * c.seconds_per_epoch() - 1) / (2 * stake * c.seconds_per_epoch()), 2466);
  const u128 taxed = u128(stake) * d - after_tax(u128(stake) * d, c.seconds_per_epoch(), c);
  ASSERT_EQ(taxed, u128(UINT64_C(121571542658)));
  const uint64_t epochs = ((u128(c.min_partial_withdrawal) * d + (base - taxed) - 1) / (base - taxed)).convert_to<uint64_t>();
  ASSERT_EQ(epochs, 2604);
  uint64_t e = 0;
  while (sim.total_withdrawn() == 0 && e < epochs + 40)
    ASSERT_TRUE(sim.run_to_end_of_epoch(++e)) << sim.err;
  ASSERT_EQ(sim.empty_slots, 0);
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch + 2, e);
  // who proposes how often is a matter of chance: the first payout comes within a few epochs of it
  ASSERT_GE(e, epochs - 60);
  ASSERT_LE(e, epochs + 2);
  // The rewards to the fraction of an atomic unit: by the end of epoch e the attesters have been
  // paid for epochs 0 to e - 2, and the votes of every slot that had one but the last are in blocks.
  ASSERT_EQ(exact_rewards(sim.head, c), u128(e - 1) * 5 * base * 56 / 64 + u128(5 * (e + 1) - 1) * base * 8 / 64);
  ASSERT_EQ(all_coins(sim), u128(5 * stake) * c.fraction_denominator() + exact_rewards(sim.head, c));
  for (const sim_block &b: sim.blocks)
    for (const pos::withdrawal &w: b.payouts.withdrawals)
    {
      ASSERT_TRUE(w.address == sim.address(w.validator_index));
      ASSERT_GE(w.amount, c.min_partial_withdrawal);
      ASSERT_LT(w.amount, c.min_partial_withdrawal + 2 * base_reward(c, stake));
    }
  for (size_t i = 0; i < 5; ++i)
  {
    ASSERT_GE(sim.head.balances[i], stake);
    ASSERT_LT(sim.head.balances[i], stake + c.min_partial_withdrawal);
  }
}

// The numbers of the main network, with a range of stakes in place of its one stake size: one
// validator at the largest stake (100 coins, ten times a full stake) among ten with a full stake.
// It holds half of all stake, and the amounts stay exact.
TEST(pos_state, mainnet_rules_with_a_validator_at_the_largest_stake)
{
  simulation sim(11, true, ranged_stakes(pos::mainnet_config()));
  const pos::config &c = sim.c;
  const uint64_t small = c.min_activation_balance, large = c.max_effective_balance;
  ASSERT_EQ(large, UINT64_C(100000000));
  const size_t big = 7;
  std::vector<pos::deposit> deposits;
  for (size_t i = 0; i < 11; ++i)
    deposits.push_back(sim.make_deposit(i, i == big ? large : small));
  sim.start(deposits);
  const uint64_t total_stake = 10 * small + large;
  ASSERT_EQ(sim.head.validators()[big].effective_balance, large);
  ASSERT_EQ(sim.head.validators()[big].staked, large);
  // 202.80 atomic units per epoch for the large one, ten times the base reward of a full stake
  ASSERT_EQ(base_reward(c, large), 202);
  ASSERT_EQ(base_units(c, large), 10 * base_units(c, small));

  ASSERT_TRUE(sim.run_to_end_of_epoch(4)) << sim.err;
  ASSERT_EQ(sim.empty_slots, 0);
  ASSERT_EQ(sim.head.current_justified_checkpoint.epoch, 3);
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 2);

  // one more epoch, measured. Every validator votes once and every vote is in a block in time,
  // so the epoch pays the sum of the base rewards, exactly.
  const u128 paid_before = exact_rewards(sim.head, c);
  const u128 big_before = held(sim.head, big, c);
  ASSERT_TRUE(sim.run_to_end_of_epoch(5)) << sim.err;
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 3);
  const u128 paid = exact_rewards(sim.head, c) - paid_before;
  ASSERT_EQ(paid, 10 * base_units(c, small) + base_units(c, large));
  ASSERT_EQ(paid * (c.seconds_per_year / c.seconds_per_epoch()), u128(total_stake) * 2 * c.fraction_denominator());
  // the large validator: its own vote of epoch 3, and an eighth of what the votes earn that are in
  // the blocks it proposed
  u128 proposer_part = 0;
  size_t blocks_of_big = 0;
  for (const sim_block &b: sim.blocks)
  {
    if (b.info.slot < c.start_slot_at_epoch(5) || b.info.slot >= c.start_slot_at_epoch(6) || b.info.proposer_index != big)
      continue;
    ++blocks_of_big;
    for (const pos::attestation &a: b.body->attestations)
    {
      std::vector<uint64_t> voters;
      ASSERT_TRUE(pos::get_attesting_indices(sim.head, a, c, voters));
      for (uint64_t v: voters)
        proposer_part += base_units(c, v == big ? large : small) * 8 / 64;
    }
  }
  ASSERT_GT(blocks_of_big, 0);
  // (the step into the epoch takes the network tax of an epoch from the balance and pays the votes after that;
  // the blocks of the epoch add the proposer's parts)
  ASSERT_EQ(held(sim.head, big, c), after_tax(big_before, c.seconds_per_epoch(), c) + base_units(c, large) * 56 / 64 + proposer_part);
  // no coin is lost or made, and nothing is paid out yet
  ASSERT_EQ(sim.total_withdrawn(), 0);
  ASSERT_EQ(all_coins(sim), u128(total_stake) * c.fraction_denominator() + exact_rewards(sim.head, c));
  for (size_t i = 0; i < 11; ++i)
  {
    ASSERT_EQ(sim.head.inactivity_scores[i], 0);
    ASSERT_EQ(sim.head.validators()[i].effective_balance, i == big ? large : small);
  }
}

TEST(pos_state, a_quarter_offline_still_finalizes_and_the_offline_lose)
{
  // (without the network tax: the parts that a reward comes in are counted here)
  simulation sim(16, true, untaxed(pos::test_config()));
  const pos::config &c = sim.c;
  const index_filter online = [](uint64_t index) { return index % 4 != 3; };
  sim.start(16, c.min_activation_balance, online);
  ASSERT_TRUE(sim.run_to_end_of_epoch(6, online)) << sim.err;
  ASSERT_GT(sim.empty_slots, 0);
  // With empty slots an epoch is often justified one epoch later than with every vote in time.
  // The state of the last slot of epoch 6 has the end of epoch 5 behind it: with every epoch
  // justified late, epoch 2 is final then.
  ASSERT_GE(sim.head.finalized_checkpoint.epoch, 2);
  const uint64_t stake = c.min_activation_balance;
  const u128 base = base_units(c, stake);
  const u128 d = c.fraction_denominator();
  const pos::state before = sim.head;
  const std::map<uint64_t, uint64_t> withdrawn_before = sim.withdrawn;
  ASSERT_TRUE(sim.run_to_end_of_epoch(7, online)) << sim.err;
  for (size_t i = 0; i < 16; ++i)
  {
    const uint64_t out = sim.withdrawn[i] - (withdrawn_before.count(i) ? withdrawn_before.at(i) : 0);
    if (online(i))
    {
      // Earned in parts of an eighth of the base reward (448ths of it for the proposer's parts),
      // less the source part where a vote had to wait for a block longer than allowed.
      const u128 now = held(sim.head, i, c) + u128(out) * d, then = held(before, i, c);
      ASSERT_GE(now, then);
      ASSERT_EQ((now - then) % (base / 448), 0);
      continue;
    }
    // a missed source vote and a missed target vote cost what they would have earned; a missed head vote costs nothing
    ASSERT_EQ(held(sim.head, i, c), held(before, i, c) - base * 14 / 64 - base * 28 / 64);
    ASSERT_EQ(out, 0);
    // outside a leak the score that drives the inactivity penalty does not build up
    ASSERT_EQ(sim.head.inactivity_scores[i], 0);
  }
  ASSERT_GE(sim.head.finalized_checkpoint.epoch, 3);
}

TEST(pos_state, half_offline_leaks_until_the_chain_finalizes_again)
{
  // no signatures here: the run is long and the signature checks are covered elsewhere
  simulation sim(16, false);
  const pos::config &c = sim.c;
  const index_filter online = [](uint64_t index) { return index % 2 == 0; };
  sim.start(16, c.min_activation_balance, online);
  ASSERT_TRUE(sim.run_to_end_of_epoch(8, online)) << sim.err;
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 0);
  ASSERT_TRUE(pos::is_in_inactivity_leak(sim.head, c));
  // the score of those who do not vote grows by the bias every epoch, and their balance falls faster and faster
  ASSERT_GT(sim.head.inactivity_scores[1], 0);
  ASSERT_EQ(sim.head.inactivity_scores[0], 0);
  const uint64_t score = sim.head.inactivity_scores[1];
  const u128 held_offline = held(sim.head, 1, c);
  const uint64_t paid = sim.head.rewards_paid;
  ASSERT_TRUE(sim.run_to_end_of_epoch(9, online)) << sim.err;
  ASSERT_EQ(sim.head.inactivity_scores[1], score + c.inactivity_score_bias);
  const uint64_t stake = c.min_activation_balance;
  const u128 base = base_units(c, stake);
  // the leak's part, in units of the fraction too, rounded down in them
  const u128 leak_penalty = u128(stake) * (score + c.inactivity_score_bias) * c.fraction_denominator() / (c.inactivity_score_bias * c.inactivity_penalty_quotient);
  // (and the network tax of the epoch, which is taken first)
  ASSERT_EQ(held(sim.head, 1, c), after_tax(held_offline, c.seconds_per_epoch(), c) - base * 14 / 64 - base * 28 / 64 - leak_penalty);
  // Rapd's rule: those who do their duty are paid in a leak too
  ASSERT_GT(sim.head.rewards_paid, paid);

  // the offline half shrinks until the online half is two thirds of the stake that counts
  uint64_t e = 9;
  while (sim.head.finalized_checkpoint.epoch == 0 && e < 400)
    ASSERT_TRUE(sim.run_to_end_of_epoch(++e, online)) << sim.err;
  ASSERT_GT(sim.head.finalized_checkpoint.epoch, 0) << "no finality after " << e << " epochs";
  ASSERT_LT(sim.head.validators()[1].effective_balance, stake);
  ASSERT_EQ(sim.head.validators()[0].effective_balance, stake);
  // after some more epochs the leak is over and the scores of the online are still zero
  ASSERT_TRUE(sim.run_to_end_of_epoch(e + 4, online)) << sim.err;
  ASSERT_FALSE(pos::is_in_inactivity_leak(sim.head, c));
  ASSERT_EQ(sim.head.inactivity_scores[0], 0);
}

TEST(pos_state, store_and_load)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  ASSERT_TRUE(sim.run_to_slot(20)) << sim.err;
  std::string blob;
  ASSERT_TRUE(sim.head.store(blob));
  pos::state loaded;
  ASSERT_TRUE(loaded.load(blob, c));
  ASSERT_EQ(loaded.root(), sim.head.root());
  ASSERT_EQ(loaded.validators().size(), 16);
  // the loaded state goes on like the original
  pos::state a = sim.head, b = loaded;
  std::string err;
  ASSERT_TRUE(pos::process_slots(a, 40, c, err)) << err;
  ASSERT_TRUE(pos::process_slots(b, 40, c, err)) << err;
  ASSERT_EQ(a.root(), b.root());
  ASSERT_NE(a.root(), sim.head.root());
  // every part of the state is part of the root
  pos::state changed = sim.head;
  changed.balances[3] += 1;
  ASSERT_NE(changed.root(), sim.head.root());
  changed = sim.head;
  changed.rewards_paid += 1;
  ASSERT_NE(changed.root(), sim.head.root());
  for (uint64_t pos::state_core::*field: {&pos::state_core::rewards_paid_fraction, &pos::state_core::stake_tax, &pos::state_core::stake_tax_fraction, &pos::state_core::stake_tax_paid})
  {
    changed = sim.head;
    changed.*field += 1;
    ASSERT_NE(changed.root(), sim.head.root());
    // and comes back from the stored form
    std::string changed_blob;
    ASSERT_TRUE(changed.store(changed_blob));
    pos::state back;
    ASSERT_TRUE(back.load(changed_blob, c));
    ASSERT_EQ(back.root(), changed.root());
    ASSERT_EQ(back.*field, changed.*field);
  }
  changed = sim.head;
  // the copy shares the registry until one of them changes it
  ASSERT_EQ(&sim.head.validators(), &changed.validators());
  changed.validators_mut()[3].slashed = true;
  ASSERT_NE(&sim.head.validators(), &changed.validators());
  ASSERT_NE(changed.root(), sim.head.root());
  ASSERT_FALSE(sim.head.validators()[3].slashed);
  // cut, extended or for other parameters
  ASSERT_FALSE(loaded.load(blob.substr(0, blob.size() - 1), c));
  ASSERT_FALSE(loaded.load(blob + '\0', c));
  ASSERT_FALSE(loaded.load(std::string(), c));
  pos::config other = c;
  other.slots_per_historical_root *= 2;
  ASSERT_FALSE(loaded.load(blob, other));
  // a fraction that is a whole atomic unit or more
  for (uint64_t pos::state_core::*field: {&pos::state_core::rewards_paid_fraction, &pos::state_core::stake_tax_fraction})
  {
    changed = sim.head;
    changed.*field = c.fraction_denominator();
    std::string bad_blob;
    ASSERT_TRUE(changed.store(bad_blob));
    ASSERT_FALSE(loaded.load(bad_blob, c));
    changed.*field = c.fraction_denominator() - 1;
    ASSERT_TRUE(changed.store(bad_blob));
    pos::state fine;
    ASSERT_TRUE(fine.load(bad_blob, c));
  }
  // a failed load leaves the state as it was
  ASSERT_EQ(loaded.root(), sim.head.root());
}

TEST(pos_state, blocks_that_break_a_rule_are_refused)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  ASSERT_TRUE(sim.run_to_slot(10)) << sim.err;
  sim_block good;
  ASSERT_TRUE(sim.make_block(sim.head, 11, pos::block_body(), good)) << sim.err;
  std::string err;
  const auto refused = [&](const std::function<void(pos::block_info&, pos::block_body&)> &change) {
    pos::block_body body = *good.body;
    pos::block_info info = good.info;
    info.body = &body;
    change(info, body);
    pos::state s = sim.head;
    return !pos::state_transition(s, info, c, true, NULL, err);
  };
  ASSERT_FALSE(refused([](pos::block_info&, pos::block_body&) {})) << err;
  ASSERT_TRUE(refused([](pos::block_info &b, pos::block_body&) { b.proposer_index = (b.proposer_index + 1) % 16; }));
  ASSERT_TRUE(refused([](pos::block_info &b, pos::block_body&) { b.parent_root = tag_hash("other parent"); }));
  ASSERT_TRUE(refused([](pos::block_info &b, pos::block_body&) { b.state_root = tag_hash("other state"); }));
  ASSERT_TRUE(refused([](pos::block_info &b, pos::block_body&) { b.root = tag_hash("other block"); }));     // not what was signed
  ASSERT_TRUE(refused([](pos::block_info &b, pos::block_body&) { b.signature.data[5] ^= 1; }));
  ASSERT_TRUE(refused([](pos::block_info&, pos::block_body &body) { body.randao_reveal.data[5] ^= 1; }));
  ASSERT_TRUE(refused([](pos::block_info &b, pos::block_body&) { b.slot = 10; }));
  ASSERT_TRUE(refused([](pos::block_info &b, pos::block_body&) { b.slot = 12; }));
  ASSERT_TRUE(refused([](pos::block_info &b, pos::block_body&) { b.slot = UINT64_MAX; }));
  ASSERT_TRUE(refused([](pos::block_info &b, pos::block_body&) { b.body = NULL; }));
  // a second block on top of the same slot
  pos::state s = *good.post;
  ASSERT_FALSE(pos::state_transition(s, good.info, c, true, NULL, err));

  // votes that are not acceptable
  pos::attestation vote;
  pos::state at = sim.head;
  ASSERT_TRUE(sim.make_attestation(at, everyone, vote));
  const auto vote_refused = [&](const std::function<void(pos::attestation&)> &change, bool verify = true) {
    pos::attestation a = vote;
    change(a);
    pos::state s2 = sim.head;
    if (!pos::process_slots(s2, 11, c, err))
      return true;
    return !pos::process_attestation(s2, a, c, verify, err);
  };
  ASSERT_FALSE(vote_refused([](pos::attestation&) {})) << err;
  ASSERT_TRUE(vote_refused([](pos::attestation &a) { a.signature.data[9] ^= 1; }));
  ASSERT_FALSE(vote_refused([](pos::attestation &a) { a.signature.data[9] ^= 1; }, false));
  ASSERT_TRUE(vote_refused([](pos::attestation &a) { a.data.source.epoch += 1; }, false));
  ASSERT_TRUE(vote_refused([](pos::attestation &a) { a.data.source.root = tag_hash("x"); }, false));
  ASSERT_TRUE(vote_refused([](pos::attestation &a) { a.data.target.epoch += 1; }, false));
  ASSERT_TRUE(vote_refused([](pos::attestation &a) { a.data.target.epoch += 2; }, false));
  ASSERT_TRUE(vote_refused([](pos::attestation &a) { a.data.slot = 11; }, false));                   // not before the block's slot
  ASSERT_TRUE(vote_refused([](pos::attestation &a) { a.aggregation_bits.count += 1; }, false));
  ASSERT_TRUE(vote_refused([](pos::attestation &a) { a.aggregation_bits.bytes.assign(a.aggregation_bits.bytes.size(), 0); }, false));
  ASSERT_TRUE(vote_refused([](pos::attestation &a) { a.aggregation_bits.bytes.push_back(0); }, false));
  // a vote for another head or target is acceptable (it earns less), but it is another signed text
  ASSERT_TRUE(vote_refused([](pos::attestation &a) { a.data.beacon_block_root = tag_hash("x"); }));
  ASSERT_FALSE(vote_refused([](pos::attestation &a) { a.data.beacon_block_root = tag_hash("x"); }, false));
  ASSERT_FALSE(vote_refused([](pos::attestation &a) { a.data.target.root = tag_hash("x"); }, false));

  // more of a kind than a block may carry
  pos::block_body too_many;
  too_many.attestations.assign(c.max_attestations + 1, vote);
  sim_block b;
  ASSERT_FALSE(sim.make_block(sim.head, 11, too_many, b));
  // the same vote twice is no fault of the block, the second one just earns nothing
  pos::block_body twice;
  twice.attestations.assign(2, vote);
  ASSERT_TRUE(sim.make_block(sim.head, 11, twice, b)) << sim.err;
  sim_block once;
  pos::block_body single;
  single.attestations.assign(1, vote);
  ASSERT_TRUE(sim.make_block(sim.head, 11, single, once)) << sim.err;
  ASSERT_EQ(b.post->rewards_paid, once.post->rewards_paid);
  ASSERT_EQ(b.post->balances, once.post->balances);
}

TEST(pos_state, votes_earn_by_how_soon_and_how_right_they_are)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  ASSERT_TRUE(sim.run_to_slot(17)) << sim.err;
  // the vote of slot 17 and the chain two slots further, where it is two slots old
  pos::attestation vote = sim.pool.back();
  ASSERT_EQ(vote.data.slot, 17);
  std::vector<uint64_t> voters;
  ASSERT_TRUE(pos::get_attesting_indices(sim.head, vote, c, voters));
  ASSERT_EQ(voters.size(), 2);
  const auto flags_after = [&](uint64_t include_at, const pos::attestation &a, uint8_t &flags, u128 &proposer_reward) {
    pos::state s = sim.head;
    std::string err;
    if (!pos::process_slots(s, include_at, c, err))
      return false;
    const uint64_t proposer = pos::get_beacon_proposer_index(s, c);
    const u128 before = held(s, proposer, c);
    if (!pos::process_attestation(s, a, c, true, err))
      return false;
    flags = s.current_epoch_participation[voters[0]];
    proposer_reward = held(s, proposer, c) - before;
    return s.current_epoch_participation[voters[1]] == flags;
  };
  const u128 base = base_units(c, c.min_activation_balance);
  uint8_t flags;
  u128 reward;
  // in the next slot: source, target and head
  ASSERT_TRUE(flags_after(18, vote, flags, reward));
  ASSERT_EQ(flags, 7);
  ASSERT_EQ(reward, 2 * base * 56 / 448);
  // two slots late: the head part is lost
  ASSERT_TRUE(flags_after(19, vote, flags, reward));
  ASSERT_EQ(flags, 3);
  ASSERT_EQ(reward, 2 * base * 42 / 448);
  // later than the square root of the epoch's slots: only the target part is left
  ASSERT_TRUE(flags_after(20, vote, flags, reward));
  ASSERT_EQ(flags, 2);
  ASSERT_EQ(reward, 2 * base * 28 / 448);
  // in the following epoch the vote counts for the previous epoch's participation
  {
    pos::state s = sim.head;
    std::string err;
    ASSERT_TRUE(pos::process_slots(s, 25, c, err)) << err;
    ASSERT_TRUE(pos::process_attestation(s, vote, c, true, err)) << err;
    ASSERT_EQ(s.previous_epoch_participation[voters[0]], 2);
    ASSERT_EQ(s.current_epoch_participation[voters[0]], 0);
    // and two epochs later it is too old
    s = sim.head;
    ASSERT_TRUE(pos::process_slots(s, 32, c, err)) << err;
    ASSERT_FALSE(pos::process_attestation(s, vote, c, true, err));
  }
}

TEST(pos_state, supply_limit_stops_the_rewards)
{
  simulation sim(16);
  pos::config &c = sim.c;
  const uint64_t room = 3 * base_reward(c, c.min_activation_balance) * 16 + 7;
  c.max_supply = GENESIS_SUPPLY + room;
  sim.start(16, c.min_activation_balance);
  ASSERT_TRUE(sim.run_to_end_of_epoch(3)) << sim.err;
  ASSERT_LT(sim.head.rewards_paid, room);
  ASSERT_TRUE(sim.run_to_end_of_epoch(8)) << sim.err;
  // to the last atomic unit, and not a fraction of one more
  ASSERT_EQ(sim.head.rewards_paid, room);
  ASSERT_EQ(sim.head.rewards_paid_fraction, 0);
  ASSERT_EQ(all_coins(sim), u128(16 * c.min_activation_balance + room) * c.fraction_denominator());
  // the chain goes on and still finalizes
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 6);
}

TEST(pos_state, a_proposer_that_signs_two_blocks_for_one_slot_is_slashed)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  ASSERT_TRUE(sim.run_to_slot(10)) << sim.err;
  const uint64_t stake = c.min_activation_balance;
  const uint64_t offender = 5;
  pos::proposer_slashing proof;
  proof.signed_header_1.message.slot = 9;
  proof.signed_header_1.message.proposer_index = offender;
  proof.signed_header_1.message.block_root = tag_hash("one block");
  proof.signed_header_2.message = proof.signed_header_1.message;
  proof.signed_header_2.message.block_root = tag_hash("another block");
  ASSERT_TRUE(pos::bls::sign(sim.sks[offender], pos::block_signing_root(proof.signed_header_1.message, c, sim.head.genesis_root), proof.signed_header_1.signature));
  ASSERT_TRUE(pos::bls::sign(sim.sks[offender], pos::block_signing_root(proof.signed_header_2.message, c, sim.head.genesis_root), proof.signed_header_2.signature));

  // proofs that prove nothing
  std::string err;
  const auto refused = [&](const std::function<void(pos::proposer_slashing&)> &change) {
    pos::proposer_slashing ps = proof;
    change(ps);
    pos::state s = sim.head;
    return !pos::process_proposer_slashing(s, ps, c, true, err);
  };
  ASSERT_FALSE(refused([](pos::proposer_slashing&) {})) << err;
  ASSERT_TRUE(refused([](pos::proposer_slashing &ps) { ps.signed_header_2 = ps.signed_header_1; }));
  ASSERT_TRUE(refused([](pos::proposer_slashing &ps) { ps.signed_header_2.message.slot += 1; }));
  ASSERT_TRUE(refused([](pos::proposer_slashing &ps) { ps.signed_header_2.message.proposer_index += 1; }));
  ASSERT_TRUE(refused([](pos::proposer_slashing &ps) { ps.signed_header_2.signature.data[1] ^= 1; }));
  ASSERT_TRUE(refused([](pos::proposer_slashing &ps) { ps.signed_header_1.signature = ps.signed_header_2.signature; }));
  ASSERT_TRUE(refused([](pos::proposer_slashing &ps) { ps.signed_header_1.message.proposer_index = 1000; ps.signed_header_2.message.proposer_index = 1000; }));

  const index_filter others = [=](uint64_t index) { return index != offender; };
  // the next block that someone else proposes carries the proof
  while (pos::get_beacon_proposer_index([&] { pos::state s = sim.head; std::string e; pos::process_slots(s, sim.slot + 1, c, e); return s; }(), c) == offender)
    ASSERT_TRUE(sim.step(others)) << sim.err;
  const uint64_t offender_before = sim.head.balances[offender];
  // (what its balance held above its stake before, it was paid like everybody else)
  const uint64_t offender_paid_before = sim.withdrawn[offender];
  const uint64_t paid_before = sim.head.rewards_paid;
  pos::block_body body;
  body.proposer_slashings.push_back(proof);
  ASSERT_TRUE(sim.step(others, body)) << sim.err;
  const uint64_t slashed_epoch = sim.epoch();
  const sim_block &block = sim.blocks.back();
  const pos::validator &v = sim.head.validators()[offender];
  ASSERT_TRUE(v.slashed);
  ASSERT_EQ(v.exit_epoch, c.activation_exit_epoch(slashed_epoch));
  ASSERT_EQ(v.withdrawable_epoch, slashed_epoch + c.epochs_per_slashings_vector);
  ASSERT_EQ(slashed_in(sim.head, slashed_epoch % c.epochs_per_slashings_vector), stake);
  ASSERT_EQ(sim.head.slashings.size(), 1);
  // the first penalty, and the reward of the proposer whose block carries the proof
  ASSERT_EQ(sim.head.balances[offender], offender_before - stake / c.min_slashing_penalty_quotient);
  ASSERT_GE(sim.head.rewards_paid - paid_before, stake / c.whistleblower_reward_quotient);
  ASSERT_LT(sim.head.rewards_paid - paid_before, stake / c.whistleblower_reward_quotient + 2 * base_reward(c, stake));
  ASSERT_NE(block.info.proposer_index, offender);
  // the same proof a second time proves nothing: the validator cannot be slashed again
  {
    pos::state s = sim.head;
    ASSERT_FALSE(pos::process_proposer_slashing(s, proof, c, true, err));
  }
  // a block of a slashed proposer is refused
  {
    pos::state s = sim.head;
    uint64_t at = sim.slot + 1;
    for (; at < sim.slot + 200; ++at)
    {
      pos::state probe = sim.head;
      ASSERT_TRUE(pos::process_slots(probe, at, c, err)) << err;
      if (pos::get_beacon_proposer_index(probe, c) == offender)
        break;
    }
    ASSERT_LT(at, sim.slot + 200);
    sim_block bad;
    ASSERT_FALSE(sim.make_block(sim.head, at, pos::block_body(), bad));
  }

  // halfway to the day its coins come free the second penalty falls: three times the slashed
  // share of the stake, here 3 * 32 / (15 * 32) of the validator's stake
  // (it is charged when the epoch that lies halfway ends)
  const uint64_t penalty_epoch = v.withdrawable_epoch - c.epochs_per_slashings_vector / 2;
  ASSERT_TRUE(sim.run_to_end_of_epoch(penalty_epoch, others)) << sim.err;
  const u128 before_penalty = held(sim.head, offender, c);
  ASSERT_TRUE(sim.run_to_end_of_epoch(penalty_epoch + 1, others)) << sim.err;
  const u128 base = base_units(c, stake);
  // (a slashed validator is also charged like one that does not vote, as long as it is not withdrawable; and it
  // pays the network tax of the epoch, which is taken first)
  ASSERT_EQ(held(sim.head, offender, c), after_tax(before_penalty, c.seconds_per_epoch(), c) - u128(stake * 3 / 15) * c.fraction_denominator() - base * 14 / 64 - base * 28 / 64);
  ASSERT_FALSE(sim.head.validators()[offender].is_active(sim.epoch()));

  // nothing was paid out since the slashing; then the rest is, and the balance is empty
  ASSERT_EQ(sim.withdrawn[offender], offender_paid_before);
  ASSERT_TRUE(sim.run_to_end_of_epoch(sim.head.validators()[offender].withdrawable_epoch, others)) << sim.err;
  ASSERT_EQ(sim.head.balances[offender], 0);
  ASSERT_GT(sim.withdrawn[offender] - offender_paid_before, stake / 2);
  ASSERT_LT(sim.withdrawn[offender] - offender_paid_before, stake - stake * 3 / 15);
  // the chain kept finalizing all the time
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch + 2, sim.epoch());
}

TEST(pos_state, validators_that_vote_twice_are_slashed)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  ASSERT_TRUE(sim.run_to_slot(12)) << sim.err;
  // the committee of slot 12 votes for the chain's block and for another one
  pos::attestation vote1, vote2;
  ASSERT_TRUE(sim.make_attestation(sim.head, everyone, vote1));
  pos::state other = sim.head;
  other.latest_block_root = tag_hash("a block that the chain does not have");
  ASSERT_TRUE(sim.make_attestation(other, everyone, vote2));
  ASSERT_NE(vote1.data, vote2.data);
  pos::attester_slashing proof;
  ASSERT_TRUE(pos::get_attesting_indices(sim.head, vote1, c, proof.attestation_1.attesting_indices));
  proof.attestation_1.data = vote1.data;
  proof.attestation_1.signature = vote1.signature;
  proof.attestation_2.attesting_indices = proof.attestation_1.attesting_indices;
  proof.attestation_2.data = vote2.data;
  proof.attestation_2.signature = vote2.signature;
  const std::vector<uint64_t> offenders = proof.attestation_1.attesting_indices;
  ASSERT_EQ(offenders.size(), 2);

  std::string err;
  const auto refused = [&](const std::function<void(pos::attester_slashing&)> &change) {
    pos::attester_slashing as = proof;
    change(as);
    pos::state s = sim.head;
    return !pos::process_attester_slashing(s, as, c, true, err);
  };
  ASSERT_FALSE(refused([](pos::attester_slashing&) {})) << err;
  ASSERT_TRUE(refused([](pos::attester_slashing &as) { as.attestation_2 = as.attestation_1; }));
  ASSERT_TRUE(refused([](pos::attester_slashing &as) { as.attestation_2.signature.data[2] ^= 1; }));
  ASSERT_TRUE(refused([](pos::attester_slashing &as) { std::swap(as.attestation_1.attesting_indices[0], as.attestation_1.attesting_indices[1]); }));
  ASSERT_TRUE(refused([](pos::attester_slashing &as) { as.attestation_1.attesting_indices.push_back(as.attestation_1.attesting_indices.back()); }));
  ASSERT_TRUE(refused([](pos::attester_slashing &as) { as.attestation_1.attesting_indices.clear(); }));
  ASSERT_TRUE(refused([](pos::attester_slashing &as) { as.attestation_1.attesting_indices.back() = 5000; }));
  // votes for different epochs that do not surround each other are no offence
  pos::attestation_data a, b;
  a.source.epoch = 2; a.target.epoch = 5;
  b.source.epoch = 3; b.target.epoch = 4;
  ASSERT_TRUE(pos::is_slashable_attestation_data(a, b));     // a surrounds b
  ASSERT_FALSE(pos::is_slashable_attestation_data(b, a));    // the proof has to name the surrounding vote first
  b.source.epoch = 2; b.target.epoch = 6;
  ASSERT_FALSE(pos::is_slashable_attestation_data(a, b));
  b.target.epoch = 5;
  ASSERT_FALSE(pos::is_slashable_attestation_data(a, b));    // the same vote
  b.beacon_block_root = tag_hash("x");
  ASSERT_TRUE(pos::is_slashable_attestation_data(a, b));     // two votes for one target epoch

  const index_filter others = [=](uint64_t index) { return index != offenders[0] && index != offenders[1]; };
  while (!others(pos::get_beacon_proposer_index([&] { pos::state s = sim.head; std::string e; pos::process_slots(s, sim.slot + 1, c, e); return s; }(), c)))
    ASSERT_TRUE(sim.step(others)) << sim.err;
  pos::block_body body;
  body.attester_slashings.push_back(proof);
  ASSERT_TRUE(sim.step(others, body)) << sim.err;
  for (uint64_t offender: offenders)
  {
    ASSERT_TRUE(sim.head.validators()[offender].slashed);
    ASSERT_EQ(sim.head.validators()[offender].withdrawable_epoch, sim.epoch() + c.epochs_per_slashings_vector);
  }
  ASSERT_EQ(slashed_in(sim.head, sim.epoch() % c.epochs_per_slashings_vector), 2 * c.min_activation_balance);
  // the exits of the two take their turn in the exit queue: one epoch lets one full stake leave
  ASSERT_EQ(c.min_per_epoch_churn_limit, c.min_activation_balance);
  ASSERT_EQ(sim.head.validators()[offenders[0]].exit_epoch, c.activation_exit_epoch(sim.epoch()));
  ASSERT_EQ(sim.head.validators()[offenders[1]].exit_epoch, c.activation_exit_epoch(sim.epoch()) + 1);
  // one proof per block is the most
  body.attester_slashings.push_back(proof);
  sim_block bad;
  ASSERT_FALSE(sim.make_block(sim.head, sim.slot + 1, body, bad));
  // 14 of 16 still finalize
  ASSERT_TRUE(sim.run_to_end_of_epoch(8, others)) << sim.err;
  ASSERT_GE(sim.head.finalized_checkpoint.epoch, 5);
}

TEST(pos_state, deposits_become_validators_and_add_to_stakes)
{
  // (without the network tax, so that a balance is what was deposited: what the tax takes from a deposit that
  // waits and from a stake is in a_deposit_pays_the_network_tax_for_the_time_that_it_waits)
  // (and with a range of deposit amounts; under one stake size: every_validator_has_one_stake)
  simulation sim(20, true, untaxed(ranged_stakes(pos::test_config())));
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  const uint64_t stake = c.min_activation_balance;
  ASSERT_TRUE(sim.run_to_slot(4)) << sim.err;
  // in the block of slot 5: a new validator, more stake for validator 3, a deposit that nobody
  // signed properly, and a deposit that is too small to ever be active
  pos::block_body body;
  body.deposits.push_back(sim.make_deposit(16, stake));
  body.deposits.push_back(sim.make_deposit(3, stake));
  pos::deposit forged = sim.make_deposit(17, stake);
  forged.signature = sim.make_deposit(18, stake).signature;
  body.deposits.push_back(forged);
  body.deposits.push_back(sim.make_deposit(19, c.min_deposit_amount));
  ASSERT_TRUE(sim.step(everyone, body)) << sim.err;
  ASSERT_EQ(sim.head.pending_deposits.size(), 4);
  ASSERT_EQ(sim.head.pending_deposits[0].slot, 5);
  ASSERT_EQ(sim.head.validators().size(), 16);
  // a deposit below the smallest amount cannot be listed at all
  {
    pos::block_body small;
    small.deposits.push_back(sim.make_deposit(19, c.min_deposit_amount - 1));
    sim_block bad;
    ASSERT_FALSE(sim.make_block(sim.head, sim.slot + 1, small, bad));
  }

  // nothing happens before the block with the deposits is final
  ASSERT_TRUE(sim.run_to_end_of_epoch(3)) << sim.err;
  ASSERT_EQ(sim.head.pending_deposits.size(), 4);
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 0);
  // The first slot of epoch 4 has made epoch 2 final. From then on every epoch takes in the
  // deposits of one full stake (in the order of the queue): the new validator first,
  ASSERT_EQ(pos::get_activation_exit_churn_limit(sim.head, c), stake);
  ASSERT_TRUE(sim.step()) << sim.err;
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 2);
  ASSERT_EQ(sim.head.pending_deposits.size(), 3);
  ASSERT_EQ(sim.head.validators().size(), 17);
  // in the registry with its coins, not active yet
  const pos::validator &added = sim.head.validators()[16];
  ASSERT_EQ(added.pubkey, sim.pks[16]);
  ASSERT_TRUE(added.withdrawal == sim.address(16));
  ASSERT_EQ(added.staked, stake);
  ASSERT_EQ(added.effective_balance, stake);
  ASSERT_EQ(sim.head.balances[16], stake);
  ASSERT_EQ(added.activation_eligibility_epoch, pos::FAR_FUTURE_EPOCH);
  ASSERT_EQ(added.activation_epoch, pos::FAR_FUTURE_EPOCH);
  ASSERT_EQ(sim.head.validators()[3].staked, stake);
  // then the stake of validator 3, which counts at once,
  ASSERT_TRUE(sim.run_to_slot(c.start_slot_at_epoch(5))) << sim.err;
  ASSERT_EQ(sim.head.pending_deposits.size(), 2);
  ASSERT_EQ(sim.head.validators()[3].staked, 2 * stake);
  ASSERT_EQ(sim.head.validators()[3].effective_balance, 2 * stake);
  ASSERT_GE(sim.head.balances[3], 2 * stake);
  ASSERT_EQ(pos::get_base_reward(sim.head, 3, c), base_reward(c, 2 * stake));
  // (and the new validator is in the queue for its turn, see below)
  ASSERT_EQ(sim.head.validators()[16].activation_eligibility_epoch, 5);
  ASSERT_EQ(sim.head.validators()[16].activation_epoch, pos::FAR_FUTURE_EPOCH);
  // then the forged one, which takes its turn as well and adds nobody,
  ASSERT_TRUE(sim.run_to_slot(c.start_slot_at_epoch(6))) << sim.err;
  ASSERT_EQ(sim.head.pending_deposits.size(), 1);
  ASSERT_EQ(sim.head.validators().size(), 17);
  // and the small one, which is in the registry then and waits for more coins.
  ASSERT_TRUE(sim.run_to_slot(c.start_slot_at_epoch(7))) << sim.err;
  ASSERT_TRUE(sim.head.pending_deposits.empty());
  ASSERT_EQ(sim.head.validators().size(), 18);
  ASSERT_EQ(sim.head.validators()[17].pubkey, sim.pks[19]);
  ASSERT_EQ(sim.head.validators()[17].staked, c.min_deposit_amount);
  // (1 coin is 3.2 balance increments: its effective balance is 3 of them, and the rest stays)
  ASSERT_EQ(sim.head.validators()[17].effective_balance, c.min_deposit_amount - c.min_deposit_amount % c.effective_balance_increment);
  ASSERT_NE(c.min_deposit_amount % c.effective_balance_increment, 0);
  ASSERT_EQ(sim.head.balances[17], c.min_deposit_amount);

  // The new validator was in the queue one epoch after it came; once that epoch was final it got
  // its first epoch.
  ASSERT_EQ(sim.head.validators()[16].activation_epoch, c.activation_exit_epoch(6));
  ASSERT_EQ(sim.head.validators()[17].activation_eligibility_epoch, pos::FAR_FUTURE_EPOCH);
  const uint64_t first_epoch = sim.head.validators()[16].activation_epoch;
  ASSERT_TRUE(sim.run_to_end_of_epoch(first_epoch + 2)) << sim.err;
  ASSERT_TRUE(sim.head.validators()[16].is_active(sim.epoch()));
  ASSERT_EQ(pos::get_active_validator_indices(sim.head, sim.epoch()).size(), 17);
  // it has voted and earned, and the validator with twice the stake has earned twice as much
  ASSERT_GT(sim.withdrawn[16], 0);
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch + 2, sim.epoch());
  const uint64_t paid = sim.head.rewards_paid;
  const uint64_t w3 = sim.withdrawn[3] + sim.head.balances[3], w4 = sim.withdrawn[4] + sim.head.balances[4];
  ASSERT_TRUE(sim.run_to_end_of_epoch(first_epoch + 12)) << sim.err;
  const double gain3 = (double)(sim.withdrawn[3] + sim.head.balances[3] - w3), gain4 = (double)(sim.withdrawn[4] + sim.head.balances[4] - w4);
  ASSERT_GT(sim.head.rewards_paid, paid);
  // (who proposes how often is a matter of chance, so only roughly twice)
  ASSERT_GT(gain3 / gain4, 1.6);
  ASSERT_LT(gain3 / gain4, 2.6);

  // the small validator gets the coins it lacks (none of its coins were paid out: they are its stake)
  ASSERT_EQ(sim.withdrawn.count(17), 0);
  pos::block_body more;
  more.deposits.push_back(sim.make_deposit(19, stake - c.min_deposit_amount));
  ASSERT_TRUE(sim.step(everyone, more)) << sim.err;
  const uint64_t deposit_epoch = sim.epoch();
  ASSERT_TRUE(sim.run_to_end_of_epoch(deposit_epoch + 12)) << sim.err;
  ASSERT_EQ(sim.head.validators()[17].staked, stake);
  ASSERT_EQ(sim.head.validators()[17].effective_balance, stake);
  ASSERT_TRUE(sim.head.validators()[17].is_active(sim.epoch()));
  // (what it is paid is what it earned)
  ASSERT_GE(sim.head.balances[17], stake);
  ASSERT_EQ(pos::get_active_validator_indices(sim.head, sim.epoch()).size(), 18);
}

TEST(pos_state, a_stake_above_the_largest_is_paid_back)
{
  simulation sim(16, true, ranged_stakes(pos::test_config()));
  const pos::config &c = sim.c;
  std::vector<pos::deposit> deposits;
  for (size_t i = 0; i < 15; ++i)
    deposits.push_back(sim.make_deposit(i, c.min_activation_balance));
  const uint64_t extra = 7 * c.effective_balance_increment + 5;
  deposits.push_back(sim.make_deposit(15, c.max_effective_balance + extra));
  sim.start(deposits);
  ASSERT_EQ(sim.head.balances[15], c.max_effective_balance + extra);
  ASSERT_TRUE(sim.step()) << sim.err;
  // the first block pays the part above the largest stake back
  ASSERT_EQ(sim.withdrawn[15], extra);
  ASSERT_EQ(sim.head.validators()[15].effective_balance, c.max_effective_balance);
  // a later deposit for the same validator cannot lift its stake either
  ASSERT_TRUE(sim.run_to_slot(5)) << sim.err;
  pos::block_body body;
  body.deposits.push_back(sim.make_deposit(15, c.min_deposit_amount));
  ASSERT_TRUE(sim.step(everyone, body)) << sim.err;
  ASSERT_TRUE(sim.run_to_end_of_epoch(5)) << sim.err;
  ASSERT_EQ(sim.head.validators()[15].staked, c.max_effective_balance);
  ASSERT_EQ(sim.head.validators()[15].effective_balance, c.max_effective_balance);
  ASSERT_GE(sim.withdrawn[15], extra + c.min_deposit_amount);
  // the validator with the large stake (ten full stakes) proposes far more blocks than any other
  std::map<uint64_t, size_t> proposed;
  for (const sim_block &b: sim.blocks)
    ++proposed[b.info.proposer_index];
  for (const auto &e: proposed)
    if (e.first != 15)
      ASSERT_GT(proposed[15], 3 * e.second) << e.first;
}

// The rules of the public networks: one stake size. No other amount can be listed as a deposit, and a
// second deposit to a validator does not lift its stake: the block that counts it in pays it back.
TEST(pos_state, every_validator_has_one_stake)
{
  for (const pos::config &rules: {untaxed(pos::test_config()), untaxed(pos::mainnet_config())})
  {
    simulation sim(20, false, rules);
    const pos::config &c = sim.c;
    const uint64_t stake = c.min_activation_balance;
    ASSERT_EQ(c.min_deposit_amount, stake);
    ASSERT_EQ(c.max_deposit_amount, stake);
    ASSERT_EQ(c.max_effective_balance, stake);
    sim.start(16, stake);
    for (size_t i = 0; i < 16; ++i)
    {
      ASSERT_EQ(sim.head.validators()[i].staked, stake) << i;
      ASSERT_EQ(sim.head.validators()[i].effective_balance, stake) << i;
    }
    ASSERT_TRUE(sim.run_to_slot(4)) << sim.err;

    // no block can list a deposit of another amount, for a new validator or for one that there is
    for (const uint64_t amount: {(uint64_t)1, stake / 10, stake / 2, stake - 1, stake + 1, stake + c.effective_balance_increment, 2 * stake, 10 * stake, std::numeric_limits<uint64_t>::max()})
      for (const size_t key: {(size_t)16, (size_t)3})
      {
        pos::block_body other;
        other.deposits.push_back(sim.make_deposit(key, amount));
        sim_block bad;
        ASSERT_FALSE(sim.make_block(sim.head, sim.slot + 1, other, bad)) << amount << " for " << key;
        // (and not behind a deposit that is one)
        other.deposits.insert(other.deposits.begin(), sim.make_deposit(17, stake));
        ASSERT_FALSE(sim.make_block(sim.head, sim.slot + 1, other, bad)) << amount << " for " << key;
      }

    // in the block of slot 5: a new validator, and a second stake for validator 3
    pos::block_body body;
    body.deposits.push_back(sim.make_deposit(16, stake));
    body.deposits.push_back(sim.make_deposit(3, stake));
    ASSERT_TRUE(sim.step(everyone, body)) << sim.err;
    ASSERT_EQ(sim.head.pending_deposits.size(), 2);
    const uint64_t supply = sim.head.genesis_supply;

    // the new validator comes into the registry with one stake, and gets its first epoch
    const auto registered = [&sim]() { return sim.head.validators().size() == 17; };
    while (!registered() && sim.epoch() < 12)
      ASSERT_TRUE(sim.step()) << sim.err;
    ASSERT_TRUE(registered());
    ASSERT_EQ(sim.head.validators()[16].pubkey, sim.pks[16]);
    ASSERT_EQ(sim.head.validators()[16].staked, stake);
    ASSERT_EQ(sim.head.validators()[16].effective_balance, stake);
    ASSERT_EQ(sim.head.balances[16], stake);

    // the second stake of validator 3: its turn comes an epoch later. The epoch counts it in, and the first
    // block of the epoch pays out what is above the one stake, which is all of it.
    const uint64_t before = sim.withdrawn.count(3) ? sim.withdrawn[3] : 0;
    while (!sim.head.pending_deposits.empty() && sim.epoch() < 14)
      ASSERT_TRUE(sim.step()) << sim.err;
    ASSERT_TRUE(sim.head.pending_deposits.empty());
    ASSERT_EQ(sim.head.validators()[3].staked, stake);
    ASSERT_EQ(sim.head.validators()[3].effective_balance, stake);
    ASSERT_GE(sim.withdrawn[3], before + stake);
    ASSERT_LT(sim.head.balances[3], stake + c.min_partial_withdrawal + c.effective_balance_increment);
    // it counts and earns as every other validator
    ASSERT_EQ(pos::get_base_reward(sim.head, 3, c), pos::get_base_reward(sim.head, 4, c));
    ASSERT_EQ(pos::get_base_reward(sim.head, 3, c), base_reward(c, stake));

    // the new validator becomes active, and every active validator counts the same
    const uint64_t first_epoch_seen = sim.epoch();
    while (!sim.head.validators()[16].is_active(sim.epoch()) && sim.epoch() < first_epoch_seen + 12)
      ASSERT_TRUE(sim.step()) << sim.err;
    ASSERT_TRUE(sim.head.validators()[16].is_active(sim.epoch()));
    ASSERT_EQ(pos::get_active_validator_indices(sim.head, sim.epoch()).size(), 17);
    ASSERT_EQ(pos::get_total_active_balance(sim.head, c), 17 * stake);
    for (size_t i = 0; i < 17; ++i)
      ASSERT_EQ(sim.head.validators()[i].effective_balance, stake) << i;
    // no coin was made or lost by the two deposits (deposits are coins of the chain that move in)
    ASSERT_EQ(sim.head.genesis_supply, supply);
  }
}

TEST(pos_state, a_validator_leaves_and_gets_its_coins_back)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  const uint64_t stake = c.min_activation_balance;
  ASSERT_TRUE(sim.run_to_slot(10)) << sim.err;
  const uint64_t leaver = 2;
  pos::signed_voluntary_exit exit;
  exit.message.epoch = c.shard_committee_period;
  exit.message.validator_index = leaver;
  ASSERT_TRUE(pos::bls::sign(sim.sks[leaver], pos::voluntary_exit_signing_root(exit.message, c, sim.head.genesis_root), exit.signature));
  std::string err;
  // too early: a validator has to serve a while before it may leave
  {
    pos::state s = sim.head;
    ASSERT_FALSE(pos::process_voluntary_exit(s, exit, c, true, err));
    pos::block_body body;
    body.voluntary_exits.push_back(exit);
    sim_block bad;
    ASSERT_FALSE(sim.make_block(sim.head, sim.slot + 1, body, bad));
  }
  ASSERT_TRUE(sim.run_to_slot(c.start_slot_at_epoch(c.shard_committee_period) + 1)) << sim.err;
  const auto refused = [&](const std::function<void(pos::signed_voluntary_exit&)> &change) {
    pos::signed_voluntary_exit e = exit;
    change(e);
    pos::state s = sim.head;
    return !pos::process_voluntary_exit(s, e, c, true, err);
  };
  ASSERT_FALSE(refused([](pos::signed_voluntary_exit&) {})) << err;
  ASSERT_TRUE(refused([](pos::signed_voluntary_exit &e) { e.signature.data[0] ^= 1; }));
  ASSERT_TRUE(refused([](pos::signed_voluntary_exit &e) { e.message.validator_index = 3; }));      // signed by another validator
  ASSERT_TRUE(refused([](pos::signed_voluntary_exit &e) { e.message.validator_index = 300; }));
  ASSERT_TRUE(refused([](pos::signed_voluntary_exit &e) { e.message.epoch += 1; }));               // another signed text
  {
    // an exit that is signed for a later epoch is not valid before it
    pos::signed_voluntary_exit later = exit;
    later.message.epoch = sim.epoch() + 1;
    ASSERT_TRUE(pos::bls::sign(sim.sks[leaver], pos::voluntary_exit_signing_root(later.message, c, sim.head.genesis_root), later.signature));
    pos::state s = sim.head;
    ASSERT_FALSE(pos::process_voluntary_exit(s, later, c, true, err));
  }

  pos::block_body body;
  body.voluntary_exits.push_back(exit);
  ASSERT_TRUE(sim.step(everyone, body)) << sim.err;
  const uint64_t exit_epoch = c.activation_exit_epoch(sim.epoch());
  ASSERT_EQ(sim.head.validators()[leaver].exit_epoch, exit_epoch);
  ASSERT_EQ(sim.head.validators()[leaver].withdrawable_epoch, exit_epoch + c.min_validator_withdrawability_delay);
  ASSERT_FALSE(sim.head.validators()[leaver].slashed);
  // leaving twice is not possible
  ASSERT_TRUE(refused([](pos::signed_voluntary_exit&) {}));
  // until its last epoch is over the validator has its duties, and is paid for them
  ASSERT_TRUE(sim.run_to_end_of_epoch(exit_epoch - 1)) << sim.err;
  ASSERT_TRUE(sim.head.validators()[leaver].is_active(sim.epoch()));
  ASSERT_TRUE(sim.run_to_end_of_epoch(exit_epoch)) << sim.err;
  ASSERT_FALSE(sim.head.validators()[leaver].is_active(sim.epoch()));
  ASSERT_EQ(pos::get_active_validator_indices(sim.head, sim.epoch()).size(), 15);
  ASSERT_GE(sim.head.balances[leaver], stake);
  const uint64_t paid_out_before = sim.withdrawn[leaver];
  // when the waiting time is over the whole balance is paid out
  ASSERT_TRUE(sim.run_to_end_of_epoch(exit_epoch + c.min_validator_withdrawability_delay)) << sim.err;
  ASSERT_EQ(sim.head.balances[leaver], 0);
  ASSERT_GE(sim.withdrawn[leaver] - paid_out_before, stake);
  ASSERT_EQ(all_coins(sim), u128(16 * stake) * c.fraction_denominator() + exact_rewards(sim.head, c));
  // the others go on and finalize
  ASSERT_TRUE(sim.run_to_end_of_epoch(sim.epoch() + 3)) << sim.err;
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch + 2, sim.epoch());
  ASSERT_EQ(sim.head.balances[leaver], 0);
}

// The waiting times of the main network: a validator can leave after 3,072 epochs (27 hours 18
// minutes), keeps its duties for five more, and has its coins 3,072 epochs after that. No
// signatures here: the run is more than two days of slots.
TEST(pos_state, mainnet_rules_a_validator_leaves_after_27_hours)
{
  simulation sim(5, false, pos::mainnet_config());
  const pos::config &c = sim.c;
  ASSERT_EQ(c.shard_committee_period, 3072);
  ASSERT_EQ(c.min_validator_withdrawability_delay, 3072);
  const uint64_t stake = c.min_activation_balance;
  sim.start(5, stake);
  const uint64_t leaver = 3;
  std::string err;
  const auto exit_for_epoch = [&](uint64_t epoch) {
    pos::signed_voluntary_exit e;
    e.message.epoch = epoch;
    e.message.validator_index = leaver;
    memset(e.signature.data, 0, sizeof(e.signature.data));
    return e;
  };
  // in the last slot of epoch 3071 it is too early
  ASSERT_TRUE(sim.run_to_end_of_epoch(3071)) << sim.err;
  {
    pos::state s = sim.head;
    ASSERT_FALSE(pos::process_voluntary_exit(s, exit_for_epoch(3071), c, false, err));
  }
  // in the first slot of epoch 3072 the exit is taken
  pos::block_body body;
  body.voluntary_exits.push_back(exit_for_epoch(3072));
  ASSERT_TRUE(sim.step(everyone, body)) << sim.err;
  ASSERT_EQ(sim.epoch(), 3072);
  ASSERT_EQ(sim.head.validators()[leaver].exit_epoch, 3077);
  ASSERT_EQ(sim.head.validators()[leaver].withdrawable_epoch, 3077 + 3072);
  // duties until the end of epoch 3076
  ASSERT_TRUE(sim.run_to_end_of_epoch(3076)) << sim.err;
  ASSERT_TRUE(sim.head.validators()[leaver].is_active(sim.epoch()));
  ASSERT_TRUE(sim.run_to_end_of_epoch(3077)) << sim.err;
  ASSERT_FALSE(sim.head.validators()[leaver].is_active(sim.epoch()));
  ASSERT_EQ(pos::get_active_validator_indices(sim.head, sim.epoch()).size(), 4);
  // it had its payouts of rewards while it served; the coins stay until epoch 6149 and are paid out then, all of them
  ASSERT_GE(sim.withdrawn[leaver], c.min_partial_withdrawal);
  ASSERT_TRUE(sim.run_to_end_of_epoch(6148)) << sim.err;
  ASSERT_GE(sim.head.balances[leaver], stake);
  const uint64_t paid_out_before = sim.withdrawn[leaver];
  ASSERT_TRUE(sim.run_to_end_of_epoch(6149)) << sim.err;
  ASSERT_EQ(sim.head.balances[leaver], 0);
  ASSERT_GE(sim.withdrawn[leaver] - paid_out_before, stake);
  ASSERT_EQ(all_coins(sim), u128(5 * stake) * c.fraction_denominator() + exact_rewards(sim.head, c));
  // the other four went on without an empty slot and finalize
  ASSERT_EQ(sim.empty_slots, 0);
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 6147);
}

TEST(pos_state, many_validators_leave_through_a_queue)
{
  simulation sim(32, false);
  const pos::config &c = sim.c;
  sim.start(32, c.min_activation_balance);
  ASSERT_TRUE(sim.run_to_slot(c.start_slot_at_epoch(c.shard_committee_period))) << sim.err;
  // ten validators ask to leave in one block; an epoch lets one full stake go
  pos::block_body body;
  for (uint64_t i = 0; i < 10; ++i)
  {
    pos::signed_voluntary_exit exit;
    exit.message.epoch = c.shard_committee_period;
    exit.message.validator_index = i;
    memset(exit.signature.data, 0, sizeof(exit.signature.data));
    body.voluntary_exits.push_back(exit);
  }
  ASSERT_TRUE(sim.step(everyone, body)) << sim.err;
  const uint64_t first = c.activation_exit_epoch(sim.epoch());
  ASSERT_EQ(pos::get_activation_exit_churn_limit(sim.head, c), c.min_activation_balance);
  for (uint64_t i = 0; i < 10; ++i)
    ASSERT_EQ(sim.head.validators()[i].exit_epoch, first + i) << i;
  ASSERT_EQ(sim.head.earliest_exit_epoch, first + 9);
  // more than a block may carry
  body.voluntary_exits.clear();
  for (uint64_t i = 10; i < 10 + c.max_voluntary_exits + 1; ++i)
  {
    pos::signed_voluntary_exit exit;
    exit.message.epoch = c.shard_committee_period;
    exit.message.validator_index = i;
    memset(exit.signature.data, 0, sizeof(exit.signature.data));
    body.voluntary_exits.push_back(exit);
  }
  sim_block bad;
  ASSERT_FALSE(sim.make_block(sim.head, sim.slot + 1, body, bad));
  ASSERT_TRUE(sim.run_to_end_of_epoch(first + 9 + c.min_validator_withdrawability_delay)) << sim.err;
  for (uint64_t i = 0; i < 10; ++i)
    ASSERT_EQ(sim.head.balances[i], 0) << i;
  ASSERT_EQ(pos::get_active_validator_indices(sim.head, sim.epoch()).size(), 22);
}

//---------------------------------------------------------------------------
// The network tax on the coins at stake.

TEST(pos_state, every_balance_pays_the_network_tax_of_an_epoch)
{
  // (with a range of deposit amounts, for balances of every size)
  for (const pos::config &c: {ranged_stakes(pos::mainnet_config()), ranged_stakes(pos::test_config())})
  {
    ASSERT_EQ(c.tax_rate_per_trillion, 3359);
    ASSERT_EQ(c.seconds_per_epoch(), 32);
    // the share that the 32 seconds of an epoch leave: floor((1 - 0.000000003359)^32 * 2^64)
    const pos::tax_factor f = pos::tax_factor_after(c.seconds_per_epoch(), c.tax_rate_per_trillion);
    boost::multiprecision::cpp_int power = 1, scale = 1;
    for (int i = 0; i < 32; ++i)
    {
      power *= UINT64_C(1000000000000) - 3359;
      scale *= UINT64_C(1000000000000);
    }
    ASSERT_EQ(boost::multiprecision::cpp_int((uint64_t)f), (power << 64) / scale);
    ASSERT_EQ((uint64_t)f, UINT64_C(18446742090906027854));
    ASSERT_EQ((uint64_t)(f >> 64), 0);

    const uint64_t d = c.fraction_denominator();
    simulation sim(8, false, c);
    std::vector<pos::deposit> deposits;
    for (size_t i = 0; i < 5; ++i)
      deposits.push_back(sim.make_deposit(i, c.min_activation_balance));
    deposits.push_back(sim.make_deposit(5, c.max_effective_balance));
    deposits.push_back(sim.make_deposit(6, c.min_deposit_amount));          // too small to be active
    deposits.push_back(sim.make_deposit(7, c.min_activation_balance));
    sim.start(deposits);
    pos::state s = sim.head;
    ASSERT_FALSE(s.validators()[6].is_active(0));
    // balances of every kind: with a fraction of an atomic unit, nothing, a single unit of the
    // fraction, one atomic unit and a bit
    s.balance_fractions[0] = 1;
    s.balance_fractions[2] = d - 1;
    s.balances[3] = 0;
    s.balances[4] = 0;
    s.balance_fractions[4] = 1;
    s.balances[7] = 1;
    s.balance_fractions[7] = 12345;
    // (and something that is owed from before)
    s.stake_tax = 3;
    s.stake_tax_fraction = d - 5;

    const pos::state before = s;
    pos::state expected = s;
    tax_balances(expected, c);
    pos::process_stake_tax(s, c);
    // every balance has what the rule leaves it, the mother wallet is owed the rest, and nothing
    // else has changed
    ASSERT_EQ(s.root(), expected.root());
    u128 lost = 0;
    for (size_t i = 0; i < 8; ++i)
    {
      ASSERT_EQ(held(s, i, c), after_tax(held(before, i, c), 32, c)) << i;
      ASSERT_LE(held(s, i, c), held(before, i, c)) << i;
      lost += held(before, i, c) - held(s, i, c);
      ASSERT_EQ(s.validators()[i].staked, before.validators()[i].staked);
      ASSERT_EQ(s.validators()[i].effective_balance, before.validators()[i].effective_balance);
    }
    ASSERT_EQ(tax_owed(s, c), tax_owed(before, c) + lost);
    ASSERT_EQ(s.stake_tax_paid, 0);
    ASSERT_EQ(s.rewards_paid, 0);
    // a full stake of 10 coins pays 1.07 atomic units an epoch, the largest stake ten times and
    // the smallest deposit, which is not active, a tenth of that
    ASSERT_EQ(held(before, 1, c) - held(s, 1, c), u128(UINT64_C(121571542658)));
    ASSERT_EQ(s.balances[1], c.min_activation_balance - 2);
    ASSERT_EQ(held(before, 5, c) - held(s, 5, c), u128(UINT64_C(1215715426579)));
    ASSERT_EQ(held(before, 6, c) - held(s, 6, c), u128(UINT64_C(12157154266)));
    // nothing comes of nothing, and what is left of a balance is rounded down to a unit of the fraction
    ASSERT_EQ(held(s, 3, c), 0);
    ASSERT_EQ(held(before, 4, c), 1);
    ASSERT_EQ(held(s, 4, c), 0);

    // epoch after epoch the tax compounds
    for (int e = 0; e < 5; ++e)
    {
      tax_balances(expected, c);
      pos::process_stake_tax(s, c);
      ASSERT_EQ(s.root(), expected.root()) << e;
    }
    // six epochs leave what 192 seconds leave, but for a unit of the fraction for each rounding
    const u128 direct = after_tax(held(before, 1, c), 6 * 32, c);
    ASSERT_LE(held(s, 1, c), direct + 1);
    ASSERT_LT(direct, held(s, 1, c) + 7);

    // without a tax rate nothing is taken
    pos::state same = before;
    pos::process_stake_tax(same, untaxed(c));
    ASSERT_EQ(same.root(), before.root());
  }
}

// A year of epochs under the rules of the main network: of a stake that earns nothing 89.94 % is
// left, as of coins in a wallet.
TEST(pos_state, a_stake_that_earns_nothing_loses_a_tenth_in_a_year)
{
  const pos::config c = ranged_stakes(pos::mainnet_config());
  const uint64_t d = c.fraction_denominator();
  simulation sim(2, false, c);
  std::vector<pos::deposit> deposits;
  deposits.push_back(sim.make_deposit(0, c.min_activation_balance));
  deposits.push_back(sim.make_deposit(1, c.max_effective_balance));
  sim.start(deposits);
  pos::state s = sim.head;
  const uint64_t epochs = c.seconds_per_year / c.seconds_per_epoch();
  ASSERT_EQ(epochs, 986175);
  ASSERT_EQ(epochs * c.seconds_per_epoch(), c.seconds_per_year);
  for (uint64_t e = 0; e < epochs; ++e)
    pos::process_stake_tax(s, c);
  // 10 coins and 100 coins
  ASSERT_EQ(s.balances[0], 8994228);
  ASSERT_EQ(s.balance_fractions[0], UINT64_C(77469949916));
  ASSERT_EQ(s.balances[1], 89942286);
  ASSERT_EQ(s.balance_fractions[1], UINT64_C(96089082100));
  // what an output of that age keeps, to the atomic unit: rounding down once an epoch costs less
  // than a unit of the fraction each time
  for (size_t i = 0; i < 2; ++i)
  {
    const u128 direct = after_tax(u128(sim.head.balances[i]) * d, c.seconds_per_year, c);
    ASSERT_EQ((direct / d).convert_to<uint64_t>(), s.balances[i]);
    ASSERT_LE(held(s, i, c), direct);
    ASSERT_LT(direct - held(s, i, c), epochs);
  }
  // and the mother wallet is owed the rest, all of it: 11.06 of the 110 coins
  ASSERT_EQ(s.stake_tax, 11063484);
  ASSERT_EQ(s.stake_tax_fraction, UINT64_C(52645844784));
  ASSERT_EQ(tax_owed(s, c) + held(s, 0, c) + held(s, 1, c), u128(c.min_activation_balance + c.max_effective_balance) * d);
}

TEST(pos_state, the_tax_on_the_stakes_goes_to_the_mother_wallet)
{
  // two chains of the same validators, one of them without the tax
  simulation sim(16), plain(16, true, untaxed(pos::test_config()));
  const pos::config &c = sim.c;
  const uint64_t stake = c.min_activation_balance;
  const uint64_t d = c.fraction_denominator();
  ASSERT_EQ(c.min_partial_withdrawal, 5);
  sim.start(16, stake);
  plain.start(16, stake);
  ASSERT_EQ(tax_owed(sim.head, c), 0);
  ASSERT_EQ(sim.head.stake_tax_paid, 0);

  // The step into the next epoch takes the tax of an epoch from every balance, before the rewards
  // of the epoch are credited, and does nothing else that a step without the tax does not do.
  const auto epoch_step_holds = [&sim, &c](std::string &err) {
    pos::state with_tax = sim.head, by_hand = sim.head;
    if (!pos::process_slots(with_tax, sim.head.slot + 1, c, err))
      return false;
    tax_balances(by_hand, c);
    if (!pos::process_slots(by_hand, sim.head.slot + 1, untaxed(c), err))
      return false;
    err = "the state differs from the one worked out by hand";
    return with_tax.root() == by_hand.root();
  };

  // nothing is taken before the first epoch is over
  ASSERT_TRUE(sim.run_to_end_of_epoch(0)) << sim.err;
  ASSERT_EQ(tax_owed(sim.head, c), 0);
  ASSERT_EQ(sim.stake_tax_paid, 0);
  ASSERT_EQ(pos::get_expected_stake_tax_payout(sim.head, c), 0);
  std::string err;
  ASSERT_TRUE(epoch_step_holds(err)) << err;
  // 16 balances of 10 coins (and what their blocks have earned): 17.2 atomic units
  ASSERT_TRUE(sim.step()) << sim.err;
  ASSERT_EQ(sim.blocks.back().info.slot, c.start_slot_at_epoch(1));
  // the first block of the epoch has paid out the whole atomic units, which are worth an output here
  ASSERT_EQ(sim.blocks.back().payouts.stake_tax, 17);
  ASSERT_EQ(sim.head.stake_tax, 0);
  ASSERT_GT(sim.head.stake_tax_fraction, 0);
  ASSERT_EQ(sim.head.stake_tax_paid, 17);
  ASSERT_EQ(sim.stake_tax_paid, 17);
  // (a balance that has not earned yet is a little below its stake now, and still counts in full)
  for (size_t i = 0; i < 16; ++i)
  {
    ASSERT_GE(sim.head.balances[i], stake - 2);
    ASSERT_EQ(sim.head.validators()[i].effective_balance, stake);
  }

  for (uint64_t e = 1; e < 8; ++e)
  {
    ASSERT_TRUE(sim.run_to_end_of_epoch(e)) << sim.err;
    // nothing more is owed in whole atomic units until the epoch is over
    ASSERT_EQ(sim.head.stake_tax, 0);
    ASSERT_TRUE(epoch_step_holds(err)) << err << " at the end of epoch " << e;
  }
  ASSERT_TRUE(plain.run_to_end_of_epoch(7)) << plain.err;
  ASSERT_EQ(sim.empty_slots, 0);
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch, 5);

  // the first block of every epoch pays out what the epoch before has gathered, and no other block does
  uint64_t paid = 0, payouts = 0;
  for (const sim_block &b: sim.blocks)
  {
    if (b.info.slot % c.slots_per_epoch != 0)
    {
      ASSERT_EQ(b.payouts.stake_tax, 0) << b.info.slot;
      continue;
    }
    ASSERT_GE(b.payouts.stake_tax, 17) << b.info.slot;
    ASSERT_LE(b.payouts.stake_tax, 18) << b.info.slot;
    paid += b.payouts.stake_tax;
    ++payouts;
  }
  ASSERT_EQ(payouts, 7);
  ASSERT_EQ(paid, sim.head.stake_tax_paid);
  ASSERT_EQ(paid, sim.stake_tax_paid);
  ASSERT_LT(sim.head.stake_tax_fraction, d);

  // No coin is lost or made. The rewards are the same with the tax and without it, to the unit of
  // the fraction (the two chains have the same blocks with the same votes), and what the taxed
  // validators hold and were paid less is what the mother wallet was paid and is owed.
  ASSERT_EQ(sim.blocks.size(), plain.blocks.size());
  ASSERT_EQ(exact_rewards(sim.head, c), exact_rewards(plain.head, c));
  ASSERT_GT(exact_rewards(sim.head, c), 0);
  ASSERT_EQ(all_coins(sim), u128(16 * stake) * d + exact_rewards(sim.head, c));
  ASSERT_EQ(all_coins(plain), u128(16 * stake) * d + exact_rewards(plain.head, c));
  ASSERT_EQ(tax_owed(plain.head, c), 0);
  ASSERT_EQ(plain.stake_tax_paid, 0);
  u128 less = 0;
  for (size_t i = 0; i < 16; ++i)
  {
    const u128 with_tax = held(sim.head, i, c) + u128(sim.withdrawn[i]) * d, without = held(plain.head, i, c) + u128(plain.withdrawn[i]) * d;
    ASSERT_LT(with_tax, without) << i;
    // seven epochs' tax of about 1.07 atomic units on each
    ASSERT_GT(without - with_tax, u128(7) * d) << i;
    ASSERT_LT(without - with_tax, u128(8) * d) << i;
    less += without - with_tax;
    // rewards are still paid out, and the stake is whole again by now
    ASSERT_GT(sim.withdrawn[i], 0) << i;
    ASSERT_GE(sim.head.balances[i], stake) << i;
    ASSERT_EQ(sim.head.validators()[i].staked, stake);
    ASSERT_EQ(sim.head.validators()[i].effective_balance, stake);
  }
  ASSERT_EQ(less, tax_owed(sim.head, c) + u128(sim.stake_tax_paid) * d);
}

// With penalties and with the tax: the count of the rewards is the sum of the rewards, not what
// the balances happen to show in whole atomic units.
TEST(pos_state, rewards_are_counted_exactly_under_penalties_and_the_tax)
{
  const index_filter online = [](uint64_t index) { return index % 4 != 3; };
  simulation sim(16, false), plain(16, false, untaxed(pos::test_config()));
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance, online);
  plain.start(16, c.min_activation_balance, online);
  ASSERT_TRUE(sim.run_to_end_of_epoch(12, online)) << sim.err;
  ASSERT_TRUE(plain.run_to_end_of_epoch(12, online)) << plain.err;
  ASSERT_GT(sim.empty_slots, 0);
  ASSERT_EQ(sim.blocks.size(), plain.blocks.size());
  // those that were offline have lost to the penalties in both chains, more than to the tax
  ASSERT_LT(plain.head.balances[3], c.min_activation_balance - 100);
  ASSERT_LT(sim.head.balances[3], plain.head.balances[3]);
  // the same votes have earned the same in both
  ASSERT_GT(exact_rewards(plain.head, c), 0);
  ASSERT_EQ(exact_rewards(sim.head, c), exact_rewards(plain.head, c));
  ASSERT_GT(tax_owed(sim.head, c) + u128(sim.stake_tax_paid) * c.fraction_denominator(), 0);
}

// The numbers of the main network: the tax of the 5 validators that it starts with is paid out once
// it has gathered to 0.05 coins, as a validator's rewards are. With stakes of 100 coins (a range of
// stakes in place of the one stake size, which makes the run ten times shorter) that takes a little
// more than eight hours. No signatures here: the run is that long.
TEST(pos_state, mainnet_rules_the_tax_on_the_stakes_is_paid_out_from_a_twentieth_of_a_coin)
{
  simulation sim(5, false, ranged_stakes(pos::mainnet_config()));
  const pos::config &c = sim.c;
  const uint64_t d = c.fraction_denominator();
  const uint64_t stake = c.max_effective_balance;
  ASSERT_EQ(stake, UINT64_C(100000000));
  ASSERT_EQ(c.min_partial_withdrawal, UINT64_C(50000));
  sim.start(5, stake);
  // 5 x 10.75 atomic units an epoch: 931 epochs
  uint64_t e = 0;
  while (sim.stake_tax_paid == 0 && e < 960)
  {
    ASSERT_TRUE(sim.run_to_end_of_epoch(e)) << sim.err;
    ASSERT_EQ(sim.stake_tax_paid, 0);
    ASSERT_LT(sim.head.stake_tax, c.min_partial_withdrawal);
    ASSERT_EQ(pos::get_expected_stake_tax_payout(sim.head, c), 0);
    // the first block of the next epoch
    ASSERT_TRUE(sim.step()) << sim.err;
    ++e;
  }
  ASSERT_EQ(sim.empty_slots, 0);
  ASSERT_GE(e, 925);
  ASSERT_LE(e, 932);
  const sim_block &b = sim.blocks.back();
  ASSERT_EQ(b.info.slot, c.start_slot_at_epoch(e));
  ASSERT_GE(b.payouts.stake_tax, c.min_partial_withdrawal);
  ASSERT_LT(b.payouts.stake_tax, c.min_partial_withdrawal + 55);
  ASSERT_EQ(sim.head.stake_tax, 0);
  ASSERT_EQ(sim.head.stake_tax_paid, b.payouts.stake_tax);
  for (size_t i = 0; i + 1 < sim.blocks.size(); ++i)
    ASSERT_EQ(sim.blocks[i].payouts.stake_tax, 0);
  // the validators have had their payouts of rewards meanwhile, and no coin is lost or made
  ASSERT_GT(sim.total_withdrawn(), 0);
  ASSERT_EQ(all_coins(sim), u128(5 * stake) * d + exact_rewards(sim.head, c));
  for (size_t i = 0; i < 5; ++i)
  {
    ASSERT_EQ(sim.head.validators()[i].effective_balance, stake);
    ASSERT_GE(sim.head.balances[i], stake - 11);
  }
  // what a validator nets: the reward of 202.80 atomic units an epoch less the tax of 10.75
  ASSERT_EQ(base_reward(c, stake), 202);
}

TEST(pos_state, a_deposit_pays_the_network_tax_for_the_time_that_it_waits)
{
  simulation sim(20, true, ranged_stakes(pos::test_config()));
  const pos::config &c = sim.c;
  const uint64_t d = c.fraction_denominator();
  sim.start(16, c.min_activation_balance);
  const uint64_t stake = c.min_activation_balance;
  ASSERT_TRUE(sim.run_to_slot(4)) << sim.err;
  // in the block of slot 5: a new validator, more stake for validator 3, a deposit that nobody
  // signed properly, and the first coin of a stake that comes in two parts
  pos::block_body body;
  body.deposits.push_back(sim.make_deposit(16, stake));
  body.deposits.push_back(sim.make_deposit(3, stake));
  pos::deposit forged = sim.make_deposit(17, stake);
  forged.signature = sim.make_deposit(18, stake).signature;
  body.deposits.push_back(forged);
  body.deposits.push_back(sim.make_deposit(19, c.min_deposit_amount));
  ASSERT_TRUE(sim.step(everyone, body)) << sim.err;
  ASSERT_TRUE(sim.run_to_end_of_epoch(3)) << sim.err;
  // the deposits wait as they came
  ASSERT_EQ(sim.head.pending_deposits.size(), 4);
  ASSERT_EQ(sim.head.pending_deposits[0].amount, stake);
  ASSERT_EQ(sim.head.pending_deposits[0].slot, 5);
  ASSERT_EQ(sim.head.pending_deposits[3].amount, c.min_deposit_amount);

  // The step into the next epoch, with what a deposit of `amount` that is credited to the validator
  // `index` in it pays for having waited since slot 5: all else is as without the tax on deposits.
  const auto epoch_step_holds = [&sim, &c, d](uint64_t index, uint64_t amount, std::string &err) {
    pos::state with_tax = sim.head, by_hand = sim.head;
    if (!pos::process_slots(with_tax, sim.head.slot + 1, c, err))
      return false;
    tax_balances(by_hand, c);
    if (!pos::process_slots(by_hand, sim.head.slot + 1, untaxed(c), err))
      return false;
    if (amount > 0)
    {
      const uint64_t waited = (sim.head.slot + 1 - 5) * c.seconds_per_slot;
      const u128 deposited = u128(amount) * d, credited = after_tax(deposited, waited, c);
      const u128 balance = held(by_hand, index, c) - deposited + credited, owed = tax_owed(by_hand, c) + deposited - credited;
      by_hand.balances[index] = (balance / d).convert_to<uint64_t>();
      by_hand.balance_fractions[index] = (balance % d).convert_to<uint64_t>();
      by_hand.stake_tax = (owed / d).convert_to<uint64_t>();
      by_hand.stake_tax_fraction = (owed % d).convert_to<uint64_t>();
    }
    err = "the state differs from the one worked out by hand";
    return with_tax.root() == by_hand.root();
  };

  // The new validator's deposit is credited at the end of epoch 3: it has waited 27 slots of 4
  // seconds, which cost 10 coins 3.6 atomic units.
  std::string err;
  ASSERT_TRUE(epoch_step_holds(16, stake, err)) << err;
  ASSERT_TRUE(sim.step()) << sim.err;
  ASSERT_EQ(sim.head.pending_deposits.size(), 3);
  ASSERT_EQ(sim.head.validators().size(), 17);
  {
    const pos::validator &added = sim.head.validators()[16];
    ASSERT_EQ(added.pubkey, sim.pks[16]);
    ASSERT_EQ(sim.head.balances[16], stake - 4);
    ASSERT_EQ(sim.head.balance_fractions[16], UINT64_C(42105849501));
    // the stake is what was deposited, and it counts in full
    ASSERT_EQ(added.staked, stake);
    ASSERT_EQ(added.effective_balance, stake);
    ASSERT_EQ(added.activation_eligibility_epoch, pos::FAR_FUTURE_EPOCH);
  }
  // an epoch later the deposit for validator 3: 35 slots, 4.7 atomic units
  ASSERT_TRUE(sim.run_to_end_of_epoch(4)) << sim.err;
  const u128 before_3 = held(sim.head, 3, c);
  ASSERT_TRUE(epoch_step_holds(3, stake, err)) << err;
  ASSERT_TRUE(sim.step()) << sim.err;
  ASSERT_EQ(sim.head.pending_deposits.size(), 2);
  ASSERT_EQ(sim.head.validators()[3].staked, 2 * stake);
  ASSERT_GT(held(sim.head, 3, c), before_3 + u128(stake - 6) * d);
  ASSERT_LT(held(sim.head, 3, c), before_3 + u128(stake + 2 * base_reward(c, stake)) * d);
  // (the new validator takes its turn to become active)
  ASSERT_EQ(sim.head.validators()[16].activation_eligibility_epoch, 5);
  // then the forged one: nobody is credited, and nothing is taken for the mother wallet of what is lost
  ASSERT_TRUE(sim.run_to_end_of_epoch(5)) << sim.err;
  ASSERT_TRUE(epoch_step_holds(0, 0, err)) << err;
  ASSERT_TRUE(sim.step()) << sim.err;
  ASSERT_EQ(sim.head.pending_deposits.size(), 1);
  ASSERT_EQ(sim.head.validators().size(), 17);
  // then the single coin, which makes a validator that is not active
  ASSERT_TRUE(sim.run_to_end_of_epoch(6)) << sim.err;
  ASSERT_TRUE(epoch_step_holds(17, c.min_deposit_amount, err)) << err;
  ASSERT_TRUE(sim.step()) << sim.err;
  ASSERT_TRUE(sim.head.pending_deposits.empty());
  ASSERT_EQ(sim.head.validators().size(), 18);
  ASSERT_EQ(sim.head.validators()[17].pubkey, sim.pks[19]);
  ASSERT_EQ(sim.head.validators()[17].staked, c.min_deposit_amount);
  ASSERT_EQ(sim.head.balances[17], c.min_deposit_amount - 1);

  // The rest of that stake, 9 coins, in the next block. When it is credited the validator has
  // deposited a full stake and holds a little less: the first coin has paid the tax of every
  // epoch since, and both parts for their waiting.
  body = pos::block_body();
  body.deposits.push_back(sim.make_deposit(19, stake - c.min_deposit_amount));
  ASSERT_TRUE(sim.step(everyone, body)) << sim.err;
  uint64_t e = sim.epoch();
  while (!sim.head.pending_deposits.empty() && e < 20)
    ASSERT_TRUE(sim.run_to_end_of_epoch(++e)) << sim.err;
  ASSERT_TRUE(sim.head.pending_deposits.empty());
  {
    const pos::validator &v = sim.head.validators()[17];
    ASSERT_EQ(v.staked, stake);
    ASSERT_LT(sim.head.balances[17], stake);
    ASSERT_GT(sim.head.balances[17], stake - 20);
    // in whole steps of the effective balance that is one step less than a full stake,
    ASSERT_EQ(v.effective_balance, stake - c.effective_balance_increment);
    ASSERT_LT(v.effective_balance, c.min_activation_balance);
  }
  // and the validator takes its turn all the same: what counts is what was deposited
  ASSERT_TRUE(sim.run_to_end_of_epoch(++e)) << sim.err;
  ASSERT_NE(sim.head.validators()[17].activation_eligibility_epoch, pos::FAR_FUTURE_EPOCH);
  uint64_t waited = 0;
  while (!sim.head.validators()[17].is_active(sim.epoch()) && waited++ < 12)
    ASSERT_TRUE(sim.run_to_end_of_epoch(++e)) << sim.err;
  ASSERT_TRUE(sim.head.validators()[17].is_active(sim.epoch()));
  // it earns on what counts of its balance, and both new validators vote with the others
  ASSERT_EQ(pos::get_base_reward(sim.head, 17, c), base_reward(c, stake - c.effective_balance_increment));
  ASSERT_TRUE(sim.head.validators()[16].is_active(sim.epoch()));
  ASSERT_EQ(pos::get_active_validator_indices(sim.head, sim.epoch()).size(), 18);
  const u128 before_17 = held(sim.head, 17, c);
  e += 3;
  ASSERT_TRUE(sim.run_to_end_of_epoch(e)) << sim.err;
  ASSERT_GT(held(sim.head, 17, c), before_17);
  ASSERT_EQ(sim.head.finalized_checkpoint.epoch + 2, sim.epoch());
  // Once what it earns has filled its balance up to the stake, the stake counts in full (see
  // a_stake_counts_in_full_again_once_the_balance_covers_it).
  uint64_t filling = 0;
  while (sim.head.validators()[17].effective_balance < stake && filling++ < 12)
    ASSERT_TRUE(sim.run_to_end_of_epoch(++e)) << sim.err;
  ASSERT_EQ(sim.head.validators()[17].effective_balance, stake);
  ASSERT_EQ(pos::get_base_reward(sim.head, 17, c), base_reward(c, stake));
  // no coin is lost or made but the forged deposit, which is lost as it always was
  ASSERT_EQ(all_coins(sim), u128(16 * stake + stake + stake + stake) * d + exact_rewards(sim.head, c));
}

// Not Ethereum's rule: the stake that counts (the effective balance) returns to its ceiling as soon
// as the balance covers the ceiling. By Ethereum's rule alone the balance has to be a step and a
// quarter above the stake that counts, and at the top it never is: what it holds above the stake
// is paid out long before.
TEST(pos_state, a_stake_counts_in_full_again_once_the_balance_covers_it)
{
  simulation sim(16, false, untaxed(pos::test_config()));
  const pos::config &c = sim.c;
  const uint64_t stake = c.min_activation_balance, step = c.effective_balance_increment;
  ASSERT_EQ(step % 4, 0);
  ASSERT_EQ(c.hysteresis_quotient, 4);
  ASSERT_EQ(c.hysteresis_downward_multiplier, 1);
  ASSERT_EQ(c.hysteresis_upward_multiplier, 5);
  // the amount from which a balance is paid down to the stake is far below a quarter of a step
  ASSERT_LT(pos::mainnet_config().min_partial_withdrawal, pos::mainnet_config().effective_balance_increment / 4);
  sim.start(16, stake);
  ASSERT_TRUE(sim.run_to_end_of_epoch(2)) << sim.err;

  // The step into the next epoch for a validator that is not active, so that nothing but this rule
  // touches it (no tax in these rules): with `staked` deposited, `counted` of it counting and
  // `balance` in its balance, what counts afterwards.
  const auto counts_after = [&sim, &c](uint64_t staked, uint64_t counted, uint64_t balance) -> uint64_t {
    pos::state s = sim.head;
    pos::validator &v = s.validators_mut()[5];
    v.activation_eligibility_epoch = pos::FAR_FUTURE_EPOCH;
    v.activation_epoch = pos::FAR_FUTURE_EPOCH;
    v.staked = staked;
    v.effective_balance = counted;
    s.balances[5] = balance;
    s.balance_fractions[5] = 0;
    std::string err;
    if (!pos::process_slots(s, s.slot + 1, c, err) || s.balances[5] != balance)
      return UINT64_MAX;
    return s.validators()[5].effective_balance;
  };

  // down, by Ethereum's rule: a quarter of a step below what counts is still enough, one atomic unit less is not
  ASSERT_EQ(counts_after(stake, stake, stake - step / 4), stake);
  ASSERT_EQ(counts_after(stake, stake, stake - step / 4 - 1), stake - step);
  // up again: not while the balance is below the stake,
  ASSERT_EQ(counts_after(stake, stake - step, stake - 1), stake - step);
  // but as soon as it is the stake (Ethereum's rule would wait for a quarter of a step more),
  ASSERT_EQ(counts_after(stake, stake - step, stake), stake);
  ASSERT_EQ(counts_after(stake, stake - step, stake + step / 4), stake);
  ASSERT_EQ(counts_after(stake, stake - 5 * step, stake), stake);
  // and never more than the stake in whole steps, whatever the balance holds
  ASSERT_EQ(counts_after(stake, stake - step, stake + 3 * step), stake);
  ASSERT_EQ(counts_after(stake, stake, stake + 3 * step), stake);
  // a stake that is no whole number of steps counts in whole steps: its balance has to cover those
  ASSERT_EQ(counts_after(stake + step / 2, stake - step, stake - 1), stake - step);
  ASSERT_EQ(counts_after(stake + step / 2, stake - step, stake), stake);
  ASSERT_EQ(counts_after(stake + step / 2, stake, stake + step / 2), stake);
  // below the top Ethereum's rule stands as it is: more counts from a step and a quarter above on
  ASSERT_EQ(counts_after(stake, stake - 3 * step, stake - 2 * step + step / 4), stake - 3 * step);
  ASSERT_EQ(counts_after(stake, stake - 3 * step, stake - 2 * step + step / 4 + 1), stake - 2 * step);
  ASSERT_EQ(counts_after(stake, stake - 3 * step, stake - step), stake - step);
  // the largest stake
  const uint64_t largest = c.max_effective_balance;
  ASSERT_EQ(counts_after(largest, largest - step, largest - 1), largest - step);
  ASSERT_EQ(counts_after(largest, largest - step, largest), largest);
  ASSERT_EQ(counts_after(largest, largest - step, largest + stake), largest);
}

//---------------------------------------------------------------------------
namespace
{
  // feeds a fork choice store the way a node does: the clock first, then a block, then the votes in it
  struct store_driver
  {
    simulation &sim;
    pos::fork_choice fc;
    std::string err;

    explicit store_driver(simulation &sim): sim(sim), fc(sim.c)
    {
      fc.init(sim.head.latest_block_root, std::make_shared<pos::state>(sim.head), GENESIS_TIME * 1000);
    }

    void tick(uint64_t slot, uint64_t into_slot_ms = 0)
    {
      fc.on_tick(fc.slot_start_ms(slot) + into_slot_ms);
    }

    bool add(const sim_block &b)
    {
      if (!fc.on_block(b.info.root, b.info.parent_root, b.info.slot, b.post, err))
        return false;
      for (const pos::attestation &a: b.body->attestations)
        if (fc.on_attestation(a, &b.info.root, err) != pos::fork_choice::vote_result::accepted)
          return false;
      return true;
    }

    // one slot of the simulation, with its block arriving early in the slot
    bool step(const index_filter &online = everyone)
    {
      const size_t n = sim.blocks.size();
      if (!sim.step(online))
      {
        err = sim.err;
        return false;
      }
      tick(sim.slot, 100);
      return sim.blocks.size() == n || add(sim.blocks.back());
    }
  };

  bool root_less(const crypto::hash &a, const crypto::hash &b)
  {
    return memcmp(a.data, b.data, sizeof(a.data)) < 0;
  }
}

TEST(pos_fork_choice, follows_one_chain_to_finality)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  store_driver d(sim);
  ASSERT_EQ(d.fc.get_head(), tag_hash("genesis"));
  ASSERT_EQ(d.fc.current_slot(), 0);
  while (sim.slot < c.start_slot_at_epoch(7) - 1)
  {
    ASSERT_TRUE(d.step()) << d.err;
    ASSERT_EQ(d.fc.current_slot(), sim.slot);
    ASSERT_EQ(d.fc.get_head(), sim.head.latest_block_root);
    // in time and the first of its slot: the block has the proposer's boost
    ASSERT_EQ(d.fc.proposer_boost_root(), sim.head.latest_block_root);
    ASSERT_TRUE(d.fc.get_node(sim.head.latest_block_root)->timely);
  }
  ASSERT_EQ(d.fc.block_count(), 1 + sim.blocks.size());
  // the store knows what the newest state knows
  ASSERT_EQ(d.fc.justified_checkpoint(), sim.head.current_justified_checkpoint);
  ASSERT_EQ(d.fc.finalized_checkpoint(), sim.head.finalized_checkpoint);
  ASSERT_EQ(d.fc.finalized_checkpoint().epoch, 4);
  const crypto::hash head = d.fc.get_head();
  ASSERT_TRUE(d.fc.is_ancestor(head, d.fc.finalized_checkpoint().root));
  ASSERT_TRUE(d.fc.is_ancestor(head, tag_hash("genesis")));
  ASSERT_FALSE(d.fc.is_ancestor(tag_hash("genesis"), head));
  ASSERT_EQ(d.fc.get_ancestor(head, 0), tag_hash("genesis"));
  ASSERT_EQ(d.fc.get_ancestor(head, 9), sim.blocks[8].info.root);
  ASSERT_EQ(d.fc.get_checkpoint_block(head, 4), d.fc.finalized_checkpoint().root);
  // every validator's newest vote is on the chain: the weight of an old block is the whole stake,
  // plus the boost of the newest block (40% of one slot's share of the stake)
  const uint64_t total = 16 * c.min_activation_balance;
  ASSERT_EQ(d.fc.get_weight(d.fc.finalized_checkpoint().root), total + total / c.slots_per_epoch * 40 / 100);
  // a block that leaves the chain before the final block is not taken
  sim_block old_fork;
  ASSERT_TRUE(sim.make_block(*sim.blocks[20].post, sim.slot, pos::block_body(), old_fork, 1)) << sim.err;
  ASSERT_FALSE(d.fc.on_block(old_fork.info.root, old_fork.info.parent_root, old_fork.info.slot, old_fork.post, d.err));
  ASSERT_FALSE(d.fc.has_block(old_fork.info.root));
  // on the next slot's tick the boost is gone; it is the first slot of an epoch, where the store
  // takes over what the blocks of the epoch before have shown: one more epoch is final
  d.tick(sim.slot + 1);
  ASSERT_EQ(d.fc.proposer_boost_root(), crypto::null_hash);
  ASSERT_EQ(d.fc.justified_checkpoint().epoch, 6);
  ASSERT_EQ(d.fc.finalized_checkpoint().epoch, 5);
  ASSERT_EQ(d.fc.get_weight(d.fc.finalized_checkpoint().root), total);
  ASSERT_EQ(d.fc.get_head(), head);

  // (a block on the head that has the boost of its slot and is let go of: see below)
  sim_block boosted;
  ASSERT_TRUE(sim.make_block(sim.head, sim.slot + 1, pos::block_body(), boosted, 1)) << sim.err;
  const uint64_t head_weight = d.fc.get_weight(head);
  d.tick(sim.slot + 1, 100);
  ASSERT_TRUE(d.add(boosted)) << d.err;
  ASSERT_EQ(d.fc.proposer_boost_root(), boosted.info.root);
  ASSERT_GT(d.fc.get_weight(head), head_weight);
  const uint64_t boosted_head_weight = d.fc.get_weight(head);
  ASSERT_TRUE(d.fc.evict_block(boosted.info.root));
  ASSERT_EQ(d.fc.get_weight(head), boosted_head_weight);

  // what is before the final block is not needed any more
  const size_t before = d.fc.block_count();
  const std::vector<crypto::hash> removed = d.fc.prune();
  ASSERT_EQ(removed.size(), c.start_slot_at_epoch(5));
  ASSERT_EQ(d.fc.block_count(), before - removed.size());
  ASSERT_FALSE(d.fc.has_block(tag_hash("genesis")));
  ASSERT_TRUE(d.fc.has_block(d.fc.finalized_checkpoint().root));
  ASSERT_EQ(d.fc.get_head(), head);
  ASSERT_EQ(d.fc.get_ancestor(head, 0), crypto::null_hash);
  ASSERT_TRUE(d.fc.prune().empty());
  // the block that was let go of stood on a block that stays: its place is remembered, and its boost counts
  ASSERT_TRUE(d.fc.was_let_go(boosted.info.root));
  ASSERT_EQ(d.fc.proposer_boost_root(), boosted.info.root);
  ASSERT_EQ(d.fc.get_weight(head), boosted_head_weight);
  // and the chain goes on
  for (int i = 0; i < 20; ++i)
  {
    ASSERT_TRUE(d.step()) << d.err;
    ASSERT_EQ(d.fc.get_head(), sim.head.latest_block_root);
  }
  ASSERT_EQ(d.fc.finalized_checkpoint(), sim.head.finalized_checkpoint);
}

TEST(pos_fork_choice, two_blocks_for_one_slot)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  store_driver d(sim);
  while (sim.slot < 10)
    ASSERT_TRUE(d.step()) << d.err;
  sim_block a, b;
  ASSERT_TRUE(sim.make_block(sim.head, 11, pos::block_body(), a, 0)) << sim.err;
  ASSERT_TRUE(sim.make_block(sim.head, 11, pos::block_body(), b, 1)) << sim.err;
  ASSERT_NE(a.info.root, b.info.root);
  const sim_block &low = root_less(a.info.root, b.info.root) ? a : b;
  const sim_block &high = root_less(a.info.root, b.info.root) ? b : a;
  const crypto::hash parent = sim.head.latest_block_root;

  // a store that sees the block with the lower id first, and in time
  {
    store_driver d1 = d;
    d1.tick(11, 100);
    ASSERT_EQ(d1.fc.get_head(), parent);
    ASSERT_TRUE(d1.add(low)) << d1.err;
    ASSERT_EQ(d1.fc.proposer_boost_root(), low.info.root);
    ASSERT_EQ(d1.fc.get_head(), low.info.root);
    ASSERT_TRUE(d1.add(high)) << d1.err;
    // the second block of a slot gets no boost, so the first one stays the head for this slot
    ASSERT_EQ(d1.fc.proposer_boost_root(), low.info.root);
    ASSERT_EQ(d1.fc.get_head(), low.info.root);
    ASSERT_TRUE(d1.fc.get_node(high.info.root)->timely);
    // without boost and without votes the higher id wins
    d1.tick(12);
    ASSERT_EQ(d1.fc.get_head(), high.info.root);
    // the committee of slot 11 votes for the block with the lower id
    pos::attestation vote;
    ASSERT_TRUE(sim.make_attestation(*low.post, everyone, vote));
    ASSERT_EQ(d1.fc.get_weight(low.info.root), 0);
    std::vector<uint64_t> voters;
    ASSERT_EQ(d1.fc.on_attestation(vote, NULL, d1.err, &voters), pos::fork_choice::vote_result::accepted) << d1.err;
    ASSERT_EQ(voters.size(), 2);
    ASSERT_EQ(d1.fc.get_weight(low.info.root), 2 * c.min_activation_balance);
    ASSERT_EQ(d1.fc.get_weight(high.info.root), 0);
    ASSERT_EQ(d1.fc.get_head(), low.info.root);
    // the same vote again changes nothing
    ASSERT_EQ(d1.fc.on_attestation(vote, NULL, d1.err), pos::fork_choice::vote_result::accepted);
    ASSERT_EQ(d1.fc.get_weight(low.info.root), 2 * c.min_activation_balance);

    // a block on the other branch with the votes of a later committee turns the chain around
    sim_block next;
    ASSERT_TRUE(sim.make_block(*high.post, 12, pos::block_body(), next)) << sim.err;
    ASSERT_TRUE(d1.add(next)) << d1.err;
    ASSERT_EQ(d1.fc.get_head(), low.info.root);       // late in its slot: no boost
    d1.tick(13);
    pos::attestation vote12;
    ASSERT_TRUE(sim.make_attestation(*next.post, everyone, vote12));
    ASSERT_EQ(d1.fc.on_attestation(vote12, NULL, d1.err), pos::fork_choice::vote_result::accepted) << d1.err;
    // two voters on each side: the tie goes to the higher id
    ASSERT_EQ(d1.fc.get_weight(high.info.root), 2 * c.min_activation_balance);
    ASSERT_EQ(d1.fc.get_head(), next.info.root);
    ASSERT_TRUE(d1.fc.is_ancestor(next.info.root, high.info.root));
    ASSERT_FALSE(d1.fc.is_ancestor(next.info.root, low.info.root));

    // the voters of slot 11 contradict themselves; with the proof their votes no longer count
    pos::attestation contradiction;
    ASSERT_TRUE(sim.make_attestation(*high.post, everyone, contradiction));
    pos::attester_slashing proof;
    ASSERT_TRUE(pos::get_attesting_indices(*low.post, vote, c, proof.attestation_1.attesting_indices));
    proof.attestation_1.data = vote.data;
    proof.attestation_1.signature = vote.signature;
    proof.attestation_2 = proof.attestation_1;
    proof.attestation_2.data = contradiction.data;
    proof.attestation_2.signature = contradiction.signature;
    pos::attester_slashing bad = proof;
    bad.attestation_2.signature.data[3] ^= 1;
    ASSERT_FALSE(d1.fc.on_attester_slashing(bad, true, d1.err));
    bad = proof;
    bad.attestation_2 = bad.attestation_1;
    ASSERT_FALSE(d1.fc.on_attester_slashing(bad, true, d1.err));
    ASSERT_EQ(d1.fc.get_weight(low.info.root), 2 * c.min_activation_balance);
    ASSERT_TRUE(d1.fc.on_attester_slashing(proof, true, d1.err)) << d1.err;
    ASSERT_EQ(d1.fc.get_weight(low.info.root), 0);
    // nor does anything that they vote for later
    ASSERT_EQ(d1.fc.on_attestation(vote, NULL, d1.err), pos::fork_choice::vote_result::accepted);
    ASSERT_EQ(d1.fc.get_weight(low.info.root), 0);

    // the block turns out to break a rule that only its transactions show: it goes, with what was built on it
    const std::vector<crypto::hash> removed = d1.fc.remove_block(high.info.root);
    ASSERT_EQ(removed.size(), 2);
    ASSERT_FALSE(d1.fc.has_block(high.info.root));
    ASSERT_FALSE(d1.fc.has_block(next.info.root));
    ASSERT_EQ(d1.fc.get_head(), low.info.root);
    ASSERT_TRUE(d1.fc.remove_block(high.info.root).empty());
    ASSERT_EQ(d1.fc.justified_checkpoint(), d.fc.justified_checkpoint());
    ASSERT_EQ(d1.fc.finalized_checkpoint(), d.fc.finalized_checkpoint());
  }

  // a store that sees both blocks after the time for votes has passed: no boost, the higher id is the head
  {
    store_driver d2 = d;
    d2.tick(11, c.seconds_per_slot * 1000 / 2);
    ASSERT_TRUE(d2.add(low)) << d2.err;
    ASSERT_EQ(d2.fc.proposer_boost_root(), crypto::null_hash);
    ASSERT_FALSE(d2.fc.get_node(low.info.root)->timely);
    ASSERT_EQ(d2.fc.get_head(), low.info.root);
    ASSERT_TRUE(d2.add(high)) << d2.err;
    ASSERT_EQ(d2.fc.get_head(), high.info.root);
    // taking the boosted block away takes the boost away
    store_driver d3 = d;
    d3.tick(11, 100);
    ASSERT_TRUE(d3.add(low)) << d3.err;
    ASSERT_EQ(d3.fc.proposer_boost_root(), low.info.root);
    ASSERT_EQ(d3.fc.remove_block(low.info.root).size(), 1);
    ASSERT_EQ(d3.fc.proposer_boost_root(), crypto::null_hash);
    ASSERT_EQ(d3.fc.get_head(), parent);
  }
}

TEST(pos_fork_choice, blocks_and_votes_that_are_not_taken)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  store_driver d(sim);
  while (sim.slot < 20)
    ASSERT_TRUE(d.step()) << d.err;
  sim_block b;
  ASSERT_TRUE(sim.make_block(sim.head, 22, pos::block_body(), b)) << sim.err;
  // its slot has not started
  ASSERT_FALSE(d.fc.on_block(b.info.root, b.info.parent_root, b.info.slot, b.post, d.err));
  ASSERT_FALSE(d.fc.check_block(b.info.parent_root, b.info.slot, d.err));
  d.tick(22, 100);
  ASSERT_TRUE(d.fc.check_block(b.info.parent_root, b.info.slot, d.err)) << d.err;
  // unknown parent, a slot that is not after the parent's, a state that is not the block's
  ASSERT_FALSE(d.fc.on_block(b.info.root, tag_hash("unknown"), b.info.slot, b.post, d.err));
  ASSERT_FALSE(d.fc.check_block(b.info.parent_root, 20, d.err));
  ASSERT_FALSE(d.fc.on_block(tag_hash("another id"), b.info.parent_root, b.info.slot, b.post, d.err));
  ASSERT_FALSE(d.fc.on_block(b.info.root, b.info.parent_root, 21, b.post, d.err));
  ASSERT_FALSE(d.fc.on_block(b.info.root, b.info.parent_root, b.info.slot, nullptr, d.err));
  ASSERT_FALSE(d.fc.has_block(b.info.root));
  ASSERT_TRUE(d.add(b)) << d.err;
  // a block that is known is not looked at again
  ASSERT_TRUE(d.fc.on_block(b.info.root, tag_hash("unknown"), 1, nullptr, d.err));
  ASSERT_EQ(d.fc.get_head(), b.info.root);

  typedef pos::fork_choice::vote_result result;
  pos::attestation vote;
  ASSERT_TRUE(sim.make_attestation(*b.post, everyone, vote));
  // the vote's slot is not over yet
  ASSERT_EQ(d.fc.on_attestation(vote, NULL, d.err), result::later);
  d.tick(23);
  // a signature that is not the committee's
  pos::attestation changed = vote;
  changed.signature.data[20] ^= 1;
  ASSERT_EQ(d.fc.on_attestation(changed, NULL, d.err), result::invalid);
  // bits for a committee of another size, no bits
  changed = vote;
  changed.aggregation_bits.count += 8;
  changed.aggregation_bits.bytes.push_back(0);
  ASSERT_EQ(d.fc.on_attestation(changed, NULL, d.err), result::invalid);
  changed = vote;
  changed.aggregation_bits.bytes.assign(changed.aggregation_bits.bytes.size(), 0);
  ASSERT_EQ(d.fc.on_attestation(changed, NULL, d.err), result::invalid);
  // a block or a target that is not known (yet)
  changed = vote;
  changed.data.beacon_block_root = tag_hash("unknown");
  ASSERT_EQ(d.fc.on_attestation(changed, NULL, d.err), result::later);
  changed = vote;
  changed.data.target.root = tag_hash("unknown");
  ASSERT_EQ(d.fc.on_attestation(changed, NULL, d.err), result::later);
  // a target that is not the start of the epoch on the voted block's chain
  changed = vote;
  changed.data.target.root = sim.blocks[3].info.root;
  ASSERT_EQ(d.fc.on_attestation(changed, NULL, d.err), result::invalid);
  // a slot outside the target epoch, a block from after the vote's slot
  changed = vote;
  changed.data.slot = 8;
  ASSERT_EQ(d.fc.on_attestation(changed, NULL, d.err), result::invalid);
  changed = vote;
  changed.data.slot = 17;
  ASSERT_EQ(d.fc.on_attestation(changed, NULL, d.err), result::invalid);
  // a target epoch that has not started
  changed = vote;
  changed.data.target.epoch = 5;
  changed.data.slot = 40;
  ASSERT_EQ(d.fc.on_attestation(changed, NULL, d.err), result::later);
  // nothing of this has counted
  ASSERT_EQ(d.fc.get_weight(b.info.root), 0);
  ASSERT_EQ(d.fc.on_attestation(vote, NULL, d.err), result::accepted) << d.err;
  ASSERT_EQ(d.fc.get_weight(b.info.root), 2 * c.min_activation_balance);

  // an old vote does not replace a newer one, and a very old one is not looked at
  pos::attestation old_vote;
  ASSERT_TRUE(sim.make_attestation(*sim.blocks[4].post, everyone, old_vote));     // slot 5, epoch 0
  ASSERT_EQ(d.fc.on_attestation(old_vote, NULL, d.err), result::stale);
  // from a block it is taken, but the voters' newer votes stay
  ASSERT_EQ(d.fc.on_attestation(old_vote, &b.info.root, d.err), result::accepted) << d.err;
  ASSERT_EQ(d.fc.get_weight(b.info.root), 2 * c.min_activation_balance);
  ASSERT_EQ(d.fc.get_weight(sim.blocks[4].info.root), 16 * c.min_activation_balance);
}

namespace
{
  // the lists of the proof of stake messages as they would be read without a limit to their length
  struct uncapped_indexed_attestation
  {
    std::vector<uint64_t> attesting_indices;
    pos::attestation_data data;
    pos::bls_signature signature;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(attesting_indices)
      FIELD(data)
      FIELD(signature)
    END_SERIALIZE()
  };

  struct uncapped_block_body
  {
    pos::bls_signature randao_reveal;
    std::vector<pos::proposer_slashing> proposer_slashings;
    std::vector<pos::attester_slashing> attester_slashings;
    std::vector<pos::attestation> attestations;
    std::vector<pos::deposit> deposits;
    std::vector<pos::signed_voluntary_exit> voluntary_exits;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(randao_reveal)
      FIELD(proposer_slashings)
      FIELD(attester_slashings)
      FIELD(attestations)
      FIELD(deposits)
      FIELD(voluntary_exits)
    END_SERIALIZE()
  };

  pos::bls_signature no_signature()
  {
    pos::bls_signature s;
    memset(s.data, 0, sizeof(s.data));
    return s;
  }

  pos::proposer_slashing empty_proposer_slashing()
  {
    pos::proposer_slashing ps;
    ps.signed_header_1.signature = ps.signed_header_2.signature = no_signature();
    return ps;
  }

  pos::attester_slashing empty_attester_slashing()
  {
    pos::attester_slashing as;
    as.attestation_1.signature = as.attestation_2.signature = no_signature();
    return as;
  }

  pos::attestation empty_attestation()
  {
    pos::attestation a;
    a.signature = no_signature();
    return a;
  }

  pos::deposit empty_deposit()
  {
    pos::deposit d;
    memset(d.pubkey.data, 0, sizeof(d.pubkey.data));
    memset(&d.withdrawal.spend, 0, sizeof(d.withdrawal.spend));
    memset(&d.withdrawal.view, 0, sizeof(d.withdrawal.view));
    d.signature = no_signature();
    return d;
  }

  pos::signed_voluntary_exit empty_exit()
  {
    pos::signed_voluntary_exit e;
    e.signature = no_signature();
    return e;
  }

  template<typename T> bool parses(const std::string &blob)
  {
    T t;
    return serialization::parse_binary(blob, t);
  }

  template<typename T> std::string dump(T &t)
  {
    std::string blob;
    if (!serialization::dump_binary(t, blob))
      throw std::runtime_error("failed to serialize");
    return blob;
  }
}

TEST(pos_types, lists_that_are_longer_than_any_rule_allows_are_not_read)
{
  // a vote names validators of one slot's committee
  {
    uncapped_indexed_attestation a;
    a.signature = no_signature();
    a.attesting_indices.assign(pos::MAX_VALIDATORS_PER_SLOT, 7);
    std::string blob = dump(a);
    ASSERT_TRUE(parses<uncapped_indexed_attestation>(blob));
    ASSERT_TRUE(parses<pos::indexed_attestation>(blob));
    a.attesting_indices.push_back(7);
    blob = dump(a);
    // (the bytes are in order: read without the limit they are a vote)
    ASSERT_TRUE(parses<uncapped_indexed_attestation>(blob));
    ASSERT_FALSE(parses<pos::indexed_attestation>(blob));
    // and so for a proof made of two votes
    pos::attester_slashing as = empty_attester_slashing();
    ASSERT_TRUE(parses<pos::attester_slashing>(dump(as)));
    ASSERT_FALSE(parses<pos::attester_slashing>(blob + dump(as.attestation_2)));
    ASSERT_FALSE(parses<pos::attester_slashing>(dump(as.attestation_1) + blob));
    // (again the bytes are in order: with the longest list that is read they are a proof)
    a.attesting_indices.pop_back();
    blob = dump(a);
    ASSERT_TRUE(parses<pos::attester_slashing>(blob + dump(as.attestation_2)));
    ASSERT_TRUE(parses<pos::attester_slashing>(dump(as.attestation_1) + blob));
  }
  // what a block carries
  const auto check = [](const std::function<void(uncapped_block_body&, size_t)> &fill, size_t most) {
    uncapped_block_body body;
    body.randao_reveal = no_signature();
    fill(body, most);
    std::string blob = dump(body);
    if (!parses<uncapped_block_body>(blob) || !parses<pos::block_body>(blob))
      return false;
    fill(body, most + 1);
    blob = dump(body);
    return parses<uncapped_block_body>(blob) && !parses<pos::block_body>(blob);
  };
  ASSERT_TRUE(check([](uncapped_block_body &b, size_t n) { b.proposer_slashings.assign(n, empty_proposer_slashing()); }, pos::MAX_OPERATIONS_PER_BLOCK));
  ASSERT_TRUE(check([](uncapped_block_body &b, size_t n) { b.attester_slashings.assign(n, empty_attester_slashing()); }, pos::MAX_OPERATIONS_PER_BLOCK));
  ASSERT_TRUE(check([](uncapped_block_body &b, size_t n) { b.attestations.assign(n, empty_attestation()); }, pos::MAX_OPERATIONS_PER_BLOCK));
  ASSERT_TRUE(check([](uncapped_block_body &b, size_t n) { b.deposits.assign(n, empty_deposit()); }, pos::MAX_DEPOSITS_PER_BLOCK));
  ASSERT_TRUE(check([](uncapped_block_body &b, size_t n) { b.voluntary_exits.assign(n, empty_exit()); }, pos::MAX_OPERATIONS_PER_BLOCK));
  // no network's rules allow a block more than these limits
  for (const pos::config &c: {pos::mainnet_config(), pos::test_config()})
  {
    ASSERT_LE(c.max_proposer_slashings, pos::MAX_OPERATIONS_PER_BLOCK);
    ASSERT_LE(c.max_attester_slashings, pos::MAX_OPERATIONS_PER_BLOCK);
    ASSERT_LE(c.max_attestations, pos::MAX_OPERATIONS_PER_BLOCK);
    ASSERT_LE(c.max_voluntary_exits, pos::MAX_OPERATIONS_PER_BLOCK);
  }
  pos::config c = pos::test_config();
  std::string err;
  c.max_attestations = pos::MAX_OPERATIONS_PER_BLOCK;
  ASSERT_TRUE(pos::check_config(c, err)) << err;
  c.max_attestations = pos::MAX_OPERATIONS_PER_BLOCK + 1;
  ASSERT_FALSE(pos::check_config(c, err));
}

TEST(pos_config, the_length_of_a_year_is_bounded)
{
  // the reward of an epoch divides by reward_denominator * seconds_per_year, a 64-bit number
  pos::config c = pos::test_config();
  std::string err;
  c.seconds_per_year = UINT64_C(1) << 40;
  ASSERT_TRUE(pos::check_config(c, err)) << err;
  c.seconds_per_year = (UINT64_C(1) << 40) + 1;
  ASSERT_FALSE(pos::check_config(c, err));
  c.seconds_per_year = UINT64_MAX;
  ASSERT_FALSE(pos::check_config(c, err));
  c.seconds_per_year = c.seconds_per_epoch() - 1;
  ASSERT_FALSE(pos::check_config(c, err));
}

TEST(pos_p2p, the_limits_for_messages_between_nodes_fit_together)
{
  // (a copy of the number: the class has no definition of it for a reference to bind to)
  ASSERT_EQ((int)cryptonote::NOTIFY_POS_MESSAGES::ID, 2050);
  // what a node takes in one notification
  ASSERT_EQ(cryptonote::cryptonote_connection_context::get_max_bytes(cryptonote::NOTIFY_POS_MESSAGES::ID), (size_t)P2P_POS_NOTIFICATION_MAX_SIZE);
  // what a node sends in one: about a megabyte of messages, or one message alone if it is
  // larger than that. Both leave room for the packing.
  ASSERT_LE((size_t)P2P_POS_NOTIFICATION_RELAY_SIZE, (size_t)P2P_POS_MESSAGE_MAX_SIZE);
  ASSERT_LE(2 * (size_t)P2P_POS_MESSAGE_MAX_SIZE, (size_t)P2P_POS_NOTIFICATION_MAX_SIZE);
  // the packing of a message is a few bytes: the most messages of one notification, each with
  // 16 bytes of it, are still less than what is left
  const size_t most = (size_t)P2P_POS_NOTIFICATION_MAX_VOTES + (size_t)P2P_POS_NOTIFICATION_MAX_EXITS + 2 * (size_t)P2P_POS_NOTIFICATION_MAX_PROOFS;
  ASSERT_LE((size_t)P2P_POS_MESSAGE_MAX_SIZE + 16 * most + 4096, (size_t)P2P_POS_NOTIFICATION_MAX_SIZE);
}

TEST(pos_p2p, a_vote_travels_with_the_number_of_its_validator)
{
  pos::single_attestation vote;
  vote.attester_index = 300;
  vote.data.slot = 77;
  vote.data.beacon_block_root = tag_hash("block");
  vote.data.source = pos::checkpoint(1, tag_hash("source"));
  vote.data.target = pos::checkpoint(2, tag_hash("target"));
  memset(vote.signature.data, 0x42, sizeof(vote.signature.data));
  const std::string blob = dump(vote);
  ASSERT_LT(blob.size(), 256u);
  pos::single_attestation read;
  ASSERT_TRUE(serialization::parse_binary(blob, read));
  ASSERT_EQ(read.attester_index, vote.attester_index);
  ASSERT_TRUE(read.data == vote.data);
  ASSERT_EQ(memcmp(read.signature.data, vote.signature.data, sizeof(vote.signature.data)), 0);
  // there is one way to write it: nothing is left out, nothing follows, and the number takes
  // no more bytes than it needs
  for (size_t n = 0; n < blob.size(); ++n)
    ASSERT_FALSE(parses<pos::single_attestation>(blob.substr(0, n))) << n;
  ASSERT_FALSE(parses<pos::single_attestation>(blob + '\0'));
  ASSERT_EQ(blob.substr(0, 2), std::string("\xac\x02"));
  ASSERT_FALSE(parses<pos::single_attestation>(std::string("\xac\x82\x00", 3) + blob.substr(2)));

  // The notification that carries votes. It names them so that a program which knows only votes
  // with the bits of a committee does not take them for such.
  cryptonote::NOTIFY_POS_MESSAGES::request sent = AUTO_VAL_INIT(sent), received = AUTO_VAL_INIT(received);
  sent.attestations.push_back(blob);
  epee::byte_slice packed;
  ASSERT_TRUE(epee::serialization::store_t_to_binary(sent, packed));
  ASSERT_TRUE(epee::serialization::load_t_from_binary(received, epee::to_span(packed)));
  ASSERT_EQ(received.attestations, sent.attestations);
  const std::string text((const char*)packed.data(), packed.size());
  ASSERT_NE(text.find("single_attestations"), std::string::npos);
}

TEST(pos_types, shared_queue_behaves_like_a_vector)
{
  // pushes at the back and pops at the front, on queues that are copies of each other, with
  // plain vectors beside them
  std::vector<pos::shared_queue<uint64_t>> queues(1);
  std::vector<std::vector<uint64_t>> plain(1);
  uint64_t x = 88172645463325252ULL, next = 0;
  const auto rnd = [&x]() { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; };
  const auto same = [](const pos::shared_queue<uint64_t> &q, const std::vector<uint64_t> &v) {
    if (q.size() != v.size() || q.empty() != v.empty())
      return false;
    size_t i = 0;
    for (uint64_t e: q)
      if (i >= v.size() || v[i++] != e)
        return false;
    if (i != v.size() || q.to_vector() != v)
      return false;
    for (size_t j = 0; j < v.size(); j += 1 + v.size() / 7)
      if (q[j] != v[j])
        return false;
    return v.empty() || q[v.size() - 1] == v.back();
  };
  for (int round = 0; round < 30000; ++round)
  {
    const size_t i = rnd() % queues.size();
    switch (rnd() % 10)
    {
      case 0: case 1: case 2: case 3:
        for (uint64_t n = rnd() % 5; n > 0; --n, ++next)
        {
          queues[i].push_back(next);
          plain[i].push_back(next);
        }
        break;
      case 4:
        for (uint64_t n = rnd() % 400; n > 0; --n, ++next)
        {
          queues[i].push_back(next);
          plain[i].push_back(next);
        }
        break;
      case 5: case 6:
      {
        const size_t n = rnd() % (rnd() % 3 ? 20 : 500);
        queues[i].pop_front(n);
        plain[i].erase(plain[i].begin(), plain[i].begin() + std::min(n, plain[i].size()));
        break;
      }
      case 7:
      {
        // a copy, in a new place or in the place of another queue
        const size_t j = queues.size() < 10 ? queues.size() : rnd() % queues.size();
        if (j == queues.size())
        {
          queues.push_back(queues[i]);
          plain.push_back(plain[i]);
        }
        else if (j != i)
        {
          queues[j] = queues[i];
          plain[j] = plain[i];
        }
        break;
      }
      case 8:
      {
        // stored and read back
        const std::string blob = dump(queues[i]);
        ASSERT_EQ(blob, dump(plain[i]));
        pos::shared_queue<uint64_t> read;
        ASSERT_TRUE(serialization::parse_binary(blob, read));
        ASSERT_TRUE(same(read, plain[i]));
        queues[i] = std::move(read);
        break;
      }
      default:
        if (rnd() % 50 == 0)
        {
          queues[i].clear();
          plain[i].clear();
        }
        break;
    }
    ASSERT_TRUE(same(queues[i], plain[i])) << "round " << round;
    if (round % 97 == 0)
    {
      for (size_t k = 0; k < queues.size(); ++k)
        ASSERT_TRUE(same(queues[k], plain[k])) << "round " << round << ", queue " << k;
    }
  }
  for (size_t k = 0; k < queues.size(); ++k)
    ASSERT_TRUE(same(queues[k], plain[k])) << "queue " << k;
  ASSERT_GT(next, 100000u);

  // a list that claims more entries than there are bytes is not read
  pos::shared_queue<uint64_t> read;
  read.push_back(1);
  ASSERT_FALSE(serialization::parse_binary(std::string("\xff\xff\xff\x7f", 4), read));
  ASSERT_TRUE(read.empty());
}

TEST(pos_types, copies_of_a_shared_queue_share_their_entries)
{
  pos::shared_queue<uint64_t> q;
  ASSERT_TRUE(q.empty());
  ASSERT_TRUE(q.begin() == q.end());
  for (uint64_t i = 0; i < 1000; ++i)
    q.push_back(i);
  ASSERT_EQ(q.block_count(), (1000 + pos::SHARED_QUEUE_BLOCK - 1) / pos::SHARED_QUEUE_BLOCK);
  // a copy is the same entries, not copies of them
  pos::shared_queue<uint64_t> copy = q;
  ASSERT_EQ(copy.size(), 1000u);
  for (size_t i: {(size_t)0, (size_t)127, (size_t)128, (size_t)999})
    ASSERT_EQ(&copy[i], &q[i]) << i;
  // Adding to the copy leaves the original as it was. Only the last block of entries, which was
  // not full, is the copy's own from then on.
  const size_t last_block_start = 1000 - 1000 % pos::SHARED_QUEUE_BLOCK;
  copy.push_back(1000);
  ASSERT_EQ(q.size(), 1000u);
  ASSERT_EQ(copy.size(), 1001u);
  ASSERT_EQ(copy[1000], 1000u);
  ASSERT_EQ(&copy[0], &q[0]);
  ASSERT_EQ(&copy[last_block_start - 1], &q[last_block_start - 1]);
  ASSERT_NE(&copy[last_block_start], &q[last_block_start]);
  ASSERT_EQ(copy[999], 999u);
  // the original is the only one with its last block again: it is added to in place
  const uint64_t *in_place = &q[last_block_start];
  q.push_back(5000);
  ASSERT_EQ(&q[last_block_start], in_place);
  ASSERT_EQ(q[1000], 5000u);
  ASSERT_EQ(copy[1000], 1000u);
  // taking from the front of one leaves the other
  copy.pop_front(500);
  ASSERT_EQ(copy.size(), 501u);
  ASSERT_EQ(copy[0], 500u);
  ASSERT_EQ(q.size(), 1001u);
  ASSERT_EQ(q[0], 0u);
  ASSERT_EQ(&copy[0], &q[500]);
  ASSERT_LT(copy.block_count(), q.block_count());
  // a full last block is never changed: what is added goes into a new one
  pos::shared_queue<uint64_t> full;
  for (uint64_t i = 0; i < 2 * pos::SHARED_QUEUE_BLOCK; ++i)
    full.push_back(i);
  pos::shared_queue<uint64_t> more = full;
  more.push_back(1);
  ASSERT_EQ(&more[2 * pos::SHARED_QUEUE_BLOCK - 1], &full[2 * pos::SHARED_QUEUE_BLOCK - 1]);
  ASSERT_EQ(full.size(), 2 * pos::SHARED_QUEUE_BLOCK);
  ASSERT_EQ(more.block_count(), full.block_count() + 1);
  // a queue that was moved from is an empty queue
  pos::shared_queue<uint64_t> moved = std::move(full);
  ASSERT_TRUE(full.empty());
  ASSERT_TRUE(full.begin() == full.end());
  ASSERT_EQ(full.block_count(), 0u);
  ASSERT_EQ(moved.size(), 2 * pos::SHARED_QUEUE_BLOCK);
  full = std::move(moved);
  ASSERT_TRUE(moved.empty());
  ASSERT_EQ(full.size(), 2 * pos::SHARED_QUEUE_BLOCK);
  // taking more than there is
  full.pop_front(100000);
  ASSERT_TRUE(full.empty());
  ASSERT_EQ(full.block_count(), 0u);
  full.push_back(7);
  ASSERT_EQ(full[0], 7u);
  ASSERT_EQ(full.size(), 1u);
}

TEST(pos_state, copies_of_a_state_share_the_deposits_that_wait)
{
  simulation sim(16, true, ranged_stakes(pos::test_config()));
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  ASSERT_TRUE(sim.run_to_slot(2)) << sim.err;
  // 1500 small deposits in three blocks, more than are taken in during many epochs
  const size_t per_block = 500;
  pos::deposit d = sim.make_deposit(3, c.min_deposit_amount);
  for (int i = 0; i < 3; ++i)
  {
    pos::block_body body;
    body.deposits.assign(per_block, d);
    ASSERT_TRUE(sim.step(everyone, body)) << sim.err;
  }
  ASSERT_EQ(sim.head.pending_deposits.size(), 3 * per_block);
  const size_t blocks = sim.head.pending_deposits.block_count();
  ASSERT_EQ(blocks, (3 * per_block + pos::SHARED_QUEUE_BLOCK - 1) / pos::SHARED_QUEUE_BLOCK);

  // a copy of the state refers to the same deposits
  pos::state copy = sim.head;
  ASSERT_EQ(copy.pending_deposits.size(), 3 * per_block);
  ASSERT_EQ(&copy.pending_deposits[0], &sim.head.pending_deposits[0]);
  ASSERT_EQ(&copy.pending_deposits[3 * per_block - 1], &sim.head.pending_deposits[3 * per_block - 1]);
  ASSERT_EQ(copy.root(), sim.head.root());
  // the states that a node keeps for the blocks of a chain share them as well
  ASSERT_EQ(&sim.blocks.back().post->pending_deposits[0], &sim.blocks[sim.blocks.size() - 2].post->pending_deposits[0]);

  // a block on this state adds deposits to its own copy of the state; this state stays as it is
  const crypto::hash root_before = sim.head.root();
  {
    sim_block next;
    pos::block_body body;
    body.deposits.assign(10, d);
    ASSERT_TRUE(sim.make_block(sim.head, sim.slot + 1, body, next)) << sim.err;
    ASSERT_EQ(next.post->pending_deposits.size(), 3 * per_block + 10);
    ASSERT_EQ(&next.post->pending_deposits[0], &sim.head.pending_deposits[0]);
    ASSERT_EQ(next.post->pending_deposits[3 * per_block + 9].slot, sim.slot + 1);
  }
  ASSERT_EQ(sim.head.pending_deposits.size(), 3 * per_block);
  ASSERT_EQ(sim.head.root(), root_before);

  // stored and loaded, the queue is what it was
  std::string blob;
  ASSERT_TRUE(sim.head.store(blob));
  pos::state loaded;
  ASSERT_TRUE(loaded.load(blob, c));
  ASSERT_EQ(loaded.pending_deposits.size(), 3 * per_block);
  ASSERT_EQ(loaded.root(), root_before);
  // and it is stored as the list of its entries
  std::vector<pos::pending_deposit> list = sim.head.pending_deposits.to_vector();
  ASSERT_EQ(list.size(), 3 * per_block);
  ASSERT_EQ(dump(sim.head.pending_deposits), dump(list));

  // The chain goes on. Once the blocks with the deposits are final, every epoch takes some of
  // them in, from the front of the queue. A state from before still has them all.
  const pos::state kept = sim.head;
  ASSERT_TRUE(sim.run_to_end_of_epoch(6)) << sim.err;
  ASSERT_GT(sim.head.finalized_checkpoint.epoch, 0u);
  const size_t left = sim.head.pending_deposits.size();
  ASSERT_LT(left, 3 * per_block);
  ASSERT_GT(left, 0u);
  // (an epoch takes in at most max_pending_deposits_per_epoch, and deposits of one full stake)
  const uint64_t per_epoch = std::min<uint64_t>(c.max_pending_deposits_per_epoch, pos::get_activation_exit_churn_limit(sim.head, c) / c.min_deposit_amount);
  ASSERT_EQ(per_epoch, 10u);
  ASSERT_EQ((3 * per_block - left) % per_epoch, 0u);
  ASSERT_EQ(kept.pending_deposits.size(), 3 * per_block);
  ASSERT_EQ(kept.root(), root_before);
  // what is left is the end of the old queue, the same entries
  ASSERT_EQ(&sim.head.pending_deposits[left - 1], &kept.pending_deposits[3 * per_block - 1]);
  ASSERT_LE(sim.head.pending_deposits.block_count(), kept.pending_deposits.block_count());
}

TEST(pos_state, a_vote_is_news_exactly_when_it_credits_a_validator_with_something)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  // some slots without a block, so that votes wait and blocks carry votes of several slots
  const index_filter some = [](uint64_t i) { return i % 5 != 2; };
  ASSERT_TRUE(sim.run_to_slot(2 * c.slots_per_epoch + 3, some)) << sim.err;
  std::vector<pos::attestation> votes = sim.pool;
  for (size_t i = sim.blocks.size() > 12 ? sim.blocks.size() - 12 : 0; i < sim.blocks.size(); ++i)
    for (const pos::attestation &a: sim.blocks[i].body->attestations)
      votes.push_back(a);
  // and a vote of every member of the newest block's committee, which no block has in this form
  pos::attestation newest;
  ASSERT_TRUE(sim.make_attestation(sim.head, everyone, newest));
  votes.push_back(newest);
  ASSERT_GE(votes.size(), 10u);
  size_t news = 0, old = 0, refused = 0;
  for (uint64_t ahead = 1; ahead <= c.slots_per_epoch + 2; ++ahead)
  {
    pos::state at = sim.head;
    std::string err;
    ASSERT_TRUE(pos::process_slots(at, sim.head.slot + ahead, c, err)) << err;
    for (const pos::attestation &a: votes)
    {
      // what a block of this slot would do with the vote
      pos::state after = at;
      const bool taken = pos::process_attestation(after, a, c, true, err);
      const bool credited = taken && (after.current_epoch_participation != at.current_epoch_participation || after.previous_epoch_participation != at.previous_epoch_participation);
      ASSERT_EQ(pos::is_attestation_news(at, a, c), credited) << "slot " << at.slot << ", vote of slot " << a.data.slot;
      ++(credited ? news : taken ? old : refused);
      // a vote that is refused leaves the state as it was
      if (!taken)
      {
        ASSERT_EQ(after.root(), at.root());
      }
    }
  }
  // all three kinds were met
  ASSERT_GT(news, 0u);
  ASSERT_GT(old, 0u);
  ASSERT_GT(refused, 0u);
}

TEST(pos_state, a_vote_is_refused_in_a_slot_for_which_nobody_is_drawn)
{
  // While no validator is active the list of proposers names nobody, and no block can be made
  // for such a slot. A vote is not taken there either: its proposer's part has no balance to go to.
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  ASSERT_TRUE(sim.run_to_slot(2 * c.slots_per_epoch + 3, everyone)) << sim.err;
  pos::attestation vote;
  ASSERT_TRUE(sim.make_attestation(sim.head, everyone, vote));
  pos::state at = sim.head;
  std::string err;
  ASSERT_TRUE(pos::process_slots(at, sim.head.slot + 1, c, err)) << err;
  // a block of the next slot takes the vote and its proposer earns by it
  {
    pos::state after = at;
    ASSERT_TRUE(pos::process_attestation(after, vote, c, true, err)) << err;
    ASSERT_GT(after.rewards_paid, at.rewards_paid);
  }
  // the same state with nobody drawn for the slot
  pos::state nobody = at;
  nobody.proposer_lookahead[nobody.slot % c.slots_per_epoch] = UINT64_MAX;
  ASSERT_EQ(pos::get_beacon_proposer_index(nobody, c), UINT64_MAX);
  const crypto::hash before = nobody.root();
  ASSERT_FALSE(pos::process_attestation(nobody, vote, c, true, err));
  ASSERT_EQ(err, "attestation: no validator is drawn for the slot");
  ASSERT_EQ(nobody.root(), before);
  ASSERT_EQ(nobody.rewards_paid, at.rewards_paid);
}

TEST(pos_state, what_is_refused_leaves_the_state_as_it_was)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  ASSERT_TRUE(sim.run_to_slot(c.start_slot_at_epoch(c.shard_committee_period) + 1)) << sim.err;
  const crypto::hash root = sim.head.root();
  const crypto::hash genesis_root = sim.head.genesis_root;
  std::string err;
  bool objective = false;

  // two blocks for one slot: the proof holds, with the second signature spoiled it does not
  pos::proposer_slashing ps;
  ps.signed_header_1.message.slot = ps.signed_header_2.message.slot = 9;
  ps.signed_header_1.message.proposer_index = ps.signed_header_2.message.proposer_index = 5;
  ps.signed_header_1.message.block_root = tag_hash("one");
  ps.signed_header_2.message.block_root = tag_hash("two");
  ASSERT_TRUE(pos::bls::sign(sim.sks[5], pos::block_signing_root(ps.signed_header_1.message, c, genesis_root), ps.signed_header_1.signature));
  ASSERT_TRUE(pos::bls::sign(sim.sks[6], pos::block_signing_root(ps.signed_header_2.message, c, genesis_root), ps.signed_header_2.signature));
  ASSERT_TRUE(pos::check_proposer_slashing(sim.head, ps, c, false, err, &objective)) << err;
  ASSERT_FALSE(pos::check_proposer_slashing(sim.head, ps, c, true, err, &objective));
  ASSERT_TRUE(objective);
  ASSERT_FALSE(pos::process_proposer_slashing(sim.head, ps, c, true, err));
  ASSERT_EQ(sim.head.root(), root);
  ASSERT_FALSE(sim.head.validators()[5].slashed);

  // two votes: the first signature holds, the second does not
  pos::attester_slashing as;
  as.attestation_1.attesting_indices = {4, 7, 9};
  as.attestation_2.attesting_indices = {7, 9, 11};
  as.attestation_1.data.slot = as.attestation_2.data.slot = 9;
  as.attestation_1.data.target = as.attestation_2.data.target = pos::checkpoint(1, tag_hash("target"));
  as.attestation_1.data.beacon_block_root = tag_hash("one");
  as.attestation_2.data.beacon_block_root = tag_hash("two");
  const auto sign = [&](pos::indexed_attestation &a, const std::vector<uint64_t> &signers) {
    std::vector<pos::bls_signature> signatures(signers.size());
    for (size_t i = 0; i < signers.size(); ++i)
      if (!pos::bls::sign(sim.sks[signers[i]], pos::attestation_signing_root(a.data, c, genesis_root), signatures[i]))
        return false;
    return pos::bls::aggregate_signatures(signatures, a.signature);
  };
  ASSERT_TRUE(sign(as.attestation_1, {4, 7, 9}));
  ASSERT_TRUE(sign(as.attestation_2, {7, 9, 12}));
  ASSERT_TRUE(pos::check_attester_slashing(sim.head, as, c, false, err, &objective)) << err;
  ASSERT_FALSE(pos::check_attester_slashing(sim.head, as, c, true, err, &objective));
  ASSERT_TRUE(objective);
  ASSERT_FALSE(pos::process_attester_slashing(sim.head, as, c, true, err));
  ASSERT_EQ(sim.head.root(), root);
  // a validator that is not known: this state cannot tell whether the proof holds
  as.attestation_2.attesting_indices = {7, 9, 1000};
  ASSERT_FALSE(pos::check_attester_slashing(sim.head, as, c, true, err, &objective));
  ASSERT_FALSE(objective);
  // a list that is not in rising order: no state can take it
  as.attestation_2.attesting_indices = {9, 7, 11};
  ASSERT_FALSE(pos::check_attester_slashing(sim.head, as, c, false, err, &objective));
  ASSERT_TRUE(objective);
  // with the right signature both validators that voted twice are slashed, the others are not
  as.attestation_2.attesting_indices = {7, 9, 11};
  ASSERT_TRUE(sign(as.attestation_2, {7, 9, 11}));
  ASSERT_EQ(sim.head.root(), root);
  pos::state slashed = sim.head;
  ASSERT_TRUE(pos::process_attester_slashing(slashed, as, c, true, err)) << err;
  for (uint64_t i: {4, 7, 9, 11})
    ASSERT_EQ(slashed.validators()[i].slashed, i == 7 || i == 9) << i;
  // and a second time there is nobody left to slash: for this state, not for every state
  ASSERT_FALSE(pos::check_attester_slashing(slashed, as, c, true, err, &objective));
  ASSERT_FALSE(objective);
  const crypto::hash slashed_root = slashed.root();
  ASSERT_FALSE(pos::process_attester_slashing(slashed, as, c, true, err));
  ASSERT_EQ(slashed.root(), slashed_root);

  // an exit with a signature that is not the validator's
  pos::signed_voluntary_exit e;
  e.message.epoch = sim.head.current_epoch(c);
  e.message.validator_index = 3;
  ASSERT_TRUE(pos::bls::sign(sim.sks[4], pos::voluntary_exit_signing_root(e.message, c, genesis_root), e.signature));
  ASSERT_TRUE(pos::check_voluntary_exit(sim.head, e, c, false, err, &objective)) << err;
  ASSERT_FALSE(pos::check_voluntary_exit(sim.head, e, c, true, err, &objective));
  ASSERT_TRUE(objective);
  ASSERT_FALSE(pos::process_voluntary_exit(sim.head, e, c, true, err));
  ASSERT_EQ(sim.head.root(), root);
  // one that is not due yet: for this state
  e.message.epoch += 3;
  ASSERT_TRUE(pos::bls::sign(sim.sks[3], pos::voluntary_exit_signing_root(e.message, c, genesis_root), e.signature));
  ASSERT_FALSE(pos::check_voluntary_exit(sim.head, e, c, true, err, &objective));
  ASSERT_FALSE(objective);
  ASSERT_EQ(sim.head.root(), root);
}

TEST(pos_fork_choice, a_block_that_nothing_was_built_on_can_be_let_go)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  {
    // the block that everything starts from stays, with or without blocks on it
    store_driver d0(sim);
    ASSERT_FALSE(d0.fc.has_children(tag_hash("genesis")));
    ASSERT_FALSE(d0.fc.evict_block(tag_hash("genesis")));
    ASSERT_TRUE(d0.fc.has_block(tag_hash("genesis")));
  }
  store_driver d(sim);
  while (sim.slot < 10)
    ASSERT_TRUE(d.step()) << d.err;
  const crypto::hash parent = sim.head.latest_block_root;
  sim_block a, b;
  ASSERT_TRUE(sim.make_block(sim.head, 11, pos::block_body(), a, 0)) << sim.err;
  ASSERT_TRUE(sim.make_block(sim.head, 11, pos::block_body(), b, 1)) << sim.err;
  d.tick(11, 100);
  ASSERT_TRUE(d.add(a)) << d.err;
  ASSERT_TRUE(d.add(b)) << d.err;
  ASSERT_EQ(d.fc.proposer_boost_root(), a.info.root);
  ASSERT_EQ(d.fc.get_head(), a.info.root);
  ASSERT_TRUE(d.fc.has_children(parent));
  ASSERT_FALSE(d.fc.has_children(a.info.root));
  // the committee of the slot votes for the first block; the votes count when the slot is over
  pos::attestation vote;
  ASSERT_TRUE(sim.make_attestation(*a.post, everyone, vote));
  d.tick(12);
  ASSERT_EQ(d.fc.on_attestation(vote, NULL, d.err), pos::fork_choice::vote_result::accepted) << d.err;
  const uint64_t stake = 2 * c.min_activation_balance;
  ASSERT_EQ(d.fc.get_weight(a.info.root), stake);
  const uint64_t parent_weight = d.fc.get_weight(parent);
  ASSERT_GE(parent_weight, stake);

  // not: a block that blocks were built on, a block that is not known
  ASSERT_FALSE(d.fc.evict_block(parent));
  ASSERT_FALSE(d.fc.evict_block(tag_hash("no block")));
  const pos::checkpoint justified = d.fc.justified_checkpoint(), finalized = d.fc.finalized_checkpoint();
  const size_t count = d.fc.block_count();
  ASSERT_TRUE(d.fc.evict_block(a.info.root));
  ASSERT_FALSE(d.fc.has_block(a.info.root));
  ASSERT_EQ(d.fc.block_count(), count - 1);
  ASSERT_FALSE(d.fc.evict_block(a.info.root));
  // what the store learned stays, and the head is found among the blocks that are left
  ASSERT_EQ(d.fc.justified_checkpoint(), justified);
  ASSERT_EQ(d.fc.finalized_checkpoint(), finalized);
  ASSERT_EQ(d.fc.get_head(), b.info.root);
  // The votes for the block go on counting for the blocks below it, as they did while it was
  // there: letting a block go takes nothing from the chain that it stood on.
  ASSERT_TRUE(d.fc.was_let_go(a.info.root));
  ASSERT_EQ(d.fc.get_weight(a.info.root), 0u);
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight);

  // the block comes again and is taken like a new one; the votes for it count for it again
  ASSERT_TRUE(d.fc.on_block(a.info.root, a.info.parent_root, a.info.slot, a.post, d.err)) << d.err;
  ASSERT_FALSE(d.fc.was_let_go(a.info.root));
  ASSERT_EQ(d.fc.let_go_count(), 0u);
  ASSERT_EQ(d.fc.block_count(), count);
  ASSERT_EQ(d.fc.get_weight(a.info.root), stake);
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight);
  ASSERT_EQ(d.fc.get_head(), a.info.root);

  // A block with the boost of its slot: while the slot lasts the boost goes on counting for the
  // blocks below it, as the votes do, and no other block of the slot gets it.
  sim_block e, e2;
  ASSERT_TRUE(sim.make_block(*b.post, 13, pos::block_body(), e)) << sim.err;
  ASSERT_TRUE(sim.make_block(*b.post, 13, pos::block_body(), e2, 1)) << sim.err;
  ASSERT_NE(e.info.root, e2.info.root);
  d.tick(13, 100);
  ASSERT_TRUE(d.add(e)) << d.err;
  ASSERT_EQ(d.fc.proposer_boost_root(), e.info.root);
  const uint64_t boost = d.fc.get_weight(e.info.root);
  ASSERT_GT(boost, 0u);
  ASSERT_LT(boost, stake);
  ASSERT_EQ(d.fc.get_weight(b.info.root), boost);
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight + boost);
  ASSERT_FALSE(d.fc.evict_block(b.info.root));
  ASSERT_TRUE(d.fc.evict_block(e.info.root));
  ASSERT_EQ(d.fc.proposer_boost_root(), e.info.root);
  ASSERT_EQ(d.fc.get_weight(e.info.root), 0u);
  ASSERT_EQ(d.fc.get_weight(b.info.root), boost);
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight + boost);
  ASSERT_EQ(d.fc.get_head(), a.info.root);
  ASSERT_TRUE(d.add(e2)) << d.err;
  ASSERT_TRUE(d.fc.get_node(e2.info.root)->timely);
  ASSERT_EQ(d.fc.proposer_boost_root(), e.info.root);
  ASSERT_EQ(d.fc.get_weight(e2.info.root), 0u);
  ASSERT_EQ(d.fc.get_weight(b.info.root), boost);
  // the block comes again within the slot: the boost is its own again
  ASSERT_TRUE(d.add(e)) << d.err;
  ASSERT_EQ(d.fc.proposer_boost_root(), e.info.root);
  ASSERT_EQ(d.fc.get_weight(e.info.root), boost);
  ASSERT_EQ(d.fc.get_weight(b.info.root), boost);
  ASSERT_TRUE(d.fc.evict_block(e.info.root));
  // the slot ends, and the boost with it
  d.tick(14);
  ASSERT_EQ(d.fc.proposer_boost_root(), crypto::null_hash);
  ASSERT_EQ(d.fc.get_weight(b.info.root), 0u);
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight);
  ASSERT_EQ(d.fc.get_head(), a.info.root);
}

TEST(pos_fork_choice, votes_for_a_block_that_was_let_go_count_for_the_blocks_below_it)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  store_driver d(sim);
  while (sim.slot < 10)
    ASSERT_TRUE(d.step()) << d.err;
  const crypto::hash parent = sim.head.latest_block_root;
  // two blocks on one parent, and a block on the first of them
  sim_block a, b, a2;
  ASSERT_TRUE(sim.make_block(sim.head, 11, pos::block_body(), a, 0)) << sim.err;
  ASSERT_TRUE(sim.make_block(sim.head, 11, pos::block_body(), b, 1)) << sim.err;
  ASSERT_TRUE(sim.make_block(*a.post, 12, pos::block_body(), a2)) << sim.err;
  d.tick(11, 100);
  ASSERT_TRUE(d.add(a)) << d.err;
  ASSERT_TRUE(d.add(b)) << d.err;
  d.tick(12, 100);
  ASSERT_TRUE(d.add(a2)) << d.err;
  // the committee of slot 12 votes for the upper block
  pos::attestation vote;
  ASSERT_TRUE(sim.make_attestation(*a2.post, everyone, vote));
  d.tick(13);
  ASSERT_EQ(d.fc.on_attestation(vote, NULL, d.err), pos::fork_choice::vote_result::accepted) << d.err;
  const uint64_t stake = 2 * c.min_activation_balance;
  ASSERT_EQ(d.fc.get_weight(a2.info.root), stake);
  ASSERT_EQ(d.fc.get_weight(a.info.root), stake);
  ASSERT_EQ(d.fc.get_weight(b.info.root), 0u);
  const uint64_t parent_weight = d.fc.get_weight(parent);
  ASSERT_GE(parent_weight, stake);
  ASSERT_EQ(d.fc.get_head(), a2.info.root);

  // the upper block is let go: its votes count for the block below it, which stays ahead of its sibling
  ASSERT_TRUE(d.fc.evict_block(a2.info.root));
  ASSERT_TRUE(d.fc.was_let_go(a2.info.root));
  ASSERT_EQ(d.fc.get_weight(a2.info.root), 0u);
  ASSERT_EQ(d.fc.get_weight(a.info.root), stake);
  ASSERT_EQ(d.fc.get_weight(b.info.root), 0u);
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight);
  ASSERT_EQ(d.fc.get_head(), a.info.root);
  // then the block below it: the votes count for the parent of the two blocks that are gone
  ASSERT_TRUE(d.fc.evict_block(a.info.root));
  ASSERT_TRUE(d.fc.was_let_go(a.info.root));
  ASSERT_EQ(d.fc.let_go_count(), 2u);
  ASSERT_EQ(d.fc.get_weight(a.info.root), 0u);
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight);
  ASSERT_EQ(d.fc.get_head(), b.info.root);
  // the lower block comes again: the votes for the upper one count for it
  ASSERT_TRUE(d.fc.on_block(a.info.root, a.info.parent_root, a.info.slot, a.post, d.err)) << d.err;
  ASSERT_FALSE(d.fc.was_let_go(a.info.root));
  ASSERT_TRUE(d.fc.was_let_go(a2.info.root));
  ASSERT_EQ(d.fc.get_weight(a.info.root), stake);
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight);
  ASSERT_EQ(d.fc.get_head(), a.info.root);
  // and the upper one: all is as it was
  ASSERT_TRUE(d.fc.on_block(a2.info.root, a2.info.parent_root, a2.info.slot, a2.post, d.err)) << d.err;
  ASSERT_EQ(d.fc.let_go_count(), 0u);
  ASSERT_EQ(d.fc.get_weight(a2.info.root), stake);
  ASSERT_EQ(d.fc.get_weight(a.info.root), stake);
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight);
  ASSERT_EQ(d.fc.get_head(), a2.info.root);

  // A block that breaks a rule is taken out with what was built on it, and that includes a
  // block that was let go of before: the votes for such blocks count nowhere.
  ASSERT_TRUE(d.fc.evict_block(a2.info.root));
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight);
  const std::vector<crypto::hash> removed = d.fc.remove_block(a.info.root);
  ASSERT_EQ(removed.size(), 1u);
  ASSERT_EQ(removed[0], a.info.root);
  ASSERT_FALSE(d.fc.was_let_go(a2.info.root));
  ASSERT_EQ(d.fc.let_go_count(), 0u);
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight - stake);
  ASSERT_EQ(d.fc.get_head(), b.info.root);

  // the same for a block that is found to break a rule when it comes again after it was let go of
  pos::state at = *b.post;
  std::string err;
  ASSERT_TRUE(pos::process_slots(at, 13, c, err)) << err;
  ASSERT_TRUE(sim.make_attestation(at, everyone, vote));
  d.tick(14);
  ASSERT_EQ(d.fc.on_attestation(vote, NULL, d.err), pos::fork_choice::vote_result::accepted) << d.err;
  ASSERT_EQ(d.fc.get_weight(b.info.root), stake);
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight);
  ASSERT_TRUE(d.fc.evict_block(b.info.root));
  ASSERT_TRUE(d.fc.was_let_go(b.info.root));
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight);
  ASSERT_EQ(d.fc.get_head(), parent);
  ASSERT_TRUE(d.fc.remove_block(b.info.root).empty());
  ASSERT_FALSE(d.fc.was_let_go(b.info.root));
  ASSERT_EQ(d.fc.get_weight(parent), parent_weight - stake);
  ASSERT_EQ(d.fc.get_head(), parent);
}

TEST(pos_fork_choice, what_is_remembered_of_blocks_that_were_let_go_is_bounded)
{
  // (without signatures: the blocks only have to be there)
  simulation sim(16, false);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  store_driver d(sim);
  while (sim.slot < 3)
    ASSERT_TRUE(d.step()) << d.err;
  const crypto::hash parent = sim.head.latest_block_root;
  const pos::state parent_state = sim.head;
  d.tick(4, 100);
  const size_t most = 4096, blocks = most + 40;
  crypto::hash first = crypto::null_hash;
  for (size_t i = 0; i < blocks; ++i)
  {
    sim_block b;
    ASSERT_TRUE(sim.make_block(parent_state, 4, pos::block_body(), b, i)) << sim.err;
    ASSERT_TRUE(d.add(b)) << d.err;
    if (i == 0)
      first = b.info.root;
    ASSERT_TRUE(d.fc.evict_block(b.info.root)) << i;
    ASSERT_EQ(d.fc.let_go_count(), std::min(i + 1, most)) << i;
    ASSERT_TRUE(d.fc.was_let_go(b.info.root)) << i;
  }
  ASSERT_EQ(d.fc.get_head(), parent);
  // (the first of the blocks had the boost of the slot, and no later one got it)
  ASSERT_EQ(d.fc.proposer_boost_root(), first);
  // when the parent goes, nothing is left to remember, and the boost has no place any more
  ASSERT_EQ(d.fc.remove_block(parent).size(), 1u);
  ASSERT_EQ(d.fc.let_go_count(), 0u);
  ASSERT_EQ(d.fc.proposer_boost_root(), crypto::null_hash);
}

TEST(pos_fork_choice, a_block_that_was_let_go_is_forgotten_when_the_block_below_it_goes)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  store_driver d(sim);
  while (sim.slot < 3)
    ASSERT_TRUE(d.step()) << d.err;
  // a block beside the chain and a block on it, which is let go of
  sim_block side, upper;
  ASSERT_TRUE(sim.make_block(sim.head, 4, pos::block_body(), side, 1)) << sim.err;
  ASSERT_TRUE(sim.make_block(*side.post, 5, pos::block_body(), upper)) << sim.err;
  ASSERT_TRUE(d.step()) << d.err;
  ASSERT_TRUE(d.add(side)) << d.err;
  ASSERT_TRUE(d.step()) << d.err;
  ASSERT_TRUE(d.add(upper)) << d.err;
  ASSERT_NE(d.fc.get_head(), upper.info.root);
  ASSERT_TRUE(d.fc.evict_block(upper.info.root));
  ASSERT_TRUE(d.fc.was_let_go(upper.info.root));
  // the chain goes on until the block beside it is from before the final checkpoint
  while (d.fc.finalized_checkpoint().epoch < 2)
  {
    ASSERT_LT(sim.slot, 12 * c.slots_per_epoch);
    ASSERT_TRUE(d.step()) << d.err;
  }
  ASSERT_TRUE(d.fc.has_block(side.info.root));
  ASSERT_TRUE(d.fc.was_let_go(upper.info.root));
  // a block on the head of the chain is let go of as well
  const crypto::hash head = d.fc.get_head();
  ASSERT_EQ(head, sim.head.latest_block_root);
  sim_block twin;
  ASSERT_TRUE(sim.make_block(sim.head, sim.slot + 1, pos::block_body(), twin, 1)) << sim.err;
  d.tick(sim.slot + 1, 100);
  ASSERT_TRUE(d.add(twin)) << d.err;
  ASSERT_TRUE(d.fc.evict_block(twin.info.root));
  ASSERT_EQ(d.fc.let_go_count(), 2u);
  ASSERT_EQ(d.fc.proposer_boost_root(), twin.info.root);

  // What is not on the final checkpoint's chain is forgotten: the block beside the chain, and
  // with it the place of the block that stood on it. The place of the block that stood on the
  // head stays, and so does its boost.
  const std::vector<crypto::hash> removed = d.fc.prune();
  ASSERT_TRUE(std::find(removed.begin(), removed.end(), side.info.root) != removed.end());
  ASSERT_FALSE(d.fc.has_block(side.info.root));
  ASSERT_FALSE(d.fc.was_let_go(upper.info.root));
  ASSERT_TRUE(d.fc.was_let_go(twin.info.root));
  ASSERT_EQ(d.fc.let_go_count(), 1u);
  ASSERT_EQ(d.fc.proposer_boost_root(), twin.info.root);
  ASSERT_EQ(d.fc.get_head(), head);
  // The chain goes on. Its own block of that slot comes second and gets no boost; the block of
  // the slot after it does.
  ASSERT_TRUE(d.step()) << d.err;
  ASSERT_EQ(d.fc.get_head(), sim.head.latest_block_root);
  ASSERT_EQ(d.fc.proposer_boost_root(), twin.info.root);
  ASSERT_TRUE(d.step()) << d.err;
  ASSERT_EQ(d.fc.get_head(), sim.head.latest_block_root);
  ASSERT_EQ(d.fc.proposer_boost_root(), sim.head.latest_block_root);
}

TEST(pos_fork_choice, a_vote_is_checked_with_what_the_state_of_its_target_says)
{
  simulation sim(20);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  store_driver d(sim);
  const uint64_t stake = c.min_activation_balance;
  const index_filter nobody = [](uint64_t) { return false; };
  // The specification checks a vote with the state of the vote's target, which has to be worked
  // out. Here the committees and the keys come from a state that is there where there is one, and
  // else only the committees are worked out: they must be the same for every slot of the target's
  // epoch, with the same keys.
  size_t compared = 0, not_at_hand = 0;
  const auto check = [&](const crypto::hash &block, uint64_t epoch) -> std::string {
    pos::checkpoint target;
    target.epoch = epoch;
    target.root = d.fc.get_checkpoint_block(block, epoch);
    const uint64_t made = d.fc.old_committees_made();
    pos::fork_choice::vote_context context;
    if (!d.fc.get_vote_context(block, target, context))
      return "no committees";
    not_at_hand += d.fc.old_committees_made() - made;
    const std::shared_ptr<const pos::state> worked_out = d.fc.get_checkpoint_state(target);
    if (!worked_out)
      return "no state for the target";
    if (!(context.keys->genesis_root == worked_out->genesis_root))
      return "the two states are of different chains";
    if (context.committees->epoch != epoch)
      return "the committees are of another epoch";
    for (uint64_t slot = c.start_slot_at_epoch(epoch); slot < c.start_slot_at_epoch(epoch + 1); ++slot)
    {
      size_t first, last;
      context.committees->slot_range(slot, first, last);
      const std::vector<uint64_t> one(context.committees->shuffled.begin() + first, context.committees->shuffled.begin() + last);
      std::vector<uint64_t> other;
      if (!pos::get_beacon_committee(*worked_out, slot, c, other))
        return "no committee for slot " + std::to_string(slot);
      if (one != other)
        return "the committees of slot " + std::to_string(slot) + " differ";
      for (uint64_t v: one)
        if (v >= context.keys->validators().size() || !(context.keys->validators()[v].pubkey == worked_out->validators()[v].pubkey))
          return "the keys of validator " + std::to_string(v) + " differ";
    }
    ++compared;
    return "";
  };
  // a slot with whatever the body holds, and the checks for the votes of the head's epoch and of the next one
  const auto step = [&](const index_filter &online, const pos::block_body &body) -> std::string {
    const size_t n = sim.blocks.size();
    if (!sim.step(online, body))
      return sim.err;
    d.tick(sim.slot, 100);
    if (sim.blocks.size() != n && !d.add(sim.blocks.back()))
      return d.err;
    const crypto::hash head = sim.head.latest_block_root;
    const uint64_t epoch = c.epoch_at_slot(sim.slot);
    const std::string now = check(head, epoch);
    if (!now.empty())
      return now;
    // (a block of the last epoch but one is too old for the votes of the next epoch)
    if (c.epoch_at_slot(sim.head.latest_block_slot) + 1 < epoch + 1)
      return "";
    return check(head, epoch + 1);
  };

  // The set of validators changes on the way: two join, one leaves, and one is offline, so that
  // slots stay empty. The first slot of three epochs stays empty as well: the votes of such an
  // epoch have a block of the epoch before as their target.
  const uint64_t leaver = 2, absent = 9;
  bool deposits_sent = false, exit_sent = false;
  size_t first_slots_empty = 0;
  const uint64_t last_epoch = 16;
  while (sim.slot < c.start_slot_at_epoch(last_epoch))
  {
    const uint64_t next_slot = sim.slot + 1, next_epoch = c.epoch_at_slot(next_slot);
    uint64_t skipped = absent;
    if (next_slot == c.start_slot_at_epoch(next_epoch) && (next_epoch == 6 || next_epoch == 10 || next_epoch == 13))
    {
      pos::state at = sim.head;
      std::string err;
      ASSERT_TRUE(pos::process_slots(at, next_slot, c, err)) << err;
      skipped = pos::get_beacon_proposer_index(at, c);
    }
    const index_filter online = [&](uint64_t i) { return i != absent && i != skipped; };
    pos::block_body body;
    if (!deposits_sent && next_slot >= 5)
    {
      body.deposits.push_back(sim.make_deposit(16, stake));
      body.deposits.push_back(sim.make_deposit(17, stake));
    }
    if (!exit_sent && next_epoch >= c.shard_committee_period)
    {
      pos::signed_voluntary_exit exit;
      exit.message.epoch = c.shard_committee_period;
      exit.message.validator_index = leaver;
      ASSERT_TRUE(pos::bls::sign(sim.sks[leaver], pos::voluntary_exit_signing_root(exit.message, c, sim.head.genesis_root), exit.signature));
      body.voluntary_exits.push_back(exit);
    }
    const size_t n = sim.blocks.size();
    ASSERT_EQ(step(online, body), "") << "slot " << sim.slot;
    if (sim.blocks.size() != n)
    {
      deposits_sent = deposits_sent || !body.deposits.empty();
      exit_sent = exit_sent || !body.voluntary_exits.empty();
    }
    else if (next_slot == c.start_slot_at_epoch(next_epoch))
      ++first_slots_empty;
  }
  ASSERT_EQ(not_at_hand, 0u);
  ASSERT_GT(sim.empty_slots, 0u);
  ASSERT_GE(first_slots_empty, 3u);
  // (the test is about a set of validators that changes: it did)
  const uint64_t now_epoch = c.epoch_at_slot(sim.slot);
  ASSERT_EQ(sim.head.validators().size(), 18u);
  ASSERT_LE(sim.head.validators()[16].activation_epoch, now_epoch);
  ASSERT_LE(sim.head.validators()[17].activation_epoch, now_epoch);
  ASSERT_LE(sim.head.validators()[leaver].exit_epoch, now_epoch);
  ASSERT_GT(sim.head.finalized_checkpoint.epoch, 8u);

  // No block for more than two epochs. A vote of the third epoch that names the old head: no
  // state that is there knows the committees of that epoch.
  const crypto::hash old_head = sim.head.latest_block_root;
  const uint64_t old_epoch = c.epoch_at_slot(sim.head.latest_block_slot);
  for (uint64_t i = 0; i < 2 * c.slots_per_epoch + 3; ++i)
  {
    ASSERT_TRUE(sim.step(nobody)) << sim.err;
    d.tick(sim.slot, 100);
  }
  const uint64_t far_epoch = c.epoch_at_slot(sim.slot);
  ASSERT_GE(far_epoch, old_epoch + 2);
  ASSERT_EQ(sim.head.latest_block_root, old_head);
  ASSERT_EQ(check(old_head, old_epoch + 1), "");
  ASSERT_EQ(not_at_hand, 0u);
  ASSERT_EQ(d.fc.old_committees_kept(), 0u);
  ASSERT_EQ(check(old_head, far_epoch), "");
  ASSERT_EQ(not_at_hand, 1u);
  // (worked out once, and kept)
  ASSERT_EQ(check(old_head, far_epoch), "");
  ASSERT_EQ(not_at_hand, 1u);
  ASSERT_EQ(d.fc.old_committees_kept(), 1u);
  // A block comes at last. A vote for it has the old head as its target, and the state after
  // the new block serves.
  const size_t before = compared;
  ASSERT_EQ(step(everyone, pos::block_body()), "") << "slot " << sim.slot;
  ASSERT_NE(sim.head.latest_block_root, old_head);
  ASSERT_EQ(c.epoch_at_slot(sim.slot), far_epoch);
  ASSERT_EQ(d.fc.get_checkpoint_block(sim.head.latest_block_root, far_epoch), old_head);
  ASSERT_EQ(compared, before + 2);
  ASSERT_EQ(not_at_hand, 1u);
  // what was worked out for the old head stays as long as votes for it can come
  ASSERT_EQ(d.fc.old_committees_kept(), 1u);
  ASSERT_EQ(check(old_head, far_epoch), "");
  ASSERT_EQ(not_at_hand, 1u);
  // and goes with it, once the chain is final beyond it
  while (d.fc.finalized_checkpoint().epoch <= far_epoch && sim.slot < c.start_slot_at_epoch(far_epoch + 8))
    ASSERT_EQ(step(everyone, pos::block_body()), "") << "slot " << sim.slot;
  ASSERT_GT(d.fc.finalized_checkpoint().epoch, far_epoch);
  ASSERT_FALSE(d.fc.prune().empty());
  ASSERT_FALSE(d.fc.has_block(old_head));
  ASSERT_EQ(d.fc.old_committees_kept(), 0u);
}

TEST(pos_state, committees_of_a_later_epoch_without_a_block_until_then)
{
  // On a chain whose set of validators changes all the time, for the state after every block and
  // for epochs up to far beyond it: the committees that the short way gives are those of the
  // state that moves there with all that the rules do on the way, and the state after the block
  // has the keys of everybody in them.
  simulation sim(24, false);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  const std::set<uint64_t> offline = {3, 11};
  size_t compared = 0, joined = 0, became_active = 0, left = 0;
  const auto compare = [&](const pos::state &s) -> std::string {
    pos::state full = s;
    std::string err;
    const uint64_t epoch = s.current_epoch(c);
    std::vector<uint64_t> next_active = pos::get_active_validator_indices(s, epoch + 1);
    for (uint64_t later: {epoch, epoch + 1, epoch + 2, epoch + 3, epoch + 4, epoch + 7, epoch + 12, epoch + 40})
    {
      const uint64_t start_slot = c.start_slot_at_epoch(later);
      if (start_slot > full.slot && !pos::process_slots(full, start_slot, c, err))
        return err;
      const std::shared_ptr<const pos::epoch_committees> expected = full.committees(later, c);
      const std::shared_ptr<const pos::epoch_committees> found = pos::get_committees_without_blocks(s, later, c);
      if (!expected || !found)
        return "no committees for epoch " + std::to_string(later);
      if (found->epoch != later || expected->epoch != later || found->slots_per_epoch != expected->slots_per_epoch || !(found->seed == expected->seed) || found->shuffled != expected->shuffled)
        return "the committees of epoch " + std::to_string(later) + " differ";
      for (uint64_t v: found->shuffled)
        if (v >= s.validators().size() || !(s.validators()[v].pubkey == full.validators()[v].pubkey))
          return "the state after the block does not have the key of validator " + std::to_string(v);
      ++compared;
      // what the epochs without a block changed
      const std::vector<uint64_t> active = pos::get_active_validator_indices(full, later);
      joined += full.validators().size() > s.validators().size();
      if (later > epoch + 1)
      {
        became_active += !std::includes(next_active.begin(), next_active.end(), active.begin(), active.end());
        left += !std::includes(active.begin(), active.end(), next_active.begin(), next_active.end());
      }
    }
    return "";
  };
  ASSERT_EQ(compare(sim.head), "");
  size_t next_deposit = 16;
  uint64_t next_exit = 0;
  while (sim.slot < c.start_slot_at_epoch(20))
  {
    const uint64_t next_slot = sim.slot + 1;
    pos::block_body body;
    // a deposit in every fifth slot, and an exit in every second epoch once validators may leave
    if (next_deposit < 24 && next_slot % 5 == 0)
      body.deposits.push_back(sim.make_deposit(next_deposit, c.min_activation_balance));
    const uint64_t next_epoch = c.epoch_at_slot(next_slot);
    if (next_epoch >= c.shard_committee_period && next_slot % (2 * c.slots_per_epoch) == 3 && next_exit < 3)
    {
      pos::signed_voluntary_exit exit = pos::signed_voluntary_exit();
      exit.message.epoch = c.shard_committee_period;
      exit.message.validator_index = next_exit;
      body.voluntary_exits.push_back(exit);
    }
    const size_t n = sim.blocks.size();
    ASSERT_TRUE(sim.step([&](uint64_t i) { return offline.count(i) == 0; }, body)) << sim.err;
    if (sim.blocks.size() == n)
      continue;
    next_deposit += body.deposits.size();
    next_exit += body.voluntary_exits.size();
    ASSERT_EQ(compare(sim.head), "") << "slot " << sim.slot;
  }
  ASSERT_EQ(next_deposit, 24u);
  ASSERT_EQ(next_exit, 3u);
  ASSERT_GT(sim.blocks.size(), 120u);
  ASSERT_EQ(compared, 8 * (sim.blocks.size() + 1));
  // (the test is about epochs without a block in which the set of validators changes: it did)
  ASSERT_GT(joined, 20u);
  ASSERT_GT(became_active, 20u);
  ASSERT_GT(left, 20u);
  // an epoch that is over for longer than the rules look back has no committees any more
  ASSERT_TRUE(pos::get_committees_without_blocks(sim.head, sim.head.current_epoch(c) - 1, c) != nullptr);
  ASSERT_TRUE(pos::get_committees_without_blocks(sim.head, sim.head.current_epoch(c) - 2, c) == nullptr);

  // a vote's bits are read with the committees of its own epoch and with no others
  pos::attestation vote;
  ASSERT_TRUE(sim.make_attestation(sim.head, everyone, vote));
  const std::shared_ptr<const pos::epoch_committees> own = pos::get_committees_without_blocks(sim.head, sim.head.current_epoch(c), c);
  const std::shared_ptr<const pos::epoch_committees> next = pos::get_committees_without_blocks(sim.head, sim.head.current_epoch(c) + 1, c);
  ASSERT_TRUE(own != nullptr && next != nullptr);
  ASSERT_EQ(own->shuffled.size(), next->shuffled.size());
  std::vector<uint64_t> voters, by_state;
  ASSERT_TRUE(pos::get_attesting_indices(*own, vote, voters));
  ASSERT_TRUE(pos::get_attesting_indices(sim.head, vote, c, by_state));
  ASSERT_EQ(voters, by_state);
  ASSERT_FALSE(pos::get_attesting_indices(*next, vote, voters));
}

TEST(pos_fork_choice, the_only_block_that_taught_a_checkpoint_is_not_let_go)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  store_driver d(sim);
  // The chain goes on until a block brings the votes that make its own epoch justified. Of all
  // blocks only this one knows the new checkpoint (as the one that it would justify), and nothing
  // is built on it yet.
  crypto::hash teacher = crypto::null_hash;
  uint64_t epoch = 0;
  while (sim.slot < 6 * c.slots_per_epoch && teacher == crypto::null_hash)
  {
    const size_t n = sim.blocks.size();
    ASSERT_TRUE(d.step()) << d.err;
    if (sim.blocks.size() == n)
      continue;
    const sim_block &b = sim.blocks.back();
    const pos::fork_choice::node *node = d.fc.get_node(b.info.root), *parent = d.fc.get_node(b.info.parent_root);
    ASSERT_TRUE(node != NULL && parent != NULL);
    if (node->unrealized_justification.epoch == c.epoch_at_slot(b.info.slot) && node->unrealized_justification.epoch > parent->unrealized_justification.epoch
        && node->unrealized_justification.epoch > d.fc.justified_checkpoint().epoch)
    {
      teacher = b.info.root;
      epoch = node->unrealized_justification.epoch;
    }
  }
  ASSERT_NE(teacher, crypto::null_hash);
  ASSERT_GE(sim.blocks.size(), 2u);
  const sim_block first = sim.blocks.back();
  const sim_block &before = sim.blocks[sim.blocks.size() - 2];
  ASSERT_EQ(first.info.root, teacher);
  ASSERT_EQ(first.info.parent_root, before.info.root);
  ASSERT_NE(d.fc.justified_checkpoint().root, teacher);
  ASSERT_FALSE(d.fc.has_children(teacher));

  // It is not the block of a checkpoint and nothing was built on it: what it taught keeps it.
  ASSERT_FALSE(d.fc.evict_block(teacher));
  ASSERT_TRUE(d.fc.has_block(teacher));
  // A second block for the slot with the same votes knows the checkpoint as well: one of the two
  // can go, the other one is the only one again.
  sim_block twin;
  ASSERT_TRUE(sim.make_block(*before.post, first.info.slot, *first.body, twin, 1)) << sim.err;
  ASSERT_TRUE(d.add(twin)) << d.err;
  ASSERT_EQ(d.fc.get_node(twin.info.root)->unrealized_justification.epoch, epoch);
  ASSERT_TRUE(d.fc.evict_block(twin.info.root));
  ASSERT_FALSE(d.fc.evict_block(teacher));
  ASSERT_TRUE(d.fc.has_block(teacher));

  // A third block for the slot, without the votes, turns out to break a rule and is taken out, and
  // the checkpoints are worked out again from the blocks that are there. When the next epoch
  // starts, the store's justified checkpoint is the one that the votes made: as it is for a node
  // that never let a block go.
  sim_block bare;
  ASSERT_TRUE(sim.make_block(*before.post, first.info.slot, pos::block_body(), bare, 2)) << sim.err;
  ASSERT_TRUE(d.add(bare)) << d.err;
  ASSERT_LT(d.fc.get_node(bare.info.root)->unrealized_justification.epoch, epoch);
  ASSERT_TRUE(d.fc.evict_block(bare.info.root));
  ASSERT_TRUE(d.add(bare)) << d.err;
  const pos::checkpoint justified = d.fc.justified_checkpoint();
  ASSERT_LT(justified.epoch, epoch);
  ASSERT_EQ(d.fc.remove_block(bare.info.root).size(), 1u);
  ASSERT_EQ(d.fc.justified_checkpoint(), justified);
  d.tick((epoch + 1) * c.slots_per_epoch);
  ASSERT_EQ(d.fc.justified_checkpoint().epoch, epoch);
  ASSERT_EQ(d.fc.get_head(), teacher);
}

TEST(pos_fork_choice, the_boost_of_a_very_large_stake_does_not_overflow)
{
  simulation sim(16);
  const pos::config &c = sim.c;
  sim.start(16, c.min_activation_balance);
  sim_block b;
  ASSERT_TRUE(sim.make_block(sim.head, 1, pos::block_body(), b)) << sim.err;
  // A stake of about half the largest supply that a network's rules can have. (Only very many
  // validators can have this much together. The test gives it to 16, and only in the state
  // that the store weighs votes with, so that no rule runs on a balance that no rule can make.)
  const uint64_t large = UINT64_C(300000000000000000);
  ASSERT_LT(16 * large, c.max_supply);
  pos::state anchor = sim.head;
  for (size_t i = 0; i < 16; ++i)
    anchor.validators_mut()[i].effective_balance = large;
  pos::fork_choice fc(c);
  fc.init(anchor.latest_block_root, std::make_shared<pos::state>(anchor), GENESIS_TIME * 1000);
  fc.on_tick(fc.slot_start_ms(1) + 100);
  std::string err;
  ASSERT_TRUE(fc.on_block(b.info.root, b.info.parent_root, b.info.slot, b.post, err)) << err;
  ASSERT_EQ(fc.proposer_boost_root(), b.info.root);
  // the boost is 40% of one slot's share of the stake: the product of the two is more than a
  // 64-bit number holds
  const uint64_t committee_weight = 16 * large / c.slots_per_epoch;
  ASSERT_GT(committee_weight, UINT64_MAX / c.proposer_score_boost);
  ASSERT_EQ(committee_weight % 100, 0u);
  ASSERT_EQ(fc.get_weight(b.info.root), committee_weight / 100 * c.proposer_score_boost);
}
