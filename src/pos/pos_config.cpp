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

#include <cstring>
#include <cstdlib>
#include <cerrno>
#include "pos_config.h"

namespace pos
{
  namespace
  {
    // atomic units of one coin (COIN in cryptonote_config.h)
    const uint64_t coin = 1000000;
  }

  config mainnet_config()
  {
    config c;
    memset(&c, 0, sizeof(c));

    // Ethereum: SECONDS_PER_SLOT 12, SLOTS_PER_EPOCH 32, MIN_SEED_LOOKAHEAD 1, MAX_SEED_LOOKAHEAD 4,
    // MIN_ATTESTATION_INCLUSION_DELAY 1, MIN_EPOCHS_TO_INACTIVITY_PENALTY 4.
    // One block a second: an epoch is 32 seconds, 12 times shorter than Ethereum's 384. Waiting
    // times below are Ethereum's in hours and days, so they are 12 times as many epochs.
    c.seconds_per_slot = 1;
    c.slots_per_epoch = 32;
    c.min_seed_lookahead = 1;
    c.max_seed_lookahead = 4;
    c.min_attestation_inclusion_delay = 1;
    c.min_epochs_to_inactivity_penalty = 4;
    // Ethereum: 256 epochs of 384 seconds, 27 hours 18 minutes.
    c.min_validator_withdrawability_delay = 12 * 256;
    c.shard_committee_period = 12 * 256;
    // Ethereum: 8192 epochs, 36 days 10 hours.
    c.epochs_per_slashings_vector = 12 * 8192;
    // Ethereum keeps 65536 mixes and 8192 block roots so that old ones can be proven to light
    // clients. The rules themselves only read the mixes of the last three epochs and the block
    // roots of the last two.
    c.epochs_per_historical_vector = 64;
    c.slots_per_historical_root = 4 * c.slots_per_epoch;

    // (the start is a setting of each network: cryptonote_config.h, get_pos_network_config)
    c.start_height = 0;
    c.genesis_time = 0;
    c.deposit_start_height = 0;
    // Ethereum: 16384. Proof of stake needs 5 validators to start.
    c.min_genesis_active_validator_count = 5;

    // Ethereum: MIN_DEPOSIT_AMOUNT 1 ETH, MIN_ACTIVATION_BALANCE 32 ETH, MAX_EFFECTIVE_BALANCE_ELECTRA
    // 2048 ETH, EFFECTIVE_BALANCE_INCREMENT 1 ETH, EJECTION_BALANCE 16 ETH. Rapd: one stake size for
    // every validator, 10 coins. A deposit is that amount, no more and no less; it is what a validator
    // needs to become active and the most that counts as its stake. (A second deposit to a validator
    // lifts its balance above the stake, and what is above the stake is paid out again.) A validator
    // whose balance falls to 5 coins is made to leave. The effective balance moves in steps of a 32nd
    // of the stake, as Ethereum's.
    c.min_deposit_amount = 10 * coin;
    c.max_deposit_amount = c.min_deposit_amount;
    c.min_activation_balance = c.min_deposit_amount;
    c.max_effective_balance = c.min_deposit_amount;
    c.ejection_balance = c.min_activation_balance / 2;
    c.effective_balance_increment = c.min_activation_balance / 32;
    c.hysteresis_quotient = 4;
    c.hysteresis_downward_multiplier = 1;
    c.hysteresis_upward_multiplier = 5;

    // twice the staked amount per year of 365.25 days
    c.reward_numerator = 2;
    c.reward_denominator = 1;
    c.seconds_per_year = 31557600;
    // 9 trillion coins. Amounts are 64-bit numbers of atomic units: 18.4 trillion coins is the
    // largest number there is, and below 2^63 the sum of two amounts cannot overflow.
    c.max_supply = UINT64_C(9000000000000) * coin;

    // Ethereum: INACTIVITY_SCORE_BIAS 4, INACTIVITY_SCORE_RECOVERY_RATE 16,
    // INACTIVITY_PENALTY_QUOTIENT_BELLATRIX 2^24. The lost share of a balance grows with the square
    // of the number of epochs without finality, so the same loss per day with epochs that are
    // 12 times shorter needs the quotient multiplied by 144.
    c.inactivity_score_bias = 4;
    c.inactivity_score_recovery_rate = 16;
    c.inactivity_penalty_quotient = 144 * (UINT64_C(1) << 24);
    // Ethereum: MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA 4096, WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA 4096,
    // PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX 3
    c.min_slashing_penalty_quotient = 4096;
    c.whistleblower_reward_quotient = 4096;
    c.proportional_slashing_multiplier = 3;

    // 512 votes in an epoch are 16 a slot, each with a signature of 900 bytes: 14 kB for a block a second.
    // Checking them takes 4 ms. With twice as many the chain would grow by 2.5 GB a day.
    c.seats_per_epoch = 512;

    // The long-term key: 32,768 one-time keys with signatures of 1,620 bytes. Most of them are for the
    // announcements of the keys of a period, of which it has enough for 31 years. It is made in two
    // seconds, and whoever checks a signature needs 0.03 ms.
    c.long_term_tree_height = 15;
    c.long_term_winternitz = 4;
    // A period has 1,024 epochs, 9 hours and 6 minutes. Its keys are 1,024 for votes (half a second of work)
    // and 32,768 for blocks (16 seconds), and the signatures have 900 and 1,020 bytes. Longer periods would mean
    // more work at the start of a node, shorter ones more announcements on the chain.
    c.vote_tree_height = 10;
    c.one_time_winternitz = 8;

    // Ethereum: MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA 128 ETH, MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT
    // 256 ETH, CHURN_LIMIT_QUOTIENT 65536, MAX_PENDING_DEPOSITS_PER_EPOCH 16. Rapd: one validator
    // may join or leave in an epoch, and as the total stake grows (above 65536 stakes) up to two.
    c.min_per_epoch_churn_limit = 1 * c.min_activation_balance;
    c.max_per_epoch_activation_exit_churn_limit = 2 * c.min_activation_balance;
    c.churn_limit_quotient = 65536;
    c.max_pending_deposits_per_epoch = 16;

    // Ethereum: MAX_PROPOSER_SLASHINGS 16, MAX_ATTESTER_SLASHINGS_ELECTRA 1, MAX_ATTESTATIONS_ELECTRA 8,
    // MAX_VOLUNTARY_EXITS 16, MAX_WITHDRAWALS_PER_PAYLOAD 16, MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP 16384.
    // A proof of contradicting votes is for one validator here, where Ethereum's can name a whole committee:
    // as many as proofs of contradicting blocks.
    c.max_key_announcements = 16;
    c.max_proposer_slashings = 16;
    c.max_attester_slashings = 16;
    c.max_attestations = 8;
    c.max_voluntary_exits = 16;
    c.max_withdrawals_per_payload = 16;
    c.max_validators_per_withdrawals_sweep = 16384;
    // Not in Ethereum, where a payout turn comes about once in nine days. With far fewer
    // validators every turn comes within seconds: a payout is only made once it is worth an output
    // (about a day's reward of a stake: 0.05 coins).
    c.min_partial_withdrawal = c.min_activation_balance / 200;

    // Ethereum: SHUFFLE_ROUND_COUNT 90
    c.shuffle_round_count = 90;

    // Ethereum: PROPOSER_SCORE_BOOST 40, ATTESTATION_DUE_BPS 3333, MAXIMUM_GOSSIP_CLOCK_DISPARITY 500 ms
    // of a 12 second slot. Rapd: the same share of a 1 second slot. A block or a vote that comes
    // more than this before its slot starts by this node's clock is not taken: nodes need clocks
    // that are set by NTP or the like.
    c.proposer_score_boost = 40;
    c.attestation_due_bps = 3333;
    c.maximum_clock_disparity_ms = c.seconds_per_slot * 500 / 12;

    // Every output pays 0.0000003359% of its amount a second, compounded, to the mother wallet: of a year's balance
    // 89.94% is left (10.06% taxed). A transaction counts its tax to a slot (the slot its wallet saw last) and may go
    // into a block of that slot or of the slots in the 10 minutes after it.
    c.tax_rate_per_trillion = 3359;
    c.tax_window_slots = 600 / c.seconds_per_slot;
    // When blocks fill, the coin-age rule: the first 20 kB of a block's transactions are free (about eight payments a
    // second), after that a transaction needs a claim of a unit (0.000001 Rapd) of tax per kB, doubled every 10 kB.
    c.claim_free_weight = 20 * 1024;
    c.claim_step_weight = 10 * 1024;
    // The free part grows with use, over a week, to at most the size up to which Monero's blocks are free of a penalty
    // (CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5), here every second: 26 GB a day. It shrinks over four weeks.
    c.claim_max_free_weight = 300000;
    c.free_weight_rise_blocks = 7 * 86400 / c.seconds_per_slot;
    c.free_weight_fall_blocks = 4 * c.free_weight_rise_blocks;
    return c;
  }

  config test_config()
  {
    config c = mainnet_config();
    c.seconds_per_slot = 4;
    c.slots_per_epoch = 8;
    c.min_validator_withdrawability_delay = 4;
    c.shard_committee_period = 4;
    c.epochs_per_slashings_vector = 16;
    c.slots_per_historical_root = 4 * c.slots_per_epoch;
    c.min_genesis_active_validator_count = 4;
    // keys that are made in a moment, and a new period every 8 epochs
    c.long_term_tree_height = 10;
    c.vote_tree_height = 3;
    c.one_time_winternitz = 4;
    // A test chain runs for minutes: its validators lose a share of their balances to
    // inactivity in minutes, and get payouts of a fourth of an epoch's reward.
    c.inactivity_penalty_quotient = 26844;
    c.min_partial_withdrawal = 5;
    c.maximum_clock_disparity_ms = 500;
    c.tax_window_slots = 600 / c.seconds_per_slot;
    c.free_weight_rise_blocks = 7 * 86400 / c.seconds_per_slot;
    c.free_weight_fall_blocks = 4 * c.free_weight_rise_blocks;
    return c;
  }

  namespace
  {
    struct field_name
    {
      const char *name;
      uint64_t config::*field;
    };

    const field_name field_names[] = {
      {"seconds_per_slot", &config::seconds_per_slot},
      {"slots_per_epoch", &config::slots_per_epoch},
      {"min_seed_lookahead", &config::min_seed_lookahead},
      {"max_seed_lookahead", &config::max_seed_lookahead},
      {"min_attestation_inclusion_delay", &config::min_attestation_inclusion_delay},
      {"min_epochs_to_inactivity_penalty", &config::min_epochs_to_inactivity_penalty},
      {"min_validator_withdrawability_delay", &config::min_validator_withdrawability_delay},
      {"shard_committee_period", &config::shard_committee_period},
      {"epochs_per_slashings_vector", &config::epochs_per_slashings_vector},
      {"epochs_per_historical_vector", &config::epochs_per_historical_vector},
      {"slots_per_historical_root", &config::slots_per_historical_root},
      {"start_height", &config::start_height},
      {"genesis_time", &config::genesis_time},
      {"deposit_start_height", &config::deposit_start_height},
      {"min_genesis_active_validator_count", &config::min_genesis_active_validator_count},
      {"min_deposit_amount", &config::min_deposit_amount},
      {"max_deposit_amount", &config::max_deposit_amount},
      {"min_activation_balance", &config::min_activation_balance},
      {"max_effective_balance", &config::max_effective_balance},
      {"effective_balance_increment", &config::effective_balance_increment},
      {"ejection_balance", &config::ejection_balance},
      {"hysteresis_quotient", &config::hysteresis_quotient},
      {"hysteresis_downward_multiplier", &config::hysteresis_downward_multiplier},
      {"hysteresis_upward_multiplier", &config::hysteresis_upward_multiplier},
      {"reward_numerator", &config::reward_numerator},
      {"reward_denominator", &config::reward_denominator},
      {"seconds_per_year", &config::seconds_per_year},
      {"max_supply", &config::max_supply},
      {"inactivity_score_bias", &config::inactivity_score_bias},
      {"inactivity_score_recovery_rate", &config::inactivity_score_recovery_rate},
      {"inactivity_penalty_quotient", &config::inactivity_penalty_quotient},
      {"min_slashing_penalty_quotient", &config::min_slashing_penalty_quotient},
      {"whistleblower_reward_quotient", &config::whistleblower_reward_quotient},
      {"proportional_slashing_multiplier", &config::proportional_slashing_multiplier},
      {"seats_per_epoch", &config::seats_per_epoch},
      {"long_term_tree_height", &config::long_term_tree_height},
      {"long_term_winternitz", &config::long_term_winternitz},
      {"vote_tree_height", &config::vote_tree_height},
      {"one_time_winternitz", &config::one_time_winternitz},
      {"min_per_epoch_churn_limit", &config::min_per_epoch_churn_limit},
      {"max_per_epoch_activation_exit_churn_limit", &config::max_per_epoch_activation_exit_churn_limit},
      {"churn_limit_quotient", &config::churn_limit_quotient},
      {"max_pending_deposits_per_epoch", &config::max_pending_deposits_per_epoch},
      {"max_key_announcements", &config::max_key_announcements},
      {"max_proposer_slashings", &config::max_proposer_slashings},
      {"max_attester_slashings", &config::max_attester_slashings},
      {"max_attestations", &config::max_attestations},
      {"max_voluntary_exits", &config::max_voluntary_exits},
      {"max_withdrawals_per_payload", &config::max_withdrawals_per_payload},
      {"max_validators_per_withdrawals_sweep", &config::max_validators_per_withdrawals_sweep},
      {"min_partial_withdrawal", &config::min_partial_withdrawal},
      {"shuffle_round_count", &config::shuffle_round_count},
      {"proposer_score_boost", &config::proposer_score_boost},
      {"attestation_due_bps", &config::attestation_due_bps},
      {"maximum_clock_disparity_ms", &config::maximum_clock_disparity_ms},
      {"tax_rate_per_trillion", &config::tax_rate_per_trillion},
      {"tax_window_slots", &config::tax_window_slots},
      {"claim_free_weight", &config::claim_free_weight},
      {"claim_step_weight", &config::claim_step_weight},
      {"claim_max_free_weight", &config::claim_max_free_weight},
      {"free_weight_rise_blocks", &config::free_weight_rise_blocks},
      {"free_weight_fall_blocks", &config::free_weight_fall_blocks},
    };
    // every number of the configuration is in the table, see config_hash()
    static_assert(sizeof(config) == sizeof(config::network_id) + sizeof(uint64_t) * (sizeof(field_names) / sizeof(field_names[0])), "a field of the proof of stake configuration is not in the table of names");
  }

  bool apply_config_overrides(config &c, const std::string &overrides, std::string &err)
  {
    size_t pos = 0;
    while (pos < overrides.size())
    {
      size_t end = overrides.find(',', pos);
      if (end == std::string::npos)
        end = overrides.size();
      const std::string part = overrides.substr(pos, end - pos);
      pos = end + 1;
      if (part.empty())
        continue;
      const size_t eq = part.find('=');
      if (eq == std::string::npos || eq == 0 || eq + 1 == part.size())
      {
        err = "not of the form name=value: " + part;
        return false;
      }
      const std::string name = part.substr(0, eq);
      const std::string value = part.substr(eq + 1);
      if (value.find_first_not_of("0123456789") != std::string::npos)
      {
        err = "not a number: " + part;
        return false;
      }
      errno = 0;
      const unsigned long long v = strtoull(value.c_str(), NULL, 10);
      if (errno != 0)
      {
        err = "number too large: " + part;
        return false;
      }
      bool found = false;
      for (const field_name &f: field_names)
      {
        if (name == f.name)
        {
          c.*(f.field) = v;
          found = true;
          break;
        }
      }
      if (!found)
      {
        err = "unknown name: " + name;
        return false;
      }
    }
    return check_config(c, err);
  }

#define POS_CONFIG_CHECK(cond) do { if (!(cond)) { err = "proof of stake configuration: " #cond " does not hold"; return false; } } while (0)

  bool check_config(const config &c, std::string &err)
  {
    POS_CONFIG_CHECK(c.seconds_per_slot >= 1 && c.seconds_per_slot <= 86400);
    POS_CONFIG_CHECK(c.slots_per_epoch >= 2 && c.slots_per_epoch <= 4096);
    POS_CONFIG_CHECK(c.min_seed_lookahead >= 1 && c.min_seed_lookahead <= 16);
    POS_CONFIG_CHECK(c.max_seed_lookahead >= c.min_seed_lookahead && c.max_seed_lookahead <= 1024);
    POS_CONFIG_CHECK(c.min_attestation_inclusion_delay >= 1 && c.min_attestation_inclusion_delay <= c.slots_per_epoch);
    POS_CONFIG_CHECK(c.min_epochs_to_inactivity_penalty >= 2);
    POS_CONFIG_CHECK(c.min_validator_withdrawability_delay >= 1 && c.min_validator_withdrawability_delay <= (UINT64_C(1) << 32));
    POS_CONFIG_CHECK(c.shard_committee_period <= (UINT64_C(1) << 32));
    POS_CONFIG_CHECK(c.epochs_per_slashings_vector >= 2 && c.epochs_per_slashings_vector <= (1 << 20));
    // the mix of an epoch is read until the proposers of the epoch after the next one are drawn
    POS_CONFIG_CHECK(c.epochs_per_historical_vector >= c.min_seed_lookahead + 3 && c.epochs_per_historical_vector <= (1 << 20));
    // attestations of the previous epoch are checked against block roots
    POS_CONFIG_CHECK(c.slots_per_historical_root >= 2 * c.slots_per_epoch && c.slots_per_historical_root <= (1 << 20));
    // the start is named, or follows from the deposits on a test chain: not both
    POS_CONFIG_CHECK(c.start_height == 0 || c.deposit_start_height == 0);
    // (the first block is in slot 1 or later, and no block time is below the second 1)
    POS_CONFIG_CHECK(c.start_height == 0 ? c.genesis_time == 0 : c.genesis_time >= 1 && c.genesis_time <= (UINT64_C(1) << 40));
    POS_CONFIG_CHECK(c.min_genesis_active_validator_count >= 1);
    POS_CONFIG_CHECK(c.effective_balance_increment >= 1);
    POS_CONFIG_CHECK(c.min_deposit_amount >= 1 && c.max_deposit_amount >= c.min_deposit_amount);
    POS_CONFIG_CHECK(c.min_activation_balance >= c.effective_balance_increment && c.min_activation_balance % c.effective_balance_increment == 0);
    POS_CONFIG_CHECK(c.max_effective_balance >= c.min_activation_balance && c.max_effective_balance % c.effective_balance_increment == 0);
    POS_CONFIG_CHECK(c.ejection_balance < c.min_activation_balance);
    POS_CONFIG_CHECK(c.hysteresis_quotient >= 1 && c.hysteresis_quotient <= c.effective_balance_increment);
    POS_CONFIG_CHECK(c.hysteresis_downward_multiplier <= 1024 && c.hysteresis_upward_multiplier <= 1024);
    POS_CONFIG_CHECK(c.reward_denominator >= 1 && c.reward_numerator <= (1 << 20) && c.reward_denominator <= (1 << 20));
    // (the reward of an epoch divides by reward_denominator * seconds_per_year)
    POS_CONFIG_CHECK(c.seconds_per_year >= c.seconds_per_epoch() && c.seconds_per_year <= (UINT64_C(1) << 40));
    // the unit of the balances' fractions stays below 2^52 ...
    POS_CONFIG_CHECK(c.reward_denominator <= (UINT64_C(1) << 40) / c.seconds_per_year);
    // ... and the base reward of the largest stake below 2^64 of them divided by 3584
    POS_CONFIG_CHECK(c.reward_numerator * c.seconds_per_epoch() <= UINT64_MAX / c.max_effective_balance);
    POS_CONFIG_CHECK(c.max_supply < (UINT64_C(1) << 63));
    // the proposer picker multiplies an effective balance by 65535
    POS_CONFIG_CHECK(c.max_effective_balance <= UINT64_MAX / 65535);
    POS_CONFIG_CHECK(c.inactivity_score_bias >= 1 && c.inactivity_score_bias <= (1 << 20));
    POS_CONFIG_CHECK(c.inactivity_score_recovery_rate <= (1 << 20));
    POS_CONFIG_CHECK(c.inactivity_penalty_quotient >= 1 && c.inactivity_penalty_quotient <= (UINT64_C(1) << 40));
    POS_CONFIG_CHECK(c.min_slashing_penalty_quotient >= 1);
    POS_CONFIG_CHECK(c.whistleblower_reward_quotient >= 1);
    POS_CONFIG_CHECK(c.proportional_slashing_multiplier >= 1 && c.proportional_slashing_multiplier <= 1024);
    POS_CONFIG_CHECK(c.seats_per_epoch >= 1 && c.seats_per_epoch <= MAX_VALIDATORS_PER_SLOT);
    const auto winternitz_valid = [](uint64_t w) { return w == 1 || w == 2 || w == 4 || w == 8; };
    POS_CONFIG_CHECK(winternitz_valid(c.long_term_winternitz) && winternitz_valid(c.one_time_winternitz));
    // (the long-term key: two parts in 32 of it are for deposits and exits, and its signature has to fit into the
    // extra of a deposit's transaction. The keys for blocks: as many as a period has slots. More than 2^20 of
    // them take too long to make)
    POS_CONFIG_CHECK(c.long_term_winternitz >= 2);
    POS_CONFIG_CHECK(c.long_term_tree_height >= 6 && c.long_term_tree_height <= 20);
    POS_CONFIG_CHECK(c.vote_tree_height >= 2 && c.vote_tree_height <= 16);
    POS_CONFIG_CHECK(c.slots_per_epoch <= (UINT64_C(1) << 20) >> c.vote_tree_height);
    POS_CONFIG_CHECK(c.min_per_epoch_churn_limit >= c.effective_balance_increment);
    POS_CONFIG_CHECK(c.max_per_epoch_activation_exit_churn_limit >= c.effective_balance_increment);
    POS_CONFIG_CHECK(c.churn_limit_quotient >= 1);
    POS_CONFIG_CHECK(c.max_pending_deposits_per_epoch >= 1);
    // (a block with more of a kind than MAX_OPERATIONS_PER_BLOCK is not read)
    POS_CONFIG_CHECK(c.max_proposer_slashings <= MAX_OPERATIONS_PER_BLOCK && c.max_attester_slashings <= MAX_OPERATIONS_PER_BLOCK && c.max_voluntary_exits <= MAX_OPERATIONS_PER_BLOCK);
    // (a validator whose keys the chain does not know brings them with its own block)
    POS_CONFIG_CHECK(c.max_key_announcements >= 1 && c.max_key_announcements <= MAX_OPERATIONS_PER_BLOCK);
    POS_CONFIG_CHECK(c.max_attestations >= 1 && c.max_attestations <= MAX_OPERATIONS_PER_BLOCK);
    POS_CONFIG_CHECK(c.max_withdrawals_per_payload >= 1 && c.max_withdrawals_per_payload <= 1024);
    POS_CONFIG_CHECK(c.max_validators_per_withdrawals_sweep >= 1);
    POS_CONFIG_CHECK(c.min_partial_withdrawal >= 1);
    // the round number is one byte of the shuffling hash input
    POS_CONFIG_CHECK(c.shuffle_round_count >= 1 && c.shuffle_round_count <= 255);
    POS_CONFIG_CHECK(c.proposer_score_boost <= 100);
    POS_CONFIG_CHECK(c.attestation_due_bps >= 1 && c.attestation_due_bps < 10000);
    POS_CONFIG_CHECK(c.maximum_clock_disparity_ms < c.seconds_per_slot * 1000);
    POS_CONFIG_CHECK(c.tax_rate_per_trillion < UINT64_C(1000000000000));
    POS_CONFIG_CHECK(c.tax_window_slots >= 1 && c.tax_window_slots <= 86400 / c.seconds_per_slot);
    POS_CONFIG_CHECK(c.claim_free_weight <= c.claim_max_free_weight && c.claim_max_free_weight <= (UINT64_C(1) << 40));
    POS_CONFIG_CHECK(c.claim_step_weight >= 1 && c.claim_step_weight <= (UINT64_C(1) << 40));
    POS_CONFIG_CHECK(c.free_weight_rise_blocks >= 1 && c.free_weight_fall_blocks >= 1);
    return true;
  }

  crypto::hash config_hash(const config &c)
  {
    std::string text(reinterpret_cast<const char*>(c.network_id), sizeof(c.network_id));
    for (const field_name &f: field_names)
      text += std::string(f.name) + "=" + std::to_string(c.*(f.field)) + ",";
    return crypto::cn_fast_hash(text.data(), text.size());
  }
}
