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

#pragma once

#include <cstdint>
#include <string>
#include "crypto/hash.h"

// The parameters of Rapd's proof of stake.
//
// The rules are the ones of Ethereum's consensus layer (ethereum/consensus-specs v1.7.2, the Fulu
// rule set), without the parts that only exist for Ethereum's execution layer, light clients and
// data availability. The names below are the names of that specification in lower case, so that
// each rule can be compared with its source.
//
// What is different from Ethereum on purpose:
//  - the reward. A validator that does its duties earns reward_numerator / reward_denominator
//    (twice) of its staked amount per year. Ethereum's base reward, which falls with the square
//    root of all stake, and its scaling by the share of validators that took part are not used.
//    Rewards and the penalties of the same size are counted to fractions of an atomic unit, so
//    that a small stake earns exactly that much;
//  - a slot lasts three seconds (Ethereum: 12), an epoch still has 32 slots. Ethereum's waiting times
//    that are meant as hours or days are kept in hours and days, which makes them 4 times as
//    many epochs;
//  - the coin amounts: every validator has the same stake, 10 coins, where Ethereum has stakes from
//    32 to 2048 ETH. A deposit is that amount exactly, so that the amounts on the chain say nothing
//    about who stakes, and a validator is made to leave at 5 coins;
//  - the start. On a public network the program names the height of the first proof of stake
//    block, the block before it, the time of slot 0 and the first validators (start_height below,
//    pos_chain.h), where Ethereum counted deposits on its old chain. A test chain can still start
//    that way (deposit_start_height);
//  - one committee per slot. Ethereum splits the validators of a slot into up to 64 committees to
//    spread the load of its gossip network, which Rapd does not have;
//  - the signatures. Validators sign with hash-based one-time keys (validator_keys.h) where Ethereum
//    uses BLS signatures over the curve BLS12-381. Those add up: one signature in a block stands for a
//    whole committee. These do not, so a block holds a signature for every vote, and a vote is only
//    taken into a block if it still earns its validator something there. For the same reason no more
//    than seats_per_epoch validators vote in an epoch. Where there are more, they are drawn for each
//    epoch, and what a vote or its absence is worth counts as many times as there are validators for a
//    seat: over time everybody earns the same as if all voted. An epoch is justified by two thirds of
//    the stake of those who had a seat;
//  - the random numbers that proposers and committees are drawn with. Ethereum mixes in a hash of the
//    proposer's signature of the epoch, which is fixed as a BLS key has one signature of a text. Here
//    it is a hash of the public half of the one-time key that the block is signed with. It is fixed
//    too: the validator has announced the root of all its keys hours before (state::keys), and it is
//    mixed in only if that was two epochs before the block or more;
//  - the network tax (pos_tax.h). Coins at stake pay it as coins in wallets do: at the end of
//    every epoch each balance loses what an output loses in the seconds of an epoch, and a deposit
//    loses, when it is credited, what an output loses in the time that the deposit has waited. The
//    mother wallet gets it with a block's miner transaction once it is worth an output. A validator
//    takes its turn to become active when its deposits add up to a full stake, whatever the tax has
//    left of them by then;
//  - a stake counts in full again as soon as the balance covers it. By Ethereum's rule a balance has
//    to be a step and a quarter above the stake that counts before more of it counts, which a
//    balance at the top never is, as what it holds above the stake is paid out;
//  - the head of the chain when no chain has the justified checkpoint that the fork choice knows.
//    That checkpoint can come from the state of a block as it would be at the end of its epoch,
//    and a later block of the epoch can take the justification back by slashing a validator that
//    voted for it. Ethereum's rule then lets no block on top of the justified one be the head,
//    and with few validators the chain stops and does not start again by itself. Rapd goes on
//    with the chains on top of the justified block whose state has the newest justified
//    checkpoint (fork_choice.cpp, compute_viable).

namespace pos
{
  const uint64_t FAR_FUTURE_EPOCH = UINT64_MAX;
  const uint64_t GENESIS_SLOT = 0;
  const uint64_t GENESIS_EPOCH = 0;
  const uint64_t JUSTIFICATION_BITS_LENGTH = 4;

  // participation flags of an attestation (Altair)
  const unsigned TIMELY_SOURCE_FLAG_INDEX = 0;
  const unsigned TIMELY_TARGET_FLAG_INDEX = 1;
  const unsigned TIMELY_HEAD_FLAG_INDEX = 2;
  const unsigned PARTICIPATION_FLAG_COUNT = 3;

  // The shares of the base reward. Ethereum: source 14, target 26, head 14, sync committee 2,
  // proposer 8, of 64. Rapd has no sync committees; their 2 went to the target vote, the vote that
  // finality is made of, so that the shares still add up to the whole base reward.
  const uint64_t TIMELY_SOURCE_WEIGHT = 14;
  const uint64_t TIMELY_TARGET_WEIGHT = 28;
  const uint64_t TIMELY_HEAD_WEIGHT = 14;
  const uint64_t PROPOSER_WEIGHT = 8;
  const uint64_t WEIGHT_DENOMINATOR = 64;
  const uint64_t PARTICIPATION_FLAG_WEIGHTS[PARTICIPATION_FLAG_COUNT] = {TIMELY_SOURCE_WEIGHT, TIMELY_TARGET_WEIGHT, TIMELY_HEAD_WEIGHT};

  // signature domains
  const uint32_t DOMAIN_BEACON_PROPOSER = 0;
  const uint32_t DOMAIN_BEACON_ATTESTER = 1;
  const uint32_t DOMAIN_DEPOSIT = 3;
  const uint32_t DOMAIN_VOLUNTARY_EXIT = 4;
  const uint32_t DOMAIN_KEY_ANNOUNCEMENT = 5;       // not in Ethereum

  // limits that keep a hostile block or message from making a node allocate without bound;
  // none of them can be reached by a valid block
  const uint64_t MAX_VALIDATORS_PER_SLOT = 1 << 22;
  const uint64_t MAX_DEPOSITS_PER_BLOCK = 4096;
  // proofs, votes, exits and key announcements of one block, each kind: the rules of a network allow no
  // more than this
  const uint64_t MAX_OPERATIONS_PER_BLOCK = 1024;

  struct config
  {
    // identity of the network, part of every signature domain
    unsigned char network_id[16];

    // time
    uint64_t seconds_per_slot;
    uint64_t slots_per_epoch;
    uint64_t min_seed_lookahead;
    uint64_t max_seed_lookahead;
    uint64_t min_attestation_inclusion_delay;
    uint64_t min_epochs_to_inactivity_penalty;
    uint64_t min_validator_withdrawability_delay;   // epochs
    uint64_t shard_committee_period;                // epochs a validator has to be active before it may exit
    uint64_t epochs_per_slashings_vector;
    uint64_t epochs_per_historical_vector;          // RANDAO mixes kept
    uint64_t slots_per_historical_root;             // block roots kept

    // start of proof of stake, in one of two ways (both 0: proof of stake is off)
    uint64_t start_height;                          // the height of the first proof of stake block, which the validators
                                                    // that the network's settings name make (pos_chain::set_start)
    uint64_t genesis_time;                          // with start_height: the second (Unix time) at which slot 0 starts
    uint64_t deposit_start_height;                  // test chains: deposits in blocks of the old kind count from this
                                                    // height on, and proof of stake starts once enough validators have a stake
    uint64_t min_genesis_active_validator_count;

    // amounts, in atomic units
    uint64_t min_deposit_amount;
    uint64_t max_deposit_amount;                    // a payment to the stake address of more is no deposit either
    uint64_t min_activation_balance;
    uint64_t max_effective_balance;
    uint64_t effective_balance_increment;
    uint64_t ejection_balance;
    uint64_t hysteresis_quotient;
    uint64_t hysteresis_downward_multiplier;
    uint64_t hysteresis_upward_multiplier;

    // reward: base reward of an epoch = effective balance * reward_numerator * seconds of an epoch
    //         / (reward_denominator * seconds_per_year)
    uint64_t reward_numerator;
    uint64_t reward_denominator;
    uint64_t seconds_per_year;
    // no reward is paid that would lift the count of coins issued (the state's genesis_supply
    // and rewards_paid together) above this
    uint64_t max_supply;

    // penalties
    uint64_t inactivity_score_bias;
    uint64_t inactivity_score_recovery_rate;
    uint64_t inactivity_penalty_quotient;
    uint64_t min_slashing_penalty_quotient;
    uint64_t whistleblower_reward_quotient;
    uint64_t proportional_slashing_multiplier;

    // votes (not in Ethereum): at most so many validators vote in an epoch, drawn for each epoch if there are more
    uint64_t seats_per_epoch;

    // the keys that validators sign with (not in Ethereum, see validator_keys.h)
    uint64_t long_term_tree_height;                 // a validator's long-term key has 2^this one-time keys
    uint64_t long_term_winternitz;
    uint64_t vote_tree_height;                      // the keys for blocks and votes are announced for 2^this epochs at once
    uint64_t one_time_winternitz;

    // validator set changes
    uint64_t min_per_epoch_churn_limit;                   // amount
    uint64_t max_per_epoch_activation_exit_churn_limit;   // amount
    uint64_t churn_limit_quotient;
    uint64_t max_pending_deposits_per_epoch;

    // block contents
    uint64_t max_key_announcements;
    uint64_t max_proposer_slashings;
    uint64_t max_attester_slashings;
    uint64_t max_attestations;
    uint64_t max_voluntary_exits;
    uint64_t max_withdrawals_per_payload;
    uint64_t max_validators_per_withdrawals_sweep;
    uint64_t min_partial_withdrawal;                // rewards are paid out once a validator has gathered this much

    // shuffling
    uint64_t shuffle_round_count;

    // fork choice
    uint64_t proposer_score_boost;          // percent of the stake of one slot
    uint64_t attestation_due_bps;           // part of a slot after which validators attest
    uint64_t maximum_clock_disparity_ms;

    // network tax (pos_tax.h): the share of every output's amount that is taken each second, in millionths of a
    // millionth, and how many slots after the slot that a transaction counts its tax to it may be in a block
    uint64_t tax_rate_per_trillion;
    uint64_t tax_window_slots;
    // coin-age rule (pos::claim_needed): the transactions of a block up to the free part of its weight need no claim; after
    // it a transaction needs a claim of a unit per 1024 bytes of its weight, doubled every claim_step_weight bytes
    uint64_t claim_step_weight;
    // The free part is between these, in bytes, and follows what the blocks hold (pos::next_free_weight): a block that
    // holds more raises it by one part in free_weight_rise_blocks of the difference, and every block lowers it by one part
    // in free_weight_fall_blocks of what it has above the least
    uint64_t claim_free_weight;       // the least, and that of the first proof of stake block
    uint64_t claim_max_free_weight;
    uint64_t free_weight_rise_blocks;
    uint64_t free_weight_fall_blocks;

    uint64_t seconds_per_epoch() const { return seconds_per_slot * slots_per_epoch; }
    uint64_t epochs_per_key_period() const { return UINT64_C(1) << vote_tree_height; }
    // The unit of state::balance_fractions: the base reward of an epoch is a whole number of these,
    // and so is each share of it (WEIGHT_DENOMINATOR) and each share of the proposer's part of it.
    uint64_t fraction_denominator() const { return reward_denominator * seconds_per_year * WEIGHT_DENOMINATOR * (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT); }
    uint64_t epoch_at_slot(uint64_t slot) const { return slot / slots_per_epoch; }
    uint64_t start_slot_at_epoch(uint64_t epoch) const { return epoch * slots_per_epoch; }
    uint64_t activation_exit_epoch(uint64_t epoch) const { return epoch + 1 + max_seed_lookahead; }
    bool enabled() const { return start_height != 0 || deposit_start_height != 0; }
    // whether the network's settings name the start (and not the deposits on the old chain)
    bool named_start() const { return start_height != 0; }
    // the lowest height that a proof of stake block can have
    uint64_t first_pos_height() const { return start_height != 0 ? start_height : deposit_start_height + 1; }
  };

  // Ethereum's values for a 3 second slot and Rapd's stake (10 coins for every validator).
  config mainnet_config();
  // Small numbers and short times for test chains (regtest), after the "minimal" preset of the specification.
  config test_config();

  // Sets fields of a configuration from a text of the form "name=value,name=value". Only used for
  // test chains. Returns false and names the faulty part in err when a name is unknown or a value
  // is not a number. The result is checked with check_config.
  bool apply_config_overrides(config &c, const std::string &overrides, std::string &err);

  // The relations between the values that the code relies on.
  bool check_config(const config &c, std::string &err);

  // A hash of all values of a configuration: what a state worked out under one of them is stored with.
  crypto::hash config_hash(const config &c);
}
