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
#include <map>
#include <memory>
#include <string>
#include <vector>
#include <stdexcept>
#include "pos_types.h"
#include "serialization/binary_utils.h"

// The state of the proof of stake chain after a block, and the rules that lead from one state to
// the next (Ethereum: the beacon state and its state transition function).

namespace pos
{
  // The validators of each slot of one epoch, in the order that the bits of an attestation refer to.
  struct epoch_committees
  {
    uint64_t epoch;
    crypto::hash seed;
    uint64_t active_count;                // the validators that are active in the epoch
    // Those of them that vote in it, shuffled. All of them, or, if there are more than config::seats_per_epoch, as
    // many as there are seats: the first ones after the shuffle. (Not in Ethereum, where all vote.)
    std::vector<uint64_t> shuffled;
    uint64_t slots_per_epoch;

    // the part of `shuffled` that is the committee of the slot: [first, last)
    void slot_range(uint64_t slot, size_t &first, size_t &last) const
    {
      const uint64_t i = slot % slots_per_epoch;
      first = (size_t)(shuffled.size() * i / slots_per_epoch);
      last = (size_t)(shuffled.size() * (i + 1) / slots_per_epoch);
    }
  };

  // What was slashed in one epoch of the ring of the specification (slashings[epoch %
  // epochs_per_slashings_vector]). The state lists only the epochs in which it is not 0.
  struct slashed_amount
  {
    uint64_t index;                       // epoch % epochs_per_slashings_vector
    uint64_t amount;

    bool operator==(const slashed_amount &o) const { return index == o.index && amount == o.amount; }

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(index)
      VARINT_FIELD(amount)
    END_SERIALIZE()
  };

  // The one-time keys that the validators have announced on a chain (registered_keys), for the period before the
  // current one, the current and the next one. A node keeps a state for every block that is not final yet, and
  // these entries change a few at a time: copies share them in blocks of the validators with neighbouring numbers, and
  // a block of entries is never changed once it is made.
  class key_registry
  {
  public:
    // the entry of the validator for the period, NULL if there is none
    const registered_keys *find(uint64_t validator_index, uint64_t period) const;
    // False if there is one for the validator and the period already: the first one stands.
    bool add(const registered_keys &keys);
    // lets go of the entries for the periods before this one
    void forget_before(uint64_t period);
    size_t size() const;
    crypto::hash hash() const;
    // all entries, by validator and then by period, and back (false if they are not in that order)
    std::vector<registered_keys> to_vector() const;
    bool from_vector(const std::vector<registered_keys> &entries);

  private:
    struct entry_block
    {
      std::vector<registered_keys> entries;       // in the order of to_vector()
      crypto::hash hash;
    };
    void set_block(size_t i, std::vector<registered_keys> &&entries);
    // entry i: the validators from BLOCK_SIZE * i on. NULL: none of them has an entry. The last one is never NULL.
    static const uint64_t BLOCK_SIZE = 64;
    std::vector<std::shared_ptr<const entry_block>> m_blocks;
  };

  // Everything of a state but the validator registry and the validators' keys.
  struct state_core
  {
    uint64_t genesis_time;
    crypto::hash genesis_root;            // id of the last block before proof of stake: slot 0, part of every signature domain
    uint64_t genesis_supply;              // the chain's count of the coins issued up to that block (the figure that
                                          // block subsidies were worked out from; it stops at MONEY_SUPPLY, so what
                                          // the tail emission issued after that is not in it)
    uint64_t slot;
    crypto::hash latest_block_root;
    uint64_t latest_block_slot;
    block_history history;                // not in Ethereum: the ids of all blocks before the latest one
    std::vector<crypto::hash> block_roots;        // ring: block_roots[slot % slots_per_historical_root]
    std::vector<uint64_t> balances;
    // Not in Ethereum. Rewards, and the penalties of the same size, are counted exactly: what they
    // give a balance below one atomic unit is kept here, in units of 1 / config::fraction_denominator().
    // A balance holds balances[i] + balance_fractions[i] / fraction_denominator(); only whole atomic
    // units are paid out.
    std::vector<uint64_t> balance_fractions;
    std::vector<crypto::hash> randao_mixes;       // ring: randao_mixes[epoch % epochs_per_historical_vector]
    // The ring slashings[epoch % epochs_per_slashings_vector] of the specification without its zeros:
    // sorted by index, every amount above 0. (The ring has 32,768 places on the main network.)
    std::vector<slashed_amount> slashings;
    std::vector<uint8_t> previous_epoch_participation;
    std::vector<uint8_t> current_epoch_participation;
    uint8_t justification_bits;                   // bit n: the epoch n epochs ago is justified
    checkpoint previous_justified_checkpoint;
    checkpoint current_justified_checkpoint;
    checkpoint finalized_checkpoint;
    std::vector<uint64_t> inactivity_scores;
    uint64_t next_withdrawal_index;
    uint64_t next_withdrawal_validator_index;
    uint64_t deposit_balance_to_consume;
    uint64_t exit_balance_to_consume;
    uint64_t earliest_exit_epoch;
    shared_queue<pending_deposit> pending_deposits;     // shared between the copies of a state
    std::vector<uint64_t> proposer_lookahead;     // the proposers of the slots of this epoch and the next
    // All rewards ever credited (what penalties took is not taken off), in whole atomic units and, below
    // one, in units of 1 / config::fraction_denominator(); genesis_supply + rewards_paid <= max_supply.
    uint64_t rewards_paid;
    uint64_t rewards_paid_fraction;
    // Not in Ethereum. The network tax on the coins at stake (process_stake_tax): what the balances and the deposits
    // that waited have lost to it and no block has paid out to the mother wallet yet, in whole atomic units and,
    // below one, in units of 1 / config::fraction_denominator(); and everything that blocks have paid out of it.
    uint64_t stake_tax;
    uint64_t stake_tax_fraction;
    uint64_t stake_tax_paid;

    state_core(): genesis_time(0), genesis_root(crypto::null_hash), genesis_supply(0), slot(0), latest_block_root(crypto::null_hash), latest_block_slot(0),
      justification_bits(0), next_withdrawal_index(0), next_withdrawal_validator_index(0), deposit_balance_to_consume(0), exit_balance_to_consume(0),
      earliest_exit_epoch(0), rewards_paid(0), rewards_paid_fraction(0), stake_tax(0), stake_tax_fraction(0), stake_tax_paid(0) {}

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(genesis_time)
      FIELD(genesis_root)
      VARINT_FIELD(genesis_supply)
      VARINT_FIELD(slot)
      FIELD(latest_block_root)
      VARINT_FIELD(latest_block_slot)
      FIELD(history)
      FIELD(block_roots)
      FIELD(balances)
      FIELD(balance_fractions)
      FIELD(randao_mixes)
      FIELD(slashings)
      FIELD(previous_epoch_participation)
      FIELD(current_epoch_participation)
      FIELD(justification_bits)
      FIELD(previous_justified_checkpoint)
      FIELD(current_justified_checkpoint)
      FIELD(finalized_checkpoint)
      FIELD(inactivity_scores)
      VARINT_FIELD(next_withdrawal_index)
      VARINT_FIELD(next_withdrawal_validator_index)
      VARINT_FIELD(deposit_balance_to_consume)
      VARINT_FIELD(exit_balance_to_consume)
      VARINT_FIELD(earliest_exit_epoch)
      FIELD(pending_deposits)
      FIELD(proposer_lookahead)
      VARINT_FIELD(rewards_paid)
      VARINT_FIELD(rewards_paid_fraction)
      VARINT_FIELD(stake_tax)
      VARINT_FIELD(stake_tax_fraction)
      VARINT_FIELD(stake_tax_paid)
    END_SERIALIZE()
  };

  struct state: public state_core
  {
    state(): m_validators_hash_valid(false) {}

    const std::vector<validator> &validators() const { return m_validators.get(); }
    // Every change of the registry goes through here.
    std::vector<validator> &validators_mut() { m_validators_hash_valid = false; m_committees.clear(); return m_validators.mut(); }

    // the one-time keys that this chain knows (not in Ethereum)
    const key_registry &keys() const { return m_keys; }
    key_registry &keys_mut() { return m_keys; }

    uint64_t current_epoch(const config &c) const { return c.epoch_at_slot(slot); }
    uint64_t previous_epoch(const config &c) const { const uint64_t e = current_epoch(c); return e > GENESIS_EPOCH ? e - 1 : e; }

    // The commitment to the whole state that every block carries.
    crypto::hash root() const;

    // The whole state as bytes, and back. A state that was read back is checked for the sizes that
    // the rules rely on, not for being a state that the rules can reach.
    bool store(std::string &blob) const;
    bool load(const std::string &blob, const config &c);

    BEGIN_SERIALIZE_OBJECT()
      FIELDS(*static_cast<state_core*>(this))
      {
        const bool saving = typename Archive<W>::is_saving();
        std::vector<validator> &v = saving ? const_cast<std::vector<validator>&>(m_validators.get()) : validators_mut();
        FIELD_N("validators", v)
        std::vector<registered_keys> k;
        if (saving)
          k = m_keys.to_vector();
        FIELD_N("keys", k)
        if (!saving && !m_keys.from_vector(k))
          return false;
      }
    END_SERIALIZE()

    // The committees of the previous, the current or the next epoch.
    std::shared_ptr<const epoch_committees> committees(uint64_t epoch, const config &c) const;

  private:
    friend void process_epoch(state &s, const config &c, bool draw_proposers);
    cow_vector<validator> m_validators;
    key_registry m_keys;
    mutable bool m_validators_hash_valid;
    mutable crypto::hash m_validators_hash;
    // committees of the epochs around the current one, computed when first asked for
    mutable std::vector<std::shared_ptr<const epoch_committees>> m_committees;
  };

  // ---- hashing and signing ----

  crypto::hash sha256(const void *data, size_t len);
  crypto::hash sha256(const std::string &s);
  template<typename T> crypto::hash hash_object(const T &object)
  {
    std::string blob;
    if (!::serialization::dump_binary(const_cast<T&>(object), blob))
      throw std::runtime_error("failed to serialize a proof of stake object");
    return sha256(blob);
  }
  crypto::hash compute_domain(uint32_t domain_type, const config &c, const crypto::hash &genesis_root);
  crypto::hash compute_signing_root(const crypto::hash &object_root, const crypto::hash &domain);

  crypto::hash attestation_signing_root(const attestation_data &data, const config &c, const crypto::hash &genesis_root);
  crypto::hash block_signing_root(const block_proposal &proposal, const config &c, const crypto::hash &genesis_root);
  crypto::hash voluntary_exit_signing_root(const voluntary_exit &exit, const config &c, const crypto::hash &genesis_root);
  // deposits are signed before the chain has a first proof of stake block: the domain names the network only
  crypto::hash deposit_signing_root(const validator_public_key &pubkey, const withdrawal_address &withdrawal, const config &c);
  bool is_valid_deposit_signature(const deposit &d, const config &c);
  // An announcement of keys is the same on every chain of a network: the one-time key that signs it has to sign no
  // second text on another one.
  crypto::hash key_announcement_signing_root(const validator_public_key &pubkey, uint64_t period, const lms::node &votes, const lms::node &blocks, const config &c);

  // ---- arithmetic ----

  uint64_t integer_squareroot(uint64_t n);
  // floor(a * b / c) without overflow of the product; c > 0. The result must fit 64 bits.
  uint64_t mul_div(uint64_t a, uint64_t b, uint64_t c);

  // ---- shuffling ----

  // The swap-or-not shuffle of the specification: element i of the result is where index i goes.
  std::vector<uint64_t> compute_shuffled_permutation(uint64_t index_count, const crypto::hash &seed, const config &c);
  uint64_t compute_shuffled_index(uint64_t index, uint64_t index_count, const crypto::hash &seed, const config &c);

  // ---- reading a state ----

  std::vector<uint64_t> get_active_validator_indices(const state &s, uint64_t epoch);
  crypto::hash get_seed(const state &s, uint64_t epoch, uint32_t domain_type, const config &c);
  uint64_t get_total_active_balance(const state &s, const config &c);
  bool get_block_root_at_slot(const state &s, uint64_t slot, const config &c, crypto::hash &root);
  bool get_block_root(const state &s, uint64_t epoch, const config &c, crypto::hash &root);
  // the proposer of the state's slot
  uint64_t get_beacon_proposer_index(const state &s, const config &c);
  // the proposers of all slots of an epoch, drawn from the state as it is
  std::vector<uint64_t> get_beacon_proposer_indices(const state &s, uint64_t epoch, const config &c);
  // the committee of a slot of the previous, current or next epoch
  bool get_beacon_committee(const state &s, uint64_t slot, const config &c, std::vector<uint64_t> &committee);
  // The committees of a later epoch as the chain that ends with this state has them if no block
  // comes before the epoch starts: those of the state that process_slots() gives for its first
  // slot, for a small part of the work. Null if that state cannot be reached.
  std::shared_ptr<const epoch_committees> get_committees_without_blocks(const state &s, uint64_t epoch, const config &c);
  // Whether a validator that a state does not hold may be active in a later epoch although no
  // block comes before that. It takes a deposit that waits in the state, some epochs, and a chain
  // that loses all its validators: epochs get final by themselves there.
  bool can_join_without_blocks(const state &s, uint64_t epoch, const config &c);
  // The keys of these validators, by their numbers: of all whose turn is set by the start of the
  // epoch, be it a turn that comes later.
  std::map<uint64_t, validator_public_key> get_joined_without_blocks(const state &s, uint64_t epoch, const config &c);
  // The validators that an attestation's bits name, in the order of the bits and so of its signatures. False if the
  // bits do not fit the committee, if none is set, or if there is not a signature for each.
  bool get_attesting_indices(const state &s, const attestation &a, const config &c, std::vector<uint64_t> &indices);
  bool get_attesting_indices(const epoch_committees &committees, const attestation &a, std::vector<uint64_t> &indices);
  // The keys that the validator signs with in that epoch as far as this chain knows them. NULL: it knows none.
  const registered_keys *get_registered_keys(const state &s, uint64_t validator_index, uint64_t epoch, const config &c);
  // Whether the signature is the validator's, by the keys that this chain knows. `signing_root` is that of the vote,
  // `target_epoch` the epoch that the vote is for. `way`: see lms::verify().
  bool is_valid_vote_signature(const state &s, uint64_t validator_index, uint64_t target_epoch, const crypto::hash &signing_root, const hash_signature &signature, const config &c, std::vector<lms::node> *way = NULL);
  // the same for a vote on its own
  bool is_valid_vote(const state &s, const single_attestation &vote, const config &c, std::vector<lms::node> *way = NULL);
  bool is_slashable_attestation_data(const attestation_data &d1, const attestation_data &d2);
  // the base reward of an epoch: what a validator earns in it when it does every duty
  uint64_t get_base_reward(const state &s, uint64_t index, const config &c);
  uint64_t get_finality_delay(const state &s, const config &c);
  bool is_in_inactivity_leak(const state &s, const config &c);
  uint64_t get_balance_churn_limit(const state &s, const config &c);
  uint64_t get_activation_exit_churn_limit(const state &s, const config &c);
  // the payouts that the next block has to make
  std::vector<withdrawal> get_expected_withdrawals(const state &s, const config &c);
  // The tax on the coins at stake that the next block has to pay out to the mother wallet: all whole atomic units
  // that have gathered, once they are worth an output (min_partial_withdrawal, as a validator's payout). 0: none.
  uint64_t get_expected_stake_tax_payout(const state &s, const config &c);

  // ---- the state transition ----

  // The state at the start of proof of stake. `deposits` are all deposits made up to and including
  // the block `genesis_root`, in chain order. Validators whose deposits reach the minimum stake
  // are active from the first epoch.
  state initialize_state(const crypto::hash &genesis_root, uint64_t genesis_time, uint64_t genesis_supply, const std::vector<deposit> &deposits, const config &c);
  // how many validators of such a state would be active: proof of stake starts when this reaches the minimum
  uint64_t count_genesis_validators(const std::vector<deposit> &deposits, const config &c);

  // Moves the state forward to the given slot without a block (slot > s.slot).
  bool process_slots(state &s, uint64_t slot, const config &c, std::string &err);
  // With draw_proposers false the state does not learn who proposes in the epoch after the next.
  // Drawing them is most of the work, and nothing but blocks asks for it.
  void process_epoch(state &s, const config &c, bool draw_proposers = true);

  // Applies a block to the state of its parent, moved to the block's slot. With verify false the
  // signatures and the state root are taken as checked (blocks from the node's own database, and
  // blocks that a trusted one vouches for): the block may be one whose signatures are gone.
  // The signature of the block itself is not part of this, nor is that the body's randao_reveal is
  // the one-time key that it is made with: verify_block_signature() looks at both.
  // `payouts`, if given, receives what the block's miner transaction has to pay out.
  bool process_block(state &s, const block_info &b, const config &c, bool verify, block_payouts *payouts, std::string &err);
  bool state_transition(state &s, const block_info &b, const config &c, bool verify, block_payouts *payouts, std::string &err);
  // Whether the block is signed by the validator with this key, its proposer, and shows the one-time key that it is
  // signed with. `known` are the keys that the state before the block has of the validator for the block's period. If it has
  // none (NULL), the block has to bring the proposer's own announcement of them.
  // `keys`, if given, receives the root that the signature was checked with.
  bool verify_block_signature(const block_info &b, const validator_public_key &proposer, const registered_keys *known, uint64_t genesis_time, const crypto::hash &genesis_root,
      const config &c, std::string &err, lms::node *keys = NULL);
  // the proposer's own announcement of the keys of the block's period in a block, NULL if it has none
  const announced_keys *get_proposers_announcement(const block_info &b, uint64_t genesis_time, const config &c);
  // The state root that a block names: the root of the state after the block, taken with the
  // field for the newest block's root set to zero. That root is the block's own id, which covers
  // the state root that the block names, so it cannot be part of it. (Ethereum leaves the state
  // root out of the block header that it keeps in the state for the same reason.)
  crypto::hash state_root_for_block(state &s);

  // Not in Ethereum's block: what a block that is made on top of the state, moved to the block's slot, has to say of
  // the blocks before it (block_info::history). Nothing, if it is not the first one of an epoch.
  std::vector<crypto::hash> get_block_history(const state &s, const config &c);

  // Parts of the transition that the fork choice and the block producer use on their own.
  void process_justification_and_finalization(state &s, const config &c);
  // Not in Ethereum. The network tax on the coins at stake, a step of process_epoch: every balance, of a validator
  // that is active or not, loses what an output loses in the seconds of an epoch (pos_tax.h: the balance and its
  // fraction of an atomic unit together are multiplied by tax_factor_after(seconds_per_epoch(), tax_rate_per_trillion)
  // and rounded down to a unit of the fraction). What the balances lose is added to stake_tax and stake_tax_fraction.
  // A deposit pays for the time that it waits when it is credited, in the same way: for the seconds from the slot of
  // its block to the end of the epoch that credits it. So coins pay the tax from the block that takes them to stake
  // to the end of the last epoch before the block that pays them out.
  void process_stake_tax(state &s, const config &c);
  // (a state that refuses an announcement, an attestation, a proof or an exit is left as it was)
  // Not in Ethereum: the keys that a validator will sign with (key_announcement). A validator that has duties or will
  // have some can announce them for the current period and for the next one, once for each.
  bool process_key_announcement(state &s, const key_announcement &a, const config &c, bool verify, std::string &err);
  // Not in Ethereum: every vote of an attestation has to earn its validator a participation flag that it does not have
  // yet. Votes do not add up to one signature here, so votes that come again would make blocks large for nothing.
  bool process_attestation(state &s, const attestation &a, const config &c, bool verify, std::string &err);
  // Takes the votes out of an attestation that a block of this state's slot could not hold: those that earn nothing
  // there and, with `verify`, those whose signature is not their validator's by the keys that this chain knows. False
  // if nothing is left, or if such a block could hold none of them for another reason.
  bool trim_attestation(const state &s, attestation &a, const config &c, bool verify);
  bool process_proposer_slashing(state &s, const proposer_slashing &ps, const config &c, bool verify, std::string &err);
  bool process_attester_slashing(state &s, const attester_slashing &as, const config &c, bool verify, std::string &err);
  bool process_voluntary_exit(state &s, const signed_voluntary_exit &e, const config &c, bool verify, std::string &err);

  // What process_key_announcement, process_proposer_slashing, process_attester_slashing and
  // process_voluntary_exit check, without their effect: for a node that asks whether to keep, pass
  // on or put into a block what it holds. `objective`, if given, says of a refusal whether every
  // state would refuse it: the message contradicts itself or carries a signature that is not its
  // signer's. A refusal that is not objective depends on the chain that is asked (a validator that
  // it does not know, that has left already, an exit that is not due, a proof without the keys that
  // it is signed with where the chain knows other keys or none).
  bool check_key_announcement(const state &s, const key_announcement &a, const config &c, bool verify, std::string &err, bool *objective = NULL);
  bool check_proposer_slashing(const state &s, const proposer_slashing &ps, const config &c, bool verify, std::string &err, bool *objective = NULL);
  bool check_attester_slashing(const state &s, const attester_slashing &as, const config &c, bool verify, std::string &err, bool *objective = NULL);
  bool check_voluntary_exit(const state &s, const signed_voluntary_exit &e, const config &c, bool verify, std::string &err, bool *objective = NULL);
}
