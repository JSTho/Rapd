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

// The proof of stake as the block chain sees it (cryptonote::pos_chain), fed with real blocks,
// votes, exits and proofs the way a node is fed by its peers.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include "gtest/gtest.h"
#include "cryptonote_config.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/pos_chain.h"
#include "pos/pos_state.h"
#include "pos/fork_choice.h"
#include "pos_test_keys.h"

namespace
{
  typedef cryptonote::pos_chain::block_result block_result;
  typedef cryptonote::pos_chain::message_result message_result;

  // (the start lies in the middle of an epoch of the clock and of a key period: with the test rules the keys of a
  // new period are signed with from epoch 6 on, then from epoch 14 on)
  const uint64_t START_TIME = 1700000077;
  const uint64_t START_SUPPLY = UINT64_C(100000000000000000);

  crypto::hash tag_hash(const std::string &tag, uint64_t n = 0)
  {
    return pos::sha256(tag + ":" + std::to_string(n));
  }

  // How proof of stake starts here. A public network names its first proof of stake block and its
  // first validators; a test chain can start from deposits instead. The validators, the slots and
  // their times are the same either way (the named start counts the validators' stakes as new
  // coins). The tests run with the named start, and with the start from deposits when
  // RAPD_TEST_POS_START=deposits is in the environment.
  enum class start_kind { named, deposits };

  start_kind default_start()
  {
    const char *kind = getenv("RAPD_TEST_POS_START");
    return kind && std::string(kind) == "deposits" ? start_kind::deposits : start_kind::named;
  }

  // A node's proof of stake part, and validators that feed it. Every node made with the same
  // number of validators has the same keys and starts from the same block, so what one makes
  // another can be given.
  struct chain_sim
  {
    const start_kind kind;
    pos::config c;
    cryptonote::pos_chain chain;
    std::vector<pos::validator_secret_key> secrets;                   // validator i has key i
    std::vector<std::shared_ptr<const pos::long_term_key>> sks;
    std::vector<pos::validator_public_key> pks;
    std::vector<pos::deposit> deposits;         // of the validators that it starts with
    crypto::hash anchor;
    std::vector<std::pair<cryptonote::block, crypto::hash>> blocks;   // what step() made
    bool announces = true;                      // whether make_block() begins with announce()
    std::string err;

    explicit chain_sim(size_t validators, const pos::config &config = pos::test_config(), start_kind start_as = default_start()): kind(start_as)
    {
      // the block at height 1 is the last one of the old kind
      c = config;
      c.start_height = kind == start_kind::named ? 2 : 0;
      c.genesis_time = kind == start_kind::named ? START_TIME : 0;
      c.deposit_start_height = kind == start_kind::named ? 0 : 1;
      if (!chain.set_config(c, err))
        throw std::runtime_error("configuration: " + err);
      for (size_t i = 0; i < validators; ++i)
        deposits.push_back(new_validator(i));
      anchor = tag_hash("anchor");
      if (kind == start_kind::named && !chain.set_start(anchor, deposits, err))
        throw std::runtime_error("the named start: " + err);
      if (!start())
        throw std::runtime_error("proof of stake did not start");
      if (chain.anchor().height != 1 || chain.anchor().id != anchor || chain.anchor().genesis_time != START_TIME || chain.anchor().supply != start_supply())
        throw std::runtime_error("proof of stake did not start as expected");
      const std::shared_ptr<const pos::state> s = chain.get_state_at_slot(anchor, 0, err);
      if (!s || s->validators().size() != validators)
        throw std::runtime_error("no state at the start");
      for (size_t i = 0; i < validators; ++i)
        if (!(s->validators()[i].pubkey == pks[i]))
          throw std::runtime_error("validators are not in the order of their keys");
    }

    // Gives the chain the last block of the old kind (also once more, after a reset): the block that the start
    // names, a second older than slot 0, or the block that brings the deposits, whose time is that of slot 0.
    bool start(uint64_t now_ms = START_TIME * 1000)
    {
      if (kind == start_kind::named)
        return chain.on_old_block_added(1, anchor, START_TIME - 1, START_SUPPLY, std::vector<pos::deposit>(), now_ms) && chain.started();
      return chain.on_old_block_added(1, anchor, START_TIME, START_SUPPLY, deposits, now_ms) && chain.started();
    }

    // the count of the coins issued that the rewards add to: a named start makes the first validators' stakes
    uint64_t start_supply() const
    {
      return START_SUPPLY + (kind == start_kind::named ? deposits.size() * c.min_activation_balance : 0);
    }

    // makes the keys of validator i, which has to be the next one, and its deposit
    pos::deposit new_validator(size_t i)
    {
      if (i != sks.size())
        throw std::runtime_error("not the next validator");
      const pos::validator_secret_key secret = pos_test::secret_key(i);
      const std::shared_ptr<const pos::long_term_key> sk = pos_test::long_term_key(secret, c);
      pos::deposit d;
      d.pubkey = sk->public_key();
      // (keys of an address: points of the curve)
      crypto::secret_key spend, view;
      crypto::hash_to_scalar(tag_hash("spend", i).data, sizeof(crypto::hash), spend);
      crypto::hash_to_scalar(tag_hash("view", i).data, sizeof(crypto::hash), view);
      if (!crypto::secret_key_to_public_key(spend, d.withdrawal.spend) || !crypto::secret_key_to_public_key(view, d.withdrawal.view))
        throw std::runtime_error("address derivation failed");
      d.amount = c.min_activation_balance;
      if (!sk->sign_deposit(pos::deposit_signing_root(d.pubkey, d.withdrawal, c), d.signature))
        throw std::runtime_error("signing failed");
      secrets.push_back(secret);
      sks.push_back(sk);
      pks.push_back(d.pubkey);
      return d;
    }

    // the one-time keys of a validator for the period that an epoch lies in
    const pos::period_keys &keys_of(uint64_t validator, uint64_t epoch) const
    {
      return *pos_test::keys_of_epoch(secrets[validator], START_TIME, epoch, c);
    }

    // What validators do: each one announces its keys of this period and of the next one, for a start as soon as
    // it can. (A node turns down those of a validator that its chain does not know yet.)
    void announce()
    {
      const pos::fork_choice *fc = chain.fork_choice();
      const uint64_t period = pos::key_period(START_TIME, fc->current_epoch(), c);
      std::string e;
      for (uint64_t p = period; p <= period + 1; ++p)
        for (uint64_t i = 0; i < secrets.size(); ++i)
          if (chain.add_key_announcement(pos_test::announcement(i, *pos_test::period_keys(secrets[i], p, c)), fc->time_ms(), e) == message_result::invalid)
            throw std::runtime_error("the announcement of a validator's keys is not valid: " + e);
    }

    // Whether the chain of a block knows what a validator signs its votes of an epoch with. One whose keys it does not
    // know does not vote.
    bool can_vote(const crypto::hash &block, uint64_t validator, uint64_t epoch) const
    {
      const pos::fork_choice::node *n = chain.fork_choice()->get_node(block);
      return n && pos::get_registered_keys(*n->post_state, validator, epoch, c);
    }

    // the time `into_ms` after the start of a slot
    uint64_t ms(uint64_t slot, uint64_t into_ms = 0) const
    {
      return (START_TIME + slot * c.seconds_per_slot) * 1000 + into_ms;
    }

    // when honest validators vote: a third into the slot
    uint64_t vote_ms(uint64_t slot) const
    {
      return ms(slot, c.seconds_per_slot * 1000 / 3);
    }

    // The block of the validator drawn for `slot` on top of `parent`, as that validator makes
    // it, with what the validators have announced. Blocks that differ only in `nonce` are different blocks.
    bool make_block(const crypto::hash &parent, uint64_t slot, cryptonote::block &b, crypto::hash &id, uint32_t nonce = 0, const std::vector<pos::deposit> &deposits = std::vector<pos::deposit>())
    {
      if (announces)
        announce();
      const std::shared_ptr<const pos::state> s = chain.get_state_at_slot(parent, slot, err);
      if (!s)
        return false;
      const uint64_t proposer = pos::get_beacon_proposer_index(*s, c);
      if (proposer >= sks.size())
      {
        err = "no validator is drawn for the slot";
        return false;
      }
      b = cryptonote::block();
      b.major_version = HF_VERSION_ETH_POS;
      b.minor_version = HF_VERSION_ETH_POS;
      b.prev_id = parent;
      b.timestamp = START_TIME + slot * c.seconds_per_slot;
      b.nonce = nonce;
      b.pos_slot = slot;
      cryptonote::pos_chain::block_meta meta;
      if (!chain.make_block_body(parent, slot, keys_of(proposer, c.epoch_at_slot(slot)), deposits, b, meta, err))
        return false;
      // (pos_chain does not look at the miner transaction; the block's id covers it)
      b.miner_tx.set_null();
      b.miner_tx.version = 2;
      cryptonote::txin_gen in;
      in.height = slot;
      b.miner_tx.vin.push_back(in);
      return sign_block(b, proposer, id);
    }

    // signs a block as if the validator had made it: the block shows the one-time key that it is signed with
    bool sign_block(cryptonote::block &b, uint64_t validator, crypto::hash &id)
    {
      if (!keys_of(validator, c.epoch_at_slot(b.pos_slot)).get_block_key(START_TIME, b.pos_slot, b.pos_body.randao_reveal))
      {
        err = "no one-time key for the slot";
        return false;
      }
      cryptonote::set_pos_signatures_hash(b);
      b.invalidate_hashes();
      id = cryptonote::get_block_hash(b);
      return put_signature(b, id, validator);
    }

    // puts the signature of a validator under a block, whoever made it, and leaves the rest as it is
    bool put_signature(cryptonote::block &b, const crypto::hash &id, uint64_t validator)
    {
      if (!chain.sign_block(b, id, keys_of(validator, c.epoch_at_slot(b.pos_slot)), b.pos_signature))
      {
        err = "failed to sign the block";
        return false;
      }
      return true;
    }

    block_result add_block(const cryptonote::block &b, const crypto::hash &id, uint64_t at_ms)
    {
      const block_result r = chain.prepare_block(b, id, at_ms, err);
      if (r != block_result::ok)
        return r;
      return chain.accept_block(b, id, err) ? block_result::ok : block_result::error;
    }

    // what a validator that sees `block` as the head of the chain votes for in `slot`
    bool vote_data(const crypto::hash &block, uint64_t slot, pos::attestation_data &data)
    {
      const pos::fork_choice::node *n = chain.fork_choice()->get_node(block);
      const std::shared_ptr<const pos::state> s = chain.get_state_at_slot(block, slot, err);
      if (!n || !s)
        return false;
      data.slot = slot;
      data.beacon_block_root = block;
      data.source = s->current_justified_checkpoint;
      data.target.epoch = c.epoch_at_slot(slot);
      const uint64_t start_slot = c.start_slot_at_epoch(data.target.epoch);
      if (start_slot >= n->slot)
        data.target.root = block;
      else if (!pos::get_block_root_at_slot(*s, start_slot, c, data.target.root))
      {
        err = "the block that the epoch starts from is not in the state";
        return false;
      }
      return true;
    }

    // the committee of a slot on the chain of a block
    std::vector<uint64_t> committee(const crypto::hash &block, uint64_t slot)
    {
      std::vector<uint64_t> members;
      const std::shared_ptr<const pos::state> s = chain.get_state_at_slot(block, slot, err);
      if (!s || !pos::get_beacon_committee(*s, slot, c, members))
        members.clear();
      return members;
    }

    crypto::hash signing_root(const pos::attestation_data &data) const
    {
      return pos::attestation_signing_root(data, c, anchor);
    }

    bool sign_vote_data(uint64_t validator, const pos::attestation_data &data, pos::hash_signature &signature) const
    {
      return keys_of(validator, data.target.epoch).sign_vote(START_TIME, data.target.epoch, signing_root(data), signature);
    }

    // the vote of a validator, as it goes to other nodes
    bool sign_vote_of(uint64_t validator, const pos::attestation_data &data, pos::single_attestation &vote)
    {
      vote.attester_index = validator;
      vote.data = data;
      return sign_vote_data(validator, data, vote.signature);
    }

    // the vote of a validator for a block, as a proof carries it, with the announcement of its keys or without
    pos::signed_vote vote_for_proof(uint64_t validator, const pos::attestation_data &data, uint64_t signer, bool with_keys = true) const
    {
      pos::signed_vote v;
      v.data = data;
      if (!sign_vote_data(signer, data, v.signature))
        throw std::runtime_error("signing failed");
      if (with_keys)
        v.keys.push_back(keys_of(validator, data.target.epoch).announced());
      return v;
    }

    // the same of a block that a validator signed
    pos::signed_block_proposal proposal_for_proof(uint64_t validator, uint64_t slot, const crypto::hash &block, uint64_t signer, bool with_keys = true) const
    {
      pos::signed_block_proposal p;
      p.message.slot = slot;
      p.message.proposer_index = validator;
      p.message.block_root = block;
      const uint64_t epoch = c.epoch_at_slot(slot);
      if (!keys_of(signer, epoch).sign_block(START_TIME, slot, pos::block_signing_root(p.message, c, anchor), p.signature))
        throw std::runtime_error("signing failed");
      if (with_keys)
        p.keys.push_back(keys_of(validator < secrets.size() ? validator : signer, epoch).announced());
      return p;
    }

    pos::signed_voluntary_exit signed_exit(uint64_t validator, uint64_t from_epoch, uint64_t signer) const
    {
      pos::signed_voluntary_exit e;
      e.message.epoch = from_epoch;
      e.message.validator_index = validator;
      if (!sks[signer]->sign_exit(pos::voluntary_exit_signing_root(e.message, c, anchor), e.signature))
        throw std::runtime_error("signing failed");
      return e;
    }

    // the vote of the member at `position` of the committee of the vote's slot
    bool sign_vote(const pos::attestation_data &data, size_t position, pos::single_attestation &vote)
    {
      const std::vector<uint64_t> members = committee(data.beacon_block_root, data.slot);
      if (position >= members.size())
      {
        err = "the committee has no such member";
        return false;
      }
      return sign_vote_of(members[position], data, vote);
    }

    // a vote in the form in which blocks carry votes
    pos::attestation in_block_form(const pos::single_attestation &vote)
    {
      const std::vector<uint64_t> members = committee(vote.data.beacon_block_root, vote.data.slot);
      pos::attestation a;
      a.aggregation_bits = pos::bitlist(members.size());
      a.aggregation_bits.set(std::find(members.begin(), members.end(), vote.attester_index) - members.begin());
      a.data = vote.data;
      a.signatures.push_back(vote.signature);
      return a;
    }

    // One slot as honest validators make it: the block early in the slot, on the head of the
    // chain, and the votes of the slot's committee for the head a third into the slot.
    bool step(uint64_t slot, bool with_block = true, bool with_votes = true)
    {
      if (with_block)
      {
        cryptonote::block b;
        crypto::hash id;
        if (!make_block(chain.get_head(), slot, b, id))
          return false;
        if (add_block(b, id, ms(slot, 100)) != block_result::ok)
          return false;
        blocks.push_back(std::make_pair(b, id));
      }
      if (with_votes)
      {
        chain.on_tick(vote_ms(slot));
        pos::attestation_data data;
        if (!chain.make_attestation_data(slot, data, err))
          return false;
        for (const uint64_t member: committee(data.beacon_block_root, slot))
        {
          pos::single_attestation vote;
          if (!can_vote(data.beacon_block_root, member, data.target.epoch))
            continue;
          if (!sign_vote_of(member, data, vote))
            return false;
          if (chain.add_attestation(vote, vote_ms(slot), err) != message_result::accepted)
            return false;
        }
      }
      return true;
    }

    size_t pooled_votes() const
    {
      size_t votes = 0, exits = 0, proofs = 0;
      chain.get_pool_sizes(votes, exits, proofs);
      return votes;
    }

    size_t pooled_exits() const
    {
      size_t votes = 0, exits = 0, proofs = 0;
      chain.get_pool_sizes(votes, exits, proofs);
      return exits;
    }

    size_t pooled_proofs() const
    {
      size_t votes = 0, exits = 0, proofs = 0;
      chain.get_pool_sizes(votes, exits, proofs);
      return proofs;
    }
  };

  // the test rules for some hundred validators: small keys, and a block takes in what all of them announce
  pos::config many_validators()
  {
    pos::config c = pos_test::small_keys(pos::test_config());
    c.max_key_announcements = 400;
    return c;
  }

  // the error of a block that somebody else signed
  const std::string NOT_SIGNED = "the block is not signed by the proposer that it names: ";

  const std::function<bool(const crypto::hash&)> keep_none = [](const crypto::hash&) { return false; };

  // what Blockchain does after it has taken a block in
  std::vector<crypto::hash> let_go_of_surplus(chain_sim &sim, const crypto::hash &id, const std::function<bool(const crypto::hash&)> &keep = keep_none)
  {
    std::vector<crypto::hash> gone;
    for (const crypto::hash &h: sim.chain.get_surplus_blocks(id, keep))
      if (sim.chain.evict_block(h))
        gone.push_back(h);
    return gone;
  }
}

TEST(pos_chain, honest_validators_follow_one_chain_to_finality)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  const pos::fork_choice *fc = sim.chain.fork_choice();
  ASSERT_EQ(sim.chain.get_head(), sim.anchor);

  // A block and the votes of its committee in every slot, except: no block in slots 5 and 6,
  // and none in the first slot of the third epoch. So there are blocks whose parent is from the
  // slot before, from some slots before, and from the epoch before.
  const uint64_t last = 5 * c.slots_per_epoch + 4;
  for (uint64_t slot = 1; slot <= last; ++slot)
  {
    const bool with_block = slot != 5 && slot != 6 && slot != c.start_slot_at_epoch(2);
    ASSERT_TRUE(sim.step(slot, with_block)) << "slot " << slot << ": " << sim.err;
    if (with_block)
    {
      ASSERT_EQ(sim.chain.get_head(), sim.blocks.back().second) << "slot " << slot;
      // from the third slot on a block carries the votes of the slot before it
      if (slot >= 3)
      {
        ASSERT_FALSE(sim.blocks.back().first.pos_body.attestations.empty()) << "slot " << slot;
      }
    }
  }
  ASSERT_GE(fc->justified_checkpoint().epoch, 3);
  ASSERT_GE(fc->finalized_checkpoint().epoch, 2);
  ASSERT_TRUE(fc->is_ancestor(sim.chain.get_head(), fc->finalized_checkpoint().root));

  // Then nothing for more than two epochs. The next block's epoch is so far from its parent's
  // that the parent's state does not name the validator drawn for it.
  const uint64_t late = last + 2 * c.slots_per_epoch + 3;
  ASSERT_GE(c.epoch_at_slot(late) - c.epoch_at_slot(last), c.min_seed_lookahead + 1);
  ASSERT_TRUE(sim.step(late)) << sim.err;
  ASSERT_EQ(sim.chain.get_head(), sim.blocks.back().second);
  ASSERT_TRUE(sim.step(late + 1)) << sim.err;
  ASSERT_EQ(sim.chain.get_head(), sim.blocks.back().second);

  // every vote has been counted when its slot was over: none waits any more
  sim.chain.on_tick(sim.ms(late + 2));
  ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
  ASSERT_EQ(sim.chain.pending_vote_bytes(), 0u);
  // and none was held back to be passed on later
  std::vector<pos::single_attestation> late_votes;
  sim.chain.take_late_votes(late_votes);
  ASSERT_TRUE(late_votes.empty());
}

TEST(pos_chain, a_block_must_come_from_the_validator_drawn_for_its_slot)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  for (uint64_t slot = 1; slot <= 3; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  const crypto::hash parent = sim.chain.get_head();
  const uint64_t slot = 4;
  cryptonote::block good;
  crypto::hash good_id;
  ASSERT_TRUE(sim.make_block(parent, slot, good, good_id)) << sim.err;
  const uint64_t proposer = good.pos_proposer_index;
  const uint64_t other = (proposer + 1) % 16;

  // A block that names another validator and carries that validator's signature. Anybody with
  // a validator's key can make one for any slot: it is refused, and nothing is remembered of it.
  cryptonote::block wrong = good;
  wrong.pos_proposer_index = other;
  crypto::hash wrong_id;
  ASSERT_TRUE(sim.sign_block(wrong, other, wrong_id));
  ASSERT_NE(wrong_id, good_id);
  ASSERT_EQ(sim.chain.prepare_block(wrong, wrong_id, sim.ms(slot, 100), sim.err), block_result::invalid);
  ASSERT_FALSE(sim.chain.has_other_proposal(slot, other, crypto::null_hash));
  ASSERT_FALSE(sim.chain.has_block(wrong_id));

  // a validator that does not exist
  cryptonote::block nobody = good;
  nobody.pos_proposer_index = 1000;
  crypto::hash nobody_id;
  ASSERT_TRUE(sim.sign_block(nobody, other, nobody_id));
  ASSERT_EQ(sim.chain.prepare_block(nobody, nobody_id, sim.ms(slot, 105), sim.err), block_result::invalid);
  ASSERT_FALSE(sim.chain.has_other_proposal(slot, 1000, crypto::null_hash));

  // The right validator's block with a signature that is not that validator's. The id does not
  // cover the signature: nothing is said about the block with this id, and nothing remembered.
  cryptonote::block forged = good;
  ASSERT_TRUE(sim.put_signature(forged, good_id, other));
  ASSERT_EQ(sim.chain.prepare_block(forged, good_id, sim.ms(slot, 110), sim.err), block_result::bad_signature);
  ASSERT_FALSE(sim.chain.has_other_proposal(slot, proposer, crypto::null_hash));
  ASSERT_FALSE(sim.chain.has_block(good_id));

  // the block itself
  ASSERT_EQ(sim.add_block(good, good_id, sim.ms(slot, 120)), block_result::ok) << sim.err;
  ASSERT_TRUE(sim.chain.has_block(good_id));
  ASSERT_TRUE(sim.chain.has_other_proposal(slot, proposer, crypto::null_hash));
  ASSERT_FALSE(sim.chain.has_other_proposal(slot, proposer, good_id));

  // The same when the block's epoch is so far from its parent's that the parent's state does
  // not name the validator drawn for the slot.
  const uint64_t far_slot = slot + 3 * c.slots_per_epoch;
  cryptonote::block far_good;
  crypto::hash far_id;
  ASSERT_TRUE(sim.make_block(good_id, far_slot, far_good, far_id)) << sim.err;
  const uint64_t far_other = (far_good.pos_proposer_index + 1) % 16;
  cryptonote::block far_wrong = far_good;
  far_wrong.pos_proposer_index = far_other;
  crypto::hash far_wrong_id;
  ASSERT_TRUE(sim.sign_block(far_wrong, far_other, far_wrong_id));
  ASSERT_EQ(sim.chain.prepare_block(far_wrong, far_wrong_id, sim.ms(far_slot, 100), sim.err), block_result::invalid);
  ASSERT_FALSE(sim.chain.has_other_proposal(far_slot, far_other, crypto::null_hash));
  cryptonote::block far_forged = far_good;
  ASSERT_TRUE(sim.put_signature(far_forged, far_id, far_other));
  ASSERT_EQ(sim.chain.prepare_block(far_forged, far_id, sim.ms(far_slot, 110), sim.err), block_result::bad_signature);
  ASSERT_FALSE(sim.chain.has_other_proposal(far_slot, far_good.pos_proposer_index, crypto::null_hash));
  ASSERT_EQ(sim.add_block(far_good, far_id, sim.ms(far_slot, 120)), block_result::ok) << sim.err;
  ASSERT_EQ(sim.chain.get_head(), far_id);
}

TEST(pos_chain, a_block_that_names_no_validator_of_its_parents_state_costs_no_state)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  for (uint64_t slot = 1; slot <= 4; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  // the block of slot 5 carries a deposit: one more validator once the block is final
  {
    const pos::deposit d = sim.new_validator(16);
    cryptonote::block b;
    crypto::hash id;
    ASSERT_TRUE(sim.make_block(sim.chain.get_head(), 5, b, id, 0, std::vector<pos::deposit>(1, d))) << sim.err;
    ASSERT_EQ(sim.add_block(b, id, sim.ms(5, 100)), block_result::ok) << sim.err;
    ASSERT_TRUE(sim.step(5, false, true)) << sim.err;
  }
  // The chain goes on until a block whose state has sixteen validators while the state at the
  // start of the next epoch, with no further block, has seventeen: the deposit has waited for
  // its block to be final, and the end of the epoch takes it in.
  crypto::hash parent = crypto::null_hash;
  uint64_t boundary = 0;
  for (uint64_t slot = 6; slot < 12 * c.slots_per_epoch && parent == crypto::null_hash; ++slot)
  {
    ASSERT_TRUE(sim.step(slot)) << sim.err;
    const crypto::hash head = sim.chain.get_head();
    const uint64_t next_start = c.start_slot_at_epoch(c.epoch_at_slot(slot) + 1);
    const std::shared_ptr<const pos::state> then = sim.chain.get_state_at_slot(head, next_start, sim.err);
    ASSERT_TRUE(then != nullptr) << sim.err;
    if (then->validators().size() == 17)
    {
      parent = head;
      boundary = next_start;
    }
  }
  ASSERT_NE(parent, crypto::null_hash);
  ASSERT_EQ(sim.chain.fork_choice()->get_node(parent)->post_state->validators().size(), 16u);

  // A block on that parent some epochs later, and one many epochs later. The validator drawn for
  // its slot is one of the sixteen: the new one is in the registry by then, but it is not active,
  // and cannot be before an epoch after its arrival is final. That takes blocks as long as the
  // sixteen have a stake. If they had none, it could be active in the second case: the node has to
  // work out who joined there.
  const uint64_t parent_epoch = c.epoch_at_slot(sim.chain.fork_choice()->get_node(parent)->slot);
  ASSERT_EQ(boundary, c.start_slot_at_epoch(parent_epoch + 1));
  crypto::hash first_good_id = crypto::null_hash;
  for (const uint64_t far_epochs: {(uint64_t)3, (uint64_t)9})
  {
    ASSERT_EQ(pos::can_join_without_blocks(*sim.chain.fork_choice()->get_node(parent)->post_state, parent_epoch + 1 + far_epochs, c), far_epochs == 9);
    const uint64_t far_slot = boundary + far_epochs * c.slots_per_epoch + 2;
    const std::shared_ptr<const pos::state> far_state = sim.chain.get_state_at_slot(parent, far_slot, sim.err);
    ASSERT_TRUE(far_state != nullptr) << sim.err;
    ASSERT_EQ(far_state->validators().size(), 17u);
    ASSERT_TRUE(far_state->validators()[16].pubkey == sim.pks[16]);
    ASSERT_FALSE(far_state->validators()[16].is_active(c.epoch_at_slot(far_slot)));
    ASSERT_EQ(far_state->validators()[16].activation_epoch, pos::FAR_FUTURE_EPOCH);
    cryptonote::block good;
    crypto::hash good_id;
    ASSERT_TRUE(sim.make_block(parent, far_slot, good, good_id)) << sim.err;
    ASSERT_LT(good.pos_proposer_index, 16u);
    sim.chain.on_tick(sim.ms(far_slot, 50));
    const uint64_t made_before = sim.chain.block_states_made();

    // Blocks that name a validator which the parent's state does not hold: the new validator (with
    // its own signature), and validators that do not exist. Anybody can make the second kind, for
    // any slot. None of them makes the node work out the validators' state for its slot, and who
    // joined is worked out twice at most for one parent: for the epoch that it is asked about
    // first, then for all epochs up to now.
    for (uint64_t epochs = far_epochs == 9 ? 6 : far_epochs; epochs <= far_epochs; ++epochs)
    {
      for (uint64_t index: {(uint64_t)16, (uint64_t)17, (uint64_t)1000, std::numeric_limits<uint64_t>::max()})
      {
        cryptonote::block nobody = good;
        nobody.pos_slot = boundary + epochs * c.slots_per_epoch + 2;
        nobody.timestamp = START_TIME + nobody.pos_slot * c.seconds_per_slot;
        nobody.pos_proposer_index = index;
        crypto::hash nobody_id;
        ASSERT_TRUE(sim.sign_block(nobody, index == 16 ? 16 : 0, nobody_id));
        ASSERT_EQ(sim.chain.prepare_block(nobody, nobody_id, sim.ms(far_slot, 100), sim.err), block_result::invalid) << index;
        ASSERT_EQ(sim.err, "the proposer index is not a validator") << index;
        ASSERT_FALSE(sim.chain.has_other_proposal(nobody.pos_slot, index, crypto::null_hash)) << index;
        ASSERT_EQ(sim.chain.block_states_made() - made_before, far_epochs == 3 ? 0u : epochs == 6 ? 1u : 2u) << epochs << " " << index;
      }
    }
    const uint64_t made = sim.chain.block_states_made();
    // nor does a block of the right validator with a signature that is not that validator's
    cryptonote::block forged = good;
    ASSERT_TRUE(sim.put_signature(forged, good_id, (good.pos_proposer_index + 1) % 16));
    ASSERT_EQ(sim.chain.prepare_block(forged, good_id, sim.ms(far_slot, 110), sim.err), block_result::bad_signature);
    ASSERT_EQ(sim.chain.block_states_made(), made);
    // a block that a validator signed for a slot that is not its own does: its signature holds
    const uint64_t other = (good.pos_proposer_index + 1) % 16;
    cryptonote::block wrong = good;
    wrong.pos_proposer_index = other;
    crypto::hash wrong_id;
    ASSERT_TRUE(sim.sign_block(wrong, other, wrong_id));
    ASSERT_EQ(sim.chain.prepare_block(wrong, wrong_id, sim.ms(far_slot, 120), sim.err), block_result::invalid);
    ASSERT_EQ(sim.err, "the block's proposer is not the validator drawn for its slot");
    ASSERT_EQ(sim.chain.block_states_made(), made + 1);
    // the block itself
    ASSERT_EQ(sim.add_block(good, good_id, sim.ms(far_slot, 130)), block_result::ok) << sim.err;
    ASSERT_EQ(sim.chain.block_states_made(), made + 2);
    // (In the second case the block of the first one is its sibling. No vote counts for either,
    // and the new one gets no boost, since it does not build on the head's draw of validators:
    // the one with the larger id is the head.)
    if (far_epochs == 3)
    {
      ASSERT_EQ(sim.chain.get_head(), good_id);
      first_good_id = good_id;
    }
    else
      ASSERT_EQ(sim.chain.get_head(), memcmp(good_id.data, first_good_id.data, sizeof(good_id.data)) > 0 ? good_id : first_good_id);
    // its state knows the new validator, which waits for its turn and is in no committee yet
    ASSERT_EQ(sim.chain.fork_choice()->get_node(good_id)->post_state->validators().size(), 17u);
    pos::attestation_data data;
    pos::single_attestation vote;
    ASSERT_TRUE(sim.vote_data(good_id, far_slot, data) && sim.sign_vote_of(16, data, vote)) << sim.err;
    ASSERT_EQ(sim.chain.add_attestation(vote, sim.vote_ms(far_slot), sim.err), message_result::invalid);
    ASSERT_EQ(sim.err, "the vote's validator is not active in its epoch");
  }
}

TEST(pos_chain, only_the_block_of_the_validator_drawn_for_a_slot_starts_the_slot_early)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  for (uint64_t slot = 1; slot <= 3; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  const pos::fork_choice *fc = sim.chain.fork_choice();
  const crypto::hash parent = sim.chain.get_head();
  const uint64_t slot = 4;
  cryptonote::block good;
  crypto::hash good_id;
  ASSERT_TRUE(sim.make_block(parent, slot, good, good_id)) << sim.err;
  const uint64_t proposer = good.pos_proposer_index, other = (proposer + 1) % 16;
  // A little before the slot starts, by less than clocks may differ: a block of the slot is
  // taken as arriving at the start of the slot. The votes of the slot before are checked and
  // wait for their slot to end.
  const uint64_t early_ms = sim.ms(slot) - c.maximum_clock_disparity_ms / 2;
  sim.chain.on_tick(early_ms);
  ASSERT_EQ(fc->current_slot(), slot - 1);
  const size_t waiting = sim.chain.pending_vote_count();
  ASSERT_GT(waiting, 0u);
  const auto not_started = [&]() {
    return fc->current_slot() == slot - 1 && fc->time_ms() == early_ms && sim.chain.pending_vote_count() == waiting;
  };

  // Blocks that the validator drawn for the slot did not make end no slot for this node: the
  // right validator's block with a signature that is not that validator's,
  cryptonote::block forged = good;
  ASSERT_TRUE(sim.put_signature(forged, good_id, other));
  ASSERT_EQ(sim.chain.prepare_block(forged, good_id, early_ms, sim.err), block_result::bad_signature);
  ASSERT_TRUE(not_started());
  // a block that names another validator and carries that validator's signature,
  cryptonote::block wrong = good;
  wrong.pos_proposer_index = other;
  crypto::hash wrong_id;
  ASSERT_TRUE(sim.sign_block(wrong, other, wrong_id));
  ASSERT_EQ(sim.chain.prepare_block(wrong, wrong_id, early_ms, sim.err), block_result::invalid);
  ASSERT_TRUE(not_started());
  // and a block that names a validator that does not exist.
  cryptonote::block nobody = good;
  nobody.pos_proposer_index = 1000;
  crypto::hash nobody_id;
  ASSERT_TRUE(sim.sign_block(nobody, other, nobody_id));
  ASSERT_EQ(sim.chain.prepare_block(nobody, nobody_id, early_ms, sim.err), block_result::invalid);
  ASSERT_TRUE(not_started());

  // the block of the slot's validator: the slot has started, and the votes of the slot before count
  ASSERT_EQ(sim.chain.prepare_block(good, good_id, early_ms, sim.err), block_result::ok) << sim.err;
  ASSERT_EQ(fc->current_slot(), slot);
  ASSERT_EQ(fc->time_ms(), sim.ms(slot));
  ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
  ASSERT_TRUE(sim.chain.accept_block(good, good_id, sim.err)) << sim.err;
  ASSERT_EQ(sim.chain.get_head(), good_id);
  ASSERT_EQ(fc->proposer_boost_root(), good_id);

  // The same where the block is so far from its parent that only the state at the block's own
  // slot names the validator drawn for it, here for the first slot of an epoch: a block that
  // another validator signed, rightly, does not start the slot.
  const uint64_t far_slot = c.start_slot_at_epoch(4);
  cryptonote::block far_good;
  crypto::hash far_id;
  ASSERT_TRUE(sim.make_block(good_id, far_slot, far_good, far_id)) << sim.err;
  const uint64_t far_other = (far_good.pos_proposer_index + 1) % 16;
  cryptonote::block far_wrong = far_good;
  far_wrong.pos_proposer_index = far_other;
  crypto::hash far_wrong_id;
  ASSERT_TRUE(sim.sign_block(far_wrong, far_other, far_wrong_id));
  const uint64_t far_early_ms = sim.ms(far_slot) - c.maximum_clock_disparity_ms / 2;
  sim.chain.on_tick(far_early_ms);
  ASSERT_EQ(fc->current_slot(), far_slot - 1);
  ASSERT_EQ(sim.chain.prepare_block(far_wrong, far_wrong_id, far_early_ms, sim.err), block_result::invalid);
  ASSERT_EQ(sim.err, "the block's proposer is not the validator drawn for its slot");
  ASSERT_EQ(fc->current_slot(), far_slot - 1);
  ASSERT_EQ(fc->time_ms(), far_early_ms);
  ASSERT_EQ(sim.add_block(far_good, far_id, far_early_ms), block_result::ok) << sim.err;
  ASSERT_EQ(fc->current_slot(), far_slot);
  ASSERT_EQ(fc->time_ms(), sim.ms(far_slot));
  ASSERT_EQ(sim.chain.get_head(), far_id);
  ASSERT_EQ(fc->proposer_boost_root(), far_id);
}

TEST(pos_chain, who_made_a_block_can_be_checked_before_anything_else_of_it)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  for (uint64_t slot = 1; slot <= 3; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  const pos::fork_choice *fc = sim.chain.fork_choice();
  const crypto::hash parent = sim.chain.get_head();
  const uint64_t slot = 4;
  cryptonote::block good;
  crypto::hash good_id;
  ASSERT_TRUE(sim.make_block(parent, slot, good, good_id)) << sim.err;
  const uint64_t proposer = good.pos_proposer_index, other = (proposer + 1) % 16;
  const uint64_t early_ms = sim.ms(slot) - c.maximum_clock_disparity_ms / 2;
  sim.chain.on_tick(early_ms);
  const uint64_t made = sim.chain.block_states_made();

  // The answer is the one that the whole check gives, but no state of the validators is worked out
  // for the block, and it does not start its slot. All that is remembered of it is that the
  // validator drawn for the slot has signed it, if that is so.
  bool signed_for_slot = false;
  const auto nothing_done = [&]() {
    return sim.chain.block_states_made() == made && fc->current_slot() == slot - 1 && !sim.chain.has_block(good_id)
        && sim.chain.has_other_proposal(slot, proposer, crypto::null_hash) == signed_for_slot && !sim.chain.has_other_proposal(slot, other, crypto::null_hash);
  };
  const auto check = [&](const cryptonote::block &b, const crypto::hash &id, block_result expected, const std::string &why) {
    std::string of_maker, of_block;
    signed_for_slot |= expected == block_result::ok;
    EXPECT_EQ(sim.chain.check_proposer(b, id, early_ms, of_maker), expected) << why;
    EXPECT_TRUE(nothing_done()) << why;
    if (expected == block_result::ok)
      return;
    EXPECT_EQ(of_maker, why);
    EXPECT_EQ(sim.chain.prepare_block(b, id, early_ms, of_block), expected) << why;
    EXPECT_EQ(of_block, why);
    EXPECT_TRUE(nothing_done()) << why;
  };
  const std::string not_signed = NOT_SIGNED + "bad block signature";
  cryptonote::block b = good;
  crypto::hash id;
  b.prev_id = tag_hash("unknown block");
  ASSERT_TRUE(sim.sign_block(b, proposer, id));
  check(b, id, block_result::orphan, "the parent block is not known");
  b = good;
  b.pos_slot = 3;
  ASSERT_TRUE(sim.sign_block(b, proposer, id));
  check(b, id, block_result::invalid, "the block's slot is not after the slot of its parent");
  b = good;
  ++b.timestamp;
  ASSERT_TRUE(sim.sign_block(b, proposer, id));
  check(b, id, block_result::invalid, "the block's timestamp is not the start of its slot");
  b = good;
  ++b.pos_slot;
  b.timestamp += c.seconds_per_slot;
  ASSERT_TRUE(sim.sign_block(b, proposer, id));
  check(b, id, block_result::future, "the block's slot has not started");
  b = good;
  b.pos_proposer_index = 1000;
  ASSERT_TRUE(sim.sign_block(b, other, id));
  check(b, id, block_result::invalid, "the proposer index is not a validator");
  b = good;
  b.pos_proposer_index = other;
  ASSERT_TRUE(sim.sign_block(b, other, id));
  check(b, id, block_result::invalid, "the block's proposer is not the validator drawn for its slot");
  b = good;
  b.major_version = HF_VERSION_ETH_POS - 1;
  check(b, good_id, block_result::invalid, "not a proof of stake block");

  // A signature is checked once for a block. The block id does not cover it: another signature
  // on the same block is a new question, also right after a good one.
  cryptonote::block forged = good;
  ASSERT_TRUE(sim.put_signature(forged, good_id, other));
  for (int i = 0; i < 2; ++i)
  {
    check(forged, good_id, block_result::bad_signature, not_signed);
    check(good, good_id, block_result::ok, "the block itself");
    check(good, good_id, block_result::ok, "the block itself, once more");
  }
  // and so is the same signature on another block
  b = good;
  b.pos_state_root = tag_hash("another state");
  b.invalidate_hashes();
  id = cryptonote::get_block_hash(b);
  ASSERT_NE(id, good_id);
  check(b, id, block_result::bad_signature, not_signed);
  check(good, good_id, block_result::ok, "the block itself, after another one with its signature");
  // The validator itself signs a block that shows another one-time key than the one that it is signed with: what
  // goes into the draw of the validators would be its choice.
  b = good;
  b.pos_body.randao_reveal.data[0] ^= 1;
  b.invalidate_hashes();
  id = cryptonote::get_block_hash(b);
  ASSERT_TRUE(sim.put_signature(b, id, proposer));
  check(b, id, block_result::bad_signature, NOT_SIGNED + "the block does not show the one-time key that it is signed with");
  // the block can be taken as if nobody had asked about it
  ASSERT_EQ(sim.add_block(good, good_id, early_ms), block_result::ok) << sim.err;
  ASSERT_EQ(sim.chain.block_states_made(), made + 1);
  ASSERT_EQ(fc->current_slot(), slot);
  ASSERT_EQ(sim.chain.get_head(), good_id);

  // Where only the state at the block's slot names the validator drawn for it, this first check
  // does not work that state out. It says that the validator made the block that the block names.
  const uint64_t far_slot = slot + 3 * c.slots_per_epoch;
  cryptonote::block far_good;
  crypto::hash far_id;
  ASSERT_TRUE(sim.make_block(good_id, far_slot, far_good, far_id)) << sim.err;
  const uint64_t far_other = (far_good.pos_proposer_index + 1) % 16;
  sim.chain.on_tick(sim.ms(far_slot, 50));
  const uint64_t far_made = sim.chain.block_states_made();
  b = far_good;
  b.pos_proposer_index = far_other;
  ASSERT_TRUE(sim.sign_block(b, far_other, id));
  ASSERT_EQ(sim.chain.check_proposer(b, id, sim.ms(far_slot, 100), sim.err), block_result::ok) << sim.err;
  ASSERT_EQ(sim.chain.check_proposer(far_good, far_id, sim.ms(far_slot, 100), sim.err), block_result::ok) << sim.err;
  b.pos_signature = far_good.pos_signature;
  ASSERT_EQ(sim.chain.check_proposer(b, id, sim.ms(far_slot, 100), sim.err), block_result::bad_signature);
  ASSERT_EQ(sim.chain.block_states_made(), far_made);
  // (so it is not certain that they are the slot's blocks, and they are not remembered as such)
  ASSERT_FALSE(sim.chain.has_other_proposal(far_slot, far_other, crypto::null_hash));
  ASSERT_FALSE(sim.chain.has_other_proposal(far_slot, far_good.pos_proposer_index, crypto::null_hash));

  // A second block of a validator for a slot proves an offence with this check already. The node
  // may refuse the block for something else before it comes to the whole one.
  std::vector<pos::proposer_slashing> proposer_slashings;
  std::vector<pos::attester_slashing> attester_slashings;
  sim.chain.take_new_proofs(proposer_slashings, attester_slashings);
  ASSERT_TRUE(proposer_slashings.empty());
  b = good;
  b.pos_state_root = tag_hash("another state");
  ASSERT_TRUE(sim.sign_block(b, proposer, id));
  ASSERT_EQ(sim.chain.check_proposer(b, id, sim.ms(far_slot, 100), sim.err), block_result::ok) << sim.err;
  sim.chain.take_new_proofs(proposer_slashings, attester_slashings);
  ASSERT_EQ(proposer_slashings.size(), 1u);
  ASSERT_EQ(proposer_slashings[0].signed_header_1.message.block_root, good_id);
  ASSERT_EQ(proposer_slashings[0].signed_header_2.message.block_root, id);
  ASSERT_EQ(proposer_slashings[0].signed_header_2.message.proposer_index, proposer);
  // (the proof shows whose keys they are: it holds on chains that know nothing of them)
  for (const pos::signed_block_proposal *p: {&proposer_slashings[0].signed_header_1, &proposer_slashings[0].signed_header_2})
  {
    ASSERT_EQ(p->keys.size(), 1u);
    ASSERT_TRUE(p->keys[0].blocks == sim.keys_of(proposer, 0).announced().blocks);
  }
  {
    chain_sim knows_nothing(16);
    knows_nothing.chain.on_tick(knows_nothing.ms(1));
    ASSERT_EQ(knows_nothing.chain.add_proposer_slashing(proposer_slashings[0], knows_nothing.ms(1), sim.err), message_result::accepted) << sim.err;
  }

  // and before proof of stake starts there is nothing to say
  cryptonote::pos_chain not_started;
  ASSERT_TRUE(not_started.set_config(c, sim.err)) << sim.err;
  ASSERT_EQ(not_started.check_proposer(good, good_id, early_ms, sim.err), block_result::error);
}

// An honest node can be cut off with a block that the others never saw, and still have it as its top
// when they have made a later checkpoint final. The block is told from one that is wrong by itself.
TEST(pos_chain, a_block_that_does_not_build_on_the_final_checkpoint_is_no_offence)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  const pos::fork_choice *fc = sim.chain.fork_choice();
  // The first slot of epoch 3 stays without a block: the epoch starts from the one before. In epoch 4
  // comes a block that leaves the chain two blocks before that one.
  // (The block on the other branch is one of another validator than the chain's block of its slot,
  // from the third slot of epoch 4 on: two blocks of one validator for one slot are an offence. Its
  // parent is the block two slots before the last one of epoch 2, or one before that, if both branches
  // have drawn the same validator for the slot.)
  const uint64_t empty_slot = c.start_slot_at_epoch(3), next_slot = c.start_slot_at_epoch(5);
  uint64_t side_slot = 0;
  crypto::hash side_id;
  for (uint64_t slot = 1; slot < next_slot; ++slot)
  {
    ASSERT_TRUE(sim.step(slot, slot != empty_slot)) << slot << ": " << sim.err;
    if (side_slot == 0 && slot >= c.start_slot_at_epoch(4) + 2)
    {
      for (const size_t back: {(size_t)4, (size_t)5, (size_t)6})
      {
        cryptonote::block side;
        crypto::hash id;
        ASSERT_TRUE(sim.make_block(sim.blocks[empty_slot - back].second, slot, side, id)) << sim.err;
        if (side.pos_proposer_index == sim.blocks.back().first.pos_proposer_index)
          continue;
        ASSERT_EQ(sim.add_block(side, id, sim.ms(slot, 2000)), block_result::ok) << sim.err;
        side_slot = slot;
        side_id = id;
        break;
      }
    }
  }
  ASSERT_NE(side_slot, 0u);
  const crypto::hash base = sim.blocks[empty_slot - 2].second, head = sim.chain.get_head();
  ASSERT_EQ(fc->get_node(base)->slot, empty_slot - 1);
  ASSERT_EQ(fc->finalized_checkpoint().epoch, 2u);
  // for as long as the checkpoint is not final, the block of the empty slot is as good as others
  cryptonote::block late;
  crypto::hash late_id;
  ASSERT_TRUE(sim.make_block(base, empty_slot, late, late_id)) << sim.err;
  const uint64_t early_ms = sim.ms(next_slot) - c.maximum_clock_disparity_ms / 2;
  ASSERT_EQ(sim.chain.check_proposer(late, late_id, early_ms, sim.err), block_result::ok) << sim.err;

  // The checkpoint of epoch 3 becomes final when epoch 5 starts, and a block that is a little early
  // starts it. If it is one on the other branch, it cannot be taken any more for that reason.
  cryptonote::block first;
  crypto::hash first_id;
  ASSERT_TRUE(sim.make_block(side_id, next_slot, first, first_id)) << sim.err;
  ASSERT_EQ(sim.chain.check_proposer(first, first_id, early_ms, sim.err), block_result::ok) << sim.err;
  ASSERT_EQ(fc->finalized_checkpoint().epoch, 2u);
  ASSERT_EQ(sim.chain.prepare_block(first, first_id, early_ms, sim.err), block_result::before_final);
  EXPECT_EQ(sim.err, "the block does not descend from the final checkpoint");
  ASSERT_EQ(fc->current_slot(), next_slot);
  ASSERT_EQ(fc->finalized_checkpoint().epoch, 3u);
  ASSERT_EQ(fc->finalized_checkpoint().root, base);

  // From now on that is said of it, and of the block of the empty slot, at once, and it costs no state.
  const uint64_t made = sim.chain.block_states_made(), now_ms = sim.ms(next_slot, 50);
  const auto check = [&](const cryptonote::block &b, const crypto::hash &id, block_result expected, const std::string &why) {
    std::string of_maker, of_block;
    EXPECT_EQ(sim.chain.check_proposer(b, id, now_ms, of_maker), expected);
    EXPECT_EQ(of_maker, why);
    EXPECT_EQ(sim.chain.prepare_block(b, id, now_ms, of_block), expected) << why;
    EXPECT_EQ(of_block, why);
    EXPECT_EQ(sim.chain.block_states_made(), made) << why;
    EXPECT_FALSE(sim.chain.has_block(id)) << why;
  };
  check(first, first_id, block_result::before_final, "the block does not descend from the final checkpoint");
  check(late, late_id, block_result::before_final, "the block is not after the final checkpoint");
  // Only of blocks that the validators of their slots have made, though:
  const std::string not_signed = NOT_SIGNED + "bad block signature";
  const uint64_t proposer = late.pos_proposer_index, other = (proposer + 1) % 16;
  cryptonote::block b = late;
  ASSERT_TRUE(sim.put_signature(b, late_id, other));
  check(b, late_id, block_result::bad_signature, not_signed);
  crypto::hash id;
  b = late;
  b.pos_proposer_index = other;
  ASSERT_TRUE(sim.sign_block(b, other, id));
  check(b, id, block_result::invalid, "the block's proposer is not the validator drawn for its slot");

  // Two of them that one validator signed for one slot still prove an offence.
  std::vector<pos::proposer_slashing> proposer_slashings;
  std::vector<pos::attester_slashing> attester_slashings;
  sim.chain.take_new_proofs(proposer_slashings, attester_slashings);
  ASSERT_TRUE(proposer_slashings.empty());
  ASSERT_TRUE(sim.make_block(base, empty_slot, b, id, 1)) << sim.err;
  ASSERT_EQ(sim.chain.check_proposer(b, id, now_ms, sim.err), block_result::before_final);
  sim.chain.take_new_proofs(proposer_slashings, attester_slashings);
  ASSERT_EQ(proposer_slashings.size(), 1u);
  EXPECT_EQ(proposer_slashings[0].signed_header_1.message.block_root, late_id);
  EXPECT_EQ(proposer_slashings[0].signed_header_2.message.block_root, id);

  // Where only the state at the block's slot names that validator, the whole check says it. (It is the same validator
  // on both chains, since no block before the third epoch moves the draw. That it signed two blocks is known already.)
  cryptonote::block far_late;
  ASSERT_TRUE(sim.make_block(sim.blocks[4].second, empty_slot, far_late, id)) << sim.err;
  ASSERT_EQ(sim.chain.check_proposer(far_late, id, now_ms, sim.err), block_result::ok) << sim.err;
  ASSERT_EQ(sim.chain.prepare_block(far_late, id, now_ms, sim.err), block_result::before_final);
  EXPECT_EQ(sim.err, "the block is not after the final checkpoint");
  far_late.pos_proposer_index = (far_late.pos_proposer_index + 1) % 16;
  ASSERT_TRUE(sim.sign_block(far_late, far_late.pos_proposer_index, id));
  ASSERT_EQ(sim.chain.prepare_block(far_late, id, now_ms, sim.err), block_result::invalid);
  EXPECT_EQ(sim.err, "the block's proposer is not the validator drawn for its slot");

  sim.chain.take_new_proofs(proposer_slashings, attester_slashings);
  ASSERT_TRUE(proposer_slashings.empty());

  // and the chain goes on
  ASSERT_EQ(sim.chain.get_head(), head);
  ASSERT_TRUE(sim.step(next_slot)) << sim.err;
}

TEST(pos_chain, of_many_blocks_of_one_proposer_for_one_slot_only_a_few_are_kept)
{
  chain_sim sim(16);
  for (uint64_t slot = 1; slot <= 3; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  const crypto::hash parent = sim.chain.get_head();
  const pos::fork_choice *fc = sim.chain.fork_choice();
  const size_t blocks_before = fc->block_count();
  const uint64_t slot = 4;

  // ten blocks of the slot's validator, all of them valid
  const size_t N = 10;
  std::vector<cryptonote::block> b(N);
  std::vector<crypto::hash> id(N);
  for (size_t i = 0; i < N; ++i)
    ASSERT_TRUE(sim.make_block(parent, slot, b[i], id[i], (uint32_t)i)) << sim.err;
  const uint64_t proposer = b[0].pos_proposer_index;
  // a vote for the fourth one, made by a node that has it
  pos::single_attestation vote_for_3;
  {
    chain_sim other(16);
    for (const auto &blk: sim.blocks)
      ASSERT_EQ(other.add_block(blk.first, blk.second, other.ms(blk.first.pos_slot, 100)), block_result::ok) << other.err;
    ASSERT_EQ(other.add_block(b[3], id[3], other.ms(slot, 100)), block_result::ok) << other.err;
    pos::attestation_data data;
    ASSERT_TRUE(other.vote_data(id[3], slot, data)) << other.err;
    ASSERT_TRUE(other.sign_vote(data, 0, vote_for_3)) << other.err;
  }

  for (size_t i = 0; i < N; ++i)
  {
    ASSERT_EQ(sim.add_block(b[i], id[i], sim.ms(slot, 100 + i)), block_result::ok) << i << ": " << sim.err;
    const std::vector<crypto::hash> gone = let_go_of_surplus(sim, id[i]);
    // the first four are kept; from then on each new one takes the place of the one before it
    if (i < 4)
    {
      ASSERT_TRUE(gone.empty()) << i;
    }
    else
    {
      ASSERT_EQ(gone.size(), 1u) << i;
      ASSERT_EQ(gone[0], id[i - 1]) << i;
    }
    ASSERT_LE(fc->block_count(), blocks_before + 4);
    // never the block that has just come
    ASSERT_TRUE(sim.chain.has_block(id[i]));
  }
  // what is left: the first three and the last one. The first one is the head of the chain (it
  // came first and in time), and the head is never let go.
  ASSERT_EQ(fc->block_count(), blocks_before + 4);
  ASSERT_EQ(sim.chain.get_head(), id[0]);
  for (size_t i = 0; i < N; ++i)
  {
    const bool kept = i < 3 || i == N - 1;
    ASSERT_EQ(sim.chain.has_block(id[i]), kept) << i;
    ASSERT_EQ(sim.chain.get_block_meta(id[i]) != NULL, kept) << i;
  }
  // the proposer is to be slashed for it: one proof, of the first two blocks
  std::vector<pos::proposer_slashing> proposer_slashings;
  std::vector<pos::attester_slashing> attester_slashings;
  sim.chain.take_new_proofs(proposer_slashings, attester_slashings);
  ASSERT_EQ(proposer_slashings.size(), 1u);
  ASSERT_EQ(proposer_slashings[0].signed_header_1.message.proposer_index, proposer);
  ASSERT_TRUE(attester_slashings.empty());

  // what cannot be let go
  ASSERT_FALSE(sim.chain.evict_block(parent));                    // blocks were built on it
  ASSERT_FALSE(sim.chain.evict_block(tag_hash("no block")));
  ASSERT_FALSE(sim.chain.evict_block(id[5]));                     // gone already
  ASSERT_TRUE(sim.chain.get_surplus_blocks(tag_hash("no block"), keep_none).empty());
  ASSERT_TRUE(sim.chain.get_surplus_blocks(id[0], keep_none).empty());

  // A vote for a block that was let go waits like a vote for a block that never came, and is
  // taken in when the block comes again.
  const size_t pooled = sim.pooled_votes();     // (the votes of the slots before)
  ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
  ASSERT_EQ(sim.chain.add_attestation(vote_for_3, sim.vote_ms(slot), sim.err), message_result::later);
  ASSERT_EQ(sim.chain.pending_vote_count(), 1u);
  ASSERT_EQ(sim.pooled_votes(), pooled);
  // The block comes again: it is taken like a new block, and now the newest of the others goes.
  // Blocks that the caller names as blocks of its chain stay, whenever they came.
  ASSERT_EQ(sim.add_block(b[3], id[3], sim.ms(slot, 1400)), block_result::ok) << sim.err;
  ASSERT_EQ(sim.pooled_votes(), pooled + 1);
  std::vector<pos::single_attestation> late_votes;
  sim.chain.take_late_votes(late_votes);
  ASSERT_EQ(late_votes.size(), 1u);
  std::vector<crypto::hash> gone = let_go_of_surplus(sim, id[3], [&](const crypto::hash &h) { return h == id[9]; });
  ASSERT_EQ(gone.size(), 1u);
  ASSERT_EQ(gone[0], id[2]);
  ASSERT_TRUE(sim.chain.has_block(id[9]));
  ASSERT_EQ(sim.chain.get_head(), id[0]);

  // When the slot is over the vote counts, and the block that it is for is the head: one
  // validator's vote weighs more than having come first.
  sim.chain.on_tick(sim.ms(slot + 1));
  ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
  ASSERT_EQ(fc->get_weight(id[3]), sim.c.min_activation_balance);
  ASSERT_EQ(sim.chain.get_head(), id[3]);
  // A block that another block was built on stays, however little it counts otherwise.
  cryptonote::block child;
  crypto::hash child_id;
  ASSERT_TRUE(sim.make_block(id[3], slot + 1, child, child_id)) << sim.err;
  ASSERT_EQ(sim.add_block(child, child_id, sim.ms(slot + 1, 100)), block_result::ok) << sim.err;
  ASSERT_TRUE(let_go_of_surplus(sim, child_id).empty());
  ASSERT_EQ(sim.chain.get_head(), child_id);
  ASSERT_EQ(sim.add_block(b[5], id[5], sim.ms(slot + 1, 200)), block_result::ok) << sim.err;
  gone = let_go_of_surplus(sim, id[5]);
  // of id[0], id[1] and id[9] (id[3] has a block built on it, id[5] has just come): the newest
  ASSERT_EQ(gone.size(), 1u);
  ASSERT_EQ(gone[0], id[9]);
  ASSERT_FALSE(sim.chain.evict_block(id[3]));
  ASSERT_EQ(sim.chain.get_head(), child_id);
  ASSERT_EQ(fc->block_count(), blocks_before + 5);

  // and the chain goes on
  ASSERT_TRUE(sim.step(slot + 2)) << sim.err;
  ASSERT_EQ(sim.chain.get_head(), sim.blocks.back().second);
  ASSERT_EQ(sim.blocks.back().first.prev_id, child_id);
}

TEST(pos_chain, the_head_of_the_chain_is_never_let_go)
{
  chain_sim sim(16);
  for (uint64_t slot = 1; slot <= 3; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  const crypto::hash parent = sim.chain.get_head();
  const uint64_t slot = 4;
  // Five blocks of the slot's validator that all come a slot late: none has the weight of
  // having come in time, none has a vote. The head among such blocks is the one with the
  // highest id.
  const size_t N = 5;
  std::vector<cryptonote::block> b(N);
  std::vector<crypto::hash> id(N);
  size_t top = 0;
  for (size_t i = 0; i < N; ++i)
  {
    ASSERT_TRUE(sim.make_block(parent, slot, b[i], id[i], (uint32_t)i)) << sim.err;
    if (memcmp(id[i].data, id[top].data, sizeof(id[i].data)) > 0)
      top = i;
  }
  // it comes as the fourth: the newest of the blocks when the fifth comes
  std::vector<size_t> order;
  for (size_t i = 0; i < N; ++i)
    if (i != top)
      order.push_back(i);
  order.insert(order.begin() + 3, top);
  for (size_t n = 0; n < N; ++n)
  {
    const size_t i = order[n];
    ASSERT_EQ(sim.add_block(b[i], id[i], sim.ms(slot + 1, 100 + n)), block_result::ok) << sim.err;
    const std::vector<crypto::hash> gone = let_go_of_surplus(sim, id[i]);
    if (n < 3)
    {
      ASSERT_TRUE(gone.empty());
      continue;
    }
    ASSERT_EQ(sim.chain.get_head(), id[top]);
    if (n == 3)
    {
      ASSERT_TRUE(gone.empty());
      continue;
    }
    // of the four that were there, the newest but the head goes
    ASSERT_EQ(gone.size(), 1u);
    ASSERT_EQ(gone[0], id[order[2]]);
  }
  ASSERT_TRUE(sim.chain.has_block(id[top]));
  ASSERT_EQ(sim.chain.get_head(), id[top]);
  ASSERT_EQ(sim.chain.fork_choice()->get_weight(id[top]), 0u);
}

TEST(pos_chain, votes_that_wait_are_bounded)
{
  chain_sim sim(16);
  for (uint64_t slot = 1; slot <= 3; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  sim.chain.on_tick(sim.ms(4, 100));
  ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
  ASSERT_EQ(sim.chain.pending_vote_bytes(), 0u);
  const crypto::hash head = sim.chain.get_head();

  // A vote for a block that is not known: it may be on its way, so the vote waits. All such votes
  // take the same room.
  pos::attestation_data data;
  ASSERT_TRUE(sim.vote_data(head, 4, data)) << sim.err;
  data.beacon_block_root = tag_hash("a block that never comes");
  pos::single_attestation vote;
  ASSERT_TRUE(sim.sign_vote_of(0, data, vote));
  ASSERT_EQ(sim.chain.add_attestation(vote, sim.vote_ms(4), sim.err), message_result::later);
  ASSERT_EQ(sim.chain.pending_vote_count(), 1u);
  const size_t one = sim.chain.pending_vote_bytes();
  ASSERT_GT(one, vote.signature.data.size());
  ASSERT_LT(one, vote.signature.data.size() + 512);
  ASSERT_TRUE(sim.sign_vote_of(1, data, vote));
  ASSERT_EQ(sim.chain.add_attestation(vote, sim.vote_ms(4), sim.err), message_result::later);
  ASSERT_EQ(sim.chain.pending_vote_count(), 2u);
  ASSERT_EQ(sim.chain.early_vote_count(), 2u);
  ASSERT_EQ(sim.chain.pending_vote_bytes(), 2 * one);

  // A vote for a slot that has not started is nothing to keep. But clocks differ by up to half a
  // second here: within that of the slot's start the vote is taken like one of a slot that has
  // started. It is checked, put into the pool, passed on, and counted when its slot is over.
  pos::attestation_data next;
  ASSERT_TRUE(sim.vote_data(head, 5, next)) << sim.err;
  pos::single_attestation early;
  ASSERT_TRUE(sim.sign_vote(next, 0, early)) << sim.err;
  ASSERT_EQ(sim.chain.add_attestation(early, sim.ms(5) - 2000, sim.err), message_result::stale);
  ASSERT_EQ(sim.chain.pending_vote_count(), 2u);
  pos::attestation_data after_next;
  ASSERT_TRUE(sim.vote_data(head, 6, after_next)) << sim.err;
  pos::single_attestation too_early;
  ASSERT_TRUE(sim.sign_vote(after_next, 0, too_early)) << sim.err;
  ASSERT_EQ(sim.chain.add_attestation(too_early, sim.ms(5) - 300, sim.err), message_result::stale);
  // (whoever sends one that the validator did not sign pays for it as at any other time)
  pos::single_attestation forged = early;
  forged.signature = too_early.signature;
  ASSERT_EQ(sim.chain.add_attestation(forged, sim.ms(5) - 300, sim.err), message_result::invalid);
  ASSERT_EQ(sim.chain.pending_vote_count(), 2u);
  const size_t pooled = sim.pooled_votes();     // (the votes of the slots before)
  const uint64_t weight = sim.chain.fork_choice()->get_weight(head);
  ASSERT_EQ(sim.chain.add_attestation(early, sim.ms(5) - 300, sim.err), message_result::accepted) << sim.err;
  ASSERT_EQ(sim.pooled_votes(), pooled + 1);
  ASSERT_EQ(sim.chain.pending_vote_count(), 3u);
  ASSERT_EQ(sim.chain.early_vote_count(), 2u);
  // a copy of it is no news
  ASSERT_EQ(sim.chain.add_attestation(early, sim.ms(5) - 290, sim.err), message_result::known);
  sim.chain.on_tick(sim.ms(5, 10));
  ASSERT_EQ(sim.chain.pending_vote_count(), 3u);
  ASSERT_EQ(sim.chain.fork_choice()->get_weight(head), weight);
  sim.chain.on_tick(sim.ms(6, 10));
  ASSERT_EQ(sim.chain.pending_vote_count(), 2u);
  ASSERT_EQ(sim.chain.fork_choice()->get_weight(head), weight + sim.c.min_activation_balance);
  std::vector<pos::single_attestation> late_votes;
  sim.chain.take_late_votes(late_votes);
  ASSERT_TRUE(late_votes.empty());

  // the votes for the block that never comes are dropped when their epoch is too old to matter
  const uint64_t later_slot = 4 + 2 * sim.c.slots_per_epoch;
  sim.chain.on_tick(sim.ms(later_slot, 10));
  ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
  ASSERT_EQ(sim.chain.pending_vote_bytes(), 0u);
}

TEST(pos_chain, votes_in_a_block_wait_for_the_block_that_they_name)
{
  // one node has the block of a slot and its votes, the other has neither
  chain_sim first(16), second(16);
  for (uint64_t slot = 1; slot <= 3; ++slot)
  {
    ASSERT_TRUE(first.step(slot)) << first.err;
    ASSERT_TRUE(second.step(slot)) << second.err;
  }
  const crypto::hash parent = first.chain.get_head();
  ASSERT_EQ(second.chain.get_head(), parent);
  const uint64_t slot = 4;
  ASSERT_TRUE(first.step(slot)) << first.err;
  const cryptonote::block voted = first.blocks.back().first;
  const crypto::hash voted_id = first.blocks.back().second;
  ASSERT_EQ(voted.prev_id, parent);

  // The block of the slot after it is built beside it, on the same parent. It carries the votes
  // for it, with those for the parent.
  const auto beside = [&](uint32_t nonce, cryptonote::block &b, crypto::hash &id, size_t &position) -> bool {
    if (!first.make_block(parent, slot + 1, b, id, nonce))
      return false;
    for (position = 0; position < b.pos_body.attestations.size(); ++position)
      if (b.pos_body.attestations[position].data.beacon_block_root == voted_id)
        return true;
    first.err = "no vote for the block is in the block beside it";
    return false;
  };
  cryptonote::block b;
  crypto::hash id;
  size_t position = 0;
  ASSERT_TRUE(beside(0, b, id, position)) << first.err;
  ASSERT_EQ(b.pos_body.attestations.size(), 2u);
  ASSERT_EQ(b.pos_body.attestations[position].aggregation_bits.popcount(), 2u);
  const pos::fork_choice *fc = second.chain.fork_choice();
  second.chain.on_tick(second.ms(slot + 1, 100));
  ASSERT_EQ(second.chain.pending_vote_count(), 0u);
  ASSERT_EQ(second.add_block(b, id, second.ms(slot + 1, 100)), block_result::ok) << second.err;
  // the votes in it for a block that is not there wait, with those that passed every check
  ASSERT_EQ(second.chain.pending_vote_count(), 1u);
  ASSERT_EQ(second.chain.early_vote_count(), 0u);
  const size_t one = second.chain.pending_vote_bytes(), signature = b.pos_body.attestations[position].signatures[0].data.size();
  ASSERT_GT(one, 2 * signature);
  ASSERT_LT(one, 2 * signature + 1024);

  // The room that such votes take is bounded as well as their number (16 MB): the oldest make
  // room. With sixteen validators no vote is large, so these are given a megabyte more than
  // their bits need. No block that can be read is like that; what is bounded is the room that is
  // taken, however it comes about.
  const size_t most_bytes = 16 * 1024 * 1024;
  size_t one_heavy = 0, waiting = 0;
  for (uint32_t i = 0; i < 20; ++i)
  {
    cryptonote::block heavy;
    crypto::hash heavy_id;
    ASSERT_TRUE(beside(1 + i, heavy, heavy_id, position)) << first.err;
    ASSERT_EQ(second.chain.prepare_block(heavy, heavy_id, second.ms(slot + 1, 200 + i), second.err), block_result::ok) << second.err;
    heavy.pos_body.attestations[position].aggregation_bits.bytes.resize(1024 * 1024, 0);
    ASSERT_TRUE(second.chain.accept_block(heavy, heavy_id, second.err)) << second.err;
    if (i == 0)
      one_heavy = second.chain.pending_vote_bytes() - one;
    ASSERT_LE(second.chain.pending_vote_bytes(), most_bytes) << i;
    waiting = std::min<size_t>(i + 1, most_bytes / one_heavy);
    // (the first vote, the oldest, is the first to go)
    ASSERT_EQ(second.chain.pending_vote_count(), waiting + ((i + 1) * one_heavy + one <= most_bytes)) << i;
  }
  ASSERT_GT(one_heavy, 1024u * 1024u);
  ASSERT_EQ(waiting, most_bytes / one_heavy);
  ASSERT_EQ(second.chain.pending_vote_bytes(), waiting * one_heavy);
  // and one vote that is larger than all the room is kept alone, until the next one comes
  for (const size_t bytes: {most_bytes + 1024, (size_t)1})
  {
    ASSERT_TRUE(beside(bytes == 1 ? 101 : 100, b, id, position)) << first.err;
    ASSERT_EQ(second.chain.prepare_block(b, id, second.ms(slot + 1, 300), second.err), block_result::ok) << second.err;
    b.pos_body.attestations[position].aggregation_bits.bytes.resize(bytes, 0);
    ASSERT_TRUE(second.chain.accept_block(b, id, second.err)) << second.err;
    ASSERT_EQ(second.chain.pending_vote_count(), 1u);
  }
  ASSERT_EQ(second.chain.pending_vote_bytes(), one);

  // the block that the vote is for comes, and the votes count for it
  ASSERT_EQ(second.add_block(voted, voted_id, second.ms(slot + 1, 400)), block_result::ok) << second.err;
  ASSERT_EQ(second.chain.pending_vote_count(), 0u);
  ASSERT_EQ(second.chain.pending_vote_bytes(), 0u);
  ASSERT_EQ(fc->get_weight(voted_id), 2 * second.c.min_activation_balance);
}

// Anybody can make up a vote for a block that nobody has. Nothing can be said about the block, but the
// validator that the vote names has not signed it.
TEST(pos_chain, only_votes_that_their_validators_signed_wait_for_their_block)
{
  // (until a checkpoint is final whose chain knows what the validators sign with)
  chain_sim sim(16);
  const uint64_t slot = 4 * sim.c.slots_per_epoch + 4, now_ms = sim.vote_ms(slot) + 10;
  for (uint64_t s = 1; s <= slot; ++s)
    ASSERT_TRUE(sim.step(s)) << sim.err;
  const pos::fork_choice *fc = sim.chain.fork_choice();
  ASSERT_GE(fc->finalized_checkpoint().epoch, 2u);
  const uint64_t epoch = sim.c.epoch_at_slot(slot);
  const crypto::hash head = sim.chain.get_head();
  // the votes of the slot's committee are checked and wait for the slot to end
  const size_t waiting = sim.chain.pending_vote_count();
  ASSERT_EQ(waiting, 2u);
  ASSERT_EQ(sim.chain.early_vote_count(), 0u);
  pos::attestation_data data;
  ASSERT_TRUE(sim.vote_data(head, slot, data)) << sim.err;
  pos::single_attestation vote;
  // the vote of a validator for a block that nobody has
  const auto unknown = [&](uint64_t validator, uint64_t block, pos::single_attestation &v) -> bool {
    pos::attestation_data d = data;
    d.beacon_block_root = tag_hash("no such block", block);
    return sim.sign_vote_of(validator, d, v);
  };

  // Votes with a signature from somewhere else, or in the name of another validator: their sender
  // pays for them, and none of them waits.
  ASSERT_TRUE(sim.sign_vote(data, 0, vote)) << sim.err;
  uint64_t checked = sim.chain.vote_signature_checks();
  for (uint64_t i = 0; i < 3; ++i)
  {
    vote.data.beacon_block_root = tag_hash("no such block", i);
    ASSERT_EQ(sim.chain.add_attestation(vote, now_ms, sim.err), message_result::invalid) << i;
    ASSERT_EQ(sim.err, "the vote's signature is not valid");
  }
  ASSERT_TRUE(unknown(3, 0, vote));
  vote.attester_index = 4;
  ASSERT_EQ(sim.chain.add_attestation(vote, now_ms, sim.err), message_result::invalid);
  ASSERT_EQ(sim.chain.vote_signature_checks(), checked + 4);
  // What names a validator that the final checkpoint does not know cannot be checked. It does not wait either.
  for (const uint64_t nobody: {(uint64_t)16, std::numeric_limits<uint64_t>::max()})
  {
    vote.attester_index = nobody;
    ASSERT_EQ(sim.chain.add_attestation(vote, now_ms, sim.err), message_result::refused);
  }
  ASSERT_EQ(sim.chain.vote_signature_checks(), checked + 4);
  ASSERT_EQ(sim.chain.pending_vote_count(), waiting);

  // The signed ones wait: one of each validator for an epoch, whatever block it names. A second one costs nothing.
  checked = sim.chain.vote_signature_checks();
  ASSERT_TRUE(unknown(4, 0, vote));
  ASSERT_EQ(sim.chain.add_attestation(vote, now_ms, sim.err), message_result::later);
  ASSERT_EQ(sim.chain.add_attestation(vote, now_ms, sim.err), message_result::known);
  ASSERT_TRUE(unknown(4, 1, vote));
  ASSERT_EQ(sim.chain.add_attestation(vote, now_ms, sim.err), message_result::known);
  ASSERT_EQ(sim.chain.vote_signature_checks(), checked + 1);
  ASSERT_TRUE(unknown(5, 1, vote));
  ASSERT_EQ(sim.chain.add_attestation(vote, now_ms, sim.err), message_result::later);
  ASSERT_EQ(sim.chain.early_vote_count(), 2u);
  ASSERT_EQ(sim.chain.pending_vote_count(), 2 + waiting);
  // there is a limit to their number as well, and the oldest make room for the newest
  sim.chain.set_max_early_votes(3);
  for (uint64_t validator = 6; validator < 9; ++validator)
  {
    ASSERT_TRUE(unknown(validator, 2, vote));
    ASSERT_EQ(sim.chain.add_attestation(vote, now_ms, sim.err), message_result::later);
  }
  ASSERT_EQ(sim.chain.early_vote_count(), 3u);
  ASSERT_TRUE(unknown(8, 2, vote));
  ASSERT_EQ(sim.chain.add_attestation(vote, now_ms, sim.err), message_result::known);
  ASSERT_TRUE(unknown(4, 0, vote));     // (this one had to go, and can come again)
  ASSERT_EQ(sim.chain.add_attestation(vote, now_ms, sim.err), message_result::later);
  ASSERT_EQ(sim.chain.early_vote_count(), 3u);

  // The votes that passed every check are still there. They do not count yet: what the head weighs is
  // the boost of a block that came in time.
  ASSERT_EQ(sim.chain.pending_vote_count(), 3 + waiting);
  ASSERT_LT(fc->get_weight(head), sim.c.min_activation_balance);
  // and they count when their slot is over
  sim.chain.on_tick(sim.ms(slot + 1));
  ASSERT_EQ(fc->get_weight(head), 2 * sim.c.min_activation_balance);
  ASSERT_EQ(sim.chain.pending_vote_count(), 3u);
  ASSERT_EQ(sim.chain.early_vote_count(), 3u);
  // (the others were looked at once more by then. It is still one of each validator that waits)
  checked = sim.chain.vote_signature_checks();
  ASSERT_TRUE(unknown(4, 1, vote));
  ASSERT_EQ(sim.chain.add_attestation(vote, sim.ms(slot + 1, 10), sim.err), message_result::known);
  ASSERT_EQ(sim.chain.vote_signature_checks(), checked);

  // In the next epoch a validator votes again, and what nobody ever sends a block for goes when its
  // epoch is too old to count.
  const uint64_t next_slot = slot + sim.c.slots_per_epoch;
  sim.chain.set_max_early_votes(10);
  data.slot = next_slot;
  data.target.epoch = epoch + 1;
  ASSERT_TRUE(unknown(4, 0, vote));
  ASSERT_EQ(sim.chain.add_attestation(vote, sim.vote_ms(next_slot), sim.err), message_result::later);
  ASSERT_EQ(sim.chain.early_vote_count(), 4u);
  sim.chain.on_tick(sim.ms(slot + 2 * sim.c.slots_per_epoch));
  ASSERT_EQ(sim.chain.early_vote_count(), 1u);
  sim.chain.on_tick(sim.ms(slot + 3 * sim.c.slots_per_epoch));
  ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
  ASSERT_EQ(sim.chain.pending_vote_bytes(), 0u);

  // A node that works its state out again starts without any, and with nobody's vote taken for one that waits.
  // (It knows nothing of anybody's keys then. Nobody is blamed for a vote that it cannot check.)
  chain_sim again(16);
  data.slot = 1;
  data.target.epoch = 0;
  data.target.root = data.source.root = again.anchor;
  data.source.epoch = 0;
  ASSERT_TRUE(unknown(4, 0, vote));
  for (int i = 0; i < 2; ++i)
  {
    ASSERT_EQ(again.chain.early_vote_count(), 0u) << i;
    ASSERT_EQ(again.chain.announcement_count(), 0u) << i;
    ASSERT_EQ(again.chain.add_attestation(vote, again.vote_ms(1), again.err), message_result::refused) << i;
    again.announce();
    ASSERT_EQ(again.chain.add_attestation(vote, again.vote_ms(1), again.err), message_result::later) << i;
    ASSERT_EQ(again.chain.early_vote_count(), 1u) << i;
    again.chain.reset();
    ASSERT_TRUE(again.start()) << i;
  }
}

// Before the first checkpoint is final, and for keys that are announced later than the final one, a node goes by what
// it has heard of. Another chain may have another announcement of a validator: nobody is blamed for a vote that does
// not fit, so that the work for such votes has a limit.
TEST(pos_chain, votes_that_cannot_be_judged_yet_cost_a_node_little)
{
  chain_sim sim(16);
  const uint64_t slot = 4;
  for (uint64_t s = 1; s <= slot; ++s)
    ASSERT_TRUE(sim.step(s)) << sim.err;
  ASSERT_EQ(sim.chain.fork_choice()->finalized_checkpoint().epoch, pos::GENESIS_EPOCH);
  pos::attestation_data data;
  ASSERT_TRUE(sim.vote_data(sim.chain.get_head(), slot, data)) << sim.err;
  const auto vote_of = [&](uint64_t validator, uint64_t signer, uint64_t block) {
    pos::attestation_data d = data;
    d.beacon_block_root = tag_hash("no such block", block);
    pos::single_attestation vote;
    if (!sim.sign_vote_of(signer, d, vote))
      throw std::runtime_error("signing failed");
    vote.attester_index = validator;
    return vote;
  };

  // one that its validator has signed waits
  uint64_t now = sim.vote_ms(slot) + 10;
  uint64_t checked = sim.chain.vote_signature_checks();
  ASSERT_EQ(sim.chain.add_attestation(vote_of(3, 3, 0), now, sim.err), message_result::later);
  ASSERT_EQ(sim.chain.vote_signature_checks(), ++checked);
  // others do not, and their sender stays
  const uint64_t most = 128;
  for (uint64_t i = 1; i < most; ++i)
  {
    ASSERT_EQ(sim.chain.add_attestation(vote_of(4, 5, 0), now + i, sim.err), message_result::refused) << i;
    ASSERT_EQ(sim.chain.vote_signature_checks(), ++checked);
  }
  // from here on nothing is checked in this slot, good ones neither
  ASSERT_EQ(sim.chain.add_attestation(vote_of(4, 5, 0), now + 200, sim.err), message_result::refused);
  ASSERT_EQ(sim.chain.add_attestation(vote_of(4, 4, 0), now + 201, sim.err), message_result::refused);
  ASSERT_EQ(sim.chain.vote_signature_checks(), checked);
  ASSERT_EQ(sim.chain.early_vote_count(), 1u);
  // in the next one it is (the vote that waits is looked at again as well: its block is still not there)
  now = sim.ms(slot + 1, 10);
  sim.chain.on_tick(now);
  checked = sim.chain.vote_signature_checks();
  ASSERT_EQ(sim.chain.add_attestation(vote_of(4, 4, 0), now, sim.err), message_result::later);
  ASSERT_EQ(sim.chain.vote_signature_checks(), checked + 1);
  ASSERT_EQ(sim.chain.early_vote_count(), 2u);

  // Of a validator that has announced several things, on several chains, each is tried, but no more than four.
  chain_sim many(16);
  many.chain.on_tick(many.ms(1));
  {
    // (a block brings the announcement of its maker, whatever this node has heard of it before)
    cryptonote::block b;
    crypto::hash id;
    ASSERT_TRUE(many.make_block(many.anchor, 1, b, id)) << many.err;
    const uint64_t maker = b.pos_proposer_index;
    ASSERT_EQ(many.chain.announcement_count(), 32u);
    const auto other_keys = [&](uint64_t n) {
      std::shared_ptr<pos::period_keys> keys = std::make_shared<pos::period_keys>(pos_test::secret_key(maker, "other one-time keys " + std::to_string(n)),
          many.pks[maker], pos::key_period(START_TIME, 0, many.c), many.c);
      keys->votes().make();
      keys->blocks().make();
      if (!keys->announce(*many.sks[maker]))
        throw std::runtime_error("signing failed");
      return keys;
    };
    const auto announcement_of = [&](const pos::period_keys &keys) {
      pos::key_announcement a;
      a.validator_index = maker;
      a.period = keys.period();
      a.keys = keys.announced();
      return a;
    };
    pos::attestation_data d;
    d.slot = 1;
    d.beacon_block_root = tag_hash("no such block");
    d.source = d.target = pos::checkpoint(0, many.anchor);
    const auto take_vote = [&](const pos::period_keys &keys) {
      pos::single_attestation vote;
      vote.attester_index = maker;
      vote.data = d;
      if (!keys.sign_vote(START_TIME, 0, many.signing_root(d), vote.signature))
        throw std::runtime_error("signing failed");
      return many.chain.add_attestation(vote, many.vote_ms(1), many.err);
    };
    std::vector<std::shared_ptr<pos::period_keys>> others;
    for (uint64_t n = 0; n < 5; ++n)
    {
      others.push_back(other_keys(n));
      const pos::period_keys &keys = *others.back();
      ASSERT_EQ(take_vote(keys), message_result::refused);
      // the second announcement is no news from the network, but a block that is signed with it says that it counts somewhere
      ASSERT_EQ(many.chain.add_key_announcement(announcement_of(keys), many.vote_ms(1), many.err), message_result::known);
      ASSERT_EQ(take_vote(keys), message_result::refused);
      b.pos_body.key_announcements.clear();
      b.pos_body.key_announcements.push_back(announcement_of(keys));
      ASSERT_TRUE(keys.get_block_key(START_TIME, 1, b.pos_body.randao_reveal));
      cryptonote::set_pos_signatures_hash(b);
      b.invalidate_hashes();
      id = cryptonote::get_block_hash(b);
      ASSERT_TRUE(many.chain.sign_block(b, id, keys, b.pos_signature));
      // (who made it is right, its state root is not)
      ASSERT_EQ(many.chain.prepare_block(b, id, many.vote_ms(1), many.err), block_result::invalid);
      ASSERT_EQ(many.err, "the block's state root is not the root of the state after the block");
    }
    // the one that came over the network and those of the first three blocks
    checked = many.chain.vote_signature_checks();
    for (uint64_t n: {4, 3})
    {
      ASSERT_EQ(take_vote(*others[n]), message_result::refused) << n;
      ASSERT_EQ(many.chain.vote_signature_checks(), checked += 4) << n;
    }
    ASSERT_EQ(take_vote(*others[2]), message_result::later) << many.err;
    ASSERT_EQ(many.chain.vote_signature_checks(), checked + 4);
  }
}

TEST(pos_chain, votes_that_name_old_blocks_are_checked_when_they_come)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  const pos::fork_choice *fc = sim.chain.fork_choice();
  // Two epochs of blocks. The first slot of the second epoch stays empty: the votes of that
  // epoch have the block before it as their target.
  for (uint64_t slot = 1; slot <= 2 * c.slots_per_epoch; ++slot)
    ASSERT_TRUE(sim.step(slot, slot != c.slots_per_epoch)) << sim.err;
  // The votes of honest validators are checked with what states that are there know: no
  // committees are worked out for them.
  ASSERT_EQ(fc->old_committees_made(), 0u);
  const crypto::hash head = sim.chain.get_head();
  ASSERT_EQ(fc->get_node(head)->slot, 2 * c.slots_per_epoch);

  // Then no block for more than two epochs. Validators go on voting for the head, which is by
  // now older than the epoch before the votes' own.
  const uint64_t slot = 4 * c.slots_per_epoch + 3;
  const uint64_t epoch = c.epoch_at_slot(slot);
  sim.chain.on_tick(sim.vote_ms(slot));
  ASSERT_EQ(sim.chain.get_head(), head);
  ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
  std::set<uint64_t> voted;     // a validator votes once in an epoch
  // the vote of a validator that has not voted yet, with `block` as the head of its chain
  const auto fresh_vote = [&](const crypto::hash &block, uint64_t vote_slot, pos::single_attestation &vote) -> bool {
    pos::attestation_data data;
    if (!sim.vote_data(block, vote_slot, data))
      return false;
    for (uint64_t member: sim.committee(block, vote_slot))
      if (voted.insert(member).second)
        return sim.sign_vote_of(member, data, vote);
    sim.err = "every member of the committee has voted";
    return false;
  };
  // a vote signed by a validator that is not in the committee of the vote's slot
  const auto vote_out_of_turn = [&](const crypto::hash &block, uint64_t vote_slot, pos::single_attestation &vote) -> bool {
    pos::attestation_data data;
    if (!sim.vote_data(block, vote_slot, data))
      return false;
    const std::vector<uint64_t> members = sim.committee(block, vote_slot);
    uint64_t validator = 0;
    while (std::find(members.begin(), members.end(), validator) != members.end())
      ++validator;
    return sim.sign_vote_of(validator, data, vote);
  };
  // all blocks are old by now: those of the first epoch, then those of the second
  ASSERT_EQ(sim.blocks.size(), 15u);
  std::vector<crypto::hash> blocks;
  for (const auto &b: sim.blocks)
    blocks.push_back(b.second);
  ASSERT_EQ(blocks.back(), head);

  // Votes that nobody signed, each for an old block, this node's head among them. Each is
  // refused as soon as it comes (and costs whoever sent it the connection), none of them waits,
  // and nothing is worked out for any of them.
  const crypto::hash &seen = blocks[4];
  pos::single_attestation first, second;
  ASSERT_TRUE(fresh_vote(seen, slot, first)) << sim.err;
  ASSERT_TRUE(fresh_vote(seen, slot, second)) << sim.err;
  ASSERT_EQ(first.data.target, pos::checkpoint(epoch, seen));
  for (size_t i = 0; i < blocks.size(); ++i)
  {
    pos::single_attestation forged = first;
    forged.data.beacon_block_root = forged.data.target.root = blocks[i];
    forged.data.source.root = tag_hash("no such checkpoint");
    ASSERT_EQ(sim.chain.add_attestation(forged, sim.vote_ms(slot), sim.err), message_result::invalid) << i;
  }
  ASSERT_EQ(fc->old_committees_made(), 0u);
  ASSERT_EQ(fc->old_committees_work(), 0u);
  ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
  // The votes of two validators that see an old block as the head of their chain are taken as
  // soon as they come. The committees are worked out once for both,
  ASSERT_EQ(sim.chain.add_attestation(first, sim.vote_ms(slot), sim.err), message_result::accepted) << sim.err;
  ASSERT_EQ(fc->old_committees_made(), 1u);
  const uint64_t work = fc->old_committees_work();
  ASSERT_GE(work, 16u);
  ASSERT_EQ(sim.chain.add_attestation(second, sim.vote_ms(slot), sim.err), message_result::accepted) << sim.err;
  ASSERT_EQ(sim.chain.add_attestation(second, sim.vote_ms(slot), sim.err), message_result::known);
  // and that a validator which signs a vote is not in the committee of the vote's slot shows
  // with the same ones.
  pos::single_attestation out_of_turn;
  ASSERT_TRUE(vote_out_of_turn(seen, slot, out_of_turn)) << sim.err;
  ASSERT_EQ(sim.chain.add_attestation(out_of_turn, sim.vote_ms(slot), sim.err), message_result::invalid);
  ASSERT_EQ(fc->old_committees_made(), 1u);
  // this node's own head is an old block like the others
  pos::single_attestation for_head;
  ASSERT_TRUE(fresh_vote(head, slot, for_head)) << sim.err;
  ASSERT_EQ(sim.chain.add_attestation(for_head, sim.vote_ms(slot), sim.err), message_result::accepted) << sim.err;
  ASSERT_EQ(fc->old_committees_made(), 2u);
  ASSERT_EQ(fc->old_committees_work(), 2 * work);
  ASSERT_EQ(fc->old_committees_kept(), 2u);
  // The three signed votes count when their slot is over. (Every validator's newest vote was
  // for a block above blocks[5]; two now vote for the block below it.)
  ASSERT_EQ(sim.chain.early_vote_count(), 0u);
  ASSERT_EQ(sim.chain.pending_vote_count(), 3u);
  ASSERT_EQ(fc->get_weight(blocks[5]), 16 * c.min_activation_balance);
  sim.chain.on_tick(sim.ms(slot + 1));
  ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
  ASSERT_EQ(fc->get_weight(blocks[5]), 14 * c.min_activation_balance);
  ASSERT_EQ(fc->get_weight(blocks[4]), 16 * c.min_activation_balance);
  ASSERT_EQ(fc->old_committees_made(), 2u);

  // The next slot starts an epoch, for which nothing is worked out yet. A little before it, by
  // less than clocks may differ, come votes of validators that are not in the slot's committee,
  // one for each of the old blocks. Each costs the committees of its block, but no second one
  // does, and an honest vote that comes with them is taken at once.
  const uint64_t next_slot = 5 * c.slots_per_epoch;
  const uint64_t early_ms = sim.ms(next_slot) - c.maximum_clock_disparity_ms / 2;
  for (int time = 0; time < 2; ++time)
  {
    for (size_t i = 0; i < blocks.size(); ++i)
    {
      ASSERT_TRUE(vote_out_of_turn(blocks[i], next_slot, out_of_turn)) << sim.err;
      ASSERT_EQ(sim.chain.add_attestation(out_of_turn, early_ms, sim.err), message_result::invalid) << i;
    }
    ASSERT_EQ(fc->old_committees_made(), 2 + blocks.size());
  }
  voted.clear();
  pos::single_attestation third;
  ASSERT_TRUE(fresh_vote(seen, next_slot, third)) << sim.err;
  ASSERT_EQ(sim.chain.add_attestation(third, early_ms, sim.err), message_result::accepted) << sim.err;
  sim.chain.on_tick(sim.ms(next_slot, 1000));
  ASSERT_EQ(fc->old_committees_made(), 2 + blocks.size());
  ASSERT_EQ(sim.chain.early_vote_count(), 0u);
  ASSERT_EQ(sim.chain.pending_vote_count(), 1u);
  ASSERT_EQ(fc->old_committees_kept(), 2 + blocks.size());

  // What was worked out for a block goes with the block. The head is found to break a rule and
  // is taken out: a vote for the block below it, the head now, is taken like any other.
  ASSERT_EQ(sim.chain.forget_block(head).size(), 1u);
  ASSERT_EQ(fc->old_committees_kept(), blocks.size());
  ASSERT_EQ(sim.chain.get_head(), blocks[blocks.size() - 2]);
  pos::single_attestation for_new_head;
  ASSERT_TRUE(fresh_vote(sim.chain.get_head(), next_slot, for_new_head)) << sim.err;
  ASSERT_EQ(sim.chain.add_attestation(for_new_head, sim.ms(next_slot, 1100), sim.err), message_result::accepted) << sim.err;
  ASSERT_EQ(fc->old_committees_made(), 2 + blocks.size());
}

// Each validator announces its one-time keys of a period once, over the network, and every chain has to get them into a block.
TEST(pos_chain, what_validators_announce_gets_into_the_blocks_of_every_chain)
{
  // twenty validators, while a block takes in sixteen announcements
  chain_sim sim(20);
  const pos::config &c = sim.c;
  ASSERT_EQ(c.max_key_announcements, 16u);
  sim.announces = false;
  const uint64_t period = pos::key_period(START_TIME, 0, c);
  const auto announcement_of = [&sim](uint64_t validator, uint64_t p) {
    return pos_test::announcement(validator, *pos_test::period_keys(sim.secrets[validator], p, sim.c));
  };
  const uint64_t now = sim.ms(1, 10);
  std::string err;
  const uint64_t heads = sim.chain.head_states_made();

  // what a node takes and passes on: one of each validator for a period, whatever that announces later
  pos::key_announcement a = announcement_of(3, period);
  ASSERT_EQ(sim.chain.add_key_announcement(a, now, err), message_result::accepted) << err;
  ASSERT_EQ(sim.chain.add_key_announcement(a, now, err), message_result::known);
  {
    pos::period_keys other_keys(pos_test::secret_key(3, "other one-time keys"), sim.pks[3], period, c);
    other_keys.votes().make();
    other_keys.blocks().make();
    ASSERT_TRUE(other_keys.announce(*sim.sks[3]));
    ASSERT_EQ(sim.chain.add_key_announcement(pos_test::announcement(3, other_keys), now, err), message_result::known);
  }
  // what nobody signed costs its sender the connection
  for (int n = 0; n < 7; ++n)
  {
    a = announcement_of(4, period);
    switch (n)
    {
      case 0: a.keys.votes.data[0] ^= 1; break;
      case 1: a.keys.blocks.data[23] ^= 1; break;
      case 2: std::swap(a.keys.votes, a.keys.blocks); break;
      case 3: a.period = period + 1; break;
      case 4: a.validator_index = 5; break;
      case 5: a.keys.signature.data.back() ^= 1; break;
      case 6: a.keys.signature.data.clear(); break;
    }
    ASSERT_EQ(sim.chain.add_key_announcement(a, now, err), message_result::invalid) << n;
  }
  // what does not fit this node's chain does not: another period, a validator that it does not know
  ASSERT_EQ(sim.chain.add_key_announcement(announcement_of(4, period - 1), now, err), message_result::refused);
  ASSERT_EQ(sim.chain.add_key_announcement(announcement_of(4, period + 2), now, err), message_result::refused);
  a = announcement_of(4, period);
  a.validator_index = 20;
  ASSERT_EQ(sim.chain.add_key_announcement(a, now, err), message_result::refused);
  ASSERT_EQ(sim.chain.announcement_count(), 1u);
  // (the head of the chain was looked for once for all of them)
  ASSERT_EQ(sim.chain.head_states_made(), heads + 1);

  for (uint64_t v = 0; v < 20; ++v)
  {
    ASSERT_EQ(sim.chain.add_key_announcement(announcement_of(v, period), now, err), v == 3 ? message_result::known : message_result::accepted) << v << ": " << err;
    ASSERT_EQ(sim.chain.add_key_announcement(announcement_of(v, period + 1), now, err), message_result::accepted) << v << ": " << err;
  }
  ASSERT_EQ(sim.chain.announcement_count(), 40u);

  // The blocks: first what the block is signed with, then those of this period, then those of the next one.
  std::set<std::pair<uint64_t, uint64_t>> on_chain;
  std::vector<std::pair<cryptonote::block, crypto::hash>> chain;
  const size_t expected[] = {16, 16, 8, 0};
  for (uint64_t slot = 1; slot <= 4; ++slot)
  {
    cryptonote::block b;
    crypto::hash id;
    ASSERT_TRUE(sim.make_block(sim.chain.get_head(), slot, b, id)) << sim.err;
    const std::vector<pos::key_announcement> &list = b.pos_body.key_announcements;
    ASSERT_EQ(list.size(), expected[slot - 1]) << slot;
    if (slot == 1)
    {
      ASSERT_EQ(list[0].validator_index, b.pos_proposer_index);
    }
    for (size_t i = 0; i < list.size(); ++i)
    {
      ASSERT_TRUE(on_chain.insert(std::make_pair(list[i].period, list[i].validator_index)).second) << slot << " " << i;
      ASSERT_EQ(list[i].period, on_chain.size() <= 20 ? period : period + 1) << slot << " " << i;
    }
    ASSERT_EQ(sim.add_block(b, id, sim.ms(slot, 100)), block_result::ok) << sim.err;
    chain.push_back(std::make_pair(b, id));
    // Who has announced its keys on the chain votes for it. A vote of another one cannot be right.
    const std::shared_ptr<const pos::state> s = sim.chain.fork_choice()->get_state(id);
    pos::attestation_data data;
    ASSERT_TRUE(sim.vote_data(id, slot, data)) << sim.err;
    for (const uint64_t member: sim.committee(id, slot))
    {
      const bool knows = on_chain.count(std::make_pair(period, member)) != 0;
      ASSERT_EQ(pos::get_registered_keys(*s, member, 0, c) != nullptr, knows);
      pos::single_attestation vote;
      ASSERT_TRUE(sim.sign_vote_of(member, data, vote));
      ASSERT_EQ(sim.chain.add_attestation(vote, sim.vote_ms(slot), err), knows ? message_result::accepted : message_result::invalid) << member;
      ASSERT_EQ(sim.can_vote(id, member, 0), knows);
    }
  }
  ASSERT_EQ(on_chain.size(), 40u);
  ASSERT_EQ(sim.chain.announcement_count(), 40u);

  // Another chain, which parts from this one at its start, gets them as well: from this node, and from one that has
  // read them from the blocks of its own chain when it started.
  chain_sim again(20);
  again.announces = false;
  for (const auto &b: chain)
    ASSERT_TRUE(again.chain.replay_block(b.first, b.second, err)) << err;
  ASSERT_TRUE(again.chain.replay_done(again.ms(5), err)) << err;
  ASSERT_EQ(again.chain.announcement_count(), 40u);
  for (chain_sim *s: {&sim, &again})
  {
    crypto::hash tip = s->anchor;
    for (uint64_t slot = 5; slot <= 7; ++slot)
    {
      cryptonote::block b;
      crypto::hash id;
      ASSERT_TRUE(s->make_block(tip, slot, b, id)) << s->err;
      ASSERT_EQ(b.pos_body.key_announcements.size(), expected[slot - 5]) << slot;
      ASSERT_EQ(s->add_block(b, id, s->ms(slot, 100)), block_result::ok) << s->err;
      tip = id;
    }
  }
  // (a node that comes from a chain which has them takes nobody's announcement for news)
  ASSERT_EQ(again.chain.add_key_announcement(announcement_of(3, period), again.ms(7, 200), err), message_result::known);
}

// What a chain needs to go on is in its validators' hands, however long it has stood still: the keys that it knows are
// those of periods long past then, and each block brings those that it is signed with.
TEST(pos_chain, a_chain_that_stood_still_for_some_periods_goes_on)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  const pos::fork_choice *fc = sim.chain.fork_choice();
  for (uint64_t slot = 1; slot <= 2 * c.slots_per_epoch; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  const crypto::hash last = sim.chain.get_head();
  uint64_t slot = c.start_slot_at_epoch(25) + 3;
  ASSERT_GT(pos::key_period(START_TIME, 25, c), pos::key_period(START_TIME, 2, c) + 2);
  for (uint64_t v = 0; v < 16; ++v)
    ASSERT_FALSE(sim.can_vote(last, v, 25));
  // nobody has heard of anything else
  sim.announces = false;
  const uint64_t until = slot + 8;
  for (; slot < until; ++slot)
  {
    ASSERT_TRUE(sim.step(slot)) << slot << ": " << sim.err;
    const cryptonote::block &b = sim.blocks.back().first;
    ASSERT_EQ(b.pos_slot, slot);
    ASSERT_LE(b.pos_body.key_announcements.size(), 1u) << slot;
    if (!b.pos_body.key_announcements.empty())
    {
      ASSERT_EQ(b.pos_body.key_announcements[0].validator_index, b.pos_proposer_index) << slot;
    }
    ASSERT_TRUE(sim.can_vote(sim.chain.get_head(), b.pos_proposer_index, c.epoch_at_slot(slot)));
  }
  // and once all of them have announced their keys, blocks become final again
  sim.announces = true;
  for (; slot < c.start_slot_at_epoch(31); ++slot)
    ASSERT_TRUE(sim.step(slot)) << slot << ": " << sim.err;
  ASSERT_GE(fc->finalized_checkpoint().epoch, 28u);
  ASSERT_TRUE(fc->is_ancestor(sim.chain.get_head(), last));

  // what was announced for periods long past is not kept
  const uint64_t period = pos::key_period(START_TIME, 31, c);
  ASSERT_LE(sim.chain.announcement_count(), 16 * (period + 1 - pos::key_period(START_TIME, 0, c) + 1));
  for (; slot < c.start_slot_at_epoch(48); ++slot)
    ASSERT_TRUE(sim.step(slot)) << slot << ": " << sim.err;
  const uint64_t first_kept = pos::key_period(START_TIME, 47 - 32, c), last_kept = pos::key_period(START_TIME, 47, c) + 1;
  ASSERT_LE(sim.chain.announcement_count(), 16 * (last_kept - first_kept + 1));
  ASSERT_GE(sim.chain.announcement_count(), 16 * 3u);
}

// A proof without the announcement of the keys that it is signed with may hold on another chain: whoever sends one that
// does not hold here is not blamed, so only some are checked in a slot.
TEST(pos_chain, proofs_that_do_not_show_their_keys_cost_a_node_little)
{
  chain_sim sim(16);
  for (uint64_t slot = 1; slot <= 4; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  std::string err;
  uint64_t now = sim.ms(5, 10);
  const auto two_blocks = [&](uint64_t validator, uint64_t signer, bool with_keys) {
    pos::proposer_slashing ps;
    ps.signed_header_1 = sim.proposal_for_proof(validator, 3, tag_hash("proposal", 1), signer, with_keys);
    ps.signed_header_2 = sim.proposal_for_proof(validator, 3, tag_hash("proposal", 2), signer, with_keys);
    return ps;
  };
  const auto two_votes = [&](uint64_t validator, uint64_t signer, bool with_keys) {
    pos::attestation_data d;
    d.slot = 3;
    d.source = pos::checkpoint(0, sim.anchor);
    d.target = pos::checkpoint(0, sim.anchor);
    pos::attester_slashing as;
    as.validator_index = validator;
    d.beacon_block_root = tag_hash("voted block", 1);
    as.vote_1 = sim.vote_for_proof(validator, d, signer, with_keys);
    d.beacon_block_root = tag_hash("voted block", 2);
    as.vote_2 = sim.vote_for_proof(validator, d, signer, with_keys);
    return as;
  };
  for (int i = 0; i < 8; ++i)
  {
    ASSERT_EQ(sim.chain.add_proposer_slashing(two_blocks(1, 2, false), now, err), message_result::refused) << i << ": " << err;
    ASSERT_EQ(sim.chain.add_attester_slashing(two_votes(1, 2, false), now, err), message_result::refused) << i << ": " << err;
  }
  // (right ones have to come again)
  ASSERT_EQ(sim.chain.add_proposer_slashing(two_blocks(1, 1, false), now, err), message_result::later);
  ASSERT_EQ(sim.chain.add_attester_slashing(two_votes(1, 1, false), now, err), message_result::later);
  // what shows its keys is for certain: it is checked at any time, and whoever makes one up pays for it
  ASSERT_EQ(sim.chain.add_proposer_slashing(two_blocks(1, 2, true), now, err), message_result::invalid);
  ASSERT_EQ(sim.chain.add_attester_slashing(two_votes(1, 2, true), now, err), message_result::invalid);
  ASSERT_EQ(sim.chain.add_proposer_slashing(two_blocks(3, 3, true), now, err), message_result::accepted) << err;
  ASSERT_EQ(sim.chain.add_attester_slashing(two_votes(4, 4, true), now, err), message_result::accepted) << err;
  ASSERT_EQ(sim.pooled_proofs(), 2u);
  // one half that shows them is not enough
  {
    pos::attester_slashing as = two_votes(1, 1, true);
    as.vote_2.keys.clear();
    ASSERT_EQ(sim.chain.add_attester_slashing(as, now, err), message_result::later);
  }
  // the next slot
  now = sim.ms(6, 10);
  ASSERT_EQ(sim.chain.add_proposer_slashing(two_blocks(1, 1, false), now, err), message_result::accepted) << err;
  ASSERT_EQ(sim.chain.add_attester_slashing(two_votes(2, 2, false), now, err), message_result::accepted) << err;
  ASSERT_EQ(sim.pooled_proofs(), 4u);
}

TEST(pos_chain, committees_that_are_worked_out_count_in_a_go_over_the_votes_that_waited)
{
  // Both nodes have the same chain, but the second one does not get the last block.
  chain_sim first(400, many_validators()), second(400, many_validators());
  const pos::config &c = first.c;
  for (uint64_t slot = 1; slot <= 4; ++slot)
  {
    ASSERT_TRUE(first.step(slot, true, false)) << first.err;
    ASSERT_TRUE(second.step(slot, true, false)) << second.err;
  }
  cryptonote::block b;
  crypto::hash id;
  ASSERT_TRUE(first.make_block(first.chain.get_head(), 5, b, id)) << first.err;
  ASSERT_EQ(first.add_block(b, id, first.ms(5, 100)), block_result::ok) << first.err;

  // No more blocks for more than two epochs. Then the second node gets the votes of two whole epochs
  // for the block that it does not have.
  const uint64_t first_slot = 3 * c.slots_per_epoch, last_slot = first_slot + 2 * c.slots_per_epoch - 1;
  for (uint64_t slot = first_slot; slot <= last_slot; ++slot)
  {
    pos::attestation_data data;
    first.chain.on_tick(first.ms(slot));
    second.chain.on_tick(second.ms(slot));
    ASSERT_TRUE(first.vote_data(id, slot, data)) << first.err;
    ASSERT_EQ(data.target, pos::checkpoint(c.epoch_at_slot(slot), id));
    const std::vector<uint64_t> members = first.committee(id, slot);
    ASSERT_EQ(members.size(), 50u);
    for (const uint64_t member: members)
    {
      pos::single_attestation vote;
      ASSERT_TRUE(first.sign_vote_of(member, data, vote)) << first.err;
      ASSERT_EQ(second.chain.add_attestation(vote, second.ms(slot, 100), second.err), message_result::later) << second.err;
    }
  }
  ASSERT_EQ(second.chain.early_vote_count(), 800u);

  // The block comes late. It is an old one by now, so the first vote of each epoch for it takes working out the
  // committees of the epoch. In the go over the votes that waited, which checks 512 signatures, that counts for 18
  // each time.
  ASSERT_EQ(second.add_block(b, id, second.ms(last_slot, 200)), block_result::ok) << second.err;
  const pos::fork_choice *fc = second.chain.fork_choice();
  ASSERT_EQ(fc->old_committees_made(), 2u);
  ASSERT_EQ(fc->old_committees_work(), 36u);
  ASSERT_EQ(second.chain.early_vote_count(), 800u - (512u - 36u));
  second.chain.on_tick(second.ms(last_slot, 1200));
  ASSERT_EQ(second.chain.early_vote_count(), 0u);
  ASSERT_EQ(fc->old_committees_made(), 2u);
  // the votes of the last slot wait for its end, the others count
  ASSERT_EQ(second.chain.pending_vote_count(), 50u);
}

TEST(pos_chain, while_no_block_comes_the_votes_for_another_branch_count_in_spite_of_forged_ones)
{
  // Two blocks on the same parent: this node sees `ours` as the head, others will see `theirs`.
  chain_sim sim(16);
  const pos::config &c = sim.c;
  const pos::fork_choice *fc = sim.chain.fork_choice();
  for (uint64_t slot = 1; slot <= 5; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  const crypto::hash parent = sim.chain.get_head();
  ASSERT_TRUE(sim.step(6)) << sim.err;
  const crypto::hash ours = sim.chain.get_head();
  ASSERT_NE(ours, parent);
  cryptonote::block b;
  crypto::hash theirs;
  ASSERT_TRUE(sim.make_block(parent, 7, b, theirs)) << sim.err;
  ASSERT_EQ(sim.add_block(b, theirs, sim.ms(7, 3000)), block_result::ok) << sim.err;
  // no more blocks for more than two epochs, and every validator votes for `ours` once in each
  for (uint64_t slot = 7; slot < 3 * c.slots_per_epoch; ++slot)
    ASSERT_TRUE(sim.step(slot, false)) << sim.err;
  ASSERT_EQ(sim.chain.get_head(), ours);
  ASSERT_EQ(fc->get_weight(theirs), 0u);
  ASSERT_EQ(fc->get_weight(ours), 16 * c.min_activation_balance);

  // Now most validators find themselves on the other block, and nobody makes a block still. In
  // each slot this node first gets votes that nobody signed, for every other old block, and only
  // then the ones of the validators.
  size_t taken = 0;
  for (uint64_t slot = 3 * c.slots_per_epoch; slot < 4 * c.slots_per_epoch; ++slot)
  {
    pos::attestation_data data;
    ASSERT_TRUE(sim.vote_data(theirs, slot, data)) << sim.err;
    ASSERT_EQ(data.target, pos::checkpoint(3, theirs));
    const size_t members = sim.committee(theirs, slot).size();
    for (size_t position = 0; position < members; ++position)
    {
      pos::single_attestation vote;
      ASSERT_TRUE(sim.sign_vote(data, position, vote)) << sim.err;
      for (const auto &old: sim.blocks)
      {
        pos::single_attestation forged = vote;
        forged.data.beacon_block_root = forged.data.target.root = old.second;
        ASSERT_EQ(sim.chain.add_attestation(forged, sim.vote_ms(slot), sim.err), message_result::invalid);
      }
      ASSERT_EQ(sim.chain.add_attestation(vote, sim.vote_ms(slot), sim.err), message_result::accepted) << sim.err;
      ++taken;
    }
    // they count as soon as their slot is over
    sim.chain.on_tick(sim.ms(slot + 1));
    ASSERT_EQ(fc->get_weight(theirs), taken * c.min_activation_balance);
    ASSERT_EQ(fc->get_weight(ours), (16 - taken) * c.min_activation_balance);
    if (taken != 8)
    {
      ASSERT_EQ(sim.chain.get_head(), taken > 8 ? theirs : ours) << slot;
    }
  }
  ASSERT_EQ(taken, 16u);
  // the committees were worked out for `ours` in the third epoch and for `theirs` in the fourth
  ASSERT_EQ(fc->old_committees_made(), 2u);
}

TEST(pos_chain, votes_that_come_before_their_block)
{
  // two nodes: one gets everything in order, the other gets the votes of a slot before its block
  chain_sim first(16), second(16);
  for (uint64_t slot = 1; slot <= 3; ++slot)
  {
    ASSERT_TRUE(first.step(slot)) << first.err;
    ASSERT_TRUE(second.step(slot)) << second.err;
  }
  ASSERT_EQ(first.chain.get_head(), second.chain.get_head());
  const uint64_t slot = 4;
  cryptonote::block b;
  crypto::hash id;
  ASSERT_TRUE(first.make_block(first.chain.get_head(), slot, b, id)) << first.err;
  ASSERT_EQ(first.add_block(b, id, first.ms(slot, 100)), block_result::ok) << first.err;
  pos::attestation_data data;
  ASSERT_TRUE(first.vote_data(id, slot, data)) << first.err;
  pos::single_attestation vote, other_vote, forged, out_of_turn;
  ASSERT_TRUE(first.sign_vote(data, 0, vote)) << first.err;
  ASSERT_TRUE(first.sign_vote(data, 1, other_vote)) << first.err;
  // (a vote in the second member's place that the second member did not sign, and one of a
  // validator that is not in the slot's committee)
  forged = other_vote;
  forged.signature = vote.signature;
  uint64_t outsider = 0;
  while (outsider == vote.attester_index || outsider == other_vote.attester_index)
    ++outsider;
  ASSERT_TRUE(first.sign_vote_of(outsider, data, out_of_turn));

  const pos::fork_choice *fc = second.chain.fork_choice();
  second.chain.on_tick(second.ms(slot, 100));
  const size_t pooled = second.pooled_votes();    // (the votes of the slots before)
  ASSERT_EQ(second.chain.pending_vote_count(), 0u);
  // The block is not there: of the votes only the signatures can be checked. They wait. (Nothing is final yet: what the
  // validators sign with is what this node has heard of, and nobody is blamed for a vote that does not fit.)
  ASSERT_EQ(second.chain.add_attestation(vote, second.ms(slot, 1300), second.err), message_result::later);
  ASSERT_EQ(second.chain.add_attestation(forged, second.ms(slot, 1310), second.err), message_result::refused);
  ASSERT_EQ(second.chain.add_attestation(out_of_turn, second.ms(slot, 1320), second.err), message_result::later);
  ASSERT_EQ(second.chain.pending_vote_count(), 2u);
  ASSERT_EQ(second.pooled_votes(), pooled);
  std::vector<pos::single_attestation> late_votes;
  second.chain.take_late_votes(late_votes);
  ASSERT_TRUE(late_votes.empty());

  // The block comes. The votes get the check that they would have got had they come after it:
  // the good one is recorded, waits to be put into a block and is handed out to be passed on to
  // other nodes; the one that is out of turn is dropped.
  ASSERT_EQ(second.add_block(b, id, second.ms(slot, 1400)), block_result::ok) << second.err;
  ASSERT_EQ(second.pooled_votes(), pooled + 1);
  second.chain.take_late_votes(late_votes);
  ASSERT_EQ(late_votes.size(), 1u);
  ASSERT_TRUE(late_votes[0].data == vote.data);
  ASSERT_EQ(late_votes[0].attester_index, vote.attester_index);
  ASSERT_TRUE(late_votes[0].signature == vote.signature);
  // handed out once
  second.chain.take_late_votes(late_votes);
  ASSERT_TRUE(late_votes.empty());
  // it is known now, and a second vote of that validator for the epoch would be noticed
  ASSERT_EQ(second.chain.add_attestation(vote, second.ms(slot, 1500), second.err), message_result::known);
  pos::attestation_data different = data;
  different.beacon_block_root = b.prev_id;
  ASSERT_TRUE(second.chain.has_other_vote(vote.attester_index, different));
  ASSERT_FALSE(second.chain.has_other_vote(other_vote.attester_index, different));
  // the real vote of the second member is taken as usual
  ASSERT_EQ(second.chain.add_attestation(other_vote, second.ms(slot, 1600), second.err), message_result::accepted);
  ASSERT_EQ(second.pooled_votes(), pooled + 1);     // (added up with the first one)

  // the fork choice counts both once the slot is over, and nothing waits any more
  ASSERT_EQ(second.chain.pending_vote_count(), 2u);
  second.chain.on_tick(second.ms(slot + 1, 10));
  ASSERT_EQ(second.chain.pending_vote_count(), 0u);
  ASSERT_EQ(second.chain.pending_vote_bytes(), 0u);
  ASSERT_EQ(fc->get_weight(id), 2 * second.c.min_activation_balance);
  second.chain.take_late_votes(late_votes);
  ASSERT_TRUE(late_votes.empty());

  // the next block, made by this node, carries both votes
  cryptonote::block next;
  crypto::hash next_id;
  ASSERT_TRUE(second.make_block(id, slot + 1, next, next_id)) << second.err;
  ASSERT_EQ(next.pos_body.attestations.size(), 1u);
  ASSERT_EQ(next.pos_body.attestations[0].aggregation_bits.popcount(), 2u);
  ASSERT_EQ(second.add_block(next, next_id, second.ms(slot + 1, 100)), block_result::ok) << second.err;
  // and the node that had everything in order takes that block
  ASSERT_EQ(first.add_block(next, next_id, first.ms(slot + 1, 100)), block_result::ok) << first.err;
}

TEST(pos_chain, many_votes_that_waited_are_checked_a_part_at_a_time)
{
  chain_sim first(400, many_validators()), second(400, many_validators());
  for (uint64_t slot = 1; slot <= 3; ++slot)
  {
    ASSERT_TRUE(first.step(slot, true, false)) << first.err;
    ASSERT_TRUE(second.step(slot, true, false)) << second.err;
  }
  const uint64_t slot = 4, last_slot = 2 * first.c.slots_per_epoch - 1;
  cryptonote::block b;
  crypto::hash id;
  ASSERT_TRUE(first.make_block(first.chain.get_head(), slot, b, id)) << first.err;
  ASSERT_EQ(first.add_block(b, id, first.ms(slot, 100)), block_result::ok) << first.err;

  // The second node does not get the block. No other one comes, and the committees of the slots up
  // to the end of the next epoch vote for it: 200 votes in the first epoch, 400 in the second.
  size_t votes = 0;
  for (uint64_t s = slot; s <= last_slot; ++s)
  {
    pos::attestation_data data;
    ASSERT_TRUE(first.vote_data(id, s, data)) << first.err;
    for (const uint64_t member: first.committee(id, s))
    {
      ++votes;
      pos::single_attestation vote;
      ASSERT_TRUE(first.sign_vote_of(member, data, vote)) << first.err;
      ASSERT_EQ(second.chain.add_attestation(vote, second.ms(s, 1500), second.err), message_result::later);
    }
  }
  ASSERT_EQ(votes, 600u);
  ASSERT_EQ(second.chain.early_vote_count(), votes);
  ASSERT_EQ(second.chain.pending_vote_count(), votes);
  ASSERT_EQ(second.pooled_votes(), 0u);

  // The block comes: 512 signatures are checked at once, the rest in the seconds after it. The oldest
  // votes are the first ones, and those whose slot is over count already.
  const pos::fork_choice *fc = second.chain.fork_choice();
  ASSERT_EQ(second.add_block(b, id, second.ms(last_slot, 1600)), block_result::ok) << second.err;
  ASSERT_EQ(second.chain.early_vote_count(), votes - 512);
  ASSERT_EQ(second.chain.pending_vote_count(), votes - 512);
  ASSERT_GE(fc->get_weight(id), 200 * second.c.min_activation_balance);
  second.chain.on_tick(second.ms(last_slot, 2500));
  ASSERT_EQ(second.chain.early_vote_count(), votes - 512);
  second.chain.on_tick(second.ms(last_slot, 2600));
  ASSERT_EQ(second.chain.early_vote_count(), 0u);
  ASSERT_EQ(fc->old_committees_made(), 0u);
  // the ones of the last slot wait for its end
  ASSERT_EQ(second.chain.pending_vote_count(), 50u);
  std::vector<pos::single_attestation> late_votes;
  second.chain.take_late_votes(late_votes);
  ASSERT_EQ(late_votes.size(), votes);
  second.chain.on_tick(second.ms(last_slot + 1, 10));
  ASSERT_EQ(second.chain.pending_vote_count(), 0u);
  ASSERT_EQ(second.chain.pending_vote_bytes(), 0u);
  ASSERT_EQ(fc->get_weight(id), 400 * second.c.min_activation_balance);
}

TEST(pos_chain, what_no_node_can_take_is_told_from_what_this_node_cannot_take)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  for (uint64_t slot = 1; slot <= 3; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  // (validators may leave after shard_committee_period epochs)
  const uint64_t slot = c.start_slot_at_epoch(c.shard_committee_period) + 2;
  ASSERT_TRUE(sim.step(slot - 1)) << sim.err;
  ASSERT_TRUE(sim.step(slot, true, false)) << sim.err;
  const crypto::hash head = sim.chain.get_head();
  const uint64_t now = sim.vote_ms(slot);
  sim.chain.on_tick(now);
  std::string err;
  const size_t pooled = sim.pooled_votes();     // (the votes of the slot before)
  ASSERT_EQ(sim.chain.pending_vote_count(), 0u);

  // ---- votes ----
  pos::attestation_data data;
  ASSERT_TRUE(sim.vote_data(head, slot, data)) << sim.err;
  pos::single_attestation vote;
  ASSERT_TRUE(sim.sign_vote(data, 0, vote)) << sim.err;
  const uint64_t voter = vote.attester_index;
  {
    // numbers that no validator has
    pos::single_attestation a = vote;
    for (const uint64_t index: {(uint64_t)16, std::numeric_limits<uint64_t>::max()})
    {
      a.attester_index = index;
      ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    }
    // the number of another validator, first one of the slot's committee, then one that is not
    const std::vector<uint64_t> members = sim.committee(head, slot);
    ASSERT_EQ(members.size(), 2u);
    ASSERT_EQ(members[0], voter);
    a.attester_index = members[1];
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    uint64_t outsider = 0;
    while (outsider == members[0] || outsider == members[1])
      ++outsider;
    a.attester_index = outsider;
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    // a vote that such a validator did sign, in a slot that is not its own
    ASSERT_TRUE(sim.sign_vote_of(outsider, data, a));
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    ASSERT_NE(err.find("committee"), std::string::npos) << err;
    // a slot that is not in the target epoch
    a = vote;
    a.data.target.epoch -= 1;
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    // a block from a later slot than the vote's own
    a = vote;
    a.data.slot = slot - 1;
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    // a target that is not on the chain of the block that the vote names
    a = vote;
    a.data.target.root = head;
    ASSERT_NE(vote.data.target.root, head);
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    // a signature that is not the committee member's
    a = vote;
    ASSERT_TRUE(sim.sign_vote_data((voter + 1) % 16, a.data, a.signature));
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    // bytes that are no signature, and too many or too few of them
    a.signature.data.assign(vote.signature.data.size(), 0x5a);
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    a.signature.data = vote.signature.data + std::string(1, '\0');
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    a.signature.data = vote.signature.data.substr(0, vote.signature.data.size() - 1);
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    a.signature.data.clear();
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::invalid);
    // none of them left a trace
    ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
    ASSERT_EQ(sim.pooled_votes(), pooled);
    pos::attestation_data nothing;
    nothing.target.epoch = data.target.epoch;
    ASSERT_FALSE(sim.chain.has_other_vote(voter, nothing));
    ASSERT_FALSE(sim.chain.has_other_vote(outsider, nothing));

    // What is held against nobody: a vote for a block that is not known and that the validator has not voted for. (The
    // final checkpoint, which is the start here, does not know what the validator signs with. Other chains may have
    // another announcement of it than the one that this node knows.)
    a = vote;
    a.data.beacon_block_root = tag_hash("a block that never comes");
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::refused);
    ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
    // a validator's vote for a block that is not known (it may come), an epoch long past
    pos::attestation_data unknown = data;
    unknown.beacon_block_root = tag_hash("a block that never comes");
    ASSERT_TRUE(sim.sign_vote_of(voter, unknown, a));
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::later);
    a = vote;
    a.data.slot -= 2 * c.slots_per_epoch;
    a.data.target.epoch -= 2;
    ASSERT_EQ(sim.chain.add_attestation(a, now, err), message_result::stale);
  }
  ASSERT_EQ(sim.chain.add_attestation(vote, now, err), message_result::accepted) << err;
  ASSERT_EQ(sim.chain.add_attestation(vote, now, err), message_result::known);
  ASSERT_EQ(sim.pooled_votes(), pooled + 1);

  // Three validators for what follows: one that leaves, one that signed two blocks for a slot
  // and one that voted twice. None of them is drawn for one of the next slots (a validator
  // that was slashed makes no block).
  std::vector<uint64_t> chosen;
  {
    std::vector<uint64_t> busy;
    for (uint64_t s = slot + 1; s <= slot + 3; ++s)
    {
      const std::shared_ptr<const pos::state> at = sim.chain.get_state_at_slot(head, s, sim.err);
      ASSERT_TRUE((bool)at) << sim.err;
      busy.push_back(pos::get_beacon_proposer_index(*at, c));
    }
    for (uint64_t i = 0; i < 16 && chosen.size() < 3; ++i)
      if (std::find(busy.begin(), busy.end(), i) == busy.end())
        chosen.push_back(i);
    ASSERT_EQ(chosen.size(), 3u);
  }
  const uint64_t leaver = chosen[0], two_blocks = chosen[1], two_votes = chosen[2];
  const uint64_t someone_else = (two_votes + 1) % 16;

  // ---- exits ----
  const uint64_t epoch = c.epoch_at_slot(slot);
  // as this node sees the chain: a validator that it does not know, an exit that is not due yet
  ASSERT_EQ(sim.chain.add_voluntary_exit(sim.signed_exit(1000, epoch, leaver), now, err), message_result::refused);
  ASSERT_EQ(sim.chain.add_voluntary_exit(sim.signed_exit(leaver, epoch + 5, leaver), now, err), message_result::refused);
  // for every node: not signed by the validator that is to leave
  ASSERT_EQ(sim.chain.add_voluntary_exit(sim.signed_exit(leaver, epoch, someone_else), now, err), message_result::invalid);
  ASSERT_EQ(sim.pooled_exits(), 0u);
  ASSERT_EQ(sim.chain.add_voluntary_exit(sim.signed_exit(leaver, epoch, leaver), now, err), message_result::accepted) << err;
  ASSERT_EQ(sim.chain.add_voluntary_exit(sim.signed_exit(leaver, epoch, leaver), now, err), message_result::known);
  ASSERT_EQ(sim.pooled_exits(), 1u);

  // ---- proofs of two blocks for one slot ----
  const auto make_proposal = [&](uint64_t validator, uint64_t proposal_slot, uint64_t n, uint64_t key, bool with_keys = true) {
    return sim.proposal_for_proof(validator, proposal_slot, tag_hash("proposal", n), key, with_keys);
  };
  pos::proposer_slashing ps;
  // for every node: it contradicts itself, or a signature is not one of the keys that the validator has announced,
  // or the announcement is not the validator's
  ps.signed_header_1 = make_proposal(two_blocks, 7, 1, two_blocks);
  ps.signed_header_2 = ps.signed_header_1;
  ASSERT_EQ(sim.chain.add_proposer_slashing(ps, now, err), message_result::invalid);
  ps.signed_header_2 = make_proposal(two_blocks, 8, 2, two_blocks);
  ASSERT_EQ(sim.chain.add_proposer_slashing(ps, now, err), message_result::invalid);
  ps.signed_header_2 = make_proposal(someone_else, 7, 2, someone_else);
  ASSERT_EQ(sim.chain.add_proposer_slashing(ps, now, err), message_result::invalid);
  ps.signed_header_2 = make_proposal(two_blocks, 7, 2, someone_else);
  ASSERT_EQ(sim.chain.add_proposer_slashing(ps, now, err), message_result::invalid);
  ps.signed_header_2.keys[0] = sim.keys_of(someone_else, 0).announced();
  ASSERT_EQ(sim.chain.add_proposer_slashing(ps, now, err), message_result::invalid);
  // as this node sees the chain: a signature that does not fit the keys that its chain knows (a proof without the
  // announcement says nothing of other chains), keys that its chain does not know, a validator that it does not know
  ps.signed_header_2 = make_proposal(two_blocks, 7, 2, someone_else, false);
  ASSERT_EQ(sim.chain.add_proposer_slashing(ps, now, err), message_result::refused);
  {
    pos::proposer_slashing far_off;
    const uint64_t far_slot = c.start_slot_at_epoch(epoch + 3 * 8);
    far_off.signed_header_1 = make_proposal(two_blocks, far_slot, 1, two_blocks, false);
    far_off.signed_header_2 = make_proposal(two_blocks, far_slot, 2, two_blocks, false);
    ASSERT_EQ(sim.chain.add_proposer_slashing(far_off, now, err), message_result::refused);
    ASSERT_NE(err.find("not known"), std::string::npos) << err;
  }
  pos::proposer_slashing unknown;
  unknown.signed_header_1 = make_proposal(1000, 7, 1, two_blocks);
  unknown.signed_header_2 = make_proposal(1000, 7, 2, two_blocks);
  ASSERT_EQ(sim.chain.add_proposer_slashing(unknown, now, err), message_result::refused);
  ASSERT_EQ(sim.pooled_proofs(), 0u);
  ps.signed_header_2 = make_proposal(two_blocks, 7, 2, two_blocks);
  ASSERT_EQ(sim.chain.add_proposer_slashing(ps, now, err), message_result::accepted) << err;
  ASSERT_EQ(sim.chain.add_proposer_slashing(ps, now, err), message_result::known);
  ASSERT_EQ(sim.pooled_proofs(), 1u);

  // ---- proofs of two votes that contradict each other ----
  const auto make_vote = [&](uint64_t n, uint64_t key, bool with_keys = true) {
    pos::attestation_data d;
    d.slot = 9;
    d.beacon_block_root = tag_hash("voted block", n);
    d.source = pos::checkpoint(0, sim.anchor);
    d.target = pos::checkpoint(1, tag_hash("target"));
    return sim.vote_for_proof(two_votes, d, key, with_keys);
  };
  pos::attester_slashing as;
  as.validator_index = two_votes;
  // for every node: two votes that do not contradict each other, a signature that is not one of the keys that the
  // validator has announced, an announcement that is not the validator's
  as.vote_1 = make_vote(1, two_votes);
  as.vote_2 = as.vote_1;
  ASSERT_EQ(sim.chain.add_attester_slashing(as, now, err), message_result::invalid);
  as.vote_2 = make_vote(2, someone_else);
  ASSERT_EQ(sim.chain.add_attester_slashing(as, now, err), message_result::invalid);
  as.vote_2.keys[0] = sim.keys_of(someone_else, 1).announced();
  ASSERT_EQ(sim.chain.add_attester_slashing(as, now, err), message_result::invalid);
  // as this node sees the chain: a signature that does not fit the keys that its chain knows, a validator that it does not know
  as.vote_2 = make_vote(2, someone_else, false);
  ASSERT_EQ(sim.chain.add_attester_slashing(as, now, err), message_result::refused);
  as.vote_2 = make_vote(2, two_votes, false);
  pos::attester_slashing other = as;
  other.validator_index = 1000;
  ASSERT_EQ(sim.chain.add_attester_slashing(other, now, err), message_result::refused);
  ASSERT_EQ(sim.pooled_proofs(), 1u);
  // (one vote with the announcement and one without: the chain knows the keys)
  ASSERT_EQ(sim.chain.add_attester_slashing(as, now, err), message_result::accepted) << err;
  ASSERT_EQ(sim.chain.add_attester_slashing(as, now, err), message_result::known);
  // another proof against the same validator has nothing new
  other.validator_index = two_votes;
  other.vote_1 = make_vote(3, two_votes);
  other.vote_2 = make_vote(4, two_votes);
  ASSERT_EQ(sim.chain.add_attester_slashing(other, now, err), message_result::known);
  ASSERT_EQ(sim.pooled_proofs(), 2u);
  // nothing of this was made by this node itself
  std::vector<pos::proposer_slashing> new_proposer_slashings;
  std::vector<pos::attester_slashing> new_attester_slashings;
  sim.chain.take_new_proofs(new_proposer_slashings, new_attester_slashings);
  ASSERT_TRUE(new_proposer_slashings.empty());
  ASSERT_TRUE(new_attester_slashings.empty());

  // The next block carries all of it, and the node takes the block as every other node would:
  // the offenders are slashed and the validator that leaves has its last epoch.
  ASSERT_TRUE(sim.step(slot + 1)) << sim.err;
  const cryptonote::block &b = sim.blocks.back().first;
  ASSERT_EQ(b.pos_body.proposer_slashings.size(), 1u);
  ASSERT_EQ(b.pos_body.attester_slashings.size(), 1u);
  ASSERT_EQ(b.pos_body.voluntary_exits.size(), 1u);
  ASSERT_EQ(b.pos_body.attestations.size(), 1u);
  const std::shared_ptr<const pos::state> s = sim.chain.get_state_at_slot(sim.blocks.back().second, slot + 1, sim.err);
  ASSERT_TRUE((bool)s);
  ASSERT_TRUE(s->validators()[two_blocks].slashed);
  ASSERT_TRUE(s->validators()[two_votes].slashed);
  ASSERT_NE(s->validators()[leaver].exit_epoch, pos::FAR_FUTURE_EPOCH);
  ASSERT_FALSE(s->validators()[leaver].slashed);
  // the block after it does not carry them again
  ASSERT_TRUE(sim.step(slot + 2)) << sim.err;
  ASSERT_TRUE(sim.blocks.back().first.pos_body.proposer_slashings.empty());
  ASSERT_TRUE(sim.blocks.back().first.pos_body.attester_slashings.empty());
  ASSERT_TRUE(sim.blocks.back().first.pos_body.voluntary_exits.empty());
  // and what a block has taken leaves the pools at the next epoch
  sim.chain.on_tick(sim.ms(c.start_slot_at_epoch(epoch + 1), 10));
  ASSERT_EQ(sim.pooled_exits(), 0u);
  ASSERT_EQ(sim.pooled_proofs(), 0u);
}

// Anybody can send any number of exits and proofs that a node cannot take as it sees the chain, and nobody
// is blamed for them. To look for the head of the chain is work for all validators' votes. So that is not
// done for each of them, but when there is something new.
TEST(pos_chain, exits_and_proofs_that_are_refused_cost_little)
{
  // one node makes the blocks, another one is given them
  chain_sim sim(16), other(16);
  const pos::config &c = sim.c;
  const auto exit_of = [&](uint64_t validator, uint64_t from_epoch) {
    return sim.signed_exit(validator, from_epoch, validator % 16);
  };
  // (validators may leave after shard_committee_period epochs)
  const uint64_t epoch = c.shard_committee_period, slot = c.start_slot_at_epoch(epoch) + 2;
  ASSERT_TRUE(sim.step(1)) << sim.err;
  ASSERT_TRUE(sim.step(slot - 1)) << sim.err;
  for (const auto &b: sim.blocks)
    ASSERT_EQ(other.add_block(b.first, b.second, other.ms(b.first.pos_slot, 100)), block_result::ok) << other.err;
  // a block with the exit of a validator that the other node has not heard of
  std::string err;
  ASSERT_EQ(sim.chain.add_voluntary_exit(exit_of(3, epoch), sim.vote_ms(slot - 1), err), message_result::accepted) << err;
  ASSERT_TRUE(sim.step(slot, true, false)) << sim.err;
  const cryptonote::block &b = sim.blocks.back().first;
  const crypto::hash id = sim.blocks.back().second;
  ASSERT_EQ(b.pos_body.voluntary_exits.size(), 1u);

  const uint64_t now = other.ms(slot, 10);
  other.chain.on_tick(now);
  pos::proposer_slashing ps;
  ps.signed_header_1.message.slot = ps.signed_header_2.message.slot = 7;
  ps.signed_header_1.message.proposer_index = ps.signed_header_2.message.proposer_index = 1000;
  ps.signed_header_1.message.block_root = tag_hash("proposal", 1);
  ps.signed_header_2.message.block_root = tag_hash("proposal", 2);
  pos::attester_slashing as;
  as.validator_index = 1000;
  as.vote_1.data.target = as.vote_2.data.target = pos::checkpoint(1, tag_hash("target"));
  as.vote_1.data.beacon_block_root = tag_hash("voted block", 1);
  as.vote_2.data.beacon_block_root = tag_hash("voted block", 2);
  const uint64_t made = other.chain.head_states_made();
  for (size_t i = 0; i < 20; ++i)
  {
    ASSERT_EQ(other.chain.add_voluntary_exit(exit_of(1000, epoch), now + i, err), message_result::refused);
    ASSERT_EQ(other.chain.add_proposer_slashing(ps, now + i, err), message_result::refused);
    ASSERT_EQ(other.chain.add_attester_slashing(as, now + i, err), message_result::refused);
  }
  ASSERT_EQ(other.chain.add_voluntary_exit(exit_of(4, epoch), now + 20, err), message_result::accepted) << err;
  ASSERT_EQ(other.chain.add_voluntary_exit(exit_of(5, epoch + 1), now + 20, err), message_result::refused);
  ASSERT_EQ(other.chain.head_states_made(), made + 1);

  // a block is something new, and so is that it is taken back
  ASSERT_EQ(other.add_block(b, id, other.ms(slot, 100)), block_result::ok) << other.err;
  ASSERT_EQ(other.chain.add_voluntary_exit(exit_of(3, epoch), now + 100, err), message_result::refused);
  ASSERT_EQ(other.chain.forget_block(id).size(), 1u);
  ASSERT_EQ(other.chain.add_voluntary_exit(exit_of(3, epoch), now + 110, err), message_result::accepted) << err;
  // and the next slot, which can be the first one of an epoch
  const uint64_t next = other.ms(c.start_slot_at_epoch(epoch + 1), 10);
  ASSERT_EQ(other.chain.add_voluntary_exit(exit_of(5, epoch + 1), next, err), message_result::accepted) << err;

  // a node that starts again reads the blocks of its chain, in the middle of a slot
  chain_sim again(16);
  ASSERT_EQ(again.chain.add_voluntary_exit(exit_of(1000, epoch), now, err), message_result::refused);
  for (const auto &r: sim.blocks)
    ASSERT_TRUE(again.chain.replay_block(r.first, r.second, err)) << err;
  ASSERT_TRUE(again.chain.replay_done(now, err)) << err;
  ASSERT_EQ(again.chain.get_head(), id);
  ASSERT_EQ(again.chain.add_voluntary_exit(exit_of(3, epoch), now, err), message_result::refused);
  ASSERT_EQ(again.chain.add_voluntary_exit(exit_of(4, epoch), now, err), message_result::accepted) << err;
  // so does one whose chain loses the block that proof of stake started from, and gets one again
  ASSERT_TRUE(again.chain.on_block_removed(1));
  ASSERT_FALSE(again.chain.started());
  ASSERT_TRUE(again.start(now));
  ASSERT_EQ(again.chain.add_voluntary_exit(exit_of(3, epoch), now, err), message_result::accepted) << err;
}

TEST(pos_chain, a_second_vote_that_says_something_else_is_news_once)
{
  chain_sim sim(16);
  for (uint64_t slot = 1; slot <= 4; ++slot)
    ASSERT_TRUE(sim.step(slot, true, false)) << sim.err;
  const uint64_t slot = 4;
  const crypto::hash head = sim.chain.get_head();
  const crypto::hash parent = sim.blocks.back().first.prev_id;
  const uint64_t now = sim.vote_ms(slot);
  sim.chain.on_tick(now);
  std::string err;

  // a validator votes for the head, and then for the block before it as well
  pos::attestation_data data, other_data;
  ASSERT_TRUE(sim.vote_data(head, slot, data)) << sim.err;
  ASSERT_TRUE(sim.vote_data(parent, slot, other_data)) << sim.err;
  ASSERT_TRUE(data != other_data);
  ASSERT_EQ(data.target.epoch, other_data.target.epoch);
  pos::single_attestation first, second, third;
  ASSERT_TRUE(sim.sign_vote(data, 0, first)) << sim.err;
  ASSERT_TRUE(sim.sign_vote(other_data, 0, second)) << sim.err;
  const uint64_t voter = first.attester_index;
  ASSERT_EQ(second.attester_index, voter);
  ASSERT_EQ(sim.chain.add_attestation(first, now, err), message_result::accepted) << err;
  ASSERT_FALSE(sim.chain.has_other_vote(voter, data));
  ASSERT_TRUE(sim.chain.has_other_vote(voter, other_data));
  // The second vote is passed on like the first: other nodes need both to see the offence. The
  // node puts the proof of it together itself.
  ASSERT_EQ(sim.chain.add_attestation(second, now, err), message_result::accepted) << err;
  ASSERT_EQ(sim.chain.add_attestation(second, now, err), message_result::known);
  ASSERT_EQ(sim.chain.add_attestation(first, now, err), message_result::known);
  std::vector<pos::proposer_slashing> proposer_slashings;
  std::vector<pos::attester_slashing> attester_slashings;
  sim.chain.take_new_proofs(proposer_slashings, attester_slashings);
  ASSERT_TRUE(proposer_slashings.empty());
  ASSERT_EQ(attester_slashings.size(), 1u);
  ASSERT_EQ(sim.pooled_proofs(), 1u);
  // (it shows whose keys they are, for chains that know nothing of them)
  ASSERT_EQ(attester_slashings[0].validator_index, voter);
  for (const pos::signed_vote *v: {&attester_slashings[0].vote_1, &attester_slashings[0].vote_2})
  {
    ASSERT_EQ(v->keys.size(), 1u);
    ASSERT_TRUE(v->keys[0].votes == sim.keys_of(voter, 0).announced().votes);
  }
  {
    chain_sim knows_nothing(16);
    knows_nothing.chain.on_tick(knows_nothing.ms(1));
    ASSERT_EQ(knows_nothing.chain.add_attester_slashing(attester_slashings[0], knows_nothing.ms(1), err), message_result::accepted) << err;
  }
  // handed out once; and the same proof from the network is nothing new
  ASSERT_EQ(sim.chain.add_attester_slashing(attester_slashings[0], now, err), message_result::known);
  sim.chain.take_new_proofs(proposer_slashings, attester_slashings);
  ASSERT_TRUE(attester_slashings.empty());
  // a third vote of that validator for the epoch tells nobody anything
  pos::attestation_data third_data = other_data;
  third_data.source.root = tag_hash("another source");
  ASSERT_TRUE(sim.sign_vote_of(voter, third_data, third));
  ASSERT_EQ(sim.chain.add_attestation(third, now, err), message_result::known);
}

TEST(pos_chain, when_all_validators_have_left_a_new_one_goes_on_with_the_chain)
{
  // The stake of the new validator comes shortly before the last block, and waits in the queue of
  // deposits then; or some epochs earlier, and it is a validator already then that waits for its turn.
  // (Here four full stakes may leave in an epoch, so that the sixteen leave within four epochs. With
  // one, the last few would make a checkpoint final an epoch late, and the deposit would have its
  // turn later than this test needs.)
  pos::config config = pos::test_config();
  config.min_per_epoch_churn_limit = 4 * config.min_activation_balance;
  config.max_per_epoch_activation_exit_churn_limit = 8 * config.min_activation_balance;
  for (const bool is_known: {false, true})
  {
    // two nodes that are given the same blocks and votes
    chain_sim sim(16, config), other(16, config);
    const pos::config &c = sim.c;
    const pos::fork_choice *fc = sim.chain.fork_choice();
    const pos::deposit d = sim.new_validator(16);

    // the blocks and votes of a slot, where somebody is there to make them
    std::vector<std::pair<cryptonote::block, crypto::hash>> made;
    const auto step = [&](uint64_t slot, const std::vector<pos::deposit> &deposits) -> bool {
      const crypto::hash head = sim.chain.get_head();
      cryptonote::block b;
      crypto::hash id;
      if (sim.make_block(head, slot, b, id, 0, deposits))
      {
        if (sim.add_block(b, id, sim.ms(slot, 100)) != block_result::ok || other.add_block(b, id, other.ms(slot, 100)) != block_result::ok)
          return false;
        made.push_back(std::make_pair(b, id));
      }
      pos::attestation_data data;
      sim.chain.on_tick(sim.vote_ms(slot));
      if (!sim.chain.make_attestation_data(slot, data, sim.err))
        return false;
      for (const uint64_t member: sim.committee(data.beacon_block_root, slot))
      {
        pos::single_attestation vote;
        if (!sim.can_vote(data.beacon_block_root, member, data.target.epoch))
          continue;
        if (!sim.sign_vote_of(member, data, vote))
          return false;
        if (sim.chain.add_attestation(vote, sim.vote_ms(slot), sim.err) != message_result::accepted)
          return false;
        if (other.chain.add_attestation(vote, other.vote_ms(slot), other.err) != message_result::accepted)
          return false;
      }
      return true;
    };

    // all sixteen leave as soon as they may
    uint64_t slot = 1;
    for (; slot <= c.start_slot_at_epoch(c.shard_committee_period); ++slot)
      ASSERT_TRUE(step(slot, {})) << slot << ": " << sim.err << other.err;
    for (uint64_t i = 0; i < 16; ++i)
    {
      ASSERT_EQ(sim.chain.add_voluntary_exit(sim.signed_exit(i, c.shard_committee_period, i), sim.vote_ms(slot - 1), sim.err), message_result::accepted) << sim.err;
    }
    const auto last_exit = [&]() -> uint64_t {
      uint64_t epoch = 0;
      const std::shared_ptr<const pos::state> s = fc->get_node(sim.chain.get_head())->post_state;
      for (const pos::validator &v: s->validators())
        epoch = std::max(epoch, v.exit_epoch);
      return epoch;
    };
    for (; last_exit() == pos::FAR_FUTURE_EPOCH; ++slot)
    {
      ASSERT_LT(slot, c.start_slot_at_epoch(c.shard_committee_period + 4));
      ASSERT_TRUE(step(slot, {})) << slot << ": " << sim.err << other.err;
    }
    // they go on until their time has come
    const uint64_t gone_epoch = last_exit();
    const uint64_t gone_slot = c.start_slot_at_epoch(gone_epoch);
    const uint64_t deposit_slot = is_known ? c.start_slot_at_epoch(gone_epoch - 4) + 1 : gone_slot - 4;
    ASSERT_GE(deposit_slot, slot);
    for (; slot < gone_slot; ++slot)
      ASSERT_TRUE(step(slot, slot == deposit_slot ? std::vector<pos::deposit>(1, d) : std::vector<pos::deposit>())) << slot << ": " << sim.err << other.err;
    const crypto::hash last = sim.chain.get_head();
    ASSERT_EQ(last, other.chain.get_head());
    ASSERT_EQ(fc->get_node(last)->slot, gone_slot - 1);
    const std::shared_ptr<const pos::state> last_state = fc->get_node(last)->post_state;
    ASSERT_EQ(last_state->validators().size(), is_known ? 17u : 16u);
    if (is_known)
    {
      ASSERT_EQ(last_state->validators()[16].activation_eligibility_epoch, pos::FAR_FUTURE_EPOCH);
    }

    // Nobody is left: no block can be made and no committee has a member, until the new one's
    // turn has come.
    const size_t blocks_before = made.size();
    uint64_t first_slot = 0;
    for (; slot < gone_slot + 16 * c.slots_per_epoch && !first_slot; ++slot)
    {
      const std::shared_ptr<const pos::state> s = sim.chain.get_state_at_slot(last, slot, sim.err);
      ASSERT_TRUE((bool)s) << sim.err;
      if (pos::get_beacon_proposer_index(*s, c) == 16)
      {
        first_slot = slot;
        break;
      }
      ASSERT_TRUE(step(slot, {})) << slot << ": " << sim.err << other.err;
      ASSERT_EQ(made.size(), blocks_before) << slot;
    }
    const uint64_t first_epoch = c.epoch_at_slot(first_slot);
    ASSERT_GT(first_epoch, gone_epoch + 2);
    // (the final checkpoint tells as well that they have left: a vote of one of them for a block that
    // nobody has does not wait for it, and is not even checked)
    {
      pos::attestation_data data;
      data.slot = first_slot - 1;
      data.beacon_block_root = tag_hash("no such block");
      data.target.epoch = c.epoch_at_slot(data.slot);
      data.target.root = last;
      pos::single_attestation vote;
      ASSERT_TRUE(sim.sign_vote_of(0, data, vote));
      const uint64_t checked = sim.chain.vote_signature_checks();
      ASSERT_EQ(sim.chain.add_attestation(vote, sim.vote_ms(data.slot) + 10, sim.err), message_result::refused);
      ASSERT_EQ(sim.chain.vote_signature_checks(), checked);
      ASSERT_EQ(sim.chain.early_vote_count(), 0u);
    }
    ASSERT_EQ(first_slot, c.start_slot_at_epoch(first_epoch));
    ASSERT_EQ(sim.chain.get_head(), last);
    ASSERT_EQ(sim.chain.pending_vote_count(), 0u);
    // the last block's state tells who joins after it, as soon as its turn is set
    for (uint64_t epoch = gone_epoch; epoch < first_epoch + 3; ++epoch)
    {
      const std::map<uint64_t, pos::validator_public_key> joined = pos::get_joined_without_blocks(*last_state, epoch, c);
      ASSERT_EQ(joined.size(), !is_known && epoch + c.max_seed_lookahead >= first_epoch ? 1u : 0u) << epoch;
      if (!joined.empty())
      {
        ASSERT_EQ(joined.begin()->first, 16u);
        ASSERT_TRUE(joined.begin()->second == sim.pks[16]);
      }
    }

    // The new one is offline in the first epoch, but for a vote. (A single validator is always in
    // the committee of an epoch's last slot.) The validators that have left still have their
    // keys. What they sign is no vote any more, and costs a node nothing.
    slot = c.start_slot_at_epoch(first_epoch + 1) - 1;
    pos::attestation_data data;
    ASSERT_TRUE(sim.vote_data(last, slot, data)) << sim.err;
    pos::single_attestation vote;
    ASSERT_TRUE(sim.sign_vote_of(3, data, vote));
    const uint64_t old_committees = other.chain.fork_choice()->old_committees_made();
    ASSERT_EQ(other.chain.add_attestation(vote, other.vote_ms(slot), other.err), message_result::invalid);
    ASSERT_EQ(other.chain.fork_choice()->old_committees_made(), old_committees);
    // The vote of the new one counts if the state after the last block knows it. If not, no node
    // takes its votes for that block, and none blames anybody for them.
    ASSERT_TRUE(sim.sign_vote_of(16, data, vote));
    ASSERT_EQ(sim.committee(last, slot), std::vector<uint64_t>(1, 16));
    for (chain_sim *s: {&sim, &other})
    {
      ASSERT_EQ(s->chain.add_attestation(vote, s->vote_ms(slot), s->err), is_known ? message_result::accepted : message_result::refused) << s->err;
      ASSERT_EQ(s->pooled_votes(), is_known ? 1u : 0u);
    }

    // It makes the next block, and all blocks and votes that follow. Its votes get into the first
    // block of the next epoch, so that a checkpoint becomes final an epoch later than usual.
    for (++slot; slot < c.start_slot_at_epoch(first_epoch + 7); ++slot)
    {
      ASSERT_TRUE(step(slot, {})) << slot << ": " << sim.err << other.err;
      ASSERT_EQ(sim.chain.get_head(), made.back().second);
      ASSERT_EQ(other.chain.get_head(), made.back().second);
      ASSERT_EQ(made.back().first.pos_slot, slot);
      ASSERT_EQ(made.back().first.pos_proposer_index, 16u);
    }
    ASSERT_EQ(made[blocks_before].first.prev_id, last);
    ASSERT_EQ(made[blocks_before].first.pos_body.attestations.size(), is_known ? 1u : 0u);
    ASSERT_GT(fc->finalized_checkpoint().epoch, first_epoch + 1);
    ASSERT_TRUE(fc->is_ancestor(fc->finalized_checkpoint().root, made[blocks_before].second));
    ASSERT_EQ(fc->finalized_checkpoint(), other.chain.fork_choice()->finalized_checkpoint());
  }
}

TEST(pos_chain, a_block_carries_only_what_holds_on_its_own_chain)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  // Two chains that part at the start: one has its blocks in the odd slots, the other in the
  // even ones. From the fifth epoch on they draw their committees differently: the keys of the
  // validators come onto the chains in the first epoch, and the blocks of the third one are the
  // first that give the chains different random numbers.
  crypto::hash tip[2] = {sim.anchor, sim.anchor};
  const uint64_t first_slot = c.start_slot_at_epoch(4);
  uint64_t slot = 1;
  const auto extend = [&](uint64_t s, cryptonote::block &b, crypto::hash &id) -> bool {
    if (!sim.make_block(tip[s % 2], s, b, id))
      return false;
    if (sim.add_block(b, id, sim.ms(s, 100)) != block_result::ok)
      return false;
    tip[s % 2] = id;
    return true;
  };
  for (; slot < first_slot; ++slot)
  {
    cryptonote::block b;
    crypto::hash id;
    ASSERT_TRUE(extend(slot, b, id)) << "slot " << slot << ": " << sim.err;
    ASSERT_TRUE(b.pos_body.attestations.empty());
  }

  // An even slot of the fifth epoch in which the two chains have different validators in some
  // place of the committee.
  uint64_t vote_slot = 0;
  size_t position = 0;
  bool found = false;
  for (; slot < first_slot + c.slots_per_epoch - 2 && !found; ++slot)
  {
    cryptonote::block b;
    crypto::hash id;
    ASSERT_TRUE(extend(slot, b, id)) << "slot " << slot << ": " << sim.err;
    if (slot % 2)
      continue;
    const std::vector<uint64_t> even = sim.committee(tip[0], slot), odd = sim.committee(tip[1], slot);
    ASSERT_FALSE(even.empty());
    ASSERT_EQ(even.size(), odd.size());
    for (size_t i = 0; i < even.size() && !found; ++i)
    {
      if (even[i] != odd[i])
      {
        vote_slot = slot;
        position = i;
        found = true;
      }
    }
  }
  ASSERT_TRUE(found) << "the two chains draw the same committees";
  ASSERT_EQ(slot, vote_slot + 1);

  // a validator of the even chain votes for its newest block
  pos::attestation_data data;
  ASSERT_TRUE(sim.vote_data(tip[0], vote_slot, data)) << sim.err;
  pos::single_attestation vote;
  ASSERT_TRUE(sim.sign_vote(data, position, vote)) << sim.err;
  ASSERT_EQ(sim.chain.add_attestation(vote, sim.vote_ms(vote_slot), sim.err), message_result::accepted) << sim.err;
  ASSERT_EQ(sim.pooled_votes(), 1u);

  // The next block is one of the odd chain. As far as its state can tell without the signature,
  // the vote is one to put into the block: a vote of the committee member in that place.
  {
    const std::shared_ptr<const pos::state> s = sim.chain.get_state_at_slot(tip[1], vote_slot + 1, sim.err);
    ASSERT_TRUE((bool)s);
    pos::attestation a = sim.in_block_form(vote);
    ASSERT_TRUE(pos::trim_attestation(*s, a, c, false));
    ASSERT_EQ(a.signatures.size(), 1u);
    ASSERT_FALSE(pos::trim_attestation(*s, a, c, true));
  }
  // But that member did not sign it. A block with it would be refused by every node, so the
  // block is made without it.
  cryptonote::block b;
  crypto::hash id;
  ASSERT_TRUE(sim.make_block(tip[1], vote_slot + 1, b, id)) << sim.err;
  ASSERT_TRUE(b.pos_body.attestations.empty());
  ASSERT_EQ(sim.add_block(b, id, sim.ms(vote_slot + 1, 100)), block_result::ok) << sim.err;
  // The block with the vote in it, and with the state root that the vote gives when nobody
  // looks at its signature, is refused for that signature.
  {
    cryptonote::block bad = b;
    bad.nonce = 1;
    bad.pos_body.attestations.push_back(sim.in_block_form(vote));
    const std::shared_ptr<const pos::state> at = sim.chain.get_state_at_slot(tip[1], vote_slot + 1, sim.err);
    ASSERT_TRUE((bool)at);
    pos::state after = *at;
    pos::block_info info;
    info.slot = bad.pos_slot;
    info.proposer_index = bad.pos_proposer_index;
    info.parent_root = bad.prev_id;
    info.history = bad.pos_history;
    info.body = &bad.pos_body;
    ASSERT_TRUE(pos::process_block(after, info, c, false, NULL, sim.err)) << sim.err;
    bad.pos_state_root = pos::state_root_for_block(after);
    ASSERT_NE(bad.pos_state_root, b.pos_state_root);
    crypto::hash bad_id;
    ASSERT_TRUE(sim.sign_block(bad, bad.pos_proposer_index, bad_id));
    ASSERT_EQ(sim.chain.prepare_block(bad, bad_id, sim.ms(vote_slot + 1, 200), sim.err), block_result::invalid);
    ASSERT_NE(sim.err.find("signature"), std::string::npos) << sim.err;
  }

  // the vote stays in the pool, and the next block of its own chain carries it
  ASSERT_EQ(sim.pooled_votes(), 1u);
  ASSERT_TRUE(sim.make_block(tip[0], vote_slot + 2, b, id)) << sim.err;
  ASSERT_EQ(b.pos_body.attestations.size(), 1u);
  ASSERT_TRUE(b.pos_body.attestations[0].data == vote.data);
  ASSERT_EQ(sim.add_block(b, id, sim.ms(vote_slot + 2, 100)), block_result::ok) << sim.err;
}

TEST(pos_chain, a_restart_from_a_stored_state_ends_where_one_from_the_start_does)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  std::string err;
  const auto block_at = [&sim](const crypto::hash &id) -> const cryptonote::block*
  {
    for (const auto &b: sim.blocks)
      if (b.second == id)
        return &b.first;
    return nullptr;
  };

  // Blocks and votes in every slot, and after each block the fork choice lets go of what is
  // before its final checkpoint, as the node does. Once an epoch after the first is final, the
  // state after the block of the newest block's final checkpoint is known all the time: the
  // fork choice's own final checkpoint can be ahead of that one, and its block gone.
  std::set<crypto::hash> roots;
  bool known = false;
  uint64_t slot = 1;
  const uint64_t last = 9 * c.slots_per_epoch + 3;
  for (; slot <= last; ++slot)
  {
    ASSERT_TRUE(sim.step(slot)) << "slot " << slot << ": " << sim.err;
    sim.chain.prune();
    crypto::hash root;
    const std::shared_ptr<const pos::state> s = sim.chain.final_block_state(sim.blocks.back().second, root);
    if (!s)
    {
      ASSERT_FALSE(known) << "slot " << slot;
      continue;
    }
    known = true;
    roots.insert(root);
    // the state after that block: its state root is the one that the block names
    const cryptonote::block *b = block_at(root);
    ASSERT_NE(b, nullptr) << "slot " << slot;
    pos::state copy = *s;
    ASSERT_EQ(pos::state_root_for_block(copy), b->pos_state_root) << "slot " << slot;
    ASSERT_EQ(s->slot, b->pos_slot);
    ASSERT_EQ(root, sim.chain.fork_choice()->get_state(sim.blocks.back().second)->finalized_checkpoint.root);
  }
  ASSERT_TRUE(known);
  ASSERT_GE(roots.size(), 5u);
  // (the fork choice has let go of the first blocks)
  ASSERT_FALSE(sim.chain.has_block(sim.blocks.front().second));

  // the state of the newest final checkpoint, as a file holds it
  crypto::hash root;
  const std::shared_ptr<const pos::state> newest = sim.chain.final_block_state(sim.blocks.back().second, root);
  ASSERT_TRUE(newest);
  std::string blob;
  ASSERT_TRUE(newest->store(blob));
  std::shared_ptr<pos::state> stored = std::make_shared<pos::state>();
  ASSERT_TRUE(stored->load(blob, c));
  ASSERT_EQ(stored->root(), newest->root());
  size_t at = 0;
  while (sim.blocks[at].second != root)
    ++at;

  // a node that reads all blocks again, and one that begins with the stored state
  const uint64_t now = sim.ms(slot, 1500);
  chain_sim all(16), from_stored(16);
  for (const auto &r: sim.blocks)
    ASSERT_TRUE(all.chain.replay_block(r.first, r.second, err)) << err;
  ASSERT_TRUE(all.chain.replay_done(now, err)) << err;
  ASSERT_TRUE(from_stored.chain.seed_replay(root, stored, err)) << err;
  for (size_t i = at + 1; i < sim.blocks.size(); ++i)
    ASSERT_TRUE(from_stored.chain.replay_block(sim.blocks[i].first, sim.blocks[i].second, err)) << err;
  ASSERT_TRUE(from_stored.chain.replay_done(now, err)) << err;

  // end up at the same place
  for (const chain_sim *other: {&all, &from_stored})
  {
    const pos::fork_choice *fc = other->chain.fork_choice();
    ASSERT_EQ(other->chain.get_head(), sim.chain.get_head());
    ASSERT_TRUE(fc->justified_checkpoint() == all.chain.fork_choice()->justified_checkpoint());
    ASSERT_TRUE(fc->finalized_checkpoint() == all.chain.fork_choice()->finalized_checkpoint());
    ASSERT_EQ(fc->get_state(other->chain.get_head())->root(), sim.chain.fork_choice()->get_state(sim.chain.get_head())->root());
    crypto::hash again;
    const std::shared_ptr<const pos::state> s = other->chain.final_block_state(sim.blocks.back().second, again);
    ASSERT_TRUE(s);
    ASSERT_EQ(again, root);
    ASSERT_EQ(s->root(), newest->root());
  }
  // and take the next block alike, with the votes of the slot before it
  cryptonote::block next;
  crypto::hash next_id;
  ASSERT_TRUE(sim.make_block(sim.chain.get_head(), slot, next, next_id)) << sim.err;
  ASSERT_FALSE(next.pos_body.attestations.empty());
  ASSERT_EQ(all.add_block(next, next_id, sim.ms(slot, 1600)), block_result::ok) << all.err;
  ASSERT_EQ(from_stored.add_block(next, next_id, sim.ms(slot, 1600)), block_result::ok) << from_stored.err;
  ASSERT_EQ(all.chain.get_head(), next_id);
  ASSERT_EQ(from_stored.chain.get_head(), next_id);

  // A stored state goes only with its own block, as the state right after it, and only first.
  chain_sim other(16);
  ASSERT_FALSE(other.chain.seed_replay(sim.blocks[at - 1].second, stored, err));
  std::shared_ptr<pos::state> moved = std::make_shared<pos::state>(*stored);
  ASSERT_TRUE(pos::process_slots(*moved, stored->slot + 1, c, err)) << err;
  ASSERT_FALSE(other.chain.seed_replay(root, moved, err));
  ASSERT_TRUE(other.chain.replay_block(sim.blocks[0].first, sim.blocks[0].second, err)) << err;
  ASSERT_FALSE(other.chain.seed_replay(root, stored, err));
  // Blocks after it that do not make its block final: a restart has to read all blocks.
  chain_sim early(16);
  ASSERT_TRUE(early.chain.seed_replay(root, stored, err)) << err;
  ASSERT_TRUE(early.chain.replay_block(sim.blocks[at + 1].first, sim.blocks[at + 1].second, err)) << err;
  ASSERT_FALSE(early.chain.replay_done(now, err));
}

// A network of few validators, where the votes of one validator decide whether an epoch is
// justified. A block's pulled up state shows an epoch as justified, and a later block of the same
// epoch slashes one of the validators that voted for it: no chain justifies that epoch then,
// although the store has seen it justified.
TEST(pos_chain, a_slashing_that_takes_a_justification_back_does_not_stop_the_chain)
{
  chain_sim sim(5);
  const pos::config &c = sim.c;
  const pos::fork_choice *fc = sim.chain.fork_choice();
  // Validator 0 is offline. So all of the other four have to vote for an epoch to be justified:
  // three of five are fewer than two thirds. The votes of validator 1 reach the others an epoch
  // late, so that an epoch is justified only by a block of the next epoch. Validator 4 votes
  // twice in one slot. Validators 2 and 3 are away in the epoch in which that happens, and in
  // the next one they vote for a block beside the chain.
  const uint64_t offline = 0, late = 1, cheat = 4;
  const std::set<uint64_t> away = {2, 3};
  std::vector<pos::single_attestation> held;
  bool hold = true, are_away = false, with_beside = false;
  crypto::hash beside = crypto::null_hash;
  uint64_t slashing_epoch = 0;

  // One slot: what was held back, in the second slot of an epoch (so the first block of an epoch
  // never has it), the block of the validator drawn for the slot unless that one is offline or
  // slashed, and the votes of the slot's committee for the head. With `twice` the cheat votes for
  // the block before the head as well. With `with_beside` a block is made on the store's
  // justified block, beside the chain, and the validators that are away vote for it. (If it is of the
  // same validator as the chain's block of the slot, the chain has none: two blocks for one slot would
  // get that validator slashed.)
  const auto run_slot = [&](uint64_t slot, bool twice) -> bool {
    sim.chain.on_tick(sim.ms(slot));
    if (slot % c.slots_per_epoch == 1)
    {
      for (const pos::single_attestation &vote: held)
        if (sim.chain.add_attestation(vote, sim.ms(slot), sim.err) != message_result::accepted)
          return false;
      held.clear();
    }
    const crypto::hash head = sim.chain.get_head();
    const std::shared_ptr<const pos::state> s = sim.chain.get_state_at_slot(head, slot, sim.err);
    if (!s)
      return false;
    const uint64_t proposer = pos::get_beacon_proposer_index(*s, c);
    const bool make_beside = with_beside && beside == crypto::null_hash;
    const crypto::hash base = fc->justified_checkpoint().root;
    bool with_block = proposer != offline && !s->validators()[proposer].slashed;
    if (make_beside)
    {
      const std::shared_ptr<const pos::state> at = sim.chain.get_state_at_slot(base, slot, sim.err);
      if (!at)
        return false;
      if (pos::get_beacon_proposer_index(*at, c) == proposer)
        with_block = false;
    }
    if (with_block)
    {
      cryptonote::block b;
      crypto::hash id;
      if (!sim.make_block(head, slot, b, id))
        return false;
      if (sim.add_block(b, id, sim.ms(slot, 100)) != block_result::ok)
        return false;
      sim.blocks.push_back(std::make_pair(b, id));
    }
    if (make_beside)
    {
      cryptonote::block b;
      if (!sim.make_block(base, slot, b, beside))
        return false;
      if (sim.add_block(b, beside, sim.ms(slot, 200)) != block_result::ok)
        return false;
    }
    sim.chain.on_tick(sim.vote_ms(slot));
    if (with_beside && beside != crypto::null_hash)
    {
      for (uint64_t member: sim.committee(beside, slot))
      {
        if (!away.count(member) || !sim.can_vote(beside, member, c.epoch_at_slot(slot)))
          continue;
        pos::attestation_data other;
        pos::single_attestation vote;
        if (!sim.vote_data(beside, slot, other) || !sim.sign_vote_of(member, other, vote))
          return false;
        if (sim.chain.add_attestation(vote, sim.vote_ms(slot), sim.err) != message_result::accepted)
          return false;
      }
    }
    pos::attestation_data data;
    if (!sim.chain.make_attestation_data(slot, data, sim.err))
      return false;
    for (uint64_t member: sim.committee(data.beacon_block_root, slot))
    {
      if (member == offline || s->validators()[member].slashed || (are_away && away.count(member)) || !sim.can_vote(data.beacon_block_root, member, data.target.epoch))
        continue;
      pos::single_attestation vote;
      if (!sim.sign_vote_of(member, data, vote))
        return false;
      if (member == late && hold)
      {
        held.push_back(vote);
        continue;
      }
      if (sim.chain.add_attestation(vote, sim.vote_ms(slot), sim.err) != message_result::accepted)
        return false;
      if (member == cheat && twice)
      {
        pos::attestation_data other;
        pos::single_attestation second;
        if (!sim.vote_data(sim.blocks.back().first.prev_id, slot, other) || other == data || !sim.sign_vote_of(cheat, other, second))
          return false;
        if (sim.chain.add_attestation(second, sim.vote_ms(slot), sim.err) != message_result::accepted)
          return false;
      }
    }
    return true;
  };

  // The epoch in which the cheat is slashed is chosen when it starts: the chain's state has
  // justified the epoch before the last one, the cheat's slot comes after a block that has the
  // late votes for the last epoch (any block from the second slot on), and a validator that is
  // online makes a block after that slot, which carries the proof. And the two that are away then
  // vote beside the chain in the next epoch early enough to count before it ends.
  uint64_t slot = 1, twice_slot = 0;
  for (; slot < 24 * c.slots_per_epoch && !slashing_epoch; ++slot)
  {
    const uint64_t epoch = c.epoch_at_slot(slot);
    if (epoch >= 3 && slot == c.start_slot_at_epoch(epoch))
    {
      sim.chain.on_tick(sim.ms(slot));
      const crypto::hash head = sim.chain.get_head();
      uint64_t justified = 0, first_block = 0, vote = 0;
      bool block_after = false;
      for (uint64_t t = slot; t < slot + c.slots_per_epoch; ++t)
      {
        const std::shared_ptr<const pos::state> at = sim.chain.get_state_at_slot(head, t, sim.err);
        ASSERT_TRUE((bool)at) << sim.err;
        justified = at->current_justified_checkpoint.epoch;
        const bool block = pos::get_beacon_proposer_index(*at, c) != offline;
        const std::vector<uint64_t> members = sim.committee(head, t);
        if (block && vote)
          block_after = true;
        if (std::find(members.begin(), members.end(), cheat) != members.end())
          vote = t;
        if (block && t > slot && !first_block)
          first_block = t;
      }
      bool in_time = true;
      for (const uint64_t member: sim.committee(fc->get_checkpoint_block(head, epoch - 1), c.start_slot_at_epoch(epoch + 2) - 1))
        in_time = in_time && !away.count(member);
      if (justified + 2 == epoch && first_block && vote > first_block && block_after && in_time)
      {
        twice_slot = vote;
        are_away = true;
      }
    }
    const bool twice = slot == twice_slot;
    if (twice)
    {
      // the head's state has not justified the last epoch, its pulled up state has
      const crypto::hash head = sim.chain.get_head();
      const pos::fork_choice::node *n = fc->get_node(head);
      ASSERT_TRUE(n != NULL);
      ASSERT_EQ(c.epoch_at_slot(n->slot), epoch);
      ASSERT_EQ(n->post_state->current_justified_checkpoint.epoch + 2, epoch);
      ASSERT_EQ(n->unrealized_justification.epoch + 1, epoch);
    }
    ASSERT_TRUE(run_slot(slot, twice)) << "slot " << slot << ": " << sim.err;
    if (twice)
    {
      ASSERT_EQ(sim.pooled_proofs(), 1u);
      slashing_epoch = epoch;
    }
  }
  ASSERT_NE(slashing_epoch, 0u) << "no epoch in which the slashing takes a justification back";
  for (; slot < c.start_slot_at_epoch(slashing_epoch + 1); ++slot)
    ASSERT_TRUE(run_slot(slot, false)) << "slot " << slot << ": " << sim.err;

  // The cheat is slashed in the chain. The newest block's state, pulled up, no longer has the
  // epoch before this one justified ...
  const crypto::hash leaf = sim.blocks.back().second;
  ASSERT_EQ(sim.chain.get_head(), leaf) << "before the next epoch starts";
  ASSERT_FALSE(fc->is_head_without_justified(leaf));
  {
    const std::shared_ptr<const pos::state> s = sim.chain.get_state_at_slot(leaf, slot - 1, sim.err);
    ASSERT_TRUE((bool)s) << sim.err;
    ASSERT_TRUE(s->validators()[cheat].slashed);
    ASSERT_EQ(fc->get_node(leaf)->unrealized_justification.epoch + 2, slashing_epoch);
  }
  // ... but the store has it justified when the next epoch starts, from the blocks before the
  // slashing. The voting source of the chain is more than two epochs old then, and it is not
  // the store's: by Ethereum's rule no block on top of the justified one could be the head.
  sim.chain.on_tick(sim.ms(slot));
  ASSERT_EQ(fc->justified_checkpoint().epoch + 1, slashing_epoch);
  ASSERT_NE(fc->justified_checkpoint().root, leaf);
  ASSERT_TRUE(fc->is_ancestor(leaf, fc->justified_checkpoint().root));
  // The chain is the head all the same,
  ASSERT_EQ(sim.chain.get_head(), leaf) << "the head is " << (sim.chain.get_head() == fc->justified_checkpoint().root ? "the justified block" : "another block");
  // by Rapd's rule, which a node's log tells by this (the justified block itself would be the
  // head by Ethereum's rule)
  {
    uint64_t source = 0;
    ASSERT_TRUE(fc->is_head_without_justified(leaf, &source));
    ASSERT_EQ(source + 2, slashing_epoch);
    ASSERT_FALSE(fc->is_head_without_justified(fc->justified_checkpoint().root));
    ASSERT_FALSE(fc->is_head_without_justified(crypto::null_hash));
  }

  // and it goes on, block on block.
  hold = false;
  const uint64_t final_before = fc->finalized_checkpoint().epoch;
  ASSERT_LT(final_before, slashing_epoch);
  const auto go_on = [&](uint64_t until_epoch) {
    for (; slot < c.start_slot_at_epoch(until_epoch); ++slot)
    {
      const size_t blocks = sim.blocks.size();
      ASSERT_TRUE(run_slot(slot, false)) << "slot " << slot << ": " << sim.err;
      ASSERT_EQ(sim.chain.get_head(), sim.blocks.back().second) << "slot " << slot;
      if (sim.blocks.size() > blocks)
      {
        ASSERT_EQ(sim.blocks.back().first.prev_id, sim.blocks[blocks - 1].second) << "slot " << slot;
      }
    }
  };

  // In this epoch a block is made on the justified block, beside the chain: what a node makes
  // that takes the justified block for the head. The two validators that were away vote for it
  // (they can: who voted on the chain in the last epoch would be slashed for a vote from the
  // older justified checkpoint that this block's state has). So it has more weight than the
  // chain. The chain stays the head: its state has the newer justified checkpoint, and every
  // validator can vote for it without an offence.
  with_beside = true;
  go_on(slashing_epoch + 2);
  ASSERT_FALSE(HasFatalFailure());
  with_beside = false;
  are_away = false;
  {
    const pos::fork_choice::node *side = fc->get_node(beside);
    ASSERT_TRUE(side != NULL) << "no block beside the chain was made";
    ASSERT_EQ(side->parent_root, fc->justified_checkpoint().root);
    ASSERT_FALSE(fc->has_children(beside));
    const pos::fork_choice::node *top = fc->get_node(sim.chain.get_head());
    ASSERT_TRUE(top != NULL);
    ASSERT_EQ(c.epoch_at_slot(side->slot), fc->current_epoch());
    ASSERT_EQ(c.epoch_at_slot(top->slot), fc->current_epoch());
    ASSERT_LT(side->post_state->current_justified_checkpoint.epoch, top->post_state->current_justified_checkpoint.epoch);
    crypto::hash first = crypto::null_hash;
    for (const auto &b: sim.blocks)
      if (b.first.prev_id == fc->justified_checkpoint().root)
        first = b.second;
    ASSERT_NE(first, crypto::null_hash);
    ASSERT_TRUE(fc->is_ancestor(sim.chain.get_head(), first));
    ASSERT_GT(fc->get_weight(beside), fc->get_weight(first));
    ASSERT_EQ(sim.pooled_proofs(), 0u);
    ASSERT_TRUE(fc->is_head_without_justified(sim.chain.get_head()));
  }

  // Three of five validators vote, which justifies nothing, until the slashed validator has
  // left: then they are three of four, and epochs become final again.
  go_on(slashing_epoch + 14);
  ASSERT_FALSE(HasFatalFailure());
  ASSERT_GT(fc->justified_checkpoint().epoch, slashing_epoch);
  ASSERT_GT(fc->finalized_checkpoint().epoch, slashing_epoch);
  ASSERT_TRUE(fc->is_ancestor(sim.chain.get_head(), fc->finalized_checkpoint().root));
  ASSERT_TRUE(fc->is_ancestor(sim.chain.get_head(), leaf));
  // (the head is one by Ethereum's rule again)
  ASSERT_FALSE(fc->is_head_without_justified(sim.chain.get_head()));
  {
    const std::shared_ptr<const pos::state> s = sim.chain.get_state_at_slot(sim.chain.get_head(), slot - 1, sim.err);
    ASSERT_TRUE((bool)s) << sim.err;
    for (uint64_t v = 0; v < 5; ++v)
      ASSERT_EQ(s->validators()[v].slashed, v == cheat) << "validator " << v;
  }
}

TEST(pos_chain, what_a_block_carried_is_kept_until_it_is_final)
{
  chain_sim sim(16);
  const pos::config &c = sim.c;
  const pos::fork_choice *fc = sim.chain.fork_choice();
  std::string err;
  const auto kept = [&sim]() {
    size_t exits = 0, proofs = 0;
    sim.chain.get_kept_sizes(exits, proofs);
    return std::make_pair(exits, proofs);
  };
  const auto none = std::make_pair(size_t(0), size_t(0));
  const auto all = std::make_pair(size_t(1), size_t(2));
  for (uint64_t slot = 1; slot <= 3; ++slot)
    ASSERT_TRUE(sim.step(slot)) << sim.err;
  // (validators may leave after shard_committee_period epochs)
  const uint64_t slot = c.start_slot_at_epoch(c.shard_committee_period) + 2;
  const uint64_t epoch = c.epoch_at_slot(slot);
  ASSERT_TRUE(sim.step(slot - 1)) << sim.err;
  ASSERT_TRUE(sim.step(slot, true, false)) << sim.err;
  const crypto::hash parent = sim.chain.get_head();

  // Two chains part here. The first block of one of them is made now, while nothing waits in the
  // pools: it carries no exit and no proof.
  cryptonote::block other;
  crypto::hash other_id;
  ASSERT_TRUE(sim.make_block(parent, slot + 1, other, other_id)) << sim.err;
  ASSERT_EQ(sim.add_block(other, other_id, sim.ms(slot + 1, 100)), block_result::ok) << sim.err;
  ASSERT_EQ(sim.chain.get_head(), other_id);

  // Three validators: one that leaves, one that signed two blocks for a slot and one that voted
  // twice. None of them is drawn for the next slots of the epoch (the draw of this epoch and of
  // the next is the same on both chains).
  std::vector<uint64_t> chosen;
  {
    std::vector<uint64_t> busy;
    for (uint64_t s = slot + 2; s <= slot + 3; ++s)
    {
      const std::shared_ptr<const pos::state> at = sim.chain.get_state_at_slot(parent, s, sim.err);
      ASSERT_TRUE((bool)at) << sim.err;
      busy.push_back(pos::get_beacon_proposer_index(*at, c));
    }
    for (uint64_t i = 0; i < 16 && chosen.size() < 3; ++i)
      if (std::find(busy.begin(), busy.end(), i) == busy.end())
        chosen.push_back(i);
    ASSERT_EQ(chosen.size(), 3u);
  }
  const uint64_t leaver = chosen[0], two_blocks = chosen[1], two_votes = chosen[2];
  uint64_t now = sim.vote_ms(slot + 1);
  sim.chain.on_tick(now);
  {
    ASSERT_EQ(sim.chain.add_voluntary_exit(sim.signed_exit(leaver, epoch, leaver), now, err), message_result::accepted) << err;
    pos::proposer_slashing ps;
    ps.signed_header_1 = sim.proposal_for_proof(two_blocks, 7, tag_hash("proposal", 0), two_blocks);
    ps.signed_header_2 = sim.proposal_for_proof(two_blocks, 7, tag_hash("proposal", 1), two_blocks);
    ASSERT_EQ(sim.chain.add_proposer_slashing(ps, now, err), message_result::accepted) << err;
    pos::attester_slashing as;
    as.validator_index = two_votes;
    for (int n = 0; n < 2; ++n)
    {
      pos::attestation_data d;
      d.slot = 9;
      d.beacon_block_root = tag_hash("voted block", n);
      d.source = pos::checkpoint(0, sim.anchor);
      d.target = pos::checkpoint(1, tag_hash("target"));
      (n ? as.vote_2 : as.vote_1) = sim.vote_for_proof(two_votes, d, two_votes);
    }
    ASSERT_EQ(sim.chain.add_attester_slashing(as, now, err), message_result::accepted) << err;
  }
  ASSERT_EQ(sim.pooled_exits(), 1u);
  ASSERT_EQ(sim.pooled_proofs(), 2u);
  ASSERT_EQ(kept(), none);

  // The block of the next slot is made on the other chain, beside the block from before. It
  // carries all three, and from then on they are kept. The slot's committee votes for it, so it
  // is the head, and its validators are slashed and on their way out.
  const auto carried = [](const cryptonote::block &b) {
    return std::make_pair(b.pos_body.voluntary_exits.size(), b.pos_body.proposer_slashings.size() + b.pos_body.attester_slashings.size());
  };
  const auto votes_for = [&](const crypto::hash &block, uint64_t s) -> bool {
    sim.chain.on_tick(sim.vote_ms(s));
    pos::attestation_data data;
    if (!sim.vote_data(block, s, data))
      return false;
    const size_t members = sim.committee(block, s).size();
    for (size_t position = 0; position < members; ++position)
    {
      pos::single_attestation vote;
      if (!sim.sign_vote(data, position, vote))
        return false;
      if (sim.chain.add_attestation(vote, sim.vote_ms(s), sim.err) != message_result::accepted)
        return false;
    }
    return members > 0;
  };
  cryptonote::block with;
  crypto::hash with_id;
  ASSERT_TRUE(sim.make_block(parent, slot + 2, with, with_id)) << sim.err;
  ASSERT_EQ(carried(with), all);
  ASSERT_EQ(sim.add_block(with, with_id, sim.ms(slot + 2, 100)), block_result::ok) << sim.err;
  ASSERT_EQ(kept(), all);
  ASSERT_TRUE(votes_for(with_id, slot + 2)) << sim.err;
  sim.chain.on_tick(sim.ms(slot + 3, 10));
  ASSERT_EQ(sim.chain.get_head(), with_id);
  {
    const std::shared_ptr<const pos::state> s = sim.chain.get_state_at_slot(with_id, slot + 3, sim.err);
    ASSERT_TRUE((bool)s) << sim.err;
    ASSERT_TRUE(s->validators()[two_blocks].slashed);
    ASSERT_TRUE(s->validators()[two_votes].slashed);
    ASSERT_NE(s->validators()[leaver].exit_epoch, pos::FAR_FUTURE_EPOCH);
  }
  // a block on top of it does not carry them again, although they are still offered to it
  ASSERT_TRUE(sim.step(slot + 3, true, false)) << sim.err;
  ASSERT_EQ(sim.blocks.back().first.prev_id, with_id);
  ASSERT_EQ(carried(sim.blocks.back().first), none);
  // At the next epoch they leave the pools, as the head of the chain has them. They stay kept:
  // nothing of this chain is final.
  const uint64_t next_epoch = c.start_slot_at_epoch(epoch + 1);
  sim.chain.on_tick(sim.ms(next_epoch, 10));
  ASSERT_EQ(sim.pooled_exits(), 0u);
  ASSERT_EQ(sim.pooled_proofs(), 0u);
  ASSERT_EQ(kept(), all);
  ASSERT_EQ(fc->finalized_checkpoint().epoch, pos::GENESIS_EPOCH);

  // A node that starts again now reads the blocks of its chain. It has nothing in its pools, but
  // it keeps what the blocks carry that are not final: when it gets to know the other chain, a
  // block that it makes there carries all of it.
  {
    std::vector<std::pair<cryptonote::block, crypto::hash>> on_chain(sim.blocks.begin(), sim.blocks.end() - 1);
    on_chain.push_back(std::make_pair(with, with_id));
    on_chain.push_back(sim.blocks.back());
    chain_sim again(16);
    for (const auto &r: on_chain)
      ASSERT_TRUE(again.chain.replay_block(r.first, r.second, err)) << err;
    ASSERT_TRUE(again.chain.replay_done(sim.ms(next_epoch, 10), err)) << err;
    ASSERT_EQ(again.chain.get_head(), sim.blocks.back().second);
    ASSERT_EQ(again.pooled_exits(), 0u);
    ASSERT_EQ(again.pooled_proofs(), 0u);
    size_t exits = 0, proofs = 0;
    again.chain.get_kept_sizes(exits, proofs);
    ASSERT_EQ(std::make_pair(exits, proofs), all);
    ASSERT_EQ(again.add_block(other, other_id, again.ms(next_epoch, 20)), block_result::ok) << again.err;
    cryptonote::block b;
    crypto::hash id;
    ASSERT_TRUE(again.make_block(other_id, next_epoch + 3, b, id)) << again.err;
    ASSERT_EQ(carried(b), all);
  }

  // Now the committees of three slots vote for the block that carries nothing: its chain is the
  // head, and the block with the exit and the proofs is no longer on the chain. On this chain
  // nobody is slashed and nobody leaves.
  for (uint64_t s = next_epoch; s < next_epoch + 3; ++s)
    ASSERT_TRUE(votes_for(other_id, s)) << "slot " << s << ": " << sim.err;
  sim.chain.on_tick(sim.ms(next_epoch + 3, 10));
  ASSERT_EQ(sim.chain.get_head(), other_id);
  {
    const std::shared_ptr<const pos::state> s = sim.chain.get_state_at_slot(other_id, next_epoch + 3, sim.err);
    ASSERT_TRUE((bool)s) << sim.err;
    ASSERT_FALSE(s->validators()[two_blocks].slashed);
    ASSERT_FALSE(s->validators()[two_votes].slashed);
    ASSERT_EQ(s->validators()[leaver].exit_epoch, pos::FAR_FUTURE_EPOCH);
  }
  // A block that is made on it is offered what is kept, and takes all of it. (Without what is
  // kept it would carry nothing: the pools are empty.)
  ASSERT_EQ(sim.pooled_exits(), 0u);
  ASSERT_EQ(sim.pooled_proofs(), 0u);
  {
    cryptonote::block b;
    crypto::hash id;
    ASSERT_TRUE(sim.make_block(other_id, next_epoch + 3, b, id)) << sim.err;
    ASSERT_EQ(carried(b), all);
  }
  // No such block comes in this epoch. At the next one the head takes them again, so they wait
  // in the pools again, from where they are also passed on to other nodes.
  const uint64_t third_epoch = c.start_slot_at_epoch(epoch + 2);
  sim.chain.on_tick(sim.ms(third_epoch, 10));
  ASSERT_EQ(sim.pooled_exits(), 1u);
  ASSERT_EQ(sim.pooled_proofs(), 2u);
  ASSERT_EQ(kept(), none);
  // the next block carries them, and they are kept again
  ASSERT_TRUE(sim.step(third_epoch)) << sim.err;
  ASSERT_EQ(sim.blocks.back().first.prev_id, other_id);
  ASSERT_EQ(carried(sim.blocks.back().first), all);
  ASSERT_EQ(kept(), all);
  const crypto::hash again_id = sim.blocks.back().second;
  {
    const std::shared_ptr<const pos::state> s = sim.chain.get_state_at_slot(again_id, third_epoch + 1, sim.err);
    ASSERT_TRUE((bool)s) << sim.err;
    ASSERT_TRUE(s->validators()[two_blocks].slashed);
    ASSERT_TRUE(s->validators()[two_votes].slashed);
    ASSERT_NE(s->validators()[leaver].exit_epoch, pos::FAR_FUTURE_EPOCH);
  }

  // The chain goes on with all its validators (a slashed validator makes no block: its slots
  // stay empty) until the block with the exit and the proofs is behind the final checkpoint.
  // Then nothing can take them back, and they are kept no longer.
  uint64_t s = third_epoch + 1;
  bool was_kept_while_not_final = false;
  for (; s < third_epoch + 6 * c.slots_per_epoch && kept() != none; ++s)
  {
    const std::shared_ptr<const pos::state> at = sim.chain.get_state_at_slot(sim.chain.get_head(), s, sim.err);
    ASSERT_TRUE((bool)at) << sim.err;
    const bool with_block = !at->validators()[pos::get_beacon_proposer_index(*at, c)].slashed;
    ASSERT_TRUE(sim.step(s, with_block)) << "slot " << s << ": " << sim.err;
    if (with_block)
    {
      ASSERT_EQ(carried(sim.blocks.back().first), none) << "slot " << s;
    }
    // (the block is the first of its epoch, so it is that epoch's checkpoint)
    if (fc->finalized_checkpoint().epoch < epoch + 2)
    {
      ASSERT_EQ(kept(), all) << "slot " << s;
      was_kept_while_not_final = true;
    }
  }
  ASSERT_TRUE(was_kept_while_not_final);
  ASSERT_EQ(kept(), none) << "final epoch " << fc->finalized_checkpoint().epoch << " at slot " << s;
  ASSERT_GE(fc->finalized_checkpoint().epoch, epoch + 2);
  ASSERT_TRUE(fc->is_ancestor(sim.chain.get_head(), again_id));
  ASSERT_EQ(sim.pooled_exits(), 0u);
  ASSERT_EQ(sim.pooled_proofs(), 0u);
}

// A public network names its start: the last block of the old kind and the first validators. Nothing else starts
// proof of stake there, and nothing that an old block holds has a say in it.
TEST(pos_chain, a_named_start_is_the_named_block_and_the_named_validators)
{
  // (the keys and signed deposits of six validators; the network id is the same in all the rules here)
  const chain_sim keys(6, pos::test_config(), start_kind::named);
  const std::vector<pos::deposit> &validators = keys.deposits;
  pos::config c = pos::test_config();
  c.start_height = 50;
  c.genesis_time = START_TIME;
  ASSERT_EQ(c.min_genesis_active_validator_count, 4u);
  const uint64_t stake = c.min_activation_balance;
  const crypto::hash parent = tag_hash("the named block");
  const uint64_t now = START_TIME * 1000;
  const std::vector<pos::deposit> none;
  std::string err;

  // what cannot be named as a start
  {
    cryptonote::pos_chain chain;
    pos::config from_deposits = pos::test_config();
    from_deposits.deposit_start_height = 1;
    ASSERT_TRUE(chain.set_config(from_deposits, err)) << err;
    ASSERT_FALSE(chain.set_start(parent, validators, err));           // rules without a start height
    ASSERT_TRUE(chain.set_config(pos::test_config(), err)) << err;
    ASSERT_FALSE(chain.enabled());
    ASSERT_FALSE(chain.set_start(parent, validators, err));           // rules without proof of stake
    ASSERT_TRUE(chain.set_config(c, err)) << err;
    ASSERT_TRUE(chain.enabled());
    ASSERT_FALSE(chain.set_start(parent, none, err));
    ASSERT_FALSE(chain.set_start(parent, std::vector<pos::deposit>(validators.begin(), validators.begin() + 3), err));   // fewer than a start needs
    std::vector<pos::deposit> bad = validators;
    bad[5] = bad[0];                                                  // a key twice
    ASSERT_FALSE(chain.set_start(parent, bad, err));
    for (uint64_t amount: {(uint64_t)0, stake - 1, stake + 1, 2 * stake})   // not one stake
    {
      bad = validators;
      bad[2].amount = amount;
      ASSERT_FALSE(chain.set_start(parent, bad, err)) << amount;
    }
    bad = validators;
    bad[1].withdrawal = bad[0].withdrawal;                            // an address that the key did not sign
    ASSERT_FALSE(chain.set_start(parent, bad, err));
    bad = validators;
    bad[1].signature = bad[0].signature;
    ASSERT_FALSE(chain.set_start(parent, bad, err));
    bad = validators;
    bad[4].pubkey = keys.pks[3];
    ASSERT_FALSE(chain.set_start(parent, bad, err));
    // a signature for another network
    {
      pos::config other = c;
      other.network_id[3] ^= 1;
      cryptonote::pos_chain elsewhere;
      ASSERT_TRUE(elsewhere.set_config(other, err)) << err;
      ASSERT_FALSE(elsewhere.set_start(parent, validators, err));
    }
    // an address whose keys are no points of the curve, signed
    {
      crypto::public_key no_point;
      uint64_t n = 0;
      do
        memcpy(&no_point, tag_hash("no point", n++).data, sizeof(no_point));
      while (crypto::check_key(no_point));
      for (int which = 0; which < 2; ++which)
      {
        bad = validators;
        (which ? bad[3].withdrawal.view : bad[3].withdrawal.spend) = no_point;
        ASSERT_TRUE(keys.sks[3]->sign_deposit(pos::deposit_signing_root(bad[3].pubkey, bad[3].withdrawal, c), bad[3].signature));
        ASSERT_TRUE(pos::is_valid_deposit_signature(bad[3], c));
        ASSERT_FALSE(chain.set_start(parent, bad, err)) << which;
      }
    }
    // none of that has set anything: the block before the start height comes, and proof of stake does not start
    ASSERT_TRUE(chain.start_validators().empty());
    ASSERT_EQ(chain.start_parent_id(), crypto::null_hash);
    ASSERT_FALSE(chain.on_old_block_added(49, parent, START_TIME - 1, START_SUPPLY, validators, now));
    ASSERT_FALSE(chain.started());
    ASSERT_FALSE(chain.start_failure().empty());
    ASSERT_EQ(chain.old_deposit_count(), 0u);
  }

  cryptonote::pos_chain chain;
  ASSERT_TRUE(chain.set_config(c, err)) << err;
  // (rules with a named start are not complete before the start is set)
  const crypto::hash rules_alone = chain.rules_hash();
  ASSERT_NE(rules_alone, crypto::null_hash);
  ASSERT_TRUE(chain.set_start(parent, validators, err)) << err;
  const crypto::hash rules = chain.rules_hash();
  ASSERT_NE(rules, rules_alone);
  ASSERT_EQ(chain.start_parent_id(), parent);
  ASSERT_EQ(chain.start_validators().size(), 6u);
  ASSERT_FALSE(chain.started());

  // Blocks before the last one of the old kind say nothing, whatever deposits they hold.
  for (uint64_t height: {(uint64_t)0, (uint64_t)1, (uint64_t)47, (uint64_t)48})
    ASSERT_FALSE(chain.on_old_block_added(height, parent, START_TIME - 100, START_SUPPLY, validators, now)) << height;
  ASSERT_FALSE(chain.started());
  ASSERT_TRUE(chain.start_failure().empty());
  ASSERT_EQ(chain.old_deposit_count(), 0u);
  ASSERT_EQ(chain.old_validator_count(), 0u);

  // The block before the start height has to be the named one, older than slot 0, and the coins issued up to it
  // have to leave room for the first validators' stakes. A block that is not leaves the chain again.
  const auto refused = [&](const crypto::hash &id, uint64_t timestamp, uint64_t supply) {
    if (chain.on_old_block_added(49, id, timestamp, supply, validators, now) || chain.started() || chain.start_failure().empty())
      return false;
    // (no block after it starts anything)
    if (chain.on_old_block_added(50, parent, START_TIME - 1, START_SUPPLY, validators, now) || chain.started())
      return false;
    if (chain.on_block_removed(50) || chain.start_failure().empty())
      return false;
    return !chain.on_block_removed(49) && chain.start_failure().empty();
  };
  ASSERT_TRUE(refused(tag_hash("another block"), START_TIME - 1, START_SUPPLY));
  ASSERT_TRUE(refused(crypto::null_hash, START_TIME - 1, START_SUPPLY));
  ASSERT_TRUE(refused(parent, START_TIME, START_SUPPLY));
  ASSERT_TRUE(refused(parent, START_TIME + 1000, START_SUPPLY));
  ASSERT_TRUE(refused(parent, START_TIME - 1, c.max_supply - 6 * stake + 1));
  ASSERT_TRUE(refused(parent, START_TIME - 1, c.max_supply + 1));
  ASSERT_TRUE(refused(parent, START_TIME - 1, std::numeric_limits<uint64_t>::max()));

  // The named block: proof of stake starts, with the named validators and no others.
  ASSERT_TRUE(chain.on_old_block_added(49, parent, START_TIME - 1, START_SUPPLY, validators, now));
  ASSERT_TRUE(chain.started());
  ASSERT_TRUE(chain.start_failure().empty());
  ASSERT_EQ(chain.old_deposit_count(), 0u);
  ASSERT_EQ(chain.anchor().height, 49u);
  ASSERT_EQ(chain.anchor().id, parent);
  ASSERT_EQ(chain.anchor().genesis_time, START_TIME);
  ASSERT_EQ(chain.anchor().supply, START_SUPPLY + 6 * stake);
  ASSERT_EQ(chain.get_head(), parent);
  {
    const std::shared_ptr<const pos::state> s = chain.get_state_at_slot(parent, 0, err);
    ASSERT_TRUE((bool)s) << err;
    ASSERT_EQ(s->genesis_time, START_TIME);
    ASSERT_EQ(s->genesis_supply, START_SUPPLY + 6 * stake);
    ASSERT_EQ(s->rewards_paid, 0u);
    ASSERT_EQ(s->validators().size(), 6u);
    ASSERT_TRUE(s->pending_deposits.empty());
    for (size_t i = 0; i < 6; ++i)
    {
      const pos::validator &v = s->validators()[i];
      ASSERT_EQ(v.pubkey, validators[i].pubkey) << i;
      ASSERT_TRUE(v.withdrawal == validators[i].withdrawal) << i;
      ASSERT_EQ(s->balances[i], stake) << i;
      ASSERT_EQ(v.effective_balance, stake) << i;
      ASSERT_EQ(v.staked, stake) << i;
      ASSERT_FALSE(v.slashed) << i;
      ASSERT_EQ(v.activation_epoch, 0u) << i;
      ASSERT_EQ(v.exit_epoch, pos::FAR_FUTURE_EPOCH) << i;
    }
    ASSERT_EQ(pos::get_total_active_balance(*s, c), 6 * stake);
  }
  // a block of the old kind after it says nothing
  ASSERT_FALSE(chain.on_old_block_added(50, tag_hash("old"), START_TIME + 1, START_SUPPLY, validators, now));
  ASSERT_FALSE(chain.on_block_removed(50));
  ASSERT_TRUE(chain.started());

  // The block leaves the chain: proof of stake has not started. It comes again, or the node forgets what it
  // worked out: the named start is kept.
  ASSERT_TRUE(chain.on_block_removed(49));
  ASSERT_FALSE(chain.started());
  ASSERT_EQ(chain.rules_hash(), rules);
  ASSERT_TRUE(chain.on_old_block_added(49, parent, START_TIME - 1, START_SUPPLY, none, now));
  chain.reset();
  ASSERT_FALSE(chain.started());
  ASSERT_EQ(chain.start_validators().size(), 6u);
  ASSERT_EQ(chain.rules_hash(), rules);
  ASSERT_TRUE(chain.on_old_block_added(49, parent, 1, 0, none, now + 5000));
  ASSERT_EQ(chain.anchor().supply, 6 * stake);

  // What a node has worked out is stored with a hash of the rules and of the named start: it differs with the
  // block, with the validators and their order, and with the height and the time.
  {
    std::set<crypto::hash> seen;
    seen.insert(rules);
    cryptonote::pos_chain other;
    ASSERT_TRUE(other.set_config(c, err)) << err;
    ASSERT_TRUE(other.set_start(tag_hash("another block"), validators, err)) << err;
    ASSERT_TRUE(seen.insert(other.rules_hash()).second);
    ASSERT_TRUE(other.set_start(crypto::null_hash, validators, err)) << err;
    ASSERT_TRUE(seen.insert(other.rules_hash()).second);
    ASSERT_TRUE(other.set_start(parent, std::vector<pos::deposit>(validators.begin(), validators.begin() + 5), err)) << err;
    ASSERT_TRUE(seen.insert(other.rules_hash()).second);
    std::vector<pos::deposit> swapped = validators;
    std::swap(swapped[0], swapped[1]);
    ASSERT_TRUE(other.set_start(parent, swapped, err)) << err;
    ASSERT_TRUE(seen.insert(other.rules_hash()).second);
    // (the same validator with another payout address)
    std::vector<pos::deposit> moved = validators;
    moved[2].withdrawal = validators[3].withdrawal;
    ASSERT_TRUE(keys.sks[2]->sign_deposit(pos::deposit_signing_root(moved[2].pubkey, moved[2].withdrawal, c), moved[2].signature));
    ASSERT_TRUE(other.set_start(parent, moved, err)) << err;
    ASSERT_TRUE(seen.insert(other.rules_hash()).second);
    ASSERT_TRUE(other.set_start(parent, validators, err)) << err;
    ASSERT_EQ(other.rules_hash(), rules);
    for (int which = 0; which < 2; ++which)
    {
      pos::config changed = c;
      (which ? changed.genesis_time : changed.start_height) += 1;
      ASSERT_TRUE(other.set_config(changed, err)) << err;
      // (new rules: the named start is to be given again)
      ASSERT_TRUE(other.start_validators().empty());
      ASSERT_TRUE(other.set_start(parent, validators, err)) << err;
      ASSERT_TRUE(seen.insert(other.rules_hash()).second) << which;
    }
  }

  // A test chain may leave the block open: any block before the start height is then the last one of the old kind.
  {
    cryptonote::pos_chain open;
    ASSERT_TRUE(open.set_config(c, err)) << err;
    ASSERT_TRUE(open.set_start(crypto::null_hash, validators, err)) << err;
    ASSERT_FALSE(open.on_old_block_added(48, tag_hash("any block"), START_TIME - 1, START_SUPPLY, none, now));
    ASSERT_FALSE(open.on_old_block_added(49, tag_hash("any block"), START_TIME, START_SUPPLY, none, now));
    ASSERT_FALSE(open.on_block_removed(49));
    ASSERT_TRUE(open.on_old_block_added(49, tag_hash("any block"), START_TIME - 1, START_SUPPLY, none, now));
    ASSERT_EQ(open.anchor().id, tag_hash("any block"));
  }
}

// The two kinds of start give the same validators at the same times. What differs is the count of the coins: the
// stakes of a named start are new coins, those of a start from deposits were paid by their owners.
TEST(pos_chain, the_two_kinds_of_start_differ_in_the_count_of_coins_only)
{
  chain_sim named(16, pos::test_config(), start_kind::named), from_deposits(16, pos::test_config(), start_kind::deposits);
  ASSERT_TRUE(named.chain.config().named_start());
  ASSERT_FALSE(from_deposits.chain.config().named_start());
  ASSERT_EQ(named.chain.old_deposit_count(), 0u);
  ASSERT_EQ(from_deposits.chain.old_deposit_count(), 16u);
  ASSERT_EQ(named.chain.anchor().supply, START_SUPPLY + 16 * named.c.min_activation_balance);
  ASSERT_EQ(from_deposits.chain.anchor().supply, START_SUPPLY);
  for (chain_sim *sim: {&named, &from_deposits})
  {
    for (uint64_t slot = 1; slot <= 4 * sim->c.slots_per_epoch; ++slot)
      ASSERT_TRUE(sim->step(slot)) << "slot " << slot << ": " << sim->err;
    ASSERT_GE(sim->chain.fork_choice()->finalized_checkpoint().epoch, 2u);
  }
  ASSERT_EQ(named.blocks.size(), from_deposits.blocks.size());
  for (size_t i = 0; i < named.blocks.size(); ++i)
  {
    const cryptonote::block &a = named.blocks[i].first, &b = from_deposits.blocks[i].first;
    ASSERT_EQ(a.timestamp, b.timestamp) << i;
    ASSERT_EQ(a.pos_slot, b.pos_slot) << i;
    ASSERT_EQ(a.pos_proposer_index, b.pos_proposer_index) << i;
    // (the count of coins is a part of the validators' state)
    ASSERT_NE(a.pos_state_root, b.pos_state_root) << i;
  }
  const std::shared_ptr<const pos::state> a = named.chain.fork_choice()->get_state(named.chain.get_head());
  const std::shared_ptr<const pos::state> b = from_deposits.chain.fork_choice()->get_state(from_deposits.chain.get_head());
  ASSERT_TRUE(a && b);
  ASSERT_EQ(a->genesis_supply, b->genesis_supply + 16 * named.c.min_activation_balance);
  ASSERT_EQ(a->rewards_paid, b->rewards_paid);
  ASSERT_TRUE(a->balances == b->balances);
  ASSERT_GT(a->rewards_paid, 0u);
}
