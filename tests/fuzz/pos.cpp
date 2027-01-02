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

// What a node's proof of stake part (cryptonote::pos_chain) is handed by its peers, as bytes.
//
// An input is a list of messages. Each is four bytes and a body:
//
//   kind      the low four bits say what the body is (the KIND_ values below), the next two
//             what becomes of a block (the BLOCK_ values), the bit after them makes a block
//             of this program a second block beside the chain's head, on the head's parent, and
//             with the last one the validators do not announce their keys before such a block
//   step      how far the clock moves before the message: eighths of a slot, from 250 on
//             (step - 249) epochs
//   length    of the body, two bytes, the low one first
//
// The node starts fresh for every input, with VALIDATORS validators whose keys are the same in
// every run. So an input can hold blocks, votes, exits and proofs with valid signatures. Bytes
// that were changed are signed by nobody, though, and would never get past the first check:
// for the kinds with SIGNED in their names this program puts the signatures of the validators
// that the body names under it before the node gets it (an input can leave them empty). The
// validators' keys are the smallest that the rules allow. The chain is asked for blocks of its
// own too, which carry what the messages left in its pools, and for the votes that honest
// validators cast: four bytes each, so that long chains fit into short inputs.
//
// Whatever is read from bytes must be written as the same bytes again.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include "include_base_utils.h"
#include "cryptonote_config.h"
#include "cryptonote_basic/blobdatatype.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/pos_chain.h"
#include "pos/pos_state.h"
#include "pos/fork_choice.h"
#include "serialization/binary_utils.h"
#include "../unit_tests/pos_test_keys.h"
#include "fuzzer.h"

namespace
{
  typedef cryptonote::pos_chain::block_result block_result;
  typedef cryptonote::pos_chain::message_result message_result;

  const size_t VALIDATORS = 16;
  const size_t SPARE_KEYS = 4;          // for deposits
  const size_t MAX_SIGNERS = 16;        // of one vote that is signed here
  const uint64_t MAX_EPOCHS = 80;       // the clock stops there: the time of one input is bounded
  const uint64_t START_TIME = 1700000000;
  const uint64_t START_SUPPLY = UINT64_C(100000000000000000);

  enum
  {
    // as they come from a peer
    KIND_BLOCK = 0,
    KIND_VOTE = 1,
    KIND_EXIT = 2,
    KIND_PROPOSER_SLASHING = 3,
    KIND_ATTESTER_SLASHING = 4,
    // the proof of stake part of a block, through the rules of the state alone
    KIND_BODY = 5,
    // a state as it is stored
    KIND_STATE = 6,
    // the chain makes a block from its pools; the body is a deposit of the block or nothing
    KIND_PROPOSE = 7,
    // signed here
    KIND_SIGNED_VOTE = 8,
    KIND_SIGNED_EXIT = 9,
    KIND_SIGNED_PROPOSER_SLASHING = 10,
    KIND_SIGNED_ATTESTER_SLASHING = 11,
    // the body is the proof of stake part of a block that is made around it and signed here
    KIND_SIGNED_BLOCK = 12,
    // the votes of the current slot's committee for the head of the chain, as honest validators
    // cast them; the body, if there is one, has a bit for each member that votes
    KIND_VOTES = 13,
    // what a validator announces of its keys
    KIND_KEYS = 14,
    KIND_SIGNED_KEYS = 15,

    BLOCK_ACCEPT = 0,
    BLOCK_DISCARD = 1,    // the block's transactions are found not to be valid before it is taken in
    BLOCK_FORGET = 2,     // or after

    // answers of node::message() that are not an answer of the chain
    NOT_READ = -1,
    NOT_DONE = -2,        // there was nothing to do (a block that is known, no place for a block)
  };

  std::vector<pos::validator_secret_key> secret_keys;
  std::vector<pos::validator_public_key> public_keys;
  std::vector<pos::deposit> first_deposits;
  crypto::hash anchor;

  void broken(const char *what)
  {
    fprintf(stderr, "broken: %s\n", what);
    abort();
  }

  crypto::hash tag_hash(const std::string &tag, uint64_t n = 0)
  {
    return pos::sha256(tag + ":" + std::to_string(n));
  }

  pos::deposit make_deposit(size_t key, uint64_t amount, const pos::config &c)
  {
    pos::deposit d;
    d.pubkey = public_keys[key];
    memcpy(&d.withdrawal.spend, tag_hash("spend", key).data, sizeof(d.withdrawal.spend));
    memcpy(&d.withdrawal.view, tag_hash("view", key).data, sizeof(d.withdrawal.view));
    d.amount = amount;
    if (!pos_test::long_term_key(secret_keys[key], c)->sign_deposit(pos::deposit_signing_root(d.pubkey, d.withdrawal, c), d.signature))
      broken("signing failed");
    return d;
  }

  pos::config rules()
  {
    pos::config c = pos_test::small_keys(pos::test_config());
    c.deposit_start_height = 1;
    return c;
  }

  void make_validators()
  {
    const pos::config c = rules();
    secret_keys.clear();
    public_keys.clear();
    for (size_t i = 0; i < VALIDATORS + SPARE_KEYS; ++i)
    {
      secret_keys.push_back(pos_test::secret_key(i, "rapd fuzz validator"));
      public_keys.push_back(pos_test::long_term_key(secret_keys.back(), c)->public_key());
    }
    first_deposits.clear();
    for (size_t i = 0; i < VALIDATORS; ++i)
      first_deposits.push_back(make_deposit(i, c.min_activation_balance, c));
    anchor = tag_hash("anchor");
  }

  const pos::validator_secret_key *key_of(const pos::validator_public_key &pubkey)
  {
    for (size_t i = 0; i < public_keys.size(); ++i)
      if (public_keys[i] == pubkey)
        return &secret_keys[i];
    return NULL;
  }

  // Reads an object. The bytes that an object is written as are the only ones that are read as it.
  template<typename T>
  bool parse(const std::string &blob, T &object, size_t max_size = P2P_POS_MESSAGE_MAX_SIZE)
  {
    if (blob.size() > max_size || !::serialization::parse_binary(blob, object))
      return false;
    std::string again;
    if (!::serialization::dump_binary(object, again) || again != blob)
      broken("an object was read from bytes that it is not written as");
    return true;
  }

  struct node
  {
    pos::config c;
    cryptonote::pos_chain chain;
    uint64_t now_ms;
    uint64_t deposited;       // by the blocks of this program
    std::string err;

    node(): c(rules()), now_ms(START_TIME * 1000), deposited(0)
    {
      if (!chain.set_config(c, err))
        broken("the rules are not usable");
      if (!chain.on_old_block_added(1, anchor, START_TIME, START_SUPPLY, first_deposits, now_ms) || !chain.started())
        broken("proof of stake did not start");
    }

    uint64_t current_slot() const
    {
      return (now_ms / 1000 - START_TIME) / c.seconds_per_slot;
    }

    void move_clock(uint8_t step)
    {
      const uint64_t slot_ms = c.seconds_per_slot * 1000;
      const uint64_t end_ms = (START_TIME + MAX_EPOCHS * c.slots_per_epoch * c.seconds_per_slot) * 1000;
      now_ms = std::min(end_ms, now_ms + (step < 250 ? step * (slot_ms / 8) : (uint64_t)(step - 249) * c.slots_per_epoch * slot_ms));
      chain.on_tick(now_ms);
    }

    // No more coins are deposited than there are: the sums of the rules rely on that, and the
    // transactions that carry the deposits see to it.
    bool can_deposit(const std::vector<pos::deposit> &deposits, bool for_good)
    {
      uint64_t left = START_SUPPLY - deposited;
      for (const pos::deposit &d: deposits)
      {
        if (d.amount > left)
          return false;
        left -= d.amount;
      }
      if (for_good)
        deposited = START_SUPPLY - left;
      return true;
    }

    // ---- the signatures of the validators that an object names, where their keys are known ----

    // the validators as the head of the chain knows them now
    std::shared_ptr<const pos::state> head_state()
    {
      const crypto::hash head = chain.get_head();
      const pos::fork_choice::node *n = chain.fork_choice()->get_node(head);
      if (!n)
        return std::shared_ptr<const pos::state>();
      return chain.get_state_at_slot(head, std::max(n->slot, current_slot()), err);
    }

    const pos::validator_secret_key *secret_of(const pos::state &s, uint64_t validator) const
    {
      return validator < s.validators().size() ? key_of(s.validators()[validator].pubkey) : NULL;
    }

    // the one-time keys of a validator. (Each period of each validator is some work, once: an input gets to few of them.)
    const pos::period_keys *keys_of(const pos::state &s, uint64_t validator, uint64_t epoch) const
    {
      const pos::validator_secret_key *secret = epoch <= MAX_EPOCHS ? secret_of(s, validator) : NULL;
      return secret ? pos_test::keys_of_epoch(*secret, START_TIME, epoch, c).get() : NULL;
    }

    bool sign_vote(const pos::state &s, uint64_t validator, const pos::attestation_data &data, pos::hash_signature &signature) const
    {
      const pos::period_keys *keys = keys_of(s, validator, data.target.epoch);
      return keys && keys->sign_vote(START_TIME, data.target.epoch, pos::attestation_signing_root(data, c, anchor), signature);
    }

    // (each says whether the object is signed now)
    bool sign(const pos::state &s, pos::single_attestation &vote) const
    {
      return sign_vote(s, vote.attester_index, vote.data, vote.signature);
    }

    bool sign(const pos::state &s, pos::attestation &a) const
    {
      std::vector<uint64_t> committee, voters;
      if (!pos::get_beacon_committee(s, a.data.slot, c, committee))
        return false;
      for (size_t i = 0; i < committee.size(); ++i)
        if (a.aggregation_bits.get(i))
          voters.push_back(committee[i]);
      if (voters.size() > MAX_SIGNERS)
        return false;
      std::vector<pos::hash_signature> signatures(voters.size());
      for (size_t i = 0; i < voters.size(); ++i)
        if (!sign_vote(s, voters[i], a.data, signatures[i]))
          return false;
      a.signatures = signatures;
      return true;
    }

    bool sign(const pos::state &s, pos::signed_voluntary_exit &e) const
    {
      const pos::validator_secret_key *secret = secret_of(s, e.message.validator_index);
      return secret && pos_test::long_term_key(*secret, c)->sign_exit(pos::voluntary_exit_signing_root(e.message, c, anchor), e.signature);
    }

    // (an announcement that a proof brings becomes the validator's)
    bool sign(const pos::state &s, pos::signed_block_proposal &p) const
    {
      const uint64_t epoch = c.epoch_at_slot(p.message.slot);
      const pos::period_keys *keys = keys_of(s, p.message.proposer_index, epoch);
      if (!keys || !keys->sign_block(START_TIME, p.message.slot, pos::block_signing_root(p.message, c, anchor), p.signature))
        return false;
      if (!p.keys.empty())
        p.keys[0] = keys->announced();
      return true;
    }

    bool sign(const pos::state &s, pos::proposer_slashing &ps) const
    {
      const bool first = sign(s, ps.signed_header_1), second = sign(s, ps.signed_header_2);
      return first && second;
    }

    bool sign(const pos::state &s, uint64_t validator, pos::signed_vote &v) const
    {
      if (!sign_vote(s, validator, v.data, v.signature))
        return false;
      if (!v.keys.empty())
        v.keys[0] = keys_of(s, validator, v.data.target.epoch)->announced();
      return true;
    }

    bool sign(const pos::state &s, pos::attester_slashing &as) const
    {
      const bool first = sign(s, as.validator_index, as.vote_1), second = sign(s, as.validator_index, as.vote_2);
      return first && second;
    }

    // (whatever the roots are: a validator can announce what it likes)
    bool sign(const pos::state &s, pos::key_announcement &a) const
    {
      const pos::validator_secret_key *secret = secret_of(s, a.validator_index);
      return secret && pos_test::long_term_key(*secret, c)->sign_announcement(a.period, a.keys);
    }

    // What honest validators announce: their keys of this period and of the next one.
    void announce()
    {
      const std::shared_ptr<const pos::state> s = head_state();
      if (!s)
        return;
      const uint64_t epoch = chain.fork_choice()->current_epoch();
      for (uint64_t validator = 0; validator < s->validators().size(); ++validator)
      {
        for (const uint64_t of_epoch: {epoch, epoch + (UINT64_C(1) << c.vote_tree_height)})
        {
          const pos::period_keys *keys = keys_of(*s, validator, of_epoch);
          if (keys && chain.add_key_announcement(pos_test::announcement(validator, *keys), now_ms, err) == message_result::invalid)
            broken("the node calls what an honest validator announces invalid");
        }
      }
    }

    // ---- blocks ----

    // What the block chain does with a block that it is handed and does not have.
    int take_block(const cryptonote::block &b, const crypto::hash &id, int fate)
    {
      if (chain.has_block(id))
        return NOT_DONE;
      const block_result r = chain.prepare_block(b, id, now_ms, err);
      if (r != block_result::ok)
        return (int)r;
      if (!chain.get_block_meta(id))
        broken("nothing is known of a block that was just checked");
      if (fate == BLOCK_DISCARD)
      {
        chain.discard_block(id);
        return (int)r;
      }
      if (!chain.accept_block(b, id, err))
        broken("a block that was checked is not taken");
      if (fate == BLOCK_FORGET)
      {
        chain.forget_block(id);
        return (int)r;
      }
      // (the blocks of the node's main chain are never let go of: here that is the head's chain)
      const crypto::hash head = chain.get_head();
      const pos::fork_choice *fc = chain.fork_choice();
      const std::vector<crypto::hash> surplus = chain.get_surplus_blocks(id, [&](const crypto::hash &x) { return fc->is_ancestor(head, x); });
      for (const crypto::hash &h: surplus)
        chain.evict_block(h);
      chain.prune();
      return (int)r;
    }

    // a block as it comes over the network
    int block(const std::string &blob, int fate)
    {
      cryptonote::block b;
      if (!cryptonote::parse_and_validate_block_from_blob(blob, b) || b.major_version < HF_VERSION_ETH_POS)
        return NOT_READ;
      return take_block(b, cryptonote::get_block_hash(b), fate);
    }

    // Where a block of this program goes: the current slot, on the head of the chain or, as a
    // second block beside the head, on the head's parent. Gives the state that the block starts
    // from and the keys of the validator drawn for it.
    bool place_block(bool beside_head, crypto::hash &parent, uint64_t &slot, std::shared_ptr<const pos::state> &s, const pos::period_keys *&keys)
    {
      parent = chain.get_head();
      const pos::fork_choice::node *n = chain.fork_choice()->get_node(parent);
      if (n && beside_head && parent != chain.anchor().id)
      {
        parent = n->parent_root;
        n = chain.fork_choice()->get_node(parent);
      }
      slot = current_slot();
      if (!n || slot <= n->slot)
        return false;
      s = chain.get_state_at_slot(parent, slot, err);
      if (!s)
        return false;
      keys = keys_of(*s, pos::get_beacon_proposer_index(*s, c), c.epoch_at_slot(slot));
      return keys != NULL;
    }

    // the block around a proof of stake part, with the proposer's signature
    crypto::hash finish_block(cryptonote::block &b, const crypto::hash &parent, uint64_t slot, const pos::period_keys &keys)
    {
      b.major_version = HF_VERSION_ETH_POS;
      b.minor_version = HF_VERSION_ETH_POS;
      b.prev_id = parent;
      b.timestamp = START_TIME + slot * c.seconds_per_slot;
      b.nonce = 0;
      b.pos_slot = slot;
      // (pos_chain does not look at the miner transaction; the block's id covers it)
      b.miner_tx.set_null();
      b.miner_tx.version = 2;
      cryptonote::txin_gen in;
      in.height = slot;
      b.miner_tx.vin.push_back(in);
      cryptonote::set_pos_signatures_hash(b);
      b.invalidate_hashes();
      const crypto::hash id = cryptonote::get_block_hash(b);
      if (!chain.sign_block(b, id, keys, b.pos_signature))
        broken("the proposer could not sign");
      return id;
    }

    // The block that the validator drawn for the current slot makes, with what waits in the
    // pools and with the deposit that the body is, if it is one.
    int propose(const std::string &blob, bool beside_head, bool announced = true, cryptonote::block *made = NULL)
    {
      crypto::hash parent;
      uint64_t slot;
      std::shared_ptr<const pos::state> s;
      const pos::period_keys *keys;
      if (announced)
        announce();
      if (!place_block(beside_head, parent, slot, s, keys))
        return NOT_DONE;
      std::vector<pos::deposit> deposits;
      pos::deposit d;
      if (!blob.empty() && parse(blob, d))
        deposits.push_back(d);
      if (!can_deposit(deposits, false))
        return NOT_DONE;
      cryptonote::block b;
      cryptonote::pos_chain::block_meta meta;
      if (!chain.make_block_body(parent, slot, *keys, deposits, b, meta, err))
        return NOT_DONE;
      const crypto::hash id = finish_block(b, parent, slot, *keys);
      if (made)
        *made = b;
      // what a node makes from its own pools is a block that it takes
      const int r = take_block(b, id, BLOCK_ACCEPT);
      if (r != (int)block_result::ok && r != NOT_DONE)
        broken("the node does not take the block that it made");
      if (r == (int)block_result::ok)
        can_deposit(deposits, true);
      return r;
    }

    // A block around the proof of stake part that the body is, every part of it signed by the
    // validators that it names. Whether the block holds is up to the part.
    int signed_block(const std::string &blob, int fate, bool beside_head)
    {
      cryptonote::block b;
      pos::block_body &body = b.pos_body;
      if (!parse(blob, body, blob.size()))
        return NOT_READ;
      crypto::hash parent;
      uint64_t slot;
      std::shared_ptr<const pos::state> s;
      const pos::period_keys *keys;
      if (!place_block(beside_head, parent, slot, s, keys) || !can_deposit(body.deposits, false))
        return NOT_DONE;
      if (!keys->get_block_key(START_TIME, slot, body.randao_reveal))
        broken("the proposer has no key for the slot");
      for (pos::key_announcement &a: body.key_announcements)
        sign(*s, a);
      for (pos::proposer_slashing &ps: body.proposer_slashings)
        sign(*s, ps);
      for (pos::attester_slashing &as: body.attester_slashings)
        sign(*s, as);
      for (pos::attestation &a: body.attestations)
        sign(*s, a);
      for (pos::signed_voluntary_exit &e: body.voluntary_exits)
        sign(*s, e);
      pos::block_info info;
      info.slot = slot;
      info.proposer_index = pos::get_beacon_proposer_index(*s, c);
      info.parent_root = parent;
      info.history = b.pos_history = pos::get_block_history(*s, c);
      info.body = &body;
      // a chain that does not know what the block is signed with gets to know it from the block
      const pos::registered_keys *known = pos::get_registered_keys(*s, info.proposer_index, s->current_epoch(c), c);
      if (!known && !pos::get_proposers_announcement(info, START_TIME, c))
        body.key_announcements.insert(body.key_announcements.begin(), pos_test::announcement(info.proposer_index, *keys));
      pos::state after = *s;
      bool holds = pos::process_block(after, info, c, true, NULL, err);
      b.pos_proposer_index = info.proposer_index;
      b.pos_state_root = holds ? pos::state_root_for_block(after) : crypto::null_hash;
      const crypto::hash id = finish_block(b, parent, slot, *keys);
      // (the keys that the block or the chain has may be others than the proposer's)
      info.root = id;
      info.state_root = b.pos_state_root;
      info.signature = b.pos_signature;
      holds = holds && pos::verify_block_signature(info, s->validators()[info.proposer_index].pubkey, known, START_TIME, anchor, c, err);
      const int r = take_block(b, id, fate);
      if (r == NOT_DONE)
        return r;
      // the node and the rules of the state say the same of the block
      if (holds != (r == (int)block_result::ok))
        broken(holds ? "the node does not take a block that holds" : "the node takes a block that does not hold");
      if (holds && fate != BLOCK_DISCARD && fate != BLOCK_FORGET)
        can_deposit(body.deposits, true);
      return r;
    }

    // the proof of stake part of a block alone, through the rules of the state
    int body(const std::string &blob)
    {
      pos::block_body body;
      if (!parse(blob, body, blob.size()))
        return NOT_READ;
      const crypto::hash head = chain.get_head();
      const pos::fork_choice::node *n = chain.fork_choice()->get_node(head);
      if (!n || !can_deposit(body.deposits, false))
        return NOT_DONE;
      const std::shared_ptr<const pos::state> s = chain.get_state_at_slot(head, std::max(current_slot(), n->slot + 1), err);
      if (!s)
        return NOT_DONE;
      pos::block_info info;
      info.slot = s->slot;
      info.proposer_index = pos::get_beacon_proposer_index(*s, c);
      info.parent_root = head;
      info.root = pos::sha256(blob);
      info.body = &body;
      int taken = 0;
      for (const bool verify: {false, true})
      {
        pos::state after = *s;
        pos::block_payouts payouts;
        if (pos::process_block(after, info, c, verify, &payouts, err))
        {
          after.root();
          ++taken;
        }
      }
      return taken;
    }

    // The votes of the current slot's committee, each member's alone as votes travel. Gives the
    // number of votes that were news to the node.
    int honest_votes(const std::string &who)
    {
      const uint64_t slot = current_slot();
      const std::shared_ptr<const pos::state> s = head_state();
      pos::attestation_data data;
      std::vector<uint64_t> committee;
      if (!s || !chain.make_attestation_data(slot, data, err) || !pos::get_beacon_committee(*s, slot, c, committee))
        return NOT_DONE;
      const pos::fork_choice::node *voted = chain.fork_choice()->get_node(data.beacon_block_root);
      if (!voted)
        broken("a vote is for a block that is not known");
      int news = 0;
      for (size_t i = 0; i < committee.size(); ++i)
      {
        if (!who.empty() && !(((uint8_t)who[(i / 8) % who.size()] >> (i % 8)) & 1))
          continue;
        pos::single_attestation vote;
        vote.attester_index = committee[i];
        vote.data = data;
        // (who has not announced its keys on the chain yet, or something else than it signs with, does not vote)
        const pos::registered_keys *known = pos::get_registered_keys(*voted->post_state, committee[i], data.target.epoch, c);
        if (!known || !sign(*s, vote) || known->votes != keys_of(*s, committee[i], data.target.epoch)->announced().votes)
          continue;
        const message_result r = chain.add_attestation(vote, now_ms, err);
        // what a validator says of the chain as this node sees it is nothing that no node can take
        if (r == message_result::invalid)
          broken("the node calls the vote of an honest validator invalid");
        if (r == message_result::accepted)
          ++news;
      }
      return news;
    }

    int stored_state(const std::string &blob)
    {
      pos::state s;
      if (!s.load(blob, c))
        return NOT_READ;
      s.root();
      std::string again;
      if (!s.store(again) || again != blob)
        broken("a state was read from bytes that it is not written as");
      return 0;
    }

    // What the node answered, for whoever makes inputs: an answer of the chain (block_result
    // for a block, message_result for a vote, an exit or a proof) or one of the values above.
    int message(uint8_t kind, uint8_t step, const std::string &blob)
    {
      move_clock(step);
      const int what = kind & 15, fate = (kind >> 4) & 3;
      const bool beside_head = (kind & 0x40) != 0, announced = (kind & 0x80) == 0;
      const bool signed_here = (what >= KIND_SIGNED_VOTE && what <= KIND_SIGNED_ATTESTER_SLASHING) || what == KIND_SIGNED_KEYS;
      const std::shared_ptr<const pos::state> s = signed_here ? head_state() : std::shared_ptr<const pos::state>();
      switch (what)
      {
        case KIND_BLOCK:
          return block(blob, fate);
        case KIND_VOTE:
        case KIND_SIGNED_VOTE:
        {
          pos::single_attestation vote;
          if (!parse(blob, vote))
            return NOT_READ;
          if (s)
            sign(*s, vote);
          return (int)chain.add_attestation(vote, now_ms, err);
        }
        case KIND_EXIT:
        case KIND_SIGNED_EXIT:
        {
          pos::signed_voluntary_exit e;
          if (!parse(blob, e))
            return NOT_READ;
          if (s)
            sign(*s, e);
          return (int)chain.add_voluntary_exit(e, now_ms, err);
        }
        case KIND_PROPOSER_SLASHING:
        case KIND_SIGNED_PROPOSER_SLASHING:
        {
          pos::proposer_slashing ps;
          if (!parse(blob, ps))
            return NOT_READ;
          if (s)
            sign(*s, ps);
          return (int)chain.add_proposer_slashing(ps, now_ms, err);
        }
        case KIND_ATTESTER_SLASHING:
        case KIND_SIGNED_ATTESTER_SLASHING:
        {
          pos::attester_slashing as;
          if (!parse(blob, as))
            return NOT_READ;
          if (s)
            sign(*s, as);
          return (int)chain.add_attester_slashing(as, now_ms, err);
        }
        case KIND_BODY:
          return body(blob);
        case KIND_STATE:
          return stored_state(blob);
        case KIND_PROPOSE:
          return propose(blob, beside_head, announced);
        case KIND_SIGNED_BLOCK:
          if (announced)
            announce();
          return signed_block(blob, fate, beside_head);
        case KIND_VOTES:
          return honest_votes(blob);
        case KIND_KEYS:
        case KIND_SIGNED_KEYS:
        {
          pos::key_announcement a;
          if (!parse(blob, a))
            return NOT_READ;
          if (s)
            sign(*s, a);
          return (int)chain.add_key_announcement(a, now_ms, err);
        }
        default:
          return NOT_DONE;
      }
    }

    void check_head()
    {
      const crypto::hash head = chain.get_head();
      const pos::fork_choice *fc = chain.fork_choice();
      if (!chain.has_block(head))
        broken("the head of the chain is no block that is known");
      if (!fc->is_ancestor(head, fc->finalized_checkpoint().root) || !fc->is_ancestor(head, fc->justified_checkpoint().root))
        broken("the head of the chain does not descend from the checkpoints");
    }

    // what a node does between the messages of its peers
    void finish()
    {
      move_clock(8);
      std::vector<pos::attestation> votes;
      std::vector<pos::single_attestation> late_votes;
      std::vector<pos::signed_voluntary_exit> exits;
      std::vector<pos::proposer_slashing> proposer_slashings, new_proposer_slashings;
      std::vector<pos::attester_slashing> attester_slashings, new_attester_slashings;
      chain.take_late_votes(late_votes);
      chain.take_new_proofs(new_proposer_slashings, new_attester_slashings);
      chain.get_pool(votes, exits, proposer_slashings, attester_slashings);
      // what the node passes on to its peers is what it has taken in itself
      for (const pos::single_attestation &vote: late_votes)
      {
        if (!chain.has_block(vote.data.beacon_block_root) || !chain.has_block(vote.data.target.root))
          continue;     // (gone since)
        const message_result r = chain.add_attestation(vote, now_ms, err);
        if (r != message_result::known && r != message_result::stale)
          broken("a vote that is passed on is not one that the node has taken in");
      }
      check_head();
      pos::attestation_data data;
      chain.make_attestation_data(current_slot(), data, err);
      move_clock(8);
      propose(std::string(), false);
      chain.prune();
      check_head();
    }
  };
}

BEGIN_INIT_SIMPLE_FUZZER()
  make_validators();
END_INIT_SIMPLE_FUZZER()

BEGIN_SIMPLE_FUZZER()
  node n;
  size_t at = 0;
  while (len - at >= 4)
  {
    const uint8_t kind = buf[at], step = buf[at + 1];
    size_t size = buf[at + 2] | ((size_t)buf[at + 3] << 8);
    at += 4;
    if (size > len - at)
      size = len - at;
    n.message(kind, step, std::string((const char*)buf + at, size));
    at += size;
  }
  n.finish();
END_SIMPLE_FUZZER()
