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
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cryptonote_basic/cryptonote_basic.h"
#include "pos/pos_state.h"
#include "pos/fork_choice.h"

// The validator proof of stake as the block chain sees it.
//
// Blockchain owns one pos_chain and calls it under its own lock; pos_chain has no lock and reads
// no database. It keeps
//  - before the start: the deposits made so far, to tell when enough validators have deposited;
//  - after the start: the fork choice (every block that is not final yet, with the validators'
//    state after it) and the pools of votes, exits and proofs of offences that are passed on to
//    other nodes and put into blocks.
//
// How proof of stake starts: deposits count from the height config.deposit_start_height on. The
// first block from that height on after which the validators with a full stake number at least
// config.min_genesis_active_validator_count is the "anchor": the last block of the old kind. Its
// id is the root that proof of stake starts from (slot 0), its timestamp the start of time for
// the slots, the coins in existence at it the supply that the rewards add to. Every later block
// is a proof of stake block (HF_VERSION_ETH_POS).

namespace cryptonote
{
  class pos_chain
  {
  public:
    enum class block_result
    {
      ok,
      orphan,           // the parent is no block that is known here
      future,           // the block's slot has not started: not looked at, and held against nobody
      bad_signature,    // not signed by the proposer that it names. The block id does not cover
                        // the signature, so this says nothing about the block with this id
      invalid,          // the block with this id can never be taken
      error
    };

    enum class message_result
    {
      accepted,         // new and valid: kept, and to be passed on to other nodes
      known,            // nothing new in it
      later,            // cannot be checked yet (it names a block that is not known here)
      stale,            // too old to matter
      invalid
    };

    struct anchor_info
    {
      uint64_t height;
      crypto::hash id;
      uint64_t timestamp;
      uint64_t supply;
      anchor_info(): height(0), id(crypto::null_hash), timestamp(0), supply(0) {}
    };

    // what the chain has to know of a proof of stake block to check its miner transaction
    struct block_meta
    {
      uint64_t slot;
      uint64_t proposer_index;
      crypto::hash parent;
      pos::withdrawal_address proposer_address;       // the block's transaction fees go here
      std::vector<pos::withdrawal> withdrawals;       // the payouts that the block has to make
    };

    pos_chain();

    // ---- setup ----
    bool set_config(const pos::config &c, std::string &err);
    const pos::config &config() const { return m_config; }
    // false: this network has no start height for deposits; nothing here is used
    bool enabled() const { return m_config.enabled(); }
    // forgets everything but the configuration
    void reset();

    // ---- the time before proof of stake ----
    // A block of the old kind, at a height from config.deposit_start_height on, has joined the
    // main chain; `deposits` are the deposits of its transactions, in their order. Returns true
    // if the block is the anchor: proof of stake has started with it.
    bool on_old_block_added(uint64_t height, const crypto::hash &id, uint64_t timestamp, uint64_t supply, const std::vector<pos::deposit> &deposits, uint64_t now_ms);
    // The top block of the main chain, at this height, has left it. Returns true if that block was
    // the anchor: proof of stake has not started any more.
    bool on_block_removed(uint64_t height);
    bool started() const { return m_started; }
    const anchor_info &anchor() const { return m_anchor; }
    size_t old_deposit_count() const { return m_old_deposits.size(); }
    // the deposits made before the start, with the heights of their blocks
    const std::vector<std::pair<uint64_t, pos::deposit>> &old_deposits() const { return m_old_deposits; }
    uint64_t old_validator_count() const { return m_old_validators; }

    // ---- after a restart: the proof of stake blocks of the database, in their order ----
    // (they were checked when they were added, so signatures and transactions are not checked again)
    bool replay_block(const block &b, const crypto::hash &id, std::string &err);
    bool replay_done(uint64_t now_ms, std::string &err);

    // ---- time ----
    // Has to be called with the time before anything that arrived at that time is handed in.
    void on_tick(uint64_t now_ms);

    // ---- blocks ----
    // Checks a new block as far as that needs none of its transactions: its place in time, its
    // proposer's signature and everything of its proof of stake part, by working out the
    // validators' state after it. On ok the result is kept until accept_block() or discard_block().
    block_result prepare_block(const block &b, const crypto::hash &id, uint64_t now_ms, std::string &err);
    void discard_block(const crypto::hash &id);
    // Takes a prepared block into the fork choice, with the votes and proofs that it carries.
    bool accept_block(const block &b, const crypto::hash &id, std::string &err);
    // of a prepared or an accepted block that is not final yet; NULL otherwise
    const block_meta *get_block_meta(const crypto::hash &id) const;
    bool has_block(const crypto::hash &id) const { return m_fc && m_fc->has_block(id); }
    // Whether the block is the first one that was seen of its proposer for its slot (among the
    // slots that are remembered). Only such a block is passed on to other nodes unasked: a
    // proposer that signs many blocks for one slot cannot make the network carry them all.
    bool is_first_proposal(uint64_t slot, uint64_t proposer_index, const crypto::hash &id) const;
    // Whether a block of this proposer for the slot has been seen that is not the one with this
    // id, or a vote of this validator for the vote's target epoch that differs from this vote.
    // For a validator whose key this node holds and that has not signed either here, it means
    // that the key signs on another node as well.
    bool has_other_proposal(uint64_t slot, uint64_t proposer_index, const crypto::hash &id) const;
    bool has_other_vote(uint64_t validator_index, const pos::attestation_data &data) const;
    // The block that the chain should end with. null before the start.
    crypto::hash get_head() const;
    // Forgets a block and its descendants (its transactions turned out not to be valid). Returns
    // the forgotten blocks.
    std::vector<crypto::hash> forget_block(const crypto::hash &id);
    // Forgets what does not descend from the final checkpoint. Only to be called when the final
    // checkpoint's block is on the main chain. Returns the forgotten blocks.
    std::vector<crypto::hash> prune();

    // ---- votes, exits and proofs of offences, from the network and from this node ----
    message_result add_attestation(const pos::attestation &a, uint64_t now_ms, std::string &err);
    message_result add_voluntary_exit(const pos::signed_voluntary_exit &e, uint64_t now_ms, std::string &err);
    message_result add_proposer_slashing(const pos::proposer_slashing &ps, uint64_t now_ms, std::string &err);
    message_result add_attester_slashing(const pos::attester_slashing &as, uint64_t now_ms, std::string &err);
    // Proofs that this node has put together itself from what it saw (two blocks of one proposer
    // for one slot, two votes of one validator that contradict each other) and that have not
    // been handed out yet: to be passed on to other nodes.
    void take_new_proofs(std::vector<pos::proposer_slashing> &proposer_slashings, std::vector<pos::attester_slashing> &attester_slashings);
    // what waits to be put into a block
    void get_pool(std::vector<pos::attestation> &attestations, std::vector<pos::signed_voluntary_exit> &exits, std::vector<pos::proposer_slashing> &proposer_slashings, std::vector<pos::attester_slashing> &attester_slashings) const;

    void get_pool_sizes(size_t &votes, size_t &exits, size_t &proofs) const
    {
      votes = m_vote_pool.size();
      exits = m_exit_pool.size();
      proofs = m_proposer_slashing_pool.size() + m_attester_slashing_pool.size();
    }

    // ---- for validators and for questions about the chain ----
    const pos::fork_choice *fork_choice() const { return m_fc.get(); }
    // The state after a block of the fork choice, moved on to a slot at or after the block's.
    std::shared_ptr<const pos::state> get_state_at_slot(const crypto::hash &block, uint64_t slot, std::string &err) const;
    // What the validator drawn for `slot` on top of `parent` puts into its block, apart from the
    // transactions: its RANDAO part, the votes, exits and proofs of the pools that the state
    // still takes, and the given deposits (those of the block's transactions). Also gives the
    // state root that the block has to name and what its miner transaction has to pay.
    bool make_block_body(const crypto::hash &parent, uint64_t slot, const pos::bls_secret_key &proposer_key, const std::vector<pos::deposit> &deposits,
        uint64_t &proposer_index, pos::block_body &body, crypto::hash &state_root, block_meta &meta, std::string &err) const;
    // The vote of a validator for a slot, as the chain looks from the head.
    bool make_attestation_data(uint64_t slot, pos::attestation_data &data, std::string &err) const;
    // The proposer's signature under a block, whose id is `id`. A validator must never sign two
    // different blocks for one slot: the caller has to make sure of that before it calls this.
    bool sign_block(const block &b, const crypto::hash &id, const pos::bls_secret_key &key, pos::bls_signature &signature) const;

  private:
    typedef std::shared_ptr<const pos::indexed_attestation> evidence_ptr;

    struct prepared_block
    {
      std::shared_ptr<const pos::state> state;
      block_meta meta;
    };

    struct replayed_block
    {
      crypto::hash id;
      std::shared_ptr<const pos::state> state;
      block_meta meta;
      pos::bls_signature signature;
      std::vector<pos::attestation> attestations;
      std::vector<pos::attester_slashing> attester_slashings;
    };

    struct pending_vote
    {
      pos::attestation a;
      bool from_block;
      crypto::hash block;       // the block that carries it, if from_block
      bool checked;             // the signature was checked when the vote arrived
    };

    // the single votes for one text, added up
    struct pooled_votes
    {
      pos::attestation_data data;
      pos::bitlist bits;
      pos::bls_signature signature;
    };

    // what validators were seen to vote for one target epoch: for each the first vote, and a
    // second one that differs if there was one
    struct epoch_votes
    {
      std::vector<evidence_ptr> first;
      std::unordered_map<uint64_t, evidence_ptr> second;
    };

    struct seen_proposal
    {
      crypto::hash id;
      pos::bls_signature signature;
    };

    void start(uint64_t now_ms);
    void retry_pending_votes();
    void queue_vote(const pending_vote &v);
    void note_votes(const pos::attestation_data &data, const std::vector<uint64_t> &indices, const pos::bls_signature &signature);
    void note_proposal(uint64_t slot, uint64_t proposer_index, const crypto::hash &id, const pos::bls_signature &signature);
    void pool_vote(const pos::attestation &a);
    bool pool_proposer_slashing(const pos::proposer_slashing &ps, bool is_new_proof);
    bool pool_attester_slashing(const pos::attester_slashing &as, bool is_new_proof);
    void clean_pools();
    std::shared_ptr<const pos::state> head_state() const;

    pos::config m_config;
    bool m_started;
    anchor_info m_anchor;
    // the deposits made from config.deposit_start_height on, with the heights of their blocks
    std::vector<std::pair<uint64_t, pos::deposit>> m_old_deposits;
    uint64_t m_old_validators;

    std::unique_ptr<pos::fork_choice> m_fc;
    std::unordered_map<crypto::hash, prepared_block> m_prepared;
    std::unordered_map<crypto::hash, block_meta> m_meta;

    // replay after a restart: the state after the newest replayed block, and the blocks from the
    // newest final checkpoint on
    std::shared_ptr<const pos::state> m_replay_state;
    std::deque<replayed_block> m_replay;

    uint64_t m_last_tick_slot;
    uint64_t m_last_clean_epoch;
    std::deque<pending_vote> m_pending_votes;
    std::unordered_set<crypto::hash> m_seen_votes;
    std::deque<crypto::hash> m_seen_votes_order;
    std::map<uint64_t, epoch_votes> m_votes;                                  // by target epoch
    std::map<uint64_t, std::map<uint64_t, seen_proposal>> m_proposals;       // by slot, then proposer

    std::unordered_map<crypto::hash, pooled_votes> m_vote_pool;              // by the hash of the vote's text
    std::map<uint64_t, pos::signed_voluntary_exit> m_exit_pool;              // by validator
    std::map<uint64_t, pos::proposer_slashing> m_proposer_slashing_pool;     // by validator
    std::map<crypto::hash, pos::attester_slashing> m_attester_slashing_pool;
    std::vector<pos::proposer_slashing> m_new_proposer_slashings;
    std::vector<pos::attester_slashing> m_new_attester_slashings;

    mutable crypto::hash m_slot_state_block;
    mutable uint64_t m_slot_state_slot;
    mutable std::shared_ptr<const pos::state> m_slot_state;
  };
}
