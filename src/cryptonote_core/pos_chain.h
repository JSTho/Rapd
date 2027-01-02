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
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "cryptonote_basic/cryptonote_basic.h"
#include "pos/pos_state.h"
#include "pos/fork_choice.h"
#include "pos/known_paths.h"
#include "pos/signature_pack.h"
#include "pos/validator_keys.h"

// The validator proof of stake as the block chain sees it.
//
// Blockchain owns one pos_chain and calls it under its own lock; pos_chain has no lock and reads
// no database. It keeps
//  - before the start: the deposits made so far, to tell when enough validators have deposited;
//  - after the start: the fork choice (every block that is not final yet, with the validators'
//    state after it), the pools of votes, exits and proofs of offences that are passed on to
//    other nodes and put into blocks, and what validators have announced of their keys.
//
// How proof of stake starts. The last block of the old kind is the "anchor": its id is the root
// that proof of stake starts from (slot 0), and every later block is a proof of stake block
// (HF_VERSION_ETH_POS). There are two ways to it.
//
// A public network names its start (config.start_height above zero, and set_start()): the anchor
// is the block before that height, which has to have the id that the network names; slot 0 starts
// at config.genesis_time, which is later than the anchor's time; and the first validators are the
// ones that the network names, each with one stake (config.min_deposit_amount). Those stakes are
// coins that the start makes: the count of the coins issued, which the rewards add to, starts at
// the chain's count up to the anchor plus these stakes. Nothing that a block of the old kind holds
// has a say in it, so nobody can bring the start about, or take it over, with deposits of their own.
//
// A test chain can start from deposits instead (config.deposit_start_height above zero): deposits in
// blocks of the old kind count from that height on, and the first block from that height on after
// which the validators with a stake number at least config.min_genesis_active_validator_count is
// the anchor. Its timestamp is the start of time for the slots, the chain's count of the coins
// issued up to it the figure that the rewards add to.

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
      bad_signature,    // not signed by the proposer that it names, or not with the signatures in its body
                        // that the id stands for. The block id does not cover them, so this says
                        // nothing about the block with this id
      no_signatures,    // an old block without its signatures, which nobody has vouched for
      before_final,     // signed by the validator of its slot, but it does not build on the final
                        // checkpoint: it can never be taken here. An honest node can still have it,
                        // one that was cut off with it: held against nobody
      invalid,          // the block with this id can never be taken
      error
    };

    enum class message_result
    {
      accepted,         // new and valid: kept, and to be passed on to other nodes
      known,            // nothing new in it
      later,            // a vote that names a block that is not known here: its validator has
                        // signed it, and it waits for the block. Or there is no room for it now
      stale,            // too old to matter, or nothing that this node can use
      refused,          // not valid as the chain looks from here (a validator that is not known
                        // here, an exit that is not due). Another node may see it differently,
                        // so it is held against nobody
      invalid           // no node can take it: it contradicts itself, breaks a rule that does
                        // not depend on the chain's state, or is not signed by its signer
    };

    struct anchor_info
    {
      uint64_t height;
      crypto::hash id;
      uint64_t genesis_time;    // the second at which slot 0 starts
      uint64_t supply;          // the count of the coins issued that the rewards add to
      anchor_info(): height(0), id(crypto::null_hash), genesis_time(0), supply(0) {}
    };

    // what the chain has to know of a proof of stake block to check its miner transaction
    struct block_meta
    {
      uint64_t slot;
      uint64_t proposer_index;
      crypto::hash parent;
      pos::withdrawal_address proposer_address;       // the block's transaction fees go here
      pos::block_payouts payouts;                     // what the block has to pay out: to validators, and the tax on the stakes
      uint64_t arrival;                               // counts the blocks in the order in which they were taken in here
      block_meta(): slot(0), proposer_index(0), parent(crypto::null_hash), arrival(0) { memset(&proposer_address, 0, sizeof(proposer_address)); }
    };

    pos_chain();

    // ---- setup ----
    bool set_config(const pos::config &c, std::string &err);
    const pos::config &config() const { return m_config; }
    // The start that a network names, after set_config() with a start_height: the id of the block
    // before that height (null: any block, for test chains) and the first validators, each a
    // deposit of one stake that its key has signed. False, and nothing is set, unless every one of
    // them is a validator from the start and they are as many as a start needs.
    bool set_start(const crypto::hash &parent_id, const std::vector<pos::deposit> &validators, std::string &err);
    const crypto::hash &start_parent_id() const { return m_start_parent_id; }
    const std::vector<pos::deposit> &start_validators() const { return m_start_validators; }
    // A hash of everything that the validators' state follows from, apart from the blocks: the rules
    // and the named start. What was worked out under them is stored with it.
    crypto::hash rules_hash() const;
    // false: this network has no start of proof of stake; nothing here is used
    bool enabled() const { return m_config.enabled(); }
    // forgets everything but the configuration and the named start
    void reset();
    // how often that was done: what is known of blocks beside the main chain and of votes goes with it
    uint64_t resets() const { return m_resets; }

    // ---- the time before proof of stake ----
    // A block of the old kind has joined the main chain: the block before config.start_height, or,
    // on a chain that starts from deposits, a block at a height from config.deposit_start_height on,
    // with `deposits` the deposits of its transactions, in their order. `supply` is the chain's
    // count of the coins issued up to the block. Returns true if the block is the anchor: proof of
    // stake has started with it.
    bool on_old_block_added(uint64_t height, const crypto::hash &id, uint64_t timestamp, uint64_t supply, const std::vector<pos::deposit> &deposits, uint64_t now_ms);
    // Why the block before config.start_height could not be the anchor (empty: it was not tried, or it could).
    const std::string &start_failure() const { return m_start_failure; }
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
    // Instead of the blocks up to it: the state after a block that a node stored, see
    // final_block_state(). The replay goes on with the blocks after that one. Only before the
    // first replay_block().
    bool seed_replay(const crypto::hash &id, const std::shared_ptr<const pos::state> &s, std::string &err);
    // The block of the final checkpoint of the state after block `tip`, and the state after that
    // block: what a restart can begin with when `tip` is the newest block of the chain, as
    // replay_done() starts from that block. Null while that state is not known here: before an
    // epoch after the first is final, or when the block is the one that proof of stake started from.
    std::shared_ptr<const pos::state> final_block_state(const crypto::hash &tip, crypto::hash &root) const;

    // ---- time ----
    // Has to be called with the time before anything that arrived at that time is handed in.
    void on_tick(uint64_t now_ms);

    // ---- blocks ----
    // Checks who made a new block: its place in time, whether the proposer that it names is the
    // validator drawn for its slot (if the state of its parent knows that already), and that
    // proposer's signature. That costs little. If all of it is right, the block is remembered as one
    // that the validator has signed: with another one for the same slot it proves an offence.
    // Whether it builds on the final checkpoint is looked at last, see block_result::before_final.
    // (prepare_block() does the same first; it does not check a signature again that has just been
    // checked here.)
    // `vouched`: a block that is trusted says that the one with this id is on its chain (trusted_history.h). It may
    // come without its signatures then. (If it has them, they have to hold as those of any other block.)
    block_result check_proposer(const block &b, const crypto::hash &id, uint64_t now_ms, std::string &err, bool vouched = false);
    // Checks a new block as far as that needs none of its transactions: its place in time, its
    // proposer's signature and everything of its proof of stake part, by working out the
    // validators' state after it. On ok the result is kept until accept_block() or discard_block().
    block_result prepare_block(const block &b, const crypto::hash &id, uint64_t now_ms, std::string &err, bool vouched = false);
    void discard_block(const crypto::hash &id);
    // Takes a prepared block into the fork choice, with the votes and proofs that it carries.
    bool accept_block(const block &b, const crypto::hash &id, std::string &err);
    // of a prepared or an accepted block that is not final yet; NULL otherwise
    const block_meta *get_block_meta(const crypto::hash &id) const;
    bool has_block(const crypto::hash &id) const { return m_fc && m_fc->has_block(id); }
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
    // A proposer that signs many blocks for one slot must not fill the node's memory: of the
    // blocks of one proposer for one slot only a few are kept. Gives the blocks to let go of
    // after the block `id` was taken in: blocks of its proposer for its slot, never `id` itself,
    // never the fork choice's head, never a block that another block was built on and never one
    // that `keep` says yes to (the caller names the blocks of its main chain that way). Of the
    // others the ones that count least for the choice of the head go first, and of those the
    // ones that came last.
    std::vector<crypto::hash> get_surplus_blocks(const crypto::hash &id, const std::function<bool(const crypto::hash&)> &keep) const;
    // Lets go of a valid block that no block was built on. Unlike with forget_block(), what the
    // fork choice learned from the block stays learned, and the block is taken like any new
    // block when it comes again (it does when the network builds on it). False if the block is
    // not known or has a block built on it.
    bool evict_block(const crypto::hash &id);
    // Forgets what does not descend from the final checkpoint. Only to be called when the final
    // checkpoint's block is on the main chain. Returns the forgotten blocks.
    std::vector<crypto::hash> prune();

    // ---- key announcements, votes, exits and proofs of offences, from the network and from this node ----
    // (Of the announcements of a validator for one period the first one is passed on.)
    message_result add_key_announcement(const pos::key_announcement &a, uint64_t now_ms, std::string &err);
    message_result add_attestation(const pos::single_attestation &vote, uint64_t now_ms, std::string &err);
    message_result add_voluntary_exit(const pos::signed_voluntary_exit &e, uint64_t now_ms, std::string &err);
    message_result add_proposer_slashing(const pos::proposer_slashing &ps, uint64_t now_ms, std::string &err);
    message_result add_attester_slashing(const pos::attester_slashing &as, uint64_t now_ms, std::string &err);
    // Proofs that this node has put together itself from what it saw (two blocks of one proposer
    // for one slot, two votes of one validator that contradict each other) and that have not
    // been handed out yet: to be passed on to other nodes.
    void take_new_proofs(std::vector<pos::proposer_slashing> &proposer_slashings, std::vector<pos::attester_slashing> &attester_slashings);
    // Votes from the network that came before their block and were taken in when the block was
    // there, and that have not been handed out yet: to be passed on to other nodes, like a vote
    // that add_attestation() accepts.
    void take_late_votes(std::vector<pos::single_attestation> &votes);
    // The votes of a new block that has come without their signatures (see block_to_blob_without_vote_signatures()): puts
    // in those that are here. `not_here` receives the numbers of the votes that this node has not had itself, also those
    // whose signatures have come with the block. False if no block can have so many votes.
    bool fill_in_votes(pos::block_body &body, std::vector<uint64_t> &not_here) const;
    // what waits to be put into a block
    void get_pool(std::vector<pos::attestation> &attestations, std::vector<pos::signed_voluntary_exit> &exits, std::vector<pos::proposer_slashing> &proposer_slashings, std::vector<pos::attester_slashing> &attester_slashings) const;

    void get_pool_sizes(size_t &votes, size_t &exits, size_t &proofs) const
    {
      votes = m_vote_pool.size();
      exits = m_exit_pool.size();
      proofs = m_proposer_slashing_pool.size() + m_attester_slashing_pool.size();
    }
    // the exits and proofs that a chain has taken and that are kept until that is final (see
    // clean_pools())
    void get_kept_sizes(size_t &exits, size_t &proofs) const
    {
      exits = m_exit_kept.size();
      proofs = m_proposer_slashing_kept.size() + m_attester_slashing_kept.size();
    }
    // the votes that wait for their block or for their slot (how many of them came from the
    // network and name a block that is not known), and the memory they take
    size_t pending_vote_count() const { return m_pending_votes.size() + m_early_votes.size(); }
    size_t early_vote_count() const { return m_early_votes.size(); }
    size_t pending_vote_bytes() const { return m_pending_bytes + m_early_bytes; }
    // how many of the latter are kept (for tests: it takes thousands of validators to come to the usual number)
    void set_max_early_votes(size_t n) { m_max_early_votes = n; }
    // how many signatures of votes were checked
    uint64_t vote_signature_checks() const { return m_vote_signature_checks; }
    // how often prepare_block() made a copy of the validators' state
    uint64_t block_states_made() const { return m_block_states_made; }
    // how often the head of the chain was looked for to judge announcements, exits and proofs
    uint64_t head_states_made() const { return m_head_states_made; }
    // for how many validators and periods an announcement of keys is known here
    size_t announcement_count() const { return m_announced.size(); }

    // ---- for validators and for questions about the chain ----
    const pos::fork_choice *fork_choice() const { return m_fc.get(); }
    // The state after a block of the fork choice, moved on to a slot at or after the block's.
    std::shared_ptr<const pos::state> get_state_at_slot(const crypto::hash &block, uint64_t slot, std::string &err) const;
    // What the validator drawn for `slot` on top of `parent` puts into its block, apart from the
    // transactions: its number, and as the body its RANDAO part, the announcements of keys that the
    // chain does not have (its own first, if the chain does not know what it signs the block with),
    // the votes, exits and proofs of the pools that the state still takes, and the given deposits
    // (those of the block's transactions). Then the hash of the signatures in the body, the state root
    // and, in the first block of an epoch, the hash of all earlier blocks. Also gives what the block's
    // miner transaction has to pay. `keys`: those that the validator signs with in the slot's period.
    bool make_block_body(const crypto::hash &parent, uint64_t slot, const pos::period_keys &keys, const std::vector<pos::deposit> &deposits,
        block &b, block_meta &meta, std::string &err) const;
    // The vote of a validator for a slot, as the chain looks from the head.
    bool make_attestation_data(uint64_t slot, pos::attestation_data &data, std::string &err) const;
    // The proposer's signature under a block, whose id is `id`. A validator must never sign two
    // different blocks for one slot: the caller has to make sure of that before it calls this.
    bool sign_block(const block &b, const crypto::hash &id, const pos::period_keys &keys, pos::hash_signature &signature) const;

    // The paths of the last votes that came singly and whose signatures were checked. Unlike everything else here it can be
    // asked for without the chain's lock.
    const pos::known_paths &known_paths() const { return m_known_paths; }

    // Who made the signatures in a block that the fork choice knows (the database stores them packed, pos::pack_signatures).
    bool get_signers(const block &b, const crypto::hash &id, pos::block_signers &signers) const;

  private:
    // one validator's vote that was checked, and the root of its keys that it was checked with
    struct seen_vote
    {
      pos::attestation_data data;
      pos::hash_signature signature;
      pos::lms::node keys;
    };
    typedef std::shared_ptr<const seen_vote> evidence_ptr;

    struct prepared_block
    {
      std::shared_ptr<const pos::state> state;
      block_meta meta;
    };

    struct replayed_block
    {
      bool stored = false;            // the state that seed_replay() began with: no block of it is known
      crypto::hash id;
      std::shared_ptr<const pos::state> state;
      block_meta meta;
      pos::hash_signature signature;
      std::vector<pos::attestation> attestations;
      std::vector<pos::attester_slashing> attester_slashings;
      std::vector<pos::proposer_slashing> proposer_slashings;
      std::vector<pos::signed_voluntary_exit> voluntary_exits;
    };

    // a vote that the fork choice cannot count yet: one that a block carries, or one from the
    // network that went through its whole check and is recorded and in the pool
    struct pending_vote
    {
      pos::attestation a;
      bool from_block;
      crypto::hash block;       // the block that carries it, if from_block
    };

    // the votes of a slot's committee for one text
    struct pooled_votes
    {
      pos::attestation_data data;
      uint64_t committee_size;
      std::map<uint64_t, pos::hash_signature> signatures;     // by the members' places in the committee
      pos::attestation to_attestation() const;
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
      pos::hash_signature signature;
      pos::lms::node keys;            // as for seen_vote
    };

    // counts the work of a kind that is done in a slot
    struct work_limit
    {
      uint64_t slot = 0;
      uint64_t done = 0;
      bool take(uint64_t current_slot, uint64_t most)
      {
        if (slot != current_slot)
        {
          slot = current_slot;
          done = 0;
        }
        return done < most && ++done != 0;
      }
    };

    // who joined the chain of a block without another block, up to an epoch
    struct joined_validators
    {
      uint64_t epoch;
      std::map<uint64_t, pos::validator_public_key> keys;     // by the validators' numbers
    };

    void start(const std::vector<pos::deposit> &deposits, uint64_t now_ms);
    // `early`: the block's slot has not started, but clocks may differ by as much. `drawn`: the
    // state of the block's parent knows the validator of the slot, and it is the block's proposer.
    block_result check_proposer(const block &b, const crypto::hash &id, uint64_t now_ms, bool &early, bool &drawn, std::string &err, bool vouched);
    // The key of the validator that a block on top of `parent` names as its proposer, checked
    // before anything else of the block; null if there is no such validator. (Whether the slot is
    // that validator's is another question.)
    const pos::validator_public_key *get_proposer_key(const crypto::hash &parent, const pos::state &parent_state, uint64_t index, uint64_t epoch);
    void retry_pending_votes();
    void queue_vote(const pos::attestation &a, const crypto::hash *including_block);
    // The whole check of one validator's vote from the network. `later`: it cannot be checked
    // yet. `accepted`: it is checked, recorded and in the pool; `a` is then the vote in the form
    // in which blocks carry votes, and `counted` says whether the fork choice counts it already
    // (it takes a vote when the vote's slot is over).
    message_result take_vote(const pos::single_attestation &vote, pos::attestation &a, bool &counted, std::string &err);
    // Has a vote wait for the block that it names, if its validator has signed it.
    message_result keep_early_vote(const pos::single_attestation &vote, std::string &err);
    message_result take_proposer_slashing(const pos::proposer_slashing &ps, bool is_new_proof, std::string &err);
    message_result take_attester_slashing(const pos::attester_slashing &as, bool is_new_proof, std::string &err);
    // Puts down votes whose signatures were checked with the keys that the state `s` knows: one of each of these validators.
    void note_votes(const pos::state &s, const pos::attestation_data &data, const std::vector<uint64_t> &indices, const std::vector<pos::hash_signature> &signatures);
    void note_votes_of_block(const pos::state &s, const std::vector<pos::attestation> &attestations);
    void note_proposal(uint64_t slot, uint64_t proposer_index, const crypto::hash &id, const pos::hash_signature &signature, const pos::lms::node &keys);
    // Puts down an announcement whose signature was checked.
    void note_announcement(uint64_t validator_index, uint64_t period, const pos::announced_keys &keys);
    // the announcements for periods before this one are not kept
    uint64_t first_announced_period() const;
    // For a proof: the announcement of the keys of this epoch with this root, if it is known here
    enum class key_kind { votes, blocks };
    std::vector<pos::announced_keys> find_announcement(uint64_t validator_index, uint64_t epoch, key_kind kind, const pos::lms::node &root) const;
    void pool_vote(const pos::attestation &a);
    void clean_pools();
    // keeps the exits and proofs that a block carries until they are final (see clean_pools())
    void keep_until_final(const std::vector<pos::signed_voluntary_exit> &exits, const std::vector<pos::proposer_slashing> &proposer_slashings, const std::vector<pos::attester_slashing> &attester_slashings);
    // The state after the head of the chain, moved on to the current slot, by which announcements,
    // exits and proofs are judged. To find the head is work for all validators' votes, while anybody
    // can send any number of messages that this state does not allow, and is not blamed for most of
    // them. So the head is looked for once in a slot, and once more after each block.
    std::shared_ptr<const pos::state> head_state() const;

    pos::config m_config;
    // the named start (set_start)
    crypto::hash m_start_parent_id;
    std::vector<pos::deposit> m_start_validators;
    std::string m_start_failure;
    bool m_started;
    anchor_info m_anchor;
    // the deposits made from config.deposit_start_height on, with the heights of their blocks
    std::vector<std::pair<uint64_t, pos::deposit>> m_old_deposits;
    uint64_t m_old_validators;

    std::unique_ptr<pos::fork_choice> m_fc;
    std::unordered_map<crypto::hash, prepared_block> m_prepared;
    // the last block whose signature was right, that signature and the root of the keys that it was checked with
    crypto::hash m_signed_block;
    pos::hash_signature m_signed_block_signature;
    pos::lms::node m_signed_block_keys;
    std::unordered_map<crypto::hash, joined_validators> m_joined;    // by the block; for this epoch
    std::unordered_map<crypto::hash, block_meta> m_meta;

    // replay after a restart: the state after the newest replayed block, and the blocks from the
    // newest final checkpoint on
    std::shared_ptr<const pos::state> m_replay_state;
    std::deque<replayed_block> m_replay;
    // The states after the last blocks that were the fork choice's final checkpoint, the newest
    // last, for final_block_state(): the fork choice holds the block that it started from with a
    // state moved on to its epoch, and lets go of a block when a later one becomes final, which
    // can be before the head's state has that one as final.
    std::deque<std::pair<crypto::hash, std::shared_ptr<const pos::state>>> m_final_states;

    uint64_t m_resets;
    uint64_t m_now_ms;                          // the time that on_tick() was last called with
    uint64_t m_last_tick_slot;
    uint64_t m_last_clean_epoch;
    uint64_t m_block_counter;                   // for block_meta::arrival
    // The votes that wait. The ones that passed every check (here, or as a part of a block) wait
    // for their slot to end or for their block. The ones that came from the network before their
    // block wait for that, and for the checks that need it: one vote of a validator for an epoch.
    std::deque<pending_vote> m_pending_votes;
    size_t m_pending_bytes;
    std::deque<pos::single_attestation> m_early_votes;
    size_t m_early_bytes;
    std::set<std::pair<uint64_t, uint64_t>> m_early_voters;   // the target epochs and the validators of those
    size_t m_max_early_votes;
    bool m_pending_ready;                       // the last pass over the waiting votes stopped at its limit
    uint64_t m_pending_retry_ms;                // when the last pass was
    uint64_t m_vote_signature_checks;           // counts the signatures of votes that were checked
    uint64_t m_block_states_made;               // counts the states that prepare_block() copied
    std::vector<pos::single_attestation> m_late_votes;
    std::map<uint64_t, epoch_votes> m_votes;                                  // by target epoch
    std::map<uint64_t, std::map<uint64_t, seen_proposal>> m_proposals;       // by slot, then proposer

    // What validators have announced, by the period and the validator, whether a block of the chain has it or not.
    // Blocks are offered what their chain does not know; proofs get what shows whose keys a signature is made with.
    // An honest validator announces the same whenever it does so. Of others a few are kept.
    std::map<std::pair<uint64_t, uint64_t>, std::vector<pos::announced_keys>> m_announced;
    // the checks of signatures whose failure says nothing about who has sent them
    work_limit m_doubtful_votes;
    work_limit m_doubtful_proofs;
    std::unordered_map<crypto::hash, pooled_votes> m_vote_pool;              // by the hash of the vote's text
    pos::known_paths m_known_paths;
    std::map<uint64_t, pos::signed_voluntary_exit> m_exit_pool;              // by validator
    std::map<uint64_t, pos::proposer_slashing> m_proposer_slashing_pool;     // by validator
    std::map<uint64_t, pos::attester_slashing> m_attester_slashing_pool;     // by validator
    std::vector<pos::proposer_slashing> m_new_proposer_slashings;
    std::vector<pos::attester_slashing> m_new_attester_slashings;

    mutable crypto::hash m_slot_state_block;
    mutable uint64_t m_slot_state_slot;
    mutable std::shared_ptr<const pos::state> m_slot_state;
    mutable uint64_t m_head_state_slot;                                      // for head_state()
    mutable std::shared_ptr<const pos::state> m_head_state;
    mutable uint64_t m_head_states_made;

    // Exits and proofs that the head of the chain does not take any more, mostly because a
    // block of the chain carries them, and that are not final yet: see clean_pools().
    std::map<uint64_t, pos::signed_voluntary_exit> m_exit_kept;              // by validator
    std::map<uint64_t, pos::proposer_slashing> m_proposer_slashing_kept;     // by validator
    std::map<uint64_t, pos::attester_slashing> m_attester_slashing_kept;     // by validator
  };
}
