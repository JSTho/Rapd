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
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "pos_state.h"

// Which block is the head of the chain: LMD-GHOST with Casper FFG, after
// ethereum/consensus-specs v1.7.2, specs/phase0/fork-choice.md.
//
// Every validator's newest vote counts with the validator's effective balance for the block it
// names and for all ancestors of that block. Starting from the newest justified checkpoint the
// head is found by going, block after block, to the child with the most weight. Blocks that do
// not descend from the newest final checkpoint are never considered, so a final block is never
// replaced.
//
// One rule is not Ethereum's: which blocks may be the head when no chain has the justified
// checkpoint in its state (compute_viable in fork_choice.cpp says why).

namespace pos
{
  class fork_choice
  {
  public:
    struct node
    {
      crypto::hash root;
      crypto::hash parent_root;
      uint64_t slot;
      std::shared_ptr<const state> post_state;
      bool timely;                              // arrived in its own slot before validators attest
      checkpoint unrealized_justification;      // the justified checkpoint of the state if its epoch ended now
      checkpoint unrealized_finalization;       // the same for the final checkpoint
    };

    // a validator's newest vote
    struct latest_message
    {
      bool set;
      uint64_t epoch;
      crypto::hash root;
      latest_message(): set(false), epoch(0), root(crypto::null_hash) {}
    };

    enum class vote_result
    {
      accepted,
      later,      // names a block that is not known yet or a slot that has not passed: try again later
      stale,      // too old to matter
      invalid
    };

    explicit fork_choice(const config &c);

    // Starts from the last block before proof of stake (slot 0) and the state made at it.
    void init(const crypto::hash &anchor_root, const std::shared_ptr<const state> &anchor_state, uint64_t time_ms);

    // The clock. Has to be called before anything that arrived at that time is handed in.
    void on_tick(uint64_t time_ms);
    uint64_t time_ms() const { return m_time_ms; }
    uint64_t current_slot() const;
    uint64_t current_epoch() const { return m_config.epoch_at_slot(current_slot()); }
    uint64_t slot_start_ms(uint64_t slot) const;

    // The checks on a block that need no state transition: its parent is known, it is not from
    // the future and it descends from the final checkpoint. `started`: the caller sees to the
    // block's place in time itself (the clock will be at the block's slot before it is taken in).
    bool check_block(const crypto::hash &parent_root, uint64_t slot, std::string &err, bool started = false) const;
    // Takes in a block whose state transition succeeded. post_state is the state after it.
    bool on_block(const crypto::hash &root, const crypto::hash &parent_root, uint64_t slot, const std::shared_ptr<const state> &post_state, std::string &err);
    // Takes in a vote. `including_block` is the block that carries it, or NULL for a vote from the
    // network. The signature is checked here unless the vote's target is on the chain of that
    // block, where the block's own check was the same one, or the caller says that it has checked
    // the signature against the state of the vote's target (a vote from the network is checked
    // when it arrives, which is before its slot is over and it may count). `attesting_indices`,
    // if given, receives the validators that voted.
    vote_result on_attestation(const attestation &a, const crypto::hash *including_block, std::string &err, std::vector<uint64_t> *attesting_indices = NULL, bool signature_checked = false);
    // Two contradicting votes: the validators in both no longer count. `verify_signatures` false
    // is for a proof from a block whose state transition checked it.
    bool on_attester_slashing(const attester_slashing &as, bool verify_signatures, std::string &err);

    // null before init()
    crypto::hash get_head() const;
    bool has_block(const crypto::hash &root) const { return m_nodes.count(root) != 0; }
    const node *get_node(const crypto::hash &root) const;
    std::shared_ptr<const state> get_state(const crypto::hash &root) const;
    // the state of the checkpoint's block moved to the start of the checkpoint's epoch
    std::shared_ptr<const state> get_checkpoint_state(const checkpoint &cp) const;
    // What a vote for a known block with a target on that block's chain is checked with: the
    // committees of the target's epoch, and a state that has the keys of their members.
    struct vote_context
    {
      std::shared_ptr<const epoch_committees> committees;
      std::shared_ptr<const state> keys;
    };
    // The specification takes both from the state of the vote's target. The committees of an
    // epoch and the keys are the same in every state of a chain from the epoch before on
    // (whatever changes the set of validators takes effect later than that), so where the
    // target's block or the block that the vote names is of the target's epoch or of the one
    // before, the state after that block serves, which is there already. Only for a vote that
    // names a block from before that as the head of its chain the committees have to be worked
    // out, over all the epochs since. Validators send such votes while no block comes for more
    // than an epoch. It is done once for each target, and the result is kept.
    bool get_vote_context(const crypto::hash &block_root, const checkpoint &target, vote_context &context) const;
    // How often committees were worked out for votes that name old blocks, what work that was (in
    // checks of a signature, roughly, and rather too high than too low), and how many are kept.
    uint64_t old_committees_made() const { return m_old_committees_made; }
    uint64_t old_committees_work() const { return m_old_committees_work; }
    size_t old_committees_kept() const { return m_old_committees.size(); }
    const checkpoint &justified_checkpoint() const { return m_justified_checkpoint; }
    const checkpoint &finalized_checkpoint() const { return m_finalized_checkpoint; }
    const crypto::hash &proposer_boost_root() const { return m_proposer_boost_root; }
    // the block of the chain of `root` at or before the slot; null if it is not known any more
    crypto::hash get_ancestor(const crypto::hash &root, uint64_t slot) const;
    // the block of the chain of `root` that the epoch starts from
    crypto::hash get_checkpoint_block(const crypto::hash &root, uint64_t epoch) const;
    bool is_ancestor(const crypto::hash &root, const crypto::hash &ancestor) const;
    // whether a known block was built on this one
    bool has_children(const crypto::hash &root) const;
    // the weight of the block as the head search sees it
    uint64_t get_weight(const crypto::hash &root) const;
    // Whether this block, an answer of get_head(), is the head by Rapd's own rule and not by
    // Ethereum's (compute_viable): a block on top of the justified block whose voting source
    // Ethereum's rule does not take, when no chain has the justified checkpoint in its state.
    // `source`, if given, gets the epoch of the justified checkpoint that the chain goes on from.
    bool is_head_without_justified(const crypto::hash &head, uint64_t *source = NULL) const;
    size_t block_count() const { return m_nodes.size(); }
    std::vector<crypto::hash> get_block_roots() const;

    // Forgets a block and its descendants (the block broke a rule that only shows when its
    // transactions are checked) and what the store learned from them. Returns the forgotten blocks.
    std::vector<crypto::hash> remove_block(const crypto::hash &root);
    // Lets go of a block that nothing was built on, to save its room. The votes for it stay: they
    // go on counting for the blocks below it, and for the block itself again if it comes again.
    // False if the block is not known, has a block built on it, is the block of one of the
    // store's checkpoints or is the only block that the store knows one of its checkpoints from
    // (what the store learned is never lost by letting a block go).
    bool evict_block(const crypto::hash &root);
    // whether the block was let go of and has not come again, and how many such blocks are remembered
    bool was_let_go(const crypto::hash &root) const { return m_let_go.count(root) != 0; }
    size_t let_go_count() const { return m_let_go.size(); }
    // Forgets everything that does not descend from the final checkpoint. Returns the forgotten
    // blocks. Only to be called once the final checkpoint's block is part of the checked chain:
    // after this the final checkpoint cannot be taken back.
    std::vector<crypto::hash> prune();

  private:
    void on_tick_per_slot(uint64_t time_ms);
    void update_checkpoints(const checkpoint &justified, const checkpoint &finalized);
    void update_unrealized_checkpoints(const checkpoint &justified, const checkpoint &finalized);
    void compute_pulled_up_tip(node &n);
    void recompute_checkpoints();
    checkpoint get_voting_source(const node &n) const;
    // every block, parents before children
    std::vector<const node*> sorted_nodes() const;
    void compute_weights(const std::vector<const node*> &sorted, std::unordered_map<crypto::hash, uint64_t> &weights) const;
    void clean_let_go();
    void clean_worked_out();
    void compute_viable(const std::vector<const node*> &sorted, const crypto::hash &start, std::unordered_set<crypto::hash> &viable) const;

    const config m_config;
    uint64_t m_time_ms;
    uint64_t m_genesis_time_ms;
    checkpoint m_base_checkpoint;               // the final checkpoint that cannot be taken back
    checkpoint m_justified_checkpoint;
    checkpoint m_finalized_checkpoint;
    checkpoint m_unrealized_justified_checkpoint;
    checkpoint m_unrealized_finalized_checkpoint;
    crypto::hash m_proposer_boost_root;
    std::unordered_set<uint64_t> m_equivocating_indices;
    std::unordered_map<crypto::hash, node> m_nodes;
    mutable std::map<checkpoint, std::shared_ptr<const state>> m_checkpoint_states;
    // the committees of targets that are old blocks, see get_vote_context
    mutable std::map<checkpoint, std::shared_ptr<const epoch_committees>> m_old_committees;
    mutable size_t m_old_committees_size;       // see committees_size()
    mutable uint64_t m_old_committees_made;
    mutable uint64_t m_old_committees_work;
    std::vector<latest_message> m_latest_messages;   // by validator index
    // The blocks that were let go of (evict_block) and have not come again, with the place they
    // had: a vote for such a block counts for the blocks below it as it did while the block was
    // there.
    struct let_go_block
    {
      crypto::hash parent_root;
      uint64_t slot;
    };
    std::unordered_map<crypto::hash, let_go_block> m_let_go;
  };
}
