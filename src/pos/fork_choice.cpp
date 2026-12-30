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

// The functions below follow the functions of the same name in ethereum/consensus-specs v1.7.2,
// specs/phase0/fork-choice.md (with the changes of the later forks up to fulu). Where they do
// more than the specification, a comment that starts with "Rapd" says so.

#include <algorithm>
#include <cstring>
#include <iterator>
#include "fork_choice.h"

#define POS_CHECK(cond, msg) do { if (!(cond)) { err = msg; return false; } } while (0)

namespace pos
{
  namespace
  {
    void raise(checkpoint &to, const checkpoint &from)
    {
      if (from.epoch > to.epoch)
        to = from;
    }

    // the most of these states that are kept: each is a full copy of the validators' balances
    const size_t MAX_CHECKPOINT_STATES = 16;
    // The committees of old targets that are kept, in validators: 32 MB, which is room for a few
    // thousand targets with a thousand validators.
    const size_t MAX_OLD_COMMITTEES_SIZE = 4 * 1024 * 1024;
    // the most blocks that were let go of whose place is remembered
    const size_t MAX_LET_GO_BLOCKS = 4096;

    // the room that committees take, in validators (8 bytes each): the members and the object itself
    size_t committees_size(const epoch_committees &committees)
    {
      return committees.shuffled.size() + 32;
    }

    // What the given blocks (parents before children) say about the store's checkpoints, without
    // the block `without` if one is named: [0] the justified, [1] the final, [2] the unrealized
    // justified and [3] the unrealized final checkpoint. A block from before the store's epoch has
    // had its unrealized values applied.
    void learned_checkpoints(const std::vector<const fork_choice::node*> &sorted, const config &c, uint64_t epoch, const checkpoint &base, const crypto::hash *without, checkpoint learned[4])
    {
      for (size_t i = 0; i < 4; ++i)
        learned[i] = base;
      for (const fork_choice::node *n: sorted)
      {
        if (without && n->root == *without)
          continue;
        raise(learned[0], n->post_state->current_justified_checkpoint);
        raise(learned[1], n->post_state->finalized_checkpoint);
        raise(learned[2], n->unrealized_justification);
        raise(learned[3], n->unrealized_finalization);
        if (c.epoch_at_slot(n->slot) < epoch)
        {
          raise(learned[0], n->unrealized_justification);
          raise(learned[1], n->unrealized_finalization);
        }
      }
    }
  }

  fork_choice::fork_choice(const config &c):
    m_config(c), m_time_ms(0), m_genesis_time_ms(0), m_proposer_boost_root(crypto::null_hash), m_old_committees_size(0), m_old_committees_made(0), m_old_committees_work(0)
  {
  }

  // get_forkchoice_store
  void fork_choice::init(const crypto::hash &anchor_root, const std::shared_ptr<const state> &anchor_state, uint64_t time_ms)
  {
    m_nodes.clear();
    m_checkpoint_states.clear();
    m_old_committees.clear();
    m_old_committees_size = 0;
    m_latest_messages.clear();
    m_equivocating_indices.clear();
    m_let_go.clear();
    const checkpoint anchor(anchor_state->current_epoch(m_config), anchor_root);
    m_base_checkpoint = anchor;
    m_justified_checkpoint = anchor;
    m_finalized_checkpoint = anchor;
    m_unrealized_justified_checkpoint = anchor;
    m_unrealized_finalized_checkpoint = anchor;
    m_proposer_boost_root = crypto::null_hash;
    m_genesis_time_ms = anchor_state->genesis_time * 1000;
    m_time_ms = slot_start_ms(anchor_state->slot);
    node n;
    n.root = anchor_root;
    n.parent_root = crypto::null_hash;
    n.slot = anchor_state->slot;
    n.post_state = anchor_state;
    n.timely = false;
    n.unrealized_justification = anchor;
    n.unrealized_finalization = anchor;
    m_nodes.emplace(anchor_root, n);
    m_checkpoint_states[anchor] = anchor_state;
    on_tick(time_ms);
  }

  uint64_t fork_choice::current_slot() const
  {
    if (m_time_ms <= m_genesis_time_ms)
      return GENESIS_SLOT;
    return (m_time_ms - m_genesis_time_ms) / (m_config.seconds_per_slot * 1000);
  }

  uint64_t fork_choice::slot_start_ms(uint64_t slot) const
  {
    return m_genesis_time_ms + slot * m_config.seconds_per_slot * 1000;
  }

  void fork_choice::on_tick(uint64_t time_ms)
  {
    // the store's clock never goes back
    if (time_ms <= m_time_ms)
      return;
    // If the store's time falls behind, the loop catches up slot by slot
    // to ensure that every previous slot is processed with on_tick_per_slot
    const uint64_t tick_slot = time_ms <= m_genesis_time_ms ? GENESIS_SLOT : (time_ms - m_genesis_time_ms) / (m_config.seconds_per_slot * 1000);
    while (current_slot() < tick_slot)
      on_tick_per_slot(slot_start_ms(current_slot() + 1));
    on_tick_per_slot(time_ms);
  }

  void fork_choice::on_tick_per_slot(uint64_t time_ms)
  {
    const uint64_t previous_slot = current_slot();
    // Update store time
    m_time_ms = time_ms;
    const uint64_t slot = current_slot();
    // If this is a new slot, reset the proposer boost root
    if (slot > previous_slot)
      m_proposer_boost_root = crypto::null_hash;
    // If a new epoch, pull-up justification and finalization from previous epoch
    if (slot > previous_slot && slot % m_config.slots_per_epoch == 0)
      update_checkpoints(m_unrealized_justified_checkpoint, m_unrealized_finalized_checkpoint);
  }

  void fork_choice::update_checkpoints(const checkpoint &justified, const checkpoint &finalized)
  {
    raise(m_justified_checkpoint, justified);
    raise(m_finalized_checkpoint, finalized);
  }

  void fork_choice::update_unrealized_checkpoints(const checkpoint &justified, const checkpoint &finalized)
  {
    raise(m_unrealized_justified_checkpoint, justified);
    raise(m_unrealized_finalized_checkpoint, finalized);
  }

  const fork_choice::node *fork_choice::get_node(const crypto::hash &root) const
  {
    const auto it = m_nodes.find(root);
    return it == m_nodes.end() ? NULL : &it->second;
  }

  std::shared_ptr<const state> fork_choice::get_state(const crypto::hash &root) const
  {
    const auto it = m_nodes.find(root);
    return it == m_nodes.end() ? nullptr : it->second.post_state;
  }

  crypto::hash fork_choice::get_ancestor(const crypto::hash &root, uint64_t slot) const
  {
    auto it = m_nodes.find(root);
    while (it != m_nodes.end() && it->second.slot > slot)
      it = m_nodes.find(it->second.parent_root);
    return it == m_nodes.end() ? crypto::null_hash : it->second.root;
  }

  crypto::hash fork_choice::get_checkpoint_block(const crypto::hash &root, uint64_t epoch) const
  {
    return get_ancestor(root, m_config.start_slot_at_epoch(epoch));
  }

  bool fork_choice::is_ancestor(const crypto::hash &root, const crypto::hash &ancestor) const
  {
    const auto it = m_nodes.find(ancestor);
    if (it == m_nodes.end())
      return false;
    return get_ancestor(root, it->second.slot) == ancestor;
  }

  // store_target_checkpoint_state and get_checkpoint_state
  std::shared_ptr<const state> fork_choice::get_checkpoint_state(const checkpoint &cp) const
  {
    const auto it = m_checkpoint_states.find(cp);
    if (it != m_checkpoint_states.end())
      return it->second;
    const auto n = m_nodes.find(cp.root);
    if (n == m_nodes.end())
      return nullptr;
    std::shared_ptr<const state> result = n->second.post_state;
    const uint64_t start_slot = m_config.start_slot_at_epoch(cp.epoch);
    if (result->slot < start_slot)
    {
      std::shared_ptr<state> base_state = std::make_shared<state>(*result);
      std::string err;
      if (!process_slots(*base_state, start_slot, m_config, err))
        return nullptr;
      result = base_state;
    }
    // drop the oldest ones, but never the one that the weights are counted with
    while (m_checkpoint_states.size() >= MAX_CHECKPOINT_STATES)
    {
      auto oldest = m_checkpoint_states.begin();
      if (oldest->first == m_justified_checkpoint)
        ++oldest;
      if (oldest == m_checkpoint_states.end())
        break;
      m_checkpoint_states.erase(oldest);
    }
    m_checkpoint_states[cp] = result;
    return result;
  }

  bool fork_choice::get_vote_context(const crypto::hash &block_root, const checkpoint &target, vote_context &context) const
  {
    // The state after the target's block, which all votes for the target share, or else the one
    // after the block that the vote names (the target's block is the older of the two). That a
    // state of the epoch before knows the committees rests on both seed lookaheads being one
    // epoch or more, which no usable set of numbers goes below (check_config).
    for (const crypto::hash *root: {&target.root, &block_root})
    {
      const auto n = m_nodes.find(*root);
      if (n == m_nodes.end())
        continue;
      const uint64_t epoch = m_config.epoch_at_slot(n->second.slot);
      if (epoch <= target.epoch && epoch + 1 >= target.epoch)
      {
        context.keys = n->second.post_state;
        context.committees = context.keys->committees(target.epoch, m_config);
        return context.committees != nullptr;
      }
    }
    // An old block, which is the target's block as well. Who joined the validators after it is
    // in no committee as long as no block comes: nothing gets final without one, and nobody
    // becomes active before the epoch in which they joined is final. So the state after the
    // block has all the keys. (Only where a chain has lost all its validators do epochs get final
    // by themselves, so that new ones become active without a block. The votes of one that is
    // not in the state after the last block count from the next block on.)
    const auto n = m_nodes.find(target.root);
    if (n == m_nodes.end())
      return false;
    context.keys = n->second.post_state;
    const auto kept = m_old_committees.find(target);
    if (kept != m_old_committees.end())
    {
      context.committees = kept->second;
      return true;
    }
    // (the shuffle of the validators takes as long as about 35 epochs without a block, and 40000
    // validators and epochs take as long as the check of a signature)
    ++m_old_committees_made;
    m_old_committees_work += 16 + (uint64_t)context.keys->validators().size() * (target.epoch - m_config.epoch_at_slot(n->second.slot) + 35) / 40000;
    context.committees = get_committees_without_blocks(*context.keys, target.epoch, m_config);
    if (!context.committees)
      return false;
    // make room: the oldest epochs go first
    const size_t size = committees_size(*context.committees);
    while (!m_old_committees.empty() && m_old_committees_size + size > MAX_OLD_COMMITTEES_SIZE)
    {
      m_old_committees_size -= committees_size(*m_old_committees.begin()->second);
      m_old_committees.erase(m_old_committees.begin());
    }
    m_old_committees[target] = context.committees;
    m_old_committees_size += size;
    return true;
  }

  // Forgets what was worked out from blocks that are gone or for epochs before the final one. To
  // be called after blocks were taken out.
  void fork_choice::clean_worked_out()
  {
    const auto needed = [this](const checkpoint &cp) { return m_nodes.count(cp.root) != 0 && cp.epoch >= m_finalized_checkpoint.epoch; };
    for (auto it = m_checkpoint_states.begin(); it != m_checkpoint_states.end(); )
    {
      if (needed(it->first))
        ++it;
      else
        it = m_checkpoint_states.erase(it);
    }
    for (auto it = m_old_committees.begin(); it != m_old_committees.end(); )
    {
      if (needed(it->first))
      {
        ++it;
        continue;
      }
      m_old_committees_size -= committees_size(*it->second);
      it = m_old_committees.erase(it);
    }
  }

  bool fork_choice::check_block(const crypto::hash &parent_root, uint64_t slot, std::string &err, bool started) const
  {
    // Parent block must be known
    const auto parent = m_nodes.find(parent_root);
    POS_CHECK(parent != m_nodes.end(), "the parent block is not known");
    POS_CHECK(slot > parent->second.slot, "the block's slot is not after the slot of its parent");
    // Blocks cannot be in the future. If they are, their consideration must be delayed until they are in the past.
    POS_CHECK(started || current_slot() >= slot, "the block's slot has not started");
    // Check that block is later than the finalized epoch slot (optimization to reduce calls to get_ancestor)
    POS_CHECK(slot > m_config.start_slot_at_epoch(m_finalized_checkpoint.epoch), "the block is not after the final checkpoint");
    // Check block is a descendant of the finalized block at the checkpoint finalized slot
    POS_CHECK(m_finalized_checkpoint.root == get_checkpoint_block(parent_root, m_finalized_checkpoint.epoch), "the block does not descend from the final checkpoint");
    return true;
  }

  bool fork_choice::on_block(const crypto::hash &root, const crypto::hash &parent_root, uint64_t slot, const std::shared_ptr<const state> &post_state, std::string &err)
  {
    // Return early if the block is already known
    if (m_nodes.count(root))
      return true;
    if (!check_block(parent_root, slot, err))
      return false;
    POS_CHECK(post_state && post_state->slot == slot && post_state->latest_block_root == root, "the state is not the state after the block");

    // record_block_timeliness
    const uint64_t slot_ms = m_config.seconds_per_slot * 1000;
    const uint64_t time_into_slot_ms = m_time_ms - slot_start_ms(current_slot());
    const uint64_t attestation_threshold_ms = (m_config.attestation_due_bps * slot_ms + 5000) / 10000;
    const bool is_timely = current_slot() == slot && time_into_slot_ms < attestation_threshold_ms;

    // update_proposer_boost_root: add proposer score boost if the block is timely, not conflicting
    // with an existing block, with the same dependent root as the canonical chain head.
    // (the head before the block is added; it is only looked for when the answer can matter)
    bool boost = false;
    if (is_timely && m_proposer_boost_root == crypto::null_hash)
    {
      const crypto::hash head = get_head();
      const uint64_t epoch = current_epoch();
      // compute_shuffling_dependent_slot
      const uint64_t lookahead_epoch = epoch > m_config.min_seed_lookahead ? epoch - m_config.min_seed_lookahead : 0;
      const uint64_t lookahead_start_slot = m_config.start_slot_at_epoch(lookahead_epoch);
      const uint64_t dependent_slot = lookahead_start_slot > 0 ? lookahead_start_slot - 1 : 0;
      // the new block is above the dependent slot, so its ancestor there is its parent's
      boost = get_ancestor(head, dependent_slot) == get_ancestor(parent_root, dependent_slot);
    }

    // Add new block and its state to the store
    m_let_go.erase(root);
    node n;
    n.root = root;
    n.parent_root = parent_root;
    n.slot = slot;
    n.post_state = post_state;
    n.timely = is_timely;
    n.unrealized_justification = post_state->current_justified_checkpoint;
    n.unrealized_finalization = post_state->finalized_checkpoint;
    node &added = m_nodes.emplace(root, n).first->second;
    if (boost)
      m_proposer_boost_root = root;

    // Update checkpoints in store if necessary
    update_checkpoints(post_state->current_justified_checkpoint, post_state->finalized_checkpoint);
    // Eagerly compute unrealized justification and finality.
    compute_pulled_up_tip(added);
    return true;
  }

  void fork_choice::compute_pulled_up_tip(node &n)
  {
    // Pull up the post-state of the block to the next epoch boundary
    state s = *n.post_state;
    try
    {
      process_justification_and_finalization(s, m_config);
    }
    catch (const std::exception&)
    {
      // only with no stake at all in the registry; nothing is justified then
      s.current_justified_checkpoint = n.post_state->current_justified_checkpoint;
      s.finalized_checkpoint = n.post_state->finalized_checkpoint;
    }
    n.unrealized_justification = s.current_justified_checkpoint;
    n.unrealized_finalization = s.finalized_checkpoint;
    update_unrealized_checkpoints(s.current_justified_checkpoint, s.finalized_checkpoint);
    // If the block is from a prior epoch, apply the realized values
    if (m_config.epoch_at_slot(n.slot) < current_epoch())
      update_checkpoints(s.current_justified_checkpoint, s.finalized_checkpoint);
  }

  checkpoint fork_choice::get_voting_source(const node &n) const
  {
    if (current_epoch() > m_config.epoch_at_slot(n.slot))
    {
      // The block is from a prior epoch, the voting source will be pulled-up
      return n.unrealized_justification;
    }
    // The block is not from a prior epoch, therefore the voting source is not pulled up
    return n.post_state->current_justified_checkpoint;
  }

  // Rapd, not Ethereum: see compute_viable. Ethereum's rule takes a leaf whose voting source is
  // the store's justified epoch or at most two epochs old; a head on top of the justified block
  // for which neither holds is one by Rapd's rule.
  bool fork_choice::is_head_without_justified(const crypto::hash &head, uint64_t *source) const
  {
    const auto it = m_nodes.find(head);
    if (it == m_nodes.end())
      return false;
    const uint64_t voting_source = get_voting_source(it->second).epoch;
    if (source)
      *source = voting_source;
    return m_justified_checkpoint.epoch != GENESIS_EPOCH && head != m_justified_checkpoint.root
        && voting_source != m_justified_checkpoint.epoch && voting_source + 2 < current_epoch()
        && is_ancestor(head, m_justified_checkpoint.root);
  }

  std::vector<const fork_choice::node*> fork_choice::sorted_nodes() const
  {
    std::vector<const node*> sorted;
    sorted.reserve(m_nodes.size());
    for (const auto &kv: m_nodes)
      sorted.push_back(&kv.second);
    // a block's slot is always after its parent's
    std::sort(sorted.begin(), sorted.end(), [](const node *a, const node *b) { return a->slot < b->slot; });
    return sorted;
  }

  // filter_node_tree: the blocks that are, or lead to, a leaf whose state agrees with the store's
  // justified and final checkpoints. `start` is the block that the choice of the head starts from.
  void fork_choice::compute_viable(const std::vector<const node*> &sorted, const crypto::hash &start, std::unordered_set<crypto::hash> &viable) const
  {
    viable.clear();
    const uint64_t epoch = current_epoch();
    const uint64_t finalized_slot = m_config.start_slot_at_epoch(m_finalized_checkpoint.epoch);

    // correct_finalized, for all blocks from the top down: the block of the chain at the start of
    // the final epoch is the final checkpoint's
    std::unordered_set<crypto::hash> on_finalized;
    if (m_finalized_checkpoint.epoch != GENESIS_EPOCH)
    {
      for (const node *n: sorted)
      {
        if (n->root == m_finalized_checkpoint.root)
        {
          if (n->slot <= finalized_slot)
            on_finalized.insert(n->root);
        }
        else if (n->parent_root == m_finalized_checkpoint.root)
        {
          if (n->slot > finalized_slot && on_finalized.count(n->parent_root))
            on_finalized.insert(n->root);
        }
        else if (on_finalized.count(n->parent_root))
          on_finalized.insert(n->root);
      }
    }

    std::unordered_set<crypto::hash> has_children, has_viable_child;
    for (auto it = sorted.rbegin(); it != sorted.rend(); ++it)
    {
      const node *n = *it;
      bool is_viable;
      if (has_children.count(n->root))
      {
        // If any children branches contain expected finalized/justified checkpoints,
        // include this node and those descendants in the filtered node tree.
        is_viable = has_viable_child.count(n->root) != 0;
      }
      else
      {
        const checkpoint voting_source = get_voting_source(*n);
        // The voting source should be either at the same height as the store's justified checkpoint or
        // not more than two epochs ago
        const bool correct_justified = m_justified_checkpoint.epoch == GENESIS_EPOCH
            || voting_source.epoch == m_justified_checkpoint.epoch
            || voting_source.epoch + 2 >= epoch;
        const bool correct_finalized = m_finalized_checkpoint.epoch == GENESIS_EPOCH || on_finalized.count(n->root) != 0;
        is_viable = correct_justified && correct_finalized;
      }
      if (is_viable)
      {
        viable.insert(n->root);
        has_viable_child.insert(n->parent_root);
      }
      has_children.insert(n->parent_root);
    }

    // Rapd, not Ethereum. When that leaves none of the blocks on top of the block that the choice
    // starts from, the store's justified checkpoint is one that no chain has in its state. The
    // store knows it from a block's pulled up state (what would be justified if the epoch ended
    // with that block), and a later block of the same epoch took it back: it slashed a validator,
    // whose votes then no longer count for a justification. By Ethereum's rule the head is then
    // the justified block itself, and stays that: a block made on top of it has too old a voting
    // source as well, so it never becomes the head, the next block is made beside it and not on
    // it, and the slashing never gets into a chain that goes on. With few validators, where one
    // validator's votes can decide a justification, the chain stops and does not start again by
    // itself, as the nodes do not forget what they have noted (seen on a test network of five
    // validators, one of them offline). In that case the leaves with the newest voting source
    // are viable: no chain is closer to the store's justified checkpoint, and they are the
    // chains that every validator can vote on. (Who has voted from a checkpoint commits an
    // offence, a vote that surrounds its own, by voting later from an older one.)
    if (!has_children.count(start) || has_viable_child.count(start))
      return;
    viable.clear();
    has_viable_child.clear();
    std::unordered_set<crypto::hash> above;
    bool any = false;
    uint64_t newest = 0;
    above.insert(start);
    for (const node *n: sorted)
    {
      if (n->root == start || !above.count(n->parent_root))
        continue;
      above.insert(n->root);
      if (has_children.count(n->root) || (m_finalized_checkpoint.epoch != GENESIS_EPOCH && !on_finalized.count(n->root)))
        continue;
      const uint64_t source = get_voting_source(*n).epoch;
      if (!any || source > newest)
        newest = source;
      any = true;
    }
    for (auto it = sorted.rbegin(); it != sorted.rend(); ++it)
    {
      const node *n = *it;
      if (!above.count(n->root))
        continue;
      bool is_viable;
      if (has_children.count(n->root))
        is_viable = has_viable_child.count(n->root) != 0;
      else
        is_viable = any && get_voting_source(*n).epoch == newest && (m_finalized_checkpoint.epoch == GENESIS_EPOCH || on_finalized.count(n->root) != 0);
      if (is_viable)
      {
        viable.insert(n->root);
        has_viable_child.insert(n->parent_root);
      }
    }
  }

  // get_weight for every block at once: each validator's newest vote counts for the block it names
  // and for all blocks below it
  void fork_choice::compute_weights(const std::vector<const node*> &sorted, std::unordered_map<crypto::hash, uint64_t> &weights) const
  {
    weights.clear();
    const std::shared_ptr<const state> justified_state = get_checkpoint_state(m_justified_checkpoint);
    if (!justified_state)
      return;
    // A vote for a block that was let go of, and the boost of such a block, count for the blocks
    // below it: where the block stood, the nearest block below it that is there.
    const auto standing = [this](const crypto::hash &named) -> const crypto::hash&
    {
      const crypto::hash *root = &named;
      if (!m_let_go.empty())
      {
        for (auto gone = m_let_go.find(*root); gone != m_let_go.end(); gone = m_let_go.find(*root))
          root = &gone->second.parent_root;
      }
      return *root;
    };
    // get_attestation_score
    const uint64_t epoch = justified_state->current_epoch(m_config);
    const std::vector<validator> &validators = justified_state->validators();
    uint64_t total_balance = 0;
    for (size_t index = 0; index < validators.size(); ++index)
    {
      const validator &v = validators[index];
      if (!v.is_active(epoch) || v.slashed)
        continue;
      total_balance += v.effective_balance;
      if (index >= m_latest_messages.size() || !m_latest_messages[index].set)
        continue;
      if (!m_equivocating_indices.empty() && m_equivocating_indices.count(index))
        continue;
      const crypto::hash &root = standing(m_latest_messages[index].root);
      if (!m_nodes.count(root))
        continue;
      weights[root] += v.effective_balance;
    }
    // get_proposer_score: the boost counts for the boosted block and all blocks below it
    if (m_proposer_boost_root != crypto::null_hash)
    {
      const crypto::hash &boosted = standing(m_proposer_boost_root);
      if (m_nodes.count(boosted))
      {
        // calculate_committee_fraction
        const uint64_t committee_weight = std::max(m_config.effective_balance_increment, total_balance) / m_config.slots_per_epoch;
        weights[boosted] += mul_div(committee_weight, m_config.proposer_score_boost, 100);
      }
    }
    for (auto it = sorted.rbegin(); it != sorted.rend(); ++it)
    {
      const auto w = weights.find((*it)->root);
      if (w == weights.end() || w->second == 0)
        continue;
      if (m_nodes.count((*it)->parent_root))
        weights[(*it)->parent_root] += w->second;
    }
  }

  bool fork_choice::has_children(const crypto::hash &root) const
  {
    for (const auto &n: m_nodes)
      if (n.second.parent_root == root)
        return true;
    return false;
  }

  uint64_t fork_choice::get_weight(const crypto::hash &root) const
  {
    std::unordered_map<crypto::hash, uint64_t> weights;
    compute_weights(sorted_nodes(), weights);
    const auto it = weights.find(root);
    return it == weights.end() ? 0 : it->second;
  }

  crypto::hash fork_choice::get_head() const
  {
    if (m_nodes.empty())
      return crypto::null_hash;
    const std::vector<const node*> sorted = sorted_nodes();
    const crypto::hash start = m_nodes.count(m_justified_checkpoint.root) ? m_justified_checkpoint.root : m_finalized_checkpoint.root;
    // Get filtered node tree that only includes viable branches
    std::unordered_set<crypto::hash> viable;
    compute_viable(sorted, start, viable);
    std::unordered_map<crypto::hash, uint64_t> weights;
    compute_weights(sorted, weights);
    std::unordered_map<crypto::hash, std::vector<const node*>> children;
    for (const node *n: sorted)
      if (viable.count(n->root))
        children[n->parent_root].push_back(n);

    // Execute the LMD-GHOST fork choice
    crypto::hash head = start;
    while (true)
    {
      const auto c = children.find(head);
      if (c == children.end())
        return head;
      // Sort by latest attesting balance with ties broken lexicographically
      // Ties broken by favoring block with lexicographically higher root
      const node *best = NULL;
      uint64_t best_weight = 0;
      for (const node *child: c->second)
      {
        const auto w = weights.find(child->root);
        const uint64_t weight = w == weights.end() ? 0 : w->second;
        if (!best || weight > best_weight || (weight == best_weight && memcmp(child->root.data, best->root.data, sizeof(child->root.data)) > 0))
        {
          best = child;
          best_weight = weight;
        }
      }
      head = best->root;
    }
  }

  fork_choice::vote_result fork_choice::on_attestation(const attestation &a, const crypto::hash *including_block, std::string &err, std::vector<uint64_t> *attesting_indices, bool signature_checked)
  {
    // validate_on_attestation
    const checkpoint &target = a.data.target;
    // If the given attestation is not from a beacon block message, we have to check the target epoch scope.
    if (!including_block)
    {
      // Attestations must be from the current or previous epoch
      const uint64_t epoch = current_epoch();
      // If attestation target is from a future epoch, delay consideration until the epoch arrives
      if (target.epoch > epoch)
      {
        err = "the vote's target epoch has not started";
        return vote_result::later;
      }
      if (target.epoch + 1 < epoch)
      {
        err = "the vote's target epoch is before the previous epoch";
        return vote_result::stale;
      }
    }
    // Check that the epoch number and slot number are matching
    if (target.epoch != m_config.epoch_at_slot(a.data.slot))
    {
      err = "the vote's slot is not in its target epoch";
      return vote_result::invalid;
    }
    // Attestation target must be for a known block. If target block is unknown, delay consideration until block is found
    // Attestations must be for a known block. If block is unknown, delay consideration until the block is found
    const auto voted = m_nodes.find(a.data.beacon_block_root);
    if (!m_nodes.count(target.root) || voted == m_nodes.end())
    {
      // a block before the final checkpoint is never found again
      err = "the vote names a block that is not known";
      return target.epoch < m_finalized_checkpoint.epoch ? vote_result::stale : vote_result::later;
    }
    // Attestations must not be for blocks in the future. If not, the attestation should not be considered
    if (voted->second.slot > a.data.slot)
    {
      err = "the vote names a block from a later slot than its own";
      return vote_result::invalid;
    }
    // LMD vote must be consistent with FFG vote target
    if (target.root != get_checkpoint_block(a.data.beacon_block_root, target.epoch))
    {
      err = "the vote's target is not on the chain of the block it names";
      return vote_result::invalid;
    }
    // Attestations can only affect the fork choice of subsequent slots.
    // Delay consideration in the fork choice until their slot is in the past.
    if (current_slot() < a.data.slot + 1)
    {
      err = "the vote's slot is not over";
      return vote_result::later;
    }

    // Get state at the `target` to fully validate attestation (or what else says the same of the
    // vote's committee and its keys, see get_vote_context)
    vote_context context;
    if (!get_vote_context(a.data.beacon_block_root, target, context))
    {
      err = "no committees for the vote's target";
      return vote_result::invalid;
    }
    std::vector<uint64_t> indices;
    if (!get_attesting_indices(*context.committees, a, indices))
    {
      err = "the vote's bits do not fit the committee of its slot";
      return vote_result::invalid;
    }
    // A block that has the target in its own chain was checked with the same committee, the same
    // public keys and the same signed text
    const bool verified_with_block = including_block && get_checkpoint_block(*including_block, target.epoch) == target.root;
    indexed_attestation indexed;
    indexed.attesting_indices = indices;
    indexed.data = a.data;
    indexed.signature = a.signature;
    if (!is_valid_indexed_attestation(*context.keys, indexed, m_config, !verified_with_block && !signature_checked))
    {
      err = "the vote's signature is not valid";
      return vote_result::invalid;
    }

    // update_latest_messages
    for (uint64_t index: indices)
    {
      if (!m_equivocating_indices.empty() && m_equivocating_indices.count(index))
        continue;
      if (index >= m_latest_messages.size())
        m_latest_messages.resize(index + 1);
      latest_message &m = m_latest_messages[index];
      if (!m.set || target.epoch > m.epoch)
      {
        m.set = true;
        m.epoch = target.epoch;
        m.root = a.data.beacon_block_root;
      }
    }
    if (attesting_indices)
      attesting_indices->swap(indices);
    return vote_result::accepted;
  }

  bool fork_choice::on_attester_slashing(const attester_slashing &as, bool verify_signatures, std::string &err)
  {
    const indexed_attestation &attestation_1 = as.attestation_1;
    const indexed_attestation &attestation_2 = as.attestation_2;
    POS_CHECK(is_slashable_attestation_data(attestation_1.data, attestation_2.data), "the two votes do not contradict each other");
    const std::shared_ptr<const state> s = get_state(m_justified_checkpoint.root);
    POS_CHECK(s, "no state for the justified checkpoint");
    POS_CHECK(is_valid_indexed_attestation(*s, attestation_1, m_config, verify_signatures), "the first vote is not valid");
    POS_CHECK(is_valid_indexed_attestation(*s, attestation_2, m_config, verify_signatures), "the second vote is not valid");
    std::vector<uint64_t> indices;
    std::set_intersection(attestation_1.attesting_indices.begin(), attestation_1.attesting_indices.end(),
        attestation_2.attesting_indices.begin(), attestation_2.attesting_indices.end(), std::back_inserter(indices));
    for (uint64_t index: indices)
      m_equivocating_indices.insert(index);
    return true;
  }

  std::vector<crypto::hash> fork_choice::get_block_roots() const
  {
    std::vector<crypto::hash> roots;
    roots.reserve(m_nodes.size());
    for (const node *n: sorted_nodes())
      roots.push_back(n->root);
    return roots;
  }

  // What the store would hold if only the blocks that it has now had ever arrived: the newest
  // checkpoints of their states and, for blocks of epochs that are over, of their pulled up states.
  void fork_choice::recompute_checkpoints()
  {
    checkpoint learned[4];
    learned_checkpoints(sorted_nodes(), m_config, current_epoch(), m_base_checkpoint, NULL, learned);
    m_justified_checkpoint = learned[0];
    m_finalized_checkpoint = learned[1];
    m_unrealized_justified_checkpoint = learned[2];
    m_unrealized_finalized_checkpoint = learned[3];
  }

  std::vector<crypto::hash> fork_choice::remove_block(const crypto::hash &root)
  {
    std::vector<crypto::hash> removed;
    // (a block that breaks a rule has no place that its votes could count from)
    m_let_go.erase(root);
    if (!m_nodes.count(root) || root == m_base_checkpoint.root)
    {
      clean_let_go();
      return removed;
    }
    std::unordered_set<crypto::hash> doomed;
    doomed.insert(root);
    for (const node *n: sorted_nodes())
      if (doomed.count(n->parent_root))
        doomed.insert(n->root);
    for (const crypto::hash &r: doomed)
    {
      m_nodes.erase(r);
      removed.push_back(r);
    }
    clean_worked_out();
    if (doomed.count(m_proposer_boost_root))
      m_proposer_boost_root = crypto::null_hash;
    clean_let_go();
    recompute_checkpoints();
    return removed;
  }

  // Forgets the place of every block that was let go of once the block below it is neither there
  // nor remembered itself. To be called after blocks were taken out.
  void fork_choice::clean_let_go()
  {
    for (bool changed = true; changed; )
    {
      changed = false;
      for (auto it = m_let_go.begin(); it != m_let_go.end(); )
      {
        if (!m_nodes.count(it->second.parent_root) && !m_let_go.count(it->second.parent_root))
        {
          it = m_let_go.erase(it);
          changed = true;
        }
        else
          ++it;
      }
    }
    // (nor does a boost stay with a block that is neither there nor remembered)
    if (m_proposer_boost_root != crypto::null_hash && !m_nodes.count(m_proposer_boost_root) && !m_let_go.count(m_proposer_boost_root))
      m_proposer_boost_root = crypto::null_hash;
  }

  bool fork_choice::evict_block(const crypto::hash &root)
  {
    if (!m_nodes.count(root) || has_children(root))
      return false;
    // the store's checkpoints keep their blocks: the choice of the head starts from one of them
    if (root == m_base_checkpoint.root || root == m_justified_checkpoint.root || root == m_finalized_checkpoint.root
        || root == m_unrealized_justified_checkpoint.root || root == m_unrealized_finalized_checkpoint.root)
      return false;
    // Nor the only block that one of the store's checkpoints is known from. What the store learned
    // is never lost by letting a block go: when a block is taken out later for breaking a rule
    // (remove_block), the checkpoints are worked out again from the blocks that are there, and
    // that has to give what they were, less only what the block that is taken out had brought.
    {
      const std::vector<const node*> sorted = sorted_nodes();
      checkpoint with[4], without[4];
      learned_checkpoints(sorted, m_config, current_epoch(), m_base_checkpoint, NULL, with);
      learned_checkpoints(sorted, m_config, current_epoch(), m_base_checkpoint, &root, without);
      for (size_t i = 0; i < 4; ++i)
        if (!(with[i] == without[i]))
          return false;
    }
    // The votes for the block go on counting for the blocks below it, and so does the boost of
    // its slot if it has that: letting a block go takes no weight from the chain that it stood
    // on. Of more such blocks than there is room for, the oldest are forgotten for good.
    {
      const node &n = m_nodes.find(root)->second;
      let_go_block gone;
      gone.parent_root = n.parent_root;
      gone.slot = n.slot;
      while (m_let_go.size() >= MAX_LET_GO_BLOCKS)
      {
        auto oldest = m_let_go.begin();
        for (auto it = m_let_go.begin(); it != m_let_go.end(); ++it)
          if (it->second.slot < oldest->second.slot)
            oldest = it;
        m_let_go.erase(oldest);
      }
      m_let_go[root] = gone;
    }
    m_nodes.erase(root);
    clean_worked_out();
    return true;
  }

  std::vector<crypto::hash> fork_choice::prune()
  {
    std::vector<crypto::hash> removed;
    if (m_finalized_checkpoint == m_base_checkpoint || !m_nodes.count(m_finalized_checkpoint.root))
      return removed;
    std::unordered_set<crypto::hash> kept;
    kept.insert(m_finalized_checkpoint.root);
    for (const node *n: sorted_nodes())
    {
      if (kept.count(n->parent_root))
        kept.insert(n->root);
      else if (n->root != m_finalized_checkpoint.root)
        removed.push_back(n->root);
    }
    for (const crypto::hash &r: removed)
      m_nodes.erase(r);
    clean_worked_out();
    // (also takes the boost from a block that is gone now)
    clean_let_go();
    m_base_checkpoint = m_finalized_checkpoint;
    return removed;
  }
}
