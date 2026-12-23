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
#include <set>
#include <utility>

#include "pos_chain.h"
#include "cryptonote_config.h"
#include "misc_log_ex.h"
#include "string_tools.h"

#undef XCASH_DEFAULT_LOG_CATEGORY
#define XCASH_DEFAULT_LOG_CATEGORY "pos"

namespace cryptonote
{
  namespace
  {
    // limits on what is kept in memory for the network's sake; none of them is a rule of the chain
    const size_t MAX_PENDING_VOTES = 16384;
    const uint64_t VOTE_RECORD_EPOCHS = 16;         // how far back contradicting votes are looked for
    const size_t PROPOSAL_RECORD_SLOTS = 1024;
    const size_t MAX_POOLED_EXITS = 4096;
    const size_t MAX_POOLED_SLASHINGS = 256;

    pos::block_info make_block_info(const block &b, const crypto::hash &id)
    {
      pos::block_info info;
      info.slot = b.pos_slot;
      info.proposer_index = b.pos_proposer_index;
      info.parent_root = b.prev_id;
      info.root = id;
      info.state_root = b.pos_state_root;
      info.body = &b.pos_body;
      info.signature = b.pos_signature;
      return info;
    }

    // the validators that both votes name
    std::vector<uint64_t> common_indices(const pos::indexed_attestation &a, const pos::indexed_attestation &b)
    {
      std::vector<uint64_t> indices;
      std::set_intersection(a.attesting_indices.begin(), a.attesting_indices.end(), b.attesting_indices.begin(), b.attesting_indices.end(), std::back_inserter(indices));
      return indices;
    }
  }
  //------------------------------------------------------------------
  pos_chain::pos_chain():
    m_config(pos::mainnet_config()),
    m_started(false),
    m_old_validators(0),
    m_last_tick_slot(0),
    m_last_clean_epoch(0),
    m_slot_state_block(crypto::null_hash),
    m_slot_state_slot(0)
  {
  }
  //------------------------------------------------------------------
  bool pos_chain::set_config(const pos::config &c, std::string &err)
  {
    if (!pos::check_config(c, err))
      return false;
    m_config = c;
    reset();
    return true;
  }
  //------------------------------------------------------------------
  void pos_chain::reset()
  {
    m_started = false;
    m_anchor = anchor_info();
    m_old_deposits.clear();
    m_old_validators = 0;
    m_fc.reset();
    m_prepared.clear();
    m_meta.clear();
    m_replay_state.reset();
    m_replay.clear();
    m_last_tick_slot = 0;
    m_last_clean_epoch = 0;
    m_pending_votes.clear();
    m_votes.clear();
    m_proposals.clear();
    m_vote_pool.clear();
    m_exit_pool.clear();
    m_proposer_slashing_pool.clear();
    m_attester_slashing_pool.clear();
    m_new_proposer_slashings.clear();
    m_new_attester_slashings.clear();
    m_slot_state.reset();
    m_slot_state_block = crypto::null_hash;
    m_slot_state_slot = 0;
  }
  //------------------------------------------------------------------
  bool pos_chain::on_old_block_added(uint64_t height, const crypto::hash &id, uint64_t timestamp, uint64_t supply, const std::vector<pos::deposit> &deposits, uint64_t now_ms)
  {
    if (!enabled() || m_started || height < m_config.deposit_start_height)
      return false;

    for (const pos::deposit &d: deposits)
      m_old_deposits.push_back(std::make_pair(height, d));
    if (!deposits.empty())
    {
      std::vector<pos::deposit> all;
      all.reserve(m_old_deposits.size());
      for (const auto &d: m_old_deposits)
        all.push_back(d.second);
      m_old_validators = pos::count_genesis_validators(all, m_config);
      MINFO("Proof of stake: " << deposits.size() << " deposit(s) in block " << height << ", " << m_old_validators << " of "
          << m_config.min_genesis_active_validator_count << " validators with a full stake");
    }
    if (m_old_validators < m_config.min_genesis_active_validator_count)
      return false;

    m_anchor.height = height;
    m_anchor.id = id;
    m_anchor.timestamp = timestamp;
    m_anchor.supply = supply;
    try
    {
      start(now_ms);
    }
    catch (const std::exception &e)
    {
      MERROR("Proof of stake could not start at block " << height << ": " << e.what());
      m_fc.reset();
      m_anchor = anchor_info();
      return false;
    }
    MGINFO_GREEN("Proof of stake starts: block " << height << " <" << id << "> is the last block of the old kind, " << m_old_validators << " validators");
    return true;
  }
  //------------------------------------------------------------------
  void pos_chain::start(uint64_t now_ms)
  {
    std::vector<pos::deposit> all;
    all.reserve(m_old_deposits.size());
    for (const auto &d: m_old_deposits)
      all.push_back(d.second);
    const std::shared_ptr<const pos::state> genesis = std::make_shared<pos::state>(pos::initialize_state(m_anchor.id, m_anchor.timestamp, m_anchor.supply, all, m_config));
    m_fc.reset(new pos::fork_choice(m_config));
    m_fc->init(m_anchor.id, genesis, now_ms);
    m_started = true;
    m_last_tick_slot = m_fc->current_slot();
    m_last_clean_epoch = m_fc->current_epoch();
  }
  //------------------------------------------------------------------
  bool pos_chain::on_block_removed(uint64_t height)
  {
    if (!enabled())
      return false;
    // a proof of stake block that leaves the main chain stays a block that the fork choice knows
    if (m_started && height > m_anchor.height)
      return false;

    const bool was_anchor = m_started;
    if (was_anchor)
    {
      MGINFO("Proof of stake: its first block's parent, block " << m_anchor.height << ", has left the chain. Proof of stake has not started any more.");
      const std::vector<std::pair<uint64_t, pos::deposit>> deposits = m_old_deposits;
      reset();
      m_old_deposits = deposits;
    }
    bool changed = was_anchor;
    while (!m_old_deposits.empty() && m_old_deposits.back().first >= height)
    {
      m_old_deposits.pop_back();
      changed = true;
    }
    if (changed)
    {
      std::vector<pos::deposit> all;
      all.reserve(m_old_deposits.size());
      for (const auto &d: m_old_deposits)
        all.push_back(d.second);
      m_old_validators = pos::count_genesis_validators(all, m_config);
    }
    return was_anchor;
  }
  //------------------------------------------------------------------
  bool pos_chain::replay_block(const block &b, const crypto::hash &id, std::string &err)
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return false;
    }
    if (!m_replay_state)
    {
      m_replay_state = m_fc->get_state(m_anchor.id);
      m_replay.clear();
      if (!m_replay_state)
      {
        err = "the state of the start of proof of stake is not there";
        return false;
      }
    }

    replayed_block r;
    r.id = id;
    r.meta.slot = b.pos_slot;
    r.meta.proposer_index = b.pos_proposer_index;
    r.meta.parent = b.prev_id;
    std::shared_ptr<pos::state> s = std::make_shared<pos::state>(*m_replay_state);
    const pos::block_info info = make_block_info(b, id);
    if (!pos::state_transition(*s, info, m_config, false, &r.meta.withdrawals, err))
      return false;
    // signatures are not checked again, but the outcome is: it tells if the rules are still the ones that the block was made under
    if (b.pos_state_root != pos::state_root_for_block(*s))
    {
      err = "the block's state root is not the root of the state after the block";
      return false;
    }
    r.meta.proposer_address = s->validators()[b.pos_proposer_index].withdrawal;
    r.state = s;
    r.signature = b.pos_signature;
    r.attestations = b.pos_body.attestations;
    r.attester_slashings = b.pos_body.attester_slashings;
    const bool final_changed = s->finalized_checkpoint != m_replay_state->finalized_checkpoint;
    m_replay_state = s;
    m_replay.push_back(std::move(r));

    // only the blocks from the newest final checkpoint on are needed in the end
    if (final_changed && s->finalized_checkpoint.epoch > pos::GENESIS_EPOCH)
    {
      for (size_t i = m_replay.size(); i-- > 0; )
      {
        if (m_replay[i].id == s->finalized_checkpoint.root)
        {
          m_replay.erase(m_replay.begin(), m_replay.begin() + i);
          break;
        }
      }
    }
    return true;
  }
  //------------------------------------------------------------------
  bool pos_chain::replay_done(uint64_t now_ms, std::string &err)
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return false;
    }
    if (!m_replay_state)
    {
      // no proof of stake block yet: the fork choice stands at the start
      on_tick(now_ms);
      return true;
    }

    // The fork choice starts again from the final checkpoint of the newest block: the block of
    // that checkpoint, with its state moved to the start of the checkpoint's epoch.
    const pos::checkpoint final_checkpoint = m_replay_state->finalized_checkpoint;
    std::shared_ptr<const pos::state> base_state;
    crypto::hash base_root;
    size_t first = 0;
    if (final_checkpoint.epoch > pos::GENESIS_EPOCH && !m_replay.empty() && m_replay.front().id == final_checkpoint.root)
    {
      base_root = m_replay.front().id;
      base_state = m_replay.front().state;
      first = 1;
    }
    else
    {
      // the first epoch, or a final checkpoint whose block is the one that proof of stake started from
      if (final_checkpoint.epoch > pos::GENESIS_EPOCH && final_checkpoint.root != m_anchor.id)
      {
        err = "the block of the final checkpoint is not among the blocks of the chain";
        return false;
      }
      base_root = m_anchor.id;
      base_state = m_fc->get_state(m_anchor.id);
    }
    if (!base_state)
    {
      err = "the state of the final checkpoint is not there";
      return false;
    }
    const uint64_t checkpoint_slot = m_config.start_slot_at_epoch(final_checkpoint.epoch);
    if (base_state->slot < checkpoint_slot)
    {
      std::shared_ptr<pos::state> moved = std::make_shared<pos::state>(*base_state);
      if (!pos::process_slots(*moved, checkpoint_slot, m_config, err))
        return false;
      base_state = moved;
    }

    std::deque<replayed_block> replayed;
    replayed.swap(m_replay);
    m_replay_state.reset();
    m_meta.clear();
    m_prepared.clear();
    m_fc.reset(new pos::fork_choice(m_config));
    m_fc->init(base_root, base_state, now_ms);
    for (size_t i = first; i < replayed.size(); ++i)
    {
      const replayed_block &r = replayed[i];
      if (!m_fc->on_block(r.id, r.meta.parent, r.meta.slot, r.state, err))
      {
        err = "block " + epee::string_tools::pod_to_hex(r.id) + ": " + err;
        return false;
      }
      m_meta[r.id] = r.meta;
    }
    // the votes that the blocks carry. The blocks and votes are also what a second block of a
    // proposer for a slot, or a second vote of a validator, is told by when it comes later
    for (size_t i = first; i < replayed.size(); ++i)
    {
      const replayed_block &r = replayed[i];
      note_proposal(r.meta.slot, r.meta.proposer_index, r.id, r.signature);
      for (const pos::attestation &a: r.attestations)
      {
        std::vector<uint64_t> indices;
        if (pos::get_attesting_indices(*r.state, a, m_config, indices))
          note_votes(a.data, indices, a.signature);
        std::string e;
        if (m_fc->on_attestation(a, &r.id, e) == pos::fork_choice::vote_result::later)
        {
          pending_vote v;
          v.a = a;
          v.from_block = true;
          v.block = r.id;
          v.checked = false;
          queue_vote(v);
        }
      }
      for (const pos::attester_slashing &as: r.attester_slashings)
      {
        std::string e;
        m_fc->on_attester_slashing(as, false, e);
      }
    }
    m_last_tick_slot = m_fc->current_slot();
    m_last_clean_epoch = m_fc->current_epoch();
    return true;
  }
  //------------------------------------------------------------------
  void pos_chain::on_tick(uint64_t now_ms)
  {
    if (!m_started)
      return;
    m_fc->on_tick(now_ms);
    const uint64_t slot = m_fc->current_slot();
    if (slot == m_last_tick_slot)
      return;
    m_last_tick_slot = slot;
    // votes count from the slot after their own
    retry_pending_votes();
    const uint64_t epoch = m_config.epoch_at_slot(slot);
    if (epoch != m_last_clean_epoch)
    {
      m_last_clean_epoch = epoch;
      clean_pools();
    }
  }
  //------------------------------------------------------------------
  pos_chain::block_result pos_chain::prepare_block(const block &b, const crypto::hash &id, uint64_t now_ms, std::string &err)
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return block_result::error;
    }
    if (b.major_version < HF_VERSION_ETH_POS)
    {
      err = "not a proof of stake block";
      return block_result::invalid;
    }
    on_tick(now_ms);

    const pos::fork_choice::node *parent = m_fc->get_node(b.prev_id);
    if (!parent)
    {
      err = "the parent block is not known";
      return block_result::orphan;
    }

    // the block's place in time
    const uint64_t slot = b.pos_slot;
    if (slot <= parent->slot)
    {
      err = "the block's slot is not after the slot of its parent";
      return block_result::invalid;
    }
    const uint64_t genesis_time = parent->post_state->genesis_time;
    if (slot > (UINT64_MAX / 1000 - genesis_time) / m_config.seconds_per_slot)
    {
      err = "the block's slot is out of range";
      return block_result::invalid;
    }
    if (b.timestamp != genesis_time + slot * m_config.seconds_per_slot)
    {
      err = "the block's timestamp is not the start of its slot";
      return block_result::invalid;
    }
    const uint64_t slot_start_ms = m_fc->slot_start_ms(slot);
    if (slot_start_ms > now_ms + m_config.maximum_clock_disparity_ms)
    {
      err = "the block's slot has not started";
      return block_result::future;
    }
    // a block that is early by less than clocks may differ is taken as arriving at the start of its slot
    if (slot_start_ms > m_fc->time_ms())
      on_tick(slot_start_ms);
    if (!m_fc->check_block(b.prev_id, slot, err))
      return block_result::invalid;

    // the validators' state at the block's slot
    std::shared_ptr<pos::state> s = std::make_shared<pos::state>(*parent->post_state);
    if (!pos::process_slots(*s, slot, m_config, err))
      return block_result::invalid;

    // The proposer's signature comes before everything else of the block: the block id does not
    // cover it, so a block with a wrong signature may be a changed copy of a good block.
    if (b.pos_proposer_index >= s->validators().size())
    {
      err = "the proposer index is not a validator";
      return block_result::invalid;
    }
    pos::block_proposal proposal;
    proposal.slot = slot;
    proposal.proposer_index = b.pos_proposer_index;
    proposal.block_root = id;
    if (!pos::bls::verify(s->validators()[b.pos_proposer_index].pubkey, pos::block_signing_root(proposal, m_config, s->genesis_root), b.pos_signature))
    {
      err = "the block is not signed by the proposer that it names";
      return block_result::bad_signature;
    }
    note_proposal(slot, b.pos_proposer_index, id, b.pos_signature);

    prepared_block p;
    p.meta.slot = slot;
    p.meta.proposer_index = b.pos_proposer_index;
    p.meta.parent = b.prev_id;
    const pos::block_info info = make_block_info(b, id);
    if (!pos::process_block(*s, info, m_config, true, &p.meta.withdrawals, err))
      return block_result::invalid;
    if (b.pos_state_root != pos::state_root_for_block(*s))
    {
      err = "the block's state root is not the root of the state after the block";
      return block_result::invalid;
    }
    p.meta.proposer_address = s->validators()[b.pos_proposer_index].withdrawal;
    p.state = s;
    m_prepared[id] = std::move(p);
    return block_result::ok;
  }
  //------------------------------------------------------------------
  void pos_chain::discard_block(const crypto::hash &id)
  {
    m_prepared.erase(id);
  }
  //------------------------------------------------------------------
  bool pos_chain::accept_block(const block &b, const crypto::hash &id, std::string &err)
  {
    const auto it = m_prepared.find(id);
    if (it == m_prepared.end())
    {
      err = "the block was not checked";
      return false;
    }
    const prepared_block p = std::move(it->second);
    m_prepared.erase(it);
    if (!m_fc->on_block(id, p.meta.parent, p.meta.slot, p.state, err))
      return false;
    m_meta[id] = p.meta;

    // the votes and proofs that the block carries count like those that come over the network
    for (const pos::attestation &a: b.pos_body.attestations)
    {
      std::vector<uint64_t> indices;
      if (pos::get_attesting_indices(*p.state, a, m_config, indices))
        note_votes(a.data, indices, a.signature);
      std::string e;
      if (m_fc->on_attestation(a, &id, e) == pos::fork_choice::vote_result::later)
      {
        pending_vote v;
        v.a = a;
        v.from_block = true;
        v.block = id;
        v.checked = false;
        queue_vote(v);
      }
    }
    for (const pos::attester_slashing &as: b.pos_body.attester_slashings)
    {
      std::string e;
      m_fc->on_attester_slashing(as, false, e);
    }
    // votes that waited for this block
    retry_pending_votes();
    return true;
  }
  //------------------------------------------------------------------
  const pos_chain::block_meta *pos_chain::get_block_meta(const crypto::hash &id) const
  {
    const auto p = m_prepared.find(id);
    if (p != m_prepared.end())
      return &p->second.meta;
    const auto m = m_meta.find(id);
    if (m != m_meta.end())
      return &m->second;
    return NULL;
  }
  //------------------------------------------------------------------
  crypto::hash pos_chain::get_head() const
  {
    if (!m_started)
      return crypto::null_hash;
    return m_fc->get_head();
  }
  //------------------------------------------------------------------
  std::vector<crypto::hash> pos_chain::forget_block(const crypto::hash &id)
  {
    std::vector<crypto::hash> removed;
    if (!m_started)
      return removed;
    removed = m_fc->remove_block(id);
    for (const crypto::hash &h: removed)
      m_meta.erase(h);
    m_slot_state.reset();
    return removed;
  }
  //------------------------------------------------------------------
  std::vector<crypto::hash> pos_chain::prune()
  {
    std::vector<crypto::hash> removed;
    if (!m_started)
      return removed;
    removed = m_fc->prune();
    for (const crypto::hash &h: removed)
      m_meta.erase(h);
    return removed;
  }
  //------------------------------------------------------------------
  void pos_chain::queue_vote(const pending_vote &v)
  {
    m_pending_votes.push_back(v);
    while (m_pending_votes.size() > MAX_PENDING_VOTES)
      m_pending_votes.pop_front();
  }
  //------------------------------------------------------------------
  void pos_chain::retry_pending_votes()
  {
    const size_t count = m_pending_votes.size();
    for (size_t i = 0; i < count; ++i)
    {
      pending_vote v = std::move(m_pending_votes.front());
      m_pending_votes.pop_front();
      std::string e;
      if (m_fc->on_attestation(v.a, v.from_block ? &v.block : NULL, e, NULL, v.checked) == pos::fork_choice::vote_result::later)
        m_pending_votes.push_back(std::move(v));
    }
  }
  //------------------------------------------------------------------
  bool pos_chain::is_first_proposal(uint64_t slot, uint64_t proposer_index, const crypto::hash &id) const
  {
    const auto s = m_proposals.find(slot);
    if (s == m_proposals.end())
      return false;
    const auto p = s->second.find(proposer_index);
    return p != s->second.end() && p->second.id == id;
  }
  //------------------------------------------------------------------
  bool pos_chain::has_other_proposal(uint64_t slot, uint64_t proposer_index, const crypto::hash &id) const
  {
    const auto s = m_proposals.find(slot);
    if (s == m_proposals.end())
      return false;
    const auto p = s->second.find(proposer_index);
    return p != s->second.end() && p->second.id != id;
  }
  //------------------------------------------------------------------
  bool pos_chain::has_other_vote(uint64_t validator_index, const pos::attestation_data &data) const
  {
    const auto e = m_votes.find(data.target.epoch);
    if (e == m_votes.end() || validator_index >= e->second.first.size())
      return false;
    const evidence_ptr &first = e->second.first[validator_index];
    return first && !(first->data == data);
  }
  //------------------------------------------------------------------
  void pos_chain::note_proposal(uint64_t slot, uint64_t proposer_index, const crypto::hash &id, const pos::bls_signature &signature)
  {
    std::map<uint64_t, seen_proposal> &of_slot = m_proposals[slot];
    const auto it = of_slot.find(proposer_index);
    if (it == of_slot.end())
    {
      seen_proposal p;
      p.id = id;
      p.signature = signature;
      of_slot[proposer_index] = p;
      while (m_proposals.size() > PROPOSAL_RECORD_SLOTS)
        m_proposals.erase(m_proposals.begin());
      return;
    }
    if (it->second.id == id)
      return;

    // two blocks of one proposer for one slot
    pos::proposer_slashing ps;
    ps.signed_header_1.message.slot = slot;
    ps.signed_header_1.message.proposer_index = proposer_index;
    ps.signed_header_1.message.block_root = it->second.id;
    ps.signed_header_1.signature = it->second.signature;
    ps.signed_header_2.message.slot = slot;
    ps.signed_header_2.message.proposer_index = proposer_index;
    ps.signed_header_2.message.block_root = id;
    ps.signed_header_2.signature = signature;
    if (pool_proposer_slashing(ps, true))
      MWARNING("Proof of stake: validator " << proposer_index << " signed two blocks for slot " << slot << ": <" << it->second.id << "> and <" << id << ">");
  }
  //------------------------------------------------------------------
  void pos_chain::note_votes(const pos::attestation_data &data, const std::vector<uint64_t> &indices, const pos::bls_signature &signature)
  {
    if (indices.empty())
      return;
    const uint64_t epoch = m_fc->current_epoch();
    const uint64_t target_epoch = data.target.epoch;
    if (target_epoch + VOTE_RECORD_EPOCHS <= epoch || target_epoch > epoch + 1)
      return;

    evidence_ptr evidence;
    std::set<std::pair<const pos::indexed_attestation*, const pos::indexed_attestation*>> reported;
    const auto report = [this, &reported](const evidence_ptr &a, const evidence_ptr &b)
    {
      // the first of the two is the one that surrounds the other, if one does
      const bool forward = pos::is_slashable_attestation_data(a->data, b->data);
      if (!forward && !pos::is_slashable_attestation_data(b->data, a->data))
        return;
      const evidence_ptr &first = forward ? a : b, &second = forward ? b : a;
      if (!reported.insert(std::make_pair(first.get(), second.get())).second)
        return;
      pos::attester_slashing as;
      as.attestation_1 = *first;
      as.attestation_2 = *second;
      if (pool_attester_slashing(as, true))
        MWARNING("Proof of stake: " << common_indices(*first, *second).size() << " validator(s) signed two votes that contradict each other (target epochs "
            << first->data.target.epoch << " and " << second->data.target.epoch << ")");
    };

    epoch_votes &votes = m_votes[target_epoch];
    for (uint64_t index: indices)
    {
      if (votes.first.size() <= index)
        votes.first.resize(index + 1);
      evidence_ptr &first = votes.first[index];
      if (first && first->data == data)
        continue;
      const auto second = votes.second.find(index);
      if (second != votes.second.end() && second->second->data == data)
        continue;

      if (!evidence)
      {
        pos::indexed_attestation indexed;
        indexed.attesting_indices = indices;
        indexed.data = data;
        indexed.signature = signature;
        evidence = std::make_shared<pos::indexed_attestation>(std::move(indexed));
      }
      if (!first)
      {
        first = evidence;
      }
      else
      {
        // another vote for the same target epoch
        report(first, evidence);
        if (second == votes.second.end())
          votes.second[index] = evidence;
      }
      // votes for other target epochs that this one surrounds or that surround it
      for (const auto &other: m_votes)
      {
        if (other.first == target_epoch || index >= other.second.first.size())
          continue;
        const evidence_ptr &o = other.second.first[index];
        if (o)
          report(o, evidence);
      }
    }
  }
  //------------------------------------------------------------------
  void pos_chain::pool_vote(const pos::attestation &a)
  {
    const crypto::hash key = pos::hash_object(a.data);
    const auto it = m_vote_pool.find(key);
    if (it == m_vote_pool.end())
    {
      pooled_votes p;
      p.data = a.data;
      p.bits = a.aggregation_bits;
      p.signature = a.signature;
      m_vote_pool[key] = p;
      return;
    }
    pooled_votes &p = it->second;
    if (p.bits.count != a.aggregation_bits.count)
      return;
    // a signature can be added to the sum only for validators that the sum does not hold yet
    for (uint64_t i = 0; i < p.bits.count; ++i)
      if (a.aggregation_bits.get(i) && p.bits.get(i))
        return;
    std::vector<pos::bls_signature> signatures;
    signatures.push_back(p.signature);
    signatures.push_back(a.signature);
    pos::bls_signature sum;
    if (!pos::bls::aggregate_signatures(signatures, sum))
      return;
    for (uint64_t i = 0; i < p.bits.count; ++i)
      if (a.aggregation_bits.get(i))
        p.bits.set(i);
    p.signature = sum;
  }
  //------------------------------------------------------------------
  std::shared_ptr<const pos::state> pos_chain::head_state() const
  {
    if (!m_started)
      return NULL;
    const crypto::hash head = m_fc->get_head();
    const pos::fork_choice::node *n = m_fc->get_node(head);
    if (!n)
      return NULL;
    std::string err;
    return get_state_at_slot(head, std::max(n->slot, m_fc->current_slot()), err);
  }
  //------------------------------------------------------------------
  pos_chain::message_result pos_chain::add_attestation(const pos::attestation &a, uint64_t now_ms, std::string &err)
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return message_result::stale;
    }
    on_tick(now_ms);

    // over the network votes travel one validator at a time; blocks carry the sums
    if (a.aggregation_bits.popcount() != 1)
    {
      err = "not the vote of one validator";
      return message_result::invalid;
    }
    const pos::checkpoint &target = a.data.target;
    if (target.epoch != m_config.epoch_at_slot(a.data.slot))
    {
      err = "the vote's slot is not in its target epoch";
      return message_result::invalid;
    }
    if (a.data.slot > m_fc->current_slot())
    {
      // a validator votes during its slot, never before it
      err = "the vote's slot has not started";
      return message_result::stale;
    }
    if (target.epoch + 1 < m_fc->current_epoch())
    {
      err = "the vote's target epoch is before the previous epoch";
      return message_result::stale;
    }
    const pos::fork_choice::node *voted = m_fc->get_node(a.data.beacon_block_root);
    if (!voted || !m_fc->has_block(target.root))
    {
      // it may be for a block that is still on its way: kept without being checked, counted when the block is there
      err = "the vote names a block that is not known";
      if (target.epoch < m_fc->finalized_checkpoint().epoch)
        return message_result::stale;
      pending_vote v;
      v.a = a;
      v.from_block = false;
      v.block = crypto::null_hash;
      v.checked = false;
      queue_vote(v);
      return message_result::later;
    }
    if (voted->slot > a.data.slot)
    {
      err = "the vote names a block from a later slot than its own";
      return message_result::invalid;
    }
    if (target.root != m_fc->get_checkpoint_block(a.data.beacon_block_root, target.epoch))
    {
      err = "the vote's target is not on the chain of the block it names";
      return message_result::invalid;
    }
    const std::shared_ptr<const pos::state> target_state = m_fc->get_checkpoint_state(target);
    if (!target_state)
    {
      err = "no state for the vote's target";
      return message_result::invalid;
    }
    std::vector<uint64_t> indices;
    if (!pos::get_attesting_indices(*target_state, a, m_config, indices) || indices.size() != 1)
    {
      err = "the vote's bits do not fit the committee of its slot";
      return message_result::invalid;
    }

    // is it news? One vote of a validator for a target epoch is; a second one that differs is
    // too, because it proves an offence; more are not
    const uint64_t index = indices[0];
    const auto recorded = m_votes.find(target.epoch);
    if (recorded != m_votes.end())
    {
      const evidence_ptr first = index < recorded->second.first.size() ? recorded->second.first[index] : evidence_ptr();
      const auto second = recorded->second.second.find(index);
      if (first && (first->data == a.data || second != recorded->second.second.end()))
        return message_result::known;
    }

    pos::indexed_attestation indexed;
    indexed.attesting_indices = indices;
    indexed.data = a.data;
    indexed.signature = a.signature;
    if (!pos::is_valid_indexed_attestation(*target_state, indexed, m_config, true))
    {
      err = "the vote's signature is not valid";
      return message_result::invalid;
    }

    note_votes(a.data, indices, a.signature);
    pool_vote(a);
    // it counts from the slot after its own
    std::string e;
    if (m_fc->on_attestation(a, NULL, e, NULL, true) == pos::fork_choice::vote_result::later)
    {
      pending_vote v;
      v.a = a;
      v.from_block = false;
      v.block = crypto::null_hash;
      v.checked = true;
      queue_vote(v);
    }
    return message_result::accepted;
  }
  //------------------------------------------------------------------
  pos_chain::message_result pos_chain::add_voluntary_exit(const pos::signed_voluntary_exit &e, uint64_t now_ms, std::string &err)
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return message_result::stale;
    }
    on_tick(now_ms);
    if (m_exit_pool.count(e.message.validator_index))
      return message_result::known;
    const std::shared_ptr<const pos::state> s = head_state();
    if (!s)
    {
      err = "no state of the head of the chain";
      return message_result::invalid;
    }
    pos::state trial = *s;
    if (!pos::process_voluntary_exit(trial, e, m_config, true, err))
      return message_result::invalid;
    if (m_exit_pool.size() >= MAX_POOLED_EXITS)
    {
      err = "too many exits wait already";
      return message_result::later;
    }
    m_exit_pool[e.message.validator_index] = e;
    return message_result::accepted;
  }
  //------------------------------------------------------------------
  bool pos_chain::pool_proposer_slashing(const pos::proposer_slashing &ps, bool is_new_proof)
  {
    const uint64_t key = ps.signed_header_1.message.proposer_index;
    if (m_proposer_slashing_pool.count(key) || m_proposer_slashing_pool.size() >= MAX_POOLED_SLASHINGS)
      return false;
    const std::shared_ptr<const pos::state> s = head_state();
    if (!s)
      return false;
    pos::state trial = *s;
    std::string err;
    // a proof that this node made itself is made of two signatures that it has checked
    if (!pos::process_proposer_slashing(trial, ps, m_config, !is_new_proof, err))
      return false;
    m_proposer_slashing_pool[key] = ps;
    if (is_new_proof)
      m_new_proposer_slashings.push_back(ps);
    return true;
  }
  //------------------------------------------------------------------
  bool pos_chain::pool_attester_slashing(const pos::attester_slashing &as, bool is_new_proof)
  {
    const crypto::hash key = pos::hash_object(as);
    if (m_attester_slashing_pool.count(key) || m_attester_slashing_pool.size() >= MAX_POOLED_SLASHINGS)
      return false;
    const std::shared_ptr<const pos::state> s = head_state();
    if (!s)
      return false;
    // it has to name a validator that no proof in the pool names yet and that can still be slashed
    const std::vector<uint64_t> indices = common_indices(as.attestation_1, as.attestation_2);
    std::set<uint64_t> pooled;
    for (const auto &p: m_attester_slashing_pool)
      for (uint64_t index: common_indices(p.second.attestation_1, p.second.attestation_2))
        pooled.insert(index);
    const uint64_t epoch = s->current_epoch(m_config);
    bool news = false;
    for (uint64_t index: indices)
      if (!pooled.count(index) && index < s->validators().size() && s->validators()[index].is_slashable(epoch))
        news = true;
    if (!news)
      return false;
    pos::state trial = *s;
    std::string err;
    if (!pos::process_attester_slashing(trial, as, m_config, !is_new_proof, err))
      return false;
    m_attester_slashing_pool[key] = as;
    if (is_new_proof)
      m_new_attester_slashings.push_back(as);
    // From now on the votes of these validators do not count for the choice of the head, as with
    // a proof that comes in a block. (Its signatures are checked: just now, or when the votes came.)
    std::string e;
    m_fc->on_attester_slashing(as, false, e);
    return true;
  }
  //------------------------------------------------------------------
  pos_chain::message_result pos_chain::add_proposer_slashing(const pos::proposer_slashing &ps, uint64_t now_ms, std::string &err)
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return message_result::stale;
    }
    on_tick(now_ms);
    if (m_proposer_slashing_pool.count(ps.signed_header_1.message.proposer_index))
      return message_result::known;
    if (!pool_proposer_slashing(ps, false))
    {
      err = "the proof does not hold, or its validator cannot be slashed any more";
      return message_result::invalid;
    }
    return message_result::accepted;
  }
  //------------------------------------------------------------------
  pos_chain::message_result pos_chain::add_attester_slashing(const pos::attester_slashing &as, uint64_t now_ms, std::string &err)
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return message_result::stale;
    }
    on_tick(now_ms);
    if (m_attester_slashing_pool.count(pos::hash_object(as)))
      return message_result::known;
    if (!pool_attester_slashing(as, false))
    {
      err = "the proof does not hold, or names no validator that can still be slashed and is not named by a proof that waits already";
      return message_result::invalid;
    }
    return message_result::accepted;
  }
  //------------------------------------------------------------------
  void pos_chain::take_new_proofs(std::vector<pos::proposer_slashing> &proposer_slashings, std::vector<pos::attester_slashing> &attester_slashings)
  {
    proposer_slashings.clear();
    attester_slashings.clear();
    proposer_slashings.swap(m_new_proposer_slashings);
    attester_slashings.swap(m_new_attester_slashings);
  }
  //------------------------------------------------------------------
  void pos_chain::get_pool(std::vector<pos::attestation> &attestations, std::vector<pos::signed_voluntary_exit> &exits, std::vector<pos::proposer_slashing> &proposer_slashings, std::vector<pos::attester_slashing> &attester_slashings) const
  {
    attestations.clear();
    exits.clear();
    proposer_slashings.clear();
    attester_slashings.clear();
    for (const auto &p: m_vote_pool)
    {
      pos::attestation a;
      a.aggregation_bits = p.second.bits;
      a.data = p.second.data;
      a.signature = p.second.signature;
      attestations.push_back(a);
    }
    for (const auto &e: m_exit_pool)
      exits.push_back(e.second);
    for (const auto &p: m_proposer_slashing_pool)
      proposer_slashings.push_back(p.second);
    for (const auto &p: m_attester_slashing_pool)
      attester_slashings.push_back(p.second);
  }
  //------------------------------------------------------------------
  void pos_chain::clean_pools()
  {
    const uint64_t epoch = m_fc->current_epoch();
    // votes that no block can take any more
    for (auto it = m_vote_pool.begin(); it != m_vote_pool.end(); )
    {
      if (it->second.data.target.epoch + 1 < epoch)
        it = m_vote_pool.erase(it);
      else
        ++it;
    }
    while (!m_votes.empty() && m_votes.begin()->first + VOTE_RECORD_EPOCHS <= epoch)
      m_votes.erase(m_votes.begin());

    // exits and proofs that the head of the chain does not take any more: they are on the chain, or out of date
    const std::shared_ptr<const pos::state> s = head_state();
    if (!s)
      return;
    std::string err;
    for (auto it = m_exit_pool.begin(); it != m_exit_pool.end(); )
    {
      pos::state trial = *s;
      if (!pos::process_voluntary_exit(trial, it->second, m_config, false, err))
        it = m_exit_pool.erase(it);
      else
        ++it;
    }
    for (auto it = m_proposer_slashing_pool.begin(); it != m_proposer_slashing_pool.end(); )
    {
      pos::state trial = *s;
      if (!pos::process_proposer_slashing(trial, it->second, m_config, false, err))
        it = m_proposer_slashing_pool.erase(it);
      else
        ++it;
    }
    for (auto it = m_attester_slashing_pool.begin(); it != m_attester_slashing_pool.end(); )
    {
      pos::state trial = *s;
      if (!pos::process_attester_slashing(trial, it->second, m_config, false, err))
        it = m_attester_slashing_pool.erase(it);
      else
        ++it;
    }
  }
  //------------------------------------------------------------------
  std::shared_ptr<const pos::state> pos_chain::get_state_at_slot(const crypto::hash &block, uint64_t slot, std::string &err) const
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return NULL;
    }
    const std::shared_ptr<const pos::state> s = m_fc->get_state(block);
    if (!s)
    {
      err = "the block is not known";
      return NULL;
    }
    if (slot < s->slot)
    {
      err = "the slot is before the block";
      return NULL;
    }
    if (slot == s->slot)
      return s;
    if (m_slot_state && m_slot_state_block == block && m_slot_state_slot == slot)
      return m_slot_state;
    // (from where the last question about this block got to, if that was an earlier slot: after
    // many slots without a block the way from the block itself is long)
    const bool go_on = m_slot_state && m_slot_state_block == block && m_slot_state_slot < slot;
    std::shared_ptr<pos::state> moved = std::make_shared<pos::state>(go_on ? *m_slot_state : *s);
    if (!pos::process_slots(*moved, slot, m_config, err))
      return NULL;
    m_slot_state = moved;
    m_slot_state_block = block;
    m_slot_state_slot = slot;
    return moved;
  }
  //------------------------------------------------------------------
  bool pos_chain::make_attestation_data(uint64_t slot, pos::attestation_data &data, std::string &err) const
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return false;
    }
    const crypto::hash head = m_fc->get_head();
    const pos::fork_choice::node *n = m_fc->get_node(head);
    if (!n)
    {
      err = "the head of the chain is not known";
      return false;
    }
    if (n->slot > slot)
    {
      err = "the head of the chain is from a later slot";
      return false;
    }
    const std::shared_ptr<const pos::state> s = get_state_at_slot(head, slot, err);
    if (!s)
      return false;
    data.slot = slot;
    data.beacon_block_root = head;
    data.source = s->current_justified_checkpoint;
    data.target.epoch = m_config.epoch_at_slot(slot);
    // the block that the epoch starts from, on the head's chain
    const uint64_t start_slot = m_config.start_slot_at_epoch(data.target.epoch);
    if (start_slot >= n->slot)
    {
      data.target.root = head;
    }
    else if (!pos::get_block_root_at_slot(*s, start_slot, m_config, data.target.root))
    {
      err = "the block that the epoch starts from is not in the state any more";
      return false;
    }
    return true;
  }
  //------------------------------------------------------------------
  bool pos_chain::sign_block(const block &b, const crypto::hash &id, const pos::bls_secret_key &key, pos::bls_signature &signature) const
  {
    if (!m_started)
      return false;
    pos::block_proposal proposal;
    proposal.slot = b.pos_slot;
    proposal.proposer_index = b.pos_proposer_index;
    proposal.block_root = id;
    return pos::bls::sign(key, pos::block_signing_root(proposal, m_config, m_anchor.id), signature);
  }
  //------------------------------------------------------------------
  bool pos_chain::make_block_body(const crypto::hash &parent, uint64_t slot, const pos::bls_secret_key &proposer_key, const std::vector<pos::deposit> &deposits,
      uint64_t &proposer_index, pos::block_body &body, crypto::hash &state_root, block_meta &meta, std::string &err) const
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return false;
    }
    const pos::fork_choice::node *parent_node = m_fc->get_node(parent);
    if (!parent_node || parent_node->slot >= slot)
    {
      err = "the parent is not a known block of an earlier slot";
      return false;
    }
    const std::shared_ptr<const pos::state> base = get_state_at_slot(parent, slot, err);
    if (!base)
      return false;
    const pos::config &c = m_config;
    try
    {
      proposer_index = pos::get_beacon_proposer_index(*base, c);
      if (proposer_index >= base->validators().size())
      {
        err = "no validator is drawn for the slot";
        return false;
      }
      pos::bls_public_key pubkey;
      if (!pos::bls::secret_key_to_public_key(proposer_key, pubkey) || !(pubkey == base->validators()[proposer_index].pubkey))
      {
        err = "the slot is not this validator's";
        return false;
      }

      body = pos::block_body();
      if (!pos::bls::sign(proposer_key, pos::randao_signing_root(base->current_epoch(c), c, base->genesis_root), body.randao_reveal))
      {
        err = "failed to sign";
        return false;
      }
      pos::block_info info;
      info.slot = slot;
      info.proposer_index = proposer_index;
      info.parent_root = parent;
      info.body = &body;

      // the state as the block's votes, exits and proofs will find it: after the block's start
      pos::state work = *base;
      if (!pos::process_block(work, info, c, false, NULL, err))
        return false;

      // from the pools whatever the state takes, in the order in which a block's parts are applied
      std::string e;
      for (const auto &p: m_proposer_slashing_pool)
      {
        if (body.proposer_slashings.size() >= c.max_proposer_slashings)
          break;
        pos::state trial = work;
        if (!pos::process_proposer_slashing(trial, p.second, c, false, e))
          continue;
        work = std::move(trial);
        body.proposer_slashings.push_back(p.second);
      }
      for (const auto &p: m_attester_slashing_pool)
      {
        if (body.attester_slashings.size() >= c.max_attester_slashings)
          break;
        pos::state trial = work;
        if (!pos::process_attester_slashing(trial, p.second, c, false, e))
          continue;
        work = std::move(trial);
        body.attester_slashings.push_back(p.second);
      }

      // votes: the newest first, and only those that still earn somebody something
      std::vector<const pooled_votes*> candidates;
      for (const auto &p: m_vote_pool)
        if (p.second.data.slot + c.min_attestation_inclusion_delay <= slot)
          candidates.push_back(&p.second);
      std::sort(candidates.begin(), candidates.end(), [](const pooled_votes *a, const pooled_votes *b) {
        if (a->data.slot != b->data.slot)
          return a->data.slot > b->data.slot;
        const uint64_t ca = a->bits.popcount(), cb = b->bits.popcount();
        if (ca != cb)
          return ca > cb;
        return memcmp(a->signature.data, b->signature.data, sizeof(a->signature.data)) < 0;
      });
      for (const pooled_votes *p: candidates)
      {
        if (body.attestations.size() >= c.max_attestations)
          break;
        pos::attestation a;
        a.aggregation_bits = p->bits;
        a.data = p->data;
        a.signature = p->signature;
        pos::state trial = work;
        if (!pos::process_attestation(trial, a, c, false, e))
          continue;
        if (trial.current_epoch_participation == work.current_epoch_participation && trial.previous_epoch_participation == work.previous_epoch_participation)
          continue;
        work = std::move(trial);
        body.attestations.push_back(a);
      }

      if (deposits.size() > pos::MAX_DEPOSITS_PER_BLOCK)
      {
        err = "too many deposits";
        return false;
      }
      body.deposits = deposits;

      for (const auto &p: m_exit_pool)
      {
        if (body.voluntary_exits.size() >= c.max_voluntary_exits)
          break;
        pos::state trial = work;
        if (!pos::process_voluntary_exit(trial, p.second, c, false, e))
          continue;
        work = std::move(trial);
        body.voluntary_exits.push_back(p.second);
      }

      // the state after the whole block
      pos::state after = *base;
      meta.slot = slot;
      meta.proposer_index = proposer_index;
      meta.parent = parent;
      meta.proposer_address = base->validators()[proposer_index].withdrawal;
      meta.withdrawals.clear();
      if (!pos::process_block(after, info, c, false, &meta.withdrawals, err))
        return false;
      state_root = pos::state_root_for_block(after);
    }
    catch (const std::exception &ex)
    {
      err = ex.what();
      return false;
    }
    return true;
  }
}
