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
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_config.h"
#include "misc_log_ex.h"
#include "string_tools.h"

#undef RAPIDLY_DEFAULT_LOG_CATEGORY
#define RAPIDLY_DEFAULT_LOG_CATEGORY "pos"

namespace cryptonote
{
  namespace
  {
    // limits on what is kept in memory for the network's sake; none of them is a rule of the chain
    // (the votes that wait: for those that came before their block and for the others each)
    const size_t MAX_PENDING_VOTES = 16384;
    const size_t MAX_PENDING_VOTE_BYTES = 16 * 1024 * 1024;
    // How many of the waiting votes get their whole check, a signature each, in one go. The
    // chain's lock is held meanwhile; the rest follow a second later. A vote whose committee has
    // to be worked out (it names an old block, see take_vote) counts as more than one.
    const uint64_t PENDING_VOTE_CHECKS_PER_PASS = 512;
    const uint64_t PENDING_VOTE_RETRY_MS = 1000;
    const uint64_t VOTE_RECORD_EPOCHS = 16;         // how far back contradicting votes are looked for
    const size_t PROPOSAL_RECORD_SLOTS = 1024;
    // how long what validators have announced of their keys is kept after the keys' period (longer than votes and
    // proposals are looked at for offences), and how many different ones of a validator for one period
    const uint64_t ANNOUNCEMENT_RECORD_EPOCHS = 32;
    const size_t MAX_ANNOUNCEMENTS_PER_PERIOD = 4;
    // Some signatures can only be checked with what this node knows of their validator's keys, and a chain that it does
    // not know may have others: if one does not hold, that says nothing about who has sent it. So many of them are
    // checked in a slot, and no more: votes for blocks that are not known, and proofs that do not show the keys.
    const uint64_t DOUBTFUL_VOTE_CHECKS_PER_SLOT = 128;
    const uint64_t DOUBTFUL_PROOF_CHECKS_PER_SLOT = 16;
    const size_t MAX_POOLED_EXITS = 4096;
    const size_t MAX_POOLED_SLASHINGS = 256;
    // how many blocks of one proposer for one slot are kept (an honest proposer signs one)
    const size_t MAX_BLOCKS_PER_PROPOSAL = 4;
    // how many states after blocks of former final checkpoints are kept, see final_block_state()
    const size_t MAX_FINAL_STATES = 4;

    // whether a state is the one right after the block: not one of a later slot
    bool is_state_after(const std::shared_ptr<const pos::state> &s, const crypto::hash &block)
    {
      return s && s->latest_block_root == block && s->slot == s->latest_block_slot;
    }

    pos::block_info make_block_info(const block &b, const crypto::hash &id)
    {
      pos::block_info info;
      info.slot = b.pos_slot;
      info.proposer_index = b.pos_proposer_index;
      info.parent_root = b.prev_id;
      info.root = id;
      info.state_root = b.pos_state_root;
      info.history = b.pos_history;
      info.body = &b.pos_body;
      info.signature = b.pos_signature;
      return info;
    }
  }
  //------------------------------------------------------------------
  pos_chain::pos_chain():
    m_config(pos::mainnet_config()),
    m_start_parent_id(crypto::null_hash),
    m_started(false),
    m_old_validators(0),
    m_signed_block(crypto::null_hash),
    m_signed_block_signature(),
    m_signed_block_keys(),
    m_resets(0),
    m_now_ms(0),
    m_last_tick_slot(0),
    m_last_clean_epoch(0),
    m_block_counter(0),
    m_pending_bytes(0),
    m_early_bytes(0),
    m_max_early_votes(MAX_PENDING_VOTES),
    m_pending_ready(false),
    m_pending_retry_ms(0),
    m_vote_signature_checks(0),
    m_block_states_made(0),
    m_slot_state_block(crypto::null_hash),
    m_slot_state_slot(0),
    m_head_state_slot(0),
    m_head_states_made(0)
  {
  }
  //------------------------------------------------------------------
  bool pos_chain::set_config(const pos::config &c, std::string &err)
  {
    if (!pos::check_config(c, err))
      return false;
    m_config = c;
    m_known_paths.set_parameters(pos::vote_key_parameters(c));
    m_start_parent_id = crypto::null_hash;
    m_start_validators.clear();
    reset();
    return true;
  }
  //------------------------------------------------------------------
  bool pos_chain::set_start(const crypto::hash &parent_id, const std::vector<pos::deposit> &validators, std::string &err)
  {
    if (!m_config.named_start())
    {
      err = "the rules name no start height";
      return false;
    }
    // each entry has to make a validator of its own that is active from the start: a deposit of one
    // stake, signed by a key that no other entry has
    std::set<std::string> keys;
    for (size_t i = 0; i < validators.size(); ++i)
    {
      const pos::deposit &d = validators[i];
      if (d.amount != m_config.min_activation_balance || d.amount < m_config.min_deposit_amount || d.amount > m_config.max_deposit_amount)
      {
        err = "validator " + std::to_string(i + 1) + " does not have one stake";
        return false;
      }
      if (!crypto::check_key(d.withdrawal.spend) || !crypto::check_key(d.withdrawal.view))
      {
        err = "the payout address of validator " + std::to_string(i + 1) + " is not valid";
        return false;
      }
      if (!pos::is_valid_deposit_signature(d, m_config))
      {
        err = "validator " + std::to_string(i + 1) + ": the signature is not the key's signature for this payout address on this network";
        return false;
      }
      if (!keys.insert(std::string(reinterpret_cast<const char*>(d.pubkey.data), sizeof(d.pubkey.data))).second)
      {
        err = "validator " + std::to_string(i + 1) + " has the key of an earlier one";
        return false;
      }
    }
    if (validators.size() < m_config.min_genesis_active_validator_count)
    {
      err = "proof of stake needs " + std::to_string(m_config.min_genesis_active_validator_count) + " validators to start, and " + std::to_string(validators.size()) + " are named";
      return false;
    }
    if (validators.size() > m_config.max_supply / m_config.min_activation_balance)
    {
      err = "the stakes of the named validators are more coins than the rules allow";
      return false;
    }
    if (pos::count_genesis_validators(validators, m_config) != validators.size())
    {
      err = "not every named validator would be active from the start";
      return false;
    }
    m_start_parent_id = parent_id;
    m_start_validators = validators;
    reset();
    return true;
  }
  //------------------------------------------------------------------
  crypto::hash pos_chain::rules_hash() const
  {
    const crypto::hash rules = pos::config_hash(m_config);
    if (!m_config.named_start())
      return rules;
    std::string text(rules.data, sizeof(rules.data));
    text.append(m_start_parent_id.data, sizeof(m_start_parent_id.data));
    for (const pos::deposit &d: m_start_validators)
    {
      text.append(reinterpret_cast<const char*>(d.pubkey.data), sizeof(d.pubkey.data));
      text.append(reinterpret_cast<const char*>(&d.withdrawal.spend), sizeof(crypto::public_key));
      text.append(reinterpret_cast<const char*>(&d.withdrawal.view), sizeof(crypto::public_key));
      text.append(d.signature.data);
    }
    return crypto::cn_fast_hash(text.data(), text.size());
  }
  //------------------------------------------------------------------
  void pos_chain::reset()
  {
    ++m_resets;
    m_started = false;
    m_start_failure.clear();
    m_anchor = anchor_info();
    m_old_deposits.clear();
    m_old_validators = 0;
    m_fc.reset();
    m_prepared.clear();
    m_signed_block = crypto::null_hash;
    m_signed_block_signature = pos::hash_signature();
    m_signed_block_keys = pos::lms::node();
    m_meta.clear();
    m_replay_state.reset();
    m_replay.clear();
    m_final_states.clear();
    m_now_ms = 0;
    m_last_tick_slot = 0;
    m_last_clean_epoch = 0;
    m_block_counter = 0;
    m_pending_votes.clear();
    m_pending_bytes = 0;
    m_early_votes.clear();
    m_early_bytes = 0;
    m_early_voters.clear();
    m_pending_ready = false;
    m_pending_retry_ms = 0;
    m_late_votes.clear();
    m_votes.clear();
    m_proposals.clear();
    m_announced.clear();
    m_doubtful_votes = work_limit();
    m_doubtful_proofs = work_limit();
    m_vote_pool.clear();
    m_exit_pool.clear();
    m_proposer_slashing_pool.clear();
    m_attester_slashing_pool.clear();
    m_exit_kept.clear();
    m_proposer_slashing_kept.clear();
    m_attester_slashing_kept.clear();
    m_new_proposer_slashings.clear();
    m_new_attester_slashings.clear();
    m_joined.clear();
    m_slot_state.reset();
    m_slot_state_block = crypto::null_hash;
    m_slot_state_slot = 0;
    m_head_state.reset();
    m_head_state_slot = 0;
  }
  //------------------------------------------------------------------
  bool pos_chain::on_old_block_added(uint64_t height, const crypto::hash &id, uint64_t timestamp, uint64_t supply, const std::vector<pos::deposit> &deposits, uint64_t now_ms)
  {
    if (!enabled() || m_started)
      return false;
    if (m_config.named_start())
    {
      // the start that the network names: this block is the anchor, or proof of stake does not start
      if (height + 1 != m_config.start_height)
        return false;
      m_start_failure.clear();
      // (set_start() has seen to it that this is no more than the rules' largest count of coins)
      const uint64_t stakes = m_start_validators.size() * m_config.min_activation_balance;
      if (m_start_validators.size() < m_config.min_genesis_active_validator_count)
        m_start_failure = "no validators are named for the start";
      else if (m_start_parent_id != crypto::null_hash && id != m_start_parent_id)
        m_start_failure = "it is not the block that the start names, <" + epee::string_tools::pod_to_hex(m_start_parent_id) + ">";
      else if (timestamp >= m_config.genesis_time)
        m_start_failure = "its time, " + std::to_string(timestamp) + ", is not before the time that slot 0 starts at, " + std::to_string(m_config.genesis_time);
      else if (supply > m_config.max_supply || stakes > m_config.max_supply - supply)
        m_start_failure = "the coins issued up to it and the first validators' stakes are more coins than the rules allow";
      if (!m_start_failure.empty())
      {
        MERROR("Proof of stake cannot start after block " << height << " <" << id << ">: " << m_start_failure);
        return false;
      }
      m_anchor.height = height;
      m_anchor.id = id;
      m_anchor.genesis_time = m_config.genesis_time;
      m_anchor.supply = supply + stakes;
      try
      {
        start(m_start_validators, now_ms);
      }
      catch (const std::exception &e)
      {
        m_start_failure = e.what();
        MERROR("Proof of stake could not start after block " << height << ": " << e.what());
        m_fc.reset();
        m_anchor = anchor_info();
        return false;
      }
      MGINFO_GREEN("Proof of stake starts: block " << height << " <" << id << "> is the last block of the old kind, " << m_start_validators.size()
          << " validators, slot 0 at the second " << m_config.genesis_time);
      return true;
    }
    if (height < m_config.deposit_start_height)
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
    m_anchor.genesis_time = timestamp;
    m_anchor.supply = supply;
    try
    {
      std::vector<pos::deposit> all;
      all.reserve(m_old_deposits.size());
      for (const auto &d: m_old_deposits)
        all.push_back(d.second);
      start(all, now_ms);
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
  void pos_chain::start(const std::vector<pos::deposit> &all, uint64_t now_ms)
  {
    const std::shared_ptr<const pos::state> genesis = std::make_shared<pos::state>(pos::initialize_state(m_anchor.id, m_anchor.genesis_time, m_anchor.supply, all, m_config));
    m_fc.reset(new pos::fork_choice(m_config));
    m_fc->init(m_anchor.id, genesis, now_ms);
    m_started = true;
    m_now_ms = now_ms;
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
    // (the block that could not be the anchor is gone)
    if (!m_started && m_config.named_start() && height + 1 == m_config.start_height)
      m_start_failure.clear();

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
    if (!pos::state_transition(*s, info, m_config, false, &r.meta.payouts, err))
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
    // (from here on everything that is of use only with its signature does without the blocks that have none any more)
    for (const pos::key_announcement &a: b.pos_body.key_announcements)
      note_announcement(a.validator_index, a.period, a.keys);
    r.attestations = b.pos_body.attestations;
    r.attester_slashings = b.pos_body.attester_slashings;
    r.proposer_slashings = b.pos_body.proposer_slashings;
    r.voluntary_exits = b.pos_body.voluntary_exits;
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
      if (!m_replay.empty() && m_replay.front().stored)
      {
        err = "the newest block's final checkpoint is older than the block of the stored state";
        return false;
      }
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
    // (the state after the block itself, for final_block_state())
    const std::shared_ptr<const pos::state> base_block_state = first == 1 ? base_state : std::shared_ptr<const pos::state>();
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
    m_now_ms = now_ms;
    for (size_t i = first; i < replayed.size(); ++i)
    {
      const replayed_block &r = replayed[i];
      if (!m_fc->on_block(r.id, r.meta.parent, r.meta.slot, r.state, err))
      {
        err = "block " + epee::string_tools::pod_to_hex(r.id) + ": " + err;
        return false;
      }
      block_meta &meta = m_meta[r.id];
      meta = r.meta;
      meta.arrival = ++m_block_counter;
    }
    // the votes that the blocks carry. The blocks and votes are also what a second block of a
    // proposer for a slot, or a second vote of a validator, is told by when it comes later
    for (size_t i = first; i < replayed.size(); ++i)
    {
      const replayed_block &r = replayed[i];
      // (the state after a block knows the keys that the block is signed with)
      const pos::registered_keys *keys = pos::get_registered_keys(*r.state, r.meta.proposer_index, m_config.epoch_at_slot(r.meta.slot), m_config);
      if (keys && !r.signature.data.empty())
        note_proposal(r.meta.slot, r.meta.proposer_index, r.id, r.signature, keys->blocks);
      note_votes_of_block(*r.state, r.attestations);
      for (const pos::attestation &a: r.attestations)
      {
        std::string e;
        if (m_fc->on_attestation(a, &r.id, e) == pos::fork_choice::vote_result::later)
          queue_vote(a, &r.id);
      }
      for (const pos::attester_slashing &as: r.attester_slashings)
      {
        std::string e;
        m_fc->on_attester_slashing(as, e);
      }
      // kept until they are final, as accept_block() keeps them
      if (!r.signature.data.empty())
        keep_until_final(r.voluntary_exits, r.proposer_slashings, r.attester_slashings);
    }
    m_head_state.reset();
    m_last_tick_slot = m_fc->current_slot();
    m_last_clean_epoch = m_fc->current_epoch();
    m_final_states.clear();
    if (base_block_state)
      m_final_states.emplace_back(base_root, base_block_state);
    return true;
  }
  //------------------------------------------------------------------
  bool pos_chain::seed_replay(const crypto::hash &id, const std::shared_ptr<const pos::state> &s, std::string &err)
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return false;
    }
    if (m_replay_state)
    {
      err = "blocks have been replayed already";
      return false;
    }
    if (!is_state_after(s, id) || s->genesis_root != m_anchor.id)
    {
      err = "the state is not the one after that block";
      return false;
    }
    // (replay_done() starts from the first entry and reads no more of it than this)
    replayed_block r;
    r.stored = true;
    r.id = id;
    r.state = s;
    r.meta.slot = s->slot;
    m_replay.clear();
    m_replay.push_back(std::move(r));
    m_replay_state = s;
    return true;
  }
  //------------------------------------------------------------------
  std::shared_ptr<const pos::state> pos_chain::final_block_state(const crypto::hash &tip, crypto::hash &root) const
  {
    root = crypto::null_hash;
    if (!m_started)
      return nullptr;
    const std::shared_ptr<const pos::state> tip_state = m_fc->get_state(tip);
    if (!tip_state || tip_state->finalized_checkpoint.epoch == pos::GENESIS_EPOCH || tip_state->finalized_checkpoint.root == m_anchor.id)
      return nullptr;
    const crypto::hash final_root = tip_state->finalized_checkpoint.root;
    for (auto i = m_final_states.rbegin(); i != m_final_states.rend(); ++i)
    {
      if (i->first == final_root)
      {
        root = final_root;
        return i->second;
      }
    }
    const std::shared_ptr<const pos::state> s = m_fc->get_state(final_root);
    if (!is_state_after(s, final_root))
      return nullptr;
    root = final_root;
    return s;
  }
  //------------------------------------------------------------------
  void pos_chain::on_tick(uint64_t now_ms)
  {
    if (!m_started)
      return;
    m_now_ms = now_ms;
    m_fc->on_tick(now_ms);
    const uint64_t slot = m_fc->current_slot();
    if (slot == m_last_tick_slot)
    {
      // waiting votes that the last pass did not get to
      if (m_pending_ready && (now_ms < m_pending_retry_ms || now_ms - m_pending_retry_ms >= PENDING_VOTE_RETRY_MS))
        retry_pending_votes();
      return;
    }
    m_last_tick_slot = slot;
    // votes count from the slot after their own
    retry_pending_votes();
    const uint64_t epoch = m_config.epoch_at_slot(slot);
    if (epoch != m_last_clean_epoch)
    {
      m_last_clean_epoch = epoch;
      clean_pools();
      m_joined.clear();
    }
  }
  //------------------------------------------------------------------
  const pos::validator_public_key *pos_chain::get_proposer_key(const crypto::hash &parent, const pos::state &parent_state, uint64_t index, uint64_t epoch)
  {
    // a validator keeps its number and its key: the state after the parent knows them as well as
    // the state at the block's slot
    const std::vector<pos::validator> &validators = parent_state.validators();
    if (index < validators.size())
      return &validators[index].pubkey;
    if (!pos::can_join_without_blocks(parent_state, epoch, m_config))
      return NULL;
    // Somebody may have joined since, if the chain has lost all its validators. That has to be
    // worked out, and a block that nobody has signed can ask for it: so it is done at most twice
    // for a parent in an epoch, first for the epoch asked about, then for all epochs up to now.
    auto it = m_joined.find(parent);
    if (it == m_joined.end() || it->second.epoch < epoch)
    {
      joined_validators j;
      j.epoch = it == m_joined.end() ? epoch : std::max(epoch, m_fc->current_epoch());
      j.keys = pos::get_joined_without_blocks(parent_state, j.epoch, m_config);
      ++m_block_states_made;
      m_joined[parent] = std::move(j);
      it = m_joined.find(parent);
    }
    const auto key = it->second.keys.find(index);
    return key != it->second.keys.end() ? &key->second : NULL;
  }
  //------------------------------------------------------------------
  pos_chain::block_result pos_chain::check_proposer(const block &b, const crypto::hash &id, uint64_t now_ms, std::string &err, bool vouched)
  {
    bool early = false, drawn = false;
    return check_proposer(b, id, now_ms, early, drawn, err, vouched);
  }
  //------------------------------------------------------------------
  pos_chain::block_result pos_chain::check_proposer(const block &b, const crypto::hash &id, uint64_t now_ms, bool &early, bool &drawn, std::string &err, bool vouched)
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
    // A block that is early by less than clocks may differ is taken as arriving at the start of
    // its slot. This node's clock is moved there later, once it is certain that the validator
    // drawn for the slot made the block: nobody else gets to end a slot early here.
    early = slot_start_ms > m_fc->time_ms();

    // Who made the block comes before everything of it that costs work. The block id does not
    // cover the signature, so a block with a wrong signature may be a changed copy of a good
    // block; and a block that anybody could have made must not cost a copy of the validators'
    // state.
    const pos::state &parent_state = *parent->post_state;
    const uint64_t parent_epoch = parent_state.current_epoch(m_config), block_epoch = m_config.epoch_at_slot(slot);
    const pos::validator_public_key *proposer_key = get_proposer_key(b.prev_id, parent_state, b.pos_proposer_index, block_epoch);
    if (!proposer_key)
    {
      err = "the proposer index is not a validator";
      return block_result::invalid;
    }
    drawn = false;
    if (slot > parent_state.slot && block_epoch - parent_epoch <= m_config.min_seed_lookahead)
    {
      // the validator of the slot is drawn in the parent's state already, and no block can change it
      const size_t lookahead_index = (block_epoch - parent_epoch) * m_config.slots_per_epoch + slot % m_config.slots_per_epoch;
      if (lookahead_index >= parent_state.proposer_lookahead.size() || b.pos_proposer_index != parent_state.proposer_lookahead[lookahead_index])
      {
        err = "the block's proposer is not the validator drawn for its slot";
        return block_result::invalid;
      }
      drawn = true;
    }
    if (!has_pos_signatures(b))
    {
      if (vouched)
        return m_fc->check_block(b.prev_id, slot, err, early) ? block_result::ok : block_result::before_final;
      err = "it is an old block without its signatures, and no trusted block vouches for it";
      return block_result::no_signatures;
    }
    if (!are_pos_signatures_the_blocks(b))
    {
      err = "the signatures in the block are not those that its id stands for";
      return block_result::bad_signature;
    }
    if (id != m_signed_block || b.pos_signature != m_signed_block_signature)
    {
      // with the keys that the chain of the parent knows, or else with those that the block brings itself
      const pos::registered_keys *known = pos::get_registered_keys(parent_state, b.pos_proposer_index, block_epoch, m_config);
      const pos::block_info info = make_block_info(b, id);
      std::string why;
      if (!pos::verify_block_signature(info, *proposer_key, known, genesis_time, parent_state.genesis_root, m_config, why, &m_signed_block_keys))
      {
        err = "the block is not signed by the proposer that it names: " + why;
        return block_result::bad_signature;
      }
      m_signed_block = id;
      m_signed_block_signature = b.pos_signature;
      // (whatever becomes of the block: a proof that it is one of two needs this)
      if (!known)
        note_announcement(b.pos_proposer_index, pos::key_period(genesis_time, block_epoch, m_config), *pos::get_proposers_announcement(info, genesis_time, m_config));
    }
    // Two blocks of one proposer for one slot are an offence, whatever else is wrong with them. (If it
    // is not certain yet whose turn the slot is, prepare_block() finds that out, puts the block down
    // and looks at the final checkpoint.)
    if (drawn)
    {
      note_proposal(slot, b.pos_proposer_index, id, b.pos_signature, m_signed_block_keys);
      if (!m_fc->check_block(b.prev_id, slot, err, early))
        return block_result::before_final;
    }
    return block_result::ok;
  }
  //------------------------------------------------------------------
  pos_chain::block_result pos_chain::prepare_block(const block &b, const crypto::hash &id, uint64_t now_ms, std::string &err, bool vouched)
  {
    bool early = false, drawn = false;
    const block_result made = check_proposer(b, id, now_ms, early, drawn, err, vouched);
    if (made != block_result::ok)
      return made;
    const uint64_t slot = b.pos_slot;
    const uint64_t slot_start_ms = m_fc->slot_start_ms(slot);
    const pos::fork_choice::node *parent = m_fc->get_node(b.prev_id);

    // the validators' state at the block's slot
    ++m_block_states_made;
    std::shared_ptr<pos::state> s = std::make_shared<pos::state>(*parent->post_state);
    if (!pos::process_slots(*s, slot, m_config, err))
      return block_result::invalid;
    if (b.pos_proposer_index >= s->validators().size())
    {
      err = "the proposer index is not a validator";
      return block_result::invalid;
    }
    if (!drawn && b.pos_proposer_index != pos::get_beacon_proposer_index(*s, m_config))
    {
      err = "the block's proposer is not the validator drawn for its slot";
      return block_result::invalid;
    }
    if (early)
      on_tick(slot_start_ms);
    // only now: what is recorded is what the slot's own validator signed
    if (!drawn && has_pos_signatures(b))
      note_proposal(slot, b.pos_proposer_index, id, b.pos_signature, m_signed_block_keys);
    // (the start of an epoch can bring a newer final checkpoint)
    if (!m_fc->check_block(b.prev_id, slot, err))
      return block_result::before_final;

    prepared_block p;
    p.meta.slot = slot;
    p.meta.proposer_index = b.pos_proposer_index;
    p.meta.parent = b.prev_id;
    const pos::block_info info = make_block_info(b, id);
    if (!pos::process_block(*s, info, m_config, has_pos_signatures(b), &p.meta.payouts, err))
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
    m_head_state.reset();
    block_meta &meta = m_meta[id];
    meta = p.meta;
    meta.arrival = ++m_block_counter;

    // what the block carries counts like what comes over the network: the announcements, the votes, the proofs
    for (const pos::key_announcement &a: b.pos_body.key_announcements)
      note_announcement(a.validator_index, a.period, a.keys);
    note_votes_of_block(*p.state, b.pos_body.attestations);
    for (const pos::attestation &a: b.pos_body.attestations)
    {
      std::string e;
      if (m_fc->on_attestation(a, &id, e) == pos::fork_choice::vote_result::later)
        queue_vote(a, &id);
    }
    for (const pos::attester_slashing &as: b.pos_body.attester_slashings)
    {
      std::string e;
      m_fc->on_attester_slashing(as, e);
    }
    // The exits and proofs that the block carries are kept until they are final: the block can
    // leave the chain again, and the chain that comes instead may not have them (see
    // clean_pools()). Also by a node that never had them in its pools. Their signatures were
    // checked with the block.
    if (has_pos_signatures(b))
      keep_until_final(b.pos_body.voluntary_exits, b.pos_body.proposer_slashings, b.pos_body.attester_slashings);
    // votes that waited for this block
    retry_pending_votes();
    return true;
  }
  //------------------------------------------------------------------
  void pos_chain::keep_until_final(const std::vector<pos::signed_voluntary_exit> &exits, const std::vector<pos::proposer_slashing> &proposer_slashings, const std::vector<pos::attester_slashing> &attester_slashings)
  {
    // (as many as a pool holds, so that what a node keeps stays bounded)
    for (const pos::signed_voluntary_exit &e: exits)
      if (m_exit_kept.size() < MAX_POOLED_EXITS)
        m_exit_kept.insert(std::make_pair(e.message.validator_index, e));
    for (const pos::proposer_slashing &ps: proposer_slashings)
      if (m_proposer_slashing_kept.size() < MAX_POOLED_SLASHINGS)
        m_proposer_slashing_kept.insert(std::make_pair(ps.signed_header_1.message.proposer_index, ps));
    for (const pos::attester_slashing &as: attester_slashings)
      if (m_attester_slashing_kept.size() < MAX_POOLED_SLASHINGS)
        m_attester_slashing_kept.insert(std::make_pair(as.validator_index, as));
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
    m_head_state.reset();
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
    // The head's state names a final checkpoint that the fork choice had before, until a block
    // of the next epoch has gone through the end of this one.
    const crypto::hash &root = m_fc->finalized_checkpoint().root;
    const std::shared_ptr<const pos::state> s = m_fc->get_state(root);
    if (is_state_after(s, root) && (m_final_states.empty() || m_final_states.back().first != root))
    {
      m_final_states.emplace_back(root, s);
      while (m_final_states.size() > MAX_FINAL_STATES)
        m_final_states.pop_front();
    }
    return removed;
  }
  //------------------------------------------------------------------
  std::vector<crypto::hash> pos_chain::get_surplus_blocks(const crypto::hash &id, const std::function<bool(const crypto::hash&)> &keep) const
  {
    std::vector<crypto::hash> surplus;
    if (!m_started)
      return surplus;
    const auto own = m_meta.find(id);
    if (own == m_meta.end())
      return surplus;
    struct candidate
    {
      crypto::hash id;
      uint64_t arrival;
      uint64_t weight;
      bool newest_checkpoint;     // its state knows the newest justified checkpoint that the fork choice holds
    };
    std::vector<candidate> candidates;
    size_t count = 0;
    crypto::hash head = crypto::null_hash;
    for (const auto &m: m_meta)
    {
      if (m.second.slot != own->second.slot || m.second.proposer_index != own->second.proposer_index)
        continue;
      const pos::fork_choice::node *n = m_fc->get_node(m.first);
      if (!n)
        continue;
      ++count;
      if (m.first == id || m_fc->has_children(m.first) || keep(m.first))
        continue;
      // (nor the block that the fork choice names as the head, wherever the caller's chain stands)
      if (head == crypto::null_hash)
        head = m_fc->get_head();
      if (m.first == head)
        continue;
      candidate c;
      c.id = m.first;
      c.arrival = m.second.arrival;
      c.weight = 0;
      c.newest_checkpoint = n->unrealized_justification.epoch >= m_fc->justified_checkpoint().epoch;
      candidates.push_back(c);
    }
    if (count <= MAX_BLOCKS_PER_PROPOSAL || candidates.empty())
      return surplus;
    for (candidate &c: candidates)
      c.weight = m_fc->get_weight(c.id);
    std::sort(candidates.begin(), candidates.end(), [](const candidate &a, const candidate &b) {
      if (a.newest_checkpoint != b.newest_checkpoint)
        return b.newest_checkpoint;
      if (a.weight != b.weight)
        return a.weight < b.weight;
      return a.arrival > b.arrival;
    });
    const size_t n = std::min(count - MAX_BLOCKS_PER_PROPOSAL, candidates.size());
    for (size_t i = 0; i < n; ++i)
      surplus.push_back(candidates[i].id);
    return surplus;
  }
  //------------------------------------------------------------------
  bool pos_chain::evict_block(const crypto::hash &id)
  {
    if (!m_started || !m_fc->evict_block(id))
      return false;
    m_meta.erase(id);
    if (m_slot_state_block == id)
      m_slot_state.reset();
    return true;
  }
  //------------------------------------------------------------------
  namespace
  {
    size_t vote_bytes(const pos::attestation &a)
    {
      size_t bytes = sizeof(pos::attestation) + 2 * sizeof(crypto::hash) + a.aggregation_bits.bytes.size();
      for (const pos::hash_signature &s: a.signatures)
        bytes += sizeof(s) + s.data.size();
      return bytes;
    }

    // (with its place among the voters)
    size_t vote_bytes(const pos::single_attestation &vote)
    {
      return sizeof(vote) + vote.signature.data.size() + sizeof(std::pair<uint64_t, uint64_t>);
    }

    // an honest validator votes once in an epoch
    std::pair<uint64_t, uint64_t> whose_vote(const pos::single_attestation &vote)
    {
      return std::make_pair(vote.data.target.epoch, vote.attester_index);
    }
  }
  //------------------------------------------------------------------
  void pos_chain::queue_vote(const pos::attestation &a, const crypto::hash *including_block)
  {
    pending_vote v;
    v.a = a;
    v.from_block = including_block != NULL;
    v.block = including_block ? *including_block : crypto::null_hash;
    m_pending_bytes += vote_bytes(v.a);
    m_pending_votes.push_back(std::move(v));
    // the oldest make room
    while (m_pending_votes.size() > MAX_PENDING_VOTES || (m_pending_bytes > MAX_PENDING_VOTE_BYTES && m_pending_votes.size() > 1))
    {
      m_pending_bytes -= vote_bytes(m_pending_votes.front().a);
      m_pending_votes.pop_front();
    }
  }
  //------------------------------------------------------------------
  void pos_chain::retry_pending_votes()
  {
    m_pending_ready = false;
    m_pending_retry_ms = m_now_ms;
    // the votes that are known to be signed: the fork choice takes them when their slot is over
    // and their block is there
    size_t count = m_pending_votes.size();
    for (size_t i = 0; i < count; ++i)
    {
      pending_vote v = std::move(m_pending_votes.front());
      m_pending_votes.pop_front();
      m_pending_bytes -= vote_bytes(v.a);
      std::string e;
      if (m_fc->on_attestation(v.a, v.from_block ? &v.block : NULL, e, NULL, !v.from_block) == pos::fork_choice::vote_result::later)
      {
        m_pending_bytes += vote_bytes(v.a);
        m_pending_votes.push_back(std::move(v));
      }
    }
    // The votes from the network that came before their block: now that it may be there, each
    // gets the check that it would have got then, and is passed on if it holds. One go checks
    // only so many signatures; the votes that it does not get to keep their places and come
    // first in the next one.
    const auto checks = [this]() { return m_vote_signature_checks + m_fc->old_committees_work(); };
    const uint64_t checks_before = checks();
    count = m_early_votes.size();
    for (size_t i = 0; i < count; ++i)
    {
      if (checks() - checks_before >= PENDING_VOTE_CHECKS_PER_PASS)
      {
        m_pending_ready = true;
        break;
      }
      const pos::single_attestation vote = std::move(m_early_votes.front());
      m_early_votes.pop_front();
      std::string e;
      pos::attestation a;
      bool counted = false;
      const message_result r = take_vote(vote, a, counted, e);
      if (r == message_result::later)
      {
        m_early_votes.push_back(vote);
        continue;
      }
      m_early_bytes -= vote_bytes(vote);
      m_early_voters.erase(whose_vote(vote));
      if (r == message_result::accepted)
      {
        if (m_late_votes.size() < MAX_PENDING_VOTES)
          m_late_votes.push_back(vote);
        if (!counted)
          queue_vote(a, NULL);
      }
    }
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
  void pos_chain::note_announcement(uint64_t validator_index, uint64_t period, const pos::announced_keys &keys)
  {
    // (nor what comes from a block without signatures: nobody could be shown it)
    if (period < first_announced_period() || keys.signature.data.empty())
      return;
    std::vector<pos::announced_keys> &known = m_announced[std::make_pair(period, validator_index)];
    for (const pos::announced_keys &k: known)
      if (k.votes == keys.votes && k.blocks == keys.blocks)
        return;
    if (known.size() < MAX_ANNOUNCEMENTS_PER_PERIOD)
      known.push_back(keys);
  }
  //------------------------------------------------------------------
  uint64_t pos_chain::first_announced_period() const
  {
    const uint64_t epoch = m_fc->current_epoch();
    return pos::key_period(m_anchor.genesis_time, epoch > ANNOUNCEMENT_RECORD_EPOCHS ? epoch - ANNOUNCEMENT_RECORD_EPOCHS : 0, m_config);
  }
  //------------------------------------------------------------------
  std::vector<pos::announced_keys> pos_chain::find_announcement(uint64_t validator_index, uint64_t epoch, key_kind kind, const pos::lms::node &root) const
  {
    const auto known = m_announced.find(std::make_pair(pos::key_period(m_anchor.genesis_time, epoch, m_config), validator_index));
    if (known != m_announced.end())
      for (const pos::announced_keys &k: known->second)
        if ((kind == key_kind::votes ? k.votes : k.blocks) == root)
          return std::vector<pos::announced_keys>(1, k);
    return std::vector<pos::announced_keys>();
  }
  //------------------------------------------------------------------
  void pos_chain::note_proposal(uint64_t slot, uint64_t proposer_index, const crypto::hash &id, const pos::hash_signature &signature, const pos::lms::node &keys)
  {
    std::map<uint64_t, seen_proposal> &of_slot = m_proposals[slot];
    const auto it = of_slot.find(proposer_index);
    if (it == of_slot.end())
    {
      seen_proposal p;
      p.id = id;
      p.signature = signature;
      p.keys = keys;
      of_slot[proposer_index] = std::move(p);
      while (m_proposals.size() > PROPOSAL_RECORD_SLOTS)
        m_proposals.erase(m_proposals.begin());
      return;
    }
    if (it->second.id == id || m_proposer_slashing_pool.count(proposer_index))
      return;

    // two blocks of one proposer for one slot
    const auto to_proposal = [this, slot, proposer_index](const crypto::hash &block, const pos::hash_signature &block_signature, const pos::lms::node &block_keys)
    {
      pos::signed_block_proposal p;
      p.message.slot = slot;
      p.message.proposer_index = proposer_index;
      p.message.block_root = block;
      p.signature = block_signature;
      p.keys = find_announcement(proposer_index, m_config.epoch_at_slot(slot), key_kind::blocks, block_keys);
      return p;
    };
    pos::proposer_slashing ps;
    ps.signed_header_1 = to_proposal(it->second.id, it->second.signature, it->second.keys);
    ps.signed_header_2 = to_proposal(id, signature, keys);
    std::string err;
    if (take_proposer_slashing(ps, true, err) == message_result::accepted)
      MWARNING("Proof of stake: validator " << proposer_index << " signed two blocks for slot " << slot << ": <" << it->second.id << "> and <" << id << ">");
  }
  //------------------------------------------------------------------
  void pos_chain::note_votes_of_block(const pos::state &s, const std::vector<pos::attestation> &attestations)
  {
    for (const pos::attestation &a: attestations)
    {
      std::vector<uint64_t> indices;
      if (pos::get_attesting_indices(s, a, m_config, indices))
        note_votes(s, a.data, indices, a.signatures);
    }
  }
  //------------------------------------------------------------------
  void pos_chain::note_votes(const pos::state &s, const pos::attestation_data &data, const std::vector<uint64_t> &indices, const std::vector<pos::hash_signature> &signatures)
  {
    if (indices.empty() || signatures.size() != indices.size())
      return;
    const uint64_t epoch = m_fc->current_epoch();
    const uint64_t target_epoch = data.target.epoch;
    if (target_epoch + VOTE_RECORD_EPOCHS <= epoch || target_epoch > epoch + 1)
      return;

    const auto report = [this](uint64_t index, const evidence_ptr &a, const evidence_ptr &b)
    {
      // the first of the two is the one that surrounds the other, if one does
      const bool forward = pos::is_slashable_attestation_data(a->data, b->data);
      if (!forward && !pos::is_slashable_attestation_data(b->data, a->data))
        return;
      if (m_attester_slashing_pool.count(index))
        return;
      const auto to_vote = [this, index](const seen_vote &v)
      {
        pos::signed_vote vote;
        vote.data = v.data;
        vote.signature = v.signature;
        vote.keys = find_announcement(index, v.data.target.epoch, key_kind::votes, v.keys);
        return vote;
      };
      const seen_vote &first = forward ? *a : *b, &second = forward ? *b : *a;
      pos::attester_slashing as;
      as.validator_index = index;
      as.vote_1 = to_vote(first);
      as.vote_2 = to_vote(second);
      std::string err;
      if (take_attester_slashing(as, true, err) == message_result::accepted)
        MWARNING("Proof of stake: validator " << index << " signed two votes that contradict each other (target epochs "
            << first.data.target.epoch << " and " << second.data.target.epoch << ")");
    };

    epoch_votes &votes = m_votes[target_epoch];
    for (size_t i = 0; i < indices.size(); ++i)
    {
      const uint64_t index = indices[i];
      if (votes.first.size() <= index)
        votes.first.resize(index + 1);
      evidence_ptr &first = votes.first[index];
      if (first && first->data == data)
        continue;
      const auto second = votes.second.find(index);
      if (second != votes.second.end() && second->second->data == data)
        continue;
      // (the signature was checked with them)
      const pos::registered_keys *keys = pos::get_registered_keys(s, index, target_epoch, m_config);
      if (!keys)
        continue;
      const evidence_ptr evidence = std::make_shared<const seen_vote>(seen_vote{data, signatures[i], keys->votes});
      if (!first)
      {
        first = evidence;
      }
      else
      {
        // another vote for the same target epoch
        report(index, first, evidence);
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
          report(index, o, evidence);
      }
    }
  }
  //------------------------------------------------------------------
  pos::attestation pos_chain::pooled_votes::to_attestation() const
  {
    pos::attestation a;
    a.data = data;
    a.aggregation_bits = pos::bitlist(committee_size);
    a.signatures.reserve(signatures.size());
    for (const auto &s: signatures)
    {
      a.aggregation_bits.set(s.first);
      a.signatures.push_back(s.second);
    }
    return a;
  }
  //------------------------------------------------------------------
  void pos_chain::pool_vote(const pos::attestation &a)
  {
    pooled_votes &p = m_vote_pool[pos::hash_object(a.data)];
    if (p.signatures.empty())
    {
      p.data = a.data;
      p.committee_size = a.aggregation_bits.count;
    }
    if (p.committee_size != a.aggregation_bits.count)
      return;
    size_t i = 0;
    for (uint64_t member = 0; member < p.committee_size && i < a.signatures.size(); ++member)
      if (a.aggregation_bits.get(member))
        p.signatures.emplace(member, a.signatures[i++]);
  }
  //------------------------------------------------------------------
  std::shared_ptr<const pos::state> pos_chain::head_state() const
  {
    if (!m_started)
      return NULL;
    const uint64_t slot = m_fc->current_slot();
    if (m_head_state && m_head_state_slot == slot)
      return m_head_state;
    ++m_head_states_made;
    const crypto::hash head = m_fc->get_head();
    const pos::fork_choice::node *n = m_fc->get_node(head);
    if (!n)
      return NULL;
    std::string err;
    m_head_state = get_state_at_slot(head, std::max(n->slot, slot), err);
    m_head_state_slot = slot;
    return m_head_state;
  }
  //------------------------------------------------------------------
  pos_chain::message_result pos_chain::add_key_announcement(const pos::key_announcement &a, uint64_t now_ms, std::string &err)
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return message_result::stale;
    }
    on_tick(now_ms);
    // The first one of a validator for a period is passed on, whatever else it announces: no more than that goes
    // through the network, and a chain takes one.
    if (m_announced.count(std::make_pair(a.period, a.validator_index)))
      return message_result::known;
    const std::shared_ptr<const pos::state> s = head_state();
    if (!s)
    {
      err = "no state of the head of the chain";
      return message_result::refused;
    }
    // what costs nothing is looked at first, the signature last
    bool objective = false;
    if (!pos::check_key_announcement(*s, a, m_config, false, err, &objective) || !pos::check_key_announcement(*s, a, m_config, true, err, &objective))
      return objective ? message_result::invalid : message_result::refused;
    note_announcement(a.validator_index, a.period, a.keys);
    return message_result::accepted;
  }
  //------------------------------------------------------------------
  pos_chain::message_result pos_chain::add_attestation(const pos::single_attestation &vote, uint64_t now_ms, std::string &err)
  {
    if (!m_started)
    {
      err = "proof of stake has not started";
      return message_result::stale;
    }
    on_tick(now_ms);
    pos::attestation a;
    bool counted = false;
    const message_result r = take_vote(vote, a, counted, err);
    if (r == message_result::later)
      return keep_early_vote(vote, err);
    if (r == message_result::accepted && !counted)
      queue_vote(a, NULL);
    return r;
  }
  //------------------------------------------------------------------
  namespace
  {
    // Whether a validator of a state can be in a committee of an epoch if no block comes before
    // that. One that has left by then cannot. One that waits for its turn can, but only some
    // epochs later.
    bool may_vote(const pos::state &s, const pos::validator &v, uint64_t epoch, const pos::config &c)
    {
      if (v.activation_epoch == pos::FAR_FUTURE_EPOCH)
        return epoch >= c.activation_exit_epoch(s.current_epoch(c));
      return v.is_active(epoch);
    }
  }
  //------------------------------------------------------------------
  pos_chain::message_result pos_chain::keep_early_vote(const pos::single_attestation &vote, std::string &err)
  {
    if (m_early_voters.count(whose_vote(vote)))
      return message_result::known;
    // Nothing can be said of the vote while the block that it names is not here, but for whether its
    // validator has signed it. The state of the final checkpoint has the validator: one joins a chain
    // only some epochs after it got its number there and that has become final, and its number and its
    // long-term key are the same on every chain that descends from the checkpoint.
    const std::shared_ptr<const pos::state> s = m_fc->get_state(m_fc->finalized_checkpoint().root);
    if (!s || vote.attester_index >= s->validators().size() || !may_vote(*s, s->validators()[vote.attester_index], vote.data.target.epoch, m_config))
    {
      // (it may have joined on a chain that this node knows nothing of)
      err = "the vote names a block that is not known, and its validator is not known here";
      return message_result::refused;
    }
    const uint64_t target_epoch = vote.data.target.epoch;
    const crypto::hash signing_root = pos::attestation_signing_root(vote.data, m_config, s->genesis_root);
    const auto is_signed_with = [&](const pos::lms::node &keys)
    {
      ++m_vote_signature_checks;
      std::vector<pos::lms::node> way;
      if (!pos::verify_vote(s->validators()[vote.attester_index].pubkey, keys, s->genesis_time, target_epoch, signing_root, vote.signature, m_config, &way))
        return false;
      m_known_paths.note(vote.attester_index, keys, vote.signature.data, way);
      return true;
    };
    if (const pos::registered_keys *known = pos::get_registered_keys(*s, vote.attester_index, target_epoch, m_config))
    {
      // The validator has announced these one-time keys on all chains that descend from the checkpoint, and a
      // chain never takes others in their place. So whoever sends a vote that was made up is found out at
      // once, and it takes nobody's place.
      if (!is_signed_with(known->votes))
      {
        err = "the vote's signature is not valid";
        return message_result::invalid;
      }
    }
    else
    {
      // Announced since then, or not in a block yet. The chain of the block that is not known may have something else
      // from the validator: that the vote does not fit what is known here says nothing about who has sent it.
      const auto announced = m_announced.find(std::make_pair(pos::key_period(s->genesis_time, target_epoch, m_config), vote.attester_index));
      bool is_signed = false;
      if (announced != m_announced.end())
      {
        for (const pos::announced_keys &k: announced->second)
        {
          if (!m_doubtful_votes.take(m_fc->current_slot(), DOUBTFUL_VOTE_CHECKS_PER_SLOT))
            break;
          is_signed = is_signed_with(k.votes);
          if (is_signed)
            break;
        }
      }
      if (!is_signed)
      {
        err = "the vote names a block that is not known, and it is not signed with keys that its validator is known to have announced";
        return message_result::refused;
      }
    }
    m_early_votes.push_back(vote);
    m_early_bytes += vote_bytes(vote);
    m_early_voters.insert(whose_vote(vote));
    // the oldest make room
    while (m_early_votes.size() > m_max_early_votes)
    {
      m_early_bytes -= vote_bytes(m_early_votes.front());
      m_early_voters.erase(whose_vote(m_early_votes.front()));
      m_early_votes.pop_front();
    }
    return message_result::later;
  }
  //------------------------------------------------------------------
  pos_chain::message_result pos_chain::take_vote(const pos::single_attestation &vote, pos::attestation &a, bool &counted, std::string &err)
  {
    counted = false;
    const pos::checkpoint &target = vote.data.target;
    if (target.epoch != m_config.epoch_at_slot(vote.data.slot))
    {
      err = "the vote's slot is not in its target epoch";
      return message_result::invalid;
    }
    // A validator votes during its slot, never before it. Its clock may be ahead of this node's,
    // though, by as much as clocks may differ. Such a vote is taken like one whose slot has
    // started: checked at once, and counted when its slot is over.
    const uint64_t current_slot = m_fc->current_slot();
    if (vote.data.slot > current_slot && (vote.data.slot > current_slot + 1 || m_fc->slot_start_ms(vote.data.slot) > m_fc->time_ms() + m_config.maximum_clock_disparity_ms))
    {
      err = "the vote's slot has not started";
      return message_result::stale;
    }
    if (target.epoch + 1 < m_fc->current_epoch())
    {
      err = "the vote's target epoch is before the previous epoch";
      return message_result::stale;
    }
    const pos::fork_choice::node *voted = m_fc->get_node(vote.data.beacon_block_root);
    if (!voted || !m_fc->has_block(target.root))
    {
      // it may be for a block that is still on its way: it waits for that, see keep_early_vote()
      err = "the vote names a block that is not known";
      return target.epoch < m_fc->finalized_checkpoint().epoch ? message_result::stale : message_result::later;
    }
    if (voted->slot > vote.data.slot)
    {
      err = "the vote names a block from a later slot than its own";
      return message_result::invalid;
    }
    if (target.root != m_fc->get_checkpoint_block(vote.data.beacon_block_root, target.epoch))
    {
      err = "the vote's target is not on the chain of the block it names";
      return message_result::invalid;
    }

    // is it news? One vote of a validator for a target epoch is; a second one that differs is
    // too, because it proves an offence; more are not
    const uint64_t index = vote.attester_index;
    const auto recorded = m_votes.find(target.epoch);
    if (recorded != m_votes.end())
    {
      const evidence_ptr first = index < recorded->second.first.size() ? recorded->second.first[index] : evidence_ptr();
      const auto second = recorded->second.second.find(index);
      if (first && (first->data == vote.data || second != recorded->second.second.end()))
        return message_result::known;
    }

    // The signature comes before the work that is left, so that only validators can cause it. The
    // state after the block that the vote names has the key, and it tells who can be in no
    // committee of the epoch: who has left by then, and who has not joined early enough.
    const std::vector<pos::validator> &validators = voted->post_state->validators();
    if (index >= validators.size())
    {
      // (on a chain that has lost all its validators a new one may be active without another
      // block; its votes count from the next block on, see get_vote_committees())
      err = "the vote names no validator";
      return pos::can_join_without_blocks(*voted->post_state, target.epoch, m_config) ? message_result::refused : message_result::invalid;
    }
    if (!may_vote(*voted->post_state, validators[index], target.epoch, m_config))
    {
      err = "the vote's validator is not active in its epoch";
      return message_result::invalid;
    }
    // (Nobody votes before the chain that the vote is for knows what it is signed with.)
    const pos::registered_keys *keys = pos::get_registered_keys(*voted->post_state, index, target.epoch, m_config);
    if (!keys)
    {
      err = "the vote's validator has announced no keys for its epoch on the chain of the block that it names";
      return message_result::invalid;
    }
    ++m_vote_signature_checks;
    std::vector<pos::lms::node> way;
    if (!pos::is_valid_vote(*voted->post_state, vote, m_config, &way))
    {
      err = "the vote's signature is not valid";
      return message_result::invalid;
    }
    m_known_paths.note(index, keys->votes, vote.signature.data, way);

    // The committee of the vote's slot. Where the vote names an old block, as votes do while no
    // block comes for more than an epoch, the committees of its epoch have to be worked out. That
    // happens once for each target.
    const std::shared_ptr<const pos::epoch_committees> committees = m_fc->get_vote_committees(vote.data.beacon_block_root, target);
    if (!committees)
    {
      // this node's trouble, not the vote's
      err = "no committees for the vote's target";
      return message_result::refused;
    }
    size_t first_member, last_member;
    committees->slot_range(vote.data.slot, first_member, last_member);
    const auto members = committees->shuffled.begin();
    const auto member = std::find(members + first_member, members + last_member, index);
    if (member == members + last_member)
    {
      err = "the validator is not in the committee of the vote's slot";
      return message_result::invalid;
    }
    a = pos::attestation();
    a.aggregation_bits = pos::bitlist(last_member - first_member);
    a.aggregation_bits.set(member - (members + first_member));
    a.data = vote.data;
    a.signatures.push_back(vote.signature);

    note_votes(*voted->post_state, a.data, std::vector<uint64_t>(1, index), a.signatures);
    pool_vote(a);
    // it counts from the slot after its own
    std::string e;
    counted = m_fc->on_attestation(a, NULL, e, NULL, true) != pos::fork_choice::vote_result::later;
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
      return message_result::refused;
    }
    // what costs nothing is looked at first, the signature last
    bool objective = false;
    if (!pos::check_voluntary_exit(*s, e, m_config, false, err, &objective))
      return objective ? message_result::invalid : message_result::refused;
    if (m_exit_pool.size() >= MAX_POOLED_EXITS)
    {
      err = "too many exits wait already";
      return message_result::later;
    }
    if (!pos::check_voluntary_exit(*s, e, m_config, true, err, &objective))
      return objective ? message_result::invalid : message_result::refused;
    m_exit_pool[e.message.validator_index] = e;
    return message_result::accepted;
  }
  //------------------------------------------------------------------
  pos_chain::message_result pos_chain::take_proposer_slashing(const pos::proposer_slashing &ps, bool is_new_proof, std::string &err)
  {
    const uint64_t key = ps.signed_header_1.message.proposer_index;
    if (m_proposer_slashing_pool.count(key))
      return message_result::known;
    const std::shared_ptr<const pos::state> s = head_state();
    if (!s)
    {
      err = "no state of the head of the chain";
      return message_result::refused;
    }
    // what costs nothing is looked at first, the signatures last
    bool objective = false;
    if (!pos::check_proposer_slashing(*s, ps, m_config, false, err, &objective))
      return objective ? message_result::invalid : message_result::refused;
    if (m_proposer_slashing_pool.size() >= MAX_POOLED_SLASHINGS)
    {
      err = "too many proofs wait already";
      return message_result::later;
    }
    if (!is_new_proof && (ps.signed_header_1.keys.empty() || ps.signed_header_2.keys.empty()) && !m_doubtful_proofs.take(m_fc->current_slot(), DOUBTFUL_PROOF_CHECKS_PER_SLOT))
    {
      err = "too many proofs that do not show the keys";
      return message_result::later;
    }
    // (of a proof that this node made itself as well: it has checked the signatures, but the head's chain may not know the keys)
    if (!pos::check_proposer_slashing(*s, ps, m_config, true, err, &objective))
      return objective ? message_result::invalid : message_result::refused;
    m_proposer_slashing_pool[key] = ps;
    if (is_new_proof)
      m_new_proposer_slashings.push_back(ps);
    return message_result::accepted;
  }
  //------------------------------------------------------------------
  pos_chain::message_result pos_chain::take_attester_slashing(const pos::attester_slashing &as, bool is_new_proof, std::string &err)
  {
    const uint64_t key = as.validator_index;
    if (m_attester_slashing_pool.count(key))
      return message_result::known;
    const std::shared_ptr<const pos::state> s = head_state();
    if (!s)
    {
      err = "no state of the head of the chain";
      return message_result::refused;
    }
    // what the proof is made of and whom it names, before any signature
    bool objective = false;
    if (!pos::check_attester_slashing(*s, as, m_config, false, err, &objective))
      return objective ? message_result::invalid : message_result::refused;
    if (m_attester_slashing_pool.size() >= MAX_POOLED_SLASHINGS)
    {
      err = "too many proofs wait already";
      return message_result::later;
    }
    // (as for two blocks)
    if (!is_new_proof && (as.vote_1.keys.empty() || as.vote_2.keys.empty()) && !m_doubtful_proofs.take(m_fc->current_slot(), DOUBTFUL_PROOF_CHECKS_PER_SLOT))
    {
      err = "too many proofs that do not show the keys";
      return message_result::later;
    }
    if (!pos::check_attester_slashing(*s, as, m_config, true, err, &objective))
      return objective ? message_result::invalid : message_result::refused;
    m_attester_slashing_pool[key] = as;
    if (is_new_proof)
      m_new_attester_slashings.push_back(as);
    // From now on the votes of this validator do not count for the choice of the head, as with a
    // proof that comes in a block.
    std::string e;
    m_fc->on_attester_slashing(as, e);
    return message_result::accepted;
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
    return take_proposer_slashing(ps, false, err);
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
    return take_attester_slashing(as, false, err);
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
  void pos_chain::take_late_votes(std::vector<pos::single_attestation> &votes)
  {
    votes.clear();
    votes.swap(m_late_votes);
  }
  //------------------------------------------------------------------
  bool pos_chain::fill_in_votes(pos::block_body &body, std::vector<uint64_t> &not_here) const
  {
    not_here.clear();
    if (body.attestations.size() > m_config.max_attestations)
      return false;
    uint64_t number = 0;
    for (pos::attestation &a: body.attestations)
    {
      if (a.aggregation_bits.count > m_config.seats_per_epoch)
        return false;
      const auto known = m_vote_pool.find(pos::hash_object(a.data));
      const bool usable = known != m_vote_pool.end() && known->second.committee_size == a.aggregation_bits.count;
      size_t i = 0;
      for (uint64_t member = 0; member < a.aggregation_bits.count && i < a.signatures.size(); ++member)
      {
        if (!a.aggregation_bits.get(member))
          continue;
        pos::hash_signature &s = a.signatures[i++];
        bool here = false;
        if (usable)
        {
          const auto vote = known->second.signatures.find(member);
          here = vote != known->second.signatures.end();
          if (here && s.data.empty())
            s = vote->second;
        }
        if (!here)
          not_here.push_back(number);
        ++number;
      }
    }
    return true;
  }
  //------------------------------------------------------------------
  void pos_chain::get_pool(std::vector<pos::attestation> &attestations, std::vector<pos::signed_voluntary_exit> &exits, std::vector<pos::proposer_slashing> &proposer_slashings, std::vector<pos::attester_slashing> &attester_slashings) const
  {
    attestations.clear();
    exits.clear();
    proposer_slashings.clear();
    attester_slashings.clear();
    for (const auto &p: m_vote_pool)
      attestations.push_back(p.second.to_attestation());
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
    m_announced.erase(m_announced.begin(), m_announced.lower_bound(std::make_pair(first_announced_period(), UINT64_C(0))));

    // Exits and proofs that the head of the chain does not take any more leave the pools: mostly
    // a block of the chain carries them. But that block can still leave the chain. The chain that
    // comes instead may not have them, and then nobody would have them any more to give them to
    // its next block: the validator that signed two blocks or two votes would not be slashed
    // there, and the one that asked to leave would stay. (Seen on a test network: a node that had
    // been cut off came back with a chain that all nodes went over to, two epochs after the
    // others had slashed a validator. The validator was never slashed on that chain.) So they
    // are kept beside the pools until the final checkpoint's state has them, which no change of
    // chains takes back. Every block that this node makes is offered them (make_block_body()
    // takes what holds on the block's own chain), and those that the head takes again wait in
    // the pools again, where the counts and what is passed on to other nodes are taken from.
    const std::shared_ptr<const pos::state> s = head_state();
    if (!s)
      return;
    const std::shared_ptr<const pos::state> final_state = m_fc->get_state(m_fc->finalized_checkpoint().root);
    // by the final checkpoint's state: the validator is slashed, or past the time in which it can be
    const auto slashing_done = [this, &final_state](uint64_t index) {
      if (!final_state || index >= final_state->validators().size())
        return false;
      const pos::validator &v = final_state->validators()[index];
      return v.slashed || v.withdrawable_epoch <= final_state->current_epoch(m_config);
    };
    // by the final checkpoint's state: the validator is on its way out
    const auto exit_done = [&final_state](uint64_t index) {
      return final_state && index < final_state->validators().size() && final_state->validators()[index].exit_epoch != pos::FAR_FUTURE_EPOCH;
    };
    std::string err;
    // what is kept: done with when it is final, back into its pool when the head takes it again
    for (auto it = m_exit_kept.begin(); it != m_exit_kept.end(); )
    {
      if (exit_done(it->first))
        it = m_exit_kept.erase(it);
      else if (pos::check_voluntary_exit(*s, it->second, m_config, false, err))
      {
        m_exit_pool.insert(*it);
        it = m_exit_kept.erase(it);
      }
      else
        ++it;
    }
    for (auto it = m_proposer_slashing_kept.begin(); it != m_proposer_slashing_kept.end(); )
    {
      if (slashing_done(it->first))
        it = m_proposer_slashing_kept.erase(it);
      else if (pos::check_proposer_slashing(*s, it->second, m_config, false, err))
      {
        m_proposer_slashing_pool.insert(*it);
        it = m_proposer_slashing_kept.erase(it);
      }
      else
        ++it;
    }
    for (auto it = m_attester_slashing_kept.begin(); it != m_attester_slashing_kept.end(); )
    {
      if (slashing_done(it->first))
        it = m_attester_slashing_kept.erase(it);
      else if (pos::check_attester_slashing(*s, it->second, m_config, false, err))
      {
        m_attester_slashing_pool.insert(*it);
        it = m_attester_slashing_kept.erase(it);
      }
      else
        ++it;
    }
    // what waits in the pools: kept, if the head does not take it any more and it is not final
    // (as many as a pool holds; beyond that they are dropped as before)
    for (auto it = m_exit_pool.begin(); it != m_exit_pool.end(); )
    {
      if (!pos::check_voluntary_exit(*s, it->second, m_config, false, err))
      {
        if (!exit_done(it->first) && m_exit_kept.size() < MAX_POOLED_EXITS)
          m_exit_kept.insert(*it);
        it = m_exit_pool.erase(it);
      }
      else
        ++it;
    }
    for (auto it = m_proposer_slashing_pool.begin(); it != m_proposer_slashing_pool.end(); )
    {
      if (!pos::check_proposer_slashing(*s, it->second, m_config, false, err))
      {
        if (!slashing_done(it->first) && m_proposer_slashing_kept.size() < MAX_POOLED_SLASHINGS)
          m_proposer_slashing_kept.insert(*it);
        it = m_proposer_slashing_pool.erase(it);
      }
      else
        ++it;
    }
    for (auto it = m_attester_slashing_pool.begin(); it != m_attester_slashing_pool.end(); )
    {
      if (!pos::check_attester_slashing(*s, it->second, m_config, false, err))
      {
        if (!slashing_done(it->first) && m_attester_slashing_kept.size() < MAX_POOLED_SLASHINGS)
          m_attester_slashing_kept.insert(*it);
        it = m_attester_slashing_pool.erase(it);
      }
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
  bool pos_chain::get_signers(const block &b, const crypto::hash &id, pos::block_signers &signers) const
  {
    const pos::fork_choice::node *node = m_fc ? m_fc->get_node(id) : nullptr;
    if (!node || !node->post_state)
      return false;
    const pos::state &s = *node->post_state;
    signers = pos::block_signers();
    signers.proposer = b.pos_proposer_index;
    signers.period = pos::key_period(s.genesis_time, m_config.epoch_at_slot(b.pos_slot), m_config);
    signers.block_levels = pos::block_key_parameters(m_config).height;
    signers.vote_levels = pos::vote_key_parameters(m_config).height;
    for (const pos::attestation &a: b.pos_body.attestations)
    {
      pos::block_signers::voters voters;
      voters.period = pos::key_period(s.genesis_time, a.data.target.epoch, m_config);
      if (!pos::get_attesting_indices(s, a, m_config, voters.validators))
        return false;
      signers.votes.push_back(std::move(voters));
    }
    return true;
  }
  //------------------------------------------------------------------
  bool pos_chain::sign_block(const block &b, const crypto::hash &id, const pos::period_keys &keys, pos::hash_signature &signature) const
  {
    if (!m_started)
      return false;
    pos::block_proposal proposal;
    proposal.slot = b.pos_slot;
    proposal.proposer_index = b.pos_proposer_index;
    proposal.block_root = id;
    return keys.sign_block(m_anchor.genesis_time, b.pos_slot, pos::block_signing_root(proposal, m_config, m_anchor.id), signature);
  }
  //------------------------------------------------------------------
  bool pos_chain::make_block_body(const crypto::hash &parent, uint64_t slot, const pos::period_keys &keys, const std::vector<pos::deposit> &deposits,
      block &b, block_meta &meta, std::string &err) const
  {
    uint64_t &proposer_index = b.pos_proposer_index;
    pos::block_body &body = b.pos_body;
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
      if (keys.validator_key() != base->validators()[proposer_index].pubkey)
      {
        err = "the slot is not this validator's";
        return false;
      }

      body = pos::block_body();
      if (!keys.get_block_key(base->genesis_time, slot, body.randao_reveal))
      {
        err = "the keys are not those of the slot's period, or not made yet";
        return false;
      }
      std::string e;
      // The keys that the chain does not know yet: first those that this block is signed with, then what others have announced.
      const uint64_t epoch = base->current_epoch(c);
      const uint64_t period = pos::key_period(base->genesis_time, epoch, c);
      const pos::registered_keys *known = pos::get_registered_keys(*base, proposer_index, epoch, c);
      if (known && known->blocks != keys.blocks().root())
      {
        err = "the chain knows other keys of this validator for this period";
        return false;
      }
      const auto add_announcement = [&](uint64_t validator_index, uint64_t for_period, const pos::announced_keys &announced)
      {
        pos::key_announcement a;
        a.validator_index = validator_index;
        a.period = for_period;
        a.keys = announced;
        if (!pos::check_key_announcement(*base, a, c, true, e))
          return false;
        body.key_announcements.push_back(std::move(a));
        return true;
      };
      if (!known && !add_announcement(proposer_index, period, keys.announced()))
      {
        err = "the announcement of the keys does not hold: " + e;
        return false;
      }
      for (auto a = m_announced.lower_bound(std::make_pair(period, UINT64_C(0))); a != m_announced.end() && body.key_announcements.size() < c.max_key_announcements; ++a)
      {
        if (a->first == std::make_pair(period, proposer_index))
          continue;
        for (const pos::announced_keys &k: a->second)
          if (add_announcement(a->first.second, a->first.first, k))
            break;
      }

      b.pos_history = pos::get_block_history(*base, c);
      pos::block_info info;
      info.slot = slot;
      info.proposer_index = proposer_index;
      info.parent_root = parent;
      info.history = b.pos_history;
      info.body = &body;

      // the state as the block's votes, exits and proofs will find it: after the block's start
      pos::state work = *base;
      if (!pos::process_block(work, info, c, false, NULL, err))
        return false;

      // From the pools whatever the state takes, in the order in which a block's parts are
      // applied. Every signature is checked against this very state: what waits in the pools was
      // checked when it came, against the chain as it looked then, and a block with one part
      // that does not hold on its own chain is no block at all.
      // The same goes for the exits and proofs that a chain has taken and that are kept until
      // that is final (clean_pools()): this block's chain may be another one. One that its chain
      // has already is turned down before any signature is looked at.
      for (const auto *proofs: {&m_proposer_slashing_pool, &m_proposer_slashing_kept})
      {
        for (const auto &p: *proofs)
        {
          if (body.proposer_slashings.size() >= c.max_proposer_slashings)
            break;
          if (!pos::process_proposer_slashing(work, p.second, c, true, e))
            continue;
          body.proposer_slashings.push_back(p.second);
        }
      }
      for (const auto *proofs: {&m_attester_slashing_pool, &m_attester_slashing_kept})
      {
        for (const auto &p: *proofs)
        {
          if (body.attester_slashings.size() >= c.max_attester_slashings)
            break;
          if (!pos::process_attester_slashing(work, p.second, c, true, e))
            continue;
          body.attester_slashings.push_back(p.second);
        }
      }

      // votes: the newest first, and only those that still earn somebody something
      typedef std::pair<const crypto::hash, pooled_votes> pool_entry;
      std::vector<const pool_entry*> candidates;
      for (const pool_entry &p: m_vote_pool)
        if (p.second.data.slot + c.min_attestation_inclusion_delay <= slot)
          candidates.push_back(&p);
      std::sort(candidates.begin(), candidates.end(), [](const pool_entry *a, const pool_entry *b) {
        if (a->second.data.slot != b->second.data.slot)
          return a->second.data.slot > b->second.data.slot;
        if (a->second.signatures.size() != b->second.signatures.size())
          return a->second.signatures.size() > b->second.signatures.size();
        return memcmp(a->first.data, b->first.data, sizeof(a->first.data)) < 0;
      });
      for (const pool_entry *p: candidates)
      {
        if (body.attestations.size() >= c.max_attestations)
          break;
        // (one vote that does not hold on this chain does not keep the others out)
        pos::attestation a = p->second.to_attestation();
        if (!pos::trim_attestation(work, a, c, true) || !pos::process_attestation(work, a, c, false, e))
          continue;
        body.attestations.push_back(std::move(a));
      }

      if (deposits.size() > pos::MAX_DEPOSITS_PER_BLOCK)
      {
        err = "too many deposits";
        return false;
      }
      body.deposits = deposits;

      for (const auto *exits: {&m_exit_pool, &m_exit_kept})
      {
        for (const auto &p: *exits)
        {
          if (body.voluntary_exits.size() >= c.max_voluntary_exits)
            break;
          if (!pos::process_voluntary_exit(work, p.second, c, true, e))
            continue;
          body.voluntary_exits.push_back(p.second);
        }
      }

      // The state after the whole block, worked out as every other node will do it, signatures
      // and all: a validator signs no block that it has not seen to hold.
      pos::state after = *base;
      meta = block_meta();
      meta.slot = slot;
      meta.proposer_index = proposer_index;
      meta.parent = parent;
      meta.proposer_address = base->validators()[proposer_index].withdrawal;
      if (!pos::process_block(after, info, c, true, &meta.payouts, err))
      {
        // Cannot be: each part was checked against the state that it is applied to. The chain
        // needs the block more than the block needs them, so it is made without them.
        MERROR("Proof of stake: the announcements, votes, proofs and exits chosen for the block of slot " << slot << " do not hold together (" << err << "). The block is made without them");
        body.key_announcements.erase(body.key_announcements.begin() + (known ? 0 : 1), body.key_announcements.end());
        body.proposer_slashings.clear();
        body.attester_slashings.clear();
        body.attestations.clear();
        body.voluntary_exits.clear();
        after = *base;
        meta.payouts = pos::block_payouts();
        err.clear();
        if (!pos::process_block(after, info, c, true, &meta.payouts, err))
          return false;
      }
      b.pos_state_root = pos::state_root_for_block(after);
      set_pos_signatures_hash(b);
    }
    catch (const std::exception &ex)
    {
      err = ex.what();
      return false;
    }
    return true;
  }
}
