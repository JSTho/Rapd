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


#include <chrono>
#include <limits>

#include "blockchain.h"
#include "tx_pool.h"
#include "pos_tx.h"
#include "common/notify.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_config.h"
#include "misc_language.h"
#include "scope_guard.h"
#include "misc_log_ex.h"

#undef XCASH_DEFAULT_LOG_CATEGORY
#define XCASH_DEFAULT_LOG_CATEGORY "pos"

#define MERROR_VER(x) MCERROR("verify", x)

// The part of Blockchain that connects the chain of blocks with the validator proof of stake
// (pos_chain.h). From the block that proof of stake starts with, the fork choice says which
// blocks make the main chain: every proof of stake block whose proof of stake part is valid
// is kept, as an alternative block if it is not on the main chain, and the main chain is moved
// to the fork choice's head whenever that changes. A block's transactions are checked when the
// block joins the main chain.

using namespace cryptonote;

//------------------------------------------------------------------
bool Blockchain::set_pos_config(const pos::config &c)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  CHECK_AND_ASSERT_MES(m_db == nullptr, false, "the proof of stake rules have to be set before the chain is opened");
  std::string err;
  if (!m_pos.set_config(c, err))
  {
    MERROR("The proof of stake rules are not usable: " << err);
    return false;
  }
  m_pos_config_set = true;
  return true;
}
//------------------------------------------------------------------
bool Blockchain::pos_cannot_build_on(const crypto::hash &id) const
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  return m_pos.started() && !m_pos.has_block(id);
}
//------------------------------------------------------------------
uint64_t Blockchain::pos_now_ms() const
{
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}
//------------------------------------------------------------------
void Blockchain::get_pos_deposits(const std::vector<transaction> &txs, std::vector<pos::deposit> &deposits) const
{
  deposits.clear();
  for (const transaction &tx: txs)
  {
    pos::deposit d;
    if (get_pos_deposit_from_tx(tx, m_pos.config(), d))
      deposits.push_back(d);
  }
}
//------------------------------------------------------------------
bool Blockchain::rebuild_pos(uint64_t &bad_height)
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  bad_height = std::numeric_limits<uint64_t>::max();
  m_pos_rebuild_needed = true;  // until it has worked: if it fails, it is tried again with the next block
  if (m_pos.started())
    m_hardfork->remove_chain_fork(HF_VERSION_ETH_POS);
  m_pos.reset();
  m_pos_started = false;
  m_pos_pruned_checkpoint = pos::checkpoint();
  // the fork choice starts again from the main chain alone
  drop_pos_side_blocks();
  if (!m_pos.enabled())
  {
    m_pos_rebuild_needed = false;
    return true;
  }

  const uint64_t now_ms = pos_now_ms();
  m_db->block_txn_start(true);
  const epee::scope_guard txn_guard([this]() { m_db->block_txn_stop(); });
  const uint64_t height = m_db->height();
  uint64_t h = m_pos.config().deposit_start_height;
  uint64_t replayed = 0;
  try
  {
    // the blocks of the old kind from the start height for deposits on: the deposits in their transactions
    for (; h < height && !m_pos.started(); ++h)
    {
      const block b = m_db->get_block_from_height(h);
      if (b.major_version >= HF_VERSION_ETH_POS)
      {
        MERROR("The block at height " << h << " is a proof of stake block, and proof of stake has not started at that height");
        bad_height = h;
        m_pos_rebuild_needed = false;
        return true;
      }
      std::vector<transaction> txs;
      txs.reserve(b.tx_hashes.size());
      for (const crypto::hash &txid: b.tx_hashes)
      {
        cryptonote::blobdata bd;
        transaction tx;
        if (!m_db->get_pruned_tx_blob(txid, bd) || !parse_and_validate_tx_base_from_blob(bd, tx))
        {
          MERROR("Failed to read transaction " << txid << " of the block at height " << h);
          return false;
        }
        txs.push_back(std::move(tx));
      }
      std::vector<pos::deposit> deposits;
      get_pos_deposits(txs, deposits);
      if (m_pos.on_old_block_added(h, m_db->get_block_hash_from_height(h), b.timestamp, m_db->get_block_already_generated_coins(h), deposits, now_ms))
      {
        if (!m_hardfork->add_chain_fork(HF_VERSION_ETH_POS, h + 1))
        {
          MERROR("Proof of stake starts with block " << h << ", and its block version could not be added to the fork table");
          return false;
        }
      }
    }
    // the proof of stake blocks
    if (m_pos.started())
    {
      for (; h < height; ++h)
      {
        const block b = m_db->get_block_from_height(h);
        std::string err;
        if (b.major_version < HF_VERSION_ETH_POS)
        {
          MERROR("The block at height " << h << " is no proof of stake block, and proof of stake has started before it");
          bad_height = h;
          break;
        }
        if (!m_pos.replay_block(b, m_db->get_block_hash_from_height(h), err))
        {
          MERROR("The proof of stake block at height " << h << " does not follow the rules: " << err);
          bad_height = h;
          break;
        }
        ++replayed;
      }
      std::string err;
      if (!m_pos.replay_done(now_ms, err))
      {
        MERROR("Failed to set up the fork choice from the proof of stake blocks of the database: " << err);
        return false;
      }
    }
  }
  catch (const std::exception &e)
  {
    MERROR("Failed to work out the proof of stake state: " << e.what());
    return false;
  }
  m_pos_rebuild_needed = false;
  m_pos_started = m_pos.started();
  if (m_pos.started())
  {
    const pos::fork_choice *fc = m_pos.fork_choice();
    MGINFO("Proof of stake: started with block " << m_pos.anchor().height << ", " << replayed << " proof of stake block(s) read, slot " << fc->current_slot()
        << ", justified epoch " << fc->justified_checkpoint().epoch << ", final epoch " << fc->finalized_checkpoint().epoch);
  }
  else
  {
    MINFO("Proof of stake: not started. Deposits count from height " << m_pos.config().deposit_start_height << ", " << m_pos.old_deposit_count() << " deposit(s), "
        << m_pos.old_validator_count() << " of " << m_pos.config().min_genesis_active_validator_count << " validators with a full stake");
  }
  return true;
}
//------------------------------------------------------------------
void Blockchain::drop_pos_side_blocks()
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  size_t dropped = 0;
  for (auto it = m_alternative_chains.begin(); it != m_alternative_chains.end(); )
  {
    if (it->second.bl.major_version >= HF_VERSION_ETH_POS)
    {
      it = m_alternative_chains.erase(it);
      ++dropped;
    }
    else
      ++it;
  }
  if (dropped)
    MINFO("Proof of stake: " << dropped << " block(s) beside the main chain are dropped with the fork choice that knew them");
}
//------------------------------------------------------------------
bool Blockchain::handle_pos_block(const block &bl, const crypto::hash &id, block_verification_context &bvc)
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  bvc.m_added_to_main_chain = false;
  if (!m_pos.started())
  {
    // this chain has not got to the start of proof of stake: the block belongs further on
    MERROR_VER("Block with id: " << id << " is a proof of stake block, and this chain has not reached the start of proof of stake");
    bvc.m_marked_as_orphaned = true;
    return false;
  }
  if (m_pos_in_batch && !m_batch_success)
  {
    // A write of the database transaction that this block arrives in has failed: the
    // transaction is given up when it ends, and the proof of stake state is worked out again
    // from the database then. Nothing is held against the block or its sender.
    MERROR_VER("Block with id: " << id << " is not taken now: the database transaction that it arrives in has failed");
    return false;
  }

  // a block that names a transaction twice is no block, whoever signed it (the id covers the list)
  {
    std::unordered_set<crypto::hash> tx_ids;
    for (const crypto::hash &tx_id: bl.tx_hashes)
    {
      if (!tx_ids.insert(tx_id).second)
      {
        MERROR_VER("Block with id: " << id << " is invalid: it names transaction " << tx_id << " twice");
        m_invalid_blocks.insert(id);
        bvc.m_verifivation_failed = true;
        return false;
      }
    }
  }
  // Whoever hands in a block hands in its transactions before it, so they are in the pool or on the
  // chain now. Without one of them the block could not join the chain when the fork choice names it,
  // and nodes that hear of it from this one would ask for it in vain. (Nothing is wrong with the
  // block itself: it is taken when it comes with its transactions.)
  for (const crypto::hash &tx_id: bl.tx_hashes)
  {
    if (!m_tx_pool.have_tx(tx_id) && !m_db->tx_exists(tx_id))
    {
      MERROR_VER("Block with id: " << id << " is not taken: its transaction " << tx_id << " is missing");
      bvc.m_verifivation_failed = true;
      return false;
    }
  }

  const uint64_t now_ms = pos_now_ms();
  std::string err;
  const pos_chain::block_result res = m_pos.prepare_block(bl, id, now_ms, err);
  switch (res)
  {
    case pos_chain::block_result::ok:
      break;
    case pos_chain::block_result::orphan:
      if (m_db->block_exists(bl.prev_id))
      {
        // The parent is a block of this chain that the fork choice has left behind: it is before
        // the final checkpoint. Nothing that builds on it can be taken any more. The sender may be
        // an honest node that stood on the losing side of a split.
        MERROR_VER("Block with id: " << id << " builds on block " << bl.prev_id << ", which is before the final checkpoint");
        bvc.m_pos_conflicts_with_final = true;
        return false;
      }
      MERROR_VER("Block with id: " << id << " has a parent that is not known: " << bl.prev_id);
      bvc.m_marked_as_orphaned = true;
      return false;
    case pos_chain::block_result::future:
      // nothing is held against the block or its sender: it can come again when its slot has started
      MERROR_VER("Block with id: " << id << " is not taken now: " << err);
      return false;
    case pos_chain::block_result::bad_signature:
      // the id does not cover the signature: the same block may still come with the right one
      MERROR_VER("Block with id: " << id << " is refused: " << err);
      bvc.m_verifivation_failed = true;
      return false;
    case pos_chain::block_result::invalid:
      MERROR_VER("Block with id: " << id << " is invalid: " << err);
      m_invalid_blocks.insert(id);
      bvc.m_verifivation_failed = true;
      return false;
    default:
      MERROR("Block with id: " << id << " could not be checked: " << err);
      bvc.m_verifivation_failed = true;
      return false;
  }

  // the block's place in the chain: its parent is a block of the main chain or an alternative block
  block_extended_info bei = AUTO_VAL_INIT(bei);
  bei.bl = bl;
  bool parent_found = false;
  try
  {
    uint64_t parent_height = 0;
    if (m_db->block_exists(bl.prev_id, &parent_height))
    {
      bei.height = parent_height + 1;
      bei.cumulative_difficulty = m_db->get_block_cumulative_difficulty(parent_height) + 1;
      parent_found = true;
    }
    else
    {
      const auto parent = m_alternative_chains.find(bl.prev_id);
      if (parent != m_alternative_chains.end())
      {
        bei.height = parent->second.height + 1;
        bei.cumulative_difficulty = parent->second.cumulative_difficulty + 1;
        parent_found = true;
      }
    }
  }
  catch (const std::exception &e)
  {
    MERROR("Failed to look up the parent of block " << id << ": " << e.what());
  }
  if (!parent_found)
  {
    MERROR("Block with id: " << id << ": the fork choice knows its parent " << bl.prev_id << ", the chain does not");
    m_pos.discard_block(id);
    bvc.m_marked_as_orphaned = true;
    return false;
  }
  // the miner transaction names the block's height, and the id covers the miner transaction
  if (bl.miner_tx.vin.size() != 1 || bl.miner_tx.vin[0].type() != typeid(txin_gen) || boost::get<txin_gen>(bl.miner_tx.vin[0]).height != bei.height)
  {
    MERROR_VER("Block with id: " << id << " is invalid: its miner transaction does not name the height " << bei.height);
    m_pos.discard_block(id);
    m_invalid_blocks.insert(id);
    bvc.m_verifivation_failed = true;
    return false;
  }

  if (!m_pos.accept_block(bl, id, err))
  {
    MERROR_VER("Block with id: " << id << " is not taken by the fork choice: " << err);
    m_pos.discard_block(id);
    bvc.m_verifivation_failed = true;
    return false;
  }
  m_alternative_chains[id] = bei;
  MINFO("Proof of stake block " << id << " at height " << bei.height << ", slot " << bl.pos_slot << ", proposer " << bl.pos_proposer_index << ": taken");

  bool moved = true;
  try
  {
    update_pos_head();
  }
  catch (const std::exception &e)
  {
    MERROR("Proof of stake: exception while moving the chain to the fork choice's head: " << e.what());
    moved = false;
    if (m_pos_in_batch)
    {
      // the chain was being moved: what the database transaction holds now is not to be kept
      m_batch_success = false;
    }
    else
      reload_after_lost_batch();
  }
  if (!moved || (m_pos_in_batch && !m_batch_success))
  {
    // A write failed (see above). Whoever opened the database transaction gives it up; nothing
    // is held against the block or its sender.
    return false;
  }

  // A proposer that signs many blocks for one slot must not fill this node's memory: of its
  // blocks for the slot only a few are kept. The chain stands at the fork choice's head now, so
  // every block that is not on it and that nothing was built on can go.
  for (const crypto::hash &h: m_pos.get_surplus_blocks(id, [this](const crypto::hash &h) { return m_db->block_exists(h); }))
  {
    if (!m_pos.evict_block(h))
      continue;
    m_alternative_chains.erase(h);
    bvc.m_pos_surplus = true;
    MINFO("Proof of stake: block " << h << " is let go: proposer " << bl.pos_proposer_index << " signed more blocks for slot " << bl.pos_slot << " than are kept");
  }

  if (m_db->block_exists(id))
  {
    bvc.m_added_to_main_chain = true;
    return true;
  }
  if (m_alternative_chains.count(id))
  {
    // a valid block beside the main chain. Other nodes have to hear of it as well: their
    // validators can only vote for what they have seen
    bvc.m_pos_side_block = true;
    return true;
  }
  // its transactions were looked at and it was dropped
  bvc.m_verifivation_failed = true;
  return false;
}
//------------------------------------------------------------------
bool Blockchain::update_pos_head()
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  if (!m_pos.started())
    return false;

  bool changed = false;
  const bool was_switching = m_pos_switching;
  m_pos_switching = true;
  const epee::scope_guard switching_guard([this, was_switching]() { m_pos_switching = was_switching; });
  // the blocks of the chain as it is now that leave it, the newest first
  const uint64_t old_height = m_db->height();
  std::vector<crypto::hash> left;

  // every round either ends the loop or takes at least one block out of the fork choice
  for (;;)
  {
    // After a failed write the database transaction holds a part of a block: nothing can be
    // judged in it any more. Whoever opened it gives it up and has the proof of stake state
    // worked out again from the database.
    if (m_pos_in_batch && !m_batch_success)
      return changed;
    const crypto::hash head = m_pos.get_head();
    if (head == crypto::null_hash || head == get_tail_id())
      break;

    // the blocks from the head down to the first one that is on the main chain
    std::vector<crypto::hash> branch;
    crypto::hash cur = head;
    bool known = true;
    while (!m_db->block_exists(cur))
    {
      const auto alt = m_alternative_chains.find(cur);
      if (alt == m_alternative_chains.end())
      {
        known = false;
        break;
      }
      branch.push_back(cur);
      cur = alt->second.bl.prev_id;
    }
    if (!known)
    {
      // cannot be: every block of the fork choice is on the main chain or an alternative block
      MERROR("Proof of stake: the fork choice names block " << cur << ", which the chain does not have. It is forgotten.");
      const std::vector<crypto::hash> gone = m_pos.forget_block(cur);
      for (const crypto::hash &h: gone)
        m_alternative_chains.erase(h);
      // (nor may this go round for ever if the fork choice does not know the block itself)
      if (gone.empty())
        break;
      continue;
    }
    const uint64_t split_height = m_db->get_block_height(cur);
    if (split_height < m_pos.anchor().height)
    {
      MERROR("Proof of stake: the fork choice's head " << head << " does not descend from the block that proof of stake started with");
      break;
    }

    // the main chain's blocks above the split leave it and become alternative blocks
    uint64_t popped = 0;
    while (m_db->height() > split_height + 1)
    {
      block_extended_info bei = AUTO_VAL_INIT(bei);
      bei.height = m_db->height() - 1;
      bei.cumulative_difficulty = m_db->get_block_cumulative_difficulty(bei.height);
      bei.block_cumulative_weight = m_db->get_block_weight(bei.height);
      bei.already_generated_coins = m_db->get_block_already_generated_coins(bei.height);
      bei.bl = pop_block_from_blockchain(true);
      const crypto::hash id = get_block_hash(bei.bl);
      m_alternative_chains[id] = bei;
      if (bei.height + left.size() + 1 == old_height)
        left.push_back(id);
      ++popped;
      changed = true;
    }
    if (popped > 0)
    {
      m_hardfork->reorganize_from_chain_height(m_db->height());
      MGINFO("Proof of stake: the fork choice names another head. " << popped << " block(s) left the chain, down to height " << split_height);
    }

    // the head's branch joins the main chain, block after block
    bool failed = false;
    crypto::hash failed_id = crypto::null_hash;
    for (auto it = branch.rbegin(); it != branch.rend(); ++it)
    {
      const auto alt = m_alternative_chains.find(*it);
      if (alt == m_alternative_chains.end())
      {
        failed = true;
        failed_id = *it;
        m_pos_fail_reason = pos_fail_internal;
        break;
      }
      const block b = alt->second.bl;
      block_verification_context bvc = {};
      bool r = false;
      try
      {
        r = handle_block_to_main_chain(b, *it, bvc);
      }
      catch (const std::exception &e)
      {
        MERROR("Proof of stake: exception while adding block " << *it << " to the chain: " << e.what());
        m_pos_fail_reason = pos_fail_internal;
        r = false;
      }
      if (!r || !bvc.m_added_to_main_chain)
      {
        failed = true;
        failed_id = *it;
        break;
      }
      m_alternative_chains.erase(*it);
      changed = true;
    }
    if (failed && m_pos_in_batch && !m_batch_success)
    {
      MERROR("Proof of stake: a write to the database failed while block " << failed_id << " was added. The database transaction is given up");
      return changed;
    }
    if (failed)
    {
      // The block's transactions or its miner transaction do not hold on this chain, and so
      // nothing that builds on it does. Without it the fork choice names another head.
      const std::vector<crypto::hash> gone = m_pos.forget_block(failed_id);
      for (const crypto::hash &h: gone)
        m_alternative_chains.erase(h);
      m_alternative_chains.erase(failed_id);
      if (m_pos_fail_reason == pos_fail_block)
      {
        m_invalid_blocks.insert(failed_id);
        MGINFO("Proof of stake: block " << failed_id << " is invalid. It is dropped with " << (gone.empty() ? 0 : gone.size() - 1) << " block(s) built on it");
      }
      else
      {
        // not the block's fault as far as this node can tell: it may be taken when it comes again
        MGINFO("Proof of stake: block " << failed_id << " could not be added to the chain (" << (m_pos_fail_reason == pos_fail_missing_tx ? "a transaction of it is missing" : "internal error")
            << "). It is dropped with " << (gone.empty() ? 0 : gone.size() - 1) << " block(s) built on it");
      }
      if (gone.empty())
      {
        // the fork choice did not know the block: nothing changed, so do not go round again
        MERROR("Proof of stake: block " << failed_id << " was not known to the fork choice");
        break;
      }
    }
  }

  // Finality. The head descends from the final checkpoint, so its block is on the main chain
  // now: what does not descend from it can be forgotten for good.
  const pos::fork_choice *fc = m_pos.fork_choice();
  const pos::checkpoint final_checkpoint = fc->finalized_checkpoint();
  if (final_checkpoint != m_pos_pruned_checkpoint && final_checkpoint.epoch > pos::GENESIS_EPOCH)
  {
    uint64_t final_height = 0;
    if (m_db->block_exists(final_checkpoint.root, &final_height))
    {
      size_t dropped = 0;
      for (const crypto::hash &h: m_pos.prune())
        dropped += m_alternative_chains.erase(h);
      m_pos_pruned_checkpoint = final_checkpoint;
      MGINFO("Proof of stake: epoch " << final_checkpoint.epoch << " is final. Its first block is at height " << final_height << " <" << final_checkpoint.root << ">"
          << (dropped ? ", " + std::to_string(dropped) + " block(s) beside the final chain are dropped" : std::string()));
    }
  }

  // For the operator's program for reorganisations. A branch that turned out to be invalid may have
  // been left again: what counts is where the chain differs from the one before this call.
  if (!left.empty())
  {
    const uint64_t height = m_db->height();
    uint64_t split_height = old_height - left.size();
    while (split_height < old_height && split_height < height && m_db->get_block_hash_from_height(split_height) == left[old_height - 1 - split_height])
      ++split_height;
    if (split_height < old_height)
      m_pos_reorgs.push_back({split_height, height, old_height - split_height});
    // (in a database transaction: when that is written)
    if (!m_pos_in_batch)
      tell_pos_reorgs(true);
  }
  return changed;
}
//------------------------------------------------------------------
void Blockchain::tell_pos_reorgs(bool lasting)
{
  std::vector<pos_reorg> reorgs;
  reorgs.swap(m_pos_reorgs);
  const std::shared_ptr<tools::Notify> reorg_notify = m_reorg_notify;
  if (!lasting || !reorg_notify)
    return;
  for (const pos_reorg &r: reorgs)
    reorg_notify->notify("%s", std::to_string(r.split_height).c_str(), "%h", std::to_string(r.height).c_str(),
        "%n", std::to_string(r.height - r.split_height).c_str(), "%d", std::to_string(r.discarded).c_str(), NULL);
}
//------------------------------------------------------------------
bool Blockchain::get_pos_fee_amount(size_t median_weight, size_t block_weight, uint64_t fee, uint64_t already_generated_coins, uint8_t version, uint64_t height, uint64_t &fee_amount, uint64_t &base_reward) const
{
  // What the old rules made a block's miner lose of the block subsidy for a block above the
  // median weight, a proof of stake block loses of its fees: the fees have to cover it.
  uint64_t full_reward = 0;
  if (!get_block_reward(median_weight, block_weight, already_generated_coins, base_reward, version, height))
  {
    MERROR_VER("block weight " << block_weight << " is bigger than allowed for this blockchain");
    return false;
  }
  if (!get_block_reward(median_weight, 0, already_generated_coins, full_reward, version, height))
    return false;
  const uint64_t penalty = full_reward > base_reward ? full_reward - base_reward : 0;
  if (fee < penalty)
  {
    MERROR_VER("the block's fees " << print_money(fee) << " do not cover the penalty for its weight, " << print_money(penalty));
    return false;
  }
  fee_amount = fee - penalty;
  return true;
}
//------------------------------------------------------------------
bool Blockchain::validate_pos_miner_transaction(const block &b, const pos_chain::block_meta &meta, size_t cumulative_block_weight, uint64_t fee, uint64_t &base_reward, uint64_t already_generated_coins, uint8_t version)
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  std::vector<size_t> last_blocks_weights;
  get_last_n_blocks_weights(last_blocks_weights, CRYPTONOTE_REWARD_BLOCKS_WINDOW);
  uint64_t fee_amount = 0;
  if (!get_pos_fee_amount(epee::misc_utils::median(last_blocks_weights), cumulative_block_weight, fee, already_generated_coins, version, m_db->height(), fee_amount, base_reward))
    return false;

  // a proof of stake block creates no coins of its own: its miner transaction pays out what the
  // validators' state says, and the fees. Nothing in it is the proposer's choice.
  transaction expected;
  if (!construct_pos_miner_tx(m_db->height(), b.prev_id, meta.withdrawals, fee_amount, meta.proposer_address, expected))
  {
    MERROR("Failed to construct the miner transaction that the block has to have");
    m_pos_fail_reason = pos_fail_internal;
    return false;
  }
  if (tx_to_blob(expected) != tx_to_blob(b.miner_tx))
  {
    MERROR_VER("the miner transaction is not the one that pays the block's " << meta.withdrawals.size() << " withdrawal(s) and " << print_money(fee_amount) << " of fees to the proposer");
    return false;
  }
  return true;
}
//------------------------------------------------------------------
bool Blockchain::pos_tick()
{
  if (!m_pos_started)
    return false;
  {
    CRITICAL_REGION_LOCAL(m_blockchain_lock);
    if (!m_pos.started())
      return false;
    m_pos.on_tick(pos_now_ms());
    if (m_pos.get_head() == get_tail_id() && m_pos.fork_choice()->finalized_checkpoint() == m_pos_pruned_checkpoint)
      return false;
    if (m_pos.fork_choice()->finalized_checkpoint().epoch == pos::GENESIS_EPOCH && m_pos.get_head() == get_tail_id())
      return false;
  }
  // the pool's lock comes before the chain's
  CRITICAL_REGION_LOCAL(m_tx_pool);
  CRITICAL_REGION_LOCAL1(m_blockchain_lock);
  if (!m_pos.started())
    return false;
  return update_pos_head_in_batch();
}
//------------------------------------------------------------------
bool Blockchain::update_pos_head_in_batch()
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  const bool stop_batch = m_db->batch_start();
  const bool was_in_batch = m_pos_in_batch;
  if (stop_batch)
  {
    m_pos_in_batch = true;
    m_batch_success = true;
  }
  bool changed = false, failed = false;
  try
  {
    changed = update_pos_head();
  }
  catch (const std::exception &e)
  {
    MERROR("Proof of stake: exception while moving the chain to the fork choice's head: " << e.what());
    failed = true;
  }
  if (!stop_batch)
  {
    // no database transaction of this call's own: one is open already
    if (failed)
    {
      if (m_pos_in_batch)
      {
        // its owner looks at this, gives the transaction up and has the proof of stake state worked out again
        m_batch_success = false;
      }
      else
        reload_after_lost_batch();
      return true;
    }
    return changed;
  }
  m_pos_in_batch = was_in_batch;
  bool lasting = false;
  try
  {
    // After a failure what the transaction holds is not to be kept: a block that was written in
    // part, or a chain that was moved halfway.
    if (failed || !m_batch_success)
      m_db->batch_abort();
    else
    {
      m_db->batch_stop();
      lasting = true;
    }
  }
  catch (const std::exception &e)
  {
    MERROR("Proof of stake: the database transaction could not be ended as it should: " << e.what());
  }
  m_batch_success = true;
  tell_pos_reorgs(lasting);
  if (!lasting)
  {
    // the database is as it was before this call
    reload_after_lost_batch();
    return true;
  }
  return changed;
}
//------------------------------------------------------------------
pos_chain::message_result Blockchain::add_pos_attestation(const pos::single_attestation &vote, std::string &err)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  if (!m_pos.started())
  {
    err = "proof of stake has not started";
    return pos_chain::message_result::later;
  }
  return m_pos.add_attestation(vote, pos_now_ms(), err);
}
//------------------------------------------------------------------
pos_chain::message_result Blockchain::add_pos_voluntary_exit(const pos::signed_voluntary_exit &e, std::string &err)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  if (!m_pos.started())
  {
    err = "proof of stake has not started";
    return pos_chain::message_result::later;
  }
  return m_pos.add_voluntary_exit(e, pos_now_ms(), err);
}
//------------------------------------------------------------------
pos_chain::message_result Blockchain::add_pos_proposer_slashing(const pos::proposer_slashing &ps, std::string &err)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  if (!m_pos.started())
  {
    err = "proof of stake has not started";
    return pos_chain::message_result::later;
  }
  return m_pos.add_proposer_slashing(ps, pos_now_ms(), err);
}
//------------------------------------------------------------------
pos_chain::message_result Blockchain::add_pos_attester_slashing(const pos::attester_slashing &as, std::string &err)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  if (!m_pos.started())
  {
    err = "proof of stake has not started";
    return pos_chain::message_result::later;
  }
  return m_pos.add_attester_slashing(as, pos_now_ms(), err);
}
//------------------------------------------------------------------
void Blockchain::take_new_pos_proofs(std::vector<pos::proposer_slashing> &proposer_slashings, std::vector<pos::attester_slashing> &attester_slashings)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  m_pos.take_new_proofs(proposer_slashings, attester_slashings);
}
//------------------------------------------------------------------
void Blockchain::take_late_pos_votes(std::vector<pos::single_attestation> &votes)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  m_pos.take_late_votes(votes);
}
//------------------------------------------------------------------
bool Blockchain::create_pos_block(const pos::bls_secret_key &key, uint64_t slot, bool with_transactions, block &b, std::string &err)
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  m_tx_pool.lock();
  const epee::scope_guard unlock_guard([this]() { m_tx_pool.unlock(); });
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  if (!m_pos.started())
  {
    err = "proof of stake has not started";
    return false;
  }
  // the block goes on top of the fork choice's head as it is now
  m_pos.on_tick(pos_now_ms());
  update_pos_head_in_batch();
  if (!m_pos.started())
  {
    err = "proof of stake has not started";
    return false;
  }
  const crypto::hash parent = get_tail_id();
  if (m_pos.get_head() != parent)
  {
    err = "the chain does not end with the block that the fork choice names";
    return false;
  }
  if (slot > (std::numeric_limits<uint64_t>::max() / 1000 - m_pos.anchor().timestamp) / m_pos.config().seconds_per_slot)
  {
    err = "the slot is out of range";
    return false;
  }

  const uint64_t height = m_db->height();
  const uint8_t version = m_hardfork->get_current_version();
  b = block();
  b.major_version = version;
  b.minor_version = m_hardfork->get_ideal_version();
  b.prev_id = parent;
  b.timestamp = m_pos.anchor().timestamp + slot * m_pos.config().seconds_per_slot;
  b.nonce = 0;
  b.pos_slot = slot;
  CHECK_AND_ASSERT_MES(b.major_version >= HF_VERSION_ETH_POS, false, "the fork table does not name the proof of stake version for the next block");

  const uint64_t already_generated_coins = m_db->get_block_already_generated_coins(height - 1);
  std::vector<size_t> last_blocks_weights;
  get_last_n_blocks_weights(last_blocks_weights, CRYPTONOTE_REWARD_BLOCKS_WINDOW);
  const size_t median_weight = epee::misc_utils::median(last_blocks_weights);

  // the transactions, chosen as for a block of the old kind
  struct chosen_tx
  {
    uint64_t weight;
    uint64_t fee;
    bool has_deposit;
    pos::deposit deposit;
  };
  std::vector<chosen_tx> chosen;
  if (with_transactions)
  {
    size_t txs_weight = 0;
    uint64_t fee = 0, expected_reward = 0;
    if (!m_tx_pool.fill_block_template(b, m_current_block_cumul_weight_limit / 2, already_generated_coins, txs_weight, fee, expected_reward, version, height))
    {
      err = "failed to choose transactions from the pool";
      return false;
    }
    chosen.reserve(b.tx_hashes.size());
    size_t n_deposits = 0;
    std::vector<crypto::hash> kept;
    kept.reserve(b.tx_hashes.size());
    for (const crypto::hash &tx_id: b.tx_hashes)
    {
      chosen_tx c = AUTO_VAL_INIT(c);
      cryptonote::blobdata bd;
      transaction tx;
      txpool_tx_meta_t meta;
      if (!m_tx_pool.get_transaction(tx_id, bd) || !parse_and_validate_tx_from_blob(bd, tx) || !m_db->get_txpool_tx_meta(tx_id, meta))
      {
        // leave it and everything after it out
        break;
      }
      // The pool chose by the clock. The block is checked with its own time, the start of its
      // slot, which is behind the clock: a transaction that spends an output whose unlock time
      // lies between the two is not for this block.
      if (!is_pos_tx_unlocked_at(tx, b.timestamp))
        continue;
      c.weight = meta.weight;
      c.fee = meta.fee;
      c.has_deposit = get_pos_deposit_from_tx(tx, m_pos.config(), c.deposit);
      if (c.has_deposit && ++n_deposits > pos::MAX_DEPOSITS_PER_BLOCK)
        break;
      kept.push_back(tx_id);
      chosen.push_back(c);
    }
    b.tx_hashes.swap(kept);
  }

  // The miner transaction pays the withdrawals that the state names and the fees less the
  // weight penalty. Its own size is part of the block's weight, so the fee amount is found by
  // trying; if the fees do not cover the penalty the last transaction is left out.
  for (;;)
  {
    std::vector<pos::deposit> deposits;
    uint64_t fee = 0;
    size_t txs_weight = 0;
    for (const chosen_tx &c: chosen)
    {
      if (c.has_deposit)
        deposits.push_back(c.deposit);
      fee += c.fee;
      txs_weight += c.weight;
    }
    uint64_t proposer_index = 0;
    crypto::hash state_root = crypto::null_hash;
    pos_chain::block_meta meta;
    if (!m_pos.make_block_body(parent, slot, key, deposits, proposer_index, b.pos_body, state_root, meta, err))
      return false;
    b.pos_proposer_index = proposer_index;
    b.pos_state_root = state_root;

    bool done = false;
    uint64_t fee_amount = fee;
    for (size_t tries = 0; tries < 10 && !done; ++tries)
    {
      if (!construct_pos_miner_tx(height, parent, meta.withdrawals, fee_amount, meta.proposer_address, b.miner_tx))
      {
        err = "failed to construct the miner transaction";
        return false;
      }
      uint64_t amount = 0, base_reward = 0;
      if (!get_pos_fee_amount(median_weight, txs_weight + get_transaction_weight(b.miner_tx), fee, already_generated_coins, version, height, amount, base_reward))
        break;
      if (amount == fee_amount)
        done = true;
      else
        fee_amount = amount;
    }
    if (done)
      break;
    if (chosen.empty())
    {
      err = "failed to make a block that the rules for its weight allow";
      return false;
    }
    chosen.pop_back();
    b.tx_hashes.pop_back();
  }
  b.invalidate_hashes();
  return true;
}
