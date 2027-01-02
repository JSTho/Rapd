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

#include <boost/filesystem.hpp>

#include "blockchain.h"
#include "tx_pool.h"
#include "pos_tx.h"
#include "pos_validator.h"
#include "pos/pos_tax.h"
#include "common/notify.h"
#include "common/pruning.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_config.h"
#include "serialization/binary_utils.h"
#include "serialization/string.h"
#include "file_io_utils.h"
#include "wipeable_string.h"
#include "misc_language.h"
#include "time_helper.h"
#include "scope_guard.h"
#include "misc_log_ex.h"

#undef RAPIDLY_DEFAULT_LOG_CATEGORY
#define RAPIDLY_DEFAULT_LOG_CATEGORY "pos"

#define MERROR_VER(x) MCERROR("verify", x)

// The part of Blockchain that connects the chain of blocks with the validator proof of stake
// (pos_chain.h). From the block that proof of stake starts with, the fork choice says which
// blocks make the main chain: every proof of stake block whose proof of stake part is valid
// is kept, as an alternative block if it is not on the main chain, and the main chain is moved
// to the fork choice's head whenever that changes. A block's transactions are checked when the
// block joins the main chain.

using namespace cryptonote;

namespace
{
  // Every transaction in a block spends something: it has a key image, an output key and a
  // signature, 128 bytes together. So none weighs less than this.
  const uint64_t MIN_TX_WEIGHT = 100;

  // The file of the proof of stake state for restarts (store_pos_state()): this mark, a
  // stored_pos_state, and a hash of both. A file of another version is not read: the version
  // changes with the fields of the state and with what a block does to them (pos_state.h).
  const char POS_STATE_FILE_MARK[8] = {'R', 'a', 'p', 'd', 'P', 'o', 'S', '\n'};
  // (2: the tax on the coins at stake; 3: hash-based one-time keys)
  const uint32_t POS_STATE_FILE_VERSION = 4;
  // A restart takes in the blocks after the stored state; those of this many seconds cost it
  // well under a second. So the state is not stored more often.
  const uint64_t POS_STATE_STORE_SECONDS = 300;

  struct stored_pos_state
  {
    uint32_t version;
    crypto::hash rules;         // pos::config_hash() of the rules that it was worked out under
    crypto::hash anchor;        // the block that proof of stake started from
    uint64_t height;            // of the block that the state is the state after
    crypto::hash block;
    std::string state;          // pos::state::store()

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(version)
      FIELD(rules)
      FIELD(anchor)
      VARINT_FIELD(height)
      FIELD(block)
      FIELD(state)
    END_SERIALIZE()
  };

  // the height that a block's miner transaction names
  bool get_named_height(const block &b, uint64_t &height)
  {
    if (b.miner_tx.vin.size() != 1 || b.miner_tx.vin[0].type() != typeid(txin_gen))
      return false;
    height = boost::get<txin_gen>(b.miner_tx.vin[0]).height;
    return true;
  }

  // what clean_up_old_blocks() does at most in one go, for it holds the chain's lock: entries of the database that are
  // removed, and groups of block ids that are worked out
  const size_t CLEAN_UP_ENTRIES = 4096;
  const size_t CLEAN_UP_GROUPS = 64;
  // and the proofs of this many blocks at once, as long as it has not taken this much time
  const size_t CLEAN_UP_BLOCKS = 8;
  const uint64_t CLEAN_UP_MILLISECONDS = 50;

  // the address that a miner transaction pays to
  pos::withdrawal_address payout_address(const account_public_address &address)
  {
    pos::withdrawal_address a;
    a.spend = address.m_spend_public_key;
    a.view = address.m_view_public_key;
    return a;
  }
}

//------------------------------------------------------------------
bool Blockchain::set_pos_config(const pos::config &c, const crypto::hash &start_parent_id, const std::vector<pos::deposit> &start_validators)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  CHECK_AND_ASSERT_MES(m_db == nullptr, false, "the proof of stake rules have to be set before the chain is opened");
  std::string err;
  if (!m_pos.set_config(c, err))
  {
    MERROR("The proof of stake rules are not usable: " << err);
    return false;
  }
  if (c.named_start() && !m_pos.set_start(start_parent_id, start_validators, err))
  {
    MERROR("The start of proof of stake is not usable: " << err);
    return false;
  }
  m_pos_config_set = true;
  return true;
}
//------------------------------------------------------------------
bool Blockchain::pos_cannot_take(const crypto::hash &id, const crypto::hash &prev_id) const
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  return m_pos.started() && (!m_pos.has_block(prev_id) || m_pos_before_final.count(id));
}
//------------------------------------------------------------------
uint64_t Blockchain::pos_now_ms() const
{
  if (m_pos_clock)
    return m_pos_clock();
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
  bool stored_state_failed = false;
  const bool ok = rebuild_pos(bad_height, true, stored_state_failed);
  if (!stored_state_failed)
    return ok;
  MWARNING("Proof of stake: the blocks after the stored state could not all be taken in. All proof of stake blocks are read again");
  return rebuild_pos(bad_height, false, stored_state_failed);
}
//------------------------------------------------------------------
bool Blockchain::set_pos_fork_height(uint64_t height)
{
  if (m_hardfork->get_earliest_ideal_height_for_version(HF_VERSION_ETH_POS) == height)
    return true;
  m_hardfork->remove_chain_fork(HF_VERSION_ETH_POS);
  return height == std::numeric_limits<uint64_t>::max() || m_hardfork->add_chain_fork(HF_VERSION_ETH_POS, height);
}
//------------------------------------------------------------------
bool Blockchain::rebuild_pos(uint64_t &bad_height, bool use_stored_state, bool &stored_state_failed)
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  bad_height = std::numeric_limits<uint64_t>::max();
  stored_state_failed = false;
  m_pos_stored_block = crypto::null_hash;
  m_pos_stored_slot = 0;
  const auto forget = [this]()
  {
    m_pos.reset();
    m_pos_started = false;
  };
  // The fork table keeps the version of proof of stake until it is known that it starts at another
  // height, or not at all. While the state cannot be worked out this node still tells its peers the
  // version of its top block, and they do not stay with a node that names a wrong one.
  constexpr uint64_t no_height = std::numeric_limits<uint64_t>::max();
  const auto set_fork_height = [this](uint64_t height) { return set_pos_fork_height(height); };
  // (this comes first and is taken back last, so that nobody sees that proof of stake has not started
  // without seeing that the state is not known, see pos_may_have_started())
  m_pos_rebuild_needed = true;  // until it has worked: if it fails, it is tried again, see retry_reload()
  forget();
  // (and a state that was worked out in part is none)
  const epee::scope_guard forget_after_failure([&]() { if (m_pos_rebuild_needed) forget(); });
  m_pos_pruned_checkpoint = pos::checkpoint();
  m_pos_before_final.clear();
  m_history_groups.clear();
  // the fork choice starts again from the main chain alone
  drop_pos_side_blocks();
  if (!m_pos.enabled())
  {
    set_fork_height(no_height);
    m_pos_rebuild_needed = false;
    return true;
  }

  const uint64_t now_ms = pos_now_ms();
  const db_rtxn_guard rtxn_guard(*m_db);
  const uint64_t height = m_db->height();
  const bool named_start = m_pos.config().named_start();
  uint64_t h = named_start ? m_pos.config().start_height : m_pos.config().deposit_start_height;
  uint64_t replayed = 0;
  uint64_t from_stored = 0;     // the height of the block whose stored state the replay started from
  try
  {
    // A named start: its height is known whatever the chain holds, and the block before it is the last of the old kind.
    if (named_start)
    {
      if (!set_fork_height(h))
      {
        MERROR("Proof of stake starts at height " << h << ", and its block version could not be added to the fork table");
        return false;
      }
      if (h <= height)
      {
        const block b = m_db->get_block_from_height(h - 1);
        if (b.major_version >= HF_VERSION_ETH_POS || !m_pos.on_old_block_added(h - 1, m_db->get_block_hash_from_height(h - 1), b.timestamp, m_db->get_block_already_generated_coins(h - 1), std::vector<pos::deposit>(), now_ms))
        {
          // the chain of the database is not this network's: its blocks from that one on leave (see init())
          MERROR("The block at height " << h - 1 << " is not the block that proof of stake starts from" << (m_pos.start_failure().empty() ? std::string() : ": " + m_pos.start_failure()));
          bad_height = h - 1;
          m_pos_rebuild_needed = false;
          return true;
        }
      }
    }
    // the blocks of the old kind from the start height for deposits on: the deposits in their transactions
    for (; !named_start && h < height && !m_pos.started(); ++h)
    {
      const block b = m_db->get_block_from_height(h);
      if (b.major_version >= HF_VERSION_ETH_POS)
      {
        MERROR("The block at height " << h << " is a proof of stake block, and proof of stake has not started at that height");
        bad_height = h;
        set_fork_height(no_height);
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
        if (!set_fork_height(h + 1))
        {
          MERROR("Proof of stake starts with block " << h << ", and its block version could not be added to the fork table");
          return false;
        }
      }
    }
    // the proof of stake blocks, from the state after one of them if that was stored
    if (m_pos.started())
    {
      if (use_stored_state)
      {
        uint64_t stored_height = 0;
        crypto::hash stored_id;
        std::shared_ptr<pos::state> stored;
        std::string err;
        if (load_pos_state(height, stored_height, stored_id, stored))
        {
          if (m_pos.seed_replay(stored_id, stored, err))
          {
            from_stored = stored_height;
            m_pos_stored_block = stored_id;
            m_pos_stored_slot = stored->slot;
            h = stored_height + 1;
          }
          else
            MWARNING("The stored proof of stake state is not used: " << err);
        }
      }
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
      // What the blocks before the stored state would show is not known: they are read as well.
      if (from_stored && bad_height != no_height)
      {
        stored_state_failed = true;
        return false;
      }
      std::string err;
      if (!m_pos.replay_done(now_ms, err))
      {
        if (from_stored)
        {
          MWARNING("Proof of stake: the fork choice could not be set up from the stored state and the blocks after it: " << err);
          stored_state_failed = true;
          return false;
        }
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
  if (!m_pos.started() && !named_start)
    set_fork_height(no_height);
  m_pos_started = m_pos.started();
  m_pos_rebuild_needed = false;
  if (m_pos.started())
  {
    const pos::fork_choice *fc = m_pos.fork_choice();
    MGINFO("Proof of stake: started with block " << m_pos.anchor().height << ", " << replayed << " proof of stake block(s) read"
        << (from_stored ? " after the stored state of block " + std::to_string(from_stored) : std::string()) << ", slot " << fc->current_slot()
        << ", justified epoch " << fc->justified_checkpoint().epoch << ", final epoch " << fc->finalized_checkpoint().epoch);
    // (after a replay of all blocks, so that the next start needs no more)
    store_pos_state();
  }
  else if (named_start)
  {
    MINFO("Proof of stake: not started. It starts with the block at height " << m_pos.config().start_height << ", and the chain has " << height << " block(s)");
  }
  else
  {
    MINFO("Proof of stake: not started. Deposits count from height " << m_pos.config().deposit_start_height << ", " << m_pos.old_deposit_count() << " deposit(s), "
        << m_pos.old_validator_count() << " of " << m_pos.config().min_genesis_active_validator_count << " validators with a stake");
  }
  return true;
}
//------------------------------------------------------------------
bool Blockchain::load_pos_state(uint64_t db_height, uint64_t &height, crypto::hash &id, std::shared_ptr<pos::state> &s)
{
  if (m_pos_state_file.empty())
    return false;
  boost::system::error_code ec;
  if (!boost::filesystem::exists(m_pos_state_file, ec))
    return false;
  const auto unusable = [this](const char *why)
  {
    MWARNING("The proof of stake state stored in " << m_pos_state_file << " is not used: " << why << ". All proof of stake blocks are read");
    return false;
  };
  std::string text;
  if (!epee::file_io_utils::load_file_to_string(m_pos_state_file, text, std::numeric_limits<size_t>::max()))
    return unusable("the file cannot be read");
  constexpr size_t mark_size = sizeof(POS_STATE_FILE_MARK), sum_size = sizeof(crypto::hash);
  if (text.size() < mark_size + sum_size || memcmp(text.data(), POS_STATE_FILE_MARK, mark_size) != 0)
    return unusable("it is no such file");
  const crypto::hash sum = pos::sha256(text.data(), text.size() - sum_size);
  if (memcmp(sum.data, text.data() + text.size() - sum_size, sum_size) != 0)
    return unusable("it is damaged");
  stored_pos_state f;
  if (!::serialization::parse_binary(text.substr(mark_size, text.size() - mark_size - sum_size), f))
    return unusable("it is damaged");
  if (f.version != POS_STATE_FILE_VERSION)
    return unusable("it was written by a program of another version");
  if (f.rules != m_pos.rules_hash())
    return unusable("it was worked out under other proof of stake rules");
  if (f.anchor != m_pos.anchor().id)
    return unusable("proof of stake started from another block");
  if (f.height <= m_pos.anchor().height || f.height >= db_height || m_db->get_block_hash_from_height(f.height) != f.block)
    return unusable("its block is not in the chain, or it is the chain's last");
  const block b = m_db->get_block_from_height(f.height);
  std::shared_ptr<pos::state> st = std::make_shared<pos::state>();
  if (b.major_version < HF_VERSION_ETH_POS || !st->load(f.state, m_pos.config()))
    return unusable("it holds no state of a proof of stake block");
  // what the block says about the state after it, and what the replay would check of it
  if (st->slot != b.pos_slot || st->latest_block_root != f.block || pos::state_root_for_block(*st) != b.pos_state_root)
    return unusable("it is not the state after its block");
  height = f.height;
  id = f.block;
  s = st;
  return true;
}
//------------------------------------------------------------------
void Blockchain::store_pos_state()
{
  if (m_pos_state_file.empty() || !m_pos.started() || m_db->is_read_only())
    return;
  crypto::hash root;
  const std::shared_ptr<const pos::state> s = m_pos.final_block_state(get_tail_id(), root);
  if (!s || root == m_pos_stored_block)
    return;
  const uint64_t min_slots = std::max<uint64_t>(1, POS_STATE_STORE_SECONDS / m_pos.config().seconds_per_slot);
  if (m_pos_stored_block != crypto::null_hash && s->slot < m_pos_stored_slot + min_slots)
    return;
  uint64_t height = 0;
  if (!m_db->block_exists(root, &height))
    return;
  stored_pos_state f;
  f.version = POS_STATE_FILE_VERSION;
  f.rules = m_pos.rules_hash();
  f.anchor = m_pos.anchor().id;
  f.height = height;
  f.block = root;
  std::string blob;
  if (!s->store(f.state) || !::serialization::dump_binary(f, blob))
  {
    MERROR("Proof of stake: the state after block " << height << " could not be written out");
    return;
  }
  epee::wipeable_string text(POS_STATE_FILE_MARK, sizeof(POS_STATE_FILE_MARK));
  text.append(blob.data(), blob.size());
  const crypto::hash sum = pos::sha256(text.data(), text.size());
  text.append(sum.data, sizeof(sum.data));
  // (a file that cannot be written is tried again with the next block whose state is stored)
  m_pos_stored_block = root;
  m_pos_stored_slot = s->slot;
  if (!write_file_durably(m_pos_state_file, text, false))
  {
    if (!m_pos_store_failed)
      MWARNING("The proof of stake state cannot be written to " << m_pos_state_file << ": a restart reads all proof of stake blocks");
    m_pos_store_failed = true;
    return;
  }
  if (m_pos_store_failed)
    MWARNING("The proof of stake state could be written to " << m_pos_state_file << " again");
  m_pos_store_failed = false;
  MDEBUG("Proof of stake: the state after block " << height << " <" << root << "> is stored, " << text.size() << " bytes");
}
//------------------------------------------------------------------
bool Blockchain::needs_reload() const
{
  return state_is_lost() || m_tx_pool.needs_reload();
}
//------------------------------------------------------------------
bool Blockchain::can_judge_blocks(const crypto::hash &id, block_verification_context &bvc) const
{
  if (m_batch_missing)
  {
    MERROR_VER("Block with id: " << id << " is not taken now: the database could not begin to write");
    bvc.m_node_failed = true;
    return false;
  }
  if (!state_is_lost())
    return true;
  // Which version the next block has, how much it can weigh, whether proof of stake has started and who
  // its validators are: some of it is not known, see retry_reload(). (And no block of the old kind may
  // join a chain on which proof of stake has started.)
  MERROR_VER("Block with id: " << id << " is not taken now: the state of the chain's end could not be worked out");
  bvc.m_node_failed = true;
  bvc.m_state_lost = true;
  return false;
}
//------------------------------------------------------------------
void Blockchain::retry_reload()
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  if (!needs_reload())
    return;
  // All blocks since the start of proof of stake are gone through, and this is called for every
  // block that comes. While the database keeps failing that must not be all that this node does.
  const auto started = std::chrono::steady_clock::now();
  if (started < m_next_reload)
    return;
  if (m_reload_needed)
    reload_after_lost_batch();
  else
  {
    if (m_tx_pool.needs_reload())
      m_tx_pool.reload();
    if (m_pos_rebuild_needed)
    {
      // (what goes by the state as well: the block version, and by that the weight limit)
      m_reload_needed = true;
      try
      {
        uint64_t bad_height;
        if (!rebuild_pos(bad_height))
          MERROR("Failed to work out the proof of stake state again");
        m_hardfork->reorganize_from_chain_height(m_db->height());
        update_next_cumulative_weight_limit();
        m_reload_needed = false;
      }
      catch (const std::exception &e)
      {
        MERROR("Exception while working out the proof of stake state again: " << e.what());
      }
    }
  }
  if (needs_reload())
  {
    const auto now = std::chrono::steady_clock::now();
    m_next_reload = now + std::max<std::chrono::steady_clock::duration>(now - started, std::chrono::seconds(RELOAD_PAUSE_SECONDS));
  }
}
//------------------------------------------------------------------
void Blockchain::restore_state()
{
  if (!needs_reload())
    return;
  // (the pool's lock as well: without it another thread could be in the middle of adding blocks)
  CRITICAL_REGION_LOCAL(m_tx_pool);
  CRITICAL_REGION_LOCAL1(m_blockchain_lock);
  retry_reload();
}
//------------------------------------------------------------------
bool Blockchain::pos_top_is_recent(uint64_t slots) const
{
  if (!m_pos_started)
    return false;
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  if (!m_pos.started())
    return false;
  const pos::fork_choice *fc = m_pos.fork_choice();
  const pos::fork_choice::node *head = fc->get_node(m_pos.get_head());
  return head && pos_now_ms() < fc->slot_start_ms(head->slot + slots);
}
//------------------------------------------------------------------
bool Blockchain::is_for_pos(const block &bl) const
{
  return m_pos.enabled() && (m_pos.started() || bl.major_version >= HF_VERSION_ETH_POS);
}
//------------------------------------------------------------------
void Blockchain::drop_pos_side_blocks()
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  size_t dropped = 0;
  std::vector<crypto::hash> txs_gone;
  for (auto it = m_alternative_chains.begin(); it != m_alternative_chains.end(); )
  {
    if (it->second.bl.major_version >= HF_VERSION_ETH_POS)
    {
      txs_gone.insert(txs_gone.end(), it->second.txs_brought.begin(), it->second.txs_brought.end());
      it = m_alternative_chains.erase(it);
      ++dropped;
    }
    else
      ++it;
  }
  if (!dropped)
    return;
  MINFO("Proof of stake: " << dropped << " block(s) beside the main chain are dropped with the fork choice that knew them");
  try
  {
    release_block_txs(txs_gone);
  }
  catch (const std::exception &e)
  {
    MERROR("Failed to see to the transactions of the blocks beside the main chain: " << e.what());
  }
}
//------------------------------------------------------------------
bool Blockchain::check_block_maker(const block &bl, const crypto::hash &id, const std::vector<blobdata> &txs, block_verification_context &bvc)
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  // (the pool's lock as well: without it another thread could be in the middle of adding blocks)
  CRITICAL_REGION_LOCAL(m_tx_pool);
  CRITICAL_REGION_LOCAL1(m_blockchain_lock);
  // (as before every other block: without the state of the chain's end nothing can be said about this one)
  retry_reload();
  if (!can_judge_blocks(id, bvc))
    return false;
  // (the blocks that add_new_block() hands to handle_pos_block())
  if (!is_for_pos(bl) || have_block(id))
    return true;
  if (!check_pos_block_maker(bl, id, bvc))
    return false;

  uint64_t weight = get_transaction_weight(bl.miner_tx);
  for (const blobdata &tx: txs)
    weight += tx.size();
  if (bl.tx_hashes.size() > txs.size())
    weight += (bl.tx_hashes.size() - txs.size()) * MIN_TX_WEIGHT;
  const uint64_t bound = get_pos_block_weight_bound(bl.prev_id);
  if (weight > bound)
  {
    // (nothing is said about the block's id: whether the transactions are those that it names is not known yet)
    MERROR_VER("Block with id: " << id << " is refused: it weighs " << weight << " at least, and no block in its place can weigh more than " << bound);
    bvc.m_verifivation_failed = true;
    return false;
  }
  return true;
}
//------------------------------------------------------------------
uint64_t Blockchain::get_pos_block_weight_bound(const crypto::hash &parent) const
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  // the weights of the blocks that the median is made of: first those of the branch, from its top down
  std::vector<size_t> weights;
  crypto::hash cur = parent;
  while (weights.size() < CRYPTONOTE_REWARD_BLOCKS_WINDOW)
  {
    const auto alt = m_alternative_chains.find(cur);
    if (alt == m_alternative_chains.end())
      break;
    weights.push_back(alt->second.block_cumulative_weight);
    cur = alt->second.bl.prev_id;
  }
  if (weights.size() < CRYPTONOTE_REWARD_BLOCKS_WINDOW)
  {
    uint64_t height = 0;
    if (!m_db->block_exists(cur, &height))
      return std::numeric_limits<uint64_t>::max();
    for (uint64_t h = height + 1; h > 0 && weights.size() < CRYPTONOTE_REWARD_BLOCKS_WINDOW; --h)
      weights.push_back(m_db->get_block_weight(h - 1));
  }
  return 2 * std::max<uint64_t>(epee::misc_utils::median(weights), get_min_block_weight(HF_VERSION_ETH_POS));
}
//------------------------------------------------------------------
void Blockchain::settle_block_txs(const crypto::hash &id, const std::vector<crypto::hash> &brought)
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  if (brought.empty())
    return;
  CRITICAL_REGION_LOCAL(m_tx_pool);
  CRITICAL_REGION_LOCAL1(m_blockchain_lock);
  // (what the database transaction holds is given up as a whole then)
  if (m_pos_in_batch && !m_batch_success)
    return;
  try
  {
    if (m_db->block_exists(id))
      return;
    const auto alt = m_alternative_chains.find(id);
    if (alt == m_alternative_chains.end())
      release_block_txs(brought);
    else
      alt->second.txs_brought.insert(alt->second.txs_brought.end(), brought.begin(), brought.end());
  }
  catch (const std::exception &e)
  {
    MERROR("Failed to see to the transactions that came with block " << id << ": " << e.what());
  }
}
//------------------------------------------------------------------
void Blockchain::release_block_txs(const std::vector<crypto::hash> &tx_ids)
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  if (tx_ids.empty())
    return;
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  std::unordered_set<crypto::hash> gone(tx_ids.begin(), tx_ids.end());
  for (auto &alt: m_alternative_chains)
  {
    // a transaction that this block needs as well stays for as long as the block does
    for (const crypto::hash &tx_id: alt.second.bl.tx_hashes)
      if (gone.erase(tx_id))
        alt.second.txs_brought.push_back(tx_id);
  }
  if (!gone.empty())
    m_tx_pool.release_block_txs(std::vector<crypto::hash>(gone.begin(), gone.end()));
}
//------------------------------------------------------------------
bool Blockchain::judge_pos_block(pos_chain::block_result res, const block &bl, const crypto::hash &id, bool is_signed, const std::string &err, block_verification_context &bvc)
{
  switch (res)
  {
    case pos_chain::block_result::ok:
      return true;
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
      bvc.m_not_now = true;
      return false;
    case pos_chain::block_result::bad_signature:
      // the id does not cover the signature: the same block may still come with the right one
      MERROR_VER("Block with id: " << id << " is refused: " << err);
      bvc.m_verifivation_failed = true;
      return false;
    case pos_chain::block_result::no_signatures:
      // Nobody is to blame: nodes remove the signatures of old blocks.
      MERROR_VER("Block with id: " << id << " comes without its signatures, and no trusted block vouches for it");
      bvc.m_not_now = true;
      bvc.m_pos_no_signatures = true;
      return false;
    case pos_chain::block_result::before_final:
      // The sender may be an honest node that was cut off with this block as its top, and missed that
      // the others went on without it. The block is remembered: it is not asked for again when such a
      // node comes back, and its signature is not checked again for everybody who sends it. (But the
      // validator of the slot can sign more of them: whoever sends one after the other is counted.)
      MERROR_VER("Block with id: " << id << " is not taken: " << err);
      if (m_pos_before_final.size() < MAX_REFUSED_BLOCKS)
        m_pos_before_final.insert(id);
      bvc.m_pos_conflicts_with_final = true;
      bvc.m_pos_surplus = true;
      return false;
    case pos_chain::block_result::invalid:
      MERROR_VER("Block with id: " << id << " is invalid: " << err);
      // (anybody can make up blocks that nobody has signed, and those are refused as quickly the next time)
      if (is_signed)
        remember_invalid_block(id);
      bvc.m_verifivation_failed = true;
      return false;
    default:
      MERROR("Block with id: " << id << " could not be checked: " << err);
      bvc.m_node_failed = true;
      return false;
  }
}
//------------------------------------------------------------------
bool Blockchain::check_pos_block_maker(const block &bl, const crypto::hash &id, block_verification_context &bvc)
{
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
    bvc.m_node_failed = true;
    return false;
  }

  if (m_pos_before_final.count(id))
  {
    MERROR_VER("Block with id: " << id << " is not taken: it does not build on the final checkpoint");
    bvc.m_pos_conflicts_with_final = true;
    return false;
  }

  // Where the trusted block has a say, only its chain is taken.
  bool vouched = false;
  if (m_trusted.trusted_block() != crypto::null_hash)
  {
    if (m_trusted.wanted())
    {
      MERROR_VER("Block with id: " << id << " is not taken now: no peer has shown yet what the trusted block " << m_trusted.trusted_block() << " stands on");
      bvc.m_not_now = true;
      return false;
    }
    uint64_t height = 0;
    if (!get_named_height(bl, height))
    {
      MERROR_VER("Block with id: " << id << " is invalid: its miner transaction names no height");
      bvc.m_verifivation_failed = true;
      return false;
    }
    if (height <= m_trusted.last_height())
    {
      if (!m_trusted.vouches_for(height, id))
      {
        MERROR_VER("Block with id: " << id << " is not taken: at height " << height << " the chain of the trusted block " << m_trusted.trusted_block() << " has another one");
        bvc.m_pos_conflicts_with_final = true;
        return false;
      }
      vouched = true;
    }
  }

  std::string err;
  const pos_chain::block_result res = m_pos.check_proposer(bl, id, pos_now_ms(), err, vouched);
  if (!judge_pos_block(res, bl, id, false, err, bvc))
    return false;

  // a block that names a transaction twice is no block, whoever signed it (the id covers the list)
  std::unordered_set<crypto::hash> tx_ids;
  for (const crypto::hash &tx_id: bl.tx_hashes)
  {
    if (!tx_ids.insert(tx_id).second)
    {
      MERROR_VER("Block with id: " << id << " is invalid: it names transaction " << tx_id << " twice");
      remember_invalid_block(id);
      bvc.m_verifivation_failed = true;
      return false;
    }
  }
  return true;
}
//------------------------------------------------------------------
bool Blockchain::handle_pos_block(const block &bl, const crypto::hash &id, block_verification_context &bvc, const std::shared_ptr<const std::vector<transaction>> &own_txs)
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  bvc.m_added_to_main_chain = false;
  if (!check_pos_block_maker(bl, id, bvc))
    return false;
  const bool vouched = vouches_for(bl, id);
  if (own_txs && (!vouched || own_txs->size() != bl.tx_hashes.size()))
  {
    MERROR("Block with id: " << id << " came with " << own_txs->size() << " transaction(s) of its own, and " << (vouched ? "it names " + std::to_string(bl.tx_hashes.size()) : std::string("nothing vouches for it")));
    bvc.m_node_failed = true;
    return false;
  }

  // Whoever hands in a block hands in its transactions before it, so they are in the pool or on the
  // chain now. Without one of them the block could not join the chain when the fork choice names it,
  // and nodes that hear of it from this one would ask for it in vain. (Nothing is wrong with the
  // block itself: it is taken when it comes with its transactions.)
  if (!own_txs) for (const crypto::hash &tx_id: bl.tx_hashes)
  {
    if (!m_db->txpool_has_tx(tx_id) && !m_db->tx_exists(tx_id))
    {
      MERROR_VER("Block with id: " << id << " is not taken: its transaction " << tx_id << " is missing");
      bvc.m_verifivation_failed = true;
      bvc.m_missing_txs = true;
      return false;
    }
  }
  // A block that is too heavy is found out when it joins the main chain. This one may never do that,
  // and it is kept with all its transactions. The block itself says what they weigh.
  const uint64_t bound = get_pos_block_weight_bound(bl.prev_id), miner_weight = get_transaction_weight(bl.miner_tx);
  if (miner_weight > bound || bl.pos_txs_weight > bound - miner_weight)
  {
    MERROR_VER("Block with id: " << id << " is invalid: it says that its transactions weigh " << bl.pos_txs_weight << ", and no block in its place can weigh more than " << bound);
    remember_invalid_block(id);
    bvc.m_verifivation_failed = true;
    return false;
  }
  // Every node has to come to the same weight, wherever its main chain has the transactions. So this one counts what they
  // weigh, and stops at what the block says: one of a few kilobytes can name many big transactions of the chain.
  uint64_t txs_weight = 0;
  for (size_t i = 0; i < bl.tx_hashes.size() && txs_weight <= bl.pos_txs_weight; ++i)
  {
    const crypto::hash &tx_id = bl.tx_hashes[i];
    txpool_tx_meta_t meta;
    if (own_txs)
    {
      txs_weight += get_transaction_weight((*own_txs)[i]);
      continue;
    }
    if (m_db->get_txpool_tx_meta(tx_id, meta))
    {
      txs_weight += meta.weight;
      continue;
    }
    blobdata tx_blob;
    transaction tx;
    if (m_db->get_tx_blob(tx_id, tx_blob) && parse_and_validate_tx_from_blob(tx_blob, tx))
      txs_weight += get_transaction_weight(tx, tx_blob.size());
    else if (m_db->get_pruned_tx(tx_id, tx))  // (its proofs are not kept here any more)
      txs_weight += get_transaction_weight(tx);
    else
    {
      MERROR("Block with id: " << id << " could not be checked: transaction " << tx_id << " cannot be read from the chain");
      bvc.m_node_failed = true;
      return false;
    }
  }
  if (txs_weight != bl.pos_txs_weight)
  {
    MERROR_VER("Block with id: " << id << " is invalid: it says that its transactions weigh " << bl.pos_txs_weight << ", and they weigh " << txs_weight
        << (txs_weight > bl.pos_txs_weight ? " or more" : ""));
    remember_invalid_block(id);
    bvc.m_verifivation_failed = true;
    return false;
  }

  std::string err;
  const pos_chain::block_result res = m_pos.prepare_block(bl, id, pos_now_ms(), err, vouched);
  if (!judge_pos_block(res, bl, id, true, err, bvc))
    return false;

  // the block's place in the chain: its parent is a block of the main chain or an alternative block
  block_extended_info bei = AUTO_VAL_INIT(bei);
  bei.bl = bl;
  bei.block_cumulative_weight = miner_weight + txs_weight;
  bei.own_txs = own_txs;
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
    bvc.m_node_failed = true;
    return false;
  }
  // the miner transaction names the block's height, and the id covers the miner transaction
  uint64_t named_height = 0;
  if (!get_named_height(bl, named_height) || named_height != bei.height)
  {
    MERROR_VER("Block with id: " << id << " is invalid: its miner transaction does not name the height " << bei.height);
    m_pos.discard_block(id);
    remember_invalid_block(id);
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
    bvc.m_node_failed = true;
    return false;
  }

  // A proposer that signs many blocks for one slot must not fill this node's memory: of its
  // blocks for the slot only a few are kept. The chain stands at the fork choice's head now, so
  // every block that is not on it and that nothing was built on can go.
  std::vector<crypto::hash> txs_gone;
  for (const crypto::hash &h: m_pos.get_surplus_blocks(id, [this](const crypto::hash &h) { return m_db->block_exists(h); }))
  {
    if (!m_pos.evict_block(h))
      continue;
    drop_alternative_block(h, txs_gone);
    bvc.m_pos_surplus = true;
    MINFO("Proof of stake: block " << h << " is let go: proposer " << bl.pos_proposer_index << " signed more blocks for slot " << bl.pos_slot << " than are kept");
  }
  release_block_txs(txs_gone);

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
  // it should have joined the main chain, and could not
  const auto dropped = m_pos_dropped.find(id);
  if (dropped != m_pos_dropped.end() && dropped->second == pos_fail_internal)
  {
    // because of an error of this node: that says nothing about the block, or about whoever sent it
    bvc.m_node_failed = true;
    return false;
  }
  bvc.m_verifivation_failed = true;
  if (dropped != m_pos_dropped.end())
  {
    bvc.m_missing_txs = dropped->second == pos_fail_missing_tx;
    bvc.m_pos_bad_txs = dropped->second == pos_fail_block;
  }
  return false;
}
//------------------------------------------------------------------
void Blockchain::drop_alternative_block(const crypto::hash &id, std::vector<crypto::hash> &txs_brought)
{
  const auto alt = m_alternative_chains.find(id);
  if (alt == m_alternative_chains.end())
    return;
  txs_brought.insert(txs_brought.end(), alt->second.txs_brought.begin(), alt->second.txs_brought.end());
  m_alternative_chains.erase(alt);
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
  // the transactions of the blocks that are dropped. Whether one stays in the pool is looked at when
  // the chain has got to where it stays: until then blocks are missing that the transaction may refer to
  std::vector<crypto::hash> txs_gone;

  m_pos_dropped.clear();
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
        drop_alternative_block(h, txs_gone);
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
      bei.bl = pop_block_from_blockchain(true, &bei.own_txs);
      // (its transactions are back in the pool, as those of a block)
      if (!bei.own_txs)
        bei.txs_brought = bei.bl.tx_hashes;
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
      const std::shared_ptr<const std::vector<transaction>> own_txs = alt->second.own_txs;
      block_verification_context bvc = {};
      bool r = false;
      try
      {
        r = handle_block_to_main_chain(b, *it, bvc, own_txs.get());
      }
      catch (const std::exception &e)
      {
        MERROR("Proof of stake: exception while adding block " << *it << " to the chain: " << e.what());
        // The block is written already, only what follows from it could not be worked out. It would be wrong to
        // forget it now: the caller has the state worked out again from the database.
        if (get_tail_id() == *it)
          throw;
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
      {
        drop_alternative_block(h, txs_gone);
        m_pos_dropped[h] = m_pos_fail_reason;
      }
      drop_alternative_block(failed_id, txs_gone);
      m_pos_dropped[failed_id] = m_pos_fail_reason;
      if (m_pos_fail_reason == pos_fail_block)
      {
        remember_invalid_block(failed_id);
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
      const size_t before = m_alternative_chains.size();
      for (const crypto::hash &h: m_pos.prune())
        drop_alternative_block(h, txs_gone);
      const size_t dropped = before - m_alternative_chains.size();
      m_pos_pruned_checkpoint = final_checkpoint;
      // (what builds on the blocks before the new one is known by its parent now, see pos_cannot_take())
      m_pos_before_final.clear();
      m_trusted.forget_below(final_height);
      MGINFO("Proof of stake: epoch " << final_checkpoint.epoch << " is final. Its first block is at height " << final_height << " <" << final_checkpoint.root << ">"
          << (dropped ? ", " + std::to_string(dropped) + " block(s) beside the final chain are dropped" : std::string()));
    }
  }

  release_block_txs(txs_gone);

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
  store_pos_state();
  if (changed)
    look_for_trusted_block();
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
bool Blockchain::validate_pos_miner_transaction(const block &b, const pos_chain::block_meta &meta, size_t cumulative_block_weight, uint64_t fee, uint64_t &base_reward, uint64_t already_generated_coins, uint8_t version)
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  // The old rules take a part of the miner's subsidy for a block above the median weight. This one has no subsidy: what it can
  // weigh is for the coin-age rule (pos::claim_needed) to say, up to twice the median weight.
  std::vector<size_t> last_blocks_weights;
  get_last_n_blocks_weights(last_blocks_weights, CRYPTONOTE_REWARD_BLOCKS_WINDOW);
  if (!get_block_reward(epee::misc_utils::median(last_blocks_weights), cumulative_block_weight, already_generated_coins, base_reward, version, m_db->height()))
  {
    MERROR_VER("block weight " << cumulative_block_weight << " is bigger than allowed for this blockchain");
    return false;
  }

  // a proof of stake block creates no coins of its own: its miner transaction pays out what the
  // validators' state says (to validators, and the tax on the coins at stake to the mother
  // wallet), and the fees. Nothing in it is the proposer's choice.
  transaction expected;
  if (!construct_pos_miner_tx(m_db->height(), b.prev_id, meta.payouts, payout_address(m_pos_mother_address), fee, meta.proposer_address, expected))
  {
    MERROR("Failed to construct the miner transaction that the block has to have");
    m_pos_fail_reason = pos_fail_internal;
    return false;
  }
  if (tx_to_blob(expected) != tx_to_blob(b.miner_tx))
  {
    MERROR_VER("the miner transaction is not the one that pays the block's " << meta.payouts.withdrawals.size() << " withdrawal(s), " << print_money(meta.payouts.stake_tax)
        << " of tax on the coins at stake to the mother wallet and " << print_money(fee) << " of fees to the proposer");
    return false;
  }
  return true;
}
//------------------------------------------------------------------
void Blockchain::note_pos_head_source(const crypto::hash &head)
{
  const pos::fork_choice *fc = m_pos.fork_choice();
  if (!fc)
    return;
  uint64_t source = 0;
  const bool behind = fc->is_head_without_justified(head, &source);
  if (behind == m_pos_head_behind)
    return;
  m_pos_head_behind = behind;
  const pos::checkpoint &justified = fc->justified_checkpoint();
  if (behind)
    MWARNING("Proof of stake: the fork choice has epoch " << justified.epoch << " as justified, and no chain has that in its state (a slashing can take a justification back)."
        " The chain goes on from its own justified checkpoint, epoch " << source << ". No block becomes final until two thirds of the stake vote for it again");
  else
    MGINFO("Proof of stake: the chain has the fork choice's justified checkpoint again (epoch " << justified.epoch << ")");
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
    const crypto::hash head = m_pos.get_head();
    note_pos_head_source(head);
    if (head == get_tail_id() && m_pos.fork_choice()->finalized_checkpoint() == m_pos_pruned_checkpoint)
      return false;
    if (m_pos.fork_choice()->finalized_checkpoint().epoch == pos::GENESIS_EPOCH && head == get_tail_id())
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
void Blockchain::set_trusted_block(const crypto::hash &id)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  m_trusted.trust(id);
  look_for_trusted_block();
}
//------------------------------------------------------------------
crypto::hash Blockchain::get_trusted_block() const
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  return m_trusted.trusted_block();
}
//------------------------------------------------------------------
void Blockchain::look_for_trusted_block()
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  const crypto::hash &id = m_trusted.trusted_block();
  if (id != crypto::null_hash && m_db)
  {
    uint64_t height = 0;
    if (m_db->block_exists(id, &height))
    {
      if (!m_trusted.is_on_chain())
        MGINFO("The chain has the trusted block " << id << ", at height " << height);
      m_trusted.found_on_chain(height);
    }
    else
    {
      if (m_trusted.is_on_chain())
        MGINFO("The trusted block " << id << " has left the chain");
      m_trusted.not_on_chain();
    }
    // (a proof that came before the chain had got to the start of proof of stake can name another one only if it is the proof of another network)
    if (m_trusted.proven() && m_pos.started() && m_trusted.anchor_height() != m_pos.anchor().height)
    {
      MERROR("The chain of the trusted block " << id << " starts proof of stake with block " << m_trusted.anchor_height() << ", and this one with block " << m_pos.anchor().height << ". What was shown of it is not used");
      m_trusted.forget_proof();
    }
  }
  m_vouched_height = m_trusted.proven() ? m_trusted.last_height() : 0;
  m_history_wanted = m_trusted.wanted();
  m_before_trusted_block = id != crypto::null_hash && !m_trusted.is_on_chain();
}
//------------------------------------------------------------------
bool Blockchain::take_history_proof(const history_proof &p, std::string &err)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  if (!m_pos.enabled())
  {
    err = "this network has no proof of stake";
    return false;
  }
  const bool start_known = m_pos.started() || m_pos.config().named_start();
  const uint64_t start = m_pos.started() ? m_pos.anchor().height : m_pos.config().named_start() ? m_pos.config().start_height - 1 : 0;
  if (!m_trusted.take(p, start_known ? &start : NULL, m_pos.started() ? m_pos.anchor().id : m_pos.start_parent_id(), m_pos.config().slots_per_epoch, err))
    return false;
  look_for_trusted_block();
  MGINFO("The trusted block " << m_trusted.trusted_block() << " is at height " << m_trusted.last_height() << ". A peer has shown what it stands on: blocks up to it are taken without their signatures, and no others are");
  return true;
}
//------------------------------------------------------------------
bool Blockchain::extend_history_groups(uint64_t count, size_t max_groups)
{
  const uint64_t groups = count / pos::HISTORY_GROUP_BLOCKS;
  for (; m_history_groups.size() < groups && max_groups > 0; --max_groups)
  {
    const uint64_t from = m_pos.anchor().height + m_history_groups.size() * pos::HISTORY_GROUP_BLOCKS;
    crypto::hash sum = crypto::null_hash;
    for (const crypto::hash &id: m_db->get_hashes_range(from, from + pos::HISTORY_GROUP_BLOCKS - 1))
      sum = pos::block_history::add(sum, id);
    m_history_groups.push_back(sum);
  }
  return m_history_groups.size() >= groups;
}
//------------------------------------------------------------------
bool Blockchain::get_history_proof(const crypto::hash &id, history_proof &p)
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  p = history_proof();
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  if (!m_pos.started())
    return false;
  const db_rtxn_guard rtxn_guard(*m_db);
  // Only a final block is shown: the chain cannot leave it any more.
  const uint64_t anchor = m_pos.anchor().height;
  const pos::checkpoint final_checkpoint = m_pos.fork_choice()->finalized_checkpoint();
  uint64_t height = 0, final_height = 0;
  if (!m_db->block_exists(id, &height) || height <= anchor || !m_db->block_exists(final_checkpoint.root, &final_height) || height > final_height)
    return false;
  for (; height > anchor; --height)
  {
    p.blocks.push_back(m_db->get_bare_block_blob_from_height(height));
    block b;
    CHECK_AND_ASSERT_MES(parse_and_validate_block_from_blob(p.blocks.back(), b), false, "Failed to parse the block at height " << height);
    if (b.pos_history.empty())
      continue;
    p.count = height - anchor;
    if (!extend_history_groups(p.count, CLEAN_UP_GROUPS))
      return false;     // (not yet: clean_up_old_blocks() goes on with them)
    const uint64_t groups = p.count / pos::HISTORY_GROUP_BLOCKS;
    p.groups.assign(m_history_groups.begin(), m_history_groups.begin() + groups);
    if (p.count % pos::HISTORY_GROUP_BLOCKS)
      for (const crypto::hash &earlier: m_db->get_hashes_range(anchor + groups * pos::HISTORY_GROUP_BLOCKS, height - 1))
        p.group = pos::block_history::add(p.group, earlier);
    break;
  }
  return true;
}
//------------------------------------------------------------------
size_t Blockchain::settle_block_ids(uint64_t first, const std::vector<crypto::hash> &ids, bool &other_chain)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  const uint64_t height = m_db->height();
  return m_trusted.settle(first, ids, [&](uint64_t h, crypto::hash &id)
  {
    if (h >= height)
      return false;
    id = m_db->get_block_hash_from_height(h);
    return true;
  }, other_chain);
}
//------------------------------------------------------------------
bool Blockchain::vouches_for(const block &bl, const crypto::hash &id) const
{
  uint64_t height = 0;
  if (bl.major_version < HF_VERSION_ETH_POS || !m_vouched_height || !get_named_height(bl, height))
    return false;
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  return m_trusted.vouches_for(height, id);
}
//------------------------------------------------------------------
void Blockchain::get_kept_data(CORE_SYNC_DATA &data) const
{
  RLOCK(m_blockchain_lock);
  const db_rtxn_guard rtxn_guard(*m_db);
  data.pos_height = m_pos.started() ? m_pos.anchor().height + 1 : 0;
  data.signatures_height = m_db->get_pos_signatures_height();
  m_db->get_pruning_state(data.pruning_seed, data.proofs_height);
}
//------------------------------------------------------------------
void Blockchain::init_pruning()
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  m_pruning_seed = 0;
  if (!m_pos.enabled() || m_db->is_read_only())
    return;
  uint32_t seed = 0;
  uint64_t height = 0;
  m_db->get_pruning_state(seed, height);
  if (m_prune && !seed)
  {
    seed = tools::make_pruning_seed(tools::get_random_stripe(), CRYPTONOTE_PRUNING_LOG_STRIPES);
    m_db->set_pruning_state(seed, height);
  }
  else if (!m_prune && seed && height <= 1)
  {
    // (nothing is gone yet)
    m_db->set_pruning_state(0, 0);
  }
  if (m_prune)
    m_pruning_seed = seed;
  if (m_prune)
    MINFO("Payments in proof of stake blocks that are not among the newest " << tools::get_pruning_tip_blocks() << " lose their signatures and proofs here, apart from those of stripe "
        << tools::get_pruning_stripe(seed) << " of " << (1u << tools::get_pruning_log_stripes(seed)));
  else if (height > 1)
    MWARNING("This node is to keep the signatures and proofs of all payments from now on. Below height " << height << " it has only a part of them");
}
//------------------------------------------------------------------
uint64_t Blockchain::get_pos_height_at_slot(uint64_t slot, uint64_t low, uint64_t high) const
{
  // (the timestamp of a proof of stake block is the start of its slot)
  const uint64_t time = m_pos.anchor().genesis_time + slot * m_pos.config().seconds_per_slot;
  while (low < high)
  {
    const uint64_t middle = low + (high - low) / 2;
    if (m_db->get_block_timestamp(middle) < time)
      low = middle + 1;
    else
      high = middle;
  }
  return low;
}
//------------------------------------------------------------------
bool Blockchain::in_own_batch(const char *what, const std::function<void()> &f)
{
  if (!m_db->batch_start())
    return false;       // (one is open already: not now)
  try
  {
    f();
  }
  catch (const std::exception &e)
  {
    MERROR(what << " has failed: " << e.what());
    try { m_db->batch_abort(); }
    catch (const std::exception &e) { MERROR("The database transaction could not be given up: " << e.what()); }
    return false;
  }
  try
  {
    m_db->batch_stop();
  }
  catch (const std::exception &e)
  {
    MERROR(what << " could not be written: " << e.what());
    return false;
  }
  return true;
}
//------------------------------------------------------------------
bool Blockchain::clean_up_old_blocks()
{
  LOG_PRINT_L3("Blockchain::" << __func__);
  if (!m_pos_started)
    return false;
  // the pool's lock comes before the chain's
  CRITICAL_REGION_LOCAL(m_tx_pool);
  CRITICAL_REGION_LOCAL1(m_blockchain_lock);
  if (!m_pos.started() || state_is_lost() || m_db->is_read_only())
    return false;
  const pos::config &c = m_pos.config();
  const uint64_t anchor = m_pos.anchor().height;
  const pos::checkpoint final_checkpoint = m_pos.fork_choice()->finalized_checkpoint();
  uint64_t final_height = 0;
  if (final_checkpoint.epoch == pos::GENESIS_EPOCH || !m_db->block_exists(final_checkpoint.root, &final_height) || final_height <= anchor)
    return false;
  bool more = !extend_history_groups(final_height - anchor, CLEAN_UP_GROUPS);

  // the signatures of the blocks before the epoch `cut`, and the trees of keys that no later block has a signature of
  const uint64_t cut = m_pos_keep_signatures && final_checkpoint.epoch > m_pos_keep_signatures ? final_checkpoint.epoch - m_pos_keep_signatures : 0;
  if (cut > m_pos_signatures_cut)
  {
    const uint64_t height = get_pos_height_at_slot(c.start_slot_at_epoch(cut), anchor + 1, final_height);
    // (a block of that epoch still holds votes of the one before)
    const uint64_t tree = pos::first_tree_number(pos::key_period(m_pos.anchor().genesis_time, cut - 1, c));
    bool left = false;
    if (!in_own_batch("The removal of old signatures", [&]() { left = m_db->remove_pos_signatures(height, tree, CLEAN_UP_ENTRIES); }))
      return false;     // (there is no use in trying it again at once)
    if (left)
      more = true;
    else
    {
      m_pos_signatures_cut = cut;
      MDEBUG("The signatures of the blocks below height " << height << " are removed (epoch " << cut << ")");
    }
  }

  // the signatures and proofs in the payments of old blocks, but for those of one stripe
  const uint64_t chain_height = m_db->height(), tip_blocks = tools::get_pruning_tip_blocks();
  if (m_pruning_seed && chain_height > tip_blocks)
  {
    uint32_t seed = 0;
    uint64_t from = 0;
    m_db->get_pruning_state(seed, from);
    from = std::max(from, anchor + 1);
    const uint64_t to = std::min(final_height, chain_height - tip_blocks);
    // (not for every single block)
    if (from + CLEAN_UP_BLOCKS <= to)
    {
      uint64_t next = from;
      const auto keep = [seed](uint64_t height) { return tools::has_unpruned_block(height, CRYPTONOTE_MAX_BLOCK_NUMBER, seed); };
      const uint64_t start = epee::misc_utils::get_tick_count();
      if (!in_own_batch("The removal of old proofs", [&]()
      {
        do
          next = m_db->prune_proofs(next, to, CLEAN_UP_BLOCKS, keep);
        while (next < to && epee::misc_utils::get_tick_count() < start + CLEAN_UP_MILLISECONDS);
        m_db->set_pruning_state(seed, next);
      }))
        return false;
      MDEBUG("The proofs in the payments of the blocks from height " << from << " to " << next << " are removed");
      if (next < to)
        more = true;
    }
  }
  return more;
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
pos_chain::message_result Blockchain::add_pos_key_announcement(const pos::key_announcement &a, std::string &err)
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  if (!m_pos.started())
  {
    err = "proof of stake has not started";
    return pos_chain::message_result::later;
  }
  return m_pos.add_key_announcement(a, pos_now_ms(), err);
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
bool Blockchain::fill_in_pos_votes(block &b, std::vector<uint64_t> &not_here) const
{
  CRITICAL_REGION_LOCAL(m_blockchain_lock);
  return m_pos.fill_in_votes(b.pos_body, not_here);
}
//------------------------------------------------------------------
bool Blockchain::create_pos_block(const pos::period_keys &keys, uint64_t slot, bool with_transactions, block &b, std::vector<blobdata> &txs, std::string &err)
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
  if (slot > (std::numeric_limits<uint64_t>::max() / 1000 - m_pos.anchor().genesis_time) / m_pos.config().seconds_per_slot)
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
  b.timestamp = m_pos.anchor().genesis_time + slot * m_pos.config().seconds_per_slot;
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
    uint64_t claim;
    bool has_deposit;
    pos::deposit deposit;
    cryptonote::blobdata blob;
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
      transaction tx;
      txpool_tx_meta_t meta;
      if (!m_tx_pool.get_transaction(tx_id, c.blob) || !parse_checked_tx_from_blob(c.blob, tx) || !m_db->get_txpool_tx_meta(tx_id, meta))
      {
        // leave it and everything after it out
        break;
      }
      // The pool chose by the clock. The block is checked with its own time, the start of its
      // slot, which is behind the clock: a transaction that spends an output whose unlock time
      // lies between the two is not for this block.
      if (!is_pos_tx_unlocked_at(tx, b.timestamp))
        continue;
      // and the slot it counts its tax to has to fit the block's, which the pool did not look at
      if (!tax_slot_fits(tx, slot, false))
        continue;
      c.weight = meta.weight;
      c.fee = meta.fee;
      c.claim = tx.version >= 2 && tx.rct_signatures.type == rct::RCTTypeTax ? rct::tax_claim_amount(tx.rct_signatures.taxClaim) : 0;
      c.has_deposit = get_pos_deposit_from_tx(tx, m_pos.config(), c.deposit);
      if (c.has_deposit && ++n_deposits > pos::MAX_DEPOSITS_PER_BLOCK)
        break;
      kept.push_back(tx_id);
      chosen.push_back(std::move(c));
    }

    // The coin-age rule: of those, in the pool's order (the most claim per byte first), the ones that the block can take,
    // in the order it takes them (the least claim per byte first). In quiet times that is all of them.
    std::vector<pos::claim_candidate> candidates;
    candidates.reserve(chosen.size());
    uint64_t total = 0;
    for (const chosen_tx &c: chosen)
    {
      candidates.push_back({c.weight, c.claim});
      total += c.weight;
    }
    uint64_t free_weight = 0, step_weight = 0;
    get_claim_rule(free_weight, step_weight);
    const std::vector<size_t> order = pos::claim_block_order(candidates, free_weight, step_weight, total);
    std::vector<chosen_tx> ordered;
    std::vector<crypto::hash> ordered_ids;
    ordered.reserve(order.size());
    ordered_ids.reserve(order.size());
    for (size_t i: order)
    {
      ordered.push_back(std::move(chosen[i]));
      ordered_ids.push_back(kept[i]);
    }
    if (ordered.size() < chosen.size())
      MDEBUG("The coin-age rule leaves " << chosen.size() - ordered.size() << " of " << chosen.size() << " transactions out of the block of slot " << slot);
    chosen.swap(ordered);
    b.tx_hashes.swap(ordered_ids);
  }

  // The miner transaction pays the withdrawals that the state names, the tax on the coins at
  // stake when the state pays it out, and the fees. Its own size is part of the block's weight:
  // if that makes the block too heavy, the last transaction is left out.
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
    pos_chain::block_meta meta;
    if (!m_pos.make_block_body(parent, slot, keys, deposits, b, meta, err))
      return false;
    b.pos_txs_weight = txs_weight;
    b.pos_free_weight = get_pos_free_weight_after(txs_weight);
    if (!construct_pos_miner_tx(height, parent, meta.payouts, payout_address(m_pos_mother_address), fee, meta.proposer_address, b.miner_tx))
    {
      err = "failed to construct the miner transaction";
      return false;
    }
    uint64_t base_reward = 0;
    if (get_block_reward(median_weight, txs_weight + get_transaction_weight(b.miner_tx), already_generated_coins, base_reward, version, height))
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
  txs.clear();
  txs.reserve(chosen.size());
  for (chosen_tx &c: chosen)
    txs.push_back(std::move(c.blob));
  return true;
}
