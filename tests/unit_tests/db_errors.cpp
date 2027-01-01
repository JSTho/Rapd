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

// Every call of the database can fail: the disk cannot be read, or there is no room left on it. That is the node's own
// trouble. Nobody must be blamed for it, nothing good may count as bad from then on, and nothing may be left behind that
// keeps the node from going on. Here the calls fail one after the other, while the node takes blocks and transactions and
// answers its peers.
//
// And something else can happen between two calls: the chain changes. In the last tests it does, while the node answers.

#include "gtest/gtest.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <functional>
#include <future>
#include <list>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <boost/filesystem.hpp>

#include "blockchain_db/lmdb/db_lmdb.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/events.h"
#include "cryptonote_core/blockchain.h"
#include "cryptonote_core/cryptonote_core.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "cryptonote_core/pos_chain.h"
#include "cryptonote_core/pos_tx.h"
#include "cryptonote_protocol/cryptonote_protocol_defs.h"
#include "cryptonote_protocol/cryptonote_protocol_handler.h"
#include "p2p/net_node.h"
#include "pos/bls.h"
#include "pos/pos_config.h"
#include "pos/pos_state.h"
#include "pos/pos_tax.h"
#include "rpc/core_rpc_server.h"
#include "rpc/daemon_handler.h"
#include "scope_guard.h"
#include "storages/portable_storage_template_helper.h"
#include "testdb.h"

using namespace cryptonote;

namespace
{
  enum class trouble { none, one_call, two_calls, all_from_then_on };

  // Passes the calls on to a database in files, except those that have to fail.
  class failing_db: public BaseTestDB
  {
  public:
    explicit failing_db(const std::string &dir): m_db(m_files)
    {
      m_db.open(dir, MDB_NOSYNC);
      m_open = true;
    }

    std::function<void()> at_each_call;     // by the thread that makes it, before it

    // From now on the calls are counted, beginning with 1 (a call that is repeated at once counts once). The one with this
    // number fails, or that one and another one soon after it, or that one and all after it.
    void fail(trouble kind, size_t number)
    {
      const std::lock_guard<std::mutex> lock(m_mutex);
      m_kind = kind;
      m_number = number;
      m_second = number + 1 + number * 7 % 23;
      m_count = 0;
      m_last = m_failed = "";
    }
    // the first call that has failed
    std::string failed() const
    {
      const std::lock_guard<std::mutex> lock(m_mutex);
      return m_failed;
    }
    // This is done before the call with this number, of those that this thread makes from now on. (Here every one counts, or every
    // one of that name.)
    void before(size_t number, const std::function<void()> &what, const std::string &name = "")
    {
      const std::lock_guard<std::mutex> lock(m_mutex);
      m_calls_left = number;
      m_before = what;
      m_counted = name;
      m_watched = std::this_thread::get_id();
      m_calls_made = 0;
    }
    // so many calls has that thread made since then
    size_t calls_made() const
    {
      const std::lock_guard<std::mutex> lock(m_mutex);
      return m_calls_made;
    }
    // so many outputs were looked up for rings
    size_t ring_members() const
    {
      const std::lock_guard<std::mutex> lock(m_mutex);
      return m_ring_members;
    }

    virtual void close() override { m_db.close(); m_open = false; }
    virtual void sync() override { m_db.sync(); }     // (it has a thread of its own, and a node ends if this fails)
    virtual void set_batch_transactions(bool on) override { m_db.set_batch_transactions(on); }
    virtual void set_hard_fork(HardFork *hf) override { BaseTestDB::set_hard_fork(hf); m_db.set_hard_fork(hf); }
    virtual bool batch_start(uint64_t blocks = 0, uint64_t bytes = 0) override
    {
      // (the pool asks for one also while blocks are added, which have one already)
      call(in_own_batch() ? "batch_start, in a batch" : "batch_start");
      if (!m_db.batch_start(blocks, bytes))
        return false;
      const std::lock_guard<std::mutex> lock(m_mutex);
      m_writer = std::this_thread::get_id();
      return true;
    }
    virtual void batch_stop() override
    {
      // (if the disk is full it is mostly here that it shows, and nothing gets written)
      try { call("batch_stop"); }
      catch (...) { batch_abort(); throw; }
      batch_has_ended();
      m_db.batch_stop();
    }
    virtual void batch_abort() override { batch_has_ended(); m_db.batch_abort(); }
    virtual bool block_txn_start(bool readonly = false) override
    {
      if (!in_own_batch())
        call("block_txn_start");
      return m_db.block_txn_start(readonly);
    }
    virtual void block_txn_stop() override { m_db.block_txn_stop(); }
    virtual void block_txn_abort() override { m_db.block_txn_abort(); }

    virtual uint64_t add_block(const block &b, size_t weight, const difficulty_type &difficulty, const uint64_t &coins, const std::vector<transaction> &txs) override
    {
      // a write that fails breaks the transaction. But a block is also read for, and that breaks nothing
      write("add_block, a write");
      call("add_block, a read");
      return m_db.add_block(b, weight, difficulty, coins, txs);
    }
    virtual void pop_block(block &b, std::vector<transaction> *txs) override { write("pop_block, a write"); call("pop_block, a read"); m_db.pop_block(b, txs); }
    virtual void add_txpool_tx(const crypto::hash &id, const blobdata_ref &blob, const txpool_tx_meta_t &meta) override { write("add_txpool_tx"); m_db.add_txpool_tx(id, blob, meta); }
    virtual void update_txpool_tx(const crypto::hash &id, const txpool_tx_meta_t &meta) override { write("update_txpool_tx"); m_db.update_txpool_tx(id, meta); }
    virtual void remove_txpool_tx(const crypto::hash &id) override { write("remove_txpool_tx"); m_db.remove_txpool_tx(id); }
    virtual void set_hard_fork_version(uint64_t height, uint8_t version) override { write("set_hard_fork_version"); m_db.set_hard_fork_version(height, version); }
    virtual void check_hard_fork_info() override { m_db.check_hard_fork_info(); }
    virtual void drop_hard_fork_info() override { write("drop_hard_fork_info"); m_db.drop_hard_fork_info(); }

    virtual uint8_t get_hard_fork_version(uint64_t height) const override { call("get_hard_fork_version"); return m_db.get_hard_fork_version(height); }
    virtual uint64_t height() const override { call("height"); return m_db.height(); }
    virtual bool block_exists(const crypto::hash &id, uint64_t *height = NULL) const override { call("block_exists"); return m_db.block_exists(id, height); }
    virtual blobdata get_block_blob(const crypto::hash &id) const override { call("get_block_blob"); return m_db.get_block_blob(id); }
    virtual blobdata get_block_blob_from_height(const uint64_t &height) const override { call("get_block_blob_from_height"); return m_db.get_block_blob_from_height(height); }
    virtual block get_block_from_height(const uint64_t &height) const override { call("get_block_from_height"); return m_db.get_block_from_height(height); }
    virtual uint64_t get_block_height(const crypto::hash &id) const override { call("get_block_height"); return m_db.get_block_height(id); }
    virtual block_header get_block_header(const crypto::hash &id) const override { call("get_block_header"); return m_db.get_block_header(id); }
    virtual uint64_t get_block_timestamp(const uint64_t &height) const override { call("get_block_timestamp"); return m_db.get_block_timestamp(height); }
    virtual uint64_t get_top_block_timestamp() const override { call("get_top_block_timestamp"); return m_db.get_top_block_timestamp(); }
    virtual size_t get_block_weight(const uint64_t &height) const override { call("get_block_weight"); return m_db.get_block_weight(height); }
    virtual difficulty_type get_block_cumulative_difficulty(const uint64_t &height) const override { call("get_block_cumulative_difficulty"); return m_db.get_block_cumulative_difficulty(height); }
    virtual difficulty_type get_block_difficulty(const uint64_t &height) const override { call("get_block_difficulty"); return m_db.get_block_difficulty(height); }
    virtual uint64_t get_block_already_generated_coins(const uint64_t &height) const override { call("get_block_already_generated_coins"); return m_db.get_block_already_generated_coins(height); }
    virtual crypto::hash get_block_hash_from_height(const uint64_t &height) const override { call("get_block_hash_from_height"); return m_db.get_block_hash_from_height(height); }
    virtual crypto::hash top_block_hash() const override { call("top_block_hash"); return m_db.top_block_hash(); }
    virtual block get_top_block() const override { call("get_top_block"); return m_db.get_top_block(); }
    virtual bool get_blocks_from(uint64_t start_height, size_t min_block_count, size_t max_block_count, size_t max_tx_count, size_t max_size, std::vector<std::pair<std::pair<blobdata, crypto::hash>, std::vector<std::pair<crypto::hash, blobdata>>>> &blocks, bool pruned, bool get_miner_tx_hash) const override
    {
      call("get_blocks_from");
      return m_db.get_blocks_from(start_height, min_block_count, max_block_count, max_tx_count, max_size, blocks, pruned, get_miner_tx_hash);
    }

    virtual bool tx_exists(const crypto::hash &id) const override { call("tx_exists"); return m_db.tx_exists(id); }
    virtual bool tx_exists(const crypto::hash &id, uint64_t &index) const override { call("tx_exists"); return m_db.tx_exists(id, index); }
    virtual uint64_t get_tx_unlock_time(const crypto::hash &id) const override { call("get_tx_unlock_time"); return m_db.get_tx_unlock_time(id); }
    virtual bool get_tx_blob(const crypto::hash &id, blobdata &blob) const override { call("get_tx_blob"); return m_db.get_tx_blob(id, blob); }
    virtual bool for_blocks_range(const uint64_t &h1, const uint64_t &h2, std::function<bool(uint64_t, const crypto::hash&, const block&)> f) const override { call("for_blocks_range"); return m_db.for_blocks_range(h1, h2, f); }
    virtual bool get_pruned_tx_blob(const crypto::hash &id, blobdata &blob) const override { call("get_pruned_tx_blob"); return m_db.get_pruned_tx_blob(id, blob); }
    virtual bool get_prunable_tx_hash(const crypto::hash &id, crypto::hash &hash) const override { call("get_prunable_tx_hash"); return m_db.get_prunable_tx_hash(id, hash); }
    virtual uint64_t get_tx_count() const override { call("get_tx_count"); return m_db.get_tx_count(); }
    virtual uint64_t get_tx_block_height(const crypto::hash &id) const override { call("get_tx_block_height"); return m_db.get_tx_block_height(id); }
    virtual std::vector<std::vector<uint64_t>> get_tx_amount_output_indices(const uint64_t index, size_t n) const override { call("get_tx_amount_output_indices"); return m_db.get_tx_amount_output_indices(index, n); }

    virtual uint64_t get_num_outputs(const uint64_t &amount) const override { call("get_num_outputs"); return m_db.get_num_outputs(amount); }
    virtual tx_out_index get_output_tx_and_index(const uint64_t &amount, const uint64_t &index) const override { call("get_output_tx_and_index"); return m_db.get_output_tx_and_index(amount, index); }
    virtual std::vector<uint64_t> get_block_cumulative_rct_outputs(const std::vector<uint64_t> &heights) const override { call("get_block_cumulative_rct_outputs"); return m_db.get_block_cumulative_rct_outputs(heights); }
    virtual output_data_t get_output_key(const uint64_t &amount, const uint64_t &index, bool include_commitment) const override { call("get_output_key"); return m_db.get_output_key(amount, index, include_commitment); }
    virtual void get_output_key(const epee::span<const uint64_t> &amounts, const std::vector<uint64_t> &offsets, std::vector<output_data_t> &outputs, bool allow_partial = false) const override
    {
      call("get_output_key");
      {
        const std::lock_guard<std::mutex> lock(m_mutex);
        m_ring_members += offsets.size();
      }
      m_db.get_output_key(amounts, offsets, outputs, allow_partial);
    }
    virtual bool can_thread_bulk_indices() const override { return m_db.can_thread_bulk_indices(); }
    virtual bool has_key_image(const crypto::key_image &image) const override { call("has_key_image"); return m_db.has_key_image(image); }
    virtual std::vector<bool> has_key_images(const epee::span<const crypto::key_image> images) const override { call("has_key_images"); return m_db.has_key_images(images); }

    virtual uint64_t get_txpool_tx_count(bool include_unrelayed_txes = true) const override { call("get_txpool_tx_count"); return m_db.get_txpool_tx_count(include_unrelayed_txes); }
    virtual bool txpool_has_tx(const crypto::hash &id) const override { call("txpool_has_tx"); return m_db.txpool_has_tx(id); }
    virtual bool get_txpool_tx_meta(const crypto::hash &id, txpool_tx_meta_t &meta) const override { call("get_txpool_tx_meta"); return m_db.get_txpool_tx_meta(id, meta); }
    virtual bool get_txpool_tx_blob(const crypto::hash &id, blobdata &blob) const override { call("get_txpool_tx_blob"); return m_db.get_txpool_tx_blob(id, blob); }
    virtual blobdata get_txpool_tx_blob(const crypto::hash &id) const override { call("get_txpool_tx_blob"); return m_db.get_txpool_tx_blob(id); }
    virtual bool for_all_txpool_txes(std::function<bool(const crypto::hash&, const txpool_tx_meta_t&, const blobdata_ref*)> f, bool include_blob = false, bool include_unrelayed_txes = false) const override
    {
      call("for_all_txpool_txes");
      return m_db.for_all_txpool_txes(f, include_blob, include_unrelayed_txes);
    }

  private:
    BlockchainLMDB m_files;
    BlockchainDB &m_db;             // (some of the calls are public only here)
    mutable std::mutex m_mutex;     // the node reads in several threads
    trouble m_kind = trouble::none;
    size_t m_number = 0, m_second = 0;
    mutable size_t m_count = 0;
    mutable const char *m_last = "", *m_failed = "";
    mutable size_t m_ring_members = 0;
    mutable size_t m_calls_left = 0, m_calls_made = 0;
    mutable std::function<void()> m_before;
    std::string m_counted;
    std::thread::id m_watched;
    std::thread::id m_writer;       // the thread that has opened a batch
    bool m_broken = false;          // the batch takes nothing more, and does not even answer

    bool in_own_batch() const
    {
      const std::lock_guard<std::mutex> lock(m_mutex);
      return m_writer == std::this_thread::get_id();
    }
    void batch_has_ended()
    {
      const std::lock_guard<std::mutex> lock(m_mutex);
      m_writer = std::thread::id();
      m_broken = false;
    }
    void call(const char *name) const
    {
      if (at_each_call)
        at_each_call();
      std::unique_lock<std::mutex> lock(m_mutex);
      const bool watched = m_watched == std::this_thread::get_id();
      if (watched)
        ++m_calls_made;
      if (watched && m_before && (m_counted.empty() || m_counted == name) && --m_calls_left == 0)
      {
        const std::function<void()> what = std::move(m_before);
        m_before = nullptr;
        lock.unlock();
        what();
        lock.lock();
      }
      if (m_broken && m_writer == std::this_thread::get_id())
        throw DB_ERROR("this transaction is broken");
      if (strcmp(name, m_last) != 0)
        ++m_count;
      else if (m_kind != trouble::all_from_then_on)
        return;
      m_last = name;
      if (m_kind == trouble::none || !(m_count == m_number || (m_kind == trouble::two_calls && m_count == m_second) || (m_kind == trouble::all_from_then_on && m_count > m_number)))
        return;
      if (!*m_failed)
        m_failed = name;
      throw DB_ERROR("the disk gives an error");
    }
    void write(const char *name)
    {
      try { call(name); }
      catch (...)
      {
        const std::lock_guard<std::mutex> lock(m_mutex);
        m_broken = m_writer == std::this_thread::get_id();
        throw;
      }
    }
  };

  struct own_dir
  {
    const boost::filesystem::path path = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("db-errors-%%%%%%%%%%%%%%%%");
    ~own_dir() { boost::system::error_code ec; boost::filesystem::remove_all(path, ec); }
  };

  // from which height on which version of the rules holds
  struct fork_table
  {
    std::vector<std::pair<uint8_t, uint64_t>> hard_forks;
    cryptonote::test_options test_options;
    explicit fork_table(std::vector<std::pair<uint8_t, uint64_t>> forks): hard_forks(std::move(forks))
    {
      hard_forks.emplace_back(0, 0);    // (the end)
      test_options.hard_forks = hard_forks.data();
    }
  };

  // a node whose database fails when it is told to
  class node_with_failing_db: public ::testing::Test
  {
  protected:
    struct made
    {
      block b;
      std::vector<blobdata> txs;
    };
    typedef std::vector<block_complete_entry> entries;
    static const size_t RING_SIZE = 21;

    // what is passed on
    struct other_nodes: public cryptonote_protocol_stub
    {
      std::set<crypto::hash> blocks;
      virtual bool relay_block(NOTIFY_NEW_BLOCK::request &arg, cryptonote_connection_context&) override { blocks.insert(id_of(arg.b)); return true; }
    };

    own_dir m_dir;
    const fork_table m_forks;
    account_base m_miner;
    other_nodes m_others_hear;
    cryptonote::core m_core;
    Blockchain &m_chain;
    failing_db *m_db;           // the chain owns it
    uint64_t m_height;          // of the chain that go_back() goes back to
    uint64_t m_spent = 0;       // so many of the miner transactions
    bool m_pos_is_on = false;   // proof of stake has started, and none of the work takes the chain back to where it had not
    std::atomic<size_t> m_did_not_know_that{0}; // so many times
    std::function<void()> m_blocks_are_added;   // give() calls this before it ends the batch

    explicit node_with_failing_db(const std::vector<std::pair<uint8_t, uint64_t>> &forks): m_forks(forks), m_core(&m_others_hear), m_chain(m_core.get_blockchain_storage()), m_db(nullptr), m_height(0) {}

    void start(difficulty_type fixed_difficulty = 1)
    {
      m_miner.generate();
      m_db = new failing_db(m_dir.path.string());
      ASSERT_TRUE(m_chain.init(m_db, FAKECHAIN, true, &m_forks.test_options, fixed_difficulty, NULL));
    }

    void take(const std::vector<transaction> &txs)
    {
      for (const transaction &tx: txs)
      {
        tx_verification_context tvc{};
        EXPECT_TRUE(m_core.handle_incoming_tx(tx_to_blob(tx), tvc, false, true, false));
        EXPECT_TRUE(tvc.m_added_to_pool);
      }
    }
    // the next block of the chain, with these transactions
    made make(const std::vector<transaction> &txs)
    {
      made m;
      take(txs);
      difficulty_type difficulty;
      uint64_t height, reward;
      EXPECT_TRUE(m_chain.create_block_template(m.b, m_miner.get_keys().m_account_address, difficulty, height, reward, ""));
      EXPECT_EQ(m.b.tx_hashes.size(), txs.size());
      for (const crypto::hash &id: m.b.tx_hashes)
      {
        m.txs.emplace_back();
        EXPECT_TRUE(m_core.get_pool_transaction(id, m.txs.back()));
      }
      EXPECT_TRUE(m_chain.flush_txes_from_pool(m.b.tx_hashes));
      return m;
    }
    // The miner pays this much out of a miner transaction that was not spent yet. The ring is made of the oldest ones, or
    // of that one and the newest outputs that can be used. Once proof of stake has started there is no fee: the network tax
    // goes to the mother wallet (the test one), counted to the newest slot of the ring, or to tax_slot if that comes later.
    transaction pay(uint64_t amount, const account_public_address &to, const std::vector<uint8_t> &extra, bool newest = false, uint64_t fee = 10 * COIN,
        rct::RangeProofType range_proof = rct::RangeProofPaddedBulletproof, uint64_t tax_slot = 0)
    {
      const bool tax = m_chain.pos_started();
      const transaction from = m_db->get_block_from_height(++m_spent).miner_tx;
      const account_keys &keys = m_miner.get_keys();
      tx_source_entry source{};
      std::list<uint64_t> ring;
      for (uint64_t i = m_db->get_num_outputs(0); newest && ring.size() < RING_SIZE - 1;)
        if (m_db->get_output_key(0, --i, false).unlock_time <= m_chain.get_current_blockchain_height())
          ring.push_front(i);
      if (newest)
        ring.push_front(m_spent - 1);         // (the first blocks have one such output each, but for the very first one)
      for (uint64_t i = 0; ring.size() < RING_SIZE; ++i)
        ring.push_back(i);
      for (const uint64_t i: ring)
      {
        const output_data_t output = m_db->get_output_key(0, i, true);
        if (output.pubkey == boost::get<txout_to_key>(from.vout[0].target).key)
          source.real_output = source.outputs.size();
        source.outputs.push_back({i, rct::ctkey{rct::pk2rct(output.pubkey), output.commitment}});
      }
      source.real_out_tx_key = get_tx_pub_key_from_extra(from);
      source.amount = from.vout[0].amount;
      source.rct = true;
      source.mask = rct::identity();
      std::vector<tx_destination_entry> destinations{{amount, to, false}, {source.amount - amount - fee, keys.m_account_address, false}};
      tx_tax_data tax_data{};
      if (tax)
      {
        tax_data.tax_slot = tax_slot;
        std::vector<uint64_t> created;
        for (const auto &member: source.outputs)
        {
          created.push_back(m_chain.get_tax_creation_slot(m_db->get_output_key(0, member.first, true).height));
          tax_data.tax_slot = std::max(tax_data.tax_slot, created.back());
        }
        const pos::config rules = m_chain.with_pos([](const pos_chain &p) { return p.config(); });
        pos::tax_factor real = pos::TAX_FACTOR_ONE;
        for (size_t i = 0; i < created.size(); ++i)
        {
          const pos::tax_factor factor = pos::tax_factor_after((tax_data.tax_slot - created[i]) * rules.seconds_per_slot, rules.tax_rate_per_trillion);
          source.tax_factors.push_back(rct::tax_factor_key(factor));
          if (i == source.real_output)
            real = factor;
        }
        rct::xmr_amount left = 0;
        EXPECT_TRUE(rct::tax_decayed_total({source.amount}, {real}, left));
        EXPECT_TRUE(get_pos_mother_address(FAKECHAIN, tax_data.mother));
        destinations = {{amount, to, false}, {left - amount, keys.m_account_address, false}, {source.amount - left, tax_data.mother, false}};
      }
      std::vector<tx_source_entry> sources{source};
      transaction tx;
      crypto::secret_key tx_key;
      std::vector<crypto::secret_key> additional_tx_keys;
      EXPECT_TRUE(construct_tx_and_get_tx_key(keys, {{keys.m_account_address.m_spend_public_key, {0, 0}}}, sources, destinations, keys.m_account_address, extra, tx, 0,
          "private", 0, tx_key, additional_tx_keys, true, range_proof, NULL, tax ? &tax_data : NULL));
      return tx;
    }
    static block_complete_entry entry(const made &m) { return {block_to_blob(m.b), m.txs}; }
    static entries all_of(const std::vector<made> &blocks)
    {
      entries res;
      for (const made &m: blocks)
        res.push_back(entry(m));
      return res;
    }
    static crypto::hash id_of(const block_complete_entry &entry)
    {
      block b;
      EXPECT_TRUE(parse_and_validate_block_from_blob(entry.block, b));
      return get_block_hash(b);
    }

    std::set<crypto::hash> pool() const
    {
      std::vector<crypto::hash> ids;
      EXPECT_TRUE(m_core.get_pool_transaction_hashes(ids));
      return {ids.begin(), ids.end()};
    }
    // to the chain without the blocks that can follow
    void go_back()
    {
      m_chain.pop_blocks(m_chain.get_current_blockchain_height() - m_height, false);
      const std::set<crypto::hash> left = pool();
      EXPECT_TRUE(m_chain.flush_txes_from_pool({left.begin(), left.end()}));
      ASSERT_EQ(m_chain.get_current_blockchain_height(), m_height);
      ASSERT_TRUE(pool().empty());
    }

    // Gives the node blocks as the download does (try_add_next_blocks()). Returns what that would hold against their sender.
    std::string give(const entries &blocks)
    {
      std::string bad;
      m_core.prepare_handle_incoming_blocks(blocks);
      for (const block_complete_entry &entry: blocks)
      {
        block b;
        EXPECT_TRUE(parse_and_validate_block_from_blob(entry.block, b));
        const crypto::hash id = get_block_hash(b);
        block_verification_context bvc{};
        std::vector<tx_verification_context> tvc;
        std::vector<crypto::hash> brought;
        bool wanted = true;
        if (!entry.txs.empty())
        {
          wanted = m_core.check_block_maker(b, id, entry.txs, bvc);
          if (wanted)
            m_core.handle_block_txs(b, entry.txs, tvc, brought);
        }
        bool stop = false;
        for (const tx_verification_context &t: tvc)
        {
          stop |= t.m_verifivation_failed;
          if (t.m_verifivation_failed && !t.m_no_drop_offense)
            bad = "a transaction does not hold";
        }
        if (wanted && !stop)
          m_core.handle_incoming_block(entry.block, bvc, false);
        m_core.settle_block_txs(id, brought);
        if (stop || bvc.m_missing_txs || bvc.m_node_failed)
          break;
        if (bvc.m_verifivation_failed || bvc.m_marked_as_orphaned)
        {
          bad = bvc.m_marked_as_orphaned ? "a block's parent is unknown" : "a block does not hold";
          break;
        }
      }
      if (m_blocks_are_added)
        m_blocks_are_added();
      // (if the database could not take the blocks, nothing that was found counts)
      return m_core.cleanup_handle_incoming_blocks() ? bad : "";
    }

    // Gives the node a block as a peer announces it (handle_notify_new_fluffy_block()). Returns what that would hold against the peer.
    std::string announce(const block_complete_entry &entry)
    {
      block b;
      EXPECT_TRUE(parse_and_validate_block_from_blob(entry.block, b));
      const crypto::hash id = get_block_hash(b);
      block_verification_context bvc{};
      std::vector<crypto::hash> brought;
      const epee::scope_guard settle([&]() { m_core.settle_block_txs(id, brought); });
      if (m_core.check_block_maker(b, id, entry.txs, bvc))
      {
        std::vector<tx_verification_context> tvc;
        const bool handled = m_core.handle_block_txs(b, entry.txs, tvc, brought);
        for (const tx_verification_context &t: tvc)
          if (t.m_verifivation_failed && !t.m_no_drop_offense)
            return "a transaction does not hold";
        if (!handled)
          return "";
        const bool failed_before = !m_db->failed().empty();
        m_core.prepare_handle_incoming_blocks({entry});
        const bool no_batch = !failed_before && m_db->failed() == "batch_start";
        m_core.handle_incoming_block(entry.block, bvc);
        const bool written = m_core.cleanup_handle_incoming_blocks(true);
        EXPECT_FALSE(written && no_batch) << "there was nothing to write the block in";
        if (!written)
          return "";
      }
      return bvc.m_verifivation_failed && !bvc.m_missing_txs && !bvc.m_pos_bad_txs ? "the block does not hold" : "";
    }

    // The node can go on: no thread waits for another one, no view of the database stays as it was, and none is open for writing.
    void nothing_is_left_open()
    {
      std::packaged_task<size_t()> look([this]() { return m_core.get_tail_id() == crypto::null_hash ? 0 : m_core.get_pool_transactions_count(); });
      std::future<size_t> seen = look.get_future();
      std::thread(std::move(look)).detach();
      ASSERT_EQ(seen.wait_for(std::chrono::seconds(20)), std::future_status::ready) << "a lock of the node was not given back";
      EXPECT_TRUE(m_db->block_txn_start(true)) << "this thread still has a view of the database";
      m_db->block_txn_stop();
      EXPECT_TRUE(m_db->batch_start()) << "a batch is open";
      m_db->batch_abort();
    }

    // Does the work from the same beginning again and again. Each time another call of the database fails, or fails first,
    // until there is none left. 'work' returns what goes wrong. 'end' looks at what there is afterwards, and goes back.
    void with_each_call_failing(const std::function<std::string()> &work, const std::function<void()> &end)
    {
      for (const trouble kind: {trouble::one_call, trouble::two_calls, trouble::all_from_then_on})
      {
        std::set<std::string> calls;
        // Whether proof of stake has started may not be known after an error. But then the node knows that it may have
        m_db->at_each_call = [this]() {
          m_did_not_know_that += m_pos_is_on && !m_core.pos_started();
          EXPECT_EQ(m_core.pos_may_have_started(), m_pos_is_on);
        };
        const epee::scope_guard no_more_looks([this]() { m_db->at_each_call = nullptr; });
        // (for the others, where what follows is mostly the same, some of the places are enough)
        for (size_t number = 1; ; number += kind == trouble::one_call ? 1 : 5)
        {
          m_db->fail(kind, number);
          const std::string wrong = work();
          const std::string failed = m_db->failed();
          m_db->fail(trouble::none, 0);
          SCOPED_TRACE(testing::Message() << (kind == trouble::one_call ? "only" : kind == trouble::two_calls ? "two" : "from then on all") << ", call " << number << ": " << failed);
          EXPECT_EQ(wrong, "");
          nothing_is_left_open();
          // (what a node does in its regular work)
          m_chain.restore_state();
          EXPECT_FALSE(m_core.state_is_lost());
          end();
          if (failed.empty())
            break;
          calls.insert(failed);
          // (one of them is enough to see what is wrong)
          ASSERT_FALSE(HasFailure());
        }
        EXPECT_FALSE(calls.empty());
      }
    }
  };

  // Its chain is an old one. Two blocks with transactions can follow, and two others without any.
  class db_errors: public node_with_failing_db
  {
  protected:
    transaction m_paid;         // a miner transaction whose outputs can be spent
    std::vector<made> m_ours, m_others;
    std::set<crypto::hash> m_txs_of_first;
    uint32_t m_nonce;

    db_errors(): node_with_failing_db({{1, 0}}), m_nonce(0) {}

    virtual void SetUp() override
    {
      ASSERT_NO_FATAL_FAILURE(start());
      std::vector<transaction> paid;
      for (size_t i = 0; i < CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW + 3; ++i)
      {
        const made m = make({});
        paid.push_back(m.b.miner_tx);
        ASSERT_EQ(give({entry(m)}), "");
      }
      m_paid = paid[1];     // (the first one is that of the premine)
      const size_t last = m_paid.vout.size() - 1;
      ASSERT_EQ(paid[2].vout.back().amount, m_paid.vout[last].amount);
      ASSERT_EQ(give({entry(make({spend(paid[2], paid[2].vout.size() - 1, 2)}))}), "");
      m_height = m_chain.get_current_blockchain_height();
      ASSERT_EQ(m_height, CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW + 5);

      // The second block spends outputs of the first one: when both are looked at together, the database does not have them yet. One
      // stands alone in its ring, and one beside an output that is there.
      const transaction first = spend(m_paid, last, 3), other = spend(m_paid, last - 1, 1);
      const transaction second = spend(first, 0, 1), third = spend(other, 0, 1);
      ASSERT_EQ(second.vin.size(), 1);
      ASSERT_EQ(boost::get<txin_to_key>(second.vin[0]).key_offsets.size(), 2);
      ASSERT_EQ(boost::get<txin_to_key>(third.vin[0]).key_offsets.size(), 1);
      m_ours.push_back(make({first, other}));
      ASSERT_EQ(give({entry(m_ours[0])}), "");
      m_ours.push_back(make({second, third}));
      m_txs_of_first = {get_transaction_hash(first), get_transaction_hash(other)};
      go_back();
      m_others.push_back(make({}));
      ASSERT_EQ(give({entry(m_others[0])}), "");
      m_others.push_back(make({}));
      go_back();
    }

    // The miner spends an output, with others of the same amount beside it. If it is not on the chain yet, it is taken for the next one
    // of its amount. (Each time this gives another transaction.)
    transaction spend(const transaction &from, size_t output, size_t ring_size)
    {
      const uint64_t amount = from.vout[output].amount;
      const crypto::public_key key = boost::get<txout_to_key>(from.vout[output].target).key;
      tx_source_entry source{};
      const uint64_t outputs = m_db->get_num_outputs(amount);
      bool found = false;
      for (uint64_t i = 0; i < outputs && source.outputs.size() < ring_size; ++i)
      {
        const crypto::public_key other = m_db->get_output_key(amount, i, false).pubkey;
        if (other == key)
        {
          source.real_output = i;
          found = true;
        }
        source.push_output(i, other, amount);
      }
      if (!found)
      {
        source.real_output = source.outputs.size();
        source.push_output(outputs, key, amount);
      }
      source.real_out_tx_key = get_tx_pub_key_from_extra(from);
      source.real_output_in_tx_index = output;
      source.amount = amount;
      source.mask = rct::identity();
      EXPECT_EQ(found, m_db->tx_exists(get_transaction_hash(from)));
      EXPECT_EQ(key, rct::rct2pk(source.outputs[source.real_output].second.dest));
      std::vector<tx_source_entry> sources{source};
      transaction tx;
      EXPECT_TRUE(construct_tx(m_miner.get_keys(), sources, {tx_destination_entry(amount / 2, m_miner.get_keys().m_account_address, false)}, boost::none, {}, tx, 0));
      return tx;
    }

    // the same blocks once more, as new ones that nobody has seen
    entries fresh(const std::vector<made> &blocks)
    {
      entries res;
      crypto::hash parent = m_chain.get_block_id_by_height(m_height - 1);
      for (made m: blocks)
      {
        m.b.prev_id = parent;
        m.b.nonce = ++m_nonce;
        m.b.invalidate_hashes();
        parent = get_block_hash(m.b);
        res.push_back(entry(m));
      }
      return res;
    }
  };

  // Its blocks need work, and from the sixth one on another version has another way to find out how much.
  class needs_work: public node_with_failing_db
  {
  protected:
    needs_work(): node_with_failing_db({{1, 0}, {7, 1}, {9, 6}}) {}

    static void work(made &m, uint64_t height, const difficulty_type &difficulty)
    {
      for (;; ++m.b.nonce)
      {
        m.b.invalidate_hashes();
        crypto::hash h;
        ASSERT_TRUE(get_block_longhash(m.b, h, height));
        if (check_hash(h, difficulty))
          break;
      }
    }
  };

  // Two blocks after its chain another version begins, and since then a transaction may only be half as heavy as before. There
  // are two branches that go on from there. The second block of each has a transaction that is too heavy for the new version.
  class over_a_new_version: public node_with_failing_db
  {
  protected:
    static const uint64_t NEW_VERSION_HEIGHT = CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW + RING_SIZE + 4;
    transaction m_heavy[2];
    std::vector<made> m_ours, m_others;       // four blocks and two more, and five

    over_a_new_version(): node_with_failing_db({{1, 0}, {5, 1}, {10, +NEW_VERSION_HEIGHT}}) {}

    virtual void SetUp() override
    {
      ASSERT_NO_FATAL_FAILURE(start());
      m_height = NEW_VERSION_HEIGHT - 2;
      while (m_chain.get_current_blockchain_height() < m_height)
        ASSERT_EQ(give({entry(make({}))}), "");
      const size_t weight = 160000;
      std::vector<uint8_t> extra(weight, 0);
      extra[0] = TX_EXTRA_MYSTERIOUS_MINERGATE_TAG;
      uint8_t *end = &extra[1];
      tools::write_varint(end, weight - 4);
      ASSERT_EQ(end, &extra[4]);
      for (transaction &tx: m_heavy)
        tx = pay(COIN, m_miner.get_keys().m_account_address, extra, false, 1000 * COIN, rct::RangeProofBorromean);
      ASSERT_NO_FATAL_FAILURE(m_ours = branch({{}, {m_heavy[0]}, {}, {}, {}, {}}));
      ASSERT_NO_FATAL_FAILURE(m_others = branch({{}, {m_heavy[1]}, {}, {}, {}}));
    }
    std::vector<made> branch(const std::vector<std::vector<transaction>> &blocks)
    {
      std::vector<made> res;
      for (const std::vector<transaction> &txs: blocks)
      {
        res.push_back(make(txs));
        EXPECT_EQ(give({entry(res.back())}), "");
      }
      go_back();
      return res;
    }
    // the chain ends with this block, and every block has the version of its height
    void expect_chain_of(const made &top)
    {
      EXPECT_EQ(m_core.get_tail_id(), get_block_hash(top.b));
      EXPECT_EQ(m_chain.get_current_blockchain_height(), get_block_height(top.b) + 1);
      for (uint64_t height = 1; height < m_chain.get_current_blockchain_height(); ++height)
      {
        const uint8_t version = height < NEW_VERSION_HEIGHT ? 5 : 10;
        EXPECT_EQ(m_db->get_block_from_height(height).major_version, version);
        EXPECT_EQ(m_db->get_hard_fork_version(height), version);
      }
      EXPECT_EQ(m_chain.get_current_hard_fork_version(), 10);
    }
  };

  // Its chain ends with the block that proof of stake starts from. There are eight validators, one for each slot of an
  // epoch. It is the middle of slot 6 now: whatever is made for the slots before can be taken.
  class db_errors_pos: public node_with_failing_db
  {
  protected:
    static const size_t VALIDATORS = 8;
    static const uint64_t DEPOSITS_HEIGHT = CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW + RING_SIZE + 1;

    pos::config m_config;
    std::vector<std::pair<pos::bls_public_key, pos::bls_secret_key>> m_keys;
    const uint64_t m_slot;                    // the one that it is now
    const uint64_t m_seconds_per_slot;
    const uint64_t m_tax_window_slots;        // 0: as pos::test_config() has it
    const bool m_with_blocks;                 // false: the chain ends where proof of stake starts, and there are no payments
    std::vector<made> m_ours, m_others;       // two blocks (slots 1 and 2), and three (slots 3 to 5) for which more validators vote
    std::vector<blobdata> m_votes;            // two, for the first one of the others
    std::vector<transaction> m_payments;      // 0 and 1 in the first one of ours, 2 in the second. 1 and 3 in the second one of the others
    std::string m_err;

    // (the proof of work of version 5 takes less time than that of the later ones, and it has miner transactions of the new kind)
    explicit db_errors_pos(uint64_t slot = 6, uint64_t seconds_per_slot = 300, uint64_t tax_window_slots = 0, bool with_blocks = true):
      node_with_failing_db({{1, 0}, {5, 1}, {13, +DEPOSITS_HEIGHT}}), m_slot(slot), m_seconds_per_slot(seconds_per_slot), m_tax_window_slots(tax_window_slots),
      m_with_blocks(with_blocks) {}

    virtual void SetUp() override
    {
      m_config = pos::test_config();
      m_config.deposit_start_height = DEPOSITS_HEIGHT;
      m_config.min_genesis_active_validator_count = VALIDATORS;
      m_config.seconds_per_slot = m_seconds_per_slot;
      if (m_tax_window_slots)
        m_config.tax_window_slots = m_tax_window_slots;
      // (one miner transaction is enough for a validator: the amounts are made smaller by a number that each of them
      // is a multiple of, so that they keep their ratios)
      for (uint64_t *amount: {&m_config.effective_balance_increment, &m_config.min_deposit_amount, &m_config.min_activation_balance, &m_config.max_effective_balance,
          &m_config.ejection_balance, &m_config.min_per_epoch_churn_limit, &m_config.max_per_epoch_activation_exit_churn_limit})
      {
        ASSERT_EQ(*amount % 625, 0u);
        *amount /= 625;
      }
      ASSERT_TRUE(m_chain.set_pos_config(m_config));
      ASSERT_NO_FATAL_FAILURE(start());

      const uint64_t first_block = time(NULL) - (2 * m_slot + 1) * m_config.seconds_per_slot / 2;
      while (m_chain.get_current_blockchain_height() < DEPOSITS_HEIGHT)
        ASSERT_EQ(give({entry(make_old(first_block, {}))}), "");
      std::vector<transaction> deposits;
      for (size_t i = 0; i < VALIDATORS; ++i)
        deposits.push_back(deposit(i));
      ASSERT_EQ(give({entry(make_old(first_block, deposits))}), "");
      ASSERT_TRUE(m_chain.pos_started());
      m_height = m_chain.get_current_blockchain_height();
      if (!m_with_blocks)
      {
        m_pos_is_on = true;
        return;
      }
      for (size_t i = 0; i < 4; ++i)
        m_payments.push_back(pay(COIN, m_miner.get_keys().m_account_address, {}));

      m_ours.push_back(make_block(1, {m_payments[0], m_payments[1]}));
      ASSERT_EQ(give({entry(m_ours[0])}), "");
      ASSERT_TRUE(hear({vote(1)}));
      m_ours.push_back(make_block(2, {m_payments[2]}));
      go_back();
      m_others.push_back(make_block(3, {}));
      ASSERT_EQ(give({entry(m_others[0])}), "");
      m_votes = {vote(3), vote(4)};
      ASSERT_TRUE(hear({m_votes[0]}));
      m_others.push_back(make_block(4, {m_payments[1], m_payments[3]}));
      ASSERT_EQ(give({entry(m_others[1])}), "");
      ASSERT_TRUE(hear({m_votes[1]}));
      m_others.push_back(make_block(5, {}));
      go_back();
      m_pos_is_on = true;
    }

    made make_old(uint64_t timestamp, const std::vector<transaction> &txs)
    {
      made m = make(txs);
      m.b.timestamp = timestamp;
      m.b.invalidate_hashes();
      return m;
    }

    // with this, validator i begins
    transaction deposit(size_t i)
    {
      const crypto::hash seed = crypto::cn_fast_hash(&i, sizeof(i));
      m_keys.emplace_back();
      EXPECT_TRUE(pos::bls::derive_secret_key((const unsigned char*)seed.data, sizeof(seed.data), m_keys[i].second));
      EXPECT_TRUE(pos::bls::secret_key_to_public_key(m_keys[i].second, m_keys[i].first));
      const account_public_address &owner = m_miner.get_keys().m_account_address;
      std::vector<uint8_t> extra;
      EXPECT_TRUE(make_pos_deposit_extra(m_keys[i].second, pos::withdrawal_address{owner.m_spend_public_key, owner.m_view_public_key}, m_config, extra));
      return pay(m_config.min_activation_balance, get_pos_stake_address(), extra);
    }

    // the block that a validator makes for this slot on the chain as it is now, with these transactions
    made make_block(uint64_t slot, const std::vector<transaction> &txs)
    {
      made m;
      take(txs);
      for (const auto &key: m_keys)
      {
        if (!m_chain.create_pos_block(key.second, slot, true, m.b, m.txs, m_err))
          continue;
        EXPECT_TRUE(m_chain.with_pos([&](const pos_chain &p) { return p.sign_block(m.b, get_block_hash(m.b), key.second, m.b.pos_signature); }));
        EXPECT_EQ(m.txs.size(), txs.size());
        EXPECT_TRUE(m_chain.flush_txes_from_pool(m.b.tx_hashes));
        return m;
      }
      ADD_FAILURE() << "no validator can make a block for slot " << slot << ": " << m_err;
      return m;
    }
    // what the validator whose turn it is in this slot says about the chain as it is now
    blobdata vote(uint64_t slot)
    {
      pos::single_attestation vote;
      crypto::hash signing_root;
      pos::bls_public_key pubkey;
      EXPECT_TRUE(m_chain.with_pos([&](const pos_chain &p) {
        if (!p.make_attestation_data(slot, vote.data, m_err))
          return false;
        const std::shared_ptr<const pos::state> state = p.get_state_at_slot(vote.data.beacon_block_root, slot, m_err);
        std::vector<uint64_t> committee;
        if (!state || !pos::get_beacon_committee(*state, slot, p.config(), committee) || committee.size() != 1)
          return false;
        vote.attester_index = committee[0];
        pubkey = state->validators()[committee[0]].pubkey;
        signing_root = pos::attestation_signing_root(vote.data, p.config(), p.anchor().id);
        return true;
      })) << m_err;
      for (const auto &key: m_keys)
      {
        if (key.first != pubkey)
          continue;
        EXPECT_TRUE(pos::bls::sign(key.second, signing_root, vote.signature));
      }
      blobdata blob;
      EXPECT_TRUE(t_serializable_object_to_blob(vote, blob));
      return blob;
    }
    // The votes come from a peer, and the node looks where they lead it. Returns false if they would be held against the peer.
    bool hear(const std::vector<blobdata> &votes)
    {
      NOTIFY_POS_MESSAGES::request message{}, relay{};
      message.attestations = votes;
      if (!m_core.handle_incoming_pos_messages(message, relay))
        return false;
      m_chain.pos_tick();
      return true;
    }

    std::set<crypto::hash> payments(const std::vector<size_t> &numbers) const
    {
      std::set<crypto::hash> res;
      for (const size_t i: numbers)
        res.insert(get_transaction_hash(m_payments[i]));
      return res;
    }
    // no error may lose them
    void expect_on_chain_or_in_pool(const std::set<crypto::hash> &txs)
    {
      for (const crypto::hash &id: txs)
        EXPECT_TRUE(m_core.pool_has_tx(id) || m_chain.have_tx(id)) << id;
    }
  };

  // The same chain some hours later, and payments with rings that this node cannot use, or that nobody can.
  class payment_rings: public db_errors_pos
  {
  protected:
    payment_rings(): db_errors_pos(18) {}
    payment_rings(uint64_t slot, uint64_t seconds_per_slot, uint64_t tax_window_slots, bool with_blocks): db_errors_pos(slot, seconds_per_slot, tax_window_slots, with_blocks) {}

    transaction pay_with_newest_ring() { return pay(COIN, m_miner.get_keys().m_account_address, {}, true); }
    static transaction spoilt(transaction tx)
    {
      // (a payment of the tax's kind has a ring signature of the CLSAG form, the older kinds an MLSAG)
      if (tx.rct_signatures.type == rct::RCTTypeTax)
        tx.rct_signatures.p.taxSigs[0].c1 = rct::zero();
      else
        tx.rct_signatures.p.MGs[0].cc = rct::zero();
      tx.invalidate_hashes();
      return tx;
    }
    // a peer passes it on
    tx_verification_context hear_of(const transaction &tx)
    {
      tx_verification_context tvc{};
      m_core.handle_incoming_tx(tx_to_blob(tx), tvc, false, true, false);
      EXPECT_NE(tvc.m_verifivation_failed, tvc.m_added_to_pool);
      return tvc;
    }
    void expect_refused(const transaction &tx, bool is_offence)
    {
      const tx_verification_context tvc = hear_of(tx);
      EXPECT_TRUE(tvc.m_verifivation_failed);
      EXPECT_TRUE(tvc.m_invalid_input);
      EXPECT_EQ(tvc.m_no_drop_offense, !is_offence);
      EXPECT_FALSE(m_core.pool_has_tx(get_transaction_hash(tx)));
    }
  };

  // Wallets and other programs ask the node, and it greets its peers, while the chain changes.
  class answers: public db_errors_pos
  {
  protected:
    typedef t_cryptonote_protocol_handler<cryptonote::core> protocol;
    typedef std::function<std::string()> question;

    struct peer: public nodetool::p2p_endpoint_stub<cryptonote_connection_context>
    {
      std::string heard;
      virtual bool invoke_notify_to_peer(int command, epee::levin::message_writer writer, const epee::net_utils::connection_context_base&) override
      {
        const epee::byte_slice message = writer.finalize_notify(command);
        heard.append(reinterpret_cast<const char*>(message.data()), message.size());
        return true;
      }
      virtual bool drop_connection(const epee::net_utils::connection_context_base&) override { heard += "the connection is closed"; return true; }
      virtual bool add_host_fail(const epee::net_utils::network_address&, unsigned int) override { heard += "the peer is blamed"; return true; }
    };

    protocol m_protocol;
    nodetool::node_server<protocol> m_p2p;
    core_rpc_server m_rpc;
    rpc::DaemonHandler m_zmq;

    // (offline, it does not wait for others that tell it whether it is up to date)
    answers(): m_protocol(m_core, nullptr, true), m_p2p(m_protocol), m_rpc(m_core, m_p2p), m_zmq(m_core, m_p2p) {}

    // (what is a question of the clock, and not of the chain)
    template<typename t_response>
    static void forget_times(t_response&) {}
    static void forget_times(COMMAND_RPC_GET_BLOCKS_FAST::response &res) { res.daemon_time = 0; }
    static void forget_times(COMMAND_RPC_GET_TRANSACTIONS::response &res)
    {
      for (auto &tx: res.txs)
        tx.received_timestamp = 0;
    }
    template<typename t_command>
    static std::string text(typename t_command::response &res)
    {
      forget_times(res);
      std::string s;
      EXPECT_TRUE(epee::serialization::store_t_to_json(res, s));
      return s;
    }
    // what the JSON RPC server answers, or its error
    template<typename t_command>
    question ask(bool (core_rpc_server::*handler)(const typename t_command::request&, typename t_command::response&, epee::json_rpc::error&, const core_rpc_server::connection_context*), typename t_command::request req)
    {
      return [=]() {
        typename t_command::response res{};
        epee::json_rpc::error error{};
        return (m_rpc.*handler)(req, res, error, nullptr) ? text<t_command>(res) : error.message.empty() ? "an error without a word" : error.message;
      };
    }
    // the same for its other requests
    template<typename t_command>
    question ask(bool (core_rpc_server::*handler)(const typename t_command::request&, typename t_command::response&, const core_rpc_server::connection_context*), typename t_command::request req)
    {
      return [=]() {
        typename t_command::response res{};
        return (m_rpc.*handler)(req, res, nullptr) ? text<t_command>(res) : "an error without a word";
      };
    }
    // what a peer hears
    template<typename t_message>
    question ask_as_peer(const typename t_message::request &message)
    {
      return [=]() {
        peer other;
        protocol handler(m_core, &other, true);
        typename t_message::request question = message;
        epee::byte_slice in;
        EXPECT_TRUE(epee::serialization::store_t_to_binary(question, in));
        epee::byte_stream out;
        cryptonote_connection_context context{};
        context.m_state = cryptonote_connection_context::state_normal;
        bool handled = false;
        handler.handle_invoke_map(true, t_message::ID, epee::to_span(in), out, context, handled);
        EXPECT_TRUE(handled);
        return other.heard;
      };
    }
    question ask_zmq(const std::string &method, const std::string &params)
    {
      return [=]() {
        const epee::byte_slice res = m_zmq.handle("{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"" + method + "\",\"params\":{" + params + "}}");
        return std::string(reinterpret_cast<const char*>(res.data()), res.size());
      };
    }
    template<typename T>
    static std::string hex(const T &id) { return epee::string_tools::pod_to_hex(id); }
    template<typename T>
    static std::string hex_list(const std::vector<T> &ids)
    {
      std::string s;
      for (const T &id: ids)
        s += (s.empty() ? "\"" : ",\"") + hex(id) + "\"";
      return "[" + s + "]";
    }

    // all that they ask about these blocks and payments
    std::vector<std::pair<std::string, question>> questions(const std::vector<crypto::hash> &blocks, const std::vector<size_t> &payments)
    {
      std::vector<crypto::hash> txs;
      std::vector<crypto::key_image> images;
      for (const size_t i: payments)
      {
        txs.push_back(get_transaction_hash(m_payments[i]));
        images.push_back(boost::get<txin_to_key>(m_payments[i].vin[0]).k_image);
      }
      std::vector<std::pair<std::string, question>> res;

      res.emplace_back("greeting", [this]() {
        CORE_SYNC_DATA data{};
        m_protocol.get_payload_sync_data(data);
        return std::to_string(data.current_height) + "," + std::to_string(data.cumulative_difficulty) + "," + hex(data.top_id);
      });
      res.emplace_back("mature outputs", [this]() { return std::to_string(m_chain.get_num_mature_outputs(0)); });

      res.emplace_back("get_info", [this]() {
        // (a restricted one does not look at the disk)
        core_rpc_server restricted(m_core, m_p2p, true);
        const core_rpc_server::connection_context context{};
        COMMAND_RPC_GET_INFO::response info{};
        EXPECT_TRUE(restricted.on_get_info({}, info, &context));
        return text<COMMAND_RPC_GET_INFO>(info);
      });
      res.emplace_back("get_pos_info", [this]() {
        COMMAND_RPC_GET_POS_INFO::response info{};
        epee::json_rpc::error error{};
        // (nobody has told this core its network, and the address, which is the last thing in the answer, needs it)
        try { EXPECT_TRUE(m_rpc.on_get_pos_info({}, info, error, nullptr)); }
        catch (const std::exception &e) { EXPECT_STREQ(e.what(), "Invalid network type"); }
        return text<COMMAND_RPC_GET_POS_INFO>(info);
      });
      res.emplace_back("get_last_block_header", ask<COMMAND_RPC_GET_LAST_BLOCK_HEADER>(&core_rpc_server::on_get_last_block_header, {}));
      for (const crypto::hash &id: blocks)
      {
        COMMAND_RPC_GET_BLOCK_HEADER_BY_HASH::request header{};
        header.hash = hex(id);
        res.emplace_back("get_block_header_by_hash", ask<COMMAND_RPC_GET_BLOCK_HEADER_BY_HASH>(&core_rpc_server::on_get_block_header_by_hash, header));
        COMMAND_RPC_GET_BLOCK::request block{};
        block.hash = hex(id);
        res.emplace_back("get_block", ask<COMMAND_RPC_GET_BLOCK>(&core_rpc_server::on_get_block, block));
      }
      COMMAND_RPC_GET_BLOCK_HEADER_BY_HASH::request headers{};
      for (const crypto::hash &id: blocks)
        headers.hashes.push_back(hex(id));
      res.emplace_back("get_block_header_by_hash, several", ask<COMMAND_RPC_GET_BLOCK_HEADER_BY_HASH>(&core_rpc_server::on_get_block_header_by_hash, headers));
      for (const uint64_t height: {m_height, m_height + 1})
      {
        COMMAND_RPC_GET_BLOCK_HEADER_BY_HEIGHT::request header{};
        header.height = height;
        res.emplace_back("get_block_header_by_height", ask<COMMAND_RPC_GET_BLOCK_HEADER_BY_HEIGHT>(&core_rpc_server::on_get_block_header_by_height, header));
        COMMAND_RPC_GET_BLOCK::request block{};
        block.height = height;
        res.emplace_back("get_block", ask<COMMAND_RPC_GET_BLOCK>(&core_rpc_server::on_get_block, block));
      }
      for (const uint64_t start_height: {m_height - 2, m_height - 1, m_height})
      {
        COMMAND_RPC_GET_BLOCK_HEADERS_RANGE::request range{};
        range.start_height = start_height;
        range.end_height = start_height + 1;
        res.emplace_back("get_block_headers_range", ask<COMMAND_RPC_GET_BLOCK_HEADERS_RANGE>(&core_rpc_server::on_get_block_headers_range, range));
      }
      COMMAND_RPC_GET_COINBASE_TX_SUM::request sum{};
      sum.height = m_height - 1;
      sum.count = 3;
      res.emplace_back("get_coinbase_tx_sum", ask<COMMAND_RPC_GET_COINBASE_TX_SUM>(&core_rpc_server::on_get_coinbase_tx_sum, sum));
      res.emplace_back("get_alternate_chains", ask<COMMAND_RPC_GET_ALTERNATE_CHAINS>(&core_rpc_server::on_get_alternate_chains, {}));
      res.emplace_back("on_get_block_hash", [this]() {
        std::string id;
        epee::json_rpc::error error{};
        return m_rpc.on_getblockhash({m_height + 1}, id, error) ? id : error.message;
      });
      COMMAND_RPC_GET_BLOCKS_FAST::request chain{};
      chain.start_height = m_height + 1;      // (there may be nothing to give, but that is no error)
      res.emplace_back("get_blocks.bin, the last ones", ask<COMMAND_RPC_GET_BLOCKS_FAST>(&core_rpc_server::on_get_blocks, chain));
      chain.start_height = m_height - 1;
      res.emplace_back("get_blocks.bin", ask<COMMAND_RPC_GET_BLOCKS_FAST>(&core_rpc_server::on_get_blocks, chain));
      chain.requested_info = COMMAND_RPC_GET_BLOCKS_FAST::BLOCKS_AND_POOL;
      res.emplace_back("get_blocks.bin, with the pool", ask<COMMAND_RPC_GET_BLOCKS_FAST>(&core_rpc_server::on_get_blocks, chain));
      COMMAND_RPC_GET_BLOCKS_BY_HEIGHT::request by_height{};
      by_height.heights = {m_height - 1, m_height, m_height + 1};
      res.emplace_back("get_blocks_by_height.bin", ask<COMMAND_RPC_GET_BLOCKS_BY_HEIGHT>(&core_rpc_server::on_get_blocks_by_height, by_height));
      const std::list<crypto::hash> known{m_chain.get_block_id_by_height(m_height - 1), m_chain.get_block_id_by_height(0)};
      COMMAND_RPC_GET_HASHES_FAST::request after{};
      after.block_ids = known;
      res.emplace_back("get_hashes.bin", ask<COMMAND_RPC_GET_HASHES_FAST>(&core_rpc_server::on_get_hashes, after));
      COMMAND_RPC_GET_OUTPUTS_BIN::request outputs{};
      outputs.outputs = {{0, 0}, {0, m_db->get_num_outputs(0)}};    // (the second one is in the next block)
      outputs.get_txid = true;
      res.emplace_back("get_outs.bin", ask<COMMAND_RPC_GET_OUTPUTS_BIN>(&core_rpc_server::on_get_outs_bin, outputs));
      COMMAND_RPC_GET_TRANSACTIONS::request of_txs{};
      for (const crypto::hash &id: txs)
        of_txs.txs_hashes.push_back(hex(id));
      res.emplace_back("get_transactions", ask<COMMAND_RPC_GET_TRANSACTIONS>(&core_rpc_server::on_get_transactions, of_txs));
      COMMAND_RPC_IS_KEY_IMAGE_SPENT::request spent{};
      for (const crypto::key_image &image: images)
        spent.key_images.push_back(hex(image));
      res.emplace_back("is_key_image_spent", ask<COMMAND_RPC_IS_KEY_IMAGE_SPENT>(&core_rpc_server::on_is_key_image_spent, spent));

      res.emplace_back("get_info (ZMQ)", ask_zmq("get_info", ""));
      res.emplace_back("get_last_block_header (ZMQ)", ask_zmq("get_last_block_header", ""));
      for (const crypto::hash &id: blocks)
        res.emplace_back("get_block_header_by_hash (ZMQ)", ask_zmq("get_block_header_by_hash", "\"hash\":\"" + hex(id) + "\""));
      for (const uint64_t height: {m_height, m_height + 1})
        res.emplace_back("get_block_header_by_height (ZMQ)", ask_zmq("get_block_header_by_height", "\"height\":" + std::to_string(height)));
      const std::string heights = "\"heights\":[" + std::to_string(m_height) + "," + std::to_string(m_height + 1) + "]";
      res.emplace_back("get_block_headers_by_height (ZMQ)", ask_zmq("get_block_headers_by_height", heights));
      res.emplace_back("get_block_hash (ZMQ)", ask_zmq("get_block_hash", "\"height\":" + std::to_string(m_height + 1)));
      res.emplace_back("get_blocks_fast (ZMQ)", ask_zmq("get_blocks_fast", "\"block_ids\":[],\"start_height\":" + std::to_string(m_height - 1) + ",\"prune\":false"));
      res.emplace_back("get_transactions (ZMQ)", ask_zmq("get_transactions", "\"tx_hashes\":" + hex_list(txs)));
      res.emplace_back("key_images_spent (ZMQ)", ask_zmq("key_images_spent", "\"key_images\":" + hex_list(images)));

      NOTIFY_REQUEST_CHAIN::request what_follows{};
      what_follows.block_ids = known;
      res.emplace_back("a peer asks for the chain", ask_as_peer<NOTIFY_REQUEST_CHAIN>(what_follows));
      NOTIFY_REQUEST_GET_OBJECTS::request objects{};
      objects.blocks = blocks;
      res.emplace_back("a peer asks for blocks", ask_as_peer<NOTIFY_REQUEST_GET_OBJECTS>(objects));
      for (const std::vector<made> *of: {&m_ours, &m_others})
        for (const made &m: *of)
        {
          NOTIFY_REQUEST_FLUFFY_MISSING_TX::request missing{};
          missing.block_hash = get_block_hash(m.b);
          for (size_t i = 0; i < m.txs.size(); ++i)
            missing.missing_tx_indices.push_back(i);
          if (!m.txs.empty() && std::find(blocks.begin(), blocks.end(), missing.block_hash) != blocks.end())
            res.emplace_back("a peer asks for the transactions of a block", ask_as_peer<NOTIFY_REQUEST_FLUFFY_MISSING_TX>(missing));
        }
      return res;
    }

    // The other way round: they ask when all of the change is done, but what was written cannot be read yet. With blocks that a peer has
    // sent there are two such moments: when they are added (nobody keeps the chain as it is then, but the pool is kept), and the last one.
    void ask_before_the_change_is_written(const std::vector<std::pair<std::string, question>> &questions, const std::function<void()> &begin, const std::function<void()> &change)
    {
      begin();
      std::vector<std::string> before;
      for (const auto &q: questions)
        before.push_back(q.second());
      std::vector<std::future<std::string>> answers;
      const auto ask_all = [&]() {
        for (const auto &q: questions)
        {
          answers.push_back(std::async(std::launch::async, q.second));
          answers.back().wait_for(std::chrono::milliseconds(20));     // (it has to wait, or it has seen what was there before)
        }
      };
      m_blocks_are_added = ask_all;
      m_db->before(1, ask_all, "batch_stop");
      change();
      m_blocks_are_added = nullptr;
      ASSERT_GE(answers.size(), questions.size());
      for (size_t i = 0; i < answers.size(); ++i)
      {
        const size_t number = i % questions.size();
        const std::string answer = answers[i].get(), after = questions[number].second();
        EXPECT_TRUE(answer == before[number] || answer == after) << questions[number].first << ": " << answer;
      }
    }

    // The chain is brought to where it begins, and changes in the middle of each answer: before the first call of the database and after
    // it, before the second one, and so on. While the answer keeps the chain or the pool as it is, the change waits, and it takes place
    // as soon as that is over: between two looks, if the answer is made of several (one change waits for the end of each look). The
    // answer has to be the one from before the change, or the one from after it.
    void ask_while_the_chain_changes(const std::vector<std::pair<std::string, question>> &questions, const std::function<void()> &begin, const std::function<void()> &change)
    {
      begin();
      for (const auto &q: questions)
      {
        SCOPED_TRACE(q.first);
        const std::string before = q.second();
        change();
        const std::string after = q.second();
        bool changed = true, after_the_call = false;
        size_t next_look = 1;
        for (size_t number = 1; ;)
        {
          if (changed)
          {
            go_back();
            begin();
            ASSERT_EQ(q.second(), before);
          }
          changed = false;
          bool reached = false, kept = false;
          std::future<size_t> look;
          std::promise<void> begins;
          std::thread changes;
          m_db->before(number, [&]() {
            reached = true;
            // (while this thread keeps the chain or the pool as it is, nobody else can look at them in this way)
            std::packaged_task<size_t()> task([this]() { return m_core.get_pool_transactions_count(); });
            look = task.get_future();
            std::thread(std::move(task)).detach();
            kept = look.wait_for(std::chrono::milliseconds(20)) != std::future_status::ready;
            if (kept && number < next_look)
              return;
            changed = true;
            changes = std::thread([&, after_the_call]() {
              const core::state_lock lock(m_core);
              next_look = m_db->calls_made() + 1;
              begins.set_value();
              if (after_the_call)
                std::this_thread::sleep_for(std::chrono::milliseconds(20));   // (the call is over by then, and the next look has to wait)
              change();
            });
            if (kept)
              begins.get_future().wait_for(std::chrono::milliseconds(5));     // (it waits by then)
            else if (after_the_call)
              begins.get_future().wait();
            else
              changes.join();
          });
          std::string answer;
          try { answer = q.second(); }
          catch (const std::exception &e) { answer = std::string("exception: ") + e.what(); }
          if (changes.joinable())
            changes.join();
          m_db->before(0, nullptr);
          if (look.valid())
            look.wait();
          EXPECT_TRUE(answer == before || (changed && answer == after)) << "the chain changed " << (after_the_call ? "after" : "before") << " call " << number << ": " << answer;
          if (!reached)
            break;
          ASSERT_FALSE(HasFailure());
          after_the_call = !kept && !after_the_call;
          if (!after_the_call)
            ++number;
        }
      }
    }
  };
}

// The download gives the node the same blocks again after an error. It must take them then.
TEST_F(db_errors, while_blocks_are_downloaded)
{
  entries blocks;
  blocks = fresh(m_ours);
  with_each_call_failing([&]() { return give(blocks); }, [&]() {
    EXPECT_EQ(give(blocks), "");
    EXPECT_EQ(m_core.get_tail_id(), id_of(blocks.back()));
    EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 2);
    EXPECT_TRUE(pool().empty());
    go_back();
    blocks = fresh(m_ours);
  });
}

// It is the same when these blocks belong to another chain, which is the longer one.
TEST_F(db_errors, while_the_node_goes_over_to_another_chain)
{
  entries blocks;
  const auto begin = [&]() {
    const entries first{fresh(m_ours)[0]};
    ASSERT_EQ(give(first), "");
    ASSERT_EQ(m_core.get_tail_id(), id_of(first[0]));
    blocks = fresh(m_others);
  };
  begin();
  with_each_call_failing([&]() { return give(blocks); }, [&]() {
    EXPECT_EQ(give(blocks), "");
    EXPECT_EQ(m_core.get_tail_id(), id_of(blocks.back()));
    EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 2);
    EXPECT_EQ(pool(), m_txs_of_first);
    go_back();
    begin();
  });
}

// The transactions of a block that does not hold go back into the pool. None may be lost on the way
TEST_F(db_errors, while_the_transactions_of_a_bad_block_go_back)
{
  entries bad;
  const auto begin = [&]() {
    made m = m_ours[0];
    std::vector<transaction> txs(m.txs.size());
    for (size_t i = 0; i < txs.size(); ++i)
      ASSERT_TRUE(parse_and_validate_tx_from_blob(m.txs[i], txs[i]));
    take(txs);
    // (its maker takes too much. That shows after the transactions were taken out of the pool)
    m.b.miner_tx.vout.back().amount *= 2;
    m.b.miner_tx.invalidate_hashes();
    bad = fresh({m});
  };
  begin();
  with_each_call_failing([&]() -> std::string {
    const std::string wrong = give(bad);
    return wrong == "a block does not hold" ? "" : wrong;
  }, [&]() {
    EXPECT_EQ(m_core.get_current_blockchain_height(), m_height);
    EXPECT_EQ(pool(), m_txs_of_first);
    go_back();
    begin();
  });
}

// A payment is taken when it comes again. That may be one that a user of this node has sent, and that nobody else knew of
TEST_F(db_errors, while_a_transaction_is_taken)
{
  const size_t last = m_paid.vout.size() - 1;     // (the others are too small to pay a fee)
  for (const bool of_a_user: {false, true})
  {
    SCOPED_TRACE(of_a_user);
    transaction tx;
    const auto next = [&]() {
      tx = spend(m_paid, last, 1);
      tx_verification_context tvc{};
      EXPECT_EQ(of_a_user && m_core.handle_incoming_tx(tx_to_blob(tx), tvc, false, false, false), of_a_user);
      EXPECT_EQ(m_core.get_pool_transactions_count(true), of_a_user);
      EXPECT_EQ(m_core.get_pool_transactions_count(false), 0);
    };
    const auto take = [&]() -> std::string {
      tx_verification_context tvc{};
      m_core.handle_incoming_tx(tx_to_blob(tx), tvc, false, true, false);
      return tvc.m_verifivation_failed && !tvc.m_no_drop_offense ? "the transaction does not hold" : "";
    };
    next();
    with_each_call_failing(take, [&]() {
      EXPECT_EQ(take(), "");
      EXPECT_EQ(pool(), std::set<crypto::hash>{get_transaction_hash(tx)});
      EXPECT_EQ(m_core.get_pool_transactions_count(false), 1);
      go_back();
      next();
    });
    go_back();
  }
}

// With --tx-proxy a payment of a user of this node leaves it over Tor or I2P only, and nobody else is told of it before the public network
// has it. If a peer sends it, it is passed on once, like every other one that is new to the node: the peer may want to find out where it
// comes from. For the same reason a block that is not taken changes nothing: the other nodes forget its transactions. Those who follow the
// node's pool are told of the payment once.
TEST_F(db_errors, a_payment_of_this_node_comes_back)
{
  enum { alone, with_a_bad_block, with_a_block_that_is_kept_as_bad, with_a_block_beside_the_chain, with_a_block_of_the_chain, ways };
  size_t told = 0, beside = 0;
  crypto::hash id{};
  m_core.set_txpool_listener([&told, &id](std::vector<txpool_event> events) {
    told += std::count_if(events.begin(), events.end(), [&id](const txpool_event &event) { return event.res && event.hash == id; });
  });
  for (const bool do_not_relay: {false, true})
    for (const bool over_tor: {false, true})
      for (int way = 0; way < ways; ++way)
      {
        SCOPED_TRACE(testing::Message() << "not to be relayed: " << do_not_relay << ", sent over Tor: " << over_tor << ", the way that it comes back: " << way);
        const transaction tx = spend(m_paid, m_paid.vout.size() - 1, 1);
        id = get_transaction_hash(tx);
        const blobdata blob = tx_to_blob(tx);
        made with_it = make({tx});
        ASSERT_TRUE(pool().empty());
        const auto comes = [&](bool from_peer) {
          tx_verification_context tvc{};
          EXPECT_TRUE(m_core.handle_incoming_tx(blob, tvc, false, from_peer, !from_peer && do_not_relay));
          EXPECT_FALSE(tvc.m_verifivation_failed);
          return tvc.m_should_be_relayed;
        };
        told = 0;
        EXPECT_EQ(comes(false), !do_not_relay);
        EXPECT_EQ(told, do_not_relay);
        if (over_tor)
          m_core.on_transaction_relayed(blob, false);
        const auto nobody_hears_of_it = [&]() {
          EXPECT_EQ(told, do_not_relay || over_tor);
          EXPECT_FALSE(m_core.have_broadcasted_tx(id));
          EXPECT_EQ(m_core.get_pool_transactions_count(false), 0);
          EXPECT_EQ(m_core.get_pool_transactions_count(true), 1);
        };
        nobody_hears_of_it();
        // its user sends it once more
        EXPECT_FALSE(comes(false));
        nobody_hears_of_it();
        switch (way)
        {
          case with_a_bad_block:
            // (its maker takes too much. That shows after the payment was taken out of the pool)
            with_it.b.miner_tx.vout.back().amount *= 2;
            with_it.b.miner_tx.invalidate_hashes();
            EXPECT_EQ(announce(fresh({with_it})[0]), "the block does not hold");
            nobody_hears_of_it();
            break;
          case with_a_block_that_is_kept_as_bad:
          {
            // (the signature of another transaction in it is made up. The node remembers such a block)
            transaction bad = spend(m_paid, m_paid.vout.size() - 2, 1);
            bad.signatures[0][0] = crypto::signature{};
            bad.invalidate_hashes();
            with_it.b.tx_hashes.push_back(get_transaction_hash(bad));
            with_it.txs.push_back(tx_to_blob(bad));
            const block_complete_entry bad_block = fresh({with_it})[0];
            EXPECT_EQ(announce(bad_block), "the block does not hold");
            int where = -1;
            EXPECT_TRUE(m_core.have_block(id_of(bad_block), &where));
            EXPECT_EQ(where, int(HAVE_BLOCK_INVALID));
            nobody_hears_of_it();
            break;
          }
          case with_a_block_beside_the_chain:
            ASSERT_EQ(give(fresh({m_others[0]})), "");
            EXPECT_EQ(announce(fresh({with_it})[0]), "");
            EXPECT_EQ(m_chain.get_alternative_blocks_count(), ++beside);
            break;
          case with_a_block_of_the_chain:
            EXPECT_EQ(announce(fresh({with_it})[0]), "");
            EXPECT_TRUE(m_core.have_broadcasted_tx(id));
            EXPECT_TRUE(pool().empty());
            EXPECT_EQ(told, do_not_relay || over_tor);
            go_back();
            continue;
        }
        for (const bool first: {true, false})
        {
          EXPECT_EQ(comes(true), first && way != with_a_block_beside_the_chain);
          EXPECT_TRUE(m_core.have_broadcasted_tx(id));
          EXPECT_EQ(m_core.get_pool_transactions_count(false), 1);
          EXPECT_EQ(told, 1);
        }
        go_back();
      }
}

// A public node makes block templates for whoever asks. They do not show a payment that its owner keeps for himself, also when the
// template before was made for the owner.
TEST_F(db_errors, a_block_template_for_others_does_not_show_what_is_kept_back)
{
  const size_t last = m_paid.vout.size() - 1;     // (the others are too small to pay a fee)
  const transaction kept = spend(m_paid, last, 1), known = spend(m_paid, last - 1, 1);
  tx_verification_context tvc{};
  ASSERT_TRUE(m_core.handle_incoming_tx(tx_to_blob(kept), tvc, false, false, true));
  ASSERT_TRUE(tvc.m_added_to_pool);
  take({known});
  const std::set<crypto::hash> known_ones{get_transaction_hash(known)}, all{get_transaction_hash(kept), get_transaction_hash(known)};
  ASSERT_EQ(pool(), all);
  for (const bool others_ask: {false, true, true, false, false, true})
  {
    block b;
    difficulty_type difficulty;
    uint64_t height, reward;
    ASSERT_TRUE(m_core.get_block_template(b, m_miner.get_keys().m_account_address, difficulty, height, reward, "", !others_ask));
    EXPECT_EQ(std::set<crypto::hash>(b.tx_hashes.begin(), b.tx_hashes.end()), others_ask ? known_ones : all);
  }
}

// Whoever asks for a block template once more gets the last one with a new time. That may not be earlier than the chain allows, although
// the clock of this node is behind those of the others.
TEST_F(db_errors, a_block_template_that_was_kept_can_become_a_block)
{
  const uint64_t later = time(NULL) + CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT / 2;
  for (size_t i = 0; i < BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW / 2 + 1; ++i)
  {
    made m = make({});
    m.b.timestamp = later;
    m.b.invalidate_hashes();
    ASSERT_EQ(give({entry(m)}), "");
  }
  made m;
  for (size_t i = 0; i < 2; ++i)
  {
    difficulty_type difficulty;
    uint64_t height, reward;
    ASSERT_TRUE(m_chain.create_block_template(m.b, m_miner.get_keys().m_account_address, difficulty, height, reward, ""));
    EXPECT_GE(m.b.timestamp, later);
  }
  EXPECT_EQ(give({entry(m)}), "");
}

// The pool has lost a transaction of a block beside the chain, so the node cannot go over to its branch, although that is the longer one
// now. That does not make bad blocks of them: when they come once more they are taken.
TEST_F(db_errors, a_branch_whose_transactions_were_lost_can_be_taken_later)
{
  ASSERT_EQ(give({entry(m_others[0])}), "");
  ASSERT_EQ(give({entry(m_ours[0])}), "");
  const crypto::hash top = get_block_hash(m_others[0].b);
  ASSERT_EQ(m_core.get_tail_id(), top);
  ASSERT_EQ(pool(), m_txs_of_first);
  ASSERT_TRUE(m_chain.flush_txes_from_pool({m_txs_of_first.begin(), m_txs_of_first.end()}));
  EXPECT_NE(give({entry(m_ours[1])}), "");
  EXPECT_EQ(m_core.get_tail_id(), top);
  EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 1);

  EXPECT_EQ(give({entry(m_ours[0]), entry(m_ours[1])}), "");
  EXPECT_EQ(m_core.get_tail_id(), get_block_hash(m_ours[1].b));
  EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 2);
}

// The chain has passed the height at which another version begins, and another branch that goes off before that is heavier
TEST_F(over_a_new_version, the_node_goes_over_to_the_heavier_branch)
{
  ASSERT_EQ(give(all_of({m_ours.begin(), m_ours.begin() + 4})), "");
  expect_chain_of(m_ours[3]);
  for (const made &m: m_others)
    ASSERT_EQ(give({entry(m)}), "");
  expect_chain_of(m_others[4]);
  // The transaction of the branch that has lost waits: the branch can win again. No block of the new version can have it, and a
  // peer would drop this node for it
  EXPECT_EQ(pool(), std::set<crypto::hash>{get_transaction_hash(m_heavy[0])});
  block b;
  difficulty_type difficulty;
  uint64_t height, reward;
  ASSERT_TRUE(m_chain.create_block_template(b, m_miner.get_keys().m_account_address, difficulty, height, reward, ""));
  EXPECT_TRUE(b.tx_hashes.empty());
  std::vector<blobdata> for_a_peer;
  ASSERT_TRUE(m_core.get_txpool_complement({}, for_a_peer));
  EXPECT_TRUE(for_a_peer.empty());
  // and it does
  ASSERT_EQ(give(all_of({m_ours.begin() + 4, m_ours.end()})), "");
  expect_chain_of(m_ours[5]);
  EXPECT_EQ(pool(), std::set<crypto::hash>{get_transaction_hash(m_heavy[1])});
}

// The last block of the heavier branch does not hold, which shows when the node goes over to it
TEST_F(over_a_new_version, the_node_goes_back_to_its_own_branch)
{
  ASSERT_EQ(give(all_of({m_ours.begin(), m_ours.begin() + 4})), "");
  ASSERT_EQ(give(all_of({m_others.begin(), m_others.begin() + 4})), "");
  expect_chain_of(m_ours[3]);
  made bad = m_others[4];
  bad.b.miner_tx.vout.back().amount *= 2;
  bad.b.miner_tx.invalidate_hashes();
  bad.b.invalidate_hashes();
  EXPECT_EQ(give({entry(bad)}), "a block does not hold");
  expect_chain_of(m_ours[3]);
  // the good one can come after it
  EXPECT_EQ(give({entry(m_others[4])}), "");
  expect_chain_of(m_others[4]);
}

// A block beside the chain has to have the version of its height, whatever that of the next block of the chain is
TEST_F(over_a_new_version, no_block_has_the_version_of_another_height)
{
  ASSERT_EQ(give(all_of({m_ours.begin(), m_ours.begin() + 4})), "");
  const auto with_version = [](made m, uint8_t version) {
    m.b.major_version = m.b.minor_version = version;
    m.b.invalidate_hashes();
    return m;
  };
  EXPECT_EQ(give({entry(with_version(m_others[0], 10))}), "a block does not hold");
  ASSERT_EQ(give(all_of({m_others.begin(), m_others.begin() + 2})), "");
  EXPECT_EQ(give({entry(with_version(m_others[2], 5))}), "a block does not hold");
  EXPECT_EQ(give({entry(m_others[2])}), "");
  expect_chain_of(m_ours[3]);
}

// What comes with a block that is not taken stays in the pool if it could have come alone. No peer would take this one
TEST_F(over_a_new_version, a_transaction_that_is_too_heavy_now_goes_with_its_block)
{
  ASSERT_EQ(give(all_of({m_ours.begin(), m_ours.begin() + 4})), "");
  ASSERT_EQ(give({entry(m_others[0])}), "");
  made bad = m_others[1];
  bad.b.timestamp = 0;
  bad.b.invalidate_hashes();
  EXPECT_EQ(give({entry(bad)}), "a block does not hold");
  EXPECT_TRUE(pool().empty());
}

// How much work a block needs goes by its version as well. Here the versions differ much in that: at heights below the fourth one the
// new one asks for none
TEST_F(needs_work, beside_the_chain_as_much_as_on_it)
{
  ASSERT_NO_FATAL_FAILURE(start(0));
  const uint64_t first = time(NULL) - 10000;
  std::vector<made> blocks;
  for (uint64_t height = 1; height < 10; ++height)
  {
    blocks.push_back(make({}));
    blocks.back().b.timestamp = first + 20 * height;
    work(blocks.back(), height, m_chain.get_difficulty_for_next_block());
    ASSERT_EQ(give({entry(blocks.back())}), "");
  }
  for (uint64_t height = 1; height < 10; ++height)
  {
    const difficulty_type all = m_db->get_block_cumulative_difficulty(height), difficulty = all - m_db->get_block_cumulative_difficulty(height - 1);
    made other = blocks[height - 1];
    ++other.b.nonce;
    work(other, height, difficulty);
    ASSERT_EQ(give({entry(other)}), "") << "at height " << height;
    bool found = false;
    for (const auto &chain: m_chain.get_alternative_chains())
    {
      if (get_block_hash(chain.first.bl) != get_block_hash(other.b))
        continue;
      EXPECT_EQ(chain.first.cumulative_difficulty, all) << "at height " << height;
      found = true;
    }
    EXPECT_TRUE(found);
  }
}

// The database takes no miner transaction with such an output. That is the block's fault, and not an error of this node
TEST_F(db_errors, a_block_that_the_database_would_refuse_is_a_bad_one)
{
  const std::vector<std::function<void(tx_out&)>> outputs{
    [](tx_out &o) { o.amount = 0; },
    [](tx_out &o) { o.target = txout_to_script(); },
    [](tx_out &o) { o.target = txout_to_scripthash(); },
  };
  for (size_t i = 0; i < outputs.size(); ++i)
  {
    SCOPED_TRACE(testing::Message() << "output " << i);
    made bad = m_others[0];
    // (the block pays as much as before)
    tx_out o = bad.b.miner_tx.vout.back();
    o.amount /= 2;
    bad.b.miner_tx.vout.back().amount -= o.amount;
    if (i == 0)
      bad.b.miner_tx.vout.back().amount += o.amount;
    outputs[i](o);
    bad.b.miner_tx.vout.push_back(o);
    bad.b.miner_tx.invalidate_hashes();
    bad.b.invalidate_hashes();
    EXPECT_EQ(give({entry(bad)}), "a block does not hold");
    nothing_is_left_open();
    EXPECT_FALSE(m_core.state_is_lost());
    EXPECT_EQ(m_core.get_current_blockchain_height(), m_height);
  }
  EXPECT_EQ(give({entry(m_others[0])}), "");
  EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 1);
}

// The proposer of a heavy proof of stake block gets its fees less a penalty. Such a block by itself has issued no coins, and not a number of
// them just below 2^64. Among others it counts as what it is.
TEST_F(db_errors, a_block_that_pays_less_than_its_fees_has_issued_no_coins)
{
  made m = m_ours[0];
  std::vector<transaction> txs(m.txs.size());
  uint64_t fees = 0;
  for (size_t i = 0; i < txs.size(); ++i)
  {
    ASSERT_TRUE(parse_and_validate_tx_from_blob(m.txs[i], txs[i]));
    fees += get_tx_fee(txs[i]);
  }
  ASSERT_GT(fees, 1);
  m.b.miner_tx.vout.resize(1);
  const uint64_t before = m_core.get_coinbase_tx_sum(0, m_height).first.convert_to<uint64_t>();
  for (const uint64_t paid: {fees + 7, fees, fees - 1, uint64_t(1)})
  {
    SCOPED_TRACE(testing::Message() << paid << " paid, fees " << fees);
    m.b.miner_tx.vout[0].amount = paid;
    m.b.miner_tx.invalidate_hashes();
    m.b.invalidate_hashes();
    m_db->add_block(m.b, 1000, m_db->get_block_cumulative_difficulty(m_height - 1) + 1, m_db->get_block_already_generated_coins(m_height - 1), txs);
    const auto of_block = m_core.get_coinbase_tx_sum(m_height, 1), of_chain = m_core.get_coinbase_tx_sum(0, m_height + 1);
    EXPECT_EQ(of_block.first, paid > fees ? paid - fees : 0);
    EXPECT_EQ(of_block.second, fees);
    EXPECT_EQ(of_chain.first, before + paid - fees);
    block popped;
    std::vector<transaction> popped_txs;
    m_db->pop_block(popped, &popped_txs);
    EXPECT_EQ(get_block_hash(popped), get_block_hash(m.b));
  }
}

// What a peer or a wallet asks for is given to it as it is, or not at all. Where nobody looks at a "no" the error has to
// get through: a peer whose question ends with it is not left waiting.
TEST_F(db_errors, while_questions_are_answered)
{
  const entries blocks = fresh(m_ours);
  ASSERT_EQ(give(blocks), "");
  std::list<crypto::hash> known;
  uint64_t height;
  ASSERT_TRUE(m_core.get_short_chain_history(known, height));
  known.pop_front();
  known.pop_front();
  const crypto::hash between = m_chain.get_block_id_by_height(5);
  ASSERT_FALSE(std::count(known.begin(), known.end(), between));
  std::ostringstream answer;
  enum : bool { MAY_SAY_NO = true, MUST_NOT_SAY_NO = false };
  const std::vector<std::pair<bool, std::function<bool()>>> questions{
    {MUST_NOT_SAY_NO, [&]() {
      std::list<crypto::hash> ids;
      uint64_t current_height;
      if (!m_core.get_short_chain_history(ids, current_height, between))
        return false;
      answer << current_height;
      for (const crypto::hash &id: ids)
        answer << id;
      return true;
    }},
    {MUST_NOT_SAY_NO, [&]() {
      NOTIFY_RESPONSE_CHAIN_ENTRY::request r{};
      if (!m_core.find_blockchain_supplement(known, r))
        return false;
      answer << r.start_height << "," << r.total_height << "," << r.cumulative_difficulty;
      for (const crypto::hash &id: r.m_block_ids)
        answer << id;
      return true;
    }},
    {MAY_SAY_NO, [&]() {
      std::vector<crypto::hash> ids;
      uint64_t start_height, current_height;
      if (!m_chain.find_blockchain_supplement(known, ids, start_height, current_height))
        return false;
      answer << start_height << "," << current_height;
      for (const crypto::hash &id: ids)
        answer << id;
      return true;
    }},
    {MAY_SAY_NO, [&]() {
      std::vector<std::pair<std::pair<blobdata, crypto::hash>, std::vector<std::pair<crypto::hash, blobdata>>>> found;
      uint64_t total_height, start_height;
      crypto::hash top;
      if (!m_core.find_blockchain_supplement(0, known, found, total_height, top, start_height, false, true, false, 100))
        return false;
      answer << total_height << "," << start_height << top;
      for (const auto &b: found)
      {
        answer << b.first.first << b.first.second;
        for (const auto &tx: b.second)
          answer << tx.first << tx.second;
      }
      return true;
    }},
    {MAY_SAY_NO, [&]() {
      NOTIFY_REQUEST_GET_OBJECTS::request request{};
      request.blocks = {id_of(blocks[0]), crypto::null_hash, id_of(blocks[1])};
      NOTIFY_RESPONSE_GET_OBJECTS::request r{};
      if (!m_chain.handle_get_objects(request, r))
        return false;
      answer << r.current_blockchain_height;
      for (const block_complete_entry &b: r.blocks)
      {
        answer << b.block;
        for (const blobdata &tx: b.txs)
          answer << tx;
      }
      for (const crypto::hash &id: r.missed_ids)
        answer << id;
      return true;
    }},
  };
  for (size_t i = 0; i < questions.size(); ++i)
  {
    SCOPED_TRACE(testing::Message() << "question " << i);
    answer.str("");
    ASSERT_TRUE(questions[i].second());
    const std::string right = answer.str();
    with_each_call_failing([&]() -> std::string {
      answer.str("");
      try
      {
        if (!questions[i].second())
          return questions[i].first == MAY_SAY_NO ? "" : "nobody hears of the error";
        return answer.str() == right ? "" : "the answer is wrong";
      }
      catch (const std::exception&) { return ""; }
    }, [&]() {
      answer.str("");
      EXPECT_TRUE(questions[i].second());
      EXPECT_EQ(answer.str(), right);
    });
  }
}

TEST_F(db_errors_pos, while_blocks_are_downloaded)
{
  const entries blocks = all_of(m_ours);
  with_each_call_failing([&]() { return give(blocks); }, [&]() {
    EXPECT_EQ(give(blocks), "");
    EXPECT_EQ(m_core.get_tail_id(), id_of(blocks.back()));
    EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 2);
    EXPECT_TRUE(pool().empty());
    go_back();
  });
  EXPECT_NE(m_did_not_know_that, 0u);
}

// A peer announces a block. When it does that again, the node has to take it
TEST_F(db_errors_pos, while_a_block_is_announced)
{
  const block_complete_entry block = entry(m_ours[0]);
  with_each_call_failing([&]() { return announce(block); }, [&]() {
    EXPECT_EQ(announce(block), "");
    EXPECT_EQ(m_core.get_tail_id(), id_of(block));
    EXPECT_TRUE(pool().empty());
    go_back();
  });
}

// Blocks come that more validators have voted for
TEST_F(db_errors_pos, while_blocks_move_the_chain)
{
  const entries ours = all_of(m_ours), others = all_of(m_others);
  const auto begin = [&]() {
    ASSERT_EQ(give(ours), "");
    ASSERT_EQ(m_core.get_tail_id(), id_of(ours.back()));
  };
  begin();
  with_each_call_failing([&]() { return give(others); }, [&]() {
    expect_on_chain_or_in_pool(payments({0, 1, 2}));
    EXPECT_EQ(give(others), "");
    EXPECT_EQ(m_core.get_tail_id(), id_of(others.back()));
    EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 3);
    EXPECT_EQ(pool(), payments({0, 2}));
    go_back();
    begin();
  });
}

// The blocks are there already, and then come the votes
TEST_F(db_errors_pos, while_votes_move_the_chain)
{
  const entries ours = all_of(m_ours), other{entry(m_others[0])};
  const auto begin = [&]() {
    ASSERT_EQ(give(ours), "");
    ASSERT_EQ(give(other), "");
    ASSERT_EQ(m_core.get_tail_id(), id_of(ours.back()));
  };
  begin();
  with_each_call_failing([&]() -> std::string {
    try { return hear(m_votes) ? "" : "the votes do not hold"; }
    catch (const std::exception&) { return ""; }
  }, [&]() {
    expect_on_chain_or_in_pool(payments({0, 1, 2}));
    // (after an error the node has forgotten what is not on its chain. Its peers have it)
    EXPECT_EQ(give(other), "");
    EXPECT_TRUE(hear(m_votes));
    EXPECT_EQ(m_core.get_tail_id(), id_of(other[0]));
    EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 1);
    EXPECT_EQ(pool(), payments({0, 1, 2}));
    go_back();
    begin();
  });
}

// A validator makes a block. If that fails it can try again
TEST_F(db_errors_pos, while_the_node_adds_a_block_of_its_own)
{
  const std::vector<transaction> txs{m_payments[0], m_payments[1]};
  take(txs);
  with_each_call_failing([&]() -> std::string {
    block b = m_ours[0].b;
    // (the validators' thread goes on after an exception)
    try { m_core.handle_pos_block_made(b, m_ours[0].txs); }
    catch (const std::exception&) {}
    return "";
  }, [&]() {
    block b = m_ours[0].b;
    // (it is the only one that can lead the chain on from here: whoever has it has to tell the others)
    if (m_core.get_tail_id() == get_block_hash(b))
      EXPECT_TRUE(m_others_hear.blocks.count(get_block_hash(b)));
    else
    {
      EXPECT_EQ(pool(), payments({0, 1}));
      EXPECT_TRUE(m_core.handle_pos_block_made(b, m_ours[0].txs));
    }
    EXPECT_EQ(m_core.get_tail_id(), get_block_hash(b));
    EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 1);
    EXPECT_TRUE(pool().empty());
    EXPECT_TRUE(m_others_hear.blocks.count(get_block_hash(b)));
    m_others_hear.blocks.clear();
    go_back();
    take(txs);
  });
}

// Not an error of the database, but as little one of the peer: a payment uses outputs of the newest block, and this node
// does not have that block yet, or has others in its place.
TEST_F(payment_rings, with_outputs_of_a_block_that_the_node_does_not_have)
{
  const entries ours = all_of(m_ours), others = all_of(m_others);
  ASSERT_EQ(give({ours[0]}), "");
  const transaction tx = pay_with_newest_ring();
  go_back();
  expect_refused(tx, false);
  ASSERT_EQ(give(others), "");
  expect_refused(tx, false);
  // it holds as soon as the block is there
  go_back();
  ASSERT_EQ(give({ours[0]}), "");
  EXPECT_TRUE(hear_of(tx).m_added_to_pool);
  // and one that holds nowhere is an offence
  expect_refused(spoilt(m_payments[2]), true);
}

// As long as a block is not final it can be another one elsewhere, also when there are many more on top of it.
TEST_F(payment_rings, with_outputs_of_a_block_that_is_not_final)
{
  // (the block that proof of stake starts from is final)
  const transaction of_final_blocks = pay_with_newest_ring();
  ASSERT_EQ(give({entry(m_ours[0])}), "");
  const transaction tx = pay_with_newest_ring();
  for (uint64_t slot = 6; slot < m_slot; ++slot)
    ASSERT_EQ(give({entry(make_block(slot, {}))}), "");
  ASSERT_EQ(m_chain.get_current_blockchain_height(), m_height + 1 + m_slot - 6);
  expect_refused(spoilt(tx), false);
  expect_refused(spoilt(of_final_blocks), true);
  // of one that holds they are looked up three times: before its proofs are checked, for its signatures, and when it gets into the pool
  const size_t before = m_db->ring_members();
  EXPECT_TRUE(hear_of(tx).m_added_to_pool);
  EXPECT_EQ(m_db->ring_members(), before + 3 * RING_SIZE);
}

// To check the proofs is nearly all of the work for a payment, and a peer can go on for ever with those that it is not blamed
// for. So what speaks against a payment without blame for the peer has to be found first. (In these payments the
// range proof is made up. If that was looked at first, the peer would be blamed for it.)
TEST_F(payment_rings, are_looked_at_before_the_proofs)
{
  const auto without_proof = [](transaction tx) {
    // (a Bulletproof+ for a payment of the tax's kind, a Bulletproof for the older kinds)
    if (tx.rct_signatures.type == rct::RCTTypeTax)
      tx.rct_signatures.p.bulletproofs_plus[0].d1 = rct::zero();
    else
      tx.rct_signatures.p.bulletproofs[0].t = rct::zero();
    tx.extra.push_back(0);
    tx.invalidate_hashes();
    return tx;
  };
  const auto refused_at_a_glance = [&](const transaction &tx) {
    const tx_verification_context tvc = hear_of(tx);
    EXPECT_TRUE(tvc.m_verifivation_failed);
    EXPECT_TRUE(tvc.m_no_drop_offense);
    EXPECT_FALSE(tvc.m_costly);
    return tvc;
  };
  // it pays a fee, which no payment does in the proof of stake era (and one of the tax's kind cannot before): it is refused at a
  // glance, and the peer is to blame, as such a payment holds nowhere
  transaction cheap = without_proof(m_payments[0]);
  cheap.rct_signatures.txnFee = 1;
  cheap.invalidate_hashes();
  {
    const tx_verification_context tvc = hear_of(cheap);
    EXPECT_TRUE(tvc.m_verifivation_failed);
    EXPECT_TRUE(tvc.m_wrong_tax_kind);
    EXPECT_FALSE(tvc.m_no_drop_offense);
    EXPECT_FALSE(tvc.m_costly);
  }
  // it spends what another one in the pool does
  EXPECT_TRUE(hear_of(m_payments[0]).m_added_to_pool);
  EXPECT_TRUE(refused_at_a_glance(without_proof(m_payments[0])).m_double_spend);
  go_back();
  // or what one on the chain does, whose place can be another one elsewhere
  ASSERT_EQ(give({entry(m_ours[0])}), "");
  const transaction tx = pay_with_newest_ring();
  ASSERT_EQ(give({entry(make_block(6, {tx}))}), "");
  tx_verification_context tvc = refused_at_a_glance(without_proof(tx));
  EXPECT_TRUE(tvc.m_double_spend);
  EXPECT_TRUE(tvc.m_invalid_input);
  // a ring has an output that is not there
  go_back();
  tvc = refused_at_a_glance(without_proof(tx));
  EXPECT_FALSE(tvc.m_double_spend);
  EXPECT_TRUE(tvc.m_invalid_input);
  // or one that is locked for some blocks more
  uint64_t locked = 0;
  while (m_db->get_output_key(0, locked, false).unlock_time <= m_height)
    ++locked;
  ASSERT_LE(m_db->get_output_key(0, locked, false).unlock_time, m_height + 10);
  transaction early = without_proof(m_payments[0]);
  std::vector<uint64_t> &offsets = boost::get<txin_to_key>(early.vin[0]).key_offsets;
  offsets.back() = locked - relative_output_offsets_to_absolute(offsets)[RING_SIZE - 2];
  early.invalidate_hashes();
  EXPECT_TRUE(refused_at_a_glance(early).m_invalid_input);

  // Whether a signature holds takes all the work to know, but only once as long as the chain is the same
  ASSERT_EQ(give({entry(m_ours[0])}), "");
  tvc = hear_of(spoilt(tx));
  EXPECT_TRUE(tvc.m_no_drop_offense);
  EXPECT_TRUE(tvc.m_costly);
  EXPECT_TRUE(refused_at_a_glance(spoilt(tx)).m_invalid_input);
  // and with nothing else against the payment its proof is looked at
  EXPECT_FALSE(hear_of(without_proof(m_payments[2])).m_no_drop_offense);
  EXPECT_TRUE(hear_of(m_payments[2]).m_added_to_pool);
}

// The signatures of a transaction are for rings of one size, so this one holds nowhere. As a ring can name very many
// outputs, a peer could keep a node busy with looking them up.
TEST_F(payment_rings, of_different_sizes)
{
  transaction tx = m_payments[0];
  // one more input, which changes nothing in the sum (they are in the order of their key images, the greatest first)
  txin_to_key in = boost::get<txin_to_key>(tx.vin[0]);
  const crypto::key_image first = in.k_image;
  do
  {
    const keypair keys = keypair::generate(hw::get_device("default"));
    crypto::generate_key_image(keys.pub, keys.sec, in.k_image);
  } while (memcmp(&in.k_image, &first, sizeof(first)) >= 0);
  in.key_offsets.assign(1000, 1);
  tx.vin.push_back(in);
  tx.rct_signatures.p.pseudoOuts.push_back(rct::identity());
  if (tx.rct_signatures.type == rct::RCTTypeTax)
  {
    tx.rct_signatures.p.taxSigs.push_back(tx.rct_signatures.p.taxSigs[0]);
    tx.rct_signatures.p.scaledOuts.push_back(rct::identity());
  }
  else
    tx.rct_signatures.p.MGs.push_back(tx.rct_signatures.p.MGs[0]);
  tx.invalidate_hashes();

  const size_t before = m_db->ring_members();
  expect_refused(tx, true);
  EXPECT_EQ(m_db->ring_members(), before);
}

namespace
{
  // Payments in the window of the network tax: slots of 3 seconds, a window of 4 slots, and a chain that ends where proof of
  // stake starts
  class tax_window: public payment_rings
  {
  protected:
    static constexpr uint64_t WINDOW = 4;
    tax_window(): payment_rings(6, 3, WINDOW, false) {}

    // the slot that it is now, by the node's clock (which it looks at now)
    uint64_t now()
    {
      m_chain.pos_tick();
      return m_chain.with_pos([](const pos_chain &p) { return p.fork_choice()->current_slot(); });
    }
    // until that slot has begun
    void wait_for(uint64_t slot)
    {
      const uint64_t start_ms = m_chain.with_pos([&](const pos_chain &p) { return p.fork_choice()->slot_start_ms(slot); });
      for (;;)
      {
        const uint64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        if (ms >= start_ms)
          break;
        std::this_thread::sleep_for(std::chrono::milliseconds(start_ms - ms + 10));
      }
      ASSERT_GE(now(), slot);
    }
    transaction counted_to(uint64_t slot) { return pay(COIN, m_miner.get_keys().m_account_address, {}, false, 0, rct::RangeProofPaddedBulletproof, slot); }
    std::set<crypto::hash> handed_to_a_peer()
    {
      std::vector<blobdata> blobs;
      EXPECT_TRUE(m_core.get_txpool_complement({}, blobs));
      std::set<crypto::hash> res;
      for (const blobdata &blob: blobs)
      {
        transaction tx;
        EXPECT_TRUE(parse_and_validate_tx_from_blob(blob, tx));
        res.insert(get_transaction_hash(tx));
      }
      return res;
    }
  };
}

// A payment that counts its tax to a slot that does not fit the current one is refused at a glance, before its proofs. Nobody
// is blamed for it: the clocks of nodes differ, and a payment can come at the end of its window. (The peer that had passed it
// on was dropped)
TEST_F(tax_window, a_payment_whose_slot_does_not_fit_is_refused_at_a_glance_and_nobody_is_blamed)
{
  const uint64_t slot = now();
  ASSERT_GT(slot, WINDOW);
  for (const uint64_t wrong: {slot - WINDOW - 1, slot + 2})
  {
    const transaction tx = counted_to(wrong);
    ASSERT_EQ(tx.rct_signatures.taxSlot, wrong);
    const tx_verification_context tvc = hear_of(tx);
    EXPECT_TRUE(tvc.m_verifivation_failed) << wrong;
    EXPECT_TRUE(tvc.m_wrong_tax_slot) << wrong;
    EXPECT_TRUE(tvc.m_no_drop_offense) << wrong;
    EXPECT_FALSE(tvc.m_costly) << wrong;
    EXPECT_FALSE(tvc.m_invalid_input) << wrong;
    EXPECT_FALSE(m_core.pool_has_tx(get_transaction_hash(tx))) << wrong;
  }
  // the first slot of the window and the next slot fit
  for (const uint64_t right: {slot - WINDOW, slot + 1})
  {
    const transaction tx = counted_to(right);
    const tx_verification_context tvc = hear_of(tx);
    EXPECT_TRUE(tvc.m_added_to_pool) << right;
    EXPECT_FALSE(tvc.m_wrong_tax_slot) << right;
  }
}

// A payment whose window passes while it is in the pool is handed to no peer from then on (the peer would refuse it). One whose
// window is still open is. (That the pool drops it at its next look is shown by the test network pos43.py: this test cannot let
// the pool look)
TEST_F(tax_window, a_payment_whose_window_passes_in_the_pool_is_handed_to_nobody)
{
  const uint64_t slot = now();
  ASSERT_GT(slot, WINDOW);
  // the first fits up to the next slot, the second one 4 slots longer
  const transaction ending = counted_to(slot + 1 - WINDOW), open = counted_to(slot + 1);
  const crypto::hash ending_id = get_transaction_hash(ending), open_id = get_transaction_hash(open);
  ASSERT_TRUE(hear_of(ending).m_added_to_pool);
  ASSERT_TRUE(hear_of(open).m_added_to_pool);
  EXPECT_EQ(handed_to_a_peer(), (std::set<crypto::hash>{ending_id, open_id}));
  EXPECT_EQ(m_chain.oldest_tax_slot_now(), slot - WINDOW);

  ASSERT_NO_FATAL_FAILURE(wait_for(slot + 2));
  ASSERT_LE(now(), slot + 1 + WINDOW) << "the test took too long";
  EXPECT_EQ(m_chain.oldest_tax_slot_now(), now() - WINDOW);
  EXPECT_EQ(handed_to_a_peer(), std::set<crypto::hash>{open_id});
}

// Another payment may spend what one whose window has passed spends: that one makes way (it can never go into a block)
TEST_F(tax_window, a_payment_whose_window_has_passed_makes_way)
{
  const uint64_t slot = now();
  ASSERT_GT(slot, WINDOW);
  const transaction ending = counted_to(slot + 1 - WINDOW);
  ASSERT_TRUE(hear_of(ending).m_added_to_pool);
  // the same output, spent again (pay() takes the next miner transaction each time)
  --m_spent;
  const transaction again = counted_to(slot + 1);
  ASSERT_EQ(boost::get<txin_to_key>(again.vin[0]).k_image, boost::get<txin_to_key>(ending.vin[0]).k_image);
  {
    const tx_verification_context tvc = hear_of(again);
    EXPECT_TRUE(tvc.m_double_spend);
    EXPECT_TRUE(tvc.m_no_drop_offense);
  }
  ASSERT_NO_FATAL_FAILURE(wait_for(slot + 2));
  ASSERT_LE(now(), slot + 1 + WINDOW) << "the test took too long";
  EXPECT_TRUE(hear_of(again).m_added_to_pool);
  EXPECT_FALSE(m_core.pool_has_tx(get_transaction_hash(ending)));
  EXPECT_TRUE(m_core.pool_has_tx(get_transaction_hash(again)));
}

// The validators go over to a chain that is shorter. For a moment there was a block at a height at which there is none now, and the
// payments of the blocks that are left go back into the pool.
TEST_F(answers, while_the_chain_gets_shorter)
{
  const entries ours = all_of(m_ours), other{entry(m_others[0])};
  ask_while_the_chain_changes(questions({id_of(ours[1]), id_of(other[0])}, {0, 1, 2}), [&]() {
    ASSERT_EQ(give(ours), "");
    ASSERT_EQ(give(other), "");
    ASSERT_EQ(m_core.get_current_blockchain_height(), m_height + 2);
  }, [&]() {
    EXPECT_TRUE(hear(m_votes));
    EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 1);
  });
}

// The same by hand, with the command pop_blocks. Nobody knows the block then any more
TEST_F(answers, while_a_block_is_taken_off)
{
  const entries ours = all_of(m_ours);
  ask_while_the_chain_changes(questions({id_of(ours[1])}, {0, 1, 2}), [&]() {
    ASSERT_EQ(give(ours), "");
  }, [&]() {
    m_chain.pop_blocks(1, false);
    EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 1);
  });
}

// The node goes over to another chain, which is the longer one
TEST_F(answers, while_the_node_goes_over_to_another_chain)
{
  const entries ours = all_of(m_ours), others = all_of(m_others);
  const auto q = questions({id_of(ours[0]), id_of(ours[1]), id_of(others[0]), id_of(others[1])}, {0, 1, 2, 3});
  const auto begin = [&]() {
    ASSERT_EQ(give(ours), "");
    ASSERT_EQ(give({others[0]}), "");
    ASSERT_EQ(m_core.get_tail_id(), id_of(ours[1]));
  };
  const auto change = [&]() {
    EXPECT_EQ(give({others[1], others[2]}), "");
    EXPECT_EQ(m_core.get_tail_id(), id_of(others[2]));
  };
  ask_while_the_chain_changes(q, begin, change);
  ASSERT_FALSE(HasFailure());
  go_back();
  ask_before_the_change_is_written(q, begin, change);
}

// Votes bring blocks onto the chain that were beside it until now. Their payments were in the pool
TEST_F(answers, while_blocks_join_the_chain)
{
  const entries ours = all_of(m_ours), other{entry(m_others[0])};
  ASSERT_EQ(give(ours), "");
  const std::vector<blobdata> votes_for_ours{vote(2), vote(5)};
  go_back();
  const auto q = questions({id_of(ours[0]), id_of(ours[1]), id_of(other[0])}, {0, 1, 2});
  const auto begin = [&]() {
    ASSERT_EQ(give(ours), "");
    ASSERT_EQ(give(other), "");
    ASSERT_TRUE(hear(m_votes));
    ASSERT_EQ(m_core.get_tail_id(), id_of(other[0]));
  };
  const auto change = [&]() {
    EXPECT_TRUE(hear(votes_for_ours));
    EXPECT_EQ(m_core.get_tail_id(), id_of(ours[1]));
  };
  ask_while_the_chain_changes(q, begin, change);
  ASSERT_FALSE(HasFailure());
  go_back();
  ask_before_the_change_is_written(q, begin, change);
}

// Payments go from the pool into a block. They are always in one of the two
TEST_F(answers, while_payments_get_into_a_block)
{
  const entries block{entry(m_ours[0])};
  ask_while_the_chain_changes(questions({id_of(block[0])}, {0, 1}), [&]() {
    take({m_payments[0], m_payments[1]});
  }, [&]() {
    EXPECT_EQ(give(block), "");
    EXPECT_EQ(m_core.get_current_blockchain_height(), m_height + 1);
    EXPECT_TRUE(pool().empty());
  });
}

// A block beside the chain has its parent on it, until the validators go over to another block at the parent's height. Then that
// one is not the parent
TEST_F(answers, while_the_parent_of_a_block_beside_the_chain_leaves_it)
{
  const entries ours = all_of(m_ours), other{entry(m_others[0])};
  ASSERT_EQ(give({ours[0]}), "");
  const entries beside{entry(make_block(m_slot, {}))};
  ASSERT_EQ(give({ours[1]}), "");
  const std::vector<blobdata> vote_for_ours{vote(2)};
  go_back();
  // (three votes against two, as the second one of ours has a vote for the first one in it. With as many for each side the
  // greater one of two random ids would win)
  ASSERT_EQ(give(other), "");
  const std::vector<blobdata> votes_for_other{vote(3), vote(4), vote(5)};
  go_back();
  auto q = questions({id_of(beside[0])}, {0});
  q.erase(std::remove_if(q.begin(), q.end(), [](const std::pair<std::string, question> &i) { return i.first != "get_alternate_chains"; }), q.end());
  ASSERT_EQ(q.size(), 1);
  ask_while_the_chain_changes(q, [&]() {
    ASSERT_EQ(give(ours), "");
    ASSERT_EQ(give(beside), "");
    ASSERT_EQ(give(other), "");
    ASSERT_TRUE(hear(vote_for_ours));
    ASSERT_EQ(m_core.get_tail_id(), id_of(ours[1]));
  }, [&]() {
    EXPECT_TRUE(hear(votes_for_other));
    EXPECT_EQ(m_core.get_tail_id(), id_of(other[0]));
  });
}

// What the node says of a block beside the chain is what it says of the same block on the chain, but for its place
TEST_F(answers, about_blocks_beside_the_chain)
{
  const entries ours = all_of(m_ours), others = all_of(m_others);
  const auto details_of = [&](const block_complete_entry &entry) {
    block b;
    Blockchain::block_details details{};
    EXPECT_TRUE(m_core.get_block_by_hash(id_of(entry), b, details));
    EXPECT_EQ(get_block_hash(b), id_of(entry));
    return details;
  };
  ASSERT_EQ(give(ours), "");
  const Blockchain::block_details on_chain[] = {details_of(ours[0]), details_of(ours[1])};
  EXPECT_EQ(on_chain[0].cumulative_difficulty + on_chain[1].difficulty, on_chain[1].cumulative_difficulty);
  ASSERT_EQ(give(others), "");
  ASSERT_EQ(m_core.get_tail_id(), id_of(others[2]));
  // (the parent of the first one is on the chain, that of the second one is beside it)
  for (size_t i = 0; i < 2; ++i)
  {
    const Blockchain::block_details beside = details_of(ours[i]);
    EXPECT_FALSE(on_chain[i].orphan);
    EXPECT_EQ(on_chain[i].depth, 1 - i);
    EXPECT_TRUE(beside.orphan);
    EXPECT_EQ(beside.depth, 2 - i);
    EXPECT_EQ(beside.difficulty, on_chain[i].difficulty);
    EXPECT_EQ(beside.cumulative_difficulty, on_chain[i].cumulative_difficulty);
    EXPECT_EQ(beside.weight, on_chain[i].weight);
  }
  // and a block can be higher than the chain's end
  go_back();
  ASSERT_EQ(give(ours), "");
  ASSERT_EQ(give({others[0]}), "");
  ASSERT_TRUE(hear(m_votes));
  ASSERT_EQ(m_core.get_tail_id(), id_of(others[0]));
  EXPECT_EQ(details_of(ours[0]).depth, 0);
  EXPECT_EQ(details_of(ours[1]).depth, 0);
}

// When the node asks a peer for its chain it can name one block more, for example the last one that this peer has named. It has
// its place among the others by its height. A block that is beside the chain, or is not known, is not named
TEST_F(answers, the_history_names_one_block_more)
{
  const entries ours = all_of(m_ours), others = all_of(m_others);
  ASSERT_EQ(give(ours), "");
  ASSERT_EQ(give(others), "");
  ASSERT_EQ(m_core.get_tail_id(), id_of(others[2]));
  const uint64_t height = m_core.get_current_blockchain_height();
  const auto history = [&](const crypto::hash &also) {
    std::list<crypto::hash> ids;
    uint64_t current_height = 0;
    EXPECT_TRUE(m_core.get_short_chain_history(ids, current_height, also));
    EXPECT_EQ(current_height, height);
    std::vector<uint64_t> heights;
    for (const crypto::hash &id: ids)
      heights.push_back(m_db->get_block_height(id));
    return heights;
  };
  const std::vector<uint64_t> as_usual = history(crypto::null_hash);
  EXPECT_EQ(as_usual.front(), height - 1);
  EXPECT_EQ(as_usual.back(), 0u);
  EXPECT_LT(as_usual.size(), height / 2);
  for (uint64_t h = 0; h < height; ++h)
  {
    SCOPED_TRACE(testing::Message() << "with block " << h << " of " << height);
    std::vector<uint64_t> expected = as_usual;
    const auto at = std::lower_bound(expected.begin(), expected.end(), h, std::greater<uint64_t>());
    if (*at != h)
      expected.insert(at, h);
    EXPECT_EQ(history(m_db->get_block_hash_from_height(h)), expected);
  }
  for (const crypto::hash &id: {id_of(ours[0]), id_of(ours[1]), crypto::cn_fast_hash("", 0)})
    EXPECT_EQ(history(id), as_usual);
}
