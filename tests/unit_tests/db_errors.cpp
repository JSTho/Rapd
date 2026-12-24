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

#include "gtest/gtest.h"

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
#include "cryptonote_core/blockchain.h"
#include "cryptonote_core/cryptonote_core.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "cryptonote_core/pos_chain.h"
#include "cryptonote_core/pos_tx.h"
#include "cryptonote_protocol/cryptonote_protocol_defs.h"
#include "pos/bls.h"
#include "pos/pos_config.h"
#include "pos/pos_state.h"
#include "scope_guard.h"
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
    virtual bool get_pruned_tx_blob(const crypto::hash &id, blobdata &blob) const override { call("get_pruned_tx_blob"); return m_db.get_pruned_tx_blob(id, blob); }
    virtual bool get_prunable_tx_hash(const crypto::hash &id, crypto::hash &hash) const override { call("get_prunable_tx_hash"); return m_db.get_prunable_tx_hash(id, hash); }
    virtual uint64_t get_tx_count() const override { call("get_tx_count"); return m_db.get_tx_count(); }
    virtual uint64_t get_tx_block_height(const crypto::hash &id) const override { call("get_tx_block_height"); return m_db.get_tx_block_height(id); }
    virtual std::vector<std::vector<uint64_t>> get_tx_amount_output_indices(const uint64_t index, size_t n) const override { call("get_tx_amount_output_indices"); return m_db.get_tx_amount_output_indices(index, n); }

    virtual uint64_t get_num_outputs(const uint64_t &amount) const override { call("get_num_outputs"); return m_db.get_num_outputs(amount); }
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
      const std::lock_guard<std::mutex> lock(m_mutex);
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

    explicit node_with_failing_db(const std::vector<std::pair<uint8_t, uint64_t>> &forks): m_forks(forks), m_core(&m_others_hear), m_chain(m_core.get_blockchain_storage()), m_db(nullptr), m_height(0) {}

    void start()
    {
      m_miner.generate();
      m_db = new failing_db(m_dir.path.string());
      ASSERT_TRUE(m_chain.init(m_db, FAKECHAIN, true, &m_forks.test_options, 1, NULL));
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
    static block_complete_entry entry(const made &m) { return {block_to_blob(m.b), m.txs}; }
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

  // Its chain ends with the block that proof of stake starts from. There are eight validators, one for each slot of an
  // epoch. It is the middle of slot 6 now: whatever is made for the slots before can be taken.
  class db_errors_pos: public node_with_failing_db
  {
  protected:
    static const size_t VALIDATORS = 8, RING_SIZE = 21;
    static const uint64_t DEPOSITS_HEIGHT = CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW + RING_SIZE + 1;

    pos::config m_config;
    std::vector<std::pair<pos::bls_public_key, pos::bls_secret_key>> m_keys;
    const uint64_t m_slot;                    // the one that it is now
    uint64_t m_spent;                         // so many of the miner transactions
    std::vector<made> m_ours, m_others;       // two blocks (slots 1 and 2), and three (slots 3 to 5) for which more validators vote
    std::vector<blobdata> m_votes;            // two, for the first one of the others
    std::vector<transaction> m_payments;      // 0 and 1 in the first one of ours, 2 in the second. 1 and 3 in the second one of the others
    std::string m_err;

    // (the proof of work of version 5 takes less time than that of the later ones, and it has miner transactions of the new kind)
    explicit db_errors_pos(uint64_t slot = 6): node_with_failing_db({{1, 0}, {5, 1}, {13, +DEPOSITS_HEIGHT}}), m_slot(slot), m_spent(0) {}

    virtual void SetUp() override
    {
      m_config = pos::test_config();
      m_config.deposit_start_height = DEPOSITS_HEIGHT;
      m_config.min_genesis_active_validator_count = VALIDATORS;
      m_config.seconds_per_slot = 300;
      // (one miner transaction is enough for a validator)
      for (uint64_t *amount: {&m_config.effective_balance_increment, &m_config.min_deposit_amount, &m_config.min_activation_balance, &m_config.max_effective_balance,
          &m_config.ejection_balance, &m_config.min_per_epoch_churn_limit, &m_config.max_per_epoch_activation_exit_churn_limit, &m_config.min_partial_withdrawal})
        *amount /= 1000;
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
    }

    made make_old(uint64_t timestamp, const std::vector<transaction> &txs)
    {
      made m = make(txs);
      m.b.timestamp = timestamp;
      m.b.invalidate_hashes();
      return m;
    }

    // The miner pays this much out of a miner transaction that was not spent yet. The ring is made of the oldest ones, or
    // of that one and the newest outputs that can be used.
    transaction pay(uint64_t amount, const account_public_address &to, const std::vector<uint8_t> &extra, bool newest = false)
    {
      const uint64_t fee = 10 * COIN;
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
      std::vector<tx_source_entry> sources{source};
      std::vector<tx_destination_entry> destinations{{amount, to, false}, {source.amount - amount - fee, keys.m_account_address, false}};
      transaction tx;
      crypto::secret_key tx_key;
      std::vector<crypto::secret_key> additional_tx_keys;
      EXPECT_TRUE(construct_tx_and_get_tx_key(keys, {{keys.m_account_address.m_spend_public_key, {0, 0}}}, sources, destinations, keys.m_account_address, extra, tx, 0,
          "private", 0, tx_key, additional_tx_keys, true, rct::RangeProofPaddedBulletproof));
      return tx;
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

    static entries all_of(const std::vector<made> &blocks)
    {
      entries res;
      for (const made &m: blocks)
        res.push_back(entry(m));
      return res;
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

    transaction pay_with_newest_ring() { return pay(COIN, m_miner.get_keys().m_account_address, {}, true); }
    static transaction spoilt(transaction tx)
    {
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

// A payment is taken when it comes again
TEST_F(db_errors, while_a_transaction_is_taken)
{
  const size_t last = m_paid.vout.size() - 1;     // (the others are too small to pay a fee)
  transaction tx = spend(m_paid, last, 1);
  const auto take = [&]() -> std::string {
    tx_verification_context tvc{};
    m_core.handle_incoming_tx(tx_to_blob(tx), tvc, false, true, false);
    return tvc.m_verifivation_failed && !tvc.m_no_drop_offense ? "the transaction does not hold" : "";
  };
  with_each_call_failing(take, [&]() {
    EXPECT_EQ(take(), "");
    EXPECT_EQ(pool(), std::set<crypto::hash>{get_transaction_hash(tx)});
    go_back();
    tx = spend(m_paid, last, 1);
  });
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
  std::ostringstream answer;
  enum : bool { MAY_SAY_NO = true, MUST_NOT_SAY_NO = false };
  const std::vector<std::pair<bool, std::function<bool()>>> questions{
    {MUST_NOT_SAY_NO, [&]() {
      std::list<crypto::hash> ids;
      uint64_t current_height;
      if (!m_core.get_short_chain_history(ids, current_height))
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
  // of one that holds they are looked up once
  const size_t before = m_db->ring_members();
  EXPECT_TRUE(hear_of(tx).m_added_to_pool);
  EXPECT_EQ(m_db->ring_members(), before + RING_SIZE);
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
  tx.rct_signatures.p.MGs.push_back(tx.rct_signatures.p.MGs[0]);
  tx.invalidate_hashes();

  const size_t before = m_db->ring_members();
  expect_refused(tx, true);
  EXPECT_EQ(m_db->ring_members(), before);
}
