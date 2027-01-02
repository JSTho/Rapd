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
//
// In those before them the database does not fail. Payments come from many sides at the same time, their proofs are checked
// once, and blocks have a part that is free, which grows with what they hold.

#include "gtest/gtest.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <functional>
#include <future>
#include <list>
#include <map>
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
#include "pos/pos_config.h"
#include "pos/pos_state.h"
#include "pos/pos_tax.h"
#include "pos_test_keys.h"
#include "rpc/core_rpc_server.h"
#include "rpc/daemon_handler.h"
#include "scope_guard.h"
#include "storages/portable_storage_template_helper.h"
#include "tax_forge.h"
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

    virtual uint64_t add_block(const block &b, size_t weight, const difficulty_type &difficulty, const uint64_t &coins, const std::vector<transaction> &txs, const pos::block_signers *signers = NULL) override
    {
      // a write that fails breaks the transaction. But a block is also read for, and that breaks nothing
      write("add_block, a write");
      call("add_block, a read");
      return m_db.add_block(b, weight, difficulty, coins, txs, signers);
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
    virtual blobdata get_bare_block_blob_from_height(const uint64_t &height) const override { call("get_bare_block_blob_from_height"); return m_db.get_bare_block_blob_from_height(height); }
    virtual uint64_t get_pos_signatures_height() const override { call("get_pos_signatures_height"); return m_db.get_pos_signatures_height(); }
    virtual bool remove_pos_signatures(uint64_t height, uint64_t tree, size_t max_count) override { write("remove_pos_signatures"); return m_db.remove_pos_signatures(height, tree, max_count); }
    virtual void get_pruning_state(uint32_t &seed, uint64_t &height) const override { call("get_pruning_state"); m_db.get_pruning_state(seed, height); }
    virtual void set_pruning_state(uint32_t seed, uint64_t height) override { write("set_pruning_state"); m_db.set_pruning_state(seed, height); }
    virtual uint64_t prune_proofs(uint64_t from, uint64_t to, size_t max_count, const std::function<bool(uint64_t)> &keep) override { write("prune_proofs"); return m_db.prune_proofs(from, to, max_count, keep); }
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
    virtual std::vector<crypto::hash> get_hashes_range(const uint64_t &h1, const uint64_t &h2) const override { call("get_hashes_range"); return m_db.get_hashes_range(h1, h2); }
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
    struct
    {
      tx_source_entry source;
      rct::tax_factor left;     // the share of the amount that the tax leaves
      uint64_t tax_slot;
    } m_last_payment;           // what pay() has made the last one of that pays the tax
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
    // goes to the mother wallet (the test one), counted to the newest slot of the ring, or to tax_slot if that comes later. Of
    // that tax it claims so much for a place in a full block (rct::tax_claim_amount()).
    transaction pay(uint64_t amount, const account_public_address &to, const std::vector<uint8_t> &extra, bool newest = false, uint64_t fee = 10 * COIN,
        rct::RangeProofType range_proof = rct::RangeProofPaddedBulletproof, uint64_t tax_slot = 0, uint8_t claim = 0)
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
        tax_data.claim = claim;
        std::vector<uint64_t> created;
        for (const auto &member: source.outputs)
        {
          created.push_back(m_chain.get_tax_creation_slot(m_db->get_output_key(0, member.first, true).height));
          tax_data.tax_slot = std::max(tax_data.tax_slot, created.back());
        }
        const pos::config rules = m_chain.with_pos([](const pos_chain &p) { return p.config(); });
        EXPECT_TRUE(get_pos_mother_address(FAKECHAIN, tax_data.mother));
        pos::tax_factor real = pos::TAX_FACTOR_ONE;
        for (size_t i = 0; i < created.size(); ++i)
        {
          // (nothing is taken from what the mother wallet has)
          const rct::ctkey &member = source.outputs[i].second;
          const pos::tax_factor factor = is_mother_output(rct::rct2pk(member.dest), member.mask, tax_data.mother.m_spend_public_key) ? pos::TAX_FACTOR_ONE :
              pos::tax_factor_after((tax_data.tax_slot - created[i]) * rules.seconds_per_slot, rules.tax_rate_per_trillion);
          source.tax_factors.push_back(rct::tax_factor_key(factor));
          if (i == source.real_output)
            real = factor;
        }
        m_last_payment = {source, real, tax_data.tax_slot};
        rct::xmr_amount left = 0;
        EXPECT_TRUE(rct::tax_decayed_total({source.amount}, {real}, left));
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
    std::vector<pos::validator_secret_key> m_keys;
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
      m_config = pos_test::small_keys(pos::test_config());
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
      change_rules(m_config);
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

    // what else a test needs of them
    virtual void change_rules(pos::config&) {}

    made make_old(uint64_t timestamp, const std::vector<transaction> &txs)
    {
      made m = make(txs);
      m.b.timestamp = timestamp;
      m.b.invalidate_hashes();
      return m;
    }

    // with this, a validator begins
    transaction deposit(size_t i)
    {
      const crypto::hash seed = crypto::cn_fast_hash(&i, sizeof(i));
      m_keys.emplace_back();
      static_assert(sizeof(seed.data) == sizeof(m_keys[i].data), "a secret key is a hash here");
      memcpy(m_keys[i].data, seed.data, sizeof(seed.data));
      const account_public_address &owner = m_miner.get_keys().m_account_address;
      std::vector<uint8_t> extra;
      EXPECT_TRUE(make_pos_deposit_extra(*pos_test::long_term_key(m_keys[i], m_config), pos::withdrawal_address{owner.m_spend_public_key, owner.m_view_public_key}, m_config, extra));
      return pay(m_config.min_activation_balance, get_pos_stake_address(), extra);
    }

    // (The validators are not in the order of m_keys: a block's transactions have an order of their own. It never changes, but the
    // first state is forgotten when a later block is final.)
    const pos::validator_secret_key &secret_of(const pos_chain &p, uint64_t validator) const
    {
      std::string err;
      std::shared_ptr<const pos::state> state = p.get_state_at_slot(p.anchor().id, 0, err);
      if (!state && p.fork_choice())
        state = p.fork_choice()->get_state(p.get_head());
      for (const pos::validator_secret_key &key: m_keys)
        if (state && pos_test::long_term_key(key, m_config)->public_key() == state->validators().at(validator).pubkey)
          return key;
      throw std::runtime_error("no key of this validator: " + err);
    }
    // the one-time keys of a validator for an epoch. (When proof of stake starts is a question of the clock here, and so is when a new period begins.)
    std::shared_ptr<const pos::period_keys> keys_of(const pos_chain &p, uint64_t validator, uint64_t epoch) const
    {
      return pos_test::keys_of_epoch(secret_of(p, validator), p.anchor().genesis_time, epoch, m_config);
    }
    std::shared_ptr<const pos::period_keys> keys_of(uint64_t validator, uint64_t epoch) const
    {
      return m_chain.with_pos([&](const pos_chain &p) { return keys_of(p, validator, epoch); });
    }
    // the validators announce their keys, as soon as they can
    void announce_keys()
    {
      const uint64_t epoch = m_chain.with_pos([](const pos_chain &p) { return p.fork_choice()->current_epoch(); });
      for (size_t i = 0; i < m_keys.size(); ++i)
      {
        for (const uint64_t of_epoch: {epoch, epoch + (UINT64_C(1) << m_config.vote_tree_height)})
          EXPECT_NE(m_chain.add_pos_key_announcement(pos_test::announcement(i, *keys_of(i, of_epoch)), m_err), pos_chain::message_result::invalid) << m_err;
      }
    }

    // the block that a validator makes for this slot on the chain as it is now, with these transactions
    made make_block(uint64_t slot, const std::vector<transaction> &txs)
    {
      made m;
      take(txs);
      announce_keys();
      for (size_t i = 0; i < m_keys.size(); ++i)
      {
        const std::shared_ptr<const pos::period_keys> keys = keys_of(i, m_config.epoch_at_slot(slot));
        if (!m_chain.create_pos_block(*keys, slot, true, m.b, m.txs, m_err))
          continue;
        EXPECT_TRUE(m_chain.with_pos([&](const pos_chain &p) { return p.sign_block(m.b, get_block_hash(m.b), *keys, m.b.pos_signature); }));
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
      uint64_t genesis_time = 0;
      EXPECT_TRUE(m_chain.with_pos([&](const pos_chain &p) {
        if (!p.make_attestation_data(slot, vote.data, m_err))
          return false;
        const std::shared_ptr<const pos::state> state = p.get_state_at_slot(vote.data.beacon_block_root, slot, m_err);
        std::vector<uint64_t> committee;
        if (!state || !pos::get_beacon_committee(*state, slot, p.config(), committee) || committee.size() != 1)
          return false;
        vote.attester_index = committee[0];
        genesis_time = p.anchor().genesis_time;
        signing_root = pos::attestation_signing_root(vote.data, p.config(), p.anchor().id);
        return true;
      })) << m_err;
      const uint64_t epoch = vote.data.target.epoch;
      EXPECT_TRUE(keys_of(vote.attester_index, epoch)->sign_vote(genesis_time, epoch, signing_root, vote.signature));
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

    // The payment that pay() has just made, signed anew by somebody who keeps to no rule. One output holds so many coins less than
    // nothing, and another one has them (and a range proof cannot be made over that: it is over another amount). Its ring signature
    // holds, for the ring that the input names now, and so does every sum.
    transaction signed_anew(transaction tx, uint64_t coins_from_nothing)
    {
      const tx_source_entry &source = m_last_payment.source;
      txin_to_key &input = boost::get<txin_to_key>(tx.vin[0]);
      const account_keys &keys = m_miner.get_keys();
      keypair ephemeral;
      crypto::key_image image;
      EXPECT_TRUE(generate_key_image_helper(keys, {{keys.m_account_address.m_spend_public_key, {0, 0}}}, rct::rct2pk(source.outputs[source.real_output].second.dest), source.real_out_tx_key,
          {}, source.real_output_in_tx_index, ephemeral, image, hw::get_device("default")));
      EXPECT_EQ(image, input.k_image);
      tax_forge::tax_inputs in;
      in.secrets = {{rct::sk2rct(ephemeral.sec), source.mask}};
      in.amounts = {source.amount};
      in.real = {m_last_payment.left};
      in.rings.resize(1);
      in.factors.resize(1);
      for (const uint64_t member: relative_output_offsets_to_absolute(input.key_offsets))
        for (size_t i = 0; i < source.outputs.size(); ++i)
          if (source.outputs[i].first == member)
          {
            if (i == source.real_output)
              in.index = {(unsigned int)in.rings[0].size()};
            in.rings[0].push_back(source.outputs[i].second);
            in.factors[0].push_back(source.tax_factors[i]);
          }
      EXPECT_EQ(in.rings[0].size(), +RING_SIZE);
      EXPECT_EQ(in.index.size(), 1u);
      const rct::tax_factor share = in.real[0] * in.amounts[0];
      const uint64_t left = share >> 64, remainder = share & ~(uint64_t)0;
      const rct::key first = coins_from_nothing ? tax_forge::negative(coins_from_nothing) : tax_forge::amount_key(COIN);
      const rct::key second = tax_forge::amount_key(coins_from_nothing ? left + coins_from_nothing : left - COIN);
      // (the key of the mother wallet's output is made from the output's commitment)
      const rct::key tax = tax_forge::amount_key(source.amount - left), tax_mask = rct::skGen();
      rct::key tax_commitment;
      rct::addKeys2(tax_commitment, tax_mask, tax, rct::H);
      account_public_address mother;
      EXPECT_TRUE(get_pos_mother_address(FAKECHAIN, mother));
      boost::get<txout_to_key>(tx.vout.back().target).key = get_mother_output_key(tax_commitment, mother.m_spend_public_key);
      tx.invalidate_hashes();
      tx.rct_signatures = tax_forge::forge(in, {first, second, tax}, tax_forge::amount_key(remainder), 0, coins_from_nothing ? tax_forge::proof_over::other_first_output : tax_forge::proof_over::the_signature,
          0, rct::hash2rct(get_transaction_prefix_hash(tx)), m_last_payment.tax_slot, tax_mask);
      tx.invalidate_hashes();
      return tx;
    }

    // signs a block for its proposer, after a change
    void sign(block &b)
    {
      b.invalidate_hashes();
      EXPECT_TRUE(m_chain.with_pos([&](const pos_chain &p) {
        const uint64_t epoch = m_config.epoch_at_slot(b.pos_slot);
        return p.sign_block(b, get_block_hash(b), *keys_of(p, b.pos_proposer_index, epoch), b.pos_signature);
      })) << m_err;
    }
    // the same block with this payment in the place of its first one (which no honest proposer would make if the payment does not hold)
    made with(made m, const transaction &tx)
    {
      m.b.tx_hashes.at(0) = get_transaction_hash(tx);
      m.txs.at(0) = tx_to_blob(tx);
      sign(m.b);
      return m;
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

// In a block its slot counts, whenever the block comes: it takes what counts its tax to that slot or to one of the window before it
TEST_F(tax_window, a_block_has_only_payments_whose_window_is_open_in_its_slot)
{
  const uint64_t slot = now();
  ASSERT_GT(slot, WINDOW);
  const made block = make_block(slot, {counted_to(slot)});
  for (const uint64_t wrong: {slot - WINDOW - 1, slot + 1, slot + 1000})
  {
    SCOPED_TRACE(wrong);
    const transaction tx = counted_to(wrong);
    EXPECT_EQ(tx.rct_signatures.taxSlot, wrong);
    EXPECT_EQ(give({entry(with(block, tx))}), "a block does not hold");
    EXPECT_EQ(m_chain.get_current_blockchain_height(), m_height);
    go_back();
  }
  for (const uint64_t right: {slot - WINDOW, slot})
  {
    SCOPED_TRACE(right);
    const made good = with(block, counted_to(right));
    EXPECT_EQ(give({entry(good)}), "");
    EXPECT_EQ(m_core.get_tail_id(), get_block_hash(good.b));
    go_back();
  }
}

// Nearly all of the work for a payment is its proofs. The pool checks them when it comes, and a block that takes it relies on
// that. But whether they hold rests on more than the payment: on the outputs that its rings name on the chain, and on their age.
TEST_F(payment_rings, whose_proofs_held_with_other_outputs_are_checked_again)
{
  const entries ours = all_of(m_ours), others = all_of(m_others);
  ASSERT_EQ(give({ours[0]}), "");
  const transaction tx = pay_with_newest_ring();
  EXPECT_TRUE(hear_of(tx).m_added_to_pool);
  // the other chain has other outputs at these places
  go_back();
  ASSERT_EQ(give(others), "");
  expect_refused(tx, false);
  // back again they hold, and with this payment the next block does
  go_back();
  ASSERT_EQ(give({ours[0]}), "");
  const made with_it = make_block(6, {tx});
  ASSERT_EQ(give({entry(with_it)}), "");
  EXPECT_EQ(m_core.get_tail_id(), get_block_hash(with_it.b));
}

// (and the chain's own names of them, their places and their age, can be the same)
TEST_F(payment_rings, whose_proofs_held_with_other_outputs_of_the_same_age_are_checked_again)
{
  // two blocks of slot 1, each with two payments
  const made one = make_block(1, {m_payments[0], m_payments[1]}), other = make_block(1, {m_payments[2], m_payments[3]});
  ASSERT_EQ(give({entry(one)}), "");
  const uint64_t outputs = m_db->get_num_outputs(0);
  const transaction tx = pay_with_newest_ring();
  EXPECT_TRUE(hear_of(tx).m_added_to_pool);
  go_back();
  ASSERT_EQ(give({entry(other)}), "");
  ASSERT_EQ(m_db->get_num_outputs(0), outputs);
  expect_refused(tx, false);
  go_back();
  ASSERT_EQ(give({entry(one)}), "");
  EXPECT_TRUE(hear_of(tx).m_added_to_pool);
}

TEST_F(payment_rings, whose_proofs_held_with_outputs_of_another_age_are_checked_again)
{
  // The same two payments in a block of slot 1, and in one of slot 3: the same outputs at the same places. (The pool puts
  // payments in the order of the seconds in which they came, and those of one second in the order of their ids. Given to it in
  // the order of their ids, they are in the same order in both blocks, whenever the clock goes on.)
  std::vector<transaction> payments{m_payments[0], m_payments[1]};
  std::sort(payments.begin(), payments.end(), [](const transaction &x, const transaction &y) {
    return memcmp(get_transaction_hash(x).data, get_transaction_hash(y).data, sizeof(crypto::hash)) < 0;
  });
  const made early = make_block(1, payments), late = make_block(3, payments);
  const auto newest_outputs = [this]() {
    std::vector<std::pair<crypto::public_key, rct::key>> res;
    for (uint64_t i = m_db->get_num_outputs(0) - 6; i < m_db->get_num_outputs(0); ++i)
    {
      const output_data_t output = m_db->get_output_key(0, i, true);
      res.emplace_back(output.pubkey, output.commitment);
    }
    return res;
  };
  ASSERT_EQ(give({entry(early)}), "");
  const auto outputs = newest_outputs();
  const auto pay_later = [this]() { return pay(COIN, m_miner.get_keys().m_account_address, {}, true, 0, rct::RangeProofPaddedBulletproof, 5); };
  const transaction tx = pay_later();
  --m_spent;
  EXPECT_TRUE(hear_of(tx).m_added_to_pool);
  go_back();
  ASSERT_EQ(give({entry(late)}), "");
  EXPECT_EQ(newest_outputs(), outputs);
  // (less of the tax has come up since slot 3)
  expect_refused(tx, false);
  EXPECT_TRUE(hear_of(pay_later()).m_added_to_pool);
}

// Nor does it help a payment with a fault that one without it has come before
TEST_F(payment_rings, of_a_good_payment_do_not_make_a_changed_one_good)
{
  const transaction &good = m_payments[0];
  EXPECT_TRUE(hear_of(good).m_added_to_pool);
  ASSERT_EQ(good.rct_signatures.type, rct::RCTTypeTax);
  go_back();
  const std::vector<std::function<void(rct::rctSig&)>> faults{
    [](rct::rctSig &rv) { rv.p.taxSigs[0].c1 = rct::zero(); },
    [](rct::rctSig &rv) { rv.p.taxSigs[0].s[3] = rv.p.taxSigs[0].s[4]; },
    [](rct::rctSig &rv) { rv.p.scaledOuts[0] = rct::identity(); },
    [](rct::rctSig &rv) { rv.p.pseudoOuts[0] = rct::identity(); },
    [](rct::rctSig &rv) { rv.p.bulletproofs_plus[0].d1 = rct::zero(); },
    [](rct::rctSig &rv) { rv.taxSlot += 1; },
    [](rct::rctSig &rv) { rv.taxClaim += 1; },
    [](rct::rctSig &rv) { std::swap(rv.outPk[0].mask, rv.outPk[1].mask); },
  };
  for (size_t i = 0; i < faults.size(); ++i)
  {
    SCOPED_TRACE(i);
    transaction tx = good;
    faults[i](tx.rct_signatures);
    tx.invalidate_hashes();
    const tx_verification_context tvc = hear_of(tx);
    EXPECT_TRUE(tvc.m_verifivation_failed);
    EXPECT_FALSE(tvc.m_no_drop_offense);
  }
  EXPECT_TRUE(hear_of(good).m_added_to_pool);
}

// Before its proofs are checked a payment is parsed without what the blob leaves out, and after that without what only the
// range proof needs
TEST_F(payment_rings, are_parsed_with_what_the_next_step_needs)
{
  for (const transaction &tx: {m_payments[0], m_chain.get_db().get_block_from_height(3).miner_tx, m_ours[0].b.miner_tx})
  {
    const blobdata blob = tx_to_blob(tx);
    transaction full, first, checked;
    crypto::hash full_id = crypto::null_hash, first_id = crypto::null_hash;
    ASSERT_TRUE(parse_and_validate_tx_from_blob(blob, full, full_id));
    ASSERT_TRUE(parse_unexpanded_tx_from_blob(blob, first, first_id));
    EXPECT_EQ(first_id, full_id);
    EXPECT_EQ(get_transaction_hash(first), get_transaction_hash(tx));
    EXPECT_EQ(get_transaction_prefix_hash(first), get_transaction_prefix_hash(tx));
    EXPECT_EQ(get_transaction_weight(first, blob.size()), get_transaction_weight(full, blob.size()));
    EXPECT_EQ(tx_to_blob(first), blob);
    const bool tax = tx.version >= 2 && tx.rct_signatures.type == rct::RCTTypeTax;
    if (tax)
    {
      ASSERT_EQ(first.rct_signatures.p.bulletproofs_plus.size(), 1u);
      EXPECT_TRUE(first.rct_signatures.p.bulletproofs_plus[0].V.empty());
      EXPECT_FALSE(full.rct_signatures.p.bulletproofs_plus[0].V.empty());
    }
    // then it is as it would have been
    ASSERT_TRUE(expand_transaction_1(first, false));
    const auto same = [&](const transaction &a, const transaction &b, bool with_range_proof) {
      EXPECT_EQ(tx_to_blob(a), tx_to_blob(b));
      EXPECT_EQ(get_transaction_hash(a), get_transaction_hash(b));
      EXPECT_EQ(get_transaction_weight(a, blob.size()), get_transaction_weight(b, blob.size()));
      const rct::rctSig &x = a.rct_signatures, &y = b.rct_signatures;
      ASSERT_EQ(x.outPk.size(), y.outPk.size());
      for (size_t i = 0; i < x.outPk.size(); ++i)
      {
        EXPECT_EQ(x.outPk[i].dest, y.outPk[i].dest);
        EXPECT_EQ(x.outPk[i].mask, y.outPk[i].mask);
      }
      ASSERT_EQ(x.p.bulletproofs_plus.size(), y.p.bulletproofs_plus.size());
      for (size_t i = 0; i < x.p.bulletproofs_plus.size(); ++i)
        EXPECT_EQ(x.p.bulletproofs_plus[i].V == y.p.bulletproofs_plus[i].V, with_range_proof);
      ASSERT_EQ(x.p.taxSigs.size(), y.p.taxSigs.size());
      for (size_t i = 0; i < x.p.taxSigs.size(); ++i)
        EXPECT_EQ(x.p.taxSigs[i].I, y.p.taxSigs[i].I);
    };
    same(first, full, true);
    ASSERT_TRUE(parse_checked_tx_from_blob(blob, checked));
    same(checked, full, !tax);
    for (const std::string &bad: {blob.substr(0, blob.size() - 1), std::string(), std::string("no transaction")})
    {
      EXPECT_FALSE(parse_unexpanded_tx_from_blob(bad, first, first_id));
      EXPECT_FALSE(parse_checked_tx_from_blob(bad, checked));
    }
  }
}

namespace
{
  // Payments come from many sides at the same time, each in a thread of its own
  class payments_at_once: public payment_rings
  {
  protected:
    struct sent
    {
      transaction tx;
      bool from_peer;
    };
    std::map<crypto::hash, size_t> m_told;    // how often listeners (of ZMQ) heard of a payment
    std::function<void()> m_keep_it_busy;     // is done once, with the next payment that they hear of: the node sees to nothing else until then

    virtual void SetUp() override
    {
      ASSERT_NO_FATAL_FAILURE(payment_rings::SetUp());
      m_core.set_txpool_listener([this](std::vector<txpool_event> events) {
        for (const txpool_event &event: events)
          if (event.res)
          {
            const blobdata blob = tx_to_blob(event.tx);
            transaction tx;
            EXPECT_TRUE(parse_and_validate_tx_from_blob(blob, tx));
            EXPECT_EQ(event.hash, get_transaction_hash(tx));
            EXPECT_EQ(event.blob_size, blob.size());
            EXPECT_EQ(event.weight, get_transaction_weight(tx, blob.size()));
            // (the commitments of its range proof are not in the blob. A listener gets them too)
            EXPECT_FALSE(commitments(tx).empty());
            EXPECT_EQ(commitments(event.tx), commitments(tx));
            ++m_told[event.hash];
          }
        std::function<void()> wait;
        wait.swap(m_keep_it_busy);
        if (wait)
          wait();
      });
    }
    virtual void TearDown() override { m_core.set_txpool_listener({}); }

    static std::vector<rct::key> commitments(const transaction &tx)
    {
      std::vector<rct::key> res;
      for (const rct::BulletproofPlus &proof: tx.rct_signatures.p.bulletproofs_plus)
        res.insert(res.end(), proof.V.begin(), proof.V.end());
      return res;
    }
    // the same output, spent another time
    transaction spend_again()
    {
      --m_spent;
      return pay(2 * COIN, m_miner.get_keys().m_account_address, {});
    }
    static transaction without_range_proof(transaction tx)
    {
      tx.rct_signatures.p.bulletproofs_plus[0].d1 = rct::zero();
      tx.invalidate_hashes();
      return tx;
    }
    // While the node is busy with the first one, the others come. It sees to them together.
    std::vector<tx_verification_context> hear_together(const transaction &first, const std::vector<sent> &others)
    {
      std::vector<tx_verification_context> tvc(1 + others.size());
      std::vector<blobdata> blobs;
      for (const sent &s: others)
        blobs.push_back(tx_to_blob(s.tx));
      std::vector<std::thread> threads;
      m_keep_it_busy = [&]() {
        for (size_t i = 0; i < others.size(); ++i)
          threads.emplace_back([&, i]() { m_core.handle_incoming_tx(blobs[i], tvc[1 + i], false, others[i].from_peer, false); });
        // (they only have to get as far as they can)
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
      };
      m_core.handle_incoming_tx(tx_to_blob(first), tvc[0], false, true, false);
      for (std::thread &t: threads)
        t.join();
      EXPECT_FALSE(m_keep_it_busy);
      return tvc;
    }
    void expect_taken(const tx_verification_context &tvc)
    {
      EXPECT_TRUE(tvc.m_added_to_pool);
      EXPECT_TRUE(tvc.m_should_be_relayed);
      EXPECT_FALSE(tvc.m_verifivation_failed);
    }
    void expect_bad(const tx_verification_context &tvc, bool is_offence)
    {
      EXPECT_FALSE(tvc.m_added_to_pool);
      EXPECT_FALSE(tvc.m_should_be_relayed);
      EXPECT_TRUE(tvc.m_verifivation_failed);
      EXPECT_EQ(tvc.m_no_drop_offense, !is_offence);
    }
  };
}

TEST_F(payments_at_once, good_ones)
{
  std::vector<sent> others;
  for (size_t i = 1; i < 4; ++i)
    others.push_back({m_payments[i], i != 2});
  const auto tvc = hear_together(m_payments[0], others);
  for (const tx_verification_context &t: tvc)
    expect_taken(t);
  EXPECT_EQ(pool(), payments({0, 1, 2, 3}));
  // (the one of a user of this node is told when it is passed on)
  EXPECT_EQ(m_told.size(), 3u);
  EXPECT_EQ(m_told.count(get_transaction_hash(m_payments[2])), 0u);
  m_core.on_transaction_relayed(tx_to_blob(m_payments[2]), true);
  m_core.on_transaction_relayed(tx_to_blob(m_payments[2]), true);
  EXPECT_EQ(m_told.size(), 4u);
  for (const auto &told: m_told)
    EXPECT_EQ(told.second, 1u);
}

// What is wrong with one is not held against the others, whichever proof of it does not hold
TEST_F(payments_at_once, good_ones_and_bad_ones)
{
  const transaction another = pay(COIN, m_miner.get_keys().m_account_address, {}), again = spend_again();
  for (const bool range_proof: {false, true})
  {
    SCOPED_TRACE(range_proof);
    std::vector<sent> others{{m_payments[1], true}, {spoilt(m_payments[2]), true}, {m_payments[3], true}, {another, true}};
    if (range_proof)
      others[1].tx = without_range_proof(m_payments[2]);
    auto tvc = hear_together(m_payments[0], others);
    for (const size_t i: {0, 1, 3, 4})
      expect_taken(tvc[i]);
    expect_bad(tvc[2], true);
    std::set<crypto::hash> expected = payments({0, 1, 3});
    expected.insert(get_transaction_hash(another));
    EXPECT_EQ(pool(), expected);
    go_back();
    // the same with two that spend the same output, in this order and in the other one: the one that the node sees to first is taken
    for (const bool other_order: {false, true})
    {
      others = {{another, true}, {m_payments[1], true}, {again, true}, {range_proof ? without_range_proof(m_payments[2]) : spoilt(m_payments[2]), true}};
      if (other_order)
        std::swap(others[0], others[2]);
      tvc = hear_together(m_payments[0], others);
      expect_taken(tvc[0]);
      expect_taken(tvc[2]);
      const size_t taken = tvc[1].m_added_to_pool ? 1 : 3;
      expect_taken(tvc[taken]);
      expect_bad(tvc[4 - taken], false);
      EXPECT_TRUE(tvc[4 - taken].m_double_spend);
      expect_bad(tvc[4], true);
      expected = payments({0, 1});
      expected.insert(get_transaction_hash(others[taken - 1].tx));
      EXPECT_EQ(pool(), expected);
      go_back();
    }
  }
}

// Whatever way a payment comes, the same is looked at, and nothing that was found about its proofs helps it against the rest
TEST_F(payments_at_once, that_hold_nowhere_are_refused_on_every_way)
{
  const account_public_address &me = m_miner.get_keys().m_account_address;
  const made good_block = make_block(6, {pay(COIN, me, {})});
  // (what the forger signs holds as long as the amounts do)
  const transaction honest = signed_anew(pay(COIN, me, {}), 0);
  expect_taken(hear_of(honest));
  go_back();
  EXPECT_EQ(give({entry(with(good_block, honest))}), "");
  EXPECT_EQ(m_chain.get_current_blockchain_height(), m_height + 1);
  go_back();

  // (all of these spend one output, as no other is spent by them)
  const auto pay_with_it = [&](const account_public_address &to) {
    const transaction tx = pay(COIN, to, {});
    --m_spent;
    return tx;
  };
  const std::vector<std::pair<std::string, std::function<transaction()>>> kinds{
    {"its ring signature does not hold", [&]() { return spoilt(pay_with_it(me)); }},
    {"its range proof does not hold", [&]() { return without_range_proof(pay_with_it(me)); }},
    {"it makes coins from nothing, and its ring signature holds", [&]() { return signed_anew(pay_with_it(me), 1000 * COIN); }},
    {"its ring has an output twice, and its ring signature holds", [&]() {
      transaction tx = pay_with_it(me);
      std::vector<uint64_t> &offsets = boost::get<txin_to_key>(tx.vin[0]).key_offsets;
      const size_t twice = m_last_payment.source.real_output < 2 ? 3 : 1;
      offsets[twice + 1] += offsets[twice];
      offsets[twice] = 0;
      return signed_anew(tx, 0);
    }},
    {"it pays the stake address, and is no deposit", [&]() { return pay_with_it(get_pos_stake_address()); }},
  };
  for (const auto &kind: kinds)
  {
    SCOPED_TRACE(kind.first);
    const auto expect_refused = [this](const transaction &tx, const tx_verification_context &tvc) {
      EXPECT_TRUE(tvc.m_verifivation_failed);
      EXPECT_FALSE(tvc.m_added_to_pool);
      EXPECT_FALSE(tvc.m_should_be_relayed);
      EXPECT_FALSE(m_core.pool_has_tx(get_transaction_hash(tx)));
    };
    // (for each way another one, as the node remembers some of them)
    for (const bool from_peer: {true, false})
    {
      SCOPED_TRACE(from_peer);
      const transaction tx = kind.second();
      for (size_t i = 0; i < 2; ++i)
      {
        tx_verification_context tvc{};
        m_core.handle_incoming_tx(tx_to_blob(tx), tvc, false, from_peer, false);
        expect_refused(tx, tvc);
      }
    }
    const transaction among_others = kind.second();
    const auto tvc = hear_together(m_payments[0], {{m_payments[1], true}, {among_others, true}, {m_payments[2], true}});
    for (const size_t i: {0, 1, 3})
      expect_taken(tvc[i]);
    expect_refused(among_others, tvc[2]);
    go_back();
    EXPECT_NE(give({entry(with(good_block, kind.second()))}), "");
    EXPECT_EQ(m_chain.get_current_blockchain_height(), m_height);
    // (a peer that announces such a block is not always to blame for it)
    announce(entry(with(good_block, kind.second())));
    EXPECT_EQ(m_chain.get_current_blockchain_height(), m_height);
    EXPECT_TRUE(pool().empty());
    go_back();
  }
  EXPECT_EQ(give({entry(good_block)}), "");
}

// Of payments that spend the same output only one can be taken, so whoever sends many of them makes the node check the proofs of one
TEST_F(payments_at_once, that_spend_the_same_output_cost_the_proofs_of_one)
{
  const account_public_address &me = m_miner.get_keys().m_account_address;
  const std::vector<sent> same{{pay(COIN, me, {}), true}, {spend_again(), true}, {spend_again(), true}, {spend_again(), true}};
  const size_t before = m_db->ring_members();
  const auto tvc = hear_together(m_payments[0], same);
  expect_taken(tvc[0]);
  size_t taken = 0;
  for (size_t i = 1; i < tvc.size(); ++i)
    taken += tvc[i].m_added_to_pool;
  EXPECT_EQ(taken, 1u);
  // the ring of each is looked up before its proofs are checked, and again for the signatures and when it gets into the pool
  EXPECT_EQ(m_db->ring_members(), before + (tvc.size() + 2 * pool().size()) * RING_SIZE);
}

// A user of this node sends a payment, and later peers do. The first of them shows that it is public now: it is passed on like a new one
TEST_F(payments_at_once, of_a_user_is_public_once_a_peer_has_it)
{
  const blobdata blob = tx_to_blob(m_payments[0]);
  const crypto::hash id = get_transaction_hash(m_payments[0]);
  tx_verification_context tvc{};
  m_core.handle_incoming_tx(blob, tvc, false, false, false);
  EXPECT_TRUE(tvc.m_added_to_pool);
  EXPECT_TRUE(m_told.empty());
  for (const bool is_first: {true, false})
  {
    tvc = {};
    m_core.handle_incoming_tx(blob, tvc, false, true, false);
    EXPECT_FALSE(tvc.m_added_to_pool);
    EXPECT_FALSE(tvc.m_verifivation_failed);
    EXPECT_EQ(tvc.m_should_be_relayed, is_first);
    EXPECT_EQ(m_told[id], 1u);
  }
}

// A user of this node sends a payment, and a peer has got it from another node that the user has sent it to
TEST_F(payments_at_once, the_same_one_from_a_user_and_from_a_peer)
{
  const crypto::hash id = get_transaction_hash(m_payments[1]);
  for (const bool user_first: {false, true})
    for (const bool holds: {true, false})
    {
      SCOPED_TRACE(testing::Message() << user_first << holds);
      m_told.clear();
      const transaction tx = holds ? m_payments[1] : spoilt(m_payments[1]);
      const auto tvc = hear_together(m_payments[0], {{tx, !user_first}, {tx, user_first}, {m_payments[2], true}});
      expect_taken(tvc[0]);
      expect_taken(tvc[3]);
      const size_t user = user_first ? 1 : 2, peer = 3 - user;
      EXPECT_EQ(tvc[user].m_verifivation_failed, !holds);
      EXPECT_EQ(tvc[peer].m_verifivation_failed, !holds);
      EXPECT_EQ(tvc[user].m_added_to_pool + tvc[peer].m_added_to_pool, holds ? 1 : 0);
      // what a peer knows is passed on, whether the user's came first or not
      EXPECT_EQ(tvc[peer].m_should_be_relayed, holds);
      EXPECT_EQ(pool(), holds ? payments({0, 1, 2}) : payments({0, 2}));
      EXPECT_EQ(m_told[id], holds ? 1u : 0u);
      std::vector<blobdata> for_peers;
      EXPECT_TRUE(m_core.get_txpool_complement({}, for_peers));
      EXPECT_EQ(for_peers.size(), holds ? 3u : 2u);
      go_back();
    }
}

// Each of many peers sends all of them, the bad ones too, and so does a user of this node, each in an order of its own. And again,
// when their proofs have been checked before
TEST_F(payments_at_once, from_everywhere)
{
  constexpr size_t SENDERS = 8;
  std::vector<transaction> txs = m_payments;
  const size_t good = txs.size();
  txs.push_back(spoilt(pay(COIN, m_miner.get_keys().m_account_address, {})));
  txs.push_back(without_range_proof(pay(COIN, m_miner.get_keys().m_account_address, {})));
  std::vector<blobdata> blobs;
  for (const transaction &tx: txs)
    blobs.push_back(tx_to_blob(tx));
  for (size_t round = 0; round < 6; ++round)
  {
    SCOPED_TRACE(round);
    m_told.clear();
    std::vector<std::vector<tx_verification_context>> tvc(SENDERS, std::vector<tx_verification_context>(txs.size()));
    std::vector<std::thread> senders;
    std::promise<void> begin;
    const std::shared_future<void> begins = begin.get_future().share();
    for (size_t s = 0; s < SENDERS; ++s)
      senders.emplace_back([&, s]() {
        begins.wait();
        for (size_t i = 0; i < txs.size(); ++i)
        {
          const size_t n = (i * (s % 2 ? 1 : 5) + s / 2 + round) % txs.size();
          m_core.handle_incoming_tx(blobs[n], tvc[s][n], false, s != 0, false);
        }
      });
    begin.set_value();
    for (std::thread &t: senders)
      t.join();
    EXPECT_EQ(pool(), payments({0, 1, 2, 3}));
    for (size_t n = 0; n < txs.size(); ++n)
    {
      SCOPED_TRACE(n);
      size_t added = 0, failed = 0, passed_on = 0;
      for (size_t s = 0; s < SENDERS; ++s)
      {
        const tx_verification_context &t = tvc[s][n];
        added += t.m_added_to_pool;
        failed += t.m_verifivation_failed;
        passed_on += s && t.m_should_be_relayed;
        EXPECT_FALSE(t.m_no_drop_offense);
      }
      const bool holds = n < good;
      EXPECT_EQ(added, holds ? 1u : 0u);
      EXPECT_EQ(passed_on, holds ? 1u : 0u);
      EXPECT_EQ(m_told[get_transaction_hash(txs[n])], holds ? 1u : 0u);
      if (holds)
        EXPECT_EQ(failed, 0u);
      else
        EXPECT_GE(failed, 2u);      // (at least the user's, and one from a peer)
    }
    go_back();
  }
}

// A block brings payments that come from peers too, before it, at the same time and after it
TEST_F(payments_at_once, with_their_block)
{
  const block_complete_entry block = entry(m_ours[0]);
  std::vector<blobdata> blobs;
  for (const transaction &tx: m_payments)
    blobs.push_back(tx_to_blob(tx));
  for (size_t round = 0; round < 12; ++round)
  {
    SCOPED_TRACE(round);
    std::vector<std::vector<tx_verification_context>> tvc(4, std::vector<tx_verification_context>(blobs.size()));
    std::vector<std::thread> senders;
    std::promise<void> begin;
    const std::shared_future<void> begins = begin.get_future().share();
    for (size_t s = 0; s < tvc.size(); ++s)
      senders.emplace_back([&, s]() {
        begins.wait();
        for (size_t i = 0; i < blobs.size(); ++i)
          m_core.handle_incoming_tx(blobs[(i + s) % blobs.size()], tvc[s][(i + s) % blobs.size()], false, true, false);
      });
    begin.set_value();
    std::this_thread::sleep_for(std::chrono::milliseconds(4 * round));
    EXPECT_EQ(announce(block), "");
    for (std::thread &t: senders)
      t.join();
    EXPECT_EQ(m_core.get_tail_id(), id_of(block));
    EXPECT_EQ(pool(), payments({2, 3}));
    for (const auto &of_sender: tvc)
      for (const tx_verification_context &t: of_sender)
        EXPECT_FALSE(t.m_verifivation_failed);
    go_back();
  }
}

namespace
{
  // Blocks that hold more than a payment for free only after others that had claims: a free part of 3,000 bytes, one of 6,000 at
  // the most, and it follows in 2 blocks upwards and in 8 downwards
  class free_part: public payment_rings
  {
  protected:
    static constexpr uint64_t LEAST = 3000, MOST = 6000, RISE = 2, FALL = 8, UNIT = 1000000;
    free_part(): payment_rings(18, 300, 0, false) {}

    virtual void change_rules(pos::config &c) override
    {
      c.claim_free_weight = LEAST;
      c.claim_max_free_weight = MOST;
      c.free_weight_rise_blocks = RISE;
      c.free_weight_fall_blocks = FALL;
    }
    // (the tax of one slot is enough for the claim)
    transaction claiming(uint8_t claim) { return pay(COIN, m_miner.get_keys().m_account_address, {}, false, 0, rct::RangeProofPaddedBulletproof, 1, claim); }
    static uint64_t weight_of(const made &m)
    {
      uint64_t res = 0;
      for (const blobdata &blob: m.txs)
      {
        transaction tx;
        EXPECT_TRUE(parse_and_validate_tx_from_blob(blob, tx));
        res += get_transaction_weight(tx, blob.size());
      }
      return res;
    }
    uint64_t rule() const
    {
      uint64_t free_weight = 0, step_weight = 0;
      EXPECT_TRUE(m_chain.get_claim_rule(free_weight, step_weight));
      return free_weight;
    }
    // another number in that block, which its proposer has signed
    made saying(made m, uint64_t free_weight)
    {
      m.b.pos_free_weight = free_weight;
      sign(m.b);
      return m;
    }
  };
}

TEST_F(free_part, follows_the_blocks_and_goes_back_with_them)
{
  const uint64_t least = LEAST * UNIT;
  ASSERT_EQ(m_chain.get_pos_free_weight(), least);
  EXPECT_EQ(rule(), LEAST);
  std::vector<made> blocks;
  std::vector<uint64_t> free_weights{least};
  // two blocks with a payment that has a claim behind one that has none, one with a single payment, and empty ones
  for (size_t i = 0; i < 12; ++i)
  {
    SCOPED_TRACE(i);
    std::vector<transaction> txs;
    if (i < 3)
      txs.push_back(claiming(0));
    if (i < 2)
      txs.push_back(claiming(4));
    blocks.push_back(make_block(1 + i, txs));
    const made &m = blocks.back();
    const uint64_t held = weight_of(m) * UNIT, before = free_weights.back();
    EXPECT_EQ(weight_of(m) > LEAST, i < 2);
    uint64_t after = before;
    if (held > before)
      after += (held - before) / RISE;
    after -= (before - least + FALL - 1) / FALL;
    EXPECT_EQ(m.b.pos_free_weight, after);
    if (i < 2)
      EXPECT_GT(after, before);
    else
      EXPECT_LT(after, before);
    ASSERT_EQ(give({entry(m)}), "");
    ASSERT_EQ(m_core.get_tail_id(), get_block_hash(m.b));
    EXPECT_EQ(m_chain.get_pos_free_weight(), after);
    EXPECT_EQ(rule(), after / UNIT);
    free_weights.push_back(after);
  }
  for (size_t i = blocks.size(); i-- > 0; )
  {
    m_chain.pop_blocks(1, false);
    EXPECT_EQ(m_chain.get_pos_free_weight(), free_weights[i]);
    EXPECT_EQ(rule(), free_weights[i] / UNIT);
  }
  go_back();
}

// A block that says another number than the one that follows from its transactions and the block before it holds nowhere
TEST_F(free_part, is_what_the_rule_says)
{
  const made m = make_block(1, {claiming(0), claiming(4)});
  const uint64_t right = m.b.pos_free_weight;
  ASSERT_GT(right, LEAST * UNIT);
  for (const uint64_t wrong: {right - 1, right + 1})
  {
    SCOPED_TRACE(wrong);
    EXPECT_EQ(give({entry(saying(m, wrong))}), "a block does not hold");
    EXPECT_EQ(m_chain.get_current_blockchain_height(), m_height);
    EXPECT_EQ(m_chain.get_pos_free_weight(), LEAST * UNIT);
    go_back();
  }
  EXPECT_EQ(give({entry(m)}), "");
  EXPECT_EQ(m_core.get_tail_id(), get_block_hash(m.b));
  // and after it one that says the same again, as if nothing had changed
  const made next = make_block(2, {});
  ASSERT_LT(next.b.pos_free_weight, right);
  EXPECT_EQ(give({entry(saying(next, right))}), "a block does not hold");
  EXPECT_EQ(give({entry(saying(next, LEAST * UNIT))}), "a block does not hold");
  EXPECT_EQ(give({entry(next)}), "");
  EXPECT_EQ(m_core.get_tail_id(), get_block_hash(next.b));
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

namespace
{
  // Another node of the same network, with a database of its own. What it gets from its peers the tests give it.
  class another_node: public node_with_failing_db
  {
  public:
    using node_with_failing_db::m_core;
    using node_with_failing_db::m_chain;
    using node_with_failing_db::m_db;
    using node_with_failing_db::m_dir;
    using node_with_failing_db::m_height;
    using node_with_failing_db::m_pos_is_on;
    using node_with_failing_db::give;
    using node_with_failing_db::go_back;
    using node_with_failing_db::nothing_is_left_open;
    using node_with_failing_db::pool;
    using node_with_failing_db::with_each_call_failing;

    // `files`: the directory of a database that it goes on with
    another_node(const fork_table &forks, const pos::config &rules, std::function<uint64_t()> clock, bool prune, uint64_t kept_signatures, const boost::filesystem::path &files):
      node_with_failing_db({forks.hard_forks.begin(), forks.hard_forks.end() - 1})
    {
      m_chain.set_pos_clock(std::move(clock));
      m_chain.set_pruning(prune);
      m_chain.set_kept_signatures(kept_signatures);
      EXPECT_TRUE(m_chain.set_pos_config(rules));
      if (!files.empty())
      {
        boost::filesystem::create_directories(m_dir.path);
        boost::filesystem::copy_file(files / "data.mdb", m_dir.path / "data.mdb");
      }
      start();
    }

    // Blocks that the trusted block vouches for, as the download adds them (try_add_next_blocks()).
    std::string give_vouched(const std::vector<block_complete_entry> &blocks)
    {
      std::string bad;
      m_core.prepare_handle_incoming_blocks(blocks, true);
      for (const block_complete_entry &entry: blocks)
      {
        block b;
        EXPECT_TRUE(parse_and_validate_block_from_blob(entry.block, b));
        if (!m_core.vouches_for(b, get_block_hash(b)))
        {
          bad = "nobody vouches for a block";
          break;
        }
        block_verification_context bvc{};
        m_core.handle_vouched_block(entry, bvc);
        if (bvc.m_node_failed)
          break;
        if (bvc.m_verifivation_failed || bvc.m_marked_as_orphaned || bvc.m_missing_txs)
        {
          bad = "a block does not hold";
          break;
        }
      }
      return m_core.cleanup_handle_incoming_blocks() ? bad : "";
    }

  private:
    virtual void TestBody() override {}
  };

  // A block with the validators' keys, the votes of the four slots after it, and a block with all of them. Another node has the
  // same chain up to the votes, and has heard none.
  class votes_in_blocks: public db_errors_pos
  {
  protected:
    std::vector<blobdata> m_heard;
    made m_block;
    std::unique_ptr<another_node> m_other;

    votes_in_blocks(): db_errors_pos(7, 300, 0, false) {}
    virtual void SetUp() override
    {
      ASSERT_NO_FATAL_FAILURE(db_errors_pos::SetUp());
      ASSERT_EQ(give({entry(make_block(1, {}))}), "");
      for (uint64_t slot = 2; slot <= 5; ++slot)
        m_heard.push_back(vote(slot));
      ASSERT_TRUE(hear(m_heard));
      m_block = make_block(6, {});
      ASSERT_EQ(m_block.b.pos_body.attestations.size(), 4u);
      m_other.reset(new another_node(m_forks, m_config, nullptr, false, 0, m_dir.path));
    }
    void other_hears(const std::vector<blobdata> &votes)
    {
      NOTIFY_POS_MESSAGES::request message{}, relay{};
      message.attestations = votes;
      EXPECT_TRUE(m_other->m_core.handle_incoming_pos_messages(message, relay));
      EXPECT_EQ(relay.attestations.size(), votes.size());
    }
    // the numbers of the votes of these slots in the block
    std::vector<uint64_t> numbers(const std::set<uint64_t> &slots) const
    {
      std::vector<uint64_t> res;
      for (uint64_t i = 0; i < m_block.b.pos_body.attestations.size(); ++i)
        if (slots.count(m_block.b.pos_body.attestations[i].data.slot))
          res.push_back(i);
      return res;
    }
    // the block as it comes with the signatures of these votes only, and with what the other node has of the others
    block come(const std::vector<uint64_t> &with, std::vector<uint64_t> &not_here)
    {
      blobdata blob;
      block b;
      EXPECT_TRUE(block_to_blob_without_vote_signatures(m_block.b, with, blob));
      EXPECT_TRUE(parse_and_validate_block_from_blob(blob, b));
      EXPECT_EQ(get_block_hash(b), get_block_hash(m_block.b));
      not_here = {77};
      EXPECT_TRUE(m_other->m_core.fill_in_pos_votes(b, not_here));
      return b;
    }
  };

  // A chain of seven epochs. Every validator votes in all of them, so the blocks become final one epoch after the other. Some have
  // payments. The clock of proof of stake goes on as they are made.
  class old_blocks: public db_errors_pos
  {
  protected:
    static constexpr uint64_t SLOTS = 56;
    static constexpr uint64_t KEPT_EPOCHS = 2;
    static constexpr uint64_t STRIPE_SIZE = 4, TIP_BLOCKS = 6;
    static constexpr uint32_t STRIPE = 3;

    std::vector<made> m_blocks;     // one in every slot, each with the vote of the slot before
    made m_beside;                  // one for slot 2, right on top of the block that proof of stake starts from
    entries m_old;                  // the blocks before proof of stake
    uint64_t m_anchor = 0;
    uint64_t m_clock = 0;           // milliseconds since 1970

    old_blocks(): db_errors_pos(SLOTS + 1, 300, SLOTS + 8, false) {}

    virtual void change_rules(pos::config &c) override
    {
      tools::set_pruning_sizes(STRIPE_SIZE, TIP_BLOCKS, STRIPE);
      m_chain.set_pruning(true);
      // (in slot 0)
      m_clock = 1000 * (time(NULL) - m_slot * c.seconds_per_slot);
      m_chain.set_pos_clock([this]() { return m_clock; });
    }
    virtual void SetUp() override
    {
      ASSERT_NO_FATAL_FAILURE(db_errors_pos::SetUp());
      m_anchor = m_height - 1;
      for (uint64_t height = 1; height <= m_anchor; ++height)
        m_old.push_back(whole_entry(height));
      const uint64_t genesis_time = m_chain.with_pos([](const pos_chain &p) { return p.anchor().genesis_time; });
      const auto clock_to = [&](uint64_t slot) { m_clock = 1000 * (genesis_time + slot * m_config.seconds_per_slot + m_config.seconds_per_slot / 2); };
      clock_to(1);
      m_beside = make_block(2, {});
      for (uint64_t slot = 1; slot <= SLOTS; ++slot)
      {
        clock_to(slot);
        std::vector<transaction> txs;
        for (size_t n = slot % 5 != 2 ? 0 : slot == 12 ? 3 : 1; n > 0; --n)
          txs.push_back(pay(COIN, m_miner.get_keys().m_account_address, {}, false, 10 * COIN, rct::RangeProofPaddedBulletproof, slot));
        m_blocks.push_back(make_block(slot, txs));
        ASSERT_EQ(give({entry(m_blocks.back())}), "");
        ASSERT_TRUE(hear({vote(slot)}));
      }
      clock_to(SLOTS + 1);
      m_chain.pos_tick();
      ASSERT_EQ(m_chain.get_current_blockchain_height(), m_anchor + 1 + SLOTS);
      ASSERT_GE(final_epoch(), 4u);
    }
    virtual void TearDown() override { tools::set_pruning_sizes(CRYPTONOTE_PRUNING_STRIPE_SIZE, CRYPTONOTE_PRUNING_TIP_BLOCKS); }

    std::unique_ptr<another_node> make_another_node(bool prune = true, uint64_t kept_signatures = 0, const boost::filesystem::path &files = {})
    {
      return std::unique_ptr<another_node>(new another_node(m_forks, m_config, [this]() { return m_clock; }, prune, kept_signatures, files));
    }

    block_complete_entry whole_entry(uint64_t height) const
    {
      block_complete_entry e;
      e.block = m_db->get_block_blob_from_height(height);
      for (const crypto::hash &id: m_db->get_block_from_height(height).tx_hashes)
      {
        e.txs.emplace_back();
        EXPECT_TRUE(m_db->get_tx_blob(id, e.txs.back()));
      }
      return e;
    }
    uint64_t top() const { return m_anchor + m_blocks.size(); }
    std::vector<crypto::hash> ids(uint64_t from, uint64_t to) const
    {
      std::vector<crypto::hash> res;
      for (uint64_t height = from; height <= to; ++height)
        res.push_back(get_block_hash(m_blocks[height - m_anchor - 1].b));
      return res;
    }
    crypto::hash id_at(uint64_t height) const { return ids(height, height)[0]; }
    uint64_t final_epoch() const { return m_chain.with_pos([](const pos_chain &p) { return p.fork_choice()->finalized_checkpoint().epoch; }); }
    // (there is a block in every slot)
    uint64_t final_height() const { return m_anchor + m_config.start_slot_at_epoch(final_epoch()); }
    // from which height on all signatures, and all proofs, are there when a node has removed the old ones
    uint64_t signatures_from() const { return m_anchor + m_config.start_slot_at_epoch(final_epoch() - KEPT_EPOCHS); }
    uint64_t proofs_from() const { return std::min(final_height(), top() + 1 - TIP_BLOCKS); }
    static uint32_t stripe_of(uint64_t height) { return tools::get_pruning_stripe(height, CRYPTONOTE_MAX_BLOCK_NUMBER, CRYPTONOTE_PRUNING_LOG_STRIPES); }

    static void clean_up(Blockchain &chain)
    {
      for (size_t n = 0; chain.clean_up_old_blocks(); ++n)
        ASSERT_LT(n, 1000u);
    }
    static CORE_SYNC_DATA kept(const Blockchain &chain)
    {
      CORE_SYNC_DATA data{};
      chain.get_kept_data(data);
      return data;
    }

    // What a node answers a peer that asks for these blocks.
    NOTIFY_RESPONSE_GET_OBJECTS::request answer(cryptonote::core &core, uint64_t from, uint64_t to, bool no_signatures, bool no_proofs) const
    {
      NOTIFY_REQUEST_GET_OBJECTS::request request{};
      NOTIFY_RESPONSE_GET_OBJECTS::request response{};
      request.blocks = ids(from, to);
      request.no_signatures = no_signatures;
      request.no_proofs = no_proofs;
      cryptonote_connection_context context{};
      EXPECT_TRUE(core.handle_get_objects(request, response, context));
      EXPECT_EQ(response.blocks.size() + response.missed_ids.size(), request.blocks.size());
      return response;
    }
    // What a node that keeps this stripe asks for: blocks that it has somebody to vouch for, and only the proofs that it is to keep.
    std::vector<block_complete_entry> vouched_blocks(uint64_t from, uint64_t to, uint32_t stripe)
    {
      std::vector<block_complete_entry> res;
      for (uint64_t height = from; height <= to; ++height)
      {
        const NOTIFY_RESPONSE_GET_OBJECTS::request r = answer(m_core, height, height, true, stripe_of(height) != stripe);
        EXPECT_EQ(r.blocks.size(), 1u) << height;
        res.insert(res.end(), r.blocks.begin(), r.blocks.end());
      }
      return res;
    }
    // A node that has the blocks before proof of stake, and a peer has shown it what the final block stands on
    std::unique_ptr<another_node> make_trusting_node()
    {
      std::unique_ptr<another_node> node = make_another_node(true);
      node->m_chain.set_trusted_block(id_at(final_height()));
      EXPECT_EQ(node->give(m_old), "");
      history_proof proof;
      std::string err;
      EXPECT_TRUE(m_chain.get_history_proof(id_at(final_height()), proof));
      EXPECT_TRUE(node->m_core.take_history_proof(proof, err)) << err;
      bool other_chain = true;
      EXPECT_EQ(node->m_core.settle_block_ids(m_anchor + 1, ids(m_anchor + 1, top()), other_chain), m_blocks.size());
      EXPECT_FALSE(other_chain);
      node->m_height = m_anchor + 1;
      node->m_pos_is_on = true;
      return node;
    }

    // Whether a database has all blocks of this chain, with their signatures from one height on, and with all proofs from another
    // one on. Below that height it has those of one stripe (0: none). `or_more`: it may have more than that.
    void expect_kept(const BlockchainDB &db, uint64_t signatures_from, uint64_t proofs_from, uint32_t stripe, bool or_more = false)
    {
      size_t without_proofs = 0;
      for (uint64_t height = m_anchor + 1; height <= top(); ++height)
      {
        SCOPED_TRACE(height);
        const made &was = m_blocks[height - m_anchor - 1];
        const blobdata whole = block_to_blob(was.b), bare = block_to_blob_without_pos_signatures(was.b), blob = db.get_block_blob_from_height(height);
        EXPECT_EQ(db.get_bare_block_blob_from_height(height), bare);
        EXPECT_TRUE(blob == whole || (height < signatures_from && blob == bare));
        if (height < signatures_from && !or_more)
        {
          EXPECT_EQ(blob, bare);
        }
        block b;
        ASSERT_TRUE(parse_and_validate_block_from_blob(blob, b));
        EXPECT_EQ(get_block_hash(b), get_block_hash(was.b));
        for (size_t n = 0; n < was.txs.size(); ++n)
        {
          const crypto::hash &id = was.b.tx_hashes[n];
          const bool proofs = height >= proofs_from || (stripe && stripe_of(height) == stripe);
          without_proofs += !proofs;
          blobdata tx, base;
          const bool found = db.get_tx_blob(id, tx);
          EXPECT_TRUE(found == proofs || (found && or_more));
          if (found)
          {
            EXPECT_EQ(tx, was.txs[n]);
          }
          // the id of a payment follows from what is left and the hash of what is gone
          transaction t;
          crypto::hash gone;
          ASSERT_TRUE(db.get_pruned_tx_blob(id, base));
          EXPECT_EQ(base, was.txs[n].substr(0, base.size()));
          ASSERT_TRUE(db.get_prunable_tx_hash(id, gone));
          ASSERT_TRUE(parse_and_validate_tx_base_from_blob(base, t, true));
          t.set_prunable_hash(gone);
          EXPECT_EQ(get_transaction_hash(t), id);
        }
      }
      if (proofs_from > m_anchor + 20)
      {
        EXPECT_GT(without_proofs, 3u);
      }
    }

    // whether two databases say the same about everything that later blocks and payments depend on
    static void expect_same(const BlockchainDB &a, const BlockchainDB &b)
    {
      ASSERT_EQ(a.height(), b.height());
      EXPECT_EQ(a.get_tx_count(), b.get_tx_count());
      std::vector<uint64_t> heights;
      for (uint64_t height = 0; height < a.height(); ++height)
      {
        SCOPED_TRACE(height);
        heights.push_back(height);
        ASSERT_EQ(a.get_block_hash_from_height(height), b.get_block_hash_from_height(height));
        EXPECT_EQ(a.get_bare_block_blob_from_height(height), b.get_bare_block_blob_from_height(height));
        EXPECT_EQ(a.get_block_weight(height), b.get_block_weight(height));
        EXPECT_EQ(a.get_block_timestamp(height), b.get_block_timestamp(height));
        EXPECT_EQ(a.get_block_cumulative_difficulty(height), b.get_block_cumulative_difficulty(height));
        EXPECT_EQ(a.get_block_already_generated_coins(height), b.get_block_already_generated_coins(height));
        EXPECT_EQ(a.get_hard_fork_version(height), b.get_hard_fork_version(height));
        const block bl = a.get_block_from_height(height);
        std::vector<crypto::hash> txs = bl.tx_hashes;
        txs.push_back(get_transaction_hash(bl.miner_tx));
        for (const crypto::hash &id: txs)
        {
          uint64_t x = 0, y = 1;
          ASSERT_TRUE(a.tx_exists(id, x));
          ASSERT_TRUE(b.tx_exists(id, y));
          EXPECT_EQ(x, y);
          EXPECT_EQ(a.get_tx_amount_output_indices(x, 1), b.get_tx_amount_output_indices(y, 1));
          EXPECT_EQ(a.get_tx_block_height(id), b.get_tx_block_height(id));
          EXPECT_EQ(a.get_tx_unlock_time(id), b.get_tx_unlock_time(id));
          transaction s, t;
          ASSERT_TRUE(a.get_pruned_tx(id, s));
          ASSERT_TRUE(b.get_pruned_tx(id, t));
          EXPECT_EQ(get_transaction_prefix_hash(s), get_transaction_prefix_hash(t));
          for (const txin_v &in: s.vin)
            if (in.type() == typeid(txin_to_key))
            {
              EXPECT_TRUE(a.has_key_image(boost::get<txin_to_key>(in).k_image));
              EXPECT_TRUE(b.has_key_image(boost::get<txin_to_key>(in).k_image));
            }
        }
      }
      EXPECT_EQ(a.get_block_cumulative_rct_outputs(heights), b.get_block_cumulative_rct_outputs(heights));
      ASSERT_EQ(a.get_num_outputs(0), b.get_num_outputs(0));
      for (uint64_t i = 0; i < a.get_num_outputs(0); ++i)
      {
        const output_data_t x = a.get_output_key(0, i, true), y = b.get_output_key(0, i, true);
        EXPECT_TRUE(x.pubkey == y.pubkey && x.unlock_time == y.unlock_time && x.height == y.height && rct::equalKeys(x.commitment, y.commitment)) << i;
        EXPECT_EQ(a.get_output_tx_and_index(0, i), b.get_output_tx_and_index(0, i));
      }
    }
    // the validators, their balances and their keys, as the next block finds them
    static crypto::hash state_of(const Blockchain &chain)
    {
      return chain.with_pos([](const pos_chain &p) {
        std::string err;
        const std::shared_ptr<const pos::state> s = p.get_state_at_slot(p.get_head(), SLOTS + 2, err);
        EXPECT_TRUE((bool)s) << err;
        return s ? pos::hash_object(*s) : crypto::null_hash;
      });
    }
    // one block more, for all of them
    void add_block(const std::vector<another_node*> &others)
    {
      m_blocks.push_back(make_block(m_blocks.size() + 1, {}));
      EXPECT_EQ(give({entry(m_blocks.back())}), "");
      for (another_node *node: others)
        EXPECT_EQ(node->give({entry(m_blocks.back())}), "");
      EXPECT_EQ(m_chain.get_current_blockchain_height(), top() + 1);
    }
  };
}

// A new block comes without the signatures of the votes in it. A node has most of them already, and knows which ones are missing.
TEST_F(votes_in_blocks, are_those_that_have_come_one_by_one)
{
  const blobdata whole = block_to_blob(m_block.b);
  bool left_out = true;
  EXPECT_EQ(count_pos_votes(m_block.b, left_out), 4u);
  EXPECT_FALSE(left_out);
  blobdata blob;
  ASSERT_TRUE(block_to_blob_without_vote_signatures(m_block.b, {}, blob));
  size_t signatures = 0;
  for (const pos::attestation &a: m_block.b.pos_body.attestations)
    signatures += a.signatures[0].data.size();
  EXPECT_GT(signatures, 4 * 600u);
  EXPECT_LE(blob.size() + signatures, whole.size());

  // nothing is here yet
  const std::vector<uint64_t> all{0, 1, 2, 3};
  std::vector<uint64_t> not_here;
  block b = come({}, not_here);
  EXPECT_EQ(not_here, all);
  EXPECT_EQ(count_pos_votes(b, left_out), 4u);
  EXPECT_TRUE(left_out);
  EXPECT_FALSE(are_pos_signatures_the_blocks(b));
  // some are
  other_hears({m_heard[3], m_heard[1]});
  const std::vector<uint64_t> first_and_third = numbers({2, 4});
  ASSERT_EQ(first_and_third.size(), 2u);
  b = come({}, not_here);
  EXPECT_EQ(not_here, first_and_third);
  count_pos_votes(b, left_out);
  EXPECT_TRUE(left_out);
  // those that the node does not have are named also if they come with the block: it does not keep them before it has all
  b = come({first_and_third[0]}, not_here);
  EXPECT_EQ(not_here, first_and_third);
  count_pos_votes(b, left_out);
  EXPECT_TRUE(left_out);
  // the peer sends them: it is the same block now
  b = come(first_and_third, not_here);
  EXPECT_EQ(not_here, first_and_third);
  count_pos_votes(b, left_out);
  EXPECT_FALSE(left_out);
  EXPECT_TRUE(are_pos_signatures_the_blocks(b));
  EXPECT_EQ(block_to_blob(b), whole);
  // all are here
  other_hears({m_heard[0], m_heard[2]});
  b = come({}, not_here);
  EXPECT_TRUE(not_here.empty());
  EXPECT_EQ(block_to_blob(b), whole);
  EXPECT_EQ(m_other->give({entry(made{b, {}})}), "");
  EXPECT_EQ(m_other->m_core.get_tail_id(), get_block_hash(m_block.b));
}

// Anybody can send a block with any votes in it.
TEST_F(votes_in_blocks, may_be_of_any_form)
{
  other_hears(m_heard);
  std::vector<uint64_t> not_here;
  const auto changed = [&](const std::function<void(std::vector<pos::attestation>&)> &change)
  {
    block b = m_block.b;
    change(b.pos_body.attestations);
    for (pos::attestation &a: b.pos_body.attestations)
      for (pos::hash_signature &s: a.signatures)
        s.data.clear();
    const bool ok = m_other->m_core.fill_in_pos_votes(b, not_here);
    if (ok)
    {
      // what it has found is from votes that are here, each in its place
      uint64_t number = 0;
      for (const pos::attestation &a: b.pos_body.attestations)
        for (const pos::hash_signature &s: a.signatures)
          EXPECT_EQ(s.data.empty(), std::count(not_here.begin(), not_here.end(), number++) == 1);
    }
    return ok;
  };
  typedef std::vector<pos::attestation> attestations;
  EXPECT_TRUE(changed([](attestations&) {}));
  EXPECT_TRUE(not_here.empty());
  EXPECT_TRUE(changed([](attestations &a) { a.clear(); }));
  EXPECT_TRUE(not_here.empty());
  EXPECT_TRUE(changed([](attestations &a) { std::swap(a[0], a[3]); }));
  EXPECT_TRUE(not_here.empty());
  // votes for something else
  EXPECT_TRUE(changed([](attestations &a) { a[1].data.beacon_block_root.data[0] ^= 1; }));
  EXPECT_EQ(not_here, std::vector<uint64_t>{1});
  // more validators than there are seats in a slot here
  EXPECT_TRUE(changed([](attestations &a) {
    a[2].aggregation_bits = pos::bitlist(5);
    a[2].aggregation_bits.set(0);
    a[2].aggregation_bits.set(4);
    a[2].signatures.resize(2);
  }));
  EXPECT_EQ(not_here, (std::vector<uint64_t>{2, 3}));
  // as many votes as any block can have, and one more
  EXPECT_TRUE(changed([this](attestations &a) { a.resize(m_config.max_attestations, a[0]); }));
  EXPECT_FALSE(changed([this](attestations &a) { a.resize(m_config.max_attestations + 1, a[0]); }));
  EXPECT_TRUE(changed([this](attestations &a) { a[0].aggregation_bits = pos::bitlist(m_config.seats_per_epoch); a[0].signatures.clear(); }));
  EXPECT_FALSE(changed([this](attestations &a) { a[0].aggregation_bits = pos::bitlist(m_config.seats_per_epoch + 1); a[0].signatures.clear(); }));
}

// The signatures of blocks that have been final for some epochs go, and so do the proofs in the payments of old blocks, but for
// those of one stripe. Nothing else changes, and peers are told what is left.
TEST_F(old_blocks, lose_their_signatures_and_proofs)
{
  const uint32_t seed = tools::make_pruning_seed(STRIPE, CRYPTONOTE_PRUNING_LOG_STRIPES);
  EXPECT_EQ(kept(m_chain).pos_height, m_anchor + 1);
  EXPECT_EQ(kept(m_chain).signatures_height, 0u);
  EXPECT_EQ(kept(m_chain).proofs_height, 0u);
  EXPECT_EQ(kept(m_chain).pruning_seed, seed);
  expect_kept(*m_db, 0, 0, 0);
  const std::unique_ptr<another_node> untouched = make_another_node(true, 0, m_dir.path);
  expect_same(*m_db, *untouched->m_db);

  // (the signatures stay for two weeks if nothing else was said)
  clean_up(m_chain);
  EXPECT_EQ(kept(m_chain).proofs_height, proofs_from());
  EXPECT_EQ(kept(m_chain).signatures_height, 0u);
  expect_kept(*m_db, 0, proofs_from(), STRIPE);

  m_chain.set_kept_signatures(KEPT_EPOCHS);
  clean_up(m_chain);
  EXPECT_GE(signatures_from(), m_anchor + 16);
  EXPECT_EQ(kept(m_chain).signatures_height, signatures_from());
  EXPECT_EQ(kept(m_chain).proofs_height, proofs_from());
  expect_kept(*m_db, signatures_from(), proofs_from(), STRIPE);
  expect_same(*m_db, *untouched->m_db);
  EXPECT_EQ(state_of(m_chain), state_of(untouched->m_chain));

  // what a peer gets
  std::vector<crypto::hash> pruned;
  for (uint64_t height = m_anchor + 1; height < proofs_from(); ++height)
    if (!m_blocks[height - m_anchor - 1].txs.empty() && stripe_of(height) != STRIPE)
      pruned.push_back(id_at(height));
  EXPECT_GT(pruned.size(), 3u);
  EXPECT_EQ(answer(m_core, m_anchor + 1, top(), true, true).missed_ids, std::vector<crypto::hash>());
  EXPECT_EQ(answer(m_core, m_anchor + 1, top(), false, true).missed_ids, ids(m_anchor + 1, signatures_from() - 1));
  EXPECT_EQ(answer(m_core, m_anchor + 1, top(), true, false).missed_ids, pruned);
  for (const bool no_signatures: {false, true})
    for (const bool no_proofs: {false, true})
      for (const block_complete_entry &e: answer(m_core, m_anchor + 1, top(), no_signatures, no_proofs).blocks)
      {
        block b;
        ASSERT_TRUE(parse_and_validate_block_from_blob(e.block, b));
        EXPECT_EQ(has_pos_signatures(b), !no_signatures);
        EXPECT_EQ(e.txs.size(), b.tx_hashes.size());
        EXPECT_EQ(e.proofs.size(), no_proofs ? b.tx_hashes.size() : 0);
      }

  // it goes on from there
  add_block({untouched.get()});
  expect_same(*m_db, *untouched->m_db);

  // Blocks can leave the chain all the same. Payments that have lost their proofs cannot go back into the pool.
  std::set<crypto::hash> whole_ones;
  for (uint64_t height = m_anchor + 1; height <= top(); ++height)
    if (height >= proofs_from() || stripe_of(height) == STRIPE)
      whole_ones.insert(m_blocks[height - m_anchor - 1].b.tx_hashes.begin(), m_blocks[height - m_anchor - 1].b.tx_hashes.end());
  EXPECT_GT(whole_ones.size(), 2u);
  EXPECT_LT(whole_ones.size(), 10u);
  m_chain.pop_blocks(m_blocks.size(), true);
  ASSERT_EQ(m_chain.get_current_blockchain_height(), m_anchor + 1);
  EXPECT_EQ(pool(), whole_ones);
  EXPECT_EQ(kept(m_chain).signatures_height, m_anchor + 1);
  EXPECT_EQ(kept(m_chain).proofs_height, m_anchor + 1);
  EXPECT_EQ(give(all_of(m_blocks)), "");
  EXPECT_TRUE(pool().empty());
  expect_same(*m_db, *untouched->m_db);
  expect_kept(*m_db, 0, 0, 0);
  EXPECT_EQ(kept(m_chain).pruning_seed, seed);
}

// What the RPC server says about a payment whose proofs are gone: all but them, and their hash, from which its id follows.
TEST_F(old_blocks, are_read_by_wallets_without_their_proofs)
{
  t_cryptonote_protocol_handler<cryptonote::core> protocol(m_core, nullptr, true);
  nodetool::node_server<t_cryptonote_protocol_handler<cryptonote::core>> p2p(protocol);
  core_rpc_server rpc(m_core, p2p);
  clean_up(m_chain);
  const transaction waiting = pay(COIN, m_miner.get_keys().m_account_address, {}, true, 10 * COIN, rct::RangeProofPaddedBulletproof, SLOTS + 1);
  take({waiting});
  // two payments of old blocks with proofs and without them, a miner transaction of an old one, one of a new block, and one that is in no block
  const auto payment = [&](const std::function<bool(uint64_t)> &in) {
    for (uint64_t height = m_anchor + 1; height <= top(); ++height)
      if (!m_blocks[height - m_anchor - 1].txs.empty() && in(height))
        return std::make_pair(m_blocks[height - m_anchor - 1].b.tx_hashes[0], m_blocks[height - m_anchor - 1].txs[0]);
    throw std::runtime_error("there is no such payment");
  };
  const auto without = payment([&](uint64_t height) { return height < proofs_from() && stripe_of(height) != STRIPE; });
  const auto of_stripe = payment([&](uint64_t height) { return height < proofs_from() && stripe_of(height) == STRIPE; });
  const auto newest = payment([&](uint64_t height) { return height >= proofs_from(); });
  const transaction miner_tx = m_db->get_block_from_height(m_anchor - 1).miner_tx;
  const std::vector<std::pair<crypto::hash, blobdata>> txs{without, of_stripe, {get_transaction_hash(miner_tx), tx_to_blob(miner_tx)}, newest, {get_transaction_hash(waiting), tx_to_blob(waiting)}};
  const auto hex = [](const blobdata &b) { return epee::string_tools::buff_to_hex_nodelimer(b); };
  for (const bool prune: {false, true})
    for (const bool split: {false, true})
    {
      COMMAND_RPC_GET_TRANSACTIONS::request req{};
      COMMAND_RPC_GET_TRANSACTIONS::response res{};
      for (const auto &tx: txs)
        req.txs_hashes.push_back(epee::string_tools::pod_to_hex(tx.first));
      req.decode_as_json = true;
      req.prune = prune;
      req.split = split;
      ASSERT_TRUE(rpc.on_get_transactions(req, res, nullptr));
      ASSERT_EQ(res.status, CORE_RPC_STATUS_OK);
      ASSERT_EQ(res.txs.size(), txs.size());
      EXPECT_TRUE(res.missed_tx.empty());
      for (size_t i = 0; i < txs.size(); ++i)
      {
        SCOPED_TRACE(testing::Message() << "prune: " << prune << ", split: " << split << ", payment " << i);
        const auto &e = res.txs[i];
        const bool whole = i == 2 || (i > 0 && !prune);
        EXPECT_EQ(e.tx_hash, req.txs_hashes[i]);
        EXPECT_EQ(e.in_pool, i == 4);
        // (a miner transaction has no proofs. It is whole without them, but comes in the same form as the others)
        EXPECT_EQ(e.as_hex.empty(), split || prune || !whole);
        if (!e.as_hex.empty())
        {
          EXPECT_EQ(e.as_hex, hex(txs[i].second));
          EXPECT_TRUE(e.pruned_as_hex.empty() && e.prunable_as_hex.empty());
        }
        else
        {
          blobdata base;
          ASSERT_TRUE(epee::string_tools::parse_hexstr_to_binbuff(e.pruned_as_hex, base));
          EXPECT_EQ(base, txs[i].second.substr(0, base.size()));
          EXPECT_EQ(e.prunable_as_hex, whole ? hex(txs[i].second.substr(base.size())) : "");
          transaction t;
          ASSERT_TRUE(parse_and_validate_tx_base_from_blob(base, t, true));
          crypto::hash proofs;
          ASSERT_TRUE(epee::string_tools::hex_to_pod(e.prunable_hash, proofs));
          if (i != 2)
            t.set_prunable_hash(proofs);
          EXPECT_EQ(get_transaction_hash(t), txs[i].first);
        }
        EXPECT_EQ(e.as_json.find("rctsig_prunable") != std::string::npos, whole && i != 2);
        EXPECT_NE(e.as_json.find("rct_signatures"), std::string::npos);
      }
    }
}

// A node that trusts a final block takes the blocks up to it without their signatures, and without most of the proofs. It gets to
// the same state as one that has checked everything.
TEST_F(old_blocks, another_node_takes_them_from_this_one)
{
  const uint64_t last = final_height();
  const crypto::hash trusted = id_at(last);
  const std::unique_ptr<another_node> whole = make_another_node(false);
  ASSERT_EQ(whole->give(m_old), "");
  ASSERT_EQ(whole->give(all_of(m_blocks)), "");
  expect_same(*m_db, *whole->m_db);
  EXPECT_EQ(kept(whole->m_chain).pruning_seed, 0u);
  m_chain.set_kept_signatures(KEPT_EPOCHS);
  clean_up(m_chain);

  const std::unique_ptr<another_node> node = make_another_node(true);
  history_proof proof;
  std::string err;
  // (only a block that is final is shown)
  for (const crypto::hash &id: {m_db->get_block_hash_from_height(m_anchor), id_at(last + 1), id_at(top()), crypto::null_hash})
    EXPECT_FALSE(m_chain.get_history_proof(id, proof));
  ASSERT_TRUE(m_chain.get_history_proof(trusted, proof));
  EXPECT_FALSE(node->m_core.take_history_proof(proof, err));
  node->m_chain.set_trusted_block(trusted);
  EXPECT_TRUE(node->m_core.wants_history_proof());
  EXPECT_TRUE(node->m_core.is_before_trusted_block());
  EXPECT_EQ(node->m_core.get_vouched_height(), 0u);
  ASSERT_EQ(node->give(m_old), "");
  // nothing is taken before somebody has shown what the trusted block stands on
  EXPECT_EQ(node->give({entry(m_blocks[0])}), "");
  EXPECT_EQ(node->m_chain.get_current_blockchain_height(), m_anchor + 1);
  history_proof bad = proof;
  bad.group.data[3] ^= 1;
  EXPECT_FALSE(node->m_core.take_history_proof(bad, err));
  ASSERT_TRUE(node->m_core.take_history_proof(proof, err)) << err;
  EXPECT_FALSE(node->m_core.wants_history_proof());
  EXPECT_TRUE(node->m_core.is_before_trusted_block());
  EXPECT_EQ(node->m_core.get_vouched_height(), last);
  bool other_chain = true;
  ASSERT_EQ(node->m_core.settle_block_ids(m_anchor + 1, ids(m_anchor + 1, top()), other_chain), SLOTS);
  EXPECT_FALSE(other_chain);
  // blocks of other chains are not taken below the trusted one, also with all their signatures
  EXPECT_EQ(node->give({entry(m_beside)}), "");
  EXPECT_EQ(node->m_chain.get_current_blockchain_height(), m_anchor + 1);

  // what is not what the blocks name is refused, and after that the right one is taken
  const std::vector<block_complete_entry> bare = answer(m_core, m_anchor + 1, last, true, true).blocks;
  ASSERT_EQ(bare.size(), last - m_anchor);
  size_t n = 0;
  while (bare.at(n).txs.size() < 2)
    ++n;
  ASSERT_EQ(node->give_vouched({bare.begin(), bare.begin() + n}), "");
  const auto refused = [&](const std::function<void(block_complete_entry&)> &change, const char *what)
  {
    block_complete_entry e = bare[n];
    change(e);
    EXPECT_EQ(node->give_vouched({e}), "a block does not hold") << what;
    EXPECT_EQ(node->m_chain.get_current_blockchain_height(), m_anchor + 1 + n) << what;
    node->nothing_is_left_open();
  };
  refused([](block_complete_entry &e) { e.proofs[0].data[0] ^= 1; }, "the hash of other proofs");
  refused([](block_complete_entry &e) { e.txs.pop_back(); }, "a payment is missing");
  refused([](block_complete_entry &e) { e.txs.pop_back(); e.proofs.pop_back(); }, "a payment and the hash of its proofs are missing");
  refused([](block_complete_entry &e) { e.txs.push_back(e.txs[0]); e.proofs.push_back(e.proofs[0]); }, "a payment too many");
  refused([](block_complete_entry &e) { e.proofs.pop_back(); }, "the hash of proofs is missing");
  refused([](block_complete_entry &e) { e.proofs.clear(); }, "no hashes of proofs");
  refused([](block_complete_entry &e) { e.txs.clear(); e.proofs.clear(); }, "no payments");
  refused([](block_complete_entry &e) { std::swap(e.txs[0], e.txs[1]); }, "payments in another order");
  refused([](block_complete_entry &e) { std::swap(e.txs[0], e.txs[1]); std::swap(e.proofs[0], e.proofs[1]); }, "payments with their hashes in another order");
  refused([](block_complete_entry &e) { e.txs[0].back() ^= 1; }, "a changed payment");
  refused([](block_complete_entry &e) { e.txs[0].clear(); }, "an empty payment");
  refused([](block_complete_entry &e) { e.txs[0] += '\0'; }, "a payment with something after it");
  refused([&](block_complete_entry &e) { e.txs[0] = m_blocks[n].txs[0]; }, "a whole payment among those without proofs");
  {
    block b;
    ASSERT_TRUE(parse_and_validate_block_from_blob(bare[n].block, b));
    ++b.nonce;
    b.invalidate_hashes();
    block_complete_entry e = bare[n];
    e.block = block_to_blob(b);
    EXPECT_EQ(node->give_vouched({e}), "nobody vouches for a block");
    EXPECT_EQ(node->give({e}), "");
    EXPECT_EQ(node->m_chain.get_current_blockchain_height(), m_anchor + 1 + n);
  }
  ASSERT_EQ(node->give_vouched(vouched_blocks(m_anchor + 1 + n, last, STRIPE)), "");
  EXPECT_EQ(node->m_chain.get_current_blockchain_height(), last + 1);
  EXPECT_TRUE(node->pool().empty());
  EXPECT_FALSE(node->m_core.is_before_trusted_block());
  EXPECT_EQ(kept(node->m_chain).signatures_height, last + 1);
  EXPECT_LE(kept(node->m_chain).proofs_height, last + 1);
  // the blocks above the trusted one have to be whole
  EXPECT_EQ(node->give(answer(m_core, last + 1, last + 1, true, false).blocks), "");
  EXPECT_EQ(node->m_chain.get_current_blockchain_height(), last + 1);
  EXPECT_EQ(node->give(answer(m_core, last + 1, top(), false, false).blocks), "");
  expect_same(*m_db, *node->m_db);
  expect_kept(*node->m_db, last + 1, last + 1, STRIPE);
  EXPECT_EQ(state_of(m_chain), state_of(node->m_chain));
  add_block({node.get(), whole.get()});
  expect_same(*m_db, *node->m_db);

  // it goes on after a restart, and gives to others what it has
  {
    const std::unique_ptr<another_node> again = make_another_node(true, 0, node->m_dir.path);
    expect_same(*m_db, *again->m_db);
    EXPECT_EQ(state_of(m_chain), state_of(again->m_chain));
    again->m_chain.set_trusted_block(trusted);
    EXPECT_FALSE(again->m_core.wants_history_proof());
    EXPECT_FALSE(again->m_core.is_before_trusted_block());
    EXPECT_EQ(kept(again->m_chain).signatures_height, last + 1);
    EXPECT_EQ(answer(again->m_core, m_anchor + 1, top(), true, true).missed_ids, std::vector<crypto::hash>());
    EXPECT_EQ(answer(again->m_core, m_anchor + 1, top(), false, true).missed_ids, ids(m_anchor + 1, last));
    EXPECT_TRUE(again->m_chain.get_history_proof(trusted, bad));
    EXPECT_EQ(bad.blocks, proof.blocks);
    EXPECT_EQ(bad.count, proof.count);
    EXPECT_EQ(bad.group, proof.group);
  }

  // blocks leave its chain and come again: some without their proofs, some whole
  node->m_chain.pop_blocks(m_blocks.size() - 10, false);
  ASSERT_EQ(node->m_chain.get_current_blockchain_height(), m_anchor + 11);
  EXPECT_TRUE(node->m_core.is_before_trusted_block());
  EXPECT_FALSE(node->m_core.wants_history_proof());
  const std::set<crypto::hash> left = node->pool();
  node->m_chain.flush_txes_from_pool({left.begin(), left.end()});
  ASSERT_EQ(node->m_core.settle_block_ids(m_anchor + 11, ids(m_anchor + 11, top()), other_chain), m_blocks.size() - 10);
  ASSERT_EQ(node->give_vouched({bare.begin() + 10, bare.begin() + 20}), "");
  const entries all = all_of(m_blocks);
  ASSERT_EQ(node->give_vouched({all.begin() + 20, all.begin() + (last - m_anchor)}), "");
  ASSERT_EQ(node->give({all.begin() + (last - m_anchor), all.end()}), "");
  expect_same(*m_db, *node->m_db);
  EXPECT_EQ(kept(node->m_chain).signatures_height, m_anchor + 21);
  expect_kept(*node->m_db, m_anchor + 21, m_anchor + 21, STRIPE);

  // and it removes what has got old meanwhile
  node->m_chain.set_kept_signatures(KEPT_EPOCHS);
  clean_up(node->m_chain);
  EXPECT_EQ(kept(node->m_chain).signatures_height, signatures_from());
  EXPECT_EQ(kept(node->m_chain).proofs_height, proofs_from());
  expect_kept(*node->m_db, signatures_from(), proofs_from(), STRIPE);
  expect_same(*m_db, *node->m_db);
}

// The node was on another branch when its operator named a block: the votes in the blocks lead it over, also without their signatures.
TEST_F(old_blocks, lead_a_node_from_another_branch)
{
  m_chain.set_kept_signatures(KEPT_EPOCHS);
  clean_up(m_chain);
  const std::unique_ptr<another_node> node = make_another_node(true);
  ASSERT_EQ(node->give(m_old), "");
  ASSERT_EQ(node->give({entry(m_beside)}), "");
  ASSERT_EQ(node->m_core.get_tail_id(), get_block_hash(m_beside.b));

  const uint64_t last = final_height();
  history_proof proof;
  std::string err;
  ASSERT_TRUE(m_chain.get_history_proof(id_at(last), proof));
  node->m_chain.set_trusted_block(id_at(last));
  ASSERT_TRUE(node->m_core.take_history_proof(proof, err)) << err;
  bool other_chain = true;
  std::vector<crypto::hash> names = ids(m_anchor + 1, top());
  names[0] = get_block_hash(m_beside.b);
  EXPECT_EQ(node->m_core.settle_block_ids(m_anchor + 1, names, other_chain), 0u);
  EXPECT_TRUE(other_chain);
  ASSERT_EQ(node->m_core.settle_block_ids(m_anchor + 1, ids(m_anchor + 1, top()), other_chain), SLOTS);
  EXPECT_FALSE(other_chain);
  ASSERT_EQ(node->give_vouched(vouched_blocks(m_anchor + 1, last, STRIPE)), "");
  EXPECT_EQ(node->m_core.get_tail_id(), id_at(last));
  ASSERT_EQ(node->give(answer(m_core, last + 1, top(), false, false).blocks), "");
  expect_same(*m_db, *node->m_db);
  expect_kept(*node->m_db, last + 1, last + 1, STRIPE);
  EXPECT_EQ(state_of(m_chain), state_of(node->m_chain));
}

// Whatever call of the database fails: nobody is blamed, and the blocks are taken when they come again.
TEST_F(old_blocks, while_they_are_taken_without_signatures_and_proofs)
{
  m_chain.set_kept_signatures(KEPT_EPOCHS);
  clean_up(m_chain);
  const std::unique_ptr<another_node> node = make_trusting_node();
  const std::vector<block_complete_entry> blocks = vouched_blocks(m_anchor + 1, m_anchor + 3, STRIPE);
  ASSERT_EQ(blocks[1].txs.size(), 1u);
  ASSERT_EQ(blocks[1].proofs.size(), 1u);
  node->with_each_call_failing([&]() { return node->give_vouched(blocks); }, [&]() {
    EXPECT_EQ(node->give_vouched(blocks), "");
    EXPECT_EQ(node->m_core.get_tail_id(), id_at(m_anchor + 3));
    EXPECT_TRUE(node->pool().empty());
    EXPECT_EQ(kept(node->m_chain).signatures_height, m_anchor + 4);
    node->go_back();
  });
  ASSERT_FALSE(HasFailure());
  ASSERT_EQ(node->give_vouched(vouched_blocks(m_anchor + 1, final_height(), STRIPE)), "");
  ASSERT_EQ(node->give(answer(m_core, final_height() + 1, top(), false, false).blocks), "");
  expect_same(*m_db, *node->m_db);
}

// The same while a node removes what has got old: it goes on with that later, and never says that it has what it has removed.
TEST_F(old_blocks, while_they_are_cleaned_up)
{
  for (const trouble kind: {trouble::one_call, trouble::two_calls, trouble::all_from_then_on})
  {
    std::set<std::string> calls;
    for (size_t number = 1; ; number += kind == trouble::one_call ? 1 : 4)
    {
      const std::unique_ptr<another_node> node = make_another_node(true, KEPT_EPOCHS, m_dir.path);
      node->m_db->fail(kind, number);
      for (size_t i = 0; i < 5; ++i)
      {
        // (the core catches it, and comes again later)
        try { node->m_chain.clean_up_old_blocks(); }
        catch (const std::exception&) {}
      }
      const std::string failed = node->m_db->failed();
      node->m_db->fail(trouble::none, 0);
      SCOPED_TRACE(testing::Message() << (kind == trouble::one_call ? "only" : kind == trouble::two_calls ? "two" : "from then on all") << ", call " << number << ": " << failed);
      node->nothing_is_left_open();
      EXPECT_FALSE(node->m_core.state_is_lost());
      const CORE_SYNC_DATA d = kept(node->m_chain);
      expect_kept(*node->m_db, d.signatures_height, d.proofs_height, STRIPE, true);
      // (the program can end now: the next start goes on with it)
      const std::unique_ptr<another_node> next = make_another_node(true, KEPT_EPOCHS, node->m_dir.path);
      for (another_node *n: {node.get(), next.get()})
      {
        clean_up(n->m_chain);
        EXPECT_EQ(kept(n->m_chain).signatures_height, signatures_from());
        EXPECT_EQ(kept(n->m_chain).proofs_height, proofs_from());
        expect_kept(*n->m_db, signatures_from(), proofs_from(), STRIPE);
      }
      if (failed.empty())
        break;
      calls.insert(failed);
      ASSERT_FALSE(HasFailure());
    }
    EXPECT_GT(calls.size(), kind == trouble::one_call ? 5u : 0u);
  }
}
