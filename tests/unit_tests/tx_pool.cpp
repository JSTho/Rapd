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

// What the transaction pool does with transactions that come with a block, and with those of them
// that nobody can have signed: such ones get into the pool past most of its checks.

#include "gtest/gtest.h"

#include <algorithm>
#include <chrono>
#ifdef __linux__
#include <malloc.h>
#endif
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/blockchain.h"
#include "cryptonote_core/blockchain_and_pool.h"
#include "cryptonote_core/cryptonote_core.h"
#include "cryptonote_core/tx_pool.h"
#include "testdb.h"

using namespace cryptonote;

namespace
{
  const uint64_t CHAIN_HEIGHT = 32;
  const uint64_t OUTPUTS_HEIGHT = 30;
  const uint64_t HIGH_FEE = 1000000000;
  const uint64_t TX_WEIGHT = 2000;

  // a chain without contents, and the transactions of the pool
  class pool_db: public BaseTestDB
  {
  public:
    struct entry { txpool_tx_meta_t meta; blobdata blob; };
    std::vector<crypto::hash> chain;
    std::vector<output_data_t> outputs;
    mutable size_t outputs_read = 0;            // how often somebody asked for some of them
    mutable size_t txs_read = 0;                // how often somebody asked for the contents of one of the pool's transactions
    std::chrono::milliseconds reading_takes{0}; // that
    std::unordered_map<crypto::hash, entry> pool;
    std::unordered_set<crypto::key_image> spent;
    std::unordered_set<crypto::hash> chain_txs;
    bool chain_can_be_read = true, pool_can_be_read = true;
    mutable size_t fails_in = 0;                // so many calls from now on, the last one of them fails
    const uint8_t version;                      // of the rules, for all blocks but the first one

    explicit pool_db(uint8_t version): version(version)
    {
      m_open = true;
      for (uint64_t h = 0; h < CHAIN_HEIGHT; ++h)
        chain.push_back(crypto::cn_fast_hash(&h, sizeof(h)));
    }
    virtual bool batch_start(uint64_t blocks = 0, uint64_t bytes = 0) override
    {
      call();
      if (m_batch)
        return false;
      m_batch = true;
      m_before_batch = pool;
      return true;
    }
    virtual void batch_stop() override
    {
      try { call(); }
      catch (...) { batch_abort(); throw; }
      m_batch = false;
    }
    virtual void batch_abort() override
    {
      pool = m_before_batch;
      m_batch = m_broken = false;
    }
    virtual uint64_t height() const override
    {
      call();
      if (!chain_can_be_read)
        throw DB_ERROR_TXN_START("no reader slots left");
      return chain.size();
    }
    virtual bool block_exists(const crypto::hash &h, uint64_t *height) const override
    {
      call();
      if (!chain_can_be_read)
        throw DB_ERROR_TXN_START("no reader slots left");
      return false;
    }
    virtual bool tx_exists(const crypto::hash &h) const override { return chain_txs.count(h) != 0; }
    virtual crypto::hash top_block_hash() const override { return chain.back(); }
    virtual block get_top_block() const override
    {
      block b;
      b.major_version = version;
      return b;
    }
    virtual crypto::hash get_block_hash_from_height(const uint64_t &height) const override
    {
      call();
      if (height >= chain.size())
        throw BLOCK_DNE("no such block");
      return chain[height];
    }
    virtual bool has_key_image(const crypto::key_image &img) const override
    {
      call();
      if (!chain_can_be_read)
        throw DB_ERROR_TXN_START("no reader slots left");
      return spent.count(img) != 0;
    }
    virtual void get_output_key(const epee::span<const uint64_t> &amounts, const std::vector<uint64_t> &offsets, std::vector<output_data_t> &found, bool allow_partial = false) const override
    {
      call();
      ++outputs_read;
      std::this_thread::sleep_for(reading_takes);
      found.clear();
      for (const uint64_t offset: offsets)
        if (offset < outputs.size())
          found.push_back(outputs[offset]);
    }

    virtual void add_txpool_tx(const crypto::hash &txid, const blobdata_ref &blob, const txpool_tx_meta_t &meta) override
    {
      call(true);
      if (!pool.emplace(txid, entry{meta, blobdata(blob.data(), blob.size())}).second)
        throw DB_ERROR("the pool has it already");
    }
    virtual void update_txpool_tx(const crypto::hash &txid, const txpool_tx_meta_t &meta) override { call(true); pool.at(txid).meta = meta; }
    virtual uint64_t get_txpool_tx_count(bool include_unrelayed_txes = true) const override
    {
      return std::count_if(pool.begin(), pool.end(), [=](const std::pair<const crypto::hash, entry> &tx) { return include_unrelayed_txes || !tx.second.meta.is_sensitive(); });
    }
    virtual bool txpool_has_tx(const crypto::hash &txid) const override { return pool.count(txid) != 0; }
    virtual void remove_txpool_tx(const crypto::hash &txid) override { call(true); pool.erase(txid); }
    virtual bool get_txpool_tx_meta(const crypto::hash &txid, txpool_tx_meta_t &meta) const override
    {
      call();
      if (!pool_can_be_read)
        throw DB_ERROR_TXN_START("no reader slots left");
      const auto found = pool.find(txid);
      if (found == pool.end())
        return false;
      meta = found->second.meta;
      return true;
    }
    virtual bool get_txpool_tx_blob(const crypto::hash &txid, blobdata &bd) const override
    {
      call();
      const auto found = pool.find(txid);
      if (found == pool.end())
        return false;
      bd = found->second.blob;
      return true;
    }
    virtual blobdata get_txpool_tx_blob(const crypto::hash &txid) const override { call(); ++txs_read; return pool.at(txid).blob; }
    virtual bool for_all_txpool_txes(std::function<bool(const crypto::hash&, const txpool_tx_meta_t&, const blobdata_ref*)> f, bool include_blob = false, bool include_unrelayed_txes = true) const override
    {
      call();
      if (!pool_can_be_read)
        throw DB_ERROR_TXN_START("no reader slots left");
      for (const auto &tx: pool)
      {
        if (!include_unrelayed_txes && tx.second.meta.is_sensitive())
          continue;
        const blobdata_ref blob(tx.second.blob.data(), tx.second.blob.size());
        if (!f(tx.first, tx.second.meta, include_blob ? &blob : NULL))
          return false;
      }
      return true;
    }

  private:
    std::unordered_map<crypto::hash, entry> m_before_batch;
    bool m_batch = false;
    mutable bool m_broken = false;              // the batch, by a write that has failed: it takes nothing more

    void call(bool write = false) const
    {
      if (m_broken)
        throw DB_ERROR("this transaction is broken");
      if (fails_in && --fails_in == 0)
      {
        m_broken = write && m_batch;
        throw DB_ERROR("the disk gives an error");
      }
    }
  };

  // the chain has this version of the rules
  struct test_options_for
  {
    const std::pair<uint8_t, uint64_t> hard_forks[3];
    const cryptonote::test_options test_options = {hard_forks};
    explicit test_options_for(uint8_t version): hard_forks{{(uint8_t)1, (uint64_t)0}, {version > 1 ? version : (uint8_t)0, (uint64_t)1}, {(uint8_t)0, (uint64_t)0}} {}
  };

  typedef std::unordered_set<crypto::hash> ids;

  crypto::key_image image(uint64_t n)
  {
    crypto::key_image ki;
    const crypto::hash h = crypto::cn_fast_hash(&n, sizeof(n));
    memcpy(&ki, &h, sizeof(ki));
    return ki;
  }

  class tx_pool: public ::testing::Test
  {
  protected:
    const uint8_t m_version;
    test_options_for m_options;
    BlockchainAndPool m_node;
    pool_db *m_db;                  // the chain owns it
    uint64_t m_made;
    std::unordered_map<crypto::public_key, crypto::secret_key> m_keys;      // of the outputs that make_signed_tx() has made

    explicit tx_pool(uint8_t version = 1): m_version(version), m_options(version), m_db(new pool_db(version)), m_made(0) {}

    virtual void SetUp() override
    {
      ASSERT_TRUE(m_node.blockchain.init(m_db, FAKECHAIN, true, &m_options.test_options, 0, NULL));
      ASSERT_EQ(m_node.blockchain.get_current_hard_fork_version(), m_version);
      ASSERT_TRUE(m_node.tx_pool.init());
    }

    // one that spends the output with this key image. Nothing about it is right but its form
    transaction make_tx(uint64_t spends, uint64_t fee = HIGH_FEE)
    {
      transaction tx;
      tx.version = 2;
      tx.unlock_time = ++m_made;    // (each one is another one)
      txin_to_key in;
      in.amount = 0;
      in.key_offsets.assign(2, 1);
      in.k_image = image(spends);
      tx.vin.push_back(in);
      tx.rct_signatures.type = rct::RCTTypeNull;
      tx.rct_signatures.txnFee = fee;
      return tx;
    }

    // one that is signed as it has to be, with rings of these sizes, for new outputs of the chain. They came with the block of this height
    transaction make_signed_tx(const std::vector<size_t> &rings, uint64_t height, uint64_t unlock_time)
    {
      const size_t first = m_db->outputs.size();
      std::vector<crypto::secret_key> secs;       // each ring's last output is the one that is spent
      transaction tx;
      tx.version = 1;
      for (const size_t size: rings)
      {
        txin_to_key in;
        in.amount = HIGH_FEE;
        in.key_offsets.assign(size, 1);
        in.key_offsets[0] = m_db->outputs.size();
        for (size_t i = 0; i < size; ++i)
        {
          crypto::public_key pub;
          crypto::secret_key sec;
          crypto::generate_keys(pub, sec);
          m_db->outputs.push_back(output_data_t{pub, unlock_time, height, rct::identity()});
          m_keys[pub] = sec;
          if (i + 1 < size)
            continue;
          crypto::generate_key_image(pub, sec, in.k_image);
          secs.push_back(sec);
        }
        tx.vin.push_back(in);
        tx.signatures.push_back(std::vector<crypto::signature>(size));
      }
      const output_data_t *output = &m_db->outputs[first];
      for (size_t n = 0; n < rings.size(); ++n)
      {
        std::vector<const crypto::public_key*> ring;
        while (ring.size() < rings[n])
          ring.push_back(&(output++)->pubkey);
        crypto::generate_ring_signature(get_transaction_prefix_hash(tx), boost::get<txin_to_key>(tx.vin[n]).k_image, ring.data(), ring.size(), secs[n], ring.size() - 1, tx.signatures[n].data());
      }
      return tx;
    }
    transaction make_signed_tx(uint64_t height = OUTPUTS_HEIGHT, uint64_t unlock_time = 0) { return make_signed_tx({1}, height, unlock_time); }

    // another one that spends the outputs that are at these places of the chain now
    transaction spend_again(const std::vector<uint64_t> &places)
    {
      transaction tx;
      tx.version = 1;
      tx.unlock_time = ++m_made;
      std::vector<std::pair<crypto::public_key, crypto::secret_key>> keys;
      for (const uint64_t place: places)
      {
        const crypto::public_key &pub = m_db->outputs.at(place).pubkey;
        keys.emplace_back(pub, m_keys.at(pub));
        txin_to_key in;
        in.amount = HIGH_FEE;
        in.key_offsets.assign(1, place);
        crypto::generate_key_image(pub, keys.back().second, in.k_image);
        tx.vin.push_back(in);
        tx.signatures.push_back(std::vector<crypto::signature>(1));
      }
      for (size_t n = 0; n < places.size(); ++n)
      {
        const crypto::public_key *ring = &keys[n].first;
        crypto::generate_ring_signature(get_transaction_prefix_hash(tx), boost::get<txin_to_key>(tx.vin[n]).k_image, &ring, 1, keys[n].second, 0, tx.signatures[n].data());
      }
      return tx;
    }

    // puts one into the database as if it had been in the pool for an hour. `checked`: the height of the newest block
    // that it refers to, as found when its inputs held. (Without it they did not.)
    crypto::hash put(const transaction &tx, bool kept_by_block, const uint64_t *checked, uint64_t fee = HIGH_FEE)
    {
      const crypto::hash id = get_transaction_hash(tx);
      txpool_tx_meta_t meta;
      memset(&meta, 0, sizeof(meta));
      meta.max_used_block_id = checked ? m_db->chain[*checked] : crypto::null_hash;
      meta.max_used_block_height = checked ? *checked : 0;
      meta.weight = TX_WEIGHT;
      meta.fee = fee;
      meta.receive_time = meta.last_relayed_time = time(NULL) - 3600;
      meta.kept_by_block = kept_by_block;
      meta.relayed = true;
      m_db->pool.emplace(id, pool_db::entry{meta, tx_to_blob(tx)});
      return id;
    }
    crypto::hash by_itself(uint64_t spends, uint64_t fee = HIGH_FEE) { const uint64_t h = 20; return put(make_tx(spends), false, &h, fee); }
    crypto::hash with_block(uint64_t spends, uint64_t fee = HIGH_FEE) { const uint64_t h = 20; return put(make_tx(spends), true, &h, fee); }
    crypto::hash made_up(uint64_t spends) { return put(make_tx(spends), true, NULL); }

    // the chain gets another block
    void new_block()
    {
      const uint64_t h = m_db->chain.size();
      m_db->chain.push_back(crypto::cn_fast_hash(&h, sizeof(h)));
      ASSERT_TRUE(m_node.tx_pool.on_blockchain_inc(h + 1, m_db->chain.back()));
    }
    // the blocks from this height on make way for others
    void other_blocks(uint64_t height, const std::string &name)
    {
      for (uint64_t h = height; h < m_db->chain.size(); ++h)
        m_db->chain[h] = crypto::cn_fast_hash((name + std::to_string(h)).data(), name.size() + std::to_string(h).size());
      ASSERT_TRUE(m_node.tx_pool.on_blockchain_dec(height, m_db->chain[height - 1]));
      ASSERT_TRUE(m_node.tx_pool.on_blockchain_inc(m_db->chain.size(), m_db->chain.back()));
    }
    // the pool reads the database again, as when the daemon starts
    void restart()
    {
      ASSERT_TRUE(m_node.tx_pool.init());
      m_node.tx_pool.validate(m_version);
    }

    bool in_pool(const crypto::hash &id) const { return m_node.tx_pool.have_tx(id) && m_db->pool.count(id); }
    // what a wallet hears that asks for this output, from its own node or from somebody else's
    bool is_spent(const crypto::key_image &ki) const
    {
      std::vector<bool> spent, spent_by_relayed;
      EXPECT_TRUE(m_node.tx_pool.check_for_key_images({ki}, spent));
      EXPECT_TRUE(m_node.tx_pool.check_for_key_images({ki}, spent_by_relayed, false));
      EXPECT_EQ(spent.size(), 1);
      EXPECT_EQ(spent, spent_by_relayed);
      return spent[0];
    }
    bool is_spent(uint64_t n) const { return is_spent(image(n)); }
    // whether a wallet that asks what has changed hears that this one has left the pool
    bool has_left(const crypto::hash &id) const
    {
      const time_t now = time(NULL);
      for (const time_t since: {now, now - 1})    // (the second in which it has left can be over)
      {
        std::vector<std::pair<crypto::hash, tx_memory_pool::tx_details>> added;
        std::vector<crypto::hash> remaining, removed;
        bool incremental = false;
        EXPECT_TRUE(m_node.tx_pool.get_pool_info(since, true, 100, added, remaining, removed, incremental));
        const bool there = std::any_of(added.begin(), added.end(), [&id](const std::pair<crypto::hash, tx_memory_pool::tx_details> &tx) { return tx.first == id; });
        if (!incremental)
          return !there;
        if (std::count(removed.begin(), removed.end(), id) != 0)
          return !there;
      }
      return false;
    }

    static std::unordered_set<crypto::hash> hashes(const std::vector<blobdata> &blobs)
    {
      std::unordered_set<crypto::hash> res;
      for (const blobdata &blob: blobs)
      {
        transaction tx;
        crypto::hash id;
        if (parse_and_validate_tx_from_blob(blob, tx, id))
          res.insert(id);
      }
      return res;
    }
    // what a peer gets that asks for what it does not have
    std::unordered_set<crypto::hash> complement()
    {
      std::vector<blobdata> txs;
      EXPECT_TRUE(m_node.tx_pool.get_complement({}, txs));
      return hashes(txs);
    }
    // what all peers get again after a while
    std::unordered_set<crypto::hash> relayed()
    {
      std::vector<std::pair<crypto::hash, blobdata>> txs;
      EXPECT_TRUE(m_node.tx_pool.get_relayable_transactions(txs));
      std::unordered_set<crypto::hash> res;
      for (const auto &tx: txs)
        res.insert(tx.first);
      EXPECT_EQ(res.size(), txs.size());
      return res;
    }

    tx_verification_context add(const transaction &tx, bool kept_by_block = false, bool relayed = true, bool do_not_relay = false)
    {
      tx_verification_context tvc{};
      const blobdata blob = tx_to_blob(tx);
      transaction copy = tx;
      const bool added = m_node.tx_pool.add_tx(copy, get_transaction_hash(tx), blob, TX_WEIGHT, tvc, kept_by_block, relayed, do_not_relay, 1);
      EXPECT_EQ(added, !tvc.m_verifivation_failed);
      return tvc;
    }
    // what somebody hears who asks for changes of the pool: a user of this node, or anybody else
    struct news { ids added, removed; bool incremental = false; };
    news changes_since(time_t start, bool own_user) const
    {
      std::vector<std::pair<crypto::hash, tx_memory_pool::tx_details>> added;
      news res;
      std::vector<crypto::hash> remaining, removed;
      EXPECT_TRUE(m_node.tx_pool.get_pool_info(start, own_user, 100, added, remaining, removed, res.incremental));
      for (const auto &tx: added)
        res.added.insert(tx.first);
      res.added.insert(remaining.begin(), remaining.end());
      res.removed.insert(removed.begin(), removed.end());
      return res;
    }
    // Whether somebody hears of this transaction, which is in the pool: every way to ask has to give the same answer.
    bool hears_of(const transaction &tx, bool own_user)
    {
      const crypto::hash id = get_transaction_hash(tx);
      const crypto::key_image ki = boost::get<txin_to_key>(tx.vin.at(0)).k_image;
      EXPECT_TRUE(in_pool(id));
      std::vector<crypto::hash> all;
      m_node.tx_pool.get_transaction_hashes(all, own_user);
      const bool res = std::count(all.begin(), all.end(), id) != 0;
      std::vector<transaction> txs;
      m_node.tx_pool.get_transactions(txs, own_user);
      EXPECT_EQ(txs.size(), all.size());
      EXPECT_EQ(m_node.tx_pool.get_transactions_count(own_user), all.size());
      std::vector<tx_backlog_entry> backlog;
      m_node.tx_pool.get_transaction_backlog(backlog, own_user);
      EXPECT_EQ(backlog.size(), all.size());
      txpool_stats stats{};
      m_node.tx_pool.get_transaction_stats(stats, own_user);
      EXPECT_EQ(stats.txs_total, all.size());
      EXPECT_EQ(stats.bytes_total, all.size() * TX_WEIGHT);
      std::vector<std::pair<crypto::hash, tx_memory_pool::tx_details>> details;
      EXPECT_TRUE(m_node.tx_pool.get_transactions_info({&id, 1}, details, own_user));
      EXPECT_EQ(details.size(), res);
      std::vector<tx_info> infos;
      std::vector<spent_key_image_info> images;
      EXPECT_TRUE(m_node.tx_pool.get_transactions_and_spent_keys_info(infos, images, own_user));
      EXPECT_EQ(infos.size(), all.size());
      const std::string ki_text = epee::string_tools::pod_to_hex(ki);
      const auto of_tx = std::count_if(images.begin(), images.end(), [&](const spent_key_image_info &i) { return i.id_hash == ki_text; });
      EXPECT_EQ(of_tx, res);
      std::vector<bool> spent;
      EXPECT_TRUE(m_node.tx_pool.check_for_key_images({ki}, spent, own_user));
      EXPECT_EQ(spent, std::vector<bool>{res});
      EXPECT_EQ(changes_since(0, own_user).added.count(id), res);
      if (own_user)
        return res;
      EXPECT_EQ(complement().count(id), res);
      EXPECT_EQ(m_node.tx_pool.have_broadcasted_tx(id), res);
      std::vector<cryptonote::rpc::tx_in_pool> in_pool;
      cryptonote::rpc::key_images_with_tx_hashes images_with_hashes;
      EXPECT_TRUE(m_node.tx_pool.get_pool_for_rpc(in_pool, images_with_hashes));
      EXPECT_EQ(in_pool.size(), all.size());
      EXPECT_EQ(images_with_hashes.count(ki), res);
      return res;
    }
    bool others_hear_of(const transaction &tx)
    {
      EXPECT_TRUE(hears_of(tx, true));
      return hears_of(tx, false);
    }
    // it is sent: to public peers, or over an anonymity network
    bool pass_on(const transaction &tx, bool public_zone)
    {
      std::vector<bool> just_broadcasted;
      m_node.tx_pool.set_relayed({{get_transaction_hash(tx), tx_to_blob(tx)}}, just_broadcasted, public_zone);
      EXPECT_EQ(just_broadcasted.size(), 1);
      return just_broadcasted.at(0);
    }
    // a peer sends it: whether it is to be passed on
    bool from_peer(const crypto::hash &id, bool nobody_had_it = false)
    {
      std::vector<bool> just_broadcasted;
      const bool res = m_node.tx_pool.came_from_peer(id, just_broadcasted);
      EXPECT_EQ(just_broadcasted, std::vector<bool>{nobody_had_it});
      return res;
    }
    // Those who ask what is new since a time get no more than that if the pool has remembered it since then: one was added and one removed
    // before. That time is a second that nothing has happened in yet.
    time_t from_now_on()
    {
      const transaction tx = make_signed_tx();
      const crypto::hash id = get_transaction_hash(tx);
      EXPECT_TRUE(add(tx).m_added_to_pool);
      EXPECT_TRUE(m_node.blockchain.flush_txes_from_pool({id}));
      const time_t done = time(NULL);
      while (time(NULL) <= done)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
      return time(NULL);
    }
    ids next_block(bool others_ask = false)
    {
      block b;
      size_t weight;
      uint64_t fee, reward;
      EXPECT_TRUE(m_node.tx_pool.fill_block_template(b, 300000, 0, weight, fee, reward, m_version, m_db->chain.size(), !others_ask));
      return {b.tx_hashes.begin(), b.tx_hashes.end()};
    }
  };

  struct tx_pool_v5: public tx_pool { tx_pool_v5(): tx_pool(5) {} };
}

// When the daemon starts it looks through the pool, and what cannot get into a block leaves it. Whoever asks for the pool then gets all
// the others: a wallet takes a payment of its own for lost if the pool of its node does not have it.
TEST_F(tx_pool, after_a_start_everybody_hears_of_what_is_left)
{
  const ids left{by_itself(1), with_block(2), by_itself(3)};
  const crypto::hash too_big = by_itself(4), on_the_chain = by_itself(5);
  m_db->pool.at(too_big).meta.weight = 1000000;
  m_db->chain_txs.insert(on_the_chain);
  restart();
  EXPECT_FALSE(in_pool(too_big) || in_pool(on_the_chain) || is_spent(4) || is_spent(5));
  for (const time_t since: {time_t(0), time(NULL) - 60})
    for (const bool own_user: {true, false})
    {
      const news what = changes_since(since, own_user);
      EXPECT_FALSE(what.incremental);
      EXPECT_EQ(what.added, left);
      EXPECT_TRUE(what.removed.empty());
    }
}

// A peer drops whoever sends it a transaction that does not hold. So this node must not hand out
// what somebody has put into a block beside the chain, nor what the chain has spent meanwhile.
TEST_F(tx_pool, peers_only_get_what_holds)
{
  const crypto::hash good = by_itself(1), good_of_block = with_block(2);
  const crypto::hash bad = made_up(3), spent = by_itself(4), spent_of_block = with_block(5), other_chain = by_itself(6);
  restart();
  EXPECT_EQ(complement(), (ids{good, good_of_block, spent, spent_of_block, other_chain}));
  EXPECT_EQ(relayed(), (ids{good, good_of_block, spent, spent_of_block, other_chain}));

  // the chain has seen the outputs of two of them spent by others
  m_db->spent = {image(4), image(5)};
  EXPECT_EQ(complement(), (ids{good, good_of_block, other_chain}));
  EXPECT_EQ(relayed(), (ids{good, good_of_block, other_chain}));

  // and the block that one refers to has left it
  m_db->pool.at(other_chain).meta.max_used_block_height = 30;
  m_db->pool.at(other_chain).meta.max_used_block_id = m_db->chain[30];
  EXPECT_EQ(complement().count(other_chain), 1);
  m_db->chain[30] = m_db->chain[31] = crypto::cn_fast_hash("other", 5);
  EXPECT_EQ(complement(), (ids{good, good_of_block}));
  EXPECT_EQ(relayed(), (ids{good, good_of_block}));
  // This says nothing about later: with the next change of the chain it can hold again. (It would not
  // be looked at any more for a new block as long as the chain has the block at which it failed.)
  EXPECT_EQ(m_db->pool.at(other_chain).meta.last_failed_id, crypto::null_hash);
  EXPECT_EQ(m_db->pool.at(other_chain).meta.max_used_block_height, 30);
  // (the same with one that has never held)
  EXPECT_EQ(m_db->pool.at(bad).meta.last_failed_id, crypto::null_hash);
  const crypto::hash changed = m_db->chain[30];
  m_db->chain[30] = m_db->pool.at(other_chain).meta.max_used_block_id;
  EXPECT_EQ(complement(), (ids{good, good_of_block, other_chain}));
  EXPECT_EQ(relayed(), (ids{good, good_of_block, other_chain}));
  m_db->chain[30] = changed;
  // none of them is gone
  EXPECT_EQ(m_db->pool.size(), 6);
}

// After a change of the chain a transaction can refer to a block that has gone, and hold all the same.
TEST_F(tx_pool, what_holds_on_the_new_chain_as_well_is_still_handed_out)
{
  const uint64_t h = OUTPUTS_HEIGHT;
  const crypto::hash by_itself = put(make_signed_tx(), false, &h), of_block = put(make_signed_tx(), true, &h);
  const crypto::hash of_old_chain = put(make_signed_tx(), false, &h);
  restart();
  EXPECT_EQ(relayed(), (ids{by_itself, of_block, of_old_chain}));
  EXPECT_EQ(m_db->outputs_read, 0);

  // the new chain has two of the outputs, in another block
  m_db->chain[30] = m_db->chain[31] = crypto::cn_fast_hash("other", 5);
  m_db->outputs.pop_back();
  EXPECT_EQ(relayed(), (ids{by_itself, of_block}));
  // (once for each, and once more for the one that does not hold: whether it may later)
  EXPECT_EQ(m_db->outputs_read, 4);
  // that was put down
  EXPECT_EQ(complement(), (ids{by_itself, of_block}));
  EXPECT_EQ(m_db->outputs_read, 4);
  EXPECT_EQ(m_db->pool.at(of_block).meta.max_used_block_id, m_db->chain[30]);

  // once more, while no block needs them any longer
  m_db->chain[30] = m_db->chain[31] = crypto::cn_fast_hash("third", 5);
  m_db->pool.at(of_old_chain).meta.kept_by_block = true;
  m_node.tx_pool.release_block_txs({of_block, of_old_chain});
  ASSERT_TRUE(in_pool(of_block));
  EXPECT_FALSE(m_db->pool.at(of_block).meta.kept_by_block);
  EXPECT_FALSE(in_pool(of_old_chain));
}

// A transaction that did not hold when a block beside the chain brought it may do so later: when the
// chain has the output that it spends, for example. It must not be kept back for ever.
TEST_F(tx_pool, what_did_not_hold_when_it_came_is_looked_at_again)
{
  const crypto::hash good = put(make_signed_tx(), true, NULL), other = put(make_signed_tx(), true, NULL);
  const crypto::hash later = put(make_signed_tx(), true, NULL), bad = made_up(1);
  const output_data_t output = m_db->outputs.back();
  m_db->outputs.pop_back();
  // (this one was not good enough for the last block that was made)
  m_db->pool.at(other).meta.last_failed_height = CHAIN_HEIGHT - 1;
  m_db->pool.at(other).meta.last_failed_id = m_db->chain.back();
  restart();
  // it is not looked at for every peer that asks, but when it is time to pass it on again
  EXPECT_TRUE(complement().empty());
  EXPECT_EQ(m_db->outputs_read, 0);
  EXPECT_EQ(relayed(), (ids{good, other}));
  EXPECT_EQ(complement(), (ids{good, other}));
  EXPECT_TRUE(m_db->pool.at(good).meta.kept_by_block);

  new_block();
  m_db->outputs.push_back(output);
  EXPECT_EQ(relayed(), (ids{good, other, later}));
  EXPECT_EQ(complement(), (ids{good, other, later}));
  // that it did not hold before was not put down
  EXPECT_EQ(m_db->pool.at(later).meta.last_failed_id, crypto::null_hash);

  // the same when no block needs it any more
  const crypto::hash last = put(make_signed_tx(), true, NULL);
  restart();
  m_node.tx_pool.release_block_txs({later, last, bad});
  ASSERT_TRUE(in_pool(later));
  EXPECT_FALSE(m_db->pool.at(later).meta.kept_by_block);
  ASSERT_TRUE(in_pool(last));
  EXPECT_FALSE(m_db->pool.at(last).meta.kept_by_block);
  EXPECT_FALSE(in_pool(bad));
}

// To check the signatures is most of the work, and there can be very many made-up transactions, all of
// them at once when a checkpoint becomes final. So there is only little time for them.
TEST_F(tx_pool, second_looks_do_not_take_long)
{
  std::vector<crypto::hash> txs;
  for (size_t i = 0; i < 8; ++i)
    txs.push_back(put(make_signed_tx(), true, NULL));
  restart();
  m_db->reading_takes = std::chrono::milliseconds(40);
  std::unordered_set<crypto::hash> good = relayed();
  EXPECT_GE(good.size(), 1);
  EXPECT_LE(good.size(), 3);
  EXPECT_LE(m_db->outputs_read, 3);
  // each time there are some more of them
  while (good.size() < txs.size())
  {
    const size_t before = good.size();
    good = relayed();
    ASSERT_GT(good.size(), before);
  }

  txs.clear();
  for (size_t i = 0; i < 8; ++i)
    txs.push_back(put(make_signed_tx(), true, NULL));
  restart();
  m_node.tx_pool.release_block_txs(txs);
  const size_t left = std::count_if(txs.begin(), txs.end(), [this](const crypto::hash &id) { return in_pool(id); });
  EXPECT_GE(left, 1);
  EXPECT_LE(left, 3);
}

// Nor can made-up ones keep the good one from its turn.
TEST_F(tx_pool, everyone_gets_a_second_look_in_the_end)
{
  for (size_t i = 0; i < 3; ++i)
    put(make_signed_tx(), true, NULL);
  // the good one is the last one that the database names
  crypto::hash good;
  m_db->for_all_txpool_txes([&good](const crypto::hash &id, const txpool_tx_meta_t&, const blobdata_ref*) { good = id; return true; });
  for (const auto &tx: m_db->pool)
    if (tx.first != good)
    {
      transaction t;
      ASSERT_TRUE(parse_and_validate_tx_from_blob(tx.second.blob, t));
      m_db->outputs[boost::get<txin_to_key>(t.vin[0]).key_offsets[0]].pubkey = crypto::public_key{};
    }
  restart();
  m_db->reading_takes = std::chrono::milliseconds(60);
  // (there is time for two of them, and which ones is a matter of chance)
  ids res;
  for (size_t i = 0; i < 40 && res.empty(); ++i)
  {
    new_block();
    res = relayed();
  }
  EXPECT_EQ(res, (ids{good}));
}

// what becomes of the transactions of a block that is not there any more
TEST_F(tx_pool, transactions_that_no_block_needs_any_more)
{
  const crypto::hash good = with_block(1), bad = made_up(2), cheap = with_block(3, 1), spent = with_block(4);
  const crypto::hash second = with_block(5), first = by_itself(5);
  const crypto::hash of_other_block = made_up(6), of_other_block_good = with_block(7), own = by_itself(8, 1);
  const crypto::hash beside_made_up = with_block(9), made_up_beside = made_up(9);
  m_db->spent = {image(4)};
  restart();
  ASSERT_EQ(m_db->pool.size(), 11);
  const crypto::hash unknown = crypto::cn_fast_hash("unknown", 7);

  m_node.tx_pool.release_block_txs({good, bad, cheap, spent, second, own, beside_made_up, unknown});
  // the pool would take this one if it came now: it stays, as if it had
  ASSERT_TRUE(in_pool(good));
  EXPECT_FALSE(m_db->pool.at(good).meta.kept_by_block);
  EXPECT_TRUE(is_spent(1));
  // made up, not worth its fee, spent on the chain, and spent by one that came by itself
  EXPECT_FALSE(in_pool(bad));
  EXPECT_FALSE(is_spent(2));
  EXPECT_FALSE(in_pool(cheap));
  EXPECT_FALSE(is_spent(3));
  EXPECT_FALSE(in_pool(spent));
  EXPECT_FALSE(is_spent(4));
  EXPECT_FALSE(in_pool(second));
  EXPECT_TRUE(is_spent(5));
  // these were not to be touched (one of them pays less than what would be asked for now)
  EXPECT_TRUE(in_pool(first));
  EXPECT_FALSE(m_db->pool.at(first).meta.kept_by_block);
  EXPECT_TRUE(in_pool(own));
  EXPECT_TRUE(in_pool(of_other_block));
  EXPECT_TRUE(m_db->pool.at(of_other_block).meta.kept_by_block);
  EXPECT_TRUE(in_pool(of_other_block_good));
  EXPECT_TRUE(m_db->pool.at(of_other_block_good).meta.kept_by_block);
  // nor does one that somebody has made up get in the way
  ASSERT_TRUE(in_pool(beside_made_up));
  EXPECT_FALSE(m_db->pool.at(beside_made_up).meta.kept_by_block);
  EXPECT_TRUE(in_pool(made_up_beside));
  // the pool that a restarted node reads is a proper one
  restart();
  EXPECT_EQ(m_db->pool.size(), 7);
}

// One that was in the pool for too long can come with a block, but that is no way to stay.
TEST_F(tx_pool, a_transaction_that_timed_out_only_comes_back_for_a_block)
{
  const crypto::hash id = by_itself(1), other = by_itself(2);
  m_db->pool.at(id).meta.receive_time -= CRYPTONOTE_MEMPOOL_TX_LIVETIME;
  restart();
  pool_db::entry tx = m_db->pool.at(id);
  m_node.tx_pool.on_idle();
  EXPECT_FALSE(in_pool(id));
  EXPECT_TRUE(in_pool(other));
  // (a peer that still has it is not blamed)
  transaction again;
  ASSERT_TRUE(parse_and_validate_tx_from_blob(tx.blob, again));
  const tx_verification_context tvc = add(again);
  EXPECT_TRUE(tvc.m_verifivation_failed && tvc.m_no_drop_offense);
  EXPECT_FALSE(tvc.m_fee_too_low || tvc.m_double_spend || tvc.m_invalid_input);

  tx.meta.receive_time = time(NULL);
  tx.meta.kept_by_block = true;
  m_db->pool.emplace(id, tx);
  m_db->pool.at(other).meta.kept_by_block = true;
  m_node.tx_pool.release_block_txs({id, other});
  EXPECT_FALSE(in_pool(id));
  EXPECT_TRUE(in_pool(other));
}

// While a block needs its transactions the pool may hold more than its limit. After that it may not.
TEST_F(tx_pool, transactions_of_a_block_count_for_the_limit_afterwards)
{
  const crypto::hash a = with_block(1, 5 * HIGH_FEE), b = with_block(2, 4 * HIGH_FEE), c = with_block(3, 3 * HIGH_FEE);
  const crypto::hash named = by_itself(4);
  ASSERT_TRUE(m_node.tx_pool.init(2 * TX_WEIGHT));
  EXPECT_EQ(m_db->pool.size(), 4);
  // (the block can name one that the pool has already, and it is not marked)
  const transaction bad = make_tx(5);
  EXPECT_TRUE(add(bad, true).m_added_to_pool);
  EXPECT_EQ(m_db->pool.size(), 5);
  EXPECT_TRUE(in_pool(named));
  // (this looks at the limit, whether there is something to let go of or not)
  m_node.tx_pool.release_block_txs({});
  EXPECT_EQ(m_db->pool.size(), 4);
  EXPECT_FALSE(in_pool(named));
  m_node.tx_pool.release_block_txs({a, b, c, get_transaction_hash(bad)});
  EXPECT_FALSE(in_pool(get_transaction_hash(bad)));
  EXPECT_TRUE(in_pool(a));
  EXPECT_TRUE(in_pool(b));
  EXPECT_FALSE(in_pool(c));
}

// Whoever makes a block can put a transaction with the key image of somebody else's payment into it.
TEST_F(tx_pool, a_made_up_transaction_keeps_nobody_out)
{
  made_up(1);
  with_block(2);
  by_itself(3);
  restart();
  // nor does a wallet hear that its output is spent
  EXPECT_FALSE(is_spent(1));
  EXPECT_TRUE(is_spent(2));
  EXPECT_TRUE(is_spent(3));
  // (whoever asks for it often does not make the node check its signatures each time)
  EXPECT_EQ(m_db->outputs_read, 0);
  // (these have no signatures: what matters is how far they get)
  tx_verification_context tvc = add(make_tx(1));
  EXPECT_FALSE(tvc.m_double_spend);
  EXPECT_TRUE(tvc.m_invalid_input);
  for (uint64_t spends: {2, 3})
  {
    tvc = add(make_tx(spends));
    EXPECT_TRUE(tvc.m_double_spend);
    EXPECT_FALSE(tvc.m_invalid_input);
    EXPECT_TRUE(tvc.m_no_drop_offense);
  }
  EXPECT_EQ(m_db->pool.size(), 3);
  // with a block they get in all the same
  tvc = add(make_tx(1), true);
  EXPECT_TRUE(tvc.m_added_to_pool);
  EXPECT_EQ(m_db->pool.size(), 4);
  EXPECT_FALSE(is_spent(1));
  // one that is not made up counts among them
  with_block(1);
  restart();
  EXPECT_TRUE(is_spent(1));
}

// A peer that sends a transaction that does not hold is dropped, but not when it is this node that
// cannot tell.
TEST_F(tx_pool, nobody_is_blamed_when_the_database_cannot_be_read)
{
  const transaction tx = make_signed_tx();
  m_db->chain_can_be_read = false;
  for (const bool kept_by_block: {false, true})
  {
    const tx_verification_context tvc = add(tx, kept_by_block);
    EXPECT_TRUE(tvc.m_verifivation_failed);
    EXPECT_TRUE(tvc.m_no_drop_offense);
    EXPECT_FALSE(tvc.m_added_to_pool);
  }
  EXPECT_TRUE(m_db->pool.empty());
  // it is taken as soon as the database can be read again
  m_db->chain_can_be_read = true;
  EXPECT_TRUE(add(tx).m_added_to_pool);
  EXPECT_EQ(m_db->pool.size(), 1);

  // the same with one of a block that does not hold, while another one that spends the same output is there
  transaction second = tx;
  second.unlock_time = 1;
  second.invalidate_hashes();
  m_db->pool_can_be_read = false;
  tx_verification_context tvc;
  for (const bool kept_by_block: {false, true})
  {
    tvc = add(second, kept_by_block);
    EXPECT_TRUE(tvc.m_verifivation_failed);
    EXPECT_TRUE(tvc.m_no_drop_offense);
    EXPECT_FALSE(tvc.m_double_spend);
    EXPECT_FALSE(tvc.m_added_to_pool);
  }
  m_db->pool_can_be_read = true;
  EXPECT_EQ(m_db->pool.size(), 1);
  EXPECT_TRUE(add(second, true).m_added_to_pool);
  EXPECT_EQ(m_db->pool.size(), 2);
  EXPECT_TRUE(m_db->pool.at(get_transaction_hash(second)).meta.double_spend_seen);
}

// When the last blocks make way for others, the outputs of transactions that the new blocks have as well can get other places in
// the chain. A payment that names the old places does not hold any more. Its sender has to make it once more, and the pool must
// not refuse that one as a double spend for as long as the first one is there.
TEST_F(tx_pool, a_payment_that_does_not_hold_any_more_makes_way)
{
  const uint64_t other = m_db->outputs.size(), place = other + 1;
  make_signed_tx();             // (the output of somebody else)
  const transaction first = make_signed_tx();
  const crypto::hash first_id = get_transaction_hash(first);
  const crypto::key_image &ki = boost::get<txin_to_key>(first.vin[0]).k_image;
  EXPECT_TRUE(add(first).m_added_to_pool);
  EXPECT_TRUE(is_spent(ki));

  // while it holds, another one with the same output is a double spend
  tx_verification_context tvc = add(spend_again({place}));
  EXPECT_TRUE(tvc.m_double_spend);
  EXPECT_TRUE(tvc.m_no_drop_offense);
  EXPECT_TRUE(in_pool(first_id));

  // A chain on which the output is where it was: it still holds. (What has been put down about it in between does not count.)
  other_blocks(OUTPUTS_HEIGHT, "second");
  m_db->pool.at(first_id).meta.last_failed_height = 5;
  m_db->pool.at(first_id).meta.last_failed_id = m_db->chain[5];
  EXPECT_TRUE(is_spent(ki));
  EXPECT_TRUE(add(spend_again({place})).m_double_spend);
  // (nor does it matter that this chain is shorter)
  m_db->pool.at(first_id).meta.max_used_block_height = CHAIN_HEIGHT + 1;
  EXPECT_TRUE(is_spent(ki));
  EXPECT_TRUE(add(spend_again({place})).m_double_spend);
  EXPECT_TRUE(in_pool(first_id));

  // one on which it is somewhere else
  std::swap(m_db->outputs[other], m_db->outputs[place]);
  other_blocks(OUTPUTS_HEIGHT, "third");
  EXPECT_FALSE(is_spent(ki));
  const transaction of_other = spend_again({place});
  EXPECT_TRUE(add(of_other).m_added_to_pool);
  // (one that does not hold either changes nothing)
  transaction bad = spend_again({other});
  bad.signatures[0][0] = crypto::signature{};
  tvc = add(bad);
  EXPECT_FALSE(tvc.m_double_spend);
  EXPECT_TRUE(tvc.m_invalid_input);
  EXPECT_TRUE(in_pool(first_id));
  EXPECT_FALSE(has_left(first_id));

  const transaction second = spend_again({other});
  const crypto::hash second_id = get_transaction_hash(second);
  tvc = add(second);
  EXPECT_FALSE(tvc.m_double_spend);
  EXPECT_TRUE(tvc.m_added_to_pool);
  EXPECT_TRUE(in_pool(second_id));
  EXPECT_TRUE(is_spent(ki));
  // the first one has gone, and the wallet that has made it hears of that
  EXPECT_FALSE(in_pool(first_id));
  EXPECT_TRUE(has_left(first_id));
  EXPECT_FALSE(has_left(second_id));
  EXPECT_EQ(complement(), (ids{second_id, get_transaction_hash(of_other)}));
  EXPECT_EQ(m_db->pool.size(), 2);
  // what is left is a proper pool, also for a node that starts with it
  restart();
  EXPECT_TRUE(is_spent(ki));

  // a peer that has the old chain still passes the first one on, and does nothing wrong
  tvc = add(first);
  EXPECT_TRUE(tvc.m_double_spend);
  EXPECT_TRUE(tvc.m_no_drop_offense);
  EXPECT_TRUE(in_pool(second_id));

  // and if that chain comes back, it is the other way round
  std::swap(m_db->outputs[other], m_db->outputs[place]);
  other_blocks(OUTPUTS_HEIGHT, "second");
  EXPECT_FALSE(is_spent(ki));
  EXPECT_TRUE(add(first).m_added_to_pool);
  EXPECT_TRUE(in_pool(first_id));
  EXPECT_FALSE(in_pool(second_id));
  EXPECT_TRUE(is_spent(ki));
  EXPECT_EQ(complement(), (ids{first_id}));
  restart();
}

// A payment can be in the pool while the node goes over to a shorter branch, on which one of its ring members is still locked.
// It is no good for the next block there, but it is once that branch has grown: then it has to be looked at again.
TEST_F(tx_pool, a_payment_that_waits_for_a_locked_ring_member_gets_into_a_block_later)
{
  const uint64_t outputs = 20, unlock = CHAIN_HEIGHT;     // (free on this chain, of CHAIN_HEIGHT blocks)
  const transaction tx = make_signed_tx({1}, outputs, unlock);
  const crypto::hash id = get_transaction_hash(tx);
  ASSERT_TRUE(add(tx).m_added_to_pool);
  EXPECT_EQ(next_block(), ids{id});

  // the branch that the node goes over to has two blocks less
  m_db->chain.resize(CHAIN_HEIGHT - 2);
  ASSERT_TRUE(m_node.tx_pool.on_blockchain_dec(m_db->chain.size(), m_db->chain.back()));
  EXPECT_TRUE(next_block().empty());
  const txpool_tx_meta_t &meta = m_db->pool.at(id).meta;
  EXPECT_EQ(meta.last_failed_height, CHAIN_HEIGHT - 3);
  EXPECT_EQ(meta.last_failed_id, m_db->chain.back());
  EXPECT_TRUE(meta.failure_for_top_only);
  // (it is not looked at again while the chain is the same)
  size_t before = m_db->outputs_read;
  EXPECT_TRUE(next_block().empty());
  EXPECT_EQ(m_db->outputs_read, before);

  // a block later the output is still locked, and two blocks later it is free
  new_block();
  EXPECT_TRUE(next_block().empty());
  EXPECT_GT(m_db->outputs_read, before);
  EXPECT_EQ(meta.last_failed_height, CHAIN_HEIGHT - 2);
  new_block();
  EXPECT_EQ(next_block(), ids{id});
  EXPECT_TRUE(in_pool(id));
  EXPECT_EQ(next_block(), ids{id});
}

// Whatever else makes a payment fail stands while the chain has the block at which it failed: its signatures are not checked again
// for every block.
TEST_F(tx_pool, a_payment_that_does_not_hold_is_not_looked_at_for_every_block)
{
  // one with a wrong signature, and one like it whose output is locked for one block more
  const uint64_t h = 20;
  transaction bad = make_signed_tx(h), locked = make_signed_tx(h, CHAIN_HEIGHT + 1);
  for (transaction *tx: {&bad, &locked})
  {
    tx->signatures[0][0] = crypto::signature{};
    tx->invalidate_hashes();
  }
  const crypto::hash bad_id = put(bad, false, &h), locked_id = put(locked, false, &h);
  restart();
  EXPECT_TRUE(next_block().empty());
  const txpool_tx_meta_t &of_bad = m_db->pool.at(bad_id).meta, &of_locked = m_db->pool.at(locked_id).meta;
  EXPECT_EQ(of_bad.last_failed_height, CHAIN_HEIGHT - 1);
  EXPECT_FALSE(of_bad.failure_for_top_only);
  EXPECT_EQ(of_locked.last_failed_height, CHAIN_HEIGHT - 1);
  EXPECT_TRUE(of_locked.failure_for_top_only);

  // the second one is looked at once more, when its output is free
  new_block();
  EXPECT_TRUE(next_block().empty());
  EXPECT_EQ(of_bad.last_failed_height, CHAIN_HEIGHT - 1);
  EXPECT_EQ(of_locked.last_failed_height, CHAIN_HEIGHT);
  EXPECT_FALSE(of_locked.failure_for_top_only);
  const size_t before = m_db->outputs_read;
  for (size_t i = 0; i < 3; ++i)
  {
    new_block();
    EXPECT_TRUE(next_block().empty());
  }
  EXPECT_EQ(m_db->outputs_read, before);
  EXPECT_TRUE(in_pool(bad_id));
  EXPECT_TRUE(in_pool(locked_id));
}

// The new payment can take the place of several, and some of them can be of a block that still needs them.
TEST_F(tx_pool, what_a_block_brought_does_not_make_way)
{
  for (size_t i = 0; i < 4; ++i)
    make_signed_tx();
  const transaction first = spend_again({0, 1}), second = spend_again({2}), of_block = spend_again({2, 3});
  EXPECT_TRUE(add(first).m_added_to_pool);
  EXPECT_TRUE(add(second).m_added_to_pool);
  EXPECT_TRUE(add(of_block, true).m_added_to_pool);
  const auto is_there = [this](const transaction &tx) { return in_pool(get_transaction_hash(tx)); };

  // all of the outputs move by one
  std::rotate(m_db->outputs.begin(), m_db->outputs.begin() + 3, m_db->outputs.begin() + 4);
  other_blocks(OUTPUTS_HEIGHT, "second");
  EXPECT_FALSE(is_spent(boost::get<txin_to_key>(of_block.vin[1]).k_image));

  // The one that a block needs can spend the same as one that has come by itself, as always.
  const transaction with_block = spend_again({2, 3});       // (what `first` and `second` have spent)
  EXPECT_TRUE(add(with_block, true).m_added_to_pool);
  EXPECT_TRUE(is_there(first));
  EXPECT_TRUE(is_there(second));
  EXPECT_TRUE(is_there(of_block));
  // When no block needs them any more, the one that holds stays, and takes the place of the others.
  m_node.tx_pool.release_block_txs({get_transaction_hash(with_block)});
  ASSERT_TRUE(is_there(with_block));
  EXPECT_FALSE(m_db->pool.at(get_transaction_hash(with_block)).meta.kept_by_block);
  EXPECT_FALSE(is_there(first));
  EXPECT_FALSE(is_there(second));
  EXPECT_TRUE(is_there(of_block));
  m_node.tx_pool.release_block_txs({get_transaction_hash(of_block)});
  EXPECT_FALSE(is_there(of_block));
  EXPECT_TRUE(is_there(with_block));
  EXPECT_EQ(m_db->pool.size(), 1);
  restart();

  // one that comes by itself does not push out what a block needs either
  std::rotate(m_db->outputs.begin(), m_db->outputs.begin() + 3, m_db->outputs.begin() + 4);
  other_blocks(OUTPUTS_HEIGHT, "third");
  m_db->pool.at(get_transaction_hash(with_block)).meta.kept_by_block = true;
  const transaction last = spend_again({3});
  EXPECT_TRUE(add(last).m_added_to_pool);
  EXPECT_TRUE(is_there(with_block));
  restart();
  m_node.tx_pool.release_block_txs({get_transaction_hash(with_block)});
  EXPECT_FALSE(is_there(with_block));
  EXPECT_TRUE(is_there(last));
}

// If its sender makes no other one, the pool has to find out by itself. Until then the sender's wallet waits, and does not use
// the money again.
TEST_F(tx_pool, a_payment_that_can_never_hold_again_leaves_the_pool)
{
  const uint64_t old = 5;
  for (size_t i = 0; i < 3; ++i)
    make_signed_tx();
  make_signed_tx(old);
  // three with outputs of the last blocks, one of them came with a block. And one with an old output
  const transaction dead = spend_again({0}), holds = spend_again({1}), of_block = spend_again({2}), old_one = spend_again({3});
  const crypto::hash holds_id = get_transaction_hash(holds);
  EXPECT_TRUE(add(dead).m_added_to_pool);
  EXPECT_TRUE(add(holds).m_added_to_pool);
  EXPECT_TRUE(add(of_block, true).m_added_to_pool);
  EXPECT_TRUE(add(old_one).m_added_to_pool);
  const auto is_there = [this](const transaction &tx) { return in_pool(get_transaction_hash(tx)); };
  const auto all_there = [&]() { return is_there(dead) && is_there(holds) && is_there(of_block) && is_there(old_one); };

  // nothing is looked at while the chain is the same
  size_t before = m_db->outputs_read;
  m_node.tx_pool.remove_dead_transactions();
  EXPECT_EQ(m_db->outputs_read, before);
  EXPECT_TRUE(all_there());

  // two of the outputs are other ones on the new chain
  const std::vector<output_data_t> were = m_db->outputs;
  make_signed_tx();
  make_signed_tx();
  m_db->outputs[0] = m_db->outputs[4];
  m_db->outputs[2] = m_db->outputs[5];
  m_db->outputs.resize(4);
  other_blocks(OUTPUTS_HEIGHT, "second");
  // For as long as the old blocks can come back, that is not the end. Somebody who has them could put the payment into a block
  // on top of them.
  m_node.tx_pool.remove_dead_transactions();
  EXPECT_TRUE(all_there());
  while (m_db->chain.size() < OUTPUTS_HEIGHT + 10)
    new_block();
  m_node.tx_pool.remove_dead_transactions();
  EXPECT_TRUE(all_there());
  EXPECT_NE(m_db->pool.at(holds_id).meta.max_used_block_id, m_db->chain[OUTPUTS_HEIGHT]);

  new_block();
  EXPECT_FALSE(has_left(get_transaction_hash(dead)));
  m_node.tx_pool.on_idle();
  EXPECT_FALSE(is_there(dead));
  EXPECT_TRUE(has_left(get_transaction_hash(dead)));
  EXPECT_TRUE(is_there(holds));
  EXPECT_TRUE(is_there(of_block));
  EXPECT_TRUE(is_there(old_one));
  // what has been found out about the other one is put down: it is not looked at again
  EXPECT_EQ(m_db->pool.at(holds_id).meta.max_used_block_id, m_db->chain[OUTPUTS_HEIGHT]);
  before = m_db->outputs_read;
  new_block();
  m_node.tx_pool.remove_dead_transactions();
  EXPECT_EQ(m_db->outputs_read, before);
  restart();
}

// Its signatures can hold again although it was no good for a block in between. Then blocks can have it again.
TEST_F(tx_pool, what_was_put_down_for_another_chain_does_not_last)
{
  const transaction tx = make_signed_tx();
  const crypto::hash id = get_transaction_hash(tx);
  EXPECT_TRUE(add(tx).m_added_to_pool);
  other_blocks(OUTPUTS_HEIGHT, "second");
  txpool_tx_meta_t &meta = m_db->pool.at(id).meta;
  meta.last_failed_height = OUTPUTS_HEIGHT - 1;
  meta.last_failed_id = m_db->chain[OUTPUTS_HEIGHT - 1];
  meta.max_used_block_height = 1000;
  while (m_db->chain.size() <= OUTPUTS_HEIGHT + 10)
    new_block();
  EXPECT_TRUE(complement().empty());
  m_node.tx_pool.remove_dead_transactions();
  ASSERT_TRUE(in_pool(id));
  EXPECT_EQ(meta.last_failed_id, crypto::null_hash);
  EXPECT_EQ(meta.max_used_block_height, OUTPUTS_HEIGHT);
  EXPECT_EQ(meta.max_used_block_id, m_db->chain[OUTPUTS_HEIGHT]);
  EXPECT_EQ(complement(), (ids{id}));

  // the same for one that came with a block that is not needed any more
  other_blocks(OUTPUTS_HEIGHT, "third");
  meta.last_failed_height = OUTPUTS_HEIGHT - 1;
  meta.last_failed_id = m_db->chain[OUTPUTS_HEIGHT - 1];
  meta.max_used_block_height = 1000;
  meta.kept_by_block = true;
  m_node.tx_pool.release_block_txs({id});
  ASSERT_TRUE(in_pool(id));
  EXPECT_FALSE(meta.kept_by_block);
  EXPECT_EQ(meta.max_used_block_id, m_db->chain[OUTPUTS_HEIGHT]);
}

// Any call of the database can fail meanwhile. That is nobody's fault, and says nothing about a payment.
TEST_F(tx_pool, nothing_goes_wrong_if_the_database_fails_while_a_payment_makes_way)
{
  for (size_t i = 0; i < 5; ++i)
    make_signed_tx();
  for (const bool for_another: {true, false})       // (or because it can never hold again)
    for (size_t number = 1; ; ++number)
    {
      SCOPED_TRACE(testing::Message() << (for_another ? "for another one" : "for good") << ", call " << number);
      m_db->pool.clear();
      m_db->chain.resize(CHAIN_HEIGHT);
      other_blocks(OUTPUTS_HEIGHT, "first" + std::to_string(number));
      restart();
      const transaction dead = spend_again({0}), holds = spend_again({2}), second_dead = spend_again({3});
      EXPECT_TRUE(add(dead).m_added_to_pool);
      EXPECT_TRUE(add(holds).m_added_to_pool);
      EXPECT_TRUE(add(second_dead).m_added_to_pool);
      std::swap(m_db->outputs[0], m_db->outputs[1]);
      std::swap(m_db->outputs[3], m_db->outputs[4]);
      other_blocks(OUTPUTS_HEIGHT, "second" + std::to_string(number));
      const transaction another = spend_again({1});
      while (!for_another && m_db->chain.size() <= OUTPUTS_HEIGHT + 10)
        new_block();
      const crypto::hash dead_id = get_transaction_hash(dead), holds_id = get_transaction_hash(holds), another_id = get_transaction_hash(another);
      const crypto::hash second_dead_id = get_transaction_hash(second_dead);

      const auto work = [&]() {
        tx_verification_context tvc{};
        if (for_another)
          tvc = add(another);
        else
          m_node.tx_pool.remove_dead_transactions();
        return tvc;
      };
      m_db->fails_in = number;
      tx_verification_context tvc{};
      try { tvc = work(); }
      catch (const DB_ERROR&) { EXPECT_FALSE(for_another); }
      const bool failed = !m_db->fails_in;
      m_db->fails_in = 0;
      EXPECT_FALSE(tvc.m_double_spend);
      EXPECT_FALSE(tvc.m_invalid_input);
      EXPECT_EQ(tvc.m_no_drop_offense, tvc.m_verifivation_failed);
      EXPECT_TRUE(in_pool(holds_id));
      EXPECT_EQ(tvc.m_added_to_pool, in_pool(another_id));
      EXPECT_TRUE(is_spent(boost::get<txin_to_key>(holds.vin[0]).k_image));
      // what wallets hear is what the database holds
      for (const crypto::hash &id: {dead_id, second_dead_id, holds_id})
        EXPECT_EQ(has_left(id), !in_pool(id));

      if (!tvc.m_added_to_pool)
        tvc = work();
      EXPECT_EQ(tvc.m_added_to_pool, for_another);
      EXPECT_FALSE(in_pool(dead_id));
      EXPECT_TRUE(in_pool(holds_id));
      EXPECT_EQ(in_pool(second_dead_id), for_another);
      EXPECT_EQ(m_db->pool.size(), for_another ? 3 : 1);
      if (!for_another)
      {
        EXPECT_EQ(m_db->pool.at(holds_id).meta.max_used_block_id, m_db->chain[OUTPUTS_HEIGHT]);
      }
      restart();
      ASSERT_FALSE(HasFailure());
      if (!failed)
      {
        EXPECT_GT(number, 10);
        break;
      }
    }
}

// The pool is locked meanwhile, and after a change of the chain there can be many of them.
TEST_F(tx_pool, dead_payments_are_not_looked_for_for_long)
{
  std::vector<crypto::hash> txs;
  const uint64_t h = OUTPUTS_HEIGHT;
  for (size_t i = 0; i < 8; ++i)
    txs.push_back(put(make_signed_tx(), false, &h));
  restart();
  for (output_data_t &output: m_db->outputs)
    output.pubkey = crypto::public_key{};
  other_blocks(OUTPUTS_HEIGHT, "second");
  while (m_db->chain.size() <= OUTPUTS_HEIGHT + 10)
    new_block();
  m_db->reading_takes = std::chrono::milliseconds(20);
  for (size_t left = txs.size(); left; left = m_db->pool.size())
  {
    m_node.tx_pool.remove_dead_transactions();
    ASSERT_LT(m_db->pool.size(), left);
    ASSERT_LE(left, m_db->pool.size() + 3);
  }

  // Those that may hold elsewhere cannot keep the others from their turn.
  m_db->reading_takes = std::chrono::milliseconds(60);
  const crypto::hash last = put(make_signed_tx(), false, &h);
  m_db->outputs.back().pubkey = crypto::public_key{};
  for (size_t i = 0; i < 4; ++i)
  {
    const uint64_t newer = m_db->chain.size() - 2;
    put(make_signed_tx(newer), false, &newer);
  }
  restart();
  other_blocks(OUTPUTS_HEIGHT, "third");
  for (size_t i = 0; i < 60 && in_pool(last); ++i)
    m_node.tx_pool.remove_dead_transactions();
  EXPECT_FALSE(in_pool(last));
  EXPECT_EQ(m_db->pool.size(), 4);
}

// The chain of the peer that passes a payment on can end with other blocks than this node's, or have some more. In Rapd a
// ring can have outputs of the newest block, so the payment does not hold here for a while. The peer must not be dropped
// for that: a node that lacks the newest block would lose every peer that has it.
TEST_F(tx_pool, a_payment_that_can_hold_elsewhere_is_no_offence)
{
  const auto is_offence = [this](const transaction &tx) {
    const size_t before = m_db->pool.size();
    const tx_verification_context tvc = add(tx);
    EXPECT_TRUE(tvc.m_verifivation_failed);
    EXPECT_TRUE(tvc.m_invalid_input);
    EXPECT_EQ(m_db->pool.size(), before);
    return !tvc.m_no_drop_offense;
  };
  const auto spoilt = [](transaction tx) {
    tx.signatures[0][0] = crypto::signature{};
    tx.invalidate_hashes();
    return tx;
  };

  // The block with its output is still on the way. (The second time the pool remembers that it does not hold.)
  const transaction early = make_signed_tx();
  const output_data_t output = m_db->outputs.back();
  m_db->outputs.pop_back();
  EXPECT_FALSE(is_offence(early));
  EXPECT_FALSE(is_offence(early));
  m_db->outputs.push_back(output);
  new_block();
  EXPECT_TRUE(add(early).m_added_to_pool);

  // each of the last ten blocks can be another one elsewhere, and then its outputs are others
  const uint64_t height = m_db->chain.size(), old = 5;
  EXPECT_FALSE(is_offence(spoilt(make_signed_tx(height - 1))));
  EXPECT_FALSE(is_offence(spoilt(make_signed_tx(height - 10))));
  EXPECT_TRUE(is_offence(spoilt(make_signed_tx(height - 11))));
  EXPECT_TRUE(is_offence(spoilt(make_signed_tx(old))));

  // an output that is locked here is free where the chain has some more blocks
  EXPECT_TRUE(add(make_signed_tx(old, height)).m_added_to_pool);
  EXPECT_FALSE(is_offence(make_signed_tx(old, height + 1)));
  EXPECT_FALSE(is_offence(make_signed_tx(old, height + 10)));
  EXPECT_TRUE(is_offence(make_signed_tx(old, height + 11)));
  const uint64_t now = time(NULL);
  EXPECT_FALSE(is_offence(make_signed_tx(old, now + 600)));
  EXPECT_TRUE(is_offence(make_signed_tx(old, now + 3600)));

  // one such input is enough
  transaction two = spoilt(make_signed_tx(old));
  two.vin.push_back(make_signed_tx(height - 1).vin[0]);
  two.signatures.push_back(two.signatures[0]);
  EXPECT_FALSE(is_offence(two));

  // with a block it is taken all the same, and nobody is asked about offences
  const tx_verification_context tvc = add(spoilt(make_signed_tx(height - 1)), true);
  EXPECT_TRUE(tvc.m_added_to_pool);
  EXPECT_FALSE(tvc.m_no_drop_offense);
}

// Whether a payment holds is remembered until the next block. Somebody can send made-up ones without end, and does not lose
// the connection for those that may hold elsewhere.
TEST_F(tx_pool, made_up_payments_do_not_fill_the_memory)
{
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2, 33)
  const auto send = [this](size_t number) {
    for (size_t i = 0; i < number; ++i)
    {
      transaction tx = make_tx(i);
      boost::get<txin_to_key>(tx.vin[0]).key_offsets[0] = 1000000;      // (an output that this chain does not have)
      const tx_verification_context tvc = add(tx);
      ASSERT_TRUE(tvc.m_verifivation_failed && tvc.m_invalid_input && tvc.m_no_drop_offense);
    }
  };
  send(10000);
  const size_t before = mallinfo2().uordblks;
  send(20000);
  EXPECT_LT(mallinfo2().uordblks, before + 500000);
#endif
#endif
}

// Each signature of a transaction of the old kind is for a ring of its own size. (Those of the new kind are all for rings of one size.)
TEST_F(tx_pool_v5, old_transactions_can_have_rings_of_different_sizes)
{
  EXPECT_TRUE(add(make_signed_tx({1, 3}, OUTPUTS_HEIGHT, 0)).m_added_to_pool);
  EXPECT_TRUE(add(make_signed_tx({4, 2, 1}, OUTPUTS_HEIGHT, 0)).m_added_to_pool);
}

// In the proof of stake era no transaction pays a fee. One goes into a block when the block's reward is the same with it,
// also when the reward is an amount that a float would round up. (It was left out then: the reward with it was compared
// with the reward without it times a float of 1.0.)
TEST_F(tx_pool_v5, a_payment_without_a_fee_goes_into_a_block_that_it_costs_nothing)
{
  const uint64_t h = OUTPUTS_HEIGHT;
  const crypto::hash id = put(make_signed_tx(), false, &h, 0);
  restart();
  // the coins made so far such that the reward of the next block rounds up as a float, and such that it rounds down
  const uint64_t height = m_db->chain.size();
  uint64_t up = 0, down = 0;
  for (uint64_t n = 1; n < 1000 && (!up || !down); ++n)
  {
    const uint64_t generated = n * 12345678901ull;
    uint64_t reward = 0;
    ASSERT_TRUE(get_block_reward(300000, 0, generated, reward, m_version, height));
    ASSERT_GT(reward, 1u << 24);
    const uint64_t as_float = reward * 1.0f;
    if (as_float > reward && !up)
      up = generated;
    if (as_float < reward && !down)
      down = generated;
  }
  ASSERT_NE(up, 0u);
  ASSERT_NE(down, 0u);
  for (const uint64_t generated: {up, down})
  {
    block b;
    size_t weight = 0;
    uint64_t fee = 1, reward = 0, without = 0;
    ASSERT_TRUE(m_node.tx_pool.fill_block_template(b, 300000, generated, weight, fee, reward, m_version, height, true));
    EXPECT_EQ(b.tx_hashes, std::vector<crypto::hash>{id}) << (generated == up ? "rounded up" : "rounded down");
    EXPECT_EQ(fee, 0u);
    ASSERT_TRUE(get_block_reward(300000, 0, generated, without, m_version, height));
    EXPECT_EQ(reward, without);
  }
}

// After a write that failed the pool reads itself again. If that fails as well, it does not know what its transactions
// spend: another one that spends the same could get in beside them, and then a restarted node could not read its pool.
TEST_F(tx_pool, a_pool_that_could_not_be_read_takes_only_what_comes_with_blocks)
{
  const transaction first = make_signed_tx(), other = make_signed_tx();
  transaction second = first;
  second.unlock_time = 1;
  second.invalidate_hashes();
  ASSERT_TRUE(add(first).m_added_to_pool);
  const crypto::hash of_block = with_block(2);
  restart();

  m_db->pool_can_be_read = false;
  m_node.tx_pool.reload();
  m_db->pool_can_be_read = true;
  ASSERT_TRUE(m_node.tx_pool.needs_reload());
  // it is not the sender's fault, whatever it sends
  for (const transaction &tx: {second, other})
  {
    const tx_verification_context tvc = add(tx);
    EXPECT_TRUE(tvc.m_verifivation_failed);
    EXPECT_TRUE(tvc.m_no_drop_offense);
    EXPECT_FALSE(tvc.m_double_spend);
  }
  EXPECT_EQ(m_db->pool.size(), 2);
  // a block can bring what it needs. When no block needs one any more it stays as it is
  const transaction brought = make_signed_tx();
  EXPECT_TRUE(add(brought, true).m_added_to_pool);
  m_node.tx_pool.release_block_txs({of_block, get_transaction_hash(brought)});
  EXPECT_EQ(m_db->pool.size(), 3);
  EXPECT_TRUE(m_db->pool.at(of_block).meta.kept_by_block);
  EXPECT_TRUE(m_db->pool.at(get_transaction_hash(brought)).meta.kept_by_block);

  // the node tries it again in its regular work
  m_node.blockchain.restore_state();
  EXPECT_FALSE(m_node.tx_pool.needs_reload());
  EXPECT_TRUE(add(second).m_double_spend);
  EXPECT_TRUE(add(other).m_added_to_pool);
  m_node.tx_pool.release_block_txs({of_block});
  EXPECT_FALSE(m_db->pool.at(of_block).meta.kept_by_block);
  EXPECT_EQ(m_db->pool.size(), 4);
  restart();
}

// What the node knows about its chain's end is worked out again as well: which version the next block has, how much it can weigh.
// Until that has worked nothing can be said about any block.
TEST_F(tx_pool, no_block_is_judged_while_the_state_of_the_chains_end_is_lost)
{
  block bad{};
  bad.major_version = 1;
  bad.prev_id = m_db->chain.back();
  bad.timestamp = uint64_t(1) << 40;    // (it is from the far future)
  const crypto::hash id = get_block_hash(bad);
  // (a write has failed, and what the database has cannot be read)
  const auto lose_state = [&]()
  {
    m_db->chain_can_be_read = false;
    m_node.blockchain.pop_blocks(1, true);
    ASSERT_TRUE(m_node.blockchain.state_is_lost());
    ASSERT_EQ(m_db->chain.size(), CHAIN_HEIGHT);
  };
  const auto look = [&](bool first, bool is_judged)     // the first look at a block, or the whole one
  {
    SCOPED_TRACE(testing::Message() << "first: " << first << ", is judged: " << is_judged);
    block_verification_context bvc{};
    EXPECT_EQ(first ? m_node.blockchain.check_block_maker(bad, id, {}, bvc) : m_node.blockchain.add_new_block(bad, bvc), first && is_judged);
    EXPECT_EQ(bvc.m_verifivation_failed, !first && is_judged);
    EXPECT_EQ(bvc.m_node_failed, !is_judged);
    EXPECT_EQ(bvc.m_state_lost, !is_judged);
    EXPECT_FALSE(bvc.m_marked_as_orphaned || bvc.m_added_to_main_chain);
  };
  look(true, true);
  look(false, true);
  ASSERT_NO_FATAL_FAILURE(lose_state());
  m_db->chain_can_be_read = true;
  look(false, false);
  // the node works it out in its regular work, or when it takes the first look at a block
  m_node.blockchain.restore_state();
  EXPECT_FALSE(m_node.blockchain.state_is_lost());
  look(false, true);
  ASSERT_NO_FATAL_FAILURE(lose_state());
  m_db->chain_can_be_read = true;
  look(true, true);
  EXPECT_FALSE(m_node.blockchain.state_is_lost());
  look(false, true);
  // if the database can still not be read, nobody gets blamed there either
  ASSERT_NO_FATAL_FAILURE(lose_state());
  look(true, false);
}

// The core says the same when an error of the database ends the look at a block
TEST_F(tx_pool, an_error_while_a_block_is_judged_says_nothing_about_it)
{
  core node(nullptr);
  Blockchain &chain = node.get_blockchain_storage();
  pos::config config = pos::test_config();
  config.deposit_start_height = 2 * CHAIN_HEIGHT;
  ASSERT_TRUE(chain.set_pos_config(config));
  pool_db *db = new pool_db(m_version);    // (the chain owns it)
  ASSERT_TRUE(chain.init(db, FAKECHAIN, true, &m_options.test_options, 0, NULL));
  block bad{};
  bad.major_version = 1;
  bad.prev_id = db->chain.back();
  bad.timestamp = uint64_t(1) << 40;    // (it is from the far future)
  // who made a proof of stake block is looked at before its transactions. (This one belongs further on)
  block later{};
  later.major_version = HF_VERSION_ETH_POS;
  later.prev_id = db->chain.back();
  const auto look = [&](bool node_failed, bool state_lost)
  {
    SCOPED_TRACE(testing::Message() << "node failed: " << node_failed << ", state lost: " << state_lost);
    block_verification_context bvc{};
    EXPECT_EQ(node.handle_incoming_block(block_to_blob(bad), bvc, false), !node_failed);
    EXPECT_EQ(bvc.m_verifivation_failed, !node_failed);
    EXPECT_EQ(bvc.m_node_failed, node_failed);
    EXPECT_EQ(bvc.m_state_lost, state_lost);
    // (this look would work out the state again, in vain, and then nothing else could do so for some seconds)
    if (state_lost)
      return;
    bvc = {};
    EXPECT_FALSE(node.check_block_maker(later, get_block_hash(later), {}, bvc));
    EXPECT_FALSE(bvc.m_verifivation_failed || bvc.m_state_lost);
    EXPECT_EQ(bvc.m_marked_as_orphaned, !node_failed);
    EXPECT_EQ(bvc.m_node_failed, node_failed);
  };
  look(false, false);
  db->chain_can_be_read = false;
  look(true, false);
  chain.pop_blocks(1, true);
  ASSERT_TRUE(node.state_is_lost());
  look(true, true);
  db->chain_can_be_read = true;
  chain.restore_state();
  look(false, false);
}

// A transaction that its owner has not passed on yet is nobody else's business.
TEST_F(tx_pool, only_the_owner_hears_of_what_was_not_relayed)
{
  m_db->pool.at(by_itself(1)).meta.relayed = false;
  restart();
  std::vector<bool> spent;
  ASSERT_TRUE(m_node.tx_pool.check_for_key_images({image(1)}, spent));
  EXPECT_EQ(spent, std::vector<bool>{true});
  ASSERT_TRUE(m_node.tx_pool.check_for_key_images({image(1)}, spent, false));
  EXPECT_EQ(spent, std::vector<bool>{false});
}

// With --tx-proxy a payment of a user of this node leaves it over Tor or I2P only. Whoever finds it here before the public network has it
// knows where it comes from. So nobody but the node's own users is told of it until then.
TEST_F(tx_pool, nobody_hears_of_a_payment_that_the_public_network_does_not_have)
{
  const transaction of_others = make_signed_tx(), with_block = make_signed_tx(), tx = make_signed_tx();
  const crypto::hash id = get_transaction_hash(tx);
  EXPECT_TRUE(add(of_others).m_added_to_pool);
  EXPECT_TRUE(add(with_block, true).m_added_to_pool);
  EXPECT_TRUE(others_hear_of(of_others));
  EXPECT_TRUE(others_hear_of(with_block));
  const ids known{get_transaction_hash(of_others), get_transaction_hash(with_block)};

  // it has not been sent yet: there is no connection over Tor
  const tx_verification_context tvc = add(tx, false, false);
  EXPECT_TRUE(tvc.m_added_to_pool && tvc.m_should_be_relayed);
  EXPECT_FALSE(others_hear_of(tx));
  EXPECT_EQ(next_block(), known);
  // whoever gets it over Tor does not know from where
  EXPECT_TRUE(pass_on(tx, false));
  EXPECT_FALSE(pass_on(tx, false));
  EXPECT_FALSE(others_hear_of(tx));
  EXPECT_EQ(next_block(), known);
  // the node is started again
  restart();
  EXPECT_FALSE(others_hear_of(tx));
  EXPECT_TRUE(others_hear_of(of_others));

  // The public network has it now: a peer sends it. Those who ask what is new since they have asked last hear of it as well.
  const time_t last_asked = from_now_on();
  EXPECT_TRUE(changes_since(last_asked, false).incremental);
  EXPECT_TRUE(changes_since(last_asked, false).added.empty());
  const uint64_t cookie = m_node.tx_pool.cookie();
  EXPECT_TRUE(from_peer(id));
  EXPECT_NE(m_node.tx_pool.cookie(), cookie);
  EXPECT_TRUE(others_hear_of(tx));
  EXPECT_TRUE(changes_since(last_asked, false).incremental);
  EXPECT_EQ(changes_since(last_asked, false).added, ids{id});
  EXPECT_EQ(next_block().count(id), 1);
  EXPECT_EQ(next_block().size(), 3);
  // that is nothing new when the next peer sends it, and never was for those of others
  for (const crypto::hash &known_to_all: {id, get_transaction_hash(of_others), get_transaction_hash(with_block), crypto::cn_fast_hash("none", 4)})
    EXPECT_FALSE(from_peer(known_to_all));
  restart();
  EXPECT_TRUE(others_hear_of(tx));

  // a peer sends one that has not left this node yet
  const transaction elsewhere = make_signed_tx();
  EXPECT_TRUE(add(elsewhere, false, false).m_should_be_relayed);
  EXPECT_FALSE(others_hear_of(elsewhere));
  EXPECT_TRUE(from_peer(get_transaction_hash(elsewhere), true));
  EXPECT_TRUE(others_hear_of(elsewhere));
  EXPECT_FALSE(pass_on(elsewhere, true));

  // without --tx-proxy it goes to the public network at once
  const transaction direct = make_signed_tx();
  EXPECT_TRUE(add(direct, false, false).m_should_be_relayed);
  EXPECT_FALSE(others_hear_of(direct));
  EXPECT_TRUE(pass_on(direct, true));
  EXPECT_TRUE(others_hear_of(direct));
  // (when it is sent once more, over Tor or not, that is nothing new, and it does not become a secret again)
  const uint64_t cookie_then = m_node.tx_pool.cookie();
  EXPECT_FALSE(pass_on(direct, false));
  EXPECT_FALSE(pass_on(direct, true));
  EXPECT_EQ(m_node.tx_pool.cookie(), cookie_then);
  EXPECT_TRUE(others_hear_of(direct));
}

// Whoever learns the hash of such a payment knows that it has been here. So it stays a secret when it leaves the pool, whatever the reason.
TEST_F(tx_pool, nobody_hears_that_a_secret_payment_has_gone)
{
  time_t start = from_now_on();
  const auto send_over_tor = [&](const transaction &tx) {
    EXPECT_TRUE(add(tx, false, false).m_added_to_pool);
    EXPECT_TRUE(pass_on(tx, false));
    EXPECT_FALSE(others_hear_of(tx));
  };
  const auto only_its_user_hears = [&](const transaction &tx) {
    const crypto::hash id = get_transaction_hash(tx);
    EXPECT_FALSE(in_pool(id));
    EXPECT_EQ(changes_since(start, true).removed.count(id), 1);
    EXPECT_TRUE(changes_since(start, false).incremental);
    EXPECT_EQ(changes_since(start, false).removed.count(id), 0);
  };
  // a block that has it does not hold: it goes, and comes back
  const transaction first = make_signed_tx();
  const crypto::hash id = get_transaction_hash(first);
  send_over_tor(first);
  transaction tx;
  txpool_tx_meta_t meta;
  ASSERT_TRUE(m_node.tx_pool.take_tx(id, tx, meta));
  only_its_user_hears(first);
  ASSERT_TRUE(m_node.tx_pool.put_back_tx(id, tx, meta));
  EXPECT_FALSE(others_hear_of(first));
  // it has waited for too long
  m_db->pool.at(id).meta.receive_time -= CRYPTONOTE_MEMPOOL_TX_LIVETIME + 1;
  m_node.tx_pool.on_idle();
  only_its_user_hears(first);

  // the database cannot write it
  size_t unwritten = 0;
  for (size_t call = 1; ; ++call)
  {
    ASSERT_LT(call, 50);
    const transaction other = make_signed_tx();
    m_db->fails_in = call;
    add(other, false, false);
    const bool failed = !m_db->fails_in;
    m_db->fails_in = 0;
    if (in_pool(get_transaction_hash(other)))
    {
      EXPECT_FALSE(others_hear_of(other));
      EXPECT_TRUE(m_node.blockchain.flush_txes_from_pool({get_transaction_hash(other)}));
    }
    else
      unwritten += changes_since(start, true).removed.count(get_transaction_hash(other));
    EXPECT_EQ(changes_since(start, false).removed.count(get_transaction_hash(other)), 0);
    EXPECT_EQ(changes_since(start, false).added.count(get_transaction_hash(other)), 0);
    if (!failed)
      break;
  }
  EXPECT_GE(unwritten, 1);

  // the pool is full, and others pay more
  ASSERT_TRUE(m_node.tx_pool.init(TX_WEIGHT));
  m_node.tx_pool.validate(m_version);
  start = from_now_on();
  const transaction second = make_signed_tx();
  send_over_tor(second);
  EXPECT_TRUE(add(make_signed_tx({1, 1}, OUTPUTS_HEIGHT, 0)).m_added_to_pool);
  only_its_user_hears(second);
}

// one that its owner keeps for himself goes into a block of this node all the same, and one that leaves the pool as a secret stays one
TEST_F(tx_pool, a_payment_that_is_not_to_be_relayed_is_heard_of_by_nobody)
{
  const transaction kept = make_signed_tx(), secret = make_signed_tx();
  const crypto::hash id = get_transaction_hash(kept), secret_id = get_transaction_hash(secret);
  const time_t start = from_now_on();
  const tx_verification_context tvc = add(kept, false, false, true);
  EXPECT_TRUE(tvc.m_added_to_pool && !tvc.m_should_be_relayed);
  EXPECT_TRUE(add(secret, false, false).m_added_to_pool);
  EXPECT_FALSE(others_hear_of(kept));
  EXPECT_EQ(next_block(), ids{id});
  EXPECT_EQ(next_block(true), ids{});
  const transaction known = make_signed_tx();
  const crypto::hash known_id = get_transaction_hash(known);
  EXPECT_TRUE(add(known).m_added_to_pool);
  EXPECT_EQ(next_block(), (ids{id, known_id}));
  EXPECT_EQ(next_block(true), ids{known_id});

  EXPECT_TRUE(m_node.blockchain.flush_txes_from_pool({id, secret_id}));
  EXPECT_FALSE(in_pool(id) || in_pool(secret_id));
  EXPECT_EQ(changes_since(start, true).removed, (ids{id, secret_id}));
  EXPECT_TRUE(changes_since(start, false).incremental);
  EXPECT_TRUE(changes_since(start, false).removed.empty());

  // its owner has changed his mind, or somebody else has it: then it is like any other one, also when it is to be sent once more
  for (const bool sent: {false, true})
    for (const bool public_zone: {false, true})
    {
      const transaction tx = make_signed_tx();
      const crypto::hash tx_id = get_transaction_hash(tx);
      EXPECT_TRUE(add(tx, false, false, true).m_added_to_pool);
      if (sent)
        EXPECT_FALSE(pass_on(tx, public_zone));     // (it was published when it was added)
      else
        EXPECT_TRUE(from_peer(tx_id));
      EXPECT_EQ(others_hear_of(tx), !sent || public_zone);
      txpool_tx_meta_t &meta = m_db->pool.at(tx_id).meta;
      EXPECT_FALSE(meta.do_not_relay);
      meta.last_relayed_time = meta.receive_time = time(NULL) - 1000;
      std::vector<std::pair<crypto::hash, blobdata>> due;
      EXPECT_TRUE(m_node.tx_pool.get_relayable_transactions(due));
      ASSERT_EQ(due.size(), 1);
      EXPECT_EQ(due[0].first, tx_id);
      EXPECT_TRUE(m_node.blockchain.flush_txes_from_pool({tx_id}));
    }
}

// The peer that sends a payment of this node's own user may want to find out whether it is here already. So it is passed on, like any new
// one. But only if it holds: the next node would drop this one for it.
TEST_F(tx_pool, a_payment_that_comes_back_is_passed_on_if_it_holds)
{
  const transaction good = make_signed_tx(), spent = make_signed_tx();
  for (const transaction *tx: {&good, &spent})
    EXPECT_TRUE(add(*tx, false, false).m_added_to_pool);
  m_db->spent.insert(boost::get<txin_to_key>(spent.vin[0]).k_image);
  EXPECT_TRUE(from_peer(get_transaction_hash(good), true));
  EXPECT_FALSE(from_peer(get_transaction_hash(spent), true));
  EXPECT_FALSE(m_db->pool.at(get_transaction_hash(spent)).meta.is_sensitive());

  // If the database cannot write that it is no secret any more, it stays one until the next peer sends it. The marks in the database and
  // what the pool remembers go together, whichever call fails.
  size_t failures = 0;
  for (size_t call = 1; ; ++call)
  {
    ASSERT_LT(call, 50);
    const transaction other = make_signed_tx();
    const crypto::hash id = get_transaction_hash(other);
    EXPECT_TRUE(add(other, false, false).m_added_to_pool);
    m_db->fails_in = call;
    std::vector<bool> just_broadcasted;
    bool passed_on = false, thrown = false;
    try { passed_on = m_node.tx_pool.came_from_peer(id, just_broadcasted); }
    catch (const std::exception&) { thrown = true; }
    const bool failed = !m_db->fails_in;
    m_db->fails_in = 0;
    const bool is_secret = m_db->pool.at(id).meta.is_sensitive();
    if (!thrown)
    {
      EXPECT_EQ(just_broadcasted, std::vector<bool>{!is_secret});
    }
    EXPECT_EQ(others_hear_of(other), !is_secret);
    failures += is_secret;
    if (!failed)
    {
      EXPECT_TRUE(passed_on && !is_secret);
      break;
    }
    EXPECT_EQ(from_peer(id, is_secret), is_secret);
    EXPECT_TRUE(others_hear_of(other));
  }
  EXPECT_GE(failures, 3);
}

// Anybody can ask a public node for thousands of key images at once, also for the same ones. To tell whether they are spent the
// node has to read the payments that use them, and to check their signatures when the chain has changed: once for all of them.
TEST_F(tx_pool, a_payment_is_looked_at_once_for_all_its_key_images)
{
  const uint64_t place = m_db->outputs.size();
  const transaction tx = make_signed_tx({1, 1, 1}, OUTPUTS_HEIGHT, 0), other = make_signed_tx();
  EXPECT_TRUE(add(tx).m_added_to_pool);
  EXPECT_TRUE(add(other).m_added_to_pool);
  std::vector<crypto::key_image> asked;
  for (size_t n = 0; n < 100; ++n)
  {
    for (const txin_v &in: tx.vin)
      asked.push_back(boost::get<txin_to_key>(in).k_image);
    asked.push_back(boost::get<txin_to_key>(other.vin[0]).k_image);
    asked.push_back(image(1));  // (nobody spends this one)
  }
  const auto look = [&](bool tx_holds) {
    std::vector<bool> spent, expected;
    for (size_t n = 0; n < 100; ++n)
      for (const bool is_spent: {tx_holds, tx_holds, tx_holds, true, false})
        expected.push_back(is_spent);
    const size_t before = m_db->txs_read;
    EXPECT_TRUE(m_node.tx_pool.check_for_key_images(asked, spent));
    EXPECT_EQ(m_db->txs_read, before + 2);
    EXPECT_EQ(spent, expected);
  };
  look(true);
  // on another chain, on which one of them does not hold
  std::swap(m_db->outputs[place], m_db->outputs[place + 1]);
  other_blocks(OUTPUTS_HEIGHT, "second");
  look(false);
}

// a block that fails gives back what it has taken from the pool
TEST_F(tx_pool, a_transaction_that_was_taken_can_be_put_back_as_it_was)
{
  const crypto::hash id = by_itself(1), other = with_block(2);
  restart();
  for (const crypto::hash &h: {id, other})
  {
    const pool_db::entry before = m_db->pool.at(h);
    transaction tx;
    txpool_tx_meta_t meta;
    ASSERT_TRUE(m_node.tx_pool.take_tx(h, tx, meta));
    EXPECT_EQ(get_transaction_hash(tx), h);
    EXPECT_FALSE(in_pool(h));
    EXPECT_FALSE(is_spent(h == id ? 1 : 2));
    const uint64_t cookie = m_node.tx_pool.cookie();
    ASSERT_TRUE(m_node.tx_pool.put_back_tx(h, tx, meta));
    EXPECT_TRUE(in_pool(h));
    EXPECT_TRUE(is_spent(h == id ? 1 : 2));
    EXPECT_EQ(memcmp(&before.meta, &m_db->pool.at(h).meta, sizeof(before.meta)), 0);
    EXPECT_EQ(before.blob, m_db->pool.at(h).blob);
    EXPECT_NE(m_node.tx_pool.cookie(), cookie);
  }
  // both are in the lists that go by the fee: a limit makes the one leave that can
  const crypto::hash cheap = by_itself(3, HIGH_FEE / 2);
  ASSERT_TRUE(m_node.tx_pool.init(2 * TX_WEIGHT));
  transaction tx;
  txpool_tx_meta_t meta;
  ASSERT_TRUE(m_node.tx_pool.take_tx(cheap, tx, meta));
  ASSERT_TRUE(m_node.tx_pool.put_back_tx(cheap, tx, meta));
  m_node.tx_pool.release_block_txs({});
  EXPECT_FALSE(in_pool(cheap));
  EXPECT_TRUE(in_pool(id));
  EXPECT_TRUE(in_pool(other));
}
