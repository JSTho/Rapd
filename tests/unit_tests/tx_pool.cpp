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
    std::chrono::milliseconds reading_takes{0}; // that
    std::unordered_map<crypto::hash, entry> pool;
    std::unordered_set<crypto::key_image> spent;
    bool chain_can_be_read = true, pool_can_be_read = true;
    const uint8_t version;                      // of the rules, for all blocks but the first one

    explicit pool_db(uint8_t version): version(version)
    {
      m_open = true;
      for (uint64_t h = 0; h < CHAIN_HEIGHT; ++h)
        chain.push_back(crypto::cn_fast_hash(&h, sizeof(h)));
    }
    virtual uint64_t height() const override
    {
      if (!chain_can_be_read)
        throw DB_ERROR_TXN_START("no reader slots left");
      return chain.size();
    }
    virtual bool block_exists(const crypto::hash &h, uint64_t *height) const override
    {
      if (!chain_can_be_read)
        throw DB_ERROR_TXN_START("no reader slots left");
      return false;
    }
    virtual crypto::hash top_block_hash() const override { return chain.back(); }
    virtual block get_top_block() const override
    {
      block b;
      b.major_version = version;
      return b;
    }
    virtual crypto::hash get_block_hash_from_height(const uint64_t &height) const override
    {
      if (height >= chain.size())
        throw BLOCK_DNE("no such block");
      return chain[height];
    }
    virtual bool has_key_image(const crypto::key_image &img) const override
    {
      if (!chain_can_be_read)
        throw DB_ERROR_TXN_START("no reader slots left");
      return spent.count(img) != 0;
    }
    virtual void get_output_key(const epee::span<const uint64_t> &amounts, const std::vector<uint64_t> &offsets, std::vector<output_data_t> &found, bool allow_partial = false) const override
    {
      ++outputs_read;
      std::this_thread::sleep_for(reading_takes);
      found.clear();
      for (const uint64_t offset: offsets)
        if (offset < outputs.size())
          found.push_back(outputs[offset]);
    }

    virtual void add_txpool_tx(const crypto::hash &txid, const blobdata_ref &blob, const txpool_tx_meta_t &meta) override
    {
      if (!pool.emplace(txid, entry{meta, blobdata(blob.data(), blob.size())}).second)
        throw DB_ERROR("the pool has it already");
    }
    virtual void update_txpool_tx(const crypto::hash &txid, const txpool_tx_meta_t &meta) override { pool.at(txid).meta = meta; }
    virtual uint64_t get_txpool_tx_count(bool include_unrelayed_txes = true) const override { return pool.size(); }
    virtual bool txpool_has_tx(const crypto::hash &txid) const override { return pool.count(txid) != 0; }
    virtual void remove_txpool_tx(const crypto::hash &txid) override { pool.erase(txid); }
    virtual bool get_txpool_tx_meta(const crypto::hash &txid, txpool_tx_meta_t &meta) const override
    {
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
      const auto found = pool.find(txid);
      if (found == pool.end())
        return false;
      bd = found->second.blob;
      return true;
    }
    virtual blobdata get_txpool_tx_blob(const crypto::hash &txid) const override { return pool.at(txid).blob; }
    virtual bool for_all_txpool_txes(std::function<bool(const crypto::hash&, const txpool_tx_meta_t&, const blobdata_ref*)> f, bool include_blob = false, bool include_unrelayed_txes = false) const override
    {
      if (!pool_can_be_read)
        throw DB_ERROR_TXN_START("no reader slots left");
      for (const auto &tx: pool)
      {
        const blobdata_ref blob(tx.second.blob.data(), tx.second.blob.size());
        if (!f(tx.first, tx.second.meta, include_blob ? &blob : NULL))
          return false;
      }
      return true;
    }
  };

  // the chain has this version of the rules
  struct test_options_for
  {
    const std::pair<uint8_t, uint64_t> hard_forks[3];
    const cryptonote::test_options test_options = {hard_forks};
    explicit test_options_for(uint8_t version): hard_forks{{(uint8_t)1, (uint64_t)0}, {version > 1 ? version : (uint8_t)0, (uint64_t)1}, {(uint8_t)0, (uint64_t)0}} {}
  };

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
    // the pool reads the database again
    void restart() { ASSERT_TRUE(m_node.tx_pool.init()); }

    bool in_pool(const crypto::hash &id) const { return m_node.tx_pool.have_tx(id) && m_db->pool.count(id); }
    // what a wallet hears that asks for this output, from its own node or from somebody else's
    bool is_spent(uint64_t n) const
    {
      std::vector<bool> spent, spent_by_relayed;
      EXPECT_TRUE(m_node.tx_pool.check_for_key_images({image(n)}, spent));
      EXPECT_TRUE(m_node.tx_pool.check_for_key_images({image(n)}, spent_by_relayed, false));
      EXPECT_EQ(spent.size(), 1);
      EXPECT_EQ(spent, spent_by_relayed);
      return spent[0];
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

    tx_verification_context add(const transaction &tx, bool kept_by_block = false)
    {
      tx_verification_context tvc{};
      const blobdata blob = tx_to_blob(tx);
      transaction copy = tx;
      const bool added = m_node.tx_pool.add_tx(copy, get_transaction_hash(tx), blob, TX_WEIGHT, tvc, kept_by_block, true, false, 1);
      EXPECT_EQ(added, !tvc.m_verifivation_failed);
      return tvc;
    }
  };

  struct tx_pool_v5: public tx_pool { tx_pool_v5(): tx_pool(5) {} };
}

typedef std::unordered_set<crypto::hash> ids;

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
  EXPECT_EQ(m_db->outputs_read, 3);
  // that was put down
  EXPECT_EQ(complement(), (ids{by_itself, of_block}));
  EXPECT_EQ(m_db->outputs_read, 3);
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
  tx_verification_context tvc = add(second, true);
  EXPECT_TRUE(tvc.m_verifivation_failed);
  EXPECT_TRUE(tvc.m_no_drop_offense);
  EXPECT_FALSE(tvc.m_added_to_pool);
  m_db->pool_can_be_read = true;
  EXPECT_EQ(m_db->pool.size(), 1);
  EXPECT_TRUE(add(second, true).m_added_to_pool);
  EXPECT_EQ(m_db->pool.size(), 2);
  EXPECT_TRUE(m_db->pool.at(get_transaction_hash(second)).meta.double_spend_seen);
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

// Each signature of a transaction of the old kind is for a ring of its own size. (Those of the new kind are all for rings of one size.)
TEST_F(tx_pool_v5, old_transactions_can_have_rings_of_different_sizes)
{
  EXPECT_TRUE(add(make_signed_tx({1, 3}, OUTPUTS_HEIGHT, 0)).m_added_to_pool);
  EXPECT_TRUE(add(make_signed_tx({4, 2, 1}, OUTPUTS_HEIGHT, 0)).m_added_to_pool);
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
