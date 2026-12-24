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
    std::vector<crypto::public_key> outputs;    // all of them came with the block at OUTPUTS_HEIGHT
    mutable size_t outputs_read = 0;            // how often somebody asked for some of them
    std::chrono::milliseconds reading_takes{0}; // that
    std::unordered_map<crypto::hash, entry> pool;
    std::unordered_set<crypto::key_image> spent;
    bool chain_can_be_read = true, pool_can_be_read = true;

    pool_db()
    {
      m_open = true;
      for (uint64_t h = 0; h < CHAIN_HEIGHT; ++h)
        chain.push_back(crypto::cn_fast_hash(&h, sizeof(h)));
    }
    virtual uint64_t height() const override { return chain.size(); }
    virtual crypto::hash top_block_hash() const override { return chain.back(); }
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
          found.push_back(output_data_t{outputs[offset], 0, OUTPUTS_HEIGHT, rct::identity()});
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
      for (const auto &tx: pool)
      {
        const blobdata_ref blob(tx.second.blob.data(), tx.second.blob.size());
        if (!f(tx.first, tx.second.meta, include_blob ? &blob : NULL))
          return false;
      }
      return true;
    }
  };

  struct test_options_v1
  {
    const std::pair<uint8_t, uint64_t> hard_forks[2];
    const cryptonote::test_options test_options = {hard_forks};
    test_options_v1(): hard_forks{std::make_pair((uint8_t)1, (uint64_t)0), std::make_pair((uint8_t)0, (uint64_t)0)} {}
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
    test_options_v1 m_options;
    BlockchainAndPool m_node;
    pool_db *m_db;                  // the chain owns it
    uint64_t m_made;

    tx_pool(): m_db(new pool_db()), m_made(0) {}

    virtual void SetUp() override
    {
      ASSERT_TRUE(m_node.blockchain.init(m_db, FAKECHAIN, true, &m_options.test_options, 0, NULL));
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

    // one that is signed as it has to be, for a new output of the chain
    transaction make_signed_tx()
    {
      crypto::public_key pub;
      crypto::secret_key sec;
      crypto::generate_keys(pub, sec);
      transaction tx;
      tx.version = 1;
      txin_to_key in;
      in.amount = HIGH_FEE;
      in.key_offsets.assign(1, m_db->outputs.size());
      crypto::generate_key_image(pub, sec, in.k_image);
      tx.vin.push_back(in);
      tx.signatures.assign(1, std::vector<crypto::signature>(1));
      const crypto::public_key *const ring[] = {&pub};
      crypto::generate_ring_signature(get_transaction_prefix_hash(tx), in.k_image, ring, 1, sec, 0, tx.signatures[0].data());
      m_db->outputs.push_back(pub);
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
}

// A transaction that did not hold when a block beside the chain brought it may do so later: when the
// chain has the output that it spends, for example. It must not be kept back for ever.
TEST_F(tx_pool, what_did_not_hold_when_it_came_is_looked_at_again)
{
  const crypto::hash good = put(make_signed_tx(), true, NULL), other = put(make_signed_tx(), true, NULL);
  const crypto::hash later = put(make_signed_tx(), true, NULL), bad = made_up(1);
  const crypto::public_key output = m_db->outputs.back();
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
      m_db->outputs[boost::get<txin_to_key>(t.vin[0]).key_offsets[0]] = crypto::public_key{};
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
  EXPECT_FALSE(tvc.m_no_drop_offense);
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
