// Copyright (c) 2018 X-CASH Project, Derived from 2014-2018, The Monero Project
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

#include <boost/filesystem.hpp>
#include <boost/algorithm/string/predicate.hpp>
#include <cstdio>
#include <deque>
#include <functional>
#include <future>
#include <iostream>
#include <chrono>
#include <thread>

#include "gtest/gtest.h"

#include "string_tools.h"
#include "blockchain_db/blockchain_db.h"
#include "blockchain_db/lmdb/db_lmdb.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_core/pos_tx.h"
#include "ringct/rctOps.h"

using namespace cryptonote;
using epee::string_tools::pod_to_hex;

#define ASSERT_HASH_EQ(a,b) ASSERT_EQ(pod_to_hex(a), pod_to_hex(b))

namespace {  // anonymous namespace

const std::vector<std::string> t_blocks =
  {
    "0100d5adc49a053b8818b2b6023cd2d532c6774e164a8fcacd603651cb3ea0cb7f9340b28ec016b4bc4ca301aa0101ff6e08acbb2702eab03067870349139bee7eab2ca2e030a6bb73d4f68ab6a3b6ca937214054cdac0843d028bbe23b57ea9bae53f12da93bb57bf8a2e40598d9fccd10c2921576e987d93cd80b4891302468738e391f07c4f2b356f7957160968e0bfef6e907c3cee2d8c23cbf04b089680c6868f01025a0f41f063e195a966051e3a29e17130a9ce97d48f55285b9bb04bdd55a09ae78088aca3cf0202d0f26169290450fe17e08974789c3458910b4db18361cdc564f8f2d0bdd2cf568090cad2c60e02d6f3483ec45505cc3be841046c7a12bf953ac973939bc7b727e54258e1881d4d80e08d84ddcb0102dae6dfb16d3e28aaaf43e00170b90606b36f35f38f8a3dceb5ee18199dd8f17c80c0caf384a30202385d7e57a4daba4cdd9e550a92dcc188838386e7581f13f09de796cbed4716a42101c052492a077abf41996b50c1b2e67fd7288bcd8c55cdc657b4e22d0804371f6901beb76a82ea17400cd6d7f595f70e1667d2018ed8f5a78d1ce07484222618c3cd"
  , "0100f9adc49a057d3113f562eac36f14afa08c22ae20bbbf8cffa31a4466d24850732cb96f80e9762365ee01ab0101ff6f08cc953502be76deb845c431f2ed9a4862457654b914003693b8cd672abc935f0d97b16380c08db7010291819f2873e3efbae65ecd5a736f5e8a26318b591c21e39a03fb536520ac63ba80dac40902439a10fde02e39e48e0b31e57cc084a07eedbefb8cbea0143aedd0442b189caa80c6868f010227b84449de4cd7a48cbdce8974baf0b6646e03384e32055e705c243a86bef8a58088aca3cf0202fa7bd15e4e7e884307ab130bb9d50e33c5fcea6546042a26f948efd5952459ee8090cad2c60e028695583dbb8f8faab87e3ef3f88fa827db097bbf51761d91924f5c5b74c6631780e08d84ddcb010279d2f247b54690e3b491e488acff16014a825fd740c23988a25df7c4670c1f2580c0caf384a302022599dfa3f8788b66295051d85937816e1c320cdb347a0fba5219e3fe60c83b2421010576509c5672025d28fd5d3f38efce24e1f9aaf65dd3056b2504e6e2b7f19f7800"
  };

const std::vector<size_t> t_sizes =
  {
    1122
  , 347
  };

const std::vector<difficulty_type> t_diffs =
  {
    4003674
  , 4051757
  };

const std::vector<uint64_t> t_coins =
  {
    1952630229575370
  , 1970220553446486
  };

const std::vector<std::vector<std::string>> t_transactions =
  {
    {
      "0100010280e08d84ddcb0106010401110701f254220bb50d901a5523eaed438af5d43f8c6d0e54ba0632eb539884f6b7c02008c0a8a50402f9c7cf807ae74e56f4ec84db2bd93cfb02c2249b38e306f5b54b6e05d00d543b8095f52a02b6abb84e00f47f0a72e37b6b29392d906a38468404c57db3dbc5e8dd306a27a880d293ad0302cfc40a86723e7d459e90e45d47818dc0e81a1f451ace5137a4af8110a89a35ea80b4c4c321026b19c796338607d5a2c1ba240a167134142d72d1640ef07902da64fed0b10cfc8088aca3cf02021f6f655254fee84161118b32e7b6f8c31de5eb88aa00c29a8f57c0d1f95a24dd80d0b8e1981a023321af593163cea2ae37168ab926efd87f195756e3b723e886bdb7e618f751c480a094a58d1d0295ed2b08d1cf44482ae0060a5dcc4b7d810a85dea8c62e274f73862f3d59f8ed80a0e5b9c2910102dc50f2f28d7ceecd9a1147f7106c8d5b4e08b2ec77150f52dd7130ee4f5f50d42101d34f90ac861d0ee9fe3891656a234ea86a8a93bf51a237db65baa00d3f4aa196a9e1d89bc06b40e94ea9a26059efc7ba5b2de7ef7c139831ca62f3fe0bb252008f8c7ee810d3e1e06313edf2db362fc39431755779466b635f12f9f32e44470a3e85e08a28fcd90633efc94aa4ae39153dfaf661089d045521343a3d63e8da08d7916753c66aaebd4eefcfe8e58e5b3d266b752c9ca110749fa33fce7c44270386fcf2bed4f03dd5dadb2dc1fd4c505419f8217b9eaec07521f0d8963e104603c926745039cf38d31de6ed95ace8e8a451f5a36f818c151f517546d55ac0f500e54d07b30ea7452f2e93fa4f60bdb30d71a0a97f97eb121e662006780fbf69002228224a96bff37893d47ec3707b17383906c0cd7d9e7412b3e6c8ccf1419b093c06c26f96e3453b424713cdc5c9575f81cda4e157052df11f4c40809edf420f88a3dd1f7909bbf77c8b184a933389094a88e480e900bcdbf6d1824742ee520fc0032e7d892a2b099b8c6edfd1123ce58a34458ee20cad676a7f7cfd80a28f0cb0888af88838310db372986bdcf9bfcae2324480ca7360d22bff21fb569a530e"
    }
  , {
    }
  };

// if the return type (blobdata for now) of block_to_blob ever changes
// from std::string, this might break.
bool compare_blocks(const block& a, const block& b)
{
  auto hash_a = pod_to_hex(get_block_hash(a));
  auto hash_b = pod_to_hex(get_block_hash(b));

  return hash_a == hash_b;
}

/*
void print_block(const block& blk, const std::string& prefix = "")
{
  std::cerr << prefix << ": " << std::endl
            << "\thash - " << pod_to_hex(get_block_hash(blk)) << std::endl
            << "\tparent - " << pod_to_hex(blk.prev_id) << std::endl
            << "\ttimestamp - " << blk.timestamp << std::endl
  ;
}

// if the return type (blobdata for now) of tx_to_blob ever changes
// from std::string, this might break.
bool compare_txs(const transaction& a, const transaction& b)
{
  auto ab = tx_to_blob(a);
  auto bb = tx_to_blob(b);

  return ab == bb;
}
*/

// convert hex string to string that has values based on that hex
// thankfully should automatically ignore null-terminator.
std::string h2b(const std::string& s)
{
  bool upper = true;
  std::string result;
  unsigned char val = 0;
  for (char c : s)
  {
    if (upper)
    {
      val = 0;
      if (c <= 'f' && c >= 'a')
      {
        val = ((c - 'a') + 10) << 4;
      }
      else
      {
        val = (c - '0') << 4;
      }
    }
    else
    {
      if (c <= 'f' && c >= 'a')
      {
        val |= (c - 'a') + 10;
      }
      else
      {
        val |= c - '0';
      }
      result += (char)val;
    }
    upper = !upper;
  }
  return result;
}

template <typename T>
class BlockchainDBTest : public testing::Test
{
protected:
  BlockchainDBTest() : m_db(new T()), m_hardfork(*m_db, 1, 0)
  {
    for (auto& i : t_blocks)
    {
      block bl;
      blobdata bd = h2b(i);
      CHECK_AND_ASSERT_THROW_MES(parse_and_validate_block_from_blob(bd, bl), "Invalid block");
      m_blocks.push_back(bl);
    }
    for (auto& i : t_transactions)
    {
      std::vector<transaction> txs;
      for (auto& j : i)
      {
        transaction tx;
        blobdata bd = h2b(j);
        CHECK_AND_ASSERT_THROW_MES(parse_and_validate_tx_from_blob(bd, tx), "Invalid transaction");
        txs.push_back(tx);
      }
      m_txs.push_back(txs);
    }
  }

  ~BlockchainDBTest() {
    delete m_db;
    remove_files();
  }

  BlockchainDB* m_db;
  HardFork m_hardfork;
  std::string m_prefix;
  std::vector<block> m_blocks;
  std::vector<std::vector<transaction> > m_txs;
  std::vector<std::string> m_filenames;

  void init_hard_fork()
  {
    m_hardfork.init();
    m_db->set_hard_fork(&m_hardfork);
  }

  void get_filenames()
  {
    m_filenames = m_db->get_filenames();
    for (auto& f : m_filenames)
    {
      std::cerr << "File created by test: " << f << std::endl;
    }
  }

  void remove_files()
  {
    // remove each file the db created, making sure it starts with fname.
    for (auto& f : m_filenames)
    {
      if (boost::starts_with(f, m_prefix))
      {
        boost::filesystem::remove(f);
      }
      else
      {
        std::cerr << "File created by test not to be removed (for safety): " << f << std::endl;
      }
    }

    // remove directory if it still exists
    boost::filesystem::remove_all(m_prefix);
  }

  void set_prefix(const std::string& prefix)
  {
    m_prefix = prefix;
  }
};

using testing::Types;

typedef Types<BlockchainLMDB> implementations;

// Rapd's bundled gtest has no TYPED_TEST_SUITE
TYPED_TEST_CASE(BlockchainDBTest, implementations);

TYPED_TEST(BlockchainDBTest, OpenAndClose)
{
  boost::filesystem::path tempPath = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
  std::string dirPath = tempPath.string();

  this->set_prefix(dirPath);

  // make sure open does not throw
  ASSERT_NO_THROW(this->m_db->open(dirPath));
  this->get_filenames();

  // make sure open when already open DOES throw
  ASSERT_THROW(this->m_db->open(dirPath), DB_OPEN_FAILURE);

  ASSERT_NO_THROW(this->m_db->close());
}

// The files that the code names are the ones LMDB writes: the size of the database is that of its data file, and a
// database file left in the folder above (where older programs kept it) stops the open.
TYPED_TEST(BlockchainDBTest, TheFilesAreTheOnesThatLMDBWrites)
{
  boost::filesystem::path tempPath = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
  std::string dirPath = tempPath.string();

  this->set_prefix(dirPath);

  ASSERT_NO_THROW(this->m_db->open(dirPath));
  this->get_filenames();
  ASSERT_EQ(2u, this->m_filenames.size());
  for (const std::string &f : this->m_filenames)
    EXPECT_TRUE(boost::filesystem::is_regular_file(f)) << f;
  const uint64_t size = boost::filesystem::file_size(this->m_filenames.front());
  EXPECT_GT(size, 0u);
  EXPECT_EQ(size, this->m_db->get_database_size());

  TypeParam inner;
  ASSERT_THROW(inner.open((tempPath / "lmdb").string()), DB_ERROR);

  ASSERT_NO_THROW(this->m_db->close());
}

TYPED_TEST(BlockchainDBTest, AddBlock)
{

  boost::filesystem::path tempPath = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
  std::string dirPath = tempPath.string();

  this->set_prefix(dirPath);

  // make sure open does not throw
  ASSERT_NO_THROW(this->m_db->open(dirPath));
  this->get_filenames();
  this->init_hard_fork();

  // adding a block with no parent in the blockchain should throw.
  // note: this shouldn't be possible, but is a good (and cheap) failsafe.
  //
  // TODO: need at least one more block to make this reasonable, as the
  // BlockchainDB implementation should not check for parent if
  // no blocks have been added yet (because genesis has no parent).
  //ASSERT_THROW(this->m_db->add_block(this->m_blocks[1], t_sizes[1], t_diffs[1], t_coins[1], this->m_txs[1]), BLOCK_PARENT_DNE);

  ASSERT_NO_THROW(this->m_db->add_block(this->m_blocks[0], t_sizes[0], t_diffs[0], t_coins[0], this->m_txs[0]));
  ASSERT_NO_THROW(this->m_db->add_block(this->m_blocks[1], t_sizes[1], t_diffs[1], t_coins[1], this->m_txs[1]));

  block b;
  ASSERT_TRUE(this->m_db->block_exists(get_block_hash(this->m_blocks[0])));
  ASSERT_NO_THROW(b = this->m_db->get_block(get_block_hash(this->m_blocks[0])));

  ASSERT_TRUE(compare_blocks(this->m_blocks[0], b));

  ASSERT_NO_THROW(b = this->m_db->get_block_from_height(0));

  ASSERT_TRUE(compare_blocks(this->m_blocks[0], b));

  // assert that we can't add the same block twice
  ASSERT_THROW(this->m_db->add_block(this->m_blocks[0], t_sizes[0], t_diffs[0], t_coins[0], this->m_txs[0]), TX_EXISTS);

  for (auto& h : this->m_blocks[0].tx_hashes)
  {
    transaction tx;
    ASSERT_TRUE(this->m_db->tx_exists(h));
    ASSERT_NO_THROW(tx = this->m_db->get_tx(h));

    ASSERT_HASH_EQ(h, get_transaction_hash(tx));
  }
}

// The output with the tax on the coins at stake in the miner transaction of a proof of stake block is stored with the
// commitment of the public mask of the block's height, which its key is made from. Every other miner output, and that
// output in a block of an older version, is stored with the commitment of the identity mask.
TYPED_TEST(BlockchainDBTest, TheStakeTaxOutputIsStoredWithItsOwnCommitment)
{
  boost::filesystem::path tempPath = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
  std::string dirPath = tempPath.string();

  this->set_prefix(dirPath);
  ASSERT_NO_THROW(this->m_db->open(dirPath));
  this->get_filenames();
  this->init_hard_fork();
  ASSERT_NO_THROW(this->m_db->add_block(this->m_blocks[0], t_sizes[0], t_diffs[0], t_coins[0], this->m_txs[0]));
  ASSERT_NO_THROW(this->m_db->add_block(this->m_blocks[1], t_sizes[1], t_diffs[1], t_coins[1], this->m_txs[1]));

  account_public_address mother_address;
  ASSERT_TRUE(get_pos_mother_address(TESTNET, mother_address));
  const pos::withdrawal_address mother{mother_address.m_spend_public_key, mother_address.m_view_public_key};
  account_base validator;
  validator.generate();
  const account_public_address &validator_address = validator.get_keys().m_account_address;
  // a payout of the same amount as the tax
  pos::block_payouts payouts;
  pos::withdrawal w;
  w.index = 0;
  w.validator_index = 3;
  w.address = pos::withdrawal_address{validator_address.m_spend_public_key, validator_address.m_view_public_key};
  w.amount = 50007;
  payouts.withdrawals.push_back(w);
  payouts.stake_tax = 50007;

  const auto make_block = [&](uint8_t version, uint64_t height, const crypto::hash &prev, const pos::block_payouts &paid, block &b) {
    b = block();
    b.major_version = version;
    b.minor_version = version;
    b.timestamp = 1000 + height;
    b.prev_id = prev;
    b.nonce = 0;
    b.pos_slot = height;
    b.pos_proposer_index = 0;
    b.pos_state_root = crypto::null_hash;
    return construct_pos_miner_tx(height, prev, paid, mother, 0, mother, b.miner_tx);
  };
  const auto stored = [this](uint64_t index) { return this->m_db->get_output_key(0, index); };

  // a proof of stake block at height 2
  uint64_t outs = this->m_db->get_num_outputs(0);
  block pos_block;
  ASSERT_TRUE(make_block(HF_VERSION_ETH_POS, 2, get_block_hash(this->m_blocks[1]), payouts, pos_block));
  ASSERT_EQ(pos_block.miner_tx.vout.size(), 2u);
  ASSERT_NO_THROW(this->m_db->add_block(pos_block, 1000, t_diffs[1], t_coins[1], std::vector<transaction>()));
  ASSERT_EQ(this->m_db->height(), 3u);
  ASSERT_EQ(this->m_db->get_num_outputs(0), outs + 2);
  const rct::key own = get_stake_tax_output_commitment(2, 50007);
  ASSERT_FALSE(own == rct::zeroCommitVartime(50007));
  ASSERT_TRUE(stored(outs).commitment == rct::zeroCommitVartime(50007));
  ASSERT_TRUE(stored(outs + 1).commitment == own);
  ASSERT_TRUE(stored(outs).pubkey == boost::get<txout_to_key>(pos_block.miner_tx.vout[0].target).key);
  ASSERT_TRUE(stored(outs + 1).pubkey == boost::get<txout_to_key>(pos_block.miner_tx.vout[1].target).key);
  ASSERT_EQ(stored(outs + 1).height, 2u);
  ASSERT_TRUE(is_mother_output(stored(outs + 1).pubkey, stored(outs + 1).commitment, mother_address.m_spend_public_key));
  ASSERT_FALSE(is_mother_output(stored(outs).pubkey, stored(outs).commitment, mother_address.m_spend_public_key));
  {
    // read together, as the rings of a transaction are
    std::vector<output_data_t> outputs;
    const std::vector<uint64_t> amounts{0, 0}, offsets{outs, outs + 1};
    this->m_db->get_output_key(epee::span<const uint64_t>(amounts.data(), amounts.size()), offsets, outputs);
    ASSERT_EQ(outputs.size(), 2u);
    ASSERT_TRUE(outputs[0].commitment == rct::zeroCommitVartime(50007));
    ASSERT_TRUE(outputs[1].commitment == own);
  }

  // the next block's has the mask of its height: the same amount, another commitment and another key
  outs += 2;
  block next_block;
  ASSERT_TRUE(make_block(HF_VERSION_ETH_POS, 3, get_block_hash(pos_block), payouts, next_block));
  ASSERT_NO_THROW(this->m_db->add_block(next_block, 1000, t_diffs[1], t_coins[1], std::vector<transaction>()));
  ASSERT_TRUE(stored(outs).commitment == rct::zeroCommitVartime(50007));
  ASSERT_TRUE(stored(outs + 1).commitment == get_stake_tax_output_commitment(3, 50007));
  ASSERT_FALSE(stored(outs + 1).commitment == own);
  ASSERT_FALSE(stored(outs + 1).pubkey == stored(outs - 1).pubkey);
  ASSERT_TRUE(is_mother_output(stored(outs + 1).pubkey, stored(outs + 1).commitment, mother_address.m_spend_public_key));

  // the tax alone, and a block that pays validators only
  outs += 2;
  pos::block_payouts only_tax, only_validators;
  only_tax.stake_tax = 7;
  only_validators.withdrawals = payouts.withdrawals;
  block third, fourth;
  ASSERT_TRUE(make_block(HF_VERSION_ETH_POS, 4, get_block_hash(next_block), only_tax, third));
  ASSERT_NO_THROW(this->m_db->add_block(third, 1000, t_diffs[1], t_coins[1], std::vector<transaction>()));
  ASSERT_EQ(this->m_db->get_num_outputs(0), outs + 1);
  ASSERT_TRUE(stored(outs).commitment == get_stake_tax_output_commitment(4, 7));
  ASSERT_TRUE(make_block(HF_VERSION_ETH_POS, 5, get_block_hash(third), only_validators, fourth));
  ASSERT_NO_THROW(this->m_db->add_block(fourth, 1000, t_diffs[1], t_coins[1], std::vector<transaction>()));
  ASSERT_EQ(this->m_db->get_num_outputs(0), outs + 2);
  ASSERT_TRUE(stored(outs + 1).commitment == rct::zeroCommitVartime(50007));

  // a block of an older version with such a miner transaction: every output has the identity mask's commitment
  outs += 2;
  block old_block;
  ASSERT_TRUE(make_block(HF_VERSION_ETH_POS - 1, 6, get_block_hash(fourth), payouts, old_block));
  size_t index = 0;
  ASSERT_TRUE(get_stake_tax_output_index(old_block.miner_tx, index));
  ASSERT_EQ(index, 1u);
  ASSERT_NO_THROW(this->m_db->add_block(old_block, 1000, t_diffs[1], t_coins[1], std::vector<transaction>()));
  ASSERT_EQ(this->m_db->get_num_outputs(0), outs + 2);
  ASSERT_TRUE(stored(outs).commitment == rct::zeroCommitVartime(50007));
  ASSERT_TRUE(stored(outs + 1).commitment == rct::zeroCommitVartime(50007));

  // a block that is taken off and put on again is stored as before
  outs += 2;
  block last;
  ASSERT_TRUE(make_block(HF_VERSION_ETH_POS, 7, get_block_hash(old_block), payouts, last));
  ASSERT_NO_THROW(this->m_db->add_block(last, 1000, t_diffs[1], t_coins[1], std::vector<transaction>()));
  ASSERT_TRUE(stored(outs + 1).commitment == get_stake_tax_output_commitment(7, 50007));
  block popped;
  std::vector<transaction> popped_txs;
  ASSERT_NO_THROW(this->m_db->pop_block(popped, &popped_txs));
  ASSERT_EQ(this->m_db->get_num_outputs(0), outs);
  ASSERT_NO_THROW(this->m_db->add_block(last, 1000, t_diffs[1], t_coins[1], std::vector<transaction>()));
  ASSERT_EQ(this->m_db->get_num_outputs(0), outs + 2);
  ASSERT_TRUE(stored(outs).commitment == rct::zeroCommitVartime(50007));
  ASSERT_TRUE(stored(outs + 1).commitment == get_stake_tax_output_commitment(7, 50007));
}

TYPED_TEST(BlockchainDBTest, RetrieveBlockData)
{
  boost::filesystem::path tempPath = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
  std::string dirPath = tempPath.string();

  this->set_prefix(dirPath);

  // make sure open does not throw
  ASSERT_NO_THROW(this->m_db->open(dirPath));
  this->get_filenames();
  this->init_hard_fork();

  ASSERT_NO_THROW(this->m_db->add_block(this->m_blocks[0], t_sizes[0], t_diffs[0], t_coins[0], this->m_txs[0]));

  ASSERT_EQ(t_sizes[0], this->m_db->get_block_weight(0));
  ASSERT_EQ(t_diffs[0], this->m_db->get_block_cumulative_difficulty(0));
  ASSERT_EQ(t_diffs[0], this->m_db->get_block_difficulty(0));
  ASSERT_EQ(t_coins[0], this->m_db->get_block_already_generated_coins(0));

  ASSERT_NO_THROW(this->m_db->add_block(this->m_blocks[1], t_sizes[1], t_diffs[1], t_coins[1], this->m_txs[1]));
  ASSERT_EQ(t_diffs[1] - t_diffs[0], this->m_db->get_block_difficulty(1));

  ASSERT_HASH_EQ(get_block_hash(this->m_blocks[0]), this->m_db->get_block_hash_from_height(0));

  std::vector<block> blks;
  ASSERT_NO_THROW(blks = this->m_db->get_blocks_range(0, 1));
  ASSERT_EQ(2, blks.size());
  
  ASSERT_HASH_EQ(get_block_hash(this->m_blocks[0]), get_block_hash(blks[0]));
  ASSERT_HASH_EQ(get_block_hash(this->m_blocks[1]), get_block_hash(blks[1]));

  std::vector<crypto::hash> hashes;
  ASSERT_NO_THROW(hashes = this->m_db->get_hashes_range(0, 1));
  ASSERT_EQ(2, hashes.size());

  ASSERT_HASH_EQ(get_block_hash(this->m_blocks[0]), hashes[0]);
  ASSERT_HASH_EQ(get_block_hash(this->m_blocks[1]), hashes[1]);
}

// A thread that looks at the chain through one object sees it as it was when the object was made, and goes on with the
// chain as it is when the object has gone
TYPED_TEST(BlockchainDBTest, AViewEndsWithItsGuard)
{
  boost::filesystem::path tempPath = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
  std::string dirPath = tempPath.string();

  this->set_prefix(dirPath);

  ASSERT_NO_THROW(this->m_db->open(dirPath));
  this->get_filenames();
  this->init_hard_fork();

  const auto add = [this](size_t i) {
    std::thread([&]() { EXPECT_NO_THROW(this->m_db->add_block(this->m_blocks[i], t_sizes[i], t_diffs[i], t_coins[i], this->m_txs[i])); }).join();
  };
  {
    db_rtxn_guard guard(*this->m_db);
    ASSERT_EQ(0, this->m_db->height());
    add(0);
    ASSERT_EQ(0, this->m_db->height());
    {
      const db_rtxn_guard inner(*this->m_db);
    }
    // (the inner one has ended nothing)
    ASSERT_EQ(0, this->m_db->height());
    guard.stop();
    ASSERT_EQ(1, this->m_db->height());
  }
  try
  {
    const db_rtxn_guard guard(*this->m_db);
    ASSERT_EQ(1, this->m_db->height());
    add(1);
    throw std::runtime_error("an error");
  }
  catch (const std::runtime_error&) {}
  ASSERT_EQ(2, this->m_db->height());

  // in a batch the thread sees what it writes, with or without
  block b;
  ASSERT_TRUE(this->m_db->batch_start());
  {
    const db_rtxn_guard guard(*this->m_db);
    this->m_db->pop_block(b, NULL);
    ASSERT_EQ(1, this->m_db->height());
  }
  ASSERT_EQ(1, this->m_db->height());
  this->m_db->batch_abort();
  ASSERT_EQ(2, this->m_db->height());
}

// A program can open one database after the other, as this one does. Its threads go on, and each remembers its last view
TYPED_TEST(BlockchainDBTest, AThreadLooksAtTheDatabaseThatIsOpenNow)
{
  const boost::filesystem::path tempPath = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
  this->set_prefix(tempPath.string());

  constexpr size_t OPENINGS = 12;
  std::promise<void> opened[OPENINGS];
  std::promise<uint64_t> seen[OPENINGS][OPENINGS];     // by the database and the thread
  std::vector<std::shared_future<void>> is_open;
  for (std::promise<void> &o: opened)
    is_open.push_back(o.get_future().share());

  std::vector<std::thread> threads;
  for (size_t i = 0; i < OPENINGS; ++i)
  {
    const size_t blocks = i % 3;
    EXPECT_NO_THROW(this->m_db->open((tempPath / std::to_string(i)).string()));
    this->init_hard_fork();
    for (size_t b = 0; b < blocks; ++b)
      EXPECT_NO_THROW(this->m_db->add_block(this->m_blocks[b], t_sizes[b], t_diffs[b], t_coins[b], this->m_txs[b]));
    // one thread more, that looks at this one and at all that follow
    threads.emplace_back([&, i]()
    {
      for (size_t j = i; j < OPENINGS; ++j)
      {
        is_open[j].wait();
        try { seen[j][i].set_value(this->m_db->height()); }
        catch (...) { seen[j][i].set_exception(std::current_exception()); }
      }
    });
    opened[i].set_value();
    for (size_t t = 0; t <= i; ++t)
    {
      SCOPED_TRACE(testing::Message() << "database " << i << ", thread " << t);
      uint64_t height = 0;
      EXPECT_NO_THROW(height = seen[i][t].get_future().get());
      EXPECT_EQ(blocks, height);
    }
    EXPECT_NO_THROW(this->m_db->close());
  }
  for (std::thread &t: threads)
    t.join();
}

// So many threads can look at the database at once. One that has found no room can try again
TYPED_TEST(BlockchainDBTest, AThreadThatCouldNotLookTriesAgain)
{
  const boost::filesystem::path tempPath = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
  this->set_prefix(tempPath.string());
  ASSERT_NO_THROW(this->m_db->open(tempPath.string()));

  std::deque<std::promise<bool>> looks;
  std::promise<void> all_look, others_have_ended;
  const std::shared_future<void> end = all_look.get_future().share(), try_again = others_have_ended.get_future().share();
  const auto look = [this, end, try_again](std::promise<bool> &looks)
  {
    // (what the memory that it gets held before must not matter)
    std::vector<char>(sizeof(mdb_threadinfo), 1);
    try
    {
      const db_rtxn_guard guard(*this->m_db);
      looks.set_value(true);
      end.wait();
      return;
    }
    catch (const DB_EXCEPTION&) {}
    EXPECT_THROW(this->m_db->height(), DB_EXCEPTION);
    looks.set_value(false);
    try_again.wait();
    EXPECT_NO_THROW(EXPECT_EQ(0, this->m_db->height()));
  };

  std::deque<std::thread> threads;
  bool room = true;
  while (room && threads.size() < 100000)
  {
    looks.emplace_back();
    threads.emplace_back(look, std::ref(looks.back()));
    room = looks.back().get_future().get();
  }
  EXPECT_FALSE(room);
  EXPECT_GT(threads.size(), 100);
  all_look.set_value();
  for (size_t i = 0; i + 1 < threads.size(); ++i)
    threads[i].join();
  others_have_ended.set_value();
  threads.back().join();
}

// A damaged database is opened as it was before the last write
TYPED_TEST(BlockchainDBTest, TheStateBeforeTheLastWriteCanBeOpened)
{
  const boost::filesystem::path tempPath = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
  this->set_prefix(tempPath.string());

  // LMDB writes its states to two places in turn, so the newest one may be in either of them
  for (const bool one_write_more: {false, true})
  {
    SCOPED_TRACE(one_write_more ? "with one write more" : "without one write more");
    const std::string dirPath = (tempPath / (one_write_more ? "a" : "b")).string();
    const auto open = [&dirPath](int flags, const std::function<void(BlockchainDB&)> &use)
    {
      TypeParam db;
      ASSERT_NO_THROW(db.open(dirPath, flags));
      HardFork hardfork(db, 1, 0);
      hardfork.init();
      db.set_hard_fork(&hardfork);
      use(db);
      ASSERT_NO_THROW(db.close());
    };
    const auto add_block = [this](BlockchainDB &db, size_t i)
    {
      ASSERT_TRUE(db.batch_start());
      ASSERT_NO_THROW(db.add_block(this->m_blocks[i], t_sizes[i], t_diffs[i], t_coins[i], this->m_txs[i]));
      ASSERT_NO_THROW(db.batch_stop());
    };

    open(0, [&](BlockchainDB &db)
    {
      add_block(db, 0);
      if (one_write_more)
      {
        ASSERT_TRUE(db.batch_start());
        ASSERT_NO_THROW(db.add_txpool_tx(crypto::cn_fast_hash("a", 1), "a", txpool_tx_meta_t{}));
        ASSERT_NO_THROW(db.batch_stop());
      }
      add_block(db, 1);
      EXPECT_EQ(2, db.height());
    });
    open(DBF_SALVAGE, [&](BlockchainDB &db)
    {
      EXPECT_EQ(1, db.height());
      EXPECT_FALSE(db.block_exists(get_block_hash(this->m_blocks[1])));
      EXPECT_EQ(one_write_more, db.txpool_has_tx(crypto::cn_fast_hash("a", 1)));
    });
    // it is the newest state from then on
    open(0, [&](BlockchainDB &db)
    {
      EXPECT_EQ(1, db.height());
      add_block(db, 1);
      EXPECT_EQ(2, db.height());
    });
    open(0, [&](BlockchainDB &db)
    {
      EXPECT_EQ(2, db.height());
      EXPECT_TRUE(db.block_exists(get_block_hash(this->m_blocks[1])));
    });
  }
}

// Others are not told of a transaction that its owner keeps for himself, or that the public network does not have yet
TYPED_TEST(BlockchainDBTest, NotAllOfThePoolIsForOthers)
{
  boost::filesystem::path tempPath = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
  std::string dirPath = tempPath.string();
  this->set_prefix(dirPath);

  ASSERT_NO_THROW(this->m_db->open(dirPath));
  this->get_filenames();
  this->init_hard_fork();

  std::vector<crypto::hash> ids;
  ASSERT_TRUE(this->m_db->batch_start());
  for (uint8_t marks = 0; marks < 8; ++marks)
  {
    txpool_tx_meta_t meta{};
    meta.relayed = marks & 1;
    meta.do_not_relay = marks >> 1 & 1;
    meta.is_local = marks >> 2 & 1;
    ids.push_back(crypto::cn_fast_hash(&marks, sizeof(marks)));
    ASSERT_NO_THROW(this->m_db->add_txpool_tx(ids.back(), "a", meta));
  }
  this->m_db->batch_stop();

  const auto seen = [this](bool others) {
    std::unordered_set<crypto::hash> res;
    EXPECT_TRUE(this->m_db->for_all_txpool_txes([&res](const crypto::hash &id, const txpool_tx_meta_t&, const blobdata_ref*) { return res.insert(id).second; }, false, !others));
    EXPECT_EQ(res.size(), this->m_db->get_txpool_tx_count(!others));

    // whoever asks by a part of the hash gets the same ones, and no error that depends on the others
    std::vector<crypto::hash> all, one;
    EXPECT_NO_THROW(all = this->m_db->get_txids_loose(crypto::null_hash, 0, !others, res.size()));
    EXPECT_EQ(all.size(), res.size());
    EXPECT_EQ(std::unordered_set<crypto::hash>(all.begin(), all.end()), res);
    EXPECT_THROW(this->m_db->get_txids_loose(crypto::null_hash, 0, true, 7), TX_EXISTS);
    for (const crypto::hash &id: all)
    {
      EXPECT_NO_THROW(one = this->m_db->get_txids_loose(id, 256, !others, 1));
      EXPECT_EQ(one, std::vector<crypto::hash>{id});
    }
    return res;
  };
  EXPECT_EQ(std::unordered_set<crypto::hash>(ids.begin(), ids.end()), seen(false));
  EXPECT_EQ(std::unordered_set<crypto::hash>{ids[1]}, seen(true));
}

// How much room a batch takes is an estimate, or is not known before, as when the chain goes over to another branch. A write that
// finds no room fails. If the next batch began with the same file it would fail as well
TYPED_TEST(BlockchainDBTest, TheFileMayGrowAfterAWriteThatFoundNoRoom)
{
  constexpr size_t FIRST_SIZE = 1 << 30;       // what a new file may grow to, and what is added to that when it is too small
  boost::filesystem::path tempPath = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
  std::string dirPath = tempPath.string();
  if (sizeof(void*) < 8 || boost::filesystem::space(boost::filesystem::temp_directory_path()).available < FIRST_SIZE + FIRST_SIZE / 10)
  {
    std::cout << "There is not enough room for this test: it takes 3 GB of addresses, and 1.1 GB on the disk have to be free" << std::endl;
    return;
  }

  this->set_prefix(dirPath);

  ASSERT_NO_THROW(this->m_db->open(dirPath));
  this->get_filenames();
  this->init_hard_fork();

  // (nobody gets to read these bytes)
  const std::unique_ptr<char[]> too_much(new char[FIRST_SIZE]);
  ASSERT_TRUE(this->m_db->batch_start());
  EXPECT_THROW(this->m_db->add_txpool_tx(crypto::cn_fast_hash("a", 1), {too_much.get(), FIRST_SIZE}, txpool_tx_meta_t{}), DB_ERROR);
  this->m_db->batch_abort();

  ASSERT_TRUE(this->m_db->batch_start());
  ASSERT_NO_THROW(this->m_db->add_block(this->m_blocks[0], t_sizes[0], t_diffs[0], t_coins[0], this->m_txs[0]));
  this->m_db->batch_stop();
  ASSERT_EQ(1, this->m_db->height());
  ASSERT_NO_THROW(this->m_db->close());

  // what it may grow to now is written down in the file
  MDB_env *env = nullptr;
  MDB_envinfo info{};
  ASSERT_EQ(0, mdb_env_create(&env));
  EXPECT_EQ(0, mdb_env_open(env, dirPath.c_str(), MDB_RDONLY, 0644));
  EXPECT_EQ(0, mdb_env_info(env, &info));
  mdb_env_close(env);
  EXPECT_EQ(2 * FIRST_SIZE, info.me_mapsize);
}

}  // anonymous namespace
