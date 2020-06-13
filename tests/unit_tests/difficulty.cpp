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

#include "gtest/gtest.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <future>
#include <thread>
#include <utility>
#include <vector>

#include "cryptonote_basic/difficulty.h"
#include "cryptonote_core/blockchain_and_pool.h"
#include "cryptonote_core/cryptonote_core.h"
#include "crypto/hash.h"
#include "testdb.h"

namespace
{
  // A chain as far as the next difficulty depends on it
  struct chain
  {
    std::vector<uint64_t> timestamps;
    std::vector<cryptonote::difficulty_type> cumulative_difficulties;

    chain with(size_t blocks, uint64_t solve_time) const
    {
      chain c = *this;
      for (; blocks > 0; --blocks)
      {
        c.timestamps.push_back(c.timestamps.back() + solve_time);
        c.cumulative_difficulties.push_back(c.cumulative_difficulties.back() + 1000000);
      }
      return c;
    }
    chain without(size_t blocks) const
    {
      chain c = *this;
      c.timestamps.resize(c.timestamps.size() - blocks);
      c.cumulative_difficulties.resize(c.cumulative_difficulties.size() - blocks);
      return c;
    }
    crypto::hash top() const { return crypto::cn_fast_hash(timestamps.data(), timestamps.size() * sizeof(timestamps[0])); }
    // worked out from the last blocks alone (the window is the same in both versions)
    cryptonote::difficulty_type next(uint8_t version) const
    {
      const std::vector<uint64_t> t(timestamps.end() - DIFFICULTY_BLOCKS_COUNT_V10, timestamps.end());
      const std::vector<cryptonote::difficulty_type> d(cumulative_difficulties.end() - DIFFICULTY_BLOCKS_COUNT_V10, cumulative_difficulties.end());
      return version == 10 ? cryptonote::next_difficulty_V10(t, d, DIFFICULTY_TARGET_V10) : cryptonote::next_difficulty_V12(t, d, DIFFICULTY_TARGET_V12);
    }
  };

  // Everybody sees one chain. Another one that the thread with the batch has written is seen by that thread alone until the batch ends.
  class chain_db: public BaseTestDB
  {
  public:
    chain seen, written;
    std::thread::id writer;
    mutable std::function<void()> after_the_top;    // somebody has asked for the top (once)
    mutable size_t blocks_read = 0;

    explicit chain_db(const chain &c): seen(c) { m_open = true; }
    const chain &now() const { return writer == std::this_thread::get_id() ? written : seen; }

    virtual bool batch_start(uint64_t blocks = 0, uint64_t bytes = 0) override
    {
      written = seen;
      writer = std::this_thread::get_id();
      return true;
    }
    virtual void batch_stop() override
    {
      seen = written;
      writer = std::thread::id();
    }
    virtual uint64_t height() const override { return now().timestamps.size(); }
    virtual crypto::hash top_block_hash() const override
    {
      const crypto::hash h = now().top();
      if (after_the_top)
        std::exchange(after_the_top, nullptr)();
      return h;
    }
    virtual cryptonote::block get_top_block() const override
    {
      cryptonote::block b;
      b.major_version = 10;
      return b;
    }
    virtual uint8_t get_hard_fork_version(uint64_t height) const override { return height ? 10 : 1; }
    virtual uint64_t get_block_timestamp(const uint64_t &height) const override { ++blocks_read; return now().timestamps.at(height); }
    virtual cryptonote::difficulty_type get_block_cumulative_difficulty(const uint64_t &height) const override { return now().cumulative_difficulties.at(height); }
  };

  // The chain has 200 blocks of version 10. The first one that can be of version 12 has the height HEIGHT_V12.
  const size_t BLOCKS = 200;
  template<uint64_t HEIGHT_V12>
  class next_difficulty: public ::testing::Test
  {
  protected:
    const chain m_first;
    const std::pair<uint8_t, uint64_t> m_hard_forks[4];
    const cryptonote::test_options m_options;
    cryptonote::BlockchainAndPool m_node;
    chain_db *m_db;                 // the chain owns it

    next_difficulty(): m_first(chain{{1538600000}, {1}}.with(BLOCKS - 1, 60)), m_hard_forks{{(uint8_t)1, (uint64_t)0}, {(uint8_t)10, (uint64_t)1}, {(uint8_t)12, HEIGHT_V12}, {(uint8_t)0, (uint64_t)0}},
        m_options{m_hard_forks}, m_db(new chain_db(m_first)) {}

    virtual void SetUp() override
    {
      ASSERT_TRUE(m_node.blockchain.init(m_db, cryptonote::FAKECHAIN, true, &m_options, 0, NULL));
      ASSERT_EQ(m_node.blockchain.get_current_hard_fork_version(), 10);
    }
    cryptonote::difficulty_type ask() { return m_node.blockchain.get_difficulty_for_next_block(); }
    cryptonote::difficulty_type ask_in_another_thread() { return std::async(std::launch::async, [this]() { return ask(); }).get(); }
  };

  // the version 8 algorithm on a chain of blocks of difficulty 30000000 with the given solve times
  uint64_t next_v8(const std::vector<int64_t> &solve_times)
  {
    static const uint64_t D = 30000000, HEIGHT = 96000;
    std::vector<uint64_t> timestamps(1, 1538600000);
    std::vector<cryptonote::difficulty_type> cumulative_difficulties(1, 1000000000);
    for (int64_t solve_time: solve_times)
    {
      timestamps.push_back(timestamps.back() + solve_time);
      cumulative_difficulties.push_back(cumulative_difficulties.back() + D);
    }
    return cryptonote::next_difficulty_V8(timestamps, cumulative_difficulties, HEIGHT);
  }
}

// These results were taken from the original X-CASH program. The chain depends on them.
TEST(difficulty_v8, results_of_the_chain)
{
  ASSERT_EQ(next_v8(std::vector<int64_t>(120, 60)), 29700000);
  ASSERT_EQ(next_v8(std::vector<int64_t>(20, 60)), 29700000);
  ASSERT_EQ(next_v8(std::vector<int64_t>(120, 30)), 45000000);
  std::vector<int64_t> slower(120, 60);
  std::fill(slower.begin() + 60, slower.end(), 90);
  ASSERT_EQ(next_v8(slower), 21616240);
  std::vector<int64_t> backwards(120, 0);
  backwards[117] = backwards[118] = backwards[119] = -60;
  ASSERT_EQ(next_v8(backwards), 32400000);
}

// The weighted sum of the solve times is a divisor. A made-up chain can bring it to 0.
TEST(difficulty_v8, solve_times_that_cancel_out)
{
  // all timestamps are the same
  ASSERT_EQ(next_v8(std::vector<int64_t>(120, 0)), 32400000);
  ASSERT_EQ(next_v8(std::vector<int64_t>(20, 0)), 32400000);

  // the last three blocks took their time, two earlier ones went back: 60 * (118 + 119 + 120) = 300 * 71 + 60 * 2
  std::vector<int64_t> cancel(120, 0);
  cancel[117] = cancel[118] = cancel[119] = 60;
  cancel[70] = -300;
  cancel[1] = -60;
  ASSERT_EQ(next_v8(cancel), 20100000);
}

typedef next_difficulty<BLOCKS + 1> next_difficulty_at_a_new_version;

// The chain grows while a thread asks. Its answer belongs to the chain that it sees in the end, and it is kept for that one.
TEST_F(next_difficulty_at_a_new_version, belongs_to_the_chain_that_it_was_worked_out_for)
{
  const chain longer = m_first.with(1, 90);
  ASSERT_NE(longer.next(12), longer.next(10));
  ASSERT_NE(longer.next(12), m_first.next(10));
  m_db->after_the_top = [&]() { m_db->seen = longer; };
  EXPECT_EQ(ask(), longer.next(12));
  EXPECT_EQ(ask(), longer.next(12));
  // (the block was taken back)
  m_db->seen = m_first;
  EXPECT_EQ(ask(), m_first.next(10));
}

typedef next_difficulty<10 * BLOCKS> next_difficulty_in_a_batch;

// The node goes over to another branch, and other threads do not see that before the batch ends. If one of them asks in between, it gets
// the difficulty of the chain that it sees. The blocks that this was worked out from are not taken for blocks of the new branch.
TEST_F(next_difficulty_in_a_batch, goes_by_the_blocks_of_its_own_chain)
{
  const chain shorter = m_first.without(1).with(1, 600), branch = shorter.with(1, 600), longer = branch.with(1, 60);
  // (the last block of the branch on top of the blocks of the other chain)
  ASSERT_NE(branch.next(10), m_first.with(1, branch.timestamps.back() - m_first.timestamps.back()).next(10));
  for (const bool writer_asks: {false, true})
  {
    SCOPED_TRACE(writer_asks);
    m_db->seen = m_first;
    EXPECT_EQ(ask(), m_first.next(10));
    m_node.blockchain.prepare_handle_incoming_blocks({cryptonote::block_complete_entry()});
    ASSERT_EQ(m_db->writer, std::this_thread::get_id());
    // (a block that does not stand on the top: with it the node can go over to its branch)
    cryptonote::block_verification_context bvc{};
    EXPECT_FALSE(m_node.blockchain.add_new_block(cryptonote::block(), bvc));
    m_db->written = shorter;
    EXPECT_EQ(ask(), shorter.next(10));
    EXPECT_EQ(ask_in_another_thread(), m_first.next(10));
    m_db->written = branch;
    if (writer_asks)
    {
      EXPECT_EQ(ask(), branch.next(10));
      EXPECT_EQ(ask_in_another_thread(), m_first.next(10));
    }
    EXPECT_TRUE(m_node.blockchain.cleanup_handle_incoming_blocks());
    ASSERT_EQ(m_db->seen.top(), branch.top());
    EXPECT_EQ(ask(), branch.next(10));
    // from now on only the new block is read each time
    m_db->seen = longer;
    m_db->blocks_read = 0;
    EXPECT_EQ(ask(), longer.next(10));
    EXPECT_EQ(m_db->blocks_read, 1);
  }
}
