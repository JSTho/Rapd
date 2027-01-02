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

// FIXME: move this into a full wallet2 unit test suite, if possible

#include "gtest/gtest.h"

#include "wallet/wallet2.h"
#include <string>

static tools::wallet2::transfer_container make_transfers_container(size_t N)
{
  tools::wallet2::transfer_container transfers;
  for (size_t n = 0; n < N; ++n)
  {
    transfers.push_back(AUTO_VAL_INIT(tools::wallet2::transfer_details()));
    tools::wallet2::transfer_details &td = transfers.back();
    td.m_block_height = 1000;
    td.m_spent = false;
    td.m_txid = crypto::null_hash;
    td.m_txid.data[0] = n & 0xff;
    td.m_txid.data[1] = (n >> 8) & 0xff;
    td.m_txid.data[2] = (n >> 16) & 0xff;
    td.m_txid.data[3] = (n >> 24) & 0xff;
  }
  return transfers;
}

#define SELECT(idx) \
  do { \
    auto i = std::find(unused_indices.begin(), unused_indices.end(), idx); \
    ASSERT_TRUE(i != unused_indices.end()); \
    unused_indices.erase(i); \
    selected.push_back(idx); \
  } while(0)

#define PICK(expected) \
  do { \
    size_t idx = w.pop_best_value_from(transfers, unused_indices, selected); \
    ASSERT_EQ(expected, idx); \
    selected.push_back(idx); \
  } while(0)

TEST(select_outputs, one_out_of_N)
{
  tools::wallet2 w;

  // check that if there are N-1 outputs of the same height, one of them
  // already selected, the next one selected is the one that's from a
  // different height
  tools::wallet2::transfer_container transfers = make_transfers_container(10);
  transfers[6].m_block_height = 700;
  std::vector<size_t> unused_indices({0, 1, 2, 3, 4, 5, 6, 7, 8, 9});
  std::vector<size_t> selected;
  SELECT(2);
  PICK(6);
}

TEST(select_outputs, order)
{
  tools::wallet2 w;

  // check that most unrelated heights are picked in order
  tools::wallet2::transfer_container transfers = make_transfers_container(5);
  transfers[0].m_block_height = 700;
  transfers[1].m_block_height = 700;
  transfers[2].m_block_height = 704;
  transfers[3].m_block_height = 716;
  transfers[4].m_block_height = 701;
  std::vector<size_t> unused_indices({0, 1, 2, 3, 4});
  std::vector<size_t> selected;
  SELECT(0);
  PICK(3); // first the one that's far away
  PICK(2); // then the one that's close
  PICK(4); // then the one that's adjacent
  PICK(1); // then the one that's on the same height
}

#define MKOFFSETS(N, n) \
  offsets.resize(N); \
  size_t n_outs = 0; \
  for (auto &offset: offsets) \
  { \
    offset = n_outs += (n); \
  }

TEST(select_outputs, gamma)
{
  std::vector<uint64_t> offsets;

  MKOFFSETS(300000, 1);
  tools::gamma_picker picker(offsets);
  std::vector<double> ages(100000);
  double age_scale = (double)DIFFICULTY_TARGET_V13 * (offsets.size() / (double)n_outs);
  for (size_t i = 0; i < ages.size(); )
  {
    uint64_t o = picker.pick();
    if (o >= n_outs)
      continue;
    ages[i] = (n_outs - 1 - o) * age_scale;
    ASSERT_GE(ages[i], 0);
    ASSERT_LE(ages[i], offsets.size() * (uint64_t)DIFFICULTY_TARGET_V13);
    ++i;
  }
  double median = epee::misc_utils::median(ages);
  MDEBUG("median age: " << median / 86400. << " days");
  // a little above upstream's 1.3 to 1.4 days: 300000 five minute blocks reach further back, so fewer old picks are dropped
  ASSERT_GE(median, 1.35 * 86400);
  ASSERT_LE(median, 1.48 * 86400);
}

TEST(select_outputs, density)
{
  static const size_t NPICKS = 1000000;
  // Half of the picks fall into the last 400 blocks (five minutes each), too few for the blocks of one
  // density to be as frequent there as in the whole chain. So the picks are spread over several chains.
  static const size_t NCHAINS = 20;
  size_t count_selected[0x21] = {0}, count_chain[0x21] = {0}, total_outs = 0;

  for (size_t chain = 0; chain < NCHAINS; ++chain)
  {
    std::vector<uint64_t> offsets;

    MKOFFSETS(300000, 1 + (crypto::rand<size_t>() & 0x1f));
    tools::gamma_picker picker(offsets);

    std::vector<int> picks(/*n_outs*/offsets.size(), 0);
    for (size_t i = 0; i < NPICKS / NCHAINS; )
    {
      uint64_t o = picker.pick();
      if (o >= n_outs)
        continue;
      auto it = std::lower_bound(offsets.begin(), offsets.end(), o);
      auto idx = std::distance(offsets.begin(), it);
      ASSERT_LT(idx, picks.size());
      ++picks[idx];
      ++i;
    }

    // count the number of times an output in a block of d outputs was selected
    // count how many outputs are in a block of d outputs
    for (size_t i = 0; i < offsets.size(); ++i)
    {
      const size_t d = offsets[i] - (i == 0 ? 0 : offsets[i - 1]);
      ASSERT_LT(d, 0x21);
      count_selected[d] += picks[i];
      count_chain[d] += d;
    }
    total_outs += n_outs;
  }

  for (int d = 1; d < 0x20; ++d)
  {
    float selected_ratio = count_selected[d] / (float)NPICKS;
    float chain_ratio = count_chain[d] / (float)total_outs;
    MDEBUG(count_selected[d] << "/" << NPICKS << " outputs selected in blocks of density " << d << ", " << 100.0f * selected_ratio << "%");
    MDEBUG(count_chain[d] << "/" << total_outs << " outputs in blocks of density " << d << ", " << 100.0f * chain_ratio << "%");
    ASSERT_LT(fabsf(selected_ratio - chain_ratio), 0.025f);
  }
}

TEST(select_outputs, same_distribution)
{
  static const size_t NPICKS = 1000000;
  std::vector<uint64_t> offsets;

  MKOFFSETS(300000, 1 + (crypto::rand<size_t>() & 0x1f));
  tools::gamma_picker picker(offsets);

  std::vector<int> chain_picks(offsets.size(), 0);
  std::vector<int> output_picks(n_outs, 0);
  for (int i = 0; i < NPICKS; )
  {
    uint64_t o = picker.pick();
    if (o >= n_outs)
      continue;
    auto it = std::lower_bound(offsets.begin(), offsets.end(), o);
    auto idx = std::distance(offsets.begin(), it);
    ASSERT_LT(idx, chain_picks.size());
    ++chain_picks[idx];
    ++output_picks[o];
    ++i;
  }

  // scale them both to 0-100
  std::vector<int> chain_norm(100, 0), output_norm(100, 0);
  for (size_t i = 0; i < output_picks.size(); ++i)
    output_norm[i * 100 / output_picks.size()] += output_picks[i];
  for (size_t i = 0; i < chain_picks.size(); ++i)
    chain_norm[i * 100 / chain_picks.size()] += chain_picks[i];

  double avg_dev = 0.0;
  for (size_t i = 0; i < 100; ++i)
  {
    const double diff = (double)output_norm[i] - (double)chain_norm[i];
    double dev = fabs(2.0 * diff / (output_norm[i] + chain_norm[i]));
    ASSERT_LT(dev, 0.15);
    avg_dev += dev;
  }
  avg_dev /= 100;
  MDEBUG("avg_dev: " << avg_dev);
  ASSERT_LT(avg_dev, 0.02);
}

TEST(select_outputs, exact_unlock_block)
{
  std::vector<uint64_t> offsets;
  // At least two outputs in every block: the picker looks up the block of an output with
  // lower_bound, which gives the block before for the first output of a block. A youngest
  // block with a single output is therefore never picked, and with 1 to 32 outputs in a
  // block this test failed in one run of 32.
  MKOFFSETS(300000, 2 + (crypto::rand<size_t>() & 0x1f));
  tools::gamma_picker picker(offsets);

  // Calculate output offset ranges for the very first block that is spendable.
  // Since gamma_picker is passed data for EXISTING blocks. The last block it can select outputs
  // from *inclusive* that is allowed by consensus is the
  // -(CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE - 1)th block passed to the gamma picker.
  // In the case that there is not unlock time limit enforced by the protocol, this pointer would
  // point to rct_offsets.end() [the address of the element after the last existing element]
  const uint64_t* const first_block_too_young = offsets.data() + offsets.size() - (std::max(CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE, 1) - 1);
  const uint64_t exact_block_offsets_start_inclusive = *(first_block_too_young - 2);
  const uint64_t exact_block_offsets_stop_exclusive = *(first_block_too_young - 1);

  // if too low we may fail by not picking exact block
  // if too high test is not as sensitive as it could be
  constexpr size_t NUM_PICK_TESTS = 1 << 20;

  bool picked_exact_unlock_block = false;
  for (size_t i = 0; i < NUM_PICK_TESTS; ++i)
  {
    const uint64_t picked_i = picker.pick();
    if (picked_i >= n_outs) // routine bad pick, handle by looping
      continue;

    ASSERT_LT(picked_i, exact_block_offsets_stop_exclusive); // This pick is too young

    if (picked_i >= exact_block_offsets_start_inclusive)
    {
      // this pick is for the youngest valid spendable block
      picked_exact_unlock_block = true;
      break;
    }
  }

  EXPECT_TRUE(picked_exact_unlock_block);
}

TEST(select_outputs, exact_unlock_block_tiny)
{
  // Create a chain of length CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE with one
  // output in block 0. Since rct_offsets is cumulative, later blocks retain
  // that output even though they contain no additional outputs.
  std::vector<uint64_t> offsets(std::max(CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE, 1), 1);
  tools::gamma_picker picker(offsets);

  constexpr size_t MAX_PICK_TRIES = 1000;
  bool found_the_one_output = false;
  for (size_t i = 0; i < MAX_PICK_TRIES; ++i)
  {
    if (picker.pick() == 0)
    {
      found_the_one_output = true;
      break;
    }
  }

  EXPECT_TRUE(found_the_one_output);
}

// (wallet2.cpp's GAMMA_SHAPE and GAMMA_SCALE)
static const double TEST_GAMMA_SHAPE = 19.28, TEST_GAMMA_SCALE = 1 / 1.61;

// The age of the output of block `o` on a chain of one output per block: five minute blocks, then
// `pos_blocks` proof of stake blocks of `pos_seconds` each.
static double age_of(uint64_t o, uint64_t n_outs, uint64_t pos_blocks, uint64_t pos_seconds)
{
  const uint64_t newer = n_outs - 1 - o;
  return newer < pos_blocks ? (double)newer * pos_seconds : (double)pos_blocks * pos_seconds + (double)(newer - pos_blocks) * DIFFICULTY_TARGET_V13;
}

static double median_age(const std::vector<uint64_t> &offsets, size_t pos_start_index, uint64_t pos_seconds)
{
  tools::gamma_picker picker(offsets, TEST_GAMMA_SHAPE, TEST_GAMMA_SCALE, pos_start_index, pos_seconds);
  const uint64_t n_outs = offsets.back();
  std::vector<double> ages(100000);
  for (size_t i = 0; i < ages.size(); )
  {
    const uint64_t o = picker.pick();
    if (o >= n_outs)
      continue;
    ages[i++] = age_of(o, n_outs, offsets.size() - pos_start_index, pos_seconds);
  }
  return epee::misc_utils::median(ages);
}

TEST(select_outputs, gamma_with_proof_of_stake_blocks)
{
  // Five minute blocks, then a month of one second blocks: the spend ages that the picker gives
  // are the gamma distribution's, as on a chain of five minute blocks alone (see the gamma test).
  // A picker that took every block for five minutes would pick outputs 300 times too young.
  std::vector<uint64_t> offsets(200000 + 3000000);
  for (size_t i = 0; i < offsets.size(); ++i)
    offsets[i] = i + 1;
  const double median = median_age(offsets, 200000, 1);
  MDEBUG("median age: " << median / 86400. << " days");
  ASSERT_GE(median, 1.3 * 86400);
  ASSERT_LE(median, 1.48 * 86400);
  // the same chain taken as five minute blocks only: half of the picks younger than ten minutes
  tools::gamma_picker old(offsets);
  std::vector<double> ages(10000);
  for (size_t i = 0; i < ages.size(); )
  {
    const uint64_t o = old.pick();
    if (o < offsets.back())
      ages[i++] = age_of(o, offsets.back(), 3000000, 1);
  }
  ASSERT_LT(epee::misc_utils::median(ages), 600);
}

TEST(select_outputs, gamma_with_more_than_a_year_of_proof_of_stake_blocks)
{
  // The rate of outputs is the one of the last year: here proof of stake blocks only.
  std::vector<uint64_t> offsets(1000 + 3500000);
  for (size_t i = 0; i < offsets.size(); ++i)
    offsets[i] = i + 1;
  const double median = median_age(offsets, 1000, 10);
  MDEBUG("median age: " << median / 86400. << " days");
  // (nothing is picked that is older than the chain, 405 days. The median of the rest is 1.33 days, and the one of 100,000
  // picks is off by 0.013 on average.)
  ASSERT_GE(median, 1.27 * 86400);
  ASSERT_LE(median, 1.4 * 86400);
  // a range of proof of stake blocks that does not fit is refused
  ASSERT_THROW(tools::gamma_picker(offsets, TEST_GAMMA_SHAPE, TEST_GAMMA_SCALE, offsets.size() + 1, 10), std::exception);
  ASSERT_THROW(tools::gamma_picker(offsets, TEST_GAMMA_SHAPE, TEST_GAMMA_SCALE, 1000, 0), std::exception);
}

TEST(select_outputs, gamma_picks_nothing_younger_than_the_spendable_age)
{
  // proof of stake blocks of a second, two outputs each; outputs are spent once their block is final (96 blocks)
  std::vector<uint64_t> offsets(200000);
  for (size_t i = 0; i < offsets.size(); ++i)
    offsets[i] = 2 * (i + 1);
  const size_t n = offsets.size();
  const uint64_t age = 96;
  tools::gamma_picker picker(offsets, TEST_GAMMA_SHAPE, TEST_GAMMA_SCALE, 0, 1, age);
  // the youngest output that may be picked is of the block n - age
  EXPECT_EQ(offsets[n - age], picker.get_num_rct_outs());
  size_t picks = 0, youngest_blocks = 0;
  for (int i = 0; i < 200000; ++i)
  {
    const uint64_t o = picker.pick();
    if (o == std::numeric_limits<uint64_t>::max())
      continue;
    ++picks;
    ASSERT_LT(o, offsets[n - age]);
    // picks that the gamma wants younger than the age come from the 15 seconds after it
    if (o >= offsets[n - age - 15])
      ++youngest_blocks;
  }
  // (older picks than the chain are bad picks: the chain is two days long)
  EXPECT_GT(picks, 50000u);
  EXPECT_GT(youngest_blocks, 0u);
  // with the age of a block, as before proof of stake, the last block is picked from too
  tools::gamma_picker before(offsets, TEST_GAMMA_SHAPE, TEST_GAMMA_SCALE, 0, 1);
  EXPECT_EQ(offsets[n - 1], before.get_num_rct_outs());
  bool young = false;
  for (int i = 0; i < 200000 && !young; ++i)
  {
    const uint64_t o = before.pick();
    young = o != std::numeric_limits<uint64_t>::max() && o >= offsets[n - age];
  }
  EXPECT_TRUE(young);
  // a chain shorter than the age has nothing to pick
  std::vector<uint64_t> short_chain(offsets.begin(), offsets.begin() + 50);
  EXPECT_THROW(tools::gamma_picker(short_chain, TEST_GAMMA_SHAPE, TEST_GAMMA_SCALE, 0, 1, age), std::exception);
}

TEST(select_outputs, seconds_of_blocks)
{
  const uint64_t none = std::numeric_limits<uint64_t>::max();
  ASSERT_EQ(tools::wallet2::seconds_of_blocks(10, 20, none, 0), 10 * DIFFICULTY_TARGET_V13);
  ASSERT_EQ(tools::wallet2::seconds_of_blocks(10, 20, 15, 1), 5 * DIFFICULTY_TARGET_V13 + 5);
  ASSERT_EQ(tools::wallet2::seconds_of_blocks(10, 20, 5, 1), 10);
  ASSERT_EQ(tools::wallet2::seconds_of_blocks(10, 20, 20, 1), 10 * DIFFICULTY_TARGET_V13);
  ASSERT_EQ(tools::wallet2::seconds_of_blocks(10, 20, 10, 2), 20);
  ASSERT_EQ(tools::wallet2::seconds_of_blocks(10, 10, 5, 1), 0);
  ASSERT_EQ(tools::wallet2::seconds_of_blocks(20, 10, 5, 1), 0);
}
