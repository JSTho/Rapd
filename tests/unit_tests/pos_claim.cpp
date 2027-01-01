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

// The network tax around its signature: the share that an age leaves, the slots that ages count from,
// the mother wallet's outputs, and transactions made with the tax as wallets make them.

// The coin-age rule (pos/pos_tax.h): when blocks fill, a transaction needs a claim, a lower bound of its tax that its
// signature proves, of a unit per 1024 bytes, doubled every claim_step_weight bytes past the free part of the block.

#include "gtest/gtest.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <random>
#include "pos/pos_tax.h"
#include "ringct/rctTypes.h"

using pos::claim_candidate;

namespace
{
  const uint64_t F = 20 * 1024, S = 10 * 1024, MAX = 300000, NONE = std::numeric_limits<uint64_t>::max();

  uint64_t claim_of(uint8_t k) { return rct::tax_claim_amount(k); }

  // whether a block in this order keeps the rule, and its weight
  bool keeps_rule(const std::vector<claim_candidate> &block, uint64_t free_weight, uint64_t step_weight, uint64_t *weight = NULL)
  {
    uint64_t cumulative = 0;
    for (const claim_candidate &c: block)
    {
      cumulative += c.weight;
      if (!pos::claim_fits(c.claim, c.weight, cumulative, free_weight, step_weight))
        return false;
    }
    if (weight)
      *weight = cumulative;
    return true;
  }

  // the candidates as the pool has them: the most claim per byte first, of equal ones the earlier first
  void pool_sort(std::vector<claim_candidate> &v)
  {
    std::stable_sort(v.begin(), v.end(), [](const claim_candidate &a, const claim_candidate &b) {
      return (unsigned __int128)a.claim * b.weight > (unsigned __int128)b.claim * a.weight;
    });
  }

  // whether the proposer takes a new transaction with this claim: it comes after the candidates with as much claim per
  // byte or more, and the proposer goes through them all
  bool proposer_takes(std::vector<claim_candidate> candidates, uint64_t weight, uint64_t claim)
  {
    pool_sort(candidates);
    size_t at = 0;
    while (at < candidates.size() && (unsigned __int128)candidates[at].claim * weight >= (unsigned __int128)claim * candidates[at].weight)
      ++at;
    candidates.insert(candidates.begin() + at, claim_candidate{weight, claim});
    return pos::claim_block_taken(candidates, F, S, MAX)[at];
  }
}

TEST(pos_claim, nobody_needs_a_claim_in_the_free_part_of_a_block)
{
  EXPECT_EQ(pos::claim_needed(2000, 2000, F, S), 0u);
  EXPECT_EQ(pos::claim_needed(2000, F, F, S), 0u);
  EXPECT_EQ(pos::claim_needed(F, F, F, S), 0u);
  EXPECT_TRUE(pos::claim_fits(0, 2000, F, F, S));
  // without steps there is no rule
  EXPECT_EQ(pos::claim_needed(2000, 10 * F, F, 0), 0u);
}

TEST(pos_claim, past_the_free_part_a_unit_per_kilobyte_doubled_every_step)
{
  // the first step: a unit per 1024 bytes, rounded up
  EXPECT_EQ(pos::claim_needed(1024, F + 1, F, S), 1u);
  EXPECT_EQ(pos::claim_needed(1025, F + 1, F, S), 2u);
  EXPECT_EQ(pos::claim_needed(1, F + 1, F, S), 1u);
  EXPECT_EQ(pos::claim_needed(2048, F + S, F, S), 2u);
  // the next steps
  EXPECT_EQ(pos::claim_needed(2048, F + S + 1, F, S), 4u);
  EXPECT_EQ(pos::claim_needed(2048, F + 2 * S, F, S), 4u);
  EXPECT_EQ(pos::claim_needed(2048, F + 2 * S + 1, F, S), 8u);
  EXPECT_EQ(pos::claim_needed(2048, F + 10 * S + 1, F, S), 2u << 10);
  // as long as 64 bits hold it
  EXPECT_EQ(pos::claim_needed(1024, F + 63 * S + 1, F, S), UINT64_C(1) << 63);
  EXPECT_EQ(pos::claim_needed(2048, F + 63 * S + 1, F, S), NONE);
  EXPECT_EQ(pos::claim_needed(1, F + 64 * S + 1, F, S), NONE);
  EXPECT_EQ(pos::claim_needed(NONE, F + 1, F, S), (uint64_t)((((unsigned __int128)NONE) + 1023) / 1024));
  // what no claim fits
  EXPECT_FALSE(pos::claim_fits(NONE, 2048, F + 63 * S + 1, F, S));
  EXPECT_TRUE(pos::claim_fits(UINT64_C(1) << 63, 1024, F + 63 * S + 1, F, S));
  EXPECT_FALSE(pos::claim_fits((UINT64_C(1) << 63) - 1, 1024, F + 63 * S + 1, F, S));
  // the claim byte: a power of two, so a claim of 2^(k-1) units. In the second step 2048 bytes need 4 units, 2049 need 5
  EXPECT_TRUE(pos::claim_fits(claim_of(3), 2048, F + S + 1, F, S));
  EXPECT_FALSE(pos::claim_fits(claim_of(3), 2049, F + S + 1, F, S));
  EXPECT_FALSE(pos::claim_fits(claim_of(3), 4096, F + S + 1, F, S));   // needs 8 units, claims 4
  EXPECT_TRUE(pos::claim_fits(claim_of(4), 4096, F + S + 1, F, S));
}

TEST(pos_claim, without_claims_a_block_takes_its_free_part)
{
  std::vector<claim_candidate> c(30, claim_candidate{2048, 0});
  const std::vector<bool> taken = pos::claim_block_taken(c, F, S, MAX);
  EXPECT_EQ(std::count(taken.begin(), taken.end(), true), 10);
  // the first ten, as the pool has them
  for (size_t i = 0; i < c.size(); ++i)
    EXPECT_EQ(taken[i], i < 10) << i;
  const std::vector<size_t> order = pos::claim_block_order(c, F, S, MAX);
  ASSERT_EQ(order.size(), 10u);
  // when the free part is full, a small one does not get in either: it would move the others past it
  c.insert(c.begin() + 12, claim_candidate{100, 0});
  const std::vector<bool> again = pos::claim_block_taken(c, F, S, MAX);
  EXPECT_EQ(std::count(again.begin(), again.end(), true), 10);
  EXPECT_FALSE(again[12]);
  // but it gets in where there is room left
  std::vector<claim_candidate> d(9, claim_candidate{2048, 0});
  d.push_back(claim_candidate{100, 0});
  d.push_back(claim_candidate{2048, 0});
  const std::vector<bool> t = pos::claim_block_taken(d, F, S, MAX);
  EXPECT_TRUE(t[9]);
  EXPECT_FALSE(t[10]);
}

TEST(pos_claim, with_claims_the_block_puts_the_least_claim_per_byte_first)
{
  // the pool's order: the most claim per byte first
  std::vector<claim_candidate> c;
  for (uint8_t k = 20; k > 0; --k)
    c.push_back(claim_candidate{2048, claim_of(k)});
  for (int i = 0; i < 10; ++i)
    c.push_back(claim_candidate{2048, 0});
  const std::vector<size_t> order = pos::claim_block_order(c, F, S, MAX);
  std::vector<claim_candidate> block;
  for (size_t i: order)
    block.push_back(c[i]);
  uint64_t weight = 0;
  EXPECT_TRUE(keeps_rule(block, F, S, &weight));
  EXPECT_GT(weight, F);
  for (size_t i = 1; i < block.size(); ++i)
    EXPECT_LE((unsigned __int128)block[i - 1].claim * block[i].weight, (unsigned __int128)block[i].claim * block[i - 1].weight) << i;
  // the ones with the most claim are in, and the block is fuller than its free part
  EXPECT_EQ(order.back(), 0u);
  EXPECT_GT(order.size(), 10u);
}

TEST(pos_claim, the_proposer_never_makes_a_block_that_breaks_the_rule)
{
  std::mt19937_64 rng(2026);
  for (int round = 0; round < 300; ++round)
  {
    std::vector<claim_candidate> c;
    const size_t n = 1 + rng() % 80;
    for (size_t i = 0; i < n; ++i)
      c.push_back(claim_candidate{1 + rng() % 8000, rng() % 3 == 0 ? 0 : claim_of(1 + rng() % 24)});
    pool_sort(c);
    const uint64_t max_weight = 20000 + rng() % 200000, free_weight = rng() % 40000, step = 1 + rng() % 20000;
    const std::vector<size_t> order = pos::claim_block_order(c, free_weight, step, max_weight);
    std::vector<claim_candidate> block;
    std::vector<bool> seen(n, false);
    for (size_t i: order)
    {
      ASSERT_LT(i, n);
      ASSERT_FALSE(seen[i]);
      seen[i] = true;
      block.push_back(c[i]);
    }
    uint64_t weight = 0;
    EXPECT_TRUE(keeps_rule(block, free_weight, step, &weight)) << round;
    EXPECT_LE(weight, max_weight) << round;
    // a transaction that is left out would break the rule or the weight if it came first
    for (size_t i = 0; i < n; ++i)
    {
      if (seen[i])
        continue;
      std::vector<claim_candidate> more = block;
      more.insert(more.begin(), c[i]);
      uint64_t w = 0;
      EXPECT_FALSE(keeps_rule(more, free_weight, step, &w) && w <= max_weight) << round << " " << i;
    }
  }
}

TEST(pos_claim, the_advice_is_the_least_claim_that_the_proposer_takes)
{
  std::mt19937_64 rng(31);
  size_t zero = 0, some = 0, none = 0;
  for (int round = 0; round < 400; ++round)
  {
    std::vector<claim_candidate> c;
    const size_t n = rng() % 60;
    for (size_t i = 0; i < n; ++i)
      c.push_back(claim_candidate{1 + rng() % 6000, rng() % 4 == 0 ? 0 : claim_of(1 + rng() % 30)});
    const uint64_t weight = 1 + rng() % 6000;
    const uint8_t advice = pos::claim_advice(c, weight, F, S, MAX);
    // the least byte with which the proposer takes it
    uint8_t least = 255;
    for (unsigned k = 0; k <= rct::TAX_CLAIM_MAX; ++k)
      if (proposer_takes(c, weight, claim_of(k)))
      {
        least = k;
        break;
      }
    EXPECT_EQ(advice, least) << round;
    // and every higher claim gets it in as well
    if (least != 255)
      for (unsigned k = least; k <= rct::TAX_CLAIM_MAX; ++k)
        EXPECT_TRUE(proposer_takes(c, weight, claim_of(k))) << round << " " << k;
    (advice == 0 ? zero : advice == 255 ? none : some)++;
  }
  // the rounds cover all three answers
  EXPECT_GT(zero, 0u);
  EXPECT_GT(some, 0u);
}

TEST(pos_claim, the_advice_in_a_flood)
{
  // an empty pool: no claim needed
  EXPECT_EQ(pos::claim_advice({}, 2048, F, S, MAX), 0);
  // a pool full of transactions without a claim: the free part is taken, a new one needs a claim past it
  std::vector<claim_candidate> flood(200, claim_candidate{2048, 0});
  const uint8_t k = pos::claim_advice(flood, 2048, F, S, MAX);
  EXPECT_GT(k, 0);
  EXPECT_LT(k, 255);
  EXPECT_TRUE(proposer_takes(flood, 2048, claim_of(k)));
  EXPECT_FALSE(proposer_takes(flood, 2048, claim_of(k - 1)));
  // the flood claims too: a new one needs more
  std::vector<claim_candidate> claiming(200, claim_candidate{2048, claim_of(8)});
  const uint8_t k2 = pos::claim_advice(claiming, 2048, F, S, MAX);
  EXPECT_GT(k2, 8);
  // what is heavier than a block, or of no weight
  EXPECT_EQ(pos::claim_advice({}, MAX + 1, F, S, MAX), 255);
  EXPECT_EQ(pos::claim_advice({}, 0, F, S, MAX), 255);
  // what no claim gets in: the block is full of the most claim per byte
  std::vector<claim_candidate> top(200, claim_candidate{2048, claim_of(64)});
  EXPECT_EQ(pos::claim_advice(top, 2048, F, S, 20 * 2048), 255);
}

// The free part of the blocks follows what they hold (pos::next_free_weight), in millionths of a byte.
namespace
{
  const uint64_t U = pos::FREE_WEIGHT_UNITS, LEAST = F, MOST = 300000, RISE = 604800, FALL = 4 * RISE;

  uint64_t next(uint64_t free_weight, uint64_t txs_weight, uint64_t rise = RISE, uint64_t fall = FALL)
  {
    return pos::next_free_weight(free_weight, txs_weight, LEAST, MOST, rise, fall);
  }

  // days of blocks; weight(free part in bytes) says what each one's transactions weigh. (A hundredth of the blocks, each of
  // which moves the free part a hundred times as far.)
  template<typename W>
  uint64_t after(uint64_t free_weight, double days, const W &weight)
  {
    for (uint64_t i = 0; i < (uint64_t)(864 * days + 0.5); ++i)
      free_weight = next(free_weight, weight(free_weight / U), RISE / 100, FALL / 100);
    return free_weight;
  }
}

TEST(pos_free_weight, a_block_moves_it_by_its_share)
{
  // at the least it stays there while blocks do not go past it
  EXPECT_EQ(next(LEAST * U, 0), LEAST * U);
  EXPECT_EQ(next(LEAST * U, LEAST), LEAST * U);
  // the first byte past it
  EXPECT_EQ(next(LEAST * U, LEAST + 1), LEAST * U + U / RISE);
  EXPECT_EQ(next(LEAST * U, LEAST + 10240), LEAST * U + 10240 * U / RISE);
  // above the least every block takes its share, rounded up, whatever it holds
  const uint64_t f = 100000 * U;
  const uint64_t fall = ((100000 - LEAST) * U + FALL - 1) / FALL;
  EXPECT_EQ(next(f, 0), f - fall);
  EXPECT_EQ(next(f, 99999), f - fall);
  EXPECT_EQ(next(f, 100000), f - fall);
  EXPECT_EQ(next(f, 150000), f + 50000 * U / RISE - fall);
  // what goes past it is counted to the millionth of a byte
  EXPECT_EQ(next(f + 400000, 100001, 1, FALL), f + 400000 + 600000 - ((100000 - LEAST) * U + 400000 + FALL - 1) / FALL);
  // down to the least and no further, up to the most and no further
  EXPECT_EQ(next(LEAST * U + 1, 0), LEAST * U);
  EXPECT_EQ(next(LEAST * U + 1, 0, 1, 1), LEAST * U);
  EXPECT_EQ(next(f, 0, 1, 1), LEAST * U);
  EXPECT_EQ(next(f, 10 * MOST, 1, FALL), MOST * U);
  EXPECT_EQ(next(MOST * U, 2 * MOST), MOST * U);
}

TEST(pos_free_weight, no_number_breaks_it)
{
  for (const uint64_t f: {UINT64_C(0), UINT64_C(1), LEAST * U, MOST * U, NONE})
    for (const uint64_t w: {UINT64_C(0), UINT64_C(1), MOST, NONE / U, NONE})
      for (const uint64_t blocks: {UINT64_C(0), UINT64_C(1), RISE, NONE})
      {
        const uint64_t n = pos::next_free_weight(f, w, LEAST, MOST, blocks, blocks);
        EXPECT_GE(n, LEAST * U) << f << " " << w << " " << blocks;
        EXPECT_LE(n, MOST * U) << f << " " << w << " " << blocks;
        EXPECT_EQ(pos::next_free_weight(f, w, LEAST, LEAST, blocks, blocks), LEAST * U);
      }
  // a least above the most, or beyond what the header can hold
  EXPECT_EQ(pos::next_free_weight(LEAST * U, 0, LEAST, 1, 1, 1), LEAST * U);
  EXPECT_EQ(pos::next_free_weight(0, 0, NONE, NONE, 1, 1), NONE);
}

TEST(pos_free_weight, follows_what_blocks_hold_for_days)
{
  // blocks of 200 kB, every second. In the end blocks go past the free part by a fifth of what they have above the least. The
  // way there takes 5.6 days for all but a share of 1/e
  const auto busy = [](uint64_t) { return UINT64_C(200000); };
  const double end = 20480 + 0.8 * 179520;
  const auto way = [&](double days) { return end - 0.8 * 179520 * std::exp(-days * 1.25 / 7); };
  EXPECT_NEAR(after(LEAST * U, 1, busy) / U, way(1), 50);
  EXPECT_NEAR(after(LEAST * U, 7, busy) / U, way(7), 50);
  EXPECT_NEAR(after(LEAST * U, 30, busy) / U, way(30), 50);
  const uint64_t settled = after(LEAST * U, 200, busy);
  EXPECT_NEAR(settled / U, end, 2);
  // an hour of it is a kilobyte
  EXPECT_NEAR(after(LEAST * U, 1. / 24, busy) / U, LEAST + 1060, 30);
  // without the demand half of it is gone after 28 days * ln 2, and in the end all of it
  const auto quiet = [](uint64_t) { return UINT64_C(5000); };
  EXPECT_NEAR(after(settled, 19.408, quiet) / U, 20480 + 0.4 * 179520, 50);
  EXPECT_EQ(after(settled, 700, quiet), LEAST * U);
}

TEST(pos_free_weight, a_flood_without_claims_neither_raises_it_nor_holds_it_up)
{
  // what has no claim ends within the free part: full blocks of it at the least
  const auto flood = [](uint64_t free_bytes) { return free_bytes; };
  EXPECT_EQ(after(LEAST * U, 100, flood), LEAST * U);
  // and when it was raised before, it falls as fast as without the flood
  uint64_t with = 250000 * U, without = with;
  for (size_t i = 0; i < 200000; ++i)
  {
    with = next(with, with / U);
    without = next(without, 0);
    ASSERT_EQ(with, without) << i;
  }
  EXPECT_LT(with, 250000 * U);
}
