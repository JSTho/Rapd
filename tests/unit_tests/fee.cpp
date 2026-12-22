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
// 
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#include "gtest/gtest.h"

#include "cryptonote_core/blockchain.h"

using namespace cryptonote;

namespace
{
  static uint64_t clamp_fee(uint64_t fee)
  {
    static uint64_t mask = 0;
    if (mask == 0)
    {
      mask = 1;
      for (size_t n = PER_KB_FEE_QUANTIZATION_DECIMALS; n < CRYPTONOTE_DISPLAY_DECIMAL_POINT; ++n)
        mask *= 10;
    }
    return (fee + mask - 1) / mask * mask;
  }

  //--------------------------------------------------------------------------------------------------------------------
  class fee : public ::testing::Test
  {
  };

  // try with blocks ~ 1GB. Passing 2 GB will break on 32 bit systems

  // The fee per kB of versions 6 to 9. X-CASH's base is 2000 atomic units per kB for a block reward of 1 X-CASH.
  TEST_F(fee, 10xcash)
  {
    // CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 and lower are clamped
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(10000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2, 3), clamp_fee(20000));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(10000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 / 2, 3), clamp_fee(20000));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(10000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 / 100, 3), clamp_fee(20000));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(10000000, 1, 3), 20000);

    // higher is inverse proportional
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(10000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 2, 3), clamp_fee(20000 / 2));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(10000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 10, 3), clamp_fee(20000 / 10));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(10000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 1000, 3), clamp_fee(20000 / 1000));
    // the base divided by 20000 is less than one atomic unit
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(10000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 20000ull, 3), 0);
  }

  TEST_F(fee, 1xcash)
  {
    // CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 and lower are clamped
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(1000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2, 3), clamp_fee(2000));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(1000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 / 2, 3), clamp_fee(2000));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(1000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 / 100, 3), clamp_fee(2000));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(1000000, 1, 3), 2000);

    // higher is inverse proportional
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(1000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 2, 3), clamp_fee(2000 / 2));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(1000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 10, 3), clamp_fee(2000 / 10));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(1000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 1000, 3), clamp_fee(2000 / 1000));
  }

  TEST_F(fee, dot3xcash)
  {
    // CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 and lower are clamped
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(300000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2, 3), clamp_fee(600));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(300000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 / 2, 3), clamp_fee(600));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(300000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 / 100, 3), clamp_fee(600));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(300000, 1, 3), 600);

    // higher is inverse proportional
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(300000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 2, 3), clamp_fee(600 / 2));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(300000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 10, 3), clamp_fee(600 / 10));
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(300000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 1000, 3), clamp_fee(600 / 1000));
  }

  // The fee per byte, in force from version 10 on: reward * 3000 / 300000 / median / 5.
  TEST_F(fee, per_byte)
  {
    // 152587.890625 X-CASH, the reward of a five minute block with 60% of all coins made
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(152587890625, 1, 13), 1017);
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(152587890625, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5, 13), 1017);
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(152587890625, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5 * 2, 13), 508);
    // the lowest reward of a five minute block, 10000 X-CASH
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(10000000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5, 13), 66);
    ASSERT_EQ(Blockchain::get_dynamic_base_fee(10000000000, CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5, 10), 66);
  }

  static bool is_more_or_less(double x, double y)
  {
    return fabs(y - x) < 0.001;
  }

  // Monero's is 166. X-CASH's base fee is ten times Monero's share of the block reward, so a tenth of the
  // multiplier makes the fees of a full block as large as the reward it loses.
  static const double MAX_MULTIPLIER = 16.6;

  TEST_F(fee, double_at_full)
  {
    static const uint64_t block_rewards[] = {
      190734863281ull, // the first block
      95367431640ull,
      10000000000ull, // minimum reward per block at 5min
      4000000000ull, // minimum reward per block at 2min
      2000000000ull, // minimum reward per block at 1min
    };
    static const uint64_t median_block_weights[] = {
      CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2,
      CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 2,
      CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 10,
      CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 1000,
      // with clamping, the formula does not hold for such large blocks and small fees
      // CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 * 20000ull
    };

    for (uint64_t block_reward: block_rewards)
    {
      for (uint64_t median_block_weight: median_block_weights)
      {
        ASSERT_TRUE(is_more_or_less(Blockchain::get_dynamic_base_fee(block_reward, median_block_weight, 3) * (median_block_weight / 1024.) * MAX_MULTIPLIER / (double)block_reward, 1.992 * 1000 / 1024));
      }
    }
  }
}
