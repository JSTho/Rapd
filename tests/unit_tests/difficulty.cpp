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
#include <vector>

#include "cryptonote_basic/difficulty.h"

namespace
{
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
