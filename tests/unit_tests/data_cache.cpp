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

#include "gtest/gtest.h"

#include <cstdint>
#include <thread>
#include <vector>

#include "common/data_cache.h"

TEST(data_cache, has_what_was_added)
{
  tools::data_cache<int> cache(3);
  EXPECT_EQ(cache.size(), 0u);
  EXPECT_FALSE(cache.has(0));
  cache.add(0);
  cache.add(7);
  EXPECT_TRUE(cache.has(0));
  EXPECT_TRUE(cache.has(7));
  EXPECT_FALSE(cache.has(1));
  EXPECT_EQ(cache.size(), 2u);
}

TEST(data_cache, the_oldest_makes_room)
{
  tools::data_cache<int> cache(3);
  for (int i = 0; i < 100; ++i)
  {
    cache.add(i);
    for (int k = 0; k < 100; ++k)
      ASSERT_EQ(cache.has(k), k <= i && k + 3 > i) << i << " " << k;
    ASSERT_EQ(cache.size(), i < 3 ? i + 1u : 3u);
  }
}

// one that is there already stays where it is, and takes no second place
TEST(data_cache, a_second_time_changes_nothing)
{
  tools::data_cache<int> cache(3);
  for (const int i: {1, 2, 1, 3, 1, 3, 2})
    cache.add(i);
  EXPECT_EQ(cache.size(), 3u);
  cache.add(4);
  EXPECT_FALSE(cache.has(1));
  EXPECT_TRUE(cache.has(2));
  EXPECT_TRUE(cache.has(3));
  EXPECT_TRUE(cache.has(4));
  // one that had to go can come again
  cache.add(1);
  EXPECT_TRUE(cache.has(1));
  EXPECT_FALSE(cache.has(2));
  EXPECT_EQ(cache.size(), 3u);
}

TEST(data_cache, without_room_it_has_nothing)
{
  tools::data_cache<int> cache(0);
  cache.add(1);
  EXPECT_FALSE(cache.has(1));
  EXPECT_EQ(cache.size(), 0u);
}

TEST(data_cache, for_several_threads)
{
  constexpr unsigned THREADS = 4, EACH = 5000, ROOM = 1000;
  tools::data_cache<uint64_t> cache(ROOM);
  std::vector<unsigned> wrong(THREADS);
  std::vector<std::thread> threads;
  for (unsigned t = 0; t < THREADS; ++t)
    threads.emplace_back([&cache, &wrong, t]() {
      for (uint64_t i = 0; i < EACH; ++i)
      {
        // (numbers of this thread alone; one that nobody adds is never there)
        cache.add(THREADS * i + t);
        wrong[t] += cache.has(THREADS * (uint64_t)EACH + i);
        wrong[t] += cache.size() > ROOM;
      }
    });
  for (std::thread &thread: threads)
    thread.join();
  for (const unsigned n: wrong)
    EXPECT_EQ(n, 0u);
  EXPECT_EQ(cache.size(), ROOM);
  size_t found = 0;
  for (uint64_t i = 0; i < THREADS * EACH; ++i)
    found += cache.has(i);
  EXPECT_EQ(found, ROOM);
}
