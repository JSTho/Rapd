// Copyright (c) 2017-2018, The X-CASH Project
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

#include <boost/uuid/uuid.hpp>
#include "gtest/gtest.h"
#include "crypto/crypto.h"
#include "cryptonote_protocol/cryptonote_protocol_defs.h"
#include "cryptonote_protocol/block_queue.h"

static const boost::uuids::uuid &uuid1()
{
  static const boost::uuids::uuid uuid = crypto::rand<boost::uuids::uuid>();
  return uuid;
}

static const boost::uuids::uuid &uuid2()
{
  static const boost::uuids::uuid uuid = crypto::rand<boost::uuids::uuid>();
  return uuid;
}

TEST(block_queue, empty)
{
  cryptonote::block_queue bq;
  ASSERT_EQ(bq.get_max_block_height(), 0);
}

TEST(block_queue, add_stepwise)
{
  cryptonote::block_queue bq;
  bq.add_blocks(0, 200, uuid1());
  ASSERT_EQ(bq.get_max_block_height(), 199);
  bq.add_blocks(200, 200, uuid1());
  ASSERT_EQ(bq.get_max_block_height(), 399);
  bq.add_blocks(401, 200, uuid1());
  ASSERT_EQ(bq.get_max_block_height(), 600);
  bq.add_blocks(400, 10, uuid1());
  ASSERT_EQ(bq.get_max_block_height(), 600);
}

TEST(block_queue, flush_uuid)
{
  cryptonote::block_queue bq;

  bq.add_blocks(0, 200, uuid1());
  ASSERT_EQ(bq.get_max_block_height(), 199);
  bq.add_blocks(200, 200, uuid2());
  ASSERT_EQ(bq.get_max_block_height(), 399);
  bq.flush_spans(uuid2());
  ASSERT_EQ(bq.get_max_block_height(), 199);
  bq.flush_spans(uuid1());
  ASSERT_EQ(bq.get_max_block_height(), 0);

  bq.add_blocks(0, 200, uuid1());
  ASSERT_EQ(bq.get_max_block_height(), 199);
  bq.add_blocks(200, 200, uuid2());
  ASSERT_EQ(bq.get_max_block_height(), 399);
  bq.flush_spans(uuid1());
  ASSERT_EQ(bq.get_max_block_height(), 399);
  bq.add_blocks(0, 200, uuid1());
  ASSERT_EQ(bq.get_max_block_height(), 399);
}

TEST(block_queue, reserve_span_same_height_different_hashes)
{
  const std::vector<crypto::hash> first_hashes{crypto::rand<crypto::hash>(), crypto::rand<crypto::hash>()};
  const std::vector<crypto::hash> conflicting_hashes{crypto::rand<crypto::hash>(), crypto::rand<crypto::hash>()};

  for (const auto &connection_id: {uuid1(), uuid2()})
  {
    cryptonote::block_queue bq;
    ASSERT_EQ(bq.reserve_span(100, 101, 2, uuid1(), first_hashes),
        std::make_pair(uint64_t(100), uint64_t(2)));
    ASSERT_EQ(bq.reserve_span(100, 101, 2, connection_id, conflicting_hashes),
        std::make_pair(uint64_t(0), uint64_t(0)));

    std::vector<crypto::hash> hashes;
    boost::uuids::uuid owner;
    boost::posix_time::ptime time;
    ASSERT_EQ(bq.get_next_span_if_scheduled(hashes, owner, time),
        std::make_pair(uint64_t(100), uint64_t(2)));
    ASSERT_EQ(owner, uuid1());
    ASSERT_EQ(hashes, first_hashes);
    for (const auto &hash: first_hashes)
      ASSERT_TRUE(bq.requested(hash));
    for (const auto &hash: conflicting_hashes)
      ASSERT_FALSE(bq.requested(hash));

    bq.flush_spans(uuid1());
    ASSERT_EQ(bq.reserve_span(100, 101, 2, connection_id, conflicting_hashes),
        std::make_pair(uint64_t(100), uint64_t(2)));
    for (const auto &hash: first_hashes)
      ASSERT_FALSE(bq.requested(hash));
    for (const auto &hash: conflicting_hashes)
      ASSERT_TRUE(bq.requested(hash));
  }
}

TEST(block_queue, reserve_span_skips_requested_prefix)
{
  const std::vector<crypto::hash> hashes{
    crypto::rand<crypto::hash>(), crypto::rand<crypto::hash>(),
    crypto::rand<crypto::hash>(), crypto::rand<crypto::hash>()};
  cryptonote::block_queue bq;

  ASSERT_EQ(bq.reserve_span(100, 103, 2, uuid1(), hashes),
      std::make_pair(uint64_t(100), uint64_t(2)));
  ASSERT_EQ(bq.reserve_span(100, 103, 2, uuid2(), hashes),
      std::make_pair(uint64_t(102), uint64_t(2)));
  bq.flush_spans(uuid1());
  ASSERT_FALSE(bq.requested(hashes[0]));
  ASSERT_FALSE(bq.requested(hashes[1]));
  ASSERT_TRUE(bq.requested(hashes[2]));
  ASSERT_TRUE(bq.requested(hashes[3]));
}

TEST(block_queue, reserve_does_not_overlap_later_span)
{
  cryptonote::block_queue bq;
  std::vector<crypto::hash> hashes;
  hashes.reserve(100);
  for (size_t i = 0; i < 100; ++i)
    hashes.push_back(crypto::rand<crypto::hash>());

  ASSERT_EQ(bq.reserve_span(1, 100, 28, uuid1(), hashes), std::make_pair(uint64_t{1}, uint64_t{28}));
  ASSERT_EQ(bq.reserve_span(1, 100, 28, uuid1(), hashes), std::make_pair(uint64_t{29}, uint64_t{28}));
  ASSERT_EQ(bq.reserve_span(1, 100, 28, uuid1(), hashes), std::make_pair(uint64_t{57}, uint64_t{28}));

  ASSERT_TRUE(bq.remove_span(29));

  // A recalculated, larger sync size must fill only the gap, without
  // overlapping the span which is already reserved at height 57.
  ASSERT_EQ(bq.reserve_span(1, 100, 36, uuid2(), hashes), std::make_pair(uint64_t{29}, uint64_t{28}));
}

// Old blocks are asked for in different forms, and not every peer has all of them.
TEST(block_queue, a_span_has_blocks_of_one_form)
{
  cryptonote::block_queue bq;
  std::vector<crypto::hash> hashes;
  for (size_t i = 0; i < 20; ++i)
    hashes.push_back(crypto::rand<crypto::hash>());
  const boost::posix_time::ptime now = boost::posix_time::microsec_clock::universal_time();
  const auto form = [](uint64_t height) { return height < 104 || height == 112 ? -1 : height < 108 ? 1 : height < 112 ? 3 : 0; };
  const auto reserve = [&](const boost::uuids::uuid &connection_id, const std::function<int(uint64_t)> &f) { return bq.reserve_span(100, 119, 5, connection_id, hashes, now, f); };
  ASSERT_EQ(reserve(uuid1(), form), std::make_pair(uint64_t{104}, uint64_t{4}));
  ASSERT_EQ(reserve(uuid1(), form), std::make_pair(uint64_t{108}, uint64_t{4}));
  ASSERT_EQ(reserve(uuid1(), form), std::make_pair(uint64_t{113}, uint64_t{5}));
  ASSERT_EQ(reserve(uuid1(), form), std::make_pair(uint64_t{118}, uint64_t{2}));
  ASSERT_EQ(reserve(uuid1(), form), std::make_pair(uint64_t{0}, uint64_t{0}));
  // what that peer does not have another one can bring
  ASSERT_EQ(bq.get_next_needed_height(100), 100u);
  ASSERT_EQ(reserve(uuid2(), nullptr), std::make_pair(uint64_t{100}, uint64_t{4}));
  ASSERT_EQ(bq.get_next_needed_height(100), 112u);
  ASSERT_EQ(reserve(uuid2(), nullptr), std::make_pair(uint64_t{112}, uint64_t{1}));
  ASSERT_EQ(reserve(uuid2(), nullptr), std::make_pair(uint64_t{0}, uint64_t{0}));
  ASSERT_EQ(bq.get_next_needed_height(100), 120u);
}

// A peer need not bring all blocks of a span at once: what is missing is asked for again.
TEST(block_queue, a_span_ends_with_the_blocks_that_have_come)
{
  cryptonote::block_queue bq;
  std::vector<crypto::hash> hashes;
  for (size_t i = 0; i < 10; ++i)
    hashes.push_back(crypto::rand<crypto::hash>());
  ASSERT_EQ(bq.reserve_span(100, 109, 10, uuid1(), hashes), std::make_pair(uint64_t{100}, uint64_t{10}));
  bq.add_blocks(100, std::vector<cryptonote::block_complete_entry>(4), uuid1(), epee::net_utils::network_address{}, 1.f, 10);
  for (size_t i = 0; i < hashes.size(); ++i)
  {
    ASSERT_EQ(bq.requested(hashes[i]), i < 4) << i;
    ASSERT_EQ(bq.have_height(hashes[i]), i < 4 ? 100 + i : std::numeric_limits<uint64_t>::max()) << i;
  }
  ASSERT_EQ(bq.get_max_block_height(), 103u);
  ASSERT_EQ(bq.get_next_needed_height(100), 104u);
  ASSERT_EQ(bq.reserve_span(100, 109, 10, uuid2(), hashes), std::make_pair(uint64_t{104}, uint64_t{6}));
  ASSERT_TRUE(bq.requested(hashes[9]));
}

TEST(block_queue, next_block_is_the_first_one_that_is_here)
{
  cryptonote::block_queue bq;
  uint64_t start = 0;
  cryptonote::blobdata blob;
  boost::uuids::uuid from{};
  ASSERT_FALSE(bq.get_next_block(start, blob, from));
  // asked for, and not here yet
  bq.add_blocks(100, 2, uuid1());
  ASSERT_FALSE(bq.get_next_block(start, blob, from));

  const auto add = [&bq](uint64_t height, const char *first, const char *second, const boost::uuids::uuid &connection_id)
  {
    std::vector<cryptonote::block_complete_entry> blocks(2);
    blocks[0].block = first;
    blocks[1].block = second;
    bq.add_blocks(height, std::move(blocks), connection_id, epee::net_utils::network_address{}, 1.f, 10);
  };
  add(104, "104", "105", uuid1());
  ASSERT_TRUE(bq.get_next_block(start, blob, from));
  ASSERT_EQ(start, 104u);
  ASSERT_EQ(blob, "104");
  ASSERT_EQ(from, uuid1());
  add(102, "102", "103", uuid2());
  ASSERT_TRUE(bq.get_next_block(start, blob, from));
  ASSERT_EQ(start, 102u);
  ASSERT_EQ(blob, "102");
  ASSERT_EQ(from, uuid2());

  // the same one as get_next_span() gives
  uint64_t height = 0;
  std::vector<cryptonote::block_complete_entry> blocks;
  boost::uuids::uuid owner;
  epee::net_utils::network_address address;
  ASSERT_TRUE(bq.get_next_span(height, blocks, owner, address));
  ASSERT_EQ(height, 102u);
  ASSERT_EQ(owner, from);
  ASSERT_EQ(blocks.size(), 2u);
  ASSERT_EQ(blocks[0].block, blob);
  bq.remove_spans(uuid2(), 102);
  ASSERT_TRUE(bq.get_next_block(start, blob, from));
  ASSERT_EQ(blob, "104");
  ASSERT_EQ(from, uuid1());
}
