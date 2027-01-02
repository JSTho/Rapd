// Copyright (c) 2026-2027, The Rapidly Project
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

#include <string>
#include <vector>

#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/trusted_history.h"
#include "pos/pos_types.h"

using namespace cryptonote;

namespace
{
  const uint64_t SLOTS_PER_EPOCH = 32;
  const size_t MAX_BLOCKS = SLOTS_PER_EPOCH;

  // The ids of a chain: blocks without anything in them, from the one that proof of stake starts from on. The first one of every
  // epoch names all before it.
  struct chain
  {
    const uint64_t anchor;
    std::vector<crypto::hash> ids;        // of the blocks from the anchor on
    std::vector<blobdata> blobs;
    pos::block_history history;

    // `mark`: chains with different ones have no block in common. Of every epoch the slot `empty` has no block
    chain(uint64_t anchor, size_t blocks, uint32_t mark = 0, uint64_t empty = 7): anchor(anchor)
    {
      crypto::hash id = crypto::cn_fast_hash(&mark, sizeof(mark));
      ids.push_back(id);
      blobs.push_back(blobdata());
      history.add(id);
      uint64_t slot = 0, named_epoch = 0;
      while (ids.size() <= blocks)
      {
        ++slot;
        if (slot % SLOTS_PER_EPOCH == empty)
          continue;
        block b;
        b.major_version = HF_VERSION_ETH_POS;
        b.minor_version = HF_VERSION_ETH_POS;
        b.timestamp = 1000 + 3 * slot;
        b.prev_id = ids.back();
        b.nonce = mark;
        b.pos_slot = slot;
        if (slot / SLOTS_PER_EPOCH > named_epoch)
        {
          named_epoch = slot / SLOTS_PER_EPOCH;
          b.pos_history.push_back(history.root());
        }
        b.miner_tx.version = 2;
        b.miner_tx.vin.push_back(txin_gen{(size_t)(anchor + ids.size())});
        set_pos_signatures_hash(b);
        b.invalidate_hashes();
        blobs.push_back(block_to_blob(b));
        ids.push_back(get_block_hash(b));
        history.add(ids.back());
      }
    }
    block at(uint64_t height) const
    {
      block b;
      EXPECT_TRUE(parse_and_validate_block_from_blob(blobs.at(height - anchor), b));
      return b;
    }
    const crypto::hash &id(uint64_t height) const { return ids.at(height - anchor); }

    // what a node shows of the block at this height, as Blockchain::get_history_proof() does
    history_proof proof(uint64_t height) const
    {
      history_proof p;
      for (; height > anchor; --height)
      {
        p.blocks.push_back(blobs.at(height - anchor));
        if (at(height).pos_history.empty())
          continue;
        p.count = height - anchor;
        crypto::hash sum = crypto::null_hash;
        for (uint64_t i = 0; i < p.count; ++i)
        {
          sum = pos::block_history::add(sum, ids.at(i));
          if ((i + 1) % pos::HISTORY_GROUP_BLOCKS == 0)
          {
            p.groups.push_back(sum);
            sum = crypto::null_hash;
          }
        }
        p.group = sum;
        break;
      }
      return p;
    }
    // the ids from one height on, as a peer names them
    std::vector<crypto::hash> names(uint64_t first, size_t count) const
    {
      const size_t from = first - anchor;
      return std::vector<crypto::hash>(ids.begin() + from, ids.begin() + std::min(ids.size(), from + count));
    }
  };

  bool knows_nothing(uint64_t, crypto::hash&) { return false; }

  std::string try_to_take(trusted_history &t, const history_proof &p, const uint64_t *anchor_height = NULL, const crypto::hash &anchor = crypto::null_hash, size_t max_blocks = MAX_BLOCKS)
  {
    std::string err;
    const bool taken = t.take(p, anchor_height, anchor, max_blocks, err);
    EXPECT_EQ(taken, err.empty()) << err;
    EXPECT_EQ(taken, t.proven());
    return err;
  }
}

TEST(trusted_history, what_is_wanted)
{
  const chain c(100, 200);
  trusted_history t;
  EXPECT_FALSE(t.wanted());
  EXPECT_FALSE(t.proven());
  EXPECT_FALSE(try_to_take(t, c.proof(250)).empty());

  t.trust(c.id(250));
  EXPECT_TRUE(t.wanted());
  EXPECT_EQ(0u, t.last_height());
  EXPECT_FALSE(t.vouches_for(250, c.id(250)));
  EXPECT_EQ("", try_to_take(t, c.proof(250)));
  EXPECT_FALSE(t.wanted());
  EXPECT_EQ(250u, t.last_height());
  EXPECT_EQ(100u, t.anchor_height());
  EXPECT_TRUE(t.vouches_for(250, c.id(250)));
  EXPECT_FALSE(t.vouches_for(250, c.id(249)));
  EXPECT_FALSE(t.vouches_for(251, c.id(251)));
  // the same again is no use
  std::string err;
  EXPECT_FALSE(t.take(c.proof(250), NULL, crypto::null_hash, MAX_BLOCKS, err));
  EXPECT_TRUE(t.proven());

  // a chain that has the block needs no proof, and what was shown stays for the case that the block leaves the chain
  t.found_on_chain(250);
  EXPECT_FALSE(t.wanted());
  t.not_on_chain();
  EXPECT_FALSE(t.wanted());
  EXPECT_TRUE(t.proven());

  t.forget_proof();
  EXPECT_TRUE(t.wanted());
  EXPECT_EQ(0u, t.last_height());
  t.found_on_chain(250);
  EXPECT_FALSE(t.wanted());
  EXPECT_EQ(250u, t.last_height());
  t.forget_proof();
  EXPECT_EQ(250u, t.last_height());

  // another block: nothing of the first one counts
  t.trust(c.id(260));
  EXPECT_TRUE(t.wanted());
  EXPECT_FALSE(t.vouches_for(250, c.id(250)));
  t.trust(crypto::null_hash);
  EXPECT_FALSE(t.wanted());
}

// Every block of two epochs, one after the other, on chains that start at different places
TEST(trusted_history, proofs_of_all_blocks)
{
  for (const uint64_t anchor: {1, 1000000})
  {
    const chain c(anchor, 2 * pos::HISTORY_GROUP_BLOCKS + 100);
    std::vector<uint64_t> heights;
    for (uint64_t i = 1; i <= 70; ++i)
      heights.push_back(anchor + i);
    for (const uint64_t around: {pos::HISTORY_GROUP_BLOCKS, 2 * pos::HISTORY_GROUP_BLOCKS})
      for (uint64_t i = around - 40; i <= around + 40; ++i)
        heights.push_back(anchor + i);
    for (const uint64_t height: heights)
    {
      SCOPED_TRACE(height - anchor);
      trusted_history t;
      t.trust(c.id(height));
      const history_proof p = c.proof(height);
      ASSERT_LE(p.blocks.size(), SLOTS_PER_EPOCH);
      EXPECT_EQ("", try_to_take(t, p, &anchor, c.id(anchor)));
      EXPECT_EQ(height, t.last_height());
      EXPECT_EQ(anchor, t.anchor_height());
      for (uint64_t h = height + 1 - p.blocks.size(); h <= height; ++h)
        EXPECT_TRUE(t.vouches_for(h, c.id(h)));
      EXPECT_FALSE(t.vouches_for(height - p.blocks.size(), c.id(height - p.blocks.size())));
    }
  }
}

TEST(trusted_history, proofs_that_do_not_hold)
{
  const uint64_t anchor = 500, height = anchor + pos::HISTORY_GROUP_BLOCKS + 300;
  const chain c(anchor, pos::HISTORY_GROUP_BLOCKS + 400), other(anchor, pos::HISTORY_GROUP_BLOCKS + 400, 1);
  const history_proof good = c.proof(height);
  ASSERT_GT(good.blocks.size(), 3u);
  ASSERT_EQ(1u, good.groups.size());
  const auto expect_bad = [&](const history_proof &p, const char *what)
  {
    trusted_history t;
    t.trust(c.id(height));
    EXPECT_NE("", try_to_take(t, p)) << what;
    EXPECT_TRUE(t.wanted());
    EXPECT_FALSE(t.vouches_for(height, c.id(height)));
    // and the good one is taken afterwards
    EXPECT_EQ("", try_to_take(t, good));
  };
  history_proof p;
  expect_bad(p, "nothing");
  expect_bad(other.proof(height), "another chain");
  expect_bad(c.proof(height - 1), "another block");
  expect_bad(c.proof(height + 1), "a block that stands on it");
  p = good;
  p.blocks.pop_back();
  expect_bad(p, "the first block of the epoch is missing");
  p = good;
  p.blocks.push_back(c.blobs.at(height - anchor - good.blocks.size()));
  expect_bad(p, "a block of the epoch before");
  p = good;
  p.blocks.erase(p.blocks.begin() + 1);
  expect_bad(p, "a block in the middle is missing");
  p = good;
  p.blocks.back() = other.proof(height).blocks.back();
  expect_bad(p, "a block of another chain");
  p = good;
  p.blocks[1].back() ^= 1;
  expect_bad(p, "a changed block");
  p = good;
  p.blocks.front() = "nothing that can be read";
  expect_bad(p, "garbage");
  p = good;
  ++p.count;
  expect_bad(p, "one id more");
  p = good;
  --p.count;
  expect_bad(p, "one id less");
  p = good;
  p.count += pos::HISTORY_GROUP_BLOCKS;
  expect_bad(p, "a group more");
  p = good;
  p.count = height + 1;
  expect_bad(p, "more ids than there are blocks");
  p = good;
  p.count = 0;
  expect_bad(p, "no ids");
  p = good;
  p.groups.clear();
  expect_bad(p, "no groups");
  p = good;
  p.groups.push_back(p.group);
  expect_bad(p, "the part of a group as a whole one");
  p = good;
  p.groups[0].data[5] ^= 1;
  expect_bad(p, "a changed group");
  p = good;
  p.group.data[5] ^= 1;
  expect_bad(p, "a changed part of a group");
  p = good;
  p.group = crypto::null_hash;
  expect_bad(p, "no part of a group");

  // more blocks than an epoch has
  trusted_history t;
  t.trust(c.id(height));
  EXPECT_NE("", try_to_take(t, good, NULL, crypto::null_hash, good.blocks.size() - 1));
  EXPECT_EQ("", try_to_take(t, good, NULL, crypto::null_hash, good.blocks.size()));
}

// Proof of stake started from the same block there and here.
TEST(trusted_history, where_proof_of_stake_starts)
{
  const uint64_t anchor = 500, below = anchor - 1, above = anchor + 1;
  const chain c(anchor, 200);
  for (const uint64_t height: {anchor + 3, anchor + 150})
  {
    // (in the first epoch the last block of the proof names that block itself)
    const bool first_epoch = height == anchor + 3;
    const history_proof p = c.proof(height);
    EXPECT_EQ(first_epoch, p.count == 0);
    const auto taken = [&](const uint64_t *anchor_height, const crypto::hash &anchor_id)
    {
      trusted_history t;
      t.trust(c.id(height));
      return try_to_take(t, p, anchor_height, anchor_id).empty();
    };
    EXPECT_TRUE(taken(NULL, crypto::null_hash));
    EXPECT_TRUE(taken(&anchor, crypto::null_hash));
    EXPECT_TRUE(taken(&anchor, c.id(anchor)));
    EXPECT_FALSE(taken(&below, crypto::null_hash));
    EXPECT_FALSE(taken(&above, crypto::null_hash));
    EXPECT_EQ(!first_epoch, taken(NULL, c.id(anchor + 1)));     // (later it shows when the ids are settled)
  }
  // in the first epoch there is nothing that is counted
  history_proof p = c.proof(anchor + 3);
  p.count = 1;
  trusted_history t;
  t.trust(c.id(anchor + 3));
  EXPECT_NE("", try_to_take(t, p));
  p.count = 0;
  p.groups.resize(1);
  EXPECT_NE("", try_to_take(t, p));
  p.groups.clear();
  p.group = c.id(anchor);
  EXPECT_NE("", try_to_take(t, p));
  p = c.proof(anchor + 3);
  p.blocks.pop_back();
  EXPECT_NE("", try_to_take(t, p, NULL, c.id(anchor)));
  // (whoever does not know where proof of stake starts cannot tell. Then the ids of the peer's blocks do)
  EXPECT_EQ("", try_to_take(t, p));
  EXPECT_EQ(anchor + 1, t.anchor_height());
}

TEST(trusted_history, a_peer_names_its_blocks)
{
  const uint64_t G = pos::HISTORY_GROUP_BLOCKS, anchor = 500, height = anchor + 2 * G + 300;
  const chain c(anchor, 2 * G + 500);
  const history_proof p = c.proof(height);
  const uint64_t named = height + 1 - p.blocks.size();       // the proof has the blocks from here on
  trusted_history t;
  t.trust(c.id(height));
  bool other_chain = true;
  // before there is a proof it has nothing to say
  EXPECT_EQ(100u, t.settle(anchor + 1, c.names(anchor + 1, 100), knows_nothing, other_chain));
  EXPECT_FALSE(other_chain);
  ASSERT_EQ("", try_to_take(t, p));

  const auto own_blocks_to = [&](uint64_t top) { return [&c, top](uint64_t h, crypto::hash &id) { if (h > top) return false; id = c.id(h); return true; }; };
  const auto settled = [&](uint64_t first, size_t count, const std::function<bool(uint64_t, crypto::hash&)> &own) {
    bool other = true;
    const size_t n = t.settle(first, c.names(first, count), own, other);
    EXPECT_FALSE(other);
    return n;
  };
  EXPECT_EQ(0u, settled(anchor + 1, 0, own_blocks_to(anchor)));
  // a part of a group says nothing
  EXPECT_EQ(0u, settled(anchor + 1, G - 2, own_blocks_to(anchor)));
  EXPECT_EQ(0u, t.noted());
  EXPECT_FALSE(t.vouches_for(anchor + 1, c.id(anchor + 1)));
  // the first group: its first id is that of the block that proof of stake started from, which the trusted block does not vouch for
  EXPECT_EQ(G - 1, settled(anchor + 1, G - 1, own_blocks_to(anchor)));
  EXPECT_EQ(G - 1, t.noted());
  EXPECT_TRUE(t.vouches_for(anchor + 1, c.id(anchor + 1)));
  EXPECT_TRUE(t.vouches_for(anchor + G - 1, c.id(anchor + G - 1)));
  EXPECT_FALSE(t.vouches_for(anchor + G, c.id(anchor + G)));
  EXPECT_FALSE(t.vouches_for(anchor + 1, c.id(anchor + 2)));
  // the list goes on in the middle of a group: what came before is noted, or this node's chain has it
  EXPECT_EQ(G - 1 + 10, settled(anchor + 1, G - 1 + 10, own_blocks_to(anchor)) + 10);
  EXPECT_EQ(0u, settled(anchor + G + 10, G - 11, own_blocks_to(anchor + G - 1)));
  EXPECT_EQ(G - 10, settled(anchor + G + 10, G - 10, own_blocks_to(anchor + G + 9)));
  EXPECT_TRUE(t.vouches_for(anchor + 2 * G - 1, c.id(anchor + 2 * G - 1)));
  EXPECT_FALSE(t.vouches_for(anchor + G + 9, c.id(anchor + G + 9)));
  // the part of a group at the end goes up to the blocks that the proof has itself
  EXPECT_EQ(0u, settled(anchor + 2 * G, named - anchor - 2 * G - 1, own_blocks_to(anchor)));
  EXPECT_EQ(named - anchor - 2 * G, settled(anchor + 2 * G, named - anchor - 2 * G, own_blocks_to(anchor)));
  EXPECT_TRUE(t.vouches_for(named - 1, c.id(named - 1)));
  // those need nothing else, and above the trusted block it has nothing to say
  EXPECT_EQ(3u, settled(named, 3, knows_nothing));
  EXPECT_EQ(200u, settled(height - 1, 200, knows_nothing));
  EXPECT_FALSE(t.vouches_for(height + 1, c.id(height + 1)));
  // all at once, and with blocks from before proof of stake
  trusted_history all;
  all.trust(c.id(height));
  ASSERT_EQ("", try_to_take(all, p));
  std::vector<crypto::hash> names(50);
  for (size_t i = 0; i < names.size(); ++i)
    names[i].data[0] = (char)(i + 1);
  const std::vector<crypto::hash> later = c.names(anchor, 2 * G + 400);
  names.insert(names.end(), later.begin(), later.end());
  EXPECT_EQ(names.size(), all.settle(anchor - 50, names, knows_nothing, other_chain));
  EXPECT_FALSE(other_chain);
  EXPECT_EQ(named - anchor - 1, all.noted());
  for (const uint64_t h: {anchor + 1, anchor + G, named - 1, named, height})
    EXPECT_TRUE(all.vouches_for(h, c.id(h)));
  EXPECT_FALSE(all.vouches_for(anchor, c.id(anchor)));
  EXPECT_FALSE(all.vouches_for(anchor - 1, names[49]));
  // only those before proof of stake: nothing is said about them
  EXPECT_EQ(50u, all.settle(anchor - 50, std::vector<crypto::hash>(names.begin(), names.begin() + 50), knows_nothing, other_chain));
  EXPECT_FALSE(other_chain);
  EXPECT_EQ(51u, all.settle(anchor - 50, std::vector<crypto::hash>(names.begin(), names.begin() + 53), knows_nothing, other_chain));
  EXPECT_FALSE(other_chain);

  all.forget_below(anchor + G);
  EXPECT_FALSE(all.vouches_for(anchor + G - 1, c.id(anchor + G - 1)));
  EXPECT_TRUE(all.vouches_for(anchor + G, c.id(anchor + G)));
  EXPECT_TRUE(all.vouches_for(height, c.id(height)));
}

// A peer that is on another chain is found out, wherever the two part.
TEST(trusted_history, a_peer_of_another_chain)
{
  const uint64_t G = pos::HISTORY_GROUP_BLOCKS, anchor = 500, height = anchor + G + 300;
  const chain c(anchor, G + 500), other(anchor, G + 500, 1);
  const history_proof p = c.proof(height);
  const uint64_t named = height + 1 - p.blocks.size();
  for (const uint64_t parts: {anchor, anchor + 1, anchor + G - 1, anchor + G, named - 1, named, height, height + 1})
  {
    SCOPED_TRACE(parts - anchor);
    trusted_history t;
    t.trust(c.id(height));
    ASSERT_EQ("", try_to_take(t, p));
    std::vector<crypto::hash> names = c.names(anchor, G + 400);
    const std::vector<crypto::hash> others = other.names(anchor, G + 400);
    std::copy(others.begin() + (parts - anchor), others.end(), names.begin() + (parts - anchor));
    bool other_chain = false;
    const size_t n = t.settle(anchor, names, knows_nothing, other_chain);
    EXPECT_EQ(parts <= height, other_chain);
    if (!other_chain)
    {
      EXPECT_EQ(names.size(), n);
      continue;
    }
    EXPECT_LE(n, parts - anchor + 1);
    for (uint64_t h = anchor; h < anchor + names.size(); ++h)
      EXPECT_FALSE(t.vouches_for(h, other.id(h))) << h;
    // (what comes before the group in which they part is settled)
    EXPECT_EQ(parts >= anchor + G, t.vouches_for(anchor + 1, c.id(anchor + 1)));
    // and the right one is taken afterwards
    EXPECT_EQ(G + 400, t.settle(anchor, c.names(anchor, G + 400), knows_nothing, other_chain));
    EXPECT_FALSE(other_chain);
    EXPECT_TRUE(t.vouches_for(anchor + 1, c.id(anchor + 1)));
  }
}

// In the first epoch no block names those before it: the proof has all of them.
TEST(trusted_history, a_trusted_block_of_the_first_epoch)
{
  const uint64_t anchor = 500;
  const chain c(anchor, 100), other(anchor, 100, 1);
  trusted_history t;
  t.trust(c.id(anchor + 20));
  ASSERT_EQ("", try_to_take(t, c.proof(anchor + 20), &anchor, c.id(anchor)));
  bool other_chain = true;
  EXPECT_EQ(60u, t.settle(anchor - 1, [&]() { std::vector<crypto::hash> n = c.names(anchor, 59); n.insert(n.begin(), crypto::hash{}); return n; }(), knows_nothing, other_chain));
  EXPECT_FALSE(other_chain);
  for (uint64_t h = anchor + 1; h <= anchor + 20; ++h)
    EXPECT_TRUE(t.vouches_for(h, c.id(h)));
  EXPECT_FALSE(t.vouches_for(anchor + 21, c.id(anchor + 21)));
  EXPECT_EQ(1u, t.settle(anchor, other.names(anchor, 50), knows_nothing, other_chain));
  EXPECT_TRUE(other_chain);
}
