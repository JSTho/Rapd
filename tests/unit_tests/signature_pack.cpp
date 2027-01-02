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


// The signatures of a block as the database has them: without the paths of the trees, whose nodes stand for themselves.

#include "gtest/gtest.h"

#include <cstring>
#include <map>
#include <random>
#include <string>
#include <vector>

#include "pos/pos_config.h"
#include "pos/pos_state.h"
#include "pos/signature_pack.h"
#include "pos_test_keys.h"

namespace
{
  const uint64_t GENESIS_TIME = 1700000000;

  // the nodes of trees, as a database has them: each of them once
  struct node_store
  {
    std::map<std::pair<uint64_t, uint32_t>, std::string> nodes;
    size_t asked = 0;

    void add(const std::vector<pos::tree_node> &more)
    {
      for (const pos::tree_node &n: more)
      {
        const std::string value(reinterpret_cast<const char*>(n.value.data), sizeof(n.value.data));
        const auto added = nodes.emplace(std::make_pair(n.tree, n.place), value);
        EXPECT_EQ(added.first->second, value) << "two signatures do not agree about a node";
      }
    }
    pos::find_node find()
    {
      return [this](uint64_t tree, uint32_t place, pos::lms::node &value) {
        ++asked;
        const auto it = nodes.find(std::make_pair(tree, place));
        if (it == nodes.end())
          return false;
        memcpy(value.data, it->second.data(), sizeof(value.data));
        return true;
      };
    }
  };

  // what stands at the end of a block
  std::string as_in_block(const pos::hash_signature &block_signature, const pos::block_body &body)
  {
    std::string blob, own;
    EXPECT_TRUE(pos::signatures_to_blob(body, blob));
    EXPECT_LT(block_signature.data.size(), 1u << 14);
    if (block_signature.data.size() >= 128)
      own += (char)(block_signature.data.size() | 128);
    own += (char)(block_signature.data.size() >= 128 ? block_signature.data.size() >> 7 : block_signature.data.size());
    return own + block_signature.data + blob;
  }

  class signature_pack: public ::testing::Test
  {
  protected:
    const pos::config c = pos_test::small_keys(pos::test_config());
    node_store m_store;

    std::shared_ptr<const pos::period_keys> keys(uint64_t validator, uint64_t epoch) const
    {
      return pos_test::keys_of_epoch(pos_test::secret_key(validator), GENESIS_TIME, epoch, c);
    }
    uint64_t period(uint64_t epoch) const { return pos::key_period(GENESIS_TIME, epoch, c); }

    struct signed_block
    {
      pos::hash_signature signature;
      pos::block_body body;
      pos::block_signers signers;
    };
    // a block of a slot, with the votes of these validators for each of the epochs
    signed_block make(uint64_t slot, uint64_t proposer, const std::vector<std::pair<uint64_t, std::vector<uint64_t>>> &votes) const
    {
      signed_block b;
      const uint64_t epoch = c.epoch_at_slot(slot);
      EXPECT_TRUE(keys(proposer, epoch)->sign_block(GENESIS_TIME, slot, pos::sha256("block " + std::to_string(slot)), b.signature));
      b.signers.proposer = proposer;
      b.signers.period = period(epoch);
      b.signers.block_levels = keys(proposer, epoch)->blocks().params().height;
      b.signers.vote_levels = keys(proposer, epoch)->votes().params().height;
      for (const auto &v: votes)
      {
        pos::attestation a;
        a.data.target.epoch = v.first;
        a.aggregation_bits = pos::bitlist(v.second.size() + 3);
        pos::block_signers::voters voters;
        voters.period = period(v.first);
        for (size_t i = 0; i < v.second.size(); ++i)
        {
          a.aggregation_bits.set(i + 1);
          a.signatures.emplace_back();
          EXPECT_TRUE(keys(v.second[i], v.first)->sign_vote(GENESIS_TIME, v.first, pos::sha256("vote of epoch " + std::to_string(v.first)), a.signatures.back()));
          voters.validators.push_back(v.second[i]);
        }
        b.body.attestations.push_back(a);
        b.signers.votes.push_back(voters);
      }
      return b;
    }
    // everything else that is signed in a block
    void add_others(signed_block &b, uint64_t epoch) const
    {
      for (uint64_t validator: {3, 4})
        b.body.key_announcements.push_back(pos_test::announcement(validator, *keys(validator, epoch)));
      pos::signed_voluntary_exit e{};
      e.message.epoch = epoch;
      e.message.validator_index = 5;
      e.signature.data = "an exit's signature";
      b.body.voluntary_exits.push_back(e);
    }
    // into the store and out of it
    std::string there_and_back(const signed_block &b, size_t *packed_size = NULL, size_t *n_nodes = NULL)
    {
      std::string packed, res;
      std::vector<pos::tree_node> nodes;
      EXPECT_TRUE(pos::pack_signatures(b.signature, b.body, b.signers, packed, nodes));
      m_store.add(nodes);
      if (packed_size)
        *packed_size = packed.size();
      if (n_nodes)
        *n_nodes = nodes.size();
      m_store.asked = 0;
      EXPECT_TRUE(pos::unpack_signatures(packed.data(), packed.size(), m_store.find(), res));
      EXPECT_EQ(m_store.asked, nodes.size());
      return res;
    }
  };
}

TEST_F(signature_pack, come_back_as_they_were)
{
  // the whole of a period (eight epochs): every validator votes in each of its epochs
  size_t bytes = 0, packed = 0, named = 0, signatures = 0;
  uint64_t first, last;
  pos::get_period_epochs(GENESIS_TIME, period(0) + 1, c, first, last);
  ASSERT_EQ(last, first + 7);
  for (uint64_t epoch = first; epoch < first + 8; ++epoch)
  {
    signed_block b = make(epoch * c.slots_per_epoch + 1, 7, {{epoch, {1, 2, 3}}, {epoch - 1, {4, 5}}});
    if (epoch % 3 == 0)
      add_others(b, epoch);
    size_t size, nodes;
    const std::string whole = as_in_block(b.signature, b.body);
    EXPECT_EQ(there_and_back(b, &size, &nodes), whole);
    EXPECT_EQ(nodes, b.signers.block_levels + 5 * b.signers.vote_levels);
    EXPECT_LT(size + nodes * pos::lms::HASH_SIZE, whole.size() + 40);
    bytes += whole.size();
    packed += size;
    named += nodes;
    signatures += 5;
  }
  // (a tree of 8 one-time keys has 14 nodes below its root. The last one of the keys is the only one that needs the node of the one before)
  size_t of_votes = 0;
  for (const auto &n: m_store.nodes)
    of_votes += !(n.first.first & 1);
  EXPECT_EQ(of_votes, 3u * 14 + 2 * 13 + 2 * 3);      // (4 and 5 vote with the last key of the period before, and not with the last one of this)
  EXPECT_LT(m_store.nodes.size(), named);
  EXPECT_LT(packed + m_store.nodes.size() * pos::lms::HASH_SIZE, bytes);
}

TEST_F(signature_pack, that_nobody_knows_the_signers_of)
{
  signed_block b = make(9, 7, {{1, {1, 2}}, {0, {3}}});
  add_others(b, 1);
  const std::string whole = as_in_block(b.signature, b.body);
  // none at all
  const std::string packed = pos::pack_signatures(whole);
  std::string res;
  ASSERT_TRUE(pos::unpack_signatures(packed.data(), packed.size(), m_store.find(), res));
  EXPECT_EQ(res, whole);
  EXPECT_EQ(m_store.asked, 0u);
  EXPECT_LT(packed.size(), whole.size() + 8);
  // not those of the second attestation, or too few of them
  size_t nodes;
  b.signers.votes.pop_back();
  EXPECT_EQ(there_and_back(b, NULL, &nodes), whole);
  EXPECT_EQ(nodes, b.signers.block_levels + 2 * b.signers.vote_levels);
  b.signers.votes[0].validators.pop_back();
  EXPECT_EQ(there_and_back(b, NULL, &nodes), whole);
  EXPECT_EQ(nodes, b.signers.block_levels);
  // no trees
  b.signers.block_levels = b.signers.vote_levels = 0;
  EXPECT_EQ(there_and_back(b, NULL, &nodes), whole);
  EXPECT_EQ(nodes, 0u);
  // a body that is none: the bits name more voters than there are signatures
  b.body.attestations[0].signatures.pop_back();
  std::string text;
  std::vector<pos::tree_node> left_out;
  EXPECT_FALSE(pos::pack_signatures(b.signature, b.body, b.signers, text, left_out));
}

// What is not a signature of such a tree is kept as it is. (A block that is not checked any more could have anything there.)
TEST_F(signature_pack, of_any_form)
{
  const signed_block good = make(9, 7, {{1, {1, 2, 3, 4}}});
  std::mt19937 random(1);
  for (size_t round = 0; round < 300; ++round)
  {
    signed_block b = good;
    std::vector<pos::hash_signature*> all{&b.signature};
    for (pos::hash_signature &s: b.body.attestations[0].signatures)
      all.push_back(&s);
    for (pos::hash_signature *s: all)
    {
      switch (random() % 8)
      {
        case 0: s->data.clear(); break;
        case 1: s->data.resize(random() % s->data.size()); break;
        case 2: s->data.append(random() % 30, 'x'); break;
        case 3: s->data[0] = (char)random(); break;               // the one-time key's number
        case 4: s->data[3] ^= (char)(1 + random() % 15); break;
        case 5: s->data[7] ^= 1; break;                           // the first type
        case 6: s->data[s->data.size() - b.signers.vote_levels * pos::lms::HASH_SIZE - 1] ^= 1; break;    // the second type
      }
    }
    // (changed signatures can say other things about the same node, which a database would not have taken)
    node_store store;
    std::string packed, res;
    std::vector<pos::tree_node> nodes;
    ASSERT_TRUE(pos::pack_signatures(b.signature, b.body, b.signers, packed, nodes));
    bool twice = false;
    for (const pos::tree_node &n: nodes)
      twice |= !store.nodes.emplace(std::make_pair(n.tree, n.place), std::string(reinterpret_cast<const char*>(n.value.data), sizeof(n.value.data))).second;
    ASSERT_FALSE(twice);    // (every signature here is of a validator of its own)
    ASSERT_TRUE(pos::unpack_signatures(packed.data(), packed.size(), store.find(), res));
    ASSERT_EQ(res, as_in_block(b.signature, b.body)) << round;
  }
}

TEST_F(signature_pack, that_are_damaged)
{
  signed_block b = make(9, 7, {{1, {1, 2}}, {0, {3}}});
  add_others(b, 1);
  const std::string whole = as_in_block(b.signature, b.body);
  std::string packed, res;
  std::vector<pos::tree_node> nodes;
  ASSERT_TRUE(pos::pack_signatures(b.signature, b.body, b.signers, packed, nodes));
  // a node is missing
  EXPECT_FALSE(pos::unpack_signatures(packed.data(), packed.size(), m_store.find(), res));
  m_store.add(nodes);
  for (const pos::tree_node &n: nodes)
  {
    node_store without = m_store;
    without.nodes.erase(std::make_pair(n.tree, n.place));
    EXPECT_FALSE(pos::unpack_signatures(packed.data(), packed.size(), without.find(), res));
  }
  // more than was allowed for (the limit leaves a little room, as the size of a number is not known before)
  EXPECT_TRUE(pos::unpack_signatures(packed.data(), packed.size(), m_store.find(), res, whole.size() + 16));
  EXPECT_FALSE(pos::unpack_signatures(packed.data(), packed.size(), m_store.find(), res, whole.size() - 1));
  EXPECT_FALSE(pos::unpack_signatures(packed.data(), packed.size(), m_store.find(), res, 0));
  EXPECT_LE(res.size(), whole.size());
  // cut off: it is never all of it
  for (size_t size = 0; size < packed.size(); ++size)
  {
    const std::string part(packed, 0, size);
    EXPECT_FALSE(pos::unpack_signatures(part.data(), part.size(), m_store.find(), res) && res == whole);
    EXPECT_LE(res.size(), whole.size());
  }
  EXPECT_FALSE(pos::unpack_signatures(packed.data(), 0, m_store.find(), res));
  // changed: whatever comes out is not larger than allowed
  const pos::find_node anything = [](uint64_t, uint32_t, pos::lms::node &value) { memset(value.data, 1, sizeof(value.data)); return true; };
  std::mt19937 random(2);
  size_t unpacked = 0;
  for (size_t round = 0; round < 20000; ++round)
  {
    std::string text = packed;
    for (size_t n = 1 + random() % 3; n > 0; --n)
      text[random() % 2 ? random() % 20 : random() % text.size()] = (char)random();
    unpacked += pos::unpack_signatures(text.data(), text.size(), anything, res, 2 * whole.size());
    ASSERT_LE(res.size(), 2 * whole.size());
  }
  EXPECT_GT(unpacked, 1000u);
}

TEST(tree_nodes, have_numbers_of_their_own)
{
  // the nodes beside the paths of all one-time keys of a tree with 16 of them: 30, and each of them in one place
  std::map<uint32_t, std::pair<uint32_t, uint32_t>> places;
  uint32_t newest = 0;
  for (uint32_t leaf = 0; leaf < 16; ++leaf)
  {
    uint32_t first_new = 0;
    for (uint32_t level = 0; level < 4; ++level)
    {
      const std::pair<uint32_t, uint32_t> node(level, (leaf >> level) ^ 1);
      const auto added = places.emplace(pos::node_place(leaf, level), node);
      EXPECT_EQ(added.first->second, node);
      // (the numbers follow the order in which the nodes come to be needed)
      if (added.second)
      {
        EXPECT_TRUE(places.size() == 1 || pos::node_place(leaf, level) > newest);
        newest = std::max(newest, pos::node_place(leaf, level));
        ++first_new;
      }
    }
    EXPECT_GE(first_new, 1u);
  }
  EXPECT_EQ(places.size(), 30u);

  EXPECT_LT(pos::tree_number(5, 0xffffffff, true), pos::first_tree_number(6));
  EXPECT_EQ(pos::first_tree_number(6), pos::tree_number(6, 0, false));
  EXPECT_NE(pos::tree_number(6, 1, false), pos::tree_number(6, 1, true));
  EXPECT_NE(pos::tree_number(6, 1, false), pos::tree_number(6, 0, true));
}
