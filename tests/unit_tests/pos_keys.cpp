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

#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <boost/thread/thread.hpp>

#include "pos/lms.h"
#include "pos/pos_config.h"
#include "pos/pos_state.h"
#include "pos/validator_keys.h"
#include "string_tools.h"

#include "pos_test_keys.h"
#include "pos_vectors.h"

// The hash-based one-time keys of the validators: the signature scheme, which one-time key signs what, and the
// keys that a state knows. How the chain learns them is in pos.cpp.

namespace
{
  std::string unhex(const std::string &hex)
  {
    std::string bytes;
    if (!epee::string_tools::parse_hexstr_to_binbuff(hex, bytes))
      throw std::runtime_error("not hexadecimal");
    return bytes;
  }

  std::string hex(const void *data, size_t size)
  {
    return epee::string_tools::buff_to_hex_nodelimer(std::string(static_cast<const char*>(data), size));
  }

  pos::lms::identifier test_identifier(uint64_t n)
  {
    pos::lms::identifier id;
    memcpy(id.data, pos::sha256("identifier " + std::to_string(n)).data, sizeof(id.data));
    return id;
  }

  struct test_seed
  {
    unsigned char data[pos::lms::SEED_SIZE];
    explicit test_seed(uint64_t n) { memcpy(data, pos::sha256("seed " + std::to_string(n)).data, sizeof(data)); }
  };

  crypto::hash test_root(const std::string &text, uint64_t n = 0)
  {
    return pos::sha256(text + " " + std::to_string(n));
  }

  bool verify(const pos::lms::tree &t, uint32_t leaf, const std::string &message, const std::string &signature, pos::lms::node *one_time_key = NULL)
  {
    return pos::lms::verify(t.params(), t.id(), t.root(), leaf, message.data(), message.size(), signature, one_time_key);
  }
}

//---------------------------------------------------------------------------
// The signature scheme

TEST(pos_lms, known_answer)
{
  const pos::lms::parameters p(5, 8);
  const std::string message = unhex(pos_lms_message), key = unhex(pos_lms_public_key), signature = unhex(pos_lms_signature);
  ASSERT_EQ(message, "Test mesage for SHA256/192\n");
  ASSERT_EQ(key.size(), pos::lms::PUBLIC_KEY_SIZE);
  ASSERT_EQ(signature.size(), p.signature_size());
  pos::lms::identifier id;
  pos::lms::node root, one_time_key;
  ASSERT_TRUE(pos::lms::load_public_key(p, reinterpret_cast<const unsigned char*>(key.data()), id, root));
  const auto check = [&](const std::string &m, const std::string &s, uint32_t leaf = pos_lms_leaf) {
    return pos::lms::verify(p, id, root, leaf, m.data(), m.size(), s);
  };
  ASSERT_TRUE(pos::lms::verify(p, id, root, pos_lms_leaf, message.data(), message.size(), signature, &one_time_key));
  ASSERT_EQ(hex(one_time_key.data, sizeof(one_time_key.data)), pos_lms_one_time_key);

  // every byte of the signature counts, and its length
  for (size_t i = 0; i < signature.size(); ++i)
  {
    std::string changed = signature;
    changed[i] ^= (char)(1 << i % 8);
    ASSERT_FALSE(check(message, changed)) << i;
  }
  ASSERT_FALSE(check(message, signature.substr(0, signature.size() - 1)));
  ASSERT_FALSE(check(message, signature + '\0'));
  ASSERT_FALSE(check(message, std::string()));
  // every byte of the message, and its length
  for (size_t i = 0; i < message.size(); ++i)
  {
    std::string changed = message;
    changed[i] ^= (char)(1 << i % 8);
    ASSERT_FALSE(check(changed, signature)) << i;
  }
  ASSERT_FALSE(check(message.substr(0, message.size() - 1), signature));
  ASSERT_FALSE(check(message + '\0', signature));
  // and the number of the one-time key that is asked for
  for (uint32_t leaf: {0u, 4u, 6u, 31u, 32u, 37u, UINT32_MAX})
    ASSERT_FALSE(check(message, signature, leaf)) << leaf;
  // another tree
  for (size_t i = 0; i < key.size(); ++i)
  {
    std::string changed = key;
    changed[i] ^= (char)(1 << i % 8);
    pos::lms::identifier other_id;
    pos::lms::node other_root;
    const bool loaded = pos::lms::load_public_key(p, reinterpret_cast<const unsigned char*>(changed.data()), other_id, other_root);
    ASSERT_EQ(loaded, i >= 8) << i;
    if (loaded)
    {
      ASSERT_FALSE(pos::lms::verify(p, other_id, other_root, pos_lms_leaf, message.data(), message.size(), signature)) << i;
    }
  }
  // the key of other parameters is none of these
  pos::lms::identifier no_id;
  pos::lms::node no_root;
  for (const pos::lms::parameters &other: {pos::lms::parameters(5, 4), pos::lms::parameters(10, 8), pos::lms::parameters(6, 8)})
  {
    ASSERT_FALSE(pos::lms::load_public_key(other, reinterpret_cast<const unsigned char*>(key.data()), no_id, no_root));
    ASSERT_FALSE(pos::lms::verify(other, id, root, pos_lms_leaf, message.data(), message.size(), signature));
  }
  // and back into the standard's form
  unsigned char stored[pos::lms::PUBLIC_KEY_SIZE];
  pos::lms::store_public_key(p, id, root, stored);
  ASSERT_EQ(hex(stored, sizeof(stored)), pos_lms_public_key);
}

// The standard's numbers and lengths: RFC 9858, tables 1 and 2
TEST(pos_lms, parameters_are_those_of_the_standard)
{
  struct one_time { uint32_t winternitz, type, chains, one_time_signature_size; };
  for (const one_time &o: {one_time{1, 5, 200, 4828}, one_time{2, 6, 101, 2452}, one_time{4, 7, 51, 1252}, one_time{8, 8, 26, 652}})
  {
    std::set<uint32_t> types;
    for (uint32_t height = 1; height <= pos::lms::MAX_HEIGHT; ++height)
    {
      const pos::lms::parameters p(height, o.winternitz);
      ASSERT_TRUE(p.valid());
      ASSERT_EQ(p.leaves(), UINT64_C(1) << height);
      ASSERT_EQ(p.one_time_type(), o.type);
      ASSERT_EQ(p.chains(), o.chains);
      ASSERT_EQ(p.signature_size(), 4 + o.one_time_signature_size + 4 + 24 * height);
      ASSERT_TRUE(types.insert(p.tree_type()).second) << height;
      if (height % 5 == 0)
      {
        ASSERT_EQ(p.tree_type(), 0x0000000a + height / 5 - 1);
      }
      else
      {
        ASSERT_GE(p.tree_type(), 0xdddddddd);      // "for private use"
      }
    }
  }
  for (const pos::lms::parameters &p: {pos::lms::parameters(0, 8), pos::lms::parameters(26, 8), pos::lms::parameters(5, 0), pos::lms::parameters(5, 3), pos::lms::parameters(5, 16)})
    ASSERT_FALSE(p.valid());
  // the three kinds of keys on the main network
  const pos::config c = pos::mainnet_config();
  ASSERT_EQ(pos::long_term_parameters(c).tree_type(), 0x0000000cu);      // LMS_SHA256_M24_H15
  ASSERT_EQ(pos::vote_key_parameters(c).tree_type(), 0x0000000bu);       // LMS_SHA256_M24_H10
  ASSERT_EQ(pos::block_key_parameters(c).tree_type(), 0x0000000cu);
}

// What the keys of a seed are and how they sign is part of no rule, but a node that is started again has to have the
// same ones: these hashes stay as they are. (The signatures were checked with an independent implementation.)
TEST(pos_lms, the_signatures_of_a_seed_stay_the_same)
{
  pos::lms::identifier id;
  unsigned char seed[pos::lms::SEED_SIZE];
  for (size_t i = 0; i < sizeof(id.data); ++i)
    id.data[i] = (unsigned char)i;
  for (size_t i = 0; i < sizeof(seed); ++i)
    seed[i] = (unsigned char)(0x40 + i);
  const std::map<uint32_t, std::string> expected = {
    {1, "755a00498d51b0f055d86aeaac7bd6c217e29cfbe15da98b6e6c18156e2f84a1"},
    {2, "99483bf20bdb8d938641f1d653e33791a2b7c76d82005bbd678ef029ac7e6b52"},
    {4, "4eb8670fe10927c6eb09229d8d63a1485a15060c9995a65541dc2144012613d0"},
    {8, "ad8ecfdb8d9e15dbde7a06527be14decf6c6c7d9b59232e683cc50df7065160e"},
  };
  for (const auto &e: expected)
  {
    pos::lms::tree t(pos::lms::parameters(5, e.first), id, seed);
    t.make();
    unsigned char key[pos::lms::PUBLIC_KEY_SIZE];
    pos::lms::store_public_key(t.params(), t.id(), t.root(), key);
    std::string all(reinterpret_cast<const char*>(key), sizeof(key));
    for (uint32_t leaf: {0, 7, 31})
    {
      std::string signature;
      ASSERT_TRUE(t.sign(leaf, "Rapidly", 7, signature));
      all += signature;
    }
    const crypto::hash h = pos::sha256(all);
    ASSERT_EQ(hex(h.data, sizeof(h.data)), e.second) << e.first;
  }
}

TEST(pos_lms, every_one_time_key_signs_and_only_for_itself)
{
  for (uint32_t winternitz: {1, 2, 4, 8})
  {
    for (uint32_t height = 1; height <= (winternitz == 8 ? 4u : 7u); ++height)
    {
      const pos::lms::parameters p(height, winternitz);
      pos::lms::tree t(p, test_identifier(height), test_seed(winternitz).data);
      // nothing can be had from it before it is made, but the one-time keys' public halves
      std::string signature, first;
      pos::lms::node key, shown;
      ASSERT_FALSE(t.made());
      ASSERT_FALSE(t.sign(0, "message", 7, signature));
      ASSERT_TRUE(t.get_one_time_key(0, key));
      t.make();
      ASSERT_TRUE(t.made());
      std::set<pos::lms::node> keys;
      for (uint32_t leaf = 0; leaf < p.leaves(); ++leaf)
      {
        const std::string message = "message " + std::to_string(leaf);
        ASSERT_TRUE(t.sign(leaf, message.data(), message.size(), signature));
        ASSERT_EQ(signature.size(), p.signature_size());
        ASSERT_TRUE(verify(t, leaf, message, signature, &shown)) << winternitz << " " << height << " " << leaf;
        // the signature shows the public half of the one-time key, of which every leaf has its own
        ASSERT_TRUE(t.get_one_time_key(leaf, key));
        ASSERT_EQ(key, shown);
        ASSERT_TRUE(keys.insert(key).second);
        // it is good for this message and this one-time key alone
        ASSERT_FALSE(verify(t, leaf, message + " ", signature));
        for (uint32_t other = 0; other < p.leaves(); other = other * 2 + 1)
        {
          ASSERT_EQ(verify(t, other, message, signature), other == leaf);
        }
        // the same message gives the same signature, so that signing twice shows nothing new
        std::string again;
        ASSERT_TRUE(t.sign(leaf, message.data(), message.size(), again));
        ASSERT_EQ(again, signature);
        // messages of other lengths
        if (leaf == 0)
        {
          for (size_t length: {0, 1, 32, 55, 64, 1000})
          {
            const std::string text(length, 'x');
            ASSERT_TRUE(t.sign(leaf, text.data(), text.size(), again));
            ASSERT_TRUE(verify(t, leaf, text, again)) << length;
            ASSERT_FALSE(verify(t, leaf, text + 'x', again)) << length;
          }
        }
      }
      ASSERT_FALSE(t.sign((uint32_t)p.leaves(), "message", 7, signature));
      ASSERT_FALSE(t.get_one_time_key((uint32_t)p.leaves(), key));
    }
  }
  // parameters that there are none of
  pos::lms::tree none(pos::lms::parameters(5, 3), test_identifier(0), test_seed(0).data);
  none.make();
  std::string signature;
  pos::lms::node key;
  ASSERT_FALSE(none.made());
  ASSERT_FALSE(none.sign(0, "message", 7, signature));
  ASSERT_FALSE(none.get_one_time_key(0, key));
}

TEST(pos_lms, trees_have_nothing_in_common)
{
  const pos::lms::parameters p(3, 4);
  pos::lms::tree a(p, test_identifier(1), test_seed(1).data), same(p, test_identifier(1), test_seed(1).data),
      other_id(p, test_identifier(2), test_seed(1).data), other_seed(p, test_identifier(1), test_seed(2).data);
  for (pos::lms::tree *t: {&a, &same, &other_id, &other_seed})
    t->make();
  ASSERT_EQ(a.root(), same.root());
  ASSERT_NE(a.root(), other_id.root());
  ASSERT_NE(a.root(), other_seed.root());
  for (uint32_t leaf = 0; leaf < p.leaves(); ++leaf)
  {
    std::string s, t;
    ASSERT_TRUE(a.sign(leaf, "message", 7, s));
    ASSERT_TRUE(same.sign(leaf, "message", 7, t));
    ASSERT_EQ(s, t);
    ASSERT_TRUE(verify(a, leaf, "message", s));
    ASSERT_FALSE(verify(other_id, leaf, "message", s));
    ASSERT_FALSE(verify(other_seed, leaf, "message", s));
    // not with the root of one and the identifier of the other either
    ASSERT_FALSE(pos::lms::verify(p, other_id.id(), a.root(), leaf, "message", 7, s));
  }
}

// The parts of the work on a tree can be done in any order and by several threads at a time.
TEST(pos_lms, a_tree_is_made_in_parts)
{
  const pos::lms::parameters p(9, 2);
  pos::lms::tree whole(p, test_identifier(3), test_seed(3).data), backwards(p, test_identifier(3), test_seed(3).data), threads(p, test_identifier(3), test_seed(3).data);
  whole.make();
  ASSERT_GE(whole.parts(), 4u);
  for (uint32_t i = backwards.parts(); i-- > 0; )
    backwards.make_part(i);
  backwards.make_part(1);                       // once more does no harm
  backwards.make_part(backwards.parts());       // there is no such part
  ASSERT_FALSE(backwards.made());
  backwards.finish();
  std::vector<boost::thread> workers;
  for (uint32_t i = 0; i < threads.parts(); ++i)
    workers.emplace_back([&threads, i]() { threads.make_part(i); });
  for (boost::thread &t: workers)
    t.join();
  threads.finish();
  for (const pos::lms::tree *t: {&backwards, &threads})
  {
    ASSERT_TRUE(t->made());
    ASSERT_EQ(t->root(), whole.root());
    for (uint32_t leaf = 0; leaf < p.leaves(); leaf += 37)
    {
      std::string a, b;
      ASSERT_TRUE(whole.sign(leaf, "message", 7, a));
      ASSERT_TRUE(t->sign(leaf, "message", 7, b));
      ASSERT_EQ(a, b);
      ASSERT_TRUE(verify(*t, leaf, "message", b));
    }
  }
}

//---------------------------------------------------------------------------
// Which one-time key signs what

TEST(pos_keys, every_epoch_and_every_slot_has_its_own_one_time_key)
{
  for (const pos::config &c: {pos::mainnet_config(), pos::test_config(), pos_test::small_keys(pos::mainnet_config())})
  {
    const uint64_t epochs = c.epochs_per_key_period(), epoch_seconds = c.seconds_per_epoch();
    ASSERT_EQ(pos::vote_key_parameters(c).leaves(), epochs);
    ASSERT_GE(pos::block_key_parameters(c).leaves(), epochs * c.slots_per_epoch);
    ASSERT_LT(pos::block_key_parameters(c).leaves(), 2 * epochs * c.slots_per_epoch);
    // (a chain that starts where a period does, one that starts in the middle of one, and some that start at any second)
    const uint64_t aligned = 1700000000 / (epochs * epoch_seconds) * (epochs * epoch_seconds);
    for (const uint64_t genesis_time: {aligned, aligned + epochs / 2 * epoch_seconds, aligned + 1, aligned + epochs * epoch_seconds - 1, UINT64_C(1700000000), UINT64_C(5), UINT64_C(0)})
    {
      const uint64_t first = genesis_time / epoch_seconds;
      const uint64_t last_epoch = 3 * epochs + 2;
      const uint64_t step = c.slots_per_epoch * epochs > 4096 ? 7 : 1;
      for (uint64_t epoch = 0; epoch <= last_epoch; ++epoch)
      {
        // one after the other, over the ends of the periods
        const uint64_t period = pos::key_period(genesis_time, epoch, c);
        ASSERT_EQ(period * epochs + pos::vote_key_number(genesis_time, epoch, c), first + epoch);
        ASSERT_LT(pos::vote_key_number(genesis_time, epoch, c), epochs);
        for (uint64_t slot = c.start_slot_at_epoch(epoch); slot < c.start_slot_at_epoch(epoch + 1); slot += step)
        {
          const uint64_t number = pos::block_key_number(genesis_time, slot, c);
          ASSERT_LT(number, pos::block_key_parameters(c).leaves());
          ASSERT_EQ((period * epochs * c.slots_per_epoch + number), first * c.slots_per_epoch + slot);
        }
        // the epochs of a period
        uint64_t from, to;
        pos::get_period_epochs(genesis_time, period, c, from, to);
        ASSERT_LE(from, epoch);
        ASSERT_GE(to, epoch);
        ASSERT_EQ(pos::key_period(genesis_time, from, c), period);
        ASSERT_EQ(pos::key_period(genesis_time, to, c), period);
        ASSERT_EQ(pos::key_period(genesis_time, to + 1, c), period + 1);
        ASSERT_TRUE(from == 0 || pos::key_period(genesis_time, from - 1, c) == period - 1);
      }
      // A chain of the same network that is started anew an epoch of time or more after something was signed on this one:
      // its first keys come after the last one that was used.
      for (const uint64_t passed: {UINT64_C(0), UINT64_C(1), epoch_seconds - 1, epoch_seconds, 5 * epoch_seconds + 3})
      {
        const uint64_t signed_in_epoch = 2 * epochs + 1;
        const uint64_t new_genesis = genesis_time + (signed_in_epoch + 2) * epoch_seconds + passed;
        const auto key = [&](uint64_t genesis, uint64_t epoch) { return pos::key_period(genesis, epoch, c) * epochs + pos::vote_key_number(genesis, epoch, c); };
        ASSERT_GT(key(new_genesis, 0), key(genesis_time, signed_in_epoch));
      }
    }
  }
}

TEST(pos_keys, the_long_term_key_has_its_one_time_keys_for_each_use)
{
  for (const pos::config &c: {pos::mainnet_config(), pos::test_config(), pos_test::small_keys(pos::mainnet_config())})
  {
    const uint64_t leaves = pos::long_term_parameters(c).leaves(), announcements = pos::announcement_keys(c), others = (leaves - announcements) / 2;
    ASSERT_EQ(announcements, leaves / 32 * 30);
    // announcements: one after the other, and the first one again when all are used
    ASSERT_EQ(pos::announcement_key_number(0, c), 0u);
    for (uint64_t period = 51877; period < 51877 + announcements; period += 1 + announcements / 1000)
    {
      ASSERT_LT(pos::announcement_key_number(period, c), announcements);
      ASSERT_EQ(pos::announcement_key_number(period + 1, c), (pos::announcement_key_number(period, c) + 1) % announcements);
      ASSERT_EQ(pos::announcement_key_number(period + announcements, c), pos::announcement_key_number(period, c));
    }
    // deposits and exits: spread over theirs, whatever is signed
    std::set<uint32_t> deposits, exits;
    for (uint64_t i = 0; i < 20 * others; ++i)
    {
      const crypto::hash h = test_root("text", i);
      deposits.insert(pos::deposit_key_number(h, c));
      exits.insert(pos::exit_key_number(h, c));
    }
    ASSERT_GE(*deposits.begin(), announcements);
    ASSERT_LT(*deposits.rbegin(), announcements + others);
    ASSERT_GE(*exits.begin(), announcements + others);
    ASSERT_LT(*exits.rbegin(), leaves);
    ASSERT_EQ(deposits.size(), others);
    ASSERT_EQ(exits.size(), others);
  }
  // on the main network: 30,720 periods of 32,768 seconds are 31 years, and 1,024 keys for each of the other two
  const pos::config c = pos::mainnet_config();
  ASSERT_EQ(pos::announcement_keys(c), 30720u);
  ASSERT_EQ(c.epochs_per_key_period() * c.seconds_per_epoch(), 32768u);
  ASSERT_EQ(pos::announcement_keys(c) * 32768 / c.seconds_per_year, 31u);
  ASSERT_EQ(pos::long_term_parameters(c).signature_size(), 1620u);
  ASSERT_EQ(pos::vote_key_parameters(c).signature_size(), 900u);
  ASSERT_EQ(pos::block_key_parameters(c).signature_size(), 1020u);
}

TEST(pos_keys, secret_keys)
{
  pos::validator_secret_key a, b;
  ASSERT_FALSE(pos::secret_key_valid(a));       // zeros: nothing was put in
  pos::generate_secret_key(a);
  pos::generate_secret_key(b);
  ASSERT_TRUE(pos::secret_key_valid(a));
  ASSERT_TRUE(pos::secret_key_valid(b));
  ASSERT_NE(memcmp(a.data, b.data, sizeof(a.data)), 0);
  memset(a.data, 0, sizeof(a.data));
  a.data[31] = 1;
  ASSERT_TRUE(pos::secret_key_valid(a));
  const pos::validator_secret_key copy(a);
  ASSERT_EQ(memcmp(copy.data, a.data, sizeof(a.data)), 0);
  // the public key follows from the secret key and the network, and has the standard's form
  const pos::config c = pos::test_config();
  const pos::validator_public_key key = pos::get_public_key(a, c);
  ASSERT_EQ(key, pos::get_public_key(copy, c));
  ASSERT_NE(key, pos::get_public_key(b, c));
  ASSERT_TRUE(pos::public_key_valid(key, c));
  pos::config other = c;
  other.network_id[7] ^= 1;
  ASSERT_NE(key, pos::get_public_key(a, other));
  ASSERT_TRUE(pos::public_key_valid(key, other));       // (the key does not say of which network it is)
  other = c;
  other.long_term_tree_height = 9;
  ASSERT_FALSE(pos::public_key_valid(key, other));
  ASSERT_FALSE(pos::public_key_valid(key, pos::mainnet_config()));
  pos::validator_public_key wrong = key;
  wrong.data[7] ^= 1;
  ASSERT_FALSE(pos::public_key_valid(wrong, c));
  memset(wrong.data, 0, sizeof(wrong.data));
  ASSERT_FALSE(pos::public_key_valid(wrong, c));
}

// Which keys a secret gives is part of no rule either. But a validator that is started again, or with a newer program, has to
// have the keys that it announced before: these values stay as they are. (A separate program worked them out.)
TEST(pos_keys, the_keys_of_a_secret_stay_the_same)
{
  pos::config c = pos::test_config();
  for (size_t i = 0; i < sizeof(c.network_id); ++i)
    c.network_id[i] = (unsigned char)(0xa0 + i);
  pos::validator_secret_key secret;
  for (size_t i = 0; i < sizeof(secret.data); ++i)
    secret.data[i] = (unsigned char)(1 + i);
  const pos::validator_public_key key = pos::get_public_key(secret, c);
  ASSERT_EQ(hex(key.data, sizeof(key.data)), "0000000b000000075f818ac5dfef845fb3092851100f62478fc33a5c502547f5e771a6574850cb63b69ea73b05399f0f");
  const std::map<uint64_t, std::pair<std::string, std::string>> expected = {
    {0, {"ea41f463eb5c80f5e9906e1094e9b29b344be624cd13d4e6", "0ca8930b6e42c6793e5199afb181d63fd70c77e868153bf6"}},
    {1, {"020c7487f548f2251e2fd962e4ab238e46c6acf51987c65e", "d6dca07787ae9698106bb6577082f2041b1bd1dacd374a46"}},
    {6640625, {"57c58c11e0b26882a1172dcd7f1d9ff4d82441065af57c38", "32d5b0a0011baaa5bf2c8787630b70d3ae385b0acd40d4b4"}},
  };
  for (const auto &e: expected)
  {
    pos::period_keys keys(secret, key, e.first, c);
    keys.votes().make();
    keys.blocks().make();
    ASSERT_EQ(hex(keys.votes().root().data, pos::lms::HASH_SIZE), e.second.first) << e.first;
    ASSERT_EQ(hex(keys.blocks().root().data, pos::lms::HASH_SIZE), e.second.second) << e.first;
  }
}

TEST(pos_keys, a_short_name_tells_validators_apart)
{
  // (all public keys of a network start with the same sixteen digits)
  const pos::config c = pos_test::small_keys(pos::mainnet_config());
  std::set<std::string> starts, names;
  for (unsigned i = 1; i <= 5; ++i)
  {
    pos::validator_secret_key secret;
    secret.data[0] = (unsigned char)i;
    const pos::validator_public_key key = pos::get_public_key(secret, c);
    const std::string digits = hex(key.data, sizeof(key.data)), name = pos::short_name(key);
    ASSERT_EQ(name.size(), 16u);
    ASSERT_EQ(digits.find(name), 16u);
    starts.insert(digits.substr(0, 16));
    names.insert(name);
  }
  ASSERT_EQ(starts.size(), 1u);
  ASSERT_EQ(names.size(), 5u);
}

TEST(pos_keys, the_long_term_key_signs_deposits_exits_and_announcements)
{
  const pos::config c = pos::test_config();
  const pos::validator_secret_key secret = pos_test::secret_key(1);
  {
    // nothing before the tree is made
    const pos::long_term_key unmade(secret, c);
    pos::hash_signature signature;
    pos::announced_keys keys;
    ASSERT_FALSE(unmade.sign_deposit(test_root("deposit"), signature));
    ASSERT_FALSE(unmade.sign_exit(test_root("exit"), signature));
    ASSERT_FALSE(unmade.sign_announcement(3, keys));
    ASSERT_FALSE(pos::public_key_valid(pos::validator_public_key(), c));
  }
  const std::shared_ptr<const pos::long_term_key> key = pos_test::long_term_key(secret, c), other = pos_test::long_term_key(pos_test::secret_key(2), c);
  const pos::validator_public_key pubkey = key->public_key();
  for (uint64_t i = 0; i < 5; ++i)
  {
    const crypto::hash text = test_root("text", i);
    pos::hash_signature deposit, exit;
    ASSERT_TRUE(key->sign_deposit(text, deposit));
    ASSERT_TRUE(key->sign_exit(text, exit));
    ASSERT_EQ(deposit.data.size(), pos::long_term_parameters(c).signature_size());
    ASSERT_TRUE(pos::verify_deposit(pubkey, text, deposit, c));
    ASSERT_TRUE(pos::verify_exit(pubkey, text, exit, c));
    // the one is not the other, even for the same text
    ASSERT_FALSE(pos::verify_deposit(pubkey, text, exit, c));
    ASSERT_FALSE(pos::verify_exit(pubkey, text, deposit, c));
    ASSERT_FALSE(pos::verify_deposit(pubkey, test_root("text", i + 1), deposit, c));
    ASSERT_FALSE(pos::verify_deposit(other->public_key(), text, deposit, c));
    pos::hash_signature changed = deposit;
    changed.data[1000] ^= 1;
    ASSERT_FALSE(pos::verify_deposit(pubkey, text, changed, c));
    changed.data.clear();
    ASSERT_FALSE(pos::verify_deposit(pubkey, text, changed, c));
  }
  // announcements
  pos::announced_keys keys;
  memset(keys.votes.data, 1, sizeof(keys.votes.data));
  memset(keys.blocks.data, 2, sizeof(keys.blocks.data));
  ASSERT_TRUE(key->sign_announcement(7, keys));
  ASSERT_TRUE(pos::verify_announcement(pubkey, 7, keys, c));
  ASSERT_FALSE(pos::verify_announcement(pubkey, 8, keys, c));
  // (the period in which the same one-time key has its turn again is another text)
  ASSERT_EQ(pos::announcement_key_number(7 + pos::announcement_keys(c), c), pos::announcement_key_number(7, c));
  ASSERT_FALSE(pos::verify_announcement(pubkey, 7 + pos::announcement_keys(c), keys, c));
  ASSERT_FALSE(pos::verify_announcement(other->public_key(), 7, keys, c));
  pos::announced_keys changed = keys;
  std::swap(changed.votes, changed.blocks);
  ASSERT_FALSE(pos::verify_announcement(pubkey, 7, changed, c));
  changed = keys;
  changed.blocks.data[5] ^= 1;
  ASSERT_FALSE(pos::verify_announcement(pubkey, 7, changed, c));
  pos::config elsewhere = c;
  elsewhere.network_id[0] ^= 1;
  ASSERT_FALSE(pos::verify_announcement(pubkey, 7, keys, elsewhere));
}

TEST(pos_keys, the_keys_of_a_period_sign_its_votes_and_its_blocks)
{
  const pos::config c = pos::test_config();
  const uint64_t genesis_time = 1700000077, epochs = c.epochs_per_key_period();
  const pos::validator_secret_key secret = pos_test::secret_key(1);
  const pos::validator_public_key pubkey = pos_test::long_term_key(secret, c)->public_key(), other_pubkey = pos_test::long_term_key(pos_test::secret_key(2), c)->public_key();
  // this chain starts in the middle of a period
  const uint64_t period = pos::key_period(genesis_time, epochs, c);
  uint64_t first, last;
  pos::get_period_epochs(genesis_time, period, c, first, last);
  ASSERT_GT(first, 0u);
  ASSERT_LT(first, epochs);
  const std::shared_ptr<const pos::period_keys> keys = pos_test::period_keys(secret, period, c), next = pos_test::period_keys(secret, period + 1, c);
  const pos::lms::node votes = keys->announced().votes, blocks = keys->announced().blocks;
  ASSERT_EQ(votes, keys->votes().root());
  ASSERT_EQ(blocks, keys->blocks().root());
  ASSERT_TRUE(pos::verify_announcement(pubkey, period, keys->announced(), c));
  ASSERT_NE(votes, blocks);
  ASSERT_NE(votes, next->announced().votes);
  ASSERT_NE(blocks, next->announced().blocks);

  const crypto::hash text = test_root("text");
  pos::hash_signature s;
  ASSERT_FALSE(keys->sign_vote(genesis_time, first - 1, text, s));
  ASSERT_FALSE(keys->sign_vote(genesis_time, last + 1, text, s));
  for (uint64_t epoch = first; epoch <= last; ++epoch)
  {
    ASSERT_TRUE(keys->sign_vote(genesis_time, epoch, text, s));
    ASSERT_EQ(s.data.size(), pos::vote_key_parameters(c).signature_size());
    ASSERT_TRUE(pos::verify_vote(pubkey, votes, genesis_time, epoch, text, s, c));
    // another epoch, text, validator, tree, chain
    for (uint64_t e = first > 2 ? first - 2 : 0; e <= last + 2; ++e)
      ASSERT_EQ(pos::verify_vote(pubkey, votes, genesis_time, e, text, s, c), e == epoch) << epoch << " " << e;
    ASSERT_FALSE(pos::verify_vote(pubkey, votes, genesis_time, epoch, test_root("other"), s, c));
    ASSERT_FALSE(pos::verify_vote(other_pubkey, votes, genesis_time, epoch, text, s, c));
    ASSERT_FALSE(pos::verify_vote(pubkey, blocks, genesis_time, epoch, text, s, c));
    ASSERT_FALSE(pos::verify_vote(pubkey, votes, genesis_time + c.seconds_per_epoch(), epoch, text, s, c));
  }
  const uint64_t first_slot = c.start_slot_at_epoch(first), last_slot = c.start_slot_at_epoch(last + 1) - 1;
  pos::lms::node key, shown;
  ASSERT_FALSE(keys->sign_block(genesis_time, first_slot - 1, text, s));
  ASSERT_FALSE(keys->sign_block(genesis_time, last_slot + 1, text, s));
  ASSERT_FALSE(keys->get_block_key(genesis_time, first_slot - 1, key));
  ASSERT_FALSE(keys->get_block_key(genesis_time, last_slot + 1, key));
  std::set<pos::lms::node> block_keys;
  for (uint64_t slot = first_slot; slot <= last_slot; ++slot)
  {
    ASSERT_TRUE(keys->sign_block(genesis_time, slot, text, s));
    ASSERT_EQ(s.data.size(), pos::block_key_parameters(c).signature_size());
    ASSERT_TRUE(pos::verify_block(pubkey, blocks, genesis_time, slot, text, s, c, &shown));
    // what the block shows for the draw is what its signature is made with, whatever is signed
    ASSERT_TRUE(keys->get_block_key(genesis_time, slot, key));
    ASSERT_EQ(key, shown);
    ASSERT_TRUE(block_keys.insert(key).second);
    ASSERT_FALSE(pos::verify_block(pubkey, blocks, genesis_time, slot + 1, text, s, c));
    ASSERT_FALSE(pos::verify_block(pubkey, blocks, genesis_time, slot, test_root("other"), s, c));
    ASSERT_FALSE(pos::verify_block(other_pubkey, blocks, genesis_time, slot, text, s, c));
    ASSERT_FALSE(pos::verify_block(pubkey, votes, genesis_time, slot, text, s, c));
  }
  // An announcement is signed by the long-term key of the same secret, and when both trees are made.
  pos::period_keys mine(secret, pubkey, period, c);
  const std::shared_ptr<const pos::long_term_key> long_term = pos_test::long_term_key(secret, c);
  ASSERT_FALSE(mine.announce(*long_term));
  ASSERT_FALSE(mine.sign_vote(genesis_time, first, text, s));
  ASSERT_FALSE(mine.sign_block(genesis_time, first_slot, text, s));
  mine.votes().make();
  ASSERT_FALSE(mine.announce(*long_term));
  ASSERT_TRUE(mine.sign_vote(genesis_time, first, text, s));
  mine.blocks().make();
  ASSERT_FALSE(mine.announce(*pos_test::long_term_key(pos_test::secret_key(2), c)));
  ASSERT_TRUE(mine.announce(*long_term));
  // made again, it is the same
  ASSERT_EQ(mine.announced(), keys->announced());
  // the same secret key on another network has nothing in common with this one
  pos::config elsewhere = c;
  elsewhere.network_id[0] ^= 1;
  const std::shared_ptr<const pos::period_keys> there = pos_test::period_keys(secret, period, elsewhere);
  ASSERT_NE(there->validator_key(), pubkey);
  ASSERT_NE(there->announced().votes, votes);
  ASSERT_NE(there->announced().blocks, blocks);
}

// The keys of the main network: a tree of 32,768 and one of 1,024 one-time keys
TEST(pos_keys, mainnet_rules_keys_of_a_validator)
{
  const pos::config c = pos::mainnet_config();
  const pos::validator_secret_key secret = pos_test::secret_key(1);
  pos::long_term_key key(secret, c);
  std::vector<boost::thread> workers;
  for (uint32_t i = 0; i < 4; ++i)
    workers.emplace_back([&key, i]() { for (uint32_t p = i; p < key.tree().parts(); p += 4) key.tree().make_part(p); });
  for (boost::thread &t: workers)
    t.join();
  key.tree().finish();
  const pos::validator_public_key pubkey = key.public_key();
  ASSERT_TRUE(pos::public_key_valid(pubkey, c));
  const uint64_t genesis_time = 1700000000, period = pos::key_period(genesis_time, 12345, c);
  pos::announced_keys keys;
  ASSERT_TRUE(key.sign_announcement(period, keys));
  ASSERT_EQ(keys.signature.data.size(), 1620u);
  ASSERT_TRUE(pos::verify_announcement(pubkey, period, keys, c));
  pos::hash_signature s;
  ASSERT_TRUE(key.sign_deposit(test_root("deposit"), s));
  ASSERT_TRUE(pos::verify_deposit(pubkey, test_root("deposit"), s, c));
  ASSERT_TRUE(key.sign_exit(test_root("exit"), s));
  ASSERT_TRUE(pos::verify_exit(pubkey, test_root("exit"), s, c));

  pos::period_keys period_keys(secret, pubkey, period, c);
  period_keys.votes().make();
  ASSERT_TRUE(period_keys.sign_vote(genesis_time, 12345, test_root("vote"), s));
  ASSERT_EQ(s.data.size(), 900u);
  ASSERT_TRUE(pos::verify_vote(pubkey, period_keys.votes().root(), genesis_time, 12345, test_root("vote"), s, c));
  // (the tree for blocks takes some seconds more, and the public half of a one-time key does not wait for it)
  pos::lms::node a, b;
  ASSERT_TRUE(period_keys.get_block_key(genesis_time, c.start_slot_at_epoch(12345) + 31, a));
  ASSERT_TRUE(period_keys.get_block_key(genesis_time, c.start_slot_at_epoch(12345) + 30, b));
  ASSERT_NE(a, b);
  ASSERT_FALSE(period_keys.sign_block(genesis_time, c.start_slot_at_epoch(12345) + 31, test_root("block"), s));
}

//---------------------------------------------------------------------------
// The keys that a state knows

namespace
{
  pos::registered_keys entry(uint64_t validator_index, uint64_t period, uint64_t since = 0)
  {
    pos::registered_keys k;
    k.validator_index = validator_index;
    k.period = period;
    k.since = since;
    const crypto::hash votes = test_root("votes " + std::to_string(validator_index), period), blocks = test_root("blocks " + std::to_string(validator_index), period);
    memcpy(k.votes.data, votes.data, sizeof(k.votes.data));
    memcpy(k.blocks.data, blocks.data, sizeof(k.blocks.data));
    return k;
  }
}

TEST(pos_keys, a_registry_finds_what_was_put_in)
{
  // against a plain table, in an order without order
  pos::key_registry r;
  std::map<std::pair<uint64_t, uint64_t>, pos::registered_keys> expected;
  const crypto::hash empty = r.hash();
  ASSERT_EQ(r.size(), 0u);
  ASSERT_TRUE(r.to_vector().empty());
  ASSERT_TRUE(r.find(0, 0) == NULL);
  std::set<crypto::hash> hashes = {empty};
  for (uint64_t i = 0; i < 1500; ++i)
  {
    const uint64_t index = i * 7919 % 700, period = 10 + i * 31 % 3;
    const pos::registered_keys k = entry(index, period, i);
    const bool is_new = expected.emplace(std::make_pair(index, period), k).second;
    ASSERT_EQ(r.add(k), is_new);
    // the first one stands
    ASSERT_TRUE(r.find(index, period) != NULL);
    ASSERT_EQ(*r.find(index, period), expected[std::make_pair(index, period)]);
    ASSERT_EQ(r.size(), expected.size());
    ASSERT_EQ(hashes.insert(r.hash()).second, is_new);
  }
  const auto same = [&](const pos::key_registry &x) {
    std::vector<pos::registered_keys> all;
    for (const auto &e: expected)
      all.push_back(e.second);
    if (x.to_vector() != all || x.size() != all.size())
      return false;
    for (uint64_t index = 0; index < 900; ++index)
      for (uint64_t period = 8; period < 15; ++period)
      {
        const auto it = expected.find(std::make_pair(index, period));
        const pos::registered_keys *found = x.find(index, period);
        if ((found != NULL) != (it != expected.end()) || (found && !(*found == it->second)))
          return false;
      }
    return true;
  };
  ASSERT_TRUE(same(r));
  // the hash says what is in it, not how it came there
  pos::key_registry sorted, loaded;
  for (const auto &e: expected)
    ASSERT_TRUE(sorted.add(e.second));
  ASSERT_EQ(sorted.hash(), r.hash());
  ASSERT_TRUE(loaded.from_vector(r.to_vector()));
  ASSERT_TRUE(same(loaded));
  ASSERT_EQ(loaded.hash(), r.hash());
  // every value of an entry counts
  for (int what = 0; what < 4; ++what)
  {
    std::vector<pos::registered_keys> all = r.to_vector();
    pos::registered_keys &k = all[all.size() / 2];
    if (what == 0) ++k.since;
    if (what == 1) k.votes.data[3] ^= 1;
    if (what == 2) k.blocks.data[23] ^= 1;
    if (what == 3) std::swap(k.votes, k.blocks);
    ASSERT_TRUE(loaded.from_vector(all));
    ASSERT_NE(loaded.hash(), r.hash()) << what;
  }
  // a copy goes its own way
  const pos::key_registry copy = r;
  const crypto::hash before = r.hash();
  r.forget_before(11);
  ASSERT_TRUE(same(copy));
  ASSERT_EQ(copy.hash(), before);
  for (auto it = expected.begin(); it != expected.end(); )
    it = it->first.second < 11 ? expected.erase(it) : std::next(it);
  ASSERT_TRUE(same(r));
  ASSERT_NE(r.hash(), before);
  ASSERT_TRUE(loaded.from_vector(r.to_vector()));
  ASSERT_EQ(loaded.hash(), r.hash());
  // and nothing is left of it when all is forgotten
  r.forget_before(13);
  ASSERT_EQ(r.size(), 0u);
  ASSERT_EQ(r.hash(), empty);
  ASSERT_TRUE(r.add(entry(5000, 13)));
  ASSERT_EQ(r.size(), 1u);
  ASSERT_TRUE(r.find(5000, 13) != NULL);
}

TEST(pos_keys, a_stored_registry_is_in_order)
{
  pos::key_registry r;
  ASSERT_TRUE(r.from_vector({}));
  ASSERT_TRUE(r.from_vector({entry(1, 5), entry(1, 6), entry(2, 4), entry(200, 5)}));
  ASSERT_EQ(r.size(), 4u);
  ASSERT_FALSE(r.from_vector({entry(1, 6), entry(1, 5)}));
  ASSERT_FALSE(r.from_vector({entry(2, 5), entry(1, 5)}));
  ASSERT_FALSE(r.from_vector({entry(1, 5), entry(1, 5)}));
  // (a number that no validator can have must not take up memory)
  ASSERT_FALSE(r.from_vector({entry(1, 5), entry(UINT64_MAX, 5)}));
  ASSERT_FALSE(r.from_vector({entry(UINT64_C(1) << 33, 5)}));
}
