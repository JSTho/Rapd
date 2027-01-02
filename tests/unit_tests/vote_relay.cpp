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

#include <algorithm>
#include <map>
#include <memory>
#include <random>
#include <set>
#include <string>
#include <vector>

#include <boost/uuid/uuid.hpp>

#include "common/varint.h"
#include "cryptonote_protocol/vote_relay.h"
#include "cryptonote_protocol/wanted_list.h"
#include "pos/known_paths.h"
#include "pos/lms.h"
#include "pos/pos_state.h"
#include "serialization/binary_utils.h"

// How votes, blocks and payments go through the network by their names: the list of what peers have named and is not here,
// the signatures without what the other side has of them, and how votes get from node to node.

namespace
{
  typedef cryptonote::wanted_list<int, int> list;
  typedef std::vector<std::pair<int, std::vector<int>>> asked;

  asked ask(list &l, uint64_t now)
  {
    asked r = l.due(now);
    std::sort(r.begin(), r.end());
    for (auto &p: r)
      std::sort(p.second.begin(), p.second.end());
    return r;
  }
  const asked nobody;
}

TEST(wanted_list, one_peer_after_the_other)
{
  list l(list::settings{200, 500, 10000, 60000, 100, 1000});
  EXPECT_TRUE(l.is_new(1));
  EXPECT_TRUE(l.named(10, 1, 1000));
  EXPECT_TRUE(l.named(11, 1, 1050));
  EXPECT_TRUE(l.named(10, 1, 1060));       // (once more: no change)
  EXPECT_FALSE(l.is_new(1));
  EXPECT_TRUE(l.is_wanted(1));
  EXPECT_TRUE(l.has(10, 1));
  EXPECT_FALSE(l.has(12, 1));
  EXPECT_EQ(nobody, ask(l, 1199));
  const asked first = ask(l, 1200);
  ASSERT_EQ(1, first.size());
  const int one = first[0].first, other = 21 - one;
  EXPECT_EQ(std::vector<int>{1}, first[0].second);
  EXPECT_EQ(nobody, ask(l, 1699));
  EXPECT_EQ((asked{{other, {1}}}), ask(l, 1700));
  // both were asked. A third one that names it now is asked when the second one has had its time
  EXPECT_EQ(nobody, ask(l, 5000));
  EXPECT_TRUE(l.named(12, 1, 5100));
  EXPECT_EQ((asked{{12, {1}}}), ask(l, 5100));
  EXPECT_TRUE(l.named(13, 1, 5200));
  EXPECT_EQ(nobody, ask(l, 5599));
  EXPECT_EQ((asked{{13, {1}}}), ask(l, 5600));
  // it comes: nobody is asked any more, whoever names it
  EXPECT_TRUE(l.came_from(12, 1, 5700));
  l.done(1, 5700);
  EXPECT_TRUE(l.is_done(1));
  EXPECT_EQ(0, l.wanted_count());
  EXPECT_TRUE(l.named(14, 1, 5800));
  EXPECT_TRUE(l.has(14, 1));
  EXPECT_EQ(nobody, ask(l, 20000));
  EXPECT_TRUE(l.is_done(1));
  // until it is forgotten
  EXPECT_EQ(nobody, ask(l, 65700));
  EXPECT_TRUE(l.is_new(1));
  EXPECT_EQ(0, l.size());
}

TEST(wanted_list, what_comes_unasked)
{
  list l(list::settings{200, 500, 10000, 60000, 100, 1000});
  // before anybody has named it
  EXPECT_FALSE(l.came_from(10, 1, 1000));
  EXPECT_TRUE(l.is_wanted(1));
  // (one that names it while it is being looked at is not asked at once)
  EXPECT_TRUE(l.named(11, 1, 1010));
  EXPECT_EQ(nobody, ask(l, 1499));
  // it is no good: now the other one is asked at once
  l.useless(10, 1, 1499);
  EXPECT_EQ((asked{{11, {1}}}), ask(l, 1499));
  EXPECT_TRUE(l.came_from(11, 1, 1600));
  l.done(1, 1600);

  // after it was named, and before it was asked for: who has sent it is not asked
  EXPECT_TRUE(l.named(10, 2, 2000));
  EXPECT_TRUE(l.named(11, 2, 2000));
  EXPECT_FALSE(l.came_from(11, 2, 2100));
  l.useless(11, 2, 2100);
  EXPECT_EQ((asked{{10, {2}}}), ask(l, 2100));
  EXPECT_EQ(nobody, ask(l, 9000));

  // something that is done before anybody has named it
  l.done(3, 9000);
  EXPECT_TRUE(l.named(10, 3, 9001));
  EXPECT_EQ(nobody, ask(l, 9500));
  EXPECT_TRUE(l.has(10, 3));
  EXPECT_EQ(std::vector<int>{10}, l.who_has(3));
  EXPECT_EQ(std::vector<int>(), l.who_has(4));
}

TEST(wanted_list, how_much_a_peer_can_name)
{
  list l(list::settings{0, 500, 10000, 60000, 10, 1000});
  for (int i = 0; i < 10; ++i)
    EXPECT_TRUE(l.named(10, i, 1000));
  EXPECT_FALSE(l.named(10, 10, 1000));
  EXPECT_TRUE(l.is_new(10));
  // (what it has named already it can name again, and others have their own room)
  EXPECT_TRUE(l.named(10, 5, 1000));
  EXPECT_TRUE(l.named(11, 10, 1000));
  EXPECT_FALSE(l.named(10, 10, 1000));
  EXPECT_FALSE(l.has(10, 10));
  // things that are done or forgotten make room
  l.done(3, 1100);
  EXPECT_TRUE(l.named(10, 11, 1100));
  EXPECT_FALSE(l.named(10, 12, 1100));
  ask(l, 61000);
  EXPECT_TRUE(l.named(10, 12, 61000));
  for (int i = 20; i < 28; ++i)
    EXPECT_TRUE(l.named(10, i, 61000));
  EXPECT_FALSE(l.named(10, 28, 61000));   // (11 is still open)
}

// A peer can send things that nobody has asked for, and whether they are good or not, this is remembered for a while.
TEST(wanted_list, what_is_done_does_not_fill_the_memory)
{
  list l(list::settings{0, 500, 10000, 60000, 100, 50});
  EXPECT_TRUE(l.named(10, 1, 1000));
  for (int i = 100; i < 1100; ++i)
  {
    EXPECT_FALSE(l.came_from(11, i, 1000 + i));
    l.done(i, 1000 + i);
    EXPECT_GE(51, l.size());
  }
  EXPECT_EQ(51, l.size());
  // the oldest ones are forgotten, but nothing that is wanted
  EXPECT_TRUE(l.is_wanted(1));
  EXPECT_TRUE(l.is_new(1049));
  EXPECT_TRUE(l.is_done(1050));
  EXPECT_TRUE(l.is_done(1099));
  // one that is done again is among the newest
  l.done(1050, 3000);
  l.done(2000, 3000);
  EXPECT_TRUE(l.is_done(1050));
  EXPECT_TRUE(l.is_done(2000));
  EXPECT_TRUE(l.is_new(1051));
  EXPECT_EQ(51, l.size());
  // who has sent them can name as much as before
  for (int i = 5000; i < 5100; ++i)
    EXPECT_TRUE(l.named(11, i, 3000));
  EXPECT_FALSE(l.named(11, 5100, 3000));
  // all of it ends
  ask(l, 62000);
  EXPECT_TRUE(l.is_new(1));
  EXPECT_TRUE(l.is_wanted(5000));
  EXPECT_TRUE(l.is_done(2000));
  ask(l, 63000);
  EXPECT_EQ(0, l.size());
  EXPECT_TRUE(l.named(11, 5100, 63000));
}

TEST(wanted_list, a_peer_that_does_not_send)
{
  list l(list::settings{0, 500, 10000, 60000, 1000, 1000});
  uint64_t now = 1000;
  // 31 things, and none comes
  for (int i = 0; i < 31; ++i)
  {
    EXPECT_TRUE(l.named(10, i, now));
    EXPECT_EQ((asked{{10, {i}}}), ask(l, now));
    now += 100;
  }
  ask(l, now + 9000);
  EXPECT_FALSE(l.is_useless(10));
  EXPECT_TRUE(l.named(10, 31, now));
  ask(l, now);
  EXPECT_FALSE(l.is_useless(10));
  ask(l, now + 10000);
  EXPECT_TRUE(l.is_useless(10));
  now += 10000;
  // one that sends three of ten, and the others late or not at all
  for (int i = 100; i < 300; ++i)
  {
    EXPECT_TRUE(l.named(11, i, now));
    ask(l, now);
    if (i % 10 < 3)
    {
      EXPECT_TRUE(l.came_from(11, i, now + 50));
      l.done(i, now + 50);
    }
    now += 10;
  }
  ask(l, now + 20000);
  EXPECT_FALSE(l.is_useless(11));     // (exactly 70 % is not more than that)
  EXPECT_TRUE(l.named(11, 300, now));
  ask(l, now);
  ask(l, now + 20000);
  EXPECT_TRUE(l.is_useless(11));
  // the peer is gone, and so is what was known about it
  l.forget_peer(11, now);
  EXPECT_FALSE(l.is_useless(11));
}

TEST(wanted_list, who_was_asked_a_moment_ago_is_not_to_blame)
{
  list l(list::settings{0, 500, 10000, 600000, 1000, 1000});
  uint64_t now = 1000;
  // another one sends it unasked 400 ms after the peer was asked: nothing is held against the peer
  for (int i = 0; i < 100; ++i, now += 1000)
  {
    EXPECT_TRUE(l.named(10, i, now));
    EXPECT_EQ((asked{{10, {i}}}), ask(l, now));
    EXPECT_FALSE(l.came_from(11, i, now + 400));
    l.done(i, now + 400);
  }
  ask(l, now + 20000);
  EXPECT_FALSE(l.is_useless(10));
  // but it is when the peer had time enough
  for (int i = 100; i < 140; ++i, now += 1000)
  {
    EXPECT_TRUE(l.named(10, i, now));
    EXPECT_EQ((asked{{10, {i}}}), ask(l, now));
    EXPECT_TRUE(l.named(11, i, now));
    EXPECT_EQ((asked{{11, {i}}}), ask(l, now + 500));
    EXPECT_TRUE(l.came_from(11, i, now + 600));
    l.done(i, now + 600);
  }
  ask(l, now + 20000);
  EXPECT_TRUE(l.is_useless(10));
  EXPECT_FALSE(l.is_useless(11));
}

TEST(wanted_list, a_peer_leaves)
{
  list l(list::settings{0, 500, 10000, 60000, 100, 1000});
  EXPECT_TRUE(l.named(10, 1, 1000));
  EXPECT_TRUE(l.named(11, 1, 1001));
  EXPECT_TRUE(l.named(10, 2, 1002));
  EXPECT_EQ((asked{{10, {1, 2}}}), ask(l, 1002));
  // what it was asked for others are asked for at once
  l.forget_peer(10, 1100);
  EXPECT_EQ((asked{{11, {1}}}), ask(l, 1100));
  EXPECT_FALSE(l.has(10, 1));
  EXPECT_EQ(std::vector<int>{11}, l.peers());
  EXPECT_EQ(nobody, ask(l, 5000));
  // and who names the other thing later is asked then
  EXPECT_TRUE(l.named(12, 2, 5000));
  EXPECT_EQ((asked{{12, {2}}}), ask(l, 5000));
}

TEST(wanted_list, the_rest_of_something)
{
  list l(list::settings{200, 500, 10000, 60000, 100, 1000});
  // it comes from two, and both times a part is missing: only the first one is asked for that
  EXPECT_FALSE(l.came_from(10, 1, 1000));
  EXPECT_TRUE(l.ask_rest(10, 1, 1000));
  EXPECT_FALSE(l.came_from(11, 1, 1010));
  EXPECT_FALSE(l.ask_rest(11, 1, 1010));
  EXPECT_TRUE(l.named(12, 1, 1020));
  EXPECT_EQ(nobody, ask(l, 1499));
  // it does not answer: the next one is asked for all of it
  const asked a = ask(l, 1500);
  ASSERT_EQ(1, a.size());
  EXPECT_TRUE(a[0].first == 11 || a[0].first == 12);
  EXPECT_TRUE(l.came_from(a[0].first, 1, 1600));
  EXPECT_TRUE(l.ask_rest(a[0].first, 1, 1600));
  EXPECT_TRUE(l.came_from(a[0].first, 1, 1700));
  l.done(1, 1700);
  EXPECT_FALSE(l.ask_rest(10, 1, 1800));
  EXPECT_EQ(nobody, ask(l, 5000));

  // one that never sends all of it is asked four times
  for (int i = 0; i < 4; ++i)
  {
    l.came_from(10, 2, 10000 + 100 * i);
    EXPECT_TRUE(l.ask_rest(10, 2, 10000 + 100 * i));
  }
  EXPECT_TRUE(l.came_from(10, 2, 10400));
  EXPECT_FALSE(l.ask_rest(10, 2, 10400));
  // another one gets its turn
  EXPECT_TRUE(l.named(11, 2, 10450));
  EXPECT_EQ((asked{{11, {2}}}), ask(l, 10900));
  l.came_from(11, 2, 11000);
  EXPECT_TRUE(l.ask_rest(11, 2, 11000));

  // the rest was asked for and does not come: it is missed
  for (int i = 100; i < 140; ++i)
  {
    EXPECT_FALSE(l.came_from(13, i, 20000));
    EXPECT_TRUE(l.ask_rest(13, i, 20000));
  }
  EXPECT_FALSE(l.is_useless(13));
  ask(l, 30000);
  EXPECT_TRUE(l.is_useless(13));
}

// Peers that answer or not, that leave, that name what they do not have: whatever happens, everything that an honest peer has
// named comes, nobody is asked twice for the same, and nothing stays behind in the end.
TEST(wanted_list, at_random)
{
  std::mt19937 rng(1);
  const auto one_in = [&rng](unsigned n) { return rng() % n == 0; };
  for (int round = 0; round < 40; ++round)
  {
    const list::settings s{rng() % 2 ? 0 : rng() % 300, 100 + rng() % 400, 3000, 30000, 50, 1000};
    list l(s);
    const int peers = 2 + rng() % 8, things = 60;
    std::set<int> silent, gone;
    for (int p = 1; p < peers; ++p)     // (number 0 is honest)
      if (one_in(3))
        silent.insert(p);
    std::map<int, uint64_t> honest;     // when the first honest peer has named it
    std::map<int, uint64_t> come;
    std::set<std::pair<int, int>> asked_for;
    std::multimap<uint64_t, std::pair<int, int>> on_the_way;
    uint64_t now = 1000;
    for (int step = 0; step < 4000; ++step, now += 10)
    {
      if (step < 2000)
        for (int i = rng() % 3; i > 0; --i)
        {
          const int p = rng() % peers, t = rng() % things;
          if (gone.count(p) || !l.named(p, t, now))
            continue;
          if (!silent.count(p))
            honest.emplace(t, now);
        }
      if (step < 2000 && one_in(800))
      {
        const int p = 1 + rng() % (peers - 1);
        if (gone.insert(p).second)
        {
          l.forget_peer(p, now);
          for (auto i = on_the_way.begin(); i != on_the_way.end(); )
            i = i->second.first == p ? on_the_way.erase(i) : std::next(i);
        }
      }
      for (const auto &r: l.due(now))
        for (const int t: r.second)
        {
          EXPECT_FALSE(gone.count(r.first));
          EXPECT_TRUE(asked_for.emplace(r.first, t).second || come.count(t)) << "asked twice";
          if (!silent.count(r.first))
            on_the_way.emplace(now + 20 + rng() % 400, std::make_pair(r.first, t));
        }
      while (!on_the_way.empty() && on_the_way.begin()->first <= now)
      {
        const auto a = on_the_way.begin()->second;
        on_the_way.erase(on_the_way.begin());
        l.came_from(a.first, a.second, now);
        if (!l.is_done(a.second))
        {
          come.emplace(a.second, now);
          l.done(a.second, now);
        }
      }
    }
    for (const auto &h: honest)
    {
      // (an honest one that leaves before it has answered may have been the only one)
      if (gone.empty())
      {
        ASSERT_TRUE(come.count(h.first)) << "round " << round << ", thing " << h.first;
        EXPECT_LE(come[h.first], h.second + s.wait_first + peers * s.wait_next + 1000);
      }
    }
    EXPECT_EQ(nobody, ask(l, now + 30000));
    EXPECT_EQ(0, l.size());
    EXPECT_EQ(0, l.wanted_count());
  }
}

namespace
{
  const pos::lms::parameters params(5, 8);

  struct signer
  {
    signer(uint64_t validator, uint64_t period)
    {
      unsigned char seed[pos::lms::SEED_SIZE];
      const std::string what = std::to_string(validator) + " " + std::to_string(period);
      memcpy(seed, pos::sha256("seed " + what).data, sizeof(seed));
      pos::lms::identifier id;
      memcpy(id.data, pos::sha256("identifier " + what).data, sizeof(id.data));
      tree.reset(new pos::lms::tree(params, id, seed));
      tree->make();
    }
    std::unique_ptr<pos::lms::tree> tree;
  };
  // the trees of validators and periods
  const pos::lms::tree &tree_of(uint64_t validator, uint64_t period = 0)
  {
    static std::map<std::pair<uint64_t, uint64_t>, std::unique_ptr<signer>> trees;
    auto &t = trees[std::make_pair(validator, period)];
    if (!t)
      t.reset(new signer(validator, period));
    return *t->tree;
  }

  std::string sign(uint64_t validator, uint32_t leaf, const std::string &text, uint64_t period = 0)
  {
    std::string signature;
    EXPECT_TRUE(tree_of(validator, period).sign(leaf, text.data(), text.size(), signature));
    return signature;
  }
  bool note(pos::known_paths &paths, uint64_t validator, uint32_t leaf, const std::string &text, const std::string &signature, uint64_t period = 0)
  {
    const pos::lms::tree &tree = tree_of(validator, period);
    std::vector<pos::lms::node> way;
    if (!pos::lms::verify(params, tree.id(), tree.root(), leaf, text.data(), text.size(), signature, NULL, &way))
      return false;
    paths.note(validator, tree.root(), signature, way);
    return true;
  }
  const size_t WHOLE = (1 + params.chains() + params.height) * pos::lms::HASH_SIZE;
}

// Every pair of one-time keys of a tree: what one node has of the path, and what the other one leaves out.
TEST(known_paths, every_pair_of_keys)
{
  for (uint32_t a = 0; a < params.leaves(); ++a)
  {
    pos::known_paths here;
    here.set_parameters(params);
    ASSERT_TRUE(note(here, 7, a, "first", sign(7, a, "first")));
    pos::known_paths::place p;
    ASSERT_TRUE(here.get(7, p));
    EXPECT_EQ(a, p.leaf);
    EXPECT_FALSE(here.get(8, p));
    ASSERT_TRUE(here.get(7, p));
    for (uint32_t b = 0; b < params.leaves(); ++b)
    {
      const std::string signature = sign(7, b, "second");
      pos::known_paths there;
      there.set_parameters(params);
      ASSERT_TRUE(note(there, 7, b, "second", signature));
      std::string short_form;
      ASSERT_TRUE(there.shorten(7, signature, &p, short_form));
      // the nodes below the place where the two paths meet, without the one that the other path goes through
      uint32_t level = 0;
      while ((a >> level) != (b >> level))
        ++level;
      const size_t left_out = params.height - (level ? level - 1 : 0);
      EXPECT_EQ(WHOLE - left_out * pos::lms::HASH_SIZE + 2, short_form.size());
      std::string again;
      size_t used = 0;
      bool whole = true;
      ASSERT_EQ(pos::known_paths::result::ok, here.restore(7, short_form.data(), short_form.size(), used, again, whole));
      EXPECT_EQ(short_form.size(), used);
      EXPECT_FALSE(whole);
      EXPECT_EQ(signature, again);

      // somebody who knows nothing gets all of it
      std::string long_form;
      ASSERT_TRUE(there.shorten(7, signature, NULL, long_form));
      EXPECT_EQ(WHOLE + 2, long_form.size());
      pos::known_paths nothing;
      nothing.set_parameters(params);
      ASSERT_EQ(pos::known_paths::result::ok, nothing.restore(7, long_form.data(), long_form.size(), used, again, whole));
      EXPECT_TRUE(whole);
      EXPECT_EQ(signature, again);
      EXPECT_EQ(pos::known_paths::result::unusable, nothing.restore(7, short_form.data(), short_form.size(), used, again, whole));
      EXPECT_EQ(short_form.size(), used);
    }
  }
}

TEST(known_paths, what_the_others_know_does_not_fit)
{
  pos::known_paths here, there;
  here.set_parameters(params);
  there.set_parameters(params);
  pos::known_paths::place p;
  std::string short_form, again;
  size_t used = 0;
  bool whole = false;

  // another period, so another tree: the whole path
  ASSERT_TRUE(note(here, 1, 3, "a", sign(1, 3, "a", 1), 1));
  ASSERT_TRUE(here.get(1, p));
  const std::string next = sign(1, 4, "b", 2);
  ASSERT_TRUE(note(there, 1, 4, "b", next, 2));
  ASSERT_TRUE(there.shorten(1, next, &p, short_form));
  EXPECT_EQ(WHOLE + 2, short_form.size());
  ASSERT_EQ(pos::known_paths::result::ok, here.restore(1, short_form.data(), short_form.size(), used, again, whole));
  EXPECT_TRUE(whole);
  EXPECT_EQ(next, again);

  // it has moved on between the question and the answer
  ASSERT_TRUE(note(here, 2, 3, "a", sign(2, 3, "a")));
  ASSERT_TRUE(here.get(2, p));
  const std::string later = sign(2, 5, "b");
  ASSERT_TRUE(note(there, 2, 5, "b", later));
  short_form.clear();
  ASSERT_TRUE(there.shorten(2, later, &p, short_form));
  ASSERT_TRUE(note(here, 2, 4, "c", sign(2, 4, "c")));
  EXPECT_EQ(pos::known_paths::result::unusable, here.restore(2, short_form.data(), short_form.size(), used, again, whole));
  EXPECT_EQ(short_form.size(), used);

  // an older vote that comes late changes nothing, one of another tree does
  ASSERT_TRUE(note(here, 2, 1, "d", sign(2, 1, "d")));
  ASSERT_TRUE(here.get(2, p));
  EXPECT_EQ(4, p.leaf);
  ASSERT_TRUE(note(here, 2, 1, "d", sign(2, 1, "d", 1), 1));
  ASSERT_TRUE(here.get(2, p));
  EXPECT_EQ(1, p.leaf);

  // the side that sends has another vote as its last one: then it does not say what tree this one is of, and the path is whole
  ASSERT_TRUE(note(there, 2, 6, "e", sign(2, 6, "e")));
  p.leaf = 4;
  memcpy(p.tree, tree_of(2).root().data, sizeof(p.tree));
  short_form.clear();
  ASSERT_TRUE(there.shorten(2, later, &p, short_form));
  EXPECT_EQ(WHOLE + 2, short_form.size());

  // no signatures of such a tree
  EXPECT_FALSE(there.shorten(2, later.substr(1), NULL, short_form));
  for (const size_t i: {(size_t)1, (size_t)7, later.size() - params.height * pos::lms::HASH_SIZE - 1})
  {
    std::string changed = later;
    changed[i] ^= 1;
    EXPECT_FALSE(there.shorten(2, changed, NULL, short_form)) << i;
  }
  // short forms that end too soon, or name one-time keys that no tree has
  short_form.clear();
  ASSERT_TRUE(there.shorten(2, later, NULL, short_form));
  for (size_t n = 0; n < short_form.size(); ++n)
    EXPECT_EQ(pos::known_paths::result::invalid, here.restore(2, short_form.data(), n, used, again, whole));
  for (const size_t i: {0, 1})
  {
    std::string changed = short_form;
    changed[i] = (char)(params.leaves() + i);
    EXPECT_EQ(pos::known_paths::result::invalid, here.restore(2, changed.data(), changed.size(), used, again, whole));
  }
  here.clear();
  EXPECT_EQ(0, here.size());
  EXPECT_FALSE(here.get(2, p));
  // without parameters it does nothing
  pos::known_paths none;
  EXPECT_FALSE(none.shorten(2, later, NULL, short_form));
  EXPECT_EQ(pos::known_paths::result::invalid, none.restore(2, short_form.data(), short_form.size(), used, again, whole));
}

namespace
{
  using cryptonote::blobdata;
  typedef cryptonote::vote_relay relay;

  boost::uuids::uuid uuid_of(size_t n)
  {
    boost::uuids::uuid u{};
    u.data[0] = (uint8_t)(n + 1);
    u.data[1] = (uint8_t)((n + 1) >> 8);
    return u;
  }

  pos::attestation_data text_of(uint64_t slot, unsigned char block = 0)
  {
    pos::attestation_data d;
    d.slot = slot;
    d.beacon_block_root.data[0] = (char)slot;
    d.beacon_block_root.data[1] = (char)block;
    d.target.epoch = slot / 4;
    return d;
  }
  // (as on the real chain the number of the epoch says what one-time key a vote is signed with)
  uint32_t leaf_of(const pos::attestation_data &d) { return (uint32_t)(d.target.epoch % params.leaves()); }
  uint64_t period_of(const pos::attestation_data &d) { return d.target.epoch / params.leaves(); }

  blobdata vote_of(uint64_t validator, const pos::attestation_data &d)
  {
    pos::single_attestation v;
    v.attester_index = validator;
    v.data = d;
    v.signature.data = sign(validator, leaf_of(d), std::string(pos::hash_object(d).data, 32), period_of(d));
    blobdata blob;
    EXPECT_TRUE(::serialization::dump_binary(v, blob));
    return blob;
  }

  struct node
  {
    explicit node(size_t n): number(n), votes([this]() -> const pos::known_paths& { return paths; }) { paths.set_parameters(params); }
    // as pos_chain does it
    bool judge(const blobdata &blob)
    {
      pos::single_attestation v;
      if (!::serialization::parse_binary(blob, v))
        return false;
      ++checks;
      return note(paths, v.attester_index, leaf_of(v.data), std::string(pos::hash_object(v.data).data, 32), v.signature.data, period_of(v.data));
    }
    const size_t number;
    pos::known_paths paths;
    relay votes;
    std::map<blobdata, uint64_t> has;       // votes, and when they have come
    size_t checks = 0;
    std::set<size_t> peers;
    // (a silent one passes on every name that it hears at once, as if it had the votes, and sends none of them)
    enum { honest, silent, liar } kind = honest;
  };

  // Nodes, lines that take their time, and a clock.
  struct network
  {
    enum kind_of_message { names, request, answer, whole };
    struct on_line { size_t from, to; kind_of_message kind; blobdata data; };
    std::vector<std::unique_ptr<node>> nodes;
    std::multimap<uint64_t, on_line> lines;
    std::map<kind_of_message, size_t> bytes, messages;
    std::set<std::pair<size_t, size_t>> dropped;
    std::set<std::pair<size_t, size_t>> useless;
    uint64_t now = 100000;
    std::mt19937 rng{7};
    uint64_t line_min = 20, line_max = 120;

    explicit network(size_t n) { for (size_t i = 0; i < n; ++i) nodes.emplace_back(new node(i)); }
    void connect(size_t a, size_t b) { if (a != b) { nodes[a]->peers.insert(b); nodes[b]->peers.insert(a); } }
    void drop(size_t a, size_t b) { nodes[a]->peers.erase(b); nodes[b]->peers.erase(a); dropped.emplace(a, b); }
    void send(size_t from, size_t to, kind_of_message kind, const blobdata &data)
    {
      if (data.empty() || !nodes[from]->peers.count(to))
        return;
      bytes[kind] += data.size();
      ++messages[kind];
      lines.emplace(now + line_min + rng() % (line_max - line_min + 1), on_line{from, to, kind, data});
    }
    void vote(size_t at, const blobdata &blob)
    {
      node &n = *nodes[at];
      ASSERT_TRUE(n.judge(blob));
      n.has.emplace(blob, now);
      n.votes.add({blob}, now);
    }
    void send_all(node &n, const std::vector<relay::message> &messages)
    {
      for (const relay::message &m: messages)
      {
        const size_t to = (size_t)m.to.data[0] + ((size_t)m.to.data[1] << 8) - 1;
        send(n.number, to, m.is_request ? request : names, m.data);
      }
    }
    void take(node &n, size_t from, const std::vector<relay::vote> &votes)
    {
      for (const relay::vote &v: votes)
      {
        const bool good = n.judge(v.blob);
        n.votes.on_judged(uuid_of(from), v, good, now);
        if (good && n.has.emplace(v.blob, now).second)
          n.votes.add({v.blob}, now);
        if (!good && v.whole)
        {
          drop(n.number, from);
          return;
        }
      }
    }
    void run(uint64_t time)
    {
      for (const uint64_t end = now + time; now < end; now += 10)
      {
        while (!lines.empty() && lines.begin()->first <= now)
        {
          const on_line m = lines.begin()->second;
          lines.erase(lines.begin());
          node &n = *nodes[m.to];
          if (!n.peers.count(m.from))
            continue;
          const boost::uuids::uuid from = uuid_of(m.from);
          if (n.kind == node::silent)
          {
            if (m.kind == names)
              for (const size_t p: std::set<size_t>(n.peers))
                if (p != m.from)
                  send(m.to, p, names, m.data);
            continue;
          }
          if (m.kind == names)
          {
            std::vector<relay::message> requests;
            EXPECT_TRUE(n.votes.on_names(from, m.data, now, requests));
            send_all(n, requests);
          }
          else if (m.kind == request)
          {
            blobdata a;
            EXPECT_TRUE(n.votes.on_request(from, m.data, now, a));
            if (n.kind == node::liar && !a.empty())
              a[a.size() - 1 - rng() % 20] ^= 4;      // (in the last signature)
            send(m.to, m.from, answer, a);
          }
          else
          {
            std::vector<relay::vote> votes;
            if (m.kind == answer)
              EXPECT_TRUE(n.votes.on_votes(from, m.data, now, votes));
            else
              EXPECT_TRUE(n.votes.on_whole_votes(from, {m.data}, now, votes));
            take(n, m.from, votes);
          }
        }
        if (now % 50 == 0)
          for (auto &n: nodes)
          {
            std::vector<relay::connection> connections;
            for (const size_t p: n->peers)
              connections.push_back(relay::connection{uuid_of(p), true});
            std::vector<boost::uuids::uuid> no_use;
            send_all(*n, n->votes.tick(connections, now, no_use));
            for (const boost::uuids::uuid &u: no_use)
              useless.emplace(n->number, (size_t)u.data[0] + ((size_t)u.data[1] << 8) - 1);
          }
      }
    }
  };
}

// Twelve nodes, and the votes of 24 validators for ten epochs, each given to one node.
TEST(vote_relay, votes_reach_every_node)
{
  network net(12);
  for (size_t i = 0; i < 12; ++i)
    for (const size_t step: {1, 3, 5})
      net.connect(i, (i + step) % 12);
  const size_t validators = 24, epochs = 10;
  size_t signatures = 0;
  for (uint64_t epoch = 100; epoch < 100 + epochs; ++epoch)
  {
    for (uint64_t slot = 4 * epoch; slot < 4 * (epoch + 1); ++slot)
    {
      const uint64_t start = net.now;
      std::vector<blobdata> cast;
      for (uint64_t v = slot % 4; v < validators; v += 4)
      {
        cast.push_back(vote_of(v, text_of(slot, v % 3 == 0)));
        signatures = cast.back().size();
        net.vote(v % 12, cast.back());
      }
      net.run(1500);
      for (const auto &n: net.nodes)
        for (const blobdata &blob: cast)
        {
          ASSERT_TRUE(n->has.count(blob)) << "node " << n->number << ", slot " << slot;
          EXPECT_LE(n->has[blob], start + 1300);
        }
    }
  }
  EXPECT_TRUE(net.dropped.empty());
  EXPECT_TRUE(net.useless.empty());
  const size_t all = validators * epochs;
  for (const auto &n: net.nodes)
  {
    EXPECT_EQ(all, n->has.size());
    EXPECT_EQ(all, n->checks);              // each vote has come once
    EXPECT_EQ(0, n->votes.wanted());
    EXPECT_EQ(all, n->votes.stored());
  }
  // Every node but the first one gets every vote once. In the first epoch of a tree the whole path comes with it, later
  // less than half of it on average.
  const size_t copies = all * 11;
  EXPECT_LE(net.bytes[network::answer], copies * (signatures - 2 * pos::lms::HASH_SIZE));
  EXPECT_LE(net.bytes[network::names] + net.bytes[network::request], copies * 6 * (32 + 1 + 1) + copies * (32 + 2 + 1 + 1 + 8));
  std::cout << "a vote has " << signatures << " bytes; for each copy " << (double)net.bytes[network::answer] / copies << " of votes, "
      << (double)net.bytes[network::names] / copies << " of names, " << (double)net.bytes[network::request] / copies << " of requests" << std::endl;
}

// Some nodes name votes and do not send them, others send them with a changed signature.
TEST(vote_relay, nodes_that_do_not_play_fair)
{
  for (const bool lie: {false, true})
  {
    network net(8);
    // 0 to 4 are honest and know each other; each has three others that are not
    for (size_t i = 0; i < 5; ++i)
    {
      net.connect(i, (i + 1) % 5);
      for (size_t j = 5; j < 8; ++j)
        net.connect(i, j);
    }
    for (size_t j = 5; j < 8; ++j)
      net.nodes[j]->kind = lie ? node::liar : node::silent;
    for (uint64_t slot = 400; slot < 480; ++slot)
    {
      const uint64_t start = net.now;
      std::vector<blobdata> cast;
      for (uint64_t v = slot % 4; v < 20; v += 4)
      {
        cast.push_back(vote_of(v, text_of(slot, v % 3 == 0)));
        net.vote((slot + v) % 5, cast.back());
      }
      net.run(3000);
      for (size_t i = 0; i < 5; ++i)
        for (const blobdata &blob: cast)
        {
          ASSERT_TRUE(net.nodes[i]->has.count(blob)) << "node " << i << ", slot " << slot;
          EXPECT_LE(net.nodes[i]->has[blob], start + 2900);
        }
    }
    for (const auto &d: net.dropped)
      EXPECT_TRUE(d.second >= 5) << d.first << " has dropped " << d.second;
    for (const auto &u: net.useless)
      EXPECT_TRUE(u.second >= 5) << u.first << " takes " << u.second << " for useless";
    if (lie)
      EXPECT_FALSE(net.dropped.empty());
    else
    {
      net.run(40000);
      EXPECT_TRUE(net.dropped.empty());
      EXPECT_FALSE(net.useless.empty());
    }
  }
}

// Votes that come whole and unasked, twice, for a second block, and forged.
TEST(vote_relay, whole_votes)
{
  network net(3);
  net.connect(0, 1);
  net.connect(1, 2);
  const blobdata a = vote_of(1, text_of(400)), b = vote_of(1, text_of(401, 1)), c = vote_of(1, text_of(400, 1));
  net.send(0, 1, network::whole, a);
  net.send(0, 1, network::whole, a);
  net.send(2, 1, network::whole, b);
  net.send(2, 1, network::whole, c);
  net.run(1000);
  for (const size_t i: {1, 2})
    for (const blobdata &blob: {a, b, c})
      if (i == 1 || blob == a)
        EXPECT_TRUE(net.nodes[i]->has.count(blob)) << i;
  EXPECT_EQ(3, net.nodes[1]->checks);
  // who has sent a vote is not told its name
  EXPECT_FALSE(net.nodes[2]->has.count(b));
  EXPECT_FALSE(net.nodes[0]->has.count(a));

  // a forged one comes first. The real one is taken all the same, and the forger is dropped
  const blobdata real = vote_of(2, text_of(402));
  blobdata forged = real;
  forged[forged.size() - 200] ^= 1;
  net.send(2, 1, network::whole, forged);
  net.run(200);
  EXPECT_FALSE(net.nodes[1]->has.count(real));
  EXPECT_TRUE(net.dropped.count({1, 2}));
  net.vote(0, real);
  net.run(1000);
  EXPECT_TRUE(net.nodes[1]->has.count(real));
}

// What no honest node sends.
TEST(vote_relay, messages_that_cannot_be_read)
{
  pos::known_paths paths;
  paths.set_parameters(params);
  relay r([&paths]() -> const pos::known_paths& { return paths; });
  uint64_t now = 100000;
  const boost::uuids::uuid peer = uuid_of(1), other = uuid_of(2);
  for (uint64_t v = 0; v < 5; ++v)
  {
    const pos::attestation_data d = text_of(400, v == 4);
    const blobdata blob = vote_of(v, d);
    ASSERT_TRUE(note(paths, v, leaf_of(d), std::string(pos::hash_object(d).data, 32), sign(v, leaf_of(d), std::string(pos::hash_object(d).data, 32), period_of(d)), period_of(d)));
    r.add({blob}, now);
  }
  EXPECT_EQ(5, r.stored());
  std::vector<boost::uuids::uuid> useless;
  std::vector<relay::message> messages = r.tick({{peer, true}, {other, false}}, now, useless);
  ASSERT_EQ(1, messages.size());
  EXPECT_FALSE(messages[0].is_request);
  const blobdata names = messages[0].data;

  // another node asks for all of them
  pos::known_paths nothing;
  nothing.set_parameters(params);
  relay asks([&nothing]() -> const pos::known_paths& { return nothing; });
  std::vector<relay::message> requests;
  ASSERT_TRUE(asks.on_names(peer, names, now, requests));
  ASSERT_EQ(1, requests.size());
  EXPECT_TRUE(requests[0].is_request);
  const blobdata request = requests[0].data;
  blobdata answer;
  ASSERT_TRUE(r.on_request(peer, request, now, answer));
  std::vector<relay::vote> votes;
  {
    relay takes([&nothing]() -> const pos::known_paths& { return nothing; });
    ASSERT_TRUE(takes.on_votes(peer, answer, now, votes));
    EXPECT_EQ(5, votes.size());
  }

  // ends that are missing
  std::vector<relay::message> none;
  blobdata no_answer;
  for (size_t n = 1; n < names.size(); ++n)
  {
    relay fresh([&nothing]() -> const pos::known_paths& { return nothing; });
    fresh.on_names(peer, names.substr(0, n), now, none);
  }
  for (size_t n = 1; n < request.size(); ++n)
    r.on_request(peer, request.substr(0, n), now, no_answer);
  size_t good = 0;
  for (size_t n = 1; n < answer.size(); ++n)
  {
    relay fresh([&nothing]() -> const pos::known_paths& { return nothing; });
    good += fresh.on_votes(peer, answer.substr(0, n), now, votes);
  }
  EXPECT_EQ(1, good);       // (after the first of the two texts)

  // numbers that are too big, or none
  const std::string text(32, 'x');
  const auto with_count = [&](uint64_t count) { std::string s = text; tools::write_varint(std::back_inserter(s), count); return s; };
  EXPECT_FALSE(r.on_names(peer, with_count(0), now, none));
  EXPECT_FALSE(r.on_names(peer, with_count(relay::MAX_VOTES_IN_MESSAGE + 1), now, none));
  EXPECT_FALSE(r.on_names(peer, with_count(UINT64_MAX), now, none));
  EXPECT_FALSE(r.on_request(peer, with_count(UINT64_MAX), now, no_answer));
  std::string wraps = with_count(3);
  tools::write_varint(std::back_inserter(wraps), UINT64_MAX - 1);
  tools::write_varint(std::back_inserter(wraps), UINT64_C(5));
  tools::write_varint(std::back_inserter(wraps), UINT64_C(5));
  EXPECT_FALSE(r.on_names(peer, wraps, now, none));

  // a peer that names more than there can be: what is too much is left out, and nobody else suffers
  std::string many = with_count(relay::MAX_VOTES_IN_MESSAGE);
  for (size_t i = 0; i < relay::MAX_VOTES_IN_MESSAGE; ++i)
    many.push_back(0);
  EXPECT_TRUE(r.on_names(peer, many, now, none));
  EXPECT_EQ(1024, r.wanted());
  many[0] = 'y';
  EXPECT_TRUE(r.on_names(peer, many, now, none));
  EXPECT_EQ(1024, r.wanted());
  EXPECT_TRUE(r.on_names(other, many, now, none));
  EXPECT_EQ(2048, r.wanted());

  // and anything at all
  std::mt19937 rng(3);
  for (int i = 0; i < 20000; ++i)
  {
    blobdata garbage = i % 3 == 0 ? names : i % 3 == 1 ? request : answer;
    for (int j = rng() % 8 + 1; j > 0; --j)
    {
      const size_t at = rng() % garbage.size();
      if (rng() % 4 == 0)
        garbage.erase(at, rng() % 9);
      else
        garbage[at] = (char)rng();
      if (garbage.empty())
        garbage.push_back(0);
    }
    r.on_names(peer, garbage, now, none);
    r.on_request(peer, garbage, now, no_answer);
    r.on_votes(peer, garbage, now, votes);
    now += 10;
  }
  // in the end nothing of it is left
  r.tick({}, now + 1000000, useless);
  r.tick({}, now + 2000000, useless);
  EXPECT_EQ(0, r.wanted());
  EXPECT_EQ(0, r.stored());
}

// A peer gets only so many votes in a minute.
TEST(vote_relay, how_much_a_peer_gets)
{
  pos::known_paths paths;
  paths.set_parameters(params);
  relay r([&paths]() -> const pos::known_paths& { return paths; });
  uint64_t now = 100000;
  const blobdata blob = vote_of(1, text_of(400));
  r.add({blob}, now);
  std::string request(pos::hash_object(text_of(400)).data, 32);
  for (const int n: {1, 1, 0})
    request.push_back((char)n);
  blobdata answer;
  for (int i = 0; i < 4096; ++i)
  {
    ASSERT_TRUE(r.on_request(uuid_of(1), request, now, answer));
    ASSERT_FALSE(answer.empty());
  }
  EXPECT_TRUE(r.on_request(uuid_of(1), request, now, answer));
  EXPECT_TRUE(answer.empty());
  EXPECT_TRUE(r.on_request(uuid_of(2), request, now, answer));
  EXPECT_FALSE(answer.empty());
  now += 60000;
  EXPECT_TRUE(r.on_request(uuid_of(1), request, now, answer));
  EXPECT_FALSE(answer.empty());
}
