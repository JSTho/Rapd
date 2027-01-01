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

#pragma once

#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include "pos/pos_config.h"
#include "pos/pos_state.h"
#include "pos/validator_keys.h"

// The keys of test validators, made from numbers. Making the trees is most of the work of a test that
// signs, and the same validators sign in many tests: every tree is made once in a run of the program.
// (Not for several threads.)
namespace pos_test
{
  // The same rules with the smallest keys that they allow. Tests of everything but the keys use them with the
  // rules of the public networks, whose keys take half a minute for each validator.
  inline pos::config small_keys(pos::config c)
  {
    c.long_term_tree_height = 6;
    c.long_term_winternitz = 2;
    c.vote_tree_height = 3;
    c.one_time_winternitz = 2;
    return c;
  }

  inline pos::validator_secret_key secret_key(uint64_t n, const std::string &name = "rapd unit test validator")
  {
    pos::validator_secret_key key;
    const crypto::hash h = pos::sha256(name + ":" + std::to_string(n));
    static_assert(sizeof(h.data) == sizeof(key.data), "a secret key is a hash here");
    memcpy(key.data, h.data, sizeof(key.data));
    return key;
  }

  // what all trees of a secret depend on
  inline std::string key_name(const pos::validator_secret_key &secret, const pos::config &c)
  {
    std::string name(reinterpret_cast<const char*>(secret.data), sizeof(secret.data));
    name.append(reinterpret_cast<const char*>(c.network_id), sizeof(c.network_id));
    for (uint64_t v: {c.long_term_tree_height, c.long_term_winternitz, c.vote_tree_height, c.one_time_winternitz, c.slots_per_epoch})
      name += ":" + std::to_string(v);
    return name;
  }

  inline std::shared_ptr<const pos::long_term_key> long_term_key(const pos::validator_secret_key &secret, const pos::config &c)
  {
    static std::map<std::string, std::shared_ptr<const pos::long_term_key>> made;
    std::shared_ptr<const pos::long_term_key> &key = made[key_name(secret, c)];
    if (!key)
    {
      const std::shared_ptr<pos::long_term_key> k = std::make_shared<pos::long_term_key>(secret, c);
      k->tree().make();
      key = k;
    }
    return key;
  }

  // with the announcement
  inline std::shared_ptr<const pos::period_keys> period_keys(const pos::validator_secret_key &secret, uint64_t period, const pos::config &c)
  {
    static std::map<std::string, std::shared_ptr<const pos::period_keys>> made;
    std::shared_ptr<const pos::period_keys> &keys = made[key_name(secret, c) + "/" + std::to_string(period)];
    if (!keys)
    {
      const std::shared_ptr<const pos::long_term_key> key = long_term_key(secret, c);
      const std::shared_ptr<pos::period_keys> k = std::make_shared<pos::period_keys>(secret, key->public_key(), period, c);
      k->votes().make();
      k->blocks().make();
      if (!k->announce(*key))
        throw std::runtime_error("the announcement could not be signed");
      keys = k;
    }
    return keys;
  }

  // the keys of the period that an epoch of a chain lies in
  inline std::shared_ptr<const pos::period_keys> keys_of_epoch(const pos::validator_secret_key &secret, uint64_t genesis_time, uint64_t epoch, const pos::config &c)
  {
    return period_keys(secret, pos::key_period(genesis_time, epoch, c), c);
  }

  // what a state holds of them once a block has taken the announcement in
  inline pos::registered_keys registered(uint64_t validator_index, uint64_t since, const pos::period_keys &keys)
  {
    pos::registered_keys r;
    r.validator_index = validator_index;
    r.period = keys.period();
    r.since = since;
    r.votes = keys.announced().votes;
    r.blocks = keys.announced().blocks;
    return r;
  }

  inline pos::key_announcement announcement(uint64_t validator_index, const pos::period_keys &keys)
  {
    pos::key_announcement a;
    a.validator_index = validator_index;
    a.period = keys.period();
    a.keys = keys.announced();
    return a;
  }
}
