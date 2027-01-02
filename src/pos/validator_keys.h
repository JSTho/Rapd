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

#include <cstddef>
#include <cstdint>
#include <string>
#include "crypto/hash.h"
#include "lms.h"
#include "pos_config.h"
#include "pos_types.h"

// The keys of validators. All of them are trees of hash-based one-time keys (lms.h), and all follow
// from one secret of 32 bytes.
//
// The LONG-TERM KEY is what a validator is known by. It signs the deposit, the exit and the
// announcements of the period keys, and that is all.
//
// The PERIOD KEYS sign the votes and the blocks. A period has 2^vote_tree_height epochs. For each, a
// validator has one tree with a one-time key for every epoch of it, which signs the vote of that epoch,
// and one with a one-time key for every slot, which signs the block if the slot is the validator's. It
// announces the roots of the two before the period starts, signed with the long-term key; a block takes
// the announcement in, and the state knows them from then on (state::keys).
//
// Two different messages signed with the same one-time key would let others sign in its place. So what
// is signed decides which one-time key signs it, a signature by any other does not count, and a validator
// never has two messages for the same key unless it breaks the rules:
//  - a vote is signed with the key of its target epoch, a block with that of its slot. Two votes for an
//    epoch or two blocks for a slot are the offences that a validator is slashed for (the record that
//    the node keeps rules them out, pos_validator.h). Others can do no more to the offender than that;
//  - epochs and periods are counted from 1970 here and not from the start of the chain. A validator that
//    has signed on one chain and goes on to another one of the same network, one that was started anew,
//    say, uses no key a second time there, if the new chain starts an epoch of time or more after the
//    last signature on the old one. Other networks have other keys: the network's id is part of what all
//    keys of a secret are made from;
//  - an announcement is the same wherever and whenever it is made again. Of the long-term key's one-time
//    keys 30 in 32 are for announcements, one for each period in turn (on the main network they last
//    for 95 years), one is for deposits and one for exits;
//  - which of its one-time keys signs a deposit or an exit follows from a hash of the message. A
//    validator signs one or two of these in its life, and there are 1024 for each kind.

namespace pos
{
  // The secret that all keys of a validator are made from. Wiped when it goes out of scope.
  struct validator_secret_key
  {
    unsigned char data[32];
    validator_secret_key();
    validator_secret_key(const validator_secret_key &o);
    validator_secret_key &operator=(const validator_secret_key &o);
    ~validator_secret_key();
  };

  // new, from the system's random numbers
  void generate_secret_key(validator_secret_key &key);
  // any 32 bytes are a key but zeros alone, which are a mistake
  bool secret_key_valid(const validator_secret_key &key);

  // What messages to people call a validator: 16 digits of its public key. They are not the first ones, which
  // say what kind of tree the key is and are the same for all validators of a network.
  std::string short_name(const validator_public_key &key);

  // ---- which one-time key signs what ----

  lms::parameters long_term_parameters(const config &c);
  lms::parameters vote_key_parameters(const config &c);
  lms::parameters block_key_parameters(const config &c);

  // `genesis_time` is the second at which slot 0 of the chain starts.
  uint64_t key_period(uint64_t genesis_time, uint64_t epoch, const config &c);
  // the epochs of the chain that a period has, which is not one that ended before the chain's first epoch
  void get_period_epochs(uint64_t genesis_time, uint64_t period, const config &c, uint64_t &first, uint64_t &last);
  uint32_t vote_key_number(uint64_t genesis_time, uint64_t epoch, const config &c);
  uint32_t block_key_number(uint64_t genesis_time, uint64_t slot, const config &c);
  // for how many periods in a row a long-term key can announce keys
  uint64_t announcement_keys(const config &c);
  uint32_t announcement_key_number(uint64_t period, const config &c);
  uint32_t deposit_key_number(const crypto::hash &signing_root, const config &c);
  uint32_t exit_key_number(const crypto::hash &signing_root, const config &c);

  // ---- checking signatures ----

  // whether the bytes are a long-term key of this network's kind: every other is none
  bool public_key_valid(const validator_public_key &key, const config &c);
  bool verify_deposit(const validator_public_key &key, const crypto::hash &signing_root, const hash_signature &signature, const config &c);
  bool verify_exit(const validator_public_key &key, const crypto::hash &signing_root, const hash_signature &signature, const config &c);
  // whether the long-term key has announced these roots for the period
  bool verify_announcement(const validator_public_key &key, uint64_t period, const announced_keys &keys, const config &c);
  // `way`: see lms::verify()
  bool verify_vote(const validator_public_key &key, const lms::node &votes_root, uint64_t genesis_time, uint64_t epoch,
      const crypto::hash &signing_root, const hash_signature &signature, const config &c, std::vector<lms::node> *way = NULL);
  // `one_time_key` receives the public half of the one-time key if the signature is good
  bool verify_block(const validator_public_key &key, const lms::node &blocks_root, uint64_t genesis_time, uint64_t slot,
      const crypto::hash &signing_root, const hash_signature &signature, const config &c, lms::node *one_time_key = NULL);

  // ---- signing ----
  // (Nothing here remembers what was signed. See pos_validator.h.)

  class long_term_key
  {
  public:
    long_term_key(const validator_secret_key &secret, const config &c);

    // The tree, which has to be made before anything can be asked below (lms::tree::make_part)
    lms::tree &tree() { return m_tree; }
    const lms::tree &tree() const { return m_tree; }

    validator_public_key public_key() const;
    bool sign_deposit(const crypto::hash &signing_root, hash_signature &signature) const;
    bool sign_exit(const crypto::hash &signing_root, hash_signature &signature) const;
    // signs the roots that stand in `keys`
    bool sign_announcement(uint64_t period, announced_keys &keys) const;

  private:
    const config m_config;
    lms::tree m_tree;
  };

  class period_keys
  {
  public:
    // `key` is the validator's public key, that of the long-term key of the same secret.
    period_keys(const validator_secret_key &secret, const validator_public_key &key, uint64_t period, const config &c);

    uint64_t period() const { return m_period; }
    const validator_public_key &validator_key() const { return m_key; }
    // the trees, to be made (lms::tree::make_part)
    lms::tree &votes() { return m_votes; }
    const lms::tree &votes() const { return m_votes; }
    lms::tree &blocks() { return m_blocks; }
    const lms::tree &blocks() const { return m_blocks; }
    // Signs the announcement of the roots when both trees are made. False before that, or for another validator's key.
    bool announce(const long_term_key &key);
    // the announcement, once that is done
    const announced_keys &announced() const { return m_announced; }

    // False for an epoch or a slot of another period, or while the tree is not made.
    bool sign_vote(uint64_t genesis_time, uint64_t epoch, const crypto::hash &signing_root, hash_signature &signature) const;
    bool sign_block(uint64_t genesis_time, uint64_t slot, const crypto::hash &signing_root, hash_signature &signature) const;
    // the public half of the one-time key of a slot, for the block's body
    bool get_block_key(uint64_t genesis_time, uint64_t slot, lms::node &one_time_key) const;

  private:
    const config m_config;
    const validator_public_key m_key;
    const uint64_t m_period;
    lms::tree m_votes;
    lms::tree m_blocks;
    announced_keys m_announced;
  };

  // The public key of a secret. This makes the whole long-term key: two seconds on the main network.
  validator_public_key get_public_key(const validator_secret_key &secret, const config &c);
}
