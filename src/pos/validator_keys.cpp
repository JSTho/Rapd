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

#include <string>
#include "crypto/crypto.h"
#include "hex.h"
#include "int-util.h"
#include "memwipe.h"
#include "pos_state.h"
#include "validator_keys.h"

namespace pos
{
  validator_secret_key::validator_secret_key() { memset(data, 0, sizeof(data)); }
  validator_secret_key::validator_secret_key(const validator_secret_key &o) { memcpy(data, o.data, sizeof(data)); }
  validator_secret_key &validator_secret_key::operator=(const validator_secret_key &o) { memcpy(data, o.data, sizeof(data)); return *this; }
  validator_secret_key::~validator_secret_key() { memwipe(data, sizeof(data)); }

  void generate_secret_key(validator_secret_key &key)
  {
    do
    {
      crypto::rand(sizeof(key.data), key.data);
    }
    while (!secret_key_valid(key));
  }

  bool secret_key_valid(const validator_secret_key &key)
  {
    unsigned char any = 0;
    for (unsigned char b: key.data)
      any |= b;
    return any != 0;
  }

  namespace
  {
    // what the hashes below are for: one text for each use, and none is the beginning of another
    const char LONG_TERM_IDENTIFIER[] = "Rapidly validator, identifier of the long-term key:";
    const char LONG_TERM_SEED[] = "Rapidly validator, seed of the long-term key:";
    const char PERIOD_IDENTIFIER[] = "Rapidly validator, identifier of a period's keys:";
    const char PERIOD_SEED[] = "Rapidly validator, seed of a period's keys:";

    enum key_kind: uint8_t { KEYS_FOR_VOTES = 1, KEYS_FOR_BLOCKS = 2 };

    // A hash input that may hold a secret: it is wiped and never moves to another place in memory
    class hash_input
    {
    public:
      explicit hash_input(const char *use): m_size(0) { add(use, strlen(use)); }
      ~hash_input() { memwipe(m_data, sizeof(m_data)); }
      hash_input(const hash_input&) = delete;
      hash_input &operator=(const hash_input&) = delete;
      hash_input &add(const void *data, size_t size)
      {
        if (size > sizeof(m_data) - m_size)
          throw std::runtime_error("proof of stake: a hash input is too long");
        memcpy(m_data + m_size, data, size);
        m_size += size;
        return *this;
      }
      hash_input &add_number(uint64_t v)
      {
        unsigned char b[8];
        for (size_t i = 0; i < sizeof(b); ++i)
          b[i] = (unsigned char)(v >> (8 * i));
        return add(b, sizeof(b));
      }
      crypto::hash hash() const { return sha256(m_data, m_size); }

    private:
      unsigned char m_data[256];
      size_t m_size;
    };

    // (a class with a seed in it, so that it is wiped after the tree has taken it)
    struct tree_seed
    {
      unsigned char data[lms::SEED_SIZE];
      explicit tree_seed(const hash_input &input)
      {
        crypto::hash h = input.hash();
        static_assert(sizeof(h.data) == sizeof(data), "a seed is a hash");
        memcpy(data, h.data, sizeof(data));
        memwipe(h.data, sizeof(h.data));
      }
      ~tree_seed() { memwipe(data, sizeof(data)); }
    };

    lms::identifier to_identifier(const crypto::hash &h)
    {
      lms::identifier id;
      memcpy(id.data, h.data, sizeof(id.data));
      return id;
    }

    lms::identifier long_term_identifier(const validator_secret_key &secret, const config &c)
    {
      return to_identifier(hash_input(LONG_TERM_IDENTIFIER).add(c.network_id, sizeof(c.network_id)).add(secret.data, sizeof(secret.data)).hash());
    }

    // Everybody can work this one out: it does not have to be announced.
    lms::identifier period_identifier(const validator_public_key &key, uint64_t period, key_kind kind)
    {
      return to_identifier(hash_input(PERIOD_IDENTIFIER).add(key.data, sizeof(key.data)).add_number(period).add_number(kind).hash());
    }

    tree_seed period_seed(const validator_secret_key &secret, uint64_t period, key_kind kind, const config &c)
    {
      return tree_seed(hash_input(PERIOD_SEED).add(c.network_id, sizeof(c.network_id)).add(secret.data, sizeof(secret.data)).add_number(period).add_number(kind));
    }

    // the one-time keys of a long-term key that are for deposits, and as many are for exits
    uint64_t reserved_keys(const config &c)
    {
      return UINT64_C(1) << (c.long_term_tree_height - 5);
    }

    uint64_t first_number(const crypto::hash &h)
    {
      uint64_t v = 0;
      for (size_t i = 0; i < 8; ++i)
        v |= (uint64_t)(unsigned char)h.data[i] << (8 * i);
      return v;
    }

    // the epochs since 1970 at the start of an epoch of the chain
    uint64_t key_epoch(uint64_t genesis_time, uint64_t epoch, const config &c)
    {
      return genesis_time / c.seconds_per_epoch() + epoch;
    }

    bool verify_long_term(const validator_public_key &key, uint32_t number, const crypto::hash &signing_root, const hash_signature &signature, const config &c)
    {
      const lms::parameters p = long_term_parameters(c);
      lms::identifier id;
      lms::node root;
      return lms::load_public_key(p, key.data, id, root) && lms::verify(p, id, root, number, signing_root.data, sizeof(signing_root.data), signature.data);
    }
  }

  std::string short_name(const validator_public_key &key)
  {
    static_assert(sizeof(key.data) >= 16, "the key's identifier is behind its two types");
    return epee::to_hex::string({key.data + 8, 8});
  }

  lms::parameters long_term_parameters(const config &c)
  {
    return lms::parameters((uint32_t)c.long_term_tree_height, (uint32_t)c.long_term_winternitz);
  }

  lms::parameters vote_key_parameters(const config &c)
  {
    return lms::parameters((uint32_t)c.vote_tree_height, (uint32_t)c.one_time_winternitz);
  }

  lms::parameters block_key_parameters(const config &c)
  {
    // as many leaves as it takes to have one for every slot of a period
    uint32_t height = (uint32_t)c.vote_tree_height;
    for (uint64_t slots = 1; slots < c.slots_per_epoch; slots *= 2)
      ++height;
    return lms::parameters(height, (uint32_t)c.one_time_winternitz);
  }

  uint64_t key_period(uint64_t genesis_time, uint64_t epoch, const config &c)
  {
    return key_epoch(genesis_time, epoch, c) >> c.vote_tree_height;
  }

  void get_period_epochs(uint64_t genesis_time, uint64_t period, const config &c, uint64_t &first, uint64_t &last)
  {
    const uint64_t before = key_epoch(genesis_time, 0, c), start = period << c.vote_tree_height;
    first = start > before ? start - before : 0;
    last = start + c.epochs_per_key_period() - 1 - before;
  }

  uint32_t vote_key_number(uint64_t genesis_time, uint64_t epoch, const config &c)
  {
    return (uint32_t)(key_epoch(genesis_time, epoch, c) & (c.epochs_per_key_period() - 1));
  }

  uint32_t block_key_number(uint64_t genesis_time, uint64_t slot, const config &c)
  {
    return (uint32_t)(vote_key_number(genesis_time, c.epoch_at_slot(slot), c) * c.slots_per_epoch + slot % c.slots_per_epoch);
  }

  uint64_t announcement_keys(const config &c)
  {
    return (UINT64_C(1) << c.long_term_tree_height) - 2 * reserved_keys(c);
  }

  uint32_t announcement_key_number(uint64_t period, const config &c)
  {
    return (uint32_t)(period % announcement_keys(c));
  }

  uint32_t deposit_key_number(const crypto::hash &signing_root, const config &c)
  {
    return (uint32_t)(announcement_keys(c) + first_number(signing_root) % reserved_keys(c));
  }

  uint32_t exit_key_number(const crypto::hash &signing_root, const config &c)
  {
    return (uint32_t)(announcement_keys(c) + reserved_keys(c) + first_number(signing_root) % reserved_keys(c));
  }

  bool public_key_valid(const validator_public_key &key, const config &c)
  {
    lms::identifier id;
    lms::node root;
    return lms::load_public_key(long_term_parameters(c), key.data, id, root);
  }

  bool verify_deposit(const validator_public_key &key, const crypto::hash &signing_root, const hash_signature &signature, const config &c)
  {
    return verify_long_term(key, deposit_key_number(signing_root, c), signing_root, signature, c);
  }

  bool verify_exit(const validator_public_key &key, const crypto::hash &signing_root, const hash_signature &signature, const config &c)
  {
    return verify_long_term(key, exit_key_number(signing_root, c), signing_root, signature, c);
  }

  bool verify_announcement(const validator_public_key &key, uint64_t period, const announced_keys &keys, const config &c)
  {
    return verify_long_term(key, announcement_key_number(period, c), key_announcement_signing_root(key, period, keys.votes, keys.blocks, c), keys.signature, c);
  }

  bool verify_vote(const validator_public_key &key, const lms::node &votes_root, uint64_t genesis_time, uint64_t epoch,
      const crypto::hash &signing_root, const hash_signature &signature, const config &c)
  {
    const lms::identifier id = period_identifier(key, key_period(genesis_time, epoch, c), KEYS_FOR_VOTES);
    return lms::verify(vote_key_parameters(c), id, votes_root, vote_key_number(genesis_time, epoch, c), signing_root.data, sizeof(signing_root.data), signature.data);
  }

  bool verify_block(const validator_public_key &key, const lms::node &blocks_root, uint64_t genesis_time, uint64_t slot,
      const crypto::hash &signing_root, const hash_signature &signature, const config &c, lms::node *one_time_key)
  {
    const lms::identifier id = period_identifier(key, key_period(genesis_time, c.epoch_at_slot(slot), c), KEYS_FOR_BLOCKS);
    return lms::verify(block_key_parameters(c), id, blocks_root, block_key_number(genesis_time, slot, c), signing_root.data, sizeof(signing_root.data), signature.data, one_time_key);
  }

  //---------------------------------------------------------------------------
  long_term_key::long_term_key(const validator_secret_key &secret, const config &c):
    m_config(c),
    m_tree(long_term_parameters(c), long_term_identifier(secret, c),
        tree_seed(hash_input(LONG_TERM_SEED).add(c.network_id, sizeof(c.network_id)).add(secret.data, sizeof(secret.data))).data)
  {
  }

  validator_public_key long_term_key::public_key() const
  {
    validator_public_key key;
    lms::store_public_key(m_tree.params(), m_tree.id(), m_tree.root(), key.data);
    return key;
  }

  bool long_term_key::sign_deposit(const crypto::hash &signing_root, hash_signature &signature) const
  {
    return m_tree.sign(deposit_key_number(signing_root, m_config), signing_root.data, sizeof(signing_root.data), signature.data);
  }

  bool long_term_key::sign_exit(const crypto::hash &signing_root, hash_signature &signature) const
  {
    return m_tree.sign(exit_key_number(signing_root, m_config), signing_root.data, sizeof(signing_root.data), signature.data);
  }

  bool long_term_key::sign_announcement(uint64_t period, announced_keys &keys) const
  {
    if (!m_tree.made())
      return false;
    const crypto::hash signing_root = key_announcement_signing_root(public_key(), period, keys.votes, keys.blocks, m_config);
    return m_tree.sign(announcement_key_number(period, m_config), signing_root.data, sizeof(signing_root.data), keys.signature.data);
  }

  period_keys::period_keys(const validator_secret_key &secret, const validator_public_key &key, uint64_t period, const config &c):
    m_config(c),
    m_key(key),
    m_period(period),
    m_votes(vote_key_parameters(c), period_identifier(key, period, KEYS_FOR_VOTES), period_seed(secret, period, KEYS_FOR_VOTES, c).data),
    m_blocks(block_key_parameters(c), period_identifier(key, period, KEYS_FOR_BLOCKS), period_seed(secret, period, KEYS_FOR_BLOCKS, c).data)
  {
  }

  bool period_keys::announce(const long_term_key &key)
  {
    if (!key.tree().made() || key.public_key() != m_key || !m_votes.made() || !m_blocks.made())
      return false;
    announced_keys announced;
    announced.votes = m_votes.root();
    announced.blocks = m_blocks.root();
    if (!key.sign_announcement(m_period, announced))
      return false;
    m_announced = announced;
    return true;
  }

  bool period_keys::sign_vote(uint64_t genesis_time, uint64_t epoch, const crypto::hash &signing_root, hash_signature &signature) const
  {
    return key_period(genesis_time, epoch, m_config) == m_period
        && m_votes.sign(vote_key_number(genesis_time, epoch, m_config), signing_root.data, sizeof(signing_root.data), signature.data);
  }

  bool period_keys::sign_block(uint64_t genesis_time, uint64_t slot, const crypto::hash &signing_root, hash_signature &signature) const
  {
    return key_period(genesis_time, m_config.epoch_at_slot(slot), m_config) == m_period
        && m_blocks.sign(block_key_number(genesis_time, slot, m_config), signing_root.data, sizeof(signing_root.data), signature.data);
  }

  bool period_keys::get_block_key(uint64_t genesis_time, uint64_t slot, lms::node &one_time_key) const
  {
    return key_period(genesis_time, m_config.epoch_at_slot(slot), m_config) == m_period
        && m_blocks.get_one_time_key(block_key_number(genesis_time, slot, m_config), one_time_key);
  }

  validator_public_key get_public_key(const validator_secret_key &secret, const config &c)
  {
    long_term_key key(secret, c);
    key.tree().make();
    return key.public_key();
  }
}

size_t std::hash<pos::validator_public_key>::operator()(const pos::validator_public_key &k) const
{
  struct salts { uint64_t add[6], multiply[6]; };
  static const salts salt = crypto::rand<salts>();
  static_assert(sizeof(salt.add) == sizeof(k.data), "one salt for every eight bytes of a key");
  uint64_t h = 0;
  for (size_t i = 0; i < 6; ++i)
  {
    uint64_t word, high;
    memcpy(&word, k.data + 8 * i, sizeof(word));
    const uint64_t low = mul128(h ^ (word + salt.add[i]), salt.multiply[i] | 1, &high);
    h = low ^ high;
  }
  return h;
}
