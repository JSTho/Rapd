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

// The functions below follow the functions of the same name in ethereum/consensus-specs v1.7.2
// (specs/phase0, altair, capella, electra and fulu, beacon-chain.md). Where a rule differs from
// Ethereum's, the comment at that place says so.

#include <algorithm>
#include <stdexcept>
#include <unordered_map>
#include <cstring>
#include <iterator>
#include <sstream>
#include <openssl/sha.h>
#include "serialization/binary_archive.h"
#include "pos_state.h"
#include "pos_tax.h"
#include "validator_keys.h"

#ifdef __SIZEOF_INT128__
typedef unsigned __int128 u128;
static inline uint64_t low64(u128 v) { return (uint64_t)v; }
#else
#include <boost/multiprecision/cpp_int.hpp>
typedef boost::multiprecision::uint128_t u128;
static inline uint64_t low64(const u128 &v) { return (v & UINT64_MAX).convert_to<uint64_t>(); }
#endif

#define POS_CHECK(cond, msg) do { if (!(cond)) { err = msg; return false; } } while (0)

namespace pos
{
  namespace
  {
    void put_le32(unsigned char *p, uint32_t v)
    {
      for (int i = 0; i < 4; ++i)
        p[i] = (unsigned char)(v >> (8 * i));
    }

    void put_le64(unsigned char *p, uint64_t v)
    {
      for (int i = 0; i < 8; ++i)
        p[i] = (unsigned char)(v >> (8 * i));
    }

    uint64_t get_le64(const unsigned char *p)
    {
      uint64_t v = 0;
      for (int i = 0; i < 8; ++i)
        v |= (uint64_t)p[i] << (8 * i);
      return v;
    }

    bool has_flag(uint8_t flags, unsigned flag_index)
    {
      return (flags >> flag_index) & 1;
    }

    // (a balance that has less than delta loses its fraction of an atomic unit as well)
    void decrease_balance(state &s, uint64_t index, uint64_t delta)
    {
      if (s.balances[index] < delta)
        s.balance_fractions[index] = 0;
      s.balances[index] = s.balances[index] > delta ? s.balances[index] - delta : 0;
    }

    // Credits coins that are no reward, in units of 1 / fraction_denominator().
    void increase_balance_exact(state &s, uint64_t index, const u128 &units, const config &c)
    {
      const uint64_t d = c.fraction_denominator();
      const u128 total = (u128)s.balance_fractions[index] + units;
      const u128 whole = total / d;
      s.balances[index] += low64(whole);
      s.balance_fractions[index] = low64(total - whole * d);
    }

    // Credits newly made coins, in units of 1 / fraction_denominator(), and counts them: rewards_paid
    // and rewards_paid_fraction hold the exact sum of all rewards. (The count has its own fraction: a
    // balance's fraction is also what a penalty or the network tax has left of an atomic unit, so
    // the atomic units that rewards make whole there are not the rewards.) Not in Ethereum, which
    // has no supply limit: a reward that would lift the count of coins issued above the limit is
    // cut down to what is left below it.
    void pay_exact_reward(state &s, uint64_t index, u128 units, const config &c)
    {
      const uint64_t d = c.fraction_denominator();
      const uint64_t issued = s.genesis_supply + s.rewards_paid;
      const u128 room = issued >= c.max_supply ? (u128)0 : (u128)(c.max_supply - issued) * d - s.rewards_paid_fraction;
      if (units > room)
        units = room;
      const u128 counted = (u128)s.rewards_paid_fraction + units;
      const u128 whole = counted / d;
      s.rewards_paid += low64(whole);
      s.rewards_paid_fraction = low64(counted - whole * d);
      increase_balance_exact(s, index, units, c);
    }

    // the same for a whole number of atomic units
    void pay_reward(state &s, uint64_t index, uint64_t amount, const config &c)
    {
      pay_exact_reward(s, index, (u128)amount * c.fraction_denominator(), c);
    }

    // Takes an exact penalty, in units of 1 / fraction_denominator(), from the balance and its
    // fraction together; a balance that holds less is left with nothing.
    void decrease_balance_exact(state &s, uint64_t index, const u128 &units, const config &c)
    {
      const uint64_t d = c.fraction_denominator();
      const u128 held = (u128)s.balances[index] * d + s.balance_fractions[index];
      const u128 left = held > units ? held - units : 0;
      s.balances[index] = low64(left / d);
      s.balance_fractions[index] = low64(left % d);
    }

    // floor(v * keep / 2^64) for v below 2^116: what the network tax leaves of an amount of which it keeps the
    // share keep / 2^64. The two halves of v apart: the product has more than 128 bits.
    u128 keep_share(const u128 &v, uint64_t keep)
    {
      return (v >> 64) * keep + (((v & UINT64_MAX) * keep) >> 64);
    }

    // What the coins at stake have paid of the network tax, in units of 1 / fraction_denominator(): owed to the
    // mother wallet until a block pays it out.
    void add_stake_tax(state &s, const u128 &units, const config &c)
    {
      const uint64_t d = c.fraction_denominator();
      const u128 owed = (u128)s.stake_tax * d + s.stake_tax_fraction + units;
      const u128 whole = owed / d;
      s.stake_tax = low64(whole);
      s.stake_tax_fraction = low64(owed - whole * d);
    }

    // a * 3 >= b * 2
    bool is_two_thirds(uint64_t a, uint64_t b)
    {
      return (u128)a * 3 >= (u128)b * 2;
    }

    // Not in Ethereum. What the vote of a validator that has a seat is worth, or what its absence costs: as many
    // times `units` as there are validators for a seat, rounded down.
    u128 per_seat(const epoch_committees &committees, const u128 &units)
    {
      const uint64_t seats = committees.shuffled.size();
      if (committees.active_count <= seats)
        return units;
      // (in two parts: the product could have more than 128 bits)
      const u128 whole = units / seats;
      return whole * committees.active_count + (units - whole * seats) * committees.active_count / seats;
    }

    // Not in Ethereum: who has a seat in an epoch, if not everybody has one
    struct epoch_seats
    {
      std::shared_ptr<const epoch_committees> committees;   // NULL: all that are active vote
      std::vector<uint8_t> seated;                          // by the validator's number

      epoch_seats(const state &s, uint64_t epoch, const config &c)
      {
        const std::vector<validator> &validators = s.validators();
        uint64_t active = 0;
        for (const validator &v: validators)
          active += v.is_active(epoch);
        if (active <= c.seats_per_epoch)
          return;
        committees = s.committees(epoch, c);
        if (!committees)
          throw std::runtime_error("proof of stake: no committees for the epoch");
        seated.resize(validators.size(), 0);
        for (uint64_t index: committees->shuffled)
          seated[index] = 1;
      }
      bool has_seat(uint64_t index) const { return !committees || seated[index]; }
      u128 scaled(const u128 &units) const { return committees ? per_seat(*committees, units) : units; }
    };
  }

  //---------------------------------------------------------------------------
  crypto::hash block_history::add(const crypto::hash &sum, const crypto::hash &next)
  {
    unsigned char buf[64];
    memcpy(buf, sum.data, 32);
    memcpy(buf + 32, next.data, 32);
    return sha256(buf, sizeof(buf));
  }

  void block_history::add(const crypto::hash &id)
  {
    group = add(group, id);
    if (++count % HISTORY_GROUP_BLOCKS == 0)
    {
      groups = add(groups, group);
      group = crypto::null_hash;
    }
  }

  crypto::hash block_history::root() const
  {
    unsigned char buf[72];
    for (int i = 0; i < 8; ++i)
      buf[i] = (unsigned char)(count >> (8 * i));
    memcpy(buf + 8, groups.data, 32);
    memcpy(buf + 40, group.data, 32);
    return sha256(buf, sizeof(buf));
  }

  void block_body::drop_signatures()
  {
    for (key_announcement &a: key_announcements)
      a.keys.signature.data.clear();
    for (proposer_slashing &s: proposer_slashings)
    {
      for (signed_block_proposal *p: {&s.signed_header_1, &s.signed_header_2})
      {
        p->signature.data.clear();
        p->keys.clear();
      }
    }
    for (attester_slashing &s: attester_slashings)
    {
      for (signed_vote *v: {&s.vote_1, &s.vote_2})
      {
        v->signature.data.clear();
        v->keys.clear();
      }
    }
    for (attestation &a: attestations)
      a.signatures.clear();
    for (signed_voluntary_exit &e: voluntary_exits)
      e.signature.data.clear();
  }

  bool signatures_to_blob(const block_body &body, std::string &blob)
  {
    std::ostringstream oss;
    binary_archive<true> ar(oss);
    // (this fails only for a list that does not fit its body: a vote with fewer signatures than bits)
    if (!serialize_signatures(ar, const_cast<block_body&>(body)))
      return false;
    blob = oss.str();
    return true;
  }

  bool signatures_from_blob(const std::string &blob, block_body &body)
  {
    binary_archive<false> ar{epee::strspan<std::uint8_t>(blob)};
    return serialize_signatures(ar, body) && ar.remaining_bytes() == 0;
  }

  crypto::hash signatures_hash(const block_body &body)
  {
    std::string blob;
    return signatures_to_blob(body, blob) ? sha256(blob.data(), blob.size()) : crypto::null_hash;
  }

  uint64_t bitlist::popcount() const
  {
    uint64_t n = 0;
    for (uint8_t b: bytes)
      for (; b; b &= (uint8_t)(b - 1))
        ++n;
    return n;
  }

  bool bitlist::well_formed() const
  {
    if (bytes.size() != (count + 7) / 8)
      return false;
    if (count % 8 != 0 && (bytes.back() >> (count % 8)) != 0)
      return false;
    return true;
  }

  //---------------------------------------------------------------------------
  crypto::hash sha256(const void *data, size_t len)
  {
    crypto::hash h;
    SHA256((const unsigned char*)data, len, (unsigned char*)h.data);
    return h;
  }

  crypto::hash sha256(const std::string &s)
  {
    return sha256(s.data(), s.size());
  }

  crypto::hash compute_domain(uint32_t domain_type, const config &c, const crypto::hash &genesis_root)
  {
    unsigned char buf[4 + sizeof(c.network_id) + sizeof(genesis_root.data)];
    put_le32(buf, domain_type);
    memcpy(buf + 4, c.network_id, sizeof(c.network_id));
    memcpy(buf + 4 + sizeof(c.network_id), genesis_root.data, sizeof(genesis_root.data));
    return sha256(buf, sizeof(buf));
  }

  crypto::hash compute_signing_root(const crypto::hash &object_root, const crypto::hash &domain)
  {
    unsigned char buf[64];
    memcpy(buf, object_root.data, 32);
    memcpy(buf + 32, domain.data, 32);
    return sha256(buf, sizeof(buf));
  }

  crypto::hash attestation_signing_root(const attestation_data &data, const config &c, const crypto::hash &genesis_root)
  {
    return compute_signing_root(hash_object(data), compute_domain(DOMAIN_BEACON_ATTESTER, c, genesis_root));
  }

  crypto::hash block_signing_root(const block_proposal &proposal, const config &c, const crypto::hash &genesis_root)
  {
    return compute_signing_root(hash_object(proposal), compute_domain(DOMAIN_BEACON_PROPOSER, c, genesis_root));
  }

  crypto::hash voluntary_exit_signing_root(const voluntary_exit &exit, const config &c, const crypto::hash &genesis_root)
  {
    return compute_signing_root(hash_object(exit), compute_domain(DOMAIN_VOLUNTARY_EXIT, c, genesis_root));
  }

  crypto::hash deposit_signing_root(const validator_public_key &pubkey, const withdrawal_address &withdrawal, const config &c)
  {
    deposit_message m;
    m.pubkey = pubkey;
    m.withdrawal = withdrawal;
    return compute_signing_root(hash_object(m), compute_domain(DOMAIN_DEPOSIT, c, crypto::null_hash));
  }

  // Ethereum signs the amount too. Here the amount is whatever the transaction pays, so that one
  // signed text serves every deposit of a validator; a deposit under someone else's signature
  // can only add to that validator's stake.
  bool is_valid_deposit_signature(const deposit &d, const config &c)
  {
    return verify_deposit(d.pubkey, deposit_signing_root(d.pubkey, d.withdrawal, c), d.signature, c);
  }

  crypto::hash key_announcement_signing_root(const validator_public_key &pubkey, uint64_t period, const lms::node &votes, const lms::node &blocks, const config &c)
  {
    unsigned char buf[sizeof(pubkey.data) + 8 + sizeof(votes.data) + sizeof(blocks.data)];
    memcpy(buf, pubkey.data, sizeof(pubkey.data));
    put_le64(buf + sizeof(pubkey.data), period);
    memcpy(buf + sizeof(pubkey.data) + 8, votes.data, sizeof(votes.data));
    memcpy(buf + sizeof(pubkey.data) + 8 + sizeof(votes.data), blocks.data, sizeof(blocks.data));
    return compute_signing_root(sha256(buf, sizeof(buf)), compute_domain(DOMAIN_KEY_ANNOUNCEMENT, c, crypto::null_hash));
  }

  //---------------------------------------------------------------------------
  namespace
  {
    // the order of the entries of a key registry
    bool entry_before(const registered_keys &a, const registered_keys &b)
    {
      return a.validator_index != b.validator_index ? a.validator_index < b.validator_index : a.period < b.period;
    }

    std::vector<registered_keys>::const_iterator find_entry(const std::vector<registered_keys> &entries, uint64_t validator_index, uint64_t period)
    {
      registered_keys wanted;
      wanted.validator_index = validator_index;
      wanted.period = period;
      return std::lower_bound(entries.begin(), entries.end(), wanted, entry_before);
    }
  }

  const registered_keys *key_registry::find(uint64_t validator_index, uint64_t period) const
  {
    const uint64_t i = validator_index / BLOCK_SIZE;
    if (i >= m_blocks.size() || !m_blocks[i])
      return NULL;
    const std::vector<registered_keys> &entries = m_blocks[i]->entries;
    const auto it = find_entry(entries, validator_index, period);
    return it != entries.end() && it->validator_index == validator_index && it->period == period ? &*it : NULL;
  }

  void key_registry::set_block(size_t i, std::vector<registered_keys> &&entries)
  {
    if (m_blocks.size() <= i)
      m_blocks.resize(i + 1);
    if (entries.empty())
    {
      m_blocks[i].reset();
    }
    else
    {
      std::shared_ptr<entry_block> made = std::make_shared<entry_block>();
      made->entries = std::move(entries);
      made->hash = hash_object(made->entries);
      m_blocks[i] = made;
    }
    while (!m_blocks.empty() && !m_blocks.back())
      m_blocks.pop_back();
  }

  bool key_registry::add(const registered_keys &keys)
  {
    if (find(keys.validator_index, keys.period))
      return false;
    const size_t i = (size_t)(keys.validator_index / BLOCK_SIZE);
    std::vector<registered_keys> entries;
    if (i < m_blocks.size() && m_blocks[i])
      entries = m_blocks[i]->entries;
    entries.insert(find_entry(entries, keys.validator_index, keys.period), keys);
    set_block(i, std::move(entries));
    return true;
  }

  void key_registry::forget_before(uint64_t period)
  {
    for (size_t i = m_blocks.size(); i-- > 0; )
    {
      if (i >= m_blocks.size() || !m_blocks[i])
        continue;
      std::vector<registered_keys> left;
      for (const registered_keys &k: m_blocks[i]->entries)
        if (k.period >= period)
          left.push_back(k);
      if (left.size() != m_blocks[i]->entries.size())
        set_block(i, std::move(left));
    }
  }

  size_t key_registry::size() const
  {
    size_t n = 0;
    for (const auto &b: m_blocks)
      if (b)
        n += b->entries.size();
    return n;
  }

  crypto::hash key_registry::hash() const
  {
    std::string hashes;
    hashes.reserve(m_blocks.size() * sizeof(crypto::hash));
    for (const auto &b: m_blocks)
      hashes.append(b ? b->hash.data : crypto::null_hash.data, sizeof(crypto::hash));
    return sha256(hashes);
  }

  std::vector<registered_keys> key_registry::to_vector() const
  {
    std::vector<registered_keys> all;
    all.reserve(size());
    for (const auto &b: m_blocks)
      if (b)
        all.insert(all.end(), b->entries.begin(), b->entries.end());
    return all;
  }

  bool key_registry::from_vector(const std::vector<registered_keys> &entries)
  {
    m_blocks.clear();
    for (size_t i = 1; i < entries.size(); ++i)
      if (!entry_before(entries[i - 1], entries[i]))
        return false;
    // (the number of a block is the size of a vector here, so it has to be one that can be)
    if (!entries.empty() && entries.back().validator_index > UINT32_MAX)
      return false;
    for (size_t first = 0; first < entries.size(); )
    {
      const uint64_t block = entries[first].validator_index / BLOCK_SIZE;
      size_t last = first;
      while (last < entries.size() && entries[last].validator_index / BLOCK_SIZE == block)
        ++last;
      set_block((size_t)block, std::vector<registered_keys>(entries.begin() + first, entries.begin() + last));
      first = last;
    }
    return true;
  }

  //---------------------------------------------------------------------------
  uint64_t integer_squareroot(uint64_t n)
  {
    if (n == UINT64_MAX)
      return UINT64_C(4294967295);
    uint64_t x = n;
    uint64_t y = (x + 1) / 2;
    while (y < x)
    {
      x = y;
      y = (x + n / x) / 2;
    }
    return x;
  }

  uint64_t mul_div(uint64_t a, uint64_t b, uint64_t c)
  {
    if (c == 0)
      throw std::runtime_error("proof of stake: division by zero");
    const u128 q = (u128)a * b / c;
    if (q > (u128)UINT64_MAX)
      throw std::runtime_error("proof of stake: quotient does not fit 64 bits");
    return low64(q);
  }

  //---------------------------------------------------------------------------
  std::vector<uint64_t> compute_shuffled_permutation(uint64_t index_count, const crypto::hash &seed, const config &c)
  {
    std::vector<uint64_t> indices(index_count);
    for (uint64_t i = 0; i < index_count; ++i)
      indices[i] = i;
    if (index_count <= 1)
      return indices;

    // Swap or not (https://link.springer.com/content/pdf/10.1007%2F978-3-642-32009-5_1.pdf)
    unsigned char pivot_input[33];
    unsigned char source_input[37];
    memcpy(pivot_input, seed.data, 32);
    memcpy(source_input, seed.data, 32);
    std::vector<crypto::hash> sources((index_count + 255) / 256);
    for (uint64_t current_round = 0; current_round < c.shuffle_round_count; ++current_round)
    {
      pivot_input[32] = (unsigned char)current_round;
      source_input[32] = (unsigned char)current_round;
      const uint64_t pivot = get_le64((const unsigned char*)sha256(pivot_input, sizeof(pivot_input)).data) % index_count;
      for (size_t bucket = 0; bucket < sources.size(); ++bucket)
      {
        put_le32(source_input + 33, (uint32_t)bucket);
        sources[bucket] = sha256(source_input, sizeof(source_input));
      }
      for (uint64_t i = 0; i < index_count; ++i)
      {
        const uint64_t flip = (pivot + index_count - indices[i]) % index_count;
        const uint64_t position = std::max(indices[i], flip);
        const unsigned char byte_val = (unsigned char)sources[position / 256].data[(position % 256) / 8];
        if ((byte_val >> (position % 8)) & 1)
          indices[i] = flip;
      }
    }
    return indices;
  }

  uint64_t compute_shuffled_index(uint64_t index, uint64_t index_count, const crypto::hash &seed, const config &c)
  {
    if (index >= index_count)
      throw std::runtime_error("proof of stake: shuffled index out of range");
    unsigned char pivot_input[33];
    unsigned char source_input[37];
    memcpy(pivot_input, seed.data, 32);
    memcpy(source_input, seed.data, 32);
    for (uint64_t current_round = 0; current_round < c.shuffle_round_count; ++current_round)
    {
      pivot_input[32] = (unsigned char)current_round;
      source_input[32] = (unsigned char)current_round;
      const uint64_t pivot = get_le64((const unsigned char*)sha256(pivot_input, sizeof(pivot_input)).data) % index_count;
      const uint64_t flip = (pivot + index_count - index) % index_count;
      const uint64_t position = std::max(index, flip);
      put_le32(source_input + 33, (uint32_t)(position / 256));
      const crypto::hash source = sha256(source_input, sizeof(source_input));
      const unsigned char byte_val = (unsigned char)source.data[(position % 256) / 8];
      if ((byte_val >> (position % 8)) & 1)
        index = flip;
    }
    return index;
  }

  //---------------------------------------------------------------------------
  std::vector<uint64_t> get_active_validator_indices(const state &s, uint64_t epoch)
  {
    std::vector<uint64_t> indices;
    const std::vector<validator> &validators = s.validators();
    indices.reserve(validators.size());
    for (size_t i = 0; i < validators.size(); ++i)
      if (validators[i].is_active(epoch))
        indices.push_back(i);
    return indices;
  }

  crypto::hash get_seed(const state &s, uint64_t epoch, uint32_t domain_type, const config &c)
  {
    const uint64_t n = c.epochs_per_historical_vector;
    const crypto::hash &mix = s.randao_mixes[(epoch + n - c.min_seed_lookahead - 1) % n];
    unsigned char buf[4 + 8 + 32];
    put_le32(buf, domain_type);
    put_le64(buf + 4, epoch);
    memcpy(buf + 12, mix.data, 32);
    return sha256(buf, sizeof(buf));
  }

  uint64_t get_total_active_balance(const state &s, const config &c)
  {
    const uint64_t epoch = s.current_epoch(c);
    uint64_t sum = 0;
    for (const validator &v: s.validators())
      if (v.is_active(epoch))
        sum += v.effective_balance;
    return std::max(c.effective_balance_increment, sum);
  }

  bool get_block_root_at_slot(const state &s, uint64_t slot, const config &c, crypto::hash &root)
  {
    if (!(slot < s.slot && s.slot <= slot + c.slots_per_historical_root))
      return false;
    root = s.block_roots[slot % c.slots_per_historical_root];
    return true;
  }

  bool get_block_root(const state &s, uint64_t epoch, const config &c, crypto::hash &root)
  {
    return get_block_root_at_slot(s, c.start_slot_at_epoch(epoch), c, root);
  }

  uint64_t get_beacon_proposer_index(const state &s, const config &c)
  {
    return s.proposer_lookahead[s.slot % c.slots_per_epoch];
  }

  namespace
  {
    // Draws one of the given validators with a chance in proportion to its effective balance.
    uint64_t compute_proposer_index(const state &s, const std::vector<uint64_t> &indices, const crypto::hash &seed, const config &c)
    {
      // Without an active validator there is nobody to propose. No valid index, so no block.
      if (indices.empty())
        return UINT64_MAX;
      const uint64_t MAX_RANDOM_VALUE = 65535;
      const uint64_t total = indices.size();
      const std::vector<uint64_t> shuffled = compute_shuffled_permutation(total, seed, c);
      const std::vector<validator> &validators = s.validators();
      unsigned char buf[40];
      memcpy(buf, seed.data, 32);
      crypto::hash random_bytes = crypto::null_hash;
      uint64_t random_bytes_for = UINT64_MAX;
      uint64_t candidate_index = indices[shuffled[0]];
      // The specification loops until a candidate is taken. A candidate is refused over and over
      // only when every effective balance is close to zero; then the candidate of the last round is taken.
      for (uint64_t i = 0; i < (UINT64_C(1) << 22); ++i)
      {
        candidate_index = indices[shuffled[i % total]];
        if (i / 16 != random_bytes_for)
        {
          put_le64(buf + 32, i / 16);
          random_bytes = sha256(buf, sizeof(buf));
          random_bytes_for = i / 16;
        }
        const size_t offset = (size_t)(i % 16) * 2;
        const uint64_t random_value = (uint64_t)(unsigned char)random_bytes.data[offset] | ((uint64_t)(unsigned char)random_bytes.data[offset + 1] << 8);
        const uint64_t effective_balance = validators[candidate_index].effective_balance;
        if ((u128)effective_balance * MAX_RANDOM_VALUE >= (u128)c.max_effective_balance * random_value)
          return candidate_index;
      }
      return candidate_index;
    }
  }

  std::vector<uint64_t> get_beacon_proposer_indices(const state &s, uint64_t epoch, const config &c)
  {
    const std::vector<uint64_t> indices = get_active_validator_indices(s, epoch);
    const crypto::hash seed = get_seed(s, epoch, DOMAIN_BEACON_PROPOSER, c);
    const uint64_t start_slot = c.start_slot_at_epoch(epoch);
    std::vector<uint64_t> proposers;
    proposers.reserve(c.slots_per_epoch);
    unsigned char buf[40];
    memcpy(buf, seed.data, 32);
    for (uint64_t i = 0; i < c.slots_per_epoch; ++i)
    {
      put_le64(buf + 32, start_slot + i);
      proposers.push_back(compute_proposer_index(s, indices, sha256(buf, sizeof(buf)), c));
    }
    return proposers;
  }

  std::shared_ptr<const epoch_committees> state::committees(uint64_t epoch, const config &c) const
  {
    for (const auto &ec: m_committees)
      if (ec->epoch == epoch)
        return ec;
    // The validators and the seed of an epoch are settled from the epoch before it on, and those
    // of older epochs than the previous one are not needed by any rule.
    const uint64_t current = current_epoch(c);
    if (epoch + 1 < current || epoch > current + 1)
      return nullptr;
    std::shared_ptr<epoch_committees> ec = std::make_shared<epoch_committees>();
    ec->epoch = epoch;
    ec->slots_per_epoch = c.slots_per_epoch;
    ec->seed = get_seed(*this, epoch, DOMAIN_BEACON_ATTESTER, c);
    const std::vector<uint64_t> active = get_active_validator_indices(*this, epoch);
    const std::vector<uint64_t> permutation = compute_shuffled_permutation(active.size(), ec->seed, c);
    ec->active_count = active.size();
    // (not in Ethereum: the seats. The shuffle puts every validator at every place with the same chance, so the first
    // places are a fair draw)
    ec->shuffled.resize((size_t)std::min<uint64_t>(active.size(), c.seats_per_epoch));
    for (size_t i = 0; i < ec->shuffled.size(); ++i)
      ec->shuffled[i] = active[permutation[i]];
    if (m_committees.size() >= 3)
      m_committees.erase(m_committees.begin());
    m_committees.push_back(ec);
    return ec;
  }

  bool get_beacon_committee(const state &s, uint64_t slot, const config &c, std::vector<uint64_t> &committee)
  {
    const std::shared_ptr<const epoch_committees> ec = s.committees(c.epoch_at_slot(slot), c);
    if (!ec)
      return false;
    size_t first, last;
    ec->slot_range(slot, first, last);
    committee.assign(ec->shuffled.begin() + first, ec->shuffled.begin() + last);
    return true;
  }

  bool get_attesting_indices(const state &s, const attestation &a, const config &c, std::vector<uint64_t> &indices)
  {
    const std::shared_ptr<const epoch_committees> ec = s.committees(c.epoch_at_slot(a.data.slot), c);
    return ec && get_attesting_indices(*ec, a, indices);
  }

  bool get_attesting_indices(const epoch_committees &committees, const attestation &a, std::vector<uint64_t> &indices)
  {
    if (a.data.slot / committees.slots_per_epoch != committees.epoch)
      return false;
    size_t first, last;
    committees.slot_range(a.data.slot, first, last);
    // Bitfield length matches total number of participants
    if (!a.aggregation_bits.well_formed() || a.aggregation_bits.count != last - first)
      return false;
    indices.clear();
    for (size_t i = first; i < last; ++i)
      if (a.aggregation_bits.get(i - first))
        indices.push_back(committees.shuffled[i]);
    // (a block that is taken without its signatures has none: whoever checks them looks at that first)
    return !indices.empty() && (a.signatures.empty() || a.signatures.size() == indices.size());
  }

  const registered_keys *get_registered_keys(const state &s, uint64_t validator_index, uint64_t epoch, const config &c)
  {
    return s.keys().find(validator_index, key_period(s.genesis_time, epoch, c));
  }

  bool is_valid_vote_signature(const state &s, uint64_t validator_index, uint64_t target_epoch, const crypto::hash &signing_root, const hash_signature &signature, const config &c, std::vector<lms::node> *way)
  {
    const registered_keys *keys = get_registered_keys(s, validator_index, target_epoch, c);
    return keys && validator_index < s.validators().size()
        && verify_vote(s.validators()[validator_index].pubkey, keys->votes, s.genesis_time, target_epoch, signing_root, signature, c, way);
  }

  bool is_valid_vote(const state &s, const single_attestation &vote, const config &c, std::vector<lms::node> *way)
  {
    return is_valid_vote_signature(s, vote.attester_index, vote.data.target.epoch, attestation_signing_root(vote.data, c, s.genesis_root), vote.signature, c, way);
  }

  bool is_slashable_attestation_data(const attestation_data &d1, const attestation_data &d2)
  {
    // Double vote
    if (d1 != d2 && d1.target.epoch == d2.target.epoch)
      return true;
    // Surround vote
    if (d1.source.epoch < d2.source.epoch && d2.target.epoch < d1.target.epoch)
      return true;
    return false;
  }

  // Ethereum: effective balance in increments * (increment * BASE_REWARD_FACTOR / sqrt(total active
  // balance)). Rapd: the share of one epoch in a year's reward of reward_numerator / reward_denominator
  // (twice) of the effective balance, whatever the total stake is.
  // (rounded down; the rules count with get_base_reward_units)
  uint64_t get_base_reward(const state &s, uint64_t index, const config &c)
  {
    return mul_div(s.validators()[index].effective_balance, c.reward_numerator * c.seconds_per_epoch(), c.reward_denominator * c.seconds_per_year);
  }

  namespace
  {
    // The base reward exactly, in units of 1 / fraction_denominator(). (check_config keeps it below 2^76.)
    u128 get_base_reward_units(const state &s, uint64_t index, const config &c)
    {
      return (u128)s.validators()[index].effective_balance * (c.reward_numerator * c.seconds_per_epoch()) * (WEIGHT_DENOMINATOR * (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT));
    }
  }

  uint64_t get_finality_delay(const state &s, const config &c)
  {
    return s.previous_epoch(c) - s.finalized_checkpoint.epoch;
  }

  bool is_in_inactivity_leak(const state &s, const config &c)
  {
    return get_finality_delay(s, c) > c.min_epochs_to_inactivity_penalty;
  }

  uint64_t get_balance_churn_limit(const state &s, const config &c)
  {
    const uint64_t churn = std::max(c.min_per_epoch_churn_limit, get_total_active_balance(s, c) / c.churn_limit_quotient);
    return churn - churn % c.effective_balance_increment;
  }

  uint64_t get_activation_exit_churn_limit(const state &s, const config &c)
  {
    return std::min(c.max_per_epoch_activation_exit_churn_limit, get_balance_churn_limit(s, c));
  }

  // Ethereum pays out what a balance holds above 32 or 2048 ETH, depending on the kind of the
  // validator's withdrawal credentials, and what the validator asked for (partial withdrawals).
  // Here the line is the validator's own staked amount, and there are no requests: what a balance
  // holds above the stake leaves by itself once it is worth a payout (min_partial_withdrawal). (The
  // line is the staked amount itself, not that amount in whole balance increments: a deposit that is
  // not a whole number of increments keeps all of its coins, and a validator that adds the rest of
  // a full stake later has it.)
  std::vector<withdrawal> get_expected_withdrawals(const state &s, const config &c)
  {
    std::vector<withdrawal> withdrawals;
    const std::vector<validator> &validators = s.validators();
    if (validators.empty())
      return withdrawals;
    const uint64_t epoch = s.current_epoch(c);
    uint64_t withdrawal_index = s.next_withdrawal_index;
    uint64_t validator_index = s.next_withdrawal_validator_index % validators.size();
    const uint64_t validators_limit = std::min<uint64_t>(validators.size(), c.max_validators_per_withdrawals_sweep);
    for (uint64_t n = 0; n < validators_limit; ++n)
    {
      if (withdrawals.size() >= c.max_withdrawals_per_payload)
        break;
      const validator &v = validators[validator_index];
      const uint64_t balance = s.balances[validator_index];
      const uint64_t max_effective_balance = v.max_effective_balance(c);
      uint64_t amount = 0;
      if (v.withdrawable_epoch <= epoch && balance > 0)
        amount = balance;                                   // is_fully_withdrawable_validator
      else if (v.effective_balance == max_effective_balance && balance > v.staked && balance - v.staked >= c.min_partial_withdrawal)
        amount = balance - v.staked;                        // is_partially_withdrawable_validator
      if (amount > 0)
      {
        withdrawal w;
        w.index = withdrawal_index++;
        w.validator_index = validator_index;
        w.address = v.withdrawal;
        w.amount = amount;
        withdrawals.push_back(w);
      }
      validator_index = (validator_index + 1) % validators.size();
    }
    return withdrawals;
  }

  uint64_t get_expected_stake_tax_payout(const state &s, const config &c)
  {
    return s.stake_tax >= c.min_partial_withdrawal ? s.stake_tax : 0;
  }

  //---------------------------------------------------------------------------
  crypto::hash state::root() const
  {
    if (!m_validators_hash_valid)
    {
      m_validators_hash = hash_object(m_validators.get());
      m_validators_hash_valid = true;
    }
    const crypto::hash keys_hash = m_keys.hash();
    const crypto::hash core_hash = hash_object(*static_cast<const state_core*>(this));
    unsigned char buf[96];
    memcpy(buf, m_validators_hash.data, 32);
    memcpy(buf + 32, keys_hash.data, 32);
    memcpy(buf + 64, core_hash.data, 32);
    return sha256(buf, sizeof(buf));
  }

  bool state::store(std::string &blob) const
  {
    return ::serialization::dump_binary(const_cast<state&>(*this), blob);
  }

  bool state::load(const std::string &blob, const config &c)
  {
    state s;
    if (!::serialization::parse_binary(blob, s))
      return false;
    const size_t n = s.validators().size();
    if (s.balances.size() != n || s.balance_fractions.size() != n || s.previous_epoch_participation.size() != n || s.current_epoch_participation.size() != n || s.inactivity_scores.size() != n)
      return false;
    const uint64_t d = c.fraction_denominator();
    for (uint64_t f: s.balance_fractions)
      if (f >= d)
        return false;
    if (s.stake_tax_fraction >= d || s.rewards_paid_fraction >= d)
      return false;
    if (s.block_roots.size() != c.slots_per_historical_root || s.randao_mixes.size() != c.epochs_per_historical_vector)
      return false;
    for (size_t i = 0; i < s.slashings.size(); ++i)
      if (s.slashings[i].index >= c.epochs_per_slashings_vector || s.slashings[i].amount == 0 || (i > 0 && s.slashings[i - 1].index >= s.slashings[i].index))
        return false;
    if (s.proposer_lookahead.size() != (c.min_seed_lookahead + 1) * c.slots_per_epoch)
      return false;
    if (s.justification_bits >> JUSTIFICATION_BITS_LENGTH)
      return false;
    if (s.genesis_supply > c.max_supply || s.rewards_paid > c.max_supply)
      return false;
    // the keys: of validators that there are, for the period before the state's, its own and the next one
    const uint64_t period = key_period(s.genesis_time, s.current_epoch(c), c);
    for (const registered_keys &k: s.keys().to_vector())
      if (k.validator_index >= n || k.period + 1 < period || k.period > period + 1)
        return false;
    for (const pending_deposit &d: s.pending_deposits)
      if (d.signature_valid > 1)
        return false;
    *this = s;
    return true;
  }

  //---------------------------------------------------------------------------
  namespace
  {
    uint64_t compute_exit_epoch_and_update_churn(state &s, uint64_t exit_balance, const config &c)
    {
      uint64_t earliest_exit_epoch = std::max(s.earliest_exit_epoch, c.activation_exit_epoch(s.current_epoch(c)));
      const uint64_t per_epoch_churn = get_activation_exit_churn_limit(s, c);
      uint64_t exit_balance_to_consume;
      // New epoch for exits.
      if (s.earliest_exit_epoch < earliest_exit_epoch)
        exit_balance_to_consume = per_epoch_churn;
      else
        exit_balance_to_consume = s.exit_balance_to_consume;
      // Exit doesn't fit in the current earliest epoch.
      if (exit_balance > exit_balance_to_consume)
      {
        const uint64_t balance_to_process = exit_balance - exit_balance_to_consume;
        const uint64_t additional_epochs = (balance_to_process - 1) / per_epoch_churn + 1;
        earliest_exit_epoch += additional_epochs;
        exit_balance_to_consume += additional_epochs * per_epoch_churn;
      }
      // Consume the balance and update state variables.
      s.exit_balance_to_consume = exit_balance_to_consume - exit_balance;
      s.earliest_exit_epoch = earliest_exit_epoch;
      return s.earliest_exit_epoch;
    }

    void initiate_validator_exit(state &s, uint64_t index, const config &c)
    {
      // Return if validator already initiated exit
      if (s.validators()[index].exit_epoch != FAR_FUTURE_EPOCH)
        return;
      // Compute exit queue epoch
      const uint64_t exit_queue_epoch = compute_exit_epoch_and_update_churn(s, s.validators()[index].effective_balance, c);
      // Set validator exit epoch and withdrawable epoch
      validator &v = s.validators_mut()[index];
      v.exit_epoch = exit_queue_epoch;
      v.withdrawable_epoch = v.exit_epoch + c.min_validator_withdrawability_delay;
    }

    // slashings[index] += amount of the specification
    void add_slashed_amount(state &s, uint64_t index, uint64_t amount)
    {
      if (amount == 0)
        return;
      const auto it = std::lower_bound(s.slashings.begin(), s.slashings.end(), index, [](const slashed_amount &a, uint64_t i) { return a.index < i; });
      if (it != s.slashings.end() && it->index == index)
      {
        it->amount += amount;
        return;
      }
      slashed_amount e;
      e.index = index;
      e.amount = amount;
      s.slashings.insert(it, e);
    }

    void slash_validator(state &s, uint64_t slashed_index, const config &c)
    {
      const uint64_t epoch = s.current_epoch(c);
      initiate_validator_exit(s, slashed_index, c);
      validator &v = s.validators_mut()[slashed_index];
      v.slashed = true;
      v.withdrawable_epoch = std::max(v.withdrawable_epoch, epoch + c.epochs_per_slashings_vector);
      add_slashed_amount(s, epoch % c.epochs_per_slashings_vector, v.effective_balance);
      const uint64_t slashing_penalty = v.effective_balance / c.min_slashing_penalty_quotient;
      decrease_balance(s, slashed_index, slashing_penalty);

      // Apply proposer and whistleblower rewards. The proposer that includes the proof is the
      // whistleblower, so both parts go to it.
      const uint64_t proposer_index = get_beacon_proposer_index(s, c);
      const uint64_t whistleblower_reward = v.effective_balance / c.whistleblower_reward_quotient;
      if (proposer_index < s.balances.size())
        pay_reward(s, proposer_index, whistleblower_reward, c);
    }

    // a validator of the previous epoch whose attestation with the given flag is in the chain
    bool is_unslashed_participating(const validator &v, uint8_t participation, unsigned flag_index, uint64_t epoch)
    {
      return v.is_active(epoch) && has_flag(participation, flag_index) && !v.slashed;
    }

    // get_eligible_validator_indices
    bool is_eligible(const validator &v, uint64_t previous_epoch)
    {
      return v.is_active(previous_epoch) || (v.slashed && previous_epoch + 1 < v.withdrawable_epoch);
    }

    // (Ethereum compares the votes of both epochs with the stake that is active in the current one. Where not every
    // validator has a seat, those of an epoch are compared with the stake that had one in it.)
    void weigh_justification_and_finalization(state &s, uint64_t previous_epoch_balance, uint64_t current_epoch_balance, uint64_t previous_epoch_target_balance, uint64_t current_epoch_target_balance, const config &c)
    {
      const uint64_t previous_epoch = s.previous_epoch(c);
      const uint64_t current_epoch = s.current_epoch(c);
      const checkpoint old_previous_justified_checkpoint = s.previous_justified_checkpoint;
      const checkpoint old_current_justified_checkpoint = s.current_justified_checkpoint;

      // Process justifications
      s.previous_justified_checkpoint = s.current_justified_checkpoint;
      s.justification_bits = (uint8_t)((s.justification_bits << 1) & ((1u << JUSTIFICATION_BITS_LENGTH) - 1));
      if (is_two_thirds(previous_epoch_target_balance, previous_epoch_balance))
      {
        crypto::hash root;
        if (!get_block_root(s, previous_epoch, c, root))
          throw std::runtime_error("proof of stake: no block root for the previous epoch");
        s.current_justified_checkpoint = checkpoint(previous_epoch, root);
        s.justification_bits |= 1u << 1;
      }
      if (is_two_thirds(current_epoch_target_balance, current_epoch_balance))
      {
        crypto::hash root;
        if (!get_block_root(s, current_epoch, c, root))
          throw std::runtime_error("proof of stake: no block root for the current epoch");
        s.current_justified_checkpoint = checkpoint(current_epoch, root);
        s.justification_bits |= 1u << 0;
      }

      // Process finalizations
      const uint8_t bits = s.justification_bits;
      const bool b0 = bits & 1, b1 = (bits >> 1) & 1, b2 = (bits >> 2) & 1, b3 = (bits >> 3) & 1;
      // The 2nd/3rd/4th most recent epochs are justified, the 2nd using the 4th as source
      if (b1 && b2 && b3 && old_previous_justified_checkpoint.epoch + 3 == current_epoch)
        s.finalized_checkpoint = old_previous_justified_checkpoint;
      // The 2nd/3rd most recent epochs are justified, the 2nd using the 3rd as source
      if (b1 && b2 && old_previous_justified_checkpoint.epoch + 2 == current_epoch)
        s.finalized_checkpoint = old_previous_justified_checkpoint;
      // The 1st/2nd/3rd most recent epochs are justified, the 1st using the 3rd as source
      if (b0 && b1 && b2 && old_current_justified_checkpoint.epoch + 2 == current_epoch)
        s.finalized_checkpoint = old_current_justified_checkpoint;
      // The 1st/2nd most recent epochs are justified, the 1st using the 2nd as source
      if (b0 && b1 && old_current_justified_checkpoint.epoch + 1 == current_epoch)
        s.finalized_checkpoint = old_current_justified_checkpoint;
    }

    // Not in Ethereum: where not every validator has a seat, one that had none in the epoch has nothing to answer
    // for. What the others did counts for as many validators as there are for a seat. A validator that was slashed
    // is a special case: its votes count for nothing, so every epoch counts for it, as it does on Ethereum.
    void process_inactivity_updates(state &s, const config &c)
    {
      // Skip the genesis epoch as score updates are based on the previous epoch participation
      if (s.current_epoch(c) == GENESIS_EPOCH)
        return;
      const uint64_t previous_epoch = s.previous_epoch(c);
      const bool leak = is_in_inactivity_leak(s, c);
      const std::vector<validator> &validators = s.validators();
      const epoch_seats seats(s, previous_epoch, c);
      const uint64_t less = low64(seats.scaled(1)), more = low64(seats.scaled(c.inactivity_score_bias));
      for (size_t index = 0; index < validators.size(); ++index)
      {
        const validator &v = validators[index];
        if (!is_eligible(v, previous_epoch))
          continue;
        uint64_t &score = s.inactivity_scores[index];
        // Increase the inactivity score of inactive validators
        if (v.slashed)
          score += c.inactivity_score_bias;
        else if (!seats.has_seat(index))
          ;
        else if (is_unslashed_participating(v, s.previous_epoch_participation[index], TIMELY_TARGET_FLAG_INDEX, previous_epoch))
          score -= std::min<uint64_t>(less, score);
        else
          score += more;
        // Decrease the inactivity score of all eligible validators during a leak-free epoch
        if (!leak)
          score -= std::min(c.inactivity_score_recovery_rate, score);
      }
    }

    // Ethereum scales the reward for a flag by the share of the stake that earned the same flag and
    // pays none while the chain is not finalizing. Rapd's rule is a fixed return on the stake:
    // every timely vote earns its share of the base reward. The penalties are Ethereum's. Both are for
    // the validators that had a seat in the epoch, and as many times as large as there are validators
    // for a seat (see process_inactivity_updates).
    void process_rewards_and_penalties(state &s, const config &c)
    {
      // No rewards are applied at the end of `GENESIS_EPOCH` because rewards are for work done in the previous epoch
      if (s.current_epoch(c) == GENESIS_EPOCH)
        return;
      const uint64_t previous_epoch = s.previous_epoch(c);
      const std::vector<validator> &validators = s.validators();
      const size_t n = validators.size();
      // none of the payments below changes an effective balance, a flag or an epoch of a validator
      // (Rapd counts the parts exactly: Ethereum rounds each one down to a gwei, which would take
      // a tenth of the reward of a full stake of 10 coins, whose base reward is about 20 atomic
      // units an epoch.)
      const epoch_seats seats(s, previous_epoch, c);
      std::vector<u128> base_rewards(n, 0);
      std::vector<uint8_t> eligible(n, 0);
      for (size_t index = 0; index < n; ++index)
      {
        const validator &v = validators[index];
        eligible[index] = is_eligible(v, previous_epoch) && (v.slashed || seats.has_seat(index));
        if (eligible[index])
          base_rewards[index] = v.slashed ? get_base_reward_units(s, index, c) : seats.scaled(get_base_reward_units(s, index, c));
      }
      for (unsigned flag_index = 0; flag_index < PARTICIPATION_FLAG_COUNT; ++flag_index)
      {
        const uint64_t weight = PARTICIPATION_FLAG_WEIGHTS[flag_index];
        for (size_t index = 0; index < n; ++index)
        {
          if (!eligible[index])
            continue;
          const u128 part = base_rewards[index] * weight / WEIGHT_DENOMINATOR;
          if (is_unslashed_participating(validators[index], s.previous_epoch_participation[index], flag_index, previous_epoch))
            pay_exact_reward(s, index, part, c);
          else if (flag_index != TIMELY_HEAD_FLAG_INDEX)
            decrease_balance_exact(s, index, part, c);
        }
      }
      // get_inactivity_penalty_deltas
      for (size_t index = 0; index < n; ++index)
      {
        if (!eligible[index])
          continue;
        if (is_unslashed_participating(validators[index], s.previous_epoch_participation[index], TIMELY_TARGET_FLAG_INDEX, previous_epoch))
          continue;
        // (counted in units of 1 / fraction_denominator() as well, rounded down in those units)
        const u128 penalty_numerator = (u128)validators[index].effective_balance * s.inactivity_scores[index];
        const uint64_t penalty_denominator = c.inactivity_score_bias * c.inactivity_penalty_quotient;
        const u128 whole = penalty_numerator / penalty_denominator;
        if (whole > (u128)s.balances[index] || (!validators[index].slashed && seats.scaled(whole) > (u128)s.balances[index]))
        {
          decrease_balance(s, index, UINT64_MAX);
          continue;
        }
        const uint64_t d = c.fraction_denominator();
        const u128 rest = penalty_numerator % penalty_denominator;     // < 2^60
        const u128 units = whole * d + rest * d / penalty_denominator;
        decrease_balance_exact(s, index, validators[index].slashed ? units : seats.scaled(units), c);
      }
    }

    void process_registry_updates(state &s, const config &c)
    {
      const uint64_t current_epoch = s.current_epoch(c);
      const uint64_t activation_epoch = c.activation_exit_epoch(current_epoch);
      // Process activation eligibility, ejections, and activations
      const size_t n = s.validators().size();
      for (size_t index = 0; index < n; ++index)
      {
        const validator &v = s.validators()[index];
        // Ethereum asks for an effective balance of a full stake here. The network tax takes a little of a balance
        // in every epoch that it waits, so the coins of a full stake that were deposited in two parts, or that waited
        // long for their turn, are a little less than a full stake when they are all there, and a step less in
        // effective balance: such a validator would wait for good. What counts is what was deposited.
        if (v.activation_eligibility_epoch == FAR_FUTURE_EPOCH && v.staked >= c.min_activation_balance)
        {
          // is_eligible_for_activation_queue
          s.validators_mut()[index].activation_eligibility_epoch = current_epoch + 1;
        }
        else if (v.is_active(current_epoch) && v.effective_balance <= c.ejection_balance)
        {
          initiate_validator_exit(s, index, c);
        }
        else if (v.activation_eligibility_epoch <= s.finalized_checkpoint.epoch && v.activation_epoch == FAR_FUTURE_EPOCH)
        {
          // is_eligible_for_activation: placement in queue is finalized and has not yet been activated
          s.validators_mut()[index].activation_epoch = activation_epoch;
        }
      }
    }

    void process_slashings(state &s, const config &c)
    {
      const uint64_t epoch = s.current_epoch(c);
      const uint64_t total_balance = get_total_active_balance(s, c);
      u128 slashings_sum = 0;
      for (const slashed_amount &v: s.slashings)
        slashings_sum += v.amount;
      const u128 adjusted = std::min<u128>(slashings_sum * c.proportional_slashing_multiplier, (u128)total_balance);
      const uint64_t adjusted_total_slashing_balance = low64(adjusted);
      const uint64_t increment = c.effective_balance_increment;  // Factored out from total balance to avoid uint64 overflow
      const uint64_t penalty_per_effective_balance_increment = adjusted_total_slashing_balance / (total_balance / increment);
      const std::vector<validator> &validators = s.validators();
      for (size_t index = 0; index < validators.size(); ++index)
      {
        const validator &v = validators[index];
        if (v.slashed && epoch + c.epochs_per_slashings_vector / 2 == v.withdrawable_epoch)
        {
          const uint64_t effective_balance_increments = v.effective_balance / increment;
          const u128 penalty = (u128)penalty_per_effective_balance_increment * effective_balance_increments;
          decrease_balance(s, index, penalty > (u128)UINT64_MAX ? UINT64_MAX : low64(penalty));
        }
      }
    }

    // `credited` is what the network tax of the deposit's waiting time has left of `amount`, in units of
    // 1 / fraction_denominator(). The staked amount and the effective balance are those of the deposit: a balance
    // that is a little below its effective balance keeps that (process_effective_balance_updates).
    void add_validator_to_registry(state &s, const validator_public_key &pubkey, const withdrawal_address &withdrawal, uint64_t amount, const u128 &credited, const config &c)
    {
      const uint64_t d = c.fraction_denominator();
      validator v;
      v.pubkey = pubkey;
      v.withdrawal = withdrawal;
      v.staked = std::min(amount, c.max_effective_balance);
      v.effective_balance = std::min(amount - amount % c.effective_balance_increment, v.max_effective_balance(c));
      s.validators_mut().push_back(v);
      const u128 whole = credited / d;
      s.balances.push_back(low64(whole));
      s.balance_fractions.push_back(low64(credited - whole * d));
      s.previous_epoch_participation.push_back(0);
      s.current_epoch_participation.push_back(0);
      s.inactivity_scores.push_back(0);
    }

    // The registry by public key, built when a deposit has to be matched.
    struct pubkey_index
    {
      const state &s;
      std::unordered_map<validator_public_key, uint64_t> map;
      size_t indexed;
      explicit pubkey_index(const state &s): s(s), indexed(0) {}
      bool find(const validator_public_key &pubkey, uint64_t &index)
      {
        const std::vector<validator> &validators = s.validators();
        for (; indexed < validators.size(); ++indexed)
          map.emplace(validators[indexed].pubkey, indexed);
        const auto it = map.find(pubkey);
        if (it == map.end())
          return false;
        index = it->second;
        return true;
      }
    };

    // Not in Ethereum: `waited_seconds`, the time from the slot of the deposit's block to the end of the epoch that
    // credits it. The coins pay the network tax for it as an output of that age does (pos_tax.h), to the mother
    // wallet (add_stake_tax): the balance gets what is left, the staked amount is the deposit. (A deposit that makes
    // no validator, its signature being none, is lost as it was: there is nothing to tax.)
    void apply_deposit(state &s, pubkey_index &registry, const validator_public_key &pubkey, const withdrawal_address &withdrawal, uint64_t amount, bool signature_valid, uint64_t waited_seconds, const config &c)
    {
      const u128 deposited = (u128)amount * c.fraction_denominator();
      const tax_factor factor = tax_factor_after(waited_seconds, c.tax_rate_per_trillion);
      const u128 credited = factor < TAX_FACTOR_ONE ? keep_share(deposited, (uint64_t)factor) : deposited;
      uint64_t index;
      if (!registry.find(pubkey, index))
      {
        // Verify the deposit signature, which the transaction did not need to be valid
        if (!signature_valid)
          return;
        add_validator_to_registry(s, pubkey, withdrawal, amount, credited, c);
      }
      else
      {
        increase_balance_exact(s, index, credited, c);
        // not in Ethereum: the deposit adds to the staked amount that rewards are paid on
        validator &v = s.validators_mut()[index];
        v.staked = c.max_effective_balance - v.staked < amount ? c.max_effective_balance : v.staked + amount;
      }
      add_stake_tax(s, deposited - credited, c);
    }

    void process_pending_deposits(state &s, const config &c)
    {
      if (s.pending_deposits.empty())
      {
        s.deposit_balance_to_consume = 0;
        return;
      }
      const uint64_t next_epoch = s.current_epoch(c) + 1;
      const uint64_t available_for_processing = s.deposit_balance_to_consume + get_activation_exit_churn_limit(s, c);
      uint64_t processed_amount = 0;
      size_t next_deposit_index = 0;
      std::vector<pending_deposit> deposits_to_postpone;
      bool is_churn_limit_reached = false;
      const uint64_t finalized_slot = c.start_slot_at_epoch(s.finalized_checkpoint.epoch);
      // (not in Ethereum) a deposit has waited from the slot of its block to the end of this epoch
      const uint64_t epoch_end_slot = c.start_slot_at_epoch(next_epoch);
      const auto waited = [&c, epoch_end_slot](const pending_deposit &deposit) {
        return epoch_end_slot > deposit.slot ? (epoch_end_slot - deposit.slot) * c.seconds_per_slot : 0;
      };
      pubkey_index registry(s);

      for (const pending_deposit &deposit: s.pending_deposits)
      {
        // Check if deposit has been finalized, otherwise, stop processing.
        if (deposit.slot > finalized_slot)
          break;
        // Check if number of processed deposits has not reached the limit, otherwise, stop processing.
        if (next_deposit_index >= c.max_pending_deposits_per_epoch)
          break;

        // Read validator state
        bool is_validator_exited = false;
        bool is_validator_withdrawn = false;
        uint64_t index;
        if (registry.find(deposit.pubkey, index))
        {
          const validator &v = s.validators()[index];
          is_validator_exited = v.exit_epoch < FAR_FUTURE_EPOCH;
          is_validator_withdrawn = v.withdrawable_epoch < next_epoch;
        }

        if (is_validator_withdrawn)
        {
          // Deposited balance will never become active. Increase balance but do not consume churn
          apply_deposit(s, registry, deposit.pubkey, deposit.withdrawal, deposit.amount, deposit.signature_valid != 0, waited(deposit), c);
        }
        else if (is_validator_exited)
        {
          // Validator is exiting, postpone the deposit until after withdrawable epoch
          deposits_to_postpone.push_back(deposit);
        }
        else
        {
          // Check if deposit fits in the churn, otherwise, do no more deposit processing in this epoch.
          is_churn_limit_reached = deposit.amount > available_for_processing || processed_amount > available_for_processing - deposit.amount;
          if (is_churn_limit_reached)
            break;
          // Consume churn and apply deposit.
          processed_amount += deposit.amount;
          apply_deposit(s, registry, deposit.pubkey, deposit.withdrawal, deposit.amount, deposit.signature_valid != 0, waited(deposit), c);
        }

        // Regardless of how the deposit was handled, we move on in the queue.
        ++next_deposit_index;
      }

      s.pending_deposits.pop_front(next_deposit_index);
      for (const pending_deposit &deposit: deposits_to_postpone)
        s.pending_deposits.push_back(deposit);

      // Accumulate churn only if the churn limit has been hit.
      if (is_churn_limit_reached)
        s.deposit_balance_to_consume = available_for_processing - processed_amount;
      else
        s.deposit_balance_to_consume = 0;
    }

    void process_effective_balance_updates(state &s, const config &c)
    {
      // Update effective balances with hysteresis
      const uint64_t hysteresis_increment = c.effective_balance_increment / c.hysteresis_quotient;
      const uint64_t downward_threshold = hysteresis_increment * c.hysteresis_downward_multiplier;
      const uint64_t upward_threshold = hysteresis_increment * c.hysteresis_upward_multiplier;
      const size_t n = s.validators().size();
      for (size_t index = 0; index < n; ++index)
      {
        const validator &v = s.validators()[index];
        const uint64_t balance = s.balances[index];
        // Not in Ethereum: a stake counts in full again as soon as the balance covers it. By the rule above a
        // balance has to climb a step and a quarter over the stake that counts, which it cannot do at the top:
        // what it holds above the stake is paid out long before. And with the network tax a balance can lie a
        // little under the stake through no fault of the validator: a stake that came in several deposits, or
        // a deposit that waited long for its turn.
        const uint64_t ceiling = v.max_effective_balance(c);
        if (balance + downward_threshold < v.effective_balance || v.effective_balance + upward_threshold < balance
            || (v.effective_balance < ceiling && balance >= ceiling))
        {
          const uint64_t effective_balance = std::min(balance - balance % c.effective_balance_increment, ceiling);
          if (effective_balance != v.effective_balance)
            s.validators_mut()[index].effective_balance = effective_balance;
        }
      }
    }

    void process_slashings_reset(state &s, const config &c)
    {
      const uint64_t next_epoch = s.current_epoch(c) + 1;
      // Reset slashings
      const uint64_t index = next_epoch % c.epochs_per_slashings_vector;
      const auto it = std::lower_bound(s.slashings.begin(), s.slashings.end(), index, [](const slashed_amount &a, uint64_t i) { return a.index < i; });
      if (it != s.slashings.end() && it->index == index)
        s.slashings.erase(it);
    }

    void process_randao_mixes_reset(state &s, const config &c)
    {
      const uint64_t current_epoch = s.current_epoch(c);
      const uint64_t next_epoch = current_epoch + 1;
      // Set randao mix
      s.randao_mixes[next_epoch % c.epochs_per_historical_vector] = s.randao_mixes[current_epoch % c.epochs_per_historical_vector];
    }

    void process_participation_flag_updates(state &s)
    {
      s.previous_epoch_participation = s.current_epoch_participation;
      s.current_epoch_participation.assign(s.validators().size(), 0);
    }

    void process_proposer_lookahead(state &s, const config &c)
    {
      const size_t last_epoch_start = s.proposer_lookahead.size() - c.slots_per_epoch;
      // Shift out proposers in the first epoch
      std::copy(s.proposer_lookahead.begin() + c.slots_per_epoch, s.proposer_lookahead.end(), s.proposer_lookahead.begin());
      // Fill in the last epoch with new proposer indices
      const std::vector<uint64_t> last_epoch_proposers = get_beacon_proposer_indices(s, s.current_epoch(c) + c.min_seed_lookahead + 1, c);
      std::copy(last_epoch_proposers.begin(), last_epoch_proposers.end(), s.proposer_lookahead.begin() + last_epoch_start);
    }

    // Not in Ethereum: lets go of the one-time keys of old periods. Those of the last one stay: blocks take votes of the
    // epoch before, and proofs.
    void process_key_registry_reset(state &s, const config &c)
    {
      const uint64_t next_epoch = s.current_epoch(c) + 1;
      const uint64_t period = key_period(s.genesis_time, next_epoch, c);
      if (period > 0 && period != key_period(s.genesis_time, next_epoch - 1, c))
        s.keys_mut().forget_before(period - 1);
    }

    void process_slot(state &s, const config &c)
    {
      // Cache block root. A slot without a block repeats the root of the block before it.
      s.block_roots[s.slot % c.slots_per_historical_root] = s.latest_block_root;
    }
  }

  //---------------------------------------------------------------------------
  void process_justification_and_finalization(state &s, const config &c)
  {
    // Initial FFG checkpoint values have a `0x00` stub for `root`.
    // Skip FFG updates in the first two epochs to avoid corner cases that might result in modifying this stub.
    if (s.current_epoch(c) <= GENESIS_EPOCH + 1)
      return;
    const uint64_t previous_epoch = s.previous_epoch(c);
    const uint64_t current_epoch = s.current_epoch(c);
    uint64_t total_active_balance = 0, previous_target_balance = 0, current_target_balance = 0;
    uint64_t previous_seated_balance = 0, current_seated_balance = 0;
    const std::vector<validator> &validators = s.validators();
    const epoch_seats previous_seats(s, previous_epoch, c), current_seats(s, current_epoch, c);
    for (size_t index = 0; index < validators.size(); ++index)
    {
      const validator &v = validators[index];
      if (v.is_active(current_epoch))
        total_active_balance += v.effective_balance;
      if (previous_seats.committees && previous_seats.seated[index])
        previous_seated_balance += v.effective_balance;
      if (current_seats.committees && current_seats.seated[index])
        current_seated_balance += v.effective_balance;
      if (is_unslashed_participating(v, s.previous_epoch_participation[index], TIMELY_TARGET_FLAG_INDEX, previous_epoch))
        previous_target_balance += v.effective_balance;
      if (is_unslashed_participating(v, s.current_epoch_participation[index], TIMELY_TARGET_FLAG_INDEX, current_epoch))
        current_target_balance += v.effective_balance;
    }
    // get_total_balance never returns less than one increment
    total_active_balance = std::max(c.effective_balance_increment, total_active_balance);
    previous_target_balance = std::max(c.effective_balance_increment, previous_target_balance);
    current_target_balance = std::max(c.effective_balance_increment, current_target_balance);
    const uint64_t previous_balance = previous_seats.committees ? std::max(c.effective_balance_increment, previous_seated_balance) : total_active_balance;
    const uint64_t current_balance = current_seats.committees ? std::max(c.effective_balance_increment, current_seated_balance) : total_active_balance;
    weigh_justification_and_finalization(s, previous_balance, current_balance, previous_target_balance, current_target_balance, c);
  }

  // Not in Ethereum: the network tax on the coins at stake. A balance loses in an epoch what an output loses in the
  // seconds of an epoch, and the mother wallet gets it (get_expected_stake_tax_payout). The balance and its fraction
  // of an atomic unit are taxed as one number and what is left is rounded down to a unit of the fraction, so a balance
  // pays at most one such unit an epoch more than the exact share, and nothing is lost between the balances and
  // what the mother wallet is owed.
  void process_stake_tax(state &s, const config &c)
  {
    const tax_factor factor = tax_factor_after(c.seconds_per_epoch(), c.tax_rate_per_trillion);
    if (factor >= TAX_FACTOR_ONE)
      return;                                           // no tax
    const uint64_t keep = (uint64_t)factor;             // the share that is left, in units of 2^-64
    const uint64_t d = c.fraction_denominator();
    u128 taken = 0;
    const size_t n = s.balances.size();
    for (size_t index = 0; index < n; ++index)
    {
      // (below 2^116: a balance has 64 bits and the unit of the fractions is below 2^52, see check_config)
      const u128 held = (u128)s.balances[index] * d + s.balance_fractions[index];
      if (held == 0)
        continue;
      const u128 left = keep_share(held, keep);
      const u128 whole = left / d;
      s.balances[index] = low64(whole);
      s.balance_fractions[index] = low64(left - whole * d);
      taken += held - left;
    }
    add_stake_tax(s, taken, c);
  }

  // Ethereum's epoch processing without the steps for its execution layer votes, consolidations,
  // historical summaries and sync committees, and with the network tax on the coins at stake and the
  // validators' one-time keys. The tax comes before the rewards: it is for the epoch that the balances
  // were at stake, the rewards are credited at its end.
  void process_epoch(state &s, const config &c, bool draw_proposers)
  {
    process_justification_and_finalization(s, c);
    process_inactivity_updates(s, c);
    process_stake_tax(s, c);
    process_rewards_and_penalties(s, c);
    process_registry_updates(s, c);
    process_slashings(s, c);
    process_pending_deposits(s, c);
    process_effective_balance_updates(s, c);
    process_slashings_reset(s, c);
    process_randao_mixes_reset(s, c);
    process_participation_flag_updates(s);
    process_key_registry_reset(s, c);
    if (draw_proposers)
      process_proposer_lookahead(s, c);
    s.m_committees.clear();
  }

  namespace
  {
    bool move_to_slot(state &s, uint64_t slot, const config &c, bool draw_proposers, std::string &err)
    {
      POS_CHECK(s.slot < slot, "the slot is not after the state's slot");
      // a block that names a slot centuries ahead must not make the node process epochs for hours
      POS_CHECK(slot - s.slot <= (UINT64_C(1) << 24), "the slot is too far ahead of the state's slot");
      try
      {
        while (s.slot < slot)
        {
          process_slot(s, c);
          // Process epoch on the start slot of the next epoch
          if ((s.slot + 1) % c.slots_per_epoch == 0)
            process_epoch(s, c, draw_proposers);
          ++s.slot;
        }
      }
      catch (const std::exception &e)
      {
        err = e.what();
        return false;
      }
      return true;
    }
  }

  bool process_slots(state &s, uint64_t slot, const config &c, std::string &err)
  {
    return move_to_slot(s, slot, c, true, err);
  }

  std::shared_ptr<const epoch_committees> get_committees_without_blocks(const state &s, uint64_t epoch, const config &c)
  {
    const uint64_t start_slot = c.start_slot_at_epoch(epoch);
    if (s.slot >= start_slot)
      return s.committees(epoch, c);
    state later = s;
    std::string err;
    return move_to_slot(later, start_slot, c, false, err) ? later.committees(epoch, c) : nullptr;
  }

  bool can_join_without_blocks(const state &s, uint64_t epoch, const config &c)
  {
    // nobody joins without a deposit, and nobody who joins is active before this many epochs
    return !s.pending_deposits.empty() && epoch > c.activation_exit_epoch(s.current_epoch(c));
  }

  std::map<uint64_t, validator_public_key> get_joined_without_blocks(const state &s, uint64_t epoch, const config &c)
  {
    std::map<uint64_t, validator_public_key> joined;
    if (!can_join_without_blocks(s, epoch, c))
      return joined;
    state later = s;
    std::string err;
    if (!move_to_slot(later, c.start_slot_at_epoch(epoch), c, false, err))
      return joined;
    const std::vector<validator> &validators = later.validators();
    for (size_t i = s.validators().size(); i < validators.size(); ++i)
      if (validators[i].activation_epoch != FAR_FUTURE_EPOCH)
        joined[i] = validators[i].pubkey;
    return joined;
  }

  //---------------------------------------------------------------------------
  namespace
  {
    bool process_block_header(state &s, const block_info &b, const config &c, std::string &err)
    {
      // Verify that the slots match
      POS_CHECK(b.slot == s.slot, "the block's slot is not the state's slot");
      // Verify that the block is newer than latest block header
      POS_CHECK(b.slot > s.latest_block_slot, "the block's slot is not after the slot of its parent");
      // Verify that proposer index is the correct index
      POS_CHECK(b.proposer_index == get_beacon_proposer_index(s, c), "the block is not from the proposer of its slot");
      POS_CHECK(b.proposer_index < s.validators().size(), "the proposer index is not a validator");
      // Verify that the parent matches
      POS_CHECK(b.parent_root == s.latest_block_root, "the block's parent is not the state's latest block");
      // Not in Ethereum's block (its state has historical_summaries): the ids of all blocks before this one
      const bool starts_epoch = c.epoch_at_slot(b.slot) > c.epoch_at_slot(s.latest_block_slot);
      s.history.add(b.parent_root);
      POS_CHECK(b.history.size() == (starts_epoch ? 1 : 0), "the first block of an epoch names the blocks before it, and no other block does");
      POS_CHECK(!starts_epoch || b.history[0] == s.history.root(), "the block does not name the blocks before it as they are");
      // Cache current block as the new latest block
      s.latest_block_root = b.root;
      s.latest_block_slot = b.slot;
      // Verify proposer is not slashed
      POS_CHECK(!s.validators()[b.proposer_index].slashed, "the proposer is slashed");
      return true;
    }

    void process_withdrawals(state &s, const config &c, block_payouts *out)
    {
      // Not in Ethereum: the tax that the coins at stake have paid leaves the state for the mother wallet
      const uint64_t stake_tax = get_expected_stake_tax_payout(s, c);
      s.stake_tax -= stake_tax;
      s.stake_tax_paid += stake_tax;
      const std::vector<withdrawal> expected = get_expected_withdrawals(s, c);
      // apply_withdrawals
      for (const withdrawal &w: expected)
        decrease_balance(s, w.validator_index, w.amount);
      // update_next_withdrawal_index
      if (!expected.empty())
        s.next_withdrawal_index = expected.back().index + 1;
      // update_next_withdrawal_validator_index
      const size_t n = s.validators().size();
      if (n > 0)
      {
        if (expected.size() == c.max_withdrawals_per_payload)
        {
          // Next sweep starts after the latest withdrawal's validator index
          s.next_withdrawal_validator_index = (expected.back().validator_index + 1) % n;
        }
        else
        {
          // Advance sweep by the max length of the sweep if there was not a full set of withdrawals
          s.next_withdrawal_validator_index = (s.next_withdrawal_validator_index % n + c.max_validators_per_withdrawals_sweep % n) % n;
        }
      }
      if (out)
      {
        out->withdrawals = expected;
        out->stake_tax = stake_tax;
      }
    }

    // Ethereum mixes in a hash of the proposer's signature of the epoch. Here it is a hash of the public half of the
    // one-time key that the block is signed with (verify_block_signature sees to it that it is that). The proposer
    // cannot choose it: the root that it announced for the period fixes the keys of all its slots. All that it can do
    // is to leave its block out, as on Ethereum. Keys that are new to the chain are not mixed in, though: whoever
    // announces them knows the random numbers as they are, and could have made many trees and taken the one that
    // gives the best draw. With an epoch of other proposers in between there is nothing to gain from that.
    bool process_randao(state &s, const block_info &b, const config &c, std::string &err)
    {
      const uint64_t epoch = s.current_epoch(c);
      const registered_keys *keys = get_registered_keys(s, b.proposer_index, epoch, c);
      POS_CHECK(keys, "the proposer has not announced the keys that it signs with");
      if (keys->since + 2 > epoch)
        return true;
      // Mix in RANDAO reveal
      const crypto::hash reveal_hash = sha256(b.body->randao_reveal.data, sizeof(b.body->randao_reveal.data));
      crypto::hash &mix = s.randao_mixes[epoch % c.epochs_per_historical_vector];
      for (size_t i = 0; i < sizeof(mix.data); ++i)
        mix.data[i] ^= reveal_hash.data[i];
      return true;
    }

    // get_attestation_participation_flag_indices
    bool get_attestation_participation_flags(const state &s, const attestation_data &data, uint64_t inclusion_delay, const config &c, bool flags[PARTICIPATION_FLAG_COUNT], std::string &err)
    {
      // Matching source
      const checkpoint &justified_checkpoint = data.target.epoch == s.current_epoch(c) ? s.current_justified_checkpoint : s.previous_justified_checkpoint;
      const bool is_matching_source = data.source == justified_checkpoint;
      POS_CHECK(is_matching_source, "the attestation's source is not the justified checkpoint");

      // Matching target
      crypto::hash target_root, head_root;
      POS_CHECK(get_block_root(s, data.target.epoch, c, target_root), "no block root for the attestation's target epoch");
      const bool is_matching_target = is_matching_source && data.target.root == target_root;

      // Matching head
      POS_CHECK(get_block_root_at_slot(s, data.slot, c, head_root), "no block root for the attestation's slot");
      const bool is_matching_head = is_matching_target && data.beacon_block_root == head_root;

      flags[TIMELY_SOURCE_FLAG_INDEX] = is_matching_source && inclusion_delay <= integer_squareroot(c.slots_per_epoch);
      flags[TIMELY_TARGET_FLAG_INDEX] = is_matching_target;
      flags[TIMELY_HEAD_FLAG_INDEX] = is_matching_head && inclusion_delay == c.min_attestation_inclusion_delay;
      return true;
    }
  }

  bool check_key_announcement(const state &s, const key_announcement &a, const config &c, bool verify, std::string &err, bool *objective)
  {
    if (objective)
      *objective = false;
    const uint64_t current_epoch = s.current_epoch(c);
    const uint64_t period = key_period(s.genesis_time, current_epoch, c);
    POS_CHECK(a.validator_index < s.validators().size(), "key announcement: not a validator");
    const validator &v = s.validators()[a.validator_index];
    POS_CHECK(a.period == period || a.period == period + 1, "key announcement: neither for the current period nor for the next one");
    POS_CHECK(!v.slashed && v.exit_epoch > current_epoch, "key announcement: the validator has no duties any more");
    // The first one stands: nobody can take back what its signatures are checked with.
    POS_CHECK(!s.keys().find(a.validator_index, a.period), "key announcement: the validator has announced its keys of this period already");
    if (verify && !verify_announcement(v.pubkey, a.period, a.keys, c))
    {
      if (objective)
        *objective = true;
      err = "key announcement: bad signature";
      return false;
    }
    return true;
  }

  bool process_key_announcement(state &s, const key_announcement &a, const config &c, bool verify, std::string &err)
  {
    if (!check_key_announcement(s, a, c, verify, err))
      return false;
    registered_keys keys;
    keys.validator_index = a.validator_index;
    keys.period = a.period;
    keys.since = s.current_epoch(c);
    keys.votes = a.keys.votes;
    keys.blocks = a.keys.blocks;
    return s.keys_mut().add(keys);
  }

  namespace
  {
    // The roots that a signature in a proof is checked with: those of the announcement that comes with it, if the
    // long-term key has signed that, or else those that the state knows. `certain`: the same on every chain.
    bool get_proof_keys(const state &s, uint64_t validator_index, uint64_t epoch, const std::vector<announced_keys> &announced, const config &c, lms::node &votes, lms::node &blocks, bool &certain, std::string &err)
    {
      certain = !announced.empty();
      if (!announced.empty())
      {
        POS_CHECK(announced.size() == 1 && verify_announcement(s.validators()[validator_index].pubkey, key_period(s.genesis_time, epoch, c), announced[0], c), "the announcement of its keys is not the validator's");
        votes = announced[0].votes;
        blocks = announced[0].blocks;
        return true;
      }
      const registered_keys *known = get_registered_keys(s, validator_index, epoch, c);
      POS_CHECK(known, "the keys that it is signed with are not known");
      votes = known->votes;
      blocks = known->blocks;
      return true;
    }
  }

  bool check_proposer_slashing(const state &s, const proposer_slashing &ps, const config &c, bool verify, std::string &err, bool *objective)
  {
    const block_proposal &header_1 = ps.signed_header_1.message;
    const block_proposal &header_2 = ps.signed_header_2.message;
    if (objective)
      *objective = true;
    // Verify header slots match
    POS_CHECK(header_1.slot == header_2.slot, "proposer slashing: the slots differ");
    // Verify header proposer indices match
    POS_CHECK(header_1.proposer_index == header_2.proposer_index, "proposer slashing: the proposers differ");
    // Verify the headers are different
    POS_CHECK(!(header_1 == header_2), "proposer slashing: the two proposals are the same");
    // Verify the proposer is slashable
    if (objective)
      *objective = false;
    POS_CHECK(header_1.proposer_index < s.validators().size(), "proposer slashing: not a validator");
    const validator &proposer = s.validators()[header_1.proposer_index];
    POS_CHECK(proposer.is_slashable(s.current_epoch(c)), "proposer slashing: the validator cannot be slashed");
    // Verify signatures
    if (verify)
    {
      for (const signed_block_proposal *h: {&ps.signed_header_1, &ps.signed_header_2})
      {
        const std::string which = h == &ps.signed_header_1 ? "proposer slashing, first proposal: " : "proposer slashing, second proposal: ";
        lms::node votes, blocks;
        bool certain;
        if (!get_proof_keys(s, header_1.proposer_index, c.epoch_at_slot(header_1.slot), h->keys, c, votes, blocks, certain, err))
          err = which + err;
        else if (!verify_block(proposer.pubkey, blocks, s.genesis_time, header_1.slot, block_signing_root(h->message, c, s.genesis_root), h->signature, c))
          err = which + "bad signature";
        else
          continue;
        if (objective)
          *objective = certain;
        return false;
      }
    }
    return true;
  }

  bool process_proposer_slashing(state &s, const proposer_slashing &ps, const config &c, bool verify, std::string &err)
  {
    if (!check_proposer_slashing(s, ps, c, verify, err))
      return false;
    slash_validator(s, ps.signed_header_1.message.proposer_index, c);
    return true;
  }

  bool check_attester_slashing(const state &s, const attester_slashing &as, const config &c, bool verify, std::string &err, bool *objective)
  {
    if (objective)
      *objective = true;
    POS_CHECK(is_slashable_attestation_data(as.vote_1.data, as.vote_2.data), "attester slashing: the two votes do not contradict each other");
    if (objective)
      *objective = false;
    POS_CHECK(as.validator_index < s.validators().size(), "attester slashing: not a validator");
    const validator &v = s.validators()[as.validator_index];
    POS_CHECK(v.is_slashable(s.current_epoch(c)), "attester slashing: the validator cannot be slashed");
    // (the signatures last: whoever asks pays nothing for a proof that it would not take anyway)
    if (verify)
    {
      for (const signed_vote *vote: {&as.vote_1, &as.vote_2})
      {
        const std::string which = vote == &as.vote_1 ? "attester slashing, first vote: " : "attester slashing, second vote: ";
        const uint64_t epoch = vote->data.target.epoch;
        lms::node votes, blocks;
        bool certain;
        if (!get_proof_keys(s, as.validator_index, epoch, vote->keys, c, votes, blocks, certain, err))
          err = which + err;
        else if (!verify_vote(v.pubkey, votes, s.genesis_time, epoch, attestation_signing_root(vote->data, c, s.genesis_root), vote->signature, c))
          err = which + "bad signature";
        else
          continue;
        if (objective)
          *objective = certain;
        return false;
      }
    }
    return true;
  }

  bool process_attester_slashing(state &s, const attester_slashing &as, const config &c, bool verify, std::string &err)
  {
    if (!check_attester_slashing(s, as, c, verify, err))
      return false;
    slash_validator(s, as.validator_index, c);
    return true;
  }

  namespace
  {
    // What process_attestation checks of an attestation as a whole. Gives the validators that vote, in the order of
    // the signatures, and the participation flags that the votes earn in a block of this state's slot, as they stand in
    // the lists of participation.
    bool check_attestation_data(const state &s, const attestation &a, const config &c, std::string &err, std::vector<uint64_t> &attesting_indices, uint8_t &earned)
    {
      const attestation_data &data = a.data;
      const uint64_t current_epoch = s.current_epoch(c);
      POS_CHECK(data.target.epoch == s.previous_epoch(c) || data.target.epoch == current_epoch, "attestation: the target is neither the current nor the previous epoch");
      POS_CHECK(data.target.epoch == c.epoch_at_slot(data.slot), "attestation: the slot is not in the target epoch");
      POS_CHECK(data.slot + c.min_attestation_inclusion_delay <= s.slot, "attestation: included too early");

      POS_CHECK(get_attesting_indices(s, a, c, attesting_indices), "attestation: the bits do not fit the committee of the slot");

      // Participation flag indices
      bool flags[PARTICIPATION_FLAG_COUNT];
      if (!get_attestation_participation_flags(s, data, s.slot - data.slot, c, flags, err))
        return false;
      earned = 0;
      for (unsigned flag_index = 0; flag_index < PARTICIPATION_FLAG_COUNT; ++flag_index)
        if (flags[flag_index])
          earned |= (uint8_t)(1u << flag_index);
      return true;
    }

    // the flags that the validators have for the epoch of the attestation
    const std::vector<uint8_t> &get_participation(const state &s, const attestation &a, const config &c)
    {
      return a.data.target.epoch == s.current_epoch(c) ? s.current_epoch_participation : s.previous_epoch_participation;
    }
  }

  bool process_attestation(state &s, const attestation &a, const config &c, bool verify, std::string &err)
  {
    std::vector<uint64_t> attesting_indices;
    uint8_t earned;
    if (!check_attestation_data(s, a, c, err, attesting_indices, earned))
      return false;
    // (a slot for which nobody is drawn has no block, so no vote is taken in it either: there is
    // no balance that the proposer's part could go to)
    const uint64_t proposer_index = get_beacon_proposer_index(s, c);
    POS_CHECK(proposer_index < s.balances.size(), "attestation: no validator is drawn for the slot");
    // not in Ethereum: no vote without a use
    for (uint64_t index: attesting_indices)
      POS_CHECK((earned & ~get_participation(s, a, c)[index]) != 0, "attestation: a vote that earns its validator nothing");
    // Verify signatures
    if (verify)
    {
      POS_CHECK(a.signatures.size() == attesting_indices.size(), "attestation: without its signatures");
      const crypto::hash signing_root = attestation_signing_root(a.data, c, s.genesis_root);
      for (size_t i = 0; i < attesting_indices.size(); ++i)
        POS_CHECK(is_valid_vote_signature(s, attesting_indices[i], a.data.target.epoch, signing_root, a.signatures[i], c), "attestation: bad signature");
    }

    // Update epoch participation flags
    const std::shared_ptr<const epoch_committees> committees = s.committees(a.data.target.epoch, c);
    std::vector<uint8_t> &epoch_participation = a.data.target.epoch == s.current_epoch(c) ? s.current_epoch_participation : s.previous_epoch_participation;
    // (exact, as the rewards of the attesters: the base reward in units of 1 / fraction_denominator()
    // is a multiple of the proposer reward denominator)
    u128 proposer_reward_numerator = 0;
    for (uint64_t index: attesting_indices)
    {
      for (unsigned flag_index = 0; flag_index < PARTICIPATION_FLAG_COUNT; ++flag_index)
      {
        if (has_flag(earned, flag_index) && !has_flag(epoch_participation[index], flag_index))
        {
          epoch_participation[index] |= (uint8_t)(1u << flag_index);
          proposer_reward_numerator += get_base_reward_units(s, index, c) * PARTICIPATION_FLAG_WEIGHTS[flag_index];
        }
      }
    }

    // Reward proposer (for a seat that stands for more than one validator as many times as much, as the voter)
    const uint64_t proposer_reward_denominator = (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR / PROPOSER_WEIGHT;
    pay_exact_reward(s, proposer_index, per_seat(*committees, proposer_reward_numerator / proposer_reward_denominator), c);
    return true;
  }

  bool trim_attestation(const state &s, attestation &a, const config &c, bool verify)
  {
    std::vector<uint64_t> attesting_indices;
    uint8_t earned;
    std::string err;
    if (!check_attestation_data(s, a, c, err, attesting_indices, earned) || a.signatures.size() != attesting_indices.size())
      return false;
    const std::vector<uint8_t> &epoch_participation = get_participation(s, a, c);
    const crypto::hash signing_root = attestation_signing_root(a.data, c, s.genesis_root);
    bitlist bits(a.aggregation_bits.count);
    std::vector<hash_signature> signatures;
    size_t vote = 0;
    for (uint64_t bit = 0; bit < a.aggregation_bits.count; ++bit)
    {
      if (!a.aggregation_bits.get(bit))
        continue;
      const size_t i = vote++;
      if ((earned & ~epoch_participation[attesting_indices[i]]) == 0)
        continue;
      if (verify && !is_valid_vote_signature(s, attesting_indices[i], a.data.target.epoch, signing_root, a.signatures[i], c))
        continue;
      bits.set(bit);
      signatures.push_back(a.signatures[i]);
    }
    a.aggregation_bits = bits;
    a.signatures = std::move(signatures);
    return !a.signatures.empty();
  }

  bool check_voluntary_exit(const state &s, const signed_voluntary_exit &e, const config &c, bool verify, std::string &err, bool *objective)
  {
    if (objective)
      *objective = false;
    const voluntary_exit &exit = e.message;
    POS_CHECK(exit.validator_index < s.validators().size(), "exit: not a validator");
    const validator &v = s.validators()[exit.validator_index];
    const uint64_t current_epoch = s.current_epoch(c);
    // Verify the validator is active
    POS_CHECK(v.is_active(current_epoch), "exit: the validator is not active");
    // Verify exit has not been initiated
    POS_CHECK(v.exit_epoch == FAR_FUTURE_EPOCH, "exit: the validator is leaving already");
    // Exits must specify an epoch when they become valid; they are not valid before then
    POS_CHECK(current_epoch >= exit.epoch, "exit: not valid yet");
    // Verify the validator has been active long enough
    POS_CHECK(current_epoch >= v.activation_epoch + c.shard_committee_period, "exit: the validator has not been active long enough");
    // Verify signature
    if (verify && !verify_exit(v.pubkey, voluntary_exit_signing_root(exit, c, s.genesis_root), e.signature, c))
    {
      if (objective)
        *objective = true;
      err = "exit: bad signature";
      return false;
    }
    return true;
  }

  bool process_voluntary_exit(state &s, const signed_voluntary_exit &e, const config &c, bool verify, std::string &err)
  {
    if (!check_voluntary_exit(s, e, c, verify, err))
      return false;
    // Initiate exit
    initiate_validator_exit(s, e.message.validator_index, c);
    return true;
  }

  // Ethereum's block processing without the execution payload, the votes on the old chain's
  // deposits, the sync committee's signature and the requests that come from its contracts.
  bool process_block(state &s, const block_info &b, const config &c, bool verify, block_payouts *payouts, std::string &err)
  {
    POS_CHECK(b.body != NULL, "the block has no proof of stake part");
    const block_body &body = *b.body;
    try
    {
      if (!process_block_header(s, b, c, err))
        return false;
      process_withdrawals(s, c, payouts);
      // (not in Ethereum; before all that is signed with the keys)
      POS_CHECK(body.key_announcements.size() <= c.max_key_announcements, "too many key announcements");
      for (const key_announcement &a: body.key_announcements)
        if (!process_key_announcement(s, a, c, verify, err))
          return false;
      if (!process_randao(s, b, c, err))
        return false;

      // process_operations
      POS_CHECK(body.proposer_slashings.size() <= c.max_proposer_slashings, "too many proposer slashings");
      POS_CHECK(body.attester_slashings.size() <= c.max_attester_slashings, "too many attester slashings");
      POS_CHECK(body.attestations.size() <= c.max_attestations, "too many attestations");
      POS_CHECK(body.deposits.size() <= MAX_DEPOSITS_PER_BLOCK, "too many deposits");
      POS_CHECK(body.voluntary_exits.size() <= c.max_voluntary_exits, "too many exits");
      for (const proposer_slashing &ps: body.proposer_slashings)
        if (!process_proposer_slashing(s, ps, c, verify, err))
          return false;
      for (const attester_slashing &as: body.attester_slashings)
        if (!process_attester_slashing(s, as, c, verify, err))
          return false;
      for (const attestation &a: body.attestations)
        if (!process_attestation(s, a, c, verify, err))
          return false;
      // process_deposit_request: the deposit waits until its block is final and the churn lets it in
      for (const deposit &d: body.deposits)
      {
        POS_CHECK(d.amount >= c.min_deposit_amount && d.amount <= c.max_deposit_amount, "the deposit is not of an amount that the rules allow");
        pending_deposit pd;
        pd.pubkey = d.pubkey;
        pd.withdrawal = d.withdrawal;
        pd.amount = d.amount;
        pd.signature_valid = is_valid_deposit_signature(d, c);
        pd.slot = s.slot;
        s.pending_deposits.push_back(pd);
      }
      for (const signed_voluntary_exit &e: body.voluntary_exits)
        if (!process_voluntary_exit(s, e, c, verify, err))
          return false;
    }
    catch (const std::exception &e)
    {
      err = e.what();
      return false;
    }
    return true;
  }

  bool state_transition(state &s, const block_info &b, const config &c, bool verify, block_payouts *payouts, std::string &err)
  {
    // Process slots (including those with no blocks) since block
    if (!process_slots(s, b.slot, c, err))
      return false;
    // Verify signature
    if (verify)
    {
      POS_CHECK(b.body != NULL, "the block has no proof of stake part");
      POS_CHECK(b.proposer_index < s.validators().size(), "the proposer index is not a validator");
      const registered_keys *known = get_registered_keys(s, b.proposer_index, s.current_epoch(c), c);
      if (!verify_block_signature(b, s.validators()[b.proposer_index].pubkey, known, s.genesis_time, s.genesis_root, c, err))
        return false;
    }
    // Process block
    if (!process_block(s, b, c, verify, payouts, err))
      return false;
    // Verify state root
    if (verify)
      POS_CHECK(b.state_root == state_root_for_block(s), "the block's state root is not the root of the state after the block");
    return true;
  }

  std::vector<crypto::hash> get_block_history(const state &s, const config &c)
  {
    std::vector<crypto::hash> history;
    if (s.current_epoch(c) > c.epoch_at_slot(s.latest_block_slot))
    {
      block_history h = s.history;
      h.add(s.latest_block_root);
      history.push_back(h.root());
    }
    return history;
  }

  const announced_keys *get_proposers_announcement(const block_info &b, uint64_t genesis_time, const config &c)
  {
    // (the first one is the one that the state takes: a second one for the same period makes the block invalid)
    const uint64_t period = key_period(genesis_time, c.epoch_at_slot(b.slot), c);
    for (const key_announcement &a: b.body->key_announcements)
      if (a.validator_index == b.proposer_index && a.period == period)
        return &a.keys;
    return NULL;
  }

  bool verify_block_signature(const block_info &b, const validator_public_key &proposer, const registered_keys *known, uint64_t genesis_time, const crypto::hash &genesis_root,
      const config &c, std::string &err, lms::node *keys)
  {
    const uint64_t period = key_period(genesis_time, c.epoch_at_slot(b.slot), c);
    lms::node root;
    if (known)
    {
      POS_CHECK(known->validator_index == b.proposer_index && known->period == period, "the keys are not the proposer's of the block's period");
      root = known->blocks;
    }
    else
    {
      const announced_keys *own = get_proposers_announcement(b, genesis_time, c);
      POS_CHECK(own, "the chain does not know the keys that the block's proposer signs with");
      POS_CHECK(verify_announcement(proposer, period, *own, c), "the announcement of the keys that the block is signed with is not its proposer's");
      root = own->blocks;
    }
    block_proposal proposal;
    proposal.slot = b.slot;
    proposal.proposer_index = b.proposer_index;
    proposal.block_root = b.root;
    lms::node one_time_key;
    POS_CHECK(verify_block(proposer, root, genesis_time, b.slot, block_signing_root(proposal, c, genesis_root), b.signature, c, &one_time_key), "bad block signature");
    POS_CHECK(one_time_key == b.body->randao_reveal, "the block does not show the one-time key that it is signed with");
    if (keys)
      *keys = root;
    return true;
  }

  crypto::hash state_root_for_block(state &s)
  {
    const crypto::hash latest_block_root = s.latest_block_root;
    s.latest_block_root = crypto::null_hash;
    const crypto::hash root = s.root();
    s.latest_block_root = latest_block_root;
    return root;
  }

  //---------------------------------------------------------------------------
  namespace
  {
    // The registry that a list of deposits gives when each is applied at once, as at the start of
    // proof of stake. Returns the number of validators that start active.
    uint64_t apply_genesis_deposits(state &s, const std::vector<deposit> &deposits, const config &c)
    {
      pubkey_index registry(s);
      // (the tax starts with proof of stake: these deposits have not waited under it)
      for (const deposit &d: deposits)
        apply_deposit(s, registry, d.pubkey, d.withdrawal, d.amount, is_valid_deposit_signature(d, c), 0, c);
      uint64_t active = 0;
      std::vector<validator> &validators = s.validators_mut();
      for (size_t index = 0; index < validators.size(); ++index)
      {
        validator &v = validators[index];
        const uint64_t balance = s.balances[index];
        v.effective_balance = std::min(balance - balance % c.effective_balance_increment, v.max_effective_balance(c));
        if (v.effective_balance >= c.min_activation_balance)
        {
          v.activation_eligibility_epoch = GENESIS_EPOCH;
          v.activation_epoch = GENESIS_EPOCH;
          ++active;
        }
      }
      return active;
    }
  }

  uint64_t count_genesis_validators(const std::vector<deposit> &deposits, const config &c)
  {
    state s;
    return apply_genesis_deposits(s, deposits, c);
  }

  // initialize_beacon_state_from_eth1
  state initialize_state(const crypto::hash &genesis_root, uint64_t genesis_time, uint64_t genesis_supply, const std::vector<deposit> &deposits, const config &c)
  {
    state s;
    s.genesis_time = genesis_time;
    s.genesis_root = genesis_root;
    s.genesis_supply = genesis_supply;
    s.slot = GENESIS_SLOT;
    s.latest_block_root = genesis_root;
    s.latest_block_slot = GENESIS_SLOT;
    s.block_roots.assign(c.slots_per_historical_root, crypto::null_hash);
    s.randao_mixes.assign(c.epochs_per_historical_vector, genesis_root);
    s.slashings.clear();
    apply_genesis_deposits(s, deposits, c);
    // initialize_proposer_lookahead
    s.proposer_lookahead.clear();
    for (uint64_t i = 0; i <= c.min_seed_lookahead; ++i)
    {
      const std::vector<uint64_t> proposers = get_beacon_proposer_indices(s, GENESIS_EPOCH + i, c);
      s.proposer_lookahead.insert(s.proposer_lookahead.end(), proposers.begin(), proposers.end());
    }
    return s;
  }
}
