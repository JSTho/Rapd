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
#include <iterator>
#include <memory>
#include <string>
#include <utility>
#include <vector>
#include "crypto/crypto.h"
#include "crypto/hash.h"
#include "serialization/serialization.h"
#include "serialization/containers.h"
#include "serialization/crypto.h"
#include "bls.h"
#include "pos_config.h"

BLOB_SERIALIZER(pos::bls_public_key);
BLOB_SERIALIZER(pos::bls_signature);

namespace pos
{
  // The block that an epoch starts from, as the votes for finality name it.
  struct checkpoint
  {
    uint64_t epoch;
    crypto::hash root;

    checkpoint(): epoch(0), root(crypto::null_hash) {}
    checkpoint(uint64_t e, const crypto::hash &r): epoch(e), root(r) {}
    bool operator==(const checkpoint &o) const { return epoch == o.epoch && root == o.root; }
    bool operator!=(const checkpoint &o) const { return !(*this == o); }
    bool operator<(const checkpoint &o) const { return epoch != o.epoch ? epoch < o.epoch : memcmp(root.data, o.root.data, sizeof(root.data)) < 0; }

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(epoch)
      FIELD(root)
    END_SERIALIZE()
  };

  // What a validator signs once per epoch: the head of the chain as it sees it in its slot
  // (the vote of the fork choice) and the pair of checkpoints source -> target (the vote for finality).
  struct attestation_data
  {
    uint64_t slot;
    crypto::hash beacon_block_root;
    checkpoint source;
    checkpoint target;

    attestation_data(): slot(0), beacon_block_root(crypto::null_hash) {}
    bool operator==(const attestation_data &o) const { return slot == o.slot && beacon_block_root == o.beacon_block_root && source == o.source && target == o.target; }
    bool operator!=(const attestation_data &o) const { return !(*this == o); }

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(slot)
      FIELD(beacon_block_root)
      FIELD(source)
      FIELD(target)
    END_SERIALIZE()
  };

  // One bit per member of a committee, in committee order.
  struct bitlist
  {
    uint64_t count;
    std::vector<uint8_t> bytes;

    bitlist(): count(0) {}
    explicit bitlist(uint64_t n): count(n), bytes((n + 7) / 8, 0) {}
    bool get(uint64_t i) const { return i < count && ((bytes[i / 8] >> (i % 8)) & 1); }
    void set(uint64_t i) { if (i < count) bytes[i / 8] |= (uint8_t)(1u << (i % 8)); }
    uint64_t popcount() const;
    // exactly the bytes that count bits need, and no bit set beyond the last one
    bool well_formed() const;
    bool operator==(const bitlist &o) const { return count == o.count && bytes == o.bytes; }

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(count)
      if (!typename Archive<W>::is_saving() && count > MAX_VALIDATORS_PER_SLOT)
        return false;
      FIELD(bytes)
      if (!typename Archive<W>::is_saving() && !well_formed())
        return false;
    END_SERIALIZE()
  };

  // The attestations of members of one slot's committee with the same data, added up.
  struct attestation
  {
    bitlist aggregation_bits;
    attestation_data data;
    bls_signature signature;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(aggregation_bits)
      FIELD(data)
      FIELD(signature)
    END_SERIALIZE()
  };

  // The attestation of one member of a slot's committee, the form in which votes travel between
  // nodes. It names the validator, so that a node can check the signature before it does any
  // other work for the vote.
  struct single_attestation
  {
    uint64_t attester_index;
    attestation_data data;
    bls_signature signature;

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(attester_index)
      FIELD(data)
      FIELD(signature)
    END_SERIALIZE()
  };

  // The same with the validators named by their index, the form that proves a slashable vote.
  struct indexed_attestation
  {
    std::vector<uint64_t> attesting_indices;
    attestation_data data;
    bls_signature signature;

    BEGIN_SERIALIZE_OBJECT()
      // (a vote names validators of one slot, so the list can be no longer than a slot's committee)
      CONTAINER_FIELD_CAPPED(attesting_indices, MAX_VALIDATORS_PER_SLOT)
      FIELD(data)
      FIELD(signature)
    END_SERIALIZE()
  };

  struct attester_slashing
  {
    indexed_attestation attestation_1;
    indexed_attestation attestation_2;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(attestation_1)
      FIELD(attestation_2)
    END_SERIALIZE()
  };

  // What a proposer signs: the block with the given id is its block for the slot.
  struct block_proposal
  {
    uint64_t slot;
    uint64_t proposer_index;
    crypto::hash block_root;

    block_proposal(): slot(0), proposer_index(0), block_root(crypto::null_hash) {}
    bool operator==(const block_proposal &o) const { return slot == o.slot && proposer_index == o.proposer_index && block_root == o.block_root; }

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(slot)
      VARINT_FIELD(proposer_index)
      FIELD(block_root)
    END_SERIALIZE()
  };

  struct signed_block_proposal
  {
    block_proposal message;
    bls_signature signature;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(message)
      FIELD(signature)
    END_SERIALIZE()
  };

  // Two signed proposals of one validator for one slot.
  struct proposer_slashing
  {
    signed_block_proposal signed_header_1;
    signed_block_proposal signed_header_2;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(signed_header_1)
      FIELD(signed_header_2)
    END_SERIALIZE()
  };

  struct voluntary_exit
  {
    uint64_t epoch;             // not valid before this epoch
    uint64_t validator_index;

    voluntary_exit(): epoch(0), validator_index(0) {}

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(epoch)
      VARINT_FIELD(validator_index)
    END_SERIALIZE()
  };

  struct signed_voluntary_exit
  {
    voluntary_exit message;
    bls_signature signature;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(message)
      FIELD(signature)
    END_SERIALIZE()
  };

  // The standard address that a validator's balance is paid out to.
  struct withdrawal_address
  {
    crypto::public_key spend;
    crypto::public_key view;

    bool operator==(const withdrawal_address &o) const { return spend == o.spend && view == o.view; }
    bool operator!=(const withdrawal_address &o) const { return !(*this == o); }

    BEGIN_SERIALIZE_OBJECT()
      FIELD(spend)
      FIELD(view)
    END_SERIALIZE()
  };

  // What the owner of a validator key signs to prove that the key exists and that the stake is
  // to be paid out to this address.
  struct deposit_message
  {
    bls_public_key pubkey;
    withdrawal_address withdrawal;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(pubkey)
      FIELD(withdrawal)
    END_SERIALIZE()
  };

  // Coins sent to the stake address by a transaction of the block.
  struct deposit
  {
    bls_public_key pubkey;
    withdrawal_address withdrawal;
    uint64_t amount;
    bls_signature signature;

    deposit(): amount(0) {}
    bool operator==(const deposit &o) const { return pubkey == o.pubkey && withdrawal == o.withdrawal && amount == o.amount && signature == o.signature; }
    bool operator!=(const deposit &o) const { return !(*this == o); }

    BEGIN_SERIALIZE_OBJECT()
      FIELD(pubkey)
      FIELD(withdrawal)
      VARINT_FIELD(amount)
      FIELD(signature)
    END_SERIALIZE()
  };

  struct pending_deposit
  {
    bls_public_key pubkey;
    withdrawal_address withdrawal;
    uint64_t amount;
    bls_signature signature;
    uint64_t slot;

    pending_deposit(): amount(0), slot(0) {}

    BEGIN_SERIALIZE_OBJECT()
      FIELD(pubkey)
      FIELD(withdrawal)
      VARINT_FIELD(amount)
      FIELD(signature)
      VARINT_FIELD(slot)
    END_SERIALIZE()
  };

  // Coins that leave a validator's balance in a block: an output of the block's miner transaction.
  struct withdrawal
  {
    uint64_t index;
    uint64_t validator_index;
    withdrawal_address address;
    uint64_t amount;

    withdrawal(): index(0), validator_index(0), amount(0) {}
    bool operator==(const withdrawal &o) const { return index == o.index && validator_index == o.validator_index && address == o.address && amount == o.amount; }

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(index)
      VARINT_FIELD(validator_index)
      FIELD(address)
      VARINT_FIELD(amount)
    END_SERIALIZE()
  };

  // What the miner transaction of a block has to pay out: the state names all of it.
  struct block_payouts
  {
    std::vector<withdrawal> withdrawals;      // from the balances of validators, to their withdrawal addresses
    // The network tax that the coins at stake have paid (state_core::stake_tax), to the mother wallet: one more
    // output after the withdrawals. 0: none in this block.
    uint64_t stake_tax;

    block_payouts(): stake_tax(0) {}
    bool operator==(const block_payouts &o) const { return withdrawals == o.withdrawals && stake_tax == o.stake_tax; }
    uint64_t total() const
    {
      uint64_t sum = stake_tax;
      for (const withdrawal &w: withdrawals)
        sum += w.amount;
      return sum;
    }
  };

  struct validator
  {
    bls_public_key pubkey;
    withdrawal_address withdrawal;
    // The staked amount: the sum of the validator's deposits, capped at the largest stake that one
    // validator can have. The effective balance never rises above it and what the balance holds
    // above it is paid out, so rewards do not earn rewards. A validator whose staked amount is a
    // full stake takes its turn to become active (the balance is less by then: it pays the
    // network tax).
    uint64_t staked;
    uint64_t effective_balance;
    bool slashed;
    uint64_t activation_eligibility_epoch;
    uint64_t activation_epoch;
    uint64_t exit_epoch;
    uint64_t withdrawable_epoch;

    validator(): staked(0), effective_balance(0), slashed(false), activation_eligibility_epoch(FAR_FUTURE_EPOCH),
      activation_epoch(FAR_FUTURE_EPOCH), exit_epoch(FAR_FUTURE_EPOCH), withdrawable_epoch(FAR_FUTURE_EPOCH) {}

    bool is_active(uint64_t epoch) const { return activation_epoch <= epoch && epoch < exit_epoch; }
    bool is_slashable(uint64_t epoch) const { return !slashed && activation_epoch <= epoch && epoch < withdrawable_epoch; }
    // the staked amount in whole balance increments (Ethereum: get_max_effective_balance)
    uint64_t max_effective_balance(const config &c) const { return staked - staked % c.effective_balance_increment; }

    BEGIN_SERIALIZE_OBJECT()
      FIELD(pubkey)
      FIELD(withdrawal)
      VARINT_FIELD(staked)
      VARINT_FIELD(effective_balance)
      FIELD(slashed)
      VARINT_FIELD(activation_eligibility_epoch)
      VARINT_FIELD(activation_epoch)
      VARINT_FIELD(exit_epoch)
      VARINT_FIELD(withdrawable_epoch)
    END_SERIALIZE()
  };

  // The proof of stake part of a block (Ethereum: the beacon block body).
  struct block_body
  {
    bls_signature randao_reveal;
    std::vector<proposer_slashing> proposer_slashings;
    std::vector<attester_slashing> attester_slashings;
    std::vector<attestation> attestations;
    std::vector<deposit> deposits;
    std::vector<signed_voluntary_exit> voluntary_exits;

    block_body() { memset(randao_reveal.data, 0, sizeof(randao_reveal.data)); }

    BEGIN_SERIALIZE_OBJECT()
      FIELD(randao_reveal)
      CONTAINER_FIELD_CAPPED(proposer_slashings, MAX_OPERATIONS_PER_BLOCK)
      CONTAINER_FIELD_CAPPED(attester_slashings, MAX_OPERATIONS_PER_BLOCK)
      CONTAINER_FIELD_CAPPED(attestations, MAX_OPERATIONS_PER_BLOCK)
      CONTAINER_FIELD_CAPPED(deposits, MAX_DEPOSITS_PER_BLOCK)
      CONTAINER_FIELD_CAPPED(voluntary_exits, MAX_OPERATIONS_PER_BLOCK)
    END_SERIALIZE()
  };

  // A block as the state transition sees it.
  struct block_info
  {
    uint64_t slot;
    uint64_t proposer_index;
    crypto::hash parent_root;
    crypto::hash root;            // the block id
    crypto::hash state_root;
    const block_body *body;
    bls_signature signature;

    block_info(): slot(0), proposer_index(0), parent_root(crypto::null_hash), root(crypto::null_hash), state_root(crypto::null_hash), body(NULL) {}
  };

  // A vector that is shared between copies until one of them changes it. The validator registry
  // is most of a state and changes rarely, while a node keeps a state for every block that is not
  // final yet.
  template<typename T>
  class cow_vector
  {
  public:
    cow_vector(): m_data(std::make_shared<std::vector<T>>()) {}
    const std::vector<T> &get() const { return *m_data; }
    std::vector<T> &mut()
    {
      if (m_data.use_count() != 1)
        m_data = std::make_shared<std::vector<T>>(*m_data);
      return *m_data;
    }
    size_t size() const { return m_data->size(); }
    const T &operator[](size_t i) const { return (*m_data)[i]; }

  private:
    std::shared_ptr<std::vector<T>> m_data;
  };

  // A queue whose copies share their entries. The deposits that wait to be taken in are part of
  // every state, a node keeps a state for every block that is not final yet, and anybody can
  // make the queue long with small deposits: a copy must not cost what the queue holds. The
  // entries are kept in blocks of SHARED_QUEUE_BLOCK; a block that more than one queue refers to
  // is never changed, so a copy is as many pointers as there are blocks.
  const size_t SHARED_QUEUE_BLOCK = 128;

  template<typename T>
  class shared_queue
  {
  public:
    class const_iterator
    {
    public:
      typedef std::forward_iterator_tag iterator_category;
      typedef T value_type;
      typedef std::ptrdiff_t difference_type;
      typedef const T *pointer;
      typedef const T &reference;

      const_iterator(): m_queue(NULL), m_block(0), m_offset(0) {}
      const T &operator*() const { return (*m_queue->m_blocks[m_block])[m_offset]; }
      const T *operator->() const { return &**this; }
      const_iterator &operator++()
      {
        if (++m_offset >= m_queue->m_blocks[m_block]->size())
        {
          ++m_block;
          m_offset = 0;
        }
        return *this;
      }
      const_iterator operator++(int) { const_iterator i = *this; ++*this; return i; }
      bool operator==(const const_iterator &o) const { return m_queue == o.m_queue && m_block == o.m_block && m_offset == o.m_offset; }
      bool operator!=(const const_iterator &o) const { return !(*this == o); }

    private:
      friend class shared_queue;
      const_iterator(const shared_queue *q, size_t block, size_t offset): m_queue(q), m_block(block), m_offset(offset) {}
      const shared_queue *m_queue;
      size_t m_block;
      size_t m_offset;
    };

    shared_queue(): m_first(0), m_size(0) {}
    shared_queue(const shared_queue &) = default;
    shared_queue &operator=(const shared_queue &) = default;
    // (a queue that was moved from is an empty queue)
    shared_queue(shared_queue &&o) noexcept: m_blocks(std::move(o.m_blocks)), m_first(o.m_first), m_size(o.m_size) { o.clear(); }
    shared_queue &operator=(shared_queue &&o) noexcept
    {
      if (this != &o)
      {
        m_blocks = std::move(o.m_blocks);
        m_first = o.m_first;
        m_size = o.m_size;
        o.clear();
      }
      return *this;
    }

    size_t size() const { return m_size; }
    bool empty() const { return m_size == 0; }
    // how many blocks of entries the queue refers to: what a copy of it costs
    size_t block_count() const { return m_blocks.size(); }
    const_iterator begin() const { return m_size == 0 ? end() : const_iterator(this, 0, m_first); }
    const_iterator end() const { return const_iterator(this, m_blocks.size(), 0); }

    const T &operator[](size_t i) const
    {
      i += m_first;
      size_t block = 0;
      while (i >= m_blocks[block]->size())
        i -= m_blocks[block++]->size();
      return (*m_blocks[block])[i];
    }

    void clear()
    {
      m_blocks.clear();
      m_first = 0;
      m_size = 0;
    }

    void push_back(const T &v)
    {
      if (m_blocks.empty() || m_blocks.back()->size() >= SHARED_QUEUE_BLOCK)
      {
        m_blocks.push_back(std::make_shared<std::vector<T>>());
        m_blocks.back()->reserve(SHARED_QUEUE_BLOCK);
      }
      else if (m_blocks.back().use_count() != 1)
      {
        // another queue refers to the last block as it is: this queue goes on with a copy of it
        std::shared_ptr<std::vector<T>> copy = std::make_shared<std::vector<T>>();
        copy->reserve(SHARED_QUEUE_BLOCK);
        copy->assign(m_blocks.back()->begin(), m_blocks.back()->end());
        m_blocks.back() = std::move(copy);
      }
      m_blocks.back()->push_back(v);
      ++m_size;
    }

    // takes the first n entries out (all of them if there are no more than n)
    void pop_front(size_t n)
    {
      if (n >= m_size)
      {
        clear();
        return;
      }
      m_size -= n;
      m_first += n;
      size_t gone = 0;
      while (m_first >= m_blocks[gone]->size())
        m_first -= m_blocks[gone++]->size();
      m_blocks.erase(m_blocks.begin(), m_blocks.begin() + gone);
    }

    std::vector<T> to_vector() const { return std::vector<T>(begin(), end()); }

  private:
    friend class const_iterator;
    // every block but the last holds SHARED_QUEUE_BLOCK entries, none is empty, and the first
    // m_first entries of the first block are not part of the queue any more
    std::vector<std::shared_ptr<std::vector<T>>> m_blocks;
    size_t m_first;
    size_t m_size;
  };
}

// A shared queue is stored like a vector of its entries.
template <template <bool> class Archive, typename T>
bool do_serialize(Archive<false> &ar, pos::shared_queue<T> &q)
{
  size_t cnt;
  ar.begin_array(cnt);
  if (!ar.good())
    return false;
  q.clear();
  // very basic sanity check, as for the other containers: every entry takes at least a byte
  if (ar.remaining_bytes() < cnt)
  {
    ar.set_fail();
    return false;
  }
  for (size_t i = 0; i < cnt; ++i)
  {
    if (i > 0)
      ar.delimit_array();
    T e;
    if (!::serialization::detail::serialize_container_element(ar, e) || !ar.good())
      return false;
    q.push_back(e);
  }
  ar.end_array();
  return ar.good();
}

template <template <bool> class Archive, typename T>
bool do_serialize(Archive<true> &ar, pos::shared_queue<T> &q)
{
  size_t cnt = q.size();
  ar.begin_array(cnt);
  bool first = true;
  for (const T &e: q)
  {
    if (!ar.good())
      return false;
    if (!first)
      ar.delimit_array();
    first = false;
    if (!::serialization::detail::serialize_container_element(ar, const_cast<T&>(e)) || !ar.good())
      return false;
  }
  ar.end_array();
  return ar.good();
}
