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
#include <memory>
#include <string>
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

  // The same with the validators named by their index, the form that proves a slashable vote.
  struct indexed_attestation
  {
    std::vector<uint64_t> attesting_indices;
    attestation_data data;
    bls_signature signature;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(attesting_indices)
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

  struct validator
  {
    bls_public_key pubkey;
    withdrawal_address withdrawal;
    // The staked amount: the sum of the validator's deposits, capped at the largest stake that one
    // validator can have. The effective balance never rises above it and what the balance holds
    // above it is paid out, so rewards do not earn rewards.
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
      FIELD(proposer_slashings)
      FIELD(attester_slashings)
      FIELD(attestations)
      FIELD(deposits)
      FIELD(voluntary_exits)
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
}
