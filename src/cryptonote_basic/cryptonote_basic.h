// Copyright (c) 2018 X-CASH Project, Derived from 2014-2018, The Monero Project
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
// 
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#pragma once

#include <boost/variant.hpp>
#include <boost/functional/hash/hash.hpp>
#include <vector>
#include <cstring>  // memcmp
#include <sstream>
#include <atomic>
#include "serialization/variant.h"
#include "serialization/containers.h"
#include "serialization/binary_archive.h"
#include "serialization/json_archive.h"
#include "serialization/debug_archive.h"
#include "serialization/crypto.h"
#include "serialization/keyvalue_serialization.h" // eepe named serialization
#include "cryptonote_config.h"
#include "crypto/crypto.h"
#include "crypto/hash.h"
#include "pos/pos_types.h"
#include "tx_extra.h"
#include "ringct/rctTypes.h"
#include "device/device.hpp"

namespace cryptonote
{
  typedef std::vector<crypto::signature> ring_signature;

  // These are guaranteed ceilings for the entire chain. Some fork rules may limit some further.
  // Upstream derives them from its 1 MB CRYPTONOTE_MAX_TX_SIZE. Rapidly sets CRYPTONOTE_MAX_TX_SIZE to 1e9,
  // which would bound nothing, so they are derived from 4 MB instead (the key offset ceiling of 125000
  // used since the first round of fixes): each input, output and ring member takes at least 32 bytes,
  // and a block cannot hold a 4 MB tx unless the block size median grows past 2 MB.
  constexpr size_t TX_PARSE_SIZE_CEILING       = 4000000;
  constexpr size_t COINBASE_VIN_COUNT          = 1;
  constexpr size_t MAX_VIN_COUNT               = TX_PARSE_SIZE_CEILING / sizeof(crypto::key_image);
  constexpr size_t MAX_NON_COINBASE_VOUT_COUNT = TX_PARSE_SIZE_CEILING / sizeof(crypto::public_key);
  constexpr size_t MAX_COINBASE_VOUT_COUNT     = /*LEVIN_DEFAULT_MAX_PACKET_SIZE=*/100000000 / sizeof(crypto::public_key);
  constexpr size_t MAX_TOTAL_KEY_OFFSETS       = TX_PARSE_SIZE_CEILING / sizeof(crypto::public_key);


  /* outputs */

  struct txout_to_script
  {
    std::vector<crypto::public_key> keys;
    std::vector<uint8_t> script;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(keys)
      FIELD(script)
    END_SERIALIZE()
  };

  struct txout_to_scripthash
  {
    crypto::hash hash;
  };

  struct txout_to_key
  {
    txout_to_key(): key() { }
    txout_to_key(const crypto::public_key &_key) : key(_key) { }
    crypto::public_key key;
  };


  /* inputs */

  struct txin_gen
  {
    size_t height;

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(height)
    END_SERIALIZE()
  };

  struct txin_to_script
  {
    crypto::hash prev;
    size_t prevout;
    std::vector<uint8_t> sigset;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(prev)
      VARINT_FIELD(prevout)
      FIELD(sigset)
    END_SERIALIZE()
  };

  struct txin_to_scripthash
  {
    crypto::hash prev;
    size_t prevout;
    txout_to_script script;
    std::vector<uint8_t> sigset;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(prev)
      VARINT_FIELD(prevout)
      FIELD(script)
      FIELD(sigset)
    END_SERIALIZE()
  };

  struct txin_to_key
  {
    uint64_t amount;
    std::vector<uint64_t> key_offsets;
    crypto::key_image k_image;      // double spending protection

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(amount)
      CONTAINER_FIELD_CAPPED(key_offsets, MAX_TOTAL_KEY_OFFSETS)
      FIELD(k_image)
    END_SERIALIZE()
  };


  typedef boost::variant<txin_gen, txin_to_script, txin_to_scripthash, txin_to_key> txin_v;

  typedef boost::variant<txout_to_script, txout_to_scripthash, txout_to_key> txout_target_v;

  struct tx_out
  {
    uint64_t amount;
    txout_target_v target;

    BEGIN_SERIALIZE_OBJECT()
      VARINT_FIELD(amount)
      FIELD(target)
    END_SERIALIZE()


  };

  class transaction_prefix
  {

  public:
    // tx information
    size_t   version;
    uint64_t unlock_time;  //number of block (or time), used as a limitation like: spend this tx not early then block/time

    std::vector<txin_v> vin;
    std::vector<tx_out> vout;
    //extra
    std::vector<uint8_t> extra;

    BEGIN_SERIALIZE()
      VARINT_FIELD(version)
      if((version == 0 || CURRENT_TRANSACTION_VERSION < version)) return false;
      VARINT_FIELD(unlock_time)
      if (!serialize_vin_vout(ar))
        return false;
      FIELD(extra)
    END_SERIALIZE()

    //-----------------------------------------------------------------------
    bool is_coinbase() const
    {
      if (vin.size() != COINBASE_VIN_COUNT)
        return false;

      if (vin[0].type() != typeid(txin_gen))
        return false;

      return true;
    }
    //-----------------------------------------------------------------------
  private:
    template<template <bool> class Archive>
    bool serialize_vin_vout(Archive<true> &ar)
    {
      // Serializing...
      FIELD(vin)
      FIELD(vout)
      return true;
    }

    template<template <bool> class Archive>
    bool serialize_vin_vout(Archive<false> &ar)
    {
      // De-serializing...
      // vin
      ar.tag("vin");
      if (!deserialize_vin(ar))
      {
        ar.set_fail();
        return false;
      }

      // vout
      const size_t max_vout_count = (is_coinbase() || vin.empty()) ? MAX_COINBASE_VOUT_COUNT : MAX_NON_COINBASE_VOUT_COUNT;
      CONTAINER_FIELD_CAPPED(vout, max_vout_count)
      return true;
    }

    // Do some validation on vin before doing allocations and reading the archive:
    // 1. Can't exceed MAX_VIN_COUNT.
    // 2. If coinbase, only 1 txin_gen.
    // 3. If not coinbase: type txin_to_key (see check_inputs_types_supported).
    // 4. If not coinbase: key offsets don't exceed max allowed for whole tx.
    // Note: can't enforce non-empty because wallets may store empty vin.
    template<template <bool> class Archive>
    bool deserialize_vin(Archive<false> &ar)
    {
      auto &v = vin;
      size_t cnt = 0;
      ar.begin_array(cnt);
      if (!ar.good())
        return false;
      v.clear();

      if (ar.remaining_bytes() < cnt)
        return false;

      // 1. Can't exceed MAX_VIN_COUNT.
      if (cnt > MAX_VIN_COUNT)
        return false;

      ::serialization::detail::do_reserve(v, cnt, ar.remaining_bytes());

      size_t total_key_offsets = 0;
      for (size_t i = 0; i < cnt; ++i) {
        if (i > 0)
          ar.delimit_array();
        v.emplace_back();
        if (!::serialization::detail::serialize_container_element(ar, v.back()))
          return false;
        if (!ar.good())
          return false;

        // 2. If coinbase, only 1 txin_gen.
        const txin_v &in = v.back();
        const bool coinbase = i == 0 && in.type() == typeid(txin_gen);
        if (coinbase && cnt > COINBASE_VIN_COUNT)
          return false;
        if (coinbase)
          break;

        // 3. If not coinbase: type txin_to_key (see check_inputs_types_supported).
        if (in.type() != typeid(txin_to_key))
          return false;

        // 4. If not coinbase: key offsets don't exceed max allowed for whole tx.
        const size_t next_total_key_offsets = total_key_offsets + boost::get<txin_to_key>(in).key_offsets.size();
        if (next_total_key_offsets < total_key_offsets)
          return false; // overflow
        if (next_total_key_offsets >= MAX_TOTAL_KEY_OFFSETS)
          return false;
        total_key_offsets = next_total_key_offsets;
      }
      ar.end_array();
      v.shrink_to_fit();

      return ar.good();
    }

  public:
    transaction_prefix(){ set_null(); }
    void set_null()
    {
      version = 1;
      unlock_time = 0;
      vin.clear();
      vout.clear();
      extra.clear();
    }
  };

  class transaction: public transaction_prefix
  {
  private:
    // hash cash
    mutable std::atomic<bool> hash_valid;
    mutable std::atomic<bool> prunable_hash_valid;
    mutable std::atomic<bool> blob_size_valid;

  public:
    std::vector<std::vector<crypto::signature> > signatures; //count signatures  always the same as inputs count
    rct::rctSig rct_signatures;

    // hash cash
    mutable crypto::hash hash;
    mutable crypto::hash prunable_hash;
    mutable size_t blob_size;

    bool pruned;  // the signatures and proofs are not here (serialize_base() has read it): of them only prunable_hash may be known

    transaction();
    transaction(const transaction &t);
    transaction(transaction &&t);
    transaction &operator=(const transaction &t);
    transaction &operator=(transaction &&t);
    ~transaction() = default;
    void set_null();
    void invalidate_hashes();
    bool is_hash_valid() const { return hash_valid.load(std::memory_order_acquire); }
    void set_hash_valid(bool v) const { hash_valid.store(v,std::memory_order_release); }
    bool is_blob_size_valid() const { return blob_size_valid.load(std::memory_order_acquire); }
    void set_blob_size_valid(bool v) const { blob_size_valid.store(v,std::memory_order_release); }
    bool is_prunable_hash_valid() const { return prunable_hash_valid.load(std::memory_order_acquire); }
    void set_prunable_hash_valid(bool v) const { prunable_hash_valid.store(v,std::memory_order_release); }
    void set_hash(const crypto::hash &h) { hash = h; set_hash_valid(true); }
    void set_prunable_hash(const crypto::hash &h) const { prunable_hash = h; set_prunable_hash_valid(true); }
    void set_blob_size(size_t sz) { blob_size = sz; set_blob_size_valid(true); }

    BEGIN_SERIALIZE_OBJECT()
      if (!typename Archive<W>::is_saving())
      {
        set_hash_valid(false);
        set_prunable_hash_valid(false);
        set_blob_size_valid(false);
        pruned = false;
      }

      FIELDS(*static_cast<transaction_prefix *>(this))

      if (version == 1)
      {
        ar.tag("signatures");
        ar.begin_array();
        PREPARE_CUSTOM_VECTOR_SERIALIZATION(vin.size(), signatures, 0);
        bool signatures_not_expected = signatures.empty();
        if (!signatures_not_expected && vin.size() != signatures.size())
          return false;

        if (!pruned) for (size_t i = 0; i < vin.size(); ++i)
        {
          size_t signature_size = get_signature_size(vin[i]);
          if (signatures_not_expected)
          {
            if (0 == signature_size)
              continue;
            else
              return false;
          }

          PREPARE_CUSTOM_VECTOR_SERIALIZATION(signature_size, signatures[i], sizeof(crypto::signature));
          if (signature_size != signatures[i].size())
            return false;

          FIELDS(signatures[i]);

          if (vin.size() - i > 1)
            ar.delimit_array();
        }
        ar.end_array();
      }
      else
      {
        ar.tag("rct_signatures");
        if (!vin.empty())
        {
          ar.begin_object();
          bool r = rct_signatures.serialize_rctsig_base(ar, vin.size(), vout.size());
          if (!r || !ar.good()) return false;
          ar.end_object();
          if (!pruned && rct_signatures.type != rct::RCTTypeNull)
          {
            ar.tag("rctsig_prunable");
            ar.begin_object();
            r = rct_signatures.p.serialize_rctsig_prunable(ar, rct_signatures.type, vin.size(), vout.size(),
                vin.size() > 0 && vin[0].type() == typeid(txin_to_key) ? boost::get<txin_to_key>(vin[0]).key_offsets.size() - 1 : 0);
            if (!r || !ar.good()) return false;
            ar.end_object();
          }
        }
      }
    END_SERIALIZE()

    template<bool W, template <bool> class Archive>
    bool serialize_base(Archive<W> &ar)
    {
      FIELDS(*static_cast<transaction_prefix *>(this))

      if (version == 1)
      {
      }
      else
      {
        ar.tag("rct_signatures");
        if (!vin.empty())
        {
          ar.begin_object();
          bool r = rct_signatures.serialize_rctsig_base(ar, vin.size(), vout.size());
          if (!r || !ar.good()) return false;
          ar.end_object();
        }
      }
      if (!typename Archive<W>::is_saving())
        pruned = true;
      return ar.good();
    }

  private:
    static size_t get_signature_size(const txin_v& tx_in);
  };

  inline transaction::transaction(const transaction &t):
    transaction_prefix(t),
    hash_valid(t.is_hash_valid()),
    prunable_hash_valid(t.is_prunable_hash_valid()),
    blob_size_valid(t.is_blob_size_valid()),
    signatures(t.signatures),
    rct_signatures(t.rct_signatures),
    hash(t.hash),
    prunable_hash(t.prunable_hash),
    blob_size(t.blob_size),
    pruned(t.pruned)
  {}

  inline transaction::transaction(transaction &&t):
    transaction_prefix(std::move(t)),
    hash_valid(t.is_hash_valid()),
    prunable_hash_valid(t.is_prunable_hash_valid()),
    blob_size_valid(t.is_blob_size_valid()),
    signatures(std::move(t.signatures)),
    rct_signatures(std::move(t.rct_signatures)),
    hash(std::move(t.hash)),
    prunable_hash(std::move(t.prunable_hash)),
    blob_size(std::move(t.blob_size)),
    pruned(t.pruned)
  {
    t.set_null();
  }

  inline transaction &transaction::operator=(const transaction &t)
  {
    if (this == std::addressof(t))
      return *this;

    transaction_prefix::operator=(t);

    set_hash_valid(t.is_hash_valid());
    set_prunable_hash_valid(t.is_prunable_hash_valid());
    set_blob_size_valid(t.is_blob_size_valid());
    signatures = t.signatures;
    rct_signatures = t.rct_signatures;
    hash = t.hash;
    prunable_hash = t.prunable_hash;
    blob_size = t.blob_size;
    pruned = t.pruned;
    return *this;
  }

  inline transaction &transaction::operator=(transaction &&t)
  {
    if (this == std::addressof(t))
      return *this;

    transaction_prefix::operator=(std::move(t));

    set_hash_valid(t.is_hash_valid());
    set_prunable_hash_valid(t.is_prunable_hash_valid());
    set_blob_size_valid(t.is_blob_size_valid());
    signatures = std::move(t.signatures);
    rct_signatures = std::move(t.rct_signatures);
    hash = std::move(t.hash);
    prunable_hash = std::move(t.prunable_hash);
    blob_size = std::move(t.blob_size);
    pruned = t.pruned;

    t.set_null();
    return *this;
  }

  inline
  transaction::transaction():
    transaction_prefix(),
    hash_valid(false),
    prunable_hash_valid(false),
    blob_size_valid(false),
    signatures(),
    rct_signatures{},
    hash{},
    prunable_hash{},
    blob_size(0),
    pruned(false)
  {
    // set_null() incurs atomic fence penalties
  }

  inline
  void transaction::set_null()
  {
    transaction_prefix::set_null();
    signatures.clear();
    rct_signatures = rct::rctSig{};
    set_hash_valid(false);
    set_prunable_hash_valid(false);
    set_blob_size_valid(false);
    pruned = false;
  }

  inline
  void transaction::invalidate_hashes()
  {
    set_hash_valid(false);
    set_prunable_hash_valid(false);
    set_blob_size_valid(false);
  }

  inline
  size_t transaction::get_signature_size(const txin_v& tx_in)
  {
    struct txin_signature_size_visitor : public boost::static_visitor<size_t>
    {
      size_t operator()(const txin_gen& txin) const{return 0;}
      size_t operator()(const txin_to_script& txin) const{return 0;}
      size_t operator()(const txin_to_scripthash& txin) const{return 0;}
      size_t operator()(const txin_to_key& txin) const {return txin.key_offsets.size();}
    };

    return boost::apply_visitor(txin_signature_size_visitor(), tx_in);
  }



  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  struct block_header
  {
    uint8_t major_version;
    uint8_t minor_version;  // now used as a voting mechanism, rather than how this particular block is built
    uint64_t timestamp;
    crypto::hash  prev_id;
    uint32_t nonce;

    // Proof of stake, from major version HF_VERSION_ETH_POS on (not present in older blocks).
    // These fields are part of the block id.
    uint64_t pos_slot;                // the block's place in time: timestamp = start of proof of stake + slot * slot length
    uint64_t pos_proposer_index;      // the validator that was drawn for the slot
    crypto::hash pos_state_root;      // the root of the validators' state after this block (pos::state_root_for_block)
    uint64_t pos_txs_weight;          // what the block's transactions weigh together (without the miner transaction)
    uint64_t pos_free_weight;         // the free part of the block after this one, in millionths of a byte (pos::next_free_weight)
    // In the first block of every epoch: one hash over the ids of all blocks before it (pos::block_history). Else nothing.
    std::vector<crypto::hash> pos_history;
    pos::block_body pos_body;         // the proposer's RANDAO part, keys, votes, proofs of offences, deposits, exits
    // The hash of the signatures in the body (pos::signatures_hash), which are no part of the block id themselves. It is there
    // if the body has anything that is signed.
    crypto::hash pos_signatures_hash;

    block_header(): major_version(0), minor_version(0), timestamp(0), prev_id(), nonce(0), pos_slot(0), pos_proposer_index(0),
      pos_state_root(), pos_txs_weight(0), pos_free_weight(0), pos_signatures_hash() {}

    BEGIN_SERIALIZE()
      VARINT_FIELD(major_version)
      VARINT_FIELD(minor_version)
      VARINT_FIELD(timestamp)
      FIELD(prev_id)
      FIELD(nonce)
      if (major_version >= HF_VERSION_ETH_POS)
      {
        VARINT_FIELD(pos_slot)
        VARINT_FIELD(pos_proposer_index)
        FIELD(pos_state_root)
        VARINT_FIELD(pos_txs_weight)
        VARINT_FIELD(pos_free_weight)
        CONTAINER_FIELD_CAPPED(pos_history, 1)
        FIELD(pos_body)
        if (pos_body.has_signed_parts())
          FIELD(pos_signatures_hash)
        else if (!typename Archive<W>::is_saving())
          pos_signatures_hash = crypto::null_hash;
      }
    END_SERIALIZE()
  };

  struct block: public block_header
  {
  private:
    // hash cash
    mutable std::atomic<bool> hash_valid;

  public:
    block(): block_header(), hash_valid(false) {}

    block(const block &b):
      block_header(b),
      hash_valid(b.is_hash_valid()),
      miner_tx(b.miner_tx),
      tx_hashes(b.tx_hashes),
      pos_signature(b.pos_signature),
      hash(b.hash)
    {}
    block(block &&b):
      block_header(std::move(b)),
      hash_valid(b.is_hash_valid()),
      miner_tx(std::move(b.miner_tx)),
      tx_hashes(std::move(b.tx_hashes)),
      pos_signature(std::move(b.pos_signature)),
      hash(std::move(b.hash))
    {
      b.miner_tx.set_null();
      b.tx_hashes.clear();
    }
    block &operator=(const block &b)
    {
      if(this != std::addressof(b))
      {
        block_header::operator=(b);
        hash_valid = b.is_hash_valid();
        miner_tx = b.miner_tx;
        tx_hashes = b.tx_hashes;
        pos_signature = b.pos_signature;
        hash = b.hash;
      }
      return *this;
    }
    block &operator=(block &&b)
    {
      if (this != std::addressof(b))
      {
        block_header::operator=(std::move(b));
        hash_valid = b.is_hash_valid();
        miner_tx = std::move(b.miner_tx);
        tx_hashes = std::move(b.tx_hashes);
        pos_signature = std::move(b.pos_signature);
        hash = std::move(b.hash);
        b.miner_tx.set_null();
        b.tx_hashes.clear();
      }
      return *this;
    }
    void invalidate_hashes() { set_hash_valid(false); }
    bool is_hash_valid() const { return hash_valid.load(std::memory_order_acquire); }
    void set_hash_valid(bool v) const { hash_valid.store(v,std::memory_order_release); }

    transaction miner_tx;
    std::vector<crypto::hash> tx_hashes;
    // Proof of stake blocks: the proposer's signature over slot, proposer and block id, made with its
    // one-time key of the slot. The block id does not cover it. Empty: this is an old block without its
    // signatures (this one and those in the body).
    pos::hash_signature pos_signature;

    // hash cash
    mutable crypto::hash hash;

    BEGIN_SERIALIZE_OBJECT()
      if (!typename Archive<W>::is_saving())
        set_hash_valid(false);

      FIELDS(*static_cast<block_header *>(this))
      FIELD(miner_tx)
      FIELD(tx_hashes)
      if (major_version >= HF_VERSION_ETH_POS)
      {
        FIELD(pos_signature)
        if (!pos_signature.data.empty())
        {
          ar.tag("pos_signatures");
          if (!pos::serialize_signatures(ar, pos_body))
            return false;
        }
      }
    END_SERIALIZE()
  };


  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  struct account_public_address
  {
    crypto::public_key m_spend_public_key;
    crypto::public_key m_view_public_key;

    BEGIN_SERIALIZE_OBJECT()
      FIELD(m_spend_public_key)
      FIELD(m_view_public_key)
    END_SERIALIZE()

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE_VAL_POD_AS_BLOB_FORCE(m_spend_public_key)
      KV_SERIALIZE_VAL_POD_AS_BLOB_FORCE(m_view_public_key)
    END_KV_SERIALIZE_MAP()

    bool operator==(const account_public_address& rhs) const
    {
      return m_spend_public_key == rhs.m_spend_public_key &&
             m_view_public_key == rhs.m_view_public_key;
    }

    bool operator!=(const account_public_address& rhs) const
    {
      return !(*this == rhs);
    }
  };

  struct keypair
  {
    crypto::public_key pub;
    crypto::secret_key sec;

    static inline keypair generate(hw::device &hwdev)
    {
      keypair k;
      hwdev.generate_keys(k.pub, k.sec);
      return k;
    }
  };
  //---------------------------------------------------------------

}

namespace std {
  template <>
  struct hash<cryptonote::account_public_address>
  {
    std::size_t operator()(const cryptonote::account_public_address& addr) const
    {
      // https://stackoverflow.com/a/17017281
      size_t res = 17;
      res = res * 31 + hash<crypto::public_key>()(addr.m_spend_public_key);
      res = res * 31 + hash<crypto::public_key>()(addr.m_view_public_key);
      return res;
    }
  };
}

BLOB_SERIALIZER(cryptonote::txout_to_key);
BLOB_SERIALIZER(cryptonote::txout_to_scripthash);

VARIANT_TAG(binary_archive, cryptonote::txin_gen, 0xff);
VARIANT_TAG(binary_archive, cryptonote::txin_to_script, 0x0);
VARIANT_TAG(binary_archive, cryptonote::txin_to_scripthash, 0x1);
VARIANT_TAG(binary_archive, cryptonote::txin_to_key, 0x2);
VARIANT_TAG(binary_archive, cryptonote::txout_to_script, 0x0);
VARIANT_TAG(binary_archive, cryptonote::txout_to_scripthash, 0x1);
VARIANT_TAG(binary_archive, cryptonote::txout_to_key, 0x2);
VARIANT_TAG(binary_archive, cryptonote::transaction, 0xcc);
VARIANT_TAG(binary_archive, cryptonote::block, 0xbb);

VARIANT_TAG(json_archive, cryptonote::txin_gen, "gen");
VARIANT_TAG(json_archive, cryptonote::txin_to_script, "script");
VARIANT_TAG(json_archive, cryptonote::txin_to_scripthash, "scripthash");
VARIANT_TAG(json_archive, cryptonote::txin_to_key, "key");
VARIANT_TAG(json_archive, cryptonote::txout_to_script, "script");
VARIANT_TAG(json_archive, cryptonote::txout_to_scripthash, "scripthash");
VARIANT_TAG(json_archive, cryptonote::txout_to_key, "key");
VARIANT_TAG(json_archive, cryptonote::transaction, "tx");
VARIANT_TAG(json_archive, cryptonote::block, "block");

VARIANT_TAG(debug_archive, cryptonote::txin_gen, "gen");
VARIANT_TAG(debug_archive, cryptonote::txin_to_script, "script");
VARIANT_TAG(debug_archive, cryptonote::txin_to_scripthash, "scripthash");
VARIANT_TAG(debug_archive, cryptonote::txin_to_key, "key");
VARIANT_TAG(debug_archive, cryptonote::txout_to_script, "script");
VARIANT_TAG(debug_archive, cryptonote::txout_to_scripthash, "scripthash");
VARIANT_TAG(debug_archive, cryptonote::txout_to_key, "key");
VARIANT_TAG(debug_archive, cryptonote::transaction, "tx");
VARIANT_TAG(debug_archive, cryptonote::block, "block");
