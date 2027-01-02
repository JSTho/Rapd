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

#include <algorithm>
#include <boost/filesystem.hpp>
#include <unordered_set>
#include <vector>

#include "tx_pool.h"
#include "pos/pos_tax.h"
#include "cryptonote_tx_utils.h"
#include "cryptonote_basic/cryptonote_boost_serialization.h"
#include "cryptonote_config.h"
#include "blockchain.h"
#include "blockchain_db/blockchain_db.h"
#include "blockchain_db/locked_txn.h"
#include "int-util.h"
#include "misc_language.h"
#include "warnings.h"
#include "common/perf_timer.h"
#include "crypto/hash.h"

#undef RAPIDLY_DEFAULT_LOG_CATEGORY
#define RAPIDLY_DEFAULT_LOG_CATEGORY "txpool"

DISABLE_VS_WARNINGS(4244 4345 4503) //'boost::foreach_detail_::or_' : decorated name length exceeded, name was truncated

using namespace crypto;

namespace cryptonote
{
  namespace
  {
    //TODO: constants such as these should at least be in the header,
    //      but probably somewhere more accessible to the rest of the
    //      codebase.  As it stands, it is at best nontrivial to test
    //      whether or not changing these parameters (or adding new)
    //      will work correctly.
    time_t const MIN_RELAY_TIME = (60 * 5); // only start re-relaying transactions after that many seconds
    time_t const MAX_RELAY_TIME = (60 * 60 * 4); // at most that many seconds between resends

    // a kind of increasing backoff within min/max bounds
    uint64_t get_relay_delay(time_t last_relay, time_t received)
    {
      time_t d = (last_relay - received + MIN_RELAY_TIME) / MIN_RELAY_TIME * MIN_RELAY_TIME;
      if (d > MAX_RELAY_TIME)
        d = MAX_RELAY_TIME;
      return d;
    }

    // A transaction goes into a block when the block's reward with it is at least the one without it. (This was the
    // amount times a float of 1.0, which rounds an amount of more than 2^24 units to the nearest float, at times above
    // the amount. A fee covers that; in the proof of stake era no transaction pays one, and in about every second block
    // the reward was rounded up and no transaction went in.)
    uint64_t template_accept_threshold(uint64_t amount)
    {
      return amount;
    }

    // what the pool's record keeps of the network tax
    uint64_t tax_slot_of(const transaction &tx)
    {
      return tx.version >= 2 && tx.rct_signatures.type == rct::RCTTypeTax ? tx.rct_signatures.taxSlot : 0;
    }
    uint8_t tax_claim_of(const transaction &tx)
    {
      return tx.version >= 2 && tx.rct_signatures.type == rct::RCTTypeTax ? tx.rct_signatures.taxClaim : 0;
    }

    // What the pool is ordered by: the fee per byte, and in the proof of stake era, which has no fees, the coin-age claim
    // per byte (pos::claim_needed): the transactions that a full block takes first.
    double priority_of(const txpool_tx_meta_t &meta)
    {
      return ((double)meta.fee + (double)rct::tax_claim_amount(meta.tax_claim)) / (double)(meta.weight ? meta.weight : 1);
    }

    uint64_t get_transaction_weight_limit(uint8_t version)
    {
      // from v10, limit a tx to 50% of the minimum block weight (proof of stake blocks can hold more, a tx cannot)
      const uint64_t min_block_weight = std::min<uint64_t>(get_min_block_weight(version), CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5);
      return version >= HF_VERSION_PER_BYTE_FEE ? min_block_weight / 2 - CRYPTONOTE_COINBASE_BLOB_RESERVED_SIZE : min_block_weight - CRYPTONOTE_COINBASE_BLOB_RESERVED_SIZE;
    }

    // Whether the key images of a transaction in the pool count as spent. Anybody can put the key image of
    // somebody else's output into a transaction, and get it into the pool with a block: those of a
    // transaction whose inputs have never held do not count.
    bool can_spend(const txpool_tx_meta_t &meta)
    {
      return !meta.kept_by_block || meta.max_used_block_id != null_hash;
    }

    // For how many transactions it is remembered until the next block whether their inputs hold. Somebody can
    // send made-up ones without end, and a peer keeps its connection if they may hold on another chain.
    const size_t MAX_INPUT_CACHE_SIZE = 10000;

    // How much time is spent at one go on transactions that did not hold when they came. One of them may
    // hold now that the chain has changed. But its signatures have to be checked for that, which is most of
    // the work, and whoever makes blocks can have made up very many of them.
    const std::chrono::milliseconds SECOND_LOOK_TIME(100);
  }
  //---------------------------------------------------------------------------------
  tx_memory_pool::tx_memory_pool(Blockchain& bchs): m_blockchain(bchs), m_txpool_max_weight(DEFAULT_TXPOOL_MAX_WEIGHT), m_txpool_weight(0), m_needs_reload(false), m_cookie(0)
  {
    m_added_txs_start_time = (time_t)0;
    m_removed_txs_start_time = (time_t)0;
    // We don't set these to "now" already here as we don't know how long it takes from construction
    // of the pool until it "goes to work". It's safer to set when the first actual txs enter the
    // corresponding lists.
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::add_tx(transaction &tx, /*const crypto::hash& tx_prefix_hash,*/ const crypto::hash &id, const cryptonote::blobdata &blob, size_t tx_weight, tx_verification_context& tvc, bool kept_by_block, bool relayed, bool do_not_relay, uint8_t version)
  {
    // this should already be called with that lock, but let's make it explicit for clarity
    CRITICAL_REGION_LOCAL(m_transactions_lock);

    PERF_TIMER(add_tx);
    if (tx.version == 0)
    {
      // v0 never accepted
      LOG_PRINT_L1("transaction version 0 is invalid");
      tvc.m_verifivation_failed = true;
      return false;
    }

    if(!check_inputs_types_supported(tx))
    {
      tvc.m_verifivation_failed = true;
      tvc.m_invalid_input = true;
      return false;
    }

    // fee per kilobyte, size rounded up.
    uint64_t fee;

    if (tx.version == 1)
    {
      uint64_t inputs_amount = 0;
      if(!get_inputs_money_amount(tx, inputs_amount))
      {
        tvc.m_verifivation_failed = true;
        return false;
      }

      uint64_t outputs_amount = get_outs_money_amount(tx);
      if(outputs_amount > inputs_amount)
      {
        LOG_PRINT_L1("transaction use more money than it has: use " << print_money(outputs_amount) << ", have " << print_money(inputs_amount));
        tvc.m_verifivation_failed = true;
        tvc.m_overspend = true;
        return false;
      }
      else if(outputs_amount == inputs_amount)
      {
        LOG_PRINT_L1("transaction fee is zero: outputs_amount == inputs_amount, rejecting.");
        tvc.m_verifivation_failed = true;
        tvc.m_fee_too_low = true;
        return false;
      }

      fee = inputs_amount - outputs_amount;
    }
    else
    {
      fee = tx.rct_signatures.txnFee;
    }

    // if the transaction came from a block popped from the chain,
    // don't check if we have its key images as spent.
    // TODO: Investigate why not?
    if (!kept_by_block && !check_against_pool(tx, id, tx_weight, fee, tvc))
      return false;

    size_t tx_weight_limit = get_transaction_weight_limit(version);
    if ((!kept_by_block || version >= HF_VERSION_PER_BYTE_FEE) && tx_weight > tx_weight_limit)
    {
      LOG_PRINT_L1("transaction is too heavy: " << tx_weight << " bytes, maximum weight: " << tx_weight_limit);
      tvc.m_verifivation_failed = true;
      tvc.m_too_big = true;
      return false;
    }

    if (!m_blockchain.check_tx_outputs(tx, tvc))
    {
      LOG_PRINT_L1("Transaction with id= "<< id << " has at least one invalid output");
      tvc.m_verifivation_failed = true;
      tvc.m_invalid_output = true;
      return false;
    }

    // assume failure during verification steps until success is certain
    tvc.m_verifivation_failed = true;

    time_t receive_time = time(nullptr);

    crypto::hash max_used_block_id = null_hash;
    uint64_t max_used_block_height = 0;
    cryptonote::txpool_tx_meta_t meta;
    bool ch_inp_res = false;
    try
    {
      ch_inp_res = check_tx_inputs([&tx]()->cryptonote::transaction&{ return tx; }, id, max_used_block_height, max_used_block_id, tvc, kept_by_block);
      if (!ch_inp_res && !kept_by_block)
      {
        refuse_inputs(tx, tvc);
        tvc.m_costly = tvc.m_no_drop_offense;
        return false;
      }
    }
    catch (const DB_EXCEPTION &e)
    {
      // This node cannot read its own database. That says nothing about the transaction.
      MERROR("Failed to check the inputs of tx " << id << ": " << e.what());
      tvc.m_no_drop_offense = true;
      return false;
    }
    if(!ch_inp_res)
    {
      // if the transaction was valid before (kept_by_block), then it
      // may become valid again, so ignore the failed inputs check.
      meta.weight = tx_weight;
      meta.fee = fee;
      meta.max_used_block_id = null_hash;
      meta.max_used_block_height = 0;
      meta.last_failed_height = 0;
      meta.last_failed_id = null_hash;
      meta.kept_by_block = kept_by_block;
      meta.receive_time = receive_time;
      meta.last_relayed_time = time(NULL);
      meta.relayed = relayed;
      meta.do_not_relay = do_not_relay;
      meta.is_local = false;
      meta.failure_for_top_only = 0;
      meta.bf_padding = 0;
      memset(meta.padding, 0, sizeof(meta.padding));
      meta.set_tax_slot(tax_slot_of(tx));
      meta.tax_claim = tax_claim_of(tx);
      try
      {
        meta.double_spend_seen = tvc.m_double_spend || have_tx_keyimges_as_spent(tx, id);
        if (kept_by_block)
          m_parsed_tx_cache.insert(std::make_pair(id, tx));
        CRITICAL_REGION_LOCAL1(m_blockchain);
        LockedTXN lock(m_blockchain.get_db());
        m_blockchain.add_txpool_tx(id, blob, meta);
        if (!insert_key_images(tx, id, kept_by_block))
          return false;
        add_tx_to_transient_lists(id, priority_of(meta), receive_time, meta.is_sensitive());
        if (!lock.commit())
        {
          forget_unwritten_tx(tx, id, meta.is_sensitive());
          tvc.m_no_drop_offense = true;
          return false;
        }
      }
      catch (const std::exception &e)
      {
        MERROR("Error adding transaction to txpool: " << e.what());
        tvc.m_no_drop_offense = true;
        return false;
      }
      tvc.m_verifivation_impossible = true;
      tvc.m_added_to_pool = true;
    }else
    {
      //update transactions container
      meta.weight = tx_weight;
      meta.kept_by_block = kept_by_block;
      meta.fee = fee;
      meta.max_used_block_id = max_used_block_id;
      meta.max_used_block_height = max_used_block_height;
      meta.last_failed_height = 0;
      meta.last_failed_id = null_hash;
      meta.receive_time = receive_time;
      meta.last_relayed_time = time(NULL);
      meta.relayed = relayed;
      meta.do_not_relay = do_not_relay;
      meta.double_spend_seen = false;
      meta.is_local = !kept_by_block && !relayed;
      meta.failure_for_top_only = 0;
      meta.bf_padding = 0;
      memset(meta.padding, 0, sizeof(meta.padding));
      meta.set_tax_slot(tax_slot_of(tx));
      meta.tax_claim = tax_claim_of(tx);

      try
      {
        if (kept_by_block)
          m_parsed_tx_cache.insert(std::make_pair(id, tx));
        else if (!remove_rivals(tx, id))
        {
          tvc.m_no_drop_offense = true;
          return false;
        }
        CRITICAL_REGION_LOCAL1(m_blockchain);
        LockedTXN lock(m_blockchain.get_db());
        m_blockchain.remove_txpool_tx(id);
        m_blockchain.add_txpool_tx(id, blob, meta);
        if (!insert_key_images(tx, id, kept_by_block))
          return false;
        add_tx_to_transient_lists(id, priority_of(meta), receive_time, meta.is_sensitive());
        if (!lock.commit())
        {
          forget_unwritten_tx(tx, id, meta.is_sensitive());
          tvc.m_no_drop_offense = true;
          return false;
        }
      }
      catch (const std::exception &e)
      {
        MERROR("internal error: error adding transaction to txpool: " << e.what());
        tvc.m_no_drop_offense = true;
        return false;
      }
      tvc.m_added_to_pool = true;

      // (in the proof of stake era none pays a fee)
      if((meta.fee > 0 || m_blockchain.relays_without_fee()) && !do_not_relay)
        tvc.m_should_be_relayed = true;
    }

    tvc.m_verifivation_failed = false;
    if (tvc.m_added_to_pool)
      m_txpool_weight += tx_weight;

    ++m_cookie;

    MINFO("Transaction added to pool: txid " << id << " weight: " << tx_weight << " fee/byte: " << (fee / (double)(tx_weight ? tx_weight : 1)) << " claim: " << rct::tax_claim_amount(tax_claim_of(tx)) << ", count: " << m_added_txs_by_id.size());

    // Not for one that comes with a block: the pool may already hold others of that block, and they
    // are not marked as such. (Room is made when the block does not need them any more, or by the
    // next transaction that comes by itself.)
    if (!kept_by_block)
    {
      try
      {
        prune(m_txpool_max_weight);
      }
      catch (const std::exception &e)
      {
        // (this one is in the pool all the same)
        MERROR("Failed to make room in the txpool: " << e.what());
      }
    }

    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::add_tx(transaction &tx, tx_verification_context& tvc, bool keeped_by_block, bool relayed, bool do_not_relay, uint8_t version)
  {
    crypto::hash h = null_hash;
    cryptonote::blobdata bl;
    t_serializable_object_to_blob(tx, bl);
    if (bl.size() == 0 || !get_transaction_hash(tx, h))
      return false;
    return add_tx(tx, h, bl, get_transaction_weight(tx, bl.size()), tvc, keeped_by_block, relayed, do_not_relay, version);
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::check_against_pool(const transaction &tx, const crypto::hash &id, uint64_t weight, uint64_t fee, tx_verification_context &tvc)
  {
    // we do not accept transactions that timed out before
    if (m_timed_out_transactions.find(id) != m_timed_out_transactions.end())
    {
      // not clear if we should set that, since verifivation (sic) did not fail before, since
      // the tx was accepted before timing out.
      tvc.m_verifivation_failed = true;
      tvc.m_no_drop_offense = true;
      return false;
    }

    // from the start of proof of stake every transaction pays the network tax, before none can (first: one of the wrong kind
    // is not refused for its fee)
    if (!m_blockchain.tax_kind_fits(tx, tvc))
      return false;
    // and counts its tax to the current slot, one of the window before it, or the next one (the clocks of nodes differ). An
    // honest peer can pass on one that does not: it came at the end of its window, or a clock is ahead. Nobody is blamed, and
    // it costs nothing to look at (this comes before the proofs)
    if (!m_blockchain.tax_slot_fits_now(tx))
    {
      LOG_PRINT_L1("Transaction with id= " << id << " counts its tax to slot " << tx.rct_signatures.taxSlot << ", which does not fit the current one");
      tvc.m_verifivation_failed = true;
      tvc.m_wrong_tax_slot = true;
      tvc.m_no_drop_offense = true;
      return false;
    }

    if (!m_blockchain.fee_fits(weight, fee))
    {
      tvc.m_verifivation_failed = true;
      tvc.m_fee_too_low = true;
      tvc.m_no_drop_offense = true;
      return false;
    }

    // and one that no block can take, not even as its only transaction: too heavy for its coin-age claim
    if (!m_blockchain.claim_can_fit(tx, weight))
    {
      LOG_PRINT_L1("Transaction with id= " << id << " weighs " << weight << " bytes, more than any block takes with its coin-age claim of " << rct::tax_claim_amount(tax_claim_of(tx)));
      tvc.m_verifivation_failed = true;
      tvc.m_too_big = true;
      tvc.m_no_drop_offense = true;
      return false;
    }

    if (m_needs_reload)
    {
      // nobody can tell now whether one that is in the pool spends the same, see needs_reload()
      LOG_PRINT_L1("Transaction with id= " << id << " is not taken now: the pool could not be read from the database");
      tvc.m_verifivation_failed = true;
      tvc.m_no_drop_offense = true;
      return false;
    }
    bool spent;
    try
    {
      spent = have_tx_keyimges_as_spent(tx, id);
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to look for the key images of tx " << id << " in the txpool: " << e.what());
      tvc.m_verifivation_failed = true;
      tvc.m_no_drop_offense = true;
      return false;
    }
    if(spent)
    {
      mark_double_spend(tx);
      LOG_PRINT_L1("Transaction with id= "<< id << " used already spent key images");
      tvc.m_verifivation_failed = true;
      tvc.m_double_spend = true;
      tvc.m_no_drop_offense = true;
      return false;
    }
    return true;
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::refuse_inputs(const transaction_prefix &tx, tx_verification_context &tvc) const
  {
    LOG_PRINT_L1("tx used wrong inputs, rejected");
    tvc.m_verifivation_failed = true;
    tvc.m_invalid_input = true;
    // The node that has passed it on can be a block ahead of this one, or have another one on top of its chain. A payment
    // that uses the newest outputs comes to other nodes before that block does, and each peer would lose its connection.
    tvc.m_no_drop_offense = !tvc.m_low_mixin && m_blockchain.may_hold_elsewhere(tx);
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::check_before_proofs(const transaction &tx, const crypto::hash &id, tx_verification_context &tvc)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    try
    {
      uint64_t fee;
      if (!get_tx_fee(tx, fee) || !check_against_pool(tx, id, get_transaction_weight(tx), fee, tvc))
      {
        tvc.m_verifivation_failed = true;
        return false;
      }
      const auto known = m_input_cache.find(id);
      if (known != m_input_cache.end() && !std::get<0>(known->second))
        tvc = std::get<1>(known->second);
      else if (m_blockchain.inputs_can_hold(tx, tvc))
        return true;
      refuse_inputs(tx, tvc);
    }
    catch (const DB_EXCEPTION &e)
    {
      // This node cannot read its own database. That says nothing about the transaction.
      MERROR("Failed to look at tx " << id << ": " << e.what());
      tvc.m_verifivation_failed = true;
      tvc.m_no_drop_offense = true;
    }
    return false;
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::reduce_txpool_weight(size_t weight)
  {
    if (weight > m_txpool_weight)
    {
      MERROR("Underflow in txpool weight");
      m_txpool_weight = 0;
    }
    else
    {
      m_txpool_weight -= weight;
    }
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::prune(size_t bytes)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);

    // Nothing to do if already empty
    if (m_txs_by_fee_and_receive_time.empty())
      return;
    if (bytes == 0)
      bytes = m_txpool_max_weight;
    CRITICAL_REGION_LOCAL1(m_blockchain);
    LockedTXN lock(m_blockchain.get_db());
    bool changed = false;

    // this will never remove the first one, but we don't care
    auto it = --m_txs_by_fee_and_receive_time.end();
    while (it != m_txs_by_fee_and_receive_time.begin())
    {
      if (m_txpool_weight <= bytes)
        break;
      try
      {
        const crypto::hash txid = it->second;
        txpool_tx_meta_t meta;
        if (!m_blockchain.get_txpool_tx_meta(txid, meta))
        {
          static bool warned = false;
          if (!warned)
          {
            MERROR("Failed to find tx_meta in txpool (will only print once)");
            warned = true;
          }
          --it;
          continue;
        }
        // don't prune the kept_by_block ones, they're likely added because we're adding a block with those
        if (meta.kept_by_block)
        {
          --it;
          continue;
        }
        cryptonote::blobdata txblob = m_blockchain.get_txpool_tx_blob(txid);
        cryptonote::transaction_prefix tx;
        if (!parse_and_validate_tx_prefix_from_blob(txblob, tx))
        {
          MERROR("Failed to parse tx from txpool");
          lock.abort();
          reload();
          return;
        }
        // remove first, in case this throws, so key images aren't removed
        MINFO("Pruning tx " << txid << " from txpool: weight: " << meta.weight << ", fee/byte: " << it->first.first);
        m_blockchain.remove_txpool_tx(txid);
        reduce_txpool_weight(meta.weight);
        remove_transaction_keyimages(tx, txid);
        MINFO("Pruned tx " << txid << " from txpool: weight: " << meta.weight << ", fee/byte: " << it->first.first);

        auto it_prev = it;
        --it_prev;

        remove_tx_from_transient_lists(it, txid, meta.is_sensitive());
        it = it_prev;

        changed = true;
      }
      catch (const std::exception &e)
      {
        MERROR("Error while pruning txpool: " << e.what());
        lock.abort();
        reload();
        return;
      }
    }
    if (!lock.commit())
      reload();
    if (changed)
      ++m_cookie;
    if (m_txpool_weight > bytes)
      MINFO("Pool weight after pruning is larger than limit: " << m_txpool_weight << "/" << bytes);
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::insert_key_images(const transaction_prefix &tx, const crypto::hash &id, bool kept_by_block)
  {
    for(const auto& in: tx.vin)
    {
      CHECKED_GET_SPECIFIC_VARIANT(in, const txin_to_key, txin, false);
      std::unordered_set<crypto::hash>& kei_image_set = m_spent_key_images[txin.k_image];
      // (of those that spend the same output only one has come by itself)
      const bool spent = !kept_by_block && std::any_of(kei_image_set.begin(), kei_image_set.end(), [this, &id](const crypto::hash &txid) {
        txpool_tx_meta_t meta;
        return txid != id && (!m_blockchain.get_txpool_tx_meta(txid, meta) || !meta.kept_by_block);
      });
      CHECK_AND_ASSERT_MES(!spent, false, "internal error: kept_by_block=" << kept_by_block
                                          << ",  kei_image_set.size()=" << kei_image_set.size() << ENDL << "txin.k_image=" << txin.k_image << ENDL
                                          << "tx_id=" << id );
      auto ins_res = kei_image_set.insert(id);
      CHECK_AND_ASSERT_MES(ins_res.second, false, "internal error: try to insert duplicate iterator in key_image set");
    }
    ++m_cookie;
    return true;
  }
  //---------------------------------------------------------------------------------
  //FIXME: Can return early before removal of all of the key images.
  //       At the least, need to make sure that a false return here
  //       is treated properly.  Should probably not return early, however.
  bool tx_memory_pool::remove_transaction_keyimages(const transaction_prefix& tx, const crypto::hash &actual_hash)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    // ND: Speedup
    for(const txin_v& vi: tx.vin)
    {
      CHECKED_GET_SPECIFIC_VARIANT(vi, const txin_to_key, txin, false);
      auto it = m_spent_key_images.find(txin.k_image);
      CHECK_AND_ASSERT_MES(it != m_spent_key_images.end(), false, "failed to find transaction input in key images. img=" << txin.k_image << ENDL
                                    << "transaction id = " << actual_hash);
      std::unordered_set<crypto::hash>& key_image_set =  it->second;
      CHECK_AND_ASSERT_MES(key_image_set.size(), false, "empty key_image set, img=" << txin.k_image << ENDL
        << "transaction id = " << actual_hash);

      auto it_in_set = key_image_set.find(actual_hash);
      CHECK_AND_ASSERT_MES(it_in_set != key_image_set.end(), false, "transaction id not found in key_image set, img=" << txin.k_image << ENDL
        << "transaction id = " << actual_hash);
      key_image_set.erase(it_in_set);
      if(!key_image_set.size())
      {
        //it is now empty hash container for this key_image
        m_spent_key_images.erase(it);
      }

    }
    ++m_cookie;
    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::take_tx(const crypto::hash &id, transaction &tx, size_t& tx_weight, uint64_t& fee, bool &relayed, bool &do_not_relay, bool &double_spend_seen)
  {
    txpool_tx_meta_t meta;
    if (!take_tx(id, tx, meta))
      return false;
    tx_weight = meta.weight;
    fee = meta.fee;
    relayed = meta.relayed;
    do_not_relay = meta.do_not_relay;
    double_spend_seen = meta.double_spend_seen;
    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::take_tx(const crypto::hash &id, transaction &tx, txpool_tx_meta_t &meta)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);

    try
    {
      LockedTXN lock(m_blockchain.get_db());
      if (!m_blockchain.get_txpool_tx_meta(id, meta))
      {
        MERROR("Failed to find tx in txpool");
        return false;
      }
      cryptonote::blobdata txblob = m_blockchain.get_txpool_tx_blob(id);
      auto ci = m_parsed_tx_cache.find(id);
      if (ci != m_parsed_tx_cache.end())
      {
        tx = ci->second;
      }
      else if (!parse_checked_tx_from_blob(txblob, tx))
      {
        MERROR("Failed to parse tx from txpool");
        return false;
      }
      else
      {
        tx.set_hash(id);
      }

      // remove first, in case this throws, so key images aren't removed
      m_blockchain.remove_txpool_tx(id);
      reduce_txpool_weight(meta.weight);
      remove_transaction_keyimages(tx, id);
      if (!lock.commit())
      {
        reload();
        return false;
      }
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to remove tx from txpool: " << e.what());
      return false;
    }

    remove_tx_from_transient_lists(find_tx_in_sorted_container(id), id, meta.is_sensitive());
    ++m_cookie;
    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::put_back_tx(const crypto::hash &id, const transaction &tx, const txpool_tx_meta_t &meta)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    try
    {
      LockedTXN lock(m_blockchain.get_db());
      m_blockchain.add_txpool_tx(id, tx_to_blob(tx), meta);
      // (it is not a new one: nothing can have taken its place)
      if (!insert_key_images(tx, id, true))
        return false;
      add_tx_to_transient_lists(id, priority_of(meta), meta.receive_time, meta.is_sensitive());
      if (!lock.commit())
      {
        forget_unwritten_tx(tx, id, meta.is_sensitive());
        return false;
      }
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to put tx " << id << " back into the txpool: " << e.what());
      return false;
    }
    m_txpool_weight += meta.weight;
    ++m_cookie;
    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::remove_rivals(const transaction_prefix &tx, const crypto::hash &id)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    std::unordered_set<crypto::hash> rivals;
    for (const txin_v &in: tx.vin)
    {
      CHECKED_GET_SPECIFIC_VARIANT(in, const txin_to_key, txin, false);
      const key_images_container::const_iterator found = m_spent_key_images.find(txin.k_image);
      if (found != m_spent_key_images.end())
        rivals.insert(found->second.begin(), found->second.end());
    }
    rivals.erase(id);
    for (const crypto::hash &txid: rivals)
    {
      txpool_tx_meta_t meta;
      transaction rival;
      if (m_blockchain.get_txpool_tx_meta(txid, meta) && meta.kept_by_block)
        continue;
      if (!take_tx(txid, rival, meta))
        return false;
      m_input_cache.erase(txid);
      m_parsed_tx_cache.erase(txid);
      MINFO("Removed tx " << txid << " from txpool: it does not hold any more, and " << id << " spends the same output");
    }
    return true;
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::release_block_txs(const std::vector<crypto::hash> &ids)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    if (m_needs_reload)
    {
      // nobody can tell which of them the pool would take: they stay what they are, until they are too old
      return;
    }
    {
      std::chrono::steady_clock::duration time_left = SECOND_LOOK_TIME;
      const size_t weight_limit = get_transaction_weight_limit(m_blockchain.get_current_hard_fork_version());
      // (one write for all of them)
      LockedTXN lock(m_blockchain.get_db());
      try
      {
        for (const crypto::hash &id: ids)
        {
          txpool_tx_meta_t meta;
          if (!m_blockchain.get_txpool_tx_meta(id, meta) || !meta.kept_by_block)
            continue;
          const cryptonote::blobdata txblob = m_blockchain.get_txpool_tx_blob(id);
          transaction tx;
          // (as in add_tx())
          if (m_timed_out_transactions.count(id) == 0 && meta.weight <= weight_limit && m_blockchain.fee_fits(meta.weight, meta.fee)
              && (can_spend(meta) ? holds_now(id, meta, txblob) : inputs_hold(id, meta, txblob, time_left))
              && parse_and_validate_tx_base_from_blob(txblob, tx) && !have_tx_keyimges_as_spent(tx, id) && remove_rivals(tx, id))
          {
            meta.kept_by_block = false;
            m_blockchain.update_txpool_tx(id, meta);
            MINFO("Tx " << id << " stays in the txpool: weight: " << meta.weight);
            continue;
          }
          if (take_tx(id, tx, meta))
            MINFO("Removed tx " << id << " from txpool: weight: " << meta.weight);
          m_input_cache.erase(id);
          m_parsed_tx_cache.erase(id);
        }
      }
      catch (const std::exception &e)
      {
        MERROR("Failed to see to the transactions of a block: " << e.what());
        lock.abort();
        reload();
        return;
      }
      if (!lock.commit())
        reload();
    }
    // those that stay count for the pool's limit from now on
    prune(m_txpool_max_weight);
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::get_transaction_info(const crypto::hash &txid, tx_details &td, bool include_sensitive_data) const
  {
    PERF_TIMER(get_transaction_info);
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);

    try
    {
      LockedTXN lock(m_blockchain.get_db());
      txpool_tx_meta_t meta;
      if (!m_blockchain.get_txpool_tx_meta(txid, meta))
      {
        LOG_PRINT_L2("Failed to find tx in txpool: " << txid);
        return false;
      }
      if (!include_sensitive_data && meta.is_sensitive())
      {
        // We don't want sensitive data && the tx is sensitive, so no need to return it
        return false;
      }

      // Fetch tx blob
      td.tx_blob = m_blockchain.get_txpool_tx_blob(txid);

      // Fill in other details from meta entry
      td.weight = meta.weight;
      td.fee = meta.fee;
      td.max_used_block_id = meta.max_used_block_id;
      td.max_used_block_height = meta.max_used_block_height;
      td.kept_by_block = meta.kept_by_block;
      td.last_failed_height = meta.last_failed_height;
      td.last_failed_id = meta.last_failed_id;
      td.receive_time = include_sensitive_data ? meta.receive_time : 0;
      td.last_relayed_time = include_sensitive_data ? meta.last_relayed_time : 0;
      td.relayed = meta.relayed;
      td.do_not_relay = meta.do_not_relay;
      td.double_spend_seen = meta.double_spend_seen;
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to get tx from txpool: " << e.what());
      return false;
    }

    return true;
  }
  //------------------------------------------------------------------
  bool tx_memory_pool::get_transactions_info(const epee::span<const crypto::hash> txids, std::vector<std::pair<crypto::hash, tx_details>>& txs, bool include_sensitive, size_t max_tx_count) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);

    txs.clear();

    const size_t max_allowed =
      max_tx_count ? std::min(max_tx_count, txids.size()) : txids.size();

    txs.reserve(std::min<size_t>(max_allowed, 1000000)); // reserve limited to min(1 million, max_allowed)

    for (size_t i = 0; i < txids.size() && txs.size() < max_allowed; ++i)
      {
        const crypto::hash &it{txids[i]};
        tx_details details;
        const bool success = get_transaction_info(it, details, include_sensitive);
        if (!success)
          continue;

        txs.emplace_back(it, std::move(details));
      }

    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::get_complement(std::vector<crypto::hash> hashes, std::vector<cryptonote::blobdata> &txes) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);

    // Sort so we can do binary search later
    std::sort(hashes.begin(), hashes.end());

    // transactions that nobody else is to be told of are skipped (include_unrelayed_txes = false), and those that
    // this node would not take itself: some come with a block, and the peer drops whoever hands them out
    const size_t weight_limit = get_transaction_weight_limit(m_blockchain.get_current_hard_fork_version());
    m_blockchain.for_all_txpool_txes([this, &hashes, &txes, weight_limit](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref*) {
      // Do binary search for our pool TXID in given list, skip to next if already present
      const auto hash_it = std::lower_bound(hashes.cbegin(), hashes.cend(), txid);
      if (hash_it != hashes.cend() && *hash_it == txid)
        return true;

      {
        cryptonote::blobdata bd;
        try
        {
          if (!m_blockchain.get_txpool_tx_blob(txid, bd))
          {
            MERROR("Failed to get blob for txpool transaction " << txid);
            return true;
          }
          if (meta.weight <= weight_limit && inputs_still_hold(meta, bd))
            txes.emplace_back(std::move(bd));
        }
        catch (const std::exception &e)
        {
          MERROR("Failed to get blob for txpool transaction " << txid << ": " << e.what());
          return true;
        }
      }
      return true;
    }, false, false);
    return true;
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::on_idle()
  {
    m_remove_stuck_tx_interval.do_call([this](){return remove_stuck_transactions();});
  }
  //---------------------------------------------------------------------------------
  sorted_tx_container::iterator tx_memory_pool::find_tx_in_sorted_container(const crypto::hash& id) const
  {
    return std::find_if( m_txs_by_fee_and_receive_time.begin(), m_txs_by_fee_and_receive_time.end()
                       , [&](const sorted_tx_container::value_type& a){
                         return a.second == id;
                       }
    );
  }
  //---------------------------------------------------------------------------------
  //TODO: investigate whether boolean return is appropriate
  bool tx_memory_pool::remove_stuck_transactions()
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    const uint64_t now = time(nullptr);
    // (in the proof of stake era a transaction that has been here longer has a tax slot that no block can take. Its time
    // counts from slot 0: before, the slots stand still, and one that comes then counts its tax to slot 0)
    const uint64_t tax_lifetime = m_blockchain.tax_pool_lifetime();
    const uint64_t tax_clock_start = m_blockchain.with_pos([](const pos_chain &p) { return p.started() ? p.anchor().genesis_time : (uint64_t)0; });
    // One that came alone goes as soon as its tax window has passed. (One that came with a block stays as long as above: the
    // block can come back.)
    const uint64_t oldest_tax_slot = m_blockchain.oldest_tax_slot_now();
    std::list<std::pair<crypto::hash, uint64_t>> remove;
    m_blockchain.for_all_txpool_txes([this, &remove, now, tax_lifetime, tax_clock_start, oldest_tax_slot](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref*) {
      const uint64_t tx_age = now >= meta.receive_time ? now - meta.receive_time : 0;
      const uint64_t tax_since = std::max<uint64_t>(meta.receive_time, tax_clock_start);
      const uint64_t tax_age = now >= tax_since ? now - tax_since : 0;
      const bool tax_window_passed = !meta.kept_by_block && meta.get_tax_slot() < oldest_tax_slot;

      if((tx_age > CRYPTONOTE_MEMPOOL_TX_LIVETIME && !meta.kept_by_block) ||
         (tx_age > CRYPTONOTE_MEMPOOL_TX_FROM_ALT_BLOCK_LIVETIME && meta.kept_by_block) ||
         (tax_lifetime != 0 && tax_age > tax_lifetime) || tax_window_passed)
      {
        if (tax_window_passed)
          LOG_PRINT_L1("Tx " << txid << " removed from tx pool: the window of the slot that it counts its tax to, " << meta.get_tax_slot() << ", has passed");
        else
          LOG_PRINT_L1("Tx " << txid << " removed from tx pool due to outdated, age: " << tx_age );
        remove_tx_from_transient_lists(find_tx_in_sorted_container(txid), txid, meta.is_sensitive());
        m_timed_out_transactions.insert(txid);
        remove.push_back(std::make_pair(txid, meta.weight));
      }
      return true;
    }, false);

    if (!remove.empty())
    {
      LockedTXN lock(m_blockchain.get_db());
      for (const std::pair<crypto::hash, uint64_t> &entry: remove)
      {
        const crypto::hash &txid = entry.first;
        try
        {
          cryptonote::blobdata bd = m_blockchain.get_txpool_tx_blob(txid);
          cryptonote::transaction_prefix tx;
          if (!parse_and_validate_tx_prefix_from_blob(bd, tx))
          {
            MERROR("Failed to parse tx from txpool");
            // continue
          }
          else
          {
            // remove first, so we only remove key images if the tx removal succeeds
            m_blockchain.remove_txpool_tx(txid);
            reduce_txpool_weight(entry.second);
            remove_transaction_keyimages(tx, txid);
          }
        }
        catch (const std::exception &e)
        {
          MWARNING("Failed to remove stuck transaction: " << txid);
          // ignore error
        }
      }
      if (!lock.commit())
        reload();
      ++m_cookie;
    }
    remove_dead_transactions();
    return true;
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::remove_dead_transactions()
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    if (m_needs_reload)
      return;

    // those that use an output of a block that is not on the chain any more
    std::vector<crypto::hash> suspects;
    m_blockchain.for_all_txpool_txes([this, &suspects](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref*) {
      if (!meta.kept_by_block && m_blockchain.get_block_id_by_height(meta.max_used_block_height) != meta.max_used_block_id)
        suspects.push_back(txid);
      return true;
    }, false);
    if (suspects.empty())
      return;

    // (in another order each time: there may not be the time for all of them)
    std::shuffle(suspects.begin(), suspects.end(), crypto::random_device{});
    const std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
    LockedTXN lock(m_blockchain.get_db());
    for (const crypto::hash &txid: suspects)
    {
      if (std::chrono::steady_clock::now() - start > SECOND_LOOK_TIME)
        break;
      try
      {
        txpool_tx_meta_t meta;
        if (!m_blockchain.get_txpool_tx_meta(txid, meta))
          continue;
        const cryptonote::blobdata txblob = m_blockchain.get_txpool_tx_blob(txid);
        transaction tx;
        // While its blocks can come back, it stays.
        if (!parse_and_validate_tx_base_from_blob(txblob, tx) || m_blockchain.may_hold_elsewhere(tx))
          continue;
        if (holds_now(txid, meta, txblob))
        {
          // the outputs have stayed what they were: these blocks are there for good
          m_blockchain.update_txpool_tx(txid, meta);
          continue;
        }
        if (take_tx(txid, tx, meta))
          MINFO("Removed tx " << txid << " from txpool: it does not hold any more since the chain has changed");
        m_input_cache.erase(txid);
        m_parsed_tx_cache.erase(txid);
      }
      catch (const std::exception &e)
      {
        MERROR("Failed to look at tx " << txid << " in the txpool: " << e.what());
        // ignore error
      }
    }
    if (!lock.commit())
      reload();
  }
  //---------------------------------------------------------------------------------
  //TODO: investigate whether boolean return is appropriate
  bool tx_memory_pool::get_relayable_transactions(std::vector<std::pair<crypto::hash, cryptonote::blobdata>> &txs) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    const uint64_t now = time(NULL);
    std::vector<std::pair<crypto::hash, txpool_tx_meta_t>> due;
    const bool without_fee = m_blockchain.relays_without_fee();
    m_blockchain.for_all_txpool_txes([now, without_fee, &due](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref *){
      // 0 fee transactions are never relayed (but in the proof of stake era, which has no fees)
      if((meta.fee > 0 || without_fee) && !meta.do_not_relay && now - meta.last_relayed_time > get_relay_delay(meta.last_relayed_time, meta.receive_time))
      {
        // if the tx is older than half the max lifetime, we don't re-relay it, to avoid a problem
        // mentioned by smooth where nodes would flush txes at slightly different times, causing
        // flushed txes to be re-added when received from a node which was just about to flush it
        uint64_t max_age = meta.kept_by_block ? CRYPTONOTE_MEMPOOL_TX_FROM_ALT_BLOCK_LIVETIME : CRYPTONOTE_MEMPOOL_TX_LIVETIME;
        if (now - meta.receive_time <= max_age / 2)
          due.push_back(std::make_pair(txid, meta));
      }
      return true;
    }, false);
    if (due.empty())
      return true;

    // Peers drop whoever sends them a transaction that does not hold. The pool has such ones: some
    // come with a block, and others do not hold any more since the chain has changed. (They are taken in
    // another order each time: there may not be the time for all that have to be looked at once more.)
    std::shuffle(due.begin(), due.end(), crypto::random_device{});
    std::chrono::steady_clock::duration time_left = SECOND_LOOK_TIME;
    txs.reserve(due.size());
    LockedTXN lock(m_blockchain.get_db());
    for (std::pair<crypto::hash, txpool_tx_meta_t> &tx: due)
    {
      try
      {
        cryptonote::blobdata bd = m_blockchain.get_txpool_tx_blob(tx.first);
        const txpool_tx_meta_t original_meta = tx.second;
        if (!inputs_hold(tx.first, tx.second, bd, time_left))
          continue;       // (this is not put down: it can hold again when the chain has changed once more)
        if (memcmp(&original_meta, &tx.second, sizeof(original_meta)))
          m_blockchain.update_txpool_tx(tx.first, tx.second);
        txs.push_back(std::make_pair(tx.first, std::move(bd)));
      }
      catch (const std::exception &e)
      {
        MERROR("Failed to look at a transaction that is to be relayed again: " << e.what());
        // ignore error
      }
    }
    lock.commit();
    return true;
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::set_relayed(const std::vector<std::pair<crypto::hash, cryptonote::blobdata>> &txs, std::vector<bool> &just_broadcasted, bool public_zone)
  {
    just_broadcasted.clear();
    std::vector<std::pair<crypto::hash, txpool_tx_meta_t>> shown;

    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    const time_t now = time(NULL);
    LockedTXN lock(m_blockchain.get_db());
    for (auto it = txs.begin(); it != txs.end(); ++it)
    {
      bool was_just_broadcasted = false;
      try
      {
        txpool_tx_meta_t meta;
        if (m_blockchain.get_txpool_tx_meta(it->first, meta))
        {
          // txs added with do_not_relay were published when added
          const bool already_broadcasted = meta.relayed || meta.do_not_relay;
          const bool was_sensitive = meta.is_sensitive();
          meta.is_local = was_sensitive && !public_zone;
          meta.do_not_relay = false;
          meta.relayed = true;
          meta.last_relayed_time = now;
          m_blockchain.update_txpool_tx(it->first, meta);
          if (was_sensitive && !meta.is_sensitive())
            shown.push_back(std::make_pair(it->first, meta));

          // wait until db update succeeds to ensure tx is visible in the pool
          was_just_broadcasted = !already_broadcasted;
        }
      }
      catch (const std::exception &e)
      {
        MERROR("Failed to update txpool transaction metadata: " << e.what());
        // continue
      }
      just_broadcasted.emplace_back(was_just_broadcasted);
    }
    if (!lock.commit())
    {
      // (what is said about them now would be said once more the next time)
      just_broadcasted.assign(txs.size(), false);
      return;
    }
    // those that were not to be told of them until now see them when they ask for what is new
    for (const auto &tx: shown)
    {
      const txpool_tx_meta_t &meta = tx.second;
      add_tx_to_transient_lists(tx.first, priority_of(meta), meta.receive_time, meta.is_sensitive());
      ++m_cookie;
    }
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::came_from_peer(const crypto::hash &id, std::vector<bool> &just_broadcasted)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    just_broadcasted.assign(1, false);
    txpool_tx_meta_t meta;
    if (!m_blockchain.get_txpool_tx_meta(id, meta) || !meta.is_sensitive())
      return false;
    MDEBUG("Transaction " << id << " of a user of this node has come from a peer");
    set_relayed({{id, blobdata()}}, just_broadcasted, true);
    return spends(id, meta);
  }
  //---------------------------------------------------------------------------------
  size_t tx_memory_pool::get_transactions_count(bool include_unrelayed_txes) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    return m_blockchain.get_txpool_tx_count(include_unrelayed_txes);
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::get_transactions(std::vector<transaction>& txs, bool include_unrelayed_txes) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    txs.reserve(m_blockchain.get_txpool_tx_count(include_unrelayed_txes));
    m_blockchain.for_all_txpool_txes([&txs](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref *bd){
      transaction tx;
      if (!parse_and_validate_tx_from_blob(*bd, tx))
      {
        MERROR("Failed to parse tx from txpool");
        // continue
        return true;
      }
      tx.set_hash(txid);
      txs.push_back(std::move(tx));
      return true;
    }, true, include_unrelayed_txes);
  }
  //------------------------------------------------------------------
  void tx_memory_pool::get_transaction_hashes(std::vector<crypto::hash>& txs, bool include_unrelayed_txes) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    txs.reserve(m_blockchain.get_txpool_tx_count(include_unrelayed_txes));
    m_blockchain.for_all_txpool_txes([&txs](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref *bd){
      txs.push_back(txid);
      return true;
    }, false, include_unrelayed_txes);
  }
  //------------------------------------------------------------------
  bool tx_memory_pool::get_pool_info(time_t start_time, bool include_sensitive, size_t max_tx_count, std::vector<std::pair<crypto::hash, tx_details>>& added_txs, std::vector<crypto::hash>& remaining_added_txids, std::vector<crypto::hash>& removed_txs, bool& incremental) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);

    incremental = true;
    if (start_time == (time_t)0)
    {
      // Giving no start time means give back whole pool
      incremental = false;
    }
    else if ((m_added_txs_start_time != (time_t)0) && (m_removed_txs_start_time != (time_t)0))
    {
      if ((start_time <= m_added_txs_start_time) || (start_time <= m_removed_txs_start_time))
      {
        // If either of the two lists do not go back far enough it's not possible to
        // deliver incremental pool info
        incremental = false;
      }
      // The check uses "<=": We cannot be sure to have ALL txs exactly at start_time, only AFTER that time
    }
    else
    {
      // Some incremental info still missing completely
      incremental = false;
    }

    added_txs.clear();
    remaining_added_txids.clear();
    removed_txs.clear();

    if (!incremental)
      LOG_PRINT_L2("Giving back the whole pool");

    // If incremental, handle removed TXIDs first since it's important that txs are removed
    // from synchronizers' pools.
    if (incremental)
    {
      std::multimap<time_t, removed_tx_info>::const_iterator rit = m_removed_txs_by_time.lower_bound(start_time);
      while (rit != m_removed_txs_by_time.end())
      {
        if (include_sensitive || !rit->second.sensitive)
        {
          removed_txs.push_back(rit->second.txid);
        }
        ++rit;
      }
    }

    // Build a list of TXIDs that we want information for eventually.  When `!incremental`, we might
    // collect TXIDs that have already left the pool which will cause a followup RPC call that
    // fetches non-existent txs, but that's *okay* since a non-incremental caller probably doesn't
    // care about being incredibly efficient. This problem is also unavoidable anyways if we need to
    // ever return anything inside `remaining_added_txids`, since those txs might have left the mempool
    // by the time the followup RPC call reaches the daemon
    std::vector<crypto::hash> txids;
    txids.reserve(m_added_txs_by_id.size());
    for (const auto &pit : m_added_txs_by_id)
    {
      if (!include_sensitive && pit.second.sensitive)
        continue;
      const bool relevant_txid{!incremental || pit.second.receive_time >= start_time};
      if (relevant_txid)
        txids.push_back(pit.first);
    }

    // Perform TX info fetch, limited to max_tx_count.
    if (!txids.empty())
    {
      if (!get_transactions_info(epee::to_span(txids),
                                 added_txs,
                                 include_sensitive,
                                 max_tx_count))
        return false;
    }

    // Populate `remaining_added_txids` with all TXIDs in `txids` and not in `added_txs`
    if (added_txs.size() < txids.size())
    {
      // 1. Create a set of added IDs for fast lookup
      std::unordered_set<crypto::hash> added_set;
      for (const auto& tx : added_txs) {
        added_set.insert(tx.first);
      }

      // 2. Iterate the original list. If not in set, it is "remaining".
      remaining_added_txids.reserve(txids.size() - added_txs.size());
      for (const auto& id : txids) {
        if (added_set.find(id) == added_set.end()) {
          remaining_added_txids.push_back(id);
        }
      }
    }

    return true;
  }
  //------------------------------------------------------------------
  void tx_memory_pool::get_transaction_backlog(std::vector<tx_backlog_entry>& backlog, bool include_unrelayed_txes) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    const uint64_t now = time(NULL);
    backlog.reserve(m_blockchain.get_txpool_tx_count(include_unrelayed_txes));
    m_blockchain.for_all_txpool_txes([&backlog, now](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref *bd){
      const uint64_t age = now >= meta.receive_time ? now - meta.receive_time : 0;
      backlog.push_back({meta.weight, meta.fee, age});
      return true;
    }, false, include_unrelayed_txes);
  }
  //------------------------------------------------------------------
  void tx_memory_pool::get_transaction_stats(struct txpool_stats& stats, bool include_unrelayed_txes) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    const uint64_t now = time(NULL);
    std::map<uint64_t, txpool_histo> agebytes;
    stats.txs_total = m_blockchain.get_txpool_tx_count(include_unrelayed_txes);
    std::vector<uint32_t> weights;
    weights.reserve(stats.txs_total);
    m_blockchain.for_all_txpool_txes([&stats, &weights, now, &agebytes](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref *bd){
      weights.push_back(meta.weight);
      stats.bytes_total += meta.weight;
      if (!stats.bytes_min || meta.weight < stats.bytes_min)
        stats.bytes_min = meta.weight;
      if (meta.weight > stats.bytes_max)
        stats.bytes_max = meta.weight;
      if (!meta.relayed)
        stats.num_not_relayed++;
      stats.fee_total += meta.fee;
      const uint64_t receive_time = std::min(meta.receive_time, now);
      if (!stats.oldest || receive_time < stats.oldest)
        stats.oldest = receive_time;
      if (receive_time < now - 600)
        stats.num_10m++;
      if (meta.last_failed_height)
        stats.num_failing++;
      const uint64_t age = now - receive_time + (now == receive_time);
      agebytes[age].txs++;
      agebytes[age].bytes += meta.weight;
      if (meta.double_spend_seen)
        ++stats.num_double_spends;
      return true;
    }, false, include_unrelayed_txes);
    stats.bytes_med = epee::misc_utils::median(weights);
    if (stats.txs_total > 1)
    {
      /* looking for 98th percentile */
      size_t end = stats.txs_total * 0.02;
      uint64_t delta, factor;
      std::map<uint64_t, txpool_histo>::iterator it, i2;
      if (end)
      {
        /* If enough txs, spread the first 98% of results across
         * the first 9 bins, drop final 2% in last bin.
         */
        it = agebytes.end();
        size_t cumulative_num = 0;
        /* Since agebytes is not empty and end is nonzero, the
         * below loop can always run at least once.
         */
        do {
          --it;
          cumulative_num += it->second.txs;
        } while (it != agebytes.begin() && cumulative_num < end);
        stats.histo_98pc = it->first;
        factor = 9;
        delta = it->first;
        stats.histo.resize(10);
      } else
      {
        /* If not enough txs, don't reserve the last slot;
         * spread evenly across all 10 bins.
         */
        stats.histo_98pc = 0;
        it = agebytes.end();
        factor = stats.txs_total > 9 ? 10 : stats.txs_total;
        delta = now - stats.oldest;
        stats.histo.resize(factor);
      }
      if (!delta)
        delta = 1;
      for (i2 = agebytes.begin(); i2 != it; i2++)
      {
        size_t i = (i2->first * factor - 1) / delta;
        stats.histo[i].txs += i2->second.txs;
        stats.histo[i].bytes += i2->second.bytes;
      }
      for (; i2 != agebytes.end(); i2++)
      {
        stats.histo[factor].txs += i2->second.txs;
        stats.histo[factor].bytes += i2->second.bytes;
      }
    }
  }
  //------------------------------------------------------------------
  //TODO: investigate whether boolean return is appropriate
  bool tx_memory_pool::get_transactions_and_spent_keys_info(std::vector<tx_info>& tx_infos, std::vector<spent_key_image_info>& key_image_infos, bool include_sensitive_data) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    tx_infos.reserve(m_blockchain.get_txpool_tx_count());
    key_image_infos.reserve(m_blockchain.get_txpool_tx_count());
    m_blockchain.for_all_txpool_txes([&tx_infos, key_image_infos, include_sensitive_data](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref *bd){
      tx_info txi;
      txi.id_hash = epee::string_tools::pod_to_hex(txid);
      txi.tx_blob = blobdata(bd->data(), bd->size());
      transaction tx;
      if (!parse_and_validate_tx_from_blob(*bd, tx))
      {
        MERROR("Failed to parse tx from txpool");
        // continue
        return true;
      }
      tx.set_hash(txid);
      txi.tx_json = obj_to_json_str(tx);
      txi.blob_size = bd->size();
      txi.weight = meta.weight;
      txi.fee = meta.fee;
      txi.kept_by_block = meta.kept_by_block;
      txi.max_used_block_height = meta.max_used_block_height;
      txi.max_used_block_id_hash = epee::string_tools::pod_to_hex(meta.max_used_block_id);
      txi.last_failed_height = meta.last_failed_height;
      txi.last_failed_id_hash = epee::string_tools::pod_to_hex(meta.last_failed_id);
      // In restricted mode we do not include this data:
      txi.receive_time = include_sensitive_data ? meta.receive_time : 0;
      txi.relayed = meta.relayed;
      // In restricted mode we do not include this data:
      txi.last_relayed_time = include_sensitive_data ? meta.last_relayed_time : 0;
      txi.do_not_relay = meta.do_not_relay;
      txi.double_spend_seen = meta.double_spend_seen;
      tx_infos.push_back(std::move(txi));
      return true;
    }, true, include_sensitive_data);

    txpool_tx_meta_t meta;
    for (const key_images_container::value_type& kee : m_spent_key_images) {
      const crypto::key_image& k_image = kee.first;
      const std::unordered_set<crypto::hash>& kei_image_set = kee.second;
      spent_key_image_info ki;
      ki.id_hash = epee::string_tools::pod_to_hex(k_image);
      for (const crypto::hash& tx_id_hash : kei_image_set)
      {
        if (!include_sensitive_data)
        {
          try
          {
            if (!m_blockchain.get_txpool_tx_meta(tx_id_hash, meta))
            {
              MERROR("Failed to get tx meta from txpool");
              return false;
            }
            if (meta.is_sensitive())
              // Do not include that transaction if in restricted mode and the public network does not have it
              continue;
          }
          catch (const std::exception &e)
          {
            MERROR("Failed to get tx meta from txpool: " << e.what());
            return false;
          }
        }
        ki.txs_hashes.push_back(epee::string_tools::pod_to_hex(tx_id_hash));
      }
      // Only return key images for which we have at least one tx that we can show for them
      if (!ki.txs_hashes.empty())
        key_image_infos.push_back(ki);
    }
    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::get_pool_for_rpc(std::vector<cryptonote::rpc::tx_in_pool>& tx_infos, cryptonote::rpc::key_images_with_tx_hashes& key_image_infos) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    tx_infos.reserve(m_blockchain.get_txpool_tx_count());
    key_image_infos.reserve(m_blockchain.get_txpool_tx_count());
    m_blockchain.for_all_txpool_txes([&tx_infos, key_image_infos](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref *bd){
      cryptonote::rpc::tx_in_pool txi;
      txi.tx_hash = txid;
      if (!parse_and_validate_tx_from_blob(*bd, txi.tx))
      {
        MERROR("Failed to parse tx from txpool");
        // continue
        return true;
      }
      txi.tx.set_hash(txid);
      txi.blob_size = bd->size();
      txi.weight = meta.weight;
      txi.fee = meta.fee;
      txi.kept_by_block = meta.kept_by_block;
      txi.max_used_block_height = meta.max_used_block_height;
      txi.max_used_block_hash = meta.max_used_block_id;
      txi.last_failed_block_height = meta.last_failed_height;
      txi.last_failed_block_hash = meta.last_failed_id;
      txi.receive_time = meta.receive_time;
      txi.relayed = meta.relayed;
      txi.last_relayed_time = meta.last_relayed_time;
      txi.do_not_relay = meta.do_not_relay;
      txi.double_spend_seen = meta.double_spend_seen;
      tx_infos.push_back(txi);
      return true;
    }, true, false);

    for (const key_images_container::value_type& kee : m_spent_key_images) {
      std::vector<crypto::hash> tx_hashes;
      const std::unordered_set<crypto::hash>& kei_image_set = kee.second;
      for (const crypto::hash& tx_id_hash : kei_image_set)
      {
        txpool_tx_meta_t meta;
        if (m_blockchain.get_txpool_tx_meta(tx_id_hash, meta) && !meta.is_sensitive())
          tx_hashes.push_back(tx_id_hash);
      }

      const crypto::key_image& k_image = kee.first;
      if (!tx_hashes.empty())
        key_image_infos[k_image] = std::move(tx_hashes);
    }
    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::check_for_key_images(const std::vector<crypto::key_image>& key_images, std::vector<bool>& spent, bool include_sensitive_data) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);

    spent.clear();

    // (a transaction is looked at once, however many of its key images somebody asks for, and however often)
    std::unordered_map<crypto::hash, bool> looked_at;
    for (const auto& image : key_images)
    {
      const auto found = m_spent_key_images.find(image);
      bool is_spent = false;
      if (found != m_spent_key_images.end())
      {
        // as in get_transactions_and_spent_keys_info: without sensitive data, a key image
        // counts only if at least one transaction spends it that the public network has
        for (const crypto::hash& tx_id_hash : found->second)
        {
          try
          {
            auto known = looked_at.find(tx_id_hash);
            if (known == looked_at.end())
            {
              txpool_tx_meta_t meta;
              if (!m_blockchain.get_txpool_tx_meta(tx_id_hash, meta))
              {
                MERROR("Failed to get tx meta from txpool");
                return false;
              }
              known = looked_at.emplace(tx_id_hash, (include_sensitive_data || !meta.is_sensitive()) && spends(tx_id_hash, meta)).first;
            }
            if (known->second)
            {
              is_spent = true;
              break;
            }
          }
          catch (const std::exception &e)
          {
            MERROR("Failed to get tx meta from txpool: " << e.what());
            return false;
          }
        }
      }
      spent.push_back(is_spent);
    }

    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::get_transaction(const crypto::hash& id, cryptonote::blobdata& txblob) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    try
    {
      return m_blockchain.get_txpool_tx_blob(id, txblob);
    }
    catch (const std::exception &e)
    {
      return false;
    }
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::on_blockchain_inc(uint64_t new_block_height, const crypto::hash& top_block_id)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    m_input_cache.clear();
    m_parsed_tx_cache.clear();
    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::on_blockchain_dec(uint64_t new_block_height, const crypto::hash& top_block_id)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    m_input_cache.clear();
    m_parsed_tx_cache.clear();
    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::have_tx(const crypto::hash &id) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    return m_blockchain.get_db().txpool_has_tx(id);
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::have_broadcasted_tx(const crypto::hash &id) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    txpool_tx_meta_t meta;
    return m_blockchain.get_txpool_tx_meta(id, meta) && !meta.is_sensitive();
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::have_tx_keyimges_as_spent(const transaction_prefix& tx, const crypto::hash &id) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    for(const auto& in: tx.vin)
    {
      CHECKED_GET_SPECIFIC_VARIANT(in, const txin_to_key, tokey_in, true);//should never fail
      if(have_tx_keyimg_as_spent(tokey_in.k_image, id))
         return true;
    }
    return false;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::have_tx_keyimg_as_spent(const crypto::key_image& key_im, const crypto::hash &id) const
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    const key_images_container::const_iterator found = m_spent_key_images.find(key_im);
    if (found == m_spent_key_images.end())
      return false;
    for (const crypto::hash &txid: found->second)
    {
      txpool_tx_meta_t meta;
      if (txid != id && (!m_blockchain.get_txpool_tx_meta(txid, meta) || spends(txid, meta)))
        return true;
    }
    return false;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::spends(const crypto::hash &txid, txpool_tx_meta_t meta) const
  {
    return can_spend(meta) && holds_now(txid, meta, m_blockchain.get_txpool_tx_blob(txid));
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::lock() const
  {
    m_transactions_lock.lock();
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::unlock() const
  {
    m_transactions_lock.unlock();
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::check_tx_inputs(const std::function<cryptonote::transaction&(void)> &get_tx, const crypto::hash &txid, uint64_t &max_used_block_height, crypto::hash &max_used_block_id, tx_verification_context &tvc, bool kept_by_block) const
  {
    if (!kept_by_block)
    {
      const std::unordered_map<crypto::hash, std::tuple<bool, tx_verification_context, uint64_t, crypto::hash>>::const_iterator i = m_input_cache.find(txid);
      if (i != m_input_cache.end())
      {
        max_used_block_height = std::get<2>(i->second);
        max_used_block_id = std::get<3>(i->second);
        tvc = std::get<1>(i->second);
        return std::get<0>(i->second);
      }
    }
    bool ret = m_blockchain.check_tx_inputs(get_tx(), max_used_block_height, max_used_block_id, tvc, kept_by_block);
    if (!kept_by_block)
    {
      if (m_input_cache.size() >= MAX_INPUT_CACHE_SIZE)
        m_input_cache.clear();
      m_input_cache.insert(std::make_pair(txid, std::make_tuple(ret, tvc, max_used_block_height, max_used_block_id)));
    }
    return ret;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::is_transaction_ready_to_go(txpool_tx_meta_t& txd, const crypto::hash &txid, const cryptonote::blobdata &txblob, transaction &tx) const
  {
    struct transction_parser
    {
      transction_parser(const cryptonote::blobdata &txblob, const crypto::hash &txid, transaction &tx): txblob(txblob), txid(txid), tx(tx), parsed(false) {}
      cryptonote::transaction &operator()()
      {
        if (!parsed)
        {
          if (!parse_checked_tx_from_blob(txblob, tx))
            throw std::runtime_error("failed to parse transaction blob");
          tx.set_hash(txid);
          parsed = true;
        }
        return tx;
      }
      const cryptonote::blobdata &txblob;
      const crypto::hash &txid;
      transaction &tx;
      bool parsed;
    } lazy_tx(txblob, txid, tx);

    //not the best implementation at this time, sorry :(
    //check is ring_signature already checked ?
    if(txd.max_used_block_id == null_hash)
    {//not checked, lets try to check

      if(failed_on_this_chain(txd))
        return false;//we already sure that this tx is broken for this height

      tx_verification_context tvc;
      if(!check_tx_inputs([&lazy_tx]()->cryptonote::transaction&{ return lazy_tx(); }, txid, txd.max_used_block_height, txd.max_used_block_id, tvc))
      {
        note_failure(txd, lazy_tx());
        return false;
      }
    }else
    {
      if(txd.max_used_block_height >= m_blockchain.get_current_blockchain_height())
        return false;
      if(true)
      {
        //if we already failed on this height and id, skip actual ring signature check
        if(failed_on_this_chain(txd))
          return false;
        //check ring signature again, it is possible (with very small chance) that this transaction become again valid
        tx_verification_context tvc;
        if(!check_tx_inputs([&lazy_tx]()->cryptonote::transaction&{ return lazy_tx(); }, txid, txd.max_used_block_height, txd.max_used_block_id, tvc))
        {
          note_failure(txd, lazy_tx());
          return false;
        }
      }
    }
    //if we here, transaction seems valid, but, anyway, check for key_images collisions with blockchain, just to be sure
    if(m_blockchain.have_tx_keyimges_as_spent(lazy_tx()))
    {
      txd.double_spend_seen = true;
      return false;
    }

    //transaction is ok.
    return true;
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::note_failure(txpool_tx_meta_t &txd, const transaction &tx) const
  {
    const uint64_t top = m_blockchain.get_current_blockchain_height() - 1;
    const crypto::hash top_id = m_blockchain.get_block_id_by_height(top);
    const bool for_top_only = m_blockchain.may_hold_later(tx);
    txd.last_failed_height = top;
    txd.last_failed_id = top_id;
    txd.failure_for_top_only = for_top_only;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::failed_on_this_chain(const txpool_tx_meta_t &txd) const
  {
    if (txd.last_failed_id == null_hash)
      return false;
    const uint64_t height = m_blockchain.get_current_blockchain_height();
    if (txd.last_failed_height >= height || txd.last_failed_id != m_blockchain.get_block_id_by_height(txd.last_failed_height))
      return false;
    return !txd.failure_for_top_only || txd.last_failed_height + 1 == height;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::inputs_still_hold(const txpool_tx_meta_t &meta, const cryptonote::blobdata &txblob) const
  {
    if (tax_window_passed(meta))
      return false;
    if (meta.max_used_block_id == null_hash || m_blockchain.get_block_id_by_height(meta.max_used_block_height) != meta.max_used_block_id)
      return false;
    transaction tx;
    return parse_and_validate_tx_base_from_blob(txblob, tx) && !m_blockchain.have_tx_keyimges_as_spent(tx);
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::holds_now(const crypto::hash &txid, txpool_tx_meta_t &meta, const cryptonote::blobdata &txblob) const
  {
    if (tax_window_passed(meta))
      return false;
    if (inputs_still_hold(meta, txblob))
      return true;
    // Whatever was put down about it was for the chain of that time.
    meta.max_used_block_height = meta.last_failed_height = 0;
    meta.max_used_block_id = meta.last_failed_id = null_hash;
    transaction tx;
    return is_transaction_ready_to_go(meta, txid, txblob, tx);
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::inputs_hold(const crypto::hash &txid, txpool_tx_meta_t &meta, const cryptonote::blobdata &txblob, std::chrono::steady_clock::duration &time_left) const
  {
    if (tax_window_passed(meta))
      return false;
    transaction tx;
    if (meta.max_used_block_id != null_hash)
      return inputs_still_hold(meta, txblob) || is_transaction_ready_to_go(meta, txid, txblob, tx);

    // it has never held
    if (time_left <= std::chrono::steady_clock::duration::zero())
      return false;
    // (Whatever was put down when a block was made. That was for the chain of that time.)
    meta.last_failed_height = 0;
    meta.last_failed_id = null_hash;
    const std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
    const bool holds = is_transaction_ready_to_go(meta, txid, txblob, tx);
    time_left -= std::chrono::steady_clock::now() - start;
    return holds;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::tax_window_passed(const txpool_tx_meta_t &meta) const
  {
    return meta.get_tax_slot() < m_blockchain.oldest_tax_slot_now();
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::have_key_images(const std::unordered_set<crypto::key_image>& k_images, const transaction_prefix& tx)
  {
    for(size_t i = 0; i!= tx.vin.size(); i++)
    {
      CHECKED_GET_SPECIFIC_VARIANT(tx.vin[i], const txin_to_key, itk, false);
      if(k_images.count(itk.k_image))
        return true;
    }
    return false;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::append_key_images(std::unordered_set<crypto::key_image>& k_images, const transaction_prefix& tx)
  {
    for(size_t i = 0; i!= tx.vin.size(); i++)
    {
      CHECKED_GET_SPECIFIC_VARIANT(tx.vin[i], const txin_to_key, itk, false);
      auto i_res = k_images.insert(itk.k_image);
      CHECK_AND_ASSERT_MES(i_res.second, false, "internal error: key images pool cache - inserted duplicate image in set: " << itk.k_image);
    }
    return true;
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::mark_double_spend(const transaction &tx)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    bool changed = false;
    std::vector<crypto::hash> changed_txids;
    LockedTXN lock(m_blockchain.get_db());
    for(size_t i = 0; i!= tx.vin.size(); i++)
    {
      CHECKED_GET_SPECIFIC_VARIANT(tx.vin[i], const txin_to_key, itk, void());
      const key_images_container::const_iterator it = m_spent_key_images.find(itk.k_image);
      if (it != m_spent_key_images.end())
      {
        for (const crypto::hash &txid: it->second)
        {
          txpool_tx_meta_t meta;
          if (!m_blockchain.get_txpool_tx_meta(txid, meta))
          {
            MERROR("Failed to find tx meta in txpool");
            // continue, not fatal
            continue;
          }
          if (!meta.double_spend_seen)
          {
            MDEBUG("Marking " << txid << " as double spending " << itk.k_image);
            meta.double_spend_seen = true;
            changed = true;
            changed_txids.push_back(txid);
            try
            {
              m_blockchain.update_txpool_tx(txid, meta);
            }
            catch (const std::exception &e)
            {
              changed_txids.pop_back();
              MERROR("Failed to update tx meta: " << e.what());
              // continue, not fatal
            }
          }
        }
      }
    }
    lock.commit();
    if (!changed_txids.empty())
    {
      // Include updated metadata in incremental pool replies.
      const time_t now = time(NULL);
      for (const auto &txid : changed_txids)
      {
        const auto it = m_added_txs_by_id.find(txid);
        if (it != m_added_txs_by_id.end())
          it->second.receive_time = now;
      }
    }
    if (changed)
      ++m_cookie;
  }
  //---------------------------------------------------------------------------------
  std::string tx_memory_pool::print_pool(bool short_format) const
  {
    std::stringstream ss;
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    m_blockchain.for_all_txpool_txes([&ss, short_format](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref *txblob) {
      ss << "id: " << txid << std::endl;
      if (!short_format) {
        cryptonote::transaction tx;
        if (!parse_and_validate_tx_from_blob(*txblob, tx))
        {
          MERROR("Failed to parse tx from txpool");
          return true; // continue
        }
        ss << obj_to_json_str(tx) << std::endl;
      }
      ss << "blob_size: " << (short_format ? "-" : std::to_string(txblob->size())) << std::endl
        << "weight: " << meta.weight << std::endl
        << "fee: " << print_money(meta.fee) << std::endl
        << "kept_by_block: " << (meta.kept_by_block ? 'T' : 'F') << std::endl
        << "double_spend_seen: " << (meta.double_spend_seen ? 'T' : 'F') << std::endl
        << "max_used_block_height: " << meta.max_used_block_height << std::endl
        << "max_used_block_id: " << meta.max_used_block_id << std::endl
        << "last_failed_height: " << meta.last_failed_height << std::endl
        << "last_failed_id: " << meta.last_failed_id << std::endl;
      return true;
    }, !short_format);

    return ss.str();
  }
  //---------------------------------------------------------------------------------
  //TODO: investigate whether boolean return is appropriate
  bool tx_memory_pool::fill_block_template(block &bl, size_t median_weight, uint64_t already_generated_coins, size_t &total_weight, uint64_t &fee, uint64_t &expected_reward, uint8_t version, uint64_t height, bool include_sensitive)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);

    uint64_t best_coinbase = 0, coinbase = 0;
    total_weight = 0;
    fee = 0;
    
    //baseline empty block
    get_block_reward(median_weight, total_weight, already_generated_coins, best_coinbase, version, height);


    size_t max_total_weight_pre_v5 = (130 * median_weight) / 100 - CRYPTONOTE_COINBASE_BLOB_RESERVED_SIZE;
    size_t max_total_weight_v5 = 2 * median_weight - CRYPTONOTE_COINBASE_BLOB_RESERVED_SIZE;
    size_t max_total_weight = version >= 5 ? max_total_weight_v5 : max_total_weight_pre_v5;
    std::unordered_set<crypto::key_image> k_images;

    LOG_PRINT_L2("Filling block template, median weight " << median_weight << ", " << m_txs_by_fee_and_receive_time.size() << " txes in the pool");

    LockedTXN lock(m_blockchain.get_db());

    auto sorted_it = m_txs_by_fee_and_receive_time.begin();
    for (; sorted_it != m_txs_by_fee_and_receive_time.end(); ++sorted_it)
    {
      txpool_tx_meta_t meta;
      if (!m_blockchain.get_txpool_tx_meta(sorted_it->second, meta))
      {
        static bool warned = false;
        if (!warned)
          MERROR("  failed to find tx meta: " << sorted_it->second << " (will only print once)");
        warned = true;
        continue;
      }
      LOG_PRINT_L2("Considering " << sorted_it->second << ", weight " << meta.weight << ", current block weight " << total_weight << "/" << max_total_weight << ", current coinbase " << print_money(best_coinbase));

      // The block would tell everybody of it, and where it comes from
      if (meta.is_sensitive() && !(include_sensitive && meta.do_not_relay))
      {
        LOG_PRINT_L2("  the public network does not have it yet");
        continue;
      }

      // One that was in a block of an earlier version can be too heavy for one of this version. Nodes that
      // do not have it already would not take the block
      if (version >= HF_VERSION_PER_BYTE_FEE && meta.weight > get_transaction_weight_limit(version))
      {
        LOG_PRINT_L2("  heavier than a transaction may be");
        continue;
      }

      // Can not exceed maximum block weight
      if (max_total_weight < total_weight + meta.weight)
      {
        LOG_PRINT_L2("  would exceed maximum block weight");
        continue;
      }

      // A proof of stake block has no reward that its weight could lessen. Which of these it takes, the coin-age rule says
      // (Blockchain::create_pos_block())
      if (version >= HF_VERSION_ETH_POS)
      {
        coinbase = fee + meta.fee;
      }
      // start using the optimal filling algorithm from v5
      else if (version >= 5)
      {
        // If we're getting lower coinbase tx,
        // stop including more tx
        uint64_t block_reward;
        if(!get_block_reward(median_weight, total_weight + meta.weight, already_generated_coins, block_reward, version, height))
        {
          LOG_PRINT_L2("  would exceed maximum block weight");
          continue;
        }
        coinbase = block_reward + fee + meta.fee;
        if (coinbase < template_accept_threshold(best_coinbase))
        {
          LOG_PRINT_L2("  would decrease coinbase to " << print_money(coinbase));
          continue;
        }
      }
      else
      {
        // If we've exceeded the penalty free weight,
        // stop including more tx
        if (total_weight > median_weight)
        {
          LOG_PRINT_L2("  would exceed median block weight");
          break;
        }
      }

      cryptonote::blobdata txblob = m_blockchain.get_txpool_tx_blob(sorted_it->second);
      cryptonote::transaction tx;

      // Skip transactions that are not ready to be
      // included into the blockchain or that are
      // missing key images
      const cryptonote::txpool_tx_meta_t original_meta = meta;
      bool ready = false;
      try
      {
        ready = is_transaction_ready_to_go(meta, sorted_it->second, txblob, tx);
      }
      catch (const std::exception &e)
      {
        MERROR("Failed to check transaction readiness: " << e.what());
        // continue, not fatal
      }
      if (memcmp(&original_meta, &meta, sizeof(meta)))
      {
        try
	{
	  m_blockchain.update_txpool_tx(sorted_it->second, meta);
	}
        catch (const std::exception &e)
	{
	  MERROR("Failed to update tx meta: " << e.what());
	  // continue, not fatal
	}
      }
      if (!ready)
      {
        LOG_PRINT_L2("  not ready to go");
        continue;
      }
      if (have_key_images(k_images, tx))
      {
        LOG_PRINT_L2("  key images already seen");
        continue;
      }

      bl.tx_hashes.push_back(sorted_it->second);
      total_weight += meta.weight;
      fee += meta.fee;
      best_coinbase = coinbase;
      append_key_images(k_images, tx);
      LOG_PRINT_L2("  added, new block weight " << total_weight << "/" << max_total_weight << ", coinbase " << print_money(best_coinbase));
    }
    lock.commit();

    expected_reward = best_coinbase;
    LOG_PRINT_L2("Block template filled with " << bl.tx_hashes.size() << " txes, weight "
        << total_weight << "/" << max_total_weight << ", coinbase " << print_money(best_coinbase)
        << " (including " << print_money(fee) << " in fees)");
    return true;
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::get_claim_advice(uint64_t weight, uint64_t max_weight, uint8_t &claim) const
  {
    uint64_t free_weight = 0, step_weight = 0;
    if (!m_blockchain.get_claim_rule(free_weight, step_weight))
      return false;
    std::vector<pos::claim_candidate> candidates;
    {
      CRITICAL_REGION_LOCAL(m_transactions_lock);
      CRITICAL_REGION_LOCAL1(m_blockchain);
      uint64_t total = 0;
      for (const auto &entry: m_txs_by_fee_and_receive_time)
      {
        txpool_tx_meta_t meta;
        if (!m_blockchain.get_txpool_tx_meta(entry.second, meta) || meta.is_sensitive())
          continue;
        // as fill_block_template: no more than a block can weigh
        if (meta.weight > max_weight || total > max_weight - meta.weight)
          continue;
        total += meta.weight;
        candidates.push_back({meta.weight, rct::tax_claim_amount(meta.tax_claim)});
      }
    }
    claim = pos::claim_advice(std::move(candidates), weight, free_weight, step_weight, max_weight);
    return true;
  }
  //---------------------------------------------------------------------------------
  size_t tx_memory_pool::validate(uint8_t version)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    size_t tx_weight_limit = get_transaction_weight_limit(version);
    std::unordered_set<crypto::hash> remove;

    m_txpool_weight = 0;
    m_blockchain.for_all_txpool_txes([this, &remove, tx_weight_limit](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref*) {
      m_txpool_weight += meta.weight;
      if (meta.weight > tx_weight_limit) {
        LOG_PRINT_L1("Transaction " << txid << " is too big (" << meta.weight << " bytes), removing it from pool");
        remove.insert(txid);
      }
      else if (m_blockchain.have_tx(txid)) {
        LOG_PRINT_L1("Transaction " << txid << " is in the blockchain, removing it from pool");
        remove.insert(txid);
      }
      return true;
    }, false);

    size_t n_removed = 0;
    if (!remove.empty())
    {
      LockedTXN lock(m_blockchain.get_db());
      for (const crypto::hash &txid: remove)
      {
        try
        {
          cryptonote::blobdata txblob = m_blockchain.get_txpool_tx_blob(txid);
          cryptonote::transaction tx;
          if (!parse_and_validate_tx_from_blob(txblob, tx))
          {
            MERROR("Failed to parse tx from txpool");
            continue;
          }
          txpool_tx_meta_t meta;
          const bool sensitive = m_blockchain.get_txpool_tx_meta(txid, meta) && meta.is_sensitive();
          // remove tx from db first
          m_blockchain.remove_txpool_tx(txid);
          reduce_txpool_weight(get_transaction_weight(tx, txblob.size()));
          remove_transaction_keyimages(tx, txid);
          remove_tx_from_transient_lists(find_tx_in_sorted_container(txid), txid, sensitive);
          ++n_removed;
        }
        catch (const std::exception &e)
        {
          MERROR("Failed to remove invalid tx from pool");
          // continue
        }
      }
      if (!lock.commit())
        reload();
    }
    if (n_removed > 0)
      ++m_cookie;
    return n_removed;
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::add_tx_to_transient_lists(const crypto::hash& txid, double fee, time_t receive_time, bool sensitive)
  {

    time_t now = time(NULL);
    const std::unordered_map<crypto::hash, added_tx_info>::iterator it = m_added_txs_by_id.find(txid);
    if (it == m_added_txs_by_id.end())
    {
       m_added_txs_by_id[txid] = {now, sensitive};
    }
    else
    {
      // This tx was already added to the map earlier, probably because then it was in the "stem"
      // phase of Dandelion++ and now is in the "fluff" phase i.e. got broadcasted: We have to set
      // a new time for clients that are not allowed to see sensitive txs to make sure they will
      // see it now if they query incrementally
      it->second.receive_time = now;
      it->second.sensitive = sensitive;

      auto sorted_it = find_tx_in_sorted_container(txid);
      if (sorted_it == m_txs_by_fee_and_receive_time.end())
      {
        MDEBUG("Re-adding tx " << txid << " to tx pool, but it was not found in the sorted txs container");
      }
      else
      {
        m_txs_by_fee_and_receive_time.erase(sorted_it);
      }
    }
    m_txs_by_fee_and_receive_time.emplace(std::pair<double, time_t>(fee, receive_time), txid);

    // Don't check for "resurrected" txs in case of reorgs i.e. don't check in 'm_removed_txs_by_time'
    // whether we have that txid there and if yes remove it; this results in possible duplicates
    // where we return certain txids as deleted AND in the pool at the same time which requires
    // clients to process deleted ones BEFORE processing pool txs
    if (m_added_txs_start_time == (time_t)0)
    {
      m_added_txs_start_time = now;
    }
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::remove_tx_from_transient_lists(const cryptonote::sorted_tx_container::iterator& sorted_it, const crypto::hash& txid, bool sensitive)
  {
    if (sorted_it == m_txs_by_fee_and_receive_time.end())
    {
      LOG_PRINT_L1("Removing tx " << txid << " from tx pool, but it was not found in the sorted txs container!");
    }
    else
    {
      m_txs_by_fee_and_receive_time.erase(sorted_it);
    }

    const std::unordered_map<crypto::hash, added_tx_info>::iterator it = m_added_txs_by_id.find(txid);
    if (it != m_added_txs_by_id.end())
    {
       m_added_txs_by_id.erase(it);
    }
    else
    {
      MDEBUG("Removing tx " << txid << " from tx pool, but it was not found in the map of added txs");
    }
    track_removed_tx(txid, sensitive);
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::forget_unwritten_tx(const transaction_prefix &tx, const crypto::hash &txid, bool sensitive)
  {
    MERROR("Transaction " << txid << " is not added to the pool: the database could not write it");
    remove_transaction_keyimages(tx, txid);
    remove_tx_from_transient_lists(find_tx_in_sorted_container(txid), txid, sensitive);
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::track_removed_tx(const crypto::hash& txid, bool sensitive)
  {
    time_t now = time(NULL);
    m_removed_txs_by_time.insert(std::make_pair(now, removed_tx_info{txid, sensitive}));
    MDEBUG("Transaction removed from pool: txid " << txid << ", total entries in removed list now " << m_removed_txs_by_time.size());
    if (m_removed_txs_start_time == (time_t)0)
    {
      m_removed_txs_start_time = now;
    }

    // Simple system to make sure the list of removed ids does not swell to an unmanageable size: Set
    // an absolute size limit plus delete entries that are x minutes old (which is ok because clients
    // will sync with sensible time intervals and should not ask for incremental info e.g. 1 hour back)
    const int MAX_REMOVED = 20000;
    if (m_removed_txs_by_time.size() > MAX_REMOVED)
    {
      auto erase_it = m_removed_txs_by_time.begin();
      std::advance(erase_it, MAX_REMOVED / 4 + 1);
      m_removed_txs_by_time.erase(m_removed_txs_by_time.begin(), erase_it);
      m_removed_txs_start_time = m_removed_txs_by_time.begin()->first;
      MDEBUG("Erased old transactions from big removed list, leaving " << m_removed_txs_by_time.size());
    }
    else
    {
      time_t earliest = now - (30 * 60);  // 30 minutes
      std::map<time_t, removed_tx_info>::iterator from, to;
      from = m_removed_txs_by_time.begin();
      to = m_removed_txs_by_time.lower_bound(earliest);
      int distance = std::distance(from, to);
      if (distance > 0)
      {
        m_removed_txs_by_time.erase(from, to);
        m_removed_txs_start_time = earliest;
        MDEBUG("Erased " << distance << " old transactions from removed list, leaving " << m_removed_txs_by_time.size());
      }
    }
  }
  //---------------------------------------------------------------------------------
  bool tx_memory_pool::init(size_t max_txpool_weight)
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);

    m_txpool_max_weight = max_txpool_weight ? max_txpool_weight : DEFAULT_TXPOOL_MAX_WEIGHT;
    m_txs_by_fee_and_receive_time.clear();
    m_added_txs_by_id.clear();
    m_added_txs_start_time = (time_t)0;
    m_removed_txs_by_time.clear();
    m_removed_txs_start_time = (time_t)0;
    m_spent_key_images.clear();
    m_txpool_weight = 0;
    std::vector<crypto::hash> remove;

    // first add the not kept by block, then the kept by block,
    // to avoid rejection due to key image collision
    for (int pass = 0; pass < 2; ++pass)
    {
      const bool kept = pass == 1;
      bool r = m_blockchain.for_all_txpool_txes([this, &remove, kept](const crypto::hash &txid, const txpool_tx_meta_t &meta, const cryptonote::blobdata_ref *bd) {
        if (!!kept != !!meta.kept_by_block)
          return true;
        cryptonote::transaction_prefix tx;
        if (!parse_and_validate_tx_prefix_from_blob(*bd, tx))
        {
          MWARNING("Failed to parse tx from txpool, removing");
          remove.push_back(txid);
          return true;
        }
        if (!insert_key_images(tx, txid, meta.kept_by_block))
        {
          MFATAL("Failed to insert key images from txpool tx");
          return false;
        }
        add_tx_to_transient_lists(txid, priority_of(meta), meta.receive_time, meta.is_sensitive());
        m_txpool_weight += meta.weight;
        return true;
      }, true);
      if (!r)
        return false;
    }
    if (!remove.empty())
    {
      LockedTXN lock(m_blockchain.get_db());
      for (const auto &txid: remove)
      {
        try
        {
          m_blockchain.remove_txpool_tx(txid);
        }
        catch (const std::exception &e)
        {
          MWARNING("Failed to remove corrupt transaction: " << txid);
          // ignore error
        }
      }
      lock.commit();
    }

    m_cookie = 0;

    // Ignore deserialization error
    return true;
  }
  //---------------------------------------------------------------------------------
  void tx_memory_pool::reload()
  {
    CRITICAL_REGION_LOCAL(m_transactions_lock);
    CRITICAL_REGION_LOCAL1(m_blockchain);
    // what these hold may go by blocks that did not last either
    m_input_cache.clear();
    m_parsed_tx_cache.clear();
    const uint64_t cookie = m_cookie;
    m_needs_reload = true;
    try
    {
      if (init(m_txpool_max_weight))
        m_needs_reload = false;
      else
        MERROR("Failed to read the transaction pool from the database");
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to read the transaction pool from the database: " << e.what());
    }
    // init() starts to count anew, and whoever has looked at the cookie has to see a change
    m_cookie = cookie + 1;
  }

  //---------------------------------------------------------------------------------
  bool tx_memory_pool::deinit()
  {
    return true;
  }
}
