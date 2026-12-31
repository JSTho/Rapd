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
#include "include_base_utils.h"

#include <chrono>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <queue>
#include <boost/utility.hpp>

#include "string_tools.h"
#include "syncobj.h"
#include "math_helper.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_basic/verification_context.h"
#include "blockchain_db/blockchain_db.h"
#include "crypto/hash.h"
#include "rpc/core_rpc_server_commands_defs.h"
#include "rpc/message_data_structs.h"

namespace cryptonote
{
  class Blockchain;
  /************************************************************************/
  /*                                                                      */
  /************************************************************************/

  //! pair of <transaction fee, transaction hash> for organization
  typedef std::pair<std::pair<double, std::time_t>, crypto::hash> tx_by_fee_and_receive_time_entry;

  class txCompare
  {
  public:
    bool operator()(const tx_by_fee_and_receive_time_entry& a, const tx_by_fee_and_receive_time_entry& b) const
    {
      // sort by greatest first, not least
      if (a.first.first > b.first.first) return true;
      if (a.first.first < b.first.first) return false;

      if (a.first.second < b.first.second) return true;
      if (a.first.second > b.first.second) return false;

      return memcmp(a.second.data, b.second.data, sizeof(crypto::hash)) < 0;
    }
  };

  //! container for sorting transactions by fee per unit size
  typedef std::set<tx_by_fee_and_receive_time_entry, txCompare> sorted_tx_container;

  /**
   * @brief Transaction pool, handles transactions which are not part of a block
   *
   * This class handles all transactions which have been received, but not as
   * part of a block.
   *
   * This handling includes:
   *   storing the transactions
   *   organizing the transactions by fee per weight unit
   *   taking/giving transactions to and from various other components
   *   saving the transactions to disk on shutdown
   *   helping create a new block template by choosing transactions for it
   *
   */
  class tx_memory_pool: boost::noncopyable
  {
  public:
    /**
     * @copydoc add_tx(transaction&, tx_verification_context&, bool, bool, uint8_t)
     *
     * @param id the transaction's hash
     * @param tx_weight the transaction's weight
     */
    bool add_tx(transaction &tx, const crypto::hash &id, const cryptonote::blobdata &blob, size_t tx_weight, tx_verification_context& tvc, bool kept_by_block, bool relayed, bool do_not_relay, uint8_t version);

    /**
     * @brief add a transaction to the transaction pool
     *
     * Most likely the transaction will come from the network, but it is
     * also possible for transactions to come from popped blocks during
     * a reorg, or from local clients creating a transaction and
     * submitting it to the network
     *
     * @param tx the transaction to be added
     * @param tvc return-by-reference status about the transaction verification
     * @param kept_by_block has this transaction been in a block?
     * @param relayed was this transaction from the network or a local client?
     * @param do_not_relay to avoid relaying the transaction to the network
     * @param version the version used to create the transaction
     *
     * @return true if the transaction passes validations, otherwise false
     */
    bool add_tx(transaction &tx, tx_verification_context& tvc, bool kept_by_block, bool relayed, bool do_not_relay, uint8_t version);

    /**
     * @brief look for what speaks against a transaction before its proofs are checked
     *
     * To check the range proofs and the signatures is nearly all of the work for a transaction. Some are refused
     * for reasons that the peer that has passed them on is not to blame for, so it can go on with them for ever:
     * these have to be found first. (add_tx looks for them again, as they can have changed by then.)
     *
     * @param tx a transaction that came alone, and not with a block
     * @param id its hash
     * @param tvc return-by-reference: why it is refused
     *
     * @return false if it is refused
     */
    bool check_before_proofs(const transaction &tx, const crypto::hash &id, tx_verification_context &tvc);

    /**
     * @brief takes a transaction with the given hash from the pool
     *
     * @param id the hash of the transaction
     * @param tx return-by-reference the transaction taken
     * @param tx_weight return-by-reference the transaction's weight
     * @param fee the transaction fee
     * @param relayed return-by-reference was transaction relayed to us by the network?
     * @param do_not_relay return-by-reference is transaction not to be relayed to the network?
     * @param double_spend_seen return-by-reference was a double spend seen for that transaction?
     *
     * @return true unless the transaction cannot be found in the pool
     */
    bool take_tx(const crypto::hash &id, transaction &tx, size_t& tx_weight, uint64_t& fee, bool &relayed, bool &do_not_relay, bool &double_spend_seen);

    /**
     * @copydoc take_tx(const crypto::hash&, transaction&, size_t&, uint64_t&, bool&, bool&, bool&)
     *
     * @param meta return-by-reference all that the pool knew about the transaction
     */
    bool take_tx(const crypto::hash &id, transaction &tx, txpool_tx_meta_t &meta);

    /**
     * @brief puts a transaction that was taken from the pool back, as it was
     *
     * Nothing about it is checked again.
     *
     * @param id the hash of the transaction
     * @param tx the transaction
     * @param meta what take_tx() returned about it
     *
     * @return false if the database could not take it
     */
    bool put_back_tx(const crypto::hash &id, const transaction &tx, const txpool_tx_meta_t &meta);

    /**
     * @brief sees to transactions that came with a block when no block beside the main chain needs them any more
     *
     * One that the pool would take now if it came by itself stays as if it had done so. The others
     * leave the pool. It is as if they had never been there: they can come again. (If the inputs of
     * very many did not hold when they came, only some of them are checked once more: see inputs_hold().)
     *
     * @param ids the hashes of the transactions, in the pool or not (any more)
     */
    void release_block_txs(const std::vector<crypto::hash> &ids);

    /**
     * @brief checks if the pool has a transaction with the given hash
     *
     * @param id the hash to look for
     *
     * @return true if the transaction is in the pool, otherwise false
     */
    bool have_tx(const crypto::hash &id) const;

    /**
     * @brief checks if the pool has a transaction with the given hash, and others may know that it does
     *
     * @param id the hash to look for
     *
     * @return true if the transaction is in the pool, unless it came from a user of this node and the public
     *   network does not have it yet
     */
    bool have_broadcasted_tx(const crypto::hash &id) const;

    /**
     * @brief tells the pool that a peer has sent a transaction that is in the pool already
     *
     * If it came from a user of this node, and the public network was not known to have it, nobody else was told of
     * it until now. The node has to treat it as one that it sees for the first time: whoever sends it could be
     * trying to find out where it comes from.
     *
     * @param id the hash of the transaction
     * @param just_broadcasted return-by-reference one entry: whether nobody had it until now, as in set_relayed()
     *
     * @return true if it was such a transaction, and its inputs hold: it is to be passed on
     */
    bool came_from_peer(const crypto::hash &id, std::vector<bool> &just_broadcasted);

    /**
     * @brief action to take when notified of a block added to the blockchain
     *
     * Currently does nothing
     *
     * @param new_block_height the height of the blockchain after the change
     * @param top_block_id the hash of the new top block
     *
     * @return true
     */
    bool on_blockchain_inc(uint64_t new_block_height, const crypto::hash& top_block_id);

    /**
     * @brief action to take when notified of a block removed from the blockchain
     *
     * Currently does nothing
     *
     * @param new_block_height the height of the blockchain after the change
     * @param top_block_id the hash of the new top block
     *
     * @return true
     */
    bool on_blockchain_dec(uint64_t new_block_height, const crypto::hash& top_block_id);

    /**
     * @brief action to take periodically
     *
     * Currently checks transaction pool for stale ("stuck") transactions, and for those that can never
     * hold again
     */
    void on_idle();

    /**
     * @brief remove transactions that can never hold again
     *
     * A transaction names the outputs that it uses by their places in the chain. If the blocks that have
     * them make way for others, the outputs can move, and the transaction does not hold any more. It
     * stays in the pool for as long as these blocks can come back. After that it would only keep its
     * sender waiting, whose wallet does not use the money again while the transaction is in the pool.
     */
    void remove_dead_transactions();

    /**
     * @brief locks the transaction pool
     */
    void lock() const;

    /**
     * @brief unlocks the transaction pool
     */
    void unlock() const;

    // load/store operations

    /**
     * @brief loads pool state (if any) from disk, and initializes pool
     *
     * @param max_txpool_weight the max weight in bytes
     *
     * @return true
     */
    bool init(size_t max_txpool_weight = 0);

    /**
     * @brief reads the pool's lists in memory again from the database
     *
     * For when a change of the pool did not last because the database could not write it: the
     * lists went by it already. Does not throw. If the database cannot be read either, the lists
     * are not complete, and it is to be tried again: see needs_reload().
     */
    void reload();

    /**
     * @brief whether the lists are not complete, because the last reload() has failed
     *
     * Until another one has worked the pool takes no transaction but those of blocks. It cannot
     * tell whether one spends what another one spends already, and with two of them in the
     * database the pool could not be read any more, not even at the next start.
     */
    bool needs_reload() const { return m_needs_reload; }

    /**
     * @brief attempts to save the transaction pool state to disk
     *
     * Currently fails (returns false) if the data directory from init()
     * does not exist and cannot be created, but returns true even if
     * saving to disk is unsuccessful.
     *
     * @return true in most cases (see above)
     */
    bool deinit();

    /**
     * @brief Chooses transactions for a block to include
     *
     * @param bl return-by-reference the block to fill in with transactions
     * @param median_weight the current median block weight
     * @param already_generated_coins the current total number of coins "minted"
     * @param total_weight return-by-reference the total weight of the new block
     * @param fee return-by-reference the total of fees from the included transactions
     * @param expected_reward return-by-reference the total reward awarded to the miner finding this block, including transaction fees
     * @param version hard fork version to use for consensus rules
     * @param include_sensitive whether transactions that their owner keeps for himself (do_not_relay) can be among them
     *
     * @return true
     */
    bool fill_block_template(block &bl, size_t median_weight, uint64_t already_generated_coins, size_t &total_weight, uint64_t &fee, uint64_t &expected_reward, uint8_t version, uint64_t height, bool include_sensitive = true);

    /**
     * @brief the least coin-age claim with which a transaction of this weight would be in a block made from the pool now
     * (pos::claim_advice over the transactions that the public network has)
     *
     * @param weight the transaction's weight
     * @param max_weight what the transactions of a block may weigh together
     * @param claim the claim byte (rct::tax_claim_amount): 0 in quiet times, 255 if no claim gets it into the next block
     *
     * @return false if proof of stake is off
     */
    bool get_claim_advice(uint64_t weight, uint64_t max_weight, uint8_t &claim) const;

    /**
     * @brief get a list of all transactions in the pool
     *
     * @param txs return-by-reference the list of transactions
     * @param include_unrelayed_txes include unrelayed txes in the result
     *
     */
    void get_transactions(std::vector<transaction>& txs, bool include_unrelayed_txes = true) const;

    /**
     * @brief get a list of all transaction hashes in the pool
     *
     * @param txs return-by-reference the list of transactions
     * @param include_unrelayed_txes include unrelayed txes in the result
     *
     */
    void get_transaction_hashes(std::vector<crypto::hash>& txs, bool include_unrelayed_txes = true) const;

    /**
     * @brief get (weight, fee, receive time) for all transaction in the pool
     *
     * @param txs return-by-reference that data
     * @param include_unrelayed_txes include unrelayed txes in the result
     *
     */
    void get_transaction_backlog(std::vector<tx_backlog_entry>& backlog, bool include_unrelayed_txes = true) const;

    /**
     * @brief get a summary statistics of all transaction hashes in the pool
     *
     * @param stats return-by-reference the pool statistics
     * @param include_unrelayed_txes include unrelayed txes in the result
     *
     */
    void get_transaction_stats(struct txpool_stats& stats, bool include_unrelayed_txes = true) const;

    /**
     * @brief get information about all transactions and key images in the pool
     *
     * see documentation on tx_info and spent_key_image_info for more details
     *
     * @param tx_infos return-by-reference the transactions' information
     * @param key_image_infos return-by-reference the spent key images' information
     * @param include_sensitive_data include unrelayed txes and fields that are sensitive to the node privacy
     *
     * @return true
     */
    bool get_transactions_and_spent_keys_info(std::vector<tx_info>& tx_infos, std::vector<spent_key_image_info>& key_image_infos, bool include_sensitive_data = true) const;

    /**
     * @brief get information about all transactions and key images in the pool
     *
     * see documentation on tx_in_pool and key_images_with_tx_hashes for more details
     *
     * @param tx_infos [out] the transactions' information
     * @param key_image_infos [out] the spent key images' information
     *
     * @return true
     */
    bool get_pool_for_rpc(std::vector<cryptonote::rpc::tx_in_pool>& tx_infos, cryptonote::rpc::key_images_with_tx_hashes& key_image_infos) const;

    /**
     * @brief check for presence of key images in the pool
     *
     * As in have_tx_keyimg_as_spent, a transaction does not count if its inputs do not hold on the chain
     * as it is now: a wallet would take its owner's output for spent.
     *
     * @param key_images [in] vector of key images to check
     * @param spent [out] vector of bool to return
     * @param include_sensitive_data whether to count key images spent only by transactions that were not relayed
     *
     * @return true unless the pool could not be read
     */
    bool check_for_key_images(const std::vector<crypto::key_image>& key_images, std::vector<bool>& spent, bool include_sensitive_data = true) const;

    /**
     * @brief get a specific transaction from the pool
     *
     * @param h the hash of the transaction to get
     * @param tx return-by-reference the transaction blob requested
     *
     * @return true if the transaction is found, otherwise false
     */
    bool get_transaction(const crypto::hash& h, cryptonote::blobdata& txblob) const;

    /**
     * @brief get a list of all relayable transactions and their hashes
     *
     * "relayable" in this case means:
     *   nonzero fee
     *   hasn't been relayed too recently
     *   isn't old enough that relaying it is considered harmful
     * Note a transaction can be "relayable" even if do_not_relay is true
     *
     * @param txs return-by-reference the transactions and their hashes
     *
     * @return true
     */
    bool get_relayable_transactions(std::vector<std::pair<crypto::hash, cryptonote::blobdata>>& txs) const;

    /**
     * @brief tell the pool that certain transactions were just relayed
     *
     * One that its owner did not want to be relayed is like the others from now on. One that nobody else was to be
     * told of stays a secret if it has left this node over an anonymity network only.
     *
     * @param txs the list of transactions (and their hashes)
     * @param just_broadcasted true if a tx was just broadcasted
     * @param public_zone whether the public network has them now, and not an anonymity network only
     *
     */
    void set_relayed(const std::vector<std::pair<crypto::hash, cryptonote::blobdata>>& txs, std::vector<bool> &just_broadcasted, bool public_zone);

    /**
     * @brief get the total number of transactions in the pool
     *
     * @return the number of transactions in the pool
     */
    size_t get_transactions_count(bool include_unrelayed_txes = true) const;

    /**
     * @brief get a string containing human-readable pool information
     *
     * @param short_format whether to use a shortened format for the info
     *
     * @return the string
     */
    std::string print_pool(bool short_format) const;

    /**
     * @brief remove transactions from the pool which are no longer valid
     *
     * With new versions of the currency, what conditions render a transaction
     * invalid may change.  This function clears those which were received
     * before a version change and no longer conform to requirements.
     *
     * @param version the version the transactions must conform to
     *
     * @return the number of transactions removed
     */
    size_t validate(uint8_t version);

     /**
      * @brief return the cookie
      *
      * @return the cookie
      */
    uint64_t cookie() const { return m_cookie; }

    /**
     * @brief reduce the cumulative txpool weight by the weight provided
     *
     * @param weight the weight to reduce the total txpool weight by
     */
    void reduce_txpool_weight(size_t weight);

    /**
     * @brief information about a single transaction
     */
    struct tx_details
    {
      cryptonote::blobdata tx_blob; //!< the transaction's binary blob
      size_t weight;  //!< the transaction's weight
      uint64_t fee;  //!< the transaction's fee amount
      crypto::hash max_used_block_id;  //!< the hash of the highest block referenced by an input
      uint64_t max_used_block_height;  //!< the height of the highest block referenced by an input

      //! whether or not the transaction has been in a block before
      /*! if the transaction was returned to the pool from the blockchain
       *  due to a reorg, then this will be true
       */
      bool kept_by_block;  

      //! the highest block the transaction referenced when last checking it failed
      /*! if verifying a transaction's inputs fails, it's possible this is due
       *  to a reorg since it was created (if it used recently created outputs
       *  as inputs).
       */
      uint64_t last_failed_height;  

      //! the hash of the highest block the transaction referenced when last checking it failed
      /*! if verifying a transaction's inputs fails, it's possible this is due
       *  to a reorg since it was created (if it used recently created outputs
       *  as inputs).
       */
      crypto::hash last_failed_id;

      time_t receive_time;  //!< the time when the transaction entered the pool

      time_t last_relayed_time;  //!< the last time the transaction was relayed to the network
      bool relayed;  //!< whether or not the transaction has been relayed to the network
      bool do_not_relay; //!< to avoid relay this transaction to the network

      bool double_spend_seen; //!< true iff another tx was seen double spending this one
    };

    /**
     * @brief get information about a single transaction
     */
    bool get_transaction_info(const crypto::hash &txid, tx_details &td, bool include_sensitive_data) const;

    /**
     * @brief get information about multiple transactions
     */
    bool get_transactions_info(const epee::span<const crypto::hash> txids, std::vector<std::pair<crypto::hash, tx_details>>& txs, bool include_sensitive_data = false, size_t max_tx_count = 0) const;

    /**
     * @brief get transactions not in the passed set
     */
    bool get_complement(std::vector<crypto::hash> hashes, std::vector<cryptonote::blobdata> &txes) const;

    /**
     * @brief get info necessary for update of pool-related info in a wallet, preferably incremental
     *
     * @return true on success, false on error
     */
    bool get_pool_info(time_t start_time, bool include_sensitive, size_t max_tx_count, std::vector<std::pair<crypto::hash, tx_details>>& added_txs, std::vector<crypto::hash>& remaining_added_txids, std::vector<crypto::hash>& removed_txs, bool& incremental) const;

  private:

    /**
     * @brief Constructor
     *
     * @param bchs a Blockchain class instance, for getting chain info
     */
    tx_memory_pool(Blockchain& bchs);

    /**
     * @brief insert key images into m_spent_key_images
     *
     * @return true on success, false on error
     */
    bool insert_key_images(const transaction_prefix &tx, const crypto::hash &txid, bool kept_by_block);

    /**
     * @brief remove old transactions from the pool
     *
     * After a certain time, it is assumed that a transaction which has not
     * yet been mined will likely not be mined.  These transactions are removed
     * from the pool to avoid buildup. In the proof of stake era, so is one that came
     * alone as soon as its tax window has passed (tax_window_passed()).
     *
     * @return true
     */
    bool remove_stuck_transactions();

    /**
     * @brief remove transactions that spend an output of another one that holds
     *
     * They do not hold any more: see have_tx_keyimg_as_spent(). Of those that spend the same output
     * only one can be in the pool, besides others that came with a block and stay for as long as it may
     * need them.
     *
     * @param tx the transaction that holds
     * @param id its hash
     *
     * @return false if the database could not remove one
     */
    bool remove_rivals(const transaction_prefix &tx, const crypto::hash &id);

    /**
     * @brief check if the key images of a transaction in the pool count as spent
     *
     * @param txid the transaction's hash
     * @param meta what the pool knows about it
     *
     * @return true if its inputs hold on the chain as it is now
     */
    bool spends(const crypto::hash &txid, txpool_tx_meta_t meta) const;

    /**
     * @brief look for what the pool has against a transaction that came alone
     *
     * Whoever has passed it on is not to blame for any of this.
     *
     * @param tx the transaction
     * @param id its hash
     * @param weight its weight
     * @param fee what it pays
     * @param tvc return-by-reference: why it is refused
     *
     * @return false if it is refused: it has timed out here before, is not of the kind of the network tax or does not
     * fit the current slot for it (in the proof of stake era), pays too little, or spends what one in the pool does
     */
    bool check_against_pool(const transaction &tx, const crypto::hash &id, uint64_t weight, uint64_t fee, tx_verification_context &tvc);

    /**
     * @brief refuse a transaction that came alone, because its inputs do not hold
     *
     * @param tx the transaction
     * @param tvc what is known about it. Returns whether the peer is to blame that has passed it on
     */
    void refuse_inputs(const transaction_prefix &tx, tx_verification_context &tvc) const;

    /**
     * @brief check if a transaction in the pool has a given spent key image
     *
     * A transaction that came with a block and whose inputs did not hold does not count. Its
     * signatures may be made up: then it has nothing to do with the owner of the output, and
     * must not keep the owner's transaction out. One that held once, but does not any more since
     * the chain has changed, does not count either: its owner has to make another one.
     *
     * @param key_im the spent key image to look for
     * @param id a transaction that does not count either: the one that it is asked for
     *
     * @return true if the spent key image is present, otherwise false
     */
    bool have_tx_keyimg_as_spent(const crypto::key_image& key_im, const crypto::hash &id) const;

    /**
     * @brief check if any spent key image in a transaction is in the pool
     *
     * Checks if any of the spent key images in a given transaction are present
     * in any of the other transactions in the transaction pool.
     *
     * @note see tx_pool::have_tx_keyimg_as_spent
     *
     * @param tx the transaction to check spent key images of
     * @param id its hash
     *
     * @return true if any spent key images are present in the pool, otherwise false
     */
    bool have_tx_keyimges_as_spent(const transaction_prefix& tx, const crypto::hash &id) const;

    /**
     * @brief check if the inputs of a transaction in the pool still hold, by what is known of them
     *
     * They held when they were checked, the blocks that have the outputs that they refer to are
     * still on the chain, and nothing on the chain has spent them since. (Signatures are not
     * checked again. After a change of the chain this can be false for a valid transaction.)
     * In the proof of stake era its tax window has not passed either: this and the functions
     * below are false for one whose window has (tax_window_passed()).
     *
     * @param meta what the pool knows about the transaction
     * @param txblob the transaction
     *
     * @return true if they still hold
     */
    bool inputs_still_hold(const txpool_tx_meta_t &meta, const cryptonote::blobdata &txblob) const;

    /**
     * @brief check if the inputs of a transaction in the pool hold on the chain as it is now
     *
     * As inputs_still_hold(), but if that cannot tell, they are checked again, whatever has been put
     * down about them before.
     *
     * @param txid the transaction's hash
     * @param meta what the pool knows about the transaction: may be changed, for update_txpool_tx()
     * @param txblob the transaction
     *
     * @return true if they hold
     */
    bool holds_now(const crypto::hash &txid, txpool_tx_meta_t &meta, const cryptonote::blobdata &txblob) const;

    /**
     * @brief check if the chain that this node has would take a transaction that is in the pool
     *
     * As inputs_still_hold(), but if the chain has changed since they were checked, they are checked again.
     *
     * @param txid the transaction's hash
     * @param meta what the pool knows about the transaction: may be changed, for update_txpool_tx()
     * @param txblob the transaction
     * @param time_left how long transactions whose inputs have never held may still be checked: is reduced.
     *        When a checkpoint becomes final there can be very many of them at once, and all may be made up
     *
     * @return true if its inputs hold. False if they never have, and there is no time left to look at them again
     */
    bool inputs_hold(const crypto::hash &txid, txpool_tx_meta_t &meta, const cryptonote::blobdata &txblob, std::chrono::steady_clock::duration &time_left) const;

    /**
     * @brief in the proof of stake era: whether no block of the current slot or of a later one can take a transaction of the
     * pool any more, as the slot that it counts its network tax to is too old. Peers refuse it then (and blame nobody)
     *
     * @param meta what the pool knows about the transaction
     */
    bool tax_window_passed(const txpool_tx_meta_t &meta) const;

    /**
     * @brief forget a transaction's spent key images
     *
     * Spent key images are stored separately from transactions for
     * convenience/speed, so this is part of the process of removing
     * a transaction from the pool.
     *
     * @param tx the transaction
     * @param txid the transaction's hash
     *
     * @return false if any key images to be removed cannot be found, otherwise true
     */
    bool remove_transaction_keyimages(const transaction_prefix& tx, const crypto::hash &txid);

    /**
     * @brief check if any of a transaction's spent key images are present in a given set
     *
     * @param kic the set of key images to check against
     * @param tx the transaction to check
     *
     * @return true if any key images present in the set, otherwise false
     */
    static bool have_key_images(const std::unordered_set<crypto::key_image>& kic, const transaction_prefix& tx);

    /**
     * @brief append the key images from a transaction to the given set
     *
     * @param kic the set of key images to append to
     * @param tx the transaction
     *
     * @return false if any append fails, otherwise true
     */
    static bool append_key_images(std::unordered_set<crypto::key_image>& kic, const transaction_prefix& tx);

    /**
     * @brief check if a transaction is a valid candidate for inclusion in a block
     *
     * @param txd the transaction to check (and info about it)
     * @param txid the txid of the transaction to check
     * @param txblob the transaction blob to check
     * @param tx the parsed transaction, if successful
     *
     * @return true if the transaction is good to go, otherwise false
     */
    bool is_transaction_ready_to_go(txpool_tx_meta_t& txd, const crypto::hash &txid, const cryptonote::blobdata &txblob, transaction&tx) const;

    /**
     * @brief puts down in the transaction's record that its inputs do not hold on the chain of now
     *
     * The failure stands while the chain has its top block of now (see failed_on_this_chain()): the outputs of the rings
     * and the key images up to it stay what they were. But a ring member that the chain does not have yet, or that is still
     * locked, can be there and free once the chain has grown: a node that has gone over to a shorter branch gets there later
     * than the node of the wallet. Such a failure stands only as long as that block is the top.
     */
    void note_failure(txpool_tx_meta_t &txd, const transaction &tx) const;

    /**
     * @brief whether what note_failure() has put down holds for the chain of now
     */
    bool failed_on_this_chain(const txpool_tx_meta_t &txd) const;

    /**
     * @brief mark all transactions double spending the one passed
     */
    void mark_double_spend(const transaction &tx);

    /**
     * @brief prune lowest fee/byte txes till we're not above bytes
     *
     * if bytes is 0, use m_txpool_max_weight
     */
    void prune(size_t bytes = 0);

    void add_tx_to_transient_lists(const crypto::hash& txid, double fee, time_t receive_time, bool sensitive);
    void remove_tx_from_transient_lists(const cryptonote::sorted_tx_container::iterator& sorted_it, const crypto::hash& txid, bool sensitive);
    void track_removed_tx(const crypto::hash& txid, bool sensitive);

    /**
     * @brief takes a transaction out of the lists again that the database could not write
     *
     * Its key images would stay spent in memory otherwise: the transaction would be refused from then
     * on, on its own as a double spend, and with the block that holds it as already there.
     */
    void forget_unwritten_tx(const transaction_prefix &tx, const crypto::hash &txid, bool sensitive);

    //TODO: confirm the below comments and investigate whether or not this
    //      is the desired behavior
    //! map key images to transactions which spent them
    /*! this seems odd, but it seems that multiple transactions can exist
     *  in the pool which both have the same spent key.  This would happen
     *  in the event of a reorg where someone creates a new/different
     *  transaction on the assumption that the original will not be in a
     *  block again.
     */
    typedef std::unordered_map<crypto::key_image, std::unordered_set<crypto::hash> > key_images_container;

#if defined(DEBUG_CREATE_BLOCK_TEMPLATE)
public:
#endif
    mutable epee::critical_section m_transactions_lock;  //!< lock for the pool
#if defined(DEBUG_CREATE_BLOCK_TEMPLATE)
private:
#endif

    //! container for spent key images from the transactions in the pool
    key_images_container m_spent_key_images;  

    //TODO: this time should be a named constant somewhere, not hard-coded
    //! interval on which to check for stale/"stuck" transactions
    epee::math_helper::once_a_time_seconds<30> m_remove_stuck_tx_interval;

    //TODO: look into doing this better
    //!< container for transactions organized by fee per size and receive time
    sorted_tx_container m_txs_by_fee_and_receive_time;

    std::atomic<uint64_t> m_cookie; //!< incremented at each change

    struct added_tx_info
    {
      time_t receive_time;
      bool sensitive;
    };

    // Info when transactions entered the pool, accessible by txid
    std::unordered_map<crypto::hash, added_tx_info> m_added_txs_by_id;

    // Info at what time the pool started to track the adding of transactions
    time_t m_added_txs_start_time;

    struct removed_tx_info
    {
      crypto::hash txid;
      bool sensitive;
    };

    // Info about transactions that were removed from the pool, ordered by the time
    // of deletion
    std::multimap<time_t, removed_tx_info> m_removed_txs_by_time;

    // Info how far back in time the list of removed tx ids currently reaches
    // (it gets shortened periodically to prevent overflow)
    time_t m_removed_txs_start_time;

    /**
     * @brief get an iterator to a transaction in the sorted container
     *
     * @param id the hash of the transaction to look for
     *
     * @return an iterator, possibly to the end of the container if not found
     */
    sorted_tx_container::iterator find_tx_in_sorted_container(const crypto::hash& id) const;

    //! cache/call Blockchain::check_tx_inputs results
    bool check_tx_inputs(const std::function<cryptonote::transaction&(void)> &get_tx, const crypto::hash &txid, uint64_t &max_used_block_height, crypto::hash &max_used_block_id, tx_verification_context &tvc, bool kept_by_block = false) const;

    //! transactions which are unlikely to be included in blocks
    /*! These transactions are kept in RAM in case they *are* included
     *  in a block eventually, but this container is not saved to disk.
     */
    std::unordered_set<crypto::hash> m_timed_out_transactions;

    Blockchain& m_blockchain;  //!< reference to the Blockchain object

    size_t m_txpool_max_weight;
    size_t m_txpool_weight;
    std::atomic<bool> m_needs_reload;

    mutable std::unordered_map<crypto::hash, std::tuple<bool, tx_verification_context, uint64_t, crypto::hash>> m_input_cache;

    std::unordered_map<crypto::hash, transaction> m_parsed_tx_cache;

    friend struct BlockchainAndPool;
  };
}
