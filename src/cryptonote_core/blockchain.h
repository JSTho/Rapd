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
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#if BOOST_VERSION >= 107400
#include <boost/serialization/library_version_type.hpp>
#endif
#include <boost/function/function_fwd.hpp>
#include <boost/serialization/serialization.hpp>
#include <boost/serialization/version.hpp>
#include <boost/serialization/list.hpp>
#include <boost/multi_index_container.hpp>
#include <boost/multi_index/global_fun.hpp>
#include <boost/multi_index/hashed_index.hpp>
#include <boost/multi_index/member.hpp>
#include <atomic>
#include <chrono>
#include <functional>
#include <unordered_map>
#include <unordered_set>

#include "span.h"
#include "syncobj.h"
#include "string_tools.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "common/util.h"
#include "cryptonote_protocol/cryptonote_protocol_defs.h"
#include "rpc/core_rpc_server_commands_defs.h"
#include "cryptonote_basic/difficulty.h"
#include "cryptonote_tx_utils.h"
#include "cryptonote_basic/verification_context.h"
#include "crypto/hash.h"
#include "checkpoints/checkpoints.h"
#include "cryptonote_basic/hardfork.h"
#include "blockchain_db/blockchain_db.h"
#include "pos_chain.h"
#include "trusted_history.h"
#include "common/data_cache.h"
#include "common/recursive_shared_mutex.h"

namespace tools { class Notify; class threadpool; }

namespace cryptonote
{
  // where Blockchain::have_block() found a block
  enum { HAVE_BLOCK_MAIN_CHAIN, HAVE_BLOCK_ALT_CHAIN, HAVE_BLOCK_INVALID };

  class tx_memory_pool;
  struct test_options;

  /** Declares ways in which the BlockchainDB backend should be told to sync
   *
   */
  enum blockchain_db_sync_mode
  {
    db_defaultsync, //!< user didn't specify, use db_async
    db_sync,  //!< handle syncing calls instead of the backing db, synchronously
    db_async, //!< handle syncing calls instead of the backing db, asynchronously
    db_nosync //!< Leave syncing up to the backing db (safest, but slowest because of disk I/O)
  };

  /** 
   * @brief Callback routine that returns checkpoints data for specific network type
   * 
   * @param network network type
   * 
   * @return checkpoints data, empty span if there ain't any checkpoints for specific network type
   */
  typedef std::function<const epee::span<const unsigned char>(cryptonote::network_type network)> GetCheckpointsCallback;

  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  class Blockchain
  {
  public:
    /**
     * @brief Now-defunct (TODO: remove) struct from in-memory blockchain
     */
    struct transaction_chain_entry
    {
      transaction tx;
      uint64_t m_keeper_block_height;
      size_t m_blob_size;
      std::vector<uint64_t> m_global_output_indexes;
    };

    /**
     * @brief container for passing a block and metadata about it on the blockchain
     */
    struct block_extended_info
    {
      block   bl; //!< the block
      uint64_t height; //!< the height of the block in the blockchain
      size_t block_cumulative_weight; //!< the weight of the block
      difficulty_type cumulative_difficulty; //!< the accumulated difficulty after that block
      uint64_t already_generated_coins; //!< the total coins minted after that block
      std::vector<crypto::hash> txs_brought; //!< those of its transactions that the pool has because of this block
      std::shared_ptr<const std::vector<transaction>> own_txs; //!< its transactions, if they came with it and not through the pool (see add_new_block())
    };

    /**
     * @brief Blockchain destructor
     */
    ~Blockchain();

    /**
     * @brief Initialize the Blockchain state
     *
     * @param db a pointer to the backing store to use for the blockchain
     * @param nettype network type
     * @param offline true if running offline, else false
     * @param test_options test parameters
     * @param fixed_difficulty fixed difficulty for testing purposes; 0 means disabled
     * @param get_checkpoints if set, will be called to get checkpoints data
     *
     * @return true on success, false if any initialization steps fail
     */
    bool init(BlockchainDB* db, const network_type nettype = MAINNET, bool offline = false, const cryptonote::test_options *test_options = NULL, difficulty_type fixed_difficulty = 0, const GetCheckpointsCallback& get_checkpoints = nullptr);

    /**
     * @brief Uninitializes the blockchain state
     *
     * Saves to disk any state that needs to be maintained
     *
     * @return true on success, false if any uninitialization steps fail
     */
    bool deinit();

    /**
     * @brief assign a set of blockchain checkpoint hashes
     *
     * @param chk_pts the set of checkpoints to assign
     */
    /**
     * @brief get a set of blockchain checkpoint hashes
     *
     * @return set of blockchain checkpoint hashes
     */
    const checkpoints& get_checkpoints() const { return m_checkpoints; }

    void set_checkpoints(checkpoints&& chk_pts) { m_checkpoints = chk_pts; }

    /**
     * @brief get blocks and transactions from blocks based on start height and count
     *
     * @param start_offset the height on the blockchain to start at
     * @param count the number of blocks to get, if there are as many after start_offset
     * @param blocks return-by-reference container to put result blocks in
     * @param txs return-by-reference container to put result transactions in
     *
     * @return false if start_offset > blockchain height, else true
     */
    bool get_blocks(uint64_t start_offset, size_t count, std::vector<std::pair<cryptonote::blobdata,block>>& blocks, std::vector<cryptonote::blobdata>& txs) const;

    /**
     * @brief get blocks from blocks based on start height and count
     *
     * @param start_offset the height on the blockchain to start at
     * @param count the number of blocks to get, if there are as many after start_offset
     * @param blocks return-by-reference container to put result blocks in
     *
     * @return false if start_offset > blockchain height, else true
     */
    bool get_blocks(uint64_t start_offset, size_t count, std::vector<std::pair<cryptonote::blobdata,block>>& blocks) const;

    /**
     * @brief compiles a list of all blocks stored as alternative chains
     *
     * @param blocks return-by-reference container to put result blocks in
     *
     * @return true
     */
    bool get_alternative_blocks(std::vector<block>& blocks) const;

    /**
     * @brief returns the number of alternative blocks stored
     *
     * @return the number of alternative blocks stored
     */
    size_t get_alternative_blocks_count() const;

    /**
     * @brief gets a block's hash given a height
     *
     * @param height the height of the block
     *
     * @return the hash of the block at the requested height, or a zeroed hash if there is no such block
     */
    crypto::hash get_block_id_by_height(uint64_t height) const;

    /**
     * @brief gets the block with a given hash
     *
     * @param h the hash to look for
     * @param blk return-by-reference variable to put result block in
     * @param orphan if non-NULL, will be set to true if not in the main chain, false otherwise
     *
     * @return true if the block was found, else false
     */
    bool get_block_by_hash(const crypto::hash &h, block &blk, bool *orphan = NULL) const;

    /**
     * @brief what the node knows about a block besides the block itself
     */
    struct block_details
    {
      bool orphan; //!< the block is not in the main chain
      uint64_t depth; //!< the number of blocks that the main chain has above the block's height
      difficulty_type difficulty; //!< the difficulty of the block, 0 if it is not known
      difficulty_type cumulative_difficulty; //!< the accumulated difficulty of the block's chain after that block
      size_t weight; //!< the weight of the block, 0 if it is not known (that of an alternative block before proof of stake)
    };

    /**
     * @brief gets the block with a given hash, and what the node knows about it
     *
     * An alternative block has values of its own. The main chain has another block at its height, or none: an alternative
     * chain can be the longer one.
     *
     * @param h the hash to look for
     * @param blk return-by-reference variable to put result block in
     * @param details return-by-reference variable to put the rest in
     *
     * @return true if the block was found, else false
     */
    bool get_block_by_hash(const crypto::hash &h, block &blk, block_details &details) const;

    /**
     * @brief performs some preprocessing on a group of incoming blocks to speed up verification
     *
     * @param blocks a list of incoming blocks
     *
     * @return false on erroneous blocks, else true
     */
    bool prepare_handle_incoming_blocks(const std::vector<block_complete_entry>  &blocks, bool vouched = false);

    /**
     * @brief incoming blocks post-processing, cleanup, and disk sync
     *
     * @param force_sync if true, and Blockchain is handling syncing to disk, always sync
     *
     * @return false if the database could not take the blocks: none of them was added, whatever was
     *         said of each before, and nothing that was found in them counts against their sender
     */
    bool cleanup_handle_incoming_blocks(bool force_sync = false);

    /**
     * @brief search the blockchain for a transaction by hash
     *
     * @param id the hash to search for
     *
     * @return true if the tx exists, else false
     */
    bool have_tx(const crypto::hash &id) const;

    /**
     * @brief check if any key image in a transaction has already been spent
     *
     * @param tx the transaction to check
     *
     * @return true if any key image is already spent in the blockchain, else false
     */
    bool have_tx_keyimges_as_spent(const transaction &tx) const;

    /**
     * @brief check if key images are already spent on the blockchain
     *
     * @param key_imgs the key images to search for
     *
     * @return true at element `i` iff `key_imgs[i]` is already spent in the blockchain, else false
     */
    std::vector<bool> have_tx_keyimges_as_spent(const epee::span<const crypto::key_image> key_imgs) const;

    /**
     * @brief check if a key image is already spent on the blockchain
     *
     * Whenever a transaction output is used as an input for another transaction
     * (a true input, not just one of a mixing set), a key image is generated
     * and stored in the transaction in order to prevent double spending.  If
     * this key image is seen again, the transaction using it is rejected.
     *
     * @param key_im the key image to search for
     *
     * @return true if the key image is already spent in the blockchain, else false
     */
    bool have_tx_keyimg_as_spent(const crypto::key_image &key_im) const;

    /**
     * @brief get the current height of the blockchain
     *
     * @return the height
     */
    uint64_t get_current_blockchain_height() const;

    /**
     * @brief get the hash of the most recent block on the blockchain
     *
     * @return the hash
     */
    crypto::hash get_tail_id() const;

    /**
     * @brief get the height and hash of the most recent block on the blockchain
     *
     * @param height return-by-reference variable to store the height in
     *
     * @return the hash
     */
    crypto::hash get_tail_id(uint64_t& height) const;

    /**
     * @brief returns the difficulty target the next block to be added must meet
     *
     * @return the target
     */
    difficulty_type get_difficulty_for_next_block();

    /**
     * @brief adds a block to the blockchain
     *
     * Adds a new block to the blockchain.  If the block's parent is not the
     * current top of the blockchain, the block may be added to an alternate
     * chain.  If the block does not belong, is already in the blockchain
     * or an alternate chain, or is invalid, return false.
     *
     * @param bl_ the block to be added
     * @param bvc metadata about the block addition's success/failure
     * @param own_txs for a block that the trusted block vouches for (vouches_for()): its transactions, in its order, with the
     *     ids that it names. They do not go through the pool, they can lack their proofs, and their proofs are not checked
     *
     * @return true on successful addition to the blockchain, else false
     */
    bool add_new_block(const block& bl_, block_verification_context& bvc, const std::shared_ptr<const std::vector<transaction>> &own_txs = nullptr);

    /**
     * @brief clears the blockchain and starts a new one
     *
     * @param b the first block in the new chain (the genesis block)
     *
     * @return true on success, else false
     */
    bool reset_and_set_genesis_block(const block& b);

    /**
     * @brief creates a new block to mine against
     *
     * @param b return-by-reference block to be filled in
     * @param miner_address address new coins for the block will go to
     * @param di return-by-reference tells the miner what the difficulty target is
     * @param height return-by-reference tells the miner what height it's mining against
     * @param expected_reward return-by-reference the total reward awarded to the miner finding this block, including transaction fees
     * @param ex_nonce extra data to be added to the miner transaction's extra
     * @param include_sensitive whether transactions that their owner keeps for himself (do_not_relay) can be in it
     *
     * @return true if block template filled in successfully, else false
     */
    bool create_block_template(block& b, const account_public_address& miner_address, difficulty_type& di, uint64_t& height, uint64_t& expected_reward, const blobdata& ex_nonce, bool include_sensitive = true);

    /**
     * @brief checks if a block is known about with a given hash
     *
     * This function checks the main chain, alternate chains, and invalid blocks
     * for a block with the given hash
     *
     * @param id the hash to search for
     *
     * @return true if the block is known, else false
     */
    bool have_block(const crypto::hash& id, int *where = NULL) const;

    /**
     * @brief gets the total number of transactions on the main chain
     *
     * @return the number of transactions on the main chain
     */
    size_t get_total_transactions() const;

    /**
     * @brief gets the hashes for a subset of the blockchain
     *
     * puts into list <ids> a list of hashes representing certain blocks
     * from the blockchain in reverse chronological order
     *
     * the blocks chosen, at the time of this writing, are:
     *   the most recent 11
     *   powers of 2 less recent from there, so 13, 17, 25, etc...
     *
     * @param ids return-by-reference list to put the resulting hashes in
     * @param current_height the current blockchain height, return-by-reference
     * @param also a block that is named as well, at its place, if it is on the chain
     *
     * @return true
     */
    bool get_short_chain_history(std::list<crypto::hash>& ids, uint64_t& current_height, const crypto::hash& also = crypto::null_hash) const;

    /**
     * @brief get recent block hashes for a foreign chain
     *
     * Find the split point between us and foreign blockchain and return
     * (by reference) the most recent common block hash along with up to
     * BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT additional (more recent) hashes.
     *
     * @param qblock_ids the foreign chain's "short history" (see get_short_chain_history)
     * @param hashes the hashes to be returned, return-by-reference
     * @param start_height the start height, return-by-reference
     * @param current_height the current blockchain height, return-by-reference
     *
     * @return true if a block found in common, else false
     */
    bool find_blockchain_supplement(const std::list<crypto::hash>& qblock_ids, std::vector<crypto::hash>& hashes, uint64_t& start_height, uint64_t& current_height) const;

    /**
     * @brief get recent block hashes for a foreign chain
     *
     * Find the split point between us and foreign blockchain and return
     * (by reference) the most recent common block hash along with up to
     * BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT additional (more recent) hashes.
     *
     * @param qblock_ids the foreign chain's "short history" (see get_short_chain_history)
     * @param resp return-by-reference the split height and subsequent blocks' hashes
     *
     * @return true if a block found in common, else false
     */
    bool find_blockchain_supplement(const std::list<crypto::hash>& qblock_ids, NOTIFY_RESPONSE_CHAIN_ENTRY::request& resp) const;

    /**
     * @brief find the most recent common point between ours and a foreign chain
     *
     * This function takes a list of block hashes from another node
     * on the network to find where the split point is between us and them.
     * This is used to see what to send another node that needs to sync.
     *
     * @param qblock_ids the foreign chain's "short history" (see get_short_chain_history)
     * @param starter_offset return-by-reference the most recent common block's height
     *
     * @return true if a block found in common, else false
     */
    bool find_blockchain_supplement(const std::list<crypto::hash>& qblock_ids, uint64_t& starter_offset) const;

    /**
     * @brief get recent blocks for a foreign chain
     *
     * This function gets recent blocks relative to a foreign chain, starting either at
     * a requested height or whatever height is the most recent ours and the foreign
     * chain have in common.
     *
     * @param req_start_block if non-zero, specifies a start point (otherwise find most recent commonality)
     * @param qblock_ids the foreign chain's "short history" (see get_short_chain_history)
     * @param blocks return-by-reference the blocks and their transactions
     * @param total_height return-by-reference our current blockchain height
     * @param top_hash return-by-reference top block hash
     * @param start_height return-by-reference the height of the first block returned
     * @param pruned whether to return full or pruned tx blobs
     * @param qblock_ids_exclusive when using qblock_ids, whether or not to include highest common block in response
     * @param max_count the max number of blocks to get
     *
     * @return true if a block found in common or req_start_block specified, else false
     */
    bool find_blockchain_supplement(const uint64_t req_start_block, const std::list<crypto::hash>& qblock_ids, std::vector<std::pair<std::pair<cryptonote::blobdata, crypto::hash>, std::vector<std::pair<crypto::hash, cryptonote::blobdata> > > >& blocks, uint64_t& total_height, crypto::hash& top_hash, uint64_t& start_height, bool pruned, bool get_miner_tx_hash, const bool qblock_ids_exclusive, size_t max_count) const;

    /**
     * @brief retrieves a set of blocks and their transactions, and possibly other transactions
     *
     * the request object encapsulates a list of block hashes and a (possibly empty) list of
     * transaction hashes.  for each block hash, the block is fetched along with all of that
     * block's transactions.  Any transactions requested separately are fetched afterwards.
     *
     * @param arg the request
     * @param rsp return-by-reference the response to fill in
     *
     * @return true unless any blocks or transactions are missing
     */
    bool handle_get_objects(NOTIFY_REQUEST_GET_OBJECTS::request& arg, NOTIFY_RESPONSE_GET_OBJECTS::request& rsp);

    /**
     * @brief get number of outputs of an amount past the minimum spendable age
     *
     * @param amount the output amount
     *
     * @return the number of mature outputs
     */
    uint64_t get_num_mature_outputs(uint64_t amount) const;

    /**
     * @brief get the public key for an output
     *
     * @param amount the output amount
     * @param global_index the output amount-global index
     *
     * @return the public key
     */
    crypto::public_key get_output_key(uint64_t amount, uint64_t global_index) const;

    /**
     * @brief gets specific outputs to mix with
     *
     * This function takes an RPC request for outputs to mix with
     * and creates an RPC response with the resultant output indices.
     *
     * Outputs to mix with are specified in the request.
     *
     * @param req the outputs to return
     * @param res return-by-reference the resultant output indices and keys
     *
     * @return true
     */
    bool get_outs(const COMMAND_RPC_GET_OUTPUTS_BIN::request& req, COMMAND_RPC_GET_OUTPUTS_BIN::response& res) const;

    /**
     * @brief gets an output's key and unlocked state
     *
     * @param amount in - the output amount
     * @param index in - the output global amount index
     * @param mask out - the output's RingCT mask
     * @param key out - the output's key
     * @param unlocked out - the output's unlocked state
     */
    void get_output_key_mask_unlocked(const uint64_t& amount, const uint64_t& index, crypto::public_key& key, rct::key& mask, bool& unlocked) const;

    /**
     * @brief gets per block distribution of outputs of a given amount
     *
     * @param amount the amount to get a distribution for
     * @param from_height the height before which we do not care about the data
     * @param to_height the height after which we do not care about the data
     * @param return-by-reference start_height the height of the first rct output
     * @param return-by-reference distribution the start offset of the first rct output in this block (same as previous if none)
     * @param return-by-reference base how many outputs of that amount are before the stated distribution
     */
    bool get_output_distribution(uint64_t amount, uint64_t from_height, uint64_t to_height, uint64_t &start_height, std::vector<uint64_t> &distribution, uint64_t &base) const;

    /**
     * @brief gets the global indices for outputs from a given transaction
     *
     * This function gets the global indices for all outputs belonging
     * to a specific transaction.
     *
     * @param tx_id the hash of the transaction to fetch indices for
     * @param indices return-by-reference the global indices for the transaction's outputs
     * @param n_txes how many txes in a row to get results for
     *
     * @return false if the transaction does not exist, or if no indices are found, otherwise true
     */
    bool get_tx_outputs_gindexs(const crypto::hash& tx_id, std::vector<uint64_t>& indexs) const;
    bool get_tx_outputs_gindexs(const crypto::hash& tx_id, size_t n_txes, std::vector<std::vector<uint64_t>>& indexs) const;

    /**
     * @brief stores the blockchain
     *
     * If Blockchain is handling storing of the blockchain (rather than BlockchainDB),
     * this initiates a blockchain save.
     *
     * @return true unless saving the blockchain fails
     */
    bool store_blockchain();

    /**
     * @brief validates a transaction's inputs
     *
     * validates a transaction's inputs as correctly used and not previously
     * spent.  also returns the hash and height of the most recent block
     * which contains an output that was used as an input to the transaction.
     * The transaction's rct signatures, if any, are expanded.
     *
     * @param tx the transaction to validate
     * @param pmax_used_block_height return-by-reference block height of most recent input
     * @param max_used_block_id return-by-reference block hash of most recent input
     * @param tvc returned information about tx verification
     * @param kept_by_block whether or not the transaction is from a previously-verified block
     *
     * @return false if any input is invalid, otherwise true
     */
    bool check_tx_inputs(transaction& tx, uint64_t& pmax_used_block_height, crypto::hash& max_used_block_id, tx_verification_context &tvc, bool kept_by_block = false);

    /**
     * @brief whether a transaction is of the kind that the network tax asks for (pos/pos_tax.h): from the start of proof
     * of stake every transaction has ring signatures of the tax type and pays no fee, and before there is no such type.
     * For the pool what counts is the next block. Sets tvc.
     */
    bool tax_kind_fits(const transaction &tx, tx_verification_context &tvc) const;

    /**
     * @brief whether a transaction may pay the stake address (check_pos_stake_payment()): where deposits count (proof of
     * stake blocks; on a test chain that starts from deposits, the blocks from its deposit_start_height on), one that pays
     * it must be a deposit that holds. For the pool what counts is the next block. Sets tvc.
     */
    bool stake_payment_fits(const transaction &tx, tx_verification_context &tvc) const;

    /**
     * @brief whether a transaction of the tax type may go into a block of a slot: its tax slot is that slot or one of the
     * tax window before it (pool: also the next slot)
     */
    bool tax_slot_fits(const transaction &tx, uint64_t slot, bool pool) const;

    /**
     * @brief for the pool, in the proof of stake era: whether a transaction of the tax type fits the current slot by this
     * node's clock, as tax_slot_fits() has it for the pool. One of another type does (tax_kind_fits() judges its type)
     */
    bool tax_slot_fits_now(const transaction &tx) const;

    /**
     * @brief the coin-age rule of proof of stake blocks (pos::claim_needed): the free part of the next block on top of the
     * chain, in bytes, and the step weight of this network; false if proof of stake is off
     */
    bool get_claim_rule(uint64_t &free_weight, uint64_t &step_weight) const;

    /**
     * @brief the free part of the next block on top of the chain, in millionths of a byte (pos::next_free_weight): what the
     * top block says, or the least one if that is not a proof of stake block
     */
    uint64_t get_pos_free_weight() const;

    /**
     * @brief whether a block can take a transaction of this weight with its coin-age claim, as its only one: false for
     * one that no block can take. True for one without the tax type, and before proof of stake.
     */
    bool claim_can_fit(const transaction &tx, uint64_t weight) const;

    /**
     * @brief for the pool, in the proof of stake era: the oldest slot that a transaction can count its tax to and go into a
     * block of the current slot by this node's clock. No block of that slot or of a later one takes a transaction that
     * counts its tax to an older slot. 0 before proof of stake
     */
    uint64_t oldest_tax_slot_now() const;

    /**
     * @brief the slot that the age of an output of the block at a height counts from, for the network tax: 0 for the
     * blocks before proof of stake, else the block's slot
     */
    uint64_t get_tax_creation_slot(uint64_t height) const;

    /**
     * @brief whether the inputs of a transaction can hold on the chain as it is now, by what can be seen without its signatures
     *
     * check_tx_inputs finds the same, and more. But by then the range proofs have been checked, and that and the signatures
     * are nearly all of the work.
     *
     * @param tx the transaction
     * @param tvc m_double_spend is set if a key image is spent
     *
     * @return false if a key image is spent on the chain, or if a ring has an output that is not there, or one that is locked
     */
    bool inputs_can_hold(const transaction_prefix &tx, tx_verification_context &tvc) const;

    /**
     * @brief checks the tax proofs of several transactions in several threads, before they are added to the pool one by one
     *
     * Their ring signatures are most of the work of add_tx(). What they need of the chain is looked up here under the lock,
     * and the signatures are then checked without it. The proofs that hold are noted, so add_tx() does not check them again.
     * It decides about every transaction, and it is the one that says what is wrong with one: this says nothing.
     *
     * @param txs the transactions, each with its hash set
     * @param kept_by_block whether they come with a block
     * @param tpool the threads
     */
    void check_tax_proofs_ahead(const std::vector<const transaction*> &txs, bool kept_by_block, tools::threadpool &tpool);

    /**
     * @brief whether a transaction whose inputs do not hold on this node's chain can hold on the chain of another honest node
     *
     * The last blocks of the other chain can be different ones, or there are more of them. And an output can be in a
     * ring as soon as the block after its own (CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE).
     *
     * @param tx the transaction
     *
     * @return true if a ring has an output of one of the last blocks, or one that this node does not have (yet), or one that is locked for a few more blocks
     */
    bool may_hold_elsewhere(const transaction_prefix &tx) const;

    /**
     * @brief whether a transaction whose inputs do not hold on this chain may hold once it has grown
     *
     * So it is if a ring has an output that this chain does not have (yet), or one that is still locked.
     *
     * @param tx the transaction
     *
     * @return true if it may
     */
    bool may_hold_later(const transaction_prefix &tx) const;

    /**
     * @brief get fee quantization mask
     *
     * The dynamic fee may be quantized, to mask out the last decimal places
     *
     * @return the fee quantized mask
     */
    static uint64_t get_fee_quantization_mask();

    /**
     * @brief get dynamic per kB or byte fee for a given block weight
     *
     * The dynamic fee is based on the block weight in a past window, and
     * the current block reward. It is expressed by kB before v8, and
     * per byte from v8.
     *
     * @param block_reward the current block reward
     * @param median_block_weight the median block weight in the past window
     * @param version hard fork version for rules and constants to use
     *
     * @return the fee
     */
    static uint64_t get_dynamic_base_fee(uint64_t block_reward, size_t median_block_weight, uint8_t version);

    /**
     * @brief get dynamic per kB or byte fee estimate for the next few blocks
     *
     * The dynamic fee is based on the block weight in a past window, and
     * the current block reward. It is expressed by kB before v8, and
     * per byte from v8.
     * This function calculates an estimate for a dynamic fee which will be
     * valid for the next grace_blocks
     *
     * @param grace_blocks number of blocks we want the fee to be valid for
     *
     * @return the fee estimate
     */
    uint64_t get_dynamic_base_fee_estimate(uint64_t grace_blocks) const;

    /**
     * @brief validate a transaction's fee
     *
     * This function validates the fee is enough for the transaction.
     * This is based on the weight of the transaction, and, after a
     * height threshold, on the average weight of transaction in a past window
     *
     * @param tx_weight the transaction weight
     * @param fee the fee
     *
     * @return true if the fee is enough, false otherwise
     */
    bool check_fee(size_t tx_weight, uint64_t fee) const;

    /**
     * @brief whether a fee is the one that the next block's rules ask for: none from the start of proof of stake on (the
     * network tax takes its place), and what check_fee() asks for before
     */
    bool fee_fits(size_t tx_weight, uint64_t fee) const;

    /**
     * @brief whether the pool passes on transactions that pay no fee: from the start of proof of stake on, when none pays
     * one (the network tax takes its place); before, as upstream, one without a fee stays with this node
     */
    bool relays_without_fee() const;

    /**
     * @brief how long a transaction can stay in the pool: 0 (no limit of the network tax) before proof of stake; after its
     * start, the seconds of the tax window and two slots, after which the slot that a transaction received then counts its
     * tax to is too old for every block
     */
    uint64_t tax_pool_lifetime() const;

    /**
     * @brief check that a transaction's outputs conform to current standards
     *
     * This function checks, for example at the time of this writing, that
     * each output is of the form a * 10^b (phrased differently, that if
     * written out would have only one non-zero digit in base 10).
     *
     * @param tx the transaction to check the outputs of
     * @param tvc returned info about tx verification
     *
     * @return false if any outputs do not conform, otherwise true
     */
    bool check_tx_outputs(const transaction& tx, tx_verification_context &tvc);

    /**
     * @brief gets the block weight limit based on recent blocks
     *
     * @return the limit
     */
    uint64_t get_current_cumulative_block_weight_limit() const;

    /**
     * @brief gets the block weight median based on recent blocks (same window as for the limit)
     *
     * @return the median
     */
    uint64_t get_current_cumulative_block_weight_median() const;

    /**
     * @brief gets the difficulty of the block with a given height
     *
     * @param i the height
     *
     * @return the difficulty
     */
    uint64_t block_difficulty(uint64_t i) const;

    /**
     * @brief gets blocks based on a list of block hashes
     *
     * @tparam t_ids_container a standard-iterable container
     * @tparam t_blocks_container a standard-iterable container
     * @tparam t_missed_container a standard-iterable container
     * @param block_ids a container of block hashes for which to get the corresponding blocks
     * @param blocks return-by-reference a container to store result blocks in
     * @param missed_bs return-by-reference a container to store missed blocks in
     *
     * @return false if an unexpected exception occurs, else true
     */
    template<class t_ids_container, class t_blocks_container, class t_missed_container>
    bool get_blocks(const t_ids_container& block_ids, t_blocks_container& blocks, t_missed_container& missed_bs) const;

    /**
     * @brief gets transactions based on a list of transaction hashes
     *
     * @tparam t_ids_container a standard-iterable container
     * @tparam t_tx_container a standard-iterable container
     * @tparam t_missed_container a standard-iterable container
     * @param txs_ids a container of hashes for which to get the corresponding transactions
     * @param txs return-by-reference a container to store result transactions in
     * @param missed_txs return-by-reference a container to store missed transactions in
     * @param pruned whether to return full or pruned blobs
     *
     * @return false if an unexpected exception occurs, else true
     */
    template<class t_ids_container, class t_tx_container, class t_missed_container>
    bool get_transactions_blobs(const t_ids_container& txs_ids, t_tx_container& txs, t_missed_container& missed_txs, bool pruned = false) const;
    template<class t_ids_container, class t_tx_container, class t_missed_container>
    bool get_transactions(const t_ids_container& txs_ids, t_tx_container& txs, t_missed_container& missed_txs, bool pruned = false) const;

    /**
     * @brief gets transactions of the chain in two parts, also those whose proofs this node has deleted
     *
     * @param txs_ids the transactions to get
     * @param txs return-by-reference those of them that are on the chain, in the same order
     * @param missed_txs return-by-reference the ids of the others
     *
     * @return false if the database fails
     */
    bool get_split_transactions(const std::vector<crypto::hash> &txs_ids, std::vector<split_transaction> &txs, std::vector<crypto::hash> &missed_txs) const;

    //debug functions

    /**
     * @brief check the blockchain against a set of checkpoints
     *
     * If a block fails a checkpoint and enforce is enabled, the blockchain
     * will be rolled back to two blocks prior to that block.  If enforce
     * is disabled, as is currently the default case with DNS-based checkpoints,
     * an error will be printed to the user but no other action will be taken.
     *
     * @param points the checkpoints to check against
     * @param enforce whether or not to take action on failure
     */
    void check_against_checkpoints(const checkpoints& points, bool enforce);

    /**
     * @brief configure whether or not to enforce DNS-based checkpoints
     *
     * @param enforce the new enforcement setting
     */
    void set_enforce_dns_checkpoints(bool enforce);

    /**
     * @brief loads new checkpoints from a file and optionally from DNS
     *
     * @param file_path the path of the file to look for and load checkpoints from
     * @param check_dns whether or not to check for new DNS-based checkpoints
     *
     * @return false if any enforced checkpoint type fails to load, otherwise true
     */
    bool update_checkpoints(const std::string& file_path, bool check_dns);


    // user options, must be called before calling init()

    /**
     * @brief sets various performance options
     *
     * @param maxthreads max number of threads when preparing blocks for addition
     * @param sync_on_blocks whether to sync based on blocks or bytes
     * @param sync_threshold number of blocks/bytes to cache before syncing to database
     * @param sync_mode the ::blockchain_db_sync_mode to use
     * @param fast_sync sync using built-in block hashes as trusted
     */
    void set_user_options(uint64_t maxthreads, bool sync_on_blocks, uint64_t sync_threshold,
        blockchain_db_sync_mode sync_mode, bool fast_sync);

    /**
     * @brief sets a block notify object to call for every new block
     *
     * @param notify the notify object to call at every new block
     */
    void add_block_notify(boost::function<void(std::uint64_t, epee::span<const block>)> &&notify);

    /**
     * @brief sets a reorg notify object to call for every reorg
     *
     * @param notify the notify object to call at every reorg
     */
    void set_reorg_notify(const std::shared_ptr<tools::Notify> &notify) { m_reorg_notify = notify; }

    /**
     * @brief Put DB in safe sync mode
     */
    void safesyncmode(const bool onoff);

    /**
     * @brief set whether or not to show/print time statistics
     *
     * @param stats the new time stats setting
     */
    void set_show_time_stats(bool stats) { m_show_time_stats = stats; }

    /**
     * @brief gives a test chain a block hash file (regtest only, before init())
     *
     * On the public networks the file is a part of the program (src/blocks/checkpoints.dat), and a block of
     * the old delegate consensus (version 13) is taken only when its hash is known from it. A test chain has
     * no such file and takes these blocks unchecked, unless it is given one here.
     *
     * @param data the file's content
     */
    void set_regtest_block_hashes(const std::string &data) { m_regtest_block_hashes = data; }

    // ---- validator proof of stake (pos_chain.h) ----

    /**
     * @brief sets the proof of stake rules of the network. Has to be called before init()
     *
     * Without it init() takes the rules of its network (none on a test chain).
     *
     * @param c the rules
     * @param start_parent_id for rules with a start height: the id of the block before it (null: any block)
     * @param start_validators for rules with a start height: the first validators, see pos_chain::set_start()
     *
     * @return false if the rules contradict themselves, or the named start is not usable
     */
    bool set_pos_config(const pos::config &c, const crypto::hash &start_parent_id = crypto::null_hash, const std::vector<pos::deposit> &start_validators = std::vector<pos::deposit>());

    /**
     * @brief whether proof of stake has started: the chain's next block is a proof of stake block
     */
    bool pos_started() const { return m_pos_started; }

    /**
     * @brief whether what a peer does has to be judged as on a chain on which proof of stake has started
     *
     * That is so as well while this node does not know it, see state_is_lost(): a peer that does
     * nothing wrong must not suffer from an error of this node.
     */
    bool pos_may_have_started() const
    {
      // (the state can become known again between the first two looks)
      return m_pos_started || (m_pos.enabled() && state_is_lost()) || m_pos_started;
    }

    /**
     * @brief whether a block of this height may be a proof of stake block although the start of
     * proof of stake is not on this chain yet
     *
     * The first proof of stake block comes after the start height of deposits at the earliest.
     */
    bool pos_may_be_ahead(uint64_t height) const { return m_pos.enabled() && !m_pos_started && height >= m_pos.config().first_pos_height(); }

    /**
     * @brief whether a block that this node does not have can never be taken, because it does not
     * build on the final checkpoint
     *
     * True once proof of stake has started if the fork choice has left the block's parent behind,
     * or if the block was refused for that reason since the checkpoint has become final.
     *
     * @param id the block
     * @param prev_id its parent, a block of the main chain
     */
    bool pos_cannot_take(const crypto::hash &id, const crypto::hash &prev_id) const;

    /**
     * @brief whether the chain's top block is of the slot that it is now by this node's clock, or of the one before
     *
     * If it is, this node's chain is not behind, whatever its peers say about theirs. False while
     * proof of stake has not started.
     *
     * @param slots how many of the newest slots count, if not just these two
     */
    bool pos_top_is_recent(uint64_t slots = 2) const;

    /**
     * @brief how long a slot of the validator proof of stake takes, in seconds
     */
    uint64_t pos_seconds_per_slot() const { return m_pos.config().seconds_per_slot; }

    /**
     * @brief works out again what is held in memory about the chain's end, if that has failed when it was needed
     *
     * Blocks that come do that as well. But while a node lacks the proof of stake state its
     * validators make none, and other nodes may be waiting for them. To be called regularly.
     * (After a failure there is a pause until the next try.)
     */
    void restore_state();

    /**
     * @brief whether this node does not know the state of its chain's end, and can judge no block
     *
     * That is so after an error of its database, until restore_state() has worked.
     */
    bool state_is_lost() const { return m_reload_needed || m_pos_rebuild_needed; }

    /**
     * @brief checks what a new block has to pass before anything is done with its transactions
     *
     * That is something for proof of stake blocks only: the validator drawn for the slot has to have
     * made the block, and it must not be heavier than any block in its place can be. For every other
     * block, and for one that is known already, there is nothing to check.
     *
     * @param bl the block
     * @param id its hash
     * @param txs those of its transactions that have come with it
     * @param bvc returned information about the block, as from add_new_block(), if it is not taken
     *
     * @return false if the block is not taken
     */
    bool check_block_maker(const block &bl, const crypto::hash &id, const std::vector<blobdata> &txs, block_verification_context &bvc);

    // ---- a trusted block, and what it vouches for (trusted_history.h) ----

    /**
     * @brief names the block that the operator trusts. Before init() or after it
     *
     * While it is not on the chain, no proof of stake block is taken until a peer has shown the chain that it stands on. Then
     * that chain is the only one that is taken up to its height, and its blocks need no signatures.
     *
     * @param id the block, null_hash for none
     */
    void set_trusted_block(const crypto::hash &id);

    crypto::hash get_trusted_block() const;

    /**
     * @brief whether a peer has to show first what the trusted block stands on
     */
    bool wants_history_proof() const { return m_history_wanted; }

    /**
     * @brief whether there is a trusted block that the chain does not have yet: then it is behind, whatever the peers say
     */
    bool is_before_trusted_block() const { return m_before_trusted_block; }

    /**
     * @brief takes what a peer shows of the trusted block's chain
     *
     * @return false if it does not hold, or none is needed
     */
    bool take_history_proof(const history_proof &p, std::string &err);

    /**
     * @brief shows what a block of this chain stands on
     *
     * @return false if the block is not on the chain or not final, or if it cannot be shown now
     */
    bool get_history_proof(const crypto::hash &id, history_proof &p);

    /**
     * @brief looks which of the blocks that a peer names are on the trusted block's chain, see trusted_history::settle()
     */
    size_t settle_block_ids(uint64_t first, const std::vector<crypto::hash> &ids, bool &other_chain);

    /**
     * @brief up to which height the blocks to come are those of the trusted block's chain. 0: there are no such
     */
    uint64_t get_vouched_height() const { return m_vouched_height; }

    /**
     * @brief whether the trusted block vouches for this one: it can come without its signatures
     */
    bool vouches_for(const block &bl, const crypto::hash &id) const;

    /**
     * @brief for how many epochs after it has become final a proof of stake block keeps its signatures here (0: for ever)
     */
    void set_kept_signatures(uint64_t epochs) { m_pos_keep_signatures = epochs; }

    /**
     * @brief has proof of stake go by another clock than the system's: for tests, which cannot wait for the slots
     *
     * To be called before init().
     *
     * @param now_ms the milliseconds since 1970 by that clock
     */
    void set_pos_clock(std::function<uint64_t()> now_ms) { m_pos_clock = std::move(now_ms); }

    /**
     * @brief whether the payments in old proof of stake blocks lose their signatures and proofs, apart from those of one
     *     stripe of eight (common/pruning.h). To be said before init()
     */
    void set_pruning(bool prune) { m_prune = prune; }

    /**
     * @brief the stripe whose payments keep their proofs here, as a seed (tools::get_pruning_stripe()). 0: all do
     */
    uint32_t get_pruning_seed() const { return m_pruning_seed; }

    /**
     * @brief fills in what this node has of its proof of stake blocks, for its peers
     */
    void get_kept_data(CORE_SYNC_DATA &data) const;

    /**
     * @brief a part of the regular work on old blocks: the signatures and the proofs that are not kept any more are removed
     *
     * To be called regularly.
     *
     * @return true if more of it waits
     */
    bool clean_up_old_blocks();

    /**
     * @brief decides what becomes of the transactions that a block has brought into the pool
     *
     * To be called when the block was handled. They come before the block and skip most of the pool's
     * checks, so they must not stay in the pool as they are without it: if the block is neither on the
     * main chain nor beside it now, those that the pool would not take by themselves are removed again.
     * If it is a proof of stake block beside the main chain, that is done when the chain drops it.
     *
     * @param id the block's hash
     * @param brought the hashes of the transactions that came with it and were not in the pool before
     */
    void settle_block_txs(const crypto::hash &id, const std::vector<crypto::hash> &brought);

    /**
     * @brief runs f(const pos_chain&) under the chain's lock: for questions about validators and votes
     */
    template<typename F>
    auto with_pos(F &&f) const -> decltype(f(std::declval<const pos_chain&>()))
    {
      CRITICAL_REGION_LOCAL(m_blockchain_lock);
      return f(m_pos);
    }

    /**
     * @brief what the validators' votes have shown of their trees, see pos::known_paths. (Not under the chain's lock: it has its own)
     */
    const pos::known_paths &get_known_vote_paths() const { return m_pos.known_paths(); }
    /**
     * @brief puts those signatures of votes into a new block that this node has had before
     *
     * @param b a block that has come without the signatures of its votes, or without some of them
     * @param not_here receives the numbers of the votes that this node has not had itself
     *
     * @return false if no block can have so many votes
     */
    bool fill_in_pos_votes(block &b, std::vector<uint64_t> &not_here) const;

    /**
     * @brief lets time pass for the fork choice and moves the chain to the block that it names
     *
     * Has to be called regularly: votes count from the slot after their own, so the head can
     * change with time alone.
     *
     * @return true if the chain's top block changed
     */
    bool pos_tick();

    /**
     * @brief takes in a vote, an exit or a proof of an offence, from the network or from this node
     *
     * @return accepted: it is new and valid and should be passed on to other nodes
     */
    pos_chain::message_result add_pos_key_announcement(const pos::key_announcement &a, std::string &err);
    pos_chain::message_result add_pos_attestation(const pos::single_attestation &vote, std::string &err);
    pos_chain::message_result add_pos_voluntary_exit(const pos::signed_voluntary_exit &e, std::string &err);
    pos_chain::message_result add_pos_proposer_slashing(const pos::proposer_slashing &ps, std::string &err);
    pos_chain::message_result add_pos_attester_slashing(const pos::attester_slashing &as, std::string &err);

    /**
     * @brief the proofs of offences that this node has put together itself and not handed out yet
     */
    void take_new_pos_proofs(std::vector<pos::proposer_slashing> &proposer_slashings, std::vector<pos::attester_slashing> &attester_slashings);

    /**
     * @brief the votes from the network that waited for their block and were taken in since the last call
     */
    void take_late_pos_votes(std::vector<pos::single_attestation> &votes);

    /**
     * @brief makes the block of a slot for the validator with the given key, on top of the chain
     *
     * The block is complete but for the proposer's signature (pos_chain::sign_block), which the
     * caller adds once it has made sure that it signs no second block for the slot.
     *
     * @param with_transactions false for a block without transactions from the pool
     * @param txs returns the block's transactions: the pool may not have all of them any more when the block is added
     *
     * @return false if the validator is not the proposer of the slot or the block cannot be made
     */
    bool create_pos_block(const pos::period_keys &keys, uint64_t slot, bool with_transactions, block &b, std::vector<blobdata> &txs, std::string &err);

    /**
     * @brief gets the hardfork voting state object
     *
     * @return the HardFork object
     */
    HardFork::State get_hard_fork_state() const;

    /**
     * @brief gets the hardfork heights of given network
     *
     * @return the HardFork object
     */
    static const std::vector<HardFork::Params>& get_hard_fork_heights(network_type nettype);

    /**
     * @brief gets the current hardfork version in use/voted for
     *
     * @return the version
     */
    uint8_t get_current_hard_fork_version() const { return m_hardfork->get_current_version(); }

    /**
     * @brief returns the newest hardfork version known to the blockchain
     *
     * @return the version
     */
    uint8_t get_ideal_hard_fork_version() const { return m_hardfork->get_ideal_version(); }

    /**
     * @brief returns the next hardfork version
     *
     * @return the version
     */
    uint8_t get_next_hard_fork_version() const { return m_hardfork->get_next_version(); }

    /**
     * @brief returns the newest hardfork version voted to be enabled
     * as of a certain height
     *
     * @param height the height for which to check version info
     *
     * @return the version
     */
    uint8_t get_ideal_hard_fork_version(uint64_t height) const { return m_hardfork->get_ideal_version(height); }

    /**
     * @brief returns the actual hardfork version for a given block height
     *
     * @param height the height for which to check version info
     *
     * @return the version
     */
    uint8_t get_hard_fork_version(uint64_t height) const { return m_hardfork->get(height); }

    /**
     * @brief returns the earliest block a given version may activate
     *
     * @return the height
     */
    uint64_t get_earliest_ideal_height_for_version(uint8_t version) const { return m_hardfork->get_earliest_ideal_height_for_version(version); }

    /**
     * @brief get information about hardfork voting for a version
     *
     * @param version the version in question
     * @param window the size of the voting window
     * @param votes the number of votes to enable <version>
     * @param threshold the number of votes required to enable <version>
     * @param earliest_height the earliest height at which <version> is allowed
     * @param voting which version this node is voting for/using
     *
     * @return whether the version queried is enabled 
     */
    bool get_hard_fork_voting_info(uint8_t version, uint32_t &window, uint32_t &votes, uint32_t &threshold, uint64_t &earliest_height, uint8_t &voting) const;

    /**
     * @brief get difficulty target based on chain and hardfork version
     *
     * @return difficulty target
     */
    uint64_t get_difficulty_target() const;

    /**
     * @brief remove transactions from the transaction pool (if present)
     *
     * @param txids a list of hashes of transactions to be removed
     *
     * @return false if any removals fail, otherwise true
     */
    bool flush_txes_from_pool(const std::vector<crypto::hash> &txids);

    /**
     * @brief return a histogram of outputs on the blockchain
     *
     * @param amounts optional set of amounts to lookup
     * @param unlocked whether to restrict instances to unlocked ones
     * @param recent_cutoff timestamp to consider outputs as recent
     * @param min_count return only amounts with at least that many instances
     *
     * @return a set of amount/instances
     */
    std::map<uint64_t, std::tuple<uint64_t, uint64_t, uint64_t>> get_output_histogram(const std::vector<uint64_t> &amounts, bool unlocked, uint64_t recent_cutoff, uint64_t min_count = 0) const;

    /**
     * @brief perform a check on all key images in the blockchain
     *
     * @param std::function the check to perform, pass/fail
     *
     * @return false if any key image fails the check, otherwise true
     */
    bool for_all_key_images(std::function<bool(const crypto::key_image&)>) const;

    /**
     * @brief perform a check on all blocks in the blockchain in the given range
     *
     * @param h1 the start height
     * @param h2 the end height
     * @param std::function the check to perform, pass/fail
     *
     * @return false if any block fails the check, otherwise true
     */
    bool for_blocks_range(const uint64_t& h1, const uint64_t& h2, std::function<bool(uint64_t, const crypto::hash&, const block&)>) const;

    /**
     * @brief perform a check on all transactions in the blockchain
     *
     * @param std::function the check to perform, pass/fail
     * @param bool pruned whether to return pruned txes only
     *
     * @return false if any transaction fails the check, otherwise true
     */
    bool for_all_transactions(std::function<bool(const crypto::hash&, const cryptonote::transaction&)>, bool pruned) const;

    /**
     * @brief perform a check on all outputs in the blockchain
     *
     * @param std::function the check to perform, pass/fail
     *
     * @return false if any output fails the check, otherwise true
     */
    bool for_all_outputs(std::function<bool(uint64_t amount, const crypto::hash &tx_hash, uint64_t height, size_t tx_idx)>) const;

    /**
     * @brief perform a check on all outputs of a given amount in the blockchain
     *
     * @param amount the amount to iterate through
     * @param std::function the check to perform, pass/fail
     *
     * @return false if any output fails the check, otherwise true
     */
    bool for_all_outputs(uint64_t amount, std::function<bool(uint64_t height)>) const;

    /**
     * @brief get a reference to the BlockchainDB in use by Blockchain
     *
     * @return a reference to the BlockchainDB instance
     */
    const BlockchainDB& get_db() const
    {
      return *m_db;
    }

    /**
     * @brief get a reference to the BlockchainDB in use by Blockchain
     *
     * @return a reference to the BlockchainDB instance
     */
    BlockchainDB& get_db()
    {
      return *m_db;
    }

    /**
     * @brief get a number of outputs of a specific amount
     *
     * @param amount the amount
     * @param offsets the indices (indexed to the amount) of the outputs
     * @param outputs return-by-reference the outputs collected
     */
    void output_scan_worker(const uint64_t amount,const std::vector<uint64_t> &offsets,
        std::vector<output_data_t> &outputs) const;

    /**
     * @brief computes the "short" and "long" hashes for a set of blocks
     *
     * @param height the height of the first block
     * @param blocks the blocks to be hashed
     * @param map return-by-reference the hashes for each block
     */
    void block_longhash_worker(uint64_t height, const std::vector<block> &blocks,
        std::unordered_map<crypto::hash, crypto::hash> &map) const;

    /**
     * @brief returns a set of known alternate chains
     *
     * @return a vector of chains
     */
    std::vector<std::pair<block_extended_info,std::vector<crypto::hash>>> get_alternative_chains() const;

    void add_txpool_tx(const crypto::hash &txid, const cryptonote::blobdata &blob, const txpool_tx_meta_t &meta);
    void update_txpool_tx(const crypto::hash &txid, const txpool_tx_meta_t &meta);
    void remove_txpool_tx(const crypto::hash &txid);
    uint64_t get_txpool_tx_count(bool include_unrelayed_txes = true) const;
    bool get_txpool_tx_meta(const crypto::hash& txid, txpool_tx_meta_t &meta) const;
    bool get_txpool_tx_blob(const crypto::hash& txid, cryptonote::blobdata &bd) const;
    cryptonote::blobdata get_txpool_tx_blob(const crypto::hash& txid) const;
    bool for_all_txpool_txes(std::function<bool(const crypto::hash&, const txpool_tx_meta_t&, const cryptonote::blobdata_ref*)>, bool include_blob = false, bool include_unrelayed_txes = true) const;

    bool is_within_compiled_block_hash_area(uint64_t height) const;
    bool is_within_compiled_block_hash_area() const { return is_within_compiled_block_hash_area(m_db->height()); }
    uint64_t prevalidate_block_hashes(uint64_t height, const std::vector<crypto::hash> &hashes);

    void lock();
    void unlock();

    void cancel();

    /**
     * @brief called when we see a tx originating from a block
     *
     * Used for handling txes from historical blocks in a fast way
     */
    void on_new_tx_from_block(const cryptonote::transaction &tx);


    /**
     * @brief removes blocks from the top of the blockchain
     *
     * @param nblocks number of blocks to be removed
     * @param keep_txs whether to place popped non-coinbase transactions back into the mempool
     */
    void pop_blocks(uint64_t nblocks, bool keep_txs);

    /**
     * @brief flush the invalid blocks set
     */
    void flush_invalid_blocks();
  private:

    // TODO: evaluate whether or not each of these typedefs are left over from blockchain_storage
    typedef std::unordered_map<crypto::hash, size_t> blocks_by_id_index;

    typedef std::unordered_map<crypto::hash, transaction_chain_entry> transactions_container;

    typedef std::unordered_set<crypto::key_image> key_images_container;

    typedef std::unordered_map<crypto::hash, block_extended_info> blocks_ext_by_hash;

    typedef std::unordered_map<crypto::hash, block> blocks_by_hash;

    typedef std::map<uint64_t, std::vector<std::pair<crypto::hash, size_t>>> outputs_container; //crypto::hash - tx hash, size_t - index of out in transaction


    BlockchainDB* m_db;

    tx_memory_pool& m_tx_pool;

    mutable tools::recursive_shared_mutex m_blockchain_lock;

    // main chain
    transactions_container m_transactions;
    std::atomic<size_t> m_current_block_cumul_weight_limit;   // (transactions are checked against it without the lock)
    size_t m_current_block_cumul_weight_median;

    // metadata containers
    std::unordered_map<crypto::hash, std::unordered_map<crypto::key_image, std::vector<output_data_t>>> m_scan_table;
    std::unordered_map<crypto::hash, crypto::hash> m_blocks_longhash_table;

    // what get_pos_free_weight() has read, and the chain's top block that it has read it from
    mutable uint64_t m_pos_free_weight;
    mutable crypto::hash m_pos_free_weight_block;

    // Keccak hashes for each block and for fast pow checking
    std::vector<crypto::hash> m_blocks_hash_of_hashes;
    std::vector<crypto::hash> m_blocks_hash_check;
    std::vector<crypto::hash> m_blocks_txs_check;

    blockchain_db_sync_mode m_db_sync_mode;
    bool m_fast_sync;
    bool m_show_time_stats;
    bool m_db_default_sync;
    bool m_db_sync_on_blocks;
    uint64_t m_db_sync_threshold;
    uint64_t m_max_prepare_blocks_threads;
    uint64_t m_fake_pow_calc_time;
    uint64_t m_fake_scan_time;

    // a block of the old delegate consensus (version 13) is taken only when the program knows its hash
    bool m_delegate_blocks_need_hash = false;
    std::string m_regtest_block_hashes;

    // validator proof of stake
    pos_chain m_pos;
    bool m_pos_config_set;                  // set_pos_config() has been called
    std::atomic<bool> m_pos_started;        // m_pos.started(), readable without the lock
    bool m_pos_switching;                   // update_pos_head() is moving the chain
    bool m_pos_head_behind;                 // the log has said that no chain has the fork choice's justified checkpoint
    std::atomic<bool> m_pos_rebuild_needed; // proof of stake blocks left the chain behind the fork choice's back, or the state could not be worked out
    std::atomic<bool> m_reload_needed;      // reload_after_lost_batch() was not finished
    std::chrono::steady_clock::time_point m_next_reload; // retry_reload() does nothing before
    static constexpr int RELOAD_PAUSE_SECONDS = 10; // the least time between two of its tries
    bool m_pos_in_batch;                    // a database batch is open whose outcome m_batch_success tells
    bool m_batch_missing;                   // blocks have come, and the batch that they are to be written in could not be opened
    struct pos_reorg { uint64_t split_height; uint64_t height; uint64_t discarded; };
    std::vector<pos_reorg> m_pos_reorgs;    // changes of branch that the operator's program is yet to be told of
    enum pos_fail { pos_fail_block, pos_fail_missing_tx, pos_fail_internal };
    pos_fail m_pos_fail_reason;             // why handle_block_to_main_chain last failed
    std::unordered_map<crypto::hash, pos_fail> m_pos_dropped;   // the blocks that the last update_pos_head() could not add to the main chain, and why
    uint64_t m_pos_block_time;              // the timestamp of the proof of stake block that is being checked, or 0
    uint64_t m_pos_block_slot;              // its slot, or the slot of the block that a template is made for (0: none)
    cryptonote::account_public_address m_pos_mother_address;   // where the network tax goes (pos_tx.h)
    bool m_pos_mother_known;
    pos::checkpoint m_pos_pruned_checkpoint; // the final checkpoint that the fork choice was last pruned for
    std::unordered_set<crypto::hash> m_pos_before_final; // blocks that were refused since then because they do not build on that checkpoint
    std::string m_pos_state_file;           // where the proof of stake state is stored for a restart, see store_pos_state(); empty: nowhere
    crypto::hash m_pos_stored_block;        // the block whose state that file holds, or the null hash
    uint64_t m_pos_stored_slot;             // and its slot
    bool m_pos_store_failed;                // the last write of the file failed (it is said once)
    trusted_history m_trusted;              // the block that the operator trusts, and what it vouches for
    std::atomic<bool> m_before_trusted_block; // there is one, and the chain does not have it (yet)
    std::atomic<bool> m_history_wanted;     // m_trusted.wanted(), and
    std::atomic<uint64_t> m_vouched_height; // its height if it has been shown what it stands on: readable without the lock
    std::vector<crypto::hash> m_history_groups; // the ids of the final blocks as groups, from the block on that proof of stake started from
    uint64_t m_pos_keep_signatures;         // for so many epochs after it has become final (0: for ever)
    uint64_t m_pos_signatures_cut;          // the epoch up to which everything of that kind is removed
    bool m_prune;                           // old payments lose their proofs, but for those of the stripe
    std::atomic<uint32_t> m_pruning_seed;   // that this names
    uint64_t m_sync_counter;
    uint64_t m_bytes_to_sync;
    std::vector<uint64_t> m_timestamps;
    std::vector<difficulty_type> m_difficulties;
    uint64_t m_timestamps_and_difficulties_height;
    bool m_reset_timestamps_and_difficulties_height;

    epee::critical_section m_difficulty_lock;
    crypto::hash m_difficulty_for_next_block_top_hash;
    difficulty_type m_difficulty_for_next_block;

    boost::asio::io_context m_async_service;
    boost::thread_group m_async_pool;
    std::unique_ptr<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>> m_async_work_idle;

    // all alternative chains
    blocks_ext_by_hash m_alternative_chains; // crypto::hash -> block_extended_info

    // some invalid blocks
    std::unordered_set<crypto::hash> m_invalid_blocks; // hashes only: blocks are not kept in memory
    static constexpr size_t MAX_REFUSED_BLOCKS = 10000; // the most hashes in here, and in m_pos_before_final


    checkpoints m_checkpoints;
    bool m_enforce_dns_checkpoints;

    HardFork *m_hardfork;

    network_type m_nettype;
    bool m_offline;
    difficulty_type m_fixed_difficulty;

    std::atomic<bool> m_cancel;

    // block template cache
    block m_btc;
    account_public_address m_btc_address;
    blobdata m_btc_nonce;
    difficulty_type m_btc_difficulty;
    uint64_t m_btc_pool_cookie;
    uint64_t m_btc_expected_reward;
    bool m_btc_include_sensitive;
    bool m_btc_valid;


    bool m_batch_success;

    // The ids (get_tax_proof_id()) of the tax proofs that were found to hold, and the ids of the transactions that were found
    // to pay the stake address nothing or a good deposit. Only the newest: an older one is checked again.
    static constexpr size_t MAX_GOOD_TXS = 65536;
    tools::data_cache<crypto::hash> m_good_tax_proofs{MAX_GOOD_TXS};
    mutable tools::data_cache<crypto::hash> m_good_stake_payments{MAX_GOOD_TXS};

    /* `boost::function` is used because the implementation never allocates if
       the callable object has a single `std::shared_ptr` or `std::weap_ptr`
       internally. Whereas, the libstdc++ `std::function` will allocate. */

    std::vector<boost::function<void(std::uint64_t, epee::span<const block>)>> m_block_notifiers;
    std::shared_ptr<tools::Notify> m_reorg_notify;

    /**
     * @brief Blockchain constructor
     *
     * @param tx_pool a reference to the transaction pool to be kept by the Blockchain
     */
    Blockchain(tx_memory_pool& tx_pool);

    /**
     * @brief collects the keys for all outputs being "spent" as an input
     *
     * This function makes sure that each "input" in an input (mixins) exists
     * and collects the public key for each from the transaction it was included in
     * via the visitor passed to it.
     *
     * If pmax_related_block_height is not NULL, its value is set to the height
     * of the most recent block which contains an output used in the input set
     *
     * @tparam visitor_t a class encapsulating tx is unlocked and collect tx key
     * @param tx_in_to_key a transaction input instance
     * @param vis an instance of the visitor to use
     * @param tx_prefix_hash the hash of the associated transaction_prefix
     * @param pmax_related_block_height return-by-pointer the height of the most recent block in the input set
     * @param tx_version version of the tx, if > 1 we also get commitments
     *
     * @return false if any keys are not found or any inputs are not unlocked, otherwise true
     */
    template<class visitor_t>
    inline bool scan_outputkeys_for_indexes(size_t tx_version, const txin_to_key& tx_in_to_key, visitor_t &vis, const crypto::hash &tx_prefix_hash, uint64_t* pmax_related_block_height = NULL) const;

    /**
     * @brief collect output public keys of a transaction input set
     *
     * This function locates all outputs associated with a given input set (mixins)
     * and validates that they exist and are usable
     * (unlocked, unspent is checked elsewhere).
     *
     * If pmax_related_block_height is not NULL, its value is set to the height
     * of the most recent block which contains an output used in the input set
     *
     * @param tx_version the transaction version
     * @param txin the transaction input
     * @param tx_prefix_hash the transaction prefix hash, for caching organization
     * @param sig the input signature
     * @param output_keys return-by-reference the public keys of the outputs in the input set
     * @param rct_signatures the ringCT signatures, which are only valid if tx version > 1
     * @param output_heights return-by-reference the heights of the blocks of the outputs in the input set
     * @param pmax_related_block_height return-by-pointer the height of the most recent block in the input set
     *
     * @return false if any output is not yet unlocked, or is missing, otherwise true
     */
    bool check_tx_input(size_t tx_version,const txin_to_key& txin, const crypto::hash& tx_prefix_hash, const std::vector<crypto::signature>& sig, const rct::rctSig &rct_signatures, std::vector<rct::ctkey> &output_keys, std::vector<uint64_t> &output_heights, uint64_t* pmax_related_block_height);

    /**
     * @brief whether the slot that a transaction of the tax type counts its tax to fits what it is checked for
     *
     * In a block: the slot of the block or one of the window before it. In the pool: the current slot, and for one that
     * comes with a block any slot (it is checked when the block is).
     *
     * @param kept_by_block whether the transaction comes with a block (pool only)
     */
    bool check_tax_slot(const transaction &tx, bool kept_by_block) const;

    /**
     * @brief checks what a transaction of the tax type proves about its inputs (verify_tax_proofs()), once
     *
     * The pool checks it when the transaction comes, and the block that takes the transaction would check it again: nearly
     * all of the work for both. So the proofs that held are noted (m_good_tax_proofs), with all that the answer rests on.
     *
     * @param members the keys and commitments of the ring members, as the chain has them
     * @param heights the heights of their blocks
     */
    bool check_tax_proofs(transaction &tx, const rct::ctkeyM &members, const std::vector<std::vector<uint64_t>> &heights);

    /**
     * @brief the slots that the ages of ring members count from
     *
     * @param heights the heights of their blocks
     */
    bool get_tax_ring_slots(const std::vector<std::vector<uint64_t>> &heights, std::vector<std::vector<uint64_t>> &slots) const;

    /**
     * @brief verifies what a transaction of the tax type proves about its inputs (pos/pos_tax.h)
     *
     * Its last output has to be the mother wallet's, no ring member may be younger than the tax slot, and its ring signatures
     * have to hold for the ring members and the share that the tax leaves of each. Expands its rct signatures. Reads neither
     * the database nor anything else that changes while the program runs, so it can run without the lock. What it says rests
     * on what get_tax_proof_id() makes the id of, and on nothing else.
     *
     * @param members the keys and commitments of the ring members
     * @param slots the slots that their ages count from
     * @param tpool the threads among which the inputs are shared out
     */
    bool verify_tax_proofs(transaction &tx, const rct::ctkeyM &members, const std::vector<std::vector<uint64_t>> &slots, tools::threadpool &tpool) const;

    // the hash of all that verify_tax_proofs() goes by
    crypto::hash get_tax_proof_id(const transaction &tx, const rct::ctkeyM &members, const std::vector<std::vector<uint64_t>> &slots) const;

    // whether the transactions that are checked now have to pay the network tax: those of proof of stake blocks, and those of
    // the pool once proof of stake has started
    bool is_tax_era() const;
    // what the transactions that are checked now are for: the pool (the next block, which is a proof of stake block
    // once proof of stake has started), a block of the old kind, or a proof of stake block of slot m_pos_block_slot
    enum class tax_context { pool, old_block, pos_block };
    tax_context m_tax_context;

    /**
     * @brief validate a transaction's inputs and their keys
     *
     * This function validates transaction inputs and their keys.  Previously
     * it also performed double spend checking, but that has been moved to its
     * own function.
     * The transaction's rct signatures, if any, are expanded.
     *
     * If pmax_related_block_height is not NULL, its value is set to the height
     * of the most recent block which contains an output used in any input set
     *
     * Currently this function calls ring signature validation for each
     * transaction.
     *
     * @param tx the transaction to validate
     * @param tvc returned information about tx verification
     * @param pmax_related_block_height return-by-pointer the height of the most recent block in the input set
     *
     * @return false if any validation step fails, otherwise true
     */
    bool check_tx_inputs(transaction& tx, tx_verification_context &tvc, uint64_t* pmax_used_block_height = NULL, bool kept_by_block = false);

    /**
     * @brief performs a blockchain reorganization according to the longest chain rule
     *
     * This function aggregates all the actions necessary to switch to a
     * newly-longer chain.  If any step in the reorganization process fails,
     * the blockchain is reverted to its previous state.
     *
     * @param alt_chain the chain to switch to
     * @param discard_disconnected_chain whether or not to keep the old chain as an alternate
     *
     * @return false if the reorganization fails, otherwise true
     */
    bool switch_to_alternative_blockchain(std::list<blocks_ext_by_hash::iterator>& alt_chain, bool discard_disconnected_chain, const uint8_t version);

    /**
     * @brief removes the most recent block from the blockchain
     *
     * @param keep_txs whether to place popped non-coinbase transactions back into the mempool
     * @param bare_txs receives the transactions if that is not possible, because some of them have lost their proofs here
     *
     * @return the block removed
     */
    block pop_block_from_blockchain(bool keep_txs, std::shared_ptr<const std::vector<transaction>> *bare_txs = NULL);

    /**
     * @brief validate and add a new block to the end of the blockchain
     *
     * This function is merely a convenience wrapper around the other
     * of the same name.  This one passes the block's hash to the other
     * as well as the block and verification context.
     *
     * @param bl the block to be added
     * @param bvc metadata concerning the block's validity
     *
     * @return true if the block was added successfully, otherwise false
     */
    bool handle_block_to_main_chain(const block& bl, block_verification_context& bvc);

    /**
     * @brief validate and add a new block to the end of the blockchain
     *
     * When a block is given to Blockchain to be added to the blockchain, it
     * is passed here if it is determined to belong at the end of the current
     * chain.
     *
     * @param bl the block to be added
     * @param id the hash of the block
     * @param bvc metadata concerning the block's validity
     * @param own_txs its transactions if the pool does not have them, see add_new_block()
     *
     * @return true if the block was added successfully, otherwise false
     */
    bool handle_block_to_main_chain(const block& bl, const crypto::hash& id, block_verification_context& bvc, const std::vector<transaction> *own_txs = NULL);

    /**
     * @brief validate and add a new block to an alternate blockchain
     *
     * If a block to be added does not belong to the main chain, but there
     * is an alternate chain to which it should be added, that is handled
     * here.
     *
     * @param b the block to be added
     * @param id the hash of the block
     * @param bvc metadata concerning the block's validity
     *
     * @return true if the block was added successfully, otherwise false
     */
    bool handle_alternative_block(const block& b, const crypto::hash& id, block_verification_context& bvc, const uint8_t version);

    /**
     * @brief gets the difficulty requirement for a new block on an alternate chain
     *
     * @param alt_chain the chain to be added to
     * @param bei the block being added (and metadata, see ::block_extended_info)
     *
     * @return the difficulty requirement
     */
    difficulty_type get_next_difficulty_for_alternative_chain(const std::list<blocks_ext_by_hash::iterator>& alt_chain, block_extended_info& bei) const;

    /**
     * @brief sanity checks a miner transaction before validating an entire block
     *
     * This function merely checks basic things like the structure of the miner
     * transaction, the unlock time, and that the amount doesn't overflow.
     *
     * @param b the block containing the miner transaction
     * @param height the height at which the block will be added
     *
     * @return false if anything is found wrong with the miner transaction, otherwise true
     */
    bool prevalidate_miner_transaction(const block& b, uint64_t height);

    /**
     * @brief validates a miner (coinbase) transaction
     *
     * This function makes sure that the miner calculated his reward correctly
     * and that his miner transaction totals reward + fee.
     *
     * @param b the block containing the miner transaction to be validated
     * @param cumulative_block_weight the block's weight
     * @param fee the total fees collected in the block
     * @param base_reward return-by-reference the new block's generated coins
     * @param already_generated_coins the amount of currency generated prior to this block
     * @param partial_block_reward return-by-reference true if miner accepted only partial reward
     * @param version hard fork version for that transaction
     *
     * @return false if anything is found wrong with the miner transaction, otherwise true
     */
    bool validate_miner_transaction(const block& b, size_t cumulative_block_weight, uint64_t fee, uint64_t& base_reward, uint64_t already_generated_coins, bool &partial_block_reward, uint8_t version);

    /**
     * @brief reverts the blockchain to its previous state following a failed switch
     *
     * If Blockchain fails to switch to an alternate chain when it means
     * to do so, this function reverts the blockchain to how it was before
     * the attempted switch.
     *
     * @param original_chain the chain to switch back to
     * @param rollback_height the height to revert to before appending the original chain
     *
     * @return false if something goes wrong with reverting (very bad), otherwise true
     */
    bool rollback_blockchain_switching(std::list<block>& original_chain, uint64_t rollback_height);

    /**
     * @brief gets recent block weights for median calculation
     *
     * get the block weights of the last <count> blocks, and return by reference <sz>.
     *
     * @param sz return-by-reference the list of weights
     * @param count the number of blocks to get weights for
     */
  public:
    void get_last_n_blocks_weights(std::vector<size_t>& weights, size_t count) const;
#ifndef IN_UNIT_TESTS
  private:
#endif

    /**
     * @brief checks if a transaction is unlocked (its outputs spendable)
     *
     * This function checks to see if a transaction is unlocked.
     * unlock_time is either a block index or a unix time.
     *
     * @param unlock_time the unlock parameter (height or time)
     *
     * @return true if spendable, otherwise false
     */
    bool is_tx_spendtime_unlocked(uint64_t unlock_time) const;

    /**
     * @brief stores an invalid block in a separate container
     *
     * Storing invalid blocks allows quick dismissal of the same block
     * if it is seen again.
     *
     * @param bl the invalid block
     * @param h the block's hash
     *
     * @return false if the block cannot be stored for some reason, otherwise true
     */
    bool add_block_as_invalid(const block& bl, const crypto::hash& h);

    /**
     * @brief stores an invalid block in a separate container
     *
     * Storing invalid blocks allows quick dismissal of the same block
     * if it is seen again.
     *
     * @param bei the invalid block (see ::block_extended_info)
     * @param h the block's hash
     *
     * @return false if the block cannot be stored for some reason, otherwise true
     */
    bool add_block_as_invalid(const block_extended_info& bei, const crypto::hash& h);

    /**
     * @brief remembers that a block is invalid, so that it is not checked again when it comes once more
     *
     * Only for blocks that not everybody can make: whoever can fill the list can have it emptied.
     *
     * @param h the block's hash
     *
     * @return false if that was known already
     */
    bool remember_invalid_block(const crypto::hash& h);

    // ---- validator proof of stake ----

    // the time for the fork choice, in milliseconds
    uint64_t pos_now_ms() const;
    std::function<uint64_t()> m_pos_clock;      // set_pos_clock()

    // the deposits that transactions make, in their order
    void get_pos_deposits(const std::vector<transaction> &txs, std::vector<pos::deposit> &deposits) const;

    /**
     * @brief works out the proof of stake part from the blocks of the database
     *
     * Finds the block that proof of stake starts from by going through the deposits made from
     * the start height on, and takes in the proof of stake blocks after it.
     *
     * @param bad_height the height of the first block that does not follow the rules, UINT64_MAX if there is none
     *
     * @return false on an error. Nothing about proof of stake is known then, not even whether it
     * has started, until it works: see retry_reload()
     */
    bool rebuild_pos(uint64_t &bad_height);
    // Puts the version of proof of stake blocks into the fork table from this height on, or takes it out
    // (the largest number there is). False if the table cannot take it there.
    bool set_pos_fork_height(uint64_t height);
    // the same, from the stored state if use_stored_state and that file can be used. If a block
    // after that state is not taken, stored_state_failed is set: it has to be done from the start
    bool rebuild_pos(uint64_t &bad_height, bool use_stored_state, bool &stored_state_failed);

    /**
     * @brief reads the proof of stake state that store_pos_state() wrote, and checks it
     *
     * The state has to be the one after a proof of stake block that the database holds at the
     * height that the file names: the block's state root has to be that state's. To be called
     * with the chain's lock held once proof of stake has started in rebuild_pos().
     *
     * @param db_height the height of the database
     * @param height the height of that block
     * @param id that block
     * @param s that state
     *
     * @return false if there is no such file, or it cannot be used (and why is logged)
     */
    bool load_pos_state(uint64_t db_height, uint64_t &height, crypto::hash &id, std::shared_ptr<pos::state> &s);

    /**
     * @brief stores the state after the block of the newest block's final checkpoint
     *
     * A restart then needs to take in only the blocks after it. At most once in 5 minutes of
     * slots, and only when that block is a new one. A file that cannot be written is no failure.
     * To be called with the chain's lock held.
     */
    void store_pos_state();

    // whether anything that is held in memory about the chain's end is not what the database has, because reading it again has failed
    bool needs_reload() const;

    // tries that again. To be called with the pool's and the chain's lock held
    void retry_reload();

    // false while the state of the chain's end is lost, or no database batch could be opened for the blocks: nothing can be said
    // about any block then, and that is what bvc says
    bool can_judge_blocks(const crypto::hash &id, block_verification_context &bvc) const;

    // whether the block is one for handle_pos_block()
    bool is_for_pos(const block &bl) const;

    /**
     * @brief the first part of handle_pos_block(): what needs none of the block's transactions and costs little
     *
     * @return false if the block is not taken
     */
    bool check_pos_block_maker(const block &bl, const crypto::hash &id, block_verification_context &bvc);

    // Puts down in bvc what it means for a block and its sender that a check of pos_chain ended like this. True if the block passed it.
    // `is_signed`: the check came after the one of the signature, so the block is not made up.
    bool judge_pos_block(pos_chain::block_result res, const block &bl, const crypto::hash &id, bool is_signed, const std::string &err, block_verification_context &bvc);

    /**
     * @brief how much a block on top of `parent` can weigh at most
     *
     * As when the block joins the main chain: it goes by the median of the blocks below it.
     */
    uint64_t get_pos_block_weight_bound(const crypto::hash &parent) const;

    // Sees to the transactions of blocks that are neither on the main chain nor beside it any more: what another block beside the main chain names stays
    // because of that one, for the others see tx_memory_pool::release_block_txs(). To be called with the pool's and the chain's lock held, when the
    // main chain is where it is going to stay.
    void release_block_txs(const std::vector<crypto::hash> &tx_ids);
    // Drops a block beside the main chain, and adds the transactions that it has brought to the list: they are for release_block_txs() then.
    void drop_alternative_block(const crypto::hash &id, std::vector<crypto::hash> &txs_brought);

    /**
     * @brief handles a block when proof of stake has started, or a proof of stake block before
     *
     * Called by add_new_block() with the pool's and the chain's lock held.
     */
    bool handle_pos_block(const block &bl, const crypto::hash &id, block_verification_context &bvc, const std::shared_ptr<const std::vector<transaction>> &own_txs);

    /**
     * @brief looks whether the chain has the trusted block. To be called when blocks have joined or left it, with the chain's lock held
     */
    void look_for_trusted_block();

    /**
     * @brief works out more groups of block ids for get_history_proof(), see pos::block_history
     *
     * @param count the number of ids from the block on that proof of stake started from: those of final blocks
     * @param max_groups how many groups at most
     *
     * @return whether there are all groups that these ids fill
     */
    bool extend_history_groups(uint64_t count, size_t max_groups);

    // The lowest height from `low` on (below `high`, or `high` itself) with a proof of stake block of this slot or a later one.
    uint64_t get_pos_height_at_slot(uint64_t slot, uint64_t low, uint64_t high) const;

    // Chooses the stripe of the payments that keep their proofs, or goes on with the one of the database.
    void init_pruning();

    // Runs f() in a database transaction of its own. False if that could not be written. To be called with the pool's and the chain's lock held.
    bool in_own_batch(const char *what, const std::function<void()> &f);

    /**
     * @brief moves the main chain to the block that the fork choice names
     *
     * Blocks that leave the main chain are kept as alternative blocks, blocks that join it get
     * their transactions checked; one that fails is forgotten with its descendants and the head
     * worked out again. Then forgets the blocks that a new final checkpoint has ruled out.
     * To be called with the pool's and the chain's lock held.
     *
     * @return true if the chain's top block changed
     */
    bool update_pos_head();

    /**
     * @brief tells the log when no chain has the fork choice's justified checkpoint, and when that is over
     *
     * A slashing can take a justification back that the fork choice has noted. The head is then
     * one by Rapd's own rule (compute_viable in pos/fork_choice.cpp), and no block becomes final
     * until the chain has justified an epoch again. To be called with the chain's lock held.
     *
     * @param head the fork choice's head
     */
    void note_pos_head_source(const crypto::hash &head);

    /**
     * @brief update_pos_head() in a database transaction of its own
     *
     * If a write fails, or the transaction cannot be written at its end, nothing of it lasts and
     * the proof of stake state is worked out again from the database. To be called with the pool's
     * and the chain's lock held and no batch open.
     *
     * @return true if the chain's top block changed
     */
    bool update_pos_head_in_batch();

    /**
     * @brief tells the operator's program (--reorg-notify) of the changes that update_pos_head() made
     *
     * To be called when the database transaction that they were made in has ended.
     *
     * @param lasting whether the transaction was written: if not, the changes did not happen
     */
    void tell_pos_reorgs(bool lasting);

    /**
     * @brief lets go of the proof of stake blocks beside the main chain
     *
     * For when the fork choice is given up (it is set up again from the main chain, or proof of
     * stake has not started any more): a side block that stayed would count as known, though
     * nothing knows how to build on it. To be called with the pool's and the chain's lock held.
     */
    void drop_pos_side_blocks();

    /**
     * @brief whether what a transaction spends is unlocked for a proof of stake block with this timestamp
     *
     * The answer that check_tx_inputs() gives for the unlock times when the block is checked.
     */
    bool is_pos_tx_unlocked_at(const transaction &tx, uint64_t block_time);

    /**
     * @brief checks the miner transaction of a proof of stake block
     *
     * It has to be exactly the transaction that pays the block's withdrawals, the tax on
     * the coins at stake to the mother wallet when the validators' state pays it out, and,
     * to the proposer, the transaction fees.
     *
     * @param base_reward return-by-reference the amount that the count of the old emission schedule moves on by
     */
    bool validate_pos_miner_transaction(const block &b, const pos_chain::block_meta &meta, size_t cumulative_block_weight, uint64_t fee, uint64_t &base_reward, uint64_t already_generated_coins, uint8_t version);

    // the free part that a proof of stake block on top of the chain leaves the next one: its transactions weigh txs_weight
    uint64_t get_pos_free_weight_after(uint64_t txs_weight) const;

    /**
     * @brief checks a block's timestamp
     *
     * This function grabs the timestamps from the most recent <n> blocks,
     * where n = BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW.  If there are not those many
     * blocks in the blockchain, the timestamp is assumed to be valid.  If there
     * are, this function returns:
     *   true if the block's timestamp is not less than the timestamp of the
     *       median of the selected blocks
     *   false otherwise
     *
     * @param b the block to be checked
     * @param median_ts return-by-reference the median of timestamps
     *
     * @return true if the block's timestamp is valid, otherwise false
     */
    bool check_block_timestamp(const block& b, uint64_t& median_ts) const;
    bool check_block_timestamp(const block& b) const { uint64_t median_ts; return check_block_timestamp(b, median_ts); }

    /**
     * @brief checks a block's timestamp
     *
     * If the block is not more recent than the median of the recent
     * timestamps passed here, it is considered invalid.
     *
     * @param timestamps a list of the most recent timestamps to check against
     * @param b the block to be checked
     *
     * @return true if the block's timestamp is valid, otherwise false
     */
    bool check_block_timestamp(std::vector<uint64_t>& timestamps, const block& b, uint64_t& median_ts) const;
    bool check_block_timestamp(std::vector<uint64_t>& timestamps, const block& b) const { uint64_t median_ts; return check_block_timestamp(timestamps, b, median_ts); }

    /**
     * @brief get the "adjusted time"
     *
     * Currently this simply returns the current time according to the
     * user's machine.
     *
     * @return the current time
     */
    uint64_t get_adjusted_time() const;

    /**
     * @brief finish an alternate chain's timestamp window from the main chain
     *
     * for an alternate chain, get the timestamps from the main chain to complete
     * the needed number of timestamps for the BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW.
     *
     * @param start_height the alternate chain's attachment height to the main chain
     * @param timestamps return-by-value the timestamps set to be populated
     *
     * @return true unless start_height is greater than the current blockchain height
     */
    bool complete_timestamps_vector(uint64_t start_height, std::vector<uint64_t>& timestamps);

    /**
     * @brief works out again from the database what is held in memory about the chain's end
     *
     * For when a database transaction did not last: it was given up, or it could not be written at
     * its end (a full disk, for example). Its blocks were not added, or not removed, after all, but
     * the version and the weight limit of the next block, the pool's lists and the proof of stake
     * state go by them. Does not throw. To be called with the pool's and the chain's lock held and
     * no batch open.
     */
    void reload_after_lost_batch();

    /**
     * @brief calculate the block weight limit for the next block to be added
     *
     * @return true
     */
    bool update_next_cumulative_weight_limit();
    /**
     * @brief puts transactions that a block has taken from the pool back, as they were there
     *
     * @param bl the block
     * @param txs the first ones of its transactions
     * @param metas what the pool knew about each of them
     */
    void return_tx_to_pool(const block &bl, const std::vector<transaction> &txs, const std::vector<txpool_tx_meta_t> &metas);

    /**
     * @brief make sure a transaction isn't attempting a double-spend
     *
     * @param tx the transaction to check
     * @param keys_this_block a cumulative list of spent keys for the current block
     *
     * @return false if a double spend was detected, otherwise true
     */
    bool check_for_double_spend(const transaction& tx, key_images_container& keys_this_block) const;

    /**
     * @brief validates a transaction input's ring signature
     *
     * @param tx_prefix_hash the transaction prefix' hash
     * @param key_image the key image generated from the true input
     * @param pubkeys the public keys for each input in the ring signature
     * @param sig the signature generated for each input in the ring signature
     * @param result false if the ring signature is invalid, otherwise true
     */
    void check_ring_signature(const crypto::hash &tx_prefix_hash, const crypto::key_image &key_image,
        const std::vector<rct::ctkey> &pubkeys, const std::vector<crypto::signature> &sig, uint64_t &result);

    /**
     * @brief loads block hashes from compiled-in data set
     *
     * A (possibly empty) set of block hashes can be compiled into the
     * Rapidly daemon binary.  This function loads those hashes into
     * a useful state.
     * 
     * @param get_checkpoints if set, will be called to get checkpoints data
     */
    void load_compiled_in_block_hashes(const GetCheckpointsCallback& get_checkpoints);

    /**
     * @brief loads the content of a block hash file
     *
     * @param checkpoints the file's content
     * @param check_sum whether the content has to have the SHA-256 that the program names
     */
    void load_block_hashes(const epee::span<const unsigned char> &checkpoints, bool check_sum);

    /**
     * @brief expands v2 transaction data from blockchain
     *
     * RingCT transactions do not transmit some of their data if it
     * can be reconstituted by the receiver. This function expands
     * that implicit data.
     */
    static bool expand_transaction_2(transaction &tx, const crypto::hash &tx_prefix_hash, const std::vector<std::vector<rct::ctkey>> &pubkeys);

    /**
     * @brief invalidates any cached block template
     */
    void invalidate_block_template_cache();

    /**
     * @brief stores a new cached block template
     *
     * At some point, may be used to push an update to miners
     */
    void cache_block_template(const block &b, const cryptonote::account_public_address &address, const blobdata &nonce, const difficulty_type &diff, uint64_t expected_reward, uint64_t pool_cookie, bool include_sensitive);

    friend struct BlockchainAndPool;
  };
}  // namespace cryptonote
