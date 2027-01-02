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

#include "crypto/hash.h"
#include "cryptonote_basic/blobdatatype.h"
#include "misc_language.h"
#include "serialization/keyvalue_serialization.h"

#include <list>

namespace cryptonote
{


#define BC_COMMANDS_POOL_BASE 2000

  /************************************************************************/
  /* P2P connection info, serializable to json                            */
  /************************************************************************/
  struct connection_info
  {
    bool incoming;
    bool localhost;
    bool local_ip;
    bool ssl;

    std::string address;
    std::string host;
    std::string ip;
    std::string port;
    uint16_t rpc_port;

    std::string peer_id;

    uint64_t recv_count;
    uint64_t recv_idle_time;

    uint64_t send_count;
    uint64_t send_idle_time;

    std::string state;

    uint64_t live_time;

	uint64_t avg_download;
	uint64_t current_download;
	
	uint64_t avg_upload;
	uint64_t current_upload;
  
	uint32_t support_flags;

	std::string connection_id;

    uint64_t height;

    uint8_t address_type;

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(incoming)
      KV_SERIALIZE(localhost)
      KV_SERIALIZE(local_ip)
      KV_SERIALIZE(address)
      KV_SERIALIZE(host)
      KV_SERIALIZE(ip)
      KV_SERIALIZE(port)
      KV_SERIALIZE(rpc_port)
      KV_SERIALIZE(peer_id)
      KV_SERIALIZE(recv_count)
      KV_SERIALIZE(recv_idle_time)
      KV_SERIALIZE(send_count)
      KV_SERIALIZE(send_idle_time)
      KV_SERIALIZE(state)
      KV_SERIALIZE(live_time)
      KV_SERIALIZE(avg_download)
      KV_SERIALIZE(current_download)
      KV_SERIALIZE(avg_upload)
      KV_SERIALIZE(current_upload)
      KV_SERIALIZE(support_flags)
      KV_SERIALIZE(connection_id)
      KV_SERIALIZE(height)
      KV_SERIALIZE(address_type)
    END_KV_SERIALIZE_MAP()
  };

  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  struct block_complete_entry
  {
    blobdata block;
    std::vector<blobdata> txs;
    std::vector<crypto::hash> proofs;   // if not empty: the transactions come without their proofs, and these are the hashes of those, one for each
    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(block)
      KV_SERIALIZE(txs)
      KV_SERIALIZE_CONTAINER_POD_AS_BLOB(proofs)
    END_KV_SERIALIZE_MAP()
  };

  // What a peer shows of the chain that a trusted block stands on (cryptonote_core/trusted_history.h)
  struct history_proof
  {
    // The trusted block and the blocks before it, the newest first, down to the first one of its epoch: each without its
    // signatures. That one names all earlier blocks. (In the first epoch of proof of stake there is none that does: then
    // they go down to the first block of proof of stake.)
    std::vector<blobdata> blocks;
    // the ids of those earlier blocks as groups: what pos::block_history adds up. It starts with the block that proof of stake
    // started from, and ends with the one before the last in `blocks`
    std::vector<crypto::hash> groups;
    crypto::hash group;           // the part of a group that is left over (null_hash: nothing)
    uint64_t count;               // how many ids that is

    history_proof(): group(crypto::null_hash), count(0) {}

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(blocks)
      KV_SERIALIZE_CONTAINER_POD_AS_BLOB(groups)
      KV_SERIALIZE_VAL_POD_AS_BLOB(group)
      KV_SERIALIZE(count)
    END_KV_SERIALIZE_MAP()
  };


  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  struct NOTIFY_NEW_BLOCK
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 1;

    struct request_t
    {
      block_complete_entry b;
      uint64_t current_blockchain_height;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(b)
        KV_SERIALIZE(current_blockchain_height)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  struct NOTIFY_NEW_TRANSACTIONS
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 2;

    struct request_t
    {
      std::vector<blobdata>   txs;
      std::string _; // padding

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(txs)
        KV_SERIALIZE(_)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };
  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  struct NOTIFY_REQUEST_GET_OBJECTS
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 3;

    struct request_t
    {
      std::vector<crypto::hash> blocks;
      // what the one who asks can do without. Without these a block is asked for with everything that belongs to it, and a
      // node that does not have that any more names it in missed_ids
      bool no_signatures;       // the signatures of proof of stake blocks
      bool no_proofs;           // the proofs in the transactions of proof of stake blocks: see block_complete_entry::proofs
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_CONTAINER_POD_AS_BLOB(blocks)
        KV_SERIALIZE_OPT(no_signatures, false)
        KV_SERIALIZE_OPT(no_proofs, false)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  struct NOTIFY_RESPONSE_GET_OBJECTS
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 4;

    struct request_t
    {
      std::vector<block_complete_entry>  blocks;
      std::vector<crypto::hash>          missed_ids;
      uint64_t                         current_blockchain_height;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(blocks)
        KV_SERIALIZE_CONTAINER_POD_AS_BLOB(missed_ids)
        KV_SERIALIZE(current_blockchain_height)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };


  struct CORE_SYNC_DATA
  {
    uint64_t current_height;
    uint64_t cumulative_difficulty;
    crypto::hash  top_id;
    uint8_t top_version;
    // What the node has of its proof of stake blocks. (Those before proof of stake are always whole.)
    uint64_t pos_height;          // its first proof of stake block (0: none)
    uint64_t signatures_height;   // from this height on it has their signatures (0: all of them),
    uint64_t proofs_height;       // and from this one on the proofs in their transactions (0: all of them). Below it
    uint32_t pruning_seed;        // it has those of the blocks of one stripe, see common/pruning.h (0: none)

    BEGIN_KV_SERIALIZE_MAP()
      KV_SERIALIZE(current_height)
      KV_SERIALIZE(cumulative_difficulty)
      KV_SERIALIZE_VAL_POD_AS_BLOB(top_id)
      KV_SERIALIZE_OPT(top_version, (uint8_t)0)
      KV_SERIALIZE_OPT(pos_height, (uint64_t)0)
      KV_SERIALIZE_OPT(signatures_height, (uint64_t)0)
      KV_SERIALIZE_OPT(proofs_height, (uint64_t)0)
      KV_SERIALIZE_OPT(pruning_seed, (uint32_t)0)
    END_KV_SERIALIZE_MAP()
  };

  struct NOTIFY_REQUEST_CHAIN
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 6;

    struct request_t
    {
      std::list<crypto::hash> block_ids; /*IDs of the first 10 blocks are sequential, next goes with pow(2,n) offset, like 2, 4, 8, 16, 32, 64 and so on, and the last one is always genesis block */

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_CONTAINER_POD_AS_BLOB(block_ids)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  struct NOTIFY_RESPONSE_CHAIN_ENTRY
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 7;

    struct request_t
    {
      uint64_t start_height;
      uint64_t total_height;
      uint64_t cumulative_difficulty;
      std::vector<crypto::hash> m_block_ids;
      cryptonote::blobdata first_block;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(start_height)
        KV_SERIALIZE(total_height)
        KV_SERIALIZE(cumulative_difficulty)
        KV_SERIALIZE_CONTAINER_POD_AS_BLOB(m_block_ids)
        KV_SERIALIZE(first_block)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };
  
  /************************************************************************/
  /* a new block without its transactions, and without the signatures of  */
  /* the votes in it: nearly every node has both already. What a node     */
  /* does not have it asks for with the next message, and the answer is   */
  /* this one again, with all that was asked for.                         */
  /************************************************************************/
  struct NOTIFY_NEW_FLUFFY_BLOCK
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 8;

    struct request_t
    {
      block_complete_entry b;
      uint64_t current_blockchain_height;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(b)
        KV_SERIALIZE(current_blockchain_height)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };  

  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  struct NOTIFY_REQUEST_FLUFFY_MISSING_TX
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 9;

    struct request_t
    {
      crypto::hash block_hash;
      uint64_t current_blockchain_height;      
      std::vector<uint64_t> missing_tx_indices;
      std::vector<uint64_t> missing_signatures;   // of votes, by their numbers when the votes of the block are counted through
      
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_VAL_POD_AS_BLOB(block_hash)
        KV_SERIALIZE(current_blockchain_height)
        KV_SERIALIZE_CONTAINER_POD_AS_BLOB(missing_tx_indices)
        KV_SERIALIZE_CONTAINER_POD_AS_BLOB(missing_signatures)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  }; 

  /************************************************************************/
  /* the name of a new block: whoever does not get it from others asks    */
  /* for it with the message above, which names nothing that is missing   */
  /* then                                                                 */
  /************************************************************************/
  struct NOTIFY_NEW_BLOCK_NAME
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 56;

    struct request_t
    {
      crypto::hash id;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_VAL_POD_AS_BLOB(id)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  /************************************************************************/
  /* whether the peer is to send this node its new blocks at once         */
  /* (NOTIFY_NEW_FLUFFY_BLOCK), and not just their names. Each node asks  */
  /* a few others for that, so that it gets every block without delay and */
  /* not from all sides.                                                  */
  /************************************************************************/
  struct NOTIFY_BLOCKS_AT_ONCE
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 57;

    struct request_t
    {
      bool at_once;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(at_once)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  struct NOTIFY_GET_TXPOOL_COMPLEMENT
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 10;

    struct request_t
    {
      std::vector<crypto::hash> hashes;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_CONTAINER_POD_AS_BLOB(hashes)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  /************************************************************************/
  /* what a trusted block stands on. An empty answer: it cannot be shown  */
  /* (now)                                                                */
  /************************************************************************/
  struct NOTIFY_REQUEST_HISTORY_PROOF
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 51;

    struct request_t
    {
      crypto::hash block;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_VAL_POD_AS_BLOB(block)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  struct NOTIFY_RESPONSE_HISTORY_PROOF
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 52;

    struct request_t
    {
      history_proof proof;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(proof)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  /************************************************************************/
  /* payments: nodes name them to each other (get_tx_name()), and each    */
  /* asks for those that it does not have. They come as                   */
  /* NOTIFY_NEW_TRANSACTIONS.                                             */
  /************************************************************************/
  struct NOTIFY_TRANSACTION_NAMES
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 58;

    struct request_t
    {
      std::vector<uint64_t> names;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_CONTAINER_POD_AS_BLOB(names)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  struct NOTIFY_REQUEST_TRANSACTIONS
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 59;

    struct request_t
    {
      std::vector<uint64_t> names;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_CONTAINER_POD_AS_BLOB(names)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  /************************************************************************/
  /* validator proof of stake: votes. Nodes name them to each other, and  */
  /* each asks for those that it does not have (see vote_relay.h)         */
  /************************************************************************/
  struct NOTIFY_POS_VOTE_NAMES
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 53;

    struct request_t
    {
      blobdata names;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(names)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  struct NOTIFY_REQUEST_POS_VOTES
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 54;

    struct request_t
    {
      blobdata names;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(names)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  struct NOTIFY_RESPONSE_POS_VOTES
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 55;

    struct request_t
    {
      blobdata votes;

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(votes)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };

  /************************************************************************/
  /* validator proof of stake: what nodes pass on beside blocks. (Votes   */
  /* do not come this way from nodes of this version.)                    */
  /************************************************************************/
  struct NOTIFY_POS_MESSAGES
  {
    const static int ID = BC_COMMANDS_POOL_BASE + 50;

    struct request_t
    {
      std::vector<blobdata> key_announcements;    // pos::key_announcement, what a validator will sign with (before the votes: they need it)
      std::vector<blobdata> attestations;         // pos::single_attestation, each the vote of one validator
      std::vector<blobdata> voluntary_exits;      // pos::signed_voluntary_exit
      std::vector<blobdata> proposer_slashings;   // pos::proposer_slashing
      std::vector<blobdata> attester_slashings;   // pos::attester_slashing

      bool empty() const { return key_announcements.empty() && attestations.empty() && voluntary_exits.empty() && proposer_slashings.empty() && attester_slashings.empty(); }

      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(key_announcements)
        KV_SERIALIZE_N(attestations, "single_attestations")
        KV_SERIALIZE(voluntary_exits)
        KV_SERIALIZE(proposer_slashings)
        KV_SERIALIZE(attester_slashings)
      END_KV_SERIALIZE_MAP()
    };
    typedef epee::misc_utils::struct_init<request_t> request;
  };
    
}
