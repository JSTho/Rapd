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

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>
#include <boost/uuid/uuid.hpp>

#define CRYPTONOTE_DNS_TIMEOUT_MS                       20000

#define CRYPTONOTE_MAX_BLOCK_NUMBER                     500000000
#define CRYPTONOTE_MAX_BLOCK_SIZE                       500000000  // block header blob limit, never used!
#define CRYPTONOTE_MAX_TX_SIZE                          1000000000
#define CRYPTONOTE_MAX_RELAYED_TX_SIZE                  1000000 // pre-parse cap for txs not received inside a block (upstream's CRYPTONOTE_MAX_TX_SIZE)
#define CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW            60
#define CURRENT_TRANSACTION_VERSION                     2
#define CURRENT_BLOCK_MAJOR_VERSION                     1
#define CURRENT_BLOCK_MINOR_VERSION                     0
#define CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT              60*60*2
#define CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE             1

#define BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW               60

// MONEY_SUPPLY - total number coins to be generated
#define MONEY_SUPPLY                                    ((uint64_t)(100000000000000000))
#define EMISSION_SPEED_FACTOR_PER_MINUTE                (19)
#define FINAL_SUBSIDY_PER_MINUTE                        ((uint64_t)2000000000) // 2000 Rapd per minute, creates 1051200000 Rapd per year, which is an annual inflation of 1.05%. The start date will be around 16/06/2025

#define CRYPTONOTE_REWARD_BLOCKS_WINDOW                 100
#define CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2    60000 //size of block (bytes) after which reward for block calculated using block size
#define CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V1    20000 //size of block (bytes) after which reward for block calculated using block size - before first fork
#define CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5    300000 //size of block (bytes) after which reward for block calculated using block size - second change, from v5
#define CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_POS   900000 //the same for proof of stake blocks, one every 3 seconds
#define CRYPTONOTE_COINBASE_BLOB_RESERVED_SIZE          600
#define CRYPTONOTE_DISPLAY_DECIMAL_POINT                6
#define UPPER_TRANSACTION_SIZE                          149400 // CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5 / 2 - CRYPTONOTE_COINBASE_BLOB_RESERVED_SIZE
// COIN - number of smallest units in one coin
#define COIN                                            ((uint64_t)1000000) // pow(10, 6)

#define FEE_PER_KB_OLD                                  ((uint64_t)10000) // pow(10, 4)
#define FEE_PER_KB                                      ((uint64_t)2000) // 2 * pow(10, 3)
#define FEE_PER_BYTE                                    ((uint64_t)10)
#define DYNAMIC_FEE_PER_KB_BASE_FEE                     ((uint64_t)2000) // 2 * pow(10,3)
#define DYNAMIC_FEE_PER_KB_BASE_BLOCK_REWARD            ((uint64_t)1000000) // 10 * pow(10,6)
#define DYNAMIC_FEE_PER_KB_BASE_FEE_V5                  ((uint64_t)1) //((uint64_t)2000 * (uint64_t)CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V2 / CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE_V5)
#define DYNAMIC_FEE_REFERENCE_TRANSACTION_WEIGHT        ((uint64_t)3000)

#define ORPHANED_BLOCKS_MAX_COUNT                       100


#define DIFFICULTY_TARGET_V2                            60  // seconds
#define DIFFICULTY_TARGET_V1                            60  // seconds - before first fork
#define DIFFICULTY_WINDOW                               720 // blocks
#define DIFFICULTY_LAG                                  15  // !!!
#define DIFFICULTY_CUT                                  60  // timestamps to cut after sorting
#define DIFFICULTY_BLOCKS_COUNT                         DIFFICULTY_WINDOW + DIFFICULTY_LAG

// X-Cash's premine: a part of the history of the chain that Rapidly keeps
#define PREMINE_BLOCK_HEIGHT								1
#define PREMINE_BLOCK_REWARD							((uint64_t)(40000000000000000))

// LWMA difficulty V8
#define HF_VERSION_LWMA_DIFFICULTY 8
#define HF_VERSION_LWMA_DIFFICULTY_BLOCK_HEIGHT 95085
#define HF_VERSION_LWMA_STARTING_DIFFICULTY 30000000
#define DIFFICULTY_TARGET_V8 60 // seconds
#define BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW_V8 30 // (11)
#define CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT_V8 60*4 // (60*10)
#define DIFFICULTY_WINDOW_V8 120 // (60)
#define DIFFICULTY_BLOCKS_COUNT_V8 121 //DIFFICULTY_WINDOW_V8 + 1 has to be +1 so N = N

// LWMA difficulty V9
#define DIFFICULTY_WINDOW_V9                            120
#define DIFFICULTY_BLOCKS_COUNT_V9                      121
#define CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT_V9           60*4
#define BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW_V9            30
#define DIFFICULTY_TARGET_V9                            60  // seconds

// LWMA difficulty V10
#define DIFFICULTY_WINDOW_V10                            120
#define DIFFICULTY_BLOCKS_COUNT_V10                      121
#define CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT_V10           60*4
#define BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW_V10            11
#define DIFFICULTY_TARGET_V10                            60  // seconds

// LWMA difficulty V12
#define DIFFICULTY_WINDOW_V12                            120
#define DIFFICULTY_BLOCKS_COUNT_V12                      121
#define CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT_V12           60*4
#define BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW_V12            11
#define DIFFICULTY_TARGET_V12                            120  // seconds

// LWMA difficulty V13
#define DIFFICULTY_WINDOW_V13                            120
#define DIFFICULTY_BLOCKS_COUNT_V13                      121
#define CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT_V13           60*4
#define BLOCKCHAIN_TIMESTAMP_CHECK_WINDOW_V13            11
#define DIFFICULTY_TARGET_V13                            300  // seconds


#define CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_SECONDS_V1   DIFFICULTY_TARGET_V1 * CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_BLOCKS
#define CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_SECONDS_V2   DIFFICULTY_TARGET_V2 * CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_BLOCKS
#define CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_SECONDS_V12  120 // seconds
#define CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_SECONDS_V13  300 // seconds
#define CRYPTONOTE_LOCKED_TX_ALLOWED_DELTA_BLOCKS       1


#define DIFFICULTY_BLOCKS_ESTIMATE_TIMESPAN             DIFFICULTY_TARGET_V1 //just alias; used by tests


#define BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT          100  //by default, blocks ids count in synchronizing
#define BLOCKS_IDS_SYNCHRONIZING_POS_COUNT              4096 //the same where the blocks are proof of stake blocks: a trusted block vouches for their ids in groups of 1,024
#define BLOCKS_IDS_SYNCHRONIZING_MAX_COUNT              25000  //max blocks ids count in synchronizing
#define BLOCKS_RESPONSE_SIZE_LIMIT                      (32 * 1024 * 1024) //an answer with blocks holds no further one when it has got to this size
#define BLOCKS_SYNCHRONIZING_DEFAULT_COUNT_PRE_V4       100    //by default, blocks count in blocks downloading
#define BLOCKS_SYNCHRONIZING_DEFAULT_COUNT              100    //by default, blocks count in blocks downloading
#define BATCH_MAX_WEIGHT                                10     //by default, maximum size of batch in [mB]
#define BATCH_MAX_ALLOWED_WEIGHT                        50     //maximum allowed size of batch in [mB]
#define BLOCKS_MAX_WINDOW                               CRYPTONOTE_REWARD_BLOCKS_WINDOW  //Window to find the historical max block weight (100 blocks)
#define CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT      100
static_assert(CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT >= BLOCKS_SYNCHRONIZING_DEFAULT_COUNT_PRE_V4, "Invalid CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT");
static_assert(CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT >= BLOCKS_SYNCHRONIZING_DEFAULT_COUNT, "Invalid CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT");

#define CRYPTONOTE_MEMPOOL_TX_LIVETIME                    (86400*3) //seconds, three days
#define CRYPTONOTE_MEMPOOL_TX_FROM_ALT_BLOCK_LIVETIME     604800 //seconds, one week

// see src/cryptonote_protocol/levin_notify.cpp
#define CRYPTONOTE_NOISE_MIN_EPOCH                      5      // minutes
#define CRYPTONOTE_NOISE_EPOCH_RANGE                    30     // seconds
#define CRYPTONOTE_NOISE_MIN_DELAY                      10     // seconds
#define CRYPTONOTE_NOISE_DELAY_RANGE                    5      // seconds
#define CRYPTONOTE_NOISE_BYTES                          3*1024 // 3 KiB
#define CRYPTONOTE_NOISE_CHANNELS                       2      // Max outgoing connections per zone used for noise/covert sending

#define CRYPTONOTE_MAX_FRAGMENTS                        20 // ~20 * NOISE_BYTES max payload size for covert/noise send

#define COMMAND_RPC_GET_BLOCKS_FAST_MAX_COUNT           1000
#define COMMAND_RPC_GET_BLOCKS_FAST_MAX_TX_COUNT        20000
#define MAX_RPC_CONTENT_LENGTH                          1048576 // 1 MB
#define DEFAULT_RPC_MAX_CONNECTIONS_PER_PUBLIC_IP       3
#define DEFAULT_RPC_MAX_CONNECTIONS_PER_PRIVATE_IP      25
#define DEFAULT_RPC_MAX_CONNECTIONS                     100
#define DEFAULT_RPC_SOFT_LIMIT_SIZE                     (25 * 1024 * 1024) // 25 MiB

#define P2P_LOCAL_WHITE_PEERLIST_LIMIT                  1000
#define P2P_LOCAL_GRAY_PEERLIST_LIMIT                   5000

#define P2P_DEFAULT_CONNECTIONS_COUNT                   12
#define P2P_DEFAULT_HANDSHAKE_INTERVAL                  60           //seconds
#define P2P_DEFAULT_PACKET_MAX_SIZE                     50000000     //50000000 bytes maximum packet size
#define P2P_DEFAULT_PEERS_IN_HANDSHAKE                  250
#define P2P_DEFAULT_CONNECTION_TIMEOUT                  5000       //5 seconds
#define P2P_DEFAULT_SOCKS_CONNECT_TIMEOUT               45         // seconds
#define P2P_DEFAULT_I2P_SAM_CONNECT_TIMEOUT             60         // seconds
#define P2P_DEFAULT_PING_CONNECTION_TIMEOUT             2000       //2 seconds
#define P2P_DEFAULT_INVOKE_TIMEOUT                      60*2*1000  //2 minutes
#define P2P_DEFAULT_HANDSHAKE_INVOKE_TIMEOUT            5000       //5 seconds
#define P2P_DEFAULT_WHITELIST_CONNECTIONS_PERCENT       70
#define P2P_DEFAULT_ANCHOR_CONNECTIONS_COUNT            2
#define P2P_DEFAULT_SYNC_SEARCH_CONNECTIONS_COUNT       2
#define P2P_DEFAULT_LIMIT_RATE_UP                       8192       // kB/s
#define P2P_DEFAULT_LIMIT_RATE_DOWN                     32768       // kB/s

#define P2P_FAILED_ADDR_FORGET_SECONDS                  (60*60)     //1 hour
#define P2P_FAILED_SEED_ADDR_FORGET_SECONDS             (60*5)      //5 minutes
#define P2P_IP_BLOCKTIME                                (60*60*24)  //24 hour
#define P2P_IP_FAILS_BEFORE_BLOCK                       10
// how many hosts a list of those that have failed or are blocked for it holds: somebody with a network of IPv6 addresses never runs out of new ones
#define MAX_LISTED_HOSTS                                10000
// key announcements, votes, exits and proofs of offences of the validator proof of stake, between nodes
#define P2P_POS_MESSAGE_MAX_SIZE                        (32 * 1024)         // one of them (the largest, a proof, has four signatures)
#define P2P_POS_NOTIFICATION_RELAY_SIZE                 (1024 * 1024)       // what a node puts into one notification
#define P2P_POS_NOTIFICATION_MAX_SIZE                   (4 * 1024 * 1024)   // what a node takes in one notification
// how many of each kind a node puts into one notification; one with more is not taken
#define P2P_POS_NOTIFICATION_MAX_KEYS                   4096
#define P2P_POS_NOTIFICATION_MAX_VOTES                  4096
#define P2P_POS_NOTIFICATION_MAX_EXITS                  4096
#define P2P_POS_NOTIFICATION_MAX_PROOFS                 256                 // of each of the two kinds
// how often nodes tell each other the names of what is new, and ask somebody else for what has not come
#define P2P_NAMES_INTERVAL                              50                  // milliseconds
#define P2P_IDLE_CONNECTION_KILL_INTERVAL               (5*60) //5 minutes

#define P2P_SUPPORT_FLAG_FLUFFY_BLOCKS                  0x01
#define P2P_SUPPORT_FLAGS                               P2P_SUPPORT_FLAG_FLUFFY_BLOCKS

#define RPC_IP_FAILS_BEFORE_BLOCK                       3

#define CRYPTONOTE_NAME                         "Rapidly"
#define CRYPTONOTE_BLOCKCHAINDATA_FILENAME      "data.mdb"   // the names of the files that LMDB writes
#define CRYPTONOTE_BLOCKCHAINDATA_LOCK_FILENAME "lock.mdb"
// How long a node keeps the signatures of proof of stake blocks (those of the blocks and of the votes in them): for so many
// epochs after a block has become final, 13 days and 16 hours. A node that was away for longer needs a trusted block
// (cryptonote_core/trusted_history.h).
#define POS_KEEP_SIGNATURES_EPOCHS              12288
// Which payments keep their signatures and proofs (common/pruning.h): of the blocks older than a day those in one stripe of
// eight, and every node chooses its stripe at random
#define CRYPTONOTE_PRUNING_STRIPE_SIZE          4096    // the blocks of a stripe: about 3 hours and a half
#define CRYPTONOTE_PRUNING_LOG_STRIPES          3       // the higher, the more space is saved
#define CRYPTONOTE_PRUNING_TIP_BLOCKS           28800   // the newest blocks, a day of them

#define CRYPTONOTE_POS_STATE_FILENAME           "Rapidly_pos_state.bin"   // beside the database files: the proof of stake state for restarts
#define P2P_NET_DATA_FILENAME                   "Rapidly_p2pstate.bin"
#define MINER_CONFIG_FILE_NAME                  "Rapidly_miner_conf.json"

#define THREAD_STACK_SIZE                       5 * 1024 * 1024

#define HF_VERSION_DYNAMIC_FEE                  6
#define HF_VERSION_ENFORCE_RCT                  6
#define HF_VERSION_BULLETPROOFS                 10
#define HF_VERSION_MIN_MIXIN_20                 10
#define HF_BLOCK_HEIGHT_MIN_MIXIN_20            136000 // the main network's height of that fork: every ring has 21 members from it on
#define HF_VERSION_PER_BYTE_FEE                 10
#define HF_VERSION_TWO_MINUTE_BLOCK_TIME        12
#define HF_BLOCK_HEIGHT_TWO_MINUTE_BLOCK_TIME   281000

#define BLOCKCHAIN_DEFAULT_MIXIN                20



// RAPIDLY DPOPS

// Blockchain
#define HF_VERSION_PROOF_OF_STAKE 13
// The fork version of the validator proof of stake after Ethereum's design (src/pos): blocks carry a
// slot, a proposer, votes and a state root, and are chosen by votes instead of by the delegates of the old consensus.
// The height of this fork is not in the fork table: the network's settings name it (POS_START_HEIGHT below, see
// pos_chain.h), and on a test chain it can follow from the deposits.
#define HF_VERSION_ETH_POS 14
#define HF_BLOCK_HEIGHT_PROOF_OF_STAKE 800000 // The first block of the delegated proof of private stake (DPOPS)
#define BLOCKS_PER_DAY_FIVE_MINUTE_BLOCK_TIME 288 // The blocks per day with a 5 minute block time
#define MAXIMUM_RESERVE_BYTES_LEGNTH 4096 // The maximum size in bytes for the reserve bytes in the block header
#define BLOCK_TEMPLATE_BUFFER_SIZE 5000
#define RAPIDLY_SIGN_DATA_PREFIX "SigV1" // The prefix of a rapidly_proof_of_stake_signature for the signed data
#define RAPIDLY_SIGN_DATA_LENGTH 93 // The length of a rapidly_proof_of_stake_signature for the signed data
#define STEALTH_ADDRESS_OUTPUT_LENGTH 64 // The length of the stealth address output

#define PER_KB_FEE_QUANTIZATION_DECIMALS        8

// Blocks per hash in the block hash file (src/blocks/checkpoints.dat). A peer answers a request for the chain with
// BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT hashes, and every full answer has to fill at least one group: a block of
// X-Cash's delegated proof of stake (version 13) is only taken when its hash is known from that file.
#define HASH_OF_HASHES_STEP                     50
static_assert(BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT >= 2 * HASH_OF_HASHES_STEP - 1, "Invalid HASH_OF_HASHES_STEP");

#define DEFAULT_TXPOOL_MAX_WEIGHT               648000000ull // 3 days at 300000, in bytes

#define BULLETPROOF_MAX_OUTPUTS                 16
#define BULLETPROOF_PLUS_MAX_OUTPUTS            16

// New constants are intended to go here
namespace config
{
  uint64_t const DEFAULT_FEE_ATOMIC_XMR_PER_KB = 500; // Just a placeholder!  Change me!
  uint8_t const FEE_CALCULATION_MAX_RETRIES = 10;
  uint64_t const DEFAULT_DUST_THRESHOLD = ((uint64_t)2000); // 2 * pow(10, 6)
  uint64_t const BASE_REWARD_CLAMP_THRESHOLD = ((uint64_t)100); // pow(10, 2)

  uint64_t const CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX = 0x5c134;
  uint64_t const CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX = 0x3fc134;
  uint64_t const CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX = 42;
  uint16_t const P2P_DEFAULT_PORT = 18280;
  uint16_t const RPC_DEFAULT_PORT = 18281;
  uint16_t const ZMQ_RPC_DEFAULT_PORT = 18282;
  // The id of Rapidly's own network. It is not X-Cash's: Rapidly keeps X-Cash's chain up to the block that proof of
  // stake starts from, and nothing else of X-Cash. Nodes of the two networks do not talk to each other.
  boost::uuids::uuid const NETWORK_ID = { {
      0x21, 0x4D, 0xA5, 0xD2, 0xC1, 0xF9, 0x4F, 0xCE, 0xBB, 0xE0, 0x35, 0x50, 0xF7, 0x78, 0x8A, 0xB4
    } };
  // (X-Cash's first block: the chain is X-Cash's up to the start of proof of stake)
  std::string const GENESIS_TX = "013c01ff0001b197bcc5c605029b2e4c0281c0b02e7c53291a94d1d0cbff8883f8024f5142ee494ffbbd0880712101f1dde8d8d6c53e9d2e920d6e66432eaff6a85b2d25043fc29ef477b075b143df";
  uint32_t const GENESIS_NONCE = 10000;
  // Seed nodes: where a new node finds its first peers, each as "host:port" (a name or an address). None yet: until
  // some are named here a node needs --seed-node, --add-peer or --add-priority-node to find its first peer.
  std::vector<std::string> const SEED_NODES = { };
  // DNS names with TXT records, signed with DNSSEC, that name checkpoints (--enforce-dns-checkpointing).
  // None yet: nothing is looked up.
  std::vector<std::string> const DNS_CHECKPOINT_NAMES = { };
  // DNS names with signed TXT records that name the newest release of the programs, and the web addresses that
  // releases are fetched from (by the user, and by the programs). None yet: nothing is looked up or fetched.
  std::vector<std::string> const DNS_UPDATE_NAMES = { };
  const char UPDATE_URL_USER[] = "";
  const char UPDATE_URL_AUTO[] = "";
  // The start of proof of stake (docs/PROOF_OF_STAKE.md, "How a network starts"). The chain of this network is
  // X-Cash's chain up to the block before POS_START_HEIGHT; from that height on every block is a proof of stake block.
  //  POS_START_HEIGHT        the height of the first proof of stake block. 0: not set. Proof of stake is then off,
  //                          and a node takes of X-Cash's chain what the block hash file names (src/blocks).
  //  POS_START_PARENT_ID     the id of the block before it, as 64 hex characters: the last block of X-Cash's chain
  //                          that Rapidly keeps. No other block is taken at its height.
  //  POS_GENESIS_TIME        the second (Unix time) at which slot 0 starts. It has to be later than the time of the
  //                          block before the start. The first block can come one slot after it.
  //  POS_GENESIS_VALIDATORS  the validators that proof of stake starts with, each as the wallet's command
  //                          validator_genesis_entry prints it: "<validator key>:<payout address>:<signature>".
  //                          At least 5 are needed. Each starts with the one stake size that every validator has.
  //                          These stakes are coins that the start makes: no block before the first proof of stake
  //                          block can carry a deposit.
  uint64_t const POS_START_HEIGHT = 0;
  const char POS_START_PARENT_ID[] = "";
  uint64_t const POS_GENESIS_TIME = 0;
  std::vector<std::string> const POS_GENESIS_VALIDATORS = { };
  // The public address of the mother wallet, which the network tax of the proof of stake era is paid to
  // (pos/pos_tax.h, cryptonote_core/pos_tx.h): a standard address of this network. Empty: not set, and proof
  // of stake cannot be turned on. The test networks use a test wallet instead (get_pos_test_mother_keys).
  const char MOTHER_ADDRESS[] = "";

  // Hash domain separators
  const char HASH_KEY_BULLETPROOF_EXPONENT[] = "bulletproof";
  const char HASH_KEY_BULLETPROOF_PLUS_EXPONENT[] = "bulletproof_plus";
  const char HASH_KEY_BULLETPROOF_PLUS_TRANSCRIPT[] = "bulletproof_plus_transcript";
  const char HASH_KEY_RINGDB[] = "ringdsb";
  const char HASH_KEY_SUBADDRESS[] = "SubAddr";
  const unsigned char HASH_KEY_ENCRYPTED_PAYMENT_ID = 0x8d;
  const unsigned char HASH_KEY_WALLET = 0x8c;
  const unsigned char HASH_KEY_WALLET_CACHE = 0x8d;
  const unsigned char HASH_KEY_BACKGROUND_CACHE = 0x8e;
  const unsigned char HASH_KEY_BACKGROUND_KEYS_FILE = 0x8f;
  const unsigned char HASH_KEY_RPC_PAYMENT_NONCE = 0x58;
  const unsigned char HASH_KEY_MEMORY = 'k';
  const unsigned char HASH_KEY_MULTISIG[] = {'M', 'u', 'l', 't' , 'i', 's', 'i', 'g', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
  const unsigned char HASH_KEY_TXPROOF_V2[] = "TXPROOF_V2";
  const unsigned char HASH_KEY_MULTISIG_KEY_AGGREGATION[] = "Multisig_key_agg";
  const constexpr char HASH_KEY_MULTISIG_TX_PRIVKEYS_SEED[] = "multisig_tx_privkeys_seed";
  const constexpr char HASH_KEY_MULTISIG_TX_PRIVKEYS[] = "multisig_tx_privkeys";
  // the ring signatures of the network tax (rct::RCTTypeTax): CLSAG with three keys per ring member
  const unsigned char HASH_KEY_TAX_CLSAG_ROUND[] = "Rapd_tax_CLSAG_round";
  const unsigned char HASH_KEY_TAX_CLSAG_AGG_0[] = "Rapd_tax_CLSAG_agg_0";
  const unsigned char HASH_KEY_TAX_CLSAG_AGG_1[] = "Rapd_tax_CLSAG_agg_1";
  const unsigned char HASH_KEY_TAX_CLSAG_AGG_2[] = "Rapd_tax_CLSAG_agg_2";

  // Multisig
  const uint32_t MULTISIG_MAX_SIGNERS{16};

  namespace testnet
  {
    uint64_t const CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX = 0x5c134;
    uint64_t const CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX = 0x3fc134;
    uint64_t const CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX = 42;
    uint16_t const P2P_DEFAULT_PORT = 58280;
    uint16_t const RPC_DEFAULT_PORT = 58281;
    uint16_t const ZMQ_RPC_DEFAULT_PORT = 58282;
    boost::uuids::uuid const NETWORK_ID = { {
        0x8E, 0x0D, 0xEF, 0x0B, 0x40, 0x53, 0x40, 0x9B, 0x97, 0xC0, 0xC1, 0x7A, 0x9A, 0xE2, 0xF0, 0x2C
      } };
    std::string const GENESIS_TX = "013c01ff0001b197bcc5c605029b2e4c0281c0b02e7c53291a94d1d0cbff8883f8024f5142ee494ffbbd0880712101f1dde8d8d6c53e9d2e920d6e66432eaff6a85b2d25043fc29ef477b075b143df";
    uint32_t const GENESIS_NONCE = 10000;
    std::vector<std::string> const SEED_NODES = { };
    std::vector<std::string> const DNS_CHECKPOINT_NAMES = { };
    // as on the main network. A chain that starts with proof of stake has POS_START_HEIGHT 1 and the id of its
    // first block as POS_START_PARENT_ID.
    uint64_t const POS_START_HEIGHT = 0;
    const char POS_START_PARENT_ID[] = "";
    uint64_t const POS_GENESIS_TIME = 0;
    std::vector<std::string> const POS_GENESIS_VALIDATORS = { };
  }

  namespace stagenet
  {
    uint64_t const CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX = 24;
    uint64_t const CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX = 25;
    uint64_t const CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX = 36;
    uint16_t const P2P_DEFAULT_PORT = 38080;
    uint16_t const RPC_DEFAULT_PORT = 38081;
    uint16_t const ZMQ_RPC_DEFAULT_PORT = 38082;
    boost::uuids::uuid const NETWORK_ID = { {
        0x99, 0x48, 0xC3, 0x7C, 0x4D, 0x70, 0x4B, 0xBF, 0x97, 0x4B, 0x87, 0xEB, 0x44, 0x4A, 0x6C, 0xCE
      } };
    std::string const GENESIS_TX = "013c01ff0001ffffffffffff0302df5d56da0c7d643ddd1ce61901c7bdc5fb1738bfe39fbe69c28a3a7032729c0f2101168d0c4ca86fb55a4cf6a36d31431be1c53a3bd7411bb24e8832410289fa6f3b";
    uint32_t const GENESIS_NONCE = 10002;
    std::vector<std::string> const SEED_NODES = { };
    std::vector<std::string> const DNS_CHECKPOINT_NAMES = { };
    uint64_t const POS_START_HEIGHT = 0;
    const char POS_START_PARENT_ID[] = "";
    uint64_t const POS_GENESIS_TIME = 0;
    std::vector<std::string> const POS_GENESIS_VALIDATORS = { };
  }
}

namespace cryptonote
{
  enum network_type : uint8_t
  {
    MAINNET = 0,
    TESTNET,
    STAGENET,
    FAKECHAIN,
    UNDEFINED = 255
  };
  struct config_t
  {
    uint64_t const CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX;
    uint64_t const CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX;
    uint64_t const CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX;
    uint16_t const P2P_DEFAULT_PORT;
    uint16_t const RPC_DEFAULT_PORT;
    uint16_t const ZMQ_RPC_DEFAULT_PORT;
    boost::uuids::uuid const NETWORK_ID;
    std::string const GENESIS_TX;
    uint32_t const GENESIS_NONCE;
    std::vector<std::string> const SEED_NODES;
    std::vector<std::string> const DNS_CHECKPOINT_NAMES;
    uint64_t const POS_START_HEIGHT;
    std::string const POS_START_PARENT_ID;
    uint64_t const POS_GENESIS_TIME;
    std::vector<std::string> const POS_GENESIS_VALIDATORS;
  };
  inline const config_t& get_config(network_type nettype)
  {
    static const config_t mainnet = {
      ::config::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX,
      ::config::CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX,
      ::config::CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX,
      ::config::P2P_DEFAULT_PORT,
      ::config::RPC_DEFAULT_PORT,
      ::config::ZMQ_RPC_DEFAULT_PORT,
      ::config::NETWORK_ID,
      ::config::GENESIS_TX,
      ::config::GENESIS_NONCE,
      ::config::SEED_NODES,
      ::config::DNS_CHECKPOINT_NAMES,
      ::config::POS_START_HEIGHT,
      ::config::POS_START_PARENT_ID,
      ::config::POS_GENESIS_TIME,
      ::config::POS_GENESIS_VALIDATORS
    };
    static const config_t testnet = {
      ::config::testnet::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX,
      ::config::testnet::CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX,
      ::config::testnet::CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX,
      ::config::testnet::P2P_DEFAULT_PORT,
      ::config::testnet::RPC_DEFAULT_PORT,
      ::config::testnet::ZMQ_RPC_DEFAULT_PORT,
      ::config::testnet::NETWORK_ID,
      ::config::testnet::GENESIS_TX,
      ::config::testnet::GENESIS_NONCE,
      ::config::testnet::SEED_NODES,
      ::config::testnet::DNS_CHECKPOINT_NAMES,
      ::config::testnet::POS_START_HEIGHT,
      ::config::testnet::POS_START_PARENT_ID,
      ::config::testnet::POS_GENESIS_TIME,
      ::config::testnet::POS_GENESIS_VALIDATORS
    };
    static const config_t stagenet = {
      ::config::stagenet::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX,
      ::config::stagenet::CRYPTONOTE_PUBLIC_INTEGRATED_ADDRESS_BASE58_PREFIX,
      ::config::stagenet::CRYPTONOTE_PUBLIC_SUBADDRESS_BASE58_PREFIX,
      ::config::stagenet::P2P_DEFAULT_PORT,
      ::config::stagenet::RPC_DEFAULT_PORT,
      ::config::stagenet::ZMQ_RPC_DEFAULT_PORT,
      ::config::stagenet::NETWORK_ID,
      ::config::stagenet::GENESIS_TX,
      ::config::stagenet::GENESIS_NONCE,
      ::config::stagenet::SEED_NODES,
      ::config::stagenet::DNS_CHECKPOINT_NAMES,
      ::config::stagenet::POS_START_HEIGHT,
      ::config::stagenet::POS_START_PARENT_ID,
      ::config::stagenet::POS_GENESIS_TIME,
      ::config::stagenet::POS_GENESIS_VALIDATORS
    };
    switch (nettype)
    {
      case MAINNET: return mainnet;
      case TESTNET: return testnet;
      case STAGENET: return stagenet;
      case FAKECHAIN: return mainnet;
      default: throw std::runtime_error("Invalid network type");
    }
  };
}


