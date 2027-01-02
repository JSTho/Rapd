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

#include <boost/algorithm/string.hpp>

#include "string_tools.h"
using namespace epee;

#include <algorithm>
#include <functional>
#include <unordered_map>
#include <unordered_set>
#include <thread>
#include "cryptonote_core.h"
#include "common/util.h"
#include "common/updates.h"
#include "common/download.h"
#include "common/threadpool.h"
#include "common/command_line.h"
#include "common/pruning.h"
#include "cryptonote_basic/events.h"
#include "warnings.h"
#include "crypto/crypto.h"
#include "cryptonote_config.h"
#include "file_io_utils.h"
#include "scope_guard.h"
#include <csignal>
#include "checkpoints/checkpoints.h"
#include "ringct/rctTypes.h"
#include "blockchain_db/blockchain_db.h"
#include "serialization/binary_utils.h"
#include "pos/pos_config.h"
#include "pos_tx.h"
#include "common/notify.h"
#include "version.h"

#include <boost/filesystem.hpp>

#undef RAPIDLY_DEFAULT_LOG_CATEGORY
#define RAPIDLY_DEFAULT_LOG_CATEGORY "cn"

DISABLE_VS_WARNINGS(4355)

#define MERROR_VER(x) MCERROR("verify", x)

#define BAD_SEMANTICS_TXES_MAX_SIZE 100

namespace cryptonote
{
  const command_line::arg_descriptor<bool, false> arg_testnet_on  = {
    "testnet"
  , "Run on testnet. The wallet must be launched with --testnet flag."
  , false
  };
  const command_line::arg_descriptor<bool, false> arg_stagenet_on  = {
    "stagenet"
  , "Run on stagenet. The wallet must be launched with --stagenet flag."
  , false
  };
  const command_line::arg_descriptor<bool> arg_regtest_on  = {
    "regtest"
  , "Run in a regression testing mode."
  , false
  };
  const command_line::arg_descriptor<bool> arg_keep_fakechain = {
    "keep-fakechain"
  , "Don't delete any existing database when in fakechain mode."
  , false
  };
  const command_line::arg_descriptor<difficulty_type> arg_fixed_difficulty  = {
    "fixed-difficulty"
  , "Fixed difficulty used for testing."
  , 0
  };
  const command_line::arg_descriptor<std::string, false, true, 3> arg_data_dir = {
    "data-dir"
  , "Specify data directory"
  , tools::get_default_data_dir()
  , {{ &arg_testnet_on, &arg_stagenet_on, &arg_regtest_on }}
  , [](std::array<bool, 3> nets, bool defaulted, std::string val)->std::string {
      if (nets[0])
        return (boost::filesystem::path(val) / "testnet").string();
      else if (nets[1])
        return (boost::filesystem::path(val) / "stagenet").string();
      else if (nets[2])
        return (boost::filesystem::path(val) / "fake").string();
      return val;
    }
  };
  const command_line::arg_descriptor<bool> arg_offline = {
    "offline"
  , "Do not listen for peers, nor connect to any"
  };
  const command_line::arg_descriptor<bool> arg_disable_dns_checkpoints = {
    "disable-dns-checkpoints"
  , "Do not retrieve checkpoints from DNS"
  };
  static const command_line::arg_descriptor<int> arg_test_dbg_lock_sleep = {
    "test-dbg-lock-sleep"
  , "Sleep time in ms, defaults to 0 (off), used to debug before/after locking mutex. Values 100 to 1000 are good for tests."
  , 0
  };
  static const command_line::arg_descriptor<bool> arg_dns_checkpoints  = {
    "enforce-dns-checkpointing"
  , "checkpoints from DNS server will be enforced"
  , false
  };
  static const command_line::arg_descriptor<uint64_t> arg_fast_block_sync = {
    "fast-block-sync"
  , "Sync up most of the way by using embedded, known block hashes."
  , 1
  };
  static const command_line::arg_descriptor<uint64_t> arg_prep_blocks_threads = {
    "prep-blocks-threads"
  , "Max number of threads to use when preparing block hashes in groups."
  , std::thread::hardware_concurrency() > 0 ? std::thread::hardware_concurrency() : 4
  };
  static const command_line::arg_descriptor<uint64_t> arg_show_time_stats  = {
    "show-time-stats"
  , "Show time-stats when processing blocks/txs and disk synchronization."
  , 0
  };
  static const command_line::arg_descriptor<size_t> arg_block_sync_size  = {
    "block-sync-size"
  , "How many blocks to sync at once during chain synchronization (0 = adaptive)."
  , 0
  };
  static const command_line::arg_descriptor<size_t> arg_batch_max_weight  = {
    "batch-max-weight"
    , "How many megabytes to sync in one batch during chain synchronization, default is 10"
  , (BATCH_MAX_WEIGHT)
  };
  // static const command_line::arg_descriptor<std::string> arg_check_updates = {
  //   "check-updates"
  // , "Check for new versions of Rapidly: [disabled|notify|download|update]"
  // , "notify"
  // };
  static const command_line::arg_descriptor<bool> arg_no_fluffy_blocks  = {
    "no-fluffy-blocks"
  , "Relay blocks as normal blocks"
  , false
  };
  static const command_line::arg_descriptor<bool> arg_pad_transactions  = {
    "pad-transactions"
  , "Pad relayed transactions to help defend against traffic volume analysis"
  , false
  };
  static const command_line::arg_descriptor<size_t> arg_max_txpool_weight  = {
    "max-txpool-weight"
  , "Set maximum txpool weight in bytes."
  , DEFAULT_TXPOOL_MAX_WEIGHT
  };
  static const command_line::arg_descriptor<std::string> arg_regtest_pos = {
    "regtest-pos"
  , "With --regtest: turn on validator proof of stake with the rules for test chains. The value sets rules as name=value[,name=value...]. The start is named as on a public network with start_height=<height of the first proof of stake block>,genesis_time=<second at which slot 0 starts> and --regtest-pos-validators, or follows from deposits with deposit_start_height=<height from which deposits count>"
  , ""
  };
  static const command_line::arg_descriptor<std::string> arg_regtest_pos_validators = {
    "regtest-pos-validators"
  , "With --regtest-pos and a start_height: file with the validators that proof of stake starts with, one per line as the wallet's validator_genesis_entry prints them"
  , ""
  };
  static const command_line::arg_descriptor<std::string> arg_regtest_pos_parent = {
    "regtest-pos-parent"
  , "With --regtest-pos and a start_height: the id of the block before that height. No other block is taken there. Without it any block is"
  , ""
  };
  static const command_line::arg_descriptor<std::string> arg_regtest_block_hashes = {
    "regtest-block-hashes"
  , "With --regtest: a block hash file, as rapidly-blockchain-export --blocksdat writes it. A block of the old delegate consensus is then only taken when its hash is known from the file, as on the public networks, whose file is a part of the program"
  , ""
  };
  static const command_line::arg_descriptor<std::string> arg_pos_validator_keys = {
    "pos-validator-keys"
  , "File with the keys of the validators that this node proposes blocks and votes for, one validator per line. A key must never be used by two nodes at once"
  , ""
  };
  static const command_line::arg_descriptor<std::string> arg_trusted_block = {
    "trusted-block"
  , "The id of a proof of stake block that has become final not long ago, from a source that you trust (the command pos_info of a running node shows the newest one). Nodes delete the signatures of old blocks, so a new node, or one that was away for longer than two weeks, cannot check them. With this option it takes the blocks that this one stands on, and no others"
  , ""
  };
  static const command_line::arg_descriptor<uint64_t> arg_keep_signatures = {
    "pos-keep-signatures"
  , "For how many epochs (of 96 seconds) after it has become final the signatures of a proof of stake block are kept. 0: for ever"
  , POS_KEEP_SIGNATURES_EPOCHS
  };
  static const command_line::arg_descriptor<bool> arg_keep_all_proofs = {
    "keep-all-proofs"
  , "Keep the signatures and proofs of all payments. Without this option those in proof of stake blocks that are older than a day are deleted, apart from one eighth that the node chooses at random. Some nodes of the network have to keep everything, or what no node has chosen is lost"
  , false
  };
  static const command_line::arg_descriptor<std::string> arg_regtest_pruning = {
    "regtest-pruning"
  , "With --regtest: <blocks>,<blocks>[,<eighth>]: how many blocks in a row keep the signatures and proofs of their payments or lose them, how many of the newest blocks always keep them, and which eighth of the others (1 to 8) a new node chooses"
  , ""
  };
  static const command_line::arg_descriptor<std::string> arg_block_notify = {
    "block-notify"
  , "Run a program for each new block, '%s' will be replaced by the block hash"
  , ""
  };
  static const command_line::arg_descriptor<std::string> arg_reorg_notify = {
    "reorg-notify"
  , "Run a program for each reorg, '%s' will be replaced by the split height, "
    "'%h' will be replaced by the new blockchain height, '%n' will be "
    "replaced by the number of new blocks in the new chain, and '%d' will be "
    "replaced by the number of blocks discarded from the old chain"
  , ""
  };

  //-----------------------------------------------------------------------------------------------
  core::core(i_cryptonote_protocol* pprotocol):
              m_bap(),
              m_mempool(m_bap.tx_pool),
              m_blockchain_storage(m_bap.blockchain),
              m_miner(this),
              m_starter_message_showed(false),
              m_target_blockchain_height(0),
              m_checkpoints_path(""),
              m_last_dns_checkpoints_update(0),
              m_last_json_checkpoints_update(0),
              m_disable_dns_checkpoints(false),
              m_update_download(0),
              m_nettype(UNDEFINED),
              m_update_available(false),
              m_pad_transactions(false),
              m_pos_pool_relay_epoch(0),
              m_pos_validator(new pos_validator(*this))
  {
    m_checkpoints_updating.clear();
    set_cryptonote_protocol(pprotocol);
  }
  void core::set_cryptonote_protocol(i_cryptonote_protocol* pprotocol)
  {
    if(pprotocol)
      m_pprotocol = pprotocol;
    else
      m_pprotocol = &m_protocol_stub;
  }
  //-----------------------------------------------------------------------------------
  const checkpoints& core::get_checkpoints() const
  {
    return m_blockchain_storage.get_checkpoints();
  }
  void core::set_checkpoints(checkpoints&& chk_pts)
  {
    m_blockchain_storage.set_checkpoints(std::move(chk_pts));
  }
  //-----------------------------------------------------------------------------------
  void core::set_checkpoints_file_path(const std::string& path)
  {
    m_checkpoints_path = path;
  }
  //-----------------------------------------------------------------------------------
  void core::set_enforce_dns_checkpoints(bool enforce_dns)
  {
    m_blockchain_storage.set_enforce_dns_checkpoints(enforce_dns);
  }
  //-----------------------------------------------------------------------------------
  void core::set_txpool_listener(boost::function<void(std::vector<txpool_event>)> zmq_pub)
  {
    CRITICAL_REGION_LOCAL(m_incoming_tx_lock);
    m_zmq_pub = std::move(zmq_pub);
  }

  //-----------------------------------------------------------------------------------------------
  bool core::update_checkpoints(const bool skip_dns /* = false */)
  {
    if (m_nettype != MAINNET || m_disable_dns_checkpoints) return true;

    if (m_checkpoints_updating.test_and_set()) return true;

    bool res = true;
    if (!skip_dns && time(NULL) - m_last_dns_checkpoints_update >= 3600)
    {
      res = m_blockchain_storage.update_checkpoints(m_checkpoints_path, true);
      m_last_dns_checkpoints_update = time(NULL);
      m_last_json_checkpoints_update = time(NULL);
    }
    else if (time(NULL) - m_last_json_checkpoints_update >= 600)
    {
      res = m_blockchain_storage.update_checkpoints(m_checkpoints_path, false);
      m_last_json_checkpoints_update = time(NULL);
    }

    m_checkpoints_updating.clear();

    // if anything fishy happened getting new checkpoints, bring down the house
    if (!res)
    {
      graceful_exit();
    }
    return res;
  }
  //-----------------------------------------------------------------------------------
  void core::stop()
  {
    m_miner.stop();
    m_blockchain_storage.cancel();
    // The validators send through the P2P part, and that is taken down before deinit() is called.
    m_pos_validator->stop();

    tools::download_async_handle handle;
    {
      boost::lock_guard<boost::mutex> lock(m_update_mutex);
      handle = m_update_download;
      m_update_download = 0;
    }
    if (handle)
      tools::download_cancel(handle);
  }
  //-----------------------------------------------------------------------------------
  void core::init_options(boost::program_options::options_description& desc)
  {
    command_line::add_arg(desc, arg_data_dir);

    command_line::add_arg(desc, arg_testnet_on);
    command_line::add_arg(desc, arg_stagenet_on);
    command_line::add_arg(desc, arg_regtest_on);
    command_line::add_arg(desc, arg_keep_fakechain);
    command_line::add_arg(desc, arg_fixed_difficulty);
    command_line::add_arg(desc, arg_dns_checkpoints);
    command_line::add_arg(desc, arg_prep_blocks_threads);
    command_line::add_arg(desc, arg_fast_block_sync);
    command_line::add_arg(desc, arg_show_time_stats);
    command_line::add_arg(desc, arg_block_sync_size);
    command_line::add_arg(desc, arg_batch_max_weight);
    // command_line::add_arg(desc, arg_check_updates);
    command_line::add_arg(desc, arg_no_fluffy_blocks);
    command_line::add_arg(desc, arg_test_dbg_lock_sleep);
    command_line::add_arg(desc, arg_offline);
    command_line::add_arg(desc, arg_disable_dns_checkpoints);
    command_line::add_arg(desc, arg_max_txpool_weight);
    command_line::add_arg(desc, arg_pad_transactions);
    command_line::add_arg(desc, arg_block_notify);
    command_line::add_arg(desc, arg_reorg_notify);
    command_line::add_arg(desc, arg_regtest_pos);
    command_line::add_arg(desc, arg_regtest_pos_validators);
    command_line::add_arg(desc, arg_regtest_pos_parent);
    command_line::add_arg(desc, arg_regtest_block_hashes);
    command_line::add_arg(desc, arg_pos_validator_keys);
    command_line::add_arg(desc, arg_trusted_block);
    command_line::add_arg(desc, arg_keep_signatures);
    command_line::add_arg(desc, arg_keep_all_proofs);
    command_line::add_arg(desc, arg_regtest_pruning);

    miner::init_options(desc);
    BlockchainDB::init_options(desc);
  }
  //-----------------------------------------------------------------------------------------------
  network_type core::get_network_type_from_args(const boost::program_options::variables_map& vm)
  {
    const bool testnet = command_line::get_arg(vm, arg_testnet_on);
    const bool stagenet = command_line::get_arg(vm, arg_stagenet_on);
    const bool regtest = command_line::get_arg(vm, arg_regtest_on);
    if (testnet + stagenet + regtest > 1)
      throw std::runtime_error("More than one network type argument was specified");
    return testnet ? TESTNET : stagenet ? STAGENET : regtest ? FAKECHAIN : MAINNET;
  }
  //-----------------------------------------------------------------------------------------------
  const cryptonote::test_options *core::get_regtest_options(network_type nettype)
  {
    // the genesis block is version 1, all others have the newest version of the main network
    static const std::pair<uint8_t, uint64_t> hard_forks[] = {
      {1, 0}, {Blockchain::get_hard_fork_heights(MAINNET).back().version, 1}, {0, 0}
    };
    static const cryptonote::test_options options = {hard_forks};
    return nettype == FAKECHAIN ? &options : NULL;
  }
  //-----------------------------------------------------------------------------------------------
  const cryptonote::test_options *core::get_regtest_pos_start_options()
  {
    // a chain that starts with proof of stake, as the public test networks do: version 1 for the genesis
    // block alone. The version of the proof of stake blocks is not in the table, see Blockchain::init().
    static const std::pair<uint8_t, uint64_t> hard_forks[] = {
      {1, 0}, {0, 0}
    };
    static const cryptonote::test_options options = {hard_forks};
    return &options;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_command_line(const boost::program_options::variables_map& vm)
  {
    if (m_nettype != FAKECHAIN)
    {
      m_nettype = get_network_type_from_args(vm);
    }

    m_config_folder = command_line::get_arg(vm, arg_data_dir);

    auto data_dir = boost::filesystem::path(m_config_folder);

    if (m_nettype == MAINNET)
    {
      cryptonote::checkpoints checkpoints;
      if (!checkpoints.init_default_checkpoints(m_nettype))
      {
        throw std::runtime_error("Failed to initialize checkpoints");
      }
      set_checkpoints(std::move(checkpoints));

      boost::filesystem::path json(JSON_HASH_FILE_NAME);
      boost::filesystem::path checkpoint_json_hashfile_fullpath = data_dir / json;

      set_checkpoints_file_path(checkpoint_json_hashfile_fullpath.string());
    }


    set_enforce_dns_checkpoints(command_line::get_arg(vm, arg_dns_checkpoints));
    m_fluffy_blocks_enabled = !get_arg(vm, arg_no_fluffy_blocks);
    m_pad_transactions = get_arg(vm, arg_pad_transactions);
    m_offline = get_arg(vm, arg_offline);
    m_disable_dns_checkpoints = get_arg(vm, arg_disable_dns_checkpoints);

    epee::debug::g_test_dbg_lock_sleep() = command_line::get_arg(vm, arg_test_dbg_lock_sleep);

    return true;
  }
  //-----------------------------------------------------------------------------------------------
  uint64_t core::get_current_blockchain_height() const
  {
    return m_blockchain_storage.get_current_blockchain_height();
  }
  //-----------------------------------------------------------------------------------------------
  void core::get_blockchain_top(uint64_t& height, crypto::hash& top_id) const
  {
    top_id = m_blockchain_storage.get_tail_id(height);
  }
  //-----------------------------------------------------------------------------------------------
  void core::get_blockchain_top(uint64_t& height, crypto::hash& top_id, difficulty_type& cumulative_difficulty) const
  {
    // (when the chain gets shorter there is no block any more at the height that it had)
    CRITICAL_REGION_LOCAL(m_blockchain_storage);
    top_id = m_blockchain_storage.get_tail_id(height);
    cumulative_difficulty = m_blockchain_storage.get_db().get_block_cumulative_difficulty(height);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_blocks(uint64_t start_offset, size_t count, std::vector<block>& blocks) const
  {
    std::vector<std::pair<cryptonote::blobdata, cryptonote::block>> bs;
    if (!m_blockchain_storage.get_blocks(start_offset, count, bs))
      return false;
    for (const auto &b: bs)
      blocks.push_back(b.second);
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_transactions(const std::vector<crypto::hash>& txs_ids, std::vector<cryptonote::blobdata>& txs, std::vector<crypto::hash>& missed_txs, bool pruned) const
  {
    return m_blockchain_storage.get_transactions_blobs(txs_ids, txs, missed_txs, pruned);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_txpool_backlog(std::vector<tx_backlog_entry>& backlog, bool include_unrelayed_txes) const
  {
    m_mempool.get_transaction_backlog(backlog, include_unrelayed_txes);
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_transactions(const std::vector<crypto::hash>& txs_ids, std::vector<transaction>& txs, std::vector<crypto::hash>& missed_txs, bool pruned) const
  {
    return m_blockchain_storage.get_transactions(txs_ids, txs, missed_txs, pruned);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_alternative_blocks(std::vector<block>& blocks) const
  {
    return m_blockchain_storage.get_alternative_blocks(blocks);
  }
  //-----------------------------------------------------------------------------------------------
  size_t core::get_alternative_blocks_count() const
  {
    return m_blockchain_storage.get_alternative_blocks_count();
  }
  //-----------------------------------------------------------------------------------------------
  bool core::init(const boost::program_options::variables_map& vm, const char *config_subdir, const cryptonote::test_options *test_options, const GetCheckpointsCallback& get_checkpoints/* = nullptr */, bool allow_dns)
  {
    start_time = std::time(nullptr);

    const bool regtest = command_line::get_arg(vm, arg_regtest_on);
    if (test_options != NULL || regtest)
    {
      m_nettype = FAKECHAIN;
    }
    bool r = handle_command_line(vm);
    CHECK_AND_ASSERT_MES(r, false, "Failed to handle command line");
    m_disable_dns_checkpoints |= not allow_dns;

    std::string db_sync_mode = command_line::get_arg(vm, cryptonote::arg_db_sync_mode);
    bool db_salvage = command_line::get_arg(vm, cryptonote::arg_db_salvage) != 0;
    bool fast_sync = command_line::get_arg(vm, arg_fast_block_sync) != 0;
    uint64_t blocks_threads = command_line::get_arg(vm, arg_prep_blocks_threads);
    // std::string check_updates_string = command_line::get_arg(vm, arg_check_updates);
    size_t max_txpool_weight = command_line::get_arg(vm, arg_max_txpool_weight);
    bool keep_fakechain = command_line::get_arg(vm, arg_keep_fakechain);

    boost::filesystem::path folder(m_config_folder);
    // --regtest already appends "fake" through arg_data_dir. Some tests set
    // FAKECHAIN directly through test_options instead of command line args, so
    // preserve the legacy fakechain isolation for those callers.
    if (m_nettype == FAKECHAIN && !command_line::get_arg(vm, arg_regtest_on))
      folder /= "fake";

    // make sure the data directory exists, and try to lock it
    CHECK_AND_ASSERT_MES (boost::filesystem::exists(folder) || boost::filesystem::create_directories(folder), false,
      std::string("Failed to create directory ").append(folder.string()).c_str());

    // check for blockchain.bin
    try
    {
      const boost::filesystem::path old_files = folder;
      if (boost::filesystem::exists(old_files / "blockchain.bin"))
      {
        MWARNING("Found old-style blockchain.bin in " << old_files.string());
        MWARNING("Rapidly now uses a new format. You can either remove blockchain.bin to start syncing");
        MWARNING("the blockchain anew, or use rapidly-blockchain-export and rapidly-blockchain-import to");
        MWARNING("convert your existing blockchain.bin to the new format. See README.md for instructions.");
        return false;
      }
    }
    // folder might not be a directory, etc, etc
    catch (...) { }

    std::unique_ptr<BlockchainDB> db(new_db());
    if (db == NULL)
    {
      LOG_ERROR("Failed to initialize a database");
      return false;
    }

    folder /= db->get_db_name();
    MGINFO("Loading blockchain from folder " << folder.string() << " ...");

    const std::string filename = folder.string();
    // default to fast:async:1 if overridden
    blockchain_db_sync_mode sync_mode = db_defaultsync;
    bool sync_on_blocks = true;
    uint64_t sync_threshold = 1;

    if (m_nettype == FAKECHAIN && !keep_fakechain)
    {
      // reset the db by removing the database file before opening it
      if (!db->remove_data_file(filename))
      {
        MERROR("Failed to remove data file in " << filename);
        return false;
      }
      // and the proof of stake state that a node stored for the old one (it would not be used)
      boost::system::error_code ec;
      boost::filesystem::remove(boost::filesystem::path(filename) / CRYPTONOTE_POS_STATE_FILENAME, ec);
    }

    try
    {
      uint64_t db_flags = 0;

      std::vector<std::string> options;
      boost::trim(db_sync_mode);
      boost::split(options, db_sync_mode, boost::is_any_of(" :"));
      const bool db_sync_mode_is_default = command_line::is_arg_defaulted(vm, cryptonote::arg_db_sync_mode);

      for(const auto &option : options)
        MDEBUG("option: " << option);

      // default to fast:async:1
      uint64_t DEFAULT_FLAGS = DBF_FAST;

      if(options.size() == 0)
      {
        // default to fast:async:1
        db_flags = DEFAULT_FLAGS;
      }

      bool safemode = false;
      if(options.size() >= 1)
      {
        if(options[0] == "safe")
        {
          safemode = true;
          db_flags = DBF_SAFE;
          sync_mode = db_sync_mode_is_default ? db_defaultsync : db_nosync;
        }
        else if(options[0] == "fast")
        {
          db_flags = DBF_FAST;
          sync_mode = db_sync_mode_is_default ? db_defaultsync : db_async;
        }
        else if(options[0] == "fastest")
        {
          db_flags = DBF_FASTEST;
#ifdef _WIN32
          sync_threshold = 1000; // default to fastest:async:1000
#else
          sync_threshold = 100000; // default to fastest:async:100000
#endif
          sync_mode = db_sync_mode_is_default ? db_defaultsync : db_async;
        }
        else
          db_flags = DEFAULT_FLAGS;
      }

      if(options.size() >= 2 && !safemode)
      {
        if(options[1] == "sync")
          sync_mode = db_sync_mode_is_default ? db_defaultsync : db_sync;
        else if(options[1] == "async")
          sync_mode = db_sync_mode_is_default ? db_defaultsync : db_async;
      }

      if(options.size() >= 3 && !safemode)
      {
        char *endptr;
        uint64_t threshold = strtoull(options[2].c_str(), &endptr, 0);
        if (*endptr == '\0' || !strcmp(endptr, "blocks"))
        {
          sync_on_blocks = true;
          sync_threshold = threshold;
        }
        else if (!strcmp(endptr, "bytes"))
        {
          sync_on_blocks = false;
          sync_threshold = threshold;
        }
        else
        {
          LOG_ERROR("Invalid db sync mode: " << options[2]);
          return false;
        }
      }

      if (db_salvage)
        db_flags |= DBF_SALVAGE;

      db->open(filename, db_flags);
      if(!db->m_open)
        return false;
    }
    catch (const DB_ERROR& e)
    {
      LOG_ERROR("Error opening database: " << e.what());
      return false;
    }

    m_blockchain_storage.set_user_options(blocks_threads,
        sync_on_blocks, sync_threshold, sync_mode, fast_sync);

    try
    {
      if (!command_line::is_arg_defaulted(vm, arg_block_notify))
      {
        struct hash_notify
        {
          tools::Notify cmdline;

          void operator()(std::uint64_t, epee::span<const block> blocks) const
          {
            for (const block& bl : blocks)
              cmdline.notify("%s", epee::string_tools::pod_to_hex(get_block_hash(bl)).c_str(), NULL);
          }
        };

        m_blockchain_storage.add_block_notify(hash_notify{{command_line::get_arg(vm, arg_block_notify).c_str()}});
      }
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to parse block notify spec: " << e.what());
    }

    try
    {
      if (!command_line::is_arg_defaulted(vm, arg_reorg_notify))
        m_blockchain_storage.set_reorg_notify(std::shared_ptr<tools::Notify>(new tools::Notify(command_line::get_arg(vm, arg_reorg_notify).c_str())));
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to parse reorg notify spec: " << e.what());
    }

    // The rules of the validator proof of stake. On the public networks they are part of the
    // program; a test chain has none unless a regtest chain is asked to have them.
    const cryptonote::test_options *pos_start_options = NULL;
    {
      pos::config pos_config = get_pos_network_config(m_nettype);
      const bool test_chain = regtest || m_nettype == FAKECHAIN;
      if (test_chain)
      {
        pos::config test_config = pos::test_config();
        memcpy(test_config.network_id, pos_config.network_id, sizeof(test_config.network_id));
        // (the keys that a wallet makes for a test chain are those of the main network: a wallet does not ask for the rules then)
        test_config.long_term_tree_height = pos_config.long_term_tree_height;
        test_config.long_term_winternitz = pos_config.long_term_winternitz;
        pos_config = test_config;
        pos_config.start_height = 0;
        pos_config.genesis_time = 0;
        pos_config.deposit_start_height = 0;
      }
      const std::string pos_overrides = command_line::get_arg(vm, arg_regtest_pos);
      if (!pos_overrides.empty())
      {
        CHECK_AND_ASSERT_MES(regtest, false, "--regtest-pos is only for --regtest");
        std::string err;
        CHECK_AND_ASSERT_MES(pos::apply_config_overrides(pos_config, pos_overrides, err), false, "--regtest-pos: " << err);
      }
      // a named start: the block before it and the first validators
      const std::string pos_validators_file = command_line::get_arg(vm, arg_regtest_pos_validators);
      const std::string pos_parent = command_line::get_arg(vm, arg_regtest_pos_parent);
      CHECK_AND_ASSERT_MES((pos_validators_file.empty() && pos_parent.empty()) || (regtest && pos_config.named_start()), false,
          "--regtest-pos-validators and --regtest-pos-parent are only for --regtest with a start_height in --regtest-pos");
      crypto::hash start_parent_id = crypto::null_hash;
      std::vector<pos::deposit> start_validators;
      if (pos_config.named_start())
      {
        std::string err;
        if (test_chain)
        {
          CHECK_AND_ASSERT_MES(!pos_validators_file.empty(), false, "--regtest-pos with a start_height needs --regtest-pos-validators");
          CHECK_AND_ASSERT_MES(pos_parent.empty() || (pos_parent.size() == 2 * sizeof(crypto::hash) && epee::string_tools::hex_to_pod(pos_parent, start_parent_id) && start_parent_id != crypto::null_hash),
              false, "--regtest-pos-parent is not the id of a block (64 hex characters)");
          std::string text;
          CHECK_AND_ASSERT_MES(epee::file_io_utils::load_file_to_string(pos_validators_file, text, 16 * 1024 * 1024), false, "Failed to read the file of --regtest-pos-validators, " << pos_validators_file);
          std::vector<std::string> lines;
          boost::split(lines, text, boost::is_any_of("\r\n"), boost::token_compress_on);
          for (std::string &line: lines)
          {
            boost::trim(line);
            if (line.empty() || line[0] == '#')
              continue;
            pos::deposit d;
            CHECK_AND_ASSERT_MES(parse_pos_genesis_entry(m_nettype, line, pos_config, d, err), false, "--regtest-pos-validators, entry " << start_validators.size() + 1 << ": " << err);
            start_validators.push_back(d);
          }
        }
        else
        {
          CHECK_AND_ASSERT_MES(get_pos_network_start(m_nettype, pos_config, start_parent_id, start_validators, err), false,
              "The start of proof of stake that the program names for this network cannot be read: " << err);
        }
        // a chain that starts with proof of stake has no blocks of the old kind but its first
        if (regtest && pos_config.start_height == 1)
          pos_start_options = get_regtest_pos_start_options();
      }
      CHECK_AND_ASSERT_MES(m_blockchain_storage.set_pos_config(pos_config, start_parent_id, start_validators), false, "Failed to set the proof of stake rules");
    }

    {
      const std::string trusted_block = command_line::get_arg(vm, arg_trusted_block);
      crypto::hash id = crypto::null_hash;
      CHECK_AND_ASSERT_MES(trusted_block.empty() || (trusted_block.size() == 2 * sizeof(crypto::hash) && epee::string_tools::hex_to_pod(trusted_block, id) && id != crypto::null_hash),
          false, "--trusted-block is not the id of a block (64 hex characters)");
      m_blockchain_storage.set_trusted_block(id);
      m_blockchain_storage.set_kept_signatures(command_line::get_arg(vm, arg_keep_signatures));
      m_blockchain_storage.set_pruning(!command_line::get_arg(vm, arg_keep_all_proofs));
      const std::string sizes = command_line::get_arg(vm, arg_regtest_pruning);
      if (!sizes.empty())
      {
        std::vector<std::string> numbers;
        boost::split(numbers, sizes, boost::is_any_of(","));
        uint64_t stripe_size = 0, tip_blocks = 0;
        uint32_t stripe = 0;
        CHECK_AND_ASSERT_MES(regtest, false, "--regtest-pruning is only for --regtest");
        CHECK_AND_ASSERT_MES((numbers.size() == 2 || numbers.size() == 3) && boost::conversion::try_lexical_convert(numbers[0], stripe_size)
            && boost::conversion::try_lexical_convert(numbers[1], tip_blocks) && (numbers.size() == 2 || boost::conversion::try_lexical_convert(numbers[2], stripe))
            && stripe_size > 0 && stripe <= (1u << CRYPTONOTE_PRUNING_LOG_STRIPES), false, "--regtest-pruning takes two numbers of blocks and the number of an eighth, <blocks>,<blocks>[,<eighth>]");
        tools::set_pruning_sizes(stripe_size, tip_blocks, stripe);
      }
    }

    // a test chain's block hash file (the public networks' is a part of the program)
    {
      const std::string block_hashes_file = command_line::get_arg(vm, arg_regtest_block_hashes);
      if (!block_hashes_file.empty())
      {
        CHECK_AND_ASSERT_MES(regtest, false, "--regtest-block-hashes is only for --regtest");
        std::string data;
        CHECK_AND_ASSERT_MES(epee::file_io_utils::load_file_to_string(block_hashes_file, data, 256 * 1024 * 1024) && data.size() > 4, false,
            "Failed to read the block hash file of --regtest-block-hashes, " << block_hashes_file);
        m_blockchain_storage.set_regtest_block_hashes(data);
      }
    }

    const difficulty_type fixed_difficulty = command_line::get_arg(vm, arg_fixed_difficulty);
    r = m_blockchain_storage.init(db.release(), m_nettype, m_offline, regtest ? (pos_start_options ? pos_start_options : get_regtest_options(FAKECHAIN)) : test_options, fixed_difficulty, get_checkpoints);
    CHECK_AND_ASSERT_MES(r, false, "Failed to initialize blockchain storage");

    r = m_mempool.init(max_txpool_weight);
    CHECK_AND_ASSERT_MES(r, false, "Failed to initialize memory pool");

    // now that we have a valid m_blockchain_storage, we can clean out any
    // transactions in the pool that do not conform to the current fork
    m_mempool.validate(m_blockchain_storage.get_current_hard_fork_version());

    bool show_time_stats = command_line::get_arg(vm, arg_show_time_stats) != 0;
    m_blockchain_storage.set_show_time_stats(show_time_stats);
    CHECK_AND_ASSERT_MES(r, false, "Failed to initialize blockchain storage");

    block_sync_size = command_line::get_arg(vm, arg_block_sync_size);
    if (block_sync_size > CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT)
    {
      MERROR("Error --block-sync-size cannot be greater than " << CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT);
      return false;
    }

    if(block_sync_size)
      MWARNING("When --block-sync-size defined, the --batch-max-weight is not going to have any effect.");

    batch_max_weight = command_line::get_arg(vm, arg_batch_max_weight);
    if (batch_max_weight > BATCH_MAX_ALLOWED_WEIGHT)
    {
      MERROR("Error --batch-max-weight cannot be greater than " << BATCH_MAX_ALLOWED_WEIGHT << " [mB]");
      batch_max_weight = BATCH_MAX_ALLOWED_WEIGHT;
    }

    if (batch_max_weight == 0)
    {
      MINFO("Using default --batch-max-weight of " << BATCH_MAX_WEIGHT << " [mB]");
      batch_max_weight = BATCH_MAX_WEIGHT;
    }

    batch_max_weight *= 1000000; // transfer it to byte.

    MGINFO("Loading checkpoints");

    // load json & DNS checkpoints, and verify them
    // with respect to what blocks we already have
    const bool skip_dns_checkpoints = !command_line::get_arg(vm, arg_dns_checkpoints);
    CHECK_AND_ASSERT_MES(update_checkpoints(skip_dns_checkpoints), false, "One or more checkpoints loaded from json or dns conflicted with existing checkpoints.");

   // DNS versions checking
    // if (check_updates_string == "disabled")
    //   check_updates_level = UPDATES_DISABLED;
    // else if (check_updates_string == "notify")
    //   check_updates_level = UPDATES_NOTIFY;
    // else if (check_updates_string == "download")
    //   check_updates_level = UPDATES_DOWNLOAD;
    // else if (check_updates_string == "update")
    //   check_updates_level = UPDATES_UPDATE;
    // else {
    //   MERROR("Invalid argument to --dns-versions-check: " << check_updates_string);
    //   return false;
    // }

    r = m_miner.init(vm, m_nettype);
    CHECK_AND_ASSERT_MES(r, false, "Failed to initialize miner instance");

    const std::string validator_keys = command_line::get_arg(vm, arg_pos_validator_keys);
    if (!validator_keys.empty())
    {
      CHECK_AND_ASSERT_MES(m_blockchain_storage.with_pos([](const pos_chain &p) { return p.enabled(); }), false, "--pos-validator-keys: this network has no validator proof of stake");
      CHECK_AND_ASSERT_MES(m_pos_validator->init(validator_keys), false, "Failed to initialize the validator keys");
      CHECK_AND_ASSERT_MES(m_pos_validator->start(), false, "Failed to start the validator duties");
    }

    return load_state_data();
  }
  //-----------------------------------------------------------------------------------------------
  bool core::set_genesis_block(const block& b)
  {
    return m_blockchain_storage.reset_and_set_genesis_block(b);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::load_state_data()
  {
    // may be some code later
    return true;
  }
  //-----------------------------------------------------------------------------------------------
    bool core::deinit()
  {
    m_pos_validator->stop();
    m_miner.stop();
    m_mempool.deinit();
    m_blockchain_storage.deinit();
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_incoming_tx_pre(const blobdata& tx_blob, tx_verification_context& tvc, cryptonote::transaction &tx, crypto::hash &tx_hash, bool keeped_by_block)
  {
    tvc = {};

    if(tx_blob.size() > get_max_tx_size() || (!keeped_by_block && tx_blob.size() > CRYPTONOTE_MAX_RELAYED_TX_SIZE))
    {
      LOG_PRINT_L1("WRONG TRANSACTION BLOB, too big size " << tx_blob.size() << ", rejected");
      tvc.m_verifivation_failed = true;
      tvc.m_too_big = true;
      return false;
    }

    tx_hash = crypto::null_hash;

    if(!parse_unexpanded_tx_from_blob(tx_blob, tx, tx_hash))
    {
      LOG_PRINT_L1("WRONG TRANSACTION BLOB, Failed to parse, rejected");
      tvc.m_verifivation_failed = true;
      return false;
    }
    //std::cout << "!"<< tx.vin.size() << std::endl;

    bad_semantics_txes_lock.lock();
    for (int idx = 0; idx < 2; ++idx)
    {
      if (bad_semantics_txes[idx].find(tx_hash) != bad_semantics_txes[idx].end())
      {
        bad_semantics_txes_lock.unlock();
        LOG_PRINT_L1("Transaction already seen with bad semantics, rejected");
        tvc.m_verifivation_failed = true;
        return false;
      }
    }
    bad_semantics_txes_lock.unlock();

    uint8_t version = m_blockchain_storage.get_current_hard_fork_version();
    const size_t max_tx_version = version == 1 ? 1 : 2;
    if (tx.version == 0 || tx.version > max_tx_version)
    {
      // v2 is the latest one we know
      tvc.m_verifivation_failed = true;
      return false;
    }

    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_incoming_tx_post(tx_verification_context& tvc, cryptonote::transaction &tx, const crypto::hash &tx_hash, bool keeped_by_block)
  {
    if (!expand_transaction_1(tx, false))
    {
      LOG_PRINT_L1("WRONG TRANSACTION BLOB, Failed to expand tx " << tx_hash << ", rejected");
      tvc.m_verifivation_failed = true;
      return false;
    }

    if(!check_tx_syntax(tx))
    {
      LOG_PRINT_L1("WRONG TRANSACTION BLOB, Failed to check tx " << tx_hash << " syntax, rejected");
      tvc.m_verifivation_failed = true;
      return false;
    }

    // (one that comes with a block: handle_incoming_tx_accumulated_batch(), which can know that the block is a good one)
    if (!keeped_by_block && !check_tx_semantic(tx, keeped_by_block))
    {
      set_semantics_failed(tx_hash);
      tvc.m_verifivation_failed = true;
      return false;
    }

    return true;
  }
  //-----------------------------------------------------------------------------------------------
  void core::set_semantics_failed(const crypto::hash &tx_hash)
  {
    LOG_PRINT_L1("WRONG TRANSACTION BLOB, Failed to check tx " << tx_hash << " semantic, rejected");
    bad_semantics_txes_lock.lock();
    bad_semantics_txes[0].insert(tx_hash);
    if (bad_semantics_txes[0].size() >= BAD_SEMANTICS_TXES_MAX_SIZE)
    {
      std::swap(bad_semantics_txes[0], bad_semantics_txes[1]);
      bad_semantics_txes[0].clear();
    }
    bad_semantics_txes_lock.unlock();
  }
  //-----------------------------------------------------------------------------------------------
  static bool is_canonical_bulletproof_layout(const std::vector<rct::Bulletproof> &proofs)
  {
    if (proofs.size() != 1)
      return false;
    const size_t sz = proofs[0].V.size();
    if (sz == 0 || sz > BULLETPROOF_MAX_OUTPUTS)
      return false;
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  static bool is_canonical_bulletproof_plus_layout(const std::vector<rct::BulletproofPlus> &proofs)
  {
    if (proofs.size() != 1)
      return false;
    const size_t sz = proofs[0].V.size();
    if (sz == 0 || sz > BULLETPROOF_PLUS_MAX_OUTPUTS)
      return false;
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_incoming_tx_accumulated_batch(std::vector<tx_verification_batch_info> &tx_info, bool keeped_by_block)
  {
    bool ret = true;
    if (keeped_by_block && get_blockchain_storage().is_within_compiled_block_hash_area())
    {
      MTRACE("Skipping semantics check for tx kept by block in embedded hash area");
      return true;
    }

    std::vector<const rct::rctSig*> rvv;
    for (size_t n = 0; n < tx_info.size(); ++n)
    {
      // (those that do not come with a block have been through it: handle_incoming_tx_post())
      if (keeped_by_block && !check_tx_semantic(*tx_info[n].tx, keeped_by_block))
      {
        set_semantics_failed(tx_info[n].tx_hash);
        tx_info[n].tvc.m_verifivation_failed = true;
        tx_info[n].result = false;
        continue;
      }

      // nearly all of the work is still to come
      if (!keeped_by_block && !m_mempool.check_before_proofs(*tx_info[n].tx, tx_info[n].tx_hash, tx_info[n].tvc))
      {
        tx_info[n].result = false;
        continue;
      }

      if (tx_info[n].tx->version < 2)
        continue;
      const rct::rctSig &rv = tx_info[n].tx->rct_signatures;
      switch (rv.type) {
        case rct::RCTTypeNull:
          // coinbase should not come here, so we reject for all other types
          MERROR_VER("Unexpected Null rctSig type");
          set_semantics_failed(tx_info[n].tx_hash);
          tx_info[n].tvc.m_verifivation_failed = true;
          tx_info[n].result = false;
          break;
        case rct::RCTTypeSimple:
          if (!rct::verRctSemanticsSimple(rv))
          {
            MERROR_VER("rct signature semantics check failed");
            set_semantics_failed(tx_info[n].tx_hash);
            tx_info[n].tvc.m_verifivation_failed = true;
            tx_info[n].result = false;
            break;
          }
          break;
        case rct::RCTTypeFull:
          if (!rct::verRct(rv, true))
          {
            MERROR_VER("rct signature semantics check failed");
            set_semantics_failed(tx_info[n].tx_hash);
            tx_info[n].tvc.m_verifivation_failed = true;
            tx_info[n].result = false;
            break;
          }
          break;
        case rct::RCTTypeBulletproof:
          if (!is_canonical_bulletproof_layout(rv.p.bulletproofs))
          {
            MERROR_VER("Bulletproof does not have canonical form");
            set_semantics_failed(tx_info[n].tx_hash);
            tx_info[n].tvc.m_verifivation_failed = true;
            tx_info[n].result = false;
            break;
          }
          rvv.push_back(&rv); // delayed batch verification
          break;
        case rct::RCTTypeTax:
          if (!is_canonical_bulletproof_plus_layout(rv.p.bulletproofs_plus))
          {
            MERROR_VER("Bulletproof+ does not have canonical form");
            set_semantics_failed(tx_info[n].tx_hash);
            tx_info[n].tvc.m_verifivation_failed = true;
            tx_info[n].result = false;
            break;
          }
          rvv.push_back(&rv); // delayed batch verification
          break;
        default:
          MERROR_VER("Unknown rct type: " << rv.type);
          set_semantics_failed(tx_info[n].tx_hash);
          tx_info[n].tvc.m_verifivation_failed = true;
          tx_info[n].result = false;
          break;
      }
    }

    // The range proofs as one, and at the same time the ring signatures of each: these two are nearly all of the work. What is
    // found about the ring signatures is noted for add_new_tx().
    tools::threadpool &tpool = tools::threadpool::getInstanceForProofs();
    bool range_proofs_hold = true;
    {
      std::vector<const transaction*> good_txs;
      for (const tx_verification_batch_info &info: tx_info)
        if (info.result)
          good_txs.push_back(info.tx);
      tools::threadpool::waiter waiter(tpool);
      if (!rvv.empty())
        tpool.submit(&waiter, [&rvv, &range_proofs_hold] { range_proofs_hold = rct::verRctSemanticsSimple(rvv); });
      m_blockchain_storage.check_tax_proofs_ahead(good_txs, keeped_by_block, tpool);
      if (!waiter.wait())
        range_proofs_hold = false;
    }
    if (!range_proofs_hold)
    {
      LOG_PRINT_L1("One transaction among this group has bad semantics, verifying one at a time");
      ret = false;
      const bool assumed_bad = rvv.size() == 1; // if there's only one tx, it must be the bad one
      std::vector<size_t> to_check;
      for (size_t n = 0; n < tx_info.size(); ++n)
        if (tx_info[n].result && (tx_info[n].tx->rct_signatures.type == rct::RCTTypeBulletproof || tx_info[n].tx->rct_signatures.type == rct::RCTTypeTax))
          to_check.push_back(n);
      std::vector<char> holds(to_check.size(), 0);
      if (!assumed_bad)
      {
        tools::threadpool::waiter waiter(tpool);
        for (size_t i = 0; i < to_check.size(); ++i)
          tpool.submit(&waiter, [&, i] { holds[i] = rct::verRctSemanticsSimple(tx_info[to_check[i]].tx->rct_signatures); });
        waiter.wait(); // (one whose job has failed does not hold)
      }
      for (size_t i = 0; i < to_check.size(); ++i)
      {
        if (holds[i])
          continue;
        tx_verification_batch_info &info = tx_info[to_check[i]];
        set_semantics_failed(info.tx_hash);
        info.tvc.m_verifivation_failed = true;
        info.result = false;
      }
    }

    return ret;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_incoming_txs(const std::vector<blobdata>& tx_blobs, std::vector<tx_verification_context>& tvc, bool keeped_by_block, bool relayed, bool do_not_relay)
  {
    return handle_incoming_txs(tx_blobs, tvc, keeped_by_block, relayed, do_not_relay, NULL, NULL);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_block_txs(const block &b, const std::vector<blobdata> &tx_blobs, std::vector<tx_verification_context> &tvc, std::vector<crypto::hash> &brought)
  {
    return handle_incoming_txs(tx_blobs, tvc, true, true, false, &b, &brought);
  }
  //-----------------------------------------------------------------------------------------------
  void core::settle_block_txs(const crypto::hash &id, const std::vector<crypto::hash> &brought)
  {
    if (brought.empty())
      return;
    m_blockchain_storage.settle_block_txs(id, brought);
    try
    {
      // Those that only the users of this node knew of are public from now on if the block stands beside the
      // chain. If it was not taken they stay what they were: other nodes forget such a block's transactions,
      // so nobody is to see that this one has them.
      int where;
      if (!have_block(id, &where) || where != HAVE_BLOCK_ALT_CHAIN)
        return;
      for (const crypto::hash &tx_id: brought)
      {
        blobdata tx_blob;
        if (!m_mempool.have_broadcasted_tx(tx_id) && m_mempool.get_transaction(tx_id, tx_blob))
          on_transaction_relayed(tx_blob, true);
      }
    }
    catch (const std::exception &e)
    {
      MERROR("Failed to see to the transactions of this node's users that came with block " << id << ": " << e.what());
    }
  }
  //-----------------------------------------------------------------------------------------------
  bool core::check_block_maker(const block &b, const crypto::hash &id, const std::vector<blobdata> &txs, block_verification_context &bvc)
  {
    TRY_ENTRY();
    try
    {
      return m_blockchain_storage.check_block_maker(b, id, txs, bvc);
    }
    catch (...)
    {
      bvc = {};
      bvc.m_node_failed = true;
      bvc.m_state_lost = m_blockchain_storage.state_is_lost();
      throw;
    }
    CATCH_ENTRY_L0("core::check_block_maker()", false);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::is_old_news(const incoming_tx &tx) const
  {
    // (see had_incoming_tx(): one that came from a peer matters if no peer knew of it until now)
    return (tx.relayed ? m_mempool.have_broadcasted_tx(tx.event.hash) : m_mempool.have_tx(tx.event.hash)) || m_blockchain_storage.have_tx(tx.event.hash);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::had_incoming_tx(incoming_tx &tx, bool keeped_by_block, std::vector<crypto::hash> *brought)
  {
    const crypto::hash &id = tx.event.hash;
    if (m_mempool.have_tx(id))
    {
      LOG_PRINT_L2("tx " << id << "already have transaction in tx_pool");
      // (One that a user of this node has sent, and that no peer knew of until now, is passed on like a new one.
      // If it has come with a block, it is only public if the block is taken: see settle_block_txs().)
      if (keeped_by_block)
      {
        if (brought && !m_mempool.have_broadcasted_tx(id))
          brought->push_back(id);
      }
      else if (tx.relayed)
      {
        std::vector<bool> just_broadcasted;
        if (m_mempool.came_from_peer(id, just_broadcasted))
          tx.tvc.m_should_be_relayed = true;
        notify_txpool_event({std::addressof(tx.blob), 1}, {std::addressof(id), 1}, {std::addressof(tx.event.tx), 1}, just_broadcasted);
      }
      return true;
    }
    if (m_blockchain_storage.have_tx(id))
    {
      LOG_PRINT_L2("tx " << id << " already have transaction in blockchain");
      return true;
    }
    return false;
  }
  //-----------------------------------------------------------------------------------------------
  void core::add_incoming_txs(const std::vector<incoming_tx*> &txs, bool keeped_by_block, uint8_t version, std::vector<crypto::hash> *brought)
  {
    std::vector<incoming_tx*> fresh;
    std::vector<std::pair<incoming_tx*, incoming_tx*>> twice;   // one that came a second time at the same time (from a user of this node and from a peer), and the first
    std::unordered_map<crypto::hash, incoming_tx*> seen;
    std::vector<tx_verification_batch_info> tx_info;
    for (incoming_tx *tx: txs)
    {
      if (had_incoming_tx(*tx, keeped_by_block, brought))
      {
        tx->event.res = false; // not new to this node: published before, or not published at all
        continue;
      }
      const auto first = seen.emplace(tx->event.hash, tx);
      if (!first.second)
      {
        twice.emplace_back(tx, first.first->second);
        continue;
      }
      fresh.push_back(tx);
      tx_info.push_back({&tx->event.tx, tx->event.hash, tx->tvc, tx->event.res});
    }
    if (!tx_info.empty())
      handle_incoming_tx_accumulated_batch(tx_info, keeped_by_block);

    for (incoming_tx *tx: fresh)
    {
      const crypto::hash &id = tx->event.hash;
      if (!tx->event.res)
      {
        tx->ok = false;
        continue;
      }

      tx->event.blob_size = tx->blob.size();
      tx->event.weight = get_transaction_weight(tx->event.tx, tx->blob.size());
      tx->ok = add_new_tx(tx->event.tx, id, tx->blob, tx->event.weight, tx->tvc, keeped_by_block, tx->relayed, tx->do_not_relay, version);
      if(tx->tvc.m_verifivation_failed)
      {MERROR_VER("Transaction verification failed: " << id);}
      else if(tx->tvc.m_verifivation_impossible)
      {MERROR_VER("Transaction verification impossible: " << id);}

      if(tx->tvc.m_added_to_pool)
      {
        MDEBUG("tx added: " << id);
        if (brought)
          brought->push_back(id);
      }
      else
        tx->event.res = false;
    }

    for (const auto &t: twice)
    {
      if (!had_incoming_tx(*t.first, keeped_by_block, brought))
      {
        // what was found about the first holds for this one
        t.first->tvc = t.second->tvc;
        t.first->ok = t.second->ok;
      }
      t.first->event.res = false;
    }

    // Rapd has no relay methods: txs submitted locally for relay are published once relayed
    if (!m_zmq_pub)
      return;
    std::vector<txpool_event> events;
    for (incoming_tx *tx: fresh)
      if (tx->event.res && (keeped_by_block || tx->relayed || tx->do_not_relay))
        events.push_back(std::move(tx->event));
    if (!events.empty())
      m_zmq_pub(std::move(events));
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_incoming_txs(const std::vector<blobdata>& tx_blobs, std::vector<tx_verification_context>& tvc, bool keeped_by_block, bool relayed, bool do_not_relay, const block *b, std::vector<crypto::hash> *brought)
  {
    TRY_ENTRY();

    tvc.resize(tx_blobs.size());
    std::vector<incoming_tx> txs;
    txs.reserve(tx_blobs.size());
    for (size_t i = 0; i < tx_blobs.size(); ++i)
      txs.push_back({tx_blobs[i], tvc[i], relayed, do_not_relay, {}, true});

    // For those with nothing against them so far, in several threads if there are several. (A job takes no lock of the pool or
    // the chain: whoever waits for the pool of threads runs such a job too, and can hold some of these locks.)
    const auto for_all_good = [&txs](const char *what, const std::function<bool(incoming_tx&)> &f) {
      const auto run = [what, &f](incoming_tx &tx) {
        try
        {
          tx.event.res = f(tx);
        }
        catch (const std::exception &e)
        {
          MERROR_VER("Exception in " << what << ": " << e.what());
          tx.tvc.m_verifivation_failed = true;
          tx.event.res = false;
        }
        if (!tx.event.res)
          tx.ok = false;
      };
      if (txs.size() == 1)
      {
        if (txs[0].event.res)
          run(txs[0]);
        return true;
      }
      tools::threadpool& tpool = tools::threadpool::getInstanceForCompute();
      tools::threadpool::waiter waiter(tpool);
      for (incoming_tx &tx: txs)
        if (tx.event.res)
          tpool.submit(&waiter, [&run, &tx] { run(tx); });
      return waiter.wait();
    };

    for (incoming_tx &tx: txs)
      tx.event.res = true;
    if (!for_all_good("handle_incoming_tx_pre", [&](incoming_tx &tx) { return handle_incoming_tx_pre(tx.blob, tx.tvc, tx.event.tx, tx.event.hash, keeped_by_block); }))
      return false;

    // those that the block names and that have not come yet
    if (b)
    {
      std::unordered_set<crypto::hash> expected(b->tx_hashes.begin(), b->tx_hashes.end());
      for (incoming_tx &tx: txs)
      {
        if (!tx.event.res || expected.erase(tx.event.hash))
          continue;
        MERROR_VER("tx " << tx.event.hash << " came with a block that does not name it, or came twice");
        tx.tvc.m_verifivation_failed = true;
        tx.tvc.m_not_in_block = true;
        tx.event.res = false;
        tx.ok = false;
      }
    }

    // Most that peers send are known already, or another peer has sent it just before and it is being checked: each passes on
    // what is new to it.
    struct peer_txs_in_hand
    {
      core &c;
      std::vector<crypto::hash> ids;
      bool add(const crypto::hash &id)
      {
        CRITICAL_REGION_LOCAL(c.m_waiting_txs_lock);
        ids.reserve(ids.size() + 1);
        if (!c.m_peer_txs_in_hand.insert(id).second)
          return false;
        ids.push_back(id);
        return true;
      }
      ~peer_txs_in_hand()
      {
        CRITICAL_REGION_LOCAL(c.m_waiting_txs_lock);
        for (const crypto::hash &id: ids)
          c.m_peer_txs_in_hand.erase(id);
      }
    } in_hand{*this, {}};
    if (!keeped_by_block)
      for (incoming_tx &tx: txs)
        if (tx.event.res && ((tx.relayed && !in_hand.add(tx.event.hash)) || is_old_news(tx)))
          tx.event.res = false;

    if (!for_all_good("handle_incoming_tx_post", [&](incoming_tx &tx) { return handle_incoming_tx_post(tx.tvc, tx.event.tx, tx.event.hash, keeped_by_block); }))
      return false;

    waiting_txs mine{{}, false, false};
    for (incoming_tx &tx: txs)
      if (tx.event.res)
        mine.txs.push_back(&tx);

    if (keeped_by_block)
    {
      CRITICAL_REGION_LOCAL(m_incoming_tx_lock);
      // (a block beside the chain can be one of another version than the next one of the chain)
      add_incoming_txs(mine.txs, true, b ? b->major_version : m_blockchain_storage.get_current_hard_fork_version(), brought);
    }
    else if (!mine.txs.empty())
    {
      const epee::scope_guard leave([&]() {
        CRITICAL_REGION_LOCAL(m_waiting_txs_lock);
        m_waiting_txs.erase(std::remove(m_waiting_txs.begin(), m_waiting_txs.end(), &mine), m_waiting_txs.end());
      });
      {
        CRITICAL_REGION_LOCAL(m_waiting_txs_lock);
        m_waiting_txs.push_back(&mine);
      }
      CRITICAL_REGION_LOCAL1(m_incoming_tx_lock);
      if (!mine.done)
      {
        // This thread sees to its own ones and to those of all threads that wait for the lock now. They find them done when
        // they get it.
        std::vector<waiting_txs*> all;
        {
          CRITICAL_REGION_LOCAL(m_waiting_txs_lock);
          all.swap(m_waiting_txs);
        }
        for (waiting_txs *w: all)
          w->done = w->failed = true;
        std::vector<incoming_tx*> all_txs;
        for (const waiting_txs *w: all)
          all_txs.insert(all_txs.end(), w->txs.begin(), w->txs.end());
        add_incoming_txs(all_txs, false, m_blockchain_storage.get_current_hard_fork_version(), NULL);
        for (waiting_txs *w: all)
          w->failed = false;
      }
      if (mine.failed)
        return false;
    }

    return std::all_of(txs.begin(), txs.end(), [](const incoming_tx &tx) { return tx.ok; });
    CATCH_ENTRY_L0("core::handle_incoming_txs()", false);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_incoming_tx(const blobdata& tx_blob, tx_verification_context& tvc, bool keeped_by_block, bool relayed, bool do_not_relay)
  {
    std::vector<cryptonote::blobdata> tx_blobs;
    tx_blobs.push_back(tx_blob);
    std::vector<tx_verification_context> tvcv(1);
    bool r = handle_incoming_txs(tx_blobs, tvcv, keeped_by_block, relayed, do_not_relay);
    tvc = tvcv[0];
    return r;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::check_tx_semantic(const transaction& tx, bool keeped_by_block) const
  {
    if(!tx.vin.size())
    {
      MERROR_VER("tx with empty inputs, rejected for tx id= " << get_transaction_hash(tx));
      return false;
    }

    if(!check_inputs_types_supported(tx))
    {
      MERROR_VER("unsupported input types for tx id= " << get_transaction_hash(tx));
      return false;
    }

    if(!check_outs_valid(tx))
    {
      MERROR_VER("tx with invalid outputs, rejected for tx id= " << get_transaction_hash(tx));
      return false;
    }
    if (tx.version > 1)
    {
      if (tx.rct_signatures.outPk.size() != tx.vout.size())
      {
        MERROR_VER("tx with mismatched vout/outPk count, rejected for tx id= " << get_transaction_hash(tx));
        return false;
      }
    }

    if(!check_money_overflow(tx))
    {
      MERROR_VER("tx has money overflow, rejected for tx id= " << get_transaction_hash(tx));
      return false;
    }

    if (tx.version == 1)
    {
      uint64_t amount_in = 0;
      get_inputs_money_amount(tx, amount_in);
      uint64_t amount_out = get_outs_money_amount(tx);

      if(amount_in <= amount_out)
      {
        MERROR_VER("tx with wrong amounts: ins " << amount_in << ", outs " << amount_out << ", rejected for tx id= " << get_transaction_hash(tx));
        return false;
      }
    }
    // for version > 1, ringct signatures check verifies amounts match

    if(!keeped_by_block && get_transaction_weight(tx) >= m_blockchain_storage.get_current_cumulative_block_weight_limit() - CRYPTONOTE_COINBASE_BLOB_RESERVED_SIZE)
    {
      MERROR_VER("tx is too large " << get_transaction_weight(tx) << ", expected not bigger than " << m_blockchain_storage.get_current_cumulative_block_weight_limit() - CRYPTONOTE_COINBASE_BLOB_RESERVED_SIZE);
      return false;
    }

    //check if tx use different key images
    if(!check_tx_inputs_keyimages_diff(tx))
    {
      MERROR_VER("tx uses a single key image more than once");
      return false;
    }

    if (!check_tx_inputs_ring_members_diff(tx))
    {
      MERROR_VER("tx uses duplicate ring members");
      return false;
    }

    if (!check_tx_inputs_keyimages_domain(tx))
    {
      MERROR_VER("tx uses key image not in the valid domain");
      return false;
    }

    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::is_key_image_spent(const crypto::key_image &key_image) const
  {
    return m_blockchain_storage.have_tx_keyimg_as_spent(key_image);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::are_key_images_spent(const std::vector<crypto::key_image>& key_im, std::vector<bool> &spent) const
  {
    spent = m_blockchain_storage.have_tx_keyimges_as_spent(epee::to_span(key_im));
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  size_t core::get_block_sync_size(uint64_t height, const uint64_t max_average_of_blocksize_in_queue) const
  {
    size_t res = 0;
    if (block_sync_size > 0)
      res = block_sync_size;
    else
    {
      size_t number_of_blocks = BLOCKS_MAX_WINDOW;
      std::vector<size_t> last_n_blocks_weights;
      m_blockchain_storage.get_last_n_blocks_weights(last_n_blocks_weights, number_of_blocks);
      uint64_t max_weight = *std::max_element(last_n_blocks_weights.begin(), last_n_blocks_weights.end());
      MINFO("Max block size seen within the last " << number_of_blocks
             << " blocks is " << max_weight
             << " bytes and the max average blocksize in the queue is " << max_average_of_blocksize_in_queue << " bytes");
      uint64_t projected_blocksize = std::max(max_average_of_blocksize_in_queue, max_weight);
      uint64_t blocks_huge_threshold = (batch_max_weight / 2);
      if ((projected_blocksize * BLOCKS_MAX_WINDOW) < batch_max_weight)
      {
        res = BLOCKS_MAX_WINDOW;
        MINFO("blocks are tiny, " << projected_blocksize << " bytes, sync " << res << " blocks in next batch");
      }
      else if (projected_blocksize >= blocks_huge_threshold)
      {
        res = 1;
        MINFO("blocks are projected to surpass 50% of " << batch_max_weight << " bytes, syncing just a single block in next batch");
      }
      else
      {
        res = batch_max_weight / projected_blocksize;
        MINFO("projected blocksize is " << projected_blocksize << " bytes, sync " << res << " blocks in next batch");
      }
    }
    return res;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::are_key_images_spent_in_pool(const std::vector<crypto::key_image>& key_im, std::vector<bool> &spent, bool include_sensitive_data) const
  {
    spent.clear();

    return m_mempool.check_for_key_images(key_im, spent, include_sensitive_data);
  }
  //-----------------------------------------------------------------------------------------------
  std::pair<boost::multiprecision::uint128_t, boost::multiprecision::uint128_t> core::get_coinbase_tx_sum(const uint64_t start_offset, const size_t count)
  {
    boost::multiprecision::uint128_t total_coinbase_amount = 0;
    boost::multiprecision::uint128_t total_fee_amount = 0;
    if (count)
    {
      const uint64_t end = start_offset + count - 1;
      m_blockchain_storage.for_blocks_range(start_offset, end,
        [this, &total_coinbase_amount, &total_fee_amount](uint64_t, const crypto::hash& hash, const block& b){
      uint64_t coinbase_amount = get_outs_money_amount(b.miner_tx);
      uint64_t tx_fee_amount = 0;
      // read the blobs directly: looking them up through the blockchain from inside the
      // block range iteration can deadlock against block sync during an LMDB resize
      for (const auto& tx_hash : b.tx_hashes)
      {
        blobdata tx_blob;
        CHECK_AND_ASSERT_THROW_MES(m_blockchain_storage.get_db().get_pruned_tx_blob(tx_hash, tx_blob), "Transaction not found: " << tx_hash);
        transaction tx;
        CHECK_AND_ASSERT_THROW_MES(parse_and_validate_tx_base_from_blob(tx_blob, tx), "Invalid transaction: " << tx_hash);
        tx_fee_amount += get_tx_fee(tx);
      }
      
      total_coinbase_amount += coinbase_amount;
      total_fee_amount += tx_fee_amount;
      return true;
      });
    }

    // the proposer of a heavy proof of stake block gets less than its fees, so blocks can take coins out of the chain
    boost::multiprecision::uint128_t emission_amount = 0;
    if (total_coinbase_amount > total_fee_amount)
      emission_amount = total_coinbase_amount - total_fee_amount;
    return std::pair<boost::multiprecision::uint128_t, boost::multiprecision::uint128_t>(emission_amount, total_fee_amount);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::check_tx_inputs_keyimages_diff(const transaction& tx) const
  {
    std::unordered_set<crypto::key_image> ki;
    for(const auto& in: tx.vin)
    {
      CHECKED_GET_SPECIFIC_VARIANT(in, const txin_to_key, tokey_in, false);
      if(!ki.insert(tokey_in.k_image).second)
        return false;
    }
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::check_tx_inputs_ring_members_diff(const transaction& tx) const
  {
    const uint8_t version = m_blockchain_storage.get_current_hard_fork_version();
    if (version >= 6)
    {
      for(const auto& in: tx.vin)
      {
        CHECKED_GET_SPECIFIC_VARIANT(in, const txin_to_key, tokey_in, false);
        for (size_t n = 1; n < tokey_in.key_offsets.size(); ++n)
          if (tokey_in.key_offsets[n] == 0)
            return false;
      }
    }
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::check_tx_inputs_keyimages_domain(const transaction& tx) const
  {
    std::unordered_set<crypto::key_image> ki;
    for(const auto& in: tx.vin)
    {
      CHECKED_GET_SPECIFIC_VARIANT(in, const txin_to_key, tokey_in, false);
      if (!(rct::scalarmultKey(rct::ki2rct(tokey_in.k_image), rct::curveOrder()) == rct::identity()))
        return false;
    }
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::add_new_tx(transaction& tx, tx_verification_context& tvc, bool keeped_by_block, bool relayed, bool do_not_relay)
  {
    crypto::hash tx_hash = get_transaction_hash(tx);
    blobdata bl;
    t_serializable_object_to_blob(tx, bl);
    size_t tx_weight = get_transaction_weight(tx, bl.size());
    return add_new_tx(tx, tx_hash, bl, tx_weight, tvc, keeped_by_block, relayed, do_not_relay, m_blockchain_storage.get_current_hard_fork_version());
  }
  //-----------------------------------------------------------------------------------------------
  size_t core::get_blockchain_total_transactions() const
  {
    return m_blockchain_storage.get_total_transactions();
  }
  //-----------------------------------------------------------------------------------------------
  bool core::add_new_tx(transaction& tx, const crypto::hash& tx_hash, const cryptonote::blobdata &blob, size_t tx_weight, tx_verification_context& tvc, bool keeped_by_block, bool relayed, bool do_not_relay, uint8_t version)
  {
    if (keeped_by_block)
      get_blockchain_storage().on_new_tx_from_block(tx);

    if(m_mempool.have_tx(tx_hash))
    {
      LOG_PRINT_L2("tx " << tx_hash << "already have transaction in tx_pool");
      return true;
    }

    if(m_blockchain_storage.have_tx(tx_hash))
    {
      LOG_PRINT_L2("tx " << tx_hash << " already have transaction in blockchain");
      return true;
    }

    return m_mempool.add_tx(tx, tx_hash, blob, tx_weight, tvc, keeped_by_block, relayed, do_not_relay, version);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::relay_txpool_transactions()
  {
    // we attempt to relay txes that should be relayed, but were not
    std::vector<std::pair<crypto::hash, cryptonote::blobdata>> txs;
    if (m_mempool.get_relayable_transactions(txs) && !txs.empty())
    {
      cryptonote_connection_context fake_context = AUTO_VAL_INIT(fake_context);
      tx_verification_context tvc = AUTO_VAL_INIT(tvc);
      NOTIFY_NEW_TRANSACTIONS::request r;
      for (auto it = txs.begin(); it != txs.end(); ++it)
      {
        r.txs.push_back(it->second);
      }
      if (get_protocol()->relay_transactions(r, fake_context))
      {
        std::vector<bool> just_broadcasted{}; // published by on_transaction_relayed, which knows as well where they went
        m_mempool.set_relayed(txs, just_broadcasted, false);
      }
    }
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::notify_txpool_event(const epee::span<const cryptonote::blobdata> tx_blobs, epee::span<const crypto::hash> tx_hashes, epee::span<const cryptonote::transaction> txs, const std::vector<bool> &just_broadcasted) const
  {
    if (!m_zmq_pub)
      return true;

    if (tx_blobs.size() != tx_hashes.size() || tx_blobs.size() != txs.size() || tx_blobs.size() != just_broadcasted.size())
      return false;

    /* Publish txs via ZMQ that are "just broadcasted" by the daemon. This is
       done here in addition to `handle_incoming_txs` in order to guarantee txs
       are pub'd via ZMQ when we know the daemon has/will broadcast to other
       nodes & *after* the tx is visible in the pool. This should get called
       when the user submits a tx to a daemon in the "fluff" epoch relaying txs
       via a public network. */
    if (std::count(just_broadcasted.begin(), just_broadcasted.end(), true) == 0)
      return true;

    std::vector<txpool_event> results{};
    results.resize(tx_blobs.size());
    for (std::size_t i = 0; i < results.size(); ++i)
    {
      results[i].tx = std::move(txs[i]);
      results[i].hash = std::move(tx_hashes[i]);
      results[i].blob_size = tx_blobs[i].size();
      results[i].weight = get_transaction_weight(results[i].tx, results[i].blob_size);
      results[i].res = just_broadcasted[i];
    }

    m_zmq_pub(std::move(results));

    return true;
  }
  //-----------------------------------------------------------------------------------------------
  void core::on_transaction_relayed(const cryptonote::blobdata& tx_blob, bool public_zone)
  {
    std::vector<std::pair<crypto::hash, cryptonote::blobdata>> txs;
    cryptonote::transaction tx;
    crypto::hash tx_hash;
    if (!parse_unexpanded_tx_from_blob(tx_blob, tx, tx_hash))
    {
      LOG_ERROR("Failed to parse relayed transaction");
      return;
    }
    txs.push_back(std::make_pair(tx_hash, tx_blob));

    std::vector<bool> just_broadcasted{};
    just_broadcasted.reserve(txs.size());

    // (this tells of a tx only once that it was not broadcasted before, so a duplicate isn't pub'd via zmq)
    m_mempool.set_relayed(txs, just_broadcasted, public_zone);
    if (std::find(just_broadcasted.begin(), just_broadcasted.end(), true) == just_broadcasted.end())
      return;

    // the listener is set and called with this lock held
    CRITICAL_REGION_LOCAL(m_incoming_tx_lock);
    if (!m_zmq_pub)
      return;
    // (it is told of the whole transaction, with the commitments of its range proof)
    if (!expand_transaction_1(tx, false))
    {
      LOG_ERROR("Failed to expand relayed transaction");
      return;
    }
    notify_txpool_event({std::addressof(tx_blob), 1}, {std::addressof(tx_hash), 1}, {std::addressof(tx), 1}, just_broadcasted);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_block_template(block& b, const account_public_address& adr, difficulty_type& diffic, uint64_t& height, uint64_t& expected_reward, const blobdata& ex_nonce)
  {
    return get_block_template(b, adr, diffic, height, expected_reward, ex_nonce, true);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_block_template(block& b, const account_public_address& adr, difficulty_type& diffic, uint64_t& height, uint64_t& expected_reward, const blobdata& ex_nonce, bool include_sensitive)
  {
    return m_blockchain_storage.create_block_template(b, adr, diffic, height, expected_reward, ex_nonce, include_sensitive);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::find_blockchain_supplement(const std::list<crypto::hash>& qblock_ids, NOTIFY_RESPONSE_CHAIN_ENTRY::request& resp) const
  {
    return m_blockchain_storage.find_blockchain_supplement(qblock_ids, resp);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::find_blockchain_supplement(const uint64_t req_start_block, const std::list<crypto::hash>& qblock_ids, std::vector<std::pair<std::pair<cryptonote::blobdata, crypto::hash>, std::vector<std::pair<crypto::hash, cryptonote::blobdata> > > >& blocks, uint64_t& total_height, crypto::hash& top_hash, uint64_t& start_height, bool pruned, bool get_miner_tx_hash, const bool qblock_ids_exclusive, size_t max_count) const
  {
    return m_blockchain_storage.find_blockchain_supplement(req_start_block, qblock_ids, blocks, total_height, top_hash, start_height, pruned, get_miner_tx_hash, qblock_ids_exclusive, max_count);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_outs(const COMMAND_RPC_GET_OUTPUTS_BIN::request& req, COMMAND_RPC_GET_OUTPUTS_BIN::response& res) const
  {
    return m_blockchain_storage.get_outs(req, res);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_output_distribution(uint64_t amount, uint64_t from_height, uint64_t to_height, uint64_t &start_height, std::vector<uint64_t> &distribution, uint64_t &base) const
  {
    return m_blockchain_storage.get_output_distribution(amount, from_height, to_height, start_height, distribution, base);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_tx_outputs_gindexs(const crypto::hash& tx_id, std::vector<uint64_t>& indexs) const
  {
    return m_blockchain_storage.get_tx_outputs_gindexs(tx_id, indexs);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_tx_outputs_gindexs(const crypto::hash& tx_id, size_t n_txes, std::vector<std::vector<uint64_t>>& indexs) const
  {
    return m_blockchain_storage.get_tx_outputs_gindexs(tx_id, n_txes, indexs);
  }
  //-----------------------------------------------------------------------------------------------
  void core::pause_mine()
  {
    m_miner.pause();
  }
  //-----------------------------------------------------------------------------------------------
  void core::resume_mine()
  {
    m_miner.resume();
  }
  //-----------------------------------------------------------------------------------------------
  block_complete_entry get_block_complete_entry(block& b, tx_memory_pool &pool)
  {
    const std::unordered_set<crypto::hash> tx_hashes(b.tx_hashes.cbegin(), b.tx_hashes.cend());
    CHECK_AND_ASSERT_THROW_MES(tx_hashes.size() == b.tx_hashes.size(), "Duplicate transaction hashes in block");

    block_complete_entry bce;
    bce.block = cryptonote::block_to_blob(b);
    for (const auto &tx_hash: b.tx_hashes)
    {
      cryptonote::blobdata txblob;
      CHECK_AND_ASSERT_THROW_MES(pool.get_transaction(tx_hash, txblob), "Transaction not found in pool");
      bce.txs.push_back(txblob);
    }
    return bce;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_block_found(block& b)
  {
    return handle_block_found(b, NULL);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_pos_block_made(block& b, const std::vector<blobdata>& txs)
  {
    return handle_block_found(b, &txs);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_block_found(block& b, const std::vector<blobdata>* pos_txs)
  {
    block_verification_context bvc = {};
    m_miner.pause();
    std::vector<block_complete_entry> blocks(1);
    if (pos_txs)
    {
      blocks[0].block = block_to_blob(b);
      blocks[0].txs = *pos_txs;
    }
    else try
    {
      blocks[0] = get_block_complete_entry(b, m_mempool);
    }
    catch (const std::exception &e)
    {
      m_miner.resume();
      return false;
    }
    prepare_handle_incoming_blocks(blocks);
    std::vector<crypto::hash> txs_brought;
    // Once a write has failed the database answers nothing any more in its transaction. The locks that
    // are held by now have to be given back all the same: without them the whole node stands still.
    bool handled = false;
    try
    {
      if (pos_txs)
      {
        std::vector<tx_verification_context> tvc;
        handle_block_txs(b, *pos_txs, tvc, txs_brought);
      }
      m_blockchain_storage.add_new_block(b, bvc);
      handled = true;
    }
    catch (const std::exception &e)
    {
      MERROR("Exception while a block of this node was added: " << e.what());
    }
    const bool force_sync = m_nettype != FAKECHAIN;
    const bool written = cleanup_handle_incoming_blocks(force_sync);
    // (An error in what follows changes nothing about the block: if it is on the chain, others have to hear of it.)
    uint64_t chain_height = get_block_height(b) + 1;
    try
    {
      settle_block_txs(get_block_hash(b), txs_brought);
      //anyway - update miner template
      update_miner_block_template();
      chain_height = m_blockchain_storage.get_current_blockchain_height();
    }
    catch (const std::exception &e)
    {
      MERROR("Exception after a block of this node was added: " << e.what());
    }
    m_miner.resume();

    if (!handled)
      return false;

    CHECK_AND_ASSERT_MES(!bvc.m_verifivation_failed, false, "mined block failed verification");
    CHECK_AND_ASSERT_MES(written, false, "the database could not take the mined block");
    // (a proof of stake block of this node that is valid but not the chain's top block is passed on as well)
    if(bvc.m_added_to_main_chain || bvc.m_pos_side_block)
    {
      cryptonote_connection_context exclude_context = {};
      NOTIFY_NEW_BLOCK::request arg = AUTO_VAL_INIT(arg);
      arg.current_blockchain_height = chain_height;
      std::vector<crypto::hash> missed_txs;
      std::vector<cryptonote::blobdata> txs;
      if (pos_txs)
        txs = *pos_txs;
      else
        m_blockchain_storage.get_transactions_blobs(b.tx_hashes, txs, missed_txs);
      if (bvc.m_pos_side_block)
      {
        // the transactions of a block beside the main chain are in the pool, if they are not on the main chain as well
        for (const crypto::hash &txid: missed_txs)
        {
          cryptonote::blobdata txblob;
          if (!m_mempool.get_transaction(txid, txblob))
            return false;
          txs.push_back(std::move(txblob));
        }
        missed_txs.clear();
      }
      if(missed_txs.size() &&  m_blockchain_storage.get_block_id_by_height(get_block_height(b)) != get_block_hash(b))
      {
        LOG_PRINT_L1("Block found but, seems that reorganize just happened after that, do not relay this block");
        return true;
      }
      CHECK_AND_ASSERT_MES(txs.size() == b.tx_hashes.size() && !missed_txs.size(), false, "can't find some transactions in found block:" << get_block_hash(b) << " txs.size()=" << txs.size()
        << ", b.tx_hashes.size()=" << b.tx_hashes.size() << ", missed_txs.size()" << missed_txs.size());

      block_to_blob(b, arg.b.block);
      //pack transactions
      for(auto& tx:  txs)
        arg.b.txs.push_back(tx);

      m_pprotocol->relay_block(arg, exclude_context);
    }
    return bvc.m_added_to_main_chain;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_incoming_pos_messages(const NOTIFY_POS_MESSAGES::request &arg, NOTIFY_POS_MESSAGES::request &relay)
  {
    // What no node can take is its sender's fault: a message that cannot be read, an announcement, a vote,
    // an exit or a proof that contradicts itself or carries a wrong signature. The first one ends
    // the work on the notification: a peer must not get this node to check signature after
    // signature for nothing. What depends on how this node sees the chain (a validator that it
    // does not know, an exit that is not due, a proof against a validator that has left) is
    // only not passed on.
    std::string err;
    // (first: the other messages are signed with these keys)
    for (const blobdata &blob: arg.key_announcements)
    {
      pos::key_announcement a;
      if (blob.size() > P2P_POS_MESSAGE_MAX_SIZE || !::serialization::parse_binary(blob, a))
      {
        MDEBUG("Invalid key announcement: it cannot be read");
        return false;
      }
      const pos_chain::message_result r = m_blockchain_storage.add_pos_key_announcement(a, err);
      if (r == pos_chain::message_result::accepted)
        relay.key_announcements.push_back(blob);
      else if (r == pos_chain::message_result::invalid)
      {
        MDEBUG("Invalid key announcement: " << err);
        return false;
      }
    }
    for (const blobdata &blob: arg.attestations)
    {
      pos::single_attestation vote;
      if (blob.size() > P2P_POS_MESSAGE_MAX_SIZE || !::serialization::parse_binary(blob, vote))
      {
        MDEBUG("Invalid vote: it cannot be read");
        return false;
      }
      const pos_chain::message_result r = m_blockchain_storage.add_pos_attestation(vote, err);
      if (r == pos_chain::message_result::accepted)
        relay.attestations.push_back(blob);
      else if (r == pos_chain::message_result::invalid)
      {
        MDEBUG("Invalid vote: " << err);
        return false;
      }
    }
    for (const blobdata &blob: arg.voluntary_exits)
    {
      pos::signed_voluntary_exit e;
      if (blob.size() > P2P_POS_MESSAGE_MAX_SIZE || !::serialization::parse_binary(blob, e))
      {
        MDEBUG("Invalid exit: it cannot be read");
        return false;
      }
      const pos_chain::message_result r = m_blockchain_storage.add_pos_voluntary_exit(e, err);
      if (r == pos_chain::message_result::accepted)
        relay.voluntary_exits.push_back(blob);
      else if (r == pos_chain::message_result::invalid)
      {
        MDEBUG("Invalid exit: " << err);
        return false;
      }
    }
    for (const blobdata &blob: arg.proposer_slashings)
    {
      pos::proposer_slashing ps;
      if (blob.size() > P2P_POS_MESSAGE_MAX_SIZE || !::serialization::parse_binary(blob, ps))
      {
        MDEBUG("Invalid proof of two blocks for one slot: it cannot be read");
        return false;
      }
      const pos_chain::message_result r = m_blockchain_storage.add_pos_proposer_slashing(ps, err);
      if (r == pos_chain::message_result::accepted)
        relay.proposer_slashings.push_back(blob);
      else if (r == pos_chain::message_result::invalid)
      {
        MDEBUG("Invalid proof of two blocks for one slot: " << err);
        return false;
      }
    }
    for (const blobdata &blob: arg.attester_slashings)
    {
      pos::attester_slashing as;
      if (blob.size() > P2P_POS_MESSAGE_MAX_SIZE || !::serialization::parse_binary(blob, as))
      {
        MDEBUG("Invalid proof of two votes that contradict each other: it cannot be read");
        return false;
      }
      const pos_chain::message_result r = m_blockchain_storage.add_pos_attester_slashing(as, err);
      if (r == pos_chain::message_result::accepted)
        relay.attester_slashings.push_back(blob);
      else if (r == pos_chain::message_result::invalid)
      {
        MDEBUG("Invalid proof of two votes that contradict each other: " << err);
        return false;
      }
    }
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::relay_pos_messages(NOTIFY_POS_MESSAGES::request &arg)
  {
    if (arg.empty())
      return true;
    // as many notifications as it takes: none is larger than what a node accepts
    bool r = true;
    NOTIFY_POS_MESSAGES::request part = AUTO_VAL_INIT(part);
    size_t part_size = 0;
    const auto send = [this, &part, &part_size, &r]()
    {
      if (part.empty())
        return;
      cryptonote_connection_context exclude_context = {};
      r = m_pprotocol->relay_pos_messages(part, exclude_context) && r;
      part = NOTIFY_POS_MESSAGES::request();
      part_size = 0;
    };
    const auto add = [&part, &part_size, &send](std::vector<blobdata> NOTIFY_POS_MESSAGES::request::*list, std::vector<blobdata> &blobs, size_t max_count)
    {
      for (blobdata &blob: blobs)
      {
        if (blob.size() > P2P_POS_MESSAGE_MAX_SIZE)
        {
          MWARNING("A proof of stake message of " << blob.size() << " bytes is larger than nodes accept. It is not sent.");
          continue;
        }
        if ((part_size > 0 && part_size + blob.size() > P2P_POS_NOTIFICATION_RELAY_SIZE) || (part.*list).size() >= max_count)
          send();
        part_size += blob.size();
        (part.*list).push_back(std::move(blob));
      }
      blobs.clear();
    };
    add(&NOTIFY_POS_MESSAGES::request::key_announcements, arg.key_announcements, P2P_POS_NOTIFICATION_MAX_KEYS);
    add(&NOTIFY_POS_MESSAGES::request::attestations, arg.attestations, P2P_POS_NOTIFICATION_MAX_VOTES);
    add(&NOTIFY_POS_MESSAGES::request::voluntary_exits, arg.voluntary_exits, P2P_POS_NOTIFICATION_MAX_EXITS);
    add(&NOTIFY_POS_MESSAGES::request::proposer_slashings, arg.proposer_slashings, P2P_POS_NOTIFICATION_MAX_PROOFS);
    add(&NOTIFY_POS_MESSAGES::request::attester_slashings, arg.attester_slashings, P2P_POS_NOTIFICATION_MAX_PROOFS);
    send();
    return r;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::pos_idle()
  {
    try
    {
      m_blockchain_storage.restore_state();
      if (!m_blockchain_storage.pos_started())
        return true;
      m_blockchain_storage.pos_tick();
    }
    catch (const std::exception &e)
    {
      // the database cannot be written, or not even read. The rest of the periodic work goes on
      MERROR("Proof of stake: exception in the periodic work: " << e.what());
      return true;
    }
    // two blocks of one proposer for one slot, two votes of one validator that contradict each other
    std::vector<pos::proposer_slashing> proposer_slashings;
    std::vector<pos::attester_slashing> attester_slashings;
    m_blockchain_storage.take_new_pos_proofs(proposer_slashings, attester_slashings);
    // votes that came before their block and were taken in when the block was there
    std::vector<pos::single_attestation> late_votes;
    m_blockchain_storage.take_late_pos_votes(late_votes);

    // Once per epoch the exits and proofs that still wait for a block are sent out again: a node
    // that proposes later may not have been connected when they were first passed on. A node
    // that has them already does not pass them on again.
    std::vector<pos::signed_voluntary_exit> exits;
    const uint64_t last_epoch = m_pos_pool_relay_epoch;
    const uint64_t epoch = m_blockchain_storage.with_pos([&](const pos_chain &p) -> uint64_t {
      if (!p.started())
        return last_epoch;
      const uint64_t e = p.fork_choice()->current_epoch();
      if (e != last_epoch)
      {
        std::vector<pos::attestation> attestations;
        p.get_pool(attestations, exits, proposer_slashings, attester_slashings);
      }
      return e;
    });
    m_pos_pool_relay_epoch = epoch;

    if (!late_votes.empty() || !exits.empty() || !proposer_slashings.empty() || !attester_slashings.empty())
    {
      NOTIFY_POS_MESSAGES::request arg = AUTO_VAL_INIT(arg);
      for (const pos::single_attestation &vote: late_votes)
        arg.attestations.push_back(t_serializable_object_to_blob(vote));
      for (const pos::signed_voluntary_exit &e: exits)
        arg.voluntary_exits.push_back(t_serializable_object_to_blob(e));
      for (const pos::proposer_slashing &ps: proposer_slashings)
        arg.proposer_slashings.push_back(t_serializable_object_to_blob(ps));
      for (const pos::attester_slashing &as: attester_slashings)
        arg.attester_slashings.push_back(t_serializable_object_to_blob(as));
      relay_pos_messages(arg);
    }
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::clean_up_old_blocks()
  {
    try
    {
      m_blockchain_storage.clean_up_old_blocks();
    }
    catch (const std::exception &e)
    {
      MERROR("Exception in the regular work on old blocks: " << e.what());
    }
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  void core::on_synchronized()
  {
    m_miner.on_synchronized();
  }
  //-----------------------------------------------------------------------------------------------
  void core::safesyncmode(const bool onoff)
  {
    m_blockchain_storage.safesyncmode(onoff);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::add_new_block(const block& b, block_verification_context& bvc)
  {
    return m_blockchain_storage.add_new_block(b, bvc);
  }

  //-----------------------------------------------------------------------------------------------
  bool core::prepare_handle_incoming_blocks(const std::vector<block_complete_entry> &blocks, bool vouched)
  {
    m_incoming_tx_lock.lock();
    bool success = false;
    try { success = m_blockchain_storage.prepare_handle_incoming_blocks(blocks, vouched); }
    catch (const std::exception &e) { MERROR("Failed prepare handle incoming blocks: " << e.what()); }
    catch (...) { MERROR("Failed prepare handling incoming blocks"); }
    // every Rapidly caller runs cleanup_handle_incoming_blocks afterwards, which releases the lock
    return success;
  }

  //-----------------------------------------------------------------------------------------------
  bool core::cleanup_handle_incoming_blocks(bool force_sync)
  {
    bool success = false;
    try {
      success = m_blockchain_storage.cleanup_handle_incoming_blocks(force_sync);
    }
    catch (...) {}
    m_incoming_tx_lock.unlock();
    return success;
  }

  //-----------------------------------------------------------------------------------------------
  bool core::handle_incoming_block(const blobdata& block_blob, block_verification_context& bvc, bool update_miner_blocktemplate)
  {
    TRY_ENTRY();

    // load json & DNS checkpoints every 10min/hour respectively,
    // and verify them with respect to what blocks we already have
    bvc = {};
    bvc.m_node_failed = true; // (what goes wrong until then has nothing to do with the block)
    CHECK_AND_ASSERT_MES(update_checkpoints(), false, "One or more checkpoints loaded from json or dns conflicted with existing checkpoints.");
    bvc.m_node_failed = false;

    if(block_blob.size() > get_max_block_size())
    {
      LOG_PRINT_L1("WRONG BLOCK BLOB, too big size " << block_blob.size() << ", rejected");
      bvc.m_verifivation_failed = true;
      return false;
    }

    block b = AUTO_VAL_INIT(b);
    if(!parse_and_validate_block_from_blob(block_blob, b))
    {
      LOG_PRINT_L1("Failed to parse and validate new block");
      bvc.m_verifivation_failed = true;
      return false;
    }
    try
    {
      add_new_block(b, bvc);
    }
    catch (...)
    {
      bvc = {};
      bvc.m_node_failed = true;
      bvc.m_state_lost = m_blockchain_storage.state_is_lost();
      throw;
    }
    if(update_miner_blocktemplate && bvc.m_added_to_main_chain)
       update_miner_block_template();
    return true;

    CATCH_ENTRY_L0("core::handle_incoming_block()", false);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_vouched_block(const block_complete_entry &entry, block_verification_context &bvc)
  {
    TRY_ENTRY();
    bvc = {};
    const bool pruned = !entry.proofs.empty();
    block b = AUTO_VAL_INIT(b);
    if (entry.block.size() > get_max_block_size() || !parse_and_validate_block_from_blob(entry.block, b))
    {
      LOG_PRINT_L1("Failed to parse and validate new block");
      bvc.m_verifivation_failed = true;
      return true;
    }
    if (entry.txs.size() != b.tx_hashes.size() || (pruned && entry.proofs.size() != entry.txs.size()))
    {
      LOG_PRINT_L1("Block " << get_block_hash(b) << " names " << b.tx_hashes.size() << " transaction(s), and has come with " << entry.txs.size() << " and " << entry.proofs.size() << " hash(es) of proofs");
      bvc.m_verifivation_failed = true;
      return true;
    }
    const auto txs = std::make_shared<std::vector<transaction>>(entry.txs.size());
    for (size_t i = 0; i < entry.txs.size(); ++i)
    {
      transaction &tx = (*txs)[i];
      bool good = entry.txs[i].size() <= get_max_tx_size()
          && (pruned ? parse_and_validate_tx_base_from_blob(entry.txs[i], tx, true) : parse_and_validate_tx_from_blob(entry.txs[i], tx));
      if (good && pruned)
        tx.set_prunable_hash(entry.proofs[i]);
      // (the id is all that the trusted block vouches for. What follows is that the database can take it.)
      good = good && get_transaction_hash(tx) == b.tx_hashes[i] && tx.version == 2 && !tx.vin.empty() && check_inputs_types_supported(tx)
          && tx.rct_signatures.outPk.size() == tx.vout.size();
      for (size_t n = 0; good && n < tx.vout.size(); ++n)
        good = tx.vout[n].target.type() == typeid(txout_to_key);
      if (!good)
      {
        LOG_PRINT_L1("Transaction " << i << " that has come with block " << get_block_hash(b) << " is not the one that the block names, " << b.tx_hashes[i]);
        bvc.m_verifivation_failed = true;
        return true;
      }
    }
    try
    {
      m_blockchain_storage.add_new_block(b, bvc, txs);
    }
    catch (...)
    {
      bvc = {};
      bvc.m_node_failed = true;
      bvc.m_state_lost = m_blockchain_storage.state_is_lost();
      throw;
    }
    return true;

    CATCH_ENTRY_L0("core::handle_vouched_block()", false);
  }
  //-----------------------------------------------------------------------------------------------
  // Used by the RPC server to check the size of an incoming
  // block_blob
  bool core::check_incoming_block_size(const blobdata& block_blob) const
  {
    if(block_blob.size() > get_max_block_size())
    {
      LOG_PRINT_L1("WRONG BLOCK BLOB, too big size " << block_blob.size() << ", rejected");
      return false;
    }
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  crypto::hash core::get_tail_id() const
  {
    return m_blockchain_storage.get_tail_id();
  }
  //-----------------------------------------------------------------------------------------------
  size_t core::get_pool_transactions_count(bool include_unrelayed_txes) const
  {
    return m_mempool.get_transactions_count(include_unrelayed_txes);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_claim_advice(uint64_t weight, uint64_t max_weight, uint8_t &claim) const
  {
    return m_mempool.get_claim_advice(weight, max_weight, claim);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::have_block(const crypto::hash& id, int *where) const
  {
    return m_blockchain_storage.have_block(id, where);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::have_broadcasted_tx(const crypto::hash &id) const
  {
    // (the pool first: a block can take the transaction from there onto the chain in the meantime)
    return m_mempool.have_broadcasted_tx(id) || m_blockchain_storage.have_tx(id);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::parse_tx_from_blob(transaction& tx, crypto::hash& tx_hash, const blobdata& blob) const
  {
    return parse_and_validate_tx_from_blob(blob, tx, tx_hash);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::check_tx_syntax(const transaction& tx) const
  {
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_pool_transactions_info(const std::vector<crypto::hash>& txids, std::vector<std::pair<crypto::hash, tx_memory_pool::tx_details>>& txs, bool include_sensitive_txes) const
  {
    return m_mempool.get_transactions_info(epee::to_span(txids), txs, include_sensitive_txes);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_pool_transactions(std::vector<transaction>& txs, bool include_sensitive_data) const
  {
    m_mempool.get_transactions(txs, include_sensitive_data);
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_pool_transaction_hashes(std::vector<crypto::hash>& txs, bool include_sensitive_data) const
  {
    m_mempool.get_transaction_hashes(txs, include_sensitive_data);
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_pool_info(time_t start_time, bool include_sensitive_txes, size_t max_tx_count, std::vector<std::pair<crypto::hash, tx_memory_pool::tx_details>>& added_txs, std::vector<crypto::hash>& remaining_added_txids, std::vector<crypto::hash>& removed_txs, bool& incremental) const
  {
    return m_mempool.get_pool_info(start_time, include_sensitive_txes, max_tx_count, added_txs, remaining_added_txids, removed_txs, incremental);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_pool_transaction_stats(struct txpool_stats& stats, bool include_sensitive_data) const
  {
    m_mempool.get_transaction_stats(stats, include_sensitive_data);
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  std::vector<crypto::hash> core::find_transactions(uint64_t name) const
  {
    return m_blockchain_storage.get_db().get_txids_loose(get_tx_name_template(name), 64, false);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_pool_transaction(const crypto::hash &id, cryptonote::blobdata& tx) const
  {
    return m_mempool.get_transaction(id, tx);
  }  
  //-----------------------------------------------------------------------------------------------
  bool core::pool_has_tx(const crypto::hash &id) const
  {
    return m_mempool.have_tx(id);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_pool_transactions_and_spent_keys_info(std::vector<tx_info>& tx_infos, std::vector<spent_key_image_info>& key_image_infos, bool include_sensitive_data) const
  {
    return m_mempool.get_transactions_and_spent_keys_info(tx_infos, key_image_infos, include_sensitive_data);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_pool_for_rpc(std::vector<cryptonote::rpc::tx_in_pool>& tx_infos, cryptonote::rpc::key_images_with_tx_hashes& key_image_infos) const
  {
    return m_mempool.get_pool_for_rpc(tx_infos, key_image_infos);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_short_chain_history(std::list<crypto::hash>& ids, uint64_t& current_height, const crypto::hash& also) const
  {
    return m_blockchain_storage.get_short_chain_history(ids, current_height, also);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::handle_get_objects(NOTIFY_REQUEST_GET_OBJECTS::request& arg, NOTIFY_RESPONSE_GET_OBJECTS::request& rsp, cryptonote_connection_context& context)
  {
    return m_blockchain_storage.handle_get_objects(arg, rsp);
  }
  //-----------------------------------------------------------------------------------------------
  crypto::hash core::get_block_id_by_height(uint64_t height) const
  {
    return m_blockchain_storage.get_block_id_by_height(height);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_block_by_hash(const crypto::hash &h, block &blk, bool *orphan) const
  {
    return m_blockchain_storage.get_block_by_hash(h, blk, orphan);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_block_by_hash(const crypto::hash &h, block &blk, Blockchain::block_details &details) const
  {
    // (while blocks are added, the alternative ones are ahead of what others see of the database)
    const state_lock lock(*this);
    return m_blockchain_storage.get_block_by_hash(h, blk, details);
  }
  //-----------------------------------------------------------------------------------------------
  std::string core::print_pool(bool short_format) const
  {
    return m_mempool.print_pool(short_format);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::update_miner_block_template()
  {
    m_miner.on_block_chain_update();
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  bool core::on_idle()
  {
    if(!m_starter_message_showed)
    {
      srand(time(NULL));
      std::string main_message;
      if (m_offline)
        main_message = "The daemon is running offline and will not attempt to sync to the Rapd network.";
      else
        main_message = "The daemon will start synchronizing with the network. This may take a long time to complete.";
      MGINFO_YELLOW(ENDL << "**********************************************************************" << ENDL
        << main_message << ENDL
        << ENDL
        << "You can set the level of process detailization through \"set_log <level|categories>\" command," << ENDL
        << "where <level> is between 0 (no details) and 4 (very verbose), or custom category based levels (eg, *:WARNING)." << ENDL
        << ENDL
        << "Use the \"help\" command to see the list of available commands." << ENDL
        << "Use \"help <command>\" to see a command's documentation." << ENDL
        << "**********************************************************************" << ENDL);
      m_starter_message_showed = true;
    }

    m_txpool_auto_relayer.do_call(boost::bind(&core::relay_txpool_transactions, this));
    // m_check_updates_interval.do_call(boost::bind(&core::check_updates, this));
    m_check_disk_space_interval.do_call(boost::bind(&core::check_disk_space, this));
    m_pos_idle_interval.do_call(boost::bind(&core::pos_idle, this));
    m_clean_up_interval.do_call(boost::bind(&core::clean_up_old_blocks, this));
    m_miner.on_idle();
    m_mempool.on_idle();
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  uint8_t core::get_ideal_hard_fork_version() const
  {
    return get_blockchain_storage().get_ideal_hard_fork_version();
  }
  //-----------------------------------------------------------------------------------------------
  uint8_t core::get_ideal_hard_fork_version(uint64_t height) const
  {
    return get_blockchain_storage().get_ideal_hard_fork_version(height);
  }
  //-----------------------------------------------------------------------------------------------
  uint8_t core::get_hard_fork_version(uint64_t height) const
  {
    return get_blockchain_storage().get_hard_fork_version(height);
  }
  //-----------------------------------------------------------------------------------------------
  uint64_t core::get_earliest_ideal_height_for_version(uint8_t version) const
  {
    return get_blockchain_storage().get_earliest_ideal_height_for_version(version);
  }
  //-----------------------------------------------------------------------------------------------
  /*
  bool core::check_updates()
  {
    static const char software[] = "rapidly";
#ifdef BUILD_TAG
    static const char buildtag[] = BOOST_PP_STRINGIZE(BUILD_TAG);
    static const char subdir[] = "cli"; // because it can never be simple
#else
    static const char buildtag[] = "source";
    static const char subdir[] = "source"; // because it can never be simple
#endif

    if (m_offline)
      return true;

    if (check_updates_level == UPDATES_DISABLED)
      return true;

    std::string version, hash;
    MCDEBUG("updates", "Checking for a new " << software << " version for " << buildtag);
    if (!tools::check_updates(software, buildtag, version, hash))
      return false;

    if (tools::vercmp(version.c_str(), RAPIDLY_VERSION) <= 0)
    {
      m_update_available = false;
      return true;
    }

    std::string url = tools::get_update_url(software, subdir, buildtag, version, true);
    MCLOG_CYAN(el::Level::Info, "global", "Version " << version << " of " << software << " for " << buildtag << " is available: " << url << ", SHA256 hash " << hash);
    m_update_available = true;

    if (check_updates_level == UPDATES_NOTIFY)
      return true;

    url = tools::get_update_url(software, subdir, buildtag, version, false);
    std::string filename;
    const char *slash = strrchr(url.c_str(), '/');
    if (slash)
      filename = slash + 1;
    else
      filename = std::string(software) + "-update-" + version;
    boost::filesystem::path path(epee::string_tools::get_current_module_folder());
    path /= filename;

    boost::unique_lock<boost::mutex> lock(m_update_mutex);

    if (m_update_download != 0)
    {
      MCDEBUG("updates", "Already downloading update");
      return true;
    }

    crypto::hash file_hash;
    if (!tools::sha256sum(path.string(), file_hash) || (hash != epee::string_tools::pod_to_hex(file_hash)))
    {
      MCDEBUG("updates", "We don't have that file already, downloading");
      const std::string tmppath = path.string() + ".tmp";
      if (epee::file_io_utils::is_file_exist(tmppath))
      {
        MCDEBUG("updates", "We have part of the file already, resuming download");
      }
      m_last_update_length = 0;
      m_update_download = tools::download_async(tmppath, url, [this, hash, path](const std::string &tmppath, const std::string &uri, bool success) {
        bool remove = false, good = true;
        if (success)
        {
          crypto::hash file_hash;
          if (!tools::sha256sum(tmppath, file_hash))
          {
            MCERROR("updates", "Failed to hash " << tmppath);
            remove = true;
            good = false;
          }
          else if (hash != epee::string_tools::pod_to_hex(file_hash))
          {
            MCERROR("updates", "Download from " << uri << " does not match the expected hash");
            remove = true;
            good = false;
          }
        }
        else
        {
          MCERROR("updates", "Failed to download " << uri);
          good = false;
        }
        boost::unique_lock<boost::mutex> lock(m_update_mutex);
        m_update_download = 0;
        if (success && !remove)
        {
          std::error_code e = tools::replace_file(tmppath, path.string());
          if (e)
          {
            MCERROR("updates", "Failed to rename downloaded file");
            good = false;
          }
        }
        else if (remove)
        {
          if (!boost::filesystem::remove(tmppath))
          {
            MCERROR("updates", "Failed to remove invalid downloaded file");
            good = false;
          }
        }
        if (good)
          MCLOG_CYAN(el::Level::Info, "updates", "New version downloaded to " << path.string());
      }, [this](const std::string &path, const std::string &uri, size_t length, ssize_t content_length) {
        if (length >= m_last_update_length + 1024 * 1024 * 10)
        {
          m_last_update_length = length;
          MCDEBUG("updates", "Downloaded " << length << "/" << (content_length ? std::to_string(content_length) : "unknown"));
        }
        return true;
      });
    }
    else
    {
      MCDEBUG("updates", "We already have " << path << " with expected hash");
    }

    lock.unlock();

    if (check_updates_level == UPDATES_DOWNLOAD)
      return true;

    MCERROR("updates", "Download/update not implemented yet");
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  */
  bool core::check_disk_space()
  {
    uint64_t free_space = get_free_space();
    if (free_space < 1ull * 1024 * 1024 * 1024) // 1 GB
    {
      const el::Level level = el::Level::Warning;
      MCLOG_RED(level, "global", "Free space is below 1 GB on " << m_config_folder);
    }
    return true;
  }
  //-----------------------------------------------------------------------------------------------
  void core::flush_bad_txs_cache()
  {
    bad_semantics_txes_lock.lock();
    for (int idx = 0; idx < 2; ++idx)
      bad_semantics_txes[idx].clear();
    bad_semantics_txes_lock.unlock();
  }
  //-----------------------------------------------------------------------------------------------
  void core::flush_invalid_blocks()
  {
    m_blockchain_storage.flush_invalid_blocks();
  }
  //-----------------------------------------------------------------------------------------------
  bool core::get_txpool_complement(std::vector<crypto::hash> hashes, std::vector<cryptonote::blobdata> &txes)
  {
    return m_mempool.get_complement(std::move(hashes), txes);
  }
  //-----------------------------------------------------------------------------------------------
  void core::set_target_blockchain_height(uint64_t target_blockchain_height)
  {
    m_target_blockchain_height = target_blockchain_height;
  }
  //-----------------------------------------------------------------------------------------------
  uint64_t core::get_target_blockchain_height() const
  {
    return m_target_blockchain_height;
  }
  //-----------------------------------------------------------------------------------------------
  uint64_t core::prevalidate_block_hashes(uint64_t height, const std::vector<crypto::hash> &hashes)
  {
    return get_blockchain_storage().prevalidate_block_hashes(height, hashes);
  }
  //-----------------------------------------------------------------------------------------------
  bool core::is_within_compiled_block_hash_area(uint64_t height) const
  {
    return get_blockchain_storage().is_within_compiled_block_hash_area(height);
  }
  //-----------------------------------------------------------------------------------------------
  uint64_t core::get_free_space() const
  {
    boost::filesystem::path path(m_config_folder);
    boost::filesystem::space_info si = boost::filesystem::space(path);
    return si.available;
  }
  //-----------------------------------------------------------------------------------------------
  std::time_t core::get_start_time() const
  {
    return start_time;
  }
  //-----------------------------------------------------------------------------------------------
  void core::graceful_exit()
  {
    raise(SIGTERM);
  }
}
