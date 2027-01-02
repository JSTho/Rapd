// Copyright (c) 2026, The Monero Project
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

// Feeds P2P and block-sync protocol messages from a remote peer into node_server's levin
// command handler, the same entry point the TCP server uses. The node runs offline with
// ping-back disabled, so no sockets are bound or connected.

#include <cstdio>
#include <string>
#include <vector>

#include <boost/filesystem.hpp>
#include <boost/program_options.hpp>

#include "include_base_utils.h"
#include "cryptonote_core/cryptonote_core.h"
#include "p2p/net_node.h"
#include "p2p/net_node.inl"
#include "cryptonote_protocol/cryptonote_protocol_handler.h"
#include "cryptonote_protocol/cryptonote_protocol_handler.inl"
#include "storages/portable_storage_template_helper.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "fuzzer.h"

#define FUZZ_CHECK(cond) \
  do { if (!(cond)) { fprintf(stderr, "check failed: %s (line %d)\n", #cond, __LINE__); abort(); } } while (0)

namespace cryptonote {
  class blockchain_storage
  {
  public:
    bool have_broadcasted_tx(const crypto::hash &id) const { return false; }
  };
}

// Core stub, as in tests/unit_tests/node_server.cpp.
class test_core
{
public:
  void on_synchronized(){}
  void safesyncmode(const bool){}
  uint64_t get_current_blockchain_height() const {return 1;}
  void set_target_blockchain_height(uint64_t) {}
  bool init(const boost::program_options::variables_map& vm) {return true ;}
  bool deinit(){return true;}
  bool get_short_chain_history(std::list<crypto::hash>& ids, uint64_t& current_height, const crypto::hash& = crypto::null_hash) const
  {
    // The handler stores current_height as m_expect_height when it posts a
    // chain request, and only accepts a reply to the expected span.
    current_height = get_current_blockchain_height();
    return true;
  }
  // The chain-entry validator requires the first advertised block to be known
  // to the node, otherwise the reply is dropped as an unknown chain.  Report
  // alt-chain membership so an advertised chain is accepted and processed.
  // Only for the ids of consume_hash()'s small pool: an announced block, whose
  // id is a real hash, is not looked at if it is known.
  bool have_block(const crypto::hash& id, int *where = NULL) const
  {
    for (size_t i = 1; i < sizeof(id.data); ++i)
      if (id.data[i])
        return false;
    if (where)
      *where = cryptonote::HAVE_BLOCK_ALT_CHAIN;
    return true;
  }
  void get_blockchain_top(uint64_t& height, crypto::hash& top_id)const{height=0;top_id=crypto::null_hash;}
  void get_blockchain_top(uint64_t& height, crypto::hash& top_id, cryptonote::difficulty_type& cumulative_difficulty)const{height=0;top_id=crypto::null_hash;cumulative_difficulty=0;}
  bool handle_incoming_tx(const cryptonote::blobdata& tx_blob, cryptonote::tx_verification_context& tvc, bool keeped_by_block, bool relayed, bool do_not_relay) { return true; }
  bool handle_incoming_txs(const std::vector<cryptonote::blobdata>& tx_blob, std::vector<cryptonote::tx_verification_context>& tvc, bool keeped_by_block, bool relayed, bool do_not_relay) { return true; }
  bool handle_incoming_block(const cryptonote::blobdata& block_blob, cryptonote::block_verification_context& bvc, bool update_miner_blocktemplate = true) { return true; }
  bool handle_block_txs(const cryptonote::block& b, const std::vector<cryptonote::blobdata>& tx_blobs, std::vector<cryptonote::tx_verification_context>& tvc, std::vector<crypto::hash>& brought) { return true; }
  void settle_block_txs(const crypto::hash& id, const std::vector<crypto::hash>& brought) {}
  bool check_block_maker(const cryptonote::block& b, const crypto::hash& id, const std::vector<cryptonote::blobdata>& txs, cryptonote::block_verification_context& bvc) { return true; }
  void pause_mine(){}
  void resume_mine(){}
  bool on_idle(){return true;}
  bool find_blockchain_supplement(const std::list<crypto::hash>& qblock_ids, cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request& resp){return true;}
  bool handle_get_objects(cryptonote::NOTIFY_REQUEST_GET_OBJECTS::request& arg, cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::request& rsp, cryptonote::cryptonote_connection_context& context){return true;}
  cryptonote::blockchain_storage &get_blockchain_storage() { throw std::runtime_error("Called invalid member function: please never call get_blockchain_storage on the TESTING class test_core."); }
  bool get_test_drop_download() const {return true;}
  bool get_test_drop_download_height() const {return true;}
  bool prepare_handle_incoming_blocks(const std::vector<cryptonote::block_complete_entry>  &blocks, bool vouched = false) { return true; }
  bool handle_vouched_block(const cryptonote::block_complete_entry &entry, cryptonote::block_verification_context &bvc) { return true; }
  void get_kept_data(cryptonote::CORE_SYNC_DATA &data) const {}
  uint32_t get_pruning_seed() const { return 0; }
  uint64_t get_vouched_height() const { return 0; }
  bool vouches_for(const cryptonote::block &b, const crypto::hash &id) const { return false; }
  crypto::hash get_trusted_block() const { return crypto::null_hash; }
  bool is_before_trusted_block() const { return false; }
  bool wants_history_proof() const { return false; }
  bool take_history_proof(const cryptonote::history_proof &p, std::string &err) { return false; }
  bool get_history_proof(const crypto::hash &id, cryptonote::history_proof &p) { return false; }
  size_t settle_block_ids(uint64_t first, const std::vector<crypto::hash> &ids, bool &other_chain) { other_chain = false; return ids.size(); }
  const pos::known_paths &get_known_vote_paths() const { static const pos::known_paths none; return none; }
  bool fill_in_pos_votes(cryptonote::block &b, std::vector<uint64_t> &not_here) const { return true; }
  std::vector<crypto::hash> find_transactions(uint64_t name) const { return {}; }
  bool cleanup_handle_incoming_blocks(bool force_sync = false) { return true; }
  uint64_t get_target_blockchain_height() const { return 1; }
  size_t get_block_sync_size(uint64_t height, const uint64_t max_average_of_blocksize_in_queue = 0) const { return BLOCKS_SYNCHRONIZING_DEFAULT_COUNT; }
  virtual void on_transaction_relayed(const cryptonote::blobdata& tx, bool public_zone) {}
  cryptonote::network_type get_nettype() const { return cryptonote::MAINNET; }
  bool get_pool_transaction(const crypto::hash& id, cryptonote::blobdata& tx_blob) const { return false; }
  bool pool_has_tx(const crypto::hash &txid) const { return false; }
  bool have_broadcasted_tx(const crypto::hash &id) const { return false; }
  bool get_pool_transaction_hashes(std::vector<crypto::hash>& txs, bool include_unrelayed_txes = true) const { return false; }
  bool get_txpool_complement(std::vector<crypto::hash> hashes, std::vector<cryptonote::blobdata> &txes) { return false; }
  crypto::hash get_block_id_by_height(uint64_t height) const { return crypto::null_hash; }
  bool get_blocks(uint64_t start_offset, size_t count, std::vector<std::pair<cryptonote::blobdata, cryptonote::block>>& blocks, std::vector<cryptonote::blobdata>& txs) const { return false; }
  bool get_transactions(const std::vector<crypto::hash>& txs_ids, std::vector<cryptonote::transaction>& txs, std::vector<crypto::hash>& missed_txs) const { return false; }
  bool get_block_by_hash(const crypto::hash &h, cryptonote::block &blk, bool *orphan = NULL) const { return false; }
  uint8_t get_ideal_hard_fork_version() const { return 0; }
  uint8_t get_ideal_hard_fork_version(uint64_t height) const { return 0; }
  uint8_t get_hard_fork_version(uint64_t height) const { return 0; }
  uint64_t get_earliest_ideal_height_for_version(uint8_t version) const { return 0; }
  bool fluffy_blocks_enabled() const { return fluffy_blocks; }
  uint64_t prevalidate_block_hashes(uint64_t height, const std::vector<crypto::hash> &hashes) { return hashes.size(); }
  bool pad_transactions() { return false; }
  bool handle_incoming_pos_messages(const cryptonote::NOTIFY_POS_MESSAGES::request &arg, cryptonote::NOTIFY_POS_MESSAGES::request &relay) { return true; }
  bool pos_started() const { return false; }
  bool pos_may_have_started() const { return false; }
  bool pos_may_be_ahead(uint64_t height) const { return false; }
  bool pos_cannot_take(const crypto::hash &id, const crypto::hash &prev_id) const { return false; }
  bool pos_top_is_recent(uint64_t = 2) const { return false; }
  bool state_is_lost() const { return false; }
  uint64_t pos_seconds_per_slot() const { return 0; }
  crypto::hash get_pos_anchor_id() const { return crypto::null_hash; }
  bool is_within_compiled_block_hash_area(uint64_t height) const { return false; }
  void stop() {}

  bool fluffy_blocks = false;
};

using protocol_t = cryptonote::t_cryptonote_protocol_handler<test_core>;
using server_t = nodetool::node_server<protocol_t>;
using p2p_context = nodetool::p2p_connection_context_t<cryptonote::cryptonote_connection_context>;
using handshake_t = nodetool::COMMAND_HANDSHAKE_T<cryptonote::CORE_SYNC_DATA>;
using timed_sync_t = nodetool::COMMAND_TIMED_SYNC_T<cryptonote::CORE_SYNC_DATA>;

static constexpr size_t kMaxMessages = 8;
static constexpr size_t kMaxItems = 12;

static boost::program_options::variables_map vm;

//----------------------------------------------------------------------------------------------------------------------
// Message payload builders
//----------------------------------------------------------------------------------------------------------------------
// Small pool so the same ids recur across messages.
static crypto::hash consume_hash(FuzzedDataProvider &fdp)
{
  crypto::hash h = crypto::null_hash;
  if (fdp.ConsumeIntegralInRange<int>(0, 7) == 0)
  {
    const std::string bytes = fdp.ConsumeBytesAsString(sizeof(h));
    memcpy(&h, bytes.data(), bytes.size());
  }
  else
  {
    h.data[0] = fdp.ConsumeIntegralInRange<uint8_t>(0, 7);
  }
  return h;
}

static std::vector<crypto::hash> consume_hashes(FuzzedDataProvider &fdp)
{
  std::vector<crypto::hash> hashes(fdp.ConsumeIntegralInRange<size_t>(0, kMaxItems));
  for (auto &h : hashes)
    h = consume_hash(fdp);
  return hashes;
}

static cryptonote::CORE_SYNC_DATA consume_sync_data(FuzzedDataProvider &fdp)
{
  cryptonote::CORE_SYNC_DATA sync{};
  sync.current_height = fdp.ConsumeBool() ? fdp.ConsumeIntegralInRange<uint64_t>(0, 4) : fdp.ConsumeIntegral<uint64_t>();
  sync.cumulative_difficulty = fdp.ConsumeIntegral<uint64_t>();
  sync.top_id = consume_hash(fdp);
  sync.top_version = fdp.ConsumeIntegral<uint8_t>();
  return sync;
}

static cryptonote::blobdata consume_tx_blob(FuzzedDataProvider &fdp)
{
  if (fdp.ConsumeIntegralInRange<int>(0, 3) == 0)
    return fdp.ConsumeRandomLengthString(256);
  cryptonote::transaction tx;
  tx.version = fdp.ConsumeIntegralInRange<size_t>(1, 2);
  tx.unlock_time = fdp.ConsumeIntegral<uint8_t>();
  cryptonote::txin_to_key in;
  in.amount = fdp.ConsumeIntegral<uint32_t>();
  in.key_offsets.push_back(fdp.ConsumeIntegral<uint8_t>());
  const crypto::hash key_image = consume_hash(fdp);
  crypto::key_image k_image;
  memcpy(k_image.data, key_image.data, sizeof(k_image.data));
  in.k_image = k_image;
  tx.vin.push_back(in);
  cryptonote::tx_out out;
  out.amount = fdp.ConsumeIntegral<uint32_t>();
  const crypto::hash out_key = consume_hash(fdp);
  crypto::public_key pub_key;
  memcpy(pub_key.data, out_key.data, sizeof(pub_key.data));
  out.target = cryptonote::txout_to_key(pub_key);
  tx.vout.push_back(out);
  if (tx.version == 1)
    tx.signatures.resize(1, std::vector<crypto::signature>(1));
  return cryptonote::tx_to_blob(tx);
}

static cryptonote::blobdata consume_block_blob(FuzzedDataProvider &fdp, uint64_t height,
    const std::vector<cryptonote::blobdata> &txs, const crypto::hash &prev_id)
{
  if (fdp.ConsumeIntegralInRange<int>(0, 3) == 0)
    return fdp.ConsumeRandomLengthString(256);
  cryptonote::block b;
  b.major_version = fdp.ConsumeIntegralInRange<uint8_t>(1, HF_VERSION_PROOF_OF_STAKE + 1);
  b.minor_version = fdp.ConsumeIntegral<uint8_t>();
  b.timestamp = fdp.ConsumeIntegral<uint32_t>();
  b.prev_id = prev_id;
  b.nonce = fdp.ConsumeIntegral<uint32_t>();
  b.miner_tx.version = 2;
  cryptonote::txin_gen gen;
  gen.height = height;
  b.miner_tx.vin.push_back(gen);
  cryptonote::tx_out out;
  out.amount = fdp.ConsumeIntegral<uint32_t>();
  const crypto::hash out_key = consume_hash(fdp);
  crypto::public_key pub_key;
  memcpy(pub_key.data, out_key.data, sizeof(pub_key.data));
  out.target = cryptonote::txout_to_key(pub_key);
  b.miner_tx.vout.push_back(out);
  // The response validator requires the number of tx hashes in the block to
  // match the transaction list of the block entry, and a transaction that the
  // block does not name is refused.
  for (const cryptonote::blobdata &tx_blob : txs)
  {
    cryptonote::transaction tx;
    crypto::hash tx_hash;
    if (fdp.ConsumeIntegralInRange<int>(0, 7) == 0 || !cryptonote::parse_and_validate_tx_from_blob(tx_blob, tx, tx_hash))
      tx_hash = consume_hash(fdp);
    b.tx_hashes.push_back(tx_hash);
  }
  return cryptonote::block_to_blob(b);
}

static cryptonote::block_complete_entry consume_block_entry(FuzzedDataProvider &fdp, uint64_t height,
    const crypto::hash &prev_id)
{
  cryptonote::block_complete_entry entry{};
  const size_t n_txs = fdp.ConsumeIntegralInRange<size_t>(0, 3);
  for (size_t i = 0; i < n_txs; ++i)
    entry.txs.push_back(consume_tx_blob(fdp));
  entry.block = consume_block_blob(fdp, height, entry.txs, prev_id);
  return entry;
}

template<typename T>
static std::string to_blob(T &msg)
{
  epee::byte_slice slice;
  FUZZ_CHECK(epee::serialization::store_t_to_binary(msg, slice));
  return std::string(reinterpret_cast<const char *>(slice.data()), slice.size());
}

struct message
{
  int command;
  bool is_notify;
  std::string blob;
};

static message build_message(FuzzedDataProvider &fdp)
{
  switch (fdp.ConsumeIntegralInRange<int>(0, 13))
  {
    case 0:
    {
      handshake_t::request req{};
      if (fdp.ConsumeIntegralInRange<int>(0, 7) == 0)
      {
        const std::string bytes = fdp.ConsumeBytesAsString(sizeof(req.node_data.network_id));
        memcpy(&req.node_data.network_id, bytes.data(), bytes.size());
      }
      else
      {
        memcpy(&req.node_data.network_id, &::config::NETWORK_ID, sizeof(req.node_data.network_id));
      }
      req.node_data.local_time = fdp.ConsumeIntegral<uint64_t>();
      req.node_data.my_port = fdp.ConsumeBool() ? 0 : fdp.ConsumeIntegral<uint16_t>();
      req.node_data.rpc_port = fdp.ConsumeIntegral<uint16_t>();
      req.node_data.peer_id = fdp.ConsumeIntegral<uint64_t>();
      req.node_data.support_flags = fdp.ConsumeIntegral<uint32_t>();
      req.payload_data = consume_sync_data(fdp);
      return {handshake_t::ID, false, to_blob(req)};
    }
    case 1:
    {
      timed_sync_t::request req{};
      req.payload_data = consume_sync_data(fdp);
      return {timed_sync_t::ID, false, to_blob(req)};
    }
    case 2:
    {
      nodetool::COMMAND_PING::request req{};
      return {nodetool::COMMAND_PING::ID, false, to_blob(req)};
    }
    case 3:
    {
      nodetool::COMMAND_REQUEST_SUPPORT_FLAGS::request req{};
      return {nodetool::COMMAND_REQUEST_SUPPORT_FLAGS::ID, false, to_blob(req)};
    }
    case 4:
    {
      cryptonote::NOTIFY_NEW_TRANSACTIONS::request req{};
      const size_t n = fdp.ConsumeIntegralInRange<size_t>(0, 4);
      for (size_t i = 0; i < n; ++i)
        req.txs.push_back(consume_tx_blob(fdp));
      req._ = fdp.ConsumeRandomLengthString(32);
      return {cryptonote::NOTIFY_NEW_TRANSACTIONS::ID, true, to_blob(req)};
    }
    case 5:
    {
      cryptonote::NOTIFY_REQUEST_GET_OBJECTS::request req{};
      req.blocks = consume_hashes(fdp);
      return {cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID, true, to_blob(req)};
    }
    case 6:
    {
      cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::request req{};
      const size_t n = fdp.ConsumeIntegralInRange<size_t>(0, 3);
      crypto::hash prev_id = consume_hash(fdp);
      for (size_t i = 0; i < n; ++i) {
        cryptonote::block_complete_entry entry = consume_block_entry(fdp, i + 1, prev_id);
        cryptonote::block b;
        // The handler chains replies on the parse-side block hash (the
        // canonical calculate_block_hash result), not the raw blob hash.
        if (!cryptonote::parse_and_validate_block_from_blob(entry.block, b))
          break;
        prev_id = cryptonote::get_block_hash(b);
        req.blocks.push_back(std::move(entry));
      }
      req.missed_ids = consume_hashes(fdp);
      req.current_blockchain_height = fdp.ConsumeIntegral<uint64_t>();
      return {cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::ID, true, to_blob(req)};
    }
    case 7:
    {
      cryptonote::NOTIFY_REQUEST_CHAIN::request req{};
      for (const auto &h : consume_hashes(fdp))
        req.block_ids.push_back(h);
      return {cryptonote::NOTIFY_REQUEST_CHAIN::ID, true, to_blob(req)};
    }
    case 8:
    {
      cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request req{};
      req.start_height = fdp.ConsumeBool() ? fdp.ConsumeIntegralInRange<uint64_t>(0, 4) : fdp.ConsumeIntegral<uint64_t>();
      req.total_height = fdp.ConsumeBool() ? fdp.ConsumeIntegralInRange<uint64_t>(0, 16) : fdp.ConsumeIntegral<uint64_t>();
      req.cumulative_difficulty = fdp.ConsumeIntegral<uint64_t>();
      req.m_block_ids = consume_hashes(fdp);
      const crypto::hash first_prev = consume_hash(fdp);
      req.first_block = consume_block_blob(fdp, req.start_height, {}, first_prev);
      return {cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::ID, true, to_blob(req)};
    }
    case 9:
    {
      cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request req{};
      const uint64_t fluffy_height = fdp.ConsumeIntegralInRange<uint64_t>(0, 4);
      const crypto::hash fluffy_prev = consume_hash(fdp);
      req.b = consume_block_entry(fdp, fluffy_height, fluffy_prev);
      req.current_blockchain_height = fdp.ConsumeIntegral<uint64_t>();
      return {cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::ID, true, to_blob(req)};
    }
    case 10:
    {
      cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::request req{};
      req.block_hash = consume_hash(fdp);
      req.current_blockchain_height = fdp.ConsumeIntegral<uint64_t>();
      req.missing_tx_indices.resize(fdp.ConsumeIntegralInRange<size_t>(0, kMaxItems));
      for (auto &i : req.missing_tx_indices)
        i = fdp.ConsumeIntegralInRange<uint64_t>(0, 8);
      return {cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::ID, true, to_blob(req)};
    }
    case 11:
    {
      cryptonote::NOTIFY_GET_TXPOOL_COMPLEMENT::request req{};
      req.hashes = consume_hashes(fdp);
      return {cryptonote::NOTIFY_GET_TXPOOL_COMPLEMENT::ID, true, to_blob(req)};
    }
    case 12:
    {
      cryptonote::NOTIFY_NEW_BLOCK::request req{};
      const uint64_t newblock_height = fdp.ConsumeIntegralInRange<uint64_t>(0, 4);
      const crypto::hash newblock_prev = consume_hash(fdp);
      req.b = consume_block_entry(fdp, newblock_height, newblock_prev);
      req.current_blockchain_height = fdp.ConsumeIntegral<uint64_t>();
      return {cryptonote::NOTIFY_NEW_BLOCK::ID, true, to_blob(req)};
    }
    default:
      return {fdp.ConsumeIntegral<int>(), fdp.ConsumeBool(), fdp.ConsumeRandomLengthString(512)};
  }
}

static epee::net_utils::network_address consume_remote_address(FuzzedDataProvider &fdp)
{
  const uint16_t port = fdp.ConsumeIntegral<uint16_t>();
  // The offline fixture only configures the public zone, so generated remotes stay in it.
  switch (fdp.ConsumeIntegralInRange<int>(0, 1))
  {
    case 0:
      return epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6(fdp.ConsumeBool() ? "2001:db8::1" : "::ffff:1.2.3.4"), port};
    default:
      return epee::net_utils::ipv4_network_address{fdp.ConsumeIntegral<uint32_t>(), port};
  }
}

//----------------------------------------------------------------------------------------------------------------------
// Response checks
//----------------------------------------------------------------------------------------------------------------------
static void check_peerlist(const std::vector<nodetool::peerlist_entry> &peers)
{
  FUZZ_CHECK(peers.size() <= P2P_DEFAULT_PEERS_IN_HANDSHAKE);
  for (const auto &pe : peers)
    FUZZ_CHECK(!nodetool::is_forbidden_ipv6_address(pe.adr));
}

static void check_response(int command, const epee::byte_stream &out)
{
  const epee::span<const uint8_t> span{out.data(), out.size()};
  if (command == handshake_t::ID)
  {
    handshake_t::response rsp{};
    FUZZ_CHECK(epee::serialization::load_t_from_binary(rsp, span));
    check_peerlist(rsp.local_peerlist_new);
  }
  else if (command == timed_sync_t::ID)
  {
    timed_sync_t::response rsp{};
    FUZZ_CHECK(epee::serialization::load_t_from_binary(rsp, span));
    check_peerlist(rsp.local_peerlist_new);
  }
  else if (command == nodetool::COMMAND_PING::ID)
  {
    nodetool::COMMAND_PING::response rsp{};
    FUZZ_CHECK(epee::serialization::load_t_from_binary(rsp, span));
    FUZZ_CHECK(rsp.status == PING_OK_RESPONSE_STATUS_TEXT);
  }
  else if (command == nodetool::COMMAND_REQUEST_SUPPORT_FLAGS::ID)
  {
    nodetool::COMMAND_REQUEST_SUPPORT_FLAGS::response rsp{};
    FUZZ_CHECK(epee::serialization::load_t_from_binary(rsp, span));
  }
}

BEGIN_INIT_SIMPLE_FUZZER()
  boost::program_options::options_description desc;
  cryptonote::core::init_options(desc);
  server_t::init_options(desc);

  // The data dir is never created: init only tries to read p2pstate.bin from it.
  const std::string data_dir = (boost::filesystem::temp_directory_path() / "rapidly-p2p-commands-fuzz").string();
  const std::vector<std::string> args{
    "--regtest",
    "--offline",
    "--out-peers=0",
    "--in-peers=0",
    "--data-dir", data_dir,
    "--disable-dns-checkpoints",
    "--add-peer", "1.2.3.4:18080",
    "--add-peer", "5.6.7.8:18081",
  };
  boost::program_options::store(boost::program_options::command_line_parser(args).options(desc).run(), vm);
  boost::program_options::notify(vm);
END_INIT_SIMPLE_FUZZER()

BEGIN_SIMPLE_FUZZER()
  FuzzedDataProvider fdp(buf, len);

  test_core core;
  core.fluffy_blocks = fdp.ConsumeBool();
  // Some inputs construct the protocol already synchronized (offline), so both
  // the sync-pending and synchronized code paths of the handler get covered.
  const bool offline = fdp.ConsumeBool();
  protocol_t protocol(core, NULL, /*offline=*/offline);
  server_t server(protocol);
  protocol.set_p2p_endpoint(&server);
  // The proxy is never contacted; setting one turns off handshake ping-back (an outbound connection).
  FUZZ_CHECK(server.init(vm, "127.0.0.1:9050", false));

  p2p_context context;
  boost::uuids::uuid connection_id{};
  const epee::net_utils::network_address remote = consume_remote_address(fdp);
  const bool is_income = fdp.ConsumeBool();
  static_cast<epee::net_utils::connection_context_base &>(context) =
      epee::net_utils::connection_context_base(connection_id, remote, is_income, false);
  context.m_state = static_cast<cryptonote::cryptonote_connection_context::state>(fdp.ConsumeIntegralInRange<int>(0, 3));

  epee::levin::levin_commands_handler<p2p_context> &handler = server;
  const size_t n_messages = fdp.ConsumeIntegralInRange<size_t>(1, kMaxMessages);
  for (size_t i = 0; i < n_messages && fdp.remaining_bytes() > 0; ++i)
  {
    message msg = build_message(fdp);
    const size_t n_mutations = fdp.ConsumeIntegralInRange<size_t>(0, 3);
    for (size_t m = 0; m < n_mutations && !msg.blob.empty(); ++m)
      msg.blob[fdp.ConsumeIntegralInRange<size_t>(0, msg.blob.size() - 1)] = fdp.ConsumeIntegral<char>();
    if (fdp.ConsumeIntegralInRange<int>(0, 15) == 0)
      msg.is_notify = !msg.is_notify;

    const epee::span<const uint8_t> in{reinterpret_cast<const uint8_t *>(msg.blob.data()), msg.blob.size()};
    if (msg.is_notify)
    {
      if (msg.command == cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::ID)
      {
        context.m_expect_response = cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::ID;
        context.m_last_request_time = boost::posix_time::microsec_clock::universal_time();
        // Mirror the node's outstanding request for these objects: the response
        // validator only accepts blocks that were requested from this peer and
        // whose hash matches the height the chain entry advertised.
        cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::request req;
        if (epee::serialization::load_t_from_binary(req, in))
        {
          context.m_requested_objects.clear();
          context.m_expected_heights_start = 0;
          context.m_expected_heights.clear();
          bool first = true;
          for (const auto &entry : req.blocks)
          {
            cryptonote::block b;
            if (!cryptonote::parse_and_validate_block_from_blob(entry.block, b))
              break;
            const crypto::hash block_hash = cryptonote::get_block_hash(b);
            if (first)
            {
              // Blocks at height >= 1 only: the handler requires the first
              // block's parent to be a known expected hash, so slot the
              // parent hash at the start of the expected chain.
              context.m_expected_heights.push_back(b.prev_id);
              first = false;
            }
            context.m_requested_objects.insert(block_hash);
            context.m_expected_heights.push_back(block_hash);
          }
          // Heights start at 1: cover the whole span so the first block is
          // not rejected as ahead of the expected height.
          context.m_expect_height = req.blocks.size() + 1;
        }
      }
      else if (msg.command == cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::ID)
      {
        context.m_needed_objects.clear();
        context.m_last_known_hash = crypto::null_hash;
        std::list<crypto::hash> chain_history;
        core.get_short_chain_history(chain_history, context.m_expect_height);
        context.m_expect_response = cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::ID;
        context.m_last_request_time = boost::posix_time::microsec_clock::universal_time();
      }

      handler.notify(msg.command, in, context);
    }
    else
    {
      epee::byte_stream out;
      if (handler.invoke(msg.command, in, out, context) == 1)
        check_response(msg.command, out);
    }
  }
END_SIMPLE_FUZZER()
