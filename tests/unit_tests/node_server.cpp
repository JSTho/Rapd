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

#include "gtest/gtest.h"
#include "cryptonote_core/cryptonote_core.h"
#include "p2p/net_node.h"
#include "p2p/net_node.inl"
#include "cryptonote_protocol/cryptonote_protocol_handler.h"
#include "cryptonote_protocol/cryptonote_protocol_handler.inl"
#include "net/i2p_address.h"
#include "common/pruning.h"
#include "net/tor_address.h"
#include "storages/portable_storage_template_helper.h"
#include "unit_tests_utils.h"
#include <algorithm>
#include <atomic>
#include <functional>
#ifdef __linux__
#include <malloc.h>
#endif
#include <thread>
#include <utility>

#define MAKE_IPV4_ADDRESS(a,b,c,d) epee::net_utils::ipv4_network_address{MAKE_IP(a,b,c,d),0}
#define MAKE_IPV4_ADDRESS_PORT(a,b,c,d,e) epee::net_utils::ipv4_network_address{MAKE_IP(a,b,c,d),e}
#define MAKE_IPV4_SUBNET(a,b,c,d,e) epee::net_utils::ipv4_network_subnet{MAKE_IP(a,b,c,d),e}

namespace
{
  epee::net_utils::network_address make_ipv6(const char* ip)
  {
    return epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6(ip), 18080};
  }

  epee::net_utils::ipv6_network_address make_ipv6_address(const char *address)
  {
    return {boost::asio::ip::make_address_v6(address), 0};
  }

  epee::net_utils::ipv6_network_subnet make_ipv6_subnet(const char *address, uint8_t mask)
  {
    return {boost::asio::ip::make_address_v6(address), mask};
  }
}

namespace cryptonote {
  class blockchain_storage;
}

class test_core
{
public:
  void on_synchronized(){}
  void safesyncmode(const bool){}
  uint64_t get_current_blockchain_height() const {return 1;}
  void set_target_blockchain_height(uint64_t) {}
  bool init(const boost::program_options::variables_map& vm) {return true ;}
  bool deinit(){return true;}
  bool get_short_chain_history(std::list<crypto::hash>& ids, uint64_t& current_height, const crypto::hash& = crypto::null_hash) const { return true; }
  bool have_block(const crypto::hash& id, int *where = NULL) const
  {
    if (where)
      *where = cryptonote::HAVE_BLOCK_MAIN_CHAIN;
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
  bool fluffy_blocks_enabled() const { return false; }
  uint64_t prevalidate_block_hashes(uint64_t height, const std::vector<crypto::hash> &hashes) { return 0; }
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
};

typedef nodetool::node_server<cryptonote::t_cryptonote_protocol_handler<test_core>> Server;

namespace
{
  class known_top_test_core : public test_core
  {
  public:
    crypto::hash main_top{};
    crypto::hash alt_top{};
    crypto::hash invalid_top{};
    bool alt_disappears = false;
    uint64_t target_height = 0;
    mutable unsigned int block_lookups = 0;
    mutable unsigned int hash_lookups = 0;

    known_top_test_core()
    {
      main_top.data[0] = 1;
      alt_top.data[0] = 2;
      invalid_top.data[0] = 3;
    }

    bool have_block(const crypto::hash& id, int *where = NULL) const
    {
      if (id == main_top || id == alt_top || id == invalid_top)
      {
        if (where)
          *where = id == main_top ? cryptonote::HAVE_BLOCK_MAIN_CHAIN : id == alt_top ? cryptonote::HAVE_BLOCK_ALT_CHAIN : cryptonote::HAVE_BLOCK_INVALID;
        return true;
      }
      return false;
    }

    bool get_block_by_hash(const crypto::hash& id, cryptonote::block& block, bool *orphan = NULL) const
    {
      ++block_lookups;
      if (id != main_top && (id != alt_top || alt_disappears))
        return false;
      block.miner_tx.vin.push_back(cryptonote::txin_gen{id == main_top ? 0u : 8u});
      if (orphan)
        *orphan = id == alt_top;
      return true;
    }

    uint64_t get_target_blockchain_height() const { return target_height; }
    void set_target_blockchain_height(uint64_t height) { target_height = height; }
    void get_blockchain_top(uint64_t& height, crypto::hash& top_id) const { height = 0; top_id = main_top; }
    crypto::hash get_block_id_by_height(uint64_t height) const
    {
      ++hash_lookups;
      return height == 0 ? main_top : crypto::null_hash;
    }
  };

  struct known_top_test_p2p : nodetool::p2p_endpoint_stub<cryptonote::cryptonote_connection_context>
  {
    unsigned fail_score = 0;

    bool add_host_fail(const epee::net_utils::network_address&, unsigned score) override
    {
      fail_score += score;
      return true;
    }
  };

  struct known_top_result
  {
    bool accepted;
    cryptonote::cryptonote_connection_context::state state;
    unsigned fail_score;
  };

  known_top_result process_known_top(known_top_test_core& core, const crypto::hash& top, uint64_t height, bool initial, bool hidden = false)
  {
    known_top_test_p2p p2p;
    cryptonote::t_cryptonote_protocol_handler<known_top_test_core> handler{core, &p2p};
    cryptonote::cryptonote_connection_context context;
    const epee::net_utils::network_address address = hidden
      ? epee::net_utils::network_address{net::tor_address::unknown()}
      : epee::net_utils::network_address{MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080)};
    static_cast<epee::net_utils::connection_context_base&>(context) =
      epee::net_utils::connection_context_base{boost::uuids::uuid{}, address, false, false};
    if (!initial)
      context.m_state = cryptonote::cryptonote_connection_context::state_normal;
    cryptonote::CORE_SYNC_DATA data{};
    data.top_id = top;
    data.current_height = height;
    const bool accepted = handler.process_payload_sync_data(data, context, initial);
    return {accepted, context.m_state, p2p.fail_score};
  }
}

TEST(cryptonote_protocol_handler, pending_request_timeout_grace)
{
  test_core core;
  known_top_test_p2p p2p;
  cryptonote::t_cryptonote_protocol_handler<test_core> handler{core, &p2p};
  cryptonote::cryptonote_connection_context context;
  constexpr auto response = cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::ID;
  context.m_state = cryptonote::cryptonote_connection_context::state_synchronizing;
  context.m_expect_response = response;
  context.m_last_request_time = boost::posix_time::microsec_clock::universal_time() - boost::posix_time::minutes(1);
  const auto timeout = [&] {
    ++context.m_callback_request_count;
    context.m_idle_peer_notification = true;
    return handler.on_callback(context);
  };

  ASSERT_TRUE(timeout());
  ASSERT_FALSE(context.m_last_request_timeout.is_not_a_date_time());
  EXPECT_EQ(context.m_expect_response, response);
  EXPECT_EQ(context.m_score, 0);
  context.m_last_request_timeout = context.m_last_request_time;
  EXPECT_FALSE(timeout());
  EXPECT_EQ(p2p.fail_score, 5u);
}

TEST(cryptonote_protocol_handler, known_top_height_matches_main_chain)
{
  known_top_test_core core;
  const auto result = process_known_top(core, core.main_top, 1, true);
  EXPECT_TRUE(result.accepted);
  EXPECT_EQ(result.state, cryptonote::cryptonote_connection_context::state_normal);
  EXPECT_EQ(result.fail_score, 0u);
  EXPECT_EQ(core.block_lookups, 0u);
  EXPECT_EQ(core.hash_lookups, 1u);
}

TEST(cryptonote_protocol_handler, known_top_height_matches_alt_chain)
{
  known_top_test_core core;
  const auto result = process_known_top(core, core.alt_top, 9, true);
  EXPECT_TRUE(result.accepted);
  EXPECT_EQ(result.state, cryptonote::cryptonote_connection_context::state_normal);
  EXPECT_EQ(result.fail_score, 0u);
  EXPECT_EQ(core.block_lookups, 1u);
}

TEST(cryptonote_protocol_handler, known_top_height_mismatch_is_rejected)
{
  known_top_test_core core;
  const auto main = process_known_top(core, core.main_top, 1000, true);
  EXPECT_FALSE(main.accepted);
  EXPECT_EQ(main.fail_score, 5u);
  EXPECT_EQ(core.hash_lookups, 0u);
  const auto alt_high = process_known_top(core, core.alt_top, 1000, false);
  EXPECT_FALSE(alt_high.accepted);
  EXPECT_EQ(alt_high.fail_score, 5u);
  const auto alt_low = process_known_top(core, core.alt_top, 1, false);
  EXPECT_FALSE(alt_low.accepted);
  EXPECT_EQ(alt_low.fail_score, 5u);
}

TEST(cryptonote_protocol_handler, hidden_peer_known_top_is_not_rejected)
{
  known_top_test_core core;
  const auto invalid = process_known_top(core, core.invalid_top, 1000, true, true);
  EXPECT_TRUE(invalid.accepted);
  EXPECT_EQ(invalid.state, cryptonote::cryptonote_connection_context::state_normal);
  EXPECT_EQ(invalid.fail_score, 0u);

  const auto alt = process_known_top(core, core.alt_top, 1000, true, true);
  EXPECT_TRUE(alt.accepted);
  EXPECT_EQ(alt.state, cryptonote::cryptonote_connection_context::state_normal);
  EXPECT_EQ(alt.fail_score, 0u);
  EXPECT_EQ(core.block_lookups, 0u);
}

TEST(cryptonote_protocol_handler, invalid_known_top_is_rejected)
{
  known_top_test_core core;
  const auto high = process_known_top(core, core.invalid_top, 1000, true);
  EXPECT_FALSE(high.accepted);
  EXPECT_EQ(high.fail_score, 1u);
  const auto low = process_known_top(core, core.invalid_top, 1, true);
  EXPECT_FALSE(low.accepted);
  EXPECT_EQ(low.fail_score, 1u);
}

TEST(cryptonote_protocol_handler, disappeared_alt_top_is_not_rejected)
{
  known_top_test_core core;
  core.alt_disappears = true;
  const auto result = process_known_top(core, core.alt_top, 9, false);
  EXPECT_TRUE(result.accepted);
  EXPECT_EQ(result.state, cryptonote::cryptonote_connection_context::state_synchronizing);
  EXPECT_EQ(result.fail_score, 0u);
  EXPECT_EQ(core.target_height, 9u);
}

TEST(cryptonote_protocol_handler, unknown_top_starts_synchronizing)
{
  known_top_test_core core;
  const auto result = process_known_top(core, crypto::null_hash, 9, true);
  EXPECT_TRUE(result.accepted);
  EXPECT_EQ(result.state, cryptonote::cryptonote_connection_context::state_synchronizing);
  EXPECT_EQ(result.fail_score, 0u);
}


TEST(node_server, ipv6_peer_group)
{
  const auto make_ipv6 = [](const char* ip) {
    return epee::net_utils::network_address{
      epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6(ip), 18080}
    };
  };

  const boost::optional<nodetool::ipv6_peer_group> first = nodetool::get_ipv6_peer_group(make_ipv6("2001:db8:1::1"));
  const boost::optional<nodetool::ipv6_peer_group> same = nodetool::get_ipv6_peer_group(make_ipv6("2001:db8:ffff::1"));
  const boost::optional<nodetool::ipv6_peer_group> different = nodetool::get_ipv6_peer_group(make_ipv6("2001:db9::1"));

  ASSERT_TRUE(first);
  ASSERT_TRUE(same);
  ASSERT_TRUE(different);
  EXPECT_EQ(*first, *same);
  EXPECT_NE(*first, *different);
  EXPECT_FALSE(nodetool::get_ipv6_peer_group(make_ipv6("::ffff:192.0.2.1")));
  EXPECT_FALSE(nodetool::get_ipv6_peer_group(MAKE_IPV4_ADDRESS(192, 0, 2, 1)));
}

TEST(node_server, ipv6_local_address)
{
  const auto make_ipv6 = [](const char* ip) {
    return epee::net_utils::network_address{
      epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6(ip), 18080}
    };
  };

  EXPECT_TRUE(make_ipv6("fe80::1").is_local());
  EXPECT_TRUE(make_ipv6("fec0::1").is_local());
  EXPECT_TRUE(make_ipv6("fc00::1").is_local());
  EXPECT_TRUE(make_ipv6("fd12:3456:789a::1").is_local());
  EXPECT_FALSE(make_ipv6("fe00::1").is_local());
  EXPECT_FALSE(make_ipv6("fb00::1").is_local());
  EXPECT_FALSE(make_ipv6("2001:db8::1").is_local());
  EXPECT_FALSE(make_ipv6("::1").is_local());
}

TEST(node_server, peer_group)
{
  using nodetool::get_peer_group;
  const auto ipv4 = get_peer_group(MAKE_IPV4_ADDRESS(192, 0, 2, 1));
  const auto next_ipv4 = get_peer_group(MAKE_IPV4_ADDRESS(192, 0, 3, 1));
  ASSERT_TRUE(ipv4);
  ASSERT_TRUE(next_ipv4);
  EXPECT_TRUE(ipv4 == get_peer_group(MAKE_IPV4_ADDRESS(192, 0, 2, 254)));
  EXPECT_TRUE(ipv4 == get_peer_group(make_ipv6("::ffff:192.0.2.254")));
  EXPECT_FALSE(ipv4 == next_ipv4);

  const auto ipv6 = get_peer_group(make_ipv6("2001:db8:1::1"));
  const auto next_ipv6 = get_peer_group(make_ipv6("2001:db9::1"));
  ASSERT_TRUE(ipv6);
  ASSERT_TRUE(next_ipv6);
  EXPECT_TRUE(ipv6 == get_peer_group(make_ipv6("2001:db8:ffff::1")));
  EXPECT_FALSE(ipv6 == next_ipv6);

  // Peer selection also groups unique-local IPv6 addresses by /32.
  const auto local = get_peer_group(make_ipv6("fd00:1:2::1"));
  ASSERT_TRUE(local);
  EXPECT_TRUE(local == get_peer_group(make_ipv6("fd00:1:3::2")));

  // The IPv4 subnet and IPv6 prefix both begin with c0 00 02 00.
  const auto ipv6_same_bytes = get_peer_group(make_ipv6("c000:200::1"));
  ASSERT_TRUE(ipv6_same_bytes);
  EXPECT_FALSE(ipv4 == ipv6_same_bytes);
  EXPECT_FALSE(get_peer_group(net::tor_address::unknown()));
  EXPECT_FALSE(get_peer_group(net::i2p_address::unknown()));
}

TEST(node_server, pending_pingbacks_per_host)
{
  nodetool::pending_pingbacks tracker;
  const epee::net_utils::network_address host{MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080)};
  const epee::net_utils::network_address other_port{MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 28080)};
  auto slot = tracker.reserve(host);
  ASSERT_TRUE(slot);
  EXPECT_FALSE(tracker.reserve(other_port));
  EXPECT_FALSE(tracker.reserve(make_ipv6("::ffff:203.0.113.1")));

  auto retained = slot;
  slot.reset();
  EXPECT_FALSE(tracker.reserve(host));
  retained->release();
  slot = tracker.reserve(other_port);
  ASSERT_TRUE(slot);
  retained->release();
  retained.reset();
  EXPECT_FALSE(tracker.reserve(host));
  slot.reset();
  EXPECT_TRUE(tracker.reserve(host));

  slot = tracker.reserve(make_ipv6("2001:db8:1:2::1"));
  ASSERT_TRUE(slot);
  EXPECT_FALSE(tracker.reserve(make_ipv6("2001:db8:1:2::2")));
  EXPECT_TRUE(tracker.reserve(make_ipv6("2001:db8:1:3::1")));
}

TEST(node_server, pending_pingbacks_per_group)
{
  using epee::net_utils::network_address;
  const auto check_limit = [](const std::array<network_address, 5>& group, const network_address& other_group) {
    SCOPED_TRACE(other_group.host_str());
    nodetool::pending_pingbacks tracker;
    std::array<decltype(tracker.reserve(other_group)), 4> slots;
    for (size_t i = 0; i < slots.size(); ++i)
    {
      slots[i] = tracker.reserve(group[i]);
      ASSERT_TRUE(slots[i]);
    }
    EXPECT_FALSE(tracker.reserve(group.back()));
    EXPECT_TRUE(tracker.reserve(other_group));
    slots.front()->release();
    EXPECT_TRUE(tracker.reserve(group.back()));
  };

  check_limit({MAKE_IPV4_ADDRESS(192, 0, 2, 1), MAKE_IPV4_ADDRESS(192, 0, 2, 2),
    MAKE_IPV4_ADDRESS(192, 0, 2, 3), make_ipv6("::ffff:192.0.2.4"), MAKE_IPV4_ADDRESS(192, 0, 2, 5)},
    MAKE_IPV4_ADDRESS(192, 0, 3, 1));
  check_limit({make_ipv6("2001:db8:1::1"), make_ipv6("2001:db8:2::1"), make_ipv6("2001:db8:3::1"),
    make_ipv6("2001:db8:4::1"), make_ipv6("2001:db8:5::1")}, make_ipv6("2001:db9::1"));
}

TEST(node_server, pending_pingbacks_total_limit)
{
  nodetool::pending_pingbacks tracker;
  const epee::net_utils::network_address extra_host{MAKE_IPV4_ADDRESS(192, 0, 2, 1)};
  std::array<decltype(tracker.reserve(extra_host)), 64> slots;
  for (unsigned i = 0; i < slots.size(); ++i)
  {
    slots[i] = tracker.reserve(MAKE_IPV4_ADDRESS(203, 0, i, 1));
    ASSERT_TRUE(slots[i]);
  }
  EXPECT_FALSE(tracker.reserve(extra_host));
  slots.back().reset();
  EXPECT_TRUE(tracker.reserve(extra_host));
}

TEST(node_server, anonymous_inbound_bind_port)
{
  const auto parse = [](const char* bind) {
    boost::program_options::options_description options("Command line options");
    Server::init_options(options);

    const std::string inbound = std::string{"vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:18083,"} + bind;
    const char* argv[] = {"unit_tests", "--anonymous-inbound", inbound.c_str()};
    boost::program_options::variables_map vm;
    boost::program_options::store(boost::program_options::parse_command_line(3, argv, options), vm);
    boost::program_options::notify(vm);
    return nodetool::get_anonymous_inbounds(vm);
  };

  const auto port_only = parse("18083");
  ASSERT_TRUE(port_only);
  ASSERT_EQ(1, port_only->size());
  EXPECT_EQ("127.0.0.1", port_only->front().local_ip);
  EXPECT_EQ("18083", port_only->front().local_port);

  const auto explicit_address = parse("127.0.0.2:18084");
  ASSERT_TRUE(explicit_address);
  ASSERT_EQ(1, explicit_address->size());
  EXPECT_EQ("127.0.0.2", explicit_address->front().local_ip);
  EXPECT_EQ("18084", explicit_address->front().local_port);

  EXPECT_FALSE(parse("invalid"));
  EXPECT_FALSE(parse("65536"));
}

namespace
{
  // a core that knows one block, the top that the test names (upstream's test_core of 9cff546df)
  class sync_top_test_core : public test_core
  {
  public:
    bool have_sync_top = false;
    crypto::hash sync_top = crypto::null_hash;
    bool have_block(const crypto::hash& id, int *where = NULL) const
    {
      if (have_sync_top && id == sync_top)
      {
        if (where)
          *where = cryptonote::HAVE_BLOCK_MAIN_CHAIN;
        return true;
      }
      return false;
    }
    bool have_block_unlocked(const crypto::hash& id, int *where = NULL) const { return have_block(id, where); }
    void get_blockchain_top(uint64_t& height, crypto::hash& top_id) const
    {
      height = 0;
      top_id = have_sync_top ? sync_top : crypto::null_hash;
    }
    void get_blockchain_top(uint64_t& height, crypto::hash& top_id, cryptonote::difficulty_type& cumulative_difficulty) const
    {
      get_blockchain_top(height, top_id);
      cumulative_difficulty = 0;
    }
  };
  typedef nodetool::node_server<cryptonote::t_cryptonote_protocol_handler<sync_top_test_core>> SyncTopServer;

  // (Rapd's peer list has no remove_from_peer_white: upstream's came with pruning)
  bool remove_white(nodetool::peerlist_manager &peerlist, const nodetool::peerlist_entry &peer)
  {
    return peerlist.filter(true, [&peer](const nodetool::peerlist_entry &pe) { return pe.adr == peer.adr; }) == 1;
  }

  // (Rapd's googletest does not take a lambda inside EXPECT_EQ before C++20: the counts are helpers here)
  std::ptrdiff_t count_same_host(const std::vector<nodetool::peerlist_entry> &peers, const epee::net_utils::network_address &address)
  {
    return std::count_if(peers.begin(), peers.end(), [&](const nodetool::peerlist_entry &peer) { return peer.adr.is_same_host(address); });
  }

  std::ptrdiff_t count_equal(const std::vector<nodetool::peerlist_entry> &peers, const epee::net_utils::network_address &address)
  {
    return std::count_if(peers.begin(), peers.end(), [&](const nodetool::peerlist_entry &peer) { return peer.adr == address; });
  }
}

TEST(node_server, timed_sync_delays_anonymous_peerlist_until_synchronized)
{
  using context_t = nodetool::p2p_connection_context_t<cryptonote::cryptonote_connection_context>;
  using timed_sync = nodetool::COMMAND_TIMED_SYNC_T<cryptonote::CORE_SYNC_DATA>;

  sync_top_test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<sync_top_test_core> cprotocol(pr_core, nullptr);
  SyncTopServer server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);
  auto& zone = server.add_zone(epee::net_utils::zone::tor);

  const auto our_address = epee::net_utils::network_address{
    RAPIDLY_UNWRAP(net::tor_address::make("vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion", 18080))};
  const auto remote_address = epee::net_utils::network_address{
    RAPIDLY_UNWRAP(net::tor_address::make("zpv4fa3szgel7vf6jdjeugizdclq2vzkelscs2bhbgnlldzzggcen3ad.onion", 18080))};
  const auto other_address = epee::net_utils::network_address{
    RAPIDLY_UNWRAP(net::tor_address::make("zbjkbsxc5munw3qusl7j2hpcmikhqocdf4pqhnhtpzw5nt5jrmofptid.onion", 18080))};
  const auto other_address2 = epee::net_utils::network_address{
    RAPIDLY_UNWRAP(net::tor_address::make("plowsof3t5hogddwabaeiyrno25efmzfxyro2vligremt7sxpsclfaid.onion", 18080))};
  zone.set_our_address(our_address);

  auto invoke_timed_sync = [&](const epee::net_utils::network_address& remote, context_t& context) {
    static_cast<epee::net_utils::connection_context_base&>(context) =
      epee::net_utils::connection_context_base{boost::uuids::uuid{}, remote, false, false};
    context.set_state_normal();
    const timed_sync::request request{};
    const epee::byte_slice in = epee::serialization::store_t_to_binary(request);
    epee::byte_stream out;
    auto& commands = static_cast<epee::levin::levin_commands_handler<context_t>&>(server);
    EXPECT_EQ(commands.invoke(timed_sync::ID, {in.data(), in.size()}, out, context), 1);
    timed_sync::response response{};
    EXPECT_TRUE(epee::serialization::load_t_from_binary(response, {out.data(), out.size()}));
    return response;
  };

  context_t empty_context;
  auto response = invoke_timed_sync(remote_address, empty_context);
  EXPECT_TRUE(response.local_peerlist_new.empty());

  nodetool::peerlist_entry other_peer{};
  other_peer.adr = other_address;
  other_peer.id = 2;
  // (Rapd shares only white peers that it has seen: those with a last seen time)
  other_peer.last_seen = time(nullptr);
  ASSERT_TRUE(zone.m_peerlist.append_with_peer_white(other_peer));
  nodetool::peerlist_entry other_peer2{};
  other_peer2.adr = other_address2;
  other_peer2.id = 4;
  other_peer2.last_seen = time(nullptr);
  ASSERT_TRUE(zone.m_peerlist.append_with_peer_white(other_peer2));

  response = invoke_timed_sync(remote_address, empty_context);
  EXPECT_TRUE(response.local_peerlist_new.empty());
  EXPECT_TRUE(empty_context.sent_addresses.empty());

  zone.set_our_address(epee::net_utils::network_address{});
  context_t no_address_context;
  response = invoke_timed_sync(remote_address, no_address_context);
  EXPECT_TRUE(response.local_peerlist_new.empty());
  EXPECT_TRUE(no_address_context.sent_addresses.empty());
  zone.set_our_address(our_address);

  cprotocol.set_no_sync(true);
  context_t no_sync_context;
  response = invoke_timed_sync(remote_address, no_sync_context);
  EXPECT_EQ(count_same_host(response.local_peerlist_new, our_address), 1);
  EXPECT_EQ(no_sync_context.sent_addresses.count(other_address) + no_sync_context.sent_addresses.count(other_address2), 2u);
  cprotocol.set_no_sync(false);

  pr_core.have_sync_top = true;
  pr_core.sync_top.data[0] = 4;
  cryptonote::CORE_SYNC_DATA sync_data{};
  sync_data.current_height = 1;
  sync_data.top_id = pr_core.sync_top;
  cryptonote::cryptonote_connection_context sync_context;
  static_cast<epee::net_utils::connection_context_base&>(sync_context) =
    epee::net_utils::connection_context_base{boost::uuids::uuid{}, remote_address, false, false};
  sync_context.set_state_normal();
  ASSERT_TRUE(cprotocol.process_payload_sync_data(sync_data, sync_context, true));

  response = invoke_timed_sync(remote_address, empty_context);
  ASSERT_EQ(response.local_peerlist_new.size(), 3u);
  EXPECT_EQ(count_same_host(response.local_peerlist_new, our_address), 1);
  EXPECT_EQ(empty_context.sent_addresses.count(other_address) + empty_context.sent_addresses.count(other_address2), 2u);
  EXPECT_EQ(empty_context.sent_addresses.count(our_address), 1u);

  zone.set_our_address(epee::net_utils::network_address{});
  context_t synchronized_no_address_context;
  response = invoke_timed_sync(remote_address, synchronized_no_address_context);
  ASSERT_EQ(response.local_peerlist_new.size(), 2u);
  EXPECT_EQ(count_same_host(response.local_peerlist_new, our_address), 0);
  zone.set_our_address(our_address);

  ASSERT_TRUE(remove_white(zone.m_peerlist, other_peer));
  ASSERT_TRUE(remove_white(zone.m_peerlist, other_peer2));

  nodetool::peerlist_entry remote_peer{};
  remote_peer.adr = epee::net_utils::network_address{
    RAPIDLY_UNWRAP(net::tor_address::make("zpv4fa3szgel7vf6jdjeugizdclq2vzkelscs2bhbgnlldzzggcen3ad.onion", 28080))};
  remote_peer.id = 1;
  remote_peer.last_seen = time(nullptr);
  ASSERT_TRUE(zone.m_peerlist.append_with_peer_white(remote_peer));
  context_t remote_only_context;
  response = invoke_timed_sync(remote_address, remote_only_context);
  ASSERT_EQ(response.local_peerlist_new.size(), 1u);
  EXPECT_EQ(response.local_peerlist_new.front().adr, remote_peer.adr);
  EXPECT_EQ(count_same_host(response.local_peerlist_new, our_address), 0);

  ASSERT_TRUE(remove_white(zone.m_peerlist, remote_peer));
  ASSERT_TRUE(zone.m_peerlist.append_with_peer_white(other_peer));
  context_t sent_context;
  sent_context.sent_addresses.insert(other_address);
  response = invoke_timed_sync(remote_address, sent_context);
  EXPECT_TRUE(response.local_peerlist_new.empty());

  ASSERT_TRUE(remove_white(zone.m_peerlist, other_peer));
  nodetool::peerlist_entry our_peer{};
  our_peer.adr = epee::net_utils::network_address{
    RAPIDLY_UNWRAP(net::tor_address::make("vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion", 28080))};
  our_peer.id = 3;
  our_peer.last_seen = time(nullptr);
  ASSERT_TRUE(zone.m_peerlist.append_with_peer_white(our_peer));
  context_t our_only_context;
  response = invoke_timed_sync(remote_address, our_only_context);
  EXPECT_TRUE(response.local_peerlist_new.empty());

  ASSERT_TRUE(remove_white(zone.m_peerlist, our_peer));
  ASSERT_TRUE(zone.m_peerlist.append_with_peer_white(other_peer));
  context_t mixed_context;
  response = invoke_timed_sync(remote_address, mixed_context);
  ASSERT_EQ(response.local_peerlist_new.size(), 2u);
  EXPECT_EQ(count_equal(response.local_peerlist_new, our_address), 1);
  EXPECT_EQ(count_equal(response.local_peerlist_new, other_address), 1);

  response = invoke_timed_sync(remote_address, mixed_context);
  EXPECT_TRUE(response.local_peerlist_new.empty());

  auto& i2p_zone = server.add_zone(epee::net_utils::zone::i2p);
  const auto i2p_our_address = epee::net_utils::network_address{
    RAPIDLY_UNWRAP(net::i2p_address::make("vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopn.b32.i2p:18080"))};
  const auto i2p_remote_address = epee::net_utils::network_address{
    RAPIDLY_UNWRAP(net::i2p_address::make("xmrto2bturnore26xmrto2bturnore26xmrto2bturnore26xmr2.b32.i2p:18080"))};
  i2p_zone.set_our_address(i2p_our_address);
  context_t i2p_context;
  response = invoke_timed_sync(i2p_remote_address, i2p_context);
  EXPECT_TRUE(response.local_peerlist_new.empty());
}

TEST(node_server, pending_pingbacks_shutdown)
{
  const auto reserve_and_stop = [] {
    nodetool::pending_pingbacks tracker;
    auto slot = tracker.reserve(MAKE_IPV4_ADDRESS(203, 0, 113, 1));
    tracker.stop();
    EXPECT_FALSE(tracker.reserve(MAKE_IPV4_ADDRESS(203, 0, 113, 2)));
    return slot;
  };

  auto slot = reserve_and_stop();
  ASSERT_TRUE(slot);
  slot->release();
}

static bool is_blocked(Server &server, const epee::net_utils::network_address &address, time_t *t = NULL)
{
  const std::string host = address.host_str();
  std::map<std::string, time_t> hosts = server.get_blocked_hosts();
  for (auto rec: hosts)
  {
    if (rec.first == host)
    {
      if (t)
        *t = rec.second;
      return true;
    }
  }

  if (address.get_type_id() == epee::net_utils::address_type::ipv4)
  {
    const epee::net_utils::ipv4_network_address ipv4_address = address.as<epee::net_utils::ipv4_network_address>();

    const std::map<epee::net_utils::ipv4_network_subnet, time_t> subnets = server.get_blocked_subnets();
    for (const auto &subnet : subnets)
      if (subnet.first.matches(ipv4_address))
        return true;
  }
  else if (address.get_type_id() == epee::net_utils::address_type::ipv6)
  {
    const epee::net_utils::ipv6_network_address ipv6_address = address.as<epee::net_utils::ipv6_network_address>();

    const std::map<epee::net_utils::ipv6_network_subnet, time_t> subnets = server.get_blocked_ipv6_subnets();
    for (const auto &subnet : subnets)
      if (subnet.first.matches(ipv6_address))
        return true;
  }

  return false;
}

TEST(node_server, ipv4_mapped_ipv6_address)
{
  boost::asio::ip::address_v6::bytes_type bytes = {};
  bytes[10] = 0xff;
  bytes[11] = 0xff;
  bytes[12] = 45;
  bytes[13] = 155;
  bytes[14] = 69;
  bytes[15] = 10;

  const epee::net_utils::network_address mapped{
    epee::net_utils::ipv6_network_address{boost::asio::ip::address_v6{bytes}, 18080}
  };
  const std::optional<epee::net_utils::ipv4_network_address> ipv4 = epee::net_utils::get_ipv4_mapped_address(mapped);
  ASSERT_TRUE(bool(ipv4));
  EXPECT_EQ("45.155.69.10", ipv4->host_str());
  EXPECT_EQ(18080, ipv4->port());

  const epee::net_utils::network_address ipv6{
    epee::net_utils::ipv6_network_address{boost::asio::ip::address_v6::loopback(), 18080}
  };
  EXPECT_FALSE(epee::net_utils::get_ipv4_mapped_address(ipv6));

  EXPECT_TRUE(nodetool::is_forbidden_ipv6_address(mapped));
  EXPECT_FALSE(nodetool::is_forbidden_ipv6_address(ipv6));
  EXPECT_TRUE(nodetool::should_skip_connect_address(mapped, true));
  EXPECT_TRUE(nodetool::should_skip_connect_address(ipv6, false));
  EXPECT_FALSE(nodetool::should_skip_connect_address(ipv6, true));
}

TEST(node_server, unspecified_ipv6_address)
{
  const epee::net_utils::network_address unspecified{
    epee::net_utils::ipv6_network_address{boost::asio::ip::address_v6::any(), 18080}
  };
  EXPECT_TRUE(nodetool::is_forbidden_ipv6_address(unspecified));
  EXPECT_TRUE(nodetool::should_skip_connect_address(unspecified, true));
  EXPECT_TRUE(nodetool::should_skip_connect_address(unspecified, false));

  const epee::net_utils::network_address ipv6{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("2001:db8::1"), 18080}
  };
  EXPECT_FALSE(nodetool::is_forbidden_ipv6_address(ipv6));
  EXPECT_FALSE(nodetool::should_skip_connect_address(ipv6, true));
  EXPECT_TRUE(nodetool::should_skip_connect_address(ipv6, false));
}

TEST(node_server, p2p_connection_limit_ipv6_by_64)
{
  const epee::net_utils::network_address ipv6_a{
    epee::net_utils::ipv6_network_address{
      boost::asio::ip::make_address_v6("2001:db8:abcd:1234:1111:2222:3333:4444"), 18080
    }
  };
  const epee::net_utils::network_address ipv6_b{
    epee::net_utils::ipv6_network_address{
      boost::asio::ip::make_address_v6("2001:db8:abcd:1234:ffff:eeee:dddd:cccc"), 18080
    }
  };
  const epee::net_utils::network_address ipv6_c{
    epee::net_utils::ipv6_network_address{
      boost::asio::ip::make_address_v6("2001:db8:abcd:1235::1"), 18080
    }
  };

  EXPECT_TRUE(nodetool::is_same_p2p_connection_limit_host(ipv6_a, ipv6_b));
  EXPECT_FALSE(nodetool::is_same_p2p_connection_limit_host(ipv6_a, ipv6_c));

  const epee::net_utils::network_address loopback_a{
    epee::net_utils::ipv6_network_address{boost::asio::ip::address_v6::loopback(), 18080}
  };
  const epee::net_utils::network_address loopback_b{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("::2"), 18080}
  };
  EXPECT_FALSE(nodetool::is_same_p2p_connection_limit_host(loopback_a, loopback_b));

  const epee::net_utils::network_address link_local_a{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("fe80::1"), 18080}
  };
  const epee::net_utils::network_address link_local_b{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("fe80::2"), 18080}
  };
  EXPECT_FALSE(nodetool::is_same_p2p_connection_limit_host(link_local_a, link_local_b));

  const epee::net_utils::network_address unique_local_a{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("fc00::1"), 18080}
  };
  const epee::net_utils::network_address unique_local_b{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("fc00::2"), 18080}
  };
  EXPECT_FALSE(nodetool::is_same_p2p_connection_limit_host(unique_local_a, unique_local_b));

  const epee::net_utils::network_address unique_local_c{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("fd00::1"), 18080}
  };
  const epee::net_utils::network_address unique_local_d{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("fd00::2"), 18080}
  };
  EXPECT_FALSE(nodetool::is_same_p2p_connection_limit_host(unique_local_c, unique_local_d));

  const epee::net_utils::network_address multicast_a{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("ff00::1"), 18080}
  };
  const epee::net_utils::network_address multicast_b{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("ff00::2"), 18080}
  };
  EXPECT_FALSE(nodetool::is_same_p2p_connection_limit_host(multicast_a, multicast_b));

  const epee::net_utils::network_address site_local_a{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("fec0::1"), 18080}
  };
  const epee::net_utils::network_address site_local_b{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("fec0::2"), 18080}
  };
  EXPECT_FALSE(nodetool::is_same_p2p_connection_limit_host(site_local_a, site_local_b));

  const epee::net_utils::network_address ipv4_a{MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080)};
  const epee::net_utils::network_address ipv4_b{MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080)};
  EXPECT_FALSE(nodetool::is_same_p2p_connection_limit_host(ipv4_a, ipv4_b));

  boost::asio::ip::address_v6::bytes_type bytes_a = {};
  bytes_a[10] = 0xff;
  bytes_a[11] = 0xff;
  bytes_a[12] = 203;
  bytes_a[13] = 0;
  bytes_a[14] = 113;
  bytes_a[15] = 1;
  const epee::net_utils::network_address mapped_a{
    epee::net_utils::ipv6_network_address{boost::asio::ip::address_v6{bytes_a}, 18080}
  };

  boost::asio::ip::address_v6::bytes_type bytes_b = bytes_a;
  bytes_b[15] = 2;
  const epee::net_utils::network_address mapped_b{
    epee::net_utils::ipv6_network_address{boost::asio::ip::address_v6{bytes_b}, 18080}
  };
  EXPECT_FALSE(nodetool::is_same_p2p_connection_limit_host(mapped_a, mapped_b));
}

namespace
{
  nodetool::peerlist_entry make_peer(const epee::net_utils::network_address& address, const nodetool::peerid_type id, const int64_t last_seen)
  {
    nodetool::peerlist_entry peer = AUTO_VAL_INIT(peer);
    peer.adr = address;
    peer.id = id;
    peer.last_seen = last_seen;
    return peer;
  }
}

TEST(node_server, peerlist_merge_rejects_forbidden_ipv6_addresses)
{
  boost::asio::ip::address_v6::bytes_type bytes = {};
  bytes[10] = 0xff;
  bytes[11] = 0xff;
  bytes[12] = 45;
  bytes[13] = 155;
  bytes[14] = 69;
  bytes[15] = 10;

  const epee::net_utils::network_address mapped{
    epee::net_utils::ipv6_network_address{boost::asio::ip::address_v6{bytes}, 18080}
  };
  const epee::net_utils::network_address ipv4{MAKE_IPV4_ADDRESS_PORT(11, 22, 33, 44, 18080)};
  const epee::net_utils::network_address unspecified{
    epee::net_utils::ipv6_network_address{boost::asio::ip::address_v6::any(), 18080}
  };
  const epee::net_utils::network_address ipv6{
    epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6("2001:db8::1"), 18080}
  };

  std::vector<nodetool::peerlist_entry> remote_peerlist;
  remote_peerlist.push_back(make_peer(mapped, 1, 100));
  remote_peerlist.push_back(make_peer(ipv4, 2, 200));
  remote_peerlist.push_back(make_peer(unspecified, 3, 300));
  remote_peerlist.push_back(make_peer(ipv6, 4, 400));

  nodetool::peerlist_manager peerlist;
  ASSERT_TRUE(peerlist.init(nodetool::peerlist_types{}, false));
  ASSERT_TRUE(peerlist.merge_peerlist(remote_peerlist, [](const nodetool::peerlist_entry& pe) {
    return !nodetool::is_forbidden_ipv6_address(pe.adr);
  }));

  std::vector<nodetool::peerlist_entry> gray;
  std::vector<nodetool::peerlist_entry> white;
  peerlist.get_peerlist(gray, white);
  const auto contains_address = [](const std::vector<nodetool::peerlist_entry>& peers, const epee::net_utils::network_address& address) {
    return std::any_of(peers.begin(), peers.end(), [&address](const nodetool::peerlist_entry& peer) {
      return peer.adr == address;
    });
  };
  EXPECT_TRUE(contains_address(gray, ipv4));
  EXPECT_TRUE(contains_address(gray, ipv6));
  EXPECT_FALSE(contains_address(gray, mapped));
  EXPECT_FALSE(contains_address(white, mapped));
  EXPECT_FALSE(contains_address(gray, unspecified));
  EXPECT_FALSE(contains_address(white, unspecified));
}

namespace
{
  // a core that knows no blocks (upstream's test_core), so that sync data with an unknown top takes the plain path
  class no_block_test_core : public test_core
  {
  public:
    bool have_block(const crypto::hash& id, int *where = NULL) const { return false; }
    void get_kept_data(cryptonote::CORE_SYNC_DATA &data) const
    {
      data.pos_height = 2;
      data.signatures_height = 3;
      data.proofs_height = 4;
      data.pruning_seed = 5;
    }
  };
  typedef nodetool::node_server<cryptonote::t_cryptonote_protocol_handler<no_block_test_core>> NoBlockServer;

  using path_t = boost::filesystem::path;
  using ec_t = boost::system::error_code;

  path_t create_temp_dir(const char* pattern)
  {
    ec_t ec;
    path_t path = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path(pattern, ec);
    if (ec)
      return path_t{};

    const bool success = boost::filesystem::create_directory(path, ec);
    if (!ec && success)
      return path;

    return path_t{};
  }

  void remove_tree(const path_t& path)
  {
    ec_t ec;
    boost::filesystem::remove_all(path, ec);
  }

  boost::program_options::variables_map make_regtest_options(const path_t& dir)
  {
    boost::program_options::options_description desc;
    cryptonote::core::init_options(desc);
    Server::init_options(desc);

    std::vector<std::string> args{
      "--regtest",
      "--p2p-bind-ip=127.0.0.1",
      "--out-peers=0",
      "--in-peers=0",
      "--data-dir",
      dir.string(),
      "--disable-dns-checkpoints",
      "--offline",
    };

    boost::program_options::variables_map vm;
    boost::program_options::store(
      boost::program_options::command_line_parser(args).options(desc).run(),
      vm
    );
    boost::program_options::notify(vm);
    return vm;
  }
}

TEST(node_server, anonymous_outbound_timed_sync_reply_omits_sync_data)
{
  no_block_test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<no_block_test_core> cprotocol(pr_core, NULL);
  NoBlockServer server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);
  server.add_zone(epee::net_utils::zone::tor);
  server.add_zone(epee::net_utils::zone::i2p);

  using context_t = nodetool::p2p_connection_context_t<cryptonote::cryptonote_connection_context>;
  using timed_sync = nodetool::COMMAND_TIMED_SYNC_T<cryptonote::CORE_SYNC_DATA>;
  epee::levin::levin_commands_handler<context_t>& handler = server;
  // the height, and what it has kept of the old blocks
  const auto reply = [&handler](const epee::net_utils::network_address& address, bool inbound) {
    context_t context;
    static_cast<epee::net_utils::connection_context_base&>(context) =
      epee::net_utils::connection_context_base{boost::uuids::uuid{}, address, inbound, false};
    context.m_state = cryptonote::cryptonote_connection_context::state_normal;
    const timed_sync::request request{};
    const epee::byte_slice in = epee::serialization::store_t_to_binary(request);
    epee::byte_stream out;
    EXPECT_EQ(handler.invoke(timed_sync::ID, {in.data(), in.size()}, out, context), 1);
    timed_sync::response response{};
    EXPECT_TRUE(epee::serialization::load_t_from_binary(response, {out.data(), out.size()}));
    const cryptonote::CORE_SYNC_DATA &d = response.payload_data;
    return std::vector<uint64_t>{d.current_height, d.pos_height, d.signatures_height, d.proofs_height, d.pruning_seed};
  };

  const std::vector<uint64_t> everything{1, 2, 3, 4, 5}, height_only{1, 0, 0, 0, 0}, nothing{0, 0, 0, 0, 0};
  EXPECT_EQ(reply(MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080), false), everything);
  EXPECT_EQ(reply(MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080), true), everything);
  // (that would tell the node apart from others, as a hidden service too)
  EXPECT_EQ(reply(net::tor_address::unknown(), true), height_only);
  EXPECT_EQ(reply(net::i2p_address::unknown(), true), height_only);
  EXPECT_EQ(reply(net::tor_address::unknown(), false), nothing);
  EXPECT_EQ(reply(net::i2p_address::unknown(), false), nothing);
}

namespace
{
  class unreadable_test_core : public no_block_test_core
  {
  public:
    bool can_read = false;
    void get_blockchain_top(uint64_t& height, crypto::hash& top_id) const
    {
      if (!can_read)
        throw std::runtime_error("the database cannot be read");
      no_block_test_core::get_blockchain_top(height, top_id);
    }
    void get_blockchain_top(uint64_t& height, crypto::hash& top_id, cryptonote::difficulty_type& cumulative_difficulty) const
    {
      get_blockchain_top(height, top_id);
      cumulative_difficulty = 0;
    }
  };
  typedef nodetool::node_server<cryptonote::t_cryptonote_protocol_handler<unreadable_test_core>> UnreadableServer;
  typedef nodetool::p2p_connection_context_t<cryptonote::cryptonote_connection_context> test_context;

  // a connection without a socket, which counts what is sent
  class counting_connection final : public epee::net_utils::service_endpoint<epee::levin::async_protocol_handler<test_context>>
  {
  public:
    counting_connection(epee::levin::async_protocol_handler_config<test_context>& config, boost::asio::io_context& io, uint8_t id)
      : epee::net_utils::service_endpoint<epee::levin::async_protocol_handler<test_context>>(config), m_io(io)
    {
      static_cast<epee::net_utils::connection_context_base&>(context) =
        epee::net_utils::connection_context_base{boost::uuids::uuid{{id}}, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, id, 18080), false, false};
      context.m_state = cryptonote::cryptonote_connection_context::state_normal;
      context.peer_id = id;
    }
    ~counting_connection() noexcept override {}
    size_t sent = 0;
  private:
    bool do_send(epee::byte_slice) override { ++sent; return true; }
    bool close(bool) override { return true; }
    bool send_done() override { return true; }
    bool call_run_once_service_io() override { return true; }
    bool request_callback() override { return true; }
    boost::asio::io_context& get_io_context() override { return m_io; }
    boost::asio::io_context& m_io;
  };

  // the part of the server's regular work in which it asks its peers for their heights: a private member
  using test_zone = std::remove_reference_t<decltype(std::declval<UnreadableServer&>().add_zone(epee::net_utils::zone::public_))>;
  struct ask_all_peers
  {
    typedef bool (UnreadableServer::*type)(test_zone&);
    friend type private_member(ask_all_peers);
  };
  template<typename t_member, typename t_member::type member>
  struct private_member_of
  {
    friend typename t_member::type private_member(t_member) { return member; }
  };
  template struct private_member_of<ask_all_peers, &UnreadableServer::peer_sync_idle_maker>;
}

// This node tells its own height when it asks. If its database cannot be read then, it asks the next time.
TEST(node_server, peers_are_asked_for_their_height_again_after_an_error)
{
  unreadable_test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<unreadable_test_core> cprotocol(pr_core, NULL);
  UnreadableServer server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);
  test_zone& zone = server.add_zone(epee::net_utils::zone::public_);
  boost::asio::io_context io;
  std::vector<std::shared_ptr<counting_connection>> peers;
  for (uint8_t id = 1; id <= 3; ++id)
  {
    peers.push_back(std::make_shared<counting_connection>(zone.m_net_server.get_config_object(), io, id));
    ASSERT_TRUE(zone.m_net_server.get_config_object().after_init_connection(peers.back()));
  }
  const auto ask = [&]() { return (server.*private_member(ask_all_peers{}))(zone); };
  for (size_t i = 0; i < 2; ++i)
    EXPECT_NO_THROW(ask());
  for (const auto& peer : peers)
    EXPECT_EQ(peer->sent, 0u);
  pr_core.can_read = true;
  // (and not a second time before the answer has come)
  for (size_t i = 0; i < 2; ++i)
    EXPECT_NO_THROW(ask());
  for (const auto& peer : peers)
    EXPECT_EQ(peer->sent, 1u);
}

TEST(node_server, anonymous_outbound_handshake_omits_sync_data)
{
  const path_t dir = create_temp_dir("handshake-%%%%%%%%%%%%%%%%");
  ASSERT_FALSE(dir.empty());
  const epee::scope_guard cleanup([&dir]{ remove_tree(dir); });

  boost::asio::io_context io;
  boost::asio::ip::tcp::acceptor onion_peer{io, {boost::asio::ip::address_v4::loopback(), 0}};
  const std::string onion_address = "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:" + std::to_string(onion_peer.local_endpoint().port());

  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  auto vm = make_regtest_options(dir);
  vm.find(cryptonote::arg_offline.name)->second = boost::program_options::variable_value(false, false);
  vm.find(nodetool::arg_p2p_bind_port.name)->second = boost::program_options::variable_value(std::string("0"), false);
  vm.find(nodetool::arg_tx_proxy.name)->second = boost::program_options::variable_value(std::vector<std::string>{"tor,127.0.0.1:9050"}, false);
  vm.find(nodetool::arg_p2p_add_exclusive_node.name)->second = boost::program_options::variable_value(std::vector<std::string>{onion_address}, false);
  ASSERT_TRUE(server.init(vm));

  using context_t = nodetool::p2p_connection_context_t<cryptonote::cryptonote_connection_context>;
  server.add_zone(epee::net_utils::zone::tor).m_connect = [](auto& zone, const auto& remote, auto ssl) -> boost::optional<context_t> {
    boost::asio::ip::tcp::socket socket{zone.m_net_server.get_io_context()};
    ec_t ec;
    socket.connect({boost::asio::ip::address_v4::loopback(), remote.template as<const net::tor_address>().port()}, ec);
    context_t context{};
    if (ec || !zone.m_net_server.add_connection(context, std::move(socket), remote, ssl))
      return boost::none;
    return {std::move(context)};
  };
  std::thread worker{[&server]{ server.run(); }};

  boost::asio::ip::tcp::socket socket{io};
  epee::levin::bucket_head2 head{};
  std::string body;
  onion_peer.async_accept(socket, [&](const ec_t&) {
    boost::asio::async_read(socket, boost::asio::buffer(&head, sizeof(head)), [&](const ec_t&, std::size_t) {
      body.resize(SWAP64LE(head.m_cb));
      boost::asio::async_read(socket, boost::asio::buffer(body), [](const ec_t&, std::size_t) {});
    });
  });
  io.run_for(std::chrono::seconds{30});
  server.send_stop_signal();
  worker.join();
  server.deinit();

  using handshake = nodetool::COMMAND_HANDSHAKE_T<cryptonote::CORE_SYNC_DATA>;
  ASSERT_EQ(SWAP32LE(head.m_command), uint32_t(handshake::ID));
  handshake::request request{};
  ASSERT_TRUE(epee::serialization::load_t_from_binary(request, body));
  EXPECT_EQ(request.payload_data.current_height, 0u);
}

TEST(ban, add)
{
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  // starts empty
  ASSERT_TRUE(server.get_blocked_hosts().empty());
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // add an IP
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // add the same, should not change
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // remove an unblocked IP, should not change
  ASSERT_FALSE(server.unblock_host(MAKE_IPV4_ADDRESS(1,2,3,5)));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // remove the IP, ends up empty
  ASSERT_TRUE(server.unblock_host(MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 0);
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // remove the IP from an empty list, still empty
  ASSERT_FALSE(server.unblock_host(MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 0);
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // add two for known amounts of time, they're both blocked
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), 1));
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,5), 3));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 2);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));
  ASSERT_TRUE(server.unblock_host(MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.unblock_host(MAKE_IPV4_ADDRESS(1,2,3,5)));

  // these tests would need to call is_remote_ip_allowed, which is private
#if 0
  // after two seconds, the first IP is unblocked, but not the second yet
  sleep(2);
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // after two more seconds, the second IP is also unblocked
  sleep(2);
  ASSERT_TRUE(server.get_blocked_hosts().size() == 0);
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));
#endif

  // add an IP again, then re-ban for longer, then shorter
  time_t t;
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), 2));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4), &t));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));
  ASSERT_TRUE(t >= 1);
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), 9));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4), &t));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));
  ASSERT_TRUE(t >= 8);
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), 5));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4), &t));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));
  ASSERT_TRUE(t >= 4);
}

TEST(ban, limit)
{
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  // starts empty
  ASSERT_TRUE(server.get_blocked_hosts().empty());
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), std::numeric_limits<time_t>::max() - 1));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), 1));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));

  // Rapd has no DNS blocklist, so a one hour add_only ban stands in for its lifetime
  const auto ipv4_subnet = MAKE_IPV4_SUBNET(192,0,2,0,24);
  const auto ipv6_subnet = make_ipv6_subnet("2001:db8::", 32);
  ASSERT_TRUE(server.block_subnet(ipv4_subnet, std::numeric_limits<time_t>::max()));
  ASSERT_TRUE(server.block_subnet(ipv6_subnet, std::numeric_limits<time_t>::max()));
  ASSERT_TRUE(server.block_subnet(ipv4_subnet, 3600, true));
  ASSERT_TRUE(server.block_subnet(ipv6_subnet, 3600, true));
  ASSERT_EQ(std::numeric_limits<time_t>::max(), server.get_blocked_subnets().at(ipv4_subnet));
  ASSERT_EQ(std::numeric_limits<time_t>::max(), server.get_blocked_ipv6_subnets().at(ipv6_subnet));
  ASSERT_TRUE(server.block_subnet(ipv4_subnet, 1));
  ASSERT_TRUE(server.block_subnet(ipv6_subnet, 1));
  ASSERT_LT(server.get_blocked_subnets().at(ipv4_subnet), std::numeric_limits<time_t>::max());
  ASSERT_LT(server.get_blocked_ipv6_subnets().at(ipv6_subnet), std::numeric_limits<time_t>::max());
}

TEST(ban, very_many_hosts_do_not_fill_the_memory)
{
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);
  nodetool::i_p2p_endpoint<cryptonote::cryptonote_connection_context> &endpoint = server;
  epee::net_utils::i_connection_filter &filter = server;

  // the hosts of one network of IPv6 addresses
  uint32_t last = 0;
  const auto next_host = [&last]() -> epee::net_utils::network_address
  {
    ++last;
    boost::asio::ip::address_v6::bytes_type bytes{{0x20, 0x01, 0x0d, 0xb8}};
    memcpy(bytes.data() + 12, &last, sizeof(last));
    return epee::net_utils::ipv6_network_address{boost::asio::ip::address_v6(bytes), 18080};
  };

  // each fails once
  for (unsigned i = 0; i < 2 * MAX_LISTED_HOSTS - 1; ++i)
    endpoint.add_host_fail(next_host(), 1);
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2, 33)
  const size_t before = mallinfo2().uordblks;
  for (unsigned i = 0; i < 4 * MAX_LISTED_HOSTS; ++i)
    endpoint.add_host_fail(next_host(), 1);
  EXPECT_LT(mallinfo2().uordblks, before + MAX_LISTED_HOSTS * 40);
#endif
#endif

  // the list is full with this one: its points are not lost, as long as there is no new one
  const epee::net_utils::network_address host = next_host();
  endpoint.add_host_fail(host, P2P_IP_FAILS_BEFORE_BLOCK);
  EXPECT_FALSE(is_blocked(server, host));
  endpoint.add_host_fail(host, 1);
  EXPECT_TRUE(is_blocked(server, host));

  // each is blocked at once. Those that the operator has blocked for longer stay so, and so do the last ones
  const std::string categories = mlog_get_categories();
  mlog_set_categories("*:ERROR,global:ERROR");
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), 7 * 24 * 60 * 60));
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,5), std::numeric_limits<time_t>::max()));
  for (unsigned i = 0; i < 3 * MAX_LISTED_HOSTS; ++i)
  {
    const epee::net_utils::network_address other = next_host();
    endpoint.add_host_fail(other, P2P_IP_FAILS_BEFORE_BLOCK + 1);
    if (i % 1000 == 999)
    {
      EXPECT_FALSE(filter.is_remote_host_allowed(other));
    }
  }
  EXPECT_LE(server.get_blocked_hosts().size(), MAX_LISTED_HOSTS + 2);
  EXPECT_TRUE(is_blocked(server, MAKE_IPV4_ADDRESS(1,2,3,4)));
  EXPECT_TRUE(is_blocked(server, MAKE_IPV4_ADDRESS(1,2,3,5)));

  // however many the operator has blocked
  for (unsigned i = 0; i < 2 * MAX_LISTED_HOSTS; ++i)
    ASSERT_TRUE(server.block_host(next_host(), std::numeric_limits<time_t>::max()));
  for (unsigned i = 0; i < 100; ++i)
    endpoint.add_host_fail(next_host(), P2P_IP_FAILS_BEFORE_BLOCK + 1);
  mlog_set_categories(categories.c_str());
  size_t stay = 0;
  for (const auto &other : server.get_blocked_hosts())
    stay += other.second == std::numeric_limits<time_t>::max();
  EXPECT_EQ(2 * MAX_LISTED_HOSTS + 1, stay);
}

TEST(ban, ignores_port)
{
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS_PORT(1,2,3,4,5)));
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS_PORT(1,2,3,4,5), std::numeric_limits<time_t>::max() - 1));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS_PORT(1,2,3,4,5)));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS_PORT(1,2,3,4,6)));
  ASSERT_TRUE(server.unblock_host(MAKE_IPV4_ADDRESS_PORT(1,2,3,4,5)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS_PORT(1,2,3,4,5)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS_PORT(1,2,3,4,6)));
}

TEST(ban, clear)
{
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  ASSERT_FALSE(server.clear_bans());
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(5,6,7,0,24)));
  ASSERT_TRUE(server.block_subnet(make_ipv6_subnet("2001:db8::", 32)));
  ASSERT_TRUE(server.clear_bans());
  ASSERT_TRUE(server.get_blocked_hosts().empty());
  ASSERT_TRUE(server.get_blocked_subnets().empty());
  ASSERT_TRUE(server.get_blocked_ipv6_subnets().empty());
  ASSERT_FALSE(server.clear_bans());
}

TEST(ban, subnet)
{
  time_t seconds;
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  {
    boost::program_options::options_description opts{};
    Server::init_options(opts);
    cryptonote::core::init_options(opts);

    const char *argv[] = {"ban_subnet_test"};
    boost::program_options::variables_map vm;
    boost::program_options::store(
      boost::program_options::parse_command_line(1, argv, opts), vm
    );
    server.init(vm);
  }
  cprotocol.set_p2p_endpoint(&server);

  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(1,2,3,4,24), 10));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 1);
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,3,4), &seconds));
  ASSERT_TRUE(seconds >= 9);
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,3,255), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,3,0), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,4,0), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,2,0), &seconds));
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(1,2,3,8,24)));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 0);
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,3,255), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,3,0), &seconds));
  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(1,2,3,4,8), 10));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 1);
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,255,3,255), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,0,3,255), &seconds));
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(1,2,3,8,24)));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 16);
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,3,8), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,2,255), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,4,0), &seconds));
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(1,255,0,0,8)));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 0);
}

TEST(ban, subnet_arithmetic)
{
  time_t seconds;
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  ASSERT_NO_THROW((void)(MAKE_IPV4_SUBNET(0,0,0,0,0)));
  ASSERT_NO_THROW((void)(MAKE_IPV4_SUBNET(203,0,113,9,32)));
  ASSERT_THROW((void)(MAKE_IPV4_SUBNET(203,0,113,9,33)), std::runtime_error);

  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(172,16,0,0,16), 10));
  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(172,16,1,0,24), 10));
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(172,16,0,0,16)));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,1,1), &seconds));
  ASSERT_TRUE(server.get_blocked_subnets().empty());

  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(172,16,0,0,12), 10));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,1,1), &seconds));
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(172,16,1,0,24)));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,1,1), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,1,255), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,0,255), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,2,0), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,31,255,255), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,15,255,255), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,32,0,0), &seconds));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 12);

  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(172,16,2,42), 10));
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(172,16,2,0,24)));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,2,42), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,2,255), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,3,0), &seconds));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 12);

  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(172,16,3,7,32)));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,3,6), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,3,7), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(172,16,3,8), &seconds));

  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(203,0,113,9,32), 10));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(203,0,113,9), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(203,0,113,8), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(203,0,113,10), &seconds));
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(203,0,113,9,32)));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(203,0,113,9), &seconds));

  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(10,1,2,3), 10));
  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(192,0,2,0,24), 10));
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(0,0,0,0,0)));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(10,1,2,3), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(192,0,2,100), &seconds));
  ASSERT_TRUE(server.get_blocked_hosts().empty());
  ASSERT_TRUE(server.get_blocked_subnets().empty());

  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(0,0,0,0,0), 10));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(0,0,0,0), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(255,255,255,255), &seconds));
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(203,0,113,9,32)));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(203,0,113,8), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(203,0,113,9), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(203,0,113,10), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(0,0,0,0), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(255,255,255,255), &seconds));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 32);
  for (const auto &entry : server.get_blocked_subnets())
  {
    auto generated = entry.first;
    epee::net_utils::ipv4_network_subnet canonical{generated.subnet(), generated.mask()};
    const auto actual = epee::serialization::store_t_to_binary(generated);
    const auto expected = epee::serialization::store_t_to_binary(canonical);
    ASSERT_FALSE(actual.empty());
    ASSERT_TRUE(std::equal(actual.begin(), actual.end(), expected.begin(), expected.end()));
  }
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(0,0,0,0,0)));
  ASSERT_TRUE(server.get_blocked_subnets().empty());
}

TEST(ban, ipv6_subnet)
{
  time_t seconds;
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  ASSERT_THROW((void)make_ipv6_subnet("2001:db8::", 129), std::runtime_error);
  ASSERT_TRUE(server.block_subnet(make_ipv6_subnet("2001:db8:1:2::1234", 64), 10));
  ASSERT_TRUE(server.get_blocked_ipv6_subnets().size() == 1);
  ASSERT_TRUE(server.is_host_blocked(make_ipv6_address("2001:db8:1:2::1"), &seconds));
  ASSERT_TRUE(seconds >= 9);
  ASSERT_TRUE(server.is_host_blocked(make_ipv6_address("2001:db8:1:2:ffff::1"), &seconds));
  ASSERT_FALSE(server.is_host_blocked(make_ipv6_address("2001:db8:1:3::1"), &seconds));
  ASSERT_FALSE(server.is_host_blocked(make_ipv6_address("2001:db8:1:1:ffff::1"), &seconds));
  ASSERT_FALSE(server.unblock_subnet(make_ipv6_subnet("2001:db8:1:3::", 64)));
  ASSERT_TRUE(server.get_blocked_ipv6_subnets().size() == 1);
  ASSERT_TRUE(server.unblock_subnet(make_ipv6_subnet("2001:db8:1:2::", 64)));
  ASSERT_TRUE(server.get_blocked_ipv6_subnets().empty());
  ASSERT_FALSE(server.is_host_blocked(make_ipv6_address("2001:db8:1:2::1"), &seconds));

  ASSERT_TRUE(server.block_subnet(make_ipv6_subnet("2001:db8:5:7::1", 64), 10));
  ASSERT_TRUE(server.unblock_subnet(make_ipv6_subnet("2001:db8:5:7:8000::1234", 65)));
  const auto remaining = server.get_blocked_ipv6_subnets();
  ASSERT_EQ(1, remaining.size());
  ASSERT_EQ(make_ipv6_subnet("2001:db8:5:7::", 65), remaining.begin()->first);
  ASSERT_TRUE(server.is_host_blocked(make_ipv6_address("2001:db8:5:7:7fff::1"), &seconds));
  ASSERT_FALSE(server.is_host_blocked(make_ipv6_address("2001:db8:5:7:8000::1"), &seconds));
  ASSERT_TRUE(server.unblock_subnet(make_ipv6_subnet("2001:db8:5:7::", 64)));
  ASSERT_TRUE(server.get_blocked_ipv6_subnets().empty());

  ASSERT_TRUE(server.block_subnet(make_ipv6_subnet("2001:db8::", 32), 10));
  ASSERT_TRUE(server.is_host_blocked(make_ipv6_address("2001:db8:ffff:ffff::1"), &seconds));
  ASSERT_FALSE(server.is_host_blocked(make_ipv6_address("2001:db9::1"), &seconds));
  ASSERT_TRUE(server.unblock_subnet(make_ipv6_subnet("2001:db8::", 32)));
  ASSERT_TRUE(server.get_blocked_ipv6_subnets().empty());

  ASSERT_TRUE(server.block_subnet(make_ipv6_subnet("2001:db8::", 32), 10));
  ASSERT_TRUE(server.block_host(make_ipv6_address("2001:db8:abcd::1234"), 10));
  ASSERT_TRUE(server.unblock_subnet(make_ipv6_subnet("2001:db8:abcd::", 48)));
  ASSERT_FALSE(server.is_host_blocked(make_ipv6_address("2001:db8:abcd::1"), &seconds));
  ASSERT_FALSE(server.is_host_blocked(make_ipv6_address("2001:db8:abcd::1234"), &seconds));
  ASSERT_TRUE(server.is_host_blocked(make_ipv6_address("2001:db8:abcc:ffff::1"), &seconds));
  ASSERT_TRUE(server.is_host_blocked(make_ipv6_address("2001:db8:abce::1"), &seconds));
  ASSERT_FALSE(server.get_blocked_ipv6_subnets().empty());
  ASSERT_TRUE(server.unblock_subnet(make_ipv6_subnet("2001:db8::", 32)));
  ASSERT_TRUE(server.get_blocked_ipv6_subnets().empty());

  const char *max_address = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
  ASSERT_TRUE(server.block_subnet(make_ipv6_subnet(max_address, 128), 10));
  ASSERT_TRUE(server.is_host_blocked(make_ipv6_address(max_address), &seconds));
  ASSERT_TRUE(server.unblock_subnet(make_ipv6_subnet(max_address, 128)));
  ASSERT_TRUE(server.get_blocked_ipv6_subnets().empty());

  ASSERT_TRUE(server.block_subnet(make_ipv6_subnet("::", 0), 10));
  ASSERT_TRUE(server.unblock_subnet(make_ipv6_subnet(max_address, 128)));
  ASSERT_FALSE(server.is_host_blocked(make_ipv6_address(max_address), &seconds));
  ASSERT_TRUE(server.is_host_blocked(make_ipv6_address("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"), &seconds));
  ASSERT_TRUE(server.is_host_blocked(make_ipv6_address("::"), &seconds));
  ASSERT_EQ(128, server.get_blocked_ipv6_subnets().size());
  ASSERT_TRUE(server.unblock_subnet(make_ipv6_subnet("::", 0)));
  ASSERT_TRUE(server.get_blocked_ipv6_subnets().empty());
}

TEST(ban, file_banlist)
{
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  auto create_node_dir = [](){
    boost::system::error_code ec;
    auto path = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("daemon-%%%%%%%%%%%%%%%%", ec);
    if (ec)
      return boost::filesystem::path{};
    auto success = boost::filesystem::create_directory(path, ec);
    if (!ec && success)
      return path;
    return boost::filesystem::path{};
  };
  const auto node_dir = create_node_dir();
  ASSERT_TRUE(!node_dir.empty());
  const epee::scope_guard auto_remove_node_dir([&node_dir](){
      boost::filesystem::remove_all(node_dir);
    });

  boost::program_options::variables_map vm;
  boost::program_options::store(
    boost::program_options::command_line_parser({
      "--data-dir",
      node_dir.string(),
      "--offline",
      "--ban-list",
      (unit_test::data_dir / "node" / "banlist_1.txt").string()
    }).options([]{
      boost::program_options::options_description options_description{};
      cryptonote::core::init_options(options_description);
      Server::init_options(options_description);
      return options_description;
    }()).run(),
    vm
  );

  ASSERT_TRUE(server.init(vm));

  // Test cases (look in the banlist_1.txt file)

  // magicfolk
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(255,255,255,0,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(128,128,128,0,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(150,75,0,0,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(99,98,0,0,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(99,98,0,255,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(99,98,1,0,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(99,98,1,0,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(99,98,255,255,9999)) );
  EXPECT_FALSE( is_blocked(server, MAKE_IPV4_ADDRESS_PORT(99,99,0,0,9999)) );

  // personal enemies
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(1,2,3,4,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(6,7,8,9,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(1,0,0,7,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(1,0,0,7,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(100,98,1,13,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(100,98,1,0,9999)) );
  EXPECT_TRUE(  is_blocked(server, MAKE_IPV4_ADDRESS_PORT(100,98,1,255,9999)) );
  EXPECT_FALSE( is_blocked(server, MAKE_IPV4_ADDRESS_PORT(100,98,2,0,9999)) );
  EXPECT_FALSE( is_blocked(server, MAKE_IPV4_ADDRESS_PORT(100,98,0,255,9999)) );
  EXPECT_TRUE(  is_blocked(server, make_ipv6_address("2001:db8:1234::1")) );
  EXPECT_TRUE(  is_blocked(server, make_ipv6_address("2001:db8:abcd::1")) );
  EXPECT_TRUE(  is_blocked(server, make_ipv6_address("2001:db8:abcd:ffff::1")) );
  EXPECT_FALSE( is_blocked(server, make_ipv6_address("2001:db8:abce::1")) );

  // angel
  EXPECT_FALSE( is_blocked(server, MAKE_IPV4_ADDRESS_PORT(007,007,007,007,9999)) );

  // random IP
  EXPECT_FALSE( is_blocked(server, MAKE_IPV4_ADDRESS_PORT(145,036,205,235,9999)) );
}

TEST(node_server, bind_same_p2p_port)
{
  struct test_data_t
  {
    test_core pr_core;
    cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol;
    std::unique_ptr<Server> server;

    test_data_t(): cprotocol(pr_core, NULL)
    {
      server.reset(new Server(cprotocol));
      cprotocol.set_p2p_endpoint(server.get());
    }
  };

  const auto new_node = []() -> std::unique_ptr<test_data_t> {
    test_data_t *d = new test_data_t;
    return std::unique_ptr<test_data_t>(d);
  };

  const auto init = [](const std::unique_ptr<test_data_t>& server, const char* port) -> bool {
    boost::program_options::options_description desc_options("Command line options");
    cryptonote::core::init_options(desc_options);
    Server::init_options(desc_options);

    const char *argv[] = {"node_server_bind_same_p2p_port_test"};
    boost::program_options::variables_map vm;
    boost::program_options::store(boost::program_options::parse_command_line(1, argv, desc_options), vm);

    vm.find(nodetool::arg_p2p_bind_port.name)->second = boost::program_options::variable_value(std::string(port), false);

    boost::program_options::notify(vm);

    return server->server->init(vm);
  };

  /*
  Use fixed test ports outside common ephemeral ranges to avoid bind
  failures from recently closed TCP connections that used the same local
  source port.
  */
  constexpr char port[] = "19080";
  constexpr char port_another[] = "19081";

  const auto node = new_node();
  EXPECT_TRUE(init(node, port));

  EXPECT_FALSE(init(new_node(), port));
  EXPECT_TRUE(init(new_node(), port_another));
}

TEST(node_server, bracketed_ipv6_bind_address)
{
  const boost::filesystem::path dir = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("ipv6-bind-%%%%%%%%%%%%%%%%");
  ASSERT_TRUE(boost::filesystem::create_directory(dir));
  const epee::scope_guard cleanup([&dir](){
      boost::system::error_code ignored;
      boost::filesystem::remove_all(dir, ignored);
    });

  boost::asio::io_context io;
  boost::asio::ip::tcp::acceptor reservation(io);
  boost::system::error_code ec;
  reservation.open(boost::asio::ip::tcp::v6(), ec);
  if (ec)
  {
    // Rapd's bundled gtest has no GTEST_SKIP
    std::cout << "IPv6 is unavailable, skipping: " << ec.message() << std::endl;
    return;
  }
  reservation.bind({boost::asio::ip::address_v6::loopback(), 0}, ec);
  if (ec)
  {
    // Rapd's bundled gtest has no GTEST_SKIP
    std::cout << "IPv6 loopback is unavailable, skipping: " << ec.message() << std::endl;
    return;
  }
  const auto port = reservation.local_endpoint().port();
  reservation.close();

  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  boost::program_options::options_description desc;
  cryptonote::core::init_options(desc);
  Server::init_options(desc);
  const std::vector<std::string> args{
    "--regtest",
    "--data-dir",
    dir.string(),
    "--p2p-bind-ip=127.0.0.1",
    "--p2p-bind-port=0",
    "--out-peers=0",
    "--in-peers=0",
    "--p2p-use-ipv6",
    "--p2p-bind-ipv6-address=[::1]",
    "--p2p-bind-port-ipv6=" + std::to_string(port),
  };
  boost::program_options::variables_map vm;
  boost::program_options::store(boost::program_options::command_line_parser(args).options(desc).run(), vm);
  boost::program_options::notify(vm);
  ASSERT_TRUE(server.init(vm));

  boost::asio::ip::tcp::socket peer(io);
  peer.connect({boost::asio::ip::address_v6::loopback(), port}, ec);
  EXPECT_FALSE(ec) << ec.message();
  EXPECT_TRUE(server.deinit());
}

TEST(node_server, local_txs_need_anonymous_connection)
{
  const path_t dir = create_temp_dir("tx-proxy-%%%%%%%%%%%%%%%%");
  ASSERT_FALSE(dir.empty());
  const epee::scope_guard cleanup([&dir]{ remove_tree(dir); });

  const auto send_local_tx = [&dir](std::vector<std::string> tx_proxy) {
    // (counts what the pool is told to have been relayed)
    struct relay_test_core: public test_core
    {
      size_t relayed = 0, relayed_in_public = 0;
      virtual void on_transaction_relayed(const cryptonote::blobdata&, bool public_zone) override { ++relayed; relayed_in_public += public_zone; }
    } pr_core;
    cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
    Server server(cprotocol);
    cprotocol.set_p2p_endpoint(&server);

    auto vm = make_regtest_options(dir);
    vm.find(cryptonote::arg_offline.name)->second = boost::program_options::variable_value(false, false);
    vm.find(nodetool::arg_p2p_bind_port.name)->second = boost::program_options::variable_value(std::string("0"), false);
    vm.find(nodetool::arg_tx_proxy.name)->second = boost::program_options::variable_value(std::move(tx_proxy), false);
    EXPECT_TRUE(server.init(vm));

    nodetool::i_p2p_endpoint<cryptonote::cryptonote_connection_context>& endpoint = server;
    const auto zone = endpoint.send_txs({cryptonote::blobdata(1, 'x')}, epee::net_utils::zone::invalid, boost::uuids::uuid{}, false);

    // a transaction that could not be sent is not marked as relayed
    cryptonote::NOTIFY_NEW_TRANSACTIONS::request r;
    r.txs.push_back(cryptonote::blobdata(1, 'x'));
    cryptonote::cryptonote_connection_context context{};
    cryptonote::i_cryptonote_protocol &protocol = cprotocol;
    EXPECT_EQ(protocol.relay_transactions(r, context), zone != epee::net_utils::zone::invalid);
    EXPECT_EQ(pr_core.relayed, zone != epee::net_utils::zone::invalid ? 1u : 0u);
    EXPECT_EQ(pr_core.relayed_in_public, zone == epee::net_utils::zone::public_ ? 1u : 0u);
    EXPECT_TRUE(server.deinit());
    return zone;
  };

  EXPECT_EQ(send_local_tx({}), epee::net_utils::zone::public_);
  EXPECT_EQ(send_local_tx({"tor,127.0.0.1:9050"}), epee::net_utils::zone::invalid);
}

// The pool hears of every payment that has gone out, and whether the public network has it now. As long as only an
// anonymity network has it, nobody else may hear of it from this node.
TEST(cryptonote_protocol_handler, the_pool_hears_where_a_payment_has_gone)
{
  struct relay_test_core: public test_core
  {
    std::vector<std::pair<cryptonote::blobdata, bool>> relayed;
    virtual void on_transaction_relayed(const cryptonote::blobdata &tx, bool public_zone) override { relayed.emplace_back(tx, public_zone); }
  } core;
  struct: public nodetool::p2p_endpoint_stub<cryptonote::cryptonote_connection_context>
  {
    epee::net_utils::zone goes_over = epee::net_utils::zone::invalid;
    virtual epee::net_utils::zone send_txs(std::vector<cryptonote::blobdata>, const epee::net_utils::zone, const boost::uuids::uuid&, const bool) override { return goes_over; }
  } p2p;
  cryptonote::t_cryptonote_protocol_handler<relay_test_core> handler(core, &p2p);
  cryptonote::i_cryptonote_protocol &protocol = handler;

  using zone = epee::net_utils::zone;
  for (const zone over: {zone::invalid, zone::public_, zone::i2p, zone::tor})
  {
    core.relayed.clear();
    p2p.goes_over = over;
    cryptonote::NOTIFY_NEW_TRANSACTIONS::request r;
    r.txs = {"one", "two"};
    cryptonote::cryptonote_connection_context context{};
    EXPECT_EQ(protocol.relay_transactions(r, context), over != zone::invalid);
    const bool in_public = over == zone::public_;
    const std::vector<std::pair<cryptonote::blobdata, bool>> all{{"one", in_public}, {"two", in_public}};
    EXPECT_EQ(core.relayed, over == zone::invalid ? decltype(all){} : all);
  }
}

TEST(regtest, isolates_p2p_state_from_mainnet_data_dir)
{
  const path_t dir = create_temp_dir("regtest-%%%%%%%%%%%%%%%%");
  ASSERT_TRUE(!dir.empty());
  const epee::scope_guard cleanup([&dir]{
    remove_tree(dir);
  });

  nodetool::peerlist_types peers{};
  peers.white.push_back(make_peer(MAKE_IPV4_ADDRESS_PORT(11, 22, 33, 44, 18080), 1, 100));
  peers.gray.push_back(make_peer(MAKE_IPV4_ADDRESS_PORT(55, 66, 77, 88, 18080), 2, 200));

  const path_t mainnet_state = dir / P2P_NET_DATA_FILENAME;
  ASSERT_TRUE(nodetool::peerlist_storage{}.store(mainnet_state.string(), peers));

  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core, NULL);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  const auto vm = make_regtest_options(dir);
  ASSERT_TRUE(server.init(vm));
  ASSERT_EQ(0u, server.get_public_white_peers_count());
  ASSERT_EQ(0u, server.get_public_gray_peers_count());
  ASSERT_TRUE(server.deinit());

  const path_t regtest_state = dir / "fake" / P2P_NET_DATA_FILENAME;
  ASSERT_TRUE(boost::filesystem::exists(regtest_state));

  auto base_storage = nodetool::peerlist_storage::open(mainnet_state.string());
  ASSERT_TRUE(bool(base_storage));
  nodetool::peerlist_types base_public = base_storage->take_zone(epee::net_utils::zone::public_);
  EXPECT_EQ(1u, base_public.white.size());
  EXPECT_EQ(1u, base_public.gray.size());

  auto regtest_storage = nodetool::peerlist_storage::open(regtest_state.string());
  ASSERT_TRUE(bool(regtest_storage));
  nodetool::peerlist_types regtest_public = regtest_storage->take_zone(epee::net_utils::zone::public_);
  EXPECT_TRUE(regtest_public.white.empty());
  EXPECT_TRUE(regtest_public.gray.empty());
}

TEST(node_server, stored_peers_keep_their_stripe)
{
  const path_t dir = create_temp_dir("peers-%%%%%%%%%%%%%%%%");
  ASSERT_TRUE(!dir.empty());
  const epee::scope_guard cleanup([&dir]{
    remove_tree(dir);
  });

  nodetool::peerlist_types peers{};
  for (const uint32_t stripe : {0u, 1u, 8u})
  {
    peers.white.push_back(make_peer(MAKE_IPV4_ADDRESS_PORT(11, 22, 33, (uint8_t)(1 + stripe), 18080), 1 + stripe, 100));
    peers.white.back().pruning_seed = stripe ? tools::make_pruning_seed(stripe, CRYPTONOTE_PRUNING_LOG_STRIPES) : 0;
    peers.white.back().rpc_port = 18081;
  }
  const path_t file = dir / P2P_NET_DATA_FILENAME;
  ASSERT_TRUE(nodetool::peerlist_storage{}.store(file.string(), peers));

  auto storage = nodetool::peerlist_storage::open(file.string());
  ASSERT_TRUE(bool(storage));
  const nodetool::peerlist_types read = storage->take_zone(epee::net_utils::zone::public_);
  ASSERT_EQ(read.white.size(), peers.white.size());
  for (size_t i = 0; i < peers.white.size(); ++i)
  {
    EXPECT_EQ(read.white[i].adr, peers.white[i].adr);
    EXPECT_EQ(read.white[i].pruning_seed, peers.white[i].pruning_seed);
    EXPECT_EQ(read.white[i].rpc_port, 18081);
  }
}

namespace
{
  class target_test_core : public test_core
  {
  public:
    uint64_t target_height = 0;
    bool safe_sync = false;
    bool known_block = false;
    bool synchronized = false;

    uint64_t get_target_blockchain_height() const { return target_height; }
    void set_target_blockchain_height(uint64_t height) { target_height = height; }
    void safesyncmode(bool safe) { safe_sync = safe; }
    bool have_block(const crypto::hash&, int* where = nullptr) const
    {
      if (known_block && where)
        *where = cryptonote::HAVE_BLOCK_MAIN_CHAIN;
      return known_block;
    }
    void on_synchronized() { synchronized = true; }
  };

  struct target_test_p2p : nodetool::p2p_endpoint_stub<cryptonote::cryptonote_connection_context>
  {
    std::vector<cryptonote::cryptonote_connection_context*> connections;

    void for_each_connection(std::function<bool(cryptonote::cryptonote_connection_context&, nodetool::peerid_type, uint32_t)> f) override
    {
      for (auto* connection : connections)
        if (!f(*connection, 0, 0))
          break;
    }
  };

  void set_test_address(cryptonote::cryptonote_connection_context& context, boost::uuids::uuid id,
    const epee::net_utils::network_address& address)
  {
    static_cast<epee::net_utils::connection_context_base&>(context) =
      epee::net_utils::connection_context_base{id, address, false, false};
  }
}

TEST(cryptonote_protocol_handler, hidden_peer_does_not_retain_target_and_restores_safe_sync)
{
  target_test_core core;
  target_test_p2p p2p;
  cryptonote::t_cryptonote_protocol_handler<target_test_core> handler{core, &p2p};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  cryptonote::cryptonote_connection_context hidden, public_peer;
  boost::uuids::uuid hidden_id{}, public_id{};
  hidden_id.data[0] = 1;
  public_id.data[0] = 2;
  set_test_address(hidden, hidden_id, net::tor_address::unknown());
  set_test_address(public_peer, public_id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  p2p.connections = {&hidden, &public_peer};

  cryptonote::CORE_SYNC_DATA data{};
  data.current_height = 8;
  ASSERT_TRUE(handler.process_payload_sync_data(data, hidden, true));
  ASSERT_EQ(hidden.m_state, cryptonote::cryptonote_connection_context::state_normal);
  EXPECT_EQ(core.target_height, 0u);

  data.current_height = 10;
  ASSERT_TRUE(handler.process_payload_sync_data(data, public_peer, true));
  ASSERT_EQ(public_peer.m_state, cryptonote::cryptonote_connection_context::state_synchronizing);
  ASSERT_EQ(core.target_height, 10u);

  handler.on_connection_close(public_peer);
  EXPECT_EQ(core.target_height, 0u);
  EXPECT_TRUE(core.safe_sync);
  EXPECT_EQ(hidden.m_remote_blockchain_height, 8u);
}

TEST(cryptonote_protocol_handler, public_peer_retains_sync_target)
{
  for (const auto state : {cryptonote::cryptonote_connection_context::state_normal,
                           cryptonote::cryptonote_connection_context::state_standby,
                           cryptonote::cryptonote_connection_context::state_synchronizing})
  {
    SCOPED_TRACE(static_cast<int>(state));
    target_test_core core;
    target_test_p2p p2p;
    cryptonote::t_cryptonote_protocol_handler<target_test_core> handler{core, &p2p};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    cryptonote::cryptonote_connection_context tor, i2p, public_peer, closing;
    boost::uuids::uuid tor_id{}, i2p_id{}, public_id{}, closing_id{};
    tor_id.data[0] = 1;
    i2p_id.data[0] = 2;
    public_id.data[0] = 3;
    closing_id.data[0] = 4;
    set_test_address(tor, tor_id, RAPIDLY_UNWRAP(net::tor_address::make("vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion", 18080)));
    set_test_address(i2p, i2p_id, RAPIDLY_UNWRAP(net::i2p_address::make("vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopn.b32.i2p")));
    set_test_address(public_peer, public_id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    set_test_address(closing, closing_id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
    tor.m_state = cryptonote::cryptonote_connection_context::state_normal;
    i2p.m_state = cryptonote::cryptonote_connection_context::state_normal;
    public_peer.m_state = state;
    closing.m_state = cryptonote::cryptonote_connection_context::state_synchronizing;
    tor.m_remote_blockchain_height = 12;
    i2p.m_remote_blockchain_height = 13;
    public_peer.m_remote_blockchain_height = 9;
    closing.m_remote_blockchain_height = core.target_height = 14;
    p2p.connections = {&tor, &i2p, &public_peer, &closing};

    handler.on_connection_close(closing);
    EXPECT_EQ(core.target_height, 9u);
    EXPECT_FALSE(core.safe_sync);
  }
}

TEST(cryptonote_protocol_handler, higher_hidden_peer_does_not_block_known_public_top)
{
  target_test_core core;
  target_test_p2p p2p;
  cryptonote::t_cryptonote_protocol_handler<target_test_core> handler{core, &p2p};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  cryptonote::cryptonote_connection_context tor, i2p, public_peer, closing;
  boost::uuids::uuid tor_id{}, i2p_id{}, public_id{}, closing_id{};
  tor_id.data[0] = 1;
  i2p_id.data[0] = 2;
  public_id.data[0] = 3;
  closing_id.data[0] = 4;
  set_test_address(tor, tor_id, RAPIDLY_UNWRAP(net::tor_address::make("vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion", 18080)));
  set_test_address(i2p, i2p_id, RAPIDLY_UNWRAP(net::i2p_address::make("vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopn.b32.i2p")));
  set_test_address(public_peer, public_id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  set_test_address(closing, closing_id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
  tor.m_state = cryptonote::cryptonote_connection_context::state_normal;
  i2p.m_state = cryptonote::cryptonote_connection_context::state_normal;
  closing.m_state = cryptonote::cryptonote_connection_context::state_synchronizing;
  tor.m_remote_blockchain_height = 8;
  i2p.m_remote_blockchain_height = 9;
  closing.m_remote_blockchain_height = core.target_height = 10;
  p2p.connections = {&tor, &i2p, &public_peer, &closing};

  handler.on_connection_close(closing);
  ASSERT_EQ(core.target_height, 0u);
  EXPECT_TRUE(core.safe_sync);
  p2p.connections = {&tor, &i2p, &public_peer};

  core.known_block = true;
  cryptonote::CORE_SYNC_DATA data{};
  data.current_height = core.get_current_blockchain_height();
  ASSERT_TRUE(handler.process_payload_sync_data(data, public_peer, true));
  EXPECT_TRUE(core.synchronized);
  EXPECT_TRUE(handler.is_synchronized());

  p2p.connections = {&tor, &public_peer};
  handler.on_connection_close(i2p);
  EXPECT_EQ(core.target_height, 0u);
  p2p.connections = {&public_peer};
  handler.on_connection_close(tor);
  EXPECT_EQ(core.target_height, 0u);
  EXPECT_TRUE(handler.is_synchronized());
}

TEST(cryptonote_protocol_handler, public_sync_below_hidden_height_restarts_bulk_sync)
{
  target_test_core core;
  target_test_p2p p2p;
  cryptonote::t_cryptonote_protocol_handler<target_test_core> handler{core, &p2p};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  cryptonote::cryptonote_connection_context hidden, closing, public_peer;
  boost::uuids::uuid hidden_id{}, closing_id{}, public_id{};
  hidden_id.data[0] = 1;
  closing_id.data[0] = 2;
  public_id.data[0] = 3;
  set_test_address(hidden, hidden_id, RAPIDLY_UNWRAP(net::tor_address::make("vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion", 18080)));
  set_test_address(closing, closing_id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  set_test_address(public_peer, public_id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
  hidden.m_state = cryptonote::cryptonote_connection_context::state_normal;
  hidden.m_remote_blockchain_height = 101;
  p2p.connections = {&hidden, &closing};
  core.safe_sync = true;

  cryptonote::CORE_SYNC_DATA data{};
  data.current_height = 101;
  ASSERT_TRUE(handler.process_payload_sync_data(data, closing, true));
  ASSERT_EQ(core.target_height, 101u);
  ASSERT_FALSE(core.safe_sync);

  handler.on_connection_close(closing);
  ASSERT_EQ(core.target_height, 0u);
  ASSERT_TRUE(core.safe_sync);

  p2p.connections = {&hidden, &public_peer};
  data.current_height = 81;
  ASSERT_TRUE(handler.process_payload_sync_data(data, public_peer, true));
  EXPECT_EQ(public_peer.m_state, cryptonote::cryptonote_connection_context::state_synchronizing);
  EXPECT_EQ(core.target_height, 81u);
  EXPECT_FALSE(core.safe_sync);
}

namespace
{
  // A node that takes every block. What it says about a proof of stake block is set by the test.
  class surplus_blocks_test_core : public test_core
  {
  public:
    enum class outcome { taken, failed, failed_on_the_chain, transaction_lost, node_failed, on_unknown_block, before_final, too_early } becomes = outcome::taken;
    uint64_t becomes_from = 0;      // (for the slots from this one on; blocks for others are taken)
    bool top = false;               // the block becomes the top of the main chain, if it is taken
    uint64_t surplus_below = 0;     // another block of its proposer for its slot had to go: for the slots below this one
    uint64_t refused_from = std::numeric_limits<uint64_t>::max(); // from this slot on no block is taken now
    bool transactions_are_bad = false, but_it_is_not_their_fault = false;
    crypto::hash leaves_the_pool{}; // this transaction does, right before the next block is looked at
    enum class maker { right, wrong, on_unknown_block, node_failed } made_by = maker::right;
    std::atomic<size_t> makers_looked_at{0};
    size_t transactions_looked_at = 0;
    bool transactions_hold_elsewhere = false, that_took_work = false;
    bool can_write = true;
    crypto::hash known{};           // the one block that the node has (but for the one that announced blocks build on, 0),
    bool remembers = false;         // and also those that were taken
    size_t blocks_in_a_span = BLOCKS_SYNCHRONIZING_DEFAULT_COUNT;
    crypto::hash cannot_take{};     // this block does not build on the final checkpoint
    bool top_is_recent = false, top_is_old = false;
    std::atomic<bool> state_lost{false};    // the node does not know the state of its chain's end
    bool forgets_late = false;      // (that proof of stake has started it still knows for a moment then)
    bool loses_state = false;       // and it finds that out when the blocks are written
    bool restores_state = false;    // it knew it not before, and does when the blocks are written
    bool loses_state_before = false;    // another thread has an error right before the blocks are looked at
    enum class unreadable { nothing, its_chain, its_pool, everything } cannot_read = unreadable::nothing;   // the database
    uint64_t slot_seconds = 300;
    crypto::hash top_id{};
    bool synchronized = false;
    std::atomic<size_t> looked_at{0};
    std::set<crypto::hash> has;     // the blocks that were taken
    std::map<uint64_t, crypto::hash> at_height;
    std::set<crypto::hash> beside;  // those of them that are on another chain than the node's own
    bool names_its_top = false;     // when it asks for a chain, and not only the block that it had to begin with
    mutable std::function<void(const crypto::hash&)> looks_for;   // called each time a block is looked for
    std::function<void()> in_between;   // called once, while a block is looked at
    std::function<void()> each_time;    // and this one for every block
    size_t pos_messages = 0;        // votes, or what else validators say
    bool started = true;            // proof of stake
    crypto::hash anchor{};          // the block that it started with
    cryptonote::blobdata side_block;                              // a block that is not on the main chain
    std::vector<cryptonote::transaction> in_chain, in_pool;       // where the node has which transactions
    mutable size_t transactions_read = 0;                         // of these
    crypto::hash cannot_find{};                                   // this one is there, but not when it is looked for
    crypto::hash secret{};                                        // and this one is in the pool, but nobody else is to know that
    uint64_t target = 1;            // the greatest height that a peer has named,
    bool keeps_target = false;      // if that is of interest
    std::map<uint64_t, std::string> votes_here;     // the signatures of the votes in a block that the node has got before
    cryptonote::blobdata last_block;                // the last one that was looked at
    bool wants_history = false;     // nobody has shown yet what the trusted block stands on,
    bool history_holds = true;      // what is shown of it does,
    bool shows_history = false;     // and the node can show that to others

    bool can_judge_blocks(cryptonote::block_verification_context& bvc) const
    {
      bvc.m_node_failed = bvc.m_state_lost = state_lost;
      return !state_lost;
    }
    bool prepare_handle_incoming_blocks(const std::vector<cryptonote::block_complete_entry>&, bool = false)
    {
      if (std::exchange(loses_state_before, false))
        state_lost = true;
      return true;
    }
    bool handle_incoming_block(const cryptonote::blobdata& blob, cryptonote::block_verification_context& bvc, bool = true)
    {
      ++looked_at;
      if (!can_judge_blocks(bvc))
        return false;
      cryptonote::block b;
      if (!cryptonote::parse_and_validate_block_from_blob(blob, b))
      {
        bvc.m_verifivation_failed = true;
        return false;
      }
      last_block = blob;
      if (in_between)
        std::exchange(in_between, nullptr)();
      if (each_time)
        each_time();
      if (b.pos_slot >= refused_from)
        return false;
      if (leaves_the_pool != crypto::null_hash)
      {
        take_from_pool(leaves_the_pool);
        leaves_the_pool = crypto::null_hash;
        bvc.m_verifivation_failed = bvc.m_missing_txs = true;
        return false;
      }
      if (becomes != outcome::taken && b.pos_slot >= becomes_from)
      {
        bvc.m_marked_as_orphaned = becomes == outcome::on_unknown_block;
        bvc.m_pos_conflicts_with_final = bvc.m_pos_surplus = becomes == outcome::before_final;
        bvc.m_not_now = becomes == outcome::too_early;
        bvc.m_node_failed = becomes == outcome::node_failed;
        bvc.m_verifivation_failed = !bvc.m_marked_as_orphaned && !bvc.m_pos_conflicts_with_final && !bvc.m_not_now && !bvc.m_node_failed;
        bvc.m_pos_bad_txs = becomes == outcome::failed_on_the_chain;
        bvc.m_missing_txs = becomes == outcome::transaction_lost;
        return false;
      }
      if (can_write)
      {
        has.insert(cryptonote::get_block_hash(b));
        at_height[cryptonote::get_block_height(b)] = cryptonote::get_block_hash(b);
      }
      bvc.m_added_to_main_chain = top;
      bvc.m_pos_side_block = !top;
      bvc.m_pos_surplus = b.pos_slot < surplus_below;
      return true;
    }
    bool check_block_maker(const cryptonote::block&, const crypto::hash&, const std::vector<cryptonote::blobdata>&, cryptonote::block_verification_context& bvc)
    {
      ++makers_looked_at;
      if (!can_judge_blocks(bvc))
        return false;
      bvc.m_verifivation_failed = made_by == maker::wrong;
      bvc.m_marked_as_orphaned = made_by == maker::on_unknown_block;
      bvc.m_node_failed = made_by == maker::node_failed;
      return made_by == maker::right;
    }
    bool handle_block_txs(const cryptonote::block& b, const std::vector<cryptonote::blobdata>& blobs, std::vector<cryptonote::tx_verification_context>& tvc, std::vector<crypto::hash>& brought)
    {
      tvc.assign(blobs.size(), {});
      std::set<crypto::hash> expected(b.tx_hashes.begin(), b.tx_hashes.end());
      bool ok = true;
      for (size_t i = 0; i < blobs.size(); ++i)
      {
        ++transactions_looked_at;
        cryptonote::transaction tx;
        crypto::hash id;
        if (!cryptonote::parse_and_validate_tx_from_blob(blobs[i], tx, id))
          return false;
        tvc[i].m_not_in_block = !expected.erase(id);    // not named, or it came twice
        tvc[i].m_verifivation_failed = transactions_are_bad || tvc[i].m_not_in_block;
        tvc[i].m_no_drop_offense = but_it_is_not_their_fault;
        if (tvc[i].m_verifivation_failed)
          ok = false;
        else if (!has_tx(in_pool, id))
        {
          in_pool.push_back(tx);
          brought.push_back(id);
        }
      }
      return ok;
    }
    void settle_block_txs(const crypto::hash& id, const std::vector<crypto::hash>& brought)
    {
      if (has.count(id))
        return;
      for (const crypto::hash& tx_id : brought)
        take_from_pool(tx_id);
    }
    void take_from_pool(const crypto::hash& id)
    {
      in_pool.erase(std::remove_if(in_pool.begin(), in_pool.end(), [&](const cryptonote::transaction& tx) { return cryptonote::get_transaction_hash(tx) == id; }), in_pool.end());
    }
    bool cleanup_handle_incoming_blocks(bool = false)
    {
      if (std::exchange(loses_state, false))
        state_lost = true;
      if (std::exchange(restores_state, false))
        state_lost = false;
      return can_write;
    }
    void read(unreadable what) const
    {
      if (cannot_read == what || cannot_read == unreadable::everything)
        throw std::runtime_error("the database cannot be read");
    }
    bool have_block(const crypto::hash& id, int* where = nullptr) const
    {
      read(unreadable::everything);
      if (looks_for)
        looks_for(id);
      if (id != known && id != crypto::null_hash && !(remembers && has.count(id)))
        return false;
      if (where)
        *where = beside.count(id) ? cryptonote::HAVE_BLOCK_ALT_CHAIN : cryptonote::HAVE_BLOCK_MAIN_CHAIN;
      return true;
    }
    bool find_blockchain_supplement(const std::list<crypto::hash>&, cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request&) const
    {
      read(unreadable::its_chain);
      return true;
    }
    bool handle_get_objects(cryptonote::NOTIFY_REQUEST_GET_OBJECTS::request&, cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::request&, cryptonote::cryptonote_connection_context&) const
    {
      read(unreadable::its_chain);
      return true;
    }
    size_t get_block_sync_size(uint64_t, uint64_t = 0) const { return blocks_in_a_span; }
    bool pos_cannot_take(const crypto::hash& id, const crypto::hash&) const { return id == cannot_take; }
    bool pos_top_is_recent(uint64_t slots = 2) const { return slots == 2 ? top_is_recent : !top_is_old; }
    bool state_is_lost() const { return state_lost; }
    uint64_t pos_seconds_per_slot() const { return slot_seconds; }
    void get_blockchain_top(uint64_t& height, crypto::hash& id) const { height = 7; id = top_id; }
    void on_synchronized() { synchronized = true; }
    bool handle_incoming_pos_messages(const cryptonote::NOTIFY_POS_MESSAGES::request& m, cryptonote::NOTIFY_POS_MESSAGES::request&)
    {
      pos_messages += m.key_announcements.size() + m.attestations.size() + m.voluntary_exits.size() + m.proposer_slashings.size() + m.attester_slashings.size();
      return true;
    }
    bool get_short_chain_history(std::list<crypto::hash>& ids, uint64_t& current_height, const crypto::hash& also = crypto::null_hash) const
    {
      read(unreadable::its_chain);
      current_height = 8;
      if (names_its_top)
      {
        current_height = get_current_blockchain_height();
        ids.push_back(at_height.rbegin()->second);
        if (has.count(also) && !beside.count(also) && also != ids.back())
          ids.push_back(also);
      }
      ids.push_back(known);
      return true;
    }
    uint64_t get_current_blockchain_height() const { return remembers ? 8 + has.size() - beside.size() : 8; }
    crypto::hash get_block_id_by_height(uint64_t height) const
    {
      const auto at = at_height.find(height);
      return height == 7 ? known : at != at_height.end() ? at->second : crypto::null_hash;
    }
    uint64_t prevalidate_block_hashes(uint64_t, const std::vector<crypto::hash>& hashes) { return hashes.size(); }
    bool get_pool_transaction_hashes(std::vector<crypto::hash>&, bool = true) const
    {
      read(unreadable::its_pool);
      return true;
    }
    bool get_block_by_hash(const crypto::hash& id, cryptonote::block& b, bool* = nullptr) const
    {
      return cryptonote::parse_and_validate_block_from_blob(side_block, b) && cryptonote::get_block_hash(b) == id;
    }
    static bool has_tx(const std::vector<cryptonote::transaction>& txs, const crypto::hash& id)
    {
      return std::any_of(txs.begin(), txs.end(), [&](const cryptonote::transaction& t) { return cryptonote::get_transaction_hash(t) == id; });
    }
    bool have_broadcasted_tx(const crypto::hash& id) const { return has_tx(in_chain, id) || (has_tx(in_pool, id) && id != secret); }
    bool get_txpool_complement(std::vector<crypto::hash> hashes, std::vector<cryptonote::blobdata>& txs) const
    {
      for (const auto& tx : in_pool)
        if (!std::count(hashes.begin(), hashes.end(), cryptonote::get_transaction_hash(tx)))
          txs.push_back(cryptonote::tx_to_blob(tx));
      return true;
    }
    bool handle_incoming_tx(const cryptonote::blobdata&, cryptonote::tx_verification_context& tvc, bool, bool, bool)
    {
      ++transactions_looked_at;
      tvc.m_verifivation_failed = tvc.m_no_drop_offense = transactions_hold_elsewhere;
      tvc.m_costly = that_took_work;
      return !transactions_hold_elsewhere;
    }
    bool fluffy_blocks_enabled() const { return true; }
    bool get_transactions(const std::vector<crypto::hash>& ids, std::vector<cryptonote::transaction>& txs, std::vector<crypto::hash>& missed) const
    {
      for (const auto& id : ids)
      {
        const auto tx = std::find_if(in_chain.begin(), in_chain.end(), [&](const cryptonote::transaction& t) { return cryptonote::get_transaction_hash(t) == id; });
        if (tx == in_chain.end() || id == cannot_find)
          missed.push_back(id);
        else
        {
          ++transactions_read;
          txs.push_back(*tx);
        }
      }
      return true;
    }
    bool get_pool_transaction(const crypto::hash& id, cryptonote::blobdata& blob) const
    {
      for (const auto& tx : in_pool)
        if (id != cannot_find && cryptonote::get_transaction_hash(tx) == id)
        {
          ++transactions_read;
          blob = cryptonote::tx_to_blob(tx);
          return true;
        }
      return false;
    }
    bool pos_started() const { return started && (!state_lost || forgets_late); }
    bool pos_may_have_started() const { return started || state_lost; }
    crypto::hash get_pos_anchor_id() const { return anchor; }
    uint64_t get_target_blockchain_height() const { return target; }
    void set_target_blockchain_height(uint64_t height) { if (keeps_target) target = height; }
    bool fill_in_pos_votes(cryptonote::block& b, std::vector<uint64_t>& not_here) const
    {
      uint64_t number = 0;
      not_here.clear();
      for (pos::attestation& a : b.pos_body.attestations)
        for (pos::hash_signature& s : a.signatures)
        {
          const auto here = votes_here.find(number);
          if (here == votes_here.end())
            not_here.push_back(number);
          else if (s.data.empty())
            s.data = here->second;
          ++number;
        }
      return true;
    }
    std::vector<crypto::hash> find_transactions(uint64_t name) const
    {
      std::vector<crypto::hash> ids;
      for (const auto* txs : {&in_chain, &in_pool})
        for (const auto& tx : *txs)
        {
          const crypto::hash id = cryptonote::get_transaction_hash(tx);
          if (cryptonote::get_tx_name(id) == name && id != secret)
            ids.push_back(id);
        }
      return ids;
    }
    bool wants_history_proof() const { return wants_history; }
    bool take_history_proof(const cryptonote::history_proof&, std::string&) { wants_history &= !history_holds; return history_holds; }
    bool get_history_proof(const crypto::hash& id, cryptonote::history_proof& p)
    {
      if (shows_history)
        p.blocks.push_back("what " + epee::string_tools::pod_to_hex(id) + " stands on");
      return shows_history;
    }
  };

  struct surplus_blocks_test_p2p : nodetool::p2p_endpoint_stub<cryptonote::cryptonote_connection_context>
  {
    std::vector<cryptonote::cryptonote_connection_context*> connections;
    std::vector<boost::uuids::uuid> dropped;
    std::vector<int> asked;         // the commands that were sent to a single peer
    std::vector<boost::uuids::uuid> called; // the connections whose threads were asked to come
    epee::byte_slice message;       // the last one of them
    unsigned fail_score = 0;
    epee::net_utils::network_address blamed{};
    size_t passed_on = 0;           // to how many peers a block was passed on, in all
    epee::byte_slice last_passed_on;
    uint32_t support_flags = 0;     // of the peers
    std::function<void()> before_a_look;    // called once, right before the connections are looked at

    bool add_host_fail(const epee::net_utils::network_address& address, unsigned score) override
    {
      blamed = address;
      fail_score += score;
      return true;
    }
    bool drop_connection(const epee::net_utils::connection_context_base& context) override
    {
      dropped.push_back(context.m_connection_id);
      return true;
    }
    void request_callback(const epee::net_utils::connection_context_base& context) override
    {
      called.push_back(context.m_connection_id);
    }
    bool relay_notify_to_list(int command, epee::levin::message_writer writer, std::vector<std::pair<epee::net_utils::zone, boost::uuids::uuid>> to) override
    {
      // (that a peer is to send its next blocks at once is no block)
      if (command == cryptonote::NOTIFY_BLOCKS_AT_ONCE::ID)
        return true;
      passed_on += to.size();
      if (!to.empty())
        last_passed_on = writer.finalize_notify(command);
      return true;
    }
    bool invoke_notify_to_peer(int command, epee::levin::message_writer writer, const epee::net_utils::connection_context_base&) override
    {
      asked.push_back(command);
      message = writer.finalize_notify(command);
      return true;
    }
    void for_each_connection(std::function<bool(cryptonote::cryptonote_connection_context&, nodetool::peerid_type, uint32_t)> f) override
    {
      if (before_a_look)
        std::exchange(before_a_look, nullptr)();
      for (auto* connection : connections)
        if (!f(*connection, 1, support_flags))
          break;
    }
    bool for_connection(const boost::uuids::uuid& id, std::function<bool(cryptonote::cryptonote_connection_context&, nodetool::peerid_type, uint32_t)> f) override
    {
      for (auto* connection : connections)
        if (connection->m_connection_id == id)
          return f(*connection, 1, 0);
      return false;
    }
  };

  using surplus_blocks_test_handler = cryptonote::t_cryptonote_protocol_handler<surplus_blocks_test_core>;

  void set_test_peer(cryptonote::cryptonote_connection_context& context, uint8_t id, const epee::net_utils::network_address& address)
  {
    boost::uuids::uuid connection_id{};
    connection_id.data[0] = id;
    set_test_address(context, connection_id, address);
    context.m_state = cryptonote::cryptonote_connection_context::state_normal;
    context.m_remote_blockchain_height = 8;     // (it has the same chain as the node, by what it has said)
  }

  // every block is another one
  cryptonote::blobdata make_test_block(uint64_t height, const crypto::hash& prev_id, uint64_t slot, crypto::hash& id, const std::vector<crypto::hash>& tx_hashes = {}, uint64_t proposer = 5, uint8_t version = HF_VERSION_ETH_POS)
  {
    static uint32_t nonce = 0;
    cryptonote::block b{};
    b.major_version = version;
    b.prev_id = prev_id;
    b.nonce = ++nonce;
    b.miner_tx.version = 1;
    b.miner_tx.vin.push_back(cryptonote::txin_gen{height});
    b.tx_hashes = tx_hashes;
    b.pos_slot = slot;
    b.pos_proposer_index = proposer;
    if (version >= HF_VERSION_ETH_POS)
      b.pos_signature.data = "signature";
    id = cryptonote::get_block_hash(b);
    return cryptonote::block_to_blob(b);
  }

  // every vote is another one
  cryptonote::blobdata make_test_vote()
  {
    static uint64_t slot = 0;
    pos::single_attestation vote{};
    vote.data.slot = ++slot;
    vote.signature.data = "signature";
    cryptonote::blobdata blob;
    EXPECT_TRUE(cryptonote::t_serializable_object_to_blob(vote, blob));
    return blob;
  }

  std::vector<cryptonote::transaction> make_test_transactions(size_t count)
  {
    std::vector<cryptonote::transaction> txs(count);
    for (size_t i = 0; i < count; ++i)
    {
      txs[i].version = 1;
      txs[i].vin.push_back(cryptonote::txin_gen{i + 1});
    }
    return txs;
  }

  // reads a message that the node has sent
  template<typename t_command>
  bool read_sent(epee::byte_slice message, typename t_command::request& request)
  {
    message.remove_prefix(sizeof(epee::levin::bucket_head2));
    return epee::serialization::load_t_from_binary(request, epee::to_span(message));
  }

  template<typename t_command>
  bool send_to(surplus_blocks_test_handler& handler, cryptonote::cryptonote_connection_context& context, typename t_command::request& request)
  {
    epee::byte_slice blob;
    epee::byte_stream reply;
    bool handled = false;
    if (!epee::serialization::store_t_to_binary(request, blob))
      return false;
    handler.handle_invoke_map(true, t_command::ID, epee::to_span(blob), reply, context, handled);
    return handled;
  }

  // a peer announces a block for the slot, in one of the two forms
  bool announce(surplus_blocks_test_handler& handler, cryptonote::cryptonote_connection_context& context, bool fluffy, uint64_t slot, uint64_t proposer = 5, uint8_t version = HF_VERSION_ETH_POS)
  {
    crypto::hash id;
    const cryptonote::blobdata blob = make_test_block(7, crypto::null_hash, slot, id, {}, proposer, version);
    if (fluffy)
    {
      cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request request{};
      request.b.block = blob;
      request.current_blockchain_height = 8;
      return send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, context, request);
    }
    cryptonote::NOTIFY_NEW_BLOCK::request request{};
    request.b.block = blob;
    request.current_blockchain_height = 8;
    return send_to<cryptonote::NOTIFY_NEW_BLOCK>(handler, context, request);
  }

  // The peer has these blocks on top of the one that the node has, and the node downloads them.
  // 'gone': the peer leaves before the node has looked at them.
  void download_from(surplus_blocks_test_handler& handler, surplus_blocks_test_core& core, surplus_blocks_test_p2p& p2p, cryptonote::cryptonote_connection_context& peer,
      const std::vector<cryptonote::block_complete_entry>& blocks, bool gone = false)
  {
    std::vector<crypto::hash> ids{core.known};
    for (const auto& entry : blocks)
    {
      cryptonote::block b;
      ASSERT_TRUE(cryptonote::parse_and_validate_block_from_blob(entry.block, b));
      ids.push_back(cryptonote::get_block_hash(b));
    }
    const uint64_t height = 8 + blocks.size();

    p2p.connections = {&peer};
    peer.m_state = cryptonote::cryptonote_connection_context::state_normal;
    cryptonote::CORE_SYNC_DATA data{};
    data.current_height = height;
    data.top_id = ids.back();
    ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
    ASSERT_EQ(peer.m_state, cryptonote::cryptonote_connection_context::state_synchronizing);
    p2p.asked.clear();
    ASSERT_TRUE(handler.on_callback(peer));
    ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});

    cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request chain{};
    chain.start_height = 7;
    chain.total_height = height;
    chain.cumulative_difficulty = 1;
    chain.m_block_ids = ids;
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, peer, chain));
    ASSERT_EQ(p2p.asked, (std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID, cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID}));

    cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::request objects{};
    objects.blocks = blocks;
    objects.current_blockchain_height = height;
    if (gone)
      p2p.connections.clear();
    p2p.asked.clear();
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_GET_OBJECTS>(handler, peer, objects));
  }

  // The answer of a peer to the last message, which asks for its chain. The chain starts with the block that the node has, and the
  // answer with the first one of the request that is on it. 'more': the peer has that many blocks which it does not name yet.
  void answer_with_chain(const surplus_blocks_test_p2p& p2p, const std::vector<crypto::hash>& ids, cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request& chain, size_t more = 0)
  {
    cryptonote::NOTIFY_REQUEST_CHAIN::request request{};
    ASSERT_TRUE(read_sent<cryptonote::NOTIFY_REQUEST_CHAIN>(p2p.message.clone(), request));
    auto first = ids.end();
    for (auto id = request.block_ids.begin(); id != request.block_ids.end() && first == ids.end(); ++id)
      first = std::find(ids.begin(), ids.end(), *id);
    ASSERT_NE(first, ids.end());
    chain = {};
    chain.start_height = 7 + (first - ids.begin());
    chain.total_height = 7 + ids.size() + more;
    chain.cumulative_difficulty = 1;
    chain.m_block_ids.assign(first, ids.end());
    if (chain.m_block_ids.size() > BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT)
      chain.m_block_ids.resize(BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT);
  }

  // The peer names its chain. 'asked_for': the blocks that the node asks it for then.
  void name_chain(surplus_blocks_test_handler& handler, surplus_blocks_test_p2p& p2p, cryptonote::cryptonote_connection_context& peer,
      const std::vector<crypto::hash>& ids, std::vector<crypto::hash>& asked_for, size_t more = 0)
  {
    cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request chain{};
    ASSERT_NO_FATAL_FAILURE(answer_with_chain(p2p, ids, chain, more));
    p2p.asked.clear();
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, peer, chain));
    ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID});
    cryptonote::NOTIFY_REQUEST_GET_OBJECTS::request request{};
    ASSERT_TRUE(read_sent<cryptonote::NOTIFY_REQUEST_GET_OBJECTS>(p2p.message.clone(), request));
    asked_for = request.blocks;
  }

  // the same, after the peer has said which its top block is
  void name_top_and_chain(surplus_blocks_test_handler& handler, surplus_blocks_test_p2p& p2p, cryptonote::cryptonote_connection_context& peer,
      const std::vector<crypto::hash>& ids, std::vector<crypto::hash>& asked_for, size_t more = 0)
  {
    cryptonote::CORE_SYNC_DATA data{};
    data.current_height = 7 + ids.size() + more;
    data.top_id = ids.back();
    p2p.called.clear();
    ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
    ASSERT_EQ(p2p.called, std::vector<boost::uuids::uuid>{peer.m_connection_id});
    p2p.called.clear();
    p2p.asked.clear();
    ASSERT_TRUE(handler.on_callback(peer));
    ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
    name_chain(handler, p2p, peer, ids, asked_for, more);
  }

  // the peer sends what it was asked for
  void send_blocks(surplus_blocks_test_handler& handler, cryptonote::cryptonote_connection_context& peer, uint64_t height, const std::vector<cryptonote::block_complete_entry>& blocks)
  {
    cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::request objects{};
    objects.blocks = blocks;
    objects.current_blockchain_height = height;
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_GET_OBJECTS>(handler, peer, objects));
  }

  bool validators_may_work(const cryptonote::i_cryptonote_protocol& handler) { return handler.is_chain_synchronized(); }

  // The regular work, once, and the callbacks that it asks for. 'called': for which connections.
  void regular_work(surplus_blocks_test_handler& handler, surplus_blocks_test_p2p& p2p, std::vector<boost::uuids::uuid>& called)
  {
    boost::this_thread::sleep_for(boost::chrono::milliseconds(110));
    p2p.called.clear();
    ASSERT_TRUE(handler.on_idle());
    called = p2p.called;
    p2p.called.clear();
    for (auto* peer : std::vector<cryptonote::cryptonote_connection_context*>(p2p.connections))
      if (std::count(called.begin(), called.end(), peer->m_connection_id))
      {
        ASSERT_TRUE(handler.on_callback(*peer));
      }
  }

  epee::net_utils::network_address ipv6_address(const char* ip)
  {
    return epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6(ip), 18080};
  }
}

TEST(cryptonote_protocol_handler, one_block_of_a_proposer_for_a_slot_is_passed_on)
{
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  cryptonote::cryptonote_connection_context sender, other;
  set_test_peer(sender, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  set_test_peer(other, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
  p2p.connections = {&sender, &other};
  size_t passed_on = 0;

  // a block that this node has made itself
  const auto own = [&](uint64_t slot)
  {
    cryptonote::NOTIFY_NEW_BLOCK::request request{};
    crypto::hash id;
    request.b.block = make_test_block(7, crypto::null_hash, slot, id);
    cryptonote::cryptonote_connection_context nobody{};
    return static_cast<cryptonote::i_cryptonote_protocol&>(handler).relay_block(request, nobody);
  };

  // The first block goes to the other peer. No further one does, in whichever form it comes, not
  // even if it is the top of the chain: each one of a row of blocks can be better than the one before.
  uint64_t slot = 100;
  for (const bool fluffy : {false, true})
    for (const bool top : {false, true})
    {
      core.top = top;
      ++slot;
      ASSERT_TRUE(announce(handler, sender, fluffy, slot));
      EXPECT_EQ(p2p.passed_on, ++passed_on) << fluffy << top;
      for (const bool fluffy2 : {false, true})
        for (const bool top2 : {false, true})
        {
          core.top = top2;
          ASSERT_TRUE(announce(handler, sender, fluffy2, slot));
          EXPECT_EQ(p2p.passed_on, passed_on) << fluffy << top << fluffy2 << top2;
        }
      ASSERT_TRUE(own(slot));
      EXPECT_EQ(p2p.passed_on, passed_on);
    }
  // the same for a block of the node itself, which goes to both peers
  ASSERT_TRUE(own(++slot));
  EXPECT_EQ(p2p.passed_on, passed_on += 2);
  ASSERT_TRUE(announce(handler, sender, false, slot));
  EXPECT_EQ(p2p.passed_on, passed_on);
  // on another branch of the chain another validator may be the slot's proposer
  ASSERT_TRUE(announce(handler, sender, false, slot, 6));
  EXPECT_EQ(p2p.passed_on, ++passed_on);
  slot += 2;                        // (nothing for the slot between)
  ASSERT_TRUE(announce(handler, sender, false, slot));
  EXPECT_EQ(p2p.passed_on, ++passed_on);

  // what was passed on is remembered for a thousand slots, and nothing older is passed on
  for (uint64_t i = 0; i < 1100; ++i)
  {
    ASSERT_TRUE(announce(handler, sender, true, slot + 1 + i));
    ASSERT_EQ(p2p.passed_on, ++passed_on) << i;
  }
  for (const uint64_t old : {uint64_t(5), slot - 1, slot, slot + 1, slot + 76, slot + 77, slot + 1100})
  {
    ASSERT_TRUE(announce(handler, sender, false, old));
    EXPECT_EQ(p2p.passed_on, passed_on) << old;
  }

  // When proof of stake has started on another block, the same numbers stand for other slots.
  core.anchor.data[0] = 1;
  for (const uint64_t anew : {uint64_t(5), slot + 1100})
    for (const bool first : {true, false})
    {
      ASSERT_TRUE(announce(handler, sender, false, anew));
      EXPECT_EQ(p2p.passed_on, passed_on += first) << anew;
    }

  // blocks from before proof of stake have no slot
  core.top = true;
  for (size_t i = 0; i < 3; ++i)
  {
    ASSERT_TRUE(announce(handler, sender, i % 2, 0, 0, 1));
    EXPECT_EQ(p2p.passed_on, ++passed_on);
  }
  EXPECT_TRUE(p2p.dropped.empty());
}

TEST(cryptonote_protocol_handler, a_host_that_sends_surplus_blocks_without_end_is_dropped)
{
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  cryptonote::cryptonote_connection_context a1, a2, b, c1, c2, c3, d, hidden1, hidden2, e;
  set_test_peer(a1, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  set_test_peer(a2, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18081));
  set_test_peer(b, 3, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
  set_test_peer(c1, 4, ipv6_address("2001:db8:abcd:1234::1"));
  set_test_peer(c2, 5, ipv6_address("2001:db8:abcd:1234:ffff:eeee:dddd:cccc"));
  set_test_peer(c3, 6, ipv6_address("2001:db8:abcd:1234:1::1"));
  set_test_peer(d, 7, ipv6_address("2001:db8:abcd:1235::1"));
  set_test_peer(hidden1, 8, net::tor_address::unknown());
  set_test_peer(hidden2, 9, net::tor_address::unknown());
  set_test_peer(e, 10, net::i2p_address::unknown());
  p2p.connections = {&a1, &a2, &b, &c1, &c2, &c3, &d, &hidden1, &hidden2, &e};

  // blocks for which no other one had to go do not count
  for (size_t i = 0; i < 300; ++i)
    ASSERT_TRUE(announce(handler, a1, i % 2, 1000));
  // nor does the first one of a proposer for a slot: every honest node passes that one on
  core.surplus_below = std::numeric_limits<uint64_t>::max();
  for (uint64_t slot = 0; slot < 300; ++slot)
    ASSERT_TRUE(announce(handler, a1, slot % 2, slot));
  // a hundred more are borne, in whichever form they come and by which connection of the host
  for (size_t i = 0; i < 100; ++i)
  {
    core.top = i % 5 == 0;
    ASSERT_TRUE(announce(handler, i % 3 ? a1 : a2, i % 2, i % 7));
  }
  EXPECT_EQ(core.looked_at, 700u);
  EXPECT_TRUE(p2p.dropped.empty());
  EXPECT_EQ(p2p.fail_score, 0u);

  // The next ones are not looked at any more. The host is dropped, and each one costs it a point:
  // it does not help it to connect again.
  ASSERT_TRUE(announce(handler, a1, false, 0));
  EXPECT_EQ(p2p.dropped, (std::vector<boost::uuids::uuid>{a1.m_connection_id}));
  EXPECT_EQ(p2p.fail_score, 1u);
  ASSERT_TRUE(announce(handler, a2, true, 299));
  EXPECT_EQ(p2p.dropped, (std::vector<boost::uuids::uuid>{a1.m_connection_id, a2.m_connection_id}));
  EXPECT_EQ(p2p.fail_score, 2u);
  EXPECT_EQ(core.looked_at, 700u);
  // (the first one for another slot still is, and it is no offence)
  ASSERT_TRUE(announce(handler, a1, true, 300));
  EXPECT_EQ(core.looked_at, 701u);
  EXPECT_EQ(p2p.dropped.size(), 2u);

  // Each address has a count of its own. (That of a peer of a hidden network is not known, so all
  // of them have one.)
  using peers = std::vector<cryptonote::cryptonote_connection_context*>;
  for (const peers& host : {peers{&b}, peers{&d}, peers{&hidden1, &hidden2}, peers{&e}})
  {
    p2p.dropped.clear();
    p2p.fail_score = 0;
    core.looked_at = 0;
    for (size_t i = 0; i < 101; ++i)
      ASSERT_TRUE(announce(handler, *host[i % host.size()], i % 2, 0));
    EXPECT_EQ(core.looked_at, 101u);
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
    ASSERT_TRUE(announce(handler, *host.back(), false, 0));
    EXPECT_EQ(core.looked_at, 101u);
    EXPECT_EQ(p2p.dropped, (std::vector<boost::uuids::uuid>{host.back()->m_connection_id}));
    EXPECT_EQ(p2p.fail_score, 1u);
    EXPECT_EQ(p2p.blamed, host.back()->m_remote_address);
  }

  // A host can take any address of its /64 network of IPv6, so what comes from the network is counted
  // together as well. But there can be honest nodes in it: when it is too much, such blocks are only
  // passed over.
  p2p.dropped.clear();
  p2p.fail_score = 0;
  core.looked_at = 0;
  for (size_t i = 0; i < 101; ++i)
    ASSERT_TRUE(announce(handler, i % 2 ? c1 : c2, i % 3, 0));
  EXPECT_EQ(core.looked_at, 101u);
  for (auto* peer : {&c1, &c2, &c3})
    for (const bool fluffy : {false, true})
      ASSERT_TRUE(announce(handler, *peer, fluffy, 0));
  EXPECT_EQ(core.looked_at, 101u);
  // (the first one for another slot is looked at)
  ASSERT_TRUE(announce(handler, c3, true, 1));
  EXPECT_EQ(core.looked_at, 102u);
  ASSERT_TRUE(announce(handler, c1, false, 1));
  EXPECT_EQ(core.looked_at, 102u);
  EXPECT_TRUE(p2p.dropped.empty());
  EXPECT_EQ(p2p.fail_score, 0u);
}

// A peer is not to blame for payments that hold on its chain and not on this node's. But when they need all of the work for a
// payment it is excused only for a certain amount: they can be made up.
TEST(cryptonote_protocol_handler, a_host_is_excused_for_some_payments_that_hold_elsewhere)
{
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  cryptonote::cryptonote_connection_context a1, a2, b, c1, c2, d;
  set_test_peer(a1, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  set_test_peer(a2, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18081));
  set_test_peer(b, 3, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
  set_test_peer(c1, 4, ipv6_address("2001:db8:abcd:1234::1"));
  set_test_peer(c2, 5, ipv6_address("2001:db8:abcd:1234:ffff:eeee:dddd:cccc"));
  set_test_peer(d, 6, net::tor_address::unknown());
  p2p.connections = {&a1, &a2, &b, &c1, &c2, &d};
  // each has 1024 bytes
  uint32_t number = 0;
  cryptonote::transaction tx = make_test_transactions(1)[0];
  tx.extra.resize(1000);
  tx.extra.resize(1000 + 1024 - cryptonote::tx_to_blob(tx).size());
  ASSERT_EQ(cryptonote::tx_to_blob(tx).size(), 1024u);
  const auto pass_on = [&](cryptonote::cryptonote_connection_context& peer, size_t count)
  {
    cryptonote::NOTIFY_NEW_TRANSACTIONS::request request{};
    for (size_t i = 0; i < count; ++i)
    {
      std::memcpy(&tx.extra[0], &++number, sizeof(number));
      request.txs.push_back(cryptonote::tx_to_blob(tx));
    }
    core.transactions_looked_at = 0;
    p2p.dropped.clear();
    EXPECT_TRUE(send_to<cryptonote::NOTIFY_NEW_TRANSACTIONS>(handler, peer, request));
  };
  const std::vector<boost::uuids::uuid> nobody;

  // for those that are refused at a glance it always is
  core.transactions_hold_elsewhere = true;
  pass_on(a1, 2000);
  EXPECT_EQ(core.transactions_looked_at, 2000u);
  EXPECT_EQ(p2p.dropped, nobody);
  // for the others up to 1 MB, by whichever connection they come
  core.that_took_work = true;
  pass_on(a1, 1000);
  EXPECT_EQ(p2p.dropped, nobody);
  pass_on(a2, 24);
  EXPECT_EQ(core.transactions_looked_at, 24u);
  EXPECT_EQ(p2p.dropped, nobody);
  // then each one costs it the connection, and what came with it is not looked at
  for (auto* peer : {&a1, &a2})
  {
    pass_on(*peer, 10);
    EXPECT_EQ(core.transactions_looked_at, 1u);
    EXPECT_EQ(p2p.dropped, (std::vector<boost::uuids::uuid>{peer->m_connection_id}));
  }
  // each address has its own amount, and so has a /64 network of IPv6
  pass_on(b, 1024);
  EXPECT_EQ(p2p.dropped, nobody);
  pass_on(c1, 1000);
  pass_on(c2, 24);
  EXPECT_EQ(p2p.dropped, nobody);
  pass_on(c1, 1);
  EXPECT_EQ(p2p.dropped, (std::vector<boost::uuids::uuid>{c1.m_connection_id}));
  pass_on(d, 1024);
  EXPECT_EQ(p2p.dropped, nobody);
  // other payments are still taken from there, and nobody is kept from connecting again
  core.that_took_work = false;
  pass_on(a1, 10);
  core.transactions_hold_elsewhere = false;
  pass_on(a1, 10);
  EXPECT_EQ(core.transactions_looked_at, 10u);
  EXPECT_EQ(p2p.dropped, nobody);
  EXPECT_EQ(p2p.fail_score, 0u);
  // (what is no payment at all is not looked at)
  core.transactions_looked_at = 0;
  cryptonote::NOTIFY_NEW_TRANSACTIONS::request request{};
  request.txs = {cryptonote::tx_to_blob(tx), cryptonote::blobdata(1024, ' ')};
  EXPECT_TRUE(send_to<cryptonote::NOTIFY_NEW_TRANSACTIONS>(handler, a1, request));
  EXPECT_EQ(core.transactions_looked_at, 0u);
  EXPECT_EQ(p2p.dropped, (std::vector<boost::uuids::uuid>{a1.m_connection_id}));
}

TEST(cryptonote_protocol_handler, a_host_is_excused_again_after_a_while)
{
  cryptonote::excused_txs txs;
  const epee::net_utils::network_address address = MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080);
  const uint64_t start = 1000000000, end = start + cryptonote::excused_txs::TIME;
  EXPECT_TRUE(txs.excuse(address, cryptonote::excused_txs::MAX_SIZE, start));
  EXPECT_FALSE(txs.excuse(address, 1, start));
  EXPECT_FALSE(txs.excuse(address, 1, end - 1));
  EXPECT_TRUE(txs.excuse(address, cryptonote::excused_txs::MAX_SIZE, end));
  EXPECT_FALSE(txs.excuse(address, 1, end + 1));
}

TEST(cryptonote_protocol_handler, surplus_blocks_that_come_by_way_of_the_download_are_counted)
{
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  core.known.data[0] = 1;
  core.surplus_below = 5000;

  cryptonote::transaction tx{};
  tx.version = 1;
  tx.vin.push_back(cryptonote::txin_gen{1});

  // The peer has new blocks for the slots on top of a block that the node has, and the node
  // downloads them. The last one names a transaction if the node finds transactions bad.
  // 'gone': the peer leaves before the node has looked at them. 'refused': the node does not look at them.
  const auto download = [&](surplus_blocks_test_handler& handler, cryptonote::cryptonote_connection_context& peer, const std::vector<uint64_t>& slots, bool gone, bool refused = false)
  {
    std::vector<crypto::hash> ids{core.known};
    std::vector<cryptonote::block_complete_entry> blocks;
    for (size_t i = 0; i < slots.size(); ++i)
    {
      crypto::hash id;
      cryptonote::block_complete_entry entry{};
      std::vector<crypto::hash> tx_hashes;
      if (core.transactions_are_bad && i + 1 == slots.size())
      {
        tx_hashes.push_back(cryptonote::get_transaction_hash(tx));
        entry.txs.push_back(cryptonote::tx_to_blob(tx));
      }
      entry.block = make_test_block(8 + i, ids.back(), slots[i], id, tx_hashes);
      blocks.push_back(entry);
      ids.push_back(id);
    }
    const size_t looked_at = core.looked_at;
    ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, peer, blocks, gone));
    ASSERT_EQ(core.looked_at, refused ? looked_at : looked_at + slots.size() - (core.transactions_are_bad ? 1 : 0));
  };

  // an honest chain, however long it is: every block is the first one of its proposer for its slot
  {
    surplus_blocks_test_handler handler{core, &p2p, true};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    cryptonote::cryptonote_connection_context peer;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    for (uint64_t i = 0; i < 100; ++i)
      ASSERT_NO_FATAL_FAILURE(download(handler, peer, {3 * i, 3 * i + 1, 3 * i + 2}, false)) << i;
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
    // What is downloaded is passed on to nobody. Another block of such a proposer for such a slot,
    // which comes without being asked for, still is.
    EXPECT_EQ(p2p.passed_on, 0u);
    cryptonote::cryptonote_connection_context other;
    set_test_peer(other, 200, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 200, 18080));
    p2p.connections = {&peer, &other};
    ASSERT_TRUE(announce(handler, peer, false, 299));
    EXPECT_EQ(p2p.passed_on, 1u);
  }

  // The same slots again and again. Whether the surplus blocks are the last ones makes no
  // difference, and neither does what becomes of the blocks above them, or whether the peer waits
  // for the end.
  enum class above { nothing, refused_block, bad_transaction };
  uint8_t id = 1;
  for (const above last : {above::nothing, above::refused_block, above::bad_transaction})
    for (const bool gone : {false, true})
    {
      SCOPED_TRACE(testing::Message() << "above: " << (int)last << ", gone: " << gone);
      surplus_blocks_test_handler handler{core, &p2p, true};
      ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
      cryptonote::cryptonote_connection_context peer;
      ++id;
      set_test_peer(peer, id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, id, 18080));
      p2p.connections = {&peer};
      p2p.dropped.clear();
      p2p.fail_score = 0;
      std::vector<uint64_t> two{7, 8}, one{7};
      core.refused_from = last == above::refused_block ? 9 : std::numeric_limits<uint64_t>::max();
      core.transactions_are_bad = last == above::bad_transaction;
      // (what the host sent without being asked is added to it)
      for (size_t i = 0; i < 21; ++i)
        ASSERT_TRUE(announce(handler, peer, i % 2, 7));
      if (last != above::nothing)
      {
        two.push_back(9);
        one.push_back(9);
      }
      // (a bad transaction costs the peer its connection, and its host a point)
      const unsigned points = last == above::bad_transaction ? 1 : 0;
      for (size_t i = 0; i < 40; ++i)
      {
        ASSERT_NO_FATAL_FAILURE(download(handler, peer, two, gone)) << i;
        ASSERT_EQ(p2p.dropped.size(), gone ? 0u : points) << i;
        ASSERT_EQ(p2p.fail_score, points) << i;
        p2p.fail_score = 0;
        p2p.dropped.clear();
      }
      ASSERT_NO_FATAL_FAILURE(download(handler, peer, one, gone));
      ASSERT_EQ(p2p.fail_score, points);
      p2p.dropped.clear();
      // that was the hundredth: from now on nothing is looked at, and each time costs the host a point
      for (const auto& slots : {one, two})
      {
        p2p.fail_score = 0;
        p2p.dropped.clear();
        ASSERT_NO_FATAL_FAILURE(download(handler, peer, slots, gone, true));
        EXPECT_EQ(p2p.fail_score, 1u);
        EXPECT_EQ(p2p.blamed, peer.m_remote_address);
        EXPECT_EQ(p2p.dropped.size(), gone ? 0u : 1u);
      }
    }
  core.refused_from = std::numeric_limits<uint64_t>::max();
  core.transactions_are_bad = false;

  // Too many came from another address of the peer's network. What the peer announces is passed over
  // then, but the chain can be fetched from it, also when one of those blocks is on it. The peer
  // itself has the same limit as every other one.
  {
    surplus_blocks_test_handler handler{core, &p2p, true};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    cryptonote::cryptonote_connection_context other, peer;
    set_test_peer(other, 100, ipv6_address("2001:db8:abcd:1234::1"));
    set_test_peer(peer, 101, ipv6_address("2001:db8:abcd:1234::2"));
    p2p.connections = {&other, &peer};
    p2p.fail_score = 0;
    p2p.dropped.clear();
    for (size_t i = 0; i < 101; ++i)
      ASSERT_TRUE(announce(handler, other, i % 2, 7));
    const size_t looked_at = core.looked_at;
    ASSERT_TRUE(announce(handler, peer, false, 7));
    EXPECT_EQ(core.looked_at, looked_at);
    for (size_t i = 0; i < 101; ++i)
      ASSERT_NO_FATAL_FAILURE(download(handler, peer, {7, 8 + i}, false)) << i;
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
    ASSERT_NO_FATAL_FAILURE(download(handler, peer, {4, 7}, false, true));
    EXPECT_EQ(p2p.dropped, (std::vector<boost::uuids::uuid>{peer.m_connection_id}));
    EXPECT_EQ(p2p.fail_score, 1u);
    EXPECT_EQ(p2p.blamed, peer.m_remote_address);
  }
}

TEST(cryptonote_protocol_handler, surplus_blocks_that_could_not_be_written_are_not_counted)
{
  for (const bool can_write : {true, false})
  {
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    cryptonote::cryptonote_connection_context peer;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    p2p.connections = {&peer};
    core.surplus_below = std::numeric_limits<uint64_t>::max();
    for (size_t i = 0; i < 100; ++i)
      ASSERT_TRUE(announce(handler, peer, i % 2, 0));

    // With the next one the peer reaches its limit. But it has nothing to do with it when the
    // database cannot take the block: then it is not beyond the limit with one more.
    core.can_write = can_write;
    ASSERT_TRUE(announce(handler, peer, true, 0));
    EXPECT_EQ(core.looked_at, 101u);
    EXPECT_TRUE(p2p.dropped.empty());
    ASSERT_TRUE(announce(handler, peer, false, 0));
    EXPECT_EQ(core.looked_at, 101u);
    EXPECT_EQ(p2p.dropped.size(), can_write ? 1u : 0u);
    EXPECT_EQ(p2p.fail_score, can_write ? 1u : 0u);
  }
}

// Whoever has not shaken hands yet has not even said which network it belongs to. It gets no answer,
// and what it sends is not looked at.
TEST(cryptonote_protocol_handler, nothing_is_answered_before_the_handshake)
{
  using state = cryptonote::cryptonote_connection_context::state;
  const std::vector<cryptonote::transaction> txs = make_test_transactions(2);
  for (const bool before : {true, false})
  {
    SCOPED_TRACE(before);
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    cryptonote::cryptonote_connection_context peer;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    if (before)
      peer.m_state = state::state_before_handshake;
    p2p.connections = {&peer};
    core.known.data[0] = 1;
    core.in_chain = {txs[0]};
    core.in_pool = txs;
    crypto::hash id;
    core.side_block = make_test_block(7, crypto::null_hash, 0, id, {cryptonote::get_transaction_hash(txs[0])});

    cryptonote::NOTIFY_GET_TXPOOL_COMPLEMENT::request pool{};
    pool.hashes.push_back(cryptonote::get_transaction_hash(txs[0]));
    EXPECT_TRUE(send_to<cryptonote::NOTIFY_GET_TXPOOL_COMPLEMENT>(handler, peer, pool));
    if (!before)
    {
      cryptonote::NOTIFY_NEW_TRANSACTIONS::request answer{};
      ASSERT_TRUE(read_sent<cryptonote::NOTIFY_NEW_TRANSACTIONS>(std::move(p2p.message), answer));
      EXPECT_EQ(answer.txs, std::vector<cryptonote::blobdata>{cryptonote::tx_to_blob(txs[1])});
    }
    cryptonote::NOTIFY_REQUEST_CHAIN::request chain{};
    chain.block_ids.push_back(core.known);
    EXPECT_TRUE(send_to<cryptonote::NOTIFY_REQUEST_CHAIN>(handler, peer, chain));
    cryptonote::NOTIFY_REQUEST_GET_OBJECTS::request objects{};
    objects.blocks.push_back(core.known);
    EXPECT_TRUE(send_to<cryptonote::NOTIFY_REQUEST_GET_OBJECTS>(handler, peer, objects));
    cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::request missing{};
    missing.block_hash = id;
    missing.missing_tx_indices.push_back(0);
    EXPECT_TRUE(send_to<cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX>(handler, peer, missing));
    const std::vector<int> answers{cryptonote::NOTIFY_NEW_TRANSACTIONS::ID, cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::ID,
      cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::ID, cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::ID};
    EXPECT_EQ(p2p.asked, before ? std::vector<int>{} : answers);

    EXPECT_TRUE(announce(handler, peer, true, 1));
    EXPECT_TRUE(announce(handler, peer, false, 2));
    cryptonote::NOTIFY_NEW_TRANSACTIONS::request new_txs{};
    new_txs.txs.push_back(cryptonote::tx_to_blob(txs[0]));
    EXPECT_TRUE(send_to<cryptonote::NOTIFY_NEW_TRANSACTIONS>(handler, peer, new_txs));
    cryptonote::NOTIFY_POS_MESSAGES::request votes{};
    votes.attestations = {make_test_vote()};
    EXPECT_TRUE(send_to<cryptonote::NOTIFY_POS_MESSAGES>(handler, peer, votes));
    EXPECT_EQ(core.looked_at, before ? 0u : 2u);
    EXPECT_EQ(core.transactions_looked_at, before ? 0u : 1u);
    EXPECT_EQ(core.pos_messages, before ? 0u : 1u);
  }
}

// Whichever of its transactions come with an announced block, and in whichever form it comes: it is
// passed on with all of them. If the node does not have one, it asks the peer for it. So it does if
// it has one that a user has just sent, and that is still a secret: the peer could want to find that
// out.
TEST(cryptonote_protocol_handler, an_announced_block_is_passed_on_with_all_its_transactions)
{
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  cryptonote::cryptonote_connection_context sender, other;
  set_test_peer(sender, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  set_test_peer(other, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
  p2p.connections = {&sender, &other};

  const std::vector<cryptonote::transaction> txs = make_test_transactions(3);
  std::vector<crypto::hash> hashes;
  std::vector<cryptonote::blobdata> blobs;
  for (const auto& tx : txs)
  {
    hashes.push_back(cryptonote::get_transaction_hash(tx));
    blobs.push_back(cryptonote::tx_to_blob(tx));
  }

  const auto send = [&](bool fluffy, const cryptonote::blobdata& block, const std::vector<cryptonote::blobdata>& with)
  {
    cryptonote::NOTIFY_NEW_BLOCK::request request{};
    request.b.block = block;
    request.b.txs = with;
    request.current_blockchain_height = 8;
    if (!fluffy)
      return send_to<cryptonote::NOTIFY_NEW_BLOCK>(handler, sender, request);
    cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request fluffy_request{};
    fluffy_request.b = request.b;
    fluffy_request.current_blockchain_height = 8;
    return send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, sender, fluffy_request);
  };

  uint64_t slot = 0;
  for (const uint8_t version : {uint8_t(1), uint8_t(HF_VERSION_ETH_POS)})
    for (const bool fluffy : {false, true})
      for (unsigned int which = 0; which < 16; ++which)
      {
        const bool secret = which & 8;
        SCOPED_TRACE(testing::Message() << "version " << (int)version << ", fluffy: " << fluffy << ", transactions: " << (which & 7) << ", secret: " << secret);
        core.secret = secret ? hashes[1] : crypto::null_hash;
        // the first one is on the main chain, the second one is in the pool, the third one is not here
        core.in_chain = {txs[0]};
        core.in_pool = {txs[1]};
        core.top = version < HF_VERSION_ETH_POS;
        core.looked_at = 0;
        p2p.asked.clear();
        p2p.passed_on = 0;

        crypto::hash id;
        const cryptonote::blobdata block = make_test_block(7, crypto::null_hash, ++slot, id, hashes, 5, version);
        std::vector<cryptonote::blobdata> with;
        for (size_t i = 0; i < blobs.size(); ++i)
          if (which >> i & 1)
            with.push_back(blobs[i]);
        ASSERT_TRUE(send(fluffy, block, with));
        const std::vector<uint64_t> not_here = secret ? std::vector<uint64_t>{1, 2} : std::vector<uint64_t>{2};
        if (std::any_of(not_here.begin(), not_here.end(), [&](uint64_t i) { return !(which >> i & 1); }))
        {
          // (all of them, since nothing is kept of what has come)
          EXPECT_EQ(core.looked_at, 0u);
          EXPECT_EQ(p2p.passed_on, 0u);
          ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::ID});
          cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::request request{};
          ASSERT_TRUE(read_sent<cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX>(std::move(p2p.message), request));
          EXPECT_EQ(request.block_hash, id);
          EXPECT_EQ(request.missing_tx_indices, not_here);
          with.clear();
          for (const uint64_t i : not_here)
            with.push_back(blobs[i]);
          ASSERT_TRUE(send(true, block, with));
        }
        EXPECT_EQ(core.looked_at, 1u);
        EXPECT_EQ(p2p.passed_on, 1u);
        cryptonote::NOTIFY_NEW_BLOCK::request passed_on{};
        ASSERT_TRUE(read_sent<cryptonote::NOTIFY_NEW_BLOCK>(std::move(p2p.last_passed_on), passed_on));
        EXPECT_EQ(passed_on.b.block, block);
        EXPECT_EQ(passed_on.b.txs, blobs);
        EXPECT_TRUE(p2p.dropped.empty());
        EXPECT_EQ(p2p.fail_score, 0u);
      }
}

namespace
{
  // three transactions, and an announced block that names them
  struct block_with_transactions
  {
    std::vector<cryptonote::transaction> txs = make_test_transactions(3);
    std::vector<crypto::hash> hashes;
    std::vector<cryptonote::blobdata> blobs;

    block_with_transactions()
    {
      for (const auto& tx : txs)
      {
        hashes.push_back(cryptonote::get_transaction_hash(tx));
        blobs.push_back(cryptonote::tx_to_blob(tx));
      }
    }
    bool announce(surplus_blocks_test_handler& handler, cryptonote::cryptonote_connection_context& peer, bool fluffy, const cryptonote::blobdata& block, const std::vector<cryptonote::blobdata>& with) const
    {
      cryptonote::NOTIFY_NEW_BLOCK::request request{};
      request.b.block = block;
      request.b.txs = with;
      request.current_blockchain_height = 8;
      if (!fluffy)
        return send_to<cryptonote::NOTIFY_NEW_BLOCK>(handler, peer, request);
      cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request fluffy_request{};
      fluffy_request.b = request.b;
      fluffy_request.current_blockchain_height = 8;
      return send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, peer, fluffy_request);
    }
  };

  std::set<crypto::hash> hashes_of(const std::vector<cryptonote::transaction>& txs)
  {
    std::set<crypto::hash> ids;
    for (const auto& tx : txs)
      ids.insert(cryptonote::get_transaction_hash(tx));
    return ids;
  }
}

// The transactions that come with a block get into the pool past most of its checks. They stay there
// only if the block is taken. And who is to blame for a block that is not taken depends on the reason.
TEST(cryptonote_protocol_handler, transactions_of_a_block_that_is_not_taken_leave_the_pool)
{
  using outcome = surplus_blocks_test_core::outcome;
  const block_with_transactions test;
  uint64_t slot = 0;
  uint8_t id = 0;
  for (const uint8_t version : {uint8_t(1), uint8_t(HF_VERSION_ETH_POS)})
    for (const outcome becomes : {outcome::taken, outcome::failed, outcome::failed_on_the_chain, outcome::transaction_lost, outcome::node_failed, outcome::on_unknown_block})
      for (const char way : {'w', 'f', 'd'})  // the whole block, or one without its transactions, is announced; or it is downloaded
      {
        SCOPED_TRACE(testing::Message() << "version " << (int)version << ", outcome " << (int)becomes << ", way " << way);
        surplus_blocks_test_core core;
        surplus_blocks_test_p2p p2p;
        surplus_blocks_test_handler handler{core, &p2p, true};
        ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
        cryptonote::cryptonote_connection_context sender, other;
        ++id;
        set_test_peer(sender, id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, id, 18080));
        set_test_peer(other, 255, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 255, 18080));
        p2p.connections = {&sender, &other};
        core.known.data[0] = 1;
        core.becomes = becomes;
        core.top = version < HF_VERSION_ETH_POS;
        core.in_pool = {test.txs[0]};    // this one came by itself

        crypto::hash block_id;
        cryptonote::block_complete_entry entry{};
        entry.block = make_test_block(8, core.known, ++slot, block_id, test.hashes, 5, version);
        entry.txs = test.blobs;
        if (way == 'd')
          ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, sender, {entry}));
        else
          ASSERT_TRUE(test.announce(handler, sender, way == 'f', entry.block, entry.txs));

        EXPECT_EQ(core.looked_at, 1u);
        EXPECT_EQ(core.transactions_looked_at, 3u);
        const bool taken = becomes == outcome::taken;
        EXPECT_EQ(hashes_of(core.in_pool), taken ? hashes_of(test.txs) : hashes_of({test.txs[0]}));
        EXPECT_EQ(p2p.passed_on, taken && way != 'd' ? 1u : 0u);
        // A block that could not join the main chain may have been passed on by an honest node, which
        // had it beside its own main chain. But no honest node has such a block to download.
        const bool blamed = becomes == outcome::failed || (way == 'd' && (becomes == outcome::failed_on_the_chain || becomes == outcome::on_unknown_block));
        // (after an error of its own the node starts the download again, with a new connection)
        const bool anew = way == 'd' && becomes == outcome::node_failed;
        EXPECT_EQ(p2p.dropped.size(), blamed || anew ? 1u : 0u);
        EXPECT_EQ(p2p.fail_score, blamed ? 1u : 0u);
        if (way != 'd')
        {
          // what is missing is asked for: the blocks below it, or the transactions that have left the pool again
          std::vector<int> asked;
          if (becomes == outcome::on_unknown_block)
            asked = {cryptonote::NOTIFY_REQUEST_CHAIN::ID};
          else if (becomes == outcome::transaction_lost)
          {
            asked = {cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::ID};
            cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::request request{};
            ASSERT_TRUE(read_sent<cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX>(std::move(p2p.message), request));
            EXPECT_EQ(request.block_hash, block_id);
            EXPECT_EQ(request.missing_tx_indices, (std::vector<uint64_t>{1, 2}));
          }
          EXPECT_EQ(p2p.asked, asked);
        }
      }
}

// Between the look for the transactions of an announced block and the look at the block, one of them can
// leave the pool: a bad block that had brought it is given up, for example. The peer sends it then.
TEST(cryptonote_protocol_handler, an_announced_block_whose_transaction_got_lost_is_asked_for_again)
{
  const block_with_transactions test;
  uint64_t slot = 0;
  for (const uint8_t version : {uint8_t(1), uint8_t(HF_VERSION_ETH_POS)})
    for (const bool fluffy : {false, true})
      for (const bool by_itself : {false, true})    // the other two came by themselves, or with the block
      {
        SCOPED_TRACE(testing::Message() << "version " << (int)version << ", fluffy: " << fluffy << ", by itself: " << by_itself);
        surplus_blocks_test_core core;
        surplus_blocks_test_p2p p2p;
        surplus_blocks_test_handler handler{core, &p2p, true};
        cryptonote::cryptonote_connection_context sender, other;
        set_test_peer(sender, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
        set_test_peer(other, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
        p2p.connections = {&sender, &other};
        core.in_pool = {test.txs[1]};
        if (by_itself)
          core.in_pool = test.txs;
        core.leaves_the_pool = test.hashes[1];

        crypto::hash block_id;
        const cryptonote::blobdata block = make_test_block(7, crypto::null_hash, ++slot, block_id, test.hashes, 5, version);
        ASSERT_TRUE(test.announce(handler, sender, fluffy, block, {test.blobs[0], test.blobs[2]}));
        EXPECT_EQ(core.looked_at, 1u);
        EXPECT_EQ(p2p.passed_on, 0u);
        EXPECT_EQ(hashes_of(core.in_pool), by_itself ? (std::set<crypto::hash>{test.hashes[0], test.hashes[2]}) : std::set<crypto::hash>{});
        EXPECT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::ID});
        cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::request request{};
        ASSERT_TRUE(read_sent<cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX>(std::move(p2p.message), request));
        EXPECT_EQ(request.block_hash, block_id);
        EXPECT_EQ(request.missing_tx_indices, by_itself ? std::vector<uint64_t>{1} : (std::vector<uint64_t>{0, 1, 2}));

        // the answer
        std::vector<cryptonote::blobdata> answer;
        for (const uint64_t i : request.missing_tx_indices)
          answer.push_back(test.blobs[i]);
        ASSERT_TRUE(test.announce(handler, sender, true, block, answer));
        EXPECT_EQ(core.looked_at, 2u);
        EXPECT_EQ(p2p.passed_on, 1u);
        EXPECT_EQ(hashes_of(core.in_pool), hashes_of(test.txs));
        EXPECT_EQ(p2p.asked.size(), 1u);

        // If nothing is missing, to ask for it once more does not help: the block comes by way of the download.
        core.becomes = surplus_blocks_test_core::outcome::transaction_lost;
        ASSERT_TRUE(test.announce(handler, sender, fluffy, make_test_block(7, crypto::null_hash, ++slot, block_id, test.hashes, 5, version), {}));
        EXPECT_EQ(core.looked_at, 3u);
        ASSERT_EQ(p2p.asked.size(), 2u);
        EXPECT_EQ(p2p.asked[1], int(cryptonote::NOTIFY_REQUEST_CHAIN::ID));
        EXPECT_EQ(sender.m_state, cryptonote::cryptonote_connection_context::state_synchronizing);
        EXPECT_TRUE(p2p.dropped.empty());
        EXPECT_EQ(p2p.fail_score, 0u);
      }
}

// Nobody takes a block with a transaction that is bad in itself, so no honest node has it to pass on.
// (To find that out is a lot of work: a block can name hundreds of transactions.)
TEST(cryptonote_protocol_handler, a_block_with_a_bad_transaction_costs_a_point)
{
  const block_with_transactions test;
  uint64_t slot = 0;
  for (const uint8_t version : {uint8_t(1), uint8_t(HF_VERSION_ETH_POS)})
    for (const char way : {'w', 'f', 'd'})
      for (const bool fault : {true, false})    // or it is this node that could not take them
      {
        SCOPED_TRACE(testing::Message() << "version " << (int)version << ", way " << way << ", fault: " << fault);
        surplus_blocks_test_core core;
        surplus_blocks_test_p2p p2p;
        surplus_blocks_test_handler handler{core, &p2p, true};
        ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
        cryptonote::cryptonote_connection_context sender, other;
        set_test_peer(sender, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
        set_test_peer(other, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
        p2p.connections = {&sender};
        core.known.data[0] = 1;
        core.transactions_are_bad = true;
        core.but_it_is_not_their_fault = !fault;

        crypto::hash block_id;
        cryptonote::block_complete_entry entry{};
        entry.block = make_test_block(8, core.known, ++slot, block_id, test.hashes, 5, version);
        entry.txs = test.blobs;
        if (way == 'd')
          ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, sender, {entry}));
        else
          ASSERT_TRUE(test.announce(handler, sender, way == 'f', entry.block, entry.txs));
        EXPECT_EQ(core.transactions_looked_at, 3u);
        EXPECT_EQ(core.looked_at, 0u);
        EXPECT_TRUE(core.in_pool.empty());
        // (the download from it cannot go on in either case)
        EXPECT_EQ(p2p.dropped.size(), fault || way == 'd' ? 1u : 0u);
        EXPECT_EQ(p2p.fail_score, fault ? 1u : 0u);
        EXPECT_EQ(bool(sender.m_fetch_later), !fault && way != 'd');
        // If this node could not take them, it does not try again at once with the next one
        if (way == 'd')
          ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, other, {entry}));
        else
          ASSERT_TRUE(test.announce(handler, other, way == 'f', entry.block, entry.txs));
        EXPECT_EQ(core.transactions_looked_at, fault ? 6u : 3u);
        EXPECT_EQ(p2p.dropped.size(), fault ? 2u : way == 'd' ? 1u : 0u);
        // nor with a block that is announced after a downloaded one
        core.transactions_are_bad = false;
        if (way == 'd')
        {
          other.m_state = cryptonote::cryptonote_connection_context::state_normal;
          ASSERT_TRUE(announce(handler, other, true, ++slot, 5, version));
          EXPECT_EQ(core.looked_at, fault ? 1u : 0u);
          EXPECT_EQ(bool(other.m_fetch_later), !fault);
        }
      }
}

// A node that has lost a transaction of a downloaded block tries it again after a pause, together with
// the blocks that came with it. What it found out about those counts if the database has taken them.
TEST(cryptonote_protocol_handler, a_downloaded_block_whose_transaction_got_lost_is_tried_again)
{
  using outcome = surplus_blocks_test_core::outcome;
  struct node
  {
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    cryptonote::cryptonote_connection_context peer, other;
  };
  // (or the node loses the state of its chain's end while it is at the blocks)
  node plain, limit_reached, unwritten, stateless;
  const block_with_transactions test;
  crypto::hash known{}, below_id, block_id;
  known.data[0] = 1;
  cryptonote::block_complete_entry below{}, entry{};
  below.block = make_test_block(8, known, 7, below_id);
  entry.block = make_test_block(9, below_id, 9, block_id, test.hashes);
  entry.txs = test.blobs;
  uint8_t id = 0;
  for (node* n : {&plain, &limit_reached, &unwritten, &stateless})
  {
    SCOPED_TRACE(testing::Message() << "node " << (int)++id);
    ASSERT_TRUE(n->handler.init(boost::program_options::variables_map{}));
    set_test_peer(n->peer, id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, id, 18080));
    set_test_peer(n->other, 100 + id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 100 + id, 18080));
    n->p2p.connections = {&n->peer};
    n->core.known = known;
    if (n != &plain)
    {
      // with the lower one of the two blocks the peer has sent as many surplus blocks as it may
      n->core.surplus_below = 8;
      for (size_t i = 0; i < 100; ++i)
        ASSERT_TRUE(announce(n->handler, n->peer, i % 2, 7));
    }
    n->core.looked_at = 0;
    n->core.becomes = n == &stateless ? outcome::node_failed : outcome::transaction_lost;
    n->core.becomes_from = 9;
    n->core.can_write = n != &unwritten;
    if (n == &stateless)
      n->core.in_between = [n]() { n->core.state_lost = true; };
    ASSERT_NO_FATAL_FAILURE(download_from(n->handler, n->core, n->p2p, n->peer, {below, entry}));
    EXPECT_EQ(n->core.looked_at, n == &stateless ? 1u : 2u);
    EXPECT_TRUE(n->core.in_pool.empty());
    EXPECT_TRUE(n->p2p.dropped.empty());
    n->core.becomes = outcome::taken;
    n->core.can_write = true;
    n->core.state_lost = false;
    // The blocks wait for a while. Other peers' new blocks do so only if the database could not write
    n->core.looked_at = 2;
    ASSERT_TRUE(announce(n->handler, n->other, true, 50 + id));
    EXPECT_EQ(n->core.looked_at, n == &unwritten ? 2u : 3u);
    n->core.looked_at = 2;
    ++n->peer.m_callback_request_count;
    ASSERT_TRUE(n->handler.on_callback(n->peer));
    EXPECT_EQ(n->core.looked_at, 2u);
  }

  for (size_t i = 0; i < 100 && !(plain.core.has.count(block_id) && unwritten.core.has.count(block_id) && stateless.core.has.count(block_id) && limit_reached.p2p.dropped.size()); ++i)
  {
    boost::this_thread::sleep_for(boost::chrono::milliseconds(100));
    for (node* n : {&plain, &limit_reached, &unwritten, &stateless})
    {
      ++n->peer.m_callback_request_count;
      ASSERT_TRUE(n->handler.on_callback(n->peer));
    }
  }
  for (const node* n : {&plain, &unwritten, &stateless})
  {
    SCOPED_TRACE(n == &plain ? "plain" : n == &unwritten ? "unwritten" : "stateless");
    EXPECT_EQ(n->core.looked_at, 4u);
    EXPECT_TRUE(n->core.has.count(block_id));
    EXPECT_EQ(hashes_of(n->core.in_pool), hashes_of(test.txs));
    EXPECT_TRUE(n->p2p.dropped.empty());
    EXPECT_EQ(n->p2p.fail_score, 0u);
  }
  EXPECT_EQ(limit_reached.core.looked_at, 2u);
  EXPECT_FALSE(limit_reached.core.has.count(block_id));
  EXPECT_TRUE(limit_reached.core.in_pool.empty());
  EXPECT_EQ(limit_reached.p2p.dropped.size(), 1u);
  EXPECT_EQ(limit_reached.p2p.fail_score, 1u);
}

// An honest node can have a chain on which this node cannot go on: one that stopped before the others left its last block
// behind for good, or one whose clock is right when this node's is not. The download from it ends, and that is all.
TEST(cryptonote_protocol_handler, a_download_that_cannot_go_on_is_no_offence)
{
  using outcome = surplus_blocks_test_core::outcome;
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, ids[3];
  known.data[0] = 1;
  cryptonote::block_complete_entry blocks[3]{};
  for (size_t i = 0; i < 3; ++i)
    blocks[i].block = make_test_block(8 + i, i ? ids[i - 1] : known, 7 + i, ids[i]);

  for (const outcome becomes : {outcome::before_final, outcome::too_early, outcome::on_unknown_block})
  {
    SCOPED_TRACE(testing::Message() << "outcome " << (int)becomes);
    const bool ends_well = becomes != outcome::on_unknown_block;
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.known = known;
    core.becomes = becomes;
    core.becomes_from = 8;
    cryptonote::cryptonote_connection_context peer;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, peer, {blocks[0], blocks[1], blocks[2]}));
    // the block below was taken, and the one above was not looked at
    EXPECT_EQ(core.looked_at, 2u);
    EXPECT_EQ(core.has, std::set<crypto::hash>{ids[0]});
    EXPECT_EQ(p2p.dropped.size(), ends_well ? 0u : 1u);
    EXPECT_EQ(p2p.fail_score, ends_well ? 0u : 1u);
    if (!ends_well)
      continue;
    // the connection stays, and no more blocks are asked of the peer
    EXPECT_EQ(peer.m_state, state::state_normal);
    EXPECT_EQ(std::count(p2p.asked.begin(), p2p.asked.end(), int(cryptonote::NOTIFY_REQUEST_CHAIN::ID)), 0);
    EXPECT_EQ(std::count(p2p.asked.begin(), p2p.asked.end(), int(cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID)), 0);
    // until it names a block that this node does not have: by then the other one may have got its time
    core.becomes = outcome::taken;
    ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, peer, {blocks[0], blocks[1], blocks[2]}));
    EXPECT_EQ(core.has, (std::set<crypto::hash>{ids[0], ids[1], ids[2]}));
    EXPECT_EQ(peer.m_state, state::state_normal);
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
  }

  // The block comes from another peer than the one whose thread adds it.
  for (const outcome becomes : {outcome::before_final, outcome::too_early})
  {
    SCOPED_TRACE(testing::Message() << "outcome " << (int)becomes << ", two peers");
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.known = known;
    core.remembers = true;
    core.blocks_in_a_span = 1;
    core.becomes = becomes;
    core.becomes_from = 8;
    cryptonote::cryptonote_connection_context first, second;
    set_test_peer(first, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    set_test_peer(second, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
    p2p.connections = {&first, &second};
    cryptonote::CORE_SYNC_DATA data{};
    data.current_height = 10;
    data.top_id = ids[1];
    cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request chain{};
    chain.start_height = 7;
    chain.total_height = 10;
    chain.cumulative_difficulty = 1;
    chain.m_block_ids = {known, ids[0], ids[1]};
    // each peer is asked for one of the two blocks
    for (auto* peer : {&first, &second})
    {
      ASSERT_TRUE(handler.process_payload_sync_data(data, *peer, false));
      ASSERT_TRUE(handler.on_callback(*peer));
      p2p.asked.clear();
      ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, *peer, chain));
      ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID});
      cryptonote::NOTIFY_REQUEST_GET_OBJECTS::request asked_for{};
      ASSERT_TRUE(read_sent<cryptonote::NOTIFY_REQUEST_GET_OBJECTS>(p2p.message.clone(), asked_for));
      ASSERT_EQ(asked_for.blocks, std::vector<crypto::hash>{peer == &first ? ids[0] : ids[1]});
    }
    // the upper one is here before the lower one, and waits for it
    cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::request objects{};
    objects.current_blockchain_height = 10;
    objects.blocks = {blocks[1]};
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_GET_OBJECTS>(handler, second, objects));
    ASSERT_EQ(core.looked_at, 0u);
    objects.blocks = {blocks[0]};
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_GET_OBJECTS>(handler, first, objects));
    EXPECT_EQ(core.looked_at, 2u);
    EXPECT_EQ(core.has, std::set<crypto::hash>{ids[0]});
    // the download goes on, for a few rounds, and ends for both
    for (size_t i = 0; i < 10; ++i)
      for (auto* peer : {&first, &second})
        if (peer->m_state != state::state_normal && !peer->m_expect_response)
        {
          ++peer->m_callback_request_count;
          ASSERT_TRUE(handler.on_callback(*peer));
        }
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
    EXPECT_EQ(second.m_state, state::state_normal);
  }
}

// A download can end at a block, for one reason or another. What the peer has sent after that block is of no use then, whether the
// peer is still there or not. What the others have is fetched all the same.
TEST(cryptonote_protocol_handler, nothing_stays_in_the_queue_after_a_download_has_ended)
{
  using outcome = surplus_blocks_test_core::outcome;
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, id, good[2], bad[3];
  known.data[0] = 1;
  cryptonote::block_complete_entry below{}, good_blocks[2]{}, bad_blocks[3]{};
  below.block = make_test_block(8, known, 7, id);
  for (size_t i = 0; i < 2; ++i)
    good_blocks[i].block = make_test_block(9 + i, i ? good[i - 1] : id, 8 + i, good[i]);
  for (size_t i = 0; i < 3; ++i)
    bad_blocks[i].block = make_test_block(9 + i, i ? bad[i - 1] : id, 100 + i, bad[i]);
  // the peer was asked for this block, and brings it
  const auto brings = [](surplus_blocks_test_handler& handler, surplus_blocks_test_p2p& p2p, cryptonote::cryptonote_connection_context& peer,
      const cryptonote::block_complete_entry& block, const crypto::hash& block_id)
  {
    cryptonote::NOTIFY_REQUEST_GET_OBJECTS::request asked_for{};
    ASSERT_FALSE(p2p.asked.empty());
    ASSERT_EQ(p2p.asked.back(), int(cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID));
    ASSERT_TRUE(read_sent<cryptonote::NOTIFY_REQUEST_GET_OBJECTS>(p2p.message.clone(), asked_for));
    ASSERT_EQ(asked_for.blocks, std::vector<crypto::hash>{block_id});
    p2p.asked.clear();
    ASSERT_NO_FATAL_FAILURE(send_blocks(handler, peer, 11, {block}));
  };

  for (const outcome becomes : {outcome::too_early, outcome::before_final, outcome::node_failed, outcome::failed, outcome::on_unknown_block})
    for (const char* who : {"itself", "another one", "another one, and it has gone"})   // whose thread comes to the block
      for (const bool can_write : {true, false})
      {
        SCOPED_TRACE(testing::Message() << "outcome " << (int)becomes << ", " << who << ", can write: " << can_write);
        const bool itself = who == std::string("itself"), gone = who == std::string("another one, and it has gone");
        const bool goes_on = becomes == outcome::too_early || becomes == outcome::before_final;
        surplus_blocks_test_core core;
        surplus_blocks_test_p2p p2p;
        surplus_blocks_test_handler handler{core, &p2p};
        ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
        core.known = known;
        core.remembers = true;
        core.blocks_in_a_span = 1;
        core.becomes = becomes;
        core.becomes_from = 100;
        core.each_time = [&]() { core.can_write = can_write || core.looked_at == 1; };
        cryptonote::cryptonote_connection_context first, second;
        set_test_peer(first, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
        set_test_peer(second, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
        p2p.connections = {&first, &second};
        std::vector<crypto::hash> asked_for;
        if (itself)
        {
          ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, second, {known, id, bad[0], bad[1], bad[2]}, asked_for));
          ASSERT_NO_FATAL_FAILURE(brings(handler, p2p, second, below, id));
          ASSERT_NO_FATAL_FAILURE(brings(handler, p2p, second, bad_blocks[0], bad[0]));
        }
        else
        {
          ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, first, {known, id, good[0], good[1]}, asked_for));
          ASSERT_EQ(asked_for, std::vector<crypto::hash>{id});
          ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, second, {known, id, bad[0], bad[1]}, asked_for));
          ASSERT_NO_FATAL_FAILURE(brings(handler, p2p, second, bad_blocks[0], bad[0]));
          ASSERT_NO_FATAL_FAILURE(brings(handler, p2p, second, bad_blocks[1], bad[1]));
          EXPECT_EQ(core.looked_at, 0u);
          EXPECT_EQ(handler.get_block_queue().get_num_filled_spans(), 2u);
          if (gone)
          {
            p2p.connections = {&first};
            handler.on_connection_close(second);
          }
          p2p.asked.clear();
          ASSERT_NO_FATAL_FAILURE(send_blocks(handler, first, 11, {below}));
        }
        EXPECT_EQ(core.looked_at, 2u);
        EXPECT_EQ(core.has, std::set<crypto::hash>{id});
        // (if they cannot be written, they are tried again)
        EXPECT_EQ(handler.get_block_queue().get_num_filled_spans(), can_write ? 0u : itself ? 1u : 2u);
        const bool ends = can_write && !goes_on && !gone;
        EXPECT_EQ(p2p.dropped, ends ? std::vector<boost::uuids::uuid>{second.m_connection_id} : std::vector<boost::uuids::uuid>{});
        // (a bad block is held against the address that it came from, also if the peer has hung up before anybody has looked at it)
        EXPECT_EQ(p2p.fail_score, can_write && (becomes == outcome::failed || becomes == outcome::on_unknown_block) ? 1u : 0u);
        // nobody is asked for more blocks at once
        EXPECT_EQ(std::count(p2p.asked.begin(), p2p.asked.end(), int(cryptonote::NOTIFY_REQUEST_CHAIN::ID)), 0);
        EXPECT_EQ(std::count(p2p.asked.begin(), p2p.asked.end(), int(cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID)), 0);
        if (itself)
        {
          EXPECT_EQ(second.m_state, can_write ? goes_on ? state::state_normal : state::state_synchronizing : state::state_standby);
          continue;
        }
        EXPECT_EQ(first.m_state, state::state_standby);
        if (!can_write || becomes == outcome::node_failed)
          continue;
        ++first.m_callback_request_count;
        ASSERT_TRUE(handler.on_callback(first));
        ASSERT_NO_FATAL_FAILURE(brings(handler, p2p, first, good_blocks[0], good[0]));
        ASSERT_NO_FATAL_FAILURE(brings(handler, p2p, first, good_blocks[1], good[1]));
        EXPECT_EQ(core.has, (std::set<crypto::hash>{id, good[0], good[1]}));
        EXPECT_EQ(first.m_state, state::state_normal);
      }
}

// An error of the node itself (its database fails for a moment) says nothing about the block or the peer. But the node is
// still behind: it does not go on as if all that the peer has were here.
TEST(cryptonote_protocol_handler, after_an_error_of_the_node_the_download_starts_again)
{
  using outcome = surplus_blocks_test_core::outcome;
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, ids[3];
  known.data[0] = 1;
  cryptonote::block_complete_entry blocks[3]{};
  for (size_t i = 0; i < 3; ++i)
    blocks[i].block = make_test_block(8 + i, i ? ids[i - 1] : known, 7 + i, ids[i]);

  // 0: the node knows the state of its chain after the error. 1: it finds out when the blocks were written that it does not.
  // 2: it did not know it when it began with the block, and does again when the blocks were written. 3: it was the block with
  // which it lost the state, and that can happen each time. 4: the blocks could not be written
  const auto blocks_wait = [](size_t error) { return error == 1 || error == 2 || error == 4; };
  struct node
  {
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p};
    cryptonote::cryptonote_connection_context peer, again;
  };
  node nodes[5];
  for (const size_t error : {0, 1, 2, 3, 4})
  {
    SCOPED_TRACE(error);
    node& n = nodes[error];
    ASSERT_TRUE(n.handler.init(boost::program_options::variables_map{}));
    n.core.known = known;
    n.core.becomes = outcome::node_failed;
    n.core.becomes_from = 8;
    n.core.loses_state = error == 1;
    n.core.can_write = error != 4;
    if (error == 2 || error == 3)
      n.core.each_time = [&n, error]()
      {
        if (n.core.looked_at == error - 1)
          n.core.state_lost = n.core.restores_state = true;
      };
    set_test_peer(n.peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    ASSERT_NO_FATAL_FAILURE(download_from(n.handler, n.core, n.p2p, n.peer, {blocks[0], blocks[1], blocks[2]}));
    EXPECT_EQ(n.core.looked_at, 2u);
    EXPECT_EQ(n.core.has, error == 4 ? std::set<crypto::hash>{} : std::set<crypto::hash>{ids[0]});
    EXPECT_EQ(n.p2p.fail_score, 0u);
    EXPECT_FALSE(n.handler.is_synchronized());
    n.core.becomes = outcome::taken;
    n.core.can_write = true;
    if (blocks_wait(error))
    {
      // the blocks wait for another try. (And the peer says once more what its top block is: one that is here)
      EXPECT_TRUE(n.p2p.dropped.empty());
      EXPECT_EQ(n.peer.m_state, state::state_standby);
      cryptonote::CORE_SYNC_DATA data{};
      data.current_height = 8;
      data.top_id = known;
      ASSERT_TRUE(n.handler.process_payload_sync_data(data, n.peer, false));
      EXPECT_EQ(n.peer.m_state, state::state_normal);
    }
    else
    {
      // the download starts again with a new connection. But if the error lasted, this node would soon have no peers
      // left. So the blocks that come now have to wait as well
      EXPECT_EQ(n.p2p.dropped, std::vector<boost::uuids::uuid>{n.peer.m_connection_id});
      EXPECT_NE(n.peer.m_state, state::state_standby);
      n.p2p.connections.clear();
      n.handler.on_connection_close(n.peer);
      EXPECT_FALSE(n.handler.is_synchronized());
      set_test_peer(n.again, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      ASSERT_NO_FATAL_FAILURE(download_from(n.handler, n.core, n.p2p, n.again, {blocks[0], blocks[1], blocks[2]}));
      EXPECT_EQ(n.again.m_state, state::state_standby);
    }
  }
  // how often the connection that has nothing else to do is called for its blocks
  size_t calls = 0;
  const auto work = [&](size_t times, bool state_lost)
  {
    calls = 0;
    std::vector<boost::uuids::uuid> called;
    for (; times; --times)
      for (node& n : nodes)
      {
        n.core.state_lost = state_lost;
        ASSERT_NO_FATAL_FAILURE(regular_work(n.handler, n.p2p, called));
        if (blocks_wait(&n - nodes))
          calls += called.size();
      }
  };
  ASSERT_NO_FATAL_FAILURE(work(3, false));
  EXPECT_EQ(calls, 0u);
  // after a while it would be time for them, but nothing is known about the chain's end
  ASSERT_NO_FATAL_FAILURE(work(10, true));
  EXPECT_EQ(calls, 0u);
  for (const node& n : nodes)
    EXPECT_EQ(n.core.looked_at, 2u);
  ASSERT_NO_FATAL_FAILURE(work(3, false));
  EXPECT_EQ(calls, 3u);
  for (const size_t error : {0, 1, 2, 3, 4})
  {
    SCOPED_TRACE(error);
    node& n = nodes[error];
    const bool waited = blocks_wait(error);
    EXPECT_EQ(n.core.has, (std::set<crypto::hash>{ids[0], ids[1], ids[2]}));
    EXPECT_EQ(n.core.looked_at, 5u);
    EXPECT_EQ((waited ? n.peer : n.again).m_state, state::state_normal);
    EXPECT_TRUE(n.handler.is_synchronized());
    EXPECT_EQ(n.p2p.dropped.size(), waited ? 0u : 1u);
    EXPECT_EQ(n.p2p.fail_score, 0u);
  }
}

// After an error of its database a node can lack the state of its chain's end. It can judge no block then, so the blocks wait.
TEST(cryptonote_protocol_handler, no_block_is_judged_while_the_state_is_lost)
{
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, id, next_id;
  known.data[0] = 1;
  cryptonote::block_complete_entry entry{}, next{};
  entry.block = make_test_block(8, known, 7, id);
  next.block = make_test_block(9, id, 9, next_id);
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  core.known = known;
  core.remembers = true;
  core.state_lost = true;
  cryptonote::cryptonote_connection_context peer, other;
  set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  set_test_peer(other, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
  ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, peer, {entry}));
  ASSERT_TRUE(announce(handler, other, true, 9));
  for (size_t i = 0; i < 3; ++i)
  {
    EXPECT_EQ(peer.m_state, state::state_standby);
    ++peer.m_callback_request_count;
    ASSERT_TRUE(handler.on_callback(peer));
    EXPECT_EQ(other.m_state, state::state_normal);
  }
  EXPECT_EQ(core.looked_at, 0u);
  core.state_lost = false;
  ++peer.m_callback_request_count;
  ASSERT_TRUE(handler.on_callback(peer));
  EXPECT_EQ(core.has, std::set<crypto::hash>{id});
  EXPECT_EQ(peer.m_state, state::state_normal);
  // the one that has announced a block in the meantime is asked for its chain
  p2p.asked.clear();
  ++other.m_callback_request_count;
  ASSERT_TRUE(handler.on_callback(other));
  ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
  std::vector<crypto::hash> asked_for;
  ASSERT_NO_FATAL_FAILURE(name_chain(handler, p2p, other, {known, id, next_id}, asked_for));
  EXPECT_EQ(asked_for, std::vector<crypto::hash>{next_id});
  ASSERT_NO_FATAL_FAILURE(send_blocks(handler, other, 10, {next}));
  EXPECT_EQ(core.has, (std::set<crypto::hash>{id, next_id}));
  EXPECT_EQ(other.m_state, state::state_normal);
  EXPECT_EQ(core.looked_at, 2u);
  EXPECT_TRUE(p2p.dropped.empty());
  EXPECT_EQ(p2p.fail_score, 0u);
}

namespace
{
  // What a node knows about its chain, and whether it goes by the rules from before proof of stake then: the longest chain counts,
  // and a peer keeps what it has once had. A node that has lost its state does not know which rules hold.
  struct knows_of_its_chain
  {
    const char* what;
    bool started, state_lost, forgets_late, old_rules;
    void tell(surplus_blocks_test_core& core) const
    {
      core.started = started;
      core.state_lost = state_lost;
      core.forgets_late = forgets_late;
    }
  };
  constexpr knows_of_its_chain all_it_can_know[] = {
    {"proof of stake has not started", false, false, false, true},
    {"proof of stake has started", true, false, false, false},
    {"the state is lost", true, true, false, false},
    {"the state has been lost just now", true, true, true, false},
    {"the state is lost, and proof of stake had not started", false, true, false, false},
  };
}

// Under proof of stake the chain of a peer can become shorter, and blocks can leave it. While a node does not know whether proof of
// stake has started, because an error of its own has cost it the state of its chain's end, that is not held against a peer either.
TEST(cryptonote_protocol_handler, a_peer_whose_chain_changes_does_no_wrong_while_the_state_is_lost)
{
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, other{}, ids[2];
  known.data[0] = 1;
  other.data[0] = 2;
  std::vector<cryptonote::block_complete_entry> blocks(2);
  blocks[0].block = make_test_block(8, known, 7, ids[0]);
  blocks[1].block = make_test_block(9, ids[0], 8, ids[1]);
  const block_with_transactions test;
  for (const knows_of_its_chain& it_knows : all_it_can_know)
    for (const bool has_the_blocks : {false, true})
    {
      SCOPED_TRACE(testing::Message() << it_knows.what << ", the peer still has the blocks: " << has_the_blocks);
      surplus_blocks_test_core core;
      surplus_blocks_test_p2p p2p;
      surplus_blocks_test_handler handler{core, &p2p};
      ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
      core.known = known;
      core.remembers = true;
      it_knows.tell(core);
      cryptonote::cryptonote_connection_context peer;
      set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      p2p.connections = {&peer};
      const auto it_costs = [&]() { return std::exchange(peer.m_score, 0) != 0; };

      // it asks for the transactions of a block that is not here any more, or one of the transactions is not
      crypto::hash side_block;
      core.side_block = make_test_block(8, known, 6, side_block, test.hashes);
      core.in_pool = {test.txs[0], test.txs[2]};
      for (const crypto::hash& block : {other, side_block})
      {
        cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::request request{};
        request.block_hash = block;
        request.current_blockchain_height = 9;
        request.missing_tx_indices = {0, 1};
        ASSERT_TRUE(send_to<cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX>(handler, peer, request));
        EXPECT_TRUE(p2p.asked.empty());
        EXPECT_EQ(p2p.dropped.size(), it_knows.old_rules ? 1u : 0u);
        p2p.dropped.clear();
      }
      // the height that it names gets lower from message to message
      peer.m_remote_blockchain_height = 13;
      cryptonote::CORE_SYNC_DATA data{};
      data.current_height = 12;
      data.top_id = other;
      ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
      EXPECT_EQ(it_costs(), it_knows.old_rules);
      ASSERT_EQ(peer.m_state, state::state_synchronizing);
      ASSERT_TRUE(handler.on_callback(peer));
      ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
      EXPECT_FALSE(it_costs());
      std::vector<crypto::hash> asked_for;
      ASSERT_NO_FATAL_FAILURE(name_chain(handler, p2p, peer, {known, ids[0], ids[1]}, asked_for, 1));
      EXPECT_EQ(asked_for, (std::vector<crypto::hash>{ids[0], ids[1]}));
      EXPECT_EQ(it_costs(), it_knows.old_rules);
      EXPECT_TRUE(p2p.dropped.empty());
      if (has_the_blocks)
      {
        ASSERT_NO_FATAL_FAILURE(send_blocks(handler, peer, 10, blocks));
        EXPECT_EQ(it_costs(), it_knows.old_rules);
        EXPECT_TRUE(p2p.dropped.empty());
      }
      else
      {
        cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::request none{};
        none.missed_ids = asked_for;
        none.current_blockchain_height = 11;
        ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_GET_OBJECTS>(handler, peer, none));
        // (the connection ends, for the blocks to be free for other peers)
        EXPECT_EQ(p2p.dropped.size(), 1u);
        EXPECT_FALSE(it_costs());
      }
      EXPECT_EQ(p2p.fail_score, has_the_blocks || !it_knows.old_rules ? 0u : 1u);
    }
}

// And the height of its chain does not tell such a node that it is up to date: a peer can be ahead with fewer blocks.
TEST(cryptonote_protocol_handler, a_node_that_has_lost_its_state_is_not_up_to_date_while_a_peer_is_ahead)
{
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, other{}, ids[2];
  known.data[0] = 1;
  other.data[0] = 2;
  std::vector<cryptonote::block_complete_entry> blocks(2);
  blocks[0].block = make_test_block(8, known, 7, ids[0]);
  blocks[1].block = make_test_block(9, ids[0], 8, ids[1]);
  for (const knows_of_its_chain& it_knows : all_it_can_know)
    for (const bool blocks_are_here : {false, true})
      for (const bool another_is_ahead : {false, true})
      {
        SCOPED_TRACE(testing::Message() << it_knows.what << ", the blocks are here: " << blocks_are_here << ", another peer is ahead: " << another_is_ahead);
        surplus_blocks_test_core core;
        surplus_blocks_test_p2p p2p;
        surplus_blocks_test_handler handler{core, &p2p};
        ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
        core.known = known;
        core.remembers = true;
        core.started = it_knows.started;
        cryptonote::cryptonote_connection_context peer, another;
        set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
        set_test_peer(another, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
        p2p.connections = {&peer, &another};
        if (another_is_ahead)
        {
          another.m_state = state::state_synchronizing;
          another.m_last_request_time = boost::posix_time::microsec_clock::universal_time();
        }

        // the blocks of this peer are the last ones that it has
        cryptonote::CORE_SYNC_DATA data{};
        data.current_height = 10;
        data.top_id = other;
        ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
        ASSERT_TRUE(handler.on_callback(peer));
        cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request chain{};
        ASSERT_NO_FATAL_FAILURE(answer_with_chain(p2p, {known, ids[0], ids[1]}, chain));
        p2p.asked.clear();
        if (blocks_are_here)
        {
          // another connection has brought them in the meantime
          core.has = {ids[0], ids[1]};
          core.at_height = {{8, ids[0]}, {9, ids[1]}};
          it_knows.tell(core);
        }
        ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, peer, chain));
        if (!blocks_are_here)
        {
          ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID});
          // (the state is lost right after them)
          core.each_time = [&]() { core.loses_state = it_knows.state_lost; core.forgets_late = it_knows.forgets_late; };
          ASSERT_NO_FATAL_FAILURE(send_blocks(handler, peer, 10, blocks));
          EXPECT_EQ(core.looked_at, 2u);
        }
        EXPECT_EQ(core.state_lost, it_knows.state_lost);
        EXPECT_EQ(core.has.size(), 2u);
        EXPECT_EQ(peer.m_state, state::state_normal);
        EXPECT_EQ(core.synchronized, it_knows.old_rules || !another_is_ahead);
        EXPECT_TRUE(p2p.dropped.empty());
        EXPECT_EQ(p2p.fail_score, 0u);
      }
}

// But the validator of a slot can sign any number of blocks, also for a slot before the final checkpoint. Each one costs the
// check of a signature, so one peer does not get to send them without end.
TEST(cryptonote_protocol_handler, blocks_before_the_final_checkpoint_are_counted)
{
  using outcome = surplus_blocks_test_core::outcome;
  for (const bool download : {true, false})
    for (const outcome becomes : {outcome::before_final, outcome::too_early})
    {
      SCOPED_TRACE(testing::Message() << (download ? "downloaded" : "announced") << ", outcome " << (int)becomes);
      surplus_blocks_test_core core;
      surplus_blocks_test_p2p p2p;
      surplus_blocks_test_handler handler{core, &p2p, true};
      ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
      core.known.data[0] = 1;
      core.becomes = becomes;
      cryptonote::cryptonote_connection_context peer;
      set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      p2p.connections = {&peer};
      size_t sent = 0;
      while (sent < 150 && p2p.dropped.empty())
      {
        ++sent;
        if (download)
        {
          crypto::hash id;
          cryptonote::block_complete_entry entry{};
          entry.block = make_test_block(8, core.known, 7, id);
          ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, peer, {entry}));
        }
        else
          ASSERT_TRUE(announce(handler, peer, true, 7));
      }
      // the first one of a slot is free, and so are a hundred more. (What costs next to nothing is not counted.)
      const bool counted = becomes == outcome::before_final;
      EXPECT_EQ(core.looked_at, counted ? 101u : 150u);
      EXPECT_EQ(p2p.dropped.size(), counted ? 1u : 0u);
      EXPECT_EQ(p2p.fail_score, counted ? 1u : 0u);
    }
}

// If the block was refused already, for good, it is not even asked for.
TEST(cryptonote_protocol_handler, a_block_that_can_never_be_taken_is_not_asked_for)
{
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, id, next_id;
  known.data[0] = 1;
  make_test_block(8, known, 7, id);
  make_test_block(9, id, 8, next_id);
  for (const bool refused : {true, false})
  {
    SCOPED_TRACE(refused);
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.known = known;
    if (refused)
      core.cannot_take = id;
    cryptonote::cryptonote_connection_context peer;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    p2p.connections = {&peer};
    cryptonote::CORE_SYNC_DATA data{};
    data.current_height = 10;
    data.top_id = next_id;
    ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
    ASSERT_TRUE(handler.on_callback(peer));
    cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request chain{};
    chain.start_height = 7;
    chain.total_height = 10;
    chain.cumulative_difficulty = 1;
    chain.m_block_ids = {known, id, next_id};
    p2p.asked.clear();
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, peer, chain));
    EXPECT_EQ(p2p.asked.size(), 1u);
    EXPECT_EQ(p2p.asked.back() == cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID, !refused); // (else for the pool: the node is synchronized)
    EXPECT_EQ(peer.m_state, refused ? state::state_normal : state::state_synchronizing);
    EXPECT_EQ(core.synchronized, refused);
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
  }
}

// A peer that names blocks and never sends them must not keep a node from its work. As long as the node may be behind its
// validators are silent, and as long as it does not count as synchronized it takes no announced block.
TEST(cryptonote_protocol_handler, a_node_finds_out_by_itself_that_it_is_not_behind)
{
  using state = cryptonote::cryptonote_connection_context::state;
  // (On a busy machine this test can sleep for longer than it wants to)
  struct timer
  {
    const uint64_t since = epee::misc_utils::get_tick_count();
    bool over(uint64_t milliseconds) const { return epee::misc_utils::get_tick_count() - since >= milliseconds; }
  };
  struct node
  {
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p};
    cryptonote::cryptonote_connection_context liar, other;
    node()
    {
      handler.init(boost::program_options::variables_map{});
      core.top_id.data[0] = 1;
      set_test_peer(liar, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      set_test_peer(other, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
      p2p.connections = {&liar, &other};
      liar.m_state = state::state_synchronizing;
      liar.m_last_request_time = boost::posix_time::microsec_clock::universal_time();
    }
    bool is_synchronized()
    {
      const bool is = handler.is_synchronized();
      EXPECT_EQ(is, core.synchronized);
      EXPECT_TRUE(!is || validators_may_work());
      return is;
    }
    bool validators_may_work() const { return static_cast<const cryptonote::i_cryptonote_protocol&>(handler).is_chain_synchronized(); }
  };
  {
    // the top block is a recent one
    node n;
    for (size_t i = 0; i < 3; ++i)
      ASSERT_TRUE(n.handler.on_idle());
    EXPECT_FALSE(n.is_synchronized());
    EXPECT_FALSE(n.validators_may_work());
    ASSERT_TRUE(announce(n.handler, n.other, true, 7));
    EXPECT_EQ(n.core.looked_at, 0u);
    n.core.top_is_recent = true;
    ASSERT_TRUE(n.handler.on_idle());
    EXPECT_TRUE(n.is_synchronized());
    ASSERT_TRUE(announce(n.handler, n.other, true, 7));
    EXPECT_EQ(n.core.looked_at, 1u);
    EXPECT_TRUE(n.p2p.dropped.empty());
  }
  {
    // there is no recent block, but the chain stands still
    node n;
    n.core.slot_seconds = 1;
    const timer standing_still;
    ASSERT_TRUE(n.handler.on_idle());
    boost::this_thread::sleep_for(boost::chrono::milliseconds(1200));
    ASSERT_TRUE(n.handler.on_idle());
    EXPECT_TRUE(!n.validators_may_work() || standing_still.over(2000));
    boost::this_thread::sleep_for(boost::chrono::milliseconds(1000));
    ASSERT_TRUE(n.handler.on_idle());
    EXPECT_TRUE(n.validators_may_work());
    // (that is enough for the validators. A peer may still have more blocks, and be slow)
    EXPECT_FALSE(n.is_synchronized());
    // when blocks come after all, the validators wait until they are all here
    ++n.core.top_id.data[0];
    ASSERT_TRUE(n.handler.on_idle());
    EXPECT_FALSE(n.validators_may_work());
    n.core.top_is_recent = true;
    ASSERT_TRUE(n.handler.on_idle());
    EXPECT_TRUE(n.is_synchronized());
  }
  {
    // the time without peers says nothing: neither without any, nor with one that has said nothing yet
    for (const bool any : {false, true})
    {
      node n;
      n.core.slot_seconds = 1;
      const state before = n.liar.m_state;
      n.liar.m_state = state::state_before_handshake;
      if (any)
        n.p2p.connections = {&n.liar};
      else
        n.p2p.connections = {};
      ASSERT_TRUE(n.handler.on_idle());
      boost::this_thread::sleep_for(boost::chrono::milliseconds(2100));
      ASSERT_TRUE(n.handler.on_idle());
      n.liar.m_state = before;
      n.p2p.connections = {&n.liar};
      ASSERT_TRUE(n.handler.on_idle());
      EXPECT_FALSE(n.validators_may_work());
    }
  }
  {
    // nor does the time in which the node cannot add any blocks: it does not know the state of its chain's end, or its database
    // takes nothing. But if it cannot judge one block that is here, and tries it again and again, its validators do not wait for that.
    // (And if it works out the state anew each time, it is only that time which does not count)
    node without_state, without_room, with_block, now_and_then, busy;
    crypto::hash known{}, id;
    known.data[0] = 1;
    const block_with_transactions test;
    cryptonote::block_complete_entry entry{};
    entry.block = make_test_block(8, known, 7, id, test.hashes);
    entry.txs = test.blobs;
    const timer standing_still;
    for (node* n : {&without_state, &without_room, &with_block, &now_and_then, &busy})
    {
      n->core.slot_seconds = 1;
      n->core.known = known;
      ASSERT_TRUE(n->handler.on_idle());
    }
    without_state.core.state_lost = true;
    without_room.core.transactions_are_bad = without_room.core.but_it_is_not_their_fault = true;
    with_block.core.becomes = surplus_blocks_test_core::outcome::transaction_lost;
    for (node* n : {&without_room, &with_block})
      ASSERT_NO_FATAL_FAILURE(download_from(n->handler, n->core, n->p2p, n->other, {entry}));
    for (size_t i = 0; i < 3; ++i)
    {
      boost::this_thread::sleep_for(boost::chrono::milliseconds(1100));
      ASSERT_TRUE(with_block.handler.on_idle());
      ASSERT_TRUE(busy.handler.on_idle());
      ASSERT_TRUE(now_and_then.handler.on_idle());
      EXPECT_TRUE(i < 2 || now_and_then.validators_may_work());
      now_and_then.core.state_lost = true;
      now_and_then.core.forgets_late = i == 1;
      ASSERT_TRUE(now_and_then.handler.on_idle());
      EXPECT_FALSE(now_and_then.validators_may_work());
      now_and_then.core.state_lost = false;
      ASSERT_TRUE(now_and_then.handler.on_idle());
      EXPECT_TRUE(i > 0 || !now_and_then.validators_may_work() || standing_still.over(2000));
    }
    for (node* n : {&without_state, &without_room, &with_block})
    {
      SCOPED_TRACE(n == &without_state ? "without its state" : n == &without_room ? "without room" : "with a block");
      ASSERT_TRUE(n->handler.on_idle());
      n->core.state_lost = false;
      ASSERT_TRUE(n->handler.on_idle());
      EXPECT_EQ(n->validators_may_work(), n == &with_block);
    }
    ASSERT_TRUE(busy.handler.on_idle());
    EXPECT_TRUE(busy.validators_may_work());
    const timer busy_time;
    // (after a longer time without it, though, the chain has to stand still for as long again, however long it did before)
    now_and_then.core.state_lost = true;
    ASSERT_TRUE(now_and_then.handler.on_idle());
    boost::this_thread::sleep_for(boost::chrono::milliseconds(2100));
    const timer known_again;
    ASSERT_TRUE(now_and_then.handler.on_idle());
    now_and_then.core.state_lost = false;
    ASSERT_TRUE(now_and_then.handler.on_idle());
    EXPECT_FALSE(now_and_then.validators_may_work());
    boost::this_thread::sleep_for(boost::chrono::milliseconds(1500));
    ASSERT_TRUE(now_and_then.handler.on_idle());
    EXPECT_TRUE(!now_and_then.validators_may_work() || known_again.over(2000));
    boost::this_thread::sleep_for(boost::chrono::milliseconds(600));
    ASSERT_TRUE(now_and_then.handler.on_idle());
    EXPECT_TRUE(now_and_then.validators_may_work());
    // (and so it is if the regular work comes late, since that is what works out the state)
    while (!busy_time.over(5100))
      boost::this_thread::sleep_for(boost::chrono::milliseconds(50));
    const timer after_that;
    ASSERT_TRUE(busy.handler.on_idle());
    EXPECT_FALSE(busy.validators_may_work());
    boost::this_thread::sleep_for(boost::chrono::milliseconds(1050));
    ASSERT_TRUE(busy.handler.on_idle());
    EXPECT_TRUE(!busy.validators_may_work() || after_that.over(2000));
    boost::this_thread::sleep_for(boost::chrono::milliseconds(1050));
    ASSERT_TRUE(busy.handler.on_idle());
    EXPECT_TRUE(busy.validators_may_work());
  }
  {
    // before proof of stake it is for the peers to say
    node n;
    n.core.started = false;
    n.core.top_is_recent = true;
    n.core.slot_seconds = 0;
    for (size_t i = 0; i < 3; ++i)
      ASSERT_TRUE(n.handler.on_idle());
    EXPECT_FALSE(n.is_synchronized());
    EXPECT_FALSE(n.validators_may_work());
  }
}

// One peer's thread adds blocks and finds one with which it cannot go on, while another peer brings the right ones. The other
// one cannot add them before the first thread has added their parent, and it has nothing more to do. The blocks must not be
// left lying there. But it does not wait for the first peer either: that one may never send the parent.
TEST(cryptonote_protocol_handler, blocks_of_another_peer_do_not_stay_in_the_queue)
{
  using outcome = surplus_blocks_test_core::outcome;
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, id, bad, good;
  known.data[0] = 1;
  cryptonote::block_complete_entry first_block{}, bad_block{}, good_block{};
  first_block.block = make_test_block(8, known, 7, id);
  bad_block.block = make_test_block(9, id, 100, bad);
  good_block.block = make_test_block(9, id, 8, good);

  // the block with which the thread cannot go on is no offence, or it is one and costs the first peer its connection
  for (const outcome becomes : {outcome::too_early, outcome::failed})
    // the second peer answers while the first one's thread is at the parent, or before the first one does (and then it leaves)
    for (const bool before : {false, true})
    {
      SCOPED_TRACE(testing::Message() << "outcome " << (int)becomes << ", before: " << before);
      surplus_blocks_test_core core;
      surplus_blocks_test_p2p p2p;
      surplus_blocks_test_handler handler{core, &p2p};
      ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
      core.known = known;
      core.remembers = true;
      core.becomes = becomes;
      core.becomes_from = 100;
      cryptonote::cryptonote_connection_context first, second, other, busy;
      set_test_peer(first, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      set_test_peer(second, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
      set_test_peer(other, 3, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 3, 18080));
      other.m_remote_blockchain_height = 10;
      p2p.connections = {&other, &first, &second};
      std::vector<boost::uuids::uuid> called;
      const auto second_answers = [&]()
      {
        std::vector<crypto::hash> of_second;
        ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, second, {known, id, good}, of_second));
        ASSERT_EQ(of_second, std::vector<crypto::hash>{good});
        ASSERT_NO_FATAL_FAILURE(send_blocks(handler, second, 10, {good_block}));
        // it has done all that it can, and what it announces counts
        EXPECT_EQ(second.m_state, state::state_normal);
        // (as long as the parent is not here, or another thread adds blocks, there is nobody to call)
        ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
        EXPECT_TRUE(called.empty());
      };
      std::vector<crypto::hash> of_first;
      ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, first, {known, id, bad}, of_first));
      ASSERT_EQ(of_first, (std::vector<crypto::hash>{id, bad}));
      if (before)
        ASSERT_NO_FATAL_FAILURE(second_answers());
      else
        core.in_between = second_answers;
      EXPECT_EQ(core.looked_at, 0u);
      ASSERT_NO_FATAL_FAILURE(send_blocks(handler, first, 10, {first_block, bad_block}));
      EXPECT_FALSE(core.in_between);
      EXPECT_EQ(core.has, std::set<crypto::hash>{id});
      const bool stays = becomes == outcome::too_early;
      EXPECT_EQ(p2p.dropped.size(), stays ? 0u : 1u);
      if (!stays)
      {
        p2p.connections = {&other, &second};
        handler.on_connection_close(first);
      }
      // The node is behind: the block is not on its chain yet. If the first connection stays it goes on with it, as there is nothing
      // more to ask its peer for. Else no connection has anything to do
      EXPECT_EQ(p2p.called, stays ? std::vector<boost::uuids::uuid>{first.m_connection_id} : std::vector<boost::uuids::uuid>{});
      for (const auto* peer : p2p.connections)
        EXPECT_EQ(peer->m_state, peer == &first ? state::state_standby : state::state_normal);
      EXPECT_FALSE(handler.is_synchronized());
      EXPECT_FALSE(validators_may_work(handler));
      if (before && !stays)
      {
        p2p.connections.pop_back();
        handler.on_connection_close(second);
        // (this one waits for an answer of its peer)
        set_test_peer(busy, 4, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 4, 18080));
        busy.m_state = state::state_synchronizing;
        busy.m_last_request_time = boost::posix_time::microsec_clock::universal_time();
        p2p.connections.insert(p2p.connections.begin(), &busy);
      }
      // Then the one that has brought the block is called for it, or another one that has nothing else to do. Nobody sends
      // anything more, and nobody is asked for a block
      p2p.asked.clear();
      if (stays)
      {
        ASSERT_TRUE(handler.on_callback(first));
      }
      else
      {
        ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
        EXPECT_EQ(called, std::vector<boost::uuids::uuid>{(before ? other : second).m_connection_id});
      }
      EXPECT_EQ(core.has, (std::set<crypto::hash>{id, good}));
      EXPECT_EQ(handler.is_synchronized(), stays || !before);
      for (const int command : p2p.asked)
        EXPECT_EQ(command, int(cryptonote::NOTIFY_GET_TXPOOL_COMPLEMENT::ID));
      // that is all
      p2p.asked.clear();
      ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
      EXPECT_TRUE(called.empty());
      ++other.m_callback_request_count;
      ASSERT_TRUE(handler.on_callback(other));
      EXPECT_TRUE(p2p.asked.empty());
      for (const auto* peer : p2p.connections)
        EXPECT_EQ(peer->m_state, peer == &busy ? state::state_synchronizing : state::state_normal);
      EXPECT_EQ(p2p.dropped.size(), stays ? 0u : 1u);
    }
}

// Two peers each send a part of a chain. The one that has the lower part leaves, so the upper one lacks its parent, and nobody
// is asked for it any more. The rest is asked for again, at once.
TEST(cryptonote_protocol_handler, blocks_whose_parent_does_not_come_do_not_stay_in_the_queue)
{
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, lower, upper;
  known.data[0] = 1;
  cryptonote::block_complete_entry lower_block{}, upper_block{};
  lower_block.block = make_test_block(8, known, 7, lower);
  upper_block.block = make_test_block(9, lower, 8, upper);
  // the one that has brought the upper one is asked, or another one if it has left as well
  for (const bool both_leave : {false, true})
  {
    SCOPED_TRACE(both_leave);
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.known = known;
    core.remembers = true;
    core.blocks_in_a_span = 1;
    cryptonote::cryptonote_connection_context first, second, other, hidden;
    set_test_peer(first, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    set_test_peer(second, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
    set_test_peer(other, 3, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 3, 18080));
    // (no chain is fetched over a hidden network)
    set_test_peer(hidden, 4, RAPIDLY_UNWRAP(net::tor_address::make("vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion", 18080)));
    other.m_remote_blockchain_height = hidden.m_remote_blockchain_height = 10;
    p2p.connections = {&hidden, &other, &first, &second};
    std::vector<crypto::hash> asked_for;
    ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, first, {known, lower, upper}, asked_for));
    ASSERT_EQ(asked_for, std::vector<crypto::hash>{lower});
    ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, second, {known, lower, upper}, asked_for));
    ASSERT_EQ(asked_for, std::vector<crypto::hash>{upper});
    ASSERT_NO_FATAL_FAILURE(send_blocks(handler, second, 10, {upper_block}));
    std::vector<boost::uuids::uuid> called;
    ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
    EXPECT_TRUE(called.empty());

    auto& next = both_leave ? other : second;
    p2p.connections = {&hidden, &other, &second};
    handler.on_connection_close(first);
    if (both_leave)
    {
      p2p.connections = {&hidden, &other};
      handler.on_connection_close(second);
    }
    EXPECT_FALSE(validators_may_work(handler));
    p2p.asked.clear();
    ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
    EXPECT_EQ(called, std::vector<boost::uuids::uuid>{next.m_connection_id});
    ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
    ASSERT_NO_FATAL_FAILURE(name_chain(handler, p2p, next, {known, lower, upper}, asked_for));
    ASSERT_EQ(asked_for, std::vector<crypto::hash>{lower});
    ASSERT_NO_FATAL_FAILURE(send_blocks(handler, next, 10, {lower_block}));
    ASSERT_NO_FATAL_FAILURE(send_blocks(handler, next, 10, {upper_block}));
    EXPECT_EQ(core.has, (std::set<crypto::hash>{lower, upper}));
    EXPECT_TRUE(handler.is_synchronized());
    for (const auto* peer : p2p.connections)
      EXPECT_EQ(peer->m_state, state::state_normal);
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
  }
}

// The parent of blocks that wait can come in another way, while the peer that was asked for it still owes it: somebody has
// announced it. Then nothing more is needed for them.
TEST(cryptonote_protocol_handler, blocks_do_not_wait_for_a_parent_that_is_here)
{
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, lower, upper;
  known.data[0] = 1;
  cryptonote::block_complete_entry upper_block{};
  make_test_block(8, known, 7, lower);
  upper_block.block = make_test_block(9, lower, 8, upper);
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  core.known = known;
  core.remembers = true;
  core.blocks_in_a_span = 1;
  cryptonote::cryptonote_connection_context first, second;
  set_test_peer(first, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  set_test_peer(second, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
  p2p.connections = {&first, &second};
  std::vector<crypto::hash> asked_for;
  ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, first, {known, lower, upper}, asked_for));
  ASSERT_EQ(asked_for, std::vector<crypto::hash>{lower});
  ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, second, {known, lower, upper}, asked_for));
  ASSERT_EQ(asked_for, std::vector<crypto::hash>{upper});
  ASSERT_NO_FATAL_FAILURE(send_blocks(handler, second, 10, {upper_block}));
  std::vector<boost::uuids::uuid> called;
  ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
  EXPECT_TRUE(called.empty());
  core.has.insert(lower);
  ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
  EXPECT_EQ(called, std::vector<boost::uuids::uuid>{second.m_connection_id});
  EXPECT_EQ(core.has, (std::set<crypto::hash>{lower, upper}));
  EXPECT_EQ(first.m_state, state::state_synchronizing);
  EXPECT_EQ(second.m_state, state::state_normal);
  EXPECT_TRUE(p2p.dropped.empty());
}

// The database cannot write the blocks of a download, and the connection that has brought them breaks. All that later ones name is in
// the queue then. They must not ask for more of the same without end: one of them has to add the blocks.
TEST(cryptonote_protocol_handler, blocks_in_the_queue_are_added_by_connections_that_cannot_ask_for_any)
{
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, ids[2];
  known.data[0] = 1;
  cryptonote::block_complete_entry blocks[2]{};
  for (size_t i = 0; i < 2; ++i)
    blocks[i].block = make_test_block(8 + i, i ? ids[i - 1] : known, 7 + i, ids[i]);
  // (their peers have more blocks than they name at once)
  const std::vector<crypto::hash> chain{known, ids[0], ids[1]};
  const size_t more = 5;
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  core.known = known;
  core.remembers = true;
  core.can_write = false;
  std::vector<cryptonote::cryptonote_connection_context> peers(4);
  for (size_t i = 0; i < peers.size(); ++i)
    set_test_peer(peers[i], i + 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, i + 1, 18080));
  const auto comes = [&](cryptonote::cryptonote_connection_context& peer)
  {
    cryptonote::CORE_SYNC_DATA data{};
    data.current_height = 10 + more;
    data.top_id.data[0] = 9;
    ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
    p2p.asked.clear();
    ASSERT_TRUE(handler.on_callback(peer));
    ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
    cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request answer{};
    ASSERT_NO_FATAL_FAILURE(answer_with_chain(p2p, chain, answer, more));
    p2p.asked.clear();
    p2p.called.clear();
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, peer, answer));
  };

  p2p.connections = {&peers[0], &peers[3]};
  std::vector<crypto::hash> asked_for;
  ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, peers[0], chain, asked_for, more));
  ASSERT_EQ(asked_for, (std::vector<crypto::hash>{ids[0], ids[1]}));
  // (a thread that is adding blocks goes on with them by itself, and nobody has to wait for it)
  core.in_between = [&]()
  {
    ASSERT_NO_FATAL_FAILURE(comes(peers[3]));
    EXPECT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
    EXPECT_TRUE(p2p.called.empty());
  };
  ASSERT_NO_FATAL_FAILURE(send_blocks(handler, peers[0], 10 + more, {blocks[0], blocks[1]}));
  EXPECT_FALSE(core.in_between);
  EXPECT_EQ(core.looked_at, 2u);
  EXPECT_EQ(peers[0].m_state, state::state_standby);
  const uint64_t started = epee::misc_utils::get_tick_count();
  core.can_write = true;
  p2p.connections = {&peers[1], &peers[2]};
  for (auto* peer : {&peers[0], &peers[3]})
    handler.on_connection_close(*peer);
  for (auto* peer : p2p.connections)
  {
    ASSERT_NO_FATAL_FAILURE(comes(*peer));
    EXPECT_TRUE(p2p.asked.empty());
    ASSERT_EQ(p2p.called, std::vector<boost::uuids::uuid>{peer->m_connection_id});
    ASSERT_TRUE(handler.on_callback(*peer));
    // (nothing is tried again so soon)
    EXPECT_TRUE(p2p.asked.empty());
    EXPECT_EQ(peer->m_state, state::state_standby);
    EXPECT_EQ(core.looked_at, 2u);
  }
  std::vector<boost::uuids::uuid> called;
  uint64_t passed = 0;
  while (core.looked_at == 2 && passed < 20000)
  {
    EXPECT_TRUE(p2p.asked.empty());
    ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
    passed = epee::misc_utils::get_tick_count() - started;
  }
  EXPECT_GE(passed, 4500u);
  EXPECT_LT(passed, 8000u);
  EXPECT_EQ(core.looked_at, 4u);
  EXPECT_EQ(core.has, (std::set<crypto::hash>{ids[0], ids[1]}));
  // and the download goes on, with both of them
  EXPECT_EQ(p2p.asked, (std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID, cryptonote::NOTIFY_REQUEST_CHAIN::ID}));
  for (const auto* peer : p2p.connections)
    EXPECT_EQ(peer->m_state, state::state_synchronizing);
  EXPECT_TRUE(p2p.dropped.empty());
  EXPECT_EQ(p2p.fail_score, 0u);
}

// The node asks a peer for the next part of its chain, from the last block that it has got from it. That one waits in the queue,
// and leaves it before the answer is here, because its parent does not come any more: the peer that was asked for it has left, and
// this one does not have its signatures, by what it has said so far. That is not the fault of this peer.
TEST(cryptonote_protocol_handler, a_peer_is_not_blamed_for_a_block_that_has_left_the_queue)
{
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, ids[3], made_up{};
  known.data[0] = 1;
  made_up.data[0] = 2;
  cryptonote::block_complete_entry blocks[3]{};
  for (size_t i = 0; i < 3; ++i)
    blocks[i].block = make_test_block(8 + i, i ? ids[i - 1] : known, 7 + i, ids[i]);
  const std::vector<crypto::hash> chain{known, ids[0], ids[1], ids[2]};
  for (const bool honest : {true, false})
  {
    SCOPED_TRACE(honest);
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.known = known;
    core.remembers = true;
    core.blocks_in_a_span = 1;
    cryptonote::cryptonote_connection_context first, second, other;
    set_test_peer(first, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    set_test_peer(second, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
    set_test_peer(other, 3, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 3, 18080));
    other.m_remote_blockchain_height = 8;
    p2p.connections = {&other, &first, &second};
    std::vector<crypto::hash> asked_for;
    ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, first, {known, ids[0], ids[1]}, asked_for));
    ASSERT_EQ(asked_for, std::vector<crypto::hash>{ids[0]});
    ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, second, {known, ids[0], ids[1]}, asked_for, 1));
    ASSERT_EQ(asked_for, std::vector<crypto::hash>{ids[1]});
    p2p.asked.clear();
    ASSERT_NO_FATAL_FAILURE(send_blocks(handler, second, 11, {blocks[1]}));
    ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
    cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request answer{};
    ASSERT_NO_FATAL_FAILURE(answer_with_chain(p2p, chain, answer));
    ASSERT_EQ(answer.m_block_ids, (std::vector<crypto::hash>{ids[1], ids[2]}));
    if (!honest)
      answer.m_block_ids[0] = made_up;

    p2p.connections = {&other, &second};
    handler.on_connection_close(first);
    std::vector<boost::uuids::uuid> called;
    // (if it had them the block would wait for the one below it)
    ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
    EXPECT_TRUE(called.empty());
    EXPECT_TRUE(handler.get_block_queue().requested(ids[1]));
    second.m_pos_height = 8;
    second.m_signatures_height = 9;
    ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
    EXPECT_EQ(called, std::vector<boost::uuids::uuid>{other.m_connection_id});
    EXPECT_FALSE(handler.get_block_queue().requested(ids[1]));
    second.m_signatures_height = 0;
    p2p.asked.clear();
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, second, answer));
    if (!honest)
    {
      EXPECT_EQ(p2p.dropped, std::vector<boost::uuids::uuid>{second.m_connection_id});
      EXPECT_EQ(p2p.fail_score, 5u);
      continue;
    }
    ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
    ASSERT_NO_FATAL_FAILURE(name_chain(handler, p2p, second, chain, asked_for));
    for (size_t i = 0; i < 3; ++i)
    {
      ASSERT_EQ(asked_for, std::vector<crypto::hash>{ids[i]});
      ASSERT_NO_FATAL_FAILURE(send_blocks(handler, second, 11, {blocks[i]}));
      if (i < 2)
      {
        cryptonote::NOTIFY_REQUEST_GET_OBJECTS::request request{};
        ASSERT_TRUE(read_sent<cryptonote::NOTIFY_REQUEST_GET_OBJECTS>(p2p.message.clone(), request));
        asked_for = request.blocks;
      }
    }
    EXPECT_EQ(core.has, (std::set<crypto::hash>{ids[0], ids[1], ids[2]}));
    EXPECT_EQ(second.m_state, state::state_normal);
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
  }
}

// A validator must not start on an old block while newer ones wait in the queue. While its thread looks, another one can put the
// blocks of a peer into the queue, and then that peer has nothing more to send.
TEST(cryptonote_protocol_handler, blocks_that_come_in_the_meantime_keep_a_validator_waiting)
{
  crypto::hash known{}, lower, upper;
  known.data[0] = 1;
  cryptonote::block_complete_entry lower_block{}, upper_block{};
  lower_block.block = make_test_block(8, known, 7, lower);
  upper_block.block = make_test_block(9, lower, 8, upper);
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  core.known = known;
  core.remembers = true;
  core.blocks_in_a_span = 1;
  cryptonote::cryptonote_connection_context first, second;
  set_test_peer(first, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  set_test_peer(second, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
  p2p.connections = {&first, &second};
  std::vector<crypto::hash> asked_for;
  ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, first, {known, lower, upper}, asked_for));
  ASSERT_EQ(asked_for, std::vector<crypto::hash>{lower});
  ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, second, {known, lower, upper}, asked_for));
  ASSERT_EQ(asked_for, std::vector<crypto::hash>{upper});
  p2p.before_a_look = [&]()
  {
    ASSERT_NO_FATAL_FAILURE(send_blocks(handler, second, 10, {upper_block}));
    p2p.connections = {&second};
    handler.on_connection_close(first);
  };
  EXPECT_FALSE(validators_may_work(handler));
  EXPECT_FALSE(p2p.before_a_look);
  EXPECT_EQ(second.m_state, cryptonote::cryptonote_connection_context::state_normal);
  EXPECT_FALSE(validators_may_work(handler));
}

// A peer can make up a block that builds on one of another peer's blocks, but at a lower height. It comes before its parent in
// the queue then, so it waits for one that waits behind it. It has to go, or the download would stand still for good.
TEST(cryptonote_protocol_handler, a_block_at_a_wrong_height_does_not_stop_the_download)
{
  using outcome = surplus_blocks_test_core::outcome;
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, ids[4], made_up;
  known.data[0] = 1;
  cryptonote::block_complete_entry blocks[4]{}, bad_block{};
  for (size_t i = 0; i < 4; ++i)
    blocks[i].block = make_test_block(8 + i, i ? ids[i - 1] : known, 7 + i, ids[i]);
  bad_block.block = make_test_block(9, ids[2], 20, made_up);
  const std::vector<crypto::hash> chain{known, ids[0], ids[1], ids[2], ids[3]};

  // a thread finds the block when it goes through the queue, or no thread is there any more: the one that was adding blocks has
  // found a bad one and has left
  for (const bool nobody_there : {false, true})
  {
    SCOPED_TRACE(nobody_there);
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.known = known;
    core.remembers = true;
    core.blocks_in_a_span = 2;
    cryptonote::cryptonote_connection_context first, second, liar;
    set_test_peer(first, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    set_test_peer(second, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
    set_test_peer(liar, 3, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 3, 18080));
    p2p.connections = {&first, &second, &liar};
    std::vector<crypto::hash> asked_for;
    ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, first, chain, asked_for));
    ASSERT_EQ(asked_for, (std::vector<crypto::hash>{ids[0], ids[1]}));
    ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, second, chain, asked_for));
    ASSERT_EQ(asked_for, (std::vector<crypto::hash>{ids[2], ids[3]}));
    ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, liar, {known, ids[2], made_up}, asked_for));
    ASSERT_EQ(asked_for, std::vector<crypto::hash>{made_up});

    const auto others_send = [&]()
    {
      ASSERT_NO_FATAL_FAILURE(send_blocks(handler, second, 12, {blocks[2], blocks[3]}));
      ASSERT_NO_FATAL_FAILURE(send_blocks(handler, liar, 10, {bad_block}));
    };
    if (nobody_there)
    {
      core.in_between = others_send;
      core.becomes = outcome::failed;
      core.becomes_from = 8;
    }
    else
      ASSERT_NO_FATAL_FAILURE(others_send());
    ASSERT_NO_FATAL_FAILURE(send_blocks(handler, first, 12, {blocks[0], blocks[1]}));
    std::vector<boost::uuids::uuid> called;
    if (nobody_there)
    {
      EXPECT_EQ(core.has, std::set<crypto::hash>{ids[0]});
      ASSERT_EQ(p2p.dropped, std::vector<boost::uuids::uuid>{first.m_connection_id});
      p2p.connections = {&second, &liar};
      handler.on_connection_close(first);
      EXPECT_EQ(second.m_state, state::state_normal);
      EXPECT_EQ(liar.m_state, state::state_normal);
      p2p.dropped.clear();
      p2p.fail_score = 0;
      ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
      EXPECT_EQ(called, std::vector<boost::uuids::uuid>{liar.m_connection_id});
    }
    // the one that has made up the block is blamed, and nobody else
    EXPECT_EQ(p2p.dropped, std::vector<boost::uuids::uuid>{liar.m_connection_id});
    EXPECT_EQ(p2p.fail_score, 1u);
    EXPECT_EQ(p2p.blamed.str(), liar.m_remote_address.str());
    p2p.connections.pop_back();
    handler.on_connection_close(liar);

    if (nobody_there)
    {
      // the block below the others was a bad one, so the second peer is asked for its chain
      core.becomes = outcome::taken;
      p2p.asked.clear();
      ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
      EXPECT_EQ(called, std::vector<boost::uuids::uuid>{second.m_connection_id});
      ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
      EXPECT_FALSE(handler.is_synchronized());
      continue;
    }
    for (size_t i = 0; i < 3; ++i)
      ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
    EXPECT_EQ(core.has, (std::set<crypto::hash>{ids[0], ids[1], ids[2], ids[3]}));
    EXPECT_TRUE(validators_may_work(handler));
    for (const auto* peer : p2p.connections)
      EXPECT_EQ(peer->m_state, state::state_normal);
    EXPECT_EQ(p2p.dropped.size(), 1u);
  }
}

// Every peer announces a new block. When the database cannot write it, all that is held in memory about the chain is worked
// out again, which can take long. That must not happen for each of them.
TEST(cryptonote_protocol_handler, an_announced_block_that_could_not_be_written_is_not_tried_again_at_once)
{
  using state = cryptonote::cryptonote_connection_context::state;
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  core.known.data[0] = 1;
  core.remembers = true;
  core.top = true;
  core.can_write = false;
  std::vector<cryptonote::cryptonote_connection_context> peers(5);
  cryptonote::cryptonote_connection_context late, broken;
  for (size_t i = 0; i < peers.size(); ++i)
  {
    set_test_peer(peers[i], i + 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, i + 1, 18080));
    p2p.connections.push_back(&peers[i]);
  }
  set_test_peer(late, 6, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 6, 18080));
  set_test_peer(broken, 7, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 7, 18080));
  p2p.connections.push_back(&late);
  crypto::hash id;
  cryptonote::block_complete_entry entry{};
  entry.block = make_test_block(8, core.known, 7, id);
  cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request request{};
  request.b = entry;
  request.current_blockchain_height = 9;
  for (auto& peer : peers)
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, peer, request));
  EXPECT_EQ(core.looked_at, 1u);
  // one announces the block again. Two announce another one that is here already (that is not looked at now): the first of them has also
  // announced the one that is missing. And what the last one sends is no block at all
  ASSERT_TRUE(send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, peers[2], request));
  crypto::hash here;
  request.b.block = make_test_block(7, crypto::null_hash, 6, here);
  core.has = {here};
  for (auto* peer : {&peers[0], &late})
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, *peer, request));
  request.b.block = "none";
  ASSERT_TRUE(send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, broken, request));
  EXPECT_EQ(p2p.dropped, std::vector<boost::uuids::uuid>{broken.m_connection_id});
  // after a while the block is fetched. (Nobody announces it again)
  core.can_write = true;
  std::vector<boost::uuids::uuid> called;
  const auto calls = [&](size_t first, size_t last)     // one of them a time
  {
    p2p.asked.clear();
    ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
    if (called.empty() && first == 0)
      return;
    ASSERT_EQ(called.size(), 1u);
    EXPECT_GE(called[0].data[0], first + 1);
    EXPECT_LE(called[0].data[0], last + 1);
  };
  const uint64_t started = epee::misc_utils::get_tick_count();
  uint64_t passed = 0;
  while (called.empty() && passed < 20000)
  {
    // (one of them was called right before the node had the error)
    if (passed < 4000)
    {
      p2p.asked.clear();
      ++peers[0].m_callback_request_count;
      ASSERT_TRUE(handler.on_callback(peers[0]));
      EXPECT_TRUE(p2p.asked.empty());
      EXPECT_TRUE(peers[0].m_fetch_later);
    }
    // until then everything else goes on
    for (auto& peer : peers)
    {
      EXPECT_EQ(peer.m_state, state::state_normal);
      const size_t before = core.pos_messages;
      cryptonote::NOTIFY_POS_MESSAGES::request votes{};
      votes.attestations = {make_test_vote()};
      EXPECT_TRUE(send_to<cryptonote::NOTIFY_POS_MESSAGES>(handler, peer, votes));
      EXPECT_EQ(core.pos_messages, before + 1);
    }
    ASSERT_NO_FATAL_FAILURE(calls(0, 0));
    passed = epee::misc_utils::get_tick_count() - started;
  }
  EXPECT_GE(passed, 4500u);
  EXPECT_LT(passed, 8000u);
  EXPECT_EQ(core.looked_at, 1u);
  // the first one does not answer, the second one does
  EXPECT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
  EXPECT_EQ(peers[0].m_state, state::state_synchronizing);
  ASSERT_NO_FATAL_FAILURE(calls(1, 1));
  EXPECT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
  std::vector<crypto::hash> asked_for;
  ASSERT_NO_FATAL_FAILURE(name_chain(handler, p2p, peers[1], {core.known, id}, asked_for));
  EXPECT_EQ(asked_for, std::vector<crypto::hash>{id});
  ASSERT_NO_FATAL_FAILURE(send_blocks(handler, peers[1], 9, {entry}));
  EXPECT_EQ(core.has, (std::set<crypto::hash>{here, id}));
  EXPECT_EQ(core.looked_at, 2u);
  EXPECT_EQ(peers[1].m_state, state::state_normal);
  // there is nothing to ask the others for any more
  for (size_t i = 2; i < p2p.connections.size(); ++i)
  {
    ASSERT_NO_FATAL_FAILURE(calls(i, i));
    EXPECT_TRUE(p2p.asked.empty());
    EXPECT_EQ(p2p.connections[i]->m_state, state::state_normal);
  }
  ASSERT_NO_FATAL_FAILURE(calls(0, 0));
  EXPECT_TRUE(called.empty());
  EXPECT_EQ(p2p.dropped.size(), 1u);
  EXPECT_EQ(p2p.fail_score, 0u);
}

// An error while an announced block is judged says nothing about it. If the node has lost the state of its chain's end with it, the
// block is fetched when the state is back. Else the error would soon come again.
TEST(cryptonote_protocol_handler, an_announced_block_that_could_not_be_judged_is_fetched_when_the_state_is_back)
{
  // (or the state was lost before, and is back as soon as the block has been refused because of that)
  for (const bool restored : {false, true})
  {
    SCOPED_TRACE(restored);
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.loses_state_before = true;
    core.restores_state = restored;
    cryptonote::cryptonote_connection_context peer;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    p2p.connections = {&peer};
    ASSERT_TRUE(announce(handler, peer, true, 7));
    EXPECT_EQ(core.looked_at, 1u);
    EXPECT_TRUE(core.has.empty());
    EXPECT_EQ(core.state_lost, !restored);
    std::vector<boost::uuids::uuid> called;
    p2p.asked.clear();
    ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
    EXPECT_EQ(called.size(), restored ? 1u : 0u);
    core.state_lost = false;
    ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
    EXPECT_EQ(called.size(), restored ? 0u : 1u);
    EXPECT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
    EXPECT_EQ(peer.m_state, cryptonote::cryptonote_connection_context::state_synchronizing);
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
  }
  for (const bool loses_state : {true, false})
  {
    SCOPED_TRACE(loses_state);
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.becomes = surplus_blocks_test_core::outcome::node_failed;
    core.loses_state = loses_state;
    cryptonote::cryptonote_connection_context peer, hidden;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    set_test_peer(hidden, 2, epee::net_utils::network_address{net::tor_address::unknown()});
    p2p.connections = {&hidden, &peer};
    for (auto* p : {&peer, &hidden})
      ASSERT_TRUE(announce(handler, *p, true, 7));
    EXPECT_EQ(core.looked_at, loses_state ? 1u : 2u);
    std::vector<boost::uuids::uuid> called;
    for (const bool lost : {true, false, false})
    {
      core.state_lost = loses_state && lost;
      p2p.asked.clear();
      ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
      EXPECT_EQ(called, loses_state && !lost && !p2p.asked.empty() ? std::vector<boost::uuids::uuid>{peer.m_connection_id} : std::vector<boost::uuids::uuid>{});
      if (lost)
      {
        EXPECT_TRUE(p2p.asked.empty());
      }
    }
    EXPECT_EQ(peer.m_state, loses_state ? cryptonote::cryptonote_connection_context::state_synchronizing : cryptonote::cryptonote_connection_context::state_normal);
    EXPECT_EQ(hidden.m_state, cryptonote::cryptonote_connection_context::state_normal);
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
  }
}

// Many peers can have announced a block while none could be added, and it can wait in the queue already. Then nobody has to be asked.
TEST(cryptonote_protocol_handler, what_waits_in_the_queue_comes_before_what_was_announced)
{
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  core.known.data[0] = 1;
  core.remembers = true;
  crypto::hash ids[2];
  cryptonote::block_complete_entry blocks[2]{};
  for (size_t i = 0; i < 2; ++i)
    blocks[i].block = make_test_block(8 + i, i ? ids[i - 1] : core.known, 7 + i, ids[i]);
  std::vector<cryptonote::cryptonote_connection_context> peers(4);
  for (size_t i = 0; i < peers.size(); ++i)
    set_test_peer(peers[i], i + 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, i + 1, 18080));
  core.state_lost = true;
  ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, peers[0], {blocks[0], blocks[1]}, true));
  p2p.connections = {&peers[1], &peers[2], &peers[3]};
  cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request request{};
  request.b = blocks[1];
  request.current_blockchain_height = 10;
  for (auto* peer : p2p.connections)
  {
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, *peer, request));
    ASSERT_TRUE(peer->m_fetch_later);
  }
  core.state_lost = false;
  p2p.asked.clear();
  std::vector<boost::uuids::uuid> called;
  ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
  EXPECT_EQ(called.size(), 1u);
  EXPECT_EQ(core.has, (std::set<crypto::hash>{ids[0], ids[1]}));
  for (size_t i = 0; i < 4; ++i)
    ASSERT_NO_FATAL_FAILURE(regular_work(handler, p2p, called));
  EXPECT_EQ(std::count(p2p.asked.begin(), p2p.asked.end(), int(cryptonote::NOTIFY_REQUEST_CHAIN::ID)), 0) << testing::PrintToString(p2p.asked);
  for (auto* peer : p2p.connections)
  {
    EXPECT_EQ(peer->m_state, cryptonote::cryptonote_connection_context::state_normal);
    EXPECT_FALSE(peer->m_fetch_later);
  }
}

// If the database cannot be read, that ends whatever a connection was called for. When it can be read again, the peer is asked for its
// chain.
TEST(cryptonote_protocol_handler, an_error_of_the_node_does_not_leave_a_connection_hanging)
{
  using unreadable = surplus_blocks_test_core::unreadable;
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, ids[2];
  known.data[0] = 1;
  cryptonote::block_complete_entry blocks[2]{};
  for (size_t i = 0; i < 2; ++i)
    blocks[i].block = make_test_block(8 + i, i ? ids[i - 1] : known, 7 + i, ids[i]);
  // the peer has just said which its top block is (or it had announced a block before that has come from another one since), or it has
  // not answered for a while, or its chain is known and it is to be asked for a block, or it has announced a block that the node could
  // not take, or its blocks have been left in the queue
  for (const char was : {'n', 'o', 's', 'k', 'a', 'q'})
    for (const unreadable what : {unreadable::its_chain, unreadable::everything})
    {
      if (was == 'k' && what == unreadable::its_chain)    // (this one does not need it)
        continue;
      SCOPED_TRACE(testing::Message() << was << ", " << (what == unreadable::everything ? "everything" : "its chain"));
      surplus_blocks_test_core core;
      surplus_blocks_test_p2p p2p;
      surplus_blocks_test_handler handler{core, &p2p, true};
      ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
      core.known = known;
      core.remembers = true;
      cryptonote::cryptonote_connection_context peer;
      set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      p2p.connections = {&peer};
      cryptonote::CORE_SYNC_DATA data{};
      data.current_height = 10;
      data.top_id = ids[1];
      std::vector<crypto::hash> asked_for;
      // once a second, and as the server does it: an error ends the work, and that is all
      size_t errors = 0;
      const auto work = [&]()
      {
        boost::this_thread::sleep_for(boost::chrono::milliseconds(110));
        p2p.asked.clear();
        try { handler.on_idle(); } catch (const std::exception&) { ++errors; }
        for (size_t calls = std::exchange(p2p.called, {}).size(); calls; --calls)
          try { handler.on_callback(peer); } catch (const std::exception&) { ++errors; }
      };
      if (was != 'a' && was != 'q')
      {
        ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
        ASSERT_EQ(p2p.called.size(), 1u);
        peer.m_later_id = known;
        peer.m_fetch_later = was == 'o';
      }
      if (was == 'n' || was == 'o' || was == 'k')
      {
        // (all of its chain was known before, but the blocks have not come, or have been lost)
        peer.m_last_response_height = 9;
        peer.m_last_known_hash = ids[1];
        if (was == 'k')
          peer.m_needed_objects = {ids[1]};
      }
      if (was == 's' || was == 'k')
      {
        p2p.called.clear();
        peer.m_callback_request_count = 0;
        peer.m_state = state::state_standby;
      }
      else if (was == 'a')
      {
        core.state_lost = true;
        core.cannot_read = what;
        cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request request{};
        request.b = blocks[0];
        request.current_blockchain_height = 9;
        ASSERT_TRUE(send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, peer, request));
        ASSERT_TRUE(peer.m_fetch_later);
        core.state_lost = false;
      }
      else if (was == 'q')
      {
        core.state_lost = true;
        ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, peer, {blocks[0], blocks[1]}));
        peer.m_state = state::state_normal;
        core.state_lost = false;
      }
      core.cannot_read = what;
      for (size_t i = 0; i < 3; ++i)
      {
        work();
        EXPECT_EQ(peer.m_callback_request_count, 0u);
        if (was == 'q' && what == unreadable::its_chain)    // (this one does not need it)
          EXPECT_EQ(core.has.size(), 2u);
        else
        {
          EXPECT_TRUE(p2p.asked.empty());
          EXPECT_EQ(errors, i + 1);
          EXPECT_EQ(peer.m_state, was == 'q' || (was == 'a' && what == unreadable::everything) ? state::state_normal : state::state_standby);
        }
      }
      core.cannot_read = unreadable::nothing;
      errors = 0;
      work();
      EXPECT_EQ(errors, 0u);
      if (was != 'q')
      {
        ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
        EXPECT_EQ(peer.m_state, state::state_synchronizing);
        ASSERT_NO_FATAL_FAILURE(name_chain(handler, p2p, peer, {known, ids[0], ids[1]}, asked_for));
        EXPECT_EQ(asked_for, (std::vector<crypto::hash>{ids[0], ids[1]}));
        ASSERT_NO_FATAL_FAILURE(send_blocks(handler, peer, 10, {blocks[0], blocks[1]}));
      }
      EXPECT_EQ(core.has, (std::set<crypto::hash>{ids[0], ids[1]}));
      EXPECT_EQ(peer.m_state, state::state_normal);
      work();
      EXPECT_FALSE(peer.m_fetch_later);
      EXPECT_TRUE(p2p.asked.empty());
      EXPECT_EQ(peer.m_state, state::state_normal);
      EXPECT_TRUE(p2p.dropped.empty());
      EXPECT_EQ(p2p.fail_score, 0u);
    }
}

// The same, but it is a message of the peer that cannot be handled to its end. The server only notes the error down: the connection stays.
TEST(cryptonote_protocol_handler, an_error_while_a_message_is_handled_does_not_leave_a_connection_hanging)
{
  using unreadable = surplus_blocks_test_core::unreadable;
  using state = cryptonote::cryptonote_connection_context::state;
  crypto::hash known{}, ids[3];
  known.data[0] = 1;
  cryptonote::block_complete_entry blocks[3]{};
  for (size_t i = 0; i < 3; ++i)
    blocks[i].block = make_test_block(8 + i, i ? ids[i - 1] : known, 7 + i, ids[i]);
  const std::vector<crypto::hash> chain{known, ids[0], ids[1], ids[2]};
  // the peer names its chain, or sends its blocks, or sends all that it has named and has more, or announces a block whose parent is
  // not here
  for (const char message : {'c', 'b', 'm', 'a'})
  {
    SCOPED_TRACE(message);
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.known = known;
    core.remembers = true;
    cryptonote::cryptonote_connection_context peer;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    p2p.connections = {&peer};
    std::vector<crypto::hash> asked_for;
    if (message == 'c')
    {
      cryptonote::CORE_SYNC_DATA data{};
      data.current_height = 11;
      data.top_id = ids[2];
      ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
      ASSERT_TRUE(handler.on_callback(peer));
      cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request names{};
      ASSERT_NO_FATAL_FAILURE(answer_with_chain(p2p, chain, names));
      p2p.asked.clear();
      core.cannot_read = unreadable::everything;
      ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, peer, names));
    }
    else if (message == 'a')
    {
      core.made_by = surplus_blocks_test_core::maker::on_unknown_block;
      core.cannot_read = unreadable::its_chain;
      cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request request{};
      request.b = blocks[2];
      request.current_blockchain_height = 11;
      ASSERT_TRUE(send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, peer, request));
      EXPECT_EQ(core.makers_looked_at, 0u);
    }
    else
    {
      const bool more = message == 'm';
      ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, peer, {chain.begin(), chain.end() - more}, asked_for, more));
      ASSERT_EQ(asked_for.size(), more ? 2u : 3u);
      EXPECT_TRUE(handler.get_block_queue().requested(ids[0]));
      p2p.asked.clear();
      core.cannot_read = more ? unreadable::its_chain : unreadable::everything;
      ASSERT_NO_FATAL_FAILURE(send_blocks(handler, peer, 11, {blocks, blocks + asked_for.size()}));
      EXPECT_EQ(core.has.size(), more ? 2u : 0u);
    }
    // nothing is asked of the peer now, and nothing waits for it
    EXPECT_TRUE(p2p.asked.empty());
    EXPECT_EQ(peer.m_state, state::state_standby);
    EXPECT_FALSE(handler.get_block_queue().requested(ids[0]));
    const auto work = [&]()
    {
      boost::this_thread::sleep_for(boost::chrono::milliseconds(110));
      ASSERT_TRUE(handler.on_idle());
      ASSERT_EQ(std::exchange(p2p.called, {}).size(), 1u);
      ASSERT_TRUE(handler.on_callback(peer));
    };
    p2p.called.clear();
    peer.m_callback_request_count = 0;
    EXPECT_THROW(work(), std::runtime_error);
    EXPECT_TRUE(p2p.asked.empty());
    EXPECT_EQ(peer.m_state, state::state_standby);
    // it can be read again
    core.cannot_read = unreadable::nothing;
    ASSERT_NO_FATAL_FAILURE(work());
    ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
    ASSERT_NO_FATAL_FAILURE(name_chain(handler, p2p, peer, chain, asked_for));
    const size_t here = core.has.size();
    EXPECT_EQ(asked_for, (std::vector<crypto::hash>{ids + here, ids + 3}));
    ASSERT_NO_FATAL_FAILURE(send_blocks(handler, peer, 11, {blocks + here, blocks + 3}));
    EXPECT_EQ(core.has, (std::set<crypto::hash>{ids[0], ids[1], ids[2]}));
    EXPECT_EQ(peer.m_state, state::state_normal);
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
  }
}

// The peer has asked for something. If it waited for it, it would hold it against the node after a while that nothing comes.
TEST(cryptonote_protocol_handler, a_peer_that_cannot_get_an_answer_is_not_left_waiting)
{
  using unreadable = surplus_blocks_test_core::unreadable;
  using state = cryptonote::cryptonote_connection_context::state;
  for (const bool can_read : {true, false})
    for (const bool chain : {true, false})
    {
      SCOPED_TRACE(testing::Message() << can_read << chain);
      surplus_blocks_test_core core;
      surplus_blocks_test_p2p p2p;
      surplus_blocks_test_handler handler{core, &p2p, true};
      ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
      cryptonote::cryptonote_connection_context peer;
      set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      p2p.connections = {&peer};
      // (the node waits for an answer of the peer itself)
      peer.m_state = state::state_synchronizing;
      peer.m_last_request_time = boost::posix_time::microsec_clock::universal_time();
      core.cannot_read = can_read ? unreadable::nothing : unreadable::its_chain;
      cryptonote::NOTIFY_REQUEST_CHAIN::request asks_for_chain{};
      asks_for_chain.block_ids.push_back(core.known);
      cryptonote::NOTIFY_REQUEST_GET_OBJECTS::request asks_for_blocks{};
      asks_for_blocks.blocks.push_back(core.known);
      if (chain)
        ASSERT_TRUE(send_to<cryptonote::NOTIFY_REQUEST_CHAIN>(handler, peer, asks_for_chain));
      else
        ASSERT_TRUE(send_to<cryptonote::NOTIFY_REQUEST_GET_OBJECTS>(handler, peer, asks_for_blocks));
      const int answer = chain ? int(cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::ID) : int(cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::ID);
      EXPECT_EQ(p2p.asked, can_read ? std::vector<int>{answer} : std::vector<int>{});
      EXPECT_EQ(p2p.dropped, can_read ? std::vector<boost::uuids::uuid>{} : std::vector<boost::uuids::uuid>{peer.m_connection_id});
      EXPECT_EQ(p2p.fail_score, 0u);
      EXPECT_EQ(peer.m_state, state::state_synchronizing);
      // after an error in the handling of any other message nobody waits
      p2p.dropped.clear();
      peer.m_state = state::state_normal;
      peer.m_last_request_time = boost::posix_time::not_a_date_time;
      cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request announces{};
      announces.b.block = make_test_block(8, core.known, 7, core.top_id);
      core.cannot_read = unreadable::everything;
      ASSERT_TRUE(send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, peer, announces));
      EXPECT_TRUE(p2p.dropped.empty());
      EXPECT_EQ(peer.m_state, state::state_normal);
    }
}

// A node asks one peer for the transactions of its pool, once. If its own pool cannot be read then, it does that later.
TEST(cryptonote_protocol_handler, the_pool_of_a_peer_is_asked_for_again_after_an_error)
{
  using unreadable = surplus_blocks_test_core::unreadable;
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  core.known.data[0] = 1;
  core.top_id = core.known;
  cryptonote::cryptonote_connection_context peer;
  set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  p2p.connections = {&peer};
  cryptonote::CORE_SYNC_DATA data{};
  data.current_height = 8;
  data.top_id = core.known;
  core.cannot_read = unreadable::its_pool;
  for (size_t i = 0; i < 2; ++i)
    EXPECT_THROW(handler.process_payload_sync_data(data, peer, true), std::runtime_error);
  EXPECT_TRUE(p2p.asked.empty());
  core.cannot_read = unreadable::nothing;
  for (size_t i = 0; i < 2; ++i)
    EXPECT_TRUE(handler.process_payload_sync_data(data, peer, true));
  EXPECT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_GET_TXPOOL_COMPLEMENT::ID});
}

// The peers do that at the same time, and each has its own thread. Those that wait for the first one do not try it either.
TEST(cryptonote_protocol_handler, of_blocks_announced_at_the_same_time_only_one_is_tried_if_it_cannot_be_written)
{
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  core.top = true;
  core.can_write = false;
  std::vector<cryptonote::cryptonote_connection_context> peers(5);
  for (size_t i = 0; i < peers.size(); ++i)
    set_test_peer(peers[i], i + 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, i + 1, 18080));
  // (nobody is through with a block before all of them have come)
  core.each_time = [&]() {
    for (size_t i = 0; i < 500 && core.makers_looked_at < peers.size(); ++i)
      boost::this_thread::sleep_for(boost::chrono::milliseconds(10));
  };
  crypto::hash id;
  cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request request{};
  request.b.block = make_test_block(7, crypto::null_hash, 7, id);
  request.current_blockchain_height = 8;
  std::vector<std::thread> threads;
  for (auto& peer : peers)
    threads.emplace_back([&handler, &peer, request]() mutable { send_to<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(handler, peer, request); });
  for (auto& thread : threads)
    thread.join();
  EXPECT_EQ(core.makers_looked_at, peers.size());
  EXPECT_EQ(core.looked_at, 1u);
  // (it is fetched from all of them later)
  for (const auto& peer : peers)
  {
    EXPECT_EQ(peer.m_state, cryptonote::cryptonote_connection_context::state_normal);
    EXPECT_TRUE(peer.m_fetch_later);
  }
  EXPECT_TRUE(p2p.dropped.empty());
  EXPECT_EQ(p2p.fail_score, 0u);
}

// While a node looks at a peer's list of blocks another of its threads adds blocks that wait in the queue, or goes over to
// another chain. What it finds then need not fit together, and that is not the peer's fault.
TEST(cryptonote_protocol_handler, a_list_of_blocks_is_looked_at_while_the_chain_changes)
{
  crypto::hash known{}, other{}, ids[3];
  known.data[0] = 1;
  other.data[0] = 2;
  make_test_block(8, known, 7, ids[0]);
  make_test_block(9, ids[0], 8, ids[1]);
  make_test_block(10, ids[1], 9, ids[2]);
  struct result { unsigned fail_score; bool dropped, apart, asked_for_blocks; };
  const auto look = [&](const std::vector<crypto::hash>& list, const std::function<void(surplus_blocks_test_core&)>& before, const std::function<void(surplus_blocks_test_core&, const crypto::hash&)>& meanwhile)
  {
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    EXPECT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.known = known;
    core.remembers = true;
    cryptonote::cryptonote_connection_context peer;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    p2p.connections = {&peer};
    cryptonote::CORE_SYNC_DATA data{};
    data.current_height = 12;
    data.top_id = other;
    EXPECT_TRUE(handler.process_payload_sync_data(data, peer, false));
    ++peer.m_callback_request_count;
    EXPECT_TRUE(handler.on_callback(peer));
    EXPECT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
    p2p.asked.clear();
    before(core);
    core.looks_for = [&](const crypto::hash& id) { meanwhile(core, id); };
    cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request chain{};
    chain.start_height = 7;
    chain.total_height = 12;
    chain.cumulative_difficulty = 1;
    chain.m_block_ids = list;
    EXPECT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, peer, chain));
    return result{p2p.fail_score, !p2p.dropped.empty(), peer.m_pos_apart != 0, p2p.asked == std::vector<int>{cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID}};
  };
  const auto take = [&](surplus_blocks_test_core& core, size_t first, size_t last)
  {
    for (size_t i = first; i <= last; ++i)
    {
      core.has.insert(ids[i]);
      core.at_height[8 + i] = ids[i];
    }
  };
  const auto nothing = [](surplus_blocks_test_core&) {};
  const auto nothing_changes = [](surplus_blocks_test_core&, const crypto::hash&) {};
  const std::vector<crypto::hash> list{known, ids[0], ids[1], ids[2], other};

  // nothing changes
  result r = look(list, nothing, nothing_changes);
  EXPECT_TRUE(!r.fail_score && !r.dropped && !r.apart && r.asked_for_blocks);
  // the blocks are added when some of them have been looked for already
  for (const size_t at : {0, 1, 2})
    for (const bool to_another_chain : {false, true})
    {
      SCOPED_TRACE(testing::Message() << "block " << at << ", to another chain: " << to_another_chain);
      r = look(list, nothing, [&](surplus_blocks_test_core& core, const crypto::hash& id) {
        if (id != ids[at])
          return;
        take(core, 0, 2);
        if (to_another_chain)
          core.beside = {ids[0], ids[1], ids[2]};
      });
      EXPECT_EQ(r.fail_score, 0u);
      EXPECT_FALSE(r.dropped);
      EXPECT_FALSE(r.apart);
      EXPECT_TRUE(r.asked_for_blocks);
    }
  // the node leaves the chain of these blocks between two looks at one of them
  size_t looks = 0;
  r = look(list, [&](surplus_blocks_test_core& core) { take(core, 0, 2); core.at_height[9] = other; }, [&](surplus_blocks_test_core& core, const crypto::hash& id) {
    if (id == ids[1] && ++looks == 2)
      core.beside = {ids[1], ids[2]};
  });
  EXPECT_GE(looks, 2u);
  EXPECT_TRUE(!r.fail_score && !r.dropped && !r.apart && r.asked_for_blocks);
  // the block whose parent is before the final checkpoint is one of the node's own meanwhile
  looks = 0;
  r = look(list, [&](surplus_blocks_test_core& core) { core.cannot_take = ids[0]; }, [&](surplus_blocks_test_core& core, const crypto::hash& id) {
    if (id == ids[0] && ++looks == 2)
      take(core, 0, 0);
  });
  EXPECT_GE(looks, 2u);
  EXPECT_TRUE(!r.fail_score && !r.dropped && !r.apart && r.asked_for_blocks);

  // Lists that do not hold are found out: one that leaves the node's chain and comes back to it,
  r = look({known, other, ids[1], ids[2]}, [&](surplus_blocks_test_core& core) { take(core, 0, 2); }, nothing_changes);
  EXPECT_EQ(r.fail_score, 5u);
  EXPECT_TRUE(r.dropped);
  // or another one of the node's chains,
  r = look({known, other, ids[1], ids[2]}, [&](surplus_blocks_test_core& core) { take(core, 0, 2); core.beside = {ids[1], ids[2]}; }, nothing_changes);
  EXPECT_EQ(r.fail_score, 5u);
  EXPECT_TRUE(r.dropped);
  // one with a gap,
  r = look({known, ids[1], ids[2]}, [&](surplus_blocks_test_core& core) { take(core, 0, 2); }, nothing_changes);
  EXPECT_EQ(r.fail_score, 5u);
  EXPECT_TRUE(r.dropped);
  // and one that leaves the node's chain before the final checkpoint
  r = look(list, [&](surplus_blocks_test_core& core) { core.cannot_take = ids[0]; }, nothing_changes);
  EXPECT_TRUE(!r.fail_score && !r.dropped && r.apart && !r.asked_for_blocks);
}

// When a split is over, all blocks of the other half can be here before this peer has named them, because another one was faster.
// Its chain can be longer than the node's own and have lost. Then there is nothing to get from it, and it has done nothing wrong.
TEST(cryptonote_protocol_handler, a_peer_whose_longer_chain_has_lost_stays_connected)
{
  crypto::hash known{}, ids[3];
  known.data[0] = 1;
  for (size_t i = 0; i < 3; ++i)
    make_test_block(8 + i, i ? ids[i - 1] : known, 7 + i, ids[i]);

  // Before proof of stake the longer chain is the better one. And a peer that has more blocks has to name some of them
  for (const bool started : {true, false})
    for (const size_t more : {0, 1})
    {
      SCOPED_TRACE(testing::Message() << "proof of stake: " << started << ", blocks that it does not name: " << more);
      surplus_blocks_test_core core;
      surplus_blocks_test_p2p p2p;
      surplus_blocks_test_handler handler{core, &p2p};
      ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
      core.known = known;
      core.remembers = true;
      core.started = started;
      cryptonote::cryptonote_connection_context peer;
      set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      p2p.connections = {&peer};
      cryptonote::CORE_SYNC_DATA data{};
      data.current_height = 11 + more;
      data.top_id = ids[2];
      ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
      ASSERT_TRUE(handler.on_callback(peer));
      ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
      core.has = core.beside = {ids[0], ids[1], ids[2]};
      ASSERT_EQ(core.get_current_blockchain_height(), 8u);

      cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request chain{};
      ASSERT_NO_FATAL_FAILURE(answer_with_chain(p2p, {known, ids[0], ids[1], ids[2]}, chain, more));
      p2p.asked.clear();
      ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, peer, chain));
      const bool stays = started && !more;
      EXPECT_EQ(p2p.dropped.size(), stays ? 0u : 1u);
      EXPECT_EQ(p2p.fail_score, 0u);
      EXPECT_EQ(peer.m_state == cryptonote::cryptonote_connection_context::state_normal, stays);
      EXPECT_EQ(handler.is_synchronized(), stays);
      EXPECT_EQ(std::count(p2p.asked.begin(), p2p.asked.end(), int(cryptonote::NOTIFY_REQUEST_CHAIN::ID)), 0);
      EXPECT_EQ(std::count(p2p.asked.begin(), p2p.asked.end(), int(cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID)), 0);
    }
}

// A peer's chain can grow while the node downloads it. If others have brought all that the peer had named, it is asked for the new block.
TEST(cryptonote_protocol_handler, a_peer_that_has_got_a_block_meanwhile_is_asked_for_it)
{
  crypto::hash known{}, ids[4];
  known.data[0] = 1;
  cryptonote::block_complete_entry first{};
  for (size_t i = 0; i < 4; ++i)
  {
    const cryptonote::blobdata blob = make_test_block(8 + i, i ? ids[i - 1] : known, 7 + i, ids[i]);
    if (i == 0)
      first.block = blob;
  }
  // (before proof of stake as well)
  for (const bool started : {true, false})
  {
    SCOPED_TRACE(testing::Message() << "proof of stake: " << started);
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.known = known;
    core.started = started;
    core.remembers = true;
    core.blocks_in_a_span = 1;
    cryptonote::cryptonote_connection_context peer;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    p2p.connections = {&peer};
    std::vector<crypto::hash> asked_for;
    ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, peer, {known, ids[0], ids[1], ids[2]}, asked_for));
    ASSERT_EQ(asked_for, std::vector<crypto::hash>{ids[0]});
    for (size_t i = 1; i < 3; ++i)
    {
      core.has.insert(ids[i]);
      core.at_height[8 + i] = ids[i];
    }
    p2p.asked.clear();
    ASSERT_NO_FATAL_FAILURE(send_blocks(handler, peer, 12, {first}));
    EXPECT_TRUE(p2p.dropped.empty());
    ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
    ASSERT_NO_FATAL_FAILURE(name_chain(handler, p2p, peer, {known, ids[0], ids[1], ids[2], ids[3]}, asked_for));
    EXPECT_EQ(asked_for, std::vector<crypto::hash>{ids[3]});
  }
}

// The last block of a download can come from one peer while the thread of another one, which has fewer blocks, adds it to the chain
// together with its own. The node has everything then, and nobody else would say so.
TEST(cryptonote_protocol_handler, a_download_can_end_with_a_peer_that_has_fewer_blocks)
{
  crypto::hash known{}, ids[2];
  known.data[0] = 1;
  cryptonote::block_complete_entry blocks[2]{};
  for (size_t i = 0; i < 2; ++i)
    blocks[i].block = make_test_block(8 + i, i ? ids[0] : known, 7 + i, ids[i]);

  for (const bool started : {false, true})
    for (const bool ends_with_lower : {true, false})
    {
      SCOPED_TRACE(testing::Message() << "proof of stake: " << started << ", the thread of the peer with fewer blocks adds the last one: " << ends_with_lower);
      surplus_blocks_test_core core;
      surplus_blocks_test_p2p p2p;
      surplus_blocks_test_handler handler{core, &p2p};
      ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
      core.known = known;
      core.started = started;
      core.remembers = core.keeps_target = true;
      core.blocks_in_a_span = 1;
      cryptonote::cryptonote_connection_context lower, higher;
      set_test_peer(lower, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      set_test_peer(higher, 2, MAKE_IPV4_ADDRESS_PORT(198, 51, 100, 2, 18080));
      p2p.connections = {&lower, &higher};
      std::vector<crypto::hash> asked_for;
      ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, lower, {known, ids[0]}, asked_for));
      ASSERT_EQ(asked_for, std::vector<crypto::hash>{ids[0]});
      ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, higher, {known, ids[0], ids[1]}, asked_for));
      ASSERT_EQ(asked_for, std::vector<crypto::hash>{ids[1]});
      ASSERT_EQ(core.target, 10u);

      for (const bool from_lower : {!ends_with_lower, ends_with_lower})
      {
        EXPECT_FALSE(handler.is_synchronized());
        ASSERT_NO_FATAL_FAILURE(send_blocks(handler, from_lower ? lower : higher, from_lower ? 9 : 10, {blocks[from_lower ? 0 : 1]}));
      }
      EXPECT_EQ(core.get_current_blockchain_height(), 10u);
      EXPECT_TRUE(handler.is_synchronized());
      EXPECT_TRUE(core.synchronized);
      EXPECT_TRUE(p2p.dropped.empty());
    }
}

// Before proof of stake a node is synchronized when it has as many blocks as the highest of its peers, and one of them has the same
// top block. That can come true without a download that ends and without a new peer: the next message of a peer shows it then.
TEST(cryptonote_protocol_handler, a_later_message_of_a_peer_shows_that_the_node_is_synchronized)
{
  crypto::hash top{}, unknown{}, another{}, older;
  top.data[0] = 1;
  unknown.data[0] = 2;
  another.data[0] = 3;
  const cryptonote::blobdata older_block = make_test_block(6, crypto::null_hash, 0, older);

  // a node that has 8 blocks, and what three peers say about theirs
  struct test_node
  {
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p};
    cryptonote::cryptonote_connection_context peers[3];

    void hears(size_t peer, uint64_t height, const crypto::hash& id)
    {
      auto& context = peers[peer];
      const bool first = context.m_state == cryptonote::cryptonote_connection_context::state_before_handshake;
      if (first)
        p2p.connections.push_back(&context);
      cryptonote::CORE_SYNC_DATA data{};
      data.current_height = height;
      data.top_id = id;
      EXPECT_TRUE(handler.process_payload_sync_data(data, context, first));
      EXPECT_NE(context.m_state, cryptonote::cryptonote_connection_context::state_before_handshake);
    }
    void loses(size_t peer)
    {
      p2p.connections.erase(std::find(p2p.connections.begin(), p2p.connections.end(), &peers[peer]));
      handler.on_connection_close(peers[peer]);
    }
  };
  const auto start = [&](test_node& node, bool started) {
    ASSERT_TRUE(node.handler.init(boost::program_options::variables_map{}));
    node.core.known = node.core.top_id = top;
    node.core.started = started;
    node.core.remembers = node.core.keeps_target = true;
    node.core.target = 0;
    node.core.has = node.core.beside = {older};     // (it is not one of the 8)
    node.core.side_block = older_block;
    for (uint8_t i = 0; i < 3; ++i)
    {
      set_test_peer(node.peers[i], i + 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, i + 1, 18080));
      node.peers[i].m_state = cryptonote::cryptonote_connection_context::state_before_handshake;
      node.peers[i].m_remote_blockchain_height = 0;
    }
  };

  // Under proof of stake the number of blocks says nothing, and a node finds out by itself that it is not behind (see_if_synchronized())
  for (const bool started : {false, true})
  {
    SCOPED_TRACE(testing::Message() << "proof of stake: " << started);
    {
      // The peer that has named the greatest height leaves. One of the others has another block at the height of the node's top block
      test_node node;
      ASSERT_NO_FATAL_FAILURE(start(node, started));
      node.hears(0, 20, unknown);
      node.hears(1, 8, top);
      node.hears(2, 8, another);
      node.hears(1, 8, top);
      EXPECT_EQ(node.core.target, 20u);
      EXPECT_FALSE(node.handler.is_synchronized());
      node.loses(0);
      EXPECT_EQ(node.core.target, 8u);
      EXPECT_FALSE(node.handler.is_synchronized());
      node.hears(1, 8, top);
      EXPECT_EQ(node.handler.is_synchronized(), !started);
      EXPECT_EQ(node.core.synchronized, !started);
    }
    {
      // It leaves, and the others have fewer blocks than the node. Then one connects that has the same ones
      test_node node;
      ASSERT_NO_FATAL_FAILURE(start(node, started));
      node.hears(0, 20, unknown);
      node.hears(1, 7, another);
      node.loses(0);
      EXPECT_EQ(node.core.target, 7u);
      EXPECT_FALSE(node.handler.is_synchronized());
      node.hears(2, 8, top);
      EXPECT_EQ(node.handler.is_synchronized(), !started);
    }
    {
      // The node was ahead of its peer, which has the same blocks now. (Under proof of stake it is enough that no peer is ahead)
      test_node node;
      ASSERT_NO_FATAL_FAILURE(start(node, started));
      node.hears(0, 7, older);
      EXPECT_EQ(node.handler.is_synchronized(), started);
      node.hears(0, 7, older);
      EXPECT_EQ(node.handler.is_synchronized(), started);
      node.hears(0, 8, top);
      EXPECT_TRUE(node.handler.is_synchronized());
    }
  }
}

// A node names the blocks of its chain in larger and larger steps, and a peer goes on from the first one of them that it has, with
// only so many blocks. If the two chains have split long ago, all of these can be blocks that both have. That is not all that the
// peer has: the node has to ask for the next ones, until it finds those that it lacks.
TEST(cryptonote_protocol_handler, a_split_is_found_however_long_ago_it_was)
{
  crypto::hash known{};
  known.data[0] = 1;
  const auto extend = [](std::vector<crypto::hash>& chain, size_t count) {
    for (; count > 0; --count)
    {
      crypto::hash id;
      make_test_block(7 + chain.size(), chain.back(), 6 + chain.size(), id);
      chain.push_back(id);
    }
  };
  // 'shared': blocks that both have after the first one, some of which end where an answer does
  // 'beside': blocks of the peer after the split that are here as well, from another peer
  struct split { size_t shared, own, peers, beside; };
  constexpr size_t ANSWER = BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT;
  std::vector<split> splits;
  for (const size_t shared : {size_t(0), ANSWER - 2, ANSWER - 1, ANSWER, 2 * ANSWER - 3, 2 * ANSWER - 2, 2 * ANSWER - 1, 4 * ANSWER + 7})
    for (const size_t peers : {size_t(5), ANSWER + 60})
    {
      splits.push_back({shared, 50, peers, 0});
      splits.push_back({shared, 50, peers, peers - 4});
      splits.push_back({shared, 50, peers, peers});
    }
  for (const split& s : splits)
  {
    SCOPED_TRACE(testing::Message() << s.shared << " shared blocks, then " << s.own << " here and " << s.peers << " there, of which " << s.beside << " are here as well");
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    std::vector<crypto::hash> shared{known};
    extend(shared, s.shared);
    std::vector<crypto::hash> ours = shared, theirs = shared;
    extend(ours, s.own);
    extend(theirs, s.peers);
    const size_t first_unknown = shared.size() + s.beside;
    core.known = known;
    core.remembers = core.names_its_top = true;
    core.has.insert(ours.begin() + 1, ours.end());
    for (size_t i = 1; i < ours.size(); ++i)
      core.at_height[7 + i] = ours[i];
    core.beside.insert(theirs.begin() + shared.size(), theirs.begin() + first_unknown);
    core.has.insert(core.beside.begin(), core.beside.end());
    ASSERT_EQ(core.get_current_blockchain_height(), 7 + ours.size());

    cryptonote::cryptonote_connection_context peer;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    p2p.connections = {&peer};
    cryptonote::CORE_SYNC_DATA data{};
    data.current_height = 7 + theirs.size();
    data.top_id = theirs.back();
    ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
    ASSERT_TRUE(handler.on_callback(peer));
    size_t questions = 0;
    while (p2p.asked == std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID} && questions <= theirs.size() / (ANSWER - 1) + 1)
    {
      ++questions;
      cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request chain{};
      ASSERT_NO_FATAL_FAILURE(answer_with_chain(p2p, theirs, chain));
      p2p.asked.clear();
      ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, peer, chain));
    }
    EXPECT_TRUE(p2p.dropped.empty());
    EXPECT_EQ(p2p.fail_score, 0u);
    EXPECT_EQ(questions, (std::min(first_unknown, theirs.size() - 1) - 1) / (ANSWER - 1) + 1);
    if (first_unknown == theirs.size())
    {
      // there is nothing to get from it
      EXPECT_EQ(std::count(p2p.asked.begin(), p2p.asked.end(), int(cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID)), 0);
      EXPECT_EQ(peer.m_state, cryptonote::cryptonote_connection_context::state_normal);
      continue;
    }
    ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_GET_OBJECTS::ID});
    cryptonote::NOTIFY_REQUEST_GET_OBJECTS::request request{};
    ASSERT_TRUE(read_sent<cryptonote::NOTIFY_REQUEST_GET_OBJECTS>(p2p.message.clone(), request));
    ASSERT_FALSE(request.blocks.empty());
    EXPECT_EQ(request.blocks.front(), theirs[first_unknown]);
  }
}

// What the node names when it goes on after an entry of which it has got all blocks from others: first of all its top block, which this
// peer has as well most of the time. With proof of stake also the last block of that entry, as the history alone may lead back to before it.
TEST(cryptonote_protocol_handler, a_node_names_its_top_block_before_the_last_one_of_the_peer)
{
  std::vector<crypto::hash> chain(1, crypto::null_hash);
  chain[0].data[0] = 1;
  for (size_t i = 1; i <= 250; ++i)
  {
    crypto::hash id;
    make_test_block(7 + i, chain.back(), 6 + i, id);
    chain.push_back(id);
  }
  constexpr size_t LAST_NAMED = BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT - 1, TOP = 150;
  for (const bool started : {true, false})
  {
    SCOPED_TRACE(testing::Message() << "proof of stake: " << started);
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
    core.known = chain[0];
    core.remembers = true;
    core.started = started;
    cryptonote::cryptonote_connection_context peer;
    set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
    p2p.connections = {&peer};
    cryptonote::CORE_SYNC_DATA data{};
    data.current_height = 7 + chain.size();
    data.top_id = chain.back();
    ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
    ASSERT_TRUE(handler.on_callback(peer));
    cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request entry{};
    ASSERT_NO_FATAL_FAILURE(answer_with_chain(p2p, chain, entry));
    ASSERT_EQ(entry.m_block_ids.back(), chain[LAST_NAMED]);
    // the others bring more than that before the answer comes
    for (size_t i = 1; i <= TOP; ++i)
    {
      core.has.insert(chain[i]);
      core.at_height[7 + i] = chain[i];
    }
    core.names_its_top = true;
    p2p.asked.clear();
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, peer, entry));
    EXPECT_TRUE(p2p.dropped.empty());
    ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID});
    cryptonote::NOTIFY_REQUEST_CHAIN::request request{};
    ASSERT_TRUE(read_sent<cryptonote::NOTIFY_REQUEST_CHAIN>(p2p.message.clone(), request));
    EXPECT_EQ(request.block_ids, started ? (std::list<crypto::hash>{chain[TOP], chain[LAST_NAMED], chain[0]}) : (std::list<crypto::hash>{chain[TOP], chain[0]}));
  }
}

// The validators of another chain are none here, or have other numbers. What a peer on such a chain passes on from them says
// nothing about the peer. But of a peer whose chain can become this node's chain every message counts.
TEST(cryptonote_protocol_handler, messages_of_another_chains_validators_are_passed_over)
{
  crypto::hash known{}, id, next_id;
  known.data[0] = 1;
  std::vector<cryptonote::block_complete_entry> blocks(2);
  blocks[0].block = make_test_block(8, known, 7, id);
  blocks[1].block = make_test_block(9, id, 8, next_id);
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  core.known = known;
  core.cannot_take = id;
  cryptonote::cryptonote_connection_context peer;
  set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  p2p.connections = {&peer};
  const auto gives_votes = [&]()
  {
    const size_t before = core.pos_messages;
    cryptonote::NOTIFY_POS_MESSAGES::request votes{};
    votes.attestations = {make_test_vote()};
    EXPECT_TRUE(send_to<cryptonote::NOTIFY_POS_MESSAGES>(handler, peer, votes));
    return core.pos_messages != before;
  };
  const auto names = [&](const crypto::hash& top, uint64_t height)
  {
    cryptonote::CORE_SYNC_DATA data{};
    data.current_height = height;
    data.top_id = top;
    ASSERT_TRUE(handler.process_payload_sync_data(data, peer, false));
    if (peer.m_state != cryptonote::cryptonote_connection_context::state_synchronizing)
      return;
    ++peer.m_callback_request_count;
    ASSERT_TRUE(handler.on_callback(peer));
    cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request chain{};
    chain.start_height = 7;
    chain.total_height = 10;
    chain.cumulative_difficulty = 1;
    chain.m_block_ids = {known, id, next_id};
    ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY>(handler, peer, chain));
  };
  EXPECT_TRUE(gives_votes());
  ASSERT_NO_FATAL_FAILURE(names(next_id, 10));
  ASSERT_EQ(peer.m_state, cryptonote::cryptonote_connection_context::state_normal);
  EXPECT_FALSE(gives_votes());
  // it has come over to this node's chain
  ASSERT_NO_FATAL_FAILURE(names(known, 8));
  EXPECT_TRUE(gives_votes());
  // it is on the other one again
  ASSERT_NO_FATAL_FAILURE(names(next_id, 10));
  EXPECT_FALSE(gives_votes());
  // and that one can be taken here now
  core.cannot_take = crypto::null_hash;
  ASSERT_NO_FATAL_FAILURE(names(next_id, 10));
  cryptonote::NOTIFY_RESPONSE_GET_OBJECTS::request objects{};
  objects.current_blockchain_height = 10;
  objects.blocks = blocks;
  ASSERT_TRUE(send_to<cryptonote::NOTIFY_RESPONSE_GET_OBJECTS>(handler, peer, objects));
  EXPECT_EQ(core.looked_at, 2u);
  ASSERT_EQ(peer.m_state, cryptonote::cryptonote_connection_context::state_normal);
  EXPECT_TRUE(gives_votes());

  // The same when one of its blocks shows that they do not build on the final checkpoint.
  blocks.pop_back();
  core.becomes = surplus_blocks_test_core::outcome::before_final;
  ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, peer, blocks));
  EXPECT_FALSE(gives_votes());
  core.becomes = surplus_blocks_test_core::outcome::too_early;
  ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, peer, blocks));
  EXPECT_TRUE(gives_votes());

  // The thread of another connection can find it: the one that has added the block below.
  cryptonote::cryptonote_connection_context other;
  set_test_peer(other, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
  p2p.connections = {&other, &peer};
  core.becomes = surplus_blocks_test_core::outcome::before_final;
  core.becomes_from = 8;
  core.remembers = true;
  core.has.clear();
  core.blocks_in_a_span = 1;
  blocks.resize(2);
  blocks[1].block = make_test_block(9, id, 8, next_id);
  std::vector<crypto::hash> asked_for;
  ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, other, {known, id, next_id}, asked_for));
  ASSERT_EQ(asked_for, std::vector<crypto::hash>{id});
  ASSERT_NO_FATAL_FAILURE(name_top_and_chain(handler, p2p, peer, {known, id, next_id}, asked_for));
  ASSERT_EQ(asked_for, std::vector<crypto::hash>{next_id});
  ASSERT_NO_FATAL_FAILURE(send_blocks(handler, peer, 10, {blocks[1]}));
  ASSERT_EQ(peer.m_state, cryptonote::cryptonote_connection_context::state_normal);
  EXPECT_TRUE(gives_votes());
  ASSERT_NO_FATAL_FAILURE(send_blocks(handler, other, 10, {blocks[0]}));
  EXPECT_EQ(core.has, std::set<crypto::hash>{id});
  EXPECT_FALSE(gives_votes());
  EXPECT_FALSE(other.m_pos_apart);
  EXPECT_TRUE(p2p.dropped.empty());
}

// Whatever else comes with a block than its own transactions does not get into the pool.
TEST(cryptonote_protocol_handler, transactions_that_a_block_does_not_name_are_refused)
{
  const block_with_transactions test;
  const std::vector<cryptonote::blobdata>& tx = test.blobs;
  uint64_t slot = 0;
  uint8_t id = 0;
  struct { std::vector<crypto::hash> named; std::vector<cryptonote::blobdata> come; } const cases[] = {
    {{test.hashes[0]}, {tx[1]}},
    {{test.hashes[0], test.hashes[1]}, {tx[0], tx[2]}},
    {{test.hashes[0], test.hashes[1]}, {tx[1], tx[1]}},
    {{test.hashes[1], test.hashes[1]}, {tx[1], tx[1]}},
    {{test.hashes[1], test.hashes[1]}, {tx[1], tx[2]}},
    {{test.hashes[1], test.hashes[1]}, {tx[1]}},
    {{test.hashes[1], test.hashes[1]}, {}},
  };
  for (const auto& c : cases)
    for (const bool in_pool : {false, true})  // all that the block needs is here already
      for (const char way : {'w', 'f', 'd'})
      {
        if (way == 'd' && c.come.size() != c.named.size())
          continue;                           // (a peer that leaves out something that it was asked for is dropped at once)
        SCOPED_TRACE(testing::Message() << "case " << (&c - cases) << ", in the pool: " << in_pool << ", way " << way);
        surplus_blocks_test_core core;
        surplus_blocks_test_p2p p2p;
        surplus_blocks_test_handler handler{core, &p2p, true};
        ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
        cryptonote::cryptonote_connection_context sender;
        ++id;
        set_test_peer(sender, id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, id, 18080));
        p2p.connections = {&sender};
        core.known.data[0] = 1;
        if (in_pool)
          core.in_pool = {test.txs[0], test.txs[1]};
        const std::set<crypto::hash> before = hashes_of(core.in_pool);

        crypto::hash block_id;
        cryptonote::block_complete_entry entry{};
        entry.block = make_test_block(8, core.known, ++slot, block_id, c.named);
        entry.txs = c.come;
        if (way == 'd')
          ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, sender, {entry}));
        else
          ASSERT_TRUE(test.announce(handler, sender, way == 'f', entry.block, entry.txs));
        EXPECT_EQ(core.looked_at, 0u);
        EXPECT_EQ(hashes_of(core.in_pool), before);
        EXPECT_EQ(p2p.dropped.size(), 1u);
        EXPECT_EQ(p2p.fail_score, 1u);
        EXPECT_TRUE(p2p.asked.empty());
        EXPECT_EQ(p2p.passed_on, 0u);
      }
}

// Before a block's transactions get into the pool, the node looks at who has made the block. That
// means to check a signature, so it is not done for a block that lacks transactions: anybody who has
// a few signed blocks could send them again and again with transactions that nobody has.
TEST(cryptonote_protocol_handler, who_made_a_block_comes_before_its_transactions)
{
  using maker = surplus_blocks_test_core::maker;
  const block_with_transactions test;
  uint64_t slot = 0;
  uint8_t id = 0;
  for (const maker made_by : {maker::wrong, maker::on_unknown_block, maker::node_failed})
    for (const bool complete : {false, true})
      for (const char way : {'w', 'f', 'd'})
      {
        if (way == 'd' && !complete)
          continue;
        SCOPED_TRACE(testing::Message() << "maker " << (int)made_by << ", complete: " << complete << ", way " << way);
        surplus_blocks_test_core core;
        surplus_blocks_test_p2p p2p;
        surplus_blocks_test_handler handler{core, &p2p, true};
        ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
        cryptonote::cryptonote_connection_context sender;
        ++id;
        set_test_peer(sender, id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, id, 18080));
        p2p.connections = {&sender};
        core.known.data[0] = 1;
        core.made_by = made_by;

        crypto::hash block_id;
        cryptonote::block_complete_entry entry{};
        entry.block = make_test_block(8, core.known, ++slot, block_id, test.hashes);
        if (complete)
          entry.txs = test.blobs;
        if (way == 'd')
          ASSERT_NO_FATAL_FAILURE(download_from(handler, core, p2p, sender, {entry}));
        else
          ASSERT_TRUE(test.announce(handler, sender, way == 'f', entry.block, entry.txs));
        EXPECT_EQ(core.makers_looked_at, complete ? 1u : 0u);
        EXPECT_EQ(core.transactions_looked_at, 0u);
        EXPECT_EQ(core.looked_at, 0u);
        EXPECT_TRUE(core.in_pool.empty());
        const bool blamed = complete && (made_by == maker::wrong || (way == 'd' && made_by == maker::on_unknown_block));
        const bool anew = way == 'd' && made_by == maker::node_failed;
        EXPECT_EQ(p2p.dropped.size(), blamed || anew ? 1u : 0u);
        EXPECT_EQ(p2p.fail_score, blamed ? 1u : 0u);
        if (!complete)
        {
          EXPECT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::ID});
        }
        else if (way != 'd')
        {
          EXPECT_EQ(p2p.asked, made_by == maker::on_unknown_block ? std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID} : std::vector<int>{});
        }
      }
}

// If some of a block's transactions do not come with it, all that the node does not have are asked for,
// and until all of them are there it does nothing with those that have come.
TEST(cryptonote_protocol_handler, the_pool_does_not_get_a_part_of_a_block)
{
  const block_with_transactions test;
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  cryptonote::cryptonote_connection_context sender;
  set_test_peer(sender, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  p2p.connections = {&sender};
  core.in_pool = {test.txs[1]};
  crypto::hash block_id;
  cryptonote::blobdata block;
  uint64_t slot = 0;
  for (const bool fluffy : {false, true})
    for (const std::vector<cryptonote::blobdata>& come : {std::vector<cryptonote::blobdata>{}, {test.blobs[0]}, {test.blobs[2]}, {test.blobs[1], test.blobs[2]}})
    {
      SCOPED_TRACE(testing::Message() << "fluffy: " << fluffy << ", " << come.size() << " transactions");
      p2p.asked.clear();
      block = make_test_block(7, crypto::null_hash, ++slot, block_id, test.hashes);
      ASSERT_TRUE(test.announce(handler, sender, fluffy, block, come));
      EXPECT_EQ(core.transactions_looked_at, 0u);
      EXPECT_EQ(core.looked_at, 0u);
      EXPECT_EQ(hashes_of(core.in_pool), std::set<crypto::hash>{test.hashes[1]});
      ASSERT_EQ(p2p.asked, std::vector<int>{cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::ID});
      cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::request request{};
      ASSERT_TRUE(read_sent<cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX>(std::move(p2p.message), request));
      EXPECT_EQ(request.missing_tx_indices, (std::vector<uint64_t>{0, 2}));
    }
  ASSERT_TRUE(test.announce(handler, sender, true, block, {test.blobs[0], test.blobs[2]}));
  EXPECT_EQ(core.looked_at, 1u);
  EXPECT_EQ(hashes_of(core.in_pool), hashes_of(test.txs));

  // once the node has the block, nothing is done with what comes with it
  core.known = block_id;
  core.in_pool.clear();
  core.transactions_looked_at = 0;
  p2p.asked.clear();
  for (const bool fluffy : {false, true})
    ASSERT_TRUE(test.announce(handler, sender, fluffy, block, test.blobs));
  EXPECT_EQ(core.transactions_looked_at, 0u);
  EXPECT_EQ(core.looked_at, 1u);
  EXPECT_TRUE(core.in_pool.empty());
  EXPECT_TRUE(p2p.asked.empty());

  // a peer that never sends what is missing is not asked for it without end
  block = make_test_block(7, crypto::null_hash, ++slot, block_id, test.hashes);
  for (size_t i = 0; i < 20; ++i)
    ASSERT_TRUE(test.announce(handler, sender, true, block, {}));
  EXPECT_GE(p2p.asked.size(), 2u);
  EXPECT_LT(p2p.asked.size(), 10u);
  EXPECT_TRUE(p2p.dropped.empty());
  EXPECT_EQ(p2p.fail_score, 0u);
}

// A message of a few kilobytes can name thousands of big transactions that the node has.
TEST(cryptonote_protocol_handler, what_a_block_names_is_not_read_before_the_block_is_taken)
{
  const block_with_transactions test;
  for (const uint8_t version : {uint8_t(1), uint8_t(HF_VERSION_ETH_POS)})
    for (const bool fluffy : {false, true})
    {
      SCOPED_TRACE(testing::Message() << "version " << (int)version << ", fluffy: " << fluffy);
      surplus_blocks_test_core core;
      surplus_blocks_test_p2p p2p;
      surplus_blocks_test_handler handler{core, &p2p, true};
      cryptonote::cryptonote_connection_context sender, other;
      set_test_peer(sender, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      set_test_peer(other, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
      p2p.connections = {&sender, &other};
      core.in_chain = {test.txs[0]};
      core.in_pool = {test.txs[1]};

      // one is missing
      crypto::hash block_id;
      const cryptonote::blobdata block = make_test_block(7, crypto::null_hash, 1, block_id, test.hashes, 5, version);
      ASSERT_TRUE(test.announce(handler, sender, fluffy, block, {}));
      EXPECT_EQ(p2p.asked.size(), 1u);
      EXPECT_EQ(core.looked_at, 0u);
      EXPECT_EQ(core.transactions_read, 0u);
      // none is missing, but the block is no good
      core.becomes = surplus_blocks_test_core::outcome::failed;
      ASSERT_TRUE(test.announce(handler, sender, fluffy, block, {test.blobs[2]}));
      EXPECT_EQ(core.looked_at, 1u);
      EXPECT_EQ(core.transactions_read, 0u);
      EXPECT_EQ(p2p.passed_on, 0u);
      // this one is, and the other node gets them all
      core.becomes = surplus_blocks_test_core::outcome::taken;
      sender.m_state = cryptonote::cryptonote_connection_context::state_normal;
      ASSERT_TRUE(test.announce(handler, sender, fluffy, block, {test.blobs[2]}));
      EXPECT_EQ(core.looked_at, 2u);
      EXPECT_EQ(core.transactions_read, 2u);
      EXPECT_EQ(p2p.passed_on, 1u);
      cryptonote::NOTIFY_NEW_BLOCK::request passed_on{};
      ASSERT_TRUE(read_sent<cryptonote::NOTIFY_NEW_BLOCK>(std::move(p2p.last_passed_on), passed_on));
      EXPECT_EQ(passed_on.b.txs, test.blobs);
    }
}

// A node that has just come to the end of a download can lack a block or two. On the chain of the delegates the core takes the newest
// block of a peer for a bad one then. So it only gets to look at a block of the old kind if the parent is here.
TEST(cryptonote_protocol_handler, a_block_of_the_old_kind_without_its_parent_shows_that_something_is_missing)
{
  crypto::hash known{}, other{}, id;
  known.data[0] = 1;
  other.data[0] = 2;
  for (const bool fluffy : {false, true})
    for (const bool started : {false, true})
      for (const bool parent_is_here : {false, true})
      {
        SCOPED_TRACE(testing::Message() << "fluffy: " << fluffy << ", proof of stake has started: " << started << ", the parent is here: " << parent_is_here);
        surplus_blocks_test_core core;
        surplus_blocks_test_p2p p2p;
        surplus_blocks_test_handler handler{core, &p2p, true};
        cryptonote::cryptonote_connection_context peer;
        set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
        p2p.connections = {&peer};
        core.known = known;
        core.started = started;
        core.becomes = surplus_blocks_test_core::outcome::failed;

        const cryptonote::blobdata block = make_test_block(9, parent_is_here ? known : other, 1, id, {}, 5, HF_VERSION_PROOF_OF_STAKE);
        ASSERT_TRUE(block_with_transactions().announce(handler, peer, fluffy, block, {}));
        // (once proof of stake has started there is no block of the old kind that could be missing)
        const bool is_behind = !started && !parent_is_here;
        EXPECT_EQ(core.looked_at, is_behind ? 0u : 1u);
        EXPECT_EQ(p2p.asked, is_behind ? std::vector<int>{cryptonote::NOTIFY_REQUEST_CHAIN::ID} : std::vector<int>{});
        EXPECT_EQ(p2p.fail_score, is_behind ? 0u : 1u);
        EXPECT_EQ(p2p.dropped.size(), is_behind ? 0u : 1u);
        EXPECT_EQ(peer.m_state == cryptonote::cryptonote_connection_context::state_synchronizing, is_behind);
      }
}

// A peer that takes no blocks without their transactions would take one for a bad block that lacks some of them.
TEST(cryptonote_protocol_handler, a_block_that_lacks_a_transaction_only_goes_to_peers_that_ask_for_it)
{
  const block_with_transactions test;
  for (const uint32_t support_flags : {0, P2P_SUPPORT_FLAG_FLUFFY_BLOCKS})
    for (const size_t lost : {0, 1, 3})   // the one of the chain, the one of the pool, none
    {
      SCOPED_TRACE(testing::Message() << "support flags: " << support_flags << ", lost: " << lost);
      surplus_blocks_test_core core;
      surplus_blocks_test_p2p p2p;
      surplus_blocks_test_handler handler{core, &p2p, true};
      cryptonote::cryptonote_connection_context sender, other;
      set_test_peer(sender, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      set_test_peer(other, 2, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 2, 18080));
      p2p.connections = {&sender, &other};
      p2p.support_flags = support_flags;
      core.in_chain = {test.txs[0]};
      core.in_pool = {test.txs[1]};
      core.cannot_find = lost < test.hashes.size() ? test.hashes[lost] : crypto::null_hash;

      crypto::hash block_id;
      const cryptonote::blobdata block = make_test_block(7, crypto::null_hash, 1, block_id, test.hashes);
      ASSERT_TRUE(test.announce(handler, sender, true, block, {test.blobs[2]}));
      EXPECT_EQ(core.looked_at, 1u);
      EXPECT_EQ(p2p.passed_on, support_flags || lost == 3 ? 1u : 0u);
      EXPECT_EQ(p2p.fail_score, 0u);
    }
}

// A peer is not blamed for one block that could not join the main chain, but it cannot send such blocks
// of one proposer for one slot without end.
TEST(cryptonote_protocol_handler, blocks_that_fail_on_the_chain_are_counted)
{
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  cryptonote::cryptonote_connection_context peer;
  set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  p2p.connections = {&peer};
  core.becomes = surplus_blocks_test_core::outcome::failed_on_the_chain;

  for (uint64_t slot = 0; slot < 300; ++slot)
    ASSERT_TRUE(announce(handler, peer, slot % 2, slot));
  for (size_t i = 0; i < 100; ++i)
    ASSERT_TRUE(announce(handler, peer, i % 2, i % 7));
  EXPECT_EQ(core.looked_at, 400u);
  EXPECT_TRUE(p2p.dropped.empty());
  EXPECT_EQ(p2p.fail_score, 0u);
  ASSERT_TRUE(announce(handler, peer, false, 0));
  EXPECT_EQ(core.looked_at, 400u);
  EXPECT_EQ(p2p.dropped.size(), 1u);
  EXPECT_EQ(p2p.fail_score, 1u);
}

// A proof of stake block is passed on without its transactions, also if it is not on the main chain.
// A peer that does not have one of them asks for it, and is not dropped for that.
TEST(cryptonote_protocol_handler, transactions_of_a_block_beside_the_main_chain_can_be_asked_for)
{
  surplus_blocks_test_core core;
  surplus_blocks_test_p2p p2p;
  surplus_blocks_test_handler handler{core, &p2p, true};
  cryptonote::cryptonote_connection_context peer;
  set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
  p2p.connections = {&peer};

  const std::vector<cryptonote::transaction> txs = make_test_transactions(3);
  std::vector<crypto::hash> hashes;
  for (const auto& tx : txs)
    hashes.push_back(cryptonote::get_transaction_hash(tx));
  crypto::hash id;
  core.side_block = make_test_block(7, crypto::null_hash, 1, id, hashes);

  const auto ask = [&](const crypto::hash& block_id, const std::vector<uint64_t>& which)
  {
    p2p.asked.clear();
    p2p.dropped.clear();
    p2p.fail_score = 0;
    cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX::request request{};
    request.block_hash = block_id;
    request.current_blockchain_height = 8;
    request.missing_tx_indices = which;
    return send_to<cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX>(handler, peer, request);
  };
  // the transactions of the block that were sent
  const auto got = [&]()
  {
    std::set<crypto::hash> ids;
    cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request answer{};
    if (p2p.asked != std::vector<int>{cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::ID} ||
        !read_sent<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(std::move(p2p.message), answer) || answer.b.block != core.side_block)
      return ids;
    for (const auto& blob : answer.b.txs)
    {
      cryptonote::transaction tx;
      if (cryptonote::parse_and_validate_tx_from_blob(blob, tx))
        ids.insert(cryptonote::get_transaction_hash(tx));
    }
    return ids;
  };

  for (const bool started : {false, true})
  {
    SCOPED_TRACE(started);
    core.started = started;
    // some are on the main chain (in another block), the others are in the pool
    for (size_t n = 0; n <= txs.size(); ++n)
    {
      core.in_chain.assign(txs.begin(), txs.begin() + n);
      core.in_pool.assign(txs.begin() + n, txs.end());
      ASSERT_TRUE(ask(id, {0, 2, 1}));
      EXPECT_TRUE(p2p.dropped.empty()) << n;
      EXPECT_EQ(got(), (std::set<crypto::hash>{hashes.begin(), hashes.end()})) << n;
      ASSERT_TRUE(ask(id, {1}));
      EXPECT_TRUE(p2p.dropped.empty()) << n;
      EXPECT_EQ(got(), (std::set<crypto::hash>{hashes[1]})) << n;
    }
    // One of them is not here any more, or the block itself is not. Before proof of stake that is an
    // offence, as only blocks of the main chain are passed on.
    core.in_chain = {txs[0]};
    core.in_pool = {txs[2]};
    ASSERT_TRUE(ask(id, {0, 1}));
    EXPECT_TRUE(p2p.asked.empty());
    EXPECT_EQ(p2p.dropped.size(), started ? 0u : 1u);
    crypto::hash other = id;
    other.data[0] ^= 1;
    ASSERT_TRUE(ask(other, {0}));
    EXPECT_TRUE(p2p.asked.empty());
    EXPECT_EQ(p2p.dropped.size(), started ? 0u : 1u);
    // what no honest node asks for stays an offence
    ASSERT_TRUE(ask(id, {0, 0}));
    EXPECT_EQ(p2p.dropped.size(), 1u);
    EXPECT_EQ(p2p.fail_score, 1u);
    ASSERT_TRUE(ask(id, {3}));
    EXPECT_EQ(p2p.dropped.size(), 1u);
  }
}

namespace nodetool { template class node_server<cryptonote::t_cryptonote_protocol_handler<test_core>>; }
namespace cryptonote { template class t_cryptonote_protocol_handler<test_core>; }

namespace
{
  // keeps all messages that the node sends, and to whom
  struct names_test_p2p : surplus_blocks_test_p2p
  {
    struct sent_message
    {
      uint8_t to;
      int command;
      epee::byte_slice message;
    };
    std::vector<sent_message> sent;

    bool relay_notify_to_list(int command, epee::levin::message_writer writer, std::vector<std::pair<epee::net_utils::zone, boost::uuids::uuid>> to) override
    {
      const epee::byte_slice message = writer.finalize_notify(command);
      for (const auto& connection : to)
        sent.push_back({connection.second.data[0], command, message.clone()});
      return true;
    }
    bool invoke_notify_to_peer(int command, epee::levin::message_writer writer, const epee::net_utils::connection_context_base& context) override
    {
      sent.push_back({context.m_connection_id.data[0], command, writer.finalize_notify(command)});
      return true;
    }
  };

  // A node that is up to date, and its peers: 1, 2 and so on
  struct names_test
  {
    surplus_blocks_test_core core;
    names_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p, true};
    std::deque<cryptonote::cryptonote_connection_context> peers;

    explicit names_test(size_t count)
    {
      core.remembers = core.top = true;
      core.known = crypto::rand<crypto::hash>();
      p2p.support_flags = P2P_SUPPORT_FLAG_FLUFFY_BLOCKS;
      for (size_t i = 1; i <= count; ++i)
      {
        peers.emplace_back();
        set_test_peer(peers.back(), i, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, (uint8_t)i, 18080));
        p2p.connections.push_back(&peers.back());
      }
    }
    cryptonote::cryptonote_connection_context& peer(size_t number) { return peers.at(number - 1); }

    // "1 2057" is that message to peer 1
    std::multiset<std::string> sent() const
    {
      std::multiset<std::string> res;
      for (const auto& m : p2p.sent)
        res.insert(std::to_string(m.to) + " " + std::to_string(m.command));
      return res;
    }
    // what the node sends when it gets to its regular work after so many milliseconds
    std::multiset<std::string> sends_after(unsigned milliseconds)
    {
      p2p.sent.clear();
      boost::this_thread::sleep_for(boost::chrono::milliseconds(milliseconds));
      EXPECT_TRUE(handler.on_tick());
      return sent();
    }
    // what it sends when this has come from a peer
    template<typename t_command>
    std::multiset<std::string> sends_on(size_t number, typename t_command::request request)
    {
      p2p.sent.clear();
      EXPECT_TRUE(send_to<t_command>(handler, peer(number), request));
      return sent();
    }
    template<typename t_command>
    typename t_command::request message(size_t number = 0) const
    {
      typename t_command::request request{};
      if (number < p2p.sent.size() && p2p.sent[number].command == t_command::ID)
      {
        EXPECT_TRUE(read_sent<t_command>(p2p.sent[number].message.clone(), request));
      }
      else
        ADD_FAILURE() << "there is no such message";
      return request;
    }
    std::multiset<std::string> names_block(size_t number, const crypto::hash& id)
    {
      cryptonote::NOTIFY_NEW_BLOCK_NAME::request request{};
      request.id = id;
      return sends_on<cryptonote::NOTIFY_NEW_BLOCK_NAME>(number, request);
    }
    std::multiset<std::string> wants_blocks_at_once(size_t number, bool at_once)
    {
      cryptonote::NOTIFY_BLOCKS_AT_ONCE::request request{};
      request.at_once = at_once;
      return sends_on<cryptonote::NOTIFY_BLOCKS_AT_ONCE>(number, request);
    }
    std::multiset<std::string> sends_block(size_t number, const cryptonote::blobdata& blob)
    {
      cryptonote::NOTIFY_NEW_FLUFFY_BLOCK::request request{};
      request.b.block = blob;
      request.current_blockchain_height = 9;
      return sends_on<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>(number, request);
    }
    std::multiset<std::string> names_payments(size_t number, const std::vector<crypto::hash>& ids)
    {
      cryptonote::NOTIFY_TRANSACTION_NAMES::request request{};
      for (const crypto::hash& id : ids)
        request.names.push_back(cryptonote::get_tx_name(id));
      return sends_on<cryptonote::NOTIFY_TRANSACTION_NAMES>(number, request);
    }
  };
  using messages = std::multiset<std::string>;

  // with three votes, in two attestations
  cryptonote::block make_block_with_votes(const crypto::hash& prev_id, uint64_t slot)
  {
    crypto::hash id;
    cryptonote::block b;
    EXPECT_TRUE(cryptonote::parse_and_validate_block_from_blob(make_test_block(8, prev_id, slot, id), b));
    for (const size_t count : {2, 1})
    {
      pos::attestation a;
      a.aggregation_bits = pos::bitlist(5);
      for (size_t i = 0; i < count; ++i)
      {
        a.aggregation_bits.set(2 * i);
        a.signatures.emplace_back();
        a.signatures.back().data = "signature " + std::to_string(b.pos_body.attestations.size()) + std::to_string(i);
      }
      b.pos_body.attestations.push_back(a);
    }
    cryptonote::set_pos_signatures_hash(b);
    b.invalidate_hashes();
    return b;
  }

  std::set<uint64_t> names_of(const std::vector<crypto::hash>& ids)
  {
    std::set<uint64_t> names;
    for (const crypto::hash& id : ids)
      names.insert(cryptonote::get_tx_name(id));
    return names;
  }
}

// A peer only names a new block. It can come from another one at once, so the node waits for a moment before it asks. It asks one
// peer after the other.
TEST(cryptonote_protocol_handler, a_new_block_is_asked_for_by_its_name)
{
  names_test node(3);
  // some peers are to send their blocks at once: here all, because there are few
  EXPECT_EQ(node.sends_after(0), (messages{"1 2057", "2 2057", "3 2057"}));
  EXPECT_TRUE(node.message<cryptonote::NOTIFY_BLOCKS_AT_ONCE>().at_once);
  EXPECT_EQ(node.sends_after(0), messages{});

  crypto::hash id;
  const cryptonote::blobdata blob = make_test_block(8, node.core.known, 100, id);
  EXPECT_EQ(node.names_block(1, id), messages{});
  EXPECT_EQ(node.sends_after(0), messages{});
  EXPECT_EQ(node.sends_after(230), messages{"1 2009"});
  const auto request = node.message<cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX>();
  EXPECT_EQ(request.block_hash, id);
  EXPECT_TRUE(request.missing_tx_indices.empty() && request.missing_signatures.empty());
  EXPECT_EQ(node.names_block(2, id), messages{});
  EXPECT_EQ(node.sends_after(100), messages{});
  EXPECT_EQ(node.sends_after(450), messages{"2 2009"});

  // those that have named it, or sent it, do not hear of it again
  EXPECT_EQ(node.sends_block(1, blob), messages{"3 2056"});
  EXPECT_EQ(node.message<cryptonote::NOTIFY_NEW_BLOCK_NAME>().id, id);
  EXPECT_TRUE(node.core.has.count(id));
  EXPECT_EQ(node.names_block(3, id), messages{});
  EXPECT_EQ(node.sends_after(560), messages{});
  // one that the node has made itself, for example
  crypto::hash own;
  make_test_block(8, node.core.known, 101, own);
  node.core.has.insert(own);
  EXPECT_EQ(node.names_block(3, own), messages{});
  EXPECT_EQ(node.sends_after(230), messages{});
  EXPECT_TRUE(node.p2p.dropped.empty());
}

// Most peers hear the name of a new block. Those that have asked for it get the block at once, without the signatures of its votes.
TEST(cryptonote_protocol_handler, a_new_block_goes_at_once_to_who_wants_it)
{
  names_test node(3);
  const auto make = [&](uint64_t slot)
  {
    const cryptonote::block b = make_block_with_votes(node.core.known, slot);
    cryptonote::NOTIFY_NEW_BLOCK::request request{};
    request.b.block = cryptonote::block_to_blob(b);
    cryptonote::cryptonote_connection_context nobody{};
    node.p2p.sent.clear();
    EXPECT_TRUE(static_cast<cryptonote::i_cryptonote_protocol&>(node.handler).relay_block(request, nobody));
    return b;
  };
  cryptonote::block b = make(100);
  EXPECT_EQ(node.sent(), (messages{"1 2056", "2 2056", "3 2056"}));
  EXPECT_EQ(node.message<cryptonote::NOTIFY_NEW_BLOCK_NAME>().id, cryptonote::get_block_hash(b));

  EXPECT_EQ(node.wants_blocks_at_once(2, true), messages{});
  b = make(101);
  EXPECT_EQ(node.sent(), (messages{"1 2056", "2 2008", "3 2056"}));
  cryptonote::block compact;
  ASSERT_TRUE(cryptonote::parse_and_validate_block_from_blob(node.message<cryptonote::NOTIFY_NEW_FLUFFY_BLOCK>().b.block, compact));
  EXPECT_EQ(cryptonote::get_block_hash(compact), cryptonote::get_block_hash(b));
  EXPECT_EQ(compact.pos_signature.data, b.pos_signature.data);
  ASSERT_EQ(compact.pos_body.attestations.size(), 2u);
  for (const pos::attestation& a : compact.pos_body.attestations)
    for (const pos::hash_signature& s : a.signatures)
      EXPECT_TRUE(s.data.empty());

  EXPECT_EQ(node.wants_blocks_at_once(2, false), messages{});
  make(102);
  EXPECT_EQ(node.sent(), (messages{"1 2056", "2 2056", "3 2056"}));
}

// The signatures of the votes in a new block are those that have come before, one by one. The node asks for what it lacks.
TEST(cryptonote_protocol_handler, a_new_block_gets_the_votes_that_are_here)
{
  const auto signature = [](const cryptonote::block& b, size_t number) { return b.pos_body.attestations[number / 2].signatures[number % 2].data; };
  const auto without = [](const cryptonote::block& b, const std::vector<uint64_t>& with)
  {
    cryptonote::blobdata blob;
    EXPECT_TRUE(cryptonote::block_to_blob_without_vote_signatures(b, with, blob));
    return blob;
  };
  names_test node(2);
  EXPECT_EQ(node.sends_after(0), (messages{"1 2057", "2 2057"}));
  uint64_t slot = 100;
  cryptonote::block b = make_block_with_votes(node.core.known, slot);
  cryptonote::blobdata whole = cryptonote::block_to_blob(b), blob;
  EXPECT_FALSE(cryptonote::block_to_blob_without_vote_signatures(b, {1, 3}, blob));
  EXPECT_LT(without(b, {}).size(), without(b, {1}).size());
  EXPECT_EQ(without(b, {2, 1, 0}), whole);

  // all are here
  node.core.votes_here = {{0, signature(b, 0)}, {1, signature(b, 1)}, {2, signature(b, 2)}};
  EXPECT_EQ(node.sends_block(1, without(b, {})), messages{"2 2056"});
  EXPECT_EQ(node.core.last_block, whole);
  EXPECT_TRUE(node.core.has.count(cryptonote::get_block_hash(b)));

  // one is missing
  b = make_block_with_votes(node.core.known, ++slot);
  whole = cryptonote::block_to_blob(b);
  node.core.votes_here.erase(1);
  EXPECT_EQ(node.sends_block(1, without(b, {})), messages{"1 2009"});
  auto request = node.message<cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX>();
  EXPECT_EQ(request.block_hash, cryptonote::get_block_hash(b));
  EXPECT_EQ(request.missing_signatures, std::vector<uint64_t>{1});
  EXPECT_TRUE(request.missing_tx_indices.empty());
  EXPECT_NE(node.core.last_block, whole);
  EXPECT_EQ(node.sends_block(1, without(b, {1})), messages{"2 2056"});
  EXPECT_EQ(node.core.last_block, whole);

  // all are here, but one of them is not the one in the block (its validator has signed twice)
  b = make_block_with_votes(node.core.known, ++slot);
  whole = cryptonote::block_to_blob(b);
  node.core.votes_here = {{0, signature(b, 0)}, {1, signature(b, 1)}, {2, "another signature"}};
  EXPECT_EQ(node.sends_block(1, without(b, {})), messages{"1 2009"});
  request = node.message<cryptonote::NOTIFY_REQUEST_FLUFFY_MISSING_TX>();
  EXPECT_EQ(request.missing_signatures, (std::vector<uint64_t>{0, 1, 2}));
  EXPECT_EQ(node.sends_block(1, whole), messages{"2 2056"});
  EXPECT_EQ(node.core.last_block, whole);
  EXPECT_TRUE(node.p2p.dropped.empty());
  EXPECT_EQ(node.p2p.fail_score, 0u);

  // a peer sends all of them, and they are not the block's
  b = make_block_with_votes(node.core.known, ++slot);
  b.pos_body.attestations[1].signatures[0].data[3] ^= 1;
  EXPECT_EQ(node.sends_block(1, cryptonote::block_to_blob(b)), messages{});
  EXPECT_EQ(node.p2p.dropped.size(), 1u);
  EXPECT_EQ(node.core.last_block, whole);
  // or no signature of the block itself
  b = make_block_with_votes(node.core.known, ++slot);
  cryptonote::drop_pos_signatures(b);
  EXPECT_EQ(node.sends_block(2, cryptonote::block_to_blob(b)), messages{});
  EXPECT_EQ(node.p2p.dropped.size(), 2u);
  EXPECT_EQ(node.core.last_block, whole);
}

// Peers name payments. The node asks at once for those that it does not have, each of them one peer.
TEST(cryptonote_protocol_handler, payments_are_asked_for_by_their_names)
{
  names_test node(2);
  const std::vector<cryptonote::transaction> txs = make_test_transactions(8);
  std::vector<crypto::hash> ids;
  for (const auto& tx : txs)
    ids.push_back(cryptonote::get_transaction_hash(tx));
  node.sends_after(0);
  node.core.in_pool = {txs[0], txs[6]};
  node.core.in_chain = {txs[1]};
  node.core.secret = ids[6];        // (a payment of the node's own user that the network does not have yet: nobody may see that it is here)

  const auto asked = [&]() { const auto r = node.message<cryptonote::NOTIFY_REQUEST_TRANSACTIONS>(); return std::set<uint64_t>(r.names.begin(), r.names.end()); };
  EXPECT_EQ(node.names_payments(1, {ids[0], ids[1], ids[2], ids[3], ids[6]}), messages{"1 2059"});
  EXPECT_EQ(asked(), names_of({ids[2], ids[3], ids[6]}));
  EXPECT_EQ(node.names_payments(2, {ids[2], ids[4]}), messages{"2 2059"});
  EXPECT_EQ(asked(), names_of({ids[4]}));
  EXPECT_EQ(node.names_payments(2, {ids[1], ids[2], ids[4]}), messages{});

  // what the node passes on it only names, and not to who has named it before
  node.p2p.sent.clear();
  node.handler.name_transactions({cryptonote::tx_to_blob(txs[5]), cryptonote::tx_to_blob(txs[3])});
  EXPECT_EQ(node.sends_after(260), (messages{"1 2058", "2 2058"}));
  for (size_t i = 0; i < 2; ++i)
  {
    const auto names = node.message<cryptonote::NOTIFY_TRANSACTION_NAMES>(i).names;
    EXPECT_EQ(std::set<uint64_t>(names.begin(), names.end()), names_of(node.p2p.sent[i].to == 1 ? std::vector<crypto::hash>{ids[5]} : std::vector<crypto::hash>{ids[3], ids[5]}));
  }
  EXPECT_EQ(node.names_payments(1, {ids[5]}), messages{});
  EXPECT_TRUE(node.p2p.dropped.empty());

  cryptonote::NOTIFY_TRANSACTION_NAMES::request many{};
  many.names.resize(4097);
  EXPECT_EQ(node.sends_on<cryptonote::NOTIFY_TRANSACTION_NAMES>(1, many), messages{});
  EXPECT_EQ(node.p2p.dropped.size(), 1u);
}

TEST(cryptonote_protocol_handler, payments_go_to_who_asks_for_them)
{
  names_test node(2);
  const std::vector<cryptonote::transaction> txs = make_test_transactions(4);
  std::vector<crypto::hash> ids;
  for (const auto& tx : txs)
    ids.push_back(cryptonote::get_transaction_hash(tx));
  node.core.in_pool = {txs[0], txs[2]};
  node.core.in_chain = {txs[1]};
  node.core.secret = ids[2];
  const auto ask = [&](size_t peer, const std::vector<crypto::hash>& of)
  {
    cryptonote::NOTIFY_REQUEST_TRANSACTIONS::request request{};
    for (const crypto::hash& id : of)
      request.names.push_back(cryptonote::get_tx_name(id));
    return node.sends_on<cryptonote::NOTIFY_REQUEST_TRANSACTIONS>(peer, request);
  };
  // (one that is in a block comes with that, and of a secret one nothing is said)
  EXPECT_EQ(ask(1, {ids[0], ids[1], ids[2], ids[3], ids[0]}), messages{"1 2002"});
  EXPECT_EQ(node.message<cryptonote::NOTIFY_NEW_TRANSACTIONS>().txs, std::vector<cryptonote::blobdata>{cryptonote::tx_to_blob(txs[0])});
  EXPECT_EQ(ask(1, {ids[1], ids[2], ids[3]}), messages{});
  EXPECT_TRUE(node.p2p.dropped.empty());
  node.peer(2).m_state = cryptonote::cryptonote_connection_context::state_before_handshake;
  EXPECT_EQ(ask(2, {ids[0]}), messages{});
  EXPECT_EQ(node.p2p.dropped.size(), 1u);
}

// A node that trusts a block asks its peers what that stands on, before it asks for their chain.
TEST(cryptonote_protocol_handler, a_trusted_block_comes_before_the_chain)
{
  enum class answer { nothing, wrong, right };
  for (const answer comes : {answer::nothing, answer::wrong, answer::right})
  {
    SCOPED_TRACE((int)comes);
    names_test node(2);
    node.core.wants_history = true;
    cryptonote::CORE_SYNC_DATA data{};
    data.current_height = 20;
    data.top_id.data[0] = 1;
    ASSERT_TRUE(node.handler.process_payload_sync_data(data, node.peer(1), false));
    node.p2p.sent.clear();
    ASSERT_TRUE(node.handler.on_callback(node.peer(1)));
    EXPECT_EQ(node.sent(), messages{"1 2051"});

    cryptonote::NOTIFY_RESPONSE_HISTORY_PROOF::request response{};
    if (comes != answer::nothing)
      response.proof.blocks.push_back("a block");
    node.core.history_holds = comes == answer::right;
    const messages next = node.sends_on<cryptonote::NOTIFY_RESPONSE_HISTORY_PROOF>(1, response);
    EXPECT_EQ(next, comes == answer::right ? messages{"1 2006"} : messages{});
    EXPECT_EQ(node.p2p.dropped.size(), comes == answer::wrong ? 1u : 0u);
    EXPECT_EQ(node.p2p.fail_score, comes == answer::wrong ? 5u : 0u);
    EXPECT_EQ(node.core.wants_history, comes != answer::right);
    if (comes == answer::nothing)
    {
      // It is not asked again at once, when it says what it has: it would close the connection. Another one is
      EXPECT_EQ(node.peer(1).m_state, cryptonote::cryptonote_connection_context::state_normal);
      for (const size_t number : {1, 2})
      {
        ASSERT_TRUE(node.handler.process_payload_sync_data(data, node.peer(number), false));
        node.p2p.sent.clear();
        ASSERT_TRUE(node.handler.on_callback(node.peer(number)));
        EXPECT_EQ(node.sent(), number == 1 ? messages{} : messages{"2 2051"});
      }
      // (what nobody has asked for is not taken)
      node.sends_on<cryptonote::NOTIFY_RESPONSE_HISTORY_PROOF>(1, response);
      EXPECT_EQ(node.p2p.dropped.size(), 1u);
    }
  }
}

TEST(cryptonote_protocol_handler, what_a_trusted_block_stands_on_is_shown_once_in_a_while)
{
  for (const bool here : {false, true})
  {
    names_test node(1);
    node.core.shows_history = here;
    cryptonote::NOTIFY_REQUEST_HISTORY_PROOF::request request{};
    request.block = crypto::rand<crypto::hash>();
    EXPECT_EQ(node.sends_on<cryptonote::NOTIFY_REQUEST_HISTORY_PROOF>(1, request), messages{"1 2052"});
    const auto response = node.message<cryptonote::NOTIFY_RESPONSE_HISTORY_PROOF>();
    ASSERT_EQ(response.proof.blocks.size(), here ? 1u : 0u);
    if (here)
    {
      EXPECT_EQ(response.proof.blocks[0], "what " + epee::string_tools::pod_to_hex(request.block) + " stands on");
    }
    EXPECT_TRUE(node.p2p.dropped.empty());
    EXPECT_EQ(node.sends_on<cryptonote::NOTIFY_REQUEST_HISTORY_PROOF>(1, request), messages{});
    EXPECT_EQ(node.p2p.dropped.size(), 1u);
  }
}

// When no peer has a longer chain the validators go on after two slots, however old the top block is. But not if a peer has one
// that it cannot give any more as this node needs it: then this node is behind.
TEST(cryptonote_protocol_handler, a_node_whose_next_blocks_are_gone_is_not_up_to_date)
{
  struct node
  {
    surplus_blocks_test_core core;
    surplus_blocks_test_p2p p2p;
    surplus_blocks_test_handler handler{core, &p2p};
    cryptonote::cryptonote_connection_context peer;
    bool may_work;
    node(bool lacks, bool old): may_work(!lacks || !old)
    {
      EXPECT_TRUE(handler.init(boost::program_options::variables_map{}));
      core.slot_seconds = 1;
      core.top_is_old = old;
      set_test_peer(peer, 1, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, 1, 18080));
      peer.m_state = cryptonote::cryptonote_connection_context::state_synchronizing;
      peer.m_lacks = lacks ? cryptonote::cryptonote_connection_context::lacks_signatures : cryptonote::cryptonote_connection_context::lacks_nothing;
      p2p.connections = {&peer};
    }
  };
  std::vector<std::unique_ptr<node>> nodes;
  for (const bool lacks : {false, true})
    for (const bool old : {false, true})
      nodes.emplace_back(new node(lacks, old));
  for (size_t i = 0; i < 23; ++i)
  {
    for (const auto& n : nodes)
    {
      EXPECT_FALSE(i < 15 && validators_may_work(n->handler));
      n->handler.on_idle();
    }
    boost::this_thread::sleep_for(boost::chrono::milliseconds(100));
  }
  for (size_t i = 0; i < nodes.size(); ++i)
    EXPECT_EQ(validators_may_work(nodes[i]->handler), nodes[i]->may_work) << i;
  // the peer has gone, or the blocks have come from another one
  nodes[3]->peer.m_state = cryptonote::cryptonote_connection_context::state_normal;
  EXPECT_TRUE(validators_may_work(nodes[3]->handler));
}

TEST(cryptonote_protocol_handler, peers_that_have_the_next_old_blocks_are_looked_for)
{
  struct old_blocks_test_core : target_test_core
  {
    uint64_t height = 100 * CRYPTONOTE_PRUNING_STRIPE_SIZE + 5;
    uint32_t pruning_seed = 0;
    uint64_t vouched_height = 0;
    uint64_t get_current_blockchain_height() const { return height; }
    uint32_t get_pruning_seed() const { return pruning_seed; }
    uint64_t get_vouched_height() const { return vouched_height; }
  } core;
  core.target_height = 1000 * CRYPTONOTE_PRUNING_STRIPE_SIZE;
  target_test_p2p p2p;
  cryptonote::t_cryptonote_protocol_handler<old_blocks_test_core> handler{core, &p2p};
  ASSERT_TRUE(handler.init(boost::program_options::variables_map{}));
  const auto stripe_at = [](uint64_t height) { return tools::get_pruning_stripe(height, CRYPTONOTE_MAX_BLOCK_NUMBER, CRYPTONOTE_PRUNING_LOG_STRIPES); };
  const uint32_t stripe = stripe_at(core.height), next_stripe = stripe_at(core.height + CRYPTONOTE_PRUNING_STRIPE_SIZE);
  ASSERT_NE(stripe, next_stripe);

  cryptonote::cryptonote_connection_context peers[2];
  const auto set_peers = [&](uint32_t stripe, uint64_t height)
  {
    p2p.connections.clear();
    for (size_t i = 0; i < 2; ++i)
    {
      boost::uuids::uuid id{};
      id.data[0] = i + 1;
      set_test_address(peers[i], id, MAKE_IPV4_ADDRESS_PORT(203, 0, 113, i + 1, 18080));
      peers[i].m_state = cryptonote::cryptonote_connection_context::state_synchronizing;
      peers[i].m_remote_blockchain_height = height;
      peers[i].m_pos_height = 1;
      peers[i].m_signatures_height = 0;
      peers[i].m_proofs_height = stripe ? height : 0;
      peers[i].m_pruning_seed = stripe ? tools::make_pruning_seed(stripe, CRYPTONOTE_PRUNING_LOG_STRIPES) : 0;
      p2p.connections.push_back(&peers[i]);
    }
  };

  // nobody is connected
  EXPECT_EQ(handler.get_next_needed_pruning_stripe(), stripe);
  // two peers have everything
  set_peers(0, core.target_height);
  EXPECT_EQ(handler.get_next_needed_pruning_stripe(), 0u);
  // one is not enough, nor are peers by way of a hidden network
  p2p.connections.pop_back();
  EXPECT_EQ(handler.get_next_needed_pruning_stripe(), stripe);
  set_peers(0, core.target_height);
  set_test_address(peers[1], peers[1].m_connection_id, net::tor_address::unknown());
  EXPECT_EQ(handler.get_next_needed_pruning_stripe(), stripe);
  // two have the next blocks, but not those of the stripe after them; or the other way round
  set_peers(stripe, core.target_height);
  EXPECT_EQ(handler.get_next_needed_pruning_stripe(), next_stripe);
  set_peers(next_stripe, core.target_height);
  EXPECT_EQ(handler.get_next_needed_pruning_stripe(), stripe);
  // two have kept everything, but their chains do not go as far as the next block; or end with it
  set_peers(0, core.height);
  EXPECT_EQ(handler.get_next_needed_pruning_stripe(), stripe);
  set_peers(0, core.height + 1);
  EXPECT_EQ(handler.get_next_needed_pruning_stripe(), next_stripe);

  // a trusted block vouches for the next blocks: the first proofs that this node needs are those of the stripe that it keeps
  core.vouched_height = core.target_height - 1;
  const uint32_t own_stripe = stripe_at(core.height + 3 * CRYPTONOTE_PRUNING_STRIPE_SIZE);
  core.pruning_seed = tools::make_pruning_seed(own_stripe, CRYPTONOTE_PRUNING_LOG_STRIPES);
  p2p.connections.clear();
  EXPECT_EQ(handler.get_next_needed_pruning_stripe(), own_stripe);
  // every node has the newest blocks whole
  core.height = core.target_height - 1;
  EXPECT_EQ(handler.get_next_needed_pruning_stripe(), 0u);
}
