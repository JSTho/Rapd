/// @file
/// @author rfree (current maintainer/user in xcash.cc project - most of code is from CryptoNote)
/// @brief This is the original cryptonote protocol network-events handler, modified by us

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

// (may contain code and/or modifications by other developers)
// developer rfree: this code is caller of our new network code, and is modded; e.g. for rate limiting

#include <boost/functional/hash.hpp>
#include <boost/optional/optional.hpp>
#include <boost/uuid/uuid.hpp>
#include <boost/uuid/uuid_generators.hpp>
#include <boost/uuid/uuid_io.hpp>
#include <algorithm>
#include <exception>
#include <list>
#include <numeric>
#include <sstream>
#include <ctime>
#include <unordered_map>
#include <unordered_set>

#include <cryptonote_core/cryptonote_core.h>
#include "cryptonote_protocol/cryptonote_protocol_handler.h"
#include "cryptonote_protocol/levin_notify.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "common/pruning.h"
#include "profile_tools.h"
#include "net/http_protocol_handler.h"
#include "net/network_throttle-detail.hpp"

#undef RAPIDLY_DEFAULT_LOG_CATEGORY
#define RAPIDLY_DEFAULT_LOG_CATEGORY "net.cn"

#define MLOG_P2P_MESSAGE(x) MCINFO("net.p2p.msg", context << x)
#define MLOGIF_P2P_MESSAGE(init, test, x) \
  do { \
    const auto level = el::Level::Info; \
    const char *cat = "net.p2p.msg"; \
    if (ELPP->vRegistry()->allowed(level, cat)) { \
      init; \
      if (test) { \
        std::stringstream rapidly_log_ss_; \
        rapidly_log_ss_ << x; \
        const std::string rapidly_log_str_ = rapidly_log_ss_.str(); \
        el::base::Writer(level, el::Color::Default, __FILE__, __LINE__, ELPP_FUNC, el::base::DispatchAction::NormalLog).construct(cat) << rapidly_log_str_; \
      } \
    } \
  } while(0)
#define MLOG_P2P_MESSAGE_DETAILS(x) MCTRACE("net.p2p.msg.dump", x)


#define BLOCK_QUEUE_NBLOCKS_THRESHOLD 10 // chunks of N blocks
#define BLOCK_QUEUE_SIZE_THRESHOLD (100*1024*1024) // MB
#define REQUEST_NEXT_SCHEDULED_SPAN_THRESHOLD (5 * 1000000) // microseconds
#define IDLE_PEER_KICK_TIME (240 * 1000000) // microseconds
#define NON_RESPONSIVE_PEER_KICK_TIME (20 * 1000000) // microseconds
#define ADD_BLOCKS_RETRY_TIME (5 * 1000) // milliseconds; how long downloaded blocks that the database could not write wait at least
#define PASSIVE_PEER_KICK_TIME (60 * 1000000) // microseconds
#define REGULAR_WORK_LATE_TIME (5 * 1000) // milliseconds; if the regular work (once a second) comes so late, the node was busy with something else
#define PASSED_ON_BLOCKS_SLOTS 1024 // for how many slots a node remembers whose blocks it has passed on
#define SURPLUS_BLOCKS_TIME (10 * 60 * 1000) // milliseconds; after this time count_surplus_block begins from zero
#define SURPLUS_BLOCKS_PER_HOST 100 // how many are taken from one address in this time, not counting the first one of each proposer for each slot
#define DROP_PEERS_ON_SCORE -2
#define HISTORY_PROOF_INTERVAL (20 * 1000) // milliseconds; a peer may not ask for a trusted block's history again sooner
#define NO_HELP_TIME (60 * 1000) // milliseconds; after so long without a peer that has what this node needs of the next blocks it says so and looks for others
#define NO_HELP_TELL_INTERVAL (10 * 60 * 1000) // milliseconds; how often it says so
#define BLOCK_SENDERS 4 // so many peers are asked to send their new blocks at once
#define BLOCK_WAIT_FIRST 200 // milliseconds; after the name of a new block, before a peer is asked for it: one of those may send it
#define BLOCK_WAIT_NEXT 500 // milliseconds; after that, before the next peer is asked
#define BLOCK_ANSWER_TIME (20 * 1000) // milliseconds
#define BLOCK_MEMORY (3 * 60 * 1000) // milliseconds; for how long it is remembered who has a block
#define BLOCK_MAX_OPEN 64 // so many blocks that are not here may a peer name
#define BLOCK_MAX_DONE 1024 // of so many blocks that are here, or are not wanted, this is remembered
#define TX_NAMES_INTERVAL 250 // milliseconds; how often peers are told the names of the payments that have come meanwhile
#define TX_WAIT_NEXT (2 * 1000) // milliseconds; after a peer was asked for a payment, before the next one is
#define TX_ANSWER_TIME (30 * 1000) // milliseconds
#define TX_MEMORY (2 * 60 * 1000) // milliseconds; for how long it is remembered who has a payment
#define TX_MAX_OPEN 2048 // so many payments that are not here may a peer name
#define TX_MAX_DONE 8192 // of so many payments that are here, or are not wanted, this is remembered
#define TX_MAX_NAMES 4096 // in one message
#define TX_MAX_NAMES_PER_MINUTE 65536 // of one peer; a name more is not looked at
#define TX_ANSWER_SIZE (1024 * 1024) // payments that were asked for come in messages of about this size

namespace cryptonote
{



  //-----------------------------------------------------------------------------------------------------------------------
  inline bool excused_txs::excuse(const epee::net_utils::network_address &address, std::size_t size, std::uint64_t now)
  {
    const boost::unique_lock<boost::mutex> lock{m_mutex};
    if (now - m_since >= TIME)
    {
      m_sizes.clear();
      m_since = now;
    }
    return (m_sizes[epee::net_utils::http::get_rpc_connection_limit_key(address)] += size) <= MAX_SIZE;
  }
  //-----------------------------------------------------------------------------------------------------------------------
  template<class t_core>
    t_cryptonote_protocol_handler<t_core>::t_cryptonote_protocol_handler(t_core& rcore, nodetool::i_p2p_endpoint<connection_context>* p_net_layout, bool offline):m_core(rcore),
                                                                                                              m_p2p(p_net_layout),
                                                                                                              m_syncronized_connections_count(0),
                                                                                                              m_synchronized(offline),
                                                                                                              m_ask_for_txpool_complement(true),
                                                                                                              m_stopping(false),
                                                                                                              m_no_sync(false),
                                                                                                              m_vote_relay([&rcore]() -> const pos::known_paths& { return rcore.get_known_vote_paths(); }),
                                                                                                              m_wanted_blocks(wanted_blocks::settings{BLOCK_WAIT_FIRST, BLOCK_WAIT_NEXT, BLOCK_ANSWER_TIME, BLOCK_MEMORY, BLOCK_MAX_OPEN, BLOCK_MAX_DONE}),
                                                                                                              m_wanted_txs(wanted_txs::settings{0, TX_WAIT_NEXT, TX_ANSWER_TIME, TX_MEMORY, TX_MAX_OPEN, TX_MAX_DONE})

  {
    if(!m_p2p)
      m_p2p = &m_p2p_stub;
  }
  //-----------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::init(const boost::program_options::variables_map& vm)
  {
    m_sync_spans_downloaded = 0;
    m_sync_start_height = 0;
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::deinit()
  {
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::set_p2p_endpoint(nodetool::i_p2p_endpoint<connection_context>* p2p)
  {
    if(p2p)
      m_p2p = p2p;
    else
      m_p2p = &m_p2p_stub;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::on_callback(cryptonote_connection_context& context)
  {
    LOG_PRINT_CCONTEXT_L2("callback fired");
    CHECK_AND_ASSERT_MES_CC( context.m_callback_request_count > 0, false, "false callback fired, but context.m_callback_request_count=" << context.m_callback_request_count);
    --context.m_callback_request_count;

    const nobody_waits_after_error guard(*this, context);

    uint32_t notified = true;
    if (context.m_idle_peer_notification.compare_exchange_strong(notified, not notified))
    {
      if (context.m_state == cryptonote_connection_context::state_synchronizing && context.m_last_request_time != boost::date_time::not_a_date_time)
      {
        const boost::posix_time::ptime now = boost::posix_time::microsec_clock::universal_time();
        boost::posix_time::ptime timeout_start = context.m_last_request_time;
        if (context.m_last_request_timeout != boost::date_time::not_a_date_time)
          timeout_start = std::max(timeout_start, context.m_last_request_timeout);
        const boost::posix_time::time_duration dt = now - timeout_start;
        const auto ms = dt.total_microseconds();
        if (ms > IDLE_PEER_KICK_TIME || (context.m_expect_response && ms > NON_RESPONSIVE_PEER_KICK_TIME))
        {
          if (context.m_score >= 0 && context.m_last_request_timeout.is_not_a_date_time())
          {
            if (context.m_expect_response)
            {
              // Sync responses have no request ID, so keep the original request pending.
              context.m_last_request_timeout = now;
              MDEBUG(context << " extending wait for response " << context.m_expect_response);
              return true;
            }
            --context.m_score;
            MINFO(context << " kicking idle peer, last update " << (dt.total_microseconds() / 1.e6) << " seconds ago, expecting " << (int)context.m_expect_response);
            context.m_last_request_time = boost::date_time::not_a_date_time;
            context.m_expect_response = 0;
            context.m_refresh_for_next_span = false;
            context.m_expect_height = 0;
            context.m_requested_objects.clear();
            context.m_state = cryptonote_connection_context::state_standby; // we'll go back to adding, then (if we can't), download
          }
          else
          {
            MINFO(context << " dropping idle peer after timeout");
            drop_connection_with_score(context, context.m_expect_response == 0 ? 1 : 5, false);
            return false;
          }
        }
      }
    }

    if(context.m_state == cryptonote_connection_context::state_synchronizing && context.m_last_request_time == boost::posix_time::not_a_date_time)
      send_initial_chain_request(context);
    else if(context.m_state == cryptonote_connection_context::state_standby)
    {
      context.m_state = cryptonote_connection_context::state_synchronizing;
      try_add_next_blocks(context);
    }
    else if(context.m_state == cryptonote_connection_context::state_normal && !queue_pauses())
    {
      // see check_standby_peers()
      boost::uuids::uuid came_from;
      if(next_blocks_are_due(came_from))
      {
        // there is nothing to ask this peer for
        context.m_state = cryptonote_connection_context::state_synchronizing;
        context.m_last_response_height = std::max<uint64_t>(context.m_remote_blockchain_height, 1) - 1;
        try_add_next_blocks(context);
      }
      else if(context.m_fetch_later)
      {
        // (another peer can have brought it meanwhile)
        if(context.m_later_id == crypto::null_hash || !m_core.have_block(context.m_later_id))
        {
          context.m_state = cryptonote_connection_context::state_synchronizing;
          send_initial_chain_request(context);
        }
        context.m_fetch_later = false;
      }
    }

    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::log_connections()
  {
    std::stringstream ss;
    ss.precision(1);

    double down_sum = 0.0;
    double down_curr_sum = 0.0;
    double up_sum = 0.0;
    double up_curr_sum = 0.0;

    ss << std::setw(30) << std::left << "Remote Host"
      << std::setw(20) << "Peer id"
      << std::setw(20) << "Support Flags"      
      << std::setw(30) << "Recv/Sent (inactive,sec)"
      << std::setw(25) << "State"
      << std::setw(20) << "Lifetime(sec)"
      << std::setw(12) << "Down (kB/s)"
      << std::setw(14) << "Down(now)"
      << std::setw(10) << "Up (kB/s)"
      << std::setw(13) << "Up(now)"
      << ENDL;

    m_p2p->for_each_connection([&](const connection_context& cntxt, nodetool::peerid_type peer_id, uint32_t support_flags)
    {
      bool local_ip = cntxt.m_remote_address.is_local();
      auto connection_time = time(NULL) - cntxt.m_started;
      ss << std::setw(30) << std::left << std::string(cntxt.m_is_income ? " [INC]":"[OUT]") +
        cntxt.m_remote_address.str()
        << std::setw(20) << nodetool::peerid_to_string(peer_id)
        << std::setw(20) << std::hex << support_flags
        << std::setw(30) << std::to_string(cntxt.m_recv_cnt)+ "(" + std::to_string(time(NULL) - cntxt.m_last_recv) + ")" + "/" + std::to_string(cntxt.m_send_cnt) + "(" + std::to_string(time(NULL) - cntxt.m_last_send) + ")"
        << std::setw(25) << get_protocol_state_string(cntxt.m_state)
        << std::setw(20) << std::to_string(time(NULL) - cntxt.m_started)
        << std::setw(12) << std::fixed << (connection_time == 0 ? 0.0 : cntxt.m_recv_cnt / connection_time / 1024)
        << std::setw(14) << std::fixed << cntxt.m_current_speed_down / 1024
        << std::setw(10) << std::fixed << (connection_time == 0 ? 0.0 : cntxt.m_send_cnt / connection_time / 1024)
        << std::setw(13) << std::fixed << cntxt.m_current_speed_up / 1024
        << (local_ip ? "[LAN]" : "")
        << std::left << (cntxt.m_remote_address.is_loopback() ? "[LOCALHOST]" : "") // 127.0.0.1
        << ENDL;

      if (connection_time > 1)
      {
        down_sum += (cntxt.m_recv_cnt / connection_time / 1024);
        up_sum += (cntxt.m_send_cnt / connection_time / 1024);
      }

      down_curr_sum += (cntxt.m_current_speed_down / 1024);
      up_curr_sum += (cntxt.m_current_speed_up / 1024);

      return true;
    });
    ss << ENDL
      << std::setw(125) << " "
      << std::setw(12) << down_sum
      << std::setw(14) << down_curr_sum
      << std::setw(10) << up_sum
      << std::setw(13) << up_curr_sum
      << ENDL;
    LOG_PRINT_L0("Connections: " << ENDL << ss.str());
  }
  //------------------------------------------------------------------------------------------------------------------------
  // Returns a list of connection_info objects describing each open p2p connection
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  std::list<connection_info> t_cryptonote_protocol_handler<t_core>::get_connections()
  {
    std::list<connection_info> connections;

    m_p2p->for_each_connection([&](const connection_context& cntxt, nodetool::peerid_type peer_id, uint32_t support_flags)
    {
      connection_info cnx;
      auto timestamp = time(NULL);

      cnx.incoming = cntxt.m_is_income ? true : false;

      cnx.address = cntxt.m_remote_address.str();
      cnx.host = cntxt.m_remote_address.host_str();
      cnx.ip = "";
      cnx.port = "";
      if (cntxt.m_remote_address.get_type_id() == epee::net_utils::ipv4_network_address::get_type_id())
      {
        cnx.ip = cnx.host;
        cnx.port = std::to_string(cntxt.m_remote_address.as<epee::net_utils::ipv4_network_address>().port());
      }
      else if (cntxt.m_remote_address.get_type_id() == epee::net_utils::ipv6_network_address::get_type_id())
      {
        cnx.ip = cnx.host;
        cnx.port = std::to_string(cntxt.m_remote_address.as<epee::net_utils::ipv6_network_address>().port());
      }
      cnx.rpc_port = cntxt.m_rpc_port;

      cnx.peer_id = nodetool::peerid_to_string(peer_id);
      
      cnx.support_flags = support_flags;

      cnx.recv_count = cntxt.m_recv_cnt;
      cnx.recv_idle_time = timestamp - std::max(cntxt.m_started, cntxt.m_last_recv);

      cnx.send_count = cntxt.m_send_cnt;
      cnx.send_idle_time = timestamp - std::max(cntxt.m_started, cntxt.m_last_send);

      cnx.state = get_protocol_state_string(cntxt.m_state);

      cnx.live_time = timestamp - cntxt.m_started;

      cnx.localhost = cntxt.m_remote_address.is_loopback();
      cnx.local_ip = cntxt.m_remote_address.is_local();

      auto connection_time = time(NULL) - cntxt.m_started;
      if (connection_time == 0)
      {
        cnx.avg_download = 0;
        cnx.avg_upload = 0;
      }

      else
      {
        cnx.avg_download = cntxt.m_recv_cnt / connection_time / 1024;
        cnx.avg_upload = cntxt.m_send_cnt / connection_time / 1024;
      }

      cnx.current_download = cntxt.m_current_speed_down / 1024;
      cnx.current_upload = cntxt.m_current_speed_up / 1024;

      cnx.connection_id = epee::string_tools::pod_to_hex(cntxt.m_connection_id);
      cnx.ssl = cntxt.m_ssl;

      cnx.height = cntxt.m_remote_blockchain_height;
      cnx.address_type = (uint8_t)cntxt.m_remote_address.get_type_id();

      connections.push_back(cnx);

      return true;
    });

    return connections;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::process_payload_sync_data(const CORE_SYNC_DATA& hshd, cryptonote_connection_context& context, bool is_inital)
  {
    if (hshd.current_height >= CRYPTONOTE_MAX_BLOCK_NUMBER)
    {
      MWARNING(context << " peer claims an invalid height of " << hshd.current_height << ", disconnecting");
      return false;
    }

    if(context.m_state == cryptonote_connection_context::state_before_handshake && !is_inital)
      return true;

    if (hshd.pruning_seed)
    {
      const uint32_t log_stripes = tools::get_pruning_log_stripes(hshd.pruning_seed);
      if (log_stripes != CRYPTONOTE_PRUNING_LOG_STRIPES || tools::get_pruning_stripe(hshd.pruning_seed) > (1u << log_stripes))
      {
        MWARNING(context << " peer claims an unexpected pruning seed, " << hshd.pruning_seed << ", disconnecting");
        return false;
      }
    }
    context.m_pos_height = hshd.pos_height;
    context.m_signatures_height = hshd.signatures_height;
    context.m_proofs_height = hshd.proofs_height;
    context.m_pruning_seed = hshd.pruning_seed;
 
    if(context.m_state == cryptonote_connection_context::state_synchronizing)
      return true;
 
    // from v6, if the peer advertises a top block version, reject if it's not what it should be (will only work if no voting)
    if (hshd.current_height > 0)
    {
      const uint8_t version = m_core.get_ideal_hard_fork_version(hshd.current_height - 1);
      // The height at which the validators' proof of stake starts is found in the chain. A node
      // that has not reached it yet meets peers whose top block has the version of that fork.
      const bool pos_ahead = hshd.top_version == HF_VERSION_ETH_POS && m_core.pos_may_be_ahead(hshd.current_height - 1);
      if (version >= 6 && version != hshd.top_version && !pos_ahead)
      {
        if (version < hshd.top_version && version == m_core.get_ideal_hard_fork_version())
          MDEBUG(context << " peer claims higher version than we think (" <<
              (unsigned)hshd.top_version << " for " << (hshd.current_height - 1) << " instead of " << (unsigned)version <<
              ") - we may be forked from the network and a software upgrade may be needed, or that peer is broken or malicious");
        return false;
      }
    }
 
    if (hshd.current_height < context.m_remote_blockchain_height)
    {
      MINFO(context << " claims " << hshd.current_height << ", claimed " << context.m_remote_blockchain_height << " before");
      // (the validators' proof of stake: the fork choice can move a node to a branch with fewer blocks)
      if (!m_core.pos_may_have_started())
        hit_score(context, 1);
    }
    context.m_remote_blockchain_height = hshd.current_height;
 
    uint64_t target = m_core.get_target_blockchain_height();
    if (target == 0)
      target = m_core.get_current_blockchain_height();
 
    int where;
    bool have_top = m_core.have_block(hshd.top_id, &where);
    if (have_top && context.m_remote_address.get_zone() == epee::net_utils::zone::public_)
    {
      if (where == HAVE_BLOCK_INVALID)
      {
        m_p2p->add_host_fail(context.m_remote_address, 1);
        return false;
      }

      // A matching main-chain hash proves the height without loading the block.
      const bool main_height_matches = where == HAVE_BLOCK_MAIN_CHAIN && hshd.current_height != 0 &&
        hshd.current_height <= m_core.get_current_blockchain_height() &&
        m_core.get_block_id_by_height(hshd.current_height - 1) == hshd.top_id;
      if (!main_height_matches)
      {
        block top_block;
        // A known block may disappear between the two lookups.
        if (!m_core.get_block_by_hash(hshd.top_id, top_block))
          have_top = false;
        else if (hshd.current_height != get_block_height(top_block) + 1)
        {
          MDEBUG(context << " sent a height that does not match its known top block");
          m_p2p->add_host_fail(context.m_remote_address, 5);
          return false;
        }
      }
    }
    if (have_top)
    {
      context.m_pos_apart = false;
      context.set_state_normal();
      // Before proof of stake the later messages of a peer count as well, until the node is synchronized: when
      // the peer that named a greater height has left, or the last block did not come from a download, nothing
      // else says so before there is a new block. (Under proof of stake see_if_synchronized() finds that out.)
      const bool pos = m_core.pos_may_have_started();
      if (is_inital || (!m_synchronized && !pos))
      {
        // only a peer whose top is our top shows that we are synchronized
        uint64_t local_top_height;
        crypto::hash local_top_id;
        m_core.get_blockchain_top(local_top_height, local_top_id);
        const uint64_t local_height = local_top_height + 1;
        if ((pos ? target == local_height : target <= local_height) && hshd.current_height == local_height)
        {
          block top_block;
          if (hshd.top_id == local_top_id ||
              (m_core.get_block_by_hash(hshd.top_id, top_block) && get_block_height(top_block) == local_top_height))
            on_connection_synchronized();
        }
        else if (m_core.pos_started() && no_peer_ahead())
        {
          // Under the validators' proof of stake the heights do not say which chain is ahead: a
          // branch that lost the fork choice can be the longer one. This peer's top block is
          // known here, and no other peer has one that is not.
          on_connection_synchronized();
        }
      }
      return true;
    }

    // No chain synchronization over hidden networks (tor, i2p, etc.)
    if(context.m_remote_address.get_zone() != epee::net_utils::zone::public_)
    {
      context.set_state_normal();
      return true;
    }

    if (hshd.current_height > target)
    {
    /* As I don't know if accessing hshd from core could be a good practice,
    I prefer pushing target height to the core at the same time it is pushed to the user.
    Nz. */
    m_core.set_target_blockchain_height((hshd.current_height));
    int64_t diff = static_cast<int64_t>(hshd.current_height) - static_cast<int64_t>(m_core.get_current_blockchain_height());
    uint64_t abs_diff = std::abs(diff);
    uint64_t max_block_height = std::max(hshd.current_height,m_core.get_current_blockchain_height());
    uint64_t last_block_v1 = m_core.get_nettype() == TESTNET ? HF_BLOCK_HEIGHT_PROOF_OF_STAKE-1 : m_core.get_nettype() == MAINNET ? HF_BLOCK_HEIGHT_PROOF_OF_STAKE-1 : (uint64_t)-1;
    uint64_t diff_v2 = max_block_height > last_block_v1 ? std::min(abs_diff, max_block_height - last_block_v1) : 0;
 
    // calculate the number of days that the blockchain is behind the network
    uint64_t current_block_height = m_core.get_current_blockchain_height();
    uint64_t maximum_block_height = hshd.current_height;
    uint64_t one_minute_blocks = 0;
    uint64_t two_minute_blocks = 0;
    uint64_t five_minute_blocks = 0;
    uint64_t days = 0;
 
    #define ONE_MINUTE_BLOCKS_PER_DAY 1440
    #define TWO_MINUTE_BLOCKS_PER_DAY 720
    #define FIVE_MINUTE_BLOCKS_PER_DAY 288
 
    if (abs_diff > 0)
    {
      if (maximum_block_height < HF_BLOCK_HEIGHT_TWO_MINUTE_BLOCK_TIME)
      {
        days = abs_diff / ONE_MINUTE_BLOCKS_PER_DAY;
      }
 
      else if (maximum_block_height < HF_BLOCK_HEIGHT_PROOF_OF_STAKE)
      {
        one_minute_blocks = current_block_height < HF_BLOCK_HEIGHT_TWO_MINUTE_BLOCK_TIME ? HF_BLOCK_HEIGHT_TWO_MINUTE_BLOCK_TIME - current_block_height : 0;
        two_minute_blocks = abs_diff - one_minute_blocks;
        if (one_minute_blocks > 0)
        {
          days = (one_minute_blocks / ONE_MINUTE_BLOCKS_PER_DAY) + (two_minute_blocks / TWO_MINUTE_BLOCKS_PER_DAY);
        }
        else
        {
          days = two_minute_blocks / TWO_MINUTE_BLOCKS_PER_DAY;
        }
      }
 
      else if (maximum_block_height >= HF_BLOCK_HEIGHT_PROOF_OF_STAKE)
      {
        one_minute_blocks = current_block_height < HF_BLOCK_HEIGHT_TWO_MINUTE_BLOCK_TIME ? HF_BLOCK_HEIGHT_TWO_MINUTE_BLOCK_TIME - current_block_height : 0;
        two_minute_blocks = current_block_height < HF_BLOCK_HEIGHT_PROOF_OF_STAKE ? HF_BLOCK_HEIGHT_PROOF_OF_STAKE - current_block_height - one_minute_blocks : 0;
        five_minute_blocks = abs_diff - one_minute_blocks - two_minute_blocks;
        if (one_minute_blocks > 0 && two_minute_blocks > 0)
        {
          days = (one_minute_blocks / ONE_MINUTE_BLOCKS_PER_DAY) + (two_minute_blocks / TWO_MINUTE_BLOCKS_PER_DAY) + (five_minute_blocks / FIVE_MINUTE_BLOCKS_PER_DAY);
        }
        else if (one_minute_blocks > 0 && two_minute_blocks <= 0)
        {
          days = (one_minute_blocks / ONE_MINUTE_BLOCKS_PER_DAY) + (five_minute_blocks / FIVE_MINUTE_BLOCKS_PER_DAY);
        }
        else if (one_minute_blocks <= 0 && two_minute_blocks > 0)
        {
          days = (two_minute_blocks / TWO_MINUTE_BLOCKS_PER_DAY) + (five_minute_blocks / FIVE_MINUTE_BLOCKS_PER_DAY);
        }
        else if (one_minute_blocks <= 0 && two_minute_blocks <= 0)
        {
          days = five_minute_blocks / FIVE_MINUTE_BLOCKS_PER_DAY;
        }
      }
    }
    else
    {
      days = 0;
    }
 
    MCLOG(is_inital && abs_diff > 1 ? el::Level::Info : el::Level::Debug, "global", el::Color::Yellow, context <<  "Sync data returned a new top block candidate: " << current_block_height << " -> " << maximum_block_height
      << " [Your node is " << abs_diff << " blocks (" << days << " days) "
      << (0 <= diff ? std::string("behind") : std::string("ahead"))
      << "] " << ENDL << "SYNCHRONIZATION started");
      if (maximum_block_height >= current_block_height + 5) // don't switch to unsafe mode just for a few blocks
        m_core.safesyncmode(false);
    }
    LOG_PRINT_L1("Remote blockchain height: " << hshd.current_height << ", id: " << hshd.top_id);

    if (m_no_sync)
    {
      context.set_state_normal();
      return true;
    }

    context.m_state = cryptonote_connection_context::state_synchronizing;
    //let the socket to send response to handshake, but request callback, to let send request data after response
    LOG_PRINT_CCONTEXT_L2("requesting callback");
    ++context.m_callback_request_count;
    m_p2p->request_callback(context);
    context.m_num_requested = 0;
    return true;
 
    #undef ONE_MINUTE_BLOCKS_PER_DAY
    #undef TWO_MINUTE_BLOCKS_PER_DAY
    #undef FIVE_MINUTE_BLOCKS_PER_DAY
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::get_payload_sync_data(CORE_SYNC_DATA& hshd, bool what_is_kept)
  {
    m_core.get_blockchain_top(hshd.current_height, hshd.top_id, hshd.cumulative_difficulty);
    hshd.top_version = m_core.get_ideal_hard_fork_version(hshd.current_height);
    hshd.current_height +=1;
    if (what_is_kept)
      m_core.get_kept_data(hshd);
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
    template<class t_core>
    bool t_cryptonote_protocol_handler<t_core>::get_payload_sync_data(epee::byte_slice& data, bool what_is_kept)
  {
    CORE_SYNC_DATA hsd = {};
    get_payload_sync_data(hsd, what_is_kept);
    epee::serialization::store_t_to_binary(hsd, data);
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
    template<class t_core>
    int t_cryptonote_protocol_handler<t_core>::handle_notify_new_block(int command, NOTIFY_NEW_BLOCK::request& arg, cryptonote_connection_context& context)
  {
    MLOGIF_P2P_MESSAGE(crypto::hash hash; cryptonote::block b; bool ret = cryptonote::parse_and_validate_block_from_blob(arg.b.block, b); if (ret) hash = cryptonote::get_block_hash(b);, ret, "Received NOTIFY_NEW_BLOCK " << hash << " (height " << arg.current_blockchain_height << ", " << arg.b.txs.size() << " txes)");
    // It goes the way of a block that comes without its transactions. So the peer is asked for those that are
    // neither in the message nor here, and other nodes get the block from this one with all of them.
    NOTIFY_NEW_FLUFFY_BLOCK::request fluffy_arg = AUTO_VAL_INIT(fluffy_arg);
    fluffy_arg.b = std::move(arg.b);
    fluffy_arg.current_blockchain_height = arg.current_blockchain_height;
    return handle_notify_new_fluffy_block(command, fluffy_arg, context);
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_notify_new_fluffy_block(int command, NOTIFY_NEW_FLUFFY_BLOCK::request& arg, cryptonote_connection_context& context)
  {
    MLOGIF_P2P_MESSAGE(crypto::hash hash; cryptonote::block b; bool ret = cryptonote::parse_and_validate_block_from_blob(arg.b.block, b); if (ret) hash = cryptonote::get_block_hash(b);, ret, "Received NOTIFY_NEW_FLUFFY_BLOCK " << hash << " (height " << arg.current_blockchain_height << ", " << arg.b.txs.size() << " txes)");
    if(context.m_state != cryptonote_connection_context::state_normal)
      return 1;
    if(!is_synchronized() || m_no_sync) // can happen if a peer connection goes to normal but another thread still hasn't finished adding queued blocks
    {
      LOG_DEBUG_CC(context, "Received new block while syncing, ignored");
      return 1;
    }
    if(refuse_block(context, arg.b.block))
      return 1;

    block new_block;
    if(!parse_and_validate_block_from_blob(arg.b.block, new_block))
    {
      LOG_ERROR_CCONTEXT
      (
        "sent wrong block: failed to parse and validate block: blob_size=" << arg.b.block.size()
        << ", current_blockchain_height=" << arg.current_blockchain_height
        << ", supplied_txs=" << arg.b.txs.size()
        << ", dropping connection"
      );
      MLOG_P2P_MESSAGE_DETAILS(context << "Malformed fluffy block blob: "
        << epee::string_tools::buff_to_hex_nodelimer(arg.b.block));

      drop_connection(context, false, false);
      return 1;
    }
    const crypto::hash new_block_id = get_block_hash(new_block);
    if (!arg.b.proofs.empty() || (new_block.major_version >= HF_VERSION_ETH_POS && !has_pos_signatures(new_block)))
    {
      LOG_ERROR_CCONTEXT("sent wrong block: the new block " << new_block_id << " has come without its signatures or proofs, dropping connection");
      drop_connection(context, true, false);
      return 1;
    }
    bool was_asked = false;
    {
      const boost::unique_lock<boost::mutex> lock{m_wanted_blocks_mutex};
      was_asked = m_wanted_blocks.came_from(context.m_connection_id, new_block_id, epee::misc_utils::get_tick_count());
    }
    const auto fetch_later = [&]() {
      // (if the peer announces more than one meanwhile, any of them can be the one that is missing)
      const bool another = context.m_fetch_later && context.m_later_id != new_block_id;
      context.m_later_id = another ? crypto::null_hash : new_block_id;
      context.m_fetch_later = true;
    };
    if(adding_blocks_pauses())
    {
      // (it may be here already. That is looked at later: maybe the database cannot be read now)
      LOG_DEBUG_CC(context, "Received new block while none can be added");
      fetch_later();
      return 1;
    }
    if(m_core.have_block(new_block_id))
    {
      no_block_wanted(new_block_id);
      return 1;
    }
    if(was_asked)
      prefer_as_block_sender(context);
    // If its parent is not here, this node has got behind, or it has just come to the end of a download, and its peer can tell
    // what is missing. Nothing else of this block matters before that. (On the chain of the delegates the core takes such a
    // block for a bad one. Once proof of stake has started there is none of the old kind that could be missing.)
    if((new_block.major_version >= HF_VERSION_ETH_POS || !m_core.pos_started()) && !m_core.have_block(new_block.prev_id))
    {
      context.m_state = cryptonote_connection_context::state_synchronizing;
      send_initial_chain_request(context);
      return 1;
    }

    m_core.pause_mine();
    const epee::scope_guard resume_mine_on_leave(boost::bind(&t_core::resume_mine, &m_core));

    // The transactions that have come with the block. It has to name each of them, and only once: whatever
    // else came would get into the pool past most of its checks.
    std::unordered_map<crypto::hash, const blobdata*> txs_came;
    {
      const std::unordered_set<crypto::hash> named(new_block.tx_hashes.begin(), new_block.tx_hashes.end());
      if(named.size() != new_block.tx_hashes.size())
      {
        LOG_ERROR_CCONTEXT("sent wrong block: " << new_block_id << " names a transaction twice, dropping connection");
        drop_connection(context, true, false);
        return 1;
      }
      for(const blobdata& tx_blob: arg.b.txs)
      {
        transaction tx;
        crypto::hash tx_hash;
        if(!parse_and_validate_tx_from_blob(tx_blob, tx, tx_hash))
        {
          LOG_ERROR_CCONTEXT
          (
            "sent wrong tx: failed to parse and validate transaction: blob_size=" << tx_blob.size()
            << ", dropping connection"
          );
          MLOG_P2P_MESSAGE_DETAILS(context << "Malformed transaction blob: "
            << epee::string_tools::buff_to_hex_nodelimer(tx_blob));

          drop_connection(context, false, false);
          return 1;
        }
        if(!named.count(tx_hash) || !txs_came.emplace(tx_hash, &tx_blob).second)
        {
          LOG_ERROR_CCONTEXT("sent wrong tx: transaction " << tx_hash << " came with block " << new_block_id << ", which does not name it, or came twice, dropping connection");
          drop_connection(context, true, false);
          return 1;
        }
      }
    }

    // A new block comes without the signatures of the votes in it: the votes have come one by one already. `need_signatures`:
    // the numbers of those that this node has not had itself.
    std::vector<uint64_t> need_signatures;
    bool signatures_left_out = false;
    const uint64_t vote_count = count_pos_votes(new_block, signatures_left_out);
    const bool all_came = !signatures_left_out;
    if(vote_count > 0)
    {
      if(!m_core.fill_in_pos_votes(new_block, need_signatures))
      {
        LOG_ERROR_CCONTEXT("sent wrong block: " << new_block_id << " has more votes than any block can have, dropping connection");
        drop_connection(context, true, false);
        return 1;
      }
      count_pos_votes(new_block, signatures_left_out);
    }
    if(!signatures_left_out && new_block.major_version >= HF_VERSION_ETH_POS && !are_pos_signatures_the_blocks(new_block))
    {
      if(all_came)
      {
        LOG_ERROR_CCONTEXT("sent wrong block: " << new_block_id << " has come with other signatures than those that it stands for, dropping connection");
        drop_connection(context, true, false);
        return 1;
      }
      // a validator has signed one of its votes twice, and this node has got the other signature
      MDEBUG("Not all signatures of votes that are here are those of block " << new_block_id << ", asking for all of them");
      signatures_left_out = true;
      need_signatures.resize(vote_count);
      std::iota(need_signatures.begin(), need_signatures.end(), 0);
    }
    if(!signatures_left_out && !all_came)
      arg.b.block = block_to_blob(new_block);

    // All of its transactions are needed. The peer is asked for those that are neither in the pool nor
    // on the chain, unless they have all come with the block. (If only some of them have, nothing is done
    // with those: they have to come again. And nothing of the block is checked before all are here: to
    // name some that nobody has costs a peer next to nothing.) It is the same with the signatures.
    //
    // Instead of requesting missing transactions by hash like BTC,
    // we do it by index (thanks to a suggestion from rapidlymooo) because
    // we're way cooler .. and also because they're smaller than hashes.
    //
    // Also, remember to pepper some whitespace changes around to bother
    // rapidlymooo ... only because I <3 him.
    const auto ask_for_missing_parts = [&]() -> bool
    {
      std::vector<uint64_t> need_tx_indices;
      bool complete = !signatures_left_out;
      for(size_t tx_idx = 0; tx_idx < new_block.tx_hashes.size(); ++tx_idx)
      {
        // (only by its hash: a small message can name very many big transactions of the chain.
        // And one of this node's own users that the public network does not have yet is asked for
        // as well: otherwise the peer would learn that it is here.)
        const crypto::hash& tx_hash = new_block.tx_hashes[tx_idx];
        if(m_core.have_broadcasted_tx(tx_hash))
          continue;
        need_tx_indices.push_back(tx_idx);
        if(!txs_came.count(tx_hash))
          complete = false;
      }
      if(complete)
        return false;

      // request non-mempool txs
      MDEBUG("We are missing " << need_tx_indices.size() << " txes and " << need_signatures.size() << " of " << vote_count << " signatures of votes for this fluffy block");
      for (auto txidx: need_tx_indices)
        MDEBUG("  tx " << new_block.tx_hashes[txidx]);
      {
        const boost::unique_lock<boost::mutex> lock{m_wanted_blocks_mutex};
        if(!m_wanted_blocks.ask_rest(context.m_connection_id, new_block_id, epee::misc_utils::get_tick_count()))
        {
          MDEBUG("They are to come from another peer, or this one was asked for them often enough");
          return true;
        }
      }
      NOTIFY_REQUEST_FLUFFY_MISSING_TX::request missing_tx_req;
      missing_tx_req.block_hash = new_block_id;
      missing_tx_req.current_blockchain_height = arg.current_blockchain_height;
      missing_tx_req.missing_tx_indices = std::move(need_tx_indices);
      missing_tx_req.missing_signatures = need_signatures;

      post_notify<NOTIFY_REQUEST_FLUFFY_MISSING_TX>(missing_tx_req, context);
      return true;
    };
    if(ask_for_missing_parts()) // drats, we don't have everything..
      return 1;

    // whoo-hoo we've got em all ..
    MDEBUG("We have all needed txes and signatures for this fluffy block");

    // others are asked for it
    const auto block_is_useless = [&]() {
      const boost::unique_lock<boost::mutex> lock{m_wanted_blocks_mutex};
      m_wanted_blocks.useless(context.m_connection_id, new_block_id, epee::misc_utils::get_tick_count());
    };

    // What the block has brought into the pool leaves it again if nothing comes of the block. (This runs last.)
    std::vector<crypto::hash> txs_brought;
    const epee::scope_guard settle_on_leave([&]() { m_core.settle_block_txs(new_block_id, txs_brought); });

    block_verification_context bvc = {};
    // (who has made a proof of stake block is looked at before its transactions get into the pool)
    if(m_core.check_block_maker(new_block, new_block_id, arg.b.txs, bvc))
    {
      if(!arg.b.txs.empty())
      {
        std::vector<tx_verification_context> tvc;
        const bool handled = m_core.handle_block_txs(new_block, arg.b.txs, tvc, txs_brought);
        bool failed = false;
        for(const tx_verification_context& t: tvc)
          failed |= t.m_verifivation_failed && !t.m_no_drop_offense;
        if(failed)
        {
          LOG_PRINT_CCONTEXT_L1("Block verification failed: transaction verification failed, dropping connection");
          block_is_useless();
          drop_connection(context, true, false);
          return 1;
        }
        if(!handled)
        {
          // the database could not take one (a full disk, for example): nothing is wrong with what the peer sent
          LOG_PRINT_CCONTEXT_L1("A transaction of the new block could not be added to the pool. The block is not taken");
          pause_adding_blocks(epee::misc_utils::get_tick_count());
          fetch_later();
          return 1;
        }
      }

      // One announced block after the other: if the database cannot write the first of them, those that
      // have waited meanwhile are not tried.
      const boost::unique_lock<boost::mutex> announced_block_lock{m_announced_block_mutex};
      if (adding_blocks_pauses())
      {
        LOG_DEBUG_CC(context, "The new block cannot be added now");
        fetch_later();
        return 1;
      }
      std::vector<block_complete_entry> blocks;
      blocks.push_back(arg.b);
      const uint64_t started = epee::misc_utils::get_tick_count();
      m_core.prepare_handle_incoming_blocks(blocks);
      m_core.handle_incoming_block(arg.b.block, bvc); // got block from handle_notify_new_block
      if (!m_core.cleanup_handle_incoming_blocks(true))
      {
        LOG_PRINT_CCONTEXT_L0("Failure in cleanup_handle_incoming_blocks");
        pause_adding_blocks(started);
        fetch_later();
        return 1;
      }
    }

    if( bvc.m_added_to_main_chain || bvc.m_pos_side_block || bvc.m_already_exists || bvc.m_pos_conflicts_with_final || bvc.m_pos_bad_txs || m_core.have_block(new_block_id) )
      no_block_wanted(new_block_id);
    if( bvc.m_added_to_main_chain )
      no_transactions_wanted(new_block.tx_hashes);
    if( bvc.m_verifivation_failed && !bvc.m_missing_txs && !bvc.m_pos_bad_txs )
    {
      LOG_PRINT_CCONTEXT_L0("Block verification failed, dropping connection");
      block_is_useless();
      drop_connection(context, true, false);
      return 1;
    }
    // The state of the chain's end was not known, or is not any more. (After any other error of the node's own
    // the block comes with another peer, or within a minute, when one tells its height again. It is not asked
    // for sooner: if it is this block that causes the error, each peer that sends it loses its connection.)
    if( bvc.m_state_lost || (bvc.m_node_failed && adding_blocks_pauses()) )
      fetch_later();
    // (That a proof of stake block could not join the main chain is counted as well. The peer may be an
    // honest node which had it beside its main chain, where nobody looks at its transactions. So it is
    // not blamed for the first one of a validator for a slot.)
    if( bvc.m_pos_surplus || bvc.m_pos_bad_txs )
      count_surplus_block(context.m_remote_address, arg.b.block);
    if( bvc.m_added_to_main_chain || bvc.m_pos_side_block )
    {
      //TODO: Add here announce protocol usage
      NOTIFY_NEW_BLOCK::request reg_arg = AUTO_VAL_INIT(reg_arg);
      reg_arg.current_blockchain_height = arg.current_blockchain_height;
      reg_arg.b.block = arg.b.block;
      // (a node that takes no blocks without their transactions gets all of them)
      reg_arg.b.txs.reserve(new_block.tx_hashes.size());
      for(const crypto::hash& tx_hash: new_block.tx_hashes)
      {
        const auto came = txs_came.find(tx_hash);
        blobdata tx_blob;
        std::vector<transaction> txes;
        std::vector<crypto::hash> missing;
        if(came != txs_came.end())
          reg_arg.b.txs.push_back(*came->second);
        else if(m_core.get_pool_transaction(tx_hash, tx_blob))
          reg_arg.b.txs.push_back(std::move(tx_blob));
        else if(m_core.get_transactions({tx_hash}, txes, missing) && txes.size() == 1)
          reg_arg.b.txs.push_back(tx_to_blob(txes.front()));
      }
      relay_block(reg_arg, context);
    }
    else if( bvc.m_marked_as_orphaned || bvc.m_missing_txs )
    {
      if( bvc.m_missing_txs )
      {
        // This node had all of the block's transactions, but one has left the pool since then: a block that
        // had brought it was not taken, for example. The peer is asked for what is missing now. What this
        // block has brought leaves the pool before that, so it is asked for as well.
        m_core.settle_block_txs(new_block_id, txs_brought);
        txs_brought.clear();
        txs_came.clear();
        if(ask_for_missing_parts())
          return 1;
      }
      context.m_state = cryptonote_connection_context::state_synchronizing;
      send_initial_chain_request(context);
    }

    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------  
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_request_fluffy_missing_tx(int command, NOTIFY_REQUEST_FLUFFY_MISSING_TX::request& arg, cryptonote_connection_context& context)
  {
    if (context.m_state == cryptonote_connection_context::state_before_handshake)
    {
      LOG_ERROR_CCONTEXT("Requested fluffy tx before handshake, dropping connection");
      drop_connection(context, false, false);
      return 1;
    }
    MLOG_P2P_MESSAGE("Received NOTIFY_REQUEST_FLUFFY_MISSING_TX (" << arg.missing_tx_indices.size() << " txes, " << arg.missing_signatures.size() << " signatures), block hash " << arg.block_hash);
    
    std::vector<std::pair<cryptonote::blobdata, block>> local_blocks;
    std::vector<cryptonote::blobdata> local_txs;

    // Under proof of stake a valid block is passed on even if it is not on the main chain, and it can
    // be gone when a peer asks for its transactions: of the blocks that one proposer signs for one
    // slot only a few are kept. So the peer has done nothing wrong if they cannot be found here.
    const bool pos_started = m_core.pos_may_have_started();

    block b;
    if (!m_core.get_block_by_hash(arg.block_hash, b))
    {
      if (pos_started)
      {
        LOG_PRINT_CCONTEXT_L1("Block " << arg.block_hash << " is not here (any more), request for its transactions ignored");
        return 1;
      }
      LOG_ERROR_CCONTEXT("failed to find block: " << arg.block_hash << ", dropping connection");
      drop_connection(context, false, false);
      return 1;
    }

    if (b.major_version >= HF_VERSION_ETH_POS && !has_pos_signatures(b))
    {
      LOG_PRINT_CCONTEXT_L1("Block " << arg.block_hash << " is an old one whose signatures are gone here, request for it ignored");
      return 1;
    }

    std::vector<crypto::hash> txids;
    txids.reserve(b.tx_hashes.size());
    NOTIFY_NEW_FLUFFY_BLOCK::request fluffy_response;
    if (!block_to_blob_without_vote_signatures(b, arg.missing_signatures, fluffy_response.b.block))
    {
      LOG_ERROR_CCONTEXT("Failed to handle request NOTIFY_REQUEST_FLUFFY_MISSING_TX, request is asking for the signature of a vote that block " << arg.block_hash << " does not have, dropping connection");
      drop_connection(context, false, false);
      return 1;
    }
    fluffy_response.current_blockchain_height = arg.current_blockchain_height;
    std::vector<bool> seen(b.tx_hashes.size(), false);
    for(auto& tx_idx: arg.missing_tx_indices)
    {
      if(tx_idx < b.tx_hashes.size())
      {
        MDEBUG("  tx " << b.tx_hashes[tx_idx]);
        if (seen[tx_idx])
        {
          LOG_ERROR_CCONTEXT
          (
            "Failed to handle request NOTIFY_REQUEST_FLUFFY_MISSING_TX"
            << ", request is asking for duplicate tx "
            << ", tx index = " << tx_idx << ", block tx count " << b.tx_hashes.size()
            << ", block_height = " << arg.current_blockchain_height
            << ", dropping connection"
          );
          drop_connection(context, true, false);
          return 1;
        }
        txids.push_back(b.tx_hashes[tx_idx]);
        seen[tx_idx] = true;
      }
      else
      {
        LOG_ERROR_CCONTEXT
        (
          "Failed to handle request NOTIFY_REQUEST_FLUFFY_MISSING_TX"
          << ", request is asking for a tx whose index is out of bounds "
          << ", tx index = " << tx_idx << ", block tx count " << b.tx_hashes.size()
          << ", block_height = " << arg.current_blockchain_height
          << ", dropping connection"
        );
        
        drop_connection(context, false, false);
        return 1;
      }
    }    

    std::vector<cryptonote::transaction> txs;
    std::vector<crypto::hash> missed;
    if (!m_core.get_transactions(txids, txs, missed))
    {
      LOG_ERROR_CCONTEXT("Failed to handle request NOTIFY_REQUEST_FLUFFY_MISSING_TX, "
        << "failed to get requested transactions");
      drop_connection(context, false, false);
      return 1;
    }
    for(auto& tx: txs)
    {
      fluffy_response.b.txs.push_back(t_serializable_object_to_blob(tx));
    }
    // the transactions of a block that is not on the main chain are in the pool
    for(const auto& tx_hash: missed)
    {
      cryptonote::blobdata tx_blob;
      std::vector<cryptonote::transaction> added_txs;
      std::vector<crypto::hash> not_added;
      if(m_core.get_pool_transaction(tx_hash, tx_blob))
        fluffy_response.b.txs.push_back(std::move(tx_blob));
      // (or on the main chain by now, if the block has joined it since the first look)
      else if(m_core.get_transactions({tx_hash}, added_txs, not_added) && added_txs.size() == 1)
        fluffy_response.b.txs.push_back(tx_to_blob(added_txs.front()));
    }
    if (fluffy_response.b.txs.size() != txids.size())
    {
      if (pos_started)
      {
        LOG_PRINT_CCONTEXT_L1("Not all transactions of block " << arg.block_hash << " are here (any more), request for them ignored");
        return 1;
      }
      LOG_ERROR_CCONTEXT("Failed to handle request NOTIFY_REQUEST_FLUFFY_MISSING_TX, "
        << missed.size() << " requested transactions not found" << ", dropping connection");
      drop_connection(context, false, false);
      return 1;
    }

    LOG_PRINT_CCONTEXT_L2
    (
        "-->>NOTIFY_RESPONSE_FLUFFY_MISSING_TX: " 
        << ", txs.size()=" << fluffy_response.b.txs.size()
        << ", rsp.current_blockchain_height=" << fluffy_response.current_blockchain_height
    );
           
    post_notify<NOTIFY_NEW_FLUFFY_BLOCK>(fluffy_response, context);    
    return 1;        
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_notify_get_txpool_complement(int command, NOTIFY_GET_TXPOOL_COMPLEMENT::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_GET_TXPOOL_COMPLEMENT (" << arg.hashes.size() << " txes)");
    if(context.m_state != cryptonote_connection_context::state_normal)
      return 1;

    std::vector<std::pair<cryptonote::blobdata, block>> local_blocks;
    std::vector<cryptonote::blobdata> local_txs;

    std::vector<cryptonote::blobdata> txes;
    if (!m_core.get_txpool_complement(std::move(arg.hashes), txes))
    {
      LOG_ERROR_CCONTEXT("failed to get txpool complement");
      return 1;
    }

    NOTIFY_NEW_TRANSACTIONS::request new_txes;
    new_txes.txs = std::move(txes);

    MLOG_P2P_MESSAGE
    (
        "-->>NOTIFY_NEW_TRANSACTIONS: "
        << ", txs.size()=" << new_txes.txs.size()
    );

    post_notify<NOTIFY_NEW_TRANSACTIONS>(new_txes, context);
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_notify_new_transactions(int command, NOTIFY_NEW_TRANSACTIONS::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_NEW_TRANSACTIONS (" << arg.txs.size() << " txes)");

    if(context.m_state != cryptonote_connection_context::state_normal)
      return 1;

    // while syncing, core will lock for a long time, so we ignore
    // those txes as they aren't really needed anyway, and avoid a
    // long block before replying
    if(!is_synchronized() || m_no_sync)
    {
      LOG_DEBUG_CC(context, "Received new tx while syncing, ignored");
      return 1;
    }

    std::unordered_set<crypto::hash> seen;
    seen.reserve(arg.txs.size());

    for (const auto &blob: arg.txs)
    {
      crypto::hash digest{};
      if (!blob.empty())
        tools::sha256sum(reinterpret_cast<const uint8_t*>(blob.data()), blob.size(), digest);

      if (!seen.insert(digest).second)
      {
        LOG_PRINT_CCONTEXT_L1("Duplicate transaction in notification, dropping connection");
        drop_connection(context, false, false);
        return 1;
      }
    }
    for (const auto &blob: arg.txs)
      MLOGIF_P2P_MESSAGE(cryptonote::transaction tx; crypto::hash hash; bool ret = cryptonote::parse_and_validate_tx_from_blob(blob, tx, hash);, ret, "Including transaction " << hash);

    std::vector<crypto::hash> ids(arg.txs.size());
    for (size_t i = 0; i < arg.txs.size(); ++i)
    {
      cryptonote::transaction tx;
      if (!cryptonote::parse_unexpanded_tx_from_blob(arg.txs[i], tx, ids[i]))
      {
        LOG_PRINT_CCONTEXT_L1("Transaction in notification cannot be read, dropping connection");
        drop_connection(context, false, false);
        return 1;
      }
    }
    {
      const uint64_t now = epee::misc_utils::get_tick_count();
      const boost::unique_lock<boost::mutex> lock{m_wanted_txs_mutex};
      for (const crypto::hash &id: ids)
        m_wanted_txs.came_from(context.m_connection_id, cryptonote::get_tx_name(id), now);
    }
    // (whatever becomes of them, no other peer is asked for them for a while)
    const epee::scope_guard no_more([&]() { no_transactions_wanted(ids); });

    std::vector<cryptonote::blobdata> newtxs;
    newtxs.reserve(arg.txs.size());
    for (size_t i = 0; i < arg.txs.size(); ++i)
    {
      cryptonote::tx_verification_context tvc = AUTO_VAL_INIT(tvc);
      m_core.handle_incoming_tx(arg.txs[i], tvc, false, true, false);
      if(tvc.m_verifivation_failed && tvc.m_no_drop_offense &&
        (!tvc.m_costly || m_excused_txs.excuse(context.m_remote_address, arg.txs[i].size(), epee::misc_utils::get_tick_count())))
      {
        // a peer that still relays a tx this node timed out is not misbehaving, nor is one whose
        // chain ends with a block that this node does not have, for a tx that uses its outputs
        continue;
      }
      if(tvc.m_verifivation_failed)
      {
        LOG_PRINT_CCONTEXT_L1("Tx verification failed, dropping connection");
        drop_connection(context, false, false);
        return 1;
      }
      if(tvc.m_should_be_relayed)
        newtxs.push_back(std::move(arg.txs[i]));
    }
    arg.txs = std::move(newtxs);

    if(arg.txs.size())
    {
      //TODO: add announce usage here
      relay_transactions(arg, context);
    }

    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_request_get_objects(int command, NOTIFY_REQUEST_GET_OBJECTS::request& arg, cryptonote_connection_context& context)
  {
    if (context.m_state == cryptonote_connection_context::state_before_handshake)
    {
      LOG_ERROR_CCONTEXT("Requested objects before handshake, dropping connection");
      drop_connection(context, false, false);
      return 1;
    }
    MLOG_P2P_MESSAGE("Received NOTIFY_REQUEST_GET_OBJECTS (" << arg.blocks.size() << " blocks)");
    if (arg.blocks.size() > CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT)
    {
      LOG_ERROR_CCONTEXT("Requested objects count is too big (" << arg.blocks.size() << ") expected not more then " << CURRENCY_PROTOCOL_MAX_OBJECT_REQUEST_COUNT);
      drop_connection(context, false, false);
      return 1;
    }
    NOTIFY_RESPONSE_GET_OBJECTS::request rsp;
    if(!m_core.handle_get_objects(arg, rsp, context))
    {
      LOG_ERROR_CCONTEXT("failed to handle request NOTIFY_REQUEST_GET_OBJECTS, dropping connection");
      drop_connection(context, false, false);
      return 1;
    }
    LOG_PRINT_CCONTEXT_L2("-->>NOTIFY_RESPONSE_GET_OBJECTS: blocks.size()="
                     << rsp.blocks.size() << ", rsp.m_current_blockchain_height=" << rsp.current_blockchain_height
                     << ", missed_ids.size()=" << rsp.missed_ids.size());
    post_notify<NOTIFY_RESPONSE_GET_OBJECTS>(rsp, context);
    //handler_response_blocks_now(sizeof(rsp)); // XXX
    //handler_response_blocks_now(200);
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------


  template<class t_core>
  double t_cryptonote_protocol_handler<t_core>::get_avg_block_size()
  {
    CRITICAL_REGION_LOCAL(m_buffer_mutex);
    if (m_avg_buffer.empty()) {
      MWARNING("m_avg_buffer.size() == 0");
      return 500;
    }
    double avg = 0;
    for (const auto &element : m_avg_buffer) avg += element;
    return avg / m_avg_buffer.size();
  }


  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_response_get_objects(int command, NOTIFY_RESPONSE_GET_OBJECTS::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_RESPONSE_GET_OBJECTS (" << arg.blocks.size() << " blocks)");

    boost::posix_time::ptime request_time = context.m_last_request_time;
    context.m_last_request_time = boost::date_time::not_a_date_time;

    if (context.m_expect_response != NOTIFY_RESPONSE_GET_OBJECTS::ID)
    {
      LOG_ERROR_CCONTEXT("Got NOTIFY_RESPONSE_GET_OBJECTS out of the blue, dropping connection");
      drop_connection(context, true, false);
      return 1;
    }
    context.m_expect_response = 0;

    // calculate size of request
    size_t size = 0;
    size_t blocks_size = 0;
    for (const auto &element : arg.blocks) {
      blocks_size += element.block.size();
      for (const auto &tx : element.txs)
        blocks_size += tx.size();
    }
    size += blocks_size;

    for (const auto &element : arg.missed_ids)
      size += sizeof(element.data);

    size += sizeof(arg.current_blockchain_height);
    {
      CRITICAL_REGION_LOCAL(m_buffer_mutex);
      m_avg_buffer.push_back(size);
    }
    ++m_sync_spans_downloaded;
    MDEBUG(context << " downloaded " << size << " bytes worth of blocks");

    if(arg.blocks.empty())
    {
      if (m_core.pos_may_have_started() && !arg.missed_ids.empty())
      {
        // The validators' proof of stake: between its list of blocks and this answer the peer's
        // fork choice has moved it to another branch, and a node only hands out the blocks of
        // its chain. That is no offence. The connection is closed like one that sent a part of
        // the blocks: what was asked of it is free for other peers, and nothing is held
        // against the peer.
        LOG_PRINT_CCONTEXT_L1("The peer has none of the " << arg.missed_ids.size() << " block(s) asked for any more: its chain has changed. Closing the connection");
        drop_connection(context, false, false);
        return 1;
      }
      LOG_ERROR_CCONTEXT("sent wrong NOTIFY_RESPONSE_GET_OBJECTS: no blocks");
      drop_connection(context, true, false);
      return 1;
    }
    if (arg.current_blockchain_height >= CRYPTONOTE_MAX_BLOCK_NUMBER)
    {
      LOG_ERROR_CCONTEXT("sent wrong NOTIFY_RESPONSE_GET_OBJECTS: invalid current_blockchain_height=" << arg.current_blockchain_height);
      drop_connection(context, false, false);
      return 1;
    }
    if(context.m_last_response_height > arg.current_blockchain_height)
    {
      LOG_ERROR_CCONTEXT("sent wrong NOTIFY_RESPONSE_GET_OBJECTS: arg.m_current_blockchain_height=" << arg.current_blockchain_height
        << " < m_last_response_height=" << context.m_last_response_height << ", dropping connection");
      drop_connection(context, false, false);
      return 1;
    }

    if (arg.current_blockchain_height < context.m_remote_blockchain_height)
    {
      MINFO(context << " claims " << arg.current_blockchain_height << ", claimed " << context.m_remote_blockchain_height << " before");
      // (the validators' proof of stake: the fork choice can move a node to a branch with fewer blocks)
      if (!m_core.pos_may_have_started())
        hit_score(context, 1);
    }
    context.m_remote_blockchain_height = arg.current_blockchain_height;
    if (context.m_remote_blockchain_height > m_core.get_target_blockchain_height())
      m_core.set_target_blockchain_height(context.m_remote_blockchain_height);

    std::vector<crypto::hash> block_hashes;
    block_hashes.reserve(arg.blocks.size());
    const boost::posix_time::ptime now = boost::posix_time::microsec_clock::universal_time();
    uint64_t start_height = std::numeric_limits<uint64_t>::max();
    crypto::hash previous{};
    cryptonote::block b;
    for(std::size_t i = 0; i < arg.blocks.size(); ++i)
    {
      const block_complete_entry& block_entry = arg.blocks[i];
      if (m_stopping)
      {
        return 1;
      }

      if(!parse_and_validate_block_from_blob(block_entry.block, b))
      {
        LOG_ERROR_CCONTEXT("sent wrong block: failed to parse and validate block: blob_size="
          << block_entry.block.size() << ", expected_height=" << context.m_expect_height
          << ", peer_tip=" << arg.current_blockchain_height << ", dropping connection");
        MLOG_P2P_MESSAGE_DETAILS(context << "Malformed sync response block blob: "
          << epee::string_tools::buff_to_hex_nodelimer(block_entry.block));
        drop_connection(context, false, false);
        return 1;
      }
      if (b.miner_tx.vin.size() != 1 || b.miner_tx.vin.front().type() != typeid(txin_gen))
      {
        LOG_ERROR_CCONTEXT("sent wrong block: miner tx does not have exactly one txin_gen input: block_hash="
          << get_block_hash(b) << ", blob_size=" << block_entry.block.size()
          << ", tx_hashes=" << b.tx_hashes.size() << ", tx_blobs=" << block_entry.txs.size()
          << ", dropping connection");
        MLOG_P2P_MESSAGE_DETAILS(context << "Sync response block blob with invalid miner tx: "
          << epee::string_tools::buff_to_hex_nodelimer(block_entry.block));
        drop_connection(context, false, false);
        return 1;
      }
      const crypto::hash block_hash = get_block_hash(b);
      const auto this_height = boost::get<txin_gen>(b.miner_tx.vin[0]).height;
      if (context.get_expected_hash(this_height) != block_hash)
      {
        LOG_ERROR_CCONTEXT("Sent invalid chain");
        drop_connection(context, false, false);
        return 1;
      }
      const bool pos_block = b.major_version >= HF_VERSION_ETH_POS;
      if ((pos_block && context.m_asked_for_signatures && !has_pos_signatures(b))
          || (!block_entry.proofs.empty() && (!pos_block || context.m_asked_for_proofs || block_entry.proofs.size() != block_entry.txs.size())))
      {
        LOG_ERROR_CCONTEXT("sent wrong NOTIFY_RESPONSE_GET_OBJECTS: block with id=" << block_hash << " has come without the signatures or proofs that were asked for, dropping connection");
        drop_connection(context, true, false);
        return 1;
      }

      // if first block
      if (start_height == std::numeric_limits<uint64_t>::max())
      {
        start_height = this_height;
        if (start_height > context.m_expect_height)
        {
          LOG_ERROR_CCONTEXT("sent block ahead of expected height, dropping connection");
          drop_connection(context, false, false);
          return 1;
        }

        if (this_height == 0 || context.get_expected_hash(this_height - 1) != b.prev_id)
        {
          LOG_ERROR_CCONTEXT("Sent invalid chain");
          drop_connection(context, false, false);
          return 1;
        }
      }
      else if (b.prev_id != previous)
      {
        LOG_ERROR_CCONTEXT("Sent invalid chain");
        drop_connection(context, false, false);
        return 1;
      }
      previous = block_hash;

      if (start_height + i != this_height)
      {
        LOG_ERROR_CCONTEXT("Sent invalid chain");
        drop_connection(context, false, false);
        return 1;
      }

      auto req_it = context.m_requested_objects.find(block_hash);
      if(req_it == context.m_requested_objects.end())
      {
        LOG_ERROR_CCONTEXT("sent wrong NOTIFY_RESPONSE_GET_OBJECTS: block with id=" << epee::string_tools::pod_to_hex(get_blob_hash(block_entry.block))
          << " wasn't requested, dropping connection");
        drop_connection(context, false, false);
        return 1;
      }
      if(b.tx_hashes.size() != block_entry.txs.size())
      {
        LOG_ERROR_CCONTEXT("sent wrong NOTIFY_RESPONSE_GET_OBJECTS: block with id=" << epee::string_tools::pod_to_hex(get_blob_hash(block_entry.block))
          << ", tx_hashes.size()=" << b.tx_hashes.size() << " mismatch with block_complete_entry.m_txs.size()=" << block_entry.txs.size() << ", dropping connection");
        drop_connection(context, false, false);
        return 1;
      }

      context.m_requested_objects.erase(req_it);
      block_hashes.push_back(block_hash);
    }

    if(context.m_requested_objects.size())
    {
      // An answer that would get too large ends early, with the first ones of the blocks. Nothing is missing then, and the
      // others are asked for again.
      const uint64_t next_height = start_height + arg.blocks.size();
      if (!arg.missed_ids.empty() || start_height != context.m_expect_height || !context.get_expected_hash(next_height))
      {
        MERROR("returned not all requested objects (context.m_requested_objects.size()="
          << context.m_requested_objects.size() << "), dropping connection");
        drop_connection(context, false, false);
        return 1;
      }
      MDEBUG(context << " sent " << arg.blocks.size() << " blocks of " << blocks_size << " bytes, " << context.m_requested_objects.size() << " are to be asked for again");
      context.m_requested_objects.clear();
      context.m_needed_objects.assign(context.m_expected_heights.begin() + (next_height - context.m_expected_heights_start), context.m_expected_heights.end());
      context.m_last_response_height = context.m_expected_heights_start + context.m_expected_heights.size() - 1;
    }

    // get the last parsed block, which should be the highest one
    const crypto::hash last_block_hash = cryptonote::get_block_hash(b);
    if(m_core.have_block(last_block_hash))
    {
      const uint64_t subchain_height = start_height + arg.blocks.size();
      LOG_DEBUG_CC(context, "These are old blocks, ignoring: blocks " << start_height << " - " << (subchain_height-1) << ", blockchain height " << m_core.get_current_blockchain_height());
      m_block_queue.remove_spans(context.m_connection_id, start_height);
      goto skip;
    }

    {
      MLOG_YELLOW(el::Level::Debug, context << " Got NEW BLOCKS inside of " << __FUNCTION__ << ": size: " << arg.blocks.size()
          << ", blocks: " << start_height << " - " << (start_height + arg.blocks.size() - 1));

      // add that new span to the block queue
      const boost::posix_time::time_duration dt = now - request_time;
      const float rate = size * 1e6 / (dt.total_microseconds() + 1);
      MDEBUG(context << " adding span: " << arg.blocks.size() << " at height " << start_height << ", " << dt.total_microseconds()/1e6 << " seconds, " << (rate/1e3) << " kB/s, size now " << (m_block_queue.get_data_size() + blocks_size) / 1048576.f << " MB");
      m_block_queue.add_blocks(start_height, arg.blocks, context.m_connection_id, context.m_remote_address, rate, blocks_size);

      context.m_last_known_hash = last_block_hash;
    }

skip:
    try_add_next_blocks(context);
    return 1;
  }

  // Get an estimate for the remaining sync time from given current to target blockchain height, in seconds
  template<class t_core>
  uint64_t t_cryptonote_protocol_handler<t_core>::get_estimated_remaining_sync_seconds(uint64_t current_blockchain_height, uint64_t target_blockchain_height)
  {
    // The average sync speed varies so much, even averaged over quite long time periods like 10 minutes,
    // that using some sliding window would be difficult to implement without often leading to bad estimates.
    // The simplest strategy - always average sync speed over the maximum available interval i.e. since sync
    // started at all (from "m_sync_start_time" and "m_sync_start_height") - gives already useful results
    // and seems to be quite robust. Some quite special cases like "Internet connection suddenly becoming
    // much faster after syncing already a long time, and staying fast" are not well supported however.

    if (target_blockchain_height <= current_blockchain_height)
    {
      // Syncing stuck, or other special circumstance: Avoid errors, simply give back 0
      return 0;
    }

    const boost::posix_time::ptime now = boost::posix_time::microsec_clock::universal_time();
    const boost::posix_time::time_duration sync_time = now - m_sync_start_time;
    cryptonote::network_type nettype = m_core.get_nettype();

    // Don't simply use remaining number of blocks for the estimate but "sync weight" as provided by
    // "cumulative_block_sync_weight" which knows about the strongly varying block sizes of upstream's mainnet
    uint64_t synced_weight = tools::cumulative_block_sync_weight(nettype, m_sync_start_height, current_blockchain_height - m_sync_start_height);
    float us_per_weight = (float)sync_time.total_microseconds() / (float)synced_weight;
    uint64_t remaining_weight = tools::cumulative_block_sync_weight(nettype, current_blockchain_height, target_blockchain_height - current_blockchain_height);
    float remaining_us = us_per_weight * (float)remaining_weight;
    return (uint64_t)(remaining_us / 1e6);
  }

  // Return a textual remaining sync time estimate, or the empty string if waiting period not yet over
  template<class t_core>
  std::string t_cryptonote_protocol_handler<t_core>::get_periodic_sync_estimate(uint64_t current_blockchain_height, uint64_t target_blockchain_height)
  {
    std::string text = "";
    const boost::posix_time::ptime now = boost::posix_time::microsec_clock::universal_time();
    boost::posix_time::time_duration period_sync_time = now - m_period_start_time;
    if (period_sync_time > boost::posix_time::minutes(2))
    {
      // Period is over, time to report another estimate
      uint64_t remaining_seconds = get_estimated_remaining_sync_seconds(current_blockchain_height, target_blockchain_height);
      text = tools::get_human_readable_timespan(remaining_seconds);

      // Start the new period
      m_period_start_time = now;
    }
    return text;
  }

  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::pause_adding_blocks(uint64_t started)
  {
    const uint64_t now = epee::misc_utils::get_tick_count();
    m_failed_write_pause_end = now + std::max<uint64_t>(now - started, ADD_BLOCKS_RETRY_TIME);
  }

  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::adding_blocks_pauses() const
  {
    return m_core.state_is_lost() || epee::misc_utils::get_tick_count() < m_failed_write_pause_end;
  }

  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::queue_pauses() const
  {
    return adding_blocks_pauses() || epee::misc_utils::get_tick_count() < m_queue_pause_end;
  }

  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::next_blocks_are_due(boost::uuids::uuid &connection_id) const
  {
    uint64_t height = 0;
    blobdata blob;
    if (!m_block_queue.get_next_block(height, blob, connection_id))
      return false;
    // (a parent that is in the queue as well comes after them there, or they would not be the next: so they are bad)
    block b;
    if (!parse_and_validate_block_from_blob(blob, b) || m_core.have_block(b.prev_id))
      return true;
    if (m_block_queue.requested(b.prev_id))
      return m_block_queue.have_height(b.prev_id) != std::numeric_limits<uint64_t>::max();
    // (their peer did not have what is needed of the blocks before them, and another one brings those)
    const uint64_t gap = m_block_queue.get_next_needed_height(m_core.get_current_blockchain_height());
    return gap >= height || !somebody_has(gap, get_block_needs(), boost::uuids::nil_uuid());
  }

  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::next_blocks_need_a_thread(boost::uuids::uuid &connection_id)
  {
    {
      const boost::unique_lock<boost::mutex> sync{m_sync_lock, boost::try_to_lock};
      if (!sync.owns_lock())
        return false;
    }
    return next_blocks_are_due(connection_id);
  }

  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::try_add_next_blocks(cryptonote_connection_context& context)
  {
    bool force_next_span = false;

    // For a call that ends early, before this connection has asked its peer for anything. The bad
    // blocks are often those of another peer, since the thread of the connection that delivered the
    // next span adds all that wait behind it as well. This connection goes on with the download: in
    // standby it gets a callback soon, and nothing else would wake it up. (If it is its own peer
    // that was dropped, there is nothing to go on with.)
    const auto leave = [&context](const boost::uuids::uuid &dropped)
    {
      if (context.m_state == cryptonote_connection_context::state_synchronizing && dropped != context.m_connection_id)
        context.m_state = cryptonote_connection_context::state_standby;
      return 1;
    };
    // For blocks that could not be added, and it was not their fault: they are tried again if they stay in
    // the queue, or their download starts again. But not at once.
    const auto leave_after_failure = [this, &leave](uint64_t started, const boost::uuids::uuid &dropped = boost::uuids::nil_uuid())
    {
      const uint64_t now = epee::misc_utils::get_tick_count();
      m_queue_pause_end = now + std::max<uint64_t>(now - started, ADD_BLOCKS_RETRY_TIME);
      return leave(dropped);
    };
    if (queue_pauses())
      return leave(boost::uuids::nil_uuid());

    {
      // We try to lock the sync lock. If we can, it means no other thread is
      // currently adding blocks, so we do that for as long as we can from the
      // block queue. Then, we go back to download.
      const boost::unique_lock<boost::mutex> sync{m_sync_lock, boost::try_to_lock};
      if (!sync.owns_lock())
      {
        MINFO("Failed to lock m_sync_lock, going back to download");
        goto skip;
      }
      MDEBUG(context << " lock m_sync_lock, adding blocks to chain...");

      {
        m_core.pause_mine();
        const epee::scope_guard scope_exit_handler(
          boost::bind(&t_core::resume_mine, &m_core));
        if (m_sync_start_time.is_not_a_date_time())
        {
          m_sync_start_time = boost::posix_time::microsec_clock::universal_time();
          m_sync_start_height = m_core.get_current_blockchain_height();
          m_period_start_time = m_sync_start_time;
        }

        while (1)
        {
          const uint64_t previous_height = m_core.get_current_blockchain_height();
          uint64_t start_height;
          std::vector<cryptonote::block_complete_entry> blocks;
          boost::uuids::uuid span_connection_id;
          epee::net_utils::network_address span_origin;
          if (!m_block_queue.get_next_span(start_height, blocks, span_connection_id, span_origin))
          {
            MDEBUG(context << " no next span found, going back to download");
            break;
          }
          MDEBUG(context << " next span in the queue has blocks " << start_height << "-" << (start_height + blocks.size() - 1)
              << ", we need " << previous_height);

          if (blocks.empty())
          {
            MERROR("Next span has no blocks");
            m_block_queue.remove_spans(span_connection_id, start_height);
            break;
          }

          block new_block;
          if (!parse_and_validate_block_from_blob(blocks.front().block, new_block))
          {
            MERROR("Failed to parse block, but it should already have been parsed");
            m_block_queue.remove_spans(span_connection_id, start_height);
            break;
          }
          bool parent_known = m_core.have_block(new_block.prev_id);
          if (!parent_known)
          {
            const std::uint64_t confirmed_height = m_block_queue.have_height(new_block.prev_id);
            if (confirmed_height != std::numeric_limits<std::uint64_t>::max() && confirmed_height + 1 != start_height)
            {
              MERROR(context << "Found incorrect height for " << new_block.prev_id << " provided by " << span_connection_id);
              drop_connection(span_connection_id);
              return leave(span_connection_id);
            }

            // it could be:
            //  - later in the current chain
            //  - later in an alt chain
            //  - orphan
            // if it was requested, then it'll be resolved later, otherwise it's an orphan
            bool parent_requested = m_block_queue.requested(new_block.prev_id);
            if (!parent_requested)
            {
              // Nobody has been asked for the blocks before them, if their peer did not have what is needed of those. Then
              // another one brings them, or this one does.
              const uint64_t gap = m_block_queue.get_next_needed_height(previous_height);
              if (gap < start_height)
              {
                const block_needs needs = get_block_needs();
                const bool has_it = gap < context.m_remote_blockchain_height && !needs.get_lack(context, gap);
                if (has_it ? gap <= context.m_last_response_height && gap + context.m_needed_objects.size() > context.m_last_response_height
                    : somebody_has(gap, needs, context.m_connection_id))
                {
                  MDEBUG(context << " blocks " << gap << " to " << (start_height - 1) << " come first, and nobody has been asked for them yet. Going back to download");
                  goto skip;
                }
              }

              // this can happen if a connection was sicced onto a late span, if it did not have those blocks,
              // since we don't know that at the sic time
              LOG_ERROR_CCONTEXT("Got block with unknown parent which was not requested - querying block hashes");
              m_block_queue.remove_spans(span_connection_id, start_height);
              context.m_needed_objects.clear();
              context.m_last_response_height = 0;
              // (what is missing comes before the last known block of this peer, and that one may just have gone)
              context.m_last_known_hash = crypto::null_hash;
              goto skip;
            }

            // parent was requested, so we wait for it to be retrieved
            MINFO(context << " parent was requested, we'll get back to it");
            break;
          }

          // (An honest node can have a neighbour in its network that sends too many blocks of one proposer
          // for one slot. One of them can be on the chain, and then the honest node has to be able to bring it)
          if (std::any_of(blocks.begin(), blocks.end(), [&](const block_complete_entry& block_entry) { return is_refused(span_origin, block_entry.block) == refusal::by_address; }))
          {
            // (the connection cannot stay: the same blocks would be asked for again. It may be gone already)
            m_p2p->add_host_fail(span_origin);
            m_p2p->for_connection(span_connection_id, [&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t f)->bool{
              LOG_PRINT_CCONTEXT_L0("Too many blocks of one validator for one slot come from there at sync phase, dropping connection");
              drop_connection(context, false, true);
              return true;
            });
            m_block_queue.flush_spans(span_connection_id, true);
            return leave(span_connection_id);
          }

          const boost::posix_time::ptime start = boost::posix_time::microsec_clock::universal_time();
          const uint64_t started = epee::misc_utils::get_tick_count();

          // (see cryptonote_core/trusted_history.h)
          const uint64_t vouched_height = m_core.get_vouched_height();
          m_core.prepare_handle_incoming_blocks(blocks, new_block.major_version >= HF_VERSION_ETH_POS && start_height + blocks.size() - 1 <= vouched_height);

          // false if the database could not take the span's blocks
          const auto end_of_span = [&]()
          {
            if (!m_core.cleanup_handle_incoming_blocks())
            {
              LOG_PRINT_CCONTEXT_L0("Failure in cleanup_handle_incoming_blocks");
              pause_adding_blocks(started);
              return false;
            }
            return true;
          };
          // The span's blocks for which others of their proposers for their slots had to go, or that
          // can never be taken. They are counted when the database has taken the blocks: if it cannot,
          // the same ones come again from the queue.
          std::vector<const blobdata*> surplus_blocks;
          const auto count_surplus_blocks = [&]()
          {
            for (const blobdata *blob: surplus_blocks)
              count_surplus_block(span_origin, *blob);
          };
          // Ends the work on a span in which something bad was found, before anybody is blamed for
          // it. If the database could not take the span's blocks, nothing that was found says
          // anything about the peer, and the span stays in the queue for another try.
          const auto end_of_bad_span = [&]()
          {
            {
              const boost::unique_lock<boost::mutex> check_span_lock{m_check_span_queue_mutex};
              if (!end_of_span())
                return false;
              // in case the peer had dropped beforehand, remove the span anyway so other threads can wake up and get it
              m_block_queue.remove_spans(span_connection_id, start_height);
            }
            count_surplus_blocks();
            return true;
          };

          uint64_t block_process_time_full = 0, transactions_process_time_full = 0;
          size_t num_txs = 0;
          for(const block_complete_entry& block_entry: blocks)
          {
            if (m_stopping)
            {
                const boost::unique_lock<boost::mutex> check_span_lock{m_check_span_queue_mutex};
                m_core.cleanup_handle_incoming_blocks();
                return 1;
            }

            // process transactions
            TIME_MEASURE_START(transactions_process_time);
            num_txs += block_entry.txs.size();
            block_verification_context bvc = {};
            // what the block brings into the pool leaves it again if nothing comes of the block
            crypto::hash block_id = crypto::null_hash;
            std::vector<crypto::hash> txs_brought;
            bool wanted = true, vouched = false;
            std::vector<tx_verification_context> tvc;
            if (!block_entry.txs.empty() || start_height <= vouched_height)
            {
              block b;
              if (parse_and_validate_block_from_blob(block_entry.block, b))
              {
                block_id = get_block_hash(b);
                vouched = m_core.vouches_for(b, block_id);
                if (!vouched && !block_entry.proofs.empty())
                {
                  // (it did when the block was asked for)
                  LOG_PRINT_CCONTEXT_L0("Block " << block_id << " has come without the proofs in its transactions, and the trusted block does not vouch for it any more");
                  bvc.m_not_now = true;
                  wanted = false;
                }
                // (who has made a proof of stake block is looked at before its transactions)
                if (!vouched && wanted && !block_entry.txs.empty())
                  wanted = m_core.check_block_maker(b, block_id, block_entry.txs, bvc);
              }
              else
              {
                LOG_ERROR_CCONTEXT("Failed to parse block, but it should already have been parsed");
                bvc.m_verifivation_failed = true;
                wanted = false;
              }
              if (wanted && !vouched && !block_entry.txs.empty())
              {
                m_core.handle_block_txs(b, block_entry.txs, tvc, txs_brought);
                if (tvc.size() != block_entry.txs.size())
                {
                  LOG_ERROR_CCONTEXT("Internal error: tvc.size() != block_entry.txs.size()");
                  m_core.settle_block_txs(block_id, txs_brought);
                  const boost::unique_lock<boost::mutex> check_span_lock{m_check_span_queue_mutex};
                  end_of_span();
                  return leave_after_failure(started);
                }
              }
            }
            std::vector<blobdata>::const_iterator it = block_entry.txs.begin();
            for (size_t i = 0; i < tvc.size(); ++i, ++it)
            {
              if(tvc[i].m_verifivation_failed)
              {
                const bool blamed = !tvc[i].m_no_drop_offense;
                m_core.settle_block_txs(block_id, txs_brought);
                if (!end_of_bad_span())
                  return leave_after_failure(started);
                if (blamed)
                  m_p2p->add_host_fail(span_origin);
                if (!m_p2p->for_connection(span_connection_id, [&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t f)->bool{
                  cryptonote::transaction tx;
                  parse_and_validate_tx_from_blob(*it, tx); // must succeed if we got here
                  LOG_ERROR_CCONTEXT("transaction verification failed on NOTIFY_RESPONSE_GET_OBJECTS, tx_id = "
                      << epee::string_tools::pod_to_hex(cryptonote::get_transaction_hash(tx)) << ", dropping connection");
                  drop_connection(context, false, true);
                  return 1;
                }))
                {
                  LOG_ERROR_CCONTEXT("span connection id not found");
                  // the peer is gone: flush its other spans too, so they are not tried again
                  m_block_queue.flush_spans(span_connection_id, true);
                }
                // the database could not take it, and what this node cannot take now would soon cost it all its peers
                if (!blamed)
                  pause_adding_blocks(started);
                return leave(span_connection_id);
              }
            }
            TIME_MEASURE_FINISH(transactions_process_time);
            transactions_process_time_full += transactions_process_time;

            // process block

            TIME_MEASURE_START(block_process_time);

            if (vouched)
              m_core.handle_vouched_block(block_entry, bvc);
            else if (wanted)
              m_core.handle_incoming_block(block_entry.block, bvc, false); // <--- process block
            m_core.settle_block_txs(block_id, txs_brought);

            if (bvc.m_missing_txs || bvc.m_node_failed)
            {
              // Nothing is wrong with what the peer sent. All of the block's transactions have come with
              // it, so if one is missing it is this node that has lost it, of this block or of one below it.
              // And the other case is an error of this node's own. The span stays in the queue for another
              // try if a transaction is missing, or if this node did not know the state of its chain's end
              // or does not now, when the batch has ended: until it does it can judge no block.
              LOG_PRINT_CCONTEXT_L1((bvc.m_missing_txs ? "A transaction of a block that was received at sync phase is missing" : "Block received at sync phase could not be judged"));
              bool written = false, stays = false;
              {
                const boost::unique_lock<boost::mutex> check_span_lock{m_check_span_queue_mutex};
                written = end_of_span();
                stays = !written || bvc.m_missing_txs || bvc.m_state_lost || m_core.state_is_lost();
                if (!stays)
                  m_block_queue.remove_spans(span_connection_id, start_height);
              }
              // (after an error of this node's own the database may have none of the blocks)
              if (written && !bvc.m_node_failed)
                count_surplus_blocks();
              if (stays)
                return leave_after_failure(started);
              // Any other error can come again each time. What comes after the block cannot be taken
              // without it, and this node is not where its peer is. So the download has to start again,
              // with a new connection (but not at once, or this node would soon have no peers left).
              if (!m_p2p->for_connection(span_connection_id, [&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t f)->bool{
                LOG_PRINT_CCONTEXT_L0("Block received at sync phase could not be judged because of an error of this node, closing connection");
                drop_connection(context, false, true);
                return 1;
              }))
              {
                // the peer is gone: flush its other spans too, so they are not tried again
                m_block_queue.flush_spans(span_connection_id, true);
              }
              return leave_after_failure(started, span_connection_id);
            }
            if(bvc.m_verifivation_failed)
            {
              if (!end_of_bad_span())
                return leave_after_failure(started);
              // (whoever has gone since then has sent it all the same)
              m_p2p->add_host_fail(span_origin);
              if (!m_p2p->for_connection(span_connection_id, [&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t f)->bool{
                LOG_PRINT_CCONTEXT_L1("Block verification failed, dropping connection");
                drop_connection(context, false, true);
                return 1;
              }))
              {
                LOG_ERROR_CCONTEXT("span connection id not found");
                // the peer is gone: flush its other spans too, so they are not tried again
                m_block_queue.flush_spans(span_connection_id, true);
              }
              return leave(span_connection_id);
            }
            if(bvc.m_pos_conflicts_with_final || bvc.m_not_now)
            {
              // A block that does not build on this node's final checkpoint can come from an honest
              // node that stood on the losing side of a split. And that a block's slot has not started
              // yet can be the fault of this node's clock. Nothing more of the sender's chain can be
              // taken now, so the download from it ends. But nothing is held against it, and it stays
              // connected: it can fetch this node's chain, and it is asked again when it names a block
              // that this node lacks.
              LOG_PRINT_CCONTEXT_L1("Block received at sync phase " << (bvc.m_not_now ? "cannot be taken now" : "does not build on the final checkpoint") << ", the download from its sender ends");
              if (bvc.m_pos_surplus)
                surplus_blocks.push_back(&block_entry.block);
              if (!end_of_bad_span())
                return leave_after_failure(started);
              m_block_queue.flush_spans(span_connection_id, true);
              if (bvc.m_pos_conflicts_with_final)
                m_p2p->for_connection(span_connection_id, [](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t f)->bool{
                  context.m_pos_apart = true;
                  return true;
                });
              if (span_connection_id != context.m_connection_id)
                return leave(boost::uuids::nil_uuid()); // (the other connection finds the rest out when it goes on)
              // as if all that the peer has were here
              context.m_needed_objects.clear();
              context.m_last_response_height = context.m_remote_blockchain_height - 1;
              goto skip;
            }
            if(bvc.m_marked_as_orphaned)
            {
              if (!end_of_bad_span())
                return leave_after_failure(started);
              m_p2p->add_host_fail(span_origin);
              if (!m_p2p->for_connection(span_connection_id, [&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t f)->bool{
                LOG_PRINT_CCONTEXT_L1("Block received at sync phase was marked as orphaned, dropping connection");
                drop_connection(context, false, true);
                return 1;
              }))
              {
                LOG_ERROR_CCONTEXT("span connection id not found");
                // the peer is gone: flush its other spans too, so they are not tried again
                m_block_queue.flush_spans(span_connection_id, true);
              }
              return leave(span_connection_id);
            }

            TIME_MEASURE_FINISH(block_process_time);
            block_process_time_full += block_process_time;

            if (bvc.m_pos_surplus)
              surplus_blocks.push_back(&block_entry.block);

          } // each download block

          MCINFO("sync-info", "Block process time (" << blocks.size() << " blocks, " << num_txs << " txs): " << block_process_time_full + transactions_process_time_full << " (" << transactions_process_time_full << "/" << block_process_time_full << ") ms");

          // Grab the span queue check lock so that we make sure we finish writing the block to the db before checking
          // the span queue again. Otherwise it's possible for the span queue check to read the db height at n-1 in
          // thread1, then wait for block n to be added and its span removed from the queue in this thread2, then check
          // the span queue in thread1 and incorrectly think the span starting at block n is missing.
          // TODO: a better sync protocol.
          boost::unique_lock<boost::mutex> check_span_lock{m_check_span_queue_mutex};
          if (!end_of_span())
            return leave_after_failure(started);

          m_block_queue.remove_spans(span_connection_id, start_height);
          check_span_lock.unlock();

          count_surplus_blocks();

          if (m_core.get_current_blockchain_height() > previous_height)
          {
            const boost::posix_time::time_duration dt = boost::posix_time::microsec_clock::universal_time() - start;
            std::string timing_message = "";
            if (ELPP->vRegistry()->allowed(el::Level::Info, "sync-info"))
              timing_message = std::string(" (") + std::to_string(dt.total_microseconds()/1e6) + " sec, "
                + std::to_string((m_core.get_current_blockchain_height() - previous_height) * 1e6 / dt.total_microseconds())
                + " blocks/sec), " + std::to_string(m_block_queue.get_data_size() / 1048576.f) + " MB queued";
            if (ELPP->vRegistry()->allowed(el::Level::Debug, "sync-info"))
              timing_message += std::string(": ") + m_block_queue.get_overview();
            if(m_core.get_target_blockchain_height() == 0){
              MGINFO_YELLOW(context << " Synced " << m_core.get_current_blockchain_height() << "/" << m_core.get_target_blockchain_height()
                << timing_message);
            } else {
              const int completition_percent = (m_core.get_current_blockchain_height() * 100 / m_core.get_target_blockchain_height());
              if(completition_percent < 99) {//printing completion percent only if % is < of 99 cause for 99 >= this is useless
                const uint64_t current_blockchain_height = m_core.get_current_blockchain_height();
                const uint64_t target_blockchain_height = m_core.get_target_blockchain_height();
                std::string time_message = get_periodic_sync_estimate(current_blockchain_height, target_blockchain_height);
                if (!time_message.empty() && target_blockchain_height > m_sync_start_height && current_blockchain_height >= m_sync_start_height)
                {
                  uint64_t total_blocks_to_sync = target_blockchain_height - m_sync_start_height;
                  uint64_t total_blocks_synced = current_blockchain_height - m_sync_start_height;
                  time_message = ", " + std::to_string(total_blocks_synced * 100 / total_blocks_to_sync) + "% of total synced, estimated " + time_message + " left";
                }
                MGINFO_YELLOW(context << " Synced " << current_blockchain_height << "/" << target_blockchain_height
                  << " (" << completition_percent << "% " << (target_blockchain_height - current_blockchain_height)
                  << " blocks remaining" << time_message << ")" << timing_message);
              } else {
                MGINFO_YELLOW(context << " Synced " << m_core.get_current_blockchain_height() << "/" << m_core.get_target_blockchain_height()
                  << timing_message);
              }
            }
          }
        }
      }

      if (should_download_next_span(context))
      {
        context.m_needed_objects.clear();
        context.m_last_response_height = 0;
        force_next_span = true;
      }
    }

skip:
    if (!request_missing_objects(context, true, force_next_span))
    {
      LOG_ERROR_CCONTEXT("Failed to request missing objects, dropping connection");
      drop_connection(context, false, false);
      return 1;
    }
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::on_idle()
  {
    m_idle_peer_kicker.do_call(boost::bind(&t_cryptonote_protocol_handler<t_core>::kick_idle_peers, this));
    m_standby_checker.do_call(boost::bind(&t_cryptonote_protocol_handler<t_core>::check_standby_peers, this));
    m_sync_search_checker.do_call(boost::bind(&t_cryptonote_protocol_handler<t_core>::update_sync_search, this));
    m_help_checker.do_call(boost::bind(&t_cryptonote_protocol_handler<t_core>::look_for_help, this));
    see_if_synchronized();
    return m_core.on_idle();
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::on_tick()
  {
    std::vector<vote_relay::connection> connections;
    std::vector<peer> peers;
    m_p2p->for_each_connection([&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
    {
      if (context.m_remote_address.get_zone() == epee::net_utils::zone::public_)
      {
        connections.push_back(vote_relay::connection{context.m_connection_id, peer_id != 0});
        peers.push_back(peer{context.m_connection_id, !context.m_is_income, peer_id != 0, peer_id != 0 && context.m_state == cryptonote_connection_context::state_normal && !context.m_pos_apart});
      }
      return true;
    });
    look_after_blocks(peers, epee::misc_utils::get_tick_count());
    look_after_transactions(peers, epee::misc_utils::get_tick_count());
    std::vector<boost::uuids::uuid> useless;
    send_vote_messages(m_vote_relay.tick(connections, epee::misc_utils::get_tick_count(), useless));
    for (const boost::uuids::uuid &id: useless)
      m_p2p->for_connection(id, [this](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
      {
        LOG_PRINT_CCONTEXT_L1("The peer names votes and does not send most of them, dropping connection");
        drop_connection(context, false, false);
        return true;
      });
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::look_after_blocks(const std::vector<peer>& peers, uint64_t now)
  {
    std::vector<boost::uuids::uuid> new_senders, useless;
    wanted_blocks::requests requests;
    {
      const boost::unique_lock<boost::mutex> lock{m_wanted_blocks_mutex};
      if (now - m_blocks_last_look >= 1000)
      {
        m_blocks_last_look = now;
        std::unordered_map<boost::uuids::uuid, bool, boost::hash<boost::uuids::uuid>> usable;
        for (const peer& p: peers)
        {
          usable.emplace(p.id, p.usable);
          if (m_wanted_blocks.is_useless(p.id))
            useless.push_back(p.id);
        }
        for (const boost::uuids::uuid& id: m_wanted_blocks.peers())
          if (!usable.count(id))
            m_wanted_blocks.forget_peer(id, now);
        m_block_senders.erase(std::remove_if(m_block_senders.begin(), m_block_senders.end(), [&usable](const boost::uuids::uuid& id) { const auto u = usable.find(id); return u == usable.end() || !u->second; }), m_block_senders.end());
        // (those that this node has chosen itself come first: anybody can make many connections to it)
        for (const bool chosen_by_us: {true, false})
        {
          std::vector<boost::uuids::uuid> candidates;
          for (const peer& p: peers)
            if (p.usable && p.chosen_by_us == chosen_by_us && std::find(m_block_senders.begin(), m_block_senders.end(), p.id) == m_block_senders.end())
              candidates.push_back(p.id);
          std::shuffle(candidates.begin(), candidates.end(), crypto::random_device{});
          for (size_t i = 0; i < candidates.size() && m_block_senders.size() < BLOCK_SENDERS; ++i)
          {
            m_block_senders.push_back(candidates[i]);
            new_senders.push_back(candidates[i]);
          }
        }
      }
      requests = m_wanted_blocks.due(now);
    }
    for (const boost::uuids::uuid& id: new_senders)
      ask_for_blocks_at_once(id, true);
    for (const auto& r: requests)
    {
      for (const crypto::hash& id: r.second)
      {
        MCINFO("net.p2p.msg", "-->>NOTIFY_REQUEST_FLUFFY_MISSING_TX: block " << id << " from connection " << r.first);
        NOTIFY_REQUEST_FLUFFY_MISSING_TX::request request = AUTO_VAL_INIT(request);
        request.block_hash = id;
        request.current_blockchain_height = m_core.get_current_blockchain_height();
        send_to_peer<NOTIFY_REQUEST_FLUFFY_MISSING_TX>(r.first, request);
      }
    }
    for (const boost::uuids::uuid& id: useless)
      m_p2p->for_connection(id, [this](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
      {
        LOG_PRINT_CCONTEXT_L1("The peer names blocks and does not send most of them, dropping connection");
        drop_connection(context, false, false);
        return true;
      });
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::look_after_transactions(const std::vector<peer>& peers, uint64_t now)
  {
    std::vector<boost::uuids::uuid> useless;
    std::vector<std::pair<boost::uuids::uuid, std::vector<uint64_t>>> names;
    wanted_txs::requests requests;
    {
      const boost::unique_lock<boost::mutex> lock{m_wanted_txs_mutex};
      if (now - m_txs_last_look >= 1000)
      {
        m_txs_last_look = now;
        std::unordered_set<boost::uuids::uuid, boost::hash<boost::uuids::uuid>> there;
        for (const peer& p: peers)
        {
          there.insert(p.id);
          if (m_wanted_txs.is_useless(p.id))
            useless.push_back(p.id);
        }
        for (const boost::uuids::uuid& id: m_wanted_txs.peers())
          if (!there.count(id))
            m_wanted_txs.forget_peer(id, now);
      }
      requests = m_wanted_txs.due(now);
      if (!m_new_tx_names.empty() && now - m_txs_last_names >= TX_NAMES_INTERVAL)
      {
        m_txs_last_names = now;
        for (const peer& p: peers)
        {
          if (!p.shaken_hands)
            continue;
          std::vector<uint64_t> unknown;
          for (const uint64_t name: m_new_tx_names)
            if (!m_wanted_txs.has(p.id, name))
              unknown.push_back(name);
          if (!unknown.empty())
            names.emplace_back(p.id, std::move(unknown));
        }
        m_new_tx_names.clear();
      }
    }
    ask_for_transactions(requests);
    for (const auto& n: names)
    {
      for (size_t i = 0; i < n.second.size(); i += TX_MAX_NAMES)
      {
        NOTIFY_TRANSACTION_NAMES::request request = AUTO_VAL_INIT(request);
        request.names.assign(n.second.begin() + i, n.second.begin() + std::min<size_t>(n.second.size(), i + TX_MAX_NAMES));
        send_to_peer<NOTIFY_TRANSACTION_NAMES>(n.first, request);
      }
    }
    for (const boost::uuids::uuid& id: useless)
      m_p2p->for_connection(id, [this](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
      {
        LOG_PRINT_CCONTEXT_L1("The peer names transactions and does not send most of them, dropping connection");
        drop_connection(context, false, false);
        return true;
      });
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::ask_for_transactions(const wanted_txs::requests& requests)
  {
    for (const auto& r: requests)
    {
      for (size_t i = 0; i < r.second.size(); i += TX_MAX_NAMES)
      {
        NOTIFY_REQUEST_TRANSACTIONS::request request = AUTO_VAL_INIT(request);
        request.names.assign(r.second.begin() + i, r.second.begin() + std::min<size_t>(r.second.size(), i + TX_MAX_NAMES));
        MCINFO("net.p2p.msg", "-->>NOTIFY_REQUEST_TRANSACTIONS: " << request.names.size() << " txes from connection " << r.first);
        send_to_peer<NOTIFY_REQUEST_TRANSACTIONS>(r.first, request);
      }
    }
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::no_transactions_wanted(const std::vector<crypto::hash>& ids)
  {
    const uint64_t now = epee::misc_utils::get_tick_count();
    const boost::unique_lock<boost::mutex> lock{m_wanted_txs_mutex};
    for (const crypto::hash& id: ids)
      m_wanted_txs.done(get_tx_name(id), now);
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::name_transactions(const std::vector<blobdata>& txs)
  {
    std::vector<crypto::hash> ids;
    for (const blobdata& blob: txs)
    {
      transaction tx;
      crypto::hash id;
      if (parse_unexpanded_tx_from_blob(blob, tx, id))
        ids.push_back(id);
      else
        MERROR("A transaction that is to be passed on cannot be read");
    }
    no_transactions_wanted(ids);
    const boost::unique_lock<boost::mutex> lock{m_wanted_txs_mutex};
    for (const crypto::hash& id: ids)
      m_new_tx_names.push_back(get_tx_name(id));
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_notify_transaction_names(int command, NOTIFY_TRANSACTION_NAMES::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_TRANSACTION_NAMES (" << arg.names.size() << " txes)");
    if (context.m_state != cryptonote_connection_context::state_normal || context.m_remote_address.get_zone() != epee::net_utils::zone::public_)
      return 1;
    if (arg.names.size() > TX_MAX_NAMES)
    {
      LOG_ERROR_CCONTEXT("Too many names of transactions in one message, dropping connection");
      drop_connection(context, true, false);
      return 1;
    }
    if (!is_synchronized() || m_no_sync)
    {
      LOG_DEBUG_CC(context, "Received names of transactions while syncing, ignored");
      return 1;
    }
    uint64_t now = epee::misc_utils::get_tick_count();
    if (now - context.m_tx_names_since >= 60 * 1000)
    {
      context.m_tx_names_since = now;
      context.m_tx_names = 0;
    }
    context.m_tx_names += arg.names.size();
    if (context.m_tx_names > TX_MAX_NAMES_PER_MINUTE)
    {
      LOG_DEBUG_CC(context, "The peer names too many transactions, ignored");
      return 1;
    }

    std::vector<uint64_t> unknown;
    {
      const boost::unique_lock<boost::mutex> lock{m_wanted_txs_mutex};
      for (const uint64_t name: arg.names)
      {
        const bool is_new = m_wanted_txs.is_new(name);
        if (!m_wanted_txs.named(context.m_connection_id, name, now))
          break;      // (of a peer that names more than there can be the rest does not count)
        if (is_new)
          unknown.push_back(name);
      }
    }
    std::vector<uint64_t> here;
    for (const uint64_t name: unknown)
      if (!m_core.find_transactions(name).empty())
        here.push_back(name);
    wanted_txs::requests requests;
    {
      const boost::unique_lock<boost::mutex> lock{m_wanted_txs_mutex};
      now = epee::misc_utils::get_tick_count();
      for (const uint64_t name: here)
        m_wanted_txs.done(name, now);
      requests = m_wanted_txs.due(now);
    }
    ask_for_transactions(requests);
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_request_transactions(int command, NOTIFY_REQUEST_TRANSACTIONS::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_REQUEST_TRANSACTIONS (" << arg.names.size() << " txes)");
    if (context.m_state == cryptonote_connection_context::state_before_handshake || context.m_remote_address.get_zone() != epee::net_utils::zone::public_ || arg.names.size() > TX_MAX_NAMES)
    {
      LOG_ERROR_CCONTEXT("Requested transactions before handshake, over a hidden network, or too many, dropping connection");
      drop_connection(context, false, false);
      return 1;
    }
    std::sort(arg.names.begin(), arg.names.end());
    arg.names.erase(std::unique(arg.names.begin(), arg.names.end()), arg.names.end());

    std::vector<blobdata> txs;
    size_t size = 0;
    const auto send = [&]()
    {
      if (txs.empty())
        return;
      MLOG_P2P_MESSAGE("-->>NOTIFY_NEW_TRANSACTIONS: txs.size()=" << txs.size());
      m_p2p->invoke_notify_to_peer(NOTIFY_NEW_TRANSACTIONS::ID, levin::make_tx_message(std::move(txs), m_core.pad_transactions()), context);
      txs.clear();
      size = 0;
    };
    for (const uint64_t name: arg.names)
    {
      for (const crypto::hash& id: m_core.find_transactions(name))
      {
        // (those on the chain are not in the pool)
        blobdata tx;
        if (!m_core.get_pool_transaction(id, tx))
          continue;
        size += tx.size();
        txs.push_back(std::move(tx));
        if (size >= TX_ANSWER_SIZE)
          send();
      }
    }
    send();
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::ask_for_blocks_at_once(const boost::uuids::uuid& peer, bool at_once)
  {
    MCINFO("net.p2p.msg", "-->>NOTIFY_BLOCKS_AT_ONCE: " << at_once << " to connection " << peer);
    NOTIFY_BLOCKS_AT_ONCE::request request = AUTO_VAL_INIT(request);
    request.at_once = at_once;
    send_to_peer<NOTIFY_BLOCKS_AT_ONCE>(peer, request);
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::prefer_as_block_sender(const cryptonote_connection_context& context)
  {
    if (context.m_pos_apart || context.m_remote_address.get_zone() != epee::net_utils::zone::public_)
      return;
    boost::optional<boost::uuids::uuid> replaced;
    {
      const boost::unique_lock<boost::mutex> lock{m_wanted_blocks_mutex};
      if (std::find(m_block_senders.begin(), m_block_senders.end(), context.m_connection_id) != m_block_senders.end())
        return;
      if (m_block_senders.size() >= BLOCK_SENDERS)
      {
        const auto place = m_block_senders.begin() + crypto::rand_idx(m_block_senders.size());
        replaced = *place;
        m_block_senders.erase(place);
      }
      m_block_senders.push_back(context.m_connection_id);
    }
    if (replaced)
      ask_for_blocks_at_once(*replaced, false);
    ask_for_blocks_at_once(context.m_connection_id, true);
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::no_block_wanted(const crypto::hash& id)
  {
    const boost::unique_lock<boost::mutex> lock{m_wanted_blocks_mutex};
    m_wanted_blocks.done(id, epee::misc_utils::get_tick_count());
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_notify_new_block_name(int command, NOTIFY_NEW_BLOCK_NAME::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_NEW_BLOCK_NAME " << arg.id);
    if (context.m_state != cryptonote_connection_context::state_normal || context.m_remote_address.get_zone() != epee::net_utils::zone::public_)
      return 1;
    if (!is_synchronized() || m_no_sync)
    {
      LOG_DEBUG_CC(context, "Received the name of a new block while syncing, ignored");
      return 1;
    }
    bool is_new = false;
    {
      const boost::unique_lock<boost::mutex> lock{m_wanted_blocks_mutex};
      is_new = m_wanted_blocks.is_new(arg.id);
    }
    // (that can take a while, if blocks are added now)
    const bool here = is_new && m_core.have_block(arg.id);
    const uint64_t now = epee::misc_utils::get_tick_count();
    const boost::unique_lock<boost::mutex> lock{m_wanted_blocks_mutex};
    if (here)
      m_wanted_blocks.done(arg.id, now);
    if (!m_wanted_blocks.named(context.m_connection_id, arg.id, now))
      LOG_DEBUG_CC(context, "The peer has named too many blocks that are not here, block " << arg.id << " is ignored");
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_notify_blocks_at_once(int command, NOTIFY_BLOCKS_AT_ONCE::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_BLOCKS_AT_ONCE: " << arg.at_once);
    context.m_blocks_at_once = arg.at_once;
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::kick_idle_peers()
  {
    MTRACE("Checking for idle peers...");
    std::vector<boost::uuids::uuid> kick_connections;
    m_p2p->for_each_connection([&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
    {
      if (context.m_state == cryptonote_connection_context::state_synchronizing && context.m_last_request_time != boost::date_time::not_a_date_time)
      {
        const boost::posix_time::ptime now = boost::posix_time::microsec_clock::universal_time();
        const boost::posix_time::time_duration dt = now - context.m_last_request_time;
        const auto ms = dt.total_microseconds();
        if (ms > IDLE_PEER_KICK_TIME || (context.m_expect_response && ms > NON_RESPONSIVE_PEER_KICK_TIME))
        {
          // the context belongs to the connection's thread: flag it and let on_callback act
          context.m_idle_peer_notification = true;
          LOG_PRINT_CCONTEXT_L2("requesting callback");
          ++context.m_callback_request_count;
          m_p2p->request_callback(context);
        }
      }
      else if (context.m_state == cryptonote_connection_context::state_before_handshake)
      {
        // peers that never complete a handshake are dropped (time since the connection started)
        if (time(NULL) - context.m_started > PASSIVE_PEER_KICK_TIME / 1000000)
        {
          MINFO(context << " kicking passive peer");
          kick_connections.push_back(context.m_connection_id);
        }
      }
      return true;
    });
    for (const boost::uuids::uuid &conn_id: kick_connections)
    {
      m_p2p->for_connection(conn_id, [this](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags) {
        drop_connection(context, false, false);
        return true;
      });
    }
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::update_sync_search()
  {
    const uint64_t target = m_core.get_target_blockchain_height();
    const uint64_t height = m_core.get_current_blockchain_height();
    if (target > height) // if we're not synced yet, don't do it
      return true;

    MTRACE("Checking for outgoing syncing peers...");
    std::unordered_map<epee::net_utils::zone, unsigned> n_syncing, n_synced;
    std::unordered_map<epee::net_utils::zone, boost::uuids::uuid> last_synced_peer_id;
    std::vector<epee::net_utils::zone> zones;
    m_p2p->for_each_connection([&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
    {
      if (!peer_id || context.m_is_income) // only consider connected outgoing peers
        return true;

      const epee::net_utils::zone zone = context.m_remote_address.get_zone();
      if (n_syncing.find(zone) == n_syncing.end())
      {
        n_syncing[zone] = 0;
        n_synced[zone] = 0;
        last_synced_peer_id[zone] = boost::uuids::nil_uuid();
        zones.push_back(zone);
      }

      if (context.m_state == cryptonote_connection_context::state_synchronizing)
        ++n_syncing[zone];
      if (context.m_state == cryptonote_connection_context::state_normal)
      {
        ++n_synced[zone];
        if (!context.m_anchor)
          last_synced_peer_id[zone] = context.m_connection_id;
      }
      return true;
    });

    for (const auto& zone : zones)
    {
      const unsigned int max_out_peers = get_max_out_peers(zone);
      MTRACE("[" << epee::net_utils::zone_to_string(zone) << "] " << n_syncing[zone] << " syncing, " << n_synced[zone] << " synced, " << max_out_peers << " max out peers");

      // if we're at max out peers, and not enough are syncing, drop the last sync'd non-anchor
      if (n_synced[zone] + n_syncing[zone] >= max_out_peers && n_syncing[zone] < P2P_DEFAULT_SYNC_SEARCH_CONNECTIONS_COUNT && last_synced_peer_id[zone] != boost::uuids::nil_uuid())
      {
        if (!m_p2p->for_connection(last_synced_peer_id[zone], [&](cryptonote_connection_context& ctx, nodetool::peerid_type peer_id, uint32_t f)->bool{
          MINFO(ctx << "dropping synced peer, " << n_syncing[zone] << " syncing, " << n_synced[zone] << " synced, " << max_out_peers << " max out peers");
          drop_connection(ctx, false, false);
          return true;
        }))
          MDEBUG("Failed to find peer we wanted to drop");
      }
    }

    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  typename t_cryptonote_protocol_handler<t_core>::block_needs t_cryptonote_protocol_handler<t_core>::get_block_needs() const
  {
    block_needs needs;
    needs.vouched_height = m_core.get_vouched_height();
    needs.pruning_seed = m_core.get_pruning_seed();
    needs.without_proofs_to = m_without_proofs_to;
    const uint64_t height = std::max<uint64_t>(m_core.get_target_blockchain_height(), m_core.get_current_blockchain_height());
    const uint64_t tip_blocks = tools::get_pruning_tip_blocks();
    needs.newest_height = height > tip_blocks ? height - tip_blocks : 0;
    return needs;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  uint32_t t_cryptonote_protocol_handler<t_core>::block_needs::get_lack(const cryptonote_connection_context& context, uint64_t height) const
  {
    if (context.m_pos_height == 0 || height < context.m_pos_height)
      return cryptonote_connection_context::lacks_nothing;
    if (signatures(height) && height < context.m_signatures_height)
      return cryptonote_connection_context::lacks_signatures;
    if (proofs(height) && height < context.m_proofs_height && (!context.m_pruning_seed || !tools::has_unpruned_block(height, CRYPTONOTE_MAX_BLOCK_NUMBER, context.m_pruning_seed)))
      return cryptonote_connection_context::lacks_proofs;
    return cryptonote_connection_context::lacks_nothing;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::somebody_has(uint64_t height, const block_needs& needs, const boost::uuids::uuid& except) const
  {
    bool found = false;
    m_p2p->for_each_connection([&](const cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
    {
      found = (context.m_state == cryptonote_connection_context::state_synchronizing || context.m_state == cryptonote_connection_context::state_standby)
          && context.m_connection_id != except && context.m_remote_address.get_zone() == epee::net_utils::zone::public_
          && height < context.m_remote_blockchain_height && !needs.get_lack(context, height);
      return !found;
    });
    return found;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  uint32_t t_cryptonote_protocol_handler<t_core>::get_next_needed_pruning_stripe() const
  {
    if (m_synchronized)
      return 0;
    const block_needs needs = get_block_needs();
    uint64_t height = m_block_queue.get_next_needed_height(m_core.get_current_blockchain_height());
    // that of the next block, or if there are peers with it that of the blocks after it
    for (int i = 0; i < 2; ++i)
    {
      // (the trusted block vouches for these, and this node keeps those of its own stripe only)
      if (height <= needs.vouched_height && needs.pruning_seed)
        height = std::min(tools::get_next_unpruned_block_height(height, CRYPTONOTE_MAX_BLOCK_NUMBER, needs.pruning_seed), needs.vouched_height + 1);
      if (height >= needs.newest_height)
        return 0;
      unsigned int peers = 0;
      m_p2p->for_each_connection([&](const cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
      {
        if (context.m_state >= cryptonote_connection_context::state_synchronizing && context.m_remote_address.get_zone() == epee::net_utils::zone::public_
            && height < context.m_remote_blockchain_height && !needs.get_lack(context, height))
          ++peers;
        return true;
      });
      const uint32_t stripe = tools::get_pruning_stripe(height, CRYPTONOTE_MAX_BLOCK_NUMBER, CRYPTONOTE_PRUNING_LOG_STRIPES);
      if (peers < 2)
        return stripe;
      height = tools::get_next_pruned_block_height(height, CRYPTONOTE_MAX_BLOCK_NUMBER, tools::make_pruning_seed(stripe, CRYPTONOTE_PRUNING_LOG_STRIPES));
    }
    return 0;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::look_for_help()
  {
    const uint64_t now = epee::misc_utils::get_tick_count(), height = m_core.get_current_blockchain_height();
    unsigned int n_out = 0;
    bool any = false, helpful = false;
    uint32_t lacks = 0;
    boost::uuids::uuid useless = boost::uuids::nil_uuid();
    time_t useless_since = 0;
    m_p2p->for_each_connection([&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
    {
      if (context.m_remote_address.get_zone() != epee::net_utils::zone::public_ || context.m_state == cryptonote_connection_context::state_before_handshake)
        return true;
      any = true;
      if (!context.m_is_income)
        ++n_out;
      if (context.m_state == cryptonote_connection_context::state_normal)
        return true;
      const uint32_t lack = context.m_lacks;
      if (!lack)
        helpful = true;
      lacks |= lack;
      if (lack && !context.m_is_income && (useless.is_nil() || context.m_started < useless_since))
      {
        useless = context.m_connection_id;
        useless_since = context.m_started;
      }
      return true;
    });
    const bool wants_history = m_core.wants_history_proof();
    if (height != m_no_help_height || !any || (!wants_history && (helpful || !lacks)))
    {
      m_no_help_height = height;
      m_no_help_since = now;
      return true;
    }
    if (now - m_no_help_since < NO_HELP_TIME)
      return true;

    const block_needs needs = get_block_needs();
    const uint64_t next = m_block_queue.get_next_needed_height(height);
    if (!wants_history && !(lacks & cryptonote_connection_context::lacks_signatures) && needs.pruning_seed && next <= needs.vouched_height)
    {
      // The blocks are in the stripe that this node keeps (or among the newest ones), and the trusted block vouches for
      // them: they can be taken without the proofs. What nobody has any more must not keep this node from the rest.
      const uint64_t end = std::min(needs.vouched_height + 1, next >= needs.newest_height ? needs.vouched_height + 1
          : std::max(next + 1, tools::get_next_pruned_block_height(next, CRYPTONOTE_MAX_BLOCK_NUMBER, needs.pruning_seed)));
      MGINFO_YELLOW("No connected node has the signatures and proofs in the payments of the blocks " << next << " to " << (end - 1) << ", which this node is to keep. It takes the blocks without them");
      m_without_proofs_to = end;
      m_no_help_since = now;
      return true;
    }
    if (!m_no_help_told || now - m_no_help_told >= NO_HELP_TELL_INTERVAL)
    {
      m_no_help_told = now;
      if (wants_history)
        MGINFO_YELLOW("No connected node has shown yet what the trusted block " << m_core.get_trusted_block() << " stands on. A node can do that when it has the block on its chain and the block is final there");
      else if (lacks & cryptonote_connection_context::lacks_signatures)
        MGINFO_YELLOW("The next blocks, from height " << next << " on, are so old that no connected node has their signatures any more, and without them this node cannot tell whether they are the right ones. "
            "Start it with --trusted-block and the id of a block that has become final not long ago, from a source that you trust");
      else if (next > needs.vouched_height)
        MGINFO_YELLOW("No connected node has the signatures and proofs in the payments of all of the next blocks, from height " << next << " on, and without them this node cannot check the payments. "
            "It waits for one that does. (Or start it with --trusted-block and the id of a block that has become final within the last day, from a source that you trust)");
      else
        MGINFO_YELLOW("This node is to keep the signatures and proofs of all payments, and no connected node has those of the next blocks, from height " << next << " on. It waits for one that does");
    }
    // room for others
    if (!useless.is_nil() && n_out >= get_max_out_peers(epee::net_utils::zone::public_))
    {
      m_no_help_since = now;
      m_p2p->for_connection(useless, [this](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
      {
        MINFO(context << "closing a connection to a node that does not have what this one needs of the next blocks, to find others");
        drop_connection(context, false, false);
        return true;
      });
    }
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::check_standby_peers()
  {
    // A connection that has nothing to do can be called as well. (But a chain is never fetched over a hidden network)
    const auto is_free = [](const cryptonote_connection_context& context)
    {
      return context.m_state == cryptonote_connection_context::state_normal && context.m_callback_request_count == 0
          && context.m_remote_address.get_zone() == epee::net_utils::zone::public_;
    };
    const bool pauses = queue_pauses();
    bool any = false, fetches = false;
    m_p2p->for_each_connection([&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
    {
      // (One after the other of those that have announced a block meanwhile: the first one is likely to bring it, and
      // what the others send counts while they are not asked for anything)
      const bool fetch = !pauses && !fetches && context.m_fetch_later && is_free(context);
      if (context.m_state == cryptonote_connection_context::state_standby || fetch)
      {
        any = true;
        fetches |= fetch;
        LOG_PRINT_CCONTEXT_L2("requesting callback");
        ++context.m_callback_request_count;
        m_p2p->request_callback(context);
      }
      return true;
    });
    if (any || pauses)
      return true;

    // Blocks can be left in the queue: their peer was done when it had brought them, but their parent
    // was not here yet, or the database could not write them. And the thread that has added the parent
    // has found a bad block after it and has left, or nobody sends the parent any more. One of the
    // connections that are done has to come back for them, if possible the one that has brought them.
    boost::uuids::uuid came_from = boost::uuids::nil_uuid(), called = boost::uuids::nil_uuid();
    if (!next_blocks_need_a_thread(came_from))
      return true;
    m_p2p->for_each_connection([&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
    {
      if (is_free(context) && (called.is_nil() || context.m_connection_id == came_from))
        called = context.m_connection_id;
      return true;
    });
    m_p2p->for_connection(called, [&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
    {
      LOG_PRINT_CCONTEXT_L2("requesting callback, blocks wait in the queue");
      ++context.m_callback_request_count;
      m_p2p->request_callback(context);
      return true;
    });
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_request_chain(int command, NOTIFY_REQUEST_CHAIN::request& arg, cryptonote_connection_context& context)
  {
    if (context.m_state == cryptonote_connection_context::state_before_handshake)
    {
      LOG_ERROR_CCONTEXT("Requested chain before handshake, dropping connection");
      drop_connection(context, false, false);
      return 1;
    }
    MLOG_P2P_MESSAGE("Received NOTIFY_REQUEST_CHAIN (" << arg.block_ids.size() << " blocks");
    NOTIFY_RESPONSE_CHAIN_ENTRY::request r;
    if(!m_core.find_blockchain_supplement(arg.block_ids, r))
    {
      LOG_ERROR_CCONTEXT("Failed to handle NOTIFY_REQUEST_CHAIN.");
      return 1;
    }
    if (r.m_block_ids.size() >= 2)
    {
      cryptonote::block b;
      if (!m_core.get_block_by_hash(r.m_block_ids[1], b))
      {
        LOG_ERROR_CCONTEXT("Failed to handle NOTIFY_REQUEST_CHAIN: first block not found");
        return 1;
      }
      r.first_block = cryptonote::block_to_blob(b);
    }
    LOG_PRINT_CCONTEXT_L2("-->>NOTIFY_RESPONSE_CHAIN_ENTRY: m_start_height=" << r.start_height << ", m_total_height=" << r.total_height << ", m_block_ids.size()=" << r.m_block_ids.size());
    post_notify<NOTIFY_RESPONSE_CHAIN_ENTRY>(r, context);
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_request_history_proof(int command, NOTIFY_REQUEST_HISTORY_PROOF::request& arg, cryptonote_connection_context& context)
  {
    if (context.m_state == cryptonote_connection_context::state_before_handshake)
    {
      LOG_ERROR_CCONTEXT("Requested a block's history before handshake, dropping connection");
      drop_connection(context, false, false);
      return 1;
    }
    MLOG_P2P_MESSAGE("Received NOTIFY_REQUEST_HISTORY_PROOF (" << arg.block << ")");
    const uint64_t now = epee::misc_utils::get_tick_count();
    if (context.m_history_proof_sent && now - context.m_history_proof_sent < HISTORY_PROOF_INTERVAL)
    {
      LOG_ERROR_CCONTEXT("Requested a block's history too often, dropping connection");
      drop_connection(context, false, false);
      return 1;
    }
    context.m_history_proof_sent = now;
    NOTIFY_RESPONSE_HISTORY_PROOF::request r;
    if (!m_core.get_history_proof(arg.block, r.proof))
      r.proof = history_proof();
    LOG_PRINT_CCONTEXT_L2("-->>NOTIFY_RESPONSE_HISTORY_PROOF: blocks.size()=" << r.proof.blocks.size() << ", groups.size()=" << r.proof.groups.size());
    post_notify<NOTIFY_RESPONSE_HISTORY_PROOF>(r, context);
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_response_history_proof(int command, NOTIFY_RESPONSE_HISTORY_PROOF::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_RESPONSE_HISTORY_PROOF (" << arg.proof.blocks.size() << " blocks)");
    if (context.m_expect_response != NOTIFY_RESPONSE_HISTORY_PROOF::ID)
    {
      LOG_ERROR_CCONTEXT("Got NOTIFY_RESPONSE_HISTORY_PROOF out of the blue, dropping connection");
      drop_connection(context, true, false);
      return 1;
    }
    context.m_expect_response = 0;
    context.m_last_request_time = boost::date_time::not_a_date_time;
    std::string err;
    // (another peer can have shown it meanwhile)
    if (m_core.wants_history_proof() && arg.proof.blocks.empty())
    {
      // It does not have the trusted block, or the block is not final there yet. It is asked again after it has told its height again.
      LOG_PRINT_CCONTEXT_L1("The peer cannot show what the trusted block stands on");
      context.set_state_normal();
      return 1;
    }
    if (m_core.wants_history_proof() && !m_core.take_history_proof(arg.proof, err) && m_core.wants_history_proof())
    {
      LOG_ERROR_CCONTEXT("What the peer has shown of the trusted block's history does not hold: " << err << ", dropping connection");
      drop_connection_with_score(context, 5, false);
      return 1;
    }
    send_initial_chain_request(context);
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::should_download_next_span(cryptonote_connection_context& context) const
  {
    const auto cannot_serve = [this, &context](uint64_t height)
    {
      if (!get_block_needs().get_lack(context, height))
        return false;
      MDEBUG(context << " we should not download it as this peer does not have it");
      return true;
    };
    std::vector<crypto::hash> hashes;
    boost::uuids::uuid span_connection_id;
    boost::posix_time::ptime request_time;
    std::pair<uint64_t, uint64_t> span;

    span = m_block_queue.get_start_gap_span();
    if (span.second > 0)
    {
      if (cannot_serve(span.first))
        return false;
      MDEBUG(context << " we should download it as there is a gap");
      return true;
    }

    // if the next span is not scheduled (or there is none)
    span = m_block_queue.get_next_span_if_scheduled(hashes, span_connection_id, request_time);
    if (span.second == 0)
    {
      // we might be in a weird case where there is a filled next span,
      // but it starts higher than the current height
      uint64_t height;
      std::vector<cryptonote::block_complete_entry> bcel;
      epee::net_utils::network_address span_origin;
      if (!m_block_queue.get_next_span(height, bcel, span_connection_id, span_origin, true))
        return false;
      if (height > m_core.get_current_blockchain_height())
      {
        if (cannot_serve(m_core.get_current_blockchain_height()))
          return false;
        MDEBUG(context << " we should download it as the next block isn't scheduled");
        return true;
      }
      return false;
    }
    // if it was scheduled by this particular peer
    if (span_connection_id == context.m_connection_id || cannot_serve(span.first))
      return false;

    float span_speed = m_block_queue.get_speed(span_connection_id);
    float speed = m_block_queue.get_speed(context.m_connection_id);
    MDEBUG(context << " next span is scheduled for " << span_connection_id << ", speed " << span_speed << ", ours " << speed);

    // we try for that span too if:
    //  - we're substantially faster, or:
    //  - we're the fastest and the other one isn't (avoids a peer being waaaay slow but yet unmeasured)
    //  - the other one asked at least 5 seconds ago
    if (span_speed < .25 && speed > .75f)
    {
      MDEBUG(context << " we should download it as we're substantially faster");
      return true;
    }
    if (speed == 1.0f && span_speed != 1.0f)
    {
      MDEBUG(context << " we should download it as we're the fastest peer");
      return true;
    }
    const boost::posix_time::ptime now = boost::posix_time::microsec_clock::universal_time();
    if ((now - request_time).total_microseconds() > REQUEST_NEXT_SCHEDULED_SPAN_THRESHOLD)
    {
      MDEBUG(context << " we should download it as this span was requested long ago");
      return true;
    }
    return false;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::send_initial_chain_request(cryptonote_connection_context& context)
  {
    context.m_needed_objects.clear();
    context.m_last_known_hash = crypto::null_hash;
    NOTIFY_REQUEST_CHAIN::request request = {};
    m_core.get_short_chain_history(request.block_ids, context.m_expect_height);
    send_chain_request(context, request);
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::send_chain_request(cryptonote_connection_context& context, NOTIFY_REQUEST_CHAIN::request& request)
  {
    handler_request_blocks_history(request.block_ids);
    context.m_last_request_time = boost::posix_time::microsec_clock::universal_time();
    context.m_last_request_timeout = boost::date_time::not_a_date_time;
    if (m_core.wants_history_proof())
    {
      // First somebody has to show what the trusted block stands on.
      const uint64_t now = epee::misc_utils::get_tick_count();
      if (context.m_history_proof_asked && now - context.m_history_proof_asked < HISTORY_PROOF_INTERVAL + 5000)
      {
        // (this one could not a moment ago, and it does not take the question again so soon)
        context.m_last_request_time = boost::date_time::not_a_date_time;
        context.set_state_normal();
        return;
      }
      context.m_history_proof_asked = now;
      NOTIFY_REQUEST_HISTORY_PROOF::request proof_request;
      proof_request.block = m_core.get_trusted_block();
      context.m_expect_response = NOTIFY_RESPONSE_HISTORY_PROOF::ID;
      LOG_PRINT_CCONTEXT_L1("-->>NOTIFY_REQUEST_HISTORY_PROOF: " << proof_request.block);
      post_notify<NOTIFY_REQUEST_HISTORY_PROOF>(proof_request, context);
      return;
    }
    context.m_expect_response = NOTIFY_RESPONSE_CHAIN_ENTRY::ID;
    LOG_PRINT_CCONTEXT_L1("-->>NOTIFY_REQUEST_CHAIN: m_block_ids.size()=" << request.block_ids.size());
    post_notify<NOTIFY_REQUEST_CHAIN>(request, context);
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::request_missing_objects(cryptonote_connection_context& context, bool check_having_blocks, bool force_next_span)
  {
    // flush stale spans
    std::set<boost::uuids::uuid> live_connections;
    m_p2p->for_each_connection([&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool{
      live_connections.insert(context.m_connection_id);
      return true;
    });
    m_block_queue.flush_stale_spans(live_connections);

    // In what form a block is asked for, or -1 if the peer does not have what this node needs of it.
    const block_needs needs = get_block_needs();
    const auto form = [&context, &needs](uint64_t height) {
      return needs.get_lack(context, height) ? -1 : (needs.signatures(height) ? 1 : 0) + (needs.proofs(height) ? 2 : 0);
    };
    {
      const uint64_t next_height = m_block_queue.get_next_needed_height(m_core.get_current_blockchain_height());
      context.m_lacks = next_height < context.m_remote_blockchain_height ? needs.get_lack(context, next_height) : 0;
    }

    enum class span_match { matches, missing_history, different_chain };
    const auto match_span = [&context](uint64_t start_height, const std::vector<crypto::hash>& hashes) {
      // Object validation also needs the predecessor of the first requested block.
      if (start_height == 0 || hashes.empty() || !context.get_expected_hash(start_height - 1)
          || !context.get_expected_hash(start_height + hashes.size() - 1))
        return span_match::missing_history;
      for (size_t i = 0; i < hashes.size(); ++i)
        if (context.get_expected_hash(start_height + i) != hashes[i])
          return span_match::different_chain;
      return span_match::matches;
    };

    const auto request_chain = [this, &context](bool refresh, bool from_current_chain) {
      if (refresh)
      {
        // Refresh history from the committed chain.
        context.m_needed_objects.clear();
        context.m_last_known_hash = crypto::null_hash;
      }

      // Continue from this peer's last known block, which may still be queued.
      // One in our main chain is already covered by the chain history.
      int where;
      const bool in_main_chain = context.m_last_known_hash != crypto::null_hash && m_core.have_block(context.m_last_known_hash, &where) && where == HAVE_BLOCK_MAIN_CHAIN;
      // (Under the validators' proof of stake that is not enough. The steps of the history get larger and larger. If the
      // chains have split long ago, all blocks that the peer may name in one answer can be older than the split. So the
      // history names the last one of them as well, and the peer goes on from there.)
      const bool name_it = in_main_chain && !from_current_chain && m_core.pos_may_have_started();
      NOTIFY_REQUEST_CHAIN::request r = {};
      m_core.get_short_chain_history(r.block_ids, context.m_expect_height, name_it ? context.m_last_known_hash : crypto::null_hash);
      CHECK_AND_ASSERT_MES(!r.block_ids.empty(), false, "Short chain history is empty");
      if (in_main_chain)
        context.m_last_known_hash = crypto::null_hash;
      if (!from_current_chain && context.m_last_known_hash != crypto::null_hash && r.block_ids.front() != context.m_last_known_hash)
      {
        context.m_expect_height = std::numeric_limits<uint64_t>::max();
        r.block_ids.push_front(context.m_last_known_hash);
      }

      context.m_refresh_for_next_span = refresh;
      LOG_PRINT_CCONTEXT_L1("requesting chain, start_from_current_chain " << from_current_chain);
      send_chain_request(context, r);
      return true;
    };

    // a span scheduled for another peer can be asked from this one only if this peer's chain entry has it
    // (and the block before it): its blocks are checked against that chain entry when they arrive
    enum class borrow_result { request, wait, refresh };
    const auto check_borrowed_span = [&context, &match_span, &form](const std::pair<uint64_t, uint64_t> &span, const std::vector<crypto::hash> &hashes) {
      const auto match = match_span(span.first, hashes);
      if (match == span_match::missing_history)
      {
        if (context.m_remote_blockchain_height < span.first + span.second)
        {
          MDEBUG(context << "Peer cannot serve the full span " << span.first << " - "
              << (span.first + span.second - 1) << ", going to standby");
          context.m_state = cryptonote_connection_context::state_standby;
          return borrow_result::wait;
        }
        MDEBUG(context << "Missing peer history for span " << span.first << " - " << (span.first + span.second - 1) << ", refreshing chain");
        return borrow_result::refresh;
      }
      if (match == span_match::different_chain)
      {
        MDEBUG(context << "Span " << span.first << " - " << (span.first + span.second - 1) << " does not match peer history, going to standby");
        context.m_state = cryptonote_connection_context::state_standby;
        return borrow_result::wait;
      }
      for (uint64_t height = span.first; height < span.first + span.second; ++height)
      {
        if (form(height) < 0)
        {
          MDEBUG(context << "Peer does not have what is needed of the span " << span.first << " - " << (span.first + span.second - 1) << ", going to standby");
          context.m_state = cryptonote_connection_context::state_standby;
          return borrow_result::wait;
        }
      }
      return borrow_result::request;
    };

    // a span this peer reserved but did not deliver, as after an idle kick
    const auto holds_span = [this, &context]() {
      bool holds = false;
      m_block_queue.foreach([&context, &holds](const block_queue::span &s) {
        holds = s.connection_id == context.m_connection_id && s.blocks.empty();
        return !holds;
      });
      return holds;
    };

    // other connections may have queued or added this peer's whole chain entry
    const auto chain_entry_known = [this, &context, &holds_span]() {
      const uint64_t first_height = context.m_expected_heights_start;
      const uint64_t last_height = context.m_last_response_height;
      const auto known_at_height = [this](const crypto::hash &hash, uint64_t height) {
        return m_block_queue.have_height(hash) == height || m_core.get_block_id_by_height(height) == hash;
      };
      // a full entry from where we asked (see handle_response_chain_entry), with both ends at the given heights
      return context.m_chain_entry_from_requested_hash
        && !context.m_expected_heights.empty()
        && known_at_height(context.m_expected_heights.front(), first_height)
        && known_at_height(context.m_last_known_hash, last_height)
        && !holds_span();
    };

    // if we don't need to get next span, and the block queue is full enough, wait a bit
    bool start_from_current_chain = false;
    if (!force_next_span)
    {
      do
      {
        // Enforce synchronization when checking the span queue. This is a simple solution to prevent unexpected races
        // when checking the span queue. It's not ideal and doesn't fully solve all possible races.
        // This section largely needs to be reworked.
        // Warning: make sure to unlock this to avoid deadlocks if necessary
        // If any of the functions below acquire the txpool lock (m_transactions_lock) or m_incoming_tx_lock, we can
        // deadlock, since m_core.prepare_handle_incoming_blocks acquires both and does not release until
        // m_core.cleanup_handle_incoming_blocks. The blockchain lock is left out too (have_block takes it).
        boost::unique_lock<boost::mutex> check_span_lock{m_check_span_queue_mutex};

        size_t nblocks = m_block_queue.get_num_filled_spans();
        size_t size = m_block_queue.get_data_size();
        if (nblocks < BLOCK_QUEUE_NBLOCKS_THRESHOLD || size < BLOCK_QUEUE_SIZE_THRESHOLD)
        {
          if (context.m_state != cryptonote_connection_context::state_standby)
          {
            LOG_DEBUG_CC(context, "Block queue is " << nblocks << " and " << size << ", resuming");
          }
          break;
        }

        // this one triggers if all threads are in standby, which should not happen,
        // but happened at least once, so we unblock at least one thread if so
        // (Not if the next blocks are some that this peer does not have what is needed of. What comes after them would only
        // fill the memory. In standby the thread adds the blocks that are here, and another peer brings the next ones.)
        const boost::unique_lock<boost::mutex> sync{m_sync_lock, boost::try_to_lock};
        if (sync.owns_lock() && form(m_block_queue.get_next_needed_height(m_core.get_current_blockchain_height())) >= 0)
        {
          LOG_DEBUG_CC(context, "No other thread is adding blocks, resuming");
          break;
        }

        if (should_download_next_span(context))
        {
          MDEBUG(context << " we should try for that next span too, we think we could get it faster, resuming");
          force_next_span = true;
          break;
        }

        if (context.m_state != cryptonote_connection_context::state_standby)
        {
          LOG_DEBUG_CC(context, "Block queue is " << nblocks << " and " << size << ", pausing");
          context.m_state = cryptonote_connection_context::state_standby;
        }

        // this needs doing after we went to standby, so the callback knows what to do
        bool filled;
        if (m_block_queue.has_next_span(context.m_connection_id, filled) && !filled)
        {
          MDEBUG(context << " we have the next span, and it is scheduled, resuming");
          ++context.m_callback_request_count;
          check_span_lock.unlock();
          m_p2p->request_callback(context);
          return true;
        }

        return true;
      } while(0);
      context.m_state = cryptonote_connection_context::state_synchronizing;
    }

    MDEBUG(context << " request_missing_objects: check " << check_having_blocks << ", force_next_span " << force_next_span << ", m_needed_objects " << context.m_needed_objects.size() << " lrh " << context.m_last_response_height << ", chain " << m_core.get_current_blockchain_height());
    if(context.m_needed_objects.size() || force_next_span)
    {
      //we know objects that we need, request this objects
      NOTIFY_REQUEST_GET_OBJECTS::request req;
      bool is_next = false;
      size_t count = 0;
      const size_t count_limit = m_core.get_block_sync_size(m_core.get_current_blockchain_height(), max_average_of_blocksize_in_queue());
      std::pair<uint64_t, uint64_t> span = std::make_pair(0, 0);
      {
        MDEBUG(context << " checking for gap");
        span = m_block_queue.get_start_gap_span();
        if (span.second > 0)
        {
          const uint64_t first_block_height_known = context.m_last_response_height - context.m_needed_objects.size() + 1;
          const uint64_t last_block_height_known = context.m_last_response_height;
          const uint64_t first_block_height_needed = span.first;
          const uint64_t last_block_height_needed = span.first + std::min(span.second, (uint64_t)count_limit) - 1;
          MDEBUG(context << " gap found, span: " << span.first << " - " << span.first + span.second - 1 << " (" << last_block_height_needed << ")");
          MDEBUG(context << " current known hashes from " << first_block_height_known << " to " << last_block_height_known);
          if (first_block_height_needed < first_block_height_known || last_block_height_needed > last_block_height_known
              || first_block_height_needed == 0 || !context.get_expected_hash(first_block_height_needed - 1))
          {
            MDEBUG(context << " we are missing some of the necessary hashes for this gap, requesting chain again");
            context.m_needed_objects.clear();
            context.m_last_response_height = 0;
            start_from_current_chain = true;
            goto skip;
          }
          MDEBUG(context << " we have the hashes for this gap");
        }
      }
      if (force_next_span)
      {
        if (span.second == 0)
        {
          std::vector<crypto::hash> hashes;
          boost::uuids::uuid span_connection_id;
          boost::posix_time::ptime time;
          span = m_block_queue.get_next_span_if_scheduled(hashes, span_connection_id, time);
          if (span.second > 0)
          {
            const borrow_result borrow = check_borrowed_span(span, hashes);
            if (borrow == borrow_result::wait)
              return true;
            if (borrow == borrow_result::refresh)
              return request_chain(true, false);
            is_next = true;
            req.blocks.reserve(hashes.size());
            for (const auto &hash: hashes)
            {
              req.blocks.push_back(hash);
              context.m_requested_objects.insert(hash);
            }
          }
        }
      }
      if (span.second == 0)
      {
        MDEBUG(context << " span size is 0");
        if (context.m_last_response_height + 1 < context.m_needed_objects.size())
        {
          MERROR(context << " ERROR: inconsistent context: lrh " << context.m_last_response_height << ", nos " << context.m_needed_objects.size());
          context.m_needed_objects.clear();
          context.m_last_response_height = 0;
          goto skip;
        }
        // take out blocks we already have
        size_t skip = 0;
        while (skip < context.m_needed_objects.size() && m_core.have_block(context.m_needed_objects[skip]))
        {
          // if we're popping the last hash, record it so we can ask again from that hash,
          // this prevents never being able to progress on peers we get old hash lists from
          if (skip + 1 == context.m_needed_objects.size())
            context.m_last_known_hash = context.m_needed_objects[skip];
          ++skip;
        }
        if (skip > 0)
          context.m_needed_objects = std::vector<crypto::hash>(context.m_needed_objects.begin() + skip, context.m_needed_objects.end());
        if (skip > 0 && context.m_needed_objects.empty() && context.m_num_requested == 0)
        {
          // the peer gave us only hashes we already have, and we did not get anything from it since its last chain entry
          const bool pos = m_core.pos_may_have_started();
          bool has_more, ask_for_it;
          if (pos)
          {
            // Under the validators' proof of stake the heights do not say whether the peer has blocks that are not here:
            // its chain can be longer and have lost, or be shorter and have won. Its chain entry does. It goes up to the
            // peer's top block, unless it is as long as an entry can be. (And the peer can have got a block since then.)
            has_more = context.m_last_response_height + 1 < context.m_remote_blockchain_height;
            ask_for_it = context.m_chain_entry_is_whole;
          }
          else
          {
            const boost::unique_lock<boost::mutex> check_span_lock{m_check_span_queue_mutex};
            has_more = context.m_remote_blockchain_height > m_block_queue.get_next_needed_height(m_core.get_current_blockchain_height());
            ask_for_it = has_more && chain_entry_known();
          }
          if (has_more)
          {
            if (ask_for_it)
            {
              MDEBUG(context << " all hashes up to " << context.m_last_response_height << " are known, asking for the next chain entry");
              return request_chain(false, false);
            }
            MERROR(context << " nothing we can request from this peer, and we did not request anything previously");
            return false;
          }
          MDEBUG(context << " nothing to get from this peer, and it is not ahead of us, all done");
          context.set_state_normal();
          if (pos ? no_peer_ahead() : m_core.get_current_blockchain_height() >= m_core.get_target_blockchain_height())
            on_connection_synchronized();
          return true;
        }

        const uint64_t first_block_height = context.m_last_response_height - context.m_needed_objects.size() + 1;
        // The first of these blocks that nobody has been asked for, if this peer does not have what is needed of it. It can go on
        // with later ones if somebody else has it and is going to bring it.
        uint64_t others_block = 0;
        for (size_t i = 0; i < context.m_needed_objects.size() && !others_block; ++i)
        {
          if (m_block_queue.requested(context.m_needed_objects[i]))
            continue;
          if (form(first_block_height + i) >= 0)
            break;
          others_block = first_block_height + i;
        }
        if (!others_block || somebody_has(others_block, needs, context.m_connection_id))
          span = m_block_queue.reserve_span(first_block_height, context.m_last_response_height, count_limit, context.m_connection_id, context.m_needed_objects,
              boost::posix_time::microsec_clock::universal_time(), form);
        MDEBUG(context << " span from " << first_block_height << ": " << span.first << "/" << span.second);
        if (span.second == 0 && others_block)
        {
          MDEBUG(context << " does not have what is needed of block " << others_block << ", going to standby");
          context.m_state = cryptonote_connection_context::state_standby;
          return true;
        }
      }
      if (span.second == 0 && !force_next_span)
      {
        MDEBUG(context << " still no span reserved, we may be in the corner case of next span scheduled and everything else scheduled/filled");
        std::vector<crypto::hash> hashes;
        boost::uuids::uuid span_connection_id;
        boost::posix_time::ptime time;
        span = m_block_queue.get_next_span_if_scheduled(hashes, span_connection_id, time);
        if (span.second > 0)
        {
          const borrow_result borrow = check_borrowed_span(span, hashes);
          if (borrow == borrow_result::wait)
            return true;
          if (borrow == borrow_result::refresh)
            return request_chain(true, false);
          is_next = true;
          req.blocks.reserve(hashes.size());
          for (const auto &hash: hashes)
          {
            req.blocks.push_back(hash);
            ++count;
            context.m_requested_objects.insert(hash);
            // that's atrocious O(n) wise, but this is rare
            auto i = std::find(context.m_needed_objects.begin(), context.m_needed_objects.end(), hash);
            if (i != context.m_needed_objects.end())
              context.m_needed_objects.erase(i);
          }
        }
      }
      MDEBUG(context << " span: " << span.first << "/" << span.second << " (" << span.first << " - " << (span.first + span.second - 1) << ")");
      if (span.second > 0)
      {
        if (!is_next)
        {
          const uint64_t first_context_block_height = context.m_last_response_height - context.m_needed_objects.size() + 1;
          uint64_t skip = span.first - first_context_block_height;
          if (skip > context.m_needed_objects.size())
          {
            MERROR("ERROR: skip " << skip << ", m_needed_objects " << context.m_needed_objects.size() << ", first_context_block_height" << first_context_block_height);
            return false;
          }
          if (skip > 0)
            context.m_needed_objects = std::vector<crypto::hash>(context.m_needed_objects.begin() + skip, context.m_needed_objects.end());
          if (context.m_needed_objects.size() < span.second)
          {
            MERROR("ERROR: span " << span.first << "/" << span.second << ", m_needed_objects " << context.m_needed_objects.size());
            return false;
          }

          req.blocks.reserve(req.blocks.size() + span.second);
          for (size_t n = 0; n < span.second; ++n)
          {
            req.blocks.push_back(context.m_needed_objects[n]);
            ++count;
            context.m_requested_objects.insert(context.m_needed_objects[n]);
          }
          context.m_needed_objects = std::vector<crypto::hash>(context.m_needed_objects.begin() + span.second, context.m_needed_objects.end());
        }

        context.m_last_request_time = boost::posix_time::microsec_clock::universal_time();
        context.m_last_request_timeout = boost::date_time::not_a_date_time;
        context.m_expect_height = span.first;
        context.m_expect_response = NOTIFY_RESPONSE_GET_OBJECTS::ID;
        LOG_PRINT_CCONTEXT_L1("-->>NOTIFY_REQUEST_GET_OBJECTS: blocks.size()=" << req.blocks.size()
            << "requested blocks count=" << count << " / " << count_limit << " from " << span.first << ", first hash " << req.blocks.front());
        //epee::net_utils::network_throttle_manager::get_global_throttle_inreq().logger_handle_net("log/dr-rapidly/net/req-all.data", sec, get_avg_block_size());

        context.m_num_requested += req.blocks.size();
        context.m_asked_for_signatures = context.m_asked_for_proofs = false;
        for (uint64_t height = span.first; height < span.first + span.second; ++height)
        {
          context.m_asked_for_signatures |= needs.signatures(height);
          context.m_asked_for_proofs |= needs.proofs(height);
        }
        req.no_signatures = !context.m_asked_for_signatures;
        req.no_proofs = !context.m_asked_for_proofs;
        post_notify<NOTIFY_REQUEST_GET_OBJECTS>(req, context);
        return true;
      }
    }

skip:
    context.m_needed_objects.clear();

    // All blocks that this peer has named can be in the queue already. If they wait there and no thread
    // adds them (the database could not write them, and the connection that has brought them is gone),
    // this connection does it. If it asked for the chain again instead, it would get the same answer
    // over and over, and if all connections do so nobody ever adds the blocks. Upstream does this as well.
    boost::uuids::uuid came_from;
    if (next_blocks_need_a_thread(came_from))
    {
      LOG_DEBUG_CC(context, "Blocks wait in the queue and no thread is adding any, going on with them");
      context.m_state = cryptonote_connection_context::state_standby;
      ++context.m_callback_request_count;
      m_p2p->request_callback(context);
      return true;
    }

    if(context.m_last_response_height < context.m_remote_blockchain_height-1)
    {//we have to fetch more objects ids, request blockchain entry
      return request_chain(false, start_from_current_chain);
    }else
    {
      CHECK_AND_ASSERT_MES(context.m_last_response_height == context.m_remote_blockchain_height-1
                           && !context.m_needed_objects.size()
                           && !context.m_requested_objects.size(), false, "request_missing_blocks final condition failed!"
                           << "\r\nm_last_response_height=" << context.m_last_response_height
                           << "\r\nm_remote_blockchain_height=" << context.m_remote_blockchain_height
                           << "\r\nm_needed_objects.size()=" << context.m_needed_objects.size()
                           << "\r\nm_requested_objects.size()=" << context.m_requested_objects.size()
                           << "\r\non connection [" << epee::net_utils::print_connection_context_short(context)<< "]");

      context.set_state_normal();
      if (m_core.pos_may_have_started())
      {
        // Everything that this peer has is here. Whether this node's chain is as high as the
        // highest that a peer named says nothing under the validators' proof of stake.
        if (no_peer_ahead())
          on_connection_synchronized();
      }
      else if (m_core.get_current_blockchain_height() >= m_core.get_target_blockchain_height())
      {
        // (This peer can have fewer blocks: this thread has also added those that came from the others.)
        on_connection_synchronized();
      }
      else if (context.m_remote_blockchain_height < m_core.get_target_blockchain_height())
      {
        MINFO(context << " we've reached this peer's blockchain height (theirs " << context.m_remote_blockchain_height << ", our target " << m_core.get_target_blockchain_height());
      }
    }
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::is_chain_synchronized() const
  {
    return m_synchronized || m_stands_still || no_peer_ahead();
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::see_if_synchronized()
  {
    // Under the validators' proof of stake a node finds out by itself that it is not behind. As long as a
    // peer names blocks that this node lacks, and does not send them, nothing else would say so: the
    // node's validators would be silent, and no announced block and no vote would be taken.
    const uint64_t now = epee::misc_utils::get_tick_count();
    const uint64_t passed = m_last_look == 0 ? 0 : now - m_last_look;
    m_last_look = now;
    if (m_core.is_before_trusted_block())
    {
      // (it is behind, whatever its peers say)
      m_stands_still = false;
      m_still_for = 0;
      return;
    }
    if (m_synchronized || !m_core.pos_started() || m_core.state_is_lost())
    {
      m_stands_still = false;
      m_still_for -= std::min(m_still_for, passed);
      return;
    }
    if (m_core.pos_top_is_recent())
    {
      on_connection_synchronized();
      return;
    }
    // There may be no recent block anywhere, when all nodes have stopped for a while. Then it is
    // enough for this node's validators that it has peers and its chain stands still: a peer that
    // has more blocks would have sent some within two slots. (If the blocks come after all, the
    // validators are silent again until they are all here. If this node's database could not write
    // blocks, there are some. And the time in which it did not know the state of its chain's end is
    // taken off: a moment does not matter, but after a long time it has to wait for two slots again.
    // So is the time since the last look if that was long ago: this thread can have worked out the
    // state in the meantime, and no block could be taken. And nothing comes as well if the next blocks
    // are so old that the peers do not have any more what this node needs of them, see look_for_help().)
    uint64_t top_height = 0;
    crypto::hash top_id = crypto::null_hash;
    m_core.get_blockchain_top(top_height, top_id);
    bool has_peer = false, lacks = false;
    m_p2p->for_each_connection([&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool{
      has_peer |= context.m_state != cryptonote_connection_context::state_before_handshake;
      lacks |= context.m_lacks && (context.m_state == cryptonote_connection_context::state_synchronizing || context.m_state == cryptonote_connection_context::state_standby);
      return true;
    });
    const uint64_t two_slots = 2000 * m_core.pos_seconds_per_slot();
    if (!has_peer || top_id != m_still_top_id || adding_blocks_pauses() || (lacks && !m_core.pos_top_is_recent(tools::get_pruning_tip_blocks())))
    {
      m_still_top_id = top_id;
      m_still_for = 0;
    }
    else if (passed < REGULAR_WORK_LATE_TIME)
      m_still_for = std::min(m_still_for + passed, two_slots);
    else
      m_still_for -= std::min(m_still_for, passed);
    m_stands_still = m_still_for >= two_slots;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::no_peer_ahead() const
  {
    if (m_core.is_before_trusted_block())
      return false;
    // No peer has said that it has a block which this node lacks: every connection whose
    // handshake is done is in the normal state.
    bool behind = false;
    m_p2p->for_each_connection([&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool{
      if (context.m_state != cryptonote_connection_context::state_normal && context.m_state != cryptonote_connection_context::state_before_handshake)
        behind = true;
      return !behind;
    });
    // (It is as well when its blocks are here but wait in the queue, for a parent that another peer has
    // yet to send for example. They are in the queue before the state changes, so that is looked at last.)
    return !behind && m_block_queue.get_num_filled_spans() == 0;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::on_connection_synchronized()
  {
    if (m_core.is_before_trusted_block())
      return false;
    bool val_expected = false;
    uint64_t current_blockchain_height = m_core.get_current_blockchain_height();
    if(!m_core.is_within_compiled_block_hash_area(current_blockchain_height) && m_synchronized.compare_exchange_strong(val_expected, true))
    {
      if ((current_blockchain_height > m_sync_start_height) && (m_sync_spans_downloaded > 0))
      {
        uint64_t synced_blocks = current_blockchain_height - m_sync_start_height;
        // Report only after syncing an "interesting" number of blocks:
        if (synced_blocks > 20)
        {
          const boost::posix_time::ptime now = boost::posix_time::microsec_clock::universal_time();
          uint64_t synced_seconds = (now - m_sync_start_time).total_seconds();
          if (synced_seconds == 0)
          {
            synced_seconds = 1;
          }
          float blocks_per_second = (1000 * synced_blocks / synced_seconds) / 1000.0f;
          MGINFO_YELLOW("Synced " << synced_blocks << " blocks in "
            << tools::get_human_readable_timespan(synced_seconds) << " (" << blocks_per_second << " blocks per second)");
        }
      }
      MGINFO_YELLOW(ENDL << "**********************************************************************" << ENDL
        << "You are now synchronized with the network. You may now start rapidly-wallet-cli." << ENDL
        << ENDL
        << "Use the \"help\" command to see the list of available commands." << ENDL
        << "**********************************************************************");
      m_core.on_synchronized();
    }
    m_core.safesyncmode(true);

    // Only public peers can supply a txpool complement.
    val_expected = true;
    if (m_ask_for_txpool_complement.compare_exchange_strong(val_expected, false))
    {
      bool requested = false;
      // with only Tor or I2P peers connected, or if the pool cannot be read, ask again later
      const epee::scope_guard ask_again([&]() { if (!requested) m_ask_for_txpool_complement = true; });
      m_p2p->for_each_connection([&](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)->bool
      {
        if (context.m_remote_address.get_zone() != epee::net_utils::zone::public_)
          return true;
        if(context.m_state < cryptonote_connection_context::state_synchronizing)
        {
          MDEBUG(context << "not ready, ignoring");
          return true;
        }
        if (!request_txpool_complement(context))
        {
          MERROR(context << "Failed to request txpool complement");
          return true;
        }
        requested = true;
        return false;
      });
    }

    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_response_chain_entry(int command, NOTIFY_RESPONSE_CHAIN_ENTRY::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_RESPONSE_CHAIN_ENTRY: m_block_ids.size()=" << arg.m_block_ids.size()
      << ", m_start_height=" << arg.start_height << ", m_total_height=" << arg.total_height << ", expect height=" << context.m_expect_height);

    if (context.m_expect_response != NOTIFY_RESPONSE_CHAIN_ENTRY::ID)
    {
      LOG_ERROR_CCONTEXT("Got NOTIFY_RESPONSE_CHAIN_ENTRY out of the blue, dropping connection");
      drop_connection(context, true, false);
      return 1;
    }
    context.m_expect_response = 0;
    const bool refresh_for_next_span = context.m_refresh_for_next_span;
    context.m_refresh_for_next_span = false;
    if (arg.start_height + 1 > context.m_expect_height) // we expect an overlapping block
    {
      LOG_ERROR_CCONTEXT("Got NOTIFY_RESPONSE_CHAIN_ENTRY past expected height, dropping connection");
      drop_connection(context, true, false);
      return 1;
    }

    context.m_last_request_time = boost::date_time::not_a_date_time;

    if(!arg.m_block_ids.size())
    {
      LOG_ERROR_CCONTEXT("sent empty m_block_ids, dropping connection");
      drop_connection(context, true, false);
      return 1;
    }
    if (arg.total_height >= CRYPTONOTE_MAX_BLOCK_NUMBER || arg.m_block_ids.size() > BLOCKS_IDS_SYNCHRONIZING_MAX_COUNT)
    {
      LOG_ERROR_CCONTEXT("sent wrong NOTIFY_RESPONSE_CHAIN_ENTRY, with total_height=" << arg.total_height << " and block_ids=" << arg.m_block_ids.size());
      drop_connection(context, false, false);
      return 1;
    }
    if (arg.total_height < arg.m_block_ids.size() || arg.start_height > arg.total_height - arg.m_block_ids.size())
    {
      LOG_ERROR_CCONTEXT("sent invalid start/nblocks/height, dropping connection");
      drop_connection(context, true, false);
      return 1;
    }

    if (arg.total_height < context.m_remote_blockchain_height)
    {
      MINFO(context << " claims " << arg.total_height << ", claimed " << context.m_remote_blockchain_height << " before");
      // (the validators' proof of stake: the fork choice can move a node to a branch with fewer blocks)
      if (!m_core.pos_may_have_started())
        hit_score(context, 1);
    }
    context.m_remote_blockchain_height = arg.total_height;
    context.m_last_response_height = arg.start_height + arg.m_block_ids.size()-1;
    if(context.m_last_response_height > context.m_remote_blockchain_height)
    {
      LOG_ERROR_CCONTEXT("sent wrong NOTIFY_RESPONSE_CHAIN_ENTRY, with m_total_height=" << arg.total_height
                                                                         << ", m_start_height=" << arg.start_height
                                                                         << ", m_block_ids.size()=" << arg.m_block_ids.size());
      drop_connection(context, false, false);
      return 1;
    }

    uint64_t n_use_blocks = m_core.prevalidate_block_hashes(arg.start_height, arg.m_block_ids);
    if (n_use_blocks == 0 || n_use_blocks + HASH_OF_HASHES_STEP <= arg.m_block_ids.size())
    {
      // An answer that fills no group of the block hash file cannot be checked: the peer is itself in the old
      // part of the chain, less than a group ahead. That is no fault of its own.
      const bool nothing_to_check = n_use_blocks == 0 && arg.m_block_ids.size() < HASH_OF_HASHES_STEP;
      if (nothing_to_check)
        LOG_PRINT_CCONTEXT_L1("The chain of the peer ends before the next group of known block hashes, dropping connection");
      else
        LOG_ERROR_CCONTEXT("Most blocks are invalid, dropping connection");
      drop_connection(context, !nothing_to_check, false);
      return 1;
    }
    // Up to the height of a trusted block only its chain is taken (cryptonote_core/trusted_history.h).
    bool other_chain = false;
    const uint64_t n_settled_blocks = m_core.settle_block_ids(arg.start_height, arg.m_block_ids, other_chain);
    if (other_chain)
    {
      LOG_ERROR_CCONTEXT("The chain of the peer is not the one that the trusted block stands on, dropping connection");
      drop_connection(context, true, false);
      return 1;
    }
    // The list of a peer that is itself behind ends before the next blocks that can be judged together.
    const bool unsettled = n_settled_blocks < n_use_blocks;
    n_use_blocks = std::min(n_use_blocks, n_settled_blocks);
    const auto nothing_to_take = [&context]()
    {
      LOG_PRINT_CCONTEXT_L1("The chain of the peer ends before the next blocks for which the trusted block can vouch");
      context.set_state_normal();
      return 1;
    };
    if (n_use_blocks == 0)
      return nothing_to_take();

    context.m_expected_heights_start = arg.start_height;
    // we asked from the last known hash, or from our top block when there is none, and the entry is full.
    // Rapd's entries (BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT) are shorter than a hash of hashes step, which
    // can cut a full entry to any size, so this checks the size as sent
    context.m_chain_entry_from_requested_hash = arg.m_block_ids.size() >= BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT
      && (context.m_last_known_hash == crypto::null_hash
        ? arg.start_height + 1 == context.m_expect_height
        : arg.m_block_ids.front() == context.m_last_known_hash);
    context.m_chain_entry_is_whole = arg.m_block_ids.size() >= BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT
      || arg.start_height + arg.m_block_ids.size() == arg.total_height;

    context.m_expected_heights.clear();
    context.m_expected_heights.reserve(arg.m_block_ids.size());
    context.m_needed_objects.clear();
    context.m_needed_objects.reserve(arg.m_block_ids.size());
    uint64_t added = 0;
    std::unordered_set<crypto::hash> blocks_found;
    bool expect_unknown = false;
    bool previous_on_main_chain = false;
    for (size_t i = 0; i < arg.m_block_ids.size(); ++i)
    {
      if (!blocks_found.insert(arg.m_block_ids[i]).second)
      {
        LOG_ERROR_CCONTEXT("Duplicate blocks in chain entry response, dropping connection");
        drop_connection_with_score(context, 5, false);
        return 1;
      }
      // (While this list is looked at, another thread can add blocks of the queue to the chain, or change it. What
      // speaks against the peer is looked at again: it must hold for the chain as it is afterwards as well.)
      int where;
      const bool have_block = m_core.have_block(arg.m_block_ids[i], &where);
      if (i > 0 && !have_block && previous_on_main_chain && m_core.pos_cannot_take(arg.m_block_ids[i], arg.m_block_ids[i - 1])
          && !m_core.have_block(arg.m_block_ids[i]))
      {
        // The validators' proof of stake: the peer's chain leaves this node's chain at a block
        // before the final checkpoint, so none of its blocks can ever be taken here. The peer can
        // be an honest node that stood on the losing side of a split and has not caught up: it
        // stays connected and can fetch this node's chain, and nothing is asked of it.
        LOG_PRINT_CCONTEXT_L1("The peer's chain leaves this node's chain at height " << (arg.start_height + i - 1)
            << ", before the final checkpoint: nothing is fetched from it");
        if (m_core.is_before_trusted_block() && (!m_no_help_told || epee::misc_utils::get_tick_count() - m_no_help_told >= NO_HELP_TELL_INTERVAL))
        {
          m_no_help_told = epee::misc_utils::get_tick_count();
          MGINFO_YELLOW("The chain of the trusted block leaves this node's chain at height " << (arg.start_height + i - 1) << ", and this node's chain is final beyond that. "
              "It cannot change over by itself: start it with an empty data directory, or remove the blocks above that height");
        }
        context.m_pos_apart = true;
        context.set_state_normal();
        if (no_peer_ahead())
          on_connection_synchronized();
        return 1;
      }
      previous_on_main_chain = have_block && where == HAVE_BLOCK_MAIN_CHAIN;
      if (i == 0)
      {
        // the first hash is one we sent: either in our chain, or the last block we downloaded from this peer,
        // which may still be queued (our outgoing chainlist only has proven blocks, i.e. downloaded)
        const uint64_t queued_height = have_block ? 0 : m_block_queue.have_height(arg.m_block_ids[i]);
        if (!have_block && queued_height == std::numeric_limits<uint64_t>::max() && arg.m_block_ids[i] == context.m_last_known_hash)
        {
          // It is, but it has left the queue since: nobody has sent the blocks before it. This peer is
          // asked for those as well.
          MDEBUG(context << " our last known block from this peer is gone, asking for the chain from our own");
          send_initial_chain_request(context);
          return 1;
        }
        if (!have_block && queued_height != arg.start_height)
        {
          LOG_ERROR_CCONTEXT("First block hash is unknown, dropping connection");
          drop_connection_with_score(context, 5, false);
          return 1;
        }
        if (!have_block)
          expect_unknown = true;
      }
      if (0 < i)
      {
        // after the first, blocks may be known or unknown, but if they are known,
        // they should be at the same height if on the main chain
        if (have_block)
        {
          if (expect_unknown && m_core.have_block(arg.m_block_ids[i - 1]))
            expect_unknown = false;
          switch (where)
          {
            default:
            case HAVE_BLOCK_INVALID:
              LOG_ERROR_CCONTEXT("Block is invalid or known without known type, dropping connection");
              drop_connection(context, true, false);
              return 1;
            case HAVE_BLOCK_MAIN_CHAIN:
              if (expect_unknown)
              {
                LOG_ERROR_CCONTEXT("Block is on the main chain, but we did not expect a known block, dropping connection");
                drop_connection_with_score(context, 5, false);
                return 1;
              }
              if (m_core.get_block_id_by_height(arg.start_height + i) != arg.m_block_ids[i]
                  && m_core.have_block(arg.m_block_ids[i], &where) && where == HAVE_BLOCK_MAIN_CHAIN)
              {
                LOG_ERROR_CCONTEXT("Block is on the main chain, but not at the expected height, dropping connection");
                drop_connection_with_score(context, 5, false);
                return 1;
              }
              break;
            case HAVE_BLOCK_ALT_CHAIN:
              if (expect_unknown)
              {
                LOG_ERROR_CCONTEXT("Block is on an alternative chain, but we did not expect a known block, dropping connection");
                drop_connection_with_score(context, 5, false);
                return 1;
              }
              break;
          }
        }
        else
          expect_unknown = true;
      }
      context.m_expected_heights.push_back(arg.m_block_ids[i]);
      context.m_needed_objects.push_back(arg.m_block_ids[i]);
      if (++added == n_use_blocks)
        break;
    }
    context.m_last_response_height -= arg.m_block_ids.size() - n_use_blocks;
    context.m_pos_apart = false;
    if (unsettled && std::all_of(context.m_needed_objects.begin(), context.m_needed_objects.end(), [this](const crypto::hash &id) { return m_block_queue.requested(id) || m_core.have_block(id); }))
      return nothing_to_take();

    bool force_next_span = false;
    if (refresh_for_next_span && should_download_next_span(context))
    {
      std::vector<crypto::hash> hashes;
      boost::uuids::uuid span_connection_id;
      boost::posix_time::ptime time;
      const auto span = m_block_queue.get_next_span_if_scheduled(hashes, span_connection_id, time);
      // Avoid a refresh loop when the reply still does not cover the span.
      force_next_span = span.first > 0 && !hashes.empty()
          && context.get_expected_hash(span.first - 1)
          && context.get_expected_hash(span.first + hashes.size() - 1);
    }
    // Preserve prior progress so a page downloaded by other peers does not cause a disconnect.
    const size_t previous_requested = context.m_num_requested;
    if (!request_missing_objects(context, false, force_next_span))
    {
      LOG_ERROR_CCONTEXT("Failed to request missing objects, dropping connection");
      drop_connection(context, false, false);
      return 1;
    }
    context.m_num_requested -= previous_requested;

    if (arg.total_height > m_core.get_target_blockchain_height())
      m_core.set_target_blockchain_height(arg.total_height);

    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::may_pass_on(const blobdata &block_blob)
  {
    block b;
    if (!parse_and_validate_block_from_blob(block_blob, b))
      return false;
    if (b.major_version < HF_VERSION_ETH_POS)
      return true;
    const crypto::hash anchor = m_core.get_pos_anchor_id();

    const boost::unique_lock<boost::mutex> lock{m_passed_on_mutex};
    if (m_passed_on_anchor != anchor)
    {
      // proof of stake has started anew: its slots are other ones now
      m_passed_on.clear();
      m_passed_on_anchor = anchor;
    }
    const bool too_old = m_passed_on.size() >= PASSED_ON_BLOCKS_SLOTS && b.pos_slot < m_passed_on.begin()->first;
    if (too_old || !m_passed_on[b.pos_slot].insert(b.pos_proposer_index).second)
    {
      MDEBUG("Block " << get_block_hash(b) << " for slot " << b.pos_slot << " is not passed on" << (too_old ? "" : ": another one of its proposer was"));
      return false;
    }
    if (m_passed_on.size() > PASSED_ON_BLOCKS_SLOTS)
      m_passed_on.erase(m_passed_on.begin());
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::relay_block(NOTIFY_NEW_BLOCK::request& arg, cryptonote_connection_context& exclude_context)
  {
    if (!may_pass_on(arg.b.block))
      return true;

    block b;
    if (!parse_and_validate_block_from_blob(arg.b.block, b))
      return false;
    const crypto::hash id = get_block_hash(b);
    NOTIFY_NEW_FLUFFY_BLOCK::request fluffy_arg = AUTO_VAL_INIT(fluffy_arg);
    fluffy_arg.current_blockchain_height = arg.current_blockchain_height;    
    if (!block_to_blob_without_vote_signatures(b, {}, fluffy_arg.b.block))
      return false;

    // (the peers that have sent it or named it get nothing)
    std::unordered_set<boost::uuids::uuid, boost::hash<boost::uuids::uuid>> have_it;
    {
      const boost::unique_lock<boost::mutex> lock{m_wanted_blocks_mutex};
      m_wanted_blocks.done(id, epee::misc_utils::get_tick_count());
      for (const boost::uuids::uuid &peer: m_wanted_blocks.who_has(id))
        have_it.insert(peer);
    }

    // sort peers between fluffy ones and others, and those that get just its name
    std::vector<std::pair<epee::net_utils::zone, boost::uuids::uuid>> fullConnections, fluffyConnections, nameConnections;
    m_p2p->for_each_connection([&](connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)
    {
      if (have_it.count(context.m_connection_id))
        return true;
      if (peer_id && exclude_context.m_connection_id != context.m_connection_id && context.m_remote_address.get_zone() == epee::net_utils::zone::public_)
      {
        if(m_core.fluffy_blocks_enabled() && (support_flags & P2P_SUPPORT_FLAG_FLUFFY_BLOCKS) && !context.m_blocks_at_once)
        {
          LOG_DEBUG_CC(context, "RELAYING THE NAME OF THE BLOCK");
          nameConnections.push_back({context.m_remote_address.get_zone(), context.m_connection_id});
        }
        else if(m_core.fluffy_blocks_enabled() && (support_flags & P2P_SUPPORT_FLAG_FLUFFY_BLOCKS))
        {
          LOG_DEBUG_CC(context, "PEER SUPPORTS FLUFFY BLOCKS - RELAYING THIN/COMPACT WHATEVER BLOCK");
          fluffyConnections.push_back({context.m_remote_address.get_zone(), context.m_connection_id});
        }
        else
        {
          LOG_DEBUG_CC(context, "PEER DOESN'T SUPPORT FLUFFY BLOCKS - RELAYING FULL BLOCK");
          fullConnections.push_back({context.m_remote_address.get_zone(), context.m_connection_id});
        }
      }
      return true;
    });

    // send fluffy ones first, we want to encourage people to run that
    if (!fluffyConnections.empty())
    {
      epee::levin::message_writer fluffyBlob{32 * 1024};
      epee::serialization::store_t_to_binary(fluffy_arg, fluffyBlob.buffer);
      m_p2p->relay_notify_to_list(NOTIFY_NEW_FLUFFY_BLOCK::ID, std::move(fluffyBlob), std::move(fluffyConnections));
    }
    if (!nameConnections.empty())
    {
      NOTIFY_NEW_BLOCK_NAME::request name_arg = AUTO_VAL_INIT(name_arg);
      name_arg.id = id;
      epee::levin::message_writer nameBlob{1024};
      epee::serialization::store_t_to_binary(name_arg, nameBlob.buffer);
      m_p2p->relay_notify_to_list(NOTIFY_NEW_BLOCK_NAME::ID, std::move(nameBlob), std::move(nameConnections));
    }
    // (A transaction may not have been found any more. A peer that takes no blocks without their transactions would take
    // this one for a bad block: it gets it from somebody else, or asks for it.)
    if (!fullConnections.empty() && b.tx_hashes.size() == arg.b.txs.size())
    {
      epee::levin::message_writer fullBlob{128 * 1024};
      epee::serialization::store_t_to_binary(arg, fullBlob.buffer);
      m_p2p->relay_notify_to_list(NOTIFY_NEW_BLOCK::ID, std::move(fullBlob), std::move(fullConnections));
    }

    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::relay_transactions(NOTIFY_NEW_TRANSACTIONS::request& arg, cryptonote_connection_context& exclude_context)
  {
    const std::vector<blobdata> txs = arg.txs;  // send_txs() takes the others
    const epee::net_utils::zone zone = m_p2p->send_txs(std::move(arg.txs), exclude_context.m_remote_address.get_zone(), exclude_context.m_connection_id, m_core.pad_transactions());
    if (zone == epee::net_utils::zone::invalid)
      return false;

    // no check whether a peer has got them, so tell core they're relayed
    for (const blobdata &tx_blob: txs)
      m_core.on_transaction_relayed(tx_blob, zone == epee::net_utils::zone::public_);
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::relay_pos_messages(NOTIFY_POS_MESSAGES::request& arg, cryptonote_connection_context& exclude_context)
  {
    // (the peers get the names of votes, see vote_relay.h)
    m_vote_relay.add(arg.attestations, epee::misc_utils::get_tick_count());
    arg.attestations.clear();
    if (arg.empty())
      return true;
    std::vector<std::pair<epee::net_utils::zone, boost::uuids::uuid>> connections;
    m_p2p->for_each_connection([&exclude_context, &connections](connection_context& context, nodetool::peerid_type peer_id, uint32_t support_flags)
    {
      if (peer_id && exclude_context.m_connection_id != context.m_connection_id && context.m_remote_address.get_zone() == epee::net_utils::zone::public_)
        connections.push_back({context.m_remote_address.get_zone(), context.m_connection_id});
      return true;
    });
    if (!connections.empty())
    {
      epee::levin::message_writer blob{16 * 1024};
      epee::serialization::store_t_to_binary(arg, blob.buffer);
      m_p2p->relay_notify_to_list(NOTIFY_POS_MESSAGES::ID, std::move(blob), std::move(connections));
    }
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::takes_pos_messages(const cryptonote_connection_context& context)
  {
    if(context.m_state != cryptonote_connection_context::state_normal)
      return false;

    // a node that is behind cannot check them
    if(!is_synchronized() || m_no_sync)
    {
      LOG_DEBUG_CC(context, "Received proof of stake messages while syncing, ignored");
      return false;
    }

    if(context.m_pos_apart)
    {
      LOG_DEBUG_CC(context, "Received proof of stake messages of another chain, ignored");
      return false;
    }
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::send_vote_messages(std::vector<vote_relay::message> messages)
  {
    for (vote_relay::message& m: messages)
    {
      if (m.is_request)
      {
        NOTIFY_REQUEST_POS_VOTES::request r = AUTO_VAL_INIT(r);
        r.names = std::move(m.data);
        send_to_peer<NOTIFY_REQUEST_POS_VOTES>(m.to, r);
      }
      else
      {
        NOTIFY_POS_VOTE_NAMES::request r = AUTO_VAL_INIT(r);
        r.names = std::move(m.data);
        send_to_peer<NOTIFY_POS_VOTE_NAMES>(m.to, r);
      }
    }
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::take_votes(const std::vector<vote_relay::vote>& votes, cryptonote_connection_context& context)
  {
    for (const vote_relay::vote& v: votes)
    {
      NOTIFY_POS_MESSAGES::request one = AUTO_VAL_INIT(one), relay = AUTO_VAL_INIT(relay);
      one.attestations.push_back(v.blob);
      const bool good = m_core.handle_incoming_pos_messages(one, relay);
      m_vote_relay.on_judged(context.m_connection_id, v, good, epee::misc_utils::get_tick_count());
      relay_pos_messages(relay, context);
      // (if a part of the signature was from here, that may be what is wrong)
      if (!good && v.whole)
        return false;
    }
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_notify_pos_vote_names(int command, NOTIFY_POS_VOTE_NAMES::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_POS_VOTE_NAMES (" << arg.names.size() << " bytes)");
    if (!takes_pos_messages(context))
      return 1;
    std::vector<vote_relay::message> requests;
    const bool good = m_vote_relay.on_names(context.m_connection_id, arg.names, epee::misc_utils::get_tick_count(), requests);
    send_vote_messages(std::move(requests));
    if (!good)
    {
      LOG_PRINT_CCONTEXT_L1("Names of votes that cannot be read, dropping connection");
      drop_connection(context, true, false);
    }
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_request_pos_votes(int command, NOTIFY_REQUEST_POS_VOTES::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_REQUEST_POS_VOTES (" << arg.names.size() << " bytes)");
    if (context.m_state == cryptonote_connection_context::state_before_handshake || context.m_remote_address.get_zone() != epee::net_utils::zone::public_)
    {
      LOG_ERROR_CCONTEXT("Requested votes before handshake, or over a hidden network, dropping connection");
      drop_connection(context, false, false);
      return 1;
    }
    NOTIFY_RESPONSE_POS_VOTES::request response = AUTO_VAL_INIT(response);
    if (!m_vote_relay.on_request(context.m_connection_id, arg.names, epee::misc_utils::get_tick_count(), response.votes))
    {
      LOG_PRINT_CCONTEXT_L1("A request for votes that cannot be read, dropping connection");
      drop_connection(context, true, false);
      return 1;
    }
    MLOG_P2P_MESSAGE("-->>NOTIFY_RESPONSE_POS_VOTES: " << response.votes.size() << " bytes");
    if (!response.votes.empty())
      post_notify<NOTIFY_RESPONSE_POS_VOTES>(response, context);
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_response_pos_votes(int command, NOTIFY_RESPONSE_POS_VOTES::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_RESPONSE_POS_VOTES (" << arg.votes.size() << " bytes)");
    if (!takes_pos_messages(context))
      return 1;
    std::vector<vote_relay::vote> votes;
    const bool good = m_vote_relay.on_votes(context.m_connection_id, arg.votes, epee::misc_utils::get_tick_count(), votes);
    if (!take_votes(votes, context) || !good)
    {
      LOG_PRINT_CCONTEXT_L1("Votes that cannot be read, or verification of one has failed, dropping connection");
      drop_connection(context, true, false);
    }
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  int t_cryptonote_protocol_handler<t_core>::handle_notify_pos_messages(int command, NOTIFY_POS_MESSAGES::request& arg, cryptonote_connection_context& context)
  {
    MLOG_P2P_MESSAGE("Received NOTIFY_POS_MESSAGES (" << arg.key_announcements.size() << " key announcements, " << arg.attestations.size() << " votes, " << arg.voluntary_exits.size() << " exits, "
        << arg.proposer_slashings.size() << " + " << arg.attester_slashings.size() << " proofs)");

    if (!takes_pos_messages(context))
      return 1;

    // more than a node ever sends at once
    if (arg.key_announcements.size() > P2P_POS_NOTIFICATION_MAX_KEYS || arg.attestations.size() > P2P_POS_NOTIFICATION_MAX_VOTES || arg.voluntary_exits.size() > P2P_POS_NOTIFICATION_MAX_EXITS
        || arg.proposer_slashings.size() > P2P_POS_NOTIFICATION_MAX_PROOFS || arg.attester_slashings.size() > P2P_POS_NOTIFICATION_MAX_PROOFS)
    {
      LOG_PRINT_CCONTEXT_L1("Too many proof of stake messages in one notification, dropping connection");
      drop_connection(context, true, false);
      return 1;
    }

    // (what was taken before a bad message is as good as it would be without that message)
    const auto take = [&](NOTIFY_POS_MESSAGES::request& messages)
    {
      NOTIFY_POS_MESSAGES::request relay = AUTO_VAL_INIT(relay);
      const bool good = m_core.handle_incoming_pos_messages(messages, relay);
      relay_pos_messages(relay, context);
      return good;
    };
    // the keys first: votes are signed with them
    NOTIFY_POS_MESSAGES::request keys = AUTO_VAL_INIT(keys);
    keys.key_announcements.swap(arg.key_announcements);
    std::vector<blobdata> whole_votes;
    whole_votes.swap(arg.attestations);
    bool good = take(keys);
    if (good)
    {
      std::vector<vote_relay::vote> votes;
      const bool readable = m_vote_relay.on_whole_votes(context.m_connection_id, whole_votes, epee::misc_utils::get_tick_count(), votes);
      good = take_votes(votes, context) && readable && take(arg);
    }
    if (!good)
    {
      // a message that no node can take: it counts against the sender's address, as an invalid block does
      LOG_PRINT_CCONTEXT_L1("Proof of stake message verification failed, dropping connection");
      drop_connection(context, true, false);
    }
    return 1;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::request_txpool_complement(cryptonote_connection_context &context)
  {
    NOTIFY_GET_TXPOOL_COMPLEMENT::request r = {};
    if (!m_core.get_pool_transaction_hashes(r.hashes, false))
    {
      MERROR("Failed to get txpool hashes");
      return false;
    }
    MLOG_P2P_MESSAGE("-->>NOTIFY_GET_TXPOOL_COMPLEMENT: hashes.size()=" << r.hashes.size() );
    post_notify<NOTIFY_GET_TXPOOL_COMPLEMENT>(r, context);
    LOG_DEBUG_CC(context, "requesting txpool complement");
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::drop_connection_with_score(cryptonote_connection_context &context, unsigned int score, bool flush_all_spans)
  {
    LOG_DEBUG_CC(context, "dropping connection id " << context.m_connection_id <<
        ", score " << score << ", flush_all_spans " << flush_all_spans);

    if (score > 0)
      m_p2p->add_host_fail(context.m_remote_address, score);

    m_block_queue.flush_spans(context.m_connection_id, flush_all_spans);

    m_p2p->drop_connection(context);
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::drop_connection(cryptonote_connection_context &context, bool add_fail, bool flush_all_spans)
  {
    drop_connection_with_score(context, add_fail ? 1 : 0, flush_all_spans);
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::drop_connection(const boost::uuids::uuid& id)
  {
    m_block_queue.flush_spans(id, true);
    m_p2p->for_connection(id, [this](cryptonote_connection_context& context, nodetool::peerid_type peer_id, uint32_t f)->bool{
      // This _could be_ outside of strand, so careful on actions
      drop_connection(context, true, false);
      return true;
    });
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::hit_score(cryptonote_connection_context &context, int32_t score)
  {
    if (score <= 0)
    {
      MERROR("Negative score hit");
      return;
    }
    context.m_score -= score;
    if (context.m_score <= DROP_PEERS_ON_SCORE)
      drop_connection_with_score(context, 5, false);
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::count_surplus_block(const epee::net_utils::network_address &address, const blobdata &block_blob)
  {
    block b;
    CHECK_AND_ASSERT_MES(parse_and_validate_block_from_blob(block_blob, b), void(), "Failed to parse block, but it was taken");
    const std::string host = address.host_str(), network = epee::net_utils::http::get_rpc_connection_limit_key(address);

    const boost::unique_lock<boost::mutex> lock{m_surplus_senders_mutex};
    const uint64_t now = epee::misc_utils::get_tick_count();
    if (now - m_surplus_senders_since >= SURPLUS_BLOCKS_TIME)
    {
      m_surplus_senders.clear();
      m_surplus_senders_since = now;
    }
    const auto count = [&](surplus_sender &sender)
    {
      if (!sender.proposals.insert({b.pos_slot, b.pos_proposer_index}).second)
        ++sender.repeated;
    };
    count(m_surplus_senders[host]);
    if (network != host)
      count(m_surplus_senders[network]);
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  typename t_cryptonote_protocol_handler<t_core>::refusal t_cryptonote_protocol_handler<t_core>::is_refused(const epee::net_utils::network_address &address, const blobdata &block_blob)
  {
    const boost::unique_lock<boost::mutex> lock{m_surplus_senders_mutex};
    if (m_surplus_senders.empty() || epee::misc_utils::get_tick_count() - m_surplus_senders_since >= SURPLUS_BLOCKS_TIME)
      return refusal::none;

    const auto sent_too_many = [&](const std::string &name)
    {
      const auto sender = m_surplus_senders.find(name);
      block b;
      return sender != m_surplus_senders.end() && sender->second.repeated >= SURPLUS_BLOCKS_PER_HOST &&
        parse_and_validate_block_from_blob(block_blob, b) && sender->second.proposals.count({b.pos_slot, b.pos_proposer_index});
    };
    if (sent_too_many(address.host_str()))
      return refusal::by_address;
    if (sent_too_many(epee::net_utils::http::get_rpc_connection_limit_key(address)))
      return refusal::by_network;
    return refusal::none;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::refuse_block(cryptonote_connection_context &context, const blobdata &block_blob)
  {
    const refusal refused = is_refused(context.m_remote_address, block_blob);
    if (refused == refusal::none)
      return false;
    if (refused == refusal::by_address)
    {
      LOG_PRINT_CCONTEXT_L0("Too many blocks of one validator for one slot come from there, dropping connection");
      drop_connection(context, true, false);
    }
    else
      LOG_PRINT_CCONTEXT_L1("Too many blocks of one validator for one slot come from the network of this peer, ignored");
    return true;
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  bool t_cryptonote_protocol_handler<t_core>::is_busy_syncing()
  {
    const boost::unique_lock<boost::mutex> sync{m_sync_lock, boost::try_to_lock};
    return !sync.owns_lock();
  }
  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::on_connection_close(cryptonote_connection_context &context)
  {
    const auto is_public_peer = [](const connection_context& peer) {
      return peer.handshake_complete() && peer.m_remote_address.get_zone() == epee::net_utils::zone::public_;
    };
    uint64_t target = 0;
    bool has_public_peers = false;
    m_p2p->for_each_connection([&](const connection_context& peer, nodetool::peerid_type, uint32_t) {
      if (peer.m_connection_id != context.m_connection_id && is_public_peer(peer))
      {
        has_public_peers = true;
        target = std::max(target, peer.m_remote_blockchain_height);
      }
      return true;
    });
    const uint64_t previous_target = m_core.get_target_blockchain_height();
    const bool target_decreased = target < previous_target;
    if (target_decreased)
    {
      MINFO("Target height decreasing from " << previous_target << " to " << target);
      m_core.set_target_blockchain_height(target);
    }
    const bool public_peer_closed = is_public_peer(context);
    if (public_peer_closed && !has_public_peers && !m_stopping)
    {
      MCWARNING("global", "rapidlyd has no public peers available for block sync");
      m_ask_for_txpool_complement = true;
    }
    if ((target_decreased || public_peer_closed) && target < m_core.get_current_blockchain_height() + 5)
      m_core.safesyncmode(true);

    m_block_queue.flush_spans(context.m_connection_id, false);
  }

  //------------------------------------------------------------------------------------------------------------------------
  template<class t_core>
  void t_cryptonote_protocol_handler<t_core>::stop()
  {
    m_stopping = true;
    m_core.stop();
  }
} // namespace

