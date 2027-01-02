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
// Parts of this file are originally copyright (c) 2006-2013, Andrey N. Sabelnikov, www.sabelnikov.net

#pragma once
#include <unordered_set>
#include <atomic>
#include <boost/date_time/posix_time/posix_time.hpp>
#include <boost/optional/optional.hpp>
#include "net/net_utils_base.h"
#include "crypto/hash.h"
#include "cryptonote_config.h"

namespace cryptonote
{

  struct cryptonote_connection_context: public epee::net_utils::connection_context_base
  {
    cryptonote_connection_context(): m_state(state_before_handshake), m_remote_blockchain_height(0), m_last_response_height(0),
        m_expected_heights_start(0), m_last_request_time(boost::date_time::not_a_date_time),
        m_last_request_timeout(boost::date_time::not_a_date_time), m_callback_request_count(0), m_last_known_hash(crypto::null_hash),
        m_rpc_port(0), m_anchor(false), m_score(0), m_expect_response(0), m_expect_height(0), m_num_requested(0), m_idle_peer_notification(0) {}

    bool handshake_complete() const noexcept { return m_state != state_before_handshake; }
    static constexpr int handshake_command() noexcept { return 1001; }

    static std::size_t get_max_bytes(int command)
    {
      switch (command)
      {
        case 1001: return 65536;              // handshake
        case 1002: return 65536;              // timed sync
        case 1003: return 4096;               // ping
        case 1007: return 4096;               // support flags
        case 2003: return 1024 * 1024 * 2;    // request get objects
        case 2006: return 512 * 1024;         // request chain
        case 2007: return 1024 * 1024 * 4;    // response chain entry
        case 2008: return 1024 * 1024 * 4;    // fluffy block
        case 2009: return 1024 * 1024;        // request fluffy missing tx
        case 2050: return P2P_POS_NOTIFICATION_MAX_SIZE;  // proof of stake messages
        case 2051: return 4096;               // request history proof
        case 2052: return 1024 * 1024 * 16;   // response history proof
        case 2053: return 256 * 1024;         // names of votes
        case 2054: return 256 * 1024;         // request votes
        case 2055: return P2P_POS_NOTIFICATION_MAX_SIZE;  // response votes
        case 2056: return 4096;               // name of a block
        case 2057: return 4096;               // blocks at once
        case 2058: return 64 * 1024;          // names of transactions
        case 2059: return 64 * 1024;          // request transactions by their names
        default:   return static_cast<std::size_t>(-1); // bounded by the 100 MB global cap
      }
    }

    enum state
    {
      state_before_handshake = 0, //default state
      state_synchronizing,
      state_standby,
      state_normal
    };

    /*
      This class was originally from the EPEE module. It is identical in function to std::atomic<T> except
      that it has copy-construction and copy-assignment defined, which means that earlier devs didn't have to write
      custom copy-constructors and copy-assignment operators for the outer class, cryptonote_connection_context.
      cryptonote_connection_context should probably be refactored because it is both trying to be POD-like while
      also (very loosely) controlling access to its atomic members.
    */
    template<typename T>
    class copyable_atomic_of: public std::atomic<T>
    {
    public:
      copyable_atomic_of()
      {};
      copyable_atomic_of(T value)
      { this->store(value); }
      copyable_atomic_of(const copyable_atomic_of& a):std::atomic<T>(a.load())
      {}
      copyable_atomic_of& operator= (const copyable_atomic_of& a)
      {
        this->store(a.load());
        return *this;
      }
      T operator++()
      {
        return std::atomic<T>::operator++();
      }
      T operator++(int fake)
      {
        return std::atomic<T>::operator++(fake);
      }
    };
    typedef copyable_atomic_of<uint32_t> copyable_atomic;

    //! Use this instead of `m_state = state_normal`.
    void set_state_normal()
    {
      m_state = state_normal;
      m_expected_heights_start = 0;
      m_needed_objects.clear();
      m_needed_objects.shrink_to_fit();
      m_expected_heights.clear();
      m_expected_heights.shrink_to_fit();
      m_requested_objects.clear();
    }

    boost::optional<crypto::hash> get_expected_hash(const uint64_t height) const
    {
      const auto difference = height - m_expected_heights_start;
      if (height < m_expected_heights_start || m_expected_heights.size() <= difference)
        return boost::none;
      return m_expected_heights[difference];
    }

    state m_state;
    std::vector<crypto::hash> m_needed_objects;
    std::vector<crypto::hash> m_expected_heights;
    std::unordered_set<crypto::hash> m_requested_objects;
    uint64_t m_remote_blockchain_height;
    uint64_t m_last_response_height;
    uint64_t m_expected_heights_start;
    boost::posix_time::ptime m_last_request_time;
    boost::posix_time::ptime m_last_request_timeout;
    copyable_atomic m_callback_request_count; //in debug purpose: problem with double callback rise
    crypto::hash m_last_known_hash;
    bool m_refresh_for_next_span = false;
    bool m_chain_entry_from_requested_hash = false;
    bool m_chain_entry_is_whole = false;    // it went up to the peer's top block, or was as long as one can be
    // the peer's chain does not build on this node's final checkpoint (proof of stake): its validators may be other ones,
    // and what it passes on from them is of no use here. (The thread of another connection can find that out)
    copyable_atomic m_pos_apart = 0;
    // What the peer has of its proof of stake blocks, as it says (CORE_SYNC_DATA)
    copyable_atomic_of<uint64_t> m_pos_height = 0;
    copyable_atomic_of<uint64_t> m_signatures_height = 0;
    copyable_atomic_of<uint64_t> m_proofs_height = 0;
    copyable_atomic m_pruning_seed = 0;
    // The peer is ahead of this node, and it does not have what this node needs of the next block
    enum lack : uint32_t { lacks_nothing = 0, lacks_signatures = 1, lacks_proofs = 2 };
    copyable_atomic m_lacks = 0;
    // what the blocks were asked for with, see NOTIFY_REQUEST_GET_OBJECTS
    bool m_asked_for_signatures = true;
    bool m_asked_for_proofs = true;
    // how many transactions the peer has named in the current minute, and when that began (misc_utils::get_tick_count())
    uint64_t m_tx_names = 0, m_tx_names_since = 0;
    copyable_atomic m_blocks_at_once = 0;   // the peer wants to have new blocks at once, and not just their names (NOTIFY_BLOCKS_AT_ONCE)
    uint64_t m_history_proof_sent = 0;      // when the peer was shown a trusted block's history last (misc_utils::get_tick_count()),
    uint64_t m_history_proof_asked = 0;     // and when it was asked for one
    // The peer has announced this block (null_hash: more than one) while none could be added here, which had nothing to do
    // with the peer. If the block is not here by then, it is asked for its chain as soon as blocks can be added again. (Else
    // that would take until the next block, or until it tells its height again.) Only the flag is read by other threads
    crypto::hash m_later_id{};
    copyable_atomic m_fetch_later = 0;
    uint16_t m_rpc_port;
    bool m_anchor;
    int32_t m_score;
    int m_expect_response;
    uint64_t m_expect_height;
    size_t m_num_requested;
    copyable_atomic m_idle_peer_notification;
  };

  inline std::string get_protocol_state_string(cryptonote_connection_context::state s)
  {
    switch (s)
    {
    case cryptonote_connection_context::state_before_handshake:
      return "before_handshake";
    case cryptonote_connection_context::state_synchronizing:
      return "synchronizing";
    case cryptonote_connection_context::state_standby:
      return "standby";
    case cryptonote_connection_context::state_normal:
      return "normal";
    default:
      return "unknown";
    }    
  }

}
