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

#pragma once

#include <boost/program_options/variables_map.hpp>
#include <exception>
#include <map>
#include <set>
#include <string>
#include <unordered_map>

#include "byte_slice.h"
#include "math_helper.h"
#include "syncobj.h"
#include "storages/levin_abstract_invoke2.h"
#include "warnings.h"
#include "cryptonote_protocol_defs.h"
#include "cryptonote_protocol_handler_common.h"
#include "block_queue.h"
#include "common/salted_hash.h"
#include "vote_relay.h"
#include "cryptonote_basic/connection_context.h"
#include "common/pruning.h"
#include "net/levin_base.h"
#include "p2p/net_node_common.h"
#include <boost/circular_buffer.hpp>
#include <atomic>

PUSH_WARNINGS
DISABLE_VS_WARNINGS(4355)


namespace cryptonote
{

	class cryptonote_protocol_handler_base_pimpl;
	class cryptonote_protocol_handler_base {
		private:
			std::unique_ptr<cryptonote_protocol_handler_base_pimpl> mI;

		public:
			cryptonote_protocol_handler_base();
			virtual ~cryptonote_protocol_handler_base();
			void handler_request_blocks_history(std::list<crypto::hash>& ids); // before asking for list of objects, we can change the list still
			void handler_response_blocks_now(size_t packet_size);
			
			virtual double get_avg_block_size() = 0;
			virtual double estimate_one_block_size() noexcept; // for estimating size of blocks to download
	};

  // A payment that holds on the chain of the peer that passes it on does not have to hold on this node's, and the peer is
  // not to blame for that. But the node has to do nearly all of the work for a payment before it knows that
  // (tx_verification_context::m_costly), and a made-up one looks the same. So a peer is excused for a certain amount of
  // them only. The amount is that of its address (for IPv6 of the /64 network, as a host can take any address of it), so
  // that the peer gets no new one when it connects again.
  class excused_txs
  {
  public:
    static constexpr const std::size_t MAX_SIZE = 1024 * 1024;    // bytes from one address ...
    static constexpr const std::uint64_t TIME = 10 * 60 * 1000;   // ... in this time (milliseconds)

    // whether the peer is excused for one more, of this size
    bool excuse(const epee::net_utils::network_address &address, std::size_t size, std::uint64_t now);

  private:
    std::unordered_map<std::string, std::size_t> m_sizes;
    std::uint64_t m_since{0};
    boost::mutex m_mutex;
  };

  // (peers can name what they like)
  struct tx_name_hash { size_t operator()(uint64_t name) const { return tools::salted_hash<1>(&name); } };

  template<class t_core>
  class t_cryptonote_protocol_handler:  public i_cryptonote_protocol, cryptonote_protocol_handler_base
  { 
  public:
    typedef cryptonote_connection_context connection_context;
    typedef t_cryptonote_protocol_handler<t_core> cryptonote_protocol_handler;
    typedef CORE_SYNC_DATA payload_type;

    t_cryptonote_protocol_handler(t_core& rcore, nodetool::i_p2p_endpoint<connection_context>* p_net_layout, bool offline = false);

    BEGIN_INVOKE_MAP2(cryptonote_protocol_handler)
      const nobody_waits_after_error guard(*this, context, command == NOTIFY_REQUEST_CHAIN::ID || command == NOTIFY_REQUEST_GET_OBJECTS::ID || command == NOTIFY_REQUEST_HISTORY_PROOF::ID);
      HANDLE_NOTIFY_T2(NOTIFY_NEW_BLOCK, &cryptonote_protocol_handler::handle_notify_new_block)
      HANDLE_NOTIFY_T2(NOTIFY_NEW_TRANSACTIONS, &cryptonote_protocol_handler::handle_notify_new_transactions)
      HANDLE_NOTIFY_T2(NOTIFY_REQUEST_GET_OBJECTS, &cryptonote_protocol_handler::handle_request_get_objects)
      HANDLE_NOTIFY_T2(NOTIFY_RESPONSE_GET_OBJECTS, &cryptonote_protocol_handler::handle_response_get_objects)
      HANDLE_NOTIFY_T2(NOTIFY_REQUEST_CHAIN, &cryptonote_protocol_handler::handle_request_chain)
      HANDLE_NOTIFY_T2(NOTIFY_RESPONSE_CHAIN_ENTRY, &cryptonote_protocol_handler::handle_response_chain_entry)
      HANDLE_NOTIFY_T2(NOTIFY_NEW_FLUFFY_BLOCK, &cryptonote_protocol_handler::handle_notify_new_fluffy_block)			
      HANDLE_NOTIFY_T2(NOTIFY_REQUEST_FLUFFY_MISSING_TX, &cryptonote_protocol_handler::handle_request_fluffy_missing_tx)						
      HANDLE_NOTIFY_T2(NOTIFY_GET_TXPOOL_COMPLEMENT, &cryptonote_protocol_handler::handle_notify_get_txpool_complement)
      HANDLE_NOTIFY_T2(NOTIFY_POS_MESSAGES, &cryptonote_protocol_handler::handle_notify_pos_messages)
      HANDLE_NOTIFY_T2(NOTIFY_REQUEST_HISTORY_PROOF, &cryptonote_protocol_handler::handle_request_history_proof)
      HANDLE_NOTIFY_T2(NOTIFY_RESPONSE_HISTORY_PROOF, &cryptonote_protocol_handler::handle_response_history_proof)
      HANDLE_NOTIFY_T2(NOTIFY_POS_VOTE_NAMES, &cryptonote_protocol_handler::handle_notify_pos_vote_names)
      HANDLE_NOTIFY_T2(NOTIFY_REQUEST_POS_VOTES, &cryptonote_protocol_handler::handle_request_pos_votes)
      HANDLE_NOTIFY_T2(NOTIFY_RESPONSE_POS_VOTES, &cryptonote_protocol_handler::handle_response_pos_votes)
      HANDLE_NOTIFY_T2(NOTIFY_NEW_BLOCK_NAME, &cryptonote_protocol_handler::handle_notify_new_block_name)
      HANDLE_NOTIFY_T2(NOTIFY_BLOCKS_AT_ONCE, &cryptonote_protocol_handler::handle_notify_blocks_at_once)
      HANDLE_NOTIFY_T2(NOTIFY_TRANSACTION_NAMES, &cryptonote_protocol_handler::handle_notify_transaction_names)
      HANDLE_NOTIFY_T2(NOTIFY_REQUEST_TRANSACTIONS, &cryptonote_protocol_handler::handle_request_transactions)
    END_INVOKE_MAP2()

    bool on_idle();
    // every P2P_NAMES_INTERVAL: names of what is new, and requests for what has not come
    bool on_tick();
    // The peers of the public network are told the names of these transactions, those that have not named or sent them
    // themselves. They ask for what they do not have.
    void name_transactions(const std::vector<blobdata>& txs);
    bool init(const boost::program_options::variables_map& vm);
    bool deinit();
    void set_p2p_endpoint(nodetool::i_p2p_endpoint<connection_context>* p2p);
    //bool process_handshake_data(const blobdata& data, cryptonote_connection_context& context);
    bool process_payload_sync_data(const CORE_SYNC_DATA& hshd, cryptonote_connection_context& context, bool is_inital);
    // `what_is_kept`: also say which signatures and proofs of old blocks this node has (not over hidden networks: it tells a
    // node apart from others)
    bool get_payload_sync_data(epee::byte_slice& data, bool what_is_kept = true);
    bool get_payload_sync_data(CORE_SYNC_DATA& hshd, bool what_is_kept = true);
    bool on_callback(cryptonote_connection_context& context);
    t_core& get_core(){return m_core;}
    bool is_synchronized(){return m_synchronized;}
    void log_connections();
    std::list<connection_info> get_connections();
    const block_queue &get_block_queue() const { return m_block_queue; }
    std::uint64_t max_average_of_blocksize_in_queue()
    {
      std::vector<std::uint64_t> average_blocksize{0};
      m_block_queue.foreach([&](const cryptonote::block_queue::span &span)
      {
        average_blocksize.push_back(span.size / span.nblocks);
        return true; // we don't care about the return value
      });
      MINFO("Maximum average of blocksize for current batches : " << *std::max_element(average_blocksize.begin(), average_blocksize.end()));
      return *std::max_element(average_blocksize.begin(), average_blocksize.end());
    }
    void stop();
    void on_connection_close(cryptonote_connection_context &context);
    void set_max_out_peers(epee::net_utils::zone zone, unsigned int max) { CRITICAL_REGION_LOCAL(m_max_out_peers_lock); m_max_out_peers[zone] = max; }
    unsigned int get_max_out_peers(epee::net_utils::zone zone) const
    {
      CRITICAL_REGION_LOCAL(m_max_out_peers_lock);
      const auto it = m_max_out_peers.find(zone);
      if (it == m_max_out_peers.end())
      {
        MWARNING(epee::net_utils::zone_to_string(zone) << " max out peers not set, using default");
        return P2P_DEFAULT_CONNECTIONS_COUNT;
      }
      return it->second;
    }
    // the stripe (tools::get_pruning_stripe()) that a new peer should have, 0 if that does not matter
    uint32_t get_next_needed_pruning_stripe() const;
    bool no_sync() const { return m_no_sync; }
    void set_no_sync(bool value) { m_no_sync = value; }
    bool is_busy_syncing();

  private:
    // An error of this node's own can end the handling of a message or of a callback: its database cannot be
    // read, for example. No end of the connection may be left waiting then for what does not come:
    // - The peer has asked for something. The connection is closed, since the peer would soon hold it against
    //   this node that it does not answer.
    // - This node was about to ask the peer. Nothing would call the connection again. So it starts anew: it is
    //   called in standby, what was asked of it is free for all peers, and nothing counts of what is known
    //   about its peer's chain.
    class nobody_waits_after_error final
    {
    public:
      nobody_waits_after_error(t_cryptonote_protocol_handler& handler, cryptonote_connection_context& context, bool peer_waits = false)
        : m_handler(handler), m_context(context), m_peer_waits(peer_waits), m_exceptions(std::uncaught_exceptions()) {}
      ~nobody_waits_after_error()
      {
        if (std::uncaught_exceptions() > m_exceptions)
          try { release(); } catch (...) { /* the first error is the one to report */ }
      }
      nobody_waits_after_error(const nobody_waits_after_error&) = delete;
      nobody_waits_after_error& operator=(const nobody_waits_after_error&) = delete;
    private:
      void release()
      {
        if (m_context.m_state == cryptonote_connection_context::state_synchronizing && m_context.m_last_request_time.is_not_a_date_time())
        {
          m_handler.m_block_queue.flush_spans(m_context.m_connection_id);
          m_context.m_requested_objects.clear();
          m_context.m_needed_objects.clear();
          m_context.m_last_response_height = 0;
          m_context.m_last_known_hash = crypto::null_hash;
          m_context.m_state = cryptonote_connection_context::state_standby;
        }
        if (m_peer_waits)
          m_handler.drop_connection(m_context, false, false);
      }
      t_cryptonote_protocol_handler& m_handler;
      cryptonote_connection_context& m_context;
      const bool m_peer_waits;
      const int m_exceptions;
    };

    //----------------- commands handlers ----------------------------------------------
    int handle_notify_new_block(int command, NOTIFY_NEW_BLOCK::request& arg, cryptonote_connection_context& context);
    int handle_notify_new_transactions(int command, NOTIFY_NEW_TRANSACTIONS::request& arg, cryptonote_connection_context& context);
    int handle_notify_pos_messages(int command, NOTIFY_POS_MESSAGES::request& arg, cryptonote_connection_context& context);
    int handle_request_get_objects(int command, NOTIFY_REQUEST_GET_OBJECTS::request& arg, cryptonote_connection_context& context);
    int handle_response_get_objects(int command, NOTIFY_RESPONSE_GET_OBJECTS::request& arg, cryptonote_connection_context& context);
    int handle_request_chain(int command, NOTIFY_REQUEST_CHAIN::request& arg, cryptonote_connection_context& context);
    int handle_response_chain_entry(int command, NOTIFY_RESPONSE_CHAIN_ENTRY::request& arg, cryptonote_connection_context& context);
    int handle_notify_new_fluffy_block(int command, NOTIFY_NEW_FLUFFY_BLOCK::request& arg, cryptonote_connection_context& context);
    int handle_request_fluffy_missing_tx(int command, NOTIFY_REQUEST_FLUFFY_MISSING_TX::request& arg, cryptonote_connection_context& context);
    int handle_notify_get_txpool_complement(int command, NOTIFY_GET_TXPOOL_COMPLEMENT::request& arg, cryptonote_connection_context& context);
    int handle_request_history_proof(int command, NOTIFY_REQUEST_HISTORY_PROOF::request& arg, cryptonote_connection_context& context);
    int handle_response_history_proof(int command, NOTIFY_RESPONSE_HISTORY_PROOF::request& arg, cryptonote_connection_context& context);
    int handle_notify_pos_vote_names(int command, NOTIFY_POS_VOTE_NAMES::request& arg, cryptonote_connection_context& context);
    int handle_request_pos_votes(int command, NOTIFY_REQUEST_POS_VOTES::request& arg, cryptonote_connection_context& context);
    int handle_response_pos_votes(int command, NOTIFY_RESPONSE_POS_VOTES::request& arg, cryptonote_connection_context& context);
    int handle_notify_new_block_name(int command, NOTIFY_NEW_BLOCK_NAME::request& arg, cryptonote_connection_context& context);
    int handle_notify_blocks_at_once(int command, NOTIFY_BLOCKS_AT_ONCE::request& arg, cryptonote_connection_context& context);
    int handle_notify_transaction_names(int command, NOTIFY_TRANSACTION_NAMES::request& arg, cryptonote_connection_context& context);
    int handle_request_transactions(int command, NOTIFY_REQUEST_TRANSACTIONS::request& arg, cryptonote_connection_context& context);
		
    //----------------- i_bc_protocol_layout ---------------------------------------
    virtual bool relay_block(NOTIFY_NEW_BLOCK::request& arg, cryptonote_connection_context& exclude_context);
    virtual bool relay_transactions(NOTIFY_NEW_TRANSACTIONS::request& arg, cryptonote_connection_context& exclude_context);
    virtual bool relay_pos_messages(NOTIFY_POS_MESSAGES::request& arg, cryptonote_connection_context& exclude_context);
    virtual bool is_chain_synchronized() const;
    //----------------------------------------------------------------------------------
    //bool get_payload_sync_data(HANDSHAKE_DATA::request& hshd, cryptonote_connection_context& context);
    void send_initial_chain_request(cryptonote_connection_context& context);
    void send_chain_request(cryptonote_connection_context& context, NOTIFY_REQUEST_CHAIN::request& request);
    bool request_missing_objects(cryptonote_connection_context& context, bool check_having_blocks, bool force_next_span = false);
    bool on_connection_synchronized();
    // finds out from this node's chain itself whether it is behind, when that is not known otherwise; part of the regular work
    void see_if_synchronized();
    // no connection is in a state of fetching its peer's chain, and no blocks that came that way wait to be added
    bool no_peer_ahead() const;
    bool should_download_next_span(cryptonote_connection_context& context) const;
    // What this node needs of the blocks that it fetches. Nodes do not keep everything of old proof of stake blocks: their
    // signatures go after two weeks, and the proofs in their payments after a day, but for those of one stripe of eight.
    struct block_needs
    {
      uint64_t vouched_height;      // the trusted block vouches for those up to here (cryptonote_core/trusted_history.h)
      uint64_t newest_height;       // from here on every node has the proofs,
      uint32_t pruning_seed;        // and before it this one only those of its stripe (0: all)
      uint64_t without_proofs_to;   // below this height nobody had them
      bool signatures(uint64_t height) const { return height > vouched_height; }
      bool proofs(uint64_t height) const
      {
        return height > vouched_height
            || (height >= without_proofs_to && (height >= newest_height || tools::has_unpruned_block(height, CRYPTONOTE_MAX_BLOCK_NUMBER, pruning_seed)));
      }
      // what of it a peer does not have, as the peer says (cryptonote_connection_context::lack)
      uint32_t get_lack(const cryptonote_connection_context& context, uint64_t height) const;
    };
    block_needs get_block_needs() const;
    // Whether a connected peer other than this one, and not done with the download, has what is needed of the block at a height.
    bool somebody_has(uint64_t height, const block_needs& needs, const boost::uuids::uuid& except) const;
    // A part of the regular work: if for a while no peer could give this node the next blocks, it says what is missing and
    // makes room for other peers.
    bool look_for_help();
    void drop_connection(cryptonote_connection_context &context, bool add_fail, bool flush_all_spans);
    void drop_connection_with_score(cryptonote_connection_context &context, unsigned int score, bool flush_all_spans);
    void drop_connection(const boost::uuids::uuid&);
    void hit_score(cryptonote_connection_context &context, int32_t score);
    // Whether a block is to be passed on to other nodes unasked. Of the blocks that one proposer
    // signs for one slot only the first one that gets here is, and only once: such a proposer cannot
    // make the network carry them all, and nobody can make this node pass on one again and again.
    bool may_pass_on(const blobdata &block_blob);
    // Of the blocks that one proposer signs for one slot a node keeps only a few. The others could be
    // sent again and again, and each time they would get their whole check and push out another one
    // (m_pos_surplus). So these blocks are counted for the address that they come from, and after a
    // certain number of them the next ones are refused without a look at them. An honest node passes
    // on at most one block of a proposer for a slot, so the first one is not counted and is never
    // refused. It gives more of them only by way of the download, when blocks of its chain were pushed
    // out here meanwhile. A host can take any address of its /64 network of IPv6, so such a network is
    // counted as well. But there can be honest nodes in it: they are not blamed for what others sent, and
    // they must be able to bring the chain when one of these blocks is on it, so what this node has asked
    // for is judged by the address alone. (A host with many addresses gets a hundred checks for each one
    // that way. It has an end: a block for a slot before the final checkpoint is refused without a check.)
    enum class refusal { none, by_network, by_address };
    void count_surplus_block(const epee::net_utils::network_address &address, const blobdata &block_blob);
    refusal is_refused(const epee::net_utils::network_address &address, const blobdata &block_blob);
    // For a block that comes without being asked for: true if it is not to be looked at.
    bool refuse_block(cryptonote_connection_context &context, const blobdata &block_blob);
    bool kick_idle_peers();
    bool check_standby_peers();
    bool update_sync_search();
    int try_add_next_blocks(cryptonote_connection_context &context);
    // The database could not write blocks (a full disk, for example). Every try costs as much as adding
    // them, and all that is held in memory about the chain's end is worked out again after it. So no
    // blocks from peers are added for a while: for as long as the try took that began at `started`, or longer.
    void pause_adding_blocks(uint64_t started);
    // that is so, or this node does not know the state of its chain's end and can judge no block
    bool adding_blocks_pauses() const;
    // the same, or it is only those of the queue that wait
    bool queue_pauses() const;
    // A thread has something to do for the blocks that the queue has next: they can be added, or they have to
    // go, unless their parent is still to come from a peer. Also gives the connection that they came from.
    bool next_blocks_are_due(boost::uuids::uuid &connection_id) const;
    // that is so, and no thread is adding blocks (one that does goes on with them by itself)
    bool next_blocks_need_a_thread(boost::uuids::uuid &connection_id);
    bool request_txpool_complement(cryptonote_connection_context &context);
    // Whether votes and the other messages of the validators from this peer are looked at now.
    bool takes_pos_messages(const cryptonote_connection_context &context);
    // Has votes from a peer checked, and those that are new passed on. False if one of them can be no node's vote.
    bool take_votes(const std::vector<vote_relay::vote> &votes, cryptonote_connection_context &context);
    void send_vote_messages(std::vector<vote_relay::message> messages);

    // New blocks: every node asks a few of its peers to send it theirs at once, and the others only tell it their names.
    // So nearly always a block comes without delay, and only a few times. If it does not come that way, one of those that
    // have named it is asked for it. That one was faster than all that send their blocks at once, so it takes the place of
    // one of them.
    typedef wanted_list<crypto::hash, boost::uuids::uuid, std::hash<crypto::hash>, boost::hash<boost::uuids::uuid>> wanted_blocks;
    struct peer
    {
      boost::uuids::uuid id;
      bool chosen_by_us;    // an outgoing connection
      bool shaken_hands;
      bool usable;          // it is up to date, and on this node's chain
    };
    // a part of on_tick()
    void look_after_blocks(const std::vector<peer> &peers, uint64_t now);
    void prefer_as_block_sender(const cryptonote_connection_context &context);
    void ask_for_blocks_at_once(const boost::uuids::uuid &peer, bool at_once);
    // the block is here, or this node does not want it
    void no_block_wanted(const crypto::hash &id);

    // Payments by their names. Who names one first is asked for it at once.
    typedef wanted_list<uint64_t, boost::uuids::uuid, tx_name_hash, boost::hash<boost::uuids::uuid>> wanted_txs;
    // a part of on_tick()
    void look_after_transactions(const std::vector<peer> &peers, uint64_t now);
    void ask_for_transactions(const wanted_txs::requests &requests);
    // these are here, or this node does not want them
    void no_transactions_wanted(const std::vector<crypto::hash> &ids);

    // a message to one peer of the public network, from any thread
    template<class t_parameter>
    void send_to_peer(const boost::uuids::uuid &peer, typename t_parameter::request &arg)
    {
      epee::levin::message_writer out{1024};
      epee::serialization::store_t_to_binary(arg, out.buffer);
      m_p2p->relay_notify_to_list(t_parameter::ID, std::move(out), std::vector<std::pair<epee::net_utils::zone, boost::uuids::uuid>>(1, std::make_pair(epee::net_utils::zone::public_, peer)));
    }

    t_core& m_core;

    nodetool::p2p_endpoint_stub<connection_context> m_p2p_stub;
    nodetool::i_p2p_endpoint<connection_context>* m_p2p;
    std::atomic<uint32_t> m_syncronized_connections_count;
    std::atomic<bool> m_synchronized;
    std::atomic<bool> m_stopping;
    std::atomic<bool> m_no_sync;
    std::atomic<bool> m_ask_for_txpool_complement;
    boost::mutex m_sync_lock;
    block_queue m_block_queue;
    boost::mutex m_check_span_queue_mutex;
    std::map<uint64_t, std::set<uint64_t>> m_passed_on;  // by slot: the proposers of whose blocks one was passed on
    crypto::hash m_passed_on_anchor{};                   // the block that these slots are counted from
    boost::mutex m_passed_on_mutex;
    struct surplus_sender
    {
      std::set<std::pair<uint64_t, uint64_t>> proposals;   // the slots and proposers of its surplus blocks
      size_t repeated = 0;                                 // how many of the blocks were not the first one of their proposer for their slot
    };
    std::unordered_map<std::string, surplus_sender> m_surplus_senders;   // by address, and by /64 network; see count_surplus_block
    uint64_t m_surplus_senders_since{0};                   // when the count began (misc_utils::get_tick_count())
    boost::mutex m_surplus_senders_mutex;
    excused_txs m_excused_txs;
    vote_relay m_vote_relay;
    wanted_blocks m_wanted_blocks;
    std::vector<boost::uuids::uuid> m_block_senders;       // those that were asked to send their new blocks at once
    uint64_t m_blocks_last_look{0};
    boost::mutex m_wanted_blocks_mutex;                    // for these three
    wanted_txs m_wanted_txs;
    std::vector<uint64_t> m_new_tx_names;                  // not told to the peers yet
    uint64_t m_txs_last_look{0}, m_txs_last_names{0};
    boost::mutex m_wanted_txs_mutex;                       // for these four
    std::atomic<uint64_t> m_failed_write_pause_end{0};  // see pause_adding_blocks() (misc_utils::get_tick_count())
    std::atomic<uint64_t> m_queue_pause_end{0};  // blocks of the queue wait that could not be added: they are not tried again before this moment
    boost::mutex m_announced_block_mutex;   // held while an announced block is added
    uint64_t m_last_look{0};                // see_if_synchronized(): when it was called last (misc_utils::get_tick_count()),
    crypto::hash m_still_top_id{};          // the chain's top block then,
    uint64_t m_still_for{0};                // for how many milliseconds it had been that while there were peers,
    std::atomic<bool> m_stands_still{false};  // and whether that was long enough to say that no peer has more
    std::atomic<uint64_t> m_without_proofs_to{0};  // see block_needs
    uint64_t m_no_help_since{0};            // look_for_help(): since when no peer could give the next blocks (misc_utils::get_tick_count()),
    uint64_t m_no_help_height{0};           // the chain's height then,
    std::atomic<uint64_t> m_no_help_told{0};  // and when that was said last
    epee::math_helper::once_a_time_seconds<5> m_help_checker;
    epee::math_helper::once_a_time_seconds<8> m_idle_peer_kicker;
    epee::math_helper::once_a_time_milliseconds<100> m_standby_checker;
    epee::math_helper::once_a_time_seconds<101> m_sync_search_checker;
    std::unordered_map<epee::net_utils::zone, unsigned int> m_max_out_peers;
    mutable epee::critical_section m_max_out_peers_lock;

    // Values for sync time estimates
    boost::posix_time::ptime m_sync_start_time;
    boost::posix_time::ptime m_period_start_time;
    uint64_t m_sync_start_height = 0;
    uint64_t m_period_start_height;
    uint64_t m_sync_spans_downloaded;
    uint64_t get_estimated_remaining_sync_seconds(uint64_t current_blockchain_height, uint64_t target_blockchain_height);
    std::string get_periodic_sync_estimate(uint64_t current_blockchain_height, uint64_t target_blockchain_height);

    boost::mutex m_buffer_mutex;
    double get_avg_block_size();
    boost::circular_buffer<size_t> m_avg_buffer = boost::circular_buffer<size_t>(10);

    template<class t_parameter>
      bool post_notify(typename t_parameter::request& arg, cryptonote_connection_context& context)
      {
        LOG_PRINT_L2("[" << epee::net_utils::print_connection_context_short(context) << "] post " << typeid(t_parameter).name() << " -->");

        epee::levin::message_writer out{256 * 1024}; // optimize for block responses
        epee::serialization::store_t_to_binary(arg, out.buffer);
        //handler_response_blocks_now(blob.size()); // XXX
        return m_p2p->invoke_notify_to_peer(t_parameter::ID, std::move(out), context);
      }
  };

} // namespace

POP_WARNINGS
