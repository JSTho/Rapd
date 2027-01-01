// Copyright (c) 2026, The Rapd Project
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

#pragma once

#include <chrono>
#include <cstdint>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

#include "net/http_client.h"
#include "wipeable_string.h"

// A client of Monero's wallet program (monero-wallet-rpc): the calls that the savings account needs.
namespace savings
{
  // What a call failed with: the program's own words where it gave some.
  struct rpc_error: public std::runtime_error
  {
    rpc_error(const std::string &what, int64_t code = 0, bool no_connection = false)
      : std::runtime_error(what), code(code), no_connection(no_connection) {}
    int64_t code;         // the program's error code, 0 if it gave none
    bool no_connection;   // the program was not reached at all
  };

  struct monero_balance
  {
    uint64_t balance = 0;
    uint64_t unlocked_balance = 0;
    uint64_t blocks_to_unlock = 0;
  };

  struct monero_transfer
  {
    std::string txid;
    std::string type;      // in, out, pending, pool, failed, block
    uint64_t amount = 0;
    uint64_t fee = 0;
    uint64_t height = 0;
    uint64_t timestamp = 0;
    uint64_t confirmations = 0;
    uint64_t unlock_time = 0;
    bool locked = false;
    std::string address;
    uint32_t subaddr_minor = 0;
  };

  struct monero_sent
  {
    std::vector<std::string> txids;
    uint64_t amount = 0;
    uint64_t fee = 0;
  };

  // A transaction that was made and is not sent yet.
  struct monero_prepared
  {
    std::string txid;
    uint64_t amount = 0;
    uint64_t fee = 0;
    std::string metadata;  // what relay() sends
  };

  class monero_wallet_rpc_client
  {
  public:
    monero_wallet_rpc_client();
    // Where the program listens and its login, and how it is reached: with ssl, over TLS, and only if the program
    // shows the certificate that the options name (see savings_wallet::start). Nothing is sent yet.
    void set_server(const std::string &host, uint16_t port, const std::string &user, const epee::wipeable_string &password,
        epee::net_utils::ssl_options_t ssl = epee::net_utils::ssl_support_t::e_ssl_support_disabled);

    // Every call throws rpc_error.
    uint32_t get_version();
    // Makes the wallet file `filename` (in the program's wallet folder) from keys, and opens it.
    void generate_from_keys(const std::string &filename, const epee::wipeable_string &password, const std::string &address,
        const epee::wipeable_string &spend_key_hex, const epee::wipeable_string &view_key_hex, uint64_t restore_height);
    void open_wallet(const std::string &filename, const epee::wipeable_string &password);
    void close_wallet();
    void store();
    // Ends the program (it saves the open wallet first).
    void stop_wallet();
    std::string get_main_address();
    std::string create_address(const std::string &label, uint32_t &index);
    // Whether the open wallet has this address.
    bool is_own_address(const std::string &address);
    monero_balance get_balance();
    uint64_t get_height();
    void refresh();
    void set_auto_refresh(bool enable, uint32_t period_seconds);
    // One payment. With do_not_relay the transaction is only made, to learn its fee.
    monero_sent transfer(const std::string &address, uint64_t amount, bool do_not_relay);
    // One payment, made and not sent: relay() sends it.
    monero_prepared prepare_transfer(const std::string &address, uint64_t amount);
    // Sends a transaction that prepare_transfer made: its hash.
    std::string relay(const std::string &metadata);
    // How many blocks deep a transaction of the wallet is: 0 while it is in no block, -1 if the wallet does not
    // know it or has given it up.
    int64_t get_confirmations(const std::string &txid);
    // Everything that can be spent, to one address.
    monero_sent sweep_all(const std::string &address, bool do_not_relay);
    // The wallet's history, newest last.
    std::vector<monero_transfer> get_transfers(bool in, bool out, bool pending, bool pool);
    // A note that the wallet file keeps under a name. get: false if the wallet has no note of that name.
    void set_attribute(const std::string &key, const std::string &value);
    bool get_attribute(const std::string &key, std::string &value);

  private:
    template<class t_request, class t_response>
    void invoke(const std::string &method, const t_request &req, t_response &res, std::chrono::milliseconds timeout);

    std::mutex m_mutex;
    epee::net_utils::http::http_simple_client m_http;
  };

  // The height of a Monero node's chain, asked from the node itself at `address` (host:port, or with http://).
  // False if the node could not be asked.
  bool get_monero_daemon_height(const std::string &address, uint64_t &height, std::string &err);
}
