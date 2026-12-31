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

#include <memory>
#include <string>

#include "child_process.h"
#include "monero_wallet_rpc.h"
#include "savings_keys.h"

// The savings account of a Rapidly wallet: a Monero wallet, kept by Monero's own wallet program
// (monero-wallet-rpc), which the Rapidly wallet starts, drives and stops.
namespace savings
{
  struct savings_config
  {
    cryptonote::network_type monero_nettype = cryptonote::MAINNET;
    // The Rapidly wallet's file: the savings account's files are beside it, as <file>.savings and <file>.savings.keys
    std::string wallet_file;
    // Monero's wallet program: a path, or a name looked for beside the Rapidly wallet program and on PATH
    std::string wallet_rpc_program = "monero-wallet-rpc";
    std::string program_dir;
    // The Monero node (host:port). Empty: Monero's default on this computer.
    std::string daemon_address;
    bool trusted_daemon = false;
    bool offline = false;
    // A file of more options for monero-wallet-rpc (one name=value a line), such as a proxy or the node's login
    std::string extra_config_file;
  };

  // The default address of a Monero node on this computer.
  std::string default_monero_daemon_address(cryptonote::network_type monero_nettype);

  class savings_wallet
  {
  public:
    savings_wallet();
    ~savings_wallet();

    // Whether the savings account of this wallet file was made already (its files exist).
    static bool exists(const std::string &wallet_file);
    static std::string file_name(const std::string &wallet_file); // <wallet_file>.savings

    // Starts Monero's wallet program and opens the savings account in it, making it first if `create` (then the
    // chain is read from `restore_height` on). False with the reason in err; nothing is left running then.
    bool start(const savings_config &config, const crypto::secret_key &rapidly_spend_secret, bool create, uint64_t restore_height, std::string &err);
    // The height of the Monero chain from which the account reads it: what it was made with, or restored with.
    // False if the account's file does not say. Throws rpc_error.
    bool read_from_height(uint64_t &height);
    // Saves the account and ends the program.
    void stop();
    // Started, and the program is still there.
    bool running();

    const savings_config &config() const { return m_config; }
    const std::string &address() const { return m_address; }
    // The calls of the program: they throw rpc_error.
    monero_wallet_rpc_client &rpc() { return *m_rpc; }

  private:
    bool wait_until_ready(std::string &err);

    savings_config m_config;
    std::unique_ptr<monero_wallet_rpc_client> m_rpc;
    child_process m_child;
    std::string m_address;
    bool m_started;
  };
}
