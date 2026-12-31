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

#include "savings_wallet.h"

#include <chrono>
#include <fstream>
#include <thread>
#include <boost/filesystem.hpp>

#include "crypto/crypto.h"
#include "misc_log_ex.h"
#include "string_tools.h"

#undef RAPIDLY_DEFAULT_LOG_CATEGORY
#define RAPIDLY_DEFAULT_LOG_CATEGORY "wallet.savings"

namespace savings
{
  namespace
  {
    // the name of the note in the Monero wallet's file that says from which height the account reads the chain
    const char READ_FROM_ATTRIBUTE[] = "rapidly.read_from_height";

    epee::wipeable_string key_hex(const crypto::secret_key &key)
    {
      static const char digits[] = "0123456789abcdef";
      epee::wipeable_string r;
      r.reserve(64);
      const unsigned char *p = reinterpret_cast<const unsigned char*>(&unwrap(unwrap(key)));
      for (size_t i = 0; i < sizeof(crypto::secret_key); ++i)
      {
        r.push_back(digits[p[i] >> 4]);
        r.push_back(digits[p[i] & 15]);
      }
      return r;
    }

    std::string random_hex(size_t bytes)
    {
      std::string raw(bytes, '\0');
      crypto::rand(bytes, reinterpret_cast<uint8_t*>(&raw[0]));
      return epee::string_tools::buff_to_hex_nodelimer(raw);
    }

    // A file that only the user can read, with this content. The login of the Monero wallet program goes to the
    // program this way and not on its command line, which every user of the computer can read.
    bool write_private_file(const boost::filesystem::path &path, const std::string &content)
    {
      namespace fs = boost::filesystem;
      boost::system::error_code ec;
      fs::remove(path, ec);
      {
        std::ofstream create(path.string(), std::ios::binary | std::ios::trunc);
        if (!create)
          return false;
      }
      fs::permissions(path, fs::owner_read | fs::owner_write, ec);
      if (ec)
        return false;
      std::ofstream out(path.string(), std::ios::binary | std::ios::trunc);
      out << content;
      out.close();
      return out.good();
    }
  }

  std::string default_monero_daemon_address(cryptonote::network_type monero_nettype)
  {
    switch (monero_nettype)
    {
      case cryptonote::TESTNET: return "127.0.0.1:28081";
      case cryptonote::STAGENET: return "127.0.0.1:38081";
      default: return "127.0.0.1:18081";
    }
  }

  savings_wallet::savings_wallet(): m_rpc(new monero_wallet_rpc_client()), m_started(false)
  {
  }

  savings_wallet::~savings_wallet()
  {
    try { stop(); } catch (...) {}
  }

  std::string savings_wallet::file_name(const std::string &wallet_file)
  {
    return wallet_file + ".savings";
  }

  bool savings_wallet::exists(const std::string &wallet_file)
  {
    boost::system::error_code ec;
    return boost::filesystem::exists(file_name(wallet_file) + ".keys", ec);
  }

  bool savings_wallet::wait_until_ready(std::string &err)
  {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(90);
    while (true)
    {
      if (!m_child.running())
      {
        err = "Monero's wallet program ended right after it was started: see " + file_name(m_config.wallet_file) + ".log";
        return false;
      }
      try
      {
        m_rpc->get_version();
        return true;
      }
      catch (const rpc_error &e)
      {
        if (!e.no_connection)
        {
          err = e.what();
          return false;
        }
      }
      if (std::chrono::steady_clock::now() >= deadline)
      {
        err = "Monero's wallet program did not answer within 90 seconds";
        return false;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
  }

  bool savings_wallet::start(const savings_config &config, const crypto::secret_key &rapidly_spend_secret, bool create, uint64_t restore_height, std::string &err)
  {
    namespace fs = boost::filesystem;
    if (m_started)
    {
      err = "the savings account is open already";
      return false;
    }
    m_config = config;
    if (m_config.wallet_file.empty())
    {
      err = "the wallet has no file";
      return false;
    }
    const bool have_file = exists(m_config.wallet_file);
    if (create && have_file)
    {
      err = "the savings account's file exists already: " + file_name(m_config.wallet_file) + ".keys";
      return false;
    }
    if (!create && !have_file)
    {
      err = "the savings account's file is not there: " + file_name(m_config.wallet_file) + ".keys";
      return false;
    }
    const std::string program = find_program(m_config.wallet_rpc_program, m_config.program_dir);
    if (program.empty())
    {
      err = "Monero's wallet program (" + m_config.wallet_rpc_program + ") was not found: install Monero's command line tools, or name the program with --monero-wallet-rpc";
      return false;
    }

    const fs::path wallet_path = fs::absolute(fs::path(m_config.wallet_file));
    const fs::path dir = wallet_path.parent_path();
    const std::string name = wallet_path.filename().string() + ".savings";
    const uint16_t port = find_free_local_port();
    if (port == 0)
    {
      err = "no free port on this computer for Monero's wallet program";
      return false;
    }
    const std::string user = "rapidly";
    const std::string login_password = random_hex(32);

    std::string options;
    options += "rpc-bind-ip=127.0.0.1\n";
    options += "rpc-bind-port=" + std::to_string(port) + "\n";
    options += "rpc-login=" + user + ":" + login_password + "\n";
    options += "wallet-dir=" + dir.string() + "\n";
    options += "log-file=" + (dir / (name + ".log")).string() + "\n";
    options += "non-interactive=1\n";
    if (m_config.monero_nettype == cryptonote::TESTNET)
      options += "testnet=1\n";
    else if (m_config.monero_nettype == cryptonote::STAGENET)
      options += "stagenet=1\n";
    if (m_config.offline)
      options += "offline=1\n";
    else
    {
      options += "daemon-address=" + (m_config.daemon_address.empty() ? default_monero_daemon_address(m_config.monero_nettype) : m_config.daemon_address) + "\n";
      options += m_config.trusted_daemon ? "trusted-daemon=1\n" : "untrusted-daemon=1\n";
    }
    if (!m_config.extra_config_file.empty())
    {
      std::ifstream extra(m_config.extra_config_file);
      if (!extra)
      {
        err = "could not read " + m_config.extra_config_file;
        return false;
      }
      std::string line;
      while (std::getline(extra, line))
        options += line + "\n";
    }
    const fs::path options_file = dir / (name + ".options");
    if (!write_private_file(options_file, options))
    {
      err = "could not write " + options_file.string();
      return false;
    }
    memwipe(&options[0], options.size());

    std::string start_err;
    const bool child_ok = m_child.start(program, {"--config-file", options_file.string()}, std::string(), start_err);
    m_rpc.reset(new monero_wallet_rpc_client());
    m_rpc->set_server("127.0.0.1", port, user, epee::wipeable_string(login_password.data(), login_password.size()));
    bool ok = child_ok && wait_until_ready(start_err);
    boost::system::error_code ec;
    fs::remove(options_file, ec);
    if (!ok)
    {
      m_child.stop(5);
      err = start_err;
      return false;
    }

    // the keys, and the password of the file: all from the Rapidly wallet's spend key
    const monero_keys keys = derive_monero_keys(rapidly_spend_secret, monero_wallet_kind::savings, m_config.monero_nettype);
    const std::string expected_address = monero_address(keys, m_config.monero_nettype);
    const epee::wipeable_string file_password = derive_secret_text(rapidly_spend_secret, "savings file password");
    try
    {
      if (create)
        m_rpc->generate_from_keys(name, file_password, expected_address, key_hex(keys.spend_secret), key_hex(keys.view_secret), restore_height);
      else
        m_rpc->open_wallet(name, file_password);
      m_address = m_rpc->get_main_address();
      if (m_address != expected_address)
        throw rpc_error("the savings account's file belongs to another wallet (its address is " + m_address + ", this wallet's is " + expected_address + ")");
      if (create)
      {
        // Written into the account's file: a swap wallet that is made later reads the chain from the same height
        // (see read_from_height). An account without the note works as well.
        try
        {
          m_rpc->set_attribute(READ_FROM_ATTRIBUTE, std::to_string(restore_height));
          m_rpc->store();
        }
        catch (const rpc_error &e)
        {
          MWARNING("The height from which the savings account reads the chain could not be written into its file: " << e.what());
        }
      }
    }
    catch (const rpc_error &e)
    {
      err = e.what();
      try { m_rpc->stop_wallet(); } catch (...) {}
      m_child.stop(10);
      m_address.clear();
      return false;
    }
    m_started = true;
    return true;
  }

  bool savings_wallet::read_from_height(uint64_t &height)
  {
    std::string text;
    if (!m_started || !m_rpc->get_attribute(READ_FROM_ATTRIBUTE, text) || text.empty() || text.size() > 19)
      return false;
    uint64_t h = 0;
    for (char c : text)
    {
      if (c < '0' || c > '9')
        return false;
      h = h * 10 + static_cast<uint64_t>(c - '0');
    }
    height = h;
    return true;
  }

  void savings_wallet::stop()
  {
    if (!m_started && !m_child.running())
      return;
    try
    {
      m_rpc->stop_wallet(); // saves, then the program ends by itself
    }
    catch (const std::exception &e)
    {
      MWARNING("Monero's wallet program could not be asked to end: " << e.what());
    }
    m_child.stop(30);
    m_started = false;
  }

  bool savings_wallet::running()
  {
    return m_started && m_child.running();
  }
}
