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
#include <memory>
#include <thread>
#include <boost/algorithm/string/trim.hpp>
#include <boost/filesystem.hpp>
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "crypto/crypto.h"
#include "files.h"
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

    std::string bio_text(BIO *bio)
    {
      char *data = nullptr;
      const long size = BIO_get_mem_data(bio, &data);
      return size > 0 && data ? std::string(data, static_cast<size_t>(size)) : std::string();
    }

    // A key and a certificate of its own for one start of Monero's wallet program, and the certificate's SHA-256.
    // The program shows the certificate, and the client speaks only to a program that shows it (TLS with the
    // certificate pinned): another user of the computer who takes the program's port first learns nothing, not the
    // keys that make the account, not the password of its file, not the login. P-256, made anew each time.
    bool make_tls_identity(std::string &key_pem, std::string &cert_pem, std::vector<uint8_t> &sha256)
    {
      std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(nullptr, &EVP_PKEY_free);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
      pkey.reset(EVP_EC_gen("P-256"));
#else
      {
        EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
        if (ec)
        {
          EC_KEY_set_asn1_flag(ec, OPENSSL_EC_NAMED_CURVE);
          pkey.reset(EVP_PKEY_new());
          if (!EC_KEY_generate_key(ec) || !pkey || EVP_PKEY_assign_EC_KEY(pkey.get(), ec) != 1)
          {
            EC_KEY_free(ec);
            pkey.reset();
          }
        }
      }
#endif
      if (!pkey)
        return false;
      std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), &X509_free);
      if (!cert)
        return false;
      std::vector<unsigned char> serial(16);
      crypto::rand(serial.size(), serial.data());
      serial[0] &= 0x7f;
      std::unique_ptr<BIGNUM, decltype(&BN_free)> serial_bn(BN_bin2bn(serial.data(), serial.size(), nullptr), &BN_free);
      X509_NAME *name = X509_get_subject_name(cert.get());
      if (!serial_bn || !BN_to_ASN1_INTEGER(serial_bn.get(), X509_get_serialNumber(cert.get()))
          || X509_set_version(cert.get(), 2) != 1
          || !X509_gmtime_adj(X509_get_notBefore(cert.get()), -3600)
          || !X509_gmtime_adj(X509_get_notAfter(cert.get()), 3600L * 24 * 3650)
          || !name || X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0) != 1
          || X509_set_issuer_name(cert.get(), name) != 1
          || X509_set_pubkey(cert.get(), pkey.get()) != 1
          || X509_sign(cert.get(), pkey.get(), EVP_sha256()) == 0)
        return false;
      std::unique_ptr<BIO, decltype(&BIO_free)> key_bio(BIO_new(BIO_s_mem()), &BIO_free), cert_bio(BIO_new(BIO_s_mem()), &BIO_free);
      if (!key_bio || !cert_bio
          || PEM_write_bio_PrivateKey(key_bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1
          || PEM_write_bio_X509(cert_bio.get(), cert.get()) != 1)
        return false;
      key_pem = bio_text(key_bio.get());
      cert_pem = bio_text(cert_bio.get());
      // the memory BIO's copy of the key
      BIO_reset(key_bio.get());
      unsigned char digest[EVP_MAX_MD_SIZE];
      unsigned int size = 0;
      if (key_pem.empty() || cert_pem.empty() || !X509_digest(cert.get(), EVP_sha256(), digest, &size) || size != 32)
        return false;
      sha256.assign(digest, digest + size);
      return true;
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

    // What the program writes is the user's alone: the umask of the program (child_process) makes new files so,
    // and files that an older version left readable by others are made so here. Its log names the account's address.
    for (const std::string &file : {name, name + ".keys", name + ".address.txt", name + ".log"})
      make_file_private((dir / file).string());
    {
      boost::system::error_code ec;
      for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec))
      {
        // the logs that were set aside when they grew large: <name>.log-<time>
        const std::string f = it->path().filename().string();
        if (f.compare(0, name.size() + 5, name + ".log-") == 0)
          make_file_private(it->path().string());
      }
    }

    // TLS with a certificate made for this start: the client speaks only to the program that was given it
    const fs::path key_file = dir / (name + ".tls-key"), cert_file = dir / (name + ".tls-cert");
    std::vector<uint8_t> fingerprint;
    {
      std::string key_pem, cert_pem;
      const bool made = make_tls_identity(key_pem, cert_pem, fingerprint);
      const bool written = made && write_private_file(key_file.string(), key_pem) && write_private_file(cert_file.string(), cert_pem);
      if (!key_pem.empty())
        memwipe(&key_pem[0], key_pem.size());
      if (!written)
      {
        boost::system::error_code ec;
        fs::remove(key_file, ec);
        fs::remove(cert_file, ec);
        err = made ? "could not write " + key_file.string() : "could not make a certificate for the link to Monero's wallet program";
        return false;
      }
    }
    // the key and the certificate are read by both sides when they start: then they go
    const auto remove_tls_files = [&key_file, &cert_file]()
    {
      boost::system::error_code ec;
      fs::remove(key_file, ec);
      fs::remove(cert_file, ec);
    };

    std::string options;
    options += "rpc-bind-ip=127.0.0.1\n";
    options += "rpc-bind-port=" + std::to_string(port) + "\n";
    options += "rpc-login=" + user + ":" + login_password + "\n";
    options += "rpc-ssl=enabled\n";
    options += "rpc-ssl-private-key=" + key_file.string() + "\n";
    options += "rpc-ssl-certificate=" + cert_file.string() + "\n";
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
        remove_tls_files();
        err = "could not read " + m_config.extra_config_file;
        return false;
      }
      std::string line;
      while (std::getline(extra, line))
      {
        // how the program is reached is the wallet's: not on another address, not without the login or TLS
        std::string key = line.substr(0, line.find('='));
        boost::algorithm::trim(key);
        if (key.compare(0, 4, "rpc-") == 0 || key == "disable-rpc-login" || key == "confirm-external-bind")
        {
          remove_tls_files();
          err = "the option " + key + " in " + m_config.extra_config_file + " is the wallet's own: it sets how Monero's wallet program is reached";
          return false;
        }
        options += line + "\n";
      }
    }
    // The login of the Monero wallet program goes to it in a file that only the user can read (files.h), and not on
    // its command line, which every user of the computer can read.
    const fs::path options_file = dir / (name + ".options");
    if (!write_private_file(options_file.string(), options))
    {
      remove_tls_files();
      err = "could not write " + options_file.string();
      return false;
    }
    memwipe(&options[0], options.size());

    std::string start_err;
    const bool child_ok = m_child.start(program, {"--config-file", options_file.string()}, std::string(), start_err);
    m_rpc.reset(new monero_wallet_rpc_client());
    bool ok = child_ok;
    if (ok)
    {
      try
      {
        // pinned: the program's certificate and no other. The client shows the same one (else it would make a key of
        // its own at every start); the program asks none.
        epee::net_utils::ssl_options_t ssl({fingerprint}, std::string());
        ssl.auth = epee::net_utils::ssl_authentication_t{key_file.string(), cert_file.string()};
        m_rpc->set_server("127.0.0.1", port, user, epee::wipeable_string(login_password.data(), login_password.size()), std::move(ssl));
      }
      catch (const std::exception &e)
      {
        start_err = std::string("the link to Monero's wallet program could not be set up: ") + e.what();
        ok = false;
      }
    }
    ok = ok && wait_until_ready(start_err);
    boost::system::error_code ec;
    fs::remove(options_file, ec);
    remove_tls_files();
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
