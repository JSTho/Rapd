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

#include "savings_keys.h"

#include <cstring>
#include "common/base58.h"
#include "crypto/hash.h"
#include "cryptonote_basic/account.h"
#include "memwipe.h"
#include "mnemonics/electrum-words.h"
#include "string_tools.h"

extern "C"
{
#include "crypto/keccak.h"
#include "crypto/crypto-ops.h"
}

namespace savings
{
  namespace
  {
    // Monero's address prefixes (monero/src/cryptonote_config.h): main address, integrated address, subaddress
    struct monero_prefixes { uint64_t standard, integrated, subaddress; };

    monero_prefixes prefixes_of(cryptonote::network_type nettype)
    {
      switch (nettype)
      {
        case cryptonote::TESTNET: return {53, 54, 63};
        case cryptonote::STAGENET: return {24, 25, 36};
        default: return {18, 19, 42};
      }
    }

    // what is hashed with the spend key: the domain, the wallet, the Monero network
    const char DOMAIN_KEYS[] = "Rapidly wallet: Monero wallet";
    const char DOMAIN_SECRET[] = "Rapidly wallet: secret text";

    uint8_t nettype_byte(cryptonote::network_type nettype)
    {
      switch (nettype)
      {
        case cryptonote::TESTNET: return 1;
        case cryptonote::STAGENET: return 2;
        default: return 0;
      }
    }
  }

  cryptonote::network_type monero_nettype_for(cryptonote::network_type rapidly_nettype)
  {
    switch (rapidly_nettype)
    {
      case cryptonote::TESTNET: return cryptonote::TESTNET;
      case cryptonote::STAGENET: return cryptonote::STAGENET;
      default: return cryptonote::MAINNET;
    }
  }

  monero_keys derive_monero_keys(const crypto::secret_key &rapidly_spend_secret, monero_wallet_kind kind, cryptonote::network_type monero_nettype)
  {
    // seed = H(domain || 0 || kind || network || spend key), then exactly what a Monero wallet does with a seed
    uint8_t buf[sizeof(DOMAIN_KEYS) + 2 + sizeof(crypto::secret_key)];
    memcpy(buf, DOMAIN_KEYS, sizeof(DOMAIN_KEYS)); // with its final 0
    buf[sizeof(DOMAIN_KEYS)] = static_cast<uint8_t>(kind);
    buf[sizeof(DOMAIN_KEYS) + 1] = nettype_byte(monero_nettype);
    memcpy(buf + sizeof(DOMAIN_KEYS) + 2, &rapidly_spend_secret, sizeof(crypto::secret_key));
    crypto::secret_key seed;
    keccak(buf, sizeof(buf), reinterpret_cast<uint8_t*>(&unwrap(unwrap(seed))), sizeof(crypto::secret_key));
    memwipe(buf, sizeof(buf));

    cryptonote::account_base account;
    account.generate(seed, true, false);
    memwipe(&unwrap(unwrap(seed)), sizeof(crypto::secret_key));
    const cryptonote::account_keys &k = account.get_keys();
    monero_keys r;
    r.spend_secret = k.m_spend_secret_key;
    r.view_secret = k.m_view_secret_key;
    r.spend_public = k.m_account_address.m_spend_public_key;
    r.view_public = k.m_account_address.m_view_public_key;
    return r;
  }

  bool monero_seed_words(const monero_keys &keys, epee::wipeable_string &words)
  {
    return crypto::ElectrumWords::bytes_to_words(keys.spend_secret, words, "English");
  }

  std::string monero_address(const crypto::public_key &spend_public, const crypto::public_key &view_public, cryptonote::network_type monero_nettype)
  {
    std::string data;
    data.append(reinterpret_cast<const char*>(&spend_public), sizeof(crypto::public_key));
    data.append(reinterpret_cast<const char*>(&view_public), sizeof(crypto::public_key));
    return tools::base58::encode_addr(prefixes_of(monero_nettype).standard, data);
  }

  std::string monero_address(const monero_keys &keys, cryptonote::network_type monero_nettype)
  {
    return monero_address(keys.spend_public, keys.view_public, monero_nettype);
  }

  bool parse_monero_address(const std::string &text, cryptonote::network_type monero_nettype, monero_address_info &info)
  {
    uint64_t tag = 0;
    std::string data;
    if (!tools::base58::decode_addr(text, tag, data))
      return false;
    const monero_prefixes p = prefixes_of(monero_nettype);
    info = monero_address_info();
    if (tag == p.standard)
      ;
    else if (tag == p.subaddress)
      info.is_subaddress = true;
    else if (tag == p.integrated)
      info.is_integrated = true;
    else
      return false;
    const size_t expected = 2 * sizeof(crypto::public_key) + (info.is_integrated ? 8 : 0);
    if (data.size() != expected)
      return false;
    memcpy(&info.spend_public, data.data(), sizeof(crypto::public_key));
    memcpy(&info.view_public, data.data() + sizeof(crypto::public_key), sizeof(crypto::public_key));
    return crypto::check_key(info.spend_public) && crypto::check_key(info.view_public);
  }

  epee::wipeable_string derive_secret_text(const crypto::secret_key &rapidly_spend_secret, const std::string &purpose)
  {
    std::string buf(DOMAIN_SECRET, sizeof(DOMAIN_SECRET)); // with its final 0
    buf += purpose;
    buf.push_back('\0');
    buf.append(reinterpret_cast<const char*>(&rapidly_spend_secret), sizeof(crypto::secret_key));
    crypto::hash h;
    crypto::cn_fast_hash(buf.data(), buf.size(), h);
    memwipe(&buf[0], buf.size());
    const std::string hex = epee::string_tools::pod_to_hex(h);
    epee::wipeable_string r(hex.data(), hex.size());
    return r;
  }
}
