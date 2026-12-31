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

#include "staking_keys.h"

#include <cstring>
#include "cryptonote_basic/account.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "memwipe.h"
#include "mnemonics/electrum-words.h"
#include "savings_keys.h"
#include "string_tools.h"

extern "C"
{
#include "crypto/keccak.h"
}

namespace staking
{
  namespace
  {
    // what is hashed with the spend key: the domain, the network, the validator
    const char DOMAIN_KEYS[] = "Rapidly wallet: staking wallet";

    uint8_t nettype_byte(cryptonote::network_type nettype)
    {
      switch (nettype)
      {
        case cryptonote::TESTNET: return 1;
        case cryptonote::STAGENET: return 2;
        default: return 0;      // the main network, and a chain for tests
      }
    }

    std::string validator_hex(const validator_pubkey &validator)
    {
      return epee::string_tools::buff_to_hex_nodelimer(std::string(reinterpret_cast<const char*>(validator), VALIDATOR_PUBKEY_SIZE));
    }
  }

  wallet_keys derive_wallet_keys(const crypto::secret_key &main_spend_secret, const validator_pubkey &validator, cryptonote::network_type nettype)
  {
    // seed = H(domain || 0 || network || validator || spend key), then exactly what a wallet does with a seed
    uint8_t buf[sizeof(DOMAIN_KEYS) + 1 + VALIDATOR_PUBKEY_SIZE + sizeof(crypto::secret_key)];
    memcpy(buf, DOMAIN_KEYS, sizeof(DOMAIN_KEYS)); // with its final 0
    buf[sizeof(DOMAIN_KEYS)] = nettype_byte(nettype);
    memcpy(buf + sizeof(DOMAIN_KEYS) + 1, validator, VALIDATOR_PUBKEY_SIZE);
    memcpy(buf + sizeof(DOMAIN_KEYS) + 1 + VALIDATOR_PUBKEY_SIZE, &main_spend_secret, sizeof(crypto::secret_key));
    wallet_keys r;
    keccak(buf, sizeof(buf), reinterpret_cast<uint8_t*>(&unwrap(unwrap(r.seed))), sizeof(crypto::secret_key));
    memwipe(buf, sizeof(buf));

    cryptonote::account_base account;
    account.generate(r.seed, true, false);
    const cryptonote::account_keys &k = account.get_keys();
    r.spend_secret = k.m_spend_secret_key;
    r.view_secret = k.m_view_secret_key;
    r.address = k.m_account_address;
    return r;
  }

  std::string wallet_address(const wallet_keys &keys, cryptonote::network_type nettype)
  {
    return cryptonote::get_account_address_as_str(nettype, false, keys.address);
  }

  bool seed_words(const wallet_keys &keys, epee::wipeable_string &words)
  {
    return crypto::ElectrumWords::bytes_to_words(keys.spend_secret, words, "English");
  }

  epee::wipeable_string file_password(const crypto::secret_key &main_spend_secret)
  {
    return savings::derive_secret_text(main_spend_secret, "staking wallet files");
  }

  std::string file_tag(const crypto::secret_key &main_spend_secret, const validator_pubkey &validator)
  {
    const epee::wipeable_string text = savings::derive_secret_text(main_spend_secret, "staking wallet name " + validator_hex(validator));
    return std::string(text.data(), 16);
  }
}
