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

#include <string>
#include <cstdint>
#include "crypto/crypto.h"
#include "cryptonote_config.h"
#include "wipeable_string.h"

// The Monero side of a Rapidly wallet: the savings account.
//
// A Rapidly wallet holds Rapd (the checking account). Its savings account is an ordinary Monero
// wallet whose keys are made from the Rapidly wallet's spend key, so that the seed of the Rapidly
// wallet restores both. A second Monero wallet, the swap wallet, is made the same way: it is the
// wallet of the Haveno program that trades Rapd for Monero, and holds Monero only while a swap runs.
//
// Nothing of the Rapidly keys can be found from the Monero keys: they are a hash of them.
namespace savings
{
  // Which Monero wallet of a Rapidly wallet.
  enum class monero_wallet_kind : uint8_t
  {
    savings = 0,  // the savings account
    swap = 1      // the wallet of the swap program (Haveno)
  };

  // The keys of a Monero wallet, as Monero's own wallet makes them from a seed: the view key is the hash of the spend key.
  struct monero_keys
  {
    crypto::secret_key spend_secret;
    crypto::secret_key view_secret;
    crypto::public_key spend_public;
    crypto::public_key view_public;
  };

  // The Monero network that goes with a Rapidly network. A chain for tests (FAKECHAIN) uses Monero's main network
  // addresses, as Monero's own test chains (regtest) do.
  cryptonote::network_type monero_nettype_for(cryptonote::network_type rapidly_nettype);

  // The keys of the Monero wallet `kind` of the Rapidly wallet with this spend key, on this Monero network.
  // The network is part of the hash: the wallets of different networks share no key.
  monero_keys derive_monero_keys(const crypto::secret_key &rapidly_spend_secret, monero_wallet_kind kind, cryptonote::network_type monero_nettype);

  // The 25 words that Monero's wallets restore these keys from (English).
  bool monero_seed_words(const monero_keys &keys, epee::wipeable_string &words);

  // The Monero address of keys (their main address).
  std::string monero_address(const monero_keys &keys, cryptonote::network_type monero_nettype);
  std::string monero_address(const crypto::public_key &spend_public, const crypto::public_key &view_public, cryptonote::network_type monero_nettype);

  // What a text is as a Monero address of the network.
  struct monero_address_info
  {
    bool is_subaddress = false;
    bool is_integrated = false;
    crypto::public_key spend_public;
    crypto::public_key view_public;
  };
  // False if the text is not an address of this Monero network (wrong network, bad checksum, keys that are no points).
  bool parse_monero_address(const std::string &text, cryptonote::network_type monero_nettype, monero_address_info &info);

  // A secret that only the holder of the Rapidly spend key can make, for a purpose (a file password, a login):
  // 64 hex characters.
  epee::wipeable_string derive_secret_text(const crypto::secret_key &rapidly_spend_secret, const std::string &purpose);
}
