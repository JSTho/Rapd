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
#include <cstddef>
#include <cstdint>
#include "crypto/crypto.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_config.h"
#include "wipeable_string.h"

// The staking wallets of a Rapidly wallet.
//
// A deposit names a payout address, and the address is public from then on. So that it is not
// the address of the wallet itself, the wallet program stakes each validator from a wallet of
// that validator's own: an ordinary Rapidly wallet whose seed is made from the main wallet's
// spend key and the validator's public key. The main wallet's seed and the validator's public
// key are enough to find it again; its own keys show nothing of the main wallet's, and the
// staking wallets of two validators have nothing in common that the chain shows.
namespace staking
{
  // a validator's public key (BLS12-381, compressed), as pos::bls_public_key holds it
  constexpr size_t VALIDATOR_PUBKEY_SIZE = 48;
  typedef unsigned char validator_pubkey[VALIDATOR_PUBKEY_SIZE];

  // The keys of a staking wallet, as the wallet makes them from a seed: the view key is the hash of the spend key.
  struct wallet_keys
  {
    crypto::secret_key seed;          // what the wallet is restored from (its spend key before it is reduced)
    crypto::secret_key spend_secret;
    crypto::secret_key view_secret;
    cryptonote::account_public_address address;
  };

  // The staking wallet of the validator with this public key, for the Rapidly wallet with this spend key.
  // The network is part of the hash: the wallets of different networks share no key.
  wallet_keys derive_wallet_keys(const crypto::secret_key &main_spend_secret, const validator_pubkey &validator, cryptonote::network_type nettype);

  // Its main address as text.
  std::string wallet_address(const wallet_keys &keys, cryptonote::network_type nettype);

  // The 25 words that restore it in any Rapidly wallet (English).
  bool seed_words(const wallet_keys &keys, epee::wipeable_string &words);

  // The password of the files of this main wallet's staking wallets: only the holder of the main spend key can make it.
  epee::wipeable_string file_password(const crypto::secret_key &main_spend_secret);

  // What the staking wallet's files are called after the main wallet's file name: 16 hex characters that do
  // not show which validator it is.
  std::string file_tag(const crypto::secret_key &main_spend_secret, const validator_pubkey &validator);
}
