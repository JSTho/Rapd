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

// The staking wallets of a wallet: each validator's wallet is made from the main wallet's spend key and the
// validator's public key.

#include "gtest/gtest.h"

#include <set>

extern "C"
{
#include "crypto/crypto-ops.h"
}

#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_basic/account.h"
#include "mnemonics/electrum-words.h"
#include "savings/savings_keys.h"
#include "savings/staking_keys.h"
#include "string_tools.h"
#include "wallet/wallet2.h"

namespace
{
  // the wallet of savings.cpp
  const char * const RAPIDLY_SEED = "template zesty essential update factual boss winter arrow nirvana exult yacht chrome koala unrest dagger aztec "
      "randomly lopped ferry sailor leopard betting tsunami tucks essential";
  // What the rule gives for that wallet and the validator key 00 01 02 ... 2f on the main network. The seed is
  // Keccak-256("Rapidly wallet: staking wallet" 00 || 00 || validator key || spend key). The seed and the words were
  // worked out apart from this code, with a Keccak-256 and a word list coder written for the check.
  const char * const STAKING_SEED_HEX = "89b654d8cd847a727bc1d9ba9a7c09b748e452d77ae65b9e1a8af6364fcf7cc4";
  const char * const STAKING_ADDRESS = "XCA1SaLpL34E95A7KnDG61RF9jC8w69rhHjxthUJKHt1XGV56p2qpGLXidJqEy8SRo6JS1fJoV5dw4hWP21tXRFV5i6kUF2oCc";
  const char * const STAKING_WORDS = "maximum lynx abducts kidneys hijack rage fibula smog tulips september kisses directed maximum unrest ruthless italics gauze "
      "vipers rapid later queen taboo fonts gang unrest";

  crypto::secret_key test_spend_key()
  {
    crypto::secret_key key;
    std::string language;
    EXPECT_TRUE(crypto::ElectrumWords::words_to_bytes(epee::wipeable_string(RAPIDLY_SEED), key, language));
    return key;
  }

  struct test_validator
  {
    staking::validator_pubkey key;
    explicit test_validator(unsigned char first = 0)
    {
      for (size_t i = 0; i < staking::VALIDATOR_PUBKEY_SIZE; ++i)
        key[i] = static_cast<unsigned char>(first + i);
    }
  };

  std::string words_of(const staking::wallet_keys &keys)
  {
    epee::wipeable_string words;
    EXPECT_TRUE(staking::seed_words(keys, words));
    return std::string(words.data(), words.size());
  }

  std::string hex_of(const crypto::secret_key &key)
  {
    return epee::string_tools::buff_to_hex_nodelimer(std::string(key.data, sizeof(key.data)));
  }
}

TEST(staking_wallet, the_rule_is_fixed)
{
  const test_validator v;
  const staking::wallet_keys keys = staking::derive_wallet_keys(test_spend_key(), v.key, cryptonote::MAINNET);
  EXPECT_EQ(STAKING_SEED_HEX, hex_of(keys.seed));
  EXPECT_EQ(STAKING_ADDRESS, staking::wallet_address(keys, cryptonote::MAINNET));
  EXPECT_EQ(STAKING_WORDS, words_of(keys));
}

TEST(staking_wallet, a_wallet_restored_from_the_seed_is_that_wallet)
{
  const test_validator v;
  const staking::wallet_keys keys = staking::derive_wallet_keys(test_spend_key(), v.key, cryptonote::MAINNET);
  // the wallet's own code, from the seed (no file is written for an empty name)
  tools::wallet2 w(cryptonote::MAINNET, 1, true);
  w.generate("", "", keys.seed, true, false, false);
  w.set_seed_language("English");
  EXPECT_EQ(staking::wallet_address(keys, cryptonote::MAINNET), w.get_account().get_public_address_str(cryptonote::MAINNET));
  EXPECT_EQ(hex_of(keys.spend_secret), hex_of(w.get_account().get_keys().m_spend_secret_key));
  EXPECT_EQ(hex_of(keys.view_secret), hex_of(w.get_account().get_keys().m_view_secret_key));
  epee::wipeable_string words;
  ASSERT_TRUE(w.get_seed(words));
  EXPECT_EQ(words_of(keys), std::string(words.data(), words.size()));

  // and from the 25 words, as a person restores it
  crypto::secret_key back;
  std::string language;
  ASSERT_TRUE(crypto::ElectrumWords::words_to_bytes(epee::wipeable_string(words_of(keys)), back, language));
  tools::wallet2 w2(cryptonote::MAINNET, 1, true);
  w2.generate("", "", back, true, false, false);
  EXPECT_EQ(staking::wallet_address(keys, cryptonote::MAINNET), w2.get_account().get_public_address_str(cryptonote::MAINNET));
}

TEST(staking_wallet, keys_are_a_seed_wallet)
{
  const test_validator v;
  const staking::wallet_keys keys = staking::derive_wallet_keys(test_spend_key(), v.key, cryptonote::MAINNET);
  crypto::secret_key view;
  crypto::hash_to_scalar(&keys.spend_secret, sizeof(keys.spend_secret), view);
  EXPECT_EQ(0, memcmp(&view, &keys.view_secret, sizeof(view)));
  crypto::public_key pub;
  ASSERT_TRUE(crypto::secret_key_to_public_key(keys.spend_secret, pub));
  EXPECT_EQ(pub, keys.address.m_spend_public_key);
  ASSERT_TRUE(crypto::secret_key_to_public_key(keys.view_secret, pub));
  EXPECT_EQ(pub, keys.address.m_view_public_key);
  // the spend key is the seed, reduced
  crypto::secret_key reduced = keys.seed;
  sc_reduce32(reinterpret_cast<unsigned char*>(reduced.data));
  EXPECT_EQ(0, memcmp(&reduced, &keys.spend_secret, sizeof(reduced)));
}

TEST(staking_wallet, every_validator_network_and_wallet_has_its_own)
{
  const crypto::secret_key spend = test_spend_key();
  std::set<std::string> spend_keys, view_keys;
  // every bit of the validator's key counts: the first, one in the middle, the last
  std::vector<test_validator> validators(4);
  validators[1].key[0] ^= 1;
  validators[2].key[23] ^= 0x10;
  validators[3].key[staking::VALIDATOR_PUBKEY_SIZE - 1] ^= 0x80;
  for (const test_validator &v : validators)
    for (const cryptonote::network_type net : {cryptonote::MAINNET, cryptonote::TESTNET, cryptonote::STAGENET})
    {
      const staking::wallet_keys keys = staking::derive_wallet_keys(spend, v.key, net);
      EXPECT_TRUE(spend_keys.insert(epee::string_tools::pod_to_hex(keys.address.m_spend_public_key)).second);
      EXPECT_TRUE(view_keys.insert(epee::string_tools::pod_to_hex(keys.address.m_view_public_key)).second);
      // the same question has the same answer
      const staking::wallet_keys again = staking::derive_wallet_keys(spend, v.key, net);
      EXPECT_EQ(keys.address.m_spend_public_key, again.address.m_spend_public_key);
      EXPECT_EQ(keys.address.m_view_public_key, again.address.m_view_public_key);
    }
  EXPECT_EQ(12u, spend_keys.size());
  // a test chain uses the main network's wallets
  EXPECT_EQ(staking::derive_wallet_keys(spend, validators[0].key, cryptonote::MAINNET).address.m_spend_public_key,
            staking::derive_wallet_keys(spend, validators[0].key, cryptonote::FAKECHAIN).address.m_spend_public_key);

  // nothing of it is the main wallet's own key
  cryptonote::account_base main_account;
  main_account.generate(spend, true, false);
  EXPECT_EQ(0u, spend_keys.count(epee::string_tools::pod_to_hex(main_account.get_keys().m_account_address.m_spend_public_key)));
  EXPECT_EQ(0u, view_keys.count(epee::string_tools::pod_to_hex(main_account.get_keys().m_account_address.m_view_public_key)));
  // nor a key of the wallet's Monero accounts (savings, swaps)
  for (const savings::monero_wallet_kind kind : {savings::monero_wallet_kind::savings, savings::monero_wallet_kind::swap})
    for (const cryptonote::network_type net : {cryptonote::MAINNET, cryptonote::TESTNET, cryptonote::STAGENET})
    {
      const savings::monero_keys m = savings::derive_monero_keys(spend, kind, net);
      EXPECT_EQ(0u, spend_keys.count(epee::string_tools::pod_to_hex(m.spend_public)));
      EXPECT_EQ(0u, view_keys.count(epee::string_tools::pod_to_hex(m.view_public)));
    }
  // another main wallet, other staking wallets
  crypto::secret_key other = spend;
  other.data[0] ^= 1;
  sc_reduce32(reinterpret_cast<unsigned char*>(other.data));
  for (const test_validator &v : validators)
  {
    const staking::wallet_keys keys = staking::derive_wallet_keys(other, v.key, cryptonote::MAINNET);
    EXPECT_EQ(0u, spend_keys.count(epee::string_tools::pod_to_hex(keys.address.m_spend_public_key)));
    EXPECT_EQ(0u, view_keys.count(epee::string_tools::pod_to_hex(keys.address.m_view_public_key)));
  }
}

TEST(staking_wallet, addresses_are_of_the_network)
{
  const test_validator v;
  const crypto::secret_key spend = test_spend_key();
  for (const cryptonote::network_type net : {cryptonote::MAINNET, cryptonote::TESTNET, cryptonote::STAGENET})
  {
    const staking::wallet_keys keys = staking::derive_wallet_keys(spend, v.key, net);
    const std::string text = staking::wallet_address(keys, net);
    cryptonote::address_parse_info info;
    ASSERT_TRUE(cryptonote::get_account_address_from_str(info, net, text));
    EXPECT_FALSE(info.is_subaddress);
    EXPECT_FALSE(info.has_payment_id);
    EXPECT_EQ(keys.address.m_spend_public_key, info.address.m_spend_public_key);
    EXPECT_EQ(keys.address.m_view_public_key, info.address.m_view_public_key);
  }
}

TEST(staking_wallet, file_names_and_password)
{
  const crypto::secret_key spend = test_spend_key();
  const test_validator a, b(1);
  const std::string tag_a = staking::file_tag(spend, a.key), tag_b = staking::file_tag(spend, b.key);
  EXPECT_EQ(16u, tag_a.size());
  EXPECT_EQ(std::string::npos, tag_a.find_first_not_of("0123456789abcdef"));
  EXPECT_NE(tag_a, tag_b);
  EXPECT_EQ(tag_a, staking::file_tag(spend, a.key));
  // the name does not show the validator
  const std::string validator_hex = epee::string_tools::buff_to_hex_nodelimer(std::string(reinterpret_cast<const char*>(a.key), sizeof(a.key)));
  EXPECT_EQ(std::string::npos, validator_hex.find(tag_a));

  crypto::secret_key other = spend;
  other.data[0] ^= 1;
  sc_reduce32(reinterpret_cast<unsigned char*>(other.data));
  EXPECT_NE(tag_a, staking::file_tag(other, a.key));

  const epee::wipeable_string password = staking::file_password(spend);
  EXPECT_EQ(64u, password.size());
  EXPECT_TRUE(password == staking::file_password(spend));
  EXPECT_FALSE(password == staking::file_password(other));
  // it is no other secret that the wallet makes from the spend key, and not the name
  EXPECT_FALSE(password == savings::derive_secret_text(spend, "staking wallet name " + validator_hex));
  EXPECT_NE(tag_a, std::string(password.data(), 16));
}
