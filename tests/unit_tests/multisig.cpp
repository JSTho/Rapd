// Copyright (c) 2017-2018, The X-CASH Project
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

#include "common/combinator.h"
#include "crypto/crypto.h"
#include "multisig/multisig.h"
#include "multisig/multisig_account.h"
#include "multisig/multisig_kex_msg.h"
#include "ringct/rctOps.h"
#include "serialization/binary_archive.h"
#include "wallet/wallet2.h"
#include "wallet/wallet2_basic/wallet2_boost_serialization.h"
#include "wallet/wallet2_basic/wallet2_serialization.h"

#include "gtest/gtest.h"

#include <boost/filesystem.hpp>
#include <cstdint>
#include <sstream>

static const struct
{
  const char *address;
  const char *spendkey;
} test_addresses[] =
{
  {
    "XCA1ZxMb3DbBJPiy9KphQcZC3mTZrDxaxKGZboSdGNJbgME9Yfa7NUuPyaT7c1jWuuihyvBtk3oMHhaFFLyAW7ue8rvBWcWhw3",
    "2dd6e34a234c3e8b5d29a371789e4601e96dee4ea6f7ef79224d1a2d91164c01"
  },
  {
    "XCA1mtUYEcNNaXAgtut7oqUQNHuHHvR957BFrF3Qibt9GQ9xoFwVKdJLD3ioMmbcA1Aqoys2WhwnegkMxgBYge362jR2fXsw9p",
    "fac47aecc948ce9d3531aa042abb18235b1df632087c55a361b632ffdd6ede0c"
  },
  {
    "XCA1UVT52kiADrFvkaKJ39QpbjtVe22Dt4mesSvkrnTyaq8eLSwtjKRjaPX2aQYTvvRCPuC1A8Jw8UcY6H3XzxLW4398KfztZD",
    "bbd3175ef9fd9f5eefdc43035f882f74ad14c4cf1799d8b6f9001bc197175d02"
  },
  {
    "XCA1pMF4hPvhFUYdgT7dT5XvM4FCcKHhNaR8rt4FtCe2AZb5UwASgzRYjndUPiNyyB5MJNidPY9VM4CUrccd7S421Z5Ld4QPyu",
    "f2efae45bef1917a7430cda8fcffc4ee010e3178761aa41d4628e23b1fe2d501"
  },
  {
    "XCA1Z6utpngDgJc2WpcxSFXX5Jf5fv11ZjVfLbJYQ9k193D8Epee6aBWW251DsAVWYQV6E6NPcfutbHwPeXZ1WZt6oB5AjceLU",
    "a4cef54ed3fd61cd78a2ceb82ecf85a903ad2db9a86fb77ff56c35c56016280a"
  }
};

static const size_t KEYS_COUNT = 5;

static void make_wallet(unsigned int idx, tools::wallet2 &wallet)
{
  ASSERT_TRUE(idx < sizeof(test_addresses) / sizeof(test_addresses[0]));

  crypto::secret_key spendkey;
  epee::string_tools::hex_to_pod(test_addresses[idx].spendkey, spendkey);

  try
  {
    wallet.init("");
    wallet.set_subaddress_lookahead(1, 1);
    wallet.generate("", "", spendkey, true, false);
    wallet.enable_multisig(true);
    ASSERT_EQ(std::string(test_addresses[idx].address), wallet.get_account().get_public_address_str(cryptonote::TESTNET));
    wallet.decrypt_keys("");
    ASSERT_TRUE(test_addresses[idx].spendkey == epee::string_tools::pod_to_hex(unwrap(unwrap(wallet.get_account().get_keys().m_spend_secret_key))));
    wallet.encrypt_keys("");
  }
  catch (const std::exception &e)
  {
    MFATAL("Error creating test wallet: " << e.what());
    ASSERT_TRUE(0);
  }
}

static std::vector<std::string> exchange_round(std::vector<tools::wallet2>& wallets, const std::vector<std::string>& infos)
{
  std::vector<std::string> new_infos;
  new_infos.reserve(infos.size());

  for (size_t i = 0; i < wallets.size(); ++i)
    new_infos.push_back(wallets[i].exchange_multisig_keys("", infos));

  return new_infos;
}

static std::vector<std::string> exchange_round_force_update(std::vector<tools::wallet2>& wallets,
  const std::vector<std::string>& infos,
  const std::size_t round_in_progress)
{
  EXPECT_TRUE(wallets.size() == infos.size());
  std::vector<std::string> new_infos;
  std::vector<std::string> temp_force_update_infos;
  new_infos.reserve(infos.size());

  // when force-updating, we only need at most 'num_signers - 1 - (round - 1)' messages from other signers
  size_t num_other_messages_required{wallets.size() - 1 - (round_in_progress - 1)};
  if (num_other_messages_required > wallets.size())
    num_other_messages_required = 0;  //overflow case for post-kex verification round of 1-of-N

  for (size_t i = 0; i < wallets.size(); ++i)
  {
    temp_force_update_infos.clear();
    temp_force_update_infos.reserve(num_other_messages_required + 1);
    temp_force_update_infos.push_back(infos[i]);  //always include the local signer's message for this round

    size_t infos_collected{0};
    for (size_t wallet_index = 0; wallet_index < wallets.size(); ++wallet_index)
    {
      // skip the local signer's message
      if (wallet_index == i)
        continue;

      temp_force_update_infos.push_back(infos[wallet_index]);
      ++infos_collected;

      if (infos_collected == num_other_messages_required)
        break;
    }

    new_infos.push_back(wallets[i].exchange_multisig_keys("", temp_force_update_infos, true));
  }

  return new_infos;
}

static void check_results(const std::vector<std::string> &intermediate_infos,
  std::vector<tools::wallet2>& wallets,
  const std::uint32_t M)
{
  // check results
  std::unordered_set<crypto::secret_key> unique_privkeys;
  rct::key composite_pubkey = rct::identity();

  ASSERT_TRUE(wallets.size() > 0);
  wallets[0].decrypt_keys("");
  crypto::public_key spend_pubkey = wallets[0].get_account().get_keys().m_account_address.m_spend_public_key;
  crypto::secret_key view_privkey = wallets[0].get_account().get_keys().m_view_secret_key;
  crypto::public_key view_pubkey;
  EXPECT_TRUE(crypto::secret_key_to_public_key(view_privkey, view_pubkey));
  wallets[0].encrypt_keys("");

  // at the end of multisig kex, all wallets should emit a post-kex message with the same two pubkeys
  std::vector<crypto::public_key> post_kex_msg_pubkeys;
  ASSERT_TRUE(intermediate_infos.size() == wallets.size());
  for (const std::string &intermediate_info : intermediate_infos)
  {
    multisig::multisig_kex_msg post_kex_msg;
    EXPECT_TRUE(!intermediate_info.empty());
    EXPECT_NO_THROW(post_kex_msg = intermediate_info);

    if (post_kex_msg_pubkeys.size() != 0)
      EXPECT_TRUE(post_kex_msg_pubkeys == post_kex_msg.get_msg_pubkeys());  //assumes sorting is always the same
    else
      post_kex_msg_pubkeys = post_kex_msg.get_msg_pubkeys();

    EXPECT_TRUE(post_kex_msg_pubkeys.size() == 2);
  }

  // the post-kex pubkeys should equal the account's public view and spend keys
  EXPECT_TRUE(std::find(post_kex_msg_pubkeys.begin(), post_kex_msg_pubkeys.end(), spend_pubkey) != post_kex_msg_pubkeys.end());
  EXPECT_TRUE(std::find(post_kex_msg_pubkeys.begin(), post_kex_msg_pubkeys.end(), view_pubkey) != post_kex_msg_pubkeys.end());

  // each wallet should have the same state (private view key, public spend key), and the public spend key should be
  //   reproducible from the private spend keys found in each account
  for (tools::wallet2 &wallet : wallets)
  {
    wallet.decrypt_keys("");
    const multisig::multisig_account_status ms_status{wallet.get_multisig_status()};
    EXPECT_TRUE(ms_status.multisig_is_active);
    EXPECT_TRUE(ms_status.kex_is_done);
    EXPECT_TRUE(ms_status.is_ready);
    EXPECT_TRUE(ms_status.threshold == M);
    EXPECT_TRUE(ms_status.total == wallets.size());

    EXPECT_TRUE(wallets[0].get_account().get_public_address_str(cryptonote::TESTNET) ==
      wallet.get_account().get_public_address_str(cryptonote::TESTNET));
    
    EXPECT_EQ(spend_pubkey, wallet.get_account().get_keys().m_account_address.m_spend_public_key);
    EXPECT_EQ(view_privkey, wallet.get_account().get_keys().m_view_secret_key);
    EXPECT_EQ(view_pubkey, wallet.get_account().get_keys().m_account_address.m_view_public_key);

    // sum together unique multisig keys
    for (const auto &privkey : wallet.get_account().get_keys().m_multisig_keys)
    {
      EXPECT_NE(privkey, crypto::null_skey);

      if (unique_privkeys.find(privkey) == unique_privkeys.end())
      {
        unique_privkeys.insert(privkey);
        crypto::public_key pubkey;
        EXPECT_TRUE(crypto::secret_key_to_public_key(privkey, pubkey));
        EXPECT_NE(privkey, crypto::null_skey);
        EXPECT_NE(pubkey, crypto::null_pkey);
        EXPECT_NE(pubkey, rct::rct2pk(rct::identity()));
        rct::addKeys(composite_pubkey, composite_pubkey, rct::pk2rct(pubkey));
      }
    }
    wallet.encrypt_keys("");
  }

  // final key via sum of privkeys should equal the wallets' public spend key
  wallets[0].decrypt_keys("");
  EXPECT_EQ(wallets[0].get_account().get_keys().m_account_address.m_spend_public_key, rct::rct2pk(composite_pubkey));
  wallets[0].encrypt_keys("");
}

static void make_wallets(const unsigned int M, const unsigned int N, const bool force_update)
{
  std::vector<tools::wallet2> wallets(N);
  ASSERT_TRUE(wallets.size() > 1 && wallets.size() <= KEYS_COUNT);
  ASSERT_TRUE(M <= wallets.size());
  std::uint32_t total_rounds_required = multisig::multisig_setup_rounds_required(wallets.size(), M);
  std::uint32_t rounds_complete{0};

  // initialize wallets, get first round multisig kex msgs
  std::vector<std::string> initial_infos(wallets.size());

  for (size_t i = 0; i < wallets.size(); ++i)
  {
    make_wallet(i, wallets[i]);

    wallets[i].decrypt_keys("");
    initial_infos[i] = wallets[i].get_multisig_first_kex_msg();
    wallets[i].encrypt_keys("");
  }

  // wallets should not be multisig yet
  for (const auto& wallet: wallets)
    ASSERT_FALSE(wallet.get_multisig_status().multisig_is_active);

  // make wallets multisig, get second round kex messages (if appropriate)
  std::vector<std::string> intermediate_infos(wallets.size());

  for (size_t i = 0; i < wallets.size(); ++i)
  {
    intermediate_infos[i] = wallets[i].make_multisig("", initial_infos, M);
  }

  ++rounds_complete;

  // perform kex rounds until kex is complete
  multisig::multisig_account_status ms_status{wallets[0].get_multisig_status()};
  while (!ms_status.is_ready)
  {
    if (force_update)
      intermediate_infos = exchange_round_force_update(wallets, intermediate_infos, rounds_complete + 1);
    else
      intermediate_infos = exchange_round(wallets, intermediate_infos);

    ms_status = wallets[0].get_multisig_status();
    ++rounds_complete;
  }

  EXPECT_EQ(total_rounds_required, rounds_complete);

  check_results(intermediate_infos, wallets, M);
}

// makes the wallets an M-of-N multisig group, for the tests that use the wallets afterwards
static void make_multisig_wallets(std::vector<tools::wallet2>& wallets, const unsigned int M)
{
  std::vector<std::string> infos(wallets.size());
  for (size_t i = 0; i < wallets.size(); ++i)
  {
    make_wallet(i, wallets[i]);
    wallets[i].decrypt_keys("");
    infos[i] = wallets[i].get_multisig_first_kex_msg();
    wallets[i].encrypt_keys("");
  }

  std::vector<std::string> next_infos(wallets.size());
  for (size_t i = 0; i < wallets.size(); ++i)
    next_infos[i] = wallets[i].make_multisig("", infos, M);

  multisig::multisig_account_status ms_status{wallets[0].get_multisig_status()};
  while (!ms_status.is_ready)
  {
    next_infos = exchange_round(wallets, next_infos);
    ms_status = wallets[0].get_multisig_status();
  }
  check_results(next_infos, wallets, M);
}

static void make_wallets_nofn_fast_setup(const unsigned int N, const unsigned int num_fast_setup_wallets)
{
  std::vector<tools::wallet2> wallets(N);
  ASSERT_TRUE(wallets.size() > 1 && wallets.size() <= KEYS_COUNT);
  ASSERT_TRUE(num_fast_setup_wallets <= wallets.size());

  // initialize wallets, get first round multisig KEX msgs
  std::vector<std::string> initial_infos(wallets.size());

  for (size_t i = 0; i < wallets.size(); ++i)
  {
    make_wallet(i, wallets[i]);

    wallets[i].decrypt_keys("");
    initial_infos[i] = wallets[i].get_multisig_first_kex_msg();
    wallets[i].encrypt_keys("");
  }

  // the first 'num_fast_setup_wallets' wallets use the fast setup, the rest use the normal setup
  std::vector<std::string> post_kex_infos(wallets.size());

  for (size_t i = 0; i < wallets.size(); ++i)
  {
    if (i < num_fast_setup_wallets)
    {
      post_kex_infos[i] = wallets[i].multisig_nofn_fast_noninteractive_setup("", initial_infos);
      EXPECT_TRUE(wallets[i].get_multisig_status().is_ready);
    }
    else
    {
      post_kex_infos[i] = wallets[i].make_multisig("", initial_infos, N);
      EXPECT_FALSE(wallets[i].get_multisig_status().is_ready);
    }
  }

  // wallets using the normal setup complete the post-KEX round with everyone's post-KEX messages (including the
  //   messages produced by fast-setup wallets)
  std::vector<std::string> final_infos{post_kex_infos};

  for (size_t i = num_fast_setup_wallets; i < wallets.size(); ++i)
  {
    final_infos[i] = wallets[i].exchange_multisig_keys("", post_kex_infos);
    EXPECT_TRUE(wallets[i].get_multisig_status().is_ready);
  }

  check_results(final_infos, wallets, N);
}

static void make_wallets_boosting(std::vector<tools::wallet2>& wallets, unsigned int M)
{
  ASSERT_TRUE(wallets.size() > 1 && wallets.size() <= KEYS_COUNT);
  ASSERT_TRUE(M <= wallets.size());
  std::uint32_t kex_rounds_required = multisig::multisig_kex_rounds_required(wallets.size(), M);
  std::uint32_t rounds_required = multisig::multisig_setup_rounds_required(wallets.size(), M);
  std::uint32_t rounds_complete{0};

  // initialize wallets, get first round multisig kex msgs
  std::vector<std::string> initial_infos(wallets.size());

  for (size_t i = 0; i < wallets.size(); ++i)
  {
    make_wallet(i, wallets[i]);

    wallets[i].decrypt_keys("");
    initial_infos[i] = wallets[i].get_multisig_first_kex_msg();
    wallets[i].encrypt_keys("");
  }

  // wallets should not be multisig yet
  for (const auto &wallet: wallets)
  {
    const multisig::multisig_account_status ms_status{wallet.get_multisig_status()};
    ASSERT_FALSE(ms_status.multisig_is_active);
  }

  // get round 2 booster messages for wallet0 (if appropriate)
  auto initial_infos_truncated = initial_infos;
  initial_infos_truncated.erase(initial_infos_truncated.begin());

  std::vector<std::string> wallet0_booster_infos;
  wallet0_booster_infos.reserve(wallets.size() - 1);

  if (rounds_complete + 1 < kex_rounds_required)
  {
    for (size_t i = 1; i < wallets.size(); ++i)
    {
      wallet0_booster_infos.push_back(
          wallets[i].get_multisig_key_exchange_booster("", initial_infos_truncated, M, wallets.size())
        );
    }
  }

  // make wallets multisig
  std::vector<std::string> intermediate_infos(wallets.size());

  for (size_t i = 0; i < wallets.size(); ++i)
    intermediate_infos[i] = wallets[i].make_multisig("", initial_infos, M);

  ++rounds_complete;

  // perform all kex rounds
  // boost wallet0 each round, so wallet0 is always 1 round ahead
  std::string wallet0_intermediate_info;
  std::vector<std::string> new_infos(intermediate_infos.size());
  multisig::multisig_account_status ms_status{wallets[0].get_multisig_status()};
  while (!ms_status.is_ready)
  {
    // use booster infos to update wallet0 'early'
    if (rounds_complete < kex_rounds_required)
      new_infos[0] = wallets[0].exchange_multisig_keys("", wallet0_booster_infos);
    else
    {
      // force update the post-kex round with wallet0's post-kex message since wallet0 is 'ahead' of the other wallets
      wallet0_booster_infos = {wallets[0].exchange_multisig_keys("", {})};
      new_infos[0] = wallets[0].exchange_multisig_keys("", wallet0_booster_infos, true);
    }

    // get wallet0 booster infos for next round
    if (rounds_complete + 1 < kex_rounds_required)
    {
      // remove wallet0 info for this round (so boosters have incomplete kex message set)
      auto intermediate_infos_truncated = intermediate_infos;
      intermediate_infos_truncated.erase(intermediate_infos_truncated.begin());

      // obtain booster messages from all other wallets
      for (size_t i = 1; i < wallets.size(); ++i)
      {
        wallet0_booster_infos[i-1] =
          wallets[i].get_multisig_key_exchange_booster("", intermediate_infos_truncated, M, wallets.size());
      }
    }

    // update other wallets
    for (size_t i = 1; i < wallets.size(); ++i)
        new_infos[i] = wallets[i].exchange_multisig_keys("", intermediate_infos);

    intermediate_infos = new_infos;
    ++rounds_complete;
    ms_status = wallets[0].get_multisig_status();
  }

  EXPECT_EQ(rounds_required, rounds_complete);

  check_results(intermediate_infos, wallets, M);
}

TEST(multisig, make_1_2)
{
  make_wallets(1, 2, false);
  make_wallets(1, 2, true);
}

TEST(multisig, make_1_3)
{
  make_wallets(1, 3, false);
  make_wallets(1, 3, true);
}

TEST(multisig, make_2_2)
{
  make_wallets(2, 2, false);
  make_wallets(2, 2, true);
}

TEST(multisig, make_3_3)
{
  make_wallets(3, 3, false);
  make_wallets(3, 3, true);
}

TEST(multisig, make_2_3)
{
  make_wallets(2, 3, false);
  make_wallets(2, 3, true);
}

TEST(multisig, make_nofn_fast_setup)
{
  // all wallets use the fast setup
  make_wallets_nofn_fast_setup(2, 2);
  make_wallets_nofn_fast_setup(3, 3);
  make_wallets_nofn_fast_setup(4, 4);

  // some wallets use the fast setup, others use the normal setup
  make_wallets_nofn_fast_setup(2, 1);
  make_wallets_nofn_fast_setup(3, 1);
  make_wallets_nofn_fast_setup(3, 2);
}

TEST(multisig, make_nofn_fast_setup_invalid)
{
  std::vector<tools::wallet2> wallets(3);
  std::vector<std::string> initial_infos(wallets.size());

  for (size_t i = 0; i < wallets.size(); ++i)
  {
    make_wallet(i, wallets[i]);

    wallets[i].decrypt_keys("");
    initial_infos[i] = wallets[i].get_multisig_first_kex_msg();
    wallets[i].encrypt_keys("");
  }

  // only the local signer
  EXPECT_ANY_THROW(wallets[0].multisig_nofn_fast_noninteractive_setup("", {initial_infos[0]}));
  EXPECT_FALSE(wallets[0].get_multisig_status().multisig_is_active);

  // local signer missing
  EXPECT_ANY_THROW(wallets[0].multisig_nofn_fast_noninteractive_setup("", {initial_infos[1], initial_infos[2]}));
  EXPECT_FALSE(wallets[0].get_multisig_status().multisig_is_active);

  // duplicate signer
  EXPECT_ANY_THROW(wallets[0].multisig_nofn_fast_noninteractive_setup("", {initial_infos[0], initial_infos[1], initial_infos[1]}));
  EXPECT_FALSE(wallets[0].get_multisig_status().multisig_is_active);

  // success, then can't set up again
  EXPECT_NO_THROW(wallets[0].multisig_nofn_fast_noninteractive_setup("", initial_infos));
  EXPECT_TRUE(wallets[0].get_multisig_status().is_ready);
  EXPECT_ANY_THROW(wallets[0].multisig_nofn_fast_noninteractive_setup("", initial_infos));
  EXPECT_TRUE(wallets[0].get_multisig_status().is_ready);
}

TEST(multisig, save_rejects_stale_selected_transfer)
{
  tools::wallet2 wallet;
  make_wallet(0, wallet);
  ASSERT_EQ(0u, wallet.get_num_transfer_details());

  tools::wallet2::pending_tx ptx{};
  ptx.selected_transfers.push_back(0);
  ptx.construction_data.selected_transfers.push_back(0);

  tools::wallet2::multisig_tx_set txs;
  txs.m_ptx.push_back(ptx);

  EXPECT_THROW(wallet.save_multisig_tx(txs), tools::error::wallet_internal_error);
}

TEST(multisig, reload_after_intermediate_exchange)
{
  const boost::filesystem::path test_dir = boost::filesystem::temp_directory_path() /
    boost::filesystem::unique_path("rapidly-multisig-%%%%-%%%%");
  ASSERT_TRUE(boost::filesystem::create_directory(test_dir));
  struct test_dir_cleanup
  {
    const boost::filesystem::path path;
    ~test_dir_cleanup()
    {
      boost::system::error_code ec;
      boost::filesystem::remove_all(path, ec);
    }
  } cleanup{test_dir};
  const boost::filesystem::path wallet_path = test_dir / "wallet";

  const epee::wipeable_string password("test-password");
  std::vector<tools::wallet2> wallets(3);
  crypto::secret_key spendkey;
  ASSERT_TRUE(epee::string_tools::hex_to_pod(test_addresses[0].spendkey, spendkey));

  wallets[0].init("");
  wallets[0].set_subaddress_lookahead(1, 1);
  wallets[0].generate(wallet_path.string(), password, spendkey, true, false);
  wallets[0].enable_multisig(true);
  for (size_t i = 1; i < wallets.size(); ++i)
    make_wallet(i, wallets[i]);

  std::vector<std::string> infos(wallets.size());
  for (size_t i = 0; i < wallets.size(); ++i)
  {
    const epee::wipeable_string wallet_password = i == 0 ? password : epee::wipeable_string("");
    wallets[i].decrypt_keys(wallet_password);
    infos[i] = wallets[i].get_multisig_first_kex_msg();
    wallets[i].encrypt_keys(wallet_password);
  }

  std::vector<std::string> intermediate_infos;
  for (size_t i = 0; i < wallets.size(); ++i)
    intermediate_infos.push_back(wallets[i].make_multisig(i == 0 ? password : "", infos, 2));

  std::vector<std::string> next_infos;
  for (size_t i = 0; i < wallets.size(); ++i)
    next_infos.push_back(wallets[i].exchange_multisig_keys(i == 0 ? password : "", intermediate_infos));

  ASSERT_FALSE(wallets[0].get_multisig_status().is_ready);
  wallets[0].store();
  wallets[0].deinit();

  tools::wallet2 reopened;
  reopened.init("");
  ASSERT_NO_THROW(reopened.load(wallet_path.string(), password));
  EXPECT_TRUE(reopened.get_multisig_status().multisig_is_active);
  EXPECT_FALSE(reopened.get_multisig_status().is_ready);
  EXPECT_NO_THROW(reopened.exchange_multisig_keys(password, next_infos));
  EXPECT_TRUE(reopened.get_multisig_status().is_ready);
  for (size_t i = 1; i < wallets.size(); ++i)
  {
    EXPECT_NO_THROW(wallets[i].exchange_multisig_keys("", next_infos));
    EXPECT_EQ(wallets[i].get_account().get_public_address_str(cryptonote::TESTNET),
      reopened.get_account().get_public_address_str(cryptonote::TESTNET));
  }
  reopened.deinit();
}

TEST(multisig, make_2_4)
{
  make_wallets(2, 4, false);
  make_wallets(2, 4, true);
}

TEST(multisig, make_2_4_boosting)
{
  std::vector<tools::wallet2> wallets(4);
  make_wallets_boosting(wallets, 2);
}

TEST(multisig, multisig_kex_msg)
{
  using namespace multisig;

  crypto::public_key pubkey1;
  crypto::public_key pubkey2;
  crypto::public_key pubkey3;
  crypto::secret_key_to_public_key(rct::rct2sk(rct::skGen()), pubkey1);
  crypto::secret_key_to_public_key(rct::rct2sk(rct::skGen()), pubkey2);
  crypto::secret_key_to_public_key(rct::rct2sk(rct::skGen()), pubkey3);

  crypto::secret_key signing_skey = rct::rct2sk(rct::skGen());
  crypto::public_key signing_pubkey;
  while(!crypto::secret_key_to_public_key(signing_skey, signing_pubkey))
  {
    signing_skey = rct::rct2sk(rct::skGen());
  }

  const crypto::secret_key ancillary_skey{rct::rct2sk(rct::skGen())};

  // misc. edge cases
  EXPECT_NO_THROW((multisig_kex_msg{}));
  EXPECT_ANY_THROW((multisig_kex_msg{multisig_kex_msg{}.get_msg()}));
  EXPECT_ANY_THROW((multisig_kex_msg{"abc"}));
  EXPECT_ANY_THROW((multisig_kex_msg{0, crypto::null_skey, std::vector<crypto::public_key>{}, crypto::null_skey}));
  EXPECT_ANY_THROW((multisig_kex_msg{1, crypto::null_skey, std::vector<crypto::public_key>{}, crypto::null_skey}));
  EXPECT_ANY_THROW((multisig_kex_msg{1, signing_skey, std::vector<crypto::public_key>{}, crypto::null_skey}));
  EXPECT_ANY_THROW((multisig_kex_msg{1, crypto::null_skey, std::vector<crypto::public_key>{}, ancillary_skey}));

  // test that messages are both constructible and reversible

  // round 1
  EXPECT_NO_THROW((multisig_kex_msg{
      multisig_kex_msg{1, signing_skey, std::vector<crypto::public_key>{}, ancillary_skey}.get_msg()
    }));
  EXPECT_NO_THROW((multisig_kex_msg{
      multisig_kex_msg{1, signing_skey, std::vector<crypto::public_key>{pubkey1}, ancillary_skey}.get_msg()
    }));

  // round 2
  EXPECT_NO_THROW((multisig_kex_msg{
      multisig_kex_msg{2, signing_skey, std::vector<crypto::public_key>{pubkey1}, ancillary_skey}.get_msg()
    }));
  EXPECT_NO_THROW((multisig_kex_msg{
      multisig_kex_msg{2, signing_skey, std::vector<crypto::public_key>{pubkey1}, crypto::null_skey}.get_msg()
    }));
  EXPECT_NO_THROW((multisig_kex_msg{
      multisig_kex_msg{2, signing_skey, std::vector<crypto::public_key>{pubkey1, pubkey2}, ancillary_skey}.get_msg()
    }));
  EXPECT_NO_THROW((multisig_kex_msg{
      multisig_kex_msg{2, signing_skey, std::vector<crypto::public_key>{pubkey1, pubkey2, pubkey3}, crypto::null_skey}.get_msg()
    }));

  // test that keys can be recovered if stored in a message and the message's reverse

  // round 1
  const multisig_kex_msg msg_rnd1{1, signing_skey, std::vector<crypto::public_key>{pubkey1}, ancillary_skey};
  const multisig_kex_msg msg_rnd1_reverse{msg_rnd1.get_msg()};
  EXPECT_EQ(msg_rnd1.get_round(), 1);
  EXPECT_EQ(msg_rnd1.get_round(), msg_rnd1_reverse.get_round());
  EXPECT_EQ(msg_rnd1.get_signing_pubkey(), signing_pubkey);
  EXPECT_EQ(msg_rnd1.get_signing_pubkey(), msg_rnd1_reverse.get_signing_pubkey());
  EXPECT_EQ(msg_rnd1.get_msg_pubkeys().size(), 0);
  EXPECT_EQ(msg_rnd1.get_msg_pubkeys().size(), msg_rnd1_reverse.get_msg_pubkeys().size());
  EXPECT_EQ(msg_rnd1.get_msg_privkey(), ancillary_skey);
  EXPECT_EQ(msg_rnd1.get_msg_privkey(), msg_rnd1_reverse.get_msg_privkey());

  // round 2
  const multisig_kex_msg msg_rnd2{2, signing_skey, std::vector<crypto::public_key>{pubkey1, pubkey2}, ancillary_skey};
  const multisig_kex_msg msg_rnd2_reverse{msg_rnd2.get_msg()};
  EXPECT_EQ(msg_rnd2.get_round(), 2);
  EXPECT_EQ(msg_rnd2.get_round(), msg_rnd2_reverse.get_round());
  EXPECT_EQ(msg_rnd2.get_signing_pubkey(), signing_pubkey);
  EXPECT_EQ(msg_rnd2.get_signing_pubkey(), msg_rnd2_reverse.get_signing_pubkey());
  ASSERT_EQ(msg_rnd2.get_msg_pubkeys().size(), 2);
  ASSERT_EQ(msg_rnd2.get_msg_pubkeys().size(), msg_rnd2_reverse.get_msg_pubkeys().size());
  EXPECT_EQ(msg_rnd2.get_msg_pubkeys()[0], pubkey1);
  EXPECT_EQ(msg_rnd2.get_msg_pubkeys()[1], pubkey2);
  EXPECT_EQ(msg_rnd2.get_msg_pubkeys()[0], msg_rnd2_reverse.get_msg_pubkeys()[0]);
  EXPECT_EQ(msg_rnd2.get_msg_pubkeys()[1], msg_rnd2_reverse.get_msg_pubkeys()[1]);
  EXPECT_EQ(msg_rnd2.get_msg_privkey(), crypto::null_skey);
  EXPECT_EQ(msg_rnd2.get_msg_privkey(), msg_rnd2_reverse.get_msg_privkey());
}

TEST(multisig, import_multisig_validation)
{
  // a 2-of-2 wallet pair is enough: no funded outputs are needed for this test, since the checks under test
  // run on the deserialized contents of an import blob before anything touches m_transfers
  std::vector<tools::wallet2> wallets(2);
  make_multisig_wallets(wallets, 2);

  wallets[0].decrypt_keys("");
  wallets[1].decrypt_keys("");

  // 2-of-2 => each signer holds exactly 1 multisig private key, and export_multisig() writes exactly
  // 1 LR nonce pair per output
  ASSERT_EQ(1u, wallets[1].get_account().get_multisig_keys().size());
  const crypto::public_key other_signer = wallets[1].get_multisig_signer_public_key();

  // a fake output pubkey: any valid curve point works here, since it's only used to derive LR pairs/key
  // images with the right shape (main-subgroup curve points); it doesn't need to correspond to a real output
  crypto::public_key fake_out_key;
  ASSERT_TRUE(crypto::secret_key_to_public_key(rct::rct2sk(rct::skGen()), fake_out_key));

  crypto::key_image valid_pki;
  ASSERT_TRUE(multisig::generate_multisig_key_image(wallets[1].get_account().get_keys(), 0, fake_out_key, valid_pki));

  tools::wallet2::multisig_info::LR valid_lr;
  {
    const crypto::secret_key k = rct::rct2sk(rct::skGen());
    crypto::public_key L, R;
    multisig::generate_multisig_LR(fake_out_key, k, L, R);
    valid_lr.m_L = rct::pk2rct(L);
    valid_lr.m_R = rct::pk2rct(R);
  }

  tools::wallet2::multisig_info valid_entry;
  valid_entry.m_signer = other_signer;
  valid_entry.m_LR = {valid_lr};
  valid_entry.m_partial_key_images = {valid_pki};

  // builds a raw multisig-info import blob (same wire format as wallet2::export_multisig()) for a single
  // fake output, so wallet2::import_multisig()'s per-output validation can be exercised directly
  const auto build_blob =
    [&](const crypto::public_key &header_signer, const tools::wallet2::multisig_info &entry) -> cryptonote::blobdata
    {
      std::vector<tools::wallet2::multisig_info> info{entry};
      std::stringstream oss;
      binary_archive<true> ar(oss);
      EXPECT_TRUE(::serialization::serialize(ar, info));

      const cryptonote::account_public_address &addr = wallets[0].get_account().get_keys().m_account_address;
      std::string header;
      header.append((const char *)&addr.m_spend_public_key, sizeof(crypto::public_key));
      header.append((const char *)&addr.m_view_public_key, sizeof(crypto::public_key));
      header.append((const char *)&header_signer, sizeof(crypto::public_key));

      return std::string("Rapidly multisig export\001") + wallets[0].encrypt_with_view_secret_key(header + oss.str());
    };

  // well-formed info is accepted
  EXPECT_NO_THROW(wallets[0].import_multisig({build_blob(other_signer, valid_entry)}, false));

  // wrong number of LR nonce pairs is rejected
  {
    tools::wallet2::multisig_info bad_entry = valid_entry;
    bad_entry.m_LR = {valid_lr, valid_lr};  // should be 1
    EXPECT_ANY_THROW(wallets[0].import_multisig({build_blob(other_signer, bad_entry)}, false));
    bad_entry.m_LR.clear();
    EXPECT_ANY_THROW(wallets[0].import_multisig({build_blob(other_signer, bad_entry)}, false));
  }

  // wrong number of partial key images is rejected
  {
    tools::wallet2::multisig_info bad_entry = valid_entry;
    bad_entry.m_partial_key_images.clear();  // should be 1
    EXPECT_ANY_THROW(wallets[0].import_multisig({build_blob(other_signer, bad_entry)}, false));
  }

  // a body-declared signer that doesn't match the header signer it was filed under is rejected
  {
    tools::wallet2::multisig_info bad_entry = valid_entry;
    bad_entry.m_signer = wallets[0].get_multisig_signer_public_key();
    EXPECT_ANY_THROW(wallets[0].import_multisig({build_blob(other_signer, bad_entry)}, false));
  }
}

// M < N: each signer holds combinations_count(N - M, N - 1) multisig private keys, and export_multisig() writes that
// many partial key images and as many LR nonce pairs (one per set of signers the tx creator may pick) for each output
TEST(multisig, import_multisig_validation_2_3)
{
  std::vector<tools::wallet2> wallets(3);
  make_multisig_wallets(wallets, 2);

  wallets[0].decrypt_keys("");
  wallets[1].decrypt_keys("");

  const size_t n_keys = tools::combinations_count(3 - 2, 3 - 1);
  ASSERT_EQ(2u, n_keys);
  ASSERT_EQ(n_keys, wallets[1].get_account().get_multisig_keys().size());
  const crypto::public_key other_signer = wallets[1].get_multisig_signer_public_key();

  crypto::public_key fake_out_key;
  ASSERT_TRUE(crypto::secret_key_to_public_key(rct::rct2sk(rct::skGen()), fake_out_key));

  const auto make_lr =
    [&]() -> tools::wallet2::multisig_info::LR
    {
      tools::wallet2::multisig_info::LR lr;
      const crypto::secret_key k = rct::rct2sk(rct::skGen());
      crypto::public_key L, R;
      multisig::generate_multisig_LR(fake_out_key, k, L, R);
      lr.m_L = rct::pk2rct(L);
      lr.m_R = rct::pk2rct(R);
      return lr;
    };

  tools::wallet2::multisig_info valid_entry;
  valid_entry.m_signer = other_signer;
  for (size_t i = 0; i < n_keys; ++i)
  {
    crypto::key_image pki;
    ASSERT_TRUE(multisig::generate_multisig_key_image(wallets[1].get_account().get_keys(), i, fake_out_key, pki));
    valid_entry.m_partial_key_images.push_back(pki);
    valid_entry.m_LR.push_back(make_lr());
  }

  const auto build_blob =
    [&](const tools::wallet2::multisig_info &entry) -> cryptonote::blobdata
    {
      std::vector<tools::wallet2::multisig_info> info{entry};
      std::stringstream oss;
      binary_archive<true> ar(oss);
      EXPECT_TRUE(::serialization::serialize(ar, info));

      const cryptonote::account_public_address &addr = wallets[0].get_account().get_keys().m_account_address;
      std::string header;
      header.append((const char *)&addr.m_spend_public_key, sizeof(crypto::public_key));
      header.append((const char *)&addr.m_view_public_key, sizeof(crypto::public_key));
      header.append((const char *)&other_signer, sizeof(crypto::public_key));

      return std::string("Rapidly multisig export\001") + wallets[0].encrypt_with_view_secret_key(header + oss.str());
    };

  // what export_multisig() writes is accepted
  EXPECT_NO_THROW(wallets[0].import_multisig({build_blob(valid_entry)}, false));

  // one LR nonce pair too few or too many is rejected
  {
    tools::wallet2::multisig_info bad_entry = valid_entry;
    bad_entry.m_LR.pop_back();
    EXPECT_ANY_THROW(wallets[0].import_multisig({build_blob(bad_entry)}, false));
    bad_entry = valid_entry;
    bad_entry.m_LR.push_back(make_lr());
    EXPECT_ANY_THROW(wallets[0].import_multisig({build_blob(bad_entry)}, false));
  }

  // one partial key image too few is rejected
  {
    tools::wallet2::multisig_info bad_entry = valid_entry;
    bad_entry.m_partial_key_images.pop_back();
    EXPECT_ANY_THROW(wallets[0].import_multisig({build_blob(bad_entry)}, false));
  }

  // a signing nonce given twice is rejected
  {
    tools::wallet2::multisig_info bad_entry = valid_entry;
    bad_entry.m_LR[1] = bad_entry.m_LR[0];
    EXPECT_ANY_THROW(wallets[0].import_multisig({build_blob(bad_entry)}, false));
  }

  // a partial key image given twice, or the identity as a partial key image, is rejected
  {
    tools::wallet2::multisig_info bad_entry = valid_entry;
    bad_entry.m_partial_key_images[1] = bad_entry.m_partial_key_images[0];
    EXPECT_ANY_THROW(wallets[0].import_multisig({build_blob(bad_entry)}, false));
    bad_entry = valid_entry;
    bad_entry.m_partial_key_images[1] = rct::rct2ki(rct::identity());
    EXPECT_ANY_THROW(wallets[0].import_multisig({build_blob(bad_entry)}, false));
  }

  // what export_multisig() writes is still accepted after the refusals
  EXPECT_NO_THROW(wallets[0].import_multisig({build_blob(valid_entry)}, false));
}

// A composite key image needs one component from each private multisig key of the group. The right number of
// components is not proof that they are right, but the local component given again in place of the other signer's
// is caught.
TEST(multisig, composite_key_image_rejects_wrong_content)
{
  // 2-of-2: each signer holds 1 multisig private key, and a composite is complete with
  // combinations_count(N - M + 1, N) = combinations_count(1, 2) = 2 distinct key image components
  const std::uint32_t M = 2, N = 2;
  std::vector<tools::wallet2> wallets(N);
  make_multisig_wallets(wallets, M);

  wallets[0].decrypt_keys("");
  wallets[1].decrypt_keys("");

  // a real one-time output address for the multisig account's main address: generate_multisig_composite_key_image
  // first derives the output's own key image, so the output must belong to the account
  const crypto::secret_key tx_sk = rct::rct2sk(rct::skGen());
  crypto::public_key tx_pub_key;
  ASSERT_TRUE(crypto::secret_key_to_public_key(tx_sk, tx_pub_key));
  const cryptonote::account_public_address &addr = wallets[0].get_account().get_keys().m_account_address;
  crypto::key_derivation derivation;
  ASSERT_TRUE(crypto::generate_key_derivation(addr.m_view_public_key, tx_sk, derivation));
  crypto::public_key out_key;
  ASSERT_TRUE(crypto::derive_public_key(derivation, 0, addr.m_spend_public_key, out_key));

  std::unordered_map<crypto::public_key, cryptonote::subaddress_index> subaddresses;
  subaddresses[addr.m_spend_public_key] = {0, 0};

  // the other signer's component completes the composite
  crypto::key_image other_component;
  ASSERT_TRUE(multisig::generate_multisig_key_image(wallets[1].get_account().get_keys(), 0, out_key, other_component));
  crypto::key_image ki_good;
  EXPECT_TRUE(multisig::generate_multisig_composite_key_image(wallets[0].get_account().get_keys(), subaddresses, out_key,
    tx_pub_key, {}, 0, {other_component}, N, M, ki_good));

  // the local component in its place leaves the composite one component short
  crypto::key_image local_component;
  ASSERT_TRUE(multisig::generate_multisig_key_image(wallets[0].get_account().get_keys(), 0, out_key, local_component));
  crypto::key_image ki_bad;
  EXPECT_FALSE(multisig::generate_multisig_composite_key_image(wallets[0].get_account().get_keys(), subaddresses, out_key,
    tx_pub_key, {}, 0, {local_component}, N, M, ki_bad));
}

// A multisig wallet signs through the multisig path only. The single-signer path of an unsigned transaction set
// would take the signing nonce from the set, and output imports belong to that path.
TEST(multisig, refuses_cold_signing_and_output_import)
{
  std::vector<tools::wallet2> wallets(2);
  make_multisig_wallets(wallets, 2);
  tools::wallet2 &wallet = wallets[0];

  tools::wallet2::unsigned_tx_set unsigned_set;
  std::vector<tools::wallet2::pending_tx> ptx;
  tools::wallet2::signed_tx_set signed_set;
  EXPECT_THROW(wallet.sign_tx(unsigned_set, ptx, signed_set), tools::error::wallet_internal_error);

  const std::tuple<uint64_t, uint64_t, std::vector<tools::wallet2::transfer_details>> outputs{0, 0, {}};
  EXPECT_THROW(wallet.import_outputs(outputs), tools::error::wallet_internal_error);
  const std::tuple<uint64_t, uint64_t, std::vector<tools::wallet2::exported_transfer_details>> exported_outputs{0, 0, {}};
  EXPECT_THROW(wallet.import_outputs(exported_outputs), tools::error::wallet_internal_error);
}

// A multisig transaction set that is not RingCT would be signed by the legacy ring signature code, which aborts
// on a key that is not a point. It has to be refused before anything is signed.
TEST(multisig, refuses_tx_set_without_ringct)
{
  std::vector<tools::wallet2> wallets(2);
  make_multisig_wallets(wallets, 2);

  const auto sign_error = [&wallets](bool use_rct) -> std::string
  {
    tools::wallet2::multisig_tx_set set;
    set.m_ptx.resize(1);
    tools::wallet2::tx_construction_data &cd = set.m_ptx[0].construction_data;
    cd.sources.resize(1);
    cd.sources[0].outputs.push_back(std::make_pair(uint64_t(0), rct::ctkey({rct::pkGen(), rct::identity()})));
    cd.sources[0].real_output = 0;
    cd.sources[0].amount = 1000;
    cd.change_dts.amount = 0;
    cd.use_rct = use_rct;
    std::vector<crypto::hash> txids;
    try
    {
      wallets[0].sign_multisig_tx(set, txids);
    }
    catch (const std::exception &e)
    {
      return e.what();
    }
    return "signed";
  };

  EXPECT_NE(std::string::npos, sign_error(false).find("not a RingCT transaction"));
  // the same set marked as RingCT gets past that check and fails on something else
  const std::string other_error = sign_error(true);
  EXPECT_NE("signed", other_error);
  EXPECT_EQ(std::string::npos, other_error.find("not a RingCT transaction"));
}

// The tx secret keys of a multisig transaction are derived from the proposer's entropy and the key images of the
// inputs, so that the proposer cannot reuse them. A set with other keys is refused before anything is signed.
TEST(multisig, refuses_tx_keys_not_derived_from_inputs)
{
  std::vector<tools::wallet2> wallets(2);
  make_multisig_wallets(wallets, 2);
  // the key setup leaves the keys encrypted in memory; signing needs them as the CLI and RPC wallets have them
  wallets[0].decrypt_keys("");

  const auto sign_error = [&wallets](const crypto::secret_key &entropy) -> std::string
  {
    tools::wallet2::multisig_tx_set set;
    set.m_ptx.resize(1);
    tools::wallet2::pending_tx &ptx = set.m_ptx[0];
    tools::wallet2::tx_construction_data &cd = ptx.construction_data;
    cd.sources.resize(1);
    cd.sources[0].outputs.push_back(std::make_pair(uint64_t(0), rct::ctkey({rct::pkGen(), rct::identity()})));
    cd.sources[0].real_output = 0;
    cd.sources[0].amount = 1000;
    cd.sources[0].multisig_kLRki.ki = rct::pkGen();
    cd.change_dts.amount = 0;
    cd.use_rct = true;
    // the frozen output check reads the inputs' key images from the tx
    cryptonote::txin_to_key in;
    in.amount = 0;
    in.key_offsets.push_back(0);
    in.k_image = rct::rct2ki(cd.sources[0].multisig_kLRki.ki);
    ptx.tx.vin.push_back(in);
    ptx.multisig_sigs.resize(1);
    ptx.tx_key = rct::rct2sk(rct::skGen());
    ptx.multisig_tx_key_entropy = entropy;
    std::vector<crypto::hash> txids;
    try
    {
      wallets[0].sign_multisig_tx(set, txids);
    }
    catch (const std::exception &e)
    {
      return e.what();
    }
    return "signed";
  };

  EXPECT_NE(std::string::npos, sign_error(crypto::null_skey).find("no tx key entropy"));
  EXPECT_NE(std::string::npos, sign_error(rct::rct2sk(rct::skGen())).find("not derived from its inputs"));
}

// Checks on unsigned transaction sets (cold signing), kept here with the other transaction set tests.
namespace
{
  // a 32 byte value that is not the encoding of a curve point
  rct::key invalid_point()
  {
    rct::key k = rct::zero();
    for (unsigned int i = 2; i < 256; ++i)
    {
      k.bytes[0] = i;
      if (!crypto::check_key(rct::rct2pk(k)))
        return k;
    }
    throw std::runtime_error("no invalid point found");
  }

  // the error an offline wallet gives for an unsigned transaction set with one pre-RingCT transaction
  // spending from a ring of two keys
  std::string sign_error(const rct::key &ring_member)
  {
    tools::wallet2 wallet;
    wallet.init("");
    wallet.set_subaddress_lookahead(1, 1);
    wallet.generate("", "");

    tools::wallet2::unsigned_tx_set set;
    set.txes.resize(1);
    tools::wallet2::tx_construction_data &cd = set.txes[0];
    cd.sources.resize(1);
    cryptonote::tx_source_entry &source = cd.sources[0];
    source.outputs.push_back(std::make_pair(uint64_t(0), rct::ctkey({rct::pkGen(), rct::identity()})));
    source.outputs.push_back(std::make_pair(uint64_t(1), rct::ctkey({ring_member, rct::identity()})));
    source.real_output = 0;
    source.real_out_tx_key = rct::rct2pk(rct::pkGen());
    source.real_output_in_tx_index = 0;
    source.amount = 1000;
    source.rct = false;
    source.mask = rct::identity();
    cd.change_dts.amount = 0;
    cd.unlock_time = 0;
    cd.use_rct = false;
    cd.use_bulletproofs = false;
    cd.subaddr_account = 0;

    std::vector<tools::wallet2::pending_tx> ptx;
    tools::wallet2::signed_tx_set signed_set;
    try
    {
      wallet.sign_tx(set, ptx, signed_set);
    }
    catch (const std::exception &e)
    {
      return e.what();
    }
    return "signed";
  }
}

// The legacy ring signature code aborts the process on a ring member key that is not a point, so a set with
// such a key must be refused when it is checked, before any signing.
TEST(unsigned_tx_set, legacy_ring_member_keys_are_checked)
{
  EXPECT_NE(std::string::npos, sign_error(invalid_point()).find("invalid ring member public key"));

  // with a valid key the set gets past that check; signing then fails because the output is not the wallet's
  const std::string other_error = sign_error(rct::pkGen());
  EXPECT_NE("signed", other_error);
  EXPECT_EQ(std::string::npos, other_error.find("invalid ring member public key"));
}
