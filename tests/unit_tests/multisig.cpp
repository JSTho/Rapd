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

#include "gtest/gtest.h"

#include <boost/filesystem.hpp>
#include <cstdint>
#include <sstream>

#include "crypto/crypto.h"
#include "multisig/multisig.h"
#include "ringct/rctOps.h"
#include "serialization/binary_archive.h"
#include "wallet/wallet2.h"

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
    ASSERT_TRUE(test_addresses[idx].spendkey == epee::string_tools::pod_to_hex(wallet.get_account().get_keys().m_spend_secret_key));
    wallet.encrypt_keys("");
  }
  catch (const std::exception &e)
  {
    MFATAL("Error creating test wallet: " << e.what());
    ASSERT_TRUE(0);
  }
}

static std::vector<std::string> exchange_round(std::vector<tools::wallet2>& wallets, const std::vector<std::string>& mis)
{
  std::vector<std::string> new_infos;
  for (size_t i = 0; i < wallets.size(); ++i) {
      new_infos.push_back(wallets[i].exchange_multisig_keys("", mis));
  }

  return new_infos;
}

static void make_wallets(std::vector<tools::wallet2>& wallets, unsigned int M)
{
  ASSERT_TRUE(wallets.size() > 1 && wallets.size() <= KEYS_COUNT);
  ASSERT_TRUE(M <= wallets.size());

  std::vector<std::string> mis(wallets.size());

  for (size_t i = 0; i < wallets.size(); ++i) {
    make_wallet(i, wallets[i]);

    wallets[i].decrypt_keys("");
    mis[i] = wallets[i].get_multisig_info();
    wallets[i].encrypt_keys("");
  }

  for (auto& wallet: wallets) {
    ASSERT_FALSE(wallet.multisig());
  }

  std::vector<std::string> mxis;
  for (size_t i = 0; i < wallets.size(); ++i) {
    // it's ok to put all of multisig keys in this function. it throws in case of error
    mxis.push_back(wallets[i].make_multisig("", mis, M));
  }

  while (!mxis[0].empty()) {
    mxis = exchange_round(wallets, mxis);
  }

  for (size_t i = 0; i < wallets.size(); ++i) {
    ASSERT_TRUE(mxis[i].empty());
    bool ready;
    uint32_t threshold, total;
    ASSERT_TRUE(wallets[i].multisig(&ready, &threshold, &total));
    ASSERT_TRUE(ready);
    ASSERT_TRUE(threshold == M);
    ASSERT_TRUE(total == wallets.size());

    if (i != 0) {
      // "equals" is transitive relation so we need only to compare first wallet's address to each others' addresses. no need to compare 0's address with itself.
      ASSERT_TRUE(wallets[0].get_account().get_public_address_str(cryptonote::TESTNET) == wallets[i].get_account().get_public_address_str(cryptonote::TESTNET));
    }
  }
}

TEST(multisig, make_2_2)
{
  std::vector<tools::wallet2> wallets(2);
  make_wallets(wallets, 2);
}

TEST(multisig, make_3_3)
{
  std::vector<tools::wallet2> wallets(3);
  make_wallets(wallets, 3);
}

TEST(multisig, make_2_3)
{
  std::vector<tools::wallet2> wallets(3);
  make_wallets(wallets, 2);
}

TEST(multisig, reload_after_intermediate_exchange)
{
  const boost::filesystem::path test_dir = boost::filesystem::temp_directory_path() /
    boost::filesystem::unique_path("xcash-multisig-%%%%-%%%%");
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

  // 2/4 is the smallest scheme with an intermediate exchange round in this key exchange
  const epee::wipeable_string password("test-password");
  std::vector<tools::wallet2> wallets(4);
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
    infos[i] = wallets[i].get_multisig_info();
    wallets[i].encrypt_keys(wallet_password);
  }

  std::vector<std::string> intermediate_infos;
  for (size_t i = 0; i < wallets.size(); ++i)
    intermediate_infos.push_back(wallets[i].make_multisig(i == 0 ? password : "", infos, 2));

  std::vector<std::string> next_infos;
  for (size_t i = 0; i < wallets.size(); ++i)
    next_infos.push_back(wallets[i].exchange_multisig_keys(i == 0 ? password : "", intermediate_infos));

  bool ready = true;
  ASSERT_TRUE(wallets[0].multisig(&ready));
  ASSERT_FALSE(ready);
  wallets[0].store();
  wallets[0].deinit();

  tools::wallet2 reopened;
  reopened.init("");
  ASSERT_NO_THROW(reopened.load(wallet_path.string(), password));
  ready = true;
  EXPECT_TRUE(reopened.multisig(&ready));
  EXPECT_FALSE(ready);
  EXPECT_NO_THROW(reopened.exchange_multisig_keys(password, next_infos));
  ready = false;
  EXPECT_TRUE(reopened.multisig(&ready));
  EXPECT_TRUE(ready);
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
  std::vector<tools::wallet2> wallets(4);
  make_wallets(wallets, 2);
}

TEST(multisig, make_2_5)
{
  std::vector<tools::wallet2> wallets(5);
  make_wallets(wallets, 2);
}

TEST(multisig, import_multisig_validation)
{
  // a 2-of-2 wallet pair is enough: no funded outputs are needed for this test, since the checks under test
  // run on the deserialized contents of an import blob before anything touches m_transfers
  std::vector<tools::wallet2> wallets(2);
  make_wallets(wallets, 2);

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
  ASSERT_TRUE(cryptonote::generate_multisig_key_image(wallets[1].get_account().get_keys(), 0, fake_out_key, valid_pki));

  tools::wallet2::multisig_info::LR valid_lr;
  {
    const crypto::secret_key k = rct::rct2sk(rct::skGen());
    crypto::public_key L, R;
    cryptonote::generate_multisig_LR(fake_out_key, k, L, R);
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

      return std::string("X-CASH multisig export\001") + wallets[0].encrypt_with_view_secret_key(header + oss.str());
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
