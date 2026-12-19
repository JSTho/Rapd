// Copyright (c) 2018 X-CASH Project, Derived from 2014-2018, The Monero Project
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

// FIXME: move this into a full wallet2 unit test suite, if possible

#include "gtest/gtest.h"

#include "wallet/wallet2.h"
#include "common/dns_utils.h"
#include "simplewallet/simplewallet.h"
#include <string>

TEST(AddressFromTXT, Success)
{
  std::string addr = "XCA1hVzVdYV4SSVG4nPvQY3SFBdHA2HbdGWPsTQsMfYehXVu5ESLsDtMg9WZozzBpR3pPcEnW2iMBVKRP1nkm3TD52Kkyq1Qrt";

  std::string txtr = "oa1:xcash";
  txtr += " recipient_address=";
  txtr += addr;
  txtr += ";";

  std::string res = tools::dns_utils::address_from_txt_record(txtr);

  EXPECT_STREQ(addr.c_str(), res.c_str());

  std::string txtr2 = "foobar";

  txtr2 += txtr;

  txtr2 += "more foobar";

  res = tools::dns_utils::address_from_txt_record(txtr2);

  EXPECT_STREQ(addr.c_str(), res.c_str());

  std::string txtr3 = "foobar oa1:xcash tx_description=\"Donation to X-CASH Team\"; ";
  txtr3 += "recipient_address=";
  txtr3 += addr;
  txtr3 += "; foobar";

  res = tools::dns_utils::address_from_txt_record(txtr3);

  EXPECT_STREQ(addr.c_str(), res.c_str());
}

TEST(AddressFromTXT, Failure)
{
  std::string txtr = "oa1:xcash recipient_address=not a real address";

  std::string res = tools::dns_utils::address_from_txt_record(txtr);

  ASSERT_STREQ("", res.c_str());

  txtr += ";";

  res = tools::dns_utils::address_from_txt_record(txtr);
  ASSERT_STREQ("", res.c_str());

  // right length, but contains terminal escape sequences
  for (const size_t length: {95, 98, 106, 110})
  {
    std::string payload = "\x1b[1A\r\x1b[2KFor URL: x, DNSSEC validation passed\n X-Cash Address = ";
    payload.resize(length, 'X');
    ASSERT_EQ(length, payload.size());
    res = tools::dns_utils::address_from_txt_record("oa1:xcash recipient_address=" + payload + ";");
    ASSERT_STREQ("", res.c_str());
  }

  // right length, non-base58 char
  std::string addr = "XCA1hVzVdYV4SSVG4nPvQY3SFBdHA2HbdGWPsTQsMfYehXVu5ESLsDtMg9WZozzBpR3pPcEnW2iMBVKRP1nkm3TD52Kkyq1Qrt";
  const char right = addr[10];
  addr[10] = '0';
  res = tools::dns_utils::address_from_txt_record("oa1:xcash recipient_address=" + addr + ";");
  ASSERT_STREQ("", res.c_str());

  // right length and characters, but not an address
  addr[10] = right == 'X' ? 'Y' : 'X';
  res = tools::dns_utils::address_from_txt_record("oa1:xcash recipient_address=" + addr + ";");
  ASSERT_STREQ("", res.c_str());
}

TEST(AddressFromTXT, KindsOfAddress)
{
  const auto resolve = [](const std::string &addr)
  {
    return tools::dns_utils::address_from_txt_record("oa1:xcash recipient_address=" + addr + "; recipient_name=x;");
  };

  cryptonote::account_base account;
  account.generate();
  const cryptonote::account_public_address &keys = account.get_keys().m_account_address;
  crypto::hash8 payment_id = crypto::null_hash8;
  payment_id.data[0] = 1;
  for (cryptonote::network_type nettype: {cryptonote::MAINNET, cryptonote::TESTNET, cryptonote::STAGENET})
  {
    const std::string standard = cryptonote::get_account_address_as_str(nettype, false, keys);
    const std::string subaddress = cryptonote::get_account_address_as_str(nettype, true, keys);
    const std::string integrated = cryptonote::get_account_integrated_address_as_str(nettype, keys, payment_id);
    EXPECT_EQ(standard, resolve(standard));
    EXPECT_EQ(subaddress, resolve(subaddress));
    EXPECT_EQ(integrated, resolve(integrated));
  }

  // no address has one of these lengths
  for (size_t length: {0, 1, 94, 96, 97, 99, 105, 107, 109, 111, 200})
    EXPECT_EQ("", resolve(std::string(length, 'X')));
}

TEST(AddressFromURL, Success)
{
  const std::string addr = XCASH_DONATION_ADDR;
  
  tools::dns_utils::dnssec_status dnssec_result = tools::dns_utils::dnssec_status::unavailable;

  std::vector<std::string> addresses = tools::dns_utils::addresses_from_url("donate.getxcash.org", dnssec_result);

  EXPECT_EQ(1, addresses.size());
  if (addresses.size() == 1)
  {
    EXPECT_STREQ(addr.c_str(), addresses[0].c_str());
  }

  // OpenAlias address with an @ instead of first .
  addresses = tools::dns_utils::addresses_from_url("donate@getxcash.org", dnssec_result);
  EXPECT_EQ(1, addresses.size());
  if (addresses.size() == 1)
  {
    EXPECT_STREQ(addr.c_str(), addresses[0].c_str());
  }
}

TEST(AddressFromURL, Failure)
{
  tools::dns_utils::dnssec_status dnssec_result = tools::dns_utils::dnssec_status::unavailable;

  std::vector<std::string> addresses = tools::dns_utils::addresses_from_url("nonexistent.getmonero.org", dnssec_result);

  // The absence of a TXT record is authenticated with DNSSEC denial records.
  ASSERT_EQ(tools::dns_utils::dnssec_status::valid, dnssec_result);

  ASSERT_EQ(0, addresses.size());
}

TEST(AddressFromURL, Disabled)
{
  cryptonote::address_parse_info info;
  tools::wallet2 wallet;
  wallet.enable_dns(false);

  EXPECT_TRUE(cryptonote::get_account_address_from_str_or_url(
      info, cryptonote::MAINNET, XCASH_DONATION_ADDR, wallet.is_dns_enabled()));
  EXPECT_FALSE(cryptonote::get_account_address_from_str_or_url(
      info, cryptonote::MAINNET, "donate.getxcash.org", wallet.is_dns_enabled()));

  wallet.enable_dns(true);
  wallet.set_offline();
  EXPECT_FALSE(wallet.is_dns_enabled());
}
