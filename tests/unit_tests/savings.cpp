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


// The savings account: the keys of its Monero wallet, Monero addresses, amounts and the file of the swaps.

#include "gtest/gtest.h"

#include <chrono>
#include <fstream>
#include <set>
#include <thread>
#include <boost/filesystem.hpp>
#ifndef _WIN32
#include <sys/stat.h>
#include <sys/types.h>
#endif

extern "C"
{
#include "crypto/crypto-ops.h"
}

#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_basic/account.h"
#include "mnemonics/electrum-words.h"
#include "savings/amounts.h"
#include "savings/child_process.h"
#include "savings/files.h"
#include "savings/savings_keys.h"
#include "savings/savings_wallet.h"
#include "string_tools.h"
#include "unit_tests_utils.h"

namespace
{
  // A wallet of a test chain and its savings account as Monero's own programs made it (v0.18.5.4): monero-wallet-rpc
  // made the account from the keys and gave this address, and restored the same address from the 25 words.
  const char * const RAPIDLY_SEED = "template zesty essential update factual boss winter arrow nirvana exult yacht chrome koala unrest dagger aztec "
      "randomly lopped ferry sailor leopard betting tsunami tucks essential";
  const char * const MONERO_ADDRESS = "49VqwmDEFw7A1FecQS4B5T2ZLXHZ6z2KnM6WfzHc4rdvK9j5SSQYMgjMBJe2yVnB5C8EFZVc3aRt7GtZsTTk5uZ35MGHTft";
  const char * const MONERO_SEED = "inroads loudly aunt slackens were quick titans sugar inflamed pastry maximum awoken cider etiquette unrest tucks "
      "utopia siblings zodiac voice sixteen february frown fudge awoken";
  // a subaddress of that account (index 1), from the same program
  const char * const MONERO_SUBADDRESS = "8A4J1yPsPQZ6HAiuQyYzvaJtXFhVobVKUjcBGdkPdsM3jCp7ixo3onGZMR9jjCEBHEEHXrJieidbKNtGoygXgTXPQs2orWn";

  crypto::secret_key test_spend_key()
  {
    crypto::secret_key key;
    std::string language;
    EXPECT_TRUE(crypto::ElectrumWords::words_to_bytes(epee::wipeable_string(RAPIDLY_SEED), key, language));
    return key;
  }

  std::string words_of(const savings::monero_keys &keys)
  {
    epee::wipeable_string words;
    EXPECT_TRUE(savings::monero_seed_words(keys, words));
    return std::string(words.data(), words.size());
  }
}

TEST(savings_keys, monero_makes_the_same_account)
{
  const savings::monero_keys keys = savings::derive_monero_keys(test_spend_key(), savings::monero_wallet_kind::savings, cryptonote::MAINNET);
  EXPECT_EQ(MONERO_ADDRESS, savings::monero_address(keys, cryptonote::MAINNET));
  EXPECT_EQ(MONERO_SEED, words_of(keys));
}

TEST(savings_keys, keys_are_a_monero_seed_wallet)
{
  const savings::monero_keys keys = savings::derive_monero_keys(test_spend_key(), savings::monero_wallet_kind::savings, cryptonote::MAINNET);
  // the view key is the hash of the spend key, as in every wallet that Monero restores from 25 words
  crypto::secret_key view;
  crypto::hash_to_scalar(&keys.spend_secret, sizeof(keys.spend_secret), view);
  EXPECT_EQ(0, memcmp(&view, &keys.view_secret, sizeof(view)));
  crypto::public_key pub;
  ASSERT_TRUE(crypto::secret_key_to_public_key(keys.spend_secret, pub));
  EXPECT_EQ(pub, keys.spend_public);
  ASSERT_TRUE(crypto::secret_key_to_public_key(keys.view_secret, pub));
  EXPECT_EQ(pub, keys.view_public);
  // and the words give the spend key back
  crypto::secret_key back;
  std::string language;
  ASSERT_TRUE(crypto::ElectrumWords::words_to_bytes(epee::wipeable_string(words_of(keys)), back, language));
  EXPECT_EQ(0, memcmp(&back, &keys.spend_secret, sizeof(back)));
}

TEST(savings_keys, every_wallet_kind_and_network_has_its_own_keys)
{
  const crypto::secret_key spend = test_spend_key();
  std::set<std::string> seen;
  for (const savings::monero_wallet_kind kind : {savings::monero_wallet_kind::savings, savings::monero_wallet_kind::swap})
    for (const cryptonote::network_type net : {cryptonote::MAINNET, cryptonote::TESTNET, cryptonote::STAGENET})
    {
      const savings::monero_keys keys = savings::derive_monero_keys(spend, kind, net);
      EXPECT_TRUE(seen.insert(epee::string_tools::pod_to_hex(keys.spend_public)).second);
      // the same question has the same answer
      const savings::monero_keys again = savings::derive_monero_keys(spend, kind, net);
      EXPECT_EQ(keys.spend_public, again.spend_public);
      EXPECT_EQ(keys.view_public, again.view_public);
    }
  // nothing of it is the Rapidly wallet's own key
  crypto::public_key own;
  ASSERT_TRUE(crypto::secret_key_to_public_key(spend, own));
  EXPECT_EQ(0u, seen.count(epee::string_tools::pod_to_hex(own)));
  // another wallet, other keys
  crypto::secret_key other = spend;
  other.data[0] ^= 1;
  sc_reduce32(reinterpret_cast<unsigned char*>(other.data));
  const savings::monero_keys keys = savings::derive_monero_keys(other, savings::monero_wallet_kind::savings, cryptonote::MAINNET);
  EXPECT_EQ(0u, seen.count(epee::string_tools::pod_to_hex(keys.spend_public)));
}

TEST(savings_keys, networks)
{
  EXPECT_EQ(cryptonote::MAINNET, savings::monero_nettype_for(cryptonote::MAINNET));
  EXPECT_EQ(cryptonote::TESTNET, savings::monero_nettype_for(cryptonote::TESTNET));
  EXPECT_EQ(cryptonote::STAGENET, savings::monero_nettype_for(cryptonote::STAGENET));
  // a test chain pairs with Monero's test chains, which use the main network's addresses
  EXPECT_EQ(cryptonote::MAINNET, savings::monero_nettype_for(cryptonote::FAKECHAIN));
  const savings::monero_keys keys = savings::derive_monero_keys(test_spend_key(), savings::monero_wallet_kind::savings, cryptonote::MAINNET);
  EXPECT_EQ('4', savings::monero_address(keys, cryptonote::MAINNET)[0]);
  const char testnet = savings::monero_address(keys, cryptonote::TESTNET)[0];
  EXPECT_TRUE(testnet == '9' || testnet == 'A');
  EXPECT_EQ('5', savings::monero_address(keys, cryptonote::STAGENET)[0]);
  EXPECT_EQ(95u, savings::monero_address(keys, cryptonote::MAINNET).size());
}

TEST(savings_keys, monero_addresses)
{
  savings::monero_address_info info;
  ASSERT_TRUE(savings::parse_monero_address(MONERO_ADDRESS, cryptonote::MAINNET, info));
  EXPECT_FALSE(info.is_subaddress);
  EXPECT_FALSE(info.is_integrated);
  const savings::monero_keys keys = savings::derive_monero_keys(test_spend_key(), savings::monero_wallet_kind::savings, cryptonote::MAINNET);
  EXPECT_EQ(keys.spend_public, info.spend_public);
  EXPECT_EQ(keys.view_public, info.view_public);
  EXPECT_EQ(MONERO_ADDRESS, savings::monero_address(info.spend_public, info.view_public, cryptonote::MAINNET));

  ASSERT_TRUE(savings::parse_monero_address(MONERO_SUBADDRESS, cryptonote::MAINNET, info));
  EXPECT_TRUE(info.is_subaddress);
  EXPECT_FALSE(info.is_integrated);

  // another network's address is none
  EXPECT_FALSE(savings::parse_monero_address(MONERO_ADDRESS, cryptonote::TESTNET, info));
  EXPECT_FALSE(savings::parse_monero_address(MONERO_ADDRESS, cryptonote::STAGENET, info));
  EXPECT_TRUE(savings::parse_monero_address(savings::monero_address(keys, cryptonote::STAGENET), cryptonote::STAGENET, info));
  EXPECT_FALSE(savings::parse_monero_address(savings::monero_address(keys, cryptonote::STAGENET), cryptonote::MAINNET, info));

  // one wrong character breaks the checksum
  std::string bad = MONERO_ADDRESS;
  bad[40] = bad[40] == 'A' ? 'B' : 'A';
  EXPECT_FALSE(savings::parse_monero_address(bad, cryptonote::MAINNET, info));
  EXPECT_FALSE(savings::parse_monero_address("", cryptonote::MAINNET, info));
  EXPECT_FALSE(savings::parse_monero_address("4", cryptonote::MAINNET, info));
  EXPECT_FALSE(savings::parse_monero_address(std::string(MONERO_ADDRESS) + "1", cryptonote::MAINNET, info));

  // a Rapd address is no Monero address (and a Monero address no Rapd address)
  cryptonote::account_base rapd;
  rapd.generate();
  const std::string rapd_address = rapd.get_public_address_str(cryptonote::MAINNET);
  EXPECT_FALSE(savings::parse_monero_address(rapd_address, cryptonote::MAINNET, info));
  cryptonote::address_parse_info rapd_info;
  EXPECT_FALSE(cryptonote::get_account_address_from_str(rapd_info, cryptonote::MAINNET, MONERO_ADDRESS));

  // keys that are no points are refused, whatever the checksum says
  crypto::public_key junk;
  memset(&junk, 0xff, sizeof(junk));
  EXPECT_FALSE(savings::parse_monero_address(savings::monero_address(junk, keys.view_public, cryptonote::MAINNET), cryptonote::MAINNET, info));
}

TEST(savings_keys, secret_texts)
{
  const crypto::secret_key spend = test_spend_key();
  const epee::wipeable_string a = savings::derive_secret_text(spend, "savings file password");
  const epee::wipeable_string b = savings::derive_secret_text(spend, "savings file password");
  const epee::wipeable_string c = savings::derive_secret_text(spend, "Haveno account password");
  ASSERT_EQ(64u, a.size());
  EXPECT_EQ(std::string(a.data(), a.size()), std::string(b.data(), b.size()));
  EXPECT_NE(std::string(a.data(), a.size()), std::string(c.data(), c.size()));
  for (size_t i = 0; i < a.size(); ++i)
    EXPECT_TRUE(isxdigit(static_cast<unsigned char>(a.data()[i])));
  // a purpose is not the start of another purpose's text
  const epee::wipeable_string d = savings::derive_secret_text(spend, "savings file passwor");
  EXPECT_NE(std::string(a.data(), a.size()), std::string(d.data(), d.size()));
  crypto::secret_key other = spend;
  other.data[1] ^= 4;
  const epee::wipeable_string e = savings::derive_secret_text(other, "savings file password");
  EXPECT_NE(std::string(a.data(), a.size()), std::string(e.data(), e.size()));
}

TEST(savings_amounts, monero)
{
  uint64_t v = 0;
  ASSERT_TRUE(savings::parse_monero_amount("1.5", v));
  EXPECT_EQ(1500000000000ull, v);
  ASSERT_TRUE(savings::parse_monero_amount("0.000000000001", v));
  EXPECT_EQ(1ull, v);
  ASSERT_TRUE(savings::parse_monero_amount("18446744.073709551615", v));
  EXPECT_EQ(UINT64_MAX, v);
  ASSERT_TRUE(savings::parse_monero_amount("7", v));
  EXPECT_EQ(7 * savings::MONERO_COIN, v);
  ASSERT_TRUE(savings::parse_monero_amount(".5", v));
  EXPECT_EQ(savings::MONERO_COIN / 2, v);
  ASSERT_TRUE(savings::parse_monero_amount("3.", v));
  EXPECT_EQ(3 * savings::MONERO_COIN, v);
  EXPECT_FALSE(savings::parse_monero_amount("18446744.073709551616", v));
  EXPECT_FALSE(savings::parse_monero_amount("0.0000000000001", v));   // a 13th decimal
  for (const char *bad : {"", ".", "-1", "+1", "1e3", "1,5", " 1", "1 ", "0x10", "1.2.3", "abc", "1.5XMR"})
    EXPECT_FALSE(savings::parse_monero_amount(bad, v)) << bad;
  EXPECT_FALSE(savings::parse_monero_amount(std::string(61, '1'), v));
  EXPECT_EQ("1.500000000000", savings::print_monero_amount(1500000000000ull));
  EXPECT_EQ("0.000000000001", savings::print_monero_amount(1));
  EXPECT_EQ("0.000000000000", savings::print_monero_amount(0));
  EXPECT_EQ("18446744.073709551615", savings::print_monero_amount(UINT64_MAX));
}

TEST(savings_amounts, decimals)
{
  uint64_t v = 0;
  // Haveno gives 8 decimals, Rapd has 6: the buyer pays the next unit up, the seller accepts the unit below
  ASSERT_TRUE(savings::decimal_to_units("25000.12345678", 6, true, v));
  EXPECT_EQ(25000123457ull, v);
  ASSERT_TRUE(savings::decimal_to_units("25000.12345678", 6, false, v));
  EXPECT_EQ(25000123456ull, v);
  ASSERT_TRUE(savings::decimal_to_units("25000.12345600", 6, true, v));
  EXPECT_EQ(25000123456ull, v);
  ASSERT_TRUE(savings::decimal_to_units("0.00000001", 6, true, v));
  EXPECT_EQ(1ull, v);
  ASSERT_TRUE(savings::decimal_to_units("0.00000001", 6, false, v));
  EXPECT_EQ(0ull, v);
  ASSERT_TRUE(savings::decimal_to_units("12", 0, false, v));
  EXPECT_EQ(12ull, v);
  EXPECT_FALSE(savings::decimal_to_units("18446744073710", 6, false, v));   // does not fit
  EXPECT_FALSE(savings::decimal_to_units("1e5", 6, false, v));
  EXPECT_FALSE(savings::decimal_to_units("-3", 6, false, v));
  EXPECT_EQ("1.5", savings::units_to_decimal(1500000, 6));
  EXPECT_EQ("20", savings::units_to_decimal(20000000, 6));
  EXPECT_EQ("0.000001", savings::units_to_decimal(1, 6));
  EXPECT_EQ("0", savings::units_to_decimal(0, 6));
  EXPECT_EQ("17", savings::units_to_decimal(17, 0));
  EXPECT_EQ("18446744073709.551615", savings::units_to_decimal(UINT64_MAX, 6));
}

TEST(savings_amounts, price)
{
  uint64_t v = 0;
  // 0.3 Monero at 25000.5 Rapd for one: 7500.15 Rapd
  ASSERT_TRUE(savings::rapd_for_monero(300000000000ull, "25000.5", 6, true, v));
  EXPECT_EQ(7500150000ull, v);
  ASSERT_TRUE(savings::rapd_for_monero(300000000000ull, "25000.5", 6, false, v));
  EXPECT_EQ(7500150000ull, v);
  // one piconero at a price of 1: a millionth of a millionth of a Rapd, which rounds to nothing or to one unit
  ASSERT_TRUE(savings::rapd_for_monero(1, "1", 6, false, v));
  EXPECT_EQ(0ull, v);
  ASSERT_TRUE(savings::rapd_for_monero(1, "1", 6, true, v));
  EXPECT_EQ(1ull, v);
  // thirds
  ASSERT_TRUE(savings::rapd_for_monero(savings::MONERO_COIN / 3, "1", 6, false, v));
  EXPECT_EQ(333333ull, v);
  ASSERT_TRUE(savings::rapd_for_monero(savings::MONERO_COIN / 3, "1", 6, true, v));
  EXPECT_EQ(333334ull, v);
  ASSERT_TRUE(savings::rapd_for_monero(savings::MONERO_COIN, "0.00000001", 8, false, v));
  EXPECT_EQ(1ull, v);
  // more than there can be
  EXPECT_FALSE(savings::rapd_for_monero(UINT64_MAX, "1000000000000000", 6, false, v));
  EXPECT_FALSE(savings::rapd_for_monero(savings::MONERO_COIN, "", 6, false, v));
  EXPECT_FALSE(savings::rapd_for_monero(savings::MONERO_COIN, "1e9", 6, false, v));
  EXPECT_FALSE(savings::rapd_for_monero(savings::MONERO_COIN, "-5", 6, false, v));
  // a price of nothing is a number; what it means is the caller's to refuse
  ASSERT_TRUE(savings::rapd_for_monero(savings::MONERO_COIN, "0", 6, true, v));
  EXPECT_EQ(0ull, v);
}

TEST(savings_files, durable_write)
{
  const boost::filesystem::path dir = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("rapidly-savings-%%%%-%%%%");
  ASSERT_TRUE(boost::filesystem::create_directory(dir));
  const std::string path = (dir / "file").string();
  std::string content;
  EXPECT_FALSE(savings::read_file(path, content));
  ASSERT_TRUE(savings::write_file_durably(path, "one"));
  ASSERT_TRUE(savings::read_file(path, content));
  EXPECT_EQ("one", content);
  const std::string binary("\0two\n\xff", 6);
  ASSERT_TRUE(savings::write_file_durably(path, binary));
  ASSERT_TRUE(savings::read_file(path, content));
  EXPECT_EQ(binary, content);
  ASSERT_TRUE(savings::write_file_durably(path, ""));
  ASSERT_TRUE(savings::read_file(path, content));
  EXPECT_EQ("", content);
  // no second file is left behind
  EXPECT_FALSE(boost::filesystem::exists(path + ".new"));
#ifndef _WIN32
  // only the user reads it
  EXPECT_EQ(boost::filesystem::owner_read | boost::filesystem::owner_write, boost::filesystem::status(path).permissions() & boost::filesystem::all_all);
#endif
  // a folder that is not there
  EXPECT_FALSE(savings::write_file_durably((dir / "none" / "file").string(), "x"));
  boost::filesystem::remove_all(dir);
}

TEST(savings_files, the_password_of_haveno)
{
  const auto pw = [](const std::string &content) { const epee::wipeable_string p = savings::password_in_file(content); return std::string(p.data(), p.size()); };
  // a file whose first line is the password
  EXPECT_EQ("secret", pw("secret"));
  EXPECT_EQ("secret", pw("secret\nmore"));
  EXPECT_EQ("secret", pw("secret\r\n"));
  EXPECT_EQ(" with blanks ", pw(" with blanks \n"));
  EXPECT_EQ("", pw(""));
  EXPECT_EQ("", pw("\nsecret"));
  // Haveno's own config file, read as Haveno reads it
  EXPECT_EQ("0123abcd", pw("# the daemon's options\napiPort=9998\napiPassword=0123abcd\npasswordRequired=true\n"));
  EXPECT_EQ("ab:cd=ef", pw("  apiPassword=ab\\:cd=ef \t\r\n"));
  EXPECT_EQ("x", pw("first line\napiPassword=x"));
  EXPECT_EQ("", pw("apiPort=9998\napiPassword=\n"));
  // a line that only looks like it
  EXPECT_EQ("#apiPassword=no", pw("#apiPassword=no\n"));
  EXPECT_EQ("apiPasswordX=no", pw("apiPasswordX=no\n"));
}

#ifndef _WIN32
namespace
{
  unsigned file_mode(const std::string &path)
  {
    struct stat st;
    return lstat(path.c_str(), &st) == 0 ? (st.st_mode & 07777) : 01000000;
  }
  bool is_link(const std::string &path)
  {
    struct stat st;
    return lstat(path.c_str(), &st) == 0 && S_ISLNK(st.st_mode);
  }
  void put(const std::string &path, const std::string &content, unsigned mode)
  {
    { std::ofstream f(path, std::ios::binary | std::ios::trunc); f << content; }
    chmod(path.c_str(), mode);
  }
}

TEST(savings_files, private_files_are_private_from_their_first_moment)
{
  namespace fs = boost::filesystem;
  const fs::path dir = fs::temp_directory_path() / fs::unique_path("rapidly-savings-%%%%-%%%%");
  ASSERT_TRUE(fs::create_directory(dir));
  // whatever the umask says
  const mode_t old_umask = umask(0);
  const std::string path = (dir / "login").string(), target = (dir / "elsewhere").string();
  std::string content;

  ASSERT_TRUE(savings::write_private_file(path, "secret"));
  EXPECT_EQ(0600u, file_mode(path));
  ASSERT_TRUE(savings::read_file(path, content));
  EXPECT_EQ("secret", content);
  // a file that was there, readable by all: a new file takes its place
  put(path, "old", 0644);
  ASSERT_TRUE(savings::write_private_file(path, "new"));
  EXPECT_EQ(0600u, file_mode(path));
  ASSERT_TRUE(savings::read_file(path, content));
  EXPECT_EQ("new", content);
  // a link that somebody put there is not written through
  put(target, "not yours", 0644);
  fs::remove(path);
  fs::create_symlink(target, path);
  ASSERT_TRUE(savings::write_private_file(path, "mine"));
  EXPECT_FALSE(is_link(path));
  EXPECT_EQ(0600u, file_mode(path));
  ASSERT_TRUE(savings::read_file(target, content));
  EXPECT_EQ("not yours", content);
  EXPECT_EQ(0644u, file_mode(target));
  // nothing is written where there is no folder
  EXPECT_FALSE(savings::write_private_file((dir / "none" / "file").string(), "x"));

  // the same for the second file of a durable write
  const std::string durable = (dir / "swaps").string();
  put(durable + ".new", "left over", 0644);
  ASSERT_TRUE(savings::write_file_durably(durable, "state"));
  EXPECT_EQ(0600u, file_mode(durable));
  fs::create_symlink(target, durable + ".new");
  ASSERT_TRUE(savings::write_file_durably(durable, "state 2"));
  EXPECT_EQ(0600u, file_mode(durable));
  ASSERT_TRUE(savings::read_file(durable, content));
  EXPECT_EQ("state 2", content);
  ASSERT_TRUE(savings::read_file(target, content));
  EXPECT_EQ("not yours", content);

  // a file that is there is made private, a link is not followed, no file is no fault
  const std::string log = (dir / "log").string();
  put(log, "address", 0644);
  EXPECT_TRUE(savings::make_file_private(log));
  EXPECT_EQ(0600u, file_mode(log));
  put(log, "address", 0640);
  EXPECT_TRUE(savings::make_file_private(log));
  EXPECT_EQ(0600u, file_mode(log));
  EXPECT_TRUE(savings::make_file_private((dir / "none").string()));
  const std::string link = (dir / "link").string();
  fs::create_symlink(target, link);
  EXPECT_FALSE(savings::make_file_private(link));
  EXPECT_EQ(0644u, file_mode(target));

  umask(old_umask);
  fs::remove_all(dir);
}

TEST(savings_programs, what_a_started_program_writes_only_the_user_reads)
{
  namespace fs = boost::filesystem;
  const fs::path dir = fs::temp_directory_path() / fs::unique_path("rapidly-savings-%%%%-%%%%");
  ASSERT_TRUE(fs::create_directory(dir));
  const mode_t old_umask = umask(022);
  const std::string out = (dir / "written").string(), mask = (dir / "umask").string(), log = (dir / "log").string();
  savings::child_process child;
  std::string err;
  ASSERT_TRUE(child.start("/bin/sh", {"-c", "umask > '" + mask + "'; echo x > '" + out + "'"}, log, err)) << err;
  for (int i = 0; i < 100 && child.running(); ++i)
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  EXPECT_FALSE(child.running());
  EXPECT_EQ(0600u, file_mode(out));
  EXPECT_EQ(0600u, file_mode(mask));
  EXPECT_EQ(0600u, file_mode(log));
  std::string content;
  ASSERT_TRUE(savings::read_file(mask, content));
  EXPECT_EQ("0077", content.substr(0, 4));
  umask(old_umask);
  fs::remove_all(dir);
}
#endif

TEST(savings_wallet, files_and_defaults)
{
  EXPECT_EQ("/some/where/wallet.savings", savings::savings_wallet::file_name("/some/where/wallet"));
  EXPECT_FALSE(savings::savings_wallet::exists("/nowhere/at/all/wallet"));
  EXPECT_EQ("127.0.0.1:18081", savings::default_monero_daemon_address(cryptonote::MAINNET));
  EXPECT_EQ("127.0.0.1:28081", savings::default_monero_daemon_address(cryptonote::TESTNET));
  EXPECT_EQ("127.0.0.1:38081", savings::default_monero_daemon_address(cryptonote::STAGENET));
}

TEST(savings_programs, are_found_where_the_user_put_them)
{
  namespace fs = boost::filesystem;
  const fs::path dir = fs::temp_directory_path() / fs::unique_path("rapidly-savings-%%%%-%%%%");
  ASSERT_TRUE(fs::create_directories(dir / "bin"));
  const fs::path program = dir / "bin" / "a-monero-program";
  { std::ofstream f(program.string()); f << "#!/bin/sh\n"; }
  // by its path, in the folder beside the wallet, and never by a bare name in the folder the user stands in
  EXPECT_EQ(program.string(), savings::find_program(program.string(), ""));
  EXPECT_EQ(program.string(), savings::find_program("a-monero-program", (dir / "bin").string()));
  EXPECT_EQ("", savings::find_program("a-monero-program", ""));
  EXPECT_EQ("", savings::find_program((dir / "bin" / "none").string(), (dir / "bin").string()));
  const fs::path before = fs::current_path();
  fs::current_path(dir / "bin");
  EXPECT_EQ("", savings::find_program("a-monero-program", ""));
  fs::current_path(before);
  fs::remove_all(dir);
  // the wallet program knows where it is itself
  EXPECT_FALSE(savings::own_program_dir().empty());
  const uint16_t port = savings::find_free_local_port();
  EXPECT_NE(0, port);
}
