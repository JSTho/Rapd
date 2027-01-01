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

// The file in which a node records what its validators' keys have signed, and the file with the
// keys. A validator that signs against its record is slashed, so the record is read strictly.

#include <cstdint>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <boost/filesystem.hpp>
#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#include "gtest/gtest.h"
#include "cryptonote_core/pos_validator.h"
#include "pos/pos_state.h"
#include "pos_test_keys.h"
#include "string_tools.h"

namespace
{
  typedef cryptonote::pos_validator::protection_record record;

  struct temp_file
  {
    boost::filesystem::path path;

    temp_file(): path(boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("rapd-protection-%%%%-%%%%-%%%%-%%%%"))
    {
    }

    ~temp_file()
    {
      boost::system::error_code ec;
      boost::filesystem::remove(path, ec);
      boost::filesystem::remove(path.string() + ".tmp", ec);
    }

    std::string name() const { return path.string(); }

    void write(const std::string &text) const
    {
      std::ofstream out(name(), std::ios::binary | std::ios::trunc);
      out << text;
    }
  };

  typedef cryptonote::pos_validator::file_key file_key;

  // (the smallest keys: nothing here depends on how large they are)
  const pos::config &rules()
  {
    static const pos::config c = pos_test::small_keys(pos::test_config());
    return c;
  }

  pos::validator_public_key test_key(uint64_t n)
  {
    return pos_test::long_term_key(pos_test::secret_key(n, "protection key"), rules())->public_key();
  }

  std::string hex(const pos::validator_public_key &pk)
  {
    return epee::string_tools::pod_to_hex(pk);
  }

  record make_record(uint64_t key, bool proposed, uint64_t slot, bool attested, uint64_t source, uint64_t target)
  {
    record r;
    r.pubkey = test_key(key);
    r.proposed = proposed;
    r.last_proposal_slot = slot;
    r.attested = attested;
    r.last_source_epoch = source;
    r.last_target_epoch = target;
    return r;
  }

  bool same(const record &a, const record &b)
  {
    return a.pubkey == b.pubkey && a.proposed == b.proposed && a.last_proposal_slot == b.last_proposal_slot
        && a.attested == b.attested && a.last_source_epoch == b.last_source_epoch && a.last_target_epoch == b.last_target_epoch;
  }

  const char *const HEADER = "# Rapd validator slashing protection: public key, newest slot with a signed block, newest source and target epoch of a signed vote\n";
}

TEST(pos_validator, protection_file_is_written_and_read_back)
{
  temp_file file;
  std::vector<record> records, read;
  std::string err;

  // a file that does not exist holds no record, and that is no error
  read.push_back(make_record(9, true, 1, true, 1, 1));
  ASSERT_TRUE(cryptonote::pos_validator::read_protection_file(file.name(), read, err)) << err;
  ASSERT_TRUE(read.empty());

  records.push_back(make_record(1, true, 12, true, 3, 4));
  records.push_back(make_record(2, false, 0, true, 0, 0));
  records.push_back(make_record(3, true, 0, false, 0, 0));
  records.push_back(make_record(4, false, 0, false, 0, 0));
  records.push_back(make_record(5, true, UINT64_MAX, true, UINT64_MAX - 1, UINT64_MAX));
  ASSERT_TRUE(cryptonote::pos_validator::write_protection_file(file.name(), records));
  ASSERT_FALSE(boost::filesystem::exists(file.name() + ".tmp"));
  ASSERT_TRUE(cryptonote::pos_validator::read_protection_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), records.size());
  for (size_t i = 0; i < records.size(); ++i)
    ASSERT_TRUE(same(read[i], records[i])) << i;

  // writing replaces what the file held
  records.resize(2);
  records[0].last_proposal_slot = 13;
  ASSERT_TRUE(cryptonote::pos_validator::write_protection_file(file.name(), records));
  ASSERT_TRUE(cryptonote::pos_validator::read_protection_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), 2u);
  ASSERT_TRUE(same(read[0], records[0]));
  ASSERT_TRUE(same(read[1], records[1]));

  // the form of the file: a comment line, then a line for each key
  std::ifstream in(file.name());
  std::string line;
  ASSERT_TRUE((bool)std::getline(in, line));
  ASSERT_EQ(line + "\n", HEADER);
  ASSERT_TRUE((bool)std::getline(in, line));
  ASSERT_EQ(line, hex(test_key(1)) + " 13 3 4");
  ASSERT_TRUE((bool)std::getline(in, line));
  ASSERT_EQ(line, hex(test_key(2)) + " - 0 0");
  ASSERT_FALSE((bool)std::getline(in, line));

  // a place that cannot be written to
  ASSERT_FALSE(cryptonote::pos_validator::write_protection_file((file.path / "no" / "such" / "directory").string(), records));
}

#ifndef _WIN32
TEST(pos_validator, protection_file_in_a_directory_that_cannot_be_synced)
{
  // A directory in which files can be made and replaced but which cannot be opened for reading
  // cannot be synced to the disk. The file is written all the same, and once it is the new
  // file, writing it has not failed.
  struct temp_directory
  {
    boost::filesystem::path path;
    temp_directory(): path(boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("rapd-protection-dir-%%%%-%%%%-%%%%-%%%%")) {}
    ~temp_directory()
    {
      chmod(path.c_str(), 0700);
      boost::system::error_code ec;
      boost::filesystem::remove(path / "protection", ec);
      boost::filesystem::remove(path / "protection.tmp", ec);
      boost::filesystem::remove(path, ec);
    }
  } dir;
  ASSERT_TRUE(boost::filesystem::create_directory(dir.path));
  ASSERT_EQ(chmod(dir.path.c_str(), 0300), 0);
  const int fd = open(dir.path.c_str(), O_RDONLY);
  if (fd >= 0)
  {
    // a user whom no permission stops (the administrator): there is nothing to see here
    close(fd);
    std::cout << "[  SKIPPED ] the directory can be read all the same: run this test as a user without that right" << std::endl;
    return;
  }
  ASSERT_EQ(errno, EACCES);
  const std::string file = (dir.path / "protection").string();
  std::vector<record> records, read;
  std::string err;
  records.push_back(make_record(1, true, 12, true, 3, 4));
  ASSERT_TRUE(cryptonote::pos_validator::write_protection_file(file, records));
  ASSERT_TRUE(cryptonote::pos_validator::read_protection_file(file, read, err)) << err;
  ASSERT_EQ(read.size(), 1u);
  ASSERT_TRUE(same(read[0], records[0]));
  // and again, over the file that is there
  records[0].last_proposal_slot = 13;
  records.push_back(make_record(2, false, 0, true, 5, 6));
  ASSERT_TRUE(cryptonote::pos_validator::write_protection_file(file, records));
  ASSERT_TRUE(cryptonote::pos_validator::read_protection_file(file, read, err)) << err;
  ASSERT_EQ(read.size(), 2u);
  ASSERT_TRUE(same(read[0], records[0]));
  ASSERT_TRUE(same(read[1], records[1]));
}
#endif

TEST(pos_validator, protection_file_is_read_strictly)
{
  temp_file file;
  const std::string a = hex(test_key(1)), b = hex(test_key(2));
  std::vector<record> read;
  std::string err;

  // what is taken: comments, empty lines, spaces and a carriage return at the end of a line,
  // "-" for nothing signed, the largest number
  file.write(std::string(HEADER) + "\n" + a + " 12 3 4\r\n" + "# a comment\n" + b + "  -   -  - \t\n" + hex(test_key(3)) + " 18446744073709551615 007 8");
  ASSERT_TRUE(cryptonote::pos_validator::read_protection_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), 3u);
  ASSERT_TRUE(same(read[0], make_record(1, true, 12, true, 3, 4)));
  ASSERT_TRUE(same(read[1], make_record(2, false, 0, false, 0, 0)));
  ASSERT_TRUE(same(read[2], make_record(3, true, UINT64_MAX, true, 7, 8)));

  // What is not: a line that is anything but a key and three fields that are a number or "-".
  // The whole file is refused then, good lines and all.
  const std::vector<std::string> bad_lines = {
    a + " 12abc 3 4",                     // a number with something behind it
    a + " 12 3x 4",
    a + " 12 3 4.0",
    a + " -5 3 4",                        // signs
    a + " +5 3 4",
    a + " 12 -3 4",
    a + " 0x10 3 4",                      // not decimal
    a + " 12 3",                          // a field is missing
    a + " 12",
    a,
    a + " 12 3 4 5",                      // one too many
    a + " 12 - 4",                        // a vote has a source and a target
    a + " 12 3 -",
    a + " 18446744073709551616 3 4",      // too large for a number
    a + " 12 3 99999999999999999999999",
    a + " 12 3 000000000000000000004",    // more digits than a number has
    a.substr(2) + " 12 3 4",              // not a key
    a + "00 12 3 4",
    std::string(a.size(), 'z') + " 12 3 4",
    "12 3 4",
  };
  for (const std::string &bad: bad_lines)
  {
    file.write(std::string(HEADER) + b + " 1 2 3\n" + bad + "\n");
    read.push_back(make_record(9, true, 1, true, 1, 1));
    err.clear();
    ASSERT_FALSE(cryptonote::pos_validator::read_protection_file(file.name(), read, err)) << bad;
    ASSERT_TRUE(read.empty()) << bad;
    ASSERT_NE(err.find("line 3"), std::string::npos) << bad << ": " << err;
  }
}

TEST(pos_validator, protection_file_lines_for_one_key_are_taken_together)
{
  temp_file file;
  const std::string a = hex(test_key(1)), b = hex(test_key(2));
  std::vector<record> read;
  std::string err;

  // Two lines for a key, as when two files were put together: every number is the newer of
  // the two, in whichever order the lines come. A record must never go back.
  file.write(a + " 10 3 7\n" + b + " 5 1 2\n" + a + " 12 2 9\n");
  ASSERT_TRUE(cryptonote::pos_validator::read_protection_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), 2u);
  ASSERT_TRUE(same(read[0], make_record(1, true, 12, true, 3, 9)));
  ASSERT_TRUE(same(read[1], make_record(2, true, 5, true, 1, 2)));
  file.write(a + " 12 2 9\n" + b + " 5 1 2\n" + a + " 10 3 7\n");
  ASSERT_TRUE(cryptonote::pos_validator::read_protection_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), 2u);
  ASSERT_TRUE(same(read[0], make_record(1, true, 12, true, 3, 9)));

  // a line that says "nothing signed" takes nothing away from one that says otherwise
  file.write(a + " 10 3 7\n" + a + " - - -\n");
  ASSERT_TRUE(cryptonote::pos_validator::read_protection_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), 1u);
  ASSERT_TRUE(same(read[0], make_record(1, true, 10, true, 3, 7)));
  file.write(a + " - - -\n" + a + " - 3 7\n" + a + " 10 - -\n" + a + " 0 0 0\n");
  ASSERT_TRUE(cryptonote::pos_validator::read_protection_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), 1u);
  ASSERT_TRUE(same(read[0], make_record(1, true, 10, true, 3, 7)));
}

TEST(pos_validator, a_line_of_a_key_file)
{
  const pos::validator_secret_key secret = pos_test::secret_key(3);
  const pos::validator_public_key pubkey = pos_test::long_term_key(secret, rules())->public_key();
  const std::string s = cryptonote::pos_validator::key_to_hex(secret), p = hex(pubkey);
  ASSERT_EQ(s.size(), 64u);
  ASSERT_EQ(p.size(), 96u);
  const auto is_secret = [&](const file_key &k) { return memcmp(k.secret.data, secret.data, sizeof(secret.data)) == 0; };
  file_key key;
  // the secret key alone
  ASSERT_TRUE(cryptonote::pos_validator::parse_key_line(s, key));
  ASSERT_TRUE(is_secret(key));
  ASSERT_FALSE(key.has_pubkey);
  // with the public key behind it
  std::string upper = s;
  for (char &ch: upper)
    ch = (char)toupper(ch);
  for (const std::string &line: {s + " " + p, s + "\t" + p, s + "  \t " + p, upper + " " + p})
  {
    key = file_key();
    ASSERT_TRUE(cryptonote::pos_validator::parse_key_line(line, key)) << line;
    ASSERT_TRUE(is_secret(key));
    ASSERT_TRUE(key.has_pubkey);
    ASSERT_EQ(key.pubkey, pubkey);
  }
  for (const std::string &bad: {std::string(), s.substr(1), s.substr(0, 63), s + "0", s + p, s + " " + p.substr(1), s + " " + p + "0", s + " " + p + " " + p, s + " ", s + " " + s,
      " " + s, p, p + " " + s, "x" + s.substr(1), s + " x" + p.substr(1), s + " # mine", std::string(64, '0'), std::string(64, '0') + " " + p, "0x" + s})
    ASSERT_FALSE(cryptonote::pos_validator::parse_key_line(bad, key)) << bad;
}

// The public key in the file says which network the line was made for.
TEST(pos_validator, a_key_is_for_one_network)
{
  const pos::validator_secret_key secret = pos_test::secret_key(3);
  file_key key;
  std::string err;
  ASSERT_TRUE(cryptonote::pos_validator::parse_key_line(cryptonote::pos_validator::key_to_hex(secret), key));
  const std::shared_ptr<const pos::long_term_key> made = cryptonote::pos_validator::make_long_term_key(key, rules(), err);
  ASSERT_TRUE(made != nullptr) << err;
  ASSERT_TRUE(made->tree().made());
  // (made by several threads, it is the same)
  ASSERT_EQ(made->public_key(), pos_test::long_term_key(secret, rules())->public_key());
  const std::string line = cryptonote::pos_validator::key_to_hex(secret) + " " + hex(made->public_key());
  ASSERT_TRUE(cryptonote::pos_validator::parse_key_line(line, key));
  ASSERT_TRUE(cryptonote::pos_validator::make_long_term_key(key, rules(), err) != nullptr) << err;
  pos::config other = rules();
  other.network_id[3] ^= 1;
  ASSERT_TRUE(cryptonote::pos_validator::make_long_term_key(key, other, err) == nullptr);
  ASSERT_NE(err.find(hex(made->public_key())), std::string::npos) << err;
  // and the message says what the key is there
  ASSERT_NE(err.find(hex(pos::get_public_key(secret, other))), std::string::npos) << err;
}

TEST(pos_validator, a_key_that_is_added_leaves_the_others_in_the_file)
{
  temp_file file;
  std::vector<pos::validator_secret_key> added;
  std::vector<pos::validator_public_key> pubkeys;
  std::vector<file_key> read;
  std::string err;
  // (as many as take more room than one read of the file gets)
  for (size_t i = 0; i < 70; ++i)
  {
    pos::validator_secret_key key;
    pos::validator_public_key pubkey;
    ASSERT_TRUE(cryptonote::pos_validator::add_key_to_file(file.name(), rules(), key, pubkey, err)) << err;
    added.push_back(key);
    pubkeys.push_back(pubkey);
  }
  ASSERT_TRUE(cryptonote::pos_validator::read_key_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), added.size());
  for (size_t i = 0; i < added.size(); ++i)
  {
    ASSERT_EQ(memcmp(read[i].secret.data, added[i].data, sizeof(added[i].data)), 0) << i;
    ASSERT_TRUE(read[i].has_pubkey) << i;
    ASSERT_TRUE(read[i].pubkey == pubkeys[i]) << i;
    ASSERT_TRUE(pos::get_public_key(read[i].secret, rules()) == pubkeys[i]) << i;
  }
  // the form of the file: a comment line, then the two keys of each validator
  const auto text_of = [&]() {
    std::ifstream in(file.name(), std::ios::binary);
    std::stringstream text;
    text << in.rdbuf();
    return text.str();
  };
  std::string expected = "# Rapd validator keys, one validator per line: the secret key, the public key. Whoever reads this file can get the validators slashed.\n";
  for (size_t i = 0; i < added.size(); ++i)
    expected += cryptonote::pos_validator::key_to_hex(added[i]) + " " + hex(pubkeys[i]) + "\n";
  ASSERT_EQ(text_of(), expected);

  // a file that somebody has written: a remark, an empty line, a secret key alone, no end of line after the last key
  const std::string first = cryptonote::pos_validator::key_to_hex(added[0]), second = cryptonote::pos_validator::key_to_hex(added[1]) + " " + hex(pubkeys[1]);
  file.write("# mine\n\n" + first + "\r\n" + second);
  pos::validator_secret_key key;
  pos::validator_public_key pubkey;
  ASSERT_TRUE(cryptonote::pos_validator::add_key_to_file(file.name(), rules(), key, pubkey, err)) << err;
  ASSERT_EQ(text_of(), "# mine\n\n" + first + "\r\n" + second + "\n" + cryptonote::pos_validator::key_to_hex(key) + " " + hex(pubkey) + "\n");
  ASSERT_TRUE(cryptonote::pos_validator::read_key_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), 3u);
  ASSERT_FALSE(read[0].has_pubkey);
  ASSERT_TRUE(read[1].has_pubkey);
  ASSERT_TRUE(read[2].has_pubkey);

  // an empty file is a file without keys
  file.write("");
  ASSERT_TRUE(cryptonote::pos_validator::read_key_file(file.name(), read, err)) << err;
  ASSERT_TRUE(read.empty());
  ASSERT_TRUE(cryptonote::pos_validator::add_key_to_file(file.name(), rules(), key, pubkey, err)) << err;
  ASSERT_TRUE(cryptonote::pos_validator::read_key_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), 1u);

  // one line that is none, and nothing is read: the line is named, what stands in it is not
  file.write(first + "\n" + second + "0\n");
  ASSERT_FALSE(cryptonote::pos_validator::read_key_file(file.name(), read, err));
  ASSERT_TRUE(read.empty());
  ASSERT_NE(err.find("line 2"), std::string::npos) << err;
  ASSERT_EQ(err.find(second.substr(0, 16)), std::string::npos) << err;
}

#ifndef _WIN32
TEST(pos_validator, a_key_file_that_cannot_be_read_is_left_as_it_is)
{
  // Adding a key replaces the file by a new one that holds the old keys as well. If the old
  // ones cannot be read (a fault of the disk), the file has to stay: without the key a
  // validator can never be told to leave. A name that leads to a directory stands for such a
  // file: it can be opened, and reading from it fails.
  temp_file directory, file;
  ASSERT_TRUE(boost::filesystem::create_directory(directory.path));
  boost::filesystem::create_symlink(directory.path, file.path);
  std::vector<file_key> read;
  std::string err;
  ASSERT_FALSE(cryptonote::pos_validator::read_key_file(file.name(), read, err));
  ASSERT_NE(err.find("cannot read"), std::string::npos) << err;
  err.clear();
  pos::validator_secret_key key;
  pos::validator_public_key pubkey;
  ASSERT_FALSE(cryptonote::pos_validator::add_key_to_file(file.name(), rules(), key, pubkey, err));
  ASSERT_NE(err.find("cannot read"), std::string::npos) << err;
  ASSERT_TRUE(boost::filesystem::is_symlink(file.path));

  // nor is a record of signatures that cannot be read one without entries
  std::vector<record> records;
  err.clear();
  ASSERT_FALSE(cryptonote::pos_validator::read_protection_file(file.name(), records, err));
  ASSERT_NE(err.find("cannot read"), std::string::npos) << err;
}

TEST(pos_validator, a_new_key_file_uses_nothing_that_was_there)
{
  // The new file is made beside the old one, under a name that anybody can work out, and then
  // takes its place. What lies there already may be readable by others or lead somewhere else.
  temp_file file, other;
  const std::string tmp = file.name() + ".tmp";
  const auto rights = [&]() {
    const boost::filesystem::file_status st = boost::filesystem::symlink_status(file.path);
    return st.type() == boost::filesystem::regular_file ? (int)(st.permissions() & 0777) : -1;
  };
  pos::validator_secret_key key;
  pos::validator_public_key pubkey;
  std::string err;
  other.write("something else");
  ASSERT_EQ(chmod(other.name().c_str(), 0666), 0);
  boost::filesystem::create_symlink(other.path, tmp);
  ASSERT_TRUE(cryptonote::pos_validator::add_key_to_file(file.name(), rules(), key, pubkey, err)) << err;
  ASSERT_EQ(rights(), 0600);
  std::ifstream in(other.name());
  std::string line;
  ASSERT_TRUE((bool)std::getline(in, line));
  ASSERT_EQ(line, "something else");

  boost::filesystem::rename(other.path, tmp);
  ASSERT_TRUE(cryptonote::pos_validator::add_key_to_file(file.name(), rules(), key, pubkey, err)) << err;
  ASSERT_EQ(rights(), 0600);
  ASSERT_FALSE(boost::filesystem::exists(tmp));
  std::vector<file_key> read;
  ASSERT_TRUE(cryptonote::pos_validator::read_key_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), 2u);

  // a directory cannot be taken out of the way: no key is added, and the file stays
  ASSERT_TRUE(boost::filesystem::create_directory(tmp));
  ASSERT_FALSE(cryptonote::pos_validator::add_key_to_file(file.name(), rules(), key, pubkey, err));
  ASSERT_NE(err.find("cannot write"), std::string::npos) << err;
  ASSERT_TRUE(cryptonote::pos_validator::read_key_file(file.name(), read, err)) << err;
  ASSERT_EQ(read.size(), 2u);
}
#endif

#ifndef _WIN32
TEST(pos_validator, a_link_to_a_key_file_stays_a_link)
{
  // the keys may lie on another (an encrypted) disk
  temp_file directory, link;
  ASSERT_TRUE(boost::filesystem::create_directory(directory.path));
  const std::string file = (directory.path / "keys").string();
  boost::filesystem::create_symlink(file, link.path);
  pos::validator_secret_key key;
  pos::validator_public_key pubkey;
  std::vector<file_key> read;
  std::vector<record> records, read_records;
  records.push_back(make_record(1, true, 12, true, 3, 4));
  std::string err;

  // while the disk is not there, there is no file, but that does not make this a new one
  ASSERT_FALSE(cryptonote::pos_validator::add_key_to_file(link.name(), rules(), key, pubkey, err));
  ASSERT_NE(err.find("cannot open"), std::string::npos) << err;
  err.clear();
  ASSERT_FALSE(cryptonote::pos_validator::read_protection_file(link.name(), read_records, err));
  ASSERT_NE(err.find("cannot open"), std::string::npos) << err;
  ASSERT_FALSE(cryptonote::pos_validator::write_protection_file(link.name(), records));
  ASSERT_TRUE(boost::filesystem::is_symlink(link.path));
  ASSERT_FALSE(boost::filesystem::exists(file));

  // a key is added to the file that the link leads to
  ASSERT_TRUE(cryptonote::pos_validator::add_key_to_file(file, rules(), key, pubkey, err)) << err;
  ASSERT_TRUE(cryptonote::pos_validator::add_key_to_file(link.name(), rules(), key, pubkey, err)) << err;
  ASSERT_TRUE(boost::filesystem::is_symlink(link.path));
  ASSERT_FALSE(boost::filesystem::is_symlink(file));
  ASSERT_TRUE(cryptonote::pos_validator::read_key_file(file, read, err)) << err;
  ASSERT_EQ(read.size(), 2u);

  // and so is the record of signatures
  ASSERT_TRUE(cryptonote::pos_validator::write_protection_file(link.name(), records));
  ASSERT_TRUE(boost::filesystem::is_symlink(link.path));
  ASSERT_TRUE(cryptonote::pos_validator::read_protection_file(file, read_records, err)) << err;
  ASSERT_EQ(read_records.size(), 1u);
  ASSERT_TRUE(same(read_records[0], records[0]));
  ASSERT_FALSE(boost::filesystem::exists(link.name() + ".tmp"));
  ASSERT_FALSE(boost::filesystem::exists(file + ".tmp"));
  ASSERT_TRUE(boost::filesystem::remove(file));
}
#endif

TEST(pos_validator, a_file_that_cannot_be_put_in_place_leaves_nothing_behind)
{
  // (a file cannot take the place of a directory)
  temp_file directory;
  ASSERT_TRUE(boost::filesystem::create_directory(directory.path));
  std::vector<record> records;
  records.push_back(make_record(1, true, 12, true, 3, 4));
  ASSERT_FALSE(cryptonote::pos_validator::write_protection_file(directory.name(), records));
  ASSERT_FALSE(boost::filesystem::exists(directory.name() + ".tmp"));
}
