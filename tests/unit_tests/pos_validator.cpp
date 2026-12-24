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

// The file in which a node records what its validators' keys have signed. A validator that
// signs against its record is slashed, so the file is read strictly.

#include <cstdint>
#include <fstream>
#include <iostream>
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

  pos::bls_public_key test_key(uint64_t n)
  {
    const crypto::hash seed = pos::sha256("rapd unit test protection key:" + std::to_string(n));
    pos::bls_secret_key sk;
    pos::bls_public_key pk;
    if (!pos::bls::derive_secret_key((const unsigned char*)seed.data, sizeof(seed.data), sk) || !pos::bls::secret_key_to_public_key(sk, pk))
      throw std::runtime_error("key derivation failed");
    return pk;
  }

  std::string hex(const pos::bls_public_key &pk)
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
