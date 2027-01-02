// Copyright (c) 2018, The X-CASH Project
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

#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#ifndef _WIN32
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#endif
#include <memory>
#include <thread>
#include <boost/filesystem.hpp>

#include "gtest/gtest.h"

#include "string_tools.h"
#include "crypto/crypto.h"
#include "crypto/random.h"
#include "crypto/chacha.h"
#include "ringct/rctOps.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "wallet/ringdb.h"

static crypto::chacha_key generate_chacha_key()
{
  crypto::chacha_key chacha_key;
  uint64_t password = crypto::rand<uint64_t>();
  crypto::generate_chacha_key(std::string((const char*)&password, sizeof(password)), chacha_key, 1);
  return chacha_key;
}

static crypto::key_image generate_key_image()
{
  crypto::key_image key_image;
  cryptonote::keypair keypair = cryptonote::keypair::generate(hw::get_device("default"));
  crypto::generate_key_image(keypair.pub, keypair.sec, key_image);
  return key_image;
}

static crypto::chacha_key get_KEY_1() { static const crypto::chacha_key KEY_1 = generate_chacha_key(); return KEY_1; }
static crypto::chacha_key get_KEY_2() { static const crypto::chacha_key KEY_2 = generate_chacha_key(); return KEY_2; }
static crypto::key_image get_KEY_IMAGE_1() { static const crypto::key_image KEY_IMAGE_1 = generate_key_image(); return KEY_IMAGE_1; }

#define KEY_1 get_KEY_1()
#define KEY_2 get_KEY_2()
#define KEY_IMAGE_1 get_KEY_IMAGE_1()

class RingDB: public tools::ringdb
{
public:
  RingDB(const char *genesis = ""): tools::ringdb(make_filename(), genesis) { }
  ~RingDB() { close(); boost::filesystem::remove_all(filename); free(filename); }

private:
  std::string make_filename()
  {
    boost::filesystem::path path =
      boost::filesystem::temp_directory_path();
#if defined(__MINGW32__) || defined(__MINGW__)
    filename = tempnam(path.string().c_str(), "rapidly-ringdb-test-");
    EXPECT_TRUE(filename != NULL);
#else
    path /= "rapidly-ringdb-test-XXXXXX";
    filename = strdup(path.string().c_str());
    EXPECT_TRUE(mkdtemp(filename) != NULL);
#endif
    return filename;
  }

private:
  char *filename;
};

TEST(ringdb, not_found)
{
  RingDB ringdb;
  std::vector<uint64_t> outs;
  ASSERT_FALSE(ringdb.get_ring(KEY_1, KEY_IMAGE_1, outs));
}

TEST(ringdb, found)
{
  RingDB ringdb;
  std::vector<uint64_t> outs, outs2;
  outs.push_back(43); outs.push_back(7320); outs.push_back(8429);
  ASSERT_TRUE(ringdb.set_ring(KEY_1, KEY_IMAGE_1, outs, false));
  ASSERT_TRUE(ringdb.get_ring(KEY_1, KEY_IMAGE_1, outs2));
  ASSERT_EQ(outs, outs2);
}

TEST(ringdb, convert)
{
  RingDB ringdb;
  std::vector<uint64_t> outs, outs2;
  outs.push_back(43); outs.push_back(7320); outs.push_back(8429);
  ASSERT_TRUE(ringdb.set_ring(KEY_1, KEY_IMAGE_1, outs, true));
  ASSERT_TRUE(ringdb.get_ring(KEY_1, KEY_IMAGE_1, outs2));
  ASSERT_EQ(outs2.size(), 3);
  ASSERT_EQ(outs2[0], 43);
  ASSERT_EQ(outs2[1], 43+7320);
  ASSERT_EQ(outs2[2], 43+7320+8429);
}

TEST(ringdb, different_genesis)
{
  RingDB ringdb;
  std::vector<uint64_t> outs, outs2;
  outs.push_back(43); outs.push_back(7320); outs.push_back(8429);
  ASSERT_TRUE(ringdb.set_ring(KEY_1, KEY_IMAGE_1, outs, false));
  ASSERT_FALSE(ringdb.get_ring(KEY_2, KEY_IMAGE_1, outs2));
}

namespace
{
  struct temporary_folder
  {
    const boost::filesystem::path path;
    temporary_folder(): path(boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("rapidly-ringdb-test-%%%%-%%%%-%%%%")) {}
    ~temporary_folder() { boost::filesystem::remove_all(path); }
  };

  crypto::key_image numbered_key_image(uint64_t n)
  {
    crypto::key_image ki;
    memset(&ki, 0x17, sizeof(ki));
    memcpy(&ki, &n, sizeof(n));
    return ki;
  }

#ifndef _WIN32
  // Whether another program would find that nobody has the database open. It would make the locks in it anew then, whoever may hold one.
  bool looks_unused(const boost::filesystem::path &folder)
  {
    const std::string lock_file = (folder / "lock.mdb").string();
    const pid_t child = fork();
    if (child == 0)
    {
      const int fd = open(lock_file.c_str(), O_RDWR);
      struct flock lock;
      memset(&lock, 0, sizeof(lock));
      lock.l_type = F_WRLCK;
      lock.l_whence = SEEK_SET;
      lock.l_len = 1;
      _exit(fd < 0 || fcntl(fd, F_GETLK, &lock) ? 2 : lock.l_type == F_UNLCK ? 1 : 0);
    }
    int status = -1;
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) > 1)
      throw std::runtime_error("failed to look at the lock file");
    return WEXITSTATUS(status) == 1;
  }
#endif
}

// A process may not have an LMDB database open twice: closing one of the two gives up the lock of the other. The wallet RPC server
// has two wallets open for a moment whenever it changes from one to another.
TEST(ringdb, wallets_of_one_process_share_the_database)
{
  const temporary_folder folder;
  const std::vector<uint64_t> ring = {43, 7320, 8429}, other_ring = {5, 6, 7};
  std::vector<uint64_t> outs;
  std::unique_ptr<tools::ringdb> first(new tools::ringdb(folder.path.string(), "one")), second, other_network;
  // (the same folder by another name)
  second.reset(new tools::ringdb((folder.path / "..").string() + "/" + folder.path.filename().string(), "one"));
  other_network.reset(new tools::ringdb(folder.path.string(), "another"));

  // what one stores the other finds, if it is on the same network
  ASSERT_TRUE(first->set_ring(KEY_1, KEY_IMAGE_1, ring, false));
  ASSERT_TRUE(second->get_ring(KEY_1, KEY_IMAGE_1, outs));
  ASSERT_EQ(outs, ring);
  ASSERT_FALSE(other_network->get_ring(KEY_1, KEY_IMAGE_1, outs));
  ASSERT_TRUE(other_network->set_ring(KEY_1, KEY_IMAGE_1, other_ring, false));

  // one is closed: the others have the database, and other programs see that
  first.reset();
#ifndef _WIN32
  ASSERT_FALSE(looks_unused(folder.path));
#endif
  ASSERT_TRUE(second->get_ring(KEY_1, KEY_IMAGE_1, outs));
  ASSERT_EQ(outs, ring);
  // from one wallet to the next, as the RPC server does it
  for (int i = 0; i < 3; ++i)
  {
    first.reset(new tools::ringdb(folder.path.string(), "one"));
    second.reset();
    second = std::move(first);
    other_network.reset();
#ifndef _WIN32
    ASSERT_FALSE(looks_unused(folder.path)) << i;
#endif
    ASSERT_TRUE(second->set_ring(KEY_1, numbered_key_image(i), ring, false));
    ASSERT_TRUE(second->get_ring(KEY_1, KEY_IMAGE_1, outs)) << i;
    ASSERT_EQ(outs, ring);
  }

  // the last one closes it, and it is there when it is opened again
  second.reset();
#ifndef _WIN32
  ASSERT_TRUE(looks_unused(folder.path));
#endif
  first.reset(new tools::ringdb(folder.path.string(), "another"));
  ASSERT_TRUE(first->get_ring(KEY_1, KEY_IMAGE_1, outs));
  ASSERT_EQ(outs, other_ring);

  // a folder that is none: an error, and nothing of it is left behind
  const boost::filesystem::path file = folder.path / "file" / "data.mdb";
  boost::filesystem::create_directories(file / "no-database");
  for (int i = 0; i < 2; ++i)
    ASSERT_ANY_THROW(tools::ringdb(file.parent_path().string(), "one"));
  boost::filesystem::remove_all(file);
  ASSERT_NO_THROW(tools::ringdb(file.parent_path().string(), "one"));
}

TEST(ringdb, wallets_of_one_process_may_use_it_at_the_same_time)
{
  const temporary_folder folder;
  const uint64_t threads = 4, rings = 25;
  std::vector<uint64_t> failures(threads, 0);
  std::vector<std::thread> running;
  for (uint64_t t = 0; t < threads; ++t)
    running.emplace_back([&, t]() {
      try
      {
        for (uint64_t i = 0; i < rings; ++i)
        {
          // each opens it again and again, so that it is closed for good at times
          tools::ringdb db(folder.path.string(), t % 2 ? "one" : "another");
          const std::vector<uint64_t> ring = {t + 1, t + 2, t + i + 3};
          std::vector<uint64_t> outs;
          if (!db.set_ring(KEY_1, numbered_key_image(t * rings + i), ring, false) || !db.get_ring(KEY_1, numbered_key_image(t * rings + i), outs) || outs != ring)
            ++failures[t];
        }
      }
      catch (const std::exception &e) { failures[t] += 1000; }
    });
  for (std::thread &t: running)
    t.join();
  for (uint64_t t = 0; t < threads; ++t)
    ASSERT_EQ(failures[t], 0u) << t;
  for (uint64_t t = 0; t < threads; ++t)
  {
    tools::ringdb db(folder.path.string(), t % 2 ? "one" : "another");
    std::vector<uint64_t> outs;
    for (uint64_t i = 0; i < rings; ++i)
    {
      ASSERT_TRUE(db.get_ring(KEY_1, numbered_key_image(t * rings + i), outs)) << t << " " << i;
      ASSERT_EQ(outs, (std::vector<uint64_t>{t + 1, t + 2, t + i + 3}));
    }
  }
}

#ifndef _WIN32
// A write that fails (here: no file may grow as long as the limit stands) is an error for the wallet, and not its end.
TEST(ringdb, a_commit_that_fails)
{
  const temporary_folder folder;
  const auto work = [&folder]() {
    signal(SIGXFSZ, SIG_IGN);
    const std::vector<uint64_t> ring = {43, 7320, 8429};
    std::vector<uint64_t> outs;
    tools::ringdb db(folder.path.string(), "one");
    struct rlimit before, limit;
    if (getrlimit(RLIMIT_FSIZE, &before))
      return 1;
    limit = before;
    limit.rlim_cur = 8192;
    for (int i = 0; i < 3; ++i)
    {
      if (setrlimit(RLIMIT_FSIZE, &limit))
        return 2;
      bool failed = false;
      try { db.set_ring(KEY_1, KEY_IMAGE_1, ring, false); }
      catch (const std::exception &e) { failed = true; }
      if (!failed || setrlimit(RLIMIT_FSIZE, &before))
        return 3;
      if (db.get_ring(KEY_1, KEY_IMAGE_1, outs))
        return 4;
    }
    if (!db.set_ring(KEY_1, KEY_IMAGE_1, ring, false) || !db.get_ring(KEY_1, KEY_IMAGE_1, outs) || outs != ring)
      return 5;
    db.close();
    return 0;
  };
  // (in a process of its own, for the limit)
  get_KEY_1();
  get_KEY_IMAGE_1();
  const pid_t child = fork();
  if (child == 0)
    _exit(work());
  int status = -1;
  ASSERT_GT(child, 0);
  ASSERT_EQ(waitpid(child, &status, 0), child);
  ASSERT_TRUE(WIFEXITED(status)) << "signal " << WTERMSIG(status);
  ASSERT_EQ(WEXITSTATUS(status), 0);
}
#endif
