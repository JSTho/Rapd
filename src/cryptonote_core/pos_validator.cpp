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


#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <limits>
#include <sstream>
#include <boost/filesystem.hpp>
#include <fcntl.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <unistd.h>
#else
#include <io.h>
#endif

#include "pos_validator.h"
#include "cryptonote_core.h"
#include "pos_chain.h"
#include "pos/pos_state.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "common/threadpool.h"
#include "common/util.h"
#include "string_tools.h"
#include "hex.h"
#include "span.h"
#include "memwipe.h"
#include "scope_guard.h"
#include "wipeable_string.h"
#include "misc_log_ex.h"

#undef RAPIDLY_DEFAULT_LOG_CATEGORY
#define RAPIDLY_DEFAULT_LOG_CATEGORY "pos"

namespace cryptonote
{
  namespace
  {
    // Duties begin this long after the service's start, so that the first peers have said how far
    // their chains are.
    const int START_GRACE_SECONDS = 15;
    // how often it is looked which period's one-time keys are needed
    const uint64_t KEY_CHECK_MS = 1000;

    uint64_t now_ms()
    {
      return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    }

    // (A link that leads nowhere counts as a file: what it stands for cannot be read at the moment, and
    // that is something else than a file that has not been made yet.)
    bool file_exists(const boost::filesystem::path &file)
    {
      return boost::filesystem::symlink_status(file).type() != boost::filesystem::file_not_found;
    }

    // Reads the whole file. An error on the way to its end is an error here. (With a stream of the
    // standard library that depends on the system: libc++ takes a failed read for the end of the file.)
    bool read_whole_file(const std::string &name, epee::wipeable_string &text, std::string &err)
    {
      const boost::filesystem::path file(name);
      text.clear();
#ifndef _WIN32
      FILE *f = fopen(file.c_str(), "rb");
#else
      FILE *f = _wfopen(file.c_str(), L"rb");
#endif
      if (!f)
      {
        err = "cannot open " + name;
        return false;
      }
      setvbuf(f, NULL, _IONBF, 0);      // the keys of a key file stay in no buffer of the library
      char part[4096];
      do
      {
        text.append(part, fread(part, 1, sizeof(part), f));
      }
      while (!ferror(f) && !feof(f));
      const bool ok = !ferror(f);
      fclose(f);
      memwipe(part, sizeof(part));
      if (!ok)
      {
        text.clear();
        err = "cannot read " + name + " to its end";
      }
      return ok;
    }

    // takes the next line out of a text, without the spaces at its end
    bool next_line(const epee::wipeable_string &text, size_t &pos, std::string &line)
    {
      if (pos >= text.size())
        return false;
      const char *begin = text.data() + pos;
      const char *end = std::find(begin, text.data() + text.size(), '\n');
      pos += (size_t)(end - begin) + 1;
      while (end != begin && (end[-1] == '\r' || end[-1] == ' ' || end[-1] == '\t'))
        --end;
      line.assign(begin, end);
      return true;
    }

#ifndef _WIN32
    // On macOS fsync leaves the data in the disk's own cache, which a power failure empties.
    bool sync_to_disk(int fd)
    {
#ifdef F_FULLFSYNC
      if (fcntl(fd, F_FULLFSYNC) == 0)
        return true;
      // Not every file system has this. Any other error is one of the disk, and fsync might not
      // report it a second time.
      if (errno != ENOTSUP && errno != EOPNOTSUPP && errno != EINVAL && errno != ENOTTY)
        return false;
#endif
      return fsync(fd) == 0;
    }
#endif
  }
  //------------------------------------------------------------------
  bool write_file_durably(const std::string &name, const epee::wipeable_string &text, bool owner_only)
  {
    boost::filesystem::path file(name);
    boost::system::error_code ec;
    if (boost::filesystem::is_symlink(file, ec))
    {
      file = boost::filesystem::canonical(file, ec);
      if (ec)
        return false;
    }
    // Always a new file: one that is there already (from a crash, or put there by somebody else)
    // would keep its owner and its rights, and a link would be followed.
    boost::filesystem::path tmp = file;
    tmp += ".tmp";
#ifndef _WIN32
    unlink(tmp.c_str());
    const int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL, owner_only ? 0600 : 0644);
    if (fd < 0)
      return false;
    size_t done = 0;
    while (done < text.size())
    {
      const ssize_t n = write(fd, text.data() + done, text.size() - done);
      if (n <= 0)
        break;
      done += (size_t)n;
    }
    bool written = done == text.size() && sync_to_disk(fd);
    written = close(fd) == 0 && written;
    if (!written || tools::replace_file(tmp.string(), file.string()))
    {
      unlink(tmp.c_str());
      return false;
    }
    // The new name is an entry of the directory, and only what the directory holds on the disk
    // survives a power failure: without this the old file could be back afterwards.
    std::string dir = file.parent_path().string();
    if (dir.empty())
      dir = ".";
    // From here on the file is the new one whatever this function answers, so only what
    // may have gone wrong with the disk is a failure. Where the system does not let a
    // directory be synced at all (it cannot be opened for reading, or its file system has no
    // such operation), nothing more can be done and nothing is wrong with the file.
    bool synced = false, cannot_sync = false;
    const int dir_fd = open(dir.c_str(), O_RDONLY);
    if (dir_fd < 0)
    {
      cannot_sync = errno == EACCES;
    }
    else
    {
      synced = sync_to_disk(dir_fd);
      if (!synced)
        cannot_sync = errno == EINVAL || errno == EBADF || errno == ENOTSUP || errno == EOPNOTSUPP || errno == ENOSYS;
      close(dir_fd);
    }
    if (cannot_sync)
    {
      static std::atomic<bool> said(false);
      if (!said.exchange(true))
      {
        MWARNING("The directory " << dir << " cannot be synced to the disk: after a power failure " << name << " may be as it was before it was last written");
      }
    }
    return synced || cannot_sync;
#else
    _wremove(tmp.c_str());
    const int fd = _wopen(tmp.c_str(), _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0)
      return false;
    bool written = text.size() <= (size_t)std::numeric_limits<int>::max()
        && _write(fd, text.data(), (unsigned int)text.size()) == (int)text.size() && _commit(fd) == 0;
    written = _close(fd) == 0 && written;
    // (that function takes names in UTF-8)
    if (!written || tools::replace_file(epee::string_tools::utf16_to_utf8(tmp.wstring()), epee::string_tools::utf16_to_utf8(file.wstring())))
    {
      _wremove(tmp.c_str());
      return false;
    }
    // the same for the file under its new name: the file system writes its log of the renaming with it
    const int renamed_fd = _wopen(file.c_str(), _O_RDWR | _O_BINARY);
    if (renamed_fd >= 0)
    {
      _commit(renamed_fd);
      _close(renamed_fd);
    }
    return true;
#endif
  }
  //------------------------------------------------------------------
  namespace
  {
    // a number of a protection file: decimal digits and nothing else
    bool parse_record_number(const std::string &text, uint64_t &value)
    {
      if (text.empty() || text.size() > 20)
        return false;
      uint64_t v = 0;
      for (char ch: text)
      {
        if (ch < '0' || ch > '9')
          return false;
        const uint64_t digit = (uint64_t)(ch - '0');
        if (v > (std::numeric_limits<uint64_t>::max() - digit) / 10)
          return false;
        v = v * 10 + digit;
      }
      value = v;
      return true;
    }
  }
  //------------------------------------------------------------------
  pos_validator::pos_validator(core &c):
    m_core(c),
    m_config(pos::mainnet_config()),
    m_resets(0),
    m_index_epoch(NO_INDEX),
    m_has_period(false),
    m_period(0),
    m_next_period_threads(0),
    m_said_made(false),
    m_stop(false),
    m_running(false)
  {
  }
  //------------------------------------------------------------------
  pos_validator::~pos_validator()
  {
    try { stop(); } catch (...) {}
  }
  //------------------------------------------------------------------
  const uint64_t pos_validator::NO_INDEX;
  //------------------------------------------------------------------
  bool pos_validator::parse_key_line(const std::string &line, file_key &key)
  {
    key = file_key();
    constexpr size_t secret_size = 2 * sizeof(key.secret.data), public_size = 2 * sizeof(key.pubkey.data);
    if (line.size() < secret_size || !epee::from_hex::to_buffer(epee::span<uint8_t>(key.secret.data, sizeof(key.secret.data)), boost::string_ref(line.data(), secret_size))
        || !pos::secret_key_valid(key.secret))
      return false;
    if (line.size() == secret_size)
      return true;
    const size_t at = line.find_first_not_of(" \t", secret_size);
    if (at == secret_size || at == std::string::npos || line.size() - at != public_size
        || !epee::from_hex::to_buffer(epee::span<uint8_t>(key.pubkey.data, sizeof(key.pubkey.data)), boost::string_ref(line.data() + at, public_size)))
      return false;
    key.has_pubkey = true;
    return true;
  }
  //------------------------------------------------------------------
  std::string pos_validator::key_to_hex(const pos::validator_secret_key &key)
  {
    return epee::to_hex::string(epee::span<const uint8_t>(key.data, sizeof(key.data)));
  }
  //------------------------------------------------------------------
  std::shared_ptr<const pos::long_term_key> pos_validator::make_long_term_key(const pos::validator_secret_key &secret, const pos::config &c)
  {
    const std::shared_ptr<pos::long_term_key> key = std::make_shared<pos::long_term_key>(secret, c);
    // (jobs of some milliseconds each)
    tools::threadpool &tpool = tools::threadpool::getInstanceForCompute();
    tools::threadpool::waiter waiter(tpool);
    for (uint32_t i = 0; i < key->tree().parts(); ++i)
      tpool.submit(&waiter, [&key, i]() { key->tree().make_part(i); }, true);
    if (!waiter.wait())
      throw std::runtime_error("failed to make a validator's key");
    key->tree().finish();
    return key;
  }
  //------------------------------------------------------------------
  std::shared_ptr<const pos::long_term_key> pos_validator::make_long_term_key(const file_key &key, const pos::config &c, std::string &err)
  {
    const std::shared_ptr<const pos::long_term_key> made = make_long_term_key(key.secret, c);
    if (key.has_pubkey && made->public_key() != key.pubkey)
    {
      err = "the public key " + epee::string_tools::pod_to_hex(key.pubkey) + " is not the one that the secret key beside it has on this network: that is " + epee::string_tools::pod_to_hex(made->public_key());
      return nullptr;
    }
    return made;
  }
  //------------------------------------------------------------------
  bool pos_validator::read_key_file(const std::string &file, std::vector<file_key> &keys, std::string &err)
  {
    keys.clear();
    epee::wipeable_string text;
    if (!read_whole_file(file, text, err))
      return false;
    std::string line;
    size_t n = 0, at = 0;
    while (next_line(text, at, line))
    {
      ++n;
      if (line.empty() || line[0] == '#')
        continue;
      file_key key;
      const bool ok = parse_key_line(line, key);
      memwipe(&line[0], line.size());
      if (!ok)
      {
        err = file + ", line " + std::to_string(n) + ": not a validator key (the secret key as 64 hexadecimal digits and, behind it or left out, the public key as 96)";
        keys.clear();
        return false;
      }
      keys.push_back(key);
    }
    return true;
  }
  //------------------------------------------------------------------
  bool pos_validator::add_key_to_file(const std::string &file, const pos::config &c, pos::validator_secret_key &key, pos::validator_public_key &pubkey, std::string &err)
  {
    epee::wipeable_string text;
    if (file_exists(file))
    {
      // The file is replaced further down. A key of it that was not read would be gone then, and
      // with it the only way to let its validator leave and to get the stake back.
      if (!read_whole_file(file, text, err))
        return false;
      if (!text.empty() && text.data()[text.size() - 1] != '\n')
        text += '\n';
    }
    else
    {
      text += "# Rapd validator keys, one validator per line: the secret key, the public key. Whoever reads this file can get the validators slashed.\n";
    }
    pos::generate_secret_key(key);
    pubkey = make_long_term_key(key, c)->public_key();
    std::string hex = key_to_hex(key);
    text += hex;
    text += ' ';
    text += epee::string_tools::pod_to_hex(pubkey);
    text += '\n';
    memwipe(&hex[0], hex.size());
    if (!write_file_durably(file, text, true))
    {
      err = "cannot write " + file;
      return false;
    }
    return true;
  }
  //------------------------------------------------------------------
  bool pos_validator::init(const std::string &key_file)
  {
    m_key_file = key_file;
    m_protection_file = key_file + ".protection";
    m_config = m_core.get_blockchain_storage().with_pos([](const pos_chain &p) { return p.config(); });
    std::vector<file_key> keys;
    std::string err;
    if (!read_key_file(key_file, keys, err))
    {
      MERROR("Validator keys: " << err);
      return false;
    }
    m_keys.clear();
    m_key_numbers.clear();
    for (const file_key &f: keys)
    {
      key_entry k;
      k.secret = f.secret;
      k.long_term = make_long_term_key(f, m_config, err);
      if (!k.long_term)
      {
        MERROR("Validator keys: " << key_file << ": " << err);
        return false;
      }
      k.pubkey = k.long_term->public_key();
      k.index = NO_INDEX;
      k.proposed = false;
      k.last_proposal_slot = 0;
      k.attested = false;
      k.last_source_epoch = 0;
      k.last_target_epoch = 0;
      if (m_key_numbers.emplace(k.pubkey, m_keys.size()).second)
        m_keys.push_back(k);
    }
    if (m_keys.empty())
    {
      MERROR("Validator keys: " << key_file << " holds no key");
      return false;
    }
    if (!load_protection())
      return false;
    // the file has to be writable before anything is signed
    if (!save_protection())
    {
      MERROR("Validator keys: cannot write " << m_protection_file << ". Without it nothing can be signed safely.");
      return false;
    }
    for (const key_entry &k: m_keys)
      MGINFO("Validator key " << epee::string_tools::pod_to_hex(k.pubkey));
    return true;
  }
  //------------------------------------------------------------------
  bool pos_validator::read_protection_file(const std::string &file, std::vector<protection_record> &records, std::string &err)
  {
    records.clear();
    if (!file_exists(file))
      return true;
    epee::wipeable_string text;
    if (!read_whole_file(file, text, err))
      return false;
    std::string line;
    size_t n = 0, at = 0;
    while (next_line(text, at, line))
    {
      ++n;
      if (line.empty() || line[0] == '#')
        continue;
      std::istringstream ss(line);
      std::string pubkey_hex, proposal, source, target, more;
      protection_record r;
      r.proposed = false;
      r.last_proposal_slot = 0;
      r.attested = false;
      r.last_source_epoch = 0;
      r.last_target_epoch = 0;
      bool ok = (bool)(ss >> pubkey_hex >> proposal >> source >> target) && !(ss >> more);
      ok = ok && pubkey_hex.size() == 2 * sizeof(r.pubkey) && epee::string_tools::hex_to_pod(pubkey_hex, r.pubkey);
      if (ok && proposal != "-")
      {
        r.proposed = true;
        ok = parse_record_number(proposal, r.last_proposal_slot);
      }
      // a vote has a source and a target: both are there or neither is
      if (ok && (source != "-" || target != "-"))
      {
        r.attested = true;
        ok = parse_record_number(source, r.last_source_epoch) && parse_record_number(target, r.last_target_epoch);
      }
      if (!ok)
      {
        err = file + ", line " + std::to_string(n) + " cannot be read";
        records.clear();
        return false;
      }
      bool merged = false;
      for (protection_record &o: records)
      {
        if (!(o.pubkey == r.pubkey))
          continue;
        // Two lines for one key (two files put together, say): whatever either of them rules
        // out stays ruled out.
        if (r.proposed)
        {
          o.last_proposal_slot = o.proposed ? std::max(o.last_proposal_slot, r.last_proposal_slot) : r.last_proposal_slot;
          o.proposed = true;
        }
        if (r.attested)
        {
          o.last_source_epoch = o.attested ? std::max(o.last_source_epoch, r.last_source_epoch) : r.last_source_epoch;
          o.last_target_epoch = o.attested ? std::max(o.last_target_epoch, r.last_target_epoch) : r.last_target_epoch;
          o.attested = true;
        }
        merged = true;
      }
      if (!merged)
        records.push_back(r);
    }
    return true;
  }
  //------------------------------------------------------------------
  bool pos_validator::write_protection_file(const std::string &file, const std::vector<protection_record> &records)
  {
    std::ostringstream ss;
    ss << "# Rapd validator slashing protection: public key, newest slot with a signed block, newest source and target epoch of a signed vote\n";
    for (const protection_record &r: records)
    {
      ss << epee::string_tools::pod_to_hex(r.pubkey) << ' ';
      if (r.proposed)
        ss << r.last_proposal_slot;
      else
        ss << '-';
      if (r.attested)
        ss << ' ' << r.last_source_epoch << ' ' << r.last_target_epoch;
      else
        ss << " - -";
      ss << '\n';
    }
    return write_file_durably(file, ss.str(), false);
  }
  //------------------------------------------------------------------
  bool pos_validator::load_protection()
  {
    if (!file_exists(m_protection_file))
    {
      MWARNING("Validator keys: " << m_protection_file << " does not exist yet. If these keys have signed before, on this or another computer, wait for two final epochs before running them here.");
      return true;
    }
    std::vector<protection_record> records;
    std::string err;
    if (!read_protection_file(m_protection_file, records, err))
    {
      MERROR("Validator keys: " << err << ". Nothing is signed with a record that cannot be trusted.");
      return false;
    }
    m_other_records.clear();
    for (const protection_record &r: records)
    {
      bool mine = false;
      for (key_entry &k: m_keys)
      {
        if (!(k.pubkey == r.pubkey))
          continue;
        k.proposed = r.proposed;
        k.last_proposal_slot = r.last_proposal_slot;
        k.attested = r.attested;
        k.last_source_epoch = r.last_source_epoch;
        k.last_target_epoch = r.last_target_epoch;
        mine = true;
      }
      // what a key that is not here now has signed is kept for the day it is here again
      if (!mine)
        m_other_records.push_back(r);
    }
    return true;
  }
  //------------------------------------------------------------------
  bool pos_validator::save_protection() const
  {
    std::vector<protection_record> records;
    records.reserve(m_keys.size() + m_other_records.size());
    for (const key_entry &k: m_keys)
    {
      protection_record r;
      r.pubkey = k.pubkey;
      r.proposed = k.proposed;
      r.last_proposal_slot = k.last_proposal_slot;
      r.attested = k.attested;
      r.last_source_epoch = k.last_source_epoch;
      r.last_target_epoch = k.last_target_epoch;
      records.push_back(r);
    }
    records.insert(records.end(), m_other_records.begin(), m_other_records.end());
    return write_protection_file(m_protection_file, records);
  }
  //------------------------------------------------------------------
  std::vector<pos::validator_public_key> pos_validator::get_public_keys() const
  {
    std::vector<pos::validator_public_key> keys;
    keys.reserve(m_keys.size());
    for (const key_entry &k: m_keys)
      keys.push_back(k.pubkey);
    return keys;
  }
  //------------------------------------------------------------------
  bool pos_validator::start()
  {
    const boost::lock_guard<boost::mutex> lock(m_thread_lock);
    if (m_running || m_keys.empty())
      return false;
    if (m_stop)
      return true;
    m_running = true;
    // the keys of the current period are wanted soon, but the rest of the node goes on beside them
    const unsigned threads = tools::get_max_concurrency();
    for (unsigned i = 0; i < (threads > 1 ? threads - 1 : 1); ++i)
      m_key_threads.emplace_back(&pos_validator::make_keys, this);
    m_thread = boost::thread(&pos_validator::run, this);
    return true;
  }
  //------------------------------------------------------------------
  void pos_validator::stop()
  {
    const boost::lock_guard<boost::mutex> lock(m_thread_lock);
    m_stop = true;
    if (!m_running)
      return;
    if (m_thread.joinable())
      m_thread.join();
    for (boost::thread &t: m_key_threads)
      if (t.joinable())
        t.join();
    m_key_threads.clear();
    m_running = false;
  }
  //------------------------------------------------------------------
  size_t pos_validator::ready_key_count() const
  {
    const boost::lock_guard<boost::mutex> lock(m_periods_lock);
    size_t ready = 0;
    for (const key_entry &k: m_keys)
    {
      const auto current = k.periods.find(m_period);
      if (m_has_period && current != k.periods.end() && current->second->announced)
        ++ready;
    }
    return ready;
  }
  //------------------------------------------------------------------
  void pos_validator::prepare_keys()
  {
    uint64_t genesis_time = 0;
    if (!m_core.get_blockchain_storage().with_pos([&](const pos_chain &p) { genesis_time = p.anchor().genesis_time; return p.started(); }))
      return;
    const uint64_t now = now_ms() / 1000;
    want_keys(pos::key_period(genesis_time, now > genesis_time ? (now - genesis_time) / m_config.seconds_per_epoch() : 0, m_config));
  }
  //------------------------------------------------------------------
  void pos_validator::want_keys(uint64_t period)
  {
    const boost::lock_guard<boost::mutex> lock(m_periods_lock);
    const bool changed = !m_has_period || m_period != period;
    m_has_period = true;
    m_period = period;
    bool made = true;
    for (key_entry &k: m_keys)
    {
      // (the clock may have been set back as well)
      for (auto it = k.periods.begin(); it != k.periods.end(); )
      {
        if (it->first == period || it->first == period + 1)
          ++it;
        else
          it = k.periods.erase(it);
      }
      for (uint64_t p: {period, period + 1})
        if (!k.periods.count(p))
          k.periods[p] = std::make_shared<period_entry>(k.secret, k.pubkey, p, m_config);
      made = made && k.periods[period]->announced;
    }
    if (changed)
    {
      m_said_made = made;
      if (!made)
        MGINFO("Validator keys: making the one-time keys of " << m_keys.size() << " validator(s) for the current period");
    }
  }
  //------------------------------------------------------------------
  void pos_validator::make_keys()
  {
    MLOG_SET_THREAD_NAME("[validator keys]");
    while (!m_stop)
    {
      bool worked = false;
      try
      {
        worked = make_some_keys();
      }
      catch (const std::exception &e)
      {
        MERROR("Validator keys: " << e.what());
      }
      if (!worked)
        boost::this_thread::sleep_for(boost::chrono::milliseconds(50));
    }
  }
  //------------------------------------------------------------------
  bool pos_validator::make_some_keys()
  {
    period_ptr entry;
    key_entry *owner = NULL;
    uint64_t period = 0;
    bool votes = false, next = false;
    uint32_t part = 0;
    {
      const boost::lock_guard<boost::mutex> lock(m_periods_lock);
      if (!m_has_period)
        return false;
      // The current period's first, and of those the ones for votes: they are made quickly, and every validator votes in
      // every epoch. The ones of the next period have hours: one thread is enough.
      for (unsigned step = 0; step < 4 && !entry; ++step)
      {
        votes = step % 2 == 0;
        next = step >= 2;
        if (next && m_next_period_threads > 0)
          return false;
        period = m_period + (next ? 1 : 0);
        for (key_entry &k: m_keys)
        {
          const auto it = k.periods.find(period);
          if (it == k.periods.end())
            continue;
          period_entry::progress &p = votes ? it->second->votes : it->second->blocks;
          if (p.given >= (votes ? it->second->keys.votes() : it->second->keys.blocks()).parts())
            continue;
          part = p.given++;
          entry = it->second;
          owner = &k;
          break;
        }
      }
      if (!entry)
        return false;
      if (next)
        ++m_next_period_threads;
    }
    pos::lms::tree &tree = votes ? entry->keys.votes() : entry->keys.blocks();
    bool failed = true;
    const epee::scope_guard when_done([&]()
    {
      const boost::lock_guard<boost::mutex> lock(m_periods_lock);
      if (next)
        --m_next_period_threads;
      // (a part is missing then: want_keys() has the work begin again)
      const auto it = owner->periods.find(period);
      if (failed && it != owner->periods.end() && it->second == entry)
        owner->periods.erase(it);
    });
    tree.make_part(part);
    const boost::lock_guard<boost::mutex> lock(m_periods_lock);
    period_entry::progress &p = votes ? entry->votes : entry->blocks;
    if (++p.done == tree.parts())
    {
      tree.finish();
      p.made = true;
      if (entry->votes.made && entry->blocks.made)
      {
        if (!entry->keys.announce(*owner->long_term))
          throw std::runtime_error("the announcement of a period's keys could not be signed");
        entry->announced = true;
        MINFO("Validator " << pos::short_name(owner->pubkey) << ": the one-time keys of period " << period << " are made");
        const auto is_ready = [this](const key_entry &k) { const auto it = k.periods.find(m_period); return it != k.periods.end() && it->second->announced; };
        if (!m_said_made && std::all_of(m_keys.begin(), m_keys.end(), is_ready))
        {
          m_said_made = true;
          MGINFO("Validator keys: the one-time keys of " << m_keys.size() << " validator(s) for the current period are made");
        }
      }
    }
    failed = false;
    return true;
  }
  //------------------------------------------------------------------
  pos_validator::period_ptr pos_validator::get_keys(const key_entry &k, uint64_t period, made_part part) const
  {
    const boost::lock_guard<boost::mutex> lock(m_periods_lock);
    const auto it = k.periods.find(period);
    if (it == k.periods.end())
      return nullptr;
    const bool made = part == made_part::votes ? it->second->votes.made : part == made_part::blocks ? it->second->blocks.made : it->second->announced;
    return made ? it->second : nullptr;
  }
  //------------------------------------------------------------------
  void pos_validator::run()
  {
    MLOG_SET_THREAD_NAME("[validator]");
    uint64_t current_slot = 0, current_genesis_time = 0;
    bool have_slot = false, proposed = true, announced = true, attested = true;
    uint64_t keys_looked_at_ms = 0, announced_early_ms = 0;
    bool have_resets = false;
    uint64_t lost_ms = 0;       // what had come of the slots that start up to this time is lost
    bool said_waiting = false, said_silent = false;
    // Right after the start the peers' heights are not known yet.
    const auto ready_time = std::chrono::steady_clock::now() + std::chrono::seconds(START_GRACE_SECONDS);
    while (!m_stop)
    {
      boost::this_thread::sleep_for(boost::chrono::milliseconds(20));
      if (m_stop)
        break;
      try
      {
        Blockchain &bc = m_core.get_blockchain_storage();
        if (!bc.pos_started())
          continue;
        // the one-time keys take a while to make, so that begins before all that follows
        const uint64_t now = now_ms();
        if (now < keys_looked_at_ms || now - keys_looked_at_ms >= KEY_CHECK_MS)
        {
          keys_looked_at_ms = now;
          prepare_keys();
        }
        // a node that is behind would vote for an old head and propose where nobody builds
        if (std::chrono::steady_clock::now() < ready_time || !m_core.is_chain_synchronized())
        {
          if (!said_waiting)
            MINFO("Validator duties wait until this node's chain is as far as its peers'");
          said_waiting = true;
          continue;
        }
        said_waiting = false;

        uint64_t genesis_time = 0, seconds_per_slot = 0, attestation_due_bps = 0, clock_disparity_ms = 0, head_slot = 0, resets = 0;
        const bool ok = bc.with_pos([&](const pos_chain &p) {
          if (!p.started())
            return false;
          genesis_time = p.anchor().genesis_time;
          seconds_per_slot = p.config().seconds_per_slot;
          attestation_due_bps = p.config().attestation_due_bps;
          clock_disparity_ms = p.config().maximum_clock_disparity_ms;
          const pos::fork_choice::node *head = p.fork_choice()->get_node(p.get_head());
          head_slot = head ? head->slot : 0;
          resets = p.resets();
          return true;
        });
        if (!ok)
        {
          have_slot = false;
          continue;
        }
        if (now < genesis_time * 1000)
        {
          // The block that proof of stake starts from carries a time that has not come yet. The first blocks can
          // take in the more announcements the more of them are known by then.
          if (now < announced_early_ms || now - announced_early_ms >= KEY_CHECK_MS)
          {
            announced_early_ms = now;
            announce(0);
          }
          continue;
        }
        const uint64_t slot = (now / 1000 - genesis_time) / seconds_per_slot;
        if (!have_slot || slot != current_slot || genesis_time != current_genesis_time)
        {
          have_slot = true;
          current_slot = slot;
          current_genesis_time = genesis_time;
          // Slot 0 belongs to the block that proof of stake starts from: there is nothing to
          // propose in it. Nor can its committee vote: the chain knows nobody's one-time keys before
          // it has a block that takes them in.
          proposed = slot == 0;
          announced = false;
          attested = slot == 0;
          said_silent = false;
        }
        const uint64_t slot_ms = (genesis_time + slot * seconds_per_slot) * 1000;
        if (have_resets && resets != m_resets)
        {
          // The database could not take a change, or blocks were popped, and the proof of stake
          // state was worked out again from the main chain. The votes and the blocks beside the
          // chain that had come are not known any more, nor is what they told of this node's keys
          // (see key_is_in_use_elsewhere below). They can have been of this slot, or of the next
          // one if that is about to start: a block or a vote may come that much early.
          lost_ms = std::max(lost_ms, now + clock_disparity_ms);
        }
        m_resets = resets;
        have_resets = true;
        // This goes for a slot that comes once more too, because the clock was set back: like the
        // record of what was signed, it would rather have a validator miss a slot than be slashed.
        if (slot_ms <= lost_ms)
        {
          if (!said_silent)
            MWARNING("Validator duties: slot " << slot << " passes without duties. The proof of stake state was worked out again from the database, and what had come of this slot is lost");
          said_silent = true;
          continue;
        }
        if (!proposed)
        {
          proposed = true;
          propose(slot);
          continue;
        }
        if (!announced)
        {
          announced = true;
          announce(slot);
          continue;
        }
        if (!attested)
        {
          // vote when the slot's block has come, or when a third of the slot has passed without one
          const uint64_t due = slot_ms + seconds_per_slot * attestation_due_bps / 10;
          if (now >= due || head_slot == slot)
          {
            attested = true;
            attest(slot);
          }
        }
      }
      catch (const std::exception &e)
      {
        MERROR("Validator duties: " << e.what());
      }
    }
  }
  //------------------------------------------------------------------
  void pos_validator::find_validators(const pos::state &s, uint64_t epoch)
  {
    // A validator's number changes only if the chain does. New ones are looked for once in an epoch.
    const std::vector<pos::validator> &validators = s.validators();
    bool found = m_index_epoch == epoch;
    for (const key_entry &k: m_keys)
      found = found && (k.index == NO_INDEX || (k.index < validators.size() && validators[k.index].pubkey == k.pubkey));
    if (found)
      return;
    for (key_entry &k: m_keys)
      k.index = NO_INDEX;
    for (size_t i = 0; i < validators.size(); ++i)
    {
      const auto own = m_key_numbers.find(validators[i].pubkey);
      if (own != m_key_numbers.end())
        m_keys[own->second].index = i;
    }
    m_index_epoch = epoch;
  }
  //------------------------------------------------------------------
  void pos_validator::announce(uint64_t slot)
  {
    struct unknown_keys
    {
      key_entry *key;
      uint64_t period;
      uint64_t activation_epoch;
    };
    std::vector<unknown_keys> unknown;
    const uint64_t epoch = m_config.epoch_at_slot(slot);
    uint64_t genesis_time = 0, current = 0;
    m_core.get_blockchain_storage().with_pos([&](const pos_chain &p) {
      std::string err;
      const std::shared_ptr<const pos::state> s = p.started() ? p.get_state_at_slot(p.get_head(), slot, err) : std::shared_ptr<const pos::state>();
      if (!s)
        return false;
      genesis_time = s->genesis_time;
      current = pos::key_period(genesis_time, epoch, m_config);
      find_validators(*s, epoch);
      for (key_entry &k: m_keys)
      {
        if (k.index == NO_INDEX)
          continue;
        const pos::validator &v = s->validators()[k.index];
        for (uint64_t period: {current, current + 1})
        {
          // what the chain does not know, of a period in which the validator has duties
          uint64_t first_epoch, last_epoch;
          pos::get_period_epochs(genesis_time, period, m_config, first_epoch, last_epoch);
          if (!v.slashed && v.activation_epoch <= last_epoch && v.exit_epoch > std::max(epoch, first_epoch) && !s->keys().find(k.index, period))
            unknown.push_back({&k, period, v.activation_epoch});
        }
      }
      return true;
    });

    NOTIFY_POS_MESSAGES::request arg = AUTO_VAL_INIT(arg);
    for (const unknown_keys &u: unknown)
    {
      const period_ptr keys = get_keys(*u.key, u.period, made_part::announcement);
      if (!keys)
        continue;
      // The keys of the next period are made known in the first half of this one, at a time that is the
      // validator's own: a block takes in a few announcements. Those of this period are late already.
      const bool is_next = u.period != current;
      if (is_next)
      {
        std::string text(reinterpret_cast<const char*>(u.key->pubkey.data), sizeof(u.key->pubkey.data));
        text += std::to_string(u.period);
        const crypto::hash h = pos::sha256(text);
        uint64_t number;
        memcpy(&number, h.data, sizeof(number));
        if (pos::vote_key_number(genesis_time, epoch, m_config) < number % ((m_config.epochs_per_key_period() + 1) / 2))
          continue;
      }
      // again until the chain has it: a message may have reached nobody
      const uint64_t pause = is_next ? m_config.slots_per_epoch : std::max<uint64_t>(1, m_config.slots_per_epoch / 4);
      if (keys->sent && slot >= keys->sent_slot && slot - keys->sent_slot < pause)
        continue;
      keys->sent = true;
      keys->sent_slot = slot;
      // (after 31 years on the main network)
      if (u.period >= pos::key_period(genesis_time, u.activation_epoch, m_config) + pos::announcement_keys(m_config))
      {
        MERROR("Validator " << pos::short_name(u.key->pubkey) << ": its key has announced one-time keys for " << pos::announcement_keys(m_config)
            << " periods and cannot do so again. Let the validator leave, and stake the coins with a new key");
        continue;
      }
      pos::key_announcement a;
      a.validator_index = u.key->index;
      a.period = u.period;
      a.keys = keys->keys.announced();
      arg.key_announcements.push_back(t_serializable_object_to_blob(a));
      MINFO("Validator " << pos::short_name(u.key->pubkey) << ": announces its one-time keys of period " << u.period << (is_next ? ", the next one" : ", the current one"));
    }
    if (arg.empty())
      return;
    NOTIFY_POS_MESSAGES::request relay = AUTO_VAL_INIT(relay);
    if (!m_core.handle_incoming_pos_messages(arg, relay))
    {
      MERROR("Validator duties: this node refuses its own announcement of keys in slot " << slot);
      return;
    }
    // (this node may know them already: they go out again all the same)
    m_core.relay_pos_messages(arg);
  }
  //------------------------------------------------------------------
  void pos_validator::propose(uint64_t slot)
  {
    Blockchain &bc = m_core.get_blockchain_storage();
    // the head as it is at the start of the slot
    bc.pos_tick();
    pos::validator_public_key proposer;
    uint64_t period = 0;
    bool other_block = false, keys_known = false;
    const bool known = bc.with_pos([&](const pos_chain &p) {
      if (p.resets() != m_resets)
        return false;     // (run() says so)
      std::string err;
      const std::shared_ptr<const pos::state> s = p.started() ? p.get_state_at_slot(p.get_head(), slot, err) : std::shared_ptr<const pos::state>();
      if (!s)
        return false;
      const uint64_t index = pos::get_beacon_proposer_index(*s, p.config());
      if (index >= s->validators().size())
        return false;
      // a slashed validator is still drawn until it has left, but its block is not valid: the slot stays empty
      if (s->validators()[index].slashed)
        return false;
      proposer = s->validators()[index].pubkey;
      period = pos::key_period(s->genesis_time, m_config.epoch_at_slot(slot), m_config);
      keys_known = s->keys().find(index, period) != NULL;
      // a block of the slot's proposer that is here already (it may be the head itself)
      other_block = p.has_other_proposal(slot, index, crypto::null_hash);
      return true;
    });
    if (!known)
      return;
    const auto own = m_key_numbers.find(proposer);
    if (own == m_key_numbers.end())
      return;
    key_entry *const key = &m_keys[own->second];
    if (key->proposed && slot <= key->last_proposal_slot)
    {
      MWARNING("Validator " << pos::short_name(key->pubkey) << ": no block for slot " << slot << ", a block was already signed for slot " << key->last_proposal_slot);
      return;
    }
    // A block of this validator for this slot that was not made here: its key signs on another
    // node as well. A second block for the slot would get the validator slashed.
    const auto key_is_in_use_elsewhere = [&]() {
      MERROR("Validator " << pos::short_name(key->pubkey) << ": another block of this validator for slot " << slot
          << " has been seen, so its key is in use on another node as well. No block is signed here. A key that signs on two nodes gets its validator slashed.");
    };
    if (other_block)
    {
      key_is_in_use_elsewhere();
      return;
    }

    // (a block brings the announcement itself if the chain does not know the keys)
    const period_ptr keys = get_keys(*key, period, keys_known ? made_part::blocks : made_part::announcement);
    if (!keys)
    {
      MWARNING("Validator " << pos::short_name(key->pubkey) << ": no block for slot " << slot << ", its one-time keys of this period are not made yet");
      return;
    }

    block b;
    std::vector<blobdata> txs;
    std::string err;
    if (!bc.create_pos_block(keys->keys, slot, true, b, txs, err))
    {
      MERROR("Validator " << pos::short_name(key->pubkey) << ": failed to make the block of slot " << slot << ": " << err);
      return;
    }
    const crypto::hash id = get_block_hash(b);
    // the same once more, for a block that came while this one was made
    const uint64_t proposer_index = b.pos_proposer_index;
    bool lost = false;
    if (bc.with_pos([&](const pos_chain &p) { lost = p.resets() != m_resets; return p.has_other_proposal(slot, proposer_index, id); }))
    {
      key_is_in_use_elsewhere();
      return;
    }
    if (lost)
      return;
    // the record first, then the signature
    const bool was_proposed = key->proposed;
    const uint64_t was_slot = key->last_proposal_slot;
    key->proposed = true;
    key->last_proposal_slot = slot;
    if (!save_protection())
    {
      key->proposed = was_proposed;
      key->last_proposal_slot = was_slot;
      MERROR("Validator keys: cannot write " << m_protection_file << ": the block of slot " << slot << " is not signed");
      return;
    }
    if (!bc.with_pos([&](const pos_chain &p) { return p.sign_block(b, id, keys->keys, b.pos_signature); }))
    {
      MERROR("Validator " << pos::short_name(key->pubkey) << ": failed to sign the block of slot " << slot);
      return;
    }
    if (m_core.handle_pos_block_made(b, txs))
      MGINFO_GREEN("Validator " << pos::short_name(key->pubkey) << " proposed block " << id << " at height " << get_block_height(b) << " for slot " << slot << ", " << b.tx_hashes.size() << " transaction(s)");
    else
      MWARNING("Validator " << pos::short_name(key->pubkey) << ": the block of slot " << slot << " did not become the chain's top block");
  }
  //------------------------------------------------------------------
  void pos_validator::attest(uint64_t slot)
  {
    Blockchain &bc = m_core.get_blockchain_storage();
    bc.pos_tick();

    struct duty
    {
      key_entry *key;
      uint64_t index;       // the validator's
      bool other_vote;      // another vote of the validator for this epoch has been seen
      bool keys_known;      // the chain has the validator's announcement for the period, with this root of its keys for votes
      pos::lms::node known_root;
      period_ptr keys;
    };
    std::vector<duty> duties;
    pos::attestation_data data;
    crypto::hash signing_root = crypto::null_hash;
    uint64_t genesis_time = 0;
    std::string err;
    const bool ok = bc.with_pos([&](const pos_chain &p) {
      if (p.resets() != m_resets)
        return false;     // (run() says so)
      if (!p.started() || !p.make_attestation_data(slot, data, err))
        return false;
      const std::shared_ptr<const pos::state> s = p.get_state_at_slot(data.beacon_block_root, slot, err);
      if (!s)
        return false;
      std::vector<uint64_t> committee;
      if (!pos::get_beacon_committee(*s, slot, p.config(), committee))
      {
        err = "no committee";
        return false;
      }
      for (uint64_t index: committee)
      {
        // (the vote of a slashed validator earns nothing and counts for nothing)
        if (s->validators()[index].slashed)
          continue;
        const auto own = m_key_numbers.find(s->validators()[index].pubkey);
        if (own == m_key_numbers.end())
          continue;
        const pos::registered_keys *known = pos::get_registered_keys(*s, index, data.target.epoch, m_config);
        duties.push_back({&m_keys[own->second], index, p.has_other_vote(index, data), known != NULL, known ? known->votes : pos::lms::node(), nullptr});
      }
      signing_root = pos::attestation_signing_root(data, p.config(), p.anchor().id);
      genesis_time = s->genesis_time;
      return true;
    });
    if (!ok)
    {
      MDEBUG("Validator duties: no vote in slot " << slot << ": " << err);
      return;
    }
    if (duties.empty())
      return;

    // Never a second vote for an epoch, and never one that reaches back before an earlier
    // vote's source: with both rules no two votes of a key can contradict each other.
    std::vector<duty> allowed;
    struct vote_record
    {
      key_entry *key;
      bool attested;
      uint64_t last_source_epoch;
      uint64_t last_target_epoch;
    };
    std::vector<vote_record> before;
    for (duty &d: duties)
    {
      key_entry &k = *d.key;
      // No vote that nobody can check: the chain of the block that it names has to know what it is signed with.
      d.keys = get_keys(k, pos::key_period(genesis_time, data.target.epoch, m_config), made_part::votes);
      if (!d.keys || !d.keys_known)
      {
        MWARNING("Validator " << pos::short_name(k.pubkey) << ": no vote in slot " << slot << ", "
            << (d.keys ? "the chain does not have the announcement of its one-time keys of this period yet" : "its one-time keys of this period are not made yet"));
        continue;
      }
      if (d.known_root != d.keys->keys.votes().root())
      {
        MERROR("Validator " << pos::short_name(k.pubkey) << ": no vote in slot " << slot << ", the chain has another announcement of its one-time keys of this period, which was not made by this program");
        continue;
      }
      if (d.other_vote && !(k.attested && data.target.epoch <= k.last_target_epoch))
      {
        // a vote of this validator for this epoch that was not made here, and that says something else
        MERROR("Validator " << pos::short_name(k.pubkey) << ": another vote of this validator for epoch " << data.target.epoch
            << " has been seen, so its key is in use on another node as well. No vote is signed here. A key that signs on two nodes gets its validator slashed.");
        continue;
      }
      if (k.attested && (data.target.epoch <= k.last_target_epoch || data.source.epoch < k.last_source_epoch))
      {
        MWARNING("Validator " << pos::short_name(k.pubkey) << ": no vote in slot " << slot << " (source epoch " << data.source.epoch << ", target epoch " << data.target.epoch
            << "), a vote with source " << k.last_source_epoch << " and target " << k.last_target_epoch << " was already signed");
        continue;
      }
      before.push_back({&k, k.attested, k.last_source_epoch, k.last_target_epoch});
      k.attested = true;
      k.last_source_epoch = data.source.epoch;
      k.last_target_epoch = data.target.epoch;
      allowed.push_back(d);
    }
    if (allowed.empty())
      return;
    if (!save_protection())
    {
      // (only what was changed is put back: other threads read the keys)
      for (auto it = before.rbegin(); it != before.rend(); ++it)
      {
        it->key->attested = it->attested;
        it->key->last_source_epoch = it->last_source_epoch;
        it->key->last_target_epoch = it->last_target_epoch;
      }
      MERROR("Validator keys: cannot write " << m_protection_file << ": no vote is signed in slot " << slot);
      return;
    }

    NOTIFY_POS_MESSAGES::request arg = AUTO_VAL_INIT(arg);
    for (const duty &d: allowed)
    {
      pos::single_attestation vote;
      vote.attester_index = d.index;
      vote.data = data;
      if (!d.keys->keys.sign_vote(genesis_time, data.target.epoch, signing_root, vote.signature))
      {
        MERROR("Validator " << pos::short_name(d.key->pubkey) << ": failed to sign the vote of slot " << slot);
        continue;
      }
      arg.attestations.push_back(t_serializable_object_to_blob(vote));
    }
    NOTIFY_POS_MESSAGES::request relay = AUTO_VAL_INIT(relay);
    if (!m_core.handle_incoming_pos_messages(arg, relay))
      MERROR("Validator duties: this node refuses its own vote of slot " << slot);
    MINFO("Validator duties: " << relay.attestations.size() << " vote(s) in slot " << slot << " for block " << data.beacon_block_root << ", source epoch " << data.source.epoch << ", target epoch " << data.target.epoch);
    m_core.relay_pos_messages(relay);
  }
}
