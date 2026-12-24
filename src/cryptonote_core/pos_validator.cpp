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
#include "common/util.h"
#include "string_tools.h"
#include "hex.h"
#include "span.h"
#include "memwipe.h"
#include "wipeable_string.h"
#include "misc_log_ex.h"

#undef XCASH_DEFAULT_LOG_CATEGORY
#define XCASH_DEFAULT_LOG_CATEGORY "pos"

namespace cryptonote
{
  namespace
  {
    // Duties begin this long after the service's start, so that the first peers have said how far
    // their chains are.
    const int START_GRACE_SECONDS = 15;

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

    // Writes the text to the file so that after a crash the file holds either the old or the new text.
    // Where the name is a link, the file that it leads to is replaced, and the link stays.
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
    m_resets(0),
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
  bool pos_validator::key_from_hex(const std::string &hex, pos::bls_secret_key &key)
  {
    return hex.size() == 2 * sizeof(key.data) && epee::from_hex::to_buffer(epee::span<uint8_t>(key.data, sizeof(key.data)), hex) && pos::bls::secret_key_valid(key);
  }
  //------------------------------------------------------------------
  std::string pos_validator::key_to_hex(const pos::bls_secret_key &key)
  {
    return epee::to_hex::string(epee::span<const uint8_t>(key.data, sizeof(key.data)));
  }
  //------------------------------------------------------------------
  bool pos_validator::read_key_file(const std::string &file, std::vector<pos::bls_secret_key> &keys, std::string &err)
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
      pos::bls_secret_key sk;
      const bool ok = key_from_hex(line, sk);
      memwipe(&line[0], line.size());
      if (!ok)
      {
        err = file + ", line " + std::to_string(n) + ": not a validator key (64 hexadecimal digits)";
        keys.clear();
        return false;
      }
      keys.push_back(sk);
    }
    return true;
  }
  //------------------------------------------------------------------
  bool pos_validator::add_key_to_file(const std::string &file, pos::bls_secret_key &key, pos::bls_public_key &pubkey, std::string &err)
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
      text += "# Rapd validator keys: one secret key per line. Whoever reads this file can get the validators slashed.\n";
    }
    pos::bls::generate_secret_key(key);
    if (!pos::bls::secret_key_to_public_key(key, pubkey))
    {
      err = "failed to make a key";
      return false;
    }
    std::string hex = key_to_hex(key);
    text += hex;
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
    std::vector<pos::bls_secret_key> keys;
    std::string err;
    if (!read_key_file(key_file, keys, err))
    {
      MERROR("Validator keys: " << err);
      return false;
    }
    m_keys.clear();
    for (const pos::bls_secret_key &sk: keys)
    {
      key_entry k;
      k.secret = sk;
      if (!pos::bls::secret_key_to_public_key(sk, k.pubkey))
      {
        MERROR("Validator keys: a key of " << key_file << " is not usable");
        return false;
      }
      k.proposed = false;
      k.last_proposal_slot = 0;
      k.attested = false;
      k.last_source_epoch = 0;
      k.last_target_epoch = 0;
      bool twice = false;
      for (const key_entry &o: m_keys)
        twice = twice || o.pubkey == k.pubkey;
      if (!twice)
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
  std::vector<pos::bls_public_key> pos_validator::get_public_keys() const
  {
    std::vector<pos::bls_public_key> keys;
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
    m_thread = boost::thread(&pos_validator::run, this);
    m_running = true;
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
    m_running = false;
  }
  //------------------------------------------------------------------
  void pos_validator::run()
  {
    MLOG_SET_THREAD_NAME("[validator]");
    uint64_t current_slot = 0, current_genesis_time = 0;
    bool have_slot = false, proposed = true, attested = true;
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
          genesis_time = p.anchor().timestamp;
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
        const uint64_t now = now_ms();
        if (now < genesis_time * 1000)
          continue;     // the block that proof of stake starts from carries a time that has not come yet
        const uint64_t slot = (now / 1000 - genesis_time) / seconds_per_slot;
        if (!have_slot || slot != current_slot || genesis_time != current_genesis_time)
        {
          have_slot = true;
          current_slot = slot;
          current_genesis_time = genesis_time;
          // Slot 0 belongs to the block that proof of stake starts from: there is nothing to
          // propose in it. Its committee votes like that of every other slot, for that block;
          // without the vote its members would be penalised for the first epoch.
          proposed = slot == 0;
          attested = false;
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
  void pos_validator::propose(uint64_t slot)
  {
    Blockchain &bc = m_core.get_blockchain_storage();
    // the head as it is at the start of the slot
    bc.pos_tick();
    pos::bls_public_key proposer;
    bool other_block = false;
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
      // a block of the slot's proposer that is here already (it may be the head itself)
      other_block = p.has_other_proposal(slot, index, crypto::null_hash);
      return true;
    });
    if (!known)
      return;
    key_entry *key = NULL;
    for (key_entry &k: m_keys)
      if (k.pubkey == proposer)
        key = &k;
    if (!key)
      return;
    if (key->proposed && slot <= key->last_proposal_slot)
    {
      MWARNING("Validator " << epee::string_tools::pod_to_hex(key->pubkey).substr(0, 16) << ": no block for slot " << slot << ", a block was already signed for slot " << key->last_proposal_slot);
      return;
    }
    // A block of this validator for this slot that was not made here: its key signs on another
    // node as well. A second block for the slot would get the validator slashed.
    const auto key_is_in_use_elsewhere = [&]() {
      MERROR("Validator " << epee::string_tools::pod_to_hex(key->pubkey).substr(0, 16) << ": another block of this validator for slot " << slot
          << " has been seen, so its key is in use on another node as well. No block is signed here. A key that signs on two nodes gets its validator slashed.");
    };
    if (other_block)
    {
      key_is_in_use_elsewhere();
      return;
    }

    block b;
    std::vector<blobdata> txs;
    std::string err;
    if (!bc.create_pos_block(key->secret, slot, true, b, txs, err))
    {
      MERROR("Validator " << epee::string_tools::pod_to_hex(key->pubkey).substr(0, 16) << ": failed to make the block of slot " << slot << ": " << err);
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
    const pos::bls_secret_key &secret = key->secret;
    if (!bc.with_pos([&](const pos_chain &p) { return p.sign_block(b, id, secret, b.pos_signature); }))
    {
      MERROR("Validator " << epee::string_tools::pod_to_hex(key->pubkey).substr(0, 16) << ": failed to sign the block of slot " << slot);
      return;
    }
    if (m_core.handle_pos_block_made(b, txs))
      MGINFO_GREEN("Validator " << epee::string_tools::pod_to_hex(key->pubkey).substr(0, 16) << " proposed block " << id << " at height " << get_block_height(b) << " for slot " << slot << ", " << b.tx_hashes.size() << " transaction(s)");
    else
      MWARNING("Validator " << epee::string_tools::pod_to_hex(key->pubkey).substr(0, 16) << ": the block of slot " << slot << " did not become the chain's top block");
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
    };
    std::vector<duty> duties;
    pos::attestation_data data;
    crypto::hash signing_root = crypto::null_hash;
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
        const pos::bls_public_key &pubkey = s->validators()[index].pubkey;
        for (key_entry &k: m_keys)
          if (k.pubkey == pubkey)
            duties.push_back({&k, index, p.has_other_vote(index, data)});
      }
      signing_root = pos::attestation_signing_root(data, p.config(), p.anchor().id);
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
    for (const duty &d: duties)
    {
      key_entry &k = *d.key;
      if (d.other_vote && !(k.attested && data.target.epoch <= k.last_target_epoch))
      {
        // a vote of this validator for this epoch that was not made here, and that says something else
        MERROR("Validator " << epee::string_tools::pod_to_hex(k.pubkey).substr(0, 16) << ": another vote of this validator for epoch " << data.target.epoch
            << " has been seen, so its key is in use on another node as well. No vote is signed here. A key that signs on two nodes gets its validator slashed.");
        continue;
      }
      if (k.attested && (data.target.epoch <= k.last_target_epoch || data.source.epoch < k.last_source_epoch))
      {
        MWARNING("Validator " << epee::string_tools::pod_to_hex(k.pubkey).substr(0, 16) << ": no vote in slot " << slot << " (source epoch " << data.source.epoch << ", target epoch " << data.target.epoch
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
      if (!pos::bls::sign(d.key->secret, signing_root, vote.signature))
      {
        MERROR("Validator " << epee::string_tools::pod_to_hex(d.key->pubkey).substr(0, 16) << ": failed to sign the vote of slot " << slot);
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
