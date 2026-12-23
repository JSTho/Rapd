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


#include <chrono>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <boost/filesystem.hpp>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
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

    // writes the text to the file so that after a crash the file holds either the old or the new text
    bool write_file_durably(const std::string &file, const std::string &text, bool owner_only)
    {
      const std::string tmp = file + ".tmp";
#ifndef _WIN32
      const int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, owner_only ? 0600 : 0644);
      if (fd < 0)
        return false;
      size_t done = 0;
      while (done < text.size())
      {
        const ssize_t n = write(fd, text.data() + done, text.size() - done);
        if (n <= 0)
        {
          close(fd);
          return false;
        }
        done += (size_t)n;
      }
      if (fsync(fd) != 0)
      {
        close(fd);
        return false;
      }
      if (close(fd) != 0)
        return false;
#else
      FILE *f = fopen(tmp.c_str(), "wb");
      if (!f)
        return false;
      const bool ok = fwrite(text.data(), 1, text.size(), f) == text.size() && fflush(f) == 0 && _commit(_fileno(f)) == 0;
      if (fclose(f) != 0 || !ok)
        return false;
#endif
      return !tools::replace_file(tmp, file);
    }
  }
  //------------------------------------------------------------------
  pos_validator::pos_validator(core &c):
    m_core(c),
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
    std::ifstream in(file);
    if (!in)
    {
      err = "cannot open " + file;
      return false;
    }
    std::string line;
    size_t n = 0;
    while (std::getline(in, line))
    {
      ++n;
      while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
        line.pop_back();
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
    std::string text;
    if (boost::filesystem::exists(file))
    {
      std::ifstream in(file, std::ios::binary);
      if (!in)
      {
        err = "cannot open " + file;
        return false;
      }
      std::stringstream ss;
      ss << in.rdbuf();
      text = ss.str();
      if (!text.empty() && text.back() != '\n')
        text += '\n';
    }
    else
    {
      text = "# Rapd validator keys: one secret key per line. Whoever reads this file can get the validators slashed.\n";
    }
    pos::bls::generate_secret_key(key);
    if (!pos::bls::secret_key_to_public_key(key, pubkey))
    {
      err = "failed to make a key";
      return false;
    }
    std::string hex = key_to_hex(key);
    text += hex + "\n";
    const bool ok = write_file_durably(file, text, true);
    memwipe(&hex[0], hex.size());
    memwipe(&text[0], text.size());
    if (!ok)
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
  bool pos_validator::load_protection()
  {
    if (!boost::filesystem::exists(m_protection_file))
    {
      MWARNING("Validator keys: " << m_protection_file << " does not exist yet. If these keys have signed before, on this or another computer, wait for two final epochs before running them here.");
      return true;
    }
    std::ifstream in(m_protection_file);
    if (!in)
    {
      MERROR("Validator keys: cannot open " << m_protection_file);
      return false;
    }
    std::string line;
    size_t n = 0;
    while (std::getline(in, line))
    {
      ++n;
      if (line.empty() || line[0] == '#')
        continue;
      std::istringstream ss(line);
      std::string pubkey_hex, proposal, source, target;
      pos::bls_public_key pubkey;
      if (!(ss >> pubkey_hex >> proposal >> source >> target) || pubkey_hex.size() != 2 * sizeof(pubkey) || !epee::string_tools::hex_to_pod(pubkey_hex, pubkey))
      {
        MERROR("Validator keys: " << m_protection_file << ", line " << n << " cannot be read. Nothing is signed with a record that cannot be trusted.");
        return false;
      }
      try
      {
        for (key_entry &k: m_keys)
        {
          if (!(k.pubkey == pubkey))
            continue;
          if (proposal != "-")
          {
            k.proposed = true;
            k.last_proposal_slot = std::stoull(proposal);
          }
          if (target != "-")
          {
            k.attested = true;
            k.last_source_epoch = std::stoull(source);
            k.last_target_epoch = std::stoull(target);
          }
        }
      }
      catch (const std::exception &)
      {
        MERROR("Validator keys: " << m_protection_file << ", line " << n << " cannot be read. Nothing is signed with a record that cannot be trusted.");
        return false;
      }
    }
    return true;
  }
  //------------------------------------------------------------------
  bool pos_validator::save_protection() const
  {
    std::ostringstream ss;
    ss << "# Rapd validator slashing protection: public key, newest slot with a signed block, newest source and target epoch of a signed vote\n";
    for (const key_entry &k: m_keys)
    {
      ss << epee::string_tools::pod_to_hex(k.pubkey) << ' ';
      if (k.proposed)
        ss << k.last_proposal_slot;
      else
        ss << '-';
      if (k.attested)
        ss << ' ' << k.last_source_epoch << ' ' << k.last_target_epoch;
      else
        ss << " - -";
      ss << '\n';
    }
    return write_file_durably(m_protection_file, ss.str(), false);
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
    if (m_running || m_keys.empty())
      return false;
    m_stop = false;
    m_thread = boost::thread(&pos_validator::run, this);
    m_running = true;
    return true;
  }
  //------------------------------------------------------------------
  void pos_validator::stop()
  {
    if (!m_running)
      return;
    m_stop = true;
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
    bool said_waiting = false;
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

        uint64_t genesis_time = 0, seconds_per_slot = 0, attestation_due_bps = 0, head_slot = 0;
        const bool ok = bc.with_pos([&](const pos_chain &p) {
          if (!p.started())
            return false;
          genesis_time = p.anchor().timestamp;
          seconds_per_slot = p.config().seconds_per_slot;
          attestation_due_bps = p.config().attestation_due_bps;
          const pos::fork_choice::node *head = p.fork_choice()->get_node(p.get_head());
          head_slot = head ? head->slot : 0;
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
          const uint64_t due = (genesis_time + slot * seconds_per_slot) * 1000 + seconds_per_slot * attestation_due_bps / 10;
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
    std::string err;
    if (!bc.create_pos_block(key->secret, slot, true, b, err))
    {
      MERROR("Validator " << epee::string_tools::pod_to_hex(key->pubkey).substr(0, 16) << ": failed to make the block of slot " << slot << ": " << err);
      return;
    }
    const crypto::hash id = get_block_hash(b);
    // the same once more, for a block that came while this one was made
    const uint64_t proposer_index = b.pos_proposer_index;
    if (bc.with_pos([&](const pos_chain &p) { return p.has_other_proposal(slot, proposer_index, id); }))
    {
      key_is_in_use_elsewhere();
      return;
    }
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
    if (m_core.handle_block_found(b))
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
      size_t position;
      bool other_vote;      // another vote of the validator for this epoch has been seen
    };
    std::vector<duty> duties;
    pos::attestation_data data;
    size_t committee_size = 0;
    crypto::hash signing_root = crypto::null_hash;
    std::string err;
    const bool ok = bc.with_pos([&](const pos_chain &p) {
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
      committee_size = committee.size();
      for (size_t i = 0; i < committee.size(); ++i)
      {
        // (the vote of a slashed validator earns nothing and counts for nothing)
        if (s->validators()[committee[i]].slashed)
          continue;
        const pos::bls_public_key &pubkey = s->validators()[committee[i]].pubkey;
        for (key_entry &k: m_keys)
          if (k.pubkey == pubkey)
            duties.push_back({&k, i, p.has_other_vote(committee[i], data)});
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
    const std::vector<key_entry> before = m_keys;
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
      k.attested = true;
      k.last_source_epoch = data.source.epoch;
      k.last_target_epoch = data.target.epoch;
      allowed.push_back(d);
    }
    if (allowed.empty())
      return;
    if (!save_protection())
    {
      m_keys = before;
      MERROR("Validator keys: cannot write " << m_protection_file << ": no vote is signed in slot " << slot);
      return;
    }

    NOTIFY_POS_MESSAGES::request arg = AUTO_VAL_INIT(arg);
    for (const duty &d: allowed)
    {
      pos::attestation a;
      a.aggregation_bits = pos::bitlist(committee_size);
      a.aggregation_bits.set(d.position);
      a.data = data;
      if (!pos::bls::sign(d.key->secret, signing_root, a.signature))
      {
        MERROR("Validator " << epee::string_tools::pod_to_hex(d.key->pubkey).substr(0, 16) << ": failed to sign the vote of slot " << slot);
        continue;
      }
      arg.attestations.push_back(t_serializable_object_to_blob(a));
    }
    NOTIFY_POS_MESSAGES::request relay = AUTO_VAL_INIT(relay);
    if (!m_core.handle_incoming_pos_messages(arg, relay))
      MERROR("Validator duties: this node refuses its own vote of slot " << slot);
    MINFO("Validator duties: " << relay.attestations.size() << " vote(s) in slot " << slot << " for block " << data.beacon_block_root << ", source epoch " << data.source.epoch << ", target epoch " << data.target.epoch);
    m_core.relay_pos_messages(relay);
  }
}
