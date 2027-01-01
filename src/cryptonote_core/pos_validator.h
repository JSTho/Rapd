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


#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>
#include <boost/thread/thread.hpp>
#include <boost/thread/mutex.hpp>

#include "pos/pos_config.h"
#include "pos/pos_state.h"
#include "pos/pos_types.h"
#include "pos/validator_keys.h"
#include "wipeable_string.h"

// The duties of validators whose keys this node holds: proposing the block of a slot that one
// of them is drawn for, and voting once per epoch for the chain as this node sees it.
//
// The keys come from a text file with one validator per line: the secret key, 64 hexadecimal digits,
// and behind it the public key, 96 digits, which may be left out (lines that start with '#' and empty
// lines are skipped). The one-time keys that votes and blocks are signed with follow from the secret
// key (pos/validator_keys.h). Nothing of them is stored: the node makes those of the current period
// when it starts and those of the next one while the current one runs, and it makes them known to the
// network (pos::key_announcement) until the chain has them.
//
// Beside the key file the node keeps the file
// "<key file>.protection" with, for every key, the newest slot that it signed a block for and
// the newest epochs that it signed a vote for. A signature is only made after the file has
// been written, and never for a slot or an epoch that is not newer than the recorded one: that
// way a validator cannot commit the offences that are punished by slashing (two blocks for one
// slot, two votes for one epoch, a vote that surrounds another), not even after a crash or a
// power failure. The price is that a key must never be used by two nodes at the same time.
// The record of a key that is not in the key file (any more) stays in the protection file: the
// key may come back.

namespace cryptonote
{
  class core;

  // Writes the text to the file so that after a crash the file holds either the old or the new text.
  // Where the name is a link, the file that it leads to is replaced, and the link stays.
  bool write_file_durably(const std::string &name, const epee::wipeable_string &text, bool owner_only);

  class pos_validator
  {
  public:
    explicit pos_validator(core &c);
    ~pos_validator();

    // Reads the key file and the protection file, and makes the validators' long-term keys. That takes up to two
    // seconds for each. False if one of the files cannot be used.
    bool init(const std::string &key_file);
    // The duties, in a thread of their own. Once stop() was called they do not start any more: a
    // daemon can be told to stop while it is still starting.
    bool start();
    void stop();
    size_t key_count() const { return m_keys.size(); }
    // how many of the keys have all their one-time keys of the current period
    size_t ready_key_count() const;
    // the public keys, for questions about this node's validators
    std::vector<pos::validator_public_key> get_public_keys() const;

    // A validator of a key file
    struct file_key
    {
      pos::validator_secret_key secret;
      pos::validator_public_key pubkey;
      bool has_pubkey;              // it stands in the file. (Whether it is the secret key's shows when that is made.)
      file_key(): has_pubkey(false) { memset(pubkey.data, 0, sizeof(pubkey.data)); }
    };
    // a line of a key file, and a secret key as its 64 hexadecimal digits
    static bool parse_key_line(const std::string &line, file_key &key);
    static std::string key_to_hex(const pos::validator_secret_key &key);

    // The long-term key of a secret key: on the main network a second or two of work, which is shared by all processors.
    // (The rules are those of the network: a secret key has another public key on every network.)
    static std::shared_ptr<const pos::long_term_key> make_long_term_key(const pos::validator_secret_key &secret, const pos::config &c);
    // The same for a line of a key file, or another text that is one. False if it is none, or if the public key in it is another.
    static std::shared_ptr<const pos::long_term_key> make_long_term_key(const file_key &key, const pos::config &c, std::string &err);

    // Reading and writing of key files, for the wallet too.
    static bool read_key_file(const std::string &file, std::vector<file_key> &keys, std::string &err);
    // makes a new key, adds it to the file (creating it, readable by its owner only) and returns it
    static bool add_key_to_file(const std::string &file, const pos::config &c, pos::validator_secret_key &key, pos::validator_public_key &pubkey, std::string &err);

    // What a key has signed: a line of a protection file.
    struct protection_record
    {
      pos::validator_public_key pubkey;
      bool proposed;                // a block was signed
      uint64_t last_proposal_slot;
      bool attested;                // a vote was signed
      uint64_t last_source_epoch;
      uint64_t last_target_epoch;
    };
    // Reads a protection file: one record for each key that it names. Where it has several lines
    // for a key they are taken together, each number being the newest of them. A file that
    // does not exist gives no records. False if the file cannot be read to its end or holds a
    // line that is not a record: nothing may be signed on a record that cannot be trusted.
    static bool read_protection_file(const std::string &file, std::vector<protection_record> &records, std::string &err);
    // Writes a protection file so that after a crash or a power failure it holds either what it
    // held before or the given records.
    static bool write_protection_file(const std::string &file, const std::vector<protection_record> &records);

  private:
    // The one-time keys of a validator for a period, and how far the work on them has come
    struct period_entry
    {
      // the parts of a tree: handed out to a thread, made; and whether all is done
      struct progress
      {
        uint32_t given = 0;
        uint32_t done = 0;
        bool made = false;
      };
      pos::period_keys keys;
      progress votes;
      progress blocks;
      bool announced;               // both are made, and their announcement is signed
      bool sent;                    // the announcement has gone out, last in this slot
      uint64_t sent_slot;
      period_entry(const pos::validator_secret_key &secret, const pos::validator_public_key &pubkey, uint64_t period, const pos::config &c):
        keys(secret, pubkey, period, c), announced(false), sent(false), sent_slot(0) {}
    };
    typedef std::shared_ptr<period_entry> period_ptr;

    struct key_entry
    {
      pos::validator_secret_key secret;
      pos::validator_public_key pubkey;
      std::shared_ptr<const pos::long_term_key> long_term;
      bool proposed;                // a block was signed
      uint64_t last_proposal_slot;
      bool attested;                // a vote was signed
      uint64_t last_source_epoch;
      uint64_t last_target_epoch;
      uint64_t index;               // the validator's number on the chain, NO_INDEX if it has none (find_validators)
      std::map<uint64_t, period_ptr> periods;       // the current and the next one, guarded by m_periods_lock
    };
    static const uint64_t NO_INDEX = UINT64_MAX;

    void run();
    // what is needed of the chain for the keys, looked at once in a second at most
    void prepare_keys();
    void want_keys(uint64_t period);
    // the threads that make one-time keys, and one piece of their work (false: there is none now)
    void make_keys();
    bool make_some_keys();
    // the keys of a period if this part of them is made (the announcement comes last), or null
    enum class made_part { votes, blocks, announcement };
    period_ptr get_keys(const key_entry &k, uint64_t period, made_part part) const;
    void find_validators(const pos::state &s, uint64_t epoch);
    void announce(uint64_t slot);
    void propose(uint64_t slot);
    void attest(uint64_t slot);
    bool load_protection();
    bool save_protection() const;

    core &m_core;
    pos::config m_config;
    std::string m_key_file;
    std::string m_protection_file;
    std::vector<key_entry> m_keys;
    std::unordered_map<pos::validator_public_key, size_t> m_key_numbers;      // places in m_keys
    std::vector<protection_record> m_other_records;     // of keys that are not in the key file
    uint64_t m_resets;                                  // pos_chain::resets() when the duties of the slot were looked at last
    uint64_t m_index_epoch;                             // when the validators' numbers were looked up, NO_INDEX: never

    mutable boost::mutex m_periods_lock;                // guards what follows, and the periods of the keys
    bool m_has_period;
    uint64_t m_period;                                  // the current one
    uint32_t m_next_period_threads;                     // how many threads work on keys of the next one
    bool m_said_made;                                   // that the keys of the current period are made

    boost::mutex m_thread_lock;                         // guards the threads and m_running
    boost::thread m_thread;
    std::vector<boost::thread> m_key_threads;
    std::atomic<bool> m_stop;
    bool m_running;
  };
}
