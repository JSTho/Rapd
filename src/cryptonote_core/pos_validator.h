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
#include <string>
#include <vector>
#include <boost/thread/thread.hpp>
#include <boost/thread/mutex.hpp>

#include "pos/bls.h"
#include "pos/pos_types.h"
#include "wipeable_string.h"

// The duties of validators whose keys this node holds: proposing the block of a slot that one
// of them is drawn for, and voting once per epoch for the chain as this node sees it.
//
// The keys come from a text file with one secret key per line, 64 hexadecimal digits (lines
// that start with '#' and empty lines are skipped). Beside it the node keeps the file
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

    // Reads the key file and the protection file. False if one of them cannot be used.
    bool init(const std::string &key_file);
    // The duties, in a thread of their own. Once stop() was called they do not start any more: a
    // daemon can be told to stop while it is still starting.
    bool start();
    void stop();
    size_t key_count() const { return m_keys.size(); }
    // the public keys, for questions about this node's validators
    std::vector<pos::bls_public_key> get_public_keys() const;

    // A secret key as its 64 hexadecimal digits, the form of a line of a key file.
    static bool key_from_hex(const std::string &hex, pos::bls_secret_key &key);
    static std::string key_to_hex(const pos::bls_secret_key &key);

    // Reading and writing of key files, for the wallet too.
    static bool read_key_file(const std::string &file, std::vector<pos::bls_secret_key> &keys, std::string &err);
    // adds a new key to the file (creating it, readable by its owner only) and returns it
    static bool add_key_to_file(const std::string &file, pos::bls_secret_key &key, pos::bls_public_key &pubkey, std::string &err);

    // What a key has signed: a line of a protection file.
    struct protection_record
    {
      pos::bls_public_key pubkey;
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
    struct key_entry
    {
      pos::bls_secret_key secret;
      pos::bls_public_key pubkey;
      bool proposed;                // a block was signed
      uint64_t last_proposal_slot;
      bool attested;                // a vote was signed
      uint64_t last_source_epoch;
      uint64_t last_target_epoch;
    };

    void run();
    void propose(uint64_t slot);
    void attest(uint64_t slot);
    bool load_protection();
    bool save_protection() const;

    core &m_core;
    std::string m_key_file;
    std::string m_protection_file;
    std::vector<key_entry> m_keys;
    std::vector<protection_record> m_other_records;     // of keys that are not in the key file
    uint64_t m_resets;                                  // pos_chain::resets() when the duties of the slot were looked at last
    boost::mutex m_thread_lock;                         // guards m_thread and m_running
    boost::thread m_thread;
    std::atomic<bool> m_stop;
    bool m_running;
  };
}
