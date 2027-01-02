// Copyright (c) 2026-2027, The Rapidly Project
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

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include <boost/thread/mutex.hpp>

#include "lms.h"

// A validator signs its votes of a period with one tree (validator_keys.h), one one-time key after the other, and each
// signature ends with the path from its one-time key to the root. Who has the validator's last vote has most of the next
// one's path: the nodes beside the path that the two have in common, and where the two part the node that the last path
// has gone through. So a node that asks another one for a vote says what it has, and the rest of the path is left out.

namespace pos
{
  // For each validator the path of the last vote whose signature was found to be good here. Every function can be called
  // at any time by any thread.
  class known_paths
  {
  public:
    // The last path of a validator, as one node tells it to another: the number of its one-time key, and the first 8
    // bytes of the tree's root, which say what tree it is
    struct place
    {
      uint32_t leaf;
      unsigned char tree[8];
    };

    known_paths(): m_params(0, 0) {}

    // of the trees that votes are signed with; forgets everything
    void set_parameters(const lms::parameters &p);
    void clear();

    // The signature of a validator's vote is good, by the keys with this root. `way`: what lms::verify() has worked out.
    void note(uint64_t validator, const lms::node &root, const std::string &signature, const std::vector<lms::node> &way);
    bool get(uint64_t validator, place &p) const;

    // The short form of a vote's signature, without the nodes that somebody has who knows `there` of the validator (NULL:
    // nothing). The path is whole if `there` is of another tree, or if this node does not know what tree the signature is
    // of. False if it does not look like a signature of such a tree.
    bool shorten(uint64_t validator, const std::string &signature, const place *there, std::string &short_form) const;
    // And back.
    enum class result
    {
      ok,
      unusable,   // it builds on another path than the last one that is known here now
      invalid     // it is no short form
    };
    // `whole`: nothing was left out of the path. If something was, and the signature is not good after all, the nodes
    // from here may be to blame.
    result restore(uint64_t validator, const char *short_form, size_t size, size_t &used, std::string &signature, bool &whole) const;

    size_t size() const;

  private:
    struct path
    {
      lms::node root;
      uint32_t leaf;
      std::vector<lms::node> beside;    // the nodes beside the path, from the leaf's level on
      std::vector<lms::node> way;       // those that it goes through, the leaf first, without the root
    };

    lms::parameters m_params;
    std::unordered_map<uint64_t, path> m_paths;
    mutable boost::mutex m_mutex;
  };
}
