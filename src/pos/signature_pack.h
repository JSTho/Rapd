// Copyright (c) 2027, The Rapd Project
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
#include <functional>
#include <string>
#include <vector>

#include "lms.h"
#include "pos_types.h"

// A signature of a validator ends with the path from its one-time key to the root of its tree (lms.h): 240 of the 900
// bytes of a vote. The paths of one tree share most of their nodes, and a tree has a one-time key for every epoch, or
// every slot, of a period. So who has the validator's earlier signatures has most of the path already. Here the
// signatures of a block are written without the paths, and the nodes of the trees stand for themselves, each of them once.

namespace pos
{
  // Who made the signatures in a block: the validators' state knows that, the block alone does not say it.
  struct block_signers
  {
    struct voters
    {
      uint64_t period;                      // key_period() of the vote's epoch
      std::vector<uint64_t> validators;     // in the order of the signatures
    };
    uint64_t proposer;
    uint64_t period;                        // key_period() of the block's epoch
    std::vector<voters> votes;              // one entry for each attestation in the block
    uint32_t block_levels;                  // the heights of the trees
    uint32_t vote_levels;

    block_signers(): proposer(0), period(0), block_levels(0), vote_levels(0) {}
  };

  // The number of a tree: those of a period come before those of the next one.
  uint64_t tree_number(uint64_t period, uint64_t validator, bool blocks);
  uint64_t first_tree_number(uint64_t period);

  struct tree_node
  {
    uint64_t tree;
    // Which node it is. The one-time keys of a tree are used in their order, and the numbers follow the order in which
    // their paths come to need the nodes.
    uint32_t place;
    lms::node value;
  };
  // the node beside the path of one-time key `leaf` on this level (0: the leaves)
  uint32_t node_place(uint32_t leaf, uint32_t level);

  // The signatures of a block as they stand at its end (the block's own one first, then pos::serialize_signatures), without
  // the paths of the block's own signature and of the votes. `nodes` receives what is left out. Signatures that do not look
  // like ones of such trees are written in full.
  bool pack_signatures(const hash_signature &block_signature, const block_body &body, const block_signers &signers, std::string &packed, std::vector<tree_node> &nodes);
  // The same, with no knowledge of who signed: everything is written in full
  std::string pack_signatures(const std::string &signatures);

  // And back. `find` gives the nodes that were left out, which are asked for in the order in which pack_signatures() gave
  // them. False if it does not have one, for text that is not packed signatures, and if more than `max_size` bytes would
  // come out.
  typedef std::function<bool(uint64_t tree, uint32_t place, lms::node &value)> find_node;
  bool unpack_signatures(const char *packed, size_t size, const find_node &find, std::string &signatures, size_t max_size = SIZE_MAX);
}
