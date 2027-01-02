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

#include <cstring>
#include <iterator>
#include <sstream>

#include "signature_pack.h"
#include "common/varint.h"
#include "serialization/binary_archive.h"

namespace pos
{
  namespace
  {
    const unsigned char FORMAT = 1;
    // what packed signatures are made of: bytes as they are, and signatures of trees of one shape by the same one-time key
    // number, each of a validator of its own
    const unsigned char PART_BYTES = 0;
    const unsigned char PART_SIGNATURES = 1;

    const size_t TYPE_SIZE = 4, LEAF_SIZE = 4;

    void add_number(std::string &out, uint64_t n)
    {
      tools::write_varint(std::back_inserter(out), n);
    }

    bool read_number(const char *&p, const char *end, uint64_t &n)
    {
      return tools::read_varint(p, end, n) > 0;
    }

    uint32_t read_leaf(const char *p)
    {
      const unsigned char *b = reinterpret_cast<const unsigned char*>(p);
      return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
    }

    void add_bytes(std::string &out, const std::string &bytes)
    {
      if (bytes.empty())
        return;
      out += (char)PART_BYTES;
      add_number(out, bytes.size());
      out += bytes;
    }

    // whether the bytes can be the signature of a tree with so many levels
    bool has_path(const std::string &signature, uint32_t levels)
    {
      return levels >= 1 && levels <= lms::MAX_HEIGHT && signature.size() > LEAF_SIZE + 2 * TYPE_SIZE + levels * lms::HASH_SIZE
          && (read_leaf(signature.data()) >> levels) == 0;
    }

    // Several signatures in a row, which the validators of `signers` made. What they are written to goes on after them.
    void add_signatures(std::string &out, const hash_signature *signatures, size_t count, const uint64_t *signers, uint64_t period, bool blocks, uint32_t levels,
        std::vector<tree_node> &nodes)
    {
      const size_t path = levels * lms::HASH_SIZE;
      for (size_t i = 0; i < count; )
      {
        const std::string &first = signatures[i].data;
        size_t same = 0;
        if (has_path(first, levels))
        {
          // those after it with the same one-time key number, types and size
          const size_t body = first.size() - LEAF_SIZE - 2 * TYPE_SIZE - path;
          while (i + same < count && signatures[i + same].data.size() == first.size()
              && memcmp(signatures[i + same].data.data(), first.data(), LEAF_SIZE + TYPE_SIZE) == 0
              && memcmp(signatures[i + same].data.data() + LEAF_SIZE + TYPE_SIZE + body, first.data() + LEAF_SIZE + TYPE_SIZE + body, TYPE_SIZE) == 0)
            ++same;
          const uint32_t leaf = read_leaf(first.data());
          out += (char)PART_SIGNATURES;
          out += (char)(blocks ? 1 : 0);
          out += (char)levels;
          add_number(out, period);
          add_number(out, leaf);
          out.append(first, LEAF_SIZE, TYPE_SIZE);
          out.append(first, LEAF_SIZE + TYPE_SIZE + body, TYPE_SIZE);
          add_number(out, body);
          add_number(out, same);
          for (size_t j = i; j < i + same; ++j)
          {
            const std::string &s = signatures[j].data;
            add_number(out, signers[j]);
            out.append(s, LEAF_SIZE + TYPE_SIZE, body);
            for (uint32_t level = 0; level < levels; ++level)
            {
              tree_node n;
              n.tree = tree_number(period, signers[j], blocks);
              n.place = node_place(leaf, level);
              memcpy(n.value.data, s.data() + s.size() - path + level * lms::HASH_SIZE, lms::HASH_SIZE);
              nodes.push_back(n);
            }
          }
        }
        if (same == 0)
        {
          std::string whole;
          add_number(whole, first.size());
          add_bytes(out, whole + first);
          same = 1;
        }
        i += same;
      }
    }
  }

  uint64_t tree_number(uint64_t period, uint64_t validator, bool blocks)
  {
    return first_tree_number(period) | (validator & 0xffffffff) << 1 | (blocks ? 1 : 0);
  }

  uint64_t first_tree_number(uint64_t period)
  {
    return period << 33;
  }

  uint32_t node_place(uint32_t leaf, uint32_t level)
  {
    // (the first one-time key under the node that the path has on this level is the first one that needs the node beside it)
    return (leaf >> level << level) << 5 | level;
  }

  bool pack_signatures(const hash_signature &block_signature, const block_body &body, const block_signers &signers, std::string &packed, std::vector<tree_node> &nodes)
  {
    packed.assign(1, (char)FORMAT);
    nodes.clear();
    add_signatures(packed, &block_signature, 1, &signers.proposer, signers.period, true, signers.block_levels, nodes);

    // what stands before the votes and after them, as serialize_signatures() writes it
    block_body before, after;
    before.key_announcements = body.key_announcements;
    before.proposer_slashings = body.proposer_slashings;
    before.attester_slashings = body.attester_slashings;
    after.voluntary_exits = body.voluntary_exits;
    std::string bytes;
    if (!signatures_to_blob(before, bytes))
      return false;
    add_bytes(packed, bytes);
    for (size_t i = 0; i < body.attestations.size(); ++i)
    {
      const attestation &a = body.attestations[i];
      if (a.signatures.size() != a.aggregation_bits.popcount())
        return false;
      if (i < signers.votes.size() && signers.votes[i].validators.size() == a.signatures.size())
      {
        add_signatures(packed, a.signatures.data(), a.signatures.size(), signers.votes[i].validators.data(), signers.votes[i].period, false, signers.vote_levels, nodes);
        continue;
      }
      bytes.clear();
      for (const hash_signature &s: a.signatures)
      {
        add_number(bytes, s.data.size());
        bytes += s.data;
      }
      add_bytes(packed, bytes);
    }
    if (!signatures_to_blob(after, bytes))
      return false;
    add_bytes(packed, bytes);
    return true;
  }

  std::string pack_signatures(const std::string &signatures)
  {
    std::string packed(1, (char)FORMAT);
    add_bytes(packed, signatures);
    return packed;
  }

  bool unpack_signatures(const char *packed, size_t size, const find_node &find, std::string &signatures, size_t max_size)
  {
    signatures.clear();
    const char *p = packed, *const end = packed + size;
    if (p == end || (unsigned char)*p++ != FORMAT)
      return false;
    while (p != end)
    {
      const unsigned char part = (unsigned char)*p++;
      uint64_t n;
      if (part == PART_BYTES)
      {
        if (!read_number(p, end, n) || n > (uint64_t)(end - p) || n > max_size - signatures.size())
          return false;
        signatures.append(p, n);
        p += n;
        continue;
      }
      if (part != PART_SIGNATURES || end - p < 2)
        return false;
      const unsigned char blocks = (unsigned char)*p++, levels = (unsigned char)*p++;
      uint64_t period, leaf, body, count;
      if (blocks > 1 || levels < 1 || levels > lms::MAX_HEIGHT || !read_number(p, end, period) || !read_number(p, end, leaf) || leaf >> levels)
        return false;
      if ((uint64_t)(end - p) < 2 * TYPE_SIZE)
        return false;
      const char *types = p;
      p += 2 * TYPE_SIZE;
      if (!read_number(p, end, body) || body > MAX_HASH_SIGNATURE_SIZE || !read_number(p, end, count))
        return false;
      const char leaf_bytes[LEAF_SIZE] = { (char)(leaf >> 24), (char)(leaf >> 16), (char)(leaf >> 8), (char)leaf };
      for (uint64_t i = 0; i < count; ++i)
      {
        uint64_t validator;
        if (!read_number(p, end, validator) || validator >> 32 || body > (uint64_t)(end - p))
          return false;
        const uint64_t whole = LEAF_SIZE + 2 * TYPE_SIZE + body + levels * lms::HASH_SIZE;
        if (whole + 2 * sizeof(whole) > max_size - signatures.size())
          return false;
        add_number(signatures, whole);
        signatures.append(leaf_bytes, LEAF_SIZE);
        signatures.append(types, TYPE_SIZE);
        signatures.append(p, body);
        signatures.append(types + TYPE_SIZE, TYPE_SIZE);
        p += body;
        for (uint32_t level = 0; level < levels; ++level)
        {
          lms::node value;
          if (!find(tree_number(period, validator, blocks != 0), node_place((uint32_t)leaf, level), value))
            return false;
          signatures.append(reinterpret_cast<const char*>(value.data), lms::HASH_SIZE);
        }
      }
    }
    return true;
  }
}
