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

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

// Hash-based signatures: the scheme of Leighton and Micali (LMS, RFC 8554, NIST SP 800-208) with
// SHA-256 cut to 192 bits (RFC 9858). They rest on nothing but the hash function: no curve, no
// pairing, no lattice, nothing that a quantum computer is known to break.
//
// A key is a tree. Each of its 2^height leaves is the public half of a one-time key, and its root
// stands for all of them. A signature holds the number of the one-time key that made it, the
// one-time signature and the path from the leaf to the root. The one-time signature is made of hash
// chains: each group of `winternitz` bits of the message's hash says how far along its chain the
// shown value is. Whoever knows the values of one message can only go on along the chains, and a
// checksum sees to it that another message always needs a value from further back.
//
// That holds for one message. TWO DIFFERENT MESSAGES SIGNED WITH THE SAME ONE-TIME KEY show enough
// for others to sign further ones with that key. Who uses a tree has to see to it that it does not
// happen; here the number of the one-time key follows from what is signed (validator_keys.h), and
// those who check a signature take it with that number only.

namespace pos
{
  namespace lms
  {
    const size_t HASH_SIZE = 24;
    const size_t IDENTIFIER_SIZE = 16;
    const size_t SEED_SIZE = 32;
    // a public key as the standard writes it: the two types, the identifier, the root
    const size_t PUBLIC_KEY_SIZE = 4 + 4 + IDENTIFIER_SIZE + HASH_SIZE;
    const uint32_t MAX_HEIGHT = 25;

    // a hash: a node of a tree, or the public half of a one-time key
    struct node
    {
      unsigned char data[HASH_SIZE];
      bool operator==(const node &o) const { return memcmp(data, o.data, sizeof(data)) == 0; }
      bool operator!=(const node &o) const { return !(*this == o); }
      bool operator<(const node &o) const { return memcmp(data, o.data, sizeof(data)) < 0; }
    };

    // Part of everything that is hashed for a tree, and different for every tree: what somebody works
    // out to attack one tree is of no use against another.
    struct identifier
    {
      unsigned char data[IDENTIFIER_SIZE];
      bool operator==(const identifier &o) const { return memcmp(data, o.data, sizeof(data)) == 0; }
      bool operator!=(const identifier &o) const { return !(*this == o); }
    };

    struct parameters
    {
      uint32_t height;          // 1 to MAX_HEIGHT
      uint32_t winternitz;      // 1, 2, 4 or 8: more makes signatures smaller and all work longer

      parameters(uint32_t h, uint32_t w): height(h), winternitz(w) {}
      bool valid() const { return height >= 1 && height <= MAX_HEIGHT && (winternitz == 1 || winternitz == 2 || winternitz == 4 || winternitz == 8); }
      uint64_t leaves() const { return UINT64_C(1) << height; }
      // The numbers that the standard gives the two parameters. It has trees of height 5, 10, 15, 20
      // and 25; other heights, which only test chains have, get a number of its range for private use.
      uint32_t tree_type() const;
      uint32_t one_time_type() const;
      // the hash chains of a one-time key
      uint32_t chains() const;
      size_t signature_size() const;
    };

    // The public key in the standard's form, and back. load_public_key() is false for a key of
    // other parameters.
    void store_public_key(const parameters &p, const identifier &id, const node &root, unsigned char *out);
    bool load_public_key(const parameters &p, const unsigned char *in, identifier &id, node &root);

    // Whether `signature` is the signature of the message by the one-time key number `leaf` of the
    // tree with this identifier and root. One that another one-time key of the tree made does not
    // count. If it is good and `one_time_key` is given, that receives the public half of the one-time
    // key: there is only one value that leads to the root. And `way` the nodes from the leaf to the root,
    // without the root: one for each level.
    bool verify(const parameters &p, const identifier &id, const node &root, uint32_t leaf, const void *message, size_t length,
        const std::string &signature, node *one_time_key = NULL, std::vector<node> *way = NULL);

    // The secret side of a tree. All its one-time keys follow from the seed.
    class tree
    {
    public:
      tree(const parameters &p, const identifier &id, const unsigned char (&seed)[SEED_SIZE]);
      ~tree();
      tree(const tree&) = delete;
      tree &operator=(const tree&) = delete;

      // The tree has to be made before it can sign, and that takes as long as making every one of its
      // one-time keys. The work has parts that do not depend on each other: different threads may
      // make different parts at the same time. finish() comes after all of them.
      uint32_t parts() const { return m_parts; }
      void make_part(uint32_t part);
      void finish();
      // all of it, one part after the other
      void make();
      bool made() const { return m_made; }

      const parameters &params() const { return m_params; }
      const identifier &id() const { return m_id; }
      const node &root() const;

      // Signs with the one-time key number `leaf`. The same message with the same one-time key always
      // gives the same signature. False if the tree is not made or has no such one-time key.
      bool sign(uint32_t leaf, const void *message, size_t length, std::string &signature) const;
      // The public half of a one-time key. Nobody else can know it before the key has signed: the
      // signatures of others show the leaf at most, which is a hash of it.
      bool get_one_time_key(uint32_t leaf, node &key) const;

    private:
      void hash_one_time_key(uint32_t leaf, node &key) const;
      void hash_leaves(uint32_t first, uint32_t height, node *nodes) const;

      parameters m_params;
      identifier m_id;
      unsigned char m_seed[SEED_SIZE];
      // The nodes from the level m_kept_level (the leaves are level 0) up to the root, by the standard's
      // numbers: the root is 1, the nodes below node r are 2r and 2r + 1. The levels below are worked
      // out again for each signature, which keeps a tree of 2^15 one-time keys below 200 kB.
      uint32_t m_kept_level;
      uint32_t m_part_level;
      uint32_t m_parts;
      std::vector<node> m_nodes;
      bool m_made;
    };
  }
}
