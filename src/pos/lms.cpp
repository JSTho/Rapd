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

// Only the low-level functions of OpenSSL hash a single block without more work around it than the
// hash itself takes. Version 3 calls them deprecated and still has them.
#define OPENSSL_SUPPRESS_DEPRECATED
#include <algorithm>
#include <openssl/opensslconf.h>
#include <openssl/sha.h>
#include "memwipe.h"
#include "lms.h"

namespace pos
{
  namespace lms
  {
    namespace
    {
      const uint16_t D_PBLC = 0x8080;       // the public half of a one-time key
      const uint16_t D_MESG = 0x8181;       // a message
      const uint16_t D_LEAF = 0x8282;       // a leaf
      const uint16_t D_INTR = 0x8383;       // a node with two nodes below it

      // what all hash inputs begin with: the identifier, the number of a one-time key or of a node
      const size_t PREFIX_SIZE = IDENTIFIER_SIZE + 4;
      const size_t MAX_CHAINS = 200;
      // the longest input that fits into one block of SHA-256 with the padding
      const size_t ONE_BLOCK = 55;

      // The randomizer of a signature is made like the secret values of the chains, with a number
      // that no chain has (the way of Cisco's implementation, named in RFC 8554, appendix A).
      const uint16_t RANDOMIZER_INDEX = 0xfffd;

      inline void store16(unsigned char *out, uint32_t v)
      {
        out[0] = (unsigned char)(v >> 8);
        out[1] = (unsigned char)v;
      }

      inline void store32(unsigned char *out, uint32_t v)
      {
        out[0] = (unsigned char)(v >> 24);
        out[1] = (unsigned char)(v >> 16);
        out[2] = (unsigned char)(v >> 8);
        out[3] = (unsigned char)v;
      }

      inline uint32_t load32(const unsigned char *in)
      {
        return (uint32_t)in[0] << 24 | (uint32_t)in[1] << 16 | (uint32_t)in[2] << 8 | (uint32_t)in[3];
      }

      // SHA-256 cut to its first 24 bytes
      void hash(const unsigned char *text, size_t length, unsigned char *out)
      {
        unsigned char md[SHA256_DIGEST_LENGTH];
#ifndef OPENSSL_NO_DEPRECATED_3_0
        SHA256_CTX c;
        SHA256_Init(&c);
        SHA256_Update(&c, text, length);
        SHA256_Final(md, &c);
#else
        SHA256(text, length, md);
#endif
        memcpy(out, md, HASH_SIZE);
      }

      // The same for inputs of one length that fit into one block: most of the work of a tree and of
      // a signature is hashes of this kind, and only some bytes of the input change between them.
      class one_block
      {
      public:
        explicit one_block(size_t length): m_length(length)
        {
          memset(m_block, 0, sizeof(m_block));
          m_block[length] = 0x80;
          store16(m_block + 62, (uint32_t)(8 * length));
        }
        ~one_block() { memwipe(m_block, sizeof(m_block)); }
        unsigned char *text() { return m_block; }
        void hash(unsigned char *out) const
        {
#ifndef OPENSSL_NO_DEPRECATED_3_0
          SHA256_CTX c;
          SHA256_Init(&c);
          SHA256_Transform(&c, m_block);
          for (size_t i = 0; i < HASH_SIZE / 4; ++i)
            store32(out + 4 * i, (uint32_t)c.h[i]);
#else
          lms::hash(m_block, m_length, out);
#endif
        }

      private:
        unsigned char m_block[64];
        size_t m_length;
      };

      void store_prefix(unsigned char *text, const identifier &id, uint32_t number)
      {
        memcpy(text, id.data, IDENTIFIER_SIZE);
        store32(text + IDENTIFIER_SIZE, number);
      }

      // The hash chains of one one-time key: a value is the hash of the one before it, together with
      // the numbers of its chain and of its place in the chain.
      class chain_hasher
      {
      public:
        chain_hasher(const identifier &id, uint32_t leaf): m_input(PREFIX_SIZE + 2 + 1 + HASH_SIZE) { store_prefix(m_input.text(), id, leaf); }
        // the value at place `to` of the chain, from the one at place `from`
        void walk(uint32_t chain, uint32_t from, uint32_t to, unsigned char *value)
        {
          unsigned char *text = m_input.text();
          store16(text + PREFIX_SIZE, chain);
          memcpy(text + PREFIX_SIZE + 3, value, HASH_SIZE);
          for (uint32_t i = from; i < to; ++i)
          {
            text[PREFIX_SIZE + 2] = (unsigned char)i;
            m_input.hash(text + PREFIX_SIZE + 3);
          }
          memcpy(value, text + PREFIX_SIZE + 3, HASH_SIZE);
        }

      private:
        one_block m_input;
      };

      // The secret values that the chains start from
      class secret_hasher
      {
      public:
        secret_hasher(const identifier &id, uint32_t leaf, const unsigned char (&seed)[SEED_SIZE]): m_input(PREFIX_SIZE + 2 + 1 + SEED_SIZE)
        {
          static_assert(PREFIX_SIZE + 2 + 1 + SEED_SIZE <= ONE_BLOCK, "more than a block");
          unsigned char *text = m_input.text();
          store_prefix(text, id, leaf);
          text[PREFIX_SIZE + 2] = 0xff;
          memcpy(text + PREFIX_SIZE + 3, seed, SEED_SIZE);
        }
        void get(uint32_t chain, unsigned char *value)
        {
          store16(m_input.text() + PREFIX_SIZE, chain);
          m_input.hash(value);
        }

      private:
        one_block m_input;
      };

      void hash_leaf(const identifier &id, uint32_t number, const node &one_time_key, node &out)
      {
        one_block input(PREFIX_SIZE + 2 + HASH_SIZE);
        unsigned char *text = input.text();
        store_prefix(text, id, number);
        store16(text + PREFIX_SIZE, D_LEAF);
        memcpy(text + PREFIX_SIZE + 2, one_time_key.data, HASH_SIZE);
        input.hash(out.data);
      }

      void hash_children(const identifier &id, uint32_t number, const node &left, const node &right, node &out)
      {
        unsigned char text[PREFIX_SIZE + 2 + 2 * HASH_SIZE];
        store_prefix(text, id, number);
        store16(text + PREFIX_SIZE, D_INTR);
        memcpy(text + PREFIX_SIZE + 2, left.data, HASH_SIZE);
        memcpy(text + PREFIX_SIZE + 2 + HASH_SIZE, right.data, HASH_SIZE);
        hash(text, sizeof(text), out.data);
      }

      // The public half of a one-time key from the last values of its chains
      class end_hasher
      {
      public:
        end_hasher(const identifier &id, uint32_t leaf)
        {
          store_prefix(m_text, id, leaf);
          store16(m_text + PREFIX_SIZE, D_PBLC);
        }
        unsigned char *value(uint32_t chain) { return m_text + PREFIX_SIZE + 2 + chain * HASH_SIZE; }
        void hash(uint32_t chains, node &out) const { lms::hash(m_text, PREFIX_SIZE + 2 + chains * HASH_SIZE, out.data); }

      private:
        unsigned char m_text[PREFIX_SIZE + 2 + MAX_CHAINS * HASH_SIZE];
      };

      // How far along each chain the signature of a message is: the message's hash in groups of
      // `winternitz` bits, then the checksum
      void get_places(const parameters &p, const identifier &id, uint32_t leaf, const unsigned char *randomizer, const void *message, size_t length, std::vector<uint32_t> &places)
      {
        std::string text(PREFIX_SIZE + 2, '\0');
        store_prefix((unsigned char*)&text[0], id, leaf);
        store16((unsigned char*)&text[PREFIX_SIZE], D_MESG);
        text.append((const char*)randomizer, HASH_SIZE);
        text.append((const char*)message, length);
        unsigned char q[HASH_SIZE + 2];
        hash((const unsigned char*)text.data(), text.size(), q);

        const uint32_t w = p.winternitz, last = (1u << w) - 1;
        const auto group = [&](uint32_t i) { return (uint32_t)(q[i * w / 8] >> (8 - w * (i % (8 / w) + 1))) & last; };
        uint32_t sum = 0;
        for (uint32_t i = 0; i < 8 * HASH_SIZE / w; ++i)
          sum += last - group(i);
        // the checksum stands at the left of its 16 bits
        const uint32_t shift = 16 - w * (p.chains() - 8 * HASH_SIZE / w);
        store16(q + HASH_SIZE, sum << shift);
        places.resize(p.chains());
        for (uint32_t i = 0; i < places.size(); ++i)
          places[i] = group(i);
      }
    }

    uint32_t parameters::tree_type() const
    {
      // LMS_SHA256_M24_H5 to LMS_SHA256_M24_H25
      if (height % 5 == 0)
        return 0x0000000a + height / 5 - 1;
      return 0xe0000000 | height;
    }

    uint32_t parameters::one_time_type() const
    {
      // LMOTS_SHA256_N24_W1 to LMOTS_SHA256_N24_W8
      return winternitz == 1 ? 5 : winternitz == 2 ? 6 : winternitz == 4 ? 7 : 8;
    }

    uint32_t parameters::chains() const
    {
      return winternitz == 1 ? 200 : winternitz == 2 ? 101 : winternitz == 4 ? 51 : 26;
    }

    size_t parameters::signature_size() const
    {
      // the number of the one-time key; its type, the randomizer, a value of each chain; the tree's type, the path
      return 4 + 4 + HASH_SIZE + chains() * HASH_SIZE + 4 + height * HASH_SIZE;
    }

    void store_public_key(const parameters &p, const identifier &id, const node &root, unsigned char *out)
    {
      store32(out, p.tree_type());
      store32(out + 4, p.one_time_type());
      memcpy(out + 8, id.data, IDENTIFIER_SIZE);
      memcpy(out + 8 + IDENTIFIER_SIZE, root.data, HASH_SIZE);
    }

    bool load_public_key(const parameters &p, const unsigned char *in, identifier &id, node &root)
    {
      if (load32(in) != p.tree_type() || load32(in + 4) != p.one_time_type())
        return false;
      memcpy(id.data, in + 8, IDENTIFIER_SIZE);
      memcpy(root.data, in + 8 + IDENTIFIER_SIZE, HASH_SIZE);
      return true;
    }

    bool verify(const parameters &p, const identifier &id, const node &root, uint32_t leaf, const void *message, size_t length,
        const std::string &signature, node *one_time_key, std::vector<node> *way)
    {
      if (!p.valid() || leaf >= p.leaves() || signature.size() != p.signature_size())
        return false;
      const unsigned char *s = (const unsigned char*)signature.data();
      const unsigned char *randomizer = s + 8, *values = randomizer + HASH_SIZE, *path = values + p.chains() * HASH_SIZE + 4;
      if (load32(s) != leaf || load32(s + 4) != p.one_time_type() || load32(path - 4) != p.tree_type())
        return false;

      std::vector<uint32_t> places;
      get_places(p, id, leaf, randomizer, message, length, places);
      const uint32_t last = (1u << p.winternitz) - 1;
      chain_hasher chains(id, leaf);
      end_hasher ends(id, leaf);
      for (uint32_t i = 0; i < places.size(); ++i)
      {
        memcpy(ends.value(i), values + i * HASH_SIZE, HASH_SIZE);
        chains.walk(i, places[i], last, ends.value(i));
      }
      node key;
      ends.hash(p.chains(), key);

      uint32_t number = (uint32_t)p.leaves() + leaf;
      node n;
      hash_leaf(id, number, key, n);
      std::vector<node> passed;
      passed.reserve(p.height);
      for (uint32_t level = 0; level < p.height; ++level)
      {
        passed.push_back(n);
        node sibling;
        memcpy(sibling.data, path + level * HASH_SIZE, HASH_SIZE);
        const bool right = number & 1;
        number /= 2;
        node parent;
        hash_children(id, number, right ? sibling : n, right ? n : sibling, parent);
        n = parent;
      }
      if (n != root)
        return false;
      if (one_time_key)
        *one_time_key = key;
      if (way)
        way->swap(passed);
      return true;
    }

    tree::tree(const parameters &p, const identifier &id, const unsigned char (&seed)[SEED_SIZE]):
      m_params(p), m_id(id), m_kept_level(0), m_part_level(0), m_parts(0), m_made(false)
    {
      memcpy(m_seed, seed, sizeof(m_seed));
      if (!p.valid())
        return;
      // a signature makes the one-time keys of 8 leaves again, a part of the work is 64 of them
      m_kept_level = std::min<uint32_t>(3, p.height);
      m_part_level = std::min<uint32_t>(6, p.height);
      m_parts = 1u << (p.height - m_part_level);
      m_nodes.resize((size_t)1 << (p.height - m_kept_level + 1));
    }

    tree::~tree()
    {
      memwipe(m_seed, sizeof(m_seed));
    }

    void tree::hash_one_time_key(uint32_t leaf, node &key) const
    {
      const uint32_t last = (1u << m_params.winternitz) - 1;
      secret_hasher secrets(m_id, leaf, m_seed);
      chain_hasher chains(m_id, leaf);
      end_hasher ends(m_id, leaf);
      for (uint32_t i = 0; i < m_params.chains(); ++i)
      {
        secrets.get(i, ends.value(i));
        chains.walk(i, 0, last, ends.value(i));
      }
      ends.hash(m_params.chains(), key);
    }

    // The nodes of the part of the tree that stands on the 2^height leaves from `first` on, numbered
    // within it: nodes[1] is its top, nodes[2^height] to nodes[2^(height + 1) - 1] are the leaves
    void tree::hash_leaves(uint32_t first, uint32_t height, node *nodes) const
    {
      const uint32_t count = 1u << height, leaves = (uint32_t)m_params.leaves();
      for (uint32_t i = 0; i < count; ++i)
      {
        node key;
        hash_one_time_key(first + i, key);
        hash_leaf(m_id, leaves + first + i, key, nodes[count + i]);
      }
      for (uint32_t level = 1; level <= height; ++level)
      {
        const uint32_t n = count >> level;
        for (uint32_t i = 0; i < n; ++i)
          hash_children(m_id, ((leaves + first) >> level) + i, nodes[2 * (n + i)], nodes[2 * (n + i) + 1], nodes[n + i]);
      }
    }

    void tree::make_part(uint32_t part)
    {
      if (part >= m_parts)
        return;
      std::vector<node> nodes((size_t)2 << m_part_level);
      hash_leaves(part << m_part_level, m_part_level, nodes.data());
      for (uint32_t level = m_kept_level; level <= m_part_level; ++level)
      {
        const uint32_t n = 1u << (m_part_level - level);
        const uint32_t to = (uint32_t)((m_params.leaves() + ((uint64_t)part << m_part_level)) >> level);
        std::copy(nodes.begin() + n, nodes.begin() + 2 * n, m_nodes.begin() + to);
      }
    }

    void tree::finish()
    {
      for (uint32_t i = m_parts; i-- > 1; )
        hash_children(m_id, i, m_nodes[2 * i], m_nodes[2 * i + 1], m_nodes[i]);
      m_made = m_parts > 0;
    }

    void tree::make()
    {
      for (uint32_t i = 0; i < m_parts; ++i)
        make_part(i);
      finish();
    }

    const node &tree::root() const
    {
      static const node none = {{0}};
      return m_made ? m_nodes[1] : none;
    }

    bool tree::sign(uint32_t leaf, const void *message, size_t length, std::string &signature) const
    {
      if (!m_made || leaf >= m_params.leaves())
        return false;
      signature.assign(m_params.signature_size(), '\0');
      unsigned char *s = (unsigned char*)&signature[0];
      unsigned char *randomizer = s + 8, *values = randomizer + HASH_SIZE, *path = values + m_params.chains() * HASH_SIZE + 4;
      store32(s, leaf);
      store32(s + 4, m_params.one_time_type());
      store32(path - 4, m_params.tree_type());

      secret_hasher secrets(m_id, leaf, m_seed);
      secrets.get(RANDOMIZER_INDEX, randomizer);
      std::vector<uint32_t> places;
      get_places(m_params, m_id, leaf, randomizer, message, length, places);
      chain_hasher chains(m_id, leaf);
      for (uint32_t i = 0; i < places.size(); ++i)
      {
        secrets.get(i, values + i * HASH_SIZE);
        chains.walk(i, 0, places[i], values + i * HASH_SIZE);
      }

      // the nodes beside the way from the leaf to the root
      node low[16];
      hash_leaves(leaf >> m_kept_level << m_kept_level, m_kept_level, low);
      uint32_t low_number = (1u << m_kept_level) + (leaf & ((1u << m_kept_level) - 1));
      uint32_t number = (uint32_t)m_params.leaves() + leaf;
      for (uint32_t level = 0; level < m_params.height; ++level)
      {
        const node &sibling = level < m_kept_level ? low[low_number ^ 1] : m_nodes[number ^ 1];
        memcpy(path + level * HASH_SIZE, sibling.data, HASH_SIZE);
        low_number /= 2;
        number /= 2;
      }
      return true;
    }

    bool tree::get_one_time_key(uint32_t leaf, node &key) const
    {
      if (!m_params.valid() || leaf >= m_params.leaves())
        return false;
      hash_one_time_key(leaf, key);
      return true;
    }
  }
}
