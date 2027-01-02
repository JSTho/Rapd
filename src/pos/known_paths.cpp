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

#include "known_paths.h"

#include <cstring>
#include <iterator>

#include "common/varint.h"

namespace pos
{
  namespace
  {
    // A signature as the standard writes it (RFC 8554): the number of the one-time key, its type, the randomizer and the
    // chains, the tree's type, the path
    const size_t NUMBER_SIZE = 4, TYPE_SIZE = 4;

    uint32_t load32(const char *p)
    {
      const unsigned char *u = (const unsigned char*)p;
      return ((uint32_t)u[0] << 24) | ((uint32_t)u[1] << 16) | ((uint32_t)u[2] << 8) | u[3];
    }
    void append32(std::string &s, uint32_t v)
    {
      const char b[4] = {(char)(v >> 24), (char)(v >> 16), (char)(v >> 8), (char)v};
      s.append(b, sizeof(b));
    }

    size_t one_time_size(const lms::parameters &p) { return (1 + p.chains()) * lms::HASH_SIZE; }

    // the lowest level on which the paths of two one-time keys go through the same node
    uint32_t common_level(uint32_t a, uint32_t b)
    {
      uint32_t level = 0;
      for (uint32_t x = a ^ b; x; x >>= 1)
        ++level;
      return level;
    }
    // how many nodes of its path somebody needs who has the other path of the same tree
    uint32_t missing_nodes(uint32_t leaf, uint32_t known_leaf)
    {
      const uint32_t level = common_level(leaf, known_leaf);
      return level ? level - 1 : 0;
    }
  }

  void known_paths::set_parameters(const lms::parameters &p)
  {
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    m_params = p;
    m_paths.clear();
  }

  void known_paths::clear()
  {
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    m_paths.clear();
  }

  size_t known_paths::size() const
  {
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    return m_paths.size();
  }

  void known_paths::note(uint64_t validator, const lms::node &root, const std::string &signature, const std::vector<lms::node> &way)
  {
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    if (!m_params.valid() || signature.size() != m_params.signature_size() || way.size() != m_params.height)
      return;
    path &p = m_paths[validator];
    const uint32_t leaf = load32(signature.data());
    // (a vote can come late)
    if (!p.way.empty() && p.root == root && leaf < p.leaf)
      return;
    p.root = root;
    p.leaf = leaf;
    p.way = way;
    p.beside.resize(m_params.height);
    memcpy(p.beside.data(), signature.data() + signature.size() - m_params.height * lms::HASH_SIZE, m_params.height * lms::HASH_SIZE);
  }

  bool known_paths::get(uint64_t validator, place &p) const
  {
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    const auto i = m_paths.find(validator);
    if (i == m_paths.end())
      return false;
    p.leaf = i->second.leaf;
    memcpy(p.tree, i->second.root.data, sizeof(p.tree));
    return true;
  }

  bool known_paths::shorten(uint64_t validator, const std::string &signature, const place *there, std::string &short_form) const
  {
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    if (!m_params.valid() || signature.size() != m_params.signature_size())
      return false;
    const char *s = signature.data();
    const size_t one_time = one_time_size(m_params);
    const char *path_start = s + NUMBER_SIZE + TYPE_SIZE + one_time + TYPE_SIZE;
    const uint32_t leaf = load32(s);
    if (leaf >= m_params.leaves() || load32(s + NUMBER_SIZE) != m_params.one_time_type() || load32(path_start - TYPE_SIZE) != m_params.tree_type())
      return false;

    uint32_t nodes = m_params.height;
    if (there && there->leaf < m_params.leaves())
    {
      const auto i = m_paths.find(validator);
      if (i != m_paths.end() && i->second.leaf == leaf && memcmp(there->tree, i->second.root.data, sizeof(there->tree)) == 0)
        nodes = missing_nodes(leaf, there->leaf);
    }
    tools::write_varint(std::back_inserter(short_form), leaf);
    // (the number of the one-time key that it builds on, from 1; 0: the path is whole)
    tools::write_varint(std::back_inserter(short_form), nodes < m_params.height ? there->leaf + UINT64_C(1) : UINT64_C(0));
    short_form.append(s + NUMBER_SIZE + TYPE_SIZE, one_time);
    short_form.append(path_start, nodes * lms::HASH_SIZE);
    return true;
  }

  known_paths::result known_paths::restore(uint64_t validator, const char *short_form, size_t size, size_t &used, std::string &signature, bool &whole) const
  {
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    used = 0;
    if (!m_params.valid())
      return result::invalid;
    const char *p = short_form, *end = short_form + size;
    uint64_t leaf = 0, builds_on = 0;
    int n = tools::read_varint(p, end, leaf);
    if (n <= 0 || leaf >= m_params.leaves())
      return result::invalid;
    n = tools::read_varint(p, end, builds_on);
    if (n <= 0 || builds_on > m_params.leaves())
      return result::invalid;
    whole = builds_on == 0;
    const uint32_t nodes = whole ? m_params.height : missing_nodes((uint32_t)leaf, (uint32_t)builds_on - 1);
    const size_t one_time = one_time_size(m_params), text = one_time + nodes * lms::HASH_SIZE;
    if ((size_t)(end - p) < text)
      return result::invalid;
    used = (p - short_form) + text;

    const path *known = NULL;
    if (!whole)
    {
      const auto i = m_paths.find(validator);
      if (i == m_paths.end() || i->second.leaf != builds_on - 1)
        return result::unusable;
      known = &i->second;
    }
    signature.clear();
    signature.reserve(m_params.signature_size());
    append32(signature, (uint32_t)leaf);
    append32(signature, m_params.one_time_type());
    signature.append(p, one_time);
    append32(signature, m_params.tree_type());
    signature.append(p + one_time, nodes * lms::HASH_SIZE);
    // where the paths part, the one is beside what the other goes through; above that they have the same nodes beside them
    const bool part = known && leaf != known->leaf;
    for (uint32_t level = nodes; level < m_params.height; ++level)
      signature.append((const char*)(part && level == nodes ? known->way[level] : known->beside[level]).data, lms::HASH_SIZE);
    return result::ok;
  }
}
