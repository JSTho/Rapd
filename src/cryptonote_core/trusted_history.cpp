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

#include "trusted_history.h"
#include "cryptonote_basic/cryptonote_format_utils.h"

namespace cryptonote
{
  trusted_history::trusted_history()
  {
    trust(crypto::null_hash);
  }

  void trusted_history::trust(const crypto::hash &id)
  {
    m_trusted = id;
    m_on_chain = false;
    forget_proof();
  }

  void trusted_history::forget_proof()
  {
    m_proven = false;
    m_anchor_height = m_named_height = 0;
    if (!m_on_chain)
      m_last_height = 0;
    m_groups.clear();
    m_group = crypto::null_hash;
    m_last_ids.clear();
    m_ids.clear();
  }

  void trusted_history::found_on_chain(uint64_t height)
  {
    m_on_chain = true;
    m_last_height = height;
  }

  bool trusted_history::take(const history_proof &p, const uint64_t *known_anchor_height, const crypto::hash &known_anchor, size_t max_blocks, std::string &err)
  {
    if (!wanted())
    {
      err = "no proof is needed";
      return false;
    }
    if (p.blocks.empty() || p.blocks.size() > max_blocks)
    {
      err = "it has " + std::to_string(p.blocks.size()) + " blocks";
      return false;
    }
    // from the trusted block down, each block names the one before it
    crypto::hash next = m_trusted;
    std::map<uint64_t, crypto::hash> ids;
    uint64_t last_height = 0, anchor_height = 0;
    for (size_t i = 0; i < p.blocks.size(); ++i)
    {
      block b;

      if (!parse_and_validate_block_from_blob(p.blocks[i], b) || get_block_hash(b) != next || b.major_version < HF_VERSION_ETH_POS)
      {
        err = i ? "a block is not the one before the next" : "its first block is not the trusted one";
        return false;
      }
      if (b.miner_tx.vin.size() != 1 || b.miner_tx.vin[0].type() != typeid(txin_gen))
      {
        err = "a block has no height";
        return false;
      }
      const uint64_t height = boost::get<txin_gen>(b.miner_tx.vin[0]).height;
      if (i == 0)
        last_height = height;
      if (height == 0 || height + i != last_height)
      {
        err = "a block has the wrong height";
        return false;
      }
      ids[height] = next;
      next = b.prev_id;
      const bool lowest = i + 1 == p.blocks.size();
      if (!lowest && b.pos_history.empty())
        continue;
      if (!lowest)
      {
        err = "it goes on below the first block of an epoch";
        return false;
      }
      if (b.pos_history.empty())
      {
        // (nothing is before it but the block that proof of stake started from)
        anchor_height = height - 1;
        if ((known_anchor != crypto::null_hash && next != known_anchor) || p.count != 0 || !p.groups.empty() || p.group != crypto::null_hash)
        {
          err = "its last block does not name the blocks before it";
          return false;
        }
        break;
      }
      if (p.count == 0 || p.count > height)
      {
        err = "it names " + std::to_string(p.count) + " blocks before the one at height " + std::to_string(height);
        return false;
      }
      anchor_height = height - p.count;
      pos::block_history h;
      h.count = p.count;
      for (const crypto::hash &g: p.groups)
        h.groups = pos::block_history::add(h.groups, g);
      h.group = p.group;
      if (p.groups.size() != p.count / pos::HISTORY_GROUP_BLOCKS || (p.group == crypto::null_hash) != (p.count % pos::HISTORY_GROUP_BLOCKS == 0) || h.root() != b.pos_history[0])
      {
        err = "its groups are not those that the chain of the trusted block has";
        return false;
      }
    }
    if (known_anchor_height && *known_anchor_height != anchor_height)
    {
      err = "proof of stake starts from block " + std::to_string(anchor_height) + " in it, and from block " + std::to_string(*known_anchor_height) + " here";
      return false;
    }
    m_proven = true;
    m_anchor_height = anchor_height;
    m_last_height = last_height;
    m_named_height = ids.begin()->first;
    m_groups = p.groups;
    m_group = p.group;
    m_last_ids = std::move(ids);
    m_ids.clear();
    return true;
  }

  size_t trusted_history::settle(uint64_t first, const std::vector<crypto::hash> &ids, const std::function<bool(uint64_t, crypto::hash&)> &own_id, bool &other_chain)
  {
    other_chain = false;
    if (!m_proven || ids.empty())
      return ids.size();
    const uint64_t end = first + ids.size();
    const auto id_at = [&](uint64_t height, crypto::hash &id)
    {
      if (height >= first)
      {
        id = ids[height - first];
        return true;
      }
      const auto it = m_ids.find(height);
      if (it == m_ids.end())
        return own_id(height, id);
      id = it->second;
      return true;
    };
    // the groups: the first id in them is that of the block that proof of stake started from
    const uint64_t n_groups = m_groups.size() + (m_group != crypto::null_hash ? 1 : 0);
    for (uint64_t g = first <= m_anchor_height ? 0 : (first - m_anchor_height) / pos::HISTORY_GROUP_BLOCKS; g < n_groups; ++g)
    {
      const uint64_t from = m_anchor_height + g * pos::HISTORY_GROUP_BLOCKS;
      const uint64_t to = g < m_groups.size() ? from + pos::HISTORY_GROUP_BLOCKS : m_named_height;
      if (from >= end)
        return ids.size();
      // (the block that proof of stake started from is one of those before it)
      const uint64_t settled_to = std::max(from, m_anchor_height + 1);
      const size_t before = settled_to > first ? std::min<uint64_t>(settled_to - first, ids.size()) : 0;
      if (to > end)
        return before;
      crypto::hash sum = crypto::null_hash;
      for (uint64_t height = from; height < to; ++height)
      {
        crypto::hash id;
        if (!id_at(height, id))
          return before;
        sum = pos::block_history::add(sum, id);
      }
      if (sum != (g < m_groups.size() ? m_groups[g] : m_group))
      {
        other_chain = true;
        return before;
      }
      for (uint64_t height = std::max(settled_to, first); height < to; ++height)
        m_ids[height] = ids[height - first];
    }
    for (const auto &named: m_last_ids)
    {
      if (named.first < first || named.first >= end)
        continue;
      if (ids[named.first - first] != named.second)
      {
        other_chain = true;
        return named.first - first;
      }
    }
    return ids.size();
  }

  bool trusted_history::vouches_for(uint64_t height, const crypto::hash &id) const
  {
    if (!m_proven)
      return false;
    for (const auto *ids: {&m_last_ids, &m_ids})
    {
      const auto it = ids->find(height);
      if (it != ids->end())
        return it->second == id;
    }
    return false;
  }

  void trusted_history::forget_below(uint64_t height)
  {
    m_ids.erase(m_ids.begin(), m_ids.lower_bound(height));
  }
}
