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

#include "vote_relay.h"

#include <algorithm>
#include <cstring>
#include <iterator>
#include <map>
#include <unordered_set>

#include "common/varint.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "pos/pos_state.h"
#include "serialization/binary_utils.h"

namespace cryptonote
{
  namespace
  {
    const uint64_t WAIT_NEXT = 400;               // ms: votes come a second after the start of a slot of 3
    const uint64_t ANSWER_TIME = 30 * 1000;
    const uint64_t MEMORY = 200 * 1000;           // two epochs of the main network: later no block takes a vote
    const size_t MAX_OPEN = 1024;                 // what a peer may have named that is not here (an epoch has 512 votes)
    const size_t MAX_DONE = 16 * 1024;            // of so many votes that are here, or are not wanted, this is remembered
    const size_t MAX_STORED = 16 * 1024;
    const size_t MAX_SERVED_PER_MINUTE = 4096;    // votes to one peer

    // reads the parts of a message one after the other
    class reader
    {
    public:
      explicit reader(const blobdata &data): m_p(data.data()), m_end(data.data() + data.size()) {}
      bool at_end() const { return m_p == m_end; }
      const char *position() const { return m_p; }
      size_t left() const { return m_end - m_p; }
      bool number(uint64_t &n) { return tools::read_varint(m_p, m_end, n) > 0; }
      bool bytes(void *to, size_t n)
      {
        if (left() < n)
          return false;
        memcpy(to, m_p, n);
        m_p += n;
        return true;
      }
      void skip(size_t n) { m_p += n; }
      // The validators of a group stand in their order, each as the difference to the one before.
      bool validator(bool first, uint64_t &n)
      {
        uint64_t step = 0;
        if (!number(step))
          return false;
        if (first)
          n = step;
        else if (step >= UINT64_MAX - n)
          return false;
        else
          n += step + 1;
        return true;
      }
    private:
      const char *m_p;
      const char *m_end;
    };

    void write_number(blobdata &data, uint64_t n)
    {
      tools::write_varint(std::back_inserter(data), n);
    }
    void write_validator(blobdata &data, bool first, uint64_t last, uint64_t n)
    {
      write_number(data, first ? n : n - last - 1);
    }

    bool read_vote(const blobdata &blob, pos::single_attestation &v)
    {
      return blob.size() <= P2P_POS_MESSAGE_MAX_SIZE && ::serialization::parse_binary(blob, v);
    }
    vote_relay::name name_of(const pos::single_attestation &v)
    {
      return vote_relay::name{pos::hash_object(v.data), v.attester_index};
    }

    // by their texts, and the validators in their order
    typedef std::map<crypto::hash, std::vector<uint64_t>> groups;
    groups group(const std::vector<vote_relay::name> &names)
    {
      groups g;
      for (const vote_relay::name &n: names)
        g[n.text].push_back(n.validator);
      for (auto &i: g)
      {
        std::sort(i.second.begin(), i.second.end());
        i.second.erase(std::unique(i.second.begin(), i.second.end()), i.second.end());
      }
      return g;
    }

    blobdata write_names(const std::vector<vote_relay::name> &names)
    {
      blobdata data;
      for (const auto &g: group(names))
      {
        data.append(g.first.data, sizeof(g.first.data));
        write_number(data, g.second.size());
        for (size_t i = 0; i < g.second.size(); ++i)
          write_validator(data, i == 0, i ? g.second[i - 1] : 0, g.second[i]);
      }
      return data;
    }
  }
  //------------------------------------------------------------------
  vote_relay::vote_relay(std::function<const pos::known_paths&()> paths):
    m_paths(std::move(paths)),
    m_list(list::settings{0, WAIT_NEXT, ANSWER_TIME, MEMORY, MAX_OPEN, MAX_DONE}),
    m_last_look(0)
  {
  }
  //------------------------------------------------------------------
  void vote_relay::add(const std::vector<blobdata> &votes, uint64_t now)
  {
    for (const blobdata &blob: votes)
    {
      const auto v = std::make_shared<pos::single_attestation>();
      if (!read_vote(blob, *v))
        continue;
      const name n = name_of(*v);
      const boost::unique_lock<boost::mutex> lock(m_mutex);
      m_list.done(n, now);
      if (!m_votes.emplace(n, v).second)
        continue;
      m_ages.emplace_back(now, n);
      m_new.push_back(n);
    }
  }
  //------------------------------------------------------------------
  std::vector<vote_relay::message> vote_relay::make_requests(const list::requests &requests) const
  {
    std::vector<message> messages;
    for (const auto &r: requests)
    {
      messages.push_back(message{r.first, true, blobdata()});
      blobdata &data = messages.back().data;
      for (const auto &g: group(r.second))
      {
        data.append(g.first.data, sizeof(g.first.data));
        write_number(data, g.second.size());
        for (size_t i = 0; i < g.second.size(); ++i)
        {
          write_validator(data, i == 0, i ? g.second[i - 1] : 0, g.second[i]);
          // what this node has of the path that the vote ends with
          pos::known_paths::place p;
          const bool known = m_paths().get(g.second[i], p);
          write_number(data, known ? p.leaf + UINT64_C(1) : 0);
          if (known)
            data.append((const char*)p.tree, sizeof(p.tree));
        }
      }
    }
    return messages;
  }
  //------------------------------------------------------------------
  bool vote_relay::on_names(const peer_id &from, const blobdata &data, uint64_t now, std::vector<message> &requests)
  {
    requests.clear();
    reader r(data);
    bool good = true, room = true;
    size_t total = 0;
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    while (good && !r.at_end())
    {
      name n;
      uint64_t count = 0;
      good = r.bytes(n.text.data, sizeof(n.text.data)) && r.number(count) && count > 0 && count <= MAX_VOTES_IN_MESSAGE && (total += count) <= MAX_VOTES_IN_MESSAGE;
      n.validator = 0;
      for (uint64_t i = 0; good && i < count; ++i)
      {
        good = r.validator(i == 0, n.validator);
        // (of one that names more than there can be the rest does not count)
        room = room && good && m_list.named(from, n, now);
      }
    }
    requests = make_requests(m_list.due(now));
    return good;
  }
  //------------------------------------------------------------------
  bool vote_relay::on_request(const peer_id &from, const blobdata &data, uint64_t now, blobdata &answer)
  {
    answer.clear();
    reader r(data);
    size_t total = 0;
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    served &s = m_served.emplace(from, served{now, 0}).first->second;
    if (now >= s.since + 60 * 1000)
      s = served{now, 0};
    while (!r.at_end())
    {
      name n;
      uint64_t count = 0;
      if (!r.bytes(n.text.data, sizeof(n.text.data)) || !r.number(count) || count == 0 || count > MAX_VOTES_IN_MESSAGE || (total += count) > MAX_VOTES_IN_MESSAGE)
        return false;
      n.validator = 0;
      blobdata votes;
      uint64_t found = 0, last = 0;
      std::shared_ptr<const pos::single_attestation> one;
      for (uint64_t i = 0; i < count; ++i)
      {
        uint64_t leaf = 0;
        pos::known_paths::place p;
        if (!r.validator(i == 0, n.validator) || !r.number(leaf) || leaf > (UINT64_C(1) << pos::lms::MAX_HEIGHT) || (leaf > 0 && !r.bytes(p.tree, sizeof(p.tree))))
          return false;
        const auto v = m_votes.find(n);
        if (v == m_votes.end() || s.votes >= MAX_SERVED_PER_MINUTE)
          continue;
        p.leaf = leaf ? (uint32_t)(leaf - 1) : 0;
        blobdata short_form;
        if (!m_paths().shorten(n.validator, v->second->signature.data, leaf ? &p : NULL, short_form))
          continue;
        write_validator(votes, found == 0, last, n.validator);
        votes += short_form;
        last = n.validator;
        one = v->second;
        ++found;
        ++s.votes;
      }
      if (!found)
        continue;
      blobdata text;
      if (!::serialization::dump_binary(const_cast<pos::attestation_data&>(one->data), text))
        continue;
      write_number(answer, text.size());
      answer += text;
      write_number(answer, found);
      answer += votes;
    }
    return true;
  }
  //------------------------------------------------------------------
  bool vote_relay::on_votes(const peer_id &from, const blobdata &data, uint64_t now, std::vector<vote> &votes)
  {
    votes.clear();
    reader r(data);
    size_t total = 0;
    while (!r.at_end())
    {
      uint64_t size = 0, count = 0;
      if (!r.number(size) || size > r.left())
        return false;
      pos::single_attestation v;
      if (!::serialization::parse_binary(blobdata(r.position(), size), v.data))
        return false;
      r.skip(size);
      if (!r.number(count) || count == 0 || count > MAX_VOTES_IN_MESSAGE || (total += count) > MAX_VOTES_IN_MESSAGE)
        return false;
      const crypto::hash text = pos::hash_object(v.data);
      v.attester_index = 0;
      for (uint64_t i = 0; i < count; ++i)
      {
        if (!r.validator(i == 0, v.attester_index))
          return false;
        size_t used = 0;
        vote one{name{text, v.attester_index}, blobdata(), false};
        const pos::known_paths::result restored = m_paths().restore(v.attester_index, r.position(), r.left(), used, v.signature.data, one.whole);
        if (restored == pos::known_paths::result::invalid)
          return false;
        r.skip(used);
        const boost::unique_lock<boost::mutex> lock(m_mutex);
        m_list.came_from(from, one.what, now);
        if (restored == pos::known_paths::result::unusable)
          m_list.useless(from, one.what, now);
        // (it may have come from somebody else meanwhile)
        else if (!m_list.is_done(one.what) && ::serialization::dump_binary(v, one.blob))
          votes.push_back(std::move(one));
      }
    }
    return true;
  }
  //------------------------------------------------------------------
  bool vote_relay::on_whole_votes(const peer_id &from, const std::vector<blobdata> &blobs, uint64_t now, std::vector<vote> &votes)
  {
    votes.clear();
    for (const blobdata &blob: blobs)
    {
      pos::single_attestation v;
      if (!read_vote(blob, v))
        return false;
      vote one{name_of(v), blob, true};
      const boost::unique_lock<boost::mutex> lock(m_mutex);
      m_list.came_from(from, one.what, now);
      if (!m_list.is_done(one.what))
        votes.push_back(std::move(one));
    }
    return true;
  }
  //------------------------------------------------------------------
  void vote_relay::on_judged(const peer_id &from, const vote &v, bool good, uint64_t now)
  {
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    if (good)
      m_list.done(v.what, now);
    else
      m_list.useless(from, v.what, now);
  }
  //------------------------------------------------------------------
  std::vector<vote_relay::message> vote_relay::tick(const std::vector<connection> &connections, uint64_t now, std::vector<peer_id> &useless)
  {
    useless.clear();
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    // (another thread's time may be a moment ahead of this one's)
    if (now >= m_last_look + 1000)
    {
      m_last_look = now;
      std::unordered_set<peer_id, boost::hash<peer_id>> there;
      for (const connection &c: connections)
      {
        there.insert(c.id);
        if (m_list.is_useless(c.id))
          useless.push_back(c.id);
      }
      for (const peer_id &p: m_list.peers())
        if (!there.count(p))
          m_list.forget_peer(p, now);
      for (auto s = m_served.begin(); s != m_served.end(); )
        s = there.count(s->first) ? std::next(s) : m_served.erase(s);
      while (!m_ages.empty() && (now >= m_ages.front().first + MEMORY || m_ages.size() > MAX_STORED))
      {
        m_votes.erase(m_ages.front().second);
        m_ages.pop_front();
      }
    }

    std::vector<message> messages = make_requests(m_list.due(now));
    if (m_new.empty())
      return messages;
    for (const connection &c: connections)
    {
      if (!c.takes_names)
        continue;
      std::vector<name> names;
      for (const name &n: m_new)
        if (!m_list.has(c.id, n))
          names.push_back(n);
      for (size_t i = 0; i < names.size(); i += MAX_VOTES_IN_MESSAGE)
        messages.push_back(message{c.id, false, write_names(std::vector<name>(names.begin() + i, names.begin() + std::min(names.size(), i + MAX_VOTES_IN_MESSAGE)))});
    }
    m_new.clear();
    return messages;
  }
  //------------------------------------------------------------------
  size_t vote_relay::stored() const
  {
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    return m_votes.size();
  }
  //------------------------------------------------------------------
  size_t vote_relay::wanted() const
  {
    const boost::unique_lock<boost::mutex> lock(m_mutex);
    return m_list.wanted_count();
  }
}
