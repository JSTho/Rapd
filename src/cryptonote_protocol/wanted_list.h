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

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <unordered_map>
#include <utility>
#include <vector>

// Votes, new blocks and payments go through the network by their names first: a node tells its peers
// what it has, and a peer asks for what it does not have. So each of these comes in full once, and not
// from every connected node.

namespace cryptonote
{
  // What peers have named and is not here, and who has named it: whom to ask for what, and when to ask
  // somebody else because it has not come. It also remembers for a while what is here, or is not wanted, so
  // that nobody is asked for it when others name it later.
  //
  // Nothing of it waits or sends. The times are milliseconds of any clock that does not go back, and the
  // caller sees to it that only one thread uses it at a time.
  template<class t_id, class t_peer, class t_id_hash = std::hash<t_id>, class t_peer_hash = std::hash<t_peer>>
  class wanted_list
  {
  public:
    struct settings
    {
      uint64_t wait_first;      // between its first name and the first request: it may come unasked
      uint64_t wait_next;       // after a request, before the next peer is asked as well
      uint64_t answer_time;     // what has not come this long after a request is missed
      uint64_t memory;          // how long something is remembered after it has come, or was named first
      size_t max_open;          // how many things that are not here a peer may have named
      size_t max_done;          // of how many things that are here, or are not wanted, that is remembered
    };
    // peers with what to ask each of them for
    typedef std::vector<std::pair<t_peer, std::vector<t_id>>> requests;

    explicit wanted_list(const settings &s): m_settings(s) {}
    wanted_list(const wanted_list&) = delete;
    wanted_list& operator=(const wanted_list&) = delete;

    // Nothing is known of it: no peer has named it lately, and it has not come.
    bool is_new(const t_id &id) const { return m_things.find(id) == m_things.end(); }
    bool is_wanted(const t_id &id) const
    {
      const auto t = m_things.find(id);
      return t != m_things.end() && !t->second.done;
    }
    bool is_done(const t_id &id) const
    {
      const auto t = m_things.find(id);
      return t != m_things.end() && t->second.done;
    }
    // Whether the peer has named it or has sent it.
    bool has(const t_peer &peer, const t_id &id) const
    {
      const auto t = m_things.find(id);
      return t != m_things.end() && std::find(t->second.peers.begin(), t->second.peers.end(), peer) != t->second.peers.end();
    }

    std::vector<t_peer> who_has(const t_id &id) const
    {
      const auto t = m_things.find(id);
      return t == m_things.end() ? std::vector<t_peer>() : t->second.peers;
    }

    // The peer has it. False if it has named too many things that are not here: this one is not noted.
    bool named(const t_peer &peer, const t_id &id, uint64_t now)
    {
      auto t = m_things.find(id);
      if (t == m_things.end() || !t->second.done)
      {
        if (t != m_things.end() && has(peer, id))
          return true;
        peer_record &p = m_peers[peer];
        if (p.named >= m_settings.max_open)
          return false;
        ++p.named;
      }
      if (t == m_things.end())
      {
        t = m_things.emplace(id, thing()).first;
        set_due(t, now + m_settings.wait_first);
        set_end(t, now + m_settings.memory);
      }
      else if (t->second.done)
      {
        note_peer(t->second, peer);
        return true;
      }
      // everybody who had named it before has been asked
      else if (!t->second.due_set)
        set_due(t, std::max(now, t->second.asked_last + m_settings.wait_next));
      t->second.peers.push_back(peer);
      return true;
    }

    // The peer has sent it, asked or not: true if it was asked. Whether it is any good is another question: done(),
    // useless() or ask_rest() follows.
    bool came_from(const t_peer &peer, const t_id &id, uint64_t now)
    {
      peer_record &p = m_peers[peer];
      const bool was_asked = p.open.erase(id) > 0;
      if (was_asked)
        ++p.sent;
      auto t = m_things.find(id);
      if (t == m_things.end())
      {
        t = m_things.emplace(id, thing()).first;
        set_end(t, now + m_settings.memory);
      }
      if (t->second.done)
      {
        note_peer(t->second, peer);
        return was_asked;
      }
      t->second.asked_last = std::max(t->second.asked_last, now);
      const auto i = std::find(t->second.peers.begin(), t->second.peers.end(), peer);
      if (i != t->second.peers.end())
      {
        if ((size_t)(i - t->second.peers.begin()) < t->second.asked)
          return was_asked;
        t->second.peers.erase(i);
      }
      else
        ++p.named;
      // (it stands with those that were asked)
      t->second.peers.insert(t->second.peers.begin(), peer);
      ++t->second.asked;
      return was_asked;
    }

    // The peer has sent it, but not all that this node needs of it. True: the peer is asked for the rest now. False: it is
    // not. Another one was asked for that a moment ago, and this one will be if that one does not send it. Or the peer was
    // asked for it several times already.
    bool ask_rest(const t_peer &peer, const t_id &id, uint64_t now)
    {
      const auto t = m_things.find(id);
      if (t == m_things.end() || t->second.done)
        return false;
      const auto i = std::find(t->second.peers.begin(), t->second.peers.end(), peer);
      const bool among_asked = i != t->second.peers.end() && (size_t)(i - t->second.peers.begin()) < t->second.asked;
      if (t->second.rest_asked && t->second.rest_peer != peer && now < t->second.rest_time + m_settings.wait_next)
      {
        if (among_asked)
        {
          std::rotate(i, i + 1, t->second.peers.end());
          --t->second.asked;
        }
        set_due(t, t->second.rest_time + m_settings.wait_next);
        return false;
      }
      peer_record &p = m_peers[peer];
      if (!t->second.rest_asked || t->second.rest_peer != peer)
        t->second.rest_count = 0;
      if (++t->second.rest_count > MAX_RESTS)
        return false;
      t->second.rest_asked = true;
      t->second.rest_peer = peer;
      t->second.rest_time = t->second.asked_last = now;
      p.open[id] = now;
      m_answers.emplace(now + m_settings.answer_time, std::make_pair(peer, id));
      clear_due(t);
      if (t->second.asked < t->second.peers.size())
        set_due(t, now + m_settings.wait_next);
      return true;
    }

    // It is here, or this node does not want it: nobody is asked for it any more. Who was asked only a moment ago does not
    // have to send it now.
    void done(const t_id &id, uint64_t now)
    {
      auto t = m_things.find(id);
      if (t == m_things.end())
        t = m_things.emplace(id, thing()).first;
      else if (!t->second.done)
      {
        for (const t_peer &peer: t->second.peers)
        {
          close(peer);
          const auto p = m_peers.find(peer);
          if (p == m_peers.end())
            continue;
          const auto o = p->second.open.find(id);
          if (o != p->second.open.end() && now < o->second + m_settings.wait_next)
            p->second.open.erase(o);
        }
      }
      clear_due(t);
      clear_end(t);
      t->second.done = true;
      set_end(t, now + m_settings.memory);
      // (a peer can send as many things as it likes that nobody has asked for)
      while (m_done_ends.size() > m_settings.max_done)
        forget(m_things.find(m_done_ends.begin()->second));
    }

    // What the peer has sent could not be used. Another one is asked for it.
    void useless(const t_peer &peer, const t_id &id, uint64_t now)
    {
      const auto p = m_peers.find(peer);
      if (p != m_peers.end())
      {
        if (p->second.sent > 0)
          --p->second.sent;
        ++p->second.missed;
      }
      const auto t = m_things.find(id);
      if (t != m_things.end() && !t->second.done && t->second.asked < t->second.peers.size())
        set_due(t, now);
    }

    // Whom to ask for what now. It counts as asked for after this.
    requests due(uint64_t now)
    {
      requests r;
      std::unordered_map<t_peer, size_t, t_peer_hash> places;
      while (!m_due.empty() && m_due.begin()->first <= now)
      {
        const auto t = m_things.find(m_due.begin()->second);
        clear_due(t);
        if (t->second.asked >= t->second.peers.size())
          continue;
        // of those that were not asked yet the one that has missed the smallest part
        const auto next = t->second.peers.begin() + t->second.asked;
        std::iter_swap(next, std::min_element(next, t->second.peers.end(), [this](const t_peer &a, const t_peer &b) { return missed_part(a) < missed_part(b); }));
        const t_peer peer = *next;
        ++t->second.asked;
        t->second.asked_last = now;
        if (t->second.asked < t->second.peers.size())
          set_due(t, now + m_settings.wait_next);
        m_peers[peer].open[t->first] = now;
        m_answers.emplace(now + m_settings.answer_time, std::make_pair(peer, t->first));
        const auto place = places.emplace(peer, r.size());
        if (place.second)
          r.emplace_back(peer, std::vector<t_id>());
        r[place.first->second].second.push_back(t->first);
      }
      clean_up(now);
      return r;
    }

    // The connection has ended. What it was asked for, others are asked for at the next due().
    void forget_peer(const t_peer &peer, uint64_t now)
    {
      const auto p = m_peers.find(peer);
      if (p == m_peers.end())
        return;
      const auto open = std::move(p->second.open);
      m_peers.erase(p);
      for (auto t = m_things.begin(); t != m_things.end(); ++t)
      {
        const auto i = std::find(t->second.peers.begin(), t->second.peers.end(), peer);
        if (i == t->second.peers.end())
          continue;
        if ((size_t)(i - t->second.peers.begin()) < t->second.asked)
          --t->second.asked;
        t->second.peers.erase(i);
        if (!t->second.done && open.count(t->first) && t->second.asked < t->second.peers.size())
          set_due(t, now);
      }
    }

    // A peer that names things and does not send most of them when it is asked.
    bool is_useless(const t_peer &peer) const
    {
      const auto p = m_peers.find(peer);
      return p != m_peers.end() && p->second.missed >= MIN_MISSED && 10 * p->second.missed > 7 * (p->second.missed + p->second.sent);
    }

    size_t size() const { return m_things.size(); }
    size_t wanted_count() const
    {
      return std::count_if(m_things.begin(), m_things.end(), [](const typename std::unordered_map<t_id, thing, t_id_hash>::value_type &t) { return !t.second.done; });
    }
    std::vector<t_peer> peers() const
    {
      std::vector<t_peer> r;
      r.reserve(m_peers.size());
      for (const auto &p: m_peers)
        r.push_back(p.first);
      return r;
    }

  private:
    static constexpr uint64_t MIN_MISSED = 32;
    static constexpr uint64_t MAX_COUNTED = 4096;
    static constexpr unsigned MAX_RESTS = 4;

    typedef std::multimap<uint64_t, t_id> times;
    struct thing
    {
      bool done = false;
      bool due_set = false, end_set = false;
      typename times::iterator due; // when the next peer is asked, in m_due, if due_set
      typename times::iterator end; // when it is forgotten, in m_ends, or in m_done_ends if it is done; if end_set
      uint64_t asked_last = 0;
      size_t asked = 0;             // so many of the peers, from the first on, were asked for it
      bool rest_asked = false;      // whether a peer was asked for the rest of it: which one, when last, and how often in a row
      t_peer rest_peer{};
      uint64_t rest_time = 0;
      unsigned rest_count = 0;
      std::vector<t_peer> peers;    // who has it
    };
    typedef std::unordered_map<t_id, thing, t_id_hash> things;

    struct peer_record
    {
      size_t named = 0;             // how many of the things that are wanted it has named
      uint64_t sent = 0, missed = 0;
      std::unordered_map<t_id, uint64_t, t_id_hash> open;   // what it was asked for and has not sent, with the time
    };

    void clear_due(typename things::iterator t)
    {
      if (t->second.due_set)
        m_due.erase(t->second.due);
      t->second.due_set = false;
    }
    void set_due(typename things::iterator t, uint64_t time)
    {
      clear_due(t);
      t->second.due = m_due.emplace(time, t->first);
      t->second.due_set = true;
    }
    void clear_end(typename things::iterator t)
    {
      if (t->second.end_set)
        (t->second.done ? m_done_ends : m_ends).erase(t->second.end);
      t->second.end_set = false;
    }
    void set_end(typename things::iterator t, uint64_t time)
    {
      clear_end(t);
      t->second.end = (t->second.done ? m_done_ends : m_ends).emplace(time, t->first);
      t->second.end_set = true;
    }
    void forget(typename things::iterator t)
    {
      clear_due(t);
      clear_end(t);
      if (!t->second.done)
        for (const t_peer &peer: t->second.peers)
          close(peer);
      m_things.erase(t);
    }
    void note_peer(thing &t, const t_peer &peer)
    {
      if (std::find(t.peers.begin(), t.peers.end(), peer) == t.peers.end())
      {
        t.peers.push_back(peer);
        m_peers[peer];        // (so that forget_peer() looks for it)
      }
    }
    void close(const t_peer &peer)
    {
      const auto p = m_peers.find(peer);
      if (p != m_peers.end() && p->second.named > 0)
        --p->second.named;
    }
    // in thousandths
    uint64_t missed_part(const t_peer &peer) const
    {
      const auto p = m_peers.find(peer);
      return p == m_peers.end() || p->second.missed == 0 ? 0 : 1000 * p->second.missed / (p->second.missed + p->second.sent);
    }
    void clean_up(uint64_t now)
    {
      for (; !m_answers.empty() && m_answers.begin()->first <= now; m_answers.erase(m_answers.begin()))
      {
        const auto p = m_peers.find(m_answers.begin()->second.first);
        if (p == m_peers.end())
          continue;
        const auto o = p->second.open.find(m_answers.begin()->second.second);
        if (o == p->second.open.end() || o->second + m_settings.answer_time != m_answers.begin()->first)
          continue;
        p->second.open.erase(o);
        ++p->second.missed;
        // (what was long ago counts less and less)
        if (p->second.missed + p->second.sent >= MAX_COUNTED)
        {
          p->second.missed /= 2;
          p->second.sent /= 2;
        }
      }
      for (times *ends: {&m_ends, &m_done_ends})
        while (!ends->empty() && ends->begin()->first <= now)
          forget(m_things.find(ends->begin()->second));
    }

    const settings m_settings;
    things m_things;
    std::unordered_map<t_peer, peer_record, t_peer_hash> m_peers;
    times m_due;
    times m_ends, m_done_ends;
    std::multimap<uint64_t, std::pair<t_peer, t_id>> m_answers;   // (it can hold times that do not count any more: peer_record::open tells)
  };
}
