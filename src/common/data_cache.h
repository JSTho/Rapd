// Copyright (c) 2022, The Monero Project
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

#include <cstddef>
#include <mutex>
#include <unordered_set>
#include <vector>

namespace tools
{
  /*! The values that were added last, at most `max_size` of them (the oldest makes room for a new one).
      Several threads can use it at the same time. After Monero's class of this name. */
  template<typename T>
  class data_cache
  {
  public:
    explicit data_cache(std::size_t max_size): m_max_size(max_size), m_next(0) {}

    void add(const T &value)
    {
      const std::lock_guard<std::mutex> lock(m_mutex);
      if (m_max_size == 0 || !m_values.insert(value).second)
        return;
      if (m_order.size() < m_max_size)
      {
        m_order.push_back(value);
        return;
      }
      m_values.erase(m_order[m_next]);
      m_order[m_next] = value;
      m_next = (m_next + 1) % m_max_size;
    }

    bool has(const T &value) const
    {
      const std::lock_guard<std::mutex> lock(m_mutex);
      return m_values.find(value) != m_values.end();
    }

    std::size_t size() const
    {
      const std::lock_guard<std::mutex> lock(m_mutex);
      return m_values.size();
    }

  private:
    const std::size_t m_max_size;
    mutable std::mutex m_mutex;
    std::unordered_set<T> m_values;
    std::vector<T> m_order;   // the same values; once it is full, m_next is the oldest
    std::size_t m_next;
  };
}
