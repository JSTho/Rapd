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

#include "pos_tax.h"

#include <algorithm>
#include <limits>

namespace pos
{
  namespace
  {
    // floor(a * b / 2^128): the product of two fixed-point numbers with 128 bits after the point, rounded down
    tax_factor mul_high(tax_factor a, tax_factor b)
    {
      const uint64_t a1 = (uint64_t)(a >> 64), a0 = (uint64_t)a, b1 = (uint64_t)(b >> 64), b0 = (uint64_t)b;
      const tax_factor p00 = (tax_factor)a0 * b0, p01 = (tax_factor)a0 * b1, p10 = (tax_factor)a1 * b0, p11 = (tax_factor)a1 * b1;
      // a b = p11 2^128 + (p01 + p10) 2^64 + p00; the low half of p00 cannot carry into the high half of the product
      const tax_factor mid = (p00 >> 64) + (uint64_t)p01 + (uint64_t)p10;
      return p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    }
  }

  tax_factor tax_factor_after(uint64_t age_seconds, uint64_t rate_per_trillion)
  {
    if (rate_per_trillion == 0 || age_seconds == 0)
      return TAX_FACTOR_ONE;
    if (rate_per_trillion >= TAX_RATE_DENOMINATOR)
      return 0;
    // b = floor((10^12 - rate) 2^128 / 10^12), in two steps of 64 bits (10^12 is below 2^40)
    const tax_factor keep = TAX_RATE_DENOMINATOR - rate_per_trillion;
    const tax_factor high = (keep << 64) / TAX_RATE_DENOMINATOR, rest = (keep << 64) % TAX_RATE_DENOMINATOR;
    tax_factor base = (high << 64) | ((rest << 64) / TAX_RATE_DENOMINATOR);
    // (1 is 2^128 here, one more than the type holds: until the first product the result is 1)
    bool one = true;
    tax_factor result = 0;
    for (;;)
    {
      if (age_seconds & 1)
      {
        result = one ? base : mul_high(result, base);
        one = false;
      }
      age_seconds >>= 1;
      if (age_seconds == 0 || (!one && result == 0))
        break;
      base = mul_high(base, base);
    }
    return one ? TAX_FACTOR_ONE : result >> 64;
  }

  bool tax_creation_slot(uint64_t height, uint64_t anchor_height, uint64_t block_timestamp, uint64_t genesis_time, uint64_t seconds_per_slot, uint64_t &slot)
  {
    if (height <= anchor_height)
    {
      slot = 0;
      return true;
    }
    if (seconds_per_slot == 0 || block_timestamp <= genesis_time || (block_timestamp - genesis_time) % seconds_per_slot != 0)
      return false;
    slot = (block_timestamp - genesis_time) / seconds_per_slot;
    return true;
  }

  uint64_t claim_needed(uint64_t weight, uint64_t cumulative, uint64_t free_weight, uint64_t step_weight)
  {
    if (cumulative <= free_weight || step_weight == 0)
      return 0;
    const uint64_t steps = (cumulative - free_weight - 1) / step_weight;
    // weight * 2^steps / 1024, rounded up; more than any claim (2^63) if it does not fit 64 bits
    if (steps >= 64)
      return std::numeric_limits<uint64_t>::max();
    const unsigned __int128 need = (((unsigned __int128)weight << steps) + 1023) / 1024;
    return need > std::numeric_limits<uint64_t>::max() ? std::numeric_limits<uint64_t>::max() : (uint64_t)need;
  }

  bool claim_fits(uint64_t claim_amount, uint64_t weight, uint64_t cumulative, uint64_t free_weight, uint64_t step_weight)
  {
    const uint64_t need = claim_needed(weight, cumulative, free_weight, step_weight);
    return need != std::numeric_limits<uint64_t>::max() && claim_amount >= need;
  }

  uint64_t next_free_weight(uint64_t free_weight, uint64_t txs_weight, uint64_t least, uint64_t most, uint64_t rise_blocks, uint64_t fall_blocks)
  {
    // (128 bits: no weight and no free part, whatever somebody has put into a block, can make it overflow)
    const unsigned __int128 now = free_weight, held = (unsigned __int128)txs_weight * FREE_WEIGHT_UNITS;
    const unsigned __int128 low = (unsigned __int128)least * FREE_WEIGHT_UNITS, high = std::max((unsigned __int128)most * FREE_WEIGHT_UNITS, low);
    unsigned __int128 next = now;
    if (held > now)
      next += (held - now) / std::max<uint64_t>(rise_blocks, 1);
    if (now > low)
      next -= (now - low + std::max<uint64_t>(fall_blocks, 1) - 1) / std::max<uint64_t>(fall_blocks, 1);
    return (uint64_t)std::min<unsigned __int128>(std::min(std::max(next, low), high), std::numeric_limits<uint64_t>::max());
  }

  std::vector<bool> claim_block_taken(const std::vector<claim_candidate> &candidates, uint64_t free_weight, uint64_t step_weight, uint64_t max_weight)
  {
    // the ones taken, from the last of the block to the first: a new one goes to the end of this list
    std::vector<size_t> taken;
    std::vector<bool> result(candidates.size(), false);
    uint64_t total = 0;
    for (size_t i = 0; i < candidates.size(); ++i)
    {
      const claim_candidate &c = candidates[i];
      if (c.weight == 0 || c.weight > max_weight || total > max_weight - c.weight)
        continue;
      // first in the block: it ends at its own weight, and everyone taken so far moves back by it
      uint64_t cumulative = c.weight;
      bool fits = claim_fits(c.claim, c.weight, cumulative, free_weight, step_weight);
      for (size_t k = taken.size(); fits && k > 0; --k)
      {
        const claim_candidate &t = candidates[taken[k - 1]];
        cumulative += t.weight;
        fits = claim_fits(t.claim, t.weight, cumulative, free_weight, step_weight);
      }
      if (!fits)
        continue;
      taken.push_back(i);
      result[i] = true;
      total += c.weight;
    }
    return result;
  }

  std::vector<size_t> claim_block_order(const std::vector<claim_candidate> &candidates, uint64_t free_weight, uint64_t step_weight, uint64_t max_weight)
  {
    const std::vector<bool> taken = claim_block_taken(candidates, free_weight, step_weight, max_weight);
    std::vector<size_t> order;
    for (size_t i = candidates.size(); i > 0; --i)
      if (taken[i - 1])
        order.push_back(i - 1);
    return order;
  }

  uint8_t claim_advice(std::vector<claim_candidate> candidates, uint64_t weight, uint64_t free_weight, uint64_t step_weight, uint64_t max_weight)
  {
    if (weight == 0 || weight > max_weight)
      return 255;
    // by claim per byte, the most first (a stable sort: of equal ones the pool's first stays first)
    std::stable_sort(candidates.begin(), candidates.end(), [](const claim_candidate &a, const claim_candidate &b) {
      return (unsigned __int128)a.claim * b.weight > (unsigned __int128)b.claim * a.weight;
    });
    const std::vector<bool> taken = claim_block_taken(candidates, free_weight, step_weight, max_weight);
    // Whether a claim gets it in: the candidates with as much claim per byte or more come before it in the pool, and
    // what they leave is the same as without it; it goes first in the block, before those of them that are taken.
    // (The more it claims, the fewer come before it: the answer is the same for every claim from the least one up.)
    const auto gets_in = [&](uint8_t k) {
      const uint64_t claim = k == 0 ? 0 : (uint64_t)1 << (k - 1);
      size_t ahead = 0;
      while (ahead < candidates.size() && (unsigned __int128)candidates[ahead].claim * weight >= (unsigned __int128)claim * candidates[ahead].weight)
        ++ahead;
      uint64_t total = 0;
      for (size_t i = 0; i < ahead; ++i)
        if (taken[i])
          total += candidates[i].weight;
      if (total > max_weight - weight)
        return false;
      uint64_t cumulative = weight;
      if (!claim_fits(claim, weight, cumulative, free_weight, step_weight))
        return false;
      for (size_t i = ahead; i > 0; --i)
      {
        if (!taken[i - 1])
          continue;
        cumulative += candidates[i - 1].weight;
        if (!claim_fits(candidates[i - 1].claim, candidates[i - 1].weight, cumulative, free_weight, step_weight))
          return false;
      }
      return true;
    };
    if (!gets_in(64))
      return 255;
    uint8_t low = 0, high = 64; // gets_in(high)
    if (gets_in(0))
      return 0;
    while (high - low > 1)
    {
      const uint8_t mid = (low + high) / 2;
      if (gets_in(mid))
        high = mid;
      else
        low = mid;
    }
    return high;
  }
}
