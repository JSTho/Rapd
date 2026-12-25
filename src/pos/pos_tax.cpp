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
}
