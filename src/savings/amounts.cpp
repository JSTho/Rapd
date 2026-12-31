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

#include "amounts.h"

#include <cmath>
#include <boost/multiprecision/cpp_int.hpp>

namespace savings
{
  namespace
  {
    typedef boost::multiprecision::cpp_int big;

    // text = digits [. digits]: value = mantissa / 10^scale
    bool parse_decimal(const std::string &text, big &mantissa, unsigned int &scale)
    {
      if (text.empty() || text.size() > 60)
        return false;
      mantissa = 0;
      scale = 0;
      bool seen_point = false, seen_digit = false;
      for (const char c : text)
      {
        if (c == '.')
        {
          if (seen_point)
            return false;
          seen_point = true;
        }
        else if (c >= '0' && c <= '9')
        {
          mantissa = mantissa * 10 + (c - '0');
          if (seen_point)
            ++scale;
          seen_digit = true;
        }
        else
          return false;
      }
      return seen_digit;
    }

    big pow10(unsigned int n)
    {
      big r = 1;
      for (unsigned int i = 0; i < n; ++i)
        r *= 10;
      return r;
    }

    bool fits(const big &v, uint64_t &out)
    {
      if (v > big(UINT64_MAX))
        return false;
      out = v.convert_to<uint64_t>();
      return true;
    }

    // numerator / denominator, rounded
    big div_round(const big &numerator, const big &denominator, bool round_up)
    {
      big q = numerator / denominator;
      if (round_up && numerator % denominator != 0)
        ++q;
      return q;
    }
  }

  bool decimal_to_units(const std::string &text, unsigned int decimals, bool round_up, uint64_t &units)
  {
    big mantissa;
    unsigned int scale;
    if (!parse_decimal(text, mantissa, scale))
      return false;
    const big v = div_round(mantissa * pow10(decimals), pow10(scale), round_up);
    return fits(v, units);
  }

  bool parse_monero_amount(const std::string &text, uint64_t &piconero)
  {
    big mantissa;
    unsigned int scale;
    if (!parse_decimal(text, mantissa, scale) || scale > MONERO_DECIMALS)
      return false;
    return fits(mantissa * pow10(MONERO_DECIMALS - scale), piconero);
  }

  std::string print_monero_amount(uint64_t piconero)
  {
    std::string frac = std::to_string(piconero % MONERO_COIN);
    frac.insert(0, MONERO_DECIMALS - frac.size(), '0');
    return std::to_string(piconero / MONERO_COIN) + "." + frac;
  }

  std::string units_to_decimal(uint64_t units, unsigned int decimals)
  {
    std::string s = std::to_string(units);
    if (decimals == 0)
      return s;
    if (s.size() <= decimals)
      s.insert(0, decimals + 1 - s.size(), '0');
    s.insert(s.size() - decimals, ".");
    while (s.back() == '0')
      s.pop_back();
    if (s.back() == '.')
      s.pop_back();
    return s;
  }

  uint64_t part_of_amount(uint64_t amount, double fraction)
  {
    if (!(fraction > 0))
      return 0;
    if (fraction > 1000000.0)
      return UINT64_MAX;
    const big billionths = static_cast<uint64_t>(std::llround(fraction * 1e9));
    const big v = div_round(big(amount) * billionths, pow10(9), true);
    uint64_t r = 0;
    return fits(v, r) ? r : UINT64_MAX;
  }

  bool rapd_for_monero(uint64_t piconero, const std::string &price, unsigned int rapd_decimals, bool round_up, uint64_t &rapd_units)
  {
    big mantissa;
    unsigned int scale;
    if (!parse_decimal(price, mantissa, scale))
      return false;
    // piconero / 10^12 * mantissa / 10^scale * 10^rapd_decimals
    const big v = div_round(big(piconero) * mantissa * pow10(rapd_decimals), pow10(MONERO_DECIMALS + scale), round_up);
    return fits(v, rapd_units);
  }
}
