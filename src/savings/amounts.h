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

#include <string>
#include <cstdint>

// Amounts of the two coins, and of the swap program.
//
// Monero counts in piconero: 12 decimals. Rapd has 6 decimals. Haveno gives the Rapd side of a trade as a
// decimal text with up to 8 decimals, which Rapd cannot always pay to the last digit.
namespace savings
{
  const unsigned int MONERO_DECIMALS = 12;
  const uint64_t MONERO_COIN = 1000000000000ull;

  // "1.5" -> 1500000000000. False on anything but a plain decimal number that fits (no sign, no exponent,
  // at most 12 decimals).
  bool parse_monero_amount(const std::string &text, uint64_t &piconero);
  // 1500000000000 -> "1.500000000000"
  std::string print_monero_amount(uint64_t piconero);

  // A decimal text with any number of decimals to the smallest units of a coin with `decimals` decimals, rounded
  // down or up. False if it is no plain decimal number or does not fit.
  bool decimal_to_units(const std::string &text, unsigned int decimals, bool round_up, uint64_t &units);
  // units of a coin with `decimals` decimals as a decimal text without needless zeros ("1.5", "20")
  std::string units_to_decimal(uint64_t units, unsigned int decimals);

  // A part of an amount, as Haveno's percentages give it (0.15 for 15%): rounded up, and to nine decimals of the
  // fraction first, so that 0.005 is five thousandths and not the binary number next to it. UINT64_MAX if it
  // does not fit; 0 for a fraction that is not above 0.
  uint64_t part_of_amount(uint64_t amount, double fraction);

  // The price of a trade is Rapd per 1 Monero, as a decimal text. What `piconero` cost at that price, in the
  // smallest units of Rapd (`rapd_decimals` decimals), rounded up or down. False if it does not fit.
  bool rapd_for_monero(uint64_t piconero, const std::string &price, unsigned int rapd_decimals, bool round_up, uint64_t &rapd_units);
}
