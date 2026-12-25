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

// The network tax of the proof of stake era: every output loses a share of its amount each second,
// compounded, from the slot its block was made in (from slot 0 for outputs of the blocks before proof
// of stake), unless the output is one of the mother wallet's. A transaction pays what its inputs lost to
// the mother wallet in its last output; the ring signature type rct::RCTTypeTax proves that it does.

#pragma once

#include <cstdint>

namespace pos
{
  // A share of an amount, a fixed-point number with 64 bits after the point: TAX_FACTOR_ONE is all of it.
  typedef unsigned __int128 tax_factor;
  const tax_factor TAX_FACTOR_ONE = (tax_factor)1 << 64;

  // rates are given in millionths of a millionth
  const uint64_t TAX_RATE_DENOMINATOR = UINT64_C(1000000000000);

  // The share of an amount that is left after age_seconds seconds of a tax of rate_per_trillion / 10^12 each second:
  // (1 - rate)^age, in the fixed-point form. It is worked out by squaring with 128 bits after the point, from
  // b = floor((10^12 - rate) * 2^128 / 10^12), every product rounded down, and the result rounded down to 64 bits
  // after the point, so that every node gets the same number: floor((1 - rate)^age * 2^64), or one less in the rare
  // case that this lies within 2^-37 above a whole number (the rounding of the products costs less than 2^27 units
  // of 2^-128 at the rate of mainnet, for ages up to 2^40 s). TAX_FACTOR_ONE for an age of 0 or a rate of 0.
  tax_factor tax_factor_after(uint64_t age_seconds, uint64_t rate_per_trillion);

  // The slot that an output's age counts from: 0 for an output of a block at or below the anchor height (the last
  // block before proof of stake), else the slot of its block, which starts at genesis_time + slot * seconds_per_slot.
  // Returns false for a block time that is no slot start after genesis_time.
  bool tax_creation_slot(uint64_t height, uint64_t anchor_height, uint64_t block_timestamp, uint64_t genesis_time, uint64_t seconds_per_slot, uint64_t &slot);
}
