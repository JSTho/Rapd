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
#include <vector>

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

  // The coin-age rule of a proof of stake block. The block's transactions are counted in their order; the one whose
  // weight brings the sum of their weights to `cumulative` needs a claim (rct::tax_claim_amount, a lower bound of its
  // tax that its signature proves) of
  //   0                                                  while cumulative <= free_weight,
  //   weight * 2^floor((cumulative - free_weight - 1) / step_weight) / 1024, rounded up, after that:
  // a unit per 1024 bytes, doubled every step_weight bytes. In quiet times nobody needs a claim; when blocks fill, the
  // coins that rested longest, and so have the most tax, get in first, and a sender gets in at a rate that their
  // holdings set. (No state: every node gets the same answer from the block alone.)
  uint64_t claim_needed(uint64_t weight, uint64_t cumulative, uint64_t free_weight, uint64_t step_weight);
  // false if no claim can be enough (a block that heavy cannot be made)
  bool claim_fits(uint64_t claim_amount, uint64_t weight, uint64_t cumulative, uint64_t free_weight, uint64_t step_weight);

  // The free part of the blocks follows what they hold. A block whose transactions weigh txs_weight bytes together, with the
  // free part `free_weight`, leaves the next one the free part
  //   free_weight + (txs_weight - free_weight) / rise_blocks      if it holds more than its free part,
  //               - (free_weight - least) / fall_blocks           in any case,
  // between `least` and `most` bytes (the first share rounded down, the second one up). So it comes near the weight that
  // blocks have for days, and a flood of hours hardly moves it. Only a transaction with a claim can be past the free part: a
  // flood without coin age neither raises it nor holds it up. Where it settles, blocks go past it by a fixed share of what it
  // has above the least: rise_blocks / fall_blocks.
  // Free parts are counted in millionths of a byte here, as in the blocks' headers: one block moves it by less than a byte.
  const uint64_t FREE_WEIGHT_UNITS = 1000000; // to a byte
  uint64_t next_free_weight(uint64_t free_weight, uint64_t txs_weight, uint64_t least, uint64_t most, uint64_t rise_blocks, uint64_t fall_blocks);

  // A transaction that a block can take: its weight and its claim (rct::tax_claim_amount).
  struct claim_candidate
  {
    uint64_t weight;
    uint64_t claim;
  };
  // Which of the candidates a block takes, and in which order, by the coin-age rule. The candidates come in the order of
  // the pool: the most claim per byte first. Each one is put before those taken so far (in a block the least claim per
  // byte comes first, where the rule asks for the least) and taken if then every one of them meets the rule; the block's
  // transactions weigh at most max_weight. Returns the indices of the candidates taken, in the block's order.
  std::vector<size_t> claim_block_order(const std::vector<claim_candidate> &candidates, uint64_t free_weight, uint64_t step_weight, uint64_t max_weight);
  // the same choice: for every candidate whether it is taken (in a block those taken come last to first)
  std::vector<bool> claim_block_taken(const std::vector<claim_candidate> &candidates, uint64_t free_weight, uint64_t step_weight, uint64_t max_weight);

  // The least claim byte (rct::tax_claim_amount) with which a transaction of `weight` bytes is taken into a block made of
  // the candidates and it: it comes after the candidates with as much claim per byte or more, as the pool has it.
  // 0 when a block has room for it without a claim; 255 when no claim gets it in.
  uint8_t claim_advice(std::vector<claim_candidate> candidates, uint64_t weight, uint64_t free_weight, uint64_t step_weight, uint64_t max_weight);
}
