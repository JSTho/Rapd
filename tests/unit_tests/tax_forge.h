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

// What an attacker can make: signatures of the network tax (rct::RCTTypeTax) that the maker of the programs refuses to make. For
// the tests of the signature itself (tax.cpp) and of a node that gets such payments (db_errors.cpp).

#pragma once

#include <vector>
#include "crypto/crypto.h"
#include "device/device.hpp"
#include "ringct/bulletproofs_plus.h"
#include "ringct/rctOps.h"
#include "ringct/rctSigs.h"

namespace rct
{
  // the message that the ring signatures sign (rctSigs.cpp)
  key get_pre_mlsag_hash(const rctSig &rv, hw::device &hwdev);
}

namespace tax_forge
{
  using namespace rct;

  // A transaction's worth of inputs: the rings, and what the payer knows of the real members.
  struct tax_inputs
  {
    ctkeyV secrets;                 // of the real members
    ctkeyM rings;
    std::vector<unsigned int> index;
    std::vector<xmr_amount> amounts;
    std::vector<keyV> factors;      // of every member
    std::vector<tax_factor> real;   // of the real members
  };

  inline key amount_key(xmr_amount a) { return d2h(a); }

  inline key negative(xmr_amount a)
  {
    key k;
    sc_sub(k.bytes, zero().bytes, d2h(a).bytes);
    return k;
  }

  // Which commitments the range proof is made for: the ones that the signature uses, or an amount of 1 in place of
  // the remainder, or in place of the first output.
  enum class proof_over { the_signature, other_remainder, other_first_output };

  // What an attacker can make: a signature made the way genRctTax makes it, from output amounts, a remainder, a fee and a
  // claim that the attacker chooses (amounts as scalars, so also below zero), without the maker's checks. Each ring
  // signature is made with the real member's secrets, so only the rules of the network can refuse it. (For a whole transaction
  // the message is the hash of its prefix, and that has the key of the last output, which is made from the output's commitment.)
  inline rctSig forge(const tax_inputs &in, const keyV &out_values, const key &e_value, xmr_amount fee, proof_over proof = proof_over::the_signature, uint8_t claim = 0,
      const key &message = skGen(), uint64_t tax_slot = 77, const key &last_mask = skGen())
  {
    hw::device &hwdev = hw::get_device("default");
    const size_t m = in.amounts.size(), n = out_values.size();
    rctSig rv;
    rv.type = RCTTypeTax;
    rv.message = message;
    rv.txnFee = fee;
    rv.taxSlot = tax_slot;
    rv.taxClaim = claim;
    rv.mixRing = in.rings;
    rv.taxFactors = in.factors;

    // scaled amounts S_k = y_k G + p_k a_k H, of the real factors and amounts
    keyV y(m), scaled(m);
    key ysum = zero();
    for (size_t k = 0; k < m; ++k)
    {
      y[k] = skGen();
      sc_add(ysum.bytes, ysum.bytes, y[k].bytes);
      addKeys2(scaled[k], y[k], tax_factor_key(in.real[k] * in.amounts[k]), H);
      rv.p.scaledOuts.push_back(scalarmultKey(scaled[k], INV_EIGHT));
    }

    // outputs, and the remainder whose mask makes the G parts of the sum check match
    keyV out_masks(n);
    key untaxed_masks = zero(), out_mask_sum = zero();
    for (size_t j = 0; j < n; ++j)
    {
      out_masks[j] = j + 1 < n ? skGen() : last_mask;
      sc_add(out_mask_sum.bytes, out_mask_sum.bytes, out_masks[j].bytes);
      if (j + 1 < n)
        sc_add(untaxed_masks.bytes, untaxed_masks.bytes, out_masks[j].bytes);
      ctkey out;
      out.dest = pkGen();
      addKeys2(out.mask, out_masks[j], out_values[j], H);
      rv.outPk.push_back(out);
      ecdhTuple t;
      t.mask = zero();
      t.amount = out_values[j];
      hwdev.ecdhEncode(t, skGen(), true);
      rv.ecdhInfo.push_back(t);
    }
    key e_mask, E;
    sc_mulsub(e_mask.bytes, tax_factor_key(TAX_FACTOR_ONE).bytes, untaxed_masks.bytes, ysum.bytes);
    addKeys2(E, e_mask, e_value, H);
    rv.p.taxRemainder = scalarmultKey(E, INV_EIGHT);

    // the range proof: the outputs, the tax output less the claim, the remainder
    keyV values = out_values, gammas = out_masks;
    sc_sub(values[n - 1].bytes, values[n - 1].bytes, d2h(tax_claim_amount(claim)).bytes);
    values.push_back(e_value);
    gammas.push_back(e_mask);
    if (proof == proof_over::other_remainder)
    {
      values.back() = d2h(1);
      gammas.back() = skGen();
    }
    else if (proof == proof_over::other_first_output)
    {
      values[0] = d2h(1);
      gammas[0] = skGen();
    }
    rv.p.bulletproofs_plus.push_back(bulletproof_plus_PROVE(values, gammas));

    // pseudo outputs that balance the outputs and the fee on the G side; the H side balances when the amounts do
    keyV a(m);
    key asum = zero();
    for (size_t k = 0; k + 1 < m; ++k)
    {
      a[k] = skGen();
      sc_add(asum.bytes, asum.bytes, a[k].bytes);
    }
    sc_sub(a[m - 1].bytes, out_mask_sum.bytes, asum.bytes);
    for (size_t k = 0; k < m; ++k)
    {
      key C;
      addKeys2(C, a[k], d2h(in.amounts[k]), H);
      rv.p.pseudoOuts.push_back(C);
    }

    const key full_message = get_pre_mlsag_hash(rv, hwdev);
    for (size_t k = 0; k < m; ++k)
    {
      key z, w;
      sc_sub(z.bytes, in.secrets[k].mask.bytes, a[k].bytes);                    // C_l - C' = z G
      sc_mul(w.bytes, in.factors[k][in.index[k]].bytes, a[k].bytes);
      sc_sub(w.bytes, w.bytes, y[k].bytes);                                     // p_l C' - S = (p a - y) G
      rv.p.taxSigs.push_back(proveRctTaxSig(full_message, in.rings[k], in.factors[k], rv.p.pseudoOuts[k], scaled[k], in.secrets[k].dest, z, w, in.index[k]));
    }
    return rv;
  }
}
