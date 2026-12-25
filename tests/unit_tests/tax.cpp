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

// The signature of the network tax (rct::RCTTypeTax): what it proves, and what it does not let through.

#include "gtest/gtest.h"

#include <sstream>
#include "crypto/crypto.h"
#include "ringct/rctOps.h"
#include "ringct/rctSigs.h"
#include "ringct/bulletproofs.h"
#include "serialization/binary_archive.h"
#include "device/device.hpp"

using namespace rct;

namespace rct
{
  // the message that the ring signatures sign (rctSigs.cpp), for the forger below
  key get_pre_mlsag_hash(const rctSig &rv, hw::device &hwdev);
}

namespace
{
  const size_t RING = 21;

  // A transaction's worth of inputs: rings of RING members, the real one with known secrets.
  struct tax_inputs
  {
    ctkeyV secrets;                 // of the real members
    ctkeyM rings;
    std::vector<unsigned int> index;
    std::vector<xmr_amount> amounts;
    std::vector<keyV> factors;      // of every member
    std::vector<tax_factor> real;   // of the real members
  };

  tax_factor random_factor()
  {
    return (tax_factor)crypto::rand<uint64_t>();
  }

  tax_inputs make_inputs(const std::vector<xmr_amount> &amounts, const std::vector<tax_factor> &real_factors)
  {
    tax_inputs in;
    in.amounts = amounts;
    in.real = real_factors;
    for (size_t i = 0; i < amounts.size(); ++i)
    {
      ctkeyV ring(RING);
      keyV factors(RING);
      const unsigned int index = crypto::rand<unsigned int>() % RING;
      for (size_t j = 0; j < RING; ++j)
      {
        if (j == index)
        {
          ctkey sk, pk;
          std::tie(sk, pk) = ctskpkGen(amounts[i]);
          in.secrets.push_back(sk);
          ring[j] = pk;
          factors[j] = tax_factor_key(real_factors[i]);
        }
        else
        {
          ring[j] = {pkGen(), pkGen()};
          factors[j] = tax_factor_key(random_factor());
        }
      }
      in.rings.push_back(ring);
      in.factors.push_back(factors);
      in.index.push_back(index);
    }
    return in;
  }

  // Signs: the untaxed outputs are the decayed total split in two, the last is the tax.
  rctSig sign(const tax_inputs &in, std::vector<xmr_amount> &outamounts, uint64_t tax_slot = 77)
  {
    xmr_amount decayed = 0, sum = 0;
    EXPECT_TRUE(tax_decayed_total(in.amounts, in.real, decayed));
    for (xmr_amount a: in.amounts)
      sum += a;
    outamounts = {decayed / 3, decayed - decayed / 3, sum - decayed};
    keyV destinations, amount_keys, masks;
    for (size_t j = 0; j < outamounts.size(); ++j)
    {
      destinations.push_back(pkGen());
      amount_keys.push_back(skGen());
      masks.push_back(skGen());
    }
    ctkeyV outSk;
    return genRctTax(skGen(), in.secrets, destinations, in.amounts, outamounts, masks, in.rings, in.factors, tax_slot, amount_keys, in.index, outSk, hw::get_device("default"));
  }

  bool verify(const rctSig &rv)
  {
    return verRctSemanticsSimple(rv) && verRctNonSemanticsSimple(rv);
  }

  // as the network gets it: the serialized form, read back, and the range proof's commitments restored
  bool round_trip(const rctSig &in, rctSig &out)
  {
    const size_t inputs = in.mixRing.size(), outputs = in.outPk.size(), mixin = RING - 1;
    std::stringstream ss;
    binary_archive<true> ba(ss);
    rctSig copy = in;
    if (!copy.serialize_rctsig_base(ba, inputs, outputs) || !copy.p.serialize_rctsig_prunable(ba, copy.type, inputs, outputs, mixin))
      return false;
    const std::string blob = ss.str();
    binary_archive<false> ia{epee::strspan<std::uint8_t>(blob)};
    out = rctSig();
    if (!out.serialize_rctsig_base(ia, inputs, outputs) || !out.p.serialize_rctsig_prunable(ia, out.type, inputs, outputs, mixin))
      return false;
    out.message = in.message;
    out.mixRing = in.mixRing;
    out.taxFactors = in.taxFactors;
    for (size_t j = 0; j < outputs; ++j)
      out.outPk[j].dest = in.outPk[j].dest;
    for (size_t i = 0; i < inputs; ++i)
      out.p.MGs[i].II = in.p.MGs[i].II;
    out.p.bulletproofs[0].V.clear();
    for (size_t j = 0; j < outputs; ++j)
      out.p.bulletproofs[0].V.push_back(scalarmultKey(out.outPk[j].mask, INV_EIGHT));
    out.p.bulletproofs[0].V.push_back(out.p.taxRemainder);
    return true;
  }

  key amount_key(xmr_amount a) { return d2h(a); }

  key negative(xmr_amount a)
  {
    key k;
    sc_sub(k.bytes, zero().bytes, d2h(a).bytes);
    return k;
  }

  key minus_2_64(const key &a)
  {
    key k;
    sc_sub(k.bytes, a.bytes, tax_factor_key(TAX_FACTOR_ONE).bytes);
    return k;
  }

  key plus_2_64(const key &a)
  {
    key k;
    sc_add(k.bytes, a.bytes, tax_factor_key(TAX_FACTOR_ONE).bytes);
    return k;
  }

  // Which commitments the range proof is made for: the ones that the signature uses, or an amount of 1 in place of
  // the remainder, or in place of the first output.
  enum class proof_over { the_signature, other_remainder, other_first_output };

  // What an attacker can make: a signature made the way genRctTax makes it, from output amounts, a remainder and a
  // fee that the attacker chooses (amounts as scalars, so also below zero), without the maker's checks. Each ring
  // signature is made with the real member's secrets, so only the rules of the network can refuse it.
  rctSig forge(const tax_inputs &in, const keyV &out_values, const key &e_value, xmr_amount fee, proof_over proof = proof_over::the_signature)
  {
    hw::device &hwdev = hw::get_device("default");
    const size_t m = in.amounts.size(), n = out_values.size();
    rctSig rv;
    rv.type = RCTTypeTax;
    rv.message = skGen();
    rv.txnFee = fee;
    rv.taxSlot = 77;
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
      out_masks[j] = skGen();
      sc_add(out_mask_sum.bytes, out_mask_sum.bytes, out_masks[j].bytes);
      if (j + 1 < n)
        sc_add(untaxed_masks.bytes, untaxed_masks.bytes, out_masks[j].bytes);
      ctkey out;
      out.dest = pkGen();
      addKeys2(out.mask, out_masks[j], out_values[j], H);
      rv.outPk.push_back(out);
      ecdhTuple t;
      t.mask = out_masks[j];
      t.amount = out_values[j];
      hwdev.ecdhEncode(t, skGen());
      rv.ecdhInfo.push_back(t);
    }
    key e_mask, E;
    sc_mulsub(e_mask.bytes, tax_factor_key(TAX_FACTOR_ONE).bytes, untaxed_masks.bytes, ysum.bytes);
    addKeys2(E, e_mask, e_value, H);
    rv.p.taxRemainder = scalarmultKey(E, INV_EIGHT);

    keyV values = out_values, gammas = out_masks;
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
    rv.p.bulletproofs.push_back(bulletproof_PROVE(values, gammas));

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

    const key message = get_pre_mlsag_hash(rv, hwdev);
    for (size_t k = 0; k < m; ++k)
    {
      const key &Cp = rv.p.pseudoOuts[k];
      keyM M(RING, keyV(3));
      for (size_t i = 0; i < RING; ++i)
      {
        M[i][0] = in.rings[k][i].dest;
        subKeys(M[i][1], in.rings[k][i].mask, Cp);
        subKeys(M[i][2], scalarmultKey(Cp, in.factors[k][i]), scaled[k]);
      }
      keyV sk(3);
      sk[0] = in.secrets[k].dest;
      sc_sub(sk[1].bytes, in.secrets[k].mask.bytes, a[k].bytes);
      sc_mul(sk[2].bytes, in.factors[k][in.index[k]].bytes, a[k].bytes);
      sc_sub(sk[2].bytes, sk[2].bytes, y[k].bytes);                         // p a - y
      rv.p.MGs.push_back(MLSAG_Gen(message, M, sk, NULL, NULL, in.index[k], 1, hwdev));
    }
    return rv;
  }
}

TEST(tax, the_decayed_total_rounds_down_once_for_the_whole_transaction)
{
  xmr_amount total = 1;
  EXPECT_TRUE(tax_decayed_total({}, {}, total));
  EXPECT_EQ(total, 0u);
  // untaxed: everything stays
  EXPECT_TRUE(tax_decayed_total({1000, 7}, {TAX_FACTOR_ONE, TAX_FACTOR_ONE}, total));
  EXPECT_EQ(total, 1007u);
  // a factor of 0: everything goes
  EXPECT_TRUE(tax_decayed_total({1000}, {0}, total));
  EXPECT_EQ(total, 0u);
  // halves: 1.5 + 1.5 = 3, where rounding each would give 2
  const tax_factor half = TAX_FACTOR_ONE / 2;
  EXPECT_TRUE(tax_decayed_total({3, 3}, {half, half}, total));
  EXPECT_EQ(total, 3u);
  EXPECT_TRUE(tax_decayed_total({3}, {half}, total));
  EXPECT_EQ(total, 1u);
  // the largest amount
  EXPECT_TRUE(tax_decayed_total({~(xmr_amount)0}, {TAX_FACTOR_ONE}, total));
  EXPECT_EQ(total, ~(xmr_amount)0);
  // more than 64 bits, a factor above 1, mismatched sizes
  EXPECT_FALSE(tax_decayed_total({~(xmr_amount)0, 1}, {TAX_FACTOR_ONE, TAX_FACTOR_ONE}, total));
  EXPECT_FALSE(tax_decayed_total({1}, {TAX_FACTOR_ONE + 1}, total));
  EXPECT_FALSE(tax_decayed_total({1, 2}, {TAX_FACTOR_ONE}, total));
}

TEST(tax, a_signature_holds_and_its_last_output_is_the_tax)
{
  for (int round = 0; round < 3; ++round)
  {
    std::vector<xmr_amount> amounts, outamounts;
    std::vector<tax_factor> real;
    const size_t inputs = 1 + round;
    for (size_t i = 0; i < inputs; ++i)
    {
      amounts.push_back(1000000 + crypto::rand<uint32_t>());
      real.push_back(TAX_FACTOR_ONE - ((tax_factor)crypto::rand<uint32_t>() << 8));
    }
    const tax_inputs in = make_inputs(amounts, real);
    const rctSig rv = sign(in, outamounts);
    EXPECT_EQ(rv.type, RCTTypeTax);
    EXPECT_EQ(rv.txnFee, 0u);
    EXPECT_EQ(rv.taxSlot, 77u);
    EXPECT_GT(outamounts.back(), 0u);
    EXPECT_TRUE(verify(rv)) << "inputs " << inputs;

    // the receivers can read their amounts, the mother wallet the tax
    rctSig copy;
    ASSERT_TRUE(round_trip(rv, copy));
    EXPECT_TRUE(verify(copy)) << "after the round trip, inputs " << inputs;
    EXPECT_EQ(copy.taxSlot, 77u);
  }
}

TEST(tax, untaxed_inputs_give_a_tax_of_zero)
{
  std::vector<xmr_amount> outamounts;
  const tax_inputs in = make_inputs({5000, 6000}, {TAX_FACTOR_ONE, TAX_FACTOR_ONE});
  const rctSig rv = sign(in, outamounts);
  EXPECT_EQ(outamounts.back(), 0u);
  EXPECT_TRUE(verify(rv));
}

TEST(tax, the_signer_cannot_take_another_factor_than_the_real_members)
{
  std::vector<xmr_amount> outamounts;
  // the real member has a factor of a half, the signer claims it is untaxed
  tax_inputs in = make_inputs({10000}, {TAX_FACTOR_ONE / 2});
  tax_inputs claimed = in;
  claimed.real[0] = TAX_FACTOR_ONE;
  claimed.factors[0][claimed.index[0]] = tax_factor_key(TAX_FACTOR_ONE);
  rctSig rv = sign(claimed, outamounts);
  EXPECT_EQ(outamounts.back(), 0u);
  EXPECT_TRUE(verify(rv));            // with the factors that the signer named
  rv.taxFactors = in.factors;          // the network's factors
  EXPECT_TRUE(verRctSemanticsSimple(rv));
  EXPECT_FALSE(verRctNonSemanticsSimple(rv));

  // nor the factor of another member: the network's factors are fixed by the ring
  tax_inputs other = in;
  const size_t decoy = (in.index[0] + 1) % RING;
  other.real[0] = TAX_FACTOR_ONE;
  other.factors[0][decoy] = tax_factor_key(TAX_FACTOR_ONE);
  other.factors[0][other.index[0]] = tax_factor_key(TAX_FACTOR_ONE);
  rv = sign(other, outamounts);
  rv.taxFactors = in.factors;
  rv.taxFactors[0][decoy] = tax_factor_key(TAX_FACTOR_ONE);
  EXPECT_FALSE(verRctNonSemanticsSimple(rv));
}

TEST(tax, a_changed_part_does_not_hold)
{
  std::vector<xmr_amount> outamounts;
  const tax_inputs in = make_inputs({300000, 400000}, {TAX_FACTOR_ONE - 123456789, TAX_FACTOR_ONE - 987654321});
  const rctSig good = sign(in, outamounts);
  ASSERT_TRUE(verify(good));

  rctSig rv = good;
  rv.txnFee = 1;
  EXPECT_FALSE(verify(rv)) << "a fee";

  rv = good;
  rv.p.taxRemainder = scalarmultKey(rv.p.taxRemainder, d2h(2));
  rv.p.bulletproofs[0].V.back() = rv.p.taxRemainder;
  EXPECT_FALSE(verify(rv)) << "another remainder";

  rv = good;
  rv.p.taxRemainder = pkGen();
  EXPECT_FALSE(verify(rv)) << "a remainder that is not the range proof's";

  rv = good;
  addKeys(rv.p.scaledOuts[0], rv.p.scaledOuts[0], scalarmultKey(H, INV_EIGHT));
  EXPECT_FALSE(verify(rv)) << "a scaled amount";

  rv = good;
  rv.p.scaledOuts.pop_back();
  EXPECT_FALSE(verify(rv)) << "a scaled amount too few";

  rv = good;
  rv.taxSlot = 78;
  EXPECT_FALSE(verify(rv)) << "another tax slot";

  rv = good;
  rv.taxFactors[1][(in.index[1] + 3) % RING] = tax_factor_key(TAX_FACTOR_ONE / 3);
  EXPECT_FALSE(verify(rv)) << "another factor for a decoy";

  rv = good;
  rv.taxFactors[0].pop_back();
  EXPECT_FALSE(verify(rv)) << "a factor too few";

  rv = good;
  rv.taxFactors[0][0] = tax_factor_key(TAX_FACTOR_ONE + 1);
  EXPECT_FALSE(verify(rv)) << "a factor above 1";

  rv = good;
  std::swap(rv.outPk[0], rv.outPk.back());
  EXPECT_FALSE(verify(rv)) << "the tax output first";
}

TEST(tax, the_maker_refuses_amounts_that_are_not_the_tax)
{
  const tax_inputs in = make_inputs({100000}, {TAX_FACTOR_ONE / 4 * 3});
  xmr_amount decayed = 0;
  ASSERT_TRUE(tax_decayed_total(in.amounts, in.real, decayed));
  ASSERT_EQ(decayed, 75000u);
  const auto attempt = [&in](const std::vector<xmr_amount> &outamounts)
  {
    keyV destinations, amount_keys, masks;
    for (size_t j = 0; j < outamounts.size(); ++j)
    {
      destinations.push_back(pkGen());
      amount_keys.push_back(skGen());
      masks.push_back(skGen());
    }
    ctkeyV outSk;
    return genRctTax(skGen(), in.secrets, destinations, in.amounts, outamounts, masks, in.rings, in.factors, 1, amount_keys, in.index, outSk, hw::get_device("default"));
  };
  EXPECT_NO_THROW(attempt({75000, 25000}));
  EXPECT_THROW(attempt({75001, 24999}), std::exception);
  EXPECT_THROW(attempt({74999, 25001}), std::exception);
  EXPECT_THROW(attempt({75000, 24999}), std::exception);
}

TEST(tax, a_forged_signature_that_breaks_a_rule_does_not_hold)
{
  // two inputs, two untaxed outputs and the tax
  const tax_inputs in = make_inputs({300000, 400000}, {TAX_FACTOR_ONE - 123456789123, TAX_FACTOR_ONE / 7 * 6});
  xmr_amount decayed = 0;
  ASSERT_TRUE(tax_decayed_total(in.amounts, in.real, decayed));
  const tax_factor scaled_sum = in.real[0] * in.amounts[0] + in.real[1] * in.amounts[1];
  const key e = tax_factor_key(scaled_sum & ~(uint64_t)0);
  ASSERT_EQ((xmr_amount)(scaled_sum >> 64), decayed);
  const xmr_amount u1 = decayed / 3, u2 = decayed - u1, t = 700000 - decayed;
  ASSERT_GT(t, 1u);

  // the forger makes what genRctTax makes
  EXPECT_TRUE(verify(forge(in, {amount_key(u1), amount_key(u2), amount_key(t)}, e, 0)));

  // one unit more than the decayed total, one less tax: only the sum check stands in the way
  EXPECT_FALSE(verify(forge(in, {amount_key(u1 + 1), amount_key(u2), amount_key(t - 1)}, e, 0))) << "more than the decayed total";

  // the same with a remainder below zero (e - 2^64) that makes the sum hold, the range proof made over another one
  EXPECT_FALSE(verify(forge(in, {amount_key(u1 + 1), amount_key(u2), amount_key(t - 1)}, minus_2_64(e), 0, proof_over::other_remainder))) << "a remainder below zero";

  // the remainder is in the range proof, so it cannot be 2^64 or more either: no more tax than the rule
  EXPECT_FALSE(verify(forge(in, {amount_key(u1 - 1), amount_key(u2), amount_key(t + 1)}, plus_2_64(e), 0))) << "a remainder of 2^64 or more";

  // an output below zero that the range proof does not cover, which would make coins from nothing
  EXPECT_FALSE(verify(forge(in, {negative(1000), amount_key(u1 + 1000), amount_key(u2), amount_key(t)}, e, 0, proof_over::other_first_output))) << "an output below zero";

  // a fee: the tax output one unit smaller, the unit paid as a fee; every sum holds, but there are no fees
  EXPECT_FALSE(verify(forge(in, {amount_key(u1), amount_key(u2), amount_key(t - 1)}, e, 1))) << "a fee";
}
