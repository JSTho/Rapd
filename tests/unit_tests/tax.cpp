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

// The signature of the network tax (rct::RCTTypeTax): what it proves, and what it does not let through. Since batch 50 it
// has Monero's newer parts: a ring signature of the CLSAG form (here with three keys for each ring member), one
// Bulletproof+ for the outputs and the remainder, 8-byte amounts with masks made from the amount keys, and the coin-age
// claim (a lower bound of the tax that the range proof covers).

#include "gtest/gtest.h"

#include <sstream>
#include "crypto/crypto.h"
#include "ringct/rctOps.h"
#include "ringct/rctSigs.h"
#include "ringct/bulletproofs_plus.h"
#include "serialization/binary_archive.h"
#include "serialization/crypto.h"
#include "string_tools.h"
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

  // the tax of the inputs, which the last output pays
  xmr_amount tax_of(const tax_inputs &in)
  {
    xmr_amount decayed = 0, sum = 0;
    EXPECT_TRUE(tax_decayed_total(in.amounts, in.real, decayed));
    for (xmr_amount a: in.amounts)
      sum += a;
    return sum - decayed;
  }

  // Signs: the untaxed outputs are the decayed total split in two, the last is the tax. The masks come from the amount
  // keys, as the receivers work them out.
  rctSig sign(const tax_inputs &in, std::vector<xmr_amount> &outamounts, uint64_t tax_slot = 77, uint8_t claim = 0, keyV *amount_keys_out = NULL)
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
      masks.push_back(genCommitmentMask(amount_keys.back()));
    }
    if (amount_keys_out)
      *amount_keys_out = amount_keys;
    ctkeyV outSk;
    return genRctTax(skGen(), in.secrets, destinations, in.amounts, outamounts, masks, in.rings, in.factors, tax_slot, claim, amount_keys, in.index, outSk, hw::get_device("default"));
  }

  bool verify(const rctSig &rv)
  {
    return verRctSemanticsSimple(rv) && verRctNonSemanticsSimple(rv);
  }

  // as the network gets it: the serialized form, read back, and what is not serialized restored as the node restores it
  // (the key images from the inputs, the range proof's commitments from the outputs: the tax output's less the claim)
  bool round_trip(const rctSig &in, rctSig &out, std::string *blob_out = NULL)
  {
    const size_t inputs = in.mixRing.size(), outputs = in.outPk.size(), mixin = RING - 1;
    std::stringstream ss;
    binary_archive<true> ba(ss);
    rctSig copy = in;
    if (!copy.serialize_rctsig_base(ba, inputs, outputs) || !copy.p.serialize_rctsig_prunable(ba, copy.type, inputs, outputs, mixin))
      return false;
    const std::string blob = ss.str();
    if (blob_out)
      *blob_out = blob;
    binary_archive<false> ia{epee::strspan<std::uint8_t>(blob)};
    out = rctSig();
    if (!out.serialize_rctsig_base(ia, inputs, outputs) || !out.p.serialize_rctsig_prunable(ia, out.type, inputs, outputs, mixin))
      return false;
    out.message = in.message;
    out.mixRing = in.mixRing;
    out.taxFactors = in.taxFactors;
    for (size_t j = 0; j < outputs; ++j)
      out.outPk[j].dest = in.outPk[j].dest;
    if (out.p.taxSigs.size() != inputs || out.p.bulletproofs_plus.size() != 1)
      return false;
    for (size_t i = 0; i < inputs; ++i)
      out.p.taxSigs[i].I = in.p.taxSigs[i].I;
    BulletproofPlus &proof = out.p.bulletproofs_plus[0];
    proof.V.clear();
    for (size_t j = 0; j + 1 < outputs; ++j)
      proof.V.push_back(scalarmultKey(out.outPk[j].mask, INV_EIGHT));
    key less_claim;
    subKeys(less_claim, out.outPk[outputs - 1].mask, scalarmultH(d2h(tax_claim_amount(out.taxClaim))));
    proof.V.push_back(scalarmultKey(less_claim, INV_EIGHT));
    proof.V.push_back(out.p.taxRemainder);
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

  // What an attacker can make: a signature made the way genRctTax makes it, from output amounts, a remainder, a fee and a
  // claim that the attacker chooses (amounts as scalars, so also below zero), without the maker's checks. Each ring
  // signature is made with the real member's secrets, so only the rules of the network can refuse it.
  rctSig forge(const tax_inputs &in, const keyV &out_values, const key &e_value, xmr_amount fee, proof_over proof = proof_over::the_signature, uint8_t claim = 0)
  {
    hw::device &hwdev = hw::get_device("default");
    const size_t m = in.amounts.size(), n = out_values.size();
    rctSig rv;
    rv.type = RCTTypeTax;
    rv.message = skGen();
    rv.txnFee = fee;
    rv.taxSlot = 77;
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
      out_masks[j] = skGen();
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

    const key message = get_pre_mlsag_hash(rv, hwdev);
    for (size_t k = 0; k < m; ++k)
    {
      key z, w;
      sc_sub(z.bytes, in.secrets[k].mask.bytes, a[k].bytes);                    // C_l - C' = z G
      sc_mul(w.bytes, in.factors[k][in.index[k]].bytes, a[k].bytes);
      sc_sub(w.bytes, w.bytes, y[k].bytes);                                     // p_l C' - S = (p a - y) G
      rv.p.taxSigs.push_back(proveRctTaxSig(message, in.rings[k], in.factors[k], rv.p.pseudoOuts[k], scaled[k], in.secrets[k].dest, z, w, in.index[k]));
    }
    return rv;
  }

  // One ring with its real member, for the ring signature alone: C' = a' G + v H, S = y G + p v H.
  struct one_ring
  {
    ctkeyV ring;
    keyV factors;
    unsigned int index;
    key x, z, w, C_offset, S;
  };

  one_ring make_ring(size_t size = RING)
  {
    one_ring r;
    const xmr_amount v = 1000000 + crypto::rand<uint32_t>();
    const tax_factor p = TAX_FACTOR_ONE - ((tax_factor)crypto::rand<uint32_t>() << 8);
    r.index = crypto::rand<unsigned int>() % size;
    ctkey sk, pk;
    std::tie(sk, pk) = ctskpkGen(v);
    for (size_t j = 0; j < size; ++j)
    {
      r.ring.push_back(j == r.index ? pk : ctkey{pkGen(), pkGen()});
      r.factors.push_back(tax_factor_key(j == r.index ? p : random_factor()));
    }
    const key a = skGen(), y = skGen();
    addKeys2(r.C_offset, a, d2h(v), H);
    addKeys2(r.S, y, tax_factor_key(p * v), H);
    r.x = sk.dest;
    sc_sub(r.z.bytes, sk.mask.bytes, a.bytes);
    sc_mul(r.w.bytes, r.factors[r.index].bytes, a.bytes);
    sc_sub(r.w.bytes, r.w.bytes, y.bytes);
    return r;
  }

  taxSig prove(const one_ring &r, const key &message)
  {
    return proveRctTaxSig(message, r.ring, r.factors, r.C_offset, r.S, r.x, r.z, r.w, r.index);
  }

  bool holds(const one_ring &r, const key &message, const taxSig &sig)
  {
    return verRctTaxSig(message, sig, r.ring, r.factors, r.C_offset, r.S);
  }

  // the points of small order (as in Monero's tests of Bulletproofs+)
  const char * const torsion_elements[] =
  {
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  };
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
    keyV amount_keys;
    const rctSig rv = sign(in, outamounts, 77, 0, &amount_keys);
    EXPECT_EQ(rv.type, RCTTypeTax);
    EXPECT_EQ(rv.txnFee, 0u);
    EXPECT_EQ(rv.taxSlot, 77u);
    EXPECT_EQ(rv.taxClaim, 0u);
    EXPECT_GT(outamounts.back(), 0u);
    EXPECT_TRUE(rv.p.MGs.empty() && rv.p.bulletproofs.empty() && rv.p.rangeSigs.empty());
    ASSERT_EQ(rv.p.taxSigs.size(), inputs);
    ASSERT_EQ(rv.p.bulletproofs_plus.size(), 1u);
    EXPECT_TRUE(verify(rv)) << "inputs " << inputs;

    // the key images are those of the spent keys
    for (size_t i = 0; i < inputs; ++i)
    {
      crypto::key_image ki;
      crypto::generate_key_image(rct2pk(in.rings[i][in.index[i]].dest), rct2sk(in.secrets[i].dest), ki);
      EXPECT_EQ(rv.p.taxSigs[i].I, ki2rct(ki));
    }

    // the receivers can read their amounts and masks, the mother wallet the tax
    for (size_t j = 0; j < outamounts.size(); ++j)
    {
      key mask;
      EXPECT_EQ(decodeRct(rv, amount_keys[j], j, mask, hw::get_device("default")), outamounts[j]);
      EXPECT_EQ(mask, genCommitmentMask(amount_keys[j]));
    }

    rctSig copy;
    ASSERT_TRUE(round_trip(rv, copy));
    EXPECT_TRUE(verify(copy)) << "after the round trip, inputs " << inputs;
    EXPECT_EQ(copy.taxSlot, 77u);
    for (size_t j = 0; j < outamounts.size(); ++j)
      EXPECT_EQ(decodeRct(copy, amount_keys[j], j, hw::get_device("default")), outamounts[j]);
  }
}

// What the new parts weigh: per input 21 scalars and three points of the ring signature, the pseudo output and the scaled
// amount; per output 8 bytes of its amount; one range proof
TEST(tax, the_signature_has_the_size_of_its_parts)
{
  std::vector<xmr_amount> outamounts;
  const tax_inputs in = make_inputs({300000, 400000}, {TAX_FACTOR_ONE - 123456789, TAX_FACTOR_ONE - 987654321});
  const rctSig rv = sign(in, outamounts);
  rctSig copy;
  std::string blob;
  ASSERT_TRUE(round_trip(rv, copy, &blob));
  const size_t outputs = 3, values = outputs + 1;          // the range proof covers the remainder as well: 4 values, 8 rounds
  const size_t proof = 1 + 6 * 32 + 2 * (1 + (6 + 2) * 32);
  const size_t base = 1 + 1 + 1 + 1 + outputs * 8 + outputs * 32 + 0;  // type, fee 0, tax slot 77, claim, ecdh, outPk
  const size_t prunable = proof + 2 * (RING * 32 + 3 * 32) + 2 * 32 + 2 * 32 + 32;
  EXPECT_EQ(values, n_bulletproof_plus_amounts(rv.p.bulletproofs_plus));
  EXPECT_EQ(blob.size(), base + prunable);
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
  rv.p.bulletproofs_plus[0].V.back() = rv.p.taxRemainder;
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
  rv.taxClaim = 1;
  EXPECT_FALSE(verify(rv)) << "another claim";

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

  rv = good;
  std::swap(rv.p.taxSigs[0], rv.p.taxSigs[1]);
  EXPECT_FALSE(verify(rv)) << "the ring signatures swapped";

  rv = good;
  rv.p.taxSigs[0].I = rv.p.taxSigs[1].I;
  EXPECT_FALSE(verify(rv)) << "the key image of the other input";

  rv = good;
  rv.p.taxSigs[1].D = pkGen();
  EXPECT_FALSE(verify(rv)) << "another D";

  rv = good;
  rv.p.taxSigs[1].E = pkGen();
  EXPECT_FALSE(verify(rv)) << "another E";

  rv = good;
  rv.p.taxSigs[0].s[3] = skGen();
  EXPECT_FALSE(verify(rv)) << "another scalar";

  rv = good;
  rv.p.taxSigs[0].s.pop_back();
  EXPECT_FALSE(verify(rv)) << "a scalar too few";

  rv = good;
  rv.p.taxSigs[0].c1 = skGen();
  EXPECT_FALSE(verify(rv)) << "another c1";

  rv = good;
  rv.p.pseudoOuts[0] = pkGen();
  EXPECT_FALSE(verify(rv)) << "another pseudo output";

  rv = good;
  rv.p.bulletproofs_plus.push_back(rv.p.bulletproofs_plus[0]);
  EXPECT_FALSE(verify(rv)) << "two range proofs";

  rv = good;
  rv.p.bulletproofs.push_back(Bulletproof());
  EXPECT_FALSE(verify(rv)) << "a range proof of the older kind as well";
}

TEST(tax, the_maker_refuses_amounts_that_are_not_the_tax)
{
  const tax_inputs in = make_inputs({100000}, {TAX_FACTOR_ONE / 4 * 3});
  xmr_amount decayed = 0;
  ASSERT_TRUE(tax_decayed_total(in.amounts, in.real, decayed));
  ASSERT_EQ(decayed, 75000u);
  const auto attempt = [&in](const std::vector<xmr_amount> &outamounts, uint8_t claim, bool own_masks)
  {
    keyV destinations, amount_keys, masks;
    for (size_t j = 0; j < outamounts.size(); ++j)
    {
      destinations.push_back(pkGen());
      amount_keys.push_back(skGen());
      masks.push_back(own_masks ? skGen() : genCommitmentMask(amount_keys.back()));
    }
    ctkeyV outSk;
    return genRctTax(skGen(), in.secrets, destinations, in.amounts, outamounts, masks, in.rings, in.factors, 1, claim, amount_keys, in.index, outSk, hw::get_device("default"));
  };
  EXPECT_NO_THROW(attempt({75000, 25000}, 0, false));
  EXPECT_THROW(attempt({75001, 24999}, 0, false), std::exception);
  EXPECT_THROW(attempt({74999, 25001}, 0, false), std::exception);
  EXPECT_THROW(attempt({75000, 24999}, 0, false), std::exception);
  // masks that the receivers would not find
  EXPECT_THROW(attempt({75000, 25000}, 0, true), std::exception);
  // a claim up to the tax (2^14 = 16384 <= 25000 < 2^15)
  EXPECT_NO_THROW(attempt({75000, 25000}, 15, false));
  EXPECT_THROW(attempt({75000, 25000}, 16, false), std::exception);
  EXPECT_THROW(attempt({75000, 25000}, TAX_CLAIM_MAX + 1, false), std::exception);
}

// The coin-age claim: the signature proves that the tax is at least the claim, and says no more about it
TEST(tax, a_claim_up_to_the_tax_holds)
{
  EXPECT_EQ(tax_claim_amount(0), 0u);
  EXPECT_EQ(tax_claim_amount(1), 1u);
  EXPECT_EQ(tax_claim_amount(11), 1024u);
  EXPECT_EQ(tax_claim_amount(64), (xmr_amount)1 << 63);
  EXPECT_EQ(tax_claim_amount(65), 0u);

  std::vector<xmr_amount> outamounts;
  const tax_inputs in = make_inputs({300000, 400000}, {TAX_FACTOR_ONE / 10 * 9, TAX_FACTOR_ONE / 10 * 9});
  const xmr_amount tax = tax_of(in);
  // (a tenth of 700,000, and a unit more: the shares are 64-bit fractions a little below 0.9, and the rest is rounded down)
  ASSERT_EQ(tax, 70001u);
  // 2^16 = 65536 <= 70001 < 2^17
  for (uint8_t claim: {1, 9, 17})
  {
    keyV amount_keys;
    const rctSig rv = sign(in, outamounts, 77, claim, &amount_keys);
    EXPECT_EQ(rv.taxClaim, claim);
    EXPECT_TRUE(verify(rv)) << (int)claim;
    rctSig copy;
    ASSERT_TRUE(round_trip(rv, copy));
    EXPECT_EQ(copy.taxClaim, claim);
    EXPECT_TRUE(verify(copy)) << (int)claim;
    // the tax output's commitment is that of the whole tax: only the range proof is for the part above the claim
    EXPECT_EQ(rv.outPk.back().mask, commit(tax, genCommitmentMask(amount_keys.back())));
    EXPECT_EQ(decodeRct(rv, amount_keys.back(), outamounts.size() - 1, hw::get_device("default")), tax);
    rctSig other = rv;
    other.taxClaim = claim + 1;
    EXPECT_FALSE(verify(other)) << "a higher claim than the range proof is for, " << (int)claim;
    other.taxClaim = claim - 1;
    EXPECT_FALSE(verify(other)) << "a lower claim than the range proof is for, " << (int)claim;
  }
  EXPECT_THROW(sign(in, outamounts, 77, 18), std::exception);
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
  // with a claim up to the tax
  uint8_t top_claim = 1;
  while (tax_claim_amount(top_claim + 1) <= t)
    ++top_claim;
  EXPECT_TRUE(verify(forge(in, {amount_key(u1), amount_key(u2), amount_key(t)}, e, 0, proof_over::the_signature, top_claim)));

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

  // a claim above the tax: the tax output less the claim is below zero, which no range proof covers
  EXPECT_FALSE(verify(forge(in, {amount_key(u1), amount_key(u2), amount_key(t)}, e, 0, proof_over::the_signature, top_claim + 1))) << "a claim above the tax";
}

// The ring signature alone: it holds for the ring, the factors, C', S and the message that it was made for, and for nothing else
TEST(tax, the_ring_signature_holds_only_for_what_it_was_made_for)
{
  const one_ring r = make_ring();
  const key message = skGen();
  const taxSig sig = prove(r, message);
  EXPECT_TRUE(holds(r, message, sig));
  EXPECT_EQ(sig.s.size(), RING);
  crypto::key_image ki;
  crypto::generate_key_image(rct2pk(r.ring[r.index].dest), rct2sk(r.x), ki);
  EXPECT_EQ(sig.I, ki2rct(ki));

  EXPECT_FALSE(holds(r, skGen(), sig)) << "another message";
  one_ring o = r;
  o.S = pkGen();
  EXPECT_FALSE(holds(o, message, sig)) << "another S";
  o = r;
  o.C_offset = pkGen();
  EXPECT_FALSE(holds(o, message, sig)) << "another C'";
  for (size_t j: {(size_t)r.index, (size_t)(r.index + 1) % RING})
  {
    o = r;
    o.factors[j] = tax_factor_key(random_factor());
    EXPECT_FALSE(holds(o, message, sig)) << "another factor of member " << j;
    o = r;
    o.ring[j].dest = pkGen();
    EXPECT_FALSE(holds(o, message, sig)) << "another key of member " << j;
    o = r;
    o.ring[j].mask = pkGen();
    EXPECT_FALSE(holds(o, message, sig)) << "another commitment of member " << j;
  }
  o = r;
  std::swap(o.ring[0], o.ring[1]);
  EXPECT_FALSE(holds(o, message, sig)) << "the members in another order";
  o = r;
  o.ring.pop_back();
  o.factors.pop_back();
  EXPECT_FALSE(holds(o, message, sig)) << "a member too few";

  // what is not in the signature cannot be swapped in
  taxSig t = sig;
  t.I = scalarmultKey(t.I, d2h(2));
  EXPECT_FALSE(holds(r, message, t)) << "another key image";
  t = sig;
  t.I = identity();
  EXPECT_FALSE(holds(r, message, t)) << "a key image of the identity";
  t = sig;
  t.D = identity();
  EXPECT_FALSE(holds(r, message, t)) << "D of the identity";
  t = sig;
  t.E = identity();
  EXPECT_FALSE(holds(r, message, t)) << "E of the identity";
  t = sig;
  t.c1 = zero();
  EXPECT_FALSE(holds(r, message, t)) << "c1 of zero";
  t = sig;
  t.s[0] = key{{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f}};
  EXPECT_FALSE(holds(r, message, t)) << "a scalar that is not reduced";

  // a point of small order added to I, D or E (D and E are kept times 1/8, and taken times 8: the hashes still see it)
  for (const char *xs: torsion_elements)
  {
    key x;
    ASSERT_TRUE(epee::string_tools::hex_to_pod(xs, x));
    ASSERT_FALSE(isInMainSubgroup(x));
    for (key taxSig::*part: {&taxSig::I, &taxSig::D, &taxSig::E})
    {
      t = sig;
      addKeys(t.*part, sig.*part, x);
      EXPECT_FALSE(holds(r, message, t)) << xs;
    }
  }

  // signing with secrets that do not open all three keys of the member fails
  o = r;
  o.w = skGen();
  EXPECT_FALSE(holds(r, message, prove(o, message))) << "a wrong w";
  o = r;
  o.z = skGen();
  EXPECT_FALSE(holds(r, message, prove(o, message))) << "a wrong z";
  o = r;
  o.x = skGen();
  EXPECT_FALSE(holds(r, message, prove(o, message))) << "a wrong x";
  o = r;
  o.index = (r.index + 1) % RING;
  EXPECT_FALSE(holds(r, message, prove(o, message))) << "the secrets put at another member";

  // two signatures of the same key have the same key image (the network finds a second spend by it), and others differ
  const taxSig again = prove(r, skGen());
  EXPECT_EQ(again.I, sig.I);
  EXPECT_NE(again.c1, sig.c1);
  const one_ring other = make_ring();
  EXPECT_NE(prove(other, message).I, sig.I);
}

TEST(tax, a_ring_of_one_and_rings_of_other_sizes_hold)
{
  for (size_t size: {1, 2, 3, 11, 21, 32})
  {
    const one_ring r = make_ring(size);
    const key message = skGen();
    const taxSig sig = prove(r, message);
    EXPECT_TRUE(holds(r, message, sig)) << size;
    EXPECT_EQ(sig.s.size(), size);
  }
  // and the maker refuses what is not a ring
  one_ring r = make_ring(5);
  r.index = 5;
  EXPECT_THROW(prove(r, skGen()), std::exception);
  r = make_ring(5);
  r.factors.pop_back();
  EXPECT_THROW(prove(r, skGen()), std::exception);
  r = make_ring(5);
  r.factors[2] = tax_factor_key(TAX_FACTOR_ONE + 1);
  EXPECT_THROW(prove(r, skGen()), std::exception);
}
