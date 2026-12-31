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

// The network tax around its signature: the share that an age leaves, the slots that ages count from,
// the mother wallet's outputs, and transactions made with the tax as wallets make them.

#include "gtest/gtest.h"

#include "crypto/crypto.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "cryptonote_core/pos_tx.h"
#include "device/device.hpp"
#include "pos/pos_config.h"
#include "pos/pos_tax.h"
#include "ringct/rctOps.h"
#include "ringct/rctSigs.h"
#include "byte_stream.h"
#include "serialization/json_object.h"
#include <rapidjson/document.h>
#include <rapidjson/writer.h>

namespace
{
  const size_t RING = 21;
  const uint64_t RATE = 3359;

  // a number of 128 bits from its decimal text
  pos::tax_factor factor_from(const char *text)
  {
    pos::tax_factor f = 0;
    for (const char *p = text; *p; ++p)
      f = f * 10 + (*p - '0');
    return f;
  }

  struct owned_output
  {
    crypto::public_key key;
    crypto::public_key tx_pub;
    rct::key mask;
    rct::key commitment;
    uint64_t amount;
  };

  // an output of an earlier transaction to the main address of keys
  owned_output make_owned(const cryptonote::account_keys &keys, uint64_t amount)
  {
    owned_output o;
    const cryptonote::keypair tx = cryptonote::keypair::generate(hw::get_device("default"));
    crypto::key_derivation derivation;
    EXPECT_TRUE(crypto::generate_key_derivation(keys.m_account_address.m_view_public_key, tx.sec, derivation));
    EXPECT_TRUE(crypto::derive_public_key(derivation, 0, keys.m_account_address.m_spend_public_key, o.key));
    o.tx_pub = tx.pub;
    o.mask = rct::skGen();
    o.amount = amount;
    o.commitment = rct::commit(amount, o.mask);
    return o;
  }

  // a mother output of the mother wallet spend key
  owned_output make_mother_output(const crypto::public_key &mother_spend, uint64_t amount)
  {
    owned_output o;
    o.tx_pub = rct::rct2pk(rct::pkGen());
    o.mask = rct::skGen();
    o.amount = amount;
    o.commitment = rct::commit(amount, o.mask);
    o.key = cryptonote::get_mother_output_key(o.commitment, mother_spend);
    return o;
  }

  // a source as wallets make it, with the tax factors of its ring (the real member's is given)
  cryptonote::tx_source_entry make_source(const owned_output &o, pos::tax_factor real_factor, bool mother_output, uint64_t first_index)
  {
    cryptonote::tx_source_entry src;
    src.amount = o.amount;
    src.rct = true;
    src.mask = o.mask;
    src.real_out_tx_key = o.tx_pub;
    src.real_output_in_tx_index = 0;
    src.real_output = crypto::rand<size_t>() % RING;
    src.mother_output = mother_output;
    src.multisig_kLRki = rct::multisig_kLRki({rct::zero(), rct::zero(), rct::zero(), rct::zero()});
    for (size_t j = 0; j < RING; ++j)
    {
      cryptonote::tx_source_entry::output_entry oe;
      oe.first = first_index + j;
      if (j == src.real_output)
      {
        oe.second = {rct::pk2rct(o.key), o.commitment};
        src.tax_factors.push_back(rct::tax_factor_key(real_factor));
      }
      else
      {
        oe.second = {rct::pkGen(), rct::pkGen()};
        src.tax_factors.push_back(rct::tax_factor_key(pos::tax_factor_after(crypto::rand<uint32_t>(), RATE)));
      }
      src.outputs.push_back(oe);
    }
    return src;
  }

  cryptonote::account_base mother_account()
  {
    crypto::secret_key spend, view;
    cryptonote::get_pos_test_mother_keys(spend, view);
    cryptonote::account_base mother;
    mother.generate(spend, true, false);
    EXPECT_EQ(mother.get_keys().m_view_secret_key, view);
    return mother;
  }

  // the amount of output n of tx as the holder of view_secret reads it, with the main transaction key; false if the
  // amount does not open the output's commitment
  bool read_amount(const cryptonote::transaction &tx, size_t n, const crypto::secret_key &view_secret, uint64_t &amount)
  {
    crypto::key_derivation derivation;
    if (!crypto::generate_key_derivation(cryptonote::get_tx_pub_key_from_extra(tx), view_secret, derivation))
      return false;
    crypto::secret_key scalar;
    crypto::derivation_to_scalar(derivation, n, scalar);
    rct::ecdhTuple ecdh = tx.rct_signatures.ecdhInfo[n];
    rct::ecdhDecode(ecdh, rct::sk2rct(scalar), tx.rct_signatures.type == rct::RCTTypeTax);
    return rct::h2d(amount, ecdh.amount) && rct::commit(amount, ecdh.mask) == tx.rct_signatures.outPk[n].mask;
  }

  bool output_is_to(const cryptonote::transaction &tx, size_t n, const cryptonote::account_keys &keys)
  {
    crypto::key_derivation derivation;
    crypto::public_key key;
    return crypto::generate_key_derivation(cryptonote::get_tx_pub_key_from_extra(tx), keys.m_view_secret_key, derivation)
        && crypto::derive_public_key(derivation, n, keys.m_account_address.m_spend_public_key, key)
        && key == boost::get<cryptonote::txout_to_key>(tx.vout[n].target).key;
  }

  bool verify(const cryptonote::transaction &tx)
  {
    return rct::verRctSemanticsSimple(tx.rct_signatures) && rct::verRctNonSemanticsSimple(tx.rct_signatures);
  }

  struct made_tx
  {
    bool ok;
    cryptonote::transaction tx;
    std::vector<cryptonote::tx_destination_entry> destinations;
  };

  made_tx make(const cryptonote::account_keys &sender, std::vector<cryptonote::tx_source_entry> sources,
      std::vector<cryptonote::tx_destination_entry> destinations, const cryptonote::account_public_address &change,
      const cryptonote::tx_tax_data *tax, rct::multisig_out *msout = NULL)
  {
    std::unordered_map<crypto::public_key, cryptonote::subaddress_index> subaddresses;
    subaddresses[sender.m_account_address.m_spend_public_key] = {0, 0};
    made_tx m;
    crypto::secret_key tx_key;
    std::vector<crypto::secret_key> additional_tx_keys;
    m.ok = cryptonote::construct_tx_and_get_tx_key(sender, subaddresses, sources, destinations, change, {}, m.tx, 0, "private",
        (uint8_t)cryptonote::MAINNET, tx_key, additional_tx_keys, true, rct::RangeProofPaddedBulletproof, msout, tax);
    m.destinations = destinations;
    return m;
  }
}

TEST(pos_tax, the_share_that_an_age_leaves_is_that_of_the_model)
{
  // from the exact model (r3/b45/taxfactor.py): floor((1 - rate / 10^12)^age * 2^64), squaring with 128 bits after the point
  const struct { uint64_t rate, age; const char *factor; } cases[] = {
    {RATE, 1, "18446744011746938272"},
    {RATE, 2, "18446743949784325136"},
    {RATE, 60, "18446740355953119394"},
    {RATE, 3600, "18446521009649832690"},
    {RATE, 86400, "18441391280682618653"},
    {RATE, 31557600, "16591423469184407460"},
    {RATE, 315576000, "6390855216700015153"},
    {RATE, 3155760000, "459528324595026"},
    {RATE, 4294967295, "10010186972990"},
    {RATE, UINT64_C(1) << 40, "0"},
    {RATE, ~UINT64_C(0), "0"},
    {1, 1, "18446744073691104871"},
    {1, UINT64_C(1) << 40, "6143387217689349161"},
    {999999999999, 1, "18446744"},
    {999999999999, 2, "0"},
    {500000000000, 64, "1"},
    {500000000000, 65, "0"},
  };
  for (const auto &c: cases)
    EXPECT_TRUE(pos::tax_factor_after(c.age, c.rate) == factor_from(c.factor)) << "rate " << c.rate << ", age " << c.age;
  // nothing is taken without time or without a rate
  EXPECT_TRUE(pos::tax_factor_after(0, RATE) == pos::TAX_FACTOR_ONE);
  EXPECT_TRUE(pos::tax_factor_after(123456, 0) == pos::TAX_FACTOR_ONE);
  // a year takes 10.06 % (0.0000003359 % a second, compounded)
  const double left = (double)pos::tax_factor_after(31557600, RATE) / (double)pos::TAX_FACTOR_ONE;
  EXPECT_NEAR(1.0 - left, 0.1006, 0.0001);
  // the share never grows with the age
  pos::tax_factor last = pos::TAX_FACTOR_ONE;
  for (uint64_t age = 1; age < 5000000000; age = age * 3 + 1)
  {
    const pos::tax_factor f = pos::tax_factor_after(age, RATE);
    EXPECT_TRUE(f <= last) << "age " << age;
    last = f;
  }
}

TEST(pos_tax, ages_count_from_the_slot_of_the_block)
{
  const uint64_t anchor = 1000, genesis = 1700000000, sps = 1;
  uint64_t slot = 99;
  // blocks before proof of stake: from its start
  EXPECT_TRUE(pos::tax_creation_slot(5, anchor, 123, genesis, sps, slot));
  EXPECT_EQ(slot, 0u);
  EXPECT_TRUE(pos::tax_creation_slot(anchor, anchor, genesis + 77, genesis, sps, slot));
  EXPECT_EQ(slot, 0u);
  // proof of stake blocks: the slot that their time starts
  EXPECT_TRUE(pos::tax_creation_slot(anchor + 1, anchor, genesis + 77, genesis, sps, slot));
  EXPECT_EQ(slot, 77u);
  EXPECT_TRUE(pos::tax_creation_slot(anchor + 9, anchor, genesis + 120, genesis, 12, slot));
  EXPECT_EQ(slot, 10u);
  // a time that is no slot start, or before the start
  EXPECT_FALSE(pos::tax_creation_slot(anchor + 9, anchor, genesis + 121, genesis, 12, slot));
  EXPECT_FALSE(pos::tax_creation_slot(anchor + 1, anchor, genesis - 1, genesis, sps, slot));
}

TEST(pos_tax, the_rules_hold_the_rate_and_the_window)
{
  const pos::config m = pos::mainnet_config();
  EXPECT_EQ(m.tax_rate_per_trillion, RATE);
  EXPECT_EQ(m.tax_window_slots * m.seconds_per_slot, 600u);
  const pos::config t = pos::test_config();
  EXPECT_EQ(t.tax_rate_per_trillion, RATE);
  EXPECT_EQ(t.tax_window_slots * t.seconds_per_slot, 600u);
}

TEST(pos_tax, a_mother_output_is_known_by_its_key_and_commitment)
{
  const cryptonote::account_base mother = mother_account();
  const crypto::public_key &B = mother.get_keys().m_account_address.m_spend_public_key;
  const owned_output o = make_mother_output(B, 12345);
  EXPECT_TRUE(cryptonote::is_mother_output(o.key, o.commitment, B));
  // another commitment, another spend key, or a key that is no point: not one
  EXPECT_FALSE(cryptonote::is_mother_output(o.key, rct::commit(12346, o.mask), B));
  EXPECT_FALSE(cryptonote::is_mother_output(o.key, o.commitment, rct::rct2pk(rct::pkGen())));
  crypto::public_key bad;
  memset(&bad, 0xff, sizeof(bad));
  EXPECT_FALSE(cryptonote::is_mother_output(o.key, o.commitment, bad));
  // the mother wallet's secret for it: the hash plus its spend secret
  crypto::secret_key x;
  const crypto::secret_key offset = cryptonote::get_mother_output_secret_offset(o.commitment);
  sc_add((unsigned char*)&x, (const unsigned char*)&offset, (const unsigned char*)&mother.get_keys().m_spend_secret_key);
  crypto::public_key X;
  ASSERT_TRUE(crypto::secret_key_to_public_key(x, X));
  EXPECT_EQ(X, o.key);
  // the test networks' mother wallet is a mother wallet on every network (regtest wallets read as main network ones)
  EXPECT_TRUE(cryptonote::is_pos_mother_spend_key(cryptonote::MAINNET, B));
  EXPECT_TRUE(cryptonote::is_pos_mother_spend_key(cryptonote::TESTNET, B));
  EXPECT_FALSE(cryptonote::is_pos_mother_spend_key(cryptonote::MAINNET, rct::rct2pk(rct::pkGen())));
  cryptonote::account_public_address test_address;
  ASSERT_TRUE(cryptonote::get_pos_mother_address(cryptonote::STAGENET, test_address));
  EXPECT_TRUE(test_address == mother.get_keys().m_account_address);
}

TEST(pos_tax, a_transaction_pays_its_tax_to_the_mother_wallet_last)
{
  cryptonote::account_base alice, bob;
  alice.generate();
  bob.generate();
  const cryptonote::account_base mother = mother_account();
  const cryptonote::account_public_address &M = mother.get_keys().m_account_address;
  for (int round = 0; round < 8; ++round)
  {
    const size_t n_inputs = 1 + round % 3;
    std::vector<cryptonote::tx_source_entry> sources;
    std::vector<rct::xmr_amount> amounts;
    std::vector<rct::tax_factor> factors;
    for (size_t i = 0; i < n_inputs; ++i)
    {
      const uint64_t amount = 1000000000 + crypto::rand<uint32_t>();
      const rct::tax_factor factor = pos::tax_factor_after(1 + crypto::rand<uint32_t>() % 100000000, RATE);
      sources.push_back(make_source(make_owned(alice.get_keys(), amount), factor, false, 1000 * i));
      amounts.push_back(amount);
      factors.push_back(factor);
    }
    rct::xmr_amount left = 0, total = 0;
    ASSERT_TRUE(rct::tax_decayed_total(amounts, factors, left));
    for (rct::xmr_amount a: amounts)
      total += a;
    const uint64_t paid = left / 3, tax = total - left;
    ASSERT_GT(tax, 0u);
    const cryptonote::tx_tax_data tax_data = {5000 + (uint64_t)round, M};
    std::vector<cryptonote::tx_destination_entry> destinations = {
      cryptonote::tx_destination_entry(paid, bob.get_keys().m_account_address, false),
      cryptonote::tx_destination_entry(left - paid, alice.get_keys().m_account_address, false),
      cryptonote::tx_destination_entry(tax, M, false)};
    const made_tx m = make(alice.get_keys(), sources, destinations, alice.get_keys().m_account_address, &tax_data);
    ASSERT_TRUE(m.ok) << "round " << round;
    const cryptonote::transaction &tx = m.tx;
    EXPECT_EQ(tx.rct_signatures.type, rct::RCTTypeTax);
    EXPECT_EQ(tx.rct_signatures.txnFee, 0u);
    EXPECT_EQ(tx.rct_signatures.taxSlot, tax_data.tax_slot);
    ASSERT_EQ(tx.vout.size(), 3u);
    EXPECT_TRUE(verify(tx)) << "round " << round;

    // the last output is a mother output, and the mother wallet reads the tax from it
    const size_t last = tx.vout.size() - 1;
    EXPECT_TRUE(cryptonote::is_mother_output(boost::get<cryptonote::txout_to_key>(tx.vout[last].target).key, tx.rct_signatures.outPk[last].mask, M.m_spend_public_key));
    uint64_t amount = 0;
    EXPECT_TRUE(read_amount(tx, last, mother.get_keys().m_view_secret_key, amount));
    EXPECT_EQ(amount, tax);
    // the destinations before it got their amounts, in some order
    bool bob_paid = false, change_back = false;
    for (size_t n = 0; n < last; ++n)
    {
      if (output_is_to(tx, n, bob.get_keys()))
      {
        bob_paid = read_amount(tx, n, bob.get_keys().m_view_secret_key, amount) && amount == paid;
      }
      else if (output_is_to(tx, n, alice.get_keys()))
      {
        change_back = read_amount(tx, n, alice.get_keys().m_view_secret_key, amount) && amount == left - paid;
      }
    }
    EXPECT_TRUE(bob_paid) << "round " << round;
    EXPECT_TRUE(change_back) << "round " << round;
    // the tax destination stayed last in the list that the wallet keeps
    EXPECT_TRUE(m.destinations.back().addr == M);
    EXPECT_EQ(m.destinations.back().amount, tax);
  }
}

// The JSON form (ZMQ RPC) and the binary form give back the same transaction, with the tax's fields.
TEST(pos_tax, a_transaction_with_the_tax_keeps_its_bytes_in_json_and_binary)
{
  cryptonote::account_base alice, bob;
  alice.generate();
  bob.generate();
  const cryptonote::account_base mother = mother_account();
  const cryptonote::account_public_address &M = mother.get_keys().m_account_address;
  std::vector<cryptonote::tx_source_entry> sources;
  std::vector<rct::xmr_amount> amounts;
  std::vector<rct::tax_factor> factors;
  for (size_t i = 0; i < 2; ++i)
  {
    const uint64_t amount = 2000000000 + 7 * i;
    const rct::tax_factor factor = pos::tax_factor_after(86400 * (i + 1), RATE);
    sources.push_back(make_source(make_owned(alice.get_keys(), amount), factor, false, 1000 * i));
    amounts.push_back(amount);
    factors.push_back(factor);
  }
  rct::xmr_amount left = 0, total = 0;
  ASSERT_TRUE(rct::tax_decayed_total(amounts, factors, left));
  for (rct::xmr_amount a: amounts)
    total += a;
  const cryptonote::tx_tax_data tax_data = {123456789, M};
  std::vector<cryptonote::tx_destination_entry> destinations = {
    cryptonote::tx_destination_entry(left / 2, bob.get_keys().m_account_address, false),
    cryptonote::tx_destination_entry(left - left / 2, alice.get_keys().m_account_address, false),
    cryptonote::tx_destination_entry(total - left, M, false)};
  const made_tx m = make(alice.get_keys(), sources, destinations, alice.get_keys().m_account_address, &tax_data);
  ASSERT_TRUE(m.ok);
  const cryptonote::transaction &tx = m.tx;
  ASSERT_EQ(tx.rct_signatures.type, rct::RCTTypeTax);
  ASSERT_FALSE(tx.rct_signatures.p.scaledOuts.empty());
  const crypto::hash hash = cryptonote::get_transaction_hash(tx);
  cryptonote::blobdata blob;
  ASSERT_TRUE(cryptonote::t_serializable_object_to_blob(tx, blob));

  // JSON
  epee::byte_stream buffer;
  {
    rapidjson::Writer<epee::byte_stream> dest{buffer};
    cryptonote::json::toJsonValue(dest, tx);
  }
  const std::string text(reinterpret_cast<const char*>(buffer.data()), buffer.size());
  EXPECT_NE(std::string::npos, text.find("\"tax_slot\":123456789"));
  rapidjson::Document doc;
  doc.Parse(text.data(), text.size());
  ASSERT_FALSE(doc.HasParseError());
  cryptonote::transaction from_json;
  ASSERT_NO_THROW(cryptonote::json::fromJsonValue(doc, from_json));
  EXPECT_EQ(cryptonote::get_transaction_hash(from_json), hash);
  cryptonote::blobdata blob_from_json;
  ASSERT_TRUE(cryptonote::t_serializable_object_to_blob(from_json, blob_from_json));
  EXPECT_EQ(blob_from_json, blob);

  // binary
  cryptonote::transaction from_blob;
  ASSERT_TRUE(cryptonote::parse_and_validate_tx_from_blob(blob, from_blob));
  EXPECT_EQ(cryptonote::get_transaction_hash(from_blob), hash);
  EXPECT_EQ(from_blob.rct_signatures.taxSlot, tax_data.tax_slot);
  EXPECT_EQ(from_blob.rct_signatures.p.scaledOuts.size(), tx.rct_signatures.p.scaledOuts.size());
  EXPECT_TRUE(rct::equalKeys(from_blob.rct_signatures.p.taxRemainder, tx.rct_signatures.p.taxRemainder));
}

TEST(pos_tax, the_maker_refuses_what_the_rules_refuse)
{
  cryptonote::account_base alice, bob;
  alice.generate();
  bob.generate();
  const cryptonote::account_base mother = mother_account();
  const cryptonote::account_public_address &M = mother.get_keys().m_account_address;
  const uint64_t amount = 5000000000;
  const rct::tax_factor factor = pos::tax_factor_after(86400, RATE);
  const std::vector<cryptonote::tx_source_entry> sources = {make_source(make_owned(alice.get_keys(), amount), factor, false, 0)};
  rct::xmr_amount left = 0;
  ASSERT_TRUE(rct::tax_decayed_total({amount}, {factor}, left));
  const uint64_t tax = amount - left;
  const cryptonote::tx_tax_data tax_data = {9, M};
  const std::vector<cryptonote::tx_destination_entry> good = {
    cryptonote::tx_destination_entry(left, bob.get_keys().m_account_address, false),
    cryptonote::tx_destination_entry(tax, M, false)};
  ASSERT_TRUE(make(alice.get_keys(), sources, good, alice.get_keys().m_account_address, &tax_data).ok);

  // the tax is not the last destination
  EXPECT_FALSE(make(alice.get_keys(), sources, {good[1], good[0]}, alice.get_keys().m_account_address, &tax_data).ok);
  // it goes to another wallet
  const cryptonote::tx_tax_data other = {9, bob.get_keys().m_account_address};
  EXPECT_FALSE(make(alice.get_keys(), sources, good, alice.get_keys().m_account_address, &other).ok);
  // it is short of the tax (the rest would be a fee), or more than it
  EXPECT_FALSE(make(alice.get_keys(), sources, {good[0], cryptonote::tx_destination_entry(tax - 1, M, false)}, alice.get_keys().m_account_address, &tax_data).ok);
  EXPECT_FALSE(make(alice.get_keys(), sources, {cryptonote::tx_destination_entry(left + 1, bob.get_keys().m_account_address, false), good[1]}, alice.get_keys().m_account_address, &tax_data).ok);
  // a source without the factors of its ring
  std::vector<cryptonote::tx_source_entry> bare = sources;
  bare[0].tax_factors.clear();
  EXPECT_FALSE(make(alice.get_keys(), bare, good, alice.get_keys().m_account_address, &tax_data).ok);
  // multisig
  rct::multisig_out msout;
  EXPECT_FALSE(make(alice.get_keys(), sources, good, alice.get_keys().m_account_address, &tax_data, &msout).ok);
  // a mother output without the tax
  std::vector<cryptonote::tx_source_entry> mother_source = sources;
  mother_source[0].mother_output = true;
  EXPECT_FALSE(make(alice.get_keys(), mother_source, good, alice.get_keys().m_account_address, NULL).ok);
}

TEST(pos_tax, the_mother_wallet_spends_its_mother_outputs_untaxed)
{
  cryptonote::account_base bob;
  bob.generate();
  const cryptonote::account_base mother = mother_account();
  const cryptonote::account_public_address &M = mother.get_keys().m_account_address;
  const owned_output o = make_mother_output(M.m_spend_public_key, 7000000000);
  const std::vector<cryptonote::tx_source_entry> sources = {make_source(o, rct::TAX_FACTOR_ONE, true, 50)};
  const cryptonote::tx_tax_data tax_data = {1234, M};
  // all of it is left: no tax, and the change is a mother output again
  const std::vector<cryptonote::tx_destination_entry> destinations = {
    cryptonote::tx_destination_entry(2000000000, bob.get_keys().m_account_address, false),
    cryptonote::tx_destination_entry(5000000000, M, false),
    cryptonote::tx_destination_entry(0, M, false)};
  const made_tx m = make(mother.get_keys(), sources, destinations, M, &tax_data);
  ASSERT_TRUE(m.ok);
  const cryptonote::transaction &tx = m.tx;
  EXPECT_TRUE(verify(tx));
  // the key image is that of the mother output's secret
  crypto::secret_key x;
  const crypto::secret_key offset = cryptonote::get_mother_output_secret_offset(o.commitment);
  sc_add((unsigned char*)&x, (const unsigned char*)&offset, (const unsigned char*)&mother.get_keys().m_spend_secret_key);
  crypto::key_image ki;
  crypto::generate_key_image(o.key, x, ki);
  EXPECT_EQ(boost::get<cryptonote::txin_to_key>(tx.vin[0]).k_image, ki);
  size_t mother_outputs = 0;
  uint64_t to_mother = 0;
  for (size_t n = 0; n < tx.vout.size(); ++n)
  {
    if (!cryptonote::is_mother_output(boost::get<cryptonote::txout_to_key>(tx.vout[n].target).key, tx.rct_signatures.outPk[n].mask, M.m_spend_public_key))
      continue;
    ++mother_outputs;
    uint64_t amount = 0;
    EXPECT_TRUE(read_amount(tx, n, mother.get_keys().m_view_secret_key, amount));
    to_mother += amount;
  }
  EXPECT_EQ(mother_outputs, 2u);
  EXPECT_EQ(to_mother, 5000000000u);
}

TEST(pos_tax, a_mother_wallet_without_its_spend_key_prepares_the_spend_of_a_mother_output)
{
  // a view-only wallet builds the transaction for the wallet that has the spend key (cold signing): its signature cannot hold,
  // but the transaction is made, with the outputs and the size of the one that the signing wallet makes from the same data
  cryptonote::account_base bob;
  bob.generate();
  const cryptonote::account_base mother = mother_account();
  const cryptonote::account_public_address &M = mother.get_keys().m_account_address;
  const owned_output o = make_mother_output(M.m_spend_public_key, 7000000000);
  const std::vector<cryptonote::tx_source_entry> sources = {make_source(o, rct::TAX_FACTOR_ONE, true, 50)};
  const cryptonote::tx_tax_data tax_data = {1234, M};
  const std::vector<cryptonote::tx_destination_entry> destinations = {
    cryptonote::tx_destination_entry(2000000000, bob.get_keys().m_account_address, false),
    cryptonote::tx_destination_entry(5000000000, M, false),
    cryptonote::tx_destination_entry(0, M, false)};
  cryptonote::account_keys view_only = mother.get_keys();
  view_only.m_spend_secret_key = crypto::null_skey;
  const made_tx prepared = make(view_only, sources, destinations, M, &tax_data);
  ASSERT_TRUE(prepared.ok);
  EXPECT_FALSE(verify(prepared.tx));
  const made_tx signed_tx = make(mother.get_keys(), sources, destinations, M, &tax_data);
  ASSERT_TRUE(signed_tx.ok);
  EXPECT_TRUE(verify(signed_tx.tx));
  EXPECT_EQ(prepared.tx.vout.size(), signed_tx.tx.vout.size());
  EXPECT_EQ(prepared.tx.rct_signatures.type, signed_tx.tx.rct_signatures.type);
  EXPECT_EQ(cryptonote::get_transaction_weight(prepared.tx), cryptonote::get_transaction_weight(signed_tx.tx));
  // the key image of the prepared one is not the output's: only the wallet with the spend key can make that
  crypto::secret_key x;
  const crypto::secret_key offset = cryptonote::get_mother_output_secret_offset(o.commitment);
  sc_add((unsigned char*)&x, (const unsigned char*)&offset, (const unsigned char*)&mother.get_keys().m_spend_secret_key);
  crypto::key_image ki;
  crypto::generate_key_image(o.key, x, ki);
  EXPECT_EQ(boost::get<cryptonote::txin_to_key>(signed_tx.tx.vin[0]).k_image, ki);
  EXPECT_NE(boost::get<cryptonote::txin_to_key>(prepared.tx.vin[0]).k_image, ki);
  // an output of the other kind, prepared without the spend key, as before
  cryptonote::account_base alice;
  alice.generate();
  const owned_output a = make_owned(alice.get_keys(), 7000000000);
  cryptonote::account_keys alice_view_only = alice.get_keys();
  alice_view_only.m_spend_secret_key = crypto::null_skey;
  const std::vector<cryptonote::tx_destination_entry> none = {cryptonote::tx_destination_entry(7000000000, bob.get_keys().m_account_address, false),
    cryptonote::tx_destination_entry(0, M, false)};
  EXPECT_TRUE(make(alice_view_only, {make_source(a, rct::TAX_FACTOR_ONE, false, 50)}, none, alice.get_keys().m_account_address, &tax_data).ok);
}
