// Copyright (c) 2018 X-CASH Project, Derived from 2014-2018, The Monero Project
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
// 
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#include "gtest/gtest.h"

#include <vector>

#include "common/util.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "ringct/rctOps.h"

namespace
{
  uint64_t const TEST_FEE = 5000000000; // 5 * 10^9
}

TEST(parse_tx_extra, handles_empty_extra)
{
  std::vector<uint8_t> extra;
  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_TRUE(tx_extra_fields.empty());
}

TEST(parse_tx_extra, handles_padding_only_size_1)
{
  const uint8_t extra_arr[] = {0};
  std::vector<uint8_t> extra(&extra_arr[0], &extra_arr[0] + sizeof(extra_arr));
  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(1, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_padding), tx_extra_fields[0].type());
  ASSERT_EQ(1, boost::get<cryptonote::tx_extra_padding>(tx_extra_fields[0]).size);
}

TEST(parse_tx_extra, handles_padding_only_size_2)
{
  const uint8_t extra_arr[] = {0, 0};
  std::vector<uint8_t> extra(&extra_arr[0], &extra_arr[0] + sizeof(extra_arr));
  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(1, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_padding), tx_extra_fields[0].type());
  ASSERT_EQ(2, boost::get<cryptonote::tx_extra_padding>(tx_extra_fields[0]).size);
}

TEST(parse_tx_extra, handles_padding_only_max_size)
{
  std::vector<uint8_t> extra(TX_EXTRA_NONCE_MAX_COUNT, 0);
  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(1, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_padding), tx_extra_fields[0].type());
  ASSERT_EQ(TX_EXTRA_NONCE_MAX_COUNT, boost::get<cryptonote::tx_extra_padding>(tx_extra_fields[0]).size);
}

TEST(parse_tx_extra, handles_padding_only_exceed_max_size)
{
  std::vector<uint8_t> extra(TX_EXTRA_NONCE_MAX_COUNT + 1, 0);
  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_FALSE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
}

TEST(parse_tx_extra, handles_invalid_padding_only)
{
  std::vector<uint8_t> extra(2, 0);
  extra[1] = 42;
  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_FALSE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
}

TEST(parse_tx_extra, handles_pub_key_only)
{
  const uint8_t extra_arr[] = {1, 30, 208, 98, 162, 133, 64, 85, 83, 112, 91, 188, 89, 211, 24, 131, 39, 154, 22, 228,
    80, 63, 198, 141, 173, 111, 244, 183, 4, 149, 186, 140, 230};
  std::vector<uint8_t> extra(&extra_arr[0], &extra_arr[0] + sizeof(extra_arr));
  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(1, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_pub_key), tx_extra_fields[0].type());
}

TEST(parse_tx_extra, handles_extra_nonce_only)
{
  const uint8_t extra_arr[] = {2, 1, 42};
  std::vector<uint8_t> extra(&extra_arr[0], &extra_arr[0] + sizeof(extra_arr));
  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(1, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_nonce), tx_extra_fields[0].type());
  cryptonote::tx_extra_nonce extra_nonce = boost::get<cryptonote::tx_extra_nonce>(tx_extra_fields[0]);
  ASSERT_EQ(1, extra_nonce.nonce.size());
  ASSERT_EQ(42, extra_nonce.nonce[0]);
}

TEST(parse_tx_extra, handles_pub_key_and_padding)
{
  const uint8_t extra_arr[] = {1, 30, 208, 98, 162, 133, 64, 85, 83, 112, 91, 188, 89, 211, 24, 131, 39, 154, 22, 228,
    80, 63, 198, 141, 173, 111, 244, 183, 4, 149, 186, 140, 230, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
  std::vector<uint8_t> extra(&extra_arr[0], &extra_arr[0] + sizeof(extra_arr));
  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(2, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_pub_key), tx_extra_fields[0].type());
  ASSERT_EQ(typeid(cryptonote::tx_extra_padding), tx_extra_fields[1].type());
}

TEST(parse_and_validate_tx_extra, is_valid_tx_extra_parsed)
{
  cryptonote::transaction tx = AUTO_VAL_INIT(tx);
  cryptonote::account_base acc;
  acc.generate();
  cryptonote::blobdata b = "dsdsdfsdfsf";
  ASSERT_TRUE(cryptonote::construct_miner_tx(0, 0, 10000000000000, 1000, TEST_FEE, acc.get_keys().m_account_address, tx, b, 1));
  crypto::public_key tx_pub_key = cryptonote::get_tx_pub_key_from_extra(tx);
  ASSERT_NE(tx_pub_key, crypto::null_pkey);
}
TEST(parse_and_validate_tx_extra, fails_on_big_extra_nonce)
{
  cryptonote::transaction tx = AUTO_VAL_INIT(tx);
  cryptonote::account_base acc;
  acc.generate();
  cryptonote::blobdata b(TX_EXTRA_NONCE_MAX_COUNT + 1, 0);
  ASSERT_FALSE(cryptonote::construct_miner_tx(0, 0, 10000000000000, 1000, TEST_FEE, acc.get_keys().m_account_address, tx, b, 1));
}
TEST(parse_and_validate_tx_extra, fails_on_wrong_size_in_extra_nonce)
{
  cryptonote::transaction tx = AUTO_VAL_INIT(tx);
  tx.extra.resize(20, 0);
  tx.extra[0] = TX_EXTRA_NONCE;
  tx.extra[1] = 255;
  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_FALSE(cryptonote::parse_tx_extra(tx.extra, tx_extra_fields));
}
TEST(validate_parse_amount_case, validate_parse_amount)
{
  uint64_t res = 0;
  bool r = cryptonote::parse_amount(res, "0.0001");
  ASSERT_TRUE(r);
  ASSERT_EQ(res, 100000000);

  r = cryptonote::parse_amount(res, "100.0001");
  ASSERT_TRUE(r);
  ASSERT_EQ(res, 100000100000000);

  r = cryptonote::parse_amount(res, "000.0000");
  ASSERT_TRUE(r);
  ASSERT_EQ(res, 0);

  r = cryptonote::parse_amount(res, "0");
  ASSERT_TRUE(r);
  ASSERT_EQ(res, 0);


  r = cryptonote::parse_amount(res, "   100.0001    ");
  ASSERT_TRUE(r);
  ASSERT_EQ(res, 100000100000000);

  r = cryptonote::parse_amount(res, "   100.0000    ");
  ASSERT_TRUE(r);
  ASSERT_EQ(res, 100000000000000);

  r = cryptonote::parse_amount(res, "   100. 0000    ");
  ASSERT_FALSE(r);

  r = cryptonote::parse_amount(res, "100. 0000");
  ASSERT_FALSE(r);

  r = cryptonote::parse_amount(res, "100 . 0000");
  ASSERT_FALSE(r);

  r = cryptonote::parse_amount(res, "100.00 00");
  ASSERT_FALSE(r);

  r = cryptonote::parse_amount(res, "1 00.00 00");
  ASSERT_FALSE(r);
}

TEST(remove_field_from_tx_extra, remove_first)
{
  const uint8_t extra_arr[] = {1, 30, 208, 98, 162, 133, 64, 85, 83, 112, 91, 188, 89, 211, 24, 131, 39, 154, 22, 228,
    80, 63, 198, 141, 173, 111, 244, 183, 4, 149, 186, 140, 230, 2, 1, 42};
  std::vector<uint8_t> extra(&extra_arr[0], &extra_arr[0] + sizeof(extra_arr));

  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(2, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_pub_key), tx_extra_fields[0].type());
  ASSERT_EQ(typeid(cryptonote::tx_extra_nonce), tx_extra_fields[1].type());

  tx_extra_fields.clear();
  ASSERT_TRUE(cryptonote::remove_field_from_tx_extra(extra, typeid(cryptonote::tx_extra_pub_key)));
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(1, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_nonce), tx_extra_fields[0].type());
}

TEST(remove_field_from_tx_extra, remove_last)
{
  const uint8_t extra_arr[] = {1, 30, 208, 98, 162, 133, 64, 85, 83, 112, 91, 188, 89, 211, 24, 131, 39, 154, 22, 228,
    80, 63, 198, 141, 173, 111, 244, 183, 4, 149, 186, 140, 230, 2, 1, 42};
  std::vector<uint8_t> extra(&extra_arr[0], &extra_arr[0] + sizeof(extra_arr));

  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(2, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_pub_key), tx_extra_fields[0].type());
  ASSERT_EQ(typeid(cryptonote::tx_extra_nonce), tx_extra_fields[1].type());

  tx_extra_fields.clear();
  ASSERT_TRUE(cryptonote::remove_field_from_tx_extra(extra, typeid(cryptonote::tx_extra_nonce)));
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(1, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_pub_key), tx_extra_fields[0].type());
}

TEST(remove_field_from_tx_extra, remove_middle)
{
  const uint8_t extra_arr[] = {1, 30, 208, 98, 162, 133, 64, 85, 83, 112, 91, 188, 89, 211, 24, 131, 39, 154, 22, 228,
    80, 63, 198, 141, 173, 111, 244, 183, 4, 149, 186, 140, 230, 2, 1, 42, 1, 30, 208, 98, 162, 133, 64, 85, 83, 112,
    91, 188, 89, 211, 24, 131, 39, 154, 22, 228, 80, 63, 198, 141, 173, 111, 244, 183, 4, 149, 186, 140, 230};
  std::vector<uint8_t> extra(&extra_arr[0], &extra_arr[0] + sizeof(extra_arr));

  std::vector<cryptonote::tx_extra_field> tx_extra_fields;
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(3, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_pub_key), tx_extra_fields[0].type());
  ASSERT_EQ(typeid(cryptonote::tx_extra_nonce), tx_extra_fields[1].type());
  ASSERT_EQ(typeid(cryptonote::tx_extra_pub_key), tx_extra_fields[2].type());

  tx_extra_fields.clear();
  ASSERT_TRUE(cryptonote::remove_field_from_tx_extra(extra, typeid(cryptonote::tx_extra_nonce)));
  ASSERT_TRUE(cryptonote::parse_tx_extra(extra, tx_extra_fields));
  ASSERT_EQ(2, tx_extra_fields.size());
  ASSERT_EQ(typeid(cryptonote::tx_extra_pub_key), tx_extra_fields[0].type());
  ASSERT_EQ(typeid(cryptonote::tx_extra_pub_key), tx_extra_fields[0].type());
}

TEST(remove_field_from_tx_extra, invalid_varint)
{
  const uint8_t extra_arr[] = {1, 30, 208, 98, 162, 133, 64, 85, 83, 112, 91, 188, 89, 211, 24, 131, 39, 154, 22, 228,
                               80, 63, 198, 141, 173, 111, 244, 183, 4, 149, 186, 140, 230, 2, 0x80, 0};
  std::vector<uint8_t> extra(&extra_arr[0], &extra_arr[0] + sizeof(extra_arr));

  ASSERT_FALSE(cryptonote::remove_field_from_tx_extra(extra, typeid(cryptonote::tx_extra_nonce)));
  ASSERT_EQ(sizeof(extra_arr), extra.size());
}

namespace
{
  // a transaction of the given shape with random contents (it need not verify, only parse)
  cryptonote::transaction make_shaped_tx(int version, uint8_t rct_type, bool coinbase, size_t n_inputs, size_t n_outputs, size_t ring_size, uint8_t output_tag)
  {
    cryptonote::transaction tx;
    tx.version = version;
    tx.unlock_time = crypto::rand<uint64_t>() % 1000;
    if (coinbase)
    {
      cryptonote::txin_gen in;
      in.height = crypto::rand<uint32_t>();
      tx.vin.push_back(in);
    }
    for (size_t i = 0; !coinbase && i < n_inputs; ++i)
    {
      cryptonote::txin_to_key in;
      in.amount = version == 1 ? crypto::rand<uint32_t>() : 0;
      for (size_t r = 0; r < ring_size; ++r)
        in.key_offsets.push_back(crypto::rand<uint64_t>() >> (crypto::rand<uint8_t>() % 64));
      in.k_image = rct::rct2ki(rct::skGen());
      tx.vin.push_back(in);
    }
    for (size_t o = 0; o < n_outputs; ++o)
    {
      cryptonote::tx_out out;
      out.amount = crypto::rand<uint32_t>();
      if (output_tag == 0x00)
      {
        cryptonote::txout_to_script script;
        script.keys.push_back(rct::rct2pk(rct::pkGen()));
        script.script = {1, 2, 3};
        out.target = script;
      }
      else if (output_tag == 0x01)
        out.target = cryptonote::txout_to_scripthash{crypto::rand<crypto::hash>()};
      else
        out.target = cryptonote::txout_to_key(rct::rct2pk(rct::pkGen()));
      tx.vout.push_back(out);
    }
    cryptonote::add_tx_pub_key_to_extra(tx, rct::rct2pk(rct::pkGen()));
    if (version == 1)
    {
      if (!coinbase)
      {
        tx.signatures.resize(n_inputs);
        for (auto &sigs: tx.signatures)
        {
          sigs.resize(ring_size);
          for (auto &s: sigs)
            s = crypto::rand<crypto::signature>();
        }
      }
      return tx;
    }
    rct::rctSig &rv = tx.rct_signatures;
    rv.type = coinbase ? rct::RCTTypeNull : rct_type;
    if (rv.type == rct::RCTTypeNull)
      return tx;
    rv.txnFee = crypto::rand<uint32_t>();
    rv.ecdhInfo.resize(n_outputs);
    for (auto &e: rv.ecdhInfo)
    {
      e.mask = rct::skGen();
      e.amount = rct::skGen();
    }
    rv.outPk.resize(n_outputs);
    for (auto &k: rv.outPk)
      k.mask = rct::pkGen();
    if (rv.type == rct::RCTTypeSimple)
      rv.pseudoOuts = rct::keyV(n_inputs, rct::pkGen());
    if (rv.type == rct::RCTTypeBulletproof)
    {
      size_t log_outputs = 0;
      while ((1u << log_outputs) < n_outputs)
        ++log_outputs;
      rct::Bulletproof bp;
      bp.L = rct::keyV(6 + log_outputs, rct::pkGen());
      bp.R = rct::keyV(6 + log_outputs, rct::pkGen());
      rv.p.bulletproofs.push_back(bp);
      rv.p.pseudoOuts = rct::keyV(n_inputs, rct::pkGen());
    }
    else
    {
      rv.p.rangeSigs.resize(n_outputs);
    }
    const bool simple = rv.type == rct::RCTTypeSimple || rv.type == rct::RCTTypeBulletproof;
    rv.p.MGs.resize(simple ? n_inputs : 1);
    for (auto &mg: rv.p.MGs)
      mg.ss = rct::keyM(ring_size, rct::keyV(simple ? 2 : n_inputs + 1, rct::skGen()));
    return tx;
  }

  void check_blob_pruning(const cryptonote::transaction &shaped)
  {
    const cryptonote::blobdata blob = cryptonote::t_serializable_object_to_blob(shaped);
    cryptonote::transaction tx;
    ASSERT_TRUE(cryptonote::parse_and_validate_tx_from_blob(blob, tx));

    std::stringstream ss;
    binary_archive<true> ar(ss);
    ASSERT_TRUE(tx.serialize_base(ar));
    std::stringstream ps;
    binary_archive<true> par(ps);
    ASSERT_TRUE(::serialization::serialize(par, static_cast<cryptonote::transaction_prefix&>(tx)));

    cryptonote::unprunable_summary_t summary;
    ASSERT_TRUE(cryptonote::get_transaction_unprunable_summary(blob, summary));
    ASSERT_EQ(tx.version, summary.version);
    ASSERT_EQ(tx.vin.size(), summary.n_inputs);
    ASSERT_EQ(tx.vout.size(), summary.n_outputs);
    ASSERT_EQ(tx.extra.size(), summary.extra_len);
    ASSERT_EQ(tx.vin[0].type() == typeid(cryptonote::txin_gen), summary.is_coinbase);
    ASSERT_EQ(ps.str().size(), summary.prefix_size);
    ASSERT_EQ(ss.str().size(), summary.unprunable_size);

    cryptonote::blobdata pruned = blob;
    ASSERT_TRUE(cryptonote::prune_transaction_blob(pruned));
    ASSERT_EQ(ss.str(), pruned);

    // every shorter blob is refused or pruned no longer than itself
    for (size_t len = 0; len < blob.size(); ++len)
    {
      cryptonote::blobdata truncated = blob.substr(0, len);
      if (cryptonote::prune_transaction_blob(truncated))
        ASSERT_LE(truncated.size(), len);
    }
  }
}

TEST(prune_transaction_blob, matches_serialize_base)
{
  for (size_t n_inputs: {1, 2, 5})
    for (size_t n_outputs: {1, 2, 3, 16})
      for (size_t ring_size: {1, 11, 21})
      {
        check_blob_pruning(make_shaped_tx(1, 0, false, n_inputs, n_outputs, ring_size, 0x02));
        for (uint8_t type: {rct::RCTTypeFull, rct::RCTTypeSimple, rct::RCTTypeBulletproof})
          check_blob_pruning(make_shaped_tx(2, type, false, n_inputs, n_outputs, ring_size, 0x02));
        check_blob_pruning(make_shaped_tx(2, rct::RCTTypeNull, false, n_inputs, 0, ring_size, 0x02));
      }
  for (size_t n_outputs: {1, 2, 16})
  {
    check_blob_pruning(make_shaped_tx(1, 0, true, 1, n_outputs, 1, 0x02));
    check_blob_pruning(make_shaped_tx(2, 0, true, 1, n_outputs, 1, 0x02));
  }
  // outputs that parse (in v1 and coinbase transactions) but fail validation
  check_blob_pruning(make_shaped_tx(1, 0, false, 2, 2, 11, 0x00));
  check_blob_pruning(make_shaped_tx(1, 0, false, 2, 2, 11, 0x01));
  check_blob_pruning(make_shaped_tx(1, 0, true, 1, 2, 1, 0x00));
  check_blob_pruning(make_shaped_tx(2, 0, true, 1, 2, 1, 0x01));
}

TEST(prune_transaction_blob, refuses_bad_blobs)
{
  cryptonote::transaction tx = make_shaped_tx(2, rct::RCTTypeBulletproof, false, 2, 2, 11, 0x02);
  tx.unlock_time = 0;
  const cryptonote::blobdata blob = cryptonote::t_serializable_object_to_blob(tx);
  cryptonote::blobdata good = blob;
  ASSERT_TRUE(cryptonote::prune_transaction_blob(good));
  cryptonote::blobdata bad = blob;
  bad[0] = 3; // version
  ASSERT_FALSE(cryptonote::prune_transaction_blob(bad));
  bad = blob;
  bad[3] = 0x03; // input tag
  ASSERT_FALSE(cryptonote::prune_transaction_blob(bad));
  cryptonote::blobdata empty;
  ASSERT_FALSE(cryptonote::prune_transaction_blob(empty));
}
