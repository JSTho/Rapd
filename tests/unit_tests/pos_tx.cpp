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


#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include <boost/archive/portable_binary_iarchive.hpp>
#include <boost/archive/portable_binary_oarchive.hpp>
#include <rapidjson/document.h>
#include <rapidjson/writer.h>
#include "gtest/gtest.h"

#include "byte_stream.h"
#include "cryptonote_core/pos_tx.h"
#include "cryptonote_core/pos_validator.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_basic/cryptonote_boost_serialization.h"
#include "cryptonote_basic/tx_extra.h"
#include "common/varint.h"
#include "ringct/rctOps.h"
#include "pos/pos_state.h"
#include "pos_test_keys.h"
#include "pos_test_rules.h"
#include "serialization/json_object.h"
#include "string_tools.h"

using namespace cryptonote;

namespace
{
  typedef std::pair<account_public_address, uint64_t> test_destination;

  std::shared_ptr<const pos::long_term_key> test_validator_key(uint64_t n, const pos::config &c)
  {
    return pos_test::long_term_key(pos_test::secret_key(n), c);
  }

  pos::hash_signature test_signature(size_t size, char fill)
  {
    pos::hash_signature s;
    s.data.assign(size, fill);
    return s;
  }

  pos::withdrawal_address to_withdrawal(const account_public_address &a)
  {
    pos::withdrawal_address w;
    w.spend = a.m_spend_public_key;
    w.view = a.m_view_public_key;
    return w;
  }

  account_base make_account()
  {
    account_base a;
    a.generate();
    return a;
  }

  // A transaction that pays the given amounts, as far as the reading of deposits looks at one:
  // inputs, proofs and signatures are not made.
  transaction make_test_tx(const std::vector<uint8_t> &extra, const crypto::secret_key &tx_key, const std::vector<test_destination> &destinations, uint8_t rct_type, size_t version = 2)
  {
    transaction tx;
    tx.version = version;
    tx.unlock_time = 0;
    txin_to_key in;
    in.amount = 0;
    in.key_offsets.push_back(1);
    memset(&in.k_image, 7, sizeof(in.k_image));
    tx.vin.push_back(in);
    tx.extra = extra;
    crypto::public_key tx_pub_key;
    if (!crypto::secret_key_to_public_key(tx_key, tx_pub_key))
      throw std::runtime_error("bad test transaction key");
    add_tx_pub_key_to_extra(tx, tx_pub_key);
    tx.rct_signatures.type = rct_type;

    for (size_t i = 0; i < destinations.size(); ++i)
    {
      const account_public_address &address = destinations[i].first;
      const uint64_t amount = destinations[i].second;
      crypto::key_derivation derivation;
      crypto::public_key out_key;
      if (!crypto::generate_key_derivation(address.m_view_public_key, tx_key, derivation) || !crypto::derive_public_key(derivation, i, address.m_spend_public_key, out_key))
        throw std::runtime_error("failed to derive a test output key");
      txout_to_key target;
      target.key = out_key;
      tx_out out;
      out.amount = version == 1 ? amount : 0;
      out.target = target;
      tx.vout.push_back(out);
      if (version == 1)
        continue;

      crypto::secret_key shared;
      crypto::derivation_to_scalar(derivation, i, shared);
      // (a tax transaction keeps 8 bytes of the amount and makes the mask from the amount key)
      const bool short_amount = rct_type == rct::RCTTypeTax;
      rct::ecdhTuple info;
      info.mask = short_amount ? rct::genCommitmentMask(rct::sk2rct(shared)) : rct::skGen();
      info.amount = rct::d2h(amount);
      rct::ctkey pk;
      pk.dest = rct::pk2rct(out_key);
      rct::addKeys2(pk.mask, info.mask, info.amount, rct::H);
      rct::ecdhEncode(info, rct::sk2rct(shared), short_amount);
      tx.rct_signatures.ecdhInfo.push_back(info);
      tx.rct_signatures.outPk.push_back(pk);
    }
    return tx;
  }

  crypto::secret_key make_tx_key()
  {
    return rct::rct2sk(rct::skGen());
  }

  // 32 bytes that are no point of the curve
  crypto::public_key not_a_point()
  {
    crypto::public_key k;
    for (unsigned char n = 2; n < 255; ++n)
    {
      memset(&k, 0, sizeof(k));
      reinterpret_cast<unsigned char*>(&k)[0] = n;
      if (!crypto::check_key(k))
        return k;
    }
    throw std::runtime_error("found no bytes that are not a point");
  }
}

TEST(pos_tx, stake_address)
{
  const account_public_address &address = get_pos_stake_address();
  ASSERT_TRUE(crypto::check_key(address.m_spend_public_key));
  ASSERT_TRUE(crypto::check_key(address.m_view_public_key));
  ASSERT_TRUE(rct::isInMainSubgroup(rct::pk2rct(address.m_spend_public_key)));
  ASSERT_FALSE(rct::pk2rct(address.m_spend_public_key) == rct::identity());

  // the view secret key is public
  crypto::public_key view;
  ASSERT_TRUE(crypto::secret_key_to_public_key(get_pos_stake_view_secret_key(), view));
  ASSERT_TRUE(view == address.m_view_public_key);

  // the keys are constants of the chain: these are the values that the first version of this
  // code gave; a change here changes which transactions are deposits
  ASSERT_EQ(epee::string_tools::pod_to_hex(address.m_spend_public_key), "a84b7243b17b4b521259da0b5dce72926ce92080624adefe59fde9eff708753d");
  ASSERT_EQ(epee::string_tools::pod_to_hex(address.m_view_public_key), "c5cd8b73866d9eb2a9d7f8bcaaa242d7f366e3375d9ece3d082a780a441177a3");

  // the same object each time
  ASSERT_EQ(&address, &get_pos_stake_address());
}

TEST(pos_tx, deposit_extra_layout)
{
  const pos::config c = pos::test_config();
  const std::shared_ptr<const pos::long_term_key> key = test_validator_key(1, c);
  const account_base owner = make_account();
  const pos::withdrawal_address withdrawal = to_withdrawal(owner.get_keys().m_account_address);

  std::vector<uint8_t> extra;
  ASSERT_TRUE(make_pos_deposit_extra(*key, withdrawal, c, extra));
  // the field's size follows from that of the signature, and so from the rules for the long-term keys
  const size_t nonce_size = get_pos_deposit_nonce_size(c), tx_key_offset = get_pos_deposit_tx_key_offset(c);
  ASSERT_EQ(nonce_size, 113 + pos::long_term_parameters(c).signature_size());
  ASSERT_EQ(nonce_size, 1613u);
  ASSERT_EQ(tx_key_offset, 3 + nonce_size);
  ASSERT_EQ(extra.size(), tx_key_offset);
  ASSERT_EQ(extra[0], TX_EXTRA_NONCE);
  // the length is the varint that the serialization of an extra nonce writes
  ASSERT_EQ(tools::get_varint_data(nonce_size), std::string("\xcd\x0c", 2));
  ASSERT_EQ(extra[1], 0xcd);
  ASSERT_EQ(extra[2], 0x0c);
  ASSERT_EQ(extra[3], TX_EXTRA_NONCE_STAKE_DEPOSIT);
  // on the public networks
  ASSERT_EQ(get_pos_deposit_nonce_size(pos::mainnet_config()), 1733u);
  ASSERT_EQ(get_pos_deposit_tx_key_offset(pos::mainnet_config()), 1736u);
  ASSERT_EQ(tools::get_varint_data((size_t)1733), std::string("\xc5\x0d", 2));

  // programs that know nothing of deposits read a nonce and the transaction key
  const crypto::secret_key tx_key = make_tx_key();
  const transaction tx = make_test_tx(extra, tx_key, {{get_pos_stake_address(), c.min_deposit_amount}}, rct::RCTTypeBulletproof);
  ASSERT_EQ(tx.extra.size(), tx_key_offset + 1 + sizeof(crypto::public_key));
  std::vector<tx_extra_field> fields;
  ASSERT_TRUE(parse_tx_extra(tx.extra, fields));
  ASSERT_EQ(fields.size(), 2u);
  tx_extra_nonce nonce;
  ASSERT_TRUE(find_tx_extra_field_by_type(fields, nonce));
  ASSERT_EQ(nonce.nonce.size(), nonce_size);
  ASSERT_EQ((unsigned char)nonce.nonce[0], TX_EXTRA_NONCE_STAKE_DEPOSIT);
  crypto::public_key tx_pub_key;
  ASSERT_TRUE(crypto::secret_key_to_public_key(tx_key, tx_pub_key));
  ASSERT_TRUE(get_tx_pub_key_from_extra(tx) == tx_pub_key);
  // it is no payment ID
  crypto::hash payment_id;
  crypto::hash8 payment_id8;
  ASSERT_FALSE(get_payment_id_from_tx_extra_nonce(nonce.nonce, payment_id));
  ASSERT_FALSE(get_encrypted_payment_id_from_tx_extra_nonce(nonce.nonce, payment_id8));

  // the field is kept as it is when the code that builds a transaction takes the transaction key out and puts it back
  std::vector<uint8_t> rebuilt = tx.extra;
  ASSERT_TRUE(remove_field_from_tx_extra(rebuilt, typeid(tx_extra_pub_key)));
  ASSERT_TRUE(rebuilt == extra);
  ASSERT_TRUE(add_tx_pub_key_to_extra(rebuilt, tx_pub_key));
  ASSERT_TRUE(rebuilt == tx.extra);

  // the signature is the validator key's over key and withdrawal address
  pos::deposit d;
  ASSERT_TRUE(get_pos_deposit_from_tx(tx, c, d));
  ASSERT_TRUE(d.pubkey == key->public_key());
  ASSERT_TRUE(d.withdrawal == withdrawal);
  ASSERT_EQ(d.amount, c.min_deposit_amount);
  ASSERT_TRUE(pos::is_valid_deposit_signature(d, c));
  pos::deposit other = d;
  other.withdrawal.view = other.withdrawal.spend;
  ASSERT_FALSE(pos::is_valid_deposit_signature(other, c));
  // and it does not hold on another network
  pos::config c2 = c;
  c2.network_id[0] ^= 1;
  ASSERT_FALSE(pos::is_valid_deposit_signature(d, c2));
  // Under rules with other long-term keys it is no deposit at all: the field has another size there, and one that has the
  // right size under these rules has another one under those.
  pos::config c3 = c;
  c3.long_term_tree_height = 9;
  ASSERT_FALSE(get_pos_deposit_from_tx(tx, c3, d));
  // (a field that gives its size in another way than in the fewest bytes is none either)
  transaction longer = tx;
  longer.extra[2] |= 0x80;
  longer.extra.insert(longer.extra.begin() + 3, 0);
  ASSERT_FALSE(get_pos_deposit_from_tx(longer, c, d));
}

TEST(pos_tx, deposit_amount_is_what_the_stake_address_is_paid)
{
  // (rules with a range of amounts: the one amount of the public networks is in deposit_amounts)
  const pos::config c = ranged_stakes(pos::test_config());
  const account_base owner = make_account(), someone = make_account();
  std::vector<uint8_t> extra;
  ASSERT_TRUE(make_pos_deposit_extra(*test_validator_key(2, c), to_withdrawal(owner.get_keys().m_account_address), c, extra));
  const account_public_address &stake = get_pos_stake_address();
  const account_public_address &change = someone.get_keys().m_account_address;
  const uint64_t a1 = c.min_deposit_amount, a2 = 3 * c.min_deposit_amount + 12345;
  pos::deposit d;

  // every kind of transaction that hides amounts, and the old kind that does not
  for (uint8_t type: {rct::RCTTypeFull, rct::RCTTypeSimple, rct::RCTTypeBulletproof, rct::RCTTypeTax})
  {
    const transaction tx = make_test_tx(extra, make_tx_key(), {{change, 777}, {stake, a1}, {change, 5}, {stake, a2}}, type);
    ASSERT_TRUE(get_pos_deposit_from_tx(tx, c, d));
    ASSERT_EQ(d.amount, a1 + a2);
  }
  {
    const transaction tx = make_test_tx(extra, make_tx_key(), {{stake, a1}, {change, 1}}, rct::RCTTypeNull, 1);
    ASSERT_TRUE(get_pos_deposit_from_tx(tx, c, d));
    ASSERT_EQ(d.amount, a1);
  }
  // a transaction of the new kind without amounts to read
  ASSERT_FALSE(get_pos_deposit_from_tx(make_test_tx(extra, make_tx_key(), {{stake, a1}}, rct::RCTTypeNull), c, d));

  // the smallest deposit
  ASSERT_TRUE(get_pos_deposit_from_tx(make_test_tx(extra, make_tx_key(), {{stake, c.min_deposit_amount}}, rct::RCTTypeBulletproof), c, d));
  ASSERT_FALSE(get_pos_deposit_from_tx(make_test_tx(extra, make_tx_key(), {{stake, c.min_deposit_amount - 1}}, rct::RCTTypeBulletproof), c, d));
  ASSERT_FALSE(get_pos_deposit_from_tx(make_test_tx(extra, make_tx_key(), {{change, 10 * c.min_deposit_amount}}, rct::RCTTypeBulletproof), c, d));
  ASSERT_FALSE(get_pos_deposit_from_tx(make_test_tx(extra, make_tx_key(), {}, rct::RCTTypeBulletproof), c, d));
  // two outputs that only together reach it
  ASSERT_TRUE(get_pos_deposit_from_tx(make_test_tx(extra, make_tx_key(), {{stake, c.min_deposit_amount - 1}, {stake, 1}}, rct::RCTTypeBulletproof), c, d));
  ASSERT_EQ(d.amount, c.min_deposit_amount);

  // an amount counts only if it opens the output's commitment
  {
    transaction tx = make_test_tx(extra, make_tx_key(), {{stake, a1}, {stake, a2}}, rct::RCTTypeBulletproof);
    ASSERT_TRUE(get_pos_deposit_from_tx(tx, c, d));
    ASSERT_EQ(d.amount, a1 + a2);
    transaction bad = tx;
    bad.rct_signatures.outPk[1].mask = bad.rct_signatures.outPk[0].mask;
    ASSERT_TRUE(get_pos_deposit_from_tx(bad, c, d));
    ASSERT_EQ(d.amount, a1);
    bad = tx;
    bad.rct_signatures.ecdhInfo[0].amount.bytes[0] ^= 1;
    ASSERT_TRUE(get_pos_deposit_from_tx(bad, c, d));
    ASSERT_EQ(d.amount, a2);
    bad = tx;
    bad.rct_signatures.ecdhInfo[0].mask.bytes[0] ^= 1;
    bad.rct_signatures.ecdhInfo[1].mask.bytes[0] ^= 1;
    ASSERT_FALSE(get_pos_deposit_from_tx(bad, c, d));
    bad = tx;
    bad.rct_signatures.ecdhInfo.pop_back();
    ASSERT_TRUE(get_pos_deposit_from_tx(bad, c, d));
    ASSERT_EQ(d.amount, a1);
    bad = tx;
    bad.rct_signatures.outPk.clear();
    ASSERT_FALSE(get_pos_deposit_from_tx(bad, c, d));
    // an output with the same key at another place of the transaction is not one for the stake address
    bad = tx;
    std::swap(bad.vout[0], bad.vout[1]);
    ASSERT_FALSE(get_pos_deposit_from_tx(bad, c, d));
  }
  // a commitment to more than 64 bits is not an amount (no valid transaction has one)
  {
    transaction tx = make_test_tx(extra, make_tx_key(), {{stake, a1}}, rct::RCTTypeBulletproof);
    crypto::key_derivation derivation;
    ASSERT_TRUE(crypto::generate_key_derivation(get_tx_pub_key_from_extra(tx), get_pos_stake_view_secret_key(), derivation));
    crypto::secret_key shared;
    crypto::derivation_to_scalar(derivation, 0, shared);
    rct::ecdhTuple info;
    info.mask = rct::skGen();
    info.amount = rct::d2h(a1);
    info.amount.bytes[8] = 1;
    rct::addKeys2(tx.rct_signatures.outPk[0].mask, info.mask, info.amount, rct::H);
    rct::ecdhEncode(info, rct::sk2rct(shared), false);
    tx.rct_signatures.ecdhInfo[0] = info;
    ASSERT_FALSE(get_pos_deposit_from_tx(tx, c, d));
  }
  // outputs are looked for with the transaction key that follows the deposit field, and no other
  {
    transaction tx = make_test_tx(extra, make_tx_key(), {{stake, a1}}, rct::RCTTypeBulletproof);
    const transaction tx2 = make_test_tx(extra, make_tx_key(), {{stake, a1}}, rct::RCTTypeBulletproof);
    tx.extra = tx2.extra;
    ASSERT_FALSE(get_pos_deposit_from_tx(tx, c, d));
    tx.extra.insert(tx.extra.end(), tx2.extra.begin(), tx2.extra.end());
    ASSERT_FALSE(get_pos_deposit_from_tx(tx, c, d));
  }
}

TEST(pos_tx, what_is_no_deposit)
{
  const pos::config c = ranged_stakes(pos::test_config());
  const account_base owner = make_account();
  const pos::withdrawal_address withdrawal = to_withdrawal(owner.get_keys().m_account_address);
  const std::shared_ptr<const pos::long_term_key> key = test_validator_key(3, c);
  std::vector<uint8_t> extra;
  ASSERT_TRUE(make_pos_deposit_extra(*key, withdrawal, c, extra));
  const account_public_address &stake = get_pos_stake_address();
  const uint64_t amount = 2 * c.min_deposit_amount;
  const crypto::secret_key tx_key = make_tx_key();
  const transaction good = make_test_tx(extra, tx_key, {{stake, amount}}, rct::RCTTypeBulletproof);
  pos::deposit d;
  ASSERT_TRUE(get_pos_deposit_from_tx(good, c, d));
  ASSERT_EQ(d.amount, amount);

  // data behind the transaction key is not looked at
  {
    transaction tx = good;
    tx.extra.push_back(TX_EXTRA_NONCE);
    tx.extra.push_back(1);
    tx.extra.push_back(0x7c);
    ASSERT_TRUE(get_pos_deposit_from_tx(tx, c, d));
    tx.extra.push_back(0xff);
    ASSERT_TRUE(get_pos_deposit_from_tx(tx, c, d));
    ASSERT_EQ(d.amount, amount);
  }
  // each of the fixed bytes
  for (size_t at: {(size_t)0, (size_t)1, (size_t)2, (size_t)3, get_pos_deposit_tx_key_offset(c)})
  {
    transaction tx = good;
    tx.extra[at] ^= 1;
    ASSERT_FALSE(get_pos_deposit_from_tx(tx, c, d)) << at;
  }
  // too short by one byte, and nothing at all
  {
    transaction tx = good;
    tx.extra.pop_back();
    ASSERT_FALSE(get_pos_deposit_from_tx(tx, c, d));
    tx.extra.clear();
    ASSERT_FALSE(get_pos_deposit_from_tx(tx, c, d));
  }
  // the deposit field has to come first
  {
    std::vector<uint8_t> shifted;
    shifted.push_back(TX_EXTRA_NONCE);
    shifted.push_back(1);
    shifted.push_back(0x7c);
    shifted.insert(shifted.end(), extra.begin(), extra.end());
    ASSERT_FALSE(get_pos_deposit_from_tx(make_test_tx(shifted, tx_key, {{stake, amount}}, rct::RCTTypeBulletproof), c, d));
    // the transaction key first, as transactions are built without a deposit
    transaction tx = good;
    std::rotate(tx.extra.begin(), tx.extra.begin() + get_pos_deposit_tx_key_offset(c), tx.extra.end());
    ASSERT_EQ(tx.extra[0], TX_EXTRA_TAG_PUBKEY);
    ASSERT_FALSE(get_pos_deposit_from_tx(tx, c, d));
  }
  // a miner transaction
  {
    transaction tx = good;
    txin_gen in;
    in.height = 5;
    tx.vin[0] = in;
    ASSERT_FALSE(get_pos_deposit_from_tx(tx, c, d));
    tx.vin.clear();
    ASSERT_FALSE(get_pos_deposit_from_tx(tx, c, d));
  }
  // a withdrawal address that no payout could be made to
  {
    const pos::validator_public_key pubkey = key->public_key();
    const pos::hash_signature signature = test_signature(pos::long_term_parameters(c).signature_size(), 0);
    std::vector<uint8_t> e;
    pos::withdrawal_address w = withdrawal;
    w.spend = not_a_point();
    make_pos_deposit_extra(pubkey, w, signature, e);
    ASSERT_FALSE(get_pos_deposit_from_tx(make_test_tx(e, tx_key, {{stake, amount}}, rct::RCTTypeBulletproof), c, d));
    w = withdrawal;
    w.view = not_a_point();
    make_pos_deposit_extra(pubkey, w, signature, e);
    ASSERT_FALSE(get_pos_deposit_from_tx(make_test_tx(e, tx_key, {{stake, amount}}, rct::RCTTypeBulletproof), c, d));
    // a signature that is none, or a key that is none, does not stop the deposit here: the
    // state transition drops such a deposit when it is applied
    make_pos_deposit_extra(pubkey, withdrawal, signature, e);
    ASSERT_TRUE(get_pos_deposit_from_tx(make_test_tx(e, tx_key, {{stake, amount}}, rct::RCTTypeBulletproof), c, d));
    ASSERT_FALSE(pos::is_valid_deposit_signature(d, c));
    // one that is longer or shorter than that of a key does: the field's size is part of what a deposit is
    for (int more: {-1, 1, -24, 24})
    {
      make_pos_deposit_extra(pubkey, withdrawal, test_signature(signature.data.size() + more, 0), e);
      ASSERT_FALSE(get_pos_deposit_from_tx(make_test_tx(e, tx_key, {{stake, amount}}, rct::RCTTypeBulletproof), c, d)) << more;
    }
  }
  // a transaction key that is no point
  {
    transaction tx = good;
    const crypto::public_key bad = not_a_point();
    memcpy(&tx.extra[get_pos_deposit_tx_key_offset(c) + 1], &bad, sizeof(bad));
    ASSERT_FALSE(get_pos_deposit_from_tx(tx, c, d));
  }
  // an output that is no key output
  {
    transaction tx = good;
    txout_to_script script;
    tx.vout[0].target = script;
    ASSERT_FALSE(get_pos_deposit_from_tx(tx, c, d));
  }
}

TEST(pos_tx, miner_transaction)
{
  const account_base a1 = make_account(), a2 = make_account(), proposer = make_account();
  crypto::hash prev_id;
  memset(prev_id.data, 0x21, sizeof(prev_id.data));
  const uint64_t height = 123456;

  std::vector<pos::withdrawal> withdrawals(3);
  withdrawals[0].index = 10;
  withdrawals[0].validator_index = 4;
  withdrawals[0].address = to_withdrawal(a1.get_keys().m_account_address);
  withdrawals[0].amount = 1000000;
  withdrawals[1].index = 11;
  withdrawals[1].validator_index = 5;
  withdrawals[1].address = to_withdrawal(a2.get_keys().m_account_address);
  withdrawals[1].amount = UINT64_C(128000000000000);
  withdrawals[2].index = 12;
  withdrawals[2].validator_index = 9;
  withdrawals[2].address = withdrawals[0].address;
  withdrawals[2].amount = 1;
  const uint64_t fee = 4321;
  pos::block_payouts payouts;
  payouts.withdrawals = withdrawals;
  ASSERT_EQ(payouts.total(), withdrawals[0].amount + withdrawals[1].amount + withdrawals[2].amount);
  // (the test networks' mother wallet: the tax on the coins at stake goes to it, see below)
  account_public_address mother_address;
  ASSERT_TRUE(get_pos_mother_address(TESTNET, mother_address));
  const pos::withdrawal_address mother = to_withdrawal(mother_address);

  transaction tx;
  ASSERT_TRUE(construct_pos_miner_tx(height, prev_id, payouts, mother, fee, to_withdrawal(proposer.get_keys().m_account_address), tx));
  ASSERT_EQ(tx.version, 2u);
  ASSERT_EQ(tx.unlock_time, height + CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW);
  ASSERT_EQ(tx.vin.size(), 1u);
  ASSERT_TRUE(tx.vin[0].type() == typeid(txin_gen));
  ASSERT_EQ(boost::get<txin_gen>(tx.vin[0]).height, height);
  ASSERT_EQ(tx.rct_signatures.type, rct::RCTTypeNull);
  ASSERT_EQ(tx.vout.size(), 4u);
  ASSERT_EQ(tx.extra.size(), 33u);

  // the transaction key is the one that anyone can work out
  const crypto::secret_key tx_key = get_pos_miner_tx_key(height, prev_id);
  crypto::public_key tx_pub_key;
  ASSERT_TRUE(crypto::secret_key_to_public_key(tx_key, tx_pub_key));
  ASSERT_TRUE(get_tx_pub_key_from_extra(tx) == tx_pub_key);
  ASSERT_FALSE(get_pos_miner_tx_key(height + 1, prev_id) == tx_key);
  crypto::hash other_id = prev_id;
  other_id.data[31] ^= 1;
  ASSERT_FALSE(get_pos_miner_tx_key(height, other_id) == tx_key);

  // each output is one that the wallet of its address finds and can spend
  const account_base *owners[4] = {&a1, &a2, &a1, &proposer};
  const uint64_t amounts[4] = {withdrawals[0].amount, withdrawals[1].amount, withdrawals[2].amount, fee};
  for (size_t i = 0; i < 4; ++i)
  {
    ASSERT_EQ(tx.vout[i].amount, amounts[i]);
    ASSERT_TRUE(tx.vout[i].target.type() == typeid(txout_to_key));
    const account_keys &keys = owners[i]->get_keys();
    crypto::key_derivation derivation;
    ASSERT_TRUE(crypto::generate_key_derivation(tx_pub_key, keys.m_view_secret_key, derivation));
    crypto::public_key expected;
    ASSERT_TRUE(crypto::derive_public_key(derivation, i, keys.m_account_address.m_spend_public_key, expected));
    ASSERT_TRUE(boost::get<txout_to_key>(tx.vout[i].target).key == expected) << i;
    crypto::secret_key out_secret_key;
    crypto::derive_secret_key(derivation, i, keys.m_spend_secret_key, out_secret_key);
    crypto::public_key out_public_key;
    ASSERT_TRUE(crypto::secret_key_to_public_key(out_secret_key, out_public_key));
    ASSERT_TRUE(out_public_key == expected) << i;
  }

  // every node builds the same bytes, and they are a transaction
  transaction again;
  ASSERT_TRUE(construct_pos_miner_tx(height, prev_id, payouts, mother, fee, to_withdrawal(proposer.get_keys().m_account_address), again));
  const blobdata blob = tx_to_blob(tx);
  ASSERT_EQ(blob, tx_to_blob(again));
  ASSERT_TRUE(get_transaction_hash(tx) == get_transaction_hash(again));
  transaction parsed;
  ASSERT_TRUE(parse_and_validate_tx_from_blob(blob, parsed));
  ASSERT_EQ(tx_to_blob(parsed), blob);
  ASSERT_TRUE(is_coinbase(parsed));

  // without fees there is no output for the proposer
  transaction no_fee;
  ASSERT_TRUE(construct_pos_miner_tx(height, prev_id, payouts, mother, 0, to_withdrawal(proposer.get_keys().m_account_address), no_fee));
  ASSERT_EQ(no_fee.vout.size(), 3u);
  for (size_t i = 0; i < 3; ++i)
    ASSERT_TRUE(boost::get<txout_to_key>(no_fee.vout[i].target).key == boost::get<txout_to_key>(tx.vout[i].target).key);

  // The tax on the coins at stake, when the state pays it out in the block: one more output, after the payouts to
  // validators and before the fees. It is a mother output, so the mother wallet holds it free of the tax: its key is
  // made from its commitment, and that is the one of the public mask of the block's height, not of the identity mask.
  // The transaction's extra names the output.
  {
    size_t index = 99;
    ASSERT_FALSE(get_stake_tax_output_index(tx, index));
    ASSERT_FALSE(get_stake_tax_output_index(no_fee, index));
    pos::block_payouts taxed = payouts;
    taxed.stake_tax = 50007;
    ASSERT_EQ(taxed.total(), payouts.total() + 50007);
    ASSERT_FALSE(taxed == payouts);
    transaction with_tax;
    ASSERT_TRUE(construct_pos_miner_tx(height, prev_id, taxed, mother, fee, to_withdrawal(proposer.get_keys().m_account_address), with_tax));
    ASSERT_EQ(with_tax.vout.size(), 5u);
    ASSERT_TRUE(get_tx_pub_key_from_extra(with_tax) == tx_pub_key);
    for (size_t i = 0; i < 3; ++i)
    {
      ASSERT_EQ(with_tax.vout[i].amount, tx.vout[i].amount);
      ASSERT_TRUE(boost::get<txout_to_key>(with_tax.vout[i].target).key == boost::get<txout_to_key>(tx.vout[i].target).key);
    }
    ASSERT_EQ(with_tax.vout[3].amount, 50007u);
    ASSERT_EQ(with_tax.vout[4].amount, fee);
    ASSERT_TRUE(get_stake_tax_output_index(with_tax, index));
    ASSERT_EQ(index, 3u);
    // the extra: the transaction's key and the mark, nothing else
    std::vector<tx_extra_field> fields;
    ASSERT_TRUE(parse_tx_extra(with_tax.extra, fields));
    ASSERT_EQ(fields.size(), 2u);
    tx_extra_nonce mark;
    ASSERT_TRUE(find_tx_extra_field_by_type(fields, mark));
    ASSERT_EQ(mark.nonce, std::string("\x54\x03", 2));
    ASSERT_EQ(with_tax.extra.size(), tx.extra.size() + 4);

    // the commitment: mask * G + amount * H, with the mask of this height
    const rct::key mask = get_stake_tax_output_mask(height);
    const rct::key commitment = get_stake_tax_output_commitment(height, 50007);
    ASSERT_TRUE(commitment == rct::addKeys(rct::scalarmultBase(mask), rct::scalarmultH(rct::d2h(50007))));
    ASSERT_FALSE(commitment == rct::zeroCommitVartime(50007));
    ASSERT_FALSE(mask == rct::identity());
    ASSERT_FALSE(mask == get_stake_tax_output_mask(height + 1));
    ASSERT_FALSE(mask == get_stake_tax_output_mask(height + 256));
    ASSERT_FALSE(mask == get_stake_tax_output_mask(height + (1ull << 56)));
    ASSERT_TRUE(mask == get_stake_tax_output_mask(height));
    {
      // (the mask is the hash of the text and the height's eight bytes, lowest first)
      std::string data = "Rapd proof of stake: stake tax output mask";
      for (size_t i = 0; i < 8; ++i)
        data.push_back((char)((height >> (8 * i)) & 0xff));
      crypto::secret_key expected_mask;
      crypto::hash_to_scalar(data.data(), data.size(), expected_mask);
      ASSERT_TRUE(mask == rct::sk2rct(expected_mask));
    }

    // the key: the mother wallet's for that commitment, which only the mother wallet's spend key opens
    crypto::secret_key mother_spend, mother_view;
    get_pos_test_mother_keys(mother_spend, mother_view);
    const crypto::public_key tax_key = boost::get<txout_to_key>(with_tax.vout[3].target).key;
    ASSERT_TRUE(tax_key == get_mother_output_key(commitment, mother_address.m_spend_public_key));
    ASSERT_TRUE(is_mother_output(tax_key, commitment, mother_address.m_spend_public_key));
    ASSERT_FALSE(is_mother_output(tax_key, rct::zeroCommitVartime(50007), mother_address.m_spend_public_key));
    ASSERT_FALSE(is_mother_output(tax_key, get_stake_tax_output_commitment(height + 1, 50007), mother_address.m_spend_public_key));
    ASSERT_FALSE(is_mother_output(tax_key, get_stake_tax_output_commitment(height, 50008), mother_address.m_spend_public_key));
    const crypto::secret_key offset = get_mother_output_secret_offset(commitment);
    crypto::secret_key out_secret_key;
    sc_add((unsigned char*)&out_secret_key, (const unsigned char*)&offset, (const unsigned char*)&mother_spend);
    crypto::public_key out_public_key;
    ASSERT_TRUE(crypto::secret_key_to_public_key(out_secret_key, out_public_key));
    ASSERT_TRUE(out_public_key == tax_key);
    // it is not an output that the transaction's key makes for the mother wallet's address
    crypto::key_derivation derivation;
    ASSERT_TRUE(crypto::generate_key_derivation(tx_pub_key, mother_view, derivation));
    crypto::public_key expected;
    ASSERT_TRUE(crypto::derive_public_key(derivation, 3, mother_address.m_spend_public_key, expected));
    ASSERT_FALSE(tax_key == expected);

    // The keys of two blocks' outputs differ, the amounts being equal: both can be spent. (The block before does not
    // matter to the key, the height does.)
    transaction later;
    ASSERT_TRUE(construct_pos_miner_tx(height + 1, prev_id, taxed, mother, fee, to_withdrawal(proposer.get_keys().m_account_address), later));
    ASSERT_FALSE(boost::get<txout_to_key>(later.vout[3].target).key == tax_key);
    ASSERT_TRUE(is_mother_output(boost::get<txout_to_key>(later.vout[3].target).key, get_stake_tax_output_commitment(height + 1, 50007), mother_address.m_spend_public_key));
    ASSERT_TRUE(construct_pos_miner_tx(height, other_id, taxed, mother, fee, to_withdrawal(proposer.get_keys().m_account_address), later));
    ASSERT_TRUE(boost::get<txout_to_key>(later.vout[3].target).key == tax_key);
    ASSERT_FALSE(get_transaction_hash(later) == get_transaction_hash(with_tax));
    // another amount at the same height: another key
    pos::block_payouts taxed_more = taxed;
    taxed_more.stake_tax = 50008;
    ASSERT_TRUE(construct_pos_miner_tx(height, prev_id, taxed_more, mother, fee, to_withdrawal(proposer.get_keys().m_account_address), later));
    ASSERT_FALSE(boost::get<txout_to_key>(later.vout[3].target).key == tax_key);

    // the proposer's fees come after it
    const account_keys &keys = proposer.get_keys();
    ASSERT_TRUE(crypto::generate_key_derivation(tx_pub_key, keys.m_view_secret_key, derivation));
    ASSERT_TRUE(crypto::derive_public_key(derivation, 4, keys.m_account_address.m_spend_public_key, expected));
    ASSERT_TRUE(boost::get<txout_to_key>(with_tax.vout[4].target).key == expected);
    // every node builds the same bytes
    ASSERT_TRUE(construct_pos_miner_tx(height, prev_id, taxed, mother, fee, to_withdrawal(proposer.get_keys().m_account_address), later));
    ASSERT_EQ(tx_to_blob(later), tx_to_blob(with_tax));
    ASSERT_TRUE(parse_and_validate_tx_from_blob(tx_to_blob(with_tax), parsed));
    ASSERT_EQ(tx_to_blob(parsed), tx_to_blob(with_tax));
    ASSERT_TRUE(get_stake_tax_output_index(parsed, index));
    ASSERT_EQ(index, 3u);

    // the tax alone: a block without payouts to validators
    pos::block_payouts only_tax;
    only_tax.stake_tax = 5;
    transaction alone;
    ASSERT_TRUE(construct_pos_miner_tx(height, prev_id, only_tax, mother, 0, to_withdrawal(proposer.get_keys().m_account_address), alone));
    ASSERT_EQ(alone.vout.size(), 1u);
    ASSERT_EQ(alone.vout[0].amount, 5u);
    index = 99;
    ASSERT_TRUE(get_stake_tax_output_index(alone, index));
    ASSERT_EQ(index, 0u);
    ASSERT_TRUE(is_mother_output(boost::get<txout_to_key>(alone.vout[0].target).key, get_stake_tax_output_commitment(height, 5), mother_address.m_spend_public_key));
    const blobdata alone_blob = tx_to_blob(alone);
    ASSERT_TRUE(parse_and_validate_tx_from_blob(alone_blob, parsed));
    ASSERT_EQ(tx_to_blob(parsed), alone_blob);
    // a mother address that no output can be made for (the view key is not used for it)
    pos::withdrawal_address bad_mother = mother;
    bad_mother.spend = not_a_point();
    ASSERT_FALSE(construct_pos_miner_tx(height, prev_id, only_tax, bad_mother, 0, to_withdrawal(proposer.get_keys().m_account_address), alone));
    // (which does not matter while there is no tax to pay out)
    ASSERT_TRUE(construct_pos_miner_tx(height, prev_id, payouts, bad_mother, 0, to_withdrawal(proposer.get_keys().m_account_address), alone));
    ASSERT_EQ(tx_to_blob(alone), tx_to_blob(no_fee));

    // What names the output: the first nonce of the extra, with the mark's byte and the index of an output that is
    // there, written in the one way that a varint is written.
    const auto marked = [&with_tax](const std::string &nonce, size_t &found) {
      transaction t = with_tax;
      t.extra.clear();
      add_tx_pub_key_to_extra(t, get_tx_pub_key_from_extra(with_tax));
      if (!nonce.empty() && !add_extra_nonce_to_tx_extra(t.extra, nonce))
        return false;
      return get_stake_tax_output_index(t, found);
    };
    index = 99;
    ASSERT_TRUE(marked(std::string("\x54\x03", 2), index));
    ASSERT_EQ(index, 3u);
    ASSERT_TRUE(marked(std::string("\x54\x00", 2), index));
    ASSERT_EQ(index, 0u);
    ASSERT_TRUE(marked(std::string("\x54\x04", 2), index));
    ASSERT_EQ(index, 4u);
    index = 99;
    ASSERT_FALSE(marked(std::string("\x54\x05", 2), index));          // no such output
    ASSERT_FALSE(marked(std::string("\x54", 1), index));               // no index
    ASSERT_FALSE(marked(std::string("\x53\x03", 2), index));          // another nonce
    ASSERT_FALSE(marked(std::string("\x00\x03", 2), index));
    ASSERT_FALSE(marked(std::string("\x54\x83\x00", 3), index));      // 3, written in two bytes
    ASSERT_FALSE(marked(std::string("\x54\x03\x00", 3), index));      // a byte after the index
    ASSERT_FALSE(marked(std::string("\x54\x80", 2), index));          // an index that does not end
    ASSERT_FALSE(marked(std::string(), index));                       // no nonce
    ASSERT_EQ(index, 99u);
    {
      // a nonce before the mark: the first one counts
      transaction t = with_tax;
      t.extra.clear();
      add_tx_pub_key_to_extra(t, get_tx_pub_key_from_extra(with_tax));
      ASSERT_TRUE(add_extra_nonce_to_tx_extra(t.extra, std::string("\x01\x02", 2)));
      ASSERT_TRUE(add_stake_tax_output_mark(t, 3));
      ASSERT_FALSE(get_stake_tax_output_index(t, index));
      // an extra that cannot be read: no mark
      t.extra = with_tax.extra;
      ASSERT_TRUE(get_stake_tax_output_index(t, index));
      t.extra.push_back(0x7f);
      ASSERT_FALSE(get_stake_tax_output_index(t, index));
    }
  }

  // nothing to pay: a transaction without outputs
  const pos::block_payouts nothing;
  transaction empty;
  ASSERT_TRUE(construct_pos_miner_tx(height, prev_id, nothing, mother, 0, to_withdrawal(proposer.get_keys().m_account_address), empty));
  ASSERT_TRUE(empty.vout.empty());
  const blobdata empty_blob = tx_to_blob(empty);
  ASSERT_TRUE(parse_and_validate_tx_from_blob(empty_blob, parsed));
  ASSERT_EQ(tx_to_blob(parsed), empty_blob);
  ASSERT_TRUE(parsed.vout.empty());
  ASSERT_FALSE(get_transaction_hash(empty) == get_transaction_hash(no_fee));

  // the transactions of two blocks are never the same, also when they pay nothing
  transaction next;
  ASSERT_TRUE(construct_pos_miner_tx(height + 1, prev_id, nothing, mother, 0, to_withdrawal(proposer.get_keys().m_account_address), next));
  ASSERT_FALSE(get_transaction_hash(next) == get_transaction_hash(empty));
  ASSERT_TRUE(construct_pos_miner_tx(height, other_id, nothing, mother, 0, to_withdrawal(proposer.get_keys().m_account_address), next));
  ASSERT_FALSE(get_transaction_hash(next) == get_transaction_hash(empty));

  // an address that no output can be made for
  pos::block_payouts bad = payouts;
  bad.withdrawals[1].address.view = not_a_point();
  ASSERT_FALSE(construct_pos_miner_tx(height, prev_id, bad, mother, fee, to_withdrawal(proposer.get_keys().m_account_address), next));
}

namespace
{
  block make_test_block(uint8_t version)
  {
    block b;
    b.major_version = version;
    b.minor_version = version;
    b.timestamp = 1700000300;
    memset(b.prev_id.data, 0x44, sizeof(b.prev_id.data));
    b.nonce = 0x01020304;
    const account_base proposer = make_account();
    if (!construct_pos_miner_tx(77, b.prev_id, pos::block_payouts(), pos::withdrawal_address(), 5, to_withdrawal(proposer.get_keys().m_account_address), b.miner_tx))
      throw std::runtime_error("failed to make a test miner transaction");
    crypto::hash h;
    memset(h.data, 0x55, sizeof(h.data));
    b.tx_hashes.push_back(h);
    memset(h.data, 0x66, sizeof(h.data));
    b.tx_hashes.push_back(h);

    b.pos_slot = 4711;
    b.pos_proposer_index = 300;
    memset(b.pos_state_root.data, 0x77, sizeof(b.pos_state_root.data));
    b.pos_txs_weight = 3100;
    b.pos_free_weight = UINT64_C(20480123456);
    memset(h.data, 0x78, sizeof(h.data));
    b.pos_history.push_back(h);
    memset(b.pos_body.randao_reveal.data, 0x11, sizeof(b.pos_body.randao_reveal.data));
    pos::attestation a;
    a.aggregation_bits = pos::bitlist(10);
    a.aggregation_bits.set(3);
    a.data.slot = 4710;
    a.data.target.epoch = 588;
    a.signatures.push_back(test_signature(900, 0x22));
    b.pos_body.attestations.push_back(a);
    pos::deposit d;
    memset(d.pubkey.data, 0x33, sizeof(d.pubkey.data));
    d.withdrawal = to_withdrawal(proposer.get_keys().m_account_address);
    d.amount = 62500000000;
    d.signature = test_signature(1620, 0x34);
    b.pos_body.deposits.push_back(d);
    pos::key_announcement k;
    k.validator_index = 300;
    k.period = 51879;
    memset(k.keys.votes.data, 0x3a, sizeof(k.keys.votes.data));
    memset(k.keys.blocks.data, 0x3b, sizeof(k.keys.blocks.data));
    k.keys.signature = test_signature(1620, 0x3c);
    b.pos_body.key_announcements.push_back(k);
    pos::signed_voluntary_exit e;
    e.message.epoch = 580;
    e.message.validator_index = 2;
    e.signature = test_signature(1620, 0x35);
    b.pos_body.voluntary_exits.push_back(e);
    pos::proposer_slashing ps;
    ps.signed_header_1.message.slot = 9;
    ps.signed_header_2.message.slot = 9;
    ps.signed_header_1.signature = test_signature(1020, 0x36);
    ps.signed_header_2.signature = test_signature(1020, 0x37);
    ps.signed_header_2.keys.push_back(k.keys);
    b.pos_body.proposer_slashings.push_back(ps);
    pos::attester_slashing as;
    as.validator_index = 3;
    as.vote_1.signature = test_signature(900, 0x38);
    as.vote_1.keys.push_back(k.keys);
    as.vote_2.signature = test_signature(900, 0x39);
    b.pos_body.attester_slashings.push_back(as);
    b.pos_signature = test_signature(1020, 0x12);
    set_pos_signatures_hash(b);
    return b;
  }
}

// A network's rules are the common ones with the network's own id and its start from
// cryptonote_config.h. The id is part of everything a validator signs, so that a signature made on
// one network is none on another.
TEST(pos_tx, network_settings)
{
  const std::pair<network_type, uint64_t> networks[] = {
    {MAINNET, ::config::POS_START_HEIGHT},
    {TESTNET, ::config::testnet::POS_START_HEIGHT},
    {STAGENET, ::config::stagenet::POS_START_HEIGHT}};
  pos::validator_public_key pubkey;
  memset(pubkey.data, 0x21, sizeof(pubkey.data));
  pos::withdrawal_address withdrawal;
  memset(&withdrawal.spend, 0x22, sizeof(withdrawal.spend));
  memset(&withdrawal.view, 0x23, sizeof(withdrawal.view));
  std::vector<crypto::hash> roots;
  for (const auto &n: networks)
  {
    const pos::config c = get_pos_network_config(n.first);
    std::string err;
    ASSERT_TRUE(pos::check_config(c, err)) << err;
    // a public network names its first proof of stake block; none starts from deposits
    ASSERT_EQ(c.deposit_start_height, 0);
    ASSERT_EQ(c.start_height, n.second);
    ASSERT_EQ(c.start_height, get_config(n.first).POS_START_HEIGHT);
    // 0 is "never"
    ASSERT_EQ(c.enabled(), n.second != 0);
    ASSERT_EQ(c.named_start(), n.second != 0);
    ASSERT_EQ(c.genesis_time, n.second != 0 ? get_config(n.first).POS_GENESIS_TIME : 0);
    ASSERT_EQ(0, memcmp(c.network_id, get_config(n.first).NETWORK_ID.data, sizeof(c.network_id)));
    // every validator has the same stake
    ASSERT_EQ(c.min_deposit_amount, c.max_deposit_amount);
    ASSERT_EQ(c.min_deposit_amount, c.min_activation_balance);
    ASSERT_EQ(c.max_effective_balance, c.min_activation_balance);
    // A network with a start: the block before it and the first validators are named, and the validators are enough
    // for the start, each with a valid signature and a key of its own. One without: nothing of it may be set.
    const config_t &settings = get_config(n.first);
    if (c.named_start())
    {
      crypto::hash parent_id;
      std::vector<pos::deposit> validators;
      ASSERT_TRUE(get_pos_network_start(n.first, c, parent_id, validators, err)) << err;
      ASSERT_NE(parent_id, crypto::null_hash);
      ASSERT_GE(validators.size(), c.min_genesis_active_validator_count);
      ASSERT_EQ(pos::count_genesis_validators(validators, c), validators.size());
      for (const pos::deposit &d: validators)
        ASSERT_EQ(d.amount, c.min_activation_balance);
      // (and the network has the nodes that a new node finds it by, and the wallet that the network tax goes to)
      ASSERT_FALSE(settings.SEED_NODES.empty());
      account_public_address mother;
      ASSERT_TRUE(get_pos_mother_address(n.first, mother));
    }
    else
    {
      ASSERT_TRUE(settings.POS_START_PARENT_ID.empty());
      ASSERT_EQ(settings.POS_GENESIS_TIME, 0);
      ASSERT_TRUE(settings.POS_GENESIS_VALIDATORS.empty());
    }
    // the other rules are the common ones
    ASSERT_EQ(c.seconds_per_slot, pos::mainnet_config().seconds_per_slot);
    ASSERT_EQ(c.min_activation_balance, pos::mainnet_config().min_activation_balance);
    ASSERT_EQ(c.min_genesis_active_validator_count, pos::mainnet_config().min_genesis_active_validator_count);
    const crypto::hash root = pos::deposit_signing_root(pubkey, withdrawal, c);
    for (const crypto::hash &other: roots)
      ASSERT_NE(root, other);
    roots.push_back(root);
  }
}

// The line that names a validator of the start: made by the validator's key for a payout address, read back as
// the deposit of one stake that the start gives the validator. It holds for one network only.
TEST(pos_tx, genesis_entry)
{
  pos::validator_secret_key secret;
  pos::generate_secret_key(secret);
  account_base account;
  account.generate();
  const account_public_address &address = account.get_keys().m_account_address;
  std::vector<std::string> entries;
  std::vector<std::shared_ptr<const pos::long_term_key>> keys;
  for (network_type nettype: {MAINNET, TESTNET, STAGENET})
  {
    const pos::config c = get_pos_network_config(nettype);
    keys.push_back(pos_validator::make_long_term_key(secret, c));
    const pos::validator_public_key pubkey = keys.back()->public_key();
    std::string entry, err;
    ASSERT_TRUE(make_pos_genesis_entry(nettype, *keys.back(), address, c, entry));
    ASSERT_EQ(entry.size(), 96 + 1 + get_account_address_as_str(nettype, false, address).size() + 1 + 3240);
    ASSERT_EQ(entry.substr(0, 97), epee::string_tools::pod_to_hex(pubkey) + ":");
    pos::deposit d;
    ASSERT_TRUE(parse_pos_genesis_entry(nettype, entry, c, d, err)) << err;
    ASSERT_EQ(d.pubkey, pubkey);
    ASSERT_EQ(d.withdrawal.spend, address.m_spend_public_key);
    ASSERT_EQ(d.withdrawal.view, address.m_view_public_key);
    ASSERT_EQ(d.amount, c.min_activation_balance);
    ASSERT_TRUE(pos::is_valid_deposit_signature(d, c));
    entries.push_back(entry);

    // what does not read as an entry
    for (const std::string &bad: {std::string(), std::string("::"), entry + ":", entry.substr(1), entry.substr(0, entry.size() - 1), entry.substr(0, 96) + entry.substr(97),
        "zz" + entry.substr(2), entry.substr(0, entry.size() - 2) + "zz", entry.substr(0, 97) + "x" + entry.substr(97), entry.substr(0, entry.size() - 2), entry + "00"})
      ASSERT_FALSE(parse_pos_genesis_entry(nettype, bad, c, d, err)) << bad;
    // a subaddress or an integrated address is no payout address
    const std::string tail = entry.substr(entry.rfind(':'));
    crypto::hash8 payment_id = crypto::null_hash8;
    ASSERT_FALSE(parse_pos_genesis_entry(nettype, entry.substr(0, 97) + get_account_address_as_str(nettype, true, address) + tail, c, d, err));
    ASSERT_FALSE(parse_pos_genesis_entry(nettype, entry.substr(0, 97) + get_account_integrated_address_as_str(nettype, address, payment_id) + tail, c, d, err));
    // another address under the same signature reads, and is no valid deposit
    account_base other;
    other.generate();
    ASSERT_TRUE(parse_pos_genesis_entry(nettype, entry.substr(0, 97) + other.get_public_address_str(nettype) + tail, c, d, err)) << err;
    ASSERT_FALSE(pos::is_valid_deposit_signature(d, c));
  }
  // an entry of one network is none of another network: its signature is none there, and its address is none
  // there either where the two networks write addresses differently (the main network and the test network
  // write them alike, as X-Cash's did)
  for (size_t i = 0; i < 3; ++i)
    for (size_t j = 0; j < 3; ++j)
    {
      if (i == j)
        continue;
      const network_type nettypes[] = {MAINNET, TESTNET, STAGENET};
      const pos::config c = get_pos_network_config(nettypes[j]);
      pos::deposit d;
      std::string err;
      const bool same_form = get_config(nettypes[i]).CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX == get_config(nettypes[j]).CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX;
      ASSERT_EQ(same_form, (i == 0 && j == 1) || (i == 1 && j == 0));
      ASSERT_EQ(parse_pos_genesis_entry(nettypes[j], entries[i], c, d, err), same_form) << i << " " << j;
      if (same_form)
      {
        ASSERT_FALSE(pos::is_valid_deposit_signature(d, c));
      }
      // (with the other network's form of the same address)
      const std::string moved = entries[i].substr(0, 97) + get_account_address_as_str(nettypes[j], false, address) + entries[i].substr(entries[i].rfind(':'));
      ASSERT_TRUE(parse_pos_genesis_entry(nettypes[j], moved, c, d, err)) << err;
      ASSERT_FALSE(pos::is_valid_deposit_signature(d, c));
    }
  // the secret key has another public key on every network
  ASSERT_NE(keys[0]->public_key(), keys[1]->public_key());
  ASSERT_NE(keys[1]->public_key(), keys[2]->public_key());
  ASSERT_NE(keys[2]->public_key(), keys[0]->public_key());
  // a test chain reads as the main network
  {
    const pos::config c = get_pos_network_config(MAINNET);
    std::string entry, err;
    ASSERT_TRUE(make_pos_genesis_entry(FAKECHAIN, *keys[0], address, c, entry));
    ASSERT_EQ(entry, entries[0]);       // (the same key signs the same text in the same way every time)
    pos::deposit d;
    ASSERT_TRUE(parse_pos_genesis_entry(FAKECHAIN, entries[0], c, d, err)) << err;
    ASSERT_TRUE(pos::is_valid_deposit_signature(d, c));
  }
}

// A payment to the stake address is a deposit only in the amounts that the rules name: with one stake size, only in
// that amount.
TEST(pos_tx, deposit_amounts)
{
  pos::config c = pos_test::small_keys(get_pos_network_config(MAINNET));
  const std::shared_ptr<const pos::long_term_key> key = test_validator_key(9, c);
  const account_base account = make_account();
  const pos::withdrawal_address withdrawal = to_withdrawal(account.get_keys().m_account_address);
  const account_base someone = make_account();
  // 1: a deposit of the amount; 0: no deposit
  const auto reads = [&](uint64_t amount, const pos::config &rules) {
    std::vector<uint8_t> extra;
    if (!make_pos_deposit_extra(*key, withdrawal, rules, extra))
      return -1;
    // (the amount in one output, and in two)
    int result = -2;
    for (const std::vector<test_destination> &destinations: {std::vector<test_destination>{{get_pos_stake_address(), amount}, {someone.get_keys().m_account_address, 5}},
        std::vector<test_destination>{{get_pos_stake_address(), amount - amount / 3}, {someone.get_keys().m_account_address, amount}, {get_pos_stake_address(), amount / 3}}})
    {
      const transaction tx = make_test_tx(extra, make_tx_key(), destinations, rct::RCTTypeBulletproof);
      pos::deposit d;
      int r = 0;
      if (get_pos_deposit_from_tx(tx, rules, d))
        r = d.amount == amount && pos::is_valid_deposit_signature(d, rules) ? 1 : -1;
      if (result != -2 && r != result)
        return -1;
      result = r;
    }
    return result;
  };
  const uint64_t stake = c.min_activation_balance;
  ASSERT_EQ(reads(stake, c), 1);
  for (uint64_t amount: {(uint64_t)1, stake - 1, stake + 1, stake / 2, 2 * stake, 10 * stake})
    ASSERT_EQ(reads(amount, c), 0) << amount;
  // rules with a range of amounts
  c.min_deposit_amount = stake / 10;
  c.max_deposit_amount = 10 * stake;
  for (uint64_t amount: {stake / 10, stake - 1, stake, stake + 1, 10 * stake})
    ASSERT_EQ(reads(amount, c), 1) << amount;
  for (uint64_t amount: {(uint64_t)1, stake / 10 - 1, 10 * stake + 1})
    ASSERT_EQ(reads(amount, c), 0) << amount;
}

TEST(pos_block, blocks_before_proof_of_stake_are_serialized_as_before)
{
  ASSERT_EQ(HF_VERSION_ETH_POS, HF_VERSION_PROOF_OF_STAKE + 1);
  block b = make_test_block(HF_VERSION_PROOF_OF_STAKE);
  blobdata blob;
  ASSERT_TRUE(block_to_blob(b, blob));

  // the bytes of a block as they have always been: none of the proof of stake fields
  blobdata expected;
  expected += tools::get_varint_data(b.major_version);
  expected += tools::get_varint_data(b.minor_version);
  expected += tools::get_varint_data(b.timestamp);
  expected.append(b.prev_id.data, sizeof(b.prev_id.data));
  expected.append("\x04\x03\x02\x01", 4);
  const size_t header_size = expected.size();
  expected += tx_to_blob(b.miner_tx);
  expected += tools::get_varint_data(b.tx_hashes.size());
  for (const crypto::hash &h: b.tx_hashes)
    expected.append(h.data, sizeof(h.data));
  ASSERT_EQ(blob, expected);

  blobdata hashing_blob = get_block_hashing_blob(b);
  ASSERT_EQ(hashing_blob.substr(0, header_size), expected.substr(0, header_size));
  ASSERT_EQ(hashing_blob.size(), header_size + 32 + 1);

  // the id does not see the fields either
  const crypto::hash id = get_block_hash(b);
  block c = b;
  c.pos_slot += 1;
  c.pos_body.attestations.clear();
  c.pos_signature.data.clear();
  c.invalidate_hashes();
  ASSERT_TRUE(get_block_hash(c) == id);

  // read back, the fields are empty
  block parsed;
  ASSERT_TRUE(parse_and_validate_block_from_blob(blob, parsed));
  ASSERT_EQ(block_to_blob(parsed), blob);
  ASSERT_TRUE(get_block_hash(parsed) == id);
  ASSERT_EQ(parsed.pos_slot, 0u);
  ASSERT_EQ(parsed.pos_proposer_index, 0u);
  ASSERT_TRUE(parsed.pos_state_root == crypto::null_hash);
  ASSERT_EQ(parsed.pos_txs_weight, 0u);
  ASSERT_EQ(parsed.pos_free_weight, 0u);
  ASSERT_TRUE(parsed.pos_history.empty());
  ASSERT_TRUE(parsed.pos_signatures_hash == crypto::null_hash);
  ASSERT_TRUE(parsed.pos_body.attestations.empty());
  ASSERT_TRUE(parsed.pos_body.deposits.empty());
  ASSERT_TRUE(parsed.pos_body.key_announcements.empty());
  ASSERT_TRUE(parsed.pos_signature.data.empty());
  ASSERT_TRUE(parsed.pos_body.randao_reveal == block().pos_body.randao_reveal);
  for (unsigned char byte: parsed.pos_body.randao_reveal.data)
    ASSERT_EQ(byte, 0);

  // bytes behind the block are not taken
  ASSERT_FALSE(parse_and_validate_block_from_blob(blob + std::string(1, '\0'), parsed));
}

TEST(pos_block, proof_of_stake_blocks_carry_their_fields)
{
  const block b = make_test_block(HF_VERSION_ETH_POS);
  blobdata blob;
  ASSERT_TRUE(block_to_blob(b, blob));
  const block old = make_test_block(HF_VERSION_PROOF_OF_STAKE);
  const size_t signatures_size = 1020 + 900 + 3 * 1620 + 2 * 1020 + 2 * 900;
  ASSERT_GT(blob.size(), block_to_blob(old).size() + 24 + signatures_size);

  block parsed;
  ASSERT_TRUE(parse_and_validate_block_from_blob(blob, parsed));
  ASSERT_EQ(block_to_blob(parsed), blob);
  ASSERT_EQ(parsed.pos_slot, b.pos_slot);
  ASSERT_EQ(parsed.pos_proposer_index, b.pos_proposer_index);
  ASSERT_TRUE(parsed.pos_state_root == b.pos_state_root);
  ASSERT_EQ(parsed.pos_txs_weight, b.pos_txs_weight);
  ASSERT_EQ(parsed.pos_free_weight, b.pos_free_weight);
  ASSERT_EQ(parsed.pos_history, b.pos_history);
  ASSERT_TRUE(parsed.pos_signatures_hash == b.pos_signatures_hash);
  ASSERT_TRUE(are_pos_signatures_the_blocks(parsed));
  ASSERT_TRUE(parsed.pos_signature == b.pos_signature);
  ASSERT_TRUE(parsed.pos_body.randao_reveal == b.pos_body.randao_reveal);
  ASSERT_EQ(parsed.pos_body.key_announcements.size(), 1u);
  ASSERT_TRUE(parsed.pos_body.key_announcements[0] == b.pos_body.key_announcements[0]);
  ASSERT_EQ(parsed.pos_body.attestations.size(), 1u);
  ASSERT_TRUE(parsed.pos_body.attestations[0].signatures == b.pos_body.attestations[0].signatures);
  ASSERT_TRUE(parsed.pos_body.attestations[0].data == b.pos_body.attestations[0].data);
  ASSERT_TRUE(parsed.pos_body.attestations[0].aggregation_bits == b.pos_body.attestations[0].aggregation_bits);
  ASSERT_EQ(parsed.pos_body.deposits.size(), 1u);
  ASSERT_TRUE(parsed.pos_body.deposits[0] == b.pos_body.deposits[0]);
  ASSERT_EQ(parsed.pos_body.voluntary_exits.size(), 1u);
  ASSERT_EQ(parsed.pos_body.proposer_slashings.size(), 1u);
  ASSERT_EQ(parsed.pos_body.attester_slashings.size(), 1u);
  ASSERT_TRUE(pos::hash_object(parsed.pos_body) == pos::hash_object(b.pos_body));
  ASSERT_TRUE(pos::signatures_hash(parsed.pos_body) == pos::signatures_hash(b.pos_body));
  const crypto::hash id = get_block_hash(b);
  ASSERT_TRUE(get_block_hash(parsed) == id);
  ASSERT_FALSE(id == get_block_hash(old));

  // copies carry everything
  block copy(b);
  ASSERT_EQ(block_to_blob(copy), blob);
  block assigned;
  assigned = b;
  ASSERT_EQ(block_to_blob(assigned), blob);
  block moved(std::move(copy));
  ASSERT_EQ(block_to_blob(moved), blob);
  block move_assigned;
  move_assigned = std::move(assigned);
  ASSERT_EQ(block_to_blob(move_assigned), blob);

  // every field but the signatures (and the keys that are signed along with a proof of two votes) is part of the block's id
  std::vector<block> changed(14, b);
  changed[0].pos_slot += 1;
  changed[1].pos_proposer_index += 1;
  changed[2].pos_state_root.data[0] ^= 1;
  changed[3].pos_body.randao_reveal.data[23] ^= 1;
  changed[4].pos_body.attestations[0].aggregation_bits.set(4);
  changed[5].pos_body.deposits[0].amount += 1;
  changed[6].pos_body.voluntary_exits.clear();
  changed[7].pos_body.attester_slashings[0].validator_index = 9;
  changed[8].pos_free_weight += 1;
  changed[9].pos_body.key_announcements[0].keys.votes.data[3] ^= 1;
  changed[10].pos_signatures_hash.data[5] ^= 1;
  changed[11].pos_body.key_announcements.push_back(b.pos_body.key_announcements[0]);
  changed[12].pos_txs_weight += 1;
  changed[13].pos_history.clear();
  for (size_t i = 0; i < changed.size(); ++i)
  {
    changed[i].invalidate_hashes();
    ASSERT_FALSE(get_block_hash(changed[i]) == id) << i;
  }
  // The id stands for the signatures in the body by their hash, so that they can go without it changing. The proposer signs
  // the id, and nothing in the block says anything of that signature.
  std::vector<block> resigned(7, b);
  resigned[0].pos_signature.data[0] ^= 1;
  resigned[1].pos_body.attestations[0].signatures[0].data[899] ^= 1;
  resigned[2].pos_body.key_announcements[0].keys.signature.data[1] ^= 1;
  resigned[3].pos_body.voluntary_exits[0].signature.data[2] ^= 1;
  resigned[4].pos_body.proposer_slashings[0].signed_header_2.signature.data[3] ^= 1;
  resigned[5].pos_body.attester_slashings[0].vote_1.signature.data[4] ^= 1;
  resigned[6].pos_body.attester_slashings[0].vote_2.keys.push_back(b.pos_body.key_announcements[0].keys);
  for (size_t i = 0; i < resigned.size(); ++i)
  {
    resigned[i].invalidate_hashes();
    ASSERT_TRUE(get_block_hash(resigned[i]) == id) << i;
    ASSERT_NE(block_to_blob(resigned[i]), blob) << i;
    ASSERT_EQ(are_pos_signatures_the_blocks(resigned[i]), i == 0) << i;
    set_pos_signatures_hash(resigned[i]);
    ASSERT_TRUE(are_pos_signatures_the_blocks(resigned[i])) << i;
    resigned[i].invalidate_hashes();
    ASSERT_EQ(get_block_hash(resigned[i]) == id, i == 0) << i;
  }
  // (what a deposit is signed with stays: it is what makes the deposit one)
  block other_deposit = b;
  other_deposit.pos_body.deposits[0].signature.data[0] ^= 1;
  other_deposit.invalidate_hashes();
  ASSERT_FALSE(get_block_hash(other_deposit) == id);

  // the block without its signatures
  const blobdata bare_blob = block_to_blob_without_pos_signatures(b);
  ASSERT_LT(bare_blob.size() + signatures_size - 1620, blob.size());
  block bare;
  ASSERT_TRUE(parse_and_validate_block_from_blob(bare_blob, bare));
  ASSERT_TRUE(has_pos_signatures(b));
  ASSERT_FALSE(has_pos_signatures(bare));
  ASSERT_TRUE(get_block_hash(bare) == id);
  ASSERT_EQ(block_to_blob(bare), bare_blob);
  ASSERT_EQ(block_to_blob_without_pos_signatures(bare), bare_blob);
  ASSERT_TRUE(bare.pos_body.attestations[0].signatures.empty());
  ASSERT_TRUE(bare.pos_body.attestations[0].aggregation_bits == b.pos_body.attestations[0].aggregation_bits);
  ASSERT_TRUE(bare.pos_body.deposits[0] == b.pos_body.deposits[0]);
  ASSERT_FALSE(are_pos_signatures_the_blocks(bare));
  // and it is the whole one up to where they begin (the database puts the two together again, see add_pos_signatures())
  ASSERT_EQ(bare_blob.back(), '\0');
  ASSERT_EQ(blob.substr(0, bare_blob.size() - 1), bare_blob.substr(0, bare_blob.size() - 1));
  // a part of the signatures is no form of a block
  block partly = b;
  partly.pos_signature.data.clear();
  ASSERT_FALSE(has_pos_signatures(partly));
  ASSERT_TRUE(parse_and_validate_block_from_blob(block_to_blob(partly), parsed));
  ASSERT_EQ(block_to_blob(parsed), bare_blob);

  // a block that ends before its signature, and one with bytes behind it
  ASSERT_FALSE(parse_and_validate_block_from_blob(blob.substr(0, blob.size() - 1), parsed));
  ASSERT_FALSE(parse_and_validate_block_from_blob(blob + std::string(1, '\0'), parsed));
  // the bytes of an older block under the new version number are no block
  blobdata old_blob = block_to_blob(old);
  ASSERT_EQ((unsigned char)old_blob[0], HF_VERSION_PROOF_OF_STAKE);
  old_blob[0] = (char)HF_VERSION_ETH_POS;
  ASSERT_FALSE(parse_and_validate_block_from_blob(old_blob, parsed));
}

// The other forms that blocks are written in, JSON and Boost's archives: with the signatures, and without them
TEST(pos_block, other_forms_of_a_block_carry_every_field)
{
  const block whole = make_test_block(HF_VERSION_ETH_POS);
  block bare;
  ASSERT_TRUE(parse_and_validate_block_from_blob(block_to_blob_without_pos_signatures(whole), bare));
  for (const block *b: {&whole, (const block*)&bare})
  {
    const blobdata blob = block_to_blob(*b);

    epee::byte_stream buffer;
    {
      rapidjson::Writer<epee::byte_stream> dest{buffer};
      cryptonote::json::toJsonValue(dest, *b);
    }
    rapidjson::Document doc;
    doc.Parse(reinterpret_cast<const char*>(buffer.data()), buffer.size());
    ASSERT_FALSE(doc.HasParseError());
    block from_json;
    ASSERT_NO_THROW(cryptonote::json::fromJsonValue(doc, from_json));
    ASSERT_EQ(block_to_blob(from_json), blob);
    ASSERT_EQ(has_pos_signatures(from_json), has_pos_signatures(*b));
    // signatures that do not fit the body: none for a block that has its own, and half a byte more
    for (const char *wrong: {"", "0"})
    {
      const std::string signatures = doc["pos_signatures"].GetString();
      if (b == &bare && !*wrong)
        continue;
      rapidjson::Document other;
      other.CopyFrom(doc, other.GetAllocator());
      const std::string changed = *wrong ? signatures + wrong : std::string();
      other["pos_signatures"].SetString(changed.c_str(), changed.size(), other.GetAllocator());
      block none;
      ASSERT_ANY_THROW(cryptonote::json::fromJsonValue(other, none));
    }

    std::stringstream stream;
    {
      boost::archive::portable_binary_oarchive out(stream);
      out << *b;
    }
    block from_archive;
    {
      boost::archive::portable_binary_iarchive in(stream);
      in >> from_archive;
    }
    ASSERT_EQ(block_to_blob(from_archive), blob);
  }
}

// The signatures of a body are written without a word of what they belong to: the body itself says that.
TEST(pos_block, signatures_are_read_into_their_body_only)
{
  const block b = make_test_block(HF_VERSION_ETH_POS);
  std::string blob;
  ASSERT_TRUE(pos::signatures_to_blob(b.pos_body, blob));
  pos::block_body bare = b.pos_body;
  bare.drop_signatures();
  // (without them there is nothing to write out)
  std::string none;
  ASSERT_FALSE(pos::signatures_to_blob(bare, none));
  ASSERT_TRUE(pos::signatures_hash(bare) == crypto::null_hash);

  pos::block_body body = bare;
  ASSERT_TRUE(pos::signatures_from_blob(blob, body));
  ASSERT_TRUE(pos::signatures_hash(body) == b.pos_signatures_hash);
  // not a byte more or less
  body = bare;
  ASSERT_FALSE(pos::signatures_from_blob(blob + std::string(1, '\0'), body));
  for (size_t less: {(size_t)1, (size_t)900, blob.size()})
  {
    body = bare;
    ASSERT_FALSE(pos::signatures_from_blob(blob.substr(0, blob.size() - less), body)) << less;
  }
  // a body with a voter more or less, or with one more of anything else
  std::vector<pos::block_body> others(5, bare);
  others[0].attestations[0].aggregation_bits.set(4);
  others[1].attestations.clear();
  others[2].attestations.push_back(others[2].attestations[0]);
  others[3].voluntary_exits.push_back(others[3].voluntary_exits[0]);
  others[4].key_announcements.clear();
  for (size_t i = 0; i < others.size(); ++i)
    ASSERT_FALSE(pos::signatures_from_blob(blob, others[i])) << i;

  // the keys that a vote of a proof was signed with: nothing, or one announcement
  pos::block_body proof;
  proof.attester_slashings.push_back(b.pos_body.attester_slashings[0]);
  const pos::announced_keys keys = b.pos_body.key_announcements[0].keys;
  for (size_t n = 0; n < 4; ++n)
  {
    pos::hash_signature first = proof.attester_slashings[0].vote_1.signature, second = proof.attester_slashings[0].vote_2.signature;
    std::string bytes = t_serializable_object_to_blob(first) + std::string(1, (char)n);
    for (size_t i = 0; i < n; ++i)
      bytes += t_serializable_object_to_blob(keys);
    bytes += t_serializable_object_to_blob(second) + std::string(1, '\0');
    pos::block_body read = proof;
    read.drop_signatures();
    ASSERT_EQ(pos::signatures_from_blob(bytes, read), n <= 1) << n;
    proof.attester_slashings[0].vote_1.keys.assign(n, keys);
    std::string written;
    ASSERT_EQ(pos::signatures_to_blob(proof, written), n <= 1) << n;
    if (n <= 1)
    {
      ASSERT_EQ(written, bytes) << n;
      ASSERT_TRUE(pos::signatures_hash(read) == pos::signatures_hash(proof)) << n;
    }
  }
}

TEST(pos_tx, stake_payment)
{
  // coins that reach the stake address are a stake only as a deposit that holds
  const pos::config c = pos::test_config();
  const account_base owner = make_account(), someone = make_account();
  const pos::withdrawal_address withdrawal = to_withdrawal(owner.get_keys().m_account_address);
  const account_public_address &stake = get_pos_stake_address();
  const account_public_address &change = someone.get_keys().m_account_address;
  const std::shared_ptr<const pos::long_term_key> key = test_validator_key(5, c);
  std::vector<uint8_t> extra;
  ASSERT_TRUE(make_pos_deposit_extra(*key, withdrawal, c, extra));
  ASSERT_TRUE(is_pos_deposit_extra(extra));
  ASSERT_FALSE(is_pos_deposit_extra(std::vector<uint8_t>()));
  ASSERT_FALSE(is_pos_deposit_extra(std::vector<uint8_t>(extra.begin(), extra.end() - 1)));
  ASSERT_FALSE(is_pos_deposit_extra(std::vector<uint8_t>(extra.begin(), extra.begin() + 3)));
  {
    // another nonce, and one that is a deposit's by its first byte but holds no address
    std::vector<uint8_t> other = extra;
    other[3] ^= 1;
    ASSERT_FALSE(is_pos_deposit_extra(other));
    ASSERT_FALSE(is_pos_deposit_extra({TX_EXTRA_NONCE, 2, TX_EXTRA_NONCE_STAKE_DEPOSIT, 7}));
  }
  ASSERT_TRUE(is_pos_stake_address(stake));
  ASSERT_FALSE(is_pos_stake_address(change));
  std::string why;

  for (uint8_t type: {rct::RCTTypeBulletproof, rct::RCTTypeTax})
  {
    // a payment to someone else, and a deposit that holds (with change)
    ASSERT_TRUE(check_pos_stake_payment(make_test_tx({}, make_tx_key(), {{change, 5}, {change, 7}}, type), c, why)) << why;
    const transaction good = make_test_tx(extra, make_tx_key(), {{change, 5}, {stake, c.min_deposit_amount}}, type);
    ASSERT_TRUE(is_pos_deposit_extra(good.extra));
    ASSERT_TRUE(check_pos_stake_payment(good, c, why)) << why;
    ASSERT_TRUE(why.empty());

    // a payment to the stake address without a deposit field
    ASSERT_FALSE(check_pos_stake_payment(make_test_tx({}, make_tx_key(), {{change, 5}, {stake, c.min_deposit_amount}}, type), c, why));
    ASSERT_NE(why.find("is no deposit"), std::string::npos) << why;
    // a deposit field, and another amount
    ASSERT_FALSE(check_pos_stake_payment(make_test_tx(extra, make_tx_key(), {{stake, c.min_deposit_amount + 1}}, type), c, why));
    ASSERT_NE(why.find("is no deposit"), std::string::npos) << why;
    ASSERT_FALSE(check_pos_stake_payment(make_test_tx(extra, make_tx_key(), {{stake, c.min_deposit_amount / 2}, {stake, c.min_deposit_amount / 2 + 1}}, type), c, why));
    // the amount in two outputs is a deposit
    ASSERT_TRUE(check_pos_stake_payment(make_test_tx(extra, make_tx_key(), {{stake, c.min_deposit_amount / 2}, {stake, c.min_deposit_amount - c.min_deposit_amount / 2}}, type), c, why)) << why;

    // a signature that is not the key's for this payout address
    {
      std::vector<uint8_t> forged;
      pos::hash_signature signature;
      pos::withdrawal_address elsewhere = to_withdrawal(change);
      ASSERT_TRUE(key->sign_deposit(pos::deposit_signing_root(key->public_key(), elsewhere, c), signature));
      make_pos_deposit_extra(key->public_key(), withdrawal, signature, forged);
      const transaction tx = make_test_tx(forged, make_tx_key(), {{stake, c.min_deposit_amount}}, type);
      pos::deposit d;
      ASSERT_TRUE(get_pos_deposit_from_tx(tx, c, d));
      ASSERT_FALSE(check_pos_stake_payment(tx, c, why));
      ASSERT_NE(why.find("signature"), std::string::npos) << why;
      // and on another network the signature of this one does not hold
      pos::config c2 = c;
      c2.network_id[0] ^= 1;
      ASSERT_FALSE(check_pos_stake_payment(good, c2, why));
    }

    // a deposit with one more output to the stake address whose amount cannot be read
    {
      transaction tx = make_test_tx(extra, make_tx_key(), {{stake, c.min_deposit_amount}, {stake, 3}}, type);
      tx.rct_signatures.ecdhInfo[1].amount.bytes[0] ^= 1;
      pos::deposit d;
      ASSERT_TRUE(get_pos_deposit_from_tx(tx, c, d));
      ASSERT_EQ(d.amount, c.min_deposit_amount);
      ASSERT_FALSE(check_pos_stake_payment(tx, c, why));
      ASSERT_NE(why.find("cannot be read"), std::string::npos) << why;
    }

    // outputs found with an additional transaction key, as a wallet makes them when it pays subaddresses
    {
      transaction tx = make_test_tx(extra, make_tx_key(), {{change, 5}, {change, 6}}, type);
      std::vector<crypto::public_key> additional;
      for (size_t i = 0; i < tx.vout.size(); ++i)
      {
        const crypto::secret_key r = make_tx_key();
        crypto::public_key R;
        ASSERT_TRUE(crypto::secret_key_to_public_key(r, R));
        additional.push_back(R);
        if (i != 1)
          continue;
        crypto::key_derivation derivation;
        crypto::public_key out_key;
        ASSERT_TRUE(crypto::generate_key_derivation(stake.m_view_public_key, r, derivation));
        ASSERT_TRUE(crypto::derive_public_key(derivation, i, stake.m_spend_public_key, out_key));
        boost::get<txout_to_key>(tx.vout[i].target).key = out_key;
      }
      ASSERT_TRUE(check_pos_stake_payment(tx, c, why)) << why;     // (the additional keys are not in its extra yet)
      ASSERT_TRUE(add_additional_tx_pub_keys_to_extra(tx.extra, additional));
      ASSERT_FALSE(check_pos_stake_payment(tx, c, why));
      ASSERT_NE(why.find("additional public keys"), std::string::npos) << why;
    }
  }

  // a transaction of the first version, whose amounts are in the clear
  ASSERT_FALSE(check_pos_stake_payment(make_test_tx({}, make_tx_key(), {{stake, c.min_deposit_amount}}, 0, 1), c, why));
  ASSERT_TRUE(check_pos_stake_payment(make_test_tx(extra, make_tx_key(), {{stake, c.min_deposit_amount}}, 0, 1), c, why)) << why;

  // a miner transaction is judged by the rules of the miner transaction
  {
    transaction tx = make_test_tx({}, make_tx_key(), {{stake, c.min_deposit_amount}}, rct::RCTTypeNull, 2);
    txin_gen gen;
    gen.height = 7;
    tx.vin.clear();
    tx.vin.push_back(gen);
    ASSERT_TRUE(check_pos_stake_payment(tx, c, why)) << why;
  }
}
