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


#include <cstring>

#include "pos_tx.h"
#include "pos/pos_state.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_basic/tx_extra.h"
#include "cryptonote_config.h"
#include "ringct/rctOps.h"
#include "common/varint.h"
#include "string_tools.h"

extern "C"
{
#include "crypto/crypto-ops.h"
}

#undef RAPIDLY_DEFAULT_LOG_CATEGORY
#define RAPIDLY_DEFAULT_LOG_CATEGORY "pos"

namespace cryptonote
{
  namespace
  {
    // The texts that the keys of the stake address and of the miner transactions are made of.
    // Changing one of them changes the rules of the chain.
    const char stake_spend_text[] = "Rapd proof of stake: stake address, spend key";
    const char stake_view_text[] = "Rapd proof of stake: stake address, view key";
    const char miner_tx_key_text[] = "Rapd proof of stake: miner transaction key";
    const char mother_output_text[] = "Rapd mother output";
    const char test_mother_text[] = "Rapd test mother wallet";

    // what a deposit's field holds before the signature: the deposit tag, the key, the address
    const size_t deposit_head_size = 1 + sizeof(pos::validator_public_key) + 2 * sizeof(crypto::public_key);

    // the first bytes of a deposit's extra for a field of this size: nonce tag, the size, deposit tag
    std::vector<uint8_t> get_deposit_prefix(size_t nonce_size)
    {
      std::vector<uint8_t> prefix(1, TX_EXTRA_NONCE);
      tools::write_varint(std::back_inserter(prefix), nonce_size);
      prefix.push_back(TX_EXTRA_NONCE_STAKE_DEPOSIT);
      return prefix;
    }

    struct stake_address_keys
    {
      account_public_address address;
      crypto::secret_key view_secret_key;

      stake_address_keys()
      {
        // the spend key: eight times the point that the hash of the text maps to, as key images
        // are made. A secret key for it would be a discrete logarithm that nobody has computed.
        crypto::hash seed;
        crypto::cn_fast_hash(stake_spend_text, sizeof(stake_spend_text) - 1, seed);
        ge_p3 point;
        rct::hash_to_p3(point, rct::hash2rct(seed));
        ge_p3_tobytes(reinterpret_cast<unsigned char*>(&address.m_spend_public_key), &point);

        crypto::hash_to_scalar(stake_view_text, sizeof(stake_view_text) - 1, view_secret_key);
        if (!crypto::secret_key_to_public_key(view_secret_key, address.m_view_public_key))
          throw std::runtime_error("failed to make the view key of the stake address");
      }
    };

    const stake_address_keys &stake_keys()
    {
      static const stake_address_keys keys;
      return keys;
    }

    enum class stake_output { none, readable, unreadable };

    // Whether output `index` of a transaction is an output for the stake address (by this
    // derivation), and what it pays: the amount in the clear for transactions of version 1, the
    // amount that the output's commitment holds otherwise.
    stake_output read_stake_output(const transaction &tx, size_t index, const crypto::key_derivation &derivation, uint64_t &amount)
    {
      amount = 0;
      const tx_out &out = tx.vout[index];
      if (out.target.type() != typeid(txout_to_key))
        return stake_output::none;
      crypto::public_key expected;
      if (!crypto::derive_public_key(derivation, index, stake_keys().address.m_spend_public_key, expected))
        return stake_output::none;
      if (expected != boost::get<txout_to_key>(out.target).key)
        return stake_output::none;

      if (tx.version == 1)
      {
        amount = out.amount;
        return stake_output::readable;
      }

      const rct::rctSig &rv = tx.rct_signatures;
      if (rv.type != rct::RCTTypeFull && rv.type != rct::RCTTypeSimple && rv.type != rct::RCTTypeBulletproof && rv.type != rct::RCTTypeTax)
        return stake_output::unreadable;
      if (index >= rv.ecdhInfo.size() || index >= rv.outPk.size())
        return stake_output::unreadable;

      // the amount and its mask, as the sender encrypted them for the holder of the view key
      crypto::secret_key shared;
      crypto::derivation_to_scalar(derivation, index, shared);
      // (a tax transaction keeps 8 bytes of the amount and makes the mask from the amount key)
      rct::ecdhTuple info = rv.ecdhInfo[index];
      rct::ecdhDecode(info, rct::sk2rct(shared), rv.type == rct::RCTTypeTax);
      if (sc_check(info.mask.bytes) != 0 || sc_check(info.amount.bytes) != 0)
        return stake_output::unreadable;
      // they count only if they open the commitment that the transaction's sums were checked with
      rct::key commitment;
      rct::addKeys2(commitment, info.mask, info.amount, rct::H);
      if (!rct::equalKeys(commitment, rv.outPk[index].mask))
        return stake_output::unreadable;
      for (size_t i = 8; i < 32; ++i)
        if (info.amount.bytes[i] != 0)
          return stake_output::unreadable;
      for (size_t i = 0; i < 8; ++i)
        amount |= (uint64_t)info.amount.bytes[i] << (8 * i);
      return stake_output::readable;
    }

    // What output `index` of a transaction pays, if it is an output for the stake address. 0 if it
    // is no such output or the amount cannot be read.
    uint64_t get_stake_output_amount(const transaction &tx, size_t index, const crypto::key_derivation &derivation)
    {
      uint64_t amount;
      return read_stake_output(tx, index, derivation, amount) == stake_output::readable ? amount : 0;
    }
  }
  //---------------------------------------------------------------
  const account_public_address &get_pos_stake_address()
  {
    return stake_keys().address;
  }
  //---------------------------------------------------------------
  pos::config get_pos_network_config(network_type nettype)
  {
    pos::config c = pos::mainnet_config();
    const boost::uuids::uuid network_id = get_config(nettype).NETWORK_ID;
    static_assert(sizeof(c.network_id) == sizeof(network_id.data), "the network id has 16 bytes");
    memcpy(c.network_id, network_id.data, sizeof(c.network_id));
    // the start that the program names for the network; not set: proof of stake is off
    c.deposit_start_height = 0;
    c.start_height = get_config(nettype).POS_START_HEIGHT;
    c.genesis_time = c.start_height != 0 ? get_config(nettype).POS_GENESIS_TIME : 0;
    return c;
  }
  //---------------------------------------------------------------
  bool get_pos_network_start(network_type nettype, const pos::config &c, crypto::hash &parent_id, std::vector<pos::deposit> &validators, std::string &err)
  {
    parent_id = crypto::null_hash;
    validators.clear();
    const config_t &settings = get_config(nettype);
    if (settings.POS_START_PARENT_ID.size() != 2 * sizeof(crypto::hash) || !epee::string_tools::hex_to_pod(settings.POS_START_PARENT_ID, parent_id) || parent_id == crypto::null_hash)
    {
      err = "POS_START_PARENT_ID is not the id of a block (64 hex characters)";
      return false;
    }
    validators.reserve(settings.POS_GENESIS_VALIDATORS.size());
    for (size_t i = 0; i < settings.POS_GENESIS_VALIDATORS.size(); ++i)
    {
      pos::deposit d;
      std::string why;
      if (!parse_pos_genesis_entry(nettype, settings.POS_GENESIS_VALIDATORS[i], c, d, why))
      {
        err = "POS_GENESIS_VALIDATORS, entry " + std::to_string(i + 1) + ": " + why;
        return false;
      }
      validators.push_back(d);
    }
    return true;
  }
  //---------------------------------------------------------------
  bool make_pos_genesis_entry(network_type nettype, const pos::long_term_key &validator_key, const account_public_address &payout, const pos::config &c, std::string &entry)
  {
    pos::deposit d;
    d.pubkey = validator_key.public_key();
    d.withdrawal.spend = payout.m_spend_public_key;
    d.withdrawal.view = payout.m_view_public_key;
    if (!validator_key.sign_deposit(pos::deposit_signing_root(d.pubkey, d.withdrawal, c), d.signature))
      return false;
    entry = epee::string_tools::pod_to_hex(d.pubkey) + ":" + get_account_address_as_str(nettype == FAKECHAIN ? MAINNET : nettype, false, payout) + ":" + epee::string_tools::buff_to_hex_nodelimer(d.signature.data);
    return true;
  }
  //---------------------------------------------------------------
  bool parse_pos_genesis_entry(network_type nettype, const std::string &entry, const pos::config &c, pos::deposit &d, std::string &err)
  {
    const size_t first = entry.find(':'), second = first == std::string::npos ? std::string::npos : entry.find(':', first + 1);
    if (second == std::string::npos || entry.find(':', second + 1) != std::string::npos)
    {
      err = "not of the form <validator key>:<payout address>:<signature>";
      return false;
    }
    const std::string key = entry.substr(0, first), address = entry.substr(first + 1, second - first - 1), signature = entry.substr(second + 1);
    if (key.size() != 2 * sizeof(d.pubkey) || !epee::string_tools::hex_to_pod(key, d.pubkey))
    {
      err = "the validator key is not 96 hex characters";
      return false;
    }
    address_parse_info info;
    if (!get_account_address_from_str(info, nettype == FAKECHAIN ? MAINNET : nettype, address) || info.is_subaddress || info.has_payment_id)
    {
      err = "the payout address is not a standard address of this network";
      return false;
    }
    const size_t signature_size = pos::long_term_parameters(c).signature_size();
    if (signature.size() != 2 * signature_size || !epee::string_tools::parse_hexstr_to_binbuff(signature, d.signature.data))
    {
      err = "the signature is not " + std::to_string(2 * signature_size) + " hex characters";
      return false;
    }
    d.withdrawal.spend = info.address.m_spend_public_key;
    d.withdrawal.view = info.address.m_view_public_key;
    d.amount = c.min_activation_balance;
    return true;
  }
  //---------------------------------------------------------------
  const crypto::secret_key &get_pos_stake_view_secret_key()
  {
    return stake_keys().view_secret_key;
  }
  //---------------------------------------------------------------
  size_t get_pos_deposit_nonce_size(const pos::config &c)
  {
    return deposit_head_size + pos::long_term_parameters(c).signature_size();
  }
  //---------------------------------------------------------------
  size_t get_pos_deposit_tx_key_offset(const pos::config &c)
  {
    const size_t nonce_size = get_pos_deposit_nonce_size(c);
    return get_deposit_prefix(nonce_size).size() - 1 + nonce_size;
  }
  //---------------------------------------------------------------
  void make_pos_deposit_extra(const pos::validator_public_key &pubkey, const pos::withdrawal_address &withdrawal, const pos::hash_signature &signature, std::vector<uint8_t> &extra)
  {
    extra = get_deposit_prefix(deposit_head_size + signature.data.size());
    extra.insert(extra.end(), pubkey.data, pubkey.data + sizeof(pubkey.data));
    const uint8_t *spend = reinterpret_cast<const uint8_t*>(&withdrawal.spend);
    extra.insert(extra.end(), spend, spend + sizeof(crypto::public_key));
    const uint8_t *view = reinterpret_cast<const uint8_t*>(&withdrawal.view);
    extra.insert(extra.end(), view, view + sizeof(crypto::public_key));
    extra.insert(extra.end(), signature.data.begin(), signature.data.end());
  }
  //---------------------------------------------------------------
  bool make_pos_deposit_extra(const pos::long_term_key &validator_key, const pos::withdrawal_address &withdrawal, const pos::config &c, std::vector<uint8_t> &extra)
  {
    const pos::validator_public_key pubkey = validator_key.public_key();
    pos::hash_signature signature;
    if (!validator_key.sign_deposit(pos::deposit_signing_root(pubkey, withdrawal, c), signature))
      return false;
    make_pos_deposit_extra(pubkey, withdrawal, signature, extra);
    return true;
  }
  //---------------------------------------------------------------
  bool get_pos_deposit_from_tx(const transaction &tx, const pos::config &c, pos::deposit &d)
  {
    const std::vector<uint8_t> &extra = tx.extra;
    const size_t nonce_size = get_pos_deposit_nonce_size(c);
    const std::vector<uint8_t> prefix = get_deposit_prefix(nonce_size);
    const size_t tx_key_offset = prefix.size() - 1 + nonce_size;
    if (extra.size() < tx_key_offset + 1 + sizeof(crypto::public_key))
      return false;
    if (memcmp(extra.data(), prefix.data(), prefix.size()) != 0)
      return false;
    if (extra[tx_key_offset] != TX_EXTRA_TAG_PUBKEY)
      return false;
    // a miner transaction cannot deposit
    if (tx.vin.empty() || tx.vin[0].type() != typeid(txin_to_key))
      return false;

    const uint8_t *p = extra.data() + prefix.size();
    memcpy(d.pubkey.data, p, sizeof(d.pubkey.data));
    p += sizeof(d.pubkey.data);
    memcpy(&d.withdrawal.spend, p, sizeof(crypto::public_key));
    p += sizeof(crypto::public_key);
    memcpy(&d.withdrawal.view, p, sizeof(crypto::public_key));
    p += sizeof(crypto::public_key);
    d.signature.data.assign(reinterpret_cast<const char*>(p), nonce_size - deposit_head_size);
    crypto::public_key tx_pub_key;
    memcpy(&tx_pub_key, extra.data() + tx_key_offset + 1, sizeof(crypto::public_key));

    // payouts are made by deriving output keys from the withdrawal address: both keys have to be
    // points of the curve, or no miner transaction could be built once this validator is paid
    if (!crypto::check_key(d.withdrawal.spend) || !crypto::check_key(d.withdrawal.view))
      return false;

    crypto::key_derivation derivation;
    if (!crypto::generate_key_derivation(tx_pub_key, stake_keys().view_secret_key, derivation))
      return false;

    uint64_t amount = 0;
    for (size_t i = 0; i < tx.vout.size(); ++i)
    {
      const uint64_t a = get_stake_output_amount(tx, i, derivation);
      if (a > UINT64_MAX - amount)
        return false;
      amount += a;
    }
    if (amount == 0 || amount < c.min_deposit_amount || amount > c.max_deposit_amount)
      return false;
    d.amount = amount;
    return true;
  }
  //---------------------------------------------------------------
  bool is_pos_stake_address(const account_public_address &address)
  {
    return address == stake_keys().address;
  }
  //---------------------------------------------------------------
  bool is_pos_deposit_extra(const std::vector<uint8_t> &extra)
  {
    // (the deposit field alone: the wallet passes it before the transaction's public key is put behind it)
    if (extra.empty() || extra[0] != TX_EXTRA_NONCE)
      return false;
    size_t nonce_size = 0;
    const int read = tools::read_varint(extra.begin() + 1, extra.end(), nonce_size);
    return read > 0 && nonce_size >= deposit_head_size && extra.size() - 1 - read >= nonce_size && extra[1 + read] == TX_EXTRA_NONCE_STAKE_DEPOSIT;
  }
  //---------------------------------------------------------------
  bool check_pos_stake_payment(const transaction &tx, const pos::config &c, std::string &why)
  {
    why.clear();
    if (tx.vin.empty() || tx.vin[0].type() == typeid(txin_gen))
      return true;

    // the outputs for the stake address that the keys of the extra find: with the transaction
    // public key (the first one of the extra), and with the additional key of the output's index
    size_t found = 0, found_by_additional = 0, unreadable = 0;
    const crypto::public_key tx_pub_key = get_tx_pub_key_from_extra(tx);
    crypto::key_derivation derivation;
    if (tx_pub_key != crypto::null_pkey && crypto::generate_key_derivation(tx_pub_key, stake_keys().view_secret_key, derivation))
    {
      for (size_t i = 0; i < tx.vout.size(); ++i)
      {
        uint64_t amount;
        const stake_output o = read_stake_output(tx, i, derivation, amount);
        if (o != stake_output::none)
          ++found;
        if (o == stake_output::unreadable)
          ++unreadable;
      }
    }
    const std::vector<crypto::public_key> additional = get_additional_tx_pub_keys_from_extra(tx);
    for (size_t i = 0; i < additional.size() && i < tx.vout.size(); ++i)
    {
      crypto::key_derivation additional_derivation;
      if (!crypto::generate_key_derivation(additional[i], stake_keys().view_secret_key, additional_derivation))
        continue;
      uint64_t amount;
      if (read_stake_output(tx, i, additional_derivation, amount) != stake_output::none)
        ++found_by_additional;
    }
    if (found == 0 && found_by_additional == 0)
      return true;

    if (found_by_additional != 0)
    {
      why = "pays the stake address in an output that no deposit counts (one of the transaction's additional public keys finds it): the coins would be lost";
      return false;
    }
    pos::deposit d;
    if (!get_pos_deposit_from_tx(tx, c, d))
    {
      why = c.min_deposit_amount == c.max_deposit_amount
          ? "pays the stake address and is no deposit (a deposit has a deposit field and pays exactly " + print_money(c.min_deposit_amount) + "): the coins would be lost"
          : "pays the stake address and is no deposit (a deposit has a deposit field and pays " + print_money(c.min_deposit_amount) + " to " + print_money(c.max_deposit_amount) + "): the coins would be lost";
      return false;
    }
    if (unreadable != 0)
    {
      why = "pays the stake address in an output whose amount cannot be read, which the deposit does not count: the coins would be lost";
      return false;
    }
    if (!pos::is_valid_deposit_signature(d, c))
    {
      why = "makes a deposit whose signature is not the validator key's signature for its payout address on this network: the coins would be lost";
      return false;
    }
    return true;
  }
  //---------------------------------------------------------------
  crypto::secret_key get_pos_miner_tx_key(uint64_t height, const crypto::hash &prev_id)
  {
    std::string data(miner_tx_key_text, sizeof(miner_tx_key_text) - 1);
    data.append(prev_id.data, sizeof(prev_id.data));
    for (size_t i = 0; i < 8; ++i)
      data.push_back((char)((height >> (8 * i)) & 0xff));
    crypto::secret_key key;
    crypto::hash_to_scalar(data.data(), data.size(), key);
    return key;
  }
  //---------------------------------------------------------------
  bool construct_pos_miner_tx(uint64_t height, const crypto::hash &prev_id, const pos::block_payouts &payouts, const pos::withdrawal_address &mother_address, uint64_t fee_amount, const pos::withdrawal_address &fee_address, transaction &tx)
  {
    tx.set_null();
    tx.version = 2;
    tx.unlock_time = height + CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW;

    txin_gen in;
    in.height = height;
    tx.vin.push_back(in);

    const crypto::secret_key tx_key = get_pos_miner_tx_key(height, prev_id);
    crypto::public_key tx_pub_key;
    CHECK_AND_ASSERT_MES(crypto::secret_key_to_public_key(tx_key, tx_pub_key), false, "failed to make the key of a proof of stake miner transaction");
    add_tx_pub_key_to_extra(tx, tx_pub_key);

    const auto add_output = [&tx, &tx_key](const pos::withdrawal_address &address, uint64_t amount) -> bool
    {
      crypto::key_derivation derivation;
      crypto::public_key out_key;
      if (!crypto::generate_key_derivation(address.view, tx_key, derivation))
        return false;
      if (!crypto::derive_public_key(derivation, tx.vout.size(), address.spend, out_key))
        return false;
      txout_to_key target;
      target.key = out_key;
      tx_out out;
      out.amount = amount;
      out.target = target;
      tx.vout.push_back(out);
      return true;
    };

    for (const pos::withdrawal &w: payouts.withdrawals)
      CHECK_AND_ASSERT_MES(add_output(w.address, w.amount), false, "failed to make the output of payout " << w.index << " to validator " << w.validator_index);
    if (payouts.stake_tax > 0)
    {
      // a mother output, whose commitment has the public mask of this height
      txout_to_key target;
      try
      {
        target.key = get_mother_output_key(get_stake_tax_output_commitment(height, payouts.stake_tax), mother_address.spend);
      }
      catch (const std::exception &e)
      {
        LOG_ERROR("failed to make the output with the tax on the coins at stake: " << e.what());
        return false;
      }
      CHECK_AND_ASSERT_MES(add_stake_tax_output_mark(tx, tx.vout.size()), false, "failed to name the output with the tax on the coins at stake");
      tx_out out;
      out.amount = payouts.stake_tax;
      out.target = target;
      tx.vout.push_back(out);
    }
    if (fee_amount > 0)
      CHECK_AND_ASSERT_MES(add_output(fee_address, fee_amount), false, "failed to make the fee output of a proof of stake miner transaction");

    tx.invalidate_hashes();
    return true;
  }
  //---------------------------------------------------------------
  void get_pos_test_mother_keys(crypto::secret_key &spend, crypto::secret_key &view)
  {
    crypto::hash_to_scalar(test_mother_text, sizeof(test_mother_text) - 1, spend);
    // as account_base::generate makes the view key of a wallet that is restored from its spend key
    crypto::hash_to_scalar(&spend, sizeof(spend), view);
  }
  //---------------------------------------------------------------
  bool get_pos_mother_address(network_type nettype, account_public_address &address)
  {
    if (nettype == MAINNET)
    {
      address_parse_info info;
      if (::config::MOTHER_ADDRESS[0] == 0 || !get_account_address_from_str(info, MAINNET, ::config::MOTHER_ADDRESS) || info.is_subaddress || info.has_payment_id)
        return false;
      address = info.address;
      return true;
    }
    crypto::secret_key spend, view;
    get_pos_test_mother_keys(spend, view);
    const bool ok = crypto::secret_key_to_public_key(spend, address.m_spend_public_key) && crypto::secret_key_to_public_key(view, address.m_view_public_key);
    memwipe(&spend, sizeof(spend));
    memwipe(&view, sizeof(view));
    return ok;
  }
  //---------------------------------------------------------------
  crypto::secret_key get_mother_output_secret_offset(const rct::key &commitment)
  {
    unsigned char data[sizeof(mother_output_text) - 1 + sizeof(commitment.bytes)];
    memcpy(data, mother_output_text, sizeof(mother_output_text) - 1);
    memcpy(data + sizeof(mother_output_text) - 1, commitment.bytes, sizeof(commitment.bytes));
    crypto::secret_key offset;
    crypto::hash_to_scalar(data, sizeof(data), offset);
    return offset;
  }
  //---------------------------------------------------------------
  crypto::public_key get_mother_output_key(const rct::key &commitment, const crypto::public_key &mother_spend)
  {
    const rct::key offset = rct::scalarmultBase(rct::sk2rct(get_mother_output_secret_offset(commitment)));
    return rct::rct2pk(rct::addKeys(offset, rct::pk2rct(mother_spend)));
  }
  //---------------------------------------------------------------
  bool is_mother_output(const crypto::public_key &key, const rct::key &commitment, const crypto::public_key &mother_spend)
  {
    try
    {
      return get_mother_output_key(commitment, mother_spend) == key;
    }
    catch (const std::exception &e)
    {
      return false;
    }
  }
  //---------------------------------------------------------------
  bool is_pos_mother_spend_key(network_type nettype, const crypto::public_key &spend)
  {
    account_public_address address;
    if (get_pos_mother_address(nettype, address) && address.m_spend_public_key == spend)
      return true;
    return get_pos_mother_address(TESTNET, address) && address.m_spend_public_key == spend;
  }
}
