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

#include <cstdint>
#include <vector>

#include "cryptonote_basic/cryptonote_basic.h"
#include "pos/pos_types.h"
#include "pos/validator_keys.h"

// The two kinds of transactions that tie the coins to the proof of stake: the deposit, with which
// coins become stake of a validator, and the miner transaction of a proof of stake block, which
// pays rewards and returned stakes out again.
//
// Everything in this file but the two make_ functions is a rule of the chain: every node has to
// come to the same result for the same transaction, so none of it may depend on anything but the
// bytes of the transaction.

namespace cryptonote
{
  // ---- the rules of a network ----
  // The proof of stake rules that are part of the program for one of the public networks (a
  // regtest chain reads as the main network): pos::mainnet_config with the network's id, which
  // every signature of a validator is bound to.
  pos::config get_pos_network_config(network_type nettype);
  // The start of proof of stake that the program names for a public network (POS_START_PARENT_ID and
  // POS_GENESIS_VALIDATORS in cryptonote_config.h), for rules that have a start_height: the id of the block
  // before that height and the first validators, each as a deposit of one stake. False with a text in err
  // when a setting is missing or cannot be read.
  bool get_pos_network_start(network_type nettype, const pos::config &c, crypto::hash &parent_id, std::vector<pos::deposit> &validators, std::string &err);
  // One of the first validators as a text: "<validator key>:<payout address>:<signature>", the key as 96
  // hex characters, the address a standard address of the network (a regtest chain reads as the main
  // network) and the signature, 3,240 hex characters, the key's signature for that address on this network,
  // which is the one that a deposit carries. The wallet prints it (validator_genesis_entry).
  // (`validator_key` has to be made: pos::long_term_key::tree)
  bool make_pos_genesis_entry(network_type nettype, const pos::long_term_key &validator_key, const account_public_address &payout, const pos::config &c, std::string &entry);
  // Reads one; the deposit is one stake (c.min_activation_balance). The signature is checked by pos_chain::set_start.
  bool parse_pos_genesis_entry(network_type nettype, const std::string &entry, const pos::config &c, pos::deposit &d, std::string &err);

  // ---- the stake address ----

  // Deposits are ordinary transfers to this address. Nobody can spend from it: its spend key is a
  // point that was made by hashing a text, so that no secret key of it is known. Its view secret
  // key is public (it is made by hashing another text), so that every node can see what a
  // transaction pays to it. Coins sent to it without a valid deposit are lost.
  const account_public_address &get_pos_stake_address();
  const crypto::secret_key &get_pos_stake_view_secret_key();

  // ---- deposits ----

  // A deposit is a transaction (not a miner transaction) whose extra field starts with
  //
  //   02 <size> 53 <validator's public key, 48> <withdrawal spend key, 32> <withdrawal view key, 32> <signature>
  //   01 <transaction public key, 32>
  //
  // which is an extra nonce that starts with TX_EXTRA_NONCE_STAKE_DEPOSIT, followed by the
  // transaction public key. Its size (a varint) is 113 bytes and the signature's: with the long-term
  // keys of the main network 1,620, so 1,733 in all (c5 0d). Whatever follows is not looked at. The
  // position is fixed so that reading a deposit does not depend on which other extra fields a version
  // of the software knows. Wallets and programs that know nothing of deposits read the field as a nonce.
  //
  // The amount of the deposit is the sum of the outputs that the transaction public key and the
  // stake address's view key find for the stake address. The signature is the validator's long-term
  // key's over the key and the withdrawal address (pos::deposit_signing_root). A deposit for a new key
  // with a wrong signature makes no validator, as on Ethereum.

  // the size of the field after its tag and size, and where the transaction public key's tag follows it in the extra
  size_t get_pos_deposit_nonce_size(const pos::config &c);
  size_t get_pos_deposit_tx_key_offset(const pos::config &c);

  // The extra to build a deposit transaction with (the transaction public key is added by the
  // code that builds the transaction, right behind it).
  void make_pos_deposit_extra(const pos::validator_public_key &pubkey, const pos::withdrawal_address &withdrawal, const pos::hash_signature &signature, std::vector<uint8_t> &extra);
  // The same, signing with the validator's long-term key (which has to be made: pos::long_term_key::tree).
  bool make_pos_deposit_extra(const pos::long_term_key &validator_key, const pos::withdrawal_address &withdrawal, const pos::config &c, std::vector<uint8_t> &extra);

  // Reads the deposit that a transaction makes. Returns false when the transaction is no deposit,
  // which includes: no deposit field of the network's size at the start of the extra, a withdrawal key that is no point
  // of the curve, less than min_deposit_amount or more than max_deposit_amount paid to the stake
  // address (on the public networks the two are one amount: every validator has the same stake).
  bool get_pos_deposit_from_tx(const transaction &tx, const pos::config &c, pos::deposit &d);

  // Whether a transaction may pay the stake address. Coins that reach it are a stake only as a
  // deposit, and nobody can spend them: a transaction that pays it must make a deposit
  // (get_pos_deposit_from_tx()) that adds a validator or a stake (its signature holds), and pay it
  // only in outputs that the deposit counts (found with the transaction public key behind the
  // deposit field, each of an amount that can be read). Outputs are looked for with the
  // transaction's public key and its additional public keys, as a wallet makes them. A miner
  // transaction is judged by the rules of the miner transaction. Returns false, with the reason in
  // `why`, for a transaction that pays the stake address in any other way.
  bool check_pos_stake_payment(const transaction &tx, const pos::config &c, std::string &why);
  // Whether an address is the stake address, and whether an extra starts with a deposit field (the
  // wallet sends coins to the stake address only with one).
  bool is_pos_stake_address(const account_public_address &address);
  bool is_pos_deposit_extra(const std::vector<uint8_t> &extra);

  // ---- payouts ----

  // The miner transaction of a proof of stake block. It is fully determined by the chain: one
  // output for each payout that the validators' state asks for at this block, in that order; if
  // the state pays out the network tax on the coins at stake in this block (payouts.stake_tax above
  // zero), one more output with it to the mother wallet's address; and, if fee_amount is above
  // zero, one more output that pays the block's transaction fees to the address of the block's
  // proposer. No coins are created by it beyond the payouts.
  //
  // The output with the tax on the coins at stake is a mother output (below), so the mother wallet
  // holds it free of the tax as it holds the tax of the transactions. A mother output's key is made
  // from its commitment, and the commitment of a miner output is made of its amount alone: two such
  // outputs of one amount would have one key, and only one of them could be spent. So this one
  // output's commitment is that of a public mask made from the block's height
  // (get_stake_tax_output_commitment in cryptonote_format_utils.h) instead of the identity mask's,
  // and the transaction's extra names the output (add_stake_tax_output_mark), so that the database
  // stores that commitment with it.
  //
  // The transaction secret key is made from the previous block's id and the height, so every node
  // can build the same transaction and compare it with the one in the block byte by byte. That the
  // key is public gives away only what the validators' state makes public anyway: which address
  // is paid how much.
  bool construct_pos_miner_tx(uint64_t height, const crypto::hash &prev_id, const pos::block_payouts &payouts, const pos::withdrawal_address &mother_address, uint64_t fee_amount, const pos::withdrawal_address &fee_address, transaction &tx);
  crypto::secret_key get_pos_miner_tx_key(uint64_t height, const crypto::hash &prev_id);

  // ---- the network tax: the mother wallet ----

  // The tax of the proof of stake era (pos/pos_tax.h) goes to the mother wallet, which pays none. Its
  // outputs ("mother outputs") have the key
  //
  //   H_s("Rapd mother output" || C) G + B
  //
  // where C is the output's commitment and B the mother wallet's public spend key, so that every node
  // can tell one from its key and commitment alone, and only the mother wallet can spend it: its secret
  // key is the hash plus the mother wallet's secret spend key. The last output of every transaction of
  // the proof of stake era is one, which holds the transaction's tax. The amount and mask of a mother
  // output are encrypted as those of any output to the mother wallet's address.
  //
  // The address on the main network is ::config::MOTHER_ADDRESS, a standard address; until it is set,
  // proof of stake cannot be turned on there. The test networks (testnet, stagenet and regtest chains)
  // use a test wallet whose secret keys are known (get_pos_test_mother_keys).
  bool get_pos_mother_address(network_type nettype, account_public_address &address);
  // The test networks' mother wallet: the spend secret key is H_s("Rapd test mother wallet"), the view
  // secret key the one a wallet restored from that spend key has.
  void get_pos_test_mother_keys(crypto::secret_key &spend, crypto::secret_key &view);
  // H_s("Rapd mother output" || C): what the mother wallet adds to its secret spend key to spend the output.
  crypto::secret_key get_mother_output_secret_offset(const rct::key &commitment);
  crypto::public_key get_mother_output_key(const rct::key &commitment, const crypto::public_key &mother_spend);
  // false also for a key or a mother spend key that is no point of the curve
  bool is_mother_output(const crypto::public_key &key, const rct::key &commitment, const crypto::public_key &mother_spend);
  // Whether a wallet of this public spend key is a mother wallet, whose outputs include mother outputs: the one of the
  // network's mother address, or the test networks' one (also on a regtest chain, whose wallets read as main network ones).
  bool is_pos_mother_spend_key(network_type nettype, const crypto::public_key &spend);
}
