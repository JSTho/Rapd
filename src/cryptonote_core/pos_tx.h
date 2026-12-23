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
  //   02 d1 01 53 <BLS public key, 48> <withdrawal spend key, 32> <withdrawal view key, 32> <signature, 96>
  //   01 <transaction public key, 32>
  //
  // which is an extra nonce of 209 bytes that starts with TX_EXTRA_NONCE_STAKE_DEPOSIT, followed
  // by the transaction public key. Whatever follows is not looked at. The position is fixed so
  // that reading a deposit does not depend on which other extra fields a version of the software
  // knows. Wallets and programs that know nothing of deposits read the field as a nonce.
  //
  // The amount of the deposit is the sum of the outputs that the transaction public key and the
  // stake address's view key find for the stake address. The signature is the BLS key's over the
  // key and the withdrawal address (pos::deposit_signing_root): it is checked when the deposit is
  // applied to the validators' state, where a deposit for a new key with a wrong signature is
  // dropped, as on Ethereum.
  const size_t POS_DEPOSIT_NONCE_SIZE = 1 + sizeof(pos::bls_public_key) + 2 * sizeof(crypto::public_key) + sizeof(pos::bls_signature);
  const size_t POS_DEPOSIT_EXTRA_SIZE = 3 + POS_DEPOSIT_NONCE_SIZE + 1 + sizeof(crypto::public_key);

  // The extra to build a deposit transaction with (the transaction public key is added by the
  // code that builds the transaction, right behind it).
  void make_pos_deposit_extra(const pos::bls_public_key &pubkey, const pos::withdrawal_address &withdrawal, const pos::bls_signature &signature, std::vector<uint8_t> &extra);
  // The same, signing with the validator's secret key.
  bool make_pos_deposit_extra(const pos::bls_secret_key &validator_key, const pos::withdrawal_address &withdrawal, const pos::config &c, std::vector<uint8_t> &extra);

  // Reads the deposit that a transaction makes. Returns false when the transaction is no deposit,
  // which includes: no deposit field at the start of the extra, a withdrawal key that is no point
  // of the curve, less than min_deposit_amount paid to the stake address.
  bool get_pos_deposit_from_tx(const transaction &tx, const pos::config &c, pos::deposit &d);

  // ---- payouts ----

  // The miner transaction of a proof of stake block. It is fully determined by the chain: one
  // output for each payout that the validators' state asks for at this block, in that order, and,
  // if fee_amount is above zero, one more output that pays the block's transaction fees to the
  // address of the block's proposer. No coins are created by it beyond the payouts.
  //
  // The transaction secret key is made from the previous block's id and the height, so every node
  // can build the same transaction and compare it with the one in the block byte by byte. That the
  // key is public gives away only what the validators' state makes public anyway: which address
  // is paid how much.
  bool construct_pos_miner_tx(uint64_t height, const crypto::hash &prev_id, const std::vector<pos::withdrawal> &withdrawals, uint64_t fee_amount, const pos::withdrawal_address &fee_address, transaction &tx);
  crypto::secret_key get_pos_miner_tx_key(uint64_t height, const crypto::hash &prev_id);
}
