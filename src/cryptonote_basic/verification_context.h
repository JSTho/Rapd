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

#pragma once
namespace cryptonote
{
  /************************************************************************/
  /*                                                                      */
  /************************************************************************/
  struct tx_verification_context
  {
    bool m_should_be_relayed;
    bool m_verifivation_failed; //bad tx, should drop connection
    bool m_verifivation_impossible; //the transaction is related with an alternative blockchain
    bool m_added_to_pool; 
    bool m_low_mixin;
    bool m_double_spend;
    bool m_invalid_input;
    bool m_invalid_output;
    bool m_too_big;
    bool m_overspend;
    bool m_fee_too_low;
    bool m_no_drop_offense; // the tx is refused, but relaying it is not an offense by the peer
    bool m_costly;          // set together with m_no_drop_offense: its proofs were checked before, which is nearly all of the work for a tx
    bool m_not_in_block;    // it came with a block that does not name it
    bool m_wrong_tax_kind;  // from the start of proof of stake: it does not pay the network tax, or pays a fee; before: it pays the tax
    bool m_bad_stake_payment; // it pays the stake address, and is no deposit that holds (cryptonote::check_pos_stake_payment())
    bool m_wrong_tax_slot;  // set together with m_no_drop_offense: in the pool, the slot that it counts its network tax to does not fit the current one by this node's clock (Blockchain::tax_slot_fits_now())
  };

  struct block_verification_context
  {
    bool m_added_to_main_chain;
    bool m_verifivation_failed; //bad block, should drop connection
    bool m_marked_as_orphaned;
    bool m_already_exists;
    bool m_partial_block_reward;
    bool m_missing_txs;         // set together with m_verifivation_failed: a transaction of the block is not in the pool. Says nothing about the block
    bool m_pos_side_block;      // a valid proof of stake block that is not on the main chain (now): to be passed on like one that is
    bool m_pos_conflicts_with_final; // a proof of stake block that does not build on this node's final checkpoint: never taken, and no offence of its sender
    bool m_not_now;             // a block that this node cannot take now: its slot has not started by this node's clock. It can come again, and it is no offence of its sender
    bool m_pos_no_signatures;   // set together with m_not_now: a proof of stake block that came without its signatures, as nodes give out old blocks. It is taken only if the trusted block vouches for it
    bool m_node_failed;         // this node could not judge the block, because of an error of its own: its database has failed, or it does not know the state of its chain's end. Says nothing about the block
    bool m_state_lost;          // set together with m_node_failed: it was the state of its chain's end, see Blockchain::state_is_lost(). The block can come again as soon as that is known
    bool m_pos_bad_txs;         // set together with m_verifivation_failed: a proof of stake block that was dropped when it should join the main chain, because of what its transactions (or those of a block below it) or its miner transaction do. An honest node may have passed it on: they are not looked at while it is beside the main chain
    bool m_pos_surplus;         // a proof of stake block that was taken, but for which another block of its proposer for its slot had to go: the node keeps only a few of them. Or one that its proposer has signed and that can never be taken here (set together with m_pos_conflicts_with_final then). A proposer can make any number of them
  };
}
