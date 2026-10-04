// Copyright (c) 2023-2026, The Monero Project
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

#include "gtest/gtest.h"

#include <functional>

#include "wallet/wallet2.h"

class wallet_pool_test
{
public:
    static tools::wallet2::unconfirmed_transfer_details &unconfirmed_tx(tools::wallet2 &wallet, const crypto::hash &txid)
    {
        return wallet.m_unconfirmed_txs[txid];
    }

    static const tools::wallet2::confirmed_transfer_details &confirm_outgoing(tools::wallet2 &wallet,
        const crypto::hash &txid, const cryptonote::transaction &tx, uint64_t spent, uint64_t received,
        const std::set<uint32_t> &indices)
    {
        wallet.process_unconfirmed(txid, tx, 0);
        wallet.process_outgoing(txid, tx, 0, 200, spent, received, 0, indices);
        return wallet.m_confirmed_txs.at(txid);
    }

    static void scan_transaction(tools::wallet2 &wallet, const cryptonote::transaction &tx)
    {
        wallet.process_new_transaction(cryptonote::get_transaction_hash(tx), tx,
            std::vector<uint64_t>(tx.vout.size()), 1, 1, 1, false, false, false, {});
    }

    static void detach_incoming(tools::wallet2 &wallet)
    {
        wallet.detach_blockchain(1);
    }

    static void append_block(tools::wallet2 &wallet)
    {
        wallet.m_blockchain.push_back(crypto::rand<crypto::hash>());
    }

    static uint64_t pool_query_time(const tools::wallet2 &wallet)
    {
        return wallet.m_pool_info_query_time;
    }

    static cryptonote::block genesis(tools::wallet2 &wallet)
    {
        cryptonote::block block;
        wallet.generate_genesis(block);
        return block;
    }

    static void prepare_refresh(tools::wallet2 &wallet)
    {
        wallet.set_offline(true);
        wallet.generate("", "");
        wallet.set_offline(false);
        wallet.set_refresh_from_block_height(0);
        wallet.m_first_refresh_done = true;
        wallet.m_pool_info_query_time = 1;
    }

    static const tools::wallet2::transfer_details &add_spent_output(tools::wallet2 &wallet, cryptonote::transaction &tx)
    {
        cryptonote::txin_to_key input = AUTO_VAL_INIT(input);
        input.k_image = crypto::rand<crypto::key_image>();
        tx.vin.push_back(input);
        wallet.m_transfers.emplace_back();
        auto &transfer = wallet.m_transfers.back();
        transfer.m_amount = 9;
        transfer.m_spent = true;
        transfer.m_spent_height = 100;
        transfer.m_key_image = input.k_image;
        transfer.m_key_image_known = true;
        transfer.m_subaddr_index = {0, 0};
        wallet.m_key_images[input.k_image] = wallet.m_transfers.size() - 1;
        return transfer;
    }
};

TEST(wallet_pool, reconciles_partial_outgoing_on_confirmation)
{
    tools::wallet2 w;
    cryptonote::transaction tx;
    tx.version = 2;
    tx.rct_signatures.txnFee = 1;
    const crypto::hash txid = crypto::null_hash;
    auto &pending = wallet_pool_test::unconfirmed_tx(w, txid);
    pending.m_tx = tx;
    pending.m_amount_in = 4;
    pending.m_amount_out = 3;
    pending.m_change = 2;
    pending.m_subaddr_account = 0;
    pending.m_subaddr_indices = {0};
    pending.m_dests.resize(1);
    pending.m_dests[0].amount = 6;
    pending.m_payment_id = crypto::rand<crypto::hash>();
    const crypto::hash payment_id = pending.m_payment_id;

    const std::set<uint32_t> indices = {1};
    const auto &confirmed = wallet_pool_test::confirm_outgoing(w, txid, tx, 9, 2, indices);
    EXPECT_EQ(9, confirmed.m_amount_in);
    EXPECT_EQ(8, confirmed.m_amount_out);
    EXPECT_EQ(6, confirmed.m_amount_out - confirmed.m_change);
    EXPECT_EQ(std::set<uint32_t>({0, 1}), confirmed.m_subaddr_indices);
    ASSERT_EQ(1, confirmed.m_dests.size());
    EXPECT_EQ(6, confirmed.m_dests[0].amount);
    EXPECT_EQ(payment_id, confirmed.m_payment_id);

    // A later scan with fewer known key images must preserve the complete totals.
    wallet_pool_test::confirm_outgoing(w, txid, tx, 4, 2, {0});
    EXPECT_EQ(9, confirmed.m_amount_in);
    EXPECT_EQ(8, confirmed.m_amount_out);
    EXPECT_EQ(2, confirmed.m_change);
}

TEST(wallet_pool, skips_confirmed_outgoing_in_stale_snapshot)
{
    tools::wallet2 w(cryptonote::MAINNET, 1, true);
    w.set_offline(true);
    w.generate("", "");
    cryptonote::transaction tx;
    tx.version = 2;
    tx.rct_signatures.txnFee = 1;
    const crypto::hash txid = crypto::null_hash;
    const auto &transfer = wallet_pool_test::add_spent_output(w, tx);
    wallet_pool_test::confirm_outgoing(w, txid, tx, 9, 2, {0});
    w.process_pool_state({std::make_tuple(tx, txid, false)});
    EXPECT_EQ(100, transfer.m_spent_height);
    std::list<std::pair<crypto::hash, tools::wallet2::unconfirmed_transfer_details>> pending;
    w.get_unconfirmed_payments_out(pending);
    EXPECT_TRUE(pending.empty());
}

namespace
{
    cryptonote::transaction make_pool_payment(const tools::wallet2 &wallet, size_t outputs = 1)
    {
        cryptonote::transaction tx;
        tx.version = 1;
        cryptonote::txin_to_key input = AUTO_VAL_INIT(input);
        input.amount = 8 * outputs + 1;
        input.k_image = crypto::rand<crypto::key_image>();
        input.key_offsets = {0};
        tx.vin.push_back(input);
        const auto &address = wallet.get_account().get_keys().m_account_address;
        crypto::public_key public_key;
        crypto::secret_key secret_key;
        crypto::generate_keys(public_key, secret_key);
        EXPECT_TRUE(cryptonote::add_tx_pub_key_to_extra(tx, public_key));
        crypto::key_derivation derivation;
        EXPECT_TRUE(crypto::generate_key_derivation(address.m_view_public_key, secret_key, derivation));
        for (size_t i = 0; i < outputs; ++i)
        {
            cryptonote::txout_to_key output;
            EXPECT_TRUE(crypto::derive_public_key(derivation, i, address.m_spend_public_key, output.key));
            tx.vout.push_back({8, output});
        }
        return tx;
    }

    class pool_callback : public tools::i_wallet2_callback
    {
    public:
        size_t pool_receipts = 0;
        size_t password_requests = 0;
        std::function<void()> on_pool_receipt;
        void on_unconfirmed_money_received(uint64_t height, const crypto::hash &txid,
            const cryptonote::transaction &tx, uint64_t amount,
            const cryptonote::subaddress_index &index) override
        {
            ++pool_receipts;
            if (on_pool_receipt)
                on_pool_receipt();
        }

        boost::optional<epee::wipeable_string> on_get_password(const char *reason) override
        {
            ++password_requests;
            return boost::none;
        }
    };
}

TEST(wallet_pool, skips_confirmed_incoming_in_stale_snapshot)
{
    tools::wallet2 w(cryptonote::MAINNET, 1, true);
    w.set_offline(true);
    w.generate("", "");
    const auto tx = make_pool_payment(w);
    const auto txid = cryptonote::get_transaction_hash(tx);
    wallet_pool_test::scan_transaction(w, tx);
    ASSERT_EQ(8, w.balance_all(true));
    pool_callback callback;
    w.callback(&callback);

    w.process_pool_state({std::make_tuple(tx, txid, false)});
    std::list<std::pair<crypto::hash, tools::wallet2::pool_payment_details>> pending;
    w.get_unconfirmed_payments(pending);
    EXPECT_TRUE(pending.empty());
    EXPECT_EQ(0, callback.pool_receipts);
    EXPECT_EQ(8, w.balance_all(true));
}

TEST(wallet_pool, processes_incoming_with_reused_output_key)
{
    tools::wallet2 w(cryptonote::MAINNET, 1, true);
    w.set_offline(true);
    w.generate("", "");
    const auto pool_tx = make_pool_payment(w, 2);
    auto confirmed_tx = pool_tx;
    confirmed_tx.vout.pop_back();
    wallet_pool_test::scan_transaction(w, confirmed_tx);
    ASSERT_EQ(8, w.balance_all(true));
    const auto txid = cryptonote::get_transaction_hash(pool_tx);
    ASSERT_NE(cryptonote::get_transaction_hash(confirmed_tx), txid);
    pool_callback callback;
    w.callback(&callback);

    w.process_pool_state({std::make_tuple(pool_tx, txid, false)});
    std::list<std::pair<crypto::hash, tools::wallet2::pool_payment_details>> pending;
    w.get_unconfirmed_payments(pending);
    ASSERT_EQ(1, pending.size());
    EXPECT_EQ(txid, pending.front().second.m_pd.m_tx_hash);
    EXPECT_EQ(8, pending.front().second.m_pd.m_amount);
    EXPECT_EQ(1, callback.pool_receipts);
    EXPECT_EQ(8, w.balance_all(true));
}

TEST(wallet_pool, processes_incoming_after_detach)
{
    tools::wallet2 w(cryptonote::MAINNET, 1, true);
    w.set_offline(true);
    w.generate("", "");
    const auto tx = make_pool_payment(w);
    const auto txid = cryptonote::get_transaction_hash(tx);
    wallet_pool_test::scan_transaction(w, tx);
    ASSERT_EQ(8, w.balance_all(true));
    wallet_pool_test::detach_incoming(w);
    ASSERT_EQ(0, w.balance_all(true));
    pool_callback callback;
    w.callback(&callback);

    w.process_pool_state({std::make_tuple(tx, txid, false)});
    std::list<std::pair<crypto::hash, tools::wallet2::pool_payment_details>> pending;
    w.get_unconfirmed_payments(pending);
    ASSERT_EQ(1, pending.size());
    EXPECT_EQ(txid, pending.front().second.m_pd.m_tx_hash);
    EXPECT_EQ(8, pending.front().second.m_pd.m_amount);
    EXPECT_EQ(1, callback.pool_receipts);
    EXPECT_EQ(0, w.balance_all(true));
}

