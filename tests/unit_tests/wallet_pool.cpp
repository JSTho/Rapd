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

#include <algorithm>
#include <functional>
#include <set>
#include <boost/filesystem.hpp>

#include "scope_guard.h"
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
        wallet.process_outgoing(txid, tx, 0, 200, spent, received, 0, indices, 0);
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

    static void trim_hashchain(tools::wallet2 &wallet, size_t height)
    {
        wallet.m_blockchain.trim(height);
    }

    static const tools::hashchain &hashchain(const tools::wallet2 &wallet)
    {
        return wallet.m_blockchain;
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

    // the account that a payment in a block is from
    static uint32_t &account_of(tools::wallet2 &wallet, const cryptonote::transaction &tx)
    {
        return wallet.m_confirmed_txs.at(cryptonote::get_transaction_hash(tx)).m_subaddr_account;
    }

    // the key image of the wallet's newest output
    static crypto::key_image newest_output(const tools::wallet2 &wallet)
    {
        return wallet.m_transfers.back().m_key_image;
    }

    static void set_spent(tools::wallet2 &wallet, const crypto::key_image &key_image)
    {
        wallet.set_spent(wallet.m_key_images.at(key_image), 0);
    }

    static void ask_for_whole_pool(tools::wallet2 &wallet)
    {
        wallet.reset_pool_info_query_time();
    }

    static bool is_spent(const tools::wallet2 &wallet, const crypto::key_image &key_image)
    {
        return wallet.m_transfers.at(wallet.m_key_images.at(key_image)).m_spent;
    }

    static size_t unconfirmed_txs(const tools::wallet2 &wallet)
    {
        return wallet.m_unconfirmed_txs.size();
    }

    // as in another copy of the wallet, which has not made that payment
    static void forget_unconfirmed_tx(tools::wallet2 &wallet, const crypto::hash &txid)
    {
        ASSERT_EQ(1, wallet.m_unconfirmed_txs.erase(txid));
    }

    // an output of the new kind, at this place of the chain
    static const tools::wallet2::transfer_details &add_rct_output(tools::wallet2 &wallet, uint64_t place)
    {
        wallet.m_transfers.emplace_back();
        auto &transfer = wallet.m_transfers.back();
        crypto::public_key public_key;
        crypto::secret_key secret_key;
        crypto::generate_keys(public_key, secret_key);
        transfer.m_tx.version = 2;
        transfer.m_tx.vout.push_back({0, cryptonote::txout_to_key(public_key)});
        transfer.m_global_output_index = place;
        transfer.m_amount = 1000;
        transfer.m_rct = true;
        transfer.m_mask = rct::skGen();
        transfer.m_key_image = crypto::rand<crypto::key_image>();
        transfer.m_key_image_known = true;
        wallet.m_key_images[transfer.m_key_image] = wallet.m_transfers.size() - 1;
        return transfer;
    }

    static void set_finality(tools::wallet2 &wallet, bool era, uint64_t final_age, uint64_t finalized_height)
    {
        wallet.m_pos_tax.era = era;
        wallet.m_pos_tax.final_age = final_age;
        wallet.m_pos_tax.finalized_height = finalized_height;
    }

    // the places of the outputs in the ring that the wallet would use to spend its newest output
    static std::vector<uint64_t> pick_ring(tools::wallet2 &wallet, size_t ring_size, std::vector<uint64_t> outputs_of_blocks)
    {
        wallet.m_node_rpc_proxy.set_height(outputs_of_blocks.size());
        std::vector<std::vector<tools::wallet2::get_outs_entry>> outs;
        std::unordered_set<crypto::public_key> valid_keys;
        wallet.get_outs(outs, {wallet.m_transfers.size() - 1}, ring_size - 1, outputs_of_blocks, valid_keys);
        EXPECT_EQ(1, outs.size());
        std::vector<uint64_t> places;
        for (const auto &out : outs.at(0))
            places.push_back(std::get<0>(out));
        return places;
    }
};

TEST(wallet_pool, spends_only_outputs_of_final_blocks)
{
    tools::wallet2 w;
    // before proof of stake: the block after its own
    wallet_pool_test::set_finality(w, false, 96, 0);
    EXPECT_EQ(CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE, w.spendable_age(1000));
    // under it: three epochs at least, and final
    wallet_pool_test::set_finality(w, true, 96, 930);
    EXPECT_EQ(96u, w.spendable_age(1000));
    wallet_pool_test::set_finality(w, true, 96, 850);
    EXPECT_EQ(150u, w.spendable_age(1000));
    EXPECT_EQ(151u, w.spendable_age(1001));
    // nothing is final yet: nothing since the start is spent
    wallet_pool_test::set_finality(w, true, 96, 0);
    EXPECT_EQ(1000u, w.spendable_age(1000));
    // a wallet behind the daemon
    wallet_pool_test::set_finality(w, true, 96, 2000);
    EXPECT_EQ(96u, w.spendable_age(1000));
    // the blocks of three epochs of a test chain
    wallet_pool_test::set_finality(w, true, 24, 990);
    EXPECT_EQ(24u, w.spendable_age(1000));
    // the height of the chain is what the wallet has read: an output of block h is free when h + age <= height
    wallet_pool_test::set_finality(w, true, 96, 850);
    const uint64_t height = w.get_blockchain_current_height();
    EXPECT_FALSE(w.is_transfer_unlocked(0, height));
    if (height > 96 + 1)
    {
        EXPECT_TRUE(w.is_transfer_unlocked(0, height - w.spendable_age(height)));
        EXPECT_FALSE(w.is_transfer_unlocked(0, height - w.spendable_age(height) + 1));
    }
}

TEST(wallet_pool, keeps_rings_of_21_once_its_own_chain_has_passed_the_fork)
{
    for (const auto nettype : {cryptonote::MAINNET, cryptonote::TESTNET})
    {
        tools::wallet2 w(nettype, 1, true);
        w.set_offline(true);
        // before the fork the wallet asks its daemon, which it cannot reach here
        EXPECT_ANY_THROW(w.get_min_ring_size());
        while (w.get_blockchain_current_height() < HF_BLOCK_HEIGHT_MIN_MIXIN_20)
            wallet_pool_test::append_block(w);
        if (nettype == cryptonote::MAINNET)
        {
            // from the fork on it does not ask
            EXPECT_EQ(21u, w.get_min_ring_size());
            EXPECT_EQ(21u, w.get_max_ring_size());
            EXPECT_EQ(20u, w.adjust_mixin(1));
            EXPECT_EQ(20u, w.adjust_mixin(50));
        }
        else
        {
            // a test network whose settings name no start of proof of stake knows no height of its own
            EXPECT_EQ(0u, cryptonote::get_config(nettype).POS_START_HEIGHT);
            EXPECT_ANY_THROW(w.get_min_ring_size());
        }
    }
}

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
        tx.signatures.push_back(std::vector<crypto::signature>(1));
        return tx;
    }

    class pool_callback : public tools::i_wallet2_callback
    {
    public:
        size_t pool_receipts = 0;
        size_t password_requests = 0;
        std::function<void()> on_pool_receipt;
        std::function<void()> on_blocks_gone;

        void on_reorg(uint64_t height, uint64_t blocks_detached, size_t transfers_detached) override
        {
            if (on_blocks_gone)
                on_blocks_gone();
        }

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

namespace
{
    using pool_reply = std::function<void(const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &)>;
    using transaction_reply = std::function<bool(const cryptonote::COMMAND_RPC_GET_TRANSACTIONS::request &,
        cryptonote::COMMAND_RPC_GET_TRANSACTIONS::response &)>;
    using hashes_reply = std::function<void(const cryptonote::COMMAND_RPC_GET_HASHES_FAST::request &,
        cryptonote::COMMAND_RPC_GET_HASHES_FAST::response &)>;

    class pool_http_client : public net::http::client
    {
        epee::net_utils::http::http_response_info response;
        pool_reply reply;
        transaction_reply tx_reply;
        hashes_reply hash_reply;

    public:
        pool_http_client(const pool_reply &reply, const transaction_reply &tx_reply, const hashes_reply &hash_reply)
            : reply(reply), tx_reply(tx_reply), hash_reply(hash_reply) {}

        bool invoke(const boost::string_ref uri, const boost::string_ref method, const boost::string_ref body,
            std::chrono::milliseconds timeout, const epee::net_utils::http::http_response_info **result,
            const epee::net_utils::http::fields_list &headers) override
        {
            if (uri == "/json_rpc")
            {
                // the wallet asks about the network tax of the proof of stake era at the end of a refresh: a daemon that
                // has no proof of stake
                EXPECT_NE(std::string::npos, std::string(body.data(), body.size()).find("\"get_pos_info\""));
                response.m_response_code = 200;
                response.m_body = R"({"jsonrpc":"2.0","id":"0","error":{"code":-32601,"message":"Method not found"}})";
                *result = &response;
                return true;
            }
            if (uri == "/gethashes.bin")
            {
                EXPECT_TRUE(bool(hash_reply));
                if (!hash_reply)
                    return false;
                cryptonote::COMMAND_RPC_GET_HASHES_FAST::request request = AUTO_VAL_INIT(request);
                EXPECT_TRUE(epee::serialization::load_t_from_binary(request, std::string(body.data(), body.size())));
                cryptonote::COMMAND_RPC_GET_HASHES_FAST::response hashes = AUTO_VAL_INIT(hashes);
                hashes.status = CORE_RPC_STATUS_OK;
                hash_reply(request, hashes);
                response.m_response_code = 200;
                const auto blob = epee::serialization::store_t_to_binary(hashes);
                response.m_body.assign(reinterpret_cast<const char *>(blob.data()), blob.size());
                *result = &response;
                return true;
            }
            if (uri == "/gettransactions")
            {
                EXPECT_TRUE(bool(tx_reply));
                if (!tx_reply)
                    return false;
                cryptonote::COMMAND_RPC_GET_TRANSACTIONS::request request = AUTO_VAL_INIT(request);
                EXPECT_TRUE(epee::serialization::load_t_from_json(request, std::string(body.data(), body.size())));
                cryptonote::COMMAND_RPC_GET_TRANSACTIONS::response txs = AUTO_VAL_INIT(txs);
                txs.status = CORE_RPC_STATUS_OK;
                if (!tx_reply(request, txs))
                    return false;
                response.m_response_code = 200;
                response.m_body = epee::serialization::store_t_to_json(txs);
                *result = &response;
                return true;
            }
            const bool hashes_only = uri == "/get_transaction_pool_hashes.bin";
            EXPECT_TRUE(hashes_only || uri == "/getblocks.bin");
            cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request request = AUTO_VAL_INIT(request);
            if (hashes_only)
                request.requested_info = cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::POOL_ONLY;
            else
                EXPECT_TRUE(epee::serialization::load_t_from_binary(request, std::string(body.data(), body.size())));
            cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response pool = AUTO_VAL_INIT(pool);
            pool.status = CORE_RPC_STATUS_OK;
            pool.pool_info_extent = request.pool_info_since
                ? cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::INCREMENTAL
                : cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::FULL;
            pool.daemon_time = 2;
            reply(request, pool);
            response.m_response_code = 200;
            if (hashes_only)
            {
                cryptonote::COMMAND_RPC_GET_TRANSACTION_POOL_HASHES_BIN::response hashes = AUTO_VAL_INIT(hashes);
                hashes.status = pool.status;
                hashes.tx_hashes = pool.remaining_added_pool_txids;
                for (const auto &info : pool.added_pool_txs)
                    hashes.tx_hashes.push_back(info.tx_hash);
                response.m_body = epee::serialization::store_t_to_json(hashes);
            }
            else
            {
                const auto blob = epee::serialization::store_t_to_binary(pool);
                response.m_body.assign(reinterpret_cast<const char *>(blob.data()), blob.size());
            }
            *result = &response;
            return true;
        }
    };

    class pool_http_client_factory : public epee::net_utils::http::http_client_factory
    {
        pool_reply reply;
        transaction_reply tx_reply;
        hashes_reply hash_reply;

    public:
        explicit pool_http_client_factory(const pool_reply &reply, const transaction_reply &tx_reply = {},
            const hashes_reply &hash_reply = {})
            : reply(reply), tx_reply(tx_reply), hash_reply(hash_reply) {}

        std::unique_ptr<epee::net_utils::http::abstract_http_client> create() override
        {
            return std::unique_ptr<epee::net_utils::http::abstract_http_client>(new pool_http_client(reply, tx_reply, hash_reply));
        }
    };

    cryptonote::block make_refresh_block(uint64_t height, const crypto::hash &previous,
        const cryptonote::account_public_address &address)
    {
        cryptonote::block block;
        block.major_version = 1;
        block.minor_version = 1;
        block.timestamp = std::time(nullptr);
        block.prev_id = previous;
        EXPECT_TRUE(cryptonote::construct_miner_tx(height, 0, 0, 0, 0, address,
            block.miner_tx));
        return block;
    }

    void add_refresh_block(cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response,
        const cryptonote::block &block)
    {
        if (response.blocks.empty())
            response.start_height = cryptonote::get_block_height(block);
        response.blocks.emplace_back();
        response.blocks.back().block = cryptonote::block_to_blob(block);
        response.output_indices.emplace_back();
        response.output_indices.back().indices.resize(1);
        response.output_indices.back().indices[0].indices.resize(block.miner_tx.vout.size());
    }

    void add_pool_payment(cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response,
        const cryptonote::transaction &tx)
    {
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::pool_tx_info info = AUTO_VAL_INIT(info);
        info.tx_hash = cryptonote::get_transaction_hash(tx);
        info.tx_blob = cryptonote::tx_to_blob(tx);
        response.added_pool_txs.push_back(info);
    }
}

TEST(wallet_pool, advances_cursor_on_successful_refresh)
{
    cryptonote::transaction pool_tx;
    const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
    {
        EXPECT_EQ(cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::BLOCKS_AND_POOL, request.requested_info);
        EXPECT_EQ(1, request.pool_info_since);
        response.start_height = response.current_height = 1;
        add_pool_payment(response, pool_tx);
    };
    tools::wallet2 w(cryptonote::MAINNET, 1, true,
        std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply)));
    wallet_pool_test::prepare_refresh(w);
    pool_tx = make_pool_payment(w);
    pool_callback callback;
    callback.on_pool_receipt = [&] { EXPECT_EQ(2, wallet_pool_test::pool_query_time(w)); };
    w.callback(&callback);

    uint64_t fetched = 0;
    bool received = false;
    w.refresh(true, 0, fetched, received);
    EXPECT_EQ(1, callback.pool_receipts);
    EXPECT_EQ(2, wallet_pool_test::pool_query_time(w));
}

TEST(wallet_pool, updates_double_spend_flag_for_known_incoming_payment_in_full_snapshot)
{
    cryptonote::transaction pool_tx;
    size_t queries = 0;
    const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
    {
        EXPECT_EQ(cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::BLOCKS_AND_POOL, request.requested_info);
        response.start_height = response.current_height = 1;
        response.pool_info_extent = cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::FULL;
        add_pool_payment(response, pool_tx);
        response.added_pool_txs.back().double_spend_seen = queries++ == 1;
    };
    tools::wallet2 w(cryptonote::MAINNET, 1, true,
        std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply)));
    wallet_pool_test::prepare_refresh(w);
    pool_tx = make_pool_payment(w);
    pool_callback callback;
    w.callback(&callback);

    uint64_t fetched = 0;
    bool received = false;
    w.refresh(true, 0, fetched, received);
    std::list<std::pair<crypto::hash, tools::wallet2::pool_payment_details>> pending;
    w.get_unconfirmed_payments(pending);
    ASSERT_EQ(1, pending.size());
    EXPECT_FALSE(pending.front().second.m_double_spend_seen);
    EXPECT_EQ(1, callback.pool_receipts);

    w.refresh(true, 0, fetched, received);
    pending.clear();
    w.get_unconfirmed_payments(pending);
    ASSERT_EQ(2, queries);
    ASSERT_EQ(1, pending.size());
    EXPECT_TRUE(pending.front().second.m_double_spend_seen);
    EXPECT_EQ(1, callback.pool_receipts);

    w.refresh(true, 0, fetched, received);
    pending.clear();
    w.get_unconfirmed_payments(pending);
    ASSERT_EQ(3, queries);
    ASSERT_EQ(1, pending.size());
    EXPECT_TRUE(pending.front().second.m_double_spend_seen);
    EXPECT_EQ(1, callback.pool_receipts);
}

TEST(wallet_pool, retries_pool_after_stopped_refresh)
{
    tools::wallet2 *wallet = nullptr;
    size_t queries = 0;
    cryptonote::transaction pool_tx;
    const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
    {
        EXPECT_EQ(queries == 0 ? 1 : 0, request.pool_info_since);
        response.start_height = response.current_height = 1;
        add_pool_payment(response, pool_tx);
        if (queries++ == 0)
            wallet->stop();
    };
    tools::wallet2 w(cryptonote::MAINNET, 1, true,
        std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply)));
    wallet = &w;
    wallet_pool_test::prepare_refresh(w);
    pool_tx = make_pool_payment(w);
    pool_callback callback;
    w.callback(&callback);

    uint64_t fetched = 0;
    bool received = false;
    w.refresh(true, 0, fetched, received);
    EXPECT_EQ(0, callback.pool_receipts);
    EXPECT_EQ(0, wallet_pool_test::pool_query_time(w));
    w.refresh(true, 0, fetched, received);
    EXPECT_EQ(2, queries);
    EXPECT_EQ(1, callback.pool_receipts);
    EXPECT_EQ(2, wallet_pool_test::pool_query_time(w));
}

TEST(wallet_pool, restores_hashchain_after_incomplete_rebuild)
{
    const auto path = boost::filesystem::temp_directory_path() /
        boost::filesystem::unique_path("rapidly-hashchain-%%%%-%%%%");
    const epee::scope_guard cleanup([&] {
        boost::filesystem::remove(path);
        boost::filesystem::remove(path.string() + ".keys");
    });
    tools::hashchain original;
    tools::wallet2 *wallet = nullptr;
    size_t hash_pulls = 0;
    const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
    {
        response.current_height = 5;
        const auto block = make_refresh_block(4, crypto::null_hash,
            wallet->get_account().get_keys().m_account_address);
        add_refresh_block(response, block);
    };
    const auto hash_reply = [&](const cryptonote::COMMAND_RPC_GET_HASHES_FAST::request &request,
        cryptonote::COMMAND_RPC_GET_HASHES_FAST::response &)
    {
        EXPECT_EQ(0, request.start_height);
        ++hash_pulls;
        wallet->stop();
    };
    {
        tools::wallet2 w(cryptonote::MAINNET, 1, true,
            std::unique_ptr<epee::net_utils::http::http_client_factory>(
                new pool_http_client_factory(reply, {}, hash_reply)));
        wallet = &w;
        wallet_pool_test::prepare_refresh(w);
        wallet_pool_test::append_block(w);
        wallet_pool_test::append_block(w);
        wallet_pool_test::append_block(w);
        wallet_pool_test::trim_hashchain(w, 2);
        original = wallet_pool_test::hashchain(w);
        ASSERT_EQ(2, original.offset());
        ASSERT_EQ(4, original.size());

        uint64_t fetched = 0;
        bool received = false;
        w.refresh(true, 0, fetched, received, false);
        EXPECT_EQ(1, hash_pulls);
        w.store_to(path.string(), epee::wipeable_string(""));
    }
    tools::wallet2 restored(cryptonote::MAINNET);
    restored.load(path.string(), epee::wipeable_string(""));
    const auto &chain = wallet_pool_test::hashchain(restored);
    ASSERT_EQ(original.offset(), chain.offset());
    ASSERT_EQ(original.size(), chain.size());
    EXPECT_EQ(original.genesis(), chain.genesis());
    for (size_t i = original.offset(); i < original.size(); ++i)
        EXPECT_EQ(original[i], chain[i]) << i;
}

TEST(wallet_pool, does_not_duplicate_genesis_after_zero_offset_rebuild)
{
    size_t block_pulls = 0;
    tools::wallet2 *wallet = nullptr;
    const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
    {
        response.current_height = 5;
        if (block_pulls++ == 0)
        {
            const auto block = make_refresh_block(4, crypto::null_hash,
                wallet->get_account().get_keys().m_account_address);
            add_refresh_block(response, block);
        }
        else
            response.start_height = response.current_height;
    };
    tools::wallet2 w(cryptonote::MAINNET, 1, true,
        std::unique_ptr<epee::net_utils::http::http_client_factory>(
            new pool_http_client_factory(reply)));
    wallet = &w;
    wallet_pool_test::prepare_refresh(w);
    wallet_pool_test::append_block(w);
    wallet_pool_test::append_block(w);
    wallet_pool_test::append_block(w);
    const auto original = wallet_pool_test::hashchain(w);
    ASSERT_EQ(0, original.offset());
    ASSERT_EQ(4, original.size());

    uint64_t fetched = 0;
    bool received = false;
    w.refresh(true, 0, fetched, received, false);

    const auto &chain = wallet_pool_test::hashchain(w);
    ASSERT_EQ(original.offset(), chain.offset());
    ASSERT_EQ(original.size(), chain.size());
    for (size_t i = 0; i < original.size(); ++i)
        EXPECT_EQ(original[i], chain[i]) << i;
}

TEST(wallet_pool, fast_refresh_rejects_start_height_past_hashchain_end)
{
    tools::wallet2 *wallet = nullptr;
    const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
    {
        response.start_height = response.current_height = 1;
    };
    const auto hash_reply = [&](const cryptonote::COMMAND_RPC_GET_HASHES_FAST::request &,
        cryptonote::COMMAND_RPC_GET_HASHES_FAST::response &response)
    {
        response.start_height = 11;
        response.current_height = 50;
        response.m_block_ids.resize(20, crypto::rand<crypto::hash>());
        wallet->stop();
    };
    tools::wallet2 w(cryptonote::MAINNET, 1, true,
        std::unique_ptr<epee::net_utils::http::http_client_factory>(
            new pool_http_client_factory(reply, {}, hash_reply)));
    wallet = &w;
    wallet_pool_test::prepare_refresh(w);

    uint64_t fetched = 0;
    bool received = false;
    w.refresh(true, 50, fetched, received, false);

    EXPECT_EQ(1, wallet_pool_test::hashchain(w).size());
}

TEST(wallet_pool, retries_pool_after_password_failure)
{
    size_t queries = 0;
    cryptonote::transaction pool_tx;
    const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
    {
        EXPECT_EQ(queries == 0 ? 1 : 0, request.pool_info_since);
        ++queries;
        response.start_height = response.current_height = 1;
        add_pool_payment(response, pool_tx);
    };
    tools::wallet2 w(cryptonote::MAINNET, 1, false,
        std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply)));
    wallet_pool_test::prepare_refresh(w);
    pool_tx = make_pool_payment(w);
    pool_callback callback;
    w.callback(&callback);

    uint64_t fetched = 0;
    bool received = false;
    w.refresh(true, 0, fetched, received);
    EXPECT_EQ(1, callback.password_requests);
    EXPECT_EQ(0, callback.pool_receipts);
    EXPECT_EQ(0, wallet_pool_test::pool_query_time(w));
    w.decrypt_keys(epee::wipeable_string(""));
    w.ask_password(tools::wallet2::AskPasswordNever);
    w.refresh(true, 0, fetched, received);
    EXPECT_EQ(2, queries);
    EXPECT_EQ(1, callback.pool_receipts);
    EXPECT_EQ(2, wallet_pool_test::pool_query_time(w));
}

TEST(wallet_pool, advances_skipped_pool_before_block_password_failure)
{
    for (const bool check_pool : {false, true})
    {
        size_t queries = 0;
        std::vector<cryptonote::block> blocks;
        const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
            cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
        {
            // Rapd: a refresh that does not check the pool asks for blocks only and leaves the pool cursor
            // where it was (upstream asks for the pool anyway and moves the cursor past what it skipped)
            EXPECT_EQ(check_pool ? cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::BLOCKS_AND_POOL
                : cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::BLOCKS_ONLY, request.requested_info);
            if (!check_pool)
                response.pool_info_extent = cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::NONE;
            EXPECT_EQ(queries == 0 ? 1 : check_pool ? 0 : 1, request.pool_info_since);
            ++queries;
            response.current_height = blocks.size();
            for (const auto &block : blocks)
                add_refresh_block(response, block);
        };
        tools::wallet2 w(cryptonote::MAINNET, 1, false,
            std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply)));
        wallet_pool_test::prepare_refresh(w);
        blocks.push_back(wallet_pool_test::genesis(w));
        blocks.push_back(make_refresh_block(1, cryptonote::get_block_hash(blocks[0]),
            w.get_account().get_keys().m_account_address));
        pool_callback callback;
        w.callback(&callback);

        uint64_t fetched = 0;
        bool received = false;
        EXPECT_THROW(w.refresh(true, 0, fetched, received, check_pool), tools::error::password_needed);
        EXPECT_EQ(check_pool ? 0 : 1, wallet_pool_test::pool_query_time(w));
        EXPECT_THROW(w.refresh(true, 0, fetched, received, check_pool), tools::error::password_needed);
        EXPECT_EQ(2, queries);
        EXPECT_EQ(2, callback.password_requests);
        EXPECT_EQ(0, callback.pool_receipts);
    }
}

TEST(wallet_pool, preserves_daemon_reset_during_pool_processing)
{
    for (const bool switch_back : {false, true})
    {
        size_t queries = 0;
        cryptonote::transaction pool_tx;
        const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
            cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
        {
            EXPECT_EQ(queries++ == 0 ? 1 : 0, request.pool_info_since);
            response.start_height = response.current_height = 1;
            add_pool_payment(response, pool_tx);
        };
        tools::wallet2 w(cryptonote::MAINNET, 1, true,
            std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply)));
        ASSERT_TRUE(w.set_daemon("http://127.0.0.1:18081"));
        wallet_pool_test::prepare_refresh(w);
        pool_tx = make_pool_payment(w);
        pool_callback callback;
        callback.on_pool_receipt = [&]
        {
            EXPECT_TRUE(w.set_daemon("http://127.0.0.1:28081"));
            if (switch_back)
            { EXPECT_TRUE(w.set_daemon("http://127.0.0.1:18081")); }
        };
        w.callback(&callback);

        uint64_t fetched = 0;
        bool received = false;
        w.refresh(true, 0, fetched, received);
        EXPECT_EQ(1, callback.pool_receipts);
        EXPECT_EQ(0, wallet_pool_test::pool_query_time(w));
        callback.on_pool_receipt = nullptr;
        w.refresh(true, 0, fetched, received);
        EXPECT_EQ(2, queries);
        EXPECT_EQ(2, wallet_pool_test::pool_query_time(w));
    }
}

TEST(wallet_pool, preserves_pool_membership_when_blobs_are_malformed)
{
    size_t queries = 0;
    cryptonote::transaction pool_tx, outgoing_tx;
    std::vector<cryptonote::block> blocks;
    const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
    {
        response.pool_info_extent = cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::FULL;
        response.start_height = response.current_height = blocks.size();
        if (queries == 0)
            for (const auto &block : blocks)
                add_refresh_block(response, block);
        add_pool_payment(response, pool_tx);
        add_pool_payment(response, outgoing_tx);
        if (queries++ == 1)
            for (auto &info : response.added_pool_txs)
                info.tx_blob.clear();
        response.added_pool_txs.emplace_back();
    };
    tools::wallet2 w(cryptonote::MAINNET, 1, true,
        std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply)));
    wallet_pool_test::prepare_refresh(w);
    pool_tx = make_pool_payment(w);
    outgoing_tx.version = 1;
    wallet_pool_test::add_spent_output(w, outgoing_tx);
    const auto outgoing_txid = cryptonote::get_transaction_hash(outgoing_tx);
    auto &pending_out = wallet_pool_test::unconfirmed_tx(w, outgoing_txid);
    pending_out.m_tx = outgoing_tx;
    pending_out.m_sent_time = 0;
    blocks.push_back(wallet_pool_test::genesis(w));
    blocks.push_back(make_refresh_block(1, cryptonote::get_block_hash(blocks[0]),
        w.get_account().get_keys().m_account_address));
    pool_callback callback;
    w.callback(&callback);

    for (size_t i = 0; i < 3; ++i)
    {
        uint64_t fetched = 0;
        bool received = false;
        w.refresh(true, 0, fetched, received);
        EXPECT_EQ(i + 1, queries);
        EXPECT_EQ(i == 0 ? 1 : 0, fetched);
        EXPECT_EQ(cryptonote::get_outs_money_amount(blocks[1].miner_tx), w.balance_all(true));
        EXPECT_EQ(1, callback.pool_receipts);
        EXPECT_EQ(0, wallet_pool_test::pool_query_time(w));
        std::list<std::pair<crypto::hash, tools::wallet2::pool_payment_details>> pending;
        w.get_unconfirmed_payments(pending);
        ASSERT_EQ(1, pending.size());
        EXPECT_EQ(8, pending.front().second.m_pd.m_amount);
        EXPECT_EQ(tools::wallet2::unconfirmed_transfer_details::pending_in_pool, pending_out.m_state);
        tools::wallet2::transfer_container transfers;
        w.get_transfers(transfers);
        EXPECT_TRUE(transfers.front().m_spent);
    }
}

TEST(wallet_pool, restores_pending_from_unappended_block)
{
    for (const bool with_change : {false, true})
    {
        tools::wallet2 w(cryptonote::MAINNET, 1, true);
        w.set_offline(true);
        w.generate("", "");
        auto tx = make_pool_payment(w, with_change ? 1 : 0);
        tx.vin.clear();
        wallet_pool_test::add_spent_output(w, tx);
        boost::get<cryptonote::txin_to_key>(tx.vin[0]).amount = 9;
        const auto txid = cryptonote::get_transaction_hash(tx);
        wallet_pool_test::unconfirmed_tx(w, txid).m_tx = tx;
        wallet_pool_test::scan_transaction(w, tx);
        ASSERT_EQ(1, w.get_blockchain_current_height());
        std::list<std::pair<crypto::hash, tools::wallet2::unconfirmed_transfer_details>> pending;
        w.get_unconfirmed_payments_out(pending);
        ASSERT_TRUE(pending.empty());

        w.process_pool_state({std::make_tuple(tx, txid, false)});
        w.get_unconfirmed_payments_out(pending);
        ASSERT_EQ(1, pending.size());
        EXPECT_EQ(txid, pending.front().first);
        std::list<std::pair<crypto::hash, tools::wallet2::pool_payment_details>> incoming;
        w.get_unconfirmed_payments(incoming);
        EXPECT_TRUE(incoming.empty());
    }
}

TEST(wallet_pool, retries_pool_after_standalone_processing_failure)
{
    size_t queries = 0;
    cryptonote::transaction tx;
    const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
    {
        EXPECT_EQ(queries == 0 ? 1 : 0, request.pool_info_since);
        EXPECT_EQ(queries++ == 0 ? cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::POOL_ONLY
            : cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::BLOCKS_AND_POOL, request.requested_info);
        response.start_height = response.current_height = 1;
        add_pool_payment(response, tx);
    };
    tools::wallet2 w(cryptonote::MAINNET, 1, false,
        std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply)));
    wallet_pool_test::prepare_refresh(w);
    tx = make_pool_payment(w);
    pool_callback callback;
    w.callback(&callback);

    std::vector<std::tuple<cryptonote::transaction, crypto::hash, bool>> txs;
    w.update_pool_state(txs, false, true);
    ASSERT_EQ(1, txs.size());
    EXPECT_THROW(w.process_pool_state(txs), tools::error::password_needed);
    EXPECT_EQ(0, wallet_pool_test::pool_query_time(w));
    EXPECT_EQ(0, callback.pool_receipts);

    w.decrypt_keys(epee::wipeable_string(""));
    w.ask_password(tools::wallet2::AskPasswordNever);
    uint64_t fetched = 0;
    bool received = false;
    w.refresh(true, 0, fetched, received);
    EXPECT_EQ(2, queries);
    EXPECT_EQ(1, callback.pool_receipts);
    EXPECT_EQ(2, wallet_pool_test::pool_query_time(w));
}

TEST(wallet_pool, retries_skipped_incoming_after_pool_only_query)
{
    size_t queries = 0;
    cryptonote::transaction tx;
    const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
    {
        EXPECT_EQ(queries == 0 ? 1 : 0, request.pool_info_since);
        ++queries;
        response.start_height = response.current_height = 1;
        add_pool_payment(response, tx);
    };
    tools::wallet2 w(cryptonote::MAINNET, 1, true,
        std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply)));
    wallet_pool_test::prepare_refresh(w);
    tx = make_pool_payment(w);
    wallet_pool_test::scan_transaction(w, tx);
    wallet_pool_test::append_block(w);
    pool_callback callback;
    w.callback(&callback);

    std::vector<std::tuple<cryptonote::transaction, crypto::hash, bool>> txs;
    w.update_pool_state(txs, false, true);
    ASSERT_EQ(1, txs.size());
    w.process_pool_state(txs);
    EXPECT_EQ(0, callback.pool_receipts);
    EXPECT_EQ(0, wallet_pool_test::pool_query_time(w));
    wallet_pool_test::detach_incoming(w);
    uint64_t fetched = 0;
    bool received = false;
    w.refresh(true, 0, fetched, received);
    EXPECT_EQ(2, queries);
    EXPECT_EQ(1, callback.pool_receipts);
}

TEST(wallet_pool, retries_incomplete_remaining_pool_transactions)
{
    // Exercise refresh, incremental standalone queries, and legacy standalone queries.
    for (unsigned mode = 0; mode < 3; ++mode)
    for (unsigned failure = 0; failure < 5; ++failure)
    {
        SCOPED_TRACE(::testing::Message() << "mode=" << mode << ", failure=" << failure);
        size_t queries = 0, body_queries = 0;
        cryptonote::transaction incoming, outgoing;
        const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
            cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
        {
            EXPECT_EQ(queries == 0 && mode != 2 ? 1 : 0, request.pool_info_since);
            response.start_height = response.current_height = 1;
            if (queries++ == 0)
            {
                response.pool_info_extent = cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::FULL;
                response.remaining_added_pool_txids = {cryptonote::get_transaction_hash(incoming),
                    cryptonote::get_transaction_hash(outgoing)};
            }
            else
            {
                add_pool_payment(response, incoming);
                add_pool_payment(response, outgoing);
            }
        };
        const auto tx_reply = [&](const cryptonote::COMMAND_RPC_GET_TRANSACTIONS::request &request,
            cryptonote::COMMAND_RPC_GET_TRANSACTIONS::response &response)
        {
            ++body_queries;
            EXPECT_EQ(mode == 2 ? 1 : 2, request.txs_hashes.size());
            if (failure == 0)
                return false;
            if (failure == 1)
                response.status = CORE_RPC_STATUS_BUSY;
            if (failure >= 3)
            {
                response.txs.resize(request.txs_hashes.size());
                for (auto &entry : response.txs)
                {
                    entry.in_pool = failure == 3;
                    entry.tx_hash = epee::string_tools::pod_to_hex(crypto::rand<crypto::hash>());
                }
            }
            return true;
        };
        tools::wallet2 w(cryptonote::MAINNET, 1, true,
            std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply, tx_reply)));
        wallet_pool_test::prepare_refresh(w);
        incoming = make_pool_payment(w);
        outgoing.version = 1;
        wallet_pool_test::add_spent_output(w, outgoing);
        auto &pending = wallet_pool_test::unconfirmed_tx(w, cryptonote::get_transaction_hash(outgoing));
        pending.m_tx = outgoing;
        pending.m_sent_time = 0;
        pool_callback callback;
        w.callback(&callback);

        uint64_t fetched = 0;
        bool received = false;
        if (mode != 0)
        {
            std::vector<std::tuple<cryptonote::transaction, crypto::hash, bool>> txs;
            w.update_pool_state(txs, true, mode == 1);
            w.process_pool_state(txs);
        }
        else
            w.refresh(true, 0, fetched, received);
        EXPECT_EQ(1, body_queries);
        EXPECT_EQ(0, callback.pool_receipts);
        EXPECT_EQ(0, wallet_pool_test::pool_query_time(w));
        EXPECT_EQ(tools::wallet2::unconfirmed_transfer_details::pending_in_pool, pending.m_state);
        tools::wallet2::transfer_container transfers;
        w.get_transfers(transfers);
        ASSERT_EQ(1, transfers.size());
        EXPECT_TRUE(transfers.front().m_spent);

        w.refresh(true, 0, fetched, received);
        EXPECT_EQ(2, queries);
        EXPECT_EQ(1, callback.pool_receipts);
        EXPECT_EQ(2, wallet_pool_test::pool_query_time(w));
    }
}

TEST(wallet_pool, preserves_cursor_when_requested_transaction_leaves_pool)
{
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        SCOPED_TRACE(::testing::Message() << "mode=" << mode);
        size_t queries = 0, body_queries = 0;
        crypto::hash txid;
        const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
            cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
        {
            EXPECT_EQ(queries == 0 ? (mode == 2 ? 0 : 1) : (mode == 2 ? 1 : 2), request.pool_info_since);
            response.start_height = response.current_height = 1;
            if (queries++ == 0)
                response.remaining_added_pool_txids = {txid};
            else
                response.removed_pool_txids = {txid};
        };
        const auto tx_reply = [&](const cryptonote::COMMAND_RPC_GET_TRANSACTIONS::request &request,
            cryptonote::COMMAND_RPC_GET_TRANSACTIONS::response &response)
        {
            ++body_queries;
            EXPECT_EQ(1, request.txs_hashes.size());
            for (const auto &hash : request.txs_hashes)
            {
                response.txs.emplace_back();
                response.txs.back().tx_hash = hash;
                response.txs.back().in_pool = false;
            }
            return true;
        };
        tools::wallet2 w(cryptonote::MAINNET, 1, true,
            std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply, tx_reply)));
        wallet_pool_test::prepare_refresh(w);
        txid = cryptonote::get_transaction_hash(make_pool_payment(w));
        pool_callback callback;
        w.callback(&callback);

        uint64_t fetched = 0;
        bool received = false;
        if (mode != 0)
        {
            std::vector<std::tuple<cryptonote::transaction, crypto::hash, bool>> txs;
            w.update_pool_state(txs, true, mode == 1);
            EXPECT_TRUE(txs.empty());
            w.process_pool_state(txs);
        }
        else
            w.refresh(true, 0, fetched, received);
        EXPECT_EQ(mode == 2 ? 1 : 2, wallet_pool_test::pool_query_time(w));

        w.refresh(true, 0, fetched, received);
        EXPECT_EQ(2, queries);
        EXPECT_EQ(1, body_queries);
        EXPECT_EQ(0, callback.pool_receipts);
        EXPECT_EQ(2, wallet_pool_test::pool_query_time(w));
    }
}

TEST(wallet_pool, retries_full_pool_after_block_parse_failure)
{
    size_t queries = 0;
    cryptonote::transaction tx;
    const auto reply = [&](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
        cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
    {
        EXPECT_EQ(queries == 0 ? 1 : 0, request.pool_info_since);
        response.start_height = response.current_height = 1;
        add_pool_payment(response, tx);
        if (queries++ == 0)
        {
            response.current_height = 2;
            response.blocks.emplace_back();
            response.output_indices.emplace_back();
        }
    };
    tools::wallet2 w(cryptonote::MAINNET, 1, true,
        std::unique_ptr<epee::net_utils::http::http_client_factory>(new pool_http_client_factory(reply)));
    wallet_pool_test::prepare_refresh(w);
    tx = make_pool_payment(w);
    pool_callback callback;
    w.callback(&callback);

    uint64_t fetched = 0;
    bool received = false;
    w.refresh(true, 0, fetched, received);
    EXPECT_EQ(2, queries);
    EXPECT_EQ(1, callback.pool_receipts);
    EXPECT_EQ(2, wallet_pool_test::pool_query_time(w));
}

namespace
{
    // A node with a chain and a pool that change. The wallet asks it with every refresh.
    struct small_node
    {
        struct added_block
        {
            cryptonote::block block;
            std::vector<cryptonote::transaction> txs;
        };
        std::vector<added_block> chain;
        std::vector<cryptonote::transaction> pool;
        std::vector<crypto::hash> removed, added;       // since the wallet has asked the last time
        size_t blocks_per_answer = 1000;
        bool pool_can_be_read = true;
        size_t answers_about_transactions = 1000;       // then no more
        std::vector<bool> asked_for_all;                // (each time that it has asked about the pool)

        void add_block(const std::vector<cryptonote::transaction> &txs = {},
            const cryptonote::account_public_address *reward_to = nullptr)
        {
            cryptonote::account_base somebody;
            somebody.generate();
            auto block = make_refresh_block(chain.size(), cryptonote::get_block_hash(chain.back().block),
                reward_to ? *reward_to : somebody.get_keys().m_account_address);
            for (const auto &tx : txs)
            {
                block.tx_hashes.push_back(cryptonote::get_transaction_hash(tx));
                leaves_pool(tx);
            }
            chain.push_back({block, txs});
        }

        // The last blocks are not on the chain any more. What was in them is in the pool again.
        void remove_blocks(size_t number)
        {
            for (; number > 0; --number)
            {
                const auto txs = chain.back().txs;
                chain.pop_back();
                for (const auto &tx : txs)
                    gets_into_pool(tx);
            }
        }

        void gets_into_pool(const cryptonote::transaction &tx)
        {
            pool.push_back(tx);
            added.push_back(cryptonote::get_transaction_hash(tx));
        }

        void leaves_pool(const cryptonote::transaction &tx)
        {
            const auto id = cryptonote::get_transaction_hash(tx);
            const auto is_it = [&id](const cryptonote::transaction &other)
                { return cryptonote::get_transaction_hash(other) == id; };
            const auto it = std::find_if(pool.begin(), pool.end(), is_it);
            if (it == pool.end())
                return;
            pool.erase(it);
            added.erase(std::remove(added.begin(), added.end(), id), added.end());
            removed.push_back(id);
        }

        void answer(const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
            cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response)
        {
            using rpc = cryptonote::COMMAND_RPC_GET_BLOCKS_FAST;
            if (request.requested_info == rpc::BLOCKS_ONLY)
                response.pool_info_extent = rpc::NONE;
            else if (!pool_can_be_read)
            {
                response.pool_info_extent = rpc::NONE;
                if (request.requested_info == rpc::POOL_ONLY)
                    response.status = CORE_RPC_STATUS_BUSY;
            }
            else
            {
                asked_for_all.push_back(request.pool_info_since == 0);
                for (const auto &tx : pool)
                    if (request.pool_info_since == 0 || std::count(added.begin(), added.end(), cryptonote::get_transaction_hash(tx)))
                        add_pool_payment(response, tx);
                if (request.pool_info_since != 0)
                    response.removed_pool_txids = removed;
                added.clear();
                removed.clear();
            }

            response.current_height = chain.size();
            if (request.requested_info == rpc::POOL_ONLY)
                return;
            // from the newest block on that both have
            size_t start = 0;
            for (const auto &id : request.block_ids)
            {
                const auto known = std::find_if(chain.begin(), chain.end(), [&id](const added_block &entry)
                    { return cryptonote::get_block_hash(entry.block) == id; });
                if (known == chain.end())
                    continue;
                start = known - chain.begin();
                break;
            }
            for (size_t i = start; i < chain.size() && i < start + blocks_per_answer; ++i)
            {
                add_refresh_block(response, chain[i].block);
                for (const auto &tx : chain[i].txs)
                {
                    response.blocks.back().txs.push_back(cryptonote::tx_to_blob(tx));
                    response.output_indices.back().indices.emplace_back();
                    response.output_indices.back().indices.back().indices.resize(tx.vout.size());
                }
            }
        }

        bool answer_about_transactions(const cryptonote::COMMAND_RPC_GET_TRANSACTIONS::request &request,
            cryptonote::COMMAND_RPC_GET_TRANSACTIONS::response &response)
        {
            if (answers_about_transactions == 0)
                return false;
            --answers_about_transactions;
            // (in the order of the question)
            for (const std::string &id : request.txs_hashes)
                for (size_t height = 0; height < chain.size(); ++height)
                    for (const auto &tx : chain[height].txs)
                    {
                        if (id != epee::string_tools::pod_to_hex(cryptonote::get_transaction_hash(tx)))
                            continue;
                        cryptonote::COMMAND_RPC_GET_TRANSACTIONS::entry entry = AUTO_VAL_INIT(entry);
                        entry.tx_hash = id;
                        entry.as_hex = epee::string_tools::buff_to_hex_nodelimer(cryptonote::tx_to_blob(tx));
                        entry.block_height = height;
                        entry.block_timestamp = chain[height].block.timestamp;
                        entry.output_indices.resize(tx.vout.size());
                        response.txs.push_back(entry);
                    }
            return true;
        }
    };

    // a wallet that asks such a node
    class wallet_of_small_node : public ::testing::Test
    {
    protected:
        using payment = tools::wallet2::unconfirmed_transfer_details;

        small_node node;
        tools::wallet2 w;
        pool_callback callback;

        wallet_of_small_node()
            : w(cryptonote::MAINNET, 1, true, std::unique_ptr<epee::net_utils::http::http_client_factory>(
                new pool_http_client_factory([this](const cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::request &request,
                    cryptonote::COMMAND_RPC_GET_BLOCKS_FAST::response &response) { node.answer(request, response); },
                [this](const cryptonote::COMMAND_RPC_GET_TRANSACTIONS::request &request,
                    cryptonote::COMMAND_RPC_GET_TRANSACTIONS::response &response) { return node.answer_about_transactions(request, response); }))) {}

        void SetUp() override
        {
            wallet_pool_test::prepare_refresh(w);
            w.callback(&callback);
            node.chain.push_back({wallet_pool_test::genesis(w), {}});
        }

        const cryptonote::account_public_address &own_address() const { return w.get_account().get_keys().m_account_address; }

        uint64_t refresh(uint64_t max_blocks = std::numeric_limits<uint64_t>::max(), bool check_pool = true)
        {
            uint64_t fetched = 0;
            bool received = false;
            w.refresh(true, 0, fetched, received, check_pool, true, max_blocks);
            return fetched;
        }

        // The wallet pays somebody with this output, as it is after a transfer. `age`: so many seconds ago
        cryptonote::transaction pay(const crypto::key_image &output, uint64_t age = 0)
        {
            cryptonote::account_base somebody;
            somebody.generate();
            cryptonote::transaction tx;
            tx.version = 1;
            cryptonote::txin_to_key input = AUTO_VAL_INIT(input);
            input.amount = 9;
            input.k_image = output;
            input.key_offsets = {0};
            tx.vin.push_back(input);
            crypto::public_key public_key;
            crypto::secret_key secret_key;
            crypto::generate_keys(public_key, secret_key);
            EXPECT_TRUE(cryptonote::add_tx_pub_key_to_extra(tx, public_key));
            tx.vout.push_back({8, cryptonote::txout_to_key(public_key)});
            tx.signatures.push_back(std::vector<crypto::signature>(1));

            payment &details = wallet_pool_test::unconfirmed_tx(w, cryptonote::get_transaction_hash(tx));
            details.m_tx = tx;
            details.m_amount_in = 9;
            details.m_amount_out = 8;
            details.m_change = 0;
            details.m_sent_time = time(nullptr) - age;
            details.m_dests = {cryptonote::tx_destination_entry(8, somebody.get_keys().m_account_address, false)};
            details.m_payment_id = crypto::rand<crypto::hash>();
            details.m_state = payment::pending;
            details.m_timestamp = time(nullptr) - age;
            details.m_subaddr_account = 0;
            details.m_subaddr_indices = {0};
            details.m_rings = {{output, input.key_offsets}};
            wallet_pool_test::set_spent(w, output);
            return tx;
        }

        payment &waiting(const cryptonote::transaction &tx)
        {
            const size_t before = wallet_pool_test::unconfirmed_txs(w);
            payment &details = wallet_pool_test::unconfirmed_tx(w, cryptonote::get_transaction_hash(tx));
            EXPECT_EQ(before, wallet_pool_test::unconfirmed_txs(w)) << "the wallet does not know that payment";
            return details;
        }

        bool is_confirmed(const cryptonote::transaction &tx, uint64_t height, const payment &as_made) const
        {
            std::list<std::pair<crypto::hash, tools::wallet2::confirmed_transfer_details>> payments;
            w.get_payments_out(payments, 0);
            for (const auto &known : payments)
            {
                if (known.first != cryptonote::get_transaction_hash(tx))
                    continue;
                EXPECT_EQ(height, known.second.m_block_height);
                EXPECT_EQ(as_made.m_payment_id, known.second.m_payment_id);
                EXPECT_EQ(9, known.second.m_amount_in);
                EXPECT_EQ(as_made.m_dests.size(), known.second.m_dests.size());
                if (known.second.m_dests.size() == 1)
                {
                    EXPECT_EQ(8, known.second.m_dests[0].amount);
                    EXPECT_EQ(as_made.m_dests[0].addr, known.second.m_dests[0].addr);
                }
                return true;
            }
            return false;
        }

        // the incoming payments that the wallet has seen in the pool
        std::set<crypto::hash> incoming() const
        {
            std::list<std::pair<crypto::hash, tools::wallet2::pool_payment_details>> payments;
            w.get_unconfirmed_payments(payments);
            std::set<crypto::hash> ids;
            for (const auto &known : payments)
                ids.insert(known.second.m_pd.m_tx_hash);
            return ids;
        }
    };

    const uint64_t LONG_AGO = 1000;     // seconds: by then a payment that is nowhere is lost
}

// The daemon says what has changed in its pool since the wallet has asked the last time.
TEST_F(wallet_of_small_node, a_payment_that_leaves_the_pool_is_lost_after_a_while)
{
    node.add_block({}, &own_address());
    refresh();
    const auto output = wallet_pool_test::newest_output(w);
    const auto tx = pay(output);
    node.gets_into_pool(tx);
    refresh();
    EXPECT_EQ(payment::pending_in_pool, waiting(tx).m_state);
    // nothing has changed
    waiting(tx).m_sent_time -= LONG_AGO;
    refresh();
    ASSERT_FALSE(node.asked_for_all.back());
    EXPECT_EQ(payment::pending_in_pool, waiting(tx).m_state);
    EXPECT_TRUE(wallet_pool_test::is_spent(w, output));

    // It leaves the pool, but it could still come back
    waiting(tx).m_sent_time += LONG_AGO;
    node.leaves_pool(tx);
    refresh();
    ASSERT_FALSE(node.asked_for_all.back());
    EXPECT_EQ(payment::pending, waiting(tx).m_state);
    EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
    refresh();
    EXPECT_EQ(payment::pending, waiting(tx).m_state);
    node.gets_into_pool(tx);
    refresh();
    EXPECT_EQ(payment::pending_in_pool, waiting(tx).m_state);

    // The same if the daemon does not say what has changed, but all that is in its pool
    node.leaves_pool(tx);
    wallet_pool_test::ask_for_whole_pool(w);
    refresh();
    ASSERT_TRUE(node.asked_for_all.back());
    EXPECT_EQ(payment::pending, waiting(tx).m_state);
    node.gets_into_pool(tx);
    wallet_pool_test::ask_for_whole_pool(w);
    refresh();
    ASSERT_TRUE(node.asked_for_all.back());
    EXPECT_EQ(payment::pending_in_pool, waiting(tx).m_state);

    // and then no more. As long as nobody knows what is in the pool, nothing is said about it
    node.leaves_pool(tx);
    refresh();
    waiting(tx).m_sent_time -= LONG_AGO;
    refresh(100, false);
    EXPECT_EQ(payment::pending, waiting(tx).m_state);
    node.pool_can_be_read = false;
    refresh();
    EXPECT_EQ(payment::pending, waiting(tx).m_state);
    EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
    node.pool_can_be_read = true;
    refresh();
    EXPECT_EQ(payment::failed, waiting(tx).m_state);
    EXPECT_FALSE(wallet_pool_test::is_spent(w, output));

    // it turns up all the same
    node.gets_into_pool(tx);
    refresh();
    EXPECT_EQ(payment::pending_in_pool, waiting(tx).m_state);
    EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
    const payment as_made = waiting(tx);
    node.add_block({tx});
    refresh();
    EXPECT_EQ(0, wallet_pool_test::unconfirmed_txs(w));
    EXPECT_TRUE(is_confirmed(tx, 2, as_made));
}

// A program can also ask for the pool alone, before it shows the payments for one
TEST_F(wallet_of_small_node, the_pool_alone_can_tell_what_has_become_of_a_payment)
{
    node.add_block({}, &own_address());
    refresh();
    const auto output = wallet_pool_test::newest_output(w);
    const auto tx = pay(output, LONG_AGO);
    const auto look = [this](bool refreshed)
    {
        std::vector<std::tuple<cryptonote::transaction, crypto::hash, bool>> txs;
        w.update_pool_state(txs, refreshed, true);
    };
    for (const bool ask_for_all : {false, true})
    {
        SCOPED_TRACE(ask_for_all);
        // it can be in a block that this wallet does not know yet
        look(false);
        EXPECT_NE(payment::failed, waiting(tx).m_state);
        EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
        look(true);
        EXPECT_EQ(payment::failed, waiting(tx).m_state);
        EXPECT_FALSE(wallet_pool_test::is_spent(w, output));
        // it turns up all the same
        node.gets_into_pool(tx);
        look(false);
        EXPECT_EQ(payment::pending_in_pool, waiting(tx).m_state);
        EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
        node.leaves_pool(tx);
    }
}

// A payment can leave the pool with a block and come back when that block makes way for another one, all since the wallet has asked
// the last time. Then the daemon names it twice.
TEST_F(wallet_of_small_node, a_payment_that_left_the_pool_and_came_back_is_there)
{
    node.add_block({}, &own_address());
    refresh();
    const auto output = wallet_pool_test::newest_output(w);
    const auto outgoing = pay(output, LONG_AGO), received = make_pool_payment(w);
    const auto received_id = cryptonote::get_transaction_hash(received);
    node.gets_into_pool(outgoing);
    node.gets_into_pool(received);
    refresh();
    EXPECT_EQ((std::set<crypto::hash>{received_id}), incoming());

    node.add_block({outgoing, received});
    node.remove_blocks(1);
    ASSERT_EQ(2, node.removed.size());
    ASSERT_EQ(2, node.added.size());
    refresh();
    ASSERT_FALSE(node.asked_for_all.back());
    EXPECT_EQ(payment::pending_in_pool, waiting(outgoing).m_state);
    EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
    EXPECT_EQ((std::set<crypto::hash>{received_id}), incoming());

    node.leaves_pool(received);
    refresh();
    EXPECT_TRUE(incoming().empty());
}

// The wallet can read the chain in several steps. A payment that has left the pool can be in a block that is still to come.
TEST_F(wallet_of_small_node, a_payment_in_a_block_that_is_still_to_come_is_not_lost)
{
    for (const bool ask_for_all : {false, true})
    {
        SCOPED_TRACE(ask_for_all);
        node.blocks_per_answer = 1000;
        node.add_block({}, &own_address());
        refresh();
        const auto output = wallet_pool_test::newest_output(w);
        const auto tx = pay(output, LONG_AGO);
        node.gets_into_pool(tx);
        refresh();
        const payment as_made = waiting(tx);
        for (size_t i = 0; i < 5; ++i)
            node.add_block();
        node.add_block({tx});
        const size_t height = node.chain.size() - 1;
        node.add_block();

        node.blocks_per_answer = 2;
        if (ask_for_all)
            wallet_pool_test::ask_for_whole_pool(w);
        size_t steps = 0;
        while (w.get_blockchain_current_height() <= height)
        {
            EXPECT_NE(payment::failed, waiting(tx).m_state);
            EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
            ASSERT_GT(refresh(1), 0);
            ++steps;
        }
        EXPECT_GT(steps, 3);
        EXPECT_EQ(0, wallet_pool_test::unconfirmed_txs(w));
        EXPECT_TRUE(is_confirmed(tx, height, as_made));
        EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
        refresh();
    }
}

// The output of a payment that is lost can be the output of another one. It is free only when none of them needs it any more.
TEST_F(wallet_of_small_node, an_output_is_not_free_while_another_payment_uses_it)
{
    node.add_block({}, &own_address());
    refresh();
    const auto output = wallet_pool_test::newest_output(w);
    const auto first = pay(output, LONG_AGO), second = pay(output);
    refresh();
    EXPECT_EQ(payment::failed, waiting(first).m_state);
    EXPECT_EQ(payment::pending, waiting(second).m_state);
    EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
    waiting(second).m_sent_time -= LONG_AGO;
    refresh();
    EXPECT_EQ(payment::failed, waiting(second).m_state);
    EXPECT_FALSE(wallet_pool_test::is_spent(w, output));
}

// Two blocks compete, and the one with the payments of this wallet loses. They wait for a block once more, and nobody but this
// wallet knows whom they are for.
TEST_F(wallet_of_small_node, payments_of_a_block_that_has_lost_wait_again)
{
    // One of them spends an output that has come with a block before that one, or with a payment in it.
    for (const bool same_block : {false, true})
    {
        SCOPED_TRACE(same_block);
        const size_t before = node.chain.size();
        const auto source = make_pool_payment(w), received = make_pool_payment(w);
        const auto received_id = cryptonote::get_transaction_hash(received);
        node.gets_into_pool(received);
        node.add_block({source});
        refresh();
        EXPECT_EQ((std::set<crypto::hash>{received_id}), incoming());
        const size_t receipts = callback.pool_receipts;
        const auto output = wallet_pool_test::newest_output(w);
        const auto tx = pay(output, LONG_AGO);
        const payment as_made = waiting(tx);
        node.gets_into_pool(tx);
        refresh();
        EXPECT_EQ(payment::pending_in_pool, waiting(tx).m_state);
        // what this wallet has sent counts at once, and what it has received counts when it is in a block
        const uint64_t balance = w.balance_all(false);
        node.add_block({tx, received});
        const uint64_t timestamp = node.chain.back().block.timestamp;
        refresh();
        EXPECT_EQ(0, wallet_pool_test::unconfirmed_txs(w));
        EXPECT_TRUE(is_confirmed(tx, before + 1, as_made));
        EXPECT_TRUE(incoming().empty());
        EXPECT_EQ(balance + 8, w.balance_all(false));
        EXPECT_EQ(as_made.m_subaddr_account, wallet_pool_test::account_of(w, tx));
        wallet_pool_test::account_of(w, tx) = 7;

        // the reorg
        node.remove_blocks(same_block ? 2 : 1);
        if (same_block)
            node.add_block({source});
        for (size_t i = 0; i < 2; ++i)
            node.add_block();
        refresh();
        EXPECT_FALSE(is_confirmed(tx, 0, as_made));
        EXPECT_NE(payment::failed, waiting(tx).m_state);
        EXPECT_EQ(as_made.m_payment_id, waiting(tx).m_payment_id);
        ASSERT_EQ(1, waiting(tx).m_dests.size());
        EXPECT_EQ(as_made.m_dests[0].addr, waiting(tx).m_dests[0].addr);
        EXPECT_EQ(8, waiting(tx).m_dests[0].amount);
        EXPECT_EQ(9, waiting(tx).m_amount_in);
        EXPECT_EQ(8, waiting(tx).m_amount_out);
        EXPECT_EQ(timestamp, waiting(tx).m_timestamp);
        EXPECT_EQ(7, waiting(tx).m_subaddr_account);
        waiting(tx).m_subaddr_account = as_made.m_subaddr_account;
        EXPECT_EQ(as_made.m_subaddr_indices, waiting(tx).m_subaddr_indices);
        EXPECT_EQ(as_made.m_rings, waiting(tx).m_rings);
        EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
        // what is in the pool now has been there before, and the wallet has looked at it then
        refresh();
        EXPECT_TRUE(node.asked_for_all.back());
        EXPECT_EQ(payment::pending_in_pool, waiting(tx).m_state);
        EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
        EXPECT_EQ((std::set<crypto::hash>{received_id}), incoming());
        EXPECT_EQ(receipts + 1, callback.pool_receipts);
        EXPECT_EQ(balance, w.balance_all(false));
        refresh();
        EXPECT_FALSE(node.asked_for_all.back());

        // they get into a block once more
        node.add_block({received, tx});
        refresh();
        EXPECT_EQ(0, wallet_pool_test::unconfirmed_txs(w));
        EXPECT_TRUE(is_confirmed(tx, node.chain.size() - 1, as_made));
        EXPECT_TRUE(incoming().empty());
        EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
        EXPECT_EQ(balance + 8, w.balance_all(false));
        refresh();
    }
}

// The payment does not hold on the new chain, so it is in no pool any more. Some time after the reorg its money is free again.
TEST_F(wallet_of_small_node, a_payment_that_did_not_come_back_is_lost_after_a_while)
{
    // The output has come with a block before that one, or with one that has lost as well and is in another block now
    for (const bool same_fate : {false, true})
    {
        SCOPED_TRACE(same_fate);
        const auto source = make_pool_payment(w);
        node.add_block({source});
        refresh();
        const auto output = wallet_pool_test::newest_output(w);
        const auto tx = pay(output, LONG_AGO);
        node.add_block({tx});
        refresh();
        EXPECT_EQ(0, wallet_pool_test::unconfirmed_txs(w));
        node.remove_blocks(same_fate ? 2 : 1);
        node.leaves_pool(tx);
        if (same_fate)
            node.add_block({source});
        node.add_block();
        node.add_block();
        // (a program hears of it before the wallet has read the other blocks)
        size_t heard = 0;
        callback.on_blocks_gone = [&]()
        {
            ++heard;
            EXPECT_EQ(payment::pending, waiting(tx).m_state);
            if (!same_fate)
            {
                EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
            }
        };
        for (size_t i = 0; i < 2; ++i)
        {
            refresh();
            EXPECT_EQ(payment::pending, waiting(tx).m_state);
            EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
        }
        EXPECT_EQ(1, heard);
        callback.on_blocks_gone = nullptr;
        waiting(tx).m_sent_time -= LONG_AGO;
        refresh();
        EXPECT_EQ(payment::failed, waiting(tx).m_state);
        EXPECT_FALSE(wallet_pool_test::is_spent(w, output));
        // the wallet does not spend it a second time by a block that comes later
        node.add_block();
        refresh();
        EXPECT_FALSE(wallet_pool_test::is_spent(w, output));
        wallet_pool_test::forget_unconfirmed_tx(w, cryptonote::get_transaction_hash(tx));
    }
}

// The wallet syncs in the background, without the key to spend, and meanwhile the block with its payment loses. The books of that time
// are entered when the background sync ends. With a password of its own for it, the wallet comes from its file then.
TEST_F(wallet_of_small_node, payments_of_a_lost_block_wait_after_a_background_sync)
{
    const boost::filesystem::path folder = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path();
    boost::filesystem::create_directories(folder);
    const epee::scope_guard cleanup([&] { boost::filesystem::remove_all(folder); });
    w.store_to((folder / "wallet").string(), "");

    // The output that the payment uses has come with a block before that one, or with one that has lost as well and is in another block now
    for (const bool own_password : {false, true})
        for (const int kind : {0, 1, 2, 3})
        {
            const bool comes_back = kind < 2, same_fate = kind % 2;
            // (The payments of these tests use 9 from outputs of 8, and the wallet corrects what it has noted when such a payment is in a block)
            const uint64_t value = same_fate && !comes_back ? 8 : 9;
            SCOPED_TRACE(own_password);
            SCOPED_TRACE(comes_back);
            SCOPED_TRACE(same_fate);
            if (own_password)
                w.setup_background_sync(tools::wallet2::BackgroundSyncCustomPassword, "", epee::wipeable_string("another one"));
            else
                w.setup_background_sync(tools::wallet2::BackgroundSyncReusePassword, "", boost::none);
            const auto source = make_pool_payment(w);
            node.add_block({source});
            refresh();
            const auto output = wallet_pool_test::newest_output(w);
            const auto tx = pay(output, LONG_AGO);
            const payment as_made = waiting(tx);
            node.add_block({tx});
            refresh();
            EXPECT_TRUE(is_confirmed(tx, node.chain.size() - 1, as_made));
            const uint64_t balance = w.balance_all(false);

            w.start_background_sync();
            node.remove_blocks(same_fate ? 2 : 1);
            if (same_fate)
                node.add_block({source});
            node.add_block();
            if (comes_back)
                node.add_block({tx});
            else
                node.leaves_pool(tx);
            node.add_block();
            refresh();
            w.stop_background_sync("");
            EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
            EXPECT_EQ(balance, w.balance_all(false));
            if (comes_back)
            {
                EXPECT_EQ(0, wallet_pool_test::unconfirmed_txs(w));
                EXPECT_TRUE(is_confirmed(tx, node.chain.size() - 2, as_made));
                refresh();
                EXPECT_TRUE(is_confirmed(tx, node.chain.size() - 2, as_made));
                // and it is one of its own payments still, if the chain changes once more
                node.remove_blocks(2);
                node.add_block();
                node.add_block();
                node.add_block();
                refresh();
                EXPECT_EQ(payment::pending, waiting(tx).m_state);
                refresh();
                EXPECT_EQ(payment::pending_in_pool, waiting(tx).m_state);
                node.leaves_pool(tx);
            }
            EXPECT_FALSE(is_confirmed(tx, 0, as_made));
            EXPECT_EQ(as_made.m_payment_id, waiting(tx).m_payment_id);
            ASSERT_EQ(1, waiting(tx).m_dests.size());
            EXPECT_EQ(as_made.m_dests[0].addr, waiting(tx).m_dests[0].addr);
            refresh();
            EXPECT_EQ(payment::pending, waiting(tx).m_state);
            EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
            // it is nowhere for some minutes
            waiting(tx).m_sent_time -= LONG_AGO;
            refresh();
            EXPECT_EQ(payment::failed, waiting(tx).m_state);
            EXPECT_FALSE(wallet_pool_test::is_spent(w, output));
            EXPECT_EQ(balance + value, w.balance_all(false));
            wallet_pool_test::forget_unconfirmed_tx(w, cryptonote::get_transaction_hash(tx));
        }
}

// For the scan of a single transaction, the wallet takes the blocks from there on out of its books and asks for what was in them once
// more. If it gets no answer, it still knows whom its payments were for.
TEST_F(wallet_of_small_node, a_scan_that_fails_does_not_forget_the_payments)
{
    w.set_trusted_daemon(true);
    const auto received = make_pool_payment(w);
    node.add_block({received});
    refresh();
    const auto output = wallet_pool_test::newest_output(w);
    const auto tx = pay(output);
    const payment as_made = waiting(tx);
    node.add_block({tx});
    refresh();
    const uint64_t height = node.chain.size() - 1;
    EXPECT_TRUE(is_confirmed(tx, height, as_made));
    // (another one waits, and what it uses has come with a block that is read once more as well)
    node.add_block({make_pool_payment(w)});
    refresh();
    const auto other_output = wallet_pool_test::newest_output(w);
    const auto other = pay(other_output);
    node.gets_into_pool(other);
    refresh();
    EXPECT_EQ(payment::pending_in_pool, waiting(other).m_state);
    const uint64_t balance = w.balance_all(false);

    for (const size_t answers : {1, 0, 2})
    {
        SCOPED_TRACE(answers);
        node.answers_about_transactions = answers;
        if (answers < 2)
        {
            EXPECT_ANY_THROW(w.scan_tx({cryptonote::get_transaction_hash(received)}));
            refresh();
        }
        else
            w.scan_tx({cryptonote::get_transaction_hash(received)});
        EXPECT_EQ(1, wallet_pool_test::unconfirmed_txs(w));
        EXPECT_EQ(payment::pending_in_pool, waiting(other).m_state);
        EXPECT_TRUE(is_confirmed(tx, height, as_made));
        EXPECT_TRUE(wallet_pool_test::is_spent(w, output));
        EXPECT_TRUE(wallet_pool_test::is_spent(w, other_output));
        EXPECT_EQ(balance, w.balance_all(false));
    }
}

// Another copy of the wallet has made the payment. This one only knows what was in the block, so nothing of it is left without that.
TEST_F(wallet_of_small_node, a_payment_that_was_found_in_a_block_goes_with_it)
{
    node.add_block({}, &own_address());
    refresh();
    const auto output = wallet_pool_test::newest_output(w);
    const auto tx = pay(output);
    wallet_pool_test::forget_unconfirmed_tx(w, cryptonote::get_transaction_hash(tx));
    node.add_block({tx});
    refresh();
    std::list<std::pair<crypto::hash, tools::wallet2::confirmed_transfer_details>> payments;
    w.get_payments_out(payments, 0);
    ASSERT_EQ(1, payments.size());
    EXPECT_TRUE(wallet_pool_test::is_spent(w, output));

    node.remove_blocks(1);
    node.leaves_pool(tx);
    node.add_block();
    node.add_block();
    refresh();
    payments.clear();
    w.get_payments_out(payments, 0);
    EXPECT_TRUE(payments.empty());
    EXPECT_EQ(0, wallet_pool_test::unconfirmed_txs(w));
    EXPECT_FALSE(wallet_pool_test::is_spent(w, output));
}

namespace
{
    // answers what the outputs at some places of the chain are
    class outputs_http_client_factory : public epee::net_utils::http::http_client_factory
    {
    public:
        using output = cryptonote::COMMAND_RPC_GET_OUTPUTS_BIN::outkey;
        using lookup = std::function<output(uint64_t)>;

        explicit outputs_http_client_factory(const lookup &look): look(look) {}

        std::unique_ptr<epee::net_utils::http::abstract_http_client> create() override
        {
            return std::unique_ptr<epee::net_utils::http::abstract_http_client>(new client(look));
        }

    private:
        class client : public net::http::client
        {
            epee::net_utils::http::http_response_info response;
            lookup look;

        public:
            explicit client(const lookup &look): look(look) {}

            bool invoke(const boost::string_ref uri, const boost::string_ref method, const boost::string_ref body,
                std::chrono::milliseconds timeout, const epee::net_utils::http::http_response_info **result,
                const epee::net_utils::http::fields_list &headers) override
            {
                if (uri == "/json_rpc")
                {
                    // the wallet asks about the proof of stake era before it picks a ring: a daemon that has none
                    EXPECT_NE(std::string::npos, std::string(body.data(), body.size()).find("\"get_pos_info\""));
                    response.m_response_code = 200;
                    response.m_body = R"({"jsonrpc":"2.0","id":"0","error":{"code":-32601,"message":"Method not found"}})";
                    *result = &response;
                    return true;
                }
                EXPECT_EQ("/get_outs.bin", uri);
                cryptonote::COMMAND_RPC_GET_OUTPUTS_BIN::request request = AUTO_VAL_INIT(request);
                EXPECT_TRUE(epee::serialization::load_t_from_binary(request, std::string(body.data(), body.size())));
                cryptonote::COMMAND_RPC_GET_OUTPUTS_BIN::response outputs = AUTO_VAL_INIT(outputs);
                outputs.status = CORE_RPC_STATUS_OK;
                for (const auto &wanted : request.outputs)
                    outputs.outs.push_back(look(wanted.index));
                response.m_response_code = 200;
                const auto blob = epee::serialization::store_t_to_binary(outputs);
                response.m_body.assign(reinterpret_cast<const char *>(blob.data()), blob.size());
                *result = &response;
                return true;
            }
        };

        lookup look;
    };
}

// The wallet remembers the ring of an output when it makes a payment, and uses it again for the next one. But the place of the output
// changes when its payment gets into another block after a reorg.
TEST(wallet_rings, an_output_that_has_moved_can_be_spent)
{
    const auto path = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("rapd-rings-%%%%-%%%%");
    const epee::scope_guard cleanup([&] { boost::filesystem::remove_all(path); });
    const size_t ring_size = 21, blocks = 1000, outputs_per_block = 5;
    std::vector<uint64_t> outputs_of_blocks;
    for (size_t i = 0; i < blocks; ++i)
        outputs_of_blocks.push_back((i + 1) * outputs_per_block);

    outputs_http_client_factory::output own;
    uint64_t place = 0;
    tools::wallet2 w(cryptonote::MAINNET, 1, true, std::unique_ptr<epee::net_utils::http::http_client_factory>(
        new outputs_http_client_factory([&](uint64_t index) {
            outputs_http_client_factory::output other = own;
            if (index != place)
            {
                other.key = rct::rct2pk(rct::pkGen());
                other.mask = rct::pkGen();
            }
            return other;
        })));
    w.set_offline(true);
    w.generate("", "");
    w.set_offline(false);
    ASSERT_TRUE(w.set_ring_database(path.string()));

    // `known` is what the wallet remembers, and the output is at `now`
    const auto pick = [&](const std::vector<uint64_t> &known, uint64_t now) {
        const auto &transfer = wallet_pool_test::add_rct_output(w, now);
        place = now;
        own.key = transfer.get_public_key();
        own.mask = rct::commit(transfer.amount(), transfer.m_mask);
        own.unlocked = true;
        if (!known.empty())
        { EXPECT_TRUE(w.set_ring(transfer.m_key_image, known, false)); }
        std::vector<uint64_t> ring;
        EXPECT_NO_THROW(ring = wallet_pool_test::pick_ring(w, ring_size, outputs_of_blocks));
        EXPECT_EQ(ring_size, ring.size());
        EXPECT_TRUE(std::is_sorted(ring.begin(), ring.end()));
        EXPECT_EQ(ring_size, std::set<uint64_t>(ring.begin(), ring.end()).size());
        EXPECT_EQ(1, std::count(ring.begin(), ring.end(), now));
        // this one is remembered now
        std::vector<uint64_t> remembered;
        EXPECT_TRUE(w.get_ring(transfer.m_key_image, remembered));
        EXPECT_EQ(ring, remembered);
        EXPECT_EQ(ring, wallet_pool_test::pick_ring(w, ring_size, outputs_of_blocks));
        return ring;
    };
    const auto common = [](const std::vector<uint64_t> &a, const std::vector<uint64_t> &b) {
        return std::count_if(a.begin(), a.end(), [&b](uint64_t i) { return std::count(b.begin(), b.end(), i); });
    };

    const uint64_t first = 4900, last = blocks * outputs_per_block - 1;
    EXPECT_EQ(ring_size, pick({}, first).size());
    std::vector<uint64_t> known;
    for (size_t i = 0; i < ring_size - 1; ++i)
        known.push_back(100 + 7 * i);
    known.push_back(first);

    // it is where it was
    EXPECT_EQ(known, pick(known, first));
    // It has moved, a little or to the very end. All the others stay
    for (const uint64_t now : {first + 1, first - 1, last, uint64_t(3)})
        EXPECT_EQ(ring_size - 1, common(known, pick(known, now)));
    // Other outputs were newer than it was. The newest one of them makes room, as that has moved as well
    std::vector<uint64_t> newer = known;
    newer.erase(newer.begin(), newer.begin() + 3);
    newer.insert(newer.end(), {first + 5, first + 9, first + 20});
    for (const uint64_t now : {first + 1, first - 1, last})
    {
        const auto ring = pick(newer, now);
        EXPECT_EQ(ring_size - 1, common(newer, ring));
        EXPECT_EQ(0, std::count(ring.begin(), ring.end(), first + 20));
    }

    // A version before this one has remembered one with the old and the new place, and another chain can have had larger rings. Not
    // always the same ones are left out, and never the one that is spent
    std::vector<uint64_t> large = known;
    large.push_back(first + 1);
    std::set<uint64_t> left_out;
    for (size_t i = 0; i < 20; ++i)
    {
        const auto ring = pick(large, first + 1);
        EXPECT_EQ(ring_size, common(large, ring));
        for (const uint64_t out : large)
            if (!std::count(ring.begin(), ring.end(), out))
                left_out.insert(out);
    }
    EXPECT_GT(left_out.size(), 3);
    for (uint64_t i = 0; i < 20; ++i)
        large.push_back(first + 2 + i);
    const auto ring = pick(large, first + 30);
    EXPECT_EQ(ring_size - 1, common(large, ring));

    // one that was smaller is filled up. The old place can be among the new ones by chance, but not each time
    EXPECT_EQ(3, common({200, 300, first}, pick({200, 300, first}, first)));
    size_t without_old_place = 0;
    for (size_t i = 0; i < 10; ++i)
    {
        const auto filled_up = pick({200, 300, first}, first + 1);
        EXPECT_EQ(2, common({200, 300}, filled_up));
        without_old_place += !std::count(filled_up.begin(), filled_up.end(), first);
    }
    EXPECT_GT(without_old_place, 0);
}

// The rings that a wallet remembers are encrypted with a key that is made from the wallet's own keys. It has to be the same one each time
// the wallet is opened, also when the wallet keeps its spend key encrypted until it asks for the password.
TEST(wallet_rings, the_rings_of_an_earlier_session_are_found)
{
    const auto dir = boost::filesystem::temp_directory_path() / boost::filesystem::unique_path("rapd-rings-%%%%-%%%%");
    boost::filesystem::create_directories(dir);
    const epee::scope_guard cleanup([&] { boost::filesystem::remove_all(dir); });
    const epee::wipeable_string password("test");
    const std::vector<uint64_t> ring{3, 7, 20};
    // (the wallet RPC program runs unattended, the command line wallet does not)
    for (const bool first_unattended: {false, true})
    {
        for (const bool second_unattended: {false, true})
        {
            SCOPED_TRACE(std::string(first_unattended ? "RPC" : "CLI") + " then " + (second_unattended ? "RPC" : "CLI"));
            const std::string file = (dir / (std::string("wallet") + (first_unattended ? "R" : "C") + (second_unattended ? "R" : "C"))).string();
            const crypto::key_image key_image = rct::rct2ki(rct::pkGen());
            {
                tools::wallet2 w(cryptonote::MAINNET, 1, first_unattended);
                w.set_offline(true);
                w.generate(file, password);
                ASSERT_TRUE(w.set_ring_database((dir / "rings").string()));
                ASSERT_TRUE(w.set_ring(key_image, ring, false));
            }
            tools::wallet2 w(cryptonote::MAINNET, 1, second_unattended);
            w.set_offline(true);
            w.load(file, password);
            ASSERT_TRUE(w.set_ring_database((dir / "rings").string()));
            std::vector<uint64_t> found;
            EXPECT_TRUE(w.get_ring(key_image, found));
            EXPECT_EQ(ring, found);
        }
    }
}
