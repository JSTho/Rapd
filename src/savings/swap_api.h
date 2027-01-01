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
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

// Swaps between the checking account (Rapd) and the savings account (Monero).
//
// A swap is a trade on a Haveno network, the peer-to-peer exchange for Monero that grew out of
// Bisq: the Monero of a trade waits in a 2-of-3 multisig wallet of the two traders and an
// arbitrator while the Rapd is paid from wallet to wallet on Rapidly's own chain. The wallet
// drives a Haveno daemon that runs on the same computer, and does by itself what a trader does
// by hand in Haveno: it takes or makes the offer, pays the Rapd, checks that Rapd came in, and
// tells Haveno so.
//
// The wallet's own part is in swap_engine.h. This file holds what it needs from the three
// programs it stands between: the Haveno daemon, the Rapd wallet and the Monero savings account.
namespace swaps
{
  // The code that Rapd is listed under on a Haveno network.
  const char * const RAPD_CURRENCY_CODE = "RAPD";

  enum class direction : uint8_t
  {
    to_savings = 0,   // pay Rapd, receive Monero: the wallet is the buyer of the Monero
    to_checking = 1   // give Monero, receive Rapd: the wallet is the seller of the Monero
  };

  struct swap_error: public std::runtime_error
  {
    swap_error(const std::string &what, bool no_connection = false): std::runtime_error(what), no_connection(no_connection) {}
    bool no_connection; // the Haveno daemon was not reached
  };

  // A transaction that the savings account's program answered it could not hand to its node (the node refused it,
  // is busy, or did not answer). It counts as not sent. Any other error of a send leaves open whether it went out.
  struct send_refused: public std::runtime_error
  {
    explicit send_refused(const std::string &what): std::runtime_error(what) {}
  };

  // An offer on the Haveno network. Amounts of Monero are in piconero.
  struct offer_info
  {
    std::string id;
    std::string direction;            // of its maker: BUY (the maker buys Monero) or SELL
    std::string price;                // Rapd for 1 Monero, as a decimal text
    bool use_market_based_price = false;
    uint64_t amount = 0;
    uint64_t min_amount = 0;
    double maker_fee_pct = 0;
    double taker_fee_pct = 0;
    double buyer_security_deposit_pct = 0;
    double seller_security_deposit_pct = 0;
    std::string volume;               // Rapd for `amount`, as a decimal text
    std::string min_volume;
    std::string payment_account_id;   // of its maker
    std::string payment_method_id;
    std::string base_currency_code;
    std::string counter_currency_code;
    std::string state;
    bool is_my_offer = false;
    bool is_private_offer = false;
    std::string challenge;            // the passphrase of a private offer, known to its maker
    std::string payload_hash;         // names the offer as it was listed; a taker must give it back
  };

  struct trade_info
  {
    offer_info offer;
    std::string trade_id;             // the id of its offer
    std::string role;
    uint64_t amount = 0;              // Monero traded
    uint64_t maker_fee = 0;
    uint64_t taker_fee = 0;
    uint64_t buyer_security_deposit = 0;
    uint64_t seller_security_deposit = 0;
    uint64_t buyer_payout_tx_fee = 0;   // each side's share of the Monero fee of the payout, taken from what it gets
    uint64_t seller_payout_tx_fee = 0;
    uint64_t buyer_payout_amount = 0;   // what the payout gives each side, after that share
    uint64_t seller_payout_amount = 0;
    std::string price;
    std::string volume;               // Rapd to pay, as a decimal text
    std::string state;
    std::string phase;
    std::string period_state;
    std::string payout_state;
    std::string dispute_state;
    bool is_deposits_published = false;
    bool is_deposits_unlocked = false;
    bool has_valid_deposit_amounts = false;
    bool is_payment_sent = false;
    bool is_payment_received = false;
    bool is_payout_published = false;
    bool is_payout_unlocked = false;
    bool is_completed = false;
    bool is_canceled = false;
    bool is_cancel_signed = false;
    bool is_buyer_maker = false;      // from the contract: the maker buys the Monero
    bool has_contract = false;
    std::string maker_payment_address;  // the Rapd address of each side's payment account
    std::string taker_payment_address;
    std::string payout_tx_id;
    uint64_t deadline_time = 0;       // milliseconds
  };

  struct xmr_balances
  {
    uint64_t balance = 0;
    uint64_t available = 0;
    uint64_t pending = 0;
    uint64_t reserved_offer = 0;
    uint64_t reserved_trade = 0;
  };

  struct payment_account
  {
    std::string id;
    std::string name;
    std::string currency_code;
    std::string address;
  };

  struct post_offer_params
  {
    std::string direction;            // BUY or SELL
    std::string price;                // Rapd for 1 Monero; empty with use_market_based_price
    bool use_market_based_price = false;
    double market_price_margin_pct = 0;
    uint64_t amount = 0;
    uint64_t min_amount = 0;
    double security_deposit_pct = 0;
    std::string payment_account_id;
    bool is_private_offer = false;
    bool buyer_as_taker_without_deposit = false;
    std::string extra_info;
  };

  // The Haveno daemon. Every call throws swap_error.
  class haveno_api
  {
  public:
    virtual ~haveno_api() {}
    virtual std::string get_version() = 0;
    virtual bool account_exists() = 0;
    virtual bool is_account_open() = 0;
    virtual void create_account_from_seed(const std::string &password, const std::string &seed, uint64_t restore_height) = 0;
    virtual void open_account(const std::string &password) = 0;
    virtual bool is_app_initialized() = 0;

    virtual xmr_balances get_balances() = 0;
    virtual std::string get_primary_address() = 0;
    virtual std::string new_subaddress() = 0;
    // Sends Monero from the daemon's wallet: the transaction's hash.
    virtual std::string send_xmr(const std::string &address, uint64_t amount) = 0;
    // Sends all of it that is free: the transactions' hashes.
    virtual std::vector<std::string> sweep_xmr(const std::string &address) = 0;
    // Whether the daemon's wallet shows this transaction, in a block and no longer locked.
    virtual bool has_free_payment(const std::string &txid) = 0;

    virtual payment_account create_crypto_account(const std::string &name, const std::string &currency_code, const std::string &address) = 0;
    virtual std::vector<payment_account> get_payment_accounts() = 0;
    virtual void delete_payment_account(const std::string &id) = 0;

    // Offers of others that can be taken, and the wallet's own.
    virtual std::vector<offer_info> get_offers(const std::string &direction, const std::string &currency_code) = 0;
    virtual std::vector<offer_info> get_my_offers(const std::string &direction, const std::string &currency_code) = 0;
    virtual offer_info post_offer(const post_offer_params &params, const std::string &currency_code) = 0;
    virtual void cancel_offer(const std::string &id) = 0;

    virtual trade_info take_offer(const std::string &offer_id, const std::string &payload_hash, const std::string &payment_account_id, uint64_t amount, const std::string &challenge) = 0;
    // False if the daemon knows no open or closed trade of that id.
    virtual bool get_trade(const std::string &trade_id, trade_info &trade) = 0;
    // The trades that run, and the ones that failed.
    virtual std::vector<trade_info> get_open_trades() = 0;
    virtual std::vector<trade_info> get_failed_trades() = 0;
    virtual void confirm_payment_sent(const std::string &trade_id) = 0;
    virtual void confirm_payment_received(const std::string &trade_id) = 0;
    virtual void complete_trade(const std::string &trade_id) = 0;
    virtual void open_dispute(const std::string &trade_id) = 0;
  };

  // What came in at one address of the checking account.
  struct rapd_received
  {
    uint64_t settled = 0;     // in blocks that will not change any more, and free to spend
    uint64_t unsettled = 0;   // seen, but in the pool, in a block too young, or locked for a time
  };

  enum class rapd_payment_state : uint8_t
  {
    unknown = 0,   // neither the wallet nor its node knows the transaction
    pending = 1,   // sent, in no block yet
    in_block = 2
  };

  // The checking account: the Rapd wallet. Calls throw std::exception on errors.
  class checking_api
  {
  public:
    virtual ~checking_api() {}
    virtual unsigned int decimals() = 0;
    virtual bool is_valid_address(const std::string &address) = 0;
    virtual bool is_own_address(const std::string &address) = 0;
    // A new address of the wallet that nothing was paid to yet.
    virtual std::string new_receive_address(const std::string &label, uint32_t &index) = 0;
    // What can be spent now, after the network tax so far.
    virtual uint64_t spendable() = 0;
    // Makes the transaction that pays `amount` to `address` and keeps it ready: its hash. Nothing is sent.
    virtual std::string prepare_payment(const std::string &address, uint64_t amount, uint64_t &fee) = 0;
    // Sends the transaction that prepare_payment made last.
    virtual void send_prepared_payment(const std::string &txid) = 0;
    virtual rapd_payment_state payment_state(const std::string &txid) = 0;
    // Reads the chain, then says what came in at the address with this index.
    virtual rapd_received received_at(uint32_t index) = 0;
    // Whether the wallet's node is one that it trusts: the user's own, on this computer or named as trusted. A swap
    // takes a payment as made or as received only on the word of such a node. Any other node can show the wallet a
    // payment that was never made, or hide one that was.
    virtual bool node_is_trusted() = 0;
  };

  // The savings account: the Monero wallet. Calls throw std::exception on errors.
  class savings_api
  {
  public:
    virtual ~savings_api() {}
    virtual std::string address() = 0;
    virtual uint64_t unlocked_balance() = 0;
    // Makes the transaction that sends `amount` to `address` and keeps it ready: its hash. Nothing is sent.
    virtual std::string prepare_send(const std::string &address, uint64_t amount, uint64_t &fee) = 0;
    // Sends the transaction that prepare_send made last. Throws send_refused when the account's program
    // answers that it could not send it; after any other error it may have gone out.
    virtual void send_prepared(const std::string &txid) = 0;
    // How many blocks deep a transaction is that the account sent: 0 while it is in no block, -1 if the
    // account does not know it (it was never sent, or was dropped by the network).
    virtual int64_t sent_confirmations(const std::string &txid) = 0;
  };
}
