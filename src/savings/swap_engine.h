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
#include <string>
#include <vector>

#include "swap_api.h"

// The wallet's part of a swap: what it decides, does and remembers, one step at a time.
//
// Every swap has a record that is saved before and after each step that moves coins, so that a
// wallet that was closed, or a computer that failed, goes on where it was and pays nothing twice.
namespace swaps
{
  enum class swap_state : uint8_t
  {
    funding = 0,            // Monero for the deposit is on its way from savings to the swap wallet
    offer_open = 1,         // the wallet's own offer waits for somebody to take it
    trade_started = 2,      // a trade exists: its Monero deposits are not ready yet
    paying = 3,             // to savings: the Rapd payment was made and is being sent
    paid = 4,               // to savings: the payment was sent, Haveno has not been told yet
    payment_reported = 5,   // to savings: Haveno was told; the seller has to confirm
    awaiting_payment = 6,   // to checking: the deposits are ready; the Rapd has to come in
    receipt_confirmed = 7,  // to checking: the Rapd came in and Haveno was told
    payout = 8,             // the Monero was paid out; it is not free to spend yet
    done = 9,
    failed = 10,            // nothing was paid by this wallet
    canceled = 11,
    attention = 12          // the wallet cannot go on by itself: the note says why
  };

  const char *state_name(swap_state s);
  bool is_final(swap_state s);

  struct swap_record
  {
    uint32_t number = 0;              // the wallet's own count, shown to the user
    uint8_t dir = 0;                  // direction
    bool maker = false;
    uint8_t state = 0;                // swap_state
    uint64_t created = 0;             // seconds
    uint64_t updated = 0;
    // the plan
    std::string offer_id;             // also the trade's id; empty while a maker's offer is not posted
    std::string payload_hash;
    std::string challenge;
    std::string price;                // Rapd for 1 Monero when the swap was started; empty: the market's
    bool market_price = false;        // of an offer that was taken: its price follows the market
    uint32_t deposit_ppm = 0;         // the deposit of an offer of the wallet's own, in millionths of the amount
    bool no_deposit = false;          // a maker's sell offer that a buyer without Monero can take
    bool private_offer = false;
    uint64_t xmr_amount = 0;
    uint64_t min_xmr_amount = 0;
    uint64_t rapd_limit = 0;          // to savings: the most to pay; to checking: the least to accept; 0: none
    // the deposit
    uint64_t funds_needed = 0;
    std::string fund_txid;            // the transaction that moved the deposit from savings to the swap wallet
    uint32_t fund_count = 0;          // how often the deposit was sent
    // the wallet's side of the trade
    std::string payment_account_id;
    std::string receive_address;
    uint32_t receive_index = 0;
    // the trade
    uint64_t trade_xmr = 0;
    uint64_t rapd_amount = 0;
    std::string pay_address;
    std::string pay_txid;
    uint64_t pay_fee = 0;
    uint64_t pay_time = 0;
    std::string sweep_txid;
    std::string note;
    bool disputed = false;            // the wallet stopped because the trade is in a dispute: a step says how it stands

    direction get_direction() const { return static_cast<direction>(dir); }
    swap_state get_state() const { return static_cast<swap_state>(state); }
  };

  struct swap_settings
  {
    // Monero that stays in the swap wallet after a swap, as the deposit of the next one. 0: all goes to savings.
    uint64_t keep_in_swap_wallet = 0;
    // How far the Rapd side of a trade may be from what the wallet showed when the swap was started.
    double price_tolerance = 0.01;
    // After this many seconds a payment that neither the wallet nor its node knows is given up as not sent.
    uint64_t payment_unknown_seconds = 900;
    // The same for the deposit that moves from savings to the swap wallet (both are the user's own).
    uint64_t deposit_unknown_seconds = 1800;
    // How long a swap waits for the swap wallet to show a payout that the trade calls free, before it ends
    // without moving it to savings.
    uint64_t payout_shown_seconds = 1800;
  };

  // What a step did.
  struct step_result
  {
    bool changed = false;     // the record moved on: call again
    bool error = false;       // the step could not be made now: the daemon or a node did not answer, refused, or is not ready
    std::string status;       // where the swap is, for the user
  };

  // What a new swap needs.
  struct take_params
  {
    direction dir = direction::to_savings;
    std::string offer_id;
    uint64_t xmr_amount = 0;      // 0: the offer's whole amount
    std::string challenge;        // the passphrase of a private offer
  };

  struct make_params
  {
    direction dir = direction::to_savings;
    uint64_t xmr_amount = 0;
    uint64_t min_xmr_amount = 0;  // 0: the whole amount only
    std::string price;            // Rapd for 1 Monero
    double deposit_pct = 0.15;
    bool no_deposit = false;
    bool private_offer = false;
  };

  class swap_engine
  {
  public:
    // `savings` may be null: then nothing moves between the savings account and the swap wallet.
    // `save` is called with all records whenever one changed, and must not return before they are on disk.
    swap_engine(haveno_api &haveno, checking_api &checking, savings_api *savings, const swap_settings &settings,
        std::function<void(const std::string&)> save, std::function<uint64_t()> now = std::function<uint64_t()>());

    // The records as `save` got them. False if the text is not understood (then nothing is loaded).
    bool load(const std::string &blob);
    std::string store() const;

    const std::vector<swap_record> &records() const { return m_records; }
    swap_record *find(uint32_t number);
    bool has_unfinished() const;

    // Offers that a swap in this direction can take, the best price first.
    std::vector<offer_info> offers(direction dir);
    // The Monero that must be free in the swap wallet to take the offer for this amount, or to make one.
    static uint64_t funds_to_take(direction dir, const offer_info &offer, uint64_t xmr_amount);
    static uint64_t funds_to_make(const make_params &params);

    // Starts a swap that takes an offer: its record. Throws swap_error if it cannot start.
    swap_record &take(const take_params &params);
    // Starts a swap with an offer of the wallet's own.
    swap_record &make(const make_params &params);
    // Does what can be done for the swap now. Errors of the programs come back as the status, with changed false.
    // For a swap that waits for the user nothing is done; if it waits because of a dispute, its note is brought up
    // to how the dispute stands.
    step_result step(swap_record &record);
    // Gives up a swap that has not traded yet (takes the offer back).
    void cancel(swap_record &record);
    // Ends the wallet's work on a swap whose trade has started, and leaves the trade as it is: for a trade that
    // the Haveno daemon has lost, or that is finished by hand in Haveno.
    void abandon(swap_record &record);
    // A payment that was made but never seen on the network: let the swap pay again.
    void forget_payment(swap_record &record);
    // Moves what is free in the swap wallet to savings, but for what the settings keep there. The hashes.
    std::vector<std::string> sweep_to_savings();

  private:
    void changed(swap_record &record, swap_state state);
    void save_all();
    step_result step_inner(swap_record &record);
    step_result step_funding(swap_record &record);
    step_result step_offer_open(swap_record &record);
    step_result step_trade(swap_record &record);
    step_result step_dispute(swap_record &record);
    std::string dispute_note(const swap_record &record, const trade_info &trade) const;
    step_result pay(swap_record &record, const trade_info &trade);
    step_result begin_take(swap_record &record);
    step_result begin_make(swap_record &record);
    std::string make_payment_account(swap_record &record);
    void drop_payment_account(swap_record &record);
    bool recover_made_offer(swap_record &record, step_result &result);
    uint64_t reserved_for_others(const swap_record *record) const;
    bool price_bound(const swap_record &record, uint64_t trade_xmr, uint64_t &bound);
    bool load_trade(swap_record &record, trade_info &trade, step_result &result);

    haveno_api &m_haveno;
    checking_api &m_checking;
    savings_api *m_savings;
    swap_settings m_settings;
    std::function<void(const std::string&)> m_save;
    std::function<uint64_t()> m_now;
    std::vector<swap_record> m_records;
    uint32_t m_next_number;
  };
}
