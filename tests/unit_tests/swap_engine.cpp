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


// The wallet's part of a swap between checking (Rapd) and savings (Monero), against stand-ins for the three
// programs it stands between: what it pays, when, and what it does after it was stopped half way.

#include "gtest/gtest.h"

#include <set>
#include <map>
#include <memory>

#include "savings/amounts.h"
#include "savings/swap_engine.h"

using namespace swaps;

namespace
{
  const uint64_t XMR = savings::MONERO_COIN;
  const uint64_t RAPD = 1000000;   // Rapd has 6 decimals

  // One Haveno daemon. The test plays the rest of the network: it lists offers and moves trades on.
  struct fake_haveno: public haveno_api
  {
    bool initialized = true;
    bool down = false;                  // nothing answers
    bool account_closed = false;        // as after a start: it answers, and shows no offers, no trades and no accounts
    xmr_balances bal;
    std::vector<offer_info> offers;     // of others
    std::vector<offer_info> my_offers;
    std::vector<payment_account> accounts;
    std::map<std::string, trade_info> trades;
    std::vector<trade_info> failed;
    std::string peer_address = "RAPD-peer";   // the other side's Rapd address
    std::string trade_volume;                 // of the next trade; empty: price times amount

    // what was asked of it
    int takes = 0, posts = 0, sent_confirms = 0, received_confirms = 0, completes = 0, sweeps = 0, cancels = 0, deletes = 0, disputes = 0, subaddresses = 0, created_accounts = 0;
    std::vector<std::pair<std::string, uint64_t>> sends;
    std::string swept_to;
    post_offer_params last_post;
    std::string last_take_hash, last_take_challenge, last_take_account;

    // what goes wrong next
    bool take_refused = false;      // Haveno says no
    bool take_answer_lost = false;  // the trade starts, the answer does not come
    bool post_refused = false;
    bool post_answer_lost = false;
    bool sweep_refused = false;
    bool account_refused = false;   // a network that does not trade Rapd
    std::set<std::string> unseen_txs;   // transactions that the daemon's wallet does not show as free yet

    void check() const { if (down) throw swap_error("the Haveno daemon does not answer", true); }

    static std::string volume_of(uint64_t amount, const std::string &price)
    {
      uint64_t v = 0;
      EXPECT_TRUE(savings::rapd_for_monero(amount, price, 8, false, v));
      return savings::units_to_decimal(v, 8);
    }
    std::string address_of(const std::string &account_id) const
    {
      for (const payment_account &a : accounts)
        if (a.id == account_id)
          return a.address;
      return std::string();
    }
    // the trade that an offer becomes
    trade_info &start_trade(const offer_info &offer, bool we_are_maker, const std::string &our_account, uint64_t amount)
    {
      trade_info t;
      t.offer = offer;
      t.trade_id = offer.id;
      t.amount = amount;
      t.price = offer.price;
      t.volume = trade_volume.empty() ? volume_of(amount, offer.price) : trade_volume;
      t.dispute_state = "NO_DISPUTE";
      t.is_buyer_maker = offer.direction == "BUY";
      t.has_contract = true;
      // each side knows its own address from the start, the other's when Haveno hands it over
      (we_are_maker ? t.maker_payment_address : t.taker_payment_address) = address_of(our_account);
      trades[t.trade_id] = t;
      return trades[t.trade_id];
    }
    // somebody takes the wallet's own offer
    trade_info &taken(const std::string &offer_id, uint64_t amount)
    {
      for (size_t i = 0; i < my_offers.size(); ++i)
        if (my_offers[i].id == offer_id)
        {
          const offer_info o = my_offers[i];
          my_offers.erase(my_offers.begin() + i);
          return start_trade(o, true, o.payment_account_id, amount);
        }
      throw std::logic_error("no such offer of the wallet");
    }
    // the deposits of a trade are in blocks and free, and each side has the other's address
    void deposits_ready(const std::string &id)
    {
      trade_info &t = trades.at(id);
      t.is_deposits_published = t.is_deposits_unlocked = t.has_valid_deposit_amounts = true;
      if (t.maker_payment_address.empty()) t.maker_payment_address = peer_address;
      if (t.taker_payment_address.empty()) t.taker_payment_address = peer_address;
    }

    std::string get_version() override { check(); return "1.15.0"; }
    bool account_exists() override { check(); return true; }
    bool is_account_open() override { check(); return !account_closed; }
    void create_account_from_seed(const std::string &, const std::string &, uint64_t) override { check(); }
    void open_account(const std::string &) override { check(); }
    bool is_app_initialized() override { check(); return initialized && !account_closed; }
    xmr_balances get_balances() override { check(); if (account_closed) throw swap_error("Account not open"); return bal; }
    std::string get_primary_address() override { check(); return "XMR-swap-wallet"; }
    std::string new_subaddress() override { check(); return "XMR-swap-wallet-" + std::to_string(++subaddresses); }
    std::string send_xmr(const std::string &address, uint64_t amount) override
    {
      check();
      sends.emplace_back(address, amount);
      return "swap-wallet-tx-" + std::to_string(sends.size());
    }
    bool has_free_payment(const std::string &txid) override { check(); return unseen_txs.count(txid) == 0; }
    std::vector<std::string> sweep_xmr(const std::string &address) override
    {
      check();
      if (sweep_refused)
        throw swap_error("Monero's wallet refuses the transaction");
      ++sweeps;
      swept_to = address;
      bal.available = bal.balance = 0;
      return {"sweep-tx-" + std::to_string(sweeps)};
    }
    payment_account create_crypto_account(const std::string &name, const std::string &currency_code, const std::string &address) override
    {
      check();
      if (account_refused)
        throw swap_error("crypto currency with code 'rapd' not found");
      for (const payment_account &a : accounts)
        if (a.name == name)
          throw swap_error("an account of that name exists");
      payment_account a;
      a.id = "account-" + std::to_string(++created_accounts);
      a.name = name;
      a.currency_code = currency_code;
      a.address = address;
      accounts.push_back(a);
      return a;
    }
    std::vector<payment_account> get_payment_accounts() override { check(); return account_closed ? std::vector<payment_account>() : accounts; }
    void delete_payment_account(const std::string &id) override
    {
      check();
      for (size_t i = 0; i < accounts.size(); ++i)
        if (accounts[i].id == id)
        {
          accounts.erase(accounts.begin() + i);
          ++deletes;
          return;
        }
      throw swap_error("no such account");
    }
    std::vector<offer_info> get_offers(const std::string &direction, const std::string &) override
    {
      check();
      std::vector<offer_info> r;
      for (const offer_info &o : offers)
        if (o.direction == direction && !account_closed)
          r.push_back(o);
      return r;
    }
    std::vector<offer_info> get_my_offers(const std::string &direction, const std::string &) override
    {
      check();
      std::vector<offer_info> r;
      for (const offer_info &o : my_offers)
        if (o.direction == direction && !account_closed)
          r.push_back(o);
      return r;
    }
    offer_info post_offer(const post_offer_params &params, const std::string &currency_code) override
    {
      check();
      if (post_refused)
        throw swap_error("Haveno refuses the offer");
      ++posts;
      last_post = params;
      offer_info o;
      o.id = "my-offer-" + std::to_string(posts);
      o.direction = params.direction;
      o.price = params.price;
      o.amount = params.amount;
      o.min_amount = params.min_amount;
      o.buyer_security_deposit_pct = params.buyer_as_taker_without_deposit ? 0 : params.security_deposit_pct;
      o.seller_security_deposit_pct = params.security_deposit_pct;
      o.payment_account_id = params.payment_account_id;
      o.base_currency_code = "XMR";
      o.counter_currency_code = currency_code;
      o.is_my_offer = true;
      o.is_private_offer = params.is_private_offer;
      if (params.is_private_offer)
        o.challenge = "passphrase-" + std::to_string(posts);
      o.payload_hash = "my-hash-" + std::to_string(posts);
      my_offers.push_back(o);
      if (post_answer_lost)
      {
        post_answer_lost = false;
        throw swap_error("no answer in time", true);
      }
      return o;
    }
    void cancel_offer(const std::string &id) override
    {
      check();
      for (size_t i = 0; i < my_offers.size(); ++i)
        if (my_offers[i].id == id)
        {
          my_offers.erase(my_offers.begin() + i);
          ++cancels;
          return;
        }
      throw swap_error("no such offer");
    }
    trade_info take_offer(const std::string &offer_id, const std::string &payload_hash, const std::string &payment_account_id, uint64_t amount, const std::string &challenge) override
    {
      check();
      if (take_refused)
        throw swap_error("Haveno refuses to take the offer");
      for (size_t i = 0; i < offers.size(); ++i)
        if (offers[i].id == offer_id)
        {
          ++takes;
          last_take_hash = payload_hash;
          last_take_challenge = challenge;
          last_take_account = payment_account_id;
          const offer_info o = offers[i];
          offers.erase(offers.begin() + i);
          trade_info &t = start_trade(o, false, payment_account_id, amount);
          if (take_answer_lost)
          {
            take_answer_lost = false;
            throw swap_error("no answer in time", true);
          }
          return t;
        }
      throw swap_error("offer not found");
    }
    bool get_trade(const std::string &trade_id, trade_info &trade) override
    {
      check();
      const auto it = trades.find(trade_id);
      if (it == trades.end() || account_closed)
        return false;
      trade = it->second;
      return true;
    }
    std::vector<trade_info> get_open_trades() override
    {
      check();
      std::vector<trade_info> r;
      for (const auto &t : trades)
        if (!t.second.is_completed)
          r.push_back(t.second);
      return r;
    }
    std::vector<trade_info> get_failed_trades() override { check(); return account_closed ? std::vector<trade_info>() : failed; }
    void confirm_payment_sent(const std::string &trade_id) override { check(); ++sent_confirms; trades.at(trade_id).is_payment_sent = true; }
    void confirm_payment_received(const std::string &trade_id) override
    {
      check();
      if (!trades.at(trade_id).is_payment_sent)
        throw swap_error("the payment was not reported yet");
      ++received_confirms;
      trades.at(trade_id).is_payment_received = true;
    }
    void complete_trade(const std::string &trade_id) override { check(); ++completes; trades.at(trade_id).is_completed = true; }
    void open_dispute(const std::string &) override { check(); ++disputes; }
  };

  // The Rapd wallet.
  struct fake_checking: public checking_api
  {
    uint64_t can_spend = 0;
    uint32_t addresses = 0;
    std::vector<std::pair<std::string, uint64_t>> sent;     // what left the wallet
    std::map<std::string, rapd_payment_state> known;        // what the wallet and its node know of a transaction
    std::map<uint32_t, rapd_received> received;
    int prepared_count = 0;
    std::string prepared_txid, prepared_address;
    uint64_t prepared_amount = 0;
    bool send_fails = false;         // nothing is sent
    bool send_answer_lost = false;   // it is sent, and the wallet does not learn so
    bool node_down = false;
    bool trusted = true;             // the wallet's node is the user's own

    unsigned int decimals() override { return 6; }
    bool node_is_trusted() override { return trusted; }
    bool is_valid_address(const std::string &address) override { return address.compare(0, 5, "RAPD-") == 0; }
    bool is_own_address(const std::string &address) override { return address.compare(0, 9, "RAPD-own-") == 0; }
    std::string new_receive_address(const std::string &, uint32_t &index) override
    {
      index = ++addresses;
      return "RAPD-own-" + std::to_string(index);
    }
    uint64_t spendable() override { if (node_down) throw std::runtime_error("no node"); return can_spend; }
    std::string prepare_payment(const std::string &address, uint64_t amount, uint64_t &fee) override
    {
      if (node_down) throw std::runtime_error("no node");
      if (amount > can_spend) throw std::runtime_error("not enough money");
      fee = 7;
      prepared_txid = "rapd-tx-" + std::to_string(++prepared_count);
      prepared_address = address;
      prepared_amount = amount;
      return prepared_txid;
    }
    void send_prepared_payment(const std::string &txid) override
    {
      if (txid != prepared_txid) throw std::runtime_error("not the transaction that was made");
      prepared_txid.clear();
      if (send_fails)
      {
        send_fails = false;
        throw std::runtime_error("the node refused the transaction");
      }
      sent.emplace_back(prepared_address, prepared_amount);
      can_spend -= prepared_amount;
      known[txid] = rapd_payment_state::pending;
      if (send_answer_lost)
      {
        send_answer_lost = false;
        throw std::runtime_error("no answer from the node");
      }
    }
    rapd_payment_state payment_state(const std::string &txid) override
    {
      if (node_down) throw std::runtime_error("no node");
      const auto it = known.find(txid);
      return it == known.end() ? rapd_payment_state::unknown : it->second;
    }
    rapd_received received_at(uint32_t index) override
    {
      if (node_down) throw std::runtime_error("no node");
      return received[index];
    }
  };

  // The Monero savings account. What it sends shows up in the swap wallet as on its way.
  struct fake_savings: public savings_api
  {
    fake_haveno *haveno = nullptr;
    uint64_t unlocked = 0;
    std::vector<std::pair<std::string, uint64_t>> sent;
    std::map<std::string, int64_t> confirmations;
    int prepared_count = 0;
    std::string prepared_txid, prepared_address;
    uint64_t prepared_amount = 0;
    bool send_fails = false;
    bool send_answer_lost = false;
    int send_refusals = 0;           // so many sends are refused with an answer: nothing is sent

    std::string address() override { return "XMR-savings"; }
    uint64_t unlocked_balance() override { return unlocked; }
    std::string prepare_send(const std::string &address, uint64_t amount, uint64_t &fee) override
    {
      fee = 30000000;
      if (amount + fee > unlocked) throw std::runtime_error("not enough unlocked money");
      prepared_txid = "xmr-tx-" + std::to_string(++prepared_count);
      prepared_address = address;
      prepared_amount = amount;
      return prepared_txid;
    }
    void send_prepared(const std::string &txid) override
    {
      if (txid != prepared_txid) throw std::runtime_error("not the transaction that was made");
      prepared_txid.clear();
      if (send_refusals > 0)
      {
        --send_refusals;
        throw send_refused("Failed to commit tx.");
      }
      if (send_fails)
      {
        send_fails = false;
        throw std::runtime_error("the Monero node refused the transaction");
      }
      sent.emplace_back(prepared_address, prepared_amount);
      unlocked -= prepared_amount + 30000000;
      confirmations[txid] = 0;
      if (haveno)
      {
        haveno->bal.pending += prepared_amount;
        haveno->bal.balance += prepared_amount;
      }
      if (send_answer_lost)
      {
        send_answer_lost = false;
        throw std::runtime_error("no answer from Monero's wallet program");
      }
    }
    int64_t sent_confirmations(const std::string &txid) override
    {
      const auto it = confirmations.find(txid);
      return it == confirmations.end() ? -1 : it->second;
    }
  };

  struct world
  {
    fake_haveno haveno;
    fake_checking checking;
    fake_savings savings;
    swap_settings settings;
    std::string disk;       // the file of the swaps
    int saves = 0;
    uint64_t now = 1700000000;
    std::unique_ptr<swap_engine> engine;

    world()
    {
      savings.haveno = &haveno;
      savings.unlocked = 5 * XMR;
      checking.can_spend = 100000 * RAPD;
      open();
    }
    void open()
    {
      engine.reset(new swap_engine(haveno, checking, &savings, settings, [this](const std::string &blob) { disk = blob; ++saves; }, [this]() { return now; }));
      if (!disk.empty())
      {
        EXPECT_TRUE(engine->load(disk));
      }
    }
    // the wallet is closed and opened again: only what is on the disk is left
    void reopen()
    {
      checking.prepared_txid.clear();
      savings.prepared_txid.clear();
      open();
    }
    swap_record &rec(uint32_t number = 1)
    {
      swap_record *r = engine->find(number);
      if (!r) throw std::logic_error("no such swap");
      return *r;
    }
    swap_state state(uint32_t number = 1) { return rec(number).get_state(); }
    step_result step(uint32_t number = 1) { return engine->step(rec(number)); }
    // goes on until nothing more can be done now
    std::string run(uint32_t number = 1)
    {
      step_result r;
      int guard = 0;
      do
      {
        r = step(number);
        EXPECT_LT(++guard, 50);
      }
      while (r.changed && guard < 50);
      return r.status;
    }
    // the swap wallet's Monero that was on its way is in blocks and free
    void confirm_deposit()
    {
      haveno.bal.available += haveno.bal.pending;
      haveno.bal.pending = 0;
      for (auto &c : savings.confirmations)
        c.second += 10;
    }
    // an offer of somebody else that sells Monero for Rapd: to_savings takes it
    offer_info &add_sell_offer(const std::string &id = "sell-1", uint64_t amount = XMR, const std::string &price = "25000.5")
    {
      offer_info o;
      o.id = id;
      o.direction = "SELL";
      o.price = price;
      o.amount = amount;
      o.min_amount = amount / 10;
      o.maker_fee_pct = 0.0015;
      o.taker_fee_pct = 0.005;
      o.buyer_security_deposit_pct = 0.15;
      o.seller_security_deposit_pct = 0.15;
      o.base_currency_code = "XMR";
      o.counter_currency_code = "RAPD";
      o.payload_hash = "hash-of-" + id;
      haveno.offers.push_back(o);
      return haveno.offers.back();
    }
    // and one that buys Monero with Rapd: to_checking takes it
    offer_info &add_buy_offer(const std::string &id = "buy-1", uint64_t amount = 2 * XMR, const std::string &price = "24000")
    {
      offer_info &o = add_sell_offer(id, amount, price);
      o.direction = "BUY";
      return o;
    }
    swap_record &take(direction dir, const std::string &id, uint64_t amount = 0, const std::string &challenge = "")
    {
      take_params p;
      p.dir = dir;
      p.offer_id = id;
      p.xmr_amount = amount;
      p.challenge = challenge;
      return engine->take(p);
    }
    // a swap that took the sell offer, up to the point where the trade's deposits are ready and the Rapd is due
    void buyer_until_payment_is_due()
    {
      add_sell_offer();
      take(direction::to_savings, "sell-1");
      run();
      confirm_deposit();
      run();
      ASSERT_EQ(swap_state::trade_started, state());
      haveno.deposits_ready("sell-1");
    }
    // and one that took the buy offer, up to where the buyer's Rapd is awaited
    void seller_until_payment_is_awaited()
    {
      add_buy_offer();
      take(direction::to_checking, "buy-1");
      run();
      confirm_deposit();
      run();
      ASSERT_EQ(swap_state::trade_started, state());
      haveno.deposits_ready("buy-1");
      run();
      ASSERT_EQ(swap_state::awaiting_payment, state());
    }
  };
}

TEST(swap_engine, to_savings_takes_pays_and_sweeps)
{
  world w;
  w.add_sell_offer();
  const swap_record &r = w.take(direction::to_savings, "sell-1");
  EXPECT_EQ(1u, r.number);
  EXPECT_EQ(swap_state::funding, r.get_state());
  EXPECT_EQ(XMR, r.xmr_amount);
  EXPECT_EQ(25000500000ull, r.rapd_amount);
  // the deposit (15%), Haveno's fee (0.5%) and an allowance for Monero's fees
  EXPECT_EQ(XMR * 15 / 100 + XMR / 200 + XMR / 100, r.funds_needed);
  EXPECT_FALSE(w.disk.empty());

  // the deposit moves from savings to the swap wallet
  step_result s = w.step();
  EXPECT_TRUE(s.changed);
  ASSERT_EQ(1u, w.savings.sent.size());
  EXPECT_EQ("XMR-swap-wallet-1", w.savings.sent[0].first);
  EXPECT_EQ(r.funds_needed, w.savings.sent[0].second);
  EXPECT_EQ("xmr-tx-1", w.rec().fund_txid);
  // and is waited for
  s = w.step();
  EXPECT_FALSE(s.changed);
  EXPECT_EQ(swap_state::funding, w.state());
  EXPECT_EQ(0, w.haveno.takes);
  EXPECT_EQ(1u, w.savings.sent.size());

  // free: the offer is taken, with a payment account and an address of this swap's own
  w.confirm_deposit();
  s = w.step();
  EXPECT_TRUE(s.changed);
  EXPECT_EQ(swap_state::trade_started, w.state());
  EXPECT_EQ(1, w.haveno.takes);
  EXPECT_EQ("hash-of-sell-1", w.haveno.last_take_hash);
  ASSERT_EQ(1u, w.haveno.accounts.size());
  EXPECT_EQ("RAPD", w.haveno.accounts[0].currency_code);
  EXPECT_EQ("RAPD-own-1", w.haveno.accounts[0].address);
  EXPECT_EQ(w.haveno.accounts[0].id, w.haveno.last_take_account);
  EXPECT_EQ("RAPD-own-1", w.rec().receive_address);

  // nothing is paid before the seller's Monero is locked in the trade
  EXPECT_FALSE(w.step().changed);
  w.haveno.trades["sell-1"].is_deposits_published = true;
  EXPECT_FALSE(w.step().changed);
  EXPECT_TRUE(w.checking.sent.empty());

  w.haveno.deposits_ready("sell-1");
  s = w.step();
  EXPECT_TRUE(s.changed);
  EXPECT_EQ(swap_state::paid, w.state());
  ASSERT_EQ(1u, w.checking.sent.size());
  EXPECT_EQ("RAPD-peer", w.checking.sent[0].first);
  EXPECT_EQ(25000500000ull, w.checking.sent[0].second);
  EXPECT_EQ("rapd-tx-1", w.rec().pay_txid);
  EXPECT_EQ(7u, w.rec().pay_fee);
  EXPECT_EQ(0, w.haveno.sent_confirms);

  // Haveno is told
  s = w.step();
  EXPECT_TRUE(s.changed);
  EXPECT_EQ(swap_state::payment_reported, w.state());
  EXPECT_EQ(1, w.haveno.sent_confirms);
  EXPECT_FALSE(w.step().changed);

  // the seller confirms: the Monero is paid out, and free ten blocks later
  w.haveno.trades["sell-1"].is_payment_received = true;
  w.haveno.trades["sell-1"].is_payout_published = true;
  EXPECT_TRUE(w.step().changed);
  EXPECT_EQ(swap_state::payout, w.state());
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(0, w.haveno.completes);
  w.haveno.trades["sell-1"].is_payout_unlocked = true;
  w.haveno.bal.available = w.haveno.bal.balance = XMR + XMR * 15 / 100;
  s = w.step();
  EXPECT_TRUE(s.changed);
  EXPECT_EQ(swap_state::done, w.state());
  EXPECT_EQ(1, w.haveno.completes);
  // all of it goes to savings
  EXPECT_EQ(1, w.haveno.sweeps);
  EXPECT_EQ("XMR-savings", w.haveno.swept_to);
  EXPECT_EQ("sweep-tx-1", w.rec().sweep_txid);
  EXPECT_FALSE(w.engine->has_unfinished());

  // and that was all: one deposit, one take, one payment
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(1u, w.savings.sent.size());
  EXPECT_EQ(1, w.haveno.takes);
  EXPECT_EQ(1u, w.checking.sent.size());
  EXPECT_EQ(1, w.haveno.sent_confirms);
}

TEST(swap_engine, a_wallet_that_is_closed_after_every_step_does_the_same)
{
  world w;
  w.add_sell_offer();
  w.take(direction::to_savings, "sell-1");
  const auto go = [&w]()
  {
    for (int i = 0; i < 6; ++i)
    {
      w.reopen();
      w.step();
    }
  };
  go();
  EXPECT_EQ(swap_state::funding, w.state());
  w.confirm_deposit();
  go();
  EXPECT_EQ(swap_state::trade_started, w.state());
  w.haveno.deposits_ready("sell-1");
  go();
  EXPECT_EQ(swap_state::payment_reported, w.state());
  w.haveno.trades["sell-1"].is_payout_published = true;
  go();
  EXPECT_EQ(swap_state::payout, w.state());
  w.haveno.trades["sell-1"].is_payout_unlocked = true;
  w.haveno.bal.available = w.haveno.bal.balance = XMR;
  go();
  EXPECT_EQ(swap_state::done, w.state());
  EXPECT_EQ(1u, w.savings.sent.size());
  EXPECT_EQ(1, w.haveno.takes);
  EXPECT_EQ(1, w.haveno.created_accounts);
  EXPECT_EQ(1u, w.checking.addresses);
  ASSERT_EQ(1u, w.checking.sent.size());
  EXPECT_EQ(25000500000ull, w.checking.sent[0].second);
  EXPECT_EQ(1, w.haveno.sent_confirms);
  EXPECT_EQ(1, w.haveno.completes);
  EXPECT_EQ(1, w.haveno.sweeps);
}

TEST(swap_engine, the_payment_is_on_disk_before_it_is_sent)
{
  world w;
  w.buyer_until_payment_is_due();
  // the node refuses: nothing left the wallet, and the swap says that it was about to pay
  w.checking.send_fails = true;
  const int saves = w.saves;
  step_result s = w.step();
  EXPECT_FALSE(s.changed);
  EXPECT_GT(w.saves, saves);
  EXPECT_TRUE(w.checking.sent.empty());
  EXPECT_EQ(swap_state::paying, w.state());
  EXPECT_EQ("rapd-tx-1", w.rec().pay_txid);

  // it does not pay a second time while the first payment may still be on its way
  w.reopen();
  EXPECT_EQ(swap_state::paying, w.state());
  EXPECT_FALSE(w.step().changed);
  w.now += 899;
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(swap_state::paying, w.state());
  EXPECT_EQ(1, w.checking.prepared_count);
  // then it asks
  w.now += 2;
  EXPECT_TRUE(w.step().changed);
  EXPECT_EQ(swap_state::attention, w.state());
  EXPECT_FALSE(w.step().changed);
  EXPECT_TRUE(w.checking.sent.empty());

  // told that the payment is lost, it pays again: once
  w.engine->forget_payment(w.rec());
  EXPECT_EQ(swap_state::trade_started, w.state());
  w.run();
  EXPECT_EQ(swap_state::payment_reported, w.state());
  ASSERT_EQ(1u, w.checking.sent.size());
  EXPECT_EQ("rapd-tx-2", w.rec().pay_txid);
}

TEST(swap_engine, a_payment_that_went_out_unseen_is_found_and_not_made_again)
{
  world w;
  w.buyer_until_payment_is_due();
  w.checking.send_answer_lost = true;
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(swap_state::paying, w.state());
  ASSERT_EQ(1u, w.checking.sent.size());
  w.reopen();
  w.run();
  EXPECT_EQ(swap_state::payment_reported, w.state());
  EXPECT_EQ(1u, w.checking.sent.size());
  EXPECT_EQ(1, w.checking.prepared_count);
  EXPECT_EQ(1, w.haveno.sent_confirms);

  // and one that is found only after the wallet has asked: "pay again" looks first
  world v;
  v.buyer_until_payment_is_due();
  v.checking.send_answer_lost = true;
  v.step();
  v.checking.known.clear();   // the node does not show it for a while
  v.reopen();
  v.now += 1000;
  v.run();
  ASSERT_EQ(swap_state::attention, v.state());
  v.checking.known["rapd-tx-1"] = rapd_payment_state::in_block;
  v.engine->forget_payment(v.rec());
  EXPECT_EQ(swap_state::paid, v.state());
  v.run();
  EXPECT_EQ(swap_state::payment_reported, v.state());
  EXPECT_EQ(1u, v.checking.sent.size());
  EXPECT_EQ(1, v.checking.prepared_count);
  // a swap without such a payment has nothing to forget
  world u;
  u.buyer_until_payment_is_due();
  EXPECT_THROW(u.engine->forget_payment(u.rec()), swap_error);
}

TEST(swap_engine, the_deposit_is_looked_for_before_it_is_sent_again)
{
  world w;
  w.add_sell_offer();
  w.take(direction::to_savings, "sell-1");
  // Monero's node refuses: nothing was sent
  w.savings.send_fails = true;
  EXPECT_FALSE(w.step().changed);
  EXPECT_TRUE(w.savings.sent.empty());
  EXPECT_EQ("xmr-tx-1", w.rec().fund_txid);
  EXPECT_EQ(1u, w.rec().fund_count);
  w.reopen();
  // not sent again at once
  EXPECT_FALSE(w.step().changed);
  w.now += 1799;
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(1, w.savings.prepared_count);
  w.now += 2;
  EXPECT_TRUE(w.step().changed);
  ASSERT_EQ(1u, w.savings.sent.size());
  EXPECT_EQ("xmr-tx-2", w.rec().fund_txid);
  EXPECT_EQ(2u, w.rec().fund_count);
  w.confirm_deposit();
  w.run();
  EXPECT_EQ(swap_state::trade_started, w.state());

  // sent, and the wallet did not learn so: savings knows the transaction, nothing is sent twice
  world v;
  v.add_sell_offer();
  v.take(direction::to_savings, "sell-1");
  v.savings.send_answer_lost = true;
  v.haveno.bal.pending = 0;
  EXPECT_FALSE(v.step().changed);
  ASSERT_EQ(1u, v.savings.sent.size());
  v.haveno.bal.pending = 0;   // the swap wallet has not seen it yet
  v.reopen();
  v.now += 5000;
  EXPECT_FALSE(v.step().changed);
  EXPECT_EQ(1u, v.savings.sent.size());
  EXPECT_EQ(1, v.savings.prepared_count);
  v.haveno.bal.available = v.rec().funds_needed;
  v.run();
  EXPECT_EQ(swap_state::trade_started, v.state());
  EXPECT_EQ(1u, v.savings.sent.size());
}

TEST(swap_engine, a_deposit_that_is_refused_is_made_again_without_the_wait)
{
  world w;
  w.add_sell_offer();
  w.take(direction::to_savings, "sell-1");
  // Monero's wallet program answers that it did not send (its node is busy): nothing went out, nothing to look for
  w.savings.send_refusals = 5;
  for (int i = 0; i < 5; ++i)
  {
    const step_result r = w.step();
    EXPECT_FALSE(r.changed);
    EXPECT_NE(std::string::npos, r.status.find("could not be sent")) << r.status;
    EXPECT_TRUE(w.savings.sent.empty());
    EXPECT_TRUE(w.rec().fund_txid.empty());
    EXPECT_EQ(0u, w.rec().fund_count);
    EXPECT_EQ(swap_state::funding, w.state());
  }
  w.reopen();
  // the node is ready: the deposit goes out at the next step, and counts as the first one
  EXPECT_TRUE(w.step().changed);
  ASSERT_EQ(1u, w.savings.sent.size());
  EXPECT_EQ("xmr-tx-6", w.rec().fund_txid);
  EXPECT_EQ(1u, w.rec().fund_count);
  w.confirm_deposit();
  w.run();
  EXPECT_EQ(swap_state::trade_started, w.state());
  EXPECT_EQ(1u, w.savings.sent.size());
}

TEST(swap_engine, a_deposit_that_keeps_getting_lost_stops_the_swap)
{
  world w;
  w.savings.haveno = nullptr;   // what savings sends never shows in the swap wallet
  w.add_sell_offer();
  w.take(direction::to_savings, "sell-1");
  for (int i = 0; i < 20 && w.state() == swap_state::funding; ++i)
  {
    w.step();
    for (auto &c : w.savings.confirmations)
      c.second += 20;   // deep in the chain, and still not there
  }
  EXPECT_EQ(swap_state::attention, w.state());
  EXPECT_EQ(3u, w.savings.sent.size());
  EXPECT_EQ(0, w.haveno.takes);
}

TEST(swap_engine, a_take_whose_answer_is_lost_is_not_taken_or_paid_for_twice)
{
  world w;
  w.add_sell_offer();
  w.take(direction::to_savings, "sell-1");
  w.run();
  w.confirm_deposit();
  w.haveno.take_answer_lost = true;
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(swap_state::funding, w.state());
  // Haveno has bound the deposit in the trade: the swap wallet looks empty again
  w.haveno.bal.reserved_trade = w.haveno.bal.available;
  w.haveno.bal.available = 0;
  w.reopen();
  EXPECT_TRUE(w.step().changed);
  EXPECT_EQ(swap_state::trade_started, w.state());
  EXPECT_EQ(1, w.haveno.takes);
  EXPECT_EQ(1u, w.savings.sent.size());
  // while the daemon is down nothing is concluded
  w.haveno.down = true;
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(swap_state::trade_started, w.state());
  w.haveno.down = false;
  w.haveno.deposits_ready("sell-1");
  w.run();
  EXPECT_EQ(swap_state::payment_reported, w.state());
}

TEST(swap_engine, a_take_that_haveno_refuses_fails_and_leaves_nothing)
{
  world w;
  w.add_sell_offer();
  w.take(direction::to_savings, "sell-1");
  w.run();
  w.confirm_deposit();
  w.haveno.take_refused = true;
  w.run();
  EXPECT_EQ(swap_state::failed, w.state());
  EXPECT_TRUE(w.checking.sent.empty());
  // the payment account that was made for it is gone again
  EXPECT_EQ(1, w.haveno.deletes);
  EXPECT_TRUE(w.haveno.accounts.empty());
  EXPECT_FALSE(w.engine->has_unfinished());
}

TEST(swap_engine, an_offer_that_changed_or_went_is_not_taken)
{
  world w;
  w.add_sell_offer();
  w.take(direction::to_savings, "sell-1");
  w.run();
  w.confirm_deposit();
  // its maker changed it (another price, the same id)
  w.haveno.offers[0].payload_hash = "another-hash";
  w.haveno.offers[0].price = "99000";
  w.run();
  EXPECT_EQ(swap_state::failed, w.state());
  EXPECT_EQ(0, w.haveno.takes);

  world v;
  v.add_sell_offer();
  v.take(direction::to_savings, "sell-1");
  v.run();
  v.confirm_deposit();
  v.haveno.offers.clear();
  v.run();
  EXPECT_EQ(swap_state::failed, v.state());
  EXPECT_EQ(0, v.haveno.takes);
}

TEST(swap_engine, a_swap_cannot_start_on_what_is_not_there)
{
  world w;
  w.add_sell_offer();
  EXPECT_THROW(w.take(direction::to_savings, "none"), swap_error);
  // a sell offer is not what to_checking takes
  EXPECT_THROW(w.take(direction::to_checking, "sell-1"), swap_error);
  // outside the offer's amounts
  EXPECT_THROW(w.take(direction::to_savings, "sell-1", 2 * XMR), swap_error);
  EXPECT_THROW(w.take(direction::to_savings, "sell-1", XMR / 20), swap_error);
  // more than the checking account has
  w.checking.can_spend = 25000 * RAPD;
  EXPECT_THROW(w.take(direction::to_savings, "sell-1"), swap_error);
  w.checking.can_spend = 100000 * RAPD;
  // a private offer without its passphrase
  w.haveno.offers[0].is_private_offer = true;
  EXPECT_THROW(w.take(direction::to_savings, "sell-1"), swap_error);
  w.haveno.offers[0].is_private_offer = false;
  // an offer that Haveno gives no version of, or a price that is none
  w.haveno.offers[0].payload_hash.clear();
  EXPECT_THROW(w.take(direction::to_savings, "sell-1"), swap_error);
  w.haveno.offers[0].payload_hash = "h";
  w.haveno.offers[0].price = "0";
  EXPECT_THROW(w.take(direction::to_savings, "sell-1"), swap_error);
  w.haveno.offers[0].price = "25000.5";
  // a daemon that is still starting
  w.haveno.initialized = false;
  EXPECT_THROW(w.take(direction::to_savings, "sell-1"), swap_error);
  w.haveno.initialized = true;
  // the wallet's own offer
  w.haveno.offers[0].is_my_offer = true;
  EXPECT_THROW(w.take(direction::to_savings, "sell-1"), swap_error);
  w.haveno.offers[0].is_my_offer = false;
  EXPECT_TRUE(w.engine->records().empty());
  EXPECT_TRUE(w.disk.empty());
  w.take(direction::to_savings, "sell-1", XMR / 2);
  EXPECT_EQ(XMR / 2, w.rec().xmr_amount);
  EXPECT_EQ(12500250000ull, w.rec().rapd_amount);
  // the least deposit of Haveno (0.1) is more than 15% of half a Monero
  EXPECT_EQ(XMR / 10 + XMR / 400 + XMR / 100, w.rec().funds_needed);
}

TEST(swap_engine, a_daemon_that_is_not_ready_ends_no_swap)
{
  make_params p;
  p.dir = direction::to_checking;
  p.xmr_amount = XMR;
  p.price = "26000";
  // An open offer. The daemon is started again: its account is closed, and it shows no offer and no trade.
  {
    world w;
    w.engine->make(p);
    w.run();
    w.confirm_deposit();
    w.run();
    ASSERT_EQ(swap_state::offer_open, w.state());
    EXPECT_FALSE(w.step().error);
    const int saves = w.saves;
    w.haveno.account_closed = true;
    const step_result r = w.step();
    EXPECT_TRUE(r.error);
    EXPECT_FALSE(r.changed);
    EXPECT_NE(std::string::npos, r.status.find("not ready"));
    EXPECT_EQ(swap_state::offer_open, w.state());
    // it cannot be given up either: the offer is still Haveno's, and would trade with nobody following it
    EXPECT_THROW(w.engine->cancel(w.rec()), swap_error);
    EXPECT_EQ(swap_state::offer_open, w.state());
    EXPECT_EQ(0, w.haveno.cancels);
    EXPECT_EQ(0, w.haveno.deletes);
    EXPECT_EQ(saves, w.saves);
    // the same for a daemon that is open and still starting
    w.haveno.account_closed = false;
    w.haveno.initialized = false;
    EXPECT_TRUE(w.step().error);
    EXPECT_EQ(swap_state::offer_open, w.state());
    // ready again: the offer is there as before, and is taken
    w.haveno.initialized = true;
    EXPECT_NE(std::string::npos, w.run().find("nobody took it yet"));
    w.haveno.taken("my-offer-1", XMR);
    w.run();
    EXPECT_EQ(swap_state::trade_started, w.state());
  }
  // a swap that has not sent its deposit sends none, and does not fail for a payment account that was not taken
  {
    world w;
    w.add_sell_offer();
    w.take(direction::to_savings, "sell-1");
    w.haveno.account_closed = true;
    EXPECT_TRUE(w.step().error);
    EXPECT_EQ(swap_state::funding, w.state());
    EXPECT_TRUE(w.savings.sent.empty());
    EXPECT_EQ(0, w.haveno.created_accounts);
    EXPECT_THROW(w.engine->cancel(w.rec()), swap_error);
    EXPECT_EQ(swap_state::funding, w.state());
    w.haveno.account_closed = false;
    w.run();
    EXPECT_EQ(1u, w.savings.sent.size());
  }
  // a trade in which the Rapd is due: nothing is paid, and the trade is not taken for lost
  {
    world w;
    w.buyer_until_payment_is_due();
    w.haveno.account_closed = true;
    EXPECT_TRUE(w.step().error);
    EXPECT_EQ(swap_state::trade_started, w.state());
    EXPECT_TRUE(w.checking.sent.empty());
    w.haveno.account_closed = false;
    w.run();
    EXPECT_EQ(1u, w.checking.sent.size());
  }
  // a step that fails says so, and one that only waits does not
  {
    world w;
    w.buyer_until_payment_is_due();
    w.haveno.down = true;
    const step_result r = w.step();
    EXPECT_TRUE(r.error);
    EXPECT_EQ(0u, r.status.find("not now: "));
    w.haveno.down = false;
    w.run();
    EXPECT_FALSE(w.step().error);
  }
  // a swap that has ended asks the daemon nothing
  {
    world w;
    w.engine->make(p);
    w.run();
    w.engine->cancel(w.rec());
    ASSERT_EQ(swap_state::canceled, w.state());
    w.haveno.down = true;
    EXPECT_FALSE(w.step().error);
  }
}

TEST(swap_engine, the_buyer_pays_the_agreed_price_and_no_other)
{
  // within the tolerance of an offer that follows the market: paid, rounded up to what Rapd can pay
  {
    world w;
    w.haveno.trade_volume = "25200.12345678";
    w.buyer_until_payment_is_due();
    w.run();
    EXPECT_EQ(swap_state::payment_reported, w.state());
    ASSERT_EQ(1u, w.checking.sent.size());
    EXPECT_EQ(25200123457ull, w.checking.sent[0].second);
    EXPECT_EQ(25200123457ull, w.rec().rapd_amount);
  }
  // 1% over what was shown: the last amount that is paid, and the first that is not
  {
    world w;
    w.haveno.trade_volume = "25250.505";
    w.buyer_until_payment_is_due();
    w.run();
    EXPECT_EQ(swap_state::payment_reported, w.state());
  }
  {
    world w;
    w.haveno.trade_volume = "25250.50500001";
    w.buyer_until_payment_is_due();
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
    EXPECT_TRUE(w.checking.sent.empty());
    EXPECT_EQ(0, w.haveno.sent_confirms);
  }
  // amounts that are none
  for (const char *volume : {"0", "abc", "-25000", "1e4", "99999999999999999999"})
  {
    world w;
    w.haveno.trade_volume = volume;
    w.buyer_until_payment_is_due();
    w.run();
    EXPECT_EQ(swap_state::attention, w.state()) << volume;
    EXPECT_TRUE(w.checking.sent.empty()) << volume;
  }
}

TEST(swap_engine, the_buyer_pays_only_the_seller_of_its_own_trade)
{
  // the seller's address comes a moment after the deposits
  {
    world w;
    w.buyer_until_payment_is_due();
    w.haveno.trades["sell-1"].maker_payment_address.clear();
    EXPECT_FALSE(w.step().changed);
    EXPECT_EQ(swap_state::trade_started, w.state());
    w.haveno.trades["sell-1"].maker_payment_address = "RAPD-peer";
    w.run();
    EXPECT_EQ(swap_state::payment_reported, w.state());
  }
  // an address that is none, or the wallet's own
  for (const char *address : {"XMR-something", "RAPD-own-1", "RAPD-own-77"})
  {
    world w;
    w.buyer_until_payment_is_due();
    w.haveno.trades["sell-1"].maker_payment_address = address;
    w.run();
    EXPECT_EQ(swap_state::attention, w.state()) << address;
    EXPECT_TRUE(w.checking.sent.empty()) << address;
  }
  // a trade of that id that this swap did not start (another payment account of the user)
  {
    world w;
    w.buyer_until_payment_is_due();
    w.haveno.trades["sell-1"].taker_payment_address = "RAPD-own-9";
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
    EXPECT_TRUE(w.checking.sent.empty());
  }
  // a trade for another coin, on the other side, of another amount, or in dispute
  for (int what = 0; what < 6; ++what)
  {
    world w;
    w.buyer_until_payment_is_due();
    trade_info &t = w.haveno.trades["sell-1"];
    switch (what)
    {
      case 0: t.offer.counter_currency_code = "BTC"; break;
      case 1: t.is_buyer_maker = true; break;
      case 2: t.amount = XMR + 1; break;
      case 3: t.amount = XMR - 1; break;   // a taker asked for the whole amount
      case 4: t.dispute_state = "DISPUTE_OPENED"; break;
      case 5: t.amount = 0; break;
    }
    w.run();
    EXPECT_EQ(swap_state::attention, w.state()) << what;
    EXPECT_TRUE(w.checking.sent.empty()) << what;
  }
  // deposits that are not as agreed, or no contract: wait
  {
    world w;
    w.buyer_until_payment_is_due();
    w.haveno.trades["sell-1"].has_valid_deposit_amounts = false;
    EXPECT_FALSE(w.step().changed);
    EXPECT_TRUE(w.checking.sent.empty());
    w.haveno.trades["sell-1"].has_valid_deposit_amounts = true;
    w.haveno.trades["sell-1"].has_contract = false;
    EXPECT_FALSE(w.step().changed);
    EXPECT_TRUE(w.checking.sent.empty());
    EXPECT_EQ(swap_state::trade_started, w.state());
  }
  // a trade that both sides are canceling: nothing is paid
  {
    world w;
    w.buyer_until_payment_is_due();
    w.haveno.trades["sell-1"].is_cancel_signed = true;
    w.run();
    EXPECT_EQ(swap_state::canceled, w.state());
    EXPECT_TRUE(w.checking.sent.empty());
  }
  // somebody told Haveno "paid" by hand
  {
    world w;
    w.buyer_until_payment_is_due();
    w.haveno.trades["sell-1"].is_payment_sent = true;
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
    EXPECT_TRUE(w.checking.sent.empty());
  }
}

TEST(swap_engine, the_buyer_waits_for_rapd_that_is_not_there_yet)
{
  world w;
  w.buyer_until_payment_is_due();
  w.checking.can_spend = 100 * RAPD;
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(swap_state::trade_started, w.state());
  EXPECT_EQ(0, w.checking.prepared_count);
  w.checking.node_down = true;
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(swap_state::trade_started, w.state());
  w.checking.node_down = false;
  w.checking.can_spend = 26000 * RAPD;
  w.run();
  EXPECT_EQ(swap_state::payment_reported, w.state());
  EXPECT_EQ(1u, w.checking.sent.size());
}

TEST(swap_engine, to_checking_releases_the_monero_only_for_settled_rapd)
{
  world w;
  w.add_buy_offer();
  const swap_record &r = w.take(direction::to_checking, "buy-1");
  EXPECT_EQ(2 * XMR, r.xmr_amount);
  EXPECT_EQ(48000 * RAPD, r.rapd_amount);
  // the Monero itself, the deposit (15%), Haveno's fee (0.5%) and the allowance
  EXPECT_EQ(2 * XMR + 2 * XMR * 15 / 100 + 2 * XMR / 200 + XMR / 100, r.funds_needed);
  w.run();
  ASSERT_EQ(1u, w.savings.sent.size());
  EXPECT_EQ(r.funds_needed, w.savings.sent[0].second);
  w.confirm_deposit();
  w.run();
  EXPECT_EQ(swap_state::trade_started, w.state());
  EXPECT_EQ(1, w.haveno.takes);
  w.haveno.deposits_ready("buy-1");
  EXPECT_TRUE(w.step().changed);
  EXPECT_EQ(swap_state::awaiting_payment, w.state());
  EXPECT_EQ(48000 * RAPD, w.rec().rapd_amount);
  EXPECT_EQ(1u, w.rec().receive_index);

  // nothing came, something came that is not settled, too little came: the Monero stays
  EXPECT_FALSE(w.step().changed);
  w.haveno.trades["buy-1"].is_payment_sent = true;
  EXPECT_FALSE(w.step().changed);
  w.checking.received[1].unsettled = 48000 * RAPD;
  EXPECT_FALSE(w.step().changed);
  w.checking.received[1].unsettled = 0;
  w.checking.received[1].settled = 48000 * RAPD - 1;
  EXPECT_FALSE(w.step().changed);
  // what came at another address is another matter
  w.checking.received[2].settled = 90000 * RAPD;
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(0, w.haveno.received_confirms);
  EXPECT_EQ(swap_state::awaiting_payment, w.state());

  // all of it, settled, but the buyer's program has not reported the payment: Haveno is not ready to hear it
  w.checking.received[1].settled = 48000 * RAPD;
  w.haveno.trades["buy-1"].is_payment_sent = false;
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(0, w.haveno.received_confirms);
  w.haveno.trades["buy-1"].is_payment_sent = true;
  EXPECT_TRUE(w.step().changed);
  EXPECT_EQ(swap_state::receipt_confirmed, w.state());
  EXPECT_EQ(1, w.haveno.received_confirms);
  EXPECT_FALSE(w.step().changed);

  w.haveno.trades["buy-1"].is_payout_published = true;
  EXPECT_TRUE(w.step().changed);
  w.haveno.trades["buy-1"].is_payout_unlocked = true;
  w.haveno.bal.available = w.haveno.bal.balance = 3 * XMR / 10;
  w.run();
  EXPECT_EQ(swap_state::done, w.state());
  EXPECT_EQ(1, w.haveno.received_confirms);
  EXPECT_EQ(1, w.haveno.completes);
  EXPECT_EQ(1, w.haveno.sweeps);
  // the seller pays no Rapd
  EXPECT_TRUE(w.checking.sent.empty());
  EXPECT_EQ(0, w.haveno.sent_confirms);
}

TEST(swap_engine, swaps_need_a_node_that_the_wallet_trusts)
{
  world w;
  w.add_sell_offer();
  w.add_buy_offer();
  w.checking.trusted = false;
  EXPECT_THROW(w.take(direction::to_savings, "sell-1"), swap_error);
  EXPECT_THROW(w.take(direction::to_checking, "buy-1"), swap_error);
  make_params p;
  p.dir = direction::to_checking;
  p.xmr_amount = XMR;
  p.price = "26000";
  EXPECT_THROW(w.engine->make(p), swap_error);
  p.dir = direction::to_savings;
  EXPECT_THROW(w.engine->make(p), swap_error);
  EXPECT_TRUE(w.engine->records().empty());
  EXPECT_TRUE(w.disk.empty());
  EXPECT_TRUE(w.savings.sent.empty());
  EXPECT_EQ(0, w.haveno.takes);
  EXPECT_EQ(0, w.haveno.posts);
  w.checking.trusted = true;
  w.take(direction::to_checking, "buy-1");
  EXPECT_EQ(1u, w.engine->records().size());
}

TEST(swap_engine, the_seller_releases_no_monero_on_the_word_of_another_node)
{
  world w;
  w.seller_until_payment_is_awaited();
  // the wallet is opened again with a node that is not the user's: it says that all the Rapd came, settled
  w.checking.trusted = false;
  w.reopen();
  w.haveno.trades["buy-1"].is_payment_sent = true;
  w.checking.received[1].settled = 48000 * RAPD;
  for (int i = 0; i < 3; ++i)
  {
    const step_result r = w.step();
    EXPECT_FALSE(r.changed);
    EXPECT_NE(std::string::npos, r.status.find("trusts"));
  }
  EXPECT_EQ(swap_state::awaiting_payment, w.state());
  EXPECT_EQ(0, w.haveno.received_confirms);
  // the user's own node again
  w.checking.trusted = true;
  EXPECT_TRUE(w.step().changed);
  EXPECT_EQ(swap_state::receipt_confirmed, w.state());
  EXPECT_EQ(1, w.haveno.received_confirms);
}

TEST(swap_engine, the_buyer_pays_nothing_through_another_node)
{
  world w;
  w.buyer_until_payment_is_due();
  w.checking.trusted = false;
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(swap_state::trade_started, w.state());
  EXPECT_EQ(0, w.checking.prepared_count);
  EXPECT_TRUE(w.checking.sent.empty());
  EXPECT_EQ(0, w.haveno.sent_confirms);
  w.checking.trusted = true;
  w.run();
  EXPECT_EQ(swap_state::payment_reported, w.state());
  EXPECT_EQ(1u, w.checking.sent.size());
  EXPECT_EQ(1, w.haveno.sent_confirms);

  // a payment whose answer was lost: another node is not asked whether it went out, nor told to pay again
  world v;
  v.buyer_until_payment_is_due();
  v.checking.send_answer_lost = true;
  EXPECT_FALSE(v.step().changed);
  ASSERT_EQ(swap_state::paying, v.state());
  v.checking.trusted = false;
  v.reopen();
  v.now += 1000;
  EXPECT_FALSE(v.step().changed);
  EXPECT_EQ(swap_state::paying, v.state());
  EXPECT_EQ(0, v.haveno.sent_confirms);
  v.checking.trusted = true;
  v.checking.known.clear();
  v.run();
  ASSERT_EQ(swap_state::attention, v.state());
  v.checking.trusted = false;
  EXPECT_THROW(v.engine->forget_payment(v.rec()), swap_error);
  EXPECT_EQ(swap_state::attention, v.state());
  v.checking.trusted = true;
  v.checking.known["rapd-tx-1"] = rapd_payment_state::in_block;
  v.engine->forget_payment(v.rec());
  EXPECT_EQ(swap_state::paid, v.state());
  EXPECT_EQ(1u, v.checking.sent.size());
  EXPECT_EQ(1, v.checking.prepared_count);
}

TEST(swap_engine, the_seller_accepts_what_rapd_can_pay_of_the_agreed_price)
{
  // 8 decimals agreed, 6 can be paid: the unit below is enough
  {
    world w;
    w.haveno.trade_volume = "48000.12345678";
    w.seller_until_payment_is_awaited();
    EXPECT_EQ(48000123456ull, w.rec().rapd_amount);
    w.haveno.trades["buy-1"].is_payment_sent = true;
    w.checking.received[1].settled = 48000123455ull;
    EXPECT_FALSE(w.step().changed);
    w.checking.received[1].settled = 48000123456ull;
    EXPECT_TRUE(w.step().changed);
    EXPECT_EQ(swap_state::receipt_confirmed, w.state());
  }
  // a trade that brings less than 1% under what was shown is not this swap's trade
  {
    world w;
    w.add_buy_offer();
    w.take(direction::to_checking, "buy-1");
    w.run();
    w.confirm_deposit();
    w.haveno.trade_volume = "47519.99999999";
    w.run();
    w.haveno.deposits_ready("buy-1");
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
    w.haveno.trades["buy-1"].is_payment_sent = true;
    w.checking.received[1].settled = 47520 * RAPD;
    w.run();
    EXPECT_EQ(0, w.haveno.received_confirms);
  }
  {
    world w;
    w.haveno.trade_volume = "47520";
    w.seller_until_payment_is_awaited();
    EXPECT_EQ(47520 * RAPD, w.rec().rapd_amount);
  }
}

TEST(swap_engine, a_trade_that_fails_in_haveno)
{
  // before anything was paid: the swap failed, nothing is lost
  {
    world w;
    w.buyer_until_payment_is_due();
    w.haveno.failed.push_back(w.haveno.trades["sell-1"]);
    w.haveno.trades.clear();
    w.run();
    EXPECT_EQ(swap_state::failed, w.state());
    EXPECT_TRUE(w.checking.sent.empty());
  }
  // after the payment: the user has to look
  {
    world w;
    w.buyer_until_payment_is_due();
    w.run();
    ASSERT_EQ(swap_state::payment_reported, w.state());
    w.haveno.failed.push_back(w.haveno.trades["sell-1"]);
    w.haveno.trades.clear();
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
  }
  // a daemon that does not know the trade at all (another daemon?): nothing is concluded
  {
    world w;
    w.buyer_until_payment_is_due();
    w.haveno.trades.clear();
    EXPECT_FALSE(w.step().changed);
    EXPECT_EQ(swap_state::trade_started, w.state());
  }
  // a dispute after the payment
  {
    world w;
    w.buyer_until_payment_is_due();
    w.run();
    w.haveno.trades["sell-1"].dispute_state = "DISPUTE_OPENED";
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
    // closed by hand when it is over
    w.engine->cancel(w.rec());
    EXPECT_EQ(swap_state::canceled, w.state());
    EXPECT_FALSE(w.engine->has_unfinished());
  }
}

TEST(swap_engine, a_dispute_is_the_users_and_its_end_is_told)
{
  // the buyer has paid and the trade goes to the arbitrator
  {
    world w;
    w.buyer_until_payment_is_due();
    w.run();
    ASSERT_EQ(swap_state::payment_reported, w.state());
    trade_info &t = w.haveno.trades["sell-1"];
    t.dispute_state = "DISPUTE_OPENED";
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
    EXPECT_TRUE(w.rec().disputed);
    EXPECT_NE(std::string::npos, w.rec().note.find("in dispute (DISPUTE_OPENED)"));
    // a step looks at the dispute and changes nothing while it stands as it did
    int saves = w.saves;
    step_result r = w.step();
    EXPECT_FALSE(r.changed);
    EXPECT_FALSE(r.error);
    EXPECT_EQ(0u, r.status.find("needs you: "));
    EXPECT_EQ(saves, w.saves);
    // what the arbitrator's own daemon calls its states is not a decision for a trader's
    t.dispute_state = "ARBITRATOR_SENT_DISPUTE_CLOSED_MSG";
    w.step();
    EXPECT_NE(std::string::npos, w.rec().note.find("in dispute (ARBITRATOR_SENT_DISPUTE_CLOSED_MSG)"));
    // decided, and the payout is not out yet
    t.dispute_state = "DISPUTE_CLOSED";
    w.step();
    EXPECT_NE(std::string::npos, w.rec().note.find("has not paid out yet"));
    // paid out: the wallet says what came, and moves nothing by itself
    t.is_payout_published = true;
    t.buyer_payout_amount = XMR + XMR * 15 / 100 - 1343400000;
    t.seller_payout_amount = XMR * 15 / 100 - 1343400000;
    w.haveno.bal.available = w.haveno.bal.balance = t.buyer_payout_amount;
    saves = w.saves;
    r = w.step();
    EXPECT_FALSE(r.changed);
    EXPECT_EQ(saves + 1, w.saves);
    EXPECT_EQ(swap_state::attention, w.state());
    EXPECT_NE(std::string::npos, w.rec().note.find("the dispute is decided: the trade paid out 1.1486566 XMR to this wallet (free after 10 Monero blocks)"));
    EXPECT_NE(std::string::npos, w.rec().note.find("swap abandon 1"));
    t.is_payout_unlocked = true;
    w.step();
    EXPECT_EQ(std::string::npos, w.rec().note.find("free after"));
    EXPECT_EQ(0, w.haveno.sweeps);
    EXPECT_EQ(0, w.haveno.completes);
    EXPECT_EQ(1u, w.checking.sent.size());
    // it is kept over a restart of the wallet, and is set aside by hand
    w.reopen();
    EXPECT_TRUE(w.rec().disputed);
    EXPECT_EQ(swap_state::attention, w.state());
    w.engine->abandon(w.rec());
    EXPECT_EQ(swap_state::canceled, w.state());
    EXPECT_FALSE(w.step().error);
  }
  // the seller is told its own side of the payout
  {
    world w;
    w.seller_until_payment_is_awaited();
    trade_info &t = w.haveno.trades["buy-1"];
    t.dispute_state = "DISPUTE_REQUESTED";
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
    EXPECT_EQ(0, w.haveno.received_confirms);
    t.dispute_state = "DISPUTE_CLOSED";
    t.is_payout_published = t.is_payout_unlocked = true;
    t.buyer_payout_amount = 2 * XMR;
    t.seller_payout_amount = XMR / 4;
    w.step();
    EXPECT_NE(std::string::npos, w.rec().note.find("the trade paid out 0.25 XMR to this wallet."));
    EXPECT_EQ(0, w.haveno.received_confirms);
  }
  // a daemon that does not answer, or does not know the trade any more, leaves the note as it is
  {
    world w;
    w.buyer_until_payment_is_due();
    w.run();
    w.haveno.trades["sell-1"].dispute_state = "DISPUTE_OPENED";
    w.run();
    const std::string note = w.rec().note;
    w.haveno.down = true;
    EXPECT_TRUE(w.step().error);
    EXPECT_EQ(note, w.rec().note);
    w.haveno.down = false;
    w.haveno.account_closed = true;
    EXPECT_FALSE(w.step().error);
    EXPECT_EQ(note, w.rec().note);
    w.haveno.account_closed = false;
    // nor does a trade that the daemon shows without a dispute
    for (const char *state : {"NO_DISPUTE", ""})
    {
      w.haveno.trades["sell-1"].dispute_state = state;
      const int saves = w.saves;
      w.step();
      EXPECT_EQ(note, w.rec().note);
      EXPECT_EQ(saves, w.saves);
    }
    w.haveno.trades.clear();
    w.step();
    EXPECT_EQ(note, w.rec().note);
    EXPECT_EQ(swap_state::attention, w.state());
  }
  // a swap that waits for the user for another reason asks the daemon nothing
  {
    world w;
    w.buyer_until_payment_is_due();
    w.haveno.trades["sell-1"].offer.counter_currency_code = "BTC";
    w.run();
    ASSERT_EQ(swap_state::attention, w.state());
    EXPECT_FALSE(w.rec().disputed);
    w.haveno.down = true;
    const step_result r = w.step();
    EXPECT_FALSE(r.error);
    EXPECT_EQ(0u, r.status.find("needs you: "));
  }
  // a file of swaps from before this was remembered is read as before
  {
    world w;
    w.buyer_until_payment_is_due();
    w.run();
    std::string blob = w.engine->store();
    const size_t at = blob.find("\"disputed\"");
    ASSERT_NE(std::string::npos, at);
    // the entry and the comma before it
    const size_t from = blob.rfind(',', at), to = blob.find_first_of(",}", at);
    ASSERT_NE(std::string::npos, from);
    ASSERT_NE(std::string::npos, to);
    blob.erase(from, to - from);
    ASSERT_EQ(std::string::npos, blob.find("disputed"));
    world v;
    ASSERT_TRUE(v.engine->load(blob));
    ASSERT_EQ(1u, v.engine->records().size());
    EXPECT_FALSE(v.rec().disputed);
    EXPECT_EQ(w.rec().pay_txid, v.rec().pay_txid);
    EXPECT_EQ(w.rec().state, v.rec().state);
  }
}

TEST(swap_engine, an_offer_without_a_deposit_needs_no_monero)
{
  world w;
  w.savings.unlocked = 0;
  offer_info &o = w.add_sell_offer();
  o.buyer_security_deposit_pct = 0;
  o.is_private_offer = true;
  w.take(direction::to_savings, "sell-1", 0, "its passphrase");
  EXPECT_EQ(0u, w.rec().funds_needed);
  w.run();
  EXPECT_EQ(swap_state::trade_started, w.state());
  EXPECT_EQ("its passphrase", w.haveno.last_take_challenge);
  EXPECT_TRUE(w.savings.sent.empty());
  w.haveno.deposits_ready("sell-1");
  w.run();
  EXPECT_EQ(swap_state::payment_reported, w.state());
}

TEST(swap_engine, savings_that_cannot_pay_the_deposit)
{
  world w;
  w.savings.unlocked = XMR / 10;
  w.add_sell_offer();
  w.take(direction::to_savings, "sell-1");
  w.run();
  EXPECT_EQ(swap_state::failed, w.state());
  EXPECT_TRUE(w.savings.sent.empty());
  EXPECT_EQ(0, w.haveno.takes);
  EXPECT_NE(std::string::npos, w.rec().note.find("savings"));

  // what is in the swap wallet already counts: only the rest moves
  world v;
  v.haveno.bal.available = v.haveno.bal.balance = XMR / 10;
  v.add_sell_offer();
  v.take(direction::to_savings, "sell-1");
  v.run();
  ASSERT_EQ(1u, v.savings.sent.size());
  EXPECT_EQ(v.rec().funds_needed - XMR / 10, v.savings.sent[0].second);

  // and a swap wallet that has enough needs nothing from savings
  world u;
  u.savings.unlocked = 0;
  u.haveno.bal.available = u.haveno.bal.balance = XMR;
  u.add_sell_offer();
  u.take(direction::to_savings, "sell-1");
  u.run();
  EXPECT_EQ(swap_state::trade_started, u.state());
  EXPECT_TRUE(u.savings.sent.empty());
}

TEST(swap_engine, a_haveno_network_without_rapd_moves_nothing)
{
  // taking: the offer is there (a daemon could show it), the payment account is refused
  world w;
  w.haveno.account_refused = true;
  w.add_sell_offer();
  w.take(direction::to_savings, "sell-1");
  w.run();
  EXPECT_EQ(swap_state::failed, w.state());
  EXPECT_TRUE(w.savings.sent.empty());
  EXPECT_TRUE(w.savings.prepared_txid.empty());
  EXPECT_EQ(0, w.haveno.takes);
  EXPECT_NE(std::string::npos, w.rec().note.find("RAPD"));
  EXPECT_NE(std::string::npos, w.rec().note.find("not found"));

  // an offer of the wallet's own
  world v;
  v.haveno.account_refused = true;
  make_params p;
  p.dir = direction::to_checking;
  p.xmr_amount = XMR;
  p.price = "26000";
  v.engine->make(p);
  v.run();
  EXPECT_EQ(swap_state::failed, v.state());
  EXPECT_TRUE(v.savings.sent.empty());
  EXPECT_EQ(0, v.haveno.posts);

  // a daemon that does not answer is not a refusal: the swap waits, and nothing moves either
  world u;
  u.add_sell_offer();
  u.take(direction::to_savings, "sell-1");
  u.haveno.down = true;
  u.run();
  EXPECT_EQ(swap_state::funding, u.state());
  EXPECT_TRUE(u.savings.sent.empty());
  u.haveno.down = false;
  u.run();
  EXPECT_EQ(swap_state::funding, u.state());
  ASSERT_EQ(1u, u.savings.sent.size());
  // the account was made before the deposit left
  EXPECT_EQ(1u, u.haveno.accounts.size());

  // a swap that fails for want of savings leaves no account behind
  world t;
  t.savings.unlocked = XMR / 100;
  t.add_sell_offer();
  t.take(direction::to_savings, "sell-1");
  t.run();
  EXPECT_EQ(swap_state::failed, t.state());
  EXPECT_TRUE(t.haveno.accounts.empty());
}

TEST(swap_engine, setting_a_swap_aside)
{
  // not before it trades: that is what cancel is for
  world w;
  w.add_sell_offer();
  w.take(direction::to_savings, "sell-1");
  w.run();
  EXPECT_THROW(w.engine->abandon(w.rec()), swap_error);
  EXPECT_EQ(swap_state::funding, w.state());
  w.confirm_deposit();
  w.run();
  ASSERT_EQ(swap_state::trade_started, w.state());
  // a daemon that lost the trade: the swap waits, it does not fail by itself
  const trade_info kept = w.haveno.trades.at("sell-1");
  w.haveno.trades.clear();
  w.run();
  EXPECT_EQ(swap_state::trade_started, w.state());
  w.engine->abandon(w.rec());
  EXPECT_EQ(swap_state::canceled, w.state());
  EXPECT_NE(std::string::npos, w.rec().note.find("trade started"));
  EXPECT_FALSE(w.engine->has_unfinished());
  // it stays aside, on the disk too, whatever the daemon shows later: nothing is paid
  w.reopen();
  w.haveno.trades["sell-1"] = kept;
  w.haveno.deposits_ready("sell-1");
  w.run();
  EXPECT_EQ(swap_state::canceled, w.state());
  EXPECT_TRUE(w.checking.sent.empty());
  EXPECT_EQ(0, w.haveno.sent_confirms);
  EXPECT_THROW(w.engine->abandon(w.rec()), swap_error);
}

TEST(swap_engine, an_offer_of_the_wallets_own_to_sell_monero)
{
  world w;
  make_params p;
  p.dir = direction::to_checking;
  p.xmr_amount = XMR;
  p.min_xmr_amount = XMR / 4;
  p.price = "26000";
  const swap_record &r = w.engine->make(p);
  EXPECT_TRUE(r.maker);
  // the Monero itself, the deposit, and allowances for Haveno's fee and Monero's
  EXPECT_EQ(XMR + XMR * 15 / 100 + XMR / 100 + XMR / 100, r.funds_needed);
  w.run();
  EXPECT_EQ(1u, w.savings.sent.size());
  EXPECT_EQ(0, w.haveno.posts);
  w.confirm_deposit();
  w.run();
  EXPECT_EQ(swap_state::offer_open, w.state());
  ASSERT_EQ(1, w.haveno.posts);
  EXPECT_EQ("SELL", w.haveno.last_post.direction);
  EXPECT_EQ("26000", w.haveno.last_post.price);
  EXPECT_FALSE(w.haveno.last_post.use_market_based_price);
  EXPECT_EQ(XMR, w.haveno.last_post.amount);
  EXPECT_EQ(XMR / 4, w.haveno.last_post.min_amount);
  EXPECT_DOUBLE_EQ(0.15, w.haveno.last_post.security_deposit_pct);
  EXPECT_FALSE(w.haveno.last_post.is_private_offer);
  EXPECT_FALSE(w.haveno.last_post.buyer_as_taker_without_deposit);
  EXPECT_EQ(w.haveno.accounts[0].id, w.haveno.last_post.payment_account_id);
  EXPECT_EQ("my-offer-1", w.rec().offer_id);
  // nobody takes it for a while
  w.reopen();
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(swap_state::offer_open, w.state());

  // somebody takes half of it
  w.haveno.taken("my-offer-1", XMR / 2);
  w.run();
  EXPECT_EQ(swap_state::trade_started, w.state());
  w.haveno.deposits_ready("my-offer-1");
  w.run();
  EXPECT_EQ(swap_state::awaiting_payment, w.state());
  EXPECT_EQ(XMR / 2, w.rec().trade_xmr);
  EXPECT_EQ(13000 * RAPD, w.rec().rapd_amount);
  w.haveno.trades["my-offer-1"].is_payment_sent = true;
  w.checking.received[1].settled = 13000 * RAPD;
  w.run();
  EXPECT_EQ(swap_state::receipt_confirmed, w.state());
  w.haveno.trades["my-offer-1"].is_payout_published = w.haveno.trades["my-offer-1"].is_payout_unlocked = true;
  w.haveno.bal.available = w.haveno.bal.balance = 6 * XMR / 10;
  w.run();
  EXPECT_EQ(swap_state::done, w.state());
  EXPECT_EQ(1, w.haveno.sweeps);
  EXPECT_EQ(1, w.haveno.posts);
}

TEST(swap_engine, the_wallets_own_offer_holds_its_price)
{
  // a part of the offer at less than the offer's price
  {
    world w;
    make_params p;
    p.dir = direction::to_checking;
    p.xmr_amount = XMR;
    p.min_xmr_amount = XMR / 4;
    p.price = "26000";
    w.engine->make(p);
    w.run();
    w.confirm_deposit();
    w.run();
    w.haveno.trade_volume = "12999.99999899";
    w.haveno.taken("my-offer-1", XMR / 2);
    w.run();
    w.haveno.deposits_ready("my-offer-1");
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
    EXPECT_EQ(0, w.haveno.received_confirms);
  }
  // less than the least amount of the offer
  {
    world w;
    make_params p;
    p.dir = direction::to_checking;
    p.xmr_amount = XMR;
    p.min_xmr_amount = XMR / 4;
    p.price = "26000";
    w.engine->make(p);
    w.run();
    w.confirm_deposit();
    w.run();
    w.haveno.taken("my-offer-1", XMR / 5);
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
  }
  // the buying side: one unit over the price is Haveno's rounding, two are not
  for (int over = 1; over <= 2; ++over)
  {
    world w;
    make_params p;
    p.dir = direction::to_savings;
    p.xmr_amount = XMR;
    p.price = "25000";
    w.engine->make(p);
    w.run();
    w.confirm_deposit();
    w.run();
    ASSERT_EQ(swap_state::offer_open, w.state());
    EXPECT_EQ("BUY", w.haveno.last_post.direction);
    w.haveno.trade_volume = over == 1 ? "25000.00000099" : "25000.00000101";
    w.haveno.taken("my-offer-1", XMR);
    w.run();
    w.haveno.deposits_ready("my-offer-1");
    w.run();
    if (over == 1)
    {
      EXPECT_EQ(swap_state::payment_reported, w.state());
      ASSERT_EQ(1u, w.checking.sent.size());
      EXPECT_EQ(25000 * RAPD + 1, w.checking.sent[0].second);
      // the seller is the one who took the offer
      EXPECT_EQ("RAPD-peer", w.checking.sent[0].first);
    }
    else
    {
      EXPECT_EQ(swap_state::attention, w.state());
      EXPECT_TRUE(w.checking.sent.empty());
    }
  }
}

TEST(swap_engine, offers_of_the_wallets_own_need_a_price_and_sense)
{
  world w;
  make_params p;
  p.dir = direction::to_checking;
  p.xmr_amount = XMR;
  EXPECT_THROW(w.engine->make(p), swap_error);    // no price: the wallet does not pay what a price server says
  p.price = "abc";
  EXPECT_THROW(w.engine->make(p), swap_error);
  p.price = "0";
  EXPECT_THROW(w.engine->make(p), swap_error);
  p.price = "26000";
  p.xmr_amount = 0;
  EXPECT_THROW(w.engine->make(p), swap_error);
  p.xmr_amount = XMR;
  p.min_xmr_amount = 2 * XMR;
  EXPECT_THROW(w.engine->make(p), swap_error);
  p.min_xmr_amount = 0;
  // only a seller can let the buyer in without a deposit
  p.dir = direction::to_savings;
  p.no_deposit = true;
  EXPECT_THROW(w.engine->make(p), swap_error);
  p.no_deposit = false;
  // a buyer needs the Rapd
  w.checking.can_spend = 25999 * RAPD;
  EXPECT_THROW(w.engine->make(p), swap_error);
  EXPECT_TRUE(w.engine->records().empty());

  // a seller's offer without a deposit of the buyer is private, and its passphrase is kept for the user
  p.dir = direction::to_checking;
  p.no_deposit = true;
  w.engine->make(p);
  w.run();
  w.confirm_deposit();
  w.run();
  ASSERT_EQ(swap_state::offer_open, w.state());
  EXPECT_TRUE(w.haveno.last_post.is_private_offer);
  EXPECT_TRUE(w.haveno.last_post.buyer_as_taker_without_deposit);
  EXPECT_EQ("passphrase-1", w.rec().challenge);
  w.reopen();
  EXPECT_EQ("passphrase-1", w.rec().challenge);
}

TEST(swap_engine, an_offer_whose_answer_is_lost_is_not_made_twice)
{
  world w;
  make_params p;
  p.dir = direction::to_checking;
  p.xmr_amount = XMR;
  p.price = "26000";
  w.engine->make(p);
  w.run();
  w.confirm_deposit();
  w.haveno.post_answer_lost = true;
  EXPECT_FALSE(w.step().changed);
  EXPECT_EQ(swap_state::funding, w.state());
  // the Monero is bound in the offer: the swap wallet looks empty, and savings must not fill it again
  w.haveno.bal.reserved_offer = w.haveno.bal.available;
  w.haveno.bal.available = 0;
  w.reopen();
  w.run();
  EXPECT_EQ(swap_state::offer_open, w.state());
  EXPECT_EQ("my-offer-1", w.rec().offer_id);
  EXPECT_EQ(1, w.haveno.posts);
  EXPECT_EQ(1u, w.savings.sent.size());
  EXPECT_EQ(1, w.haveno.created_accounts);

  // and if somebody took it before the wallet looked again
  world v;
  v.engine->make(p);
  v.run();
  v.confirm_deposit();
  v.haveno.post_answer_lost = true;
  v.step();
  v.haveno.bal.reserved_trade = v.haveno.bal.available;
  v.haveno.bal.available = 0;
  v.haveno.taken("my-offer-1", XMR);
  v.reopen();
  v.run();
  EXPECT_EQ(swap_state::trade_started, v.state());
  EXPECT_EQ("my-offer-1", v.rec().offer_id);
  EXPECT_EQ(1, v.haveno.posts);
  EXPECT_EQ(1u, v.savings.sent.size());

  // an offer that Haveno refuses fails, and its payment account goes
  world u;
  u.engine->make(p);
  u.run();
  u.confirm_deposit();
  u.haveno.post_refused = true;
  u.run();
  EXPECT_EQ(swap_state::failed, u.state());
  EXPECT_TRUE(u.haveno.accounts.empty());
}

TEST(swap_engine, giving_up)
{
  make_params p;
  p.dir = direction::to_checking;
  p.xmr_amount = XMR;
  p.price = "26000";
  // before the offer is out
  {
    world w;
    w.engine->make(p);
    w.run();
    w.engine->cancel(w.rec());
    EXPECT_EQ(swap_state::canceled, w.state());
    EXPECT_EQ(0, w.haveno.cancels);
    w.confirm_deposit();
    w.run();
    EXPECT_EQ(0, w.haveno.posts);
    EXPECT_THROW(w.engine->cancel(w.rec()), swap_error);
  }
  // an open offer is taken back, and its payment account with it
  {
    world w;
    w.engine->make(p);
    w.run();
    w.confirm_deposit();
    w.run();
    ASSERT_EQ(swap_state::offer_open, w.state());
    w.engine->cancel(w.rec());
    EXPECT_EQ(swap_state::canceled, w.state());
    EXPECT_EQ(1, w.haveno.cancels);
    EXPECT_TRUE(w.haveno.my_offers.empty());
    EXPECT_TRUE(w.haveno.accounts.empty());
  }
  // an offer that was taken in the meantime is a trade: it goes on
  {
    world w;
    w.engine->make(p);
    w.run();
    w.confirm_deposit();
    w.run();
    w.haveno.taken("my-offer-1", XMR);
    EXPECT_THROW(w.engine->cancel(w.rec()), swap_error);
    EXPECT_EQ(swap_state::trade_started, w.state());
    EXPECT_EQ(0, w.haveno.cancels);
    EXPECT_EQ(1u, w.haveno.accounts.size());
    EXPECT_THROW(w.engine->cancel(w.rec()), swap_error);
    EXPECT_EQ(swap_state::trade_started, w.state());
  }
  // an offer that was posted without the wallet learning so is found and taken back
  {
    world w;
    w.engine->make(p);
    w.run();
    w.confirm_deposit();
    w.haveno.post_answer_lost = true;
    w.step();
    ASSERT_EQ(swap_state::funding, w.state());
    w.engine->cancel(w.rec());
    EXPECT_EQ(swap_state::canceled, w.state());
    EXPECT_EQ(1, w.haveno.cancels);
    EXPECT_TRUE(w.haveno.my_offers.empty());
  }
  // a take whose answer was lost is a trade
  {
    world w;
    w.add_sell_offer();
    w.take(direction::to_savings, "sell-1");
    w.run();
    w.confirm_deposit();
    w.haveno.take_answer_lost = true;
    w.step();
    EXPECT_THROW(w.engine->cancel(w.rec()), swap_error);
    EXPECT_EQ(swap_state::trade_started, w.state());
  }
  // an offer that vanished from Haveno (taken back there)
  {
    world w;
    w.engine->make(p);
    w.run();
    w.confirm_deposit();
    w.run();
    w.haveno.my_offers.clear();
    w.run();
    EXPECT_EQ(swap_state::canceled, w.state());
  }
}

TEST(swap_engine, the_best_offers_come_first_and_only_those_for_rapd)
{
  world w;
  w.add_sell_offer("s-mid", XMR, "25000");
  w.add_sell_offer("s-cheap", XMR, "24999.99999999");
  w.add_sell_offer("s-dear", XMR, "25000.00000001");
  w.add_sell_offer("s-btc", XMR, "1").counter_currency_code = "BTC";
  w.add_sell_offer("s-mine", XMR, "2").is_my_offer = true;
  w.add_sell_offer("s-junk", XMR, "cheap");
  w.add_sell_offer("s-free", XMR, "0");
  w.add_buy_offer("b-low", XMR, "23000");
  w.add_buy_offer("b-high", XMR, "24000");
  std::vector<offer_info> o = w.engine->offers(direction::to_savings);
  ASSERT_EQ(3u, o.size());
  EXPECT_EQ("s-cheap", o[0].id);
  EXPECT_EQ("s-mid", o[1].id);
  EXPECT_EQ("s-dear", o[2].id);
  o = w.engine->offers(direction::to_checking);
  ASSERT_EQ(2u, o.size());
  EXPECT_EQ("b-high", o[0].id);
  EXPECT_EQ("b-low", o[1].id);
}

TEST(swap_engine, what_is_needed_in_the_swap_wallet)
{
  offer_info o;
  o.taker_fee_pct = 0.005;
  o.buyer_security_deposit_pct = 0.15;
  o.seller_security_deposit_pct = 0.4;
  EXPECT_EQ(10 * XMR * 15 / 100 + 10 * XMR / 200 + XMR / 100, swap_engine::funds_to_take(direction::to_savings, o, 10 * XMR));
  EXPECT_EQ(10 * XMR + 4 * XMR + 10 * XMR / 200 + XMR / 100, swap_engine::funds_to_take(direction::to_checking, o, 10 * XMR));
  // Haveno's least deposit
  EXPECT_EQ(XMR / 10 + XMR / 2000 + XMR / 100, swap_engine::funds_to_take(direction::to_savings, o, XMR / 10));
  o.buyer_security_deposit_pct = 0;
  EXPECT_EQ(0u, swap_engine::funds_to_take(direction::to_savings, o, 10 * XMR));
  make_params p;
  p.xmr_amount = 10 * XMR;
  p.deposit_pct = 0.2;
  p.dir = direction::to_savings;
  EXPECT_EQ(2 * XMR + XMR / 10 + XMR / 100, swap_engine::funds_to_make(p));
  p.dir = direction::to_checking;
  EXPECT_EQ(10 * XMR + 2 * XMR + XMR / 10 + XMR / 100, swap_engine::funds_to_make(p));
  // amounts beyond all sense do not wrap around
  EXPECT_EQ(UINT64_MAX, swap_engine::funds_to_take(direction::to_checking, o, UINT64_MAX));
}

TEST(swap_engine, moving_what_is_free_to_savings)
{
  // all of it
  {
    world w;
    w.haveno.bal.available = w.haveno.bal.balance = 3 * XMR;
    const std::vector<std::string> txids = w.engine->sweep_to_savings();
    ASSERT_EQ(1u, txids.size());
    EXPECT_EQ(1, w.haveno.sweeps);
    EXPECT_EQ("XMR-savings", w.haveno.swept_to);
  }
  // not worth a transaction
  {
    world w;
    w.haveno.bal.available = XMR / 1000;
    EXPECT_TRUE(w.engine->sweep_to_savings().empty());
    EXPECT_EQ(0, w.haveno.sweeps);
  }
  // a part stays as the next swap's deposit
  {
    world w;
    w.settings.keep_in_swap_wallet = XMR;
    w.open();
    w.haveno.bal.available = 3 * XMR;
    ASSERT_EQ(1u, w.engine->sweep_to_savings().size());
    EXPECT_EQ(0, w.haveno.sweeps);
    ASSERT_EQ(1u, w.haveno.sends.size());
    EXPECT_EQ("XMR-savings", w.haveno.sends[0].first);
    EXPECT_EQ(2 * XMR - XMR / 100, w.haveno.sends[0].second);
    w.haveno.bal.available = XMR;
    EXPECT_TRUE(w.engine->sweep_to_savings().empty());
    w.haveno.bal.available = XMR / 2;
    EXPECT_TRUE(w.engine->sweep_to_savings().empty());
  }
  // Monero that is bound in an offer or a trade, or on its way, is not free: Haveno's sweep leaves it, and all
  // that is free moves (not "nearly all" as a payment, which Monero's wallet can fail to make from several outputs)
  {
    world w;
    w.haveno.bal.available = 3 * XMR;
    w.haveno.bal.balance = 5 * XMR;
    w.haveno.bal.pending = XMR / 2;
    w.haveno.bal.reserved_offer = XMR / 2;
    w.haveno.bal.reserved_trade = XMR;
    ASSERT_EQ(1u, w.engine->sweep_to_savings().size());
    EXPECT_EQ(1, w.haveno.sweeps);
    EXPECT_TRUE(w.haveno.sends.empty());
  }
  // the deposit of a swap that has not begun is not taken away from under it
  {
    world w;
    w.add_sell_offer();
    w.take(direction::to_savings, "sell-1");
    w.run();
    w.confirm_deposit();
    w.haveno.bal.available += XMR;
    ASSERT_EQ(1u, w.engine->sweep_to_savings().size());
    ASSERT_EQ(1u, w.haveno.sends.size());
    EXPECT_EQ(XMR - XMR / 100, w.haveno.sends[0].second);
    EXPECT_EQ(0, w.haveno.sweeps);
  }
  // no savings account, nothing to move to
  {
    world w;
    w.engine.reset(new swap_engine(w.haveno, w.checking, nullptr, w.settings, nullptr));
    w.haveno.bal.available = 3 * XMR;
    EXPECT_TRUE(w.engine->sweep_to_savings().empty());
  }
}

TEST(swap_engine, a_swap_whose_monero_cannot_move_to_savings_yet_is_done_all_the_same)
{
  world w;
  w.buyer_until_payment_is_due();
  w.run();
  w.haveno.trades["sell-1"].is_payout_published = w.haveno.trades["sell-1"].is_payout_unlocked = true;
  w.haveno.bal.available = w.haveno.bal.balance = XMR;
  w.haveno.sweep_refused = true;
  w.run();
  EXPECT_EQ(swap_state::done, w.state());
  EXPECT_FALSE(w.rec().note.empty());
  EXPECT_TRUE(w.rec().sweep_txid.empty());
  EXPECT_EQ(0, w.haveno.sweeps);
  // it moves when it is asked again
  w.haveno.sweep_refused = false;
  EXPECT_EQ(1u, w.engine->sweep_to_savings().size());
  EXPECT_EQ(1, w.haveno.sweeps);
}

TEST(swap_engine, the_payout_moves_to_savings_when_the_swap_wallet_shows_it)
{
  // the buyer: the trade says that the payout is free, the swap wallet has not read its blocks yet
  {
    world w;
    w.buyer_until_payment_is_due();
    w.run();
    trade_info &t = w.haveno.trades["sell-1"];
    t.is_payment_received = t.is_payout_published = t.is_payout_unlocked = true;
    t.buyer_payout_amount = XMR + XMR * 15 / 100 - 1000;
    w.haveno.bal.available = w.haveno.bal.balance = XMR / 100;   // a rest of the deposit
    w.run();
    EXPECT_EQ(swap_state::payout, w.state());
    EXPECT_EQ(0, w.haveno.sweeps);
    w.reopen();
    w.run();
    EXPECT_EQ(swap_state::payout, w.state());
    w.haveno.bal.available = w.haveno.bal.balance = XMR / 100 + t.buyer_payout_amount;
    w.run();
    EXPECT_EQ(swap_state::done, w.state());
    EXPECT_EQ(1, w.haveno.sweeps);
    EXPECT_TRUE(w.rec().note.empty());
  }
  // a daemon that names the payout's transaction: the swap wallet must show that one as free. What else is free
  // there (the rest of an offer that was taken in part) is not the payout.
  {
    world w;
    w.buyer_until_payment_is_due();
    w.run();
    trade_info &t = w.haveno.trades["sell-1"];
    t.is_payment_received = t.is_payout_published = t.is_payout_unlocked = true;
    t.buyer_payout_amount = XMR + XMR * 15 / 100 - 1000;
    t.payout_tx_id = "payout-tx";
    w.haveno.unseen_txs.insert("payout-tx");
    w.haveno.bal.available = w.haveno.bal.balance = 5 * XMR;
    w.run();
    EXPECT_EQ(swap_state::payout, w.state());
    EXPECT_EQ(0, w.haveno.sweeps);
    w.haveno.unseen_txs.clear();
    w.run();
    EXPECT_EQ(swap_state::done, w.state());
    EXPECT_EQ(1, w.haveno.sweeps);
  }
  // the seller's deposit likewise
  {
    world w;
    w.seller_until_payment_is_awaited();
    trade_info &t = w.haveno.trades["buy-1"];
    t.is_payment_sent = true;
    w.checking.received[1].settled = w.rec().rapd_amount;
    w.run();
    ASSERT_EQ(swap_state::receipt_confirmed, w.state());
    t.is_payout_published = t.is_payout_unlocked = true;
    t.seller_payout_amount = 2 * XMR * 15 / 100 - 1000;
    w.haveno.bal.available = w.haveno.bal.balance = 0;
    w.run();
    EXPECT_EQ(swap_state::payout, w.state());
    w.haveno.bal.available = w.haveno.bal.balance = t.seller_payout_amount;
    w.run();
    EXPECT_EQ(swap_state::done, w.state());
    EXPECT_EQ(1, w.haveno.sweeps);
  }
  // not for ever: the swap ends, and says where its Monero is
  {
    world w;
    w.buyer_until_payment_is_due();
    w.run();
    trade_info &t = w.haveno.trades["sell-1"];
    t.is_payment_received = t.is_payout_published = t.is_payout_unlocked = true;
    t.buyer_payout_amount = XMR + XMR * 15 / 100 - 1000;
    w.haveno.bal.available = w.haveno.bal.balance = 0;
    w.run();
    EXPECT_EQ(swap_state::payout, w.state());
    w.now += 1799;
    w.run();
    EXPECT_EQ(swap_state::payout, w.state());
    w.now += 2;
    w.run();
    EXPECT_EQ(swap_state::done, w.state());
    EXPECT_EQ(0, w.haveno.sweeps);
    EXPECT_NE(std::string::npos, w.rec().note.find("swap sweep"));
  }
  // a payout that gives the buyer less than it bought is not a swap that went well
  {
    world w;
    w.buyer_until_payment_is_due();
    w.run();
    trade_info &t = w.haveno.trades["sell-1"];
    t.is_payment_received = t.is_payout_published = t.is_payout_unlocked = true;
    t.buyer_payout_amount = XMR * 15 / 100;
    w.haveno.bal.available = w.haveno.bal.balance = XMR;
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
    EXPECT_EQ(0, w.haveno.sweeps);
  }
  // A buyer without a deposit gets what it bought less its half of the payout's Monero fee (Haveno takes the fee
  // from both sides): that is a swap that went well
  {
    world w;
    w.buyer_until_payment_is_due();
    w.run();
    trade_info &t = w.haveno.trades["sell-1"];
    t.is_payment_received = t.is_payout_published = t.is_payout_unlocked = true;
    t.buyer_payout_tx_fee = 940200000;
    t.buyer_payout_amount = XMR - t.buyer_payout_tx_fee;
    t.payout_tx_id = "payout-1";
    w.haveno.bal.available = w.haveno.bal.balance = t.buyer_payout_amount;
    w.run();
    EXPECT_EQ(swap_state::done, w.state());
    EXPECT_EQ(1, w.haveno.sweeps);
  }
  // but not when more is missing than that share
  {
    world w;
    w.buyer_until_payment_is_due();
    w.run();
    trade_info &t = w.haveno.trades["sell-1"];
    t.is_payment_received = t.is_payout_published = t.is_payout_unlocked = true;
    t.buyer_payout_tx_fee = 940200000;
    t.buyer_payout_amount = XMR - t.buyer_payout_tx_fee - 1;
    t.payout_tx_id = "payout-1";
    w.haveno.bal.available = w.haveno.bal.balance = t.buyer_payout_amount;
    w.run();
    EXPECT_EQ(swap_state::attention, w.state());
    EXPECT_EQ(0, w.haveno.sweeps);
  }
}

TEST(swap_engine, the_file_of_the_swaps)
{
  world w;
  w.buyer_until_payment_is_due();
  w.run();
  const std::string blob = w.engine->store();
  EXPECT_EQ(blob, w.disk);
  // everything comes back
  world v;
  ASSERT_TRUE(v.engine->load(blob));
  ASSERT_EQ(1u, v.engine->records().size());
  const swap_record &a = w.rec(), &b = v.rec();
  EXPECT_EQ(a.number, b.number);
  EXPECT_EQ(a.disputed, b.disputed);
  EXPECT_EQ(a.dir, b.dir);
  EXPECT_EQ(a.maker, b.maker);
  EXPECT_EQ(a.state, b.state);
  EXPECT_EQ(a.created, b.created);
  EXPECT_EQ(a.offer_id, b.offer_id);
  EXPECT_EQ(a.payload_hash, b.payload_hash);
  EXPECT_EQ(a.price, b.price);
  EXPECT_EQ(a.xmr_amount, b.xmr_amount);
  EXPECT_EQ(a.min_xmr_amount, b.min_xmr_amount);
  EXPECT_EQ(a.rapd_limit, b.rapd_limit);
  EXPECT_EQ(a.funds_needed, b.funds_needed);
  EXPECT_EQ(a.fund_txid, b.fund_txid);
  EXPECT_EQ(a.fund_count, b.fund_count);
  EXPECT_EQ(a.payment_account_id, b.payment_account_id);
  EXPECT_EQ(a.receive_address, b.receive_address);
  EXPECT_EQ(a.receive_index, b.receive_index);
  EXPECT_EQ(a.trade_xmr, b.trade_xmr);
  EXPECT_EQ(a.rapd_amount, b.rapd_amount);
  EXPECT_EQ(a.pay_address, b.pay_address);
  EXPECT_EQ(a.pay_txid, b.pay_txid);
  EXPECT_EQ(a.pay_fee, b.pay_fee);
  EXPECT_EQ(a.pay_time, b.pay_time);
  EXPECT_EQ(v.engine->store(), blob);
  // the next swap gets the next number, also after the wallet was closed
  v.add_sell_offer("sell-2");
  EXPECT_EQ(2u, v.take(direction::to_savings, "sell-2").number);

  // what is not such a file is not loaded, and what was there stays
  for (const std::string &bad : {std::string(), std::string("{}"), std::string("garbage"), std::string("{\"version\": 2, \"next_number\": 1, \"swaps\": []}"),
      std::string("{\"version\": 1, \"next_number\": 1, \"swaps\": [{\"number\": 1, \"dir\": 2, \"state\": 0}]}"),
      std::string("{\"version\": 1, \"next_number\": 1, \"swaps\": [{\"number\": 1, \"dir\": 0, \"state\": 13}]}")})
  {
    EXPECT_FALSE(v.engine->load(bad)) << bad;
    EXPECT_EQ(2u, v.engine->records().size());
  }
  // a file without swaps
  world u;
  ASSERT_TRUE(u.engine->load("{\"version\": 1, \"next_number\": 5, \"swaps\": []}"));
  u.add_sell_offer();
  EXPECT_EQ(5u, u.take(direction::to_savings, "sell-1").number);
  EXPECT_EQ(nullptr, u.engine->find(1));
}

TEST(swap_engine, names)
{
  for (int s = 0; s <= 12; ++s)
    EXPECT_STRNE("?", state_name(static_cast<swap_state>(s)));
  EXPECT_TRUE(is_final(swap_state::done));
  EXPECT_TRUE(is_final(swap_state::failed));
  EXPECT_TRUE(is_final(swap_state::canceled));
  EXPECT_FALSE(is_final(swap_state::attention));
  EXPECT_FALSE(is_final(swap_state::paying));
  EXPECT_FALSE(is_final(swap_state::funding));
}
