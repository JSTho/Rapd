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

#include "swap_engine.h"

#include <algorithm>
#include <cmath>
#include <ctime>

#include "amounts.h"
#include "crypto/crypto.h"
#include "misc_log_ex.h"
#include "serialization/keyvalue_serialization.h"
#include "storages/portable_storage_template_helper.h"
#include "string_tools.h"

#undef RAPIDLY_DEFAULT_LOG_CATEGORY
#define RAPIDLY_DEFAULT_LOG_CATEGORY "wallet.swap"

namespace swaps
{
  namespace
  {
    // Haveno's own least security deposit (0.1 Monero), and what a swap sets aside for Monero's transaction fees
    const uint64_t MIN_SECURITY_DEPOSIT = savings::MONERO_COIN / 10;
    const uint64_t FEE_ALLOWANCE = savings::MONERO_COIN / 100;
    // the most a maker's fee can be, as a part of the amount: only to size the deposit
    const double MAKER_FEE_ALLOWANCE = 0.01;
    // less than this is not worth a transaction to savings
    const uint64_t SWEEP_DUST = savings::MONERO_COIN / 1000;
    // Monero frees a payment after 10 blocks; a few more, and the swap wallet has read them too
    const int64_t DEPOSIT_ARRIVED_CONFIRMATIONS = 15;
    // the deposit is sent again if it got lost, but not without end
    const uint32_t MAX_DEPOSIT_SENDS = 3;
    // A swap pays and releases Monero on what the wallet's Rapd node says of payments. Another node than the user's own
    // could show a payment that was never made (and the Monero would go to whoever runs it) or hide one.
    const char NEEDS_TRUSTED_NODE[] = "swaps need a Rapd node that this wallet trusts, your own: one on this computer, or one named with --trusted-daemon (or \"set_daemon <host>:<port> trusted\"). Another node could show the wallet a payment that was never made";
    const char WAITS_FOR_TRUSTED_NODE[] = "waiting for a Rapd node that this wallet trusts: a swap takes a payment as made or received only on the word of your own node (--trusted-daemon, or \"set_daemon <host>:<port> trusted\")";

    struct stored_record
    {
      swap_record r;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE_N(r.number, "number")
        KV_SERIALIZE_N(r.dir, "dir")
        KV_SERIALIZE_N(r.maker, "maker")
        KV_SERIALIZE_N(r.state, "state")
        KV_SERIALIZE_N(r.created, "created")
        KV_SERIALIZE_N(r.updated, "updated")
        KV_SERIALIZE_N(r.offer_id, "offer_id")
        KV_SERIALIZE_N(r.payload_hash, "payload_hash")
        KV_SERIALIZE_N(r.challenge, "challenge")
        KV_SERIALIZE_N(r.price, "price")
        KV_SERIALIZE_N(r.market_price, "market_price")
        KV_SERIALIZE_N(r.deposit_ppm, "deposit_ppm")
        KV_SERIALIZE_N(r.no_deposit, "no_deposit")
        KV_SERIALIZE_N(r.private_offer, "private_offer")
        KV_SERIALIZE_N(r.xmr_amount, "xmr_amount")
        KV_SERIALIZE_N(r.min_xmr_amount, "min_xmr_amount")
        KV_SERIALIZE_N(r.rapd_limit, "rapd_limit")
        KV_SERIALIZE_N(r.funds_needed, "funds_needed")
        KV_SERIALIZE_N(r.fund_txid, "fund_txid")
        KV_SERIALIZE_N(r.fund_count, "fund_count")
        KV_SERIALIZE_N(r.payment_account_id, "payment_account_id")
        KV_SERIALIZE_N(r.receive_address, "receive_address")
        KV_SERIALIZE_N(r.receive_index, "receive_index")
        KV_SERIALIZE_N(r.trade_xmr, "trade_xmr")
        KV_SERIALIZE_N(r.rapd_amount, "rapd_amount")
        KV_SERIALIZE_N(r.pay_address, "pay_address")
        KV_SERIALIZE_N(r.pay_txid, "pay_txid")
        KV_SERIALIZE_N(r.pay_fee, "pay_fee")
        KV_SERIALIZE_N(r.pay_time, "pay_time")
        KV_SERIALIZE_N(r.sweep_txid, "sweep_txid")
        KV_SERIALIZE_N(r.note, "note")
        KV_SERIALIZE_N(r.disputed, "disputed")
      END_KV_SERIALIZE_MAP()
    };

    struct stored_swaps
    {
      uint32_t version = 0;   // 1 in a file that this code wrote: an empty or cut file has none and is refused
      uint32_t next_number = 1;
      std::vector<stored_record> swaps;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(version)
        KV_SERIALIZE(next_number)
        KV_SERIALIZE(swaps)
      END_KV_SERIALIZE_MAP()
    };

    uint64_t part_of(uint64_t amount, double pct)
    {
      return savings::part_of_amount(amount, pct);
    }

    uint64_t security_deposit(uint64_t amount, double pct)
    {
      if (!(pct > 0))
        return 0;
      return std::max(part_of(amount, pct), MIN_SECURITY_DEPOSIT);
    }

    uint64_t add_saturating(uint64_t a, uint64_t b)
    {
      return a > UINT64_MAX - b ? UINT64_MAX : a + b;
    }

    // the direction of the maker's offer that a swap in `dir` takes: to savings buys Monero, from a maker who sells
    const char *offer_direction_to_take(direction dir)
    {
      return dir == direction::to_savings ? "SELL" : "BUY";
    }
    const char *offer_direction_to_make(direction dir)
    {
      return dir == direction::to_savings ? "BUY" : "SELL";
    }

    step_result waiting(const std::string &status)
    {
      step_result r;
      r.status = status;
      return r;
    }
    step_result moved(const std::string &status)
    {
      step_result r;
      r.changed = true;
      r.status = status;
      return r;
    }

    std::string xmr(uint64_t piconero)
    {
      return savings::units_to_decimal(piconero, savings::MONERO_DECIMALS) + " XMR";
    }
  }

  const char *state_name(swap_state s)
  {
    switch (s)
    {
      case swap_state::funding: return "moving the deposit";
      case swap_state::offer_open: return "offer open";
      case swap_state::trade_started: return "trade started";
      case swap_state::paying: return "paying";
      case swap_state::paid: return "paid";
      case swap_state::payment_reported: return "waiting for the seller";
      case swap_state::awaiting_payment: return "waiting for the Rapd";
      case swap_state::receipt_confirmed: return "Rapd received";
      case swap_state::payout: return "Monero paid out";
      case swap_state::done: return "done";
      case swap_state::failed: return "failed";
      case swap_state::canceled: return "canceled";
      case swap_state::attention: return "needs you";
    }
    return "?";
  }

  bool is_final(swap_state s)
  {
    return s == swap_state::done || s == swap_state::failed || s == swap_state::canceled;
  }

  swap_engine::swap_engine(haveno_api &haveno, checking_api &checking, savings_api *savings, const swap_settings &settings,
      std::function<void(const std::string&)> save, std::function<uint64_t()> now)
    : m_haveno(haveno), m_checking(checking), m_savings(savings), m_settings(settings), m_save(std::move(save)), m_now(std::move(now)), m_next_number(1)
  {
    if (!m_now)
      m_now = []() { return static_cast<uint64_t>(time(nullptr)); };
  }

  bool swap_engine::load(const std::string &blob)
  {
    stored_swaps s;
    if (!epee::serialization::load_t_from_json(s, blob) || s.version != 1)
      return false;
    std::vector<swap_record> records;
    uint32_t next = std::max<uint32_t>(s.next_number, 1);
    for (const stored_record &sr : s.swaps)
    {
      if (sr.r.dir > 1 || sr.r.state > static_cast<uint8_t>(swap_state::attention))
        return false;
      records.push_back(sr.r);
      next = std::max(next, sr.r.number + 1);
    }
    m_records = std::move(records);
    m_next_number = next;
    return true;
  }

  std::string swap_engine::store() const
  {
    stored_swaps s;
    s.version = 1;
    s.next_number = m_next_number;
    for (const swap_record &r : m_records)
    {
      stored_record sr;
      sr.r = r;
      s.swaps.push_back(sr);
    }
    std::string blob;
    if (!epee::serialization::store_t_to_json(s, blob))
      throw swap_error("the swaps could not be written");
    return blob;
  }

  void swap_engine::save_all()
  {
    if (m_save)
      m_save(store());
  }

  void swap_engine::changed(swap_record &record, swap_state state)
  {
    record.state = static_cast<uint8_t>(state);
    record.updated = m_now();
    save_all();
  }

  swap_record *swap_engine::find(uint32_t number)
  {
    for (swap_record &r : m_records)
      if (r.number == number)
        return &r;
    return nullptr;
  }

  bool swap_engine::has_unfinished() const
  {
    for (const swap_record &r : m_records)
      if (!is_final(r.get_state()))
        return true;
    return false;
  }

  std::vector<offer_info> swap_engine::offers(direction dir)
  {
    std::vector<offer_info> all = m_haveno.get_offers(offer_direction_to_take(dir), RAPD_CURRENCY_CODE);
    std::vector<std::pair<uint64_t, offer_info>> priced;
    for (offer_info &o : all)
    {
      if (o.is_my_offer || o.counter_currency_code != RAPD_CURRENCY_CODE)
        continue;
      // the price as a number to sort by: Rapd for one Monero
      uint64_t p = 0;
      if (!savings::rapd_for_monero(savings::MONERO_COIN, o.price, 8, false, p) || p == 0)
        continue;
      priced.emplace_back(p, std::move(o));
    }
    // to savings the wallet buys Monero: the fewest Rapd for a Monero first. To checking: the most.
    std::stable_sort(priced.begin(), priced.end(), [dir](const std::pair<uint64_t, offer_info> &a, const std::pair<uint64_t, offer_info> &b)
    {
      return dir == direction::to_savings ? a.first < b.first : a.first > b.first;
    });
    std::vector<offer_info> r;
    for (auto &p : priced)
      r.push_back(std::move(p.second));
    return r;
  }

  uint64_t swap_engine::funds_to_take(direction dir, const offer_info &offer, uint64_t xmr_amount)
  {
    if (dir == direction::to_savings)
    {
      // an offer without a deposit of the buyer: its maker pays the fees too
      if (!(offer.buyer_security_deposit_pct > 0))
        return 0;
      uint64_t need = security_deposit(xmr_amount, offer.buyer_security_deposit_pct);
      need = add_saturating(need, part_of(xmr_amount, offer.taker_fee_pct));
      return add_saturating(need, FEE_ALLOWANCE);
    }
    uint64_t need = add_saturating(xmr_amount, security_deposit(xmr_amount, offer.seller_security_deposit_pct));
    need = add_saturating(need, part_of(xmr_amount, offer.taker_fee_pct));
    return add_saturating(need, FEE_ALLOWANCE);
  }

  uint64_t swap_engine::funds_to_make(const make_params &params)
  {
    uint64_t need = security_deposit(params.xmr_amount, params.deposit_pct);
    need = add_saturating(need, part_of(params.xmr_amount, MAKER_FEE_ALLOWANCE));
    need = add_saturating(need, FEE_ALLOWANCE);
    if (params.dir == direction::to_checking)
      need = add_saturating(need, params.xmr_amount);
    return need;
  }

  swap_record &swap_engine::take(const take_params &params)
  {
    if (!m_checking.node_is_trusted())
      throw swap_error(NEEDS_TRUSTED_NODE);
    if (!m_haveno.is_app_initialized())
      throw swap_error("the Haveno daemon has not finished starting: try again in a moment");
    const std::vector<offer_info> list = offers(params.dir);
    const offer_info *offer = nullptr;
    for (const offer_info &o : list)
      if (o.id == params.offer_id)
        offer = &o;
    if (!offer)
      throw swap_error("there is no such offer to take: " + params.offer_id);
    const uint64_t amount = params.xmr_amount == 0 ? offer->amount : params.xmr_amount;
    if (amount > offer->amount || amount < offer->min_amount)
      throw swap_error("the offer is for " + xmr(offer->min_amount) + " to " + xmr(offer->amount));
    if (offer->is_private_offer && params.challenge.empty())
      throw swap_error("the offer is private: it needs its passphrase");
    if (offer->payload_hash.empty())
      throw swap_error("the Haveno daemon did not say which version of the offer this is");

    swap_record r;
    r.dir = static_cast<uint8_t>(params.dir);
    r.maker = false;
    r.created = r.updated = m_now();
    r.offer_id = offer->id;
    r.payload_hash = offer->payload_hash;
    r.challenge = params.challenge;
    r.price = offer->price;
    r.market_price = offer->use_market_based_price;
    r.xmr_amount = amount;
    r.min_xmr_amount = amount;
    // what the trade may cost, or must bring, at the price that was shown
    uint64_t rapd = 0;
    const unsigned int decimals = m_checking.decimals();
    if (!savings::rapd_for_monero(amount, offer->price, decimals, params.dir == direction::to_savings, rapd) || rapd == 0)
      throw swap_error("the offer's price is not understood: " + offer->price);
    if (!price_bound(r, amount, r.rapd_limit))
      throw swap_error("the offer's price is not understood: " + offer->price);
    if (params.dir == direction::to_savings)
    {
      const uint64_t spendable = m_checking.spendable();
      if (spendable < rapd)
        throw swap_error("the checking account has " + savings::units_to_decimal(spendable, decimals) + " Rapd to spend, the swap costs " + savings::units_to_decimal(rapd, decimals));
    }
    r.rapd_amount = rapd;
    r.funds_needed = funds_to_take(params.dir, *offer, amount);
    r.state = static_cast<uint8_t>(swap_state::funding);
    r.number = m_next_number++;
    m_records.push_back(r);
    save_all();
    return m_records.back();
  }

  swap_record &swap_engine::make(const make_params &params)
  {
    if (!m_checking.node_is_trusted())
      throw swap_error(NEEDS_TRUSTED_NODE);
    if (!m_haveno.is_app_initialized())
      throw swap_error("the Haveno daemon has not finished starting: try again in a moment");
    if (params.xmr_amount == 0)
      throw swap_error("an offer needs an amount");
    if (params.min_xmr_amount > params.xmr_amount)
      throw swap_error("the least amount is more than the amount");
    if (params.no_deposit && params.dir != direction::to_checking)
      throw swap_error("only an offer that sells Monero can let its taker trade without a deposit");
    // An offer at "the market's price" would pay whatever the Haveno network's price servers say when it is taken:
    // the wallet pays by itself, so it only makes offers whose price it knows.
    if (params.price.empty())
      throw swap_error("an offer needs a price");
    const unsigned int decimals = m_checking.decimals();
    swap_record r;
    r.dir = static_cast<uint8_t>(params.dir);
    r.maker = true;
    r.created = r.updated = m_now();
    r.price = params.price;
    r.market_price = false;
    if (!(params.deposit_pct >= 0) || params.deposit_pct > 1)
      throw swap_error("the deposit is a part of the amount: between 0 and 1");
    r.deposit_ppm = static_cast<uint32_t>(std::llround(params.deposit_pct * 1e6));
    r.no_deposit = params.no_deposit;
    // Haveno lets a buyer trade without a deposit only in an offer that is not listed openly
    r.private_offer = params.private_offer || params.no_deposit;
    r.xmr_amount = params.xmr_amount;
    r.min_xmr_amount = params.min_xmr_amount == 0 ? params.xmr_amount : params.min_xmr_amount;
    uint64_t rapd = 0;
    if (!savings::rapd_for_monero(params.xmr_amount, params.price, decimals, params.dir == direction::to_savings, rapd) || rapd == 0)
      throw swap_error("the price is not understood: " + params.price);
    r.rapd_amount = rapd;
    // for the whole amount; a trade that takes a part of it is checked for its part (price_bound)
    if (!price_bound(r, params.xmr_amount, r.rapd_limit))
      throw swap_error("the price is not understood: " + params.price);
    if (params.dir == direction::to_savings)
    {
      const uint64_t spendable = m_checking.spendable();
      if (spendable < rapd)
        throw swap_error("the checking account has " + savings::units_to_decimal(spendable, decimals) + " Rapd to spend, the offer needs " + savings::units_to_decimal(rapd, decimals));
    }
    r.funds_needed = funds_to_make(params);
    r.state = static_cast<uint8_t>(swap_state::funding);
    r.number = m_next_number++;
    m_records.push_back(r);
    save_all();
    return m_records.back();
  }

  step_result swap_engine::step(swap_record &record)
  {
    step_result result;
    try
    {
      // A daemon that is starting, or whose account is not open, shows no offers and no trades (the real one answers
      // some of these calls with empty lists, not with errors): nothing may be concluded from what it does not show.
      const swap_state s = record.get_state();
      if (is_final(s) || s == swap_state::attention || m_haveno.is_app_initialized())
        return step_inner(record);
      result = waiting("the Haveno daemon is not ready: it is starting, or its account is not open");
    }
    catch (const std::exception &e)
    {
      result = waiting(std::string("not now: ") + e.what());
    }
    result.error = true;
    return result;
  }

  step_result swap_engine::step_inner(swap_record &record)
  {
    switch (record.get_state())
    {
      case swap_state::funding: return step_funding(record);
      case swap_state::offer_open: return step_offer_open(record);
      case swap_state::trade_started:
      case swap_state::paying:
      case swap_state::paid:
      case swap_state::payment_reported:
      case swap_state::awaiting_payment:
      case swap_state::receipt_confirmed:
      case swap_state::payout:
        return step_trade(record);
      case swap_state::done: return waiting("done");
      case swap_state::failed: return waiting("failed: " + record.note);
      case swap_state::canceled: return waiting("canceled" + (record.note.empty() ? std::string() : ": " + record.note));
      case swap_state::attention: return record.disputed ? step_dispute(record) : waiting("needs you: " + record.note);
    }
    return waiting("?");
  }

  // What a trade in a dispute is to the user: the arbitrator decides, and when they have, what the trade paid out.
  std::string swap_engine::dispute_note(const swap_record &record, const trade_info &trade) const
  {
    // DISPUTE_CLOSED is what a trader's Haveno says when the arbitrator has decided
    static const std::string closed = "_CLOSED";
    const std::string &state = trade.dispute_state;
    if (state.size() < closed.size() || state.compare(state.size() - closed.size(), closed.size(), closed) != 0)
      return "the trade is in dispute (" + state + "): the arbitrator decides, open Haveno to talk to them";
    if (!trade.is_payout_published)
      return "the dispute is decided, and the trade has not paid out yet: open Haveno to see it";
    const uint64_t paid_out = record.get_direction() == direction::to_savings ? trade.buyer_payout_amount : trade.seller_payout_amount;
    return "the dispute is decided: the trade paid out " + xmr(paid_out) + " to this wallet" + (trade.is_payout_unlocked ? "" : " (free after 10 Monero blocks)")
        + ". \"swap sweep\" moves what is free in the swap wallet to savings, \"swap abandon " + std::to_string(record.number) + "\" sets this swap aside";
  }

  // A swap that stopped for a dispute stays the user's to end. The wallet only says how the dispute stands now.
  step_result swap_engine::step_dispute(swap_record &record)
  {
    trade_info trade;
    if (m_haveno.is_app_initialized() && m_haveno.get_trade(record.offer_id, trade) && !trade.dispute_state.empty() && trade.dispute_state != "NO_DISPUTE")
    {
      const std::string note = dispute_note(record, trade);
      if (note != record.note)
      {
        record.note = note;
        save_all();
      }
    }
    return waiting("needs you: " + record.note);
  }

  std::string swap_engine::make_payment_account(swap_record &record)
  {
    if (!record.payment_account_id.empty())
      return record.payment_account_id;
    // An address of its own for every swap: what comes in there is this trade's payment and nothing else.
    // It is saved before the account is made, so that a wallet that stops here does not make a second one.
    if (record.receive_address.empty())
    {
      record.receive_address = m_checking.new_receive_address("swap " + std::to_string(record.number), record.receive_index);
      record.updated = m_now();
      save_all();
    }
    // an account of that address may be there from a step that did not end
    for (const payment_account &a : m_haveno.get_payment_accounts())
      if (a.address == record.receive_address && a.currency_code == RAPD_CURRENCY_CODE)
      {
        record.payment_account_id = a.id;
        break;
      }
    if (record.payment_account_id.empty())
    {
      std::string tag(4, '\0');
      crypto::rand(tag.size(), reinterpret_cast<uint8_t*>(&tag[0]));
      const std::string name = "Rapidly wallet swap " + std::to_string(record.number) + " " + epee::string_tools::buff_to_hex_nodelimer(tag);
      record.payment_account_id = m_haveno.create_crypto_account(name, RAPD_CURRENCY_CODE, record.receive_address).id;
      if (record.payment_account_id.empty())
        throw swap_error("the Haveno daemon made a payment account without an id");
    }
    record.updated = m_now();
    save_all();
    return record.payment_account_id;
  }

  // What the Monero of a trade may cost at most (to savings) or must bring at least (to checking), in Rapd, at
  // the price that the swap was started with. False if the swap has no price to go by.
  bool swap_engine::price_bound(const swap_record &record, uint64_t trade_xmr, uint64_t &bound)
  {
    const bool buying = record.get_direction() == direction::to_savings;
    uint64_t at_price = 0;
    if (record.price.empty() || !savings::rapd_for_monero(trade_xmr, record.price, m_checking.decimals(), buying, at_price) || at_price == 0)
      return false;
    if (record.maker)
    {
      // the wallet's own offer: its price holds, but for the last digit, which Haveno rounds its own way
      bound = buying ? add_saturating(at_price, 1) : at_price - 1;
      return true;
    }
    // an offer that was taken: its price may follow the market between the showing and the trade, by this much
    const uint64_t slack = part_of(at_price, m_settings.price_tolerance);
    bound = buying ? add_saturating(at_price, slack) : (slack >= at_price ? 0 : at_price - slack);
    return true;
  }

  // What the swaps that wait for their deposit need of the swap wallet, but for `record`.
  uint64_t swap_engine::reserved_for_others(const swap_record *record) const
  {
    uint64_t sum = 0;
    for (const swap_record &r : m_records)
      if (&r != record && r.get_state() == swap_state::funding)
        sum = add_saturating(sum, r.funds_needed);
    return sum;
  }

  // An offer or a trade of the swap's payment account, left by a step whose end the wallet did not see.
  bool swap_engine::recover_made_offer(swap_record &record, step_result &result)
  {
    if (record.payment_account_id.empty())
      return false;
    for (const offer_info &o : m_haveno.get_my_offers(offer_direction_to_make(record.get_direction()), RAPD_CURRENCY_CODE))
      if (o.payment_account_id == record.payment_account_id)
      {
        record.offer_id = o.id;
        if (!o.challenge.empty())
          record.challenge = o.challenge;
        changed(record, swap_state::offer_open);
        result = moved("the offer is open" + (record.challenge.empty() ? std::string() : " (private: its passphrase is " + record.challenge + ")"));
        return true;
      }
    for (const trade_info &t : m_haveno.get_open_trades())
      if (t.offer.payment_account_id == record.payment_account_id && t.offer.is_my_offer)
      {
        record.offer_id = t.trade_id;
        changed(record, swap_state::trade_started);
        result = moved("the offer was taken: the trade has started");
        return true;
      }
    return false;
  }

  // The payment account of a swap that ends without a trade is of no use to Haveno. Only where no offer and no
  // trade can hold it: Haveno deletes without looking.
  void swap_engine::drop_payment_account(swap_record &record)
  {
    if (record.payment_account_id.empty())
      return;
    try
    {
      m_haveno.delete_payment_account(record.payment_account_id);
    }
    catch (const std::exception &e)
    {
      MWARNING("the payment account " << record.payment_account_id << " stays in Haveno: " << e.what());
    }
  }

  step_result swap_engine::step_funding(swap_record &record)
  {
    // A step whose end the wallet did not see may have done its work all the same: then the trade or the offer
    // is there, and nothing more must be sent.
    if (!record.maker)
    {
      trade_info trade;
      if (m_haveno.get_trade(record.offer_id, trade))
      {
        changed(record, swap_state::trade_started);
        return moved("the offer is taken: the trade has started");
      }
    }
    else
    {
      step_result recovered;
      if (recover_made_offer(record, recovered))
        return recovered;
    }

    // The payment account first, before anything moves: a Haveno network that does not trade Rapd refuses it.
    if (record.payment_account_id.empty())
    {
      try
      {
        make_payment_account(record);
      }
      catch (const swap_error &e)
      {
        if (e.no_connection || record.fund_count != 0)
          throw;
        record.note = std::string("the Haveno daemon did not take a Rapd payment account (does its network trade RAPD?): ") + e.what();
        changed(record, swap_state::failed);
        return moved(record.note);
      }
    }

    const xmr_balances bal = m_haveno.get_balances();
    if (bal.available >= record.funds_needed)
      return record.maker ? begin_make(record) : begin_take(record);
    // what is on its way already counts
    const uint64_t have = add_saturating(bal.available, bal.pending);
    const std::string progress = xmr(bal.available) + " of " + xmr(record.funds_needed) + " are free";
    if (have >= record.funds_needed)
      return waiting("waiting for the deposit to be free in the swap wallet (" + progress + "; a payment is free after 10 Monero blocks, about 20 minutes)");
    if (!m_savings)
    {
      record.note = "the swap wallet needs " + xmr(record.funds_needed) + " that is free, it has " + xmr(bal.available) + ", and the savings account is not open";
      drop_payment_account(record);
      changed(record, swap_state::failed);
      return moved(record.note);
    }

    if (!record.fund_txid.empty())
    {
      // the deposit was sent, or was about to be, and the swap wallet does not show it
      const int64_t confirmations = m_savings->sent_confirmations(record.fund_txid);
      if (confirmations >= 0 && confirmations < DEPOSIT_ARRIVED_CONFIRMATIONS)
        return waiting("the deposit is on its way from savings to the swap wallet (" + std::to_string(confirmations) + " Monero blocks deep, free after 10)");
      if (confirmations < 0 && m_now() < record.updated + m_settings.deposit_unknown_seconds)
        return waiting("looking for the deposit's transaction " + record.fund_txid + " on the Monero network");
      // Not sent after all, or it came and went into another swap. Savings and the swap wallet are both the
      // user's own, so sending again loses nothing; but not without end.
      if (record.fund_count >= MAX_DEPOSIT_SENDS)
      {
        record.note = "the deposit was sent from savings " + std::to_string(record.fund_count) + " times and the swap wallet still has too little ("
            + progress + "): look at the Haveno daemon and its Monero node";
        changed(record, swap_state::attention);
        return moved(record.note);
      }
      record.fund_txid.clear();
      record.updated = m_now();
      save_all();
    }

    const uint64_t shortfall = record.funds_needed - have;
    const uint64_t unlocked = m_savings->unlocked_balance();
    if (unlocked <= shortfall)
    {
      // a deposit that is on its way from an earlier swap's change may still come: only a first try fails here
      if (record.fund_count != 0)
        return waiting("the swap needs " + xmr(shortfall) + " more from savings, which has " + xmr(unlocked) + " to spend right now");
      record.note = "the swap needs " + xmr(shortfall) + " from savings as its deposit, and savings has " + xmr(unlocked) + " to spend"
          + (record.get_direction() == direction::to_savings && !record.maker ? " (an offer without a deposit needs none)" : "");
      drop_payment_account(record);
      changed(record, swap_state::failed);
      return moved(record.note);
    }
    const std::string address = m_haveno.new_subaddress();
    uint64_t fee = 0;
    const std::string txid = m_savings->prepare_send(address, shortfall, fee);
    // on disk before it is sent: a wallet that stops here looks for this transaction before it sends another
    record.fund_txid = txid;
    record.fund_count += 1;
    record.updated = m_now();
    save_all();
    try
    {
      m_savings->send_prepared(txid);
    }
    catch (const send_refused &e)
    {
      // it counts as not sent: there is nothing to look for, and the next step makes the transaction anew
      record.fund_txid.clear();
      record.fund_count -= 1;
      record.updated = m_now();
      save_all();
      return waiting(std::string("the deposit could not be sent from savings (") + e.what() + "): the Monero node may not be ready. Trying again");
    }
    return moved(xmr(shortfall) + " sent from savings to the swap wallet as the deposit (Monero transaction " + txid + ")");
  }

  step_result swap_engine::begin_take(swap_record &record)
  {
    const direction dir = record.get_direction();
    // the offer as it is now: it must still be the one that was shown
    const std::vector<offer_info> list = offers(dir);
    const offer_info *offer = nullptr;
    for (const offer_info &o : list)
      if (o.id == record.offer_id)
        offer = &o;
    if (!offer || offer->payload_hash != record.payload_hash)
    {
      record.note = offer ? "the offer was changed by its maker" : "the offer is gone";
      drop_payment_account(record);
      changed(record, swap_state::failed);
      return moved(record.note);
    }
    const std::string account = make_payment_account(record);
    trade_info trade;
    try
    {
      trade = m_haveno.take_offer(record.offer_id, record.payload_hash, account, record.xmr_amount, record.challenge);
    }
    catch (const swap_error &e)
    {
      if (e.no_connection)
        throw;
      // Haveno may have started the trade all the same
      trade_info existing;
      if (!m_haveno.get_trade(record.offer_id, existing))
      {
        record.note = std::string("the offer could not be taken: ") + e.what();
        drop_payment_account(record);
        changed(record, swap_state::failed);
        return moved(record.note);
      }
    }
    changed(record, swap_state::trade_started);
    return moved("the offer is taken: the trade has started");
  }

  step_result swap_engine::begin_make(swap_record &record)
  {
    const std::string account = make_payment_account(record);
    post_offer_params p;
    p.direction = offer_direction_to_make(record.get_direction());
    p.price = record.price;
    p.use_market_based_price = false;
    p.market_price_margin_pct = 0;
    p.amount = record.xmr_amount;
    p.min_amount = record.min_xmr_amount;
    p.security_deposit_pct = static_cast<double>(record.deposit_ppm) / 1e6;
    p.payment_account_id = account;
    p.is_private_offer = record.private_offer;
    p.buyer_as_taker_without_deposit = record.no_deposit;
    p.extra_info = "";
    offer_info offer;
    try
    {
      offer = m_haveno.post_offer(p, RAPD_CURRENCY_CODE);
    }
    catch (const swap_error &e)
    {
      if (e.no_connection)
        throw;
      // Haveno may have listed it all the same
      step_result recovered;
      if (recover_made_offer(record, recovered))
        return recovered;
      record.note = std::string("the offer could not be made: ") + e.what();
      drop_payment_account(record);
      changed(record, swap_state::failed);
      return moved(record.note);
    }
    record.offer_id = offer.id;
    record.challenge = offer.challenge;
    changed(record, swap_state::offer_open);
    return moved("the offer is open" + (offer.challenge.empty() ? std::string() : " (private: its passphrase is " + offer.challenge + ")"));
  }

  step_result swap_engine::step_offer_open(swap_record &record)
  {
    trade_info trade;
    if (m_haveno.get_trade(record.offer_id, trade))
    {
      changed(record, swap_state::trade_started);
      return moved("the offer was taken: the trade has started");
    }
    for (const offer_info &o : m_haveno.get_my_offers(offer_direction_to_make(record.get_direction()), RAPD_CURRENCY_CODE))
      if (o.id == record.offer_id)
        return waiting("the offer is open: nobody took it yet");
    for (const trade_info &t : m_haveno.get_failed_trades())
      if (t.trade_id == record.offer_id)
      {
        record.note = "the trade of the offer failed in Haveno";
        changed(record, swap_state::failed);
        return moved(record.note);
      }
    record.note = "the offer is gone";
    changed(record, swap_state::canceled);
    return moved(record.note);
  }

  bool swap_engine::load_trade(swap_record &record, trade_info &trade, step_result &result)
  {
    if (m_haveno.get_trade(record.offer_id, trade))
      return true;
    const swap_state s = record.get_state();
    const bool nothing_paid = s == swap_state::trade_started || s == swap_state::awaiting_payment;
    for (const trade_info &t : m_haveno.get_failed_trades())
      if (t.trade_id == record.offer_id)
      {
        if (nothing_paid)
        {
          record.note = "the trade failed in Haveno before anything was paid";
          changed(record, swap_state::failed);
        }
        else
        {
          record.note = "the trade failed in Haveno after this wallet had paid or confirmed: open Haveno to see it";
          changed(record, swap_state::attention);
        }
        result = moved(record.note);
        return false;
      }
    result = waiting("the Haveno daemon does not know the trade " + record.offer_id + " (is it the daemon that the swap was started with?)");
    return false;
  }

  step_result swap_engine::step_trade(swap_record &record)
  {
    trade_info trade;
    step_result result;
    if (!load_trade(record, trade, result))
      return result;
    const direction dir = record.get_direction();
    const swap_state state = record.get_state();
    const unsigned int decimals = m_checking.decimals();

    // the trade must be what this swap is
    if (trade.offer.counter_currency_code != RAPD_CURRENCY_CODE)
    {
      record.note = "the trade is not for Rapd but for " + trade.offer.counter_currency_code;
      changed(record, swap_state::attention);
      return moved(record.note);
    }
    if (trade.has_contract && (trade.is_buyer_maker == record.maker) != (dir == direction::to_savings))
    {
      record.note = "the trade has this wallet on the other side than the swap";
      changed(record, swap_state::attention);
      return moved(record.note);
    }
    // its Rapd address on this wallet's side must be the one that this swap made: the wallet looks for the payment
    // there, and a trade that somebody started by hand in Haveno is not this swap's to pay
    const std::string &own_address = record.maker ? trade.maker_payment_address : trade.taker_payment_address;
    if (trade.has_contract && !own_address.empty() && own_address != record.receive_address)
    {
      record.note = "the trade " + record.offer_id + " was not started by this swap (it uses another payment account)";
      changed(record, swap_state::attention);
      return moved(record.note);
    }
    if (trade.dispute_state != "NO_DISPUTE" && !trade.dispute_state.empty())
    {
      record.disputed = true;
      record.note = dispute_note(record, trade);
      changed(record, swap_state::attention);
      return moved(record.note);
    }
    if (trade.is_canceled && (state == swap_state::trade_started || state == swap_state::awaiting_payment))
    {
      record.note = "the trade was canceled by both sides";
      changed(record, swap_state::canceled);
      return moved(record.note);
    }
    // a taker trades the amount it asked for, a maker any amount that its offer allowed
    if (trade.amount == 0 || trade.amount > record.xmr_amount || trade.amount < record.min_xmr_amount)
    {
      record.note = "the trade is for " + xmr(trade.amount) + ", the swap for " + (record.min_xmr_amount == record.xmr_amount ? xmr(record.xmr_amount) : xmr(record.min_xmr_amount) + " to " + xmr(record.xmr_amount));
      changed(record, swap_state::attention);
      return moved(record.note);
    }
    if (record.trade_xmr != trade.amount)
    {
      record.trade_xmr = trade.amount;
      record.updated = m_now();
      save_all();
    }

    if (state == swap_state::trade_started)
    {
      if (!trade.is_deposits_unlocked)
        return waiting(std::string("waiting for the Monero deposits of the trade (")
            + (trade.is_deposits_published ? "sent, free after 10 Monero blocks, about 20 minutes" : "not sent yet") + ")");
      if (dir == direction::to_savings)
        return pay(record, trade);
      // to checking: what must come in. The trade's Rapd can have more decimals than Rapd has: the buyer may round.
      uint64_t expected = 0;
      if (!savings::decimal_to_units(trade.volume, decimals, false, expected) || expected == 0)
      {
        record.note = "the trade's amount of Rapd is not understood: " + trade.volume;
        changed(record, swap_state::attention);
        return moved(record.note);
      }
      uint64_t least = 0;
      if (!price_bound(record, trade.amount, least) || expected < least)
      {
        record.note = "the trade brings " + savings::units_to_decimal(expected, decimals) + " Rapd for " + xmr(trade.amount) + ", less than the price that the swap was started with ("
            + record.price + " Rapd per XMR): the Monero is not released by this wallet";
        changed(record, swap_state::attention);
        return moved(record.note);
      }
      record.rapd_limit = least;
      record.rapd_amount = expected;
      changed(record, swap_state::awaiting_payment);
      return moved("the deposits are ready: waiting for " + savings::units_to_decimal(expected, decimals) + " Rapd at " + record.receive_address);
    }

    if (state == swap_state::paying)
    {
      // the wallet stopped between making the payment and knowing that it was sent
      if (!m_checking.node_is_trusted())
        return waiting(WAITS_FOR_TRUSTED_NODE);
      const rapd_payment_state ps = m_checking.payment_state(record.pay_txid);
      if (ps != rapd_payment_state::unknown)
      {
        changed(record, swap_state::paid);
        return moved("the payment " + record.pay_txid + " is on the network");
      }
      if (m_now() < record.pay_time + m_settings.payment_unknown_seconds)
        return waiting("looking for the payment " + record.pay_txid + " on the network");
      record.note = "the payment " + record.pay_txid + " was made but is not on the network: if it does not show up, let the swap pay again";
      changed(record, swap_state::attention);
      return moved(record.note);
    }

    if (state == swap_state::paid)
    {
      if (!trade.is_payment_sent)
        m_haveno.confirm_payment_sent(record.offer_id);
      changed(record, swap_state::payment_reported);
      return moved("the seller was told that the Rapd is paid");
    }

    if (state == swap_state::payment_reported || state == swap_state::receipt_confirmed)
    {
      if (trade.is_payout_published)
      {
        changed(record, swap_state::payout);
        return moved("the Monero of the trade was paid out");
      }
      if (state == swap_state::payment_reported)
        return waiting(trade.period_state == "TRADE_PERIOD_OVER"
            ? "the seller has not confirmed the Rapd in the trade's time: you can open a dispute"
            : "waiting for the seller to confirm the Rapd");
      return waiting("waiting for the payout of the trade");
    }

    if (state == swap_state::awaiting_payment)
    {
      // the Monero is released on the node's word that the Rapd came
      if (!m_checking.node_is_trusted())
        return waiting(WAITS_FOR_TRUSTED_NODE);
      const rapd_received got = m_checking.received_at(record.receive_index);
      if (got.settled >= record.rapd_amount)
      {
        if (!trade.is_payment_sent)
          return waiting("the Rapd came in: waiting for the buyer's program to report the payment");
        m_haveno.confirm_payment_received(record.offer_id);
        changed(record, swap_state::receipt_confirmed);
        return moved("the Rapd came in (" + savings::units_to_decimal(got.settled, decimals) + "): the buyer's Monero is released");
      }
      std::string s = "waiting for the Rapd: " + savings::units_to_decimal(got.settled, decimals) + " of " + savings::units_to_decimal(record.rapd_amount, decimals) + " came in";
      if (got.unsettled != 0)
        s += ", " + savings::units_to_decimal(got.unsettled, decimals) + " more is not settled yet";
      if (trade.period_state == "TRADE_PERIOD_OVER")
        s += " (the trade's time is over: you can open a dispute)";
      return waiting(s);
    }

    if (state == swap_state::payout)
    {
      // What the payout gave this wallet: the buyer its deposit and the Monero it bought, the seller its deposit,
      // each less its share of the payout's Monero fee. A buyer without a deposit so gets a little less than it bought.
      const uint64_t paid_out = dir == direction::to_savings ? trade.buyer_payout_amount : trade.seller_payout_amount;
      if (dir == direction::to_savings && paid_out != 0 && paid_out + trade.buyer_payout_tx_fee < trade.amount)
      {
        record.note = "the trade paid out " + xmr(paid_out) + " to this wallet, less than the " + xmr(trade.amount) + " that it bought: open Haveno to see how the trade ended";
        changed(record, swap_state::attention);
        return moved(record.note);
      }
      if (!trade.is_payout_unlocked)
        return waiting("the Monero was paid out: it is free after 10 Monero blocks, about 20 minutes");
      // The swap wallet reads the chain in its own time: it can show the payout a little later than the trade does,
      // and what is moved to savings before that is only what else was free there. Not for ever, though.
      if (m_savings && m_now() < record.updated + m_settings.payout_shown_seconds)
      {
        const bool shown = !trade.payout_tx_id.empty() ? m_haveno.has_free_payment(trade.payout_tx_id)
            : paid_out == 0 || m_haveno.get_balances().available >= paid_out;
        if (!shown)
          return waiting("the Monero was paid out: waiting for the swap wallet to show it as free");
      }
      if (!trade.is_completed)
      {
        try { m_haveno.complete_trade(record.offer_id); }
        catch (const swap_error &e) { if (e.no_connection) throw; MWARNING("complete_trade: " << e.what()); }
      }
      std::string swept;
      try
      {
        const std::vector<std::string> txids = sweep_to_savings();
        if (!txids.empty())
        {
          record.sweep_txid = txids.front();
          swept = ", and moved to savings";
        }
      }
      catch (const std::exception &e)
      {
        record.note = std::string("the Monero is in the swap wallet; it could not be moved to savings yet: ") + e.what();
      }
      if (swept.empty() && record.note.empty() && m_savings && m_settings.keep_in_swap_wallet == 0)
        record.note = "its Monero is in the swap wallet: \"swap sweep\" moves what is free there to savings";
      changed(record, swap_state::done);
      return moved("the swap is done" + (!swept.empty() ? swept : record.note.empty() ? std::string() : ": " + record.note));
    }
    return waiting("?");
  }

  step_result swap_engine::pay(swap_record &record, const trade_info &trade)
  {
    const unsigned int decimals = m_checking.decimals();
    if (!trade.has_valid_deposit_amounts)
      return waiting("the trade's deposits are not as agreed yet: not paying");
    if (trade.is_cancel_signed || trade.is_canceled)
    {
      record.note = "the trade is being canceled: nothing was paid";
      changed(record, swap_state::canceled);
      return moved(record.note);
    }
    if (trade.is_payment_sent)
    {
      // Haveno says paid, and this wallet did not pay: somebody did it by hand
      record.note = "Haveno says that the Rapd of this trade is paid, but this wallet did not pay it";
      changed(record, swap_state::attention);
      return moved(record.note);
    }
    if (!trade.has_contract)
      return waiting("the trade has no contract yet");
    const std::string &address = record.maker ? trade.taker_payment_address : trade.maker_payment_address;
    // the seller's program hands the address over when it sees the deposits: it can come a moment later
    if (address.empty())
      return waiting("waiting for the seller's Rapd address");
    if (!m_checking.is_valid_address(address))
    {
      record.note = "the seller's Rapd address is not a valid address: " + address;
      changed(record, swap_state::attention);
      return moved(record.note);
    }
    if (m_checking.is_own_address(address))
    {
      record.note = "the seller's Rapd address is an address of this wallet";
      changed(record, swap_state::attention);
      return moved(record.note);
    }
    // Rapd cannot pay more decimals than it has: the wallet pays the next unit up, never less than agreed
    uint64_t amount = 0;
    if (!savings::decimal_to_units(trade.volume, decimals, true, amount) || amount == 0)
    {
      record.note = "the trade's amount of Rapd is not understood: " + trade.volume;
      changed(record, swap_state::attention);
      return moved(record.note);
    }
    uint64_t most = 0;
    if (!price_bound(record, trade.amount, most) || amount > most)
    {
      record.note = "the trade costs " + savings::units_to_decimal(amount, decimals) + " Rapd for " + xmr(trade.amount) + ", more than the price that the swap was started with ("
          + record.price + " Rapd per XMR): nothing was paid";
      changed(record, swap_state::attention);
      return moved(record.note);
    }
    record.rapd_limit = most;
    // the payment is told to Haveno as made on the node's word that it took it
    if (!m_checking.node_is_trusted())
      return waiting(WAITS_FOR_TRUSTED_NODE);
    const uint64_t spendable = m_checking.spendable();
    if (spendable < amount)
      return waiting("the checking account has " + savings::units_to_decimal(spendable, decimals) + " Rapd to spend, the trade costs " + savings::units_to_decimal(amount, decimals) + ": waiting for more");

    uint64_t fee = 0;
    const std::string txid = m_checking.prepare_payment(address, amount, fee);
    record.rapd_amount = amount;
    record.pay_address = address;
    record.pay_txid = txid;
    record.pay_fee = fee;
    record.pay_time = m_now();
    changed(record, swap_state::paying);        // on disk before anything is sent
    m_checking.send_prepared_payment(txid);
    changed(record, swap_state::paid);
    return moved(savings::units_to_decimal(amount, decimals) + " Rapd paid to the seller (transaction " + txid + ")");
  }

  void swap_engine::cancel(swap_record &record)
  {
    const swap_state s = record.get_state();
    if (s == swap_state::funding || s == swap_state::offer_open)
    {
      // as in step(): a daemon that is not ready shows neither the offer nor a trade of it
      if (!m_haveno.is_app_initialized())
        throw swap_error("the Haveno daemon is not ready (it is starting, or its account is not open): try again in a moment");
      // what a step may have left behind whose end the wallet did not see
      if (s == swap_state::funding && record.maker)
      {
        step_result recovered;
        if (recover_made_offer(record, recovered) && record.get_state() != swap_state::offer_open)
          throw swap_error("the offer was taken: the trade has started");
      }
      if (!record.offer_id.empty())
      {
        trade_info trade;
        if (m_haveno.get_trade(record.offer_id, trade))
        {
          changed(record, swap_state::trade_started);
          throw swap_error(record.maker ? "the offer was taken: the trade has started" : "the offer is taken: the trade has started");
        }
      }
      if (record.get_state() == swap_state::offer_open)
      {
        m_haveno.cancel_offer(record.offer_id);
        record.note = "the offer was taken back";
      }
      else
        record.note = "given up before it traded";
      drop_payment_account(record);
      changed(record, swap_state::canceled);
      return;
    }
    if (is_final(s))
      throw swap_error("the swap has ended");
    if (s == swap_state::attention)
    {
      record.note = "closed by hand: " + record.note;
      changed(record, swap_state::canceled);
      return;
    }
    throw swap_error("a trade that has started cannot be given up from here: both sides have to agree in Haveno");
  }

  void swap_engine::abandon(swap_record &record)
  {
    const swap_state s = record.get_state();
    if (is_final(s))
      throw swap_error("the swap has ended");
    if (s == swap_state::funding || s == swap_state::offer_open)
      throw swap_error("this swap has not traded yet: cancel it");
    record.note = std::string("set aside by hand while it was: ") + state_name(s) + (record.note.empty() ? std::string() : " (" + record.note + ")");
    changed(record, swap_state::canceled);
  }

  void swap_engine::forget_payment(swap_record &record)
  {
    if (record.get_state() != swap_state::attention || record.pay_txid.empty() || record.get_direction() != direction::to_savings)
      throw swap_error("this swap has no payment that is missing");
    // another node could hide the payment that was made, and the wallet would pay twice
    if (!m_checking.node_is_trusted())
      throw swap_error(NEEDS_TRUSTED_NODE);
    if (m_checking.payment_state(record.pay_txid) != rapd_payment_state::unknown)
    {
      changed(record, swap_state::paid);
      return;
    }
    record.note = "the payment " + record.pay_txid + " never reached the network: paying again";
    record.pay_txid.clear();
    changed(record, swap_state::trade_started);
  }

  std::vector<std::string> swap_engine::sweep_to_savings()
  {
    std::vector<std::string> txids;
    if (!m_savings)
      return txids;
    const xmr_balances bal = m_haveno.get_balances();
    // what stays: the part that the settings keep, and the deposits of swaps that have not begun
    const uint64_t keep = add_saturating(m_settings.keep_in_swap_wallet, reserved_for_others(nullptr));
    if (bal.available <= keep)
      return txids;
    const std::string address = m_savings->address();
    if (keep == 0)
    {
      // Nothing has to stay: Haveno's own sweep, which takes every free output that is worth its fee. What an offer
      // or a trade holds is not free (Haveno keeps those outputs frozen), nor is what is still on its way. (A payment
      // of nearly all that is free, as below, is one that Monero's wallet can fail to make from several outputs.)
      if (bal.available > SWEEP_DUST)
        txids = m_haveno.sweep_xmr(address);
      return txids;
    }
    // something stays: send only the part that is free and not kept
    const uint64_t spare = bal.available - keep;
    if (spare > FEE_ALLOWANCE + SWEEP_DUST)
      txids.push_back(m_haveno.send_xmr(address, spare - FEE_ALLOWANCE));
    return txids;
  }
}
