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

#include "haveno_client.h"

#include <boost/algorithm/string.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/lexical_cast.hpp>

#ifdef HAVE_HAVENO_SWAP
#include <chrono>
#include <grpcpp/grpcpp.h>
#include "haveno_api.grpc.pb.h"
#endif

namespace swaps
{
  namespace
  {
    class no_haveno: public haveno_api
    {
      [[noreturn]] static void none() { throw swap_error("the wallet is not connected to a Haveno daemon", true); }
    public:
      std::string get_version() override { none(); }
      bool account_exists() override { none(); }
      bool is_account_open() override { none(); }
      void create_account_from_seed(const std::string &, const std::string &, uint64_t) override { none(); }
      void open_account(const std::string &) override { none(); }
      bool is_app_initialized() override { none(); }
      xmr_balances get_balances() override { none(); }
      std::string get_primary_address() override { none(); }
      std::string new_subaddress() override { none(); }
      std::string send_xmr(const std::string &, uint64_t) override { none(); }
      std::vector<std::string> sweep_xmr(const std::string &) override { none(); }
      bool has_free_payment(const std::string &) override { none(); }
      payment_account create_crypto_account(const std::string &, const std::string &, const std::string &) override { none(); }
      std::vector<payment_account> get_payment_accounts() override { none(); }
      void delete_payment_account(const std::string &) override { none(); }
      std::vector<offer_info> get_offers(const std::string &, const std::string &) override { none(); }
      std::vector<offer_info> get_my_offers(const std::string &, const std::string &) override { none(); }
      offer_info post_offer(const post_offer_params &, const std::string &) override { none(); }
      void cancel_offer(const std::string &) override { none(); }
      trade_info take_offer(const std::string &, const std::string &, const std::string &, uint64_t, const std::string &) override { none(); }
      bool get_trade(const std::string &, trade_info &) override { none(); }
      std::vector<trade_info> get_open_trades() override { none(); }
      std::vector<trade_info> get_failed_trades() override { none(); }
      void confirm_payment_sent(const std::string &) override { none(); }
      void confirm_payment_received(const std::string &) override { none(); }
      void complete_trade(const std::string &) override { none(); }
      void open_dispute(const std::string &) override { none(); }
    };
  }

  std::unique_ptr<haveno_api> make_disconnected_haveno()
  {
    return std::unique_ptr<haveno_api>(new no_haveno());
  }

#ifndef HAVE_HAVENO_SWAP
  bool swaps_built() { return false; }

  std::unique_ptr<haveno_api> make_haveno_client(const std::string &, const std::string &, bool)
  {
    throw swap_error("this wallet program was built without swaps: they need gRPC and protobuf when the program is built");
  }
#else
  bool swaps_built() { return true; }

  namespace
  {
    namespace pb = io::haveno::protobuffer;

    offer_info to_offer(const pb::OfferInfo &o)
    {
      offer_info r;
      r.id = o.id();
      r.direction = o.direction();
      r.price = o.price();
      r.use_market_based_price = o.use_market_based_price();
      r.amount = o.amount();
      r.min_amount = o.min_amount();
      r.maker_fee_pct = o.maker_fee_pct();
      r.taker_fee_pct = o.taker_fee_pct();
      r.buyer_security_deposit_pct = o.buyer_security_deposit_pct();
      r.seller_security_deposit_pct = o.seller_security_deposit_pct();
      r.volume = o.volume();
      r.min_volume = o.min_volume();
      r.payment_account_id = o.payment_account_id();
      r.payment_method_id = o.payment_method_id();
      r.base_currency_code = o.base_currency_code();
      r.counter_currency_code = o.counter_currency_code();
      r.state = o.state();
      r.is_my_offer = o.is_my_offer();
      r.is_private_offer = o.is_private_offer();
      r.challenge = o.challenge();
      r.payload_hash = o.offer_payload_hash();
      return r;
    }

    std::string address_of(const pb::PaymentAccountPayload &p)
    {
      if (p.has_crypto_currency_account_payload())
        return p.crypto_currency_account_payload().address();
      if (p.has_instant_crypto_currency_account_payload())
        return p.instant_crypto_currency_account_payload().address();
      return std::string();
    }

    trade_info to_trade(const pb::TradeInfo &t)
    {
      trade_info r;
      r.offer = to_offer(t.offer());
      r.trade_id = t.trade_id();
      r.role = t.role();
      r.amount = t.amount();
      r.maker_fee = t.maker_fee();
      r.taker_fee = t.taker_fee();
      r.buyer_security_deposit = t.buyer_security_deposit();
      r.seller_security_deposit = t.seller_security_deposit();
      r.buyer_payout_tx_fee = t.buyer_payout_tx_fee();
      r.seller_payout_tx_fee = t.seller_payout_tx_fee();
      r.buyer_payout_amount = t.buyer_payout_amount();
      r.seller_payout_amount = t.seller_payout_amount();
      r.price = t.price();
      r.volume = t.trade_volume();
      r.state = t.state();
      r.phase = t.phase();
      r.period_state = t.period_state();
      r.payout_state = t.payout_state();
      r.dispute_state = t.dispute_state();
      r.is_deposits_published = t.is_deposits_published();
      r.is_deposits_unlocked = t.is_deposits_unlocked();
      r.has_valid_deposit_amounts = t.has_valid_deposit_amounts();
      r.is_payment_sent = t.is_payment_sent();
      r.is_payment_received = t.is_payment_received();
      r.is_payout_published = t.is_payout_published();
      r.is_payout_unlocked = t.is_payout_unlocked();
      r.is_completed = t.is_completed();
      r.is_canceled = t.is_canceled();
      r.is_cancel_signed = t.is_cancel_signed();
      if (t.has_contract())
      {
        const pb::ContractInfo &c = t.contract();
        // a trade without its contract yet comes with an empty one: one with both sides named is real
        r.has_contract = !c.buyer_node_address().empty() && !c.seller_node_address().empty();
        r.is_buyer_maker = c.is_buyer_maker_and_seller_taker();
        r.maker_payment_address = address_of(c.maker_payment_account_payload());
        r.taker_payment_address = address_of(c.taker_payment_account_payload());
      }
      r.payout_tx_id = t.payout_tx_id();
      r.deadline_time = t.deadline_time();
      return r;
    }

    payment_account to_account(const pb::PaymentAccount &a)
    {
      payment_account r;
      r.id = a.id();
      r.name = a.account_name();
      r.currency_code = a.selected_trade_currency().code();
      if (r.currency_code.empty() && a.trade_currencies_size() > 0)
        r.currency_code = a.trade_currencies(0).code();
      r.address = address_of(a.payment_account_payload());
      return r;
    }

    // one call: the password goes with every call, and every call has an end
#define CALL(stub, method, seconds) \
      do { \
        grpc::ClientContext ctx; \
        prepare(ctx, seconds); \
        const grpc::Status status = stub->method(&ctx, req, &res); \
        if (!status.ok()) \
          fail(#method, status); \
      } while (0)

    class grpc_haveno: public haveno_api
    {
    public:
      grpc_haveno(const std::string &target, const std::string &password)
        : m_password(password)
      {
        grpc::ChannelArguments args;
        args.SetMaxReceiveMessageSize(64 * 1024 * 1024);
        m_channel = grpc::CreateCustomChannel(target, grpc::InsecureChannelCredentials(), args);
        m_version = pb::GetVersion::NewStub(m_channel);
        m_account = pb::Account::NewStub(m_channel);
        m_wallets = pb::Wallets::NewStub(m_channel);
        m_accounts = pb::PaymentAccounts::NewStub(m_channel);
        m_offers = pb::Offers::NewStub(m_channel);
        m_trades = pb::Trades::NewStub(m_channel);
        m_disputes = pb::Disputes::NewStub(m_channel);
      }

      std::string get_version() override
      {
        pb::GetVersionRequest req; pb::GetVersionReply res;
        CALL(m_version, GetVersion, 10);
        return res.version();
      }
      bool account_exists() override
      {
        pb::AccountExistsRequest req; pb::AccountExistsReply res;
        CALL(m_account, AccountExists, 30);
        return res.account_exists();
      }
      bool is_account_open() override
      {
        pb::IsAccountOpenRequest req; pb::IsAccountOpenReply res;
        CALL(m_account, IsAccountOpen, 30);
        return res.is_account_open();
      }
      void create_account_from_seed(const std::string &password, const std::string &seed, uint64_t restore_height) override
      {
        pb::CreateAccountFromSeedRequest req; pb::CreateAccountFromSeedReply res;
        req.set_password(password);
        req.set_seed(seed);
        req.set_restore_height(restore_height);
        CALL(m_account, CreateAccountFromSeed, 600);
      }
      void open_account(const std::string &password) override
      {
        pb::OpenAccountRequest req; pb::OpenAccountReply res;
        req.set_password(password);
        CALL(m_account, OpenAccount, 600);
      }
      bool is_app_initialized() override
      {
        pb::IsAppInitializedRequest req; pb::IsAppInitializedReply res;
        CALL(m_account, IsAppInitialized, 30);
        return res.is_app_initialized();
      }

      xmr_balances get_balances() override
      {
        pb::GetBalancesRequest req; pb::GetBalancesReply res;
        req.set_currency_code("XMR");
        CALL(m_wallets, GetBalances, 60);
        xmr_balances b;
        b.balance = res.balances().xmr().balance();
        b.available = res.balances().xmr().available_balance();
        b.pending = res.balances().xmr().pending_balance();
        b.reserved_offer = res.balances().xmr().reserved_offer_balance();
        b.reserved_trade = res.balances().xmr().reserved_trade_balance();
        return b;
      }
      std::string get_primary_address() override
      {
        pb::GetXmrPrimaryAddressRequest req; pb::GetXmrPrimaryAddressReply res;
        CALL(m_wallets, GetXmrPrimaryAddress, 60);
        return res.primary_address();
      }
      std::string new_subaddress() override
      {
        pb::GetXmrNewSubaddressRequest req; pb::GetXmrNewSubaddressReply res;
        CALL(m_wallets, GetXmrNewSubaddress, 60);
        return res.subaddress();
      }
      std::vector<std::string> relay(const std::vector<std::string> &metadatas)
      {
        pb::RelayXmrTxsRequest req; pb::RelayXmrTxsReply res;
        for (const std::string &m : metadatas)
          req.add_metadatas(m);
        CALL(m_wallets, RelayXmrTxs, 600);
        return std::vector<std::string>(res.hashes().begin(), res.hashes().end());
      }
      std::string send_xmr(const std::string &address, uint64_t amount) override
      {
        std::string metadata, hash;
        {
          pb::CreateXmrTxRequest req; pb::CreateXmrTxReply res;
          pb::XmrDestination *d = req.add_destinations();
          d->set_address(address);
          d->set_amount(std::to_string(amount));
          CALL(m_wallets, CreateXmrTx, 600);
          metadata = res.tx().metadata();
          hash = res.tx().hash();
        }
        const std::vector<std::string> hashes = relay({metadata});
        return hashes.empty() ? hash : hashes.front();
      }
      std::vector<std::string> sweep_xmr(const std::string &address) override
      {
        std::vector<std::string> metadatas;
        {
          pb::CreateXmrSweepTxsRequest req; pb::CreateXmrSweepTxsReply res;
          req.set_address(address);
          CALL(m_wallets, CreateXmrSweepTxs, 600);
          for (const pb::XmrTx &tx : res.txs())
            metadatas.push_back(tx.metadata());
        }
        if (metadatas.empty())
          return std::vector<std::string>();
        return relay(metadatas);
      }
      bool has_free_payment(const std::string &txid) override
      {
        pb::GetXmrTxsRequest req; pb::GetXmrTxsReply res;
        CALL(m_wallets, GetXmrTxs, 120);
        for (const pb::XmrTx &tx : res.txs())
          if (tx.hash() == txid)
            return tx.is_confirmed() && !tx.is_locked();
        return false;
      }

      payment_account create_crypto_account(const std::string &name, const std::string &currency_code, const std::string &address) override
      {
        pb::CreateCryptoCurrencyPaymentAccountRequest req; pb::CreateCryptoCurrencyPaymentAccountReply res;
        req.set_account_name(name);
        req.set_currency_code(currency_code);
        req.set_address(address);
        req.set_trade_instant(false);
        CALL(m_accounts, CreateCryptoCurrencyPaymentAccount, 60);
        return to_account(res.payment_account());
      }
      std::vector<payment_account> get_payment_accounts() override
      {
        pb::GetPaymentAccountsRequest req; pb::GetPaymentAccountsReply res;
        CALL(m_accounts, GetPaymentAccounts, 60);
        std::vector<payment_account> r;
        for (const pb::PaymentAccount &a : res.payment_accounts())
          r.push_back(to_account(a));
        return r;
      }
      void delete_payment_account(const std::string &id) override
      {
        pb::DeletePaymentAccountRequest req; pb::DeletePaymentAccountReply res;
        req.set_payment_account_id(id);
        CALL(m_accounts, DeletePaymentAccount, 60);
      }

      std::vector<offer_info> get_offers(const std::string &direction, const std::string &currency_code) override
      {
        pb::GetOffersRequest req; pb::GetOffersReply res;
        req.set_direction(direction);
        req.set_currency_code(currency_code);
        CALL(m_offers, GetOffers, 60);
        std::vector<offer_info> r;
        for (const pb::OfferInfo &o : res.offers())
          r.push_back(to_offer(o));
        return r;
      }
      std::vector<offer_info> get_my_offers(const std::string &direction, const std::string &currency_code) override
      {
        pb::GetMyOffersRequest req; pb::GetMyOffersReply res;
        req.set_direction(direction);
        req.set_currency_code(currency_code);
        CALL(m_offers, GetMyOffers, 60);
        std::vector<offer_info> r;
        for (const pb::OfferInfo &o : res.offers())
        {
          r.push_back(to_offer(o));
          r.back().is_my_offer = true;
        }
        return r;
      }
      offer_info post_offer(const post_offer_params &p, const std::string &currency_code) override
      {
        pb::PostOfferRequest req; pb::PostOfferReply res;
        req.set_currency_code(currency_code);
        req.set_direction(p.direction);
        req.set_price(p.price);
        req.set_use_market_based_price(p.use_market_based_price);
        req.set_market_price_margin_pct(p.market_price_margin_pct);
        req.set_amount(p.amount);
        req.set_min_amount(p.min_amount);
        req.set_security_deposit_pct(p.security_deposit_pct);
        req.set_payment_account_id(p.payment_account_id);
        req.set_is_private_offer(p.is_private_offer);
        req.set_buyer_as_taker_without_deposit(p.buyer_as_taker_without_deposit);
        req.set_extra_info(p.extra_info);
        CALL(m_offers, PostOffer, 600);
        return to_offer(res.offer());
      }
      void cancel_offer(const std::string &id) override
      {
        pb::CancelOfferRequest req; pb::CancelOfferReply res;
        req.set_id(id);
        CALL(m_offers, CancelOffer, 120);
      }

      trade_info take_offer(const std::string &offer_id, const std::string &payload_hash, const std::string &payment_account_id, uint64_t amount, const std::string &challenge) override
      {
        pb::TakeOfferRequest req; pb::TakeOfferReply res;
        req.set_offer_id(offer_id);
        req.set_offer_payload_hash(payload_hash);
        req.set_payment_account_id(payment_account_id);
        req.set_amount(amount);
        req.set_challenge(challenge);
        CALL(m_trades, TakeOffer, 900);
        if (!res.has_trade() || res.trade().trade_id().empty())
          throw swap_error(res.failure_reason().description().empty() ? "the offer is not available" : res.failure_reason().description());
        return to_trade(res.trade());
      }
      bool get_trade(const std::string &trade_id, trade_info &trade) override
      {
        pb::GetTradeRequest req; pb::GetTradeReply res;
        req.set_trade_id(trade_id);
        grpc::ClientContext ctx;
        prepare(ctx, 60);
        const grpc::Status status = m_trades->GetTrade(&ctx, req, &res);
        if (!status.ok())
        {
          // the daemon answers a trade that it does not have with an error whose text says so
          if (status.error_code() != grpc::StatusCode::UNAVAILABLE && status.error_code() != grpc::StatusCode::DEADLINE_EXCEEDED
              && status.error_code() != grpc::StatusCode::UNAUTHENTICATED && status.error_message().find("not found") != std::string::npos)
            return false;
          fail("GetTrade", status);
        }
        trade = to_trade(res.trade());
        return true;
      }
      std::vector<trade_info> get_open_trades() override { return get_trades(0); }
      std::vector<trade_info> get_failed_trades() override { return get_trades(2); }
      std::vector<trade_info> get_trades(int category)
      {
        pb::GetTradesRequest req; pb::GetTradesReply res;
        req.set_category(category);
        CALL(m_trades, GetTrades, 60);
        std::vector<trade_info> r;
        for (const pb::TradeInfo &t : res.trades())
          r.push_back(to_trade(t));
        return r;
      }
      void confirm_payment_sent(const std::string &trade_id) override
      {
        pb::ConfirmPaymentSentRequest req; pb::ConfirmPaymentSentReply res;
        req.set_trade_id(trade_id);
        CALL(m_trades, ConfirmPaymentSent, 600);
      }
      void confirm_payment_received(const std::string &trade_id) override
      {
        pb::ConfirmPaymentReceivedRequest req; pb::ConfirmPaymentReceivedReply res;
        req.set_trade_id(trade_id);
        CALL(m_trades, ConfirmPaymentReceived, 600);
      }
      void complete_trade(const std::string &trade_id) override
      {
        pb::CompleteTradeRequest req; pb::CompleteTradeReply res;
        req.set_trade_id(trade_id);
        CALL(m_trades, CompleteTrade, 120);
      }
      void open_dispute(const std::string &trade_id) override
      {
        pb::OpenDisputeRequest req; pb::OpenDisputeReply res;
        req.set_trade_id(trade_id);
        CALL(m_disputes, OpenDispute, 600);
      }

    private:
      void prepare(grpc::ClientContext &ctx, unsigned int seconds)
      {
        ctx.AddMetadata("password", m_password);
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(seconds));
      }

      [[noreturn]] void fail(const char *method, const grpc::Status &status)
      {
        const grpc::StatusCode code = status.error_code();
        if (code == grpc::StatusCode::UNAVAILABLE)
          throw swap_error("the Haveno daemon does not answer (is it running, and is the address right?)", true);
        if (code == grpc::StatusCode::DEADLINE_EXCEEDED)
          throw swap_error(std::string("the Haveno daemon took too long to answer ") + method, true);
        if (code == grpc::StatusCode::UNAUTHENTICATED)
          throw swap_error("the Haveno daemon refused the API password");
        if (code == grpc::StatusCode::UNIMPLEMENTED)
          throw swap_error(std::string("the Haveno daemon does not know the call ") + method + ": its version does not fit this wallet");
        throw swap_error(status.error_message().empty() ? std::string(method) + " failed" : status.error_message());
      }

      std::string m_password;
      std::shared_ptr<grpc::Channel> m_channel;
      std::unique_ptr<pb::GetVersion::Stub> m_version;
      std::unique_ptr<pb::Account::Stub> m_account;
      std::unique_ptr<pb::Wallets::Stub> m_wallets;
      std::unique_ptr<pb::PaymentAccounts::Stub> m_accounts;
      std::unique_ptr<pb::Offers::Stub> m_offers;
      std::unique_ptr<pb::Trades::Stub> m_trades;
      std::unique_ptr<pb::Disputes::Stub> m_disputes;
    };
  }

  std::unique_ptr<haveno_api> make_haveno_client(const std::string &address, const std::string &api_password, bool allow_remote)
  {
    // host:port, the host a name or an IPv4 address or [IPv6]
    const size_t colon = address.rfind(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 == address.size())
      throw swap_error("the address of the Haveno daemon must be host:port, as in 127.0.0.1:9999");
    std::string host = address.substr(0, colon);
    uint16_t port = 0;
    try { port = boost::lexical_cast<uint16_t>(address.substr(colon + 1)); } catch (...) {}
    if (port == 0)
      throw swap_error("the port of the Haveno daemon's address is not a port: " + address);
    if (host.size() > 2 && host.front() == '[' && host.back() == ']')
      host = host.substr(1, host.size() - 2);
    bool local = boost::iequals(host, "localhost");
    boost::system::error_code ec;
    const boost::asio::ip::address ip = boost::asio::ip::make_address(host, ec);
    if (!ec)
      local = ip.is_loopback();
    if (!local && !allow_remote)
      throw swap_error("the Haveno daemon must run on this computer: its interface is not encrypted, and whoever reads the password can spend its Monero (" + address + ")");
    if (api_password.empty())
      throw swap_error("the Haveno daemon's API password is not set");
    return std::unique_ptr<haveno_api>(new grpc_haveno(address, api_password));
  }
#endif
}
