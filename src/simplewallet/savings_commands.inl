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

// The wallet's two accounts: checking is the Rapd that the wallet always held, savings is a Monero
// wallet that belongs to it (src/savings), and a swap moves value from one to the other through a
// Haveno daemon. This file is part of simplewallet.cpp: the commands, and the wallet's side of what
// the swaps need.

namespace
{
  std::string xmr_text(uint64_t piconero)
  {
    return savings::print_monero_amount(piconero) + " XMR";
  }

  // A swap pays, and releases Monero, on what the wallet's Rapd node says of payments: only the user's own node is
  // taken at its word (a node on this computer, or one named as trusted). False, with the reason told, for another.
  bool swap_node_trusted(const tools::wallet2 &wallet)
  {
    if (wallet.is_trusted_daemon())
      return true;
    fail_msg_writer() << sw::tr("Swaps need a Rapd node that this wallet trusts, your own: one on this computer, or one named with --trusted-daemon (or \"set_daemon <host>:<port> trusted\").");
    fail_msg_writer() << sw::tr("Another node could show the wallet a payment that was never made, and the Monero would go to whoever runs it.");
    return false;
  }

  // Monero's main network: about the height of the chain at the start of a day. Blocks came every minute until
  // the block 1009827 (2016-03-23), every two minutes since. The real chain runs a few days behind that count, so
  // thirty days are taken off: reading a little too much of the chain costs minutes, reading too little hides payments.
  uint64_t monero_height_at(uint16_t year, uint8_t month, uint8_t day)
  {
    // days since 1970-01-01
    const int y = static_cast<int>(year) - (month <= 2 ? 1 : 0);
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const int64_t days = static_cast<int64_t>(era) * 146097 + static_cast<int64_t>(doe) - 719468;
    if (days <= 0)
      return 0;
    const uint64_t timestamp = static_cast<uint64_t>(days) * 86400;
    const uint64_t genesis = 1397818193, fork_time = 1458748658, fork_height = 1009827;
    uint64_t height;
    if (timestamp <= genesis)
      return 0;
    if (timestamp < fork_time)
      height = (timestamp - genesis) / 60;
    else
      height = fork_height + (timestamp - fork_time) / 120;
    const uint64_t margin = 30 * 720;
    return height > margin ? height - margin : 0;
  }

  // The checking account as a swap sees it. Swaps use the wallet's first account (account 0).
  class swap_checking: public swaps::checking_api
  {
  public:
    swap_checking(tools::wallet2 &wallet, uint64_t confirmations): m_w(wallet), m_confirmations(confirmations), m_has_prepared(false) {}

    unsigned int decimals() override { return CRYPTONOTE_DISPLAY_DECIMAL_POINT; }

    bool is_valid_address(const std::string &address) override
    {
      cryptonote::address_parse_info info;
      return cryptonote::get_account_address_from_str(info, m_w.nettype(), address) && !info.has_payment_id;
    }

    bool is_own_address(const std::string &address) override
    {
      cryptonote::address_parse_info info;
      if (!cryptonote::get_account_address_from_str(info, m_w.nettype(), address))
        return false;
      return static_cast<bool>(m_w.get_subaddress_index(info.address));
    }

    std::string new_receive_address(const std::string &label, uint32_t &index) override
    {
      m_w.add_subaddress(0, label);
      index = static_cast<uint32_t>(m_w.get_num_subaddresses(0) - 1);
      return m_w.get_subaddress_as_str({0, index});
    }

    uint64_t spendable() override
    {
      refresh();
      m_w.read_pos_tax_once();
      if (m_w.get_pos_tax().era && !m_w.is_pos_mother())
        return m_w.balance_after_tax(0, true, false);
      return m_w.unlocked_balance(0, false);
    }

    std::string prepare_payment(const std::string &address, uint64_t amount, uint64_t &fee) override
    {
      cryptonote::address_parse_info info;
      if (!cryptonote::get_account_address_from_str(info, m_w.nettype(), address) || info.has_payment_id)
        throw std::runtime_error("not an address that a swap pays to: " + address);
      cryptonote::tx_destination_entry de;
      de.original = address;
      de.addr = info.address;
      de.is_subaddress = info.is_subaddress;
      de.is_integrated = false;
      de.amount = amount;
      std::vector<cryptonote::tx_destination_entry> dsts{de};
      size_t fake_outs_count = m_w.default_mixin();
      if (fake_outs_count == 0)
        fake_outs_count = DEFAULT_MIX;
      fake_outs_count = m_w.adjust_mixin(fake_outs_count);
      const uint32_t priority = m_w.adjust_priority(0);
      std::vector<uint8_t> extra;
      std::vector<tools::wallet2::pending_tx> ptx_vector = m_w.create_transactions_2(dsts, fake_outs_count, 0 /* unlock_time */, "private", priority, extra, 0, {});
      if (ptx_vector.empty())
        throw std::runtime_error("no transaction was made");
      // one payment, one transaction: the swap remembers one hash, and the seller looks for one amount
      if (ptx_vector.size() != 1)
        throw std::runtime_error("the payment needs more than one transaction: join the wallet's coins first (sweep_all to an address of this wallet)");
      m_prepared = ptx_vector.front();
      m_has_prepared = true;
      fee = m_prepared.fee;
      m_prepared_txid = epee::string_tools::pod_to_hex(cryptonote::get_transaction_hash(m_prepared.tx));
      return m_prepared_txid;
    }

    void send_prepared_payment(const std::string &txid) override
    {
      if (!m_has_prepared || txid != m_prepared_txid)
        throw std::runtime_error("the payment that was to be sent is not the one that was made");
      m_has_prepared = false;
      m_w.commit_tx(m_prepared);
    }

    swaps::rapd_payment_state payment_state(const std::string &txid) override
    {
      crypto::hash hash;
      if (!epee::string_tools::hex_to_pod(txid, hash))
        return swaps::rapd_payment_state::unknown;
      refresh();
      std::list<std::pair<crypto::hash, tools::wallet2::confirmed_transfer_details>> out;
      m_w.get_payments_out(out, 0);
      for (const auto &p : out)
        if (p.first == hash)
          return swaps::rapd_payment_state::in_block;
      // the wallet may not know a transaction that it sent just before it was stopped: the node does
      cryptonote::COMMAND_RPC_GET_TRANSACTIONS::request req = AUTO_VAL_INIT(req);
      cryptonote::COMMAND_RPC_GET_TRANSACTIONS::response res = AUTO_VAL_INIT(res);
      req.txs_hashes.push_back(txid);
      req.decode_as_json = false;
      req.prune = true;
      if (!m_w.invoke_http_json("/gettransactions", req, res, std::chrono::seconds(30)) || res.status != CORE_RPC_STATUS_OK)
        throw std::runtime_error("the node could not be asked for the payment");
      for (const auto &e : res.txs)
        if (e.tx_hash == txid)
          return e.in_pool ? swaps::rapd_payment_state::pending : swaps::rapd_payment_state::in_block;
      std::list<std::pair<crypto::hash, tools::wallet2::unconfirmed_transfer_details>> pending;
      m_w.get_unconfirmed_payments_out(pending);
      for (const auto &p : pending)
        if (p.first == hash && p.second.m_state == tools::wallet2::unconfirmed_transfer_details::pending)
          return swaps::rapd_payment_state::pending;
      return swaps::rapd_payment_state::unknown;
    }

    swaps::rapd_received received_at(uint32_t index) override
    {
      refresh();
      // What will not change any more. Under proof of stake that is a block at or below the last final one. Before
      // it, a block with enough blocks on top.
      bool pos = false;
      uint64_t final_height = 0;
      {
        cryptonote::COMMAND_RPC_GET_POS_INFO::response info;
        std::string err;
        if (m_w.get_pos_info(info, err) && info.started)
        {
          pos = true;
          final_height = info.finalized_height;
        }
      }
      const uint64_t chain_height = m_w.get_blockchain_current_height();
      swaps::rapd_received r;
      std::list<std::pair<crypto::hash, tools::wallet2::payment_details>> payments;
      m_w.get_payments(payments, 0, (uint64_t)-1, 0u, std::set<uint32_t>{index});
      for (const auto &p : payments)
      {
        const tools::wallet2::payment_details &pd = p.second;
        const bool deep = pos ? pd.m_block_height <= final_height : chain_height >= pd.m_block_height + m_confirmations;
        // coins that are locked for a time are not a payment yet
        if (deep && pd.m_unlock_time == 0 && !pd.m_coinbase)
          r.settled += pd.m_amount;
        else
          r.unsettled += pd.m_amount;
      }
      std::list<std::pair<crypto::hash, tools::wallet2::pool_payment_details>> pool;
      m_w.get_unconfirmed_payments(pool, 0u, std::set<uint32_t>{index});
      for (const auto &p : pool)
        r.unsettled += p.second.m_pd.m_amount;
      return r;
    }

    // a node on this computer, or one that the user named as trusted (--trusted-daemon, set_daemon ... trusted)
    bool node_is_trusted() override { return m_w.is_trusted_daemon(); }

  private:
    void refresh()
    {
      uint64_t fetched = 0;
      bool received = false;
      m_w.refresh(m_w.is_trusted_daemon(), 0, fetched, received, true);
    }

    tools::wallet2 &m_w;
    uint64_t m_confirmations;
    bool m_has_prepared;
    tools::wallet2::pending_tx m_prepared;
    std::string m_prepared_txid;
  };

  // The savings account as a swap sees it.
  class swap_savings: public swaps::savings_api
  {
  public:
    swap_savings(savings::savings_wallet &s): m_s(s) {}
    std::string address() override { return m_s.address(); }
    uint64_t unlocked_balance() override { return m_s.rpc().get_balance().unlocked_balance; }
    std::string prepare_send(const std::string &address, uint64_t amount, uint64_t &fee) override
    {
      m_prepared = m_s.rpc().prepare_transfer(address, amount);
      if (m_prepared.txid.empty() || m_prepared.metadata.empty())
        throw std::runtime_error("Monero's wallet program gave no transaction");
      fee = m_prepared.fee;
      return m_prepared.txid;
    }
    void send_prepared(const std::string &txid) override
    {
      if (m_prepared.metadata.empty() || txid != m_prepared.txid)
        throw std::runtime_error("the Monero transaction that was to be sent is not the one that was made");
      const std::string metadata = std::move(m_prepared.metadata);
      m_prepared = savings::monero_prepared();
      std::string sent;
      try
      {
        sent = m_s.rpc().relay(metadata);
      }
      catch (const savings::rpc_error &e)
      {
        // Monero's wallet program answered with an error of its own: it could not hand the transaction to its node,
        // and keeps no record of it. (Its answer is the same when the node took the transaction and only the node's
        // answer was lost. The swaps send only deposits this way, from the user's savings to the user's swap wallet:
        // a second one loses nothing, and the swap wallet counts the first as soon as it sees it.)
        if (!e.no_connection && e.code != 0)
          throw swaps::send_refused(e.what());
        throw;
      }
      if (sent != txid)
        throw std::runtime_error("Monero's wallet program sent the transaction " + sent + ", not " + txid);
    }
    int64_t sent_confirmations(const std::string &txid) override { return m_s.rpc().get_confirmations(txid); }
  private:
    savings::savings_wallet &m_s;
    savings::monero_prepared m_prepared;
  };
}

//----------------------------------------------------------------------------------------------------
bool simple_wallet::handle_savings_command_line(const boost::program_options::variables_map& vm)
{
  m_monero_wallet_rpc        = command_line::get_arg(vm, arg_monero_wallet_rpc);
  m_monero_daemon_address    = command_line::get_arg(vm, arg_monero_daemon_address);
  m_monero_wallet_rpc_config = command_line::get_arg(vm, arg_monero_wallet_rpc_config);
  m_haveno_address           = command_line::get_arg(vm, arg_haveno_address);
  m_haveno_allow_remote      = command_line::get_arg(vm, arg_haveno_allow_remote);
  m_swap_confirmations       = command_line::get_arg(vm, arg_swap_confirmations);
  m_program_dir              = savings::own_program_dir();
  if (m_monero_wallet_rpc.empty())
  {
    fail_msg_writer() << tr("--monero-wallet-rpc needs the name or the path of Monero's wallet program");
    return false;
  }
  const std::string keep = command_line::get_arg(vm, arg_swap_keep_xmr);
  if (!keep.empty() && !savings::parse_monero_amount(keep, m_swap_keep))
  {
    fail_msg_writer() << tr("--swap-keep-xmr is not an amount of Monero: ") << keep;
    return false;
  }
  const std::string password_file = command_line::get_arg(vm, arg_haveno_password_file);
  if (!password_file.empty())
  {
    std::string content;
    if (!savings::read_file(password_file, content))
    {
      fail_msg_writer() << tr("the file of --haveno-password-file could not be read: ") << password_file;
      return false;
    }
    // the password is the file's first line
    const size_t end = content.find_first_of("\r\n");
    if (end != std::string::npos)
      content.erase(end);
    m_haveno_password = epee::wipeable_string(content.data(), content.size());
    memwipe(&content[0], content.size());
    if (m_haveno_password.empty())
    {
      fail_msg_writer() << tr("the file of --haveno-password-file is empty: ") << password_file;
      return false;
    }
  }
  return true;
}
//----------------------------------------------------------------------------------------------------
bool simple_wallet::savings_possible(bool quiet)
{
  const char *why = nullptr;
  if (m_wallet->watch_only())
    why = tr("a watch-only wallet has no spend key to make the savings account from");
  else if (m_wallet->get_multisig_status().multisig_is_active)
    why = tr("a multisig wallet has no savings account");
  else if (m_wallet->key_on_device())
    why = tr("a wallet on a hardware device has no savings account");
  else if (m_wallet->is_background_wallet() || m_wallet->is_background_syncing())
    why = tr("a background wallet has no savings account");
  if (why && !quiet)
    fail_msg_writer() << why;
  return why == nullptr;
}
//----------------------------------------------------------------------------------------------------
savings::savings_config simple_wallet::make_savings_config() const
{
  savings::savings_config c;
  c.monero_nettype = savings::monero_nettype_for(m_wallet->nettype());
  c.wallet_file = m_wallet->get_wallet_file();
  c.wallet_rpc_program = m_monero_wallet_rpc;
  c.program_dir = m_program_dir;
  c.daemon_address = m_monero_daemon_address;
  c.trusted_daemon = false;
  c.offline = m_wallet->is_offline();
  c.extra_config_file = m_monero_wallet_rpc_config;
  return c;
}
//----------------------------------------------------------------------------------------------------
// The wallet's keys must be unlocked.
bool simple_wallet::start_savings(bool create, uint64_t restore_height, std::string &err)
{
  std::unique_ptr<savings::savings_wallet> s(new savings::savings_wallet());
  if (!s->start(make_savings_config(), m_wallet->get_account().get_keys().m_spend_secret_key, create, restore_height, err))
    return false;
  m_savings = std::move(s);
  return true;
}
//----------------------------------------------------------------------------------------------------
void simple_wallet::stop_savings()
{
  // the swaps use the savings account: they go first
  m_swap_engine.reset();
  m_swap_savings.reset();
  m_swap_checking.reset();
  m_haveno.reset();
  if (m_savings)
  {
    m_savings->stop();
    m_savings.reset();
  }
}
//----------------------------------------------------------------------------------------------------
// At the opening of a wallet: its savings account is opened with it.
void simple_wallet::open_savings_with_wallet(const epee::wipeable_string &password)
{
  if (!savings::savings_wallet::exists(m_wallet->get_wallet_file()) || !savings_possible(true))
    return;
  try
  {
    tools::wallet_keys_unlocker unlocker(*m_wallet, &password);
    std::string err;
    message_writer() << tr("Opening the savings account (starting Monero's wallet program)...");
    if (start_savings(false, 0, err))
      message_writer(console_color_white, true) << tr("Savings account (Monero): ") << m_savings->address();
    else
      message_writer(console_color_yellow, false) << tr("The savings account could not be opened: ") << err;
  }
  catch (const std::exception &e)
  {
    message_writer(console_color_yellow, false) << tr("The savings account could not be opened: ") << e.what();
  }
  // swaps that were not done when the wallet was closed
  try
  {
    std::string blob;
    if (read_swaps_file(blob))
    {
      std::unique_ptr<swaps::haveno_api> none = swaps::make_disconnected_haveno();
      swap_checking checking(*m_wallet, m_swap_confirmations);
      swaps::swap_engine engine(*none, checking, nullptr, swaps::swap_settings(), nullptr);
      if (engine.load(blob) && engine.has_unfinished())
        message_writer(console_color_yellow, true) << tr("This wallet has swaps that are not done: \"swap\" shows them, \"swap resume\" goes on with them.");
    }
  }
  catch (const std::exception &e)
  {
    message_writer(console_color_yellow, false) << tr("The wallet's swaps could not be read: ") << e.what();
  }
}
//----------------------------------------------------------------------------------------------------
bool simple_wallet::savings_ready()
{
  if (m_savings && m_savings->running())
    return true;
  if (m_savings)
  {
    // Monero's wallet program ended behind the wallet's back. The swaps use the savings account: they end with it.
    stop_savings();
    fail_msg_writer() << tr("Monero's wallet program has ended. Close and open the wallet to start it again.");
    return false;
  }
  if (savings::savings_wallet::exists(m_wallet->get_wallet_file()))
    fail_msg_writer() << tr("The savings account is not open (see the message at the wallet's opening).");
  else
    fail_msg_writer() << tr("This wallet has no savings account yet: \"savings enable\" makes it.");
  return false;
}
//----------------------------------------------------------------------------------------------------
void simple_wallet::show_savings_balance()
{
  if (!m_savings)
    return;
  try
  {
    if (!m_savings->running())
    {
      message_writer(console_color_yellow, false) << tr("Savings (Monero): Monero's wallet program has ended");
      return;
    }
    const savings::monero_balance b = m_savings->rpc().get_balance();
    std::string line = std::string(tr("Savings (Monero): ")) + xmr_text(b.balance) + ", " + tr("unlocked balance: ") + xmr_text(b.unlocked_balance);
    if (b.blocks_to_unlock > 0)
      line += (boost::format(tr(" (%lu Monero block(s) to unlock)")) % b.blocks_to_unlock).str();
    success_msg_writer() << line;
    if (m_haveno)
    {
      const swaps::xmr_balances s = m_haveno->get_balances();
      if (s.balance != 0 || s.pending != 0 || s.reserved_offer != 0 || s.reserved_trade != 0)
        success_msg_writer() << tr("  and in the swap wallet: ") << xmr_text(s.balance) << tr(", of it free: ") << xmr_text(s.available)
          << tr(", in offers: ") << xmr_text(s.reserved_offer) << tr(", in trades: ") << xmr_text(s.reserved_trade);
    }
  }
  catch (const std::exception &e)
  {
    message_writer(console_color_yellow, false) << tr("Savings (Monero): ") << e.what();
  }
}
//----------------------------------------------------------------------------------------------------
bool simple_wallet::parse_monero_restore_height(const std::string &arg, uint64_t &height)
{
  if (arg.find('-') != std::string::npos)
  {
    uint16_t year;
    uint8_t month, day;
    if (!datestr_to_int(arg, year, month, day))
      return false;
    if (savings::monero_nettype_for(m_wallet->nettype()) != cryptonote::MAINNET || m_wallet->nettype() == cryptonote::FAKECHAIN)
    {
      fail_msg_writer() << tr("a date only works on Monero's main network: give a height");
      return false;
    }
    // a day that has not come: nothing would be read until then
    struct tm now;
    if (epee::misc_utils::get_gmt_time(time(NULL) + 86400, now)
        && std::make_tuple(static_cast<int>(year), static_cast<int>(month), static_cast<int>(day)) > std::make_tuple(now.tm_year + 1900, now.tm_mon + 1, now.tm_mday))
    {
      fail_msg_writer() << tr("that day has not come yet: ") << arg;
      return false;
    }
    height = monero_height_at(year, month, day);
    return true;
  }
  try
  {
    height = boost::lexical_cast<uint64_t>(arg);
    return true;
  }
  catch (const boost::bad_lexical_cast &)
  {
    fail_msg_writer() << tr("not a height or a date (YYYY-MM-DD): ") << arg;
    return false;
  }
}
//----------------------------------------------------------------------------------------------------
bool simple_wallet::savings_cmd(const std::vector<std::string> &args)
{
  if (!m_wallet)
  {
    fail_msg_writer() << tr("wallet is null");
    return true;
  }
  const std::string sub = args.empty() ? std::string("status") : args[0];

  if (sub == "enable" || sub == "restore")
  {
    if (args.size() > 2 || (sub == "restore" && args.size() != 2))
    {
      PRINT_USAGE(USAGE_SAVINGS);
      return true;
    }
    if (!savings_possible(false))
      return true;
    const std::string wallet_file = m_wallet->get_wallet_file();
    const bool exists = savings::savings_wallet::exists(wallet_file);
    if (sub == "enable" && (m_savings || exists))
    {
      fail_msg_writer() << tr("This wallet has its savings account already. \"savings restore <height or date>\" reads the Monero chain again from an earlier time.");
      return true;
    }
    const savings::savings_config config = make_savings_config();
    uint64_t height = 0;
    const std::string node = config.daemon_address.empty() ? savings::default_monero_daemon_address(config.monero_nettype) : config.daemon_address;
    if (args.size() == 2)
    {
      if (!parse_monero_restore_height(args[1], height))
        return true;
      // a height of the Rapd chain, or a slip of the hand, would hide everything until the Monero chain is that long
      uint64_t node_height = 0;
      std::string err;
      if (!config.offline && savings::get_monero_daemon_height(node, node_height, err) && height > node_height)
      {
        message_writer(console_color_yellow, false) << (boost::format(tr("The Monero node's chain is %lu blocks long, and the account would be read from block %lu on: nothing shows before the chain is that long. (Heights are those of the Monero chain, not of the Rapd chain.)")) % node_height % height).str();
        if (!command_line::is_yes(input_line(tr("Go on?"), true)))
          return true;
      }
    }
    else
    {
      // a new account: nothing can have been paid to it before now
      std::string err;
      if (config.offline || !savings::get_monero_daemon_height(node, height, err))
      {
        fail_msg_writer() << tr("The Monero node could not be asked for the height of its chain") << (err.empty() ? std::string() : ": " + err);
        fail_msg_writer() << tr("Start a Monero node, or name one with --monero-daemon-address, or give the height or date from which the savings account is to be read: savings enable 2026-12-30");
        return true;
      }
      // a little earlier than the node's last block
      height = height > 10 ? height - 10 : 0;
    }
    SCOPED_WALLET_UNLOCK();
    // "restore" makes the Monero wallet anew from its keys. The files as they were are kept under another name:
    // they hold the labels and the keys of sent payments, which the chain does not give back.
    std::vector<std::pair<std::string, std::string>> set_aside;
    const auto put_back = [&]()
    {
      boost::system::error_code ec;
      for (const auto &f : set_aside)
      {
        boost::filesystem::remove(f.first, ec); // what this command began
        boost::filesystem::rename(f.second, f.first, ec);
      }
      if (sub != "restore")
        return;
      std::string err;
      if (start_savings(false, 0, err))
        message_writer() << tr("The savings account is open again as it was.");
      else
        fail_msg_writer() << tr("The savings account could not be opened again: ") << err;
    };
    if (sub == "restore")
    {
      stop_savings();
      const std::string base = savings::savings_wallet::file_name(wallet_file);
      const std::string suffix = ".old-" + std::to_string(time(NULL));
      for (const char *ext : {"", ".keys"})
      {
        boost::system::error_code ec;
        if (!boost::filesystem::exists(base + ext, ec))
          continue;
        boost::filesystem::rename(base + ext, base + suffix + ext, ec);
        if (ec)
        {
          fail_msg_writer() << tr("The savings account's file could not be set aside: ") << base << ext << ": " << ec.message();
          put_back();
          return true;
        }
        set_aside.emplace_back(base + ext, base + suffix + ext);
      }
    }
    std::string err;
    message_writer() << tr("Starting Monero's wallet program...");
    if (!start_savings(true, height, err))
    {
      fail_msg_writer() << tr("The savings account could not be made: ") << err;
      put_back();
      return true;
    }
    if (!set_aside.empty())
      message_writer() << tr("The account's files as they were are kept beside the wallet, with this in their names: ") << set_aside.front().second.substr(set_aside.front().second.rfind(".old-"));
    success_msg_writer() << tr("The savings account is a Monero wallet that belongs to this wallet. Its address:");
    success_msg_writer() << m_savings->address();
    success_msg_writer() << (boost::format(tr("It reads the Monero chain from block %lu on.")) % height).str();
    success_msg_writer() << tr("Its keys are made from this wallet's keys: the seed of this wallet restores the savings account too.");
    if (sub == "enable" && args.size() == 1)
      message_writer() << tr("If this wallet was restored from its seed and had a savings account before, read the chain from when it was made: savings restore <height or date>");
    return true;
  }

  if (sub == "status")
  {
    if (args.size() > 1)
    {
      PRINT_USAGE(USAGE_SAVINGS);
      return true;
    }
    if (!m_savings && !savings::savings_wallet::exists(m_wallet->get_wallet_file()))
    {
      message_writer() << tr("This wallet has no savings account yet.");
      message_writer() << tr("The savings account is a Monero wallet that belongs to this wallet: \"savings enable\" makes it.");
      message_writer() << tr("It needs Monero's command line tools on this computer (the program monero-wallet-rpc) and a Monero node.");
      return true;
    }
    LOCK_IDLE_SCOPE();
    if (!savings_ready())
      return true;
    try
    {
      success_msg_writer() << tr("Checking (Rapd): ") << print_money(m_wallet->balance(0, false)) << ", " << tr("unlocked balance: ") << print_money(m_wallet->unlocked_balance(0, false));
      show_savings_balance();
      success_msg_writer() << tr("The savings account's Monero address: ") << m_savings->address();
      const uint64_t wallet_height = m_savings->rpc().get_height();
      const savings::savings_config &config = m_savings->config();
      const std::string node = config.daemon_address.empty() ? savings::default_monero_daemon_address(config.monero_nettype) : config.daemon_address;
      uint64_t node_height = 0;
      std::string err;
      if (config.offline)
        message_writer() << tr("The wallet is offline: the savings account shows what it knew last.");
      else if (savings::get_monero_daemon_height(node, node_height, err))
        message_writer() << (boost::format(tr("Read up to Monero block %lu of %lu (node %s).")) % wallet_height % node_height % node).str();
      else
        message_writer(console_color_yellow, false) << (boost::format(tr("Read up to Monero block %lu. The Monero node %s does not answer: the balance is as of then.")) % wallet_height % node).str();
    }
    catch (const std::exception &e)
    {
      fail_msg_writer() << e.what();
    }
    return true;
  }

  if (sub == "seed")
  {
    if (args.size() != 1)
    {
      PRINT_USAGE(USAGE_SAVINGS);
      return true;
    }
    if (!savings_possible(false))
      return true;
    SCOPED_WALLET_UNLOCK();
    const cryptonote::network_type monero_nettype = savings::monero_nettype_for(m_wallet->nettype());
    const savings::monero_keys keys = savings::derive_monero_keys(m_wallet->get_account().get_keys().m_spend_secret_key, savings::monero_wallet_kind::savings, monero_nettype);
    epee::wipeable_string words;
    if (!savings::monero_seed_words(keys, words))
    {
      fail_msg_writer() << tr("the seed could not be made");
      return true;
    }
    message_writer(console_color_red, true) << tr("NOTE: these 25 words open the savings account in any Monero wallet. Whoever has them has the savings.");
    message_writer() << tr("You do not need to keep them: the seed of this wallet gives the savings account back. They are for moving the savings to another Monero wallet.");
    PAUSE_READLINE();
    std::cout << std::string(words.data(), words.size()) << std::endl;
    return true;
  }

  // everything below needs the account open
  LOCK_IDLE_SCOPE();
  if (!savings_ready())
    return true;
  try
  {
    if (sub == "address")
    {
      if (args.size() == 1)
      {
        success_msg_writer() << m_savings->address();
        return true;
      }
      if (args[1] != "new" || args.size() > 3)
      {
        PRINT_USAGE(USAGE_SAVINGS);
        return true;
      }
      uint32_t index = 0;
      const std::string address = m_savings->rpc().create_address(args.size() == 3 ? args[2] : std::string(), index);
      success_msg_writer() << index << "  " << address;
      return true;
    }
    if (sub == "refresh")
    {
      m_savings->rpc().refresh();
      show_savings_balance();
      return true;
    }
    if (sub == "history")
    {
      const std::vector<savings::monero_transfer> list = m_savings->rpc().get_transfers(true, true, true, true);
      if (list.empty())
      {
        message_writer() << tr("Nothing came into or went out of the savings account yet.");
        return true;
      }
      PAUSE_READLINE();
      for (const savings::monero_transfer &t : list)
      {
        const bool in = t.type == "in" || t.type == "pool" || t.type == "block";
        std::string when = t.height != 0 ? std::to_string(t.height) : std::string(tr("pending"));
        message_writer(in ? console_color_green : console_color_magenta, false)
          << boost::format("%8.8s %6.6s %25.25s %20.20s %s %s") % when % (in ? tr("in") : tr("out"))
             % tools::get_human_readable_timestamp(t.timestamp) % savings::print_monero_amount(t.amount) % t.txid
             % (in ? std::string() : std::string(tr("fee ")) + savings::print_monero_amount(t.fee));
      }
      return true;
    }
    if (sub == "send")
    {
      if (args.size() != 3)
      {
        PRINT_USAGE(USAGE_SAVINGS);
        return true;
      }
      const cryptonote::network_type monero_nettype = m_savings->config().monero_nettype;
      savings::monero_address_info info;
      if (!savings::parse_monero_address(args[1], monero_nettype, info))
      {
        fail_msg_writer() << tr("not a Monero address of this network: ") << args[1];
        return true;
      }
      {
        // and the other way round: a Rapd address of the checking account can be written like a Monero address
        cryptonote::address_parse_info rapd;
        if (cryptonote::get_account_address_from_str(rapd, m_wallet->nettype(), args[1]) && m_wallet->get_subaddress_index(rapd.address))
        {
          fail_msg_writer() << tr("That is a Rapd address of this wallet's checking account, which is written like a Monero address. Monero sent there would not be in checking and no wallet would show it.");
          fail_msg_writer() << tr("To move value from savings to checking, use to_checking: it swaps Monero for Rapd.");
          return true;
        }
      }
      const bool all = args[2] == "all";
      uint64_t amount = 0;
      if (!all && (!savings::parse_monero_amount(args[2], amount) || amount == 0))
      {
        fail_msg_writer() << tr("not an amount of Monero: ") << args[2];
        return true;
      }
      // made first, shown, then sent: the fee is Monero's and is not known before
      if (!all)
      {
        // one transaction: the one that was shown is the one that is sent
        const savings::monero_prepared plan = m_savings->rpc().prepare_transfer(args[1], amount);
        const std::string prompt = (boost::format(tr("Sending %s from savings to %s, with a Monero fee of %s. Is this okay?"))
            % xmr_text(plan.amount) % args[1] % xmr_text(plan.fee)).str();
        if (!command_line::is_yes(input_line(prompt, true)))
        {
          fail_msg_writer() << tr("nothing was sent");
          return true;
        }
        success_msg_writer(true) << tr("Monero transaction sent: ") << m_savings->rpc().relay(plan.metadata);
        return true;
      }
      const savings::monero_sent plan = m_savings->rpc().sweep_all(args[1], true);
      std::string prompt = (boost::format(tr("Sending %s from savings to %s, with a Monero fee of %s."))
          % xmr_text(plan.amount) % args[1] % xmr_text(plan.fee)).str();
      if (plan.txids.size() > 1)
        prompt += (boost::format(tr(" It takes %u transactions.")) % plan.txids.size()).str();
      prompt += std::string(" ") + tr("Is this okay?");
      if (!command_line::is_yes(input_line(prompt, true)))
      {
        fail_msg_writer() << tr("nothing was sent");
        return true;
      }
      const savings::monero_sent sent = m_savings->rpc().sweep_all(args[1], false);
      for (const std::string &txid : sent.txids)
        success_msg_writer(true) << tr("Monero transaction sent: ") << txid;
      return true;
    }
  }
  catch (const std::exception &e)
  {
    fail_msg_writer() << e.what();
    return true;
  }
  PRINT_USAGE(USAGE_SAVINGS);
  return true;
}
//----------------------------------------------------------------------------------------------------
// A Monero address of the savings account can be written like a Rapd address (subaddresses are, on the main
// network: both coins start them with 8). Rapd that is paid to one is on keys that only the Monero wallet has, and
// that wallet does not look at the Rapd chain. True, with a message, for such a destination of a Rapd payment.
bool simple_wallet::refuse_savings_address(const std::string &address)
{
  if (!m_savings || !m_savings->running())
    return false;
  try
  {
    if (!m_savings->rpc().is_own_address(address))
      return false;
  }
  catch (const std::exception &e)
  {
    MWARNING("could not ask the savings account whether " << address << " is its own: " << e.what());
    return false;
  }
  fail_msg_writer() << tr("That is a Monero address of this wallet's savings account, which is written like a Rapd address. Rapd sent there would not be in savings and no wallet would show it.");
  fail_msg_writer() << tr("To move value from checking to savings, use to_savings: it swaps Rapd for Monero.");
  return true;
}
//----------------------------------------------------------------------------------------------------
std::string simple_wallet::swaps_file() const
{
  return m_wallet->get_wallet_file() + ".swaps";
}
//----------------------------------------------------------------------------------------------------
bool simple_wallet::read_swaps_file(std::string &blob)
{
  std::string data;
  boost::system::error_code ec;
  if (!boost::filesystem::exists(swaps_file(), ec))
    return false;
  if (!savings::read_file(swaps_file(), data))
    throw std::runtime_error("could not read " + swaps_file());
  blob = m_wallet->decrypt_with_view_secret_key(data);
  return true;
}
//----------------------------------------------------------------------------------------------------
void simple_wallet::write_swaps_file(const std::string &blob)
{
  // whoever reads the file learns the trades, their amounts and addresses: it is encrypted as the wallet's own data is
  if (!savings::write_file_durably(swaps_file(), m_wallet->encrypt_with_view_secret_key(blob)))
    throw std::runtime_error("could not write " + swaps_file());
}
//----------------------------------------------------------------------------------------------------
// Gets the Haveno daemon's account ready. The wallet's keys must be unlocked, and the savings account open.
// The daemon's account holds its keys and its Monero wallet, the swap wallet. A daemon that has none yet gets one
// whose Monero wallet is made from this wallet's keys, as the savings account is. A daemon that was started again
// has its account closed, and it is opened again here. Then the daemon has to find its network and its wallet.
// False, with a message, when the account cannot be used now; throws when the daemon does not answer.
bool simple_wallet::ready_haveno_account(swaps::haveno_api &haveno)
{
  const crypto::secret_key &spend = m_wallet->get_account().get_keys().m_spend_secret_key;
  const epee::wipeable_string account_password = savings::derive_secret_text(spend, "Haveno account password");
  const std::string account_password_str(account_password.data(), account_password.size());
  const cryptonote::network_type monero_nettype = savings::monero_nettype_for(m_wallet->nettype());
  const savings::monero_keys swap_keys = savings::derive_monero_keys(spend, savings::monero_wallet_kind::swap, monero_nettype);
  if (!haveno.account_exists())
  {
    epee::wipeable_string words;
    if (!savings::monero_seed_words(swap_keys, words))
      throw std::runtime_error("the swap wallet's seed could not be made");
    // The swap wallet reads the Monero chain from where the savings account reads it: its first Monero came out of
    // savings, or came after savings were there. A wallet that makes the account anew (on another computer, or
    // after the daemon's data folder was lost) so finds what an earlier account left in the swap wallet.
    uint64_t height = m_savings->rpc().get_height();
    height = height > 10 ? height - 10 : 0;
    uint64_t savings_from = 0;
    if (m_savings->read_from_height(savings_from) && savings_from < height)
      height = savings_from;
    message_writer() << (boost::format(tr("Making this wallet's account in the Haveno daemon (its Monero wallet is the swap wallet, read from block %lu of the Monero chain on)...")) % height).str();
    haveno.create_account_from_seed(account_password_str, std::string(words.data(), words.size()), height);
  }
  else if (!haveno.is_account_open())
  {
    try
    {
      haveno.open_account(account_password_str);
    }
    catch (const swaps::swap_error &e)
    {
      if (e.no_connection)
        throw;
      fail_msg_writer() << tr("The Haveno daemon has an account that this wallet cannot open: ") << e.what();
      fail_msg_writer() << tr("It was made by another wallet or in Haveno itself. Open it there, or give the daemon a data folder of its own for this wallet.");
      return false;
    }
  }
  // the daemon is ready when it has found its network and its wallet
  bool told = false;
  const time_t deadline = time(NULL) + 600;
  // Ctrl-C ends the wait. A swap that is being followed is already watching for it.
  const bool was_watching = m_in_swap_watch.exchange(true);
  if (!was_watching)
    m_swap_interrupted = false;
  const epee::scope_guard watch_guard([&](){ m_in_swap_watch = was_watching; });
  while (!haveno.is_app_initialized())
  {
    if (!told)
      message_writer() << tr("Waiting for the Haveno daemon to find its network (Ctrl-C to stop waiting)...");
    told = true;
    if (m_swap_interrupted || time(NULL) > deadline)
    {
      fail_msg_writer() << tr("The Haveno daemon is not ready yet.");
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
  }

  // An account that the daemon made itself, or that was made in Haveno, has a swap wallet with a seed of its own.
  if (!m_haveno_foreign_account_told && haveno.get_primary_address() != savings::monero_address(swap_keys, monero_nettype))
  {
    m_haveno_foreign_account_told = true;
    message_writer(console_color_yellow, false) << tr("The Haveno daemon's Monero wallet (the swap wallet) was not made from this wallet's keys: this wallet's seed does not restore it. Its seed is in Haveno. (A daemon that is started with --passwordRequired=true lets the wallet make it.)");
  }
  return true;
}
//----------------------------------------------------------------------------------------------------
// With `daemon_needed` the Haveno daemon is asked each time whether its account is still open: it may have been
// started again since the last command.
bool simple_wallet::connect_swaps(bool daemon_needed)
{
  if (m_swap_engine && !daemon_needed)
    return true;
  if (!swaps::swaps_built())
  {
    fail_msg_writer() << tr("This wallet program was built without swaps: they need gRPC and protobuf when the program is built (docs/SAVINGS.md).");
    return false;
  }
  if (!savings_possible(false) || !savings_ready())
    return false;
  if (m_swap_engine)
  {
    try
    {
      return ready_haveno_account(*m_haveno);
    }
    catch (const std::exception &e)
    {
      fail_msg_writer() << tr("Swaps are not available: ") << e.what();
      return false;
    }
  }
  epee::wipeable_string api_password = m_haveno_password;
  if (api_password.empty())
    if (const char *env = getenv("RAPIDLY_HAVENO_PASSWORD"))
      api_password = epee::wipeable_string(env, strlen(env));
  if (api_password.empty())
  {
    fail_msg_writer() << tr("Swaps go through a Haveno daemon on this computer, and the wallet needs its API password.");
    fail_msg_writer() << tr("Start the wallet with --haveno-password-file <file>, or set RAPIDLY_HAVENO_PASSWORD (and --haveno-address if it is not 127.0.0.1:9998). docs/SAVINGS.md says how the daemon is started.");
    return false;
  }
  try
  {
    std::unique_ptr<swaps::haveno_api> haveno = swaps::make_haveno_client(m_haveno_address, std::string(api_password.data(), api_password.size()), m_haveno_allow_remote);
    const std::string version = haveno->get_version();
    if (!ready_haveno_account(*haveno))
      return false;

    m_swap_checking.reset(new swap_checking(*m_wallet, m_swap_confirmations));
    m_swap_savings.reset(new swap_savings(*m_savings));
    swaps::swap_settings settings;
    settings.keep_in_swap_wallet = m_swap_keep;
    std::unique_ptr<swaps::swap_engine> engine(new swaps::swap_engine(*haveno, *m_swap_checking, m_swap_savings.get(), settings,
        [this](const std::string &blob) { write_swaps_file(blob); }));
    std::string blob;
    if (read_swaps_file(blob) && !engine->load(blob))
      throw std::runtime_error("the file of this wallet's swaps is not understood: " + swaps_file());
    m_haveno = std::move(haveno);
    m_swap_engine = std::move(engine);
    message_writer() << tr("Connected to the Haveno daemon, version ") << version;
    return true;
  }
  catch (const std::exception &e)
  {
    m_swap_engine.reset();
    m_swap_savings.reset();
    m_swap_checking.reset();
    m_haveno.reset();
    fail_msg_writer() << tr("Swaps are not available: ") << e.what();
    return false;
  }
}
//----------------------------------------------------------------------------------------------------
void simple_wallet::print_swap(const swaps::swap_record &r)
{
  const bool to_savings = r.get_direction() == swaps::direction::to_savings;
  const uint64_t traded = r.trade_xmr != 0 ? r.trade_xmr : r.xmr_amount;
  std::string line = (boost::format("%3u  %-11s %-5s %s") % r.number % (to_savings ? tr("to savings") : tr("to checking"))
      % (r.maker ? tr("offer") : tr("take")) % xmr_text(traded)).str();
  if (r.rapd_amount != 0)
    line += std::string(tr(" for ")) + print_money(r.rapd_amount) + " Rapd";
  else if (!r.price.empty())
    line += std::string(tr(" at ")) + r.price + tr(" Rapd per XMR");
  else if (r.market_price)
    line += tr(" at the market's price");
  line += std::string("  [") + swaps::state_name(r.get_state()) + "]";
  const swaps::swap_state s = r.get_state();
  message_writer(s == swaps::swap_state::done ? console_color_green : s == swaps::swap_state::attention || s == swaps::swap_state::failed ? console_color_red : console_color_default, false) << line;
  if (!r.offer_id.empty())
    message_writer() << "     " << tr("Haveno trade ") << r.offer_id << (r.challenge.empty() || !r.maker ? std::string() : std::string(tr(", passphrase ")) + r.challenge);
  if (!r.pay_txid.empty())
    message_writer() << "     " << tr("paid with ") << r.pay_txid;
  if (!to_savings && !r.receive_address.empty() && !swaps::is_final(s))
    message_writer() << "     " << tr("the Rapd comes in at ") << r.receive_address;
  if (!r.note.empty())
    message_writer() << "     " << r.note;
}
//----------------------------------------------------------------------------------------------------
// Goes on with the swaps until none can go on by itself, or, with `follow`, until they are done or Ctrl-C.
void simple_wallet::run_swaps(uint32_t only_number, bool follow)
{
  m_swap_interrupted = false;
  m_in_swap_watch = true;
  const epee::scope_guard watch_guard([&](){ m_in_swap_watch = false; });
  std::map<uint32_t, std::string> last_status;
  bool told = false, any_error = false, account_refused = false;
  while (true)
  {
    // A Haveno daemon that was started again while its swaps are followed has its account closed, and no step can
    // be made until it is open again. (An account that could not be opened is not tried again and again.)
    if (any_error && !account_refused)
    {
      try
      {
        if (!m_haveno->is_account_open())
        {
          message_writer() << tr("The Haveno daemon was started again: opening its account...");
          if (ready_haveno_account(*m_haveno))
            message_writer() << tr("The Haveno daemon is ready again.");
          else
            account_refused = true;
        }
      }
      catch (const std::exception &)
      {
        // it does not answer: the steps say so
      }
      if (m_swap_interrupted)
        break;
    }
    any_error = false;
    bool any_unfinished = false, any_changed = false;
    std::vector<uint32_t> numbers;
    for (const swaps::swap_record &r : m_swap_engine->records())
      numbers.push_back(r.number);
    for (uint32_t number : numbers)
    {
      swaps::swap_record *r = m_swap_engine->find(number);
      if (!r || (only_number != 0 && number != only_number))
        continue;
      // a swap that waits for the user is left alone, but for one in a dispute: the step says how the dispute stands
      if (swaps::is_final(r->get_state()) || (r->get_state() == swaps::swap_state::attention && !r->disputed))
        continue;
      const swaps::step_result res = m_swap_engine->step(*r);
      if (res.status != last_status[number])
      {
        const swaps::swap_state s = r->get_state();
        message_writer(s == swaps::swap_state::done ? console_color_green : s == swaps::swap_state::attention || s == swaps::swap_state::failed ? console_color_red : console_color_default, false)
          << (boost::format(tr("Swap %u: %s")) % number % res.status).str();
        last_status[number] = res.status;
      }
      // A swap that ended without a trade may have left its deposit in the swap wallet: it goes back to savings
      // (but for what other swaps wait for there, and what --swap-keep-xmr keeps).
      if (r->get_state() == swaps::swap_state::failed || r->get_state() == swaps::swap_state::canceled)
      {
        try
        {
          for (const std::string &txid : m_swap_engine->sweep_to_savings())
            message_writer() << (boost::format(tr("Swap %u: what was free in the swap wallet moved back to savings with the Monero transaction %s")) % number % txid).str();
        }
        catch (const std::exception &e)
        {
          message_writer(console_color_yellow, false) << (boost::format(tr("Swap %u: what is in the swap wallet could not be moved back to savings now (\"swap sweep\" tries again): %s")) % number % e.what()).str();
        }
      }
      any_changed = any_changed || res.changed;
      any_error = any_error || res.error;
      if (!swaps::is_final(r->get_state()) && r->get_state() != swaps::swap_state::attention)
        any_unfinished = true;
    }
    if (!any_unfinished || m_swap_interrupted)
      break;
    if (any_changed)
      continue;
    if (!follow)
      break;
    if (!told)
      message_writer() << tr("Following the swap. Ctrl-C stops following: the swap is kept, and \"swap resume\" goes on with it. Keep the Haveno daemon running.");
    told = true;
    for (int i = 0; i < 50 && !m_swap_interrupted; ++i)
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    if (m_swap_interrupted)
      break;
  }
  if (m_swap_interrupted)
    message_writer() << tr("Not following any more. \"swap\" shows where the swaps are, \"swap resume\" goes on.");
}
//----------------------------------------------------------------------------------------------------
bool simple_wallet::start_swap(swaps::direction dir, const std::vector<std::string> &args)
{
  const char *usage = dir == swaps::direction::to_savings ? USAGE_TO_SAVINGS : USAGE_TO_CHECKING;
  if (args.empty())
  {
    PRINT_USAGE(usage);
    return true;
  }
  // a private offer's passphrase is several words: all that follows the offer's id
  std::string challenge;
  for (size_t i = 2; i < args.size(); ++i)
    challenge += (i == 2 ? "" : " ") + args[i];
  uint64_t amount = 0;
  if (!savings::parse_monero_amount(args[0], amount) || amount == 0)
  {
    fail_msg_writer() << tr("not an amount of Monero: ") << args[0];
    return true;
  }
  CHECK_IF_BACKGROUND_SYNCING("cannot swap");
  if (!try_connect_to_daemon() || !swap_node_trusted(*m_wallet))
    return true;
  SCOPED_WALLET_UNLOCK();
  // payments that come in while the swap is followed need the password again (wallet2 asks for it by itself)
  if (pwd_container)
    m_swap_password = pwd_container->password();
  const epee::scope_guard password_guard([this](){ m_swap_password = boost::none; });
  if (!connect_swaps())
    return true;
  try
  {
    const std::vector<swaps::offer_info> offers = m_swap_engine->offers(dir);
    const swaps::offer_info *offer = nullptr;
    if (args.size() >= 2)
    {
      for (const swaps::offer_info &o : offers)
        if (o.id == args[1])
          offer = &o;
      if (!offer)
      {
        fail_msg_writer() << tr("there is no such offer: ") << args[1] << tr(" (\"swap offers\" lists them)");
        return true;
      }
    }
    else
    {
      // the best price among the open offers that this amount fits
      for (const swaps::offer_info &o : offers)
        if (!o.is_private_offer && amount >= o.min_amount && amount <= o.amount)
        {
          offer = &o;
          break;
        }
      if (!offer)
      {
        if (offers.empty())
          fail_msg_writer() << tr("Nobody on this Haveno network offers that trade right now. \"swap offer\" makes an offer of your own, which waits for somebody to take it.");
        else
          fail_msg_writer() << tr("No open offer fits that amount: \"swap offers\" lists them with their amounts.");
        return true;
      }
    }
    if (amount < offer->min_amount || amount > offer->amount)
    {
      fail_msg_writer() << (boost::format(tr("the offer is for %s to %s")) % xmr_text(offer->min_amount) % xmr_text(offer->amount)).str();
      return true;
    }
    if (offer->is_private_offer && challenge.empty())
    {
      fail_msg_writer() << tr("This offer is private: give the passphrase that its maker gave you, after the offer's id.");
      return true;
    }
    uint64_t rapd = 0;
    if (!savings::rapd_for_monero(amount, offer->price, CRYPTONOTE_DISPLAY_DECIMAL_POINT, dir == swaps::direction::to_savings, rapd))
    {
      fail_msg_writer() << tr("the offer's price is not understood: ") << offer->price;
      return true;
    }
    const uint64_t deposit = swaps::swap_engine::funds_to_take(dir, *offer, amount);
    // an offer that asks no deposit of its buyer has its maker pay Haveno's fee for both
    const uint64_t fee = dir == swaps::direction::to_savings && !(offer->buyer_security_deposit_pct > 0) ? 0 : savings::part_of_amount(amount, offer->taker_fee_pct);
    if (dir == swaps::direction::to_savings)
    {
      message_writer() << (boost::format(tr("From checking to savings: %s Rapd for %s, at %s Rapd per XMR%s.")) % print_money(rapd) % xmr_text(amount) % offer->price
          % (offer->use_market_based_price ? tr(" (the offer follows the market: the price is fixed when the trade starts)") : "")).str();
      if (deposit == 0)
        message_writer() << tr("This offer asks no deposit of you: its maker pays Haveno's fee.");
      else
        message_writer() << (boost::format(tr("While the trade runs, %s of your savings wait in the swap wallet as a deposit. Haveno's fee of about %s is taken from it, the rest comes back."))
            % xmr_text(deposit) % xmr_text(fee)).str();
      message_writer() << tr("The Rapd is paid when the seller's Monero is locked in the trade, which takes about 20 minutes. The payment costs what any Rapd payment costs.");
    }
    else
    {
      message_writer() << (boost::format(tr("From savings to checking: %s for %s Rapd, at %s Rapd per XMR%s.")) % xmr_text(amount) % print_money(rapd) % offer->price
          % (offer->use_market_based_price ? tr(" (the offer follows the market: the price is fixed when the trade starts)") : "")).str();
      message_writer() << (boost::format(tr("%s move from savings to the swap wallet: the amount, a deposit that comes back, and Haveno's fee of about %s."))
          % xmr_text(deposit) % xmr_text(fee)).str();
      message_writer() << tr("The Monero is released to the buyer when their Rapd has come in and is settled.");
    }
    if (!command_line::is_yes(input_line(tr("Is this okay?"), true)))
    {
      fail_msg_writer() << tr("no swap was started");
      return true;
    }
    swaps::take_params p;
    p.dir = dir;
    p.offer_id = offer->id;
    p.xmr_amount = amount;
    p.challenge = challenge;
    const uint32_t number = m_swap_engine->take(p).number;
    success_msg_writer() << (boost::format(tr("Swap %u is started.")) % number).str();
    run_swaps(number, true);
  }
  catch (const std::exception &e)
  {
    fail_msg_writer() << e.what();
  }
  return true;
}
//----------------------------------------------------------------------------------------------------
bool simple_wallet::to_savings_cmd(const std::vector<std::string> &args)
{
  return start_swap(swaps::direction::to_savings, args);
}
//----------------------------------------------------------------------------------------------------
bool simple_wallet::to_checking_cmd(const std::vector<std::string> &args)
{
  return start_swap(swaps::direction::to_checking, args);
}
//----------------------------------------------------------------------------------------------------
bool simple_wallet::swap_cmd(const std::vector<std::string> &args)
{
  if (!m_wallet)
  {
    fail_msg_writer() << tr("wallet is null");
    return true;
  }
  const std::string sub = args.empty() ? std::string("list") : args[0];
  static const std::set<std::string> known{"list", "offers", "offer", "resume", "step", "cancel", "abandon", "repay", "dispute", "sweep", "wallet"};
  if (known.count(sub) == 0)
  {
    PRINT_USAGE(USAGE_SWAP);
    return true;
  }
  CHECK_IF_BACKGROUND_SYNCING("cannot swap");

  // the list alone needs no Haveno daemon
  if (sub == "list" && !m_swap_engine)
  {
    if (args.size() > 2 || (args.size() == 2 && args[1] != "all"))
    {
      PRINT_USAGE(USAGE_SWAP);
      return true;
    }
    LOCK_IDLE_SCOPE();
    try
    {
      std::string blob;
      std::unique_ptr<swaps::haveno_api> none = swaps::make_disconnected_haveno();
      swap_checking checking(*m_wallet, m_swap_confirmations);
      swaps::swap_engine engine(*none, checking, nullptr, swaps::swap_settings(), nullptr);
      if (!read_swaps_file(blob) || !engine.load(blob) || engine.records().empty())
      {
        message_writer() << tr("This wallet has made no swaps. \"to_savings <XMR amount>\" moves value from checking (Rapd) to savings (Monero), \"to_checking <XMR amount>\" back.");
        return true;
      }
      const bool all = args.size() == 2;
      for (const swaps::swap_record &r : engine.records())
        if (all || !swaps::is_final(r.get_state()))
          print_swap(r);
      if (!all && !engine.has_unfinished())
        message_writer() << tr("No swap is running. \"swap list all\" shows the ones that ended.");
      else
        message_writer() << tr("(as the wallet knew them last: \"swap resume\" asks the Haveno daemon and goes on)");
    }
    catch (const std::exception &e)
    {
      fail_msg_writer() << e.what();
    }
    return true;
  }

  if (!try_connect_to_daemon())
    return true;
  SCOPED_WALLET_UNLOCK();
  if (pwd_container)
    m_swap_password = pwd_container->password();
  const epee::scope_guard password_guard([this](){ m_swap_password = boost::none; });
  // the list is what the wallet knows: it is shown also when the daemon does not answer
  if (!connect_swaps(sub != "list"))
    return true;
  try
  {
    if (sub == "list")
    {
      const bool all = args.size() == 2 && args[1] == "all";
      bool any = false;
      for (const swaps::swap_record &r : m_swap_engine->records())
        if (all || !swaps::is_final(r.get_state()))
        {
          print_swap(r);
          any = true;
        }
      if (!any)
        message_writer() << tr("No swap is running.") << (m_swap_engine->records().empty() ? "" : tr(" \"swap list all\" shows the ones that ended."));
      return true;
    }
    if (sub == "wallet")
    {
      const swaps::xmr_balances b = m_haveno->get_balances();
      success_msg_writer() << tr("Swap wallet (the Haveno daemon's Monero wallet): ") << m_haveno->get_primary_address();
      success_msg_writer() << tr("Balance: ") << xmr_text(b.balance) << tr(", free: ") << xmr_text(b.available) << tr(", on its way: ") << xmr_text(b.pending)
        << tr(", in offers: ") << xmr_text(b.reserved_offer) << tr(", in trades: ") << xmr_text(b.reserved_trade);
      return true;
    }
    if (sub == "sweep")
    {
      const std::vector<std::string> txids = m_swap_engine->sweep_to_savings();
      if (txids.empty())
        message_writer() << tr("Nothing in the swap wallet is free to move to savings.");
      for (const std::string &txid : txids)
        success_msg_writer(true) << tr("Moved to savings with the Monero transaction ") << txid;
      return true;
    }
    if (sub == "offers")
    {
      if (args.size() > 2 || (args.size() == 2 && args[1] != "to_savings" && args[1] != "to_checking"))
      {
        PRINT_USAGE(USAGE_SWAP);
        return true;
      }
      for (const swaps::direction dir : {swaps::direction::to_savings, swaps::direction::to_checking})
      {
        const bool to_savings = dir == swaps::direction::to_savings;
        if (args.size() == 2 && (args[1] == "to_savings") != to_savings)
          continue;
        const std::vector<swaps::offer_info> offers = m_swap_engine->offers(dir);
        message_writer(console_color_white, true) << (to_savings ? tr("Offers that to_savings can take (they sell Monero for Rapd), the cheapest first:")
            : tr("Offers that to_checking can take (they buy Monero with Rapd), the best paying first:"));
        if (offers.empty())
          message_writer() << tr("  none");
        for (const swaps::offer_info &o : offers)
        {
          std::string amount = o.min_amount == o.amount ? xmr_text(o.amount) : savings::print_monero_amount(o.min_amount) + " - " + xmr_text(o.amount);
          std::string notes;
          if (to_savings && !(o.buyer_security_deposit_pct > 0))
            notes += tr(" no deposit");
          else
            notes += (boost::format(tr(" deposit %.0f%%")) % ((to_savings ? o.buyer_security_deposit_pct : o.seller_security_deposit_pct) * 100)).str();
          if (o.is_private_offer)
            notes += tr(" private");
          if (o.use_market_based_price)
            notes += tr(" market");
          message_writer() << "  " << o.id << "  " << amount << tr("  at ") << o.price << tr(" Rapd per XMR ") << notes;
        }
      }
      return true;
    }
    if (sub == "offer")
    {
      if (args.size() < 4 || (args[1] != "to_savings" && args[1] != "to_checking"))
      {
        PRINT_USAGE(USAGE_SWAP);
        return true;
      }
      if (!swap_node_trusted(*m_wallet))
        return true;
      swaps::make_params p;
      p.dir = args[1] == "to_savings" ? swaps::direction::to_savings : swaps::direction::to_checking;
      if (!savings::parse_monero_amount(args[2], p.xmr_amount) || p.xmr_amount == 0)
      {
        fail_msg_writer() << tr("not an amount of Monero: ") << args[2];
        return true;
      }
      uint64_t rapd = 0;
      if (!savings::rapd_for_monero(p.xmr_amount, args[3], CRYPTONOTE_DISPLAY_DECIMAL_POINT, p.dir == swaps::direction::to_savings, rapd) || rapd == 0)
      {
        fail_msg_writer() << tr("not a price (Rapd for one Monero): ") << args[3];
        return true;
      }
      p.price = args[3];
      for (size_t i = 4; i < args.size(); ++i)
      {
        const std::string &a = args[i];
        if (a == "nodeposit")
          p.no_deposit = true;
        else if (a == "private")
          p.private_offer = true;
        else if (a.compare(0, 4, "min=") == 0)
        {
          if (!savings::parse_monero_amount(a.substr(4), p.min_xmr_amount) || p.min_xmr_amount == 0)
          {
            fail_msg_writer() << tr("not an amount of Monero: ") << a.substr(4);
            return true;
          }
        }
        else if (a.compare(0, 8, "deposit=") == 0)
        {
          try { p.deposit_pct = boost::lexical_cast<double>(a.substr(8)) / 100.0; }
          catch (const boost::bad_lexical_cast &) { fail_msg_writer() << tr("not a percentage: ") << a.substr(8); return true; }
        }
        else
        {
          PRINT_USAGE(USAGE_SWAP);
          return true;
        }
      }
      const bool to_savings = p.dir == swaps::direction::to_savings;
      const uint64_t deposit = swaps::swap_engine::funds_to_make(p);
      message_writer() << (boost::format(to_savings ? tr("An offer to buy %s for %s Rapd (%s Rapd per XMR).") : tr("An offer to sell %s for %s Rapd (%s Rapd per XMR)."))
          % xmr_text(p.xmr_amount) % print_money(rapd) % p.price).str();
      message_writer() << (boost::format(tr("Up to %s move from savings to the swap wallet and wait there while the offer is open%s. What is not used comes back."))
          % xmr_text(deposit) % (to_savings ? tr(" (a deposit and Haveno's fee)") : tr(" (the amount, a deposit and Haveno's fee)"))).str();
      if (p.no_deposit)
        message_writer() << tr("Its taker needs no Monero: you pay Haveno's fee for both. Such an offer is private: you get a passphrase to give to the taker.");
      message_writer() << tr("The offer waits until somebody takes it. The wallet has to be open with \"swap resume\" for the trade to go on, and the Haveno daemon has to run.");
      if (!command_line::is_yes(input_line(tr("Is this okay?"), true)))
      {
        fail_msg_writer() << tr("no offer was made");
        return true;
      }
      const uint32_t number = m_swap_engine->make(p).number;
      success_msg_writer() << (boost::format(tr("Swap %u is started.")) % number).str();
      run_swaps(number, true);
      return true;
    }
    if (sub == "resume" || sub == "step")
    {
      uint32_t number = 0;
      if (args.size() > 2 || (args.size() == 2 && (sub == "step" || !epee::string_tools::get_xtype_from_string(number, args[1]) || !m_swap_engine->find(number))))
      {
        fail_msg_writer() << tr("no such swap");
        return true;
      }
      if (!m_swap_engine->has_unfinished())
      {
        message_writer() << tr("No swap is running.");
        return true;
      }
      run_swaps(number, sub == "resume");
      return true;
    }
    // the rest names one swap
    uint32_t number = 0;
    swaps::swap_record *r = nullptr;
    if (args.size() != 2 || !epee::string_tools::get_xtype_from_string(number, args[1]) || !(r = m_swap_engine->find(number)))
    {
      fail_msg_writer() << tr("no such swap: give its number as \"swap list\" shows it");
      return true;
    }
    if (sub == "cancel")
    {
      m_swap_engine->cancel(*r);
      success_msg_writer() << (boost::format(tr("Swap %u: %s")) % number % r->note).str();
      const std::vector<std::string> txids = m_swap_engine->sweep_to_savings();
      for (const std::string &txid : txids)
        success_msg_writer() << tr("Its deposit moved back to savings with the Monero transaction ") << txid;
      return true;
    }
    if (sub == "abandon")
    {
      if (swaps::is_final(r->get_state()))
      {
        fail_msg_writer() << tr("this swap has ended");
        return true;
      }
      print_swap(*r);
      message_writer(console_color_red, true) << tr("The wallet will do nothing more for this swap: it will not pay, not confirm a payment and not move the Monero to savings.");
      message_writer() << tr("The trade itself is not ended by this. If the Haveno daemon still has it, it has to be finished in Haveno by hand, or it goes to the arbitrator when its time is over.");
      if (!command_line::is_yes(input_line(tr("Set this swap aside?"), true)))
        return true;
      m_swap_engine->abandon(*r);
      success_msg_writer() << (boost::format(tr("Swap %u: %s")) % number % r->note).str();
      return true;
    }
    if (sub == "repay")
    {
      if (r->get_state() != swaps::swap_state::attention || r->pay_txid.empty())
      {
        fail_msg_writer() << tr("this swap has no payment that is missing");
        return true;
      }
      message_writer(console_color_red, true) << (boost::format(tr("The payment %s of %s Rapd was made for this swap. If it reached the network after all, paying again pays twice.")) % r->pay_txid % print_money(r->rapd_amount)).str();
      if (!command_line::is_yes(input_line(tr("Look for it once more, and pay again only if neither the wallet nor its node knows it?"), true)))
        return true;
      m_swap_engine->forget_payment(*r);
      run_swaps(number, true);
      return true;
    }
    if (sub == "dispute")
    {
      if (r->offer_id.empty() || swaps::is_final(r->get_state()))
      {
        fail_msg_writer() << tr("this swap has no trade that runs");
        return true;
      }
      message_writer() << tr("A dispute hands the trade to the arbitrator of the Haveno network, who decides who gets the Monero that is locked in it. You talk to them in Haveno itself.");
      if (!command_line::is_yes(input_line(tr("Open a dispute for this trade?"), true)))
        return true;
      m_haveno->open_dispute(r->offer_id);
      success_msg_writer() << tr("The dispute is opened. Open Haveno to follow it.");
      return true;
    }
  }
  catch (const std::exception &e)
  {
    fail_msg_writer() << e.what();
  }
  return true;
}
