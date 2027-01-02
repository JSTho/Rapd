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

// The staking wallets of the wallet (part of simplewallet.cpp).
//
// A deposit names the address that the validator pays out to, and that address is public from
// then on. So the wallet does not stake from itself: every validator that it stakes for gets a
// staking wallet of its own, an ordinary wallet whose seed is made from this wallet's spend key
// and the validator's public key (savings/staking_keys.h). `stake` moves the coins there with a
// private payment and makes the deposit from there, so the deposit publishes the staking
// wallet's address and never this wallet's, and the payout addresses of two validators of one
// person have nothing in common.
//
// A staking wallet is a wallet file beside the main wallet's, <wallet file>.staking.<tag>, with a
// password that is made from the main spend key. It is opened for the length of a command, one
// at a time.

namespace
{
  // in the main wallet's file: the staking wallets that it has, "<validator>:<address>;...". It only spares the
  // password where nothing secret is asked for (validator_status); the files are what counts.
  const char * const STAKING_ATTR_LIST = "staking.wallets";
  // in a staking wallet's file: its validator's public key
  const char * const STAKING_ATTR_VALIDATOR = "staking.validator";
  // the tax that a deposit may pay on the coins it spends: for this long at rest in the staking wallet
  const uint64_t STAKING_TAX_ALLOWANCE_SECONDS = 86400;
  // the fee that a deposit may pay: that of a transaction with this many inputs and this much in its extra field
  // (a deposit names the validator's key, the payout address and a signature: under 2000 bytes)
  const int STAKING_FEE_ALLOWANCE_INPUTS = 2;
  const size_t STAKING_FEE_ALLOWANCE_EXTRA = 2000;

  bool staking_parse_validator(const std::string &hex, pos::validator_public_key &validator)
  {
    std::string bin;
    if (hex.size() != 2 * sizeof(validator.data) || !epee::string_tools::parse_hexstr_to_binbuff(hex, bin) || bin.size() != sizeof(validator.data))
      return false;
    memcpy(validator.data, bin.data(), sizeof(validator.data));
    return true;
  }

  bool staking_same_login(const std::optional<epee::net_utils::http::login> &a, const std::optional<epee::net_utils::http::login> &b)
  {
    if (!a || !b)
      return !a && !b;
    return a->username == b->username && a->password == b->password;
  }

  // a staking wallet is stored when the command is done with it
  struct staking_saver
  {
    tools::wallet2 &w;
    explicit staking_saver(tools::wallet2 &w): w(w) {}
    ~staking_saver()
    {
      try { w.store(); }
      catch (const std::exception &e) { fail_msg_writer() << sw::tr("The staking wallet could not be saved: ") << e.what(); }
    }
  };

  // The public keys of all validators start with the same digits, which say what kind of key it is. Those after them tell
  // the validators apart.
  const size_t STAKING_SAME_DIGITS = 16;

  std::string staking_short(const std::string &validator_hex)
  {
    return validator_hex.size() < STAKING_SAME_DIGITS + 12 ? validator_hex : "..." + validator_hex.substr(STAKING_SAME_DIGITS, 12) + "...";
  }

  // What is on its way to a staking wallet: payments to it that are in the daemon's pool and in no block yet.
  // They are not part of what the wallet holds.
  uint64_t staking_on_the_way(const tools::wallet2 &w)
  {
    std::list<std::pair<crypto::hash, tools::wallet2::pool_payment_details>> payments;
    w.get_unconfirmed_payments(payments, boost::optional<uint32_t>(0));
    uint64_t sum = 0;
    for (const auto &payment: payments)
    {
      if (!payment.second.m_double_spend_seen)
        sum += payment.second.m_pd.m_amount;
    }
    return sum;
  }

  // While a staking wallet reads the chain: Ctrl-C ends the reading (the wallet stops after the blocks that it
  // has fetched), and a long reading tells where it is.
  struct staking_reader: public tools::i_wallet2_callback
  {
    tools::wallet2 &w;
    const std::atomic<bool> &interrupted;
    const uint64_t target;
    time_t next_note;
    staking_reader(tools::wallet2 &w, const std::atomic<bool> &interrupted, uint64_t target):
      w(w), interrupted(interrupted), target(target), next_note(time(NULL) + 3)
    {
      w.callback(this);
    }
    ~staking_reader()
    {
      w.callback(nullptr);
    }
    virtual void on_new_block(uint64_t height, const cryptonote::block &block) override
    {
      if (interrupted.load(std::memory_order_relaxed))
      {
        w.stop();
        return;
      }
      const time_t now = time(NULL);
      if (now >= next_note && target > height)
      {
        next_note = now + 10;
        message_writer() << boost::format(sw::tr("  reading the chain for the staking wallet: block %u of %u (Ctrl-C ends the reading)")) % height % target;
      }
    }
  };
}

struct simple_wallet::staking_ref
{
  pos::validator_public_key validator;
  std::string validator_hex;
  std::string address;
};
//----------------------------------------------------------------------------------------------------
bool simple_wallet::staking_possible(bool quiet)
{
  const char *why = nullptr;
  if (m_wallet->watch_only())
    why = tr("a watch-only wallet has no spend key to make staking wallets from");
  else if (m_wallet->get_multisig_status().multisig_is_active)
    why = tr("a multisig wallet has no staking wallets");
  else if (m_wallet->key_on_device())
    why = tr("a wallet on a hardware device has no staking wallets");
  else if (m_wallet->is_background_wallet() || m_wallet->is_background_syncing())
    why = tr("a background wallet has no staking wallets");
  if (why && !quiet)
    fail_msg_writer() << why;
  return why == nullptr;
}
//----------------------------------------------------------------------------------------------------
// The main wallet's spend key, which the staking wallets are made from. False while the keys are locked: what
// is in memory then is not the key, and a wallet made from it would be another one.
bool simple_wallet::staking_main_key(crypto::secret_key &spend)
{
  const cryptonote::account_keys &keys = m_wallet->get_account().get_keys();
  crypto::public_key pub;
  if (!crypto::secret_key_to_public_key(keys.m_spend_secret_key, pub) || pub != keys.m_account_address.m_spend_public_key)
  {
    fail_msg_writer() << tr("the wallet's keys are locked: the staking wallets cannot be opened");
    return false;
  }
  spend = keys.m_spend_secret_key;
  return true;
}
//----------------------------------------------------------------------------------------------------
std::string simple_wallet::staking_file(const std::string &tag) const
{
  return m_wallet->get_wallet_file() + ".staking." + tag;
}
//----------------------------------------------------------------------------------------------------
// The staking wallets that the main wallet remembers (no key is needed for this).
std::vector<simple_wallet::staking_ref> simple_wallet::staking_known() const
{
  std::vector<staking_ref> list;
  std::string text;
  if (!m_wallet->get_attribute(STAKING_ATTR_LIST, text))
    return list;
  std::vector<std::string> entries;
  boost::split(entries, text, boost::is_any_of(";"), boost::token_compress_on);
  for (const std::string &entry: entries)
  {
    const size_t colon = entry.find(':');
    staking_ref r;
    if (colon == std::string::npos || !staking_parse_validator(entry.substr(0, colon), r.validator))
      continue;
    r.validator_hex = entry.substr(0, colon);
    r.address = entry.substr(colon + 1);
    list.push_back(r);
  }
  return list;
}
//----------------------------------------------------------------------------------------------------
void simple_wallet::staking_remember(std::vector<staking_ref> &list)
{
  std::sort(list.begin(), list.end(), [](const staking_ref &a, const staking_ref &b) { return a.validator_hex < b.validator_hex; });
  std::string text;
  for (const staking_ref &r: list)
    text += (text.empty() ? "" : ";") + r.validator_hex + ":" + r.address;
  std::string old;
  if (!m_wallet->get_attribute(STAKING_ATTR_LIST, old) || old != text)
    m_wallet->set_attribute(STAKING_ATTR_LIST, text);
}
//----------------------------------------------------------------------------------------------------
// A wallet beside the main one, with the main wallet's daemon.
std::unique_ptr<tools::wallet2> simple_wallet::staking_make_wallet()
{
  // The options are the program's. The ring database is one of the staking wallets' own: the main wallet holds
  // the shared one open, and LMDB allows one opening per program.
  boost::program_options::variables_map vm = m_staking_vm;
  const auto ring = vm.find("shared-ringdb-dir");
  if (ring != vm.end() && !ring->second.empty() && !ring->second.as<std::string>().empty())
    ring->second.value() = boost::any(ring->second.as<std::string>() + "-staking");
  const std::optional<epee::net_utils::http::login> &login = m_wallet->get_daemon_login();
  const auto login_arg = vm.find("daemon-login");
  if (login && login_arg != vm.end() && !login_arg->second.empty())
  {
    // with its password, so that the password is not asked for a second time
    std::string text = login->username + ":" + std::string(login->password.data(), login->password.size());
    login_arg->second.value() = boost::any(text);
    memwipe(&text[0], text.size());
  }
  std::unique_ptr<tools::wallet2> w = tools::wallet2::make_dummy(vm, false, password_prompter);
  if (!w)
    return nullptr;
  // a daemon that was set while the program runs (set_daemon)
  if (w->get_daemon_address() != m_wallet->get_daemon_address() || !staking_same_login(w->get_daemon_login(), m_wallet->get_daemon_login())
      || w->get_proxy() != m_wallet->get_proxy())
  {
    if (!w->set_daemon(m_wallet->get_daemon_address(), m_wallet->get_daemon_login(), m_wallet->is_trusted_daemon(),
                       epee::net_utils::ssl_support_t::e_ssl_support_autodetect, m_wallet->get_proxy()))
      return nullptr;
  }
  w->set_trusted_daemon(m_wallet->is_trusted_daemon());
  if (m_wallet->is_offline())
    w->set_offline();
  // its file's password is made from the main wallet's key: nobody types it
  w->ask_password(tools::wallet2::AskPasswordNever);
  return w;
}
//----------------------------------------------------------------------------------------------------
// The staking wallet of a validator. The main wallet's keys must be unlocked. Without the file, and without
// `create`, there is no wallet and no error.
std::unique_ptr<tools::wallet2> simple_wallet::staking_open(const pos::validator_public_key &validator, bool create, uint64_t restore_height, bool &created, std::string &err)
{
  created = false;
  err.clear();
  crypto::secret_key spend;
  if (!staking_main_key(spend))
  {
    err = tr("the wallet's keys are locked");
    return nullptr;
  }
  const staking::wallet_keys keys = staking::derive_wallet_keys(spend, validator.data, m_wallet->nettype());
  const std::string file = staking_file(staking::file_tag(spend, validator.data));
  const epee::wipeable_string password = staking::file_password(spend);
  bool keys_exist = false, cache_exists = false;
  tools::wallet2::wallet_exists(file, keys_exist, cache_exists);
  if (!keys_exist && !create)
    return nullptr;
  try
  {
    std::unique_ptr<tools::wallet2> w = staking_make_wallet();
    if (!w)
    {
      err = tr("its connection to the daemon could not be set up");
      return nullptr;
    }
    if (keys_exist)
    {
      w->load(file, password);
      if (w->get_account().get_keys().m_account_address != keys.address)
      {
        err = file + tr(" is not the staking wallet of this validator");
        return nullptr;
      }
    }
    else
    {
      w->set_refresh_from_block_height(restore_height);
      w->generate(file, password, keys.seed, true, false, false);
      created = true;
    }
    w->set_seed_language("English");
    const std::string hex = epee::string_tools::pod_to_hex(validator);
    std::string known;
    if (!w->get_attribute(STAKING_ATTR_VALIDATOR, known) || known != hex)
    {
      w->set_attribute(STAKING_ATTR_VALIDATOR, hex);
      w->store();
    }
    return w;
  }
  catch (const std::exception &e)
  {
    err = e.what();
    return nullptr;
  }
}
//----------------------------------------------------------------------------------------------------
// All staking wallets of the wallet: those that it remembers and whose file is there, and those whose file is
// there and that it does not remember (a main wallet whose own file was made anew). The main wallet's keys must
// be unlocked. `unknown` gets the files that could not be read as a staking wallet of this wallet.
bool simple_wallet::staking_collect(std::vector<staking_ref> &list, std::vector<std::string> &unknown)
{
  list.clear();
  unknown.clear();
  crypto::secret_key spend;
  if (!staking_main_key(spend))
    return false;
  std::set<std::string> tags;
  for (const staking_ref &known: staking_known())
  {
    const std::string tag = staking::file_tag(spend, known.validator.data);
    bool keys_exist = false, cache_exists = false;
    tools::wallet2::wallet_exists(staking_file(tag), keys_exist, cache_exists);
    if (!keys_exist || !tags.insert(tag).second)
      continue;
    staking_ref r = known;
    // the address is worked out, not taken from the note
    r.address = staking::wallet_address(staking::derive_wallet_keys(spend, r.validator.data, m_wallet->nettype()), m_wallet->nettype());
    list.push_back(r);
  }

  const boost::filesystem::path main_file(m_wallet->get_wallet_file());
  const std::string prefix = main_file.filename().string() + ".staking.";
  boost::filesystem::path dir = main_file.parent_path();
  if (dir.empty())
    dir = ".";
  boost::system::error_code ec;
  std::vector<std::string> new_tags;
  for (boost::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec))
  {
    const std::string name = it->path().filename().string();
    static const std::string suffix = ".keys";
    if (name.size() != prefix.size() + 16 + suffix.size() || name.compare(0, prefix.size(), prefix) != 0
        || name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0)
      continue;
    const std::string tag = name.substr(prefix.size(), 16);
    if (tag.find_first_not_of("0123456789abcdef") == std::string::npos && !tags.count(tag))
      new_tags.push_back(tag);
  }
  for (const std::string &tag: new_tags)
  {
    // the validator's key is in the file
    bool found = false;
    try
    {
      std::unique_ptr<tools::wallet2> w = staking_make_wallet();
      if (w)
      {
        w->load(staking_file(tag), staking::file_password(spend));
        staking_ref r;
        if (w->get_attribute(STAKING_ATTR_VALIDATOR, r.validator_hex) && staking_parse_validator(r.validator_hex, r.validator)
            && staking::file_tag(spend, r.validator.data) == tag)
        {
          const staking::wallet_keys keys = staking::derive_wallet_keys(spend, r.validator.data, m_wallet->nettype());
          if (w->get_account().get_keys().m_account_address == keys.address)
          {
            r.address = staking::wallet_address(keys, m_wallet->nettype());
            list.push_back(r);
            tags.insert(tag);
            found = true;
          }
        }
      }
    }
    catch (const std::exception &e)
    {
      MWARNING("Staking wallet file " << staking_file(tag) << ": " << e.what());
    }
    if (!found)
      unknown.push_back(staking_file(tag));
  }
  staking_remember(list);
  return true;
}
//----------------------------------------------------------------------------------------------------
// The staking wallet that a command names: by its validator's public key, by the start of the key, or by the digits of it
// that messages show (staking_short).
bool simple_wallet::staking_find(const std::string &arg, const std::vector<staking_ref> &list, staking_ref &found)
{
  std::string wanted = arg;
  boost::algorithm::to_lower(wanted);
  boost::algorithm::trim_if(wanted, [](char c) { return c == '.'; });
  size_t matches = 0;
  if (wanted.size() >= 6 && wanted.find_first_not_of("0123456789abcdef") == std::string::npos)
  {
    for (const staking_ref &r: list)
    {
      if (r.validator_hex.compare(0, wanted.size(), wanted) == 0
          || (r.validator_hex.size() > STAKING_SAME_DIGITS && r.validator_hex.compare(STAKING_SAME_DIGITS, wanted.size(), wanted) == 0))
      {
        found = r;
        ++matches;
      }
    }
  }
  if (matches == 1)
    return true;
  if (matches > 1)
    fail_msg_writer() << tr("That fits the validators of more than one staking wallet. Give the whole public key, or its digits from the 17th on: those before are the same for all validators");
  else
    fail_msg_writer() << tr("No staking wallet of this wallet is of that validator (give the validator's public key, or six or more of its digits from the 17th on: those before are the same for all validators): ") << arg;
  return false;
}
//----------------------------------------------------------------------------------------------------
// Ctrl-C was pressed while a staking wallet read the chain or waited, or the wallet is being closed.
bool simple_wallet::staking_stopped() const
{
  return m_staking_interrupted.load(std::memory_order_relaxed) || !m_idle_run.load(std::memory_order_relaxed);
}
//----------------------------------------------------------------------------------------------------
// From which block a staking wallet that is made now reads the chain: from the newest one, as nothing was paid
// to a wallet that was not there. But if the chain shows that the validator pays out to it, or this wallet
// remembers it, it was there before and its file is gone (a wallet that was restored from its seed): then it
// reads from where this wallet reads.
uint64_t simple_wallet::staking_birth_height(const std::string &validator_hex, const std::string &staking_address, const cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::entry &validator, uint64_t daemon_height, bool &known_before) const
{
  const std::vector<staking_ref> known = staking_known();
  known_before = (validator.state != "unknown" && validator.withdrawal_address == staking_address)
    || std::any_of(known.begin(), known.end(), [&](const staking_ref &r) { return r.validator_hex == validator_hex; });
  const uint64_t newest = daemon_height > 0 ? daemon_height - 1 : 0;
  return known_before ? std::min<uint64_t>(m_wallet->get_refresh_from_block_height(), newest) : newest;
}
//----------------------------------------------------------------------------------------------------
// Reads the chain for a staking wallet. Ctrl-C ends the reading and not the wallet. False when the reading
// failed or was ended; staking_stopped() tells which.
bool simple_wallet::staking_refresh(tools::wallet2 &w)
{
  if (staking_stopped())
    return false;
  std::string height_error;
  const uint64_t target = w.get_daemon_blockchain_height(height_error);
  m_in_staking_wait.store(true, std::memory_order_relaxed);
  const epee::scope_guard scope_exit_handler([&](){ m_in_staking_wait.store(false, std::memory_order_relaxed); });
  try
  {
    staking_reader reader(w, m_staking_interrupted, height_error.empty() ? target : 0);
    w.refresh(w.is_trusted_daemon());
  }
  catch (const std::exception &e)
  {
    fail_msg_writer() << tr("The staking wallet could not read the chain: ") << e.what();
    return false;
  }
  if (staking_stopped())
  {
    message_writer() << tr("The reading of the chain was ended (Ctrl-C). What was read is kept, and the next reading goes on from there.");
    return false;
  }
  return true;
}
//----------------------------------------------------------------------------------------------------
// Waits until the staking wallet can spend `needed`. False if the waiting was ended (Ctrl-C, or the wallet is
// being closed).
bool simple_wallet::staking_wait_for(tools::wallet2 &w, uint64_t needed)
{
  m_in_staking_wait.store(true, std::memory_order_relaxed);
  const epee::scope_guard scope_exit_handler([&](){ m_in_staking_wait.store(false, std::memory_order_relaxed); });
  message_writer() << tr("Waiting for the payment to be in a final block and free to spend in the staking wallet. Ctrl-C ends the waiting, and \"stake\" with the same words goes on from there.");
  time_t last_note = time(NULL);
  bool failed_told = false;
  while (true)
  {
    if (m_staking_interrupted.load(std::memory_order_relaxed) || !m_idle_run.load(std::memory_order_relaxed))
      return false;
    try
    {
      w.refresh(w.is_trusted_daemon());
      failed_told = false;
    }
    catch (const std::exception &e)
    {
      if (!failed_told)
        message_writer() << tr("The staking wallet could not read the chain, and tries again: ") << e.what();
      failed_told = true;
    }
    if (w.unlocked_balance(0, false) >= needed)
      return true;
    for (int i = 0; i < 10 && !m_staking_interrupted.load(std::memory_order_relaxed) && m_idle_run.load(std::memory_order_relaxed); ++i)
      epee::misc_utils::sleep_no_w(100);
    if (time(NULL) - last_note >= 60)
    {
      last_note = time(NULL);
      message_writer() << boost::format(tr("Still waiting: the staking wallet holds %s, of which %s are free to spend (block %u)"))
        % print_money(w.balance(0, false)) % print_money(w.unlocked_balance(0, false)) % w.get_blockchain_current_height();
    }
  }
}
//----------------------------------------------------------------------------------------------------
// Sends the transactions of a staking wallet, or saves them with --do-not-relay.
void simple_wallet::staking_commit(tools::wallet2 &w, std::vector<tools::wallet2::pending_tx> &ptx_vector)
{
  size_t i = 0;
  for (tools::wallet2::pending_tx &ptx: ptx_vector)
  {
    const crypto::hash txid = get_transaction_hash(ptx.tx);
    if (m_do_not_relay)
    {
      cryptonote::blobdata blob;
      tx_to_blob(ptx.tx, blob);
      const std::string blob_hex = epee::string_tools::buff_to_hex_nodelimer(blob);
      const std::string filename = "raw_rapd_tx" + (ptx_vector.size() == 1 ? "" : ("_" + std::to_string(i++)));
      if (w.save_to_file(filename, blob_hex, true))
        success_msg_writer(true) << tr("Transaction successfully saved to ") << filename << tr(", txid ") << txid;
      else
        fail_msg_writer() << tr("Failed to save transaction to ") << filename << tr(", txid ") << txid;
    }
    else
    {
      w.commit_tx(ptx);
      success_msg_writer(true) << tr("Transaction successfully submitted, transaction ") << txid;
    }
  }
}
//----------------------------------------------------------------------------------------------------
// `stake` through the validator's staking wallet. The main wallet's keys are unlocked. Returns true when the
// command is done here (staked, refused or called off), and false when the wallet itself has to make the
// deposit: it cannot have staking wallets, or the validator already pays out to the wallet's own address.
bool simple_wallet::stake_from_staking_wallet(const pos::long_term_key &key, uint64_t amount, uint32_t priority, const std::set<uint32_t> &subaddr_indices)
{
  const pos::validator_public_key pubkey = key.public_key();
  const std::string validator_hex = epee::string_tools::pod_to_hex(pubkey);
  const std::string main_address = m_wallet->get_account().get_public_address_str(m_wallet->nettype());
  if (!staking_possible(true))
  {
    message_writer(console_color_yellow, false) << tr("This wallet cannot have staking wallets (they are made from a spend key that the program holds alone). The deposit is made from the wallet itself, and publishes its address as the validator's payout address: ") << main_address;
    return false;
  }
  crypto::secret_key spend;
  if (!staking_main_key(spend))
    return true;
  m_staking_interrupted.store(false, std::memory_order_relaxed);

  try
  {
    cryptonote::COMMAND_RPC_GET_POS_INFO::response info;
    cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::response validators;
    std::string err;
    if (!m_wallet->get_pos_info(info, err) || !m_wallet->get_pos_validators(std::vector<pos::validator_public_key>(1, pubkey), validators, err) || validators.validators.size() != 1)
    {
      fail_msg_writer() << (err.empty() ? std::string(tr("The daemon's answer about the validator is not understood")) : err);
      return true;
    }
    if (!info.enabled)
    {
      fail_msg_writer() << tr("Proof of stake: the daemon's network has none");
      return true;
    }
    // What would stop the deposit is looked at before any coin moves, with the rules that the deposit
    // is made for (wallet2::create_stake_transaction checks the same).
    pos::config rules;
    if (!m_wallet->get_pos_rules(info, rules, err))
    {
      fail_msg_writer() << err;
      return true;
    }
    // no amount named: the stake that a validator needs, which on the public networks is the one amount
    if (amount == 0)
      amount = rules.min_activation_balance;
    if (amount < rules.min_deposit_amount || amount > rules.max_deposit_amount)
    {
      if (rules.min_deposit_amount == rules.max_deposit_amount)
        fail_msg_writer() << boost::format(tr("Every validator stakes exactly %s: no other amount is a deposit")) % print_money(rules.min_deposit_amount);
      else
        fail_msg_writer() << boost::format(tr("A deposit is of %s to %s")) % print_money(rules.min_deposit_amount) % print_money(rules.max_deposit_amount);
      return true;
    }
    // a network that names its first proof of stake block takes deposits in proof of stake blocks only:
    // before it, the coins would only wait in the staking wallet
    if (rules.named_start() && !info.started)
    {
      fail_msg_writer() << boost::format(tr("Proof of stake starts with block %u: a stake can be made once the daemon's chain has reached it")) % rules.start_height;
      return true;
    }
    std::string height_error;
    const uint64_t height = m_wallet->get_daemon_blockchain_height(height_error);
    if (!height_error.empty())
    {
      fail_msg_writer() << tr("The daemon's height is not known: ") << height_error;
      return true;
    }
    if (!rules.named_start() && height < rules.deposit_start_height)
    {
      fail_msg_writer() << boost::format(tr("Deposits count from block %u on, and the next block is %u")) % rules.deposit_start_height % height;
      return true;
    }
    const cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::entry &validator = validators.validators[0];
    if (validator.state != "unknown" && validator.state != "deposited" && validator.state != "pending" && validator.state != "active")
    {
      fail_msg_writer() << boost::format(tr("The validator is leaving or has left (%s): it takes no more stake")) % validator.state;
      return true;
    }
    const staking::wallet_keys keys = staking::derive_wallet_keys(spend, pubkey.data, m_wallet->nettype());
    const std::string staking_address = staking::wallet_address(keys, m_wallet->nettype());
    if (validator.state != "unknown" && !validator.withdrawal_address.empty() && validator.withdrawal_address != staking_address)
    {
      if (validator.withdrawal_address == main_address)
      {
        // staked before there were staking wallets, or by the wallet RPC program
        message_writer() << tr("This validator pays out to this wallet's own address: its first deposit named it, and no later deposit changes that. The deposit is made from the wallet itself.");
        return false;
      }
      fail_msg_writer() << boost::format(tr("The validator pays out to another address (%s), which a new deposit does not change")) % validator.withdrawal_address;
      return true;
    }

    bool created = false, known_before = false;
    const uint64_t birth = staking_birth_height(validator_hex, staking_address, validator, height, known_before);
    std::unique_ptr<tools::wallet2> w = staking_open(pubkey, true, birth, created, err);
    if (!w)
    {
      fail_msg_writer() << tr("The validator's staking wallet could not be opened: ") << err;
      return true;
    }
    staking_saver saver(*w);
    {
      std::vector<staking_ref> list = staking_known();
      if (std::none_of(list.begin(), list.end(), [&](const staking_ref &r) { return r.validator_hex == validator_hex; }))
      {
        staking_ref r;
        r.validator = pubkey;
        r.validator_hex = validator_hex;
        r.address = staking_address;
        list.push_back(r);
        staking_remember(list);
      }
    }
    if (created && known_before)
      message_writer() << boost::format(tr("This validator's staking wallet %s was used before, and its file was not there: it is made anew and reads the chain from block %u on. After a restore from the seed, \"staking restore\" finds all staking wallets again."))
        % staking_address % birth;
    else if (created)
      message_writer() << tr("This validator's staking wallet is new: ") << staking_address;
    if (!staking_refresh(*w))
      return true;

    priority = m_wallet->adjust_priority(priority);
    const uint32_t staking_priority = w->adjust_priority(priority);
    const size_t fake_outs_count = m_wallet->adjust_mixin(DEFAULT_MIX);
    const uint64_t held = validator.staked + validator.pending_deposits;
    const uint64_t total = held + amount;
    std::stringstream about_stake;
    about_stake << boost::format(tr("The validator's stake with this deposit: %s")) % print_money(total) << ENDL;
    if (total < info.min_stake)
      about_stake << boost::format(tr("That is below the %s that a validator needs to take part: it earns nothing until the rest is staked.")) % print_money(info.min_stake) << ENDL;
    else if (total > info.max_stake)
      about_stake << boost::format(tr("That is above the %s that count for one validator: the rest earns nothing and is paid out again.")) % print_money(info.max_stake) << ENDL;
    about_stake << tr("What the validator earns is paid to its staking wallet while it runs, and the stake is paid back there after the validator has left (validator_exit) and the waiting times have passed. \"from_staking\" moves it to this wallet.") << ENDL;

    // What the deposit costs on top of the stake is only known when it is made: the network tax counts the
    // seconds that its coins have rested, and a fee counts its bytes. The staking wallet gets an allowance for
    // it; what is left of that stays there and comes back with from_staking.
    uint64_t allowance;
    if (info.started)
      allowance = static_cast<uint64_t>(std::ceil(static_cast<double>(amount) * info.tax_rate_per_trillion * STAKING_TAX_ALLOWANCE_SECONDS / 1e12)) + 2;
    else
      allowance = tools::wallet2::estimate_fee(w->use_fork_rules(HF_VERSION_PER_BYTE_FEE, 0), true, STAKING_FEE_ALLOWANCE_INPUTS, fake_outs_count, 2,
                                               STAKING_FEE_ALLOWANCE_EXTRA, true, w->get_base_fee(), w->get_fee_multiplier(staking_priority), w->get_fee_quantization_mask());
    uint64_t target = amount + allowance;
    bool agreed = false;
    std::vector<tools::wallet2::pending_tx> deposit(1);
    bool have_deposit = false;
    for (int round = 0; round < 3 && !have_deposit; ++round)
    {
      // with what is on its way to it: a payment of an earlier "stake" whose waiting was ended is not made again
      const uint64_t have = w->balance(0, false) + staking_on_the_way(*w);
      if (w->unlocked_balance(0, false) >= amount)
      {
        try
        {
          if (!w->create_stake_transaction(key, amount, fake_outs_count, staking_priority, 0, {}, deposit[0], err))
          {
            fail_msg_writer() << err;
            return true;
          }
          have_deposit = true;
          break;
        }
        // it holds the stake and not what the deposit costs
        catch (const tools::error::not_enough_unlocked_money &) { }
        catch (const tools::error::not_enough_money &) { }
        catch (const tools::error::tx_not_possible &) { }
        // with the whole allowance it was not enough either: once more as much
        if (w->unlocked_balance(0, false) >= target)
          target += allowance;
      }

      if (have < target)
      {
        if (m_do_not_relay)
        {
          fail_msg_writer() << boost::format(tr("With --do-not-relay the wallet cannot send the payment to the staking wallet and make the deposit in a row. Pay %s to the staking wallet %s (the stake and an allowance for what the deposit costs), and stake again when it has arrived: the deposit is then saved to a file."))
            % print_money(target - have) % staking_address;
          return true;
        }
        std::vector<cryptonote::tx_destination_entry> dsts(1, cryptonote::tx_destination_entry(target - have, keys.address, false));
        std::vector<tools::wallet2::pending_tx> payment = m_wallet->create_transactions_2(dsts, fake_outs_count, 0 /* unlock_time */, "private", priority, {}, m_current_subaddress_account, subaddr_indices);
        if (payment.empty())
        {
          fail_msg_writer() << tr("No payment to the staking wallet could be made");
          return true;
        }
        uint64_t payment_cost = 0;
        for (const tools::wallet2::pending_tx &ptx: payment)
          payment_cost += ptx.fee;

        std::stringstream prompt;
        if (!agreed)
        {
          prompt << boost::format(tr("Staking %s for the validator %s")) % print_money(amount) % validator_hex << ENDL
            << boost::format(tr("It is staked from the validator's staking wallet %s. That address becomes public as the validator's payout address; this wallet's address does not.")) % staking_address << ENDL
            << boost::format(payment.size() == 1 ? tr("First a payment moves %s from this wallet to the staking wallet, so that it holds the stake and %s for what the deposit costs. What is left of that stays in the staking wallet.")
                                                 : tr("First payments move %s from this wallet to the staking wallet, so that it holds the stake and %s for what the deposit costs. What is left of that stays in the staking wallet."))
               % print_money(target - have) % print_money(target - amount) << ENDL
            << boost::format(payment[0].construction_data.use_tax ? tr("The network tax of the payment is %s") : tr("The fee of the payment is %s")) % print_money(payment_cost) << ENDL
            << tr("The deposit is made as soon as the payment's block is final, about five minutes after it is sent.") << ENDL
            << about_stake.str();
        }
        else
        {
          prompt << boost::format(tr("The deposit costs more than the staking wallet holds. One more payment moves %s to it.")) % print_money(target - have) << ENDL
            << boost::format(payment[0].construction_data.use_tax ? tr("The network tax of the payment is %s") : tr("The fee of the payment is %s")) % print_money(payment_cost) << ENDL;
        }
        prompt << tr("Is this okay?");
        const std::string accepted = input_line(prompt.str(), true);
        if (std::cin.eof())
          return true;
        if (!command_line::is_yes(accepted))
        {
          fail_msg_writer() << tr("transaction cancelled.");
          return true;
        }
        agreed = true;
        for (tools::wallet2::pending_tx &ptx: payment)
        {
          m_wallet->commit_tx(ptx);
          success_msg_writer(true) << tr("Payment to the staking wallet submitted, transaction ") << get_transaction_hash(ptx.tx);
        }
      }
      if (!staking_wait_for(*w, target))
      {
        message_writer() << boost::format(tr("The waiting was ended. Nothing is lost: the coins are in the staking wallet %s or on their way there, and \"stake\" with the same words makes the deposit.")) % staking_address;
        return true;
      }
    }
    if (!have_deposit)
    {
      fail_msg_writer() << boost::format(tr("The deposit could not be made from the staking wallet, which holds %s (%s free to spend). \"stake\" with the same words tries again, and \"from_staking\" moves the coins back."))
        % print_money(w->balance(0, false)) % print_money(w->unlocked_balance(0, false));
      return true;
    }

    if (!agreed)
    {
      // the staking wallet held the coins already
      std::stringstream prompt;
      prompt << boost::format(tr("Staking %s for the validator %s")) % print_money(amount) % validator_hex << ENDL
        << boost::format(tr("It is staked from the validator's staking wallet %s, which holds the coins. That address becomes public as the validator's payout address; this wallet's address does not.")) % staking_address << ENDL
        << boost::format(deposit[0].construction_data.use_tax ? tr("The network tax is %s") : tr("The fee is %s")) % print_money(deposit[0].fee) << ENDL
        << about_stake.str()
        << tr("Is this okay?");
      const std::string accepted = input_line(prompt.str(), true);
      if (std::cin.eof())
        return true;
      if (!command_line::is_yes(accepted))
      {
        fail_msg_writer() << tr("transaction cancelled.");
        return true;
      }
    }
    else
    {
      message_writer() << boost::format(deposit[0].construction_data.use_tax ? tr("The payment has arrived. Making the deposit; its network tax is %s") : tr("The payment has arrived. Making the deposit; its fee is %s")) % print_money(deposit[0].fee);
    }
    staking_commit(*w, deposit);
    if (!m_do_not_relay)
      message_writer() << boost::format(tr("The deposit is on its way. \"validator_status\" shows where the validator stands, and \"staking\" shows its staking wallet %s.")) % staking_address;
  }
  catch (const std::exception &e)
  {
    handle_transfer_exception(std::current_exception(), m_wallet->is_trusted_daemon());
  }
  catch (...)
  {
    LOG_ERROR("unknown error");
    fail_msg_writer() << tr("unknown error");
  }
  return true;
}
//----------------------------------------------------------------------------------------------------
// For validator_status without a key file: the validators of the staking wallets that the wallet remembers,
// which are added to `validators`, and what to call a payout address in the list.
bool simple_wallet::staking_add_status(cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::response &validators, std::map<std::string, std::string> &address_notes)
{
  address_notes[m_wallet->get_account().get_public_address_str(m_wallet->nettype())] = tr(" (this wallet's own address)");
  const std::vector<staking_ref> known = staking_known();
  if (known.empty())
    return true;
  std::vector<pos::validator_public_key> pubkeys;
  for (const staking_ref &r: known)
  {
    address_notes[r.address] = tr(" (its staking wallet)");
    if (std::none_of(validators.validators.begin(), validators.validators.end(), [&](const cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::entry &v) { return v.pubkey == r.validator_hex; }))
      pubkeys.push_back(r.validator);
  }
  if (pubkeys.empty())
    return true;
  cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::response more;
  std::string err;
  if (!m_wallet->get_pos_validators(pubkeys, more, err))
  {
    fail_msg_writer() << err;
    return false;
  }
  for (const cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::entry &v: more.validators)
    validators.validators.push_back(v);
  return true;
}
//----------------------------------------------------------------------------------------------------
bool simple_wallet::staking_cmd(const std::vector<std::string> &args)
{
  const std::string sub = args.empty() ? std::string() : args[0];
  if (!sub.empty() && sub != "new" && sub != "restore" && sub != "seed")
  {
    PRINT_USAGE(USAGE_STAKING);
    return true;
  }
  if (!staking_possible(false))
    return true;

  if (sub == "seed")
  {
    if (args.size() != 2)
    {
      PRINT_USAGE(USAGE_STAKING);
      return true;
    }
    SCOPED_WALLET_UNLOCK();
    std::vector<staking_ref> list;
    std::vector<std::string> unknown;
    staking_ref r;
    crypto::secret_key spend;
    if (!staking_collect(list, unknown) || !staking_find(args[1], list, r) || !staking_main_key(spend))
      return true;
    const staking::wallet_keys keys = staking::derive_wallet_keys(spend, r.validator.data, m_wallet->nettype());
    epee::wipeable_string words;
    if (!staking::seed_words(keys, words))
    {
      fail_msg_writer() << tr("the seed could not be made");
      return true;
    }
    message_writer() << tr("Staking wallet ") << r.address << tr(" of the validator ") << r.validator_hex;
    message_writer(console_color_red, true) << tr("NOTE: these 25 words open this staking wallet in any Rapidly wallet. Whoever has them has what the validator pays out, and its stake when it is paid back.");
    message_writer() << tr("You do not need to keep them: the seed of this wallet and the validator's public key give the staking wallet back (\"staking restore\"). They are for opening it with another program.");
    PAUSE_READLINE();
    std::cout << std::string(words.data(), words.size()) << std::endl;
    return true;
  }

  if (sub == "new")
  {
    if (args.size() < 2 || args.size() > 3)
    {
      PRINT_USAGE(USAGE_STAKING);
      return true;
    }
    const std::shared_ptr<const pos::long_term_key> key = get_validator_key(args, 1, m_wallet->nettype());
    if (!key)
      return true;
    const pos::validator_public_key pubkey = key->public_key();
    if (!try_connect_to_daemon())
      return true;
    SCOPED_WALLET_UNLOCK();
    crypto::secret_key spend;
    if (!staking_main_key(spend))
      return true;
    std::string height_error, err;
    const uint64_t height = m_wallet->get_daemon_blockchain_height(height_error);
    if (!height_error.empty())
    {
      fail_msg_writer() << tr("The daemon's height is not known: ") << height_error;
      return true;
    }
    cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::response validators;
    if (!m_wallet->get_pos_validators(std::vector<pos::validator_public_key>(1, pubkey), validators, err) || validators.validators.size() != 1)
    {
      fail_msg_writer() << (err.empty() ? std::string(tr("The daemon's answer about the validator is not understood")) : err);
      return true;
    }
    const cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::entry &validator = validators.validators[0];
    const std::string validator_hex = epee::string_tools::pod_to_hex(pubkey);
    const std::string address = staking::wallet_address(staking::derive_wallet_keys(spend, pubkey.data, m_wallet->nettype()), m_wallet->nettype());
    bool created = false, known_before = false;
    const uint64_t birth = staking_birth_height(validator_hex, address, validator, height, known_before);
    {
      // opened and closed again, before the list is made: one staking wallet is open at a time
      std::unique_ptr<tools::wallet2> w = staking_open(pubkey, true, birth, created, err);
      if (!w)
      {
        fail_msg_writer() << tr("The validator's staking wallet could not be opened: ") << err;
        return true;
      }
    }
    std::vector<staking_ref> list;
    std::vector<std::string> unknown;
    staking_collect(list, unknown);
    if (created && known_before)
      success_msg_writer() << boost::format(tr("The staking wallet %s of the validator %s was used before, and its file was not there: it is made anew and reads the chain from block %u on.")) % address % validator_hex % birth;
    else if (created)
      success_msg_writer() << tr("New staking wallet of the validator ") << validator_hex << ": " << address;
    else
      message_writer() << tr("The validator ") << validator_hex << tr(" has its staking wallet already: ") << address;
    if (validator.state != "unknown" && !validator.withdrawal_address.empty() && validator.withdrawal_address != address)
      message_writer(console_color_yellow, false) << tr("This validator pays out to another address, which no later deposit changes, so \"stake\" does not use this staking wallet: ") << validator.withdrawal_address;
    else
      message_writer() << tr("\"stake\" pays into it and stakes from it in a row. To have time between the two, pay the stake and a little more to this address now (transfer), and stake later: \"stake\" uses what the staking wallet holds.");
    return true;
  }

  if (sub == "restore")
  {
    // staking restore [<key_file>] [<height>]
    std::vector<std::string> local_args(args.begin() + 1, args.end());
    uint64_t restore_height = m_wallet->get_refresh_from_block_height();
    bool height_given = false;
    if (!local_args.empty() && !local_args.back().empty() && local_args.back().find_first_not_of("0123456789") == std::string::npos)
    {
      if (!epee::string_tools::get_xtype_from_string(restore_height, local_args.back()))
      {
        fail_msg_writer() << tr("bad height: ") << local_args.back();
        return true;
      }
      height_given = true;
      local_args.pop_back();
    }
    if (local_args.size() > 1)
    {
      PRINT_USAGE(USAGE_STAKING);
      return true;
    }
    std::vector<pos::validator_public_key> candidates;
    if (local_args.size() == 1)
    {
      std::vector<cryptonote::pos_validator::file_key> keys;
      if (!get_validator_keys(local_args[0], m_wallet->nettype(), keys))
        return true;
      for (const cryptonote::pos_validator::file_key &k: keys)
        candidates.push_back(k.pubkey);
    }
    if (!try_connect_to_daemon())
      return true;
    SCOPED_WALLET_UNLOCK();
    crypto::secret_key spend;
    if (!staking_main_key(spend))
      return true;
    try
    {
      // The validators that pay out to a staking wallet of this wallet (`mine`), and those that the chain does
      // not know yet (`unstaked`): coins can wait in the staking wallet of such a one, which only a key file names.
      std::vector<pos::validator_public_key> mine, unstaked;
      std::string err;
      size_t asked = 0;
      const auto take = [&](const std::vector<cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::entry> &entries)
      {
        for (const cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::entry &v: entries)
        {
          pos::validator_public_key pubkey;
          ++asked;
          if (!staking_parse_validator(v.pubkey, pubkey))
            continue;
          if (v.withdrawal_address.empty())
            unstaked.push_back(pubkey);
          else if (v.withdrawal_address == staking::wallet_address(staking::derive_wallet_keys(spend, pubkey.data, m_wallet->nettype()), m_wallet->nettype()))
            mine.push_back(pubkey);
        }
      };
      size_t on_chain = 0;
      if (!candidates.empty())
      {
        cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::response res;
        if (!m_wallet->get_pos_validators(candidates, res, err))
        {
          fail_msg_writer() << err;
          return true;
        }
        take(res.validators);
        on_chain = mine.size();
        // a validator that pays out elsewhere: its staking wallet counts when its file is there
        for (const pos::validator_public_key &pubkey: candidates)
        {
          bool keys_exist = false, cache_exists = false;
          tools::wallet2::wallet_exists(staking_file(staking::file_tag(spend, pubkey.data)), keys_exist, cache_exists);
          if (keys_exist && std::find(mine.begin(), mine.end(), pubkey) == mine.end() && std::find(unstaked.begin(), unstaked.end(), pubkey) == unstaked.end())
            mine.push_back(pubkey);
        }
      }
      else
      {
        // no key file: every validator of the chain is looked at
        const uint64_t step = 100;
        for (uint64_t start = 0; ; start += step)
        {
          cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::request req = AUTO_VAL_INIT(req);
          cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::response res = AUTO_VAL_INIT(res);
          req.start_index = start;
          req.count = step;
          if (!m_wallet->invoke_http_json_rpc("/json_rpc", "get_pos_validators", req, res) || res.status != CORE_RPC_STATUS_OK)
          {
            fail_msg_writer() << tr("The daemon does not answer the question about validators") << (res.status.empty() ? std::string() : ": " + res.status);
            return true;
          }
          take(res.validators);
          if (res.validators.empty() || start + step >= res.total)
            break;
        }
        on_chain = mine.size();
        // the list of all validators holds none without a deposit
        unstaked.clear();
      }

      size_t made = 0, read_again = 0;
      std::vector<pos::validator_public_key> wanted = mine;
      wanted.insert(wanted.end(), unstaked.begin(), unstaked.end());
      for (size_t i = 0; i < wanted.size(); ++i)
      {
        const pos::validator_public_key &pubkey = wanted[i];
        const std::string validator_hex = epee::string_tools::pod_to_hex(pubkey);
        bool created = false;
        std::unique_ptr<tools::wallet2> w = staking_open(pubkey, true, restore_height, created, err);
        if (!w)
        {
          fail_msg_writer() << tr("The staking wallet of the validator ") << validator_hex << tr(" could not be opened: ") << err;
          continue;
        }
        const std::string address = w->get_account().get_public_address_str(w->nettype());
        if (created)
        {
          ++made;
          if (i < mine.size())
            success_msg_writer() << tr("Found again: the staking wallet ") << address << tr(" of the validator ") << validator_hex;
          else
            success_msg_writer() << tr("Made anew, in case coins were paid into it: the staking wallet ") << address << tr(" of the validator ") << validator_hex << tr(", which has no deposit on the chain yet");
        }
        else if (height_given && w->get_refresh_from_block_height() > restore_height)
        {
          // its file reads the chain from a later block: it forgets what it has read, and reads again from
          // the block that was asked for
          w->set_refresh_from_block_height(restore_height);
          w->rescan_blockchain(false, false, false);
          w->rewrite(w->get_wallet_file(), staking::file_password(spend));
          ++read_again;
          message_writer() << boost::format(tr("The staking wallet %s of the validator %s reads the chain again, from block %u on")) % address % validator_hex % restore_height;
        }
        w->store();
      }
      std::vector<staking_ref> list;
      std::vector<std::string> unknown;
      staking_collect(list, unknown);
      std::stringstream summary;
      summary << boost::format(tr("Validators looked at: %u. Paying out to a staking wallet of this wallet: %u.")) % asked % on_chain;
      if (made)
        summary << " " << boost::format(tr("Staking wallets made anew: %u; they read the chain from block %u on.")) % made % restore_height;
      else
        summary << " " << tr("No staking wallet was made anew.");
      if (read_again)
        summary << " " << boost::format(tr("Staking wallets that read the chain again from block %u on: %u.")) % restore_height % read_again;
      summary << " " << boost::format(tr("Staking wallets of this wallet now: %u.")) % list.size() << " " << tr("\"staking\" reads the chain for them and shows them.");
      message_writer() << summary.str();
      if (candidates.empty())
        message_writer() << tr("Without a key file, a staking wallet is found by its validator's deposit. One that coins were paid into and that has made no deposit yet is found with the validator's key file (staking restore <key_file>).");
    }
    catch (const std::exception &e)
    {
      fail_msg_writer() << tr("Failed to ask the daemon: ") << e.what();
    }
    return true;
  }

  // the list
  SCOPED_WALLET_UNLOCK();
  m_staking_interrupted.store(false, std::memory_order_relaxed);
  std::vector<staking_ref> list;
  std::vector<std::string> unknown;
  if (!staking_collect(list, unknown))
    return true;
  for (const std::string &file: unknown)
    message_writer(console_color_yellow, false) << tr("A staking wallet file whose validator is not known: ") << file << tr(" (\"staking restore <key_file>\" with the validator's key file names it)");
  if (list.empty())
  {
    message_writer() << tr("This wallet has no staking wallet. \"stake\" makes one for every validator that it stakes for, so that a deposit does not publish this wallet's address. After a restore from the seed, \"staking restore\" finds them again.");
    return true;
  }
  const bool online = try_connect_to_daemon(true);
  std::map<std::string, cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::entry> states;
  if (online)
  {
    try
    {
      std::vector<pos::validator_public_key> pubkeys;
      for (const staking_ref &r: list)
        pubkeys.push_back(r.validator);
      cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::response res;
      std::string err;
      if (m_wallet->get_pos_validators(pubkeys, res, err))
        for (const cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::entry &v: res.validators)
          states[v.pubkey] = v;
    }
    catch (const std::exception &e)
    {
      MWARNING("get_pos_validators: " << e.what());
    }
  }
  else
    message_writer(console_color_yellow, false) << tr("No connection to the daemon: the amounts are those of the last time the staking wallets read the chain.");
  uint64_t sum = 0, sum_unlocked = 0;
  bool ended = false;
  for (const staking_ref &r: list)
  {
    message_writer() << tr("Validator ") << r.validator_hex;
    const auto state = states.find(r.validator_hex);
    if (state != states.end())
    {
      const cryptonote::COMMAND_RPC_GET_POS_VALIDATORS::entry &v = state->second;
      if (v.known)
        message_writer() << boost::format(tr("  %s, validator %u, staked %s, balance %s, counted stake %s")) % v.state % v.index % print_money(v.staked) % print_money(v.balance) % print_money(v.effective_balance);
      else if (v.state == "unknown")
        message_writer() << tr("  not staked for yet, as far as the daemon's chain shows");
      else
        message_writer() << "  " << v.state;
      if (v.pending_deposits)
        message_writer() << boost::format(tr("  deposits that wait to be taken in: %s")) % print_money(v.pending_deposits);
      if (!v.withdrawal_address.empty() && v.withdrawal_address != r.address)
        message_writer(console_color_yellow, false) << tr("  it pays out to another address, not to its staking wallet: ") << v.withdrawal_address;
    }
    bool created = false;
    std::string err;
    std::unique_ptr<tools::wallet2> w = staking_open(r.validator, false, 0, created, err);
    if (!w)
    {
      message_writer() << tr("  staking wallet ") << r.address;
      fail_msg_writer() << tr("  it could not be opened: ") << err;
      continue;
    }
    staking_saver saver(*w);
    if (online && !staking_refresh(*w) && staking_stopped())
      ended = true;
    const uint64_t balance = w->balance(0, false), unlocked = w->unlocked_balance(0, false), coming = staking_on_the_way(*w);
    sum += balance;
    sum_unlocked += unlocked;
    message_writer() << tr("  staking wallet ") << r.address;
    message_writer() << boost::format(ended ? tr("  as far as it has read the chain, it holds %s, of which %s are free to spend") : tr("  it holds %s, of which %s are free to spend")) % print_money(balance) % print_money(unlocked);
    if (coming)
      message_writer() << boost::format(tr("  on their way to it, in no block yet: %s")) % print_money(coming);
    if (ended)
      break;
  }
  if (ended)
    message_writer() << tr("The list ends here, as the reading was ended. \"staking\" goes on with it.");
  else
    message_writer() << boost::format(tr("The staking wallets hold %s together, of which %s are free to spend. \"from_staking <validator>\" moves a staking wallet's coins to this wallet."))
      % print_money(sum) % print_money(sum_unlocked);
  return true;
}
//----------------------------------------------------------------------------------------------------
bool simple_wallet::from_staking_cmd(const std::vector<std::string> &args_)
{
  CHECK_IF_BACKGROUND_SYNCING("cannot move coins");
  std::vector<std::string> local_args = args_;
  uint32_t priority = m_wallet->get_default_priority();
  if (local_args.size() > 0 && parse_priority(local_args[0], priority))
    local_args.erase(local_args.begin());
  if (local_args.size() != 1)
  {
    PRINT_USAGE(USAGE_FROM_STAKING);
    return true;
  }
  if (!staking_possible(false))
    return true;
  if (!try_connect_to_daemon())
    return true;

  SCOPED_WALLET_UNLOCK();
  m_staking_interrupted.store(false, std::memory_order_relaxed);
  std::vector<staking_ref> list, chosen;
  std::vector<std::string> unknown;
  if (!staking_collect(list, unknown))
    return true;
  if (list.empty())
  {
    fail_msg_writer() << tr("This wallet has no staking wallet");
    return true;
  }
  if (local_args[0] == "all")
    chosen = list;
  else
  {
    staking_ref r;
    if (!staking_find(local_args[0], list, r))
      return true;
    chosen.push_back(r);
  }

  // the coins come to the account that is in use
  const cryptonote::subaddress_index to_index{m_current_subaddress_account, 0};
  const cryptonote::account_public_address to = m_wallet->get_subaddress(to_index);
  const bool to_is_subaddress = !to_index.is_zero();
  const size_t fake_outs_count = m_wallet->adjust_mixin(DEFAULT_MIX);

  try
  {
    // One staking wallet is open at a time. First every wallet makes its transactions and is closed again; they
    // are sent after the question, by the wallet opened anew, as a transaction is that was signed elsewhere.
    struct planned { staking_ref ref; std::vector<tools::wallet2::pending_tx> ptx_vector; uint64_t amount = 0, cost = 0; bool use_tax = false; };
    std::vector<planned> plans;
    uint64_t sum = 0, sum_cost = 0;
    for (const staking_ref &r: chosen)
    {
      bool created = false;
      std::string err;
      std::unique_ptr<tools::wallet2> w = staking_open(r.validator, false, 0, created, err);
      if (!w)
      {
        fail_msg_writer() << tr("The staking wallet of the validator ") << r.validator_hex << tr(" could not be opened: ") << err;
        continue;
      }
      staking_saver saver(*w);
      if (!staking_refresh(*w))
      {
        if (staking_stopped())
        {
          fail_msg_writer() << tr("Nothing was moved.");
          return true;
        }
        continue;
      }
      const uint64_t balance = w->balance(0, false), unlocked = w->unlocked_balance(0, false);
      if (unlocked == 0)
      {
        if (chosen.size() == 1 || balance > 0)
          message_writer() << boost::format(tr("Validator %s: its staking wallet holds %s, and nothing of it is free to spend yet")) % staking_short(r.validator_hex) % print_money(balance);
        continue;
      }
      planned p;
      p.ref = r;
      try
      {
        p.ptx_vector = w->create_transactions_all(0, to, to_is_subaddress, 1, fake_outs_count, 0 /* unlock_time */, w->adjust_priority(priority), {}, 0, {});
      }
      catch (const tools::error::tx_not_possible &)
      {
        message_writer() << boost::format(tr("Validator %s: the %s in its staking wallet are less than moving them costs")) % staking_short(r.validator_hex) % print_money(unlocked);
        continue;
      }
      catch (const tools::error::not_enough_money &)
      {
        message_writer() << boost::format(tr("Validator %s: the %s in its staking wallet are less than moving them costs")) % staking_short(r.validator_hex) % print_money(unlocked);
        continue;
      }
      catch (const tools::error::not_enough_unlocked_money &)
      {
        message_writer() << boost::format(tr("Validator %s: the %s in its staking wallet are less than moving them costs")) % staking_short(r.validator_hex) % print_money(unlocked);
        continue;
      }
      if (p.ptx_vector.empty())
        continue;
      for (const tools::wallet2::pending_tx &ptx: p.ptx_vector)
      {
        p.cost += ptx.fee;
        for (const cryptonote::tx_destination_entry &d: ptx.dests)
          p.amount += d.amount;
        p.use_tax = p.use_tax || ptx.construction_data.use_tax;
      }
      sum += p.amount;
      sum_cost += p.cost;
      plans.push_back(std::move(p));
    }
    if (plans.empty())
    {
      fail_msg_writer() << tr("There is nothing to move");
      return true;
    }

    std::stringstream prompt;
    for (const planned &p: plans)
      prompt << boost::format(p.use_tax ? tr("Validator %s: %s come to this wallet, and the network tax is %s") : tr("Validator %s: %s come to this wallet, and the fee is %s"))
        % staking_short(p.ref.validator_hex) % print_money(p.amount) % print_money(p.cost) << ENDL;
    if (plans.size() > 1)
      prompt << boost::format(tr("Together %s come to this wallet, and it costs %s.")) % print_money(sum) % print_money(sum_cost) << ENDL
        << tr("Payments out of several staking wallets at the same time can show that their validators belong to one person. Moving one at a time, at different times, shows less.") << ENDL;
    prompt << tr("Is this okay?");
    const std::string accepted = input_line(prompt.str(), true);
    if (std::cin.eof())
      return true;
    if (!command_line::is_yes(accepted))
    {
      fail_msg_writer() << tr("transaction cancelled.");
      return true;
    }

    for (planned &p: plans)
    {
      bool created = false;
      std::string err;
      std::unique_ptr<tools::wallet2> w = staking_open(p.ref.validator, false, 0, created, err);
      if (!w)
      {
        fail_msg_writer() << tr("The staking wallet of the validator ") << p.ref.validator_hex << tr(" could not be opened: ") << err;
        continue;
      }
      staking_saver saver(*w);
      try
      {
        staking_commit(*w, p.ptx_vector);
      }
      catch (const std::exception &e)
      {
        fail_msg_writer() << boost::format(tr("Validator %s: ")) % staking_short(p.ref.validator_hex);
        handle_transfer_exception(std::current_exception(), m_wallet->is_trusted_daemon());
      }
    }
  }
  catch (const std::exception &e)
  {
    handle_transfer_exception(std::current_exception(), m_wallet->is_trusted_daemon());
  }
  catch (...)
  {
    LOG_ERROR("unknown error");
    fail_msg_writer() << tr("unknown error");
  }
  return true;
}
