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

#include "monero_wallet_rpc.h"

#include <algorithm>
#include <boost/optional/optional.hpp>

#include "net/jsonrpc_structs.h"
#include "net/net_parse_helpers.h"
#include "serialization/keyvalue_serialization.h"
#include "storages/http_abstract_invoke.h"
#include "storages/portable_storage_template_helper.h"
#include "misc_log_ex.h"

#undef RAPIDLY_DEFAULT_LOG_CATEGORY
#define RAPIDLY_DEFAULT_LOG_CATEGORY "wallet.savings"

namespace savings
{
  namespace
  {
    // The requests and replies of monero-wallet-rpc (monero/src/wallet/wallet_rpc_server_commands_defs.h): only the
    // fields used here. Text fields that carry secrets are plain strings on the way to the serializer, wiped after.
    struct EMPTY
    {
      BEGIN_KV_SERIALIZE_MAP()
      END_KV_SERIALIZE_MAP()
    };

    struct GET_VERSION_RES
    {
      uint32_t version = 0;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(version)
      END_KV_SERIALIZE_MAP()
    };

    struct GENERATE_FROM_KEYS_REQ
    {
      uint64_t restore_height = 0;
      std::string filename;
      std::string address;
      std::string spendkey;
      std::string viewkey;
      std::string password;
      bool autosave_current = true;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(restore_height)
        KV_SERIALIZE(filename)
        KV_SERIALIZE(address)
        KV_SERIALIZE(spendkey)
        KV_SERIALIZE(viewkey)
        KV_SERIALIZE(password)
        KV_SERIALIZE(autosave_current)
      END_KV_SERIALIZE_MAP()
    };

    struct GENERATE_FROM_KEYS_RES
    {
      std::string address;
      std::string info;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(address)
        KV_SERIALIZE(info)
      END_KV_SERIALIZE_MAP()
    };

    struct OPEN_WALLET_REQ
    {
      std::string filename;
      std::string password;
      bool autosave_current = true;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(filename)
        KV_SERIALIZE(password)
        KV_SERIALIZE(autosave_current)
      END_KV_SERIALIZE_MAP()
    };

    struct ACCOUNT_REQ
    {
      uint32_t account_index = 0;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(account_index)
      END_KV_SERIALIZE_MAP()
    };

    struct GET_ADDRESS_RES
    {
      std::string address;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(address)
      END_KV_SERIALIZE_MAP()
    };

    struct CREATE_ADDRESS_REQ
    {
      uint32_t account_index = 0;
      std::string label;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(account_index)
        KV_SERIALIZE(label)
      END_KV_SERIALIZE_MAP()
    };

    struct ADDRESS_INDEX_REQ
    {
      std::string address;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(address)
      END_KV_SERIALIZE_MAP()
    };

    struct CREATE_ADDRESS_RES
    {
      std::string address;
      uint32_t address_index = 0;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(address)
        KV_SERIALIZE(address_index)
      END_KV_SERIALIZE_MAP()
    };

    struct GET_BALANCE_RES
    {
      uint64_t balance = 0;
      uint64_t unlocked_balance = 0;
      uint64_t blocks_to_unlock = 0;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(balance)
        KV_SERIALIZE(unlocked_balance)
        KV_SERIALIZE_OPT(blocks_to_unlock, (uint64_t)0)
      END_KV_SERIALIZE_MAP()
    };

    struct GET_HEIGHT_RES
    {
      uint64_t height = 0;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(height)
      END_KV_SERIALIZE_MAP()
    };

    struct ATTRIBUTE
    {
      std::string key;
      std::string value;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(key)
        KV_SERIALIZE(value)
      END_KV_SERIALIZE_MAP()
    };

    struct AUTO_REFRESH_REQ
    {
      bool enable = true;
      uint32_t period = 0;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(enable)
        KV_SERIALIZE(period)
      END_KV_SERIALIZE_MAP()
    };

    struct DESTINATION
    {
      uint64_t amount = 0;
      std::string address;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(amount)
        KV_SERIALIZE(address)
      END_KV_SERIALIZE_MAP()
    };

    struct TRANSFER_REQ
    {
      std::vector<DESTINATION> destinations;
      uint32_t account_index = 0;
      uint32_t priority = 0;
      bool do_not_relay = false;
      bool get_tx_metadata = false;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(destinations)
        KV_SERIALIZE(account_index)
        KV_SERIALIZE(priority)
        KV_SERIALIZE(do_not_relay)
        KV_SERIALIZE(get_tx_metadata)
      END_KV_SERIALIZE_MAP()
    };

    struct TRANSFER_RES
    {
      std::string tx_hash;
      uint64_t amount = 0;
      uint64_t fee = 0;
      std::string tx_metadata;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(tx_hash)
        KV_SERIALIZE(amount)
        KV_SERIALIZE(fee)
        KV_SERIALIZE(tx_metadata)
      END_KV_SERIALIZE_MAP()
    };

    struct RELAY_TX_REQ
    {
      std::string hex;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(hex)
      END_KV_SERIALIZE_MAP()
    };

    struct RELAY_TX_RES
    {
      std::string tx_hash;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(tx_hash)
      END_KV_SERIALIZE_MAP()
    };

    struct GET_TRANSFER_BY_TXID_REQ
    {
      std::string txid;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(txid)
      END_KV_SERIALIZE_MAP()
    };

    struct SWEEP_ALL_REQ
    {
      std::string address;
      uint32_t account_index = 0;
      uint32_t priority = 0;
      bool do_not_relay = false;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(address)
        KV_SERIALIZE(account_index)
        KV_SERIALIZE(priority)
        KV_SERIALIZE(do_not_relay)
      END_KV_SERIALIZE_MAP()
    };

    struct SWEEP_ALL_RES
    {
      std::vector<std::string> tx_hash_list;
      std::vector<uint64_t> amount_list;
      std::vector<uint64_t> fee_list;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(tx_hash_list)
        KV_SERIALIZE(amount_list)
        KV_SERIALIZE(fee_list)
      END_KV_SERIALIZE_MAP()
    };

    struct GET_TRANSFERS_REQ
    {
      bool in = false;
      bool out = false;
      bool pending = false;
      bool failed = false;
      bool pool = false;
      uint32_t account_index = 0;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(in)
        KV_SERIALIZE(out)
        KV_SERIALIZE(pending)
        KV_SERIALIZE(failed)
        KV_SERIALIZE(pool)
        KV_SERIALIZE(account_index)
      END_KV_SERIALIZE_MAP()
    };

    struct SUBADDR_INDEX
    {
      uint32_t major = 0;
      uint32_t minor = 0;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(major)
        KV_SERIALIZE(minor)
      END_KV_SERIALIZE_MAP()
    };

    struct TRANSFER_ENTRY
    {
      std::string txid;
      std::string type;
      uint64_t amount = 0;
      uint64_t fee = 0;
      uint64_t height = 0;
      uint64_t timestamp = 0;
      uint64_t confirmations = 0;
      uint64_t unlock_time = 0;
      bool locked = false;
      std::string address;
      SUBADDR_INDEX subaddr_index;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(txid)
        KV_SERIALIZE(type)
        KV_SERIALIZE(amount)
        KV_SERIALIZE_OPT(fee, (uint64_t)0)
        KV_SERIALIZE_OPT(height, (uint64_t)0)
        KV_SERIALIZE_OPT(timestamp, (uint64_t)0)
        KV_SERIALIZE_OPT(confirmations, (uint64_t)0)
        KV_SERIALIZE_OPT(unlock_time, (uint64_t)0)
        KV_SERIALIZE_OPT(locked, false)
        KV_SERIALIZE(address)
        KV_SERIALIZE(subaddr_index)
      END_KV_SERIALIZE_MAP()
    };

    struct GET_TRANSFERS_RES
    {
      std::vector<TRANSFER_ENTRY> in;
      std::vector<TRANSFER_ENTRY> out;
      std::vector<TRANSFER_ENTRY> pending;
      std::vector<TRANSFER_ENTRY> pool;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(in)
        KV_SERIALIZE(out)
        KV_SERIALIZE(pending)
        KV_SERIALIZE(pool)
      END_KV_SERIALIZE_MAP()
    };

    struct GET_TRANSFER_BY_TXID_RES
    {
      TRANSFER_ENTRY transfer;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(transfer)
      END_KV_SERIALIZE_MAP()
    };

    struct DAEMON_GET_INFO_RES
    {
      uint64_t height = 0;
      std::string status;
      BEGIN_KV_SERIALIZE_MAP()
        KV_SERIALIZE(height)
        KV_SERIALIZE(status)
      END_KV_SERIALIZE_MAP()
    };

    void wipe(std::string &s)
    {
      if (!s.empty())
        memwipe(&s[0], s.size());
      s.clear();
    }

    std::string to_string(const epee::wipeable_string &s)
    {
      return std::string(s.data(), s.size());
    }
  }

  monero_wallet_rpc_client::monero_wallet_rpc_client()
  {
  }

  void monero_wallet_rpc_client::set_server(const std::string &host, uint16_t port, const std::string &user, const epee::wipeable_string &password,
      epee::net_utils::ssl_options_t ssl)
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::optional<epee::net_utils::http::login> login;
    if (!user.empty())
      login.emplace(user, password);
    m_http.set_server(host, std::to_string(port), std::move(login), std::move(ssl));
  }

  template<class t_request, class t_response>
  void monero_wallet_rpc_client::invoke(const std::string &method, const t_request &req, t_response &res, std::chrono::milliseconds timeout)
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    epee::json_rpc::request<t_request> req_t{};
    req_t.jsonrpc = "2.0";
    req_t.id = std::string("0");
    req_t.method = method;
    req_t.params = req;
    std::string body;
    if (!epee::serialization::store_t_to_json(req_t, body))
      throw rpc_error("could not write the request " + method);
    epee::net_utils::http::fields_list fields;
    fields.push_back(std::make_pair("Content-Type", "application/json; charset=utf-8"));
    const epee::net_utils::http::http_response_info *info = nullptr;
    const bool ok = m_http.invoke("/json_rpc", "POST", body, timeout, std::addressof(info), std::move(fields));
    wipe(body);
    if (!ok || !info)
      throw rpc_error("no answer from the Monero wallet program (" + method + ")", 0, true);
    if (info->m_response_code == 401)
      throw rpc_error("the Monero wallet program refused the login (" + method + ")");
    if (info->m_response_code != 200)
      throw rpc_error("the Monero wallet program answered " + std::to_string(info->m_response_code) + " (" + method + ")");
    // an error reply has no result, a good reply no error: read both ways
    epee::json_rpc::response<epee::json_rpc::dummy_result, epee::json_rpc::error> err_t{};
    if (epee::serialization::load_t_from_json(err_t, info->m_body) && (err_t.error.code != 0 || !err_t.error.message.empty()))
      throw rpc_error(err_t.error.message.empty() ? ("error " + std::to_string(err_t.error.code) + " (" + method + ")") : err_t.error.message, err_t.error.code);
    epee::json_rpc::response<t_response, epee::json_rpc::dummy_error> res_t{};
    if (!epee::serialization::load_t_from_json(res_t, info->m_body))
      throw rpc_error("the answer of the Monero wallet program was not understood (" + method + ")");
    res = std::move(res_t.result);
  }

  namespace
  {
    const std::chrono::milliseconds SHORT_CALL = std::chrono::seconds(30);
    // opening, scanning and sending can take long on a large wallet or a slow node
    const std::chrono::milliseconds LONG_CALL = std::chrono::minutes(10);
  }

  uint32_t monero_wallet_rpc_client::get_version()
  {
    EMPTY req;
    GET_VERSION_RES res;
    invoke("get_version", req, res, std::chrono::seconds(5));
    return res.version;
  }

  void monero_wallet_rpc_client::generate_from_keys(const std::string &filename, const epee::wipeable_string &password, const std::string &address,
      const epee::wipeable_string &spend_key_hex, const epee::wipeable_string &view_key_hex, uint64_t restore_height)
  {
    GENERATE_FROM_KEYS_REQ req;
    req.restore_height = restore_height;
    req.filename = filename;
    req.address = address;
    req.spendkey = to_string(spend_key_hex);
    req.viewkey = to_string(view_key_hex);
    req.password = to_string(password);
    GENERATE_FROM_KEYS_RES res;
    try
    {
      invoke("generate_from_keys", req, res, LONG_CALL);
    }
    catch (...)
    {
      wipe(req.spendkey); wipe(req.viewkey); wipe(req.password);
      throw;
    }
    wipe(req.spendkey); wipe(req.viewkey); wipe(req.password);
    if (res.address != address)
      throw rpc_error("the Monero wallet program made a wallet with another address than expected");
  }

  void monero_wallet_rpc_client::open_wallet(const std::string &filename, const epee::wipeable_string &password)
  {
    OPEN_WALLET_REQ req;
    req.filename = filename;
    req.password = to_string(password);
    EMPTY res;
    try
    {
      invoke("open_wallet", req, res, LONG_CALL);
    }
    catch (...)
    {
      wipe(req.password);
      throw;
    }
    wipe(req.password);
  }

  void monero_wallet_rpc_client::close_wallet()
  {
    EMPTY req, res;
    invoke("close_wallet", req, res, LONG_CALL);
  }

  void monero_wallet_rpc_client::store()
  {
    EMPTY req, res;
    invoke("store", req, res, LONG_CALL);
  }

  void monero_wallet_rpc_client::stop_wallet()
  {
    EMPTY req, res;
    invoke("stop_wallet", req, res, LONG_CALL);
  }

  std::string monero_wallet_rpc_client::get_main_address()
  {
    ACCOUNT_REQ req;
    GET_ADDRESS_RES res;
    invoke("get_address", req, res, SHORT_CALL);
    return res.address;
  }

  bool monero_wallet_rpc_client::is_own_address(const std::string &address)
  {
    ADDRESS_INDEX_REQ req;
    req.address = address;
    EMPTY res;
    try
    {
      invoke("get_address_index", req, res, SHORT_CALL);
    }
    catch (const rpc_error &e)
    {
      // the program's own answers for an address of somebody else (-2) or of no kind (-2 as well): any refusal
      if (e.no_connection || e.code == 0)
        throw;
      return false;
    }
    return true;
  }

  std::string monero_wallet_rpc_client::create_address(const std::string &label, uint32_t &index)
  {
    CREATE_ADDRESS_REQ req;
    req.label = label;
    CREATE_ADDRESS_RES res;
    invoke("create_address", req, res, SHORT_CALL);
    index = res.address_index;
    return res.address;
  }

  monero_balance monero_wallet_rpc_client::get_balance()
  {
    ACCOUNT_REQ req;
    GET_BALANCE_RES res;
    invoke("get_balance", req, res, SHORT_CALL);
    monero_balance b;
    b.balance = res.balance;
    b.unlocked_balance = res.unlocked_balance;
    b.blocks_to_unlock = res.blocks_to_unlock;
    return b;
  }

  uint64_t monero_wallet_rpc_client::get_height()
  {
    EMPTY req;
    GET_HEIGHT_RES res;
    invoke("get_height", req, res, SHORT_CALL);
    return res.height;
  }

  void monero_wallet_rpc_client::refresh()
  {
    EMPTY req, res;
    invoke("refresh", req, res, LONG_CALL);
  }

  void monero_wallet_rpc_client::set_attribute(const std::string &key, const std::string &value)
  {
    ATTRIBUTE req;
    req.key = key;
    req.value = value;
    EMPTY res;
    invoke("set_attribute", req, res, SHORT_CALL);
  }

  bool monero_wallet_rpc_client::get_attribute(const std::string &key, std::string &value)
  {
    ATTRIBUTE req, res;
    req.key = key;
    try
    {
      invoke("get_attribute", req, res, SHORT_CALL);
    }
    catch (const rpc_error &e)
    {
      // Monero's WALLET_RPC_ERROR_CODE_ATTRIBUTE_NOT_FOUND
      if (e.code == -45)
        return false;
      throw;
    }
    value = res.value;
    return true;
  }

  void monero_wallet_rpc_client::set_auto_refresh(bool enable, uint32_t period_seconds)
  {
    AUTO_REFRESH_REQ req;
    req.enable = enable;
    req.period = period_seconds;
    EMPTY res;
    invoke("auto_refresh", req, res, SHORT_CALL);
  }

  monero_sent monero_wallet_rpc_client::transfer(const std::string &address, uint64_t amount, bool do_not_relay)
  {
    TRANSFER_REQ req;
    DESTINATION d;
    d.amount = amount;
    d.address = address;
    req.destinations.push_back(d);
    req.do_not_relay = do_not_relay;
    TRANSFER_RES res;
    invoke("transfer", req, res, LONG_CALL);
    monero_sent s;
    s.txids.push_back(res.tx_hash);
    s.amount = res.amount;
    s.fee = res.fee;
    return s;
  }

  monero_prepared monero_wallet_rpc_client::prepare_transfer(const std::string &address, uint64_t amount)
  {
    TRANSFER_REQ req;
    DESTINATION d;
    d.amount = amount;
    d.address = address;
    req.destinations.push_back(d);
    req.do_not_relay = true;
    req.get_tx_metadata = true;
    TRANSFER_RES res;
    invoke("transfer", req, res, LONG_CALL);
    monero_prepared p;
    p.txid = res.tx_hash;
    p.amount = res.amount;
    p.fee = res.fee;
    p.metadata = res.tx_metadata;
    return p;
  }

  std::string monero_wallet_rpc_client::relay(const std::string &metadata)
  {
    RELAY_TX_REQ req;
    req.hex = metadata;
    RELAY_TX_RES res;
    invoke("relay_tx", req, res, LONG_CALL);
    return res.tx_hash;
  }

  int64_t monero_wallet_rpc_client::get_confirmations(const std::string &txid)
  {
    GET_TRANSFER_BY_TXID_REQ req;
    req.txid = txid;
    GET_TRANSFER_BY_TXID_RES res;
    try
    {
      invoke("get_transfer_by_txid", req, res, SHORT_CALL);
    }
    catch (const rpc_error &e)
    {
      // the program's own answer "Transaction not found" (-8); anything else is an error of the call
      if (e.no_connection || e.code != -8)
        throw;
      return -1;
    }
    if (res.transfer.type == "failed")
      return -1;
    return static_cast<int64_t>(std::min<uint64_t>(res.transfer.confirmations, INT64_MAX));
  }

  monero_sent monero_wallet_rpc_client::sweep_all(const std::string &address, bool do_not_relay)
  {
    SWEEP_ALL_REQ req;
    req.address = address;
    req.do_not_relay = do_not_relay;
    SWEEP_ALL_RES res;
    invoke("sweep_all", req, res, LONG_CALL);
    monero_sent s;
    s.txids = res.tx_hash_list;
    for (uint64_t a : res.amount_list)
      s.amount += a;
    for (uint64_t f : res.fee_list)
      s.fee += f;
    return s;
  }

  std::vector<monero_transfer> monero_wallet_rpc_client::get_transfers(bool in, bool out, bool pending, bool pool)
  {
    GET_TRANSFERS_REQ req;
    req.in = in;
    req.out = out;
    req.pending = pending;
    req.pool = pool;
    GET_TRANSFERS_RES res;
    invoke("get_transfers", req, res, LONG_CALL);
    std::vector<monero_transfer> r;
    const auto add = [&r](const std::vector<TRANSFER_ENTRY> &list)
    {
      for (const TRANSFER_ENTRY &e : list)
      {
        monero_transfer t;
        t.txid = e.txid;
        t.type = e.type;
        t.amount = e.amount;
        t.fee = e.fee;
        t.height = e.height;
        t.timestamp = e.timestamp;
        t.confirmations = e.confirmations;
        t.unlock_time = e.unlock_time;
        t.locked = e.locked;
        t.address = e.address;
        t.subaddr_minor = e.subaddr_index.minor;
        r.push_back(std::move(t));
      }
    };
    add(res.in);
    add(res.out);
    add(res.pending);
    add(res.pool);
    // newest last: those without a block (height 0) after the others
    std::stable_sort(r.begin(), r.end(), [](const monero_transfer &a, const monero_transfer &b)
    {
      const bool a_in_block = a.height != 0, b_in_block = b.height != 0;
      if (a_in_block != b_in_block)
        return a_in_block;
      if (a.height != b.height)
        return a.height < b.height;
      return a.timestamp < b.timestamp;
    });
    return r;
  }

  bool get_monero_daemon_height(const std::string &address, uint64_t &height, std::string &err)
  {
    epee::net_utils::http::url_content url;
    if (!epee::net_utils::parse_url(address, url) || url.host.empty())
    {
      err = "the address of the Monero node is not understood: " + address;
      return false;
    }
    if (url.port == 0)
      url.port = 18081;
    const bool https = url.schema == "https";
    epee::net_utils::http::http_simple_client http;
    http.set_server(url.host, std::to_string(url.port), std::nullopt,
        https ? epee::net_utils::ssl_support_t::e_ssl_support_enabled : epee::net_utils::ssl_support_t::e_ssl_support_autodetect);
    EMPTY req;
    DAEMON_GET_INFO_RES res;
    if (!epee::net_utils::invoke_http_json_rpc("/json_rpc", "get_info", req, res, http, std::chrono::seconds(15)) || res.height == 0)
    {
      err = "the Monero node at " + address + " did not answer";
      return false;
    }
    height = res.height;
    return true;
  }
}
