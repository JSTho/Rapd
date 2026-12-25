#pragma once

#include <thread>
#include <future>
#include <algorithm>
#include <cstdio>
#include <cmath>
#include <stdlib.h>
#include <fstream>
#include <boost/filesystem.hpp>
#include <boost/range/adaptor/reversed.hpp>
#include <boost/asio.hpp>
#include <boost/asio/use_future.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/thread.hpp>

#include <boost/asio/connect.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/streambuf.hpp>
#include <boost/system/system_error.hpp>
#include <boost/asio/write.hpp>
#include <cstdlib>
#include <iostream>
#include <string>
#include <functional>
#include <vector>

using boost::asio::ip::tcp;



#include "cryptonote_config.h"

std::string send_and_receive_data(std::string IP_address,std::string data2, int send_or_receive_socket_data_timeout_settings = SEND_OR_RECEIVE_SOCKET_DATA_TIMEOUT_SETTINGS);

namespace rapidly_net {
// Structure to store results
struct RapidlyResult {
    std::string server_info;
    std::string reply;
};
void rapidly_send_msg_async(const std::string &server, const std::string &port, const std::string &message, boost::asio::io_context &io_context, std::vector<RapidlyResult> *results, std::function<void()> on_complete, const std::string &message_ender);
void rapidly_send_multi_msg_async(const std::vector<std::string> &servers, const std::string &message, std::vector<RapidlyResult> *results, const std::string &message_ender);
std::vector<std::string> extract_block_verifiers_IP_address_list(const std::string &message);
void get_block_hashes(std::size_t block_height, std::vector<std::string> &servers, std::vector<std::string> &hashes);

// The wallet side of the delegate commands (vote, revote, vote_status, delegate_register, delegate_update,
// delegate_recover). The command line wallet, the wallet RPC server and the wallet API share this code.

// Waits for the minutes in which the block verifiers take messages from wallets (settings 0: minute 2 or 3
// of a block time, for the delegate commands; otherwise minute 3 of the hour, for votes), then for a random
// 5 to 10 seconds, so that the wallets that have been waiting do not all send at the same moment.
void wait_for_valid_data_time(int settings);

// Sends the message to the network data nodes, one after the other in random order and each one once,
// until a reply is accepted. Returns that reply, or an empty string when no data node sent one.
std::string send_and_receive_data_network_data_nodes(const std::string &message, const std::function<bool(const std::string&)> &accept);

// The reply of a network data node that lists the current block verifiers, or an empty string when no data
// node sent a list with at least one block verifier in it.
std::string get_current_block_verifiers_list();
}