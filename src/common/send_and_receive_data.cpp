#include <boost/asio.hpp>
#include <boost/asio/steady_timer.hpp>
#include <iostream>
 #include <vector>
#include <string>
#include <memory> // For std::shared_ptr
#include <algorithm>
#include <array>
#include <chrono>
#include <ctime>
#include <functional>
#include <thread>

#include "crypto/crypto.h"


#include "common/send_and_receive_data.h"
#include "common/blocking_tcp_client.h"
#include "send_and_receive_data.h"


std::string send_and_receive_data(std::string IP_address,std::string data2, int send_or_receive_socket_data_timeout_settings)
{
  // Variables
  std::string string;
  auto connection_timeout = std::chrono::milliseconds(CONNECTION_TIMEOUT_SETTINGS);
  auto send_and_receive_data_timeout = std::chrono::milliseconds(send_or_receive_socket_data_timeout_settings);

  try
  {
    // add the end string to the data
    data2 += SOCKET_END_STRING;

    client c;
    c.connect(IP_address, SEND_DATA_PORT, connection_timeout);
    
    // send the message and read the response
    c.write_line(data2, send_and_receive_data_timeout);
    string = c.read_until('}', send_and_receive_data_timeout);
  }
  catch (std::exception &ex)
  {
    return "";
  }
  return string;
}


namespace rapidly_net {
namespace {
// The most that is read from one server while its reply has not ended. A reply to XCASH_GET_BLOCK_HASH
// is a few hundred bytes; without a limit a server could make the daemon buffer whatever it sends
// until the read time limit.
constexpr std::size_t MAX_REPLY_SIZE = 1024 * 1024;

// Everything one request owns. The handlers of the request keep it alive.
struct request_state {
    tcp::socket socket;
    boost::asio::steady_timer timer;
    boost::asio::streambuf reply_buffer;
    RapidlyResult result;
    std::string message;
    bool done = false;      // the result of this request has been recorded
    unsigned step = 0;      // counts the time limits set so far

    explicit request_state(boost::asio::io_context& io_context)
        : socket(io_context), timer(io_context), reply_buffer(MAX_REPLY_SIZE) {}
};
} // namespace

// Function to send a message and receive a reply from a single server asynchronously.
// Every request records exactly one result and calls on_complete exactly once, whichever of its
// steps ends it (name lookup, connection, write, read, or the time limit of one of the last three).
void rapidly_send_msg_async(
    const std::string& server,
    const std::string& port,
    const std::string& message,
    boost::asio::io_context& io_context,
    std::vector<RapidlyResult>* results,
    std::function<void()> on_complete,
    const std::string& message_ender = "|END|"
) {
    std::shared_ptr<request_state> state;
    try {
        state = std::make_shared<request_state>(io_context);
    } catch (const std::exception& ex) {
        RapidlyResult result;
        result.server_info = server + ":" + port;
        result.reply = "Error: " + std::string(ex.what());
        results->push_back(result);
        on_complete();
        return;
    }
    state->result.server_info = server + ":" + port;
    state->message = message + "|END|";

    // Ends the request. Only the first call counts: a time limit closes the socket, and the
    // operation it interrupts then reports its own error for a request that is already over.
    const auto finish = [state, results, on_complete](const std::string& reply) {
        if (state->done) {
            return;
        }
        state->done = true;
        try {
            state->timer.cancel();
        } catch (const std::exception&) {
        }
        boost::system::error_code ignored;
        state->socket.close(ignored);
        state->result.reply = reply;
        results->push_back(state->result);
        on_complete();
    };

    // Sets the time limit of the step that starts now. A limit that was set for an earlier step
    // can still be delivered after that step has ended; it is told apart by its number.
    const auto set_time_limit = [state, finish](std::chrono::milliseconds limit, const char* error) {
        const unsigned step = ++state->step;
        state->timer.expires_after(limit);
        state->timer.async_wait([state, finish, step, error](const boost::system::error_code& ec) {
            if (!ec && step == state->step) {
                finish(error);
            }
        });
    };

    // The name lookup blocks, as it always did here.
    tcp::endpoint endpoint;
    try {
        tcp::resolver resolver(io_context);
        const auto endpoints = resolver.resolve(server, port);
        if (endpoints.begin() == endpoints.end()) {
            finish("Error: no address");
            return;
        }
        endpoint = *endpoints.begin();
    } catch (const std::exception& ex) {
        finish("Error: " + std::string(ex.what()));
        return;
    }

    // The connection and its time limit start when the caller runs the io_context. Started here, the
    // limit of this server would already be running while the names of the servers after it are
    // looked up, and a slow lookup would count as a connection timeout of the servers before it.
    boost::asio::post(io_context, [state, finish, set_time_limit, message_ender, endpoint]() {
        set_time_limit(std::chrono::milliseconds(300), "Error: Connection Timeout occurred");
        state->socket.async_connect(endpoint, [state, finish, set_time_limit, message_ender](const boost::system::error_code& ec) {
            if (state->done) {
                return;
            }
            if (ec) {
                finish("Error: " + ec.message());
                return;
            }

            set_time_limit(std::chrono::milliseconds(600), "Error: Write Timeout occurred");
            boost::asio::async_write(state->socket, boost::asio::buffer(state->message), [state, finish, set_time_limit, message_ender](const boost::system::error_code& ec, std::size_t) {
                if (state->done) {
                    return;
                }
                if (ec) {
                    finish("Error: " + ec.message());
                    return;
                }

                set_time_limit(std::chrono::seconds(6), "Error: Read Timeout occurred");
                boost::asio::async_read_until(state->socket, state->reply_buffer, message_ender, [state, finish](const boost::system::error_code& ec, std::size_t bytes_transferred) {
                    if (state->done) {
                        return;
                    }
                    if (ec) {
                        finish("Error: " + ec.message());
                        return;
                    }
                    finish(std::string(boost::asio::buffers_begin(state->reply_buffer.data()),
                                       boost::asio::buffers_begin(state->reply_buffer.data()) + bytes_transferred));
                });
            });
        });
    });
}


void rapidly_send_multi_msg_async(
    const std::vector<std::string>& servers,
    const std::string& message,
    std::vector<RapidlyResult>* results,
    const std::string& message_ender = "|END|"
    ) {
    boost::asio::io_context io_context;
    std::size_t pending_operations = servers.size();
    std::vector<RapidlyResult> all_results;

    if (servers.empty()) {
        std::cerr << "Error: No servers provided." << std::endl;
        return;
    }

    // Completion handler: called once for every server
    auto on_complete = [&]() {
        if (pending_operations > 0 && --pending_operations == 0) {
            io_context.stop();
        }
    };

    // Start sending messages asynchronously
    for (const auto& server : servers) {
        rapidly_send_msg_async(server, "18283", message, io_context, &all_results, on_complete, message_ender);
    }

    // Returns when the last server has completed
    io_context.run();

    for (auto result : all_results) {
    // std::cout << "Server: " << result.server_info << "\n";
    if (result.reply.rfind("Error:", 0) != 0) {
        // Remove message ender
        if (result.reply.size() >= message_ender.size() && 
            result.reply.compare(result.reply.size() - message_ender.size(), message_ender.size(), message_ender) == 0) {
            result.reply.erase(result.reply.size() - message_ender.size());
    
            results->push_back(result);
        }
        // std::cout << "Reply: " << result.reply << "\n";
    }else{
        // std::cout << result.server_info << " : " << result.reply << "\n";
    }
}

}

std::vector<std::string> extract_block_verifiers_IP_address_list(const std::string& message) {
    std::vector<std::string> ip_list;
    std::string key = "block_verifiers_IP_address_list";
    std::size_t start_pos = message.find(key);

    if (start_pos != std::string::npos) {
        start_pos = message.find(":", start_pos + key.length());
        start_pos = message.find("\"", start_pos + 1);
        std::size_t end_pos = message.find("\"", start_pos + 1);
        if (start_pos != std::string::npos && end_pos != std::string::npos) {
            std::string ip_list_str = message.substr(start_pos + 1, end_pos - start_pos - 1);
            std::stringstream ss(ip_list_str);
            std::string ip;
            while (std::getline(ss, ip, '|')) {
                ip_list.push_back(ip);
            }
        }
    }

    return ip_list;
}


void get_block_hashes(std::size_t block_height, std::vector<std::string>& servers, std::vector<std::string>& hashes) {
    std::string message_str = "{\r\n \"message_settings\": \"XCASH_GET_BLOCK_HASH\",\r\n\"block_height\": " + std::to_string(block_height) + "\r\n}";

    std::vector<RapidlyResult> results;
    rapidly_send_multi_msg_async(servers, message_str, &results);

    // Populate the cache with the results
    for (const auto& result : results) {
        if (!result.reply.empty()) {
            std::size_t start_pos = result.reply.find("\"block_hash\":\"");
            if (start_pos != std::string::npos) {
                start_pos += std::string("\"block_hash\":\"").length();
                std::size_t end_pos = result.reply.find("\"", start_pos);
                if (end_pos != std::string::npos) {
                    std::string hash = result.reply.substr(start_pos, end_pos - start_pos);
                    hashes.push_back({hash});
                }
            }
        }
    }
}


void wait_for_valid_data_time(const int settings) {
    for (;;) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        // the minute of the hour in UTC
        const std::time_t now = std::time(nullptr);
        if (now < 0) {
            break;
        }
        const int minute = static_cast<int>((now / 60) % 60);
        if (settings == 0 ? (minute % BLOCK_TIME == 2 || minute % BLOCK_TIME == 3) : minute == 3) {
            break;
        }
    }

    // wait a random amount of time, so all messages from wallets that have been waiting dont get sent at the same time
    std::this_thread::sleep_for(std::chrono::milliseconds(crypto::rand_range<unsigned>(SOCKET_CONNECTION_MINIMUM_BUFFER_SETTINGS, SOCKET_CONNECTION_MAXIMUM_BUFFER_SETTINGS)));
}


std::string send_and_receive_data_network_data_nodes(const std::string& message, const std::function<bool(const std::string&)>& accept) {
    std::array<std::string, NETWORK_DATA_NODES_AMOUNT> network_data_nodes = {{NETWORK_DATA_NODE_IP_ADDRESS_1, NETWORK_DATA_NODE_IP_ADDRESS_2, NETWORK_DATA_NODE_IP_ADDRESS_3, NETWORK_DATA_NODE_IP_ADDRESS_4, NETWORK_DATA_NODE_IP_ADDRESS_5}};
    std::shuffle(network_data_nodes.begin(), network_data_nodes.end(), crypto::random_device{});

    for (const std::string& network_data_node : network_data_nodes) {
        const std::string reply = send_and_receive_data(network_data_node, message);
        std::this_thread::sleep_for(std::chrono::milliseconds(1000));
        if (accept(reply)) {
            return reply;
        }
    }
    return std::string();
}


std::string get_current_block_verifiers_list() {
    static const char message[] = "{\r\n \"message_settings\": \"NODE_TO_NETWORK_DATA_NODES_GET_CURRENT_BLOCK_VERIFIERS_LIST\",\r\n}";

    return send_and_receive_data_network_data_nodes(message, [](const std::string& reply) {
        // The reply holds three lists (public addresses, public keys, IP addresses) with a "|" after every
        // entry, and the callers take a third of the "|" as the number of block verifiers. With fewer than
        // three there is nobody to send to, and no answers would count as the majority of nobody.
        return reply.find("\"block_verifiers_IP_address_list\": \"") != std::string::npos && std::count(reply.begin(), reply.end(), '|') >= 3;
    });
}


} // namespace rapidly_net


