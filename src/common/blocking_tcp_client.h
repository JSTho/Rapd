#include <boost/asio/connect.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/streambuf.hpp>
#include <boost/system/system_error.hpp>
#include <boost/asio/write.hpp>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>

using boost::asio::ip::tcp;

//----------------------------------------------------------------------

//
// This class manages socket timeouts by applying the concept of a deadline.
// Each asynchronous operation is given a deadline by which it must complete.
// Deadlines are enforced by an "actor" that persists for the lifetime of the
// client object:
//
//  +----------------+
//  |                |
//  | check_deadline |<---+
//  |                |    |
//  +----------------+    | async_wait()
//              |         |
//              +---------+
//

class client
{
public:
    client();

    void connect(const std::string &host, const std::string &service, std::chrono::milliseconds timeout);

    std::string read_until(char until, std::chrono::milliseconds timeout);

    void write_line(const std::string &line, std::chrono::milliseconds timeout);

private:
    void check_deadline();

    boost::asio::io_context io_context_;
    tcp::socket socket_;
    boost::asio::steady_timer deadline_;
    boost::asio::streambuf input_buffer_;
};