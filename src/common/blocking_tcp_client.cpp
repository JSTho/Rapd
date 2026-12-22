#include "blocking_tcp_client.h"


// The most that is read while a reply has not ended. The longest reply a wallet asks for, the list of the
// block verifiers, is some tens of kilobytes; without a limit a server could make the wallet buffer
// whatever it sends until the read time limit.
static constexpr std::size_t MAX_REPLY_SIZE = 1024 * 1024;

client::client()
    : socket_(io_context_),
      deadline_(io_context_),
      input_buffer_(MAX_REPLY_SIZE)
{
  deadline_.expires_at(boost::asio::steady_timer::time_point::max());
  check_deadline();
}

void client::connect(const std::string &host, const std::string &service, std::chrono::milliseconds timeout)
{
  // address_configured was the default flag of the resolver query this call replaces
  tcp::resolver::results_type endpoints = tcp::resolver(io_context_).resolve(host, service, tcp::resolver::address_configured);
  deadline_.expires_after(timeout);

  boost::system::error_code ec = boost::asio::error::would_block;
  boost::asio::async_connect(socket_, endpoints, [&ec](const boost::system::error_code &result, const tcp::endpoint&) { ec = result; });

  // Block until the asynchronous operation has completed.
  do
    io_context_.run_one();
  while (ec == boost::asio::error::would_block);

  if (ec || !socket_.is_open())
    throw boost::system::system_error(
        ec ? ec : boost::asio::error::operation_aborted);
}

std::string client::read_until(char until, std::chrono::milliseconds timeout)
{
  deadline_.expires_after(timeout);

  boost::system::error_code ec = boost::asio::error::would_block;
  boost::asio::async_read_until(socket_, input_buffer_, until, [&ec](const boost::system::error_code &result, std::size_t) { ec = result; });
  
  // Block until the asynchronous operation has completed.
  do
    io_context_.run_one();
  while (ec == boost::asio::error::would_block);

  if (ec)
    throw boost::system::system_error(ec);

  std::string line;
  std::istream is(&input_buffer_);
  std::getline(is, line, until);
  return line;
}

void client::write_line(const std::string &line, std::chrono::milliseconds timeout)
{
  std::string data = line ;//+ "\n";
  deadline_.expires_after(timeout);

  boost::system::error_code ec = boost::asio::error::would_block;
  boost::asio::async_write(socket_, boost::asio::buffer(data), [&ec](const boost::system::error_code &result, std::size_t) { ec = result; });

  // Block until the asynchronous operation has completed.
  do
    io_context_.run_one();
  while (ec == boost::asio::error::would_block);

  if (ec)
    throw boost::system::system_error(ec);
}

void client::check_deadline()
{
  // Check whether the deadline has passed. We compare the deadline against
  // the current time since a new asynchronous operation may have moved the
  // deadline before this actor had a chance to run.
  if (deadline_.expiry() <= boost::asio::steady_timer::clock_type::now())
  {
    // The deadline has passed. The socket is closed so that any outstanding
    // asynchronous operations are cancelled. This allows the blocked
    // connect(), read_line() or write_line() functions to return.
    boost::system::error_code ignored_ec;
    socket_.close(ignored_ec);

    // There is no longer an active deadline. The expiry is set to positive
    // infinity so that the actor takes no action until a new deadline is set.
    deadline_.expires_at(boost::asio::steady_timer::time_point::max());
  }

  // Put the actor back to sleep.
  deadline_.async_wait([this](const boost::system::error_code&) { check_deadline(); });
}