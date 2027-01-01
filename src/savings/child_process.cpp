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

#include "child_process.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <thread>
#include <boost/asio.hpp>
#include <boost/filesystem.hpp>
#include <boost/algorithm/string.hpp>

#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#endif

#include "common/util.h"
#include "misc_log_ex.h"

#undef RAPIDLY_DEFAULT_LOG_CATEGORY
#define RAPIDLY_DEFAULT_LOG_CATEGORY "wallet.savings"

namespace savings
{
#ifdef _WIN32
  child_process::child_process(): m_process(nullptr) {}

  namespace
  {
    // one argument of a Windows command line (the rules of CommandLineToArgvW)
    std::string quote_arg(const std::string &arg)
    {
      if (!arg.empty() && arg.find_first_of(" \t\n\v\"") == std::string::npos)
        return arg;
      std::string r = "\"";
      for (size_t i = 0; ; ++i)
      {
        size_t backslashes = 0;
        while (i < arg.size() && arg[i] == '\\')
        {
          ++i;
          ++backslashes;
        }
        if (i == arg.size())
        {
          r.append(backslashes * 2, '\\');
          break;
        }
        if (arg[i] == '"')
          r.append(backslashes * 2 + 1, '\\');
        else
          r.append(backslashes, '\\');
        r.push_back(arg[i]);
      }
      r.push_back('"');
      return r;
    }
  }

  bool child_process::start(const std::string &program, const std::vector<std::string> &args, const std::string &log_file, std::string &err)
  {
    if (running())
    {
      err = "already running";
      return false;
    }
    std::string command_line = quote_arg(program);
    for (const std::string &a : args)
      command_line += " " + quote_arg(a);

    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE out = CreateFileA(log_file.empty() ? "NUL" : log_file.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    STARTUPINFOA si = {};
    si.cb = sizeof(si);
    if (out != INVALID_HANDLE_VALUE)
    {
      si.dwFlags = STARTF_USESTDHANDLES;
      si.hStdOutput = out;
      si.hStdError = out;
      si.hStdInput = INVALID_HANDLE_VALUE;
    }
    PROCESS_INFORMATION pi;
    // its own process group: Ctrl-C in the wallet's console does not reach it
    const BOOL ok = CreateProcessA(program.c_str(), &command_line[0], nullptr, nullptr, TRUE, CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (out != INVALID_HANDLE_VALUE)
      CloseHandle(out);
    if (!ok)
    {
      err = "CreateProcess failed with error " + std::to_string(GetLastError());
      return false;
    }
    CloseHandle(pi.hThread);
    m_process = pi.hProcess;
    return true;
  }

  bool child_process::running()
  {
    if (!m_process)
      return false;
    if (WaitForSingleObject(static_cast<HANDLE>(m_process), 0) == WAIT_TIMEOUT)
      return true;
    CloseHandle(static_cast<HANDLE>(m_process));
    m_process = nullptr;
    return false;
  }

  void child_process::stop(unsigned int wait_seconds)
  {
    if (!m_process)
      return;
    // the program was asked to end over its own interface by the caller: wait for that, then end it
    if (WaitForSingleObject(static_cast<HANDLE>(m_process), wait_seconds * 1000) == WAIT_TIMEOUT)
    {
      TerminateProcess(static_cast<HANDLE>(m_process), 1);
      WaitForSingleObject(static_cast<HANDLE>(m_process), 5000);
    }
    CloseHandle(static_cast<HANDLE>(m_process));
    m_process = nullptr;
  }
#else
  child_process::child_process(): m_pid(-1) {}

  bool child_process::start(const std::string &program, const std::vector<std::string> &args, const std::string &log_file, std::string &err)
  {
    if (running())
    {
      err = "already running";
      return false;
    }
    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(program.c_str()));
    for (const std::string &a : args)
      argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);

    // a pipe that closes when the program has been started, and carries errno if it could not be
    int report[2];
    if (pipe(report) != 0)
    {
      err = std::string("pipe: ") + strerror(errno);
      return false;
    }
    fcntl(report[1], F_SETFD, FD_CLOEXEC);
    const pid_t parent = getpid();

    const pid_t pid = fork();
    if (pid < 0)
    {
      err = std::string("fork: ") + strerror(errno);
      close(report[0]);
      close(report[1]);
      return false;
    }
    if (pid == 0)
    {
      // the child: only calls that are safe after a fork from a program with threads
      setsid(); // no terminal: Ctrl-C in the wallet is not for this program
      // what the program writes (its log, which names the account's address, and its wallet files) only the user reads
      umask(077);
#ifdef __linux__
      prctl(PR_SET_PDEATHSIG, SIGTERM);
      if (getppid() != parent)
        _exit(EXIT_FAILURE); // the wallet died in between
#else
      (void)parent;
#endif
      const int in = open("/dev/null", O_RDONLY);
      if (in >= 0)
        dup2(in, 0);
      const int out = open(log_file.empty() ? "/dev/null" : log_file.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
      if (out >= 0)
      {
        dup2(out, 1);
        dup2(out, 2);
      }
      // keep 0, 1, 2 and the report pipe
      if (report[1] != 3)
      {
        dup2(report[1], 3);
        fcntl(3, F_SETFD, FD_CLOEXEC);
      }
      tools::closefrom(4);
      execv(program.c_str(), argv.data());
      const int e = errno;
      if (write(3, &e, sizeof(e)) < 0) {}
      _exit(EXIT_FAILURE);
    }

    close(report[1]);
    int child_errno = 0;
    ssize_t n;
    do { n = read(report[0], &child_errno, sizeof(child_errno)); } while (n < 0 && errno == EINTR);
    close(report[0]);
    if (n == sizeof(child_errno))
    {
      int status;
      waitpid(pid, &status, 0);
      err = "could not start " + program + ": " + strerror(child_errno);
      return false;
    }
    m_pid = pid;
    return true;
  }

  bool child_process::running()
  {
    if (m_pid <= 0)
      return false;
    int status;
    const pid_t r = waitpid(m_pid, &status, WNOHANG);
    if (r == 0)
      return true;
    // ended, or (where SIGCHLD is ignored, as tools::spawn sets it) already reaped
    m_pid = -1;
    return false;
  }

  void child_process::stop(unsigned int wait_seconds)
  {
    if (m_pid <= 0)
      return;
    kill(m_pid, SIGTERM);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(wait_seconds);
    while (running())
    {
      if (std::chrono::steady_clock::now() >= deadline)
      {
        MWARNING("The program " << m_pid << " did not end when asked: ending it");
        kill(m_pid, SIGKILL);
        int status;
        waitpid(m_pid, &status, 0);
        m_pid = -1;
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
  }
#endif

  child_process::~child_process()
  {
    try { stop(); } catch (...) {}
  }

  std::string find_program(const std::string &name, const std::string &extra_dir)
  {
    namespace fs = boost::filesystem;
    boost::system::error_code ec;
    const fs::path p(name);
    if (p.has_parent_path())
      return fs::is_regular_file(p, ec) ? fs::absolute(p).string() : std::string();
    std::vector<std::string> names{name};
#ifdef _WIN32
    if (!boost::algorithm::iends_with(name, ".exe"))
      names.push_back(name + ".exe");
    const char separator = ';';
#else
    const char separator = ':';
#endif
    std::vector<std::string> dirs;
    if (!extra_dir.empty())
      dirs.push_back(extra_dir);
    if (const char *path = getenv("PATH"))
    {
      std::vector<std::string> parts;
      const std::string s(path);
      boost::split(parts, s, [separator](char c) { return c == separator; });
      // an empty or relative entry means the directory the user happens to stand in: a program found there is
      // not one the user chose
      for (const std::string &d : parts)
        if (!d.empty() && fs::path(d).is_absolute())
          dirs.push_back(d);
    }
    for (const std::string &d : dirs)
      for (const std::string &n : names)
      {
        const fs::path candidate = fs::path(d) / n;
        if (fs::is_regular_file(candidate, ec))
          return fs::absolute(candidate).string();
      }
    return std::string();
  }

  std::string own_program_dir()
  {
    namespace fs = boost::filesystem;
    boost::system::error_code ec;
#if defined(_WIN32)
    wchar_t buffer[32768];
    const DWORD n = GetModuleFileNameW(NULL, buffer, sizeof(buffer) / sizeof(buffer[0]));
    if (n == 0 || n >= sizeof(buffer) / sizeof(buffer[0]))
      return std::string();
    return fs::path(std::wstring(buffer, n)).parent_path().string();
#elif defined(__APPLE__)
    char buffer[4096];
    uint32_t size = sizeof(buffer);
    if (_NSGetExecutablePath(buffer, &size) != 0)
      return std::string();
    const fs::path p = fs::canonical(fs::path(buffer), ec);
    return ec ? std::string() : p.parent_path().string();
#else
    // Linux, and the systems that keep the same link
    const fs::path p = fs::read_symlink("/proc/self/exe", ec);
    if (ec || !p.is_absolute())
      return std::string();
    return p.parent_path().string();
#endif
  }

  uint16_t find_free_local_port()
  {
    try
    {
      boost::asio::io_context io;
      boost::asio::ip::tcp::acceptor acceptor(io, boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address_v4("127.0.0.1"), 0));
      return acceptor.local_endpoint().port();
    }
    catch (const std::exception &e)
    {
      MERROR("No free local port: " << e.what());
      return 0;
    }
  }
}
