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

#pragma once

#include <cstdint>
#include <string>
#include <vector>

// A program that the wallet starts and stops: the Monero wallet program of the savings account.
namespace savings
{
  class child_process
  {
  public:
    child_process();
    ~child_process(); // stops the program
    child_process(const child_process&) = delete;
    child_process &operator=(const child_process&) = delete;

    // Starts `program` with the arguments (the program's name is not one of them). Its output goes to `log_file`
    // (appended), or nowhere if that is empty. The program does not get the terminal's signals (Ctrl-C), and on
    // Linux it is stopped when the wallet dies. False with the reason in err.
    bool start(const std::string &program, const std::vector<std::string> &args, const std::string &log_file, std::string &err);
    // Whether it was started and has not ended.
    bool running();
    // Asks it to end, waits up to `wait_seconds`, then ends it by force.
    void stop(unsigned int wait_seconds = 15);

  private:
#ifdef _WIN32
    void *m_process;
#else
    int m_pid;
#endif
  };

  // The full path of a program: `name` itself if it has a directory part and exists, else the first match in
  // `extra_dir` (if not empty) and then the directories of PATH that are full paths (the current directory is
  // never searched). Empty if not found.
  std::string find_program(const std::string &name, const std::string &extra_dir);

  // The directory of the running program itself, asked from the system (not taken from how it was called).
  // Empty where the system does not say.
  std::string own_program_dir();

  // A TCP port of this computer (127.0.0.1) that nothing listens on right now: 0 if none could be found.
  uint16_t find_free_local_port();
}
