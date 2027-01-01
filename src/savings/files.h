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

#include <string>

#include "wipeable_string.h"

namespace savings
{
  // Writes a file so that it is either the old or the new content after a crash: to a second file, forced to
  // the disk, then put in the place of the first. False if it could not be written.
  bool write_file_durably(const std::string &path, const std::string &content);
  // False if the file is not there or cannot be read.
  bool read_file(const std::string &path, std::string &content);
  // Writes a new file that only the user can read, with this content. Whatever was at the path is removed first, and
  // the file is made with those rights from its first moment, not through a link that somebody put in its place.
  // False if it could not be written (then nothing is left there).
  bool write_private_file(const std::string &path, const std::string &content);
  // A file that is there already is made readable by the user alone (a link is not followed). True if it is so now,
  // or if there is no such file.
  bool make_file_private(const std::string &path);
  // The password in the content of a password file: its first line, or, in a config file of Haveno's own, what its
  // line apiPassword= says, read as Haveno reads it (the line without the blanks around it, "\:" for ":"). Then the
  // Haveno daemon (--configFile) and the wallet read the same file, and the password is on no command line.
  epee::wipeable_string password_in_file(const std::string &content);
}
