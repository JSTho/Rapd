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

#include "files.h"

#include <cstdio>
#include <boost/filesystem.hpp>

#ifdef _WIN32
#include <io.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace savings
{
  bool write_file_durably(const std::string &path, const std::string &content)
  {
    const std::string tmp = path + ".new";
#ifdef _WIN32
    FILE *f = fopen(tmp.c_str(), "wb");
#else
    // only the user reads it
    const int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    FILE *f = fd < 0 ? nullptr : fdopen(fd, "wb");
    if (fd >= 0 && !f)
      close(fd);
#endif
    if (!f)
      return false;
    bool ok = content.empty() || fwrite(content.data(), 1, content.size(), f) == content.size();
    ok = fflush(f) == 0 && ok;
#ifdef _WIN32
    ok = _commit(_fileno(f)) == 0 && ok;
#else
    ok = fsync(fileno(f)) == 0 && ok;
#endif
    ok = fclose(f) == 0 && ok;
    boost::system::error_code ec;
    if (!ok)
    {
      boost::filesystem::remove(tmp, ec);
      return false;
    }
    boost::filesystem::rename(tmp, path, ec);
    if (ec)
    {
      boost::filesystem::remove(tmp, ec);
      return false;
    }
#ifndef _WIN32
    // the new name itself must reach the disk too
    const std::string dir = boost::filesystem::absolute(boost::filesystem::path(path)).parent_path().string();
    const int dfd = open(dir.c_str(), O_RDONLY);
    if (dfd >= 0)
    {
      fsync(dfd);
      close(dfd);
    }
#endif
    return true;
  }

  bool read_file(const std::string &path, std::string &content)
  {
    FILE *f = fopen(path.c_str(), "rb");
    if (!f)
      return false;
    content.clear();
    char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
      content.append(buf, n);
    const bool ok = !ferror(f);
    fclose(f);
    return ok;
  }
}
