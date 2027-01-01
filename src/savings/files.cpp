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

#include <cerrno>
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
  namespace
  {
    // A new file, open for writing, that only the user can read: what was at the path is removed, the file is made
    // with those rights (O_EXCL: by this call and no other; O_NOFOLLOW: not through a link).
    FILE *create_private(const std::string &path)
    {
#ifdef _WIN32
      return fopen(path.c_str(), "wb");
#else
      if (unlink(path.c_str()) != 0 && errno != ENOENT)
        return nullptr;
      const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
      if (fd < 0)
        return nullptr;
      FILE *f = fdopen(fd, "wb");
      if (!f)
        close(fd);
      return f;
#endif
    }
  }

  bool write_file_durably(const std::string &path, const std::string &content)
  {
    const std::string tmp = path + ".new";
    FILE *f = create_private(tmp);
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

  bool write_private_file(const std::string &path, const std::string &content)
  {
    FILE *f = create_private(path);
    if (!f)
      return false;
    bool ok = content.empty() || fwrite(content.data(), 1, content.size(), f) == content.size();
    ok = fclose(f) == 0 && ok;
    if (!ok)
    {
      boost::system::error_code ec;
      boost::filesystem::remove(path, ec);
    }
    return ok;
  }

  bool make_file_private(const std::string &path)
  {
#ifdef _WIN32
    (void)path;
    return true;
#else
    const int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
      return errno == ENOENT;
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
    if (ok && (st.st_mode & 077) != 0)
      ok = fchmod(fd, st.st_mode & 0700) == 0;
    close(fd);
    return ok;
#endif
  }

  epee::wipeable_string password_in_file(const std::string &content)
  {
    static const std::string key = "apiPassword=";
    size_t start = 0, end = content.find_first_of("\r\n");
    bool haveno_file = false;
    for (size_t line = 0; line < content.size(); )
    {
      size_t line_end = content.find_first_of("\r\n", line);
      if (line_end == std::string::npos)
        line_end = content.size();
      const size_t b = content.find_first_not_of(" \t", line);
      if (b < line_end && content.compare(b, key.size(), key) == 0)
      {
        start = b + key.size();
        end = line_end;
        haveno_file = true;
        break;
      }
      line = line_end + 1;
    }
    if (end == std::string::npos)
      end = content.size();
    if (haveno_file)
      while (end > start && (content[end - 1] == ' ' || content[end - 1] == '\t'))
        --end;
    epee::wipeable_string password;
    password.reserve(end - start);
    for (size_t i = start; i < end; ++i)
      if (!(haveno_file && content[i] == '\\' && i + 1 < end && content[i + 1] == ':'))
        password.push_back(content[i]);
    return password;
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
