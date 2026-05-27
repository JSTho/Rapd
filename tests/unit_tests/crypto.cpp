// Copyright (c) 2017-2018, The X-CASH Project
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

#include <cstdint>
#include <cstring>
#include <gtest/gtest.h>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

extern "C"
{
#include "crypto/crypto-ops.h"
}
#include "crypto/hash-ops.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "ringct/rctOps.h"
#include "string_tools.h"

namespace
{
  static constexpr const std::uint8_t source[] = {
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea,
    0x6c, 0x72, 0x51, 0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
    0x6c, 0x72, 0x51, 0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea
  };

  static constexpr const char expected[] =
    "8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94"
    "6c7251d54154cfa92c173a0dd39c1f948b655970153799af2aeadc9ff1add0ea";

  template<typename T> void *addressof(T &t) { return &t; }
  template<> void *addressof(crypto::secret_key &k) { return addressof(unwrap(unwrap(k))); }

  template<typename T>
  bool is_formatted()
  {
    T value{};

    static_assert(alignof(T) == 1, "T must have 1 byte alignment");
    static_assert(sizeof(T) <= sizeof(source), "T is too large for source");
    static_assert(sizeof(T) * 2 <= sizeof(expected), "T is too large for destination");
    std::memcpy(addressof(value), source, sizeof(T));

    std::stringstream out;
    out << "BEGIN" << value << "END";  
    return out.str() == "BEGIN<" + std::string{expected, sizeof(T) * 2} + ">END";
  }
}

TEST(Crypto, Ostream)
{
  EXPECT_TRUE(is_formatted<crypto::hash8>());
  EXPECT_TRUE(is_formatted<crypto::hash>());
  EXPECT_TRUE(is_formatted<crypto::public_key>());
  EXPECT_TRUE(is_formatted<crypto::signature>());
  EXPECT_TRUE(is_formatted<crypto::key_derivation>());
  EXPECT_TRUE(is_formatted<crypto::key_image>());
  EXPECT_TRUE(is_formatted<rct::key>());
}

TEST(Crypto, null_keys)
{
  char zero[32];
  memset(zero, 0, 32);
  ASSERT_EQ(memcmp(crypto::null_skey.data, zero, 32), 0);
  ASSERT_EQ(memcmp(crypto::null_pkey.data, zero, 32), 0);
}

TEST(Crypto, verify_32)
{
  // all bytes are treated the same, so we can brute force just one byte
  unsigned char k0[32] = {0}, k1[32] = {0};
  for (unsigned int i0 = 0; i0 < 256; ++i0)
  {
    k0[0] = i0;
    for (unsigned int i1 = 0; i1 < 256; ++i1)
    {
      k1[0] = i1;
      ASSERT_EQ(!crypto_verify_32(k0, k1), i0 == i1);
    }
  }
}

static crypto::ec_point key_to_point(const rct::key &k)
{
  crypto::ec_point p;
  memcpy(&p, k.bytes, sizeof(p));
  return p;
}

TEST(Crypto, ec_constants_rct_parity)
{
  ASSERT_TRUE(memcmp(&crypto::EC_I, &rct::I, 32) == 0);
  ASSERT_TRUE(memcmp(sc_inv_eight, &rct::INV_EIGHT, 32) == 0);
}

#define CHECK_CLEARED(k, cleared) \
  crypto::ec_point cleared2; \
  const bool r = crypto::get_valid_torsion_cleared_point_vartime(key_to_point(k), cleared2); \
  ASSERT_TRUE(r); \
  ASSERT_EQ(cleared, cleared2);

TEST(Crypto, torsion_check_pass_random)
{
  for (int i = 0; i < 1000; ++i)
  {
    const rct::key pk = rct::pkGen();
    ge_p3 x;
    ASSERT_EQ(ge_frombytes_vartime(&x, pk.bytes), 0);
    ASSERT_TRUE(rct::isInMainSubgroup(pk));
    crypto::ec_point cleared;
    ge_clear_torsion_vartime(to_bytes(cleared), &x);
    ASSERT_EQ(key_to_point(pk), cleared);
    CHECK_CLEARED(pk, cleared);
  }
}

TEST(Crypto, torsion_check_hardcoded)
{
  struct TorsionTestPoints { std::string point; bool torsion_free; };
  static const std::vector<TorsionTestPoints> torsion_test_points = {
      {"b10ba13e303cbe9abf7d5d44f1d417727abcc14903a74e071abd652ce1bf76dd", false},
      {"9b2e4c0281c0b02e7c53291a94d1d0cbff8883f8024f5142ee494ffbbd088071", false},
      {"785eda585dca4f3d27976106008ccfbca13146c8b21b8c7e4909032639a776e1", true},
      {"9a7b10563aa266032cd075f4e347f348a3841ae4f41572633351a97dd44066b4", true},
    };

  for (const auto &point : torsion_test_points)
  {
    rct::key k;
    ASSERT_TRUE(epee::string_tools::hex_to_pod(point.point, k));
    ge_p3 x;
    ASSERT_EQ(ge_frombytes_vartime(&x, k.bytes), 0);
    ASSERT_EQ(rct::isInMainSubgroup(k), point.torsion_free);
    crypto::ec_point cleared;
    ge_clear_torsion_vartime(to_bytes(cleared), &x);
    if (point.torsion_free)
      ASSERT_EQ(key_to_point(k), cleared);
    else
      ASSERT_NE(key_to_point(k), cleared);
    rct::key cleared_key;
    memcpy(cleared_key.bytes, &cleared, sizeof(cleared));
    ASSERT_TRUE(rct::isInMainSubgroup(cleared_key));
    CHECK_CLEARED(k, cleared);
  }
}

TEST(Crypto, double_scalarmult_p3_zero_scalars)
{
  static const unsigned char zero[32] = {0};
  static const unsigned char one[32] = {1};
  // Rapd has no crypto/generators (upstream takes G from crypto::get_G_p3())
  ge_p3 G;
  ge_scalarmult_base(&G, one);
  ge_dsmp Gi;
  ge_dsm_precomp(Gi, &G);

  ge_p3 r3;
  memset(&r3, 0x01, sizeof(r3));
  ge_double_scalarmult_base_vartime_p3(&r3, zero, &G, zero);
  EXPECT_TRUE(ge_p3_is_point_at_infinity_vartime(&r3));

  memset(&r3, 0x01, sizeof(r3));
  ge_double_scalarmult_precomp_vartime2_p3(&r3, zero, Gi, zero, Gi);
  EXPECT_TRUE(ge_p3_is_point_at_infinity_vartime(&r3));
}

TEST(Crypto, torsion_clear_rejects_small_order_and_invalid)
{
  // identity, order 2, order 4 and order 8 points have nothing left after clearing torsion
  static const char *const small_order[] = {
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  };
  for (const char *hex : small_order)
  {
    rct::key k;
    ASSERT_TRUE(epee::string_tools::hex_to_pod(std::string(hex), k));
    crypto::ec_point out;
    ASSERT_FALSE(crypto::get_valid_torsion_cleared_point_vartime(key_to_point(k), out)) << hex;
  }

  // not a point on the curve
  rct::key bad;
  ASSERT_TRUE(epee::string_tools::hex_to_pod(std::string("0200000000000000000000000000000000000000000000000000000000000000"), bad));
  ge_p3 unused;
  ASSERT_NE(ge_frombytes_vartime(&unused, bad.bytes), 0);
  crypto::ec_point out;
  ASSERT_FALSE(crypto::get_valid_torsion_cleared_point_vartime(key_to_point(bad), out));

  // a main subgroup point plus an order 8 point clears to the main subgroup point
  rct::key t8;
  ASSERT_TRUE(epee::string_tools::hex_to_pod(std::string("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), t8));
  const rct::key p = rct::pkGen();
  const rct::key q = rct::addKeys(p, t8);
  ASSERT_FALSE(rct::isInMainSubgroup(q));
  ASSERT_TRUE(crypto::get_valid_torsion_cleared_point_vartime(key_to_point(q), out));
  ASSERT_EQ(key_to_point(p), out);
}
