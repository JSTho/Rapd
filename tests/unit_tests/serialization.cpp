// Copyright (c) 2018 X-CASH Project, Derived from 2014-2018, The Monero Project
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
// 
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#include <cstring>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <vector>
#include <boost/archive/portable_binary_iarchive.hpp>
#include <boost/type_traits/make_unsigned.hpp>
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "ringct/rctSigs.h"
#include "ringct/bulletproofs.h"
#include "serialization/binary_archive.h"
#include "serialization/json_archive.h"
#include "serialization/debug_archive.h"
#include "serialization/variant.h"
#include "serialization/containers.h"
#include "serialization/binary_utils.h"
#include "wallet/wallet2.h"
#include "wallet/wallet2_basic/wallet2_boost_serialization.h"
#include "wallet/wallet2_basic/wallet2_serialization.h"
#include "gtest/gtest.h"
#include "unit_tests_utils.h"
#include "device/device.hpp"
using namespace std;
using namespace crypto;

static_assert(!std::is_trivially_copyable<std::vector<unsigned char>>(),
  "should fail to compile when applying blob serializer");
static_assert(!std::is_trivially_copyable<std::string>(),
  "should fail to compile when applying blob serializer");

/**
 * Test convergence of std::make_unsigned against boost::make_unsigned for
 * scoped enums with explicit underlying types
 */
#define DEFINE_SCOPED_UNDERLYING_ENUM(u) \
    enum class E_ ## u : u { A_##u = static_cast<u>(-1), B_##u = 0, C_##u };                   \
    static_assert(std::is_same_v<std::underlying_type_t<E_##u>, u>);                           \
    static_assert(sizeof(std::make_unsigned_t<E_##u>) == sizeof(std::make_unsigned_t<u>));     \
    static_assert(std::is_same_v<std::make_unsigned_t<E_##u>, boost::make_unsigned_t<E_##u>>);

DEFINE_SCOPED_UNDERLYING_ENUM(uint8_t)
DEFINE_SCOPED_UNDERLYING_ENUM(uint16_t)
DEFINE_SCOPED_UNDERLYING_ENUM(uint32_t)
DEFINE_SCOPED_UNDERLYING_ENUM(uint64_t)
//DEFINE_SCOPED_UNDERLYING_ENUM(__uint128_t)
DEFINE_SCOPED_UNDERLYING_ENUM(int8_t)
DEFINE_SCOPED_UNDERLYING_ENUM(int16_t)
DEFINE_SCOPED_UNDERLYING_ENUM(int32_t)
DEFINE_SCOPED_UNDERLYING_ENUM(int64_t)
//DEFINE_SCOPED_UNDERLYING_ENUM(__int128_t)
DEFINE_SCOPED_UNDERLYING_ENUM(size_t)

/**
 * Test convergence of std::make_unsigned against boost::make_unsigned for
 * unscoped enums with explicit underlying types
 */
#define DEFINE_UNSCOPED_UNDERLYING_ENUM(u) \
    enum class UE_ ## u : u { A_##u = static_cast<u>(-1), B_##u = 0, C_##u };                    \
    static_assert(std::is_same_v<std::underlying_type_t<UE_##u>, u>);                            \
    static_assert(sizeof(std::make_unsigned_t<UE_##u>) == sizeof(std::make_unsigned_t<u>));      \
    static_assert(std::is_same_v<std::make_unsigned_t<UE_##u>, boost::make_unsigned_t<UE_##u>>);

DEFINE_UNSCOPED_UNDERLYING_ENUM(uint8_t)
DEFINE_UNSCOPED_UNDERLYING_ENUM(uint16_t)
DEFINE_UNSCOPED_UNDERLYING_ENUM(uint32_t)
DEFINE_UNSCOPED_UNDERLYING_ENUM(uint64_t)
//DEFINE_UNSCOPED_UNDERLYING_ENUM(__uint128_t)
DEFINE_UNSCOPED_UNDERLYING_ENUM(int8_t)
DEFINE_UNSCOPED_UNDERLYING_ENUM(int16_t)
DEFINE_UNSCOPED_UNDERLYING_ENUM(int32_t)
DEFINE_UNSCOPED_UNDERLYING_ENUM(int64_t)
//DEFINE_UNSCOPED_UNDERLYING_ENUM(__int128_t)
DEFINE_UNSCOPED_UNDERLYING_ENUM(size_t)

/**
 * Test convergence of std::make_unsigned against boost::make_unsigned for
 * unscoped enums with implicit underlying types
 */
#define TEST_MAKE_UNSIGNED_ENUM(e) \
  static_assert(std::is_same_v<std::make_unsigned_t<e>, boost::make_unsigned_t<e>>);
enum IUE1 { A1, B1, C1 };
#if defined(__GNUC__) && !defined(__clang__)
  TEST_MAKE_UNSIGNED_ENUM(IUE1) // may break for GCC later too, or Boost might fix it first
#endif
enum IUE2 { A2 = -1, B2, C2 };
TEST_MAKE_UNSIGNED_ENUM(IUE2)

struct Struct
{
  int32_t a;
  int32_t b;
  char blob[8];

  bool operator==(const Struct &other) const
  {
    return a == other.a && b == other.b && 0 == memcmp(blob, other.blob, sizeof(blob));
  }
};

template <class Archive>
static bool do_serialize(Archive &ar, Struct &s) {
    ar.begin_object();
    ar.tag("a");
    ar.serialize_int(s.a);
    ar.tag("b");
    ar.serialize_int(s.b);
    ar.tag("blob");
    ar.serialize_blob(s.blob, sizeof(s.blob));
    ar.end_object();
    return true;
}

struct Struct1
{
  vector<boost::variant<Struct, int32_t>> si;
  vector<int16_t> vi;

  BEGIN_SERIALIZE_OBJECT()
    FIELD(si)
    FIELD(vi)
  END_SERIALIZE()
  /*template <bool W, template <bool> class Archive>
  bool do_serialize(Archive<W> &ar)
  {
    ar.begin_object();
    ar.tag("si");
    ::do_serialize(ar, si);
    ar.tag("vi");
    ::do_serialize(ar, vi);
    ar.end_object();
  }*/
};

struct Blob
{
  uint64_t a;
  uint32_t b;

  bool operator==(const Blob& rhs) const
  {
    return a == rhs.a;
  }
};

VARIANT_TAG(binary_archive, Struct, 0xe0);
VARIANT_TAG(binary_archive, int, 0xe1);
VARIANT_TAG(json_archive, Struct, "struct");
VARIANT_TAG(json_archive, int, "int");
VARIANT_TAG(debug_archive, Struct1, "struct1");
VARIANT_TAG(debug_archive, Struct, "struct");
VARIANT_TAG(debug_archive, int, "int");

BLOB_SERIALIZER(Blob);

bool try_parse(const string &blob)
{
  Struct1 s1;
  return serialization::parse_binary(blob, s1);
}

namespace example_namespace
{
  struct ADLExampleStruct
  {
    std::string msg;
  };

  template <class Archive>
  static bool do_serialize(Archive &ar, ADLExampleStruct &aes)
  {
    ar.begin_object();
    FIELD_N("custom_fieldname", aes.msg);
    ar.end_object();
    return ar.good();
  }
}

TEST(Serialization, BinaryArchiveInts) {
  uint64_t x = 0xff00000000, x1;

  ostringstream oss;
  binary_archive<true> oar(oss);
  oar.serialize_int(x);
  ASSERT_TRUE(oss.good());
  ASSERT_EQ(8, oss.str().size());
  ASSERT_EQ(string("\0\0\0\0\xff\0\0\0", 8), oss.str());

  const std::string s = oss.str();
  binary_archive<false> iar{epee::strspan<std::uint8_t>(s)};
  iar.serialize_int(x1);
  ASSERT_EQ(8, iar.getpos());
  ASSERT_TRUE(iar.good());

  ASSERT_EQ(x, x1);
}

TEST(Serialization, BinaryArchiveVarInts) {
  uint64_t x = 0xff00000000, x1;

  ostringstream oss;
  binary_archive<true> oar(oss);
  oar.serialize_varint(x);
  ASSERT_TRUE(oss.good());
  ASSERT_EQ(6, oss.str().size());
  ASSERT_EQ(string("\x80\x80\x80\x80\xF0\x1F", 6), oss.str());

  const std::string s = oss.str();
  binary_archive<false> iar{epee::strspan<std::uint8_t>(s)};
  iar.serialize_varint(x1);
  ASSERT_TRUE(iar.good());
  ASSERT_EQ(x, x1);
}

TEST(Serialization, Test1) {
  ostringstream str;
  binary_archive<true> ar(str);

  Struct1 s1;
  s1.si.push_back(0);
  {
    Struct s;
    s.a = 5;
    s.b = 65539;
    std::memcpy(s.blob, "12345678", 8);
    s1.si.push_back(s);
  }
  s1.si.push_back(1);
  s1.vi.push_back(10);
  s1.vi.push_back(22);

  string blob;
  ASSERT_TRUE(serialization::dump_binary(s1, blob));
  ASSERT_TRUE(try_parse(blob));

  ASSERT_EQ('\xE0', blob[6]);
  blob[6] = '\xE1';
  ASSERT_FALSE(try_parse(blob));
  blob[6] = '\xE2';
  ASSERT_FALSE(try_parse(blob));
}

TEST(Serialization, Overflow) {
  Blob x = { 0xff00000000 };
  Blob x1;

  string blob;
  ASSERT_TRUE(serialization::dump_binary(x, blob));
  ASSERT_EQ(sizeof(Blob), blob.size());

  ASSERT_TRUE(serialization::parse_binary(blob, x1));
  ASSERT_EQ(x, x1);

  vector<Blob> bigvector;
  ASSERT_FALSE(serialization::parse_binary(blob, bigvector));
  ASSERT_EQ(0, bigvector.size());
}

TEST(Serialization, serializes_vector_uint64_as_varint)
{
  std::vector<uint64_t> v;
  string blob;

  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(1, blob.size());

  // +1 byte
  v.push_back(0);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(2, blob.size());

  // +1 byte
  v.push_back(1);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(3, blob.size());

  // +2 bytes
  v.push_back(0x80);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(5, blob.size());

  // +2 bytes
  v.push_back(0xFF);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(7, blob.size());

  // +2 bytes
  v.push_back(0x3FFF);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(9, blob.size());

  // +3 bytes
  v.push_back(0x40FF);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(12, blob.size());

  // +10 bytes
  v.push_back(0xFFFFFFFFFFFFFFFF);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(22, blob.size());
}

TEST(Serialization, serializes_vector_int64_as_fixed_int)
{
  std::vector<int64_t> v;
  string blob;

  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(1, blob.size());

  // +8 bytes
  v.push_back(0);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(9, blob.size());

  // +8 bytes
  v.push_back(1);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(17, blob.size());

  // +8 bytes
  v.push_back(0x80);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(25, blob.size());

  // +8 bytes
  v.push_back(0xFF);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(33, blob.size());

  // +8 bytes
  v.push_back(0x3FFF);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(41, blob.size());

  // +8 bytes
  v.push_back(0x40FF);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(49, blob.size());

  // +8 bytes
  v.push_back(0xFFFFFFFFFFFFFFFF);
  ASSERT_TRUE(serialization::dump_binary(v, blob));
  ASSERT_EQ(57, blob.size());
}

TEST(Serialization, deserializes_vector_reserve)
{
  std::vector<int64_t> v;
  string blob;

  tools::write_varint(std::back_inserter(blob), unsigned(100));
  blob.append(std::string(100, 0));

  ASSERT_LT(v.capacity(), 20);
  ASSERT_FALSE(serialization::parse_binary(blob, v));
  ASSERT_LT(v.capacity(), 100); // could fail if lib allocates more in reserve call
}


namespace
{
  template<typename T>
  std::vector<T> linearize_vector2(const std::vector< std::vector<T> >& vec_vec)
  {
    std::vector<T> res;
    for (const auto& vec : vec_vec)
    {
      res.insert(res.end(), vec.begin(), vec.end());
    }
    return res;
  }
}

TEST(Serialization, serializes_transacion_signatures_correctly)
{
  using namespace cryptonote;

  transaction tx;
  transaction tx1;
  string blob;

  // Empty tx
  tx.set_null();
  ASSERT_TRUE(serialization::dump_binary(tx, blob));
  ASSERT_EQ(5, blob.size()); // 5 bytes + 0 bytes extra + 0 bytes signatures
  ASSERT_TRUE(serialization::parse_binary(blob, tx1));
  ASSERT_EQ(tx, tx1);
  ASSERT_EQ(linearize_vector2(tx.signatures), linearize_vector2(tx1.signatures));

  // Miner tx without signatures
  txin_gen txin_gen1;
  txin_gen1.height = 0;
  tx.set_null();
  tx.vin.push_back(txin_gen1);
  ASSERT_TRUE(serialization::dump_binary(tx, blob));
  ASSERT_EQ(7, blob.size()); // 5 bytes + 2 bytes vin[0] + 0 bytes extra + 0 bytes signatures
  ASSERT_TRUE(serialization::parse_binary(blob, tx1));
  ASSERT_EQ(tx, tx1);
  ASSERT_EQ(linearize_vector2(tx.signatures), linearize_vector2(tx1.signatures));

  // Miner tx with empty signatures 2nd vector
  tx.signatures.resize(1);
  tx.invalidate_hashes();
  ASSERT_TRUE(serialization::dump_binary(tx, blob));
  ASSERT_EQ(7, blob.size()); // 5 bytes + 2 bytes vin[0] + 0 bytes extra + 0 bytes signatures
  ASSERT_TRUE(serialization::parse_binary(blob, tx1));
  ASSERT_EQ(tx, tx1);
  ASSERT_EQ(linearize_vector2(tx.signatures), linearize_vector2(tx1.signatures));

  // Miner tx with one signature
  tx.signatures[0].resize(1);
  ASSERT_FALSE(serialization::dump_binary(tx, blob));

  // Miner tx with 2 empty vectors
  tx.signatures.resize(2);
  tx.signatures[0].resize(0);
  tx.signatures[1].resize(0);
  tx.invalidate_hashes();
  ASSERT_FALSE(serialization::dump_binary(tx, blob));

  // Miner tx with 2 signatures
  tx.signatures[0].resize(1);
  tx.signatures[1].resize(1);
  tx.invalidate_hashes();
  ASSERT_FALSE(serialization::dump_binary(tx, blob));

  // Two txin_gen, no signatures
  tx.vin.push_back(txin_gen1);
  tx.signatures.resize(0);
  tx.invalidate_hashes();
  ASSERT_TRUE(serialization::dump_binary(tx, blob));
  ASSERT_EQ(9, blob.size()); // 5 bytes + 2 * 2 bytes vins + 0 bytes extra + 0 bytes signatures
  ASSERT_FALSE(serialization::parse_binary(blob, tx1));

  // Two txin_gen, signatures vector contains only one empty element
  tx.signatures.resize(1);
  tx.invalidate_hashes();
  ASSERT_FALSE(serialization::dump_binary(tx, blob));

  // Two txin_gen, signatures vector contains two empty elements
  tx.signatures.resize(2);
  tx.invalidate_hashes();
  ASSERT_TRUE(serialization::dump_binary(tx, blob));
  ASSERT_EQ(9, blob.size()); // 5 bytes + 2 * 2 bytes vins + 0 bytes extra + 0 bytes signatures
  ASSERT_FALSE(serialization::parse_binary(blob, tx1));

  // Two txin_gen, signatures vector contains three empty elements
  tx.signatures.resize(3);
  tx.invalidate_hashes();
  ASSERT_FALSE(serialization::dump_binary(tx, blob));

  // Two txin_gen, signatures vector contains two non empty elements
  tx.signatures.resize(2);
  tx.signatures[0].resize(1);
  tx.signatures[1].resize(1);
  tx.invalidate_hashes();
  ASSERT_FALSE(serialization::dump_binary(tx, blob));

  // A few bytes instead of signature
  tx.vin.clear();
  tx.vin.push_back(txin_gen1);
  tx.signatures.clear();
  tx.invalidate_hashes();
  ASSERT_TRUE(serialization::dump_binary(tx, blob));
  blob.append(std::string(sizeof(crypto::signature) / 2, 'x'));
  ASSERT_FALSE(serialization::parse_binary(blob, tx1));

  // blob contains one signature
  blob.append(std::string(sizeof(crypto::signature) / 2, 'y'));
  ASSERT_FALSE(serialization::parse_binary(blob, tx1));

  // Not enough signature vectors for all inputs
  txin_to_key txin_to_key1;
  txin_to_key1.amount = 1;
  memset(&txin_to_key1.k_image, 0x42, sizeof(crypto::key_image));
  txin_to_key1.key_offsets.push_back(12);
  txin_to_key1.key_offsets.push_back(3453);
  tx.vin.clear();
  tx.vin.push_back(txin_to_key1);
  tx.vin.push_back(txin_to_key1);
  tx.signatures.resize(1);
  tx.signatures[0].resize(2);
  tx.invalidate_hashes();
  ASSERT_FALSE(serialization::dump_binary(tx, blob));

  // Too much signatures for two inputs
  tx.signatures.resize(3);
  tx.signatures[0].resize(2);
  tx.signatures[1].resize(2);
  tx.signatures[2].resize(2);
  tx.invalidate_hashes();
  ASSERT_FALSE(serialization::dump_binary(tx, blob));

  // First signatures vector contains too little elements
  tx.signatures.resize(2);
  tx.signatures[0].resize(1);
  tx.signatures[1].resize(2);
  tx.invalidate_hashes();
  ASSERT_FALSE(serialization::dump_binary(tx, blob));

  // First signatures vector contains too much elements
  tx.signatures.resize(2);
  tx.signatures[0].resize(3);
  tx.signatures[1].resize(2);
  tx.invalidate_hashes();
  ASSERT_FALSE(serialization::dump_binary(tx, blob));

  // There are signatures for each input
  tx.signatures.resize(2);
  tx.signatures[0].resize(2);
  tx.signatures[1].resize(2);
  tx.invalidate_hashes();
  ASSERT_TRUE(serialization::dump_binary(tx, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, tx1));
  ASSERT_EQ(tx, tx1);
  ASSERT_EQ(linearize_vector2(tx.signatures), linearize_vector2(tx1.signatures));

  // Blob doesn't contain enough data
  blob.resize(blob.size() - sizeof(crypto::signature) / 2);
  ASSERT_FALSE(serialization::parse_binary(blob, tx1));

  // Blob contains too much data
  blob.resize(blob.size() + sizeof(crypto::signature));
  ASSERT_FALSE(serialization::parse_binary(blob, tx1));

  // Blob contains one excess signature
  blob.resize(blob.size() + sizeof(crypto::signature) / 2);
  ASSERT_FALSE(serialization::parse_binary(blob, tx1));
}

TEST(Serialization, serializes_ringct_types)
{
  string blob;
  rct::key key0, key1;
  rct::keyV keyv0, keyv1;
  rct::keyM keym0, keym1;
  rct::ctkey ctkey0, ctkey1;
  rct::ctkeyV ctkeyv0, ctkeyv1;
  rct::ctkeyM ctkeym0, ctkeym1;
  rct::ecdhTuple ecdh0, ecdh1;
  rct::boroSig boro0, boro1;
  rct::mgSig mg0, mg1;
  rct::rangeSig rg0, rg1;
  rct::Bulletproof bp0, bp1;
  rct::rctSig s0, s1;
  cryptonote::transaction tx0, tx1;

  key0 = rct::skGen();
  ASSERT_TRUE(serialization::dump_binary(key0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, key1));
  ASSERT_TRUE(key0 == key1);

  keyv0 = rct::skvGen(30);
  for (size_t n = 0; n < keyv0.size(); ++n)
    keyv0[n] = rct::skGen();
  ASSERT_TRUE(serialization::dump_binary(keyv0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, keyv1));
  ASSERT_TRUE(keyv0.size() == keyv1.size());
  for (size_t n = 0; n < keyv0.size(); ++n)
  {
    ASSERT_TRUE(keyv0[n] == keyv1[n]);
  }

  keym0 = rct::keyMInit(9, 12);
  for (size_t n = 0; n < keym0.size(); ++n)
    for (size_t i = 0; i < keym0[n].size(); ++i)
      keym0[n][i] = rct::skGen();
  ASSERT_TRUE(serialization::dump_binary(keym0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, keym1));
  ASSERT_TRUE(keym0.size() == keym1.size());
  for (size_t n = 0; n < keym0.size(); ++n)
  {
    ASSERT_TRUE(keym0[n].size() == keym1[n].size());
    for (size_t i = 0; i < keym0[n].size(); ++i)
    {
      ASSERT_TRUE(keym0[n][i] == keym1[n][i]);
    }
  }

  rct::skpkGen(ctkey0.dest, ctkey0.mask);
  ASSERT_TRUE(serialization::dump_binary(ctkey0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, ctkey1));
  ASSERT_TRUE(!memcmp(&ctkey0, &ctkey1, sizeof(ctkey0)));

  ctkeyv0 = std::vector<rct::ctkey>(14);
  for (size_t n = 0; n < ctkeyv0.size(); ++n)
    rct::skpkGen(ctkeyv0[n].dest, ctkeyv0[n].mask);
  ASSERT_TRUE(serialization::dump_binary(ctkeyv0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, ctkeyv1));
  ASSERT_TRUE(ctkeyv0.size() == ctkeyv1.size());
  for (size_t n = 0; n < ctkeyv0.size(); ++n)
  {
    ASSERT_TRUE(!memcmp(&ctkeyv0[n], &ctkeyv1[n], sizeof(ctkeyv0[n])));
  }

  ctkeym0 = std::vector<rct::ctkeyV>(9);
  for (size_t n = 0; n < ctkeym0.size(); ++n)
  {
    ctkeym0[n] = std::vector<rct::ctkey>(11);
    for (size_t i = 0; i < ctkeym0[n].size(); ++i)
      rct::skpkGen(ctkeym0[n][i].dest, ctkeym0[n][i].mask);
  }
  ASSERT_TRUE(serialization::dump_binary(ctkeym0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, ctkeym1));
  ASSERT_TRUE(ctkeym0.size() == ctkeym1.size());
  for (size_t n = 0; n < ctkeym0.size(); ++n)
  {
    ASSERT_TRUE(ctkeym0[n].size() == ctkeym1[n].size());
    for (size_t i = 0; i < ctkeym0.size(); ++i)
    {
      ASSERT_TRUE(!memcmp(&ctkeym0[n][i], &ctkeym1[n][i], sizeof(ctkeym0[n][i])));
    }
  }

  ecdh0.mask = rct::skGen();
  ecdh0.amount = rct::skGen();
  ecdh0.senderPk = rct::skGen();
  ASSERT_TRUE(serialization::dump_binary(ecdh0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, ecdh1));
  ASSERT_TRUE(!memcmp(&ecdh0.mask, &ecdh1.mask, sizeof(ecdh0.mask)));
  ASSERT_TRUE(!memcmp(&ecdh0.amount, &ecdh1.amount, sizeof(ecdh0.amount)));
  // senderPk is not serialized

  for (size_t n = 0; n < 64; ++n)
  {
    boro0.s0[n] = rct::skGen();
    boro0.s1[n] = rct::skGen();
  }
  boro0.ee = rct::skGen();
  ASSERT_TRUE(serialization::dump_binary(boro0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, boro1));
  ASSERT_TRUE(!memcmp(&boro0, &boro1, sizeof(boro0)));

  // create a full rct signature to use its innards
  vector<uint64_t> inamounts;
  rct::ctkeyV sc, pc;
  rct::ctkey sctmp, pctmp;
  inamounts.push_back(6000);
  tie(sctmp, pctmp) = rct::ctskpkGen(inamounts.back());
  sc.push_back(sctmp);
  pc.push_back(pctmp);
  inamounts.push_back(7000);
  tie(sctmp, pctmp) = rct::ctskpkGen(inamounts.back());
  sc.push_back(sctmp);
  pc.push_back(pctmp);
  vector<uint64_t> amounts;
  rct::keyV amount_keys;
  //add output 500
  amounts.push_back(500);
  amount_keys.push_back(rct::hash_to_scalar(rct::zero()));
  rct::keyV destinations;
  rct::key Sk, Pk;
  rct::skpkGen(Sk, Pk);
  destinations.push_back(Pk);
  //add output for 12500
  amounts.push_back(12500);
  amount_keys.push_back(rct::hash_to_scalar(rct::zero()));
  rct::skpkGen(Sk, Pk);
  destinations.push_back(Pk);
  //compute rct data with mixin 3
  s0 = rct::genRctSimple(rct::zero(), sc, pc, destinations, inamounts, amounts, amount_keys, NULL, NULL, 0, 3, hw::get_device("default"));

  mg0 = s0.p.MGs[0];
  ASSERT_TRUE(serialization::dump_binary(mg0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, mg1));
  ASSERT_TRUE(mg0.ss.size() == mg1.ss.size());
  for (size_t n = 0; n < mg0.ss.size(); ++n)
  {
    ASSERT_TRUE(mg0.ss[n] == mg1.ss[n]);
  }
  ASSERT_TRUE(mg0.cc == mg1.cc);

  // mixRing and II are not serialized, they are meant to be reconstructed
  ASSERT_TRUE(mg1.II.empty());

  rg0 = s0.p.rangeSigs.front();
  ASSERT_TRUE(serialization::dump_binary(rg0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, rg1));
  ASSERT_TRUE(!memcmp(&rg0, &rg1, sizeof(rg0)));

  bp0 = rct::bulletproof_PROVE(amounts, rct::skvGen(amounts.size()));
  ASSERT_TRUE(serialization::dump_binary(bp0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, bp1));
  bp1.V = bp0.V; // this is not saved, as it is reconstructed from other tx data
  ASSERT_EQ(bp0, bp1);

#if 0
  ASSERT_TRUE(serialization::dump_binary(s0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, s1));
  ASSERT_TRUE(s0.type == s1.type);
  ASSERT_TRUE(s0.p.rangeSigs.size() == s1.p.rangeSigs.size());
  for (size_t n = 0; n < s0.p.rangeSigs.size(); ++n)
  {
    ASSERT_TRUE(!memcmp(&s0.p.rangeSigs[n], &s1.p.rangeSigs[n], sizeof(s0.p.rangeSigs[n])));
  }
  ASSERT_TRUE(s0.p.MGs.size() == s1.p.MGs.size());
  ASSERT_TRUE(s0.p.MGs[0].ss.size() == s1.p.MGs[0].ss.size());
  for (size_t n = 0; n < s0.p.MGs[0].ss.size(); ++n)
  {
    ASSERT_TRUE(s0.p.MGs[0].ss[n] == s1.p.MGs[0].ss[n]);
  }
  ASSERT_TRUE(s0.p.MGs[0].cc == s1.p.MGs[0].cc);
  // mixRing and II are not serialized, they are meant to be reconstructed
  ASSERT_TRUE(s1.p.MGs[0].II.empty());

  // mixRing and II are not serialized, they are meant to be reconstructed
  ASSERT_TRUE(s1.mixRing.size() == 0);

  ASSERT_TRUE(s0.ecdhInfo.size() == s1.ecdhInfo.size());
  for (size_t n = 0; n < s0.ecdhInfo.size(); ++n)
  {
    ASSERT_TRUE(!memcmp(&s0.ecdhInfo[n], &s1.ecdhInfo[n], sizeof(s0.ecdhInfo[n])));
  }
  ASSERT_TRUE(s0.outPk.size() == s1.outPk.size());
  for (size_t n = 0; n < s0.outPk.size(); ++n)
  {
    // serialization only does the mask
    ASSERT_TRUE(!memcmp(&s0.outPk[n].mask, &s1.outPk[n].mask, sizeof(s0.outPk[n].mask)));
  }
#endif

  tx0.set_null();
  tx0.version = 2;
  cryptonote::txin_to_key txin_to_key1{};
  txin_to_key1.amount = 100;
  txin_to_key1.key_offsets.resize(4);
  cryptonote::txin_to_key txin_to_key2{};
  txin_to_key2.amount = 200;
  txin_to_key2.key_offsets.resize(4);
  tx0.vin.push_back(txin_to_key1);
  tx0.vin.push_back(txin_to_key2);
  tx0.vout.push_back(cryptonote::tx_out());
  tx0.vout.push_back(cryptonote::tx_out());
  tx0.rct_signatures = s0;
  ASSERT_EQ(tx0.rct_signatures.p.rangeSigs.size(), 2);
  ASSERT_TRUE(serialization::dump_binary(tx0, blob));
  ASSERT_TRUE(serialization::parse_binary(blob, tx1));
  ASSERT_EQ(tx1.rct_signatures.p.rangeSigs.size(), 2);
  std::string blob2;
  ASSERT_TRUE(serialization::dump_binary(tx1, blob2));
  ASSERT_TRUE(blob == blob2);
}

// The portability data files come from Monero and name accounts by their Monero testnet address. Rapd writes addresses
// with other prefixes, so the tests compare the public spend and view keys that those addresses stand for:
// 9svHk1wHPo3ULf2AZykghzcye6sitaRE4MaDjPC6uanTHCynHjJHZaiAb922PojE1GexhhRt1LVf5DC43feyrRZMLXQr3mk
#define TEST_ADDRESS_9svHk1_KEYS "13daa2af00ad26a372d317195de0bdd716f7a05d33bc4d7aff1664b6ee93c060e47d4b6df6ab7339539148c2a03ad3e2f3434e5ab2046848e1f21369a3937cad"
// 9xnhrMczQkPeoGi6dyu6BgKAYX4tZsDs6KHCkyTStDBKL4M4pM1gfCR3utmTAcSaKHGa1R5o266FbdnubErmij3oMdLyYgA
#define TEST_ADDRESS_9xnhrM_KEYS "945859b1b45de8e1fa66158f3696ff6c99445d833094796d48fec05393e34e71f04018a33475c61168cb4e2bd003005d14dd40edce629adbf6443dd4ff0792b6"
static std::string address_keys_hex(const cryptonote::account_public_address &addr)
{
  return epee::string_tools::pod_to_hex(addr.m_spend_public_key) + epee::string_tools::pod_to_hex(addr.m_view_public_key);
}

// A wallet file written by the original X-CASH command line wallet (version 2.2.0) on a private testnet chain. The expected
// values are the ones that program showed for it.
TEST(Serialization, portability_wallet)
{
  const cryptonote::network_type nettype = cryptonote::TESTNET;
  tools::wallet2 w(nettype);
  const boost::filesystem::path wallet_file = unit_test::data_dir / "wallet_XCA1di";
  string password = "test";
  bool r = false;
  try
  {
    w.load(wallet_file.string(), password);
    r = true;
  }
  catch (const exception& e)
  {
    std::cout << e.what() << std::endl;
  }
  ASSERT_TRUE(r);
  // blockchain
  ASSERT_EQ(303, w.m_blockchain.size());
  ASSERT_EQ("557393c3e80695e94603e92b4dbf7a2b974c16cf12d1b470d2882916cbfee468", epee::string_tools::pod_to_hex(w.m_blockchain[0]));
  ASSERT_EQ("6eabf64826a1ca10c3f3ba14a5c45e3a1491ecf6ff18a43a41d78531b8434147", epee::string_tools::pod_to_hex(w.m_blockchain[299]));
  ASSERT_EQ("5ff142138bfa243bf941677cc84d3d965aa48dd59fcd3bb30fe0180a3b777da0", epee::string_tools::pod_to_hex(w.m_blockchain[302]));
  // account public address
  ASSERT_EQ("9f87d4c0f4ccef74f2e804e6442e32f8c523e81511185c87468ac9d8695e5e4b", epee::string_tools::pod_to_hex(w.m_account_public_address.m_view_public_key));
  ASSERT_EQ("6a3b77058af75f78b080e4dff09f71bdedc18bca3377bbe4149b3118138562d6", epee::string_tools::pod_to_hex(w.m_account_public_address.m_spend_public_key));
  // transfers, key images and pub keys
  static const struct
  {
    uint64_t amount;
    bool spent;
    uint64_t global_index;
    const char *txid, *pubkey, *key_image;
  } transfers[] = {
    {1000000000, true, 201,
      "e8bb15f5ceaa8e5db7b4c68f97a9783ede7d6c74b4b95d8b35848bb0b7c94e7a",
      "dbfc47e1cc669f89b6db4daa4de4de6fb8ffb47607206d22c7e8be177bccfcd7", "d22ae3fc50ff3b61e9e452ef955d2bf851ad3b63925a39c8adc243539ad861ab"},
    {2000000000, true, 203,
      "e3d39a3de16cb0853ec8013ba00c9a5105fc8ad3670e36841601013d8d7e4b79",
      "3dde13cdfb468f0f87dbd44d9dd1789ae6db8f749e5a6e83666ffd653d7b58c3", "e4019d7487204098cbe3bb9a9aa44f1476ee944d2eb2b2d4d8dc16955a3d62fc"},
    {1000000000, true, 207,
      "b6fb3154a8fa16fc6430f57914038d9b39f5ee27e1a5e69ed67ce5a32c0c06d4",
      "63d7f940e7efd1ce8b63e96768dc14002a08f59aac2d1e385c22a3ec0089eed9", "5004fda8aa625629bbe23ed119a8300659d991d2ef7a643c1b03b51ac1fe720b"},
    {3000000000, false, 209,
      "b6fb3154a8fa16fc6430f57914038d9b39f5ee27e1a5e69ed67ce5a32c0c06d4",
      "226a20e73e0934701fa4795bbfa171f850a72f92236e831922183c6354d15214", "d95ff3dc88c04ba63efd6a7c9afe246d8382c54aa05a992040593d0c68eda35a"},
    {1000000000, false, 213,
      "d05aae051e4b74888657faa1069c343b528d3d7ac26bf98ef839512a9080c4be",
      "4346f2c700c3e1145f0afe51888c948f7342571459bef98a2114c887947eabce", "a8c799571256dede8acb3b0b12d431c69659fc963947cd98f8c34d7232a4fcb8"},
    {1000000000, false, 214,
      "d05aae051e4b74888657faa1069c343b528d3d7ac26bf98ef839512a9080c4be",
      "fedb3f72992ef17eb3070d64079a383c9ad6e2abb87f23c88636157161287355", "42a7da3621f52c448ffb5b063921e95e7f432fd04e3402feb7cd36d1f9652904"},
    {1000000000, false, 215,
      "d05aae051e4b74888657faa1069c343b528d3d7ac26bf98ef839512a9080c4be",
      "ab4d8cadbf1a54d6781031d635c8c9facf6b0605bb38a788b05d78b06e292af5", "ac65dfa5131225e53ac52e528360cce92dbf4397ccd937821e888df46630e1fc"},
    {1000000000, false, 217,
      "d05aae051e4b74888657faa1069c343b528d3d7ac26bf98ef839512a9080c4be",
      "e4061a95dfa590f57f54f19968224f6f407b72f2e2f846b264e28261280217f7", "9c65193c7a62c79c568f580eb9b628228fde595a298e341a7ba9e819815f8b4a"},
    {1000000000, false, 218,
      "d05aae051e4b74888657faa1069c343b528d3d7ac26bf98ef839512a9080c4be",
      "c2be2b0d6cfbacf5e7c1ce5e09f49cfa3b9e22d68c648dc27c780d3231ce27aa", "74bb7b2b4f8a12aeef4a6c9f00bf17b470afa9fafe1281979a839e00ae447bd4"},
    {1000000000, false, 220,
      "d05aae051e4b74888657faa1069c343b528d3d7ac26bf98ef839512a9080c4be",
      "6635a9ab3b0d7bc8d12249679d97550198ac13db0f7d4907ae59c6432f84c4a6", "4cd17eb63b007c8845580c2fdbe3ad6a5686ecdd79c8cd9d2363d3408253244b"},
    {1000000000, false, 221,
      "d05aae051e4b74888657faa1069c343b528d3d7ac26bf98ef839512a9080c4be",
      "b2d8b4d71435c952eedd711fe042c03ef670ca387db45f9e9c05b07e44934fce", "b04c4fe32d68e0ad0236e1b68f96ed6e4ae83fc26f557206af69695cb954f383"},
    {618360000, true, 236,
      "abd24516f6baf0aa56114dff3da88c819d8ae3bc379f75aa3c65c1a95a91faf7",
      "6fb0a8b6a0a1482faff1ef6604aa53af2594e50577a676782bd7733687e88254", "8ec65882b2bd36deb366e9fb649f1da1ff771d08f2801688ee62b8983af4deef"},
    {2513712000, true, 322,
      "31877c0bae3f2e50ce4134d8103f84370340b93a89270b1b9f7a11d0e3502c4c",
      "6e1773d12d18d871b09cc2a381269c9f90ad66d748b8d53283c65dbc7736ac67", "e2345d5006673faea023f83248a77254364ab5912094051769668010d3a0b24d"},
  };
  static const size_t N = sizeof(transfers) / sizeof(transfers[0]);
  ASSERT_EQ(N, w.m_transfers.size());
  ASSERT_EQ(N, w.m_key_images.size());
  ASSERT_EQ(N, w.m_pub_keys.size());
  for (size_t i = 0; i < N; ++i)
  {
    const tools::wallet2::transfer_details &td = w.m_transfers[i];
    ASSERT_EQ(transfers[i].amount, td.amount());
    ASSERT_EQ(transfers[i].spent, td.m_spent);
    ASSERT_EQ(transfers[i].global_index, td.m_global_output_index);
    ASSERT_EQ(transfers[i].txid, epee::string_tools::pod_to_hex(td.m_txid));
    ASSERT_EQ(transfers[i].pubkey, epee::string_tools::pod_to_hex(td.get_public_key()));
    ASSERT_TRUE(td.m_key_image_known);
    ASSERT_EQ(transfers[i].key_image, epee::string_tools::pod_to_hex(td.m_key_image));
    ASSERT_EQ_MAP(i, w.m_key_images, td.m_key_image);
    ASSERT_EQ_MAP(i, w.m_pub_keys, td.get_public_key());
  }
  // payments
  static const struct
  {
    const char *txid;
    uint64_t amount, height, timestamp;
  } payments[] = {
    {"e8bb15f5ceaa8e5db7b4c68f97a9783ede7d6c74b4b95d8b35848bb0b7c94e7a", 1000000000, 200, 1797944618},
    {"e3d39a3de16cb0853ec8013ba00c9a5105fc8ad3670e36841601013d8d7e4b79", 2000000000, 201, 1797944619},
    {"b6fb3154a8fa16fc6430f57914038d9b39f5ee27e1a5e69ed67ce5a32c0c06d4", 4000000000, 202, 1797944620},
    {"d05aae051e4b74888657faa1069c343b528d3d7ac26bf98ef839512a9080c4be", 7000000000, 203, 1797944621},
  };
  ASSERT_EQ(4, w.m_payments.size());
  for (const auto &expected: payments)
  {
    size_t found = 0;
    for (const auto &p: w.m_payments)
    {
      if (epee::string_tools::pod_to_hex(p.second.m_tx_hash) != expected.txid)
        continue;
      ++found;
      ASSERT_TRUE(p.first == crypto::null_hash);
      ASSERT_EQ(expected.amount, p.second.m_amount);
      ASSERT_EQ(expected.height, p.second.m_block_height);
      ASSERT_EQ(expected.timestamp, p.second.m_timestamp);
      ASSERT_EQ(0, p.second.m_unlock_time);
      ASSERT_FALSE(p.second.m_coinbase);
    }
    ASSERT_EQ(1, found);
  }
  // tx keys
  static const std::string tx1 = "31877c0bae3f2e50ce4134d8103f84370340b93a89270b1b9f7a11d0e3502c4c";
  static const std::string tx2 = "b9d7da62ba5795860ea2157535f99280e0dee63ca8f463e2bdd5e76fcc2b4864";
  ASSERT_EQ(2, w.m_tx_keys.size());
  {
    const std::vector<std::pair<std::string, std::string>> txid_txkey =
    {
      {tx1, "dfd7e2919975d2b8afe2206c0ab693d0c4eeb49b9c9f6fbf52e0f135de8ab207"},
      {tx2, "ccf99bb929ba82988e050f9b27d45c7d5bcbbbb4a615b9826c4204d4a7122d0d"},
    };
    for (size_t i = 0; i < txid_txkey.size(); ++i)
    {
      crypto::hash txid;
      crypto::secret_key txkey;
      ASSERT_TRUE(epee::string_tools::hex_to_pod(txid_txkey[i].first, txid));
      ASSERT_TRUE(epee::string_tools::hex_to_pod(txid_txkey[i].second, txkey));
      ASSERT_EQ_MAP(txkey, w.m_tx_keys, txid);
    }
  }
  // confirmed txs: one that the wallet found while it scanned the chain, and one that it made
  ASSERT_EQ(2, w.m_confirmed_txs.size());
  for (const auto &c: w.m_confirmed_txs)
  {
    const bool own = epee::string_tools::pod_to_hex(c.first) == tx1;
    if (!own)
      ASSERT_EQ("abd24516f6baf0aa56114dff3da88c819d8ae3bc379f75aa3c65c1a95a91faf7", epee::string_tools::pod_to_hex(c.first));
    ASSERT_EQ(own ? 2618360000 : 1000000000, c.second.m_amount_in);
    ASSERT_EQ(own ? 2513712000 : 618360000, c.second.m_change);
    ASSERT_EQ(own ? 2613712000 : 993360000, c.second.m_amount_out);
    ASSERT_EQ(own ? 300 : 216, c.second.m_block_height);
    ASSERT_EQ(own ? 1 : 0, c.second.m_dests.size());
  }
  // unconfirmed txs
  ASSERT_EQ(1, w.m_unconfirmed_txs.size());
  ASSERT_EQ(tx2, epee::string_tools::pod_to_hex(w.m_unconfirmed_txs.begin()->first));
  ASSERT_EQ(13309064000, w.balance(0, false));
  // tx notes
  ASSERT_EQ(2, w.m_tx_notes.size());
  {
    crypto::hash h[2];
    ASSERT_TRUE(epee::string_tools::hex_to_pod(tx1, h[0]));
    ASSERT_TRUE(epee::string_tools::hex_to_pod(tx2, h[1]));
    ASSERT_EQ_MAP("sample note", w.m_tx_notes, h[0]);
    ASSERT_EQ_MAP("sample note 2", w.m_tx_notes, h[1]);
  }
  // unconfirmed payments
  ASSERT_EQ(0, w.m_unconfirmed_payments.size());
  // address book
  ASSERT_EQ(1, w.m_address_book.size());
  {
    const auto &row = w.m_address_book.front();
    ASSERT_EQ("XCA1Yd7YasFgJ6YhUvSKHtSWhRUo5XoBVWMQL5FNJeqARphnxB8i4haD8ek43SJK9kUyT9seHXudHNBAkPoJgK875kqSgfHeMu",
        cryptonote::get_account_address_as_str(nettype, row.m_is_subaddress, row.m_address));
    ASSERT_EQ("testnet wallet C", row.m_description);
  }
}

#define OUTPUT_EXPORT_FILE_MAGIC "X-CASH output export\003"
TEST(Serialization, portability_outputs)
{
  // read file
  const boost::filesystem::path filename = unit_test::data_dir / "outputs";
  std::string data;
  bool r = epee::file_io_utils::load_file_to_string(filename.string(), data);
  ASSERT_TRUE(r);
  const size_t magiclen = strlen(OUTPUT_EXPORT_FILE_MAGIC);
  ASSERT_FALSE(data.size() < magiclen || memcmp(data.data(), OUTPUT_EXPORT_FILE_MAGIC, magiclen));
  // decrypt (copied from wallet2::decrypt)
  auto decrypt = [] (const std::string &ciphertext, const crypto::secret_key &skey, bool authenticated) -> string
  {
    const size_t prefix_size = sizeof(chacha_iv) + (authenticated ? sizeof(crypto::signature) : 0);
    if(ciphertext.size() < prefix_size)
      return {};
    crypto::chacha_key key;
    crypto::generate_chacha_key(&skey, sizeof(skey), key, 1);
    const crypto::chacha_iv &iv = *(const crypto::chacha_iv*)&ciphertext[0];
    std::string plaintext;
    plaintext.resize(ciphertext.size() - prefix_size);
    if (authenticated)
    {
      crypto::hash hash;
      crypto::cn_fast_hash(ciphertext.data(), ciphertext.size() - sizeof(signature), hash);
      crypto::public_key pkey;
      crypto::secret_key_to_public_key(skey, pkey);
      const crypto::signature &signature = *(const crypto::signature*)&ciphertext[ciphertext.size() - sizeof(crypto::signature)];
      if(!crypto::check_signature(hash, pkey, signature))
        return {};
    }
    crypto::chacha8(ciphertext.data() + sizeof(iv), ciphertext.size() - prefix_size, key, iv, &plaintext[0]);
    return plaintext;
  };
  crypto::secret_key view_secret_key;
  epee::string_tools::hex_to_pod("339673bb1187e2f73ba7841ab6841c5553f96e9f13f8fe6612e69318db4e9d0a", view_secret_key);
  bool authenticated = true;
  data = decrypt(std::string(data, magiclen), view_secret_key, authenticated);
  ASSERT_FALSE(data.empty());
  // check public view/spend keys
  const size_t headerlen = 2 * sizeof(crypto::public_key);
  ASSERT_FALSE(data.size() < headerlen);
  const crypto::public_key &public_spend_key = *(const crypto::public_key*)&data[0];
  const crypto::public_key &public_view_key = *(const crypto::public_key*)&data[sizeof(crypto::public_key)];
  ASSERT_TRUE(epee::string_tools::pod_to_hex(public_spend_key) == "13daa2af00ad26a372d317195de0bdd716f7a05d33bc4d7aff1664b6ee93c060");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(public_view_key) == "e47d4b6df6ab7339539148c2a03ad3e2f3434e5ab2046848e1f21369a3937cad");
  r = false;
  std::vector<tools::wallet2::transfer_details> outputs;
  try
  {
    std::istringstream iss(std::string(data, headerlen));
    boost::archive::portable_binary_iarchive ar(iss);
    ar >> outputs;
    r = true;
  }
  catch (...)
  {}
  ASSERT_TRUE(r);
  /*
  fields of tools::wallet2::transfer_details to be checked: 
    uint64_t                        m_block_height
    cryptonote::transaction_prefix  m_tx                        // TODO
    crypto::hash                    m_txid
    size_t                          m_internal_output_index
    uint64_t                        m_global_output_index
    bool                            m_spent
    uint64_t                        m_spent_height
    crypto::key_image               m_key_image
    rct::key                        m_mask
    uint64_t                        m_amount
    bool                            m_rct
    bool                            m_key_image_known
    size_t                          m_pk_index
  */
  ASSERT_TRUE(outputs.size() == 3);
  auto& td0 = outputs[0];
  auto& td1 = outputs[1];
  auto& td2 = outputs[2];
  ASSERT_TRUE(td0.m_block_height == 818424);
  ASSERT_TRUE(td1.m_block_height == 818522);
  ASSERT_TRUE(td2.m_block_height == 818522);
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td0.m_txid) == "15024343b38e77a1a9860dfed29921fa17e833fec837191a6b04fa7cb9605b8e");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td1.m_txid) == "ec34c9bb12b99af33d49691384eee5bed9171498ff04e59516505f35d1fc5efc");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td2.m_txid) == "6e7013684d35820f66c6679197ded9329bfe0e495effa47e7b25258799858dba");
  ASSERT_TRUE(td0.m_internal_output_index == 0);
  ASSERT_TRUE(td1.m_internal_output_index == 0);
  ASSERT_TRUE(td2.m_internal_output_index == 1);
  ASSERT_TRUE(td0.m_global_output_index == 19642);
  ASSERT_TRUE(td1.m_global_output_index == 19757);
  ASSERT_TRUE(td2.m_global_output_index == 19760);
  ASSERT_TRUE (td0.m_spent);
  ASSERT_FALSE(td1.m_spent);
  ASSERT_FALSE(td2.m_spent);
  ASSERT_TRUE(td0.m_spent_height == 0);
  ASSERT_TRUE(td1.m_spent_height == 0);
  ASSERT_TRUE(td2.m_spent_height == 0);
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td0.m_key_image) == "c5680d3735b90871ca5e3d90cd82d6483eed1151b9ab75c2c8c3a7d89e00a5a8");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td1.m_key_image) == "d54cbd435a8d636ad9b01b8d4f3eb13bd0cf1ce98eddf53ab1617f9b763e66c0");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td2.m_key_image) == "6c3cd6af97c4070a7aef9b1344e7463e29c7cd245076fdb65da447a34da3ca76");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td0.m_mask) == "0100000000000000000000000000000000000000000000000000000000000000");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td1.m_mask) == "d3997a7b27fa199a377643b88cbd3f20f447496746dabe92d288730ecaeda007");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td2.m_mask) == "789bafff169ef206aa21219342c69ca52ce1d78d776c10b21d14bdd960fc7703");
  ASSERT_TRUE(td0.m_amount == 13400845012231);
  ASSERT_TRUE(td1.m_amount == 1200000000000);
  ASSERT_TRUE(td2.m_amount == 11066009260865);
  ASSERT_TRUE(td0.m_rct);
  ASSERT_TRUE(td1.m_rct);
  ASSERT_TRUE(td2.m_rct);
  ASSERT_TRUE(td0.m_key_image_known);
  ASSERT_TRUE(td1.m_key_image_known);
  ASSERT_TRUE(td2.m_key_image_known);
  ASSERT_TRUE(td0.m_pk_index == 0);
  ASSERT_TRUE(td1.m_pk_index == 0);
  ASSERT_TRUE(td2.m_pk_index == 0);
}

struct unsigned_tx_set
{
  std::vector<tools::wallet2::tx_construction_data> txes;
  tools::wallet2::transfer_container transfers;
};
template <class Archive>
inline void serialize(Archive &a, unsigned_tx_set &x, const boost::serialization::version_type ver)
{
  a & x.txes;
  a & x.transfers;
}
#define UNSIGNED_TX_PREFIX "X-CASH unsigned tx set\003"
TEST(Serialization, portability_unsigned_tx)
{
  const boost::filesystem::path filename = unit_test::data_dir / "unsigned_xcash_tx";
  std::string s;
  const cryptonote::network_type nettype = cryptonote::TESTNET;
  bool r = epee::file_io_utils::load_file_to_string(filename.string(), s);
  ASSERT_TRUE(r);
  const size_t magiclen = strlen(UNSIGNED_TX_PREFIX);
  ASSERT_FALSE(strncmp(s.c_str(), UNSIGNED_TX_PREFIX, magiclen));
  unsigned_tx_set exported_txs;
  s = s.substr(magiclen);
  r = false;
  try
  {
    std::istringstream iss(s);
    boost::archive::portable_binary_iarchive ar(iss);
    ar >> exported_txs;
    r = true;
  }
  catch (...)  
  {}
  ASSERT_TRUE(r);
  /*
  fields of tools::wallet2::unsigned_tx_set to be checked:
    std::vector<tx_construction_data> txes
    std::vector<wallet2::transfer_details> m_transfers

  fields of toolw::wallet2::tx_construction_data to be checked:
    std::vector<cryptonote::tx_source_entry>      sources
    cryptonote::tx_destination_entry              change_dts
    std::vector<cryptonote::tx_destination_entry> splitted_dsts
    std::list<size_t>                             selected_transfers
    std::vector<uint8_t>                          extra
    uint64_t                                      unlock_time
    bool                                          use_rct
    std::vector<cryptonote::tx_destination_entry> dests
  
  fields of cryptonote::tx_source_entry to be checked:
    std::vector<std::pair<uint64_t, rct::ctkey>>  outputs
    size_t                                        real_output
    crypto::public_key                            real_out_tx_key
    size_t                                        real_output_in_tx_index
    uint64_t                                      amount
    bool                                          rct
    rct::key                                      mask
  
  fields of cryptonote::tx_destination_entry to be checked:
    uint64_t                amount
    account_public_address  addr
  */
  // txes
  ASSERT_TRUE(exported_txs.txes.size() == 1);
  auto& tcd = exported_txs.txes[0];
  // tcd.sources
  ASSERT_TRUE(tcd.sources.size() == 1);
  auto& tse = tcd.sources[0];
  // tcd.sources[0].outputs
  ASSERT_TRUE(tse.outputs.size() == 5);
  auto& out0 = tse.outputs[0];
  auto& out1 = tse.outputs[1];
  auto& out2 = tse.outputs[2];
  auto& out3 = tse.outputs[3];
  auto& out4 = tse.outputs[4];
  ASSERT_TRUE(out0.first == 6295);
  ASSERT_TRUE(out1.first == 14302);
  ASSERT_TRUE(out2.first == 17598);
  ASSERT_TRUE(out3.first == 18671);
  ASSERT_TRUE(out4.first == 19760);
  ASSERT_TRUE(epee::string_tools::pod_to_hex(out0.second) == "e7272cb589954ddeedd20de9411ed57265f154d41f33cec9ff69e5d642e09814096490b0ac85308342acf436cc0270d53abef9dc04c6202f2459e879bfd40ce6");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(out1.second) == "c3a9f49d1fe75939cc3feb39871ce0a7366c2879a63faa1a5cf34e65723b120a272ff0c7d84ab8b6ee3528d196450b0e28b3fed276bc2597a2b5b17afb9354ab");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(out2.second) == "176e239c8c39000c2275e2f63ed7d55c55e0843524091522bbd3d3b869044969021fad70fc1244115449d4754829ae7c47346342ee5d52a2cdd47dfc351d0ab0");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(out3.second) == "ef12d7946302fb064f2ba9df1a73d72233ac74664ed3b370580fa3bdc377542ad93f64898bd95851d6efe0d7bf2dbbea9b7c6b3c57e2c807e7b17d55b4622259");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(out4.second) == "0d8467e16e73d16510452b78823e082e05ee3a63788d40de577cf31eb555f0c8525096cbc88d00a841eed66f3cdb6f0a018e6ce9fb9433ed61afba15cbbebd04");
  // tcd.sources[0].{real_output, real_out_tx_key, real_output_in_tx_index, amount, rct, mask}
  ASSERT_TRUE(tse.real_output == 4);
  ASSERT_TRUE(epee::string_tools::pod_to_hex(tse.real_out_tx_key) == "4d86c7ba1c285fe4bc1cd7b54ba894fa89fa02fc6b0bbeea67d53251acd14a05");
  ASSERT_TRUE(tse.real_output_in_tx_index == 1); 
  ASSERT_TRUE(tse.amount == 11066009260865);
  ASSERT_TRUE(tse.rct);
  ASSERT_TRUE(epee::string_tools::pod_to_hex(tse.mask) == "789bafff169ef206aa21219342c69ca52ce1d78d776c10b21d14bdd960fc7703");
  // tcd.change_dts
  ASSERT_TRUE(tcd.change_dts.amount == 9631208773403);
  ASSERT_TRUE(address_keys_hex(tcd.change_dts.addr) == TEST_ADDRESS_9svHk1_KEYS);
  // tcd.splitted_dsts
  ASSERT_TRUE(tcd.splitted_dsts.size() == 2);
  auto& splitted_dst0 = tcd.splitted_dsts[0];
  auto& splitted_dst1 = tcd.splitted_dsts[1];
  ASSERT_TRUE(splitted_dst0.amount == 1400000000000);
  ASSERT_TRUE(splitted_dst1.amount == 9631208773403);
  ASSERT_TRUE(address_keys_hex(splitted_dst0.addr) == TEST_ADDRESS_9xnhrM_KEYS);
  ASSERT_TRUE(address_keys_hex(splitted_dst1.addr) == TEST_ADDRESS_9svHk1_KEYS);
  // tcd.selected_transfers
  ASSERT_TRUE(tcd.selected_transfers.size() == 1);
  ASSERT_TRUE(tcd.selected_transfers.front() == 2);
  // tcd.extra
  ASSERT_TRUE(tcd.extra.size() == 68);
  // tcd.{unlock_time, use_rct}
  ASSERT_TRUE(tcd.unlock_time == 0);
  ASSERT_TRUE(tcd.use_rct);
  // tcd.dests
  ASSERT_TRUE(tcd.dests.size() == 1);
  auto& dest = tcd.dests[0];
  ASSERT_TRUE(dest.amount == 1400000000000);
  ASSERT_TRUE(address_keys_hex(dest.addr) == TEST_ADDRESS_9xnhrM_KEYS);
  // transfers
  ASSERT_TRUE(exported_txs.transfers.size() == 3);
  auto& td0 = exported_txs.transfers[0];
  auto& td1 = exported_txs.transfers[1];
  auto& td2 = exported_txs.transfers[2];
  ASSERT_TRUE(td0.m_block_height == 818424);
  ASSERT_TRUE(td1.m_block_height == 818522);
  ASSERT_TRUE(td2.m_block_height == 818522);
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td0.m_txid) == "15024343b38e77a1a9860dfed29921fa17e833fec837191a6b04fa7cb9605b8e");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td1.m_txid) == "ec34c9bb12b99af33d49691384eee5bed9171498ff04e59516505f35d1fc5efc");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td2.m_txid) == "6e7013684d35820f66c6679197ded9329bfe0e495effa47e7b25258799858dba");
  ASSERT_TRUE(td0.m_internal_output_index == 0);
  ASSERT_TRUE(td1.m_internal_output_index == 0);
  ASSERT_TRUE(td2.m_internal_output_index == 1);
  ASSERT_TRUE(td0.m_global_output_index == 19642);
  ASSERT_TRUE(td1.m_global_output_index == 19757);
  ASSERT_TRUE(td2.m_global_output_index == 19760);
  ASSERT_TRUE (td0.m_spent);
  ASSERT_FALSE(td1.m_spent);
  ASSERT_FALSE(td2.m_spent);
  ASSERT_TRUE(td0.m_spent_height == 0);
  ASSERT_TRUE(td1.m_spent_height == 0);
  ASSERT_TRUE(td2.m_spent_height == 0);
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td0.m_key_image) == "c5680d3735b90871ca5e3d90cd82d6483eed1151b9ab75c2c8c3a7d89e00a5a8");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td1.m_key_image) == "d54cbd435a8d636ad9b01b8d4f3eb13bd0cf1ce98eddf53ab1617f9b763e66c0");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td2.m_key_image) == "6c3cd6af97c4070a7aef9b1344e7463e29c7cd245076fdb65da447a34da3ca76");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td0.m_mask) == "0100000000000000000000000000000000000000000000000000000000000000");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td1.m_mask) == "d3997a7b27fa199a377643b88cbd3f20f447496746dabe92d288730ecaeda007");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(td2.m_mask) == "789bafff169ef206aa21219342c69ca52ce1d78d776c10b21d14bdd960fc7703");
  ASSERT_TRUE(td0.m_amount == 13400845012231);
  ASSERT_TRUE(td1.m_amount == 1200000000000);
  ASSERT_TRUE(td2.m_amount == 11066009260865);
  ASSERT_TRUE(td0.m_rct);
  ASSERT_TRUE(td1.m_rct);
  ASSERT_TRUE(td2.m_rct);
  ASSERT_TRUE(td0.m_key_image_known);
  ASSERT_TRUE(td1.m_key_image_known);
  ASSERT_TRUE(td2.m_key_image_known);
  ASSERT_TRUE(td0.m_pk_index == 0);
  ASSERT_TRUE(td1.m_pk_index == 0);
  ASSERT_TRUE(td2.m_pk_index == 0);
}

#define SIGNED_TX_PREFIX "X-CASH signed tx set\003"
TEST(Serialization, portability_signed_tx)
{
  const boost::filesystem::path filename = unit_test::data_dir / "signed_xcash_tx";
  const cryptonote::network_type nettype = cryptonote::TESTNET;
  std::string s;
  bool r = epee::file_io_utils::load_file_to_string(filename.string(), s);
  ASSERT_TRUE(r);
  const size_t magiclen = strlen(SIGNED_TX_PREFIX);
  ASSERT_FALSE(strncmp(s.c_str(), SIGNED_TX_PREFIX, magiclen));
  tools::wallet2::signed_tx_set exported_txs;
  s = s.substr(magiclen);
  r = false;
  try
  {
    std::istringstream iss(s);
    boost::archive::portable_binary_iarchive ar(iss);
    ar >> exported_txs;
    r = true;
  }
  catch (...)
  {}
  ASSERT_TRUE(r);
  /*
  fields of tools::wallet2::signed_tx_set to be checked:
    std::vector<pending_tx>         ptx
    std::vector<crypto::key_image>  key_images
  
  fields of tools::walllet2::pending_tx to be checked:
    cryptonote::transaction                       tx                  // TODO
    uint64_t                                      dust
    uint64_t                                      fee
    bool                                          dust_added_to_fee
    cryptonote::tx_destination_entry              change_dts
    std::list<size_t>                             selected_transfers
    std::string                                   key_images
    crypto::secret_key                            tx_key
    std::vector<cryptonote::tx_destination_entry> dests
    tx_construction_data                          construction_data
  */
  // ptx
  ASSERT_TRUE(exported_txs.ptx.size() == 1);
  auto& ptx = exported_txs.ptx[0];
  // ptx.{dust, fee, dust_added_to_fee}
  ASSERT_TRUE (ptx.dust == 0);
  ASSERT_TRUE (ptx.fee == 34800487462);
  ASSERT_FALSE(ptx.dust_added_to_fee);
  // ptx.change.{amount, addr}
  ASSERT_TRUE(ptx.change_dts.amount == 9631208773403);
  ASSERT_TRUE(address_keys_hex(ptx.change_dts.addr) == TEST_ADDRESS_9svHk1_KEYS);
  // ptx.selected_transfers
  ASSERT_TRUE(ptx.selected_transfers.size() == 1);
  ASSERT_TRUE(ptx.selected_transfers.front() == 2);
  // ptx.{key_images, tx_key}
  ASSERT_TRUE(ptx.key_images == "<6c3cd6af97c4070a7aef9b1344e7463e29c7cd245076fdb65da447a34da3ca76> ");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(unwrap(unwrap(ptx.tx_key))) == "0100000000000000000000000000000000000000000000000000000000000000");
  // ptx.dests
  ASSERT_TRUE(ptx.dests.size() == 1);
  ASSERT_TRUE(ptx.dests[0].amount == 1400000000000);
  ASSERT_TRUE(address_keys_hex(ptx.dests[0].addr) == TEST_ADDRESS_9xnhrM_KEYS);
  // ptx.construction_data
  auto& tcd = ptx.construction_data;
  ASSERT_TRUE(tcd.sources.size() == 1);
  auto& tse = tcd.sources[0];
  // ptx.construction_data.sources[0].outputs
  ASSERT_TRUE(tse.outputs.size() == 5);
  auto& out0 = tse.outputs[0];
  auto& out1 = tse.outputs[1];
  auto& out2 = tse.outputs[2];
  auto& out3 = tse.outputs[3];
  auto& out4 = tse.outputs[4];
  ASSERT_TRUE(out0.first == 6295);
  ASSERT_TRUE(out1.first == 14302);
  ASSERT_TRUE(out2.first == 17598);
  ASSERT_TRUE(out3.first == 18671);
  ASSERT_TRUE(out4.first == 19760);
  ASSERT_TRUE(epee::string_tools::pod_to_hex(out0.second) == "e7272cb589954ddeedd20de9411ed57265f154d41f33cec9ff69e5d642e09814096490b0ac85308342acf436cc0270d53abef9dc04c6202f2459e879bfd40ce6");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(out1.second) == "c3a9f49d1fe75939cc3feb39871ce0a7366c2879a63faa1a5cf34e65723b120a272ff0c7d84ab8b6ee3528d196450b0e28b3fed276bc2597a2b5b17afb9354ab");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(out2.second) == "176e239c8c39000c2275e2f63ed7d55c55e0843524091522bbd3d3b869044969021fad70fc1244115449d4754829ae7c47346342ee5d52a2cdd47dfc351d0ab0");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(out3.second) == "ef12d7946302fb064f2ba9df1a73d72233ac74664ed3b370580fa3bdc377542ad93f64898bd95851d6efe0d7bf2dbbea9b7c6b3c57e2c807e7b17d55b4622259");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(out4.second) == "0d8467e16e73d16510452b78823e082e05ee3a63788d40de577cf31eb555f0c8525096cbc88d00a841eed66f3cdb6f0a018e6ce9fb9433ed61afba15cbbebd04");
  // ptx.construction_data.sources[0].{real_output, real_out_tx_key, real_output_in_tx_index, amount, rct, mask}
  ASSERT_TRUE(tse.real_output == 4);
  ASSERT_TRUE(epee::string_tools::pod_to_hex(tse.real_out_tx_key) == "4d86c7ba1c285fe4bc1cd7b54ba894fa89fa02fc6b0bbeea67d53251acd14a05");
  ASSERT_TRUE(tse.real_output_in_tx_index == 1); 
  ASSERT_TRUE(tse.amount == 11066009260865);
  ASSERT_TRUE(tse.rct);
  ASSERT_TRUE(epee::string_tools::pod_to_hex(tse.mask) == "789bafff169ef206aa21219342c69ca52ce1d78d776c10b21d14bdd960fc7703");
  // ptx.construction_data.change_dts
  ASSERT_TRUE(tcd.change_dts.amount == 9631208773403);
  ASSERT_TRUE(address_keys_hex(tcd.change_dts.addr) == TEST_ADDRESS_9svHk1_KEYS);
  // ptx.construction_data.splitted_dsts
  ASSERT_TRUE(tcd.splitted_dsts.size() == 2);
  auto& splitted_dst0 = tcd.splitted_dsts[0];
  auto& splitted_dst1 = tcd.splitted_dsts[1];
  ASSERT_TRUE(splitted_dst0.amount == 1400000000000);
  ASSERT_TRUE(splitted_dst1.amount == 9631208773403);
  ASSERT_TRUE(address_keys_hex(splitted_dst0.addr) == TEST_ADDRESS_9xnhrM_KEYS);
  ASSERT_TRUE(address_keys_hex(splitted_dst1.addr) == TEST_ADDRESS_9svHk1_KEYS);
  // ptx.construction_data.selected_transfers
  ASSERT_TRUE(tcd.selected_transfers.size() == 1);
  ASSERT_TRUE(tcd.selected_transfers.front() == 2);
  // ptx.construction_data.extra
  ASSERT_TRUE(tcd.extra.size() == 68);
  // ptx.construction_data.{unlock_time, use_rct}
  ASSERT_TRUE(tcd.unlock_time == 0);
  ASSERT_TRUE(tcd.use_rct);
  // ptx.construction_data.dests
  ASSERT_TRUE(tcd.dests.size() == 1);
  auto& dest = tcd.dests[0];
  ASSERT_TRUE(dest.amount == 1400000000000);
  ASSERT_TRUE(address_keys_hex(dest.addr) == TEST_ADDRESS_9xnhrM_KEYS);
  // key_images
  ASSERT_TRUE(exported_txs.key_images.size() == 3);
  auto& ki0 = exported_txs.key_images[0];
  auto& ki1 = exported_txs.key_images[1];
  auto& ki2 = exported_txs.key_images[2];
  ASSERT_TRUE(epee::string_tools::pod_to_hex(ki0) == "c5680d3735b90871ca5e3d90cd82d6483eed1151b9ab75c2c8c3a7d89e00a5a8");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(ki1) == "d54cbd435a8d636ad9b01b8d4f3eb13bd0cf1ce98eddf53ab1617f9b763e66c0");
  ASSERT_TRUE(epee::string_tools::pod_to_hex(ki2) == "6c3cd6af97c4070a7aef9b1344e7463e29c7cd245076fdb65da447a34da3ca76");
}

TEST(Serialization, portable_archive_integer_length)
{
  // A well formed archive holding a single 64-bit value, so the last nine bytes
  // are the value's length byte followed by its eight bytes.
  std::string buffer;
  {
    std::stringstream ss;
    {
      boost::archive::portable_binary_oarchive a(ss);
      const uint64_t value = 0x0102030405060708;
      a << value;
    }
    buffer = ss.str();
  }
  ASSERT_LE(9u, buffer.size());
  const size_t length_pos = buffer.size() - 9;
  ASSERT_EQ(8, (signed char)buffer[length_pos]);

  {
    std::stringstream ss(buffer);
    boost::archive::portable_binary_iarchive a(ss);
    uint64_t value = 0;
    a >> value;
    ASSERT_EQ(uint64_t(0x0102030405060708), value);
  }

  // 0x80 is the interesting one: negating it in place left it at -128, which is
  // not greater than maxsize, so it reached load_binary as a length.
  for (const unsigned length_byte: {0x09u, 0x89u, 0x80u})
  {
    SCOPED_TRACE(length_byte);
    std::string corrupt = buffer;
    corrupt[length_pos] = (char)length_byte;
    std::stringstream ss(corrupt);
    boost::archive::portable_binary_iarchive a(ss);
    uint64_t value = 0;
    EXPECT_THROW(a >> value, boost::archive::portable_binary_iarchive_exception);
  }
}

TEST(Serialization, adl_free_function)
{
  std::stringstream ss;
  json_archive<true> ar(ss);

  const std::string msg = "Howdy, World!";
  example_namespace::ADLExampleStruct aes{msg};

  ASSERT_TRUE(serialization::serialize(ar, aes));

  //                                                       VVVVVVVVVVVVVVVVVVVVVVVVVV weird string serialization artifact
  const std::string expected = "{\"custom_fieldname\": " + std::to_string(msg.size()) + '"' + epee::string_tools::buff_to_hex_nodelimer(msg) + "\"}";
  EXPECT_EQ(expected, ss.str());
}

using Tuple3 = std::tuple<uint16_t, std::string, uint64_t>;
using Tuple4 = std::tuple<int32_t, std::string, uint64_t, Struct>;

TEST(Serialization, tuple_3_4_backwards_compatibility)
{
  std::string serialized;

  ////////////////////////////////////////

  Tuple3 t3{1876, "Hullabaloo", 1963};
  EXPECT_TRUE(::serialization::dump_binary(t3, serialized));

  EXPECT_EQ("0354070a48756c6c6162616c6f6fab0f",
    epee::string_tools::buff_to_hex_nodelimer(serialized));

  Tuple3 t3_recovered;
  EXPECT_TRUE(::serialization::parse_binary(serialized, t3_recovered));
  EXPECT_EQ(t3, t3_recovered);

  /////////////////////////////////////////

  Tuple4 t4{1999, "Caneck Caneck", (uint64_t)-1, {20229, 242, {1, 1, 2, 3, 5, 8, 13, 21}}};
  EXPECT_TRUE(::serialization::dump_binary(t4, serialized));

  EXPECT_EQ("04cf0700000d43616e65636b2043616e65636bffffffffffffffffff01054f0000f20000000101020305080d15",
    epee::string_tools::buff_to_hex_nodelimer(serialized));

  Tuple4 t4_recovered;
  EXPECT_TRUE(::serialization::parse_binary(serialized, t4_recovered));
  EXPECT_EQ(t4, t4_recovered);
}

TEST(Serialization, unsigned_tx_set_transfer_count_versions)
{
  for (uint32_t version = 0; version <= 2; ++version)
  {
    std::ostringstream oss;
    binary_archive<true> ar(oss);
    ar.serialize_varint(version);
    std::vector<tools::wallet2::tx_construction_data> txes;
    ASSERT_TRUE(::serialization::serialize(ar, txes));
    if (version == 0)
    {
      std::pair<size_t, tools::wallet2::transfer_container> transfers{3, {}};
      ASSERT_TRUE(::serialization::serialize(ar, transfers));
    }
    else if (version == 1)
    {
      std::pair<size_t, std::vector<tools::wallet2::exported_transfer_details>> transfers{3, {}};
      ASSERT_TRUE(::serialization::serialize(ar, transfers));
    }
    else
    {
      std::tuple<uint64_t, uint64_t, std::vector<tools::wallet2::exported_transfer_details>> transfers{3, 3, {}};
      ASSERT_TRUE(::serialization::serialize(ar, transfers));
    }

    tools::wallet2::unsigned_tx_set recovered;
    ASSERT_TRUE(::serialization::parse_binary(oss.str(), recovered));
    EXPECT_EQ(version == 2, recovered.has_new_transfers_total);
    if (version == 0)
      EXPECT_EQ(3, std::get<1>(recovered.transfers));
    else
      EXPECT_EQ(3, std::get<1>(recovered.new_transfers));
  }
}

struct Tupler
{
  std::tuple<> t0;
  std::tuple<int8_t> t1;
  std::tuple<uint8_t, int16_t> t2;
  Tuple3 t3_backcompat;
  Tuple3 t3_compact;
  Tuple4 t4_backcompat;
  Tuple4 t4_compact;
  std::tuple<uint32_t, std::string, bool, int64_t, Struct> t5;

  BEGIN_SERIALIZE_OBJECT()
    FIELD(t0)
    FIELD(t1)
    FIELD(t2)
    FIELD(t3_backcompat)
    TUPLE_COMPACT_FIELD(t3_compact)
    FIELD(t4_backcompat)
    TUPLE_COMPACT_FIELD(t4_compact)
    TUPLE_COMPACT_FIELD(t5)
  END_SERIALIZE()
};

bool operator==(const Tupler &a, const Tupler &b)
{
  return a.t0 == b.t0 && a.t1 == b.t1 && a.t2 == b.t2 && a.t3_backcompat == b.t3_backcompat &&
    a.t3_compact == b.t3_compact && a.t4_backcompat == b.t4_backcompat && a.t5 == b.t5;
}

TEST(Serialization, tuple_many_tuples)
{
  Tupler tupler{
    {},
    {69},
    {42, 420},
    {1876, "Hullabaloo", 1963},
    {1876, "Hullabaloo", 1963},
    {1999, "Caneck Caneck", (uint64_t)-1, {20229, 242, {1, 1, 2, 3, 5, 8, 13, 21}}},
    {1999, "Caneck Caneck", (uint64_t)-1, {20229, 242, {1, 1, 2, 3, 5, 8, 13, 21}}},
    {72982, "He is now rising from affluence to poverty.", false, 256,
      {
        13, 37, { 1, 1, 1, 2, 3, 7, 11, 26 }
      }
    }
  };

  std::string serialized;
  EXPECT_TRUE(::serialization::dump_binary(tupler, serialized));

  Tupler tupler_recovered;
  EXPECT_TRUE(::serialization::parse_binary(serialized, tupler_recovered));

  EXPECT_EQ(tupler, tupler_recovered);
}
