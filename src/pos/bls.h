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
#include <cstddef>
#include <cstring>
#include <vector>
#include <functional>
#include "crypto/hash.h"

// BLS signatures over the curve BLS12-381, the scheme of Ethereum's consensus layer: public keys
// are points of G1 (48 bytes), signatures are points of G2 (96 bytes), messages are hashed to G2
// with the suite BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_. Many signatures over one message add
// up to one signature that is checked against the sum of the signers' keys, which is how the
// attestations of a whole committee fit into a block. The arithmetic is done by the blst library
// (external/blst).

namespace pos
{
  struct bls_public_key
  {
    unsigned char data[48];
    bool operator==(const bls_public_key &o) const { return memcmp(data, o.data, sizeof(data)) == 0; }
    bool operator!=(const bls_public_key &o) const { return !(*this == o); }
    bool operator<(const bls_public_key &o) const { return memcmp(data, o.data, sizeof(data)) < 0; }
  };

  struct bls_signature
  {
    unsigned char data[96];
    bool operator==(const bls_signature &o) const { return memcmp(data, o.data, sizeof(data)) == 0; }
    bool operator!=(const bls_signature &o) const { return !(*this == o); }
  };

  // a secret key: a number below the order of the curve, big endian. Wiped when it goes out of scope.
  struct bls_secret_key
  {
    unsigned char data[32];
    bls_secret_key();
    bls_secret_key(const bls_secret_key &o);
    bls_secret_key &operator=(const bls_secret_key &o);
    ~bls_secret_key();
  };

  namespace bls
  {
    // a new secret key from the system's random numbers
    void generate_secret_key(bls_secret_key &sk);
    // the secret key that the key generation function of the BLS standard derives from the given
    // bytes (at least 32); the same bytes always give the same key
    bool derive_secret_key(const unsigned char *seed, size_t len, bls_secret_key &sk);
    // false when the bytes are not a number between 1 and the order of the curve
    bool secret_key_valid(const bls_secret_key &sk);
    bool secret_key_to_public_key(const bls_secret_key &sk, bls_public_key &pk);

    // true when the bytes are a point of the right subgroup other than the point at infinity.
    // Every key that enters the validator registry has passed this.
    bool public_key_valid(const bls_public_key &pk);

    bool sign(const bls_secret_key &sk, const crypto::hash &message, bls_signature &sig);
    bool verify(const bls_public_key &pk, const crypto::hash &message, const bls_signature &sig);

    // One signature of all the given keys over one message. False for an empty list.
    bool fast_aggregate_verify(const std::vector<const bls_public_key*> &pks, const crypto::hash &message, const bls_signature &sig);

    // The sum of the given signatures. False for an empty list or bytes that are not a point.
    // The signatures are expected to have been verified one by one.
    bool aggregate_signatures(const std::vector<bls_signature> &sigs, bls_signature &out);
  }
}

namespace std
{
  // With random numbers of this process in it. Keys are the choice of those who deposit, and they stay
  // in the registry: with a hash that anybody can work out, many keys could be chosen that all meet in
  // one place of a table, which would be slow from then on.
  template<> struct hash<pos::bls_public_key>
  {
    size_t operator()(const pos::bls_public_key &k) const;
  };
}
