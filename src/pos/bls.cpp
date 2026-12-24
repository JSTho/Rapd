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

#include <mutex>
#include <unordered_map>
#include "blst.h"
#include "int-util.h"
#include "memwipe.h"
#include "crypto/crypto.h"
#include "bls.h"

namespace pos
{
  bls_secret_key::bls_secret_key() { memset(data, 0, sizeof(data)); }
  bls_secret_key::bls_secret_key(const bls_secret_key &o) { memcpy(data, o.data, sizeof(data)); }
  bls_secret_key &bls_secret_key::operator=(const bls_secret_key &o) { memcpy(data, o.data, sizeof(data)); return *this; }
  bls_secret_key::~bls_secret_key() { memwipe(data, sizeof(data)); }

  namespace bls
  {
    namespace
    {
      // the signature suite of Ethereum's consensus layer
      const unsigned char dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
      const size_t dst_len = sizeof(dst) - 1;

      // Decoding a public key and checking its subgroup costs far more than the addition it is
      // needed for, and the same keys are used in every epoch. Checked keys are kept decoded.
      const size_t max_cached_keys = 1 << 18;
      std::mutex key_cache_mutex;
      std::unordered_map<bls_public_key, blst_p1_affine> key_cache;

      bool load_public_key(const bls_public_key &pk, blst_p1_affine &out)
      {
        {
          std::lock_guard<std::mutex> lock(key_cache_mutex);
          const auto it = key_cache.find(pk);
          if (it != key_cache.end())
          {
            out = it->second;
            return true;
          }
        }
        if (blst_p1_uncompress(&out, pk.data) != BLST_SUCCESS)
          return false;
        if (blst_p1_affine_is_inf(&out))
          return false;
        if (!blst_p1_affine_in_g1(&out))
          return false;
        {
          std::lock_guard<std::mutex> lock(key_cache_mutex);
          if (key_cache.size() >= max_cached_keys)
            key_cache.clear();
          key_cache.emplace(pk, out);
        }
        return true;
      }

      bool load_signature(const bls_signature &sig, blst_p2_affine &out, bool check_subgroup)
      {
        if (blst_p2_uncompress(&out, sig.data) != BLST_SUCCESS)
          return false;
        if (check_subgroup && !blst_p2_affine_in_g2(&out))
          return false;
        return true;
      }

      bool load_secret_key(const bls_secret_key &sk, blst_scalar &out)
      {
        blst_scalar_from_bendian(&out, sk.data);
        return blst_sk_check(&out);
      }

      struct scalar_wiper
      {
        blst_scalar &s;
        explicit scalar_wiper(blst_scalar &s): s(s) {}
        ~scalar_wiper() { memwipe(&s, sizeof(s)); }
      };
    }

    bool derive_secret_key(const unsigned char *seed, size_t len, bls_secret_key &sk)
    {
      if (len < 32)
        return false;
      blst_scalar s;
      scalar_wiper wiper(s);
      blst_keygen(&s, seed, len, NULL, 0);
      if (!blst_sk_check(&s))
        return false;
      blst_bendian_from_scalar(sk.data, &s);
      return true;
    }

    void generate_secret_key(bls_secret_key &sk)
    {
      unsigned char seed[32];
      do
      {
        crypto::rand(sizeof(seed), seed);
      }
      while (!derive_secret_key(seed, sizeof(seed), sk));
      memwipe(seed, sizeof(seed));
    }

    bool secret_key_valid(const bls_secret_key &sk)
    {
      blst_scalar s;
      scalar_wiper wiper(s);
      return load_secret_key(sk, s);
    }

    bool secret_key_to_public_key(const bls_secret_key &sk, bls_public_key &pk)
    {
      blst_scalar s;
      scalar_wiper wiper(s);
      if (!load_secret_key(sk, s))
        return false;
      blst_p1 p;
      blst_sk_to_pk_in_g1(&p, &s);
      blst_p1_compress(pk.data, &p);
      return true;
    }

    bool public_key_valid(const bls_public_key &pk)
    {
      blst_p1_affine p;
      return load_public_key(pk, p);
    }

    bool sign(const bls_secret_key &sk, const crypto::hash &message, bls_signature &sig)
    {
      blst_scalar s;
      scalar_wiper wiper(s);
      if (!load_secret_key(sk, s))
        return false;
      blst_p2 h, signature;
      blst_hash_to_g2(&h, (const unsigned char*)message.data, sizeof(message.data), dst, dst_len, NULL, 0);
      blst_sign_pk_in_g1(&signature, &h, &s);
      blst_p2_compress(sig.data, &signature);
      return true;
    }

    bool verify(const bls_public_key &pk, const crypto::hash &message, const bls_signature &sig)
    {
      blst_p1_affine key;
      if (!load_public_key(pk, key))
        return false;
      blst_p2_affine signature;
      if (!load_signature(sig, signature, true))
        return false;
      return blst_core_verify_pk_in_g1(&key, &signature, true, (const unsigned char*)message.data, sizeof(message.data), dst, dst_len, NULL, 0) == BLST_SUCCESS;
    }

    bool fast_aggregate_verify(const std::vector<const bls_public_key*> &pks, const crypto::hash &message, const bls_signature &sig)
    {
      if (pks.empty())
        return false;
      blst_p2_affine signature;
      if (!load_signature(sig, signature, true))
        return false;
      blst_p1 sum;
      for (size_t i = 0; i < pks.size(); ++i)
      {
        blst_p1_affine key;
        if (!pks[i] || !load_public_key(*pks[i], key))
          return false;
        if (i == 0)
          blst_p1_from_affine(&sum, &key);
        else
          blst_p1_add_or_double_affine(&sum, &sum, &key);
      }
      blst_p1_affine key_sum;
      blst_p1_to_affine(&key_sum, &sum);
      // keys that add up to the point at infinity are refused by the check itself
      return blst_core_verify_pk_in_g1(&key_sum, &signature, true, (const unsigned char*)message.data, sizeof(message.data), dst, dst_len, NULL, 0) == BLST_SUCCESS;
    }

    bool aggregate_signatures(const std::vector<bls_signature> &sigs, bls_signature &out)
    {
      if (sigs.empty())
        return false;
      blst_p2 sum;
      for (size_t i = 0; i < sigs.size(); ++i)
      {
        blst_p2_affine signature;
        if (!load_signature(sigs[i], signature, false))
          return false;
        if (i == 0)
          blst_p2_from_affine(&sum, &signature);
        else
          blst_p2_add_or_double_affine(&sum, &sum, &signature);
      }
      blst_p2_compress(out.data, &sum);
      return true;
    }
  }
}

size_t std::hash<pos::bls_public_key>::operator()(const pos::bls_public_key &k) const
{
  struct salts { uint64_t add[6], multiply[6]; };
  static const salts salt = crypto::rand<salts>();
  static_assert(sizeof(salt.add) == sizeof(k.data), "one salt for every eight bytes of a key");
  uint64_t h = 0;
  for (size_t i = 0; i < 6; ++i)
  {
    uint64_t word, high;
    memcpy(&word, k.data + 8 * i, sizeof(word));
    const uint64_t low = mul128(h ^ (word + salt.add[i]), salt.multiply[i] | 1, &high);
    h = low ^ high;
  }
  return h;
}
