// Copyright (c) 2025, The Monero Project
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

#include "gtest/gtest.h"

#include "cryptonote_basic/account.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "device/device.hpp"

#include <unordered_map>
#include <vector>

TEST(cn_format_utils, payment_id_tx_extra_nonce_roundtrip)
{
    const crypto::hash payment_id = crypto::rand<crypto::hash>();
    std::string extra_nonce;
    cryptonote::set_payment_id_to_tx_extra_nonce(extra_nonce, payment_id);
    ASSERT_EQ(sizeof(payment_id) + 1, extra_nonce.size());

    crypto::hash parsed_payment_id = crypto::null_hash;
    ASSERT_TRUE(cryptonote::get_payment_id_from_tx_extra_nonce(extra_nonce, parsed_payment_id));
    EXPECT_EQ(payment_id, parsed_payment_id);

    const crypto::hash8 encrypted_payment_id = crypto::rand<crypto::hash8>();
    std::string encrypted_extra_nonce;
    cryptonote::set_encrypted_payment_id_to_tx_extra_nonce(encrypted_extra_nonce, encrypted_payment_id);
    ASSERT_EQ(sizeof(encrypted_payment_id) + 1, encrypted_extra_nonce.size());

    crypto::hash8 parsed_encrypted_payment_id = crypto::null_hash8;
    ASSERT_TRUE(cryptonote::get_encrypted_payment_id_from_tx_extra_nonce(encrypted_extra_nonce, parsed_encrypted_payment_id));
    EXPECT_EQ(encrypted_payment_id, parsed_encrypted_payment_id);
}

TEST(cn_format_utils, payment_id_tx_extra_nonce_rejects_wrong_tag_or_size)
{
    const crypto::hash payment_id = crypto::rand<crypto::hash>();
    std::string extra_nonce;
    cryptonote::set_payment_id_to_tx_extra_nonce(extra_nonce, payment_id);

    crypto::hash parsed_payment_id = crypto::null_hash;
    std::string wrong_tag = extra_nonce;
    wrong_tag[0] = TX_EXTRA_NONCE_ENCRYPTED_PAYMENT_ID;
    EXPECT_FALSE(cryptonote::get_payment_id_from_tx_extra_nonce(wrong_tag, parsed_payment_id));

    std::string wrong_size = extra_nonce;
    wrong_size.resize(wrong_size.size() - 1);
    EXPECT_FALSE(cryptonote::get_payment_id_from_tx_extra_nonce(wrong_size, parsed_payment_id));
    wrong_size = extra_nonce;
    wrong_size.push_back('\0');
    EXPECT_FALSE(cryptonote::get_payment_id_from_tx_extra_nonce(wrong_size, parsed_payment_id));

    const crypto::hash8 encrypted_payment_id = crypto::rand<crypto::hash8>();
    std::string encrypted_extra_nonce;
    cryptonote::set_encrypted_payment_id_to_tx_extra_nonce(encrypted_extra_nonce, encrypted_payment_id);

    crypto::hash8 parsed_encrypted_payment_id = crypto::null_hash8;
    wrong_tag = encrypted_extra_nonce;
    wrong_tag[0] = TX_EXTRA_NONCE_PAYMENT_ID;
    EXPECT_FALSE(cryptonote::get_encrypted_payment_id_from_tx_extra_nonce(wrong_tag, parsed_encrypted_payment_id));

    wrong_size = encrypted_extra_nonce;
    wrong_size.resize(wrong_size.size() - 1);
    EXPECT_FALSE(cryptonote::get_encrypted_payment_id_from_tx_extra_nonce(wrong_size, parsed_encrypted_payment_id));
    wrong_size = encrypted_extra_nonce;
    wrong_size.push_back('\0');
    EXPECT_FALSE(cryptonote::get_encrypted_payment_id_from_tx_extra_nonce(wrong_size, parsed_encrypted_payment_id));
}

TEST(cn_format_utils, reject_truncated_final_varint)
{
    cryptonote::block original_block;
    cryptonote::blobdata block_blob = cryptonote::block_to_blob(original_block);
    ASSERT_FALSE(block_blob.empty());
    ASSERT_EQ('\0', block_blob.back()); // empty tx_hashes count

    cryptonote::block parsed_block;
    ASSERT_TRUE(cryptonote::parse_and_validate_block_from_blob(block_blob, parsed_block));

    block_blob.back() = static_cast<char>(0x80);
    ASSERT_FALSE(cryptonote::parse_and_validate_block_from_blob(block_blob, parsed_block));

    block_blob.pop_back();
    ASSERT_FALSE(cryptonote::parse_and_validate_block_from_blob(block_blob, parsed_block));
}
