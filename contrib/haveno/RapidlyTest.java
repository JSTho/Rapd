/*
 * Copyright (c) 2026, The Rapd Project
 *
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification, are
 * permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this list of
 *    conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, this list
 *    of conditions and the following disclaimer in the documentation and/or other
 *    materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its contributors may be
 *    used to endorse or promote products derived from this software without specific
 *    prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
 * EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
 * THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
 * THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

package haveno.asset.coins;

import haveno.asset.AbstractAssetTest;
import org.junit.jupiter.api.Test;

public class RapidlyTest extends AbstractAssetTest {

    public RapidlyTest() {
        super(new Rapidly());
    }

    @Test
    public void testValidAddresses() {
        // standard addresses
        assertValidAddress("XCA1YcoD7eAfP5B3uTwyjd1yJX1wpqWLzFDMwz1mMJG2Lt2hvo4STuyNb9SB4xRvYdW5S8Wnnp2vTUy92SLFWLp87G1xpbWv3d");
        assertValidAddress("XCA1SpPPzfJXLFtypRQVniWNNJoPi2D35cPVbLYaGMGYZyQzf3ags2U4MT1oo3SgXGQECjGPECVT4QVJXpLSLpWm7p9jx8JGP7");

        // subaddresses
        assertValidAddress("88Esg74eixNW8bvUQF9ZcgZSotdi9M9tojStHsoaCt6fZQuC4Zrnk3NE11KCoaQMKvDSXrP93mAYU3tRMq9QeQtBBQ9Vgx8");
        assertValidAddress("892fsUE7rUq7yiaYprycnBjbUmjWoMTGN7ZCDhHVEnVfLw2dQQU6ZvBDXbyahqwd2W2VHGJZGRryqRACXKYVtbbj6kohdm5");
    }

    @Test
    public void testInvalidAddresses() {
        assertInvalidAddress("");

        // an integrated address
        assertInvalidAddress("XCBzxcSU8QU3khNUtEpvn1H1aiHc2RCJtQGxSwVNcLVB9n4tSmJBrna6yKj7BafjrZ9boJ2HAeFkiETejNucKavEQXKooCHscPZ36wXLAxYNTg");

        // a Monero address
        assertInvalidAddress("46eJhHCof13im5R5uBw61BfzLnHDURWPT6xQJdiMGQJZUPaPDZCYuSpFhUV4JiREmLfZFhHR55xsDd7hyL3dxquHSgkGCnf");

        // a wrong checksum, a missing character, a character that is not in the alphabet
        assertInvalidAddress("XCA1YcoD7eAfP5B3uTwyjd1yJX1wpqWLzFDMwz1mMJG2Lt2hvo4STuyNb9SB4xRvYdW5S8Wnnp2vTUy92SLFWLp87G1xpbWv3e");
        assertInvalidAddress("XCA1YcoD7eAfP5B3uTwyjd1yJX1wpqWLzFDMwz1mMJG2Lt2hvo4STuyNb9SB4xRvYdW5S8Wnnp2vTUy92SLFWLp87G1xpbWv3");
        assertInvalidAddress("XCA1YcoD7eAfP5B3uTwyjd1yJX1wpqWLzFDMwz1mMJG2Lt2hvo4STuyNb9SB4xRvYdW5S8Wnnp2vTUy92SLFWLp87G1xpbWv3!");
    }
}
