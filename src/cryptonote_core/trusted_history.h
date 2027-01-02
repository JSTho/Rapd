// Copyright (c) 2027, The Rapd Project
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
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "cryptonote_basic/blobdatatype.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "crypto/hash.h"
#include "cryptonote_protocol/cryptonote_protocol_defs.h"
#include "pos/pos_types.h"

// Nodes keep the signatures of proof of stake blocks (those of the blocks themselves, of the votes and so on) for a
// limited time. A node that joins later, or that was away for longer, cannot check the votes of the older blocks any
// more. So its operator names a block that has become final not long ago, as with Ethereum's checkpoints ("weak
// subjectivity"): --trusted-block. The state transition puts the ids of all blocks before it into the first block of
// every epoch (pos::block_history), and so a peer can show that an old block is on the chain of the trusted one.
//
// What the trusted block vouches for needs no signature, and the proofs in its payments need no check: everything that
// the node works out from the blocks itself (who owns what, the validators' state) is worked out as ever.

namespace cryptonote
{
  // The ids that a trusted block vouches for. Not synchronised: the chain that owns it has a lock.
  class trusted_history
  {
  public:
    trusted_history();

    // The block that the operator trusts. What was shown for another one is forgotten.
    void trust(const crypto::hash &id);
    const crypto::hash &trusted_block() const { return m_trusted; }
    // whether there is a trusted block that this node's chain does not have, and nobody has shown yet what it stands on
    bool wanted() const { return m_trusted != crypto::null_hash && !m_proven && !m_on_chain; }
    bool proven() const { return m_proven; }
    // This node's chain has the trusted block at this height, or does not have it (any more). A chain that has it needs no proof.
    void found_on_chain(uint64_t height);
    void not_on_chain() { m_on_chain = false; }
    bool is_on_chain() const { return m_on_chain; }
    // the trusted block's height: known if proven() or is_on_chain(), else 0
    uint64_t last_height() const { return m_proven || m_on_chain ? m_last_height : 0; }
    // if proven(): the height of the block that proof of stake started from
    uint64_t anchor_height() const { return m_anchor_height; }

    // Takes a proof if it holds. At most `max_blocks` are looked at. `anchor_height`, `anchor`: the block that proof of stake
    // started from, where that is known: NULL if not (then the proof says it), and null_hash if only the height is known.
    bool take(const history_proof &p, const uint64_t *anchor_height, const crypto::hash &anchor, size_t max_blocks, std::string &err);
    // what was shown is forgotten (the chain has turned out to have started proof of stake from another block)
    void forget_proof();

    // The ids of blocks that follow each other, as a peer names those of its chain: the first one is at height `first`.
    // Returns how many of them, from the first one on, are settled: they are on the trusted block's chain (then they are
    // noted), or above the trusted block or before proof of stake, where it has nothing to say. The others belong to a group
    // of which not all ids are here. `other_chain`: some are not on the trusted block's chain, and so this peer is not.
    // `own_id`: the id of this node's block at a height below `first` (false: it has none there). The peer has the same ones:
    // the list goes on where its chain and this node's part.
    size_t settle(uint64_t first, const std::vector<crypto::hash> &ids, const std::function<bool(uint64_t, crypto::hash&)> &own_id, bool &other_chain);

    // whether the block with this id at this height is one that settle() or the proof itself has shown
    bool vouches_for(uint64_t height, const crypto::hash &id) const;
    // the chain has got to this height: what was noted of lower blocks is not needed any more
    void forget_below(uint64_t height);
    size_t noted() const { return m_ids.size(); }

  private:
    crypto::hash m_trusted;
    bool m_proven;
    bool m_on_chain;
    uint64_t m_anchor_height;
    uint64_t m_last_height;               // the trusted block's
    uint64_t m_named_height;              // from this height on the proof has the blocks themselves; the groups are those below
    std::vector<crypto::hash> m_groups;
    crypto::hash m_group;
    std::map<uint64_t, crypto::hash> m_last_ids;  // the blocks that the proof has itself (kept: there are few)
    std::map<uint64_t, crypto::hash> m_ids;
  };
}
