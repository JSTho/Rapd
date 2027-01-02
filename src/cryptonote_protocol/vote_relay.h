// Copyright (c) 2026-2027, The Rapidly Project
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
#include <deque>
#include <functional>
#include <memory>
#include <type_traits>
#include <unordered_map>
#include <vector>

#include <boost/functional/hash.hpp>
#include <boost/thread/mutex.hpp>
#include <boost/uuid/uuid.hpp>

#include "common/salted_hash.h"
#include "crypto/hash.h"
#include "cryptonote_basic/blobdatatype.h"
#include "pos/known_paths.h"
#include "pos/pos_types.h"
#include "wanted_list.h"

namespace cryptonote
{
  // How the validators' votes go from node to node. A vote is 900 bytes, and with all validators there are 16 of them in
  // every slot. So nodes name their votes to each other, by the hash of the text that was voted for and the number of the
  // validator: a few bytes each. Who does not have one asks for it, and it comes without the part of its signature that
  // the validator's vote before it has shown already (pos::known_paths).
  //
  // This class reads and writes the messages for that, and it keeps the votes of the last minutes for those who ask. It
  // sends nothing itself and judges no vote. Any thread can call it at any time. The times are milliseconds of any clock
  // that does not go back.
  class vote_relay
  {
  public:
    typedef boost::uuids::uuid peer_id;

    struct name
    {
      crypto::hash text;          // of the pos::attestation_data
      uint64_t validator;
      bool operator==(const name &o) const { return validator == o.validator && text == o.text; }
    };
    struct vote
    {
      name what;
      blobdata blob;              // pos::single_attestation
      bool whole;                 // false: a part of it is from this node, see pos::known_paths::restore()
    };
    struct message
    {
      peer_id to;
      bool is_request;            // or names
      blobdata data;
    };
    struct connection
    {
      peer_id id;
      bool takes_names;
    };

    // `paths`: where to find what the validators' votes have shown so far. (It is not called before there are messages: the
    // program makes this before it makes the chain.)
    explicit vote_relay(std::function<const pos::known_paths&()> paths);

    // Votes that this node has checked, its own validators' or others': the next tick() names them to the peers.
    void add(const std::vector<blobdata> &votes, uint64_t now);

    // ---- what comes from peers ----
    // False: no node that keeps to the rules sends this. What was read before the fault counts.
    // Names. `requests`: what is to be sent now.
    bool on_names(const peer_id &from, const blobdata &data, uint64_t now, std::vector<message> &requests);
    // A request. `answer`: what is here of what was asked for, empty if it is nothing.
    bool on_request(const peer_id &from, const blobdata &data, uint64_t now, blobdata &answer);
    // Votes that were asked for.
    bool on_votes(const peer_id &from, const blobdata &data, uint64_t now, std::vector<vote> &votes);
    // Votes that come whole, asked for or not. Those that cannot be read are left out, and the answer is false.
    bool on_whole_votes(const peer_id &from, const std::vector<blobdata> &blobs, uint64_t now, std::vector<vote> &votes);
    // What has come of a vote from a peer: `good` is false if no node can take it. (Those to be passed on go to add() as well.)
    void on_judged(const peer_id &from, const vote &v, bool good, uint64_t now);

    // ---- from time to time, several times in a second ----
    // What to send now: names of the new votes, and requests to others for what has not come. `useless` receives the peers
    // that name votes and do not send them when they are asked. Peers that are not among the connections are forgotten.
    std::vector<message> tick(const std::vector<connection> &connections, uint64_t now, std::vector<peer_id> &useless);

    size_t stored() const;
    size_t wanted() const;

    // the most votes that one message has
    static constexpr size_t MAX_VOTES_IN_MESSAGE = 4096;

  private:
    struct name_hash
    {
      // (peers can name what they like)
      size_t operator()(const name &n) const
      {
        static_assert(sizeof(name) == 5 * 8 && std::has_unique_object_representations<name>::value, "a name is five words without gaps");
        return tools::salted_hash<5>(&n);
      }
    };
    typedef wanted_list<name, peer_id, name_hash, boost::hash<peer_id>> list;

    std::vector<message> make_requests(const list::requests &requests) const;

    const std::function<const pos::known_paths&()> m_paths;
    mutable boost::mutex m_mutex;
    list m_list;
    std::unordered_map<name, std::shared_ptr<const pos::single_attestation>, name_hash> m_votes;
    std::deque<std::pair<uint64_t, name>> m_ages;       // of m_votes, the oldest first
    std::vector<name> m_new;                            // not named to anybody yet
    struct served { uint64_t since; size_t votes; };
    std::unordered_map<peer_id, served, boost::hash<peer_id>> m_served;
    uint64_t m_last_look;
  };
}
