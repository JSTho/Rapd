# Validator proof of stake

Rapidly's blocks are made by a proof of stake that follows Ethereum's consensus rules:
validators stake coins, take turns in proposing blocks, vote on the chain every epoch, and are
penalised or slashed for breaking the rules. It takes the place of X-Cash's delegated proof of
stake. X-Cash's chain is Rapidly's history, and the first block after that history is a proof of
stake block. Three things are not Ethereum's. A validator that does all its duties earns twice
its stake per year, coins at stake pay the network tax as coins in wallets do (see "No fees: the
network tax"), and validators sign with hash-based one-time keys in place of BLS keys (see "The
validators' signatures"). Because of these signatures no more than 512 validators vote in an
epoch (see "Who votes, and who makes the next block").

This file describes what the code does. The rules were ported from the Ethereum consensus
specification v1.7.2 (the Fulu rules). The code is in `src/pos` (rules, state, fork choice,
signatures) and in `src/cryptonote_core/pos_*` and `blockchain_pos.cpp` (the chain, the
validator service).

## It is off until a network's start is named

Proof of stake starts at a block that the program names. For each network (mainnet, testnet,
stagenet) `src/cryptonote_config.h` holds:

| Setting | |
|---|---|
| `POS_START_HEIGHT` | the height of the first proof of stake block; 0 means that the network has no start yet |
| `POS_START_PARENT_ID` | the id of the block before it, the last block of the history |
| `POS_GENESIS_TIME` | the second (Unix time) at which slot 0 starts; it has to be later than the time of the block before the start height |
| `POS_GENESIS_VALIDATORS` | the first validators: one entry for each, as the wallet's `validator_genesis_entry` prints it |
| `SEED_NODES` | the addresses of the network's first nodes |
| `MOTHER_ADDRESS` | the mother wallet's public address (for the main network; the test networks use a test wallet) |

All of them are unset on all three networks. A network without a start makes no proof of stake
block, and nothing else in this file happens on it. The other rules are in
`src/pos/pos_config.cpp`.

## How a network starts

Rapidly's main network keeps X-Cash's chain up to the block before `POS_START_HEIGHT`: every
balance of that chain is a balance of Rapidly. It uses nothing else of X-Cash's: no server, no
DNS name, and no signature of X-Cash's delegates or leaders decides what a node takes.

1. Blocks 0 to 799,999 are proof of work blocks, and a node checks their work as it always has.
2. The blocks from 800,000 on were made by X-Cash's delegates, and later by the leaders of its
   temporary consensus. A node takes such a block only when the program knows its hash. The block
   hash file `src/blocks/checkpoints.dat` holds one hash for every 50 blocks, and it ends with the
   block before the start height. A chain that differs from it in a single block is not followed.
   (X-Cash's programs asked X-Cash's servers whether such a block was valid. That is gone, with
   the leaders' keys and everything that belonged to them.) While the file is empty, as it is
   now, no block from 800,000 on is taken at all.
3. The block at `POS_START_HEIGHT - 1` has to have the id `POS_START_PARENT_ID`, and its time has
   to be before `POS_GENESIS_TIME`. With that block proof of stake starts: the validators of
   `POS_GENESIS_VALIDATORS` are active from the first epoch on, each with one stake. Their stakes
   are new coins. Nobody pays them in, and they are added to the count of the coins issued, so
   naming a first validator gives it 10 coins. At least 5 validators have to be named: with fewer
   the program does not start.
4. Slot 0 starts at `POS_GENESIS_TIME`, and the first block is made in slot 1 or later. From
   `POS_START_HEIGHT` on a node takes proof of stake blocks (block version 14) and no others,
   also where proof of stake could not start on its chain. A validator can vote once a block has
   taken in the announcement of its one-time keys, so some votes of the first epoch are missing.

A node that is started on a data directory with other blocks: blocks of the old kind at the start
height or above are taken off. If the blocks below it are not the ones that the block hashes name,
the node does not start and says that the directory holds another chain. It needs an empty data
directory then.

A network without a history, such as a test network, names `POS_START_HEIGHT = 1` and the id of
its genesis block: block 1 is a proof of stake block. The only coins of such a chain are the first
validators' stakes and what they earn. A payment hides the output that it spends among 20 others,
so nobody can pay before the chain holds that many payouts. With the main network's numbers a
validator is paid out about once a day, so a chain that five validators start has no coins that
can be spent for about its first four days.

### Setting up the main network's start

1. On a machine with a synchronized X-Cash data directory, choose the start height: a multiple of
   50, above 800,000, that X-Cash's chain has reached. Then run

   ```
   utils/launch/make-block-hash-file.sh <rapidly-blockchain-export> <data directory> <source tree> <start height>
   ```

   It writes the block hash file, the file's checksum, `POS_START_HEIGHT` and `POS_START_PARENT_ID`
   into the source tree, and prints what is left to set.
2. Each first validator makes a key and its entry with a wallet of the main network:
   `validator_new_key <key_file>`, then `validator_genesis_entry <key_file>`. The entry holds the
   validator's public key, the wallet's address, to which the stake and the rewards are paid out,
   and the key's signature for that address. Nothing in it is secret. The entries go into
   `POS_GENESIS_VALIDATORS`.
3. Set `POS_GENESIS_TIME`, `SEED_NODES` and `MOTHER_ADDRESS`, build, and hand out that version.
   When slot 0 starts, the validators' nodes have to run, with the history and with
   `--pos-validator-keys`.

A start is a part of the rules: a node whose program names another block, other validators or
another time is on another network.

## Time

| | Mainnet |
|---|---|
| Slot (one block at most) | 3 seconds |
| Epoch | 32 slots, 96 seconds |
| A block is final | after about two epochs, three to five minutes, when at least two thirds of the stake vote |

A block has one second to reach the validators of its slot: they vote for the newest block that
they have then. Where a block takes longer to get across the network, its slot's
votes go to its parent, and blocks are lost to other branches more often.

A final block can never leave the chain. `get_pos_info` gives the height of the newest final
block as `finalized_height`.

Before that another branch can still take its place. A payment in a block that has lost goes back
to the pools and gets into a later block by itself. It cannot if its ring names an output that has
another place in the new branch, one that had come into the chain just before. The wallet shows
such a payment as pending, and its coins stay locked, until the blocks are final. Then it shows it
as failed, and the payment has to be made again.

As long as less than two thirds of the stake vote, no block becomes final, and a longer and
longer part of the chain can still change, for example when two halves of the network find
together again. A wallet follows a change of up to 100 blocks (five minutes of blocks) by itself.
If more blocks than that have changed it stops with a message, and `set max-reorg-depth <blocks>`
in the command line wallet lets it go on.

A node's clock has to be right to within 60 milliseconds, so it needs a clock that is set by NTP
or the like: a block or a vote is taken up to 125 milliseconds before its slot starts by the clock
of the node that receives it, so two nodes may differ by 125 milliseconds at most.

## Becoming a validator

All of this is done with the command line wallet or the wallet RPC program, connected to a
trusted daemon.

1. Make a validator key: `validator_new_key <key_file>`. It takes a second or two. A line with
   the secret key and its public key is added to the file, which is not encrypted. (The command
   line wallet splits a command at every space, so the file's path must not hold one.) Whoever
   reads it can get the validator slashed, but cannot take the stake: the stake is only ever
   paid out to the wallet that made the first deposit. Keep a copy of the file where no node
   uses it. Without its key a validator does no duties, cannot be told to leave and gets no more
   stake. It loses its balance bit by bit, to the penalties for the votes that it misses and to
   the network tax, and only when 5 coins are left is it made to leave and paid out, which takes
   a little under six months.
2. Stake: `stake <key_file>`. This sends a private transaction of 10 coins to the stake address
   with the validator's public key, a payout address, and
   a signature of the validator key. The wallet shows the fee (once proof of stake has started:
   the network tax, see "No fees: the network tax") and asks before it sends.
   - The command line wallet does not stake from the wallet itself. It makes a staking wallet
     for the validator out of its own seed, pays the stake into it and makes the deposit from
     there, so the payout address is the staking wallet's and the wallet's own address is in no
     deposit: see [STAKING_WALLET.md](STAKING_WALLET.md). The wallet RPC program stakes from
     the wallet that it has open, and that wallet's main address is the payout address.
   - Every validator has the same stake, 10 coins, so the amount of a stake says nothing about
     who stakes. A payment of any other amount to the stake address is no deposit.
   - Who wants more coins at stake runs more validators, each with a key of its own. One wallet
     can have any number of them.
   - A second deposit for a validator does not make its stake larger: as soon as it is counted
     in, a block pays it out again to the payout address.
   - A balance that falls more than 0.078125 coins below the stake makes the stake count less:
     only the whole 32nds of the stake (0.3125 coins) that the balance holds count then. The
     stake counts in full again as soon as the balance covers it. (This is not Ethereum's rule,
     by which the balance would have to be a step and a quarter above: at the top it never is,
     because what it holds above the stake is paid out.)
   - The balance pays the network tax from the deposit on, and a deposit pays it for the time
     that it waits (3.). So a deposit that has waited more than 27 days for its turn holds that
     much less than a stake when it is counted in, and counts one 32nd less at first. The
     validator starts all the same, and its rewards fill the balance up: until the balance is
     back at the stake nothing is paid out, and from then on the stake counts in full.
   - The payout address is fixed by the deposit and cannot be changed.
   - Coins reach the stake address only as a deposit. Nobody can spend coins there, so a
     transaction that pays the stake address and is no deposit that holds is invalid: one of
     another amount, one without the deposit field, one whose signature is not the validator
     key's for its payout address on this network, and one with an output to the stake address
     that the deposit does not count. Wallets refuse to send there with `transfer` or a sweep,
     nodes refuse such a transaction (`bad_stake_payment`), and a block with one is invalid.
     (The rule holds where deposits count: in proof of stake blocks, and on a test chain that
     starts from deposits from its deposit height on.)
3. Wait. A deposit counts once its block is final; the validator then waits for its turn to
   become active (one full stake may join per epoch; more once all stake together is above
   655,360 coins, up to two from 1,310,720 coins on) and starts five epochs later. With no queue this takes about ten epochs,
   a quarter of an hour. While it waits a deposit pays the network tax: what is credited is what an
   output of that age would be worth. `validator_status [<key_file>]` shows where it
   stands: `deposited`, `pending`, `active`, `exiting`, `exited`, `withdrawn`, with `slashed`
   added where it applies.

Payout addresses and validator public keys are public. (So is the amount, which is the same for
every validator.) With the command line wallet a validator's payout address is that of its
staking wallet, which shows nothing of the wallet that it was made from
([STAKING_WALLET.md](STAKING_WALLET.md)).

A first validator, one that the program names for the start of a network, makes no deposit: see
"How a network starts".

## Running a validator

Start the daemon with `--pos-validator-keys <key_file>`. For every key in the file whose
validator is active, the node proposes the blocks of its slots and votes once per epoch.

- The node must be online and synchronized. A validator that misses votes loses about what it
  would have earned. After a start the validators begin when no peer has a block that the node
  lacks, or when its top block is of the current slot or the one before. If there is no such
  block anywhere, because all nodes have stopped for a while, they begin when the node has had
  peers for two slots and no block has come.
- After a start the node first makes its validators' one-time keys for the running period, those
  for votes and then those for blocks, on all cores but one. A validator votes and makes blocks
  as soon as it has the keys for it. With one validator that takes some seconds, with 100 on
  four cores about eight minutes. `own_validator_keys_ready` in `get_pos_info` counts the
  validators that have all of them. The keys of the next period are made on one core while the
  current one lasts. They take 3.2 MB of memory for each validator.
- **A key must never be used by two nodes at once.** Two blocks for one slot or two different
  votes for one epoch are offences that anybody can prove, and the validator is slashed for them.
- Next to the key file the node keeps `<key_file>.protection`, the record of what each key has
  signed last. It is written before every signature, and the node never signs anything that
  contradicts it. Move it together with the key file. If the record is lost, wait until two
  more epochs are final before starting the keys again. The record of a key that is taken out of
  the key file stays in the record file, so the key can be put back later.
- The record is written so that it survives a power failure, which takes syncing the directory
  that holds it. Where the system does not allow that (a directory that the daemon may not
  read, a file system without the operation), the record is written all the same and the
  daemon says so once in its log: after a power failure the record may then be the one from
  before the last signature. Keep the key file in an ordinary directory on a local disk.
- As a last line of defence a node does not sign a block or a vote if it has already seen a
  different one from the same validator for that slot or epoch. This does not make it safe to
  run a key twice: two nodes that sign at the same moment do not see each other.
- When the database could not write a change (on a full disk, for example), or blocks were
  popped, the node has forgotten part of what it has seen. Its validators do nothing for the
  rest of that slot then, and nothing in the next one either if that is about to start. After a
  failed write the node takes no blocks from other nodes for five seconds, or for as long as the
  failed try took. If it cannot read its own state from the database again either, it tries that
  every ten seconds, or less often if one try takes longer. Until then it takes no block, and its
  validators do nothing. No other node is blamed for any of this.

## Relay nodes in front of a validator

A validator's node that takes part in the network like any other node shows its network address
to every node that it is connected with, and nodes hand the addresses that they know on to others.
Whoever knows the address of a validator's node can aim at it, for example by flooding it so that
its blocks and votes come late. A validator can keep the address to itself by putting nodes of its
own in between:

- **Relay nodes**: two or more ordinary nodes, on other machines than the validator's node and
  best with different providers. They are started like any public node, with no key and no
  special option. Their addresses are public.
- **The validator's node** connects to its relay nodes and to nobody else, tells nobody a port,
  and takes no connection:

  ```
  rapidlyd --pos-validator-keys <key_file> \
    --add-exclusive-node <relay 1>:18280 --add-exclusive-node <relay 2>:18280 \
    --hide-my-port --in-peers 0
  ```

  Its firewall lets nothing in on the P2P port. The validator keys are on this machine only.

What this does:

- Only the relay nodes ever see the address of the validator's node: it connects to nobody else,
  and nobody can connect to it. The relay nodes do not hand the address on. A node puts into its
  peer lists only peers that tell it a port to reach them at, and this node tells none.
- Blocks, votes and payments pass through the relay nodes in both directions, as between any
  nodes. Rewards and duties are the same.
- With one relay node down, the validator goes on through the others. With all of them down it
  is cut off: it makes blocks and votes that reach nobody, and misses the rewards of that time.
  If that happens to more than a third of all stake at once, no block becomes final until they
  are back. None of this is an offence and no validator is slashed for it. When the relay nodes
  are back, the nodes agree on one chain again by themselves.

What it does not do:

- The relay nodes know the address, so they have to be the validator's own, or run by somebody
  whom it trusts with the address. A relay node has no key: it cannot sign for the validator and
  cannot get it slashed.
- A relay node's address is public and can be flooded like any node's. That is what the second
  relay node is for.
- Every relay node is one more step on a block's way. A block has one second to reach
  the other validators (see "Time"), so the relay nodes have to be close to the validator's node
  in the network, and their clocks have to be as exact as any node's.
- Who watches the network closely can still tell which relay nodes a validator's blocks come
  from first. That leads to the relay nodes, not to the validator's node.

## Restarts

About every five minutes a node stores the validators' state at a final checkpoint in
`Rapidly_pos_state.bin`, beside its database. At a start it reads only the proof of stake blocks
after that state. The state has to be the one after a block that the database holds, by the
block's own state root. Where it is not (another chain, blocks popped from below it, other rules,
a damaged file) the node says why in its log and reads all proof of stake blocks again, which
takes about 20 minutes for every year of the chain.

## The validators' signatures

Ethereum's validators sign with BLS keys on the curve BLS12-381. Whoever can work out discrete
logarithms on that curve can sign for all of them. Rapidly's validators sign with hash-based
one-time keys, and all that has to hold for those is SHA-256. The scheme is LMS (RFC 8554,
approved by NIST in SP 800-208) with SHA-256 cut to 192 bits (RFC 9858). It is in
`src/pos/lms.cpp`, and what the validators do with it in `src/pos/validator_keys.cpp`.

A one-time key signs one message. Many of them form a tree with one public key, its root, and
every signature shows the place of its key in the tree. A validator has three kinds of trees.
All of them are made from the one secret of 32 bytes in its key file.

| Tree | It signs | One-time keys | Signature | Made in (one core) |
|---|---|---|---|---|
| the long-term key | the deposit, the exit, and the announcements of the other two | 32,768 (30,720 for announcements, 1,024 each for deposits and exits) | 1,620 bytes | 2 seconds |
| votes of a period | one vote in every epoch | 1,024 | 900 bytes | half a second |
| blocks of a period | the block of a slot | 32,768 | 1,020 bytes | 12 to 16 seconds |

- The validator's public key is that of the long-term key (48 bytes). All of them start with the
  digits `0000000c00000007`, which say what kind of key it is, so the messages of nodes and
  wallets name a validator by the digits after those.
- A period has 1,024 epochs, 27 hours and 18 minutes. While it lasts the node makes the keys of
  the next one and announces them: the roots of the two trees, signed with the long-term key. A
  block takes in up to 16 announcements, and from then on the chain's state knows the keys. Each
  validator has a time of its own for it in the first half of the period, and its node says it
  again every epoch until a block has it. The long-term key has one-time keys for 95 years of
  announcements.
- What is signed decides the one-time key that signs it: for a vote it is that of the epoch, for
  a block that of the slot. A signature by another key does not count. So a validator uses a key
  twice only by signing two votes for an epoch or two blocks for a slot, for which it is slashed
  (see "Penalties and slashing"), and its node never does that (see "Running a validator"). From
  two messages signed with one key others can make further signatures of that key. These are
  votes for that epoch or blocks for that slot, and nothing else.
- Epochs and periods are counted from 1970 for this and not from the start of the chain, and the
  network is a part of what the keys are made from. So a validator that goes on with its key on
  another network, or on a chain that was started anew, uses no one-time key a second time.
- BLS signatures can be added up to one for many votes. These cannot, so a block holds one for
  every vote, and a vote gets into a block only if it still earns its validator something there.
  A node deletes them once the blocks have been final for two weeks (see "What a node keeps").
- A node checks the signature of a vote or a block in 0.2 milliseconds.

## Who votes, and who makes the next block

- An epoch has 512 seats, 16 in every slot. With up to 512 validators each has a seat in every
  epoch. If there are more, those who vote are drawn for each epoch. What their votes earn, and
  what missed ones cost, counts as many times as there are validators for a seat, so over time
  all earn the same as if all voted.
- A block becomes final by two thirds of the stake that has a seat. Up to 512 validators that is
  two thirds of all stake, as on Ethereum.
- With more than 512 validators a final block is backed by less than on Ethereum: by two thirds
  of those who were drawn. Whoever holds half of all stake practically never gets two thirds of
  the seats of an epoch, whoever holds 60 % gets them about once in a thousand epochs. Whoever
  holds a third of all stake, and can also keep two halves of the network from hearing of each
  other for some minutes, can make each half call other blocks final. That is so on Ethereum
  too, but there, and here up to 512 validators, it costs the whole third: its votes on both
  sides prove the offence. With more validators each half soon draws other voters, and only
  those who were drawn on both sides can be convicted.
- Who makes the block of a slot and who votes in it is drawn as on Ethereum, from a random
  number that the blocks up to the end of the epoch before the last one make together. Everybody
  can work out the makers of this epoch's blocks and of the next one's. (Relay nodes keep their
  addresses to themselves, see above.)
- Each block adds to the random number the hash of the public half of the one-time key that
  signs it. Nobody but the block's maker knows that before the block comes, and the maker could
  not choose it: the announcement fixed it hours before. All that a maker can do is to leave its
  block out if it likes the number without it better, as on Ethereum, and that costs it the
  block's reward. Keys that came into the chain less than two epochs before do not count for the
  number. Otherwise one could make many trees and announce the one with the best luck.

## How blocks, votes and payments travel

Nodes tell each other the names of what is new, and send it only to those who ask for it. If they
sent everything to everybody, each of them would get it from nearly all of its connections.

- **Payments.** A payment's name is the last 8 bytes of its id. A node names a payment that it has
  taken to its peers within a quarter of a second. A peer that does not have it asks one of those
  that have named it, and the next one if it does not come within two seconds. So a node gets
  each payment once. (Payments that go over Tor or I2P still travel whole, as before.)
- **Votes.** A vote is named by what it says and by its validator; for the votes of many validators
  that say the same that is a few bytes each. A node that asks for a vote also tells which parts
  of the validator's tree it knows from earlier votes, and the peer leaves those out: 24 % of
  each vote.
- **Blocks.** They must not lose time, so each node asks four of its peers (those that it has
  connected to come first) to send their new blocks at once. All others only name them, and are
  asked for the block if it has not come by then. A block comes without its payments and without
  the signatures of the votes in it, since the nodes have nearly all of these already. What is
  missing is asked for.
- Announcements of keys, requests to leave and proofs of offences are rare and travel whole.

On lines that take 100 milliseconds one way, a test network of eight nodes had a new block on all
of them after about a quarter of a second, and after about one second at most.

## What a node keeps

A node needs the signatures of a block only until it has checked the block. They are most of what
proof of stake takes on the disk, and the proofs in the payments are most of what those take. So
a node deletes both after a while. Nothing else is ever deleted: every block keeps all that its
id is made from, and every payment what its outputs and the spent ones say.

| | kept | then | option |
|---|---|---|---|
| Signatures of blocks and of the votes in them | for 12,288 epochs (13 days and 16 hours) after the block has become final | deleted | `--pos-keep-signatures <epochs>`, 0 for ever |
| Signatures and proofs of payments | for 28,800 blocks (one day) | deleted but for one eighth of the blocks | `--keep-all-proofs` keeps all |

- Blocks from before proof of stake always stay whole.
- The signatures are not a part of the block's id. The block names a hash of those of its votes
  and announcements in its header, so nobody can take a vote out of it or put another one in.
- Which eighth of the proofs a node keeps it draws at random when its database is made: 4,096
  blocks out of every 32,768. That is Monero's pruning, only that here nodes do it unless they
  are told otherwise. The nodes together still have all proofs, as long as there are enough of
  them: with 50 nodes that all delete, one of the eighths is missing with a chance of 1 %, with 20
  nodes with one of 47 %, and with 10 nearly always.
- **At least two nodes of a network should run with `--keep-all-proofs --pos-keep-signatures 0`.**
  What no node keeps is lost for good. Without the proofs nobody can check old payments again, for
  example if a fault was found in them one day, and a new node has to take them on the word of its
  trusted block.
- Each node of a validator's tree of one-time keys is in the database once, whatever the number of
  signatures whose paths go through it, and the proofs of all payments of a block are one record.
- `pos_info` in the daemon's console shows what the node has kept. A node can be told to keep more
  from now on, but it does not fetch what it has deleted.
- A node tells its peers what it has kept, as they need to know whom to ask. That tells it apart
  from others, and a hidden service could be matched with the node's public address by it. So over
  Tor and I2P a node neither says it nor gives out any blocks. A restricted RPC port does not say
  it either, but who asks such a port for many old blocks can find it out.

What that takes on the disk, measured with the sizes of the main network:

| | the newest take | of that stay |
|---|---|---|
| Blocks and votes, 5 validators | 0.05 GB a day | 5 GB a year |
| Blocks and votes, 512 validators or more | 0.42 GB a day | 6 GB a year |
| Payments, if all blocks were full (about 90 to 125 a second) | 28 GB a day | 12 to 15 GB a day |

A database of an earlier version is converted when the daemon opens it for the first time. That
can be stopped at any time and goes on at the next start. Earlier versions cannot open it
afterwards.

## A new node, or one that was away: the trusted block

A node checks the signatures of every block that it takes. For blocks that became final more than
two weeks ago hardly any node has them, so a new node cannot check those itself. Checking them
would not help it much either: validators that have left and have their coins back can sign a
second history of the past at no cost, and a new node could not tell which of the two is the
real one. That is so with every proof of stake. Ethereum calls it weak subjectivity, and its nodes
start from a checkpoint for the same reason.

- So a new node, and one that was away for longer than two weeks, is started with
  `--trusted-block <id>`: the id of a final block, not older than a day, from somebody whom you
  trust. Everybody who runs a node can read one off theirs: `pos_info` prints the newest final
  block, and `get_pos_info` has it as `finalized_root`. Ask more than one person: all must name
  blocks of the same chain.
- The node takes up to that block only the blocks that it stands on. The first block of every
  epoch names one hash over the ids of all blocks before it, so a peer can show what the trusted
  block stands on with about 330 kB for every year of the chain, and nobody can show anything
  else. These blocks come without signatures, and their payments without most of the proofs. The
  node does everything else itself as always: it works out all balances, rewards, penalties and
  the validators' state, and a block whose numbers are wrong is not taken.
- From the trusted block on it checks everything, as any node does. It needs all proofs there,
  which nodes keep for a day: that is why the trusted block should not be older than that.
- The option is needed once. It does no harm if it stays in the configuration.
- While the chain is younger than two weeks, or where peers run with `--pos-keep-signatures 0`, a
  node can do without: it then checks every signature from the start.
- If no peer has the proofs of the eighth that the node has drawn for itself, it takes those
  blocks without them after a minute and says so in its log. A node with `--keep-all-proofs`
  waits for a peer that has them all.

## What a node takes from other nodes

- A block, a vote, an announcement of keys, a request to leave or a proof of an offence that no
  node can take, because it cannot be read or its signature is not the validator's, counts
  against the address that sent it, as an invalid block always has. An address with more than
  ten such points is blocked for a day.
- What a node cannot take only as it sees the chain at that moment is held against nobody: a
  block whose parent it does not have, one whose slot has not started by its own clock, one that
  the validator of its slot has signed but that does not build on the final checkpoint, a vote
  for a block that it has not got yet, a request to leave that is not due, a payment that uses
  outputs of a block that it has not got yet or that is not final.
- The signature of a payment that uses outputs of a block that is not final may only hold on
  another branch. The node has to do the whole check to find that out, and a made-up payment
  looks the same. So an address may send a megabyte of them in ten minutes, and what comes from
  one IPv6 network (/64) is counted together. After that each one costs the sender its
  connection, but no point.
- A vote that comes before its block waits for the block. Its signature is checked at once, with
  the one-time keys that the chain's state at the final checkpoint has of the validator: only a
  validator can make a vote wait, and of each one a single vote waits for each epoch. It is
  counted and passed on when the block has come. Such votes wait apart from those that only wait
  for their slot to end: no number of the first kind takes the room of the second. Where the
  final checkpoint does not know the validator's keys of that period yet, those that the node
  has heard an announcement of are tried, for at most 128 votes in a slot, and nobody is blamed
  if they do not fit. The vote of a validator that the final checkpoint does not know at all
  does not wait. Like all votes it comes with one of the next blocks.
- Of a validator's announcements for a period a node takes and passes on the first one only.
- A vote names its validator, and its signature is checked before any other work is done for
  it. So only a validator that has not left can make a node work out the committees of an
  epoch. That is needed where the block that the vote names as the head of the chain is older
  than the epoch before the vote's own, as in honest votes while no block has come for more
  than an epoch, and it is done once for each such block in an epoch.
- Of the blocks that one validator signs for one slot a node keeps four. Further ones push out
  those that nothing was built on and that are not the head of the chain. The votes for a
  block that was pushed out go on counting for the blocks below it. Two of the blocks are
  enough to prove the offence, and the proof is made when the second one arrives.
- A node passes on only one of such blocks, so no honest node sends several of them. Each one
  that pushes out another costs the node that gets it a whole check, even if it was there
  before. An address may send a hundred of them in ten minutes, not counting the first one for
  each slot. After that the node does not look at them any more: the sender is dropped, and
  each one counts against it like an invalid block. What comes from one IPv6 network (/64) is
  also counted together. When that is too much, the blocks that they announce are passed over,
  but no address of the network is blamed for what another one has sent, and the node still
  takes the chain from them.
- A valid block beside the main chain is passed on before the node has looked at its
  transactions: that is done when the block joins the main chain. If one of them is bad, the
  block is thrown away then. It may have come from an honest node that has another head, so
  the sender is not blamed. The block only counts like one that pushes out another.
- The transactions of a block get into the transaction pool past most of its checks and past its
  limit, because the block needs them there. So the node looks first at who has made the block
  and at how heavy it is, and it refuses transactions that the block does not name. If the block
  is not taken, or is let go of later, the transactions that it brought leave the pool again.
  Only those stay that the pool would take without a block. While a transaction that does not
  hold is in the pool, it is not handed to other nodes, and it does not keep the owner of the
  output that it claims to spend from spending it.

## Rewards and payouts

- Per epoch a validator can earn `stake x 2 x (seconds per epoch) / 31,557,600`, about 61
  atomic units for a stake of 10 coins. Of 64 parts, 14 are for a timely vote with the right
  source, 28 for the right target, 14 for the right head, and 8 go to the proposers of the
  blocks that carry the votes. A validator that does all its duties, including its proposals,
  earns twice its stake per year of 365.25 days.
- Rewards are counted exactly: a balance keeps the part of an atomic unit that the rewards of an
  epoch leave over, so that no stake loses part of its reward to rounding.
- Rewards are added to the validator's balance. Whatever the balance holds above the stake is
  paid out to the payout address once it is at least 0.05 coins, about a day's reward of a
  full stake, so rewards do not compound.
  Payouts are outputs of a block's miner transaction and unlock like any miner output.
  In the command line wallet they arrive in the validator's staking wallet, and `from_staking`
  moves them to the wallet ([STAKING_WALLET.md](STAKING_WALLET.md)).
- The balance pays the network tax (see "No fees: the network tax"): at the end of every epoch
  it loses what an output loses in 96 seconds, 3.22 atomic units for 10 coins, against the 60.84
  that a validator with that stake earns in the epoch. The tax comes out of the balance before
  rewards are paid out, so the stake stays whole and the payouts are that much smaller: over a
  year a validator that does all its duties is paid out about 1.9 times its stake.
- Proof of stake blocks carry no block subsidy, and their transactions pay no fees (see "No fees:
  the network tax"). So there is no penalty for a block above the median weight of the last 100
  blocks, which the blocks of the old kind pay out of their subsidy and fees. A block weighs at
  most twice that median, which counts as at least 900 kB; what it holds is up to the coin-age
  rule (see there).
- Rewards stop when the coins ever issued reach 9,000,000,000,000 (amounts are 64-bit numbers).
  Stake that triples every year gets there within a few years; what happens then is a decision
  for the project, and the limit is the `max_supply` rule.
- "Coins ever issued" is a count, not the number of coins in existence. It starts with the old
  chain's own count at the last block of the old kind, which is the figure that block subsidies
  were worked out from: that figure stops at 100,000,000,000, so what the tail emission of 2,000
  coins per minute issued after it got there is not in it. To it every reward that is credited
  to a validator is added. Coins that a penalty or a slashing takes away are not taken off.

## No fees: the network tax

From the start of proof of stake transactions pay no fee. Instead every output pays a network tax
when it is spent, to the mother wallet:

- The tax rate is 0.0000003359 % per second, compounded every second: an output keeps
  `(1 - 0.000000003359)^age` of its amount, where `age` is the seconds from the start of the slot of
  the block that made it to the slot that the spending transaction counts its tax to. That is
  10.06 % a year. Outputs of the old chain count from the start of proof of stake. The share that
  is kept is a 64-bit fraction made by squaring, rounded down at each step (`pos/pos_tax.cpp`); a
  transaction's outputs other than the tax get `floor(sum of amount x share / 2^64)` of its inputs,
  and its last output, the tax, gets the rest.
- Coins at stake pay the tax as well. At the end of every epoch the balance of every validator,
  active or not, keeps `(1 - 0.000000003359)^96` of what it holds, the share that an output
  keeps in the 96 seconds of an epoch; balances are counted to a fraction of an atomic unit (in
  units of 1/113,102,438,400 of one), and what is left is rounded down to such a unit. A deposit
  that waits for its turn pays when it is credited: the balance gets what an output would be
  worth after the time from the slot of the deposit's block to the end of the epoch that credits
  it. (A deposit with a wrong signature for a new validator is lost as before, and nothing of it
  is tax.) A payout counts from its block like any output; for the seconds between the end of
  the last epoch and the block that pays out, fewer than 32, the coins pay nothing.
- What the stakes pay is owed to the mother wallet by the validators' state (`stake_tax` in
  `get_pos_info`). The first block after it has gathered to 0.05 coins (`min_stake_tax_payout`,
  the amount from which a validator's rewards are paid out too) pays out all whole atomic units
  of it, with one more output of its miner transaction, after the payouts to validators. With
  5 validators of 10 coins that is every 9,300 epochs (three and a half days), with 1,000 of
  them every 47 epochs (25 minutes), and from about 47,000 full stakes on in the first block of
  every epoch. This output has the tax-free form described next, like the tax of a transaction.
- The tax is the last output of every transaction, in a form that only the mother wallet can
  spend and that anyone can recognise from the output's key and commitment (the key is made from
  the commitment and the mother wallet's spend key). The mother wallet's own outputs of that form,
  including its change, pay no tax. What other wallets send it pays the tax like any payment.
- The output with the tax on the coins at stake has that form too. The commitment of a miner
  transaction's output is made of its amount alone, so two such outputs of one amount would have
  the same key and only one could be spent. This one output's commitment is therefore made with
  a public mask of its block's height, `H_s("Rapd proof of stake: stake tax output mask" || height)`
  (the height as 8 bytes, lowest first), in place of the mask 1 of other miner outputs: the
  commitment is `mask x G + amount x H`. The miner transaction's extra names the output, with a
  nonce field of the byte `0x54` and the output's index, and a node stores that commitment with
  the output, for the ring signatures that it is a member of. This holds for the blocks of proof
  of stake only: the miner transaction of an older block can hold the same bytes, and its outputs
  keep the mask 1.
- The network checks this with a new kind of ring signature (`RCTTypeTax`, type 4): for every
  ring member the rules know the share that its age leaves, and the signature proves, without
  telling which member is spent, that the outputs other than the tax add up to that share of the
  inputs. This is new cryptography: it should be checked by outside cryptographers before it holds
  real money.
- Its parts are those of Monero's main network today, extended for the tax (`src/ringct/rctSigs.cpp`):
  - For each input a pseudo output `C' = a' G + v H` and a scaled amount `S = y G + p v H`, where
    `p` is the share that the age of the real member leaves (a 64-bit fraction, as a scalar).
  - A ring signature of the CLSAG form with three keys for every member `i`: its output key `P_i`,
    `C_i - C'` and `p_i C' - S`, where `p_i` is the share of that member. The signer knows the
    secret of all three for the real member only: `x`, `z = mask - a'` and `w = p a' - y`. The
    signature holds the key image `I = x Hp(P)` (in the input, as before), `D = z Hp(P) / 8`,
    `E = w Hp(P) / 8`, one scalar per member and `c1`: 32 x (ring size + 3) bytes, 768 with a ring
    of 21. The keys are combined with three hashes (domains `Rapd_tax_CLSAG_agg_0` to `_agg_2`)
    over the ring, the shares, `C'`, `S`, `I`, `D` and `E`; the rounds hash the ring, the shares,
    `C'`, `S`, the message and `L`, `R` (domain `Rapd_tax_CLSAG_round`).
  - The sum check: the scaled amounts add up to `2^64` times the untaxed outputs plus a remainder
    `R` below `2^64` (the rounding of the tax), which the transaction holds.
  - One Bulletproof+ over the outputs, the tax output less the claim (next point), and `R`, so that
    no amount is below zero and the remainder is below `2^64`. At most 16 values: a payment has at
    most 13 receivers.
  - Amounts encrypted in 8 bytes, with the masks of the outputs made from the shared secret, as in
    Monero since 2019 (`genCommitmentMask`), so that a wallet needs no mask from the sender.
- The coin-age claim: one byte of the transaction (`taxClaim`), 0 for none, `k` from 1 to 64 for
  "the tax is at least `2^(k-1)` atomic units". The range proof is made for the tax output's
  commitment less `claim x H`, so it proves the claim without telling the tax. A wallet sets it
  only when blocks are full (next point).
- A transaction counts its tax to a slot of its own (`taxSlot`). A block takes it only if that
  slot is the block's slot or one of the 600 seconds before it (`tax_window_slots`). After that a
  node passes it on to nobody and drops it from its pool within 30 seconds (at once if another
  transaction spends the same outputs); one that gets it refuses it without blaming the peer that
  sent it (which can be an honest one: clocks differ by a little, and
  a transaction can come at the end of its window). Wallets count the tax to the current slot, so a
  transaction has to be sent within 10 minutes after it is made. With cold signing, make, sign and
  send it within those 10 minutes.
- The mother wallet's address is part of the program: `MOTHER_ADDRESS` in
  `src/cryptonote_config.h`. It is empty for now, and while it is empty proof of stake cannot be
  turned on on the main network. Test networks (testnet, stagenet, regtest) use a test mother
  wallet whose keys are public: its spend key is `H_s("Rapd test mother wallet")` and its view key
  is made from that as when a wallet is restored from its spend key.
- The owner of the mother wallet sees each tax amount, and so learns of every payment roughly its
  amount times the age of its coins.
- Anyone can tell the outputs of the mother wallet's form (the tax outputs, and what is paid to
  its address, its change too) from all others, and only the mother wallet can spend them. In
  the ring of another output such a member would be known not to be the one spent, so the
  wallet makes a ring of one form: for its other outputs none of them, and for a mother output
  of the mother wallet only them, as far as there are enough of them (others fill the rest).
- When blocks are full the coin-age rule decides which payments go first. In a block's order,
  the transaction that ends at a total of `W` bytes of the block's transactions (the miner
  transaction is not counted) needs a claim of at least `ceil(weight x 2^floor((W - F - 1) / S) / 1024)`
  atomic units if `W` is above `F`; `F` is the free part (60 kB or more, see below) and `S` the
  step (`claim_step_weight`, 30 kB). Without a claim a block holds `F` bytes of transactions; past
  it a unit per kilobyte is needed, doubled every 30 kB. A block whose order breaks the rule is
  invalid. The rule needs no state: it is checked on each block and the one before it.
  - The free part follows use. Every block says in its header (`pos_free_weight`, in millionths of
    a byte) what the free part of the next one is. Of a block whose transactions weigh `w`, with a
    free part `F`, it is `F + max(0, w - F) / 201600 - (F - 60 kB) / 806400`, at least 60 kB
    (`claim_free_weight` of the rules) and at most 900,000 bytes (`claim_max_free_weight`). A
    block that says another number is invalid. The first block of proof of stake says what follows
    from 60 kB.
  - The two numbers are the blocks of a week (`free_weight_rise_blocks`) and of four weeks
    (`free_weight_fall_blocks`). Blocks that hold `w` for a long time bring the free part to 60 kB
    and four fifths of what `w` has above that, 732 kB for 900 kB. An hour of such blocks moves it
    by 5 kB. When blocks hold less, it loses half of what it has above 60 kB in 19 days.
  - How full blocks get is up to the claims. Payments of 10 to 100 Rapd that have rested for a day
    can claim places up to 300 to 400 kB past the free part. So when more people want to pay than
    fit in, blocks hold 360 to 450 kB at first (150 to 190 payments), 630 to 810 kB after a week of
    that, and 900 kB after 9 to 16 days.
  - Only transactions with a claim take a block past its free part. So a flood from coins that
    have not rested does not raise it, nor does it keep it from sinking, however long it lasts.
    One from coins that have rested raises it slowly, and the faster it is to rise, the more they
    have to claim.
  - 900 kB every 3 seconds is about 125 payments a second that spend one output each (2.4 kB), or
    about 90 that spend two (3.2 kB). A node's database then grows by 28 GB a day, of which 12 to
    15 GB stay after the day (see "What a node keeps"). For each second that is the size up to
    which Monero's blocks (one every two minutes) are free of a penalty.
  - A proposer goes through its pool, the most claim per byte first, and puts each transaction
    before those taken so far if they all still keep the rule; the block has the least claim per
    byte first. A pool orders its transactions by claim per byte, and refuses one that no block
    can take (`too_big`).
  - Since the tax grows with the amount and the age of the coins, the coins that have rested
    longest go first, and a sender's rate is tied to what they hold. With a minimum of 0.0001 Rapd,
    10 Rapd have to rest 50 minutes between payments, 1,000 Rapd half a minute. In quiet times
    nobody needs a claim.
  - The wallet asks its node (`get_pos_info` with `claim_weight`) for the least claim with which
    a transaction of that weight gets into the next block, and uses it if its tax covers it.
    Otherwise it refuses and says how long the coins have to rest. A wallet makes no transaction
    heavier than 60 kB in the proof of stake era, whatever the free part is: it splits a payment
    into more transactions instead.
  - A claim is public: it tells that the transaction's tax is at least that amount, and so
    something of its coins' amount and age. The wallet takes its node's advice, so a node that is
    not the user's own can make it claim more than the block needs. With its own node a wallet
    claims the least that gets the transaction into the next block.
  - The mother wallet's own outputs pay no tax, so its transactions cannot claim: when blocks are
    full past `F` they wait for room in the free part.
  - What a sender with many coins can still do: fill blocks for longer, at the cost of the tax on
    its coins; anyone can fill the free part for free.

What the wallets show:

- `balance` and the wallet RPC's `getbalance` give the balances after the tax so far
  (`balance_after_tax`, `unlocked_balance_after_tax`); the mother wallet's are its balances.
- The fee of a transaction in the wallet's history, its RPC answers (`fee`, `fee_list`) and its
  prompts is the tax that it pays. `fee` of the daemon's `get_fee_estimate` is 0 once proof of
  stake has started.
- Files of unsigned or signed transactions made by wallets of earlier versions are refused:
  make them again with this version.
- When blocks are full, the prompt of `transfer` and of the sweeps says what the transaction shows
  of its tax; when its coins have not accrued enough, the wallet refuses with "Blocks are full: a
  transaction needs coins that have rested longer now" and the minutes to wait.

What does not work in the proof of stake era: multisig wallets and hardware wallets cannot send
(the tax signature is not part of their protocols), and a reserve proof of the mother wallet leaves
out its mother outputs. A transaction whose tax output cannot be read by the mother wallet
(made with a wrong encryption of its amount, or with a commitment of another output) is valid:
its tax is lost, not kept by the sender.

## Penalties and slashing

- A missed or wrong vote costs what the right vote would have earned (source and target).
- If no block becomes final for more than four epochs, validators that do not vote lose stake
  faster and faster until those that vote hold two thirds again. Validators that do vote keep
  earning during that time.
- Slashing (two blocks for one slot, two votes for one epoch, a vote that surrounds another):
  the validator loses 1/4096 of its stake at once, is made to leave, and half way to its payout,
  about 18 days later, loses three times the share of all stake that was slashed in the 36 days
  around it. If a third of all stake is slashed together, all of it is lost. The stake is paid
  out after 36 days. The proposer of the block that carries the proof earns 1/4096 of the
  slashed validator's stake.
- A validator whose balance falls to 5 coins is made to leave.
- A proof of an offence holds what the validator has signed both times, the signatures, and
  where it is needed the announcement of the keys that they are made with. So it counts on every
  branch, and also when the chain's state has let go of the keys of that period.
- A slashing can take a justification back. Whether an epoch is justified is counted from the
  votes of validators that are not slashed. So a block that slashes a validator can leave the
  epoch before it unjustified, although an earlier block of the same epoch, taken alone, had it
  justified, and nodes have taken note of that. Ethereum's rule for the head of the chain then
  accepts no block on top of the justified one, and a chain with few validators, where the votes
  of one validator can decide, would stop and not start again by itself. Here Rapd differs from
  Ethereum: of the chains on top of the justified block it goes on with those whose state has
  the newest justified checkpoint, and chooses among them by weight as always. Blocks become
  final again as soon as two thirds of the active stake vote for the chain; the slashed
  validator no longer counts once it has left. A node's log says when this starts and when it
  is over.
- A request to leave or a proof of an offence that a block carries is kept by the nodes that
  have seen it until the block is behind the final checkpoint. If the block leaves the chain
  before that, the next block of the chain that comes instead carries it again. So a change of
  chains takes back neither a slashing nor a request to leave.

## Leaving

`validator_exit <key_file>` signs and hands in the validator's exit. A validator can leave once
it has been active for 1,024 epochs (27 hours). It keeps its duties until its exit epoch (five
epochs later or more, as one full stake may leave per epoch, up to two as all stake together
grows), and its balance is paid out to the payout address 1,024 epochs (27 hours) after that.
The balance pays the network tax until it is paid out.

If every validator leaves, no block can be made any more. Where the deposit of a new validator
is in a block already, the chain stands still until that validator becomes active and goes on
with its blocks. Where there is none, the chain stops for good.

## Daemon RPC (JSON RPC, version 2.23)

| Method | |
|---|---|
| `get_pos_info` | whether proof of stake is on and has started, the named start (`start_height`; before it has started also the time of slot 0 and the number of named validators), the rules (with the one deposit amount as `min_deposit_amount` and `max_deposit_amount`, the tax rate, the tax window and the mother wallet's address), the stake address, current slot and epoch, head, justified and final checkpoints, counts of validators and the supply after the head block; the most votes in an epoch (`seats_per_epoch`), the epochs of a period of one-time keys (`epochs_per_key_period`) and how many announcements of them wait for a block (`pooled_key_announcements`); this node's validators (`own_validator_keys`, and with all keys of the current period `own_validator_keys_ready`; both are 0 on a restricted port); of the tax on the coins at stake what waits for the mother wallet (`stake_tax`), what blocks have paid out to it (`stake_tax_paid`) and the amount from which a block pays it out (`min_stake_tax_payout`); what the node has kept (`signatures_height` and `proofs_height`, the heights from which on it has the signatures of all blocks and the proofs of all transactions, 0 if none are missing, and `pruning_stripe`, 1 to 8, the eighth of the older blocks that keep their proofs as well; a restricted port does not say it: there `restricted` is true and the three are 0), and whether the chain has not got to the trusted block yet (`before_trusted_block`); the coin-age rule (`claim_free_weight`, the free part of the next block, between `claim_min_free_weight` and `claim_max_free_weight`, and `claim_step_weight`), and with `claim_weight` in the request the least claim byte with which a transaction of that weight gets into the next block (`claim_advice`: 0 for none, 255 when no claim gets it in) and its amount (`claim_needed`) |
| `get_pos_validators` | validators by `pubkeys`, by `withdrawal_address`, or by `start_index` and `count`: state, stake, balance, epochs of activation, exit and payout, and whether the chain knows the one-time keys for the current period and the next one (`keys_known`, `next_keys_known`); before proof of stake has started, the validators that the start names |
| `submit_pos_exit` | hands in a signed exit (`validator_index`, `epoch`, `signature`) |

`pos_info` in the daemon's console prints the most important part of `get_pos_info`.

`get_transactions` gives a transaction whose proofs this node has deleted as `pruned_as_hex`, the
transaction without them, and `prunable_hash`, their hash; `as_hex` is empty then. With `split` in
the request every transaction comes in this form, and its proofs as `prunable_as_hex` if they are
here. The wallets need no old proofs.

For the network tax, `get_outs.bin` gives the slot that each output's age counts from
(`tax_slot`), and `send_raw_transaction` answers `wrong_tax_kind` for a transaction of the wrong
kind (one without the tax after the start of proof of stake, or with it before), and
`wrong_tax_slot` for one whose tax slot does not fit the current slot (its window has passed, or
it is more than one slot ahead). It answers `bad_stake_payment` for a transaction that pays the
stake address and is no deposit that holds (see "Becoming a validator").

The legacy figures of `get_coinbase_tx_sum` and the "block reward" of a block header do not
describe proof of stake blocks. `supply` in `get_pos_info` is the count of coins ever issued
that the reward limit is measured against (see "Rewards and payouts"); it is not the exact
number of coins in existence.

## Wallet RPC (version 1.44)

`new_validator_key`, `stake` (`amount` can be left out: it is the one stake), `validator_exit`,
`get_validators`, and `validator_genesis_entry`, which gives the entry of a first validator for
this wallet's address; `getbalance` has the balances after the network tax. All but
`get_validators` are not available in restricted mode, and `stake`, like a transfer, not while
the wallet syncs in the background.

`validator_key` is a secret key (64 hexadecimal digits) or a whole line of a key file.

The calls of X-Cash's delegated proof of stake (`vote`, `delegate_register` and the others) are
gone from the wallets and from the wallet RPC.

## For developers: test chains

`rapidlyd --regtest --offline --regtest-pos deposit_start_height=1` turns proof of stake on with
small numbers: 4 second slots, 8 slots per epoch, 4 validators to start, and new one-time keys
every 8 epochs. On such a chain the start follows from deposits, which saves a test the naming:
deposits count from that height on, the first block after which 4 validators have their stake is
the last block of the old kind, and its time is the start of slot 0. The public networks have no
such start. (Without `--offline` a daemon that has no peers does not count as synchronized, and
`generateblocks` answers `BUSY`. Daemons that make a test network together leave it out and name
each other with `--add-exclusive-node`.)

A named start, as on a public network, is
`--regtest-pos start_height=<height>,genesis_time=<second>` with
`--regtest-pos-validators <file>` (one entry per line, as `validator_genesis_entry` prints them).
`--regtest-pos-parent <block id>` names the block before the start height, and
`--regtest-block-hashes <file>` gives a block hash file, made with
`rapidly-blockchain-export --regtest --blocksdat`: blocks of the old kind are then taken by their
hashes alone, as on a public network, and the start height has to be a multiple of 50.
`start_height=1` makes a chain that starts with proof of stake.

What nodes delete can be tried with `--pos-keep-signatures <epochs>` and
`--regtest-pruning <blocks>,<newest blocks>[,<eighth>]`: how many blocks in a row keep their proofs
or lose them, how many of the newest ones always keep them, and which eighth of the others (1 to 8)
a new node draws.

Any rule can be set, for example `--regtest-pos deposit_start_height=1,seconds_per_slot=2`, also
the tax's `tax_rate_per_trillion` (per second, in millionths of a millionth) and
`tax_window_slots`. A range of deposit amounts, as Ethereum has it, comes with
`min_deposit_amount`, `max_deposit_amount` and `max_effective_balance`. Add `--keep-fakechain` to
keep the chain over a restart. The unit tests are `pos_*` in `tests/unit_tests`.

The record `<key_file>.protection` belongs to one chain. A test chain that is made anew with the
same key file needs the record deleted first: with it the keys sign nothing until the new chain
has passed the slots and epochs that they signed on the old one.

A test chain's rules are not in its database. Once it holds proof of stake blocks, start the
daemon with the same `--regtest-pos` value again. Without the option the daemon stops with an
error and leaves the database as it is, and so does `rapidly-blockchain-prune-known-spent-data`,
which has no such option. `rapidly-blockchain-import` takes `--regtest-pos` like the daemon.

## What this first version does not do

- Ethereum's sync committees, execution payloads, blobs, builders, consolidations and requests
  from an execution layer are left out. There is one committee per slot.
- A node keeps one copy of the validators' state in memory for each block that is not final.
  With a block every 3 seconds that is 1,200 copies an hour while no block becomes final, each about
  7 kB plus 26 bytes per validator: with 5 validators 0.2 GB a day, with 1,000 about 1 GB a day.
  After an inactivity leak of many days a node can run out of memory.
- A chain cannot be reorganised to before the block that proof of stake started with.
- A node that has deleted old signatures or proofs does not fetch them again when it is started
  with options that would keep them. It needs a new database for that, and peers that have them.
- An offence in blocks that branch off before a node's final checkpoint is not looked for,
  because such blocks are never taken.
