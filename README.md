# Rapidly

Rapidly is a private digital currency. Its coin is **Rapd**. This repository holds the node
(`rapidlyd`), the wallets (`rapidly-wallet-cli`, `rapidly-wallet-rpc`) and the tools around them.

Rapidly is a fork of [X-Cash](https://github.com/Xcash-Tech/xcash-tech-core), which is a fork of
[Monero](https://github.com/monero-project/monero), which is a fork of CryptoNote. It keeps Monero's private payments and adds
its own consensus and its own economics:

- **Proof of stake after Ethereum's design**, with a block every 3 seconds, blocks that become
  final in three to five minutes, and validators that sign with hash-based one-time keys.
- **A fixed reward for staking**: a validator that does its duties earns twice its stake per year.
- **One stake size**: every validator stakes 10 Rapd, so a stake's amount says nothing about
  who stakes.
- **No transaction fees.** Instead all coins pay a **network tax** of 10.6 % a year, counted every
  second, to one wallet, the mother wallet. Coins at stake pay it as coins in wallets do.
- **Little to store and to send.** A node deletes the signatures of old votes and blocks and most
  proofs of old payments, and nodes send each other only what the other one does not have yet.
- **A network of its own.** Rapidly keeps the balances of X-Cash's chain up to one block that the
  program names, and uses none of X-Cash's servers, names or signers. Every block after that
  block is a proof of stake block.

> **State of this code.** No network is launched. The start of a network is named in the program
> (`src/cryptonote_config.h`): the last block of the history, the first validators, the time of
> the first slot, the network's seed nodes, and for the main network the mother wallet's address.
> All of these are unset, so the programs make no proof of stake block and find no other nodes
> by themselves (see [Launching a network](#launching-a-network)). The signature that enforces
> the network tax is new cryptography. It should be checked by outside cryptographers before it
> holds real money.

## Contents

- [The coin](#the-coin)
- [Private payments](#private-payments)
- [Proof of stake](#proof-of-stake)
- [No fees: the network tax](#no-fees-the-network-tax)
- [Wallets](#wallets)
- [The node](#the-node)
- [Programs](#programs)
- [Building](#building)
- [Running](#running)
- [Launching a network](#launching-a-network)
- [The history: X-Cash's chain](#the-history-x-cashs-chain)
- [Limits to know](#limits-to-know)
- [Tests](#tests)
- [Documentation](#documentation)
- [Origin and licence](#origin-and-licence)

## The coin

| | |
|---|---|
| Names | the network and the programs are Rapidly, the coin is Rapd |
| Smallest unit | 0.000001 Rapd (6 decimals) |
| Addresses | start with `XCA`, 98 characters; subaddresses and integrated addresses as in Monero |
| New coins | under proof of stake only the validators' rewards, twice the stake per year, until 9,000,000,000,000 coins have been issued |
| Fees | none under proof of stake |
| Network tax | 0.0000003359 % per second on every coin, to the mother wallet |
| Ports | main network: P2P 18280, RPC 18281, ZMQ 18282; testnet 58280 to 58282; stagenet 38080 to 38082 |
| Data folder | `~/.Rapidly` (Windows: `Rapidly` in the program data folder) |

## Private payments

Inherited from Monero, through X-Cash:

- **Ring signatures** with a fixed ring size of 21: the output that a payment spends is hidden
  among 20 others. Under proof of stake they have the form of Monero's CLSAG, extended to prove
  the network tax as well (see "No fees: the network tax").
- **Coins are spent from final blocks only.** Under proof of stake the wallet shows received
  coins as free to spend, spends them and picks ring members only once their block is final
  and three epochs old (96 blocks, about five minutes): a block that can still be
  replaced cannot take a payment back, and no ring ends with an output that is seconds old.
  The node itself takes ring members from the block before; the wait is the wallets'.
- **One-time addresses**: an address never appears on the chain, so nobody but the sender and
  the receiver can tell who was paid.
- **Hidden amounts**: RingCT. Under proof of stake as Monero's main network has them today:
  Bulletproofs+ range proofs, and amounts encrypted in 8 bytes with masks made from the shared
  secret; X-Cash's blocks before it have Bulletproofs.
- **Subaddresses and accounts**, integrated addresses and payment ids.
- **View keys**: a view-only wallet sees what comes in and cannot spend.
- **Proofs**: of a payment (`get_tx_key`, `get_tx_proof`), of having spent (`get_spend_proof`),
  of a balance (`get_reserve_proof`), and signed messages (`sign`, `verify`).
- **Public transactions**, X-Cash's addition: `transfer public ...` makes one payment readable
  by everybody, amount and addresses, for when a payment has to be shown. Payments are private
  unless that is asked for.
- **Tor and I2P** support hides which node a transaction came from
  ([docs/ANONYMITY_NETWORKS.md](docs/ANONYMITY_NETWORKS.md)). Without them a node tells all its
  peers about a transaction at once: there is no Dandelion++, which Monero has since 2020.

## Proof of stake

Rapidly's consensus follows the rules of Ethereum's consensus layer (the specification v1.7.2,
the Fulu rules), with hash-based one-time signatures in place of BLS. Validators stake coins,
take turns in proposing blocks, vote on the chain every epoch, and are penalised or slashed for
breaking the rules. [docs/PROOF_OF_STAKE.md](docs/PROOF_OF_STAKE.md) describes all of it; the
code is in `src/pos`.

| | |
|---|---|
| Block time | 3 seconds (one slot); 32 slots are an epoch |
| Finality | a block is final when two epochs in a row have been voted for by two thirds of the stake: three to five minutes. With more than 512 validators it is two thirds of the stake that was drawn to vote |
| Stake | 10 Rapd for every validator, in one deposit. No other amount is a deposit; one wallet can run any number of validators |
| Forced exit | a validator whose balance falls to 5 Rapd is made to leave and is paid out |
| Start | at the block that the program names, with the validators that it names (5 or more), each with one stake |
| Joining and leaving | one validator per epoch, up to two as all stake together grows |
| Leaving | possible after 27 hours of duty; the stake is paid out 27 hours after the last duty |
| Reward | twice the stake per year for a validator that does all its duties, counted to a fraction of the smallest unit so that small stakes earn exactly as much |
| Payouts | what a balance holds above the stake is paid to the wallet that made the deposit, from 0.05 Rapd on |
| Votes | at most 512 validators vote in an epoch. Where there are more they are drawn for each epoch, and over time all earn the same as if all voted |
| Signatures | hash-based one-time keys (LMS, RFC 8554, with SHA-256). A validator's node makes new ones for every 27 hours by itself, from one secret of 32 bytes |
| Missed votes | cost what the vote would have earned |
| No finality | if no block becomes final for more than four epochs, validators that do not vote lose stake faster and faster until the others hold two thirds again |
| Slashing | for two blocks in one slot, two votes in one epoch or a vote that surrounds another: 1/4096 of the stake at once, forced exit, and later three times the share of all stake that was slashed around the same time; the proposer who brings the proof earns 1/4096 |

What is different from Ethereum on purpose:

- the reward (a fixed two times the stake per year instead of a reward that falls as stake grows);
- the signatures of the validators: they rely on SHA-256 alone, where BLS signatures rely on
  logarithms on an elliptic curve. They cannot be added up, so a block holds one for every vote, and
  an epoch has 512 votes at most;
- the draw of the block makers: a block adds the one-time key that it is signed with to the chain's
  random number, where Ethereum adds a BLS signature. The validator has announced its keys hours
  before, so it can choose as little as there;
- three-second slots, with Ethereum's waiting times kept in hours and days;
- the first block of every epoch names all blocks before it, so that a new node can take the
  history from any peer once it knows one recent block, and the signatures are no part of a block's
  id, so that they can go when they are not needed any more;
- the amounts above, and one stake size for all (Ethereum: 32 ETH to start, up to 2,048 ETH
  for one validator);
- one committee per slot, no sync committees, no execution layer;
- the network tax on the coins at stake (next section);
- a stake counts in full again as soon as its balance covers it;
- the head of the chain after a slashing that takes a justification back: Ethereum's rule can
  then leave no block to build on, and a chain of few validators stops and does not start again
  by itself. Rapidly goes on with the chain whose state has the newest justified checkpoint.

Staking is done from the wallet: `validator_new_key`, `stake`, `validator_status` and
`validator_exit` on the command line, and the same as calls of the wallet RPC. The command line
wallet stakes every validator from a staking wallet of its own, which it makes from its seed, so
that a deposit does not publish the wallet's address
([docs/STAKING_WALLET.md](docs/STAKING_WALLET.md)). Coins reach the stake address only as a
deposit that `stake` makes: wallets and nodes refuse any other payment to it, and a block with
one is invalid, as nobody could ever spend coins there. A node does a
validator's duties when it is started with
`--pos-validator-keys <key_file>`. A record beside the key file keeps the keys from signing
anything that could get them slashed, also after a restart. After a start the node first makes
its validators' one-time keys: that takes some seconds for one validator and about eight minutes
for 100 on four cores, and 3.2 MB of memory for each. It renews them by itself.

A validator can keep the network address of its node to itself by running it behind **relay
nodes** of its own: the node connects only to them, and no other node learns its address.
"Relay nodes in front of a validator" in [docs/PROOF_OF_STAKE.md](docs/PROOF_OF_STAKE.md) has
the steps.

## No fees: the network tax

From the start of proof of stake a transaction pays no fee. Instead:

| | |
|---|---|
| Rate | 0.0000003359 % per second, compounded every second. That is 10.6 % a year before compounding and takes 10.06 % of a balance in a year |
| Coins in wallets | every output pays when it is spent, for the time since the block that made it; the wallet shows the balance after the tax so far |
| Coins at stake | every validator's balance pays at the end of every epoch (96 seconds); a deposit pays for the time that it waits to be taken in |
| Older coins | outputs made before proof of stake count from its start |
| Where it goes | to the mother wallet: as the last output of every transaction, and for the stakes as an output of a block once 0.05 Rapd have gathered |
| The mother wallet | the tax that it receives, and its change, pay no tax when they are spent; its address is part of the program |
| Time to send | a transaction must be in a block within 10 minutes of being made |
| Full blocks | when blocks are full, payments whose coins have rested longest go first (the coin-age rule below) |

A validator that does all its duties is still paid out about 1.9 times its stake per year: the
reward of an epoch on 10 Rapd is 60.84 of the smallest unit, the tax on them 3.22.

The network enforces the tax with a ring signature of its own kind (`RCTTypeTax`), in the form of
Monero's CLSAG with three keys for every ring member: it proves that a transaction's outputs are
worth exactly what its inputs are worth after the tax for their age, without telling which ring
member is spent. One Bulletproof+ covers the outputs and what the rounding of the tax leaves. The
mother wallet's outputs are recognised from their form alone, without a list.

### When blocks are full: the coin-age rule

There are no fees to bid with, so the coins' age decides. A part of every block is free for any
transaction: at first 60 kB, about eight payments a second. Past it a transaction must show that
the tax it pays is at least a certain amount: 0.000001 Rapd per kilobyte of the transaction,
doubled with every further 30 kB of the block. Its signature proves this without telling the
tax: the transaction names a power of two, and its range proof covers the tax less that amount.
A block puts the transactions that show the least per byte first.

The free part follows use. When blocks hold more than it, which takes coins that have rested, it
grows; when they do not, it sinks back. It takes about a week to follow upwards and four weeks to
go back, so an hour of full blocks moves it by 5 kB, and a flood of payments whose coins
have not rested never raises it. With use it can grow to 900 kB, about 125 payments a second.
Every block names the free part of the next one, and every node checks it.

How many payments a block takes past its free part depends on the coins that pay: 10 to 100 Rapd
that have rested for a day can claim places up to 300 to 400 kB past it. So when more people want
to pay than fit in, a block holds 150 to 190 payments at first, 50 to 65 a second, and about 375
after one to two weeks of that, 125 a second. These are payments that spend one output of a wallet
(2.4 kB). One that has to combine two outputs takes 3.2 kB, so if all did that, it would be 38 to 47
a second at first and about 90 later.

The tax grows with the amount and with the time since the coins last moved, so the coins that
have rested longest go first, and a sender's rate is tied to what they hold. For example, a
minimum of 0.0001 Rapd means that 10 Rapd have to rest 50 minutes between payments, and 1,000
Rapd half a minute. In quiet times nothing changes: nobody needs to show anything. The wallet
asks its node what a transaction needs, shows it before sending, and when the coins have not
accrued enough yet, says how long to wait. A transaction weighs at most 60 kB, so a payment
with many inputs is split into more transactions. The mother wallet's own outputs pay no tax,
so its transactions use the free part of a block only.

### Paying many people at once

One transaction pays up to 13 receivers, and they share most of it: a payment to one takes about
2.4 kB of a block, a payment to 13 takes 6.3 kB (6.8 kB to subaddresses). Every further output that
a transaction spends adds 0.9 kB. So whoever pays many, as an exchange or a payroll does, uses about
a fifth of the space for each of them, and when blocks are full needs one claim for 13.

- Command line wallet: `transfer <address> <amount> <address> <amount> ...`. With more than 13 it
  makes several transactions.
- Wallet RPC: `transfer` with up to 13 `destinations`, `transfer_split` with any number.

Every transaction spends outputs of its own, and the change of one can be spent again when it is
final, after about five minutes. Whoever pays hundreds of people at once therefore keeps
the balance in several outputs: one transaction that sends several amounts to an address of their
own splits it. If there are too few, the wallet says so.

## Wallets

`rapidly-wallet-cli` (interactive) and `rapidly-wallet-rpc` (JSON RPC for services) offer:

- wallets from a 25-word seed (12 languages), from keys, or view-only; password-protected files;
- accounts and subaddresses, an address book, notes and descriptions;
- sending to one or many receivers, sweeping, locked transfers, payment URIs (`rapd:`) and QR
  codes;
- **staking**: validator keys, deposits, exits, the state of the wallet's validators, and the
  entry of a first validator for the start of a network (`validator_genesis_entry`); every
  validator is staked from a staking wallet of its own, so that the wallet's address is in no
  deposit (`staking`, `from_staking`; see [docs/STAKING_WALLET.md](docs/STAKING_WALLET.md));
- **cold signing**: an offline wallet signs what a view-only wallet prepared (`sign_transfer`,
  `submit_transfer`, `export_outputs`, `import_key_images`);
- **multisig** wallets (N of M), and **Ledger** hardware wallets
  (both until proof of stake starts, see [Limits to know](#limits-to-know));
- all the proofs named under [Private payments](#private-payments);
- **checking and savings**: beside its Rapd the command line wallet keeps a Monero savings
  account, which the same seed restores, and swaps between the two through a
  [Haveno](https://github.com/haveno-dex/haveno) network (`savings`, `to_savings`,
  `to_checking`, `swap`); see [docs/SAVINGS.md](docs/SAVINGS.md);
- control over the decoys (`print_ring`, `set_ring`) and over single outputs (`freeze`, `thaw`);
- background sync with the view key only.

A library for other programs is built from `src/wallet/api`.

## The node

`rapidlyd` offers:

- the peer-to-peer network over IPv4 and IPv6, with compact ("fluffy") blocks, rate limits,
  ban lists and limits on connections per address;
- Tor and I2P for sending transactions and for inbound peers (`--tx-proxy`,
  `--anonymous-inbound`), and a SOCKS proxy for everything else (`--proxy`);
- JSON RPC and binary RPC, with a login, TLS (`--rpc-ssl` and its options), a second
  restricted port for the public, and limits on connections and on the size of answers;
- ZeroMQ RPC and publishing of new blocks and transactions ([docs/ZMQ.md](docs/ZMQ.md));
- the validator service of proof of stake (`--pos-validator-keys`);
- **deleting what is not needed any more**: the signatures of blocks and votes two weeks after they
  have become final, and the signatures and proofs of payments after a day, but for one eighth that
  every node draws for itself (`--pos-keep-signatures` and `--keep-all-proofs` keep more; see "What
  a node keeps" in [docs/PROOF_OF_STAKE.md](docs/PROOF_OF_STAKE.md));
- **names first**: nodes tell each other the names of new payments, votes and blocks, and send
  them to those who ask;
- starting from a recent block that its owner trusts (`--trusted-block`);
- programs to run on a new block or a reorganisation (`--block-notify`, `--reorg-notify`);
- `--offline`, `--testnet`, `--stagenet`, and `--regtest` for a private test chain.

## Programs

| Program | |
|---|---|
| `rapidlyd` | the node |
| `rapidly-wallet-cli` | the command line wallet |
| `rapidly-wallet-rpc` | the wallet as a JSON RPC service |
| `rapidly-blockchain-import`, `rapidly-blockchain-export` | read and write a chain as a file (the export needs the database of a node that keeps all proofs and signatures) |
| `rapidly-blockchain-stats`, `-usage`, `-ancestry`, `-depth` | figures about a chain |
| `rapidly-blockchain-prune-known-spent-data` | removes data of outputs that are known to be spent |
| `rapidly-gen-ssl-cert` | makes a key and a certificate for RPC over TLS |
| `rapidly-gen-trusted-multisig` | makes a set of multisig wallets in one go, for tests |

## Building

Rapidly builds on Linux, macOS and Windows (MSYS2). It needs a C++17 compiler, CMake, Boost,
OpenSSL, libsodium, ZeroMQ and libunbound; [docs/build.md](docs/build.md) has the versions and
the steps for each system.

```bash
# Ubuntu or Debian
sudo apt update && sudo apt install -y build-essential cmake pkg-config \
  libboost-all-dev libssl-dev libzmq3-dev libsodium-dev libunbound-dev

git clone https://github.com/JSTho/Rapd.git
cd Rapd
make release -j$(nproc)        # the programs are in build/release/bin
```

`make release-static` builds programs that do not need the system's libraries. A `Dockerfile`
is at the top of the repository.

The wallet's swaps between Rapd and Monero ([docs/SAVINGS.md](docs/SAVINGS.md)) also need gRPC
and protobuf when the wallet is built (`libgrpc++-dev protobuf-compiler-grpc libprotobuf-dev`).
Without them the wallet builds without the swaps.

## Running

```bash
./rapidlyd                                   # a node on the main network
./rapidly-wallet-cli --generate-new-wallet my_wallet
./rapidly-wallet-rpc --wallet-file my_wallet --rpc-bind-port 18285 --prompt-for-password
```

Every program lists its options with `--help`; the wallet lists its commands with `help`.

Once a network is older than two weeks, a new node is started with `--trusted-block <id>`: the id
of a block that has become final within the last day, from somebody whom you trust. The command
`pos_info` in the console of any running node prints one. A node that was away for longer than two
weeks needs it as well. "A new node, or one that was away" in
[docs/PROOF_OF_STAKE.md](docs/PROOF_OF_STAKE.md) says why.

To try proof of stake, the end of fees and the tax on a private chain on one machine, start
the node with `--regtest --offline --regtest-pos deposit_start_height=1`. That chain uses small
numbers (4-second slots, 8 slots per epoch, 4 validators to start) and a test mother wallet whose
keys are public. Any rule can be set on the command line, for example
`--regtest-pos deposit_start_height=1,seconds_per_slot=1`. On such a test chain proof of stake
starts once four validators have made their deposits. Until then the RPC call `generateblocks`
makes the blocks (without `--offline` a node that has no peers answers it with `BUSY`). A
validator is made in the wallet with

```
validator_new_key keys.txt
stake keys.txt
validator_status keys.txt
```

and the node that is to do its duties is started with `--pos-validator-keys keys.txt`.
"For developers: test chains" in [docs/PROOF_OF_STAKE.md](docs/PROOF_OF_STAKE.md) has the rest,
also how a test chain names its start as a public network does.

## Launching a network

A network starts at a block that the program names, with validators that the program names.
For each network `src/cryptonote_config.h` holds the height of the first proof of stake block
(`POS_START_HEIGHT`), the id of the block before it (`POS_START_PARENT_ID`), the time of slot 0
(`POS_GENESIS_TIME`), the first validators (`POS_GENESIS_VALIDATORS`) and the network's seed nodes
(`SEED_NODES`), and for the main network the mother wallet's public address (`MOTHER_ADDRESS`).

For the main network:

1. Choose the last block of X-Cash's chain that Rapidly keeps, on a machine with a synchronized
   X-Cash data directory, and run `utils/launch/make-block-hash-file.sh`. It writes the hashes of
   X-Cash's blocks up to that block into the program, with the start height and the block's id.
2. Each first validator makes a key and an entry in the wallet (`validator_new_key`,
   `validator_genesis_entry`). At least 5 are needed. Each gets one stake of 10 Rapd at the
   start: these are new coins.
3. Set the time of slot 0, the seed nodes and the mother wallet's address, build, and hand out
   that version. The first validators' nodes have to run when slot 0 starts.

"How a network starts" in [docs/PROOF_OF_STAKE.md](docs/PROOF_OF_STAKE.md) has the details. The
test networks (testnet, stagenet) are new chains without a history: they start with proof of
stake at block 1 once their start is named.

## The history: X-Cash's chain

The main network's chain is X-Cash's up to the block before the start of proof of stake:

| Blocks | Made by | What a Rapidly node checks |
|---|---|---|
| 0 to 799,999 | proof of work (CryptoNight variants) | the work, as always |
| from 800,000 | X-Cash's delegates, and from 1,085,620 the leaders of its temporary consensus | the block's hash against the block hashes in the program: no X-Cash server is asked, and no signature of X-Cash's is trusted |
| from the start height | Rapidly's validators (block version 14) | the rules of proof of stake |

Balances of the history are balances of Rapidly, with the same keys and seeds. Payments of the
history paid fees; from the start of proof of stake there are none, and the network tax counts
from that start for older coins.

Rapidly carries Monero's later work where it fits: the security fixes and the improvements of
the node, the wallet and the network code up to Monero's master branch of December 2026.

## Limits to know

- No network is launched (see the note at the top).
- The first validators' stakes are coins that the start makes: whoever names the first
  validators gives each of them 10 Rapd.
- Nobody outside has reviewed the tax signature, in its CLSAG form with the coin-age claim, nor
  the validators' one-time keys with the draws of who votes and who makes a block.
- Only the signatures of the validators rest on SHA-256 alone. Payments, amounts and the network
  tax still use an elliptic curve, as Monero's do, so Rapidly as a whole is not safe against
  quantum computers.
- With more than 512 validators a final block is less well protected than on Ethereum. Whoever
  holds a third of all stake, and can also keep two halves of the network from hearing of each
  other for some minutes, can make each half call other blocks final, and loses little of that
  stake for it. "Who votes, and who makes the next block" in
  [docs/PROOF_OF_STAKE.md](docs/PROOF_OF_STAKE.md) says more.
- Once proof of stake has started, multisig wallets and hardware wallets cannot send: the tax
  signature is not part of their protocols.
- Under the tax a payment has at most 13 receivers, and must reach a block within 10 minutes.
  With cold signing: make, sign and send within those 10 minutes.
- Who is connected with many nodes can tell with some certainty which of them a payment came from
  first, unless that node sends its payments over Tor or I2P (`--tx-proxy`).
- The owner of the mother wallet sees every tax amount, and so learns of each payment roughly
  its amount times the age of its coins.
- Anyone can tell the outputs that only the mother wallet can spend (the tax outputs, and what
  is paid to its address) from others. The wallet leaves them out of the rings of other outputs,
  where they would be known not to be the one spent; the mother wallet's own rings are made of
  them as far as there are enough.
- When blocks are full, a sender with many coins can still fill them for longer than one with
  few, at the cost of the tax on them; a payment of a few coins that have just arrived waits
  until they have rested (the wallet says how long). The free part of a block can be filled by
  anyone for free, 60 kB or, after weeks of heavy use, up to 900 kB.
- Much use asks more of every node. At 900 kB in every block a node's database grows by 28 GB a
  day, of which 12 to 15 GB stay when the day is over; with `--keep-all-proofs` all 28 stay.
  Checking the payments keeps about two cores of a 2.1 GHz server processor busy, and a node
  receives and sends about 50 to 60 GB a day then. It sends 8 MB a second at most, unless
  `--limit-rate-up` allows more. More nodes do not share this work: every node checks every payment
  and stores every block.
- The votes and blocks of the validators take disk space too: 0.05 GB a day with five validators,
  0.42 GB with 512 or more. After two weeks most of it goes, and 5 to 6 GB a year stay.
- Nodes delete most old signatures and proofs, and what no node keeps is lost: at least two nodes of
  a network should keep everything (`--keep-all-proofs --pos-keep-signatures 0`). Otherwise nobody
  could check the old payments again if a fault was found in them one day.
- A new node has to trust somebody for one block (`--trusted-block`), as on Ethereum. With a wrong
  one it would follow another chain.
- A coin-age claim is public: it tells that the payment's tax is at least that amount, and so
  something of its coins' amount and age. The wallet claims what its node advises, so a node
  that is not your own can make it claim more than it needs.
- A validator's node needs a clock that is right to within 60 milliseconds, and a block has one
  second to reach the other validators.
- Addresses still start with `XCA`, as X-Cash's do, and the main network's and the test
  network's addresses look alike.
- The programs do not look for updates and have no DNS checkpoints: both used X-Cash's names.
- Staking is public: a validator's public key, its payout address and its node's network address.
  Relay nodes hide the last of the three. With the command line wallet the payout address is
  that of the validator's staking wallet, not the wallet's own. Everybody can also work out who
  makes the next blocks, up to about three minutes ahead.
- The wallet's swaps between Rapd and Monero are trades on a Haveno network, and no Haveno
  network lists Rapd yet. They were tested against Haveno on a local test network on one
  computer, not on a public one ([docs/SAVINGS.md](docs/SAVINGS.md)).
- A Rapd subaddress is written like a Monero subaddress (both start with `8`), and no program
  can tell the two apart.

## Tests

- `tests/unit_tests`: the unit tests. The proof of stake rules, the fork choice, the validator
  service and the tax are the `pos_*` and `tax*` tests, the savings account and the swaps the
  `savings*` and `swap_engine*` tests.
- `tests/functional_tests`: scripts that drive a node and wallets over RPC.
- `tests/core_tests`, `tests/performance_tests`, `tests/fuzz`: chain tests, timings and fuzz
  harnesses.

```bash
make release-test                           # build and run the tests
build/release/tests/unit_tests/unit_tests --gtest_filter='pos_*:tax*'
```

[docs/COMPILING_DEBUGGING_TESTING.md](docs/COMPILING_DEBUGGING_TESTING.md) has more.

## Documentation

- [docs/PROOF_OF_STAKE.md](docs/PROOF_OF_STAKE.md): proof of stake, how a network starts, relay
  nodes in front of a validator, what nodes send each other and what they keep, how a new node
  starts, rewards, the network tax, the RPC calls and wallet commands that belong to them
- [docs/STAKING_WALLET.md](docs/STAKING_WALLET.md): the wallet of its own that the command line
  wallet makes for every validator
- [docs/SAVINGS.md](docs/SAVINGS.md): the wallet's Monero savings account and the swaps between
  Rapd and Monero; [contrib/haveno](contrib/haveno) has what a Haveno network needs to list Rapd
- [docs/build.md](docs/build.md): building on each system
- [docs/ANONYMITY_NETWORKS.md](docs/ANONYMITY_NETWORKS.md), [docs/I2P_SAM.md](docs/I2P_SAM.md),
  [docs/proxies.md](docs/proxies.md): Tor, I2P and proxies
- [docs/ZMQ.md](docs/ZMQ.md), [docs/LEVIN_PROTOCOL.md](docs/LEVIN_PROTOCOL.md),
  [docs/PORTABLE_STORAGE.md](docs/PORTABLE_STORAGE.md), [docs/URI_SCHEME.md](docs/URI_SCHEME.md):
  interfaces and formats
- [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md): how to contribute

## Origin and licence

Rapidly is built on the work of the X-Cash Foundation, The Monero Project and the CryptoNote
developers, whose copyright notices stay in the source files. It is released under the MIT
licence: see [LICENSE](LICENSE).

Problems and questions: [GitHub issues](https://github.com/JSTho/Rapd/issues). Security and
privacy flaws are reported privately instead: see [SECURITY.md](SECURITY.md).
