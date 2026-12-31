# Rapidly

Rapidly is a private digital currency. Its coin is **Rapd**. This repository holds the node
(`rapidlyd`), the wallets (`rapidly-wallet-cli`, `rapidly-wallet-rpc`) and the tools around them.

Rapidly is a fork of [X-Cash](https://github.com/Xcash-Tech/xcash-tech-core), which is a fork of
[Monero](https://github.com/monero-project/monero). It keeps Monero's private payments and adds
its own consensus and its own economics:

- **Proof of stake after Ethereum's design**, with a block every second and blocks that become
  final in about a minute.
- **A fixed reward for staking**: a validator that does its duties earns twice its stake per year.
- **No transaction fees.** Instead all coins pay a **network tax** of 10.6 % a year, counted every
  second, to one wallet, the mother wallet. Coins at stake pay it as coins in wallets do.

> **State of this code.** Proof of stake, the end of fees and the network tax are in the code and
> switched off: no network has a start height yet (`POS_DEPOSIT_START_HEIGHT` is 0 in
> `src/cryptonote_config.h`), and the mother wallet's address (`MOTHER_ADDRESS`) is empty, without
> which proof of stake cannot start on the main network. Until it starts, a chain follows the
> rules that it inherited from X-Cash (see [Before proof of stake](#before-proof-of-stake)).
> The signature that enforces the network tax is new cryptography. It should be checked by
> outside cryptographers before it holds real money.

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
- [Before proof of stake](#before-proof-of-stake)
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
  among 20 others.
- **One-time addresses**: an address never appears on the chain, so nobody but the sender and
  the receiver can tell who was paid.
- **Hidden amounts**: RingCT with Bulletproofs range proofs.
- **Subaddresses and accounts**, integrated addresses and payment ids.
- **View keys**: a view-only wallet sees what comes in and cannot spend.
- **Proofs**: of a payment (`get_tx_key`, `get_tx_proof`), of having spent (`get_spend_proof`),
  of a balance (`get_reserve_proof`), and signed messages (`sign`, `verify`).
- **Public transactions**, X-Cash's addition: `transfer public ...` makes one payment readable
  by everybody, amount and addresses, for when a payment has to be shown. Payments are private
  unless that is asked for.
- **Dandelion++** relay and **Tor and I2P** support hide which node a transaction came from
  ([docs/ANONYMITY_NETWORKS.md](docs/ANONYMITY_NETWORKS.md)).

## Proof of stake

Rapidly's consensus follows the rules of Ethereum's consensus layer (the specification
v1.7.2, the Fulu rules), with BLS signatures. Validators stake coins, take turns in proposing
blocks, vote on the chain every epoch, and are penalised or slashed for breaking the rules.
[docs/PROOF_OF_STAKE.md](docs/PROOF_OF_STAKE.md) describes all of it; the code is in `src/pos`.

| | |
|---|---|
| Block time | 1 second (one slot); 32 slots are an epoch |
| Finality | a block is final when two epochs in a row have been voted for by two thirds of the stake: about a minute |
| Full stake | 10 Rapd: a validator becomes active once its deposits add up to it |
| Smallest deposit | 1 Rapd |
| Largest stake | 100 Rapd per validator; one wallet can run any number of validators |
| Forced exit | a validator whose balance falls to 5 Rapd is made to leave and is paid out |
| Start | proof of stake starts with the block after which 5 validators hold a full stake |
| Joining and leaving | one full stake per epoch, up to two as all stake together grows |
| Leaving | possible after 27 hours of duty; the stake is paid out 27 hours after the last duty |
| Reward | twice the stake per year for a validator that does all its duties, counted to a fraction of the smallest unit so that small stakes earn exactly as much |
| Payouts | what a balance holds above the stake is paid to the wallet that made the first deposit, from 0.05 Rapd on |
| Missed votes | cost what the vote would have earned |
| No finality | if no block becomes final for more than four epochs, validators that do not vote lose stake faster and faster until the others hold two thirds again |
| Slashing | for two blocks in one slot, two votes in one epoch or a vote that surrounds another: 1/4096 of the stake at once, forced exit, and later three times the share of all stake that was slashed around the same time; the proposer who brings the proof earns 1/4096 |

What is different from Ethereum on purpose:

- the reward (a fixed two times the stake per year instead of a reward that falls as stake grows);
- one-second slots, with Ethereum's waiting times kept in hours and days;
- the amounts above (Ethereum: 32 ETH for a full stake);
- one committee per slot, no sync committees, no execution layer;
- the network tax on the coins at stake (next section);
- a validator takes its turn to become active when its deposits add up to a full stake, and a
  stake counts in full again as soon as its balance covers it;
- the head of the chain after a slashing that takes a justification back: Ethereum's rule can
  then leave no block to build on, and a chain of few validators stops and does not start again
  by itself. Rapidly goes on with the chain whose state has the newest justified checkpoint.

Staking is done from the wallet: `validator_new_key`, `stake`, `validator_status` and
`validator_exit` on the command line, and the same as calls of the wallet RPC. The command line
wallet stakes every validator from a staking wallet of its own, which it makes from its seed, so
that a deposit does not publish the wallet's address
([docs/STAKING_WALLET.md](docs/STAKING_WALLET.md)). A node does a
validator's duties when it is started with
`--pos-validator-keys <key_file>`. A record beside the key file keeps the keys from signing
anything that could get them slashed, also after a restart.

## No fees: the network tax

From the start of proof of stake a transaction pays no fee. Instead:

| | |
|---|---|
| Rate | 0.0000003359 % per second, compounded every second. That is 10.6 % a year before compounding and takes 10.06 % of a balance in a year |
| Coins in wallets | every output pays when it is spent, for the time since the block that made it; the wallet shows the balance after the tax so far |
| Coins at stake | every validator's balance pays at the end of every epoch (32 seconds); a deposit pays for the time that it waits to be taken in |
| Older coins | outputs made before proof of stake count from its start |
| Where it goes | to the mother wallet: as the last output of every transaction, and for the stakes as an output of a block once 0.05 Rapd have gathered |
| The mother wallet | the tax that it receives, and its change, pay no tax when they are spent; its address is part of the program |
| Time to send | a transaction must be in a block within 10 minutes of being made |

A validator that does all its duties is still paid out about 1.9 times its stake per year: the
reward of an epoch on 10 Rapd is 20.28 of the smallest unit, the tax on them 1.07.

The network enforces the tax with a ring signature of its own kind (`RCTTypeTax`): it proves that
a transaction's outputs are worth exactly what its inputs are worth after the tax for their age,
without telling which ring member is spent. The mother wallet's outputs are recognised from
their form alone, without a list.

## Wallets

`rapidly-wallet-cli` (interactive) and `rapidly-wallet-rpc` (JSON RPC for services) offer:

- wallets from a 25-word seed (12 languages), from keys, or view-only; password-protected files;
- accounts and subaddresses, an address book, notes and descriptions;
- sending to one or many receivers, sweeping, locked transfers, payment URIs (`rapd:`) and QR
  codes;
- **staking**: validator keys, deposits, exits and the state of the wallet's validators; every
  validator is staked from a staking wallet of its own, so that the wallet's address is in no
  deposit (`staking`, `from_staking`; see [docs/STAKING_WALLET.md](docs/STAKING_WALLET.md));
- **cold signing**: an offline wallet signs what a view-only wallet prepared (`sign_transfer`,
  `submit_transfer`, `export_outputs`, `import_key_images`);
- **multisig** wallets (N of M) with the message system `mms`, and **Ledger** hardware wallets
  (both until proof of stake starts, see [Limits to know](#limits-to-know));
- all the proofs named under [Private payments](#private-payments);
- **checking and savings**: beside its Rapd the command line wallet keeps a Monero savings
  account, which the same seed restores, and swaps between the two through a
  [Haveno](https://github.com/haveno-dex/haveno) network (`savings`, `to_savings`,
  `to_checking`, `swap`); see [docs/SAVINGS.md](docs/SAVINGS.md);
- control over the decoys (`print_ring`, `set_ring`) and over single outputs (`freeze`, `thaw`);
- background sync with the view key only;
- the commands of X-Cash's delegated proof of stake (`vote`, `delegate_register` and others),
  for chains that are still under those rules.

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
- programs to run on a new block or a reorganisation (`--block-notify`, `--reorg-notify`);
- `--offline`, `--testnet`, `--stagenet`, and `--regtest` for a private test chain.

## Programs

| Program | |
|---|---|
| `rapidlyd` | the node |
| `rapidly-wallet-cli` | the command line wallet |
| `rapidly-wallet-rpc` | the wallet as a JSON RPC service |
| `rapidly-blockchain-import`, `rapidly-blockchain-export` | read and write a chain as a file |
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

To try proof of stake, the end of fees and the tax on a private chain on one machine, start
the node with `--regtest --regtest-pos deposit_start_height=1`. That chain uses small numbers
(4-second slots, 8 slots per epoch, 4 validators to start) and a test mother wallet whose keys
are public. Any rule can be set on the command line, for example
`--regtest-pos deposit_start_height=1,seconds_per_slot=1`. Proof of stake starts on it once four
validators hold a full stake. A validator is made in the wallet with

```
validator_new_key keys.txt
stake 10 keys.txt
validator_status keys.txt
```

and the node that is to do its duties is started with `--pos-validator-keys keys.txt`.
"For developers: test chains" in [docs/PROOF_OF_STAKE.md](docs/PROOF_OF_STAKE.md) has the rest.

To turn proof of stake on for a real network, set that network's `POS_DEPOSIT_START_HEIGHT` to
a future height and, for the main network, `MOTHER_ADDRESS` to the mother wallet's public
address, and have every node and wallet run that version before the height is reached.

## Before proof of stake

Until proof of stake starts on a network, its chain follows the rules that X-Cash's chain has
had, unchanged:

| Blocks | Rules |
|---|---|
| 0 to 799,999 | proof of work (CryptoNight variants), blocks every 1 and later 2 minutes |
| from 800,000 | X-Cash's delegated proof of stake (DPOPS): delegates take turns, blocks every 5 minutes |
| from 1,085,620 | X-Cash's temporary consensus of the migration: blocks signed by one of the leaders named in the program |
| from the start of proof of stake | Rapidly's proof of stake (block version 14) |

Under the old rules transactions pay fees as before, and there is no network tax.
[docs/start.md](docs/start.md) and [docs/deployment.md](docs/deployment.md) describe the
migration network and how its leader and follower nodes are set up, with the Docker files in
`scripts/`.

Rapidly carries Monero's later work where it does not change those rules: the security fixes
and the improvements of the node, the wallet and the network code up to Monero's master branch
of December 2026.

## Limits to know

- Proof of stake is off, and the main network cannot start it without the mother wallet's
  address (see the note at the top).
- The tax signature has had no outside review.
- Once proof of stake has started, multisig wallets and hardware wallets cannot send: the tax
  signature is not part of their protocols.
- Under the tax a payment has at most 13 receivers, and must reach a block within 10 minutes.
  With cold signing: make, sign and send within those 10 minutes.
- The owner of the mother wallet sees every tax amount, and so learns of each payment roughly
  its amount times the age of its coins.
- Without fees nothing makes a sender pay for room in blocks: one sender can fill every block
  (300 kB a second) for free.
- A validator's node needs a clock that is right to within 20 milliseconds, and a block has a
  third of a second to reach the other validators.
- Some names in the program are still X-Cash's: the address prefix `XCA`, the seed nodes and the
  DNS names for checkpoints and updates, and the address that `donate` pays.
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

- [docs/PROOF_OF_STAKE.md](docs/PROOF_OF_STAKE.md): proof of stake, rewards, the network tax,
  the RPC calls and wallet commands that belong to them
- [docs/SAVINGS.md](docs/SAVINGS.md): the wallet's Monero savings account and the swaps between
  Rapd and Monero; [contrib/haveno](contrib/haveno) has what a Haveno network needs to list Rapd
- [docs/build.md](docs/build.md): building on each system
- [docs/start.md](docs/start.md), [docs/deployment.md](docs/deployment.md): the migration network
  of the rules before proof of stake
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

Problems and questions: [GitHub issues](https://github.com/JSTho/Rapd/issues).
