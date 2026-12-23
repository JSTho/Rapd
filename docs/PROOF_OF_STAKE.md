# Validator proof of stake

Rapd can replace the delegated proof of stake that it inherited from XCash with a proof of stake
that follows Ethereum's consensus rules: validators stake coins, take turns in proposing blocks,
vote on the chain every epoch, and are penalised or slashed for breaking the rules. One thing is
not Ethereum's: the reward. A validator that does all its duties earns twice its stake per year.

This file describes what the code does. The rules were ported from the Ethereum consensus
specification v1.7.2 (the Fulu rules), with BLS signatures from the `blst` library
(`external/blst`). The code is in `src/pos` (rules, state, fork choice) and in
`src/cryptonote_core/pos_*` and `blockchain_pos.cpp` (the chain, the validator service).

## It is off until a start height is set

Every network has a height from which deposits count, `POS_DEPOSIT_START_HEIGHT` in
`src/cryptonote_config.h`. It is 0, which means "never", on mainnet, testnet and stagenet. As long
as it is 0 nothing in this file happens and the chain follows the rules it had before.

To turn proof of stake on for a network, set that network's `POS_DEPOSIT_START_HEIGHT` to a
future height, and have every node and wallet run that version before the height is reached. It
must not be below the height of the last fork in the fork table. The other rules are in
`src/pos/pos_config.cpp`.

## How the change of consensus happens

1. From `deposit_start_height` on, deposits are counted. Blocks are still made the old way.
2. The first block after which at least 64 validators have a full stake (2,000,000 coins each)
   is the last block of the old kind. Its timestamp is the start of time for proof of stake, and
   the coins in existence at it are the supply that rewards add to.
3. Every later block is a proof of stake block (block version 14). The old block producers stop.

Deposits made before that point stay locked until proof of stake starts. If it never starts,
they stay locked.

## Time

| | Mainnet |
|---|---|
| Slot (one block at most) | 300 seconds |
| Epoch | 32 slots, 2 hours 40 minutes |
| A block is final | after about two epochs, 5 hours 20 minutes, when at least two thirds of the stake vote |

A final block can never leave the chain. `get_pos_info` gives the height of the newest final
block as `finalized_height`.

A node's clock has to be right to within a second: a block is taken up to two seconds before
its slot starts by the clock of the node that receives it, so two nodes may differ by two
seconds at most.

## Becoming a validator

All of this is done with the command line wallet or the wallet RPC program, connected to a
trusted daemon.

1. Make a validator key: `validator_new_key <key_file>`. The secret key is added to the file,
   which is not encrypted. (The command line wallet splits a command at every space, so the
   file's path must not hold one.) Whoever reads it can get the validator slashed, but cannot take the
   stake: the stake is only ever paid out to the wallet that made the first deposit.
2. Stake: `stake <amount> <key_file>`. This sends a private transaction to the stake address
   with the validator's public key, the wallet's main address as the payout address, and
   a signature of the validator key. The wallet shows the fee and asks before it sends.
   - The smallest deposit is 62,500 coins. A validator becomes active once 2,000,000 coins are
     staked. More deposits add to the stake, up to 128,000,000 coins per validator. Stake counts
     in steps of 62,500 coins. A further deposit starts to count when the balance is more than
     78,125 coins (one and a quarter steps) above the stake that counts so far: a deposit of a
     single step waits until rewards have filled the difference, and nothing is paid out to the
     payout address meanwhile.
   - The payout address is fixed by the first deposit and cannot be changed.
   - Coins sent to the stake address in any other way are lost.
3. Wait. A deposit counts once its block is final; the validator then waits for its turn to
   become active (a limited amount of stake may join per epoch) and starts five epochs later.
   With no queue this takes about ten epochs. `validator_status [<key_file>]` shows where it
   stands: `deposited`, `pending`, `active`, `exiting`, `exited`, `withdrawn`, with `slashed`
   added where it applies.

Stake amounts, payout addresses and validator public keys are public.

## Running a validator

Start the daemon with `--pos-validator-keys <key_file>`. For every key in the file whose
validator is active, the node proposes the blocks of its slots and votes once per epoch.

- The node must be online and synchronized. A validator that misses votes loses about what it
  would have earned.
- **A key must never be used by two nodes at once.** Two blocks for one slot or two different
  votes for one epoch are offences that anybody can prove, and the validator is slashed for them.
- Next to the key file the node keeps `<key_file>.protection`, the record of what each key has
  signed last. It is written before every signature, and the node never signs anything that
  contradicts it. Move it together with the key file. If the record is lost, wait until two
  more epochs are final before starting the keys again.
- As a last line of defence a node does not sign a block or a vote if it has already seen a
  different one from the same validator for that slot or epoch. This does not make it safe to
  run a key twice: two nodes that sign at the same moment do not see each other.

## Rewards and payouts

- Per epoch a validator can earn `stake x 2 x (seconds per epoch) / 31,557,600`. Of 64 parts,
  14 are for a timely vote with the right source, 28 for the right target, 14 for the right
  head, and 8 go to the proposers of the blocks that carry the votes. A validator that does all
  its duties, including its proposals, earns twice its stake per year of 365.25 days.
- Rewards are added to the validator's balance. Whatever the balance holds above the stake is
  paid out to the payout address once it is at least 10,000 coins, so rewards do not compound.
  Payouts are outputs of a block's miner transaction and unlock like any miner output.
- Proof of stake blocks carry no block subsidy. The proposer of a block gets its transaction
  fees, less the penalty that a block above the median size has always paid.
- Rewards stop when the coins ever issued reach 9,000,000,000,000 (amounts are 64-bit numbers).
  Stake that triples every year gets there within a few years; what happens then is a decision
  for the project, and the limit is the `max_supply` rule.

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
- A validator whose balance falls to 1,000,000 coins is made to leave.

## Leaving

`validator_exit <key_file>` signs and hands in the validator's exit. A validator can leave once
it has been active for ten epochs. It keeps its duties until its exit epoch (five epochs later
or more, as only a limited amount of stake may leave per epoch), and its balance is paid out to
the payout address ten epochs after that.

If every validator leaves, no block can be made any more and the chain stops for good.

## Daemon RPC (JSON RPC, version 2.15)

| Method | |
|---|---|
| `get_pos_info` | whether proof of stake is on and has started, the rules, the stake address, current slot and epoch, head, justified and final checkpoints, counts of validators, the supply |
| `get_pos_validators` | validators by `pubkeys`, by `withdrawal_address`, or by `start_index` and `count`: state, stake, balance, epochs of activation, exit and payout |
| `submit_pos_exit` | hands in a signed exit (`validator_index`, `epoch`, `signature`) |

The legacy figures of `get_coinbase_tx_sum` and the "block reward" of a block header do not
describe proof of stake blocks. The coins in existence are `supply` in `get_pos_info`.

## Wallet RPC (version 1.41)

`new_validator_key`, `stake`, `validator_exit`, `get_validators`. The first three are not
available in restricted mode.

## For developers: test chains

`xcashd --regtest --regtest-pos deposit_start_height=1` turns proof of stake on with small
numbers: 4 second slots, 8 slots per epoch, 4 validators to start. Any rule can be set, for
example `--regtest-pos deposit_start_height=1,seconds_per_slot=2`. Add `--keep-fakechain` to keep
the chain over a restart. The unit tests are `pos_*` in `tests/unit_tests`.

The record `<key_file>.protection` belongs to one chain. A test chain that is made anew with the
same key file needs the record deleted first: with it the keys sign nothing until the new chain
has passed the slots and epochs that they signed on the old one.

A test chain's rules are not in its database. Once it holds proof of stake blocks, start the
daemon with the same `--regtest-pos` value again. Without the option the daemon stops with an
error and leaves the database as it is, and so does `xcash-blockchain-prune-known-spent-data`,
which has no such option. `xcash-blockchain-import` takes `--regtest-pos` like the daemon.

## What this first version does not do

- Ethereum's sync committees, execution payloads, blobs, builders, consolidations and requests
  from an execution layer are left out. There is one committee per slot.
- The validators' state is not stored: a node works it out again from the proof of stake blocks
  at every start, and keeps one copy of it in memory per block that is not final.
- A chain cannot be reorganised to before the block that proof of stake started with.
- An offence in blocks that branch off before a node's final checkpoint is not looked for,
  because such blocks are never taken.
