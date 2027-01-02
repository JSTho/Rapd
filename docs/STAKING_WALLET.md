# Staking wallets: staking without publishing your wallet's address

Under proof of stake a deposit names the address that its validator pays out to, and that
address is public from then on, together with the validator's stake, its balance and every
payout. If the deposit came straight from your wallet, the payout address would be your wallet's
own address: everyone could read from the list of validators that this address stakes, how much,
and with how many validators.

`rapidly-wallet-cli` therefore does not stake from the wallet itself. Every validator that it
stakes for gets a **staking wallet** of its own:

- A staking wallet is an ordinary Rapidly wallet. Its seed is made from your wallet's seed and
  the validator's public key, so your 25 words restore it and nobody without them can find it.
- `stake` moves the coins there with a private payment and makes the deposit from there. The
  deposit publishes the staking wallet's address, and your wallet's address is in no deposit and
  nowhere on the chain.
- Each validator has another staking wallet, so the payout addresses of two of your validators
  have nothing in common. The list of validators does not show that they belong to one person,
  or how much that person stakes in all.
- What a validator earns, and its stake when it has left, is paid to its staking wallet.
  `from_staking` moves it to your wallet.

```
[wallet XCA1nu]: stake 10 keys5.txt
This validator's staking wallet is new: XCA1uFJb6S4cZWWRWwdvirL5DvrQTPeCdiSSTNh5ic9mTMfBX2...
Staking 10.000000 for the validator adb7e51074d38a19ad551f5304c2417f909380178262035d11ad7e...
It is staked from the validator's staking wallet XCA1uFJb6S4c.... That address becomes public
as the validator's payout address; this wallet's address does not.
First a payment moves 10.002905 from this wallet to the staking wallet, so that it holds the
stake and 0.002905 for what the deposit costs. What is left of that stays in the staking wallet.
The network tax of the payment is 0.049200
The deposit is made as soon as the payment's block is final, about five minutes after it is sent.
The validator's stake with this deposit: 10.000000
Is this okay? [y/N]: y
Payment to the staking wallet submitted, transaction <87ffa3f0...>
Waiting for the payment to be in a final block and free to spend in the staking wallet. ...
The payment has arrived. Making the deposit; its network tax is 0.000000
Transaction successfully submitted, transaction <593677c7...>

[wallet XCA1nu]: staking
Validator 8a460f61c0d73ad682684d90507fec56400b9342eaed056d7906cf1ec066667456117c22f00b168b...
  active, validator 0, staked 10.000000, balance 10.000000, counted stake 10.000000
  staking wallet XCA1kSjsok2HR8dvqC2GVgdgfBqyfj2Xe5ZcBNhec6G9Nt7c5xvFxDvWN56Kvho8vJYacWfP...
  it holds 2.401905, of which 2.401875 are free to spend
Validator adb7e51074d38a19ad551f5304c2417f909380178262035d11ad7e91fd13b3aab8bb7ad7f3eaa558...
  deposited
  deposits that wait to be taken in: 10.000000
  staking wallet XCA1uFJb6S4cZWWRWwdvirL5DvrQTPeCdiSSTNh5ic9mTMfBX2DcXTR2RVN3SJmGsVis12bu...
  it holds 0.002905, of which 0.002905 are free to spend

[wallet XCA1nu]: from_staking 8a460f61
Validator 8a460f61c0d7...: 2.401873 come to this wallet, and the network tax is 0.000002
Is this okay? [y/N]: y
Transaction successfully submitted, transaction <78901b97...>
```

The lines are from a test chain, shortened where the dots are. Its first validator was staked
before proof of stake had started, when a deposit still paid a fee; the 2.4 Rapd in its staking
wallet are what was left of the allowance for that fee.

## What it hides, and what it does not

Hidden:

- **Your wallet's address.** It is in no deposit. The payment into a staking wallet is a private
  payment like any other: it shows neither sender nor receiver nor amount.
- **That your validators belong together.** Their payout addresses are unrelated.

Still public, as for every validator:

- each validator's public key, stake, balance, payouts and payout address (the address of its
  staking wallet), and the time of every deposit.

What an observer can still guess:

- **Which payment paid for a deposit.** `stake` makes the deposit as soon as the payment's block
  is final, so the deposit spends a coin that is a few minutes old, and of the possible coins in its
  ring the newest is the likely one. That leads to the payment, not to you: the payment's own
  sources are hidden among decoys like those of any payment. To put time between the two, make
  the staking wallet first with `staking new`, pay into it, and stake on another day.
- **Validators that are staked one after the other**, minutes apart, may be guessed to belong
  together, and so may staking wallets that are emptied at the same moment. Staking and
  `from_staking` at different times shows less; `from_staking all` says so when it asks.
- **Coins that come back.** Payouts are outputs of blocks, and everyone knows which validator
  each of them belongs to. A transaction that spends several payouts of one validator is most
  likely that validator's. It does not show where the coins go.
- **The node that your wallet talks to.** The wallet asks its node about all of its validators
  in one question, and sends its payments and deposits through it. Someone else's node can
  therefore tell that your validators belong together. Use your own node for staking.
- **The node that does a validator's duties.** What the network sees of it is another matter
  than what the chain shows, and no wallet can change it.

Staking wallets do not hide amounts: every validator's stake stays public.

## Commands

| Command | What it does |
|---|---|
| `stake [index=<N1>[,<N2>,...]] [<priority>] [<amount>] <key_file> [<validator_public_key>]` | Stakes for the validator through its staking wallet: pays the stake and an allowance for the deposit's cost into the staking wallet, waits until the payment's block is final and the coins are free to spend, and makes the deposit from there. It asks once, before anything is sent. If the staking wallet holds enough already, no payment is made. Every validator stakes exactly 10 Rapd, so `<amount>` can be left out. |
| `staking` | The staking wallets with their validators' state, what each holds, and what is on its way to it. It reads the chain for each of them. |
| `staking new <key_file> [<validator_public_key>]` | Makes a validator's staking wallet without staking and shows its address, so that you can pay into it ahead of time. |
| `staking restore [<key_file>] [<height>]` | Finds the staking wallets again for a wallet that was restored from its seed. They read the chain from where the wallet itself reads, or from the height that you give. With a height, a staking wallet that reads from a later block also reads the chain again from there. |
| `staking seed <validator_public_key>` | The 25 words of one staking wallet, which open it in any Rapidly wallet. |
| `from_staking [<priority>] (<validator_public_key>\|all)` | Moves what a staking wallet holds and can spend to the account that is in use. |
| `validator_status` | Without a key file it shows the validators of the staking wallets, and those that pay out to the wallet's own address. |

Where a command names a staking wallet by its validator's public key, six or more of the key's
digits from the 17th on are enough. The first 16 are the same for all validators, so the wallet's
messages leave them out: `...5578fe1a0fc4...` is the validator whose key starts with
`0000000c000000075578fe1a0fc4`.

`stake` checks what would stop the deposit before any coin moves: the amount (every validator
stakes exactly 10 Rapd), the start of proof of stake on a network that names its first block,
the validator's state, and the address that the validator pays out to already.

While `stake` waits for the payment, Ctrl-C ends the waiting and nothing else. The coins are
then in the staking wallet or on their way there, and `stake` with the same words makes the
deposit: it counts a payment that is still on its way and does not pay a second time.

While a staking wallet reads the chain, Ctrl-C ends the reading and not the wallet. What was
read is kept, and the next command reads on from there. A reading that takes long tells every
few seconds which block it is at.

## The allowance

A deposit costs something on top of the stake, and how much is only known when it is made:
the network tax counts the seconds that the coins rested in the staking wallet, and before proof
of stake starts a fee counts the transaction's bytes. So `stake` pays a little more than the
stake into the staking wallet:

- once proof of stake has started, the tax of one day on the stake (0.002905 Rapd for a stake of
  10 Rapd);
- before that, the fee of a transaction of the deposit's kind.

What the deposit does not use stays in the staking wallet and comes back with `from_staking`. If
the allowance was too small, `stake` asks to pay the rest.

## Files, backup and restore

A staking wallet is two files beside your wallet's files, `<wallet file>.staking.<16 characters>`
and the same with `.keys`. The characters do not show which validator the wallet belongs to. The
files are locked with a password that is made from your wallet's spend key, so they open with
your wallet and not without it; nobody has to type that password.

There is nothing new to back up. Your wallet's 25 words and the validator's public key give a
staking wallet back, and the validator's public key is in the list of validators. After a
restore from the seed:

```
staking restore              (looks at every validator of the chain)
staking restore keys.txt     (looks at the validators of a key file)
staking
```

Without a key file a staking wallet is found by its validator's deposit. The form with the key
file also makes the staking wallets of that file's validators that have no deposit yet: coins
that you paid into such a wallet ahead of time are found only this way.

A staking wallet that is made anew reads the chain from the block where your wallet starts to
read it (its restore height). If a staking wallet does not show coins that it should hold, it
reads the chain from too late a block: `staking restore <key_file> <height>` makes it read
again from the block that you name.

The files carry the name of your wallet's file. If you move or rename the wallet file, move the
staking wallets' files along. `staking` also finds staking wallets by their files when the
wallet's own file was deleted and made anew.

The staking wallets keep the record of the rings that they used in a directory of their own: the
wallet's ring database directory (`--shared-ringdb-dir`) with `-staking` added to its name.

## Limits

- **Wallets whose spend key the program does not hold alone** (watch-only, multisig, a hardware
  device) have no staking wallets. Where such a wallet can stake at all, `stake` says that the
  deposit comes from the wallet itself and publishes its address.
- **The wallet RPC program** (`rapidly-wallet-rpc`) stakes from the wallet that it has open, as
  before, and publishes that wallet's address. Give it a wallet of its own for staking.
- **A validator that was staked from the wallet itself** keeps paying out to the wallet's
  address: the first deposit fixes the payout address for good. `stake` says so and makes more
  deposits for it from the wallet. To move such a stake, let the validator leave
  (`validator_exit`) and stake for a new validator key.
- **`--do-not-relay`:** `stake` cannot send the payment and make the deposit in a row. It says
  how much to pay to which staking wallet; once that has arrived, `stake` saves the deposit to
  the file `raw_rapd_tx`.
- A staking wallet is opened only while a command uses it. It does not read the chain in the
  background, so `staking` and `from_staking` read the chain for it first, and that takes longer
  the longer ago the last time was. Every staking wallet reads the chain for itself: with ten
  validators there is ten times as much to read.

## How the keys are made

```
seed = Keccak-256( "Rapidly wallet: staking wallet" || 00 || network || validator's public key || wallet's spend key )
```

`network` is one byte: 0 for the main network and for test chains, 1 for testnet, 2 for
stagenet. The validator's public key is its 48 bytes, the spend key the wallet's secret spend
key. From the seed the keys follow as in every wallet that is restored from 25 words: the spend
key is the seed reduced, the view key the hash of the spend key. The hash is one-way, so a
staking wallet's keys and words show nothing of the main wallet's.

The code is in `src/savings/staking_keys.cpp` (the keys) and
`src/simplewallet/staking_commands.inl` (the commands); the tests are in
`tests/unit_tests/staking_wallet.cpp`.
