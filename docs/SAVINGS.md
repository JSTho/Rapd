# Checking and savings: Rapd and Monero in one wallet

`rapidly-wallet-cli` can keep two accounts:

- **Checking** is the wallet as it always was: its Rapd.
- **Savings** is a Monero wallet that belongs to the Rapidly wallet. Its keys are made from the
  Rapidly wallet's keys, so the one seed restores both.

Value moves between the two by a **swap**: a trade of Rapd for Monero on a
[Haveno](https://github.com/haveno-dex/haveno) network. Haveno is the exchange without an operator
that came out of Bisq, with Monero as its base currency. The wallet does by itself what a trader
does there by hand: it takes or makes the offer, pays the Rapd or watches for it, confirms, and
moves the Monero to savings.

```
[wallet XCA1Yc]: savings
Checking (Rapd): 40027180710.592232, unlocked balance: 40027180710.592232
Savings (Monero): 141.566325485310 XMR, unlocked balance: 141.566325485310 XMR
The savings account's Monero address: 46eJhHCof13im5R5uBw61BfzLnHDURWPT6xQJdi...

[wallet XCA1Yc]: to_savings 1
From checking to savings: 25000.000000 Rapd for 1.000000000000 XMR, at 25000.00000000 Rapd per XMR.
While the trade runs, 0.165000000000 XMR of your savings wait in the swap wallet as a deposit. ...
Is this okay? [y/N]: y
Swap 2: the offer is taken: the trade has started
Swap 2: 25000 Rapd paid to the seller (transaction 184eb621...)
Swap 2: the Monero of the trade was paid out
Swap 2: the swap is done, and moved to savings
```

> **State of this code.** The savings account was run against Monero's own programs (v0.18.5.4)
> on a test chain. The swaps were run against Haveno itself (version 1.15.0, built with the Rapd
> file of [contrib/haveno](../contrib/haveno)) on a local test network: two traders, a seed node
> and an arbitrator on one computer. They were not run on a public network, because **no Haveno
> network lists Rapd today**: until one does, `to_savings` and `to_checking` find no offers. See
> [A Haveno network that trades Rapd](#a-haveno-network-that-trades-rapd) and
> [Limits to know](#limits-to-know).

## Contents

- [What is needed](#what-is-needed)
- [The savings account](#the-savings-account)
- [Swaps](#swaps)
- [Setting up Haveno](#setting-up-haveno)
- [Options](#options)
- [Limits to know](#limits-to-know)
- [How it is built](#how-it-is-built)

## What is needed

| For | You need |
|---|---|
| the savings account | Monero's command line tools on the same computer (the program `monero-wallet-rpc`), and a Monero node, your own or somebody else's |
| swaps | also a Haveno daemon on the same computer, on a Haveno network that trades Rapd, a wallet program built with gRPC (see [How it is built](#how-it-is-built)), and your own Rapd node: one on the same computer, or one that the wallet is told to trust with `--trusted-daemon` (or `set_daemon <host>:<port> trusted`) |

The wallet starts and stops `monero-wallet-rpc` by itself. It looks for the program beside
`rapidly-wallet-cli`, then on the `PATH`; `--monero-wallet-rpc <path>` names it otherwise. Monero's
tools are at [getmonero.org/downloads](https://www.getmonero.org/downloads/): check the download's
signature as that page describes, because this program holds the keys of your savings.

The Monero node is `127.0.0.1:18081` unless `--monero-daemon-address <host>:<port>` names another.
A node that is not yours learns your address of the internet and which blocks you ask for, as with
any Monero wallet. The wallet treats the node as not trusted.

## The savings account

| Command | |
|---|---|
| `savings` | both balances, the savings address, how far the Monero chain is read |
| `savings enable [<height>\|<YYYY-MM-DD>]` | makes the account, once |
| `savings address [new [<label>]]` | the address to pay Monero to, or a new one |
| `savings history` | what came in and went out |
| `savings send <Monero address> (<amount>\|all)` | pays Monero out of savings, after showing the fee |
| `savings refresh` | reads the Monero chain now |
| `savings seed` | the 25 words of the savings account, for Monero's own wallets |
| `savings restore <height>\|<YYYY-MM-DD>` | reads the Monero chain again from an earlier time |

`balance` shows the savings balance below the Rapd balance. A wallet that has a savings account
opens it with the wallet, which takes a few seconds, and closes it with the wallet.

Savings receive Monero like any Monero wallet: give out `savings address`. A payment can be spent
after 10 Monero blocks, about 20 minutes.

### Keys, seed and files

The savings account's keys are made from the Rapidly wallet's spend key and from nothing else:

```
seed       = Keccak-256("Rapidly wallet: Monero wallet" || 0x00 || kind || network || spend key)
spend key  = seed reduced to a scalar
view key   = Keccak-256(spend key) reduced to a scalar        (as every Monero wallet does)
```

`kind` is one byte, 0 for savings and 1 for the swap wallet (see below). `network` is one byte, 0
for Monero's main network, 1 for its testnet, 2 for its stagenet. A Rapidly main network wallet has
its savings on Monero's main network, a testnet wallet on Monero's testnet, a stagenet wallet on
Monero's stagenet.

So:

- **The 25 words of the Rapidly wallet restore the savings account too.** Restore the wallet, then
  `savings enable <date>` with a date before the first payment to savings (or `savings restore
  <date>` if the account was enabled without one). Without a date the account is read from today
  on, and older payments do not show.
- `savings restore` makes the Monero wallet anew from its keys and reads the chain again. The
  files as they were stay beside the wallet as `<wallet>.savings.old-<time>`: they hold the labels
  of addresses and the keys of payments that were sent, which the chain does not give back. A
  height is a height of the Monero chain, not of the Rapd chain; a date works on Monero's main
  network only.
- `savings seed` shows 25 words of the savings account alone. They open it in any Monero wallet,
  without this program. Whoever has them has the savings, and only the savings.
- Whoever has the Rapidly wallet's seed or spend key has both accounts.
- A view-only wallet, a multisig wallet and a wallet on a hardware device have no spend key in the
  program, and so no savings account.

The files are beside the wallet's own:

| File | |
|---|---|
| `<wallet>.savings`, `<wallet>.savings.keys` | the Monero wallet, encrypted with a password that is made from the Rapidly wallet's spend key |
| `<wallet>.savings.log` | the log of `monero-wallet-rpc`; it names the savings address |
| `<wallet>.swaps` | the wallet's swaps, encrypted as the wallet's own data is |

Only you can read these files: `monero-wallet-rpc` runs with a umask that makes every file it
writes so, and files that an older version left readable by others are made so at the start.

`monero-wallet-rpc` listens on this computer only, on a port that is free, with a login that the
wallet makes anew at each start and hands over in a file that only you can read and that is
deleted once the program runs. The wallet speaks to it over TLS, with a key and a certificate that
it also makes anew at each start and hands over the same way, and only if the program shows that
certificate. So another user of the computer who takes the port first learns nothing: not the
keys that make the account, not the password of its file, not the login. `--monero-wallet-rpc-config <file>`
gives it more options, one `name=value` a line, such as `proxy=127.0.0.1:9050` for Tor or
`daemon-login=user:password`; the `rpc-` options are the wallet's and cannot be given there.

### Addresses that look alike

A Rapd subaddress and a Monero subaddress are written the same way: both start with `8`. (On the
stagenets all addresses of the two coins are written the same way.) Neither program can tell them
apart, and a payment to the wrong coin's address lands on keys that no wallet of that coin looks
at. The wallet refuses the two slips that it can see: Rapd to an address of its own savings
account, and Monero from savings to an address of its own checking account. It cannot see the
slip when the address is somebody else's. To move value between your own accounts, use
`to_savings` and `to_checking`, never `transfer` or `savings send`.

## Swaps

| Command | |
|---|---|
| `to_savings <XMR amount> [<offer id> [<passphrase>]]` | swaps Rapd for that much Monero |
| `to_checking <XMR amount> [<offer id> [<passphrase>]]` | swaps that much Monero for Rapd |
| `swap` or `swap list [all]` | the swaps that run, or all |
| `swap offers [to_savings\|to_checking]` | the offers on the Haveno network that the two commands can take |
| `swap offer (to_savings\|to_checking) <XMR amount> <Rapd per XMR> [min=<XMR amount>] [deposit=<percent>] [nodeposit] [private]` | makes an offer of your own |
| `swap resume [<number>]` | goes on with the swaps and follows them |
| `swap step` | goes on as far as the swaps can go now, and returns |
| `swap cancel <number>` | gives up a swap that has not traded yet |
| `swap abandon <number>` | ends the wallet's work on a swap whose trade has started |
| `swap repay <number>` | lets a swap pay again whose payment never reached the network |
| `swap dispute <number>` | hands a trade to the arbitrator of the Haveno network |
| `swap sweep` | moves what is free in the swap wallet to savings |
| `swap wallet` | the swap wallet's address and balances |

Amounts are always in Monero, prices in Rapd for one Monero.

### What a swap is

A swap is a Haveno trade. There is no swap of the two coins in one step ("atomic swap"): neither
chain has the scripts that such a swap needs. Haveno does it with a deposit instead:

1. The seller of the Monero locks it in a wallet that needs two of three signatures: the
   buyer's, the seller's, and an arbitrator's. Both sides also lock a **security deposit** there
   (15 % of the amount unless the offer says otherwise, 0.1 XMR at least).
2. The buyer pays the Rapd to the seller's Rapd address, in an ordinary Rapd payment.
3. The seller sees the Rapd and signs. The Monero goes to the buyer and the deposits go back.
4. If one side does not do its part, the other opens a dispute and the arbitrator signs with
   the side that is in the right. The deposit is what a cheat loses.

Whom you trust: for a swap that goes well, nobody but your own Rapd node. For one that does not,
the arbitrator of the Haveno network, who decides who gets the Monero that is locked.

The wallet learns from its Rapd node whether a payment was made and whether Rapd came in. A node
that is not yours could show the wallet a payment that never happened, and the seller's wallet
would release its Monero for nothing, or hide a payment that did happen, and the buyer's wallet
would pay twice. So the wallet swaps only with a node that it trusts: one on the same computer, or
one named with `--trusted-daemon` or `set_daemon <host>:<port> trusted`. With another node, `to_savings`,
`to_checking` and `swap offer` refuse to start, and a swap that runs waits, before it pays and
before it releases Monero, until the wallet has such a node again.

`to_savings` is the buyer's side, `to_checking` the seller's. The wallet does each step when it
is due:

| | `to_savings` (buys Monero) | `to_checking` (sells Monero) |
|---|---|---|
| before the trade | moves the deposit from savings to the swap wallet | moves the amount and the deposit from savings to the swap wallet |
| the deposits are locked | pays the Rapd to the seller's address of the trade, then tells Haveno | watches a Rapd address of its own that it made for this swap |
| the Rapd is on the chain | waits for the seller | when the Rapd is settled, tells Haveno that it came |
| the trade pays out | moves the Monero and the deposit from the swap wallet to savings | moves the deposit from the swap wallet to savings |

The wallet pays, and confirms a payment, only for a trade that is the one it started: the offer
it took or made, the amount, a price within 1 % of the one it showed you (exactly the price of
your own offer), and its own payment address in the trade's contract. Anything else stops the
swap with the state "needs you".

The seller's wallet counts Rapd as received when its own node shows that it cannot be taken back:
under proof of stake when its block is final, before proof of stake when it is 10 blocks deep
(`--swap-confirmations`).

### The swap wallet

Haveno has a Monero wallet of its own, from which it funds trades and to which it pays out. The
Rapidly wallet calls it the **swap wallet**. It is a third wallet, beside checking and savings:
deposits go from savings to the swap wallet before a trade, and what a trade pays out goes from
the swap wallet to savings after it. Each move is a Monero payment with Monero's fee, and what
arrives is free after 10 blocks.

`swap wallet` shows it. When a swap ends, the wallet moves all that is free in the swap wallet to
savings. What stays: the Monero that another offer or trade of yours holds, the deposit of a swap
that has not begun, and outputs that are worth less than the fee to move them (about 0.002 XMR
stayed in the tests, where fees are high). `--swap-keep-xmr <amount>` keeps that much in it after
a swap as well, so that the next swap does not wait 20 minutes for its deposit.

If the Haveno daemon has no account when the wallet first connects, the wallet makes one whose
swap wallet comes from the Rapidly wallet's keys too (`kind` 1 above), and the Rapidly wallet's
seed restores it. A daemon that has an account already keeps it, with a seed of its own that only
Haveno knows: the wallet says so when it connects. Start the daemon with `--passwordRequired=true`
to have the wallet make the account (see [The daemon](#the-daemon)).

A swap wallet that the wallet makes reads the Monero chain from the block that the savings
account reads it from: the height or date of `savings enable` or `savings restore`, or the day
the savings account was made. So a wallet that was restored from its seed, or whose Haveno data
folder was lost, finds the Monero that was left in the swap wallet, as long as the savings account
is read from early enough. What was locked in a trade at that moment is not in the swap wallet but
in the trade's own wallet, which only Haveno's data folder has: keep that folder until its trades
have ended.

### What a swap costs and how long it takes

- **Haveno's fee**, in Monero: 0.5 % of the amount for the side that takes an offer, 0.15 % for
  the side that made it. (An offer with `nodeposit` costs its maker 0.65 % and its taker nothing.)
  These are the figures of Haveno's code today; a network can set others.
- **Monero's fees** for the moves between savings and the swap wallet and for the trade's own
  transactions. Haveno takes the fee of the payout from both sides in halves, out of what each
  gets back. The taker of a `nodeposit` offer has no deposit to take it from and so gets a little
  less Monero than the amount (0.001 XMR less in the tests).
- **The Rapd payment**, which costs what any Rapd payment costs.
- **A buyer of Monero needs Monero first**: the deposit. Somebody with no Monero at all can only
  take an offer that was made with `nodeposit`.
- **Time.** Every Monero step waits 10 blocks, about 20 minutes: the deposit reaching the swap
  wallet, the trade's deposits, the payout. A swap that goes well takes about an hour. The trade
  has 24 hours before either side can call the arbitrator.

The wallet has to be open and following the swap (`swap resume`), and the Haveno daemon has to
run, for a swap to go on. Nothing happens while they are closed.

An offer reaches the other traders a few seconds after it is made, and leaves their lists a few
seconds after it is taken or taken back: `swap offers` can be that much behind.

### Offers of your own

`to_savings` and `to_checking` take the best offer that fits the amount. If there is none, make
one: `swap offer to_savings 2 30000` offers to buy 2 Monero at 30,000 Rapd each, and waits until
somebody takes it.

- `min=<amount>` lets a taker trade a part of it. An offer is taken once: the rest is not offered
  again, and its deposit goes back to savings.
- `deposit=<percent>` sets the security deposit of both sides, 15 to 50.
- `nodeposit` (only for `to_checking`) lets the buyer trade without a deposit and pays the fee
  for both. Haveno lists such an offer only privately: the wallet shows a passphrase, and the
  buyer runs `to_savings <amount> <offer id> <the passphrase>`.
- `private` makes any offer private in the same way.

The wallet makes offers at a fixed price only. Haveno can also price an offer by "the market",
but there is no market price for Rapd, and the wallet would pay whatever a price server said.

### When a swap is interrupted

Every swap is written to `<wallet>.swaps` before and after each step that moves coins, and each
payment is written there before it is sent. A wallet that is closed, or stopped by a crash or a
power cut, picks its swaps up where they were: open it and run `swap resume`. It looks for a
payment that it may have sent before it sends another.

Ctrl-C ends the following, not the swap.

The Haveno daemon can stop too. While it is away, or is starting, the wallet waits and ends no
swap. A daemon that was started again has its account closed: the wallet opens it again by
itself, at the next swap command or while it follows a swap, and goes on. An offer of yours that
was open is listed on the network again once the daemon has reached the network's price service,
which Haveno waits for after a start.

The Monero node can be away or not ready as well (a node that is still synchronizing takes no
transactions). A deposit that it does not take is not sent: the wallet says so and makes it again
when the node is ready.

### When a swap does not go well

`swap list all` shows every swap with its state and, if it stopped, why.

| State | Meaning | What to do |
|---|---|---|
| failed, canceled | it ended without a trade, or the trade was called off before anything was paid | nothing: the deposit goes back to savings (`swap sweep` if it did not) |
| needs you | the wallet met something that it will not decide: a trade that is not what the swap agreed, a payment that it cannot find, a dispute | read the reason. `swap resume` does nothing for such a swap (for a dispute it says how the dispute stands) |

- `swap repay <number>`: the wallet made a payment, and neither it nor its node knows the
  transaction after 15 minutes. It looks once more and pays again only if the payment is still
  unknown.
- `swap dispute <number>`: opens a dispute. The talk with the arbitrator is in Haveno itself, and
  the wallet does nothing more for the swap, whichever side opened the dispute. `swap step` (or
  `swap resume`) says how the dispute stands and, when the arbitrator has decided, how much
  Monero the trade paid out to you. That Monero arrives in the swap wallet: `swap sweep` moves it
  to savings, and `swap abandon` takes the swap off the list.
- `swap cancel <number>`: takes back an offer that nobody took, or gives up a swap that waits for
  its deposit.
- `swap abandon <number>`: for a trade that the Haveno daemon has lost (its data folder is gone),
  or that you finish in Haveno by hand. The wallet stops working on it; the trade is not ended.

A trade that has started cannot be called off by one side. That is Haveno's rule, and the deposit
is what makes it hold.

## Setting up Haveno

### A Haveno network that trades Rapd

Haveno is not one network. Anybody can start one, with its own seed nodes and its own
arbitrators, and each network's code says which coins it trades. Rapd is not on any network's
list. There are two ways to get it there:

1. **Ask an existing network** to list Rapd. Its operators decide.
2. **Start a network for Rapd.** Haveno's own guide is
   [docs/create-mainnet.md](https://github.com/haveno-dex/haveno/blob/master/docs/create-mainnet.md)
   in its repository: seed nodes, keys for the network's roles, and at least one arbitrator who
   is online and whom the traders trust with disputes.

Either way Haveno needs to know Rapd's address format. [contrib/haveno](../contrib/haveno) has the
file to add and the steps.

### The daemon

Each wallet needs a Haveno daemon of its own on the same computer. Its API password goes in a
file that only you can read, never on the command line, where every user of the computer can read
it. The daemon and the wallet read the same file:

```
umask 077
openssl rand -hex 32 | sed 's/^/apiPassword=/' > ~/haveno-api.properties
./haveno-daemon --baseCurrencyNetwork=XMR_MAINNET --appName=<the network's name> \
    --apiPort=9998 --passwordRequired=true --configFile=$HOME/haveno-api.properties
./rapidly-wallet-cli --wallet-file <wallet> --haveno-password-file ~/haveno-api.properties
```

- `apiPassword` protects the daemon's API. Whoever has it can spend the swap wallet. The daemon
  reads it from the file that `--configFile` names (with its full path), the wallet from the
  file that `--haveno-password-file` names: its line `apiPassword=`, or else its first line. The
  environment variable `RAPIDLY_HAVENO_PASSWORD` works for the wallet as well.
- `--passwordRequired=true` makes the daemon wait for its account instead of making one itself.
  The wallet then makes it, with a password and a swap wallet that both come from the Rapidly
  wallet's keys, and opens it at each later start.
- The API is not encrypted. The wallet connects only to this computer unless
  `--haveno-allow-remote` is given, and it should not be.
- One daemon, one wallet. Two Rapidly wallets on one daemon would share one swap wallet.

The wallet reaches the daemon at `127.0.0.1:9998` unless `--haveno-address` says otherwise.

## Options

| Option | |
|---|---|
| `--monero-wallet-rpc <path>` | Monero's wallet program (default: `monero-wallet-rpc` beside this program or on the `PATH`) |
| `--monero-daemon-address <host>:<port>` | the Monero node (default: `127.0.0.1` with Monero's port for the network) |
| `--monero-wallet-rpc-config <file>` | more options for Monero's wallet program, one `name=value` a line |
| `--haveno-address <host>:<port>` | the Haveno daemon's API (default `127.0.0.1:9998`) |
| `--haveno-password-file <file>` | a file with the API password: Haveno's own config file with its line `apiPassword=`, or a file whose first line is the password (or set `RAPIDLY_HAVENO_PASSWORD`) |
| `--haveno-allow-remote` | accept a Haveno daemon on another computer |
| `--swap-confirmations <n>` | before proof of stake: how deep a Rapd payment must be to count as received (default 10) |
| `--swap-keep-xmr <amount>` | Monero that stays in the swap wallet after a swap (default: none) |

## Limits to know

- **No Haveno network trades Rapd yet**, so no swap can be made on a real network today.
- The swaps were run against Haveno itself only on a local test network on one computer, with
  Monero's test chain and blocks every second: not over Tor, not with real waiting times, and
  with a Haveno that was built for the test (the version is named below).
- The Windows and macOS parts of starting `monero-wallet-rpc` are written and were not run.
- The wallet speaks the API of one Haveno version. A network that runs a changed Haveno may need
  the interface file changed (see below).
- A swap needs the wallet open. There is no swap service that runs without it, and
  `rapidly-wallet-rpc` has no savings or swap calls.
- The savings account is as private as a Monero wallet, the checking account as a Rapd wallet. A
  swap ties the two together for the other trader and, in a dispute, for the arbitrator: they see
  the Rapd payment and the trade's Monero transactions.
- Haveno's rules for a trade (deposits, fees, times, what an arbitrator may do) are Haveno's and
  can differ from network to network.
- Once proof of stake has started, Rapd pays the network tax: the Rapd side of a swap costs the
  payer the tax on its coins, as any payment does.

## How it is built

| | |
|---|---|
| `src/savings/savings_keys.*` | the keys of the Monero wallets, Monero addresses |
| `src/savings/savings_wallet.*`, `child_process.*`, `monero_wallet_rpc.*` | starting Monero's wallet program and talking to it |
| `src/savings/swap_engine.*` | the swaps: every step, and what is written down before it |
| `src/savings/swap_api.h` | what the swaps need of Haveno, of the Rapd wallet and of savings |
| `src/savings/haveno_client.*`, `proto/haveno_api.proto` | the Haveno daemon's gRPC API |
| `src/simplewallet/savings_commands.inl` | the commands |
| `tests/unit_tests/savings.cpp`, `swap_engine.cpp` | the tests |

The swaps need gRPC and protobuf (3.15 or newer) when the wallet is built (Debian and Ubuntu:
`libgrpc++-dev protobuf-compiler-grpc libprotobuf-dev`; they were built with gRPC 1.51 and
protobuf 3.21). CMake says "Wallet swaps through Haveno: yes" when it found them. Without them
the wallet builds with the savings account and without swaps; `-DBUILD_SWAPS=ON` makes their
absence an error, `-DBUILD_SWAPS=OFF` leaves the swaps out. A static build (`make
release-static`) leaves them out unless `-DBUILD_SWAPS=ON` is given, and was not tried with them.

`proto/haveno_api.proto` was written for this wallet. It holds the calls and fields that the
wallet uses, under the names and numbers that a Haveno daemon expects, and nothing else. A script
compared it with the interface files of Haveno's master branch at commit `63ca3fb` (version
1.15.0, December 2026): its 27 calls and 160 fields are there with the same numbers and types.
(Two enumerations are plain numbers in it, and the two kinds of crypto account share one
message; both read the same on the wire.) Haveno itself is under the GNU Affero General Public
License; the wallet does not contain it and talks to it as a separate program.

```bash
build/release/tests/unit_tests/unit_tests --gtest_filter='savings*:swap_engine*'
```

The swap tests run the engine against a Haveno, a Rapd wallet and a savings account that are
written into the test, and stop and reopen it at every step: a payment is on disk before it is
sent, a lost answer does not make a second payment or a second deposit, a trade that is not the
swap's is not paid, and a daemon that is not ready ends no swap.

Beyond the unit tests, two whole wallets swapped through Haveno 1.15.0 on a local network
(Monero's regtest chain, a seed node, an arbitrator and two trader daemons): in both directions,
out of a larger offer, from a private offer without a deposit, with the wallets stopped hard and
opened again, with a Haveno daemon killed in the middle of a trade and one restarted under an
open offer, an offer taken back, and a dispute that the arbitrator decided. Those runs need
Haveno's programs and are not part of this repository's tests.
