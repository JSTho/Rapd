# Listing Rapd on a Haveno network

The wallet's swaps between checking (Rapd) and savings (Monero) are trades on a
[Haveno](https://github.com/haveno-dex/haveno) network ([docs/SAVINGS.md](../../docs/SAVINGS.md)).
A Haveno network trades the coins that its code lists, and no network lists Rapd. These two files
add it:

| File | Goes to, in Haveno's repository |
|---|---|
| `Rapidly.java` | `assets/src/main/java/haveno/asset/coins/` |
| `RapidlyTest.java` | `assets/src/test/java/haveno/asset/coins/` |

and one line names the new class in
`assets/src/main/resources/META-INF/services/haveno.asset.Asset`, where the list is kept in
alphabetical order:

```
haveno.asset.coins.Rapidly
```

`Rapidly.java` tells Haveno what a Rapd address looks like: Monero's address format under Rapd's
own prefixes, `0x5c134` for a standard address (`XCA...`) and `42` for a subaddress (`8...`).
Integrated addresses are left out, because the Rapidly wallet does not pay a trade to an address
that carries a payment id.

Then build Haveno as its own guide says, and run its tests for the new coin:

```
./gradlew :assets:test --tests 'haveno.asset.coins.RapidlyTest'
```

Every trader of a network has to run a Haveno that knows the coin, so the change belongs in the
network's own release: ask the operators of an existing network to take it, or put it into the
Haveno that you build for a network of your own
([Haveno's guide to starting one](https://github.com/haveno-dex/haveno/blob/master/docs/create-mainnet.md)).

## What was checked

- Haveno was built with the two files and the line above at its commit `63ca3fb` (version
  1.15.0), and `RapidlyTest` passed under Haveno's own test runner (4 tests).
- That build ran as a local test network (`--baseCurrencyNetwork=XMR_LOCAL`: Monero's regtest
  chain, a seed node, an arbitrator and two trader daemons), and two Rapidly wallets traded Rapd
  for Monero through it in both directions, with an offer taken back and a dispute that the
  arbitrator decided ([docs/SAVINGS.md](../../docs/SAVINGS.md#how-it-is-built)).
- It was not run on a public Haveno network.

## Things to know

- Rapd has no price feed. Haveno shows no market price for it, and offers need a fixed price,
  which is what the Rapidly wallet makes.
- The network still needs a price service that answers (Haveno's `--providers`). A daemon that
  was started again lists its open offers anew only when it has got prices from one, for any
  coin: on the test network, which had none at first, offers stayed off the lists after a
  restart until a price service was there.
- Haveno's ticker for the coin is `RAPD`. The wallet asks for offers under that code.
- A Rapd subaddress is written like a Monero subaddress (both start with `8`). Haveno cannot tell
  them apart, and neither can anybody else: a trader who enters a Monero subaddress as their Rapd
  address gets Rapd on keys that no Rapd wallet has.
- The two files are under this repository's licence, which lets a Haveno network include them in
  its code.
