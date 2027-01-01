# Security

Rapidly has no release yet, and its code has had no outside review. Do not keep value in it that
you cannot lose.

## Reporting a flaw

Report a security or privacy flaw privately, never in a public issue, pull request or discussion:
open the repository's **Security** tab and choose **Report a vulnerability**
(<https://github.com/JSTho/Rapd/security/advisories/new>). Only the maintainers see the report.

Please say:

- what is affected: the program and its version or commit, the command, file, option or rule;
- how to reproduce it, as small as you can make it;
- what an attacker gains, and what it takes from them;
- a fix, if you have one.

The answer comes in the report. Please give the maintainers time to publish a fix before you
tell others.

## What counts

- coins that can be made, taken, frozen or spent twice: proof of stake, the network tax, the
  rules of blocks and transactions;
- the wallets: keys, seeds, files, payments, the staking wallets, the Monero savings account and
  the swaps;
- the node: its network, its RPC and ZMQ interfaces, its database;
- privacy: anything that links payments, addresses, stakes or people, or that shows amounts;
- the build and the programs: code that a build fetches or runs, and what the programs write.

## Code that Rapidly takes from others

Rapidly carries code of Monero, X-Cash and the libraries in `external/`, and its wallet works with
Monero's and Haveno's programs. A flaw that is in that code as well belongs to its own project
too: report it to them (Monero: <https://github.com/monero-project/meta/blob/master/VULNERABILITY_RESPONSE_PROCESS.md>),
and tell us that you did.
