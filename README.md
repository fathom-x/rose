# rose: a Bitcoin wallet server

Rose is a Bitcoin wallet server that speaks Bitcoin Core's JSON-RPC: the same method names,
response shapes, authentication and error codes. Most existing bitcoind clients work with it
unchanged.

It runs with or without a node: the built-in [Kyoto](https://github.com/2140-dev/kyoto) light
client follows the chain with BIP 157/158 compact block filters, so a wallet needs nothing but
peers on the Bitcoin network.

### Key features

- Stateless: every wallet is recoverable from its seed phrase (BIP 39, BIP 84 native SegWit).
- Kyoto compact block filter light client built in; your own Bitcoin Core node is optional.
- Watch-only wallets from an account xpub; passphrase-encrypted spending wallets
  (`rose init --encrypt`, `walletpassphrase`/`walletlock`).
- Designed to run inside trusted execution environments (TEEs), supporting AWS Nitro Enclaves
  today: the `Dockerfile`'s `enclave` stage bakes a deployment's config and sealed secrets onto
  the runtime image, `rosed --restore-if-empty` restores the wallet into the enclave's empty
  storage per boot, and a send gate visible over RPC (`getwalletinfo.send_gate`) says when a
  restored wallet may not spend yet, and why.
- Custody controls for a spending wallet: per-credential RPC scopes (`[rpc] whitelist`,
  Bitcoin Core's `-rpcwhitelist`) with every spend logged under its user, and a spending
  policy (`[wallets.<name>.spend_policy]`: recipient allowlist, per-send and 144-block caps)
  checked on the built transaction before it is signed.
- Mainnet, testnet4, testnet3 and regtest.

## Three crates

Rose ships as three crates, released together: two binaries over one library, and the shard
holder's client for an enclave deployment.

- **`rosed`** ([crates.io](https://crates.io/crates/rosed)) is the daemon, bitcoind's analog:
  no subcommands, `rosed --datadir ./data` serves JSON-RPC. The same crate is the library
  behind it, for embedding the wallet server in a Rust program without a socket in between.
- **`rose`** (the [`rose-cli`](https://crates.io/crates/rose-cli) crate) is its command line:
  wallet setup and configuration (`rose init`, `rose rescan`, `rose config check|show`,
  `rose derive-address`, `rose export-xpub`, `rose rpcauth`, `rose example-config`,
  `rose licenses`, `rose chain-info`) plus a `bitcoin-cli`-style JSON-RPC client - any other
  first word is a method sent to the running daemon (`rose getbalance`,
  `rose --rpcwallet btc listunspent 1`).
- **`rose-petal`** ([crates.io](https://crates.io/crates/rose-petal)) is the shard holder's
  client for an enclave deployment: Locksmith's recovery protocol in pure Rust. `rose-petal
  send` verifies the enclave's Nitro attestation against the deployment's recorded PCRs before
  releasing the holder's share of the wallet seed, and its second binary, `attestation-check`,
  verifies a saved attestation document on its own. Prebuilt binaries ship as
  `holder-tools-<sha7>` releases, built reproducibly from the signed commit they name.

```sh
cargo install rosed rose-cli
rose --datadir ./data --testnet init --wallet btc
rosed --datadir ./data --testnet           # serves JSON-RPC; writes <datadir>/.cookie
rose --datadir ./data --testnet getblockchaininfo
```

The default build serves Bitcoin wallets; `--features zcash` adds the Zcash engine (from 0.11.0
with NU7 scheduled on mainnet, so run it, and a node that follows NU7, before block 3,543,405).
From zakura 1.8.8 Sprout verification is an opt-in build feature that the default build and
image leave out; a node that has to verify pre-NU7 history (testnet synced from genesis, for
one) is built with `--features sprout`.
The Docker images (`ghcr.io/fathom-x/rose`), the release tarballs and the `.deb` ship both
binaries with both engines; the image's entrypoint is `rosed` (`docker run --entrypoint rose ... init` for the
command line). `rose example-config` prints the annotated configuration reference.

**NU8 (mainnet block 3,685,000, testnet block 4,726,000; branch id `0x42e13092`).** This build
schedules NU8 on both networks; NU8 keeps NU7's 25-second blocks, so the mainnet height falls
around 2026-12-17. The node has to schedule it at the same height. Zakura's chain crate does
from `zakura-chain` 17.2.0 (zakurad 1.10.0, which the example compose stack runs); zebra's, as
of `zebra-chain` 19.0.0 (zebrad 8.0.0-rc.1), schedules it on testnet only, so a zebra node is
warned about ahead of the mainnet height and refused from it (`/readyz` answers 503
`upstream_not_upgraded`) until a zebra release schedules it too. A rose without NU8 commits to
NU7's branch id past 3,685,000, which NU8 nodes reject. From NU8 the wallet stack also changes
two behaviours: a transaction with Sapling outputs spends only Sapling funds (an Orchard-funded
send to a Sapling address fails rather than crossing pools), and a newly issued default address
omits its Sapling receiver where an Orchard one is available. The wallet database migrates
forward on first start, as for NU7.

## License

Dual-licensed under Apache-2.0 or MIT.
