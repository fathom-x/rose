//! The Bitcoin wallet's single-writer actor, mirroring the Zcash one
//! (`crate::wallet::actor`): it owns the [`PersistedWallet`], services commands from an mpsc
//! channel, is the only writer of the wallet database, and runs the background sync loop
//! against the wallet's bitcoind upstream (`crate::btc::chain`). Sends funnel through the
//! command channel, so they serialize and cannot double-spend - the `cs_wallet` analog, same
//! as the Zcash side.
//!
//! The sync loop drives `bdk_bitcoind_rpc`'s checkpoint-anchored
//! [`Emitter`](bdk_bitcoind_rpc::Emitter): blocks are emitted from the wallet's own latest
//! checkpoint (so restarts resume, and reorgs walk back to the fork point), applied with
//! [`bdk_wallet::Wallet::apply_block_connected_to`], and persisted per pass. Once the tip is
//! reached, a mempool pass ([`Emitter::mempool`](bdk_bitcoind_rpc::Emitter::mempool)) applies
//! unconfirmed transactions - the 0-conf visibility the Zcash mempool stream provides - and
//! reports evictions. A dead upstream is retried with the shared exponential backoff
//! (`crate::backoff`), reconnect WARNs once per outage then drops to DEBUG, per the logging
//! conventions.
//!
//! A **rebroadcast pass** ([`BtcActor::rebroadcast_pass`]) follows every sync pass that
//! reaches a tip the wallet has not rebroadcast at yet - so once per new block, and once
//! after every reconnect, never on a timer. It resubmits the unconfirmed transactions the
//! wallet funded (a transaction the network dropped stays unconfirmed in the wallet - a send
//! with its inputs still spent - and nothing else would bring the network back in line: a
//! reorg makes an anti-fee-sniping locktime non-final and Core drops the transaction rather
//! than hold it), with any unconfirmed transaction they spend from, but not a payment the
//! wallet only received unless `[wallets.<name>] rebroadcast_received` asks for Bitcoin
//! Core's rule (see [`rebroadcast_set`]), skipping the ones the upstream's mempool already
//! holds and classifying its verdicts
//! ([`classify_rejection`]); over kyoto it re-announces detached, since a peer that already
//! has the transaction never asks for it and the wait must not hold the actor.
//!
//! A send is **committed before it is relayed** ([`BtcActor::commit_before_relay`], then
//! [`BtcActor::relay_committed`]): the signed transaction is applied at 0-conf and persisted
//! before a byte of it goes to the upstream, so a crash between the two leaves a wallet that
//! knows its inputs are spent rather than one that double-spends them on the next send -
//! Bitcoin Core's `CommitTransaction` order. The record then follows the relay's verdict:
//! rejected by the node, a transaction the wallet funded is withdrawn (the same bytes can
//! never be accepted, the inputs are released, the node's error passes through - except a
//! `-27` already-in-chain, which only says the scan is behind); no verdict at all (a transport failure)
//! or a kyoto announcement no peer requests within the light client's timeout
//! ([`Relay::Queued`]), and it **stands** with the txid returned and a WARN, because the
//! bytes may well still relay (the light client holds a queued transaction for the next
//! peer; the rebroadcast pass resubmits at each new tip and reconnect), and dropping the
//! record would leave the wallet's view behind the world's - a retry could then double-spend
//! the same inputs, which is unrecoverable, where a recorded send that never relays merely
//! holds its inputs until `abandontransaction` releases them (recoverable).
//!
//! The spend path derives its signers from the seed **per send** (a throwaway in-memory
//! signing wallet over the private BIP 84 descriptors - `keys::signing_wallet`), so no
//! spending material ever lands on disk; the persisted wallet holds public descriptors only.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bdk_bitcoind_rpc::Emitter;
use bdk_wallet::bitcoin::{Address, Amount, BlockHash, FeeRate, OutPoint, Psbt, Transaction, Txid};
use bdk_wallet::{KeychainKind, PersistedWallet, SignOptions, Wallet};
use secrecy::SecretVec;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, error, info, info_span, warn, Instrument as _};

use crate::backoff::Backoff;
use crate::btc::ancestors::{AncestorAware, Ancestry, Unconfirmed};
use crate::btc::chain::{BitcoindRpc, BroadcastError, BtcEndpoint};
use crate::btc::keys::{self, AccountKeys};
use crate::btc::kyoto::{KyotoConn, KyotoFailure};
use crate::btc::mempool_feed::{feed_target, FeedDelta, FeedEvent, MempoolFeed, SnapshotProgress};
use crate::btc::policy::{Outflow, SpendPolicy};
use crate::btc::store::{Persister, SeedHistory};
use crate::coin::BitcoinNetwork;
use crate::error::{codes, RpcError};
use crate::wallet::keys::{relock_sleep, seed_guard, unlocked_until_unix, SeedKeeper};
use crate::wallet::store::{Passphrase, WalletStore};
use crate::wallet::SharedSeed;
use bdk_wallet::bitcoin::constants::COINBASE_MATURITY;

/// Command channel depth; matches the Zcash actor's order of magnitude.
pub(crate) const COMMAND_BUFFER: usize = 64;

/// Blocks applied per sync pass before the loop returns to service queued commands, so a
/// deep initial sync doesn't starve sends and reads (`sync_step` is one-batch-per-call,
/// like the Zcash engine's).
pub(crate) const SYNC_BLOCKS_PER_PASS: usize = 512;

/// The confirmation target for wallet-built sends: handed to bitcoind's `estimatesmartfee`,
/// and read as `crate::btc::fees::TARGET_BLOCKS` from each HTTP fee oracle on the kyoto
/// backend, so switching backends does not silently reprice a send. One number, here.
pub(crate) const FEE_TARGET_BLOCKS: u16 = 6;

/// The most a subtract-fee build's fee may overshoot the converged guess and still be
/// accepted: the conservative dust bound (546 sat, P2PKH's - above the ~294 sat bound of
/// the P2WPKH change this wallet actually produces). BDK only drops a change output whose
/// value is at or below its script's dust limit, so a changeless overshoot is always under
/// this; anything larger means the loop has genuinely not converged.
const DUST_SLACK_SAT: u64 = 546;

/// The wallet's balance in satoshis, bucketed on Core's rules (the actor's `Balance`
/// command computes it from the unspent set rather than taking BDK's own `balance()`,
/// whose maturity and trust rules both differ from Core's by a little).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BtcBalance {
    /// Confirmed and spendable.
    pub confirmed: u64,
    /// Unconfirmed outputs of transactions the wallet funded (change and self-payments).
    pub trusted_pending: u64,
    /// Unconfirmed receives from others.
    pub untrusted_pending: u64,
    /// Immature coinbase value.
    pub immature: u64,
}

/// What a from-seed restore under this wallet's configuration would recover
/// (`getwalletinfo.recovery`): the Bitcoin counterpart of the Zcash side's recovery horizon.
/// A restore reveals external indexes `0..initial_scan` at spawn and attributes `lookahead`
/// past the last revealed index, and every payment it finds reveals through that index, so
/// the highest index it re-derives without further funding is [`recovery_horizon_for`].
/// An address issued past that is credited by this running wallet but missed by a restore
/// of the same seed under the same configuration - not lost: a restore with `initial_scan`
/// raised past it finds the funds - which is what `restorable` reports and `getnewaddress`
/// warns about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtcRecovery {
    pub initial_scan: u32,
    pub lookahead: u32,
    /// The highest external index a restore re-derives without further funding.
    pub horizon: u32,
    /// The highest external index handed out so far; `None` before the first.
    pub issued_through: Option<u32>,
    /// Whether every issued address lies within the horizon.
    pub restorable: bool,
}

/// The spending policy as `getwalletinfo.spend_policy` reports it (see
/// [`crate::btc::policy`]): the rules, and over the window what went out and what is left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtcSpendPolicyStatus {
    /// How many recipients the allowlist names; `None` without an allowlist.
    pub allow_recipients: Option<usize>,
    pub max_per_transaction_sat: Option<u64>,
    pub max_per_day_sat: Option<u64>,
    /// The window `max_per_day_sat` counts over, in blocks.
    pub window_blocks: u32,
    /// Paid to recipients outside the wallet by its unconfirmed sends and those confirmed
    /// within the window.
    pub spent_in_window_sat: u64,
    /// `max_per_day_sat` less `spent_in_window_sat`; `None` without that cap.
    pub remaining_in_window_sat: Option<u64>,
}

/// One unspent output, in wire-friendly primitives (the handle's callers are RPC handlers,
/// which must not see engine types).
#[derive(Clone, Debug)]
pub struct BtcUtxo {
    /// Display-order transaction id (hex).
    pub txid: String,
    pub vout: u32,
    pub amount_sat: u64,
    /// The output's address, when its script has an address form.
    pub address: Option<String>,
    /// Whether the output pays the internal (change) keychain.
    pub change: bool,
    /// Confirmation count against the wallet's synced tip (0 = unconfirmed).
    pub confirmations: u64,
    /// Bitcoin Core's "trusted" notion for an unconfirmed output: it was created by the
    /// wallet's own transaction (change from a send), as opposed to an unconfirmed receive
    /// from a foreign sender. Always true once confirmed. Drives `listunspent.safe` and the
    /// `getbalance` trusted-funds rule.
    pub trusted: bool,
    /// Whether the output is a coinbase reward (the wallet's address was a block's payout).
    pub coinbase: bool,
    /// Whether it is a coinbase reward Core still calls immature (under
    /// `COINBASE_MATURITY + 1` confirmations). Every reader withholds these unless asked -
    /// `listunspent` and depth-filtered `getbalance` exactly as Core does (BDK's own
    /// `list_unspent` has no maturity filter, and counting an unspendable reward as a
    /// spendable balance is a reporting bug); `listunspent`'s
    /// `include_immature_coinbase` query option is the one way to see them there.
    /// `getbalances.mine.immature` is where their value shows.
    pub immature: bool,
    /// The output's script, hex (`listunspent.scriptPubKey`).
    pub script_pubkey: String,
    /// Core's inferred output descriptor for the wallet key that owns it, with its
    /// checksum: `wpkh([fingerprint/84'/coin'/0'/keychain/index]pubkey)#checksum`.
    pub desc: Option<String>,
}

/// What the engine knows about an address, for `getaddressinfo`-shaped reads.
#[derive(Clone, Debug)]
pub struct BtcAddressInfo {
    pub is_mine: bool,
    /// `Some((change, index))` when the address is one of the wallet's own derived
    /// addresses: which keychain (change or external) and the derivation index.
    pub derivation: Option<(bool, u32)>,
    /// The owning key, for an own address (`getaddressinfo`'s `pubkey`/`desc`/
    /// `hdmasterfingerprint`).
    pub key: Option<BtcKeyOrigin>,
}

/// One revealed external address with every output that ever paid it - the raw material of
/// `listreceivedbyaddress`, whose `minconf`/`include_empty`/filter rules the RPC layer
/// applies. Internal (change) addresses are never listed: Core's `listreceivedbyaddress`
/// counts receiving addresses only, and so does the Zcash handler.
#[derive(Clone, Debug)]
pub struct BtcAddressReceipts {
    pub address: String,
    /// The external-keychain derivation index (`m/84'/c'/0'/0/<index>`).
    pub index: u32,
    pub receipts: Vec<BtcReceipt>,
}

/// One output paying a wallet address.
#[derive(Clone, Debug)]
pub struct BtcReceipt {
    pub txid: String,
    pub amount_sat: u64,
    /// 0 while the paying transaction is unconfirmed.
    pub confirmations: u64,
    /// A coinbase reward Core still calls immature (the same rule as `BtcUtxo::immature`):
    /// withheld by `getreceivedbyaddress`/`listreceivedbyaddress` unless their
    /// `include_immature_coinbase` argument asks for it, as in Core.
    pub immature: bool,
}

/// One of the wallet's two public descriptors, Core's `listdescriptors` vocabulary.
#[derive(Clone, Debug)]
pub struct BtcDescriptor {
    /// The descriptor string with its checksum: `wpkh([fp/84'/c'/0']xpub/0/*)#....`.
    pub desc: String,
    /// The change (internal) keychain, as opposed to the receiving one.
    pub internal: bool,
    /// The next index to be revealed on this keychain.
    pub next_index: u32,
    /// The end of the range the wallet currently watches: `next_index` plus the keychain's
    /// lookahead - Core's `range[1]`, the keypool analogue.
    pub range_end: u32,
    /// Core's `timestamp` (the descriptor's birth time, the point a rescan starts from): the
    /// birthday block's own time once the chain source has answered, else the operator's
    /// recorded birthday date when `init` kept one, else the UTC midnight of the day the
    /// shipped per-day table places the birthday height in (mainnet; at or before the
    /// block's own time, so a rescan from it cannot miss the birthday block), else 0.
    pub timestamp: u64,
}

/// One wallet-relevant output of a wallet transaction - Bitcoin Core's per-output history
/// vocabulary, the same accounting the Zcash side's `tx_entries` uses: a multi-recipient
/// send yields one `send` detail per recipient, a payment to one of the wallet's own
/// external addresses yields a send+receive pair, and change (internal keychain) is hidden.
#[derive(Clone, Debug)]
pub struct BtcTxDetail {
    /// `"send"` (the wallet funded this output away) or `"receive"` (it pays the wallet).
    pub category: &'static str,
    /// This output's value in satoshis, negative for `send` (fees are reported separately,
    /// like Core).
    pub amount_sat: i64,
    /// The output's address, when its script encodes one (`None` for e.g. OP_RETURN).
    pub address: Option<String>,
    /// The output index - a real transparent outpoint index, unlike the Zcash side's
    /// per-pool `vout`.
    pub vout: u32,
}

/// One wallet transaction with its per-output fan-out ([`BtcTxDetail`]): the tx-level fields
/// `gettransaction` reports once, plus the details `listtransactions` flattens.
#[derive(Clone, Debug)]
pub struct BtcTxRecord {
    pub txid: String,
    /// The fee in satoshis when the wallet funded the transaction and every input is
    /// known (Core reports fee only on sends).
    pub fee_sat: Option<u64>,
    pub confirmations: u64,
    pub height: Option<u32>,
    pub blockhash: Option<String>,
    /// Block time for mined transactions, first-seen time for mempool ones (0 when neither
    /// is known - a transaction applied without a mempool sighting, pre-confirmation).
    pub time: u64,
    /// Whether the transaction signals BIP 125 replaceability (`bip125-replaceable` is
    /// `"yes"` only while it is also unconfirmed, like Core).
    pub explicit_rbf: bool,
    /// Raw transaction hex (`gettransaction`'s `hex` field) - serialized for a single
    /// lookup only; a history listing, which never shows it, leaves it `None`.
    pub hex: Option<String>,
    /// The wallet-relevant outputs, in `vout` order. Empty for a transaction with no
    /// visible entry (every output is change), which `listtransactions` then omits while
    /// `gettransaction` still resolves.
    pub details: Vec<BtcTxDetail>,
}

/// Connection state of the wallet's upstream, `SyncStatus.conn_state`'s vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtcConnState {
    /// No connection (dialing/backing off), or no upstream configured.
    Down,
    /// Connected, catching up to the node's tip.
    Syncing,
    /// Connected and caught up (mempool pass running each interval).
    Ready,
}

impl BtcConnState {
    /// The `/status` spelling, shared with the Zcash `ConnState` so one dashboard reads both.
    pub fn as_str(self) -> &'static str {
        match self {
            BtcConnState::Down => "down",
            BtcConnState::Syncing => "syncing",
            BtcConnState::Ready => "ready",
        }
    }
}

/// The actor's published sync status, mirrored after the Zcash `SyncStatus` at the scale the
/// engine needs: what `getwalletinfo`/`getblockcount` read, via [`BtcWalletHandle::status`].
#[derive(Clone, Debug)]
pub struct BtcSyncStatus {
    pub conn_state: BtcConnState,
    /// The wallet's fully-applied chain height (its latest checkpoint).
    pub synced_height: u32,
    /// The hash at `synced_height` (display order).
    pub synced_hash: String,
    /// The resolved birthday anchor - the `(height, hash)` checkpoint a kyoto first scan
    /// starts from - once one exists: recorded by `init`, or by the first sync's own
    /// resolution against the light client's headers (which is why it rides the status
    /// channel rather than the static handle: it can appear at runtime). `None` until then,
    /// and always `None` for a bitcoind-backed wallet, whose emitter starts from the
    /// birthday by height. Reported by `getwalletinfo` as `birthday.anchor`.
    pub birthday_anchor: Option<(u32, String)>,
    /// The birthday block's header time, once the chain source has answered: one
    /// `getblockheader` at connect over bitcoind, the header (or the anchor block) off the
    /// light client once its headers cover the birthday over kyoto. `None` until then.
    /// `getwalletinfo` prefers it for `birthday.time` over the offline record.
    pub birthday_block_time: Option<u64>,
    /// Where the catch-up to the chain source's tip stands, from the connection that is
    /// running it: `None` with no connection. Read while `conn_state` is `Syncing`
    /// (`getwalletinfo.scanning`, and `chain_tip`/`scan_progress` on `/status`); at
    /// `Ready` the wallet's own height is the tip and this is the finished catch-up.
    pub scan: Option<ScanProgress>,
    /// The opt-in mempool feed's state (`[mempool]`, kyoto only): `None` when no feed is
    /// configured for this wallet - the default, and always the case over bitcoind, which
    /// has a mempool of its own. Reported by `getwalletinfo` as `mempool_feed`.
    pub mempool_feed: Option<MempoolFeedStatus>,
    /// Whether a send would be refused before it reached coin selection, and why: the
    /// verdict of [`BtcActor::send_gate`] (plus the connection it needs), published with
    /// every status so an operator sees a closed gate without a log line - an enclave
    /// writes none - and a payout service can poll it instead of learning from a `-4`.
    /// Reported by `getwalletinfo` and `/status` as `send_gate`.
    pub send_gate: SendGateStatus,
}

impl BtcSyncStatus {
    /// The chain source's tip height as last learned: the wallet's own height once at it,
    /// the catch-up's target while syncing (kyoto reports it with its first progress
    /// report, bitcoind at connect), `None` while neither is known.
    pub fn chain_tip(&self) -> Option<u32> {
        match self.conn_state {
            BtcConnState::Ready => Some(self.synced_height),
            _ => self.scan.as_ref().and_then(|scan| scan.tip),
        }
    }

    /// How far the catch-up has come, `0.0..=1.0`: `1.0` at tip, the catch-up's fraction
    /// while syncing, `0.0` with nothing to measure yet.
    pub fn scan_progress(&self) -> f64 {
        match self.conn_state {
            BtcConnState::Ready => 1.0,
            _ => self.scan.as_ref().map_or(0.0, ScanProgress::fraction),
        }
    }
}

/// The catch-up one connection runs, from where its scan starts to the source's tip
/// ([`BtcSyncStatus::scan`]). Over bitcoind the emitter hands blocks over one by one, so
/// `height` is the wallet's own checkpoint and `tip` the node's height at connect. Over
/// kyoto the update is one sync-to-tip and the checkpoint does not move before it lands,
/// so `height` is estimated from the light client's filter-download progress (see
/// `kyoto::KyotoProgress::scanned_through`) and `tip` is the header chain's height it
/// reports, `None` before the first report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanProgress {
    /// The height the catch-up started from: the wallet's checkpoint at connect over
    /// bitcoind, the header tree's start over kyoto.
    pub from: u32,
    /// The height scanned through so far, never below `from`.
    pub height: u32,
    /// The chain source's tip height, the target; `None` until the source has said.
    pub tip: Option<u32>,
    /// When the catch-up started, unix seconds (what `scanning.duration` counts from).
    pub started: u64,
}

impl ScanProgress {
    /// `(height - from) / (tip - from)`, clamped to `0.0..=1.0`; `0.0` with no tip yet, and
    /// `1.0` for a tip at or below the start (nothing to scan).
    pub fn fraction(&self) -> f64 {
        let Some(tip) = self.tip else {
            return 0.0;
        };
        let span = tip.saturating_sub(self.from);
        if span == 0 {
            return 1.0;
        }
        let done = self.height.saturating_sub(self.from).min(span);
        f64::from(done) / f64::from(span)
    }
}

/// The send gate as the status reports it ([`BtcSyncStatus::send_gate`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendGateStatus {
    /// Whether a send would pass the connection check and the gate right now. The signer,
    /// the lock and the funds are checked later and separately.
    pub open: bool,
    /// When closed: the refusal a send would get, the same text the `-4` carries.
    pub reason: Option<String>,
    /// The persisted seed history this start read (`btc::store::SeedHistory`): `fresh`,
    /// `unverified`, `verified`, or `unrecorded` for a database from before the record.
    pub history: &'static str,
    /// Whether `[wallets.<name>] allow_sends_without_mempool_view` is set.
    pub allow_sends_without_mempool_view: bool,
}

impl SendGateStatus {
    /// The one JSON shape `getwalletinfo.send_gate` and `/status` share.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "open": self.open,
            "reason": self.reason,
            "history": self.history,
            "allow_sends_without_mempool_view": self.allow_sends_without_mempool_view,
        })
    }
}

/// The gate's status from its parts, pure so the composition is testable: a closed gate
/// whose feed takes snapshots from a peer that does not advertise `NODE_BLOOM` gets the
/// likely cause appended, since Core answers a `mempool` request from such a peer only
/// under a whitelist, and without one the wait never ends.
fn send_gate_status_of(
    verdict: Result<(), RpcError>,
    feed: Option<&MempoolFeedStatus>,
    history: Option<SeedHistory>,
    allow_sends_without_mempool_view: bool,
) -> SendGateStatus {
    let mut reason = verdict.err().map(|e| e.message);
    if let (Some(reason), Some(feed)) = (&mut reason, feed) {
        if feed.snapshot_applied.is_some() && feed.peer_bloom == Some(false) {
            reason.push_str(". ");
            reason.push_str(NO_BLOOM_PEER);
        }
    }
    SendGateStatus {
        open: reason.is_none(),
        reason,
        history: history.map_or("unrecorded", SeedHistory::as_str),
        allow_sends_without_mempool_view,
    }
}

/// How often a syncing kyoto wallet's actor reads the light client's progress for the
/// status while it waits for the update (`BtcSyncStatus::scan`).
const SCAN_PROGRESS_POLL: Duration = Duration::from_secs(1);

/// Why a snapshot-taking feed on a peer without `NODE_BLOOM` never establishes a view.
const NO_BLOOM_PEER: &str = "The mempool feed's peer does not advertise NODE_BLOOM, so it \
    answers a BIP 35 mempool request only if it whitelists this host (-whitelist=mempool@<this \
    host>); otherwise Core disconnects on each request, the feed reconnects forever and the \
    snapshot never lands. Run the peer with -peerbloomfilters=1, whitelist this host on it, or \
    name a peer that advertises NODE_BLOOM as [mempool] p2p_peer";

/// A send's first refusal when the chain source is down; the gate's status reports the
/// same text, so a poller sees the send that would fail.
const NO_UPSTREAM: &str = "no connection to the upstream (fee estimation and broadcast need \
    it); retry once it is reachable";

/// What the wallet knows about its mempool feed (`crate::btc::mempool_feed`), for
/// `getwalletinfo`. Counters are per actor life, not persisted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MempoolFeedStatus {
    /// The `[mempool] sources` name the feed runs on.
    pub source: &'static str,
    /// Where it connects (`FeedTarget::describe`).
    pub endpoint: String,
    /// Whether the socket is up and subscribed right now.
    pub connected: bool,
    /// When the last delta arrived (unix seconds); `None` before the first.
    pub last_delta: Option<u64>,
    /// Deltas received.
    pub deltas: u64,
    /// Transactions the feed delivered that touched this wallet and were applied.
    pub matched: u64,
    /// Added transactions the feed delivered that did not rebuild to their reported txid
    /// and were dropped - a count that grows steadily means the parser has drifted from
    /// the server's shape.
    pub dropped: u64,
    /// For a feed that takes BIP 35 snapshots (`p2p` with `p2p_snapshot`): whether one has
    /// been applied since the feed last (re)connected - for a wallet started from an empty
    /// datadir, one fetched in full after the wallet reached tip. Sends wait for it (see
    /// `BtcActor::send_gate`). `None` for a feed that takes none.
    pub snapshot_applied: Option<bool>,
    /// For the P2P source: whether the peer advertised `NODE_BLOOM` in its version
    /// handshake, which is what lets it answer a BIP 35 `mempool` request from a host it
    /// does not whitelist. `None` before the first handshake and for the websocket source.
    pub peer_bloom: Option<bool>,
    /// For a feed that takes snapshots: the one being collected right now, `None` between
    /// snapshots (and always for a feed that takes none). Reported by `getwalletinfo` as
    /// `mempool_feed.snapshot_progress`, so the wait a send sits in shows as progress.
    pub snapshot_progress: Option<SnapshotProgress>,
}

pub(crate) enum BtcCommand {
    NewAddress {
        reply: oneshot::Sender<Result<String, RpcError>>,
    },
    Balance {
        reply: oneshot::Sender<Result<BtcBalance, RpcError>>,
    },
    ListUnspent {
        reply: oneshot::Sender<Result<Vec<BtcUtxo>, RpcError>>,
    },
    AddressInfo {
        address: String,
        reply: oneshot::Sender<Result<BtcAddressInfo, RpcError>>,
    },
    Send {
        /// `(address, amount in satoshis)` per recipient.
        recipients: Vec<(String, u64)>,
        options: BtcSendOptions,
        reply: oneshot::Sender<Result<BtcSent, RpcError>>,
    },
    Broadcast {
        hex: String,
        /// `maxfeerate` in sat/kvB; `0` disables the check.
        max_fee_rate_sat_per_kvb: u64,
        reply: oneshot::Sender<Result<String, RpcError>>,
    },
    AbandonTransaction {
        txid: Txid,
        reply: oneshot::Sender<Result<(), RpcError>>,
    },
    /// `bumpfee`: replace an unconfirmed own send with a higher-fee one (BIP 125).
    BumpFee {
        txid: Txid,
        options: BtcBumpOptions,
        reply: oneshot::Sender<Result<BtcBumped, RpcError>>,
    },
    /// A window of the history in Core's `listtransactions` terms: skip `skip` entries from
    /// the newest end, then up to `count` entries, oldest first. Only that window is built.
    ListTransactions {
        count: usize,
        skip: usize,
        reply: oneshot::Sender<Result<Vec<BtcTxRecord>, RpcError>>,
    },
    /// How many transactions the wallet holds (`getwalletinfo.txcount`), without building any.
    TxCount {
        reply: oneshot::Sender<Result<usize, RpcError>>,
    },
    /// The restore coverage readout (`getwalletinfo.recovery`).
    Recovery {
        reply: oneshot::Sender<Result<BtcRecovery, RpcError>>,
    },
    /// The spending policy's readout (`getwalletinfo.spend_policy`); `None` without one.
    SpendPolicy {
        reply: oneshot::Sender<Result<Option<BtcSpendPolicyStatus>, RpcError>>,
    },
    GetTransaction {
        txid: String,
        reply: oneshot::Sender<Result<Option<BtcTxRecord>, RpcError>>,
    },
    ReceivedByAddress {
        reply: oneshot::Sender<Result<Vec<BtcAddressReceipts>, RpcError>>,
    },
    Descriptors {
        reply: oneshot::Sender<Result<Vec<BtcDescriptor>, RpcError>>,
    },
    /// `listsinceblock`: every transaction mined above `since` (or unconfirmed), and the
    /// cursor block `target_confirmations` deep.
    SinceBlock {
        since: Option<BlockHash>,
        target_confirmations: u32,
        reply: oneshot::Sender<Result<BtcSinceBlock, RpcError>>,
    },
    /// `estimatesmartfee`: the connected backend's fee rate for `target` blocks, with the
    /// source that answered.
    EstimateFee {
        target: u16,
        conservative: Option<bool>,
        reply: oneshot::Sender<Result<Option<(u64, String)>, RpcError>>,
    },
    /// `walletpassphrase`: decrypt the seed into memory for `timeout_secs` (see
    /// `BtcActor::do_unlock`).
    Unlock {
        passphrase: Passphrase,
        timeout_secs: i64,
        reply: oneshot::Sender<Result<(), RpcError>>,
    },
    /// `walletlock`: zeroize the seed now.
    Lock {
        reply: oneshot::Sender<Result<(), RpcError>>,
    },
}

/// What `listsinceblock` reports: the transactions, oldest first, and the cursor to pass
/// back next time.
#[derive(Clone, Debug)]
pub struct BtcSinceBlock {
    pub records: Vec<BtcTxRecord>,
    /// The hash of the block `target_confirmations` deep - or the wallet's earliest
    /// checkpoint when the chain it holds is shallower (a lower cursor only re-reports,
    /// never misses), the Zcash handler's rule.
    pub lastblock: String,
}

/// Caller-supplied send options - the optional `sendtoaddress`/`sendmany` parameters the
/// engine honors. Wire-friendly primitives only (the RPC layer builds this, and engine types
/// must not cross that seam); `Default` is a plain estimated-fee send.
#[derive(Clone, Debug, Default)]
pub struct BtcSendOptions {
    /// An explicit fee rate in sat/kvB - the caller's sat/vB scaled by 1000, Core's own
    /// `fee_rate` precision (see `crate::amount::value_to_sat_per_kvb`). `None` estimates
    /// via the upstream. An explicit rate still passes the sanity ceiling at the `do_send`
    /// chokepoint: a fat-fingered 100000 sat/vB burns funds exactly like a dishonest signal.
    pub fee_rate_sat_per_kvb: Option<u64>,
    /// Indices into `recipients` whose amounts pay the fee (`subtractfeefromamount` /
    /// `subtractfeefrom`): the fee is divided equally among them, the first paying
    /// recipient **in recipient order** also covering the remainder - Core's split, which
    /// keys on output order, not the order the `subtractfeefrom` array listed them.
    /// Empty = the sender's change pays, as ever.
    pub subtract_fee_from: Vec<usize>,
    /// How the recipients in `subtract_fee_from` share the fee (rose's `fee_split`).
    pub fee_split: BtcFeeSplit,
    /// Core's `replaceable = false`: build every input with `nSequence = 0xFFFFFFFE`
    /// (locktime still enforced for anti-fee-sniping, no BIP 125 signal) instead of BDK's
    /// RBF-signalling default. `false` - the `Default` - keeps that default, which is also
    /// Core's own `-walletrbf` default.
    pub non_replaceable: bool,
}

/// How the recipients that pay a send's fee share it (rose's `fee_split` extension).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BtcFeeSplit {
    /// Core's `subtractfeefrom`: the whole fee, divided equally among the paying recipients.
    #[default]
    Equal,
    /// Each paying recipient pays for its own output's block space at the send's rate
    /// (`output_fee_share`); the sender's change pays everything else - the header, the
    /// inputs, the change output, and any unconfirmed parents the send pays for. A
    /// recipient's charge is then independent of which coins the sender happened to spend.
    Output,
}

/// What a completed send reports: the txid, and Core's `fee_reason` - where the fee rate
/// came from, the second half of `sendtoaddress`/`sendmany`'s `verbose` answer. Core's own
/// strings where rose prices the same way ("PayTxFee set" for an explicit `fee_rate`,
/// "Fallback fee" for the test-network floor); otherwise the source that answered
/// (`estimatesmartfee`, or a `[fees]` tier name on kyoto), since Core's estimator-horizon
/// strings describe a computation rose does not do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcSent {
    pub txid: String,
    pub fee_reason: String,
}

/// Caller-supplied `bumpfee` options the engine honors - wire-friendly primitives, as
/// [`BtcSendOptions`]. `Default` is Core's default bump: the old fee rate plus the wallet's
/// incremental relay fee, or the upstream's estimate when that is higher.
#[derive(Clone, Debug, Default)]
pub struct BtcBumpOptions {
    /// An explicit fee rate for the replacement, in sat/kvB (Core's `fee_rate`, sat/vB at
    /// 3-decimal precision). Must still clear BIP 125's replacement rules against the
    /// original - a higher rate *and* a higher total fee by the incremental relay fee.
    pub fee_rate_sat_per_kvb: Option<u64>,
    /// Core's `replaceable = false`: the replacement stops signalling BIP 125, so it cannot
    /// itself be bumped again.
    pub non_replaceable: bool,
}

/// What a completed `bumpfee` reports - Core's `{txid, origfee, fee}`, the fees in satoshis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcBumped {
    pub txid: String,
    pub orig_fee_sat: u64,
    pub fee_sat: u64,
}

/// A handle to a running Bitcoin wallet actor - the registry's
/// (`crate::wallet::CoinWallet::Bitcoin`) payload, as `WalletHandle` is the Zcash variant's.
#[derive(Clone, Debug)]
pub struct BtcWalletHandle {
    pub name: String,
    pub network: BitcoinNetwork,
    /// Whether the wallet's `keys.toml` holds a seed: false for a watch-only wallet built
    /// from an imported account xpub, so `getwalletinfo` reports `private_keys_enabled`
    /// (and `listunspent` its `spendable`) from the same signal the Zcash side does.
    pub has_seed: bool,
    /// Whether the seed is passphrase-encrypted (see [`BtcActorConfig::encrypted`]): the
    /// wallet starts locked and `walletpassphrase` unlocks it. The live lock state is
    /// [`BtcWalletHandle::unlocked_until`].
    pub encrypted: bool,
    /// The recorded birthday height (`keys.toml`): where a rebuild scans from, and on kyoto
    /// what the recovery floor and anchor resolution are derived from.
    pub birthday: u32,
    /// The birthday as a date (unix seconds of a UTC midnight), when one is known: the
    /// operator's `--birthday` date when `init` kept one for the first sync to refine (see
    /// `WalletStore::birthday_time`), else the day the shipped per-day table places the
    /// birthday height in (mainnet; at or before the block's own time). `None` off-table.
    /// Display only - the actor's own resolution target stays the operator's date alone.
    pub birthday_time: Option<u64>,
    /// The configured chain source, as the log lines name it (`bitcoind host:port`, or the
    /// kyoto peer set); `None` for an offline wallet with no upstream. `/status` reports it
    /// as `server`, beside the Zcash wallets' zebra endpoint.
    pub upstream: Option<String>,
    route: CommandRoute,
    status_rx: watch::Receiver<BtcSyncStatus>,
    /// The actor's seed custody, shared so `walletlock` can zeroize it without waiting on
    /// the command queue (a sync pass can hold the actor for a while). `Some` only for an
    /// encrypted wallet - the only kind `walletlock` acts on - exactly as on the Zcash
    /// `WalletHandle`.
    seed: Option<SharedSeed>,
    /// The unlock's expiry as Core reports it (unix seconds, `0` while locked), published by
    /// the actor on every unlock, lock and relock.
    unlock_rx: watch::Receiver<i64>,
}

/// Where a handle's commands go: the wallet's own actor, or the Bitcoin fleet's actor with
/// the member's index (members are only ever added, so an index stays valid).
#[derive(Clone, Debug)]
enum CommandRoute {
    Actor(mpsc::Sender<BtcCommand>),
    Fleet {
        tx: mpsc::Sender<crate::btc::fleet::FleetCommand>,
        member: usize,
    },
}

impl BtcWalletHandle {
    /// A handle for a Bitcoin fleet member: watch-only, unencrypted, served by the fleet's
    /// actor under the member index `member`.
    pub(crate) fn fleet_member(
        name: String,
        network: BitcoinNetwork,
        birthday: u32,
        upstream: Option<String>,
        tx: mpsc::Sender<crate::btc::fleet::FleetCommand>,
        member: usize,
        status_rx: watch::Receiver<BtcSyncStatus>,
    ) -> BtcWalletHandle {
        // Never published: a member has no seed to unlock.
        let (_, unlock_rx) = watch::channel(0);
        BtcWalletHandle {
            name,
            network,
            has_seed: false,
            encrypted: false,
            birthday,
            birthday_time: crate::btc::birthdays::day_start_for_height(network, birthday),
            upstream,
            route: CommandRoute::Fleet { tx, member },
            status_rx,
            seed: None,
            unlock_rx,
        }
    }

    async fn dispatch<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<T, RpcError>>) -> BtcCommand,
    ) -> Result<T, RpcError> {
        let (tx, rx) = oneshot::channel();
        let sent = match &self.route {
            CommandRoute::Actor(cmd_tx) => cmd_tx.send(make(tx)).await.is_ok(),
            CommandRoute::Fleet { tx: fleet, member } => fleet
                .send(crate::btc::fleet::FleetCommand::Member {
                    member: *member,
                    cmd: make(tx),
                })
                .await
                .is_ok(),
        };
        if !sent {
            return Err(RpcError::misc("wallet actor is not running"));
        }
        rx.await
            .map_err(|_| RpcError::misc("wallet actor dropped the reply"))?
    }

    /// Reveal the next external address (`getnewaddress`).
    pub async fn new_address(&self) -> Result<String, RpcError> {
        self.dispatch(|reply| BtcCommand::NewAddress { reply })
            .await
    }

    pub async fn balance(&self) -> Result<BtcBalance, RpcError> {
        self.dispatch(|reply| BtcCommand::Balance { reply }).await
    }

    pub async fn list_unspent(&self) -> Result<Vec<BtcUtxo>, RpcError> {
        self.dispatch(|reply| BtcCommand::ListUnspent { reply })
            .await
    }

    pub async fn address_info(&self, address: String) -> Result<BtcAddressInfo, RpcError> {
        self.dispatch(|reply| BtcCommand::AddressInfo { address, reply })
            .await
    }

    /// Build, sign, broadcast, and record a send paying `recipients`. Returns the txid and
    /// where the fee rate came from.
    pub async fn send(
        &self,
        recipients: Vec<(String, u64)>,
        options: BtcSendOptions,
    ) -> Result<BtcSent, RpcError> {
        self.dispatch(|reply| BtcCommand::Send {
            recipients,
            options,
            reply,
        })
        .await
    }

    /// Broadcast a caller-built raw transaction (`sendrawtransaction`). Returns the txid.
    /// `max_fee_rate_sat_per_kvb` is Core's `maxfeerate` in sat/kvB, `0` disabling the check
    /// (see `check_raw_tx_fee`).
    pub async fn broadcast(
        &self,
        hex: String,
        max_fee_rate_sat_per_kvb: u64,
    ) -> Result<String, RpcError> {
        self.dispatch(|reply| BtcCommand::Broadcast {
            hex,
            max_fee_rate_sat_per_kvb,
            reply,
        })
        .await
    }

    /// Mark an unconfirmed wallet transaction (and its unconfirmed descendants) abandoned
    /// (`abandontransaction`): its inputs are released for the next send. See
    /// `BtcActor::do_abandon` for the eligibility rules.
    pub async fn abandon_transaction(&self, txid: Txid) -> Result<(), RpcError> {
        self.dispatch(|reply| BtcCommand::AbandonTransaction { txid, reply })
            .await
    }

    /// Replace an unconfirmed own send with a higher-fee version of itself (`bumpfee`). See
    /// `BtcActor::do_bump_fee` for the eligibility rules and the fee arithmetic.
    pub async fn bump_fee(
        &self,
        txid: Txid,
        options: BtcBumpOptions,
    ) -> Result<BtcBumped, RpcError> {
        self.dispatch(|reply| BtcCommand::BumpFee {
            txid,
            options,
            reply,
        })
        .await
    }

    /// Core's `listtransactions` window: the newest `count` visible entries after skipping
    /// `skip` newer ones, oldest first. Each returned record carries only the entries
    /// (`details`) inside the window, so a boundary that falls inside one transaction's
    /// fan-out is honoured exactly as Core does.
    pub async fn list_transactions(
        &self,
        count: usize,
        skip: usize,
    ) -> Result<Vec<BtcTxRecord>, RpcError> {
        self.dispatch(|reply| BtcCommand::ListTransactions { count, skip, reply })
            .await
    }

    /// Every wallet transaction, counted without being built.
    pub async fn tx_count(&self) -> Result<usize, RpcError> {
        self.dispatch(|reply| BtcCommand::TxCount { reply }).await
    }

    /// What a from-seed restore under this wallet's configuration would recover.
    pub async fn recovery(&self) -> Result<BtcRecovery, RpcError> {
        self.dispatch(|reply| BtcCommand::Recovery { reply }).await
    }

    /// The spending policy's readout (`getwalletinfo.spend_policy`): its rules and what
    /// the window has left. `None` when the wallet has no policy.
    pub async fn spend_policy(&self) -> Result<Option<BtcSpendPolicyStatus>, RpcError> {
        self.dispatch(|reply| BtcCommand::SpendPolicy { reply })
            .await
    }

    pub async fn get_transaction(&self, txid: String) -> Result<Option<BtcTxRecord>, RpcError> {
        self.dispatch(|reply| BtcCommand::GetTransaction { txid, reply })
            .await
    }

    /// `listsinceblock`'s data: the transactions above `since` and the next cursor.
    pub async fn since_block(
        &self,
        since: Option<BlockHash>,
        target_confirmations: u32,
    ) -> Result<BtcSinceBlock, RpcError> {
        self.dispatch(|reply| BtcCommand::SinceBlock {
            since,
            target_confirmations,
            reply,
        })
        .await
    }

    /// `estimatesmartfee`'s data: a fee rate in sat/kvB for `target` blocks and the source
    /// that answered, or `None` when the backend has no estimate. `conservative` is Core's
    /// `estimate_mode` (bitcoind honors it; the kyoto fee chain has no modes).
    pub async fn estimate_fee(
        &self,
        target: u16,
        conservative: Option<bool>,
    ) -> Result<Option<(u64, String)>, RpcError> {
        self.dispatch(|reply| BtcCommand::EstimateFee {
            target,
            conservative,
            reply,
        })
        .await
    }

    /// Every revealed receiving address with the outputs that paid it, ascending by index.
    pub async fn received_by_address(&self) -> Result<Vec<BtcAddressReceipts>, RpcError> {
        self.dispatch(|reply| BtcCommand::ReceivedByAddress { reply })
            .await
    }

    /// The wallet's public descriptors (receiving, then change).
    pub async fn descriptors(&self) -> Result<Vec<BtcDescriptor>, RpcError> {
        self.dispatch(|reply| BtcCommand::Descriptors { reply })
            .await
    }

    /// `walletpassphrase`: decrypt the seed for `timeout_secs` seconds. Wrong passphrase is
    /// `-14`, an unencrypted wallet `-15`, a seed that does not derive the wallet's pinned
    /// account `-4` (the wallet stays locked).
    pub async fn unlock(&self, passphrase: Passphrase, timeout_secs: i64) -> Result<(), RpcError> {
        self.dispatch(|reply| BtcCommand::Unlock {
            passphrase,
            timeout_secs,
            reply,
        })
        .await
    }

    /// `walletlock`. The seed is zeroized here first, without waiting on the actor, so it
    /// takes effect even while a sync pass holds the actor; the actor's `Lock` then clears
    /// the relock deadline and answers authoritatively (`-15` for an unencrypted wallet,
    /// which carries no `seed` here and so skips the fast path). Locking twice is a no-op.
    pub async fn lock(&self) -> Result<(), RpcError> {
        if let Some(seed) = &self.seed {
            seed_guard(seed).lock();
        }
        self.dispatch(|reply| BtcCommand::Lock { reply }).await
    }

    /// Bitcoin Core's `getwalletinfo.unlocked_until`: `None` for a wallet that is not
    /// passphrase-encrypted, `Some(0)` while locked, else the unix time the unlock expires.
    /// Reads the seed itself first, so a fast-path `walletlock` reports locked at once.
    pub fn unlocked_until(&self) -> Option<i64> {
        let seed = self.seed.as_ref()?;
        if !seed_guard(seed).is_unlocked() {
            return Some(0);
        }
        Some(*self.unlock_rx.borrow())
    }

    /// The actor's latest published sync status.
    pub fn status(&self) -> BtcSyncStatus {
        self.status_rx.borrow().clone()
    }

    /// A receiver of the actor's published sync status, for a caller that waits on it.
    pub fn subscribe_status(&self) -> watch::Receiver<BtcSyncStatus> {
        self.status_rx.clone()
    }

    /// Whether the wallet's actor task is still servicing commands. False once the task has
    /// ended (a panic, or shutdown): every command then fails with "wallet actor is not
    /// running", and `/readyz` reports the wallet `actor_down` rather than ready on a
    /// status snapshot the dead task can no longer refresh.
    pub fn actor_alive(&self) -> bool {
        match &self.route {
            CommandRoute::Actor(cmd_tx) => !cmd_tx.is_closed(),
            CommandRoute::Fleet { tx, .. } => !tx.is_closed(),
        }
    }

    /// Whether this handle is a Bitcoin fleet member's.
    pub fn is_fleet_member(&self) -> bool {
        matches!(self.route, CommandRoute::Fleet { .. })
    }
}

/// The stored wallet disagrees with what the seed or the pinned account xpub derives, or the
/// seed disagrees with the pin: evidence the wallet database (or `keys.toml`) was replaced.
/// The spawn loop treats this as fatal for the whole node, mirroring
/// `wallet::binding::BindingMismatch` on the Zcash side.
#[derive(Debug)]
pub struct BtcBindingMismatch(pub String);

impl std::fmt::Display for BtcBindingMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "bitcoin wallet database does not match this wallet's keys: {}",
            self.0
        )
    }
}

impl std::error::Error for BtcBindingMismatch {}

/// BDK's default lookahead (25): what a wallet runs on when `[wallets.<name>] lookahead` is
/// unset. Re-exported so the config layer and tests name one number.
pub const DEFAULT_LOOKAHEAD: u32 = bdk_wallet::chain::keychain_txout::DEFAULT_LOOKAHEAD;

/// An `initial_scan` above this draws a warning at spawn: the revealed scripts are matched
/// against every block filter for the wallet's life (over kyoto the whole set is handed to
/// the node; over bitcoind every output meets the index), so the depth should be the
/// issuance high-water mark and no more. Never a cap.
pub const INITIAL_SCAN_WARN_ABOVE: u32 = 10_000;

/// The highest external index a from-seed restore re-derives without further funding: the
/// restore reveals `0..initial_scan` at spawn and the index attributes `lookahead` past the
/// last revealed one, and every payment it finds reveals through that index and moves the
/// window on. With nothing revealed the window is the first `lookahead` indexes, which the
/// same arithmetic gives for `initial_scan = 0`.
///
/// `used` is every paid external index, ascending. A payment moves the window only if the
/// restore can find it, so the walk stops at the first paid index past the window so far:
/// a payment at an index the running wallet issued past the horizon is credited here but
/// missed by the restore, and it must not lead the horizon on. Taking the highest
/// paid index alone reported such a wallet restorable the moment its stranded payment
/// landed.
fn recovery_horizon_for(
    initial_scan: u32,
    used: impl IntoIterator<Item = u32>,
    lookahead: u32,
) -> u32 {
    let reach = |next: u32| next.saturating_add(lookahead).saturating_sub(1);
    let mut horizon = reach(initial_scan);
    for index in used {
        if index > horizon {
            break;
        }
        horizon = horizon.max(reach(index.saturating_add(1)));
    }
    horizon
}

/// What `spawn` needs to bring a Bitcoin wallet up.
pub struct BtcActorConfig {
    pub name: String,
    pub engine_dir: PathBuf,
    pub network: BitcoinNetwork,
    /// The decrypted wallet seed, when the custody model hands it over at startup (the
    /// identity file with `auto_unlock`; never a passphrase-encrypted wallet, which starts
    /// locked). When present it creates a missing wallet database, verifies an existing
    /// one's descriptors (the binding check: a swapped database fails closed instead of
    /// silently serving foreign keys, mirroring `wallet::binding` on the Zcash side), must
    /// derive the pinned xpub, and is kept - `mlock`ed, in a [`SeedKeeper`] - for per-send
    /// signer derivation.
    pub seed: Option<SecretVec<u8>>,
    /// Whether the wallet's `keys.toml` holds a seed at all - distinct from `seed`, which is
    /// absent for a passphrase-encrypted wallet at startup even though the wallet is a
    /// spender. Drives the handle's `has_seed` (and thus watch-only reporting).
    pub wallet_holds_seed: bool,
    /// Whether that seed is passphrase-encrypted (`keys.toml`'s `encryption` marker). Such a
    /// wallet starts locked and `walletpassphrase` decrypts the seed for a while (read from
    /// `keys_path`); sends refuse with `-13` until then.
    pub encrypted: bool,
    /// The wallet's `keys.toml`: where `walletpassphrase` reads the seed ciphertext from, and
    /// where a pre-pin file's account xpub is backfilled the first time the seed is in hand.
    pub keys_path: PathBuf,
    /// The account keys pinned in `keys.toml` (its `xpub`, parsed by the caller for the
    /// wallet's network). Plays the seed's role for everything but signing - creates a
    /// missing database and verifies an existing one's descriptors - whenever the seed is
    /// not in hand: a watch-only wallet, or a passphrase-encrypted one that is locked. With
    /// the seed in hand as well, the seed must derive it. `None` only for a seed wallet's
    /// `keys.toml` written before seed wallets carried the pin; a wallet with neither is
    /// refused at spawn.
    pub imported_keys: Option<AccountKeys>,
    /// The wallet's bitcoind upstream. `None` runs the actor with no sync loop (offline
    /// command service - what the pre-chain-source engine always did, kept for tests).
    pub endpoint: Option<BtcEndpoint>,
    /// The fee-oracle chain (`[fees]`), consulted only on the kyoto backend - a bitcoind
    /// upstream answers with `estimatesmartfee` and never reaches it.
    pub fees: crate::config::FeesConfig,
    /// The opt-in mempool feed (`[mempool]`), run only on the kyoto backend - bitcoind has
    /// a mempool of its own, and `config check` warns when the section is set on one.
    pub mempool: crate::config::MempoolConfig,
    /// The height the block scan starts from on an empty chain state (recorded by init).
    pub birthday: u32,
    /// The operator's `--birthday` date when init could only record it approximately (the
    /// kyoto date path - see `WalletStore::birthday_time`); the kyoto first sync resolves
    /// it to a real `(height, hash)` anchor. `None` everywhere else.
    pub birthday_time: Option<u64>,
    /// How far past the last revealed index of each keychain the wallet derives and
    /// watches (`[wallets.<name>] lookahead`): BDK's lookahead, which on a restore or an
    /// xpub import is the BIP-44 gap limit - the longest run of never-paid addresses the
    /// scan can bridge, since a payment found at an unrevealed index reveals up to it and
    /// pushes the window on. Not persisted; applied at every load.
    pub lookahead: u32,
    /// External indexes `0..N` to reveal once at spawn (`[wallets.<name>] initial_scan`),
    /// so a restore watches a pre-issued address set from its first pass while `lookahead`
    /// stays small; the reveal persists, and `getnewaddress` continues past it. `0` reveals
    /// nothing. The Bitcoin counterpart of `transparent_initial_scan`.
    pub initial_scan: u32,
    /// `[wallets.<name>] allow_sends_without_mempool_view`: let a kyoto wallet whose
    /// database may be missing an earlier instance's unconfirmed sends spend before a
    /// mempool view is established (see [`BtcActor::send_gate`]).
    pub allow_sends_without_mempool_view: bool,
    /// `[wallets.<name>] rebroadcast_received`: let the rebroadcast pass resubmit payments
    /// the wallet only received, as Bitcoin Core's wallet does (see [`rebroadcast_set`]).
    pub rebroadcast_received: bool,
    /// `[wallets.<name>.spend_policy]`: the recipients this wallet may pay and how much it
    /// may move (see [`crate::btc::policy`]). The default is no policy.
    pub spend_policy: crate::config::SpendPolicyConfig,
    /// How often to poll the upstream once caught up (`[sync] interval_secs`).
    pub sync_interval: Duration,
    /// Reconnect backoff bounds (`[backend] reconnect_base_secs`/`reconnect_max_secs`).
    pub reconnect_base: Duration,
    pub reconnect_max: Duration,
    /// Graceful-shutdown signal; the loop exits between passes when it flips true.
    pub shutdown: watch::Receiver<bool>,
}

/// Open (or create) the wallet database and spawn the actor task. Synchronous DB work happens
/// here, before the task starts, so a broken wallet fails the spawn rather than the first
/// command. Returns the handle plus the actor task (awaited at shutdown so the wallet
/// database closes cleanly before the datadir lock is released).
pub fn spawn(
    config: BtcActorConfig,
) -> anyhow::Result<(BtcWalletHandle, tokio::task::JoinHandle<()>)> {
    let BtcActorConfig {
        name,
        engine_dir,
        network,
        seed,
        wallet_holds_seed: has_seed,
        encrypted,
        keys_path,
        imported_keys,
        endpoint,
        fees,
        mempool,
        birthday,
        birthday_time,
        lookahead,
        initial_scan,
        allow_sends_without_mempool_view,
        rebroadcast_received,
        spend_policy,
        sync_interval,
        reconnect_base,
        reconnect_max,
        shutdown,
    } = config;
    // The account's public keys, from whichever source this wallet has in hand: the seed
    // (an auto-unlocked spending wallet) or the pinned xpub (every wallet `init` wrote: a
    // watch-only one, and a locked passphrase-encrypted one). Either is enough to create
    // and to verify the database. With both, the seed must derive the pin - a mismatch
    // means `keys.toml` was assembled from two wallets, the same tampering evidence a
    // swapped database is.
    let seed_keys = seed
        .as_ref()
        .map(|seed| AccountKeys::from_seed(seed, network))
        .transpose()?;
    if let (Some(derived), Some(pinned)) = (&seed_keys, &imported_keys) {
        if derived.export() != pinned.export() {
            return Err(anyhow::Error::new(BtcBindingMismatch(format!(
                "the seed derives the account with fingerprint {} but keys.toml pins one \
                 with fingerprint {} (one of the two was replaced, or they belong to \
                 different wallets)",
                derived.fingerprint, pinned.fingerprint
            ))));
        }
    }
    // A seed wallet's `keys.toml` from before seed wallets carried the pin: record the
    // seed-derived xpub once the database has been verified against it below.
    let backfill_pin = seed_keys
        .as_ref()
        .filter(|_| imported_keys.is_none())
        .map(AccountKeys::export);
    let keys = seed_keys.or(imported_keys);
    let mut persister = Persister::open(&engine_dir)?;
    let mut load = Wallet::load()
        .check_network(keys::network(network))
        .lookahead(lookahead);
    if let Some(keys) = &keys {
        // Assert the stored descriptors against the known ones (seed-derived, or the
        // pinned import); a mismatch fails the load (and thus the spawn) with a descriptor
        // error.
        load = load
            .descriptor(
                KeychainKind::External,
                Some(keys.descriptor(KeychainKind::External)),
            )
            .descriptor(
                KeychainKind::Internal,
                Some(keys.descriptor(KeychainKind::Internal)),
            );
    }
    let wallet = match PersistedWallet::load(&mut persister, load).map_err(|e| {
        match &e {
            // The database was created for a different Bitcoin network than this daemon
            // resolves for the wallet - a configuration change (the `btc_testnet` key, or
            // the daemon's network environment), not tampering. Name the knob and the fix
            // instead of reporting a binding mismatch.
            bdk_wallet::LoadWithPersistError::InvalidChangeSet(
                bdk_wallet::LoadError::Mismatch(bdk_wallet::LoadMismatch::Network {
                    loaded,
                    expected,
                }),
            ) => anyhow::anyhow!(
                "bitcoin wallet database was created for {loaded} but this daemon is \
                 configured for {expected}: restore the previous network settings (the \
                 top-level btc_testnet key selects between testnet3 and testnet4), or point \
                 this wallet at a fresh directory for the new network"
            ),
            // A stored descriptor that disagrees with the seed-derived one is the Bitcoin
            // analog of `wallet::binding::BindingMismatch`: evidence the wallet database was
            // replaced, not an ordinary open failure. Type it so the spawn loop can treat it
            // as fatal for the whole node, exactly as the Zcash binding check is.
            bdk_wallet::LoadWithPersistError::InvalidChangeSet(
                bdk_wallet::LoadError::Mismatch(mismatch),
            ) => anyhow::Error::new(BtcBindingMismatch(format!("{mismatch:?}"))),
            _ => anyhow::Error::new(e),
        }
    })? {
        Some(wallet) => wallet,
        None => {
            let keys = keys.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "wallet database is empty and no key material (a seed or the account \
                     xpub pinned in keys.toml) is available to create it (run `rose init` \
                     for this wallet first)"
                )
            })?;
            let wallet = PersistedWallet::create(
                &mut persister,
                Wallet::create(
                    keys.descriptor(KeychainKind::External),
                    keys.descriptor(KeychainKind::Internal),
                )
                .network(keys.network)
                .lookahead(lookahead),
            )?;
            // A database rebuilt here (`rose rescan`, a wiped datadir) is one whose seed
            // has a past: an earlier instance's unconfirmed sends are not in it.
            persister.save_seed_history(SeedHistory::Unverified)?;
            wallet
        }
    };

    if let Some(xpub) = backfill_pin {
        WalletStore::pin_xpub(&keys_path, &xpub)
            .map_err(|e| anyhow::anyhow!("pin the account xpub in keys.toml: {e:#}"))?;
        info!(
            target: "rose::audit",
            "pinned the wallet's account xpub in keys.toml (pre-existing wallet upgraded); \
             the daemon verifies the wallet database against it whenever the seed is not in \
             hand"
        );
    }

    // The initial scan depth: reveal external indexes `0..initial_scan` the first time the
    // wallet comes up short of it, so the scan - and a kyoto recovery's script set, which
    // bdk_kyoto builds from the last revealed index - covers the operator's pre-issued
    // addresses from the first pass, whatever the lookahead. Persisted like any reveal,
    // so it costs one derivation pass once; the address cursor moves past it, as the
    // Zcash pre-exposure's does.
    let mut wallet = wallet;
    if let Some(target) = initial_scan.checked_sub(1) {
        let revealed = wallet
            .spk_index()
            .last_revealed_index(KeychainKind::External);
        if revealed.is_none_or(|r| r < target) {
            if initial_scan > INITIAL_SCAN_WARN_ABOVE {
                warn!(
                    initial_scan,
                    "a wide initial_scan: every one of these scripts is matched against \
                     every block filter for the wallet's life; set it to the issuance \
                     high-water mark, not above"
                );
            }
            let revealed_now = wallet
                .reveal_addresses_to(KeychainKind::External, target)
                .count();
            wallet.persist(&mut persister).map_err(|e| {
                anyhow::anyhow!("persist the initial scan's revealed addresses: {e:#}")
            })?;
            info!(
                initial_scan,
                from = revealed.map_or(0, |r| r + 1),
                revealed = revealed_now,
                "revealed the external addresses below initial_scan for the scan to watch"
            );
        }
    }

    // The recorded birthday anchor, when one exists (written by init against a bitcoind, or
    // by an earlier kyoto first sync's resolution): what lets a kyoto first scan start at
    // the birthday instead of the shipped floor. An unparseable stored hash is treated as
    // absent - the floor path re-resolves and rewrites it - never as fatal.
    let birthday_anchor = match persister.load_birthday_anchor() {
        Ok(anchor) => anchor.and_then(|(height, hash)| match hash.parse() {
            Ok(hash) => Some((height, hash)),
            Err(e) => {
                warn!(height, "ignoring unparseable recorded birthday anchor: {e}");
                None
            }
        }),
        Err(e) => {
            warn!("could not read the recorded birthday anchor: {e:#}");
            None
        }
    };
    // A kyoto rescan left pending by an earlier run (see `BtcActor::rescan_from`): the
    // first connection resumes the discovery loop from it. Unreadable is treated as
    // absent, like the anchor; the loss is the band below the tip, so it is said loudly.
    let rescan_from = match persister.load_rescan() {
        Ok(rescan) => rescan.and_then(|(height, hash)| match hash.parse() {
            Ok(hash) => Some(bdk_kyoto::HashCheckpoint::new(height, hash)),
            Err(e) => {
                warn!(
                    height,
                    "ignoring an unparseable pending rescan checkpoint ({e}); addresses \
                     revealed past the last scan's script set may hold unseen funds - rescan"
                );
                None
            }
        }),
        Err(e) => {
            warn!("could not read the pending rescan: {e:#}");
            None
        }
    };

    if encrypted {
        info!("bitcoin wallet is passphrase-encrypted; locked until walletpassphrase");
    }
    let mut keeper = SeedKeeper::locked();
    if let Some(seed) = seed {
        keeper.set(seed);
    }
    let seed: SharedSeed = Arc::new(std::sync::Mutex::new(keeper));
    let handle_seed = encrypted.then(|| seed.clone());
    let (unlock_tx, unlock_rx) = watch::channel(0);
    let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_BUFFER);
    // The persisted seed history (`SeedHistory`): what decides whether the send gate arms
    // (`history_unknown_at_start` below) and what the status reports as `send_gate.history`.
    let seed_history = persister.seed_history()?;
    // The status before the actor runs: no connection yet, so the gate reports the refusal
    // a send would get.
    let (status_tx, status_rx) = watch::channel(status_of(
        &wallet,
        BtcConnState::Down,
        birthday_anchor.as_ref(),
        None,
        None,
        None,
        send_gate_status_of(
            Err(RpcError::new(codes::RPC_WALLET_ERROR, NO_UPSTREAM)),
            None,
            seed_history,
            allow_sends_without_mempool_view,
        ),
    ));
    let span = info_span!("wallet", name = %name);
    // An accepted double-spend risk is said out loud at every start, whatever the backend
    // or the database's history, so it cannot sit unnoticed in a config file. Before the
    // actor's span exists, so the wallet rides as a field.
    if allow_sends_without_mempool_view {
        let kyoto = matches!(endpoint, Some(BtcEndpoint::Kyoto(_)));
        warn!(
            target: "rose::audit",
            wallet = %name,
            "{}",
            sends_without_mempool_view_warning(kyoto)
        );
    }
    if rebroadcast_received {
        warn!(target: "rose::audit", wallet = %name, "{REBROADCAST_RECEIVED_WARNING}");
    }
    let spend_policy = SpendPolicy::from_config(&spend_policy, keys::network(network))
        .map_err(|e| anyhow::anyhow!("wallet '{name}': [wallets.{name}.spend_policy]: {e:#}"))?;
    if let Some(policy) = &spend_policy {
        info!(
            target: "rose::audit",
            wallet = %name,
            allow_recipients = ?policy.allow_count(),
            max_per_transaction_sat = ?policy.max_per_transaction_sat(),
            max_per_day_sat = ?policy.max_per_day_sat(),
            window_blocks = crate::btc::policy::WINDOW_BLOCKS,
            "spending policy in force: sends outside it are refused, and sendrawtransaction \
             refuses new spends of this wallet's coins"
        );
    }
    let upstream = endpoint.as_ref().map(BtcEndpoint::describe);
    let wallet_never_synced = wallet.latest_checkpoint().height() == 0;
    let history_unknown = history_unknown_at_start(seed_history, wallet_never_synced);
    let reads = WalletReads::new(lookahead, initial_scan, spend_policy.is_some());
    let actor = BtcActor {
        wallet,
        persister,
        seed,
        watch_only: !has_seed,
        encrypted,
        unlock_until: None,
        unlock_tx,
        keys_path,
        network,
        endpoint,
        fees,
        mempool,
        feed: None,
        feed_status: None,
        feed_held: HashSet::new(),
        feed_pending_evictions: HashMap::new(),
        feed_ready: false,
        seed_history,
        warned_no_bloom: false,
        mempool_rebuild: if history_unknown {
            MempoolRebuild::AwaitingTip
        } else {
            MempoolRebuild::NotNeeded
        },
        allow_sends_without_mempool_view,
        rebroadcast_received,
        spend_policy,
        birthday,
        birthday_time,
        birthday_anchor,
        birthday_block_time: None,
        conn: None,
        catch_up: None,
        at_tip: false,
        backoff: Backoff::new(reconnect_base, reconnect_max),
        reconnect_base,
        reconnect_max,
        next_attempt: Instant::now(),
        reconnect_warned: false,
        header_sync_failures: 0,
        rescan_from,
        rebroadcast_tip: None,
        node_mempool: None,
        rebroadcast_rejections: HashMap::new(),
        unconfirmed_since: HashMap::new(),
        reads,
        fee_samples: Default::default(),
        sync_interval,
        status_tx,
        cmd_rx,
        shutdown,
    };
    let task = tokio::spawn(actor.run().instrument(span));
    Ok((
        BtcWalletHandle {
            name,
            network,
            has_seed,
            encrypted,
            birthday,
            birthday_time: birthday_time
                .or_else(|| crate::btc::birthdays::day_start_for_height(network, birthday)),
            upstream,
            route: CommandRoute::Actor(cmd_tx),
            status_rx,
            seed: handle_seed,
            unlock_rx,
        },
        task,
    ))
}

/// A live upstream connection, in whichever dialect the endpoint resolved to. Dropped (and
/// rebuilt on reconnect) after any transport error.
///
/// The two variants are shaped by their protocols and share no state: bitcoind is a blocking
/// pull whose position lives in the emitter, kyoto an async push whose updates arrive over a
/// channel its own task feeds. What *is* shared - whether the last pass reached tip - lives on
/// the actor as [`BtcActor::at_tip`], since both dialects report it and neither owns it.
// One instance per actor, never in a collection - the same reasoning `chain::AnySource`
// records for the Zcash side, where boxing the larger variant would buy indirection and no
// memory.
#[allow(clippy::large_enum_variant)]
enum Conn {
    Bitcoind {
        rpc: BitcoindRpc,
        /// The block emitter - `None` while it is out on a thread running its mempool pass
        /// (`mempool` then holds the channel it comes back on).
        emitter: Option<BitcoindEmitter>,
        mempool: Option<std::sync::mpsc::Receiver<MempoolPass>>,
    },
    Kyoto(KyotoConn),
}

pub(crate) type BitcoindEmitter = Emitter<Arc<bdk_bitcoind_rpc::bitcoincore_rpc::Client>>;

/// What the mempool-pass thread hands back: the emitter it borrowed and the pass's result.
pub(crate) type MempoolPass = (
    BitcoindEmitter,
    Result<bdk_bitcoind_rpc::MempoolEvent, bdk_bitcoind_rpc::bitcoincore_rpc::Error>,
);

/// How a bounded block pull ended.
enum BlockPull {
    /// Blocks applied; the node has more.
    More(usize),
    /// Blocks applied and the emitter ran dry: the tip is reached.
    AtTip(usize),
    Failed(anyhow::Error),
}

struct BtcActor {
    wallet: PersistedWallet<Persister>,
    persister: Persister,
    /// The decrypted seed while the wallet holds it: from startup for an auto-unlocked
    /// identity-file wallet, between `walletpassphrase` and the relock for an encrypted one.
    /// Shared with the handle of an encrypted wallet for `walletlock`'s fast path.
    seed: SharedSeed,
    /// True for a wallet with no seed on disk at all (an imported-xpub watch-only wallet),
    /// as opposed to one whose seed is merely absent right now: the send refusal names the
    /// right one of the two.
    watch_only: bool,
    /// Whether the seed is passphrase-encrypted, so `walletpassphrase`/`walletlock` apply.
    encrypted: bool,
    /// When the current unlock expires; `None` while locked (or never encrypted).
    /// Re-running `walletpassphrase` overwrites it; `walletlock` clears it.
    unlock_until: Option<Instant>,
    /// Publishes [`Self::unlock_until`] as Core reports it, for the handle.
    unlock_tx: watch::Sender<i64>,
    /// See [`BtcActorConfig::keys_path`].
    keys_path: PathBuf,
    network: BitcoinNetwork,
    endpoint: Option<BtcEndpoint>,
    /// See [`BtcActorConfig::fees`].
    fees: crate::config::FeesConfig,
    /// See [`BtcActorConfig::mempool`].
    mempool: crate::config::MempoolConfig,
    /// The running mempool feed, started once at actor start when the wallet is kyoto-backed
    /// and `[mempool]` names a source with an endpoint for this network; lives for the
    /// actor's life (its own task redials with backoff), independent of `conn`.
    feed: Option<MempoolFeed>,
    /// The feed's reported state, `Some` exactly when [`Self::feed`] is.
    feed_status: Option<MempoolFeedStatus>,
    /// Wallet transactions the feed has reported as held by the server's mempool and not
    /// since removed: the rebroadcast pass skips them, the way the bitcoind pass skips what
    /// that node holds. Pruned to the unconfirmed set on every delta.
    feed_held: HashSet<Txid>,
    /// `removed` txids the wallet held unconfirmed when the feed reported them gone, with
    /// when. **Deferred** to the next sync pass that reaches tip: the server also drops a
    /// transaction from its mempool when a block mines it, and the filter scan can trail
    /// that by a minute, so evicting on arrival would briefly un-count a payment that has in
    /// fact just confirmed. Settled by [`Self::settle_feed_evictions`]: still unconfirmed
    /// once the scan has caught up means genuinely evicted.
    feed_pending_evictions: HashMap<Txid, u64>,
    /// Whether the mempool view is established: a snapshot-taking feed has applied a
    /// snapshot that counts (see [`MempoolRebuild`]) since it last connected. Kyoto sends
    /// wait on it ([`Self::send_gate`]); cleared whenever the feed (re)connects or drops.
    feed_ready: bool,
    /// The persisted seed history this start read, kept for the status (`send_gate.history`)
    /// and moved to `Verified` when a view is established.
    seed_history: Option<SeedHistory>,
    /// Whether the no-NODE_BLOOM warning was logged this actor life (once, not per redial).
    warned_no_bloom: bool,
    /// Where a wallet that started with no history stands in rebuilding its view of its own
    /// unconfirmed transactions.
    mempool_rebuild: MempoolRebuild,
    birthday: u32,
    /// See [`BtcActorConfig::birthday_time`].
    birthday_time: Option<u64>,
    /// The recorded (or just-resolved) birthday anchor a kyoto first scan starts from -
    /// loaded from the engine database at spawn, updated in place when the resolution task
    /// delivers one mid-sync.
    birthday_anchor: Option<(u32, bdk_wallet::bitcoin::BlockHash)>,
    /// See [`BtcSyncStatus::birthday_block_time`]; resolved once per actor life, on the
    /// first connection that can answer, and kept across reconnects.
    birthday_block_time: Option<u64>,
    conn: Option<Conn>,
    /// The catch-up the current connection runs (see [`BtcSyncStatus::scan`]): set at
    /// connect, advanced by each pass, dropped with the connection.
    catch_up: Option<ScanProgress>,
    /// Whether the last sync pass reached the upstream's tip (drives Ready vs Syncing).
    at_tip: bool,
    backoff: Backoff,
    /// The backoff bounds, kept for the feed's own task (it redials independently).
    reconnect_base: Duration,
    reconnect_max: Duration,
    next_attempt: Instant,
    /// WARN once per outage, then DEBUG (the logging convention for reconnect streams).
    reconnect_warned: bool,
    /// Kyoto only: header-sync failures since the last delivered update. Each one deepens
    /// the next redial's restart checkpoint (`kyoto::resync_depth`), so a fork the light
    /// client cannot reorg onto from 7 blocks back is retried from further down the
    /// wallet's own chain rather than from the same stale tip forever.
    header_sync_failures: u32,
    /// Kyoto only: a pending rescan, the checkpoint the next connection rebuilds the light
    /// client from with a wider script set because the last one's scan revealed addresses
    /// past the scripts it watched (`kyoto::ScriptWatch::rescan_from`). Loaded from the
    /// engine database at spawn and kept there until an applied update needs none, so a
    /// restart mid-loop resumes it; the wallet reports `Syncing` while one is pending.
    rescan_from: Option<bdk_kyoto::HashCheckpoint>,
    /// The wallet tip the last rebroadcast pass ran at; `None` until the first pass after a
    /// (re)connect. A pass runs when a sync pass reaches a tip that differs, which makes
    /// the cadence one attempt per new block plus one per reconnect.
    rebroadcast_tip: Option<BlockHash>,
    /// What the upstream's mempool held at the last pass that reached tip: `Some` over
    /// bitcoind (the emitter's mempool pass fetches the whole set), `None` over kyoto, which
    /// has no mempool view. The three-way answer the rebroadcast pass filters on - a
    /// transaction known to be held is skipped, an unknown one is resubmitted.
    node_mempool: Option<HashSet<Txid>>,
    /// The last rejection each unconfirmed send drew from bitcoind, for WARN-once logging
    /// (a repeat of the same verdict drops to DEBUG). Pruned to the current candidate set.
    rebroadcast_rejections: HashMap<Txid, String>,
    /// See [`BtcActorConfig::allow_sends_without_mempool_view`]; read by [`Self::send_gate`].
    allow_sends_without_mempool_view: bool,
    /// See [`BtcActorConfig::rebroadcast_received`]; read by [`Self::rebroadcast_candidates`].
    rebroadcast_received: bool,
    /// See [`BtcActorConfig::spend_policy`]; `None` is no policy. Enforced by
    /// [`Self::enforce_spend_policy`] on every built transaction before it is signed.
    spend_policy: Option<SpendPolicy>,
    /// Kyoto only: the wallet tip at which each once-confirmed received transaction was
    /// first seen unconfirmed again - a reorg unwound it - for [`BtcActor::expire_reorged_receives`].
    unconfirmed_since: HashMap<Txid, u32>,
    /// The read path's caches and the recovery knobs it reports, see [`WalletReads`].
    reads: WalletReads,
    /// Kyoto only: the peer fee tier's block samples (`crate::btc::fee_samples`), kept
    /// across reconnects; each connection's sampler and estimate refresh them against its
    /// own header chain.
    fee_samples: crate::btc::kyoto::SharedFeeSamples,
    sync_interval: Duration,
    status_tx: watch::Sender<BtcSyncStatus>,
    cmd_rx: mpsc::Receiver<BtcCommand>,
    shutdown: watch::Receiver<bool>,
}

pub(crate) fn status_of(
    wallet: &Wallet,
    conn_state: BtcConnState,
    birthday_anchor: Option<&(u32, bdk_wallet::bitcoin::BlockHash)>,
    birthday_block_time: Option<u64>,
    scan: Option<&ScanProgress>,
    mempool_feed: Option<&MempoolFeedStatus>,
    send_gate: SendGateStatus,
) -> BtcSyncStatus {
    let cp = wallet.latest_checkpoint();
    BtcSyncStatus {
        conn_state,
        synced_height: cp.height(),
        synced_hash: cp.hash().to_string(),
        birthday_anchor: birthday_anchor.map(|(height, hash)| (*height, hash.to_string())),
        birthday_block_time,
        scan: scan.cloned(),
        mempool_feed: mempool_feed.cloned(),
        send_gate,
    }
}

/// `estimatesmartfee` from a bitcoind, at `target` in the requested mode, with the
/// test-network flat-curve rule (see [`crate::btc::chain::fee_curve_is_flat`]). Blocking.
pub(crate) fn bitcoind_fee_estimate(
    rpc: &BitcoindRpc,
    network: BitcoinNetwork,
    target: u16,
    conservative: Option<bool>,
) -> anyhow::Result<Option<bdk_wallet::bitcoin::FeeRate>> {
    let rate = rpc.estimate_fee_rate_blocking(target, conservative)?;
    // A test network's estimator can be broken while staying under the
    // sanity ceiling (testnet4: 361 sat/vB at every target). A
    // flat curve there is "no estimate", which the send's test-network
    // fallback prices at 1 sat/vB. Mainnet keeps its answer: a missing
    // estimate there refuses the send, and its estimator is sane.
    if rate.is_none() || network == BitcoinNetwork::Main {
        return Ok(rate);
    }
    use crate::btc::chain::{fee_curve_is_flat, FEE_CURVE_LONG_TARGET, FEE_CURVE_SHORT_TARGET};
    let short = rpc.estimate_fee_rate_blocking(FEE_CURVE_SHORT_TARGET, conservative)?;
    let long = rpc.estimate_fee_rate_blocking(FEE_CURVE_LONG_TARGET, conservative)?;
    if let (Some(short), Some(long)) = (short, long) {
        if fee_curve_is_flat(short, long) {
            warn!(
                short_sat_per_kwu = short.to_sat_per_kwu(),
                long_sat_per_kwu = long.to_sat_per_kwu(),
                "the node's fee estimate is flat across targets, which a \
                 working estimator never is above the floor; treating it as \
                 no estimate on this test network"
            );
            return Ok(None);
        }
    }
    Ok(rate)
}

/// The feed's next event, or never when there is no feed - so the actor's idle `select!`
/// can name the branch unconditionally (its guard skips it when `feed` is `None`).
async fn feed_next(feed: &mut Option<MempoolFeed>) -> Option<FeedEvent> {
    match feed {
        Some(feed) => feed.next().await,
        None => std::future::pending().await,
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What the read path answers from between two changes to the wallet: everything that
/// takes a canonicalization of the transaction graph, taken once.
///
/// BDK's canonicalization (`list_canonical_txs`, behind `Wallet::transactions`,
/// `list_unspent` and `get_tx`) asks the local chain whether each anchored transaction's
/// block is in it, and `CheckPoint::get` walks the checkpoint chain from the tip, so one
/// pass costs transactions times checkpoints: 70 ms at 2,000 receives in 2,000 blocks,
/// seconds at 10,000, and the wallet's chain is dense (every applied block is a
/// checkpoint). `getbalance` took two or three such passes per call and `listunspent` one
/// per output on top (`get_tx` for the coinbase flag) - 157 s at 10,000 outputs on the
/// enclave's two hyperthreads, on the actor, holding the sync loop and every send.
/// This view is built lazily on the first read after a change
/// ([`BtcActor::read_view`]) and dropped at every site that changes the wallet
/// ([`BtcActor::wallet_changed`]), so a wallet that receives a block every ten minutes
/// pays the pass once per block however often it is polled, and a send prices its inputs
/// from the same view.
struct ReadView {
    /// The canonical, relevant transactions, counted (`getwalletinfo.txcount`).
    tx_count: usize,
    /// The transactions the wallet funded - Core's trust rule for an unconfirmed output
    /// (trusted iff created by the wallet's own transaction: change, a self-payment),
    /// never by a foreign sender's unconfirmed payment. Behind both `getbalance`'s
    /// `trusted_pending` and `listunspent`'s `safe`, so the two cannot disagree.
    funded: HashSet<Txid>,
    /// The unspent outputs, exactly as `Wallet::list_unspent` lists them (the differential
    /// test `read_view_matches_bdk` pins that): a recorded wallet output of a canonical
    /// transaction that no canonical transaction spends, in the index's order.
    unspent: Vec<bdk_wallet::LocalOutput>,
    /// Every canonical transaction the wallet funded with a payment to a script outside
    /// it, and what it paid there: the history the spending policy's window counts
    /// ([`crate::btc::policy::window_total`]). Built in the same pass, so the policy costs
    /// a send no canonicalization of its own.
    outflows: Vec<Outflow>,
}

/// One pass over the canonical transactions, see [`ReadView`].
///
/// The unspent set is computed the way `TxGraph::filter_chain_unspents` computes it: over
/// the index's *recorded* outpoints (`KeychainTxOutIndex::outpoints`, what was indexed when
/// each transaction was inserted), kept when their transaction is canonical and no
/// canonical transaction spends them. Not over the canonical transactions' outputs matched
/// against the index as it now stands: an output whose address was revealed only after its
/// transaction was inserted is in the second set and not the first, and BDK's coin
/// selection works from the first, so a balance that counted it would be one a send could
/// not spend.
///
/// `outflows` is filled only when the wallet has a spending policy to read it
/// (`with_outflows`), so a wallet without one pays nothing for it.
fn build_read_view(wallet: &Wallet, with_outflows: bool) -> ReadView {
    let mut tx_count = 0;
    let mut funded = HashSet::new();
    let mut spent = HashSet::new();
    let mut canonical = HashMap::new();
    let mut outflows = Vec::new();
    for wtx in wallet.transactions() {
        tx_count += 1;
        let txid = wtx.tx_node.txid;
        let tx = &wtx.tx_node.tx;
        if wallet.sent_and_received(tx).0 > Amount::ZERO {
            funded.insert(txid);
            let paid_sat = if with_outflows {
                external_paid_sat(wallet, tx)
            } else {
                0
            };
            if paid_sat > 0 {
                outflows.push(Outflow {
                    txid,
                    height: match &wtx.chain_position {
                        bdk_wallet::chain::ChainPosition::Confirmed { anchor, .. } => {
                            Some(anchor.block_id.height)
                        }
                        bdk_wallet::chain::ChainPosition::Unconfirmed { .. } => None,
                    },
                    paid_sat,
                });
            }
        }
        // A spend of a wallet output is relevant, so the relevant set holds every
        // canonical spend (BDK's filter walks all canonical transactions for the same).
        if !tx.is_coinbase() {
            spent.extend(tx.input.iter().map(|input| input.previous_output));
        }
        canonical.insert(txid, (Arc::clone(tx), wtx.chain_position));
    }
    // A funded transaction the wallet stopped tracking - abandoned (over kyoto the wallet
    // cannot see whether peers still hold it), or retired on a node's rejection - may yet
    // confirm, as long as no transaction the wallet holds spends one of its inputs. Until
    // one does, it counts toward the policy's window as unconfirmed: otherwise
    // `abandontransaction` followed by a fresh send would let both confirm past the cap.
    // A send (a self-send included) that spends any of its inputs releases it, as does a
    // bump's replacement for its original.
    if with_outflows {
        for node in wallet.tx_graph().full_txs() {
            let tx = &node.tx;
            if canonical.contains_key(&node.txid)
                || tx.is_coinbase()
                || tx.input.iter().any(|i| spent.contains(&i.previous_output))
                || wallet.sent_and_received(tx.as_ref()).0 == Amount::ZERO
            {
                continue;
            }
            let paid_sat = external_paid_sat(wallet, tx);
            if paid_sat > 0 {
                outflows.push(Outflow {
                    txid: node.txid,
                    height: None,
                    paid_sat,
                });
            }
        }
    }
    let unspent = wallet
        .spk_index()
        .outpoints()
        .iter()
        .filter(|(_, outpoint)| !spent.contains(outpoint))
        .filter_map(|((keychain, derivation_index), outpoint)| {
            let (tx, chain_position) = canonical.get(&outpoint.txid)?;
            let txout = tx.output.get(outpoint.vout as usize)?.clone();
            Some(bdk_wallet::LocalOutput {
                outpoint: *outpoint,
                txout,
                keychain: *keychain,
                is_spent: false,
                derivation_index: *derivation_index,
                chain_position: *chain_position,
            })
        })
        .collect();
    ReadView {
        tx_count,
        funded,
        unspent,
        outflows,
    }
}

/// The read path's state beside a wallet: the [`ReadView`] cache, the `listunspent.desc`
/// memo, and the two recovery knobs the readouts report. One per wallet, so every read
/// handler below is a function of a `&Wallet` and this - the wallet actor holds one, and
/// any other owner of a `Wallet` serves the same reads by holding one beside it.
pub(crate) struct WalletReads {
    /// The read path's cache, see [`ReadView`]: built on the first read after a change,
    /// emptied by [`WalletReads::changed`].
    read_view: std::cell::OnceCell<ReadView>,
    /// `listunspent.desc` per key, memoized for the wallet's life: a descriptor at an index
    /// never changes, and deriving one is a secp derivation plus a miniscript parse -
    /// the per-output cost that remained on `listunspent` once the view existed (150 us
    /// an output, 1.5 s per call at 10,000). Bounded by the indexes ever listed.
    descriptors: std::cell::RefCell<HashMap<(KeychainKind, u32), Option<String>>>,
    /// Whether the view collects [`ReadView::outflows`]: only a spending policy reads them.
    with_outflows: bool,
    /// See [`BtcActorConfig::lookahead`]; needed again whenever the wallet is reloaded.
    pub(crate) lookahead: u32,
    /// See [`BtcActorConfig::initial_scan`]; the floor of the recovery horizon.
    pub(crate) initial_scan: u32,
}

impl WalletReads {
    pub(crate) fn new(lookahead: u32, initial_scan: u32, with_outflows: bool) -> WalletReads {
        WalletReads {
            read_view: std::cell::OnceCell::new(),
            descriptors: std::cell::RefCell::new(HashMap::new()),
            with_outflows,
            lookahead,
            initial_scan,
        }
    }

    /// The view of `wallet` (see [`ReadView`]), built on first use since the last change.
    fn view(&self, wallet: &Wallet) -> &ReadView {
        self.read_view
            .get_or_init(|| build_read_view(wallet, self.with_outflows))
    }

    /// Forget the view: the wallet changed. Called at every site that applies a block, an
    /// update, a sighting or an eviction, or swaps the wallet; a reveal alone changes
    /// nothing the view holds.
    pub(crate) fn changed(&mut self) {
        self.read_view.take();
    }

    /// See [`BtcRecovery`].
    pub(crate) fn recovery(&self, wallet: &Wallet) -> BtcRecovery {
        let index = wallet.spk_index();
        let issued_through = index.last_revealed_index(KeychainKind::External);
        // `keychain_outpoints` is ascending by index (one entry per output, so a reused
        // address repeats, which the walk tolerates).
        let horizon = recovery_horizon_for(
            self.initial_scan,
            index
                .keychain_outpoints(KeychainKind::External)
                .map(|(i, _)| i),
            self.lookahead,
        );
        BtcRecovery {
            initial_scan: self.initial_scan,
            lookahead: self.lookahead,
            horizon,
            issued_through,
            restorable: issued_through.is_none_or(|issued| issued <= horizon),
        }
    }

    /// `getnewaddress`: reveal the next external address. The caller persists the reveal.
    pub(crate) fn reveal_next_address(&self, wallet: &mut Wallet) -> bdk_wallet::AddressInfo {
        // The horizon before the reveal: the reveal itself does not move it (only
        // `initial_scan` and funding do), so an index past it is one a from-seed
        // restore under today's configuration does not re-derive. The funds are
        // not lost - the seed controls them, and a restore with `initial_scan`
        // raised past the index finds them - but the configuration has to say so
        // before a restore relies on it, which is what the warning is for.
        let horizon = self.recovery(wallet).horizon;
        let address = wallet.reveal_next_address(KeychainKind::External);
        if address.index > horizon {
            warn!(
                target: "rose::audit",
                index = address.index,
                horizon,
                "issued an address past the recovery horizon: a restore from seed \
                 under the current configuration does not look there, so funds \
                 received at it would be missed by such a restore until \
                 [wallets.<name>] initial_scan is raised past this index. Raise it \
                 now, in the configuration a restore will run with (preferred over a \
                 wide lookahead: a floor is derived once, the lookahead costs every \
                 block)"
            );
        }
        address
    }

    /// `getbalances`' buckets. Every bucket on Core's rules, from the same unspent set
    /// `listunspent` reports: confirmed/immature split on Core's maturity
    /// ([`coinbase_immature`] - BDK calls a coinbase mature one block earlier), and
    /// trusted/untrusted on Core's trust rule ([`ReadView::funded`]: an unconfirmed output
    /// is trusted iff the wallet funded its transaction), which is also what
    /// `listunspent.safe` says. BDK's own `balance()` trusts the internal keychain
    /// instead, so an unconfirmed self-payment to an external address read `safe: true` in
    /// one and `untrusted_pending` in the other.
    pub(crate) fn balance(&self, wallet: &Wallet) -> BtcBalance {
        let view = self.view(wallet);
        let mut balance = BtcBalance::default();
        for output in &view.unspent {
            let value = output.txout.value.to_sat();
            let bucket = match &output.chain_position {
                bdk_wallet::chain::ChainPosition::Confirmed { .. } => {
                    if coinbase_immature(wallet, output) {
                        &mut balance.immature
                    } else {
                        &mut balance.confirmed
                    }
                }
                bdk_wallet::chain::ChainPosition::Unconfirmed { .. } => {
                    if view.funded.contains(&output.outpoint.txid) {
                        &mut balance.trusted_pending
                    } else {
                        &mut balance.untrusted_pending
                    }
                }
            };
            *bucket += value;
        }
        balance
    }

    /// `listunspent`, from the view.
    pub(crate) fn list_unspent(&self, wallet: &Wallet) -> Vec<BtcUtxo> {
        let network = wallet.network();
        let tip = wallet.latest_checkpoint().height();
        let view = self.view(wallet);
        view.unspent
            .iter()
            .map(|output| {
                let confirmations = match &output.chain_position {
                    bdk_wallet::chain::ChainPosition::Confirmed { anchor, .. } => {
                        u64::from(tip.saturating_sub(anchor.block_id.height)) + 1
                    }
                    bdk_wallet::chain::ChainPosition::Unconfirmed { .. } => 0,
                };
                let immature = coinbase_immature(wallet, output);
                let coinbase = is_coinbase(wallet, output.outpoint.txid);
                let desc = self.cached_descriptor(wallet, output.keychain, output.derivation_index);
                BtcUtxo {
                    txid: output.outpoint.txid.to_string(),
                    vout: output.outpoint.vout,
                    amount_sat: output.txout.value.to_sat(),
                    address: Address::from_script(output.txout.script_pubkey.as_script(), network)
                        .ok()
                        .map(|a| a.to_string()),
                    change: output.keychain == KeychainKind::Internal,
                    confirmations,
                    trusted: confirmations > 0 || view.funded.contains(&output.outpoint.txid),
                    coinbase,
                    immature,
                    script_pubkey: output.txout.script_pubkey.to_hex_string(),
                    desc,
                }
            })
            .collect()
    }

    /// `getwalletinfo.txcount`, from the view.
    pub(crate) fn tx_count(&self, wallet: &Wallet) -> usize {
        self.view(wallet).tx_count
    }

    /// [`inferred_descriptor`], memoized (see [`WalletReads::descriptors`]).
    fn cached_descriptor(
        &self,
        wallet: &Wallet,
        keychain: KeychainKind,
        index: u32,
    ) -> Option<String> {
        self.descriptors
            .borrow_mut()
            .entry((keychain, index))
            .or_insert_with(|| inferred_descriptor(wallet, keychain, index))
            .clone()
    }
}

/// Whether `txid` is a coinbase transaction: a graph lookup, not `Wallet::get_tx`, which
/// canonicalizes the whole graph to find one transaction (every caller here already holds
/// a canonical output of it).
fn is_coinbase(wallet: &Wallet, txid: Txid) -> bool {
    wallet
        .tx_graph()
        .get_tx(txid)
        .is_some_and(|tx| tx.is_coinbase())
}

/// Core's coinbase maturity rule, for the read path: a reward is immature until its
/// block has `COINBASE_MATURITY` blocks on top of it - `GetBlocksToMaturity` is
/// `COINBASE_MATURITY + 1 - depth`, so mature at 101 confirmations, immature at 100.
/// BDK's `balance()` (`bdk_chain::ChainPosition::is_confirmed_and_spendable`) calls it
/// mature one block earlier (a spend could enter the *next* block), so the actor
/// applies this rule itself on `listunspent` and the balance split rather than
/// inheriting a `getbalances` that disagrees with Core by a block. An unconfirmed
/// coinbase cannot exist.
fn coinbase_immature(wallet: &Wallet, output: &bdk_wallet::LocalOutput) -> bool {
    let bdk_wallet::chain::ChainPosition::Confirmed { anchor, .. } = &output.chain_position else {
        return false;
    };
    let tip = wallet.latest_checkpoint().height();
    let depth = tip.saturating_sub(anchor.block_id.height) + 1;
    depth <= COINBASE_MATURITY && is_coinbase(wallet, output.outpoint.txid)
}

/// `getaddressinfo`'s wallet half: whether `address` is the wallet's, and where it derives.
pub(crate) fn address_info(wallet: &Wallet, address: &str) -> Result<BtcAddressInfo, RpcError> {
    match Address::from_str(address).and_then(|a| a.require_network(wallet.network())) {
        Ok(address) => {
            let spk = address.script_pubkey();
            let derivation = wallet.derivation_of_spk(spk.clone());
            Ok(BtcAddressInfo {
                is_mine: wallet.is_mine(spk),
                derivation: derivation
                    .map(|(keychain, index)| (keychain == KeychainKind::Internal, index)),
                key: derivation.and_then(|(keychain, index)| key_origin(wallet, keychain, index)),
            })
        }
        Err(_) => Err(RpcError::invalid_address_or_key(format!(
            "Invalid Bitcoin address: {address}"
        ))),
    }
}

/// `gettransaction`'s wallet half: the record for `txid`, `None` when the wallet holds no
/// such transaction.
pub(crate) fn get_transaction(
    wallet: &Wallet,
    txid: &str,
) -> Result<Option<BtcTxRecord>, RpcError> {
    match Txid::from_str(txid) {
        Ok(txid) => Ok(wallet.get_tx(txid).map(|wtx| tx_entry(wallet, &wtx, true))),
        Err(_) => Err(RpcError::invalid_address_or_key(format!(
            "Invalid txid: {txid}"
        ))),
    }
}

/// Every revealed external address, with every output in the wallet's transaction graph
/// that pays it. Revealed-but-never-paid addresses come back with no receipts, which is
/// what lets `listreceivedbyaddress include_empty` enumerate the issued set; nothing
/// beyond the last revealed index is listed, since the wallet never handed those out.
pub(crate) fn received_by_address(wallet: &Wallet) -> Vec<BtcAddressReceipts> {
    let network = wallet.network();
    let mut by_index: std::collections::BTreeMap<u32, BtcAddressReceipts> = wallet
        .spk_index()
        .revealed_keychain_spks(KeychainKind::External)
        .filter_map(|(index, spk)| {
            let address = Address::from_script(&spk, network).ok()?.to_string();
            Some((
                index,
                BtcAddressReceipts {
                    address,
                    index,
                    receipts: Vec::new(),
                },
            ))
        })
        .collect();
    for wtx in wallet.transactions() {
        let txid = wtx.tx_node.txid.to_string();
        let confirmations = match &wtx.chain_position {
            bdk_wallet::chain::ChainPosition::Confirmed { anchor, .. } => {
                confirmations_at(wallet, Some(anchor.block_id.height))
            }
            bdk_wallet::chain::ChainPosition::Unconfirmed { .. } => 0,
        };
        // Core's maturity rule (`coinbase_immature`): under COINBASE_MATURITY + 1 deep.
        let immature =
            wtx.tx_node.tx.is_coinbase() && confirmations <= u64::from(COINBASE_MATURITY);
        for txout in &wtx.tx_node.tx.output {
            let Some((KeychainKind::External, index)) =
                wallet.derivation_of_spk(txout.script_pubkey.clone())
            else {
                continue;
            };
            if let Some(entry) = by_index.get_mut(&index) {
                entry.receipts.push(BtcReceipt {
                    txid: txid.clone(),
                    amount_sat: txout.value.to_sat(),
                    confirmations,
                    immature,
                });
            }
        }
    }
    by_index.into_values().collect()
}

/// The two public descriptors the wallet scans with - receiving first, change second -
/// each with where its keychain stands, stamped with `timestamp`. Public material only: the database holds no
/// private descriptor, and the seed-derived signer exists only for the duration of a
/// send.
pub(crate) fn wallet_descriptors(wallet: &Wallet, timestamp: u64) -> Vec<BtcDescriptor> {
    let lookahead = wallet.spk_index().lookahead();
    [KeychainKind::External, KeychainKind::Internal]
        .into_iter()
        .map(|keychain| {
            let next_index = wallet.next_derivation_index(keychain);
            BtcDescriptor {
                desc: wallet.public_descriptor(keychain).to_string(),
                internal: keychain == KeychainKind::Internal,
                next_index,
                range_end: next_index.saturating_add(lookahead),
                timestamp,
            }
        })
        .collect()
}

/// What `tx` pays to scripts the wallet does not own, in satoshis (the spending policy's
/// measure: change and self-sends cost nothing).
fn external_paid_sat(wallet: &Wallet, tx: &Transaction) -> u64 {
    tx.output
        .iter()
        .filter(|o| !wallet.is_mine(o.script_pubkey.clone()))
        .fold(0u64, |sum, o| sum.saturating_add(o.value.to_sat()))
}

/// Confirmations of a transaction anchored at `height` against the wallet's own tip
/// (0 for an unconfirmed one), Core's counting: the anchoring block is the first.
fn confirmations_at(wallet: &Wallet, height: Option<u32>) -> u64 {
    match height {
        Some(h) => u64::from(wallet.latest_checkpoint().height().saturating_sub(h)) + 1,
        None => 0,
    }
}

/// Where a transaction sorts in the history and how many visible entries it fans out
/// to - the cheap half of [`Self::tx_entry`], computed for every transaction so the
/// window can be chosen before anything is serialized.
fn tx_position(wallet: &Wallet, wtx: &bdk_wallet::WalletTx<'_>) -> (u64, u64, usize) {
    let (sort_key, time, height) = match &wtx.chain_position {
        bdk_wallet::chain::ChainPosition::Confirmed { anchor, .. } => (
            u64::from(anchor.block_id.height),
            anchor.confirmation_time,
            Some(anchor.block_id.height),
        ),
        bdk_wallet::chain::ChainPosition::Unconfirmed {
            first_seen,
            last_seen,
        } => {
            // Unconfirmed sorts after every mined transaction.
            (u64::MAX, first_seen.or(*last_seen).unwrap_or(0), None)
        }
    };
    let tx = &wtx.tx_node.tx;
    let funded = wallet.sent_and_received(tx).0 > Amount::ZERO;
    let coinbase = tx.is_coinbase().then(|| confirmations_at(wallet, height));
    let entries = tx
        .output
        .iter()
        .map(|txout| {
            let keychain = wallet
                .derivation_of_spk(txout.script_pubkey.clone())
                .map(|(keychain, _)| keychain);
            categories(funded, keychain, coinbase).len()
        })
        .sum();
    (sort_key, time, entries)
}

/// Core's accounting (and the Zcash side's `tx_entries`) for one output: on a funded
/// transaction, a foreign output is a `send`, an own external-keychain output is a
/// self-payment (send+receive pair), and change (internal keychain) is hidden. On a
/// transaction the wallet did not fund, only the wallet's own outputs appear, as
/// `receive`. A coinbase reward (`coinbase` = its confirmations) is Core's
/// `orphan`/`immature`/`generate` by depth instead, on every own output - so an immature
/// reward no longer reads as a `receive` the balance does not count.
fn categories(
    funded: bool,
    keychain: Option<KeychainKind>,
    coinbase: Option<u64>,
) -> &'static [&'static str] {
    match (funded, keychain, coinbase) {
        (_, Some(_), Some(confirmations)) => coinbase_category(confirmations),
        (_, None, Some(_)) => &[],
        (true, None, None) => &["send"],
        (true, Some(KeychainKind::External), None) => &["send", "receive"],
        (true, Some(KeychainKind::Internal), None) => &[],
        (false, Some(_), None) => &["receive"],
        (false, None, None) => &[],
    }
}

/// Core's category for a coinbase output at `confirmations`: `orphan` while it is not in
/// the chain, `immature` until maturity (`GetBlocksToMaturity` > 0, i.e. through
/// `COINBASE_MATURITY` confirmations - the same bound `coinbase_immature` applies), then
/// `generate`.
fn coinbase_category(confirmations: u64) -> &'static [&'static str] {
    if confirmations == 0 {
        &["orphan"]
    } else if confirmations <= u64::from(COINBASE_MATURITY) {
        &["immature"]
    } else {
        &["generate"]
    }
}

/// One wallet transaction as a wire-shaped record with its per-output fan-out. The
/// fee needs every input resolved and the hex a full serialization, so this is built
/// only for the transactions a caller will actually see: the `listtransactions` window,
/// or the one `gettransaction` names (`with_hex`, the only reader of the hex).
fn tx_entry(wallet: &Wallet, wtx: &bdk_wallet::WalletTx<'_>, with_hex: bool) -> BtcTxRecord {
    let network = wallet.network();
    let tx = &wtx.tx_node.tx;
    let (sent, _received) = wallet.sent_and_received(tx);
    let funded = sent > Amount::ZERO;
    let fee = if funded {
        wallet.calculate_fee(tx).ok().map(|a| a.to_sat())
    } else {
        None
    };
    let (height, blockhash, time) = match &wtx.chain_position {
        bdk_wallet::chain::ChainPosition::Confirmed { anchor, .. } => (
            Some(anchor.block_id.height),
            Some(anchor.block_id.hash.to_string()),
            anchor.confirmation_time,
        ),
        bdk_wallet::chain::ChainPosition::Unconfirmed {
            first_seen,
            last_seen,
        } => (None, None, first_seen.or(*last_seen).unwrap_or(0)),
    };
    let coinbase = tx.is_coinbase().then(|| confirmations_at(wallet, height));
    let mut details = Vec::new();
    for (vout, txout) in tx.output.iter().enumerate() {
        let vout = u32::try_from(vout).unwrap_or(u32::MAX);
        let keychain = wallet
            .derivation_of_spk(txout.script_pubkey.clone())
            .map(|(keychain, _)| keychain);
        let address = Address::from_script(&txout.script_pubkey, network)
            .ok()
            .map(|a| a.to_string());
        let value = i64::try_from(txout.value.to_sat()).unwrap_or(i64::MAX);
        for category in categories(funded, keychain, coinbase) {
            details.push(BtcTxDetail {
                category,
                amount_sat: if *category == "send" { -value } else { value },
                address: address.clone(),
                vout,
            });
        }
    }
    BtcTxRecord {
        txid: wtx.tx_node.txid.to_string(),
        fee_sat: fee,
        confirmations: confirmations_at(wallet, height),
        height,
        blockhash,
        time,
        explicit_rbf: tx.is_explicitly_rbf(),
        hex: with_hex.then(|| bdk_wallet::bitcoin::consensus::encode::serialize_hex(tx.as_ref())),
        details,
    }
}

/// Core's `listtransactions` window over the visible entries, oldest first (confirmed
/// by height, then unconfirmed by first-seen): skip `skip` entries from the newest end,
/// then up to `count`. Every transaction is positioned (cheap), only those inside the
/// window are built, and a record at either boundary carries just the entries within
/// it - so the cost of a page is the page, not the history.
pub(crate) fn tx_history(wallet: &Wallet, count: usize, skip: usize) -> Vec<BtcTxRecord> {
    let mut positioned: Vec<(u64, u64, usize, Txid)> = wallet
        .transactions()
        .map(|wtx| {
            let (sort_key, time, entries) = tx_position(wallet, &wtx);
            (sort_key, time, entries, wtx.tx_node.txid)
        })
        .collect();
    positioned.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let total: usize = positioned.iter().map(|p| p.2).sum();
    let upper = total.saturating_sub(skip);
    let lower = upper.saturating_sub(count);
    if lower == upper {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    for (_, _, entries, txid) in positioned {
        let start = offset;
        offset += entries;
        if entries == 0 || offset <= lower {
            continue;
        }
        if start >= upper {
            break;
        }
        let Some(wtx) = wallet.get_tx(txid) else {
            continue;
        };
        let mut record = tx_entry(wallet, &wtx, false);
        // Trim to the window where a boundary falls inside this transaction's fan-out.
        let keep_from = lower.saturating_sub(start);
        let keep_to = (upper - start).min(record.details.len());
        record.details = record.details.drain(keep_from..keep_to).collect();
        out.push(record);
    }
    out
}

/// Where a wallet whose database may be missing an earlier instance's unconfirmed sends
/// (`btc::store::SeedHistory::Unverified`, or a pre-record database that has never synced)
/// stands in rebuilding its view of them (see `BtcActor::maybe_request_mempool_rebuild`).
/// Anything but `NotNeeded` keeps a kyoto wallet from spending without a mempool view
/// ([`BtcActor::send_gate`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MempoolRebuild {
    /// Nothing can be missing (a freshly generated seed, a database whose own sends are on
    /// disk), or the rebuild is done.
    NotNeeded,
    /// Possibly missing; waiting to reach tip before asking.
    AwaitingTip,
    /// Asked the feed for a full snapshot at this instant.
    Requested(Instant),
}

/// Whether a database starts with its unconfirmed history unknown - may be missing an
/// earlier instance's sends - which is what puts the kyoto send gate and the snapshot
/// rebuild in force (`MempoolRebuild::AwaitingTip`). Decided by the persisted record
/// ([`SeedHistory`]), never by this start's state alone, so a restart after a restore's
/// first sync does not quietly open the gate:
///
///  * `Unverified` (a restore, or a database the daemon rebuilt): unknown.
///  * `Fresh` (a generated seed) or `Verified` (a view was established once): known.
///  * No record (a database from before it existed): the rule that predates it, unknown
///    only while the wallet has never applied a block. Upgrading never newly gates a
///    synced wallet.
fn history_unknown_at_start(recorded: Option<SeedHistory>, never_synced: bool) -> bool {
    match recorded {
        Some(SeedHistory::Unverified) => true,
        Some(SeedHistory::Fresh | SeedHistory::Verified) => false,
        None => never_synced,
    }
}

/// The kyoto send gate's rules ([`BtcActor::send_gate`]), pure so every case is testable.
///
///  * With a snapshot-taking feed, a send waits for the feed's view (`feed_ready`: the
///    first snapshot after each connect, and for a database that may be missing an earlier
///    instance's sends the full one taken once it reached tip) - a wait of seconds.
///  * Without one, a database that may be missing those sends (`history_unknown`) cannot
///    learn them before they confirm, so it refuses outright, naming the two ways out:
///    configure the feed, or accept the risk with `allow_sends_without_mempool_view`.
///    Fail closed because the failure is silent where it lands: one of the two
///    conflicting transactions confirms, and a payout reported sent never arrives.
///  * `allow_sends_without_mempool_view` lifts both waits - the operator's acceptance of
///    the risk, whether or not a feed is configured.
fn kyoto_send_gate(
    snapshot_feed: bool,
    feed_ready: bool,
    history_unknown: bool,
    allow_sends_without_mempool_view: bool,
) -> Result<(), RpcError> {
    if allow_sends_without_mempool_view {
        return Ok(());
    }
    if snapshot_feed {
        if !feed_ready {
            return Err(RpcError::new(
                codes::RPC_WALLET_ERROR,
                "mempool view not yet established (waiting for the P2P feed's mempool \
                 snapshot, so this wallet's own unconfirmed transactions are known before it \
                 spends); retry shortly",
            ));
        }
        return Ok(());
    }
    if history_unknown {
        return Err(RpcError::new(
            codes::RPC_WALLET_ERROR,
            "refusing to spend: this kyoto wallet's database may be missing unconfirmed \
             sends an earlier instance of the same seed made (it was restored, rescanned or \
             rebuilt on an empty datadir), and a light client sees those only once they are \
             mined - their inputs look unspent, so a send now could double-spend one. \
             Configure a snapshot-taking feed ([mempool] sources = [\"p2p\"] with \
             p2p_snapshot = true, against a node that grants this host the mempool \
             permission), or set allow_sends_without_mempool_view = true under this wallet's \
             [wallets.<name>] table to accept the risk",
        ));
    }
    Ok(())
}

/// The bitcoind send gate ([`BtcActor::send_gate`]): a database that may be missing an
/// earlier instance's unconfirmed sends (`history_unknown`) waits until the node's
/// mempool has been matched against the synced wallet - the first mempool pass at tip
/// after a restore, seconds on regtest, longer on a busy mainnet node. The wait ends on
/// its own, so `allow_sends_without_mempool_view` (a kyoto knob: there the wait may
/// never end) does not lift it, and every other database never waits.
fn bitcoind_send_gate(history_unknown: bool) -> Result<(), RpcError> {
    if history_unknown {
        return Err(RpcError::new(
            codes::RPC_WALLET_ERROR,
            "mempool view not yet established (this wallet's database may be missing              unconfirmed sends an earlier instance of the same seed made, and the node's              mempool has not yet been matched against it; sends open once the first mempool              pass at tip completes); retry shortly",
        ));
    }
    Ok(())
}

/// What every start logs, and `config check` reports, for a wallet with
/// `rebroadcast_received` set.
pub(crate) const REBROADCAST_RECEIVED_WARNING: &str =
    "rebroadcast_received is set: this wallet re-announces unconfirmed payments it only \
     received, at every new block. Anyone can pay one of its addresses a low-fee \
     transaction that drops out of mempools and watch which node announces it again, which \
     links the address to that node's IP address. Leave the setting off unless the \
     upstream is a private node only this wallet uses";

/// The warning every start logs for a wallet with `allow_sends_without_mempool_view` set:
/// what the setting gives up, in terms an operator can act on. Over bitcoind the setting
/// is inert (the node's mempool pass is the view), and the warning says so rather than
/// staying silent - a config that carries the opt-out is one a later switch to kyoto would
/// act on.
pub(crate) fn sends_without_mempool_view_warning(kyoto: bool) -> String {
    let mut message = String::from(
        "allow_sends_without_mempool_view is set: this wallet spends without a view of its own \
         unconfirmed history. After a restore, a `rose rescan` or a start on an empty datadir, \
         unconfirmed sends an earlier instance of this seed made are invisible over kyoto \
         until they confirm, so a new send can spend the same inputs - a DOUBLE SPEND: only \
         one of the two transactions confirms, and a payment this wallet reported as sent \
         may never arrive. Remove the setting and configure a snapshot-taking [mempool] feed \
         (sources = [\"p2p\"], p2p_snapshot = true) to have such sends refused instead",
    );
    if !kyoto {
        message.push_str(
            ". This wallet runs on bitcoind, whose mempool pass already gives it that view, \
             so the setting has no effect here until the wallet moves to kyoto",
        );
    }
    message
}

/// Say, once at start, that a kyoto wallet has no feed that can rebuild its view of its own
/// unconfirmed transactions - loudly when its database may be missing an earlier
/// instance's sends, which is exactly when that view is needed: sends are then refused
/// ([`BtcActor::send_gate`]). With the opt-out set, this database's case is the one the
/// startup warning (`sends_without_mempool_view_warning`) already describes - it is
/// logged at every start whatever the history - so it is not repeated here.
fn warn_no_mempool_view(rebuild: MempoolRebuild, allow_sends_without_mempool_view: bool) {
    if rebuild == MempoolRebuild::AwaitingTip && allow_sends_without_mempool_view {
        warn!(
            "this start is the case allow_sends_without_mempool_view accepts: the wallet may \
             be missing an earlier instance's unconfirmed sends and has no snapshot-taking \
             mempool feed, and it will spend anyway"
        );
    } else if rebuild == MempoolRebuild::AwaitingTip {
        warn!(
            "this kyoto wallet may be missing an earlier instance's unconfirmed sends (a \
             restore, a rescan or an empty datadir) and has no snapshot-taking mempool feed \
             ([mempool] sources = [\"p2p\"] with p2p_snapshot = true): sends are refused \
             until one establishes that view, or set allow_sends_without_mempool_view = true \
             under this wallet's [wallets.<name>] table to accept the double-spend risk"
        );
    } else {
        info!(
            "no snapshot-taking mempool feed for this kyoto wallet; after a restart from an \
             empty datadir, sends could not see its own earlier unconfirmed transactions"
        );
    }
}

/// `listsinceblock` over the wallet's own chain: every transaction mined strictly above
/// `since` - or everything, when `since` is absent or names a block the wallet's chain does
/// not hold (reorged away, or below its checkpoints: the Zcash handler's rule, so a poller
/// feeding back a stale cursor re-reads rather than wedging) - plus every unconfirmed one,
/// oldest first; and the cursor block `target_confirmations` deep.
pub(crate) fn since_block(
    wallet: &Wallet,
    since: Option<BlockHash>,
    target_confirmations: u32,
) -> BtcSinceBlock {
    let tip = wallet.local_chain().tip();
    let since_height = since.and_then(|hash| {
        tip.iter()
            .find(|cp| cp.hash() == hash)
            .map(|cp| cp.height())
    });
    let mut positioned: Vec<(u64, u64, Txid)> = wallet
        .transactions()
        .filter(|wtx| match &wtx.chain_position {
            bdk_wallet::chain::ChainPosition::Confirmed { anchor, .. } => {
                since_height.is_none_or(|since| anchor.block_id.height > since)
            }
            bdk_wallet::chain::ChainPosition::Unconfirmed { .. } => true,
        })
        .map(|wtx| {
            let (sort_key, time, _) = tx_position(wallet, &wtx);
            (sort_key, time, wtx.tx_node.txid)
        })
        .collect();
    positioned.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let records = positioned
        .into_iter()
        .filter_map(|(_, _, txid)| wallet.get_tx(txid))
        .map(|wtx| tx_entry(wallet, &wtx, false))
        .filter(|record| !record.details.is_empty())
        .collect();
    let depth = target_confirmations.saturating_sub(1);
    let lastblock = tip
        .floor_at(tip.height().saturating_sub(depth))
        .or_else(|| tip.iter().last())
        .map(|cp| cp.hash().to_string())
        .unwrap_or_else(|| "0".repeat(64));
    BtcSinceBlock { records, lastblock }
}

impl BtcActor {
    async fn run(mut self) {
        match &self.endpoint {
            Some(endpoint) => info!(
                network = %self.wallet.network(),
                upstream = %endpoint.describe(),
                "bitcoin wallet actor started"
            ),
            None => info!(
                network = %self.wallet.network(),
                "bitcoin wallet actor started (no upstream configured; offline command \
                 service only)"
            ),
        }
        self.start_feed();
        loop {
            if *self.shutdown.borrow() {
                break;
            }
            self.relock_if_expired();
            // Service everything queued before the next sync pass, so a deep catch-up
            // cannot starve sends and reads.
            let mut closed = false;
            loop {
                match self.cmd_rx.try_recv() {
                    Ok(cmd) => self.handle(cmd).await,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        closed = true;
                        break;
                    }
                }
            }
            if closed || *self.shutdown.borrow() {
                break;
            }
            // The feed's deltas first: cheap, and a 0-conf sighting should not wait behind
            // a sync pass.
            let fed = self.feed_step();
            let worked = if self.endpoint.is_some() {
                self.sync_step()
            } else {
                false
            } || fed;
            self.maybe_request_mempool_rebuild();
            // At a tip the wallet has not rebroadcast at: resubmit what the network may
            // have dropped. `at_tip` only survives a successful pass (an error drops the
            // connection and clears it), and the hash comparison makes a quiet tip free.
            if self.at_tip
                && self.conn.is_some()
                && self.rebroadcast_tip != Some(self.wallet.latest_checkpoint().hash())
            {
                self.rebroadcast_pass().await;
            }
            if worked {
                continue;
            }
            // Idle: wake on a command, shutdown, or the next scheduled pass (the sync
            // interval while connected, the backoff deadline while not).
            let wait = if self.conn.is_some() {
                // A kyoto first scan idles here while the light client downloads filters,
                // and its progress reaches the status only through the idle poll: poll
                // it at the status cadence until the update lands.
                if !self.at_tip && matches!(self.conn, Some(Conn::Kyoto(_))) {
                    self.sync_interval.min(SCAN_PROGRESS_POLL)
                } else {
                    self.sync_interval
                }
            } else if self.endpoint.is_some() {
                self.next_attempt
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(100))
            } else {
                // No upstream: nothing scheduled, park until a command or shutdown.
                Duration::from_secs(3600)
            };
            tokio::select! {
                _ = self.shutdown.changed() => {}
                maybe_cmd = self.cmd_rx.recv() => match maybe_cmd {
                    Some(cmd) => self.handle(cmd).await,
                    None => break,
                },
                // A feed event wakes the loop like a command does, so a 0-conf sighting is
                // applied when it arrives rather than at the next scheduled pass.
                event = feed_next(&mut self.feed), if self.feed.is_some() => match event {
                    Some(event) => {
                        self.on_feed_event(event);
                    }
                    None => {
                        warn!("the mempool feed task ended; the feed is off until restart");
                        self.feed = None;
                        if let Some(status) = &mut self.feed_status {
                            status.connected = false;
                        }
                    }
                },
                // The unlock's expiry wakes the loop so the seed is zeroized on time, not at
                // the next command or scheduled pass.
                _ = relock_sleep(self.unlock_until) => self.relock_if_expired(),
                _ = tokio::time::sleep(wait) => {}
            }
        }
        // Final persist so nothing staged is lost at shutdown; the task ending is what lets
        // `node::stop_actors` release the datadir lock knowing the database is closed.
        self.persist("shutdown");
        info!("bitcoin wallet actor stopped");
    }

    /// One bounded sync pass. Returns true when it did work (caller loops straight back to
    /// command service), false to idle.
    fn sync_step(&mut self) -> bool {
        if self.conn.is_none() {
            if Instant::now() < self.next_attempt {
                return false;
            }
            if !self.connect() {
                return false;
            }
        }
        let Some(conn) = self.conn.as_mut() else {
            return false;
        };
        let mut reached_tip = false;
        let mut resolved_anchor = None;
        // The birthday block's time, for display, when a kyoto connect resolved it this pass.
        let mut resolved_time: Option<u64> = None;
        // What the emitter's mempool pass reported evicted this pass, retired below once the
        // connection is no longer borrowed (retirement may rebuild it).
        let mut evicted_now: Vec<(Txid, u64)> = Vec::new();
        // Kyoto: the redial that just failed header sync had already restarted from the
        // recorded birthday anchor, so the anchor is on a dead branch.
        let mut anchor_suspect = false;
        // Kyoto: the update just applied revealed addresses past the scripts the light
        // client watched, so the scan is not complete; rebuild it from here (below).
        let mut rescan: Option<bdk_kyoto::HashCheckpoint> = None;
        // Kyoto: this pass applied an update (what completes a pending rescan).
        let mut kyoto_delivered = false;
        // Bitcoind: this pass's mempool scan established the view a database that may be
        // missing an earlier instance's sends was waiting for, recorded below once the
        // connection is no longer borrowed.
        let mut view_established = false;
        let result = match conn {
            // Bitcoind, with its mempool pass in flight on a thread: collect the result if
            // it has landed, otherwise there is nothing to pull this pass (the emitter is
            // out with the thread). The pass is one `getrawtransaction` per node-mempool
            // txid the emitter has not seen - the whole mempool after every (re)connect and
            // `reload_wallet`, minutes on mainnet - and running it here under
            // `block_in_place` held every command the actor serves for that long.
            Conn::Bitcoind {
                emitter,
                mempool: mempool @ Some(_),
                ..
            } => match mempool.as_ref().map(|rx| rx.try_recv()) {
                Some(Ok((returned, event))) => {
                    *emitter = Some(returned);
                    *mempool = None;
                    match event {
                        Ok(event) => {
                            reached_tip = true;
                            // The pass matched the node's whole mempool against the synced
                            // wallet: an earlier instance's unconfirmed sends, if any, are in
                            // it now.
                            view_established = self.mempool_rebuild != MempoolRebuild::NotNeeded;
                            // The pass fetched the node's whole mempool: keep its txid set,
                            // so the rebroadcast pass skips what the node already holds.
                            self.node_mempool = Some(
                                event
                                    .update
                                    .iter()
                                    .map(|(tx, _)| tx.compute_txid())
                                    .collect(),
                            );
                            let sightings = self.drop_superseded_sightings(event.update);
                            self.wallet.apply_unconfirmed_txs(sightings);
                            // `wallet_changed` by field: the connection is borrowed.
                            self.reads.changed();
                            // The emitter diffs the node's whole mempool, so nearly every
                            // departure it reports is a foreign transaction the wallet never
                            // held. Retiring those wrote one tombstone row apiece (244
                            // against 38 wallet transactions on a testnet4 wallet, unbounded
                            // on mainnet, all read back on every load) and counted as work,
                            // skipping the sync interval for as long as the mempool churned.
                            // Only a transaction in the wallet's own graph can be retired.
                            //
                            // And never one the wallet funded. The emitter is seeded with
                            // the wallet's unconfirmed set at connect, so a send whose
                            // broadcast got no verdict - committed, never in the node's
                            // mempool - reads as "evicted" on the first pass after the
                            // redial, and retiring it released its inputs to the next send:
                            // a double-spend of a transaction that may be on the network.
                            // Core's wallet keeps an own transaction that left the mempool
                            // (unconfirmed, inputs spent) until a conflict confirms or the
                            // operator abandons it; here the rebroadcast pass resubmits it,
                            // its verdicts retire a confirmed conflict, and
                            // `abandontransaction` is the operator's release.
                            evicted_now = event
                                .evicted
                                .into_iter()
                                .filter(|(txid, _)| {
                                    self.wallet.tx_graph().get_tx(*txid).is_some_and(|tx| {
                                        self.wallet.sent_and_received(&tx).0 == Amount::ZERO
                                    })
                                })
                                .collect();
                            Ok(0)
                        }
                        Err(e) => Err(anyhow::anyhow!("mempool: {e}")),
                    }
                }
                Some(Err(std::sync::mpsc::TryRecvError::Empty)) => Ok(0),
                Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) | None => Err(
                    anyhow::anyhow!("the mempool pass ended without handing the emitter back"),
                ),
            },
            // Bitcoind: a bounded blocking pull. The emitter's RPC calls block, so relocate
            // the worker's other tasks for the duration, exactly as the Zcash scan does.
            Conn::Bitcoind {
                emitter, mempool, ..
            } => {
                let Some(mut pull) = emitter.take() else {
                    return false;
                };
                let outcome = tokio::task::block_in_place(|| {
                    let mut applied = 0usize;
                    while applied < SYNC_BLOCKS_PER_PASS {
                        match pull.next_block() {
                            Ok(Some(event)) => {
                                let height = event.block_height();
                                let applied_block = self.wallet.apply_block_connected_to(
                                    &event.block,
                                    height,
                                    event.connected_to(),
                                );
                                // `wallet_changed` by field: the connection is borrowed.
                                self.reads.changed();
                                if let Err(e) = applied_block {
                                    return BlockPull::Failed(anyhow::anyhow!(
                                        "apply block {height}: {e}"
                                    ));
                                }
                                applied += 1;
                            }
                            Ok(None) => return BlockPull::AtTip(applied),
                            Err(e) => return BlockPull::Failed(anyhow::anyhow!("next_block: {e}")),
                        }
                    }
                    BlockPull::More(applied)
                });
                match outcome {
                    BlockPull::More(applied) => {
                        *emitter = Some(pull);
                        Ok(applied)
                    }
                    BlockPull::Failed(e) => {
                        *emitter = Some(pull);
                        Err(e)
                    }
                    // Caught up: one mempool pass gives 0-conf visibility and eviction
                    // handling (evictions are only reported once the emitter is at tip).
                    // It goes out to a thread with the emitter (see the arm above); the
                    // tip counts as reached when its result lands, so `at_tip`, the
                    // rebroadcast pass and readiness keep their old ordering behind it.
                    BlockPull::AtTip(applied) => {
                        let (tx, rx) = std::sync::mpsc::sync_channel(1);
                        let spawned = std::thread::Builder::new()
                            .name("rose-btc-mempool".into())
                            .spawn(move || {
                                let event = pull.mempool();
                                // A closed receiver means the connection was dropped
                                // meanwhile; the emitter dies with this thread.
                                let _ = tx.send((pull, event));
                            });
                        match spawned {
                            Ok(_) => {
                                *mempool = Some(rx);
                                Ok(applied)
                            }
                            Err(e) => Err(anyhow::anyhow!("spawn the mempool pass: {e}")),
                        }
                    }
                }
            }
            // Kyoto: a non-blocking poll of the bridge channel. An `Update` is a whole
            // sync-to-tip rather than one block, so its arrival *is* the tip signal - and
            // there is no mempool pass to follow it, the divergence `kyoto`'s module doc
            // records. `applied` counts updates, only to decide whether the pass did work.
            Conn::Kyoto(kyoto) => match kyoto.try_next_update() {
                Ok(Some(update)) => {
                    reached_tip = true;
                    self.header_sync_failures = 0;
                    // A delivered update is the light client's first proof of life - the
                    // point its reconnect backoff resets (see `connect`).
                    self.backoff.reset();
                    // No mempool view on this backend: the rebroadcast pass cannot filter.
                    self.node_mempool = None;
                    resolved_time = kyoto.try_resolved_birthday_time();
                    let tip_before = {
                        let cp = self.wallet.latest_checkpoint();
                        (cp.height(), cp.hash())
                    };
                    let last_active = update.last_active_indices.clone();
                    let applied = self
                        .wallet
                        .apply_update(update)
                        .map_err(|e| anyhow::anyhow!("apply kyoto update: {e}"))
                        .map(|()| 1usize);
                    // `wallet_changed` by field: the connection is borrowed.
                    self.reads.changed();
                    if applied.is_ok() {
                        kyoto_delivered = true;
                        // The light client grew its own set by what this update found;
                        // have the wallet's own reveals (`getnewaddress`, change) walked
                        // its window past that set?
                        kyoto.extend_watch(&last_active, self.wallet.spk_index().lookahead());
                        rescan = kyoto.rescan_from(&self.wallet);
                        if rescan.is_some() {
                            // Not at tip: the scan has a band to redo, and readiness says so
                            // until the rebuilt client delivers.
                            reached_tip = false;
                            self.at_tip = false;
                        }
                    }
                    // A reorg: the block the wallet had at its old tip height is not the
                    // one it has there now. The light client may have followed a fork below
                    // the recorded birthday anchor by itself, with no redial ever failing
                    // from it, so the anchor is verified against the node's headers rather
                    // than the wallet's chain (see `KyotoConn::re_resolve_anchor`); the
                    // answer lands on a later idle poll and is recorded only if it moved.
                    let reorged = tip_before.0 > 0
                        && self
                            .wallet
                            .latest_checkpoint()
                            .get(tip_before.0)
                            .is_none_or(|cp| cp.hash() != tip_before.1);
                    if reorged && self.birthday_anchor.is_some() {
                        let birthday = crate::btc::kyoto::KyotoBirthday {
                            height: self.birthday,
                            time: self.birthday_time,
                            anchor: self.birthday_anchor,
                            block_time: self.birthday_block_time,
                        };
                        kyoto.re_resolve_anchor(self.network, &birthday);
                        info!(
                            old_tip = tip_before.0,
                            "reorg applied over kyoto; verifying the birthday anchor against \
                             the new headers"
                        );
                    }
                    applied
                }
                // No update yet: the client is still finding peers or downloading filters.
                // The idle poll is also where a resolved birthday anchor arrives (it can
                // only exist before the first update - `scan_plan` launches the resolution
                // only for a checkpoint-less wallet, and an applied update writes the
                // checkpoint that retires the whole mechanism).
                Ok(None) => {
                    resolved_anchor = kyoto.try_resolved_anchor();
                    resolved_time = kyoto.try_resolved_birthday_time();
                    // Where the filter download stands, for the status: the only measure
                    // of a first scan's advance before its update lands.
                    if let (Some(progress), Some(scan)) = (kyoto.progress(), self.catch_up.as_mut())
                    {
                        scan.tip = Some(progress.chain_height.max(scan.from));
                        scan.height = progress.scanned_through(scan.from).max(scan.height);
                    }
                    Ok(0)
                }
                // The node parked itself on a rejected header batch: count it, so the
                // redial below (via `drop_conn`) restarts from an older checkpoint.
                Err(e @ KyotoFailure::HeaderSync { .. }) => {
                    let before = self.header_sync_failures;
                    self.header_sync_failures = before.saturating_add(1);
                    if let (Some(anchor), KyotoFailure::HeaderSync { tip, .. }) =
                        (self.birthday_anchor, &e)
                    {
                        // The anchor is implicated only when the header tree never grew
                        // past it. A batch rejected at a tip well above the anchor - a
                        // testnet4 fork at the tip, during a first scan that has been
                        // running from the anchor for hours - says nothing about the
                        // anchor's block, which the tree already built on; clearing it
                        // there restarted the whole scan from the floor.
                        let tree_past_anchor = tip.is_some_and(|tip| tip > anchor.0);
                        anchor_suspect = !tree_past_anchor
                            && crate::btc::kyoto::resync_bottomed_at_anchor(
                                &self.wallet.latest_checkpoint(),
                                before,
                                anchor,
                            );
                    }
                    Err(anyhow::anyhow!(e))
                }
                Err(e) => Err(anyhow::anyhow!(e)),
            },
        };
        if let Some(time) = resolved_time {
            self.birthday_block_time = Some(time);
        }
        if view_established {
            self.note_mempool_view_established();
        }
        // Act on a resolved anchor only while the wallet is still checkpoint-less: the
        // resolution races the first update, and if an earlier pass applied one, the scan
        // is done - restarting a synced light client would tear down a healthy connection
        // for nothing, and the anchor is moot from then on (`ScanKind::Sync` resumes from
        // the wallet's own checkpoint forever after).
        if let Some((height, hash)) =
            resolved_anchor.filter(|_| self.wallet.latest_checkpoint().height() == 0)
        {
            // Persist first, restart second: the anchor is what makes an interrupted first
            // sync resume at the birthday instead of the floor, so it must survive even if
            // the restart below never completes. A failed write only costs that
            // durability - the in-memory anchor still steers the restart.
            if let Err(e) = self
                .persister
                .save_birthday_anchor(height, &hash.to_string())
            {
                warn!("failed to record the resolved birthday anchor: {e:#}");
            }
            self.birthday_anchor = Some((height, hash));
            info!(
                anchor = height,
                "birthday resolved against the synced headers; restarting the light client \
                 at it (skipping the floor-to-birthday filter band)"
            );
            // A deliberate restart, not an outage: drop the connection without touching the
            // backoff, so the next pass redials immediately and `scan_plan` picks the
            // anchor up.
            self.conn = None;
            self.catch_up = None;
            self.at_tip = false;
            self.status_tx.send_replace(status_of(
                &self.wallet,
                BtcConnState::Syncing,
                self.birthday_anchor.as_ref(),
                self.birthday_block_time,
                self.catch_up.as_ref(),
                self.feed_status.as_ref(),
                self.send_gate_status(),
            ));
            return true;
        }
        // A synced wallet's resolution - no anchor on record (a wallet from before the
        // per-wallet anchor, or one whose anchor was cleared), or a verification after a
        // reorg - is recorded and nothing restarts: the scan is past the birthday, and the
        // anchor only steers where a future resync bottoms out. A verification that comes
        // back with the anchor already on record changes nothing.
        if let Some((height, hash)) = resolved_anchor {
            if self.birthday_anchor == Some((height, hash)) {
                debug!(
                    anchor = height,
                    "birthday anchor verified against the headers"
                );
            } else {
                let moved = self.birthday_anchor.is_some();
                if let Err(e) = self
                    .persister
                    .save_birthday_anchor(height, &hash.to_string())
                {
                    warn!("failed to record the resolved birthday anchor: {e:#}");
                }
                self.birthday_anchor = Some((height, hash));
                if moved {
                    warn!(
                        anchor = height,
                        "the recorded birthday anchor's block left the chain in a reorg; \
                         re-recorded against the new chain"
                    );
                } else {
                    info!(
                        anchor = height,
                        "birthday anchor recorded against the synced headers (the wallet is \
                         past it; no restart)"
                    );
                }
            }
        }
        let worked = match result {
            Ok(applied) => {
                self.persist("sync pass");
                if reached_tip {
                    self.at_tip = true;
                }
                // The catch-up follows the wallet's own checkpoint (what bitcoind's emitter
                // advances block by block), and reaching the tip settles both heights.
                if let Some(scan) = self.catch_up.as_mut() {
                    let height = self.wallet.latest_checkpoint().height();
                    if reached_tip {
                        scan.height = height.max(scan.from);
                        scan.tip = Some(height.max(scan.from));
                    } else {
                        scan.height = scan.height.max(height);
                        if let Some(tip) = scan.tip.as_mut() {
                            *tip = (*tip).max(scan.height);
                        }
                    }
                }
                let state = if self.at_tip {
                    BtcConnState::Ready
                } else {
                    BtcConnState::Syncing
                };
                let status = status_of(
                    &self.wallet,
                    state,
                    self.birthday_anchor.as_ref(),
                    self.birthday_block_time,
                    self.catch_up.as_ref(),
                    self.feed_status.as_ref(),
                    self.send_gate_status(),
                );
                if applied > 0 {
                    debug!(
                        blocks = applied,
                        height = status.synced_height,
                        unconfirmed = self
                            .wallet
                            .transactions()
                            .filter(|t| !t.chain_position.is_confirmed())
                            .count(),
                        graph_txs = self.wallet.tx_graph().full_txs().count(),
                        anchored = self.wallet.tx_graph().all_anchors().len(),
                        "applied block range"
                    );
                }
                self.status_tx.send_replace(status);
                applied > 0
            }
            Err(e) => {
                // Transport or apply failure: drop the connection and retry with backoff.
                // (An apply failure would recur, but reconnecting rebuilds the emitter from
                // the wallet's own checkpoint, which is also the reorg recovery path.)
                warn!("sync error against the upstream (reconnecting with backoff): {e:#}");
                if anchor_suspect {
                    if let Some((height, _)) = self.birthday_anchor.take() {
                        // A reorg deeper than the anchor: every redial from it fails, and
                        // the escalation has nowhere lower to go. Forget it - the next
                        // redial starts from the network's recovery floor, and the
                        // resolution task records a fresh anchor against the new chain.
                        warn!(
                            anchor = height,
                            "header sync keeps failing from the recorded birthday anchor: \
                             its block has left the chain; clearing it and restarting from \
                             the recovery floor"
                        );
                        if let Err(e) = self.persister.clear_birthday_anchor() {
                            warn!("failed to clear the birthday anchor: {e:#}");
                        }
                    }
                }
                self.drop_conn();
                return true;
            }
        };
        if let Some(checkpoint) = rescan {
            // Persist first, restart second (the anchor's rule): a restart mid-loop must
            // resume the rescan, not sync on from the tip over an unscanned band. A
            // deliberate restart, not an outage: no backoff, the next pass redials at once
            // and `scan_plan` picks the checkpoint up.
            if let Err(e) = self
                .persister
                .save_rescan(checkpoint.height, &checkpoint.hash.to_string())
            {
                warn!("failed to record the pending rescan: {e:#}");
            }
            self.rescan_from = Some(checkpoint);
            info!(
                from = checkpoint.height,
                wallet_tip = self.wallet.latest_checkpoint().height(),
                "the scan revealed addresses past the scripts the light client watched; \
                 restarting it from an older checkpoint with a wider set"
            );
            self.conn = None;
            return true;
        }
        if kyoto_delivered && self.rescan_from.take().is_some() {
            // The connection built from the pending rescan delivered, and no further one
            // is needed: the discovery loop is complete.
            if let Err(e) = self.persister.clear_rescan() {
                warn!("failed to clear the completed rescan: {e:#}");
            }
            info!("rescan complete: the light client watched every script the index now asks for");
        }
        if !evicted_now.is_empty() {
            // The node dropped them from its mempool: BDK records the eviction, and the
            // tombstone plus reload retires any that had reorged out of a block (which the
            // eviction alone never does - `Persister::retire_tx`).
            self.retire(evicted_now, "mempool eviction");
            return true;
        }
        if reached_tip
            && matches!(self.conn, Some(Conn::Kyoto(_)))
            && self.expire_reorged_receives()
        {
            return true;
        }
        if reached_tip && self.settle_feed_evictions() {
            return true;
        }
        worked
    }

    /// Start the mempool feed, if this wallet is to run one: kyoto-backed, and `[mempool]`
    /// names a source with an endpoint for this network. Once per actor life.
    fn start_feed(&mut self) {
        let Some(BtcEndpoint::Kyoto(kyoto)) = &self.endpoint else {
            if !self.mempool.sources.is_empty() {
                info!(
                    "[mempool] sources is set but this wallet is not kyoto-backed (a bitcoind \
                     upstream has a mempool of its own); the feed is not started here"
                );
            }
            return;
        };
        let Some(target) = feed_target(
            &self.mempool,
            self.network,
            kyoto.peers(),
            kyoto.receive_window(),
        ) else {
            if !self.mempool.sources.is_empty() {
                warn!(
                    network = self.network.name(),
                    "[mempool] names no source that can run for this wallet (p2p needs a \
                     kyoto:// trusted peer or p2p_peer; mempool_space needs a public instance \
                     for the network or mempool_space_url); running without the 0-conf feed"
                );
            }
            warn_no_mempool_view(self.mempool_rebuild, self.allow_sends_without_mempool_view);
            return;
        };
        let source = target.source();
        let endpoint = target.describe();
        info!(
            source = source.as_str(),
            %endpoint,
            "starting the mempool feed (0-conf receives)"
        );
        let snapshots = target.takes_snapshots();
        if !snapshots {
            warn_no_mempool_view(self.mempool_rebuild, self.allow_sends_without_mempool_view);
        }
        self.feed_status = Some(MempoolFeedStatus {
            source: source.as_str(),
            endpoint,
            connected: false,
            last_delta: None,
            deltas: 0,
            matched: 0,
            dropped: 0,
            snapshot_applied: snapshots.then_some(false),
            peer_bloom: None,
            snapshot_progress: None,
        });
        self.feed = Some(MempoolFeed::start(
            target,
            self.reconnect_base,
            self.reconnect_max,
        ));
        self.publish_status();
    }

    /// Drain every queued feed event. Returns whether a delta changed the wallet.
    fn feed_step(&mut self) -> bool {
        let mut worked = false;
        while let Some(event) = self.feed.as_mut().and_then(MempoolFeed::try_next) {
            worked |= self.on_feed_event(event);
        }
        worked
    }

    /// One feed event. Returns whether it changed the wallet.
    fn on_feed_event(&mut self, event: FeedEvent) -> bool {
        match event {
            FeedEvent::Connected { peer_bloom } => {
                // A new connection's view starts over: sends wait for its first snapshot
                // (requested at connect) rather than trusting the last link's.
                self.set_feed_ready(false);
                let mut warn_no_bloom = false;
                if let Some(status) = &mut self.feed_status {
                    status.connected = true;
                    status.peer_bloom = peer_bloom;
                    status.snapshot_progress = None;
                    // A snapshot-taking feed on a peer without NODE_BLOOM is answered only
                    // under a whitelist; say so once, since the failure otherwise shows
                    // only as a reconnect loop and refused sends.
                    warn_no_bloom = status.snapshot_applied.is_some()
                        && peer_bloom == Some(false)
                        && !self.warned_no_bloom;
                }
                if warn_no_bloom {
                    self.warned_no_bloom = true;
                    warn!("{NO_BLOOM_PEER}");
                }
                self.publish_status();
                false
            }
            FeedEvent::Disconnected(_) => {
                self.set_feed_ready(false);
                if let Some(status) = &mut self.feed_status {
                    status.connected = false;
                    status.snapshot_progress = None;
                }
                self.publish_status();
                false
            }
            FeedEvent::Delta(delta) => self.apply_feed_delta(delta),
            FeedEvent::Snapshot(snapshot) => self.apply_feed_snapshot(&snapshot),
            // The snapshot being collected moved: published, so the wait shows as progress.
            FeedEvent::SnapshotProgress(progress) => {
                if let Some(status) = &mut self.feed_status {
                    status.snapshot_progress = Some(progress);
                }
                self.publish_status();
                false
            }
        }
    }

    /// The P2P source's view of the node's whole mempool. Two things follow from it. A
    /// wallet transaction the feed had reported held and that the node no longer lists is
    /// queued for eviction (deferred like a websocket `removed`, for the same reason: a
    /// mined transaction leaves the mempool too). And every unconfirmed wallet transaction
    /// the node does list is known held - the wallet's own sends included, which the
    /// rebroadcast pass then stops re-announcing. Never changes the wallet directly.
    fn apply_feed_snapshot(&mut self, snapshot: &crate::btc::mempool_feed::FeedSnapshot) -> bool {
        let held = &snapshot.held;
        // Whether this snapshot establishes the mempool view. For a wallet that started
        // with no history only a full one requested once it had reached tip does: the
        // transactions of an earlier snapshot were matched against a wallet that did not
        // yet hold the outputs they spend, so its own earlier sends went unrecognized.
        let counts = match self.mempool_rebuild {
            MempoolRebuild::NotNeeded => true,
            MempoolRebuild::AwaitingTip => false,
            MempoolRebuild::Requested(at) => snapshot.full && snapshot.requested_at >= at,
        };
        if counts {
            if self.mempool_rebuild != MempoolRebuild::NotNeeded {
                info!(
                    held = held.len(),
                    "mempool view rebuilt: every transaction the node holds was matched \
                     against the synced wallet; sends are open"
                );
                self.note_mempool_view_established();
            }
            self.set_feed_ready(true);
        }
        let now = unix_now();
        if let Some(status) = &mut self.feed_status {
            status.last_delta = Some(now);
            status.deltas += 1;
            // Delivered: the collection it reported on is over.
            status.snapshot_progress = None;
        }
        let gone: Vec<Txid> = self
            .feed_held
            .iter()
            .filter(|txid| !held.contains(*txid))
            .copied()
            .collect();
        for txid in gone {
            self.feed_held.remove(&txid);
            if self
                .wallet
                .get_tx(txid)
                .is_some_and(|wtx| !wtx.chain_position.is_confirmed())
            {
                debug!(%txid, "mempool feed: the node no longer holds a wallet transaction");
                self.feed_pending_evictions.entry(txid).or_insert(now);
            }
        }
        let unconfirmed: Vec<Txid> = self
            .wallet
            .transactions()
            .filter(|wtx| !wtx.chain_position.is_confirmed())
            .map(|wtx| wtx.tx_node.txid)
            .filter(|txid| held.contains(txid))
            .collect();
        for txid in unconfirmed {
            self.feed_held.insert(txid);
            self.feed_pending_evictions.remove(&txid);
        }
        self.publish_status();
        false
    }

    /// Apply one delta: every added transaction that touches the wallet is recorded
    /// unconfirmed (the 0-conf sighting), and every removed txid the wallet holds
    /// unconfirmed is queued for eviction at the next scan tip (see
    /// [`Self::feed_pending_evictions`] for why not now). Returns whether the wallet changed.
    fn apply_feed_delta(&mut self, delta: FeedDelta) -> bool {
        let now = unix_now();
        if let Some(status) = &mut self.feed_status {
            status.last_delta = Some(now);
            status.deltas += 1;
            status.dropped += delta.dropped as u64;
        }
        let matched: Vec<(Arc<Transaction>, u64)> = delta
            .added
            .iter()
            .filter(|feed_tx| crate::btc::mempool_feed::wallet_relevant(&self.wallet, feed_tx))
            .map(|feed_tx| (feed_tx.tx.clone(), feed_tx.seen))
            .collect();
        let matched = self.drop_superseded_sightings(matched);
        for txid in &delta.removed {
            // Gone from the server's mempool: no longer known held (so the rebroadcast
            // pass may resubmit it if it turns out to still be valid), and a candidate for
            // eviction if the scan does not confirm it.
            self.feed_held.remove(txid);
            if self
                .wallet
                .get_tx(*txid)
                .is_some_and(|wtx| !wtx.chain_position.is_confirmed())
            {
                self.feed_pending_evictions.entry(*txid).or_insert(now);
            }
        }
        if matched.is_empty() {
            // Nothing for the wallet, but the delta itself is news: `last_delta` is what an
            // operator reads to tell a live feed from a silently dead one.
            self.publish_status();
            return false;
        }
        for (tx, _) in &matched {
            let txid = tx.compute_txid();
            info!(%txid, "mempool feed: a wallet transaction is in the mempool");
            self.feed_held.insert(txid);
            // Seen again means not evicted after all - the feed re-added it.
            self.feed_pending_evictions.remove(&txid);
        }
        if let Some(status) = &mut self.feed_status {
            status.matched += matched.len() as u64;
        }
        self.wallet.apply_unconfirmed_txs(matched);
        self.wallet_changed();
        self.persist("mempool feed");
        self.feed_held.retain(|txid| {
            self.wallet
                .get_tx(*txid)
                .is_some_and(|wtx| !wtx.chain_position.is_confirmed())
        });
        self.publish_status();
        true
    }

    /// Settle the deferred feed evictions against a wallet that has just reached tip: a
    /// transaction the scan anchored meanwhile was mined, not evicted, and is forgotten
    /// here; one still unconfirmed is evicted for real. Returns whether anything was.
    fn settle_feed_evictions(&mut self) -> bool {
        if self.feed_pending_evictions.is_empty() {
            return false;
        }
        let pending = std::mem::take(&mut self.feed_pending_evictions);
        let evicted: Vec<(Txid, u64)> = pending
            .into_iter()
            .filter(|(txid, _)| {
                self.wallet
                    .get_tx(*txid)
                    .is_some_and(|wtx| !wtx.chain_position.is_confirmed())
            })
            .collect();
        if evicted.is_empty() {
            return false;
        }
        self.retire(evicted, "mempool feed eviction");
        true
    }

    /// The wallet's view of its own unconfirmed history is established: every transaction
    /// the upstream holds was matched against the synced wallet, so an earlier instance's
    /// pending sends - if any - are now in it. Persisted (`SeedHistory::Verified`), so the
    /// next start of this database does not gate again. A failed write is logged, not
    /// fatal: the in-memory state still opens sends now, and the cost is one more gated
    /// start later, the safe direction.
    fn note_mempool_view_established(&mut self) {
        self.mempool_rebuild = MempoolRebuild::NotNeeded;
        match self.persister.save_seed_history(SeedHistory::Verified) {
            Ok(()) => self.seed_history = Some(SeedHistory::Verified),
            Err(e) => warn!("could not record the established mempool view: {e:#}"),
        }
        self.publish_status();
    }

    /// Record whether the mempool view is established, copied into the feed status.
    fn set_feed_ready(&mut self, ready: bool) {
        self.feed_ready = ready;
        if let Some(status) = &mut self.feed_status {
            if status.snapshot_applied.is_some() {
                status.snapshot_applied = Some(ready);
            }
        }
        self.publish_status();
    }

    /// Once a wallet that started with no history reaches tip, ask the feed for a full
    /// snapshot: every transaction the node holds, fetched again and matched against a
    /// wallet that now holds its outputs - which is what makes its own unconfirmed sends
    /// from before the restart visible. Once per actor life.
    fn maybe_request_mempool_rebuild(&mut self) {
        if self.mempool_rebuild != MempoolRebuild::AwaitingTip || !self.at_tip {
            return;
        }
        let Some(feed) = &self.feed else {
            return;
        };
        // Only a snapshot-taking feed can refetch.
        if self
            .feed_status
            .as_ref()
            .and_then(|s| s.snapshot_applied)
            .is_none()
        {
            return;
        }
        info!(
            "the wallet reached tip from an empty history; refetching the node's whole \
             mempool to find its own unconfirmed transactions (sends wait for it)"
        );
        self.mempool_rebuild = MempoolRebuild::Requested(Instant::now());
        feed.request_full_snapshot();
    }

    /// Whether a send may proceed - every spend of the wallet's coins: `sendtoaddress`/
    /// `sendmany`, `bumpfee`, and a `sendrawtransaction` that spends wallet outputs. Until
    /// a mempool view is established, a database that may be missing an earlier
    /// instance's unconfirmed sends sees their inputs as unspent, and a send could
    /// double-spend one. Over kyoto, [`kyoto_send_gate`] has the rules. Over bitcoind
    /// ([`bitcoind_send_gate`]) the view is the node's mempool, matched by the first
    /// mempool pass at tip, so such a database waits for that pass and nothing else does.
    fn send_gate(&self) -> Result<(), RpcError> {
        if matches!(self.endpoint, Some(BtcEndpoint::Bitcoind(_))) {
            return bitcoind_send_gate(self.mempool_rebuild != MempoolRebuild::NotNeeded);
        }
        if !matches!(self.conn, Some(Conn::Kyoto(_))) {
            return Ok(());
        }
        kyoto_send_gate(
            self.feed_status
                .as_ref()
                .is_some_and(|s| s.snapshot_applied.is_some()),
            self.feed_ready,
            self.mempool_rebuild != MempoolRebuild::NotNeeded,
            self.allow_sends_without_mempool_view,
        )
    }

    /// The gate as the status reports it: the connection check a send makes first, then
    /// [`BtcActor::send_gate`], composed by [`send_gate_status_of`].
    fn send_gate_status(&self) -> SendGateStatus {
        let verdict = if self.conn.is_none() {
            Err(RpcError::new(codes::RPC_WALLET_ERROR, NO_UPSTREAM))
        } else {
            self.send_gate()
        };
        send_gate_status_of(
            verdict,
            self.feed_status.as_ref(),
            self.seed_history,
            self.allow_sends_without_mempool_view,
        )
    }

    fn publish_status(&self) {
        let state = if self.conn.is_none() {
            BtcConnState::Down
        } else if self.at_tip {
            BtcConnState::Ready
        } else {
            BtcConnState::Syncing
        };
        self.status_tx.send_replace(status_of(
            &self.wallet,
            state,
            self.birthday_anchor.as_ref(),
            self.birthday_block_time,
            self.catch_up.as_ref(),
            self.feed_status.as_ref(),
            self.send_gate_status(),
        ));
    }

    /// Retire evicted transactions for good where BDK will not: write the tombstone beside
    /// the eviction, and when any of them holds an anchor - a once-confirmed transaction the
    /// eviction cannot demote - reload the wallet so the load-time strip takes effect now
    /// rather than at the next daemon start. See `Persister::retire_tx`.
    fn retire(&mut self, evicted: Vec<(Txid, u64)>, why: &str) {
        let mut anchored = false;
        for (txid, _) in &evicted {
            if self.wallet.tx_graph().all_anchors().contains_key(txid) {
                anchored = true;
            }
            self.unconfirmed_since.remove(txid);
            self.rebroadcast_rejections.remove(txid);
            self.feed_held.remove(txid);
            self.feed_pending_evictions.remove(txid);
        }
        self.wallet.apply_evicted_txs(evicted.iter().copied());
        self.wallet_changed();
        // The tombstones and the eviction they accompany land in ONE SQLite transaction. Written
        // separately, a tombstone that outlived a failed eviction write reloaded the transaction
        // with its anchors stripped but no `last_evicted` - canonical and unconfirmed, wrong on
        // both sides. A failed write keeps the eviction staged in memory for the next persist,
        // writes no tombstone, and skips the reload (which would only read the old log back).
        let wallet = &mut self.wallet;
        let written = self.persister.transactionally(|persister| {
            for (txid, at) in &evicted {
                persister.retire_tx(txid, *at)?;
            }
            wallet
                .persist(persister)
                .map(|_| ())
                .map_err(|e| anyhow::anyhow!("persist the eviction: {e:#}"))
        });
        match &written {
            Ok(()) => info!(
                retired = evicted.len(),
                anchored,
                "retired evicted transactions ({why}){}",
                if anchored {
                    "; reloading the wallet to drop their stale anchors"
                } else {
                    ""
                }
            ),
            Err(e) => error!(
                retired = evicted.len(),
                "failed to record the retirement ({why}); the eviction stays staged for the next \
                 persist and no tombstone was written: {e:#}"
            ),
        }
        if anchored && written.is_ok() {
            self.reload_wallet(why);
        }
        let state = if self.at_tip {
            BtcConnState::Ready
        } else {
            BtcConnState::Syncing
        };
        self.status_tx.send_replace(status_of(
            &self.wallet,
            state,
            self.birthday_anchor.as_ref(),
            self.birthday_block_time,
            self.catch_up.as_ref(),
            self.feed_status.as_ref(),
            self.send_gate_status(),
        ));
    }

    /// Reload the wallet from the persister - the only way an edit the changeset log makes
    /// on the way in (`Persister::initialize`) reaches the live wallet - and rebuild the
    /// connection, whose emitter or light client is positioned on the old one. A deliberate
    /// restart, not an outage: no backoff, the next pass redials at once from the wallet's
    /// own checkpoint, which the reload does not move.
    fn reload_wallet(&mut self, why: &str) {
        let keys = match AccountKeys::from_wallet(&self.wallet) {
            Ok(keys) => keys,
            Err(e) => {
                warn!("cannot reload the wallet ({why}): {e:#}");
                return;
            }
        };
        let load = Wallet::load()
            .check_network(keys::network(self.network))
            .lookahead(self.reads.lookahead)
            .descriptor(
                KeychainKind::External,
                Some(keys.descriptor(KeychainKind::External)),
            )
            .descriptor(
                KeychainKind::Internal,
                Some(keys.descriptor(KeychainKind::Internal)),
            );
        match PersistedWallet::load(&mut self.persister, load) {
            Ok(Some(wallet)) => {
                self.wallet = wallet;
                self.wallet_changed();
                info!(
                    height = self.wallet.latest_checkpoint().height(),
                    "reloaded the wallet ({why}); the retired transactions are gone"
                );
            }
            Ok(None) => warn!("cannot reload the wallet ({why}): the database is empty"),
            Err(e) => {
                warn!("cannot reload the wallet ({why}): {e:#}");
                return;
            }
        }
        self.conn = None;
        self.at_tip = false;
        self.rebroadcast_tip = None;
        self.node_mempool = None;
    }

    /// The kyoto backend's only evidence that a reorged-out receive was double-spent is
    /// time. There is no mempool and no verdict there, and the conflict - spending the
    /// sender's outputs, paying someone else - touches no wallet script, so the light
    /// client never fetches its block. But a receive is only ever unconfirmed on this
    /// backend because a reorg unwound it (nothing else puts an unconfirmed foreign
    /// transaction in the wallet), a valid one is re-mined within a block or two, and a
    /// conflicted one never is. So a once-confirmed received transaction still unconfirmed
    /// after the network's reorg depth of tips (`kyoto::anchor_reorg_margin`) is retired.
    /// The wallet's own sends are exempt: their inputs are wallet scripts, so a conflict
    /// spending them is filter-visible and BDK retires them directly; and a transaction the
    /// wallet only ever saw unconfirmed (one it broadcast itself) has no anchor and is left
    /// to BDK's own seen-versus-evicted accounting. Returns whether anything was retired.
    fn expire_reorged_receives(&mut self) -> bool {
        let tip = self.tip_height();
        let margin = crate::btc::kyoto::anchor_reorg_margin(self.network);
        let anchors = self.wallet.tx_graph().all_anchors();
        let mut current = HashSet::new();
        let mut expired = Vec::new();
        for wtx in self.wallet.transactions() {
            if wtx.chain_position.is_confirmed() {
                continue;
            }
            let txid = wtx.tx_node.txid;
            if !anchors.contains_key(&txid)
                || self.wallet.sent_and_received(&wtx.tx_node.tx).0 > Amount::ZERO
            {
                continue;
            }
            current.insert(txid);
            let since = *self.unconfirmed_since.entry(txid).or_insert(tip);
            if tip.saturating_sub(since) >= margin {
                expired.push((txid, unix_now()));
            }
        }
        self.unconfirmed_since
            .retain(|txid, _| current.contains(txid));
        if expired.is_empty() {
            return false;
        }
        for (txid, _) in &expired {
            warn!(
                %txid,
                margin,
                "a received transaction reorged out of its block and stayed unconfirmed for \
                 the reorg depth: retiring it as double-spent (it returns if it confirms)"
            );
        }
        self.retire(expired, "reorg-expired receive");
        true
    }

    /// Dial the endpoint and build the emitter. Returns whether a connection now exists.
    fn connect(&mut self) -> bool {
        let Some(endpoint) = self.endpoint.clone() else {
            return false;
        };
        let dial = match &endpoint {
            BtcEndpoint::Bitcoind(e) => {
                tokio::task::block_in_place(|| e.connect_blocking()).map(|rpc| {
                    info!(
                        upstream = %endpoint.describe(),
                        node_tip = rpc.tip_at_connect,
                        wallet_height = self.wallet.latest_checkpoint().height(),
                        "connected to the upstream"
                    );
                    // Hand the emitter the wallet's unconfirmed transactions so mempool
                    // evictions of them are reported (a wallet with none is the empty set).
                    let expected: Vec<Arc<Transaction>> = self
                        .wallet
                        .transactions()
                        .filter(|wtx| !wtx.chain_position.is_confirmed())
                        .map(|wtx| wtx.tx_node.tx.clone())
                        .collect();
                    let emitter = Emitter::new(
                        rpc.client(),
                        self.wallet.latest_checkpoint(),
                        self.birthday,
                        expected,
                    );
                    Conn::Bitcoind {
                        rpc,
                        emitter: Some(emitter),
                        mempool: None,
                    }
                })
            }
            // Kyoto "connects" by starting its node task; peer discovery and header sync
            // run in the background, so this returns before the client has a tip. There is
            // nothing to hand it about unconfirmed transactions - it has no mempool.
            BtcEndpoint::Kyoto(e) => {
                let birthday = crate::btc::kyoto::KyotoBirthday {
                    height: self.birthday,
                    time: self.birthday_time,
                    anchor: self.birthday_anchor,
                    block_time: self.birthday_block_time,
                };
                let resync = crate::btc::kyoto::resync_depth(self.header_sync_failures);
                e.connect(&self.wallet, &birthday, resync, self.rescan_from)
                    .map(|kyoto| {
                        info!(
                            upstream = %endpoint.describe(),
                            wallet_height = self.wallet.latest_checkpoint().height(),
                            "started the light client (peer discovery runs in the background)"
                        );
                        Conn::Kyoto(kyoto)
                    })
            }
        };
        match dial {
            Ok(conn) => {
                // The birthday block's time, for display, from a node that can answer it
                // directly - once, on the first connect that succeeds (a birthday above the
                // node's tip, or a failed call, simply leaves it for the next connect).
                if self.birthday_block_time.is_none() {
                    if let Conn::Bitcoind { rpc, .. } = &conn {
                        let birthday = self.birthday;
                        self.birthday_block_time =
                            tokio::task::block_in_place(|| rpc.block_time_blocking(birthday)).ok();
                    }
                }
                // The catch-up this connection runs, for the status: over bitcoind from
                // the wallet's checkpoint to the node's height at connect; over kyoto from
                // the header tree's start, the tip unknown until the first progress report.
                let started = unix_now();
                self.catch_up = Some(match &conn {
                    Conn::Bitcoind { rpc, .. } => {
                        let from = self.wallet.latest_checkpoint().height();
                        let tip = u32::try_from(rpc.tip_at_connect).unwrap_or(u32::MAX);
                        ScanProgress {
                            from,
                            height: from,
                            tip: Some(tip.max(from)),
                            started,
                        }
                    }
                    Conn::Kyoto(kyoto) => ScanProgress {
                        from: kyoto.tree_start(),
                        height: kyoto.tree_start(),
                        tip: None,
                        started,
                    },
                });
                self.conn = Some(conn);
                self.at_tip = false;
                // A fresh connection rebroadcasts once at its first tip, whatever the hash.
                self.rebroadcast_tip = None;
                self.node_mempool = None;
                // A bitcoind dial that succeeded is proof the node is back, so the backoff
                // resets here. A kyoto "dial" cannot fail - it only starts the node task -
                // so resetting it here made every redial take the attempt-0 delay: a node
                // that kept failing was rebuilt, headers re-synced, once a second. Its
                // backoff resets on the first update the client delivers instead.
                if matches!(self.conn, Some(Conn::Bitcoind { .. })) {
                    self.backoff.reset();
                }
                self.reconnect_warned = false;
                self.status_tx.send_replace(status_of(
                    &self.wallet,
                    BtcConnState::Syncing,
                    self.birthday_anchor.as_ref(),
                    self.birthday_block_time,
                    self.catch_up.as_ref(),
                    self.feed_status.as_ref(),
                    self.send_gate_status(),
                ));
                true
            }
            Err(e) => {
                let delay = self.backoff.next_delay();
                if self.reconnect_warned {
                    debug!("connect to the upstream failed (retrying in {delay:?}): {e:#}");
                } else {
                    warn!("connect to the upstream failed (retrying in {delay:?}): {e:#}");
                    self.reconnect_warned = true;
                }
                self.next_attempt = Instant::now() + delay;
                self.status_tx.send_replace(status_of(
                    &self.wallet,
                    BtcConnState::Down,
                    self.birthday_anchor.as_ref(),
                    self.birthday_block_time,
                    self.catch_up.as_ref(),
                    self.feed_status.as_ref(),
                    self.send_gate_status(),
                ));
                false
            }
        }
    }

    fn drop_conn(&mut self) {
        self.conn = None;
        self.catch_up = None;
        self.at_tip = false;
        self.rebroadcast_tip = None;
        self.node_mempool = None;
        self.next_attempt = Instant::now() + self.backoff.next_delay();
        self.status_tx.send_replace(status_of(
            &self.wallet,
            BtcConnState::Down,
            self.birthday_anchor.as_ref(),
            self.birthday_block_time,
            self.catch_up.as_ref(),
            self.feed_status.as_ref(),
            self.send_gate_status(),
        ));
    }

    /// Resubmit the wallet's unconfirmed transactions to the upstream. See the module doc for
    /// when it runs; this is what it does.
    ///
    /// The candidate set is [`rebroadcast_set`] over the canonical unconfirmed wallet
    /// transactions - what the wallet funded and what that spends from, or, with
    /// `rebroadcast_received`, all of them (Bitcoin Core's `ResubmitWalletTransactions`) -
    /// minus what the upstream's mempool is known to hold ([`Self::node_mempool`],
    /// [`Self::feed_held`]).
    /// Received payments are left out by default because re-announcing one is a privacy
    /// leak: a stranger who pays an address a transaction that drops out of mempools can
    /// watch which node announces it again and link the address to that node's IP address.
    /// The sender can retransmit it, and the operator can with `sendrawtransaction`. Parents
    /// go before children, so an own chain of unconfirmed sends is accepted in order rather
    /// than the child failing on a missing input the next line would have supplied.
    ///
    /// Over bitcoind each verdict is classified ([`classify_rejection`]): an accepted
    /// resubmission and an already-mined one need nothing more; a confirmed conflict (the
    /// inputs are gone from the UTXO set, and no input waits on an unconfirmed wallet
    /// parent) is terminal, so the transaction is marked **evicted** - a send's inputs free
    /// up, a receive stops counting toward the unconfirmed balance, and neither lingers as
    /// a transaction that can never confirm (an eviction is not final in BDK's model: a
    /// later block or mempool sighting re-canonicalizes it); everything else, `non-final`
    /// (the reorg case: the locktime height arrives on its own) and fee policy (mempool
    /// minimums move) included, simply retries at the next tip. A transport failure drops
    /// the connection like any other. Over kyoto there are no verdicts at all, so each
    /// transaction is re-announced on a detached task: a peer that already holds it never
    /// asks, the wait is bounded by the light client's broadcast timeout, and neither may
    /// hold the actor.
    async fn rebroadcast_pass(&mut self) {
        let tip = self.wallet.latest_checkpoint();
        self.rebroadcast_tip = Some(tip.hash());
        let candidates = self.rebroadcast_candidates();
        let live: HashSet<Txid> = candidates.iter().map(|c| c.txid).collect();
        self.rebroadcast_rejections
            .retain(|txid, _| live.contains(txid));
        if candidates.is_empty() {
            return;
        }
        debug!(
            candidates = candidates.len(),
            height = tip.height(),
            "rebroadcasting unconfirmed transactions"
        );
        let mut evicted = Vec::new();
        for candidate in candidates {
            let RebroadcastCandidate { tx, txid, parents } = candidate;
            match self.conn.as_ref() {
                Some(Conn::Bitcoind { rpc, .. }) => {
                    // No fee-rate cap on a resubmission: every candidate was priced when it
                    // was first committed or relayed (an own send under the send path's
                    // checks, a raw broadcast under its caller's `maxfeerate`), and the
                    // node's default cap would otherwise refuse - at every tip, forever - a
                    // raw broadcast its caller accepted with `maxfeerate = 0`.
                    let outcome =
                        tokio::task::block_in_place(|| rpc.broadcast_blocking(&tx, Some(0)));
                    match outcome {
                        Ok(_) => {
                            self.rebroadcast_rejections.remove(&txid);
                            info!(%txid, height = tip.height(), "re-broadcast an unconfirmed transaction");
                        }
                        Err(BroadcastError::Rejected { code, message }) => {
                            match classify_rejection(code, &message, parents) {
                                RebroadcastVerdict::AlreadyInChain => {
                                    debug!(%txid, "rebroadcast: already in the chain (the block is on its way)");
                                }
                                RebroadcastVerdict::ConfirmedConflict => {
                                    warn!(
                                        %txid,
                                        "rebroadcast: the inputs were spent by a confirmed \
                                         conflict ({code}: {message}); marking the transaction \
                                         evicted"
                                    );
                                    evicted.push((txid, unix_now()));
                                }
                                RebroadcastVerdict::Retry => {
                                    let verdict = format!("{code}: {message}");
                                    // `non-final` is the expected reorg shape and clears by
                                    // itself; anything else WARNs once, then repeats at DEBUG.
                                    let repeat =
                                        self.rebroadcast_rejections.get(&txid) == Some(&verdict);
                                    if repeat || message.contains("non-final") {
                                        debug!(%txid, "rebroadcast rejected, retrying at the next tip ({verdict})");
                                    } else {
                                        warn!(%txid, "rebroadcast rejected, retrying at the next tip ({verdict})");
                                    }
                                    self.rebroadcast_rejections.insert(txid, verdict);
                                }
                            }
                        }
                        Err(BroadcastError::Transport(e)) => {
                            warn!("rebroadcast transport error (reconnecting with backoff): {e:#}");
                            self.drop_conn();
                            return;
                        }
                    }
                }
                Some(Conn::Kyoto(kyoto)) => {
                    let requester = kyoto.requester();
                    let span = tracing::Span::current();
                    tokio::spawn(
                        async move {
                            match crate::btc::kyoto::announce(requester, &tx).await {
                                Ok(true) => info!(%txid, "re-broadcast an unconfirmed transaction (a peer requested it)"),
                                Ok(false) => debug!(%txid, "re-announced an unconfirmed transaction; no peer asked for it"),
                                Err(e) => warn!(%txid, "re-announcing an unconfirmed transaction failed: {e:#}"),
                            }
                        }
                        .instrument(span),
                    );
                }
                None => return,
            }
        }
        if !evicted.is_empty() {
            self.retire(evicted, "rebroadcast eviction");
        }
    }

    /// The rebroadcast pass's input, parents first. See [`Self::rebroadcast_pass`].
    fn rebroadcast_candidates(&self) -> Vec<RebroadcastCandidate> {
        let unconfirmed: HashMap<Txid, Arc<Transaction>> = self
            .wallet
            .transactions()
            .filter(|wtx| !wtx.chain_position.is_confirmed())
            .map(|wtx| (wtx.tx_node.txid, wtx.tx_node.tx.clone()))
            .collect();
        let eligible =
            rebroadcast_set(&unconfirmed, self.funded_txids(), self.rebroadcast_received);
        let candidates = unconfirmed
            .iter()
            .filter(|(txid, _)| eligible.contains(*txid))
            .filter(|(txid, _)| {
                !self
                    .node_mempool
                    .as_ref()
                    .is_some_and(|mempool| mempool.contains(*txid))
                    // Over kyoto the feed is the one mempool view there is: a transaction
                    // it reports held has propagated, so re-announcing it is noise.
                    && !self.feed_held.contains(*txid)
            })
            .map(|(txid, tx)| {
                let parents = classify_parents(
                    tx,
                    |parent| unconfirmed.contains_key(&parent),
                    |parent| self.wallet.get_tx(parent).is_some(),
                );
                RebroadcastCandidate {
                    tx: tx.clone(),
                    txid: *txid,
                    parents,
                }
            })
            .collect();
        order_parents_first(candidates)
    }

    fn persist(&mut self, what: &str) {
        if let Err(e) = self.wallet.persist(&mut self.persister) {
            // A persist failure loses staged data on restart, not live correctness; keep
            // serving and say so loudly.
            error!("failed to persist wallet changes after {what}: {e:#}");
        }
    }

    fn tip_height(&self) -> u32 {
        self.wallet.latest_checkpoint().height()
    }

    /// See [`BtcRecovery`].
    fn recovery(&self) -> BtcRecovery {
        self.reads.recovery(&self.wallet)
    }

    /// The read path's view of the wallet (see [`ReadView`]), built on first use since
    /// the last change.
    fn read_view(&self) -> &ReadView {
        self.reads.view(&self.wallet)
    }

    /// Forget the read view: the wallet changed. Called at every site that applies a
    /// block, an update, a sighting or an eviction, or swaps the wallet; a reveal alone
    /// changes nothing the view holds.
    fn wallet_changed(&mut self) {
        self.reads.changed();
    }

    /// See [`ReadView::funded`].
    fn funded_txids(&self) -> &HashSet<Txid> {
        &self.read_view().funded
    }

    /// Drop mempool sightings of transactions the wallet holds as *replaced by one of its own
    /// unconfirmed sends* - an original that `bumpfee` superseded. A sighting sets
    /// `last_seen`, and BDK keeps whichever of two conflicting unconfirmed transactions was
    /// seen later (a tie broken by txid), so a sighting that reached the wallet after the
    /// bump - the P2P feed relaying the original's announcement, a bitcoind mempool pass
    /// captured before the bump - would make the original canonical again, in the same
    /// second as often as not. The wallet's own replacement is authoritative until a block
    /// says otherwise: if the network kept the original instead, its confirmation settles it.
    ///
    /// Every sighting that survives is stamped after whatever it conflicts with
    /// ([`seen_after_conflicts`]): an upstream holds one of two conflicting transactions,
    /// so the one it reports now is the one that replaced the other. A foreign fee bump the
    /// P2P feed relays in its original's second (relay carries no first-seen time, so both
    /// are stamped with the second they arrived) would otherwise lose the tie half the time
    /// and stay hidden until a block settled it.
    fn drop_superseded_sightings(
        &self,
        sightings: Vec<(Arc<Transaction>, u64)>,
    ) -> Vec<(Arc<Transaction>, u64)> {
        sightings
            .into_iter()
            .filter(|(tx, _)| {
                let drop = replaced_by_own_send(&self.wallet, tx);
                if drop {
                    debug!(
                        txid = %tx.compute_txid(),
                        "ignoring a mempool sighting of a transaction the wallet replaced"
                    );
                }
                !drop
            })
            .map(|(tx, seen)| {
                let seen = seen_after_conflicts(&self.wallet, &tx, seen);
                (tx, seen)
            })
            .collect()
    }

    /// The coinbase outputs Core still calls immature (`coinbase_immature`), withheld from
    /// coin selection: BDK's own rule would admit a reward one block before Core does, and
    /// `listunspent` already hides it for that block.
    fn immature_coinbase_outpoints(&self) -> Vec<OutPoint> {
        self.read_view()
            .unspent
            .iter()
            .filter(|output| coinbase_immature(&self.wallet, output))
            .map(|output| output.outpoint)
            .collect()
    }

    /// The wallet's unconfirmed transactions for ancestor-aware funding: fees, sizes,
    /// parents and Core's trust rule (see `crate::btc::ancestors`).
    fn ancestry(&self) -> Ancestry {
        wallet_ancestry(&self.wallet, self.funded_txids())
    }

    /// Unconfirmed outputs a send may not select: those whose ancestry the wallet cannot
    /// price - a foreign sender's unconfirmed payment, first of all (Core's untrusted).
    fn unpriceable_unconfirmed(&self, ancestry: &Ancestry) -> Vec<OutPoint> {
        self.read_view()
            .unspent
            .iter()
            .filter(|output| !output.chain_position.is_confirmed())
            .filter(|output| !ancestry.is_spendable(&output.outpoint.txid))
            .map(|output| output.outpoint)
            .collect()
    }

    async fn handle(&mut self, cmd: BtcCommand) {
        match cmd {
            BtcCommand::NewAddress { reply } => {
                let address = self.reads.reveal_next_address(&mut self.wallet);
                let result = self
                    .wallet
                    .persist(&mut self.persister)
                    .map(|_| address.to_string())
                    .map_err(|e| RpcError::misc(format!("persist revealed address: {e:#}")));
                let _ = reply.send(result);
            }
            BtcCommand::Recovery { reply } => {
                let _ = reply.send(Ok(self.recovery()));
            }
            BtcCommand::SpendPolicy { reply } => {
                let _ = reply.send(Ok(self.spend_policy_status()));
            }
            BtcCommand::Balance { reply } => {
                let _ = reply.send(Ok(self.reads.balance(&self.wallet)));
            }
            BtcCommand::ListUnspent { reply } => {
                let _ = reply.send(Ok(self.reads.list_unspent(&self.wallet)));
            }
            BtcCommand::AddressInfo { address, reply } => {
                let _ = reply.send(address_info(&self.wallet, &address));
            }
            BtcCommand::Send {
                recipients,
                options,
                reply,
            } => {
                let result = self.do_send(recipients, options).await;
                let _ = reply.send(result);
            }
            BtcCommand::Broadcast {
                hex,
                max_fee_rate_sat_per_kvb,
                reply,
            } => {
                let result = self.do_broadcast(hex, max_fee_rate_sat_per_kvb).await;
                let _ = reply.send(result);
            }
            BtcCommand::AbandonTransaction { txid, reply } => {
                let _ = reply.send(self.do_abandon(txid));
            }
            BtcCommand::BumpFee {
                txid,
                options,
                reply,
            } => {
                let result = self.do_bump_fee(txid, options).await;
                let _ = reply.send(result);
            }
            BtcCommand::ListTransactions { count, skip, reply } => {
                let _ = reply.send(Ok(tx_history(&self.wallet, count, skip)));
            }
            BtcCommand::SinceBlock {
                since,
                target_confirmations,
                reply,
            } => {
                let _ = reply.send(Ok(since_block(&self.wallet, since, target_confirmations)));
            }
            BtcCommand::EstimateFee {
                target,
                conservative,
                reply,
            } => {
                let result = self
                    .estimate_fee_at(target, conservative)
                    .await
                    .map(|answer| {
                        answer.map(|(rate, source)| {
                            (rate.to_sat_per_kwu().saturating_mul(4), source.to_string())
                        })
                    })
                    .map_err(|e| RpcError::new(codes::RPC_WALLET_ERROR, format!("{e:#}")));
                let _ = reply.send(result);
            }
            BtcCommand::TxCount { reply } => {
                let _ = reply.send(Ok(self.reads.tx_count(&self.wallet)));
            }
            BtcCommand::GetTransaction { txid, reply } => {
                let _ = reply.send(get_transaction(&self.wallet, &txid));
            }
            BtcCommand::ReceivedByAddress { reply } => {
                let _ = reply.send(Ok(received_by_address(&self.wallet)));
            }
            BtcCommand::Descriptors { reply } => {
                let _ = reply.send(Ok(self.descriptors()));
            }
            BtcCommand::Unlock {
                passphrase,
                timeout_secs,
                reply,
            } => {
                let _ = reply.send(self.do_unlock(passphrase, timeout_secs));
            }
            BtcCommand::Lock { reply } => {
                let _ = reply.send(self.do_lock());
            }
        }
    }

    /// The two public descriptors the wallet scans with, see [`wallet_descriptors`]; the
    /// timestamp is the birthday block's time when known, else the recorded birthday's day.
    fn descriptors(&self) -> Vec<BtcDescriptor> {
        let timestamp = self
            .birthday_block_time
            .or(self.birthday_time)
            .unwrap_or_else(|| {
                crate::btc::birthdays::day_start_for_height(self.network, self.birthday)
                    .unwrap_or(0)
            });
        wallet_descriptors(&self.wallet, timestamp)
    }

    /// The upstream's fee rate for a send, in whichever dialect is connected.
    ///
    /// Bitcoind answers with `estimatesmartfee`. Kyoto has no such call and answers with a
    /// far coarser signal - see [`crate::btc::kyoto::estimate_fee_rate`] - so the mainnet fallback
    /// rule below is doing more work on that backend than on this one.
    /// The answer carries the name of the source that gave it, for `fee_reason`.
    async fn upstream_fee_rate(
        &mut self,
    ) -> anyhow::Result<Option<(bdk_wallet::bitcoin::FeeRate, &'static str)>> {
        self.estimate_fee_at(FEE_TARGET_BLOCKS, None).await
    }

    /// [`Self::upstream_fee_rate`] at a caller-chosen target - `estimatesmartfee`'s path.
    /// Bitcoind estimates at `target` in the requested mode. Over kyoto the HTTP oracles
    /// answer one horizon, so they ignore both; the peer tier honors the target (one
    /// quantile per target, `crate::btc::fee_samples`) and has no notion of a mode.
    async fn estimate_fee_at(
        &mut self,
        target: u16,
        conservative: Option<bool>,
    ) -> anyhow::Result<Option<(bdk_wallet::bitcoin::FeeRate, &'static str)>> {
        let requester = match self.conn.as_mut() {
            // Blocking and synchronous: answer here, before any await exists.
            Some(Conn::Bitcoind { rpc, .. }) => {
                let network = self.network;
                return tokio::task::block_in_place(|| {
                    bitcoind_fee_estimate(rpc, network, target, conservative)
                })
                .map(|rate| rate.map(|rate| (rate, "estimatesmartfee")));
            }
            Some(Conn::Kyoto(kyoto)) => {
                kyoto.arm_fee_sampler(Arc::clone(&self.fee_samples), self.network);
                kyoto.requester()
            }
            None => return Err(anyhow::anyhow!("no upstream connection")),
        };
        // Kyoto has no fee estimator of its own worth the name, so walk the configured oracle
        // chain (`[fees] sources`, by default mempool.space then Esplora then the on-chain
        // signals) and take the first answer. A tier failing is not a failed send - the chain
        // degrades to the next one, whichever kind it is: an operator who lists `peer_median`
        // first gets the HTTP oracles only when the peers cannot answer, which is the
        // privacy-maximal order and the reason the list is ordered at all. Only the LAST tier's
        // failure is the chain's failure, and it is reported as that tier reported it (an HTTP
        // tier's `Err` becomes the `Ok(None)` below; the peer tier's `Err` stays an `Err`, as
        // it always was when it stood alone at the end). `crate::btc::fees` documents what the
        // lookups do and do not reveal, and how to point them at an instance the operator runs.
        let chain = crate::btc::fees::oracle_chain(&self.fees, self.network);
        let last = chain.len().saturating_sub(1);
        for (i, tier) in chain.into_iter().enumerate() {
            match tier {
                crate::btc::fees::FeeTier::Http { source, url } => {
                    match crate::btc::fees::http_fee_rate(source, &url).await {
                        Ok(rate) => {
                            // The oracle's answer against what recent blocks paid: one far
                            // above them is broken or hostile, and falls through like a
                            // failure. No readable block leaves the sanity ceiling as the
                            // only bound, as it always was.
                            let ceiling = crate::btc::kyoto::oracle_ceiling(
                                requester.clone(),
                                Arc::clone(&self.fee_samples),
                                self.network,
                            )
                            .await
                            .unwrap_or_else(|e| {
                                debug!("no block data to check the fee oracle against ({e:#})");
                                None
                            });
                            match ceiling {
                                Some(ceiling) if rate > ceiling => warn!(
                                    source = source.as_str(),
                                    %url,
                                    oracle_sat_per_kwu = rate.to_sat_per_kwu(),
                                    ceiling_sat_per_kwu = ceiling.to_sat_per_kwu(),
                                    "the fee oracle's rate is implausibly far above what \
                                     recent blocks paid; falling through to the next fee \
                                     source"
                                ),
                                _ => return Ok(Some((rate, source.as_str()))),
                            }
                        }
                        Err(e) => warn!(
                            source = source.as_str(),
                            %url,
                            "fee lookup failed ({e:#}); falling through to the next fee source"
                        ),
                    }
                }
                crate::btc::fees::FeeTier::PeerMedian => {
                    let attempt = crate::btc::kyoto::estimate_fee_rate(
                        requester.clone(),
                        Arc::clone(&self.fee_samples),
                        self.network,
                        target,
                    )
                    .await
                    .map(|rate| {
                        rate.map(|rate| (rate, crate::config::FeeSource::PeerMedian.as_str()))
                    });
                    if i == last {
                        return attempt;
                    }
                    match attempt {
                        Ok(Some(answer)) => return Ok(Some(answer)),
                        Ok(None) => warn!(
                            "the peer-derived fee median had no answer; falling through to the \
                             next fee source"
                        ),
                        Err(e) => warn!(
                            "peer-derived fee median failed ({e:#}); falling through to the next \
                             fee source"
                        ),
                    }
                }
            }
        }
        // Every tier was skipped (no endpoint for this network) or failed. `do_send` turns
        // this into the same refusal-on-mainnet / 1 sat/vB-on-testnet posture a bitcoind with
        // no fee data gets, so an operator who removed `peer_median` from the chain lands
        // there deliberately rather than on a peer-dictated rate.
        Ok(None)
    }

    /// Broadcast in whichever dialect is connected: bitcoind's `sendrawtransaction`, or a
    /// kyoto announcement to the P2P peers. Failures come back as [`BroadcastError`]:
    /// bitcoind classifies rejection vs transport itself, and every kyoto failure is
    /// transport-shaped - a rejection there surfaces asynchronously in the log stream, so
    /// this call failing only ever means "no verdict" (see [`crate::btc::kyoto::announce`]).
    /// A kyoto announcement no peer answers within the timeout is not a failure but
    /// [`Relay::Queued`]: the light client holds the transaction and relays it later.
    ///
    /// `max_fee_rate_sat_per_kvb` is bitcoind's `maxfeerate` for this submission (`None`:
    /// the node's default); kyoto has no node to apply one, which is why `do_broadcast`
    /// checks the fee itself before it gets here.
    async fn upstream_broadcast(
        &mut self,
        tx: &Transaction,
        max_fee_rate_sat_per_kvb: Option<u64>,
    ) -> Result<Relay, BroadcastError> {
        let requester = match self.conn.as_ref() {
            Some(Conn::Bitcoind { rpc, .. }) => {
                return tokio::task::block_in_place(|| {
                    rpc.broadcast_blocking(tx, max_fee_rate_sat_per_kvb)
                })
                .map(|_| Relay::Relayed);
            }
            Some(Conn::Kyoto(kyoto)) => kyoto.requester(),
            None => {
                return Err(BroadcastError::Transport(anyhow::anyhow!(
                    "no upstream connection"
                )))
            }
        };
        match crate::btc::kyoto::announce(requester, tx).await {
            Ok(true) => Ok(Relay::Relayed),
            Ok(false) => Ok(Relay::Queued),
            Err(e) => Err(BroadcastError::Transport(e)),
        }
    }

    /// Record a transaction the upstream only *queued* (a kyoto announcement no peer
    /// answered) exactly as a relayed one, and say so: the inputs lock now, the rebroadcast
    /// pass re-announces it at every new tip, and `abandontransaction` is the way out if it
    /// never relays.
    fn note_queued(&self, txid: Txid) {
        warn!(
            %txid,
            "no peer requested the transaction within the broadcast timeout; recorded at \
             0-conf anyway (its inputs are locked and it is re-announced at each new tip, \
             the light client also holding it for the next peer) - check peer connectivity, \
             and `abandontransaction` releases the inputs if it never relays"
        );
    }

    /// Map a broadcast failure of a transaction the wallet holds **no record of** onto the
    /// RPC vocabulary - the `sendrawtransaction` of a foreign transaction, the one relay
    /// that has nothing to commit first. A rejection passes the node's own verify-family
    /// code and message through (the node answered; retrying the same bytes cannot
    /// succeed). A transport failure is `-4` - retry semantics, the opposite instruction -
    /// and drops a bitcoind connection so the next operation redials with backoff (the
    /// `Conn` convention); a kyoto connection is deliberately kept, since the light client
    /// itself holds the still-queued transaction and tearing it down would discard the
    /// pending relay. A wallet transaction takes [`Self::relay_committed`] instead, whose
    /// transport arm keeps the record rather than erroring.
    fn broadcast_failure(&mut self, e: BroadcastError) -> RpcError {
        match e {
            BroadcastError::Rejected { code, message } => RpcError::new(code, message),
            BroadcastError::Transport(err) => {
                if matches!(self.conn, Some(Conn::Bitcoind { .. })) {
                    self.drop_conn();
                }
                RpcError::new(
                    codes::RPC_WALLET_ERROR,
                    format!(
                        "broadcast failed before the upstream gave a verdict: {err:#}; retry \
                         once the upstream is reachable"
                    ),
                )
            }
        }
    }

    /// Commit a transaction to the wallet **before** it is relayed - Bitcoin Core's
    /// `CommitTransaction` order, and the order the crash window demands: the record is on
    /// disk (inputs locked, the transaction a rebroadcast candidate) before any byte of it
    /// can reach the network, so a crash between the two leaves a wallet that knows about
    /// its own send rather than one that will double-spend it. Relaying first, as this
    /// used to, left exactly that window open, and over kyoto - no mempool pass at
    /// reconnect to rediscover the send - nothing ever closed it.
    ///
    /// The apply is BDK's relevance-filtered one, so a foreign transaction stages nothing
    /// and [`Commit::NotOurs`] comes back: there is nothing to commit, and the caller relays
    /// it on the uncommitted path. A persist failure means the record is *not* on disk, so
    /// nothing is relayed: the sighting is withdrawn in memory with an eviction stamped at
    /// its own timestamp (BDK keeps a transaction canonical only while
    /// `last_evicted < last_seen`, so the tie excludes it and the inputs are free again)
    /// and the caller gets an actionable `-4`. The sighting's timestamp rides out on
    /// [`Commit::Recorded`] so a later withdrawal can stamp its eviction no earlier than
    /// the sighting - `SystemTime` is not monotonic, and an eviction one clock step
    /// *before* the sighting would leave the record canonical.
    ///
    /// `not_before` floors the sighting's timestamp: a fee bump passes one past the
    /// original's `last_seen`, since BDK resolves two conflicting unconfirmed transactions
    /// by the later sighting and breaks a tie by txid - a replacement committed in the same
    /// second as its original would otherwise lose half the time. `0` for no floor.
    fn commit_before_relay(
        &mut self,
        tx: &Arc<Transaction>,
        what: &str,
        not_before: u64,
    ) -> Result<Commit, RpcError> {
        let txid = tx.compute_txid();
        // A resubmission of a transaction the wallet once evicted (abandoned, retired) must
        // outrun that eviction, strictly - BDK keeps `last_evicted < last_seen` - or the
        // sighting changes nothing and the relay would go out over a record the wallet
        // still counts as withdrawn. The clock's second granularity makes "later" a floor,
        // not a given.
        let seen_at = match self.wallet.tx_graph().get_last_evicted(txid) {
            Some(evicted_at) => unix_now().max(evicted_at + 1),
            None => unix_now(),
        }
        .max(not_before);
        self.wallet
            .apply_unconfirmed_txs(vec![(Arc::clone(tx), seen_at)]);
        self.wallet_changed();
        if self.wallet.get_tx(txid).is_none() {
            return Ok(Commit::NotOurs);
        }
        if let Err(e) = self.wallet.persist(&mut self.persister) {
            self.wallet.apply_evicted_txs([(txid, seen_at)]);
            self.wallet_changed();
            error!(
                %txid,
                "failed to persist the wallet before relaying the {what}; nothing was \
                 broadcast and the record was withdrawn: {e:#}"
            );
            return Err(RpcError::new(
                codes::RPC_WALLET_ERROR,
                format!(
                    "could not persist the wallet before relaying the transaction ({e:#}); \
                     nothing was broadcast and its inputs stay unlocked - retry once the \
                     wallet database is writable"
                ),
            ));
        }
        Ok(Commit::Recorded { seen_at })
    }

    /// Relay a transaction [`Self::commit_before_relay`] has recorded, and settle the record
    /// on the outcome; the caller gets the txid and how the relay ended, since the record
    /// stands in every `Ok` and only the log line differs. Relayed or queued (a kyoto
    /// announcement no peer answered in time - [`Relay::Queued`]): the record stands.
    /// **Transport** (no verdict): the bytes may or may not have reached the network, and
    /// only the record can tell the wallet's next send that the inputs are spoken for, so
    /// it **stands** - Core's posture, which logs the failed relay and keeps the
    /// transaction for its resubmission loop - reported as [`RelayOutcome::Unrelayed`]
    /// with a WARN; the rebroadcast pass resubmits it at the next tip or reconnect, and
    /// `abandontransaction` releases the inputs if it never relays. A bitcoind connection
    /// is dropped for redial, exactly as on the uncommitted path.
    ///
    /// **Rejected** (bitcoind only - kyoto has no verdicts): the node's own code and
    /// message pass through, and the verdict is read the way the rebroadcast pass reads
    /// it ([`classify_rejection`] over the transaction's [`Parents`]) before the record is
    /// touched. A transaction the wallet funded - every own send, and a caller-built spend
    /// of wallet outputs - is withdrawn through [`Self::retire`]: the same bytes can never
    /// be accepted, so its inputs are freed for a differently built one. Two verdicts
    /// leave the record standing: `-27` already-in-chain, which says the block is on its
    /// way (a payment to this wallet mined ahead of its scan), and any verdict on a
    /// transaction with **foreign** parents (a received payment relayed on the sender's
    /// behalf), which proves nothing about it - it propagates on its own and is re-sighted
    /// or retired by the scan, not by a relay it was never ours to make.
    async fn relay_committed(
        &mut self,
        tx: &Transaction,
        seen_at: u64,
        what: &str,
        max_fee_rate_sat_per_kvb: Option<u64>,
    ) -> Result<(Txid, RelayOutcome), RpcError> {
        let txid = tx.compute_txid();
        match self.upstream_broadcast(tx, max_fee_rate_sat_per_kvb).await {
            Ok(Relay::Relayed) => Ok((txid, RelayOutcome::Relayed)),
            Ok(Relay::Queued) => {
                self.note_queued(txid);
                Ok((txid, RelayOutcome::Queued))
            }
            Err(BroadcastError::Rejected { code, message }) => {
                let parents = classify_parents(
                    tx,
                    |parent| {
                        self.wallet
                            .get_tx(parent)
                            .is_some_and(|wtx| !wtx.chain_position.is_confirmed())
                    },
                    |parent| self.wallet.get_tx(parent).is_some(),
                );
                let verdict = classify_rejection(code, &message, parents);
                let withdraw =
                    verdict != RebroadcastVerdict::AlreadyInChain && parents != Parents::Foreign;
                if withdraw {
                    warn!(
                        %txid,
                        code,
                        ?verdict,
                        "the upstream rejected the {what}: {message}; withdrawing the \
                         record (its inputs are released)"
                    );
                    // No earlier than the sighting: BDK keeps a transaction canonical
                    // while `last_evicted < last_seen`, and the clock may have stepped
                    // back during the round trip.
                    self.retire(
                        vec![(txid, seen_at.max(unix_now()))],
                        &format!("{what} rejected by the upstream"),
                    );
                } else {
                    warn!(
                        %txid,
                        code,
                        ?verdict,
                        ?parents,
                        "the upstream rejected the {what}: {message}; the record stands \
                         (the verdict does not settle it - the scan will)"
                    );
                }
                Err(RpcError::new(code, message))
            }
            Err(BroadcastError::Transport(err)) => {
                if matches!(self.conn, Some(Conn::Bitcoind { .. })) {
                    self.drop_conn();
                }
                warn!(
                    %txid,
                    "broadcast of the {what} failed before the upstream gave a verdict: \
                     {err:#}; recorded at 0-conf anyway (its inputs are locked and it is \
                     resubmitted at the next tip or reconnect) - `abandontransaction` \
                     releases the inputs if it never relays"
                );
                Ok((txid, RelayOutcome::Unrelayed))
            }
        }
    }

    /// Relay a transaction the wallet holds **no fresh record of**: a caller-built foreign
    /// transaction, or one already in the wallet (a resubmission), where the record is not
    /// this relay's to settle. The outcome is reported as is - a queued kyoto announcement
    /// comes back as [`Relay::Queued`] for the caller to answer - and a failure goes
    /// through [`Self::broadcast_failure`]. `max_fee_rate_sat_per_kvb` as on
    /// [`Self::upstream_broadcast`].
    async fn relay_uncommitted(
        &mut self,
        tx: &Transaction,
        max_fee_rate_sat_per_kvb: Option<u64>,
    ) -> Result<Relay, RpcError> {
        match self.upstream_broadcast(tx, max_fee_rate_sat_per_kvb).await {
            Ok(relay) => Ok(relay),
            Err(e) => Err(self.broadcast_failure(e)),
        }
    }

    async fn do_send(
        &mut self,
        recipients: Vec<(String, u64)>,
        options: BtcSendOptions,
    ) -> Result<BtcSent, RpcError> {
        // Checked here, before any fee-oracle round trip, and again at the signing step below
        // (the seed is borrowed only there, never across an await).
        self.require_signer()?;
        // Recipients first: pure checks, so a typo'd address or a bad amount is refused
        // before the send costs a fee-oracle round trip on the single-writer actor, and
        // answers the same `-5`/`-3` offline as online.
        let parsed = parse_recipients(&recipients, self.wallet.network())?;
        if self.conn.is_none() {
            return Err(RpcError::new(codes::RPC_WALLET_ERROR, NO_UPSTREAM));
        }
        self.send_gate()?;
        // Fee rate: the caller's explicit `fee_rate` when given (no estimation dial at all -
        // on the kyoto backend this is the one way to price a send without trusting
        // mempool.space or the peers' coarse signals), else the upstream's estimate, or -
        // matching bitcoind's fallbackfee posture - a 1 sat/vB floor on test networks only
        // (mainnet refuses rather than guessing). Whatever the source - the caller,
        // estimatesmartfee, mempool.space, or the kyoto peers' relay floor and block
        // medians - the rate passes the sanity ceiling HERE, at the one chokepoint every
        // send goes through, so no source (present or future) can dictate an absurd fee: it
        // becomes a refusal naming the number instead of a payment.
        let fee_rate = match options.fee_rate_sat_per_kvb {
            // sat/kvB -> sat/kwu is a /4 (1 vB = 4 WU), ceiling-divided so the built
            // transaction never pays under the rate the caller named - by weight, which is
            // how BDK prices every fee (against a rounded-up vsize the realized rate can
            // read fractionally under; the conservative satisfaction-weight estimate is
            // what covers relay floors in practice, same as the estimated-rate path).
            Some(kvb) => Some((FeeRate::from_sat_per_kwu(kvb.div_ceil(4)), "PayTxFee set")),
            None => self
                .upstream_fee_rate()
                .await
                .map_err(|e| RpcError::new(codes::RPC_WALLET_ERROR, format!("{e:#}")))?,
        };
        let (fee_rate, fee_reason) = match fee_rate {
            Some((rate, reason)) => (
                crate::btc::fees::enforce_sanity_ceiling(rate)
                    .map_err(|e| RpcError::new(codes::RPC_WALLET_ERROR, format!("{e:#}")))?,
                reason,
            ),
            None if self.network == BitcoinNetwork::Main => {
                return Err(RpcError::new(
                    codes::RPC_WALLET_ERROR,
                    "Fee estimation failed and no fallback applies on mainnet; retry once \
                     the node has fee data (or pass an explicit fee_rate)",
                ))
            }
            None => (FeeRate::from_sat_per_vb_u32(1), "Fallback fee"),
        };
        let started = Instant::now();
        // Ancestor-aware funding (`crate::btc::ancestors`): an unconfirmed output is priced
        // net of what its unconfirmed ancestry lacks at this rate, and one the wallet cannot
        // price is not spent at all.
        let ancestry = Arc::new(self.ancestry());
        let mut unspendable = self.immature_coinbase_outpoints();
        unspendable.extend(self.unpriceable_unconfirmed(&ancestry));
        let sequence = options
            .non_replaceable
            .then_some(bdk_wallet::bitcoin::Sequence::ENABLE_LOCKTIME_NO_RBF);
        // `fee_split = "output"`: each paying recipient's amount is cut by its own output's
        // share up front, and the send is then an ordinary one - the sender's change pays the
        // rest of the fee, so there is no fixed point to walk.
        let by_output = options.fee_split == BtcFeeSplit::Output;
        let parsed = if by_output {
            subtract_output_shares(&parsed, &options.subtract_fee_from, fee_rate)?
        } else {
            parsed
        };
        let (psbt, ancestor_fee) = if options.subtract_fee_from.is_empty() || by_output {
            let selection = AncestorAware::new(Arc::clone(&ancestry), fee_rate);
            let paid = selection.paid();
            let mut builder = self.wallet.build_tx().coin_selection(selection);
            builder.unspendable(unspendable);
            for (address, amount) in &parsed {
                builder.add_recipient(address.script_pubkey(), *amount);
            }
            builder.fee_rate(fee_rate);
            if let Some(sequence) = sequence {
                builder.set_exact_sequence(sequence);
            }
            let psbt = builder.finish().map_err(map_create_tx_error)?;
            (psbt, paid.load(std::sync::atomic::Ordering::Relaxed))
        } else {
            self.build_subtract_fee_psbt(
                &parsed,
                &options.subtract_fee_from,
                fee_rate,
                &ancestry,
                unspendable,
                sequence,
            )?
        };
        // The absolute-fee cap (Core's `-maxtxfee`), checked on the built PSBT before a
        // signer exists. The sanity ceiling bounds the *rate*; a large consolidation at a
        // sane rate can still carry a surprising total, and this is the one number the
        // operator actually pays.
        let fee = psbt
            .fee()
            .map_err(|e| RpcError::misc(format!("compute the psbt fee: {e}")))?;
        check_max_tx_fee(fee.to_sat(), self.fees.max_tx_fee_sat)?;
        // The spending policy, on the transaction exactly as built (what a
        // `subtractfeefromamount` send actually pays, change exempt), before a signer
        // exists.
        self.enforce_spend_policy(&psbt.unsigned_tx, None, "send")?;

        let tx = self.sign_and_extract(psbt)?;
        // Commit, then relay (module doc): the send is on disk at 0-conf - its inputs
        // locked against the next send's coin selection - before a byte of it can reach
        // the network. An own send always spends wallet outputs, so `NotOurs` cannot
        // happen here; treating it as recorded would relay without a record, which is the
        // window this order exists to close.
        let seen_at = match self.commit_before_relay(&tx, "send", 0)? {
            Commit::Recorded { seen_at } => seen_at,
            Commit::NotOurs => {
                return Err(RpcError::misc(
                    "the built transaction is not recognized as a wallet transaction; \
                     nothing was broadcast",
                ))
            }
        };
        let (txid, outcome) = self.relay_committed(&tx, seen_at, "send", None).await?;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        if ancestor_fee > 0 {
            info!(
                %txid,
                ancestor_fee,
                "the send pays toward its unconfirmed parents so they confirm at its rate \
                 (ancestor-aware funding)"
            );
        }
        match outcome {
            RelayOutcome::Relayed => info!(
                %txid,
                recipients = recipients.len(),
                elapsed_ms,
                "sent transaction"
            ),
            // Committed, not yet relayed: the WARN above says why. Not "sent" - an
            // operator counting that line must not count these.
            RelayOutcome::Queued | RelayOutcome::Unrelayed => info!(
                %txid,
                recipients = recipients.len(),
                elapsed_ms,
                relay = ?outcome,
                "committed transaction; relay pending"
            ),
        }
        Ok(BtcSent {
            txid: txid.to_string(),
            fee_reason: fee_reason.to_string(),
        })
    }

    /// Hold a built, unsigned transaction to the spending policy (see
    /// [`crate::btc::policy`]), answering `-4` with the rule and what is left when it does
    /// not fit. `replaces` is the original a fee bump takes the place of, left out of the
    /// window total. Runs on the single-writer actor, so two sends cannot both pass on the
    /// same remaining allowance: the first is committed (and so in the window) before the
    /// second is checked.
    fn enforce_spend_policy(
        &self,
        tx: &Transaction,
        replaces: Option<Txid>,
        kind: &'static str,
    ) -> Result<(), RpcError> {
        let Some(policy) = &self.spend_policy else {
            return Ok(());
        };
        let external: Vec<&bdk_wallet::bitcoin::TxOut> = tx
            .output
            .iter()
            .filter(|o| !self.wallet.is_mine(o.script_pubkey.clone()))
            .collect();
        let spent = if policy.max_per_day_sat().is_some() {
            crate::btc::policy::window_total(
                &self.read_view().outflows,
                self.tip_height(),
                replaces,
            )
        } else {
            0
        };
        policy.check(&external, spent).map_err(|refusal| {
            warn!(
                target: "rose::audit",
                kind,
                rule = refusal.rule(),
                "spend refused by the spending policy: {}",
                refusal.message()
            );
            RpcError::new(codes::RPC_WALLET_ERROR, refusal.message())
        })
    }

    /// The spending policy's readout for `getwalletinfo.spend_policy`, `None` without a
    /// policy.
    fn spend_policy_status(&self) -> Option<BtcSpendPolicyStatus> {
        let policy = self.spend_policy.as_ref()?;
        let spent =
            crate::btc::policy::window_total(&self.read_view().outflows, self.tip_height(), None);
        Some(BtcSpendPolicyStatus {
            allow_recipients: policy.allow_count(),
            max_per_transaction_sat: policy.max_per_transaction_sat(),
            max_per_day_sat: policy.max_per_day_sat(),
            window_blocks: crate::btc::policy::WINDOW_BLOCKS,
            spent_in_window_sat: spent,
            remaining_in_window_sat: policy
                .max_per_day_sat()
                .map(|cap| cap.saturating_sub(spent)),
        })
    }

    /// Refuse a spend on a wallet with no seed in hand (relocking first if the unlock has
    /// expired). See [`Self::signer_unavailable`] for the codes.
    fn require_signer(&mut self) -> Result<(), RpcError> {
        self.relock_if_expired();
        if seed_guard(&self.seed).is_unlocked() {
            return Ok(());
        }
        Err(self.signer_unavailable())
    }

    /// Why this wallet cannot sign right now, in Bitcoin Core's codes and worded for which
    /// shape it is: a watch-only wallet has nothing to unlock, ever (`-4`); a locked
    /// passphrase-encrypted one needs `walletpassphrase` (`-13`); an identity-file wallet
    /// whose seed was not decrypted at startup needs the configuration that does (`-4`).
    fn signer_unavailable(&self) -> RpcError {
        if self.watch_only {
            RpcError::new(
                codes::RPC_WALLET_ERROR,
                "Error: Private keys are disabled for this wallet (watch-only, built from an \
                 imported xpub); spend from the paired spending wallet",
            )
        } else if self.encrypted {
            RpcError::unlock_needed()
        } else {
            RpcError::new(
                codes::RPC_WALLET_ERROR,
                "Error: Private keys are disabled for this wallet: its seed was not decrypted \
                 at startup (the identity-file custody model needs [keys] age_identity and \
                 auto_unlock = true; a passphrase-encrypted wallet unlocks with \
                 walletpassphrase instead)",
            )
        }
    }

    /// Sign a built PSBT and extract the finished transaction. Signers are derived from the
    /// seed per call and dropped with this scope - the custody model's spend half (the
    /// persisted wallet holds public descriptors only). The caller has passed
    /// [`Self::require_signer`], but the seed is checked again here: a `walletlock` (whose
    /// fast path does not wait for this actor) or an expired unlock between that check and
    /// this one refuses the send as locked rather than signing with a seed the operator has
    /// already withdrawn.
    fn sign_and_extract(&self, mut psbt: Psbt) -> Result<Arc<Transaction>, RpcError> {
        if self.unlock_until.is_some_and(|t| Instant::now() >= t) {
            return Err(self.signer_unavailable());
        }
        let guard = seed_guard(&self.seed);
        let seed = guard.seed().ok_or_else(|| self.signer_unavailable())?;
        let signing = keys::signing_wallet(seed, self.network)
            .map_err(|e| RpcError::misc(format!("derive signing descriptors: {e:#}")))?;
        drop(guard);
        let finalized = signing
            .sign(&mut psbt, SignOptions::default())
            .map_err(|e| RpcError::misc(format!("sign: {e}")))?;
        if !finalized {
            return Err(RpcError::misc(
                "failed to finalize the transaction (signer did not complete all inputs)",
            ));
        }
        Ok(Arc::new(psbt.extract_tx().map_err(|e| {
            RpcError::misc(format!("extract transaction: {e:?}"))
        })?))
    }

    /// `walletpassphrase`: decrypt the seed and hold it for `timeout_secs` seconds (Bitcoin
    /// Core's semantics, mirrored from the Zcash actor's `do_unlock`). Before the seed is
    /// kept it must derive the wallet's account - the pinned xpub, or for a `keys.toml`
    /// from before seed wallets carried the pin the database's own descriptors, after which
    /// the pin is recorded. That check is what retroactively vouches for a database
    /// verified only against the pin while locked, and catches a `keys.toml` and database
    /// swapped in together; a mismatch leaves the wallet locked.
    fn do_unlock(&mut self, passphrase: Passphrase, timeout_secs: i64) -> Result<(), RpcError> {
        if !self.encrypted {
            return Err(RpcError::new(
                codes::RPC_WALLET_WRONG_ENC_STATE,
                "Error: running with an unencrypted wallet, but walletpassphrase was called.",
            ));
        }
        let store = WalletStore::read(&self.keys_path)
            .map_err(|e| RpcError::wallet(format!("reading keys.toml: {e}")))?;
        // scrypt is deliberately slow (about a second), so it runs off the async worker.
        let seed = tokio::task::block_in_place(|| store.decrypt_seed_with_passphrase(passphrase))
            .map_err(|_| {
                RpcError::new(
                    codes::RPC_WALLET_PASSPHRASE_INCORRECT,
                    "Error: The wallet passphrase entered was incorrect.",
                )
            })?
            .ok_or_else(|| RpcError::wallet("wallet has no stored seed"))?;
        let derived = AccountKeys::from_seed(&seed, self.network)
            .map_err(|e| RpcError::wallet(format!("derive the account from the seed: {e:#}")))?;
        let expected = match store.pinned_xpub() {
            Some(pin) => AccountKeys::from_xpub(pin, self.network)
                .map_err(|e| RpcError::wallet(format!("the xpub pinned in keys.toml: {e}")))?,
            None => AccountKeys::from_wallet(&self.wallet).map_err(|e| {
                RpcError::wallet(format!("read the wallet database's account: {e:#}"))
            })?,
        };
        if derived.export() != expected.export() {
            warn!(
                target: "rose::audit",
                seed_fingerprint = %derived.fingerprint,
                wallet_fingerprint = %expected.fingerprint,
                "walletpassphrase refused: the decrypted seed does not derive this wallet's \
                 account"
            );
            return Err(RpcError::wallet(
                "Error: The decrypted seed does not derive this wallet's account; keys.toml \
                 and the wallet database disagree (one of them was replaced or belongs to a \
                 different wallet). Refusing to unlock.",
            ));
        }
        if store.pinned_xpub().is_none() {
            WalletStore::pin_xpub(&self.keys_path, &derived.export())
                .map_err(|e| RpcError::wallet(format!("pin the account xpub: {e:#}")))?;
            info!(
                target: "rose::audit",
                "pinned the wallet's account xpub in keys.toml (pre-existing wallet upgraded, \
                 verified against the decrypted seed)"
            );
        }
        seed_guard(&self.seed).set(seed);
        info!(target: "rose::audit", timeout_secs, "wallet unlocked via walletpassphrase");
        self.unlock_until = Some(Instant::now() + Duration::from_secs(timeout_secs.max(0) as u64));
        self.publish_unlock();
        // A zero timeout relocks at once, as in Core.
        self.relock_if_expired();
        Ok(())
    }

    /// `walletlock`: zeroize the seed now (the handle has usually done so already, on its
    /// fast path) and clear the relock deadline.
    fn do_lock(&mut self) -> Result<(), RpcError> {
        if !self.encrypted {
            return Err(RpcError::new(
                codes::RPC_WALLET_WRONG_ENC_STATE,
                "Error: running with an unencrypted wallet, but walletlock was called.",
            ));
        }
        seed_guard(&self.seed).lock();
        self.unlock_until = None;
        info!(target: "rose::audit", "wallet locked via walletlock");
        self.publish_unlock();
        Ok(())
    }

    /// Zeroize the seed once a `walletpassphrase` timeout has elapsed. Run at the top of every
    /// loop pass, from the idle `select!`'s relock arm, and before every spend, so a send can
    /// never sign past the deadline.
    fn relock_if_expired(&mut self) {
        if self.unlock_until.is_some_and(|t| Instant::now() >= t) {
            seed_guard(&self.seed).lock();
            self.unlock_until = None;
            info!(target: "rose::audit", "wallet auto-locked (walletpassphrase timeout elapsed)");
            self.publish_unlock();
        }
    }

    /// Publish the unlock's expiry for the handle's `unlocked_until`.
    fn publish_unlock(&self) {
        self.unlock_tx
            .send_replace(unlocked_until_unix(self.unlock_until));
    }

    /// Build the PSBT for a subtract-fee send: the listed recipients pay the fee out of
    /// their own amounts, so coin selection must target the stated amounts alone - the
    /// defining property of a subtract-fee send, and what makes "send the whole balance"
    /// work at all (selecting for amounts *plus* fee would refuse it as insufficient).
    ///
    /// BDK's `TxBuilder` has no subtract-fee mode, so this converges on one: a zero-fee
    /// build picks the inputs, then rate-priced rebuilds over those pinned inputs walk the
    /// fee to a fixed point via [`subtract_fee_from_amounts`]. With the inputs pinned, the
    /// fee for a given output structure is deterministic, so the loop settles as soon as
    /// the change output's presence does - two or three builds; the iteration cap is a
    /// backstop, not a path. Note each change-producing build reveals an internal keychain
    /// index into BDK's staged changeset (persisted on the next `persist`, broadcast or
    /// not), so a subtract-fee send can consume two or three internal indices with only
    /// the last funded - gap-limit-scale noise, but not nothing: don't add builds here
    /// casually.
    ///
    /// One shape has no fixed point: when the pinned inputs exceed the amounts by less
    /// than a change output's dust bound, BDK folds that surplus into the fee (as Core
    /// does with sub-dust change), so the observed fee sits that fixed surplus above the
    /// guess on every changeless iteration. The acceptance below therefore takes a
    /// changeless build whose fee overshoots the guess by at most [`DUST_SLACK_SAT`]:
    /// the recipients still pay only the guess, and the surplus could never have come
    /// back as change anyway.
    fn build_subtract_fee_psbt(
        &mut self,
        parsed: &[(Address, Amount)],
        subtract: &[usize],
        fee_rate: FeeRate,
        ancestry: &Arc<Ancestry>,
        unspendable: Vec<OutPoint>,
        sequence: Option<bdk_wallet::bitcoin::Sequence>,
    ) -> Result<(Psbt, u64), RpcError> {
        let inputs: Vec<OutPoint> = {
            let mut builder = self
                .wallet
                .build_tx()
                .coin_selection(AncestorAware::new(Arc::clone(ancestry), fee_rate));
            builder.unspendable(unspendable);
            for (address, amount) in parsed {
                builder.add_recipient(address.script_pubkey(), *amount);
            }
            builder.fee_absolute(Amount::ZERO);
            let psbt = builder.finish().map_err(map_create_tx_error)?;
            psbt.unsigned_tx
                .input
                .iter()
                .map(|i| i.previous_output)
                .collect()
        };
        let mut fee_sat = 0u64;
        for _ in 0..8 {
            let reduced = subtract_fee_from_amounts(parsed, subtract, fee_sat)?;
            let selection = AncestorAware::new(Arc::clone(ancestry), fee_rate);
            let paid = selection.paid();
            let mut builder = self.wallet.build_tx().coin_selection(selection);
            builder
                .add_utxos(&inputs)
                .map_err(|e| RpcError::misc(format!("re-select inputs: {e:?}")))?;
            builder.manually_selected_only();
            for (address, amount) in &reduced {
                builder.add_recipient(address.script_pubkey(), *amount);
            }
            builder.fee_rate(fee_rate);
            if let Some(sequence) = sequence {
                builder.set_exact_sequence(sequence);
            }
            match builder.finish() {
                Ok(psbt) => {
                    let actual = psbt
                        .fee()
                        .map_err(|e| RpcError::misc(format!("compute the psbt fee: {e}")))?
                        .to_sat();
                    // Exact convergence, or the changeless sub-dust window (see the doc
                    // comment): a build with no change output whose fee exceeds the guess
                    // by at most a dust bound is the folded-surplus fixed point.
                    let changeless = psbt.unsigned_tx.output.len() == reduced.len();
                    if actual == fee_sat
                        || (changeless && actual > fee_sat && actual - fee_sat <= DUST_SLACK_SAT)
                    {
                        return Ok((psbt, paid.load(std::sync::atomic::Ordering::Relaxed)));
                    }
                    fee_sat = actual;
                }
                // The pinned inputs cover the amounts but not amounts + fee - the guess is
                // still low (a whole-balance send's first pass always lands here): the
                // shortfall IS the missing fee, so fold it in and go around.
                Err(bdk_wallet::error::CreateTxError::CoinSelection(
                    bdk_wallet::coin_selection::InsufficientFunds { needed, available },
                )) => {
                    fee_sat += needed.to_sat().saturating_sub(available.to_sat());
                }
                Err(e) => return Err(map_create_tx_error(e)),
            }
        }
        Err(RpcError::new(
            codes::RPC_WALLET_ERROR,
            "fee subtraction did not converge; retry, or send without subtractfeefromamount",
        ))
    }

    /// `sendrawtransaction`. The fee is checked first - [`check_raw_tx_fee`] over
    /// [`Self::raw_tx_pricing`], against the caller's `maxfeerate` and, for a transaction
    /// spending the wallet's own outputs, `[fees] max_tx_fee_sat` - so a refused
    /// transaction is neither recorded nor relayed and locks no inputs.
    async fn do_broadcast(
        &mut self,
        hex: String,
        max_fee_rate_sat_per_kvb: u64,
    ) -> Result<String, RpcError> {
        if self.conn.is_none() {
            return Err(RpcError::new(
                codes::RPC_WALLET_ERROR,
                "no connection to the upstream; retry once it is reachable",
            ));
        }
        let tx: Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize_hex(&hex)
            .map_err(|e| {
                RpcError::new(
                    codes::RPC_DESERIALIZATION_ERROR,
                    format!("TX decode failed: {e}"),
                )
            })?;
        let txid = tx.compute_txid();
        // Over bitcoind a fee the wallet cannot compute is still checked, by the node, at
        // the caller's own `maxfeerate` (passed through on every relay below); over kyoto
        // nothing downstream checks anything.
        let node_checks = matches!(self.conn, Some(Conn::Bitcoind { .. }));
        let pricing = self.raw_tx_pricing(&tx);
        check_raw_tx_fee(
            &pricing,
            max_fee_rate_sat_per_kvb,
            self.fees.max_tx_fee_sat,
            node_checks,
        )?;
        // A caller-built spend of the wallet's coins is a spend like any other, gated the
        // same way: built from this wallet's view, it may conflict with an earlier
        // instance's unconfirmed send just as a wallet-built one would. A resubmission of
        // a transaction the wallet already holds canonical is no new spend, and a foreign
        // transaction spends nothing of the wallet's.
        if pricing.spends_wallet_output && self.wallet.get_tx(txid).is_none() {
            // A spending policy binds the transactions the wallet builds; a caller-built
            // one it can only take or leave whole. Today nothing but the seed can sign
            // one (no signing RPC exists), so this closes a door for later rather than one
            // open now: a new spend of the wallet's coins is refused outright while a
            // policy is set. A resubmission of a transaction the wallet holds, and a relay
            // of a foreign one, spend nothing new and pass.
            if self.spend_policy.is_some() {
                warn!(
                    target: "rose::audit",
                    %txid,
                    "sendrawtransaction refused: a new spend of this wallet's coins while a \
                     spending policy is set"
                );
                return Err(RpcError::new(
                    codes::RPC_WALLET_ERROR,
                    "Spending policy: sendrawtransaction cannot relay a new spend of this \
                     wallet's coins while [wallets.<name>.spend_policy] is set (the wallet \
                     did not build the transaction, so it cannot hold it to the policy); \
                     use sendtoaddress or sendmany",
                ));
            }
            self.send_gate()?;
        }
        let max_fee_rate = Some(max_fee_rate_sat_per_kvb);
        let tx = Arc::new(tx);
        // A transaction the wallet holds **canonical** - a resubmission of an own send, or
        // of a payment it received - has nothing to commit: relay it and report the
        // verdict as is, leaving the record to the rebroadcast pass and the block scan (a
        // `-27` on a confirmed transaction must not evict it). The canonical view, not the
        // raw graph: an abandoned or retired transaction is in the graph too, and
        // resubmitting one must re-canonicalize it first (below), or the node would hold a
        // transaction whose inputs the wallet still counts as free.
        //
        // Unlike a send, `sendrawtransaction` answers a txid only once the transaction was
        // actually relayed - Core never returns one without mempool acceptance, and a
        // script reading success here would believe the network has it. A kyoto
        // announcement no peer requested, or a bitcoind broadcast with no verdict, is `-25`
        // naming what the wallet did with it. (A send returns its txid in those cases,
        // because there the record is the product; here the relay is.)
        if self.wallet.get_tx(txid).is_some() {
            return match self.relay_uncommitted(&tx, max_fee_rate).await? {
                Relay::Relayed => Ok(txid.to_string()),
                Relay::Queued => Err(not_relayed(
                    txid,
                    "the wallet already holds it and re-announces it at each new tip",
                )),
            };
        }
        // Otherwise commit first when it touches this wallet (the apply filters relevance
        // itself; a fresh sighting outruns any earlier eviction), then relay - the same
        // order as a send, for the same crash window. A foreign transaction has nothing to
        // record and is relayed on the uncommitted path, whose failures are reported
        // verbatim.
        match self.commit_before_relay(&tx, "broadcast", 0)? {
            Commit::Recorded { seen_at } => {
                match self
                    .relay_committed(&tx, seen_at, "broadcast", max_fee_rate)
                    .await?
                {
                    (txid, RelayOutcome::Relayed) => Ok(txid.to_string()),
                    (txid, RelayOutcome::Queued | RelayOutcome::Unrelayed) => Err(not_relayed(
                        txid,
                        "it is recorded at 0-conf and resubmitted at each new tip; \
                         `abandontransaction` releases its inputs if it never relays",
                    )),
                }
            }
            Commit::NotOurs => match self.relay_uncommitted(&tx, max_fee_rate).await? {
                Relay::Relayed => Ok(txid.to_string()),
                Relay::Queued => {
                    // Nothing records a foreign transaction, so nothing would ever retry it
                    // - but the light client's queue would announce it to the next peer
                    // regardless, turning this error into a late, unannounced success.
                    // Restarting the node discards the queue, which makes the answer true:
                    // it was not relayed, and will not be.
                    self.restart_light_client(txid, "a foreign transaction no peer requested");
                    Err(not_relayed(
                        txid,
                        "the wallet does not record it, and the light client was restarted \
                         so it is not announced later either; retry once peers are reachable",
                    ))
                }
            },
        }
    }

    /// What the wallet can see of `tx`'s fee: the value of every input whose funding output
    /// it holds (any transaction in its graph - its own, and the parents it was shown),
    /// whether any of them is its own, the outputs' total and the virtual size. Over
    /// bitcoind and kyoto alike the graph is the only source: the wallet keeps no UTXO set.
    fn raw_tx_pricing(&self, tx: &Transaction) -> RawTxPricing {
        let graph = self.wallet.tx_graph();
        let mut spends_wallet_output = false;
        let input_values = tx
            .input
            .iter()
            .map(|input| {
                graph.get_txout(input.previous_output).map(|txout| {
                    spends_wallet_output |= self.wallet.is_mine(txout.script_pubkey.clone());
                    txout.value.to_sat()
                })
            })
            .collect();
        let output_sat = tx
            .output
            .iter()
            .try_fold(0u64, |total, output| {
                total.checked_add(output.value.to_sat())
            })
            .unwrap_or(u64::MAX);
        RawTxPricing {
            input_values,
            output_sat,
            vsize: tx.vsize() as u64,
            spends_wallet_output,
        }
    }

    /// `abandontransaction`: mark an unconfirmed wallet transaction and its unconfirmed
    /// descendants abandoned, releasing their inputs for the next send. Core's eligibility
    /// rules: the transaction must be the wallet's (`-5` "Invalid or non-wallet transaction
    /// id"), unconfirmed, and not in the mempool (`-5` "Transaction not eligible for
    /// abandonment"). The mempool half is only checkable where the upstream has a mempool
    /// view - over bitcoind, [`Self::node_mempool`] from the last pass at tip; over kyoto
    /// there is none, so the caller is trusted. Over kyoto the abandonment also **restarts
    /// the light client**: `bip157`'s in-memory broadcast queue holds the signed bytes and
    /// re-announces them to every peer that completes a handshake, with no API to forget
    /// one, so leaving the node up would have the operator's own client keep pushing a
    /// transaction the operator just abandoned - worse than Core, whose node at least stops
    /// relaying. Dropping the node discards the queue; the redial is a deliberate restart
    /// (no backoff, from the wallet's own checkpoint), not an outage. What remains is
    /// Core's own caveat: a peer that already received the bytes may still relay them. BDK
    /// represents "abandoned" as an eviction (`apply_evicted_txs`), which is not final: if
    /// the transaction confirms after all, the block re-canonicalizes it.
    fn do_abandon(&mut self, txid: Txid) -> Result<(), RpcError> {
        let Some(wtx) = self.wallet.get_tx(txid) else {
            return Err(RpcError::invalid_address_or_key(
                "Invalid or non-wallet transaction id",
            ));
        };
        if wtx.chain_position.is_confirmed() {
            return Err(RpcError::invalid_address_or_key(
                "Transaction not eligible for abandonment",
            ));
        }
        if self
            .node_mempool
            .as_ref()
            .is_some_and(|mempool| mempool.contains(&txid))
        {
            return Err(RpcError::invalid_address_or_key(
                "Transaction not eligible for abandonment",
            ));
        }
        // The transaction plus every unconfirmed wallet transaction that spends from the
        // set, to a fixed point: a child cannot stand once its parent is abandoned.
        let unconfirmed: Vec<(Txid, Arc<Transaction>)> = self
            .wallet
            .transactions()
            .filter(|wtx| !wtx.chain_position.is_confirmed())
            .map(|wtx| (wtx.tx_node.txid, wtx.tx_node.tx.clone()))
            .collect();
        let mut abandoned: HashSet<Txid> = HashSet::from([txid]);
        loop {
            let before = abandoned.len();
            for (child, tx) in &unconfirmed {
                if !abandoned.contains(child)
                    && tx
                        .input
                        .iter()
                        .any(|input| abandoned.contains(&input.previous_output.txid))
                {
                    abandoned.insert(*child);
                }
            }
            if abandoned.len() == before {
                break;
            }
        }
        let now = unix_now();
        self.retire(
            abandoned.iter().map(|id| (*id, now)).collect(),
            "abandontransaction",
        );
        info!(
            target: "rose::audit",
            %txid,
            descendants = abandoned.len() - 1,
            "abandoned an unconfirmed transaction; its inputs are released"
        );
        self.restart_light_client(txid, "an abandoned transaction");
        Ok(())
    }

    /// `bumpfee`: replace an unconfirmed own send with a higher-fee version of itself
    /// (BIP 125). Bitcoin Core's contract, precondition by precondition and with its codes:
    /// the transaction must be the wallet's (`-5` "Invalid or non-wallet transaction id"),
    /// not yet mined (`-4`), not already replaced (`-4` naming the replacement), have no
    /// unconfirmed wallet descendants (`-8` - replacing it would silently evict them),
    /// signal replaceability (`-4`), and spend only wallet inputs (`-4` - there is no
    /// signer for a foreign one).
    ///
    /// The replacement keeps every recipient output and every original input; BDK's
    /// `build_fee_bump` drops the change output and re-runs coin selection, taking more
    /// (confirmed) inputs only if the change cannot absorb the higher fee. Its rate is the
    /// caller's `fee_rate`, else Core's default: the original's rate plus the wallet's
    /// incremental relay fee ([`default_bump_rate_sat_per_kvb`]), or the upstream's
    /// estimate when that is higher - an unavailable estimate is not an error here, since
    /// the incremental floor alone is a well-defined bump. BDK enforces BIP 125's rate rule
    /// (at least 1 sat/vB above the original); the total-fee rule (the original's fee plus
    /// 1 sat/vB of the replacement's size, [`bump_total_fee_floor`]) is checked here, since
    /// a replacement that sheds its change output can clear the first and fail the second.
    /// A default bump is then rebuilt once at the rate that clears it; an explicit rate is
    /// refused with Core's `-8`. Then the send path: sanity ceiling, `max_tx_fee_sat`,
    /// per-call signers, commit (stamped past the original's sighting, so the replacement
    /// is the canonical one - see [`Self::commit_before_relay`]), relay.
    ///
    /// The original is not deleted: BDK keeps it in the graph, non-canonical while the
    /// replacement stands. If the relay is rejected the replacement is retired and the
    /// original is canonical again; if the original confirms after all (kyoto: a peer never
    /// took the replacement), its block re-canonicalizes it and the replacement drops out.
    async fn do_bump_fee(
        &mut self,
        txid: Txid,
        options: BtcBumpOptions,
    ) -> Result<BtcBumped, RpcError> {
        self.require_signer()?;
        let original = self.bump_candidate(txid)?;
        if self.conn.is_none() {
            return Err(RpcError::new(codes::RPC_WALLET_ERROR, NO_UPSTREAM));
        }
        self.send_gate()?;
        let orig_fee = self
            .wallet
            .calculate_fee(&original)
            .map_err(|e| RpcError::misc(format!("compute the original fee: {e}")))?
            .to_sat();
        let orig_vsize = original.weight().to_vbytes_ceil();
        let explicit = options.fee_rate_sat_per_kvb;
        let rate_kvb = match explicit {
            Some(kvb) => kvb,
            None => {
                let estimate_kvb = match self.upstream_fee_rate().await {
                    Ok(Some((rate, _))) => Some(rate.to_sat_per_kwu() * 4),
                    Ok(None) => None,
                    Err(e) => {
                        debug!(%txid, "bumpfee: no fee estimate ({e:#}); bumping by the incremental fee alone");
                        None
                    }
                };
                default_bump_rate_sat_per_kvb(orig_fee, orig_vsize, estimate_kvb)
            }
        };
        // Signed before the total-fee rule is checked: the rule is priced on the
        // replacement's final size, witnesses included.
        let (mut tx, mut fee) = self.build_signed_bump(txid, rate_kvb, options.non_replaceable)?;
        let floor = bump_total_fee_floor(orig_fee, tx.vsize() as u64);
        if fee < floor {
            if explicit.is_some() {
                return Err(insufficient_bump_fee(fee, floor, orig_fee));
            }
            // A default bump that shed its change output: rebuild once at the rate that
            // clears the total-fee rule for the size just built.
            let vsize = tx.vsize() as u64;
            let retry_kvb = (floor * 1_000).div_ceil(vsize).max(rate_kvb + 1);
            (tx, fee) = self.build_signed_bump(txid, retry_kvb, options.non_replaceable)?;
            let floor = bump_total_fee_floor(orig_fee, tx.vsize() as u64);
            if fee < floor {
                return Err(insufficient_bump_fee(fee, floor, orig_fee));
            }
        }
        let not_before = self
            .wallet
            .tx_graph()
            .get_tx_node(txid)
            .and_then(|node| node.last_seen)
            .map_or(0, |seen| seen + 1);
        let seen_at = match self.commit_before_relay(&tx, "fee bump", not_before)? {
            Commit::Recorded { seen_at } => seen_at,
            Commit::NotOurs => {
                return Err(RpcError::misc(
                    "the replacement is not recognized as a wallet transaction; nothing was \
                     broadcast",
                ))
            }
        };
        let (new_txid, outcome) = self.relay_committed(&tx, seen_at, "fee bump", None).await?;
        info!(
            target: "rose::audit",
            original = %txid,
            replacement = %new_txid,
            orig_fee,
            fee,
            relay = ?outcome,
            "replaced an unconfirmed send with a higher-fee version (bumpfee)"
        );
        Ok(BtcBumped {
            txid: new_txid.to_string(),
            orig_fee_sat: orig_fee,
            fee_sat: fee,
        })
    }

    /// `bumpfee`'s preconditions - see [`Self::do_bump_fee`] - answering the original
    /// transaction when every one holds.
    fn bump_candidate(&self, txid: Txid) -> Result<Arc<Transaction>, RpcError> {
        let Some(original) = self.wallet.tx_graph().get_tx(txid) else {
            return Err(RpcError::invalid_address_or_key(
                "Invalid or non-wallet transaction id",
            ));
        };
        match self.wallet.get_tx(txid) {
            Some(wtx) if wtx.chain_position.is_confirmed() => {
                return Err(RpcError::new(
                    codes::RPC_WALLET_ERROR,
                    "Transaction has been mined, or is conflicted with a mined transaction",
                ))
            }
            Some(_) => {}
            // In the graph but not canonical: replaced (a canonical transaction spends one
            // of its inputs), or abandoned/evicted.
            None => {
                let inputs: HashSet<OutPoint> =
                    original.input.iter().map(|i| i.previous_output).collect();
                let conflict = self.wallet.transactions().find(|wtx| {
                    wtx.tx_node
                        .tx
                        .input
                        .iter()
                        .any(|i| inputs.contains(&i.previous_output))
                });
                return Err(RpcError::new(
                    codes::RPC_WALLET_ERROR,
                    match conflict {
                        Some(wtx) if wtx.chain_position.is_confirmed() => {
                            "Transaction has been mined, or is conflicted with a mined \
                             transaction"
                                .to_string()
                        }
                        Some(wtx) => format!(
                            "Cannot bump transaction {txid} since it has already been bumped \
                             by {}",
                            wtx.tx_node.txid
                        ),
                        None => format!(
                            "Transaction {txid} was abandoned or evicted, so there is nothing \
                             in flight to bump; send the payment again"
                        ),
                    },
                ));
            }
        }
        if self.wallet.transactions().any(|wtx| {
            wtx.tx_node
                .tx
                .input
                .iter()
                .any(|i| i.previous_output.txid == txid)
        }) {
            return Err(RpcError::invalid_parameter(
                "Transaction has descendants in the wallet",
            ));
        }
        if !original.is_explicitly_rbf() {
            return Err(RpcError::new(
                codes::RPC_WALLET_ERROR,
                "Transaction is not BIP 125 replaceable",
            ));
        }
        let foreign = original.input.iter().any(|input| {
            self.wallet
                .tx_graph()
                .get_txout(input.previous_output)
                .is_none_or(|txout| !self.wallet.is_mine(txout.script_pubkey.clone()))
        });
        if foreign {
            return Err(RpcError::new(
                codes::RPC_WALLET_ERROR,
                "Transaction contains inputs that don't belong to this wallet",
            ));
        }
        Ok(original)
    }

    /// [`Self::build_bump`], then the send path's checks on the built PSBT - the absolute
    /// fee cap (answered as Core's `bumpfee` does, `-4`, not the send path's `-6`) - and the
    /// per-call signers. Answers the signed replacement and its fee in satoshis.
    fn build_signed_bump(
        &mut self,
        txid: Txid,
        rate_kvb: u64,
        non_replaceable: bool,
    ) -> Result<(Arc<Transaction>, u64), RpcError> {
        let psbt = self.build_bump(txid, rate_kvb, non_replaceable)?;
        let fee = psbt
            .fee()
            .map_err(|e| RpcError::misc(format!("compute the psbt fee: {e}")))?
            .to_sat();
        check_max_tx_fee(fee, self.fees.max_tx_fee_sat)
            .map_err(|e| RpcError::new(codes::RPC_WALLET_ERROR, e.message))?;
        // A replacement is counted in place of its original, so a bump that pays the same
        // recipients passes wherever the original did - unless the policy changed since.
        self.enforce_spend_policy(&psbt.unsigned_tx, Some(txid), "fee bump")?;
        Ok((self.sign_and_extract(psbt)?, fee))
    }

    /// One `build_fee_bump` attempt at `rate_kvb` (sat/kvB). The rate passes the sanity
    /// ceiling first, like every send's; BDK's own replacement-rate refusal becomes Core's
    /// `-8`.
    fn build_bump(
        &mut self,
        txid: Txid,
        rate_kvb: u64,
        non_replaceable: bool,
    ) -> Result<Psbt, RpcError> {
        use bdk_wallet::error::{BuildFeeBumpError, CreateTxError};
        let rate = crate::btc::fees::enforce_sanity_ceiling(FeeRate::from_sat_per_kwu(
            rate_kvb.div_ceil(4),
        ))
        .map_err(|e| RpcError::new(codes::RPC_WALLET_ERROR, format!("{e:#}")))?;
        let immature = self.immature_coinbase_outpoints();
        // The original's own unconfirmed parents are paid for at the new rate too (Core's
        // `feebumper` adds the combined bump fee of the reused inputs); BDK adds only
        // confirmed coins to a bump, so those inputs are the only ones that can carry any.
        let ancestry = Arc::new(self.ancestry());
        let mut builder = self
            .wallet
            .build_fee_bump(txid)
            .map_err(|e| match e {
                BuildFeeBumpError::TransactionNotFound(_) => {
                    RpcError::invalid_address_or_key("Invalid or non-wallet transaction id")
                }
                other => RpcError::new(codes::RPC_WALLET_ERROR, format!("{other}")),
            })?
            .coin_selection(AncestorAware::new(ancestry, rate));
        builder.unspendable(immature);
        builder.fee_rate(rate);
        if non_replaceable {
            builder.set_exact_sequence(bdk_wallet::bitcoin::Sequence::ENABLE_LOCKTIME_NO_RBF);
        }
        builder.finish().map_err(|e| match e {
            CreateTxError::FeeRateTooLow { required } => RpcError::invalid_parameter(format!(
                "Insufficient fee rate: the replacement must pay at least {} sat/vB (the \
                 original's rate plus the 1 sat/vB incremental relay fee)",
                required.to_sat_per_kwu().saturating_mul(4).div_ceil(1_000)
            )),
            other => map_create_tx_error(other),
        })
    }

    /// Over kyoto, drop the light client so its broadcast queue forgets `txid`: `bip157`
    /// re-announces a queued transaction to every peer that completes a handshake and has
    /// no API to forget one, so a new node is the only way. A deliberate restart, like the
    /// birthday anchor's: no backoff, the next pass redials at once from the wallet's own
    /// checkpoint. A no-op over bitcoind, which queues nothing.
    fn restart_light_client(&mut self, txid: Txid, what: &str) {
        if !matches!(self.conn, Some(Conn::Kyoto(_))) {
            return;
        }
        self.conn = None;
        self.catch_up = None;
        self.at_tip = false;
        self.rebroadcast_tip = None;
        self.node_mempool = None;
        self.status_tx.send_replace(status_of(
            &self.wallet,
            BtcConnState::Syncing,
            self.birthday_anchor.as_ref(),
            self.birthday_block_time,
            self.catch_up.as_ref(),
            self.feed_status.as_ref(),
            self.send_gate_status(),
        ));
        info!(
            %txid,
            "restarting the light client so its broadcast queue forgets {what}; a peer that \
             already received it may still relay it"
        );
    }
}

/// Whether the wallet holds `tx` as replaced by one of its own unconfirmed sends: in the
/// graph, not canonical, and conflicting with a canonical unconfirmed transaction the wallet
/// funded. See [`BtcActor::drop_superseded_sightings`].
fn replaced_by_own_send(wallet: &Wallet, tx: &Transaction) -> bool {
    let txid = tx.compute_txid();
    if wallet.tx_graph().get_tx(txid).is_none() || wallet.get_tx(txid).is_some() {
        return false;
    }
    let inputs: HashSet<OutPoint> = tx.input.iter().map(|i| i.previous_output).collect();
    wallet.transactions().any(|wtx| {
        !wtx.chain_position.is_confirmed()
            && wallet.sent_and_received(&wtx.tx_node.tx).0 > Amount::ZERO
            && wtx
                .tx_node
                .tx
                .input
                .iter()
                .any(|i| inputs.contains(&i.previous_output))
    })
}

/// The `last_seen` to record for a sighting of `tx` first seen at `seen`: one past the
/// latest sighting of any transaction in the graph that spends one of its inputs, when that
/// is not already earlier. BDK keeps the later-seen of two conflicting unconfirmed
/// transactions and breaks a tie by txid, so a replacement sighted in its original's
/// second must not tie. See [`BtcActor::drop_superseded_sightings`].
pub(crate) fn seen_after_conflicts(wallet: &Wallet, tx: &Transaction, seen: u64) -> u64 {
    // Hashed only when the graph holds a spender of one of the inputs: nearly every
    // transaction a mempool pass offers has none, and a fleet asks once per member.
    let mut txid = None;
    let graph = wallet.tx_graph();
    tx.input
        .iter()
        .flat_map(|txin| graph.outspends(txin.previous_output))
        .filter(|spender| **spender != *txid.get_or_insert_with(|| tx.compute_txid()))
        .filter_map(|spender| graph.get_tx_node(*spender).and_then(|node| node.last_seen))
        .fold(seen, |at, conflict| at.max(conflict + 1))
}

/// [`BtcActor::ancestry`] over a bare wallet, given the funded set.
fn wallet_ancestry(wallet: &Wallet, funded: &HashSet<Txid>) -> Ancestry {
    let txs: Vec<Unconfirmed> = wallet
        .transactions()
        .filter(|wtx| !wtx.chain_position.is_confirmed())
        .map(|wtx| {
            let tx = &wtx.tx_node.tx;
            let parents: Vec<Txid> = tx.input.iter().map(|i| i.previous_output.txid).collect();
            Unconfirmed {
                txid: wtx.tx_node.txid,
                fee: wallet.calculate_fee(tx).ok().map(Amount::to_sat),
                vsize: tx.vsize() as u64,
                funded: funded.contains(&wtx.tx_node.txid),
                unknown_parents: parents.iter().any(|p| wallet.get_tx(*p).is_none()),
                parents,
            }
        })
        .collect();
    Ancestry::new(txs)
}

/// `sendrawtransaction`'s answer for a transaction that was not relayed: Core's `-25`
/// (`RPC_VERIFY_ERROR`, what it answers for a broadcast that did not reach the mempool),
/// saying what became of it.
fn not_relayed(txid: Txid, fate: &str) -> RpcError {
    RpcError::new(
        RPC_VERIFY_ERROR,
        format!(
            "transaction {txid} was not relayed: no peer requested it within the broadcast \
             timeout, or the node gave no verdict; {fate}"
        ),
    )
}

/// What [`BtcActor::commit_before_relay`] found: the transaction is the wallet's and is now
/// on disk at 0-conf (sighted at `seen_at`, the floor for any later eviction stamp), or it
/// touches nothing of the wallet's and there was nothing to record.
enum Commit {
    Recorded { seen_at: u64 },
    NotOurs,
}

/// How [`BtcActor::relay_committed`] left a committed transaction. The record stands in
/// every case; this is what the caller's log line says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayOutcome {
    /// The upstream accepted it (bitcoind), or a peer fetched the announcement (kyoto).
    Relayed,
    /// Kyoto: no peer asked within the broadcast timeout; the light client holds it queued.
    Queued,
    /// No verdict at all (transport failure): the rebroadcast pass carries it from here.
    Unrelayed,
}

/// What an upstream broadcast achieved, when it did not fail outright.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relay {
    /// The node accepted it (bitcoind), or a peer requested the bytes (kyoto).
    Relayed,
    /// Kyoto only: no peer asked within the timeout; the light client holds the
    /// transaction queued and announces it to every peer that connects from now on. The
    /// send records it and returns the txid all the same - see the module doc.
    Queued,
}

/// One unconfirmed wallet transaction the rebroadcast pass will resubmit.
struct RebroadcastCandidate {
    tx: Arc<Transaction>,
    txid: Txid,
    /// What the wallet knows about the transactions its inputs spend - the context a
    /// missing-inputs verdict is read in.
    parents: Parents,
}

/// What the wallet knows about a candidate's funding transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parents {
    /// Every input spends a wallet transaction the wallet holds confirmed: the outputs are
    /// in the node's UTXO set unless something else spent them, so a missing-inputs
    /// verdict is a confirmed conflict.
    Confirmed,
    /// Some input spends a wallet transaction that is itself unconfirmed (an own chain of
    /// sends): missing inputs means "parent first".
    WaitsOnOwn,
    /// Some input spends a transaction the wallet does not hold - every received payment.
    /// Core answers `Missing inputs` for an unconfirmed parent it no longer holds (a
    /// restart without mempool persistence, say) exactly as for a confirmed parent that
    /// was double-spent, and the wallet cannot tell the two apart; a verdict here proves
    /// nothing. A dead receive is retired by other means: over bitcoind BDK inserts the
    /// conflict when its block is applied (`is_tx_or_conflict_relevant`), over kyoto
    /// [`BtcActor::expire_reorged_receives`] times it out.
    Foreign,
}

/// What a bitcoind rejection of a resubmitted send means for the wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RebroadcastVerdict {
    /// Core's `-27`: mined already; the block reaches the wallet on its own.
    AlreadyInChain,
    /// The inputs are gone from the UTXO set and every one of them was a confirmed wallet
    /// output, so something else spent them and confirmed. Terminal: the transaction can
    /// never confirm as things stand.
    ConfirmedConflict,
    /// Anything else - `non-final` after a reorg, a fee-policy floor, a missing input whose
    /// parent is an own unconfirmed send or a foreign transaction - clears with time or a
    /// parent, so try again next tip.
    Retry,
}

/// Bitcoin Core's `sendrawtransaction` error codes (`rpc/protocol.h`).
const RPC_VERIFY_ERROR: i32 = -25;
const RPC_VERIFY_ALREADY_IN_CHAIN: i32 = -27;

/// Classify a bitcoind rejection of a resubmitted transaction. Pure, so the rules are
/// testable without a node: `-27` is [`RebroadcastVerdict::AlreadyInChain`]; `-25` with
/// Core's missing-inputs text (`Missing inputs` from `sendrawtransaction`,
/// `bad-txns-inputs-missingorspent` from mempool acceptance) is a
/// [`RebroadcastVerdict::ConfirmedConflict`] **only** when every input spends a confirmed
/// wallet transaction ([`Parents::Confirmed`]) - the same text means "parent first" on an
/// own unconfirmed parent and proves nothing on a foreign one; everything else, the `-26`
/// policy family included, is [`RebroadcastVerdict::Retry`].
fn classify_rejection(code: i32, message: &str, parents: Parents) -> RebroadcastVerdict {
    let lower = message.to_ascii_lowercase();
    let missing_inputs = lower.contains("missing inputs") || lower.contains("missingorspent");
    match code {
        RPC_VERIFY_ALREADY_IN_CHAIN => RebroadcastVerdict::AlreadyInChain,
        RPC_VERIFY_ERROR if missing_inputs && parents == Parents::Confirmed => {
            RebroadcastVerdict::ConfirmedConflict
        }
        _ => RebroadcastVerdict::Retry,
    }
}

/// Which of the wallet's unconfirmed transactions the rebroadcast pass may resubmit.
///
/// With `received` (`[wallets.<name>] rebroadcast_received`), all of them: Bitcoin Core's
/// rule. Otherwise the ones the wallet funded (`funded`, the read view's trust set: some
/// input is the wallet's), plus every unconfirmed transaction one of those spends from,
/// directly or through other unconfirmed transactions, since the node needs a parent
/// before it accepts the child and an own spend of an output already ties the wallet to
/// it. A payment the wallet only received and has not spent is left to its sender: the
/// wallet re-announcing it is what lets a stranger link the address it paid to the
/// node that relays for the wallet.
fn rebroadcast_set(
    unconfirmed: &HashMap<Txid, Arc<Transaction>>,
    funded: &HashSet<Txid>,
    received: bool,
) -> HashSet<Txid> {
    if received {
        return unconfirmed.keys().copied().collect();
    }
    let mut set: HashSet<Txid> = unconfirmed
        .keys()
        .filter(|txid| funded.contains(*txid))
        .copied()
        .collect();
    let mut pending: Vec<Txid> = set.iter().copied().collect();
    while let Some(txid) = pending.pop() {
        let Some(tx) = unconfirmed.get(&txid) else {
            continue;
        };
        for input in &tx.input {
            let parent = input.previous_output.txid;
            if unconfirmed.contains_key(&parent) && set.insert(parent) {
                pending.push(parent);
            }
        }
    }
    set
}

/// What the wallet knows about the transactions `tx` spends: an input funded by a wallet
/// transaction the wallet holds unconfirmed (an own chain of sends) is a dependency; one
/// funded by a transaction the wallet does not hold at all - every input of a received
/// payment - makes the node's missing-inputs verdict unreadable (see [`Parents::Foreign`]).
/// `own_unconfirmed` answers the first question for a parent txid, `held` the second; the
/// rebroadcast pass answers from the candidate set it already built, a single relay from
/// the wallet's canonical view.
fn classify_parents(
    tx: &Transaction,
    own_unconfirmed: impl Fn(Txid) -> bool,
    held: impl Fn(Txid) -> bool,
) -> Parents {
    let mut parents = Parents::Confirmed;
    for input in &tx.input {
        let parent = input.previous_output.txid;
        if own_unconfirmed(parent) {
            return Parents::WaitsOnOwn;
        }
        if !held(parent) {
            parents = Parents::Foreign;
        }
    }
    parents
}

/// Order candidates so that no transaction precedes one it spends from (a stable
/// topological sort over the candidate set; transactions outside the set are not
/// constraints). A cycle is impossible for valid transactions, but the loop still
/// terminates on one by appending whatever is left.
fn order_parents_first(mut pending: Vec<RebroadcastCandidate>) -> Vec<RebroadcastCandidate> {
    let mut ordered = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        let unresolved: HashSet<Txid> = pending.iter().map(|c| c.txid).collect();
        let (ready, blocked): (Vec<_>, Vec<_>) = pending.into_iter().partition(|c| {
            !c.tx
                .input
                .iter()
                .any(|input| unresolved.contains(&input.previous_output.txid))
        });
        if ready.is_empty() {
            ordered.extend(blocked);
            break;
        }
        ordered.extend(ready);
        pending = blocked;
    }
    ordered
}

/// Divide `fee_sat` across the `subtract` recipients and return the reduced amounts -
/// Core's split: `fee / n` each, with the first paying recipient **in recipient order**
/// also covering the remainder (Core keys on output order, not on the order the
/// `subtractfeefrom` array named them). A recipient whose amount cannot cover its share
/// is a refusal naming the problem, matching Core's "too small to pay the fee" behavior
/// rather than sending dust or underflowing.
fn subtract_fee_from_amounts(
    parsed: &[(Address, Amount)],
    subtract: &[usize],
    fee_sat: u64,
) -> Result<Vec<(Address, Amount)>, RpcError> {
    let n = subtract.len() as u64;
    let share = fee_sat / n;
    let remainder = fee_sat % n;
    let first_paying = subtract.iter().min().copied();
    let mut out = parsed.to_vec();
    for idx in subtract {
        let cut = share
            + if Some(*idx) == first_paying {
                remainder
            } else {
                0
            };
        let entry = out
            .get_mut(*idx)
            .ok_or_else(|| RpcError::invalid_parameter("subtractfeefrom index out of range"))?;
        let have = entry.1.to_sat();
        if have <= cut {
            return Err(RpcError::new(
                codes::RPC_WALLET_ERROR,
                "The transaction amount is too small to pay the fee",
            ));
        }
        entry.1 = Amount::from_sat(have - cut);
    }
    Ok(out)
}

/// What one output costs at `rate`: its serialized size (8-byte value, the script's length
/// prefix, the script - all non-witness, so weight is 4x the bytes) priced by weight and
/// rounded up, the same way BDK prices the transaction. `fee_split = "output"` charges
/// each paying recipient exactly this.
fn output_fee_share(rate: FeeRate, script: &bdk_wallet::bitcoin::Script) -> u64 {
    let weight = bdk_wallet::bitcoin::TxOut {
        value: Amount::ZERO,
        script_pubkey: script.to_owned(),
    }
    .weight()
    .to_wu();
    (rate.to_sat_per_kwu() * weight).div_ceil(1_000)
}

/// Cut each paying recipient's amount by its own output's share ([`output_fee_share`]):
/// `fee_split = "output"`. A cut that would leave nothing is Core's `-4` for a fee the
/// amount cannot cover; one that leaves dust is refused by the builder as usual.
fn subtract_output_shares(
    parsed: &[(Address, Amount)],
    payers: &[usize],
    rate: FeeRate,
) -> Result<Vec<(Address, Amount)>, RpcError> {
    let mut out = parsed.to_vec();
    for idx in payers {
        let entry = out
            .get_mut(*idx)
            .ok_or_else(|| RpcError::invalid_parameter("subtractfeefrom index out of range"))?;
        let cut = output_fee_share(rate, &entry.0.script_pubkey());
        let have = entry.1.to_sat();
        if have <= cut {
            return Err(RpcError::new(
                codes::RPC_WALLET_ERROR,
                "The transaction amount is too small to pay the fee",
            ));
        }
        entry.1 = Amount::from_sat(have - cut);
    }
    Ok(out)
}

/// The wallet key at one derivation, in the forms Core reports it: the inferred
/// single-key descriptor (`listunspent.desc`, `getaddressinfo.desc`) with its checksum, the
/// compressed public key, and the master fingerprint.
#[derive(Clone, Debug)]
pub struct BtcKeyOrigin {
    pub desc: String,
    pub pubkey: String,
    pub fingerprint: String,
}

/// Core's inferred descriptor for the wallet key at `keychain/index` - the single-key form
/// Core's `listunspent.desc` carries: `wpkh([fingerprint/full/path]pubkey)` with its
/// checksum. `None` only if the wallet's descriptor cannot be derived there (it always can
/// for a BIP 84 wallet at a non-hardened index).
fn inferred_descriptor(
    wallet: &bdk_wallet::Wallet,
    keychain: KeychainKind,
    index: u32,
) -> Option<String> {
    key_origin(wallet, keychain, index).map(|origin| origin.desc)
}

/// [`inferred_descriptor`] plus the key parts it is built from.
fn key_origin(
    wallet: &bdk_wallet::Wallet,
    keychain: KeychainKind,
    index: u32,
) -> Option<BtcKeyOrigin> {
    use bdk_wallet::miniscript::descriptor::{Descriptor, DescriptorPublicKey};
    use bdk_wallet::miniscript::ForEachKey as _;
    let definite = wallet
        .public_descriptor(keychain)
        .at_derivation_index(index)
        .ok()?;
    let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::verification_only();
    let mut key = None;
    definite.for_each_key(|k| {
        key = Some((
            k.master_fingerprint(),
            k.full_derivation_path(),
            k.derive_public_key(&secp).ok(),
        ));
        true
    });
    let (fingerprint, Some(path), Some(pubkey)) = key? else {
        return None;
    };
    let path = path.to_string();
    let path = path.trim_start_matches('m').trim_start_matches('/');
    // Parsed back so miniscript appends the checksum (and so a malformed string is `None`
    // rather than a bad descriptor on the wire).
    let desc = Descriptor::<DescriptorPublicKey>::from_str(&format!(
        "wpkh([{fingerprint}/{path}]{pubkey})"
    ))
    .ok()?
    .to_string();
    Some(BtcKeyOrigin {
        desc,
        pubkey: pubkey.to_string(),
        fingerprint: fingerprint.to_string(),
    })
}

/// Parse a send's recipients against the wallet's network: `-5` for an address that does
/// not parse or belongs to another network, `-3` for a zero amount (Core's "Invalid
/// amount", as the Zcash send answers) and for a total above the supply cap.
///
/// The total check is what keeps the builder from panicking: each amount is already
/// range-checked at the RPC boundary, but nothing bounded their *sum*, and BDK sums the
/// recipients with `Amount`'s panicking `+` - so a `sendmany` of a few thousand
/// max-value recipients (well under the request-body limit) killed the actor task, and
/// with it every later command and the shutdown persist.
fn parse_recipients(
    recipients: &[(String, u64)],
    network: bdk_wallet::bitcoin::Network,
) -> Result<Vec<(Address, Amount)>, RpcError> {
    let mut parsed = Vec::with_capacity(recipients.len());
    let mut total: u64 = 0;
    for (addr, sats) in recipients {
        let address = Address::from_str(addr)
            .and_then(|a| a.require_network(network))
            .map_err(|_| {
                RpcError::invalid_address_or_key(format!("Invalid Bitcoin address: {addr}"))
            })?;
        if *sats == 0 {
            return Err(RpcError::type_error("Invalid amount"));
        }
        total = total
            .checked_add(*sats)
            .filter(|t| *t <= crate::amount::MAX_MONEY)
            .ok_or_else(|| {
                RpcError::type_error("Invalid amount: the recipients total more than 21000000 BTC")
            })?;
        parsed.push((address, Amount::from_sat(*sats)));
    }
    Ok(parsed)
}

/// The wallet's incremental relay fee for a default `bumpfee`, in sat/kvB: Bitcoin Core's
/// `WALLET_INCREMENTAL_RELAY_FEE` (5 sat/vB), deliberately above the node's 1 sat/vB so one
/// bump clears the replacement rules with room to spare rather than inching up.
const WALLET_INCREMENTAL_RELAY_FEE_SAT_PER_KVB: u64 = 5_000;

/// BIP 125's incremental relay fee, in sat/vB: what a replacement must add to the
/// original's total fee per virtual byte of its own size (Core's `-incrementalrelayfee`
/// default, and what BDK's rate rule adds too).
const INCREMENTAL_RELAY_FEE_SAT_PER_VB: u64 = 1;

/// Core's default `bumpfee` rate (`feebumper.cpp`'s `EstimateFeeRate`), in sat/kvB: the
/// original's rate rounded up, plus 1 sat/kvB, plus the wallet incremental relay fee -
/// or the upstream's estimate when that is higher.
fn default_bump_rate_sat_per_kvb(
    orig_fee_sat: u64,
    orig_vsize: u64,
    estimate_sat_per_kvb: Option<u64>,
) -> u64 {
    let orig_kvb = (orig_fee_sat * 1_000).div_ceil(orig_vsize.max(1));
    let floor = orig_kvb + 1 + WALLET_INCREMENTAL_RELAY_FEE_SAT_PER_KVB;
    estimate_sat_per_kvb.map_or(floor, |estimate| estimate.max(floor))
}

/// BIP 125 rule 4: the least total fee a replacement of `new_vsize` vbytes may pay - the
/// original's fee plus the incremental relay fee over the replacement's own size.
fn bump_total_fee_floor(orig_fee_sat: u64, new_vsize: u64) -> u64 {
    orig_fee_sat + INCREMENTAL_RELAY_FEE_SAT_PER_VB * new_vsize
}

/// Core's refusal for a replacement under [`bump_total_fee_floor`], `-8` with its message.
fn insufficient_bump_fee(fee_sat: u64, floor_sat: u64, orig_fee_sat: u64) -> RpcError {
    use crate::amount::zats_to_value;
    RpcError::invalid_parameter(format!(
        "Insufficient total fee {}, must be at least {} (oldFee {} + incrementalFee {})",
        zats_to_value(fee_sat),
        zats_to_value(floor_sat),
        zats_to_value(orig_fee_sat),
        zats_to_value(floor_sat - orig_fee_sat),
    ))
}

/// Refuse a send whose absolute fee exceeds `[fees] max_tx_fee_sat` - Core's `-maxtxfee`,
/// with Core's message and code (`-6`: Core's `SendMoney` surfaces every
/// `CreateTransaction` failure, this one included, as `RPC_WALLET_INSUFFICIENT_FUNDS`).
fn check_max_tx_fee(fee_sat: u64, max_sat: u64) -> Result<(), RpcError> {
    if fee_sat > max_sat {
        return Err(RpcError::new(
            codes::RPC_WALLET_INSUFFICIENT_FUNDS,
            format!(
                "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate): the \
                 transaction would pay {} BTC, above [fees] max_tx_fee_sat = {} BTC; nothing \
                 was broadcast",
                crate::amount::zats_to_value(fee_sat),
                crate::amount::zats_to_value(max_sat),
            ),
        ));
    }
    Ok(())
}

/// A raw transaction's fee as far as the wallet can see it ([`BtcActor::raw_tx_pricing`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RawTxPricing {
    /// Each input's value in satoshis, `None` where the wallet does not hold the output it
    /// spends.
    input_values: Vec<Option<u64>>,
    /// The outputs' total in satoshis (saturating: an overflow cannot be a valid total).
    output_sat: u64,
    vsize: u64,
    /// Whether any input spends one of the wallet's own outputs.
    spends_wallet_output: bool,
}

/// Bitcoin Core's refusal for a raw transaction over its fee limit (`-25`,
/// `TransactionError::MAX_FEE_EXCEEDED`'s message), with the numbers appended.
fn raw_fee_exceeded(detail: String) -> RpcError {
    RpcError::new(
        RPC_VERIFY_ERROR,
        format!("Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate): {detail}"),
    )
}

/// `sendrawtransaction`'s fee check, before anything is recorded or relayed. Bitcoin Core
/// refuses a raw transaction whose fee rate exceeds `maxfeerate` (sat/kvB here, `0`
/// disabling the check), which is what catches a hand-built transaction that forgot its
/// change output. Three rules, in order:
///
///  * **Unknown inputs.** With an input the wallet holds no funding output for, the fee
///    cannot be computed. Over bitcoind (`node_checks`) that is fine: the node applies the
///    same `maxfeerate`, passed through. Over kyoto nothing would, so the transaction is
///    refused unless the caller disabled the check with `maxfeerate = 0`.
///  * **`maxfeerate`.** The fee against the rate over the transaction's virtual size,
///    rounded up as Core's `CFeeRate::GetFee` does. Inputs worth less than the outputs are
///    Core's `-26` `bad-txns-in-belowout` - an invalid transaction, refused here rather than
///    recorded.
///  * **`[fees] max_tx_fee_sat`.** A transaction that spends the wallet's own outputs pays
///    its fee from the wallet, so it is also held to the operator's absolute cap - the same
///    cap every send and `bumpfee` meets. Deliberately **not** waived by `maxfeerate = 0`:
///    that argument is the caller's, the cap is the operator's.
fn check_raw_tx_fee(
    pricing: &RawTxPricing,
    max_fee_rate_sat_per_kvb: u64,
    max_tx_fee_sat: u64,
    node_checks: bool,
) -> Result<(), RpcError> {
    let known: Option<Vec<u64>> = pricing.input_values.iter().copied().collect();
    let Some(known) = known else {
        if max_fee_rate_sat_per_kvb == 0 || node_checks {
            return Ok(());
        }
        let unknown = pricing.input_values.iter().filter(|v| v.is_none()).count();
        return Err(RpcError::new(
            RPC_VERIFY_ERROR,
            format!(
                "cannot check the fee against maxfeerate: the wallet does not hold the outputs                  {unknown} of the transaction's {} inputs spend, and a light client has no UTXO                  set to look them up in; pass maxfeerate = 0 to broadcast it unchecked",
                pricing.input_values.len()
            ),
        ));
    };
    let input_sat = known
        .iter()
        .try_fold(0u64, |total, value| total.checked_add(*value))
        .unwrap_or(u64::MAX);
    let Some(fee) = input_sat.checked_sub(pricing.output_sat) else {
        return Err(RpcError::new(
            codes::RPC_VERIFY_REJECTED,
            format!(
                "bad-txns-in-belowout, value in ({}) < value out ({})",
                crate::amount::zats_to_value(input_sat),
                crate::amount::zats_to_value(pricing.output_sat)
            ),
        ));
    };
    if max_fee_rate_sat_per_kvb > 0 {
        let max_fee =
            (u128::from(max_fee_rate_sat_per_kvb) * u128::from(pricing.vsize)).div_ceil(1_000);
        if u128::from(fee) > max_fee {
            return Err(raw_fee_exceeded(format!(
                "the transaction pays {} BTC over {} vB, above maxfeerate {} BTC/kvB (at most \
                 {} BTC); nothing was broadcast",
                crate::amount::zats_to_value(fee),
                pricing.vsize,
                crate::amount::zats_to_value(max_fee_rate_sat_per_kvb),
                crate::amount::zats_to_value(u64::try_from(max_fee).unwrap_or(u64::MAX)),
            )));
        }
    }
    if pricing.spends_wallet_output && fee > max_tx_fee_sat {
        return Err(raw_fee_exceeded(format!(
            "the transaction spends this wallet's outputs and pays {} BTC, above [fees] \
             max_tx_fee_sat = {} BTC; nothing was broadcast",
            crate::amount::zats_to_value(fee),
            crate::amount::zats_to_value(max_tx_fee_sat),
        )));
    }
    Ok(())
}

/// Map BDK's transaction-build failure onto the Bitcoin Core error vocabulary: insufficient
/// funds is `-6` with the amounts (self-diagnosing, like the Zcash `-6` enrichment),
/// everything else `-4`.
fn map_create_tx_error(e: bdk_wallet::error::CreateTxError) -> RpcError {
    use bdk_wallet::coin_selection::InsufficientFunds;
    use bdk_wallet::error::CreateTxError;
    match e {
        CreateTxError::CoinSelection(InsufficientFunds { needed, available }) => RpcError::new(
            codes::RPC_WALLET_INSUFFICIENT_FUNDS,
            format!("Insufficient funds: {needed} needed, {available} available"),
        ),
        other => RpcError::new(codes::RPC_WALLET_ERROR, format!("{other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btc::keys::tests::bip84_seed;

    pub(crate) fn offline_config(
        dir: &std::path::Path,
        seed: Option<SecretVec<u8>>,
    ) -> BtcActorConfig {
        BtcActorConfig {
            name: "btc-test".to_string(),
            engine_dir: dir.join("btc").join("bdk"),
            network: BitcoinNetwork::Main,
            wallet_holds_seed: seed.is_some(),
            encrypted: false,
            keys_path: dir.join("keys.toml"),
            // What `init` pins for a seed wallet, so the seed-and-pin agreement holds.
            imported_keys: seed
                .as_ref()
                .map(|seed| AccountKeys::from_seed(seed, BitcoinNetwork::Main).unwrap()),
            seed,
            endpoint: None,
            fees: crate::config::FeesConfig::default(),
            mempool: crate::config::MempoolConfig::default(),
            birthday: 0,
            birthday_time: None,
            lookahead: DEFAULT_LOOKAHEAD,
            initial_scan: 0,
            allow_sends_without_mempool_view: false,
            rebroadcast_received: false,
            spend_policy: Default::default(),
            sync_interval: Duration::from_secs(20),
            reconnect_base: Duration::from_secs(1),
            reconnect_max: Duration::from_secs(60),
            shutdown: tokio::sync::watch::channel(false).1,
        }
    }

    /// The read view is BDK's own answer, taken once: the unspent set equals
    /// `Wallet::list_unspent` (same outputs, same order) over confirmed and unconfirmed
    /// receives, a confirmed and an unconfirmed spend with change, and a coinbase; the
    /// funded set is the trust rule computed the long way; the count is `transactions()`.
    #[test]
    fn read_view_matches_bdk() {
        use bdk_wallet::bitcoin::hashes::Hash as _;
        use bdk_wallet::bitcoin::{absolute, transaction, BlockHash, TxIn, TxOut};
        use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxUpdate};
        let keys = AccountKeys::from_seed(&bip84_seed(), BitcoinNetwork::Regtest).unwrap();
        let mut wallet = Wallet::create(
            keys.descriptor(KeychainKind::External),
            keys.descriptor(KeychainKind::Internal),
        )
        .network(keys.network)
        .lookahead(DEFAULT_LOOKAHEAD)
        .create_wallet_no_persist()
        .unwrap();
        let hash = |i: u32| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&i.to_le_bytes());
            b[31] = 2;
            BlockHash::from_byte_array(b)
        };
        let foreign =
            |i: u32| OutPoint::new(Txid::from_byte_array(hash(1000 + i).to_byte_array()), 0);
        let pay = |inputs: Vec<OutPoint>, outputs: Vec<TxOut>| Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: inputs
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    ..Default::default()
                })
                .collect(),
            output: outputs,
        };
        let out = |value: u64, spk: bdk_wallet::bitcoin::ScriptBuf| TxOut {
            value: Amount::from_sat(value),
            script_pubkey: spk,
        };
        let ext = |w: &Wallet, i: u32| w.peek_address(KeychainKind::External, i).script_pubkey();
        let int = |w: &Wallet, i: u32| w.peek_address(KeychainKind::Internal, i).script_pubkey();
        let foreign_spk = bdk_wallet::bitcoin::ScriptBuf::new_op_return([7u8; 4]);

        // Blocks 1..=3: a coinbase to index 0, receives at 1 and 2 (two outputs, one tx),
        // then a spend of index 1's output with change to internal 0.
        let coinbase = Transaction {
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                ..Default::default()
            }],
            ..pay(vec![], vec![out(50_000, ext(&wallet, 0))])
        };
        let receive = pay(
            vec![foreign(1)],
            vec![out(10_000, ext(&wallet, 1)), out(20_000, ext(&wallet, 2))],
        );
        let receive_txid = receive.compute_txid();
        let spend = pay(
            vec![OutPoint::new(receive_txid, 0)],
            vec![out(4_000, foreign_spk.clone()), out(5_000, int(&wallet, 0))],
        );
        let mut chain = wallet.latest_checkpoint();
        let mut tx_update = TxUpdate::default();
        for (height, tx) in [(1u32, &coinbase), (2, &receive), (3, &spend)] {
            let block = BlockId {
                height,
                hash: hash(height),
            };
            chain = chain.insert(block);
            tx_update.txs.push(Arc::new(tx.clone()));
            tx_update.anchors.insert((
                ConfirmationBlockTime {
                    block_id: block,
                    confirmation_time: 0,
                },
                tx.compute_txid(),
            ));
        }
        wallet
            .apply_update(bdk_wallet::Update {
                chain: Some(chain),
                tx_update,
                last_active_indices: Default::default(),
            })
            .unwrap();
        // Unconfirmed: a foreign receive at index 3, and the wallet's own spend of index
        // 2's output with change to internal 1 (funded, so trusted).
        let pending_receive = pay(vec![foreign(2)], vec![out(30_000, ext(&wallet, 3))]);
        let pending_spend = pay(
            vec![OutPoint::new(receive_txid, 1)],
            vec![out(1_000, foreign_spk), out(18_000, int(&wallet, 1))],
        );
        let pending_spend_txid = pending_spend.compute_txid();
        wallet.apply_unconfirmed_txs([
            (Arc::new(pending_receive), 100u64),
            (Arc::new(pending_spend), 101u64),
        ]);

        let view = build_read_view(&wallet, false);
        let bdk: Vec<bdk_wallet::LocalOutput> = wallet.list_unspent().collect();
        assert_eq!(view.unspent, bdk);
        // Coinbase (ext 0), ext 3 pending, int 0 confirmed change, int 1 pending change.
        assert_eq!(bdk.len(), 4, "{bdk:#?}");
        let funded_the_long_way: HashSet<Txid> = wallet
            .transactions()
            .filter(|wtx| wallet.sent_and_received(&wtx.tx_node.tx).0 > Amount::ZERO)
            .map(|wtx| wtx.tx_node.txid)
            .collect();
        assert_eq!(view.funded, funded_the_long_way);
        assert_eq!(
            view.funded,
            HashSet::from([spend.compute_txid(), pending_spend_txid])
        );
        assert_eq!(view.tx_count, wallet.transactions().count());
        assert_eq!(view.tx_count, 5);
        // The graph lookup agrees with the canonical transaction's own flag.
        assert!(wallet
            .tx_graph()
            .get_tx(coinbase.compute_txid())
            .unwrap()
            .is_coinbase());
        assert!(!wallet
            .tx_graph()
            .get_tx(receive_txid)
            .unwrap()
            .is_coinbase());

        // The spending policy's outflows: only with a policy, every funded transaction's
        // payment to foreign scripts (change excluded), at its height or unconfirmed.
        assert!(view.outflows.is_empty(), "no policy, no outflows");
        let with = build_read_view(&wallet, true);
        assert_eq!(with.unspent, view.unspent, "outflows change nothing else");
        let spend_txid = spend.compute_txid();
        let outflow = |txid, height, paid_sat| crate::btc::policy::Outflow {
            txid,
            height,
            paid_sat,
        };
        assert_eq!(
            with.outflows,
            vec![
                outflow(spend_txid, Some(3), 4_000),
                outflow(pending_spend_txid, None, 1_000)
            ]
        );
        // Abandoned, it still counts as unconfirmed: nothing the wallet holds spends its
        // input, so the network may yet confirm it.
        wallet.apply_evicted_txs([(pending_spend_txid, 200u64)]);
        let abandoned = build_read_view(&wallet, true);
        assert!(!abandoned.funded.contains(&pending_spend_txid));
        assert_eq!(abandoned.outflows, with.outflows);
        // A self-send of the same input releases it: at most one of the two can confirm,
        // and this one pays nothing outside the wallet.
        wallet.apply_unconfirmed_txs([(
            Arc::new(pay(
                vec![OutPoint::new(receive_txid, 1)],
                vec![out(19_000, int(&wallet, 2))],
            )),
            300u64,
        )]);
        assert_eq!(
            build_read_view(&wallet, true).outflows,
            vec![outflow(spend_txid, Some(3), 4_000)]
        );
    }

    /// Micro-benchmark for the read path's growth with the UTXO set, on the
    /// real handlers through the handle: a wallet paid once per block at `N` consecutive
    /// addresses (`ROSE_MICRO_UTXOS`, default 2000), the deposit shape the capacity
    /// benchmark builds, without a node. Ignored: it prints timings and asserts nothing.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "timing only; run with --include-ignored --nocapture"]
    async fn read_path_timings_at_scale() {
        use bdk_wallet::bitcoin::hashes::Hash as _;
        use bdk_wallet::bitcoin::{absolute, transaction, Amount, BlockHash, TxIn, TxOut};
        use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxUpdate};
        use std::time::Instant;
        let n: u32 = std::env::var("ROSE_MICRO_UTXOS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2000);
        let dir = tempfile::tempdir().unwrap();
        let config = offline_config(dir.path(), Some(bip84_seed()));
        let keys = AccountKeys::from_seed(&bip84_seed(), config.network).unwrap();
        let mut persister = Persister::open(&config.engine_dir).unwrap();
        let mut wallet = PersistedWallet::create(
            &mut persister,
            Wallet::create(
                keys.descriptor(KeychainKind::External),
                keys.descriptor(KeychainKind::Internal),
            )
            .network(keys.network)
            .lookahead(DEFAULT_LOOKAHEAD),
        )
        .unwrap();
        let hash = |i: u32| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&i.to_le_bytes());
            b[31] = 1;
            BlockHash::from_byte_array(b)
        };
        let mut chain = wallet.latest_checkpoint();
        let mut tx_update = TxUpdate::default();
        let built = Instant::now();
        for i in 0..n {
            let height = i + 1;
            let block = BlockId {
                height,
                hash: hash(height),
            };
            chain = chain.insert(block);
            let tx = Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(
                        bdk_wallet::bitcoin::Txid::from_byte_array(hash(i).to_byte_array()),
                        0,
                    ),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: wallet
                        .peek_address(KeychainKind::External, i)
                        .script_pubkey(),
                }],
            };
            let txid = tx.compute_txid();
            tx_update.txs.push(Arc::new(tx));
            tx_update.anchors.insert((
                ConfirmationBlockTime {
                    block_id: block,
                    confirmation_time: 0,
                },
                txid,
            ));
        }
        wallet
            .apply_update(bdk_wallet::Update {
                chain: Some(chain),
                tx_update,
                last_active_indices: std::collections::BTreeMap::from([(
                    KeychainKind::External,
                    n - 1,
                )]),
            })
            .unwrap();
        wallet.persist(&mut persister).unwrap();
        eprintln!("built {n} receives in {n} blocks: {:?}", built.elapsed());

        let t = Instant::now();
        let canonical = wallet.transactions().count();
        eprintln!("transactions(): {canonical} in {:?}", t.elapsed());
        let t = Instant::now();
        let unspent = wallet.list_unspent().count();
        eprintln!("list_unspent(): {unspent} in {:?}", t.elapsed());
        let some = wallet.list_unspent().next().unwrap().outpoint.txid;
        let t = Instant::now();
        let _ = wallet.get_tx(some);
        eprintln!("get_tx(one): {:?}", t.elapsed());
        drop(wallet);
        drop(persister);

        let (handle, _task) = spawn(config).unwrap();
        for (what, calls) in [("getbalance", 3), ("listunspent", 3)] {
            let mut times = Vec::new();
            for _ in 0..calls {
                let t = Instant::now();
                match what {
                    "getbalance" => {
                        handle.balance().await.unwrap();
                    }
                    _ => {
                        assert_eq!(handle.list_unspent().await.unwrap().len(), n as usize);
                    }
                }
                times.push(t.elapsed());
            }
            times.sort();
            eprintln!("{what} x{calls}: median {:?}", times[calls / 2]);
        }
    }

    /// The full handle surface against a fresh wallet: addresses come out in BIP 84 order,
    /// the empty wallet reports zero balances and no UTXOs, and address attribution
    /// distinguishes own external, own change (derivation), and foreign addresses.
    #[tokio::test(flavor = "multi_thread")]
    async fn handle_serves_addresses_balances_and_attribution() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _task) = spawn(offline_config(dir.path(), Some(bip84_seed()))).unwrap();
        assert!(handle.has_seed);
        let a0 = handle.new_address().await.unwrap();
        assert_eq!(a0, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
        let a1 = handle.new_address().await.unwrap();
        assert_eq!(a1, "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
        assert_eq!(handle.balance().await.unwrap(), BtcBalance::default());
        assert!(handle.list_unspent().await.unwrap().is_empty());
        assert!(handle.list_transactions(10, 0).await.unwrap().is_empty());
        assert_eq!(handle.tx_count().await.unwrap(), 0);

        // With no upstream configured the status is Down at the genesis checkpoint.
        let status = handle.status();
        assert_eq!(status.conn_state, BtcConnState::Down);
        assert_eq!(status.synced_height, 0);

        let own = handle.address_info(a0).await.unwrap();
        assert!(own.is_mine);
        assert_eq!(own.derivation, Some((false, 0)));
        // A foreign (but valid, mainnet) address: BIP 84's own first change address is not
        // revealed as *receiving* but is still the wallet's - use an unrelated known address.
        let foreign = handle
            .address_info("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string())
            .await
            .unwrap();
        assert!(!foreign.is_mine);
        assert_eq!(foreign.derivation, None);
        // A testnet address on a mainnet wallet is invalid, not foreign.
        let err = handle
            .address_info("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string())
            .await
            .unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_ADDRESS_OR_KEY);
    }

    /// A second spawn over the same directory verifies the stored descriptors against the
    /// seed (the binding check): the right seed loads, a different seed fails the spawn.
    #[tokio::test(flavor = "multi_thread")]
    async fn initial_scan_reveals_the_floor_once_and_the_horizon_follows_it() {
        assert_eq!(recovery_horizon_for(0, [], 25), 24);
        assert_eq!(recovery_horizon_for(30, [], 25), 54);
        assert_eq!(recovery_horizon_for(30, [29], 25), 54);
        assert_eq!(recovery_horizon_for(0, [0], 25), 25);
        // A chain of payments each within the window of the one before leads it on.
        assert_eq!(recovery_horizon_for(30, [50, 60], 25), 85);
        assert_eq!(recovery_horizon_for(0, [0, 0, 20, 45], 25), 70);
        // A payment past the window is one a restore never finds, so it leads nothing on,
        // and neither does anything after it: the wallet paid at 0 and 29 with
        // the default lookahead restores index 0's funds alone.
        assert_eq!(recovery_horizon_for(30, [60], 25), 54);
        assert_eq!(recovery_horizon_for(0, [0, 29], 25), 25);
        assert_eq!(recovery_horizon_for(0, [0, 29, 30], 25), 25);

        let dir = tempfile::tempdir().unwrap();
        let mut config = offline_config(dir.path(), Some(bip84_seed()));
        config.initial_scan = 30;
        let (handle, _task) = spawn(config).unwrap();
        // The floor is revealed at spawn, and the cursor continues past it.
        let fresh = handle.recovery().await.unwrap();
        assert_eq!(
            fresh,
            BtcRecovery {
                initial_scan: 30,
                lookahead: 25,
                horizon: 54,
                issued_through: Some(29),
                restorable: true,
            }
        );
        for _ in 30..=54 {
            handle.new_address().await.unwrap();
        }
        assert!(handle.recovery().await.unwrap().restorable);
        // Index 55 is the first a restore would not re-derive without funding.
        handle.new_address().await.unwrap();
        let past = handle.recovery().await.unwrap();
        assert_eq!(past.issued_through, Some(55));
        assert!(!past.restorable);
        drop(handle);

        // A respawn at the same depth reveals nothing more; a deeper one reveals the rest.
        let mut config = offline_config(dir.path(), Some(bip84_seed()));
        config.initial_scan = 30;
        let (handle, _task) = spawn(config).unwrap();
        assert_eq!(handle.recovery().await.unwrap().issued_through, Some(55));
        drop(handle);
        let mut config = offline_config(dir.path(), Some(bip84_seed()));
        config.initial_scan = 100;
        let (handle, _task) = spawn(config).unwrap();
        let deeper = handle.recovery().await.unwrap();
        assert_eq!((deeper.issued_through, deeper.horizon), (Some(99), 124));
        assert!(deeper.restorable);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn respawn_verifies_descriptors_against_the_seed() {
        let dir = tempfile::tempdir().unwrap();
        {
            let (handle, _task) = spawn(offline_config(dir.path(), Some(bip84_seed()))).unwrap();
            handle.new_address().await.unwrap();
        }
        // Same seed: loads, and the address cursor advanced past the persisted reveal.
        let (handle, _task) = spawn(offline_config(dir.path(), Some(bip84_seed()))).unwrap();
        assert_eq!(
            handle.new_address().await.unwrap(),
            "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"
        );
        // A different seed must fail closed, with the typed mismatch the spawn loop treats
        // as fatal (the Bitcoin analog of wallet::binding::BindingMismatch).
        let other = SecretVec::new(vec![7u8; 64]);
        let err = spawn(offline_config(dir.path(), Some(other))).unwrap_err();
        assert!(
            err.downcast_ref::<BtcBindingMismatch>().is_some(),
            "expected BtcBindingMismatch, got: {err:#}"
        );
    }

    /// A wallet database created for one Bitcoin testnet refuses to load under the other -
    /// testnet3 and testnet4 derive identical keys, so the recorded network is what tells
    /// the chains apart - and the error is an actionable configuration message naming the
    /// `btc_testnet` knob, NOT the binding mismatch (nothing was tampered with).
    #[tokio::test(flavor = "multi_thread")]
    async fn switching_the_testnet_over_an_existing_database_is_an_actionable_error() {
        let dir = tempfile::tempdir().unwrap();
        let testnet3 = BtcActorConfig {
            network: BitcoinNetwork::Testnet3,
            imported_keys: Some(
                AccountKeys::from_seed(&bip84_seed(), BitcoinNetwork::Testnet3).unwrap(),
            ),
            ..offline_config(dir.path(), Some(bip84_seed()))
        };
        {
            let (handle, _task) = spawn(testnet3).unwrap();
            let address = handle.new_address().await.unwrap();
            assert!(address.starts_with("tb1"), "{address}");
        }
        let testnet4 = BtcActorConfig {
            network: BitcoinNetwork::Testnet4,
            imported_keys: Some(
                AccountKeys::from_seed(&bip84_seed(), BitcoinNetwork::Testnet4).unwrap(),
            ),
            ..offline_config(dir.path(), Some(bip84_seed()))
        };
        let err = spawn(testnet4).unwrap_err();
        assert!(
            err.downcast_ref::<BtcBindingMismatch>().is_none(),
            "a network flip is configuration, not tampering: {err:#}"
        );
        assert!(err.to_string().contains("btc_testnet"), "{err:#}");
    }

    /// The watch-only shape: imported keys alone create the database and serve the same
    /// addresses the seed wallet would; a send is refused with Core's -4 naming the
    /// watch-only custody; the seed then loads the same database (the descriptors match),
    /// and a foreign import over it is the binding mismatch, exactly as a swapped
    /// database is for a seed wallet.
    #[tokio::test(flavor = "multi_thread")]
    async fn imported_xpub_builds_a_watch_only_wallet_the_seed_can_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let keys = AccountKeys::from_seed(&bip84_seed(), BitcoinNetwork::Main).unwrap();
        let imported = AccountKeys::from_xpub(&keys.export(), BitcoinNetwork::Main).unwrap();
        let first_address = {
            let cfg = BtcActorConfig {
                imported_keys: Some(imported.clone()),
                ..offline_config(dir.path(), None)
            };
            let (handle, _task) = spawn(cfg).unwrap();
            assert!(!handle.has_seed, "no seed on disk");
            let err = handle
                .send(
                    vec![(
                        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
                        10_000,
                    )],
                    BtcSendOptions::default(),
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, codes::RPC_WALLET_ERROR);
            assert!(err.message.contains("watch-only"), "{}", err.message);
            handle.new_address().await.unwrap()
        };
        // The BIP 84 reference vector's first address: the import derived the seed's keys.
        assert_eq!(first_address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");

        // The seed reopens the database the import created (descriptor check passes) and
        // continues the same keychain.
        {
            let (handle, _task) = spawn(offline_config(dir.path(), Some(bip84_seed()))).unwrap();
            assert!(handle.has_seed);
            assert_eq!(
                handle.new_address().await.unwrap(),
                "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"
            );
        }

        // A different account's import over this database is tampering, typed as such.
        let other_seed = SecretVec::new(vec![7u8; 64]);
        let other = AccountKeys::from_seed(&other_seed, BitcoinNetwork::Main).unwrap();
        let err = spawn(BtcActorConfig {
            imported_keys: Some(other),
            ..offline_config(dir.path(), None)
        })
        .unwrap_err();
        assert!(
            err.downcast_ref::<BtcBindingMismatch>().is_some(),
            "a foreign import over an existing database is a binding mismatch: {err:#}"
        );
    }

    /// Core's subtract-fee division: `fee / n` per listed recipient, the first paying
    /// recipient in **recipient order** covering the remainder (whatever order the
    /// `subtractfeefrom` array named them - Core keys on output order), unlisted
    /// recipients untouched, and an amount that cannot cover its share refusing rather
    /// than underflowing.
    #[test]
    fn an_output_pays_for_its_own_block_space() {
        let addr = |s: &str| Address::from_str(s).unwrap().assume_checked();
        // P2WPKH: 8 + 1 + 22 = 31 bytes; P2TR: 8 + 1 + 34 = 43 bytes.
        let wpkh = addr("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        let tr = addr("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
        let rate = FeeRate::from_sat_per_vb_u32(10);
        assert_eq!(output_fee_share(rate, &wpkh.script_pubkey()), 310);
        assert_eq!(output_fee_share(rate, &tr.script_pubkey()), 430);
        // A fractional rate rounds up: 1.001 sat/vB is 251 sat/kwu (ceil), 31 vB -> 32 sat.
        assert_eq!(
            output_fee_share(FeeRate::from_sat_per_kwu(251), &wpkh.script_pubkey()),
            32
        );

        let parsed = vec![
            (wpkh.clone(), Amount::from_sat(10_000)),
            (tr.clone(), Amount::from_sat(20_000)),
            (wpkh.clone(), Amount::from_sat(30_000)),
        ];
        let out = subtract_output_shares(&parsed, &[0, 1], rate).unwrap();
        assert_eq!(out[0].1.to_sat(), 10_000 - 310);
        assert_eq!(out[1].1.to_sat(), 20_000 - 430);
        assert_eq!(
            out[2].1.to_sat(),
            30_000,
            "a non-paying recipient is untouched"
        );
        // An amount its own share would consume is refused, as Core refuses one the fee would.
        let tiny = vec![(wpkh.clone(), Amount::from_sat(310))];
        assert!(subtract_output_shares(&tiny, &[0], rate).is_err());
    }

    #[test]
    fn subtract_fee_from_amounts_splits_like_core() {
        let addr = |s: &str| Address::from_str(s).unwrap().assume_checked();
        let a = addr("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        let parsed = vec![
            (a.clone(), Amount::from_sat(10_000)),
            (a.clone(), Amount::from_sat(20_000)),
            (a.clone(), Amount::from_sat(30_000)),
        ];

        // One payer takes the whole fee.
        let out = subtract_fee_from_amounts(&parsed, &[1], 151).unwrap();
        assert_eq!(out[0].1.to_sat(), 10_000);
        assert_eq!(out[1].1.to_sat(), 19_849);
        assert_eq!(out[2].1.to_sat(), 30_000);

        // Two payers split it; the odd satoshi lands on the earliest recipient among the
        // payers, not on the array's first entry.
        let out = subtract_fee_from_amounts(&parsed, &[2, 0], 151).unwrap();
        assert_eq!(out[0].1.to_sat(), 10_000 - 76);
        assert_eq!(out[2].1.to_sat(), 30_000 - 75);
        assert_eq!(out[1].1.to_sat(), 20_000);

        // A zero fee is the identity (the convergence loop's first pass).
        let out = subtract_fee_from_amounts(&parsed, &[0], 0).unwrap();
        assert_eq!(out[0].1.to_sat(), 10_000);

        // An amount at or below its share refuses with -4 naming the problem.
        let err = subtract_fee_from_amounts(&parsed, &[0], 10_000).unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_WALLET_ERROR);
        assert!(err.message.contains("too small to pay the fee"), "{err:?}");

        // A bad index is a parameter error, never a panic on the actor.
        let err = subtract_fee_from_amounts(&parsed, &[7], 100).unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_PARAMETER);
    }

    /// `listunspent.desc`/`getaddressinfo.desc` against the BIP 84 specification's own test
    /// vector: the `abandon ... about` mnemonic's first receiving key, with its origin.
    #[test]
    fn inferred_descriptor_matches_the_bip84_test_vector() {
        let keys = AccountKeys::from_seed(&bip84_seed(), BitcoinNetwork::Main).unwrap();
        let wallet = Wallet::create(
            keys.descriptor(KeychainKind::External),
            keys.descriptor(KeychainKind::Internal),
        )
        .network(keys.network)
        .create_wallet_no_persist()
        .unwrap();
        let origin = key_origin(&wallet, KeychainKind::External, 0).unwrap();
        assert_eq!(
            origin.pubkey,
            "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
        );
        assert_eq!(origin.fingerprint, "73c5da0a");
        let (body, checksum) = origin.desc.split_once('#').unwrap();
        assert_eq!(
            body,
            "wpkh([73c5da0a/84'/0'/0'/0/0]\
             0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c)"
        );
        assert_eq!(checksum.len(), 8);
    }

    /// The recipients' sum is bounded by the supply cap, including the exact-cap boundary
    /// and a sum that would wrap `u64` - the case BDK's panicking `Amount` add would hit.
    #[test]
    fn recipients_total_is_bounded_by_the_supply_cap() {
        let network = bdk_wallet::bitcoin::Network::Bitcoin;
        let a = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string();
        let max = crate::amount::MAX_MONEY;
        assert_eq!(
            parse_recipients(&[(a.clone(), max - 1), (a.clone(), 1)], network)
                .unwrap()
                .len(),
            2
        );
        for recipients in [
            vec![(a.clone(), max), (a.clone(), 1)],
            vec![(a.clone(), u64::MAX), (a.clone(), u64::MAX)],
        ] {
            let err = parse_recipients(&recipients, network).unwrap_err();
            assert_eq!(err.code, crate::error::codes::RPC_TYPE_ERROR);
        }
        // A testnet address on a mainnet wallet is -5, as Core answers.
        let err = parse_recipients(
            &[("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(), 1)],
            network,
        )
        .unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_ADDRESS_OR_KEY);
    }

    /// The absolute-fee cap is inclusive (a fee exactly at the cap passes, as in Core) and
    /// answers Core's `-maxtxfee` message and code.
    #[test]
    fn the_absolute_fee_cap_refuses_only_above_the_cap() {
        assert!(check_max_tx_fee(10_000_000, 10_000_000).is_ok());
        let err = check_max_tx_fee(10_000_001, 10_000_000).unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_WALLET_INSUFFICIENT_FUNDS);
        assert!(err.message.contains("-maxtxfee"), "{}", err.message);
        assert!(err.message.contains("0.10000001"), "{}", err.message);
    }

    /// `sendrawtransaction`'s fee check: `maxfeerate` bounds a computable fee, rounded
    /// up as Core's `GetFee` does and inclusive at the limit; `0` disables it; an input-poor
    /// transaction is Core's `-26`; and the operator's `max_tx_fee_sat` binds a transaction
    /// spending wallet outputs even with `maxfeerate = 0`, but not a foreign one.
    #[test]
    fn a_raw_broadcast_is_held_to_maxfeerate_and_the_wallet_cap() {
        const DEFAULT_RATE: u64 = 10_000_000; // 0.10 BTC/kvB
        const CAP: u64 = 10_000_000; // 0.1 BTC
        let pricing = |inputs: &[Option<u64>], output_sat: u64, own: bool| RawTxPricing {
            input_values: inputs.to_vec(),
            output_sat,
            vsize: 110,
            spends_wallet_output: own,
        };

        // A one-input send that pays 1000 sat over 110 vB: far under the default rate.
        assert!(check_raw_tx_fee(
            &pricing(&[Some(101_000)], 100_000, true),
            DEFAULT_RATE,
            CAP,
            false
        )
        .is_ok());

        // The forgotten change output: a 1 BTC input paying 0.01 BTC. 0.99 BTC of fee is
        // ~900k sat/vB, over the default rate - refused on kyoto and bitcoind alike, since
        // the fee is computable either way.
        let no_change = pricing(&[Some(100_000_000)], 1_000_000, true);
        for node_checks in [false, true] {
            let err = check_raw_tx_fee(&no_change, DEFAULT_RATE, CAP, node_checks).unwrap_err();
            assert_eq!(err.code, RPC_VERIFY_ERROR);
            assert!(
                err.message
                    .starts_with("Fee exceeds maximum configured by user"),
                "{}",
                err.message
            );
            assert!(err.message.contains("0.99000000"), "{}", err.message);
        }

        // At the limit passes, one satoshi over refuses. 110 vB at 0.10 BTC/kvB is exactly
        // 1_100_000 sat; a rate whose product is fractional rounds the limit up.
        let at_limit = pricing(&[Some(2_100_000)], 1_000_000, false);
        assert!(check_raw_tx_fee(&at_limit, DEFAULT_RATE, CAP, false).is_ok());
        let over = pricing(&[Some(2_100_001)], 1_000_000, false);
        assert!(check_raw_tx_fee(&over, DEFAULT_RATE, CAP, false).is_err());
        // 1 sat/kvB over 110 vB is 0.11 sat, so the limit is 1 sat: a 1-sat fee passes.
        assert!(check_raw_tx_fee(&pricing(&[Some(1_001)], 1_000, false), 1, CAP, false).is_ok());

        // maxfeerate = 0 disables the rate check: a foreign transaction with a huge fee goes.
        let foreign_no_change = pricing(&[Some(100_000_000)], 1_000_000, false);
        assert!(check_raw_tx_fee(&foreign_no_change, 0, CAP, false).is_ok());
        // ...but not the operator's cap on the wallet's own coins (0.99 BTC > 0.1 BTC).
        let err = check_raw_tx_fee(&no_change, 0, CAP, false).unwrap_err();
        assert_eq!(err.code, RPC_VERIFY_ERROR);
        assert!(err.message.contains("max_tx_fee_sat"), "{}", err.message);
        // The cap is inclusive, like the send path's.
        assert!(
            check_raw_tx_fee(&pricing(&[Some(CAP + 1_000)], 1_000, true), 0, CAP, false).is_ok()
        );

        // Inputs worth less than the outputs: Core's -26, never a negative fee.
        let err = check_raw_tx_fee(
            &pricing(&[Some(1_000)], 2_000, true),
            DEFAULT_RATE,
            CAP,
            false,
        )
        .unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_VERIFY_REJECTED);
        assert!(
            err.message.contains("bad-txns-in-belowout"),
            "{}",
            err.message
        );
    }

    /// An input the wallet holds no funding output for makes the fee uncomputable. Over
    /// kyoto nothing downstream checks it, so the broadcast is refused unless the caller
    /// passed `maxfeerate = 0`; over bitcoind the node applies the same `maxfeerate`.
    #[test]
    fn a_raw_broadcast_with_unknown_inputs_is_refused_only_where_nothing_else_checks() {
        let pricing = RawTxPricing {
            input_values: vec![Some(50_000), None],
            output_sat: 40_000,
            vsize: 180,
            spends_wallet_output: true,
        };
        let err = check_raw_tx_fee(&pricing, 10_000_000, 10_000_000, false).unwrap_err();
        assert_eq!(err.code, RPC_VERIFY_ERROR);
        assert!(
            err.message.contains("1 of the transaction's 2 inputs"),
            "{}",
            err.message
        );
        assert!(err.message.contains("maxfeerate = 0"), "{}", err.message);
        assert!(check_raw_tx_fee(&pricing, 0, 10_000_000, false).is_ok());
        assert!(check_raw_tx_fee(&pricing, 10_000_000, 10_000_000, true).is_ok());
    }

    /// The catch-up's arithmetic (`getwalletinfo.scanning.progress`): the band scanned over
    /// the band to scan, nothing without a tip, everything for a tip at the start, and the
    /// status helpers that read it - at `Ready` the wallet's own height is the tip and the
    /// progress is whole, whatever the catch-up says.
    #[test]
    fn scan_progress_measures_the_catch_up_from_its_start_to_the_tip() {
        let scan = |height: u32, tip: Option<u32>| ScanProgress {
            from: 1_000,
            height,
            tip,
            started: 1,
        };
        assert_eq!(scan(1_000, None).fraction(), 0.0, "no tip, no denominator");
        assert_eq!(scan(1_000, Some(1_000)).fraction(), 1.0, "nothing to scan");
        assert_eq!(
            scan(1_000, Some(900)).fraction(),
            1.0,
            "a tip below the start"
        );
        assert_eq!(scan(1_000, Some(1_100)).fraction(), 0.0);
        assert_eq!(scan(1_050, Some(1_100)).fraction(), 0.5);
        assert_eq!(scan(1_100, Some(1_100)).fraction(), 1.0);
        assert_eq!(
            scan(1_200, Some(1_100)).fraction(),
            1.0,
            "clamped above the tip"
        );
        assert_eq!(
            scan(900, Some(1_100)).fraction(),
            0.0,
            "clamped below the start"
        );

        let status = |conn_state: BtcConnState, scan: Option<ScanProgress>| BtcSyncStatus {
            conn_state,
            synced_height: 1_000,
            synced_hash: String::new(),
            birthday_anchor: None,
            birthday_block_time: None,
            scan,
            mempool_feed: None,
            send_gate: send_gate_status_of(Ok(()), None, None, false),
        };
        let syncing = status(BtcConnState::Syncing, Some(scan(1_050, Some(1_100))));
        assert_eq!(syncing.chain_tip(), Some(1_100));
        assert_eq!(syncing.scan_progress(), 0.5);
        let blind = status(BtcConnState::Syncing, Some(scan(1_000, None)));
        assert_eq!(blind.chain_tip(), None);
        assert_eq!(blind.scan_progress(), 0.0);
        let down = status(BtcConnState::Down, None);
        assert_eq!(down.chain_tip(), None);
        assert_eq!(down.scan_progress(), 0.0);
        let ready = status(BtcConnState::Ready, Some(scan(1_050, Some(1_100))));
        assert_eq!(
            ready.chain_tip(),
            Some(1_000),
            "at tip, the wallet's height is the tip"
        );
        assert_eq!(ready.scan_progress(), 1.0);
    }

    /// The kyoto send gate, every case: with a snapshot-taking feed a send waits only
    /// for the feed's view; without one, a database that may be missing an earlier
    /// instance's unconfirmed sends refuses outright, naming both ways out; and the opt-out
    /// lifts both. A database with known history never waits without a feed.
    #[test]
    fn send_gate_status_composes_the_verdict_the_history_and_the_bloom_hint() {
        use crate::btc::store::SeedHistory;
        let feed = |snapshots: bool, bloom: Option<bool>| MempoolFeedStatus {
            source: "p2p",
            endpoint: "p2p://127.0.0.1:1".into(),
            connected: true,
            last_delta: None,
            deltas: 0,
            matched: 0,
            dropped: 0,
            snapshot_applied: snapshots.then_some(false),
            peer_bloom: bloom,
            snapshot_progress: None,
        };
        let refusal = || {
            Err(RpcError::new(
                codes::RPC_WALLET_ERROR,
                "mempool view not yet established",
            ))
        };
        // Open: no reason, and the history string is the record's.
        let open = send_gate_status_of(Ok(()), None, Some(SeedHistory::Fresh), false);
        assert!(open.open && open.reason.is_none());
        assert_eq!(open.history, "fresh");
        assert_eq!(
            send_gate_status_of(Ok(()), None, None, true).history,
            "unrecorded",
            "a database from before the record says so"
        );
        // Closed: the refusal's own text, untouched when the peer advertises bloom or the
        // feed takes no snapshots.
        let closed = send_gate_status_of(
            refusal(),
            Some(&feed(true, Some(true))),
            Some(SeedHistory::Unverified),
            false,
        );
        assert!(!closed.open);
        assert_eq!(
            closed.reason.as_deref(),
            Some("mempool view not yet established")
        );
        assert_eq!(closed.history, "unverified");
        let no_snapshots =
            send_gate_status_of(refusal(), Some(&feed(false, Some(false))), None, false);
        assert_eq!(
            no_snapshots.reason.as_deref(),
            Some("mempool view not yet established")
        );
        // A snapshot feed on a peer without NODE_BLOOM: the likely cause is appended.
        let no_bloom = send_gate_status_of(refusal(), Some(&feed(true, Some(false))), None, true);
        let reason = no_bloom.reason.clone().unwrap();
        assert!(reason.starts_with("mempool view not yet established. The mempool feed's peer does not advertise NODE_BLOOM"), "{reason}");
        assert!(reason.contains("-peerbloomfilters=1"), "{reason}");
        assert!(no_bloom.allow_sends_without_mempool_view);
        // The JSON shape both getwalletinfo and /status serve.
        let json = no_bloom.to_json();
        assert_eq!(json["open"], false);
        assert_eq!(json["history"], "unrecorded");
        assert_eq!(json["allow_sends_without_mempool_view"], true);
        assert!(json["reason"].as_str().unwrap().contains("NODE_BLOOM"));
    }

    #[test]
    fn kyoto_send_gate_refuses_an_unknown_history_without_a_view() {
        // (snapshot_feed, feed_ready, history_unknown, allow) -> refused?
        let cases = [
            // No snapshot feed: the history decides.
            ((false, false, false, false), false),
            ((false, false, true, false), true),
            ((false, false, true, true), false),
            // A snapshot feed: wait for its view, whatever the history.
            ((true, false, false, false), true),
            ((true, false, true, false), true),
            ((true, true, false, false), false),
            ((true, true, true, false), false),
            // The opt-out lifts the wait too.
            ((true, false, true, true), false),
        ];
        for ((snapshot_feed, ready, unknown, allow), refused) in cases {
            let verdict = kyoto_send_gate(snapshot_feed, ready, unknown, allow);
            assert_eq!(
                verdict.is_err(),
                refused,
                "snapshot_feed={snapshot_feed} ready={ready} unknown={unknown} allow={allow}"
            );
            if let Err(e) = verdict {
                assert_eq!(e.code, codes::RPC_WALLET_ERROR);
            }
        }
        let warning = sends_without_mempool_view_warning(true);
        assert!(warning.contains("DOUBLE SPEND"), "{warning}");
        assert!(warning.contains("p2p_snapshot = true"), "{warning}");
        assert!(!warning.contains("bitcoind"), "{warning}");
        let inert = sends_without_mempool_view_warning(false);
        assert!(inert.contains("DOUBLE SPEND"), "{inert}");
        assert!(inert.contains("no effect here"), "{inert}");
        // Bitcoind: only a database whose history is unknown waits, for the node's mempool.
        assert!(bitcoind_send_gate(false).is_ok());
        let wait = bitcoind_send_gate(true).unwrap_err();
        assert_eq!(wait.code, codes::RPC_WALLET_ERROR);
        assert!(
            wait.message.contains("mempool view not yet established"),
            "{}",
            wait.message
        );
        let err = kyoto_send_gate(false, false, true, false).unwrap_err();
        assert!(err.message.contains("double-spend"), "{}", err.message);
        assert!(
            err.message.contains("p2p_snapshot = true"),
            "{}",
            err.message
        );
        assert!(
            err.message.contains("allow_sends_without_mempool_view"),
            "{}",
            err.message
        );
    }

    /// How a database's start maps onto the send gate. The record decides whenever
    /// there is one, synced or not; a database from before the record keeps the old rule,
    /// so an upgrade never gates a wallet that has synced, and still gates one that never
    /// did.
    #[test]
    fn the_recorded_history_decides_whether_a_start_is_gated() {
        use crate::btc::store::SeedHistory::{Fresh, Unverified, Verified};
        for never_synced in [false, true] {
            assert!(history_unknown_at_start(Some(Unverified), never_synced));
            assert!(!history_unknown_at_start(Some(Fresh), never_synced));
            assert!(!history_unknown_at_start(Some(Verified), never_synced));
        }
        assert!(
            !history_unknown_at_start(None, false),
            "an upgraded, synced wallet"
        );
        assert!(
            history_unknown_at_start(None, true),
            "an upgraded, never-synced wallet"
        );
    }

    /// Core's default bump rate: the original's rate rounded up, plus 1 sat/kvB, plus the
    /// 5 sat/vB wallet increment - an estimate only ever raises it. And BIP 125 rule 4's
    /// floor is the old fee plus 1 sat/vB of the replacement's size, refused as Core's `-8`
    /// naming all four numbers.
    #[test]
    fn bump_fee_arithmetic_follows_core() {
        // 141 sat over 141 vB is exactly 1 sat/vB: 1000 + 1 + 5000 sat/kvB.
        assert_eq!(default_bump_rate_sat_per_kvb(141, 141, None), 6_001);
        // A fractional rate rounds up before the increments: 150/141 vB = 1063.8 -> 1064.
        assert_eq!(default_bump_rate_sat_per_kvb(150, 141, None), 6_065);
        // A higher estimate wins; a lower one does not undercut the increment.
        assert_eq!(
            default_bump_rate_sat_per_kvb(141, 141, Some(20_000)),
            20_000
        );
        assert_eq!(default_bump_rate_sat_per_kvb(141, 141, Some(2_000)), 6_001);
        assert_eq!(bump_total_fee_floor(141, 110), 251);
        let err = insufficient_bump_fee(200, 251, 141);
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_PARAMETER);
        assert_eq!(
            err.message,
            "Insufficient total fee 0.00000200, must be at least 0.00000251 \
             (oldFee 0.00000141 + incrementalFee 0.00000110)"
        );
    }

    /// What `do_bump_fee` relies on in BDK: `build_fee_bump` keeps the recipient, spends the
    /// original's input and pays at least the requested rate; the replacement, committed one
    /// second after the original's sighting (`commit_before_relay`'s `not_before`), is the
    /// canonical one - the original leaves `transactions()` and the balance counts the
    /// replacement's change - while a replacement stamped at the *same* second would be
    /// decided by txid order, which is why the floor exists.
    #[test]
    fn a_fee_bump_replaces_the_original_in_the_canonical_view() {
        use bdk_wallet::bitcoin::block::{Header, Version};
        use bdk_wallet::bitcoin::hashes::Hash as _;
        use bdk_wallet::bitcoin::{
            absolute, Block, CompactTarget, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode,
            TxOut, Txid, Witness,
        };
        use std::str::FromStr as _;
        let keys = AccountKeys::from_seed(&bip84_seed(), BitcoinNetwork::Regtest).unwrap();
        let mut wallet = Wallet::create(
            keys.descriptor(KeychainKind::External),
            keys.descriptor(KeychainKind::Internal),
        )
        .network(keys.network)
        .create_wallet_no_persist()
        .unwrap();
        let addr = wallet.reveal_next_address(KeychainKind::External).address;
        let funding = Transaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_str(&"33".repeat(32)).unwrap(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000_000),
                script_pubkey: addr.script_pubkey(),
            }],
        };
        let block = Block {
            header: Header {
                version: Version::TWO,
                prev_blockhash: wallet.latest_checkpoint().hash(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 1,
            },
            txdata: vec![funding],
        };
        wallet.apply_block(&block, 1).unwrap();
        let signer = keys::signing_wallet(&bip84_seed(), BitcoinNetwork::Regtest).unwrap();
        let recipient = ScriptBuf::new_p2wpkh(&bdk_wallet::bitcoin::WPubkeyHash::all_zeros());
        let sign = |mut psbt: Psbt| {
            assert!(signer.sign(&mut psbt, SignOptions::default()).unwrap());
            Arc::new(psbt.extract_tx().unwrap())
        };

        let mut builder = wallet.build_tx();
        builder.add_recipient(recipient.clone(), Amount::from_sat(100_000));
        builder.fee_rate(FeeRate::from_sat_per_vb_u32(1));
        let original = sign(builder.finish().unwrap());
        let orig_txid = original.compute_txid();
        wallet.apply_unconfirmed_txs([(Arc::clone(&original), 1_800_000_000)]);
        let orig_fee = wallet.calculate_fee(&original).unwrap().to_sat();

        // Below BIP 125's rate rule BDK refuses, which `build_bump` maps to Core's -8.
        let mut builder = wallet.build_fee_bump(orig_txid).unwrap();
        builder.fee_rate(FeeRate::from_sat_per_vb_u32(1));
        assert!(matches!(
            builder.finish(),
            Err(bdk_wallet::error::CreateTxError::FeeRateTooLow { .. })
        ));

        let rate = default_bump_rate_sat_per_kvb(orig_fee, original.vsize() as u64, None);
        let mut builder = wallet.build_fee_bump(orig_txid).unwrap();
        builder.fee_rate(FeeRate::from_sat_per_kwu(rate.div_ceil(4)));
        let replacement = sign(builder.finish().unwrap());
        let new_txid = replacement.compute_txid();
        assert_eq!(
            replacement.input[0].previous_output,
            original.input[0].previous_output
        );
        assert!(replacement
            .output
            .iter()
            .any(|o| o.script_pubkey == recipient && o.value == Amount::from_sat(100_000)));
        let fee = wallet.calculate_fee(&replacement).unwrap().to_sat();
        assert!(fee >= bump_total_fee_floor(orig_fee, replacement.vsize() as u64));
        // BDK prices by weight (a rounded-up vsize reads fractionally under the rate).
        assert!(fee * 4_000 >= rate * replacement.weight().to_wu());

        // A sighting of the replacement in its original's second - a foreign bump the P2P
        // feed relays that fast, with no first-seen time - is stamped one past the original,
        // so the tie BDK breaks by txid cannot hide it; a later one keeps its own time, and
        // a re-sighting of the original is not its own conflict (seen_after_conflicts).
        assert_eq!(
            seen_after_conflicts(&wallet, &replacement, 1_800_000_000),
            1_800_000_001
        );
        assert_eq!(
            seen_after_conflicts(&wallet, &replacement, 1_800_000_005),
            1_800_000_005
        );
        assert_eq!(
            seen_after_conflicts(&wallet, &original, 1_800_000_000),
            1_800_000_000
        );
        wallet.apply_unconfirmed_txs([(Arc::clone(&replacement), 1_800_000_001)]);
        let canonical: Vec<Txid> = wallet.transactions().map(|t| t.tx_node.txid).collect();
        assert!(canonical.contains(&new_txid), "{canonical:?}");
        assert!(!canonical.contains(&orig_txid), "{canonical:?}");
        // A late mempool sighting of the original is dropped rather than applied: at a
        // later `last_seen` it would win back (drop_superseded_sightings).
        assert!(replaced_by_own_send(&wallet, &original));
        assert!(!replaced_by_own_send(&wallet, &replacement));
        let mut probe = wallet.tx_graph().clone();
        let _ = probe.insert_seen_at(orig_txid, 1_800_000_002);
        assert!(
            probe
                .list_canonical_txs(
                    wallet.local_chain(),
                    wallet.local_chain().tip().block_id(),
                    Default::default()
                )
                .any(|t| t.tx_node.txid == orig_txid),
            "the hazard the drop exists for"
        );
        assert_eq!(
            wallet.balance().trusted_pending,
            Amount::from_sat(1_000_000 - 100_000 - fee)
        );
        // The original stays in the graph, non-canonical: a retired replacement brings it
        // back.
        assert!(wallet.tx_graph().get_tx(orig_txid).is_some());
        wallet.apply_evicted_txs([(new_txid, 1_800_000_002)]);
        assert!(wallet.get_tx(orig_txid).is_some());
        assert!(wallet.get_tx(new_txid).is_none());
    }

    /// Ancestor-aware funding over a real wallet: a send that can only spend the change of
    /// a 1 sat/vB send pays for that parent, so the pair confirms at the child's rate; a
    /// foreign unconfirmed payment is not a candidate at all.
    #[test]
    fn a_send_from_unconfirmed_change_pays_for_its_parent() {
        use crate::btc::ancestors::AncestorAware;
        use bdk_wallet::bitcoin::block::{Header, Version};
        use bdk_wallet::bitcoin::hashes::Hash as _;
        use bdk_wallet::bitcoin::{
            absolute, Block, CompactTarget, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode,
            TxOut, Txid, Witness,
        };
        use std::str::FromStr as _;
        let keys = AccountKeys::from_seed(&bip84_seed(), BitcoinNetwork::Regtest).unwrap();
        let mut wallet = Wallet::create(
            keys.descriptor(KeychainKind::External),
            keys.descriptor(KeychainKind::Internal),
        )
        .network(keys.network)
        .create_wallet_no_persist()
        .unwrap();
        let addr = wallet.reveal_next_address(KeychainKind::External).address;
        let pay = |prev: &str, value: u64| Transaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_str(&prev.repeat(32)).unwrap(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey: addr.script_pubkey(),
            }],
        };
        let block = Block {
            header: Header {
                version: Version::TWO,
                prev_blockhash: wallet.latest_checkpoint().hash(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 1,
            },
            txdata: vec![pay("33", 1_000_000)],
        };
        wallet.apply_block(&block, 1).unwrap();
        let signer = keys::signing_wallet(&bip84_seed(), BitcoinNetwork::Regtest).unwrap();
        let recipient = ScriptBuf::new_p2wpkh(&bdk_wallet::bitcoin::WPubkeyHash::all_zeros());
        let sign = |mut psbt: Psbt| {
            assert!(signer.sign(&mut psbt, SignOptions::default()).unwrap());
            Arc::new(psbt.extract_tx().unwrap())
        };
        let funded = |wallet: &Wallet| -> HashSet<Txid> {
            wallet
                .transactions()
                .filter(|wtx| wallet.sent_and_received(&wtx.tx_node.tx).0 > Amount::ZERO)
                .map(|wtx| wtx.tx_node.txid)
                .collect()
        };

        // The parent: 1 sat/vB, leaving its change as the wallet's only coin.
        let mut builder = wallet.build_tx();
        builder.add_recipient(recipient.clone(), Amount::from_sat(100_000));
        builder.fee_rate(FeeRate::from_sat_per_vb_u32(1));
        let parent = sign(builder.finish().unwrap());
        wallet.apply_unconfirmed_txs([(Arc::clone(&parent), 1_800_000_000)]);
        let parent_fee = wallet.calculate_fee(&parent).unwrap().to_sat();
        // And a foreign sender's unconfirmed payment, which the wallet cannot price.
        let foreign = Arc::new(pay("44", 5_000_000));
        wallet.apply_unconfirmed_txs([(Arc::clone(&foreign), 1_800_000_000)]);

        let ancestry = Arc::new(wallet_ancestry(&wallet, &funded(&wallet)));
        assert!(ancestry.is_spendable(&parent.compute_txid()));
        assert!(!ancestry.is_spendable(&foreign.compute_txid()));

        // The child at 10 sat/vB, the foreign coin withheld as `do_send` withholds it.
        let rate = FeeRate::from_sat_per_vb_u32(10);
        let selection = AncestorAware::new(Arc::clone(&ancestry), rate);
        let paid = selection.paid();
        let mut builder = wallet.build_tx().coin_selection(selection);
        builder.unspendable(vec![OutPoint::new(foreign.compute_txid(), 0)]);
        builder.add_recipient(recipient.clone(), Amount::from_sat(100_000));
        builder.fee_rate(rate);
        let child = sign(builder.finish().unwrap());
        assert!(child
            .input
            .iter()
            .all(|i| i.previous_output.txid == parent.compute_txid()));
        let child_fee = wallet.calculate_fee(&child).unwrap().to_sat();
        let paid = paid.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(paid, 10 * parent.vsize() as u64 - parent_fee);
        // The package clears the child's rate - by weight, as BDK prices (a rounded-up
        // vsize reads fractionally under the rate).
        let package_wu = parent.weight().to_wu() + child.weight().to_wu();
        assert!(
            (parent_fee + child_fee) * 4 >= 10 * package_wu,
            "package {} sat over {package_wu} WU",
            parent_fee + child_fee
        );
        // And the child alone pays its own rate plus exactly the parent's shortfall.
        assert!(child_fee >= paid + 10 * child.vsize() as u64 - 10);
    }

    /// `replaceable = false` rides on BDK's `set_exact_sequence`: the default build signals
    /// BIP 125 on every input, the exact sequence `do_send` passes signals it on none (and
    /// keeps the locktime enforced, so anti-fee-sniping still applies). Pins the BDK
    /// behavior the RPC flag depends on.
    #[test]
    fn a_non_replaceable_send_signals_no_rbf() {
        use bdk_wallet::bitcoin::{absolute, ScriptBuf, Sequence, TxIn, TxOut, Witness};
        let keys = AccountKeys::from_seed(&bip84_seed(), BitcoinNetwork::Regtest).unwrap();
        let mut wallet = Wallet::create(
            keys.descriptor(KeychainKind::External),
            keys.descriptor(KeychainKind::Internal),
        )
        .network(keys.network)
        .create_wallet_no_persist()
        .unwrap();
        let own = wallet.reveal_next_address(KeychainKind::External).address;
        let receive = Transaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_str(&"22".repeat(32)).unwrap(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: own.script_pubkey(),
            }],
        };
        wallet.apply_unconfirmed_txs([(receive, 1_700_000_000)]);
        let build = |wallet: &mut Wallet, sequence: Option<Sequence>| {
            let mut builder = wallet.build_tx();
            builder.add_recipient(own.script_pubkey(), Amount::from_sat(10_000));
            builder.fee_rate(FeeRate::from_sat_per_vb_u32(1));
            if let Some(sequence) = sequence {
                builder.set_exact_sequence(sequence);
            }
            builder.finish().unwrap().unsigned_tx
        };
        let default = build(&mut wallet, None);
        assert!(default.is_explicitly_rbf());
        let non_rbf = build(&mut wallet, Some(Sequence::ENABLE_LOCKTIME_NO_RBF));
        assert!(!non_rbf.is_explicitly_rbf());
        assert!(non_rbf
            .input
            .iter()
            .all(|i| i.sequence.enables_absolute_lock_time()));
    }

    /// A missing database with no seed is an error naming init, not a silently empty wallet.
    #[tokio::test(flavor = "multi_thread")]
    async fn missing_database_without_seed_fails_the_spawn() {
        let dir = tempfile::tempdir().unwrap();
        let err = spawn(offline_config(dir.path(), None)).unwrap_err();
        assert!(err.to_string().contains("rose init"), "{err:#}");
    }

    /// Sends and broadcasts against a wallet with no upstream fail actionably (`-4`), and a
    /// seedless (locked/watch-only) wallet's send names the custody problem - both without
    /// touching the network.
    #[tokio::test(flavor = "multi_thread")]
    async fn offline_send_and_broadcast_fail_actionably() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _task) = spawn(offline_config(dir.path(), Some(bip84_seed()))).unwrap();
        let err = handle
            .send(
                vec![(
                    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
                    10_000,
                )],
                BtcSendOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_WALLET_ERROR);
        // Dialect-neutral since the engine grew a second backend: the wallet may be offline
        // from a bitcoind or from a kyoto light client, and the message names neither.
        assert!(err.message.contains("upstream"), "{}", err.message);
        let err = handle.broadcast("00".repeat(20), 0).await.unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_WALLET_ERROR);

        // Recipients are validated before the upstream is needed, so a bad one answers the
        // same offline as online: -5 for an address, -3 for a zero amount or a total past
        // the supply cap. The last used to panic inside BDK's `Amount` sum and kill the
        // actor, so the follow-up call proves it is still serving.
        let good = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string();
        let err = handle
            .send(
                vec![("bc1qnotanaddress".to_string(), 10_000)],
                BtcSendOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_INVALID_ADDRESS_OR_KEY);
        let err = handle
            .send(vec![(good.clone(), 0)], BtcSendOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_TYPE_ERROR);
        let max = crate::amount::MAX_MONEY;
        let err = handle
            .send(
                vec![(good.clone(), max), (good.clone(), max)],
                BtcSendOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, crate::error::codes::RPC_TYPE_ERROR);
        assert!(err.message.contains("total"), "{}", err.message);
        let err = handle
            .send(vec![(good, 10_000)], BtcSendOptions::default())
            .await
            .unwrap_err();
        assert!(err.message.contains("upstream"), "{}", err.message);

        // The graceful-shutdown path: flip the signal and the task ends.
        let dir2 = tempfile::tempdir().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let mut config = offline_config(dir2.path(), Some(bip84_seed()));
        config.shutdown = shutdown_rx;
        let (_handle, task) = spawn(config).unwrap();
        shutdown_tx.send_replace(true);
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("actor exits on shutdown")
            .unwrap();
    }

    /// The commit-then-relay order withdraws a record with an eviction stamped at the
    /// **same second** as the sighting - a persist failure before the relay, a node
    /// rejection right after it - and that only works because BDK keeps an unconfirmed
    /// transaction canonical strictly while `last_evicted < last_seen`: a tie excludes it.
    /// If this starts failing, BDK changed the rule and `commit_before_relay` /
    /// `relay_committed` must stamp the eviction one second past `seen_at` instead.
    #[test]
    fn an_eviction_at_the_sighting_timestamp_withdraws_the_record() {
        use bdk_wallet::bitcoin::{absolute, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
        let keys = AccountKeys::from_seed(&bip84_seed(), BitcoinNetwork::Regtest).unwrap();
        let mut wallet = Wallet::create(
            keys.descriptor(KeychainKind::External),
            keys.descriptor(KeychainKind::Internal),
        )
        .network(keys.network)
        .create_wallet_no_persist()
        .unwrap();
        let own = wallet.reveal_next_address(KeychainKind::External).address;
        let receive = Transaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_str(&"11".repeat(32)).unwrap(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: own.script_pubkey(),
            }],
        };
        let txid = receive.compute_txid();
        let seen_at = 1_700_000_100;
        wallet.apply_unconfirmed_txs([(receive, seen_at)]);
        assert_eq!(
            wallet.transactions().count(),
            1,
            "the sighting is canonical"
        );
        assert_eq!(wallet.balance().untrusted_pending.to_sat(), 5_000);

        wallet.apply_evicted_txs([(txid, seen_at)]);
        assert_eq!(
            wallet.transactions().count(),
            0,
            "an eviction at the sighting's own timestamp withdraws it"
        );
        assert_eq!(wallet.balance().total().to_sat(), 0);
        assert!(
            wallet.list_unspent().next().is_none(),
            "the withdrawn output is no longer spendable"
        );

        // And the other direction, which a resubmission of an abandoned transaction rides:
        // a sighting at the eviction's own second changes nothing, one second past it
        // re-canonicalizes - so `commit_before_relay` stamps at least `last_evicted + 1`.
        let (tx, _) = wallet
            .tx_graph()
            .full_txs()
            .next()
            .map(|n| (n.tx.clone(), n.txid))
            .unwrap();
        wallet.apply_unconfirmed_txs([(tx.clone(), seen_at)]);
        assert_eq!(wallet.transactions().count(), 0, "a tie stays evicted");
        wallet.apply_unconfirmed_txs([(tx, seen_at + 1)]);
        assert_eq!(
            wallet.transactions().count(),
            1,
            "a sighting past the eviction re-canonicalizes"
        );
        assert_eq!(wallet.balance().untrusted_pending.to_sat(), 5_000);
    }

    /// A coinbase reward reports Core's `orphan`/`immature`/`generate` by depth, on every
    /// own output, instead of a `receive` the balance does not count; a foreign output of
    /// a coinbase (another miner's) appears nowhere.
    #[test]
    fn coinbase_outputs_carry_cores_reward_categories() {
        for keychain in [KeychainKind::External, KeychainKind::Internal] {
            assert_eq!(categories(false, Some(keychain), Some(0)), &["orphan"]);
            assert_eq!(categories(false, Some(keychain), Some(1)), &["immature"]);
            assert_eq!(
                categories(false, Some(keychain), Some(u64::from(COINBASE_MATURITY))),
                &["immature"]
            );
            assert_eq!(
                categories(
                    false,
                    Some(keychain),
                    Some(u64::from(COINBASE_MATURITY) + 1)
                ),
                &["generate"]
            );
        }
        assert!(categories(false, None, Some(5)).is_empty());
        // The ordinary shapes are unchanged.
        assert_eq!(categories(true, None, None), &["send"]);
        assert_eq!(
            categories(true, Some(KeychainKind::External), None),
            &["send", "receive"]
        );
        assert!(categories(true, Some(KeychainKind::Internal), None).is_empty());
        assert_eq!(
            categories(false, Some(KeychainKind::External), None),
            &["receive"]
        );
    }

    #[test]
    fn classify_rejection_reads_core_verdicts() {
        use Parents::*;
        use RebroadcastVerdict::*;
        assert_eq!(
            classify_rejection(-27, "Transaction already in block chain", Confirmed),
            AlreadyInChain
        );
        // Missing inputs over confirmed wallet parents: a conflict confirmed.
        assert_eq!(
            classify_rejection(-25, "Missing inputs", Confirmed),
            ConfirmedConflict
        );
        assert_eq!(
            classify_rejection(-25, "bad-txns-inputs-missingorspent", Confirmed),
            ConfirmedConflict
        );
        // The same text while waiting on an own unconfirmed parent is a dependency.
        assert_eq!(classify_rejection(-25, "Missing inputs", WaitsOnOwn), Retry);
        // And over a foreign parent (every received payment) it proves nothing: Core says
        // it for an unconfirmed parent it no longer holds too, so tombstoning here retired
        // valid 0-conf receives after a node restart without mempool persistence.
        assert_eq!(classify_rejection(-25, "Missing inputs", Foreign), Retry);
        // The reorg shape and the policy family both retry.
        assert_eq!(classify_rejection(-26, "non-final", Confirmed), Retry);
        assert_eq!(
            classify_rejection(-26, "min relay fee not met", Confirmed),
            Retry
        );
        assert_eq!(
            classify_rejection(-26, "txn-mempool-conflict", Confirmed),
            Retry
        );
        // An unfamiliar -25 is not read as a conflict.
        assert_eq!(
            classify_rejection(-25, "mandatory-script-verify-flag-failed", Confirmed),
            Retry
        );
    }

    #[test]
    fn order_parents_first_puts_a_spent_from_transaction_ahead_of_its_spender() {
        use bdk_wallet::bitcoin::{
            absolute, transaction, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness,
        };
        fn tx(inputs: &[OutPoint]) -> Arc<Transaction> {
            Arc::new(Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: inputs
                    .iter()
                    .map(|&previous_output| TxIn {
                        previous_output,
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                        witness: Witness::new(),
                    })
                    .collect(),
                output: vec![TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: ScriptBuf::new(),
                }],
            })
        }
        fn candidate(tx: Arc<Transaction>) -> RebroadcastCandidate {
            RebroadcastCandidate {
                txid: tx.compute_txid(),
                tx,
                parents: Parents::Confirmed,
            }
        }
        let external = OutPoint::new(Txid::from_str(&"11".repeat(32)).unwrap(), 0);
        let parent = tx(&[external]);
        let child = tx(&[OutPoint::new(parent.compute_txid(), 0)]);
        let grandchild = tx(&[OutPoint::new(child.compute_txid(), 0)]);
        let unrelated = tx(&[OutPoint::new(Txid::from_str(&"22".repeat(32)).unwrap(), 1)]);
        // Fed children-first, they come out parents-first; the unrelated one keeps its
        // relative position among the ready set.
        let ordered = order_parents_first(vec![
            candidate(grandchild.clone()),
            candidate(child.clone()),
            candidate(unrelated.clone()),
            candidate(parent.clone()),
        ]);
        let ids: Vec<Txid> = ordered.iter().map(|c| c.txid).collect();
        assert_eq!(
            ids,
            vec![
                unrelated.compute_txid(),
                parent.compute_txid(),
                child.compute_txid(),
                grandchild.compute_txid(),
            ]
        );
        assert!(order_parents_first(Vec::new()).is_empty());
    }

    /// The rebroadcast set (the issue a payment's sender can exploit: a received payment
    /// re-announced by the wallet links the address it paid to the wallet's upstream).
    /// By default: what the wallet funded, and every unconfirmed ancestor of that, through
    /// a chain of any length; never a received payment the wallet has not spent from. With
    /// `rebroadcast_received`: everything unconfirmed.
    #[test]
    fn rebroadcast_set_leaves_received_payments_to_their_sender() {
        use bdk_wallet::bitcoin::{
            absolute, transaction, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness,
        };
        fn tx(inputs: &[OutPoint]) -> Arc<Transaction> {
            Arc::new(Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: inputs
                    .iter()
                    .map(|&previous_output| TxIn {
                        previous_output,
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                        witness: Witness::new(),
                    })
                    .collect(),
                output: vec![TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: ScriptBuf::new(),
                }],
            })
        }
        let foreign =
            |byte: &str, vout| OutPoint::new(Txid::from_str(&byte.repeat(32)).unwrap(), vout);
        // A received payment nothing of ours spends: the attacker's planted dust.
        let dust = tx(&[foreign("11", 0)]);
        // An own send from a confirmed output, and its child spending the change.
        let send = tx(&[foreign("22", 0)]);
        let child = tx(&[OutPoint::new(send.compute_txid(), 0)]);
        // A received payment an own send spends (a caller-built spend of an unconfirmed
        // receive), itself spending another unconfirmed received payment: both are
        // needed for the spend to relay, and the spend already ties the wallet to them.
        let grandparent = tx(&[foreign("33", 0)]);
        let received_parent = tx(&[OutPoint::new(grandparent.compute_txid(), 0)]);
        let spends_receive = tx(&[
            OutPoint::new(received_parent.compute_txid(), 0),
            foreign("44", 1),
        ]);
        let unconfirmed: HashMap<Txid, Arc<Transaction>> = [
            &dust,
            &send,
            &child,
            &grandparent,
            &received_parent,
            &spends_receive,
        ]
        .into_iter()
        .map(|t| (t.compute_txid(), t.clone()))
        .collect();
        // The funded set may hold confirmed transactions too; they are not candidates.
        let confirmed_send = tx(&[foreign("55", 0)]).compute_txid();
        let funded: HashSet<Txid> = [
            send.compute_txid(),
            child.compute_txid(),
            spends_receive.compute_txid(),
            confirmed_send,
        ]
        .into_iter()
        .collect();

        let own = rebroadcast_set(&unconfirmed, &funded, false);
        let expected: HashSet<Txid> = [
            &send,
            &child,
            &spends_receive,
            &received_parent,
            &grandparent,
        ]
        .into_iter()
        .map(|t| t.compute_txid())
        .collect();
        assert_eq!(own, expected);
        assert!(
            !own.contains(&dust.compute_txid()),
            "the received dust is left out"
        );

        let all = rebroadcast_set(&unconfirmed, &funded, true);
        assert_eq!(all, unconfirmed.keys().copied().collect::<HashSet<_>>());

        // Nothing funded: a receive-only wallet (a watch-only deposit wallet) rebroadcasts
        // nothing by default.
        assert!(rebroadcast_set(&unconfirmed, &HashSet::new(), false).is_empty());
    }

    /// Pins a BDK behaviour: a transaction whose anchor reorged out of
    /// the best chain stays canonical as "unconfirmed" no matter what evictions are applied:
    /// with no `last_seen`, seen-then-evicted after the reorg, or seen-then-evicted
    /// before it. `bdk_chain`'s canonicalization routes such a transaction through its
    /// leftover path, which never consults `last_evicted`. So neither the rebroadcast
    /// pass's `-25` verdict nor a kyoto-side rule can retire a reorged-out receive whose
    /// conflict the wallet has not seen; the fix is the persistence-level retirement the
    /// issue describes. If this test starts failing, BDK changed - re-check the issue.
    #[test]
    fn bdk_keeps_a_reorged_out_transaction_canonical_despite_evictions() {
        use bdk_wallet::bitcoin::block::{Header, Version};
        use bdk_wallet::bitcoin::hashes::Hash as _;
        use bdk_wallet::bitcoin::{
            absolute, Block, CompactTarget, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode,
            TxOut, Txid, Witness,
        };
        use std::str::FromStr as _;
        let keys = AccountKeys::from_seed(&bip84_seed(), BitcoinNetwork::Regtest).unwrap();
        let build = || {
            Wallet::create(
                keys.descriptor(KeychainKind::External),
                keys.descriptor(KeychainKind::Internal),
            )
            .network(keys.network)
            .create_wallet_no_persist()
            .unwrap()
        };
        let block =
            |prev: bdk_wallet::bitcoin::BlockHash, nonce: u32, txs: Vec<Transaction>| Block {
                header: Header {
                    version: Version::TWO,
                    prev_blockhash: prev,
                    merkle_root: TxMerkleNode::all_zeros(),
                    time: 1_700_000_000 + nonce,
                    bits: CompactTarget::from_consensus(0x207f_ffff),
                    nonce,
                },
                txdata: txs,
            };
        // A receive confirmed at 3, then a reorg replacing 3 (and adding 4). `before`
        // runs between confirmation and reorg, `after` once the reorg is applied.
        let run = |before: &dyn Fn(&mut Wallet, &Transaction, Txid),
                   after: &dyn Fn(&mut Wallet, &Transaction, Txid)| {
            let mut wallet = build();
            let addr = wallet.reveal_next_address(KeychainKind::External).address;
            let receive = Transaction {
                version: bdk_wallet::bitcoin::transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_str(&"22".repeat(32)).unwrap(), 0),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(50_000_000),
                    script_pubkey: addr.script_pubkey(),
                }],
            };
            let txid = receive.compute_txid();
            let b1 = block(wallet.latest_checkpoint().hash(), 1, vec![]);
            wallet.apply_block(&b1, 1).unwrap();
            let b2 = block(b1.block_hash(), 2, vec![]);
            wallet.apply_block(&b2, 2).unwrap();
            let b3 = block(b2.block_hash(), 3, vec![receive.clone()]);
            wallet.apply_block(&b3, 3).unwrap();
            assert_eq!(wallet.balance().confirmed, Amount::from_sat(50_000_000));
            before(&mut wallet, &receive, txid);
            let b3b = block(b2.block_hash(), 33, vec![]);
            wallet.apply_block(&b3b, 3).unwrap();
            let b4 = block(b3b.block_hash(), 4, vec![]);
            wallet.apply_block(&b4, 4).unwrap();
            after(&mut wallet, &receive, txid);
            let balance = wallet.balance();
            assert_eq!(balance.confirmed, Amount::ZERO);
            let listed = wallet.transactions().any(|t| t.tx_node.txid == txid);
            (balance.untrusted_pending, listed)
        };
        let pending = Amount::from_sat(50_000_000);
        // Evicted with no last_seen at all.
        assert_eq!(
            run(&|_, _, _| {}, &|w, _, id| w
                .apply_evicted_txs([(id, 1_800_000_000)])),
            (pending, true)
        );
        // Seen, then evicted, both after the reorg.
        assert_eq!(
            run(&|_, _, _| {}, &|w, tx, id| {
                w.apply_unconfirmed_txs([(tx.clone(), 1_800_000_001)]);
                w.apply_evicted_txs([(id, 1_800_000_002)]);
            }),
            (pending, true)
        );
        // Seen while still anchored (bitcoind's ordering), evicted after the reorg.
        assert_eq!(
            run(
                &|w, tx, _| w.apply_unconfirmed_txs([(tx.clone(), 1_700_000_100)]),
                &|w, _, id| w.apply_evicted_txs([(id, 1_700_000_200)])
            ),
            (pending, true)
        );
    }

    /// The `listtransactions` window is Core's: entries oldest first, `skip` from the newest
    /// end, then `count`; a boundary inside one transaction's fan-out trims that record to
    /// the entries within the window; and only the window is built. The count is the
    /// transaction total, visible entries or not.
    #[test]
    fn history_window_pages_entries_like_core() {
        use bdk_wallet::bitcoin::block::{Header, Version};
        use bdk_wallet::bitcoin::hashes::Hash as _;
        use bdk_wallet::bitcoin::{
            absolute, Block, CompactTarget, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode,
            TxOut, Txid, Witness,
        };
        use std::str::FromStr as _;
        let keys = AccountKeys::from_seed(&bip84_seed(), BitcoinNetwork::Regtest).unwrap();
        let mut wallet = Wallet::create(
            keys.descriptor(KeychainKind::External),
            keys.descriptor(KeychainKind::Internal),
        )
        .network(keys.network)
        .create_wallet_no_persist()
        .unwrap();
        let block =
            |prev: bdk_wallet::bitcoin::BlockHash, nonce: u32, txs: Vec<Transaction>| Block {
                header: Header {
                    version: Version::TWO,
                    prev_blockhash: prev,
                    merkle_root: TxMerkleNode::all_zeros(),
                    time: 1_700_000_000 + nonce,
                    bits: CompactTarget::from_consensus(0x207f_ffff),
                    nonce,
                },
                txdata: txs,
            };
        let pay = |outputs: Vec<(ScriptBuf, u64)>, salt: u8| Transaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    Txid::from_str(&format!("{salt:02x}").repeat(32)).unwrap(),
                    0,
                ),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: outputs
                .into_iter()
                .map(|(spk, value)| TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: spk,
                })
                .collect(),
        };
        let a0 = wallet.reveal_next_address(KeychainKind::External).address;
        let a1 = wallet.reveal_next_address(KeychainKind::External).address;
        let a2 = wallet.reveal_next_address(KeychainKind::External).address;
        // Block 1: one transaction paying two wallet outputs (two entries). Block 2: one
        // output (one entry). Then an unconfirmed receive (one entry, sorts last).
        let two = pay(
            vec![(a0.script_pubkey(), 1_000), (a1.script_pubkey(), 2_000)],
            0x11,
        );
        let one = pay(vec![(a2.script_pubkey(), 3_000)], 0x22);
        let mempool = pay(vec![(a0.script_pubkey(), 4_000)], 0x33);
        let b1 = block(wallet.latest_checkpoint().hash(), 1, vec![two.clone()]);
        wallet.apply_block(&b1, 1).unwrap();
        let b2 = block(b1.block_hash(), 2, vec![one.clone()]);
        wallet.apply_block(&b2, 2).unwrap();
        wallet.apply_unconfirmed_txs([(mempool.clone(), 1_700_000_100)]);
        assert_eq!(wallet.transactions().count(), 3);

        let flat = |records: Vec<BtcTxRecord>| -> Vec<(String, i64)> {
            records
                .iter()
                .flat_map(|r| {
                    r.details
                        .iter()
                        .map(move |d| (r.txid.clone(), d.amount_sat))
                })
                .collect()
        };
        let (t2, t1, tm) = (
            two.compute_txid().to_string(),
            one.compute_txid().to_string(),
            mempool.compute_txid().to_string(),
        );
        // Everything, oldest first: the block-1 pair, block 2, then the mempool receive.
        let all = tx_history(&wallet, 10, 0);
        assert!(
            all.iter().all(|r| r.hex.is_none()),
            "a listing carries no hex"
        );
        assert_eq!(
            flat(all),
            vec![
                (t2.clone(), 1_000),
                (t2.clone(), 2_000),
                (t1.clone(), 3_000),
                (tm.clone(), 4_000)
            ]
        );
        // The newest one.
        assert_eq!(flat(tx_history(&wallet, 1, 0)), vec![(tm.clone(), 4_000)]);
        // Skip the newest, take two: the boundary falls inside the block-1 pair, which is
        // trimmed to its second entry.
        assert_eq!(
            flat(tx_history(&wallet, 2, 1)),
            vec![(t2.clone(), 2_000), (t1.clone(), 3_000)]
        );
        // The oldest entry alone, through the other boundary.
        assert_eq!(flat(tx_history(&wallet, 1, 3)), vec![(t2.clone(), 1_000)]);
        // Past either end: nothing.
        assert!(tx_history(&wallet, 0, 0).is_empty());
        assert!(tx_history(&wallet, 5, 4).is_empty());
        assert!(tx_history(&wallet, 5, 40).is_empty());
        // A single lookup carries the hex and the whole fan-out.
        let wtx = wallet.get_tx(two.compute_txid()).unwrap();
        let entry = tx_entry(&wallet, &wtx, true);
        assert_eq!(entry.details.len(), 2);
        assert_eq!(entry.confirmations, 2);
        assert_eq!(
            entry.hex.as_deref(),
            Some(bdk_wallet::bitcoin::consensus::encode::serialize_hex(&two).as_str())
        );
    }

    /// The passphrase every encrypted-wallet test below uses.
    const PASS: &str = "actor-pass";

    /// Some other wallet's seed: derives a different account from [`bip84_seed`].
    fn other_seed() -> SecretVec<u8> {
        SecretVec::new(vec![7u8; 64])
    }

    fn account(seed: &SecretVec<u8>) -> AccountKeys {
        AccountKeys::from_seed(seed, BitcoinNetwork::Main).unwrap()
    }

    /// Write a passphrase-encrypted `keys.toml` holding the mnemonic `phrase` and pinning
    /// `pin` (or nothing, for a file from before seed wallets carried the pin).
    fn write_encrypted_keys(dir: &std::path::Path, phrase: &str, pin: Option<&AccountKeys>) {
        let mnemonic = <bip0039::Mnemonic<bip0039::English>>::from_phrase(phrase).unwrap();
        let keys_path = dir.join("keys.toml");
        WalletStore::init_bitcoin_with_passphrase(
            &keys_path,
            Passphrase::from(PASS.to_string()),
            &mnemonic,
            0,
            None,
            crate::network::ZNetwork::Main,
            // Overwritten below for a pin-less file.
            &pin.map_or_else(|| account(&bip84_seed()).export(), AccountKeys::export),
        )
        .unwrap();
        if pin.is_none() {
            WalletStore::strip_xpub_pin_for_tests(&keys_path);
        }
    }

    /// A locked passphrase-encrypted wallet over the BIP 84 test mnemonic, as the daemon
    /// spawns one: no seed in hand, the pinned xpub as its key reference.
    fn encrypted_config(dir: &std::path::Path) -> BtcActorConfig {
        write_encrypted_keys(
            dir,
            crate::btc::keys::tests::BIP84_MNEMONIC,
            Some(&account(&bip84_seed())),
        );
        encrypted_config_without_keys(dir)
    }

    async fn try_send(handle: &BtcWalletHandle) -> RpcError {
        handle
            .send(
                vec![(
                    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string(),
                    10_000,
                )],
                BtcSendOptions::default(),
            )
            .await
            .unwrap_err()
    }

    /// The send refusal names the wallet's shape: a locked encrypted wallet is Core's `-13`
    /// (unlock needed), a watch-only one `-4` with nothing to unlock, and an identity-file
    /// wallet whose seed was not decrypted at startup `-4` naming the configuration.
    #[tokio::test(flavor = "multi_thread")]
    async fn send_refusals_distinguish_locked_watch_only_and_not_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let (locked, _task) = spawn(encrypted_config(dir.path())).unwrap();
        assert_eq!(locked.unlocked_until(), Some(0));
        let err = try_send(&locked).await;
        assert_eq!(err.code, codes::RPC_WALLET_UNLOCK_NEEDED, "{}", err.message);
        assert!(err.message.contains("walletpassphrase"), "{}", err.message);

        let dir = tempfile::tempdir().unwrap();
        let (watch, _task) = spawn(BtcActorConfig {
            imported_keys: Some(account(&bip84_seed())),
            ..offline_config(dir.path(), None)
        })
        .unwrap();
        assert_eq!(watch.unlocked_until(), None);
        let err = try_send(&watch).await;
        assert_eq!(err.code, codes::RPC_WALLET_ERROR);
        assert!(err.message.contains("watch-only"), "{}", err.message);

        let dir = tempfile::tempdir().unwrap();
        let (not_loaded, _task) = spawn(BtcActorConfig {
            wallet_holds_seed: true,
            imported_keys: Some(account(&bip84_seed())),
            ..offline_config(dir.path(), None)
        })
        .unwrap();
        assert_eq!(not_loaded.unlocked_until(), None);
        let err = try_send(&not_loaded).await;
        assert_eq!(err.code, codes::RPC_WALLET_ERROR);
        assert!(err.message.contains("auto_unlock"), "{}", err.message);
    }

    /// The whole `walletpassphrase` lifecycle on one wallet: a wrong passphrase is `-14` and
    /// leaves it locked; the right one unlocks it (reported as a future relock time, and a
    /// send gets past the signer to the next thing it needs, the upstream); `walletlock`
    /// relocks it at once; a zero timeout relocks immediately; and a short timeout relocks
    /// on its own - with no command sent, so it is the actor's relock timer that fired.
    #[tokio::test(flavor = "multi_thread")]
    async fn walletpassphrase_unlocks_relocks_and_reports() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _task) = spawn(encrypted_config(dir.path())).unwrap();

        let err = handle
            .unlock(Passphrase::from("wrong".to_string()), 60)
            .await
            .unwrap_err();
        assert_eq!(err.code, codes::RPC_WALLET_PASSPHRASE_INCORRECT);
        assert_eq!(handle.unlocked_until(), Some(0));

        handle
            .unlock(Passphrase::from(PASS.to_string()), 600)
            .await
            .unwrap();
        let until = handle.unlocked_until().unwrap();
        assert!(until > unix_now() as i64 + 500, "unlocked_until {until}");
        let err = try_send(&handle).await;
        assert_eq!(err.code, codes::RPC_WALLET_ERROR);
        assert!(err.message.contains("upstream"), "{}", err.message);

        handle.lock().await.unwrap();
        assert_eq!(handle.unlocked_until(), Some(0));
        assert_eq!(
            try_send(&handle).await.code,
            codes::RPC_WALLET_UNLOCK_NEEDED
        );
        // Locking a locked wallet is a no-op, as in Core.
        handle.lock().await.unwrap();

        handle
            .unlock(Passphrase::from(PASS.to_string()), 0)
            .await
            .unwrap();
        assert_eq!(handle.unlocked_until(), Some(0));
        assert_eq!(
            try_send(&handle).await.code,
            codes::RPC_WALLET_UNLOCK_NEEDED
        );

        handle
            .unlock(Passphrase::from(PASS.to_string()), 1)
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while handle.unlocked_until() != Some(0) {
            assert!(Instant::now() < deadline, "the unlock never expired");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            try_send(&handle).await.code,
            codes::RPC_WALLET_UNLOCK_NEEDED
        );
    }

    /// `walletpassphrase` and `walletlock` on a wallet that is not passphrase-encrypted are
    /// Core's wrong-encryption-state error, whether it holds a seed or is watch-only.
    #[tokio::test(flavor = "multi_thread")]
    async fn passphrase_commands_on_an_unencrypted_wallet_are_wrong_enc_state() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _task) = spawn(offline_config(dir.path(), Some(bip84_seed()))).unwrap();
        let err = handle
            .unlock(Passphrase::from(PASS.to_string()), 60)
            .await
            .unwrap_err();
        assert_eq!(err.code, codes::RPC_WALLET_WRONG_ENC_STATE);
        assert_eq!(
            handle.lock().await.unwrap_err().code,
            codes::RPC_WALLET_WRONG_ENC_STATE
        );
        assert_eq!(handle.unlocked_until(), None);
    }

    /// A `keys.toml` whose seed does not derive the account it pins (its ciphertext and its
    /// pin come from two wallets) never unlocks: `-4`, and the wallet stays locked.
    #[tokio::test(flavor = "multi_thread")]
    async fn unlock_refuses_a_seed_that_does_not_derive_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        // The other wallet's mnemonic, behind this wallet's pin.
        write_encrypted_keys(
            dir.path(),
            "mechanic vehicle helmet decide plug gorilla frost dial october midnight culture \
             idea mountain fame park social drip bid doctor scatter glance defy moment stage",
            Some(&account(&bip84_seed())),
        );
        let (handle, _task) = spawn(BtcActorConfig {
            wallet_holds_seed: true,
            encrypted: true,
            imported_keys: Some(account(&bip84_seed())),
            ..offline_config(dir.path(), None)
        })
        .unwrap();
        let err = handle
            .unlock(Passphrase::from(PASS.to_string()), 60)
            .await
            .unwrap_err();
        assert_eq!(err.code, codes::RPC_WALLET_ERROR);
        assert!(err.message.contains("does not derive"), "{}", err.message);
        assert_eq!(handle.unlocked_until(), Some(0));
        assert_eq!(
            try_send(&handle).await.code,
            codes::RPC_WALLET_UNLOCK_NEEDED
        );
    }

    /// A locked wallet has no seed to check its database against, so the pin does it: a
    /// database built for another account is the fatal binding mismatch, exactly as it is
    /// with the seed in hand.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_locked_wallet_verifies_its_database_against_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        {
            let (handle, task) = spawn(offline_config(dir.path(), Some(other_seed()))).unwrap();
            drop(handle);
            task.await.unwrap();
        }
        let err = spawn(encrypted_config(dir.path())).unwrap_err();
        assert!(
            err.downcast_ref::<BtcBindingMismatch>().is_some(),
            "expected BtcBindingMismatch, got: {err:#}"
        );
    }

    /// With both the seed and the pin in hand, the seed must derive the pin - before the
    /// database is even consulted.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_seed_that_disagrees_with_the_pin_is_a_binding_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let err = spawn(BtcActorConfig {
            imported_keys: Some(account(&other_seed())),
            ..offline_config(dir.path(), Some(bip84_seed()))
        })
        .unwrap_err();
        assert!(
            err.downcast_ref::<BtcBindingMismatch>().is_some(),
            "expected BtcBindingMismatch, got: {err:#}"
        );
        assert!(
            !crate::btc::store::wallet_db_path(&dir.path().join("btc").join("bdk")).exists(),
            "refused before the database was opened"
        );
    }

    /// The pin rebuilds a deleted database while the wallet is locked (what `rose rescan`
    /// relies on): the rebuilt wallet hands out the same addresses the seed derives.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_locked_wallet_rebuilds_a_missing_database_from_the_pin() {
        let seeded = tempfile::tempdir().unwrap();
        let (handle, _task) = spawn(offline_config(seeded.path(), Some(bip84_seed()))).unwrap();
        let expected = handle.new_address().await.unwrap();

        let dir = tempfile::tempdir().unwrap();
        let (handle, _task) = spawn(encrypted_config(dir.path())).unwrap();
        assert_eq!(handle.unlocked_until(), Some(0));
        assert_eq!(handle.new_address().await.unwrap(), expected);
    }

    /// A database the daemon creates itself (`rose rescan`, a wiped datadir) belongs to a
    /// seed that may have a past, so it is recorded unverified - and the record is
    /// kept, not re-derived, across a restart of the same database.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_database_the_daemon_rebuilds_is_recorded_unverified() {
        use crate::btc::store::{Persister, SeedHistory};
        let dir = tempfile::tempdir().unwrap();
        let config = offline_config(dir.path(), Some(bip84_seed()));
        let engine_dir = config.engine_dir.clone();
        let (handle, task) = spawn(config).unwrap();
        handle.new_address().await.unwrap();
        assert_eq!(
            Persister::open(&engine_dir)
                .unwrap()
                .seed_history()
                .unwrap(),
            Some(SeedHistory::Unverified)
        );
        drop(handle);
        task.await.unwrap();
        let (_handle, _task) = spawn(offline_config(dir.path(), Some(bip84_seed()))).unwrap();
        assert_eq!(
            Persister::open(&engine_dir)
                .unwrap()
                .seed_history()
                .unwrap(),
            Some(SeedHistory::Unverified)
        );
    }

    /// A seed wallet's `keys.toml` from before seed wallets carried the pin gets it the first
    /// time the seed is in hand: at spawn for an identity-file wallet (after the database has
    /// been verified against the seed), at the first `walletpassphrase` for an encrypted one
    /// (after the seed has been checked against the database's own descriptors). A seed the
    /// database disowns pins nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pre_pin_keys_file_is_pinned_at_the_first_seed_exposure() {
        let expected = account(&bip84_seed()).export();

        // Identity custody: the seed is decrypted at startup.
        let dir = tempfile::tempdir().unwrap();
        let keys_path = dir.path().join("keys.toml");
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        WalletStore::init_bitcoin_with_mnemonic(
            &keys_path,
            std::iter::once(&recipient as &dyn age::Recipient),
            &<bip0039::Mnemonic<bip0039::English>>::from_phrase(
                crate::btc::keys::tests::BIP84_MNEMONIC,
            )
            .unwrap(),
            0,
            None,
            crate::network::ZNetwork::Main,
            &expected,
        )
        .unwrap();
        WalletStore::strip_xpub_pin_for_tests(&keys_path);
        let (_handle, _task) = spawn(BtcActorConfig {
            imported_keys: None,
            ..offline_config(dir.path(), Some(bip84_seed()))
        })
        .unwrap();
        assert_eq!(
            WalletStore::read(&keys_path).unwrap().pinned_xpub(),
            Some(expected.as_str())
        );

        // Passphrase custody: the database exists (from before), the file has no pin, and
        // the wallet starts locked with nothing to verify the database against yet.
        let dir = tempfile::tempdir().unwrap();
        {
            let (handle, task) = spawn(offline_config(dir.path(), Some(bip84_seed()))).unwrap();
            drop(handle);
            task.await.unwrap();
        }
        write_encrypted_keys(dir.path(), crate::btc::keys::tests::BIP84_MNEMONIC, None);
        let keys_path = dir.path().join("keys.toml");
        let (handle, _task) = spawn(BtcActorConfig {
            imported_keys: None,
            ..encrypted_config_without_keys(dir.path())
        })
        .unwrap();
        assert_eq!(WalletStore::read(&keys_path).unwrap().pinned_xpub(), None);
        handle
            .unlock(Passphrase::from(PASS.to_string()), 60)
            .await
            .unwrap();
        assert_eq!(
            WalletStore::read(&keys_path).unwrap().pinned_xpub(),
            Some(expected.as_str())
        );

        // The same pre-pin file over a database built for another account: the seed is
        // checked against the database's descriptors, refused, and nothing is pinned.
        let dir = tempfile::tempdir().unwrap();
        {
            let (handle, task) = spawn(offline_config(dir.path(), Some(other_seed()))).unwrap();
            drop(handle);
            task.await.unwrap();
        }
        write_encrypted_keys(dir.path(), crate::btc::keys::tests::BIP84_MNEMONIC, None);
        let keys_path = dir.path().join("keys.toml");
        let (handle, _task) = spawn(BtcActorConfig {
            imported_keys: None,
            ..encrypted_config_without_keys(dir.path())
        })
        .unwrap();
        let err = handle
            .unlock(Passphrase::from(PASS.to_string()), 60)
            .await
            .unwrap_err();
        assert!(err.message.contains("does not derive"), "{}", err.message);
        assert_eq!(WalletStore::read(&keys_path).unwrap().pinned_xpub(), None);
        assert_eq!(handle.unlocked_until(), Some(0));
    }

    /// [`encrypted_config`] without writing `keys.toml` (the caller already has).
    fn encrypted_config_without_keys(dir: &std::path::Path) -> BtcActorConfig {
        BtcActorConfig {
            wallet_holds_seed: true,
            encrypted: true,
            imported_keys: Some(account(&bip84_seed())),
            ..offline_config(dir, None)
        }
    }

    /// `walletlock` zeroizes the seed from the handle, without the actor: here the actor has
    /// already stopped, so the `Lock` command itself cannot be delivered - and the seed is
    /// locked all the same. This is what makes `walletlock` take effect while a long sync
    /// pass holds the actor.
    #[tokio::test(flavor = "multi_thread")]
    async fn walletlock_locks_the_seed_without_waiting_for_the_actor() {
        let dir = tempfile::tempdir().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let (handle, task) = spawn(BtcActorConfig {
            shutdown: stop_rx,
            ..encrypted_config(dir.path())
        })
        .unwrap();
        handle
            .unlock(Passphrase::from(PASS.to_string()), 600)
            .await
            .unwrap();
        assert_ne!(handle.unlocked_until(), Some(0));
        stop_tx.send(true).unwrap();
        task.await.unwrap();
        let err = handle.lock().await.unwrap_err();
        assert!(err.message.contains("not running"), "{}", err.message);
        assert_eq!(
            handle.unlocked_until(),
            Some(0),
            "the seed was zeroized anyway"
        );
    }
}
