//! Typed wallet RPCs: balances, history, unspent notes, address issuance, sends, and the
//! zcashd-style async operations. Response shapes follow `rpc/wallet_methods.rs` (each struct
//! names its source function) and `operations.rs` for the operation status objects.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::{Client, ClientError};
use crate::amount::{Amount, SignedAmount};

/// The `mine` object of `getbalances` (`rpc/wallet_methods.rs::getbalances`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct BalancesMine {
    /// Spendable under the wallet's confirmations policy.
    pub trusted: Amount,
    pub untrusted_pending: Amount,
    pub immature: Amount,
    /// rose extension: the mature-transparent-coinbase subset of `trusted`, spendable only
    /// via `z_shieldcoinbase`.
    pub coinbase: Amount,
}

/// One entry of `listwalletdir` (`rpc/control.rs::listwalletdir`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct WalletDirEntry {
    pub name: String,
}

/// `listwalletdir` (`rpc/control.rs::listwalletdir`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct WalletDir {
    pub wallets: Vec<WalletDirEntry>,
    /// rose extension: fleet manifests that could not be read, and so name wallets the daemon is
    /// not serving. Empty when there are none (the handler omits the key), which is why a typed
    /// consumer that ignored this could not tell a skipped wallet from one never provisioned.
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// The reply shape shared by `createwallet`, `loadwallet` and `unloadwallet`
/// (Bitcoin Core's `{name, warning}`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct WalletLoaded {
    pub name: String,
    /// Empty unless the daemon has something the caller needs to know - notably, that a
    /// just-created wallet is served but has not scanned yet.
    #[serde(default)]
    pub warning: String,
}

/// The block a balance snapshot is anchored to (Bitcoin Core 26+'s `lastprocessedblock`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct LastProcessedBlock {
    pub hash: String,
    pub height: u32,
}

/// `getbalances` (`rpc/wallet_methods.rs::getbalances`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Balances {
    pub mine: BalancesMine,
    /// Present once a scanned block anchors the balances.
    pub lastprocessedblock: Option<LastProcessedBlock>,
}

/// `getwalletinfo.scanning`: an object while scanning (or draining the enhancement backlog),
/// the literal `false` when idle - Bitcoin Core's shape, kept faithfully typed.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(untagged)]
pub enum Scanning {
    /// The in-progress form: `{ duration, progress }`, plus rose's `pending_enhancements`.
    /// `#[non_exhaustive]` on the variant too: it gains fields as the scan status does, and a
    /// pattern listing them exhaustively would break on each one.
    #[non_exhaustive]
    Active {
        duration: u64,
        progress: f64,
        /// rose extension: outstanding transaction-enhancement requests. `progress` covers the
        /// block scan only, so this is what distinguishes "scanned to the tip" from "serving
        /// complete history" - memos are NULL on a scanned-but-unenhanced output. Defaulted so
        /// a response from a rose predating the field still decodes as the `Active` variant
        /// rather than falling through to `Idle`.
        #[serde(default)]
        pending_enhancements: u64,
        /// rose extension (Bitcoin wallets): the height scanned through so far - over kyoto
        /// an estimate from the light client's filter progress, since its one update moves
        /// the wallet's checkpoint only at the end. Absent on Zcash wallets and from a rose
        /// predating the field.
        #[serde(default)]
        height: Option<u32>,
        /// rose extension (Bitcoin wallets): the chain source's tip height, the catch-up's
        /// target; `None` until the source has said (and on Zcash wallets).
        #[serde(default)]
        tip: Option<u32>,
    },
    /// The idle form (always `false`).
    Idle(bool),
}

impl Scanning {
    /// Whether a scan (or enhancement drain) is in progress.
    pub fn is_scanning(&self) -> bool {
        matches!(self, Scanning::Active { .. })
    }

    /// Outstanding transaction-enhancement requests; `0` when idle.
    pub fn pending_enhancements(&self) -> u64 {
        match self {
            Scanning::Active {
                pending_enhancements,
                ..
            } => *pending_enhancements,
            Scanning::Idle(_) => 0,
        }
    }
}

/// `getwalletinfo.transparent.initial_sync` (A18 pre-exposure progress).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct TransparentInitialSync {
    pub exposed: u32,
    pub total: u32,
    pub complete: bool,
}

/// `getwalletinfo.transparent` - the transparent receiving configuration and restore-coverage
/// windows (rose extension; present only when transparent receiving is enabled). There are two
/// of them: the lookahead follows issuance, the recovery horizon bounds a from-seed restore, and
/// `restorable` compares them for you.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct TransparentInfo {
    pub enabled: bool,
    #[serde(rename = "default")]
    pub is_default: bool,
    pub gap_limit: u32,
    /// Mature coinbase awaiting `z_shieldcoinbase` (same number as `getbalances.mine.coinbase`).
    pub coinbase_balance: Amount,
    pub recovery_horizon: Option<u32>,
    /// Inclusive lookahead window bounds; absent until the matcher is first built.
    pub lookahead_from: Option<u32>,
    pub lookahead_through: Option<u32>,
    /// False when an address has been exposed at or beyond the recovery horizon.
    pub restorable: Option<bool>,
    pub initial_sync: Option<TransparentInitialSync>,
}

/// `getwalletinfo.recovery` - what a from-seed restore of a Bitcoin wallet under its
/// configuration would recover (rose extension, Bitcoin wallets only;
/// `rpc/btc_methods.rs::getwalletinfo`). `horizon` is the highest external index a restore
/// re-derives without further funding, and `restorable` is false once `getnewaddress` has
/// issued past it: raise `[wallets.<name>] initial_scan` past `issued_through`.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct BtcRecoveryInfo {
    pub initial_scan: u32,
    pub lookahead: u32,
    pub horizon: u32,
    pub issued_through: Option<u32>,
    pub restorable: bool,
}

/// `getwalletinfo` (`rpc/wallet_methods.rs::getwalletinfo`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct WalletInfo {
    pub walletname: String,
    pub walletversion: u64,
    pub format: String,
    pub balance: Amount,
    pub unconfirmed_balance: Amount,
    pub immature_balance: Amount,
    pub txcount: u64,
    pub keypoolsize: u64,
    pub keypoolsize_hd_internal: u64,
    pub paytxfee: Amount,
    /// False for a watch-only (UFVK) wallet.
    pub private_keys_enabled: bool,
    pub avoid_reuse: bool,
    pub scanning: Scanning,
    /// rose extension: the height through which transaction enhancement has completed, so
    /// memos are known present at or below it. Top-level rather than inside [`Scanning`]
    /// because that object is `false` on an idle wallet - the moment a cursor consumer is
    /// ready to advance. `None` means "not currently determinable", never "everything is
    /// enhanced": hold the cursor rather than advancing it. Optional so a response from a
    /// rose predating the field still decodes.
    pub enhanced_through: Option<u32>,
    pub descriptors: bool,
    /// Present only for passphrase-encrypted wallets: unix relock time, or 0 while locked.
    pub unlocked_until: Option<i64>,
    /// `false` when this wallet does not recover memos (`[sync] fetch_memos = false`), so the
    /// history RPCs report none at all and `enhanced_through` stays `None`. Absent - and so
    /// `None` here - on a wallet that does, which is the default; a consumer that reads memos
    /// checks this rather than reading empty memo fields as "no memo was attached".
    pub fetch_memos: Option<bool>,
    /// rose extension, present only when this wallet's import can never succeed: why. Only a
    /// fleet member whose viewing key the database refused has one, and without it that wallet is
    /// a healthy-looking zero balance forever.
    pub import_error: Option<String>,
    /// Present only when transparent receiving is enabled.
    pub transparent: Option<TransparentInfo>,
    /// Present on Bitcoin wallets only.
    pub recovery: Option<BtcRecoveryInfo>,
    /// Present on Bitcoin wallets only: whether a send would be refused before coin
    /// selection, and why (the connection check and the mempool-view send gate).
    pub send_gate: Option<SendGateInfo>,
    /// Present on Bitcoin wallets only: the opt-in `[mempool]` feed's state (`disabled`
    /// when none is configured).
    pub mempool_feed: Option<MempoolFeedInfo>,
    /// Bitcoin wallets with a `[wallets.<name>.spend_policy]` only (null otherwise): the
    /// policy's rules and what its window has left.
    pub spend_policy: Option<SpendPolicyInfo>,
}

/// `getwalletinfo.spend_policy` (rose extension, Bitcoin wallets with a policy;
/// `rpc/btc_methods.rs::getwalletinfo`). Amounts count only payments to recipients outside
/// the wallet; the window is the last `window_blocks` blocks plus every unconfirmed send.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SpendPolicyInfo {
    /// How many addresses the allowlist names; `None` when any recipient is allowed.
    pub allow_recipients: Option<u64>,
    pub max_per_transaction: Option<Amount>,
    pub max_per_day: Option<Amount>,
    pub window_blocks: u32,
    pub spent_in_window: Amount,
    /// `None` without a `max_per_day`.
    pub remaining_in_window: Option<Amount>,
}

/// `getwalletinfo.send_gate` (Bitcoin wallets; also each wallet's `send_gate` on `/status`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SendGateInfo {
    /// Whether a send would pass the connection check and the gate right now.
    pub open: bool,
    /// When closed, the refusal a send would get (the `-4`'s own text).
    pub reason: Option<String>,
    /// The persisted seed-history record: `fresh`, `unverified`, `verified` or `unrecorded`.
    pub history: String,
    /// Whether `[wallets.<name>] allow_sends_without_mempool_view` is set.
    pub allow_sends_without_mempool_view: bool,
}

/// `getwalletinfo.mempool_feed` (Bitcoin wallets; `rpc/btc_methods.rs::getwalletinfo`).
/// `state` is `disabled`, `connecting` or `connected`; everything else is present only when
/// a feed is configured, and the two snapshot fields only when it takes snapshots.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct MempoolFeedInfo {
    pub state: String,
    /// The `[mempool] sources` name the feed runs on.
    pub source: Option<String>,
    pub endpoint: Option<String>,
    /// When the last delta arrived (unix seconds).
    pub last_delta: Option<u64>,
    #[serde(default)]
    pub deltas: u64,
    #[serde(default)]
    pub matched: u64,
    #[serde(default)]
    pub dropped: u64,
    /// Whether the mempool view is established since the feed last connected; sends wait
    /// for it. Present for a snapshot-taking feed only.
    pub snapshot_applied: Option<bool>,
    /// The snapshot being collected right now; `None` between snapshots, and absent for a
    /// feed that takes none.
    pub snapshot_progress: Option<SnapshotProgressInfo>,
    /// Whether the P2P peer advertised `NODE_BLOOM`, which lets it answer the snapshot
    /// request unwhitelisted.
    pub peer_bloom: Option<bool>,
}

/// `getwalletinfo.mempool_feed.snapshot_progress`: a BIP 35 snapshot in progress. A client
/// shows `announced - pending` over `announced` (indeterminate while `announced` is 0: the
/// node has not answered yet) and `elapsed` over `window`.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SnapshotProgressInfo {
    /// Transactions the node has announced since the request.
    pub announced: u64,
    /// Of those, requested and not yet delivered or reported gone.
    pub pending: u64,
    /// When the snapshot was requested, unix seconds.
    pub requested_at: u64,
    /// Seconds since the request.
    pub elapsed: u64,
    /// The collection window in seconds, after which the snapshot is delivered once nothing
    /// is pending.
    pub window: u64,
}

/// `getaddressinfo` (`rpc/wallet_methods.rs::addressinfo_json`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct AddressInfo {
    pub address: String,
    /// Real script for transparent addresses; empty for shielded.
    #[serde(rename = "scriptPubKey")]
    pub script_pub_key: String,
    pub ismine: bool,
    pub solvable: bool,
    /// Deprecated in Bitcoin Core master; always false.
    pub iswatchonly: bool,
    pub isscript: bool,
    pub iswitness: bool,
    /// rose extension: Orchard-receiver capability.
    pub isvalid_orchard: bool,
    /// rose extension: the pools this address can receive into, canonical order.
    pub receiver_types: Vec<String>,
    /// Always empty (rose keeps no labels).
    pub labels: Vec<String>,
    /// rose extension; present only when computable for a unified address.
    pub receivers_consistent: Option<bool>,
    /// BIP 44 path of an own transparent address (absent for a UFVK watch-only account,
    /// which records no ZIP 32 derivation).
    pub hdkeypath: Option<String>,
    pub ischange: Option<bool>,
    /// rose extension: the bare BIP 44 child index (what `z_getaddressforaccount` takes).
    pub address_index: Option<u32>,
    /// rose extension: the ZIP 32 diversifier index of any own address, shielded or
    /// transparent - the stateless identity every encoding of one address shares, and what
    /// history entries report as `diversifier_index`. Absent for a foreign address.
    pub diversifier_index: Option<u64>,
}

/// One `listtransactions`/`listsinceblock` entry (`rpc/wallet_methods.rs::tx_entries` +
/// `push_wallet_tx_fields`). Sends are negative `amount`s; a self-transfer appears as a
/// send + receive pair.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct TransactionEntry {
    pub address: String,
    /// `"send"` or `"receive"`.
    pub category: String,
    pub amount: SignedAmount,
    /// Always empty (rose keeps no labels).
    pub label: String,
    pub vout: u32,
    /// rose extension: the pool this output lives in (`"transparent"` / `"sapling"` /
    /// `"orchard"` / `"ironwood"`). `vout` is the index within this pool's bundle, so
    /// `(txid, pool, vout)` - not `(txid, vout)` - identifies an output. Optional so an entry
    /// from a rose predating the field still decodes.
    pub pool: Option<String>,
    /// rose extension: the diversifier index of the own address a *received* output landed
    /// on; absent on sends. Restore-stable, and shared by every encoding of that address.
    pub diversifier_index: Option<u64>,
    /// -1 for an expired unmined transaction (it can never confirm).
    pub confirmations: i64,
    pub txid: String,
    #[serde(rename = "bip125-replaceable")]
    pub bip125_replaceable: String,
    /// Send entries only.
    pub abandoned: Option<bool>,
    /// Send entries only; negative, like Bitcoin Core's.
    pub fee: Option<SignedAmount>,
    /// Shielded memo extensions (zcashd's names): raw ZIP-302 bytes in hex, decoded text.
    pub memo: Option<String>,
    #[serde(rename = "memoStr")]
    pub memo_str: Option<String>,
    /// Mined transactions carry the block fields...
    pub blockhash: Option<String>,
    pub blockheight: Option<u32>,
    pub blockindex: Option<u32>,
    pub blocktime: Option<i64>,
    /// ...unmined ones carry `trusted` instead.
    pub trusted: Option<bool>,
    pub walletconflicts: Vec<Value>,
    pub time: i64,
    pub timereceived: i64,
}

/// One `z_listtransactions` entry (`rpc/wallet_methods.rs::z_tx_entries`): per-output history
/// in zcashd's `z_*` vocabulary.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ZTransactionEntry {
    pub txid: String,
    /// zcashd's per-transaction status: `"mined"`, `"expired"`, or `"waiting"`.
    pub status: String,
    pub confirmations: i64,
    pub time: i64,
    pub walletconflicts: Vec<Value>,
    /// `"transparent"` / `"sapling"` / `"orchard"` / `"ironwood"`.
    pub pool: String,
    /// rose extension: the diversifier index of the own address a *received* output landed
    /// on; absent on sends. Restore-stable, and shared by every encoding of that address.
    pub diversifier_index: Option<u64>,
    pub category: String,
    pub amount: SignedAmount,
    #[serde(rename = "amountZat")]
    pub amount_zat: i64,
    pub address: String,
    pub outindex: u32,
    pub change: bool,
    pub outgoing: bool,
    pub blockhash: Option<String>,
    pub blockheight: Option<u32>,
    pub blockindex: Option<u32>,
    pub blocktime: Option<i64>,
    /// Present when non-zero.
    pub expiryheight: Option<u32>,
    pub fee: Option<SignedAmount>,
    #[serde(rename = "feeZat")]
    pub fee_zat: Option<i64>,
    pub memo: Option<String>,
    #[serde(rename = "memoStr")]
    pub memo_str: Option<String>,
}

/// `listsinceblock` (`rpc/wallet_methods.rs::listsinceblock`). `removed` is always empty
/// (reorged-away transactions are rescanned and re-reported, not tracked separately);
/// `lastblock` is the cursor to feed back into the next call.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ListSinceBlock {
    pub transactions: Vec<TransactionEntry>,
    pub removed: Vec<Value>,
    pub lastblock: String,
}

/// One `gettransaction.details` entry (`rpc/wallet_methods.rs::gettransaction_details`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct TransactionDetail {
    pub address: String,
    pub category: String,
    pub amount: SignedAmount,
    pub vout: u32,
    pub label: String,
    pub abandoned: Option<bool>,
    pub fee: Option<SignedAmount>,
    pub memo: Option<String>,
    #[serde(rename = "memoStr")]
    pub memo_str: Option<String>,
}

/// `gettransaction` (`rpc/wallet_methods.rs::gettransaction`). `amount` is fee-exclusive
/// (the fee rides separately in `fee`, sends only), matching Bitcoin Core.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct GetTransaction {
    pub amount: SignedAmount,
    /// Only on transactions the wallet funded; negative.
    pub fee: Option<SignedAmount>,
    pub confirmations: i64,
    pub txid: String,
    #[serde(rename = "bip125-replaceable")]
    pub bip125_replaceable: String,
    pub details: Vec<TransactionDetail>,
    /// Raw bytes hex; empty when unavailable (upstream unreachable for a compact-only tx).
    pub hex: String,
    pub blockhash: Option<String>,
    pub blockheight: Option<u32>,
    pub blockindex: Option<u32>,
    pub blocktime: Option<i64>,
    pub trusted: Option<bool>,
    pub walletconflicts: Vec<Value>,
    pub time: i64,
    pub timereceived: i64,
}

/// One `listunspent` entry (`rpc/wallet_methods.rs::unspent_json`). Shielded notes carry
/// synthesized `(txid, vout)` outpoints; `pool` is the rose extension naming the pool.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Unspent {
    pub txid: String,
    pub vout: u32,
    /// The receiving diversified address when recorded; empty for change/internal notes.
    pub address: String,
    pub amount: Amount,
    pub confirmations: i64,
    pub spendable: bool,
    pub solvable: bool,
    pub safe: bool,
    /// `"transparent"` / `"sapling"` / `"orchard"` / `"ironwood"`.
    pub pool: String,
    /// rose extension: the diversifier index of the own address a *received* output landed
    /// on; absent on sends. Restore-stable, and shared by every encoding of that address.
    pub diversifier_index: Option<u64>,
    /// Transparent entries only: true iff produced by a coinbase transaction.
    pub generated: Option<bool>,
}

/// `listunspent` filters (all optional; the wire defaults apply when unset).
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct ListUnspentOptions {
    pub minconf: Option<i64>,
    pub maxconf: Option<i64>,
    pub addresses: Option<Vec<String>>,
    pub include_unsafe: Option<bool>,
}

/// One `listreceivedbyaddress` entry (`rpc/wallet_methods.rs::listreceivedbyaddress`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ReceivedByAddress {
    pub address: String,
    pub amount: Amount,
    /// Confirmations of the least-confirmed contributing transaction (0 when none).
    pub confirmations: i64,
    pub label: String,
    pub txids: Vec<String>,
    /// rose extension, Bitcoin wallets only (`rpc/btc_methods.rs::listreceivedbyaddress`):
    /// the address's external-keychain derivation index.
    #[serde(default)]
    pub address_index: Option<u32>,
}

/// `listdescriptors` (`rpc/btc_methods.rs::listdescriptors`), Bitcoin wallets only.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Descriptors {
    pub wallet_name: String,
    pub descriptors: Vec<DescriptorEntry>,
}

/// One entry of [`Descriptors`]: a public descriptor and where its keychain stands.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct DescriptorEntry {
    /// `wpkh([fp/84'/c'/0']xpub/{0,1}/*)#checksum` - the account xpub rides inside.
    pub desc: String,
    pub timestamp: u64,
    pub active: bool,
    pub internal: bool,
    pub range: Vec<u32>,
    pub next: u32,
    pub next_index: u32,
}

/// `bumpfee` (`rpc/btc_methods.rs::bumpfee`), Bitcoin wallets only.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Bumped {
    /// The replacement's txid.
    pub txid: String,
    /// The original transaction's fee.
    pub origfee: Amount,
    /// The replacement's fee.
    pub fee: Amount,
    /// Core's warning list; always empty from rose.
    #[serde(default)]
    pub errors: Vec<String>,
}

/// `z_getaddressforaccount` (`rpc/wallet_methods.rs::z_getaddressforaccount`).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ZAddressForAccount {
    pub account: u64,
    pub diversifier_index: u64,
    pub receiver_types: Vec<String>,
    pub address: String,
}

/// The state string of an async operation (`operations.rs::OperationState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperationState {
    Queued,
    Executing,
    Cancelled,
    Failed,
    Success,
    /// Forward compatibility: a state string this client predates.
    #[serde(other)]
    Unknown,
}

impl OperationState {
    /// Whether the operation has reached a terminal state.
    pub fn is_finished(self) -> bool {
        matches!(
            self,
            OperationState::Cancelled | OperationState::Failed | OperationState::Success
        )
    }
}

/// A failed operation's error (`operations.rs::OperationError`): the send's own RPC error
/// (e.g. -6 insufficient funds), carried in the status object.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct OperationError {
    pub code: i64,
    pub message: String,
}

/// `z_validateaddress` (`rpc/wallet_methods.rs::z_validateaddress`). Everything but `isvalid`
/// is absent for an address that does not parse or is for another network.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ZValidateAddress {
    pub isvalid: bool,
    /// Present only when valid.
    pub address: Option<String>,
    /// zcashd's kind token: `p2pkh`, `p2sh`, `sapling`, `unified`, or rose's `tex`.
    pub address_type: Option<String>,
    /// Whether the routed wallet owns this address.
    pub ismine: Option<bool>,
    /// A unified address's receivers, in zcashd's vocabulary (`p2pkh`, not `transparent`).
    /// Absent for the bare encodings, where the address kind is already the receiver.
    pub receivers: Option<Vec<String>>,
}

/// `z_listunifiedreceivers` (`rpc/wallet_methods.rs::z_listunifiedreceivers`): a unified
/// address taken apart, one field per receiver present, each re-encoded on its own in zcashd's
/// vocabulary. `orchard` is a single-receiver unified address (Orchard has no bare encoding).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ZListUnifiedReceivers {
    pub p2pkh: Option<String>,
    pub p2sh: Option<String>,
    pub sapling: Option<String>,
    pub orchard: Option<String>,
}

/// A successful operation's result: the sends all return `{ "txid": ... }`.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct OperationResult {
    pub txid: String,
}

/// One async-operation status object (`operations.rs::OperationStatus`, zcashd's shape).
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Operation {
    /// `opid-<uuid>`.
    pub id: String,
    pub status: OperationState,
    /// Seconds since the Unix epoch.
    pub creation_time: u64,
    pub method: Option<String>,
    pub params: Option<Value>,
    /// Present on failed operations.
    pub error: Option<OperationError>,
    /// Present on successful operations.
    pub result: Option<OperationResult>,
    /// Wall-clock execution seconds of a successful operation.
    pub execution_secs: Option<u64>,
}

/// `z_waitforoperation` (`rpc/wallet_methods.rs::z_waitforoperation`): the status object plus
/// the load-bearing `finished` flag - `false` means the *wait* gave up (timeout) while `true`
/// with `status: Failed` means the operation ended in failure. Neither is an error on this
/// call, so callers never enumerate terminal status strings.
///
/// Deliberately not `#[serde(flatten)]` over [`Operation`]: `flatten` buffers through serde's
/// private content type, which interacts badly with `serde_json`'s `arbitrary_precision`
/// numbers, so the fields are spelled out.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct WaitedOperation {
    pub finished: bool,
    pub id: String,
    pub status: OperationState,
    pub creation_time: u64,
    pub method: Option<String>,
    pub params: Option<Value>,
    pub error: Option<OperationError>,
    pub result: Option<OperationResult>,
    pub execution_secs: Option<u64>,
}

/// `z_shieldcoinbase`'s immediate response (`rpc/wallet_methods.rs::z_shieldcoinbase`):
/// selection statistics fixed at call time, plus the opid tracking the prove/broadcast.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ZShieldCoinbase {
    #[serde(rename = "remainingUTXOs")]
    pub remaining_utxos: u64,
    #[serde(rename = "remainingValue")]
    pub remaining_value: Amount,
    #[serde(rename = "shieldingUTXOs")]
    pub shielding_utxos: u64,
    #[serde(rename = "shieldingValue")]
    pub shielding_value: Amount,
    pub opid: String,
}

/// `z_mergetoaddress`'s immediate response (`rpc/wallet_methods.rs::z_mergetoaddress`): the
/// selection statistics fixed at call time, plus the opid tracking the prove/broadcast. The
/// `remaining*` figures say what a follow-up call would pick up, so a caller repeats the
/// sweep until they reach zero.
#[non_exhaustive]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ZMergeToAddress {
    #[serde(rename = "remainingUTXOs")]
    pub remaining_utxos: u64,
    #[serde(rename = "remainingTransparentValue")]
    pub remaining_transparent_value: Amount,
    #[serde(rename = "remainingNotes")]
    pub remaining_notes: u64,
    #[serde(rename = "remainingShieldedValue")]
    pub remaining_shielded_value: Amount,
    #[serde(rename = "mergingUTXOs")]
    pub merging_utxos: u64,
    #[serde(rename = "mergingTransparentValue")]
    pub merging_transparent_value: Amount,
    #[serde(rename = "mergingNotes")]
    pub merging_notes: u64,
    #[serde(rename = "mergingShieldedValue")]
    pub merging_shielded_value: Amount,
    pub opid: String,
}

/// One `z_sendmany` recipient. `amount` serializes as the exact 8-dp number; `memo` is the
/// hex-encoded ZIP-302 memo (shielded recipients only), zcashd's convention.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ZRecipient {
    pub address: String,
    pub amount: Amount,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
}

/// Optional trailing arguments of `sendtoaddress` (the useful subset: the metadata comments
/// and rose's trailing `memo` extension; the money-semantics parameters Bitcoin Core defines
/// there are rejected by rose and so not offered).
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct SendToAddressOptions {
    pub comment: Option<String>,
    pub comment_to: Option<String>,
    /// Hex-encoded ZIP-302 memo for a shielded recipient (rose extension, wire param 11).
    pub memo: Option<String>,
}

impl Client<'_> {
    /// `getnewaddress ( "" address_type )`: issue the next receiving address. The label must
    /// stay empty (rose keeps no labels - a non-empty one is -8), so only the type is exposed:
    /// `unified`, `transparent`, `orchard`, `sapling,orchard`, ... (`None` = wallet default).
    pub async fn get_new_address(&self, address_type: Option<&str>) -> Result<String, ClientError> {
        let params = Self::positional(vec![
            address_type.is_some().then(|| json!("")),
            address_type.map(|t| json!(t)),
        ]);
        self.call_typed("getnewaddress", params).await
    }

    /// `z_getaddressforaccount 0 ( receiver_types diversifier_index )`: derive the address at
    /// an explicit index. `receiver_types` in zcashd's tokens (e.g. `["p2pkh"]` for the bare
    /// t-address at BIP 44 child `diversifier_index`).
    pub async fn z_get_address_for_account(
        &self,
        account: u32,
        receiver_types: Option<&[&str]>,
        diversifier_index: Option<u64>,
    ) -> Result<ZAddressForAccount, ClientError> {
        let params = Self::positional(vec![
            Some(json!(account)),
            receiver_types.map(|t| json!(t)),
            diversifier_index.map(|i| json!(i)),
        ]);
        self.call_typed("z_getaddressforaccount", params).await
    }

    /// `getbalance ( "*" minconf )`: the spendable balance (an explicit `minconf` overrides
    /// the wallet's confirmations policy symmetrically).
    pub async fn get_balance(&self, minconf: Option<i64>) -> Result<Amount, ClientError> {
        let params = Self::positional(vec![
            minconf.is_some().then(|| json!("*")),
            minconf.map(|m| json!(m)),
        ]);
        self.call_typed("getbalance", params).await
    }

    /// `getbalances`: the modern balance triple (+ rose's `coinbase` subset).
    pub async fn get_balances(&self) -> Result<Balances, ClientError> {
        self.call_typed("getbalances", vec![]).await
    }

    /// `getunconfirmedbalance`: received but not yet spendable (0-conf receives included).
    pub async fn get_unconfirmed_balance(&self) -> Result<Amount, ClientError> {
        self.call_typed("getunconfirmedbalance", vec![]).await
    }

    /// `getwalletinfo`.
    pub async fn get_wallet_info(&self) -> Result<WalletInfo, ClientError> {
        self.call_typed("getwalletinfo", vec![]).await
    }

    /// `getaddressinfo <address>` (invalid addresses are -5, like the wire).
    pub async fn get_address_info(&self, address: &str) -> Result<AddressInfo, ClientError> {
        self.call_typed("getaddressinfo", vec![json!(address)])
            .await
    }

    /// `listtransactions ( "*" count from )`: the most recent history entries, oldest first
    /// within the window.
    pub async fn list_transactions(
        &self,
        count: Option<u32>,
        from: Option<u32>,
    ) -> Result<Vec<TransactionEntry>, ClientError> {
        let params = Self::positional(vec![
            (count.is_some() || from.is_some()).then(|| json!("*")),
            count.map(|c| json!(c)),
            from.map(|f| json!(f)),
        ]);
        self.call_typed("listtransactions", params).await
    }

    /// `z_listtransactions ( count from includeWatchonly start_height end_height )`: per-output
    /// history in zcashd's vocabulary (rose extension method).
    ///
    /// The height range is the incremental cursor: `start_height` is inclusive, `end_height`
    /// exclusive, and an upper bound excludes unmined transactions (they have no height to
    /// compare). This is the only method carrying memo, pool and output index on one entry, so
    /// it is what a consumer following the wallet as a log reads - and the range is what spares
    /// it re-walking history from the newest end on every poll.
    pub async fn z_list_transactions(
        &self,
        count: Option<u32>,
        from: Option<u32>,
        start_height: Option<u32>,
        end_height: Option<u32>,
    ) -> Result<Vec<ZTransactionEntry>, ClientError> {
        let params = Self::positional(vec![
            count.map(|c| json!(c)),
            from.map(|f| json!(f)),
            // includeWatchonly: accepted and ignored, but it occupies the slot before the
            // height bounds, so it must be filled in when either bound is given.
            (start_height.is_some() || end_height.is_some()).then_some(json!(false)),
            start_height.map(|h| json!(h)),
            end_height.map(|h| json!(h)),
        ]);
        self.call_typed("z_listtransactions", params).await
    }

    /// `listsinceblock ( blockhash target_confirmations )`: the restart-safe payment poller.
    pub async fn list_since_block(
        &self,
        blockhash: Option<&str>,
        target_confirmations: Option<u32>,
    ) -> Result<ListSinceBlock, ClientError> {
        let params = Self::positional(vec![
            blockhash.map(|h| json!(h)),
            target_confirmations.map(|t| json!(t)),
        ]);
        self.call_typed("listsinceblock", params).await
    }

    /// `gettransaction <txid>`: one wallet transaction in detail.
    pub async fn get_transaction(&self, txid: &str) -> Result<GetTransaction, ClientError> {
        self.call_typed("gettransaction", vec![json!(txid)]).await
    }

    /// `listunspent ( minconf maxconf addresses include_unsafe )`: unspent notes/UTXOs.
    pub async fn list_unspent(
        &self,
        opts: &ListUnspentOptions,
    ) -> Result<Vec<Unspent>, ClientError> {
        let params = Self::positional(vec![
            opts.minconf.map(|m| json!(m)),
            opts.maxconf.map(|m| json!(m)),
            opts.addresses.as_ref().map(|a| json!(a)),
            opts.include_unsafe.map(|b| json!(b)),
        ]);
        self.call_typed("listunspent", params).await
    }

    /// `getreceivedbyaddress <address> ( minconf )`: total received by one own address.
    pub async fn get_received_by_address(
        &self,
        address: &str,
        minconf: Option<i64>,
    ) -> Result<Amount, ClientError> {
        let params = Self::positional(vec![Some(json!(address)), minconf.map(|m| json!(m))]);
        self.call_typed("getreceivedbyaddress", params).await
    }

    /// `listreceivedbyaddress ( minconf include_empty )`: per-address received totals.
    pub async fn list_received_by_address(
        &self,
        minconf: Option<i64>,
        include_empty: Option<bool>,
    ) -> Result<Vec<ReceivedByAddress>, ClientError> {
        let params = Self::positional(vec![
            minconf.map(|m| json!(m)),
            include_empty.map(|b| json!(b)),
        ]);
        self.call_typed("listreceivedbyaddress", params).await
    }

    /// `listdescriptors ( private )`: the wallet's public descriptors (Bitcoin wallets).
    pub async fn list_descriptors(
        &self,
        private: Option<bool>,
    ) -> Result<Descriptors, ClientError> {
        let params = Self::positional(vec![private.map(|b| json!(b))]);
        self.call_typed("listdescriptors", params).await
    }

    /// `abandontransaction <txid>`: release an unconfirmed transaction's inputs (Bitcoin
    /// wallets); `-5` unless the transaction is the wallet's, unconfirmed and out of the
    /// mempool.
    pub async fn abandon_transaction(&self, txid: &str) -> Result<(), ClientError> {
        self.call_typed("abandontransaction", vec![json!(txid)])
            .await
    }

    /// `bumpfee <txid> ( options )`: replace an unconfirmed own send with a higher-fee
    /// version of itself (Bitcoin wallets; BIP 125). `options` is Core's options object
    /// (`fee_rate` in sat/vB, `replaceable`), passed through as given.
    pub async fn bump_fee(
        &self,
        txid: &str,
        options: Option<Value>,
    ) -> Result<Bumped, ClientError> {
        let params = Self::positional(vec![Some(json!(txid)), options]);
        self.call_typed("bumpfee", params).await
    }

    /// `listwallets`: the loaded wallet names.
    pub async fn list_wallets(&self) -> Result<Vec<String>, ClientError> {
        self.call_typed("listwallets", vec![]).await
    }

    /// `listwalletdir`: the wallets available on disk, loaded or not
    /// (`rpc/control.rs::listwalletdir`).
    pub async fn list_wallet_dir(&self) -> Result<WalletDir, ClientError> {
        self.call_typed("listwalletdir", vec![]).await
    }

    /// `createwallet "name" ... {"ufvk": ..., "birthday": ...}`: onboard a view wallet into the
    /// fleet without restarting the daemon (`rpc/control.rs::createwallet`).
    ///
    /// rose's arguments ride in Bitcoin Core's options object (param 8), and Core's leading
    /// positional flags are left at their defaults - a fleet wallet is watch-only by definition,
    /// which is the only shape rose's `createwallet` accepts.
    pub async fn create_wallet(
        &self,
        name: &str,
        ufvk: &str,
        birthday: u32,
    ) -> Result<WalletLoaded, ClientError> {
        self.create_wallet_with(name, json!({ "ufvk": ufvk, "birthday": birthday }))
            .await
    }

    /// `createwallet "name" ... {"xpub": ..., "birthday": ...}`: onboard a watch-only Bitcoin
    /// wallet into the Bitcoin fleet (`[fleet.bitcoin]`) without restarting the daemon.
    /// `xpub` is the BIP 84 account xpub, in the form `rose init --xpub` takes.
    pub async fn create_bitcoin_wallet(
        &self,
        name: &str,
        xpub: &str,
        birthday: u32,
    ) -> Result<WalletLoaded, ClientError> {
        self.create_wallet_with(name, json!({ "xpub": xpub, "birthday": birthday }))
            .await
    }

    /// `createwallet` with `options` as its options object (param 8), the rest of Core's
    /// arguments as [`Self::create_wallet`] describes.
    async fn create_wallet_with(
        &self,
        name: &str,
        options: Value,
    ) -> Result<WalletLoaded, ClientError> {
        let params = Self::positional(vec![
            Some(json!(name)),
            Some(json!(true)), // disable_private_keys: a fleet wallet holds no spending material
            None,              // blank
            None,              // passphrase
            None,              // avoid_reuse
            None,              // descriptors
            None,              // load_on_startup
            None,              // external_signer
            Some(options),
        ]);
        self.call_typed("createwallet", params).await
    }

    /// `loadwallet "name"`: serve a wallet that is provisioned but not loaded
    /// (`rpc/control.rs::loadwallet`).
    pub async fn load_wallet(&self, name: &str) -> Result<WalletLoaded, ClientError> {
        self.call_typed("loadwallet", vec![json!(name)]).await
    }

    /// `unloadwallet "name"`: stop serving a wallet, without deleting anything
    /// (`rpc/wallet_methods.rs::unloadwallet`).
    ///
    /// The reply's `warning` says what the call did *not* do: the account stays in its shard and
    /// is still scanned. Core's `load_on_startup` is deliberately not exposed here - rose accepts
    /// only the value it can honor (`true`), so there is nothing for a typed caller to choose.
    pub async fn unload_wallet(&self, name: &str) -> Result<WalletLoaded, ClientError> {
        self.call_typed("unloadwallet", vec![json!(name)]).await
    }

    /// `sendtoaddress <address> <amount> ...`: pay one recipient; returns the txid. Fees are
    /// ZIP-317 (never settable), so none of Bitcoin Core's fee knobs are offered.
    pub async fn send_to_address(
        &self,
        address: &str,
        amount: Amount,
        opts: &SendToAddressOptions,
    ) -> Result<String, ClientError> {
        let params = Self::positional(vec![
            Some(json!(address)),
            Some(serde_json::to_value(amount).expect("amount serializes")),
            opts.comment.as_ref().map(|c| json!(c)),
            opts.comment_to.as_ref().map(|c| json!(c)),
            None, // subtractfeefromamount (rejected when engaged)
            None, // replaceable
            None, // conf_target
            None, // estimate_mode
            None, // avoid_reuse
            None, // fee_rate (rejected when engaged)
            None, // verbose
            opts.memo.as_ref().map(|m| json!(m)),
        ]);
        self.call_typed("sendtoaddress", params).await
    }

    /// `sendmany "" {address: amount, ...}`: pay several recipients in one transaction
    /// (one ZIP-317 fee, one anchor); returns the txid.
    pub async fn send_many(
        &self,
        amounts: &BTreeMap<String, Amount>,
    ) -> Result<String, ClientError> {
        let obj: serde_json::Map<String, Value> = amounts
            .iter()
            .map(|(addr, amt)| {
                (
                    addr.clone(),
                    serde_json::to_value(*amt).expect("amount serializes"),
                )
            })
            .collect();
        self.call_typed("sendmany", vec![json!(""), Value::Object(obj)])
            .await
    }

    /// `walletpassphrase <passphrase> <timeout_secs>`: unlock a passphrase-encrypted wallet.
    pub async fn wallet_passphrase(
        &self,
        passphrase: &str,
        timeout_secs: i64,
    ) -> Result<(), ClientError> {
        self.call_typed(
            "walletpassphrase",
            vec![json!(passphrase), json!(timeout_secs)],
        )
        .await
    }

    /// `walletlock`: drop the decrypted seed immediately.
    pub async fn wallet_lock(&self) -> Result<(), ClientError> {
        self.call_typed("walletlock", vec![]).await
    }

    /// `z_sendmany <fromaddress> [recipients] ( minconf null privacyPolicy )`: zcashd's
    /// asynchronous send; returns the opid immediately. `from_address` is input-side coin
    /// control (own shielded/unified address, own t-address, or `ANY_TADDR`); an explicit fee
    /// is never offered (ZIP-317).
    pub async fn z_send_many(
        &self,
        from_address: &str,
        recipients: &[ZRecipient],
        minconf: Option<u32>,
        privacy_policy: Option<&str>,
    ) -> Result<String, ClientError> {
        let params = Self::positional(vec![
            Some(json!(from_address)),
            Some(serde_json::to_value(recipients).expect("recipients serialize")),
            minconf.map(|m| json!(m)),
            None, // fee: ZIP-317 only; an explicit fee is rejected on the wire
            privacy_policy.map(|p| json!(p)),
        ]);
        self.call_typed("z_sendmany", params).await
    }

    /// `z_shieldcoinbase <fromaddress|*> <toaddress> ( null limit memo privacyPolicy )`:
    /// sweep mature transparent coinbase into a shielded address; the prove/broadcast runs
    /// under the returned opid.
    pub async fn z_shield_coinbase(
        &self,
        from_address: &str,
        to_address: &str,
        limit: Option<u64>,
        memo: Option<&str>,
        privacy_policy: Option<&str>,
    ) -> Result<ZShieldCoinbase, ClientError> {
        let params = Self::positional(vec![
            Some(json!(from_address)),
            Some(json!(to_address)),
            None, // fee: ZIP-317 only
            limit.map(|l| json!(l)),
            memo.map(|m| json!(m)),
            privacy_policy.map(|p| json!(p)),
        ]);
        self.call_typed("z_shieldcoinbase", params).await
    }

    /// `z_mergetoaddress [fromaddresses] <toaddress> ( null transparent_limit shielded_limit
    /// memo privacyPolicy )`: zcashd's amountless consolidation sweep - merge many UTXOs
    /// and/or notes into ONE output at `to_address`, paying `inputs - fee` with no change.
    /// Sources are one class per call (`ANY_TADDR` / wallet t-addresses, or `ANY_SAPLING` /
    /// `ANY_ORCHARD` / a wallet shielded address); the privacy ladder gates the revealing
    /// shapes as for `z_sendmany`. Returns the selection stats plus the tracking opid; repeat
    /// while the `remaining*` figures are non-zero. An explicit fee is never offered (ZIP-317).
    pub async fn z_merge_to_address(
        &self,
        from_addresses: &[&str],
        to_address: &str,
        transparent_limit: Option<u64>,
        shielded_limit: Option<u64>,
        memo: Option<&str>,
        privacy_policy: Option<&str>,
    ) -> Result<ZMergeToAddress, ClientError> {
        let params = Self::positional(vec![
            Some(json!(from_addresses)),
            Some(json!(to_address)),
            None, // fee: ZIP-317 only; an explicit fee is rejected on the wire
            transparent_limit.map(|l| json!(l)),
            shielded_limit.map(|l| json!(l)),
            memo.map(|m| json!(m)),
            privacy_policy.map(|p| json!(p)),
        ]);
        self.call_typed("z_mergetoaddress", params).await
    }

    /// `z_getoperationstatus ( [opids] )`: status objects, non-destructive.
    pub async fn z_get_operation_status(
        &self,
        opids: Option<&[&str]>,
    ) -> Result<Vec<Operation>, ClientError> {
        let params = Self::positional(vec![opids.map(|ids| json!(ids))]);
        self.call_typed("z_getoperationstatus", params).await
    }

    /// `z_getoperationresult ( [opids] )`: finished operations only, and DESTRUCTIVE - each
    /// returned result is reaped (zcashd semantics).
    pub async fn z_get_operation_result(
        &self,
        opids: Option<&[&str]>,
    ) -> Result<Vec<Operation>, ClientError> {
        let params = Self::positional(vec![opids.map(|ids| json!(ids))]);
        self.call_typed("z_getoperationresult", params).await
    }

    /// `z_listoperationids ( status )`: this wallet's operation ids, optionally filtered by
    /// status string.
    pub async fn z_list_operation_ids(
        &self,
        status: Option<&str>,
    ) -> Result<Vec<String>, ClientError> {
        let params = Self::positional(vec![status.map(|s| json!(s))]);
        self.call_typed("z_listoperationids", params).await
    }

    /// `z_validateaddress <address>`: validity, kind and ownership for any address.
    ///
    /// Unlike zcashd's, this answers for transparent addresses too rather than reporting them
    /// invalid; `address_type` names the kind.
    pub async fn z_validate_address(&self, address: &str) -> Result<ZValidateAddress, ClientError> {
        self.call_typed("z_validateaddress", vec![json!(address)])
            .await
    }

    /// `z_listunifiedreceivers <unified_address>`: the address taken apart into its receivers,
    /// each re-encoded on its own - the strings history reports for outputs paid to it.
    pub async fn z_list_unified_receivers(
        &self,
        address: &str,
    ) -> Result<ZListUnifiedReceivers, ClientError> {
        self.call_typed("z_listunifiedreceivers", vec![json!(address)])
            .await
    }

    /// `z_waitforoperation <opid> ( timeout_secs )`: block until the operation finishes.
    /// Timeout in SECONDS (unlike the `waitfor*` family's milliseconds): `0` is an immediate
    /// single-operation read, and `None` waits the server-side default (clamped to 3600).
    /// See [`WaitedOperation`] for the timeout-vs-failure distinction.
    pub async fn z_wait_for_operation(
        &self,
        opid: &str,
        timeout_secs: Option<u64>,
    ) -> Result<WaitedOperation, ClientError> {
        let params = Self::positional(vec![Some(json!(opid)), timeout_secs.map(|t| json!(t))]);
        self.call_typed("z_waitforoperation", params).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture from a funded regtest wallet's `getbalances` (post-funding, pre-send).
    #[test]
    fn balances_decode() {
        let v = serde_json::json!({
            "mine": {
                "trusted": 5.00000000,
                "untrusted_pending": 0.12500000,
                "immature": 0.00000000,
                "coinbase": 0.00000000,
            },
            "lastprocessedblock": { "hash": "ab".repeat(32), "height": 120 },
        });
        let b: Balances = serde_json::from_value(v).unwrap();
        assert_eq!(b.mine.trusted.zatoshis(), 500_000_000);
        assert_eq!(b.mine.untrusted_pending.zatoshis(), 12_500_000);
        assert_eq!(b.lastprocessedblock.unwrap().height, 120);
    }

    /// Fixtures for both `scanning` shapes and the optional blocks of `getwalletinfo`
    /// (encrypted + transparent-enabled vs the plain default).
    #[test]
    fn wallet_info_decodes_both_shapes() {
        let scanning = serde_json::json!({
            "walletname": "default",
            "walletversion": 169900,
            "format": "sqlite",
            "balance": 1.00000000,
            "unconfirmed_balance": 0.00000000,
            "immature_balance": 0.00000000,
            "txcount": 3,
            "keypoolsize": 1,
            "keypoolsize_hd_internal": 0,
            "paytxfee": 0.00000000,
            "private_keys_enabled": true,
            "avoid_reuse": false,
            "scanning": { "duration": 0, "progress": 0.25, "pending_enhancements": 42 },
            "enhanced_through": 118,
            "descriptors": false,
            "unlocked_until": 0,
            "transparent": {
                "enabled": true,
                "default": false,
                "gap_limit": 20,
                "coinbase_balance": 0.00000000,
                "recovery_horizon": 20,
                "lookahead_from": 1,
                "lookahead_through": 20,
                "restorable": true,
            },
        });
        let w: WalletInfo = serde_json::from_value(scanning).unwrap();
        assert!(w.scanning.is_scanning());
        assert_eq!(w.scanning.pending_enhancements(), 42);
        assert!(
            matches!(
                w.scanning,
                Scanning::Active {
                    height: None,
                    tip: None,
                    ..
                }
            ),
            "a Zcash scan carries no Bitcoin heights"
        );
        assert!(
            w.mempool_feed.is_none(),
            "a Zcash wallet carries no mempool feed"
        );
        assert_eq!(w.enhanced_through, Some(118));
        let t = w.transparent.unwrap();
        assert!(t.restorable.unwrap());
        assert!(!t.is_default);
        assert_eq!(w.unlocked_until, Some(0));

        let idle = serde_json::json!({
            "walletname": "default",
            "walletversion": 169900,
            "format": "sqlite",
            "balance": 0.00000000,
            "unconfirmed_balance": 0.00000000,
            "immature_balance": 0.00000000,
            "txcount": 0,
            "keypoolsize": 1,
            "keypoolsize_hd_internal": 0,
            "paytxfee": 0.00000000,
            "private_keys_enabled": true,
            "avoid_reuse": false,
            "scanning": false,
            "descriptors": false,
        });
        let w: WalletInfo = serde_json::from_value(idle).unwrap();
        assert!(!w.scanning.is_scanning());
        assert!(w.transparent.is_none() && w.unlocked_until.is_none());
        assert!(
            w.recovery.is_none(),
            "a Zcash wallet carries no Bitcoin recovery block"
        );
        assert!(
            w.send_gate.is_none(),
            "a Zcash wallet carries no send gate block"
        );
        // Fixture: the Bitcoin handler's `recovery` block after `getnewaddress` went past
        // the horizon.
        let bitcoin = serde_json::json!({
            "walletname": "btc",
            "walletversion": 169900,
            "format": "sqlite",
            "balance": 0.00000000,
            "unconfirmed_balance": 0.00000000,
            "immature_balance": 0.00000000,
            "txcount": 0,
            "keypoolsize": 1,
            "keypoolsize_hd_internal": 0,
            "paytxfee": 0.00000000,
            "private_keys_enabled": true,
            "avoid_reuse": false,
            "scanning": { "duration": 30, "progress": 0.25, "height": 1050, "tip": 1200 },
            "descriptors": true,
            "recovery": {
                "initial_scan": 30,
                "lookahead": 25,
                "horizon": 54,
                "issued_through": 55,
                "restorable": false,
            },
            "send_gate": {
                "open": false,
                "reason": "refusing to spend: this kyoto wallet's database may be missing unconfirmed sends an earlier instance of the same seed made",
                "history": "unverified",
                "allow_sends_without_mempool_view": false,
            },
            "mempool_feed": {
                "state": "connected",
                "source": "p2p",
                "endpoint": "p2p://127.0.0.1:48444",
                "last_delta": 1_793_000_000,
                "deltas": 12,
                "matched": 1,
                "dropped": 0,
                "snapshot_applied": false,
                "snapshot_progress": {
                    "announced": 120,
                    "pending": 20,
                    "requested_at": 1_793_000_000,
                    "elapsed": 10,
                    "window": 30,
                },
                "peer_bloom": true,
            },
            "spend_policy": {
                "allow_recipients": 2,
                "max_per_transaction": 0.30000000,
                "max_per_day": null,
                "window_blocks": 144,
                "spent_in_window": 0.12500000,
                "remaining_in_window": null,
            },
            "coin": "bitcoin",
        });
        let w: WalletInfo = serde_json::from_value(bitcoin).unwrap();
        let p = w.spend_policy.as_ref().expect("the policy block decodes");
        assert_eq!(p.allow_recipients, Some(2));
        assert_eq!(
            p.max_per_transaction.map(|a| a.base_units()),
            Some(30_000_000)
        );
        assert!(p.max_per_day.is_none() && p.remaining_in_window.is_none());
        assert_eq!(
            (p.window_blocks, p.spent_in_window.base_units()),
            (144, 12_500_000)
        );
        // The Bitcoin catch-up's two heights ride the `Active` variant.
        match &w.scanning {
            Scanning::Active {
                progress,
                height,
                tip,
                pending_enhancements,
                ..
            } => {
                assert_eq!(*progress, 0.25);
                assert_eq!((*height, *tip), (Some(1050), Some(1200)));
                assert_eq!(*pending_enhancements, 0, "a Bitcoin wallet has no backlog");
            }
            Scanning::Idle(_) => panic!("a syncing wallet decodes as Active"),
        }
        let feed = w
            .mempool_feed
            .as_ref()
            .expect("a Bitcoin wallet reports its feed");
        assert_eq!(feed.state, "connected");
        assert_eq!(feed.snapshot_applied, Some(false));
        let snapshot = feed
            .snapshot_progress
            .as_ref()
            .expect("a snapshot in progress");
        assert_eq!((snapshot.announced, snapshot.pending), (120, 20));
        assert_eq!((snapshot.elapsed, snapshot.window), (10, 30));
        assert_eq!(feed.peer_bloom, Some(true));
        let r = w.recovery.unwrap();
        assert_eq!((r.initial_scan, r.lookahead, r.horizon), (30, 25, 54));
        assert_eq!(r.issued_through, Some(55));
        assert!(!r.restorable);
        let g = w
            .send_gate
            .as_ref()
            .expect("a Bitcoin wallet reports its send gate");
        assert!(!g.open && !g.allow_sends_without_mempool_view);
        assert_eq!(g.history, "unverified");
        assert!(g
            .reason
            .as_deref()
            .unwrap_or("")
            .starts_with("refusing to spend"));
        assert!(
            w.import_error.is_none(),
            "a healthy wallet carries no import failure, and the key is absent rather than empty"
        );
        assert!(w.unlocked_until.is_none(), "an unencrypted wallet omits it");

        // Fixture: the Bitcoin handler on a passphrase-encrypted wallet unlocked by
        // `walletpassphrase` - Core's `unlocked_until`, the unix time the unlock expires.
        let encrypted = serde_json::json!({
            "walletname": "btc",
            "walletversion": 169900,
            "format": "sqlite",
            "balance": 0.00100000,
            "unconfirmed_balance": 0.00000000,
            "immature_balance": 0.00000000,
            "txcount": 1,
            "keypoolsize": 1,
            "keypoolsize_hd_internal": 0,
            "paytxfee": 0.00000000,
            "private_keys_enabled": true,
            "avoid_reuse": false,
            "scanning": false,
            "descriptors": true,
            "recovery": {
                "initial_scan": 0,
                "lookahead": 25,
                "horizon": 24,
                "issued_through": 0,
                "restorable": true,
            },
            "coin": "bitcoin",
            "unlocked_until": 1_793_000_000,
            "mempool_feed": { "state": "disabled" },
        });
        let w: WalletInfo = serde_json::from_value(encrypted).unwrap();
        assert_eq!(w.unlocked_until, Some(1_793_000_000));
        assert!(w.private_keys_enabled);
        let feed = w.mempool_feed.unwrap();
        assert_eq!(feed.state, "disabled");
        assert!(feed.snapshot_applied.is_none() && feed.snapshot_progress.is_none());
    }

    /// `listwalletdir`'s `warnings` names fleet manifests the daemon could not read, so those
    /// wallets are listed but not served. The key is absent when there are none, which is the
    /// common case and the reason it needs a default rather than being required.
    #[test]
    fn wallet_dir_decodes_with_and_without_warnings() {
        let healthy: WalletDir = serde_json::from_value(serde_json::json!({
            "wallets": [{ "name": "default" }, { "name": "view-1" }],
        }))
        .unwrap();
        assert_eq!(healthy.wallets.len(), 2);
        assert!(healthy.warnings.is_empty());

        let skipped: WalletDir = serde_json::from_value(serde_json::json!({
            "wallets": [{ "name": "default" }],
            "warnings": ["/data/wallets.d/view-2.toml: invalid ufvk"],
        }))
        .unwrap();
        assert_eq!(skipped.warnings.len(), 1);
        assert!(skipped.warnings[0].contains("view-2"));
    }

    /// Fixture shaped like `regtest_funded`'s memo receive: a mined receive entry with the
    /// memo extensions, plus an unmined send entry carrying `trusted` and `fee`.
    #[test]
    fn transaction_entries_decode() {
        let mined_receive = serde_json::json!({
            "address": "utest1...",
            "category": "receive",
            "amount": 1.25000000,
            "label": "",
            "vout": 0,
            "confirmations": 3,
            "txid": "ab".repeat(32),
            "bip125-replaceable": "no",
            "memo": "f600",
            "memoStr": "hello",
            "blockhash": "cd".repeat(32),
            "blockheight": 100,
            "blockindex": 1,
            "blocktime": 1_723_000_000i64,
            "walletconflicts": [],
            "time": 1_723_000_000i64,
            "timereceived": 1_723_000_000i64,
        });
        let e: TransactionEntry = serde_json::from_value(mined_receive).unwrap();
        assert_eq!(e.amount.zatoshis(), 125_000_000);
        assert_eq!(e.memo_str.as_deref(), Some("hello"));
        assert_eq!(e.blockheight, Some(100));

        let unmined_send = serde_json::json!({
            "address": "tmGqwWtL7RsbxikDSN26gsbicxVr2xJNe86",
            "category": "send",
            "amount": -0.50010000,
            "label": "",
            "vout": 0,
            "confirmations": 0,
            "txid": "ef".repeat(32),
            "bip125-replaceable": "no",
            "abandoned": false,
            "fee": -0.00010000,
            "trusted": true,
            "walletconflicts": [],
            "time": 1_723_000_050i64,
            "timereceived": 1_723_000_050i64,
        });
        let e: TransactionEntry = serde_json::from_value(unmined_send).unwrap();
        assert_eq!(e.amount.zatoshis(), -50_010_000);
        assert_eq!(e.fee.unwrap().zatoshis(), -10_000);
        assert_eq!(e.trusted, Some(true));
        assert!(e.blockheight.is_none());
    }

    /// Fixture from a shielded `listunspent` entry (ironwood note) and a transparent
    /// coinbase one.
    /// Fixture: the shape `rpc/btc_methods.rs::listdescriptors` emits for a testnet4 wallet
    /// (descriptor strings abbreviated; the field set is what matters).
    #[test]
    fn descriptors_decode() {
        let v = serde_json::json!({
            "wallet_name": "btc",
            "descriptors": [
                { "desc": "wpkh([d34db33f/84'/1'/0']tpubDC.../0/*)#abcd1234", "timestamp": 0,
                  "active": true, "internal": false, "range": [0, 32], "next": 7, "next_index": 7 },
                { "desc": "wpkh([d34db33f/84'/1'/0']tpubDC.../1/*)#efgh5678", "timestamp": 0,
                  "active": true, "internal": true, "range": [0, 26], "next": 1, "next_index": 1 },
            ],
        });
        let d: Descriptors = serde_json::from_value(v).unwrap();
        assert_eq!(d.wallet_name, "btc");
        assert_eq!(d.descriptors.len(), 2);
        assert!(!d.descriptors[0].internal && d.descriptors[1].internal);
        assert_eq!(d.descriptors[0].next_index, 7);
        assert_eq!(d.descriptors[0].range, vec![0, 32]);
        // The Bitcoin extension on `listreceivedbyaddress` decodes, and its absence (the
        // Zcash handler's shape) is tolerated.
        let with: ReceivedByAddress = serde_json::from_value(serde_json::json!({
            "address": "tb1q...", "amount": 0.5, "confirmations": 3, "label": "",
            "txids": ["ab"], "address_index": 6
        }))
        .unwrap();
        assert_eq!(with.address_index, Some(6));
        let without: ReceivedByAddress = serde_json::from_value(serde_json::json!({
            "address": "u1...", "amount": 0.5, "confirmations": 3, "label": "", "txids": []
        }))
        .unwrap();
        assert_eq!(without.address_index, None);
    }

    /// Fixture: the shape `rpc/btc_methods.rs::bumpfee` emits (Core's, fees in BTC).
    #[test]
    fn bumped_decodes() {
        let b: Bumped = serde_json::from_value(serde_json::json!({
            "txid": "cd".repeat(32), "origfee": 0.00000141, "fee": 0.00000846, "errors": []
        }))
        .unwrap();
        assert_eq!(b.origfee.zatoshis(), 141);
        assert_eq!(b.fee.zatoshis(), 846);
        assert!(b.errors.is_empty());
    }

    #[test]
    fn unspent_decodes() {
        let shielded = serde_json::json!({
            "txid": "ab".repeat(32),
            "vout": 0,
            "address": "utest1...",
            "amount": 2.00000000,
            "confirmations": 5,
            "spendable": true,
            "solvable": true,
            "safe": true,
            "pool": "ironwood",
        });
        let u: Unspent = serde_json::from_value(shielded).unwrap();
        assert_eq!(u.pool, "ironwood");
        assert!(u.generated.is_none());

        let coinbase = serde_json::json!({
            "txid": "cd".repeat(32),
            "vout": 0,
            "address": "tmGqwWtL7RsbxikDSN26gsbicxVr2xJNe86",
            "amount": 6.25000000,
            "confirmations": 101,
            "spendable": true,
            "solvable": true,
            "safe": true,
            "pool": "transparent",
            "generated": true,
        });
        let u: Unspent = serde_json::from_value(coinbase).unwrap();
        assert_eq!(u.generated, Some(true));
    }

    /// Operation status fixtures: executing, success (with result + execution_secs), and
    /// failed (the send's own -6 in `error`) - plus the z_waitforoperation timeout shape.
    #[test]
    fn operations_decode() {
        let executing = serde_json::json!({
            "id": "opid-11111111-2222-3333-4444-555555555555",
            "status": "executing",
            "creation_time": 1_723_000_000u64,
            "method": "z_sendmany",
        });
        let op: Operation = serde_json::from_value(executing).unwrap();
        assert_eq!(op.status, OperationState::Executing);
        assert!(!op.status.is_finished());

        let success = serde_json::json!({
            "id": "opid-11111111-2222-3333-4444-555555555555",
            "status": "success",
            "creation_time": 1_723_000_000u64,
            "method": "z_sendmany",
            "result": { "txid": "ab".repeat(32) },
            "execution_secs": 2,
        });
        let op: Operation = serde_json::from_value(success).unwrap();
        assert!(op.status.is_finished());
        assert_eq!(op.result.unwrap().txid.len(), 64);

        let failed = serde_json::json!({
            "id": "opid-11111111-2222-3333-4444-555555555555",
            "status": "failed",
            "creation_time": 1_723_000_000u64,
            "error": { "code": -6, "message": "Insufficient funds: 0 spendable" },
        });
        let op: Operation = serde_json::from_value(failed).unwrap();
        assert_eq!(op.error.as_ref().unwrap().code, -6);

        // A timed-out wait: finished=false with a non-terminal status, not an error.
        let waited = serde_json::json!({
            "finished": false,
            "id": "opid-11111111-2222-3333-4444-555555555555",
            "status": "executing",
            "creation_time": 1_723_000_000u64,
        });
        let w: WaitedOperation = serde_json::from_value(waited).unwrap();
        assert!(!w.finished);
        assert!(!w.status.is_finished());
    }

    /// Fixture from `regtest_coinbase`'s shield step.
    #[test]
    fn shield_coinbase_decodes() {
        let v = serde_json::json!({
            "remainingUTXOs": 15,
            "remainingValue": 93.75000000,
            "shieldingUTXOs": 5,
            "shieldingValue": 31.25000000,
            "opid": "opid-11111111-2222-3333-4444-555555555555",
        });
        let s: ZShieldCoinbase = serde_json::from_value(v).unwrap();
        assert_eq!(s.shielding_utxos, 5);
        assert_eq!(s.shielding_value.zatoshis(), 3_125_000_000);
    }

    /// Fixture shaped like a transparent-source `z_mergetoaddress` sweep: the merging side
    /// carries the selected UTXOs, the shielded counters are zero, and the `remaining*`
    /// figures are what a follow-up call would pick up.
    #[test]
    fn merge_to_address_decodes() {
        let v = serde_json::json!({
            "remainingUTXOs": 3,
            "remainingTransparentValue": 0.30000000,
            "remainingNotes": 0,
            "remainingShieldedValue": 0.00000000,
            "mergingUTXOs": 50,
            "mergingTransparentValue": 5.00000000,
            "mergingNotes": 0,
            "mergingShieldedValue": 0.00000000,
            "opid": "opid-11111111-2222-3333-4444-555555555555",
        });
        let m: ZMergeToAddress = serde_json::from_value(v).unwrap();
        assert_eq!(m.merging_utxos, 50);
        assert_eq!(m.merging_transparent_value.zatoshis(), 500_000_000);
        assert_eq!(m.remaining_utxos, 3);
        assert_eq!(m.remaining_transparent_value.zatoshis(), 30_000_000);
        assert_eq!(m.merging_notes, 0);
        assert!(m.opid.starts_with("opid-"));
    }

    /// ZRecipient serializes in z_sendmany's wire shape, amount as the exact 8-dp number.
    #[test]
    fn z_recipient_serializes() {
        let r = ZRecipient {
            address: "utest1x".into(),
            amount: Amount::from_zatoshis(150_000_000),
            memo: None,
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"address":"utest1x","amount":1.50000000}"#
        );
        let r = ZRecipient {
            memo: Some("f600".into()),
            ..r
        };
        assert!(serde_json::to_string(&r)
            .unwrap()
            .contains("\"memo\":\"f600\""));
    }
}

#[cfg(test)]
mod z_list_unified_receivers_tests {
    use super::ZListUnifiedReceivers;

    /// Fixture from `address::tests::unified_receivers_are_the_strings_history_reports`: a
    /// three-receiver address yields all three keys; a single-receiver one yields only its own.
    #[test]
    fn z_list_unified_receivers_decodes_partial_shapes() {
        let full = serde_json::json!({
            "p2pkh": "tmGqwWtL7RsbxikDSN26gsbicxVr2xJNe86",
            "sapling": "ztestsapling1...",
            "orchard": "utest1...",
        });
        let v: ZListUnifiedReceivers = serde_json::from_value(full).unwrap();
        assert!(v.p2pkh.is_some() && v.sapling.is_some() && v.orchard.is_some());
        assert!(v.p2sh.is_none());

        let orchard_only = serde_json::json!({ "orchard": "utest1..." });
        let v: ZListUnifiedReceivers = serde_json::from_value(orchard_only).unwrap();
        assert!(v.orchard.is_some());
        assert!(v.p2pkh.is_none() && v.sapling.is_none());
    }
}

#[cfg(test)]
mod z_validate_address_tests {
    use super::ZValidateAddress;

    /// Fixtures from `wallet_methods::tests::z_validateaddress_reports_kind_and_ownership`,
    /// which builds them through the handler's own response builder.
    #[test]
    fn z_validate_address_decodes_both_shapes() {
        let valid = serde_json::json!({
            "isvalid": true,
            "address": "tmGqwWtL7RsbxikDSN26gsbicxVr2xJNe86",
            "address_type": "p2pkh",
            "ismine": false,
        });
        let v: ZValidateAddress = serde_json::from_value(valid).unwrap();
        assert!(v.isvalid);
        assert_eq!(v.address_type.as_deref(), Some("p2pkh"));
        assert_eq!(v.ismine, Some(false));
        assert!(
            v.receivers.is_none(),
            "a bare address carries no receiver list"
        );

        let unified = serde_json::json!({
            "isvalid": true,
            "address": "utest1...",
            "address_type": "unified",
            "ismine": true,
            "receivers": ["p2pkh", "orchard"],
        });
        let v: ZValidateAddress = serde_json::from_value(unified).unwrap();
        assert_eq!(
            v.receivers.as_deref(),
            Some(&["p2pkh".to_string(), "orchard".to_string()][..])
        );

        let invalid = serde_json::json!({ "isvalid": false });
        let v: ZValidateAddress = serde_json::from_value(invalid).unwrap();
        assert!(!v.isvalid);
        assert!(v.address.is_none() && v.ismine.is_none());
    }
}
