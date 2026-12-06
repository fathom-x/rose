//! The Bitcoin fleet: many watch-only BIP 84 wallets served by one actor over one upstream.
//!
//! **Experimental, and off unless `[fleet.bitcoin] enabled` says otherwise.** The manifest
//! format, the `[fleet.bitcoin]` keys and the wallet-management RPCs may change in a patch
//! release.
//!
//! Each member is defined by a manifest, `<manifest_dir>/<name>.toml`, holding its account xpub
//! and birthday (see [`BtcFleetManifest`]). A member is a plain `bdk_wallet::Wallet` built from
//! the xpub's public descriptors. Every member lives in one actor ([`FleetActor`]) that holds
//! one upstream connection. Over bitcoind that is one block emitter, one mempool pass and one
//! fee source: each block is applied to every member it concerns, and each mempool pass is
//! offered to every member, BDK keeping only what is relevant to each. Over kyoto it is one
//! light client built with every member's wallet: it matches filters against the union of
//! their scripts and delivers one update per member, and one `[mempool]` feed shows 0-conf
//! payments. A walk below the tip delivers every [`FLEET_RELOAD_AFTER_BLOCKS`] blocks, after
//! which the members reload and the client is rebuilt from their new tips, so a long walk
//! never holds more than that many checkpoints per member. The members' changesets go to one
//! database
//! ([`FleetStore`]), thinned as they are written and again when they load, so neither the
//! database nor a member's in-memory chain grows with every block seen.
//!
//! A member is identified everywhere but the RPC route by its external descriptor's id, so
//! renaming a manifest renames the wallet without touching its data, and a row whose id matches
//! no manifest is an orphan, purged at start unless some manifest could not be read (a torn
//! manifest must never cost its wallet's data).
//!
//! Over kyoto a fresh member scans from the recovery floor below its birthday (the shipped
//! per-day table, or the network's floor); unlike a configured wallet it resolves no birthday
//! anchor. A member that reveals addresses past what the client watched is owed a rescan,
//! recorded in the store until the rebuilt client completes it. Fee estimates come from the
//! peer tier alone (`[fees] peer_median`), and a member does not relay `sendrawtransaction`.
//!
//! **Known limitation.** One connection serves every member, so a member admitted with a
//! birthday far below the others' tip makes the connection walk from that birthday, and every
//! member reports `syncing` until the walk reaches the tip. `createwallet` warns when a new
//! member's birthday is more than [`DEEP_BIRTHDAY_WARN_BLOCKS`] below the fleet's tip.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use bdk_wallet::bitcoin::{Transaction, Txid};
use bdk_wallet::chain::DescriptorExt as _;
use bdk_wallet::descriptor::IntoWalletDescriptor as _;
use bdk_wallet::{KeychainKind, Update, Wallet};
use serde::Deserialize;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, info, info_span, warn, Instrument as _};

use crate::backoff::Backoff;
use crate::btc::actor::{
    address_info, bitcoind_fee_estimate, get_transaction, received_by_address,
    seen_after_conflicts, since_block, status_of, tx_history, unix_now, wallet_descriptors,
    BitcoindEmitter, BtcCommand, BtcConnState, BtcSyncStatus, BtcWalletHandle, MempoolPass,
    ScanProgress, SendGateStatus, WalletReads, COMMAND_BUFFER, DEFAULT_LOOKAHEAD,
    SYNC_BLOCKS_PER_PASS,
};
use crate::btc::chain::{BitcoindRpc, BroadcastError, BtcEndpoint};
use crate::btc::fleet_store::{
    chain_heights, has_wallet_content, thin_for_write, FleetStore, FLEET_DENSE_TIP_BLOCKS,
};
use crate::btc::keys::{self, AccountKeys};
use crate::btc::kyoto::{KyotoFailure, KyotoFleetConn, ScanKind, ScriptWatch, SharedFeeSamples};
use crate::btc::mempool_feed::{FeedEvent, MempoolFeed};
use crate::coin::BitcoinNetwork;
use crate::config::MempoolConfig;
use crate::error::{codes, RpcError};
use crate::manifest::SkippedManifest;
use crate::wallet::{CoinWallet, WalletRegistry};

/// A chain-only change is written once the member's tip crosses a multiple of this many blocks
/// (and at shutdown); anything else a block brings (a transaction, a revealed index) is written
/// at once. A crash loses at most this much chain progress, which the next connection re-scans.
pub const FLEET_FLUSH_EVERY_BLOCKS: u32 = 144;

/// Once any member's tip has moved this many blocks since its last load, every member is
/// written out and reloaded through the thinning load path, which bounds each member's
/// in-memory chain (one checkpoint per block while running).
pub const FLEET_RELOAD_AFTER_BLOCKS: u32 = 4_320;

/// The fewest blocks a kyoto batch covers when it is a segment of a walk rather than the
/// tip: [`FLEET_RELOAD_AFTER_BLOCKS`] less a margin for the blocks a reorg makes the client
/// scan twice.
const FLEET_SEGMENT_MIN_BLOCKS: u32 = FLEET_RELOAD_AFTER_BLOCKS - 64;

/// How long one pass applies blocks before the actor returns to its command queue. A block
/// is applied to every member it concerns, so a pass counted in blocks alone
/// ([`SYNC_BLOCKS_PER_PASS`]) would hold every member's reads for minutes on a full fleet.
const FLEET_PASS_BUDGET: Duration = Duration::from_secs(2);

/// `createwallet` warns when a new member's birthday sits more than this far below the fleet's
/// tip: the one connection then walks back from it, and every member waits.
pub const DEEP_BIRTHDAY_WARN_BLOCKS: u32 = 1_000;

/// The send gate's reason on a fleet member: it has nothing to send from.
const WATCH_ONLY_GATE: &str = "watch-only fleet member: sends are made from the spending wallet";

/// A manifest file's contents. `deny_unknown_fields`: a mistyped key is a wallet that would
/// silently not be what the operator meant.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    /// The BIP 84 account xpub, as `rose init --xpub` takes it.
    xpub: String,
    /// The height to scan from. Required, as in the Zcash fleet: a default would silently pick
    /// a full-chain scan or a tip-only scan that misses the wallet's funds.
    birthday: u32,
    lookahead: Option<u32>,
    initial_scan: Option<u32>,
}

/// One Bitcoin fleet member's manifest: the wallet name (the file stem) and its key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtcFleetManifest {
    pub name: String,
    /// The account xpub (`[fingerprint/84'/coin'/0']xpub...` or a bare xpub).
    pub xpub: String,
    /// The birthday height: where the member's scan starts.
    pub birthday: u32,
    /// The member's lookahead; `None` is [`DEFAULT_LOOKAHEAD`].
    pub lookahead: Option<u32>,
    /// The member's recovery floor (external indexes revealed at first load); `None` is 0.
    pub initial_scan: Option<u32>,
}

impl BtcFleetManifest {
    /// The account keys the xpub decodes to on `network`.
    pub fn keys(&self, network: BitcoinNetwork) -> anyhow::Result<AccountKeys> {
        AccountKeys::from_xpub(&self.xpub, network)
    }

    /// The member's id: its external descriptor's id, in hex.
    pub fn member_id(&self, network: BitcoinNetwork) -> anyhow::Result<String> {
        member_id(&self.keys(network)?)
    }

    fn lookahead(&self) -> u32 {
        self.lookahead.unwrap_or(DEFAULT_LOOKAHEAD)
    }

    fn render(&self) -> String {
        let mut body = format!(
            "# Written by rose createwallet.\nxpub = \"{}\"\nbirthday = {}\n",
            self.xpub, self.birthday
        );
        if let Some(lookahead) = self.lookahead {
            body.push_str(&format!("lookahead = {lookahead}\n"));
        }
        if let Some(initial_scan) = self.initial_scan {
            body.push_str(&format!("initial_scan = {initial_scan}\n"));
        }
        body
    }
}

/// The id a member's rows carry in the store: the external descriptor's id, in hex.
fn member_id(keys: &AccountKeys) -> anyhow::Result<String> {
    let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
    let (descriptor, _) = keys
        .descriptor(KeychainKind::External)
        .into_wallet_descriptor(&secp, keys.network.into())
        .map_err(|e| anyhow::anyhow!("build the member's descriptor: {e}"))?;
    Ok(descriptor.descriptor_id().to_string())
}

/// Read every manifest in `dir`, in name order, plus the ones that could not be read (an
/// unparseable file, or an xpub that does not decode for `network`: each is skipped and
/// reported, as the Zcash fleet does). Two manifests holding the same xpub are fatal: one
/// wallet would answer at two names, and which one owns the rows is ambiguous.
pub fn load_manifests(
    dir: &Path,
    network: BitcoinNetwork,
) -> anyhow::Result<(Vec<BtcFleetManifest>, Vec<SkippedManifest>)> {
    let (mut manifests, skipped) = crate::manifest::read_manifest_dir(dir, |path, name| {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading fleet manifest {}", path.display()))?;
        let file: ManifestFile = toml::from_str(&text)
            .with_context(|| format!("parsing fleet manifest {}", path.display()))?;
        let manifest = BtcFleetManifest {
            name,
            xpub: file.xpub,
            birthday: file.birthday,
            lookahead: file.lookahead,
            initial_scan: file.initial_scan,
        };
        let id = manifest
            .member_id(network)
            .with_context(|| format!("fleet manifest {}", path.display()))?;
        Ok((manifest, id))
    })?;
    manifests.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    let mut by_id: HashMap<&str, &str> = HashMap::new();
    for (manifest, id) in &manifests {
        if let Some(other) = by_id.insert(id, &manifest.name) {
            anyhow::bail!(
                "fleet manifests '{other}' and '{}' in {} hold the same xpub: one wallet \
                 cannot be served at two names. Remove one of them.",
                manifest.name,
                dir.display()
            );
        }
    }
    Ok((manifests.into_iter().map(|(m, _)| m).collect(), skipped))
}

/// Write one manifest into `manifest_dir`, atomically, refusing to overwrite an existing one.
pub fn write_manifest(manifest_dir: &Path, manifest: &BtcFleetManifest) -> anyhow::Result<()> {
    crate::manifest::write_manifest_atomic(manifest_dir, &manifest.name, &manifest.render())
}

/// What the fleet's actor is asked to do.
pub(crate) enum FleetCommand {
    /// A member's wallet command, exactly as a configured wallet's actor would get it.
    Member { member: usize, cmd: BtcCommand },
    /// Add a member at runtime (`createwallet`, or `loadwallet` of a new manifest).
    Admit {
        manifest: BtcFleetManifest,
        reply: oneshot::Sender<Result<Admitted, BtcOnboardError>>,
    },
}

/// A member the actor admitted: its handle, and how far its birthday sits below the fleet's
/// tip (for `createwallet`'s warning).
pub(crate) struct Admitted {
    handle: BtcWalletHandle,
    depth_below_tip: u32,
}

/// Why an onboarding request was refused.
#[derive(Debug)]
pub enum BtcOnboardError {
    /// The name is already served.
    NameTaken(String),
    /// The name cannot be addressed as `/wallet/<name>`.
    BadName(String),
    /// The xpub does not decode for this network, or another member holds it.
    BadKey(String),
    /// The fleet already serves `[fleet.bitcoin] max_members` wallets.
    Full(usize),
    /// Something failed while starting the member.
    Failed(String),
}

impl std::fmt::Display for BtcOnboardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BtcOnboardError::NameTaken(name) => {
                write!(f, "a wallet named '{name}' is already loaded")
            }
            BtcOnboardError::BadName(why) | BtcOnboardError::BadKey(why) => f.write_str(why),
            BtcOnboardError::Full(max) => write!(
                f,
                "the Bitcoin fleet already serves {max} wallets ([fleet.bitcoin] max_members)"
            ),
            BtcOnboardError::Failed(why) => f.write_str(why),
        }
    }
}

/// The running Bitcoin fleet, as the RPC layer sees it.
pub struct BtcFleet {
    manifest_dir: PathBuf,
    network: BitcoinNetwork,
    tx: mpsc::Sender<FleetCommand>,
    /// Every member the actor serves, by name, loaded into the registry or not
    /// (`unloadwallet` removes a name from the registry and nothing else).
    handles: std::sync::Mutex<BTreeMap<String, BtcWalletHandle>>,
    /// One onboarding at a time: the name check, the admit and the registry insert are one
    /// read-decide-act.
    onboarding: tokio::sync::Mutex<()>,
}

/// A successful onboarding: the member's handle, plus a warning for `createwallet` to return.
pub struct Onboarded {
    pub handle: BtcWalletHandle,
    pub warning: Option<String>,
}

impl BtcFleet {
    /// The manifest directory this fleet reads.
    pub fn manifest_dir(&self) -> &Path {
        &self.manifest_dir
    }

    /// The Bitcoin network the members are on.
    pub fn network(&self) -> BitcoinNetwork {
        self.network
    }

    /// The handle of the member called `name`, loaded or not.
    pub fn handle(&self, name: &str) -> Option<BtcWalletHandle> {
        self.lock_handles().get(name).cloned()
    }

    fn lock_handles(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, BtcWalletHandle>> {
        self.handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Serve `manifest`: reinsert a member the actor already holds (`loadwallet` after
    /// `unloadwallet`), or admit a new one. `write` writes its manifest first (`createwallet`);
    /// a failed admit removes the manifest it wrote.
    pub async fn onboard(
        &self,
        registry: &WalletRegistry,
        manifest: BtcFleetManifest,
        write: bool,
    ) -> Result<Onboarded, BtcOnboardError> {
        let _onboarding = self.onboarding.lock().await;
        if registry.contains(&manifest.name) {
            return Err(BtcOnboardError::NameTaken(manifest.name));
        }
        if let Err(e) =
            crate::manifest::check_wallet_name(&manifest.name, Path::new(&manifest.name))
        {
            return Err(BtcOnboardError::BadName(e.to_string()));
        }
        if !write {
            if let Some(handle) = self.handle(&manifest.name) {
                info!(wallet = %manifest.name, "reloaded a Bitcoin fleet member");
                registry.insert(CoinWallet::Bitcoin(handle.clone()));
                return Ok(Onboarded {
                    handle,
                    warning: None,
                });
            }
        }
        if self.handle(&manifest.name).is_some() {
            return Err(BtcOnboardError::NameTaken(manifest.name));
        }
        manifest
            .keys(self.network)
            .map_err(|e| BtcOnboardError::BadKey(format!("{e:#}")))?;
        if write {
            write_manifest(&self.manifest_dir, &manifest)
                .map_err(|e| BtcOnboardError::Failed(format!("{e:#}")))?;
        }
        let (reply, rx) = oneshot::channel();
        let admitted = match self
            .tx
            .send(FleetCommand::Admit {
                manifest: manifest.clone(),
                reply,
            })
            .await
        {
            Ok(()) => rx.await.unwrap_or_else(|_| {
                Err(BtcOnboardError::Failed(
                    "the fleet actor dropped the reply".into(),
                ))
            }),
            Err(_) => Err(BtcOnboardError::Failed(
                "the fleet actor is not running".into(),
            )),
        };
        match admitted {
            Ok(Admitted {
                handle,
                depth_below_tip,
            }) => {
                self.lock_handles()
                    .insert(manifest.name.clone(), handle.clone());
                registry.insert(CoinWallet::Bitcoin(handle.clone()));
                let warning = (depth_below_tip > DEEP_BIRTHDAY_WARN_BLOCKS).then(|| {
                    format!(
                        "the birthday is {depth_below_tip} blocks below the fleet's tip: every \
                         fleet wallet reports syncing until the scan from it reaches the tip"
                    )
                });
                Ok(Onboarded { handle, warning })
            }
            Err(e) => {
                if write {
                    let path =
                        crate::manifest::manifest_path_in(&self.manifest_dir, &manifest.name);
                    if let Err(rm) = std::fs::remove_file(&path) {
                        warn!(
                            "createwallet: '{}' failed to start and its manifest {} could not \
                             be removed: {rm}. Delete the file to abandon the wallet.",
                            manifest.name,
                            path.display()
                        );
                    }
                }
                Err(e)
            }
        }
    }
}

/// What [`spawn`] needs.
pub struct BtcFleetConfigRun {
    pub network: BitcoinNetwork,
    pub endpoint: BtcEndpoint,
    /// `[mempool]`: the 0-conf feed a kyoto fleet runs (a bitcoind fleet reads its node's
    /// mempool instead).
    pub mempool: MempoolConfig,
    pub manifest_dir: PathBuf,
    pub store_dir: PathBuf,
    pub max_members: usize,
    pub manifests: Vec<BtcFleetManifest>,
    /// Whether any manifest was skipped at this start: orphan rows are then kept.
    pub any_skipped: bool,
    pub sync_interval: Duration,
    pub reconnect_base: Duration,
    pub reconnect_max: Duration,
    pub shutdown: watch::Receiver<bool>,
}

/// Open the store, load every member, and start the fleet's actor.
pub fn spawn(
    config: BtcFleetConfigRun,
) -> anyhow::Result<(
    Arc<BtcFleet>,
    Vec<BtcWalletHandle>,
    tokio::task::JoinHandle<()>,
)> {
    let BtcFleetConfigRun {
        network,
        endpoint,
        mempool,
        manifest_dir,
        store_dir,
        max_members,
        manifests,
        any_skipped,
        sync_interval,
        reconnect_base,
        reconnect_max,
        shutdown,
    } = config;
    if manifests.len() > max_members {
        anyhow::bail!(
            "{} holds {} Bitcoin fleet manifests but [fleet.bitcoin] max_members is \
             {max_members}: raise the cap or remove manifests",
            manifest_dir.display(),
            manifests.len()
        );
    }
    let mut store = FleetStore::open(&store_dir)?;
    let (tx, cmd_rx) = mpsc::channel(COMMAND_BUFFER);
    let upstream = Some(endpoint.describe());
    let mut members = Vec::with_capacity(manifests.len());
    let mut handles = Vec::with_capacity(manifests.len());
    for manifest in &manifests {
        let member = Member::open(&mut store, manifest, network)
            .with_context(|| format!("Bitcoin fleet wallet '{}'", manifest.name))?;
        handles.push(BtcWalletHandle::fleet_member(
            manifest.name.clone(),
            network,
            manifest.birthday,
            upstream.clone(),
            tx.clone(),
            members.len(),
            member.status_tx.subscribe(),
        ));
        members.push(member);
    }
    // Orphans: rows whose descriptor matches no manifest (a deleted manifest is how a member
    // is removed). Purged only when every manifest was read: a torn manifest's rows must
    // survive until it is fixed.
    let known: BTreeSet<&str> = members.iter().map(|m| m.id.as_str()).collect();
    for orphan in store.members()? {
        if known.contains(orphan.as_str()) {
            continue;
        }
        if any_skipped {
            warn!(
                member = %orphan,
                "Bitcoin fleet rows match no manifest; kept because a manifest could not be \
                 read this start"
            );
        } else {
            let rows = store.purge(&orphan)?;
            info!(
                member = %orphan,
                rows,
                "purged the Bitcoin fleet rows of a wallet whose manifest was removed"
            );
        }
    }
    info!(
        members = members.len(),
        upstream = %endpoint.describe(),
        "starting the Bitcoin fleet"
    );
    let fleet = Arc::new(BtcFleet {
        manifest_dir,
        network,
        tx: tx.clone(),
        handles: std::sync::Mutex::new(
            handles
                .iter()
                .map(|h| (h.name.clone(), h.clone()))
                .collect(),
        ),
        onboarding: tokio::sync::Mutex::new(()),
    });
    let mut actor = FleetActor {
        network,
        endpoint,
        upstream,
        max_members,
        members,
        store,
        conn: None,
        at_tip: false,
        catch_up: None,
        backoff: Backoff::new(reconnect_base, reconnect_max),
        next_attempt: Instant::now(),
        reconnect_warned: false,
        sync_interval,
        header_sync_failures: 0,
        fee_samples: SharedFeeSamples::default(),
        feed: None,
        feed_held: HashSet::new(),
        pending_evictions: HashMap::new(),
        segment_ended: false,
        tx,
        cmd_rx,
        shutdown,
    };
    actor.start_feed(&mempool, reconnect_base, reconnect_max);
    let task = tokio::spawn(actor.run().instrument(info_span!("btc_fleet")));
    Ok((fleet, handles, task))
}

/// One member of the fleet.
struct Member {
    name: String,
    id: String,
    keys: AccountKeys,
    wallet: Wallet,
    reads: WalletReads,
    birthday: u32,
    status_tx: watch::Sender<BtcSyncStatus>,
    /// Anchor heights the member's log holds (plus what its last load held): a reorg that
    /// replaces one must reach the log, see [`thin_for_write`].
    written: BTreeSet<u32>,
    /// The tip at the member's last write.
    flushed_tip: u32,
    /// The tip at the member's last load (for [`FLEET_RELOAD_AFTER_BLOCKS`]).
    loaded_tip: u32,
    /// A kyoto rescan this member is owed: its last update revealed addresses past the
    /// scripts the light client watched, so the next client scans it from here. Persisted
    /// until the rescan completes.
    rescan_from: Option<bdk_kyoto::HashCheckpoint>,
}

impl Member {
    /// Load the member from the store (or create it there), and apply its recovery floor.
    fn open(
        store: &mut FleetStore,
        manifest: &BtcFleetManifest,
        network: BitcoinNetwork,
    ) -> anyhow::Result<Member> {
        let keys = manifest.keys(network)?;
        let id = member_id(&keys)?;
        let lookahead = manifest.lookahead();
        let (mut wallet, written) = load_wallet(store, &id, &keys, lookahead)?;
        let initial_scan = manifest.initial_scan.unwrap_or(0);
        if let Some(target) = initial_scan.checked_sub(1) {
            let revealed = wallet
                .spk_index()
                .last_revealed_index(KeychainKind::External);
            if revealed.is_none_or(|r| r < target) {
                let _ = wallet
                    .reveal_addresses_to(KeychainKind::External, target)
                    .count();
            }
        }
        if let Some(staged) = wallet.take_staged() {
            store.append(&[(id.as_str(), &staged)])?;
        }
        let tip = wallet.latest_checkpoint().height();
        let rescan_from = match store.rescan(&id)? {
            Some((height, hash)) => match hash.parse() {
                Ok(hash) => Some(bdk_kyoto::HashCheckpoint::new(height, hash)),
                Err(e) => {
                    warn!(wallet = %manifest.name, "ignoring an unreadable pending rescan: {e}");
                    None
                }
            },
            None => None,
        };
        let (status_tx, _) = watch::channel(member_status(&wallet, BtcConnState::Down, None));
        Ok(Member {
            name: manifest.name.clone(),
            id,
            keys,
            reads: WalletReads::new(lookahead, initial_scan, false),
            birthday: manifest.birthday,
            status_tx,
            written,
            flushed_tip: tip,
            loaded_tip: tip,
            rescan_from,
            wallet,
        })
    }

    /// Whether the member has applied no block yet (its chain is genesis alone).
    fn fresh(&self) -> bool {
        self.wallet.latest_checkpoint().height() == 0
    }

    fn tip(&self) -> u32 {
        self.wallet.latest_checkpoint().height()
    }
}

/// Load a member's wallet through the store's merge-thin-compact path, or create it there.
/// Returns the wallet and the chain heights its log holds.
fn load_wallet(
    store: &mut FleetStore,
    id: &str,
    keys: &AccountKeys,
    lookahead: u32,
) -> anyhow::Result<(Wallet, BTreeSet<u32>)> {
    match store.load_member(id, &BTreeSet::new())? {
        Some(changeset) => {
            let written = chain_heights(&changeset);
            let wallet = Wallet::load()
                .descriptor(
                    KeychainKind::External,
                    Some(keys.descriptor(KeychainKind::External)),
                )
                .descriptor(
                    KeychainKind::Internal,
                    Some(keys.descriptor(KeychainKind::Internal)),
                )
                .check_network(keys.network)
                .lookahead(lookahead)
                .load_wallet_no_persist(changeset)
                .map_err(|e| anyhow::anyhow!("load the member from the fleet database: {e}"))?
                .ok_or_else(|| anyhow::anyhow!("the member's stored changeset is empty"))?;
            Ok((wallet, written))
        }
        None => {
            let mut wallet = Wallet::create(
                keys.descriptor(KeychainKind::External),
                keys.descriptor(KeychainKind::Internal),
            )
            .network(keys.network)
            .lookahead(lookahead)
            .create_wallet_no_persist()
            .map_err(|e| anyhow::anyhow!("create the member: {e}"))?;
            if let Some(staged) = wallet.take_staged() {
                store.append(&[(id, &staged)])?;
            }
            Ok((wallet, BTreeSet::from([0])))
        }
    }
}

/// A member's published status: the fleet's connection state and catch-up, the member's tip,
/// and a send gate that is always closed.
fn member_status(
    wallet: &Wallet,
    state: BtcConnState,
    catch_up: Option<&ScanProgress>,
) -> BtcSyncStatus {
    status_of(
        wallet,
        state,
        None,
        None,
        catch_up,
        None,
        SendGateStatus {
            open: false,
            reason: Some(WATCH_ONLY_GATE.to_string()),
            history: "unrecorded",
            allow_sends_without_mempool_view: false,
        },
    )
}

/// The fleet's live connection to its upstream.
enum FleetConn {
    Bitcoind {
        rpc: BitcoindRpc,
        /// `None` while the emitter is out on the mempool-pass thread.
        emitter: Option<BitcoindEmitter>,
        mempool: Option<std::sync::mpsc::Receiver<MempoolPass>>,
    },
    Kyoto {
        conn: KyotoFleetConn,
        /// What the client matches filters against, per member (by index).
        watches: Vec<ScriptWatch>,
        /// Where the client's count toward its next segment began: the tree's start, then
        /// the end of each batch.
        segment_from: u32,
    },
}

/// How one pass ended.
enum PassResult {
    /// Blocks applied; more to come.
    More,
    /// At the tip (the mempool pass is out or done).
    AtTip,
    /// Nothing happened (waiting on the mempool pass).
    Idle,
}

struct FleetActor {
    network: BitcoinNetwork,
    endpoint: BtcEndpoint,
    upstream: Option<String>,
    max_members: usize,
    members: Vec<Member>,
    store: FleetStore,
    conn: Option<FleetConn>,
    at_tip: bool,
    catch_up: Option<ScanProgress>,
    backoff: Backoff,
    next_attempt: Instant,
    reconnect_warned: bool,
    sync_interval: Duration,
    /// Consecutive header batches a kyoto client rejected: each redial restarts deeper
    /// ([`crate::btc::kyoto::resync_depth`]).
    header_sync_failures: u32,
    /// Recent blocks' fee samples, for `estimatesmartfee` over kyoto.
    fee_samples: SharedFeeSamples,
    /// The `[mempool]` feed (kyoto only): 0-conf receives and evictions.
    feed: Option<MempoolFeed>,
    /// Transactions the feed last reported held by the mempool.
    feed_held: HashSet<Txid>,
    /// Transactions the feed reported gone, evicted at the next update unless it mined them.
    pending_evictions: HashMap<Txid, u64>,
    /// A kyoto batch ended a segment of a walk below the tip: the next step reloads the
    /// members and rebuilds the client, which holds a checkpoint per block walked for each.
    segment_ended: bool,
    /// The actor's own command sender, for the handles of members it admits.
    tx: mpsc::Sender<FleetCommand>,
    cmd_rx: mpsc::Receiver<FleetCommand>,
    shutdown: watch::Receiver<bool>,
}

impl FleetActor {
    async fn run(mut self) {
        info!(network = self.network.name(), "Bitcoin fleet actor started");
        loop {
            if *self.shutdown.borrow() {
                break;
            }
            let mut closed = false;
            loop {
                match self.cmd_rx.try_recv() {
                    Ok(cmd) => self.handle(cmd),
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
            let fed = self.feed_step();
            let worked = self.sync_step() || fed;
            if worked {
                continue;
            }
            let wait = if self.conn.is_some() {
                self.sync_interval
            } else {
                self.next_attempt
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(100))
            };
            // While the mempool pass is out, poll for its result at a short cadence.
            let wait = if matches!(
                self.conn,
                Some(FleetConn::Bitcoind {
                    mempool: Some(_),
                    ..
                })
            ) {
                wait.min(Duration::from_millis(200))
            } else {
                wait
            };
            // A kyoto client delivers through a channel the pass polls; so does the feed.
            let wait = if matches!(self.conn, Some(FleetConn::Kyoto { .. })) || self.feed.is_some()
            {
                wait.min(Duration::from_millis(250))
            } else {
                wait
            };
            tokio::select! {
                _ = self.shutdown.changed() => {}
                cmd = self.cmd_rx.recv() => match cmd {
                    Some(cmd) => self.handle(cmd),
                    None => break,
                },
                _ = tokio::time::sleep(wait) => {}
            }
        }
        self.flush(true);
        info!("Bitcoin fleet actor stopped");
    }

    /// The fleet's tip: the highest member tip.
    fn fleet_tip(&self) -> u32 {
        self.members.iter().map(Member::tip).max().unwrap_or(0)
    }

    fn handle(&mut self, cmd: FleetCommand) {
        match cmd {
            FleetCommand::Admit { manifest, reply } => {
                let _ = reply.send(self.admit(manifest));
            }
            FleetCommand::Member { member, cmd } => match self.members.get(member) {
                Some(_) => self.handle_member(member, cmd),
                None => drop_with_error(cmd, RpcError::misc("no such fleet member")),
            },
        }
    }

    fn admit(&mut self, manifest: BtcFleetManifest) -> Result<Admitted, BtcOnboardError> {
        if self.members.len() >= self.max_members {
            return Err(BtcOnboardError::Full(self.max_members));
        }
        let id = manifest
            .member_id(self.network)
            .map_err(|e| BtcOnboardError::BadKey(format!("{e:#}")))?;
        if let Some(other) = self.members.iter().find(|m| m.id == id) {
            return Err(BtcOnboardError::BadKey(format!(
                "the Bitcoin fleet wallet '{}' already holds this xpub",
                other.name
            )));
        }
        let member = Member::open(&mut self.store, &manifest, self.network)
            .map_err(|e| BtcOnboardError::Failed(format!("{e:#}")))?;
        let depth_below_tip = self.fleet_tip().saturating_sub(manifest.birthday);
        let index = self.members.len();
        let handle = BtcWalletHandle::fleet_member(
            manifest.name.clone(),
            self.network,
            manifest.birthday,
            self.upstream.clone(),
            self.tx.clone(),
            index,
            member.status_tx.subscribe(),
        );
        info!(
            wallet = %manifest.name,
            birthday = manifest.birthday,
            members = index + 1,
            "admitted a Bitcoin fleet member"
        );
        let fresh = member.fresh();
        self.members.push(member);
        // A member with blocks to catch up needs the emitter restarted from its birthday; a
        // light client knows only the wallets it was built with, so it is rebuilt for any.
        if fresh || matches!(self.endpoint, BtcEndpoint::Kyoto(_)) {
            self.drop_conn(false);
        }
        Ok(Admitted {
            handle,
            depth_below_tip,
        })
    }

    fn handle_member(&mut self, index: usize, cmd: BtcCommand) {
        let network = self.network;
        let member = &mut self.members[index];
        match cmd {
            BtcCommand::NewAddress { reply } => {
                let address = member.reads.reveal_next_address(&mut member.wallet);
                member.reads.changed();
                let result = self
                    .write_member(index)
                    .map(|_| address.to_string())
                    .map_err(|e| RpcError::misc(format!("persist revealed address: {e:#}")));
                let _ = reply.send(result);
            }
            BtcCommand::Balance { reply } => {
                let _ = reply.send(Ok(member.reads.balance(&member.wallet)));
            }
            BtcCommand::ListUnspent { reply } => {
                let _ = reply.send(Ok(member.reads.list_unspent(&member.wallet)));
            }
            BtcCommand::AddressInfo { address, reply } => {
                let _ = reply.send(address_info(&member.wallet, &address));
            }
            BtcCommand::ListTransactions { count, skip, reply } => {
                let _ = reply.send(Ok(tx_history(&member.wallet, count, skip)));
            }
            BtcCommand::TxCount { reply } => {
                let _ = reply.send(Ok(member.reads.tx_count(&member.wallet)));
            }
            BtcCommand::Recovery { reply } => {
                let _ = reply.send(Ok(member.reads.recovery(&member.wallet)));
            }
            BtcCommand::SpendPolicy { reply } => {
                let _ = reply.send(Ok(None));
            }
            BtcCommand::GetTransaction { txid, reply } => {
                let _ = reply.send(get_transaction(&member.wallet, &txid));
            }
            BtcCommand::ReceivedByAddress { reply } => {
                let _ = reply.send(Ok(received_by_address(&member.wallet)));
            }
            BtcCommand::Descriptors { reply } => {
                let timestamp =
                    crate::btc::birthdays::day_start_for_height(network, member.birthday)
                        .unwrap_or(0);
                let _ = reply.send(Ok(wallet_descriptors(&member.wallet, timestamp)));
            }
            BtcCommand::SinceBlock {
                since,
                target_confirmations,
                reply,
            } => {
                let _ = reply.send(Ok(since_block(&member.wallet, since, target_confirmations)));
            }
            BtcCommand::EstimateFee {
                target,
                conservative,
                reply,
            } => {
                let result = match &mut self.conn {
                    Some(FleetConn::Kyoto { conn, .. }) => {
                        // The peer-derived estimate (`[fees] peer_median`), off the actor:
                        // it may wait on block downloads.
                        conn.arm_fee_sampler(Arc::clone(&self.fee_samples), network);
                        let requester = conn.requester();
                        let samples = Arc::clone(&self.fee_samples);
                        tokio::spawn(async move {
                            let result = crate::btc::kyoto::estimate_fee_rate(
                                requester, samples, network, target,
                            )
                            .await
                            .map(|rate| {
                                rate.map(|rate| {
                                    (
                                        rate.to_sat_per_kwu().saturating_mul(4),
                                        crate::config::FeeSource::PeerMedian.as_str().to_string(),
                                    )
                                })
                            })
                            .map_err(|e| RpcError::new(codes::RPC_WALLET_ERROR, format!("{e:#}")));
                            let _ = reply.send(result);
                        });
                        return;
                    }
                    Some(FleetConn::Bitcoind { rpc, .. }) => tokio::task::block_in_place(|| {
                        bitcoind_fee_estimate(rpc, network, target, conservative)
                    })
                    .map(|rate| {
                        rate.map(|rate| {
                            (
                                rate.to_sat_per_kwu().saturating_mul(4),
                                "estimatesmartfee".to_string(),
                            )
                        })
                    })
                    .map_err(|e| RpcError::new(codes::RPC_WALLET_ERROR, format!("{e:#}"))),
                    None => Err(RpcError::new(
                        codes::RPC_WALLET_ERROR,
                        "no upstream connection",
                    )),
                };
                let _ = reply.send(result);
            }
            BtcCommand::Broadcast {
                hex,
                max_fee_rate_sat_per_kvb,
                reply,
            } => {
                let _ = reply.send(self.broadcast(&hex, max_fee_rate_sat_per_kvb));
            }
            BtcCommand::AbandonTransaction { txid, reply } => {
                let result = match member.wallet.tx_graph().get_tx(txid) {
                    None => Err(RpcError::invalid_address_or_key(
                        "Invalid or non-wallet transaction id",
                    )),
                    // Nothing the member could abandon is its own: it funds nothing.
                    Some(_) => Err(RpcError::invalid_address_or_key(
                        "Transaction not eligible for abandonment",
                    )),
                };
                let _ = reply.send(result);
            }
            cmd @ (BtcCommand::Send { .. } | BtcCommand::BumpFee { .. }) => {
                drop_with_error(cmd, watch_only_error());
            }
            BtcCommand::Unlock { reply, .. } => {
                let _ = reply.send(Err(RpcError::new(
                    codes::RPC_WALLET_WRONG_ENC_STATE,
                    "Error: running with an unencrypted wallet, but walletpassphrase was called.",
                )));
            }
            BtcCommand::Lock { reply } => {
                let _ = reply.send(Err(RpcError::new(
                    codes::RPC_WALLET_WRONG_ENC_STATE,
                    "Error: running with an unencrypted wallet, but walletlock was called.",
                )));
            }
        }
    }

    /// `sendrawtransaction` on a member: relayed through the fleet's node, which checks the
    /// fee at the caller's `maxfeerate`. Nothing is recorded; the next mempool pass shows the
    /// transaction to every member it concerns.
    fn broadcast(&mut self, hex: &str, max_fee_rate_sat_per_kvb: u64) -> Result<String, RpcError> {
        let rpc = match &self.conn {
            Some(FleetConn::Bitcoind { rpc, .. }) => rpc,
            Some(FleetConn::Kyoto { .. }) => {
                return Err(RpcError::new(
                    codes::RPC_WALLET_ERROR,
                    "a Bitcoin fleet member over the kyoto light client does not relay \
                     transactions: it has no node to check one against. Send it from the \
                     spending wallet or a node",
                ))
            }
            None => {
                return Err(RpcError::new(
                    codes::RPC_WALLET_ERROR,
                    "no connection to the upstream; retry once it is reachable",
                ))
            }
        };
        let tx: Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize_hex(hex)
            .map_err(|e| {
                RpcError::new(
                    codes::RPC_DESERIALIZATION_ERROR,
                    format!("TX decode failed: {e}"),
                )
            })?;
        let result = tokio::task::block_in_place(|| {
            rpc.broadcast_blocking(&tx, Some(max_fee_rate_sat_per_kvb))
        });
        match result {
            Ok(txid) => Ok(txid.to_string()),
            Err(BroadcastError::Rejected { code, message }) => Err(RpcError::new(code, message)),
            Err(BroadcastError::Transport(err)) => {
                self.drop_conn(true);
                Err(RpcError::new(
                    codes::RPC_WALLET_ERROR,
                    format!(
                        "broadcast failed before the upstream gave a verdict: {err:#}; retry \
                         once the upstream is reachable"
                    ),
                ))
            }
        }
    }

    fn connect(&mut self) -> bool {
        if let BtcEndpoint::Kyoto(_) = &self.endpoint {
            return self.connect_kyoto();
        }
        let BtcEndpoint::Bitcoind(endpoint) = &self.endpoint else {
            return false;
        };
        let dialed = tokio::task::block_in_place(|| endpoint.connect_blocking());
        let rpc = match dialed {
            Ok(rpc) => rpc,
            Err(e) => {
                let delay = self.backoff.next_delay();
                if self.reconnect_warned {
                    debug!("connect to the upstream failed (retrying in {delay:?}): {e:#}");
                } else {
                    warn!("connect to the upstream failed (retrying in {delay:?}): {e:#}");
                    self.reconnect_warned = true;
                }
                self.next_attempt = Instant::now() + delay;
                self.publish(BtcConnState::Down);
                return false;
            }
        };
        let node_tip = u32::try_from(rpc.tip_at_connect).unwrap_or(u32::MAX);
        let (last_cp, start_height) = Self::emitter_start(&self.members, self.network, node_tip);
        // The members' unconfirmed transactions, so the emitter reports their evictions.
        let mut seen = BTreeSet::new();
        let expected: Vec<Arc<Transaction>> = self
            .members
            .iter()
            .flat_map(|m| {
                m.wallet
                    .transactions()
                    .filter(|wtx| !wtx.chain_position.is_confirmed())
                    .map(|wtx| wtx.tx_node.tx.clone())
                    .collect::<Vec<_>>()
            })
            .filter(|tx| seen.insert(tx.compute_txid()))
            .collect();
        let from = last_cp.height().max(start_height.saturating_sub(1));
        info!(
            upstream = %endpoint.describe(),
            node_tip = rpc.tip_at_connect,
            from,
            members = self.members.len(),
            "connected to the upstream"
        );
        let emitter = BitcoindEmitter::new(rpc.client(), last_cp, start_height, expected);
        self.catch_up = Some(ScanProgress {
            from,
            height: from,
            tip: Some(node_tip.max(from)),
            started: unix_now(),
        });
        self.conn = Some(FleetConn::Bitcoind {
            rpc,
            emitter: Some(emitter),
            mempool: None,
        });
        self.at_tip = false;
        self.backoff.reset();
        self.reconnect_warned = false;
        self.publish(BtcConnState::Syncing);
        true
    }

    /// Build one light client for every member: a member that has synced resumes from its
    /// own chain, a fresh one scans from the recovery floor below its birthday, and a pending
    /// rescan or a resync after rejected header batches restarts a member lower.
    fn connect_kyoto(&mut self) -> bool {
        let BtcEndpoint::Kyoto(endpoint) = &self.endpoint else {
            return false;
        };
        let resync = crate::btc::kyoto::resync_depth(self.header_sync_failures);
        let mut plan = Vec::with_capacity(self.members.len());
        for member in &self.members {
            let floor = crate::btc::kyoto::recovery_floor(self.network, member.birthday);
            let (scan, start) = if member.fresh() {
                (ScanKind::Recovery(floor), floor)
            } else {
                let tip = member.wallet.latest_checkpoint();
                let resync_at =
                    resync.map(|depth| crate::btc::kyoto::resync_checkpoint(&tip, depth, floor));
                let restart = match (resync_at, member.rescan_from) {
                    (Some(a), Some(b)) => Some(if b.height < a.height { b } else { a }),
                    (a, b) => a.or(b),
                };
                match restart {
                    Some(checkpoint) => (ScanKind::Recovery(checkpoint), checkpoint),
                    None => {
                        let cp = crate::btc::kyoto::sync_tree_start(&tip);
                        (
                            ScanKind::Sync,
                            bdk_kyoto::HashCheckpoint::new(cp.height(), cp.hash()),
                        )
                    }
                }
            };
            plan.push((scan, start));
        }
        let wallets: Vec<(&Wallet, ScanKind)> = self
            .members
            .iter()
            .zip(&plan)
            .map(|(member, (scan, _))| (&member.wallet, *scan))
            .collect();
        let conn = match endpoint.connect_fleet(&wallets, FLEET_RELOAD_AFTER_BLOCKS) {
            Ok(conn) => conn,
            Err(e) => {
                let delay = self.backoff.next_delay();
                if self.reconnect_warned {
                    debug!("connect to the upstream failed (retrying in {delay:?}): {e:#}");
                } else {
                    warn!("connect to the upstream failed (retrying in {delay:?}): {e:#}");
                    self.reconnect_warned = true;
                }
                self.next_attempt = Instant::now() + delay;
                self.publish(BtcConnState::Down);
                return false;
            }
        };
        let watches = self
            .members
            .iter()
            .zip(&plan)
            .map(|(member, (_, start))| ScriptWatch::new(&member.wallet, *start))
            .collect();
        let from = conn.tree_start();
        self.catch_up = Some(ScanProgress {
            from,
            height: from,
            tip: None,
            started: unix_now(),
        });
        self.conn = Some(FleetConn::Kyoto {
            conn,
            watches,
            segment_from: from,
        });
        self.at_tip = false;
        self.reconnect_warned = false;
        self.publish(BtcConnState::Syncing);
        true
    }

    /// Where the emitter starts: the checkpoint chain it looks for its agreement point on, and
    /// the height it jumps to from there (0: no jump, the block after the agreement point).
    ///
    /// The chain is the synced member's with the lowest tip, so no synced member is left with a
    /// gap. A fresh member needs its birthday block emitted. When that birthday is at or below
    /// the chain's tip, the chain is cut below it and the emitter jumps to it, which re-emits
    /// blocks the synced members already hold ([`route_block`] skips those). When it is above
    /// the tip, the blocks between are the synced members' to scan, so there is no jump: the
    /// fresh member skips the blocks below its birthday as they pass. With no synced member the
    /// emitter starts at the lowest birthday, or at the node's tip while that birthday is still
    /// in the future (a height the node does not have is an RPC error, which would take every
    /// member down with it).
    fn emitter_start(
        members: &[Member],
        network: BitcoinNetwork,
        node_tip: u32,
    ) -> (bdk_wallet::chain::CheckPoint, u32) {
        let lowest_fresh = members
            .iter()
            .filter(|m| m.fresh())
            .map(|m| m.birthday)
            .min();
        let synced = members
            .iter()
            .filter(|m| !m.fresh())
            .min_by_key(|m| m.tip());
        let Some(base) = synced.or_else(|| members.first()) else {
            // No members: nothing to scan; start at the network's genesis.
            let genesis =
                bdk_wallet::bitcoin::constants::genesis_block(keys::network(network)).block_hash();
            return (
                bdk_wallet::chain::CheckPoint::new(bdk_wallet::chain::BlockId {
                    height: 0,
                    hash: genesis,
                }),
                u32::MAX,
            );
        };
        let mut cp = base.wallet.latest_checkpoint();
        let Some(birthday) = lowest_fresh else {
            return (cp, 0);
        };
        if synced.is_some() && birthday > cp.height() {
            return (cp, 0);
        }
        while cp.height() >= birthday && cp.height() > 0 {
            match cp.prev() {
                Some(prev) => cp = prev,
                None => break,
            }
        }
        (cp, birthday.min(node_tip))
    }

    fn drop_conn(&mut self, backoff: bool) {
        self.conn = None;
        self.catch_up = None;
        self.at_tip = false;
        self.next_attempt = if backoff {
            Instant::now() + self.backoff.next_delay()
        } else {
            Instant::now()
        };
        self.publish(BtcConnState::Down);
    }

    /// Publish every member's status.
    fn publish(&self, state: BtcConnState) {
        for member in &self.members {
            member.status_tx.send_replace(member_status(
                &member.wallet,
                state,
                self.catch_up.as_ref(),
            ));
        }
    }

    /// One bounded sync pass; true when it did work.
    fn sync_step(&mut self) -> bool {
        if self.members.is_empty() {
            return false;
        }
        if self.conn.is_none() {
            if Instant::now() < self.next_attempt {
                return false;
            }
            if !self.connect() {
                return false;
            }
        }
        match self.pass() {
            Ok(PassResult::Idle) => false,
            Ok(result) => {
                if matches!(result, PassResult::AtTip) {
                    self.at_tip = true;
                }
                self.flush(false);
                if self.reload_due() || std::mem::take(&mut self.segment_ended) {
                    self.reload();
                    return true;
                }
                let state = if self.at_tip {
                    BtcConnState::Ready
                } else {
                    BtcConnState::Syncing
                };
                self.publish(state);
                matches!(result, PassResult::More)
            }
            Err(e) => {
                warn!("sync error against the upstream (reconnecting with backoff): {e:#}");
                self.flush(false);
                self.drop_conn(true);
                true
            }
        }
    }

    fn pass(&mut self) -> anyhow::Result<PassResult> {
        if matches!(self.conn, Some(FleetConn::Kyoto { .. })) {
            return self.kyoto_pass();
        }
        let Some(FleetConn::Bitcoind {
            emitter: conn_emitter,
            mempool: conn_mempool,
            ..
        }) = self.conn.as_mut()
        else {
            return Ok(PassResult::Idle);
        };
        if let Some(rx) = conn_mempool.as_ref() {
            return match rx.try_recv() {
                Ok((emitter, event)) => {
                    *conn_emitter = Some(emitter);
                    *conn_mempool = None;
                    let event = event.map_err(|e| anyhow::anyhow!("mempool: {e}"))?;
                    let update: Vec<(Arc<Transaction>, u64)> = event.update;
                    let evicted: Vec<(Txid, u64)> = event.evicted;
                    let members = &mut self.members;
                    // The node's whole mempool against every member on a first pass: CPU
                    // work the runtime is told about.
                    tokio::task::block_in_place(|| {
                        for member in members.iter_mut() {
                            offer_mempool(member, &update, &evicted);
                        }
                    });
                    Ok(PassResult::AtTip)
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => Ok(PassResult::Idle),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => Err(anyhow::anyhow!(
                    "the mempool pass ended without handing the emitter back"
                )),
            };
        }
        let Some(mut emitter) = conn_emitter.take() else {
            return Ok(PassResult::Idle);
        };
        let members = &mut self.members;
        let catch_up = &mut self.catch_up;
        let pulled = tokio::task::block_in_place(|| -> anyhow::Result<bool> {
            let started = Instant::now();
            let mut applied = 0usize;
            while applied < SYNC_BLOCKS_PER_PASS && started.elapsed() < FLEET_PASS_BUDGET {
                match emitter.next_block() {
                    Ok(Some(event)) => {
                        route_block(members, &event)?;
                        if let Some(scan) = catch_up.as_mut() {
                            scan.height = scan.height.max(event.block_height());
                            if let Some(tip) = scan.tip.as_mut() {
                                *tip = (*tip).max(scan.height);
                            }
                        }
                        applied += 1;
                    }
                    Ok(None) => return Ok(true),
                    Err(e) => anyhow::bail!("next_block: {e}"),
                }
            }
            Ok(false)
        });
        let at_tip = match pulled {
            Ok(at_tip) => at_tip,
            Err(e) => {
                *conn_emitter = Some(emitter);
                return Err(e);
            }
        };
        if !at_tip {
            *conn_emitter = Some(emitter);
            return Ok(PassResult::More);
        }
        // Caught up: one mempool pass on its own thread (it is one `getrawtransaction` per
        // unseen node-mempool txid), as a configured wallet's actor does.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("rose-btc-fleet-mempool".into())
            .spawn(move || {
                let event = emitter.mempool();
                let _ = tx.send((emitter, event));
            })
            .context("spawn the mempool pass")?;
        *conn_mempool = Some(rx);
        Ok(PassResult::More)
    }

    /// One poll of the light client: apply a delivered batch, one update per member, then
    /// check each member's watched scripts against what the update revealed.
    fn kyoto_pass(&mut self) -> anyhow::Result<PassResult> {
        let Some(FleetConn::Kyoto {
            conn,
            watches,
            segment_from,
        }) = self.conn.as_mut()
        else {
            return Ok(PassResult::Idle);
        };
        let updates = match conn.try_next_updates() {
            Ok(Some(updates)) => updates,
            Ok(None) => {
                if let (Some(progress), Some(scan)) = (conn.progress(), self.catch_up.as_mut()) {
                    scan.tip = Some(progress.chain_height.max(scan.from));
                    scan.height = progress.scanned_through(scan.from).max(scan.height);
                }
                return Ok(PassResult::Idle);
            }
            Err(e @ KyotoFailure::HeaderSync { .. }) => {
                self.header_sync_failures = self.header_sync_failures.saturating_add(1);
                return Err(anyhow::anyhow!(e));
            }
            Err(e) => return Err(anyhow::anyhow!(e)),
        };
        self.header_sync_failures = 0;
        self.backoff.reset();
        let chain_height = conn.progress().map(|p| p.chain_height);
        let walk = KyotoWalk {
            chain_height,
            segment_from: *segment_from,
            segment_blocks: FLEET_SEGMENT_MIN_BLOCKS,
        };
        let batch = apply_kyoto_batch(&mut self.members, watches, &self.store, updates, walk)?;
        if let Some(block) = batch.scanned {
            *segment_from = block.height;
        }
        let at_tip = batch.at_tip;
        if let (Some(scan), Some(block)) = (self.catch_up.as_mut(), batch.scanned) {
            scan.height = scan.height.max(block.height);
            let target = chain_height.unwrap_or(block.height).max(block.height);
            scan.tip = Some(scan.tip.unwrap_or(target).max(target));
        }
        // A segment's end: the members reload and the client is rebuilt before the walk
        // goes on (see `sync_step`).
        self.segment_ended = !at_tip;
        if at_tip {
            self.settle_evictions();
        }
        if batch.rescan {
            // A deliberate restart, not an outage: no backoff.
            self.conn = None;
            self.catch_up = None;
            self.at_tip = false;
            self.next_attempt = Instant::now();
            return Ok(PassResult::More);
        }
        Ok(if at_tip {
            PassResult::AtTip
        } else {
            PassResult::More
        })
    }

    /// Start the `[mempool]` feed if the fleet runs over kyoto and a source can run.
    fn start_feed(&mut self, mempool: &MempoolConfig, base: Duration, max: Duration) {
        let BtcEndpoint::Kyoto(kyoto) = &self.endpoint else {
            return;
        };
        let Some(target) = crate::btc::mempool_feed::feed_target(
            mempool,
            self.network,
            kyoto.peers(),
            kyoto.receive_window(),
        ) else {
            if !mempool.sources.is_empty() {
                warn!(
                    "[mempool] names no source that can run for the Bitcoin fleet; members \
                     see payments only once they confirm"
                );
            }
            return;
        };
        info!(
            source = target.source().as_str(),
            endpoint = %target.describe(),
            "starting the Bitcoin fleet's mempool feed (0-conf receives)"
        );
        self.feed = Some(MempoolFeed::start(target, base, max));
    }

    /// Drain the feed's queued events; true when a member changed.
    fn feed_step(&mut self) -> bool {
        let mut changed = false;
        while let Some(event) = self.feed.as_mut().and_then(MempoolFeed::try_next) {
            match event {
                FeedEvent::Delta(delta) => {
                    let now = unix_now();
                    for txid in &delta.removed {
                        self.feed_held.remove(txid);
                        if self.held_unconfirmed(*txid) {
                            self.pending_evictions.entry(*txid).or_insert(now);
                        }
                    }
                    let mut touched = Vec::new();
                    for (index, member) in self.members.iter_mut().enumerate() {
                        let sightings: Vec<(Arc<Transaction>, u64)> = delta
                            .added
                            .iter()
                            .filter(|feed_tx| {
                                crate::btc::mempool_feed::wallet_relevant(&member.wallet, feed_tx)
                            })
                            .map(|feed_tx| {
                                let seen =
                                    seen_after_conflicts(&member.wallet, &feed_tx.tx, feed_tx.seen);
                                (feed_tx.tx.clone(), seen)
                            })
                            .collect();
                        if sightings.is_empty() {
                            continue;
                        }
                        for (tx, _) in &sightings {
                            let txid = tx.compute_txid();
                            info!(wallet = %member.name, %txid, "mempool feed: a wallet transaction is in the mempool");
                            self.feed_held.insert(txid);
                            self.pending_evictions.remove(&txid);
                        }
                        member.wallet.apply_unconfirmed_txs(sightings);
                        member.reads.changed();
                        touched.push(index);
                    }
                    if !touched.is_empty() {
                        changed = true;
                        if let Err(e) = self.write(&touched) {
                            warn!("failed to write the mempool feed's sightings: {e:#}");
                        }
                    }
                }
                FeedEvent::Snapshot(snapshot) => {
                    let now = unix_now();
                    let gone: Vec<Txid> = self
                        .feed_held
                        .iter()
                        .filter(|txid| !snapshot.held.contains(*txid))
                        .copied()
                        .collect();
                    for txid in gone {
                        self.feed_held.remove(&txid);
                        if self.held_unconfirmed(txid) {
                            self.pending_evictions.entry(txid).or_insert(now);
                        }
                    }
                    for txid in &snapshot.held {
                        if self.held_unconfirmed(*txid) {
                            self.feed_held.insert(*txid);
                            self.pending_evictions.remove(txid);
                        }
                    }
                }
                FeedEvent::Connected { .. }
                | FeedEvent::Disconnected(_)
                | FeedEvent::SnapshotProgress(_) => {}
            }
        }
        if changed {
            let state = self.conn_state();
            self.publish(state);
        }
        changed
    }

    /// Whether any member holds `txid` unconfirmed.
    fn held_unconfirmed(&self, txid: Txid) -> bool {
        self.members.iter().any(|member| {
            member
                .wallet
                .get_tx(txid)
                .is_some_and(|wtx| !wtx.chain_position.is_confirmed())
        })
    }

    /// Evict, from every member holding it unconfirmed, each transaction the feed reported
    /// gone that the scan (now at tip) did not confirm meanwhile.
    fn settle_evictions(&mut self) {
        if self.pending_evictions.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.pending_evictions);
        let mut touched = Vec::new();
        for (index, member) in self.members.iter_mut().enumerate() {
            let evicted: Vec<(Txid, u64)> = pending
                .iter()
                .filter(|(txid, _)| {
                    member
                        .wallet
                        .get_tx(**txid)
                        .is_some_and(|wtx| !wtx.chain_position.is_confirmed())
                })
                .map(|(txid, at)| (*txid, *at))
                .collect();
            if evicted.is_empty() {
                continue;
            }
            member.wallet.apply_evicted_txs(evicted);
            member.reads.changed();
            touched.push(index);
        }
        if let Err(e) = self.write(&touched) {
            warn!("failed to write the fleet's mempool evictions: {e:#}");
        }
    }

    /// The connection state members report now.
    fn conn_state(&self) -> BtcConnState {
        match (&self.conn, self.at_tip) {
            (None, _) => BtcConnState::Down,
            (Some(_), true) => BtcConnState::Ready,
            (Some(_), false) => BtcConnState::Syncing,
        }
    }

    /// Write the members whose staged changes are due (see [`FLEET_FLUSH_EVERY_BLOCKS`]), all in
    /// one transaction; `force` writes every staged change.
    fn flush(&mut self, force: bool) {
        let mut due = Vec::new();
        for (index, member) in self.members.iter().enumerate() {
            let Some(staged) = member.wallet.staged() else {
                continue;
            };
            let tip = member.tip();
            let crossed =
                tip / FLEET_FLUSH_EVERY_BLOCKS != member.flushed_tip / FLEET_FLUSH_EVERY_BLOCKS;
            // A member that never wrote a tip writes its first at once: until then a crash
            // would send it back to its birthday.
            let first = member.flushed_tip == 0;
            if force || crossed || first || has_wallet_content(staged) {
                due.push(index);
            }
        }
        if let Err(e) = self.write(&due) {
            warn!("failed to write the Bitcoin fleet's changes (retried next pass): {e:#}");
        }
    }

    /// Write one member's staged change now.
    fn write_member(&mut self, index: usize) -> anyhow::Result<()> {
        self.write(&[index])
    }

    fn write(&mut self, indexes: &[usize]) -> anyhow::Result<()> {
        let mut rows = Vec::with_capacity(indexes.len());
        let mut kept = Vec::with_capacity(indexes.len());
        for &index in indexes {
            let member = &self.members[index];
            let Some(staged) = member.wallet.staged() else {
                continue;
            };
            let mut changeset = staged.clone();
            let anchors = thin_for_write(&mut changeset, &member.written, FLEET_DENSE_TIP_BLOCKS);
            rows.push((index, changeset));
            kept.push(anchors);
        }
        if rows.is_empty() {
            return Ok(());
        }
        {
            let refs: Vec<(&str, &bdk_wallet::ChangeSet)> = rows
                .iter()
                .map(|(index, cs)| (self.members[*index].id.as_str(), cs))
                .collect();
            self.store.append(&refs)?;
        }
        for ((index, _), anchors) in rows.into_iter().zip(kept) {
            let member = &mut self.members[index];
            let _ = member.wallet.take_staged();
            member.written.extend(anchors);
            member.flushed_tip = member.tip();
        }
        Ok(())
    }

    fn reload_due(&self) -> bool {
        self.members
            .iter()
            .any(|m| m.tip().saturating_sub(m.loaded_tip) >= FLEET_RELOAD_AFTER_BLOCKS)
    }

    /// Write every member out and reload each through the store's thinning load, then
    /// reconnect (the emitter holds the old chain).
    fn reload(&mut self) {
        self.flush(true);
        let started = Instant::now();
        for member in &mut self.members {
            match load_wallet(
                &mut self.store,
                &member.id,
                &member.keys,
                member.reads.lookahead,
            ) {
                Ok((wallet, written)) => {
                    member.wallet = wallet;
                    member.written = written;
                    member.loaded_tip = member.tip();
                    member.flushed_tip = member.tip();
                    member.reads.changed();
                }
                Err(e) => warn!(wallet = %member.name, "reload failed (kept in memory): {e:#}"),
            }
        }
        info!(
            members = self.members.len(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            "reloaded the Bitcoin fleet's members to thin their chains"
        );
        self.drop_conn(false);
    }
}

/// Offer one mempool pass to a member: every sighting (BDK keeps what is relevant to the
/// member or conflicts with something it holds), each stamped after anything it conflicts
/// with, and the evictions of transactions the member holds.
fn offer_mempool(member: &mut Member, update: &[(Arc<Transaction>, u64)], evicted: &[(Txid, u64)]) {
    let sightings: Vec<(Arc<Transaction>, u64)> = update
        .iter()
        .map(|(tx, seen)| (tx.clone(), seen_after_conflicts(&member.wallet, tx, *seen)))
        .collect();
    member.wallet.apply_unconfirmed_txs(sightings);
    let ours: Vec<(Txid, u64)> = evicted
        .iter()
        .filter(|(txid, _)| member.wallet.tx_graph().get_tx(*txid).is_some())
        .copied()
        .collect();
    if !ours.is_empty() {
        member.wallet.apply_evicted_txs(ours);
    }
    member.reads.changed();
}

/// What applying one kyoto batch came to.
struct KyotoBatch {
    /// The block the batch ends at.
    scanned: Option<bdk_wallet::chain::BlockId>,
    /// Whether that block is the tip (see [`KyotoWalk::reaches_tip`]).
    at_tip: bool,
    /// Whether a member is owed a rescan the client must be rebuilt for.
    rescan: bool,
}

/// Apply one batch of the light client's updates, one per member, and settle each member's
/// rescan: a member whose update revealed addresses past the scripts the client watched is
/// owed one from the connection's start; a pending one is complete once its client reached
/// the tip, and until then resumes from where each segment of the walk ended. Rescans are
/// persisted before the caller rebuilds the client, so a restart resumes them.
fn apply_kyoto_batch(
    members: &mut [Member],
    watches: &mut [ScriptWatch],
    store: &FleetStore,
    updates: Vec<(bdk_wallet::chain::DescriptorId, Update)>,
    walk: KyotoWalk,
) -> anyhow::Result<KyotoBatch> {
    // Where this batch ends: the tip, or the end of a segment of a walk still below it.
    // Read off the batch, never off a member's tip: a member that was already at the tip
    // stays there while the client walks up from another member's start.
    let scanned = updates
        .iter()
        .filter_map(|(_, update)| update.chain.as_ref().map(|cp| cp.block_id()))
        .max_by_key(|block| block.height);
    let at_tip = walk.reaches_tip(scanned.map(|block| block.height));
    let mut rescan = false;
    for (id, update) in updates {
        let id = id.to_string();
        let Some(index) = members.iter().position(|m| m.id == id) else {
            continue;
        };
        let member = &mut members[index];
        let last_active = update.last_active_indices.clone();
        member
            .wallet
            .apply_update(update)
            .map_err(|e| anyhow::anyhow!("apply kyoto update to '{}': {e}", member.name))?;
        member.reads.changed();
        let Some(watch) = watches.get_mut(index) else {
            continue;
        };
        watch.extend(&last_active, member.wallet.spk_index().lookahead());
        match (watch.rescan_from(&member.wallet), member.rescan_from) {
            (Some(checkpoint), _) => {
                // Persist first, restart second: a restart mid-loop must resume the rescan.
                if let Err(e) =
                    store.save_rescan(&member.id, checkpoint.height, &checkpoint.hash.to_string())
                {
                    warn!(wallet = %member.name, "failed to record the pending rescan: {e:#}");
                }
                info!(
                    wallet = %member.name,
                    from = checkpoint.height,
                    "the scan revealed addresses past the scripts the light client watched; \
                     rebuilding it to rescan this wallet from an older checkpoint"
                );
                member.rescan_from = Some(checkpoint);
                rescan = true;
            }
            // The rescan is done only once its client reached the tip.
            (None, Some(_)) if at_tip => {
                member.rescan_from = None;
                if let Err(e) = store.clear_rescan(&member.id) {
                    warn!(wallet = %member.name, "failed to clear the completed rescan: {e:#}");
                }
                info!(wallet = %member.name, "rescan complete");
            }
            // A segment of it is done: the next client resumes where this one stopped.
            (None, Some(pending)) => {
                let Some(block) = scanned.filter(|block| block.height > pending.height) else {
                    continue;
                };
                if let Err(e) = store.save_rescan(&member.id, block.height, &block.hash.to_string())
                {
                    warn!(wallet = %member.name, "failed to record the rescan's progress: {e:#}");
                }
                member.rescan_from = Some(bdk_kyoto::HashCheckpoint::new(block.height, block.hash));
            }
            (None, None) => {}
        }
    }
    Ok(KyotoBatch {
        scanned,
        at_tip,
        rescan,
    })
}

/// Where the light client's walk stood when it delivered a batch: what tells a segment of a
/// walk still below the tip from the sync to the tip.
#[derive(Clone, Copy, Debug)]
struct KyotoWalk {
    /// The node's header chain height, when the client has reported it.
    chain_height: Option<u32>,
    /// Where the client's count toward a segment began (see [`FleetConn::Kyoto`]).
    segment_from: u32,
    /// The fewest blocks a segment covers ([`FLEET_SEGMENT_MIN_BLOCKS`]).
    segment_blocks: u32,
}

impl KyotoWalk {
    /// Whether a batch that ends at height `scanned` is the client's sync to the tip.
    ///
    /// The client delivers at the tip, and below it once per [`FLEET_RELOAD_AFTER_BLOCKS`]
    /// blocks scanned. A batch is a segment only when it both covers a segment's worth of
    /// blocks and ends below the node's chain; either test alone misreads a batch. The
    /// chain height can be a block ahead of a batch that was the tip when it was built, and
    /// a member's own tip says nothing: one already at the tip stays there while the
    /// client walks up from another member's start.
    fn reaches_tip(&self, scanned: Option<u32>) -> bool {
        let (Some(scanned), Some(chain_height)) = (scanned, self.chain_height) else {
            return true;
        };
        scanned >= chain_height || scanned.saturating_sub(self.segment_from) < self.segment_blocks
    }
}

/// Apply one emitted block to every member it concerns.
///
/// A member whose tip is below the block takes it. A member already past it skips it, unless
/// the block sits in the member's dense window ([`FLEET_DENSE_TIP_BLOCKS`]) and the member
/// holds a different hash at that height, or none: that is a reorg the emitter is replaying,
/// and the member takes the block. A block that does not connect to the member's chain (its
/// chain is thinned below the window, or diverged deeper) is applied through the emitter's
/// whole checkpoint chain first.
fn route_block(
    members: &mut [Member],
    event: &bdk_bitcoind_rpc::BlockEvent<bdk_wallet::bitcoin::Block>,
) -> anyhow::Result<()> {
    let height = event.block_height();
    let hash = event.block_hash();
    for member in members.iter_mut() {
        if member.birthday > height {
            continue;
        }
        let tip = member.tip();
        if tip >= height {
            if height.saturating_add(FLEET_DENSE_TIP_BLOCKS) <= tip {
                continue;
            }
            if member.wallet.local_chain().get(height).map(|cp| cp.hash()) == Some(hash) {
                continue;
            }
        }
        let connected_to = if member.fresh() {
            // Genesis is an ancestor of every block, and all a fresh member holds.
            member.wallet.latest_checkpoint().block_id()
        } else {
            event.connected_to()
        };
        if member
            .wallet
            .apply_block_connected_to(&event.block, height, connected_to)
            .is_err()
        {
            member
                .wallet
                .apply_update(Update {
                    chain: Some(event.checkpoint.clone()),
                    ..Default::default()
                })
                .map_err(|e| {
                    anyhow::anyhow!("wallet '{}': connect block {height}: {e}", member.name)
                })?;
            member
                .wallet
                .apply_block_connected_to(&event.block, height, event.connected_to())
                .map_err(|e| {
                    anyhow::anyhow!("wallet '{}': apply block {height}: {e}", member.name)
                })?;
        }
        member.reads.changed();
    }
    Ok(())
}

/// The refusal a member gives a send or a fee bump: the same as a configured watch-only
/// wallet's.
fn watch_only_error() -> RpcError {
    RpcError::new(
        codes::RPC_WALLET_ERROR,
        "Error: Private keys are disabled for this wallet (watch-only, built from an \
         imported xpub); spend from the paired spending wallet",
    )
}

/// Answer a command with `error`, whatever its reply type.
fn drop_with_error(cmd: BtcCommand, error: RpcError) {
    match cmd {
        BtcCommand::NewAddress { reply } => drop(reply.send(Err(error))),
        BtcCommand::Balance { reply } => drop(reply.send(Err(error))),
        BtcCommand::ListUnspent { reply } => drop(reply.send(Err(error))),
        BtcCommand::AddressInfo { reply, .. } => drop(reply.send(Err(error))),
        BtcCommand::Send { reply, .. } => drop(reply.send(Err(error))),
        BtcCommand::Broadcast { reply, .. } => drop(reply.send(Err(error))),
        BtcCommand::AbandonTransaction { reply, .. } => drop(reply.send(Err(error))),
        BtcCommand::BumpFee { reply, .. } => drop(reply.send(Err(error))),
        BtcCommand::ListTransactions { reply, .. } => drop(reply.send(Err(error))),
        BtcCommand::TxCount { reply } => drop(reply.send(Err(error))),
        BtcCommand::Recovery { reply } => drop(reply.send(Err(error))),
        BtcCommand::SpendPolicy { reply } => drop(reply.send(Err(error))),
        BtcCommand::GetTransaction { reply, .. } => drop(reply.send(Err(error))),
        BtcCommand::ReceivedByAddress { reply } => drop(reply.send(Err(error))),
        BtcCommand::Descriptors { reply } => drop(reply.send(Err(error))),
        BtcCommand::SinceBlock { reply, .. } => drop(reply.send(Err(error))),
        BtcCommand::EstimateFee { reply, .. } => drop(reply.send(Err(error))),
        BtcCommand::Unlock { reply, .. } => drop(reply.send(Err(error))),
        BtcCommand::Lock { reply } => drop(reply.send(Err(error))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
    use bdk_wallet::bitcoin::block::{Header, Version};
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::bitcoin::{
        absolute, transaction, Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf,
        Sequence, TxIn, TxMerkleNode, TxOut, Witness,
    };
    use bdk_wallet::chain::{BlockId, CheckPoint};
    use std::str::FromStr as _;

    const NET: BitcoinNetwork = BitcoinNetwork::Regtest;

    /// A regtest BIP 84 account xpub with its origin, distinct per `i`.
    fn test_xpub(i: u32) -> String {
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let mut seed = [7u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        let master = Xpriv::new_master(bdk_wallet::bitcoin::Network::Regtest, &seed).unwrap();
        let path = DerivationPath::from_str("m/84'/1'/0'").unwrap();
        let account = master.derive_priv(&secp, &path).unwrap();
        let xpub = Xpub::from_priv(&secp, &account);
        format!("[{}/84'/1'/0']{xpub}", master.fingerprint(&secp))
    }

    fn manifest(name: &str, i: u32, birthday: u32) -> BtcFleetManifest {
        BtcFleetManifest {
            name: name.to_string(),
            xpub: test_xpub(i),
            birthday,
            lookahead: None,
            initial_scan: None,
        }
    }

    fn tx(input_salt: u32, outputs: Vec<TxOut>) -> Transaction {
        let mut prev = [0u8; 32];
        prev[..4].copy_from_slice(&input_salt.to_le_bytes());
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array(prev), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: outputs,
        }
    }

    fn block(height: u32, prev: BlockHash, extra: Vec<Transaction>) -> Block {
        let mut coinbase = tx(u32::MAX - height, vec![]);
        coinbase.input[0].previous_output = OutPoint::null();
        coinbase.input[0].script_sig = ScriptBuf::from_bytes(height.to_le_bytes().to_vec());
        coinbase.output.push(TxOut {
            value: Amount::from_sat(50),
            script_pubkey: ScriptBuf::new(),
        });
        let mut txdata = vec![coinbase];
        txdata.extend(extra);
        Block {
            header: Header {
                version: Version::TWO,
                prev_blockhash: prev,
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1_700_000_000 + height,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: height,
            },
            txdata,
        }
    }

    fn open(store: &mut FleetStore, name: &str, i: u32, birthday: u32) -> Member {
        Member::open(store, &manifest(name, i, birthday), NET).unwrap()
    }

    fn address_script(member: &mut Member, index: u32) -> ScriptBuf {
        member
            .wallet
            .peek_address(KeychainKind::External, index)
            .script_pubkey()
    }

    /// An emitter-like source: a chain from genesis, extended block by block.
    struct Chain {
        tip: CheckPoint,
    }

    impl Chain {
        fn new(genesis: BlockHash) -> Chain {
            Chain {
                tip: CheckPoint::new(BlockId {
                    height: 0,
                    hash: genesis,
                }),
            }
        }

        fn next(&mut self, extra: Vec<Transaction>) -> bdk_bitcoind_rpc::BlockEvent<Block> {
            let height = self.tip.height() + 1;
            let block = block(height, self.tip.hash(), extra);
            self.tip = self
                .tip
                .clone()
                .push(BlockId {
                    height,
                    hash: block.block_hash(),
                })
                .unwrap();
            bdk_bitcoind_rpc::BlockEvent {
                block,
                checkpoint: self.tip.clone(),
            }
        }
    }

    fn write_file(dir: &Path, name: &str, body: &str) {
        std::fs::write(dir.join(format!("{name}.toml")), body).unwrap();
    }

    #[test]
    fn manifests_parse_skip_and_refuse_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        write_manifest(path, &manifest("alice", 1, 10)).unwrap();
        let mut bob = manifest("bob", 2, 20);
        bob.lookahead = Some(5);
        bob.initial_scan = Some(3);
        write_manifest(path, &bob).unwrap();
        // Refuses an overwrite.
        assert!(write_manifest(path, &manifest("bob", 3, 1)).is_err());
        write_file(
            path,
            "unknown-key",
            &format!("xpub = \"{}\"\nbirthday = 1\nufvk = \"x\"\n", test_xpub(4)),
        );
        write_file(
            path,
            "no-birthday",
            &format!("xpub = \"{}\"\n", test_xpub(5)),
        );
        write_file(path, "bad-xpub", "xpub = \"xpub-nope\"\nbirthday = 1\n");
        write_file(
            path,
            "bad name",
            &format!("xpub = \"{}\"\nbirthday = 1\n", test_xpub(6)),
        );
        std::fs::write(path.join("notes.txt"), "ignored").unwrap();

        let (manifests, skipped) = load_manifests(path, NET).unwrap();
        assert_eq!(manifests, vec![manifest("alice", 1, 10), bob]);
        let mut skipped: Vec<String> = skipped
            .iter()
            .map(|s| s.path.file_stem().unwrap().to_string_lossy().into_owned())
            .collect();
        skipped.sort();
        assert_eq!(
            skipped,
            ["bad name", "bad-xpub", "no-birthday", "unknown-key"]
        );

        // Two manifests holding one xpub are fatal.
        write_file(
            path,
            "alice-again",
            &format!("xpub = \"{}\"\nbirthday = 1\n", test_xpub(1)),
        );
        let err = load_manifests(path, NET).unwrap_err();
        assert!(format!("{err:#}").contains("same xpub"), "{err:#}");

        // A missing directory is an empty fleet.
        let (none, skipped) = load_manifests(&path.join("absent"), NET).unwrap();
        assert!(none.is_empty() && skipped.is_empty());
    }

    #[test]
    fn a_block_reaches_only_the_members_it_concerns() {
        let mut store = FleetStore::in_memory();
        let mut members = vec![
            open(&mut store, "a", 1, 1),
            open(&mut store, "b", 2, 1),
            open(&mut store, "c", 3, 1),
            // Born later: blocks below its birthday never reach it.
            open(&mut store, "late", 4, 3),
        ];
        let genesis = members[0].wallet.local_chain().genesis_hash();
        let mut chain = Chain::new(genesis);
        let pay_a = address_script(&mut members[0], 0);
        let pay_c = address_script(&mut members[2], 0);
        // One transaction paying two members, as a funder's batch would.
        let both = tx(
            1,
            vec![
                TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: pay_a,
                },
                TxOut {
                    value: Amount::from_sat(20_000),
                    script_pubkey: pay_c,
                },
            ],
        );
        route_block(&mut members, &chain.next(vec![both])).unwrap();
        route_block(&mut members, &chain.next(vec![])).unwrap();
        let counts: Vec<usize> = members
            .iter()
            .map(|m| m.wallet.transactions().count())
            .collect();
        assert_eq!(counts, vec![1, 0, 1, 0]);
        assert_eq!(
            members[0].wallet.balance().confirmed,
            Amount::from_sat(10_000)
        );
        assert_eq!(
            members[2].wallet.balance().confirmed,
            Amount::from_sat(20_000)
        );
        let tips: Vec<u32> = members.iter().map(Member::tip).collect();
        assert_eq!(tips, vec![2, 2, 2, 0]);
        let event = chain.next(vec![]);
        route_block(&mut members, &event).unwrap();
        assert!(members.iter().all(|m| m.tip() == 3));
        // A member already past a block skips it (no new staged change).
        for m in &mut members {
            let _ = m.wallet.take_staged();
        }
        route_block(&mut members, &event).unwrap();
        assert!(members.iter().all(|m| m.wallet.staged().is_none()));
    }

    /// The emitter never jumps over blocks a synced member still has to scan, and never
    /// asks the node for a height it does not have.
    #[test]
    fn the_emitter_starts_where_no_member_is_left_a_gap() {
        let mut store = FleetStore::in_memory();
        let mut members = vec![open(&mut store, "a", 1, 1)];
        let genesis = members[0].wallet.local_chain().genesis_hash();
        let mut chain = Chain::new(genesis);
        for _ in 0..5 {
            route_block(&mut members, &chain.next(vec![])).unwrap();
        }
        // Every member synced: on from the lowest tip.
        let (cp, start) = FleetActor::emitter_start(&members, NET, 9);
        assert_eq!((cp.height(), start), (5, 0));
        // A fresh member born inside the scanned range: cut below its birthday and jump.
        members.push(open(&mut store, "inside", 2, 3));
        let (cp, start) = FleetActor::emitter_start(&members, NET, 9);
        assert_eq!((cp.height(), start), (2, 3));
        // A fresh member born above the synced tip: no jump, or blocks 6..=7 would never
        // reach the synced member.
        members[1] = open(&mut store, "above", 3, 8);
        let (cp, start) = FleetActor::emitter_start(&members, NET, 9);
        assert_eq!((cp.height(), start), (5, 0));
        // Only fresh members: their lowest birthday, held to the node's tip while that
        // birthday is in the future.
        let fresh = vec![open(&mut store, "f1", 4, 8), open(&mut store, "f2", 5, 12)];
        let (cp, start) = FleetActor::emitter_start(&fresh, NET, 20);
        assert_eq!((cp.height(), start), (0, 8));
        let (cp, start) = FleetActor::emitter_start(&fresh, NET, 4);
        assert_eq!((cp.height(), start), (0, 4));
    }

    fn descriptor_id(member: &Member) -> bdk_wallet::chain::DescriptorId {
        member
            .wallet
            .public_descriptor(KeychainKind::External)
            .descriptor_id()
    }

    fn chain_update(cp: CheckPoint) -> Update {
        Update {
            chain: Some(cp),
            ..Default::default()
        }
    }

    /// A batch that ends below the node's chain is a segment of a walk, whatever the tips
    /// of members that were already synced: nobody is at the tip, and a pending rescan
    /// moves up to the segment's end instead of being called complete.
    #[test]
    fn a_kyoto_segment_below_the_tip_is_not_the_tip() {
        let mut store = FleetStore::in_memory();
        let mut members = vec![open(&mut store, "synced", 1, 1)];
        let genesis = members[0].wallet.local_chain().genesis_hash();
        let mut chain = Chain::new(genesis);
        for _ in 0..10 {
            route_block(&mut members, &chain.next(vec![])).unwrap();
        }
        members.push(open(&mut store, "fresh", 2, 1));
        let at = |height: u32| chain.tip.get(height).unwrap();
        let start = |cp: &CheckPoint| bdk_kyoto::HashCheckpoint::new(cp.height(), cp.hash());
        // The synced member is owed a rescan from height 2.
        let pending = start(&at(2));
        members[0].rescan_from = Some(pending);
        store
            .save_rescan(&members[0].id, pending.height, &pending.hash.to_string())
            .unwrap();
        let mut watches: Vec<ScriptWatch> = members
            .iter()
            .map(|m| ScriptWatch::new(&m.wallet, start(&at(0))))
            .collect();
        let batch = |members: &[Member], height: u32| -> Vec<_> {
            members
                .iter()
                .map(|m| (descriptor_id(m), chain_update(at(height))))
                .collect()
        };

        // A segment ending at height 4 of a chain 10 high.
        let updates = batch(&members, 4);
        let walk = |segment_from: u32| KyotoWalk {
            chain_height: Some(10),
            segment_from,
            segment_blocks: 4,
        };
        let outcome =
            apply_kyoto_batch(&mut members, &mut watches, &store, updates, walk(0)).unwrap();
        assert!(!outcome.at_tip);
        assert!(!outcome.rescan);
        assert_eq!(outcome.scanned.map(|block| block.height), Some(4));
        assert_eq!((members[0].tip(), members[1].tip()), (10, 4));
        assert_eq!(members[0].rescan_from.map(|cp| cp.height), Some(4));
        assert_eq!(
            store.rescan(&members[0].id).unwrap(),
            Some((4, at(4).hash().to_string()))
        );

        // The batch that reaches the chain's height is the tip, and completes the rescan.
        let updates = batch(&members, 10);
        let outcome =
            apply_kyoto_batch(&mut members, &mut watches, &store, updates, walk(4)).unwrap();
        assert!(outcome.at_tip);
        assert_eq!((members[0].tip(), members[1].tip()), (10, 10));
        assert_eq!(members[0].rescan_from, None);
        assert_eq!(store.rescan(&members[0].id).unwrap(), None);

        // A batch short of a segment's length is the tip even when the chain height has
        // already moved on: the client delivered it at what was the tip.
        assert!(walk(7).reaches_tip(Some(9)));
        assert!(!walk(5).reaches_tip(Some(9)));
        // With no chain height reported there is no walk to be a segment of.
        let unknown = KyotoWalk {
            chain_height: None,
            ..walk(0)
        };
        assert!(unknown.reaches_tip(Some(4)));
    }

    /// The thinning differential: a member followed for many blocks, written through the
    /// fleet's write path and reloaded through its load path, reads exactly as the same wallet
    /// kept in memory, and keeps following the chain.
    #[test]
    fn a_thinned_reload_reads_like_the_unthinned_wallet() {
        let mut store = FleetStore::in_memory();
        let mut members = vec![open(&mut store, "a", 1, 1)];
        let genesis = members[0].wallet.local_chain().genesis_hash();
        let mut chain = Chain::new(genesis);
        let mut written = BTreeSet::from([0]);
        let mut flushed_tip = 0;
        for height in 1..=1_200u32 {
            let extra = if height % 300 == 0 {
                let script = address_script(&mut members[0], height / 300);
                vec![tx(
                    height,
                    vec![TxOut {
                        value: Amount::from_sat(u64::from(height)),
                        script_pubkey: script,
                    }],
                )]
            } else {
                vec![]
            };
            route_block(&mut members, &chain.next(extra)).unwrap();
            let member = &mut members[0];
            let staged = member.wallet.staged().unwrap();
            let crossed =
                height / FLEET_FLUSH_EVERY_BLOCKS != flushed_tip / FLEET_FLUSH_EVERY_BLOCKS;
            if crossed || has_wallet_content(staged) {
                let mut cs = staged.clone();
                written.extend(thin_for_write(&mut cs, &written, FLEET_DENSE_TIP_BLOCKS));
                store.append(&[(member.id.as_str(), &cs)]).unwrap();
                let _ = member.wallet.take_staged();
                flushed_tip = height;
            }
        }
        // The last stretch of blocks, as the shutdown write does.
        let member = &mut members[0];
        if let Some(staged) = member.wallet.take_staged() {
            let mut cs = staged;
            thin_for_write(&mut cs, &written, FLEET_DENSE_TIP_BLOCKS);
            store.append(&[(member.id.as_str(), &cs)]).unwrap();
        }
        let full = &members[0];
        let (thinned, _) =
            load_wallet(&mut store, &full.id, &full.keys, DEFAULT_LOOKAHEAD).unwrap();
        assert!(thinned.local_chain().iter_checkpoints().count() < 200);
        assert_eq!(
            thinned.latest_checkpoint().block_id(),
            full.wallet.latest_checkpoint().block_id()
        );
        assert_eq!(thinned.balance(), full.wallet.balance());
        let reads = |w: &Wallet| {
            let mut txs: Vec<String> = w
                .transactions()
                .map(|t| format!("{} {:?}", t.tx_node.txid, t.chain_position))
                .collect();
            txs.sort();
            let mut utxos: Vec<String> = w
                .list_unspent()
                .map(|u| format!("{} {:?}", u.outpoint, u.chain_position))
                .collect();
            utxos.sort();
            (txs, utxos)
        };
        assert_eq!(reads(&thinned), reads(&full.wallet));
        assert_eq!(reads(&thinned).0.len(), 4);
        let read_view = |w: &Wallet| {
            let r = WalletReads::new(DEFAULT_LOOKAHEAD, 0, false);
            (
                format!("{:?}", r.balance(w)),
                format!("{:?}", r.list_unspent(w)),
                format!("{:?}", tx_history(w, 100, 0)),
            )
        };
        assert_eq!(read_view(&thinned), read_view(&full.wallet));

        // The reloaded member keeps following the chain.
        let mut reloaded = vec![Member {
            wallet: thinned,
            ..open(&mut FleetStore::in_memory(), "a", 1, 1)
        }];
        route_block(&mut reloaded, &chain.next(vec![])).unwrap();
        assert_eq!(reloaded[0].tip(), 1_201);
    }

    /// A reorg inside the dense window replaces the member's blocks and drops a transaction
    /// that was only in the replaced branch back to unconfirmed.
    #[test]
    fn a_shallow_reorg_is_followed() {
        let mut store = FleetStore::in_memory();
        let mut members = vec![open(&mut store, "a", 1, 1)];
        let genesis = members[0].wallet.local_chain().genesis_hash();
        let mut chain = Chain::new(genesis);
        for _ in 0..10 {
            route_block(&mut members, &chain.next(vec![])).unwrap();
        }
        let fork = chain.tip.clone();
        let script = address_script(&mut members[0], 0);
        let pay = tx(
            9,
            vec![TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: script,
            }],
        );
        route_block(&mut members, &chain.next(vec![pay.clone()])).unwrap();
        route_block(&mut members, &chain.next(vec![])).unwrap();
        assert_eq!(
            members[0].wallet.balance().confirmed,
            Amount::from_sat(5_000)
        );

        // The other branch, from the fork, one block longer, without the payment.
        let mut other = Chain { tip: fork };
        let mut events = Vec::new();
        for i in 0..3 {
            let mut e = other.next(vec![tx(1_000 + i, vec![])]);
            // A different header (the test blocks' merkle root is fixed), so the hash differs
            // from the first branch's at the same height.
            let height = e.checkpoint.height();
            e.block.header.nonce = height ^ 0x5a5a_0000;
            if let Some(prev) = events
                .last()
                .map(|p: &bdk_bitcoind_rpc::BlockEvent<Block>| p.block.block_hash())
            {
                e.block.header.prev_blockhash = prev;
            }
            let id = BlockId {
                height,
                hash: e.block.block_hash(),
            };
            other.tip = other.tip.prev().unwrap().push(id).unwrap();
            e.checkpoint = other.tip.clone();
            events.push(e);
        }
        for e in &events {
            route_block(&mut members, e).unwrap();
        }
        let member = &members[0];
        assert_eq!(
            member.wallet.latest_checkpoint().block_id(),
            other.tip.block_id()
        );
        assert_eq!(member.wallet.balance().confirmed, Amount::ZERO);
    }
}
