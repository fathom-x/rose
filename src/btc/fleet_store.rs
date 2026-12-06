//! The Bitcoin fleet's database: one SQLite file holding every member's BDK changesets.
//!
//! Each member is a plain `bdk_wallet::Wallet`, keyed here by its external descriptor's id
//! (hex), never by its wallet name: the name is the manifest's file stem and can be changed by
//! an operator, the descriptor cannot. Rows are serde-JSON `ChangeSet`s, the same encoding as
//! the per-wallet [`Persister`](crate::btc::store::Persister).
//!
//! Every block moves every member's chain tip, so an unthinned log would grow by one row per
//! member per block and each member would keep a checkpoint per block it ever saw. Two rules
//! keep both bounded:
//!
//! - **At write** ([`thin_for_write`]), a changeset keeps from its chain only what a later load
//!   needs: removals, the heights its transactions are anchored at, the top
//!   [`FLEET_DENSE_TIP_BLOCKS`] heights, and anchor heights already written (so a reorg's
//!   replacement reaches the log).
//! - **At load** ([`FleetStore::load_member`]), a member's rows are merged into one changeset,
//!   its chain cut to genesis, every anchor height, the caller's extra heights and the top
//!   [`FLEET_DENSE_TIP_BLOCKS`] heights, and the member's rows replaced by that one row.
//!
//! An anchor height is never dropped: `LocalChain::is_block_in_chain` answers "unknown" for a
//! height the chain does not hold, and the wallet would then report the transaction
//! unconfirmed.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use bdk_wallet::chain::Merge as _;
use bdk_wallet::ChangeSet;
use rusqlite::Connection;

/// The fleet database inside its directory, and the WAL sidecars that go with it. `rose
/// rescan` for the fleet deletes exactly this list; every member then rebuilds from its
/// manifest.
pub const FLEET_STORE_ARTIFACTS: [&str; 3] =
    ["fleet.sqlite", "fleet.sqlite-wal", "fleet.sqlite-shm"];

/// How many checkpoints below a member's tip a load keeps densely: the depth a reorg can be
/// followed without the fallback of re-applying the upstream's chain.
pub const FLEET_DENSE_TIP_BLOCKS: u32 = 144;

/// How long a write waits on another connection's lock before failing (`busy_timeout`).
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The layout this module reads and writes, stamped in `user_version`; a database from a
/// newer build is refused.
const SCHEMA_VERSION: i64 = 1;

/// The fleet database path inside `dir`.
pub fn fleet_db_path(dir: &Path) -> PathBuf {
    dir.join(FLEET_STORE_ARTIFACTS[0])
}

/// One SQLite connection over the fleet's changeset log.
pub struct FleetStore {
    conn: Connection,
}

impl FleetStore {
    /// Open (creating the directory and tables as needed) the fleet database in `dir`.
    pub fn open(dir: &Path) -> anyhow::Result<FleetStore> {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        let path = fleet_db_path(dir);
        let conn = Connection::open(&path).with_context(|| format!("open {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .context("set WAL mode")?;
        conn.busy_timeout(BUSY_TIMEOUT)
            .context("set the busy timeout")?;
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .context("read the schema version")?;
        if version == 0 {
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)
                .context("stamp the schema version")?;
        } else if version > SCHEMA_VERSION {
            anyhow::bail!(
                "{} was written by a newer rose (schema version {version}; this build reads \
                 {SCHEMA_VERSION}). Upgrade rose, or stop the daemon and delete it (with its \
                 -wal and -shm files): the fleet rebuilds it from the manifests and the chain",
                path.display()
            );
        }
        let store = FleetStore { conn };
        store.create_tables()?;
        Ok(store)
    }

    /// An in-memory store, for tests.
    #[cfg(test)]
    pub fn in_memory() -> FleetStore {
        let store = FleetStore {
            conn: Connection::open_in_memory().expect("in-memory sqlite"),
        };
        store.create_tables().expect("create tables");
        store
    }

    fn create_tables(&self) -> anyhow::Result<()> {
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS fleet_changesets (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    member TEXT NOT NULL,
                    changeset TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS fleet_changesets_member
                    ON fleet_changesets (member, seq);
                CREATE TABLE IF NOT EXISTS fleet_rescans (
                    member TEXT PRIMARY KEY,
                    height INTEGER NOT NULL,
                    hash TEXT NOT NULL
                );",
            )
            .context("create the fleet tables")
    }

    /// Every member id the log holds rows for.
    pub fn members(&self) -> anyhow::Result<BTreeSet<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT member FROM fleet_changesets")
            .context("list fleet members")?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .context("list fleet members")?;
        rows.map(|r| r.context("read a fleet member id")).collect()
    }

    /// Load one member: merge its rows, thin the chain (see the module doc; `keep` names extra
    /// heights to hold), and replace its rows with the one result, in one transaction. `None`
    /// when the member has no rows.
    pub fn load_member(
        &mut self,
        member: &str,
        keep: &BTreeSet<u32>,
    ) -> anyhow::Result<Option<ChangeSet>> {
        let tx = self.conn.transaction().context("begin the member load")?;
        let mut merged: Option<ChangeSet> = None;
        {
            let mut stmt = tx
                .prepare(
                    "SELECT seq, changeset FROM fleet_changesets WHERE member = ?1 ORDER BY seq",
                )
                .context("read member changesets")?;
            let rows = stmt
                .query_map([member], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                })
                .context("read member changesets")?;
            for row in rows {
                let (seq, encoded) = row.context("read a member changeset row")?;
                let changeset: ChangeSet = serde_json::from_str(&encoded).with_context(|| {
                    format!(
                        "decode fleet changeset row {seq}: written with an encoding this rose \
                         cannot read; stop the daemon and delete the fleet database (with its \
                         -wal and -shm files) to rebuild it from the manifests and the chain"
                    )
                })?;
                merged
                    .get_or_insert_with(ChangeSet::default)
                    .merge(changeset);
            }
        }
        let Some(mut merged) = merged else {
            return Ok(None);
        };
        thin_for_load(&mut merged, keep, FLEET_DENSE_TIP_BLOCKS);
        let encoded = serde_json::to_string(&merged).context("encode changeset")?;
        tx.execute("DELETE FROM fleet_changesets WHERE member = ?1", [member])
            .context("compact member changesets")?;
        tx.execute(
            "INSERT INTO fleet_changesets (member, changeset) VALUES (?1, ?2)",
            [member, encoded.as_str()],
        )
        .context("write the compacted changeset")?;
        tx.commit().context("commit the member load")?;
        Ok(Some(merged))
    }

    /// Append one changeset per member, all in one transaction: a pass either reaches the log
    /// for every member or for none. Empty changesets are skipped.
    pub fn append(&mut self, rows: &[(&str, &ChangeSet)]) -> anyhow::Result<()> {
        let tx = self.conn.transaction().context("begin the fleet write")?;
        {
            let mut stmt = tx
                .prepare("INSERT INTO fleet_changesets (member, changeset) VALUES (?1, ?2)")
                .context("prepare the fleet write")?;
            for (member, changeset) in rows {
                if changeset.is_empty() {
                    continue;
                }
                let encoded = serde_json::to_string(changeset).context("encode changeset")?;
                stmt.execute([*member, encoded.as_str()])
                    .context("append a fleet changeset")?;
            }
        }
        tx.commit().context("commit the fleet write")
    }

    /// Delete every row of `member`; returns how many went.
    pub fn purge(&mut self, member: &str) -> anyhow::Result<usize> {
        self.conn
            .execute("DELETE FROM fleet_rescans WHERE member = ?1", [member])
            .context("purge a fleet member's pending rescan")?;
        self.conn
            .execute("DELETE FROM fleet_changesets WHERE member = ?1", [member])
            .context("purge a fleet member")
    }

    /// A member's pending light-client rescan: the checkpoint its next scan restarts from
    /// because an update revealed addresses past the scripts the client watched. Kept until
    /// the rescan completes, so a restart resumes it.
    pub fn rescan(&self, member: &str) -> anyhow::Result<Option<(u32, String)>> {
        use rusqlite::OptionalExtension as _;
        self.conn
            .query_row(
                "SELECT height, hash FROM fleet_rescans WHERE member = ?1",
                [member],
                |row| Ok((row.get::<_, u32>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .context("read a fleet member's pending rescan")
    }

    /// Record a member's pending rescan (see [`Self::rescan`]), replacing any earlier one.
    pub fn save_rescan(&self, member: &str, height: u32, hash: &str) -> anyhow::Result<()> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO fleet_rescans (member, height, hash) VALUES (?1, ?2, ?3)",
                rusqlite::params![member, height, hash],
            )
            .context("record a fleet member's pending rescan")?;
        Ok(())
    }

    /// Drop a member's completed rescan.
    pub fn clear_rescan(&self, member: &str) -> anyhow::Result<()> {
        self.conn
            .execute("DELETE FROM fleet_rescans WHERE member = ?1", [member])
            .context("clear a fleet member's rescan")?;
        Ok(())
    }
}

/// The heights a changeset's transactions are anchored at.
fn anchor_heights(changeset: &ChangeSet) -> BTreeSet<u32> {
    changeset
        .tx_graph
        .anchors
        .iter()
        .map(|(anchor, _)| anchor.block_id.height)
        .collect()
}

/// Cut a merged changeset's chain for a load: drop removals, keep genesis, every anchor height,
/// `keep`, and the top `dense_tip` heights.
pub fn thin_for_load(changeset: &mut ChangeSet, keep: &BTreeSet<u32>, dense_tip: u32) {
    let anchors = anchor_heights(changeset);
    let blocks = &mut changeset.local_chain.blocks;
    blocks.retain(|_, hash| hash.is_some());
    let dense_from = blocks
        .keys()
        .next_back()
        .map_or(0, |tip| tip.saturating_sub(dense_tip.saturating_sub(1)));
    blocks.retain(|height, _| {
        *height == 0 || *height >= dense_from || anchors.contains(height) || keep.contains(height)
    });
}

/// Cut a changeset's chain for a write: keep removals, anchor heights, the top `dense_tip`
/// heights below its tip, and every height in `written` (an anchor height the member's log
/// already holds, which a reorg may be replacing). Returns the anchor heights kept, for the
/// caller to add to `written`.
pub fn thin_for_write(
    changeset: &mut ChangeSet,
    written: &BTreeSet<u32>,
    dense_tip: u32,
) -> BTreeSet<u32> {
    let anchors = anchor_heights(changeset);
    let blocks = &mut changeset.local_chain.blocks;
    let dense_from = blocks
        .iter()
        .rev()
        .find(|(_, hash)| hash.is_some())
        .map_or(u32::MAX, |(tip, _)| {
            tip.saturating_sub(dense_tip.saturating_sub(1))
        });
    blocks.retain(|height, hash| {
        hash.is_none()
            || *height >= dense_from
            || anchors.contains(height)
            || written.contains(height)
    });
    anchors
}

/// The chain heights a changeset holds (for seeding a member's `written` set at load).
pub fn chain_heights(changeset: &ChangeSet) -> BTreeSet<u32> {
    changeset
        .local_chain
        .blocks
        .iter()
        .filter(|(_, hash)| hash.is_some())
        .map(|(height, _)| *height)
        .collect()
}

/// Whether a changeset holds anything beyond chain checkpoints (transactions, anchors,
/// revealed indexes, descriptors): such a change is written at once, where a chain-only one
/// may wait for the next flush.
pub fn has_wallet_content(changeset: &ChangeSet) -> bool {
    changeset.descriptor.is_some()
        || changeset.change_descriptor.is_some()
        || changeset.network.is_some()
        || !changeset.tx_graph.is_empty()
        || !changeset.indexer.is_empty()
        || !changeset.locked_outpoints.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::bitcoin::{BlockHash, Txid};
    use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};

    fn hash(n: u32) -> BlockHash {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&n.to_le_bytes());
        bytes[31] = 1;
        BlockHash::from_byte_array(bytes)
    }

    /// A changeset with a dense chain `0..=tip` and one transaction anchored at each of
    /// `anchors`.
    fn chain(tip: u32, anchors: &[u32]) -> ChangeSet {
        let mut cs = ChangeSet::default();
        for h in 0..=tip {
            cs.local_chain.blocks.insert(h, Some(hash(h)));
        }
        for (i, &h) in anchors.iter().enumerate() {
            let mut txid = [0u8; 32];
            txid[0] = i as u8 + 1;
            cs.tx_graph.anchors.insert((
                ConfirmationBlockTime {
                    block_id: BlockId {
                        height: h,
                        hash: hash(h),
                    },
                    confirmation_time: 0,
                },
                Txid::from_byte_array(txid),
            ));
        }
        cs
    }

    #[test]
    fn a_load_keeps_genesis_anchors_the_kept_set_and_the_dense_tip() {
        let mut cs = chain(1_000, &[17, 500]);
        cs.local_chain.blocks.insert(1_001, None);
        thin_for_load(&mut cs, &BTreeSet::from([42]), 10);
        let heights: Vec<u32> = cs.local_chain.blocks.keys().copied().collect();
        let mut expected = vec![0, 17, 42, 500];
        expected.extend(991..=1_000);
        assert_eq!(heights, expected);
    }

    #[test]
    fn a_write_keeps_removals_anchors_the_dense_window_and_written_heights() {
        let mut cs = chain(1_000, &[17]);
        cs.local_chain.blocks.insert(300, None);
        let anchors = thin_for_write(&mut cs, &BTreeSet::from([5]), 3);
        assert_eq!(anchors, BTreeSet::from([17]));
        let heights: Vec<(u32, bool)> = cs
            .local_chain
            .blocks
            .iter()
            .map(|(h, v)| (*h, v.is_some()))
            .collect();
        assert_eq!(
            heights,
            vec![
                (5, true),
                (17, true),
                (300, false),
                (998, true),
                (999, true),
                (1_000, true)
            ]
        );
    }

    #[test]
    fn members_load_only_their_own_rows_and_a_load_compacts_them() {
        let mut store = FleetStore::in_memory();
        let a1 = chain(3, &[]);
        let mut a2 = ChangeSet::default();
        a2.local_chain.blocks.insert(4, Some(hash(4)));
        let b = chain(9, &[2]);
        store.append(&[("a", &a1), ("b", &b)]).unwrap();
        store.append(&[("a", &a2)]).unwrap();
        assert_eq!(
            store.members().unwrap(),
            BTreeSet::from(["a".to_string(), "b".to_string()])
        );
        let loaded = store.load_member("a", &BTreeSet::new()).unwrap().unwrap();
        assert_eq!(chain_heights(&loaded), BTreeSet::from([0, 1, 2, 3, 4]));
        assert!(loaded.tx_graph.anchors.is_empty());
        let rows: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM fleet_changesets WHERE member = 'a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rows, 1);
        // Loading again reads the compacted row back unchanged.
        let again = store.load_member("a", &BTreeSet::new()).unwrap().unwrap();
        assert_eq!(chain_heights(&again), chain_heights(&loaded));
        assert_eq!(store.load_member("c", &BTreeSet::new()).unwrap(), None);
        assert_eq!(store.purge("b").unwrap(), 1);
        assert_eq!(store.members().unwrap(), BTreeSet::from(["a".to_string()]));
    }

    #[test]
    fn wallet_content_is_told_apart_from_a_chain_only_change() {
        let mut cs = chain(5, &[]);
        assert!(!has_wallet_content(&cs));
        cs.indexer
            .last_revealed
            .insert(bdk_wallet::chain::DescriptorId::all_zeros(), 3);
        assert!(has_wallet_content(&cs));
    }
}
