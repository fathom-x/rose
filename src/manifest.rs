//! The coin-neutral half of a fleet's wallet manifests: one small TOML file per wallet in a
//! directory, named by the wallet, written atomically, read with a skip-and-report rule.
//!
//! Each fleet ([`crate::fleet`] for Zcash, `crate::btc::fleet` for Bitcoin) owns its payload
//! (a viewing key or an account xpub, plus a birthday) and parses it; the file handling below is
//! shared, so both fleets give the same guarantees for the file that is a member's only record.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context as _};

/// A manifest that could not be served, and why.
///
/// Kept rather than discarded because the operator needs to see it: the file exists, so somebody
/// meant that wallet to be watched, and a silently ignored one looks identical to a wallet that
/// is merely still catching up.
#[derive(Debug, Clone)]
pub struct SkippedManifest {
    /// The file that could not be read.
    pub path: PathBuf,
    /// Why, rendered for a log line and for `listwalletdir`.
    pub reason: String,
}

/// Read every `.toml` manifest in `dir` through `read`, returning the parsed ones in path order
/// and the unreadable ones as [`SkippedManifest`]s.
///
/// A missing directory is an empty fleet, not an error; an unreadable directory is an error.
/// Non-`.toml` entries are ignored, so an operator's notes or a leftover `.tmp` file cannot
/// break startup. `read` gets the path and the wallet name (the file stem, already checked by
/// [`check_wallet_name`]).
pub fn read_manifest_dir<T>(
    dir: &Path,
    read: impl Fn(&Path, String) -> anyhow::Result<T>,
) -> anyhow::Result<(Vec<T>, Vec<SkippedManifest>)> {
    if !dir.exists() {
        return Ok((Vec::new(), Vec::new()));
    }
    let entries = std::fs::read_dir(dir)
        .with_context(|| format!("reading the fleet manifest directory {}", dir.display()))?;
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry
            .with_context(|| format!("listing {}", dir.display()))?
            .path();
        if path.extension().and_then(|e| e.to_str()) == Some("toml") {
            paths.push(path);
        }
    }
    paths.sort();
    let mut members = Vec::new();
    let mut skipped = Vec::new();
    for path in paths {
        match manifest_name(&path).and_then(|name| read(&path, name)) {
            Ok(member) => members.push(member),
            Err(e) => skipped.push(SkippedManifest {
                path,
                reason: format!("{e:#}"),
            }),
        }
    }
    Ok((members, skipped))
}

/// Write `body` as the manifest for `name` in `manifest_dir`, atomically, refusing to overwrite
/// an existing one.
///
/// Temp + fsync + rename within `manifest_dir`, so the manifest is only ever observed whole. A
/// bare `write` truncates first, and a crash in that window leaves a zero-or-partial-length
/// `.toml` holding a wallet's only copy of its key material - the file is the key, not a cache,
/// so there is nothing to rebuild it from. The temporary carries a `.tmp` suffix rather than
/// `.toml`, so [`read_manifest_dir`] skips it if one is ever left behind.
pub fn write_manifest_atomic(manifest_dir: &Path, name: &str, body: &str) -> anyhow::Result<()> {
    std::fs::create_dir_all(manifest_dir).with_context(|| {
        format!(
            "creating the fleet manifest directory {}",
            manifest_dir.display()
        )
    })?;
    let path = manifest_path_in(manifest_dir, name);
    if path.exists() {
        return Err(anyhow!(
            "a manifest for '{name}' already exists at {}",
            path.display()
        ));
    }
    let tmp = path.with_extension("toml.tmp");
    let mut f = std::fs::File::create(&tmp)
        .with_context(|| format!("creating the temporary manifest {}", tmp.display()))?;
    f.write_all(body.as_bytes())
        .with_context(|| format!("writing the temporary manifest {}", tmp.display()))?;
    // Durability before visibility: the rename can otherwise land while the contents are
    // still only in the page cache, which on a crash yields the empty file this is avoiding.
    f.sync_all()
        .with_context(|| format!("flushing the temporary manifest {}", tmp.display()))?;
    drop(f);
    std::fs::rename(&tmp, &path).with_context(|| {
        format!(
            "renaming {} into place as {}",
            tmp.display(),
            path.display()
        )
    })?;
    // Best-effort: the manifest is durable and in place at this point, so a directory that
    // cannot be fsynced (or a filesystem that does not support it) must not fail the
    // onboarding. It only affects whether the *rename* survives a power loss.
    if let Some(parent) = path.parent() {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// A manifest's path: the wallet name is the file stem, which is what makes the name routable
/// and unique within the directory.
pub fn manifest_path_in(manifest_dir: &Path, name: &str) -> PathBuf {
    manifest_dir.join(format!("{name}.toml"))
}

/// The wallet name a manifest file carries: its file stem, checked by [`check_wallet_name`].
pub fn manifest_name(path: &Path) -> anyhow::Result<String> {
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow!("fleet manifest {} has no usable file name", path.display()))?
        .to_string();
    check_wallet_name(&name, path)?;
    Ok(name)
}

/// Reject a manifest file name that cannot serve as a wallet name.
///
/// The name reaches the RPC surface as `/wallet/<name>`, so it is bounded to the characters that
/// survive a URL path segment unambiguously. This is a refusal rather than a sanitization: a
/// name that had to be rewritten to be routable would not be the name the operator is
/// reconciling against.
pub fn check_wallet_name(name: &str, path: &Path) -> anyhow::Result<()> {
    if name.is_empty() {
        return Err(anyhow!(
            "fleet manifest {} has an empty name",
            path.display()
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(anyhow!(
            "fleet manifest {} names the wallet '{name}', which is not addressable as \
             /wallet/<name>: use ASCII letters, digits, '-', '_' or '.'",
            path.display()
        ));
    }
    Ok(())
}
