//! Black-box CLI acceptance tests: run the compiled `rose` binary as a subprocess and
//! assert exit codes and output, modeled on zallet's `tests/acceptance.rs`. The
//! restore-then-serve flows also run the sibling `rosed` daemon (see [`rosed`]).
//!
//! Everything here is offline except the `#[ignore]`d init test, which follows the
//! repo convention for tests that hit the public testnet lightwalletd
//! (`cargo test -- --include-ignored`).

use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn rose() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rose"))
}

/// The daemon, for the flows that need one: `rosed` is another package's binary, so cargo
/// hands out no `CARGO_BIN_EXE_rosed` here; it sits next to `rose` in the same target
/// directory once the workspace is built (`cargo test --workspace`, or `cargo build -p rosed`
/// first).
fn rosed() -> Command {
    let path = std::path::Path::new(env!("CARGO_BIN_EXE_rose")).with_file_name(if cfg!(windows) {
        "rosed.exe"
    } else {
        "rosed"
    });
    assert!(
        path.exists(),
        "{} is not built: run `cargo test --workspace` (or `cargo build -p rosed` first)",
        path.display()
    );
    Command::new(path)
}

/// Run to completion, killing the child if it is still alive after `timeout` - a
/// startup-failure path that regresses into a running daemon should fail the test,
/// not hang CI.
///
/// Both pipes are drained by reader threads *while* the child runs, rather than collected
/// after it exits: a child writing more than the pipe buffer (~64 KiB) otherwise blocks in
/// `write` forever, and the deadline above turns that into "did not exit within 10s" - a
/// timeout that looks like a hung daemon but is really this harness holding the pipe shut.
/// `rose licenses` emits ~290 KiB and hit exactly that.
fn run_with_timeout(mut cmd: Command, timeout: Duration) -> Output {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .spawn()
        .expect("spawning rose");
    let mut out_pipe = child.stdout.take().expect("piped stdout");
    let mut err_pipe = child.stderr.take().expect("piped stderr");
    let readers = (
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut out_pipe, &mut buf).expect("reading stdout");
            buf
        }),
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut err_pipe, &mut buf).expect("reading stderr");
            buf
        }),
    );
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().expect("polling rose") {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                // Killing the child closes its ends of both pipes, so the readers see EOF and
                // the joins below cannot hang.
                child.kill().ok();
                child.wait().ok();
                readers.0.join().ok();
                readers.1.join().ok();
                panic!("rose did not exit within {timeout:?}; expected a fast failure");
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    Output {
        status,
        stdout: readers.0.join().expect("stdout reader"),
        stderr: readers.1.join().expect("stderr reader"),
    }
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn version_prints_name_and_semver() {
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.arg("--version");
            c
        },
        Duration::from_secs(10),
    );
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut words = stdout.split_whitespace();
    assert_eq!(words.next(), Some("rose"));
    let version = words.next().expect("version after name");
    assert!(
        version.split('.').count() >= 3
            && version.chars().next().is_some_and(|c| c.is_ascii_digit()),
        "expected semver, got {version:?}"
    );
}

/// The subcommand table in `--help` is exactly the set the binary ships. One run, one table: this
/// was four near-identical tests, each spawning the binary to grep its help for one word, which
/// cost four process spawns, missed half the subcommands, and matched substrings - `config` is
/// satisfied by `example-config`, `chain` by `chain-info` - so it is the first token of each line
/// in clap's `Commands:` block that is compared here, as a set, so a renamed or dropped subcommand
/// fails and a new one has to be added below.
#[test]
fn help_lists_every_subcommand() {
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.arg("--help");
            c
        },
        Duration::from_secs(10),
    );
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let listed: std::collections::BTreeSet<&str> = stdout
        .lines()
        .skip_while(|l| l.trim_end() != "Commands:")
        .skip(1)
        .take_while(|l| l.starts_with("  "))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    let expected: std::collections::BTreeSet<&str> = [
        "init",
        "export-ufvk",
        "export-xpub",
        "derive-address",
        "rpcauth",
        "example-config",
        "licenses",
        "config",
        "rescan",
        "chain-info",
        "help",
    ]
    .into_iter()
    .collect();
    assert_eq!(listed, expected, "help's Commands block: {stdout}");
}

#[test]
fn unknown_flag_is_a_usage_error() {
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.arg("--definitely-not-a-flag");
            c
        },
        Duration::from_secs(10),
    );
    // clap's conventional usage-error exit code, same as bitcoind's arg parsing.
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr_of(&out));
}

/// `rose rpcauth <user> [password]` generates a salted `[rpc] auth` line with no external
/// `rpcauth.py`. With an explicit password it emits just the line; without one it also prints
/// the minted password. The emitted line must be a well-formed `<user>:<salt>$<64 hex>` entry.
#[test]
fn rpcauth_generates_credential_line() {
    fn auth_line(stdout: &str) -> &str {
        stdout
            .lines()
            .find_map(|l| l.trim().strip_prefix("auth = [\""))
            .and_then(|l| l.strip_suffix("\"]"))
            .expect("an auth = [\"...\"] line")
    }

    // Explicit password: line only, no secret printed back.
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args(["rpcauth", "alice", "hunter2"]);
            c
        },
        Duration::from_secs(10),
    );
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let entry = auth_line(&stdout);
    let (user, pwhash) = entry.split_once(':').expect("user:hash");
    assert_eq!(user, "alice");
    let (salt, hash) = pwhash.split_once('$').expect("salt$hash");
    assert!(!salt.is_empty() && salt.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(hash.len(), 64);
    assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(
        !stdout.contains("password"),
        "explicit password must not print a generated secret: {stdout}"
    );

    // No password: a secret is generated and printed alongside the line.
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args(["rpcauth", "bob"]);
            c
        },
        Duration::from_secs(10),
    );
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let entry = auth_line(&stdout);
    assert!(entry.starts_with("bob:"));
    assert!(
        stdout.to_lowercase().contains("password"),
        "a generated password must be surfaced: {stdout}"
    );
}

/// A malformed `--ufvk` fails fast and offline: the key is parsed before any upstream
/// connection (so no server is contacted for a key that can never import).
#[cfg(feature = "zcash")]
#[test]
fn init_with_invalid_ufvk_fails_before_any_network_io() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--regtest",
                // A dead local endpoint: if init wrongly dialed before parsing the UFVK, the
                // connect error (not the parse error) would surface.
                "--server",
                "127.0.0.1:1",
                "init",
                "--ufvk",
                "not-a-viewing-key",
            ]);
            c
        },
        Duration::from_secs(30),
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("invalid unified full viewing key"),
        "stderr: {}",
        stderr_of(&out)
    );
    // No wallet was created for the bad key.
    assert!(!dir.path().join("default").join("keys.toml").exists());
}

/// `--ufvk` is a watch-only init: combining it with `--restore` (a mnemonic) or `--encrypt`
/// (a passphrase over the mnemonic) is contradictory, refused at the clap level.
#[test]
fn init_ufvk_conflicts_with_restore_and_encrypt() {
    for other in ["--restore", "--encrypt"] {
        let dir = tempfile::tempdir().unwrap();
        let out = run_with_timeout(
            {
                let mut c = rose();
                c.args([
                    "--datadir",
                    dir.path().to_str().unwrap(),
                    "--regtest",
                    "init",
                    "--ufvk",
                    "uviewregtest1fake",
                    other,
                ]);
                c
            },
            Duration::from_secs(10),
        );
        // clap's conventional usage-error exit code.
        assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr_of(&out));
        assert!(
            stderr_of(&out).contains("cannot be used with"),
            "stderr: {}",
            stderr_of(&out)
        );
    }
}

// `export-ufvk` refusing cleanly on an uninitialized wallet is asserted by
// `export_ufvk_is_not_blocked_by_the_datadir_lock` below, which makes the same two claims (exit 1,
// "not initialized") and one more - that the refusal is its own, not the lock guard's.

/// Single-instance guard: a datadir-writing command (`init`) refuses to start when the datadir
/// is already locked by another rose. The test process holds the lock (standing in for a running
/// daemon); the spawned `rose init` must bail fast with the "already running" message - the lock
/// is taken before any network or filesystem work, so this is offline.
#[test]
fn init_refuses_when_datadir_is_already_locked() {
    let dir = tempfile::tempdir().unwrap();
    let _held = rosed::lock::lock_datadir(dir.path()).expect("acquire the datadir lock");

    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--regtest",
                "init",
            ]);
            c
        },
        Duration::from_secs(10),
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "init against a locked datadir should refuse; stderr: {}",
        stderr_of(&out)
    );
    assert!(
        stderr_of(&out).contains("already running"),
        "stderr: {}",
        stderr_of(&out)
    );
}

/// The read-only `export-ufvk` is deliberately exempt from the datadir lock (it only reads the
/// wallet DB, so it is safe to run alongside a live daemon). Even with the lock held, it must get
/// past the guard and fail on its own "not initialized" check - never on "already running".
#[cfg(feature = "zcash")]
#[test]
fn export_ufvk_is_not_blocked_by_the_datadir_lock() {
    let dir = tempfile::tempdir().unwrap();
    let _held = rosed::lock::lock_datadir(dir.path()).expect("acquire the datadir lock");

    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--regtest",
                "export-ufvk",
            ]);
            c
        },
        Duration::from_secs(10),
    );
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("not initialized"),
        "export-ufvk should reach its own check, not the lock guard; stderr: {stderr}"
    );
    assert!(
        !stderr.contains("already running"),
        "export-ufvk must not be blocked by the datadir lock; stderr: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// rescan
// ---------------------------------------------------------------------------

/// `rescan` deletes the wallet database, so like `init` it must take the datadir lock and
/// refuse while a daemon (or another writer) owns the directory - the guard that keeps the
/// database from being wiped out from under a live wallet.
#[test]
fn rescan_refuses_when_datadir_is_already_locked() {
    let dir = tempfile::tempdir().unwrap();
    let _held = rosed::lock::lock_datadir(dir.path()).expect("acquire the datadir lock");

    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--regtest",
                "rescan",
                "--yes",
            ]);
            c
        },
        Duration::from_secs(10),
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "rescan against a locked datadir should refuse; stderr: {}",
        stderr_of(&out)
    );
    assert!(
        stderr_of(&out).contains("already running"),
        "stderr: {}",
        stderr_of(&out)
    );
}

/// An uninitialized wallet has no `keys.toml` - the only record the rebuild would run from -
/// so `rescan` refuses rather than deleting whatever is there.
#[test]
fn rescan_refuses_an_uninitialized_wallet() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--regtest",
                "rescan",
                "--yes",
            ]);
            c
        },
        Duration::from_secs(10),
    );
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("not initialized"), "stderr: {stderr}");
}

// ---------------------------------------------------------------------------
// example-config
// ---------------------------------------------------------------------------

/// The default mode: emit the annotated config on stdout, byte-for-byte, with nothing else
/// mixed in - so `rose example-config > rose.toml` is a usable starting config.
#[test]
fn example_config_prints_the_annotated_config_to_stdout() {
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.arg("example-config");
            c
        },
        Duration::from_secs(10),
    );
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let stdout = String::from_utf8(out.stdout).expect("utf-8 config");
    assert_eq!(
        stdout,
        rosed::example_config::EXAMPLE_CONFIG,
        "stdout must be exactly the shipped example config"
    );
    assert!(stdout.contains("[backend]") && stdout.contains("# Network:"));
}

/// The command exists to bootstrap a config, so it must not require one - nor a datadir, a
/// wallet, or a reachable chain backend. This is the regression guard for dispatching it
/// before `AppConfig::resolve`: a config that makes `resolve` *fail* must still not stop it.
#[test]
fn example_config_works_without_a_usable_config() {
    // No datadir at all.
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.arg("example-config");
            c
        },
        Duration::from_secs(10),
    );
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));

    // A datadir whose rose.toml would be rejected by `resolve` (deny_unknown_fields).
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("rose.toml"), "[rpc]\nbogus_field = 1\n").unwrap();
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args(["--datadir", dir.path().to_str().unwrap(), "example-config"]);
            c
        },
        Duration::from_secs(10),
    );
    assert!(
        out.status.success(),
        "a broken config must not block generating a good one; stderr: {}",
        stderr_of(&out)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        rosed::example_config::EXAMPLE_CONFIG
    );
}

/// `-o` writes the file; a second run refuses rather than discarding a live config, and
/// `--force` is the documented way through.
#[test]
fn example_config_output_file_refuses_to_clobber_without_force() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rose.toml");
    let path_str = path.to_str().unwrap().to_owned();

    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args(["example-config", "-o", &path_str]);
            c
        },
        Duration::from_secs(10),
    );
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        rosed::example_config::EXAMPLE_CONFIG
    );
    assert!(
        out.stdout.is_empty(),
        "with -o, stdout stays empty (the confirmation goes to stderr)"
    );

    // Edit it, then prove a re-run leaves the edit alone.
    std::fs::write(&path, "network = \"main\"\n").unwrap();
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args(["example-config", "-o", &path_str]);
            c
        },
        Duration::from_secs(10),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr_of(&out).contains("--force"),
        "stderr: {}",
        stderr_of(&out)
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "network = \"main\"\n",
        "the existing config must survive"
    );

    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args(["example-config", "-o", &path_str, "--force"]);
            c
        },
        Duration::from_secs(10),
    );
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        rosed::example_config::EXAMPLE_CONFIG
    );
}

// ---------------------------------------------------------------------------
// licenses
// ---------------------------------------------------------------------------

/// stdout is byte-for-byte the shipped `THIRD-PARTY-LICENSES.txt`, so the notices a user reads
/// out of the binary and the file the packaging installs can never disagree. This is the
/// binary-side half of that guarantee (the file-side half is CI's `licenses` job, which keeps
/// the bundle current with the dependency tree).
#[test]
fn licenses_prints_the_shipped_bundle_to_stdout() {
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.arg("licenses");
            c
        },
        Duration::from_secs(10),
    );
    let stderr = stderr_of(&out);
    assert!(out.status.success(), "stderr: {stderr}");
    let stdout = String::from_utf8(out.stdout).expect("utf-8 licenses");
    assert_eq!(
        stdout,
        rosed::licenses::THIRD_PARTY_LICENSES,
        "stdout must be exactly the shipped license bundle"
    );
    assert!(
        stderr.is_empty(),
        "nothing but the notices on stdout, and nothing at all on stderr: {stderr}"
    );
}

/// The command exists so the notices are readable wherever the binary is - including a
/// `FROM scratch` container with no config, no datadir and no shell. This is the regression
/// guard for dispatching it before `AppConfig::resolve`: a config `resolve` *rejects* must
/// still not stop it, and the run must leave the datadir untouched.
#[test]
fn licenses_works_without_a_usable_config_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("rose.toml"), "[rpc]\nbogus_field = 1\n").unwrap();
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args(["--datadir", dir.path().to_str().unwrap(), "licenses"]);
            c
        },
        Duration::from_secs(10),
    );
    assert!(
        out.status.success(),
        "a broken config must not block reading the notices; stderr: {}",
        stderr_of(&out)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        rosed::licenses::THIRD_PARTY_LICENSES
    );

    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "only the rose.toml we wrote: {entries:?} - no lock file, no wallet, no cookie"
    );
}

// ---------------------------------------------------------------------------
// config check
// ---------------------------------------------------------------------------

fn config_check(conf: &std::path::Path, extra: &[&str]) -> Output {
    config_check_env(conf, extra, &[])
}

/// `config check` with extra environment - the way a deployment supplies the values a shipped
/// sample deliberately leaves out (the RPC password, via `ROSE_RPC_PASSWORD`).
fn config_check_env(conf: &std::path::Path, extra: &[&str], env: &[(&str, &str)]) -> Output {
    run_with_timeout(
        {
            let mut c = rose();
            c.args(["config", "check", "--conf", conf.to_str().unwrap()]);
            c.args(extra);
            for (k, v) in env {
                c.env(k, v);
            }
            c
        },
        Duration::from_secs(10),
    )
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The happy path and the stream contract, on one run of one valid config.
///
/// The happy path: a config this build accepts exits 0 and reports the settings it resolves
/// to - including the ones the file never mentions, which is what makes the command useful
/// across an upgrade or a rollback (every unset key takes the *binary's* default).
///
/// The stream contract (`nginx -t`/`-T`): stdout is the effective configuration and *only* that,
/// so `rose config check > effective.txt` captures settings a later version's output can be
/// diffed against; the verdict, the findings, and the header are diagnostics on stderr. `-q`
/// drops the settings, leaving stdout empty - what a CI gate wants.
#[test]
fn config_check_puts_the_settings_on_stdout_and_the_verdict_on_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    std::fs::write(
        &conf,
        format!(
            "network = \"test\"\ndatadir = {:?}\n[rpc]\nuser = \"u\"\npassword = \"p\"\n",
            dir.path()
        ),
    )
    .unwrap();

    let out = config_check(&conf, &[]);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let (stdout, stderr) = (stdout_of(&out), stderr_of(&out));
    assert!(stdout.contains("[backend]"), "{stdout}");
    // Resolved from the file...
    assert!(
        stdout.contains("network") && stdout.contains("test"),
        "{stdout}"
    );
    // ...and defaulted by this binary (the Zcash engine's `[spend]` and `[backend]` defaults;
    // a bitcoin-only build renders neither).
    #[cfg(feature = "zcash")]
    assert!(stdout.contains("AllowRevealedRecipients"), "{stdout}");
    #[cfg(feature = "zcash")]
    assert!(stdout.contains("zebra-rpc 127.0.0.1:18234"), "{stdout}");
    // Every stdout line is config or comment - no diagnostic leaks in. (Line-based, so the
    // header comment mentioning "rose" isn't mistaken for the "rose <version>" banner.)
    for line in stdout.lines() {
        assert!(
            !["OK:", "warning:", "error:", "config file:", "rose "]
                .iter()
                .any(|d| line.starts_with(d)),
            "stdout must carry settings only, found {line:?}"
        );
    }
    assert!(
        stderr.contains("warning:") && stderr.contains("OK:"),
        "{stderr}"
    );

    let out = config_check(&conf, &["-q"]);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert!(
        out.stdout.is_empty(),
        "-q leaves stdout empty: {}",
        stdout_of(&out)
    );
    assert!(!stderr_of(&out).is_empty(), "problems still reach stderr");
}

/// The reason the command exists: an unknown key is rejected by `resolve`, and `config check`
/// has to report that rather than inherit it (it runs *before* `resolve` in `main`, like
/// `example-config`). The message must name the offending key, not just fail.
#[test]
fn config_check_rejects_an_unknown_key_and_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    std::fs::write(&conf, "[rpc]\nbogus_field = 1\n").unwrap();

    let out = config_check(&conf, &[]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("bogus_field"), "{stderr}");
    assert!(
        stderr.contains("error:"),
        "the report classifies the finding: {stderr}"
    );
    // A config that doesn't resolve has no effective settings, so the capture stays empty
    // rather than half-written.
    assert!(out.stdout.is_empty(), "stdout: {}", stdout_of(&out));
}

/// An `[rpc] password_file` that exists but is empty (an unpopulated Secret) would make
/// `user:` a working login and suppress the cookie, so `config check` - and with it the daemon,
/// through the same `auth::check_config` - refuses it and names the knobs to look at.
#[test]
fn config_check_refuses_an_empty_rpc_password_file() {
    let dir = tempfile::tempdir().unwrap();
    let pw = dir.path().join("rpc.pw");
    std::fs::write(&pw, "\n").unwrap();
    let conf = dir.path().join("rose.toml");
    std::fs::write(
        &conf,
        format!(
            "[rpc]\nuser = \"u\"\npassword_file = \"{}\"\n",
            pw.display()
        ),
    )
    .unwrap();

    let out = config_check(&conf, &[]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("password is empty"), "{stderr}");
    assert!(stderr.contains("password_file"), "{stderr}");
}

/// `rose rpcauth <user> ""` would mint a line the daemon refuses, so it refuses up front.
#[test]
fn rpcauth_refuses_an_empty_password() {
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args(["rpcauth", "alice", ""]);
            c
        },
        Duration::from_secs(10),
    );
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("empty password"),
        "stderr: {}",
        stderr_of(&out)
    );
}

/// `[keys] allow_multiple_spending_wallets` is the library-only option, so the binary must
/// report it as an error - `config check` answers "would *this daemon* run this config", and
/// this daemon refuses. The finding has to explain itself, since a config that is perfectly
/// valid for an embedded node failing here is otherwise baffling.
#[test]
fn config_check_reports_the_library_only_multi_spender_option() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");

    // Off (and absent) resolves cleanly.
    std::fs::write(&conf, "[keys]\nallow_multiple_spending_wallets = false\n").unwrap();
    let out = config_check(&conf, &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));

    std::fs::write(&conf, "[keys]\nallow_multiple_spending_wallets = true\n").unwrap();
    let out = config_check(&conf, &[]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("error:"), "{stderr}");
    assert!(
        stderr.contains("allow_multiple_spending_wallets"),
        "{stderr}"
    );
    // Names who it *is* for, and what to do instead when running the daemon - without both, an
    // operator has no way to tell a rejected typo from a deliberate library option.
    assert!(stderr.contains("embedding rose as a library"), "{stderr}");
    assert!(stderr.contains("one rose per wallet"), "{stderr}");
}

/// `[log] format` is validated at resolve: `init_tracing` treats anything that isn't "json"
/// as text, so an unvalidated typo like "jsonl" would silently produce text logs on a
/// deployment that asked for structured ones.
#[test]
fn config_check_rejects_an_unknown_log_format() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    std::fs::write(&conf, "[log]\nformat = \"jsonl\"\n").unwrap();

    let out = config_check(&conf, &[]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("jsonl"), "{stderr}");
    assert!(stderr.contains("format"), "{stderr}");

    // The two accepted values (case-insensitive) still resolve.
    std::fs::write(&conf, "[log]\nformat = \"JSON\"\n").unwrap();
    let out = config_check(&conf, &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
}

/// Checking a file that isn't there is a typo'd path, not a request to validate the built-in
/// defaults - so it fails, and says which path it looked at.
#[test]
fn config_check_refuses_a_missing_file() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("does-not-exist.toml");

    let out = config_check(&conf, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr_of(&out).contains("no config file at"),
        "stderr: {}",
        stderr_of(&out)
    );
}

/// `--strict` turns warnings into a non-zero exit (a CI gate on a deployment repository),
/// while the same config passes without it.
#[test]
fn config_check_strict_fails_on_warnings_alone() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    // No wallet is initialized in this datadir, which is a warning and nothing more.
    std::fs::write(
        &conf,
        format!(
            "network = \"test\"\ndatadir = {:?}\n[rpc]\nuser = \"u\"\npassword = \"p\"\n",
            dir.path()
        ),
    )
    .unwrap();

    assert!(config_check(&conf, &[]).status.success());
    let out = config_check(&conf, &["--strict"]);
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout_of(&out));
    assert!(
        stderr_of(&out).contains("--strict"),
        "stderr: {}",
        stderr_of(&out)
    );
}

/// A valid proxy resolves, is reported as an effective setting, and is named on the endpoint
/// description - so an operator can confirm at a glance that their traffic is being routed.
#[cfg(feature = "zcash")]
#[test]
fn config_check_accepts_a_socks_proxy_and_reports_it() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    std::fs::write(
        &conf,
        format!(
            "network = \"test\"\ndatadir = {:?}\n[rpc]\nuser = \"u\"\npassword = \"p\"\n\
             [backend]\nserver = \"zebra://zebrad.internal:18234\"\n\
             proxy = \"socks5://127.0.0.1:9050\"\n",
            dir.path()
        ),
    )
    .unwrap();

    let out = config_check(&conf, &[]);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let stdout = stdout_of(&out);
    assert!(
        stdout.contains("proxy = \"socks5://127.0.0.1:9050\""),
        "the effective settings should carry the proxy: {stdout}"
    );
    assert!(
        stdout.contains("via socks5://127.0.0.1:9050"),
        "the endpoint description should name the proxy: {stdout}"
    );
}

/// A malformed proxy is a startup failure, not a silent direct dial - and the error names the
/// key so the operator knows which line to fix.
#[cfg(feature = "zcash")]
#[test]
fn config_check_rejects_a_malformed_proxy_and_names_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    std::fs::write(
        &conf,
        format!(
            "network = \"test\"\ndatadir = {:?}\n[rpc]\nuser = \"u\"\npassword = \"p\"\n\
             [backend]\nproxy = \"http://127.0.0.1:8080\"\n",
            dir.path()
        ),
    )
    .unwrap();

    let out = config_check(&conf, &[]);
    assert_eq!(out.status.code(), Some(1), "stdout: {}", stdout_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("[backend] proxy"), "stderr: {stderr}");
    assert!(stderr.contains("socks5"), "stderr: {stderr}");
}

/// A proxy pointed at a loopback upstream names the *proxy's* loopback, which is almost never
/// what was meant - a warning, so `--strict` fails on it while a normal run still starts.
#[cfg(feature = "zcash")]
#[test]
fn config_check_warns_when_a_proxy_is_pointed_at_a_loopback_upstream() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    // `server = "zebra"` resolves to 127.0.0.1, so this is the defaults-plus-proxy shape.
    std::fs::write(
        &conf,
        format!(
            "network = \"test\"\ndatadir = {:?}\n[rpc]\nuser = \"u\"\npassword = \"p\"\n\
             [backend]\nproxy = \"socks5://127.0.0.1:9050\"\n",
            dir.path()
        ),
    )
    .unwrap();

    let out = config_check(&conf, &[]);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("proxy") && stderr.contains("loopback"),
        "stderr: {stderr}"
    );
    assert_eq!(config_check(&conf, &["--strict"]).status.code(), Some(1));
}

/// The check must leave the datadir exactly as it found it. The cookie file is the one thing
/// that would otherwise be written - `Authenticator::from_config` mints one as a side effect -
/// and doing so against a live deployment would invalidate the credential its daemon handed out.
#[test]
fn config_check_writes_nothing_to_the_datadir() {
    let dir = tempfile::tempdir().unwrap();
    let datadir = dir.path().join("data");
    std::fs::create_dir(&datadir).unwrap();
    let conf = dir.path().join("rose.toml");
    // No user/password, so this config authenticates by cookie.
    std::fs::write(
        &conf,
        format!("network = \"test\"\ndatadir = {datadir:?}\n"),
    )
    .unwrap();

    let out = config_check(&conf, &[]);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let entries: Vec<_> = std::fs::read_dir(&datadir).unwrap().collect();
    assert!(
        entries.is_empty(),
        "config check must not create files (found {} entries, e.g. a .cookie or .lock)",
        entries.len()
    );
}

/// A wallet still keeping librustzcash's databases at its directory root is reported by
/// `config check`, which is where an operator looks before an upgrade: it is a warning (the next
/// start moves them, so the config itself is fine) and it moves nothing - `config check` never
/// writes.
#[test]
fn config_check_reports_a_wallet_awaiting_the_layout_migration() {
    let dir = tempfile::tempdir().unwrap();
    let datadir = dir.path().join("data");
    let wallet = datadir.join("default");
    std::fs::create_dir_all(&wallet).unwrap();
    std::fs::write(wallet.join("keys.toml"), "network = \"test\"\n").unwrap();
    std::fs::write(wallet.join("data.sqlite"), b"db").unwrap();
    let conf = dir.path().join("rose.toml");
    std::fs::write(
        &conf,
        format!("network = \"test\"\ndatadir = {datadir:?}\n"),
    )
    .unwrap();

    let out = config_check(&conf, &[]);
    assert!(out.status.success(), "a pending migration is not an error");
    let err = stderr_of(&out);
    assert!(err.contains("older layout"), "{err}");
    assert!(
        !wallet.join("zec").exists(),
        "config check must not perform the migration"
    );
    assert!(
        wallet.join("data.sqlite").is_file(),
        "config check must not move anything"
    );

    // ...and --strict fails on it, so an upgrade pipeline can gate on a clean data directory.
    assert!(!config_check(&conf, &["--strict"]).status.success());
}

/// `config check` is read-only, so - unlike `init`/`rescan` and like `export-ufvk` - it must
/// stay usable while a daemon holds the datadir lock. Checking the config of a running
/// deployment is the main thing an operator does before an upgrade.
#[test]
fn config_check_is_not_blocked_by_the_datadir_lock() {
    let dir = tempfile::tempdir().unwrap();
    let _held = rosed::lock::lock_datadir(dir.path()).expect("acquire the datadir lock");
    let conf = dir.path().join("rose.toml");
    std::fs::write(
        &conf,
        format!(
            "network = \"test\"\ndatadir = {:?}\n[rpc]\nuser = \"u\"\npassword = \"p\"\n",
            dir.path()
        ),
    )
    .unwrap();

    let out = config_check(&conf, &[]);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
}

/// The global flags are accepted on both sides of the subcommand, and mean the same thing
/// either way - `rose config check --conf FILE` is the spelling this command is reached for.
#[test]
fn config_check_accepts_global_flags_after_the_subcommand() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    std::fs::write(&conf, "network = \"test\"\n").unwrap();
    let conf_str = conf.to_str().unwrap().to_owned();

    // `--network main` after the subcommand must override the file's `network = "test"`.
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args(["config", "check", "--conf", &conf_str, "--network", "main"]);
            c
        },
        Duration::from_secs(10),
    );
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert!(stdout_of(&out).contains("main"), "{}", stdout_of(&out));

    // ...and before it, the historical position, identically.
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args(["--conf", &conf_str, "--network", "main", "config", "check"]);
            c
        },
        Duration::from_secs(10),
    );
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert!(stdout_of(&out).contains("main"), "{}", stdout_of(&out));
}

// ---------------------------------------------------------------------------
// config show
// ---------------------------------------------------------------------------

fn config_show(conf: &std::path::Path) -> Output {
    run_with_timeout(
        {
            let mut c = rose();
            c.args(["config", "show", "--conf", conf.to_str().unwrap()]);
            c
        },
        Duration::from_secs(10),
    )
}

/// The end-to-end property, run through the real binary: what `config show` prints is a config
/// rose itself accepts, and feeding it back produces the same thing. That is what makes the
/// output safe to capture before an upgrade and diff against the new build's.
#[cfg(feature = "zcash")]
#[test]
fn config_show_output_is_a_config_rose_accepts_and_reproduces() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    std::fs::write(
        &conf,
        format!(
            "network = \"test\"\ndatadir = {:?}\n[spend]\nprivacy_policy = \"FullPrivacy\"\n",
            dir.path()
        ),
    )
    .unwrap();

    let out = config_show(&conf);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let first = stdout_of(&out);
    assert!(
        first.contains("privacy_policy = \"FullPrivacy\""),
        "{first}"
    );
    // Defaults the file never mentioned are filled in - the reason to capture this at all.
    assert!(first.contains("trusted_confirmations = 3"), "{first}");

    // Feed it back: it must both pass `config check` and render identically.
    let echoed = dir.path().join("effective.toml");
    std::fs::write(&echoed, &first).unwrap();
    let checked = config_check(&echoed, &[]);
    assert!(
        checked.status.success(),
        "the rendered config must be one rose accepts; stderr: {}",
        stderr_of(&checked)
    );
    let second = stdout_of(&config_show(&echoed));
    assert_eq!(first, second, "config show must be idempotent");
}

/// Same stream contract as `check`: configuration on stdout, provenance on stderr. And unlike
/// `check`, a missing file is not an error - "what would this binary do" is well defined with no
/// config at all, and is the most direct way to see the built-in defaults.
#[test]
fn config_show_streams_and_tolerates_a_missing_file() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nope.toml");

    let out = config_show(&missing);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert!(stdout_of(&out).contains("[backend]"), "{}", stdout_of(&out));
    assert!(
        stderr_of(&out).contains("no config file at"),
        "the fallback is announced, not silent: {}",
        stderr_of(&out)
    );
}

/// `config show` output is the kind of thing that gets pasted into a bug report, and the RPC
/// password is spend authority - so credentials are named, never printed.
#[test]
fn config_show_redacts_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    std::fs::write(
        &conf,
        format!(
            "network = \"test\"\ndatadir = {:?}\n[rpc]\nuser = \"alice\"\npassword = \"hunter2\"\n",
            dir.path()
        ),
    )
    .unwrap();

    let out = config_show(&conf);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let stdout = stdout_of(&out);
    assert!(!stdout.contains("hunter2"), "leaked the password: {stdout}");
    assert!(stdout.contains("# user, password = <redacted>"), "{stdout}");
}

// ---------------------------------------------------------------------------
// the configuration files this repo ships
// ---------------------------------------------------------------------------
//
// `rose.example.toml` (shipped in the tarball and the .deb, and printed by `example-config`)
// and `deploy/*.toml` (mounted by the docker-compose stack) are handed to operators as
// starting points. rose rejects unknown keys, so a knob that is renamed or retired turns every
// config mentioning it into one the daemon refuses to start on - and nothing here parsed these
// files, so that drift was invisible until someone deployed. `example-config` is asserted
// byte-for-byte against the shipped file elsewhere, but byte-equality between two copies that
// nothing ever parses proves only that the copies agree.
//
// `config check` is exactly the tool for this, so point it at them.

/// A path in the repository, resolved against the crate root rather than the test's working
/// directory.
fn repo_file(rel: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(rel)
}

/// The samples every build must accept: they configure the Zcash engine, which is always
/// compiled in.
/// Every one of these ships the `CHANGE-ME` placeholder password, so as written each is refused
/// on every network and each is valid once `ROSE_RPC_PASSWORD` supplies the one value the
/// operator is told to change - both halves asserted below.
/// The Zcash samples (`rose.example.toml`, the rose side of `deploy/docker-compose*.yml`).
/// They select the librustzcash engine - the example documents `[pools]` and `[spend]`, the
/// deploy pair set `[zebra]` - so they are shipped-and-valid only for a build carrying the
/// `zcash` feature, exactly as the Bitcoin samples below need theirs;
/// `the_zcash_sample_configs_need_the_engine_they_select` asserts the other side.
#[cfg(feature = "zcash")]
fn zcash_sample_configs() -> &'static [&'static str] {
    &ZCASH_SAMPLE_CONFIGS
}

#[cfg(not(feature = "zcash"))]
fn zcash_sample_configs() -> &'static [&'static str] {
    &[]
}

const ZCASH_SAMPLE_CONFIGS: [&str; 3] = [
    "rose.example.toml",
    "deploy/rose.toml",
    "deploy/rose.mainnet.toml",
];

/// The Bitcoin samples (the rose side of `deploy/docker-compose.btc-*.yml`, plus the mainnet
/// watch-only shape).
/// They select the BDK engine, so they are shipped-and-valid only for a build carrying the
/// `bitcoin` feature; a default build refuses them, which
/// `the_bitcoin_sample_configs_need_the_engine_they_select` asserts from the other side. The
/// two lists are joined rather than checked separately so the samples pick up every rule the
/// general ones are held to, including the `config show` round trip.
#[cfg(feature = "bitcoin")]
fn bitcoin_sample_configs() -> &'static [&'static str] {
    &BITCOIN_SAMPLE_CONFIGS
}

#[cfg(not(feature = "bitcoin"))]
fn bitcoin_sample_configs() -> &'static [&'static str] {
    &[]
}

const BITCOIN_SAMPLE_CONFIGS: [&str; 6] = [
    "deploy/rose.btc-testnet3.toml",
    "deploy/rose.btc-testnet4.toml",
    "deploy/rose.btc-testnet4-kyoto.toml",
    "deploy/rose.btc-testnet4-view.toml",
    "deploy/rose.btc-mainnet.toml",
    "deploy/rose.btc-mainnet-view.toml",
];

/// Every sample config, for whichever engines this build carries.
fn shipped_sample_configs() -> Vec<&'static str> {
    zcash_sample_configs()
        .iter()
        .chain(bitcoin_sample_configs())
        .copied()
        .collect()
}

/// Every sample config this repo ships must be one *this* build accepts - once the operator has
/// supplied the one value every sample deliberately leaves as a placeholder (the RPC password,
/// here the way a deployment does it: `ROSE_RPC_PASSWORD`, which the configs themselves document
/// as the ConfigMap-safe way to keep it out of the TOML).
#[test]
fn the_sample_configs_this_repo_ships_are_valid_for_this_build() {
    for rel in shipped_sample_configs() {
        let out = config_check_env(
            &repo_file(rel),
            &[],
            &[("ROSE_RPC_PASSWORD", "not-the-placeholder")],
        );
        assert!(
            out.status.success(),
            "{rel} is shipped to operators but this build would refuse it:\n{}{}",
            stdout_of(&out),
            stderr_of(&out)
        );
    }
}

/// No shipped sample passes *as written*: each carries the `CHANGE-ME` RPC password, and refusing
/// that - on every network, not only mainnet - is a deliberate guard (an RPC password is spend
/// authority for clients, and this one is printed in the repo; a testnet stack that starts on it
/// is one nobody is prompted to change). Assert the guard fires on each file as shipped, and for
/// that reason alone - the companion test above proves everything else about the file is valid
/// once the password is supplied. Without both halves a sample that had quietly rotted would
/// still "fail as expected".
#[test]
fn the_shipped_samples_are_refused_only_for_their_placeholder_password() {
    for rel in shipped_sample_configs() {
        let out = config_check(&repo_file(rel), &[]);
        assert!(
            !out.status.success(),
            "{rel} ships a placeholder password; the check must refuse it:\n{}",
            stderr_of(&out)
        );
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains("placeholder"),
            "{rel} was refused for some other reason than the placeholder password: {stderr}"
        );
    }
}

/// The other side of `zcash_sample_configs`, and the mirror of the Bitcoin one below: these
/// samples select the librustzcash engine, so a bitcoin-only build must refuse them. The
/// refusal comes from a section that is `cfg`-gated out of the config schema and so trips
/// `deny_unknown_fields` at parse - before `coin` reaches the doctrine check in `resolve`.
/// Assert the message names one of those sections, or the doctrine check itself: "unknown
/// field" alone would also pass for a sample that had rotted onto a genuinely retired key.
#[cfg(not(feature = "zcash"))]
#[test]
fn the_zcash_sample_configs_need_the_engine_they_select() {
    for rel in ZCASH_SAMPLE_CONFIGS {
        let out = config_check(&repo_file(rel), &[]);
        assert!(
            !out.status.success(),
            "{rel} selects the librustzcash engine; a build without it must refuse the file:\n{}",
            stdout_of(&out)
        );
        let stderr = stderr_of(&out);
        let refused_for_missing_engine = stderr.contains("unknown field `zebra`")
            || stderr.contains("unknown field `pools`")
            || stderr.contains("unknown field `spend`")
            || stderr.contains("unknown field `fleet`")
            || stderr.contains("configures the Zcash engine")
            || stderr.contains("unsupported coin \"zcash\"");
        assert!(
            refused_for_missing_engine,
            "{rel} was refused for some reason other than the missing engine: {stderr}"
        );
    }
}

/// The other side of `bitcoin_sample_configs`. The Bitcoin dev-stack samples select an engine
/// a default build does not carry, so that build must refuse them - and each file's header
/// tells the operator that running `config check` on it is the probe for whether a given
/// binary has the engine, so this is the assertion behind that instruction. The refusal comes
/// from the `[bitcoind]` section, which is `cfg`-gated out of the config schema and so trips
/// `deny_unknown_fields` at parse time - before `coin`/`btc_testnet` reach the doctrine check
/// in `resolve`. Assert the message names the section: "unknown field" alone would also pass
/// for a sample that had rotted onto a genuinely retired key.
#[cfg(not(feature = "bitcoin"))]
#[test]
fn the_bitcoin_sample_configs_need_the_engine_they_select() {
    for rel in BITCOIN_SAMPLE_CONFIGS {
        let out = config_check(&repo_file(rel), &[]);
        assert!(
            !out.status.success(),
            "{rel} selects the BDK engine; a build without it must refuse the file:\n{}",
            stdout_of(&out)
        );
        let stderr = stderr_of(&out);
        // A build without the engine refuses a bitcoin sample for the missing engine one of
        // five ways: the `[bitcoind]` section trips deny_unknown_fields at parse (the
        // full-node samples), as do the engine-only `[mempool]` section (the testnet4 kyoto
        // view sample, which opts into the p2p feed) and `[fees]` (a config that narrows the
        // fee chain, as the enclave deployment's does); for a kyoto sample with none of
        // those, since kyoto needs no credentials, `btc_testnet` is refused at resolve behind
        // the feature; and a mainnet kyoto sample with none of those keys reaches the coin
        // doctrine check itself, which names the engines this build carries.
        let refused_for_missing_engine = stderr.contains("unknown field `bitcoind`")
            || stderr.contains("unknown field `mempool`")
            || stderr.contains("unknown field `fees`")
            || stderr.contains("requires a rose build with the `bitcoin` feature")
            || stderr.contains("unsupported coin \"bitcoin\"");
        assert!(
            refused_for_missing_engine,
            "{rel} was refused for some reason other than the missing engine: {stderr}"
        );
    }
}

/// The renderer's schema contract, run over the shipped samples: what `config show` prints for
/// a real deployment config is still a config this build accepts. The fixtures that pin this
/// elsewhere are small; these files are the widest configs in the tree.
#[test]
fn config_show_renders_the_shipped_samples_into_configs_rose_accepts() {
    let dir = tempfile::tempdir().unwrap();
    for rel in shipped_sample_configs() {
        let shown = config_show(&repo_file(rel));
        assert!(
            shown.status.success(),
            "config show failed on {rel}: {}",
            stderr_of(&shown)
        );
        let rendered = dir.path().join(rel.replace('/', "_"));
        std::fs::write(&rendered, stdout_of(&shown)).unwrap();

        let checked = config_check(&rendered, &[]);
        assert!(
            checked.status.success(),
            "the config rendered from {rel} is not one rose accepts:\n{}",
            stderr_of(&checked)
        );
    }
}

/// Full `rose init` flow against the public testnet lightwalletd (`--server zecrocks`,
/// light mode), then a re-init refusal. Network: follows the repo convention for live tests
/// (`cargo test -- --include-ignored`).
#[test]
#[ignore = "hits the public testnet lightwalletd"]
fn init_creates_wallet_and_refuses_reinit() {
    let dir = tempfile::tempdir().unwrap();
    let datadir = dir.path().to_str().unwrap().to_owned();

    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args([
                "--datadir",
                &datadir,
                "--network",
                "test",
                "--server",
                "zecrocks",
                "init",
            ]);
            c
        },
        Duration::from_secs(120),
    );
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));

    // The mnemonic is the last line on stdout (tracing also logs there): 24 words.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mnemonic = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    assert_eq!(
        mnemonic.split_whitespace().count(),
        24,
        "last stdout line should be the 24-word mnemonic, got: {mnemonic:?}"
    );

    // On-disk layout: age identity at the datadir root, keys.toml in the wallet dir.
    let identity = dir.path().join("identity.txt");
    assert!(identity.exists());
    assert!(dir.path().join("default").join("keys.toml").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&identity).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "identity file must be private");
    }

    // A second init must refuse rather than overwrite the wallet.
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.args([
                "--datadir",
                &datadir,
                "--network",
                "test",
                "--server",
                "zecrocks",
                "init",
            ]);
            c
        },
        Duration::from_secs(120),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr_of(&out).contains("already initialized"),
        "stderr: {}",
        stderr_of(&out)
    );
}

#[cfg(any(feature = "zcash", feature = "bitcoin"))]
/// The committed testnet development mnemonic (valueless TAZ only), used here as
/// a fixed key source so the derivations below are reproducible.
const TEST_MNEMONIC: &str = "mechanic vehicle helmet decide plug gorilla frost dial october \
    midnight culture idea mountain fame park social drip bid doctor scatter glance defy moment \
    stage";

#[cfg(feature = "zcash")]
/// A second valid BIP-39 phrase (the canonical all-`abandon` test vector), for the
/// wrong-wallet case: it derives a real but different account.
const OTHER_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon art";

/// Run `derive-address` with the mnemonic supplied out of band (`ROSE_MNEMONIC`), returning the
/// finished output. The datadir is a fresh temp dir that stays empty: the point of the command is
/// that it needs neither a wallet nor a chain.
#[cfg(feature = "zcash")]
fn derive_from_mnemonic(datadir: &std::path::Path, extra: &[&str]) -> Output {
    run_with_timeout(
        {
            let mut c = rose();
            c.env("ROSE_MNEMONIC", TEST_MNEMONIC)
                .args([
                    "--datadir",
                    datadir.to_str().unwrap(),
                    "--testnet",
                    "derive-address",
                    "--mnemonic",
                ])
                .args(extra);
            c
        },
        Duration::from_secs(20),
    )
}

#[cfg(feature = "zcash")]
fn stdout_lines(out: &Output) -> Vec<String> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The core promise: an address from a mnemonic with no chain, no wallet database, and no
/// daemon - the datadir is left completely empty - and stdout carries nothing but the address,
/// so it substitutes straight into a command.
#[cfg(feature = "zcash")]
#[test]
fn derive_address_works_offline_from_a_mnemonic() {
    let dir = tempfile::tempdir().unwrap();
    let out = derive_from_mnemonic(dir.path(), &[]);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));

    let lines = stdout_lines(&out);
    assert_eq!(
        lines.len(),
        1,
        "stdout should be exactly the address: {lines:?}"
    );
    assert!(
        lines[0].starts_with("utest1"),
        "expected a testnet unified address, got {:?}",
        lines[0]
    );

    // Nothing was written: no wallet dir, no keys.toml, no datadir lock file.
    let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert!(
        entries.is_empty(),
        "the datadir must stay untouched: {entries:?}"
    );

    // Deriving again yields the same address (unlike getnewaddress, whose shielded diversifier
    // indexes are clock-derived): determinism is what makes offline provisioning possible.
    let again = derive_from_mnemonic(dir.path(), &[]);
    assert_eq!(stdout_lines(&again), lines);
}

/// The phrase can also arrive on stdin, so a cold/air-gapped operator never puts it in a file or
/// an environment variable.
#[cfg(feature = "zcash")]
#[test]
fn derive_address_reads_the_mnemonic_from_stdin() {
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let mut child = rose()
        .args([
            "--datadir",
            dir.path().to_str().unwrap(),
            "--testnet",
            "derive-address",
            "--mnemonic",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning rose");
    writeln!(child.stdin.as_mut().unwrap(), "{TEST_MNEMONIC}").unwrap();
    let out = child.wait_with_output().expect("collecting output");
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));

    // Same phrase, same address as the environment-variable path.
    let expected = stdout_lines(&derive_from_mnemonic(dir.path(), &[]));
    assert_eq!(stdout_lines(&out), expected);
}

/// `--count` pre-provisions a batch: one address per line, all distinct, at consecutive indices
/// starting from `--index`. `--address-type transparent` covers the exchange/miner case.
#[cfg(feature = "zcash")]
#[test]
fn derive_address_emits_a_batch_of_transparent_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let out = derive_from_mnemonic(
        dir.path(),
        &["--address-type", "transparent", "--count", "5"],
    );
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));

    let lines = stdout_lines(&out);
    assert_eq!(lines.len(), 5, "{lines:?}");
    assert!(
        lines.iter().all(|l| l.starts_with("tm")),
        "expected bare testnet t-addresses: {lines:?}"
    );
    let unique: std::collections::HashSet<&String> = lines.iter().collect();
    assert_eq!(
        unique.len(),
        lines.len(),
        "addresses must be distinct: {lines:?}"
    );

    // The batch is a window over the index space: index 3 of a 5-long run from 0 is the same
    // address as the single derivation at index 3.
    let one = derive_from_mnemonic(
        dir.path(),
        &["--address-type", "transparent", "--index", "3"],
    );
    assert_eq!(stdout_lines(&one), vec![lines[3].clone()]);
}

/// `--json` reports the derivation machine-readably, including the account UFVK - the offline
/// equivalent of `export-ufvk`, which needs a wallet database.
#[cfg(feature = "zcash")]
#[test]
fn derive_address_json_reports_the_key_and_indices() {
    let dir = tempfile::tempdir().unwrap();
    let out = derive_from_mnemonic(dir.path(), &["--json", "--index", "7", "--count", "2"]);
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));

    let v: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).expect("valid JSON on stdout");
    assert_eq!(v["network"], "test");
    assert_eq!(v["source"], "mnemonic");
    assert_eq!(v["address_type"], "orchard");
    assert!(v["ufvk"].as_str().unwrap().starts_with("uviewtest1"), "{v}");
    let addrs = v["addresses"].as_array().unwrap();
    assert_eq!(addrs.len(), 2);
    assert_eq!(addrs[0]["index"], 7);
    assert_eq!(addrs[1]["index"], 8);
    assert_ne!(addrs[0]["address"], addrs[1]["address"]);
}

/// Deriving from an existing `keys.toml` uses the account viewing key pinned there, so it needs
/// no seed, no passphrase, and no wallet database - and it agrees with the mnemonic that wallet
/// was created from. Naming the wallet *and* supplying the mnemonic checks the two against each
/// other, which is how an operator confirms a `keys.toml` before trusting it with deposits.
#[cfg(feature = "zcash")]
#[test]
fn derive_address_reads_a_keys_file_and_verifies_it_against_the_mnemonic() {
    let dir = tempfile::tempdir().unwrap();
    let expected = stdout_lines(&derive_from_mnemonic(dir.path(), &[]));

    // A `keys.toml` as `init` writes one, but pinning only the viewing key (the mnemonic
    // ciphertext is irrelevant here - this path never decrypts a seed).
    let json = derive_from_mnemonic(dir.path(), &["--json"]);
    let v: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&json.stdout)).unwrap();
    let ufvk = v["ufvk"].as_str().unwrap().to_owned();
    let wallet_dir = dir.path().join("w1");
    std::fs::create_dir_all(&wallet_dir).unwrap();
    let write_keys = |ufvk: &str| {
        std::fs::write(
            wallet_dir.join("keys.toml"),
            format!("network = \"test\"\nbirthday = 1\nufvk = \"{ufvk}\"\n"),
        )
        .unwrap();
    };
    write_keys(&ufvk);

    let from_keys_file = run_with_timeout(
        {
            let mut c = rose();
            c.args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--testnet",
                "derive-address",
                "--wallet",
                "w1",
            ]);
            c
        },
        Duration::from_secs(20),
    );
    assert!(
        from_keys_file.status.success(),
        "stderr: {}",
        stderr_of(&from_keys_file)
    );
    assert_eq!(stdout_lines(&from_keys_file), expected);

    // Mnemonic + named wallet: the pin matches, and the match is reported.
    let verified = derive_from_mnemonic(dir.path(), &["--wallet", "w1"]);
    assert!(
        verified.status.success(),
        "stderr: {}",
        stderr_of(&verified)
    );
    assert!(
        stderr_of(&verified).contains("Verified"),
        "stderr: {}",
        stderr_of(&verified)
    );

    // A `keys.toml` pinning a *different* account is a hard failure: those addresses would not
    // be watched by the wallet that holds this seed. The foreign pin is a real key from another
    // mnemonic, so the check is a key comparison rather than a parse failure.
    let foreign = run_with_timeout(
        {
            let mut c = rose();
            c.env("ROSE_MNEMONIC", OTHER_MNEMONIC).args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--testnet",
                "derive-address",
                "--mnemonic",
                "--json",
            ]);
            c
        },
        Duration::from_secs(20),
    );
    assert!(foreign.status.success(), "stderr: {}", stderr_of(&foreign));
    let foreign_ufvk =
        serde_json::from_str::<serde_json::Value>(&String::from_utf8_lossy(&foreign.stdout))
            .unwrap()["ufvk"]
            .as_str()
            .unwrap()
            .to_owned();
    assert_ne!(foreign_ufvk, ufvk);
    write_keys(&foreign_ufvk);

    let mismatch = derive_from_mnemonic(dir.path(), &["--wallet", "w1"]);
    assert_eq!(mismatch.status.code(), Some(1));
    assert!(
        stderr_of(&mismatch).contains("does not match"),
        "stderr: {}",
        stderr_of(&mismatch)
    );
}

/// A wallet on another network must not be re-encoded onto the flags' network, and an
/// uninitialized wallet says how to derive without one.
#[cfg(feature = "zcash")]
#[test]
fn derive_address_refuses_a_mismatched_or_missing_keys_file() {
    let dir = tempfile::tempdir().unwrap();
    let missing = run_with_timeout(
        {
            let mut c = rose();
            c.args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--testnet",
                "derive-address",
            ]);
            c
        },
        Duration::from_secs(20),
    );
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        stderr_of(&missing).contains("not initialized")
            && stderr_of(&missing).contains("--mnemonic"),
        "stderr: {}",
        stderr_of(&missing)
    );

    let wallet_dir = dir.path().join("default");
    std::fs::create_dir_all(&wallet_dir).unwrap();
    std::fs::write(
        wallet_dir.join("keys.toml"),
        "network = \"main\"\nbirthday = 1\nufvk = \"uview1whatever\"\n",
    )
    .unwrap();
    let wrong_network = run_with_timeout(
        {
            let mut c = rose();
            c.args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--testnet",
                "derive-address",
            ]);
            c
        },
        Duration::from_secs(20),
    );
    assert_eq!(wrong_network.status.code(), Some(1));
    assert!(
        stderr_of(&wrong_network).contains("is a main wallet"),
        "stderr: {}",
        stderr_of(&wrong_network)
    );
}

/// `derive-address` resolves configuration like `init`/`export-ufvk` do, so a deployment's
/// `rose.toml` sets the network and receivers its defaults follow - and an *unloadable* config
/// therefore fails the command, even when deriving from a mnemonic that needs nothing from it.
/// The documented way to derive with no deployment context is to bypass the file and name the
/// network explicitly; this pins both halves.
#[cfg(feature = "zcash")]
#[test]
fn derive_address_follows_the_config_file_and_can_bypass_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("rose.toml"),
        "this is not = valid toml [[[\n",
    )
    .unwrap();

    let blocked = derive_from_mnemonic(dir.path(), &[]);
    assert_eq!(blocked.status.code(), Some(1));
    assert!(
        stderr_of(&blocked).contains("parsing config"),
        "stderr: {}",
        stderr_of(&blocked)
    );

    let bypassed = run_with_timeout(
        {
            let mut c = rose();
            c.env("ROSE_MNEMONIC", TEST_MNEMONIC).args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--conf",
                "/dev/null",
                "--testnet",
                "derive-address",
                "--mnemonic",
            ]);
            c
        },
        Duration::from_secs(20),
    );
    assert!(
        bypassed.status.success(),
        "stderr: {}",
        stderr_of(&bypassed)
    );
    assert!(
        stdout_lines(&bypassed)[0].starts_with("utest1"),
        "stdout: {:?}",
        stdout_lines(&bypassed)
    );

    // A loadable config *is* honoured: its network selects the encoding when no flag is given.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("rose.toml"), "network = \"main\"\n").unwrap();
    let from_config = run_with_timeout(
        {
            let mut c = rose();
            c.env("ROSE_MNEMONIC", TEST_MNEMONIC).args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "derive-address",
                "--mnemonic",
            ]);
            c
        },
        Duration::from_secs(20),
    );
    assert!(
        from_config.status.success(),
        "stderr: {}",
        stderr_of(&from_config)
    );
    assert!(
        stdout_lines(&from_config)[0].starts_with("u1"),
        "the config's network must select the encoding: {:?}",
        stdout_lines(&from_config)
    );
}

/// `chain-info` dials the upstream, so an endpoint with nothing behind it must fail fast and
/// say so - and, like `config check` and `derive-address`, it must leave the data directory
/// untouched: no lock file, no cookie, no wallet database. That last part is what makes it
/// safe to run against a live deployment, and what lets a caller ask for the tip *before* any
/// wallet exists.
#[cfg(feature = "zcash")]
#[test]
fn chain_info_fails_on_an_unreachable_upstream_and_writes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.arg("--datadir")
                .arg(dir.path())
                .arg("--regtest")
                .arg("chain-info")
                // Port 9 (discard) is not listening in CI; this never leaves the loopback.
                .arg("--server")
                .arg("zebra://127.0.0.1:9")
                .env("RUST_BACKTRACE", "0");
            c
        },
        Duration::from_secs(30),
    );
    assert!(
        !out.status.success(),
        "an unreachable upstream must exit non-zero"
    );
    let stderr = stderr_of(&out);
    assert!(
        stderr.to_lowercase().contains("connect"),
        "the failure should name the connection, got: {stderr}"
    );

    let left_behind: Vec<_> = std::fs::read_dir(dir.path())
        .expect("reading datadir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert!(
        left_behind.is_empty(),
        "chain-info must not write to the datadir, found: {left_behind:?}"
    );
}

/// Global flags parse on either side of the subcommand (every top-level flag is
/// `global = true`), so a caller can write them in whichever order they think of them.
#[cfg(feature = "zcash")]
#[test]
fn chain_info_accepts_global_flags_on_either_side() {
    for args in [
        vec!["--regtest", "chain-info", "--server", "zebra://127.0.0.1:9"],
        vec!["chain-info", "--server", "zebra://127.0.0.1:9", "--regtest"],
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let out = run_with_timeout(
            {
                let mut c = rose();
                c.arg("--datadir")
                    .arg(dir.path())
                    .args(&args)
                    .env("RUST_BACKTRACE", "0");
                c
            },
            Duration::from_secs(30),
        );
        // Both spellings must reach the dial and fail there - not fail to parse.
        let stderr = stderr_of(&out);
        assert!(
            stderr.to_lowercase().contains("connect"),
            "args {args:?} should have reached the dial, got: {stderr}"
        );
    }
}

/// The `coin` key against this binary, from both sides. A coin whose engine this build does
/// not carry is refused at resolve with the doctrine error naming the ones it does - reported
/// by `config check` exactly as the daemon would report it - and a coin it does carry passes,
/// with the effective settings naming it for that wallet only. Both halves run in every build,
/// so whichever engine is missing is the one under test.
#[test]
fn config_check_reports_the_coin_key_per_build() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    // The coin an entry gets when it names none - the build's first engine. `config show`
    // omits the key for exactly that coin, so a single-engine config's output is byte-stable
    // across the key's existence.
    let default_coin = if cfg!(feature = "zcash") {
        "zcash"
    } else {
        "bitcoin"
    };
    // `served` says whether this build carries the engine for `coin`. Accepted: `config check`
    // passes and the effective settings name the coin, unless it is the default one. Refused:
    // the doctrine error naming what this build does serve.
    let check_coin = |coin: &str, served: bool| {
        std::fs::write(
            &conf,
            format!(
                "network = \"test\"\ndatadir = {:?}\n[rpc]\nuser = \"u\"\npassword = \"p\"\n\
                 [wallets.w]\ncoin = \"{coin}\"\n",
                dir.path()
            ),
        )
        .unwrap();
        let out = config_check(&conf, &[]);
        if served {
            assert!(out.status.success(), "stderr: {}", stderr_of(&out));
            let stdout = stdout_of(&out);
            let section = stdout
                .split("[wallets.w]")
                .nth(1)
                .map(|rest| rest.split("[wallets.").next().unwrap())
                .expect("wallet section rendered");
            assert_eq!(
                section.contains(&format!("coin = \"{coin}\"")),
                coin != default_coin,
                "{stdout}"
            );
        } else {
            assert!(!out.status.success(), "must refuse a coin it cannot serve");
            let stderr = stderr_of(&out);
            assert!(
                stderr.contains(&format!("unsupported coin \"{coin}\"")),
                "{stderr}"
            );
            assert!(stderr.contains("this build supports: "), "{stderr}");
        }
    };

    check_coin("zcash", cfg!(feature = "zcash"));
    check_coin("bitcoin", cfg!(feature = "bitcoin"));

    // An unknown coin token is the same refusal on every build.
    std::fs::write(
        &conf,
        format!(
            "network = \"test\"\ndatadir = {:?}\n[rpc]\nuser = \"u\"\npassword = \"p\"\n\
             [wallets.d]\ncoin = \"dogecoin\"\n",
            dir.path()
        ),
    )
    .unwrap();
    let out = config_check(&conf, &[]);
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("unsupported coin \"dogecoin\""),
        "{}",
        stderr_of(&out)
    );
}

/// `derive-address` on a Bitcoin wallet: BIP 84 receiving addresses, offline, pinned to the
/// BIP 84 specification's own test vector (the `abandon ... about` mnemonic's first two
/// receiving addresses), so the ground truth is independent of rose and of BDK. Then the
/// same addresses from the exported account xpub, from an initialized watch-only wallet's
/// pin, and the cross-check against it - with nothing but `keys.toml` and the wallet
/// database ever written, and those only by `init`.
#[cfg(feature = "bitcoin")]
#[test]
fn derive_address_derives_bip84_addresses_for_a_bitcoin_wallet() {
    const BIP84_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                  abandon abandon abandon abandon about";
    const BIP84_RECEIVE: [&str; 2] = [
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g",
    ];
    let dir = tempfile::tempdir().unwrap();
    let datadir = dir.path().to_str().unwrap();
    std::fs::write(
        dir.path().join("rose.toml"),
        "network = \"main\"\n[wallets.default]\ncoin = \"bitcoin\"\n",
    )
    .unwrap();
    let lines = |out: &Output| -> Vec<String> {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect()
    };

    let out = rose()
        .args([
            "--datadir",
            datadir,
            "derive-address",
            "--mnemonic",
            "--count",
            "2",
        ])
        .env("ROSE_MNEMONIC", BIP84_MNEMONIC)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert_eq!(lines(&out), BIP84_RECEIVE);
    // Offline and write-free: the config file is still the datadir's only entry.
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries, ["rose.toml"]);

    // The JSON report carries the account key, and deriving from it gives the same
    // addresses - the pre-provisioning route that never puts a seed on the box.
    let out = rose()
        .args([
            "--datadir",
            datadir,
            "derive-address",
            "--mnemonic",
            "--json",
        ])
        .env("ROSE_MNEMONIC", BIP84_MNEMONIC)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let xpub = report["xpub"].as_str().unwrap().to_string();
    assert!(xpub.starts_with("[73c5da0a/84'/0'/0']xpub"), "{xpub}");
    assert_eq!(report["addresses"][0]["address"], BIP84_RECEIVE[0]);
    let out = rose()
        .args([
            "--datadir",
            datadir,
            "derive-address",
            "--xpub",
            &xpub,
            "--index",
            "1",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert_eq!(lines(&out), [BIP84_RECEIVE[1]]);

    // A watch-only wallet built from that key answers from its pin, and the mnemonic
    // verifies against it; a different mnemonic is refused.
    let out = rose()
        .args([
            "--datadir",
            datadir,
            "init",
            "--xpub",
            &xpub,
            "--birthday",
            "900000",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let out = rose()
        .args(["--datadir", datadir, "derive-address", "--count", "2"])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert_eq!(lines(&out), BIP84_RECEIVE);
    let out = rose()
        .args([
            "--datadir",
            datadir,
            "derive-address",
            "--wallet",
            "default",
            "--mnemonic",
        ])
        .env("ROSE_MNEMONIC", BIP84_MNEMONIC)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert!(stderr_of(&out).contains("Verified"), "{}", stderr_of(&out));
    let out = rose()
        .args([
            "--datadir",
            datadir,
            "derive-address",
            "--wallet",
            "default",
            "--mnemonic",
        ])
        .env("ROSE_MNEMONIC", TEST_MNEMONIC)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("does not match"),
        "{}",
        stderr_of(&out)
    );

    // A Zcash viewing key is the wrong coin's key.
    let out = rose()
        .args(["--datadir", datadir, "derive-address", "--ufvk", "uview1x"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(stderr_of(&out).contains("--xpub"), "{}", stderr_of(&out));
}

/// `derive-address` with no `--wallet` follows the config's default wallet like every other
/// subcommand: a Bitcoin-only config with just `[wallets.btc]` (no `default_wallet`) routes
/// to the Bitcoin deriver and yields a bech32 address - where the literal `default` would
/// have named a phantom Zcash wallet and derived (or refused) for the wrong coin.
#[cfg(feature = "bitcoin")]
#[test]
fn derive_address_without_a_wallet_flag_follows_the_configs_default_wallet() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("rose.toml"),
        "network = \"main\"\n[wallets.btc]\ncoin = \"bitcoin\"\n",
    )
    .unwrap();
    let out = run_with_timeout(
        {
            let mut c = rose();
            c.env("ROSE_MNEMONIC", RESTORE_MNEMONIC).args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "derive-address",
                "--mnemonic",
            ]);
            c
        },
        Duration::from_secs(20),
    );
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    let address = stdout_of(&out).trim().to_string();
    assert!(
        address.starts_with("bc1q"),
        "expected a BIP 84 mainnet address from the Bitcoin deriver, got {address:?}"
    );
}

// ---------------------------------------------------------------------------
// `rosed --restore-if-empty`: restore-then-serve as one command
// ---------------------------------------------------------------------------
//
// A deployment with no shell (an enclave image, the `FROM scratch` containers) cannot script
// "`init --restore`, then run", so the daemon does both: with `--restore-if-empty`, a wallet
// whose `keys.toml` is absent is restored from `ROSE_MNEMONIC`/`--mnemonic-file` before the
// daemon serves, and an initialized one is left alone without the secret ever being read.

/// The committed development mnemonic, as a fixed key source for the restore round trip (the
/// Zcash-gated `TEST_MNEMONIC` above is the same phrase; this one exists for every build).
const RESTORE_MNEMONIC: &str = "mechanic vehicle helmet decide plug gorilla frost dial october \
    midnight culture idea mountain fame park social drip bid doctor scatter glance defy moment \
    stage";

/// A daemon under test: spawned with both pipes drained by reader threads (as
/// `run_with_timeout`), polled until `ready` holds for what it has written to stderr so far
/// or it exits, then killed. Returns the exit status if it exited on its own (`None` if it
/// was still running and had to be killed) with everything it wrote.
#[cfg(feature = "bitcoin")]
fn run_daemon_until(
    mut cmd: Command,
    timeout: Duration,
    ready: impl Fn(&str) -> bool,
) -> (Option<std::process::ExitStatus>, Output) {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .spawn()
        .expect("spawning rose");
    let mut out_pipe = child.stdout.take().expect("piped stdout");
    let mut err_pipe = child.stderr.take().expect("piped stderr");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let readers = (
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut out_pipe, &mut buf).expect("reading stdout");
            buf
        }),
        {
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut chunk = [0u8; 4096];
                loop {
                    match std::io::Read::read(&mut err_pipe, &mut chunk) {
                        Ok(0) => break,
                        Ok(n) => seen.lock().unwrap().extend_from_slice(&chunk[..n]),
                        Err(e) => panic!("reading stderr: {e}"),
                    }
                }
            })
        },
    );
    let deadline = Instant::now() + timeout;
    let exited = loop {
        if let Some(status) = child.try_wait().expect("polling rose") {
            break Some(status);
        }
        let ready_now = ready(&String::from_utf8_lossy(&seen.lock().unwrap()));
        if ready_now || Instant::now() >= deadline {
            child.kill().ok();
            child.wait().ok();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let status = exited.unwrap_or_else(|| child.wait().expect("reaping rose"));
    (
        exited,
        Output {
            status,
            stdout: readers.0.join().expect("stdout reader"),
            stderr: {
                readers.1.join().expect("stderr reader");
                let stderr = std::mem::take(&mut *seen.lock().unwrap());
                stderr
            },
        },
    )
}

/// Every stream a restore writes must stay free of the phrase - as a whole and as any run
/// of its words, so a partial echo (an error quoting "the phrase starting mechanic vehicle
/// ...") is caught too.
fn assert_no_mnemonic_leak(out: &Output, what: &str) {
    let text = format!("{}{}", stdout_of(out), stderr_of(out));
    let words: Vec<&str> = RESTORE_MNEMONIC.split_whitespace().collect();
    for pair in words.windows(2) {
        let bigram = pair.join(" ");
        assert!(
            !text.contains(&bigram),
            "{what}: the mnemonic (\"{bigram} ...\") leaked into a stream:\n{text}"
        );
    }
}

/// The companion flags mean nothing without `--restore-if-empty`, so clap refuses them
/// rather than letting a birthday or a file path be silently ignored.
#[test]
fn run_restore_companion_flags_require_the_restore_flag() {
    let dir = tempfile::tempdir().unwrap();
    for extra in [
        &["--birthday", "100"][..],
        &["--mnemonic-file", "/dev/null"][..],
        &["--wallet", "btc"][..],
    ] {
        let out = run_with_timeout(
            {
                let mut c = rosed();
                c.args(["--datadir", dir.path().to_str().unwrap(), "--regtest"])
                    .args(extra);
                c
            },
            Duration::from_secs(10),
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "{extra:?} without --restore-if-empty should be a usage error; stderr: {}",
            stderr_of(&out)
        );
        assert!(
            stderr_of(&out).contains("--restore-if-empty"),
            "stderr should name the flag it requires: {}",
            stderr_of(&out)
        );
    }
}

/// With several wallets declared and no `default_wallet`, nothing singles one out, so a
/// subcommand's omitted `--wallet` is refused naming the flag and the candidates - rather
/// than acting on the literal `default`, a wallet the config never mentions. Naming a
/// `default_wallet` lifts the refusal and the command proceeds to its own checks (here
/// `rescan`'s, which refuses an uninitialized wallet by name). `rescan` because it exists
/// and behaves the same in every build.
#[test]
fn an_omitted_wallet_flag_is_refused_when_the_config_implies_none() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("rose.toml");
    let write = |body: &str| {
        std::fs::write(
            &conf,
            format!(
                "network = \"regtest\"\ndatadir = {:?}\n[rpc]\nuser = \"u\"\npassword = \"p\"\n{body}",
                dir.path()
            ),
        )
        .unwrap()
    };
    let rescan = || {
        run_with_timeout(
            {
                let mut c = rose();
                c.args(["--conf", conf.to_str().unwrap(), "rescan", "--yes"]);
                c
            },
            Duration::from_secs(10),
        )
    };

    write("[wallets.w1]\n[wallets.w2]\n");
    let out = rescan();
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("--wallet is required") && stderr.contains("w1") && stderr.contains("w2"),
        "the refusal should name the flag and the candidates: {stderr}"
    );

    write("default_wallet = \"w2\"\n[wallets.w1]\n[wallets.w2]\n");
    let out = rescan();
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(
        !stderr.contains("--wallet is required") && stderr.contains("w2"),
        "default_wallet should have implied w2: {stderr}"
    );
}

/// A failed restore is fatal and secret-free. Here the wallet is a Zcash one, whose restore
/// must dial the upstream to anchor its birthday - pointed at a closed port, so the dial is
/// refused at once - and the daemon must exit non-zero with the wallet still uninitialized,
/// without the phrase reaching either stream. (The mnemonic is deliberately supplied: the
/// point is that even with it in hand, an unreachable upstream ends the daemon rather than
/// leaving it up to serve nothing.)
#[cfg(feature = "zcash")]
#[test]
fn run_restore_if_empty_is_fatal_when_the_restore_fails() {
    let dir = tempfile::tempdir().unwrap();
    let out = run_with_timeout(
        {
            let mut c = rosed();
            c.env("ROSE_MNEMONIC", RESTORE_MNEMONIC).args([
                "--datadir",
                dir.path().to_str().unwrap(),
                "--regtest",
                "--server",
                "zebra://127.0.0.1:1",
                "--rpcport",
                "0",
                "--restore-if-empty",
                "--birthday",
                "1",
            ]);
            c
        },
        Duration::from_secs(30),
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "a failed restore must end the daemon; stderr: {}",
        stderr_of(&out)
    );
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("--restore-if-empty") && stderr.contains("restoring wallet 'default'"),
        "the error should say which restore failed: {stderr}"
    );
    assert!(
        !dir.path().join("default").join("keys.toml").exists(),
        "no wallet may be left half-initialized"
    );
    assert_no_mnemonic_leak(&out, "failed restore");
}

/// No mnemonic source is a refusal naming what to set, not a daemon blocked on a prompt
/// (stdin is closed here, as it is under an init system, and `init --restore` would have
/// read an empty line from it and failed on the phrase instead). A Bitcoin kyoto wallet
/// reaches the phrase without touching the network, so the refusal is the only thing that
/// can happen. `--wallet` is omitted on purpose: the refusal must name `btc`, the config's
/// `default_wallet`, and not the literal `default` (a phantom Zcash wallet on this config).
#[cfg(feature = "bitcoin")]
#[test]
fn run_restore_if_empty_refuses_without_a_mnemonic_source() {
    let dir = tempfile::tempdir().unwrap();
    let conf = write_kyoto_restore_config(dir.path());
    let out = run_with_timeout(
        {
            let mut c = rosed();
            c.env_remove("ROSE_MNEMONIC").args([
                "--conf",
                conf.to_str().unwrap(),
                "--restore-if-empty",
                "--birthday",
                "0",
            ]);
            c
        },
        Duration::from_secs(30),
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("ROSE_MNEMONIC") && stderr.contains("--mnemonic-file"),
        "the refusal should name both mnemonic sources: {stderr}"
    );
    assert!(
        stderr.contains("wallet 'btc'"),
        "--wallet omitted must resolve to default_wallet (btc): {stderr}"
    );
    assert!(!dir.path().join("btc").join("keys.toml").exists());
}

/// A regtest Bitcoin kyoto wallet pinned to a closed port: the restore is offline, and the
/// daemon that then serves it only ever retries a peer that is not there. RPC and health
/// bind ephemeral ports so parallel tests cannot collide. No `default_wallet`: the sole
/// declared wallet is the implied one, which is what lets the tests above omit `--wallet`.
#[cfg(feature = "bitcoin")]
fn write_kyoto_restore_config(dir: &std::path::Path) -> std::path::PathBuf {
    let conf = dir.join("rose.toml");
    std::fs::write(
        &conf,
        format!(
            "network = \"regtest\"\ndatadir = {:?}\n\
             [wallets.btc]\ncoin = \"bitcoin\"\nserver = \"kyoto://127.0.0.1:1\"\n\
             [rpc]\nport = 0\nuser = \"u\"\npassword = \"p\"\n\
             [health]\nport = 0\n\
             [keys]\nauto_unlock = true\n",
            dir
        ),
    )
    .unwrap();
    conf
}

/// The whole promise, on the wallet the enclave deployment runs: an empty data directory plus
/// `ROSE_MNEMONIC` comes up as a restored, serving wallet - the same wallet `init --restore`
/// builds from that phrase (asserted by xpub, the key material rather than an address) - with
/// the phrase on no stream. And a second start of the identical command, *without* the
/// variable, finds the wallet initialized and serves it as it is: the secret is not needed,
/// so it is not read.
#[cfg(feature = "bitcoin")]
#[test]
fn run_restore_if_empty_restores_a_kyoto_wallet_then_serves_it() {
    let dir = tempfile::tempdir().unwrap();
    let conf = write_kyoto_restore_config(dir.path());
    let keys = dir.path().join("btc").join("keys.toml");
    let run_cmd = |with_mnemonic: bool| {
        let mut c = rosed();
        if with_mnemonic {
            c.env("ROSE_MNEMONIC", RESTORE_MNEMONIC);
        } else {
            c.env_remove("ROSE_MNEMONIC");
        }
        c.args([
            "--conf",
            conf.to_str().unwrap(),
            "--restore-if-empty",
            "--wallet",
            "btc",
            "--birthday",
            "0",
        ]);
        c
    };

    // First boot: nothing on disk, the phrase in the environment. Wait past the restore
    // itself for the wallet's actor to come up, so the kill lands on a daemon that was
    // serving the restored wallet rather than one still on its way there.
    let (exited, out) = run_daemon_until(
        run_cmd(true),
        Duration::from_secs(60),
        kyoto_actor_connected,
    );
    assert!(
        exited.is_none(),
        "the daemon should have kept running after the restore; it exited {:?}:\n{}",
        out.status,
        stderr_of(&out)
    );
    assert!(keys.exists(), "the restore must have written keys.toml");
    assert!(
        stderr_of(&out).contains("restored the wallet from its mnemonic"),
        "stderr: {}",
        stderr_of(&out)
    );
    assert_no_mnemonic_leak(&out, "first boot");

    // The restored wallet is the phrase's wallet: same account xpub as a plain `init
    // --restore` of the same mnemonic on a fresh datadir.
    let export = |datadir: &std::path::Path| {
        let out = run_with_timeout(
            {
                let mut c = rose();
                c.args([
                    "--datadir",
                    datadir.to_str().unwrap(),
                    "--regtest",
                    "export-xpub",
                    "--wallet",
                    "btc",
                ]);
                c
            },
            Duration::from_secs(20),
        );
        assert!(out.status.success(), "stderr: {}", stderr_of(&out));
        stdout_of(&out).trim().to_string()
    };
    let reference = tempfile::tempdir().unwrap();
    let reference_conf = write_kyoto_restore_config(reference.path());
    let init = run_with_timeout(
        {
            let mut c = rose();
            c.env("ROSE_MNEMONIC", RESTORE_MNEMONIC).args([
                "--conf",
                reference_conf.to_str().unwrap(),
                "init",
                "--wallet",
                "btc",
                "--restore",
                "--birthday",
                "0",
            ]);
            c
        },
        Duration::from_secs(30),
    );
    assert!(init.status.success(), "stderr: {}", stderr_of(&init));
    let restored_xpub = export(dir.path());
    assert!(
        restored_xpub.contains("pub"),
        "not an xpub: {restored_xpub}"
    );
    assert_eq!(
        restored_xpub,
        export(reference.path()),
        "the daemon's restore and `init --restore` must derive the same account"
    );

    // Second boot, no phrase available: the wallet is already there, so none is needed.
    let before = std::fs::read(&keys).unwrap();
    let (exited, out) = run_daemon_until(
        run_cmd(false),
        Duration::from_secs(60),
        kyoto_actor_connected,
    );
    assert!(
        exited.is_none(),
        "the second boot should have served the initialized wallet; it exited {:?}:\n{}",
        out.status,
        stderr_of(&out)
    );
    assert!(
        stderr_of(&out).contains("already initialized; --restore-if-empty leaves it alone"),
        "stderr: {}",
        stderr_of(&out)
    );
    assert_eq!(
        std::fs::read(&keys).unwrap(),
        before,
        "an initialized wallet's keys.toml must be untouched"
    );
}

#[test]
#[cfg(feature = "bitcoin")]
fn run_restore_if_empty_creates_a_watch_only_wallet_from_rose_xpub() {
    // The xpub: a reference `init --restore` of the test phrase, exported.
    let reference = tempfile::tempdir().unwrap();
    let reference_conf = write_kyoto_restore_config(reference.path());
    let init = run_with_timeout(
        {
            let mut c = rose();
            c.env("ROSE_MNEMONIC", RESTORE_MNEMONIC).args([
                "--conf",
                reference_conf.to_str().unwrap(),
                "init",
                "--wallet",
                "btc",
                "--restore",
                "--birthday",
                "0",
            ]);
            c
        },
        Duration::from_secs(30),
    );
    assert!(init.status.success(), "stderr: {}", stderr_of(&init));
    let export = |datadir: &std::path::Path| {
        let out = run_with_timeout(
            {
                let mut c = rose();
                c.args([
                    "--datadir",
                    datadir.to_str().unwrap(),
                    "--regtest",
                    "export-xpub",
                    "--wallet",
                    "btc",
                ]);
                c
            },
            Duration::from_secs(20),
        );
        assert!(out.status.success(), "stderr: {}", stderr_of(&out));
        stdout_of(&out).trim().to_string()
    };
    let xpub = export(reference.path());

    // First boot with only ROSE_XPUB, delivered wrapped in quotes the way Caution's secret
    // export hands values over: a watch-only wallet of that account comes up and serves.
    let dir = tempfile::tempdir().unwrap();
    let conf = write_kyoto_restore_config(dir.path());
    let keys = dir.path().join("btc").join("keys.toml");
    let (exited, out) = run_daemon_until(
        {
            let mut c = rosed();
            c.env_remove("ROSE_MNEMONIC")
                .env("ROSE_XPUB", format!("'{xpub}'"))
                .args([
                    "--conf",
                    conf.to_str().unwrap(),
                    "--restore-if-empty",
                    "--wallet",
                    "btc",
                    "--birthday",
                    "0",
                ]);
            c
        },
        Duration::from_secs(60),
        kyoto_actor_connected,
    );
    assert!(
        exited.is_none(),
        "the daemon should have kept running after creating the wallet; it exited {:?}:\n{}",
        out.status,
        stderr_of(&out)
    );
    assert!(keys.exists(), "the boot must have written keys.toml");
    assert!(
        stderr_of(&out).contains("created the watch-only wallet from its xpub"),
        "stderr: {}",
        stderr_of(&out)
    );
    assert_eq!(
        export(dir.path()),
        xpub,
        "the watch-only wallet must be the xpub's account"
    );

    // Both a phrase and an xpub: ambiguous, refused by name, nothing created.
    let both = tempfile::tempdir().unwrap();
    let both_conf = write_kyoto_restore_config(both.path());
    let out = run_with_timeout(
        {
            let mut c = rosed();
            c.env("ROSE_MNEMONIC", RESTORE_MNEMONIC)
                .env("ROSE_XPUB", &xpub)
                .args([
                    "--conf",
                    both_conf.to_str().unwrap(),
                    "--restore-if-empty",
                    "--wallet",
                    "btc",
                    "--birthday",
                    "0",
                ]);
            c
        },
        Duration::from_secs(30),
    );
    assert!(!out.status.success(), "both sources set must be refused");
    assert!(
        stderr_of(&out).contains("has both ROSE_XPUB and a mnemonic"),
        "stderr: {}",
        stderr_of(&out)
    );
    assert!(!both.path().join("btc").join("keys.toml").exists());
}

/// "The daemon is serving the wallet": the kyoto actor logs its light client's start on its
/// first dial, which it makes as it spawns - after the restore hook has run and the node
/// has taken over - so that line on stderr is the signal to stop the daemon. (`init` never
/// starts a light client; only a running actor does.)
#[cfg(feature = "bitcoin")]
fn kyoto_actor_connected(stderr: &str) -> bool {
    stderr.contains("kyoto light client started")
}

// ---------------------------------------------------------------------------------------
// The RPC client against a fake daemon
// ---------------------------------------------------------------------------------------

/// A one-request JSON-RPC server on a loopback port: answers the first request with `status`
/// and `reply`, then hands back everything it was sent (request line, headers, body), so a
/// test can assert on the wire the client produced.
fn fake_daemon(
    status: &'static str,
    reply: &'static str,
) -> (u16, std::thread::JoinHandle<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut sock, _) = listener.accept().expect("accept the client");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = sock.read(&mut chunk).expect("read the request");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map(|v| v.trim().parse::<usize>().expect("a content length"))
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break;
                }
            }
        }
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{reply}",
            reply.len()
        );
        sock.write_all(response.as_bytes())
            .expect("write the reply");
        String::from_utf8_lossy(&buf).into_owned()
    });
    (port, handle)
}

/// `rose <method> <params...>` against a daemon on `port`, from an empty datadir on regtest
/// (so no `rose.toml` of the checkout's can leak in), with the given extra flags first.
fn rose_rpc(datadir: &std::path::Path, port: u16, flags: &[&str], words: &[&str]) -> Output {
    run_with_timeout(
        {
            let mut c = rose();
            c.args(["--datadir", datadir.to_str().unwrap(), "--regtest"])
                .args(["--rpcconnect", "127.0.0.1", "--rpcport", &port.to_string()])
                .args(flags)
                .args(words);
            c
        },
        Duration::from_secs(10),
    )
}

/// The client sends one JSON-RPC POST carrying the method, each word parsed as JSON else
/// taken as a string, under the credentials it was given, and prints the result as
/// `bitcoin-cli` does: indented JSON for an object, a bare string, nothing for `null`.
#[test]
fn rpc_client_posts_the_method_and_prints_the_result() {
    let dir = tempfile::tempdir().unwrap();
    let (port, wire) = fake_daemon(
        "200 OK",
        r#"{"result":{"balance":1.5,"n":3},"error":null,"id":"rose"}"#,
    );
    let out = rose_rpc(
        dir.path(),
        port,
        &["--rpcuser", "u", "--rpcpassword", "p"],
        &["listtransactions", "*", "20", "true", r#"{"k":[1,"two"]}"#],
    );
    let sent = wire.join().unwrap();
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert_eq!(
        stdout_of(&out),
        "{\n  \"balance\": 1.5,\n  \"n\": 3\n}\n",
        "the result is printed as indented JSON"
    );
    assert!(sent.starts_with("POST / HTTP/1.1"), "{sent}");
    // `u:p` in base64 (the value is case-sensitive, the header name is not).
    assert!(sent.contains("Basic dTpw"), "{sent}");
    assert!(sent.contains(r#""method":"listtransactions""#), "{sent}");
    assert!(
        sent.contains(r#""params":["*",20,true,{"k":[1,"two"]}]"#),
        "{sent}"
    );

    // A string result prints bare, a null one prints nothing.
    let (port, wire) = fake_daemon(
        "200 OK",
        r#"{"result":"tb1qsomeaddress","error":null,"id":"rose"}"#,
    );
    let out = rose_rpc(
        dir.path(),
        port,
        &["--rpcuser", "u", "--rpcpassword", "p"],
        &["getnewaddress"],
    );
    wire.join().unwrap();
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert_eq!(stdout_of(&out), "tb1qsomeaddress\n");

    let (port, wire) = fake_daemon("200 OK", r#"{"result":null,"error":null,"id":"rose"}"#);
    let out = rose_rpc(
        dir.path(),
        port,
        &["--rpcuser", "u", "--rpcpassword", "p"],
        &["walletlock"],
    );
    wire.join().unwrap();
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert_eq!(stdout_of(&out), "");
}

/// `--rpcwallet` targets the daemon's `/wallet/<name>` endpoint.
#[test]
fn rpc_client_targets_the_named_wallet() {
    let dir = tempfile::tempdir().unwrap();
    let (port, wire) = fake_daemon("200 OK", r#"{"result":0,"error":null,"id":"rose"}"#);
    let out = rose_rpc(
        dir.path(),
        port,
        &["--rpcuser", "u", "--rpcpassword", "p", "--rpcwallet", "btc"],
        &["getbalance"],
    );
    let sent = wire.join().unwrap();
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert!(sent.starts_with("POST /wallet/btc HTTP/1.1"), "{sent}");
}

/// Without `--rpcuser`/`--rpcpassword` the daemon's cookie file in the datadir is the
/// credential, exactly as it is for bitcoin-cli.
#[test]
fn rpc_client_authenticates_with_the_datadir_cookie() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".cookie"), "__cookie__:s3cret\n").unwrap();
    let (port, wire) = fake_daemon("200 OK", r#"{"result":7,"error":null,"id":"rose"}"#);
    let out = rose_rpc(dir.path(), port, &[], &["getblockcount"]);
    let sent = wire.join().unwrap();
    assert!(out.status.success(), "stderr: {}", stderr_of(&out));
    assert_eq!(stdout_of(&out), "7\n");
    // `__cookie__:s3cret` in base64.
    assert!(sent.contains("Basic X19jb29raWVfXzpzM2NyZXQ="), "{sent}");

    // No cookie and no credentials: the refusal names the file and the flags.
    let bare = tempfile::tempdir().unwrap();
    let out = rose_rpc(bare.path(), port, &[], &["getblockcount"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr_of(&out);
    assert!(
        err.contains(".cookie") && err.contains("--rpcuser"),
        "{err}"
    );
}

/// An RPC error is reported the way `bitcoin-cli` reports it: the `error code:` /
/// `error message:` pair on stderr and the code's magnitude as the exit status, whatever the
/// HTTP status that carried the envelope.
#[test]
fn rpc_client_reports_an_rpc_error_like_bitcoin_cli() {
    let dir = tempfile::tempdir().unwrap();
    let (port, wire) = fake_daemon(
        "500 Internal Server Error",
        r#"{"result":null,"error":{"code":-8,"message":"Invalid parameter, count must be positive"},"id":"rose"}"#,
    );
    let out = rose_rpc(
        dir.path(),
        port,
        &["--rpcuser", "u", "--rpcpassword", "p"],
        &["listtransactions", "*", "-1"],
    );
    wire.join().unwrap();
    assert_eq!(out.status.code(), Some(8), "stderr: {}", stderr_of(&out));
    assert_eq!(stdout_of(&out), "");
    assert_eq!(
        stderr_of(&out),
        "error code: -8\nerror message:\nInvalid parameter, count must be positive\n"
    );
}

/// Wrong credentials are a 401 with no envelope: named as such, not as a parse error.
#[test]
fn rpc_client_names_a_rejected_credential() {
    let dir = tempfile::tempdir().unwrap();
    let (port, wire) = fake_daemon("401 Unauthorized", "");
    let out = rose_rpc(
        dir.path(),
        port,
        &["--rpcuser", "u", "--rpcpassword", "wrong"],
        &["getblockcount"],
    );
    wire.join().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr_of(&out).contains("Incorrect rpcuser or rpcpassword"),
        "{}",
        stderr_of(&out)
    );
}

/// No daemon on the port: a connection error naming the URL, exit 1.
#[test]
fn rpc_client_without_a_daemon_fails_with_a_connect_error() {
    let dir = tempfile::tempdir().unwrap();
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let out = rose_rpc(
        dir.path(),
        port,
        &["--rpcuser", "u", "--rpcpassword", "p"],
        &["getblockcount"],
    );
    assert_eq!(out.status.code(), Some(1));
    let err = stderr_of(&out);
    assert!(
        err.contains("could not connect") && err.contains(&port.to_string()),
        "{err}"
    );
}

/// `rose` with no subcommand and no method prints the usage and exits 1, like `bitcoin-cli`.
#[test]
fn rose_without_a_method_prints_usage_and_exits_1() {
    let out = run_with_timeout(rose(), Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout_of(&out).contains("Usage:"), "{}", stdout_of(&out));
}
