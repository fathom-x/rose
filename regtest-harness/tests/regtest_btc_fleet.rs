//! The Bitcoin fleet, end to end over each chain source: many watch-only BIP 84 wallets served
//! from one actor, one upstream connection (a bitcoind, or one kyoto light client built with
//! every member) and one store, beside a conventional spending wallet and its configured
//! watch-only twin on the same chain source.
//!
//! What it pins: manifests in `fleet/btc/wallets.d/` are served as wallets at start; a
//! block reaches exactly the members it pays (one transaction paying two members included)
//! and leaves the rest empty; the mempool pass (over kyoto, the P2P `[mempool]` feed) shows a
//! member's receive at 0-conf; a
//! payment to an address the member never handed out (inside its lookahead) is found;
//! members refuse sends with Core's -4 and the passphrase pair with -15; a member built
//! from the spender's xpub reads exactly like the configured watch-only wallet built from
//! the same key; `createwallet` admits a member with a birthday below the fleet's tip and
//! catches it up without disturbing the others; balances and heights survive a restart;
//! `unloadwallet`/`loadwallet` round-trip; and deleting a manifest retires the member at
//! the next start.
//!
//! Skips cleanly without a bitcoind (`BITCOIND_BIN` or PATH) or a rose built without the
//! `bitcoin` feature - the same two probes as `regtest_btc.rs`.

use std::collections::BTreeSet;
use std::path::Path;

use rose_regtest_harness::btc::{provisioned, BitcoinD, BtcBackend, RoseBtc};
use serde_json::{json, Value};

const SPENDER: &str = "btc";
const VIEW: &str = "view";
const TWIN: &str = "twin";
const LATE: &str = "late";
const REBORN: &str = "reborn";
const FUTURE: &str = "future";
/// Members written as manifests before the first start.
const MEMBERS: usize = 20;

/// A throwaway wallet's account key and its first receive address, made with `rose init`
/// in a datadir of its own (one spender per datadir) and read back offline.
struct Key {
    xpub: String,
    first_address: String,
}

fn member(i: usize) -> String {
    format!("m{i:02}")
}

fn throwaway_key(dir: &Path, node: &BitcoinD) -> Key {
    let keys = RoseBtc::prepare(dir.to_path_buf(), BtcBackend::Bitcoind, node, &["k"]);
    keys.init_ok("k", &["--birthday", "0"]);
    let xpub = keys.export_xpub("k").expect("export-xpub on a throwaway");
    let out = std::process::Command::new(rose_regtest_harness::rose_bin())
        .args([
            "--datadir",
            dir.to_str().unwrap(),
            "--regtest",
            "--conf",
            dir.join("rose.toml").to_str().unwrap(),
            "derive-address",
            "--wallet",
            "k",
        ])
        .output()
        .expect("run derive-address");
    assert!(
        out.status.success(),
        "derive-address: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let first_address = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(first_address.starts_with("bcrt1"), "{first_address}");
    Key {
        xpub,
        first_address,
    }
}

fn write_manifest(rose: &RoseBtc, name: &str, xpub: &str, birthday: u32) {
    let dir = rose.datadir.join("fleet").join("btc").join("wallets.d");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(format!("{name}.toml")),
        format!("xpub = \"{xpub}\"\nbirthday = {birthday}\n"),
    )
    .unwrap();
}

async fn wallets(rose: &RoseBtc) -> BTreeSet<String> {
    rose.call("listwallets", json!([]))
        .await
        .expect("listwallets")
        .as_array()
        .expect("an array")
        .iter()
        .map(|w| w.as_str().unwrap().to_string())
        .collect()
}

async fn balance(rose: &RoseBtc, wallet: &str) -> f64 {
    rose.call_wallet(wallet, "getbalance", json!([]))
        .await
        .unwrap_or_else(|e| panic!("{wallet} getbalance: {e:?}"))
        .as_f64()
        .unwrap()
}

async fn history(rose: &RoseBtc, wallet: &str) -> Value {
    rose.call_wallet(wallet, "listtransactions", json!([]))
        .await
        .unwrap_or_else(|e| panic!("{wallet} listtransactions: {e:?}"))
}

/// The fields two wallets over the same key must agree on, per history entry.
fn history_view(txs: &Value) -> BTreeSet<String> {
    txs.as_array()
        .expect("an array")
        .iter()
        .map(|e| {
            format!(
                "{} {} {} {} {} {}",
                e["txid"], e["category"], e["amount"], e["address"], e["vout"], e["confirmations"]
            )
        })
        .collect()
}

/// The fields two wallets over the same key must agree on, per unspent output.
fn unspent_view(utxos: &Value) -> BTreeSet<String> {
    utxos
        .as_array()
        .expect("an array")
        .iter()
        .map(|u| {
            format!(
                "{} {} {} {} {} {}",
                u["txid"], u["vout"], u["amount"], u["address"], u["confirmations"], u["spendable"]
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn btc_fleet_serves_many_watch_only_wallets_over_bitcoind() {
    fleet_flow(BtcBackend::Bitcoind).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn btc_fleet_serves_many_watch_only_wallets_over_kyoto() {
    fleet_flow(BtcBackend::Kyoto).await;
}

async fn fleet_flow(backend: BtcBackend) {
    let dir = tempfile::tempdir().expect("tempdir");
    let Some(bitcoind) = provisioned(dir.path()) else {
        return;
    };
    // The P2P feed's BIP 35 snapshots need the node to grant this host `mempool`.
    let node = BitcoinD::start_with(
        &bitcoind,
        &dir.path().join("btcdata"),
        &["-whitelist=mempool@127.0.0.1"],
    )
    .await;
    node.mine(101).await;
    let fleet_server = match backend {
        BtcBackend::Bitcoind => format!("bitcoind://127.0.0.1:{}", node.rpc_port),
        BtcBackend::Kyoto => format!("kyoto://127.0.0.1:{}", node.p2p_port),
    };

    // Key material: one throwaway wallet per member, plus one for the member `createwallet`
    // admits later.
    let keys: Vec<Key> = (0..=MEMBERS)
        .map(|i| throwaway_key(&dir.path().join(format!("keys-{i}")), &node))
        .collect();

    // 1. The daemon: a spender, its configured watch-only sibling, and the fleet.
    let mut rose = RoseBtc::prepare_full(
        dir.path().join("rosedata"),
        backend,
        &node,
        &[SPENDER, VIEW],
        "",
        &format!("[fleet.bitcoin]\nenabled = true\nserver = \"{fleet_server}\"\n"),
    );
    rose.init_ok(SPENDER, &["--birthday", "0"]);
    let spender_xpub = rose.export_xpub(SPENDER).expect("export-xpub");
    rose.init(VIEW, &["--xpub", &spender_xpub, "--birthday", "0"])
        .expect("init --xpub");
    // Birthdays alternate between genesis and a height inside the existing chain, so the
    // first pass starts members at two different points.
    for (i, key) in keys.iter().take(MEMBERS).enumerate() {
        write_manifest(
            &rose,
            &member(i),
            &key.xpub,
            if i % 2 == 0 { 0 } else { 90 },
        );
    }
    write_manifest(&rose, TWIN, &spender_xpub, 0);

    rose.start().await;
    let served = wallets(&rose).await;
    assert_eq!(served.len(), 2 + MEMBERS + 1, "{served:?}");
    for name in [SPENDER, VIEW, TWIN, &member(0), &member(MEMBERS - 1)] {
        assert!(served.contains(name), "{name} served: {served:?}");
    }

    // `waitforsync` on a member: synced, at the node's tip, imported.
    for i in [0, 1, MEMBERS - 1] {
        let w = rose
            .call_wallet(&member(i), "waitforsync", json!([120_000]))
            .await
            .expect("waitforsync");
        assert_eq!(w["synced"], json!(true), "{w}");
        assert_eq!(w["height"], json!(101), "{w}");
        assert_eq!(w["imported"], json!(true), "{w}");
    }

    // 2. A member is a watch-only wallet: no keys, a closed send gate, and Core's refusals.
    let m0 = member(0);
    let wi = rose
        .call_wallet(&m0, "getwalletinfo", json!([]))
        .await
        .expect("member getwalletinfo");
    assert_eq!(wi["private_keys_enabled"], json!(false), "{wi}");
    assert_eq!(wi["coin"], json!("bitcoin"), "{wi}");
    assert_eq!(wi["send_gate"]["open"], json!(false), "{wi}");
    let miner = node.new_address().await;
    let (code, msg) = rose
        .call_wallet(&m0, "sendtoaddress", json!([miner, 0.1]))
        .await
        .expect_err("a member cannot send");
    assert_eq!(code, -4, "{msg}");
    for (method, params) in [
        ("walletpassphrase", json!(["pw", 60])),
        ("walletlock", json!([])),
    ] {
        let (code, msg) = rose
            .call_wallet(&m0, method, params)
            .await
            .expect_err("a member is not encrypted");
        assert_eq!(code, -15, "{method}: {msg}");
    }

    // 3. Receives. m03 hands out its first address; m04 is paid at an address it never
    //    handed out (index 0, inside its lookahead); m04 and m05 share one transaction.
    let (m3, m4, m5) = (member(3), member(4), member(5));
    let a3 = rose
        .call_wallet(&m3, "getnewaddress", json!([]))
        .await
        .expect("member getnewaddress");
    assert_eq!(
        a3.as_str(),
        Some(keys[3].first_address.as_str()),
        "BIP 84 index 0 on the member and offline"
    );
    let a5 = rose
        .call_wallet(&m5, "getnewaddress", json!([]))
        .await
        .expect("member getnewaddress");
    let t1 = node
        .call("sendtoaddress", json!([a3, 1.0]))
        .await
        .expect("pay m03");
    let t2 = node
        .call(
            "sendmany",
            json!(["", {keys[4].first_address.clone(): 0.5, a5.as_str().unwrap(): 0.25}]),
        )
        .await
        .expect("pay m04 and m05");
    for (wallet, amount) in [(&m3, 1.0), (&m4, 0.5), (&m5, 0.25)] {
        rose.wait_wallet(
            wallet,
            "getunconfirmedbalance",
            json!([]),
            "0-conf receive on a member",
            |v| v.as_f64() == Some(amount),
        )
        .await;
    }
    node.mine(1).await;
    for i in 0..MEMBERS {
        rose.wait_wallet_height(&member(i), 102).await;
    }
    for (wallet, amount, txid) in [(&m3, 1.0, &t1), (&m4, 0.5, &t2), (&m5, 0.25, &t2)] {
        rose.wait_wallet_balance(wallet, amount).await;
        let txs = rose
            .call_wallet(wallet, "listtransactions", json!([]))
            .await
            .expect("member listtransactions");
        assert_eq!(txs.as_array().map(Vec::len), Some(1), "{wallet}: {txs}");
        assert_eq!(txs[0]["txid"], *txid, "{wallet}: {txs}");
        assert_eq!(txs[0]["category"], json!("receive"), "{wallet}: {txs}");
        assert_eq!(txs[0]["confirmations"], json!(1), "{wallet}: {txs}");
        let unspent = rose
            .call_wallet(wallet, "listunspent", json!([]))
            .await
            .expect("member listunspent");
        assert_eq!(unspent[0]["spendable"], json!(false), "{wallet}: {unspent}");
    }
    // Everyone else saw nothing.
    for i in (0..MEMBERS).filter(|i| ![3, 4, 5].contains(i)) {
        let name = member(i);
        assert_eq!(balance(&rose, &name).await, 0.0, "{name}");
        let txs = rose
            .call_wallet(&name, "listtransactions", json!([]))
            .await
            .expect("listtransactions");
        assert_eq!(txs, json!([]), "{name}");
    }

    // 4. The spender pays a member; the twin (a member over the spender's key) and the
    //    configured watch-only wallet read the same.
    let sa = rose
        .call_wallet(SPENDER, "getnewaddress", json!([]))
        .await
        .expect("spender getnewaddress");
    node.call("sendtoaddress", json!([sa, 2.0]))
        .await
        .expect("fund the spender");
    node.mine(1).await;
    rose.wait_wallet_height(SPENDER, 103).await;
    rose.wait_wallet_balance(SPENDER, 2.0).await;
    let m6 = member(6);
    let a6 = rose
        .call_wallet(&m6, "getnewaddress", json!([]))
        .await
        .expect("member getnewaddress");
    let send = rose
        .call_wallet(SPENDER, "sendtoaddress", json!([a6, 0.3]))
        .await
        .expect("spender pays a member");
    node.wait_mempool_contains(send.as_str().unwrap()).await;
    rose.wait_wallet(
        &m6,
        "getunconfirmedbalance",
        json!([]),
        "the spender's payment at 0-conf",
        |v| v.as_f64() == Some(0.3),
    )
    .await;
    node.mine(1).await;
    for wallet in [SPENDER, VIEW, TWIN, &m6] {
        rose.wait_wallet_height(wallet, 104).await;
    }
    rose.wait_wallet_balance(&m6, 0.3).await;
    let spender_balance = balance(&rose, SPENDER).await;
    rose.wait_wallet_balance(VIEW, spender_balance).await;
    rose.wait_wallet_balance(TWIN, spender_balance).await;
    let (view_txs, twin_txs) = (history(&rose, VIEW).await, history(&rose, TWIN).await);
    assert_eq!(view_txs.as_array().map(Vec::len), Some(2), "{view_txs}");
    assert_eq!(history_view(&view_txs), history_view(&twin_txs));
    let view_utxos = rose
        .call_wallet(VIEW, "listunspent", json!([]))
        .await
        .expect("view listunspent");
    let twin_utxos = rose
        .call_wallet(TWIN, "listunspent", json!([]))
        .await
        .expect("twin listunspent");
    assert_eq!(unspent_view(&view_utxos), unspent_view(&twin_utxos));
    let change = view_utxos[0]["address"].as_str().unwrap().to_string();
    let ai = rose
        .call_wallet(TWIN, "getaddressinfo", json!([change]))
        .await
        .expect("twin getaddressinfo");
    assert_eq!(ai["ischange"], json!(true), "{ai}");
    assert_eq!(ai["ismine"], json!(true), "{ai}");

    // 5. `createwallet` admits a member whose funds sit below the fleet's tip: it catches up
    //    from its birthday, and the members already caught up are not disturbed.
    let late_key = &keys[MEMBERS];
    let late_fund = node
        .call("sendtoaddress", json!([late_key.first_address, 0.7]))
        .await
        .expect("pay the late member before it exists");
    node.mine(1).await;
    rose.wait_wallet_height(&m3, 105).await;
    let created = rose
        .call(
            "createwallet",
            json!([LATE, true, null, null, null, null, null, null,
                   {"xpub": late_key.xpub, "birthday": 0}]),
        )
        .await
        .expect("createwallet");
    assert_eq!(created["name"], json!(LATE), "{created}");
    rose.wait_wallet_height(LATE, 105).await;
    rose.wait_wallet_balance(LATE, 0.7).await;
    let txs = rose
        .call_wallet(LATE, "listtransactions", json!([]))
        .await
        .expect("late listtransactions");
    assert_eq!(txs[0]["txid"], late_fund, "{txs}");
    for (wallet, amount) in [(&m3, 1.0), (&m4, 0.5), (&m6, 0.3)] {
        rose.wait_wallet_height(wallet, 105).await;
        assert_eq!(balance(&rose, wallet).await, amount, "{wallet}");
    }
    let (code, msg) = rose
        .call(
            "createwallet",
            json!([LATE, true, null, null, null, null, null, null,
                   {"xpub": late_key.xpub, "birthday": 0}]),
        )
        .await
        .expect_err("a taken name is refused");
    assert_eq!(code, -4, "{msg}");
    assert!(rose
        .datadir
        .join("fleet/btc/wallets.d")
        .join(format!("{LATE}.toml"))
        .exists());

    // 6. A restart reloads every member from the store and the manifests.
    rose.restart().await;
    node.mine(1).await;
    for (wallet, amount) in [
        (m3.as_str(), 1.0),
        (m4.as_str(), 0.5),
        (m5.as_str(), 0.25),
        (m6.as_str(), 0.3),
        (LATE, 0.7),
        (TWIN, spender_balance),
        (VIEW, spender_balance),
    ] {
        rose.wait_wallet_height(wallet, 106).await;
        assert_eq!(
            balance(&rose, wallet).await,
            amount,
            "{wallet} after restart"
        );
    }
    assert_eq!(
        history_view(&history(&rose, TWIN).await),
        history_view(&history(&rose, VIEW).await)
    );

    // 7. unloadwallet stops serving a member; loadwallet serves it again from its manifest.
    let unloaded = rose
        .call_wallet(&m3, "unloadwallet", json!([]))
        .await
        .expect("unloadwallet");
    assert!(unloaded["warning"].is_string(), "{unloaded}");
    let (code, _) = rose
        .call_wallet(&m3, "getbalance", json!([]))
        .await
        .expect_err("an unloaded member is not served");
    assert_eq!(code, -18);
    rose.call("loadwallet", json!([m3]))
        .await
        .expect("loadwallet");
    assert_eq!(balance(&rose, &m3).await, 1.0);

    // 8. Deleting a manifest retires the member at the next start.
    let retired = member(MEMBERS - 1);
    rose.stop();
    std::fs::remove_file(
        rose.datadir
            .join("fleet/btc/wallets.d")
            .join(format!("{retired}.toml")),
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    rose.start().await;
    let served = wallets(&rose).await;
    assert!(!served.contains(&retired), "{served:?}");
    assert!(served.contains(LATE), "{served:?}");
    assert_eq!(served.len(), 2 + MEMBERS + 1, "{served:?}");
    let (code, _) = rose
        .call_wallet(&retired, "getbalance", json!([]))
        .await
        .expect_err("a retired member is not served");
    assert_eq!(code, -18);
    rose.wait_wallet_height(&m3, 106).await;
    assert_eq!(balance(&rose, &m3).await, 1.0);

    // 9. A member that hands out addresses past what the light client watched is owed a
    //    rescan (over kyoto the client is rebuilt for it); its payments still land.
    let m7 = member(7);
    let mut last = String::new();
    for _ in 0..16 {
        last = rose
            .call_wallet(&m7, "getnewaddress", json!([]))
            .await
            .expect("member getnewaddress")
            .as_str()
            .unwrap()
            .to_string();
    }
    node.mine(1).await;
    rose.wait_wallet_height(&m7, 107).await;
    node.call("sendtoaddress", json!([last, 0.4]))
        .await
        .expect("pay m07's sixteenth address");
    node.mine(1).await;
    rose.wait_wallet_height(&m7, 108).await;
    rose.wait_wallet_balance(&m7, 0.4).await;
    rose.wait_wallet_height(&m3, 108).await;
    assert_eq!(balance(&rose, &m3).await, 1.0);

    // 10. A member born above the others' tip does not make them skip the blocks between:
    //     a payment mined while the daemon was down is still found once a manifest whose
    //     birthday sits past those blocks has joined.
    let m4_next = rose
        .call_wallet(&m4, "getnewaddress", json!([]))
        .await
        .expect("m04 getnewaddress")
        .as_str()
        .unwrap()
        .to_string();
    rose.stop();
    node.call("sendtoaddress", json!([m4_next, 0.2]))
        .await
        .expect("pay m04 while the daemon is down");
    node.mine(4).await;
    write_manifest(&rose, REBORN, &keys[MEMBERS - 1].xpub, 112);
    rose.start().await;
    rose.wait_wallet_height(&m4, 112).await;
    rose.wait_wallet_height(REBORN, 112).await;
    assert_eq!(balance(&rose, &m4).await, 0.7, "m04 after the gap");

    // 11. A member whose birthday is still in the future waits for it; the fleet keeps
    //     following the chain meanwhile.
    let future_key = throwaway_key(&dir.path().join("keys-future"), &node);
    rose.call(
        "createwallet",
        json!([FUTURE, true, null, null, null, null, null, null,
               {"xpub": future_key.xpub, "birthday": 115}]),
    )
    .await
    .expect("createwallet with a future birthday");
    let synced = rose
        .call_wallet(&m3, "waitforsync", json!([60_000]))
        .await
        .expect("waitforsync beside a future member");
    assert_eq!(synced["synced"], json!(true), "{synced}");
    node.mine(3).await;
    rose.wait_wallet_height(&m3, 115).await;
    node.call("sendtoaddress", json!([future_key.first_address, 0.15]))
        .await
        .expect("pay the future member");
    node.mine(1).await;
    rose.wait_wallet_height(&m3, 116).await;
    rose.wait_wallet_balance(FUTURE, 0.15).await;
}
