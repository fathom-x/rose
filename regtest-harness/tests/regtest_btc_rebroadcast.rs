//! Which unconfirmed transactions a Bitcoin wallet rebroadcasts, live, over kyoto.
//!
//! The wallet re-announces its unconfirmed transactions at every new tip, so a transaction
//! the network dropped comes back. A payment the wallet only received is left out by
//! default: anyone can pay one of its addresses a low-fee transaction that falls out of
//! mempools, then watch which node announces it again, and so link the address to the IP
//! address of the node relaying for the wallet. `[wallets.<name>] rebroadcast_received =
//! true` restores Bitcoin Core's rule of resubmitting everything.
//!
//! The walk, on a kyoto wallet peered with the node:
//!
//! 1. with the P2P mempool feed on, the wallet sends to the node's wallet (an own send) and
//!    receives a payment from it (received only); both sit in the node's mempool, and the
//!    wallet holds both at 0-conf;
//! 2. the wallet stops, and the node restarts with `-persistmempool=0` and its wallet not
//!    loaded, so its mempool is empty and nothing on the node side resubmits either one.
//!    The wallet comes back with the feed off (`sources = []`): no mempool view filters the
//!    rebroadcast pass, so the only thing deciding what it re-announces is the rule under
//!    test;
//! 3. the own send is back in the node's mempool with nothing in the test broadcasting it,
//!    while the received payment stays out, through that pass and the next tip's, and the
//!    wallet still holds it at 0-conf;
//! 4. restarted with `rebroadcast_received = true`, the wallet re-announces the received
//!    payment too, and it confirms. This step is also what keeps step 3's negative honest:
//!    the same wallet, peer and transaction do relay once the setting allows it.
//!
//! Dropping the funded filter in the rebroadcast pass fails step 3; ignoring the setting
//! fails step 4.
//!
//! Skips cleanly without a bitcoind (`BITCOIND_BIN` or PATH) or a rose built without the
//! `bitcoin` feature - the same two probes as `regtest_btc.rs`.

use std::time::Duration;

use rose_regtest_harness::btc::{provisioned, BitcoinD, BtcBackend, RoseBtc};
use serde_json::json;

/// Loopback peers get the `mempool` permission and `noban`, so the node relays to the feed
/// without its trickle delay.
const MEMPOOL_PERMISSION: &str = "-whitelist=mempool@127.0.0.1";

/// How long a transaction the wallet would have re-announced is given to reach the node's
/// mempool before its absence counts. The own send's re-announcement, made in the same
/// pass, has already arrived when this starts.
const QUIET: Duration = Duration::from_secs(5);

/// Switch the `[mempool]` feed off in the config the next start reads.
fn feed_off(rose: &RoseBtc) {
    let conf = rose.datadir.join("rose.toml");
    let text = std::fs::read_to_string(&conf).expect("read rose.toml");
    let on = "sources = [\"p2p\"]";
    assert!(text.contains(on), "no p2p feed in {}", conf.display());
    std::fs::write(&conf, text.replacen(on, "sources = []", 1)).expect("write rose.toml");
}

async fn confirmations(rose: &RoseBtc, txid: &str) -> serde_json::Value {
    rose.call("gettransaction", json!([txid]))
        .await
        .unwrap_or_else(|e| panic!("gettransaction {txid}: {e:?}"))["confirmations"]
        .clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn btc_rebroadcast_leaves_received_payments_to_their_sender() {
    let dir = tempfile::tempdir().expect("tempdir");
    let Some(bitcoind) = provisioned(dir.path()) else {
        return;
    };
    let mut node = BitcoinD::start_with(
        &bitcoind,
        &dir.path().join("btcdata"),
        &[MEMPOOL_PERMISSION],
    )
    .await;
    node.mine(101).await;
    // Taken while the node's wallet is loaded; mining to it works after the restart too.
    let miner = node.new_address().await;

    let mut rose = RoseBtc::prepare_full(
        dir.path().join("rosedata"),
        BtcBackend::Kyoto,
        &node,
        &["btc"],
        "",
        "[mempool]\nsources = [\"p2p\"]\n",
    );
    rose.init_ok("btc", &["--birthday", "0"]);
    rose.start().await;
    rose.wait_height(101).await;
    let addr = rose
        .call("getnewaddress", json!([]))
        .await
        .expect("getnewaddress")
        .as_str()
        .expect("an address")
        .to_string();
    node.call("sendtoaddress", json!([addr, 1.0]))
        .await
        .expect("fund the wallet");
    node.mine(1).await;
    rose.wait_height(102).await;
    rose.wait_wallet_balance("btc", 1.0).await;
    rose.wait_wallet(
        "btc",
        "getwalletinfo",
        json!([]),
        "mempool feed connected",
        |v| v["mempool_feed"]["state"] == json!("connected"),
    )
    .await;

    // 1. An own send and a received-only payment, both unconfirmed.
    let own = rose
        .call(
            "sendtoaddress",
            json!([miner, 0.2, null, null, false, null, null, null, null, 5]),
        )
        .await
        .expect("an own send")
        .as_str()
        .expect("a txid")
        .to_string();
    node.wait_mempool_contains(&own).await;
    let addr2 = rose
        .call("getnewaddress", json!([]))
        .await
        .expect("getnewaddress")
        .as_str()
        .expect("an address")
        .to_string();
    let received = node
        .call("sendtoaddress", json!([addr2, 0.3]))
        .await
        .expect("pay the wallet")
        .as_str()
        .expect("a txid")
        .to_string();
    rose.wait_wallet(
        "btc",
        "gettransaction",
        json!([received]),
        "the received payment at 0-conf over the feed",
        |v| v["confirmations"] == json!(0),
    )
    .await;
    assert_eq!(confirmations(&rose, &own).await, json!(0));

    // 2. Both gone from the network: the node forgets its mempool, and its wallet - the
    //    received payment's sender - is not loaded to resubmit it.
    rose.stop();
    node.restart(&["-persistmempool=0", MEMPOOL_PERMISSION])
        .await;
    assert!(
        node.mempool().await.is_empty(),
        "the restarted node holds nothing"
    );
    feed_off(&rose);
    rose.start().await;
    rose.wait_height(102).await;

    // 3. The pass at the first tip after the connect re-announces the own send only.
    node.wait_mempool_contains(&own).await;
    tokio::time::sleep(QUIET).await;
    assert!(
        !node.mempool().await.contains(&received),
        "the wallet re-announced a payment it only received"
    );
    // And the next tip's pass, with the own send mined, has nothing to re-announce.
    node.mine_to(&miner, 1).await;
    rose.wait_height(103).await;
    assert_eq!(confirmations(&rose, &own).await, json!(1));
    tokio::time::sleep(QUIET).await;
    assert!(
        !node.mempool().await.contains(&received),
        "the wallet re-announced a payment it only received, at a later tip"
    );
    // The wallet still holds it: not relaying a payment is not forgetting it.
    assert_eq!(confirmations(&rose, &received).await, json!(0));

    // 4. Opted in, the same wallet re-announces the received payment at its first tip.
    rose.stop();
    rose.set_wallet_option("btc", "rebroadcast_received = true");
    rose.start().await;
    rose.wait_height(103).await;
    node.wait_mempool_contains(&received).await;
    node.mine_to(&miner, 1).await;
    rose.wait_height(104).await;
    assert_eq!(confirmations(&rose, &received).await, json!(1));
}
