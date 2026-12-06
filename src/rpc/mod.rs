//! JSON-RPC method dispatch.

#[cfg(feature = "zcash")]
pub mod blockchain;
#[cfg(feature = "bitcoin")]
pub mod btc_methods;
pub mod control;
pub mod network;
pub mod params;
#[cfg(feature = "zcash")]
pub mod rawtx;
#[cfg(feature = "zcash")]
pub mod signmessage;
pub mod util;
#[cfg(feature = "zcash")]
pub mod wallet_methods;

use serde_json::Value;

use crate::coin::Coin;
use crate::error::RpcError;
use crate::server::jsonrpc::RpcRequest;
use crate::state::AppState;

/// The methods whose answer carries the account xpub, served only to a credential whose
/// `[rpc] whitelist` entry names them (never through the whitelist's default, never to an
/// unscoped credential, never through `Node::call`); every other caller gets `-32601`, like
/// the safelist. Every other method carries at most a derived key with its origin, as in
/// Bitcoin Core. A new method that returns an extended public key, a descriptor over one, or
/// a viewing key from which the account's addresses follow belongs on this list.
pub const XPUB_METHODS: &[&str] = &["listdescriptors"];

/// Every RPC method name rose implements, used to validate the `[rpc] allowed_methods`
/// safelist at startup. Keep this in lockstep with the `dispatch` table; the
/// `all_methods_matches_dispatch_tables` test enforces it.
pub const ALL_METHODS: &[&str] = &[
    // Control
    "stop",
    "uptime",
    "help",
    "getrpcinfo",
    // Network
    "getnetworkinfo",
    "getconnectioncount",
    "getpeerinfo",
    "ping",
    // Blockchain
    "getblockchaininfo",
    "getblockcount",
    "getbestblockhash",
    "getblockhash",
    "getblockheader",
    "waitfornewblock",
    "waitforblock",
    "waitforblockheight",
    "waitforsync",
    // Utility
    "validateaddress",
    "signmessage",
    "verifymessage",
    "settxfee",
    "estimatesmartfee",
    "estimatefee",
    "getmempoolinfo",
    // Raw transactions
    "getrawtransaction",
    "sendrawtransaction",
    "abandontransaction",
    "bumpfee",
    // Wallet - reads
    "getbalance",
    "getbalances",
    "getunconfirmedbalance",
    "getwalletinfo",
    "getaddressinfo",
    "listtransactions",
    "z_listtransactions",
    "listsinceblock",
    "gettransaction",
    "listunspent",
    "getreceivedbyaddress",
    "listreceivedbyaddress",
    "listdescriptors",
    "listwallets",
    "listwalletdir",
    // Wallet - management (fleet onboarding)
    "createwallet",
    "loadwallet",
    "unloadwallet",
    // Wallet - writes / async
    "getnewaddress",
    "sendtoaddress",
    "sendmany",
    "walletpassphrase",
    "walletlock",
    // Wallet - async operations (zcashd-style)
    "z_sendmany",
    "z_shieldcoinbase",
    "z_mergetoaddress",
    "z_getoperationstatus",
    "z_getoperationresult",
    "z_listoperationids",
    "z_validateaddress",
    "z_waitforoperation",
    // Wallet - address derivation (zcashd-style)
    "z_getaddressforaccount",
    "z_listunifiedreceivers",
];

/// Whether `name` is an RPC method rose implements (see [`ALL_METHODS`]).
pub fn is_known_method(name: &str) -> bool {
    ALL_METHODS.contains(&name)
}

/// The methods whose every call the HTTP server records on `rose::audit` with the credential
/// that made it: the ones that move funds or broadcast (the spends), the one that puts the
/// seed in memory, and the one that releases a send's inputs for a double-spend. Spend
/// authority is the question an audit trail has to answer, so these name the RPC user, the
/// peer and the outcome; every other call stays at the per-request DEBUG line.
pub const AUDITED_METHODS: &[&str] = &[
    "sendtoaddress",
    "sendmany",
    "sendrawtransaction",
    "bumpfee",
    "abandontransaction",
    "walletpassphrase",
    "z_sendmany",
    "z_shieldcoinbase",
    "z_mergetoaddress",
];

/// The maximum number of *positional* parameters each method accepts. Bitcoin Core rejects a
/// call carrying more positional arguments than the method declares (it raises the help text,
/// `RPC_MISC_ERROR`/-1); rose mirrors that via [`check_arity`] in dispatch, closing the gap where
/// handlers silently ignored trailing junk. Counts follow Bitcoin Core's / zcashd's argument
/// lists, plus rose's own trailing extension args where they exist (e.g. `sendtoaddress`'s
/// `memo` at index 11 and `fee_split` at 12 → arity 13). Object params are unaffected: an object request body yields
/// zero positional params, so an object-shaped call never trips the bound.
///
/// Kept in lockstep with [`ALL_METHODS`] by the `arity_table_matches_all_methods` test.
const MAX_POSITIONAL_ARGS: &[(&str, usize)] = &[
    // Control
    ("stop", 0),
    ("uptime", 0),
    ("help", 1),
    ("getrpcinfo", 0),
    // Network
    ("getnetworkinfo", 0),
    ("getconnectioncount", 0),
    ("getpeerinfo", 0),
    ("ping", 0),
    // Blockchain
    ("getblockchaininfo", 0),
    ("getblockcount", 0),
    ("getbestblockhash", 0),
    ("getblockhash", 1),
    ("getblockheader", 2),
    ("waitfornewblock", 1),
    ("waitforblock", 2),
    ("waitforblockheight", 2),
    ("waitforsync", 1),
    // Utility
    ("validateaddress", 1),
    ("settxfee", 1),
    ("estimatesmartfee", 2),
    ("estimatefee", 1),
    ("getmempoolinfo", 0),
    // Raw transactions
    ("getrawtransaction", 3),
    ("sendrawtransaction", 2),
    ("abandontransaction", 1),
    ("bumpfee", 2),
    // Wallet - reads
    ("getbalance", 4),
    ("getbalances", 0),
    ("getunconfirmedbalance", 0),
    ("getwalletinfo", 0),
    ("getaddressinfo", 1),
    ("listtransactions", 4),
    ("z_listtransactions", 5),
    ("listsinceblock", 4),
    ("gettransaction", 3),
    ("listunspent", 5),
    ("getreceivedbyaddress", 3),
    ("listreceivedbyaddress", 5),
    ("listdescriptors", 1),
    ("listwallets", 0),
    ("listwalletdir", 0),
    // Wallet - management (fleet onboarding). `createwallet` keeps Bitcoin Core's eight
    // positional parameters so a Core-shaped client's call is accepted (and its
    // spending-wallet flags explicitly refused); rose's own arguments ride in the options
    // object at param 8.
    ("createwallet", 9),
    ("loadwallet", 2),
    ("unloadwallet", 2),
    // Wallet - writes / async
    ("getnewaddress", 2),
    ("sendtoaddress", 13),
    ("sendmany", 11),
    ("walletpassphrase", 2),
    ("walletlock", 0),
    ("signmessage", 2),
    ("verifymessage", 3),
    // Wallet - async operations (zcashd-style)
    ("z_sendmany", 5),
    ("z_shieldcoinbase", 6),
    ("z_mergetoaddress", 7),
    ("z_getoperationstatus", 1),
    ("z_getoperationresult", 1),
    ("z_listoperationids", 1),
    ("z_validateaddress", 1),
    ("z_waitforoperation", 2),
    // Wallet - address derivation (zcashd-style)
    ("z_getaddressforaccount", 3),
    ("z_listunifiedreceivers", 1),
];

/// Which coins a method serves.
///
/// A method a wallet cannot serve is indistinguishable from one that does not exist, so the
/// gate answers `-32601` - the precedent the removed label methods set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MethodCoins {
    /// Served by every wallet: the shared shell, the chain reads, and the Bitcoin-dialect
    /// wallet surface.
    All,
    /// Served only by the listed coins.
    Only(&'static [Coin]),
}

/// The coins that serve each dispatched method.
///
/// Four tiers. `All` marks the wallet-independent shell (control methods and the registry
/// list), which no engine is involved in serving. The ten `z_*` methods are Zcash-only by
/// nature (shielded sends, the shielding/merge sweeps, the async-operation trio, address
/// validation, zcashd's account address derivation). `BITCOIN_ONLY` holds the Core methods only the BDK engine
/// serves (`listdescriptors`, a descriptor-wallet method; `abandontransaction`, whose
/// release-the-inputs semantics the Zcash engine has no counterpart for - a shielded send
/// expires on its own; `bumpfee`, BIP 125 replacement, which shielded transactions have no
/// equivalent of). Everything else is the shared Bitcoin-Core
/// dialect *in shape*, but each method is listed for a coin only once that coin's engine
/// actually serves it - a method the engine cannot serve yet must read as method-not-found,
/// not reach a Zcash-typed handler. The BDK engine's surface grows by moving entries from
/// `ZCASH_ONLY` to `ZCASH_AND_BITCOIN` alongside the handler branch that serves them.
///
/// Kept in lockstep with [`ALL_METHODS`] by the `method_coins_table_matches_all_methods` test.
const ZCASH_ONLY: &[Coin] = &[
    #[cfg(feature = "zcash")]
    Coin::Zcash,
];
/// The methods both engines serve. Each element rides its engine's gate, so in a build
/// carrying one engine this set is identical to that engine's own tier and the table above
/// needs no cfg of its own.
const ZCASH_AND_BITCOIN: &[Coin] = &[
    #[cfg(feature = "zcash")]
    Coin::Zcash,
    #[cfg(feature = "bitcoin")]
    Coin::Bitcoin,
];
/// Methods only the BDK engine serves (a descriptor wallet has descriptors; a Zcash account
/// has viewing keys, exported offline by `export-ufvk`). Empty in a build without the
/// feature, so the gate answers `-32601` everywhere, exactly as for an unknown method - which
/// is equally how a build without `zcash` answers for everything in [`ZCASH_ONLY`].
const BITCOIN_ONLY: &[Coin] = &[
    #[cfg(feature = "bitcoin")]
    Coin::Bitcoin,
];
const METHOD_COINS: &[(&str, MethodCoins)] = &[
    // Control
    ("stop", MethodCoins::All),
    ("uptime", MethodCoins::All),
    ("help", MethodCoins::All),
    ("getrpcinfo", MethodCoins::All),
    // Network
    ("getnetworkinfo", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("getconnectioncount", MethodCoins::Only(ZCASH_ONLY)),
    ("getpeerinfo", MethodCoins::Only(ZCASH_ONLY)),
    ("ping", MethodCoins::All),
    // Blockchain
    ("getblockchaininfo", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("getblockcount", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("getbestblockhash", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("getblockhash", MethodCoins::Only(ZCASH_ONLY)),
    ("getblockheader", MethodCoins::Only(ZCASH_ONLY)),
    ("waitfornewblock", MethodCoins::Only(ZCASH_ONLY)),
    ("waitforblock", MethodCoins::Only(ZCASH_ONLY)),
    ("waitforblockheight", MethodCoins::Only(ZCASH_ONLY)),
    ("waitforsync", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    // Utility
    ("validateaddress", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("estimatesmartfee", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("estimatefee", MethodCoins::Only(ZCASH_ONLY)),
    ("getmempoolinfo", MethodCoins::Only(ZCASH_ONLY)),
    ("signmessage", MethodCoins::Only(ZCASH_ONLY)),
    ("verifymessage", MethodCoins::Only(ZCASH_ONLY)),
    ("settxfee", MethodCoins::Only(ZCASH_ONLY)),
    // Raw transactions
    ("sendrawtransaction", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("abandontransaction", MethodCoins::Only(BITCOIN_ONLY)),
    ("bumpfee", MethodCoins::Only(BITCOIN_ONLY)),
    ("getrawtransaction", MethodCoins::Only(ZCASH_ONLY)),
    // Wallet - reads
    ("getbalance", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("getbalances", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    (
        "getunconfirmedbalance",
        MethodCoins::Only(ZCASH_AND_BITCOIN),
    ),
    ("getwalletinfo", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("listwallets", MethodCoins::All),
    ("listwalletdir", MethodCoins::All),
    ("listtransactions", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("listsinceblock", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("gettransaction", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("listunspent", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("getreceivedbyaddress", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    (
        "listreceivedbyaddress",
        MethodCoins::Only(ZCASH_AND_BITCOIN),
    ),
    ("listdescriptors", MethodCoins::Only(BITCOIN_ONLY)),
    ("getaddressinfo", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("z_listtransactions", MethodCoins::Only(ZCASH_ONLY)),
    // Wallet - management (fleet onboarding). Bitcoin-dialect method names, so `All`: what is
    // engine-specific is the format of `createwallet`'s `ufvk` option, not the method itself.
    ("createwallet", MethodCoins::All),
    ("loadwallet", MethodCoins::All),
    ("unloadwallet", MethodCoins::All),
    // Wallet - writes
    ("getnewaddress", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("sendtoaddress", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("sendmany", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("walletpassphrase", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    ("walletlock", MethodCoins::Only(ZCASH_AND_BITCOIN)),
    // Wallet - async operations
    ("z_sendmany", MethodCoins::Only(ZCASH_ONLY)),
    ("z_shieldcoinbase", MethodCoins::Only(ZCASH_ONLY)),
    ("z_mergetoaddress", MethodCoins::Only(ZCASH_ONLY)),
    ("z_getoperationstatus", MethodCoins::Only(ZCASH_ONLY)),
    ("z_getoperationresult", MethodCoins::Only(ZCASH_ONLY)),
    ("z_listoperationids", MethodCoins::Only(ZCASH_ONLY)),
    ("z_validateaddress", MethodCoins::Only(ZCASH_ONLY)),
    ("z_waitforoperation", MethodCoins::Only(ZCASH_ONLY)),
    // Wallet - address derivation (zcashd-style)
    ("z_getaddressforaccount", MethodCoins::Only(ZCASH_ONLY)),
    ("z_listunifiedreceivers", MethodCoins::Only(ZCASH_ONLY)),
];

/// The methods `METHOD_COINS` lists as served for Bitcoin wallets - the gate's half of the
/// lockstep contract with `btc_methods::BITCOIN_METHODS` (see the test there).
#[cfg(all(test, feature = "bitcoin"))]
pub(crate) fn methods_served_for_bitcoin() -> std::collections::BTreeSet<&'static str> {
    METHOD_COINS
        .iter()
        .filter(
            |(_, coins)| matches!(coins, MethodCoins::Only(set) if set.contains(&Coin::Bitcoin)),
        )
        .map(|(m, _)| *m)
        .collect()
}

/// The coins serving `method`, or `None` when the method is unknown.
fn method_coins(method: &str) -> Option<MethodCoins> {
    METHOD_COINS
        .iter()
        .find(|(m, _)| *m == method)
        .map(|(_, c)| *c)
}

/// The positional-argument cap for `method`, or `None` when the method is unknown (the
/// method-not-found path handles those).
fn max_positional_args(method: &str) -> Option<usize> {
    MAX_POSITIONAL_ARGS
        .iter()
        .find(|(m, _)| *m == method)
        .map(|(_, n)| *n)
}

/// Enforce Bitcoin Core's arity rule: a positional call may not carry more arguments than the
/// method declares. Excess positional params are rejected with `RPC_MISC_ERROR` (-1), matching
/// Core (which raises the method help text). Unknown methods are left to the dispatch table's
/// method-not-found handling.
fn check_arity(req: &RpcRequest) -> Result<(), RpcError> {
    if let Some(max) = max_positional_args(&req.method) {
        if req.params.len() > max {
            return Err(RpcError::misc(format!(
                "{} takes at most {} argument(s) ({} provided)",
                req.method,
                max,
                req.params.len()
            )));
        }
    }
    Ok(())
}

/// Route a parsed request to rose's method table. `wallet` is the wallet name from a
/// `/wallet/<name>` path (or `None` for the default wallet). No credential is in hand, so
/// the [`XPUB_METHODS`] answer `-32601`: this is `Node::call`'s route.
pub(crate) async fn dispatch(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    dispatch_scoped(state, wallet, req, false).await
}

/// [`dispatch`] for an authenticated caller: `xpub_granted` is whether the caller's
/// `[rpc] whitelist` entry names the method (`RpcWhitelist::grants`), the only thing that
/// opens an [`XPUB_METHODS`] method.
pub(crate) async fn dispatch_scoped(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
    xpub_granted: bool,
) -> Result<Value, RpcError> {
    // RPC method safelist: when `[rpc] allowed_methods` is non-empty, ONLY those methods are
    // served. A blocked method is rejected exactly like one that does not exist (-32601 →
    // HTTP 404), so a locked-down server discloses nothing about the surface it has disabled.
    // An empty safelist (the default) imposes no restriction.
    let safelist = &state.config.rpc.allowed_methods;
    if !safelist.is_empty() && !safelist.iter().any(|m| m == &req.method) {
        return Err(RpcError::method_not_found(&req.method));
    }
    // The xpub gate: a method that hands out the account xpub reads as method-not-found too,
    // before the arity check, for the same reason, unless a whitelist entry names it for the
    // caller.
    if !xpub_granted && XPUB_METHODS.contains(&req.method.as_str()) {
        return Err(RpcError::method_not_found(&req.method));
    }
    // Reject over-arity positional calls before dispatch (Bitcoin Core's help error, -1). Runs
    // after the safelist so a disabled method still reads as method-not-found, not a bad-arity
    // hint about a surface the operator hid.
    check_arity(req)?;
    // Coin gate: a method its wallet's engine cannot serve reads as method-not-found, exactly
    // like a safelisted-out one. Deliberately non-erroring on an unresolvable wallet: dispatch
    // only knows the wallet *name* (handlers resolve the handle themselves), so failing here
    // would reorder every coin-restricted handler's own errors - an unknown wallet must keep
    // answering -18, and a bad parameter must keep answering its own code.
    if let Some(MethodCoins::Only(coins)) = method_coins(&req.method) {
        if let Ok(wallet) = state.registry.get_coin(wallet) {
            if !coins.contains(&wallet.coin()) {
                return Err(RpcError::method_not_found(&req.method));
            }
        }
    }
    dispatch_rose(state, wallet, req).await
}

/// Run a synchronous handler without holding a runtime worker hostage.
///
/// Most read RPCs are plain functions that open a SQLite connection and query it, called inline
/// from this async dispatcher. On a small wallet that is invisible. On a large one a single
/// `getwalletinfo` or `listtransactions` is hundreds of milliseconds to seconds of blocking
/// work, and `[rpc] work_queue` admits a hundred requests at once against a worker pool sized
/// to the core count - so a monitoring poll with any concurrency can occupy every worker and
/// starve everything else on the runtime, including the health server, whose handlers do no
/// I/O at all and are only waiting to be polled. That shows up as `/status` and `/readyz`
/// timing out for minutes while `/healthz`, which needs no work, keeps answering.
///
/// `block_in_place` hands this worker's remaining tasks to a replacement thread for the
/// duration, so the rest of the runtime keeps running; the `work_queue` permit still bounds how
/// many of these can be in flight.
///
/// It panics on a current-thread runtime, which is not this binary (`#[tokio::main]` builds the
/// multi-thread scheduler) but may be an embedder's, and is every `#[tokio::test]` by default.
/// So the flavor is checked and the work runs inline when there is no worker to release -
/// nothing is lost there, since a current-thread runtime has no other worker to starve.
#[cfg(feature = "zcash")]
fn blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// rose's method table.
async fn dispatch_rose(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    // A Bitcoin wallet's methods are served by the engine's own sub-table; `None` means a
    // wallet-independent method (the shared arms below serve it), since the coin gate above
    // has already 404'd everything the engine does not serve.
    #[cfg(feature = "bitcoin")]
    if let Ok(crate::wallet::CoinWallet::Bitcoin(handle)) = state.registry.get_coin(wallet) {
        if let Some(result) = btc_methods::dispatch(&handle, req).await {
            return result;
        }
    }
    match req.method.as_str() {
        // Control
        "stop" => control::stop(state),
        "uptime" => control::uptime(state),
        "help" => control::help(),
        "getrpcinfo" => control::getrpcinfo(state),

        // Network
        "getnetworkinfo" => network::getnetworkinfo(state),
        "getconnectioncount" => network::getconnectioncount(state),
        "getpeerinfo" => network::getpeerinfo(state),
        "ping" => network::ping(),

        // Blockchain
        #[cfg(feature = "zcash")]
        "getblockchaininfo" => blocking(|| blockchain::getblockchaininfo(state, wallet)),
        #[cfg(feature = "zcash")]
        "getblockcount" => blockchain::getblockcount(state, wallet),
        #[cfg(feature = "zcash")]
        "getbestblockhash" => blockchain::getbestblockhash(state, wallet),
        #[cfg(feature = "zcash")]
        "getblockhash" => blocking(|| blockchain::getblockhash(state, wallet, req)),
        #[cfg(feature = "zcash")]
        "getblockheader" => blocking(|| blockchain::getblockheader(state, wallet, req)),
        #[cfg(feature = "zcash")]
        "waitfornewblock" => blockchain::waitfornewblock(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "waitforblock" => blockchain::waitforblock(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "waitforblockheight" => blockchain::waitforblockheight(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "waitforsync" => blockchain::waitforsync(state, wallet, req).await,

        // Utility
        #[cfg(feature = "zcash")]
        "validateaddress" => blocking(|| util::validateaddress(state, wallet, req)),
        #[cfg(feature = "zcash")]
        "signmessage" => signmessage::signmessage(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "verifymessage" => signmessage::verifymessage(state, wallet, req),
        "settxfee" => util::settxfee(req),
        "estimatesmartfee" => util::estimatesmartfee(req),
        "estimatefee" => util::estimatefee(req),
        "getmempoolinfo" => util::getmempoolinfo(),

        // Raw transactions (served via the wallet's chain upstream connection)
        #[cfg(feature = "zcash")]
        "getrawtransaction" => rawtx::getrawtransaction(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "sendrawtransaction" => rawtx::sendrawtransaction(state, wallet, req).await,

        // Wallet - reads
        #[cfg(feature = "zcash")]
        "getbalance" => blocking(|| wallet_methods::getbalance(state, wallet, req)),
        #[cfg(feature = "zcash")]
        "getbalances" => blocking(|| wallet_methods::getbalances(state, wallet)),
        #[cfg(feature = "zcash")]
        "getunconfirmedbalance" => {
            blocking(|| wallet_methods::getunconfirmedbalance(state, wallet))
        }
        #[cfg(feature = "zcash")]
        "getwalletinfo" => blocking(|| wallet_methods::getwalletinfo(state, wallet)),
        #[cfg(feature = "zcash")]
        "getaddressinfo" => blocking(|| wallet_methods::getaddressinfo(state, wallet, req)),
        #[cfg(feature = "zcash")]
        "listtransactions" => blocking(|| wallet_methods::listtransactions(state, wallet, req)),
        #[cfg(feature = "zcash")]
        "z_listtransactions" => blocking(|| wallet_methods::z_listtransactions(state, wallet, req)),
        #[cfg(feature = "zcash")]
        "listsinceblock" => blocking(|| wallet_methods::listsinceblock(state, wallet, req)),
        #[cfg(feature = "zcash")]
        "gettransaction" => wallet_methods::gettransaction(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "listunspent" => blocking(|| wallet_methods::listunspent(state, wallet, req)),
        #[cfg(feature = "zcash")]
        "getreceivedbyaddress" => {
            blocking(|| wallet_methods::getreceivedbyaddress(state, wallet, req))
        }
        #[cfg(feature = "zcash")]
        "listreceivedbyaddress" => {
            blocking(|| wallet_methods::listreceivedbyaddress(state, wallet, req))
        }
        "listwallets" => control::listwallets(state),
        "listwalletdir" => control::listwalletdir(state),

        // Wallet - management (fleet onboarding)
        "createwallet" => control::createwallet(state, &req.params).await,
        "loadwallet" => control::loadwallet(state, &req.params).await,
        "unloadwallet" => control::unloadwallet(state, &req.params, wallet),

        // Wallet - writes / async
        #[cfg(feature = "zcash")]
        "getnewaddress" => wallet_methods::getnewaddress(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "sendtoaddress" => wallet_methods::sendtoaddress(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "sendmany" => wallet_methods::sendmany(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "walletpassphrase" => wallet_methods::walletpassphrase(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "walletlock" => wallet_methods::walletlock(state, wallet).await,

        // Wallet - async operations (zcashd-style; the send itself runs on a background task)
        #[cfg(feature = "zcash")]
        "z_sendmany" => blocking(|| wallet_methods::z_sendmany(state, wallet, req)),
        #[cfg(feature = "zcash")]
        "z_shieldcoinbase" => wallet_methods::z_shieldcoinbase(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "z_mergetoaddress" => wallet_methods::z_mergetoaddress(state, wallet, req).await,
        #[cfg(feature = "zcash")]
        "z_getoperationstatus" => wallet_methods::z_getoperationstatus(state, wallet, req),
        #[cfg(feature = "zcash")]
        "z_getoperationresult" => wallet_methods::z_getoperationresult(state, wallet, req),
        #[cfg(feature = "zcash")]
        "z_listoperationids" => wallet_methods::z_listoperationids(state, wallet, req),
        #[cfg(feature = "zcash")]
        "z_validateaddress" => blocking(|| wallet_methods::z_validateaddress(state, wallet, req)),
        #[cfg(feature = "zcash")]
        "z_waitforoperation" => wallet_methods::z_waitforoperation(state, wallet, req).await,

        // Wallet - address derivation (zcashd-style; exact-or-next diversified UA)
        #[cfg(feature = "zcash")]
        "z_getaddressforaccount" => {
            wallet_methods::z_getaddressforaccount(state, wallet, req).await
        }
        #[cfg(feature = "zcash")]
        "z_listunifiedreceivers" => {
            blocking(|| wallet_methods::z_listunifiedreceivers(state, wallet, req))
        }

        // Bitcoin-only, served by `btc_methods` above; for every other *loaded* wallet the
        // coin gate has already answered -32601, so these arms are reached only for a wallet
        // the registry cannot resolve - which must keep answering -18 like every other
        // method (the gate deliberately does not error on it; see `dispatch`). They exist
        // so the dispatch table and `ALL_METHODS` stay in lockstep (the test scans them).
        "listdescriptors" => bitcoin_only_fallthrough(state, wallet, req),
        "abandontransaction" => bitcoin_only_fallthrough(state, wallet, req),
        "bumpfee" => bitcoin_only_fallthrough(state, wallet, req),

        // Served by the Zcash engine, which this build does not carry. These are the
        // shared-dialect methods a Bitcoin wallet *can* serve, so the wallet is resolved first
        // and an unknown name still answers -18 - the ordering every handler gives it, and the
        // one the coin gate above preserves by not erroring on an unresolvable wallet. A
        // loaded Bitcoin wallet never reaches here; `btc_methods` answered above.
        #[cfg(not(feature = "zcash"))]
        "getblockchaininfo"
        | "getreceivedbyaddress"
        | "listsinceblock"
        | "getblockcount"
        | "getbestblockhash"
        | "validateaddress"
        | "sendrawtransaction"
        | "getbalance"
        | "getbalances"
        | "getunconfirmedbalance"
        | "getwalletinfo"
        | "listtransactions"
        | "gettransaction"
        | "listunspent"
        | "listreceivedbyaddress"
        | "getaddressinfo"
        | "getnewaddress"
        | "sendtoaddress"
        | "sendmany"
        | "walletpassphrase"
        | "walletlock" => {
            state.registry.get_coin(wallet)?;
            Err(RpcError::method_not_found(&req.method))
        }

        other => Err(RpcError::method_not_found(other)),
    }
}

/// The shared-table arm for a method only the Bitcoin engine serves: resolve the wallet so an
/// unknown one answers -18, then method-not-found for whatever is left (a build without the
/// engine, where the coin gate has no Bitcoin wallet to admit).
fn bitcoin_only_fallthrough(
    state: &AppState,
    wallet: Option<&str>,
    req: &RpcRequest,
) -> Result<Value, RpcError> {
    state.registry.get_coin(wallet)?;
    Err(RpcError::method_not_found(&req.method))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    /// Extract the method names from a dispatch `match` by scanning the non-test source for
    /// `"name" =>` arms - the only place either dispatch module uses that shape. Splitting at
    /// `#[cfg(test)]` keeps this test's own string literals out of the result.
    fn dispatch_arms(src: &str) -> BTreeSet<String> {
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        let mut out = BTreeSet::new();
        for line in code.lines() {
            if let Some(rest) = line.trim_start().strip_prefix('"') {
                if let Some(end) = rest.find('"') {
                    if rest[end + 1..].trim_start().starts_with("=>") {
                        out.insert(rest[..end].to_string());
                    }
                }
            }
        }
        out
    }

    /// `ALL_METHODS` must be exactly the set of methods in the dispatch table - no stale
    /// entries (a safelist would reject a real method) and nothing missing (a real method
    /// couldn't be safelisted). This pins the list to the source of truth without probing
    /// dispatch (which has side effects, e.g. `stop`).
    #[test]
    fn all_methods_matches_dispatch_tables() {
        let from_tables = dispatch_arms(include_str!("mod.rs"));
        let declared: BTreeSet<String> = super::ALL_METHODS.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            from_tables, declared,
            "ALL_METHODS is out of sync with the dispatch table"
        );
        // No duplicates in the declared slice (the set would silently absorb them otherwise).
        assert_eq!(
            super::ALL_METHODS.len(),
            declared.len(),
            "ALL_METHODS contains duplicate method names"
        );
    }

    /// [`super::blocking`] must run the work on both runtime flavors: releasing the worker on
    /// a multi-thread runtime, and running inline on a current-thread one rather than panicking
    /// (`block_in_place` does panic there, and an embedder is free to use one - as is every
    /// `#[tokio::test]` that does not ask for a multi-thread runtime, including most of this
    /// crate's).
    #[cfg(feature = "zcash")]
    #[test]
    fn blocking_runs_the_work_on_either_runtime_flavor() {
        let current = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert_eq!(current.block_on(async { super::blocking(|| 7) }), 7);

        let multi = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .build()
            .unwrap();
        assert_eq!(multi.block_on(async { super::blocking(|| 7) }), 7);

        // And outside a runtime altogether, which is where a synchronous caller of the library
        // would land.
        assert_eq!(super::blocking(|| 7), 7);
    }

    /// The arity table must name exactly the methods in `ALL_METHODS` - no gaps (an unlisted
    /// method would silently keep accepting extra positional junk) and no strays (a typo'd key
    /// never fires). This keeps [`super::check_arity`] total over the dispatch surface.
    #[test]
    fn method_coins_table_matches_all_methods() {
        let declared: BTreeSet<String> = super::ALL_METHODS.iter().map(|s| s.to_string()).collect();
        let coins: BTreeSet<String> = super::METHOD_COINS
            .iter()
            .map(|(m, _)| m.to_string())
            .collect();
        assert_eq!(
            coins, declared,
            "METHOD_COINS is out of sync with ALL_METHODS"
        );
        assert_eq!(
            super::METHOD_COINS.len(),
            coins.len(),
            "METHOD_COINS contains duplicate method names"
        );
    }

    /// The data itself. The `z_*` surface must stay gated to Zcash (a new `z_*` method that
    /// forgets its restriction fails here), `All` is reserved for the wallet-independent
    /// shell, and every wallet-touching method's coin set must be one of the three tier
    /// consts rather than a literal - which is what makes the tiers, and therefore the engine
    /// gates that empty them, the single place a method's coins are decided.
    #[test]
    fn method_coin_tiers_hold() {
        #[cfg(feature = "zcash")]
        use crate::coin::Coin;
        // The registry operations (`listwalletdir`, `createwallet`, `loadwallet`,
        // `unloadwallet`) act on the set of wallets, not on one, so they sit in the shell too.
        const WALLET_INDEPENDENT: &[&str] = &[
            "stop",
            "uptime",
            "help",
            "getrpcinfo",
            "ping",
            "listwallets",
            "listwalletdir",
            "createwallet",
            "loadwallet",
            "unloadwallet",
        ];
        /// Core methods with no Zcash meaning at all: the only entries allowed to leave
        /// Zcash out of their coin set.
        const BITCOIN_ONLY_METHODS: &[&str] = &["listdescriptors", "abandontransaction", "bumpfee"];
        for (method, coins) in super::METHOD_COINS {
            if method.starts_with("z_") {
                assert_eq!(
                    *coins,
                    super::MethodCoins::Only(super::ZCASH_ONLY),
                    "{method} is a Zcash extension and must be gated to Zcash"
                );
            }
            match coins {
                super::MethodCoins::All => assert!(
                    WALLET_INDEPENDENT.contains(method),
                    "{method} resolves a wallet, so it must name the coins that serve it"
                ),
                super::MethodCoins::Only(coins) => {
                    assert!(
                        WALLET_INDEPENDENT.iter().all(|m| m != method),
                        "{method} is wallet-independent and should be MethodCoins::All"
                    );
                    if BITCOIN_ONLY_METHODS.contains(method) {
                        assert_eq!(
                            *coins,
                            super::BITCOIN_ONLY,
                            "{method} is a descriptor-wallet method and must be gated to Bitcoin"
                        );
                    } else {
                        // One of the tier consts, never a literal: each tier's elements ride
                        // their engine's feature gate, so a method that spelled its own set
                        // would keep naming an engine this build does not carry.
                        assert!(
                            [super::ZCASH_ONLY, super::ZCASH_AND_BITCOIN]
                                .iter()
                                .any(|tier| std::ptr::eq(*coins, *tier)),
                            "{method}: a wallet-touching method names a tier const, not its own \
                             coin set"
                        );
                        #[cfg(feature = "zcash")]
                        assert!(
                            coins.contains(&Coin::Zcash),
                            "{method}: every other wallet-touching method is served for Zcash"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn arity_table_matches_all_methods() {
        let declared: BTreeSet<String> = super::ALL_METHODS.iter().map(|s| s.to_string()).collect();
        let arity: BTreeSet<String> = super::MAX_POSITIONAL_ARGS
            .iter()
            .map(|(m, _)| m.to_string())
            .collect();
        assert_eq!(
            arity, declared,
            "MAX_POSITIONAL_ARGS is out of sync with ALL_METHODS"
        );
        assert_eq!(
            super::MAX_POSITIONAL_ARGS.len(),
            arity.len(),
            "MAX_POSITIONAL_ARGS contains duplicate method names"
        );
    }

    /// Every audited method is one rose implements, so a rename cannot quietly drop a spend
    /// from the audit trail.
    #[test]
    fn audited_methods_are_known() {
        for m in super::AUDITED_METHODS {
            assert!(super::is_known_method(m), "{m} is not in ALL_METHODS");
        }
    }
}
