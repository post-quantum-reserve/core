//! Electrum header/Merkle chain sync (`aegis-chain`), durable `ChainSource`
//! caching, and `State::observe_spends` reconciliation (`aegis/phone-verifier.md` §5.5).

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

use aegis_chain::electrum::Electrum;
use aegis_chain::tcp;
use aegis_chain::wallet::{ChainSource, Config, Snapshot};
use aegis_chain::{hash_to_display_hex, Checkpoint};
use aegis_check::bip32::Enrollment;
use aegis_check::rules::{Chain, ChainState, OutPoint, PerChain, Txid};
use aegis_check::state::{self, Setting, MAX_WINDOW};
use aegis_check::time::Clocks;
use serde_json::json;

use crate::codec::{
    create_new_file, network_name, read_utf8_file_limited, sync_parent_dir, temp_name,
};
use crate::context::{
    parse_context_json_with_optional_chain, verify_payees_not_owner, LoadedContext,
};
use crate::error::CliError;
use crate::report::EXIT_MATCH;
use crate::state_store::JsonStateStore;
use crate::RunOutput;

/// Default per-request and TCP connect deadline when talking to an Electrum server.
pub const DEFAULT_ELECTRUM_TIMEOUT_MS: u64 = 15_000;

/// Maximum serialized `AEGISCS3` chain-cache file size accepted on disk (`256 MiB`),
/// covering full header history plus `Config::max_kept_bytes` (`32 MiB`) of retained
/// raw transactions and Merkle proofs while bounding memory against unbounded files.
pub const MAX_CHAIN_CACHE_BYTES: u64 = 256 * 1024 * 1024;

/// Common CLI chain-source flags accepted by `check`, `confirm`, and `release`.
#[derive(Clone, Debug, Default)]
pub struct ChainSyncOpts {
    pub electrum: Option<String>,
    pub chain_cache: Option<String>,
    pub checkpoint: Option<String>,
    pub timeout_ms: Option<u64>,
}

impl ChainSyncOpts {
    pub fn is_active(&self) -> bool {
        self.electrum.is_some() || self.chain_cache.is_some()
    }
}

/// Verified owner spends and tip MTP from a fresh live `--electrum` sync,
/// ready for `State::observe_spends`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncedSpends {
    pub spends: Vec<(OutPoint, Txid, u64)>,
    pub mtp: u64,
}

/// Outcome of overlaying [`ChainSyncOpts`] onto a [`LoadedContext`].
#[derive(Clone, Debug, Default)]
pub struct ChainOverlayResult {
    /// True when `--electrum` or `--chain-cache` supplied the chain state.
    pub used_chain_source: bool,
    /// True when the active chain source has never completed a sync
    /// (`snapshot.synced_at == 0` or scan window narrower than active settled
    /// window), so non-`REJECT` decisions must `HOLD` even if `now <= 86_400`.
    pub unsynced: bool,
    /// Verified `(spends, tip_mtp)` from a fresh live `--electrum` sync, ready
    /// for `State::observe_spends`.
    pub synced_spends: Option<SyncedSpends>,
    /// Non-fatal `stderr` warning when live `--electrum` failed and fell back
    /// to cached or unsynced offline state (§5.5, §5.6).
    pub warning: String,
    /// The snapshot in use, for comparing signature nonces with the account's
    /// earlier transactions (§5.4 step 6). `None` without a chain source.
    pub snapshot: Option<Snapshot>,
}

/// Parse `--checkpoint <height>:<block_hash_display_hex>`.
pub fn parse_checkpoint_arg(spec: &str) -> Result<Checkpoint, CliError> {
    let mut parts = spec.split(':');
    let Some(h_str) = parts.next().filter(|s| !s.is_empty()) else {
        return Err(CliError::Usage(
            "--checkpoint requires <height>:<block_hash_hex>".into(),
        ));
    };
    let Some(hash_str) = parts.next().filter(|s| !s.is_empty()) else {
        return Err(CliError::Usage(
            "--checkpoint requires <height>:<block_hash_hex>".into(),
        ));
    };
    if parts.next().is_some() {
        return Err(CliError::Usage(
            "--checkpoint must have exactly two fields: <height>:<block_hash_hex>".into(),
        ));
    }
    let height: u64 = h_str
        .parse()
        .map_err(|_| CliError::Usage(format!("invalid --checkpoint height '{h_str}'")))?;
    Checkpoint::new(height, hash_str).ok_or_else(|| {
        CliError::Usage(format!(
            "invalid --checkpoint '{spec}' (expected height < u64::MAX and 64-char block hash hex)"
        ))
    })
}

pub(crate) fn parse_timeout_ms_arg(val: &str) -> Result<u64, CliError> {
    let ms: u64 = val
        .parse()
        .map_err(|_| CliError::Usage(format!("invalid --timeout-ms '{val}'")))?;
    if !(50..=300_000).contains(&ms) {
        return Err(CliError::Usage(
            "--timeout-ms must lie in 50..=300000".into(),
        ));
    }
    Ok(ms)
}

fn lock_cache_file(path: &Path) -> Result<File, CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                CliError::Io(format!(
                    "failed to create chain-cache directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
    }
    let lock_path = format!("{}.lock", path.display());
    if fs::symlink_metadata(&lock_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(CliError::Io(format!(
            "refusing to lock '{lock_path}': it is a symlink"
        )));
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| CliError::Io(format!("failed to open '{lock_path}': {e}")))?;
    file.lock()
        .map_err(|e| CliError::Io(format!("failed to lock '{lock_path}': {e}")))?;
    Ok(file)
}

fn read_cache_bytes_strict(path: &Path, must_exist: bool) -> Result<Option<Vec<u8>>, CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Config(format!(
                    "refusing to read chain cache '{}': path is a symlink",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(CliError::Config(format!(
                    "chain cache '{}' is not a regular file",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if must_exist {
                return Err(CliError::Io(format!(
                    "chain cache '{}' not found",
                    path.display()
                )));
            }
            return Ok(None);
        }
        Err(e) => {
            return Err(CliError::Io(format!(
                "failed to stat chain cache '{}': {e}",
                path.display()
            )));
        }
    }
    let file = File::open(path).map_err(|e| {
        CliError::Io(format!(
            "failed to read chain cache '{}': {e}",
            path.display()
        ))
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_CHAIN_CACHE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            CliError::Io(format!(
                "failed to read chain cache '{}': {e}",
                path.display()
            ))
        })?;
    if (bytes.len() as u64) > MAX_CHAIN_CACHE_BYTES {
        return Err(CliError::Io(format!(
            "chain cache '{}' exceeds the {MAX_CHAIN_CACHE_BYTES}-byte cache limit",
            path.display()
        )));
    }
    Ok(Some(bytes))
}

fn write_cache_bytes_atomic(path: &Path, encoded: &[u8]) -> Result<(), CliError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CliError::Config(format!(
                "refusing to overwrite chain cache '{}': path is a symlink",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(CliError::Config(format!(
                "refusing to overwrite chain cache '{}': not a regular file",
                path.display()
            )));
        }
    }
    let path_str = path.to_string_lossy();
    let tmp_path = temp_name(&path_str);
    let mut file = create_new_file(Path::new(&tmp_path))?;
    if let Err(e) = file.write_all(encoded).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(format!(
            "failed to write temporary chain cache '{tmp_path}': {e}"
        )));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(format!(
            "failed to commit chain cache '{}': {e}",
            path.display()
        )));
    }
    sync_parent_dir(path)
}

fn require_chain_prereqs(
    loaded: &LoadedContext,
) -> Result<(Enrollment, aegis_chain::Network), CliError> {
    let enrollment = loaded.enrollment.clone().ok_or_else(|| {
        CliError::Config(
            "aegis-chain requires an enrolled 'descriptor', 'xpub', or 'ur' account (not 'keys')"
                .into(),
        )
    })?;
    let chain_net = loaded.chain_network.ok_or_else(|| {
        CliError::Config(format!(
            "aegis-chain supports mainnet, testnet4, signet, and regtest (context network '{}' is not supported for header sync)",
            network_name(loaded.network)
        ))
    })?;
    Ok((enrollment, chain_net))
}

fn load_existing_state_if_present(
    loaded: &LoadedContext,
    state_path: Option<&str>,
) -> Result<Option<state::State>, CliError> {
    let Some(sp) = state_path else {
        return Ok(None);
    };
    let p = Path::new(sp);
    let exists = match fs::symlink_metadata(p) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(CliError::Io(format!(
                "failed to stat state file '{}': {e}",
                p.display()
            )));
        }
    };
    if !exists {
        return Ok(None);
    }
    Ok(Some(
        JsonStateStore::new(p, loaded.network).load_existing()?,
    ))
}

fn validate_window(window: PerChain<u32>, label: &str) -> Result<PerChain<u32>, CliError> {
    if window.external > MAX_WINDOW || window.internal > MAX_WINDOW {
        return Err(CliError::Config(format!(
            "{label} ({}, {}) exceeds maximum {MAX_WINDOW}",
            window.external, window.internal
        )));
    }
    Ok(window)
}

fn resolve_scan_window(
    loaded: &LoadedContext,
    existing_state: Option<&state::State>,
) -> Result<PerChain<u32>, CliError> {
    let mut window = loaded.ctx.account.window;
    if let Some(st) = existing_state {
        window.external = window.external.max(st.window.external);
        window.internal = window.internal.max(st.window.internal);
        for (_, pending) in &st.pending {
            match *pending {
                Setting::Window(Chain::External, w) => {
                    window.external = window.external.max(w);
                }
                Setting::Window(Chain::Internal, w) => {
                    window.internal = window.internal.max(w);
                }
                _ => {}
            }
        }
    }
    validate_window(window, "active scan window")
}

fn resolve_required_window(
    loaded: &LoadedContext,
    existing_state: Option<&state::State>,
    snap_mtp: u64,
) -> Result<PerChain<u32>, CliError> {
    let window = match existing_state {
        Some(st) => st.settled(Clocks::new(loaded.ctx.now, snap_mtp)).window,
        None => loaded.ctx.account.window,
    };
    validate_window(window, "settled window")
}

fn decode_cache_config(chain_net: aegis_chain::Network) -> Config {
    Config {
        window: PerChain {
            external: 0,
            internal: 0,
        },
        ..Config::default_for(chain_net)
    }
}

fn overlay_snapshot(
    loaded: &mut LoadedContext,
    enrollment: &Enrollment,
    snapshot: &Snapshot,
    required_window: PerChain<u32>,
) -> Result<(), CliError> {
    let ctx_window = loaded.ctx.account.window;
    let reserved = loaded.ctx.chain.reserved.clone();
    loaded.ctx.account = snapshot.account(enrollment, ctx_window);
    loaded.ctx.chain = snapshot.chain_state(required_window, reserved);
    loaded.prev_txs = snapshot.prev_txs();
    verify_payees_not_owner(&loaded.ctx.account, &loaded.ctx.payees)
}

struct LiveSyncParams<'a> {
    addr: &'a str,
    timeout: Duration,
    existing: Option<ChainSource>,
    enrollment: Enrollment,
    chain_net: aegis_chain::Network,
    checkpoint: Checkpoint,
    cfg: Config,
    backfill_to: Option<u64>,
    persist_backfill_path: Option<&'a Path>,
    now: u64,
}

enum LiveSyncError {
    Chain(aegis_chain::Error),
    CacheWrite(CliError),
}

fn sync_live(params: LiveSyncParams<'_>) -> Result<ChainSource, LiveSyncError> {
    let transport = tcp::connect(params.addr, params.timeout).map_err(LiveSyncError::Chain)?;
    let mut electrum = Electrum::connect(transport).map_err(LiveSyncError::Chain)?;
    let mut cs = match params.existing {
        Some(mut cached) => {
            cached
                .set_window(params.cfg.window)
                .map_err(LiveSyncError::Chain)?;
            cached
        }
        None => ChainSource::init(
            &mut electrum,
            params.enrollment,
            params.chain_net,
            params.checkpoint,
            params.cfg,
        )
        .map_err(LiveSyncError::Chain)?,
    };
    if let Some(target_height) = params.backfill_to {
        while cs.chain().base() > target_height {
            let before = cs.chain().base();
            match cs.backfill(&mut electrum, target_height) {
                Ok(()) => {
                    if cs.chain().base() < before {
                        if let Some(p) = params.persist_backfill_path {
                            let encoded = cs.encode();
                            write_cache_bytes_atomic(p, &encoded)
                                .map_err(LiveSyncError::CacheWrite)?;
                        }
                    }
                    break;
                }
                Err(aegis_chain::Error::TooManyHeaders) if cs.chain().base() < before => {
                    if let Some(p) = params.persist_backfill_path {
                        let encoded = cs.encode();
                        write_cache_bytes_atomic(p, &encoded).map_err(LiveSyncError::CacheWrite)?;
                    }
                }
                Err(e) => return Err(LiveSyncError::Chain(e)),
            }
        }
    }
    cs.sync(&mut electrum, params.now)
        .map_err(LiveSyncError::Chain)?;
    Ok(cs)
}

/// Apply `--electrum` and/or `--chain-cache` onto `loaded` for `check`,
/// `confirm`, and `release`.
pub fn apply_chain_options(
    loaded: &mut LoadedContext,
    opts: &ChainSyncOpts,
    state_path: Option<&str>,
) -> Result<ChainOverlayResult, CliError> {
    if !opts.is_active() {
        if opts.checkpoint.is_some() {
            return Err(CliError::Usage(
                "--checkpoint requires --electrum or --chain-cache".into(),
            ));
        }
        if opts.timeout_ms.is_some() {
            return Err(CliError::Usage("--timeout-ms requires --electrum".into()));
        }
        return Ok(ChainOverlayResult::default());
    }
    if opts.timeout_ms.is_some() && opts.electrum.is_none() {
        return Err(CliError::Usage("--timeout-ms requires --electrum".into()));
    }

    let (enrollment, chain_net) = require_chain_prereqs(loaded)?;
    let checkpoint = match &opts.checkpoint {
        Some(spec) => parse_checkpoint_arg(spec)?,
        None => Checkpoint::default_for(chain_net),
    };
    let existing_state = load_existing_state_if_present(loaded, state_path)?;
    let scan_window = resolve_scan_window(loaded, existing_state.as_ref())?;
    let cfg = Config {
        window: scan_window,
        ..Config::default_for(chain_net)
    };
    let decode_cfg = decode_cache_config(chain_net);

    let cache_lock = match &opts.chain_cache {
        Some(p) => Some(lock_cache_file(Path::new(p))?),
        None => None,
    };
    let cached_cs = match &opts.chain_cache {
        Some(p) => {
            let must_exist = opts.electrum.is_none();
            match read_cache_bytes_strict(Path::new(p), must_exist)? {
                Some(bytes) => Some(
                    ChainSource::decode(
                        &bytes,
                        chain_net,
                        checkpoint,
                        enrollment.clone(),
                        decode_cfg,
                    )
                    .map_err(|e| CliError::Config(format!("invalid chain cache '{p}': {e:?}")))?,
                ),
                None => None,
            }
        }
        None => None,
    };

    let Some(addr) = &opts.electrum else {
        let cs = cached_cs.ok_or_else(|| {
            CliError::Io("chain cache missing and no --electrum server specified".into())
        })?;
        drop(cache_lock);
        let snap = cs.snapshot();
        let required_window = resolve_required_window(loaded, existing_state.as_ref(), snap.mtp)?;
        overlay_snapshot(loaded, &enrollment, snap, required_window)?;
        return Ok(ChainOverlayResult {
            used_chain_source: true,
            unsynced: loaded.ctx.chain.synced_at == 0,
            synced_spends: None,
            warning: String::new(),
            snapshot: Some(snap.clone()),
        });
    };

    if loaded.ctx.now == 0 {
        return Err(CliError::Config(
            "phone clock 'now' must be positive (> 0) when syncing via --electrum".into(),
        ));
    }

    let timeout = Duration::from_millis(opts.timeout_ms.unwrap_or(DEFAULT_ELECTRUM_TIMEOUT_MS));
    match sync_live(LiveSyncParams {
        addr,
        timeout,
        existing: cached_cs.clone(),
        enrollment: enrollment.clone(),
        chain_net,
        checkpoint,
        cfg,
        backfill_to: None,
        persist_backfill_path: None,
        now: loaded.ctx.now,
    }) {
        Ok(cs) => {
            if let Some(p) = &opts.chain_cache {
                let encoded = cs.encode();
                write_cache_bytes_atomic(Path::new(p), &encoded)?;
            }
            drop(cache_lock);
            let snap = cs.snapshot();
            let spends = snap.spends();
            let mtp = snap.mtp;
            let required_window = resolve_required_window(loaded, existing_state.as_ref(), mtp)?;
            overlay_snapshot(loaded, &enrollment, snap, required_window)?;
            Ok(ChainOverlayResult {
                used_chain_source: true,
                unsynced: loaded.ctx.chain.synced_at == 0,
                synced_spends: Some(SyncedSpends { spends, mtp }),
                warning: String::new(),
                snapshot: Some(snap.clone()),
            })
        }
        Err(LiveSyncError::CacheWrite(ce)) => Err(ce),
        Err(LiveSyncError::Chain(err)) => {
            drop(cache_lock);
            if let Some(cs) = cached_cs {
                let snap = cs.snapshot();
                let required_window =
                    resolve_required_window(loaded, existing_state.as_ref(), snap.mtp)?;
                let age = snap.age(loaded.ctx.now);
                overlay_snapshot(loaded, &enrollment, snap, required_window)?;
                let unsynced = loaded.ctx.chain.synced_at == 0;
                let warning = if snap.synced_at == 0 {
                    format!(
                        "warning: electrum sync failed ({err:?}); cached chain source has never synced\n"
                    )
                } else if unsynced {
                    format!(
                        "warning: electrum sync failed ({err:?}); cached snapshot window ({}, {}) does not cover active window ({}, {})\n",
                        snap.window.external,
                        snap.window.internal,
                        required_window.external,
                        required_window.internal
                    )
                } else {
                    format!(
                        "warning: electrum sync failed ({err:?}); working offline from cached snapshot (synced_at={}, age={}s)\n",
                        snap.synced_at, age
                    )
                };
                Ok(ChainOverlayResult {
                    used_chain_source: true,
                    unsynced,
                    synced_spends: None,
                    warning,
                    snapshot: Some(snap.clone()),
                })
            } else {
                // No prior synced snapshot: work offline from an empty unsynced
                // state so definite REJECT findings still win (§5.6) while
                // non-REJECT decisions clamp to HOLD.
                let reserved = loaded.ctx.chain.reserved.clone();
                loaded.ctx.chain = ChainState {
                    tip: 0,
                    synced_at: 0,
                    utxos: Vec::new(),
                    used: Vec::new(),
                    reserved,
                    confirmations: Vec::new(),
                    mtp: 0,
                };
                loaded.prev_txs.clear();
                Ok(ChainOverlayResult {
                    used_chain_source: true,
                    unsynced: true,
                    synced_spends: None,
                    warning: format!(
                        "warning: electrum sync failed ({err:?}); no cached chain snapshot available\n"
                    ),
                    snapshot: None,
                })
            }
        }
    }
}

fn next_arg<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, CliError> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| CliError::Usage(format!("missing value for {flag}")))
}

/// Execute `aegis-cli sync-chain`.
pub fn run_sync_chain(args: &[String]) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut electrum_addr: Option<&str> = None;
    let mut chain_cache: Option<&str> = None;
    let mut checkpoint_spec: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut backfill_to: Option<u64> = None;
    let mut now_override: Option<u64> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--context" | "-c" => context_path = Some(next_arg(args, &mut i, "--context")?),
            "--electrum" => electrum_addr = Some(next_arg(args, &mut i, "--electrum")?),
            "--chain-cache" => chain_cache = Some(next_arg(args, &mut i, "--chain-cache")?),
            "--checkpoint" => checkpoint_spec = Some(next_arg(args, &mut i, "--checkpoint")?),
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--backfill-to" => {
                let v = next_arg(args, &mut i, "--backfill-to")?;
                backfill_to = Some(
                    v.parse()
                        .map_err(|_| CliError::Usage(format!("invalid --backfill-to '{v}'")))?,
                );
            }
            "--now" => {
                let v = next_arg(args, &mut i, "--now")?;
                now_override = Some(
                    v.parse()
                        .map_err(|_| CliError::Usage(format!("invalid --now timestamp '{v}'")))?,
                );
            }
            "--timeout-ms" => {
                timeout_ms = Some(parse_timeout_ms_arg(next_arg(
                    args,
                    &mut i,
                    "--timeout-ms",
                )?)?);
            }
            "--json" => as_json = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'sync-chain'"
                )));
            }
        }
        i += 1;
    }

    let ctx_file = context_path
        .ok_or_else(|| CliError::Usage("'sync-chain' requires --context <file>".into()))?;
    let addr = electrum_addr
        .ok_or_else(|| CliError::Usage("'sync-chain' requires --electrum <host:port>".into()))?;

    let raw = read_utf8_file_limited(Path::new(ctx_file), "context")?;
    let mut loaded = parse_context_json_with_optional_chain(&raw)?;
    if let Some(ts) = now_override {
        loaded.ctx.now = ts;
    }
    if loaded.ctx.now == 0 {
        return Err(CliError::Config(
            "phone clock 'now' must be positive (> 0) for 'sync-chain'".into(),
        ));
    }

    let (enrollment, chain_net) = require_chain_prereqs(&loaded)?;
    let checkpoint = match checkpoint_spec {
        Some(spec) => parse_checkpoint_arg(spec)?,
        None => Checkpoint::default_for(chain_net),
    };
    // When `--state` is passed on `sync-chain`, require the state file to exist
    // (never silently ignore a mistyped `--state` path).
    let (state_store, existing_state) = match state_path {
        Some(sp) => {
            let s = JsonStateStore::new(sp, loaded.network);
            let st = s.load_existing()?;
            (Some(s), Some(st))
        }
        None => (None, None),
    };
    let scan_window = resolve_scan_window(&loaded, existing_state.as_ref())?;
    let cfg = Config {
        window: scan_window,
        ..Config::default_for(chain_net)
    };
    let decode_cfg = decode_cache_config(chain_net);

    let cache_lock = match chain_cache {
        Some(p) => Some(lock_cache_file(Path::new(p))?),
        None => None,
    };
    let cached_cs = match chain_cache {
        Some(p) => match read_cache_bytes_strict(Path::new(p), false)? {
            Some(bytes) => Some(
                ChainSource::decode(
                    &bytes,
                    chain_net,
                    checkpoint,
                    enrollment.clone(),
                    decode_cfg,
                )
                .map_err(|e| CliError::Config(format!("invalid chain cache '{p}': {e:?}")))?,
            ),
            None => None,
        },
        None => None,
    };

    let timeout = Duration::from_millis(timeout_ms.unwrap_or(DEFAULT_ELECTRUM_TIMEOUT_MS));
    let cs = sync_live(LiveSyncParams {
        addr,
        timeout,
        existing: cached_cs,
        enrollment,
        chain_net,
        checkpoint,
        cfg,
        backfill_to,
        persist_backfill_path: chain_cache.map(Path::new),
        now: loaded.ctx.now,
    })
    .map_err(|e| match e {
        LiveSyncError::Chain(err) => CliError::Io(format!("electrum sync failed: {err:?}")),
        LiveSyncError::CacheWrite(ce) => ce,
    })?;

    if let Some(p) = chain_cache {
        let encoded = cs.encode();
        write_cache_bytes_atomic(Path::new(p), &encoded)?;
    }
    drop(cache_lock);

    let snap = cs.snapshot();
    let spends = snap.spends();
    if let Some(mut store) = state_store {
        let _state_lock = store.lock()?;
        let mut st = store.load_existing()?;
        st.observe_spends(&mut store, &spends, Clocks::new(loaded.ctx.now, snap.mtp))
            .map_err(|e| match e {
                state::Error::Store(ce) => ce,
                other => CliError::Config(format!("observe_spends error: {other:?}")),
            })?;
    }

    let tip_hash_hex = hash_to_display_hex(&snap.tip_hash);
    let utxo_count = snap.funding_outputs().len();
    let stdout = if as_json {
        let mut s = serde_json::to_string_pretty(&json!({
            "status": "SYNCED",
            "network": network_name(loaded.network),
            "tip": snap.tip_height,
            "tip_hash": tip_hash_hex,
            "mtp": snap.mtp,
            "synced_at": snap.synced_at,
            "base_height": cs.chain().base(),
            "highest_used": {
                "external": snap.highest_used.external,
                "internal": snap.highest_used.internal,
            },
            "window": {
                "external": snap.window.external,
                "internal": snap.window.internal,
            },
            "utxos": utxo_count,
            "spends": spends.len(),
            "txs": snap.txs.len(),
        }))
        .map_err(|e| CliError::Config(format!("JSON serialization failed: {e}")))?;
        s.push('\n');
        s.into_bytes()
    } else {
        format!(
            "SYNCED: tip={} hash={} mtp={} utxos={} spends={}\n",
            snap.tip_height,
            tip_hash_hex,
            snap.mtp,
            utxo_count,
            spends.len()
        )
        .into_bytes()
    };

    Ok(RunOutput {
        exit_code: EXIT_MATCH,
        stdout,
        stderr: String::new(),
    })
}

/// Broadcast a verified raw transaction over Electrum TCP (`blockchain.transaction.broadcast`),
/// returning the verified txid echoed by the server.
pub(crate) fn broadcast_raw_tx(
    addr: &str,
    timeout_ms: Option<u64>,
    raw_tx: &[u8],
) -> Result<Txid, aegis_chain::Error> {
    let timeout = Duration::from_millis(timeout_ms.unwrap_or(DEFAULT_ELECTRUM_TIMEOUT_MS));
    let transport = tcp::connect(addr, timeout)?;
    let mut electrum = Electrum::connect(transport)?;
    electrum.broadcast(raw_tx)
}
