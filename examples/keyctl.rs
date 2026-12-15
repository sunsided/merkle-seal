//! Operator tool for the data key lifecycle: list, rotate the KEK, crypto-erase.
//!
//! `list` shows the record range of each key, so you see what an erasure
//! makes unreadable before you run it.
//!
//! ```text
//! cargo run --example keyctl -- list
//! cargo run --example keyctl -- rotate-kek
//! cargo run --example keyctl -- erase-dek <id>
//! ```
//!
//! Environment: `DB` (default `weather.db`), `KEYS` (default `demo-keys`).
//! Stop the demo before you run `rotate-kek` or `erase-dek`. A running log
//! keeps its keys in memory, and would wrap or use keys behind your back.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use merkle_seal::crypto::Keys;
use merkle_seal::{AuditLog, DekPolicy, Error, keyring, store};

#[tokio::main]
async fn main() -> Result<(), Error> {
    let db = std::env::var("DB").unwrap_or_else(|_| "weather.db".into());
    let keys_dir = PathBuf::from(std::env::var("KEYS").unwrap_or_else(|_| "demo-keys".into()));
    let pool = store::connect(&format!("sqlite://{db}")).await?;
    let args: Vec<String> = std::env::args().skip(1).collect();

    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["list"] => list(&pool, &keys_dir).await,
        ["rotate-kek"] => rotate(&pool, &keys_dir).await,
        ["erase-dek", id] => {
            let id = id
                .parse()
                .map_err(|_| Error::Format(format!("not a data key id: {id}")))?;
            erase(pool, &keys_dir, id).await
        }
        _ => {
            eprintln!("usage: keyctl list | rotate-kek | erase-dek <id>");
            std::process::exit(2);
        }
    }
}

/// Prints every data key with its KEK id and erasure state.
async fn list(pool: &sqlx::SqlitePool, keys_dir: &Path) -> Result<(), Error> {
    let current = Keys::load(keys_dir)?.public().kek_id();

    let usage = store::dek_usage(pool).await?;

    println!("id  created_at                kek                records      state");
    for key in store::deks(pool).await? {
        let kek = hex::encode(key.kek_id.get(..8).unwrap_or_default());
        let records = usage.iter().find(|u| u.dek_id == key.id).map_or_else(
            || "-".to_owned(),
            |u| format!("{}..={}", u.first_idx, u.last_idx),
        );
        let state = match (&key.erased_at, key.kek_id == current) {
            (Some(at), _) => format!("erased {at}"),
            (None, true) => "wrapped by current KEK".to_owned(),
            (None, false) => "wrapped by ANOTHER KEK".to_owned(),
        };
        println!(
            "{:<3} {}  {kek}…  {records:<12} {state}",
            key.id, key.created_at
        );
    }

    Ok(())
}

/// Rotates the KEK and swaps the key directories.
///
/// Steps, each safe to repeat after a crash:
///
/// 1. Create the new keys in `<KEYS>.new` (same signing key), or reuse them.
/// 2. Re-wrap all data keys in one transaction.
/// 3. Move `<KEYS>` to `<KEYS>.retired-<unix time>`, and `<KEYS>.new` to `<KEYS>`.
async fn rotate(pool: &sqlx::SqlitePool, keys_dir: &Path) -> Result<(), Error> {
    let staged = sibling(keys_dir, "new");

    // A crash between the two renames leaves only the staged keys: finish the swap.
    if !keys_dir.exists() && staged.exists() {
        std::fs::rename(&staged, keys_dir)?;
        println!(
            "finished an interrupted rotation: {} is active",
            keys_dir.display()
        );
        return Ok(());
    }

    let old = Keys::load(keys_dir)?;

    let new = if staged.exists() {
        println!("resuming with the staged keys in {}", staged.display());
        Keys::load(&staged)?
    } else {
        let new = old.with_new_kek()?;
        new.save(&staged)?;
        new
    };

    let rotation = keyring::rotate_kek(pool, &old, &new).await?;
    println!(
        "re-wrapped {} data keys ({} already new, {} erased)",
        rotation.rewrapped, rotation.already_new, rotation.erased
    );

    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let retired = sibling(keys_dir, &format!("retired-{unix}"));
    std::fs::rename(keys_dir, &retired)?;
    std::fs::rename(&staged, keys_dir)?;

    println!("new KEK is active in {}", keys_dir.display());
    println!(
        "old keys moved to {}; check the log, then destroy that directory",
        retired.display()
    );

    Ok(())
}

/// Crypto-erases data key `id`.
async fn erase(pool: sqlx::SqlitePool, keys_dir: &Path, id: u64) -> Result<(), Error> {
    let log = AuditLog::open(
        pool,
        Keys::load(keys_dir)?,
        Vec::new(),
        DekPolicy::default(),
    )
    .await?;

    if log.erase_dek(id).await? {
        println!("data key {id} is crypto-erased; its records are unreadable for good");
    } else {
        println!("data key {id} does not exist or was erased already");
    }

    Ok(())
}

/// Returns `<dir>.<suffix>` next to `dir`.
fn sibling(dir: &Path, suffix: &str) -> PathBuf {
    let mut name = dir.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{suffix}"));

    dir.with_file_name(name)
}
