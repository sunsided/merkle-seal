//! Live demo: weather readings as a constant stream of audit records.
//!
//! The demo polls Open-Meteo (free, no API key) for a few cities, appends
//! one encrypted record per city, seals every 16 records or 60 seconds with
//! RFC 3161 (freetsa.org) and OpenTimestamps, and serves a live view at
//! <http://127.0.0.1:3000>.
//!
//! Environment: `PORT` (default 3000), `POLL_SECS` (default 30),
//! `DB` (default `weather.db`), `KEYS` (default `demo-keys`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use merkle_seal::crypto::Keys;
use merkle_seal::seal::Sealer;
use merkle_seal::seal::ots::OpenTimestamps;
use merkle_seal::seal::tsa::Rfc3161;
use merkle_seal::{AuditLog, DekPolicy, Error, http, store};
use serde::Deserialize;
use serde_json::json;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;

/// Cities that the poller reads: name, latitude, longitude.
const CITIES: &[(&str, f64, f64)] = &[
    ("Berlin", 52.52, 13.41),
    ("Munich", 48.14, 11.58),
    ("London", 51.51, -0.13),
    ("New York", 40.71, -74.01),
    ("Tokyo", 35.68, 139.69),
];

/// Seal after this many new records.
const SEAL_EVERY_N: u64 = 16;

/// Seal after this time when at least one record is new.
const SEAL_EVERY: Duration = Duration::from_secs(60);

/// Interval of the OpenTimestamps upgrade pass.
const UPGRADE_EVERY: Duration = Duration::from_secs(600);

/// The single-page UI.
const INDEX_HTML: &str = include_str!("static/index.html");

/// Shared state of the HTTP handlers.
#[derive(Clone)]
struct App {
    /// The audit log.
    log: AuditLog,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,merkle_seal=debug".into()),
        )
        .init();

    let log = open_log().await?;
    let client = http::client()?;
    let poll = Duration::from_secs(env_or("POLL_SECS", 30));

    tokio::spawn(poll_weather(log.clone(), client, poll));
    let _sealer = log.spawn_sealer(SEAL_EVERY_N, SEAL_EVERY);
    let _upgrader = log.spawn_upgrader(UPGRADE_EVERY);

    let address = format!("127.0.0.1:{}", env_or("PORT", 3000));
    tracing::info!("open http://{address}");
    axum::serve(
        tokio::net::TcpListener::bind(&address).await?,
        router(App { log }),
    )
    .await?;

    Ok(())
}

/// Opens the database, the keys and the sealers, and reports the startup audit.
async fn open_log() -> Result<AuditLog, Error> {
    let db = std::env::var("DB").unwrap_or_else(|_| "weather.db".into());
    let keys_dir = PathBuf::from(std::env::var("KEYS").unwrap_or_else(|_| "demo-keys".into()));

    let pool = store::connect(&format!("sqlite://{db}")).await?;
    let keys = Keys::load_or_generate(&keys_dir)?;
    let client = http::client()?;
    let sealers: Vec<Arc<dyn Sealer>> = vec![
        Arc::new(Rfc3161::new(client.clone())),
        Arc::new(OpenTimestamps::new(client)),
    ];

    // Short epochs, so the demo shows several data keys within minutes.
    let policy = DekPolicy {
        max_records: 40,
        max_age: Duration::from_secs(600),
    };
    let log = AuditLog::open(pool, keys, sealers, policy).await?;
    let audit = log.open_audit();
    tracing::info!(
        records = audit.records,
        seals = audit.seals,
        problems = audit.problems.len(),
        "startup audit"
    );

    Ok(log)
}

/// Reads a numeric environment variable, or returns `default`.
fn env_or(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Builds the HTTP routes.
fn router(app: App) -> Router {
    Router::new()
        .route("/", get(|| async { Html(INDEX_HTML) }))
        .route("/events", get(events))
        .route("/api/state", get(state))
        .route("/api/verify/{idx}", get(verify))
        .route("/api/record/{idx}", get(record))
        .route("/api/pubkeys", get(pubkeys))
        .route("/api/download/seal/{id}/{file}", get(download))
        .route("/api/tamper/{idx}", post(tamper))
        .route("/api/erase/{idx}", post(erase))
        .with_state(app)
}

/// Polls Open-Meteo forever and appends one record per city.
async fn poll_weather(log: AuditLog, client: reqwest::Client, every: Duration) {
    let mut tick = tokio::time::interval(every);

    loop {
        tick.tick().await;

        match fetch_weather(&client).await {
            Ok(readings) => {
                for reading in readings {
                    if let Err(e) = log.append("weather", &reading).await {
                        tracing::error!(error = %e, "append failed");
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "weather poll failed"),
        }
    }
}

/// One location of the Open-Meteo answer.
#[derive(Deserialize)]
struct Location {
    /// Current conditions as returned, kept as raw JSON.
    current: serde_json::Value,
}

/// Fetches current conditions for all [`CITIES`] in one request.
async fn fetch_weather(client: &reqwest::Client) -> Result<Vec<serde_json::Value>, Error> {
    let join = |f: fn(&(&str, f64, f64)) -> f64| {
        CITIES
            .iter()
            .map(|c| f(c).to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    let url = format!(
        "https://api.open-meteo.com/v1/forecast?latitude={}&longitude={}\
         &current=temperature_2m,relative_humidity_2m,wind_speed_10m,weather_code",
        join(|c| c.1),
        join(|c| c.2),
    );

    let locations: Vec<Location> = client
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    Ok(CITIES
        .iter()
        .zip(locations)
        .map(|((city, lat, lon), loc)| json!({ "city": city, "lat": lat, "lon": lon, "current": loc.current }))
        .collect())
}

/// Streams log events as server-sent events.
async fn events(State(app): State<App>) -> impl IntoResponse {
    let stream = BroadcastStream::new(app.log.subscribe()).filter_map(|event| {
        // A lagged receiver skips missed events; the UI reloads state on seals.
        event
            .ok()
            .and_then(|e| SseEvent::default().json_data(e).ok())
            .map(Ok::<_, std::convert::Infallible>)
    });

    Sse::new(stream).keep_alive(KeepAlive::default())
}

/// Returns all leaves, seals, the root and the startup audit.
async fn state(State(app): State<App>) -> Result<Response, AppError> {
    let snapshot = app.log.snapshot().await?;

    Ok(
        Json(json!({ "snapshot": snapshot, "startup_audit": app.log.open_audit() }))
            .into_response(),
    )
}

/// Verifies one record against its seal.
async fn verify(State(app): State<App>, Path(idx): Path<u64>) -> Result<Response, AppError> {
    Ok(Json(app.log.verify_record(idx).await?).into_response())
}

/// Returns the decrypted payload of one record, or the decryption error.
async fn record(State(app): State<App>, Path(idx): Path<u64>) -> Result<Response, AppError> {
    let body = match app.log.decrypt(idx).await {
        Ok(payload) => json!({ "idx": idx, "payload": payload }),
        Err(Error::NotFound(_)) => return Err(AppError(Error::NotFound(idx))),
        Err(e) => json!({ "idx": idx, "error": e.to_string() }),
    };

    Ok(Json(body).into_response())
}

/// Returns the operator public keys.
async fn pubkeys(State(app): State<App>) -> Json<merkle_seal::crypto::PublicKeys> {
    Json(app.log.keys().public().clone())
}

/// Downloads a seal file: `root.bin`, `sth.sig`, `root.tsr` or `root.bin.ots`.
async fn download(
    State(app): State<App>,
    Path((id, file)): Path<(i64, String)>,
) -> Result<Response, AppError> {
    let Some(bytes) = app.log.seal_artifact(id, &file).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };

    let disposition = format!("attachment; filename=\"seal-{id}-{file}\"");

    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        bytes,
    )
        .into_response())
}

/// Demo only: flips one byte of a stored envelope, then verifies the record.
async fn tamper(State(app): State<App>, Path(idx): Path<u64>) -> Result<Response, AppError> {
    let idx_db = i64::try_from(idx).map_err(|_| Error::NotFound(idx))?;
    let envelope: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT envelope FROM records WHERE idx = ?")
            .bind(idx_db)
            .fetch_optional(app.log.pool())
            .await
            .map_err(Error::from)?;
    let mut envelope = envelope.ok_or(Error::NotFound(idx))?;

    if let Some(last) = envelope.last_mut() {
        *last ^= 0x01;
    }

    sqlx::query("UPDATE records SET envelope = ? WHERE idx = ?")
        .bind(&envelope)
        .bind(idx_db)
        .execute(app.log.pool())
        .await
        .map_err(Error::from)?;
    tracing::warn!(idx, "demo tamper: flipped one envelope byte");

    Ok(Json(app.log.verify_record(idx).await?).into_response())
}

/// Crypto-erases the data key of record `idx`, then verifies the record.
///
/// All records of that key's epoch become unreadable for good.
async fn erase(State(app): State<App>, Path(idx): Path<u64>) -> Result<Response, AppError> {
    let Some(dek_id) = app.log.verify_record(idx).await?.dek_id else {
        return Ok(StatusCode::CONFLICT.into_response());
    };

    app.log.erase_dek(dek_id).await?;

    Ok(Json(app.log.verify_record(idx).await?).into_response())
}

/// Maps library errors to HTTP responses.
struct AppError(Error);

impl From<Error> for AppError {
    fn from(e: Error) -> Self {
        Self(e)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = match self.0 {
            Error::NotFound(_) => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };

        (status, self.0.to_string()).into_response()
    }
}
