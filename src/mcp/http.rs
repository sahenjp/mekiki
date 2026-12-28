use super::handle_request;
use crate::engine::Engine;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rand::Rng;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct DaemonState {
    pub engine: Engine,
    pub token: String,
    pub port: u16,
    pub last_activity: AtomicU64,
}

impl DaemonState {
    pub fn new(engine: Engine, token: String, port: u16) -> Self {
        Self {
            engine,
            token,
            port,
            last_activity: AtomicU64::new(unix_now()),
        }
    }
}

pub fn token_file_path() -> std::io::Result<PathBuf> {
    if let Some(p) = std::env::var_os("MEKIKI_TOKEN_FILE") {
        return Ok(PathBuf::from(p));
    }
    let base = dirs::config_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".config")))
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no user configuration directory available for daemon token",
            )
        })?;
    Ok(base.join("mekiki").join("daemon.token"))
}

/// Load the daemon bearer token from `path`, generating a fresh 32-byte
/// random hex token (written with owner-only permissions on Unix) when the
/// file is missing or empty.
pub fn load_or_create_token(path: &Path) -> std::io::Result<String> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing symlink token file",
        ));
    }
    use std::io::{ErrorKind, Read};
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    match options.open(path) {
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.is_file() || meta.len() > 4096 {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    "expected a regular token file of at most 4 KiB",
                ));
            }
            let mut existing = String::new();
            file.take(4096).read_to_string(&mut existing)?;
            let token = existing.trim();
            if !token.is_empty() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                }
                return Ok(token.to_owned());
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let token = hex::encode(bytes);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        std::io::Write::write_all(&mut file, token.as_bytes())?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, token.as_bytes())?;
    Ok(token)
}

pub fn bind_addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

pub fn build_router(state: Arc<DaemonState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/mcp", post(mcp_post))
        .with_state(state.clone())
        .layer(axum::extract::DefaultBodyLimit::max(
            MAX_MCP_BODY_BYTES + 4096,
        ))
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let state = Arc::clone(&state);
            async move { edge_guard(&state, req, next).await }
        }))
}

fn split_host_port(host: &str) -> (&str, Option<&str>) {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let name = &host[..end + 2];
            let tail = &host[end + 2..];
            return (name, tail.strip_prefix(':'));
        }
        return (host, None);
    }
    match host.rsplit_once(':') {
        Some((n, p)) if !n.contains(':') && !p.is_empty() => (n, Some(p)),
        _ => (host, None),
    }
}

fn host_allowed(host: &str, port: u16) -> bool {
    let (name, port_part) = split_host_port(host.trim());
    if let Some(p) = port_part
        && p.parse::<u16>() != Ok(port)
    {
        return false;
    }
    matches!(
        name.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1" | "[::1]"
    )
}

async fn edge_guard(state: &Arc<DaemonState>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let host_ok = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| host_allowed(h, state.port));
    if !host_ok || headers.contains_key(header::ORIGIN) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "forbidden"}))).into_response();
    }
    next.run(req).await
}

async fn healthz() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "api_version": 1,
        "version": env!("CARGO_PKG_VERSION")
    }))
}

fn token_eq(provided: &str, expected: &str) -> bool {
    let (a, b) = (provided.as_bytes(), expected.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

const MAX_MCP_BODY_BYTES: usize = 1_048_576;
const MAX_MCP_BATCH_SIZE: usize = 32;

async fn mcp_post(
    State(state): State<Arc<DaemonState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > MAX_MCP_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "payload too large"})),
        )
            .into_response();
    }
    let authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| token_eq(t, &state.token));
    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    state.last_activity.store(unix_now(), Ordering::Relaxed);

    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                -32700,
                &format!(
                    "parse error: {}",
                    crate::security::scrub_secrets(&e.to_string())
                ),
            );
        }
    };

    match parsed {
        Value::Array(items) => {
            if items.is_empty() {
                return json_error_response(StatusCode::BAD_REQUEST, -32600, "invalid request");
            }
            if items.len() > MAX_MCP_BATCH_SIZE {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    -32600,
                    "batch size exceeds limit",
                );
            }
            let mut out = Vec::new();
            for item in items {
                if item.is_object() {
                    if let Some(resp) = handle_request(&state.engine, item).await {
                        out.push(resp);
                    }
                } else {
                    out.push(json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {"code": -32600, "message": "invalid request"}
                    }));
                }
            }
            if out.is_empty() {
                StatusCode::ACCEPTED.into_response()
            } else {
                Json(Value::Array(out)).into_response()
            }
        }
        v if v.is_object() => match handle_request(&state.engine, v).await {
            Some(resp) => Json(resp).into_response(),
            None => StatusCode::ACCEPTED.into_response(),
        },
        _ => json_error_response(StatusCode::BAD_REQUEST, -32600, "invalid request"),
    }
}

fn json_error_response(status: StatusCode, code: i64, message: &str) -> Response {
    (
        status,
        Json(json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": {"code": code, "message": message}
        })),
    )
        .into_response()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
