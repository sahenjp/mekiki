use super::handle_request;
use crate::engine::Engine;
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rand::Rng;
use serde_json::{Value, json};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};
use tokio::time::Sleep;

/// Authenticated requests handled at once; further ones receive 503.
const MAX_CONCURRENT_REQUESTS: usize = 64;
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// Time a client has to finish sending its request headers.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Time open connections have to finish once shutdown starts.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

pub struct DaemonState {
    pub engine: Engine,
    pub token: String,
    pub port: u16,
    pub last_activity: AtomicU64,
    pub body_timeout: Duration,
    permits: Semaphore,
}

impl DaemonState {
    pub fn new(engine: Engine, token: String, port: u16) -> Self {
        Self {
            engine,
            token,
            port,
            last_activity: AtomicU64::new(unix_now()),
            body_timeout: BODY_TIMEOUT,
            permits: Semaphore::new(MAX_CONCURRENT_REQUESTS),
        }
    }

    pub fn in_flight(&self) -> usize {
        MAX_CONCURRENT_REQUESTS - self.permits.available_permits()
    }

    fn touch(&self) {
        self.last_activity.store(unix_now(), Ordering::Relaxed);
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

const MIN_TOKEN_CHARS: usize = 32;

/// Loads the bearer token at `path`, creating an owner-only one when needed.
///
/// A missing or empty file is filled with 32 random bytes in hex. On Unix a
/// token accessible to other users is replaced, and a file owned by another
/// user is refused. Short or non-token content is an error, never overwritten.
pub fn load_or_create_token(path: &Path) -> io::Result<String> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing symlink token file",
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    match options.open(path) {
        Ok(file) => {
            if let Some(token) = read_token(&file)? {
                return Ok(token);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let token = hex::encode(bytes);
    write_token(path, &token)?;
    Ok(token)
}

/// Returns the stored token, or `None` when the file must be replaced.
fn read_token(file: &std::fs::File) -> io::Result<Option<String>> {
    use std::io::Read;

    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular token file of at most 4 KiB",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions and cannot fail.
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "token file is owned by another user",
            ));
        }
    }
    let mut raw = String::new();
    file.take(4096).read_to_string(&mut raw)?;
    let token = raw.trim();
    if token.is_empty() {
        return Ok(None);
    }
    if token.len() < MIN_TOKEN_CHARS || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "token file needs a single token of at least 32 characters; delete it to regenerate",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            eprintln!("warning: daemon token was accessible to other users; rotating it");
            return Ok(None);
        }
    }
    Ok(Some(token.to_owned()))
}

/// Writes through a private temporary file, so no reader sees a partial token.
fn write_token(path: &Path, token: &str) -> io::Result<()> {
    use std::io::Write;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let mut name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "token path has no file name"))?
        .to_os_string();
    name.push(format!(".{}.tmp", hex::encode(suffix)));
    let temp = path.with_file_name(name);

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options
        .open(&temp)
        .and_then(|mut file| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(token.as_bytes())
        })
        .and_then(|()| std::fs::rename(&temp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written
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

/// Splits a Host value into name and port; `None` rejects text after `]`.
fn split_host_port(host: &str) -> Option<(&str, Option<&str>)> {
    if host.starts_with('[') {
        let (name, tail) = host.split_at(host.find(']')? + 1);
        if tail.is_empty() {
            return Some((name, None));
        }
        return tail.strip_prefix(':').map(|port| (name, Some(port)));
    }
    match host.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') => Some((name, Some(port))),
        _ => Some((host, None)),
    }
}

fn host_allowed(host: &str, port: u16) -> bool {
    let Some((name, port_part)) = split_host_port(host.trim()) else {
        return false;
    };
    // `u16::from_str` accepts a leading `+`, which is not a valid port.
    if let Some(p) = port_part
        && (!p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>() != Ok(port))
    {
        return false;
    }
    matches!(
        name.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1" | "[::1]"
    )
}

async fn edge_guard(state: &DaemonState, req: Request, next: Next) -> Response {
    let mut response = admit(state, req, next).await;
    // One request per connection, so every request gets the header deadline.
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

fn reject(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({"error": error}))).into_response()
}

fn authorized(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| token_eq(t, token))
}

async fn admit(state: &DaemonState, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let host_ok = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| host_allowed(h, state.port));
    if !host_ok || headers.contains_key(header::ORIGIN) {
        return reject(StatusCode::FORBIDDEN, "forbidden");
    }
    // Reads carry no body; all else authenticates before any byte is buffered.
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        return next.run(req).await;
    }
    if !authorized(headers, &state.token) {
        return reject(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Ok(_permit) = state.permits.try_acquire() else {
        return reject(StatusCode::SERVICE_UNAVAILABLE, "server busy");
    };
    state.touch();
    let (parts, body) = req.into_parts();
    let read = axum::body::to_bytes(body, MAX_MCP_BODY_BYTES + 4096);
    let body = match tokio::time::timeout(state.body_timeout, read).await {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return reject(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"),
        Err(_) => return reject(StatusCode::REQUEST_TIMEOUT, "request body timed out"),
    };
    let response = next.run(Request::from_parts(parts, Body::from(body))).await;
    state.touch();
    response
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

async fn mcp_post(State(state): State<Arc<DaemonState>>, body: Bytes) -> Response {
    if body.len() > MAX_MCP_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "payload too large"})),
        )
            .into_response();
    }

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
                if let Some(resp) = handle_request(&state.engine, item).await {
                    out.push(resp);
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

/// Serves until `shutdown` resolves, then drains for at most `grace`.
///
/// Connections that have not sent complete headers within `header_timeout`
/// are dropped.
pub async fn serve<F>(
    listener: TcpListener,
    router: Router,
    header_timeout: Duration,
    grace: Duration,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = GuardedListener {
        inner: listener,
        header_timeout,
    };
    let (stopping, stopped) = oneshot::channel();
    let server = axum::serve(listener, router).with_graceful_shutdown(async move {
        shutdown.await;
        let _ = stopping.send(());
    });
    let deadline = async move {
        if stopped.await.is_err() {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(grace).await;
    };
    tokio::select! {
        result = server.into_future() => result,
        () = deadline => {
            eprintln!("mekiki daemon: shutdown deadline reached; abandoning open connections");
            Ok(())
        }
    }
}

// `axum::serve` installs no hyper timer, so the header deadline lives on the IO.
struct GuardedListener {
    inner: TcpListener,
    header_timeout: Duration,
}

impl axum::serve::Listener for GuardedListener {
    type Io = HeaderDeadline<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (io, addr) = axum::serve::Listener::accept(&mut self.inner).await;
        let pending = Some((
            Box::pin(tokio::time::sleep(self.header_timeout)),
            HeadScan::default(),
        ));
        (HeaderDeadline { io, pending }, addr)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Finds the blank line that ends the first request head.
#[derive(Default)]
struct HeadScan {
    prefix: [u8; 4],
    prefix_len: usize,
    at_line_start: bool,
}

impl HeadScan {
    /// Returns `true` once the head is complete; errors on an HTTP/2 preface.
    fn feed(&mut self, bytes: &[u8]) -> io::Result<bool> {
        for &b in bytes {
            // Parsers skip blank lines ahead of the request line.
            if self.prefix_len == 0 && matches!(b, b'\r' | b'\n') {
                continue;
            }
            if self.prefix_len < self.prefix.len() {
                self.prefix[self.prefix_len] = b;
                self.prefix_len += 1;
                // HTTP/2 would multiplex past the one-request-per-connection rule.
                if &self.prefix == b"PRI " {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP/2 is not supported",
                    ));
                }
            }
            match b {
                b'\n' if self.at_line_start => return Ok(true),
                b'\n' => self.at_line_start = true,
                b'\r' => {}
                _ => self.at_line_start = false,
            }
        }
        Ok(false)
    }
}

struct HeaderDeadline<S> {
    io: S,
    /// Cleared once the request head has arrived.
    pending: Option<(Pin<Box<Sleep>>, HeadScan)>,
}

impl<S: AsyncRead + Unpin> AsyncRead for HeaderDeadline<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some((deadline, _)) = &mut this.pending
            && deadline.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request headers timed out",
            )));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.io).poll_read(cx, buf))?;
        if let Some((_, scan)) = &mut this.pending
            && scan.feed(&buf.filled()[before..])?
        {
            this.pending = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HeaderDeadline<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_header_rejects_text_around_the_bracketed_address() {
        for host in ["[::1]", "[::1]:80", "::1", "localhost", "127.0.0.1:80"] {
            assert!(host_allowed(host, 80), "{host}");
        }
        for host in [
            "[::1]evil.com",
            "[::1].evil.com:80",
            "[::1]:",
            "[::1]:+80",
            "[::1]:81",
            "[::1",
            "localhost:",
            "evil.com",
        ] {
            assert!(!host_allowed(host, 80), "{host}");
        }
    }

    #[test]
    fn head_scan_completes_only_at_the_blank_line() {
        let mut scan = HeadScan::default();
        assert!(
            !scan
                .feed(b"\r\n\r\nPOST /mcp HTTP/1.1\r\nHost: a\r\n")
                .unwrap()
        );
        assert!(scan.feed(b"\r\n").unwrap());
        assert!(HeadScan::default().feed(b"GET / HTTP/1.1\n\n").unwrap());
        let mut split = HeadScan::default();
        assert!(!split.feed(b"PR").unwrap());
        assert!(split.feed(b"I * HTTP/2.0\r\n\r\n").is_err());
    }
}
