use super::handle_jsonrpc_line;
use crate::engine::Engine;
use std::io::{BufRead, Write};
use std::thread;
use tokio::sync::mpsc;

/// Maximum accepted JSON-RPC line length: 1 MiB.
const MAX_LINE_BYTES: usize = 1_048_576;

/// Lines queued in each direction; a full queue stalls the producer so a
/// flooding client cannot grow memory.
const QUEUE_DEPTH: usize = 8;

/// JSON-RPC error returned for lines above the cap. Rejected up front
/// without buffering or parsing the oversized payload.
const OVERSIZED_LINE_ERROR: &str = concat!(
    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"#,
    r#""message":"invalid request: line exceeds 1 MiB limit"}}"#
);

enum Incoming {
    Line(String),
    Oversized,
}

enum BoundedLine {
    Eof,
    Line(String),
    Oversized,
}

/// Read one newline-terminated line, never buffering more than `max`
/// bytes. An over-long line is consumed through its terminating newline and
/// reported as `Oversized` instead of exhausting memory.
fn read_bounded_line<R: BufRead + ?Sized>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<BoundedLine> {
    let mut buf: Vec<u8> = Vec::new();
    let mut overflow = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Ok(if overflow {
                BoundedLine::Oversized
            } else if buf.is_empty() {
                BoundedLine::Eof
            } else {
                BoundedLine::Line(String::from_utf8_lossy(&buf).trim_end().to_owned())
            });
        }
        match available.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                if !overflow && buf.len() + pos > max {
                    overflow = true;
                }
                if !overflow {
                    buf.extend_from_slice(&available[..pos]);
                }
                reader.consume(pos + 1);
                return Ok(if overflow {
                    BoundedLine::Oversized
                } else {
                    BoundedLine::Line(String::from_utf8_lossy(&buf).trim_end().to_owned())
                });
            }
            None => {
                let n = available.len();
                if !overflow && buf.len() + n > max {
                    overflow = true;
                }
                if !overflow {
                    buf.extend_from_slice(available);
                }
                reader.consume(n);
            }
        }
    }
}

/// MCP stdio transport. JSON-RPC messages are exchanged one JSON object per
/// line on stdin/stdout, with each line capped at [`MAX_LINE_BYTES`].
/// stdout carries protocol traffic only; all diagnostics must go to stderr.
pub async fn run_stdio(engine: Engine) {
    let (line_tx, mut line_rx) = mpsc::channel::<Incoming>(QUEUE_DEPTH);
    let (resp_tx, mut resp_rx) = mpsc::channel::<String>(QUEUE_DEPTH);

    thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut lock = stdin.lock();
        loop {
            match read_bounded_line(&mut lock, MAX_LINE_BYTES) {
                Ok(BoundedLine::Eof) | Err(_) => break,
                Ok(BoundedLine::Line(line)) => {
                    if !line.is_empty() && line_tx.blocking_send(Incoming::Line(line)).is_err() {
                        break;
                    }
                }
                Ok(BoundedLine::Oversized) => {
                    if line_tx.blocking_send(Incoming::Oversized).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let writer = thread::spawn(move || {
        let mut out = std::io::stdout().lock();
        while let Some(line) = resp_rx.blocking_recv() {
            if out.write_all(line.as_bytes()).is_err()
                || out.write_all(b"\n").is_err()
                || out.flush().is_err()
            {
                break;
            }
        }
    });

    while let Some(incoming) = line_rx.recv().await {
        let response = match incoming {
            Incoming::Line(line) => handle_jsonrpc_line(&engine, &line)
                .await
                .and_then(|resp| serde_json::to_string(&resp).ok()),
            Incoming::Oversized => Some(OVERSIZED_LINE_ERROR.to_owned()),
        };
        if let Some(text) = response
            && resp_tx.send(text).await.is_err()
        {
            break;
        }
    }
    drop(resp_tx);
    let _ = writer.join();
}
