use super::handle_jsonrpc_line;
use crate::engine::Engine;
use std::io::Write;
use std::thread;
use tokio::sync::mpsc;

/// MCP stdio transport. JSON-RPC messages are exchanged one JSON object per
/// line on stdin/stdout. stdout carries protocol traffic only; all
/// diagnostics must go to stderr.
pub async fn run_stdio(engine: Engine) {
    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();
    let (resp_tx, mut resp_rx) = mpsc::unbounded_channel::<String>();

    thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut lock = stdin.lock();
        let mut buf = String::new();
        loop {
            buf.clear();
            match std::io::BufRead::read_line(&mut lock, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let line = buf.trim_end().to_owned();
                    if !line.is_empty() && line_tx.send(line).is_err() {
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

    while let Some(line) = line_rx.recv().await {
        if let Some(resp) = handle_jsonrpc_line(&engine, &line).await
            && let Ok(text) = serde_json::to_string(&resp)
        {
            let _ = resp_tx.send(text);
        }
    }
    drop(resp_tx);
    let _ = writer.join();
}
