//! Guest 前台命令：限制每行长度和排队数量。
use bee_core::{Error, Result, RpcFailure};
use serde_json::Value;
use std::io::{BufRead, Read};
use tokio::sync::mpsc;
const MAX_JSON: usize = 64 * 1024;
pub(in crate::service) fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or(Error::Rpc(RpcFailure::InvalidArgument))
}
pub(in crate::service) fn keys(v: &Value, allowed: &[&str]) -> Result<()> {
    let o = v.as_object().ok_or(Error::Rpc(RpcFailure::InvalidArgument))?;
    if o.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(Error::Rpc(RpcFailure::InvalidArgument));
    }
    Ok(())
}
pub(super) fn commands() -> mpsc::Receiver<Option<Vec<u8>>> {
    let (tx, rx) = mpsc::channel(16);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        loop {
            let mut b = Vec::new();
            match input.by_ref().take(MAX_JSON as u64 + 1).read_until(b'\n', &mut b) {
                Ok(0) | Err(_) => {
                    let _ = tx.blocking_send(None);
                    break;
                }
                Ok(_) if b.len() > MAX_JSON => {
                    let _ = tx.blocking_send(None);
                    break;
                }
                Ok(_) => {
                    if tx.blocking_send(Some(b)).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}
