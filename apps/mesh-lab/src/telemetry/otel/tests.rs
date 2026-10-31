//! Bounded checks for the optional OTLP exporter: endpoint rules, one real OTLP request to a
//! loopback listener, and a refused Collector that must not touch the registry.

use super::{Exporter, INSTRUMENTS, endpoint_url};
use crate::telemetry::{Counter, Registry};
use std::{
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[test]
fn instrument_cardinality_is_fixed() {
    assert_eq!(INSTRUMENTS, 62);
    assert_eq!(
        Counter::PortMappingEnableAttempts.name(),
        "mesh_port_mapping_enable_attempts_total"
    );
    assert_eq!(
        Counter::PortMappingEnableAccepted.name(),
        "mesh_port_mapping_enable_accepted_total"
    );
}

#[test]
fn endpoint_rules() {
    assert_eq!(
        endpoint_url("http://127.0.0.1:4318").unwrap(),
        "http://127.0.0.1:4318/v1/metrics"
    );
    assert_eq!(
        endpoint_url("http://127.0.0.1:4318/").unwrap(),
        "http://127.0.0.1:4318/v1/metrics"
    );
    // An explicit path is the caller's own choice and is kept verbatim.
    assert_eq!(
        endpoint_url("http://collector:4318/otlp/v1/metrics").unwrap(),
        "http://collector:4318/otlp/v1/metrics"
    );
    for rejected in [
        "",
        "https://127.0.0.1:4318",
        "http://user:secret@127.0.0.1:4318",
        "http://127.0.0.1:4318/?token=x",
        "http://127.0.0.1:4318/#fragment",
        "http://",
        "http:///v1/metrics",
        "http://:4318/v1/metrics",
        "http://127.0.0.1:4318/v1 metrics",
        "http://127.0.0.1:4318/\u{7}",
    ] {
        assert!(
            matches!(
                endpoint_url(rejected),
                Err(mesh_core::Error::Invalid("OTEL_BAD_ENDPOINT"))
            ),
            "{rejected:?} must be rejected"
        );
    }
    assert!(
        matches!(
            endpoint_url(&format!("http://127.0.0.1:4318/{}", "a".repeat(2048))),
            Err(mesh_core::Error::Invalid("OTEL_BAD_ENDPOINT"))
        ),
        "oversized endpoints must be rejected"
    );
    // A rejected endpoint never reaches the SDK build, so the endpoint code comes back first.
    assert!(matches!(
        Exporter::start(Arc::new(Registry::new(true)), "https://127.0.0.1:1"),
        Err(mesh_core::Error::Invalid("OTEL_BAD_ENDPOINT"))
    ));
}

#[test]
fn exports_one_real_otlp_request() {
    let registry = Arc::new(Registry::new(true));
    registry.add(Counter::PacketsSent, 1);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let server = std::thread::spawn({
        let stop = stop.clone();
        move || serve(listener, &stop)
    });
    let mut exporter = Exporter::start(registry.clone(), &endpoint).unwrap();
    let flushed = exporter.flush();
    // The shutdown cycle exports once more, so the collector must still answer it.
    let started = Instant::now();
    let stopped = exporter.shutdown();
    let shutdown_elapsed = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    let request = server.join().unwrap();
    assert!(
        flushed.is_ok(),
        "the flush must reach the loopback collector"
    );
    assert!(stopped.is_ok(), "the final export must reach the collector");
    // The SDK bound is 5 s; the assertion keeps a wide hardware margin on purpose.
    assert!(shutdown_elapsed < Duration::from_secs(30));
    assert!(exporter.shutdown().is_ok(), "shutdown stays idempotent");
    assert!(exporter.flush().is_err(), "no cycle may run after shutdown");
    let (head, body) = request.expect("the collector received no request");
    // An empty collection skips the HTTP export entirely, so a request proves that the
    // observable instruments are registered and observed.
    assert!(head.starts_with("post /v1/metrics "), "{head}");
    assert!(head.contains("application/x-protobuf"), "{head}");
    assert!(body > 0, "the OTLP body must not be empty");
    // Exporting is read-only for the registry.
    registry.add(Counter::PacketsSent, 2);
    assert_eq!(
        registry.snapshot(0, 0).counters[Counter::PacketsSent as usize],
        3
    );
}

#[test]
fn unreachable_collector_keeps_registry_and_bounded_shutdown() {
    let registry = Arc::new(Registry::new(true));
    registry.add(Counter::BytesSent, 7);
    // Bind and immediately drop, so the loopback port is refused rather than served.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let mut exporter = Exporter::start(registry.clone(), &endpoint).unwrap();
    assert!(matches!(
        exporter.flush(),
        Err(mesh_core::Error::Invalid("OTEL_FLUSH_FAILED"))
    ));
    registry.add(Counter::BytesSent, 1);
    assert_eq!(
        registry.snapshot(0, 0).counters[Counter::BytesSent as usize],
        8
    );
    let started = Instant::now();
    let shutdown = exporter.shutdown();
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(exporter.shutdown().is_ok(), "shutdown stays idempotent");
    if let Err(error) = shutdown {
        assert!(matches!(
            error,
            mesh_core::Error::Invalid("OTEL_SHUTDOWN_FAILED")
        ));
    }
}

/// Answers Collector connections until `stop`, keeping the first request only.
///
/// The listener is non-blocking with a hard deadline, so a stray periodic export that lands
/// before the manual flush can neither hang the test nor replace the first request.
fn serve(listener: TcpListener, stop: &AtomicBool) -> Option<(String, usize)> {
    listener
        .set_nonblocking(true)
        .expect("listener stays usable");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = None;
    while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if let Some(request) = exchange(&mut stream)
                    && seen.is_none()
                {
                    seen = Some(request);
                }
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => break,
        }
    }
    seen
}

/// Reads one HTTP/1.1 request and answers it, returning the lowercased head and body length.
fn exchange(stream: &mut TcpStream) -> Option<(String, usize)> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut received = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        received.extend_from_slice(&chunk[..read]);
        // The delimiter is ASCII and precedes the body, so the lossy index is the byte index.
        if let Some(position) = String::from_utf8_lossy(&received).find("\r\n\r\n") {
            break position + 4;
        }
    };
    let head = String::from_utf8_lossy(&received[..head_end]).to_ascii_lowercase();
    let length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))?
        .trim()
        .parse()
        .ok()?;
    while received.len() < head_end + length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        received.extend_from_slice(&chunk[..read]);
    }
    stream
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
        .ok()?;
    Some((head, received.len().saturating_sub(head_end)))
}
