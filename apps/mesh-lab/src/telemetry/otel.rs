//! Optional OpenTelemetry/OTLP export of the fixed-dimension registry.
//!
//! Only compiled with the `otel` Cargo feature. This module never installs a global provider,
//! never opens a listening socket and never picks a default Collector: the Runtime creates one
//! [`Exporter`] for an explicitly configured `mode=otel` endpoint, and drops it to stop.
//!
//! Every instrument is an observable instrument whose callback reads one immutable
//! [`Snapshot`]: the fixed counters, the fixed gauges, the eight drop reasons, the eight claim
//! states, the five mapping failure reasons, the four lookup buckets, the four transports and the
//! two local histograms. No Node, IP, Path, Session, Op, Token, endpoint or header value ever
//! becomes an attribute, and the collection thread takes no Node lock, reads no file, probes no
//! system interface and opens no connection of its own.
//!
//! Bounds: 57 instruments, with at most nine attribute values each, are fixed at startup, so
//! the SDK pipeline cardinality cannot grow with traffic, peers or paths. The single
//! periodic-reader thread is the only queue and it exports the current snapshot once per
//! interval; a refused or slow Collector therefore costs one bounded HTTP attempt per cycle and
//! never accumulates a backlog.

use crate::telemetry::{
    BOUNDS_US, CLAIM_STATES, Counter, DropReason, Gauge, HistogramKind, LookupSize, MappingFailure,
    Registry, Snapshot, TransportSnapshot,
};
use opentelemetry::{KeyValue, metrics::MeterProvider};
use opentelemetry_otlp::{MetricExporter, RetryPolicy, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::{
    Resource,
    metrics::{PeriodicReader, SdkMeterProvider},
};
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Instrumentation scope shared by every exported metric.
const METER: &str = "mesh-lab";
/// Static resource attributes; environment resource detectors are deliberately not loaded.
const SERVICE_NAME: &str = "mesh-lab";
const COMPONENT: &str = "mesh-lab/telemetry";
/// One HTTP attempt per export cycle, so a dead Collector cannot stall the reader thread.
const EXPORT_TIMEOUT: Duration = Duration::from_millis(200);
const EXPORT_INTERVAL: Duration = Duration::from_secs(1);
/// Longest accepted endpoint; anything longer is rejected before the SDK sees it.
const ENDPOINT_MAX: usize = 2048;
const METRICS_PATH: &str = "/v1/metrics";
/// Transport attribute values, in `Snapshot::transports` order.
const TRANSPORTS: [&str; 4] = ["udp4", "udp6", "tcp4", "tcp6"];
const TRANSPORT_FIELDS: [&str; 4] = ["tx_packets", "tx_bytes", "rx_packets", "rx_bytes"];
/// Claim states have no registry gauge of their own, so they share one fixed gauge.
const CLAIM_METRIC: &str = "mesh_claim_states";

/// Owns the SDK meter provider and its single periodic reader thread.
pub struct Exporter {
    provider: SdkMeterProvider,
    stopped: bool,
}

impl Exporter {
    /// Builds the real SDK/OTLP pipeline that pushes snapshots of `registry` to `endpoint`.
    ///
    /// `endpoint` must be a plain `http://` base: userinfo, query, fragment, control characters,
    /// an empty host and anything longer than [`ENDPOINT_MAX`] are rejected here, before any SDK
    /// call, so a credential-bearing URI cannot reach third-party diagnostics. A base endpoint
    /// gets `/v1/metrics` appended; an explicit path is used verbatim.
    ///
    /// The build only parses configuration and spawns the reader thread; it does not connect.
    pub fn start(registry: Arc<Registry>, endpoint: &str) -> mesh_core::Result<Self> {
        let endpoint = endpoint_url(endpoint)?;
        // A real OTLP/HTTP protobuf exporter: 200 ms per attempt, no retry, no compression.
        let exporter = MetricExporter::builder()
            .with_http()
            .with_endpoint(endpoint.as_str())
            .with_timeout(EXPORT_TIMEOUT)
            .with_retry_policy(RetryPolicy::disabled())
            .build()
            .map_err(|_| mesh_core::Error::Invalid("OTEL_BUILD_FAILED"))?;
        let reader = PeriodicReader::builder(exporter)
            .with_interval(EXPORT_INTERVAL)
            .build();
        let resource = Resource::builder_empty()
            .with_service_name(SERVICE_NAME)
            .with_attribute(KeyValue::new("component", COMPONENT))
            .build();
        let provider = SdkMeterProvider::builder()
            .with_resource(resource)
            .with_reader(reader)
            .build();
        let source = Source::new(registry);
        let meter = provider.meter(METER);
        // The returned async handles are markers: the callback registration lives in the
        // provider's pipelines, so no handle needs to be held alive.
        for (index, counter) in Counter::ALL.iter().enumerate() {
            let source = source.clone();
            meter
                .u64_observable_counter(counter.name())
                .with_callback(move |observer| {
                    observer.observe(source.snapshot().counters[index], &[]);
                })
                .build();
        }
        for (index, gauge) in Gauge::ALL.iter().enumerate() {
            let source = source.clone();
            meter
                .u64_observable_gauge(gauge.name())
                .with_callback(move |observer| {
                    observer.observe(source.snapshot().gauges[index], &[]);
                })
                .build();
        }
        let drops = source.clone();
        meter
            .u64_observable_counter("mesh_drop_total")
            .with_callback(move |observer| {
                let snapshot = drops.snapshot();
                for (index, reason) in DropReason::ALL.iter().enumerate() {
                    observer.observe(
                        snapshot.drops[index],
                        &[KeyValue::new("reason", reason.name())],
                    );
                }
            })
            .build();
        let mapping = source.clone();
        meter
            .u64_observable_counter("mesh_port_mapping_failures_total")
            .with_callback(move |observer| {
                let snapshot = mapping.snapshot();
                for (index, reason) in MappingFailure::ALL.iter().enumerate() {
                    observer.observe(
                        snapshot.mapping_failures[index],
                        &[KeyValue::new("reason", reason.name())],
                    );
                }
            })
            .build();
        let lookups = source.clone();
        meter
            .u64_observable_counter("mesh_dht_lookup_results_total")
            .with_callback(move |observer| {
                let snapshot = lookups.snapshot();
                for (index, size) in LookupSize::ALL.iter().enumerate() {
                    observer.observe(
                        snapshot.lookup_results[index],
                        &[KeyValue::new("bucket", size.name())],
                    );
                }
            })
            .build();
        let claims = source.clone();
        meter
            .u64_observable_gauge(CLAIM_METRIC)
            .with_callback(move |observer| {
                let snapshot = claims.snapshot();
                for (index, state) in CLAIM_STATES.iter().enumerate() {
                    observer.observe(snapshot.claims[index], &[KeyValue::new("state", *state)]);
                }
            })
            .build();
        for (field, name) in TRANSPORT_FIELDS.iter().enumerate() {
            let source = source.clone();
            meter
                .u64_observable_counter(format!("mesh_transport_{name}_total"))
                .with_callback(move |observer| {
                    let snapshot = source.snapshot();
                    for (index, transport) in TRANSPORTS.iter().enumerate() {
                        observer.observe(
                            transport_value(&snapshot.transports[index], field),
                            &[KeyValue::new("transport", *transport)],
                        );
                    }
                })
                .build();
        }
        // Explicit cumulative bucket gauges, not SDK-native histograms: the base name is the
        // registry's fixed histogram name and every value is in microseconds.
        let labels = Arc::new(bucket_labels());
        for (index, kind) in HistogramKind::ALL.iter().enumerate() {
            let base = kind.name();
            let buckets = source.clone();
            let buckets_labels = labels.clone();
            meter
                .u64_observable_gauge(format!("{base}_bucket"))
                .with_callback(move |observer| {
                    let snapshot = buckets.snapshot();
                    let mut cumulative = 0u64;
                    for (bound, label) in buckets_labels.iter().enumerate() {
                        if let Some(count) = snapshot.histograms[index].buckets.get(bound) {
                            cumulative = cumulative.saturating_add(*count);
                        }
                        observer.observe(cumulative, std::slice::from_ref(label));
                    }
                })
                .build();
            let counted = source.clone();
            meter
                .u64_observable_gauge(format!("{base}_count"))
                .with_callback(move |observer| {
                    observer.observe(counted.snapshot().histograms[index].count, &[]);
                })
                .build();
            let summed = source.clone();
            meter
                .u64_observable_gauge(format!("{base}_sum"))
                .with_unit("us")
                .with_callback(move |observer| {
                    observer.observe(summed.snapshot().histograms[index].sum_us, &[]);
                })
                .build();
        }
        Ok(Self {
            provider,
            stopped: false,
        })
    }

    /// Exports one cycle now. Manual diagnostics and tests only, never on the poll path.
    ///
    /// Waits for one reader collection and one HTTP attempt; the attempt is bounded by
    /// [`EXPORT_TIMEOUT`] and by the disabled retry policy, so it sends at most one request.
    /// The SDK force-flush response wait itself has no timeout; the HTTP client supplies it.
    pub fn flush(&self) -> mesh_core::Result<()> {
        self.provider
            .force_flush()
            .map_err(|_| mesh_core::Error::Invalid("OTEL_FLUSH_FAILED"))
    }

    /// Stops the reader, performs the final export and releases the exporter; repeat calls are
    /// no-ops.
    ///
    /// The SDK's own bound applies: `SdkMeterProvider::shutdown` waits for the reader response
    /// with a fixed 5 s `recv_timeout` and the reader ignores any shorter timeout passed in. A
    /// 200 ms export normally finishes far sooner, but 5 s is the honest upper bound.
    pub fn shutdown(&mut self) -> mesh_core::Result<()> {
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;
        self.provider
            .shutdown()
            .map_err(|_| mesh_core::Error::Invalid("OTEL_SHUTDOWN_FAILED"))
    }
}

impl Drop for Exporter {
    fn drop(&mut self) {
        // At most one bounded shutdown. The error is dropped, never printed: SDK and HTTP errors
        // may echo the endpoint or request metadata.
        let _ = self.shutdown();
    }
}

/// One immutable read of the registry, plus the timestamps the snapshot format asks for.
#[derive(Clone)]
struct Source {
    registry: Arc<Registry>,
    wall: u64,
    started: Instant,
}

impl Source {
    fn new(registry: Arc<Registry>) -> Self {
        // The wall clock is read once, outside the collection callback.
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        Self {
            registry,
            wall,
            started: Instant::now(),
        }
    }

    fn snapshot(&self) -> Snapshot {
        let elapsed = self.started.elapsed();
        self.registry.snapshot(
            self.wall.saturating_add(elapsed.as_secs()),
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        )
    }
}

/// Validates an explicit Collector endpoint and appends the OTLP/HTTP metrics path.
fn endpoint_url(endpoint: &str) -> mesh_core::Result<String> {
    let rest = endpoint
        .strip_prefix("http://")
        .ok_or(mesh_core::Error::Invalid("OTEL_BAD_ENDPOINT"))?;
    let rejected = endpoint.len() > ENDPOINT_MAX
        || endpoint.bytes().any(|byte| {
            byte.is_ascii_control() || byte == b' ' || byte == b'@' || byte == b'?' || byte == b'#'
        });
    if rejected {
        return Err(mesh_core::Error::Invalid("OTEL_BAD_ENDPOINT"));
    }
    let (authority, path) = match rest.find('/') {
        Some(index) => rest.split_at(index),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.starts_with(':') {
        return Err(mesh_core::Error::Invalid("OTEL_BAD_ENDPOINT"));
    }
    let path = if path.is_empty() || path == "/" {
        METRICS_PATH
    } else {
        path
    };
    Ok(format!("http://{authority}{path}"))
}

/// One transport counter by field index, so all four fields share the same four names.
fn transport_value(transport: &TransportSnapshot, field: usize) -> u64 {
    match field {
        0 => transport.tx_packets,
        1 => transport.tx_bytes,
        2 => transport.rx_packets,
        _ => transport.rx_bytes,
    }
}

/// Fixed `le` attribute values: one per registry bound plus the overflow bucket.
fn bucket_labels() -> Vec<KeyValue> {
    let mut labels: Vec<KeyValue> = BOUNDS_US
        .iter()
        .map(|bound| KeyValue::new("le", bound.to_string()))
        .collect();
    labels.push(KeyValue::new("le", "+Inf"));
    labels
}

/// Instrument count of one exporter; a new fixed dimension must revisit this total.
#[cfg(test)]
const INSTRUMENTS: usize = Counter::COUNT
    + Gauge::COUNT
    // One each for the drop reasons, claim states, mapping failures and lookup buckets.
    + 4
    + TRANSPORT_FIELDS.len()
    + 3 * HistogramKind::COUNT;

#[cfg(test)]
mod tests;
