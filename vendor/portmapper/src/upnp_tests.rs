//! Deterministic UPnP lease negotiation against a fake SOAP responder.
//!
//! The responder is a plain loopback HTTP server that answers only the actions this crate sends
//! (`GetExternalIPAddress`, `AddPortMapping`, `AddAnyPortMapping`) and records the lease every
//! mapping request asked for. No SSDP, real IGD, public address or environment skip is involved.

use std::{collections::HashMap, sync::Mutex};

use igd_next::{AddAnyPortError, RequestError, aio::tokio::Tokio};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use super::*;
use crate::binding_tests::{
    bound_lo, next_request, pmp_address_response, pmp_map_response, request_guard, stub,
};

const SERVICE_TYPE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

/// External port the fake gateway grants, so it cannot be confused with the local one.
const EXTERNAL_PORT: u16 = 40_500;

/// Local port every mapping in this module asks for.
const LOCAL_PORT: u16 = 45_200;

/// The arguments an IGD advertises for the mapping actions.
///
/// `NewLeaseDuration` must be among them: the request would otherwise carry no lease at all.
fn arguments() -> Vec<String> {
    [
        "NewRemoteHost",
        "NewExternalPort",
        "NewProtocol",
        "NewInternalPort",
        "NewInternalClient",
        "NewEnabled",
        "NewPortMappingDescription",
        "NewLeaseDuration",
    ]
    .map(str::to_string)
    .to_vec()
}

/// What the fake gateway answers to a mapping request with a non-zero lease.
#[derive(Debug, Clone, Copy)]
enum Refusal {
    /// `725 OnlyPermanentLeasesSupported`, the answer RouterOS 7.24.4 gives.
    PermanentOnly,
    /// Another refusal, which must never become a permanent retry.
    Unauthorized,
    /// The gateway receives the request but never sends a response.
    Timeout,
    /// Accept mapping requests.
    Success,
    /// Close the connection without an HTTP response.
    Disconnect,
    /// Reject the first random port as occupied, then accept the retry.
    ConflictOnce,
    /// Require the external port to match the internal port on the first request.
    SamePortOnce,
}

/// One mapping request the fake gateway received.
#[derive(Debug, Clone)]
struct Seen {
    action: String,
    /// `NewLeaseDuration` the request asked for.
    lease: Option<u32>,
    ports: Option<(u16, u16)>,
}

// Existing request-sequence assertions check action and lease; port checks are explicit below.
impl PartialEq for Seen {
    fn eq(&self, other: &Self) -> bool {
        self.action == other.action && self.lease == other.lease
    }
}
impl Eq for Seen {}

/// Starts a fake IGD and returns it with the record of the mapping requests it received.
async fn fake_gateway(
    bound: Option<&GatewayBinding>,
    refusal: Refusal,
) -> (upnp::Gateway, Arc<Mutex<Vec<Seen>>>) {
    let (gateway, seen, _) = fake_gateway_with_queries(bound, refusal).await;
    (gateway, seen)
}

async fn fake_gateway_with_queries(
    bound: Option<&GatewayBinding>,
    refusal: Refusal,
) -> (upnp::Gateway, Arc<Mutex<Vec<Seen>>>, Arc<Mutex<usize>>) {
    let addr = bound.map_or(Ipv4Addr::LOCALHOST, |bound| bound.gateway_addr);
    let listener = TcpListener::bind((addr, 0))
        .await
        .expect("the fake gateway binds a loopback address");
    let addr = listener
        .local_addr()
        .expect("the fake gateway has an address");
    let seen: Arc<Mutex<Vec<Seen>>> = Default::default();
    let recorded = seen.clone();
    let queries = Arc::new(Mutex::new(0));
    let recorded_queries = queries.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let recorded = recorded.clone();
            let recorded_queries = recorded_queries.clone();
            tokio::spawn(async move { answer(stream, recorded, recorded_queries, refusal).await });
        }
    });

    let mut control_schema = HashMap::new();
    control_schema.insert("AddPortMapping".to_string(), arguments());
    control_schema.insert("AddAnyPortMapping".to_string(), arguments());
    control_schema.insert(
        "GetGenericPortMappingEntry".to_string(),
        vec!["NewPortMappingIndex".to_string()],
    );
    let gateway = upnp::Gateway {
        addr,
        root_url: "/".to_string(),
        control_url: "/ctl/IPConn".to_string(),
        control_schema_url: "/WANIPCn.xml".to_string(),
        control_schema,
        service_type: SERVICE_TYPE.to_string(),
        provider: Tokio,
        gateway_binding: bound.cloned(),
        request_guard: None,
    };
    (gateway, seen, queries)
}

/// Requests one mapping through the fake gateway, as a bound or unbound client would.
async fn map_with(
    bound: Option<&GatewayBinding>,
    gateway: upnp::Gateway,
    preferred_port: Option<NonZeroU16>,
) -> Result<upnp::Mapping, upnp::Error> {
    let guard = bound.map(|_| request_guard());
    upnp::Mapping::new(
        Protocol::Udp,
        bound.map_or(Ipv4Addr::LOCALHOST, |bound| bound.local_addr),
        NonZeroU16::new(LOCAL_PORT).expect("not zero"),
        Some(gateway),
        preferred_port,
        RequestContext {
            binding: bound,
            guard: guard.as_ref(),
        },
        "pm-test",
    )
    .await
}

/// Answers one HTTP request; the fake gateway speaks only the actions this crate sends.
async fn answer(
    mut stream: TcpStream,
    seen: Arc<Mutex<Vec<Seen>>>,
    queries: Arc<Mutex<usize>>,
    refusal: Refusal,
) {
    let Some(request) = read_request(&mut stream).await else {
        return;
    };
    let action = header(&request.head, "soapaction")
        .and_then(|value| value.rsplit('#').next())
        .map(|action| action.trim_matches('"').to_string())
        .unwrap_or_default();
    if action == "GetGenericPortMappingEntry" {
        *queries.lock().expect("the query record is not poisoned") += 1;
    }
    let lease =
        field(&request.body, "NewLeaseDuration").and_then(|value| value.parse::<u32>().ok());
    let mapping_request = matches!(action.as_str(), "AddPortMapping" | "AddAnyPortMapping");
    let request_number = if mapping_request {
        let mut seen = seen.lock().expect("the record is not poisoned");
        seen.push(Seen {
            action: action.clone(),
            lease,
            ports: field(&request.body, "NewExternalPort")
                .and_then(|value| value.parse().ok())
                .zip(field(&request.body, "NewInternalPort").and_then(|value| value.parse().ok())),
        });
        seen.len()
    } else {
        0
    };
    if mapping_request && matches!(refusal, Refusal::Disconnect) {
        return;
    }
    if matches!(action.as_str(), "AddPortMapping" | "AddAnyPortMapping")
        && matches!(refusal, Refusal::Timeout)
    {
        std::future::pending::<()>().await;
    }
    let (status, body) = match action.as_str() {
        "GetExternalIPAddress" => ok(
            "GetExternalIPAddressResponse",
            "<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>",
        ),
        "GetGenericPortMappingEntry" => ok(
            "GetGenericPortMappingEntryResponse",
            &format!(
                "<NewRemoteHost></NewRemoteHost><NewExternalPort>{EXTERNAL_PORT}</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>{LOCAL_PORT}</NewInternalPort><NewInternalClient>127.0.0.72</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>pm-test</NewPortMappingDescription><NewLeaseDuration>7200</NewLeaseDuration>"
            ),
        ),
        // a zero lease is exactly what a gateway that demands a permanent one accepts
        "AddPortMapping" | "AddAnyPortMapping" if lease == Some(0) => {
            if action == "AddAnyPortMapping" {
                ok(
                    "AddAnyPortMappingResponse",
                    &format!("<NewReservedPort>{EXTERNAL_PORT}</NewReservedPort>"),
                )
            } else {
                ok("AddPortMappingResponse", "")
            }
        }
        "AddPortMapping" | "AddAnyPortMapping" => match refusal {
            Refusal::PermanentOnly => fault(725, "OnlyPermanentLeasesSupported"),
            Refusal::Unauthorized => fault(606, "Action not authorized"),
            Refusal::Timeout | Refusal::Disconnect => unreachable!("no response"),
            Refusal::ConflictOnce if request_number == 1 => fault(718, "ConflictInMappingEntry"),
            Refusal::SamePortOnce if request_number == 1 => fault(724, "SamePortValuesRequired"),
            Refusal::Success | Refusal::ConflictOnce | Refusal::SamePortOnce => {
                if action == "AddAnyPortMapping" {
                    ok(
                        "AddAnyPortMappingResponse",
                        &format!("<NewReservedPort>{EXTERNAL_PORT}</NewReservedPort>"),
                    )
                } else {
                    ok("AddPortMappingResponse", "")
                }
            }
        },
        _ => fault(401, "Invalid Action"),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// One HTTP request: the header block and the body its `Content-Length` announces.
struct Request {
    head: String,
    body: String,
}

async fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..read]);
        let Some(end) = buf.windows(4).position(|window| window == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        let length = header(&head, "content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or_default();
        if buf.len() >= end + 4 + length {
            let body = String::from_utf8_lossy(&buf[end + 4..end + 4 + length]).into_owned();
            return Some(Request { head, body });
        }
    }
}

/// Value of one header line, matched case-insensitively.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

/// Text content of the one element `name` of a SOAP body.
fn field<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    Some(&body[start..end])
}

fn envelope(inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\" xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>{inner}</s:Body></s:Envelope>"
    )
}

fn ok(action: &str, fields: &str) -> (&'static str, String) {
    (
        "200 OK",
        envelope(&format!(
            "<u:{action} xmlns:u=\"{SERVICE_TYPE}\">{fields}</u:{action}>"
        )),
    )
}

fn fault(code: u16, description: &str) -> (&'static str, String) {
    (
        "500 Internal Server Error",
        envelope(&format!(
            "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>{code}</errorCode><errorDescription>{description}</errorDescription></UPnPError></detail></s:Fault>"
        )),
    )
}

fn assert_internal_ports(seen: &Mutex<Vec<Seen>>) {
    for request in seen.lock().expect("the record is not poisoned").iter() {
        assert_eq!(
            request.ports.expect("mapping ports are present").1,
            LOCAL_PORT
        );
    }
}

/// A bounded lease that the gateway refuses must stay a failure: no permanent request is made.
#[tokio::test]
async fn a_refused_bounded_lease_fails_once() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 61), Ipv4Addr::new(127, 0, 0, 62));
    let (gateway, seen) = fake_gateway(Some(&bound), Refusal::PermanentOnly).await;

    let err = map_with(Some(&bound), gateway, None)
        .await
        .expect_err("a bounded lease stays a failure");
    assert!(
        matches!(
            &err,
            upnp::Error::AddAnyPort {
                source: AddAnyPortError::RequestError(RequestError::ErrorCode(725, _)),
                ..
            }
        ),
        "the gateway's 725 refusal is kept as the cause: {err:?}"
    );
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![Seen {
            action: "AddAnyPortMapping".to_string(),
            lease: Some(7200),
            ports: None,
        }],
        "the default attempts the bounded lease exactly once"
    );
    assert_internal_ports(&seen);
}

/// A preferred port refusal falls back only to another bounded request.
#[tokio::test]
async fn a_preferred_port_refusal_never_asks_for_a_permanent_lease() {
    let (gateway, seen) = fake_gateway(None, Refusal::PermanentOnly).await;
    let preferred = NonZeroU16::new(40_600).expect("not zero");
    let err = map_with(None, gateway, Some(preferred))
        .await
        .expect_err("725 remains a failure");
    assert!(matches!(
        &err,
        upnp::Error::AddAnyPort {
            source: AddAnyPortError::RequestError(RequestError::ErrorCode(725, _)),
            ..
        }
    ));
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(7200),
                ports: None,
            },
            Seen {
                action: "AddAnyPortMapping".to_string(),
                lease: Some(7200),
                ports: None,
            },
        ]
    );
    assert_internal_ports(&seen);
    assert_eq!(
        seen.lock().unwrap()[0].ports,
        Some((preferred.get(), LOCAL_PORT))
    );
}

/// Other refusals also remain failures.
#[tokio::test]
async fn another_refusal_never_asks_for_a_permanent_lease() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 67), Ipv4Addr::new(127, 0, 0, 68));
    let (gateway, seen) = fake_gateway(Some(&bound), Refusal::Unauthorized).await;

    let err = map_with(Some(&bound), gateway, None)
        .await
        .expect_err("a refusal other than 725 does not trigger the fallback");
    assert!(
        matches!(
            &err,
            upnp::Error::AddAnyPort {
                source: AddAnyPortError::ActionNotAuthorized,
                ..
            }
        ),
        "the authorization failure is what the caller sees: {err:?}"
    );
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![Seen {
            action: "AddAnyPortMapping".to_string(),
            lease: Some(7200),
            ports: None,
        }],
        "no request asks for a zero lease"
    );
    assert_internal_ports(&seen);
}

/// A lost response must not trigger a permanent request.
#[tokio::test]
async fn a_lost_mapping_response_never_switches_to_a_permanent_lease() {
    let (gateway, seen) = fake_gateway(None, Refusal::Timeout).await;
    let result =
        tokio::time::timeout(Duration::from_millis(200), map_with(None, gateway, None)).await;
    assert!(result.is_err(), "the fake gateway holds the response");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![Seen {
            action: "AddAnyPortMapping".to_string(),
            lease: Some(7200),
            ports: None,
        }]
    );
    assert_internal_ports(&seen);
}

/// Creation and the real renewal path both request bounded leases.
#[tokio::test]
async fn a_successful_mapping_renews_with_a_bounded_lease() {
    let (gateway, seen) = fake_gateway(None, Refusal::Success).await;
    let mapping = map_with(None, gateway, None)
        .await
        .expect("creation succeeds");
    assert_eq!(mapping.external().1.get(), EXTERNAL_PORT);
    let renewed = mapping.renew(None, None).await.expect("renewal succeeds");
    assert_eq!(renewed.external(), mapping.external());
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![
            Seen {
                action: "AddAnyPortMapping".to_string(),
                lease: Some(7200),
                ports: None,
            },
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(7200),
                ports: None,
            },
        ]
    );
    assert_internal_ports(&seen);
    assert_eq!(
        seen.lock().unwrap()[1].ports,
        Some((EXTERNAL_PORT, LOCAL_PORT))
    );
}

/// A gateway without AddAnyPortMapping retries a conflict with a bounded lease.
#[tokio::test]
async fn a_random_port_conflict_retries_with_a_bounded_lease() {
    let (mut gateway, seen) = fake_gateway(None, Refusal::ConflictOnce).await;
    gateway.control_schema.remove("AddAnyPortMapping");
    let mapping = map_with(None, gateway, None)
        .await
        .expect("the retry succeeds");
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(7200),
                ports: None,
            },
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(7200),
                ports: None,
            },
        ]
    );
    let requests = seen.lock().expect("the record is not poisoned");
    assert!(requests.iter().all(|request| {
        request
            .ports
            .is_some_and(|(_, internal)| internal == LOCAL_PORT)
    }));
    assert_eq!(mapping.external().1.get(), requests[1].ports.unwrap().0);
}

/// A same-port requirement falls back to the local port with a bounded lease.
#[tokio::test]
async fn a_same_port_requirement_retries_with_a_bounded_lease() {
    let (mut gateway, seen) = fake_gateway(None, Refusal::SamePortOnce).await;
    gateway.control_schema.remove("AddAnyPortMapping");
    let mapping = map_with(None, gateway, None)
        .await
        .expect("the same-port fallback succeeds");
    assert_eq!(mapping.external().1.get(), LOCAL_PORT);
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(7200),
                ports: None,
            },
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(7200),
                ports: None,
            },
        ]
    );
    let requests = seen.lock().expect("the record is not poisoned");
    assert!(requests.iter().all(|request| {
        request
            .ports
            .is_some_and(|(_, internal)| internal == LOCAL_PORT)
    }));
    assert_eq!(requests[1].ports, Some((LOCAL_PORT, LOCAL_PORT)));
}

/// Missing lease arguments must stop the actual action before any mapping request.
#[tokio::test]
async fn missing_lease_schema_blocks_creation() {
    for (action, preferred, remove_any) in [
        ("AddPortMapping", Some(40_600), false),
        ("AddAnyPortMapping", None, false),
        ("AddPortMapping", None, true),
    ] {
        let (mut gateway, seen) = fake_gateway(None, Refusal::Success).await;
        if remove_any {
            gateway.control_schema.remove("AddAnyPortMapping");
        }
        gateway
            .control_schema
            .get_mut(action)
            .unwrap()
            .retain(|arg| arg != "NewLeaseDuration");
        let err = map_with(None, gateway, preferred.and_then(NonZeroU16::new))
            .await
            .expect_err("an action without a lease is unsafe");
        assert!(matches!(err, upnp::Error::MissingLeaseDuration { .. }));
        assert!(seen.lock().unwrap().is_empty());
    }
}

/// Missing lease metadata also blocks renewal and bound ownership paths.
#[tokio::test]
async fn missing_lease_schema_blocks_renewal_and_bound_ownership() {
    for bound_client in [false, true] {
        let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 72), Ipv4Addr::new(127, 0, 0, 73));
        let binding = bound_client.then_some(&bound);
        let (mut gateway, seen, queries) =
            fake_gateway_with_queries(binding, Refusal::Success).await;
        gateway
            .control_schema
            .get_mut("AddPortMapping")
            .unwrap()
            .retain(|arg| arg != "NewLeaseDuration");
        let mapping = map_with(binding, gateway.clone(), None).await.unwrap();
        assert_internal_ports(&seen);
        let guard = binding.map(|_| request_guard());
        let queries_before_renewal = *queries.lock().unwrap();
        let err = mapping.renew(binding, guard.as_ref()).await.unwrap_err();
        assert!(
            matches!(err, upnp::Error::MissingLeaseDuration { .. }),
            "{err:?}"
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "renewal creates no mapping");

        if bound_client {
            let queries_after_renewal = *queries.lock().unwrap();
            assert!(
                queries_after_renewal > queries_before_renewal,
                "renewal checks ownership"
            );
            let err = map_with(binding, gateway, NonZeroU16::new(EXTERNAL_PORT))
                .await
                .unwrap_err();
            assert!(
                matches!(err, upnp::Error::MissingLeaseDuration { .. }),
                "{err:?}"
            );
            assert!(
                *queries.lock().unwrap() > queries_after_renewal,
                "preferred creation checks ownership"
            );
            assert_eq!(
                seen.lock().unwrap().len(),
                1,
                "owned preferred port creates no mapping"
            );
        }
    }
}

/// An unused action's schema does not block a safe creation.
#[tokio::test]
async fn only_the_selected_action_requires_a_lease_schema() {
    let (mut gateway, seen) = fake_gateway(None, Refusal::Success).await;
    gateway
        .control_schema
        .get_mut("AddAnyPortMapping")
        .unwrap()
        .retain(|arg| arg != "NewLeaseDuration");
    map_with(None, gateway, NonZeroU16::new(40_600))
        .await
        .unwrap();
    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].action, "AddPortMapping");
    assert_eq!(requests[0].lease, Some(7200));
    assert_eq!(requests[0].ports, Some((40_600, LOCAL_PORT)));
}

/// A safe preferred request may fail, but its fallback must be checked independently.
#[tokio::test]
async fn preferred_failure_does_not_bypass_fallback_schema() {
    let (mut gateway, seen) = fake_gateway(None, Refusal::PermanentOnly).await;
    gateway
        .control_schema
        .get_mut("AddAnyPortMapping")
        .unwrap()
        .retain(|arg| arg != "NewLeaseDuration");
    let err = map_with(None, gateway, NonZeroU16::new(40_600))
        .await
        .unwrap_err();
    assert!(matches!(err, upnp::Error::MissingLeaseDuration { .. }));
    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].action, "AddPortMapping");
    assert_eq!(requests[0].lease, Some(7200));
    assert_eq!(requests[0].ports, Some((40_600, LOCAL_PORT)));
}

/// A transport failure returned to the caller never triggers a zero-lease retry.
#[tokio::test]
async fn disconnected_gateway_never_asks_for_a_permanent_lease() {
    let (gateway, seen) = fake_gateway(None, Refusal::Disconnect).await;
    map_with(None, gateway, None)
        .await
        .expect_err("the connection is closed");
    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].action, "AddAnyPortMapping");
    assert_eq!(requests[0].lease, Some(7200));
    assert_eq!(requests[0].ports.unwrap().1, LOCAL_PORT);
}

/// NAT-PMP keeps asking for a real lifetime.
#[tokio::test]
async fn a_nat_pmp_mapping_never_asks_for_a_permanent_lease() {
    let gateway = Ipv4Addr::new(127, 0, 0, 69);
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 70), gateway);
    let server = stub(gateway).await;
    let (_tx, rx) = mpsc::channel(1);
    let (mut service, _, _) = Service::new(
        Config {
            enable_upnp: false,
            enable_pcp: false,
            enable_nat_pmp: true,
            protocol: Protocol::Udp,
        },
        Some(Arc::new(bound)),
        rx,
        None,
        None,
        Default::default(),
    );
    service.binding_tx.send_modify(|state| state.valid = true);
    service.local_port = NonZeroU16::new(LOCAL_PORT);

    // discovery asks for the public address first
    service.get_mapping(None);
    let mut buffer = [0u8; 32];
    let (probe, waiters) = service.probing_task.take().expect("one discovery task");
    let (length, peer) = next_request(&server, &mut buffer).await;
    assert_eq!(
        &buffer[..length],
        &[0, 0],
        "a NAT-PMP external address request"
    );
    server
        .send_to(&pmp_address_response(Ipv4Addr::new(203, 0, 113, 7)), peer)
        .await
        .expect("the stub answers");
    service.on_probe_result(Ok(probe.await.expect("discovery ends")), waiters);

    // the map request keeps its bounded lifetime
    let task = service.mapping_task.take().expect("one mapping task");
    let (length, peer) = next_request(&server, &mut buffer).await;
    assert_eq!(length, 12, "a NAT-PMP map request");
    assert_eq!(buffer[1], 1, "a UDP map request");
    let lifetime = u32::from_be_bytes(buffer[8..12].try_into().expect("four bytes"));
    assert!(lifetime > 0, "NAT-PMP never asks for a zero lifetime");
    server
        .send_to(&pmp_map_response(LOCAL_PORT, EXTERNAL_PORT, 6), peer)
        .await
        .expect("the stub answers");
    let (_, peer) = next_request(&server, &mut buffer).await;
    server
        .send_to(&pmp_address_response(Ipv4Addr::new(203, 0, 113, 7)), peer)
        .await
        .expect("the stub answers");
    service.on_mapping_result(task.await).await;

    let info = service
        .info_tx
        .borrow()
        .clone()
        .expect("a published mapping");
    assert_eq!(info.protocol, MappingProtocol::NatPmp);
    assert_eq!(
        info.lease,
        Some(Duration::from_secs(6)),
        "the server's real lease, not a permanent entry"
    );
    assert!(
        server.try_recv_from(&mut buffer).is_err(),
        "no permanent retry follows"
    );
    service.shutdown().await;
}
