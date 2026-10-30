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
}

/// One mapping request the fake gateway received.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    action: String,
    /// `NewLeaseDuration` the request asked for.
    lease: Option<u32>,
}

/// Starts a fake IGD and returns it with the record of the mapping requests it received.
async fn fake_gateway(
    bound: Option<&GatewayBinding>,
    refusal: Refusal,
) -> (upnp::Gateway, Arc<Mutex<Vec<Seen>>>) {
    let addr = bound.map_or(Ipv4Addr::LOCALHOST, |bound| bound.gateway_addr);
    let listener = TcpListener::bind((addr, 0))
        .await
        .expect("the fake gateway binds a loopback address");
    let addr = listener
        .local_addr()
        .expect("the fake gateway has an address");
    let seen: Arc<Mutex<Vec<Seen>>> = Default::default();
    let recorded = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let recorded = recorded.clone();
            tokio::spawn(async move { answer(stream, recorded, refusal).await });
        }
    });

    let mut control_schema = HashMap::new();
    control_schema.insert("AddPortMapping".to_string(), arguments());
    control_schema.insert("AddAnyPortMapping".to_string(), arguments());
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
    (gateway, seen)
}

/// Requests one mapping through the fake gateway, as a bound or unbound client would.
async fn map_with(
    bound: Option<&GatewayBinding>,
    gateway: upnp::Gateway,
    preferred_port: Option<NonZeroU16>,
    lease: upnp::Lease,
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
        lease,
    )
    .await
}

/// Answers one HTTP request; the fake gateway speaks only the actions this crate sends.
async fn answer(mut stream: TcpStream, seen: Arc<Mutex<Vec<Seen>>>, refusal: Refusal) {
    let Some(request) = read_request(&mut stream).await else {
        return;
    };
    let action = header(&request.head, "soapaction")
        .and_then(|value| value.rsplit('#').next())
        .map(|action| action.trim_matches('"').to_string())
        .unwrap_or_default();
    let lease =
        field(&request.body, "NewLeaseDuration").and_then(|value| value.parse::<u32>().ok());
    if matches!(action.as_str(), "AddPortMapping" | "AddAnyPortMapping") {
        seen.lock().expect("the record is not poisoned").push(Seen {
            action: action.clone(),
            lease,
        });
    }
    let (status, body) = match action.as_str() {
        "GetExternalIPAddress" => ok(
            "GetExternalIPAddressResponse",
            "<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>",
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

/// A bounded lease that the gateway refuses must stay a failure: no permanent request is made.
#[tokio::test]
async fn a_refused_bounded_lease_fails_once_without_the_opt_in() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 61), Ipv4Addr::new(127, 0, 0, 62));
    let (gateway, seen) = fake_gateway(Some(&bound), Refusal::PermanentOnly).await;

    let err = map_with(Some(&bound), gateway, None, upnp::Lease::Bounded)
        .await
        .expect_err("a bounded lease stays a failure while the opt-in is off");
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
        }],
        "the default attempts the bounded lease exactly once"
    );
}

/// The explicit opt-in retries the refusal once with a zero lease and reports the entry permanent.
#[tokio::test]
async fn the_opt_in_retries_once_with_a_permanent_lease() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 63), Ipv4Addr::new(127, 0, 0, 64));
    let (gateway, seen) = fake_gateway(Some(&bound), Refusal::PermanentOnly).await;

    let mapping = map_with(
        Some(&bound),
        gateway,
        None,
        upnp::Lease::BoundedThenPermanent,
    )
    .await
    .expect("the gateway accepts a permanent lease");
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![
            Seen {
                action: "AddAnyPortMapping".to_string(),
                lease: Some(7200),
            },
            Seen {
                action: "AddAnyPortMapping".to_string(),
                lease: Some(0),
            },
        ],
        "one bounded attempt and exactly one permanent retry"
    );
    let info = mapping.info();
    assert_eq!(info.protocol, MappingProtocol::Upnp);
    assert_eq!(info.external.port(), EXTERNAL_PORT);
    assert_eq!(
        info.lease, None,
        "a permanent entry grants no duration, so none is invented"
    );
    assert!(info.permanent, "the mapping says it is permanent");
}

/// A preferred external port is taken permanently too, instead of falling back to a free port.
#[tokio::test]
async fn the_opt_in_keeps_the_preferred_external_port() {
    // unbound, so the preferred port needs no ownership scan of a bound client
    let (gateway, seen) = fake_gateway(None, Refusal::PermanentOnly).await;
    let preferred = NonZeroU16::new(40_600).expect("not zero");

    let mapping = map_with(
        None,
        gateway,
        Some(preferred),
        upnp::Lease::BoundedThenPermanent,
    )
    .await
    .expect("the gateway accepts a permanent lease");
    assert_eq!(
        *seen.lock().expect("the record is not poisoned"),
        vec![
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(7200),
            },
            Seen {
                action: "AddPortMapping".to_string(),
                lease: Some(0),
            },
        ],
        "the preferred port is retried once, not replaced by a free one"
    );
    assert_eq!(
        mapping.external().1,
        preferred,
        "the preferred external port is kept"
    );
    assert!(mapping.info().permanent);
}

/// Only a 725 refusal may fall back; another failure is reported as it is.
#[tokio::test]
async fn another_refusal_never_asks_for_a_permanent_lease() {
    let bound = bound_lo(Ipv4Addr::new(127, 0, 0, 67), Ipv4Addr::new(127, 0, 0, 68));
    let (gateway, seen) = fake_gateway(Some(&bound), Refusal::Unauthorized).await;

    let err = map_with(
        Some(&bound),
        gateway,
        None,
        upnp::Lease::BoundedThenPermanent,
    )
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
        }],
        "no request asks for a zero lease"
    );
}

/// The opt-in is a UPnP option: PCP and NAT-PMP keep asking for a real lifetime.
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
            allow_permanent_lease: true,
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

    // the map request keeps its bounded lifetime, whatever the UPnP opt-in says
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
    assert!(!info.permanent);
    assert!(
        server.try_recv_from(&mut buffer).is_err(),
        "no permanent retry follows"
    );
    service.shutdown().await;
}
