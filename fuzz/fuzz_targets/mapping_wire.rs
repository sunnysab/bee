#![no_main]
//! PCP and NAT-PMP request/response inspection plus UPnP (SSDP, device description, IGD SOAP)
//! response decoders must never panic, hang or allocate without bound on gateway-controlled input.
use libfuzzer_sys::fuzz_target;
use portmapper::wire::{NatPmpResponse, PcpResponse};

fuzz_target!(|data: &[u8]| {
    let _ = portmapper::controlled::pcp_request(data);
    let _ = portmapper::controlled::pcp_response(data);
    let _ = portmapper::controlled::nat_pmp_request(data);
    let _ = portmapper::controlled::nat_pmp_response(data);
    let _ = PcpResponse::decode(data);
    let _ = NatPmpResponse::decode(data);
    // The UPnP decoders take text or a reader; an input that is not UTF-8 is refused upstream.
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = igd_next::fuzzing::parse_search_result(text);
    let _ = igd_next::fuzzing::parse_device_urls(data);
    let _ = igd_next::fuzzing::parse_get_external_ip_response(igd_next::fuzzing::parse_response(
        text.to_owned(),
        "GetExternalIPAddressResponse",
    ));
    let _ = igd_next::fuzzing::parse_add_any_port_mapping_response(igd_next::fuzzing::parse_response(
        text.to_owned(),
        "AddAnyPortMappingResponse",
    ));
    let _ = igd_next::fuzzing::parse_get_generic_port_mapping_entry(igd_next::fuzzing::parse_response(
        text.to_owned(),
        "GetGenericPortMappingEntryResponse",
    ));
});
