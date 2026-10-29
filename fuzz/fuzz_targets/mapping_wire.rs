#![no_main]
//! PCP, NAT-PMP and UPnP (SSDP, device description, IGD SOAP) response decoders must never panic,
//! hang or allocate without bound on datagrams and documents an on-link gateway chooses.
use libfuzzer_sys::fuzz_target;
use portmapper::wire::{NatPmpResponse, PcpResponse};

fuzz_target!(|data: &[u8]| {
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
    let _ = igd_next::fuzzing::parse_add_any_port_mapping_response(
        igd_next::fuzzing::parse_response(text.to_owned(), "AddAnyPortMappingResponse"),
    );
    let _ = igd_next::fuzzing::parse_get_generic_port_mapping_entry(
        igd_next::fuzzing::parse_response(text.to_owned(), "GetGenericPortMappingEntryResponse"),
    );
});
