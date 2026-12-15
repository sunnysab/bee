// SPDX-License-Identifier: GPL-2.0-or-later
#![doc = "Bee DATA 头解析与重放窗口的内核接口。"]

#[path = "../../crates/bee-dataplane/src/data.rs"]
#[allow(missing_docs)]
pub mod data;
#[path = "../../crates/bee-dataplane/src/replay.rs"]
#[allow(missing_docs)]
pub mod replay;

#[unsafe(no_mangle)]
extern "C" fn bee_data_label(bytes: &[u8; data::HEADER_LEN], len: u32) -> u16 {
    data::DataHeader::decode_header(bytes, len as usize).map_or(0, |header| header.label)
}

#[unsafe(no_mangle)]
extern "C" fn bee_replay_commit(
    highest: &mut u64,
    words: &mut [u64; replay::HOP_WINDOW_BITS / 64],
    counter: u64,
) -> bool {
    replay::commit(highest, words, counter)
}

#[unsafe(no_mangle)]
extern "C" fn bee_session_commit(highest: &mut u64, words: &mut [u64; 64], counter: u64) -> bool {
    replay::commit(highest, words, counter)
}

#[unsafe(no_mangle)]
extern "C" fn bee_data_aad(
    out: &mut [u8; data::AAD_LEN],
    prefix: u8,
    scope: &[u8; 32],
    initiator: &[u8; 32],
    responder: &[u8; 32],
    direction: u8,
    epoch: &[u8; 16],
) {
    *out = data::data_aad(
        prefix,
        scope,
        initiator,
        responder,
        direction,
        epoch,
    );
}

#[unsafe(no_mangle)]
extern "C" fn bee_encode_header(
    out: &mut [u8; data::HEADER_LEN],
    prefix: u8,
    ttl: u8,
    label: u16,
    counter: u64,
) -> bool {
    let header = data::DataHeader {
        ttl,
        label,
        counter,
    };
    let Ok(bytes) = header.encode_with_prefix(prefix) else {
        return false;
    };
    *out = bytes;
    true
}
