//! `prost-build` 生成的本地控制消息类型。

// Protobuf 的 `oneof` 直接存值，生成枚举可能包含较大的结果消息。
#![allow(clippy::large_enum_variant)]

include!(concat!(env!("OUT_DIR"), "/bee.control.rs"));
