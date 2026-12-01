#![no_main]
//! member public object parsing, Authority checks and signed topology admission.
use bee_core::{
    membership::{Members, Ticket},
    topology::{Record, Topology},
};
use libfuzzer_sys::fuzz_target;
const ROOT: [u8; 32] = [
    200, 64, 105, 250, 34, 22, 198, 237, 193, 213, 44, 168, 58, 161, 28, 38, 125, 213, 68, 10, 250,
    82, 96, 144, 202, 67, 235, 208, 202, 134, 169, 207,
];
const WALL: u64 = 1_700_000_000;
fuzz_target!(|data: &[u8]| {
    let mut members = Members::new([7; 32], vec![ROOT]).unwrap();
    for seed in [
        include_bytes!("../corpus/autonomy/member-root").as_slice(),
        include_bytes!("../corpus/autonomy/member-peer").as_slice(),
    ] {
        members
            .apply(Ticket::decode(seed).unwrap(), WALL, 0)
            .unwrap();
    }
    if let Ok(ticket) = Ticket::decode(data) {
        assert_eq!(Ticket::decode(&ticket.encode().unwrap()).unwrap(), ticket);
        let _ = ticket.verify([7; 32], &[ROOT], WALL);
        let _ = members.apply(ticket, WALL, 0);
        assert!(members.resources() <= 256);
    }
    let mut topology = Topology::new([7; 32]).unwrap();
    for seed in [
        include_bytes!("../corpus/autonomy/node-root").as_slice(),
        include_bytes!("../corpus/autonomy/node-peer").as_slice(),
    ] {
        topology
            .insert(Record::decode(seed).unwrap(), &members, WALL, 0)
            .unwrap();
    }
    if let Ok(record) = Record::decode(data) {
        assert_eq!(Record::decode(&record.encode().unwrap()).unwrap(), record);
        let _ = record.verify_origin([7; 32], WALL);
        let _ = topology.check_sequence(&record);
        let _ = topology.insert(record, &members, WALL, 0);
    }
    topology.expire(WALL, 30_000);
    let _ = topology.snapshot(&members, WALL, 30_000);
    let (nodes, links) = topology.resources();
    assert!(nodes <= 128 && links <= 2048);
});
