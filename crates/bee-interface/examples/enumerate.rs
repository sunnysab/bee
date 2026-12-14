//! 输出本机网卡、地址和路由，供人工核对。
use std::{
    io,
    time::{Duration, Instant},
};

fn main() -> io::Result<()> {
    for interface in bee_interface::enumerate()? {
        println!("interface: {interface:?}");
    }
    let deadline = || Instant::now() + Duration::from_secs(5);
    for address in bee_interface::addresses(deadline())? {
        println!("address: {address:?}");
    }
    for family in [
        bee_interface::AddressFamily::Ipv4,
        bee_interface::AddressFamily::Ipv6,
    ] {
        for route in bee_interface::routes(family, deadline())? {
            println!("route: {route:?}");
        }
    }
    Ok(())
}
