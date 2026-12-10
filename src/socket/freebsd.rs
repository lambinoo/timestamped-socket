use std::{
    io::{self, ErrorKind},
    net::{SocketAddr, SocketAddrV4, SocketAddrV6},
};

use crate::{interface::InterfaceName, raw_socket::RawSocket};

use super::{open_ip, open_udp_socket, GeneralTimestampMode, InterfaceTimestampMode, Open, Socket};

/// Opens a unicast UDP socket bound to one local IP on `interface`.
///
/// The socket binds to the address, not the interface itself. The first IPv4
/// address is preferred; otherwise the first IPv6 address is used.
/// Returns `AddrNotAvailable` if the interface has no usable address.
/// Only `None` and `SoftwareRecv` timestamping are supported; `bind_phc` is ignored.
pub fn open_interface_udp(
    interface: InterfaceName,
    port: u16,
    timestamping: InterfaceTimestampMode,
    _bind_phc: Option<u32>,
) -> io::Result<Socket<SocketAddr, Open>> {
    let timestamping = udp_timestamping(timestamping)?;
    let mut addr = interface
        .local_addrs()?
        .min_by_key(SocketAddr::is_ipv6)
        .ok_or(ErrorKind::AddrNotAvailable)?;
    addr.set_port(port);
    open_ip(addr, timestamping)
}

/// Opens a unicast UDP socket bound to the first usable IPv4 address on `interface`.
///
/// The socket binds to the address, not the interface itself. Returns
/// `AddrNotAvailable` if no IPv4 address is available. Only `None` and
/// `SoftwareRecv` timestamping are supported; `bind_phc` is ignored.
pub fn open_interface_udp4(
    interface: InterfaceName,
    port: u16,
    timestamping: InterfaceTimestampMode,
    _bind_phc: Option<u32>,
) -> io::Result<Socket<SocketAddrV4, Open>> {
    let timestamping = udp_timestamping(timestamping)?;
    let mut addr = interface
        .local_addrs()?
        .find_map(|addr| match addr {
            SocketAddr::V4(addr) => Some(addr),
            SocketAddr::V6(_) => None,
        })
        .ok_or(ErrorKind::AddrNotAvailable)?;
    addr.set_port(port);
    open_udp_socket(libc::PF_INET, addr, timestamping)
}

/// Opens a unicast UDP socket bound to the first usable IPv6 address on `interface`.
///
/// The socket binds to the address, not the interface itself. Returns
/// `AddrNotAvailable` if no IPv6 address is available. Only `None` and
/// `SoftwareRecv` timestamping are supported; `bind_phc` is ignored.
pub fn open_interface_udp6(
    interface: InterfaceName,
    port: u16,
    timestamping: InterfaceTimestampMode,
    _bind_phc: Option<u32>,
) -> io::Result<Socket<SocketAddrV6, Open>> {
    let timestamping = udp_timestamping(timestamping)?;
    let mut addr = interface
        .local_addrs()?
        .find_map(|addr| match addr {
            SocketAddr::V6(addr) => Some(addr),
            SocketAddr::V4(_) => None,
        })
        .ok_or(ErrorKind::AddrNotAvailable)?;
    addr.set_port(port);
    open_udp_socket(libc::PF_INET6, addr, timestamping)
}

fn udp_timestamping(mode: InterfaceTimestampMode) -> io::Result<GeneralTimestampMode> {
    match mode {
        InterfaceTimestampMode::None => Ok(GeneralTimestampMode::None),
        InterfaceTimestampMode::SoftwareRecv => Ok(GeneralTimestampMode::SoftwareRecv),
        _ => Err(ErrorKind::Unsupported.into()),
    }
}

pub(super) fn configure_timestamping(
    socket: &RawSocket,
    _interface: Option<InterfaceName>,
    mode: InterfaceTimestampMode,
    _bind_phc: Option<u32>,
) -> std::io::Result<()> {
    match mode {
        InterfaceTimestampMode::None => Ok(()),
        InterfaceTimestampMode::SoftwareRecv => socket.so_timestamp(1),
        _ => Err(std::io::ErrorKind::Unsupported.into()),
    }
}

#[cfg(all(test, target_os = "freebsd"))]
mod tests {
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        time::Duration,
    };

    use super::*;

    #[tokio::test]
    async fn receives_timestamped_udp_on_the_interface_address() {
        let socket = open_interface_udp(
            InterfaceName::LOOPBACK,
            0,
            InterfaceTimestampMode::SoftwareRecv,
            None,
        )
        .unwrap();
        let addr = socket.local_addr().unwrap();
        assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);

        let sender = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        sender.send_to(b"udp", addr).await.unwrap();

        let mut buf = [0; 8];
        let received = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..received.bytes_read], b"udp");
        assert!(received.timestamp.is_some());
    }

    #[tokio::test]
    async fn rejects_an_interface_without_an_address() {
        assert!(matches!(
            open_interface_udp(InterfaceName::INVALID, 0, InterfaceTimestampMode::None, None),
            Err(error) if error.kind() == ErrorKind::AddrNotAvailable
        ));
    }

    #[tokio::test]
    async fn opens_ipv4_on_the_interface_address() {
        let socket = open_interface_udp4(
            InterfaceName::LOOPBACK,
            0,
            InterfaceTimestampMode::None,
            None,
        )
        .unwrap();
        let addr = socket.local_addr().unwrap();
        assert_eq!(*addr.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(addr.port(), 0);
    }

    #[tokio::test]
    async fn receives_ipv6_on_a_dual_stack_interface() {
        let socket = open_interface_udp6(
            InterfaceName::LOOPBACK,
            0,
            InterfaceTimestampMode::SoftwareRecv,
            None,
        )
        .unwrap();
        let addr = socket.local_addr().unwrap();
        assert_eq!(*addr.ip(), Ipv6Addr::LOCALHOST);

        let sender = tokio::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
            .await
            .unwrap();
        sender.send_to(b"ipv6", addr).await.unwrap();

        let mut buf = [0; 8];
        let received = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..received.bytes_read], b"ipv6");
        assert!(received.timestamp.is_some());
    }
}
