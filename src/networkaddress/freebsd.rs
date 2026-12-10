use std::{
    io::{self, ErrorKind},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::RawFd,
};

use crate::{cerr, interface::InterfaceName};

#[cfg(target_os = "freebsd")]
use super::NetworkAddress;
use super::{MulticastJoinable, PrivateToken, SealedMC};

fn set_membership<T>(
    socket: RawFd,
    level: libc::c_int,
    option: libc::c_int,
    request: &T,
) -> io::Result<()> {
    // The request matches the option's ABI and lives for the duration of the call.
    cerr(unsafe {
        libc::setsockopt(
            socket,
            level,
            option,
            std::ptr::from_ref(request).cast(),
            std::mem::size_of_val(request) as libc::socklen_t,
        )
    })?;
    Ok(())
}

#[cfg(target_os = "freebsd")]
fn ipv4_membership(
    socket: RawFd,
    group: Ipv4Addr,
    interface: InterfaceName,
    join: bool,
) -> io::Result<()> {
    let mut addr = SocketAddrV4::new(group, 0).to_sockaddr(PrivateToken);
    addr.ss_len = std::mem::size_of::<libc::sockaddr_in>() as _;
    let request = libc::group_req {
        gr_interface: interface.get_index().ok_or(ErrorKind::InvalidInput)?,
        gr_group: addr,
    };
    // FreeBSD's legacy IP_DROP_MEMBERSHIP takes an address rather than an index.
    let option = if join {
        libc::MCAST_JOIN_GROUP
    } else {
        libc::MCAST_LEAVE_GROUP
    };
    set_membership(socket, libc::IPPROTO_IP, option, &request)
}

#[cfg(any(target_os = "nto", target_os = "qnx"))]
fn ipv4_membership(
    socket: RawFd,
    group: Ipv4Addr,
    interface: InterfaceName,
    join: bool,
) -> io::Result<()> {
    let local_ip = interface
        .local_addrs()?
        .find_map(|addr| match addr {
            SocketAddr::V4(addr) => Some(*addr.ip()),
            SocketAddr::V6(_) => None,
        })
        .ok_or(ErrorKind::AddrNotAvailable)?;
    let request = libc::ip_mreq {
        imr_multiaddr: libc::in_addr {
            s_addr: u32::from_ne_bytes(group.octets()),
        },
        imr_interface: libc::in_addr {
            s_addr: u32::from_ne_bytes(local_ip.octets()),
        },
    };
    let option = if join {
        libc::IP_ADD_MEMBERSHIP
    } else {
        libc::IP_DROP_MEMBERSHIP
    };
    set_membership(socket, libc::IPPROTO_IP, option, &request)
}

fn ipv6_membership(
    socket: RawFd,
    group: Ipv6Addr,
    interface: InterfaceName,
    option: libc::c_int,
) -> io::Result<()> {
    let request = libc::ipv6_mreq {
        ipv6mr_multiaddr: libc::in6_addr {
            s6_addr: group.octets(),
        },
        ipv6mr_interface: interface.get_index().ok_or(ErrorKind::InvalidInput)?,
    };
    set_membership(socket, libc::IPPROTO_IPV6, option, &request)
}

impl SealedMC for SocketAddrV4 {}

impl MulticastJoinable for SocketAddrV4 {
    fn join_multicast(
        &self,
        socket: RawFd,
        interface: InterfaceName,
        _: PrivateToken,
    ) -> io::Result<()> {
        ipv4_membership(socket, *self.ip(), interface, true)
    }

    fn leave_multicast(
        &self,
        socket: RawFd,
        interface: InterfaceName,
        _: PrivateToken,
    ) -> io::Result<()> {
        ipv4_membership(socket, *self.ip(), interface, false)
    }
}

impl SealedMC for SocketAddrV6 {}

impl MulticastJoinable for SocketAddrV6 {
    fn join_multicast(
        &self,
        socket: RawFd,
        interface: InterfaceName,
        _: PrivateToken,
    ) -> io::Result<()> {
        ipv6_membership(socket, *self.ip(), interface, libc::IPV6_JOIN_GROUP)
    }

    fn leave_multicast(
        &self,
        socket: RawFd,
        interface: InterfaceName,
        _: PrivateToken,
    ) -> io::Result<()> {
        ipv6_membership(socket, *self.ip(), interface, libc::IPV6_LEAVE_GROUP)
    }
}

impl SealedMC for SocketAddr {}

impl MulticastJoinable for SocketAddr {
    fn join_multicast(
        &self,
        socket: RawFd,
        interface: InterfaceName,
        token: PrivateToken,
    ) -> io::Result<()> {
        match self {
            Self::V4(addr) => addr.join_multicast(socket, interface, token),
            Self::V6(addr) => addr.join_multicast(socket, interface, token),
        }
    }

    fn leave_multicast(
        &self,
        socket: RawFd,
        interface: InterfaceName,
        token: PrivateToken,
    ) -> io::Result<()> {
        match self {
            Self::V4(addr) => addr.leave_multicast(socket, interface, token),
            Self::V6(addr) => addr.leave_multicast(socket, interface, token),
        }
    }
}
