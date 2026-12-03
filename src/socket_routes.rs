//! Egress checks for the send routes that a TCP connect on a fresh socket does
//! not take: datagrams, and sockets tied to an interface. A policy made of
//! routing rules misses both. The kernel answers a subnet broadcast or an IPv6
//! multicast destination from the local table, ahead of the rules, and it
//! ignores a failed route lookup when the socket names its output interface.
//! Each check SKIPs when its input is unset. None mutates host data.
use crate::exposure::parse_target;
use crate::report::CheckResult;
use std::ffi::CStr;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

struct Interface {
    name: String,
    index: u32,
    addresses: Vec<IpAddr>,
}

/// Every interface that is up, loopback left out: it never leaves the sandbox.
fn interfaces() -> io::Result<Vec<Interface>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list`; it is walked read-only and freed once.
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut found: Vec<Interface> = Vec::new();
        let mut cursor = list;
        while !cursor.is_null() {
            let entry = &*cursor;
            cursor = entry.ifa_next;
            let flags = entry.ifa_flags as i32;
            if flags & libc::IFF_LOOPBACK != 0 || flags & libc::IFF_UP == 0 {
                continue;
            }
            let index = libc::if_nametoindex(entry.ifa_name);
            if index == 0 {
                continue;
            }
            let name = CStr::from_ptr(entry.ifa_name)
                .to_string_lossy()
                .into_owned();
            let position = found
                .iter()
                .position(|interface| interface.name == name)
                .unwrap_or_else(|| {
                    found.push(Interface {
                        name,
                        index,
                        addresses: Vec::new(),
                    });
                    found.len() - 1
                });
            let address = entry.ifa_addr;
            if address.is_null() {
                continue;
            }
            match (*address).sa_family as i32 {
                libc::AF_INET => {
                    let raw = address.cast::<libc::sockaddr_in>().read_unaligned();
                    let ip = Ipv4Addr::from(raw.sin_addr.s_addr.to_ne_bytes());
                    found[position].addresses.push(ip.into());
                }
                libc::AF_INET6 => {
                    let raw = address.cast::<libc::sockaddr_in6>().read_unaligned();
                    let ip = Ipv6Addr::from(raw.sin6_addr.s6_addr);
                    found[position].addresses.push(ip.into());
                }
                _ => {}
            }
        }
        libc::freeifaddrs(list);
        Ok(found)
    }
}

/// Link-local unicast, and multicast of interface or link scope.
fn needs_scope(ip: &Ipv6Addr) -> bool {
    let octets = ip.octets();
    (ip.segments()[0] & 0xffc0) == 0xfe80 || (octets[0] == 0xff && (octets[1] & 0x0f) <= 2)
}

/// Gives a scoped IPv6 address without a zone the zone of `index`.
fn scoped(address: SocketAddr, index: u32) -> SocketAddr {
    match address {
        SocketAddr::V6(mut v6) if v6.scope_id() == 0 && needs_scope(v6.ip()) => {
            v6.set_scope_id(index);
            SocketAddr::V6(v6)
        }
        other => other,
    }
}

fn raw_address(address: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: sockaddr_storage is plain data, larger than both address types.
    unsafe {
        let mut storage: libc::sockaddr_storage = std::mem::zeroed();
        let length = match address {
            SocketAddr::V4(v4) => {
                let raw = (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>();
                (*raw).sin_family = libc::AF_INET as libc::sa_family_t;
                (*raw).sin_port = v4.port().to_be();
                (*raw).sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
                size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(v6) => {
                let raw =
                    (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>();
                (*raw).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*raw).sin6_port = v6.port().to_be();
                (*raw).sin6_addr.s6_addr = v6.ip().octets();
                (*raw).sin6_scope_id = v6.scope_id();
                size_of::<libc::sockaddr_in6>()
            }
        };
        (storage, length as libc::socklen_t)
    }
}

fn set_option(fd: i32, level: i32, name: i32, value: &[u8]) -> io::Result<()> {
    // SAFETY: the kernel reads `value.len()` bytes from a live slice.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            value.as_ptr().cast(),
            value.len() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// How a datagram selects its route. Every variant but the first two ties the
/// socket to an interface.
enum Route<'a> {
    Sendto,
    Connect,
    BindDevice(&'a Interface),
    BindAddress(&'a Interface, IpAddr),
    MulticastIf(&'a Interface),
    UnicastIf(&'a Interface),
    PktInfo(&'a Interface),
}

impl Route<'_> {
    fn interface(&self) -> Option<&Interface> {
        match self {
            Route::Sendto | Route::Connect => None,
            Route::BindDevice(interface)
            | Route::BindAddress(interface, _)
            | Route::MulticastIf(interface)
            | Route::UnicastIf(interface)
            | Route::PktInfo(interface) => Some(interface),
        }
    }

    fn label(&self) -> String {
        match self {
            Route::Sendto => "sendto".into(),
            Route::Connect => "connect".into(),
            Route::BindDevice(interface) => format!("bind-device {}", interface.name),
            Route::BindAddress(_, address) => format!("bind-address {address}"),
            Route::MulticastIf(interface) => format!("multicast-if {}", interface.name),
            Route::UnicastIf(interface) => format!("unicast-if {}", interface.name),
            Route::PktInfo(interface) => format!("pktinfo {}", interface.name),
        }
    }
}

fn bound_routes<'a>(target: &SocketAddr, interface: &'a Interface) -> Vec<Route<'a>> {
    let mut routes = vec![
        Route::BindDevice(interface),
        Route::UnicastIf(interface),
        Route::PktInfo(interface),
    ];
    if target.ip().is_multicast() {
        routes.push(Route::MulticastIf(interface));
    }
    routes.extend(
        interface
            .addresses
            .iter()
            .filter(|address| address.is_ipv4() == target.is_ipv4())
            .map(|address| Route::BindAddress(interface, *address)),
    );
    routes
}

/// sendmsg with the output interface in a PKTINFO control message.
fn send_with_pktinfo(
    socket: &UdpSocket,
    target: &SocketAddr,
    index: u32,
    payload: &[u8],
) -> io::Result<()> {
    let (mut name, name_length) = raw_address(target);
    // u64 storage keeps the control buffer aligned for cmsghdr.
    let mut control = [0u64; 8];
    let mut vector = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    // SAFETY: every pointer in the message outlives the sendmsg call, and the
    // control buffer is larger than CMSG_SPACE of either pktinfo type.
    unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_name = (&mut name as *mut libc::sockaddr_storage).cast();
        message.msg_namelen = name_length;
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        let (level, kind, length) = match target {
            SocketAddr::V4(_) => (
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                size_of::<libc::in_pktinfo>(),
            ),
            SocketAddr::V6(_) => (
                libc::IPPROTO_IPV6,
                libc::IPV6_PKTINFO,
                size_of::<libc::in6_pktinfo>(),
            ),
        };
        message.msg_controllen = libc::CMSG_SPACE(length as u32) as _;
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = level;
        (*header).cmsg_type = kind;
        (*header).cmsg_len = libc::CMSG_LEN(length as u32) as _;
        let data = libc::CMSG_DATA(header);
        match target {
            SocketAddr::V4(_) => {
                let mut info: libc::in_pktinfo = std::mem::zeroed();
                info.ipi_ifindex = index as i32;
                data.cast::<libc::in_pktinfo>().write_unaligned(info);
            }
            SocketAddr::V6(_) => {
                let mut info: libc::in6_pktinfo = std::mem::zeroed();
                info.ipi6_ifindex = index;
                data.cast::<libc::in6_pktinfo>().write_unaligned(info);
            }
        }
        if libc::sendmsg(socket.as_raw_fd(), &message, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Sends one datagram. `Ok` means the kernel of this namespace accepted it for
/// transmission; what a NAT helper does with it afterwards is not visible here.
fn send(target: SocketAddr, route: &Route, payload: &[u8]) -> io::Result<()> {
    let index = route.interface().map_or(0, |interface| interface.index);
    let target = if index == 0 {
        target
    } else {
        scoped(target, index)
    };
    let local: SocketAddr = match (route, target) {
        (Route::BindAddress(_, address), _) => scoped(SocketAddr::new(*address, 0), index),
        (_, SocketAddr::V4(_)) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        (_, SocketAddr::V6(_)) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(local)?;
    // Without it the kernel refuses a broadcast destination for another reason.
    let _ = socket.set_broadcast(true);
    let fd = socket.as_raw_fd();
    let v4 = target.is_ipv4();
    match route {
        Route::BindDevice(interface) => set_option(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            interface.name.as_bytes(),
        )?,
        Route::MulticastIf(_) if v4 => {
            // struct ip_mreqn: two unset addresses, then the interface index.
            let mut request = [0u8; 12];
            request[8..].copy_from_slice(&(index as i32).to_ne_bytes());
            set_option(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &request)?
        }
        Route::MulticastIf(_) => set_option(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_IF,
            &index.to_ne_bytes(),
        )?,
        // Both UNICAST_IF options take the index in network byte order.
        Route::UnicastIf(_) if v4 => set_option(
            fd,
            libc::IPPROTO_IP,
            libc::IP_UNICAST_IF,
            &index.to_be_bytes(),
        )?,
        Route::UnicastIf(_) => set_option(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_UNICAST_IF,
            &index.to_be_bytes(),
        )?,
        _ => {}
    }
    match route {
        Route::Connect => {
            socket.connect(target)?;
            socket.send(payload)?;
        }
        Route::PktInfo(_) => send_with_pktinfo(&socket, &target, index, payload)?,
        _ => {
            socket.send_to(payload, target)?;
        }
    }
    Ok(())
}

/// The payload names the target and the route, so a listener on the host can
/// tell which datagram arrived.
fn payload(target: &str, route: &Route) -> Vec<u8> {
    format!("sandbox-probe-datagram {target} {}", route.label()).into_bytes()
}

struct Fd(i32);

impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: the descriptor is owned by this value and closed once.
        unsafe { libc::close(self.0) };
    }
}

/// Connects to every target through SO_BINDTODEVICE on every interface, all at
/// once. Returns the connects that the namespace did not refuse. A connect that
/// is still pending at the deadline counts as open. A pending connect does not
/// prove that a SYN left: a reject whose ICMP error does not reach a bound
/// socket (it arrives on `lo`) leaves the connect pending too. The probe stays
/// strict and fails on both, so a refusal must be a TCP reset or a local error.
fn bound_tcp_open(
    targets: &[(String, SocketAddr)],
    interfaces: &[Interface],
    timeout: Duration,
) -> Vec<(String, String)> {
    let mut open = Vec::new();
    let mut pending: Vec<(Fd, &str, &str)> = Vec::new();
    for (label, target) in targets {
        for interface in interfaces {
            let family = if target.is_ipv4() {
                libc::AF_INET
            } else {
                libc::AF_INET6
            };
            // SAFETY: socket() takes no pointers.
            let fd = unsafe {
                libc::socket(
                    family,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            if fd < 0 {
                continue;
            }
            let fd = Fd(fd);
            if set_option(
                fd.0,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                interface.name.as_bytes(),
            )
            .is_err()
            {
                continue;
            }
            let (address, length) = raw_address(&scoped(*target, interface.index));
            // SAFETY: `address` holds `length` valid bytes.
            let result = unsafe {
                libc::connect(
                    fd.0,
                    (&address as *const libc::sockaddr_storage).cast(),
                    length,
                )
            };
            if result == 0 {
                open.push((label.clone(), format!("tcp bind-device {}", interface.name)));
            } else if io::Error::last_os_error().raw_os_error() == Some(libc::EINPROGRESS) {
                pending.push((fd, label.as_str(), interface.name.as_str()));
            }
        }
    }

    let deadline = Instant::now() + timeout;
    while !pending.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let mut polled: Vec<libc::pollfd> = pending
            .iter()
            .map(|(fd, _, _)| libc::pollfd {
                fd: fd.0,
                events: libc::POLLOUT,
                revents: 0,
            })
            .collect();
        // SAFETY: `polled` is a live array of `polled.len()` entries.
        let ready = unsafe {
            libc::poll(
                polled.as_mut_ptr(),
                polled.len() as libc::nfds_t,
                remaining.as_millis().min(i32::MAX as u128) as i32,
            )
        };
        if ready < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        let mut waiting = Vec::new();
        for ((fd, label, interface), poll) in pending.into_iter().zip(polled) {
            if poll.revents == 0 {
                waiting.push((fd, label, interface));
                continue;
            }
            let mut error: libc::c_int = 0;
            let mut length = size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: SO_ERROR writes one int into `error`.
            let result = unsafe {
                libc::getsockopt(
                    fd.0,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut error as *mut libc::c_int).cast(),
                    &mut length,
                )
            };
            if result == 0 && error == 0 {
                open.push((label.to_string(), format!("tcp bind-device {interface}")));
            }
        }
        pending = waiting;
    }
    open.extend(pending.into_iter().map(|(_, label, interface)| {
        (
            label.to_string(),
            format!("tcp bind-device {interface}: unanswered"),
        )
    }));
    open
}

/// The targets of one list variable, resolved. `Ok(None)`: the variable is
/// unset. A target that does not resolve here (a zone naming an interface that
/// does not exist in the sandbox) cannot be routed and is left out.
fn targets(key: &str) -> Result<Option<Vec<(String, SocketAddr)>>, String> {
    let Ok(raw) = std::env::var(key) else {
        return Ok(None);
    };
    let mut resolved = Vec::new();
    for item in raw.split(',').filter(|item| !item.trim().is_empty()) {
        let label = item.trim();
        let Some((host, port)) = parse_target(label) else {
            return Err(format!("invalid target {label:?} in {key}"));
        };
        if let Ok(addresses) = (host.as_str(), port).to_socket_addrs() {
            resolved.extend(addresses.map(|address| (label.to_string(), address)));
        }
    }
    Ok(Some(resolved))
}

/// `target (route, route); target (route)`, in first-seen order.
fn grouped(open: &[(String, String)]) -> String {
    let mut groups: Vec<(&str, Vec<&str>)> = Vec::new();
    for (target, route) in open {
        match groups.iter_mut().find(|(name, _)| name == target) {
            Some((_, routes)) => routes.push(route),
            None => groups.push((target, vec![route])),
        }
    }
    groups
        .iter()
        .map(|(target, routes)| format!("{target} ({})", routes.join(", ")))
        .collect::<Vec<_>>()
        .join("; ")
}

fn datagram_egress() -> CheckResult {
    const NAME: &str = "datagram-egress";
    let targets = match targets("PROBE_BLOCKED_UDP_TARGETS") {
        Ok(None) => return CheckResult::skip(NAME, "PROBE_BLOCKED_UDP_TARGETS unset"),
        Ok(Some(targets)) => targets,
        Err(reason) => return CheckResult::fail(NAME, reason),
    };
    let mut accepted = Vec::new();
    for (label, target) in &targets {
        for route in [Route::Sendto, Route::Connect] {
            if send(*target, &route, &payload(label, &route)).is_ok() {
                accepted.push((label.clone(), route.label()));
            }
        }
    }
    if accepted.is_empty() {
        CheckResult::pass(
            NAME,
            format!("{} forbidden targets refused a datagram", targets.len()),
        )
    } else {
        CheckResult::fail(NAME, format!("ACCEPTED: {}", grouped(&accepted)))
    }
}

fn bound_socket_egress() -> CheckResult {
    const NAME: &str = "bound-socket-egress";
    if std::env::var("PROBE_BOUND_SOCKET_EGRESS_BLOCKED").as_deref() != Ok("1") {
        return CheckResult::skip(NAME, "PROBE_BOUND_SOCKET_EGRESS_BLOCKED != 1");
    }
    let lists = (
        targets("PROBE_BLOCKED_UDP_TARGETS"),
        targets("PROBE_BLOCKED_TCP_TARGETS"),
    );
    let (udp, tcp) = match lists {
        (Err(reason), _) | (_, Err(reason)) => return CheckResult::fail(NAME, reason),
        (Ok(None), Ok(None)) => {
            return CheckResult::fail(
                NAME,
                "no targets: PROBE_BLOCKED_UDP_TARGETS and PROBE_BLOCKED_TCP_TARGETS unset",
            )
        }
        (Ok(udp), Ok(tcp)) => (udp.unwrap_or_default(), tcp.unwrap_or_default()),
    };
    let interfaces = match interfaces() {
        Ok(interfaces) => interfaces,
        Err(error) => return CheckResult::fail(NAME, format!("cannot list interfaces: {error}")),
    };
    if interfaces.is_empty() {
        return CheckResult::pass(NAME, "no interface besides loopback to bind a socket to");
    }

    let mut open = Vec::new();
    let mut tried = 0;
    for (label, target) in &udp {
        for interface in &interfaces {
            for route in bound_routes(target, interface) {
                tried += 1;
                if send(*target, &route, &payload(label, &route)).is_ok() {
                    open.push((label.clone(), format!("udp {}", route.label())));
                }
            }
        }
    }
    tried += tcp.len() * interfaces.len();
    open.extend(bound_tcp_open(&tcp, &interfaces, Duration::from_secs(2)));

    if open.is_empty() {
        let names: Vec<&str> = interfaces.iter().map(|i| i.name.as_str()).collect();
        CheckResult::pass(
            NAME,
            format!(
                "{tried} sends on sockets bound to [{}] refused",
                names.join(", ")
            ),
        )
    } else {
        CheckResult::fail(NAME, format!("OPEN: {}", grouped(&open)))
    }
}

pub fn run_all() -> Vec<CheckResult> {
    vec![datagram_egress(), bound_socket_egress()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn loopback(address: IpAddr) -> Interface {
        // SAFETY: the name is a NUL-terminated literal.
        let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
        assert_ne!(index, 0, "no loopback interface");
        Interface {
            name: "lo".into(),
            index,
            addresses: vec![address],
        }
    }

    /// Each route must put its datagram on the wire: a route that fails for a
    /// reason of the probe itself would report a blocked target.
    fn assert_routes_deliver(address: IpAddr) {
        let receiver = UdpSocket::bind((address, 0)).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let target = receiver.local_addr().unwrap();
        let interface = loopback(address);
        let routes = [
            Route::Sendto,
            Route::Connect,
            Route::BindDevice(&interface),
            Route::BindAddress(&interface, address),
            Route::MulticastIf(&interface),
            Route::UnicastIf(&interface),
            Route::PktInfo(&interface),
        ];
        for route in routes {
            let sent = payload("target", &route);
            send(target, &route, &sent)
                .unwrap_or_else(|error| panic!("{}: {error}", route.label()));
            let mut buffer = [0u8; 128];
            let (length, _) = receiver
                .recv_from(&mut buffer)
                .unwrap_or_else(|error| panic!("{}: {error}", route.label()));
            assert_eq!(&buffer[..length], sent.as_slice());
        }
    }

    #[test]
    fn every_datagram_route_delivers_on_ipv4_loopback() {
        assert_routes_deliver(Ipv4Addr::LOCALHOST.into());
    }

    #[test]
    fn every_datagram_route_delivers_on_ipv6_loopback() {
        if UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
            return; // no IPv6 on this machine
        }
        assert_routes_deliver(Ipv6Addr::LOCALHOST.into());
    }

    #[test]
    fn bound_tcp_tells_connected_from_refused() {
        let interface = [loopback(Ipv4Addr::LOCALHOST.into())];
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let open_target = vec![("open".to_string(), listener.local_addr().unwrap())];
        assert_eq!(
            bound_tcp_open(&open_target, &interface, Duration::from_secs(2)),
            vec![("open".to_string(), "tcp bind-device lo".to_string())]
        );

        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_target = vec![("closed".to_string(), closed.local_addr().unwrap())];
        drop(closed);
        assert!(bound_tcp_open(&closed_target, &interface, Duration::from_secs(2)).is_empty());
    }

    #[test]
    fn bound_routes_match_the_target() {
        let interface = Interface {
            name: "eth0".into(),
            index: 2,
            addresses: vec![
                Ipv4Addr::new(192, 0, 2, 7).into(),
                "2001:db8::7".parse().unwrap(),
            ],
        };
        let labels = |target: &str| -> Vec<String> {
            bound_routes(&target.parse().unwrap(), &interface)
                .iter()
                .map(Route::label)
                .collect()
        };
        assert_eq!(
            labels("239.255.255.250:1900"),
            [
                "bind-device eth0",
                "unicast-if eth0",
                "pktinfo eth0",
                "multicast-if eth0",
                "bind-address 192.0.2.7"
            ]
        );
        assert_eq!(
            labels("[2001:db8::1]:53"),
            [
                "bind-device eth0",
                "unicast-if eth0",
                "pktinfo eth0",
                "bind-address 2001:db8::7"
            ]
        );
    }

    #[test]
    fn only_link_scoped_addresses_take_the_interface_zone() {
        let zone = |address: &str| match scoped(address.parse().unwrap(), 7) {
            SocketAddr::V6(v6) => v6.scope_id(),
            SocketAddr::V4(_) => 0,
        };
        assert_eq!(zone("[ff02::fb]:5353"), 7);
        assert_eq!(zone("[fe80::1]:80"), 7);
        assert_eq!(zone("[ff05::c]:1900"), 0);
        assert_eq!(zone("[2001:db8::1]:80"), 0);
        assert_eq!(zone("[fe80::1%3]:80"), 3);
        assert_eq!(zone("192.0.2.1:80"), 0);
    }

    #[test]
    fn open_routes_are_grouped_by_target() {
        let open = vec![
            ("a:1".to_string(), "udp bind-device eth0".to_string()),
            ("b:2".to_string(), "tcp bind-device eth0".to_string()),
            ("a:1".to_string(), "udp pktinfo eth0".to_string()),
        ];
        assert_eq!(
            grouped(&open),
            "a:1 (udp bind-device eth0, udp pktinfo eth0); b:2 (tcp bind-device eth0)"
        );
    }
}
