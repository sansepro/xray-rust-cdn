use std::{io, net::SocketAddr, time::Duration};
use tokio::net::TcpStream;

// Keep DNS order within each family. Only race destinations already allowed by routing.
pub async fn connect(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let Some(first) = addrs.first() else {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no usable destination",
        ));
    };
    let prefer_v4 = first.is_ipv4();
    if addrs.iter().all(|a| a.is_ipv4() == prefer_v4) {
        return TcpStream::connect(addrs).await;
    }
    let dial = |v4| async move {
        let mut last = None;
        for addr in addrs.iter().filter(|a| a.is_ipv4() == v4) {
            match TcpStream::connect(*addr).await {
                Ok(socket) => return Ok(socket),
                Err(err) => last = Some(err),
            }
        }
        Err(last.unwrap())
    };
    let primary = dial(prefer_v4);
    tokio::pin!(primary);
    tokio::select! {
        result=&mut primary=>match result {
            Ok(socket)=>Ok(socket),
            Err(first)=>dial(!prefer_v4).await.map_err(|second|best_error(first,second)),
        },
        _=tokio::time::sleep(Duration::from_millis(250))=>{
            let fallback=dial(!prefer_v4);
            tokio::pin!(fallback);
            tokio::select!{
                result=&mut primary=>match result{ Ok(s)=>Ok(s), Err(e)=>fallback.await.map_err(|f|best_error(e,f)) },
                result=&mut fallback=>match result{Ok(s)=>Ok(s), Err(e)=>primary.await.map_err(|p|best_error(p,e))},
            }
        }
    }
}
fn best_error(first: io::Error, second: io::Error) -> io::Error {
    if matches!(
        second.kind(),
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable
    ) {
        first
    } else {
        second
    }
}

pub fn family(addrs: &[SocketAddr]) -> &'static str {
    match (
        addrs.iter().any(SocketAddr::is_ipv4),
        addrs.iter().any(SocketAddr::is_ipv6),
    ) {
        (true, true) => "IPv4/IPv6",
        (false, true) => "IPv6",
        (true, false) => "IPv4",
        _ => "no addresses",
    }
}

// UDP connect only selects a local route. Try the next approved destination
// when the configured family is unavailable, before sending the first packet.
pub async fn udp(addrs: &[SocketAddr]) -> anyhow::Result<(tokio::net::UdpSocket, SocketAddr)> {
    use anyhow::Context;
    let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
    for &addr in addrs {
        let local = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        match tokio::net::UdpSocket::bind(local).await {
            Ok(sock) => match sock.connect(addr).await {
                Ok(()) => return Ok((sock, addr)),
                Err(err) => last = err,
            },
            Err(err) => last = err,
        }
        if !matches!(
            last.kind(),
            io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::AddrNotAvailable
                | io::ErrorKind::Unsupported
        ) && last.raw_os_error() != Some(libc::EAFNOSUPPORT)
        {
            break;
        }
    }
    Err(last).with_context(|| format!("outbound UDP connect ({})", family(addrs)))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn next_family() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = server.local_addr().unwrap();
        let conn = super::connect(&["[::1]:0".parse().unwrap(), local])
            .await
            .unwrap();
        assert_eq!(conn.peer_addr().unwrap(), local);
    }
}
