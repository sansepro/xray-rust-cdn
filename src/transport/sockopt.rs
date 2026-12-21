use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use std::{net::SocketAddr, os::fd::AsRawFd, time::Duration};
use tokio::net::TcpListener;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Options {
    tcp_fast_open: Option<FastOpen>,
    tcp_keep_alive_idle: i32,
    tcp_keep_alive_interval: i32,
    tcp_congestion: String,
    tcp_window_clamp: i32,
    tcp_max_seg: u32,
    tcp_user_timeout: u32,
    v6only: bool,
    interface: String,
    mark: u32,
    tcp_mptcp: bool,
    tproxy: String,
    pub tcp_no_delay: Option<bool>,
    accept_proxy_protocol: bool,
    domain_strategy: String,
    dialer_proxy: String,
    penetrate: bool,
    custom_sockopt: Option<Vec<serde_json::Value>>,
    trusted_x_forwarded_for: Option<Vec<String>>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum FastOpen {
    Enabled(bool),
    Queue(u32),
}
fn set(s: &Socket, key: i32, n: i32) -> std::io::Result<()> {
    // SAFETY: fd is borrowed for this call and n is a live Linux int.
    let r = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_TCP,
            key,
            (&n as *const i32).cast(),
            std::mem::size_of_val(&n) as _,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}
impl Options {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.accept_proxy_protocol,
            "sockopt.acceptProxyProtocol=true unsupported"
        );
        ensure!(
            matches!(self.tproxy.as_str(), "" | "off") && !self.penetrate,
            "transparent proxy unsupported"
        );
        ensure!(
            self.dialer_proxy.is_empty()
                && self.custom_sockopt.as_ref().is_none_or(Vec::is_empty)
                && self
                    .trusted_x_forwarded_for
                    .as_ref()
                    .is_none_or(Vec::is_empty),
            "unsupported sockopt forwarding settings"
        );
        ensure!(!self.tcp_congestion.contains('\0') && !self.interface.contains('\0'));
        if !self.domain_strategy.is_empty() && !self.domain_strategy.eq_ignore_ascii_case("AsIs") {
            eprintln!("sockopt.domainStrategy applies to outbound dialing only")
        }
        Ok(())
    }
    pub fn listen(&self, addr: SocketAddr) -> Result<TcpListener> {
        let s = Socket::new(
            Domain::for_address(addr),
            Type::STREAM,
            Some(if self.tcp_mptcp {
                Protocol::from(262)
            } else {
                Protocol::TCP
            }),
        )?;
        s.set_nonblocking(true)?;
        s.set_reuse_address(true)?;
        if addr.is_ipv6() {
            s.set_only_v6(self.v6only)?;
        }
        if self.mark != 0 {
            s.set_mark(self.mark).context("sockopt.mark")?
        }
        if !self.interface.is_empty() {
            s.bind_device(Some(self.interface.as_bytes()))
                .context("sockopt.interface")?
        }
        if let Some(tfo) = &self.tcp_fast_open {
            let n = match tfo {
                FastOpen::Enabled(true) => crate::consts::relay::FAST_OPEN_QUEUE,
                FastOpen::Enabled(false) => 0,
                FastOpen::Queue(n) => i32::try_from(*n)?,
            };
            if let Err(e) = set(&s, libc::TCP_FASTOPEN, n) {
                eprintln!("sockopt.tcpFastOpen unavailable: {e}")
            }
        }
        if self.tcp_keep_alive_idle > 0 || self.tcp_keep_alive_interval > 0 {
            let mut ka = TcpKeepalive::new();
            if self.tcp_keep_alive_idle > 0 {
                ka = ka.with_time(Duration::from_secs(self.tcp_keep_alive_idle as u64))
            }
            if self.tcp_keep_alive_interval > 0 {
                ka = ka.with_interval(Duration::from_secs(self.tcp_keep_alive_interval as u64))
            }
            s.set_tcp_keepalive(&ka).context("sockopt TCP keepalive")?;
        } else if self.tcp_keep_alive_idle < 0 || self.tcp_keep_alive_interval < 0 {
            s.set_keepalive(false)?;
        }
        if !self.tcp_congestion.is_empty()
            && let Err(e) = s.set_tcp_congestion(self.tcp_congestion.as_bytes())
        {
            eprintln!("sockopt.tcpCongestion unavailable, using OS default: {e}")
        }
        if self.tcp_window_clamp > 0 {
            set(&s, libc::TCP_WINDOW_CLAMP, self.tcp_window_clamp)
                .context("sockopt.tcpWindowClamp")?
        }
        if self.tcp_max_seg > 0 {
            s.set_tcp_mss(self.tcp_max_seg)
                .context("sockopt.tcpMaxSeg")?
        }
        if self.tcp_user_timeout > 0 {
            s.set_tcp_user_timeout(Some(Duration::from_millis(self.tcp_user_timeout as u64)))
                .context("sockopt.tcpUserTimeout")?
        }
        s.bind(&addr.into())?;
        s.listen(crate::consts::relay::LISTEN_BACKLOG)?;
        Ok(TcpListener::from_std(s.into())?)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn keepalive() {
        let opt:Options=serde_json::from_str(r#"{"tcpFastOpen":false,"tcpKeepAliveIdle":60,"tcpKeepAliveInterval":12,"tcpUserTimeout":30000}"#).unwrap();
        let sock = opt.listen("127.0.0.1:0".parse().unwrap()).unwrap();
        let s = socket2::SockRef::from(&sock);
        assert!(s.keepalive().unwrap());
        assert_eq!(s.tcp_user_timeout().unwrap(), Some(Duration::from_secs(30)));
    }
}
