use super::*;
use crate::xray::proxy::vless::encoding::Addons;
use prost::Message;

use uuid::Uuid;
pub(super) struct Input {
    pub(super) wire: crate::xhttp::Reader,

    pub(super) buf: BytesMut,
}
impl Input {
    pub(super) async fn more(&mut self) -> Result<bool> {
        if self.buf.capacity() == self.buf.len() {
            self.buf.reserve(limits::VLESS_READ_BYTES);
        }
        Ok(self.wire.read_buf(&mut self.buf).await? > 0)
    }
    pub(super) async fn take(&mut self, n: usize) -> Result<BytesMut> {
        while self.buf.len() < n {
            if !self.more().await? {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "incomplete VLESS frame",
                )
                .into());
            }
        }
        Ok(self.buf.split_to(n))
    }
    async fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1).await?[0])
    }
    pub(super) async fn header(&mut self, n: &Node) -> Result<(Arc<Client>, u8, String, u16)> {
        ensure!(self.byte().await? == 0, "VLESS version");
        let id = Uuid::from_slice(&self.take(16).await?)?;
        let Some(user) = n.lookup(&id) else {
            diag::USER.record();
            bail!("unknown user")
        };
        let len = self.byte().await? as usize;
        let extra = Addons::decode(self.take(len).await?.freeze())?;
        ensure!(
            extra.flow == user.flow && extra.seed.is_empty(),
            "flow mismatch"
        );
        let command = self.byte().await?;
        if command == 3 {
            return Ok((user, 3, String::new(), 0));
        }
        ensure!(command == 1 || command == 2, "unsupported VLESS command");
        let p = self.take(2).await?;
        let port = u16::from_be_bytes([p[0], p[1]]);
        ensure!(port > 0);
        let host = match self.byte().await? {
            1 => {
                std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&self.take(4).await?[..])?).to_string()
            }
            2 => {
                let len = self.byte().await? as usize;
                let raw = self.take(len).await?;
                let s = std::str::from_utf8(&raw)?;
                ensure!(
                    !s.is_empty()
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
                );
                s.to_owned()
            }
            3 => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&self.take(16).await?[..])?)
                .to_string(),
            _ => bail!("invalid address"),
        };
        Ok((user, command, host, port))
    }
}

pub(super) struct Output {
    pub(super) wire: crate::transport::download::Download,

    pub(super) first: bool,
}
impl Output {
    pub(super) async fn send(&mut self, _user: &Client, data: &[u8]) -> Result<()> {
        if self.first {
            self.wire.write_all(&[0, 0]).await?;
            self.first = false;
        }
        self.wire.write_all(data).await?;
        Ok(())
    }
}
pub(super) struct Body {
    pub(super) input: Input,
}
impl Body {
    pub(super) async fn chunk(&mut self) -> Result<BytesMut> {
        if self.input.buf.is_empty() && !self.input.more().await? {
            return Err(std::io::Error::new(ErrorKind::UnexpectedEof, "incomplete payload").into());
        }
        Ok(self.input.buf.split())
    }
    pub(super) async fn take(&mut self, n: usize) -> Result<BytesMut> {
        self.input.take(n).await
    }
}
