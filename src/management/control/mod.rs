mod handlers;
mod metrics;
mod stats;
use crate::xray::app::log::command::*;

use crate::xray::{
    app::{proxyman::command::*, stats::command::*},
    common::{protocol::User, serial::TypedMessage},
    proxy::vless::Account,
};
pub use metrics::metrics;
use prost::Message;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicI64, Ordering::Relaxed},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tonic::{Request, Response, Status};
use uuid::Uuid;
type Rpc<T> = Result<Response<T>, Status>;

#[derive(Default)]
pub struct Meter {
    pub up: AtomicI64,
    pub down: AtomicI64,
    online: Mutex<HashMap<IpAddr, (usize, i64)>>,
}
impl Meter {
    fn addresses(&self) -> HashMap<String, i64> {
        self.online
            .lock()
            .unwrap()
            .iter()
            .map(|(ip, (_, t))| (ip.to_string(), *t))
            .collect()
    }
    pub fn enter(self: &Arc<Self>, ip: IpAddr) -> Visit {
        let mut guard = self.online.lock().unwrap();
        let pair = guard.entry(ip).or_default();
        pair.0 += 1;
        pair.1 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        drop(guard);
        Visit(self.clone(), ip)
    }
}
pub struct Visit(Arc<Meter>, IpAddr);
impl Drop for Visit {
    fn drop(&mut self) {
        let mut g = self.0.online.lock().unwrap();
        if let Some(v) = g.get_mut(&self.1) {
            v.0 -= 1;
            if v.0 == 0 {
                g.remove(&self.1);
            }
        }
    }
}
pub struct Client {
    pub(crate) speed: std::sync::OnceLock<Arc<crate::proxy::speed::User>>,
    pub id: Uuid,

    pub flow: String,
    pub email: String,
    pub meter: Arc<Meter>,
}
impl Client {
    fn user(&self) -> User {
        let account = Account {
            id: self.id.to_string(),
            flow: self.flow.clone(),
            ..Default::default()
        };
        User {
            email: self.email.clone(),
            level: 0,
            account: Some(TypedMessage {
                r#type: "xray.proxy.vless.Account".into(),
                value: account.encode_to_vec(),
            }),
        }
    }
}
#[derive(Default)]
struct Index {
    users: HashMap<Uuid, Arc<Client>>,
    emails: HashMap<String, Uuid>,
}
pub struct Node {
    pub api_inbound: Option<String>,
    pub tag: String,

    pub outbound: String,
    pub total: Meter,
    pub out_meter: Arc<Meter>,
    meters: Arc<RwLock<HashMap<String, Arc<Meter>>>>,

    pub others: std::sync::OnceLock<Vec<Arc<Node>>>,
    start: Instant,
    idx: RwLock<Index>,
}
// Xray's string IDs are UUIDv5 values in the nil namespace.
pub fn user_id(id: &str) -> Result<Uuid, Status> {
    if (1..=30).contains(&id.len()) {
        use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
        let mut hash = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        hash.update(&[0; 16]);
        hash.update(id.as_bytes());
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&hash.finish().as_ref()[..16]);
        return Ok(uuid::Builder::from_sha1_bytes(bytes).into_uuid());
    }
    Uuid::parse_str(id).map_err(|_| Status::invalid_argument("invalid VLESS user ID"))
}
impl Node {
    pub fn new(
        tag: String,

        outbound: String,

        out_meter: Arc<Meter>,
        meters: Arc<RwLock<HashMap<String, Arc<Meter>>>>,
    ) -> Self {
        Self {
            api_inbound: None,

            tag,

            outbound,
            total: Meter::default(),

            out_meter,
            meters,
            others: Default::default(),
            start: Instant::now(),
            idx: Default::default(),
        }
    }
    pub(crate) fn user_count(&self) -> usize {
        self.idx.read().unwrap().users.len()
    }
    pub fn lookup(&self, id: &Uuid) -> Option<Arc<Client>> {
        self.idx.read().unwrap().users.get(id).cloned()
    }
    // Go VLESS indexes by strings.ToLower but preserves the original
    // spelling on the wire, for routing, and in traffic counter names.
    fn email_key(&self, email: &str) -> String {
        email
            .chars()
            .map(|c| c.to_lowercase().next().unwrap_or(c))
            .collect()
    }
    pub fn add(&self, id: &str, email: String, flow: String) -> Result<(), Status> {
        let id = user_id(id)?;
        if !flow.is_empty() || email.contains(">>>") {
            return Err(Status::invalid_argument("unsupported flow or email"));
        }
        let key = self.email_key(&email);
        let mut idx = self.idx.write().unwrap();
        if idx.users.contains_key(&id) || !email.is_empty() && idx.emails.contains_key(&key) {
            return Err(Status::already_exists("user already exists"));
        }
        let meter = if email.is_empty() {
            Arc::default()
        } else {
            idx.emails.insert(key, id);
            self.meters
                .write()
                .unwrap()
                .entry(email.clone())
                .or_default()
                .clone()
        };
        idx.users.insert(
            id,
            Arc::new(Client {
                speed: Default::default(),
                id,
                email,
                flow,
                meter,
            }),
        );
        Ok(())
    }
    // A counter can outlive a removed user while an inbound, active connection
    // or uncollected traffic still needs it. Recheck under the registry lock.
    fn reclaim(&self, candidates: Vec<String>) {
        if candidates.is_empty() {
            return;
        }
        let mut meters = self.meters.write().unwrap();
        for email in candidates {
            if let Some(m) = meters.get_mut(&email).and_then(Arc::get_mut)
                && *m.up.get_mut() == 0
                && *m.down.get_mut() == 0
            {
                meters.remove(&email);
            }
        }
    }

    fn remove(&self, email: &str) -> Result<(), Status> {
        let mut idx = self.idx.write().unwrap();
        let id = idx
            .emails
            .remove(&self.email_key(email))
            .ok_or_else(|| Status::not_found("user not found"))?;
        let removed = idx.users.remove(&id);
        drop(idx);
        if let Some(user) = removed {
            let name = user.email.clone();
            drop(user);
            self.reclaim(vec![name]);
        }
        Ok(())
    }

    fn nodes(&self) -> impl Iterator<Item = &Node> {
        std::iter::once(self).chain(self.others.get().into_iter().flatten().map(Arc::as_ref))
    }
    fn check(&self, tag: &str) -> Result<&Node, Status> {
        self.nodes()
            .find(|n| n.tag == tag)
            .ok_or_else(|| Status::not_found("inbound not found"))
    }
}
#[derive(Clone)]
pub struct Api(pub Arc<Node>);
fn bad() -> Status {
    Status::invalid_argument("invalid operation")
}
#[tonic::async_trait]
impl logger_service_server::LoggerService for Api {
    async fn restart_logger(&self, _: Request<RestartLoggerRequest>) -> Rpc<RestartLoggerResponse> {
        crate::logs::reopen()
            .await
            .map_err(|_| Status::internal("failed to reopen logs"))?;
        Ok(Response::new(RestartLoggerResponse {}))
    }
}
pub async fn serve(node: Arc<Node>, listen: String) -> anyhow::Result<()> {
    use tonic::transport::Server;
    let api = Api(node);
    let router = Server::builder()
        .add_service(logger_service_server::LoggerServiceServer::new(api.clone()))
        .add_service(handler_service_server::HandlerServiceServer::new(
            api.clone(),
        ))
        .add_service(stats_service_server::StatsServiceServer::new(api));
    if listen.starts_with('@') {
        let sock = std::os::unix::net::UnixListener::bind_addr(&crate::transport::unix::address(
            &listen,
        )?)?;
        sock.set_nonblocking(true)?;
        router
            .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(
                tokio::net::UnixListener::from_std(sock)?,
            ))
            .await?;
    } else {
        router.serve(listen.parse()?).await?
    }
    Ok(())
}
