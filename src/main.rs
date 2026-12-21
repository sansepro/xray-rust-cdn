mod consts;
mod management;
use management::{cli, control, logs};
mod routing;
use routing::{dns, geo, route, sniff, webhook};
mod transport;
use transport::{sockopt, xhttp};
mod proxy;
use proxy::relay;
mod config;
use config::{Entry, load, parse};
include!(concat!(env!("OUT_DIR"), "/types.rs"));
use anyhow::{Context, Result, bail, ensure};
use std::time::Duration;
#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    let mut args = std::env::args().skip(1).peekable();
    match args.peek().map(String::as_str) {
        Some("version" | "-version" | "--version") => {
            println!(
                "Xray {} (Xray Rust CDN, VLESS XHTTP packet-up)",
                option_env!("XRAY_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
            );
            return Ok(());
        }
        Some("help" | "-h" | "--help") => {
            println!(
                "xray run [-test] [-config FILE|stdin:|@SOCKET:/path] [-format json]\nxray version | x25519 [-i KEY] | uuid [-i TEXT] | api"
            );
            return Ok(());
        }
        Some("uuid") => {
            args.next();
            if let Some(flag) = args.next() {
                ensure!(flag == "-i", "uuid [-i TEXT]");
                let id = args.next().context("missing user ID")?;
                ensure!(args.next().is_none());
                println!("{}", control::user_id(&id)?);
                return Ok(());
            }
            let mut raw = [0; 16];
            use aws_lc_rs::rand::{SecureRandom, SystemRandom};
            SystemRandom::new()
                .fill(&mut raw)
                .map_err(|_| anyhow::anyhow!("RNG unavailable"))?;
            println!("{}", uuid::Builder::from_random_bytes(raw).into_uuid());
            return Ok(());
        }
        Some("x25519") => {
            args.next();
            return match args.collect::<Vec<_>>().as_slice() {
                [] => management::keypair(None),
                [i, k] if i == "-i" => management::keypair(Some(k)),
                _ => bail!("x25519 [-i KEY]"),
            };
        }
        Some("api") => return cli::run(args.skip(1).collect()).await,
        Some("run") => {
            args.next();
        }
        _ => {}
    }
    let (mut test, mut path) = (false, None);
    while let Some(a) = args.next() {
        let (flag, val) = a
            .split_once('=')
            .map_or((a.as_str(), None), |(a, b)| (a, Some(b)));
        let mut value = || {
            val.map(str::to_owned)
                .or_else(|| args.next())
                .context("missing flag value")
        };
        match flag {
            "-test" | "--test" if val.is_none() => test = true,
            "-c" | "--c" | "-config" | "--config" => {
                ensure!(path.is_none(), "multiple configs unsupported");
                path = Some(value()?)
            }
            "-format" | "--format" => ensure!(
                matches!(value()?.as_str(), "auto" | "json"),
                "only JSON supported"
            ),
            _ => bail!("unsupported argument"),
        }
    }
    let mut data = tokio::time::timeout(
        Duration::from_secs(10),
        load(path.as_deref().unwrap_or("config.json")),
    )
    .await??;
    let config::Runtime {
        services: service,
        api,
        metrics,
        logs,
    } = parse(&mut data)?;
    drop(data);
    if test {
        println!("Configuration OK.");
        return Ok(());
    }
    logs.start()?;
    let node = service[0].node.clone();
    let mut tasks = tokio::task::JoinSet::new();
    if *xhttp::diagnostics::ENABLED {
        tokio::spawn(xhttp::diagnostics::report_upload());
    }
    let (shutdown, stop) = tokio::sync::watch::channel(());
    for srv in service {
        tasks.spawn(srv.run(stop.clone()));
    }
    drop(stop);
    let vars = control::metrics(node.clone(), metrics);
    let control = async {
        if let Some(addr) = api {
            control::serve(node, addr).await
        } else {
            std::future::pending().await
        }
    };
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let result = tokio::select! {
        res=vars=>res,
        res=tasks.join_next()=>res.context("no listeners")??,
        res=control=>res,
        _=tokio::signal::ctrl_c()=>Ok(()),
        _=term.recv()=>Ok(())
    };
    tasks.shutdown().await;
    // Stop accepting, close idle keep-alives and let active HTTP responses finish.
    shutdown.send_replace(());
    if tokio::time::timeout(Duration::from_secs(2), shutdown.closed())
        .await
        .is_err()
    {
        eprintln!("warning: closing remaining HTTP connections after shutdown deadline");
    }
    webhook::drain().await;
    logs::flush().await;
    result
}
