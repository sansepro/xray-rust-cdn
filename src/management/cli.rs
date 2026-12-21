use crate::xray::{
    app::{proxyman::command::*, stats::command::*},
    common::{protocol::User, serial::TypedMessage},
    proxy::vless::Account,
};
use anyhow::{Context, Result, bail, ensure};
use prost::Message;
use serde_json::{Value, json};
use std::time::Duration;
fn print_stat(s: Stat) -> Value {
    json!({"name":s.name,"value":s.value.to_string()})
}
fn typed(name: &str, value: impl Message) -> Option<TypedMessage> {
    Some(TypedMessage {
        r#type: name.into(),
        value: value.encode_to_vec(),
    })
}
pub async fn run(args: Vec<String>) -> Result<()> {
    let mut iter = args.into_iter();
    let cmd = iter.next().unwrap_or_default();
    if cmd.is_empty() || cmd == "help" {
        println!(
            "xray api <stats|statsquery|statssys|statsonline|statsonlineiplist|statsgetallonlineusers|inbounduser|inboundusercount|adu|rmu|lsi -tags|restartlogger> [-server=127.0.0.1:8080]"
        );
        return Ok(());
    }
    let mut endpoint = "127.0.0.1:8080".to_string();
    let (mut tag, mut pattern, mut name, mut email) =
        (String::new(), String::new(), String::new(), String::new());
    let mut reset = false;
    let mut tags_only = false;
    let mut timeout = 3;
    let mut positional = vec![];
    while let Some(a) = iter.next() {
        if !a.starts_with('-') {
            positional.push(a);
            continue;
        }
        let arg = a.trim_start_matches('-');
        let (flag, val) = arg
            .split_once('=')
            .map_or((arg, None), |(a, b)| (a, Some(b)));
        let mut value = || {
            val.map(str::to_string)
                .or_else(|| iter.next())
                .context("missing option value")
        };
        match flag {
            "s" | "server" => endpoint = value()?,
            "t" | "timeout" => timeout = value()?.parse()?,
            "name" => name = value()?,
            "tag" => tag = value()?,
            "pattern" => pattern = value()?,
            "email" => email = value()?,
            "tags" | "isOnlyTags" => tags_only = val.unwrap_or("true").parse()?,
            "reset" => reset = val.unwrap_or("true").parse()?,
            _ => bail!("unknown API flag"),
        }
    }
    let duration = Duration::from_secs(timeout);
    let channel = if let Some(name) = endpoint
        .strip_prefix('@')
        .or_else(|| endpoint.strip_prefix("unix-abstract:"))
    {
        let path: tokio::net::unix::SocketAddr =
            crate::transport::unix::address(&format!("@{name}"))?.into();
        tonic::transport::Endpoint::from_static("http://localhost")
            .connect_timeout(duration)
            .timeout(duration)
            .connect_with_connector(tower::service_fn(move |_| {
                let path = path.clone();
                async move {
                    tokio::net::UnixStream::connect_addr(&path)
                        .await
                        .map(hyper_util::rt::TokioIo::new)
                }
            }))
            .await?
    } else {
        let address: std::net::SocketAddr = endpoint.parse()?;
        ensure!(address.ip().is_loopback(), "local API only");
        tonic::transport::Endpoint::from_shared(format!("http://{address}"))?
            .connect_timeout(duration)
            .timeout(duration)
            .connect()
            .await?
    };
    let mut stats = stats_service_client::StatsServiceClient::new(channel.clone());
    let mut handler = handler_service_client::HandlerServiceClient::new(channel.clone());
    let result = match cmd.as_str() {
        "restartlogger" => {
            use crate::xray::app::log::command::*;
            logger_service_client::LoggerServiceClient::new(channel)
                .restart_logger(RestartLoggerRequest {})
                .await?;
            json!({})
        }
        "lsi" => {
            ensure!(tags_only, "only lsi -tags supported");
            let list = handler
                .list_inbounds(ListInboundsRequest { is_only_tags: true })
                .await?
                .into_inner();
            json!({"inbounds":list.inbounds.into_iter().map(|item|json!({"tag":item.tag})).collect::<Vec<_>>()})
        }
        "statssys" => {
            let v = stats.get_sys_stats(SysStatsRequest {}).await?.into_inner();
            json!({"Uptime":v.uptime,"Alloc":v.alloc.to_string(),"Sys":v.sys.to_string()})
        }
        "statsquery" => {
            let values = stats
                .query_stats(QueryStatsRequest { pattern, reset })
                .await?
                .into_inner();
            json!({"stat":values.stat.into_iter().map(print_stat).collect::<Vec<_>>()})
        }
        "stats" => {
            let v = stats
                .get_stats(GetStatsRequest { name, reset })
                .await?
                .into_inner();
            json!({"stat":v.stat.map(print_stat)})
        }
        "statsonline" => {
            let v = stats
                .get_stats_online(GetStatsRequest {
                    name: format!("user>>>{email}>>>online"),
                    reset: false,
                })
                .await?
                .into_inner();
            json!({"stat":v.stat.map(print_stat)})
        }
        "statsonlineiplist" => {
            let v = stats
                .get_stats_online_ip_list(GetStatsRequest {
                    name: format!("user>>>{email}>>>online"),
                    reset: false,
                })
                .await?
                .into_inner();
            json!({"name":v.name,"ips":v.ips})
        }
        "statsgetallonlineusers" => {
            let v = stats
                .get_all_online_users(GetAllOnlineUsersRequest {})
                .await?
                .into_inner();
            json!({"users":v.users})
        }
        "inboundusercount" => {
            let v = handler
                .get_inbound_users_count(GetInboundUserRequest { tag, email })
                .await?
                .into_inner();
            json!({"count":v.count.to_string()})
        }
        "inbounduser" => {
            let v = handler
                .get_inbound_users(GetInboundUserRequest { tag, email })
                .await?
                .into_inner();
            let mut users = vec![];
            for u in v.users {
                let typed = u.account.context("missing account")?;
                ensure!(typed.r#type == "xray.proxy.vless.Account");
                let account = {
                    let a = Account::decode(&typed.value[..])?;
                    json!({"id":a.id,"flow":a.flow})
                };
                users.push(json!({"email":u.email,"level":u.level,"account":account}));
            }
            json!({"users":users})
        }
        "rmu" => {
            ensure!(
                !tag.is_empty() && !positional.is_empty(),
                "expected -tag and email(s)"
            );
            for mail in positional {
                handler
                    .alter_inbound(AlterInboundRequest {
                        tag: tag.clone(),
                        operation: typed(
                            "xray.app.proxyman.command.RemoveUserOperation",
                            RemoveUserOperation { email: mail },
                        ),
                    })
                    .await?;
            }
            json!({})
        }
        "adu" => {
            ensure!(!positional.is_empty(), "expected inbound JSON file");
            let mut count = 0;
            for source in positional {
                let conf: Value = serde_json::from_slice(&crate::load(&source).await?)?;
                for v in conf["inbounds"].as_array().context("missing inbounds")? {
                    ensure!(v["protocol"] == "vless");
                    let tag = v["tag"].as_str().context("missing tag")?;
                    let values = v["settings"]
                        .get("clients")
                        .or_else(|| v["settings"].get("users"))
                        .context("missing clients")?
                        .clone();
                    let entries: Vec<crate::Entry> = serde_json::from_value(values)?;
                    for c in entries {
                        let user = User {
                            level: c.level,
                            email: c.email,
                            account: {
                                typed(
                                    "xray.proxy.vless.Account",
                                    Account {
                                        id: c.id,
                                        flow: c.flow,
                                        ..Default::default()
                                    },
                                )
                            },
                        };
                        handler
                            .alter_inbound(AlterInboundRequest {
                                tag: tag.to_owned(),
                                operation: typed(
                                    "xray.app.proxyman.command.AddUserOperation",
                                    AddUserOperation { user: Some(user) },
                                ),
                            })
                            .await?;
                        count += 1;
                    }
                }
            }
            json!({"added":count})
        }
        _ => bail!("unsupported api command"),
    };
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}
