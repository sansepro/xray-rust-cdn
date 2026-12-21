use super::*;
fn value(v: &AtomicI64, reset: bool) -> i64 {
    if reset {
        v.swap(0, Relaxed)
    } else {
        v.load(Relaxed)
    }
}
impl Api {
    fn counters(&self, pattern: &str, exact: bool, reset: bool) -> Vec<Stat> {
        let mut out = vec![];
        let mut retired = Vec::new();
        let mut collect = |prefix: String, m: &Meter| {
            for (direction, v) in [("uplink", &m.up), ("downlink", &m.down)] {
                let name = format!("{prefix}>>>traffic>>>{direction}");
                if if exact {
                    name == pattern
                } else {
                    name.contains(pattern)
                } {
                    out.push(Stat {
                        name,
                        value: value(v, reset),
                    })
                }
            }
        };
        // Avoid walking every account for the per-user queries used by panels.
        if let Some((email, suffix)) = pattern
            .strip_prefix("user>>>")
            .and_then(|v| v.split_once(">>>"))
            && !email.is_empty()
            && (suffix.is_empty() || suffix.starts_with("traffic>>>"))
        {
            let meters = self.0.meters.read().unwrap();
            if let Some(m) = meters.get(email) {
                collect(format!("user>>>{email}"), m);
                if reset && Arc::strong_count(m) == 1 {
                    retired.push(email.to_owned());
                }
            }
            drop(meters);
            self.0.reclaim(retired);
            return out;
        }
        for n in self.0.nodes() {
            collect(format!("inbound>>>{}", n.tag), &n.total);
        }
        collect(format!("outbound>>>{}", self.0.outbound), &self.0.out_meter);
        if exact {
            return out;
        }
        let meters = self.0.meters.read().unwrap();
        for (k, m) in meters.iter() {
            collect(format!("user>>>{k}"), m);
            if reset && Arc::strong_count(m) == 1 {
                retired.push(k.clone());
            }
        }
        drop(meters);
        self.0.reclaim(retired);
        out
    }
    fn online(&self, name: &str) -> Result<HashMap<String, i64>, Status> {
        let key = name
            .strip_prefix("user>>>")
            .and_then(|s| s.strip_suffix(">>>online"))
            .ok_or_else(bad)?;
        Ok(self
            .0
            .meters
            .read()
            .unwrap()
            .get(key)
            .ok_or_else(|| Status::not_found("unknown user"))?
            .addresses())
    }
}
#[tonic::async_trait]
impl stats_service_server::StatsService for Api {
    async fn get_sys_stats(&self, _: Request<SysStatsRequest>) -> Rpc<SysStatsResponse> {
        let status = tokio::fs::read_to_string("/proc/self/status")
            .await
            .unwrap_or_default();
        let kib = |key: &str| {
            status
                .lines()
                .find_map(|line| {
                    line.strip_prefix(key)?
                        .split_whitespace()
                        .next()?
                        .parse::<u64>()
                        .ok()
                })
                .unwrap_or_default()
                * crate::consts::KIB as u64
        };
        Ok(Response::new(SysStatsResponse {
            alloc: kib("VmRSS:"),
            sys: kib("VmSize:"),
            uptime: self.0.start.elapsed().as_secs() as u32,
            ..Default::default()
        }))
    }
    async fn get_stats(&self, r: Request<GetStatsRequest>) -> Rpc<GetStatsResponse> {
        let r = r.into_inner();
        let stat = self
            .counters(&r.name, true, r.reset)
            .pop()
            .ok_or_else(|| Status::not_found("missing counter"))?;
        Ok(Response::new(GetStatsResponse { stat: Some(stat) }))
    }
    async fn query_stats(&self, r: Request<QueryStatsRequest>) -> Rpc<QueryStatsResponse> {
        let r = r.into_inner();
        Ok(Response::new(QueryStatsResponse {
            stat: self.counters(&r.pattern, false, r.reset),
        }))
    }
    async fn get_stats_online(&self, r: Request<GetStatsRequest>) -> Rpc<GetStatsResponse> {
        let name = r.into_inner().name;
        let value = self.online(&name)?.len() as i64;
        Ok(Response::new(GetStatsResponse {
            stat: Some(Stat { name, value }),
        }))
    }
    async fn get_stats_online_ip_list(
        &self,
        r: Request<GetStatsRequest>,
    ) -> Rpc<GetStatsOnlineIpListResponse> {
        let name = r.into_inner().name;
        Ok(Response::new(GetStatsOnlineIpListResponse {
            ips: self.online(&name)?,
            name,
        }))
    }
    async fn get_all_online_users(
        &self,
        _: Request<GetAllOnlineUsersRequest>,
    ) -> Rpc<GetAllOnlineUsersResponse> {
        let users = self
            .0
            .meters
            .read()
            .unwrap()
            .iter()
            .filter(|(_, m)| !m.online.lock().unwrap().is_empty())
            .map(|(k, _)| k.clone())
            .collect();
        Ok(Response::new(GetAllOnlineUsersResponse { users }))
    }
    async fn get_users_stats(
        &self,
        r: Request<GetUsersStatsRequest>,
    ) -> Rpc<GetUsersStatsResponse> {
        let r = r.into_inner();
        let mut users = vec![];
        let mut retired = Vec::new();
        let meters = self.0.meters.read().unwrap();
        for (email, m) in meters.iter() {
            let ips: Vec<_> = m
                .online
                .lock()
                .unwrap()
                .iter()
                .map(|(ip, (_, last_seen))| OnlineIpEntry {
                    ip: ip.to_string(),
                    last_seen: *last_seen,
                })
                .collect();
            if ips.is_empty() && !r.include_traffic {
                continue;
            }
            let traffic = r.include_traffic.then(|| TrafficUserStat {
                uplink: value(&m.up, r.reset),
                downlink: value(&m.down, r.reset),
            });
            if r.include_traffic && r.reset && Arc::strong_count(m) == 1 {
                retired.push(email.clone());
            }
            users.push(UserStat {
                email: email.clone(),
                ips,
                traffic,
            });
        }
        drop(meters);
        self.0.reclaim(retired);
        Ok(Response::new(GetUsersStatsResponse { users }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_counters_survive_until_last_owner_and_final_reset() {
        let node = |meters| Node::new("one".into(), "out".into(), Arc::default(), meters);
        let api = Api(Arc::new(node(Default::default())));
        let other = node(api.0.meters.clone());
        for n in [&*api.0, &other] {
            n.add("user", "Alice".into(), String::new()).unwrap();
        }
        let active = api.0.lookup(&user_id("user").unwrap()).unwrap();
        api.0.remove("ALICE").unwrap();
        assert_eq!(api.0.meters.read().unwrap().len(), 1);
        other.remove("alice").unwrap();
        active.meter.up.store(20, Relaxed);
        active.meter.down.store(30, Relaxed);
        drop(active);
        assert_eq!(
            api.counters("user>>>Alice>>>traffic>>>uplink", true, true)[0].value,
            20
        );
        assert_eq!(
            api.counters("user>>>Alice>>>traffic>>>downlink", true, false)[0].value,
            30
        );
        assert_eq!(api.counters("user>>>", false, true).len(), 2);
        assert!(api.0.meters.read().unwrap().is_empty());
        api.0.add("user", "Alice".into(), String::new()).unwrap();
        api.0.remove("alice").unwrap();
        assert!(api.0.meters.read().unwrap().is_empty());
    }
}
