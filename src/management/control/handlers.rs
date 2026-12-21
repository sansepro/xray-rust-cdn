use super::*;
#[tonic::async_trait]
impl handler_service_server::HandlerService for Api {
    async fn list_inbounds(&self, r: Request<ListInboundsRequest>) -> Rpc<ListInboundsResponse> {
        if !r.into_inner().is_only_tags {
            return Err(Status::unimplemented("only inbound tags supported"));
        }
        Ok(Response::new(ListInboundsResponse {
            inbounds: self
                .0
                .api_inbound
                .iter()
                .chain(self.0.nodes().map(|n| &n.tag))
                .map(|tag| crate::xray::core::InboundHandlerConfig {
                    tag: tag.clone(),
                    ..Default::default()
                })
                .collect(),
        }))
    }
    async fn alter_inbound(&self, r: Request<AlterInboundRequest>) -> Rpc<AlterInboundResponse> {
        let r = r.into_inner();
        let node = self.0.check(&r.tag)?;
        let op = r.operation.ok_or_else(bad)?;
        match op.r#type.as_str() {
            "xray.app.proxyman.command.AddUserOperation" => {
                let user = AddUserOperation::decode(&op.value[..])
                    .map_err(|_| bad())?
                    .user
                    .ok_or_else(bad)?;
                let account = user.account.ok_or_else(bad)?;
                {
                    if account.r#type != "xray.proxy.vless.Account" || user.level != 0 {
                        return Err(bad());
                    }
                    let a = Account::decode(&account.value[..]).map_err(|_| bad())?;
                    if !matches!(a.encryption.as_str(), "" | "none")
                        || a.reverse.is_some()
                        || a.testpre != 0
                        || !a.testseed.is_empty()
                    {
                        return Err(bad());
                    }
                    node.add(&a.id, user.email, a.flow)?;
                    crate::xhttp::diagnostics::ADDED.record();
                }
            }
            "xray.app.proxyman.command.RemoveUserOperation" => {
                let email = RemoveUserOperation::decode(&op.value[..])
                    .map_err(|_| bad())?
                    .email;
                node.remove(&email)?;
                crate::xhttp::diagnostics::REMOVED.record();
            }
            _ => return Err(Status::unimplemented("unsupported operation")),
        }
        Ok(Response::new(AlterInboundResponse {}))
    }
    async fn get_inbound_users(
        &self,
        r: Request<GetInboundUserRequest>,
    ) -> Rpc<GetInboundUserResponse> {
        let r = r.into_inner();
        let node = self.0.check(&r.tag)?;
        let idx = node.idx.read().unwrap();
        let users = if r.email.is_empty() {
            idx.users
                .values()
                .filter(|user| !user.email.is_empty())
                .map(|user| user.user())
                .collect()
        } else {
            idx.emails
                .get(&node.email_key(&r.email))
                .and_then(|id| idx.users.get(id))
                .map(|user| user.user())
                .into_iter()
                .collect()
        };
        drop(idx);
        Ok(Response::new(GetInboundUserResponse { users }))
    }
    async fn get_inbound_users_count(
        &self,
        r: Request<GetInboundUserRequest>,
    ) -> Rpc<GetInboundUsersCountResponse> {
        let node = self.0.check(&r.get_ref().tag)?;
        let idx = node.idx.read().unwrap();
        let count = idx.emails.len() as i64;
        drop(idx);
        Ok(Response::new(GetInboundUsersCountResponse { count }))
    }
}
