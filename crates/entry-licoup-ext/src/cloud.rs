//! Authenticated cloud transport. Remote diagnostics and credentials never enter host errors.
use anyhow::{anyhow, bail, ensure, Result};
use futures_util::{SinkExt, StreamExt};
use reqwest::{Client, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Error, Message},
};

const DEFAULT_ORIGIN: &str = "https://mcp.meshrix.io/mcp";

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Auth {
    #[serde(alias = "access_token", alias = "token", alias = "bearerToken")]
    access_token: String,
    #[serde(default = "bearer", alias = "token_type")]
    token_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(alias = "expires_at_unix_ms", alias = "expiresAt")]
    expires_at_unix_ms: Option<u64>,
    #[serde(alias = "refresh_token", skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(alias = "token_endpoint", skip_serializing_if = "Option::is_none")]
    token_endpoint: Option<String>,
    #[serde(alias = "client_id", skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
    #[serde(alias = "client_secret", skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(default = "default_origin")]
    origin: String,
}
fn bearer() -> String {
    "Bearer".into()
}
fn default_origin() -> String {
    DEFAULT_ORIGIN.into()
}

fn install_tls() -> Result<()> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // A concurrent session may have installed the process provider first.
        if rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .is_err()
        {
            ensure!(
                rustls::crypto::CryptoProvider::get_default().is_some(),
                "TLS provider unavailable"
            );
        }
    }
    Ok(())
}
impl Auth {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let raw = std::str::from_utf8(bytes)
            .map_err(|_| anyhow!("invalid credential"))?
            .trim();
        let mut auth = if raw.starts_with('{') {
            serde_json::from_str::<Self>(raw).map_err(|_| anyhow!("invalid credential"))?
        } else {
            Self {
                access_token: raw.into(),
                token_type: "Bearer".into(),
                expires_at_unix_ms: None,
                refresh_token: None,
                token_endpoint: None,
                client_id: None,
                client_secret: None,
                resource: None,
                scope: None,
                origin: default_origin(),
            }
        };
        let token = &auth.access_token;
        ensure!(
            auth.token_type.eq_ignore_ascii_case("Bearer")
                && (token.starts_with("oat_") || token.starts_with("mxak1"))
                && token.bytes().all(|c| c.is_ascii_graphic()),
            "invalid credential"
        );
        let url = Url::parse(&auth.origin).map_err(|_| anyhow!("invalid origin"))?;
        let secure = url.scheme() == "https";
        #[cfg(test)]
        let secure = secure || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1"));
        ensure!(
            secure
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.host().is_some(),
            "invalid origin"
        );
        ensure!(
            matches!(url.path().trim_end_matches('/'), "" | "/mcp"),
            "invalid MCP path"
        );
        auth.origin = format!("{}/mcp", url.origin().ascii_serialization());
        if !auth.refreshable() {
            auth.check_expiry()?;
        }
        Ok(auth)
    }
    pub fn refreshable(&self) -> bool {
        self.refresh_token.as_deref().is_some_and(|v| !v.is_empty())
            && self
                .token_endpoint
                .as_deref()
                .is_some_and(|v| !v.is_empty())
    }
    pub fn expired(&self) -> bool {
        self.check_expiry().is_err()
    }
    pub async fn refresh(&mut self) -> Result<()> {
        let url = Url::parse(
            self.token_endpoint
                .as_deref()
                .ok_or_else(|| anyhow!("missing token endpoint"))?,
        )
        .map_err(|_| anyhow!("invalid token endpoint"))?;
        let local = cfg!(test)
            && self.origin.starts_with("http://127.0.0.1:")
            && url.host_str() == Some("127.0.0.1");
        ensure!(
            (url.scheme() == "https" || (local && url.scheme() == "http"))
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none(),
            "invalid token endpoint"
        );
        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("missing token host"))?
            .trim_matches(['[', ']']);
        let addresses: Vec<_> = tokio::net::lookup_host((
            host,
            url.port_or_known_default()
                .ok_or_else(|| anyhow!("missing port"))?,
        ))
        .await?
        .collect();
        ensure!(
            !addresses.is_empty()
                && (local
                    || addresses.iter().all(|a| match a.ip().to_canonical() {
                        std::net::IpAddr::V4(v) =>
                            !(v.is_private()
                                || v.is_loopback()
                                || v.is_link_local()
                                || v.is_unspecified()
                                || v.is_multicast()
                                || v.is_broadcast()
                                || matches!(v.octets(), [0, ..] | [100, 64..=127, ..])),
                        std::net::IpAddr::V6(v) =>
                            !(v.is_loopback()
                                || v.is_unique_local()
                                || v.is_unicast_link_local()
                                || v.is_unspecified()
                                || v.is_multicast()),
                    })),
            "unsafe token endpoint"
        );
        install_tls()?;
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(host, &addresses)
            .timeout(Duration::from_secs(15))
            .build()?;
        let mut form = vec![("grant_type", "refresh_token")];
        for (name, val) in [
            ("refresh_token", &self.refresh_token),
            ("client_id", &self.client_id),
            ("client_secret", &self.client_secret),
            ("scope", &self.scope),
            ("resource", &self.resource),
        ] {
            if let Some(v) = val {
                form.push((name, v.as_str()));
            }
        }
        let mut response = client
            .post(url)
            .form(&form)
            .send()
            .await
            .map_err(|_| anyhow!("refresh unavailable"))?;
        ensure!(response.status() == 200, "refresh rejected");
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= 65536,
                "oversized refresh response"
            );
            bytes.extend_from_slice(&chunk);
        }
        #[derive(Deserialize)]
        struct Tokens {
            access_token: String,
            refresh_token: Option<String>,
            expires_in: Option<u64>,
            token_type: Option<String>,
            scope: Option<String>,
        }
        let next: Tokens =
            serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid refresh response"))?;
        self.access_token = next.access_token;
        if let Some(t) = next.token_type {
            self.token_type = t;
        }
        if let Some(rt) = next.refresh_token {
            self.refresh_token = Some(rt);
        }
        if let Some(scope) = next.scope {
            self.scope = Some(scope);
        }
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        self.expires_at_unix_ms = next
            .expires_in
            .map(|n| now.saturating_add(n.saturating_mul(1000)));
        *self = Self::parse(&serde_json::to_vec(self)?)?;
        self.check_expiry()
    }
    fn check_expiry(&self) -> Result<()> {
        if let Some(ms) = self.expires_at_unix_ms {
            ensure!(
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() < u128::from(ms),
                "expired credential"
            );
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ready,
    InProgress,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    pub organization_id: String,
    pub plan_id: String,
    pub node_id: String,
    pub state_root: String,
    pub repo_slug: String,
    pub title: String,
    pub outcome: String,
    pub prompt: String,
    pub acceptance_criteria: Vec<String>,
    pub source_locator: String,
    pub status: Status,
    pub completed_count: u64,
    pub total_count: u64,
    pub progress_summary: String,
}
impl Node {
    pub fn key(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        for value in [
            &self.organization_id,
            &self.plan_id,
            &self.node_id,
            &self.state_root,
        ] {
            digest.update(value.len().to_string());
            digest.update(b":");
            digest.update(value.as_bytes());
        }
        format!("{:x}", digest.finalize())
    }
    pub fn ids(&self) -> Value {
        json!({"organizationId":self.organization_id,"planId":self.plan_id,"nodeId":self.node_id})
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Completion {
    pub organization_id: String,
    pub plan_id: String,
    pub node_id: String,
    pub claim_token: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    pub summary: String,
}

pub struct Cloud {
    pub auth: Auth,
    rejected: AtomicBool,
    http: Client,
}

impl Cloud {
    // The shared credential has no account ID. A changed login must never
    // display another account's cached inbox, even at the same origin.
    pub fn inbox_scope(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(self.auth.origin.as_bytes());
        hash.update([0]);
        hash.update(self.auth.access_token.as_bytes());
        format!("{:x}", hash.finalize())
    }

    pub fn origin(&self) -> &str {
        &self.auth.origin
    }

    pub fn rejected(&self) -> bool {
        self.rejected.load(Ordering::Acquire) || self.auth.expired()
    }
    pub fn new(auth: Auth) -> Result<Self> {
        install_tls()?;
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            auth,
            http,
            rejected: AtomicBool::new(false),
        })
    }

    async fn call<T: DeserializeOwned>(&self, name: &str, args: Value) -> Result<T> {
        self.auth.check_expiry()?;
        let mut response = self
            .http
            .post(&self.auth.origin)
            .bearer_auth(&self.auth.access_token)
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc":"2.0", "id":1, "method":"tools/call",
                "params":{"name":name,"arguments":args}
            }))
            .send()
            .await
            .map_err(|_| anyhow!("MCP unavailable"))?;
        if matches!(response.status().as_u16(), 401 | 403) {
            self.rejected.store(true, Ordering::Release);
        }
        ensure!(response.status().is_success(), "MCP request rejected");
        let sse = response
            .headers()
            .get("content-type")
            .is_some_and(|v| v.as_bytes().starts_with(b"text/event-stream"));
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow!("MCP stream failed"))?
        {
            ensure!(
                bytes.len() + chunk.len() <= 8 * 1024 * 1024,
                "MCP response too large"
            );
            bytes.extend_from_slice(&chunk);
            if sse {
                while let Some(end) = bytes.windows(2).enumerate().find_map(|(i, p)| {
                    (p == b"\n\n" || bytes[i..].starts_with(b"\n\r\n")).then_some(i)
                }) {
                    let event = std::str::from_utf8(&bytes[..end])?
                        .lines()
                        .filter_map(|l| l.strip_prefix("data:"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let consumed = end + if bytes[end + 1] == b'\r' { 3 } else { 2 };
                    bytes.drain(..consumed);
                    if !event.is_empty() {
                        let frame: Value = serde_json::from_str(&event)?;
                        if frame["id"] == 1 {
                            return decode(frame);
                        }
                    }
                }
            }
        }
        decode(serde_json::from_slice(&bytes)?)
    }

    pub async fn list(&self) -> Result<Vec<Node>> {
        #[derive(Deserialize)]
        struct List {
            nodes: Vec<Node>,
        }
        let list: List = self
            .call("org.virtual_node.list", json!({"status":"all"}))
            .await?;
        for n in &list.nodes {
            ensure!(
                [
                    &n.organization_id,
                    &n.plan_id,
                    &n.node_id,
                    &n.state_root,
                    &n.repo_slug,
                    &n.title
                ]
                .iter()
                .all(|s| !s.trim().is_empty()),
                "incomplete node"
            );
        }
        Ok(list.nodes)
    }
    pub async fn claim(&self, node: &Node, plan: &str) -> Result<String> {
        let mut args = node.ids();
        args["localPlanId"] = json!(plan);
        let result: Value = self.call("org.virtual_node.claim", args.clone()).await?;
        verify(&args, &result)?;
        ensure!(result["status"] == "in_progress", "claim rejected");
        let token = result["claimToken"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("missing claim"))?;
        Ok(token.into())
    }
    pub async fn sync(&self, node: &Node, plan: &str, token: &str) -> Result<()> {
        let mut args = node.ids();
        args["localPlanId"] = json!(plan);
        args["claimToken"] = json!(token);
        args["completedCount"] = json!(node.completed_count);
        args["totalCount"] = json!(node.total_count);
        args["summary"] = json!(node.progress_summary);
        let result: Value = self.call("org.virtual_node.sync", args.clone()).await?;
        verify(&args, &result)?;
        ensure!(result["status"] == "in_progress", "sync rejected");
        Ok(())
    }
    pub async fn complete(&self, data: &Completion) -> Result<()> {
        let args = serde_json::to_value(data)?;
        let result: Value = self.call("org.virtual_node.complete", args.clone()).await?;
        verify(&args, &result)?;
        ensure!(
            matches!(
                result["status"].as_str(),
                Some("succeeded" | "failed" | "suspended" | "quarantined")
            ),
            "completion rejected"
        );
        Ok(())
    }

    async fn listen(&self, signal: &Notify) -> Result<()> {
        self.auth.check_expiry()?;
        let mut url = Url::parse(&self.auth.origin)?;
        url.set_scheme(if url.scheme() == "https" { "wss" } else { "ws" })
            .map_err(|()| anyhow!("invalid wake URL"))?;
        url.set_path(&format!("{}/wake", url.path().trim_end_matches('/')));
        let mut socket = {
            let mut request = url.as_str().into_client_request()?;
            let mut header = tokio_tungstenite::tungstenite::http::HeaderValue::from_str(
                &format!("Bearer {}", self.auth.access_token),
            )?;
            header.set_sensitive(true);
            request.headers_mut().insert("authorization", header);
            match tokio::time::timeout(Duration::from_secs(30), connect_async(request)).await? {
                Ok((stream, _)) => stream,
                Err(Error::Http(resp)) if matches!(resp.status().as_u16(), 401 | 403) => {
                    self.rejected.store(true, Ordering::Release);
                    bail!("wake login rejected")
                }
                Err(_) => bail!("wake unavailable"),
            }
        };
        while let Some(message) = socket.next().await {
            match message.map_err(|_| anyhow!("wake disconnected"))? {
                Message::Text(t) if t == "ping" => {
                    socket.send(Message::Text("pong".into())).await?
                }
                Message::Text(t) => {
                    if serde_json::from_str::<Value>(&t).is_ok_and(|v| v["wake"] == 1) {
                        signal.notify_one()
                    }
                }
                Message::Ping(_) => socket.flush().await?,
                Message::Close(_) => break,
                _ => {}
            }
        }
        Ok(())
    }
    pub async fn watch(self: Arc<Self>, signal: Arc<Notify>) {
        let mut delay = 1;
        loop {
            let start = tokio::time::Instant::now();
            if self.listen(&signal).await.is_err() {
                tracing::warn!("cloud wake connection interrupted")
            }
            if self.rejected() {
                signal.notify_one();
                return;
            }
            if start.elapsed() >= Duration::from_secs(60) {
                delay = 1;
            }
            tokio::time::sleep(Duration::from_millis(
                delay * 1000 + rand::random_range(0..=delay * 500),
            ))
            .await;
            delay = (delay * 2).min(60);
        }
    }
}

fn verify(args: &Value, response: &Value) -> Result<()> {
    ensure!(
        response["ok"] == true
            && ["organizationId", "planId", "nodeId"]
                .iter()
                .all(|k| args[*k] == response[*k]),
        "unexpected mutation response"
    );
    Ok(())
}

fn decode<T: DeserializeOwned>(frame: Value) -> Result<T> {
    ensure!(
        frame["jsonrpc"] == "2.0"
            && frame["id"] == 1
            && frame.get("error").is_none()
            && frame["result"]["isError"] != true,
        "MCP tool failure"
    );
    let result = &frame["result"];
    if let Some(data) = result.get("structuredContent") {
        Ok(serde_json::from_value(data.clone())?)
    } else {
        Ok(serde_json::from_str(
            result["content"][0]["text"]
                .as_str()
                .ok_or_else(|| anyhow!("missing MCP data"))?,
        )?)
    }
}
