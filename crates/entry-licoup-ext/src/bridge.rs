//! C14 line-delimited stdio session. One owner serializes UI actions, wake sync and execution.
use crate::{
    cloud::{Auth, Cloud, Completion, Node, Status},
    pack::PLUGIN_ID,
    page::{page, Card, Policy, Settings},
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, Notify},
    task::JoinHandle,
};

struct Host<W> {
    writer: W,
    replies: mpsc::Receiver<Value>,
    sequence: u64,
    limit: usize,
}
impl<W: AsyncWrite + Unpin> Host<W> {
    async fn write(&mut self, frame: Value) -> Result<()> {
        let mut line = serde_json::to_vec(&frame)?;
        ensure!(line.len() <= self.limit, "frame too large");
        line.push(b'\n');
        self.writer.write_all(&line).await?;
        self.writer.flush().await?;
        Ok(())
    }
    async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        self.sequence += 1;
        let id = self.sequence;
        self.write(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await?;
        let wait = async {
            while let Some(frame) = self.replies.recv().await {
                if frame["id"] != id {
                    continue;
                }
                ensure!(frame.get("error").is_none(), "host rejected request");
                return frame
                    .get("result")
                    .cloned()
                    .context("invalid host response");
            }
            bail!("host closed")
        };
        if method == "host.agent.execute" {
            wait.await
        } else {
            tokio::time::timeout(Duration::from_secs(120), wait).await?
        }
    }
    async fn store_auth(&mut self, auth: &Auth) -> Result<()> {
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(auth)?);
        let result = self
            .call(
                "host.custody.set",
                json!({"ref":"mcp.auth","secretBase64":encoded}),
            )
            .await?;
        ensure!(result["ok"] == true, "custody write rejected");
        Ok(())
    }
    async fn auth(&mut self) -> Result<Option<Auth>> {
        let data = self
            .call("host.custody.get", json!({"ref":"mcp.auth"}))
            .await?;
        if data["found"] == false {
            return Ok(None);
        }
        ensure!(data["found"] == true, "invalid custody result");
        let bytes = URL_SAFE_NO_PAD.decode(
            data["secretBase64"]
                .as_str()
                .context("missing credential")?,
        )?;
        Auth::parse(&bytes).map(Some)
    }
}

fn private_dir(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "absolute write root required");
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(path)?;
    let meta = path.symlink_metadata()?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_dir(),
        "invalid storage directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        let meta = path.symlink_metadata()?;
        ensure!(
            meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
            "private directory required"
        );
    }
    Ok(())
}

fn save(path: &Path, value: &impl serde::Serialize, exclusive: bool) -> Result<bool> {
    let dir = path.parent().context("missing storage directory")?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, value)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    if exclusive {
        match tmp.persist_noclobber(path) {
            Ok(_) => {}
            Err(e) if e.error.kind() == ErrorKind::AlreadyExists => return Ok(false),
            Err(e) => return Err(e.error.into()),
        }
    } else {
        tmp.persist(path)?;
    }
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(true)
}

struct Session<W> {
    host: Host<W>,
    root: PathBuf,
    settings: Settings,
    inbox: BTreeMap<String, Card>,
    generation: u64,
    cloud: Option<Arc<Cloud>>,
    watcher: Option<JoinHandle<()>>,
    signal: Arc<Notify>,
    retry_ack: bool,
    recovery_attempted: bool,
    cold: bool,
}
impl<W> Drop for Session<W> {
    fn drop(&mut self) {
        if let Some(task) = self.watcher.take() {
            task.abort()
        }
    }
}
impl<W: AsyncWrite + Unpin> Session<W> {
    fn page(&mut self) -> Value {
        self.generation += 1;
        page(
            &self.settings,
            &self.inbox,
            self.generation,
            self.cloud.is_some(),
        )
    }
    async fn publish(&mut self) -> Result<()> {
        let page = self.page();
        let params = json!({
            "pluginId":PLUGIN_ID, "generation":self.generation,
            "badgeCount":self.inbox.len(), "page":page
        });
        self.host.call("host.ui.publish", params).await?;
        Ok(())
    }
    fn restore_inbox(&mut self, cloud: &Cloud) -> Result<()> {
        let path = self.root.join("inbox.json");
        match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
            Ok(meta) => ensure!(meta.is_file(), "invalid inbox file"),
        }
        let (scope, cards): (String, BTreeMap<String, Card>) =
            serde_json::from_slice(&fs::read(path)?)?;
        if scope == cloud.inbox_scope() {
            self.inbox = cards;
        }
        Ok(())
    }

    fn persist_inbox(&self, cards: &BTreeMap<String, Card>) -> Result<()> {
        let path = self.root.join("inbox.json");
        if let Some(cloud) = &self.cloud {
            save(&path, &(cloud.inbox_scope(), cards), false)?;
        } else if let Err(err) = fs::remove_file(path) {
            if err.kind() != ErrorKind::NotFound {
                return Err(err.into());
            }
        }
        Ok(())
    }

    async fn connect(&mut self, auth: Option<Auth>) -> Result<()> {
        if let Some(task) = self.watcher.take() {
            task.abort();
            if let Err(e) = task.await {
                ensure!(e.is_cancelled(), "wake worker failed")
            }
        }
        self.inbox.clear();
        self.cloud = None;
        self.retry_ack = false;
        self.signal = Arc::new(Notify::new());
        self.cold = true;
        if let Some(mut auth) = auth {
            if auth.expired() {
                auth.refresh().await?;
                self.host.store_auth(&auth).await?;
            }
            let cloud = Arc::new(Cloud::new(auth)?);
            if self.restore_inbox(&cloud).is_err() {
                tracing::warn!("inbox cache unavailable, requesting fresh nodes");
                self.signal.notify_one();
            }
            self.watcher = Some(tokio::spawn(cloud.clone().watch(self.signal.clone())));
            self.cloud = Some(cloud);
            self.flush_pending().await?;
        }
        Ok(())
    }
    async fn recover(&mut self) -> Result<()> {
        let Some(old) = self.cloud.clone().filter(|c| c.rejected()) else {
            return Ok(());
        };
        self.connect(None).await?;
        if self.recovery_attempted {
            bail!("login rejected");
        }
        self.recovery_attempted = true;
        let mut auth = self.host.auth().await?.context("login required")?;
        if auth == old.auth {
            ensure!(auth.refreshable(), "login required");
            auth.refresh().await?;
            self.host.store_auth(&auth).await?;
        }
        self.connect(Some(auth)).await?;
        Ok(())
    }
    async fn nodes(&mut self, cold: bool) -> Result<Vec<Node>> {
        self.recover().await?;
        let cloud = self.cloud.as_ref().context("login required")?;
        let first = if cold {
            tokio::time::timeout(Duration::from_secs(5), cloud.list()).await?
        } else {
            cloud.list().await
        };
        let nodes = if first.is_err() && cloud.rejected() {
            self.recover().await?;
            let cloud = self.cloud.as_ref().context("login required")?;
            if cold {
                tokio::time::timeout(Duration::from_secs(5), cloud.list()).await??
            } else {
                cloud.list().await?
            }
        } else {
            first?
        };
        self.recovery_attempted = false;
        self.cold = false;
        Ok(nodes)
    }

    async fn flush_pending(&mut self) -> Result<()> {
        let cloud = self.cloud.as_ref().context("login required")?;
        self.retry_ack = true;
        let dir = self.root.join("pending");
        let mut retry = false;
        for entry in fs::read_dir(dir)? {
            let file = entry?;
            let path = file.path();
            if path.extension().is_some_and(|ext| ext == "json") && file.file_type()?.is_file() {
                let (origin, ack): (String, Completion) =
                    serde_json::from_slice(&fs::read(&path)?)?;
                if origin != cloud.origin() {
                    continue;
                }
                if cloud.complete(&ack).await.is_err() {
                    retry = true;
                    continue;
                }
                let key = path.file_stem().context("missing dispatch key")?;
                save(&self.root.join("dispatch").join(key), &ack.status, false)?;
                fs::remove_file(path)?;
            }
        }
        self.retry_ack = retry;
        ensure!(!retry, "completion pending");
        Ok(())
    }

    async fn project(&mut self, node: &Node) -> Result<String> {
        let args = self.settings.projection(node);
        let reply = self
            .host
            .call("host.project.upsertVirtualNode", args.clone())
            .await?;
        ensure!(
            reply["projectId"] == args["projectId"]
                && reply["planId"] == args["planId"]
                && reply["workItemId"]
                    .as_str()
                    .is_some_and(|id| id.eq_ignore_ascii_case(&node.node_id))
                && reply["applied"].is_boolean()
                && reply["revision"].is_number()
                && reply["digest"].is_string(),
            "invalid projection"
        );
        Ok(args["planId"].as_str().context("missing plan")?.into())
    }

    async fn dispatch(&mut self, n: &Node, key: &str, plan: &str) -> Result<()> {
        let cloud = self.cloud.as_ref().context("login required")?;
        ensure!(
            n.status == Status::Ready && !n.prompt.trim().is_empty(),
            "node unavailable"
        );
        let path = self
            .settings
            .workspace(&n.repo_slug)
            .context("workspace unavailable")?;
        let intent = self.root.join("dispatch").join(key);
        // Atomic create is also the admission guard across plugin process restarts.
        if !save(&intent, &"started", true)? {
            return Ok(());
        }
        let token = match cloud.claim(n, plan).await {
            Ok(token) => token,
            Err(err) => {
                // No host execution was attempted, a later ready event can claim again.
                fs::remove_file(&intent)?;
                return Err(err);
            }
        };
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Execution {
            exit_code: i32,
            head_sha: Option<String>,
            output_summary: String,
        }
        let attempt: Result<Execution> = async {
            cloud.sync(n, plan, &token).await?;
            ensure!(
                self.settings.workspace(&n.repo_slug) == Some(path),
                "binding changed"
            );
            let mut params =
                json!({"workspacePath":path,"prompt":n.prompt,"sandboxMode":"workspace-write"});
            if let Some(role) = self
                .settings
                .role_profile
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                params["roleProfile"] = json!(role);
            } else if let Some(agent) = self
                .settings
                .agent_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                params["agentId"] = json!(agent);
            }
            let result = self.host.call("host.agent.execute", params).await?;
            Ok(serde_json::from_value(result)?)
        }
        .await;
        let execution = attempt.unwrap_or_else(|_| Execution {
            exit_code: 1,
            head_sha: None,
            output_summary: "Dispatch failed during sync or host execution".into(),
        });
        let ack = Completion {
            organization_id: n.organization_id.clone(),
            plan_id: n.plan_id.clone(),
            node_id: n.node_id.clone(),
            claim_token: token,
            status: if execution.exit_code == 0 {
                "succeeded"
            } else {
                "failed"
            }
            .into(),
            commit_sha: execution.head_sha,
            summary: execution.output_summary,
        };
        let pending = self.root.join("pending").join(format!("{key}.json"));
        save(&pending, &(cloud.origin(), &ack), false)?;
        let completion = cloud.complete(&ack).await;
        self.retry_ack |= completion.is_err();
        if self.inbox.remove(key).is_some() {
            self.persist_inbox(&self.inbox)?;
        }
        if completion.is_err() {
            tracing::warn!("completion pending");
            return Ok(());
        }
        save(&intent, &ack.status, false)?;
        fs::remove_file(pending)?;
        Ok(())
    }

    async fn refresh(&mut self, cold: bool) -> Result<()> {
        let nodes = self.nodes(cold).await?;
        let mut changed = false;
        let mut next = BTreeMap::new();
        for node in nodes {
            let key = node.key();
            if self.root.join("dispatch").join(&key).try_exists()? || next.contains_key(&key) {
                continue;
            }
            let policy = self.settings.policy(&node.repo_slug);
            if !self.inbox.contains_key(&key) {
                let plan = if policy != Policy::NotifyOnly {
                    Some(self.project(&node).await?)
                } else {
                    None
                };
                if policy == Policy::AutoDispatch && node.status == Status::Ready {
                    self.dispatch(&node, &key, plan.as_deref().context("projection required")?)
                        .await?;
                    continue;
                }
                let body = if self.settings.wakeup_policy == Policy::AutoDispatch
                    && policy == Policy::ProjectAndConfirm
                {
                    format!("请在插件页绑定 {} 的本地工作区路径", node.repo_slug)
                } else {
                    node.repo_slug.clone()
                };
                let sent = self.root.join("notified").join(format!(
                    "{}-{key}",
                    self.cloud.as_ref().context("login required")?.inbox_scope()
                ));
                if !sent.try_exists()? {
                    self.host
                        .call(
                            "host.notify.post",
                            json!({"pluginId":PLUGIN_ID,"title":node.title,"body":body}),
                        )
                        .await?;
                    save(&sent, &true, false)?;
                }
            }
            let card = Card {
                repo_slug: node.repo_slug,
                title: node.title,
                status: node.status,
            };
            if self.inbox.get(&key) != Some(&card) {
                self.inbox.insert(key.clone(), card.clone());
                self.persist_inbox(&self.inbox)?;
                changed = true;
            }
            next.insert(key, card);
        }
        if self.inbox != next {
            self.persist_inbox(&next)?;
            self.inbox = next;
            changed = true;
        }
        if changed {
            self.publish().await?;
        }
        Ok(())
    }

    async fn action(&mut self, params: &Value) -> Result<()> {
        let values = params
            .get("values")
            .or_else(|| params.get("payload"))
            .unwrap_or(&Value::Null);
        match params["actionId"]
            .as_str()
            .or_else(|| params["action"].as_str())
        {
            Some("auth.reload") => {
                self.recovery_attempted = false;
                self.connect(None).await?;
                let auth = self.host.auth().await?;
                self.connect(auth).await?;
            }
            Some("auth.set") => {
                let auth = Auth::parse(&serde_json::to_vec(values)?)?;
                self.host.store_auth(&auth).await?;
                self.recovery_attempted = false;
                self.connect(Some(auth)).await?;
            }
            Some("auth.delete") => {
                let result = self
                    .host
                    .call("host.custody.delete", json!({"ref":"mcp.auth"}))
                    .await?;
                ensure!(result["ok"] == true, "custody delete rejected");
                self.connect(None).await?;
                self.persist_inbox(&self.inbox)?;
            }
            Some("settings.update" | "plugin.settings.update") => {
                let mut data = serde_json::to_value(&self.settings)?;
                for (key, value) in values.as_object().context("settings required")? {
                    data[key] = match (key.as_str(), value.as_str()) {
                        ("workspaces", Some(raw)) => serde_json::from_str(raw)?,
                        _ => value.clone(),
                    };
                }
                let mut settings: Settings = serde_json::from_value(data)?;
                settings.validate()?;
                save(&self.root.join("settings.json"), &settings, false)?;
                self.settings = settings;
                self.inbox.clear();
                self.persist_inbox(&self.inbox)?;
                self.signal.notify_one();
            }
            Some("node.confirm") => {
                let key = params["targetId"].as_str().context("target required")?;
                // A card can outlive the plugin process. The session serializes this
                // list with wake refreshes, and only the matching state root can run.
                let nodes = self.nodes(false).await?;
                let n = nodes
                    .iter()
                    .find(|n| n.key() == key)
                    .context("stale confirmation")?;
                ensure!(
                    n.status == Status::Ready
                        && !self.root.join("dispatch").join(key).try_exists()?
                        && self.settings.policy(&n.repo_slug) == Policy::ProjectAndConfirm
                        && self.settings.workspace(&n.repo_slug).is_some(),
                    "confirmation denied"
                );
                let plan = self.project(n).await?;
                self.dispatch(n, key, &plan).await?;
                self.inbox.remove(key);
                self.persist_inbox(&self.inbox)?;
            }
            _ => bail!("unknown action"),
        }
        self.publish().await
    }
}

pub async fn serve<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    root: Option<PathBuf>,
    reader: R,
    writer: W,
) -> Result<()> {
    const MAX_FRAME: usize = 8 * 1024 * 1024;
    let (requests, mut actions) = mpsc::channel::<Value>(64);
    let (responses, replies) = mpsc::channel(8);
    let read = async move {
        use tokio::io::AsyncReadExt;
        let mut reader = reader;
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = (&mut reader)
                .take(u64::try_from(MAX_FRAME)? + 1)
                .read_until(b'\n', &mut line)
                .await?;
            if read == 0 {
                break;
            }
            ensure!(
                read <= MAX_FRAME || line.last() == Some(&b'\n'),
                "oversized host frame"
            );
            let frame: Value =
                serde_json::from_slice(&line).map_err(|_| anyhow!("malformed host frame"))?;
            ensure!(frame["jsonrpc"] == "2.0", "invalid JSON-RPC version");
            let sender = if frame.get("method").is_some() {
                &requests
            } else {
                &responses
            };
            sender
                .try_send(frame)
                .map_err(|_| anyhow!("host queue unavailable"))?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let run = async move {
        let init = actions.recv().await.context("missing initialization")?;
        ensure!(
            init["method"] == "extension.initialize",
            "initialization required"
        );
        let params = &init["params"];
        let root = root
            .or_else(|| params["writeRoot"].as_str().map(PathBuf::from))
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .context("plugin write root required")?;
        private_dir(&root)?;
        private_dir(&root.join("dispatch"))?;
        private_dir(&root.join("notified"))?;
        private_dir(&root.join("pending"))?;
        let settings = match fs::read(root.join("settings.json")) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid plugin settings"))?
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Settings::default(),
            Err(e) => return Err(e.into()),
        };
        let limit = params["maxFrameBytes"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(65536)
            .clamp(4096, MAX_FRAME);
        let mut session = Session {
            host: Host {
                writer,
                replies,
                sequence: 0,
                limit,
            },
            root,
            settings,
            inbox: BTreeMap::new(),
            generation: 0,
            cloud: None,
            watcher: None,
            signal: Arc::new(Notify::new()),
            retry_ack: false,
            recovery_attempted: false,
            cold: true,
        };
        let profiles = ["host-bridge", "declarative-ui"];
        session.host.write(json!({"jsonrpc":"2.0","id":init["id"],"result":{"protocol":{"major":1,"minimumMinor":0},
            "maxFrameBytes":limit,"profiles":profiles,"methods":["extension.initialize","extension.ready","extension.shutdown","ui.describe","ui.action"]}})).await?;
        session
            .host
            .write(
                json!({"jsonrpc":"2.0","method":"extension.ready","params":{"profiles":profiles}}),
            )
            .await?;
        match session.host.auth().await {
            Ok(auth) => {
                if session.connect(auth).await.is_err() {
                    tracing::warn!("cloud activation incomplete")
                }
            }
            Err(_) => tracing::warn!("cloud credential unavailable"),
        }
        let mut backoff = 1;
        let retry = tokio::time::sleep(Duration::from_secs(backoff));
        tokio::pin!(retry);
        loop {
            // Notify retains at most one trailing refresh, including across WS reconnects.
            tokio::select! {
                frame=actions.recv()=>{
                    let Some(frame)=frame else{break};
                    let method=frame["method"].as_str();
                    let result=match method {
                        Some("extension.shutdown")=>Some(json!({"outcome":"stopped"})),
                        Some("extension.ready")=>Some(json!({"ready":true})),
                        Some("ui.describe")=>{
                            if session.cold && session.cloud.is_some() && session.inbox.is_empty(){
                                session.cold=false;
                                if session.refresh(true).await.is_err(){tracing::warn!("cold inbox unavailable");}
                            }
                            Some(session.page())
                        },
                        Some("ui.action")=>match session.action(&frame["params"]).await{
                            Ok(())=>Some(session.page()),
                            Err(_)=>None
                        },
                        _=>None,
                    };
                    if let Some(id)=frame.get("id"){
                        let response=match result{
                            Some(value)=>json!({"jsonrpc":"2.0","id":id,"result":value}),
                            None=>json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"Plugin action unavailable","data":{"reasonCode":"plugin_action_failed"}}}),
                        };
                        session.host.write(response).await?;
                    }
                    if method==Some("extension.shutdown"){break}
                }
                ()=session.signal.notified(),if session.cloud.is_some()=>{
                    if session.cloud.as_ref().is_some_and(|c|!c.rejected()) && session.refresh(false).await.is_err(){tracing::warn!("cloud node refresh incomplete")}
                }
                ()=&mut retry,if session.retry_ack=>{
                    if session.flush_pending().await.is_err(){
                        tracing::warn!("completion pending");
                        backoff=(backoff*2).min(60);
                    }else{backoff=1}
                    retry.as_mut().reset(tokio::time::Instant::now()+Duration::from_millis(backoff*1000+rand::random_range(0..=backoff*500)));
                }
            }
            if session.cloud.as_ref().is_some_and(|c| c.rejected())
                && session.recover().await.is_err()
            {
                tracing::warn!("wake paused until credentials change");
            }
        }
        Ok(())
    };
    tokio::select! {r=read=>r,r=run=>r}
}
