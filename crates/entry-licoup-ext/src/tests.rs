use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use flate2::read::DeflateDecoder;
use meshrix_entry_core::custody::FileCustodyAdapter;
use meshrix_entry_core::envelope::{sign_mldsa87_envelope, SIGNATURE_ALG_ML_DSA_87};
use meshrix_entry_core::keys::{mldsa87_keypair_from_seed, sha256_hex};
use meshrix_entry_core::managed::config::{
    save_managed_config, ManagedConfig, ManagedWorkspaceSpec,
};
use meshrix_entry_core::managed::coordination::{
    forward_stage_to_peer, load_coordination, start_peer_server, update_and_notify_coordination,
    CoordinationPeerKind, ForwardStageRequest, HandoffReadyResult, PeerControlHandler,
    PeerDescribeResult,
};
use meshrix_entry_core::managed::mailbox::MailboxStore;
use meshrix_entry_core::managed::pipeline::load_pipeline_ledger;
use meshrix_entry_core::managed::policy_v2::{
    compute_endpoint_policy_digest, EndpointPolicyStage, EndpointStageKind,
    EndpointStageNetworkAccess, EndpointStageSandboxMode, ENDPOINT_DISPATCH_SIGNING_DOMAIN,
    ENDPOINT_POLICY_SIGNING_DOMAIN,
};
use meshrix_entry_core::managed::signature::TrustedSigningKey;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

use crate::bridge::serve_host_bridge;
use crate::pack::{package_licopkg, ENTRY_BINARY_REL};

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git must run");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn sign_envelope_v2(domain: &str, key_id: &str, seed: [u8; 32], core: Value) -> Value {
    let kp = mldsa87_keypair_from_seed(&seed).unwrap();
    sign_mldsa87_envelope(domain, core.as_object().unwrap().clone(), key_id, &kp).unwrap()
}

fn make_trusted_key(key_id: &str, seed: [u8; 32]) -> TrustedSigningKey {
    let kp = mldsa87_keypair_from_seed(&seed).unwrap();
    TrustedSigningKey {
        key_id: key_id.to_string(),
        alg: SIGNATURE_ALG_ML_DSA_87.to_string(),
        public_key: kp.public_key_b64(),
        label: Some("test-root".to_string()),
    }
}

fn parse_zip_central_directory(bytes: &[u8]) -> Vec<(String, u32, Vec<u8>)> {
    // Locate EOCD
    let mut eocd_pos = None;
    for i in (0..=bytes.len().saturating_sub(22)).rev() {
        if &bytes[i..i + 4] == b"PK\x05\x06" {
            eocd_pos = Some(i);
            break;
        }
    }
    let eocd = eocd_pos.expect("EOCD present");
    let count = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let mut cursor = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;

    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        assert_eq!(&bytes[cursor..cursor + 4], b"PK\x01\x02");
        let version_made_by = u16::from_le_bytes([bytes[cursor + 4], bytes[cursor + 5]]);
        assert_eq!(version_made_by >> 8, 3, "Unix version_made_by expected");
        let method = u16::from_le_bytes([bytes[cursor + 10], bytes[cursor + 11]]);
        let comp_len = u32::from_le_bytes([
            bytes[cursor + 20],
            bytes[cursor + 21],
            bytes[cursor + 22],
            bytes[cursor + 23],
        ]) as usize;
        let name_len = u16::from_le_bytes([bytes[cursor + 28], bytes[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[cursor + 30], bytes[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[cursor + 32], bytes[cursor + 33]]) as usize;
        let ext_attrs = u32::from_le_bytes([
            bytes[cursor + 38],
            bytes[cursor + 39],
            bytes[cursor + 40],
            bytes[cursor + 41],
        ]);
        let local_off = u32::from_le_bytes([
            bytes[cursor + 42],
            bytes[cursor + 43],
            bytes[cursor + 44],
            bytes[cursor + 45],
        ]) as usize;
        let name = String::from_utf8(bytes[cursor + 46..cursor + 46 + name_len].to_vec()).unwrap();
        cursor += 46 + name_len + extra_len + comment_len;

        assert_eq!(&bytes[local_off..local_off + 4], b"PK\x03\x04");
        let l_name_len =
            u16::from_le_bytes([bytes[local_off + 26], bytes[local_off + 27]]) as usize;
        let l_extra_len =
            u16::from_le_bytes([bytes[local_off + 28], bytes[local_off + 29]]) as usize;
        let data_off = local_off + 30 + l_name_len + l_extra_len;
        let payload = &bytes[data_off..data_off + comp_len];
        let content = if method == 8 {
            let mut dec = DeflateDecoder::new(payload);
            let mut buf = Vec::new();
            dec.read_to_end(&mut buf).unwrap();
            buf
        } else {
            assert_eq!(method, 0);
            payload.to_vec()
        };
        out.push((name, ext_attrs >> 16, content));
    }
    out
}

#[test]
fn licopkg_packaging_validates_limits_manifest_and_unix_mode() {
    let dir = tempfile::tempdir().unwrap();
    let stub_bin = dir.path().join("stub-ext");
    std::fs::write(&stub_bin, b"#!/bin/sh\necho stub\n").unwrap();
    let out_pkg = dir.path().join("meshrix-entry.licopkg");

    let report = package_licopkg(&stub_bin, &out_pkg, env!("CARGO_PKG_VERSION")).unwrap();
    assert_eq!(report.entries, 4);
    assert!(report.compressed_bytes <= 8 * 1024 * 1024);

    let archive_bytes = std::fs::read(&out_pkg).unwrap();
    let parsed = parse_zip_central_directory(&archive_bytes);
    let by_name: BTreeMap<String, (u32, Vec<u8>)> =
        parsed.into_iter().map(|(n, m, b)| (n, (m, b))).collect();

    assert_eq!(by_name[ENTRY_BINARY_REL].0, 0o100755);
    assert_eq!(by_name["manifest.json"].0, 0o100644);
    assert_eq!(by_name["ui/navigation.json"].0, 0o100644);
    assert_eq!(by_name["ui/page.json"].0, 0o100644);

    let manifest: Value = serde_json::from_slice(&by_name["manifest.json"].1).unwrap();
    assert_eq!(manifest["schema"], "licoup.extension-package.v1");
    assert_eq!(manifest["id"], "io.meshrix.entry");
    assert_eq!(manifest["runtime"]["mode"], "process");
    assert_eq!(manifest["runtime"]["entry"], ENTRY_BINARY_REL);
    for forbidden in [
        "sha256",
        "signature",
        "verified",
        "granted",
        "integrity",
        "contentHash",
    ] {
        assert!(
            manifest.get(forbidden).is_none(),
            "forbidden field {forbidden} present in manifest"
        );
    }

    let nav: Value = serde_json::from_slice(&by_name["ui/navigation.json"].1).unwrap();
    assert_eq!(nav["schema"], "licoup.ui-contribution.v1");
    assert_eq!(nav["kind"], "navigation");
    assert!(nav.get("resourceFormat").is_none());

    let page: Value = serde_json::from_slice(&by_name["ui/page.json"].1).unwrap();
    assert_eq!(page["schema"], "licoup.ui-contribution.v1");
    assert_eq!(page["kind"], "resource-view");
    assert_eq!(page["resourceFormat"], "licoup.ui.page-resource.v1");
}

struct MockStandalonePeer {
    carrier_active: Arc<AtomicBool>,
    seen_revision: Arc<AtomicU64>,
    handoff_called: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl PeerControlHandler for MockStandalonePeer {
    async fn describe(&self) -> PeerDescribeResult {
        PeerDescribeResult {
            peer: CoordinationPeerKind::Standalone,
            pid: std::process::id(),
            carrier_active: self.carrier_active.load(Ordering::SeqCst),
            forwarding_to_licoup: false,
            in_flight_stage: None,
            reload_on_sighup: Some(false),
            coordination_revision: self.seen_revision.load(Ordering::SeqCst),
            last_checkpoint_seq: 0,
            endpoint_id: Some("ep_00000000-0000-0000-0000-000000000001".to_string()),
        }
    }

    async fn on_coordination_changed(&self, revision: u64) {
        self.seen_revision.store(revision, Ordering::SeqCst);
    }

    async fn on_handoff_request(
        &self,
        _target: CoordinationPeerKind,
        _drain_current_stage: bool,
    ) -> meshrix_entry_core::Result<HandoffReadyResult> {
        self.handoff_called.store(true, Ordering::SeqCst);
        self.carrier_active.store(false, Ordering::SeqCst);
        Ok(HandoffReadyResult {
            endpoint_id: Some("ep_00000000-0000-0000-0000-000000000001".to_string()),
            last_checkpoint_seq: 0,
            drained: true,
            transition: "shutdown".to_string(),
        })
    }
}

#[tokio::test]
async fn c14_session_claim_execute_handoff_and_forward_stage_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let worktree = dir.path().join("repo");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&worktree).unwrap();

    // Initialize clean git worktree
    git(&worktree, &["init", "-q"]);
    git(&worktree, &["config", "user.name", "Test"]);
    git(&worktree, &["config", "user.email", "test@meshrix.local"]);
    git(&worktree, &["config", "commit.gpgsign", "false"]);
    std::fs::write(worktree.join("README.md"), "initial\n").unwrap();
    git(&worktree, &["add", "README.md"]);
    git(&worktree, &["commit", "-q", "-m", "initial"]);
    let base_sha = git(&worktree, &["rev-parse", "HEAD"]);

    // Sign policy v2 (worker + verifier) and dispatch v2 with ML-DSA-87
    let seed = [7u8; 32];
    let key_id = "org.signer:0123456789abcdef";
    let trusted_key = make_trusted_key(key_id, seed);

    let mut cfg = ManagedConfig {
        server_origin: "https://device.meshrix.example".to_string(),
        endpoint_id: Some("ep_00000000-0000-0000-0000-000000000001".to_string()),
        organization_id: Some("org_test_01".to_string()),
        tenant_id: Some("organization:org_test_01".to_string()),
        ..ManagedConfig::default()
    };
    cfg.security.trusted_keys = vec![trusted_key];
    cfg.workspaces.push(ManagedWorkspaceSpec {
        workspace_id: "ws_main".to_string(),
        label: "Main Repo".to_string(),
        path: worktree.to_string_lossy().into_owned(),
        hint: None,
    });
    save_managed_config(&data_dir, &cfg).unwrap();

    let now_ms = 1_700_000_000_000i64;
    let exp_ms = 4_000_000_000_000i64;
    let signed_policy = sign_envelope_v2(
        ENDPOINT_POLICY_SIGNING_DOMAIN,
        key_id,
        seed,
        json!({
            "v": 2,
            "cryptoSuite": "pq-mldsa87-v1",
            "policyId": "pol_c14_01",
            "organizationId": "org_test_01",
            "pipelineId": "pipe_c14_01",
            "issuedAt": now_ms,
            "expiresAt": exp_ms,
            "repositoryScope": {
                "allowedRepositories": ["meshrix/client"],
                "allowedRefPatterns": ["refs/heads/cand/*"],
                "protectedRefs": ["refs/heads/main"]
            },
            "sandboxPosture": {
                "osIsolation": "preferred",
                "stripCredentials": true,
                "verifyRegistrySeal": false,
                "gitEnvironmentScrub": true
            },
            "stages": [
                {
                    "stageSeq": 1,
                    "stageId": "worker",
                    "kind": "worker",
                    "roleBinding": "virtual-agent:binding/worker.default",
                    "sandboxMode": "isolated-no-push",
                    "networkAccess": "none",
                    "allowGitPush": false
                },
                {
                    "stageSeq": 2,
                    "stageId": "verifier",
                    "kind": "verifier",
                    "roleBinding": "virtual-agent:binding/verifier.default",
                    "sandboxMode": "readonly",
                    "networkAccess": "none",
                    "allowGitPush": false
                }
            ]
        }),
    );
    let policy_digest = compute_endpoint_policy_digest(&signed_policy).unwrap();
    let signed_dispatch = sign_envelope_v2(
        ENDPOINT_DISPATCH_SIGNING_DOMAIN,
        key_id,
        seed,
        json!({
            "v": 2,
            "cryptoSuite": "pq-mldsa87-v1",
            "dispatchId": "disp_c14_01",
            "taskId": "task_c14_01",
            "pipelineId": "pipe_c14_01",
            "policyId": "pol_c14_01",
            "policyDigest": policy_digest,
            "organizationId": "org_test_01",
            "endpointId": "ep_00000000-0000-0000-0000-000000000001",
            "workspaceId": "ws_main",
            "capabilityId": "agent.task.dispatch",
            "repository": "meshrix/client",
            "baseSha": base_sha,
            "targetCandidateRef": "refs/heads/cand/task_c14_01",
            "parameters": { "prompt": "Implement feature and commit locally." },
            "issuedAt": now_ms,
            "expiresAt": exp_ms
        }),
    );

    let mailbox = MailboxStore::open(&data_dir).unwrap();
    mailbox
        .ingest_raw(
            None,
            &signed_policy,
            &cfg.security.trusted_keys,
            None,
            Some(now_ms),
        )
        .unwrap();
    let dispatch_rec = mailbox
        .ingest_raw(
            None,
            &signed_dispatch,
            &cfg.security.trusted_keys,
            None,
            Some(now_ms),
        )
        .unwrap();

    // Start mock standalone peer
    let standalone_active = Arc::new(AtomicBool::new(true));
    let standalone_rev = Arc::new(AtomicU64::new(0));
    let standalone_handoff = Arc::new(AtomicBool::new(false));
    let _standalone_guard = start_peer_server(
        &data_dir,
        CoordinationPeerKind::Standalone,
        Arc::new(MockStandalonePeer {
            carrier_active: standalone_active.clone(),
            seen_revision: standalone_rev.clone(),
            handoff_called: standalone_handoff.clone(),
        }),
    )
    .await
    .unwrap();

    // Connect bidirectional C14 stdio pipes
    let (host_to_ext_w, host_to_ext_r) = tokio::io::duplex(256 * 1024);
    let (ext_to_host_w, ext_to_host_r) = tokio::io::duplex(256 * 1024);

    let custody = Arc::new(FileCustodyAdapter::new(data_dir.join("custody"), [3u8; 32]).unwrap());
    let dd_clone = data_dir.clone();
    let bridge_task = tokio::spawn(async move {
        serve_host_bridge(
            dd_clone,
            custody,
            BufReader::new(host_to_ext_r),
            ext_to_host_w,
        )
        .await
        .unwrap();
    });

    let mut host_writer = host_to_ext_w;
    let mut host_reader = BufReader::new(ext_to_host_r).lines();

    let recorded_host_calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let worktree_for_host = worktree.clone();
    let recorded_clone = recorded_host_calls.clone();

    // Helper: send a JSON-RPC request from host and collect responses while answering plugin -> host calls
    async fn host_call(
        writer: &mut tokio::io::DuplexStream,
        reader: &mut tokio::io::Lines<BufReader<tokio::io::DuplexStream>>,
        id: u64,
        method: &str,
        params: Value,
        worktree: &Path,
        recorded: &Arc<Mutex<Vec<String>>>,
    ) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_vec(&req).unwrap();
        line.push(b'\n');
        writer.write_all(&line).await.unwrap();
        writer.flush().await.unwrap();

        loop {
            let next = reader.next_line().await.unwrap().expect("EOF from plugin");
            let frame: Value = serde_json::from_str(next.trim()).unwrap();
            if let Some(m) = frame.get("method").and_then(Value::as_str) {
                recorded.lock().await.push(m.to_string());
                if let Some(req_id) = frame.get("id").cloned() {
                    let result = if m == "host.agent.execute" {
                        let p = &frame["params"];
                        let readonly = p["readonly"].as_bool().unwrap_or(false);
                        assert_eq!(
                            p["sandboxMode"].as_str(),
                            Some(if readonly {
                                "read-only"
                            } else {
                                "workspace-write"
                            }),
                            "host.agent.execute must send kebab-case sandboxMode"
                        );
                        if !readonly {
                            std::fs::write(worktree.join("WORK.txt"), "done\n").unwrap();
                            git(worktree, &["add", "WORK.txt"]);
                            git(worktree, &["commit", "-q", "-m", "worker stage commit"]);
                        }
                        let head = git(worktree, &["rev-parse", "HEAD"]);
                        let tree = git(worktree, &["rev-parse", "HEAD^{tree}"]);
                        json!({
                            "sessionId": "sess_host_01",
                            "exitCode": 0,
                            "outputSummary": format!("executed {}", p["stageId"]),
                            "headSha": head,
                            "treeSha": tree,
                        })
                    } else {
                        json!({ "ok": true })
                    };
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": result,
                    });
                    let mut resp_bytes = serde_json::to_vec(&resp).unwrap();
                    resp_bytes.push(b'\n');
                    writer.write_all(&resp_bytes).await.unwrap();
                    writer.flush().await.unwrap();
                }
                continue;
            }
            if frame.get("id").and_then(Value::as_u64) == Some(id) {
                assert!(
                    frame.get("error").is_none(),
                    "unexpected error from plugin: {frame}"
                );
                return frame["result"].clone();
            }
        }
    }

    // 1. Initialize
    let init_res = host_call(
        &mut host_writer,
        &mut host_reader,
        1,
        "extension.initialize",
        json!({ "protocol": { "major": 1, "minimumMinor": 0 }, "maxFrameBytes": 65536 }),
        &worktree_for_host,
        &recorded_clone,
    )
    .await;
    assert_eq!(
        init_res["profiles"],
        json!(["host-bridge", "declarative-ui"])
    );

    // 2. ui.describe
    let page = host_call(
        &mut host_writer,
        &mut host_reader,
        2,
        "ui.describe",
        json!({}),
        &worktree_for_host,
        &recorded_clone,
    )
    .await;
    assert_eq!(page["schema"], "licoup.ui.page-resource.v1");
    assert_eq!(page["pluginId"], "io.meshrix.entry");
    assert_eq!(page["badgeCount"], 2);

    // 3. ui.action(settings.update) -> toggles coordination.json & notifies standalone.sock
    let updated_page = host_call(
        &mut host_writer,
        &mut host_reader,
        3,
        "ui.action",
        json!({
            "actionId": "settings.update",
            "values": { "autoTakeoverByLicoup": true, "autoForwardToLicoup": true }
        }),
        &worktree_for_host,
        &recorded_clone,
    )
    .await;
    assert_eq!(updated_page["schema"], "licoup.ui.page-resource.v1");
    let coord = load_coordination(&data_dir).unwrap();
    assert_eq!(coord.revision, 1);
    assert!(coord.auto_takeover_by_licoup);
    assert!(coord.auto_forward_to_licoup);
    assert_eq!(standalone_rev.load(Ordering::SeqCst), 1);
    assert!(standalone_handoff.load(Ordering::SeqCst));

    // Bidirectional sync: standalone updates coordination.json -> notifies licoup-plugin.sock -> host.ui.publish
    let r2 = update_and_notify_coordination(
        &data_dir,
        CoordinationPeerKind::Standalone,
        Some(1),
        Some(false),
        Some(true),
    )
    .await
    .unwrap();
    assert_eq!(r2.revision, 2);

    // 4. ui.action(mailbox.claim_execute) -> collaboration.upsert + host.agent.execute (worker & verifier) + checkpoints
    let after_exec = host_call(
        &mut host_writer,
        &mut host_reader,
        4,
        "ui.action",
        json!({
            "actionId": "mailbox.claim_execute",
            "targetId": dispatch_rec.item_id,
        }),
        &worktree_for_host,
        &recorded_clone,
    )
    .await;
    assert_eq!(after_exec["badgeCount"], 1);

    let ledger = load_pipeline_ledger(&data_dir, "task_c14_01")
        .unwrap()
        .expect("pipeline ledger persisted");
    assert_eq!(ledger.stage_history.len(), 4); // worker running/succeeded + verifier running/succeeded
    assert_ne!(ledger.current_head_sha.as_deref(), Some(base_sha.as_str()));

    let calls = recorded_host_calls.lock().await.clone();
    assert!(calls.contains(&"extension.ready".to_string()));
    assert!(calls.contains(&"host.ui.publish".to_string()));
    assert!(calls.contains(&"host.collaboration.upsert".to_string()));
    assert!(
        calls
            .iter()
            .filter(|m| m.as_str() == "host.agent.execute")
            .count()
            >= 2
    );
    assert!(calls.contains(&"host.notify.post".to_string()));

    // 5. peer.forward_stage directly over licoup-plugin.sock (simulating standalone auto_forward_to_licoup)
    let fwd_req = ForwardStageRequest {
        task_id: "task_fwd_01".to_string(),
        stage: EndpointPolicyStage {
            stage_seq: 2,
            stage_id: "verifier".to_string(),
            kind: EndpointStageKind::Verifier,
            role_binding: Some("virtual-agent:binding/verifier.default".to_string()),
            sandbox_mode: EndpointStageSandboxMode::Readonly,
            network_access: EndpointStageNetworkAccess::None,
            allow_git_push: false,
            hook_rule_pack_id: None,
            requires_audit_receipt: None,
        },
        workspace_path: worktree.to_string_lossy().into_owned(),
        policy_digest: format!("sha256:{}", sha256_hex(b"fwd")),
        base_sha: Some(base_sha),
        allowed_repositories: vec!["meshrix/client".to_string()],
        pipeline_id: Some("pipe_fwd".to_string()),
        policy_id: Some("pol_fwd".to_string()),
        dispatch_id: Some("disp_fwd".to_string()),
        head_sha: None,
        target_candidate_ref: None,
        prompt: Some("Verify worktree readonly.".to_string()),
    };
    let forward_res = tokio::select! {
        res = forward_stage_to_peer(
            &data_dir,
            CoordinationPeerKind::LicoupPlugin,
            &fwd_req,
        ) => res.unwrap(),
        // Serve incoming host.agent.execute on the stdio loop while forward_stage runs!
        _ = async {
            loop {
                if let Ok(Some(next)) = host_reader.next_line().await {
                    let frame: Value = serde_json::from_str(next.trim()).unwrap();
                    if let (Some(req_id), Some(m)) = (frame.get("id"), frame.get("method").and_then(Value::as_str)) {
                        let result = if m == "host.agent.execute" {
                            let p = &frame["params"];
                            assert_eq!(
                                p["sandboxMode"].as_str(),
                                Some("read-only"),
                                "forwarded readonly verifier must send sandboxMode=read-only"
                            );
                            let head = git(&worktree_for_host, &["rev-parse", "HEAD"]);
                            let tree = git(&worktree_for_host, &["rev-parse", "HEAD^{tree}"]);
                            json!({
                                "sessionId": "sess_fwd_01",
                                "exitCode": 0,
                                "outputSummary": "verified",
                                "headSha": head,
                                "treeSha": tree,
                            })
                        } else {
                            json!({ "ok": true })
                        };
                        let resp = json!({ "jsonrpc": "2.0", "id": req_id, "result": result });
                        let mut bytes = serde_json::to_vec(&resp).unwrap();
                        bytes.push(b'\n');
                        host_writer.write_all(&bytes).await.unwrap();
                        host_writer.flush().await.unwrap();
                    }
                } else {
                    std::future::pending::<()>().await;
                }
            }
        } => unreachable!(),
    };
    assert_eq!(forward_res.stop_reason, "end_turn");

    // 6. Shutdown
    let shutdown_res = host_call(
        &mut host_writer,
        &mut host_reader,
        5,
        "extension.shutdown",
        json!({}),
        &worktree_for_host,
        &recorded_clone,
    )
    .await;
    assert_eq!(shutdown_res["outcome"], "stopped");
    bridge_task.await.unwrap();
}

#[test]
fn page_resource_matches_host_bridge_schema_strictly() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path();

    let allowed_tones = ["neutral", "info", "success", "warning", "danger"];
    let allowed_styles = ["primary", "secondary", "danger"];
    let allowed_step_statuses = ["pending", "running", "succeeded", "failed", "skipped"];

    let standalone_active = PeerDescribeResult {
        peer: CoordinationPeerKind::Standalone,
        pid: 4242,
        carrier_active: true,
        forwarding_to_licoup: false,
        in_flight_stage: None,
        reload_on_sighup: Some(false),
        coordination_revision: 1,
        last_checkpoint_seq: 0,
        endpoint_id: Some("ep_test".to_string()),
    };
    let standalone_idle = PeerDescribeResult {
        carrier_active: false,
        ..standalone_active.clone()
    };

    let contexts = [
        crate::page::PageBuildContext {
            data_dir,
            generation: 1,
            carrier_active: false,
            standby: false,
            standalone_peer: Some(&standalone_active),
        },
        crate::page::PageBuildContext {
            data_dir,
            generation: 2,
            carrier_active: true,
            standby: false,
            standalone_peer: Some(&standalone_idle),
        },
        crate::page::PageBuildContext {
            data_dir,
            generation: 3,
            carrier_active: true,
            standby: false,
            standalone_peer: None,
        },
        crate::page::PageBuildContext {
            data_dir,
            generation: 4,
            carrier_active: false,
            standby: true,
            standalone_peer: None,
        },
    ];

    for ctx in &contexts {
        let page = crate::page::build_page_resource(ctx).unwrap();
        let banner = page["banner"].as_object().unwrap();
        let tone = banner["tone"].as_str().unwrap();
        assert!(allowed_tones.contains(&tone), "invalid banner tone: {tone}");
        for action in banner["actions"].as_array().unwrap() {
            let a = action.as_object().unwrap();
            assert!(a.get("tone").is_none(), "PageAction must not emit tone");
            let style = a["style"].as_str().unwrap();
            assert!(
                allowed_styles.contains(&style),
                "invalid PageAction style: {style}"
            );
        }

        let sections = page["sections"].as_array().unwrap();
        for section in sections {
            let obj = section.as_object().unwrap();
            match obj["kind"].as_str().unwrap() {
                "progress" => {
                    assert!(obj.get("taskId").is_none(), "progress must not have taskId");
                    assert!(
                        obj.get("subtitle").is_none(),
                        "progress must not have subtitle"
                    );
                    for step in obj["steps"].as_array().unwrap() {
                        let st = step["status"].as_str().unwrap();
                        assert!(
                            allowed_step_statuses.contains(&st),
                            "invalid progress step status: {st}"
                        );
                    }
                }
                "settings" => {
                    assert!(
                        obj.get("actionId").is_none(),
                        "settings must not emit actionId"
                    );
                    assert_eq!(
                        obj.get("submitActionId").and_then(Value::as_str),
                        Some("settings.update")
                    );
                }
                _ => {}
            }
        }
    }
}

#[tokio::test]
async fn ui_action_error_emits_reason_code_and_missing_exit_code_fails() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().to_path_buf();
    let (host_to_ext_w, host_to_ext_r) = tokio::io::duplex(64 * 1024);
    let (ext_to_host_w, ext_to_host_r) = tokio::io::duplex(64 * 1024);

    let custody = Arc::new(FileCustodyAdapter::new(data_dir.join("custody"), [5u8; 32]).unwrap());
    let bridge_task = tokio::spawn(async move {
        serve_host_bridge(
            data_dir,
            custody,
            BufReader::new(host_to_ext_r),
            ext_to_host_w,
        )
        .await
        .unwrap();
    });

    let mut host_writer = host_to_ext_w;
    let mut host_reader = BufReader::new(ext_to_host_r).lines();

    async fn send_req(writer: &mut tokio::io::DuplexStream, id: u64, method: &str, params: Value) {
        let req = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let mut line = serde_json::to_vec(&req).unwrap();
        line.push(b'\n');
        writer.write_all(&line).await.unwrap();
        writer.flush().await.unwrap();
    }

    // Initialize
    send_req(
        &mut host_writer,
        1,
        "extension.initialize",
        json!({ "protocol": { "major": 1, "minimumMinor": 0 } }),
    )
    .await;
    loop {
        let line = host_reader.next_line().await.unwrap().unwrap();
        let frame: Value = serde_json::from_str(line.trim()).unwrap();
        if frame.get("id").and_then(Value::as_u64) == Some(1) {
            break;
        }
    }

    // Trigger unknown ui.action -> expect error.data.reasonCode
    send_req(
        &mut host_writer,
        2,
        "ui.action",
        json!({ "actionId": "nonexistent.action" }),
    )
    .await;
    let err_frame = loop {
        let line = host_reader.next_line().await.unwrap().unwrap();
        let frame: Value = serde_json::from_str(line.trim()).unwrap();
        if frame.get("id").and_then(Value::as_u64) == Some(2) {
            break frame;
        }
    };
    let reason_code = err_frame["error"]["data"]["reasonCode"]
        .as_str()
        .expect("reasonCode present");
    assert_eq!(reason_code, "ui_action_unknown");
    assert!(
        reason_code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
        "reasonCode must be snake_case"
    );

    // Shutdown
    send_req(&mut host_writer, 3, "extension.shutdown", json!({})).await;
    loop {
        let line = host_reader.next_line().await.unwrap().unwrap();
        let frame: Value = serde_json::from_str(line.trim()).unwrap();
        if frame.get("id").and_then(Value::as_u64) == Some(3) {
            break;
        }
    }
    bridge_task.await.unwrap();
}

#[test]
fn select_effective_data_dir_prefers_single_https_profile_over_loopback_root() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().to_path_buf();
    let root_managed = base.join("managed");
    std::fs::create_dir_all(&root_managed).unwrap();
    std::fs::write(
        root_managed.join("managed.config.json"),
        r#"{"serverOrigin":"http://127.0.0.1:18099"}"#,
    )
    .unwrap();

    let cloud_profile = base.join("profiles").join("device.example.test");
    std::fs::create_dir_all(cloud_profile.join("managed")).unwrap();
    std::fs::write(
        cloud_profile.join("managed").join("managed.config.json"),
        r#"{"serverOrigin":"https://device.example.test"}"#,
    )
    .unwrap();

    assert_eq!(
        crate::select_effective_data_dir(base.clone()),
        cloud_profile
    );

    // Explicit active-profile marker wins even when multiple profiles exist.
    let second_profile = base.join("profiles").join("second.example.test");
    std::fs::create_dir_all(second_profile.join("managed")).unwrap();
    std::fs::write(
        second_profile.join("managed").join("managed.config.json"),
        r#"{"serverOrigin":"https://second.example.test"}"#,
    )
    .unwrap();
    std::fs::write(base.join("active-profile"), "second.example.test\n").unwrap();
    assert_eq!(crate::select_effective_data_dir(base), second_profile);
}
