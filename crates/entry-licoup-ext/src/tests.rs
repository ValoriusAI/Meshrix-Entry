use crate::pack::{package_licopkg, ENTRY_BINARY_REL};
use flate2::read::DeflateDecoder;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;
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
    assert_eq!(manifest["displayName"], "Meshrix Plugin for Lico");
    let permissions = manifest["permissions"].as_array().unwrap();
    assert_eq!(manifest["activation"], "startup");
    assert_eq!(permissions.len(), 8);
    for name in [
        "carrier.background",
        "network.outbound",
        "custody.access",
        "project.write",
        "ui.publish",
        "notify.post",
        "collaboration.write",
        "agent.execute",
    ] {
        let scope = if name != "agent.execute" {
            "plugin:io.meshrix.entry"
        } else {
            "workspace:governed"
        };
        assert!(permissions
            .contains(&json!({"capability":format!("licoup.host/{name}"),"scope":scope})));
    }
}

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream},
    net::{TcpListener, TcpStream},
    time::{timeout, Duration},
};
use tokio_tungstenite::tungstenite::Message;

async fn send(writer: &mut DuplexStream, value: Value) {
    writer
        .write_all(format!("{value}\n").as_bytes())
        .await
        .unwrap();
}
async fn receive(reader: &mut tokio::io::Lines<BufReader<DuplexStream>>) -> Value {
    let line = reader.next_line().await.unwrap().unwrap();
    assert!(!line.contains("oat_fixture"));
    serde_json::from_str(&line).unwrap()
}

#[tokio::test]
async fn custody_get_set_delete_and_redacted_failures() {
    use crate::cloud::Auth;
    for raw in ["mxak1_fixture", "oat_fixture"] {
        let auth = Auth::parse(raw.as_bytes()).unwrap();
        let stored = serde_json::to_value(auth).unwrap();
        assert_eq!(stored["tokenType"], "Bearer");
        assert_eq!(stored["origin"], "https://mcp.meshrix.io/mcp");
    }
    assert!(Auth::parse(
        br#"{"accessToken":"oat_fixture","tokenType":"Bearer","expiresAtUnixMs":1}"#
    )
    .is_err());
    let dir = tempfile::tempdir().unwrap();
    let (mut input, reader) = tokio::io::duplex(65536);
    let (writer, output) = tokio::io::duplex(65536);
    let mut lines = BufReader::new(output).lines();
    let task = tokio::spawn(crate::bridge::serve(
        Some(dir.path().into()),
        BufReader::new(reader),
        writer,
    ));
    send(
        &mut input,
        json!({"jsonrpc":"2.0","method":"extension.initialize","id":1}),
    )
    .await;
    assert_eq!(receive(&mut lines).await["id"], 1);
    assert_eq!(receive(&mut lines).await["method"], "extension.ready");
    let get = receive(&mut lines).await;
    assert_eq!(get["method"], "host.custody.get");
    assert_eq!(get["params"], json!({"ref":"mcp.auth"}));
    send(
        &mut input,
        json!({"jsonrpc":"2.0","id":get["id"],"result":{"found":false}}),
    )
    .await;
    send(&mut input,json!({"jsonrpc":"2.0","method":"ui.action","id":2,"params":{"actionId":"auth.set","values":{"accessToken":"oat_fixture","tokenType":"Bearer"}}})).await;
    let set = receive(&mut lines).await;
    assert_eq!(set["method"], "host.custody.set");
    let raw = URL_SAFE_NO_PAD
        .decode(set["params"]["secretBase64"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["accessToken"],
        "oat_fixture"
    );
    send(
        &mut input,
        json!({"jsonrpc":"2.0","id":set["id"],"error":{"message":"oat_fixture"}}),
    )
    .await;
    assert!(receive(&mut lines).await.get("error").is_some());
    send(
        &mut input,
        json!({"jsonrpc":"2.0","method":"ui.action","id":3,"params":{"actionId":"auth.delete"}}),
    )
    .await;
    let delete = receive(&mut lines).await;
    assert_eq!(delete["method"], "host.custody.delete");
    assert_eq!(delete["params"], json!({"ref":"mcp.auth"}));
    send(
        &mut input,
        json!({"jsonrpc":"2.0","id":delete["id"],"result":{"ok":true}}),
    )
    .await;
    let page = receive(&mut lines).await;
    assert_eq!(page["method"], "host.ui.publish");
    send(
        &mut input,
        json!({"jsonrpc":"2.0","id":page["id"],"result":{}}),
    )
    .await;
    assert_eq!(receive(&mut lines).await["id"], 3);
    send(
        &mut input,
        json!({"jsonrpc":"2.0","method":"extension.shutdown","id":4}),
    )
    .await;
    task.await.unwrap().unwrap();
}

async fn websocket(stream: TcpStream) {
    let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
    ws.send(Message::Text("ping".into())).await.unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("pong".into())
    );
    for i in 0..100 {
        let text = if i == 0 {
            r#"{"wake":1}"#
        } else {
            r#"{"wake":1,"kind":"org.virtual_node.updated","nodeId":"task-1"}"#
        };
        ws.send(Message::Text(text.into())).await.unwrap();
    }
    ws.close(None).await.unwrap();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    None,
    Sync,
    Agent,
}
async fn http(mut socket: TcpStream, calls: &mut Vec<String>, fail_ack: bool, failure: Failure) {
    let mut reader = BufReader::new(&mut socket);
    let mut len = 0;
    loop {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).await.unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        if let Some(value) = line.to_lowercase().strip_prefix("content-length: ") {
            len = value.trim().parse().unwrap();
        }
    }
    let mut buf = vec![0; len];
    reader.read_exact(&mut buf).await.unwrap();
    let frame: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(frame["method"], "tools/call");
    let name = frame["params"]["name"]
        .as_str()
        .unwrap()
        .strip_prefix("org.virtual_node.")
        .unwrap();
    calls.push(name.into());
    let args = &frame["params"]["arguments"];
    let mut data = json!({"ok":true,"organizationId":"org1","planId":"Plan-A","nodeId":"task-1","status":"in_progress"});
    match name {
        "list" => {
            data = json!({"nodes":[{"organizationId":"org1","planId":"Plan-A","nodeId":"task-1","stateRoot":"root1","status":"ready",
                "title":"Task","repoSlug":"ValoriusAI/Lico","outcome":"","prompt":"Do work","acceptanceCriteria":[],"progressSummary":"","completedCount":0,"totalCount":1,"sourceLocator":"https://cloud.meshrix.io/plans/A#task-1"}]});
        }
        "claim" => {
            assert_eq!(args["localPlanId"], "plan-a");
            data["claimToken"] = json!("lease");
        }
        "sync" if failure == Failure::Sync => {
            socket
                .write_all(
                    b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            return;
        }
        "sync" => assert_eq!(args["claimToken"], "lease"),
        "complete" if failure != Failure::None => {
            assert_eq!(args["claimToken"], "lease");
            assert_eq!(args["status"], "failed");
            assert!(args.get("commitSha").is_none());
            data["status"] = json!("failed");
        }
        "complete" => {
            assert_eq!(
                *args,
                json!({"organizationId":"org1","planId":"Plan-A","nodeId":"task-1","claimToken":"lease","status":"succeeded","commitSha":"abc","summary":"done"})
            );
            if fail_ack {
                socket.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                return;
            }
            data["status"] = json!("succeeded");
        }
        _ => panic!("unexpected tool"),
    }
    let result = if name == "sync" {
        json!({"content":[{"text":data.to_string()}]})
    } else {
        json!({"structuredContent":data})
    };
    let frame = json!({"id":frame["id"],"jsonrpc":"2.0","result":result});
    let (content_type, body) = if name == "list" {
        ("text/event-stream", format!("data: {frame}\r\n\r\n"))
    } else {
        ("application/json", frame.to_string())
    };
    socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
}

// Exercise the real stdio codec, HTTP transport, WS reconnect and restart from the same root.
async fn scenario(policy: &str, bound: bool, remove_cache: bool) {
    run_scenario(policy, bound, remove_cache, Failure::None).await;
}
async fn run_scenario(policy: &str, bound: bool, remove_cache: bool, failure: Failure) {
    let confirm = policy == "project_and_confirm";
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let workspace = root.canonicalize().unwrap();
    let bindings = if bound {
        json!({"ValoriusAI/Lico":workspace})
    } else {
        json!({})
    };
    std::fs::write(
        root.join("settings.json"),
        json!({"wakeupPolicy":policy,"workspaces":bindings}).to_string(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}/mcp", listener.local_addr().unwrap());
    let secret = URL_SAFE_NO_PAD.encode(
        json!({"origin":origin,"accessToken":"oat_fixture","tokenType":"Bearer"}).to_string(),
    );
    let auto = policy == "auto_dispatch" && bound;
    let mut calls = Vec::new();
    let mut hosts = Vec::new();
    let mut target = Value::Null;
    for round in 0..if auto || confirm { 2 } else { 1 } {
        let cold = confirm && round == 1;
        let mut parked = Vec::new();
        if cold && remove_cache {
            std::fs::remove_file(root.join("inbox.json")).unwrap();
        }
        let (mut input, reader) = tokio::io::duplex(65536);
        let (writer, output) = tokio::io::duplex(65536);
        let mut lines = BufReader::new(output).lines();
        let task = tokio::spawn(crate::bridge::serve(
            Some(root.into()),
            BufReader::new(reader),
            writer,
        ));
        send(
            &mut input,
            json!({"jsonrpc":"2.0","method":"extension.initialize","id":10}),
        )
        .await;
        let mut sockets = 0;
        let mut confirmed = false;
        let mut shutting_down = false;
        loop {
            tokio::select! {
                frame=receive(&mut lines)=>{
                    if frame["id"]==99{break}
                    if frame["id"]==20 {
                        let rows = frame["result"]["sections"][0]["rows"].as_array().unwrap();
                        assert_eq!(rows[0]["actions"][0]["targetId"],target);
                        send(&mut input,json!({"jsonrpc":"2.0","id":21,"method":"ui.action","params":{"actionId":"node.confirm","targetId":target}})).await;
                        confirmed=true;
                    }
                    let Some(method)=frame["method"].as_str() else{assert!(frame.get("error").is_none());continue};
                    hosts.push(method.to_string());
                    let p=&frame["params"];
                    let result=match method {
                        "extension.ready"=>continue,
                        "host.custody.get"=>json!({"found":true,"secretBase64":secret}),
                        "host.project.upsertVirtualNode"=>{
                            assert_eq!(p["authorityRef"],"plugin:io.meshrix.entry:org:org1");
                            assert_eq!(p["projectId"],"meshrix-org1-valoriusai-lico-plan-a");
                            assert_eq!(p["source"]["sourceId"],"meshrix-org1-Plan-A");
                            assert_eq!(p["virtualNode"],json!({"workItemId":"task-1","title":"Task","outcome":"Task","acceptance":["Pass repository verification"],"roles":[{"roleId":"developer","scope":"work-item"}],"sourceAnchor":"node:task-1"}));
                            assert_eq!(p["workspacePath"].is_null(),!bound);
                            assert_eq!(p["wakeupPolicy"],if auto{"auto_dispatch"}else{"project_and_confirm"});
                            json!({"projectId":p["projectId"],"planId":p["planId"],"workItemId":"TASK-1","revision":1,"digest":"hash","applied":true})
                        }
                        "host.notify.post"=>{if !bound && policy=="auto_dispatch"{assert!(p["body"].as_str().unwrap().contains("ValoriusAI/Lico"))}json!({})},
                        "host.ui.publish"=>{
                            let row=&p["page"]["sections"][0]["rows"][0];
                            if confirm && !cold {
                                let action=&row["actions"][0];
                                assert_eq!(action["id"],"node.confirm");
                                target=action["targetId"].clone();
                            } else if confirmed {
                                assert_eq!(p["badgeCount"],0);
                            } else if !confirm {
                                assert_eq!(row["actions"],json!([]));
                            }
                            json!({})
                        }
                        "host.agent.execute" if failure==Failure::Agent=>{
                            send(&mut input,json!({"jsonrpc":"2.0","id":frame["id"],"error":{"code":-32003,"message":"refused"}})).await;
                            continue;
                        }
                        "host.agent.execute"=>{
                            assert!(auto || confirmed);
                            assert_eq!(p,&json!({"workspacePath":workspace,"prompt":"Do work","sandboxMode":"workspace-write"}));
                            assert_eq!(root.join("dispatch").read_dir().unwrap().count(),1);
                            json!({"exitCode":0,"headSha":"abc","outputSummary":"done","sessionId":"s"})
                        }
                        _=>panic!("unexpected call"),
                    };
                    send(&mut input,json!({"jsonrpc":"2.0","id":frame["id"],"result":result})).await;
                    if cold && method=="host.custody.get" {
                        send(&mut input,json!({"jsonrpc":"2.0","id":20,"method":"ui.describe"})).await;
                    }
                }
                connection=listener.accept()=>{
                    let (stream,_)=connection.unwrap();
                    let mut bytes=[0;4096];
                    let n=stream.peek(&mut bytes).await.unwrap();
                    let req=String::from_utf8_lossy(&bytes[..n]).to_lowercase();
                    assert!(req.contains("authorization: bearer oat_fixture"));
                    if req.starts_with("get /mcp/wake "){
                        if cold {
                            // No wake before the click. Only the persisted card or a direct list can help.
                            parked.push(tokio_tungstenite::accept_async(stream).await.unwrap());
                            continue;
                        }
                        websocket(stream).await;
                        calls.push("wake".into());
                        sockets+=1;
                    }else{
                        assert!(req.starts_with("post /mcp "));
                        assert!(req.contains("accept: application/json, text/event-stream"));
                        http(stream,&mut calls,auto && round==0,failure).await;
                    }
                }
            }
            let finished = if auto && round == 0 {
                calls.last().is_some_and(|s| s == "complete")
            } else if auto {
                sockets >= 2 && calls.last().is_some_and(|s| s == "list")
            } else if cold {
                confirmed && calls.last().is_some_and(|s| s == "complete")
            } else {
                hosts.iter().any(|h| h == "host.ui.publish")
            };
            if finished && !shutting_down {
                send(
                    &mut input,
                    json!({"jsonrpc":"2.0","method":"extension.shutdown","id":99}),
                )
                .await;
                shutting_down = true;
            }
        }
        task.await.unwrap().unwrap();
        if confirm {
            let cached = std::fs::read_to_string(root.join("inbox.json")).unwrap();
            assert!(!cached.contains("oat_fixture") && !cached.contains("Do work"));
            assert_eq!(cached.contains(target.as_str().unwrap()), !cold);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    root.join("inbox.json")
                        .metadata()
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
            }
        }

        assert_eq!(
            root.join("pending").read_dir().unwrap().count(),
            usize::from(auto && round == 0)
        );
    }
    let count = |name: &str| {
        hosts
            .iter()
            .chain(&calls)
            .filter(|s| s.as_str() == name)
            .count()
    };
    assert_eq!(
        count("host.agent.execute"),
        usize::from((auto || confirm) && failure != Failure::Sync)
    );
    assert_eq!(count("claim"), usize::from(auto || confirm));
    assert_eq!(
        count("complete"),
        if auto { 2 } else { usize::from(confirm) }
    );
    assert_eq!(count("host.notify.post"), usize::from(!auto));
    assert_eq!(
        count("host.project.upsertVirtualNode") > 0,
        policy != "notify_only"
    );
    assert!(count("list") <= 6);
}

#[tokio::test]
async fn notify_only_never_projects() {
    timeout(
        Duration::from_secs(10),
        scenario("notify_only", true, false),
    )
    .await
    .unwrap()
}
#[tokio::test]
async fn project_and_confirm_restores_card_before_first_wake() {
    timeout(
        Duration::from_secs(10),
        scenario("project_and_confirm", true, false),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn cold_click_refreshes_missing_cache_without_a_wake() {
    timeout(
        Duration::from_secs(10),
        scenario("project_and_confirm", true, true),
    )
    .await
    .unwrap()
}
#[tokio::test]
async fn unbound_auto_dispatch_projects_only() {
    timeout(
        Duration::from_secs(10),
        scenario("auto_dispatch", false, false),
    )
    .await
    .unwrap()
}
#[tokio::test]
async fn auto_dispatch_100_wakes_reconnect_and_retry_ack_after_restart() {
    timeout(
        Duration::from_secs(10),
        scenario("auto_dispatch", true, false),
    )
    .await
    .unwrap()
}

#[test]
fn projections_isolate_organizations_and_plans() {
    let settings = crate::page::Settings::default();
    let mut node: crate::cloud::Node = serde_json::from_value(json!({
        "organizationId":"Org-A","planId":"Plan-1","nodeId":"Node-1","stateRoot":"root","status":"ready",
        "title":"Task","repoSlug":"ValoriusAI/Lico","outcome":"","prompt":"Work","acceptanceCriteria":[],
        "progressSummary":"","completedCount":0,"totalCount":1,"sourceLocator":"https://cloud.meshrix.io/plans/1"
    })).unwrap();
    let first = settings.projection(&node);
    assert_eq!(first["authorityRef"], "plugin:io.meshrix.entry:org:org-a");
    node.plan_id = "Plan-2".into();
    let second = settings.projection(&node);
    assert_ne!(first["projectId"], second["projectId"]);
    assert_eq!(first["authorityRef"], second["authorityRef"]);
    node.organization_id = "Org-B".into();
    let third = settings.projection(&node);
    assert_ne!(third["authorityRef"], second["authorityRef"]);
    assert_ne!(third["projectId"], second["projectId"]);
}

#[cfg(unix)]
#[tokio::test]
async fn write_root_hardens_existing_directories_and_refuses_symlinks() {
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("plugin");
    let target = dir.path().join("outside");
    fs::create_dir(&target).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    symlink(&target, &root).unwrap();
    let init = format!(
        "{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"extension.initialize","params":{"writeRoot":root}})
    );
    let run = || async {
        let (mut input, reader) = tokio::io::duplex(4096);
        input.write_all(init.as_bytes()).await.unwrap();
        let (writer, output) = tokio::io::duplex(4096);
        let task = tokio::spawn(crate::bridge::serve(None, BufReader::new(reader), writer));
        let mut lines = BufReader::new(output).lines();
        let initialized = lines.next_line().await.unwrap().is_some();
        drop(input);
        (initialized, task.await.unwrap())
    };
    let (initialized, result) = run().await;
    assert!(!initialized && result.is_err());
    let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&target), 0o755);
    fs::remove_file(&root).unwrap();
    let folders = [root.clone(), root.join("pending"), root.join("dispatch")];
    for path in &folders {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (initialized, result) = run().await;
    assert!(initialized);
    result.unwrap();
    for path in &folders {
        assert_eq!(mode(path), 0o700)
    }
}

#[tokio::test]
async fn refresh_preserves_confidential_client_and_normalizes_origin() {
    use crate::cloud::Auth;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut auth=Auth::parse(&serde_json::to_vec(&json!({
        "origin":origin,"access_token":"oat_stale","refresh_token":"a&b","token_endpoint":format!("{origin}/token"),
        "client_id":"client","client_secret":"s+1","resource":"https://example.test","scope":"read write","expires_at_unix_ms":1
    })).unwrap()).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut size = 0;
        let mut form = false;
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            form |= line.contains("application/x-www-form-urlencoded");
            if let Some(n) = line.to_lowercase().strip_prefix("content-length: ") {
                size = n.trim().parse().unwrap();
            }
        }
        let mut data = vec![0; size];
        reader.read_exact(&mut data).await.unwrap();
        let body = String::from_utf8(data).unwrap();
        assert!(
            form && body.contains("refresh_token=a%26b")
                && body.contains("client_secret=s%2B1")
                && body.contains("scope=read+write")
                && body.contains("resource=https%3A%2F%2Fexample.test")
        );
        let tokens = r#"{"access_token":"oat_fresh","refresh_token":"rotated","expires_in":3600}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{tokens}",
                    tokens.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });
    auth.refresh().await.unwrap();
    server.await.unwrap();
    let value = serde_json::to_value(auth).unwrap();
    assert_eq!(value["origin"], format!("{origin}/mcp"));
    assert_eq!(value["refreshToken"], "rotated");
    assert_eq!(value["clientSecret"], "s+1");
    assert_eq!(value["scope"], "read write");
}

#[tokio::test]
async fn failed_sync_or_agent_releases_claim_without_reexecution() {
    for failure in [Failure::Sync, Failure::Agent] {
        timeout(
            Duration::from_secs(10),
            run_scenario("project_and_confirm", true, false, failure),
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn repeated_wake_denial_reads_custody_once_then_parks() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (mut input, reader) = tokio::io::duplex(65536);
    let (writer, output) = tokio::io::duplex(65536);
    let mut lines = BufReader::new(output).lines();
    let task = tokio::spawn(crate::bridge::serve(
        Some(dir.path().into()),
        BufReader::new(reader),
        writer,
    ));
    send(
        &mut input,
        json!({"jsonrpc":"2.0","method":"extension.initialize","id":10}),
    )
    .await;
    assert_eq!(receive(&mut lines).await["id"], 10);
    assert_eq!(receive(&mut lines).await["method"], "extension.ready");
    for (token, status) in [("oat_first", 401), ("oat_second", 403)] {
        let request = timeout(Duration::from_secs(5), receive(&mut lines))
            .await
            .unwrap();
        assert_eq!(request["method"], "host.custody.get");
        let secret =
            URL_SAFE_NO_PAD.encode(json!({"origin":origin,"accessToken":token}).to_string());
        send(&mut input,json!({"jsonrpc":"2.0","id":request["id"],"result":{"found":true,"secretBase64":secret}})).await;
        let (mut socket, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut reader = BufReader::new(&mut socket);
        let mut req = String::new();
        while !req.ends_with("\r\n\r\n") {
            assert!(reader.read_line(&mut req).await.unwrap() > 0);
        }
        assert!(req.starts_with("GET /mcp/wake ") && req.contains(token));
        socket
            .write_all(
                format!(
                    "HTTP/1.1 {status} Denied\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    }
    tokio::select! {
        _=listener.accept()=>panic!("wake reconnected with rejected credentials"),
        _=lines.next_line()=>panic!("unexpected third login request"),
        ()=tokio::time::sleep(Duration::from_millis(1700))=>{}
    }
    send(
        &mut input,
        json!({"jsonrpc":"2.0","method":"extension.shutdown","id":11}),
    )
    .await;
    assert_eq!(receive(&mut lines).await["id"], 11);
    task.await.unwrap().unwrap();
}
