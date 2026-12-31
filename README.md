# Meshrix Client — managed-device client workspace

The maintained Meshrix Entry client is Rust-native: one workspace and four
crates provide the core library, the CLI, the GPUI desktop app, and the
thin-shell LicoUp host-bridge plugin. A device
registers with the organization's Meshrix server, publishes its capabilities,
parks on the hibernating WebSocket wake channel `/api/endpoints/worker/wake`
with zero idle requests (falling back to bounded HTTP polling only when
WebSocket upgrade is unavailable), synchronizes durable inbound Mailbox items,
executes claimed tasks locally inside an OS sandbox and durably reports
coalesced progress and results. The core library also exposes a separate
multi-stage pipeline runner with a local checkpoint ledger.
The native client delegates local Agent discovery, role-binding fallback and
tamper-evident `registry.seal.json` seal checks to `Virtual-Agent`, uses A4AA
for Agent adaptation, AwP for behavior profiles, and AHE for hook evaluation.
This repository is the client's standalone home — it was extracted from the
Meshrix.js monorepo's `apps/entry-native` tree with its history intact.

| Crate | Binary | Purpose |
|---|---|---|
| `meshrix-entry-core` | (lib) | Custody adapters, `ML-DSA-87` (`pq-mldsa87-v1`) JCS multi-signature policy, OS sandbox, durable Mailbox, `meshrix.policy.v2` pipeline & `reconcile`, managed configuration/journal/runtime, server transport, `Virtual-Agent`/A4AA/AwP/AHE execution bridge |
| `meshrix-entry-cli` | `meshrix-entry` | clap CLI for the managed-device lifecycle and durable Mailbox |
| `meshrix-entry-gui` | `meshrix-entry-gui` | Narrowed 3-view GPUI desktop shell (`Mailbox`, `Pipeline & Terminal`, `Endpoint & Boundary`) |
| `meshrix-entry-licoup-ext` | `licoup-ext-meshrix-entry` | Meshrix Plugin for Lico with C14 host bridge, C13 inbox and `.licopkg` packager |

## Managed Agent tasks and `meshrix.policy.v2` pipelines

The worker poll returns a detached `ManagedSignature` with `algorithm`
(`ml-dsa-87`), `keyId`, `payload` and `signature`. For ordinary
`agent.task.dispatch`, `agent.task.verify` and `agent.task.review` tasks, the
signature covers the UTF-8 JCS payload directly, without a domain prefix.
Exactly six string claims are required — `taskId`, `organizationId`,
`endpointId`, `capabilityId`, `workspaceId` (empty when unbound) and
`inputDigest` (unpadded base64url of SHA-256 over the JCS input). Signing
and hashing use the safe-integer JSON subset. Legacy custom capabilities
retain their separate compatibility checks.

For a v2 poll payload, the detached signature covers `meshrix.dispatch.v2\0`
followed by the UTF-8 JCS dispatch core. Mailbox and library callers use
`pq-mldsa87-v1` envelopes with 1–4 signatures over the same dispatch bytes
or a policy core prefixed by `meshrix.policy.v2\0`. Both carriers require
a trusted ML-DSA-87 signature, a current dispatch (inclusive validity
window, maximum 24 hours), and a verified policy matching `policyDigest`,
organization, policy, pipeline and repository scope. Local pins win over
organization keys, which participate only with advisory policy enabled.
Poll also binds the task, endpoint, capability, workspace and exact input.
Poll admits only single-worker policies. Multi-stage policies require
explicit invocation of the core library's `execute_or_resume_pipeline`.

The library enforces these ordered stages (`worker` [isolated-no-push] → `verifier` [readonly] →
`privacy-gate` [local privacy-audit command producing a signed `ML-DSA-87`
`auditReceipt` envelope] → `approval-publish` [pushing exclusively to
`refs/heads/cand/<task-id>` with `force: false` only after verifying a signed
`ML-DSA-87` `approvalConclusion` envelope]). Stage execution verifies the local
`Virtual-Agent` `registry.seal.json` tamper-evident seal before every stage
(failing closed on mismatch), appends durable `EndpointStageCheckpoint`
records (`stageSeq`, `headSha`, `treeSha`, receipt digests), and builds
`EndpointPipelineReconcileRequest` payloads for the current lease only.
Historical checkpoints retain their execution lease. Local resume checks
the dispatch, policy and clean Git worktree before reusing stage results.
The GUI shows offline evidence. The managed runtime recovers its task
journal only and does not negotiate pipeline resume with the server.

Local Mailbox `Acked` items remain pending until a successful mailbox poll
returns a valid `items` array, including an empty array. The protocol has
no per-item receipt, so this client treats that response as acceptance of
the submitted batch (up to 128, oldest ACK first). Unsupported routes,
malformed responses and transport errors leave ACKs pending. Legacy records
without `remoteConfirmed` can be resent idempotently after upgrade.

An ordinary `agent.task.dispatch` accepts a nonblank prompt and optional `model`, `effort`, `resume`
and `workContext` fields. To continue a native conversation, submit a new
authorized task with the previous `sessionId` as `resume`. For example:

```json
{
  "prompt": "Continue the implementation.",
  "resume": "native-session-1",
  "workContext": {
    "schemaVersion": 1,
    "bindingId": "bind_example",
    "generation": 1,
    "resource": {
      "type": "git",
      "url": "https://example.org/org/repo.git",
      "branch": "feature/example",
      "baseCommit": "0123456789abcdef0123456789abcdef01234567"
    },
    "workIds": ["task_1", "task_2"]
  }
}
```

A workspace binding supplies the source for a private LayerFS overlay.
Successful bound Agent runs keep their output in the local LayerFS store
and new commits in a local Git bundle. The live checkout stays unchanged.
The signed pipeline imports clean worker commits by fast-forward into its
dedicated worktree before verification. Without a binding, the task
uses isolated scratch space. For an unbound Git task, the sandboxed Agent
receives the signed resource separately from untrusted task text and prepares
`./repo` using permitted access only. A matching native session on the same
device, profile and work context reuses its original scratch directory without
resetting local work. A binding failure before a prompt closes the session
without sending it. For CLI adapters that first report a native session ID
during the turn, the client records the ID before closing the session, even
after a nonzero exit. A failed late binding leaves the outcome unknown; it
does not trigger a replay. The client does not fetch from the supplied URL.

Managed execution uses the selected profile's primary lane. It does not
reopen the conversation on an alternate lane or resubmit an already
dispatched prompt on another model. The client normalizes Codex RPC's
`completed` to `end_turn`, the only successful terminal reason.

On errors and incomplete turns, the available output stays in the private
spool for `managed output`. It does not become a completion preview or
authorize publication. Messages replayed
during session attachment are not output or progress of the current turn.

Local publication after a turn requires `end_turn`. With a Git resource,
the checkout's origin (fetch and push) and branch must match exactly, and
the specified `baseCommit`, if any, must be an ancestor of HEAD. These
checks also apply to a publication-only retry. A saved clean
commit can be restored only for the same binding ID, generation, Git resource
and set of work IDs. Binding and work IDs must be nonblank, contain at most
256 Unicode characters and have no Unicode control or format characters.
Supply 1–128 unique work IDs. Recovery compares them in UTF-8 byte order;
signatures cover the original input array order.
`baseCommit` is optional. Git URLs must start with `http://` or `https://`
and have a host, no credentials, backslashes, whitespace or ASCII controls.
An explicit `resume` requests a native turn rather than a publication-only
retry. Redelivery of a launched task never repeats the turn or publication.

If a requested session cannot be attached before the turn, the failed result
sets `nativeResumeFailed: true` and reports `agent_session_resume_failed` in
both `errorCode` and `result.stopReason` (`agent_session_resume_unsupported`
if the adapter cannot resume). Only a confirmed attach failure is a reason to
retry attachment. A turn failure or `unknown` result is not.

To publish **only** a saved commit, send a new signed `agent.task.dispatch`
with exactly three input fields: a nonblank `prompt`, the original `workContext`
and `publicationOnlyCommit` (a nonzero, lowercase 40- or 64-digit hexadecimal
Git object ID). The input digest covers all three fields. The commit selects
the exact saved branch tip; it does not change the recovery key. Prompt text
cannot select this mode or override the target. Do not send `model`, `effort`,
`resume` or `candidate`.

Publication requires an unbound workspace, write permission, an enabled
publisher and a matching clean bundle from a confirmed no-write failure.
The client can establish `publication_spawn_failed`, `publication_auth_required`
or `publication_config_invalid` before launch. A trusted publisher can instead
return `{"status":"failed","errorCode":"publication_not_applied"}` only
when no remote write took effect. Missing, mismatched or ineligible recovery
state returns `unknown` with `result.stopReason: "publication_unresolved"`.
Publication-only dispatch never starts an Agent, even if the publisher refuses
the commit. An ordinary dispatch can still republish eligible work or request
a correction for a pre-write `publication_audit_refused` without `publishedSha`.

If a push succeeded but a later PR operation failed or was refused, the
publisher must return `status: "failed"`, `errorCode: "publication_pr_failed"`
or `"publication_audit_refused"`, and `publishedSha` with the exact full
lowercase SHA of the pushed HEAD. The client accepts this evidence even on
nonzero exit and reports it only as `result.publication.publishedSha`. It
never derives a pushed SHA from a local commit. Partial writes, conflicting
or malformed evidence, ambiguous failures, timeouts and lost replies leave
the task `unknown` and block that context, including `resume`.
Reconcile the remote state before submitting work with a new generation.
`result.bundleSaved: true` confirms only a successful local recovery save,
not a remote write. Only `result.publication.status: "published"` confirms
publication.

`agent.task.verify` and `agent.task.review` require a nonblank `prompt` and
accept optional `model`, `effort` and `candidate`. A candidate requires a
lowercase 40- or 64-digit hexadecimal `commitSha` and either `pullRequestUrl`
or both `repositoryUrl` and `branch`. An optional `evidenceSummary` is limited
to 4096 UTF-8 bytes. These tasks reject `workContext` and `resume`, run
read-only and never invoke the publisher. The Agent receives the signed
candidate separately and must inspect the exact commit, not a moving branch
tip or the evidence summary. It must report if that commit is inaccessible.

## Managed execution defenses

Orditela `core-runner` (`orditela-sdk` + `orditela-defense` backed by the
shared zero-I/O leaf crate `aor-defense-core`) inspects inbound assignments,
gates ACP and RPC permissions, and checks launch arguments. The Agent inherits
the real user environment with explicit internal credential exclusions. Entry
mounts `ahe` (`0.3.1`) `PreToolUse` defense hooks in the workspace and prepends
read-only (`0555`) command shims to `PATH`. The headless `defense-hook` and
`defense-shim` subcommands run before device initialization.

Set `security.commandDefense` in `managed/managed.config.json` under the data
directory to configure local execution, including privacy and approval gates
and the publisher. For example, `{"requireTrashForDeletes":false}` permits
ordinary local deletes. High-risk rules and the inbound cloud ban on direct
deletes remain in force even with `enabled` set to `false`.

Headless hooks and shims read `ORDITELA_DEFENSE_POLICY_PATH` before the managed
configuration. The hook's `--policy-file` takes precedence over both. The file
can hold a standalone policy or the managed configuration. Invalid policies
and missing explicit files block execution. Sandboxed tasks receive a read-only
copy of the policy without the rest of the managed configuration.

## Build

The lockfile resolves `orditela-sdk` (with `core-runner`) and its Orditela
dependencies at `0.1.1`, `ahe` at `0.3.1`, and `aor-defense-core` at `0.1.1`
from crates.io.

```sh
cargo build --release --bins
# → target/release/meshrix-entry       (CLI)
# → target/release/meshrix-entry-gui   (desktop window)
```

Cross-target builds need the Rust target toolchain and any C/assembler tools
used by native dependencies such as `ring`. These are build-machine
requirements; they do not imply that recipients need a compiler or Cargo.
The target triple alone does not establish static linkage or runtime support.

## Build on a Linux host

The Linux x86_64 and aarch64 GNU host packaging entry checks for public
registry sources. Local path dependencies require a matching build layout.

```sh
node tools/build-linux.mjs --host
# → dist/linux-host/meshrix-entry
# → dist/linux-host/meshrix-entry-gui
```

Install a native GNU Rust/Cargo toolchain, a C compiler, `pkg-config`, and
`bubblewrap` first — compilation runs dependency build scripts inside a
`bwrap` filesystem and network sandbox, and the entry refuses to build
without it. GUI development and runtime dependencies include fontconfig,
freetype, X11/Wayland, xkbcommon and EGL/Vulkan. On a Debian/Ubuntu
development machine these are normally provided by `build-essential pkg-config
bubblewrap libfontconfig1-dev libfreetype-dev libxcb1-dev libx11-dev
libwayland-dev libxkbcommon-dev libxkbcommon-x11-dev libegl1-mesa-dev
libvulkan-dev`. Installing OS packages
remains an explicit operator action; the build entry does not use sudo or
modify system packages.

The entry checks the native Rust target and the public registry dependency
sources, then runs Cargo with `--release --locked --bins`. It stages outputs
only after both binaries exist, retaining the last successful output on build
failure. `host-build-manifest.json` records the target, tool versions, public
dependency versions and lockfile digest. `CARGO_BUILD_JOBS` may limit compiler
concurrency. No enrollment or credentials are created during the build.

These GNU binaries are linked for the observed host. They **do not** establish
a musl/static CLI, a glibc 2.28 floor, another architecture's qualification, or
portable release-archive readiness. Do not feed `dist/linux-host` to the
portable packager. A successful GUI build or `--help` invocation is not visual
acceptance: launching the window needs a display server and graphics support.

## Portable Linux artifacts

The no-option Linux build entry uses the same pinned public dependencies in a
separate Docker workflow and produces the client binaries from the
integrated native workspace. Packaging is a separate step that consumes the
build manifest rather than guessing Cargo output paths:

```sh
node tools/build-linux.mjs
node tools/package-linux.mjs \
  --input-dir dist/linux \
  --output-dir dist/linux/packages
```

The CLI artifacts target musl for x86_64 and aarch64. GUI artifacts target
GNU for both architectures and include the GPUI X11 and Wayland backends.
The packaging step writes versioned `tar.gz` archives plus
`package-manifest.json`. Each archive can be extracted and launched directly;
there is no installer or AppImage/FUSE prerequisite. The GUI still needs a
host display server or compositor and a compatible graphics driver. The exact
glibc floor, ELF dependencies and any bundled user-space libraries are
artifact-specific facts established by the Linux artifact verification; a
target name is not evidence of universal Linux compatibility.

The build manifest records the committed lockfile hash and public registry
dependency provenance from Cargo metadata. A host build does not qualify the Docker
container path: all cross-target artifacts still require their own build,
packaging and runtime verification before publication. The CLI and GUI archives
include the native workspace license and third-party license notices; the GUI
archive also includes the Inter font license for its embedded fonts.

On the build and packaging host, install `readelf` or `llvm-readelf` and keep
a local Linux Docker daemon available on aarch64 or x86_64; the builder image
follows the daemon's native architecture and cross-compiles the remaining
target set. The packager uses the image's target sysroots to stage only
measured, licensed GUI runtime libraries; these are build-time requirements
and are not required on recipient machines.

## Portable macOS artifacts

The maintained macOS build entry produces the same client binaries on a
local macOS host (aarch64 or x86_64) and cross-compiles the other
architecture through the installed Rust targets:

```sh
node tools/build-macos.mjs
node tools/package-macos.mjs \
  --input-dir dist/macos \
  --output-dir dist/macos/packages
```

Both artifacts are thin single-architecture Mach-O executables linked only
against system dylibs and frameworks; nothing is bundled and no Homebrew
library is required. The binaries are unsigned; recipients launching an
archive downloaded through a browser clear the Gatekeeper quarantine
attribute once. Minimum macOS, Mach-O architecture and direct library
references are recorded per archive by the macOS artifact verification.

## Portable Windows artifacts

The maintained Windows build entry runs on a Windows host with the MSVC
toolchain (`x86_64-pc-windows-msvc`); cross-compiling from another OS is not
a maintained path:

```sh
MESH_RELEASE_ISOLATED_HOST=1 node tools/build-windows.mjs
node tools/package-windows.mjs \
  --input-dir dist/windows \
  --output-dir dist/windows/packages
```

Compilation executes third-party build scripts and proc macros, so the build
entry refuses an ordinary workstation: run it on a disposable or isolated
build host (VM, sandbox, or dedicated builder) and attest to that boundary
with `MESH_RELEASE_ISOLATED_HOST=1`.

Both artifacts are thin single-architecture PE executables linked only
against system libraries; nothing is bundled and no third-party runtime is
required. The binaries are unsigned. PE machine type and direct library
references are recorded per archive by the Windows artifact verification.

## Verify

From the repository root, run the native workspace checks independently:

```sh
cargo test --manifest-path Cargo.toml --workspace --all-targets --locked --no-fail-fast
```

### Managed Endpoint integration check (opt-in)

`tools/verify-managed-integration.mjs` is a standalone client-owned functional
check for the managed-device path: a real Meshrix.js server, a real standard
MCP SDK client, and the built `meshrix-entry` managed runtime exchanging one
synthetic command task through the governed queue, including durable
acknowledgement and restart idempotency. It runs entirely on synthetic data in
a temporary root — no real Agents, no account service — and is not a Core
release or deployment gate.

Prerequisites: a Meshrix.js source checkout and a Node release matching that
checkout's declared `engines`, plus an already-built CLI:

```sh
cargo build -p meshrix-entry-cli --locked
node --conditions=source tools/verify-managed-integration.mjs \
  --server-root ../Meshrix.js --client-binary target/debug/meshrix-entry
```

The script prints a JSON check list and exits non-zero on failure. All
processes and temporary roots are removed when it finishes.

## Startup options

The CLI and desktop app use `--data-dir <path>` (default:
platform config directory) and `--custody auto|file`.
`auto` selects macOS Keychain or Windows DPAPI. Elsewhere use `--custody file`
with `--custody-secret-file <path>` pointing to a private file containing the
same 64-hex wrap key on every launch. Keep it separate from the managed state,
owner-only on Unix. Pass the path, not a raw key or environment variable.
`VIRTUAL_AGENT_HOME` selects the separate Virtual-Agent custody home.

Bind the intended server with `managed init --origin` or the desktop address
binding button before login. Login does not choose a default server.
Pipe the enrollment token only to `managed enroll`, not to later `run` commands.

## CLI

```sh
meshrix-entry managed status                                # configuration + enrollment state (JSON)
meshrix-entry managed init --origin https://meshrix.example # set the server origin (immutable once set)
meshrix-entry managed init --origin http://localhost:8080 --allow-loopback-http   # development loopback
meshrix-entry managed login --organization <org_id> --capability <operation_id> --label <device_name>
# Open the displayed account link on another device and confirm the named organization, device and operation.
# The 8-character code expires after 5 minutes and is consumed atomically on confirmation.
meshrix-entry managed enroll < /path/to/private-token       # non-terminal stdin only
meshrix-entry managed run                                   # canonical managed runtime (single owner)
meshrix-entry managed tasks                                 # durable task journal (JSON)
meshrix-entry managed output --task-id <id> [--stream stderr] [--offset N]

# Durable inbound Mailbox & active scanner for scheduled local Agents
meshrix-entry mailbox list [--state unread|claimed|acked] --json
meshrix-entry mailbox read --item-id <id> --json
meshrix-entry mailbox claim --item-id <id> --lease-owner <agent_id> [--lease-ttl-secs 300] --json
meshrix-entry mailbox ack --item-id <id> --lease-owner <agent_id> --json
meshrix-entry mailbox apply-patch --item-id <id> --pipeline-id <id> --worktree <dir> --json
```

Inbound `workflow.step.submit` Mailbox items accept `verdict` payloads up to
64 KiB and unified Git text `patch` payloads up to 128 KiB (`utf8` or
`gzip+base64`, 256 KiB outer JSON ceiling), rejecting binary patches, Git
bundles, gzip expansion bombs, and `../` or `.git/` path traversals. Applying a
validated Mailbox text patch inside an isolated pipeline worktree resets any
prior `privacy-gate` approval and requires a fresh local `privacy-gate` stage
pass before any `refs/heads/cand/<task-id>` candidate push.

`managed run` holds a kernel-owned lock for the device state — a second
concurrent launch, CLI or GUI, refuses to start a competing owner. `init`
and `enroll` serialize under the same owner identity.

### Live managed settings

Desktop applies saved settings to its running worker. For external edits,
atomically replace `managed/managed.config.json` under the data directory
with a complete, owner-only JSON file. On Unix, send `SIGHUP` to the
`managed run` process. Embedded callers can use `ManagedService::save_config`
then `ManagedRuntimeControl::reload_config()`. The worker also checks file
metadata when polling wakes; there is no separate file timer. Signal the
worker for immediate changes while it is parked on a WebSocket.

| Optional setting | Default | Range or behavior |
|---|---:|---|
| `maxConcurrentTasks` | 2 | 1–8; original `concurrency` is also accepted, not both |
| `pollWaitMs` | 30000 | 0–60000; server wait hint |
| `mailbox.pollIntervalMs` | 30000 | 1000–3600000; without an explicit interval or wait, idle backoff starts at 15000 |
| `mailbox.maxIdlePollIntervalMs` | 60000 | At least the mailbox interval, up to 3600000; an explicit short interval or wait also limits the default backoff |
| `mailbox.maxRetainedTasks` | 64 | 1–4096; active and pending records may exceed the quota. Quarantines cannot be pruned or dismissed before acknowledgement |
| `mailbox.quarantineSuspicious` | true | Local mailbox quarantine |
| `heartbeatMs` | 45000 | Positive; intervals at least as long as the lease fall back to the lease-adjusted default |
| `leaseTimeoutMs` | 120000 | 5000–300000; requested for new leases |
| `progressFlushMs` | 2000 | 0–60000 |
| `uploadRetryMs` | 5000 | Positive base retry delay |
| `backoff.maxRetryMs` | 60000 | 1–3600000; retry ceiling, never below the base delay for ordinary retries |
| `backoff.maxRetryDoublings` | 4 | 0–63; caps exponential growth, not the number of attempts |
| `backoff.maxSpinBaseMs` | 1000 | 1–3600000; cap on the initial repeated-poll delay |
| `backoff.maxSpinDoublings` | 6 | 0–63; caps growth for repeated polls |
| `backoff.maxSpinRetryMultiple` | 12 | Positive 32-bit integer; repeated-poll backoff is capped by both this multiple of `uploadRetryMs` and `backoff.maxRetryMs` |
| `wake.connectTimeoutMs` | 10000 | 1–3600000 per TCP connection attempt, including proxies |
| `wake.handshakeTimeoutMs` | 15000 | 1–3600000 per socket operation during proxy, TLS and WebSocket setup |
| `wake.readSliceMs` | 250 | 1–1000; maximum parked read interval, shortened near keepalive deadlines |
| `wake.pingIntervalMs` | 45000 | 1–3600000; keepalive interval, including while receiving other traffic |
| `wake.pongTimeoutMs` | 30000 | 1–3600000; only a text `pong` acknowledges a pending text `ping` |
| `publication.timeoutSecs` | none | Positive seconds; sampled immediately before the publisher starts |
| `outputPreviewBytes` | 16384 | 1–65536 per stream; full output stays in the private spool |

Configuration writes use `agentProfiles` and `maxConcurrentTasks`. The legacy
spellings `agents` and `concurrency` are read-only aliases. Stop the runtime
before editing `virtualAgentHome` and restart it to use the new directory.

`security`, `commands`, `agentProfiles` and
`workspaces` can change without restarting. Published catalog changes are
sent automatically. Running tasks keep their executable, workspace and
sandbox; lowering capacity limits new admissions rather than stopping work.
Publisher enablement, command, arguments, environment and credential selection
stay pinned at admission. A new deadline never retimes a running publisher.
An in-flight poll keeps its requested lease even if settings change before
the reply. If the live heartbeat would miss that lease, the task keeps its
original safe interval. Wake connection and handshake settings apply to the
next connection. Read and keepalive changes apply to the parked socket
without polling, reconnecting, reloading credentials or replaying work.
`wake` and `backoff` must be JSON objects. Reloads recalculate pending retries
from the original failure time, not from the edit time.
Malformed settings, unknown fields and changes to `serverOrigin`, `endpointId`,
`organizationId`, `tenantId`, `credentialRef`, `allowInsecureLoopbackHttp`
or `privateCaPem` leave the last valid live configuration in effect.

## Account portal sign-in

Both clients create the same device-code request. The CLI displays the account
portal link and code; Desktop opens that same HTTPS link in the system
browser. The portal owns the choice of sign-in provider, the return to the
original request, and explicit approval of the device and operation.
The original client detects completion automatically. If that fails, the
portal displays a second, one-use completion code. Enter it on the original
device with `managed finish` (stdin) or the Desktop completion field.
Completion requires that device's private credential. Neither code is a
device session credential. The return flow requires a current hosted account
service. Old enrollment tokens remain available for existing integrations.

## GUI

`meshrix-entry-gui` opens a single GPUI desktop window narrowed to three
focused views and a reflowing settings side panel:

- **Mailbox (`信箱`)** — durable inbound policies, dispatches, step-ready
  events, review verdicts, validated unified text patches (up to 128 KiB), and
  signed approval envelopes with claim/ack state.
- **Pipeline & Terminal (`流水线与终端`)** — active `meshrix.policy.v2` ordered
  stage progress (`worker` → `verifier` → `privacy-gate` → `approval-publish`),
  local checkpoint history and offline reconciliation for the selected `taskId`, durable managed task
  journal, read-only ANSI-safe live terminal stream, inline local operator
  approval/denial, and process-tree Kill-Switch.
- **Endpoint & Boundary (`接入与边界`)** — endpoint enrollment & `/wake`
  connection posture, OS sandbox isolation boundary (`sandbox-exec`, `bwrap`,
  Windows Job Object), pinned `ML-DSA-87` (`pq-mldsa87-v1`) trust keys, and
  read-only `Virtual-Agent` custody & `registry.seal.json` seal health.

The render loop is fully message-driven; all `ManagedService` calls run on a
background tokio worker that also owns the single `ManagedRuntime` under the
kernel owner lock, never aborting in-flight tasks when configuration is updated.

## Meshrix Plugin for Lico

Build and package the standalone plugin with the following commands.

```sh
cargo build --release -p meshrix-entry-licoup-ext
target/release/licoup-ext-meshrix-entry pack --output target/release/meshrix.licopkg
```

Lico runs the plugin over stdio. Supply an absolute private plugin directory
(mode `0700` on Unix) via `--write-root`, `LICOUP_EXTENSION_WRITE_ROOT`, or
`extension.initialize` parameter `writeRoot`. The plugin uses the host's
`mcp.auth` credential shared with the `meshrix-cloud` preset. It connects to
`/mcp/wake` and coalesces wake events into remote MCP list calls. It has
no dependency on the Entry runtime or its local data directory.

The plugin page saves `settings.json` inside the write root. For example,

```json
{
  "wakeupPolicy": "project_and_confirm",
  "workspaces": { "ValoriusAI/Lico": "/absolute/path/to/Lico" }
}
```

An optional `projectId` overrides the generated project ID.

- `notify_only` posts a notification and displays an inbox card.
- `project_and_confirm` (default) also projects the node into the project.
  Bind the repository to an existing local directory to enable confirmation.
- `auto_dispatch` runs ready nodes in bound workspaces. Unbound repositories
  use the confirmation policy and prompt for a binding.

The plugin records each execution intent before claiming the cloud node.
Pending completion receipts survive restarts. Keep the private write root
intact to preserve replay protection.
