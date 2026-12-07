//! 桥的行为测试：分级、签名、转发、本地方法与空闲退出。
//!
//! 全部用假传输与假 systemd，不依赖真实的 bee 进程、系统总线或 systemd。

use bee_apiary_bridge::{
    Bridge, BridgeConfig,
    bee::{Bee, Reachability},
    key::{self, AdminKey, KeyState, Signer},
    policy::{self, Route},
    systemd::{Lifecycle, UnitState},
};
use bee_apiary_core::{
    Error, ErrorCode,
    auth::{self, Challenge},
    rpc::{Id, Method, Request, Response},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::Permissions,
    future::Future,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const NETWORK: [u8; 32] = [0x11; 32];
const NONCE: [u8; 32] = [0x22; 32];
const SEED: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const PUBLIC: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
const SIGNATURE: &str = "b2b4d5c4dc2808a1b57e7d499459ba4fbd496788c9a8e4ad61307947c8b915dd9967411b126c13455c19b94eba4875bb888986afd56f43b885e09495a53f2507";
/// `bee-apiary-core` 的固定请求向量：桥必须逐字节转发它。
const REQUEST: &[u8] = br#"{"v":1,"id":"check-1","method":"node.status","params":{}}"#;

fn fixed_challenge() -> Challenge {
    Challenge::new(NETWORK, NONCE)
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

fn config() -> BridgeConfig {
    BridgeConfig::default()
}

fn request(id: &str, method: &str, params: Value) -> Vec<u8> {
    Request::new(
        Id::new(id).expect("合法 id"),
        Method::new(method).expect("合法方法"),
        params,
    )
    .expect("请求")
    .encode()
    .expect("请求编码")
}

fn result_frame(id: &str, value: Value) -> Vec<u8> {
    Response::result(Id::new(id).expect("合法 id"), value)
        .encode()
        .expect("响应编码")
}

fn error_frame(id: Option<&str>, code: &str, message: &str) -> Vec<u8> {
    Response::error(
        id.map(|value| Id::new(value).expect("合法 id")),
        ErrorCode::from_wire(code),
        message,
    )
    .encode()
    .expect("错误响应编码")
}

/// 编码再解码，确认桥交出的帧本身合法。
fn decode(response: Response) -> Response {
    Response::decode(&response.encode().expect("响应编码")).expect("响应解码")
}

fn error_code(response: &Response) -> &str {
    response.error_body().expect("错误响应").code.as_str()
}

fn result_of(response: &Response) -> &Value {
    response.result_value().expect("结果响应")
}

// ---------------------------------------------------------------------------
// 假传输与假 systemd
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Channel {
    Member,
    Admin,
}

struct Call {
    channel: Channel,
    request: Vec<u8>,
}

#[derive(Default)]
struct FakeState {
    calls: Vec<Call>,
    member_reply: Option<Vec<u8>>,
    admin_reply: Option<Vec<u8>>,
    reachable: Reachability,
    challenge: Option<Challenge>,
    public: [u8; 32],
    admin_frame_verified: bool,
}

#[derive(Clone, Default)]
struct FakeBee {
    state: Arc<Mutex<FakeState>>,
}

impl FakeBee {
    fn new() -> Self {
        Self::default()
    }

    fn with_public(public: [u8; 32]) -> Self {
        let bee = Self::new();
        bee.lock().public = public;
        bee
    }

    fn lock(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().expect("假 bee 状态")
    }

    fn calls(&self) -> Vec<(Channel, Vec<u8>)> {
        self.lock()
            .calls
            .iter()
            .map(|call| (call.channel, call.request.clone()))
            .collect()
    }
}

impl Bee for FakeBee {
    fn member(&self, request: &[u8]) -> impl Future<Output = Result<Vec<u8>, Error>> + Send {
        let bee = self.clone();
        let request = request.to_vec();
        async move {
            let mut state = bee.lock();
            state.calls.push(Call {
                channel: Channel::Member,
                request: request.clone(),
            });
            Ok(state
                .member_reply
                .clone()
                .unwrap_or_else(|| result_frame("reply", json!({}))))
        }
    }

    fn admin(
        &self,
        request: &[u8],
        signer: &dyn Signer,
    ) -> impl Future<Output = Result<Vec<u8>, Error>> + Send {
        let bee = self.clone();
        let request = request.to_vec();
        async move {
            let challenge = bee.lock().challenge.unwrap_or_else(fixed_challenge);
            let (public, reply) = {
                let state = bee.lock();
                (state.public, state.admin_reply.clone())
            };
            // 桥签出的帧必须能通过 bee 的验签路径，且签名的正是它要转发的字节。
            let frame = signer.sign(&challenge, &request)?;
            let verified = auth::authenticate(&frame, &challenge, &public)
                .map(|body| body == request)
                .unwrap_or(false);
            let mut state = bee.lock();
            state.admin_frame_verified = verified;
            state.calls.push(Call {
                channel: Channel::Admin,
                request,
            });
            Ok(reply.unwrap_or_else(|| result_frame("reply", json!({}))))
        }
    }

    fn reachable(&self) -> impl Future<Output = Reachability> + Send {
        let bee = self.clone();
        async move { bee.lock().reachable }
    }
}

#[derive(Default)]
struct FakeLifecycleState {
    starts: usize,
    lifecycle_calls: usize,
    state: Option<UnitState>,
    failure: Option<ErrorCode>,
}

#[derive(Clone, Default)]
struct FakeLifecycle {
    state: Arc<Mutex<FakeLifecycleState>>,
}

impl FakeLifecycle {
    fn failing(code: ErrorCode) -> Self {
        let lifecycle = Self::default();
        lifecycle.state.lock().expect("假 systemd").failure = Some(code);
        lifecycle
    }

    fn set_state(&self, state: UnitState) {
        self.state.lock().expect("假 systemd").state = Some(state);
    }

    fn starts(&self) -> usize {
        self.state.lock().expect("假 systemd").starts
    }

    fn lifecycle_calls(&self) -> usize {
        self.state.lock().expect("假 systemd").lifecycle_calls
    }
}

impl Lifecycle for FakeLifecycle {
    fn start(&self) -> impl Future<Output = Result<String, Error>> + Send {
        let lifecycle = self.clone();
        async move {
            let mut state = lifecycle.state.lock().expect("假 systemd");
            state.starts += 1;
            match state.failure.clone() {
                Some(code) => Err(Error::rejected(code, "假 systemd")),
                None => Ok("/org/freedesktop/systemd1/job/7".to_owned()),
            }
        }
    }

    fn lifecycle(&self) -> impl Future<Output = Result<UnitState, Error>> + Send {
        let lifecycle = self.clone();
        async move {
            let mut state = lifecycle.state.lock().expect("假 systemd");
            state.lifecycle_calls += 1;
            match (state.failure.clone(), state.state.clone()) {
                (Some(code), _) => Err(Error::rejected(code, "假 systemd")),
                (None, Some(state)) => Ok(state),
                (None, None) => Err(Error::rejected(ErrorCode::NotFound, "假 systemd")),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 密钥夹具
// ---------------------------------------------------------------------------

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "bee-apiary-bridge-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).expect("临时目录");
        Self(path)
    }

    fn write(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.0.join(name);
        let mut file = std::fs::File::create(&path).expect("创建文件");
        file.write_all(bytes).expect("写入文件");
        std::fs::set_permissions(&path, Permissions::from_mode(mode)).expect("设置权限");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 与 `bee identity create` 相同的 132 字节私有身份文件；Noise 字段填零，因为桥只用
/// Ed25519 种子，摘要覆盖整段，足以发现损坏。
fn identity_file(seed: &[u8; 32]) -> Vec<u8> {
    let mut bytes = vec![0u8; 132];
    bytes[..4].copy_from_slice(b"KEYS");
    bytes[4..36].copy_from_slice(seed);
    let mut hash = Sha256::new();
    hash.update(b"mesh-private-identity-v1\0");
    hash.update(&bytes[..100]);
    bytes[100..].copy_from_slice(&hash.finalize());
    bytes
}

fn ready_key() -> Box<AdminKey> {
    let directory = TempDir::new();
    let path = directory.write("admin.key", &identity_file(&SEED), 0o600);
    match key::load(&path) {
        KeyState::Ready(key) => key,
        other => panic!("密钥应就绪，实际 {}", other.state()),
    }
}

// ---------------------------------------------------------------------------
// 分级
// ---------------------------------------------------------------------------

#[test]
fn read_only_methods_are_whitelisted() {
    for method in [
        "node.status",
        "connectivity.status",
        "management.head",
        "management.op_status",
        "members.get",
        "acl.evaluate",
    ] {
        assert_eq!(policy::route(method), Route::Member, "{method}");
    }
    for method in [
        "management.commits",
        "management.capabilities",
        "management.connectivity_policies",
        "management.wait_commit",
        "members.list",
        "acl.rules",
        "ipam.pools",
        "ipam.claims",
        "ipam.addresses",
        "observability.paths",
        "observability.neighbors",
        "observability.topology",
        "observability.statistics",
        "observability.nodes",
        "audit.list",
        "services.list",
        "config.get",
        "requests.get",
        "network.export",
    ] {
        assert_eq!(policy::route(method), Route::AdminRead, "{method}");
    }
}

#[test]
fn member_only_methods_reject_parameters_the_member_socket_refuses() {
    // bee 的成员 socket 对管理者的 capability 证明直接回 BAD；桥必须本地拒绝，别把
    // 这个必然失败且原因难懂的请求转发出去。
    for params in [
        json!({"author_public": "03a1"}),
        json!({"capability_proof": "03a1"}),
    ] {
        let message = policy::member_param_error("management.head", &params).expect("应命中");
        assert!(message.contains("management.head"), "{message}");
        assert!(message.contains("成员 socket"), "{message}");
    }
    for params in [json!({}), json!({"author_public": "03a1"})] {
        assert!(policy::member_param_error("node.status", &params).is_none());
    }
    assert_eq!(policy::route("management.head"), Route::Member);
}

#[test]
fn writes_are_only_allowed_when_listed() {
    for method in [
        "node.stop",
        "node.disconnect",
        "config.reload",
        "management.prepare_op",
        "management.submit_op",
        "members.add",
        "members.remove",
        "services.definition_put",
        "services.instance_put",
        "services.policy_put",
        "services.withdraw",
        "tickets.issue",
        "tickets.revoke",
    ] {
        assert_eq!(policy::route(method), Route::AdminWrite, "{method}");
    }
    for method in [
        "frobnicate",
        "apiary.node.stop",
        "events.subscribe",
        "node.bench_start",
        "connectivity.seeds_replace",
        "guest.grant",
        "tickets.admit",
        "rejoin.prepare",
        "rejoin.import",
        "observability.future",
        "services.list.extra",
        "management.submit_op.extra",
    ] {
        assert_eq!(policy::route(method), Route::Unsupported, "{method}");
    }
}

// ---------------------------------------------------------------------------
// 转发与签名
// ---------------------------------------------------------------------------

#[tokio::test]
async fn member_request_and_response_round_trip_byte_for_byte() {
    let bee = FakeBee::new();
    bee.lock().member_reply = Some(result_frame("check-1", json!({"state": "running"})));
    let bridge = Bridge::new(
        bee.clone(),
        FakeLifecycle::default(),
        KeyState::Missing,
        config(),
    );

    let response = decode(bridge.handle(REQUEST).await);
    assert_eq!(response.id().map(Id::as_str), Some("check-1"));
    assert_eq!(result_of(&response), &json!({"state": "running"}));

    let calls = bee.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, Channel::Member);
    assert_eq!(
        calls[0].1.as_slice(),
        REQUEST,
        "固定向量必须逐字节转发，不重新排版"
    );
}

#[tokio::test]
async fn an_unparseable_reply_is_reported_as_an_upstream_protocol_mismatch() {
    let bee = FakeBee::new();
    // 旧构建对未知方法回的就是这一行：没有 `v`，带 `event`/`reason` 两个未知字段。
    // `Response::decode` 因此必然失败，桥必须把「协议对不上」如实报出来。
    const LEGACY: &[u8] = br#"{"event":"command_error","reason":"BAD_SERVICE_CONFIG_OR_COMMAND"}"#;
    bee.lock().member_reply = Some(LEGACY.to_vec());
    let bridge = Bridge::new(
        bee.clone(),
        FakeLifecycle::default(),
        KeyState::Missing,
        config(),
    );

    let response = decode(bridge.handle(REQUEST).await);
    assert_eq!(response.id().map(Id::as_str), Some("check-1"));
    // 关键：不是 RESULT_UNKNOWN。那个码断言「结果可能已经发生」，界面上会被当成可重试，
    // 而这里的事实是上游版本不匹配，重试同一个请求永远不会成功。
    assert_eq!(error_code(&response), "UPSTREAM_PROTOCOL_MISMATCH");
    let body = response.error_body().expect("错误响应");
    assert!(!body.is_retryable());
    // 消息必须带上原始帧的长度与前缀；否则运维无从判断上游到底发了什么。
    assert_eq!(
        body.message,
        format!(
            "bee replied with a frame that is not management RPC v1: {} bytes, prefix {}...",
            LEGACY.len(),
            hex(&LEGACY[..24])
        )
    );
    assert_eq!(bee.calls().len(), 1, "仍然只转发一次，不重试");
}

#[tokio::test]
async fn member_parameter_violations_are_rejected_without_forwarding() {
    let bee = FakeBee::new();
    let bridge = Bridge::new(
        bee.clone(),
        FakeLifecycle::default(),
        KeyState::Missing,
        config(),
    );

    let response = decode(
        bridge
            .handle(&request(
                "head-1",
                "management.head",
                json!({"author_public": PUBLIC}),
            ))
            .await,
    );
    assert_eq!(response.id().map(Id::as_str), Some("head-1"));
    assert_eq!(error_code(&response), "INVALID_ARGUMENT");
    assert_eq!(bee.calls().len(), 0, "参数命中时不得产生任何转发");

    // 同样的方法不带这两个参数仍然直通成员 socket。
    bee.lock().member_reply = Some(result_frame("head-2", json!({"seq": "7"})));
    let response = decode(
        bridge
            .handle(&request("head-2", "management.head", json!({})))
            .await,
    );
    assert!(response.error_body().is_none());
    assert_eq!(bee.calls().len(), 1);
}

#[tokio::test]
async fn unknown_methods_are_unsupported_and_not_forwarded() {
    let bee = FakeBee::new();
    let bridge = Bridge::new(
        bee.clone(),
        FakeLifecycle::default(),
        KeyState::Missing,
        config(),
    );

    let response = decode(bridge.handle(&request("u1", "frobnicate", json!({}))).await);
    assert_eq!(response.id().map(Id::as_str), Some("u1"));
    assert_eq!(error_code(&response), "UNSUPPORTED");
    assert!(bee.calls().is_empty());
}

#[test]
fn signing_matches_the_fixed_vector() {
    let key = ready_key();
    assert_eq!(hex(&key.public()), PUBLIC);

    let frame = key.sign(&fixed_challenge(), REQUEST).expect("签帧");
    let expected = format!(
        "{SIGNATURE} {}\n",
        std::str::from_utf8(REQUEST).expect("请求是 UTF-8")
    );
    assert_eq!(
        String::from_utf8(frame.clone()).expect("帧是 UTF-8"),
        expected
    );

    let recovered = auth::authenticate(&frame, &fixed_challenge(), &key.public()).expect("验签");
    assert_eq!(recovered, REQUEST);
}

#[tokio::test]
async fn writes_without_a_signer_are_rejected_before_forwarding() {
    let bee = FakeBee::new();
    let bridge = Bridge::new(
        bee.clone(),
        FakeLifecycle::default(),
        KeyState::Missing,
        config(),
    );

    for method in ["node.stop", "members.list"] {
        let response = decode(bridge.handle(&request("w1", method, json!({}))).await);
        assert_eq!(error_code(&response), "SIGNER_UNAVAILABLE", "{method}");
        assert_eq!(response.id().map(Id::as_str), Some("w1"));
    }
    assert!(bee.calls().is_empty());
}

#[tokio::test]
async fn admin_writes_are_signed_and_forwarded() {
    let key = ready_key();
    let bee = FakeBee::with_public(key.public());
    bee.lock().challenge = Some(fixed_challenge());
    bee.lock().admin_reply = Some(result_frame("w1", json!({"stopping": true})));
    let bridge = Bridge::new(
        bee.clone(),
        FakeLifecycle::default(),
        KeyState::Ready(key),
        config(),
    );

    let body = request("w1", "node.stop", json!({}));
    let response = decode(bridge.handle(&body).await);
    assert_eq!(response.id().map(Id::as_str), Some("w1"));
    assert_eq!(result_of(&response), &json!({"stopping": true}));

    let calls = bee.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, Channel::Admin);
    assert_eq!(calls[0].1, body);
    assert!(
        bee.lock().admin_frame_verified,
        "桥签出的帧必须通过 bee 的验签规则"
    );
}

#[tokio::test]
async fn bee_errors_are_rebased_on_the_client_id() {
    let key = ready_key();
    let bee = FakeBee::with_public(key.public());
    bee.lock().admin_reply = Some(error_frame(
        None,
        "UNAUTHENTICATED",
        "Admin authentication failed",
    ));
    let bridge = Bridge::new(
        bee.clone(),
        FakeLifecycle::default(),
        KeyState::Ready(key),
        config(),
    );

    let response = decode(bridge.handle(&request("w2", "node.stop", json!({}))).await);
    assert_eq!(response.id().map(Id::as_str), Some("w2"));
    assert_eq!(error_code(&response), "UNAUTHENTICATED");
    assert_eq!(
        response.error_body().expect("错误体").message,
        "Admin authentication failed"
    );
}

#[tokio::test]
async fn malformed_requests_are_invalid_argument() {
    let bee = FakeBee::new();
    let bridge = Bridge::new(
        bee.clone(),
        FakeLifecycle::default(),
        KeyState::Missing,
        config(),
    );

    let response = decode(bridge.handle(b"{not json}").await);
    assert_eq!(error_code(&response), "INVALID_ARGUMENT");
    assert!(response.id().is_none());
    assert!(bee.calls().is_empty());
}

// ---------------------------------------------------------------------------
// 本地方法
// ---------------------------------------------------------------------------

#[tokio::test]
async fn health_reports_reachability_and_signer_state() {
    let bee = FakeBee::new();
    bee.lock().reachable = Reachability {
        member: true,
        admin: false,
    };
    let bridge = Bridge::new(
        bee.clone(),
        FakeLifecycle::default(),
        KeyState::Missing,
        config(),
    );

    let response = decode(
        bridge
            .handle(&request("h1", "apiary.health", json!({})))
            .await,
    );
    let value = result_of(&response);
    assert_eq!(value["signer_ready"], json!(false));
    assert_eq!(value["signer_state"], json!("missing"));
    assert_eq!(value["bee"]["member_reachable"], json!(true));
    assert_eq!(value["bee"]["admin_reachable"], json!(false));
    assert_eq!(value["bridge"]["socket"], json!("/run/apiary/apiary.sock"));
    assert!(bee.calls().is_empty());

    let key = ready_key();
    let bridge = Bridge::new(
        bee.clone(),
        FakeLifecycle::default(),
        KeyState::Ready(key),
        config(),
    );
    let response = decode(
        bridge
            .handle(&request("h2", "apiary.health", json!({})))
            .await,
    );
    assert_eq!(result_of(&response)["signer_ready"], json!(true));
    assert_eq!(result_of(&response)["signer_state"], json!("ready"));
}

#[tokio::test]
async fn node_lifecycle_uses_the_systemd_backend() {
    let bee = FakeBee::new();
    let lifecycle = FakeLifecycle::default();
    lifecycle.set_state(UnitState {
        active_state: "active".to_owned(),
        sub_state: "running".to_owned(),
        result: Some("success".to_owned()),
        main_pid: Some(4242),
    });
    let bridge = Bridge::new(bee.clone(), lifecycle.clone(), KeyState::Missing, config());

    let started = decode(
        bridge
            .handle(&request("s1", "apiary.node.start", json!({})))
            .await,
    );
    assert_eq!(result_of(&started)["unit"], json!("bee.service"));
    assert_eq!(
        result_of(&started)["job"],
        json!("/org/freedesktop/systemd1/job/7")
    );

    let state = decode(
        bridge
            .handle(&request("s2", "apiary.node.lifecycle", json!({})))
            .await,
    );
    assert_eq!(
        result_of(&state),
        &json!({
            "active_state": "active",
            "sub_state": "running",
            "result": "success",
            "main_pid": 4242,
        })
    );
    assert_eq!(lifecycle.starts(), 1);
    assert_eq!(lifecycle.lifecycle_calls(), 1);
}

#[tokio::test]
async fn systemd_failures_keep_their_codes() {
    let bridge = Bridge::new(
        FakeBee::new(),
        FakeLifecycle::failing(ErrorCode::PermissionDenied),
        KeyState::Missing,
        config(),
    );
    let response = decode(
        bridge
            .handle(&request("s3", "apiary.node.start", json!({})))
            .await,
    );
    assert_eq!(error_code(&response), "PERMISSION_DENIED");

    let bridge = Bridge::new(
        FakeBee::new(),
        FakeLifecycle::failing(ErrorCode::NotFound),
        KeyState::Missing,
        config(),
    );
    let response = decode(
        bridge
            .handle(&request("l1", "apiary.node.lifecycle", json!({})))
            .await,
    );
    assert_eq!(error_code(&response), "NOT_FOUND");
}

// ---------------------------------------------------------------------------
// 密钥文件
// ---------------------------------------------------------------------------

#[test]
fn key_states_are_reported_without_guessing() {
    let directory = TempDir::new();
    assert!(matches!(
        key::load(&directory.0.join("absent.key")),
        KeyState::Missing
    ));

    let loose = directory.write("loose.key", &identity_file(&SEED), 0o644);
    assert_eq!(key::load(&loose).state(), "permissions");

    let mut corrupt = identity_file(&SEED);
    corrupt[50] ^= 0xff;
    let corrupt = directory.write("corrupt.key", &corrupt, 0o600);
    assert_eq!(key::load(&corrupt).state(), "checksum");

    let short = directory.write("short.key", &SEED[..16], 0o600);
    assert_eq!(key::load(&short).state(), "length");

    let bare = directory.write("bare.key", &SEED, 0o600);
    match key::load(&bare) {
        KeyState::Ready(key) => assert_eq!(hex(&key.public()), PUBLIC),
        other => panic!("裸种子应被接受，实际 {}", other.state()),
    }
}

// ---------------------------------------------------------------------------
// 连接循环
// ---------------------------------------------------------------------------

#[tokio::test]
async fn idle_connection_exits_after_the_timeout() {
    let bridge = Bridge::new(
        FakeBee::new(),
        FakeLifecycle::default(),
        KeyState::Missing,
        BridgeConfig {
            idle: Duration::from_millis(20),
            ..BridgeConfig::default()
        },
    );
    let (client, server) = tokio::io::duplex(1024);
    let served = tokio::time::timeout(Duration::from_secs(2), bridge.serve(server))
        .await
        .expect("空闲超时后必须退出");
    served.expect("空闲退出是正常结束");
    drop(client);
}

#[tokio::test]
async fn requests_are_served_until_the_client_leaves() {
    let bee = FakeBee::new();
    bee.lock().member_reply = Some(result_frame("check-1", json!({"ok": true})));
    let bridge = Bridge::new(
        bee.clone(),
        FakeLifecycle::default(),
        KeyState::Missing,
        BridgeConfig {
            idle: Duration::from_millis(300),
            ..BridgeConfig::default()
        },
    );
    let (client, server) = tokio::io::duplex(4096);
    let serve = bridge.serve(server);
    let exchange = async move {
        let (read, mut write) = tokio::io::split(client);
        let mut reader = BufReader::new(read);
        for _ in 0..2 {
            write.write_all(REQUEST).await.expect("写请求");
            write.write_all(b"\n").await.expect("写换行");
            write.flush().await.expect("刷新");
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("读响应");
            assert!(line.ends_with('\n'), "响应必须是完整一行");
            let response =
                Response::decode(line.trim_end_matches('\n').as_bytes()).expect("响应解码");
            assert_eq!(result_of(&response), &json!({"ok": true}));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let (served, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(serve, exchange)
    })
    .await
    .expect("连接关闭后必须退出");
    served.expect("客户端断开是正常结束");
    assert_eq!(bee.calls().len(), 2, "两次请求都只经成员 socket 转发");
}

// ---------------------------------------------------------------------------
// 治理 op 签名
// ---------------------------------------------------------------------------

/// 标准 base64 编码，只给测试用；生产端只解不解。
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let a = u32::from(group[0]);
        let b = u32::from(group.get(1).copied().unwrap_or(0));
        let c = u32::from(group.get(2).copied().unwrap_or(0));
        let triple = (a << 16) | (b << 8) | c;
        out.push(ALPHABET[(triple >> 18) as usize & 63] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 63] as char);
        out.push(if group.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if group.len() > 2 {
            ALPHABET[triple as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// 一个最小的合法 `add_member` op：签名域由 `bee-core` 自己拼，桥不参与。
fn unsigned_member_op(public: [u8; 32]) -> bee_core::management::Op {
    let claims = bee_core::management::Claims {
        network: [0x11; 32],
        epoch: 1,
        author_seq: 1,
        issued: 1_000,
        expires: bee_core::management::PERMANENT,
        capability_proof: [0; 32],
        parents: Vec::new(),
    };
    let action = bee_core::management::Action::AddMember(bee_core::management::AddMember {
        node: [0x44; 32],
        expires: bee_core::management::PERMANENT,
        relay: true,
        data: true,
    });
    let mut op = bee_core::management::Op {
        claims,
        author_public: public,
        action,
        signature: [0; 64],
    };
    op.signature = [0; 64];
    op
}

#[tokio::test]
async fn sign_op_produces_a_signature_bee_accepts() {
    let key = ready_key();
    let public = key.public();
    let mut op = unsigned_member_op(public);
    let input = op.signing_input().expect("签名输入");
    // prepare_op 返回的就是这段字节的 base64：域前缀已由 bee 拼好。
    let request_body = json!({ "signing_input_base64": base64_encode(&input) });

    let bridge = Bridge::new(
        FakeBee::new(),
        FakeLifecycle::default(),
        KeyState::Ready(key),
        config(),
    );
    let response = decode(
        bridge
            .handle(&request("g1", "apiary.sign_op", request_body))
            .await,
    );
    let value = result_of(&response);
    assert_eq!(value["public"], json!(hex(&public)));

    let signature = value["signature"].as_str().expect("签名字符串");
    assert_eq!(signature.len(), 128, "Ed25519 签名是 64 字节 hex");
    let signature_bytes: Vec<u8> = (0..64)
        .map(|index| u8::from_str_radix(&signature[index * 2..index * 2 + 2], 16).expect("hex"))
        .collect();
    op.signature.copy_from_slice(&signature_bytes);

    // 关键断言：bee 的 verify 必须通过——不是「返回了 64 字节」，是真的能验签。
    op.verify([0x11; 32], 1, 1_000)
        .expect("桥签出的 op 必须通过 bee 的验签");
}

#[tokio::test]
async fn sign_op_rejects_malformed_input_and_missing_signer() {
    let bridge = Bridge::new(
        FakeBee::new(),
        FakeLifecycle::default(),
        KeyState::Missing,
        config(),
    );
    // 密钥未就绪：与其它写方法一样是 SIGNER_UNAVAILABLE，且不泄露任何输入回显。
    let response = decode(
        bridge
            .handle(&request(
                "g2",
                "apiary.sign_op",
                json!({"signing_input_base64": "AAAA"}),
            ))
            .await,
    );
    assert_eq!(error_code(&response), "SIGNER_UNAVAILABLE");

    let bridge = Bridge::new(
        FakeBee::new(),
        FakeLifecycle::default(),
        KeyState::Ready(ready_key()),
        config(),
    );
    for body in [
        json!({}),
        json!({"signing_input_base64": "not base64!"}),
        json!({"signing_input_base64": ""}),
        // 超过 MAX_OP + 域长度：必然不是合法的 op 签名输入，本地拒绝。
        json!({"signing_input_base64": base64_encode(&vec![0u8; 821])}),
    ] {
        let response = decode(bridge.handle(&request("g3", "apiary.sign_op", body)).await);
        assert_eq!(error_code(&response), "INVALID_ARGUMENT");
    }
}
