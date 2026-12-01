//! Runs the built binary the way an MCP host and a shell would.

use std::io::Write;
use std::process::{Command, Stdio};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};

fn signer(dir: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tuyo-signer"));
    for name in [
        "TUYO_SIGNER_PROFILE",
        "TUYO_SIGNER_KEY_DIR",
        "TUYO_SIGNER_AUTO_UPDATE",
        "TUYO_SIGNER_API_ISSUER",
        "TUYO_SIGNER_API_AUDIENCE",
    ] {
        command.env_remove(name);
    }
    command
        .env("TUYO_SIGNER_DATA_DIR", dir)
        .env("TUYO_SIGNER_KEY_STORAGE", "file");
    command
}

#[test]
fn signs_over_mcp_stdio() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = signer(dir.path())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let hash = format!("0x{}", "cd".repeat(32));
    let requests = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_signer","arguments":{"tag":"agent"}}}),
    ];
    let mut stdin = child.stdin.take().unwrap();
    for request in &requests {
        writeln!(stdin, "{request}").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let lines: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    let created = &lines[1]["result"]["structuredContent"];
    assert_eq!(created["storage"], "file");

    // The command line sees the same profile.
    let output = signer(dir.path())
        .args([
            "sign-hash",
            "--signer",
            created["address"].as_str().unwrap(),
            "--hash",
            &hash,
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let signed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(signed["tag"], "agent");
    assert_eq!(signed["signature"].as_str().unwrap().len(), 132);
}

#[test]
fn reports_errors_as_json_on_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let output = signer(dir.path())
        .args(["get", "missing"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "signer_not_found");
}

fn json_command(dir: &std::path::Path, name: &str, input: &Value) -> std::process::Output {
    let mut child = signer(dir)
        .arg(name)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn creates_identity_without_credentials_or_an_api_preparation_call() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        signer(dir.path())
            .args(["create", "agent"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let output = signer(dir.path())
        .args(["identity", "--signer", "agent"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1);
    assert!(stdout.ends_with('\n'));
    let token = stdout.trim_end();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(token).unwrap()).unwrap();
    assert_eq!(claims["version"], 1);
    assert_eq!(claims["scope"], "all");
    assert_eq!(
        claims["expiresAt"].as_u64().unwrap() - claims["issuedAt"].as_u64().unwrap(),
        300
    );

    let output = signer(dir.path())
        .args(["identity", "--signer", "agent", "--scope", "all", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let identity: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(identity["tag"], "agent");
    assert_eq!(identity["scope"], "all");
    assert_eq!(
        identity["expiresAt"].as_u64().unwrap() - identity["issuedAt"].as_u64().unwrap(),
        300
    );
    let decoded: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(identity["token"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(decoded["signAddress"], identity["signer"]);
    assert_eq!(decoded["scope"], identity["scope"]);
    assert_eq!(
        identity["token"],
        identity["headers"]["Tuyo-Agent-Identity"]
    );
    assert!(!identity.to_string().contains("accessToken"));
    assert!(
        !std::fs::read_to_string(dir.path().join("state.json"))
            .unwrap()
            .contains("Tuyo-Agent-Identity")
    );
}

#[test]
fn signs_arbitrary_scope_strings_without_a_cli_allowlist() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        signer(dir.path())
            .args(["create", "agent"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let scope = "future:pod/read:🌊";
    let output = signer(dir.path())
        .args(["identity", "--signer", "agent", "--scope", scope])
        .output()
        .unwrap();
    assert!(output.status.success());
    let claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(String::from_utf8(output.stdout).unwrap().trim())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["scope"], scope);
}

#[test]
fn signs_an_execution_and_returns_its_submission_request() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        signer(dir.path())
            .args(["create", "agent"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let expires = (time::OffsetDateTime::now_utc() + time::Duration::seconds(120))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let input = json!({
        "signer":"agent", "signing":{
            "version":1, "method":"personal_sign", "encoding":"hex", "data":"0x00ff801234",
            "expiresAt":expires,
            "submission":{"method":"POST","path":"/public/future_operations/finish",
                "headers":{"Content-Type":"application/json"},"body":{"signature":null,"opaqueContext":"retained"}},
        },
    });
    let output = json_command(dir.path(), "sign-execution", &input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let signed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        signed["request"]["path"],
        "/public/future_operations/finish"
    );
    assert_eq!(
        signed["request"]["body"]["signature"]
            .as_str()
            .unwrap()
            .len(),
        132
    );
    assert_eq!(signed["request"]["body"]["opaqueContext"], "retained");
    assert_eq!(signed["request"]["body"]["signature"], signed["signature"]);
    assert_eq!(
        signed["request"]["headers"],
        json!({"Content-Type":"application/json"})
    );
}

#[test]
fn reports_invalid_signing_input_without_echoing_the_credential() {
    let dir = tempfile::tempdir().unwrap();
    let output = json_command(
        dir.path(),
        "sign-execution",
        &json!({
            "signer":"agent", "signing":"sensitive-test-bearer",
        }),
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("sensitive-test-bearer"));
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "invalid_request");
}

#[test]
fn accepts_the_full_byte_limit_and_returns_only_a_signature_without_submission() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        signer(dir.path())
            .args(["create", "agent"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let input = json!({"signer":"agent","signing":{
        "version":1,"method":"personal_sign","encoding":"hex","data":format!("0x{}", "ff".repeat(65536)),
    }});
    let output = json_command(dir.path(), "sign-execution", &input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let signed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(signed["signature"].as_str().unwrap().len(), 132);
    assert!(signed.get("request").is_none());
    assert!(signed.get("expiresAt").is_none());
}

const EXECUTION: &str = "0f8e2c1a-3b4d-4e5f-8a9b-0c1d2e3f4a5b";

struct Received {
    request_line: String,
    headers: Vec<(String, String)>,
    body: Value,
}

/// A one-shot HTTP server that records the request and answers with `status` and `body`.
fn mock_api(status: &'static str, body: Value) -> (String, std::thread::JoinHandle<Received>) {
    use std::io::{BufRead, BufReader, Read};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
        let length: usize = headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .map(|(_, value)| value.parse().unwrap())
            .unwrap_or(0);
        let mut raw = vec![0; length];
        reader.read_exact(&mut raw).unwrap();
        let payload = body.to_string();
        let mut stream = reader.into_inner();
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
        .unwrap();
        Received {
            request_line: request_line.trim_end().to_owned(),
            headers,
            body: serde_json::from_slice(&raw).unwrap(),
        }
    });
    (base, handle)
}

fn submit_input(api_base: &str) -> Value {
    let expires = (time::OffsetDateTime::now_utc() + time::Duration::seconds(120))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    json!({
        "signer":"agent", "apiBase":api_base, "signing":{
            "version":1, "method":"personal_sign", "encoding":"hex", "data":"0x00ff801234",
            "expiresAt":expires,
            "submission":{"method":"POST","path":format!("/public/agent_executions/{EXECUTION}/submit"),
                "headers":{"Content-Type":"text/plain","Authorization":"Bearer leaked","Host":"evil.example",
                    "Tuyo-Agent-Identity":"private assertion","X-Trace":"t1"},
                "body":{"signature":null,"opaqueContext":"retained"}},
        },
    })
}

fn created_signer() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        signer(dir.path())
            .args(["create", "agent"])
            .output()
            .unwrap()
            .status
            .success()
    );
    dir
}

fn header<'a>(received: &'a Received, name: &str) -> Option<&'a str> {
    received
        .headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

#[test]
fn signs_and_submits_and_waits_for_finalization() {
    let dir = created_signer();
    let execution = json!({"id":EXECUTION,"status":"succeeded","transactionHash":format!("0x{}", "ab".repeat(32))});
    let mut legacy_response = execution.clone();
    legacy_response["intent"] = json!({"memo":"private"});
    let (base, server) = mock_api("200 OK", legacy_response);
    let input = submit_input(&base);
    let output = json_command(dir.path(), "sign-and-submit", &input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let received = server.join().unwrap();
    assert_eq!(
        received.request_line,
        format!("POST /public/agent_executions/{EXECUTION}/submit_signed HTTP/1.1")
    );
    assert_eq!(header(&received, "content-type"), Some("application/json"));
    assert_eq!(header(&received, "authorization"), None);
    assert_eq!(
        header(&received, "host"),
        Some(base.strip_prefix("http://").unwrap())
    );
    assert_eq!(header(&received, "tuyo-agent-identity"), None);
    assert_eq!(header(&received, "x-trace"), None);
    assert_eq!(received.body["waitMs"], 3000);
    assert_eq!(received.body["opaqueContext"], "retained");

    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["tag"], "agent");
    assert_eq!(result["submitted"], true);
    assert_eq!(result["httpStatus"], 200);
    assert_eq!(result["execution"], execution);
    assert!(result.get("signature").is_none());

    // The submitted signature is the one sign-execution produces for the same bytes.
    let offline = json_command(dir.path(), "sign-execution", &input);
    assert!(
        !offline.status.success(),
        "apiBase is not a sign_execution field"
    );
    let mut offline_input = input.clone();
    offline_input.as_object_mut().unwrap().remove("apiBase");
    let offline = json_command(dir.path(), "sign-execution", &offline_input);
    let signed: Value = serde_json::from_slice(&offline.stdout).unwrap();
    assert_eq!(received.body["signature"], signed["signature"]);
    assert_eq!(result["signer"], signed["signer"]);
}

#[test]
fn returns_202_when_the_execution_is_still_submitted() {
    let dir = created_signer();
    let execution = json!({"id":EXECUTION,"status":"submitted","transactionHash":null});
    let (base, server) = mock_api("202 Accepted", execution.clone());
    let mut input = submit_input("https://ignored.example");
    input["waitMs"] = json!(15000);
    let output = signer(dir.path())
        .args(["sign-and-submit", "--no-wait", "--api-base", &base])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            serde_json::to_writer(child.stdin.take().unwrap(), &input).unwrap();
            child.wait_with_output()
        })
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let received = server.join().unwrap();
    assert!(received.body.get("waitMs").is_none());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["httpStatus"], 202);
    assert_eq!(result["submitted"], true);
    assert_eq!(result["execution"], execution);
}

#[test]
fn reports_api_rejections_as_clean_errors() {
    for (status, body, code, needle) in [
        (
            "404 Not Found",
            json!({"error":{"code":"not_found","message":"Not found"}}),
            "not_found",
            "signature does not match",
        ),
        (
            "409 Conflict",
            json!({"error":{"code":"execution_not_submittable","message":"Execution is not awaiting a signature."}}),
            "execution_not_submittable",
            "not awaiting a signature",
        ),
        (
            "422 Unprocessable Entity",
            json!({"error":{"code":"invalid_signature_format","message":"signature is malformed"}}),
            "invalid_signature_format",
            "HTTP 422",
        ),
    ] {
        let dir = created_signer();
        let (base, server) = mock_api(status, body);
        let mut input = submit_input(&base);
        input["waitMs"] = json!(2500);
        let output = json_command(dir.path(), "sign-and-submit", &input);
        let received = server.join().unwrap();
        assert_eq!(received.body["waitMs"], 2500);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        let signature = received.body["signature"].as_str().unwrap();
        assert!(!stderr.contains(signature.trim_start_matches("0x")));
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["code"], code);
        assert!(
            error["message"].as_str().unwrap().contains(needle),
            "{error}"
        );
    }
}

#[test]
fn reports_network_errors_with_recovery_advice() {
    let dir = created_signer();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    drop(listener);
    let output = json_command(dir.path(), "sign-and-submit", &submit_input(&base));
    assert!(!output.status.success());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["code"], "submission_network_error");
    assert!(error["message"].as_str().unwrap().contains("get_execution"));
}

#[test]
fn rejects_unsafe_targets_before_opening_the_key() {
    // No signer exists, so any key access would fail with signer_not_found.
    let dir = tempfile::tempdir().unwrap();
    for patch in [
        json!({"apiBase":"http://evil.example"}),
        json!({"apiBase":"https://api.tuyo.com/other"}),
        json!({"signing":{"submission":{"path":"/public/future_operations/finish"}}}),
        json!({"signing":{"submission":{"method":"PUT"}}}),
        json!({"waitMs":15001}),
    ] {
        let mut input = submit_input("http://127.0.0.1:1");
        for (key, value) in patch.as_object().unwrap() {
            if key == "signing" {
                let submission = &mut input["signing"]["submission"];
                for (field, value) in value["submission"].as_object().unwrap() {
                    submission[field] = value.clone();
                }
            } else {
                input[key] = value.clone();
            }
        }
        let output = json_command(dir.path(), "sign-and-submit", &input);
        assert!(!output.status.success());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["code"], "invalid_request", "{patch}");
    }
    let output = signer(dir.path())
        .args(["sign-and-submit", "--wait-ms", "15001"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}
