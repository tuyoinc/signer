//! Direct HTTP submission of signed agent executions to Tuyo's pinned API origin.

use std::time::Duration;

use serde_json::{Value, json};
use ureq::tls::{RootCerts, TlsConfig};
use zeroize::Zeroizing;

use crate::error::{Result, SignerError};
use crate::keys::parse_hash;
use crate::proxy::https_proxy_from_env;
use crate::request::PreparedSignAndSubmit;
use crate::update::VERSION;

pub const MAX_RESPONSE_BYTES: u64 = 256 * 1024;
pub const TIMEOUT_OVERHEAD_MS: u64 = 15_000;
const MAX_ERROR_MESSAGE_CHARS: usize = 512;

/// Local-only signer error codes that a remote API response must never spoof.
const LOCAL_ONLY_ERROR_CODES: &[&str] = &[
    "signer_not_found",
    "key_missing",
    "wrong_key",
    "storage_mismatch",
    "keychain_unavailable",
    "key_file_unreadable",
    "key_file_unwritable",
    "key_exists",
    "invalid_key",
    "signing_failed",
    "touch_id_denied",
    "touch_id_timeout",
    "touch_id_unavailable",
    "touch_id_requires_keychain",
    "profile_busy",
    "profile_unwritable",
    "invalid_local_state",
    "invalid_configuration",
    "update_required",
    "updates_disabled",
    "update_untrusted",
    "update_unwritable",
    "update_unreachable",
    "update_unavailable",
    "update_corrupt",
    "update_broken",
    "managed_install",
    "identity_expired",
    "io_error",
];

#[derive(Debug)]
pub struct SubmitResponse {
    pub http_status: u16,
    pub execution: Value,
}

pub fn request_timeout(wait_ms: u64) -> Duration {
    Duration::from_millis(wait_ms.saturating_add(TIMEOUT_OVERHEAD_MS))
}

pub fn submit_signed(
    prepared: &PreparedSignAndSubmit,
    signature: &str,
    timeout: Duration,
) -> Result<SubmitResponse> {
    let body = prepared.build_body(signature);
    let body_bytes = Zeroizing::new(serde_json::to_vec(&Value::Object(body)).map_err(|_| {
        SignerError::new(
            "invalid_request",
            "Could not encode the submission JSON body.",
        )
    })?);

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .https_only(prepared.is_https)
        .proxy(if prepared.is_https {
            https_proxy_from_env()
        } else {
            None
        })
        .tls_config(
            TlsConfig::builder()
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .user_agent(format!("tuyo-signer/{VERSION}"))
        .build()
        .into();

    let mut response = agent
        .post(&prepared.url)
        .header("Content-Type", "application/json")
        .send(body_bytes.as_slice())
        .map_err(map_transport_error)?;
    let status = response.status().as_u16();
    let raw_body = read_bounded_body(&mut response);

    if status == 200 || status == 202 {
        let execution = raw_body
            .as_deref()
            .and_then(|bytes| execution_receipt(bytes, &prepared.execution_id))
            .ok_or_else(|| invalid_accepted_response(status))?;
        return Ok(SubmitResponse {
            http_status: status,
            execution,
        });
    }

    Err(map_http_error(status, raw_body.as_deref(), signature))
}

fn execution_receipt(bytes: &[u8], expected_id: &str) -> Option<Value> {
    let body: Value = serde_json::from_slice(bytes).ok()?;
    let id = body.get("id")?.as_str()?;
    let status = body.get("status")?.as_str()?;
    if !id.eq_ignore_ascii_case(expected_id)
        || !matches!(
            status,
            "submitted" | "settling" | "succeeded" | "failed" | "expired" | "refunded"
        )
    {
        return None;
    }
    let hash = match body.get("transactionHash")? {
        Value::Null => None,
        Value::String(hash) if parse_hash(hash).is_some() => Some(hash),
        _ => return None,
    };

    // Older API responses can also contain the full managed intent.
    Some(json!({ "id": id, "status": status, "transactionHash": hash }))
}

fn read_bounded_body(response: &mut ureq::http::Response<ureq::Body>) -> Option<Vec<u8>> {
    let bytes = response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES + 1)
        .read_to_vec()
        .ok()?;
    if bytes.len() as u64 > MAX_RESPONSE_BYTES {
        return None;
    }
    Some(bytes)
}

fn map_transport_error(error: ureq::Error) -> SignerError {
    match error {
        ureq::Error::Timeout(_) => SignerError::new(
            "submission_timeout",
            "The submission request timed out. The execution may still have been broadcast; check its status with get_execution instead of preparing a replacement.",
        ),
        _ => SignerError::new(
            "submission_network_error",
            "Could not complete the submission request due to a network error. If the request reached the API, the execution may still be in progress; check its status with get_execution instead of preparing a replacement.",
        ),
    }
}

fn invalid_accepted_response(status: u16) -> SignerError {
    SignerError::new(
        "submission_invalid_response",
        format!(
            "The API returned HTTP {status} without a valid receipt for this execution. Check its status with get_execution before preparing a replacement."
        ),
    )
}

fn map_http_error(status: u16, body: Option<&[u8]>, signature: &str) -> SignerError {
    let parsed = body.and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());
    let (api_code, api_message) = parsed
        .as_ref()
        .map(|value| extract_api_error(value, signature))
        .unwrap_or((None, None));

    let code = match api_code {
        Some(code) => code,
        None if (400..500).contains(&status) => "submission_rejected".to_owned(),
        None => "submission_failed".to_owned(),
    };

    let message = if (300..400).contains(&status) {
        format!(
            "The API returned an unexpected redirect (HTTP {status}). Redirects are not followed; verify apiBase."
        )
    } else if status == 404 {
        // The API answers an unknown execution and a wrong signature with the same 404.
        "API rejected submission (HTTP 404): the execution was not found or the signature does not match it. Check that signer is the execution's agent key and the envelope is unchanged.".to_owned()
    } else if (400..500).contains(&status) {
        match api_message {
            Some(msg) => format!("API rejected submission (HTTP {status}): {msg}"),
            None => format!("API rejected submission (HTTP {status})."),
        }
    } else {
        match api_message {
            Some(msg) => format!(
                "API submission failed (HTTP {status}): {msg} Check its status with get_execution instead of preparing a replacement."
            ),
            None => format!(
                "API submission failed (HTTP {status}). Check its status with get_execution instead of preparing a replacement."
            ),
        }
    };

    SignerError::new(code, message)
}

fn extract_api_error(value: &Value, signature: &str) -> (Option<String>, Option<String>) {
    let container = value
        .get("error")
        .filter(|v| v.is_object())
        .unwrap_or(value);
    let code = container
        .get("code")
        .and_then(Value::as_str)
        .and_then(sanitize_api_code);
    let message = container
        .get("message")
        .and_then(Value::as_str)
        .and_then(|msg| sanitize_api_message(msg, signature));
    (code, message)
}

fn sanitize_api_code(code: &str) -> Option<String> {
    if code.is_empty()
        || code.len() > 64
        || !code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    if LOCAL_ONLY_ERROR_CODES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(code))
    {
        return None;
    }
    Some(code.to_owned())
}

fn sanitize_api_message(raw: &str, signature: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let sig_body = signature.strip_prefix("0x").unwrap_or(signature);
    let lower = collapsed.to_ascii_lowercase();
    if (!signature.is_empty() && lower.contains(&signature.to_ascii_lowercase()))
        || (sig_body.len() >= 16 && lower.contains(&sig_body.to_ascii_lowercase()))
    {
        return None;
    }
    let mut out = String::new();
    for ch in collapsed.chars().take(MAX_ERROR_MESSAGE_CHARS) {
        out.push(ch);
    }
    Some(out)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::request::SignAndSubmitInput;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    const EXECUTION: &str = "0f8e2c1a-3b4d-4e5f-8a9b-0c1d2e3f4a5b";

    fn prepared(port: u16) -> PreparedSignAndSubmit {
        let input: SignAndSubmitInput = serde_json::from_value(json!({
            "signer":"agent", "apiBase":format!("http://127.0.0.1:{port}"), "wait":false, "signing":{
                "version":1,"method":"personal_sign","encoding":"hex","data":"0x00",
                "submission":{"method":"POST","path":format!("/public/agent_executions/{EXECUTION}/submit"),
                    "body":{"signature":null}},
            },
        }))
        .unwrap();
        input.prepare_with_env(2000000000, None).unwrap()
    }

    /// Accepts one connection, reads the request headers and answers with `response`.
    fn serve_once(response: Option<String>) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_request(&stream);
            match response {
                Some(response) => drop(stream.write_all(response.as_bytes())),
                None => std::thread::sleep(Duration::from_millis(1500)),
            }
        });
        (port, handle)
    }

    /// Reads one request's headers and Content-Length body, so closing never resets the client.
    pub fn read_request(stream: &std::net::TcpStream) {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stream);
        let mut length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap();
            }
        }
        let _ = reader.read_exact(&mut vec![0; length]);
    }

    fn http(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn times_out_with_recovery_advice() {
        let (port, handle) = serve_once(None);
        let error =
            submit_signed(&prepared(port), "0xsig", Duration::from_millis(300)).unwrap_err();
        assert_eq!(error.code, "submission_timeout");
        assert!(error.message.contains("get_execution"));
        handle.join().unwrap();
    }

    #[test]
    fn rejects_oversized_or_invalid_success_bodies() {
        let big = format!("{{\"x\":\"{}\"}}", "a".repeat(MAX_RESPONSE_BYTES as usize));
        for body in [big.as_str(), "not json"] {
            let (port, handle) = serve_once(Some(http("200 OK", body)));
            let error =
                submit_signed(&prepared(port), "0xsig", Duration::from_secs(5)).unwrap_err();
            assert_eq!(error.code, "submission_invalid_response");
            handle.join().unwrap();
        }
    }

    #[test]
    fn rejects_invalid_or_unrelated_receipts_with_recovery_advice() {
        for body in [
            Value::Null,
            json!([EXECUTION, "submitted", null]),
            json!({"error":"unavailable"}),
            json!({"id":"af8e2c1a-3b4d-4e5f-8a9b-0c1d2e3f4a5b","status":"succeeded","transactionHash":null}),
            json!({"id":EXECUTION,"status":"unknown","transactionHash":null}),
            json!({"id":EXECUTION,"status":"awaiting_signature","transactionHash":null}),
            json!({"id":EXECUTION,"status":"submitted"}),
            json!({"id":EXECUTION,"status":"succeeded","transactionHash":"0xabc"}),
        ] {
            let (port, handle) = serve_once(Some(http("200 OK", &body.to_string())));
            let error =
                submit_signed(&prepared(port), "0xsig", Duration::from_secs(5)).unwrap_err();
            assert_eq!(error.code, "submission_invalid_response");
            assert!(error.message.contains("get_execution"));
            handle.join().unwrap();
        }
    }

    #[test]
    fn preserves_the_terminal_status_from_a_no_wait_replay() {
        let receipt = json!({"id":EXECUTION,"status":"succeeded","transactionHash":null});
        let (port, handle) = serve_once(Some(http("202 Accepted", &receipt.to_string())));
        let response = submit_signed(&prepared(port), "0xsig", Duration::from_secs(5)).unwrap();
        assert_eq!(response.http_status, 202);
        assert_eq!(response.execution, receipt);
        handle.join().unwrap();
    }

    #[test]
    fn does_not_follow_redirects() {
        let (port, handle) = serve_once(Some(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        ));
        let error = submit_signed(&prepared(port), "0xsig", Duration::from_secs(5)).unwrap_err();
        assert_eq!(error.code, "submission_failed");
        assert!(error.message.contains("redirect"));
        handle.join().unwrap();
    }

    #[test]
    fn sanitizes_api_errors() {
        let signature = format!("0x{}", "ab".repeat(65));
        let error = map_http_error(
            409,
            Some(
                json!({"error":{"code":"execution_not_submittable","message":"Execution\n is broadcasting."}})
                    .to_string()
                    .as_bytes(),
            ),
            &signature,
        );
        assert_eq!(error.code, "execution_not_submittable");
        assert_eq!(
            error.message,
            "API rejected submission (HTTP 409): Execution is broadcasting."
        );

        // Local codes cannot be spoofed and echoed signatures are dropped.
        let error = map_http_error(
            422,
            Some(
                json!({"error":{"code":"touch_id_denied","message":format!("bad {signature}")}})
                    .to_string()
                    .as_bytes(),
            ),
            &signature,
        );
        assert_eq!(error.code, "submission_rejected");
        assert_eq!(error.message, "API rejected submission (HTTP 422).");
        assert!(!error.message.contains(&signature));

        let error = map_http_error(500, Some(b"<html>"), &signature);
        assert_eq!(error.code, "submission_failed");
        assert!(error.message.contains("get_execution"));
    }
}
