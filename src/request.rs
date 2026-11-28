//! Stateless agent identity and operation signing. No transport or OAuth credentials.
use crate::error::{Result, SignerError};
use crate::service::{MessageSignature, Signature};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::time::{SystemTime, UNIX_EPOCH};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const LIFETIME_SECONDS: u64 = 300;
const DEFAULT_ISSUER: &str = "https://api.tuyo.com/";
pub const DEFAULT_API_BASE: &str = "https://api.tuyo.com";
pub const DEFAULT_WAIT_MS: u64 = 10_000;
pub const MAX_WAIT_MS: u64 = 15_000;
pub const SUBMIT_EXPIRY_MARGIN_SECS: u64 = 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IdentityInput {
    pub signer: String,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default = "default_identity_scope")]
    pub scope: String,
}

fn default_identity_scope() -> String {
    "all".into()
}

#[derive(Debug)]
pub struct PreparedIdentity {
    pub digest: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub scope: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedIdentity {
    pub tag: String,
    pub signer: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub scope: String,
    pub token: String,
    pub headers: BTreeMap<String, String>,
    pub next_step: &'static str,
}

impl IdentityInput {
    pub fn prepare(&self, sign_address: &str, now: u64) -> Result<PreparedIdentity> {
        let (issuer, audience) = domain(self.issuer.as_deref(), self.audience.as_deref())?;
        let expires_at = now
            .checked_add(LIFETIME_SECONDS)
            .filter(|_| now > 0)
            .ok_or_else(|| invalid("The system clock must be set correctly before signing."))?;
        let canonical = serde_json_canonicalizer::to_vec(&json!({
            "domain":"tuyo-agent-identity", "version":1, "issuer":issuer, "audience":audience,
            "signAddress":sign_address, "issuedAt":now, "expiresAt":expires_at,
            "scope":self.scope,
        }))
        .map_err(|_| invalid("The identity cannot be encoded."))?;
        Ok(PreparedIdentity {
            digest: format!("0x{}", hex::encode(Sha256::digest(canonical))),
            issued_at: now,
            expires_at,
            scope: self.scope.clone(),
        })
    }
}

impl PreparedIdentity {
    pub fn signed(self, signature: Signature, now: u64) -> Result<SignedIdentity> {
        if self.expires_at.saturating_sub(now) <= 10 || now < self.issued_at {
            return Err(SignerError::new(
                "identity_expired",
                "Run identity again; too little time remains after key approval or the clock changed.",
            ));
        }
        let token = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "version":1,
                "signAddress":signature.signer,
                "issuedAt":self.issued_at,
                "expiresAt":self.expires_at,
                "scope":self.scope,
                "signature":signature.signature,
            }))
            .map_err(|_| invalid("The identity cannot be encoded."))?,
        );
        Ok(SignedIdentity {
            tag: signature.tag,
            signer: signature.signer,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            scope: self.scope,
            token: token.clone(),
            headers: BTreeMap::from([("Tuyo-Agent-Identity".into(), token)]),
            next_step: "Attach headers to manager requests alongside OAuth. Reusable until expiresAt; run identity again to refresh. On-chain submission also requires sign_execution with this signer. No HTTP request was sent.",
        })
    }
}

/// A stable signing envelope; it carries no execution-specific model or identifiers.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignExecutionInput {
    pub signer: String,
    pub signing: SigningEnvelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SigningEnvelope {
    pub version: u8,
    pub method: String,
    pub encoding: String,
    pub data: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub submission: Option<SubmissionTemplate>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmissionTemplate {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body: serde_json::Map<String, Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedExecution {
    #[serde(flatten)]
    pub signed: MessageSignature,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<HttpRequest>,
    pub next_step: &'static str,
}

#[derive(Debug, Serialize)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

pub const MAX_SIGNING_BYTES: usize = 64 * 1024;

pub struct PreparedSigning {
    pub message: Vec<u8>,
    pub expires_at: Option<u64>,
}

impl SigningEnvelope {
    pub fn prepare(&self, now: u64) -> Result<PreparedSigning> {
        if self.version != 1 || self.method != "personal_sign" || self.encoding != "hex" {
            return Err(invalid(
                "Supported signing format: version 1, method personal_sign, encoding hex.",
            ));
        }
        let hex = self
            .data
            .strip_prefix("0x")
            .filter(|v| v.len() <= MAX_SIGNING_BYTES * 2)
            .ok_or_else(|| {
                invalid("signing.data must be 0x-prefixed hex, at most 64 KiB of bytes.")
            })?;
        let message = hex::decode(hex)
            .map_err(|_| invalid("signing.data must encode whole bytes as hexadecimal."))?;
        let expires_at = self.expires_at.as_deref().map(parse_expiry).transpose()?;
        let prepared = PreparedSigning {
            message,
            expires_at,
        };
        prepared.check_expiry(now)?;
        if let Some(template) = &self.submission {
            template.validate()?;
        }
        Ok(prepared)
    }

    pub fn signed(
        &self,
        signed: MessageSignature,
        prepared: PreparedSigning,
        now: u64,
    ) -> Result<SignedExecution> {
        // Key approval can take time. The API also checks its own operation deadline.
        prepared.check_expiry(now)?;
        let request = self
            .submission
            .as_ref()
            .map(|template| template.fill(&signed.signature));
        Ok(SignedExecution {
            signed,
            expires_at: prepared.expires_at,
            request,
            next_step: "Send the returned request, or submit signature as instructed by the backend, with its required authentication. Payload meaning was not checked. No HTTP request was sent.",
        })
    }
}

impl PreparedSigning {
    fn check_expiry(&self, now: u64) -> Result<()> {
        self.check_expiry_margin(now, 0)
    }

    pub fn check_expiry_margin(&self, now: u64, min_remaining_secs: u64) -> Result<()> {
        if self
            .expires_at
            .is_some_and(|expiry| expiry.saturating_sub(now) <= min_remaining_secs)
        {
            let message = if min_remaining_secs > 0 {
                "The signing envelope has expired or has 10 seconds or less remaining. Ask the backend for current signing instructions."
            } else {
                "The signing envelope expired. Ask the backend for current signing instructions."
            };
            return Err(SignerError::new("execution_expired", message));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignAndSubmitInput {
    pub signer: String,
    pub signing: SigningEnvelope,
    #[serde(default)]
    pub wait: Option<bool>,
    #[serde(default)]
    pub wait_ms: Option<u64>,
    #[serde(default)]
    pub api_base: Option<String>,
}

pub struct PreparedSignAndSubmit {
    pub prepared: PreparedSigning,
    pub url: String,
    pub is_https: bool,
    pub wait_ms: u64,
    pub headers: BTreeMap<String, String>,
    pub body_template: serde_json::Map<String, Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmittedExecution {
    pub tag: String,
    pub signer: String,
    pub submitted: bool,
    pub http_status: u16,
    pub execution: Value,
}

impl SignAndSubmitInput {
    pub fn prepare(&self, now: u64) -> Result<PreparedSignAndSubmit> {
        let env_issuer = std::env::var("TUYO_SIGNER_API_ISSUER")
            .ok()
            .filter(|v| !v.is_empty());
        self.prepare_with_env(now, env_issuer.as_deref())
    }

    pub fn prepare_with_env(
        &self,
        now: u64,
        env_issuer: Option<&str>,
    ) -> Result<PreparedSignAndSubmit> {
        let wait_ms = resolve_wait_ms(self.wait, self.wait_ms)?;
        let (origin, is_https) = resolve_api_origin(self.api_base.as_deref(), env_issuer)?;
        let template = self
            .signing
            .submission
            .as_ref()
            .ok_or_else(|| invalid("signing.submission is required for sign_and_submit."))?;
        if template.method != "POST" {
            return Err(invalid(
                "signing.submission.method must be POST for sign_and_submit.",
            ));
        }
        let execution_id = extract_submit_execution_id(&template.path)?;
        template.validate()?;
        let prepared = self.signing.prepare(now)?;
        prepared.check_expiry_margin(now, SUBMIT_EXPIRY_MARGIN_SECS)?;
        let headers = template
            .headers
            .iter()
            .filter(|(name, _)| !is_blocked_submit_header(name))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        Ok(PreparedSignAndSubmit {
            prepared,
            url: format!("{origin}/public/agent_executions/{execution_id}/submit_signed"),
            is_https,
            wait_ms,
            headers,
            body_template: template.body.clone(),
        })
    }
}

impl PreparedSignAndSubmit {
    pub fn check_expiry_after_approval(&self, now: u64) -> Result<()> {
        self.prepared
            .check_expiry_margin(now, SUBMIT_EXPIRY_MARGIN_SECS)
    }

    pub fn build_body(&self, signature: &str) -> serde_json::Map<String, Value> {
        let mut body = self.body_template.clone();
        body.insert("signature".into(), Value::String(signature.into()));
        if self.wait_ms > 0 {
            body.insert("waitMs".into(), Value::Number(self.wait_ms.into()));
        } else {
            body.remove("waitMs");
        }
        body
    }
}

pub fn resolve_wait_ms(wait: Option<bool>, wait_ms: Option<u64>) -> Result<u64> {
    match wait_ms {
        Some(ms) if ms <= MAX_WAIT_MS => Ok(ms),
        Some(_) => Err(invalid("waitMs must be between 0 and 15000.")),
        None => Ok(if wait.unwrap_or(true) {
            DEFAULT_WAIT_MS
        } else {
            0
        }),
    }
}

pub fn resolve_api_origin(
    api_base: Option<&str>,
    env_issuer: Option<&str>,
) -> Result<(String, bool)> {
    let raw = match api_base {
        Some(base) => base,
        None => env_issuer.unwrap_or(DEFAULT_API_BASE),
    };
    parse_api_origin(raw)
}

fn parse_api_origin(raw: &str) -> Result<(String, bool)> {
    if raw.is_empty()
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.contains(['?', '#', '@', '\\'])
    {
        return Err(invalid(
            "apiBase must be an https:// origin (or http://localhost, http://127.0.0.1, http://[::1]) without credentials, path, query, or fragment.",
        ));
    }
    let (scheme, is_https, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        ("https", true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        ("http", false, rest)
    } else {
        return Err(invalid(
            "apiBase must use https:// (or http:// only for localhost, 127.0.0.1, or [::1]).",
        ));
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains('/') {
        return Err(invalid(
            "apiBase must be an origin without a path (optional trailing slash only).",
        ));
    }
    let (host_lower, port) = parse_authority(authority)?;
    if !is_https && !matches!(host_lower.as_str(), "localhost" | "127.0.0.1" | "[::1]") {
        return Err(invalid(
            "Plaintext http:// apiBase is only allowed for localhost, 127.0.0.1, or [::1].",
        ));
    }
    let origin = match port {
        Some(port) => format!("{scheme}://{host_lower}:{port}"),
        None => format!("{scheme}://{host_lower}"),
    };
    Ok((origin, is_https))
}

fn parse_authority(authority: &str) -> Result<(String, Option<u16>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return Err(invalid("apiBase contains an invalid IPv6 host."));
        };
        if addr.parse::<Ipv6Addr>().is_err() {
            return Err(invalid("apiBase contains an invalid IPv6 host."));
        }
        let port = match after {
            "" => None,
            s => {
                Some(parse_port(s.strip_prefix(':').ok_or_else(|| {
                    invalid("apiBase contains an invalid port.")
                })?)?)
            }
        };
        return Ok((format!("[{}]", addr.to_ascii_lowercase()), port));
    }
    if authority.contains(['[', ']']) {
        return Err(invalid("apiBase contains an invalid host."));
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port_str)) => (host, Some(parse_port(port_str)?)),
        None => (authority, None),
    };
    if !is_valid_host(host) {
        return Err(invalid("apiBase contains an invalid host."));
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn parse_port(value: &str) -> Result<u16> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("apiBase contains an invalid port."));
    }
    let port: u16 = value
        .parse()
        .map_err(|_| invalid("apiBase contains an invalid port."))?;
    if port == 0 {
        return Err(invalid("apiBase port must be between 1 and 65535."));
    }
    Ok(port)
}

fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

pub fn extract_submit_execution_id(path: &str) -> Result<&str> {
    path.strip_prefix("/public/agent_executions/")
        .and_then(|rest| rest.strip_suffix("/submit"))
        .filter(|id| is_uuid(id))
        .ok_or_else(|| {
            invalid("signing.submission.path must match /public/agent_executions/<uuid>/submit.")
        })
}

fn is_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn is_blocked_submit_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("content-type")
}

impl SubmissionTemplate {
    fn validate(&self) -> Result<()> {
        if !matches!(self.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
            || !self.path.starts_with('/')
            || self.path.starts_with("//")
            || self.path.len() > 4096
            || self
                .path
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '#' | '\\'))
            || self.body.get("signature") != Some(&Value::Null)
        {
            return Err(invalid(
                "submission requires a write method, an origin-relative path, and body.signature set to null.",
            ));
        }
        if self
            .headers
            .iter()
            .any(|(name, value)| !valid_header_name(name) || value.chars().any(char::is_control))
        {
            return Err(invalid("submission headers contain invalid characters."));
        }
        Ok(())
    }

    fn fill(&self, signature: &str) -> HttpRequest {
        let mut body = self.body.clone();
        body.insert("signature".into(), Value::String(signature.into()));
        let mut headers = self.headers.clone();
        if !headers
            .keys()
            .any(|key| key.eq_ignore_ascii_case("content-type"))
        {
            headers.insert("Content-Type".into(), "application/json".into());
        }
        HttpRequest {
            method: self.method.clone(),
            path: self.path.clone(),
            headers,
            body: Value::Object(body),
        }
    }
}

fn parse_expiry(value: &str) -> Result<u64> {
    OffsetDateTime::parse(value, &Rfc3339)
        .ok()
        .and_then(|date| u64::try_from(date.unix_timestamp()).ok())
        .ok_or_else(|| invalid("signing.expiresAt must be an RFC 3339 timestamp."))
}

fn valid_header_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| invalid("The system clock must be set correctly before signing."))
}

fn domain(issuer: Option<&str>, audience: Option<&str>) -> Result<(String, String)> {
    let issuer = issuer
        .map(str::to_owned)
        .or_else(|| std::env::var("TUYO_SIGNER_API_ISSUER").ok())
        .unwrap_or_else(|| DEFAULT_ISSUER.into());
    let authority = issuer
        .strip_prefix("https://")
        .or_else(|| issuer.strip_prefix("http://"))
        .and_then(|value| value.split('/').next())
        .unwrap_or_default();
    if authority.is_empty()
        || issuer.contains(['?', '#', '@'])
        || issuer.chars().any(char::is_whitespace)
    {
        return Err(invalid(
            "issuer must be an absolute HTTP(S) URL without credentials, query or fragment.",
        ));
    }
    let issuer = format!("{}/", issuer.trim_end_matches('/'));
    let audience = audience
        .map(str::to_owned)
        .or_else(|| std::env::var("TUYO_SIGNER_API_AUDIENCE").ok())
        .unwrap_or_else(|| format!("{issuer}public"));
    if audience.is_empty() || audience.chars().any(char::is_whitespace) {
        return Err(invalid(
            "audience must be the public API OAuth resource URI.",
        ));
    }
    Ok((issuer, audience))
}

fn invalid(message: &str) -> SignerError {
    SignerError::new("invalid_request", message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{self, SigningKey};

    #[test]
    fn matches_the_api_identity_digest_and_viem_signature() {
        let vectors: Vec<Value> =
            serde_json::from_str(include_str!("../tests/fixtures/agent-identities.json")).unwrap();
        for vector in vectors {
            let input: IdentityInput = serde_json::from_value(vector["input"].clone()).unwrap();
            let now = vector["now"].as_u64().unwrap();
            let prepared = input
                .prepare(vector["signAddress"].as_str().unwrap(), now)
                .unwrap();
            assert_eq!(prepared.digest, vector["digest"]);
            assert_eq!(prepared.expires_at, vector["expiresAt"]);
            let key = SigningKey::from_hex(vector["privateKey"].as_str().unwrap()).unwrap();
            let signature = key
                .sign_digest(&keys::personal_message_digest(
                    &keys::parse_hash(&prepared.digest).unwrap(),
                ))
                .unwrap();
            assert_eq!(signature, vector["signature"]);
            let signed = prepared
                .signed(
                    Signature {
                        tag: "agent".into(),
                        signer: key.address(),
                        hash: vector["digest"].as_str().unwrap().into(),
                        signature,
                    },
                    now,
                )
                .unwrap();
            assert_eq!(signed.headers["Tuyo-Agent-Identity"], vector["header"]);
        }
    }

    #[test]
    fn rejects_expired_identity_after_key_approval() {
        let input: IdentityInput = serde_json::from_value(json!({"signer":"agent"})).unwrap();
        let key = SigningKey::generate();
        let now = 2000000000;
        let prepared = input.prepare(&key.address(), now).unwrap();
        let signature = key
            .sign_digest(&keys::personal_message_digest(
                &keys::parse_hash(&prepared.digest).unwrap(),
            ))
            .unwrap();
        assert_eq!(
            prepared
                .signed(
                    Signature {
                        tag: "agent".into(),
                        signer: key.address(),
                        hash: String::new(),
                        signature
                    },
                    now + 300
                )
                .unwrap_err()
                .code,
            "identity_expired"
        );
    }

    #[test]
    fn signs_scope_strings_without_interpreting_them() {
        let address = SigningKey::generate().address();
        let now = 2000000000;
        let default: IdentityInput = serde_json::from_value(json!({"signer":"agent"})).unwrap();
        let explicit: IdentityInput =
            serde_json::from_value(json!({"signer":"agent", "scope":"all"})).unwrap();
        let scoped: IdentityInput =
            serde_json::from_value(json!({"signer":"agent", "scope":"future:pod/read:🌊"}))
                .unwrap();
        let default = default.prepare(&address, now).unwrap();
        assert_eq!(default.scope, "all");
        assert_eq!(
            default.digest,
            explicit.prepare(&address, now).unwrap().digest
        );
        let scoped = scoped.prepare(&address, now).unwrap();
        assert_eq!(scoped.scope, "future:pod/read:🌊");
        assert_ne!(default.digest, scoped.digest);
    }

    #[test]
    fn rejects_identity_overrides_for_clock_version_or_credentials() {
        for field in [
            "issuedAt",
            "expiresAt",
            "version",
            "accessToken",
            "method",
            "path",
        ] {
            let mut value = json!({"signer":"agent"});
            value[field] = json!("unexpected");
            assert!(serde_json::from_value::<IdentityInput>(value).is_err());
        }
        let input: IdentityInput =
            serde_json::from_value(json!({"signer":"agent", "issuer":"invalid"})).unwrap();
        assert!(
            input
                .prepare(&SigningKey::generate().address(), 2000000000)
                .is_err()
        );
    }

    #[test]
    fn rejects_unsupported_formats_malformed_bytes_and_expired_envelopes() {
        let valid = json!({"version":1,"method":"personal_sign","encoding":"hex","data":"0x1234"});
        for patch in [
            json!({"version":2}),
            json!({"method":"eth_sign"}),
            json!({"encoding":"utf8"}),
            json!({"data":"1234"}),
            json!({"data":"0x1"}),
            json!({"data":"0xgg"}),
            json!({"data":format!("0x{}", "ab".repeat(MAX_SIGNING_BYTES+1))}),
            json!({"expiresAt":"invalid"}),
            json!({"expiresAt":"2033-05-18T03:33:20Z"}),
        ] {
            let mut input = valid.clone();
            input
                .as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            let envelope: SigningEnvelope = serde_json::from_value(input).unwrap();
            assert!(envelope.prepare(2000000000).is_err());
        }
    }

    #[test]
    fn checks_expiry_again_after_approval_without_an_operation_specific_margin() {
        let envelope: SigningEnvelope = serde_json::from_value(json!({
            "version":1,"method":"personal_sign","encoding":"hex","data":"0x00",
            "expiresAt":"2033-05-18T03:33:21Z",
        }))
        .unwrap();
        let prepared = envelope.prepare(2000000000).unwrap();
        let signed = MessageSignature {
            tag: "agent".into(),
            signer: String::new(),
            signature: String::new(),
        };
        assert_eq!(
            envelope
                .signed(signed, prepared, 2000000001)
                .unwrap_err()
                .code,
            "execution_expired"
        );
    }

    #[test]
    fn rejects_ambiguous_submission_templates_before_signing() {
        let valid =
            json!({"method":"POST", "path":"/future?request=opaque", "body":{"signature":null}});
        for patch in [
            json!({"method":"GET"}),
            json!({"path":"https://example.com/submit"}),
            json!({"path":"//example.com/submit"}),
            json!({"path":"/submit#fragment"}),
            json!({"path":"/submit with space"}),
            json!({"body":{}}),
            json!({"body":{"signature":"already filled"}}),
            json!({"headers":{"Invalid Name":"value"}}),
            json!({"headers":{"X-Test":"value\r\nInjected: value"}}),
        ] {
            let mut input = valid.clone();
            input
                .as_object_mut()
                .unwrap()
                .extend(patch.as_object().unwrap().clone());
            let template: SubmissionTemplate = serde_json::from_value(input).unwrap();
            assert!(template.validate().is_err());
        }
    }

    const EXECUTION: &str = "0f8e2c1a-3b4d-4e5f-8a9b-0c1d2e3f4a5b";

    fn submit_input(patch: Value) -> SignAndSubmitInput {
        let mut value = json!({
            "signer":"agent", "signing":{
                "version":1,"method":"personal_sign","encoding":"hex","data":"0x00ff",
                "expiresAt":"2033-05-18T03:35:00Z",
                "submission":{"method":"POST","path":format!("/public/agent_executions/{EXECUTION}/submit"),
                    "headers":{"Idempotency-Key":"k","Authorization":"Bearer leaked","Host":"evil.example"},
                    "body":{"signature":null,"context":"kept"}},
            },
        });
        merge(&mut value, patch);
        serde_json::from_value(value).unwrap()
    }

    fn merge(target: &mut Value, patch: Value) {
        match (target, patch) {
            (Value::Object(target), Value::Object(patch)) => {
                for (key, value) in patch {
                    merge(target.entry(key).or_insert(Value::Null), value);
                }
            }
            (target, patch) => *target = patch,
        }
    }

    #[test]
    fn maps_a_submit_envelope_to_the_signed_endpoint_on_the_pinned_origin() {
        let prepared = submit_input(json!({}))
            .prepare_with_env(2000000000, None)
            .unwrap();
        assert_eq!(
            prepared.url,
            format!("https://api.tuyo.com/public/agent_executions/{EXECUTION}/submit_signed")
        );
        assert!(prepared.is_https);
        assert_eq!(prepared.wait_ms, DEFAULT_WAIT_MS);
        assert_eq!(
            prepared.headers,
            BTreeMap::from([("Idempotency-Key".into(), "k".into())])
        );
        let body = prepared.build_body("0xsig");
        assert_eq!(
            Value::Object(body),
            json!({"signature":"0xsig","context":"kept","waitMs":10000})
        );

        let prepared = submit_input(json!({"apiBase":"http://127.0.0.1:8080/","wait":false}))
            .prepare_with_env(2000000000, Some("https://ignored.example"))
            .unwrap();
        assert_eq!(
            prepared.url,
            format!("http://127.0.0.1:8080/public/agent_executions/{EXECUTION}/submit_signed")
        );
        assert!(!prepared.is_https);
        assert!(!prepared.build_body("0xsig").contains_key("waitMs"));

        let prepared = submit_input(json!({}))
            .prepare_with_env(2000000000, Some("https://API.staging.tuyo.com/"))
            .unwrap();
        assert!(
            prepared
                .url
                .starts_with("https://api.staging.tuyo.com/public/")
        );
    }

    #[test]
    fn rejects_submission_paths_other_than_an_execution_submit() {
        let id = EXECUTION;
        for path in [
            format!("/public/agent_executions/{id}/submit_signed"),
            format!("/public/agent_executions/{id}/submit?x=1"),
            format!("/public/agent_executions/{id}/submit/"),
            format!("/public/agent_executions/{id}/../submit"),
            format!("/public/agent_executions/{}/submit", &id[..35]),
            format!("/public/agent_executions/{}g/submit", &id[..35]),
            format!("/public/agent_executions/{}/submit", id.replace('-', "_")),
            format!("//evil.example/public/agent_executions/{id}/submit"),
            format!("https://evil.example/public/agent_executions/{id}/submit"),
            "/public/future_operations/finish".into(),
        ] {
            let error = submit_input(json!({"signing":{"submission":{"path":path}}}))
                .prepare_with_env(2000000000, None)
                .err()
                .unwrap_or_else(|| panic!("accepted {path}"));
            assert_eq!(error.code, "invalid_request");
        }
        for patch in [
            json!({"signing":{"submission":{"method":"PUT"}}}),
            json!({"signing":{"submission":{"body":{"signature":"0xfilled"}}}}),
            json!({"signing":{"submission":Value::Null}}),
        ] {
            assert_eq!(
                submit_input(patch)
                    .prepare_with_env(2000000000, None)
                    .err()
                    .unwrap()
                    .code,
                "invalid_request"
            );
        }
        let upper = EXECUTION.to_ascii_uppercase();
        assert!(
            submit_input(json!({"signing":{"submission":{"path":format!("/public/agent_executions/{upper}/submit")}}}))
                .prepare_with_env(2000000000, None)
                .is_ok()
        );
    }

    #[test]
    fn pins_the_origin_to_https_or_loopback_without_credentials_paths_or_queries() {
        for base in [
            "http://api.tuyo.com",
            "http://10.0.0.1",
            "http://localhost.evil.example",
            "http://127.0.0.2",
            "ftp://api.tuyo.com",
            "api.tuyo.com",
            "https://user:pass@api.tuyo.com",
            "https://api.tuyo.com@evil.example",
            "https://api.tuyo.com/public",
            "https://api.tuyo.com?x=1",
            "https://api.tuyo.com#x",
            "https://api.tuyo.com:0",
            "https://api.tuyo.com:99999",
            "https://api.tuyo.com:",
            "https://api tuyo.com",
            "https://api.tuyo.com\\evil",
            "https://[::1",
            "https://",
            "",
        ] {
            assert!(
                resolve_api_origin(Some(base), None).is_err(),
                "accepted {base}"
            );
        }
        for (base, origin, https) in [
            ("https://api.tuyo.com", "https://api.tuyo.com", true),
            ("https://api.tuyo.com/", "https://api.tuyo.com", true),
            (
                "https://api.tuyo.com:8443",
                "https://api.tuyo.com:8443",
                true,
            ),
            ("http://localhost:3000", "http://localhost:3000", false),
            ("http://127.0.0.1", "http://127.0.0.1", false),
            ("http://[::1]:9000/", "http://[::1]:9000", false),
        ] {
            assert_eq!(
                resolve_api_origin(Some(base), None).unwrap(),
                (origin.to_owned(), https)
            );
        }
        // apiBase wins over the environment, which wins over the default.
        assert_eq!(
            resolve_api_origin(None, None).unwrap().0,
            "https://api.tuyo.com"
        );
        assert_eq!(
            resolve_api_origin(None, Some("http://localhost:1"))
                .unwrap()
                .0,
            "http://localhost:1"
        );
        assert!(resolve_api_origin(Some("https://api.tuyo.com"), Some("bad")).is_ok());
        assert!(resolve_api_origin(None, Some("http://evil.example")).is_err());
    }

    #[test]
    fn resolves_wait_and_wait_ms() {
        assert_eq!(resolve_wait_ms(None, None).unwrap(), DEFAULT_WAIT_MS);
        assert_eq!(resolve_wait_ms(Some(true), None).unwrap(), DEFAULT_WAIT_MS);
        assert_eq!(resolve_wait_ms(Some(false), None).unwrap(), 0);
        assert_eq!(resolve_wait_ms(Some(false), Some(2500)).unwrap(), 2500);
        assert_eq!(resolve_wait_ms(Some(true), Some(0)).unwrap(), 0);
        assert_eq!(
            resolve_wait_ms(None, Some(MAX_WAIT_MS)).unwrap(),
            MAX_WAIT_MS
        );
        assert_eq!(
            resolve_wait_ms(None, Some(MAX_WAIT_MS + 1))
                .unwrap_err()
                .code,
            "invalid_request"
        );
        assert!(serde_json::from_value::<SignAndSubmitInput>(json!({
            "signer":"agent","signing":{"version":1,"method":"personal_sign","encoding":"hex","data":"0x"},"waitMs":-1,
        }))
        .is_err());
    }

    #[test]
    fn requires_more_than_ten_seconds_before_signing_and_after_approval() {
        // expiresAt is 2000000100.
        let expiring = json!({"signing":{"expiresAt":"2033-05-18T03:35:00Z"}});
        assert!(
            submit_input(expiring.clone())
                .prepare_with_env(2000000089, None)
                .is_ok()
        );
        for now in [2000000090, 2000000100, 2000000200] {
            assert_eq!(
                submit_input(expiring.clone())
                    .prepare_with_env(now, None)
                    .err()
                    .unwrap()
                    .code,
                "execution_expired"
            );
        }
        let prepared = submit_input(expiring)
            .prepare_with_env(2000000000, None)
            .unwrap();
        assert!(prepared.check_expiry_after_approval(2000000089).is_ok());
        assert_eq!(
            prepared
                .check_expiry_after_approval(2000000090)
                .unwrap_err()
                .code,
            "execution_expired"
        );
    }
}
