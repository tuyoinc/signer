//! Proxy selection for HTTPS requests.

use ureq::{Proxy, ProxyProtocol};

// Scheme-specific first, as curl does. ureq's own lookup tries ALL_PROXY first.
const HTTPS_PROXY_VARS: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "HTTP_PROXY",
    "http_proxy",
];

/// The proxy for an HTTPS request, from the environment, honoring NO_PROXY.
pub fn https_proxy_from_env() -> Option<Proxy> {
    https_proxy_from(|name| std::env::var(name).ok())
}

fn https_proxy_from(var: impl Fn(&str) -> Option<String>) -> Option<Proxy> {
    // This build has no SOCKS support: skip such a proxy rather than connect directly.
    let proxy = HTTPS_PROXY_VARS
        .iter()
        .filter_map(|name| var(name).filter(|value| !value.is_empty()))
        .filter_map(|value| Proxy::new(&value).ok())
        .find(|proxy| matches!(proxy.protocol(), ProxyProtocol::Http | ProxyProtocol::Https))?;
    let mut builder = Proxy::builder(proxy.protocol())
        .host(proxy.host())
        .port(proxy.port());
    if let Some(username) = proxy.username() {
        builder = builder.username(username);
    }
    if let Some(password) = proxy.password() {
        builder = builder.password(password);
    }
    for entry in var("NO_PROXY")
        .or_else(|| var("no_proxy"))
        .unwrap_or_default()
        .split(',')
    {
        builder = builder.no_proxy(entry.trim());
    }
    builder.build().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn select(vars: &[(&str, &str)]) -> Option<Proxy> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        https_proxy_from(|name| vars.get(name).cloned())
    }

    #[test]
    fn prefers_https_proxy_over_all_proxy() {
        let proxy = select(&[
            ("ALL_PROXY", "socks5://fallback.example:1080"),
            ("HTTPS_PROXY", "http://egress.example:8080"),
        ])
        .unwrap();
        assert_eq!(proxy.host(), "egress.example");
        assert_eq!(proxy.port(), 8080);
    }

    #[test]
    fn skips_socks_and_falls_back_to_the_next_proxy() {
        let proxy = select(&[
            ("ALL_PROXY", "socks5://fallback.example:1080"),
            ("HTTP_PROXY", "http://plain.example:3128"),
        ])
        .unwrap();
        assert_eq!(proxy.host(), "plain.example");
        assert!(select(&[("ALL_PROXY", "socks5://fallback.example:1080")]).is_none());
    }

    #[test]
    fn keeps_credentials_and_no_proxy() {
        let proxy = select(&[
            ("https_proxy", "http://user:p%40ss@egress.example:8080"),
            ("NO_PROXY", "localhost, .internal.example"),
        ])
        .unwrap();
        assert_eq!(proxy.username(), Some("user"));
        assert_eq!(proxy.password(), Some("p@ss"));
        assert!(proxy.is_no_proxy(&"https://api.internal.example/".parse().unwrap()));
        assert!(proxy.is_no_proxy(&"http://localhost:3000/".parse().unwrap()));
        assert!(!proxy.is_no_proxy(&"https://api.tuyo.com/".parse().unwrap()));
    }

    #[test]
    fn returns_none_when_unset_or_empty() {
        assert!(select(&[]).is_none());
        assert!(select(&[("HTTPS_PROXY", "")]).is_none());
    }
}
