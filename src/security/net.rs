use super::dlp::scrub_secrets;
use reqwest::{
    Method, Url,
    header::{AUTHORIZATION, ETAG, HeaderMap, HeaderValue, IF_NONE_MATCH, USER_AGENT},
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::Read as _;
use std::time::Duration;
use thiserror::Error;

const HOSTS: &[&str] = &[
    "api.github.com",
    "raw.githubusercontent.com",
    "api.deps.dev",
    "hn.algolia.com",
    "crates.io",
    "registry.npmjs.org",
    "api.npmjs.org",
    "pypi.org",
    "rubygems.org",
    "proxy.golang.org",
    "repo.packagist.org",
    "api.nuget.org",
    "hackage.haskell.org",
    "search.maven.org",
    "hex.pm",
    "pub.dev",
    "api.crossref.org",
    "api.openalex.org",
    "export.arxiv.org",
    "www.ebi.ac.uk",
    "clinicaltrials.gov",
    "huggingface.co",
    "api.osv.dev",
];
#[derive(Debug, Error)]
pub enum NetError {
    #[error("URL is not allowed: {0}")]
    Disallowed(String),
    #[error("invalid URL: {0}")]
    Url(String),
    #[error("request failed: {0}")]
    Request(String),
    #[error("response decode failed: {0}")]
    Decode(String),
}
const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_CA_BUNDLE_BYTES: usize = 2 * 1024 * 1024;

/// Read a PEM CA bundle from `path` (capped at 2 MiB) and parse it into
/// root certificates. Shared by `SafeHttpClient::new_with_ca` and the
/// `mekiki update` download client so the trust logic is not duplicated.
pub fn load_ca_bundle(path: &std::path::Path) -> Result<Vec<reqwest::Certificate>, NetError> {
    let file = std::fs::File::open(path)
        .map_err(|e| NetError::Request(scrub_secrets(&format!("failed to read CA bundle: {e}"))))?;
    let mut bytes = Vec::new();
    let mut limited = file.take((MAX_CA_BUNDLE_BYTES + 1) as u64);
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| NetError::Request(scrub_secrets(&format!("failed to read CA bundle: {e}"))))?;
    if bytes.is_empty() {
        return Err(NetError::Request("CA bundle file is empty".into()));
    }
    if bytes.len() > MAX_CA_BUNDLE_BYTES {
        return Err(NetError::Request("CA bundle exceeds 2 MiB limit".into()));
    }
    let certs = reqwest::Certificate::from_pem_bundle(&bytes)
        .map_err(|e| NetError::Request(scrub_secrets(&format!("invalid CA bundle: {e}"))))?;
    if certs.is_empty() {
        return Err(NetError::Request(
            "CA bundle contains no certificates".into(),
        ));
    }
    Ok(certs)
}

async fn capped_body(mut response: reqwest::Response) -> Result<Vec<u8>, NetError> {
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES)
    {
        return Err(NetError::Decode("response body exceeds 4 MiB limit".into()));
    }
    let capacity = response
        .content_length()
        .map(|n| n.min(MAX_RESPONSE_BYTES) as usize)
        .unwrap_or(0);
    let mut out = Vec::with_capacity(capacity);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| NetError::Request(scrub_secrets(&e.to_string())))?
    {
        if out.len().saturating_add(chunk.len()) as u64 > MAX_RESPONSE_BYTES {
            return Err(NetError::Decode("response body exceeds 4 MiB limit".into()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[derive(Clone)]
pub struct SafeHttpClient {
    client: reqwest::Client,
    extra_origins: Vec<(String, Option<u16>, String)>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionalText {
    Modified { body: String, etag: Option<String> },
    NotModified,
}
impl SafeHttpClient {
    pub fn new(search_url: Option<&str>) -> Result<Self, NetError> {
        Self::new_with_ca(search_url, None)
    }
    pub fn new_with_ca(
        search_url: Option<&str>,
        ca_bundle: Option<&std::path::Path>,
    ) -> Result<Self, NetError> {
        Self::new_with_origins(search_url.as_slice(), ca_bundle)
    }
    pub fn new_with_origins(
        extra_urls: &[&str],
        ca_bundle: Option<&std::path::Path>,
    ) -> Result<Self, NetError> {
        let extra_origins = extra_urls
            .iter()
            .map(|s| {
                let u = Url::parse(s).map_err(|e| NetError::Url(e.to_string()))?;
                validate_url_parts(&u, true)?;
                Ok::<_, NetError>((
                    u.host_str().unwrap().to_ascii_lowercase(),
                    u.port_or_known_default(),
                    u.scheme().to_ascii_lowercase(),
                ))
            })
            .collect::<Result<_, _>>()?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("mekiki/", env!("CARGO_PKG_VERSION")));
        if let Some(path) = ca_bundle {
            for cert in load_ca_bundle(path)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder
            .build()
            .map_err(|e| NetError::Request(e.to_string()))?;
        Ok(Self {
            client,
            extra_origins,
        })
    }
    pub fn check(&self, url: &str) -> Result<Url, NetError> {
        let u = Url::parse(url).map_err(|e| NetError::Url(e.to_string()))?;
        let host = u
            .host_str()
            .ok_or_else(|| NetError::Url("missing host".into()))?
            .to_ascii_lowercase();
        let explicit = self
            .extra_origins
            .iter()
            .any(|(h, p, s)| h == &host && p == &u.port_or_known_default() && s == u.scheme());
        validate_url_parts(&u, explicit)?;
        if !HOSTS.contains(&host.as_str()) && !explicit {
            return Err(NetError::Disallowed(host));
        }
        Ok(u)
    }
    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        body: Option<impl Serialize>,
        authorization: Option<&str>,
    ) -> Result<T, NetError> {
        let u = self.check(url)?;
        let mut req = self.client.request(method, u.clone());
        if let Some(b) = body {
            req = req.json(&b);
        }
        if u.host_str() == Some("api.github.com")
            && let Some(a) = authorization
        {
            req = req.header(AUTHORIZATION, a);
        }
        let response = req
            .send()
            .await
            .map_err(|e| NetError::Request(scrub_secrets(&e.to_string())))?;
        if !response.status().is_success() {
            return Err(NetError::Request(scrub_secrets(&format!(
                "HTTP {}",
                response.status()
            ))));
        }
        let body = capped_body(response).await?;
        serde_json::from_slice(&body).map_err(|e| NetError::Decode(scrub_secrets(&e.to_string())))
    }
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        url: &str,
        authorization: Option<&str>,
    ) -> Result<T, NetError> {
        self.send(
            Method::GET,
            url,
            Option::<serde_json::Value>::None,
            authorization,
        )
        .await
    }
    pub async fn post_json<T: DeserializeOwned, B: Serialize>(
        &self,
        url: &str,
        body: &B,
        authorization: Option<&str>,
    ) -> Result<T, NetError> {
        self.send(Method::POST, url, Some(body), authorization)
            .await
    }
    pub async fn get_text(
        &self,
        url: &str,
        authorization: Option<&str>,
    ) -> Result<String, NetError> {
        let u = self.check(url)?;
        let mut req = self.client.get(u.clone());
        if u.host_str() == Some("api.github.com")
            && let Some(a) = authorization
        {
            req = req.header(AUTHORIZATION, a);
        }
        let r = req
            .send()
            .await
            .map_err(|e| NetError::Request(scrub_secrets(&e.to_string())))?;
        if !r.status().is_success() {
            return Err(NetError::Request(format!("HTTP {}", r.status())));
        }
        let body = capped_body(r).await?;
        String::from_utf8(body).map_err(|e| NetError::Decode(scrub_secrets(&e.to_string())))
    }

    pub async fn get_text_conditional(
        &self,
        url: &str,
        authorization: Option<&str>,
        if_none_match: Option<&str>,
    ) -> Result<ConditionalText, NetError> {
        let (body, etag, unchanged) = self
            .get_text_with_etag(url, authorization, if_none_match)
            .await?;
        if unchanged {
            Ok(ConditionalText::NotModified)
        } else {
            Ok(ConditionalText::Modified {
                body: body.unwrap_or_default(),
                etag,
            })
        }
    }

    /// Fetch text with an optional conditional ETag. The boolean is true when
    /// the server returned 304 and callers should reuse their cached payload.
    pub async fn get_text_with_etag(
        &self,
        url: &str,
        authorization: Option<&str>,
        etag: Option<&str>,
    ) -> Result<(Option<String>, Option<String>, bool), NetError> {
        let u = self.check(url)?;
        let mut req = self.client.get(u.clone());
        if let Some(tag) = etag.and_then(|v| HeaderValue::from_str(v).ok()) {
            req = req.header(IF_NONE_MATCH, tag);
        }
        if u.host_str() == Some("api.github.com")
            && let Some(a) = authorization
        {
            req = req.header(AUTHORIZATION, a);
        }
        let response = req
            .send()
            .await
            .map_err(|e| NetError::Request(scrub_secrets(&e.to_string())))?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok((
                None,
                response
                    .headers()
                    .get(ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
                    .or_else(|| etag.map(str::to_owned)),
                true,
            ));
        }
        if !response.status().is_success() {
            return Err(NetError::Request(format!("HTTP {}", response.status())));
        }
        let new_etag = response
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = capped_body(response).await?;
        let text =
            String::from_utf8(body).map_err(|e| NetError::Decode(scrub_secrets(&e.to_string())))?;
        Ok((Some(text), new_etag, false))
    }

    /// Fetch JSON with an optional conditional ETag. The boolean is true for 304.
    pub async fn get_json_with_etag<T: DeserializeOwned>(
        &self,
        url: &str,
        authorization: Option<&str>,
        etag: Option<&str>,
    ) -> Result<(Option<T>, Option<String>, bool), NetError> {
        let (body, new_etag, unchanged) = self.get_text_with_etag(url, authorization, etag).await?;
        if unchanged {
            return Ok((None, new_etag, true));
        }
        let value = body.ok_or_else(|| NetError::Decode("empty response".into()))?;
        let parsed = serde_json::from_str(&value)
            .map_err(|e| NetError::Decode(scrub_secrets(&e.to_string())))?;
        Ok((Some(parsed), new_etag, false))
    }
    pub fn headers_for(&self, host: &str, authorization: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            USER_AGENT,
            HeaderValue::from_static(concat!("mekiki/", env!("CARGO_PKG_VERSION"))),
        );
        if host == "api.github.com"
            && let Some(a) = authorization.and_then(|x| HeaderValue::from_str(x).ok())
        {
            h.insert(AUTHORIZATION, a);
        }
        h
    }
}
fn parse_host_ip(host: &str) -> Option<std::net::IpAddr> {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    trimmed.parse().ok()
}

fn is_always_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_unspecified() || v4.is_link_local() || v4.is_broadcast() || v4.is_multicast()
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_always_blocked_ip(std::net::IpAddr::V4(mapped));
            }
            v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_private_or_loopback_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_loopback_ip(std::net::IpAddr::V4(mapped));
            }
            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn validate_url_parts(u: &Url, explicit: bool) -> Result<(), NetError> {
    if !matches!(u.scheme(), "http" | "https") {
        return Err(NetError::Url("scheme must be http or https".into()));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(NetError::Disallowed(
            "userinfo in URL is not allowed".into(),
        ));
    }
    let h = u
        .host_str()
        .ok_or_else(|| NetError::Url("missing host".into()))?
        .to_ascii_lowercase();
    if let Some(ip) = parse_host_ip(&h) {
        if is_always_blocked_ip(ip) || (is_private_or_loopback_ip(ip) && !explicit) {
            return Err(NetError::Disallowed(h));
        }
    } else if h == "localhost" && !explicit {
        return Err(NetError::Disallowed(h));
    }
    if u.scheme() == "http" && !explicit {
        return Err(NetError::Disallowed(
            "http requires explicit extra host".into(),
        ));
    }
    Ok(())
}
