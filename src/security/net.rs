use super::dlp::scrub_secrets;
use reqwest::{
    Method, Url,
    header::{AUTHORIZATION, ETAG, HeaderMap, HeaderValue, IF_NONE_MATCH, USER_AGENT},
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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

// The status stays inside `Request` because callers match on that variant.
impl NetError {
    fn status(status: reqwest::StatusCode) -> Self {
        Self::Request(format!("HTTP {status}"))
    }

    /// Returns the upstream HTTP status code, when the server sent one.
    pub fn http_status(&self) -> Option<u16> {
        let Self::Request(message) = self else {
            return None;
        };
        let code = message.strip_prefix("HTTP ")?.split_whitespace().next()?;
        code.parse().ok().filter(|c| (100..1000).contains(c))
    }

    /// Returns true only for a confirmed HTTP 404 response.
    pub fn is_not_found(&self) -> bool {
        self.http_status() == Some(404)
    }
}
const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_CA_BUNDLE_BYTES: usize = 2 * 1024 * 1024;

/// Read a PEM CA bundle from `path` (capped at 2 MiB) and parse it into
/// root certificates. Shared by `SafeHttpClient::new_with_ca` and the
/// `mekiki update` download client so the trust logic is not duplicated.
pub fn load_ca_bundle(path: &std::path::Path) -> Result<Vec<reqwest::Certificate>, NetError> {
    let read_error = |e: std::io::Error| {
        NetError::Request(scrub_secrets(&format!("failed to read CA bundle: {e}")))
    };
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK keeps a FIFO from hanging the open before its type is checked.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(read_error)?;
    if !file.metadata().map_err(read_error)?.is_file() {
        return Err(NetError::Request("CA bundle is not a regular file".into()));
    }
    let mut bytes = Vec::new();
    file.take((MAX_CA_BUNDLE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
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
    companion: Option<reqwest::Client>,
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
    /// Builds a client that also reaches the given loopback companion origins.
    pub fn new_with_origins(
        extra_urls: &[&str],
        ca_bundle: Option<&std::path::Path>,
    ) -> Result<Self, NetError> {
        let extra_origins = extra_urls
            .iter()
            .map(|s| companion_origin(s))
            .collect::<Result<Vec<_>, _>>()?;
        let certs = match ca_bundle {
            Some(path) => load_ca_bundle(path)?,
            None => Vec::new(),
        };
        let client = build_client(client_builder(), &certs)?;
        // A proxy from the environment must never see loopback companion traffic.
        let companion = if extra_origins.is_empty() {
            None
        } else {
            let loopback = [
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
            ];
            Some(build_client(
                client_builder()
                    .no_proxy()
                    .resolve_to_addrs("localhost", &loopback),
                &certs,
            )?)
        };
        Ok(Self {
            client,
            companion,
            extra_origins,
        })
    }
    fn is_companion(&self, u: &Url) -> bool {
        self.extra_origins.iter().any(|(h, p, s)| {
            u.host_str()
                .is_some_and(|host| h.eq_ignore_ascii_case(host))
                && *p == u.port_or_known_default()
                && s == u.scheme()
        })
    }
    fn client_for(&self, u: &Url) -> &reqwest::Client {
        match &self.companion {
            Some(companion) if self.is_companion(u) => companion,
            _ => &self.client,
        }
    }
    pub fn check(&self, url: &str) -> Result<Url, NetError> {
        let u = Url::parse(url).map_err(|e| NetError::Url(e.to_string()))?;
        validate_url_parts(&u)?;
        if self.is_companion(&u) {
            return Ok(u);
        }
        let host = u
            .host_str()
            .ok_or_else(|| NetError::Url("missing host".into()))?
            .to_ascii_lowercase();
        if !HOSTS.contains(&host.as_str()) {
            return Err(NetError::Disallowed(host));
        }
        if u.scheme() != "https" {
            return Err(NetError::Disallowed(
                "http requires explicit extra host".into(),
            ));
        }
        if u.port_or_known_default() != Some(443) {
            return Err(NetError::Disallowed(format!("{host}: port must be 443")));
        }
        Ok(u)
    }
    fn request(
        &self,
        method: Method,
        u: &Url,
        authorization: Option<&str>,
    ) -> Result<reqwest::RequestBuilder, NetError> {
        let mut req = self.client_for(u).request(method, u.clone());
        if u.host_str() == Some("api.github.com")
            && let Some(a) = authorization
        {
            let value = sensitive_header(a)
                .ok_or_else(|| NetError::Request("invalid authorization header".into()))?;
            req = req.header(AUTHORIZATION, value);
        }
        Ok(req)
    }
    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        body: Option<impl Serialize>,
        authorization: Option<&str>,
    ) -> Result<T, NetError> {
        let u = self.check(url)?;
        let mut req = self.request(method, &u, authorization)?;
        if let Some(b) = body {
            req = req.json(&b);
        }
        let response = req
            .send()
            .await
            .map_err(|e| NetError::Request(scrub_secrets(&e.to_string())))?;
        if !response.status().is_success() {
            return Err(NetError::status(response.status()));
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
        let r = self
            .request(Method::GET, &u, authorization)?
            .send()
            .await
            .map_err(|e| NetError::Request(scrub_secrets(&e.to_string())))?;
        if !r.status().is_success() {
            return Err(NetError::status(r.status()));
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
        let mut req = self.request(Method::GET, &u, authorization)?;
        if let Some(tag) = etag.and_then(|v| HeaderValue::from_str(v).ok()) {
            req = req.header(IF_NONE_MATCH, tag);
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
            return Err(NetError::status(response.status()));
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
            && let Some(a) = authorization.and_then(sensitive_header)
        {
            h.insert(AUTHORIZATION, a);
        }
        h
    }
}
fn sensitive_header(value: &str) -> Option<HeaderValue> {
    let mut header = HeaderValue::from_str(value).ok()?;
    header.set_sensitive(true);
    Some(header)
}

fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .user_agent(concat!("mekiki/", env!("CARGO_PKG_VERSION")))
}

fn build_client(
    mut builder: reqwest::ClientBuilder,
    certs: &[reqwest::Certificate],
) -> Result<reqwest::Client, NetError> {
    for cert in certs {
        builder = builder.add_root_certificate(cert.clone());
    }
    builder
        .build()
        .map_err(|e| NetError::Request(e.to_string()))
}

// IPv4-mapped and NAT64 forms of 127.0.0.1 are deliberately not loopback here.
fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn companion_origin(raw: &str) -> Result<(String, Option<u16>, String), NetError> {
    let u = Url::parse(raw).map_err(|e| NetError::Url(e.to_string()))?;
    validate_url_parts(&u)?;
    let host = u
        .host_str()
        .ok_or_else(|| NetError::Url("missing host".into()))?
        .to_ascii_lowercase();
    if !is_loopback_host(&host) {
        return Err(NetError::Disallowed(format!(
            "{host}: companion services must be on loopback"
        )));
    }
    Ok((
        host,
        u.port_or_known_default(),
        u.scheme().to_ascii_lowercase(),
    ))
}

fn validate_url_parts(u: &Url) -> Result<(), NetError> {
    if !matches!(u.scheme(), "http" | "https") {
        return Err(NetError::Url("scheme must be http or https".into()));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(NetError::Disallowed(
            "userinfo in URL is not allowed".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_accessors_read_only_http_status_errors() {
        let missing = NetError::status(reqwest::StatusCode::NOT_FOUND);
        assert_eq!(missing.to_string(), "request failed: HTTP 404 Not Found");
        assert_eq!(missing.http_status(), Some(404));
        assert!(missing.is_not_found());
        let limited = NetError::status(reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.http_status(), Some(429));
        assert!(!limited.is_not_found());
        for other in [
            NetError::Request("error sending request".into()),
            NetError::Decode("HTTP 404".into()),
            NetError::Disallowed("HTTP 404".into()),
        ] {
            assert_eq!(other.http_status(), None, "{other}");
        }
    }

    #[test]
    fn authorization_headers_are_marked_sensitive() {
        let client = SafeHttpClient::new(None).unwrap();
        let headers = client.headers_for("api.github.com", Some("Bearer value"));
        assert!(headers[AUTHORIZATION].is_sensitive());
        let u = Url::parse("https://api.github.com/repos/a/b").unwrap();
        let request = client
            .request(Method::GET, &u, Some("Bearer value"))
            .unwrap()
            .build()
            .unwrap();
        assert!(request.headers()[AUTHORIZATION].is_sensitive());
    }

    #[test]
    fn only_companion_origins_use_the_proxyless_client() {
        let client = SafeHttpClient::new(Some("http://127.0.0.1:9000")).unwrap();
        let local = Url::parse("http://127.0.0.1:9000/search").unwrap();
        let remote = Url::parse("https://api.github.com/").unwrap();
        assert!(std::ptr::eq(
            client.client_for(&local),
            client.companion.as_ref().unwrap()
        ));
        assert!(std::ptr::eq(client.client_for(&remote), &client.client));
        assert!(SafeHttpClient::new(None).unwrap().companion.is_none());
    }
}
