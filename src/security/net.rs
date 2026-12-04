use super::dlp::scrub_secrets;
use reqwest::{
    Method, Url,
    header::{AUTHORIZATION, ETAG, HeaderMap, HeaderValue, IF_NONE_MATCH, USER_AGENT},
};
use serde::Serialize;
use serde::de::DeserializeOwned;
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

async fn capped_body(response: reqwest::Response) -> Result<Vec<u8>, NetError> {
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES)
    {
        return Err(NetError::Decode("response body exceeds 4 MiB limit".into()));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|e| NetError::Request(scrub_secrets(&e.to_string())))?;
    if bytes.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(NetError::Decode("response body exceeds 4 MiB limit".into()));
    }
    Ok(bytes.to_vec())
}

#[derive(Clone)]
pub struct SafeHttpClient {
    client: reqwest::Client,
    extra_origin: Option<(String, Option<u16>, String)>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionalText {
    Modified { body: String, etag: Option<String> },
    NotModified,
}
impl SafeHttpClient {
    pub fn new(search_url: Option<&str>) -> Result<Self, NetError> {
        let extra_origin = search_url
            .map(|s| {
                let u = Url::parse(s).map_err(|e| NetError::Url(e.to_string()))?;
                validate_url_parts(&u, true)?;
                Ok::<_, NetError>((
                    u.host_str().unwrap().to_ascii_lowercase(),
                    u.port_or_known_default(),
                    u.scheme().to_ascii_lowercase(),
                ))
            })
            .transpose()?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("mekiki/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| NetError::Request(e.to_string()))?;
        Ok(Self {
            client,
            extra_origin,
        })
    }
    pub fn check(&self, url: &str) -> Result<Url, NetError> {
        let u = Url::parse(url).map_err(|e| NetError::Url(e.to_string()))?;
        let host = u
            .host_str()
            .ok_or_else(|| NetError::Url("missing host".into()))?
            .to_ascii_lowercase();
        let explicit = self.extra_origin.as_ref().is_some_and(|(h, p, s)| {
            h == &host && p == &u.port_or_known_default() && s == u.scheme()
        });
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
fn validate_url_parts(u: &Url, explicit: bool) -> Result<(), NetError> {
    if !matches!(u.scheme(), "http" | "https") {
        return Err(NetError::Url("scheme must be http or https".into()));
    }
    let h = u
        .host_str()
        .ok_or_else(|| NetError::Url("missing host".into()))?
        .to_ascii_lowercase();
    let blocked_always = h == "169.254.169.254" || h == "0.0.0.0" || h == "::" || h == "[::]";
    let private = h.starts_with("10.")
        || h.starts_with("192.168.")
        || h.strip_prefix("172.")
            .and_then(|x| x.split('.').next())
            .and_then(|x| x.parse::<u8>().ok())
            .is_some_and(|n| (16..=31).contains(&n));
    if blocked_always
        || (private && !explicit)
        || ((h == "127.0.0.1" || h == "localhost" || h == "::1") && !explicit)
    {
        return Err(NetError::Disallowed(h));
    }
    if u.scheme() == "http" && !explicit {
        return Err(NetError::Disallowed(
            "http requires explicit extra host".into(),
        ));
    }
    Ok(())
}
