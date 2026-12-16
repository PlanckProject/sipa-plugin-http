use std::str::FromStr;
use std::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue, Method, Version};

use super::error::HttpClientError;
use super::types::{
    Auth, Compression, ContentType, MultipartField, ProxyConfig, RedirectPolicy, RequestBody,
    TlsConfig,
};

/// Full specification of an outgoing HTTP request using standard [`http`] types.
#[derive(Debug, Clone, PartialEq)]
pub struct HttpRequest {
    pub url: String,
    pub method: Method,
    /// Explicit HTTP protocol version (`HTTP_10`, `HTTP_11`, `HTTP_2`, `HTTP_3`),
    /// or `None` to let the client negotiate automatically.
    pub version: Option<Version>,
    pub auth: Auth,
    pub headers: HeaderMap,
    pub query_params: Vec<(String, String)>,
    pub content_type: Option<ContentType>,
    pub body: RequestBody,
    pub timeout: Option<Duration>,
    pub connect_timeout: Option<Duration>,
    pub redirect_policy: RedirectPolicy,
    pub proxy: ProxyConfig,
    pub tls: TlsConfig,
    pub compression: Compression,
    pub cookie_store: bool,
    pub user_agent: Option<String>,
}

impl HttpRequest {
    /// Creates a new request with sensible defaults (auto protocol, `Auth::None`, no body).
    pub fn new(method: Method, url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            method,
            version: None,
            auth: Auth::None,
            headers: HeaderMap::new(),
            query_params: Vec::new(),
            content_type: None,
            body: RequestBody::None,
            timeout: Some(Duration::from_secs(30)),
            connect_timeout: Some(Duration::from_secs(10)),
            redirect_policy: RedirectPolicy::default(),
            proxy: ProxyConfig::default(),
            tls: TlsConfig::default(),
            compression: Compression::default(),
            cookie_store: true,
            user_agent: None,
        }
    }

    pub fn get(url: impl Into<String>) -> Self {
        Self::new(Method::GET, url)
    }

    pub fn post(url: impl Into<String>) -> Self {
        Self::new(Method::POST, url)
    }

    pub fn put(url: impl Into<String>) -> Self {
        Self::new(Method::PUT, url)
    }

    pub fn patch(url: impl Into<String>) -> Self {
        Self::new(Method::PATCH, url)
    }

    pub fn delete(url: impl Into<String>) -> Self {
        Self::new(Method::DELETE, url)
    }

    pub fn head(url: impl Into<String>) -> Self {
        Self::new(Method::HEAD, url)
    }

    pub fn options(url: impl Into<String>) -> Self {
        Self::new(Method::OPTIONS, url)
    }

    /// Creates an HTTP `QUERY` request (RFC 10008 — safe, idempotent method with a request body).
    pub fn query(url: impl Into<String>) -> Self {
        Self::new(Method::QUERY, url)
    }

    pub fn with_version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }

    pub fn with_auth(mut self, auth: Auth) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    pub fn try_with_header(mut self, name: &str, value: &str) -> Result<Self, HttpClientError> {
        let header_name = HeaderName::from_str(name).map_err(|err| {
            HttpClientError::InvalidHeaderName {
                name: name.to_string(),
                source: err.to_string(),
            }
        })?;
        let header_value = HeaderValue::from_str(value).map_err(|err| {
            HttpClientError::InvalidHeaderValue {
                name: name.to_string(),
                source: err.to_string(),
            }
        })?;
        self.headers.insert(header_name, header_value);
        Ok(self)
    }

    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.headers.extend(headers);
        self
    }

    pub fn with_query(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.query_params.push((key.into(), value.into()));
        self
    }

    pub fn with_queries<I, K, V>(mut self, params: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.query_params
            .extend(params.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }

    pub fn with_content_type(mut self, content_type: ContentType) -> Self {
        self.content_type = Some(content_type);
        self
    }

    pub fn with_body(mut self, body: RequestBody) -> Self {
        self.body = body;
        self
    }

    pub fn with_json(mut self, value: serde_json::Value) -> Self {
        self.content_type = Some(ContentType::Json);
        self.body = RequestBody::Json(value);
        self
    }

    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.content_type = Some(ContentType::TextPlain);
        self.body = RequestBody::Text(text.into());
        self
    }

    pub fn with_xml(mut self, xml: impl Into<String>) -> Self {
        self.content_type = Some(ContentType::Xml);
        self.body = RequestBody::Xml(xml.into());
        self
    }

    pub fn with_form(mut self, fields: Vec<(String, String)>) -> Self {
        self.content_type = Some(ContentType::FormUrlEncoded);
        self.body = RequestBody::FormUrlEncoded(fields);
        self
    }

    pub fn with_multipart(mut self, fields: Vec<MultipartField>) -> Self {
        self.content_type = None;
        self.body = RequestBody::Multipart(fields);
        self
    }

    pub fn with_binary(mut self, bytes: Vec<u8>) -> Self {
        self.content_type = Some(ContentType::OctetStream);
        self.body = RequestBody::Binary(bytes);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    pub fn with_redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.redirect_policy = policy;
        self
    }

    pub fn with_proxy(mut self, proxy: ProxyConfig) -> Self {
        self.proxy = proxy;
        self
    }

    pub fn with_tls(mut self, tls: TlsConfig) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_compression(mut self, compression: Compression) -> Self {
        self.compression = compression;
        self
    }

    pub fn with_cookie_store(mut self, enabled: bool) -> Self {
        self.cookie_store = enabled;
        self
    }

    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }
}
