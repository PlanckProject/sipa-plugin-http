use std::str::FromStr;
use std::time::{Duration, Instant};

use http::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use http::{HeaderMap, HeaderName, HeaderValue, Version};
use reqwest::multipart::{Form, Part};

use super::error::HttpClientError;
use super::request::HttpRequest;
use super::response::{HttpResponse, ResponseCookie};
use super::types::{
    ApiKeyLocation, Auth, Compression, ContentType, MultipartValue, ProxyConfig, RedirectPolicy,
    RequestBody, ResponseBody, TlsConfig,
};

/// Default client-wide configuration for [`HttpClient`].
#[derive(Debug, Clone)]
pub struct HttpClientConfig {
    pub default_user_agent: String,
    pub default_timeout: Duration,
    pub default_connect_timeout: Duration,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            default_user_agent: format!("sipa/{}", env!("CARGO_PKG_VERSION")),
            default_timeout: Duration::from_secs(30),
            default_connect_timeout: Duration::from_secs(10),
        }
    }
}

/// Full-fledged asynchronous HTTP client built on [`reqwest`] and [`http`], supporting
/// HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3, multiple authentication schemes, body formats,
/// proxies, redirects, TLS, and compression.
#[derive(Debug, Clone, Default)]
pub struct HttpClient {
    config: HttpClientConfig,
}

impl HttpClient {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(config: HttpClientConfig) -> Self {
        Self { config }
    }

    /// Executes an [`HttpRequest`] and returns a structured [`HttpResponse`].
    pub async fn send(&self, request: &HttpRequest) -> Result<HttpResponse, HttpClientError> {
        let parsed_url = reqwest::Url::parse(&request.url)
            .map_err(|err| HttpClientError::InvalidUrl(format!("{}: {err}", request.url)))?;

        let client = self.build_reqwest_client(request, &parsed_url)?;
        let mut builder = client.request(request.method.clone(), parsed_url);

        if let Some(version) = request.version {
            builder = builder.version(version);
        }

        if let Some(timeout) = request.timeout {
            builder = builder.timeout(timeout);
        }

        // Query parameters
        let mut query_params = request.query_params.clone();
        if let Auth::ApiKey {
            key,
            value,
            location: ApiKeyLocation::Query,
        } = &request.auth
        {
            query_params.push((key.clone(), value.clone()));
        }
        if !query_params.is_empty() {
            builder = builder.query(&query_params);
        }

        // Headers
        let headers = self.build_headers(request)?;
        if !headers.is_empty() {
            builder = builder.headers(headers);
        }

        // Authentication
        builder = self.apply_auth(builder, &request.auth)?;

        // Body
        builder = self.apply_body(builder, &request.body).await?;

        // Execute and time the request
        let started = Instant::now();
        let response = builder.send().await?;
        let status = response.status();
        let version = response.version();
        let final_url = response.url().to_string();
        let resp_headers = response.headers().clone();

        let cookies: Vec<ResponseCookie> = response
            .cookies()
            .map(|c| ResponseCookie {
                name: c.name().to_string(),
                value: c.value().to_string(),
                domain: c.domain().map(str::to_string),
                path: c.path().map(str::to_string),
                http_only: c.http_only(),
                secure: c.secure(),
            })
            .collect();

        let content_type = resp_headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ContentType::from_mime);

        let raw_bytes = response.bytes().await?.to_vec();
        let elapsed = started.elapsed();
        let size_bytes = raw_bytes.len();
        let body = decode_response_body(&raw_bytes, content_type.as_ref());

        Ok(HttpResponse {
            status,
            version,
            final_url,
            headers: resp_headers,
            cookies,
            content_type,
            body,
            raw_bytes,
            size_bytes,
            elapsed,
        })
    }

    fn build_reqwest_client(
        &self,
        request: &HttpRequest,
        url: &reqwest::Url,
    ) -> Result<reqwest::Client, HttpClientError> {
        let mut builder = reqwest::Client::builder()
            .timeout(request.timeout.unwrap_or(self.config.default_timeout))
            .connect_timeout(
                request
                    .connect_timeout
                    .unwrap_or(self.config.default_connect_timeout),
            )
            .cookie_store(request.cookie_store);

        // Protocol selection
        builder = match request.version {
            None => builder,
            Some(Version::HTTP_10 | Version::HTTP_11) => builder.http1_only(),
            Some(Version::HTTP_2) => {
                if url.scheme() == "http" {
                    builder.http2_prior_knowledge()
                } else {
                    builder
                }
            }
            Some(Version::HTTP_3) => {
                if url.scheme() != "https" {
                    return Err(HttpClientError::UnsupportedProtocol(
                        "HTTP/3 requires an https:// URL".to_string(),
                    ));
                }
                builder.http3_prior_knowledge()
            }
            Some(other) => {
                return Err(HttpClientError::UnsupportedProtocol(format!(
                    "{other:?} is not supported"
                )));
            }
        };

        // Redirects
        builder = match request.redirect_policy {
            RedirectPolicy::Follow { max_redirects } => {
                builder.redirect(reqwest::redirect::Policy::limited(max_redirects))
            }
            RedirectPolicy::None => builder.redirect(reqwest::redirect::Policy::none()),
        };

        // Proxy
        builder = match &request.proxy {
            ProxyConfig::System => builder,
            ProxyConfig::None => builder.no_proxy(),
            ProxyConfig::Http { url, auth } => {
                let mut proxy = reqwest::Proxy::http(url)
                    .map_err(|err| HttpClientError::InvalidProxy(err.to_string()))?;
                if let Some((user, pass)) = auth {
                    proxy = proxy.basic_auth(user, pass);
                }
                builder.proxy(proxy)
            }
            ProxyConfig::Https { url, auth } => {
                let mut proxy = reqwest::Proxy::https(url)
                    .map_err(|err| HttpClientError::InvalidProxy(err.to_string()))?;
                if let Some((user, pass)) = auth {
                    proxy = proxy.basic_auth(user, pass);
                }
                builder.proxy(proxy)
            }
            ProxyConfig::All { url, auth } => {
                let mut proxy = reqwest::Proxy::all(url)
                    .map_err(|err| HttpClientError::InvalidProxy(err.to_string()))?;
                if let Some((user, pass)) = auth {
                    proxy = proxy.basic_auth(user, pass);
                }
                builder.proxy(proxy)
            }
        };

        // TLS
        builder = match &request.tls {
            TlsConfig::Default => builder,
            TlsConfig::InsecureSkipVerify => builder.danger_accept_invalid_certs(true),
            TlsConfig::CustomCaCert { pem_bytes } => {
                let cert = reqwest::Certificate::from_pem(pem_bytes)
                    .map_err(|err| HttpClientError::InvalidCertificate(err.to_string()))?;
                builder.add_root_certificate(cert)
            }
        };

        // Compression
        builder = match request.compression {
            Compression::All => builder.gzip(true).brotli(true).deflate(true).zstd(true),
            Compression::None => builder.gzip(false).brotli(false).deflate(false).zstd(false),
            Compression::Gzip => builder.gzip(true).brotli(false).deflate(false).zstd(false),
            Compression::Brotli => builder.gzip(false).brotli(true).deflate(false).zstd(false),
            Compression::Deflate => builder.gzip(false).brotli(false).deflate(true).zstd(false),
            Compression::Zstd => builder.gzip(false).brotli(false).deflate(false).zstd(true),
        };

        builder.build().map_err(HttpClientError::ClientBuild)
    }

    fn build_headers(&self, request: &HttpRequest) -> Result<HeaderMap, HttpClientError> {
        let mut map = HeaderMap::new();

        // Default User-Agent unless overridden by caller
        let ua = request
            .user_agent
            .as_deref()
            .unwrap_or(&self.config.default_user_agent);
        let ua_val = HeaderValue::from_str(ua).map_err(|err| {
            HttpClientError::InvalidHeaderValue {
                name: USER_AGENT.to_string(),
                source: err.to_string(),
            }
        })?;
        map.insert(USER_AGENT, ua_val);

        // Content-Type (explicit or inferred from body, except multipart which needs auto-boundary)
        let multipart = matches!(request.body, RequestBody::Multipart(_));
        let effective_ct = if multipart {
            None
        } else {
            request
                .content_type
                .clone()
                .or_else(|| request.body.default_content_type())
        };

        if let Some(ct) = effective_ct {
            let val = HeaderValue::from_str(ct.as_mime()).map_err(|err| {
                HttpClientError::InvalidHeaderValue {
                    name: CONTENT_TYPE.to_string(),
                    source: err.to_string(),
                }
            })?;
            map.insert(CONTENT_TYPE, val);
        }

        // Caller-provided headers (overwrite defaults if duplicate key)
        for (name, value) in &request.headers {
            if multipart && name == CONTENT_TYPE {
                continue;
            }
            map.insert(name.clone(), value.clone());
        }

        Ok(map)
    }

    fn apply_auth(
        &self,
        builder: reqwest::RequestBuilder,
        auth: &Auth,
    ) -> Result<reqwest::RequestBuilder, HttpClientError> {
        match auth {
            Auth::None => Ok(builder),
            Auth::Basic { username, password } => {
                Ok(builder.basic_auth(username, password.as_deref()))
            }
            Auth::UserPassword { username, password } => {
                Ok(builder.basic_auth(username, Some(password)))
            }
            Auth::Bearer { token } => Ok(builder.bearer_auth(token)),
            Auth::ApiKey {
                key,
                value,
                location: ApiKeyLocation::Header,
            } => {
                let name = HeaderName::from_str(key).map_err(|err| {
                    HttpClientError::InvalidHeaderName {
                        name: key.clone(),
                        source: err.to_string(),
                    }
                })?;
                let val = HeaderValue::from_str(value).map_err(|err| {
                    HttpClientError::InvalidHeaderValue {
                        name: key.clone(),
                        source: err.to_string(),
                    }
                })?;
                Ok(builder.header(name, val))
            }
            Auth::ApiKey {
                location: ApiKeyLocation::Query,
                ..
            } => Ok(builder),
            Auth::OAuth2 {
                access_token,
                header_prefix,
            } => {
                let prefix = header_prefix.as_deref().unwrap_or("Bearer");
                let val = format!("{prefix} {access_token}");
                Ok(builder.header(AUTHORIZATION, val))
            }
            Auth::CustomHeader { name, value } => {
                let header_name = HeaderName::from_str(name).map_err(|err| {
                    HttpClientError::InvalidHeaderName {
                        name: name.clone(),
                        source: err.to_string(),
                    }
                })?;
                let header_value = HeaderValue::from_str(value).map_err(|err| {
                    HttpClientError::InvalidHeaderValue {
                        name: name.clone(),
                        source: err.to_string(),
                    }
                })?;
                Ok(builder.header(header_name, header_value))
            }
        }
    }

    async fn apply_body(
        &self,
        builder: reqwest::RequestBuilder,
        body: &RequestBody,
    ) -> Result<reqwest::RequestBuilder, HttpClientError> {
        match body {
            RequestBody::None => Ok(builder),
            RequestBody::Text(text) | RequestBody::Xml(text) | RequestBody::Yaml(text) => {
                Ok(builder.body(text.clone()))
            }
            RequestBody::Json(value) => Ok(builder.json(value)),
            RequestBody::FormUrlEncoded(fields) => Ok(builder.form(fields)),
            RequestBody::Binary(bytes) => Ok(builder.body(bytes.clone())),
            RequestBody::Multipart(fields) => {
                let mut form = Form::new();
                for field in fields {
                    match &field.value {
                        MultipartValue::Text(text) => {
                            form = form.text(field.name.clone(), text.clone());
                        }
                        MultipartValue::Bytes {
                            data,
                            file_name,
                            mime_type,
                        } => {
                            let mut part = Part::bytes(data.clone());
                            if let Some(name) = file_name {
                                part = part.file_name(name.clone());
                            }
                            if let Some(mime) = mime_type {
                                part = part.mime_str(mime).map_err(|err| {
                                    HttpClientError::InvalidMimeType {
                                        mime: mime.clone(),
                                        source: err.to_string(),
                                    }
                                })?;
                            }
                            form = form.part(field.name.clone(), part);
                        }
                        MultipartValue::File {
                            path,
                            file_name,
                            mime_type,
                        } => {
                            let mut part = Part::file(path).await?;
                            if let Some(name) = file_name {
                                part = part.file_name(name.clone());
                            }
                            if let Some(mime) = mime_type {
                                part = part.mime_str(mime).map_err(|err| {
                                    HttpClientError::InvalidMimeType {
                                        mime: mime.clone(),
                                        source: err.to_string(),
                                    }
                                })?;
                            }
                            form = form.part(field.name.clone(), part);
                        }
                    }
                }
                Ok(builder.multipart(form))
            }
        }
    }
}

fn decode_response_body(bytes: &[u8], content_type: Option<&ContentType>) -> ResponseBody {
    if bytes.is_empty() {
        return ResponseBody::Empty;
    }

    let is_json = matches!(content_type, Some(ContentType::Json))
        || matches!(content_type, Some(ContentType::Custom(m)) if m.contains("+json"));

    if is_json {
        if let Ok(json) = serde_json::from_slice::<serde_json::Value>(bytes) {
            return ResponseBody::Json(json);
        }
    }

    let is_textual = matches!(
        content_type,
        Some(
            ContentType::TextPlain
                | ContentType::Html
                | ContentType::Xml
                | ContentType::Yaml
                | ContentType::Toml
                | ContentType::Csv
                | ContentType::FormUrlEncoded
                | ContentType::GraphQl
                | ContentType::Json
        )
    );

    if is_textual {
        return ResponseBody::Text(String::from_utf8_lossy(bytes).into_owned());
    }

    if let Ok(text) = std::str::from_utf8(bytes) {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(text) {
            return ResponseBody::Json(json);
        }
        return ResponseBody::Text(text.to_string());
    }

    ResponseBody::Binary(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::MultipartField;
    use http::Method;

    #[test]
    fn test_http_crate_types_in_request() {
        let req = HttpRequest::new(Method::from_bytes(b"PURGE").unwrap(), "https://example.com")
            .with_version(Version::HTTP_2)
            .try_with_header("X-Custom", "abc")
            .unwrap();

        assert_eq!(req.method.as_str(), "PURGE");
        assert_eq!(req.version, Some(Version::HTTP_2));
        assert_eq!(req.headers.get("x-custom").unwrap(), "abc");
    }

    #[test]
    fn test_content_type_parsing() {
        assert_eq!(
            ContentType::from_mime("application/json; charset=utf-8"),
            ContentType::Json
        );
        assert_eq!(ContentType::from_mime("text/xml"), ContentType::Xml);
        assert_eq!(
            ContentType::from_mime("application/vnd.api+json"),
            ContentType::Custom("application/vnd.api+json".to_string())
        );
    }

    #[tokio::test]
    async fn multipart_uses_only_the_encoder_generated_content_type() {
        let client = HttpClient::new();
        let req = HttpRequest::post("http://localhost/upload")
            .try_with_header("Content-Type", "multipart/form-data")
            .unwrap()
            .with_multipart(vec![MultipartField::text("name", "sample")]);
        let builder = reqwest::Client::new()
            .post(&req.url)
            .headers(client.build_headers(&req).unwrap());
        let request = client
            .apply_body(builder, &req.body)
            .await
            .unwrap()
            .build()
            .unwrap();
        let headers = request.headers();
        assert_eq!(headers.get_all(CONTENT_TYPE).iter().count(), 1);
        assert!(
            headers[CONTENT_TYPE]
                .as_bytes()
                .starts_with(b"multipart/form-data; boundary=")
        );
    }

    #[test]
    fn test_decode_response_body() {
        let json_bytes = br#"{"ok":true}"#;
        assert_eq!(
            decode_response_body(json_bytes, Some(&ContentType::Json)),
            ResponseBody::Json(serde_json::json!({ "ok": true }))
        );
        assert_eq!(decode_response_body(b"", None), ResponseBody::Empty);
        assert_eq!(
            decode_response_body(&[0xff, 0xfe, 0x00], Some(&ContentType::OctetStream)),
            ResponseBody::Binary(vec![0xff, 0xfe, 0x00])
        );
    }

    #[test]
    fn test_http_query_method() {
        let req = HttpRequest::query("https://api.example.com/search")
            .with_json(serde_json::json!({ "filter": "active" }));

        assert_eq!(req.method, Method::QUERY);
        assert_eq!(req.method.as_str(), "QUERY");
        assert!(req.method.is_safe());
        assert!(req.method.is_idempotent());
        assert_eq!(req.content_type, Some(ContentType::Json));
    }

    #[tokio::test]
    async fn test_http3_rejects_plain_http() {
        let client = HttpClient::new();
        let req = HttpRequest::get("http://example.com").with_version(Version::HTTP_3);
        let err = client.send(&req).await.unwrap_err();
        assert!(matches!(err, HttpClientError::UnsupportedProtocol(_)));
    }
}
