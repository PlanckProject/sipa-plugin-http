use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Where an API key should be attached to an outgoing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ApiKeyLocation {
    #[default]
    Header,
    Query,
}

/// Authentication strategy for an HTTP request.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Auth {
    /// No authentication.
    #[default]
    None,
    /// HTTP Basic authentication (`Authorization: Basic <base64(username:password)>`).
    Basic {
        username: String,
        password: Option<String>,
    },
    /// Username and password credentials (encoded as HTTP Basic auth).
    UserPassword {
        username: String,
        password: String,
    },
    /// Bearer token (`Authorization: Bearer <token>`).
    Bearer { token: String },
    /// API key sent in either a header or query parameter.
    ApiKey {
        key: String,
        value: String,
        location: ApiKeyLocation,
    },
    /// OAuth 2.0 access token with an optional header prefix (defaults to `"Bearer"`).
    OAuth2 {
        access_token: String,
        header_prefix: Option<String>,
    },
    /// Arbitrary custom authentication header.
    CustomHeader { name: String, value: String },
}

/// MIME content type for request/response payloads.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ContentType {
    #[default]
    Json,
    Xml,
    TextPlain,
    Html,
    FormUrlEncoded,
    MultipartFormData,
    OctetStream,
    Yaml,
    Toml,
    Csv,
    GraphQl,
    Custom(String),
}

impl ContentType {
    pub fn as_mime(&self) -> &str {
        match self {
            Self::Json => "application/json",
            Self::Xml => "application/xml",
            Self::TextPlain => "text/plain; charset=utf-8",
            Self::Html => "text/html; charset=utf-8",
            Self::FormUrlEncoded => "application/x-www-form-urlencoded",
            Self::MultipartFormData => "multipart/form-data",
            Self::OctetStream => "application/octet-stream",
            Self::Yaml => "application/yaml",
            Self::Toml => "application/toml",
            Self::Csv => "text/csv; charset=utf-8",
            Self::GraphQl => "application/graphql",
            Self::Custom(mime) => mime.as_str(),
        }
    }

    pub fn from_mime(mime: &str) -> Self {
        let base = mime
            .split(';')
            .next()
            .unwrap_or(mime)
            .trim()
            .to_ascii_lowercase();

        match base.as_str() {
            "application/json" | "text/json" => Self::Json,
            "application/xml" | "text/xml" => Self::Xml,
            "text/plain" => Self::TextPlain,
            "text/html" => Self::Html,
            "application/x-www-form-urlencoded" => Self::FormUrlEncoded,
            "multipart/form-data" => Self::MultipartFormData,
            "application/octet-stream" => Self::OctetStream,
            "application/yaml" | "text/yaml" | "application/x-yaml" => Self::Yaml,
            "application/toml" | "text/toml" => Self::Toml,
            "text/csv" => Self::Csv,
            "application/graphql" => Self::GraphQl,
            _ => Self::Custom(mime.to_string()),
        }
    }
}

impl fmt::Display for ContentType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_mime())
    }
}

/// Value of a single field in a `multipart/form-data` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MultipartValue {
    Text(String),
    Bytes {
        data: Vec<u8>,
        file_name: Option<String>,
        mime_type: Option<String>,
    },
    File {
        path: PathBuf,
        file_name: Option<String>,
        mime_type: Option<String>,
    },
}

/// A named field inside a `multipart/form-data` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartField {
    pub name: String,
    pub value: MultipartValue,
}

impl MultipartField {
    pub fn text(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: MultipartValue::Text(value.into()),
        }
    }

    pub fn bytes(
        name: impl Into<String>,
        data: Vec<u8>,
        file_name: Option<String>,
        mime_type: Option<String>,
    ) -> Self {
        Self {
            name: name.into(),
            value: MultipartValue::Bytes {
                data,
                file_name,
                mime_type,
            },
        }
    }

    pub fn file(
        name: impl Into<String>,
        path: impl Into<PathBuf>,
        file_name: Option<String>,
        mime_type: Option<String>,
    ) -> Self {
        Self {
            name: name.into(),
            value: MultipartValue::File {
                path: path.into(),
                file_name,
                mime_type,
            },
        }
    }
}

/// Request body payload.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub enum RequestBody {
    #[default]
    None,
    Text(String),
    Json(serde_json::Value),
    Xml(String),
    Yaml(String),
    FormUrlEncoded(Vec<(String, String)>),
    Multipart(Vec<MultipartField>),
    Binary(Vec<u8>),
}

impl RequestBody {
    /// Returns the default [`ContentType`] implied by this body variant, if any.
    pub fn default_content_type(&self) -> Option<ContentType> {
        match self {
            Self::None => None,
            Self::Text(_) => Some(ContentType::TextPlain),
            Self::Json(_) => Some(ContentType::Json),
            Self::Xml(_) => Some(ContentType::Xml),
            Self::Yaml(_) => Some(ContentType::Yaml),
            Self::FormUrlEncoded(_) => Some(ContentType::FormUrlEncoded),
            // reqwest generates the multipart boundary automatically in the Content-Type header.
            Self::Multipart(_) => None,
            Self::Binary(_) => Some(ContentType::OctetStream),
        }
    }
}

/// HTTP redirect handling policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedirectPolicy {
    Follow { max_redirects: usize },
    None,
}

impl Default for RedirectPolicy {
    fn default() -> Self {
        Self::Follow { max_redirects: 10 }
    }
}

/// Proxy configuration for outgoing HTTP requests.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ProxyConfig {
    /// Use system/environment proxy settings.
    #[default]
    System,
    /// Disable all proxies.
    None,
    /// Proxy only `http://` traffic.
    Http {
        url: String,
        auth: Option<(String, String)>,
    },
    /// Proxy only `https://` traffic.
    Https {
        url: String,
        auth: Option<(String, String)>,
    },
    /// Proxy all HTTP and HTTPS traffic.
    All {
        url: String,
        auth: Option<(String, String)>,
    },
}

/// TLS verification policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TlsConfig {
    /// Standard TLS certificate verification.
    #[default]
    Default,
    /// Skip TLS certificate and hostname verification (useful for local/self-signed servers).
    InsecureSkipVerify,
    /// Trust an additional custom PEM-encoded CA certificate.
    CustomCaCert { pem_bytes: Vec<u8> },
}

/// Supported response decompression codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Compression {
    #[default]
    All,
    None,
    Gzip,
    Brotli,
    Deflate,
    Zstd,
}

/// Decoded HTTP response body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ResponseBody {
    Empty,
    Json(serde_json::Value),
    Text(String),
    Binary(Vec<u8>),
}
