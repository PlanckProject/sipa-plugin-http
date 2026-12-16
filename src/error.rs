use std::fmt;

/// Errors returned by [`super::HttpClient`] when building or executing HTTP requests.
#[derive(Debug)]
pub enum HttpClientError {
    InvalidUrl(String),
    InvalidMethod(http::method::InvalidMethod),
    InvalidHeaderName { name: String, source: String },
    InvalidHeaderValue { name: String, source: String },
    InvalidMimeType { mime: String, source: String },
    InvalidProxy(String),
    InvalidCertificate(String),
    UnsupportedProtocol(String),
    Serialization(String),
    Io(std::io::Error),
    Timeout(String),
    ClientBuild(reqwest::Error),
    Request(reqwest::Error),
}

impl fmt::Display for HttpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid URL: {msg}"),
            Self::InvalidMethod(err) => write!(f, "invalid HTTP method: {err}"),
            Self::InvalidHeaderName { name, source } => {
                write!(f, "invalid header name '{name}': {source}")
            }
            Self::InvalidHeaderValue { name, source } => {
                write!(f, "invalid header value for '{name}': {source}")
            }
            Self::InvalidMimeType { mime, source } => {
                write!(f, "invalid MIME type '{mime}': {source}")
            }
            Self::InvalidProxy(msg) => write!(f, "invalid proxy configuration: {msg}"),
            Self::InvalidCertificate(msg) => write!(f, "invalid TLS certificate: {msg}"),
            Self::UnsupportedProtocol(msg) => write!(f, "unsupported HTTP protocol: {msg}"),
            Self::Serialization(msg) => write!(f, "serialization error: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Timeout(msg) => write!(f, "request timed out: {msg}"),
            Self::ClientBuild(err) => write!(f, "failed to build HTTP client: {err}"),
            Self::Request(err) => write!(f, "HTTP request failed: {err}"),
        }
    }
}

impl std::error::Error for HttpClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidMethod(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::ClientBuild(err) | Self::Request(err) => Some(err),
            _ => None,
        }
    }
}

impl From<http::method::InvalidMethod> for HttpClientError {
    fn from(err: http::method::InvalidMethod) -> Self {
        Self::InvalidMethod(err)
    }
}

impl From<std::io::Error> for HttpClientError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<reqwest::Error> for HttpClientError {
    fn from(err: reqwest::Error) -> Self {
        if err.is_timeout() {
            Self::Timeout(err.to_string())
        } else {
            Self::Request(err)
        }
    }
}
