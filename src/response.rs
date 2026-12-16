use std::time::Duration;

use http::{HeaderMap, StatusCode, Version};
use serde::{Deserialize, Serialize};

use super::types::{ContentType, ResponseBody};

/// Cookie returned in an HTTP response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseCookie {
    pub name: String,
    pub value: String,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub http_only: bool,
    pub secure: bool,
}

/// Complete HTTP response returned by [`super::HttpClient`], using standard [`http`] types.
#[derive(Debug, Clone, PartialEq)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub version: Version,
    pub final_url: String,
    pub headers: HeaderMap,
    pub cookies: Vec<ResponseCookie>,
    pub content_type: Option<ContentType>,
    pub body: ResponseBody,
    pub raw_bytes: Vec<u8>,
    pub size_bytes: usize,
    pub elapsed: Duration,
}

impl HttpResponse {
    /// Returns `true` if status code is in `200..=299`.
    pub fn is_success(&self) -> bool {
        self.status.is_success()
    }

    /// Looks up the first header value matching `name` (case-insensitive) as UTF-8.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Returns all header values matching `name` (case-insensitive) as UTF-8.
    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect()
    }

    /// Returns the response body as a UTF-8 string if decodable.
    pub fn as_text(&self) -> Option<&str> {
        match &self.body {
            ResponseBody::Text(s) => Some(s.as_str()),
            ResponseBody::Empty => Some(""),
            ResponseBody::Json(_) | ResponseBody::Binary(_) => {
                std::str::from_utf8(&self.raw_bytes).ok()
            }
        }
    }

    /// Returns the parsed JSON value if the response was decoded as JSON.
    pub fn as_json(&self) -> Option<&serde_json::Value> {
        match &self.body {
            ResponseBody::Json(v) => Some(v),
            _ => None,
        }
    }
}
