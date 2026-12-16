use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{Method, Version};
use sipa_plugin_sdk::{
    ClientPlugin, CodeFormat, FieldSpec, FieldType, FieldValue, FormSchema, KERNEL_API_VERSION,
    OperationKind, OperationSpec, Payload, PluginCapability, PluginCategory, PluginError,
    PluginManifest, PluginRequest, PluginResponse, PluginUiDefinition, SelectOption, ValueMap,
    async_trait,
};

use crate::client::HttpClient;
use crate::request::HttpRequest;
use crate::types::{
    ApiKeyLocation, Auth, ContentType, MultipartField, RedirectPolicy, RequestBody, ResponseBody,
    TlsConfig,
};

/// Built-in / standalone Sipa plugin for HTTP/1.x, HTTP/2, and HTTP/3 requests.
/// Owns and ships its own Slint UI component (`ui/http_view.slint`).
#[derive(Debug, Clone, Default)]
pub struct HttpPlugin {
    client: HttpClient,
}

impl HttpPlugin {
    /// Recover the response fields and entity bytes before JSON formatting.
    /// The HTTP stack has already handled transport framing and content coding.
    pub fn response_bytes(response: &PluginResponse) -> Option<(Vec<u8>, Vec<u8>)> {
        let headers = STANDARD.decode(response.metadata.get("sipa.presentation.fields-base64")?).ok()?;
        let body = match response.metadata.get("sipa.presentation.body-base64") {
            Some(data) => STANDARD.decode(data).ok()?,
            None => match &response.payload {
                Payload::Empty => Vec::new(),
                Payload::Text(text) => text.as_bytes().to_vec(),
                Payload::Binary(bytes) => bytes.clone(),
                Payload::Json(_) => return None,
            },
        };
        Some((headers, body))
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn client(&self) -> &HttpClient {
        &self.client
    }

    /// Returns the locked `Content-Type` MIME value for a given body type label,
    /// or `None` for `"None"` and `"Custom"` (where `Content-Type` stays editable).
    pub fn locked_content_type_for_body(body_type: &str) -> Option<&'static str> {
        match body_type {
            "JSON" => Some("application/json"),
            "XML" => Some("application/xml"),
            "Text" => Some("text/plain; charset=utf-8"),
            "Form URL Encoded" => Some("application/x-www-form-urlencoded"),
            "Multipart" => Some("multipart/form-data"),
            "YAML" => Some("application/yaml"),
            _ => None,
        }
    }

    /// Returns `true` if the HTTP request header is single-valued per RFC 9110 §5.3
    /// (not defined with a comma-separated `#` list grammar) and therefore MUST NOT
    /// be duplicated. List-valued headers such as `Accept` (RFC 9110 §12.5.1) and
    /// `Cache-Control` (RFC 9111 §5.2) return `false`.
    pub fn is_singleton_header(name: &str) -> bool {
        matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "authorization"
                | "content-length"
                | "content-type"
                | "date"
                | "from"
                | "host"
                | "if-modified-since"
                | "if-range"
                | "if-unmodified-since"
                | "max-forwards"
                | "origin"
                | "proxy-authorization"
                | "range"
                | "referer"
                | "user-agent"
        )
    }
}

#[async_trait]
impl ClientPlugin for HttpPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "sipa.http".into(),
            name: "HTTP Client".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            description:
                "Full-fledged HTTP/1.x, HTTP/2, and HTTP/3 client (including RFC 10008 QUERY)"
                    .into(),
            category: PluginCategory::Http,
            accent_color: "#ef4444".into(),
            capabilities: vec![PluginCapability::RequestResponse],
            kernel_api_version: KERNEL_API_VERSION,
            operations: vec![OperationSpec {
                id: "send".into(),
                label: "Send Request".into(),
                description: "Execute an HTTP request".into(),
                kind: OperationKind::RequestResponse,
                input_schema: send_operation_schema(),
            }],
        }
    }

    fn connection_schema(&self) -> FormSchema {
        FormSchema::new(vec![
            FieldSpec::new(
                "protocol",
                "HTTP Protocol",
                FieldType::Select {
                    options: vec![
                        SelectOption::new("Auto", "Auto"),
                        SelectOption::new("HTTP/1.1", "HTTP/1.1"),
                        SelectOption::new("HTTP/1.0", "HTTP/1.0"),
                        SelectOption::new("HTTP/2", "HTTP/2"),
                        SelectOption::new("HTTP/3", "HTTP/3"),
                    ],
                },
            )
            .with_default(FieldValue::Text("Auto".into())),
            FieldSpec::new("verify_ssl", "Verify SSL", FieldType::Boolean)
                .with_default(FieldValue::Boolean(true)),
            FieldSpec::new("follow_redirects", "Follow Redirects", FieldType::Boolean)
                .with_default(FieldValue::Boolean(true)),
            FieldSpec::new("encode_url", "Encode URL Automatically", FieldType::Boolean)
                .with_default(FieldValue::Boolean(true)),
            FieldSpec::new("timeout_ms", "Timeout (ms)", FieldType::Number)
                .with_default(FieldValue::Number(30_000.0)),
            FieldSpec::new(
                "auth_type",
                "Authentication",
                FieldType::Select {
                    options: ["None", "Basic", "Bearer", "API Key", "OAuth 2.0", "Custom Header"]
                        .into_iter()
                        .map(|option| SelectOption::new(option, option))
                        .collect(),
                },
            )
            .with_default(FieldValue::Text("None".into())),
            FieldSpec::new("auth_username", "Username / key / header name", FieldType::Text),
            FieldSpec::new("auth_secret", "Password / token / value", FieldType::Secret),
            FieldSpec::new(
                "auth_api_key_location",
                "API key location",
                FieldType::Select {
                    options: ["Header", "Query"]
                        .into_iter()
                        .map(|option| SelectOption::new(option, option))
                        .collect(),
                },
            )
            .with_default(FieldValue::Text("Header".into())),
        ])
    }

    fn ui_definition(&self) -> PluginUiDefinition {
        crate::ui::ui_definition()
    }

    async fn update_editor(
        &self,
        update: sipa_plugin_sdk::ui::EditorUpdate,
    ) -> Result<sipa_plugin_sdk::ui::EditorState, PluginError> {
        crate::ui::update_editor(update)
    }

    async fn execute(&self, request: PluginRequest) -> Result<PluginResponse, PluginError> {
        if request.operation_id != "send" {
            return Err(PluginError::UnsupportedOperation(request.operation_id));
        }

        let http_req = build_http_request(&request.connection, &request.params)?;
        let resp = self
            .client
            .send(&http_req)
            .await
            .map_err(|err| PluginError::ExecutionFailed(err.to_string()))?;

        let mut metadata = BTreeMap::new();
        metadata.insert("protocol".into(), format!("{:?}", resp.version));
        metadata.insert("final_url".into(), resp.final_url.clone());
        let mut fields = Vec::new();
        for (name, value) in &resp.headers {
            fields.extend_from_slice(name.as_str().as_bytes());
            fields.extend_from_slice(b": ");
            fields.extend_from_slice(value.as_bytes());
            fields.extend_from_slice(b"\r\n");
            sipa_plugin_sdk::message::append_metadata(
                &mut metadata,
                format!("header.{name}"),
                &String::from_utf8_lossy(value.as_bytes()),
            );
        }

        metadata.insert("sipa.presentation.fields-base64".into(), STANDARD.encode(fields));
        if let Some(content_type) = metadata.get("header.content-type").cloned() {
            metadata.insert("sipa.presentation.content-type".into(), content_type);
        }
        // Only retain an extra copy when the typed payload loses source bytes.
        if matches!(resp.body, ResponseBody::Json(_))
            || matches!(&resp.body, ResponseBody::Text(text) if text.as_bytes() != resp.raw_bytes)
        {
            metadata.insert("sipa.presentation.body-base64".into(), STANDARD.encode(&resp.raw_bytes));
        }
        let payload = match resp.body {
            ResponseBody::Empty => Payload::Empty,
            ResponseBody::Json(v) => Payload::Json(v),
            ResponseBody::Text(t) => Payload::Text(t),
            ResponseBody::Binary(b) => Payload::Binary(b),
        };

        let status = format!(
            "{} {}",
            resp.status.as_u16(),
            resp.status.canonical_reason().unwrap_or("")
        ).trim().to_owned();
        metadata.insert("sipa.presentation.status-line".into(), format!("{:?} {status}", resp.version));
        Ok(PluginResponse {
            status,
            ok: resp.status.is_success(),
            metadata,
            payload,
            elapsed_ms: resp.elapsed.as_millis() as u64,
            size_bytes: resp.size_bytes,
        })
    }
}

fn send_operation_schema() -> FormSchema {
    FormSchema::new(vec![
        FieldSpec::new(
            "method",
            "Method",
            FieldType::Select {
                options: vec![
                    SelectOption::new("GET", "GET"),
                    SelectOption::new("POST", "POST"),
                    SelectOption::new("PUT", "PUT"),
                    SelectOption::new("PATCH", "PATCH"),
                    SelectOption::new("DELETE", "DELETE"),
                    SelectOption::new("HEAD", "HEAD"),
                    SelectOption::new("OPTIONS", "OPTIONS"),
                    SelectOption::new("QUERY", "QUERY"),
                ],
            },
        )
        .required()
        .with_default(FieldValue::Text("GET".into())),
        FieldSpec::new("url", "URL", FieldType::Text)
            .required()
            .with_placeholder("https://httpbin.org/get"),
        FieldSpec::new("headers", "Headers", FieldType::KeyValueList),
        FieldSpec::new("query_params", "Query Parameters", FieldType::KeyValueList),
        FieldSpec::new(
            "body_type",
            "Body Type",
            FieldType::Select {
                options: ["None", "JSON", "XML", "Text", "YAML", "Form URL Encoded", "Multipart", "Custom"]
                    .into_iter()
                    .map(|option| SelectOption::new(option, option))
                    .collect(),
            },
        )
        .with_default(FieldValue::Text("None".into())),
        FieldSpec::new(
            "body",
            "Body",
            FieldType::CodeEditor {
                format: CodeFormat::Json,
            },
        ),
        FieldSpec::new("tests_script", "Test script", FieldType::CodeEditor { format: CodeFormat::PlainText }),
    ])
}

fn build_http_request(conn: &ValueMap, params: &ValueMap) -> Result<HttpRequest, PluginError> {
    let raw_url = params
        .get("url")
        .and_then(FieldValue::as_str)
        .or_else(|| conn.get("base_url").and_then(FieldValue::as_str))
        .ok_or_else(|| PluginError::InvalidInput("missing 'url'".into()))?;

    let encode_url = conn
        .get("encode_url")
        .and_then(FieldValue::as_bool)
        .unwrap_or(true);
    let url = if encode_url {
        raw_url.trim().replace(' ', "%20")
    } else {
        raw_url.trim().to_string()
    };

    let method_str = params
        .get("method")
        .and_then(FieldValue::as_str)
        .unwrap_or("GET");
    let method = Method::from_str(method_str)
        .map_err(|err| PluginError::InvalidInput(format!("invalid HTTP method: {err}")))?;

    let mut req = HttpRequest::new(method, url);

    // Default to Auto unless overridden in Settings
    let proto = params
        .get("protocol")
        .or_else(|| conn.get("protocol"))
        .and_then(FieldValue::as_str)
        .unwrap_or("Auto");
    match proto.to_ascii_lowercase().as_str() {
        "auto" | "" => {}
        "http/1.0" | "http1.0" | "h1.0" => req = req.with_version(Version::HTTP_10),
        "http/1.1" | "http1.1" | "h1" | "h1.1" => req = req.with_version(Version::HTTP_11),
        "http/2" | "http2" | "h2" => req = req.with_version(Version::HTTP_2),
        "http/3" | "http3" | "h3" => req = req.with_version(Version::HTTP_3),
        other => {
            return Err(PluginError::InvalidInput(format!(
                "unknown HTTP protocol '{other}'"
            )));
        }
    }

    // Auth
    if let Some(auth_type) = conn
        .get("auth_type")
        .or_else(|| params.get("auth_type"))
        .and_then(FieldValue::as_str)
    {
        let user = conn
            .get("auth_username")
            .or_else(|| params.get("auth_username"))
            .and_then(FieldValue::as_str)
            .unwrap_or_default()
            .to_string();
        let secret = conn
            .get("auth_secret")
            .or_else(|| params.get("auth_secret"))
            .and_then(FieldValue::as_str)
            .unwrap_or_default()
            .to_string();
        let loc_str = conn
            .get("auth_api_key_location")
            .or_else(|| params.get("auth_api_key_location"))
            .and_then(FieldValue::as_str)
            .unwrap_or("Header");
        let location = if loc_str.eq_ignore_ascii_case("query") {
            ApiKeyLocation::Query
        } else {
            ApiKeyLocation::Header
        };

        let auth = match auth_type.to_ascii_lowercase().as_str() {
            "none" | "" => Auth::None,
            "basic" => Auth::UserPassword {
                username: user,
                password: secret,
            },
            "bearer" => Auth::Bearer { token: secret },
            "api key" | "api_key" => Auth::ApiKey {
                key: user,
                value: secret,
                location,
            },
            "oauth 2.0" | "oauth2" => Auth::OAuth2 {
                access_token: secret,
                header_prefix: None,
            },
            "custom header" | "custom_header" => Auth::CustomHeader {
                name: user,
                value: secret,
            },
            other => {
                return Err(PluginError::InvalidInput(format!(
                    "unsupported auth_type '{other}'"
                )));
            }
        };
        req = req.with_auth(auth);
    }

    // Headers
    if let Some(headers) = params.get("headers").and_then(FieldValue::as_key_values) {
        for (k, v) in headers {
            if !k.trim().is_empty() {
                req = req
                    .try_with_header(k.trim(), v)
                    .map_err(|err| PluginError::InvalidInput(err.to_string()))?;
            }
        }
    }

    // Query params
    if let Some(query) = params
        .get("query_params")
        .and_then(FieldValue::as_key_values)
    {
        let non_empty: Vec<(String, String)> = query
            .iter()
            .filter(|(k, _)| !k.trim().is_empty())
            .cloned()
            .collect();
        if !non_empty.is_empty() {
            req = req.with_queries(non_empty);
        }
    }

    // Body type + payload
    let body_type = params
        .get("body_type")
        .and_then(FieldValue::as_str)
        .unwrap_or("None");

    let body_str = params
        .get("body")
        .and_then(FieldValue::as_str)
        .unwrap_or("");

    match body_type {
        "None" => {}
        "JSON" => {
            if !body_str.trim().is_empty() {
                let parsed: serde_json::Value = serde_json::from_str(body_str)
                    .map_err(|err| PluginError::InvalidInput(format!("invalid JSON body: {err}")))?;
                req = req.with_json(parsed);
            } else {
                req = req.with_content_type(ContentType::Json);
            }
        }
        "XML" => {
            req = req.with_xml(body_str.to_string());
        }
        "Text" => {
            req = req.with_text(body_str.to_string());
        }
        "YAML" => {
            req = req
                .with_content_type(ContentType::Yaml)
                .with_body(RequestBody::Yaml(body_str.to_string()));
        }
        "Form URL Encoded" => {
            let pairs = parse_kv_lines(body_str);
            req = req.with_form(pairs);
        }
        "Multipart" => {
            let fields = parse_kv_lines(body_str)
                .into_iter()
                .map(|(k, v)| MultipartField::text(k, v))
                .collect();
            req = req.with_multipart(fields);
        }
        "Custom" => {
            // Leave Content-Type editable via the Headers tab
            req = req.with_body(RequestBody::Text(body_str.to_string()));
        }
        _ => {
            if !body_str.is_empty() {
                req = req.with_body(RequestBody::Text(body_str.to_string()));
            }
        }
    }

    // Settings: SSL verification
    let verify_ssl = conn
        .get("verify_ssl")
        .and_then(FieldValue::as_bool)
        .unwrap_or(true);
    if !verify_ssl {
        req = req.with_tls(TlsConfig::InsecureSkipVerify);
    }

    // Settings: Follow Redirects
    let follow_redirects = conn
        .get("follow_redirects")
        .and_then(FieldValue::as_bool)
        .unwrap_or(true);
    if !follow_redirects {
        req = req.with_redirect_policy(RedirectPolicy::None);
    }

    if let Some(ms) = conn.get("timeout_ms").and_then(FieldValue::as_u64) {
        req = req.with_timeout(Duration::from_millis(ms));
    }

    Ok(req)
}

fn parse_kv_lines(raw: &str) -> Vec<(String, String)> {
    raw.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            trimmed
                .split_once('=')
                .or_else(|| trimmed.split_once(':'))
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::HttpPlugin;

    #[test]
    fn singleton_vs_repeatable_quick_headers() {
        // RFC 9110 §10.1.5 & §11.6.2: single-valued (not # list rules)
        assert!(HttpPlugin::is_singleton_header("User-Agent"));
        assert!(HttpPlugin::is_singleton_header("user-agent"));
        assert!(HttpPlugin::is_singleton_header("Authorization"));
        assert!(HttpPlugin::is_singleton_header("Content-Type"));

        // RFC 9110 §12.5.1 & RFC 9111 §5.2: comma-separated # list rules (repeatable)
        assert!(!HttpPlugin::is_singleton_header("Accept"));
        assert!(!HttpPlugin::is_singleton_header("Cache-Control"));
    }
}
