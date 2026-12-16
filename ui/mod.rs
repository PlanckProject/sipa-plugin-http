use sipa_plugin_sdk::{FieldValue, PluginRequest, PluginUiDefinition, ValueMap};

use crate::HttpPlugin;

use serde_json::json;
use sipa_plugin_sdk::ui::{EditorState, EditorUpdate, InteractiveEditor};

/// Returns the Slint UI package owned by the HTTP plugin.
pub fn ui_definition() -> PluginUiDefinition {
    PluginUiDefinition::slint("sipa.http", "HttpPluginView", include_str!("http_view.slint"))
        .with_interactive_editor(InteractiveEditor {
            assets: [
            ("controls.slint".into(), include_str!("controls.slint").into()),
            ("icons/check.svg".into(), include_str!("icons/check.svg").into()),
            ("icons/down.svg".into(), include_str!("icons/down.svg").into()),
            ("icons/lock.svg".into(), include_str!("icons/lock.svg").into()),
            ("icons/plus.svg".into(), include_str!("icons/plus.svg").into()),
            ("icons/save.svg".into(), include_str!("icons/save.svg").into()),
            ("icons/send.svg".into(), include_str!("icons/send.svg").into()),
            ("icons/trash.svg".into(), include_str!("icons/trash.svg").into()),
            ("icons/up.svg".into(), include_str!("icons/up.svg").into()),
            ].into(),
            display_order: 0,
            details_label: "Headers".into(),
            count_details: true,
            dump_note: "Reconstructed status and headers · Decoded body bytes".into(),
        })
}

pub(crate) fn update_editor(update: EditorUpdate) -> Result<EditorState, sipa_plugin_sdk::PluginError> {
    let mut state = update.resolve(HttpTabState::from_plugin_request)?;
    if let Some(event) = update.event {
        match event.name.as_str() {
            "method-changed" => state.method = event.text(0),
            "body-text-changed" => state.body_text = event.text(0),
            "auth-type-changed" => state.auth_type = event.text(0),
            "auth-username-changed" => state.auth_username = event.text(0),
            "auth-secret-changed" => state.auth_secret = event.text(0),
            "auth-location-changed" => state.auth_api_key_location = event.text(0),
            "tests-script-changed" => state.tests_script = event.text(0),
            "protocol-changed" => state.protocol = event.text(0),
            "verify-ssl-changed" => state.verify_ssl = event.checked(),
            "follow-redirects-changed" => state.follow_redirects = event.checked(),
            "encode-url-changed" => state.encode_url = event.checked(),
            "url-changed" => state.set_url(event.text(0)),
            "body-type-changed" => state.set_body_type(&event.text(0)),
            "add-header" => { state.add_header(&event.text(0)); }
            "update-header-key" | "update-header-value" | "remove-header" => {
                let index = event.index();
                if let Some(row) = state.headers.get_mut(index).filter(|row| !row.locked) {
                    match event.name.as_str() {
                        "update-header-key" => row.key = event.text(1),
                        "update-header-value" => row.value = event.text(1),
                        _ => { state.headers.remove(index); }
                    }
                }
            }
            "add-query-param" => event.edit_pairs(&mut state.query_params),
            "update-query-key" | "update-query-value" | "remove-query-param" => {
                event.edit_pairs(&mut state.query_params);
                state.sync_url_from_query();
            }
            _ => {}
        }
    }
    let (base, query, fragment) = split_url_parts(&state.url);
    let properties = json!({
        "method": state.method,
        "body-text": state.body_text,
        "auth-type": state.auth_type,
        "auth-username": state.auth_username,
        "auth-secret": state.auth_secret,
        "tests-script": state.tests_script,
        "protocol": state.protocol,
        "verify-ssl": state.verify_ssl,
        "follow-redirects": state.follow_redirects,
        "encode-url": state.encode_url,
        "url": state.url,
        "url-base": base,
        "url-query": query,
        "url-fragment": fragment,
        "body-type": state.body_type,
        "auth-api-key-location": state.auth_api_key_location,
        "headers": state.headers,
        "has-authorization-header": state.headers.iter().any(|row| row.key.eq_ignore_ascii_case("authorization")),
        "has-user-agent-header": state.headers.iter().any(|row| row.key.eq_ignore_ascii_case("user-agent")),
        "query-params": state.query_params.iter().map(|(key, value)| json!({ "key": key, "value": value, "locked": false })).collect::<Vec<_>>(),
    });
    EditorState::new(state.to_plugin_request(), state, properties)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HttpHeaderEntry {
    pub key: String,
    pub value: String,
    pub locked: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HttpTabState {
    pub method: String,
    pub url: String,
    pub headers: Vec<HttpHeaderEntry>,
    pub query_params: Vec<(String, String)>,
    pub body_type: String,
    pub body_text: String,
    pub auth_type: String,
    pub auth_username: String,
    pub auth_secret: String,
    pub auth_api_key_location: String,
    pub tests_script: String,
    pub protocol: String,
    pub verify_ssl: bool,
    pub follow_redirects: bool,
    pub encode_url: bool,
}

impl Default for HttpTabState {
    fn default() -> Self {
        Self {
            method: "GET".into(),
            url: String::new(),
            headers: Vec::new(),
            query_params: Vec::new(), // Starts with 0 rows, no defaults
            body_type: "None".into(),
            body_text: String::new(),
            auth_type: "None".into(),
            auth_username: String::new(),
            auth_secret: String::new(),
            auth_api_key_location: "Header".into(),
            tests_script: String::new(),
            protocol: "Auto".into(), // Defaults to Auto (user can enforce specific versions)
            verify_ssl: true,
            follow_redirects: true,
            encode_url: true,
        }
    }
}

impl HttpTabState {
    pub fn from_plugin_request(req: &PluginRequest) -> Self {
        let mut st = Self::default();
        if let Some(m) = req.params.get("method").and_then(FieldValue::as_str) {
            st.method = m.to_string();
        }
        if let Some(u) = req.params.get("url").and_then(FieldValue::as_str) {
            st.url = u.to_string();
        }
        if let Some(kv) = req
            .params
            .get("headers")
            .and_then(FieldValue::as_key_values)
        {
            st.headers = kv
                .iter()
                .map(|(k, v)| HttpHeaderEntry {
                    key: k.clone(),
                    value: v.clone(),
                    locked: false,
                })
                .collect();
        }
        if let Some(qp) = req
            .params
            .get("query_params")
            .and_then(FieldValue::as_key_values)
        {
            st.query_params = qp.to_vec();
        }
        if st.query_params.is_empty() && st.url.contains('?') {
            st.query_params = parse_query_from_url(&st.url);
        } else if !st.query_params.is_empty() && !st.url.contains('?') {
            st.url = rebuild_url_with_query(&st.url, &st.query_params, st.encode_url);
        }
        if let Some(bt) = req.params.get("body_type").and_then(FieldValue::as_str) {
            st.set_body_type(bt);
        }
        if let Some(body) = req.params.get("body").and_then(FieldValue::as_str) {
            st.body_text = body.to_string();
        }
        if let Some(at) = req.connection.get("auth_type").and_then(FieldValue::as_str) {
            st.auth_type = at.to_string();
        }
        if let Some(au) = req
            .connection
            .get("auth_username")
            .and_then(FieldValue::as_str)
        {
            st.auth_username = au.to_string();
        }
        if let Some(as_) = req
            .connection
            .get("auth_secret")
            .and_then(FieldValue::as_str)
        {
            st.auth_secret = as_.to_string();
        }
        if let Some(loc) = req
            .connection
            .get("auth_api_key_location")
            .and_then(FieldValue::as_str)
        {
            st.auth_api_key_location = loc.to_string();
        }
        if let Some(tests) = req.params.get("tests_script").and_then(FieldValue::as_str) {
            st.tests_script = tests.to_string();
        }
        if let Some(proto) = req.connection.get("protocol").and_then(FieldValue::as_str) {
            st.protocol = proto.to_string();
        }
        if let Some(v) = req
            .connection
            .get("verify_ssl")
            .and_then(FieldValue::as_bool)
        {
            st.verify_ssl = v;
        }
        if let Some(v) = req
            .connection
            .get("follow_redirects")
            .and_then(FieldValue::as_bool)
        {
            st.follow_redirects = v;
        }
        if let Some(v) = req
            .connection
            .get("encode_url")
            .and_then(FieldValue::as_bool)
        {
            st.encode_url = v;
        }
        st
    }

    pub fn set_url(&mut self, url: String) {
        self.query_params = parse_query_from_url(&url);
        self.url = url;
    }

    pub fn sync_url_from_query(&mut self) {
        self.url = rebuild_url_with_query(&self.url, &self.query_params, self.encode_url);
    }

    /// Adds a header unless its name is a singleton already present in the editor.
    pub fn add_header(&mut self, name: &str) -> bool {
        if !name.is_empty()
            && HttpPlugin::is_singleton_header(name)
            && self
                .headers
                .iter()
                .any(|row| row.key.eq_ignore_ascii_case(name))
        {
            return false;
        }
        self.headers.push(HttpHeaderEntry {
            key: name.to_string(),
            value: String::new(),
            locked: false,
        });
        true
    }

    pub fn set_body_type(&mut self, body_type: &str) {
        self.body_type = body_type.to_string();
        if let Some(locked_mime) = HttpPlugin::locked_content_type_for_body(body_type) {
            if let Some(existing) = self
                .headers
                .iter_mut()
                .find(|h| h.key.eq_ignore_ascii_case("content-type"))
            {
                existing.key = "Content-Type".into();
                existing.value = locked_mime.into();
                existing.locked = true;
            } else {
                self.headers.insert(
                    0,
                    HttpHeaderEntry {
                        key: "Content-Type".into(),
                        value: locked_mime.into(),
                        locked: true,
                    },
                );
            }
        } else if body_type == "Custom" {
            if let Some(existing) = self
                .headers
                .iter_mut()
                .find(|h| h.key.eq_ignore_ascii_case("content-type"))
            {
                existing.locked = false;
            } else {
                self.headers.insert(
                    0,
                    HttpHeaderEntry {
                        key: "Content-Type".into(),
                        value: String::new(),
                        locked: false,
                    },
                );
            }
        } else {
            // "None": remove any auto-locked Content-Type row
            self.headers
                .retain(|h| !(h.locked && h.key.eq_ignore_ascii_case("content-type")));
        }
    }

    pub fn to_plugin_request(&self) -> PluginRequest {
        let mut connection = ValueMap::new();
        connection.insert("protocol".into(), FieldValue::Text(self.protocol.clone()));
        connection.insert("verify_ssl".into(), FieldValue::Boolean(self.verify_ssl));
        connection.insert(
            "follow_redirects".into(),
            FieldValue::Boolean(self.follow_redirects),
        );
        connection.insert("encode_url".into(), FieldValue::Boolean(self.encode_url));
        connection.insert("auth_type".into(), FieldValue::Text(self.auth_type.clone()));
        connection.insert(
            "auth_username".into(),
            FieldValue::Text(self.auth_username.clone()),
        );
        connection.insert(
            "auth_secret".into(),
            FieldValue::Text(self.auth_secret.clone()),
        );
        connection.insert(
            "auth_api_key_location".into(),
            FieldValue::Text(self.auth_api_key_location.clone()),
        );

        let mut params = ValueMap::new();
        params.insert("method".into(), FieldValue::Text(self.method.clone()));
        let effective_url = if self.query_params.iter().any(|(k, _)| !k.trim().is_empty()) {
            strip_query_from_url(&self.url)
        } else {
            self.url.clone()
        };
        params.insert("url".into(), FieldValue::Text(effective_url));
        params.insert(
            "headers".into(),
            FieldValue::KeyValues(
                self.headers
                    .iter()
                    .map(|h| (h.key.clone(), h.value.clone()))
                    .collect(),
            ),
        );
        params.insert(
            "query_params".into(),
            FieldValue::KeyValues(self.query_params.clone()),
        );
        params.insert("body_type".into(), FieldValue::Text(self.body_type.clone()));
        params.insert("body".into(), FieldValue::Text(self.body_text.clone()));
        params.insert(
            "tests_script".into(),
            FieldValue::Text(self.tests_script.clone()),
        );

        PluginRequest {
            operation_id: "send".into(),
            connection,
            params,
        }
    }
}

pub fn split_url_parts(url: &str) -> (&str, &str, &str) {
    let (before_frag, frag) = match url.find('#') {
        Some(idx) => (&url[..idx], &url[idx..]),
        None => (url, ""),
    };
    let (base, query) = match before_frag.find('?') {
        Some(idx) => (&before_frag[..idx], &before_frag[idx..]),
        None => (before_frag, ""),
    };
    (base, query, frag)
}

fn parse_query_from_url(url: &str) -> Vec<(String, String)> {
    let before_frag = url.split_once('#').map_or(url, |(head, _)| head);
    let Some((_, query)) = before_frag.split_once('?') else {
        return Vec::new();
    };
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (percent_decode_query(k), percent_decode_query(v)),
            None => (percent_decode_query(part), String::new()),
        })
        .collect()
}

fn strip_query_from_url(url: &str) -> String {
    let (before_frag, frag) = match url.split_once('#') {
        Some((head, f)) => (head, Some(f)),
        None => (url, None),
    };
    let base = before_frag.split_once('?').map_or(before_frag, |(b, _)| b);
    match frag {
        Some(f) => format!("{base}#{f}"),
        None => base.to_string(),
    }
}

fn rebuild_url_with_query(
    current_url: &str,
    params: &[(String, String)],
    encode_url: bool,
) -> String {
    let (before_frag, frag) = match current_url.split_once('#') {
        Some((head, f)) => (head, Some(f)),
        None => (current_url, None),
    };
    let base = before_frag.split_once('?').map_or(before_frag, |(b, _)| b);
    let pairs: Vec<String> = params
        .iter()
        .filter(|(k, v)| !k.is_empty() || !v.is_empty())
        .map(|(k, v)| {
            let (ek, ev) = if encode_url {
                (percent_encode_query(k), percent_encode_query(v))
            } else {
                (k.clone(), v.clone())
            };
            if ev.is_empty() {
                ek
            } else {
                format!("{ek}={ev}")
            }
        })
        .collect();

    let mut out = base.to_string();
    if !pairs.is_empty() {
        out.push('?');
        out.push_str(&pairs.join("&"));
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

fn percent_decode_query(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode_query(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_params_sync_bidirectionally_with_url() {
        let mut editor = HttpTabState::default();
        editor.set_url("https://api.example.com/search?q=hello%20world&page=2&debug#top".into());
        assert_eq!(
            editor.query_params,
            vec![
                ("q".into(), "hello world".into()),
                ("page".into(), "2".into()),
                ("debug".into(), String::new()),
            ]
        );
        editor.query_params[0].1 = "new search".into();
        editor.sync_url_from_query();
        assert_eq!(
            editor.url,
            "https://api.example.com/search?q=new%20search&page=2&debug#top"
        );
        let request = editor.to_plugin_request();
        assert_eq!(
            request.params.get("url").and_then(FieldValue::as_str),
            Some("https://api.example.com/search#top")
        );
        assert_eq!(HttpTabState::from_plugin_request(&request).url, editor.url);
    }

    #[test]
    fn ui_definition_exports_http_view() {
        let def = ui_definition();
        assert_eq!(def.plugin_id, "sipa.http");
        assert_eq!(def.component_name(), "HttpPluginView");
        assert!(def.slint_source().contains("export component HttpPluginView"));
    }
}
