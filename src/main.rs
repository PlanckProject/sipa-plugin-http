use sipa_plugin_http::HttpPlugin;

#[tokio::main]
async fn main() -> Result<(), sipa_plugin_sdk::PluginError> {
    sipa_plugin_sdk::serve_stdio(HttpPlugin::new()).await
}
