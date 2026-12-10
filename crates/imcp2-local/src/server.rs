//! The local MCP server: [`IcTools`] with the **deploy tools** beside it
//! ([`WithDeploy`], the handler the hosted server mounts too), wrapped in a
//! thin handler that adds the two **local-only login tools**. The login tools
//! cannot live in `imcp2-core` — they drive this binary's loopback listener
//! and browser opener, which core cannot call back into — so this wrapper
//! carries them in its own `#[tool_router]`, answers `tools/list` with the
//! merged list, dispatches `tools/call` to its own router first, and forwards
//! everything else to the inner handler verbatim. The hosted server contains
//! no login tool, so its surface stays login-free by construction (a
//! core-side test guards the boundary too).

use rmcp::handler::server::tool::ToolCallContext;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListResourcesResult,
    ListToolsResult, PaginatedRequestParams, ReadResourceRequestParams, ReadResourceResponse, Tool,
};
use rmcp::service::RequestContext;
use rmcp::{schemars, tool, tool_router, ErrorData as McpError, RoleServer, ServerHandler};

use crate::login::{BeginOutcome, Grant, LoginDriver, LoginStatus};
use imcp2_core::deploy::{IcDeployTools, WithDeploy};
use imcp2_core::IcTools;

pub struct LocalServer {
    tools: WithDeploy<IcTools>,
    login: LoginDriver,
    /// Whether the login flow will also try to open the browser itself —
    /// only phrasing: the link is always returned in-band.
    auto_open: bool,
}

/// Arguments of the `authenticate` tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct AuthenticateArgs {
    /// Start a fresh sign-in even when a session is already active — to switch
    /// accounts, raise the access level, or extend the grant. Default: an
    /// active session is reported instead of starting over.
    #[serde(default)]
    pub refresh: bool,
}

/// Structured output of `authenticate` and `auth_status`: one shape for the
/// whole sign-in lifecycle.
#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
pub struct AuthOutput {
    /// The sign-in state: `signed_in`, `pending` (a browser handshake is
    /// waiting to be finished), `expired`, or `signed_out`.
    pub status: String,
    /// The id.ai sign-in link to open, present while a handshake is pending.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The session principal, when signed in (or the principal whose session
    /// expired).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// The grant's access level, when signed in: `read-only` or `all`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
    /// Whole minutes until the grant expires, when signed in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_minutes: Option<u64>,
}

impl AuthOutput {
    fn signed_in(g: &Grant) -> Self {
        Self {
            status: "signed_in".into(),
            url: None,
            principal: g.principal.clone(),
            access: Some(access_word(g.permissions).into()),
            expires_in_minutes: Some(g.minutes_left()),
        }
    }

    fn pending(url: String) -> Self {
        Self {
            status: "pending".into(),
            url: Some(url),
            principal: None,
            access: None,
            expires_in_minutes: None,
        }
    }

    fn expired(g: &Grant) -> Self {
        Self {
            status: "expired".into(),
            url: None,
            principal: g.principal.clone(),
            access: None,
            expires_in_minutes: None,
        }
    }

    fn signed_out() -> Self {
        Self {
            status: "signed_out".into(),
            url: None,
            principal: None,
            access: None,
            expires_in_minutes: None,
        }
    }
}

/// The grant vocabulary (`"queries"`) rendered for humans and the structured
/// `access` field alike.
fn access_word(permissions: &str) -> &str {
    match permissions {
        "queries" => "read-only",
        other => other,
    }
}

/// Same contract as the core surface's result builder: the human-readable
/// text plus `structuredContent` conforming to the declared `outputSchema`
/// (attached only when it serializes to a JSON object, which [`AuthOutput`]
/// always does).
fn ok_structured<T: serde::Serialize>(text: String, value: &T) -> CallToolResult {
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.structured_content = match serde_json::to_value(value) {
        Ok(v @ serde_json::Value::Object(_)) => Some(v),
        _ => None,
    };
    result
}

/// Same panic-at-router-construction posture as the core surface: a
/// non-object output schema is a programming error. Generated as the core
/// surface's are, with rmcp's `schema_for_input`, for the reason given there.
fn schema_for_output<T: schemars::JsonSchema + std::any::Any>(
) -> std::sync::Arc<rmcp::model::JsonObject> {
    rmcp::handler::server::tool::schema_for_input::<T>().unwrap_or_else(|e| {
        panic!("output schema for `{}` must be object-rooted: {e}", std::any::type_name::<T>())
    })
}

fn signed_in_line(g: &Grant) -> String {
    let who = match &g.principal {
        Some(p) => format!(" as {p}"),
        None => String::new(),
    };
    format!(
        "Signed in{who} (access: {}; the grant expires in about {}).",
        access_word(g.permissions),
        human_minutes(g.minutes_left())
    )
}

/// "45 min" / "3 hours" / "12 days" — the II consent screen offers session
/// lengths from minutes to a month, so raw minutes would read like a counter.
fn human_minutes(mins: u64) -> String {
    if mins >= 48 * 60 {
        format!("{} days", mins / (24 * 60))
    } else if mins >= 120 {
        format!("{} hours", mins / 60)
    } else {
        format!("{mins} min")
    }
}

#[tool_router]
impl LocalServer {
    pub fn new(tools: IcTools, deploy: IcDeployTools, login: LoginDriver, auto_open: bool) -> Self {
        Self { tools: WithDeploy::new(tools, deploy), login, auto_open }
    }

    /// The deploy tools this server serves.
    #[cfg(test)]
    pub fn deploy(&self) -> &IcDeployTools {
        self.tools.deploy()
    }

    #[tool(
        description = "Return an id.ai sign-in link for the user to open, so tool calls can act as their Internet Identity, or report the session already active. Use this when a tool answers that it needs an authenticated session. It returns at once without waiting for the browser; auth_status, or retrying the original tool, confirms the result. Repeat calls during a pending sign-in return the same link.",
        annotations(
            title = "Sign in with Internet Identity",
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = true
        ),
        output_schema = schema_for_output::<AuthOutput>(),
    )]
    async fn authenticate(
        &self,
        Parameters(AuthenticateArgs { refresh }): Parameters<AuthenticateArgs>,
    ) -> Result<CallToolResult, McpError> {
        let (text, output) = match self.login.begin(refresh).await {
            Err(e) => {
                return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                    "Could not start the sign-in: {e}"
                ))]))
            }
            Ok(BeginOutcome::AlreadySignedIn(g)) => (
                format!(
                    "{} Pass refresh=true to sign in again (switch accounts or extend the session).",
                    signed_in_line(&g)
                ),
                AuthOutput::signed_in(&g),
            ),
            Ok(BeginOutcome::Pending { url, fresh }) => {
                let opener = if self.auto_open {
                    "I also asked the system to open it in your browser. "
                } else {
                    ""
                };
                let lead = if fresh {
                    "To sign in, open this Internet Identity link in your browser"
                } else {
                    "A sign-in is already waiting for you — open this Internet Identity link in your browser"
                };
                (
                    format!(
                        "{lead}:\n\n{url}\n\n{opener}The link is valid for 10 minutes. \
                         After you finish in the browser, call auth_status — or just retry \
                         the tool you wanted — to confirm the session."
                    ),
                    AuthOutput::pending(url),
                )
            }
        };
        Ok(ok_structured(text, &output))
    }

    #[tool(
        description = "Report this server's Internet Identity sign-in state: signed in, with the session principal, access level and time to expiry; pending, with the link to finish it; expired; or signed out.",
        annotations(
            title = "Check sign-in status",
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        ),
        output_schema = schema_for_output::<AuthOutput>(),
    )]
    async fn auth_status(&self) -> Result<CallToolResult, McpError> {
        let (text, output) = match self.login.status().await {
            LoginStatus::SignedIn(g) => (signed_in_line(&g), AuthOutput::signed_in(&g)),
            LoginStatus::Pending { url } => (
                format!(
                    "A sign-in is pending — waiting for the browser handshake to finish at:\n\n{url}"
                ),
                AuthOutput::pending(url),
            ),
            LoginStatus::Expired(g) => {
                let who = match &g.principal {
                    Some(p) => format!(" (was {p})"),
                    None => String::new(),
                };
                (
                    format!("The session expired{who}. Call authenticate to sign in again."),
                    AuthOutput::expired(&g),
                )
            }
            LoginStatus::SignedOut => (
                "Not signed in. Call authenticate to get a sign-in link.".to_string(),
                AuthOutput::signed_out(),
            ),
        };
        Ok(ok_structured(text, &output))
    }
}

impl ServerHandler for LocalServer {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        let mut info = self.tools.get_info();
        info.server_info.name = "imcp2-local".into();
        info.server_info.version = env!("CARGO_PKG_VERSION").into();
        // The core and deploy instructions apply verbatim; add how signing in
        // works here (the hosted server logs in via OAuth outside the tool
        // surface, so neither says anything about it).
        let inner = info.instructions.take().unwrap_or_default();
        info.instructions = Some(format!(
            "{inner}\n\n\
             SIGNING IN. On this local server the user signs in through `authenticate`, which \
             returns an id.ai link for them to open. Sessions are held in memory, so the user \
             signs in again after a restart, when the grant expires, or if they revoke it at \
             id.ai."
        ));
        info
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let mut result = self.tools.list_tools(request, context).await?;
        result.tools.extend(Self::tool_router().list_all());
        Ok(result)
    }

    /// The deploy tools' to answer: they are what declares logging.
    #[allow(deprecated)]
    async fn set_level(
        &self,
        request: rmcp::model::SetLevelRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.tools.set_level(request, context).await
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if Self::tool_router().has_route(&request.name) {
            let tcc = ToolCallContext::new(self, request, context);
            Self::tool_router().call(tcc).await
        } else {
            self.tools.call_tool(request, context).await
        }
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        Self::tool_router().get(name).cloned().or_else(|| self.tools.get_tool(name))
    }

    async fn list_resources(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        self.tools.list_resources(request, context).await
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        self.tools.read_resource(request, context).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::SessionSlot;
    use imcp2_core::{identities::Identities, IiInstance};
    use rmcp::ServiceExt;

    fn test_server() -> LocalServer {
        let agent =
            imcp2_core::Agent::builder().with_url(imcp2_core::IC_URL).build().expect("agent");
        let identities = Identities::new(IiInstance::prod().expect("prod II"), agent.clone());
        let slot = SessionSlot::new();
        let tools = IcTools::new(agent, identities.clone(), slot.resolver());
        let deploy = IcDeployTools::new(identities.clone(), slot.resolver());
        let login = crate::login::LoginDriver::new(identities, slot, /* auto_open */ false);
        LocalServer::new(tools, deploy, login, /* auto_open */ false)
    }

    // The server declares logging (a deploy without a progress token reports
    // its phases as log messages), so a client may set the level, and is
    // answered rather than told there is no such method. The deploy tools
    // log at `info` alone: a level above it turns their messages off, and
    // one at or below it turns them back on, for the connection.
    #[tokio::test]
    #[allow(deprecated)]
    async fn a_real_mcp_client_can_set_the_log_level() {
        use rmcp::model::{LoggingLevel, SetLevelRequestParams};
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = test_server().serve(server_io);
        let client = ().serve(client_io);
        let (server, client) = tokio::join!(server, client);
        let (server, client) = (server.expect("server up"), client.expect("client up"));
        let declared = client.peer_info().expect("initialized").capabilities.logging.is_some();
        assert!(declared, "logging is declared");
        let sends = || server.service().tools.sends_log_messages();
        assert!(sends(), "until the client says otherwise");

        for (level, sent) in [
            (LoggingLevel::Warning, false),
            (LoggingLevel::Info, true),
            (LoggingLevel::Error, false),
            (LoggingLevel::Debug, true),
        ] {
            client
                .set_level(SetLevelRequestParams::new(level))
                .await
                .unwrap_or_else(|e| panic!("logging/setLevel {level:?}: {e}"));
            assert_eq!(sends(), sent, "after {level:?}");
        }
    }

    // The wrapper's own router carries EXACTLY the two login tools — the rest
    // of the surface comes from IcTools by forwarding, never by duplication —
    // and both declare honest annotations (auth_status is the read-only one).
    #[test]
    fn the_wrapper_router_carries_exactly_the_login_tools() {
        let tools = LocalServer::tool_router().list_all();
        let mut names: Vec<&str> = tools.iter().map(|t| &*t.name).collect();
        names.sort_unstable();
        assert_eq!(names, ["auth_status", "authenticate"]);
        let ann = |n: &str| {
            tools
                .iter()
                .find(|t| &*t.name == n)
                .and_then(|t| t.annotations.clone())
                .unwrap_or_else(|| panic!("{n} must carry annotations"))
        };
        assert_eq!(ann("authenticate").read_only_hint, Some(false));
        assert_eq!(ann("authenticate").destructive_hint, Some(false));
        assert_eq!(ann("auth_status").read_only_hint, Some(true));
        let auth = tools.iter().find(|t| &*t.name == "authenticate").unwrap();
        let schema = serde_json::to_value(&auth.input_schema).unwrap();
        assert!(
            schema["properties"]["refresh"].is_object(),
            "authenticate must declare its refresh flag: {schema}"
        );
        // The merged surface keeps the core contract: every tool declares an
        // object-rooted outputSchema (the core suite enforces it for the core
        // tools; this enforces it for the two added here).
        for t in &tools {
            let schema = t
                .output_schema
                .as_ref()
                .unwrap_or_else(|| panic!("{} must declare an outputSchema", t.name));
            assert_eq!(
                serde_json::to_value(schema).unwrap()["type"],
                "object",
                "{}'s outputSchema must be object-rooted",
                t.name
            );
        }
    }

    // The login tools' outputSchemas follow core's rule (see its test of the
    // same probe), generated here by a helper of their own.
    #[test]
    fn output_schemas_require_only_what_a_reply_cannot_do_without() {
        /// The probe's own doc comment.
        #[derive(serde::Serialize, schemars::JsonSchema)]
        struct Probe {
            /// Always there.
            always: String,
            maybe: Option<String>,
            #[serde(default)]
            defaulted: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            skipped: Option<u8>,
        }
        let schema = serde_json::Value::Object((*schema_for_output::<Probe>()).clone());
        assert_eq!(
            schema,
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "always": { "description": "Always there.", "type": "string" },
                    "maybe": { "type": ["string", "null"] },
                    "defaulted": { "default": false, "type": "boolean" },
                    "skipped": {
                        "format": "uint8",
                        "maximum": 255,
                        "minimum": 0,
                        "type": ["integer", "null"]
                    }
                },
                "required": ["always"]
            })
        );
    }

    // Expiry phrasing across the II consent screen's range (minutes → a month):
    // never a raw five-digit minute counter.
    #[test]
    fn expiry_is_reported_in_human_units() {
        assert_eq!(super::human_minutes(45), "45 min");
        assert_eq!(super::human_minutes(180), "3 hours");
        assert_eq!(super::human_minutes(30 * 24 * 60), "30 days");
    }

    // What a client reads off the pipe, taken as lines of JSON rather than
    // through rmcp's own client, which would change along with the server
    // and so not see a change: one message a line, a handshake that names
    // this server and echoes the version asked for, and the envelope of each
    // reply.
    #[tokio::test]
    async fn a_client_reads_the_replies_it_knows_off_the_pipe() {
        use serde_json::{json, Value};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        fn keys(value: &Value) -> Vec<&str> {
            let mut keys: Vec<&str> =
                value.as_object().unwrap().keys().map(|k| k.as_str()).collect();
            keys.sort_unstable();
            keys
        }
        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let serving = tokio::spawn(async move {
            let server = test_server().serve(server_io).await.expect("server up");
            let _ = server.waiting().await;
        });
        let (read, mut write) = tokio::io::split(client_io);
        let mut lines = BufReader::new(read).lines();
        let mut replies = Vec::new();
        for message in [
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "0" },
            } }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "get_canister_candid", "arguments": {},
            } }),
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                "name": "no_such_tool", "arguments": {},
            } }),
            json!({ "jsonrpc": "2.0", "id": 5, "method": "ping", "params": {} }),
        ] {
            write.write_all(format!("{message}\n").as_bytes()).await.unwrap();
            if message.get("id").is_none() {
                continue;
            }
            let line = tokio::time::timeout(std::time::Duration::from_secs(20), lines.next_line())
                .await
                .expect("answered")
                .unwrap()
                .expect("a line");
            let reply: Value = serde_json::from_str(&line).expect("one message a line");
            assert_eq!(reply["id"], message["id"], "{reply}");
            replies.push(reply);
        }
        let [handshake, listed, refused, unknown, pong] = &replies[..] else {
            panic!("five replies: {replies:?}");
        };
        assert_eq!(keys(handshake), ["id", "jsonrpc", "result"]);
        let result = &handshake["result"];
        assert_eq!(keys(result), ["capabilities", "instructions", "protocolVersion", "serverInfo"]);
        assert_eq!(result["protocolVersion"], "2025-06-18");
        assert_eq!(result["capabilities"], json!({ "logging": {}, "resources": {}, "tools": {} }));
        assert_eq!(
            result["serverInfo"],
            json!({ "name": "imcp2-local", "version": env!("CARGO_PKG_VERSION") })
        );
        assert_eq!(keys(listed), ["id", "jsonrpc", "result"]);
        assert_eq!(keys(&listed["result"]), ["tools"]);
        for tool in listed["result"]["tools"].as_array().unwrap() {
            assert_eq!(
                keys(tool),
                ["annotations", "description", "inputSchema", "name", "outputSchema"],
                "{}",
                tool["name"]
            );
        }
        assert_eq!(
            refused["result"],
            json!({
                "content": [{
                    "type": "text",
                    "text": "failed to deserialize parameters: missing field `canister_id`",
                }],
                "isError": true,
            })
        );
        assert_eq!(keys(unknown), ["error", "id", "jsonrpc"]);
        assert_eq!(unknown["error"], json!({ "code": -32602, "message": "tool not found" }));
        assert_eq!(pong["result"], json!({}));
        drop(write);
        drop(lines);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), serving).await;
    }

    // A REAL MCP round-trip over an in-process duplex pipe (the same
    // byte-stream shape stdio serves): initialize; tools/list is the merged
    // surface (the 10 served core tools + the 2 login tools + the deploy tool);
    // tools/call dispatches login tools to the wrapper, the deploy tool to its
    // router, and everything else to IcTools; the login
    // lifecycle (signed out → link → pending) runs through the MCP layer —
    // all with no network and no browser.
    #[tokio::test]
    async fn a_real_mcp_client_sees_the_merged_surface_and_the_login_flow() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let local = test_server();
        let deploy_tools = local.deploy().clone();
        let server = local.serve(server_io);
        let client = ().serve(client_io);
        let (server, client) = tokio::join!(server, client);
        let server = server.expect("server up");
        let client = client.expect("client up");

        // The server identifies as imcp2-local and teaches the login flow in
        // its instructions, on top of core's own text.
        let info = client.peer_info().expect("initialized");
        assert_eq!(info.server_info.as_ref().expect("serverInfo").name, "imcp2-local");
        let instructions = info.instructions.as_deref().unwrap_or_default();
        assert!(instructions.contains("SIGNING IN"), "login guidance must be taught");
        assert!(instructions.contains("textual Candid"), "core guidance must survive the merge");
        // Where core says nothing here deploys, this server says how it does,
        // without the principal it signs as or how many deploys it runs.
        assert!(instructions.contains("DEPLOYING. `icp_deploy` deploys"), "{instructions}");
        assert!(instructions.contains("`bundle_path`"), "{instructions}");
        // A Cloud Engine is reached by the same tool and differs only in
        // `subnet`; a client that reads the instructions and nothing else
        // still has to learn that from them.
        assert!(instructions.contains("Cloud Engine"), "{instructions}");
        assert!(instructions.contains("subnet id as `subnet`"), "{instructions}");
        // Omitting `subnet` is not the same as buying. The deploy follows
        // ONE mapped canister, the first by name, so a mapping wholly on an
        // engine keeps the new canisters there while one that straddles
        // subnets can still bill the user; only with nothing mapped does it
        // fall through to a random subnet. Said as "creates from the user's
        // balance" full stop, this paragraph would teach the one model the
        // tool description exists to correct, and it is read first. Said as
        // "the subnet the mapped canisters are on", it would promise an
        // engine a straddling mapping does not deliver.
        assert!(instructions.contains("whose name sorts first"), "{instructions}");
        assert!(instructions.contains("straddles subnets"), "{instructions}");
        assert!(instructions.contains("picks at random"), "{instructions}");
        assert!(
            !instructions.contains("creating new canisters from the user's cycles balance"),
            "{instructions}"
        );
        for gone in ["no tool here", "exception", "cli.id.ai", "icp identity", "at a time"] {
            assert!(!instructions.contains(gone), "`{gone}` in: {instructions}");
        }

        let tools = client.list_all_tools().await.expect("tools/list");
        assert_eq!(
            tools.len(),
            13,
            "10 served core tools + authenticate + auth_status + icp_deploy"
        );
        for expected in
            ["get_canister_candid", "canister_query", "authenticate", "auth_status", "icp_deploy"]
        {
            assert!(tools.iter().any(|t| &*t.name == expected), "missing {expected}");
        }

        let call = |name: &'static str, args: Option<serde_json::Value>| {
            let client = &client;
            async move {
                let mut params = rmcp::model::CallToolRequestParams::new(name);
                params.arguments = args.map(|v| v.as_object().expect("object args").clone());
                let result = client.call_tool(params).await.expect("tools/call");
                let text = result
                    .content
                    .iter()
                    .flat_map(|c| c.as_text().map(|t| t.text.clone()))
                    .collect::<Vec<_>>()
                    .join("\n");
                let structured = result.structured_content.clone();
                (result.is_error.unwrap_or(false), text, structured)
            }
        };

        // Login lifecycle through the MCP layer — text for humans, structured
        // content (per the declared outputSchema) for typed consumers.
        let (is_error, text, structured) = call("auth_status", None).await;
        assert!(!is_error, "{text}");
        assert!(text.contains("Not signed in"), "{text}");
        assert_eq!(structured.expect("structuredContent")["status"], "signed_out");

        let (is_error, text, structured) = call("authenticate", Some(serde_json::json!({}))).await;
        assert!(!is_error, "{text}");
        assert!(text.contains("https://id.ai/mcp#callback="), "{text}");
        let structured = structured.expect("structuredContent");
        assert_eq!(structured["status"], "pending");
        assert!(
            structured["url"].as_str().is_some_and(|u| u.starts_with("https://id.ai/mcp#")),
            "{structured}"
        );

        let (is_error, text, structured) = call("auth_status", None).await;
        assert!(!is_error, "{text}");
        assert!(text.contains("sign-in is pending"), "{text}");
        assert_eq!(structured.expect("structuredContent")["status"], "pending");

        // Forwarding: a core tool answers through the wrapper (its own error
        // path, so no network is touched).
        let (is_error, text, _) = call(
            "get_canister_candid",
            Some(serde_json::json!({ "canister_id": "not-a-canister" })),
        )
        .await;
        assert!(is_error, "an invalid canister id is a tool error");
        assert!(text.contains("invalid canister id"), "{text}");

        // The deploy tools dispatch to their own router through the wrapper:
        // signed out, `icp_deploy` refuses before reading the bundle
        // (the path named here does not exist, and must not be reached for)
        // or touching the network.
        let (is_error, text, _) = call(
            "icp_deploy",
            Some(serde_json::json!({
                "bundle_path": "/nonexistent/bundle.tar.gz",
                "environment": "ic"
            })),
        )
        .await;
        assert!(is_error, "a deploy without a session is a tool error");
        assert!(text.contains("authenticated session"), "{text}");

        // While a deploy runs, a second is refused before anything else —
        // before even the session check — so two cannot create two sets of
        // canisters from one stale mapping.
        let busy = deploy_tools.claim().expect("no deploy is running");
        let (is_error, text, _) = call(
            "icp_deploy",
            Some(serde_json::json!({
                "bundle_path": "/nonexistent/bundle.tar.gz",
                "environment": "ic"
            })),
        )
        .await;
        assert!(is_error, "a second deploy is a tool error");
        assert!(text.contains("already running"), "{text}");
        drop(busy);
        let (_, text, _) = call(
            "icp_deploy",
            Some(serde_json::json!({
                "bundle_path": "/nonexistent/bundle.tar.gz",
                "environment": "ic"
            })),
        )
        .await;
        assert!(text.contains("authenticated session"), "released: {text}");

        // A tool this server does not serve (here, one it used to define)
        // fails with the router's standard "tool not found" error (the
        // invalid-params shape any unknown tool name gets), rather than
        // dying some other way: a disconnect or a different error must not
        // pass this regression.
        let mut params = rmcp::model::CallToolRequestParams::new("icp_get_skill");
        params.arguments = serde_json::json!({ "name": "writing-motoko" }).as_object().cloned();
        let err =
            client.call_tool(params).await.expect_err("an unserved tool must not be callable");
        match err {
            rmcp::ServiceError::McpError(e) => {
                assert_eq!(e.code, rmcp::model::ErrorCode::INVALID_PARAMS, "{e:?}");
                assert!(e.message.contains("tool not found"), "{e:?}");
            }
            other => panic!("expected the router's tool-not-found error, got {other:?}"),
        }

        client.cancel().await.expect("client shutdown");
        server.cancel().await.expect("server shutdown");
    }

    // The resource surface over the same real MCP round-trip: every URI the
    // server advertises is readable through the handler, and an unknown one
    // fails as not-found rather than as something else. The bundle's own test
    // (imcp2-core, skills.rs) checks the documents and rebuilds the URIs from
    // the same tables, so it stays green if the handler is miswired — this is
    // the test that would not. No network: every resource is compiled in.
    #[tokio::test]
    async fn a_real_mcp_client_can_read_every_advertised_resource() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = test_server().serve(server_io);
        let client = ().serve(client_io);
        let (server, client) = tokio::join!(server, client);
        let (server, client) = (server.expect("server up"), client.expect("client up"));

        // The deploy skill joins the first page only: a client that follows a
        // cursor must not meet it again.
        let mut page = rmcp::model::PaginatedRequestParams::default();
        page.cursor = Some("next".into());
        let later = client.list_resources(Some(page)).await.expect("resources/list with a cursor");
        assert!(
            !later.resources.iter().any(|r| r.uri == "skill://deploy-with-mcp"),
            "the deploy skill must not repeat on a later page"
        );

        let resources = client.list_all_resources().await.expect("resources/list");
        let skills: Vec<String> =
            resources.iter().map(|r| r.uri.clone()).filter(|u| u.starts_with("skill://")).collect();
        assert_eq!(
            skills.len(),
            imcp2_core::skills::BUNDLED_SKILLS.len()
                + imcp2_core::skills::BUNDLED_SKILL_REFERENCES.len()
                + 1,
            "every bundled document, plus this server's deploy skill, must be advertised: {skills:?}"
        );
        assert!(
            skills.iter().any(|u| u == "skill://deploy-with-mcp"),
            "the deploy skill is advertised: {skills:?}"
        );

        for uri in &skills {
            let read = client
                .read_resource(rmcp::model::ReadResourceRequestParams::new(uri.clone()))
                .await
                .unwrap_or_else(|e| panic!("advertised {uri} must be readable: {e}"));
            let text = read
                .contents
                .iter()
                .filter_map(|c| match c {
                    rmcp::model::ResourceContents::TextResourceContents { text, .. } => {
                        Some(text.as_str())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("");
            assert!(!text.trim().is_empty(), "{uri} served an empty document");
        }

        // Spot-check that a document arrives whole, and that a companion is
        // reachable at the child URI its parent's links point at.
        let one = |uri: &str| {
            let client = &client;
            let uri = uri.to_string();
            async move {
                let read = client
                    .read_resource(rmcp::model::ReadResourceRequestParams::new(uri.clone()))
                    .await
                    .unwrap_or_else(|e| panic!("{uri}: {e}"));
                match &read.contents[0] {
                    rmcp::model::ResourceContents::TextResourceContents { text, .. } => {
                        text.clone()
                    }
                    other => panic!("{uri} served non-text contents: {other:?}"),
                }
            }
        };
        let motoko = one("skill://writing-motoko").await;
        assert!(
            motoko.contains("skill://writing-motoko/references/api-reference.md"),
            "{motoko:.400}"
        );
        let api_reference = one("skill://writing-motoko/references/api-reference.md").await;
        assert!(!api_reference.trim().is_empty());

        // This server's own skill arrives whole through the same surface, and
        // names the tool it teaches — which only this server lists.
        let deploy = one("skill://deploy-with-mcp").await;
        assert_eq!(deploy, imcp2_core::deploy::DEPLOY_SKILL_MD);
        assert!(deploy.contains("icp_deploy"), "{deploy:.400}");

        // An unknown skill, and an unknown companion of a real skill, are both
        // resource-not-found — not a panic, a disconnect, or a silent empty.
        for missing in ["skill://no-such-skill", "skill://writing-motoko/references/no-such.md"] {
            let err = client
                .read_resource(rmcp::model::ReadResourceRequestParams::new(missing))
                .await
                .expect_err("unknown resources must fail");
            match err {
                rmcp::ServiceError::McpError(e) => {
                    assert_eq!(e.code, rmcp::model::ErrorCode::RESOURCE_NOT_FOUND, "{e:?}");
                }
                other => panic!("expected resource_not_found for {missing}, got {other:?}"),
            }
        }

        client.cancel().await.expect("client shutdown");
        server.cancel().await.expect("server shutdown");
    }
}
