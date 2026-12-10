//! The handler a server mounts to serve the deploy tools next to its own: an
//! inner [`ServerHandler`] (the core surface, or a wrapper of it) plus
//! [`IcDeployTools`], answering `tools/list` with the merged list, dispatching
//! `tools/call` to the deploy router first and the inner handler otherwise,
//! listing and reading the deploy skill next to the inner resources, and
//! putting, where the inner instructions say that nothing here deploys, the
//! paragraph that says how deploying works.
//!
//! Both servers compose this: the local one around its login tools, the
//! hosted one around the core surface. What differs between them in what an
//! agent does — how the bundle reaches the server — the deploy tools know
//! themselves, so the paragraph reads from them.

use std::{
    borrow::Cow,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

#[allow(deprecated)]
use rmcp::model::SetLevelRequestParams;
use rmcp::{
    handler::server::tool::ToolCallContext,
    model::{
        CallToolRequestParams, CallToolResponse, ListResourcesResult, ListToolsResult,
        PaginatedRequestParams, ProtocolVersion, ReadResourceRequestParams, ReadResourceResponse,
        ReadResourceResult, Resource, ResourceContents, ServerConfig, Tool,
    },
    service::RequestContext,
    ErrorData as McpError, RoleServer, ServerHandler,
};

use crate::deploy::{
    skill_document, wants_info, IcDeployTools, LogMessages, DEPLOY_SKILL_NAME, DEPLOY_SKILL_TITLE,
};

/// An inner handler with the deploy tools served beside it.
pub struct WithDeploy<H> {
    inner: H,
    deploy: IcDeployTools,
    /// Whether the client takes the log messages a deploy's progress falls
    /// back on (see [`Self::sends_log_messages`]). Shared with the deploy
    /// calls running, which read it for each line they send.
    log_messages: Arc<AtomicBool>,
}

impl<H: ServerHandler> WithDeploy<H> {
    pub fn new(inner: H, deploy: IcDeployTools) -> Self {
        Self { inner, deploy, log_messages: Arc::new(AtomicBool::new(true)) }
    }

    /// Whether a deploy sent no progress token reports its phases as log
    /// messages: it does until the client asks, with `logging/setLevel`, for
    /// messages from a level above theirs (`info`) only.
    ///
    /// The level is this handler's, so it lasts as long as the handler does:
    /// the connection, on a server that keeps one (stdio), where it holds
    /// from the moment it is set, for a deploy already running too. A
    /// stateless HTTP server makes a handler for each request, so a level
    /// set there is accepted and applies to no other call.
    pub fn sends_log_messages(&self) -> bool {
        self.log_messages.load(Ordering::Relaxed)
    }

    pub fn inner(&self) -> &H {
        &self.inner
    }

    pub fn deploy(&self) -> &IcDeployTools {
        &self.deploy
    }

    /// The deploy tool of that name, when this server lists one (see
    /// [`IcDeployTools::tools`]).
    fn deploy_tool(&self, name: &str) -> Option<Tool> {
        self.deploy.tools().into_iter().find(|t| &*t.name == name)
    }

    /// The paragraph on deploying: short, since every client reads it, and
    /// saying nothing of whose principal signs or of how many deploys run at
    /// once, which no agent acts on (a server that is full says so when asked).
    fn deploying(&self) -> String {
        let bundle = if self.deploy.has_uploads() {
            "Upload the bundle first: `icp_deploy_upload` returns the curl command, and the \
             upload id it prints goes in `bundle_upload`."
        } else {
            "Pass the bundle's absolute path as `bundle_path`."
        };
        format!(
            "DEPLOYING. `icp_deploy` deploys an icp project bundle (`icp project bundle \
             --output <file>`, built in the user's environment) to the Internet Computer, \
             creating the canisters it has no id for and upgrading those named in \
             `canister_ids`. To deploy to a Cloud Engine, pass the engine's subnet id as \
             `subnet`: the engine creates the canisters itself, free and holding 0 cycles, \
             instead of buying them from the user's cycles balance. Pass it on every deploy of \
             that app. Omitted, the deploy creates on the subnet of ONE mapped canister — the \
             one whose name sorts first — so a mapping wholly on an engine keeps the new \
             canisters there, while one that straddles subnets can put them on a public subnet \
             and bill the user; with nothing mapped either, it creates on a subnet the protocol \
             picks at random and the user pays for each. \
             {bundle} It needs an \"Actions & \
             questions\" session and lasts as long as the deploy; send a progressToken to see \
             each phase. It returns `canister_ids`, the app's development metadata: write it \
             unchanged to the project's `.icp/data/mappings/<environment>.ids.json` and pass \
             that file's content back on the next deploy, or the next deploy creates new \
             canisters. The resource \
             `skill://deploy-with-mcp` has the full steps."
        )
    }
}

impl<H: ServerHandler> ServerHandler for WithDeploy<H> {
    fn get_info(&self) -> ServerConfig {
        let mut info = self.inner.get_info();
        // A running deploy reports each phase mid-call: as progress when the
        // request carried a token, else as a logging message, which a client
        // only expects from a server that declares it. Declaring it is also
        // taking `logging/setLevel`: see `set_level`.
        info.capabilities.logging = Some(Default::default());
        // The inner surface closes by saying it deploys nothing; here that
        // paragraph gives way to the one on how deploying works.
        let inner = info.instructions.take().unwrap_or_default();
        let inner = inner.replace(crate::DEPLOYS_ELSEWHERE, "");
        info.instructions = Some(format!("{}\n\n{}", inner.trim_end(), self.deploying()));
        info
    }

    /// The inner handler's: the deploy tools are served beside it, in the
    /// protocol revisions it serves. rmcp reads this list for what discovery
    /// advertises, for the revision an `initialize` may settle on and for
    /// the revision a request may name, so rmcp's default here, every
    /// revision it knows, would take clients the inner handler cannot serve.
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        self.inner.supported_protocol_versions()
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let mut result = self.inner.list_tools(request, context).await?;
        result.tools.extend(self.deploy.tools());
        Ok(result)
    }

    /// The log level the client asks for: the capability [`Self::get_info`]
    /// declares is the client's leave to send this. The deploy tools log at
    /// one level, `info`, so what the level decides is whether they log.
    // MCP logging is deprecated (SEP-2577) but is what a deploy's progress
    // falls back on for a client that sends no progress token.
    #[allow(deprecated)]
    async fn set_level(
        &self,
        request: SetLevelRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), McpError> {
        self.log_messages.store(wants_info(request.level), Ordering::Relaxed);
        Ok(())
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        mut context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if self.deploy_tool(&request.name).is_some() {
            context.extensions.insert(LogMessages(self.log_messages.clone()));
            let tcc = ToolCallContext::new(&self.deploy, request, context);
            IcDeployTools::tool_router().call(tcc).await
        } else {
            self.inner.call_tool(request, context).await
        }
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.deploy_tool(name).or_else(|| self.inner.get_tool(name))
    }

    async fn list_resources(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let first_page = request.as_ref().and_then(|r| r.cursor.as_ref()).is_none();
        let mut result = self.inner.list_resources(request, context).await?;
        // The one skill the deploy tools add, next to the inner skills. Core
        // lists everything on one page today; should it ever page, the skill
        // belongs on the first page alone, not on every one.
        if first_page {
            result.resources.push(Resource::new(
                format!("skill://{DEPLOY_SKILL_NAME}"),
                format!("IC skill: {DEPLOY_SKILL_TITLE}"),
            ));
        }
        Ok(result)
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        if let Some(md) = request.uri.strip_prefix("skill://").and_then(skill_document) {
            return Ok(
                ReadResourceResult::new(vec![ResourceContents::text(md, request.uri)]).into()
            );
        }
        self.inner.read_resource(request, context).await
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rmcp::ServiceExt;
    use serde_json::{json, Value};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;

    /// The revisions [`Narrow`] serves: two of those rmcp knows.
    const NARROW: &[ProtocolVersion] =
        &[ProtocolVersion::V_2025_03_26, ProtocolVersion::V_2025_06_18];

    /// An inner handler that serves fewer protocol revisions than rmcp knows,
    /// and no tools of its own.
    struct Narrow;

    impl ServerHandler for Narrow {
        fn get_info(&self) -> ServerConfig {
            ServerConfig::default()
        }

        fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
            Cow::Borrowed(NARROW)
        }

        async fn list_tools(
            &self,
            _request: Option<PaginatedRequestParams>,
            _context: RequestContext<RoleServer>,
        ) -> Result<ListToolsResult, McpError> {
            Ok(ListToolsResult::default())
        }
    }

    fn deploy_tools() -> IcDeployTools {
        let agent = crate::Agent::builder().with_url(crate::IC_URL).build().expect("agent");
        let identities =
            crate::identities::Identities::new(crate::IiInstance::prod().expect("prod II"), agent);
        IcDeployTools::new(identities, Arc::new(|_: &_| None))
    }

    /// What `handler`, served on a pipe the way stdio serves it, answers each
    /// of `messages` that has an id, read off the pipe as lines of JSON.
    async fn answers(handler: impl ServerHandler, messages: &[Value]) -> Vec<Value> {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let serving = tokio::spawn(async move {
            if let Ok(server) = handler.serve(server).await {
                let _ = server.waiting().await;
            }
        });
        let (read, mut write) = tokio::io::split(client);
        let mut lines = BufReader::new(read).lines();
        let mut answers = Vec::new();
        for message in messages {
            write.write_all(format!("{message}\n").as_bytes()).await.unwrap();
            if message.get("id").is_none() {
                continue;
            }
            let line = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
                .await
                .expect("answered")
                .unwrap()
                .expect("a line");
            answers.push(serde_json::from_str(&line).expect("one message a line"));
        }
        drop((write, lines));
        let _ = tokio::time::timeout(Duration::from_secs(5), serving).await;
        answers
    }

    /// The request `_meta` a client of the per-request lifecycle sends,
    /// naming `version`.
    fn meta(version: &str) -> Value {
        json!({
            "io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "0" },
        })
    }

    fn initialize(version: &str) -> Value {
        json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "0" },
        } })
    }

    /// The deploy tools are served in the protocol revisions the inner
    /// handler serves, not in every revision rmcp knows. rmcp reads that list
    /// for what discovery advertises, for the revision an `initialize` may
    /// settle on and for the revision a request may name, so a wrapper that
    /// kept rmcp's default would take clients the inner handler cannot serve.
    #[tokio::test]
    async fn the_deploy_tools_serve_the_revisions_the_inner_handler_does() {
        assert_eq!(WithDeploy::new(Narrow, deploy_tools()).supported_protocol_versions(), NARROW);

        // Discovery advertises the inner handler's revisions, and an
        // `initialize` naming one it does not serve settles on the newest
        // one it does, whether the one named is newer or older.
        let discover = json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover",
            "params": { "_meta": meta("2025-06-18") } });
        let answered =
            answers(WithDeploy::new(Narrow, deploy_tools()), &[discover, initialize("2025-11-25")])
                .await;
        let [discovered, settled] = &answered[..] else { panic!("two answers: {answered:?}") };
        assert_eq!(
            discovered["result"]["supportedVersions"],
            json!(["2025-03-26", "2025-06-18"]),
            "{discovered}"
        );
        assert_eq!(settled["result"]["protocolVersion"], "2025-06-18", "{settled}");
        let answered =
            answers(WithDeploy::new(Narrow, deploy_tools()), &[initialize("2024-11-05")]).await;
        assert_eq!(answered[0]["result"]["protocolVersion"], "2025-06-18", "{answered:?}");

        // A request that names a revision the inner handler does not serve
        // is refused, with the revisions it does.
        let listed = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list",
            "params": { "_meta": meta("2025-11-25") } });
        let answered = answers(WithDeploy::new(Narrow, deploy_tools()), &[listed]).await;
        let refused = &answered[0]["error"];
        assert_eq!(refused["code"], -32022, "{answered:?}");
        assert_eq!(refused["data"]["supported"], json!(["2025-03-26", "2025-06-18"]), "{refused}");
    }
}
