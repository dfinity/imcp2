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

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[allow(deprecated)]
use rmcp::model::SetLevelRequestParams;
use rmcp::{
    handler::server::tool::ToolCallContext,
    model::{
        CallToolRequestParams, CallToolResult, ListResourcesResult, ListToolsResult,
        PaginatedRequestParams, ReadResourceRequestParams, ReadResourceResult, Resource,
        ResourceContents, ServerInfo, Tool,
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
             questions\" session. The deploy runs on the server, and a call answers within \
             about half a minute: while it answers `in_progress`, call it again with exactly \
             the same arguments, which follows the same deploy instead of starting a \
             second one. Do the same after a call that timed out or was cut off: it did not stop \
             the deploy. The final answer returns `canister_ids`, the app's development \
             metadata: write it \
             unchanged to the project's `.icp/data/mappings/<environment>.ids.json` and pass \
             that file's content back on the next deploy, or the next deploy creates new \
             canisters. The resource \
             `skill://deploy-with-mcp` has the full steps."
        )
    }
}

impl<H: ServerHandler> ServerHandler for WithDeploy<H> {
    fn get_info(&self) -> ServerInfo {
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
    ) -> Result<CallToolResult, McpError> {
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
    ) -> Result<ReadResourceResult, McpError> {
        if let Some(md) = request.uri.strip_prefix("skill://").and_then(skill_document) {
            return Ok(ReadResourceResult::new(vec![ResourceContents::text(md, request.uri)]));
        }
        self.inner.read_resource(request, context).await
    }
}
