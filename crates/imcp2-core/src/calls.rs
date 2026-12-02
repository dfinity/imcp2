//! The direct canister-call layer: `get_canister_candid` (read a canister's Candid
//! interface), `get_canister_oql_schema` (its OQL entity/field catalogue),
//! `canister_query` (a read: a Candid query method OR an OQL query), and
//! `canister_update_call` (invoke an update method). The LLM only ever deals with
//! textual Candid — the binary encoding/decoding against a method's declared types
//! happens here, and the `.did` interface is resolved from the canister's own
//! `candid:service` metadata (or, for a query, a caller-supplied definition; an
//! update call needs the published one).
//!
//! The `#[tool]` entry points live on `IcTools` in `main.rs` (they need the
//! agent, identities, and request context); this module owns their argument and
//! output types plus the pure encode/decode/call helpers they delegate to.

use candid::{
    types::value::{IDLArgs, IDLField, IDLValue},
    types::{FieldDoc, Function, Label, Type, TypeDoc, TypeEnv, TypeInner},
    Principal,
};
use candid_parser::syntax::{Binding, Dec, IDLProg, IDLType};
use ic_agent::{Agent, AgentError};
// rmcp re-exports schemars 1.x; the `#[tool]` output-schema machinery requires
// THAT version's `JsonSchema`, so derive the MCP types against it.
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// ===========================================================================
// MCP-facing argument and output types (textual in, textual out — the LLM
// never touches binary Candid).
// ===========================================================================

/// Arguments for `get_canister_candid`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct GetCandidArgs {
    /// Canister principal, e.g. "ryjl3-tyaaa-aaaaa-aaaba-cai" (the ICP ledger).
    pub canister_id: String,
    /// The website URL of the app that owns `canister_id`, which open_app returns.
    /// A read is made only from a canister that app declares in its
    /// service-discoverability manifest at `/.well-known/ic-architecture`, read from
    /// this origin. Omitted, `derivation_origin` is used as that origin instead.
    #[serde(default)]
    pub app_url: Option<String>,
    /// The app's derivation origin, from open_app, used ONLY to locate the manifest
    /// when no `app_url` is given — an app that pins a custom derivation origin
    /// serves its manifest at its website instead, so prefer `app_url`. The
    /// interface read itself is anonymous: this call acts as no identity.
    #[serde(default, alias = "domain")]
    pub derivation_origin: Option<String>,
    /// Return only these methods: each one's signature plus every type definition
    /// it uses, transitively, with the interface's own comments on them — a small
    /// valid `.did` restricted to them. Take the names from the guide
    /// get_canister_api_doc returns. A selection that comes to more than 5 KB is
    /// refused with the list of every method the service declares, so ask for
    /// fewer at a time; a single method is always answered, with its comments
    /// stripped if that is what it takes. A name the service does not declare is
    /// an error listing the declared names, and an empty list is refused rather
    /// than read as no restriction. Omitted, the complete interface is returned
    /// when it keeps to the limit; a larger one is refused with the list of every
    /// method it declares, so pass `methods`.
    #[serde(default)]
    pub methods: Option<Vec<String>>,
}

/// Output of `get_canister_candid`. Carries the interface text as `candid`,
/// because clients that read the structured content show the model nothing
/// else. A reply is kept to 5 KB, except for the two renderings that cannot be
/// cut further: an interface that could not be parsed, and the one method asked
/// for when it is over the limit even without its comments — or has none to
/// strip. Those are carried whole here too, since a client that reads only this
/// object has no other way to get the interface.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct GetCandidOutput {
    /// The canister whose interface was read.
    pub canister_id: String,
    /// The Candid (`.did`) interface text: the complete interface, or one
    /// restricted to `methods`.
    pub candid: String,
    /// The methods the interface text is restricted to, sorted by name (the
    /// order Candid keeps a service's methods in). Absent when the text is the
    /// complete interface.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    /// Byte length of the interface text, comments included.
    pub bytes: usize,
    /// True when the interface text is a best effort: the one method asked for
    /// came to more than the 5 KB limit with its comments, so they were stripped
    /// and the signature and type definitions are returned without them. False
    /// when the text carries every comment the interface has for it — always
    /// for the complete interface, and for the one method asked for when it is
    /// over the limit with no comment to strip, which comes back whole (see
    /// `bytes`).
    pub best_effort: bool,
    /// True when the canister declares an OQL query surface. Reads then go through
    /// get_canister_oql_schema and canister_query's `oql` argument, and this server refuses
    /// a Candid `method` query on the canister — unless the surface does not model that
    /// method's data, which is common for reads that are not records (the caller's own
    /// role, logs, metrics): those run as a Candid query with canister_query's
    /// `not_in_oql: true`. `schema` and `execute` are always read through the OQL tools.
    /// Update calls are unaffected.
    pub oql: bool,
    /// True when the canister declares the method get_canister_api_doc reads. It reports the
    /// declaration, so that call can still come back without a doc.
    pub api_doc_available: bool,
    /// The app origin whose service-discoverability manifest DECLARES this
    /// canister — the app whose published manifest authorized this read. Always
    /// present on a successful call: without a declaration the read is refused.
    pub declared_by: String,
    /// The well-known path that declaration was read from. Always
    /// `/.well-known/ic-architecture`, echoed so a reply says where the
    /// authorization came from rather than leaving it implied.
    pub declared_at: String,
}

/// Arguments for `get_canister_oql_schema`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct OqlSchemaArgs {
    /// Canister principal that exposes the OQL surface (get_canister_candid reports
    /// `oql: true`).
    pub canister_id: String,
    /// The app's derivation origin, from open_app. The schema is read as the
    /// user's account there, and this server does not read it anonymously.
    #[serde(default, alias = "domain")]
    pub derivation_origin: Option<String>,
    /// The website URL of the app that owns `canister_id`, which open_app returns.
    /// A read is made only from a canister that app declares in its
    /// service-discoverability manifest at `/.well-known/ic-architecture`, read from
    /// this origin. Omitted, `derivation_origin` is used as that origin instead.
    #[serde(default)]
    pub app_url: Option<String>,
    /// Which of the user's accounts to act as, by name (see list_app_accounts). Omit for the
    /// app's default account.
    #[serde(default)]
    pub account: Option<String>,
}

/// Output of `get_canister_oql_schema`.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct OqlSchemaOutput {
    /// The canister whose schema was read.
    pub canister_id: String,
    /// The entity/field/edge catalogue returned by `schema` (JSON text, exactly
    /// as the canister returned it).
    pub schema: String,
    /// The effective Internet Identity derivation origin used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derived_for_origin: Option<String>,
    /// Exactly what you supplied as `derivation_origin`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested: Option<String>,
    /// Whether the schema was read as the anonymous principal. False here: a read with no derivation origin is rejected rather than made
    /// anonymously.
    pub is_anonymous: bool,
    /// Set when the schema came back with no entities: this account sees none here. Null when
    /// entities were returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// One ready-to-run canister_query call per entity, each preserving the identity this
    /// schema was read under. Empty when the schema exposes no entities.
    pub example_queries: Vec<String>,
    /// The app origin whose service-discoverability manifest DECLARES this
    /// canister — the app whose published manifest authorized this read. Always
    /// present on a successful call: without a declaration the read is refused.
    pub declared_by: String,
    /// The well-known path that declaration was read from. Always
    /// `/.well-known/ic-architecture`, echoed so a reply says where the
    /// authorization came from rather than leaving it implied.
    pub declared_at: String,
}

/// Output of `icp_oql_guide`.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct OqlGuideOutput {
    /// The OQL usage guide (markdown): the JSON query object, the predicate grammar, edges, and the result shape.
    pub content: String,
}

/// Arguments of the tools that take none (`candid_syntax_guide`, `icp_oql_guide`).
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct NoArgs {}

/// Output of `candid_syntax_guide`.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct CandidGuideOutput {
    /// The textual-Candid guide (markdown): the literal form for each Candid type,
    /// and when a value needs an explicit `: type` annotation.
    pub content: String,
}

/// Arguments for `get_canister_api_doc`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ApiDocArgs {
    /// Canister principal to read the API documentation from.
    pub canister_id: String,
    /// The website URL of the app that owns `canister_id`, which open_app returns.
    /// A read is made only from a canister that app declares in its
    /// service-discoverability manifest at `/.well-known/ic-architecture`, read from
    /// this origin. Omitted, `derivation_origin` is used as that origin instead.
    #[serde(default)]
    pub app_url: Option<String>,
    /// The app's derivation origin, from open_app, used ONLY to locate the manifest
    /// when no `app_url` is given — an app that pins a custom derivation origin
    /// serves its manifest at its website instead, so prefer `app_url`. The doc read
    /// itself is anonymous: this call acts as no identity.
    #[serde(default, alias = "domain")]
    pub derivation_origin: Option<String>,
}

/// Output of `get_canister_api_doc`.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct ApiDocOutput {
    /// The canister the doc was requested from.
    pub canister_id: String,
    /// True when an API-doc method was found and returned a doc (`doc` is set).
    pub available: bool,
    /// The method the doc was read from; null when unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// The API documentation (markdown): how the app behaves — units, auth,
    /// lifecycle, non-obvious semantics, mutation safety, polling rules, gotchas.
    /// Null when unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    /// When `available` is false: true if the interface was read and declared no doc method,
    /// which is the normal case and will not change on a retry.
    pub expected: bool,
    /// When `available` is false: true if no answer was obtained at all, so a retry may help.
    pub retry: bool,
    /// What to do next. Null when a doc was returned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// The app origin whose service-discoverability manifest DECLARES this
    /// canister — the app whose published manifest authorized this read. Always
    /// present on a successful call: without a declaration the read is refused.
    pub declared_by: String,
    /// The well-known path that declaration was read from. Always
    /// `/.well-known/ic-architecture`, echoed so a reply says where the
    /// authorization came from rather than leaving it implied.
    pub declared_at: String,
}

/// Arguments for `canister_update_call`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CanisterUpdateCallArgs {
    /// Target canister principal.
    pub canister_id: String,
    /// Update method name to invoke.
    pub method: String,
    /// Arguments in textual Candid, e.g. `()` or `(record { owner = principal "..." })`; the
    /// `candid://textual-syntax` resource documents that syntax and `candid://reference` its
    /// type system. Encoded against the method's declared types in the canister's published
    /// interface, so plain literals need no `: type` annotation.
    #[serde(default = "default_args")]
    pub args: String,
    /// The website URL of the app that owns `canister_id`, which open_app returns.
    /// A write is made only to a canister that app declares in its
    /// service-discoverability manifest at `/.well-known/ic-architecture`, read from
    /// this origin. Omitted, `derivation_origin` is used as that origin instead.
    /// Given both, they must name the same app; a mismatch is refused.
    #[serde(default)]
    pub app_url: Option<String>,
    /// The app's derivation origin, from open_app, to call as the user's
    /// account there. Not necessarily the app's website URL. Omit to call anonymously.
    #[serde(default, alias = "domain")]
    pub derivation_origin: Option<String>,
    /// Which of the user's accounts to act as, by name (see list_app_accounts). Omit for the
    /// app's default account. Ignored for anonymous calls.
    #[serde(default)]
    pub account: Option<String>,
}

/// Output of `canister_update_call`.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct CanisterUpdateCallOutput {
    /// The canister that was called.
    pub canister_id: String,
    /// The method that was invoked.
    pub method: String,
    /// The decoded reply in textual Candid.
    pub reply: String,
    /// When called as an app account: the effective Internet Identity derivation
    /// origin used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derived_for_origin: Option<String>,
    /// When called as an app account: exactly what you supplied as
    /// `derivation_origin`, echoed so a mismatch with `derived_for_origin` is visible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested: Option<String>,
    /// How `derived_for_origin` was determined.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derivation_origin_source: Option<String>,
    /// True when the call ran as the anonymous principal.
    pub is_anonymous: bool,
    /// The app origin whose service-discoverability manifest DECLARES this
    /// canister — the app whose published manifest authorized this write. Always
    /// present on a successful call: without a declaration the call is refused.
    pub declared_by: String,
    /// The well-known path that declaration was read from. Always
    /// `/.well-known/ic-architecture`: it is the only document that authorizes a
    /// write, so no other value can appear on a successful call. Echoed anyway, so
    /// a reply says where the authorization came from rather than leaving it
    /// implied.
    pub declared_at: String,
}

/// Arguments for `canister_query` — a READ that runs EITHER a Candid `query` method
/// OR an OQL query. Provide exactly one of `method` (a query function from the
/// canister's Candid interface) or `oql` (an OQL query object).
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CanisterQueryArgs {
    /// Target canister principal.
    pub canister_id: String,
    /// A `query` method from the canister's Candid interface. Pass either this or `oql`,
    /// never both. A Candid `method` query to an OQL canister is refused here, unless the
    /// OQL surface does not cover that method — see `not_in_oql`.
    #[serde(default)]
    pub method: Option<String>,
    /// Arguments for `method` in textual Candid, e.g. `()` or `(record { owner = principal
    /// "..." })`; the `candid://textual-syntax` resource documents that syntax. Plain literals
    /// need no `: type` annotation when the interface is available.
    /// Ignored for an OQL query.
    #[serde(default = "default_args")]
    pub args: String,
    /// An OQL query as a JSON object string, e.g.
    /// `{"start":"employee","select":["firstName"],"limit":10}`. Pass either this or
    /// `method`, never both. icp_oql_guide documents the dialect and get_canister_oql_schema
    /// returns the entity and field names. Requires `derivation_origin`.
    #[serde(default)]
    pub oql: Option<String>,
    /// The app's derivation origin, from open_app, to read as the user's
    /// account there. Not necessarily the app's website URL. Required for an OQL query; omit on a Candid
    /// query to read anonymously.
    #[serde(default, alias = "domain")]
    pub derivation_origin: Option<String>,
    /// Which of the user's accounts to act as, by name (see list_app_accounts). Omit for the
    /// app's default account. Ignored for anonymous reads.
    #[serde(default)]
    pub account: Option<String>,
    /// The canister's Candid interface as `.did` text, for when the canister does not publish
    /// its own. Ignored for an OQL query.
    #[serde(default)]
    pub candid: Option<String>,
    /// The website URL of the app that owns `canister_id`, which open_app returns.
    /// A read is made only from a canister that app declares in its
    /// service-discoverability manifest at `/.well-known/ic-architecture`, read from
    /// this origin. Omitted, `derivation_origin` is used as that origin instead.
    #[serde(default)]
    pub app_url: Option<String>,
    /// Run `method` as a Candid query even though this canister exposes an OQL surface,
    /// because the OQL surface does not cover it. An OQL surface is often PARTIAL: it
    /// models a canister's data, while methods that report the caller's own access
    /// (`myRole`), or a canister's logs or metrics, frequently have no entity at all.
    /// Set this only once you have established that nothing in the surface answers the
    /// question — from `get_canister_oql_schema` where you can read it, else from the
    /// canister's own API documentation (`get_canister_api_doc`) or its Candid interface,
    /// since the schema needs an origin and a caller reading anonymously cannot get it.
    /// For anything the surface does cover, use `oql`, which is more expressive and
    /// returns rows. It cannot reach `schema` or `execute`: those ARE the OQL surface, so
    /// they stay on the OQL tools whatever this is set to. Ignored for an OQL query.
    #[serde(default)]
    pub not_in_oql: bool,
}

/// Output of `canister_query`. The populated fields depend on `mode`: a Candid
/// `method` query sets `method` + `reply`; an `oql` query sets `columns` + `rows`
/// (+ `has_more`). `valid_entities` and `did_you_mean` are optional even on an
/// empty result: they appear only when the query's `start` is not one of the
/// entities visible to this caller.
#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct CanisterQueryOutput {
    /// The canister that was queried.
    pub canister_id: String,
    /// Which query path ran: "candid" (a Candid `query` method) or "oql" (an OQL query).
    pub mode: String,
    /// (candid mode) the query method invoked. Null for an OQL query.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// (candid mode) the decoded reply in textual Candid. Null for an OQL query.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply: Option<String>,
    /// (oql mode) column names, in order (the cell `name`s of the first row). Empty
    /// for a Candid query.
    #[serde(default)]
    pub columns: Vec<String>,
    /// (oql mode) result rows, each aligned to `columns`, with cell values rendered
    /// as scalars. Empty for a Candid query.
    #[serde(default)]
    pub rows: Vec<Vec<String>>,
    /// (oql mode) true when more rows remain — re-query with a higher `offset` to page.
    #[serde(default)]
    pub has_more: bool,
    /// When querying as an app account: the effective Internet Identity derivation
    /// origin used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derived_for_origin: Option<String>,
    /// When querying as an app account: exactly what you supplied as
    /// `derivation_origin`, echoed so a mismatch with `derived_for_origin` is visible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested: Option<String>,
    /// How `derived_for_origin` was determined.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derivation_origin_source: Option<String>,
    /// Whether the read ran as the anonymous principal. On an empty result this separates
    /// "not authenticated" from "no data" where an app gates its data by caller.
    pub is_anonymous: bool,
    /// A diagnosis for an empty result, or a warning that an OQL reply could not be
    /// parsed as a table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// (oql mode) when an empty result was diagnosed as an unknown `start` entity:
    /// the entities actually visible to this caller (validated against the schema for
    /// the SAME principal). Null unless that diagnosis fired.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_entities: Option<Vec<String>>,
    /// (oql mode) the closest valid entity to an unknown `start` (e.g. "booking" →
    /// "bookings"). Null unless an unknown-`start` diagnosis found a near match.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub did_you_mean: Option<String>,
    /// The app origin whose service-discoverability manifest DECLARES this
    /// canister — the app whose published manifest authorized this read. Always
    /// present on a successful call: without a declaration the read is refused.
    pub declared_by: String,
    /// The well-known path that declaration was read from. Always
    /// `/.well-known/ic-architecture`, echoed so a reply says where the
    /// authorization came from rather than leaving it implied.
    pub declared_at: String,
}

pub fn default_args() -> String {
    "()".to_string()
}

// ===========================================================================
// Candid interface resolution + encode/decode/call helpers.
// ===========================================================================

/// The interface to encode/decode against for the READ-ONLY paths: the
/// canister's own `candid:service` if exposed, else the caller-supplied
/// `provided` definition — for a read that FAILED as well as for a canister that
/// publishes none, since a query cannot commit state. `canister_update_call`
/// reads with [`read_candid_service`] instead, takes no fallback, and refuses
/// unless the read is [`CandidServiceRead::Published`].
pub async fn resolve_did(
    agent: &Agent,
    canister: Principal,
    provided: Option<&str>,
) -> Option<String> {
    read_candid_service(agent, canister).await.or_provided(provided)
}

/// The canister's `candid:service` interface (`.did` text), if exposed: `None`
/// for a canister that publishes none AND for a read that failed.
pub async fn candid_service(agent: &Agent, canister: Principal) -> Option<String> {
    read_candid_service(agent, canister).await.published()
}

/// What reading a canister's `candid:service` metadata established — three
/// outcomes, because an update call needs the published interface and the
/// refusal for not having one says which it was (per review): a canister that
/// publishes none is told to publish, while a read that FAILED is told to retry.
#[derive(Debug, PartialEq, Eq)]
pub enum CandidServiceRead {
    /// The canister publishes the interface: its `.did` text.
    Published(String),
    /// The canister publishes `candid:service` bytes that are not text — a
    /// property of the canister, like unparseable text: published, unreadable.
    NotText,
    /// The canister publishes no `candid:service` — a CERTIFIED absence: the
    /// replica's state tree proves the path is not there, which is also what
    /// the tree says of a canister id in a subnet's range that no canister
    /// occupies (never created, or deleted). A property of the canister, not
    /// of this read.
    NotPublished,
    /// The read itself failed, so whether the canister publishes an interface
    /// is unknown: a transport, HTTP or certificate error, or a lookup the
    /// certificate could not settle. Carries the error's text.
    Failed(String),
}

impl CandidServiceRead {
    /// The published text, if any.
    pub fn published(self) -> Option<String> {
        match self {
            Self::Published(did) => Some(did),
            Self::NotText | Self::NotPublished | Self::Failed(_) => None,
        }
    }

    /// The interface to encode against on a read-only path: the published text,
    /// else `provided` — whether the canister publishes none or the read failed.
    /// The update path never calls this: it refuses instead of falling back.
    pub fn or_provided(self, provided: Option<&str>) -> Option<String> {
        self.published().or_else(|| provided.map(str::to_string))
    }
}

/// Read the canister's `candid:service` metadata and say what the read
/// established (see [`CandidServiceRead`]).
pub async fn read_candid_service(agent: &Agent, canister: Principal) -> CandidServiceRead {
    classify_candid_service_read(
        agent.read_state_canister_metadata(canister, "candid:service").await,
    )
}

/// The classification behind [`read_candid_service`], over the agent's result.
/// Only a certified absence (`LookupPathAbsent`: the certificate proves the
/// path is not in the state tree) means the canister publishes none. Every
/// other error — an HTTP or transport error, a certificate that did not
/// verify, a path the certificate leaves unknown — is a failed read, since
/// none of them says anything about the canister.
pub(crate) fn classify_candid_service_read(
    result: Result<Vec<u8>, AgentError>,
) -> CandidServiceRead {
    match result {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(did) => CandidServiceRead::Published(did),
            Err(_) => CandidServiceRead::NotText,
        },
        Err(AgentError::LookupPathAbsent(_)) => CandidServiceRead::NotPublished,
        Err(e) => CandidServiceRead::Failed(e.to_string()),
    }
}

/// Maximum byte length of caller-supplied textual Candid we will parse. Real
/// values are tiny and even large `.did` interfaces are well under this.
pub(crate) const MAX_CANDID_TEXT_BYTES: usize = 1024 * 1024;
/// Maximum nesting depth of caller-supplied textual Candid. `candid_parser` and
/// its AST / type-check / `Display` passes recurse with NO depth guard, so deeply
/// nested untrusted input (e.g. `opt opt … 1` thousands deep) would drive an
/// unrecoverable stack-overflow **process abort** (CWE-674), killing every
/// concurrent session. Real Candid nests only a handful of levels; 128 is far
/// above any legitimate value/interface yet far below the stack-overflow depth.
pub(crate) const MAX_CANDID_DEPTH: usize = 128;
/// Maximum number of `type` declarations in caller-supplied `.did` text.
///
/// [`MAX_CANDID_DEPTH`] measures INLINE nesting only, so it cannot see the
/// recursion a chain of sibling aliases forces:
/// `type t0 = opt t1; type t1 = opt t2; …` is flat — every alias is depth 1, and
/// the prefix frame pops at the `;` — yet resolving `t0` recurses once per link.
/// `candid_parser`'s type checker and `candid`'s type-table serializer both walk
/// that chain without a depth limit of their own, so within
/// [`MAX_CANDID_TEXT_BYTES`] an attacker packs tens of thousands of links and
/// drives an unrecoverable stack-overflow **process abort** (CWE-674). Measured
/// on a release build: ~10k links overflow a 2 MiB tokio worker stack. Checking
/// the chain is also QUADRATIC — 1k links ≈ 125 ms, 8k ≈ 10 s, so an interface
/// that fits the byte cap can burn minutes of CPU before it ever overflows.
///
/// 1024 bounds both: ~125 ms of checking, and a resolution depth ~90× below what
/// [`CANDID_PARSE_STACK_BYTES`] absorbs. Real interfaces are far smaller — NNS
/// governance, the largest in common use, declares under 200 types.
pub(crate) const MAX_CANDID_TYPE_DECLS: usize = 1024;

/// Stack given to the thread that parses untrusted textual Candid. Tool handlers
/// run on tokio worker threads with a 2 MiB stack; 32× that is a wide margin —
/// thousands of times the depth [`guard_candid_text`] admits — though with input
/// capped at [`MAX_CANDID_TEXT_BYTES`] it is a margin, not a proof. Virtual, so an
/// idle mapping costs no resident memory.
const CANDID_PARSE_STACK_BYTES: usize = 64 * 1024 * 1024;

/// Deep-stack parse threads allowed to be alive at once, per core (min 4). These
/// parses are CPU-bound, and running them inline on the tokio workers already
/// capped them at roughly one per core; the permit restores that ceiling instead
/// of letting untrusted traffic multiply threads — and 64 MiB stack mappings —
/// with request concurrency. Waiting for a permit blocks the caller exactly as a
/// busy worker used to, and every parse is bounded by [`MAX_CANDID_TEXT_BYTES`]
/// and [`MAX_CANDID_DEPTH`], so the queue always drains.
const CANDID_PARSE_THREADS_PER_CORE: usize = 1;

/// Free deep-stack parse permits, and the condvar sleepers wait on.
fn candid_parse_permits() -> &'static (std::sync::Mutex<usize>, std::sync::Condvar) {
    static PERMITS: std::sync::OnceLock<(std::sync::Mutex<usize>, std::sync::Condvar)> =
        std::sync::OnceLock::new();
    PERMITS.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let limit = (cores * CANDID_PARSE_THREADS_PER_CORE).max(4);
        (std::sync::Mutex::new(limit), std::sync::Condvar::new())
    })
}

/// Holds one [`candid_parse_permits`] slot; returns it on drop, including while
/// unwinding from a parser panic.
struct CandidParsePermit;

impl CandidParsePermit {
    /// Block until a slot is free, then take it.
    fn acquire() -> Self {
        let (free, wakeup) = candid_parse_permits();
        // The critical sections below cannot panic, so the lock cannot be poisoned.
        let mut free = free.lock().expect("candid parse permits poisoned");
        while *free == 0 {
            free = wakeup.wait(free).expect("candid parse permits poisoned");
        }
        *free -= 1;
        Self
    }
}

impl Drop for CandidParsePermit {
    fn drop(&mut self) {
        let (free, wakeup) = candid_parse_permits();
        *free.lock().expect("candid parse permits poisoned") += 1;
        wakeup.notify_one();
    }
}

/// Run `f` — a parse of untrusted textual Candid, plus everything done with the
/// resulting AST before it is dropped — on a dedicated thread with a
/// [`CANDID_PARSE_STACK_BYTES`] stack, at most
/// [`CANDID_PARSE_THREADS_PER_CORE`]-per-core of them at a time. `None` only if
/// that thread can't be spawned (resource exhaustion); callers then degrade
/// exactly as they do for input they can't parse, and never fall back to parsing
/// on the caller's small stack.
///
/// Defense in depth behind [`guard_candid_text`] (CWE-674). A stack overflow is an
/// uncatchable process abort that would drop every concurrent session, and
/// `candid_parser`'s parse / type-check / `Display` / `Drop` passes all recurse
/// unguarded, so the depth limit must never be the only thing standing between a
/// hostile input and the guard page: should the scanner ever mis-measure a value,
/// the parse still has to run thousands of levels deep before it can hurt anyone.
///
/// The permit is held by the CALLING thread for the whole call, so these must not
/// nest: an `f` that itself calls `on_deep_stack` could exhaust the permits and
/// wait on itself. Every current caller parses directly instead.
pub(crate) fn on_deep_stack<T: Send>(f: impl FnOnce() -> T + Send) -> Option<T> {
    let _permit = CandidParsePermit::acquire();
    let mut out = None;
    let mut panicked = None;
    std::thread::scope(|scope| {
        let slot = &mut out;
        let spawned = std::thread::Builder::new()
            .name("candid-parse".into())
            .stack_size(CANDID_PARSE_STACK_BYTES)
            .spawn_scoped(scope, move || *slot = Some(f()));
        if let Ok(handle) = spawned {
            if let Err(payload) = handle.join() {
                panicked = Some(payload);
            }
        }
    });
    // A panic inside `f` must surface on the caller's thread exactly as it would
    // have without this helper — not be silently laundered into `None`.
    if let Some(payload) = panicked {
        std::panic::resume_unwind(payload);
    }
    out
}

/// Reject caller-supplied textual Candid (a value, or `.did` service text) that
/// is too large or too deeply nested to parse safely, BEFORE handing it to
/// `candid_parser` (CWE-674). `what` names the input for the error message.
///
/// Depth is measured structurally without parsing. The stack holds one frame per
/// open nesting level: a bracket group (`(` `{` `[`) or an `opt`/`vec` prefix. A
/// prefix wraps exactly the next value, so it stays on the stack until that value
/// *completes* — at the leaf token, string, or matching bracket closer that ends
/// it — NOT merely because the next token is a word: that word may be
/// `record`/`variant`, which opens a bracket the prefix must outlive (so
/// `opt record { … }` correctly counts as two levels, not one). String literals
/// are skipped so their contents can't inflate the count, and comments are skipped
/// exactly as the lexer skips them (see [`skip_trivia`] — a `"` inside a comment
/// must NOT open a string, or the scan would desynchronize from the parser and
/// under-count). It is a conservative over-approximation that tracks the parser's
/// container recursion without under-counting nested `opt`/`vec`/bracket levels.
///
/// Inline depth is not the whole story: a `.did` can force recursion that is
/// nowhere visible in its nesting, by chaining sibling type aliases. So the scan
/// also counts `type` declarations and holds them to [`MAX_CANDID_TYPE_DECLS`],
/// which bounds the longest possible alias chain. Counting the bare word is exact
/// — Candid lexes `type` as a keyword, never an identifier, so it cannot appear as
/// a field name (`record { type : nat }` is a syntax error); the quoted form
/// `record { "type" : nat }` is a string literal, which the scan already skips.
pub fn guard_candid_text(what: &str, text: &str) -> Result<(), String> {
    if text.len() > MAX_CANDID_TEXT_BYTES {
        return Err(format!(
            "{what} is too large to parse ({} bytes; limit {MAX_CANDID_TEXT_BYTES})",
            text.len()
        ));
    }
    // Frames: b'B' = bracket group, b'P' = pending opt/vec prefix awaiting its value.
    let mut stack: Vec<u8> = Vec::new();
    // `type` declarations seen so far — an upper bound on the alias-chain length,
    // and so on the recursion resolving one costs (see MAX_CANDID_TYPE_DECLS).
    let mut type_decls = 0usize;
    let bytes = text.as_bytes();
    let is_word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    // Pop the prefix frames waiting on a value that has just completed.
    fn resolve_prefixes(stack: &mut Vec<u8>) {
        while stack.last() == Some(&b'P') {
            stack.pop();
        }
    }
    // The next significant (non-trivia) byte at/after `j` — used to tell
    // `record {` from a leaf, so an interposed comment can't hide the `{`.
    let peek_significant = |j: usize| -> Option<u8> { bytes.get(skip_trivia(bytes, j)).copied() };
    let mut i = 0;
    while i < bytes.len() {
        // Whitespace and comments carry no structure and never complete a value.
        i = skip_trivia(bytes, i);
        let Some(&c) = bytes.get(i) else { break };
        match c {
            b'"' => {
                // Skip a string literal (handles \" escapes) so its contents don't count.
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => i += 2,
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                // A string is a complete leaf value: resolve prefixes waiting on it.
                resolve_prefixes(&mut stack);
            }
            b'(' | b'{' | b'[' => {
                stack.push(b'B');
                if stack.len() > MAX_CANDID_DEPTH {
                    return Err(depth_err(what));
                }
                i += 1;
            }
            b')' | b'}' | b']' => {
                if stack.last() == Some(&b'B') {
                    stack.pop();
                }
                // The group is a complete value: resolve prefixes waiting on it.
                resolve_prefixes(&mut stack);
                i += 1;
            }
            b',' | b';' => {
                // End of one element: resolve its prefixes, keep the enclosing bracket.
                resolve_prefixes(&mut stack);
                i += 1;
            }
            _ if is_word(c) => {
                let start = i;
                while i < bytes.len() && is_word(bytes[i]) {
                    i += 1;
                }
                let word = &bytes[start..i];
                if word == b"type" {
                    type_decls += 1;
                    if type_decls > MAX_CANDID_TYPE_DECLS {
                        return Err(format!(
                            "{what} declares too many types (limit \
                             {MAX_CANDID_TYPE_DECLS}) — refusing to parse"
                        ));
                    }
                }
                if word == b"opt" || word == b"vec" {
                    stack.push(b'P');
                    if stack.len() > MAX_CANDID_DEPTH {
                        return Err(depth_err(what));
                    }
                } else if !matches!(peek_significant(i), Some(b'{') | Some(b'(') | Some(b'[')) {
                    // A leaf token (a number, `nat`, `principal`, `blob`, a field
                    // name, …) that does NOT open a group completes a value, so
                    // resolve prefixes waiting on it. A group-introducing keyword
                    // (`record`/`variant`/…) instead leaves them pending until its
                    // bracket closes, so `opt record { … }` keeps both levels.
                    resolve_prefixes(&mut stack);
                }
            }
            _ => i += 1,
        }
    }
    Ok(())
}

fn depth_err(what: &str) -> String {
    format!("{what} is nested too deeply (limit {MAX_CANDID_DEPTH}) — refusing to parse")
}

/// Advance past everything `candid_parser`'s lexer treats as trivia — whitespace
/// and comments — returning the index of the next significant byte (or
/// `bytes.len()`). Candid has BOTH `//` line comments (to the next `\n`, or EOF)
/// and `/* … */` block comments, which **nest**; the lexer skips them in the value
/// and `.did` grammars alike.
///
/// [`guard_candid_text`] MUST skip them the same way. The scanner treats a `"` as
/// the start of a string literal whose contents it ignores, so a quote hidden in a
/// comment — `//"` — would otherwise make the guard swallow all the structure that
/// follows (depth stays 0, `Ok`) while the parser, which drops the comment, goes on
/// to parse the arbitrarily deep value after it: an unrecoverable stack-overflow
/// process abort (CWE-674). Any divergence must err toward over-counting, never
/// under-counting; an unclosed comment simply runs to EOF here, and the parser
/// rejects it as a lexical error anyway.
fn skip_trivia(bytes: &[u8], mut j: usize) -> usize {
    loop {
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        match (bytes.get(j), bytes.get(j + 1)) {
            (Some(b'/'), Some(b'/')) => {
                j += 2;
                while j < bytes.len() && bytes[j] != b'\n' {
                    j += 1;
                }
            }
            (Some(b'/'), Some(b'*')) => {
                // Mirrors the lexer's nesting counter: `/*` opens, `*/` closes.
                j += 2;
                let mut depth = 1usize;
                while depth > 0 && j < bytes.len() {
                    match (bytes[j], bytes.get(j + 1)) {
                        (b'/', Some(b'*')) => {
                            depth += 1;
                            j += 2;
                        }
                        (b'*', Some(b'/')) => {
                            depth -= 1;
                            j += 2;
                        }
                        _ => j += 1,
                    }
                }
            }
            // A lone `/` is not a Candid token at all (the parser errors on it);
            // leave it to the caller as a significant byte.
            _ => return j,
        }
    }
}

/// Encode textual Candid args to bytes. With `did` (the canister interface),
/// coerce the args to the method's declared parameter types — so plain literals
/// land as the method expects (`42` -> `nat64`, `1` -> `float64`, `opt`/`vec`
/// element types) with no `: type` annotations. Without it (interface
/// unreadable and no `candid` supplied), fall back to type-less inference, where
/// numeric literals default to `int`/`float64` and must be annotated (see the
/// `candid://textual-syntax` resource).
pub fn encode_args(did: Option<&str>, method: &str, args_text: &str) -> Result<Vec<u8>, String> {
    // The value MUST be parsed to encode it, so an oversized/over-nested value is
    // a hard reject (CWE-674). An over-limit `did` is non-fatal: skip the typed
    // path (don't parse it) and fall back to type-less encoding below.
    guard_candid_text("the `args` value", args_text)?;
    on_deep_stack(|| {
        let parsed = candid_parser::parse_idl_args(args_text)
            .map_err(|e| format!("could not parse args `{args_text}`: {e}"))?;
        if let Some(did) = did.filter(|d| guard_candid_text("the `candid` interface", d).is_ok()) {
            if let Ok((env, Some(actor))) = candid_parser::utils::CandidSource::Text(did).load() {
                if let Ok(func) = env.get_method(&actor, method) {
                    return parsed.to_bytes_with_types(&env, &func.args).map_err(|e| {
                        format!("args don't match `{method}`'s Candid signature: {e}")
                    });
                }
            }
        }
        parsed.to_bytes().map_err(|e| format!("could not encode args `{args_text}`: {e}"))
    })
    .unwrap_or_else(|| Err("could not spawn a thread to parse the `args` value".into()))
}

/// Candid's per-value decoding-cost budget for an untrusted canister reply (a
/// candid `DecoderConfig` quota — [`reply_decoder_config`]). The caller picks the
/// target canister, so the reply bytes are attacker-controlled (CWE-789): a
/// zero-byte element type lets a tiny reply declare an astronomical element count
/// (`vec null` × 4e7 in ~13 wire bytes, or far more via nesting), and decoding it
/// drives a multi-gigabyte allocation and an UNCATCHABLE `handle_alloc_error`/OOM
/// abort that drops every concurrent session (ICPBB-438) — `on_deep_stack` recovers
/// panics, not aborts.
///
/// candid charges this quota per decoded value, so the bound is ABSOLUTE: nesting
/// or padding the wire cannot raise it, and exceeding it returns the ordinary
/// "reply is not decodable" error instead of aborting. The worst case is the
/// zero-byte `vec null` path (~3 cost + ~48 B allocated per element with no
/// pre-sizing), so this cap keeps a rejected bomb's transient allocation to ~tens
/// of MB, while leaving realistic replies — orders of magnitude smaller — untouched.
/// A reply legitimately carrying >~1M decoded values would render to unusable
/// megabytes of text anyway; raise this if that ever becomes a real need.
const REPLY_DECODING_QUOTA: usize = 3_000_000;

/// A [`candid::DecoderConfig`] carrying [`REPLY_DECODING_QUOTA`] for both the
/// decoding and skipping counters, applied to every decode of untrusted reply bytes.
fn reply_decoder_config() -> candid::DecoderConfig {
    let mut cfg = candid::DecoderConfig::new();
    cfg.set_decoding_quota(REPLY_DECODING_QUOTA).set_skipping_quota(REPLY_DECODING_QUOTA);
    cfg
}

/// Decode reply `bytes` to textual Candid. With `did`, decode against the
/// method's declared return types so record/variant field names are recovered;
/// otherwise (or on any failure) fall back to type-less decoding.
pub fn decode_reply(did: Option<&str>, method: &str, bytes: &[u8]) -> String {
    if let Some(text) = did.and_then(|d| decode_bytes_with_did(d, method, bytes)) {
        return text;
    }
    // Type-less fallback, run on the deep stack (CWE-674). The reply bytes are
    // attacker-controlled (the caller picks the target canister). candid's decoder
    // recurses once per nesting level, but that recursion is DEPTH-BOUNDED by
    // candid's own `stacker::remaining_stack()` guard: a recursive reply
    // (`type t = opt t` — a chain of one-byte `opt` tags) makes it return the
    // ordinary "not decodable" error before the stack is exhausted, on any stack
    // size; it does NOT overflow and abort the process (regression-pinned by
    // `decode_reply_rejects_a_deep_opt_chain_instead_of_aborting`). So
    // `REPLY_DECODING_QUOTA` bounds breadth and candid's guard bounds depth. The
    // deep stack is kept as defense-in-depth: it hands that guard generous headroom
    // and room to render (`Display`) and drop the decoded — already depth-bounded —
    // tree, both of which also recurse per level. Not nested: the DID path's
    // `on_deep_stack` has already returned by the time we reach here, and only the
    // rendered `String` crosses back.
    on_deep_stack(|| match IDLArgs::from_bytes_with_config(bytes, &reply_decoder_config()) {
        Ok(decoded) => decoded.to_string(),
        Err(e) => format!("(call succeeded but reply is not decodable as Candid: {e})"),
    })
    .unwrap_or_else(|| "(could not spawn a thread to decode the reply)".to_string())
}

/// Decode Candid `bytes` against the return types of `method` declared in the
/// `.did` text, recovering record/variant field names. None if the interface
/// can't be parsed, the method isn't found, or decoding fails.
pub fn decode_bytes_with_did(did: &str, method: &str, bytes: &[u8]) -> Option<String> {
    // Skip (fall back to type-less decoding) if the interface is too large/nested
    // to parse safely (CWE-674).
    guard_candid_text("the `candid` interface", did).ok()?;
    on_deep_stack(|| {
        let (env, actor) = candid_parser::utils::CandidSource::Text(did).load().ok()?;
        let actor = actor?;
        let func = env.get_method(&actor, method).ok()?;
        let decoded = IDLArgs::from_bytes_with_types_with_config(
            bytes,
            &env,
            &func.rets,
            &reply_decoder_config(),
        )
        .ok()?;
        Some(decoded.to_string())
    })
    .flatten()
}

/// True when `did` exposes the standard OQL query surface: BOTH a `schema` and
/// an `execute` method. Detection is name-based, matching the reference IC
/// connector — OQL is a recommended convention (not a hard contract), so a
/// canister whose method signatures differ slightly should not be denied the
/// guidance.
///
/// Fail-closed: the interface is untrusted, canister-supplied text, so it runs
/// through [`guard_candid_text`] (CWE-674) BEFORE `candid_parser` parses it —
/// exactly as [`decode_bytes_with_did`] does. Anything we cannot safely bound or
/// parse yields `false`, never an error or a panic (a `.did` too large/nested to
/// check simply doesn't advertise OQL — the same graceful degradation the decode
/// path uses).
pub fn has_oql(did: &str) -> bool {
    if guard_candid_text("the `candid` interface", did).is_err() {
        return false;
    }
    on_deep_stack(|| {
        let Ok((env, Some(actor))) = candid_parser::utils::CandidSource::Text(did).load() else {
            return false;
        };
        oql_declared(&env, &actor)
    })
    .unwrap_or(false)
}

/// The OQL predicate over a parsed interface — BOTH a `schema` and an `execute`
/// method — shared by [`has_oql`] and [`render_candid`] so the `oql` flag
/// `get_canister_candid` reports can never drift from the detection every other
/// path uses.
fn oql_declared(env: &TypeEnv, actor: &Type) -> bool {
    env.get_method(actor, "schema").is_ok() && env.get_method(actor, "execute").is_ok()
}

/// The API-documentation method names a canister may declare, in the order
/// [`api_doc_method`] checks them (a canister uses one naming style).
const API_DOC_METHODS: [&str; 2] = ["getApiDoc", "get_api_doc"];

/// The API-doc predicate over a parsed interface, shared by [`api_doc_method`]
/// and [`render_candid`] for the same reason as [`oql_declared`].
fn api_doc_declared(env: &TypeEnv, actor: &Type) -> Option<&'static str> {
    API_DOC_METHODS.into_iter().find(|m| env.get_method(actor, m).is_ok())
}

/// Byte limit a `methods` reply keeps to, comments included: small enough to
/// survive any client's truncation and to be read whole. Over it, a selection of
/// several methods is refused (ask for fewer at a time) and a single method
/// comes back with its comments stripped — when it has any — whatever size that
/// leaves: the smallest complete answer there is for it.
pub(crate) const MAX_SERVICE_SUBSET_BYTES: usize = 5 * 1024;

/// What [`render_candid`] made of a canister's interface for one
/// `get_canister_candid` reply: the interface text the reply carries, plus the
/// facts its structured output states about it — all from a single parse.
#[derive(Debug, PartialEq, Eq)]
pub struct CandidRendering {
    /// The interface text: the complete `.did` verbatim, or a `.did` restricted
    /// to the requested methods.
    pub text: String,
    /// The methods `text` is restricted to, sorted by name; `None` when it is the
    /// complete interface.
    pub methods: Option<Vec<String>>,
    /// True when `text` is a restricted `.did` whose comments were stripped
    /// because with them the one method asked for came to more than
    /// [`MAX_SERVICE_SUBSET_BYTES`]; false when `text` carries every comment the
    /// interface has for it — a method over the limit with none to strip included.
    pub best_effort: bool,
    /// Methods the service declares in total; `None` when the interface could not
    /// be parsed, which only the verbatim read survives.
    pub method_count: Option<usize>,
    /// What [`has_oql`] says of the same interface.
    pub oql: bool,
    /// Whether [`api_doc_method`] finds a method on the same interface.
    pub api_doc_available: bool,
}

/// Render a canister's published `.did` text the way `get_canister_candid` was
/// asked to, and establish the facts the reply states about it, in ONE parse:
///
/// * No `methods` — the published text **verbatim** (never re-printed:
///   comments and declaration order survive), with the capability flags, when
///   it keeps to [`MAX_SERVICE_SUBSET_BYTES`]; a larger interface is refused
///   with every declared method listed, so the caller asks for the methods it
///   needs — a reply that size would only be cut short by the client. An
///   interface that cannot be parsed — or that no parse thread could be
///   spawned for — still comes back verbatim whatever its size, with both
///   flags false and no method count, exactly as [`has_oql`] and
///   [`api_doc_method`] degrade: there is no method list to offer for it, and
///   the text is the only read there is.
/// * `methods` — a `.did` restricted to those methods: their signatures plus
///   every type definition they use, transitively (the closure `candid_parser`'s
///   own binding generators compute), in the interface's own order and WITH
///   its `//` comments on the service, those methods, the type definitions and
///   their fields (see [`interface_docs`] and [`print_subset`]). The service's
///   init arguments are dropped — they are not needed to call a method — so
///   the result is a plain `service : { … }` that parses and encodes against
///   those methods. The text keeps to [`MAX_SERVICE_SUBSET_BYTES`]: over it,
///   several methods are refused with every declared name listed, and one
///   method is answered whatever its size — with its comments stripped, flagged
///   as a best effort, when it has any; whole, and not so flagged, when it has
///   none, the flag saying what was done rather than what size resulted.
///
/// Method names are trimmed and de-duplicated; a name the service does not
/// declare is an error listing the declared names, so a mistyped name is
/// repaired in one step. A restricted read needs the interface parsed, so for
/// an interface that trips [`guard_candid_text`] (CWE-674), does not parse, or
/// declares no service it is an error naming the verbatim read that is still
/// available. Untrusted text: guarded and parsed on the deep stack like every
/// sibling here, and nothing but `String`s crosses back from the parse.
pub fn render_candid(did: &str, methods: Option<&[String]>) -> Result<CandidRendering, String> {
    // Trimmed, de-duplicated, and a set: membership below is a lookup, not a
    // scan, so a request naming thousands of methods against a service that
    // declares thousands costs (n + m) log n, not n × m.
    let selection: Option<BTreeSet<String>> = methods.map(|names| {
        names.iter().map(|name| name.trim().to_string()).filter(|name| !name.is_empty()).collect()
    });
    if selection.as_ref().is_some_and(BTreeSet::is_empty) {
        return Err("`methods` names no method; omit `methods` to read the whole interface, or \
                    name at least one method"
            .into());
    }
    let verbatim = selection.is_none();
    // The interface as published, with nothing established about it — what the
    // verbatim read falls back to when the text cannot be parsed.
    let unparsed = || CandidRendering {
        text: did.to_string(),
        methods: None,
        best_effort: false,
        method_count: None,
        oql: false,
        api_doc_available: false,
    };
    let only_verbatim = |reason: String| {
        format!(
            "only the complete interface can be read from this canister — {reason}; omit \
             `methods` to read it ({} bytes)",
            did.len()
        )
    };
    if let Err(e) = guard_candid_text("the `candid` interface", did) {
        return if verbatim { Ok(unparsed()) } else { Err(only_verbatim(e)) };
    }
    let rendered = on_deep_stack(|| {
        // Parsed from the syntax tree rather than through `CandidSource::load`,
        // which is the same parse and check but drops the comments on the way.
        let prog: IDLProg = match did.parse() {
            Ok(prog) => prog,
            Err(_) if verbatim => return Ok(unparsed()),
            Err(e) => {
                return Err(only_verbatim(format!(
                    "it does not parse as Candid: {}",
                    quoted_error(e)
                )))
            }
        };
        let mut env = TypeEnv::new();
        let actor = match candid_parser::typing::check_prog(&mut env, &prog) {
            Ok(Some(actor)) => actor,
            Ok(None) if verbatim => return Ok(unparsed()),
            Ok(None) => return Err(only_verbatim("it declares no service".into())),
            Err(_) if verbatim => return Ok(unparsed()),
            Err(e) => {
                return Err(only_verbatim(format!("it does not type-check: {}", quoted_error(e))))
            }
        };
        let service = match env.as_service(&actor) {
            Ok(service) => service,
            Err(_) if verbatim => return Ok(unparsed()),
            Err(e) => {
                return Err(only_verbatim(format!(
                    "its service type is unusable: {}",
                    quoted_error(e)
                )))
            }
        };
        let oql = oql_declared(&env, &actor);
        let api_doc_available = api_doc_declared(&env, &actor).is_some();
        let method_count = Some(service.len());
        let Some(names) = &selection else {
            // The complete interface, when it keeps to the limit; past it, the
            // caller is sent to `methods` with every method named.
            if did.len() > MAX_SERVICE_SUBSET_BYTES {
                return Err(format!(
                    "the complete interface is {} bytes, over the {MAX_SERVICE_SUBSET_BYTES}-byte \
                     limit a reply keeps to: pass `methods` with the one or few methods to read \
                     (the guide get_canister_api_doc returns names them). The service declares {}",
                    did.len(),
                    declared_methods_list(service)
                ));
            }
            return Ok(CandidRendering {
                text: did.to_string(),
                methods: None,
                best_effort: false,
                method_count,
                oql,
                api_doc_available,
            });
        };
        let declared: BTreeSet<&str> = service.iter().map(|(m, _)| m.as_str()).collect();
        let unknown: Vec<&String> =
            names.iter().filter(|n| !declared.contains(n.as_str())).collect();
        if !unknown.is_empty() {
            return Err(unknown_methods_error(&unknown, service));
        }
        // The methods the reply covers — sorted by name, the order the Candid
        // parser keeps a service's methods in whatever order the text lists them.
        let selected: Vec<(String, Type)> =
            service.iter().filter(|(m, _)| names.contains(m)).cloned().collect();
        let covered = selected.iter().map(|(m, _)| m.clone()).collect();
        let (text, best_effort) = restricted_did(&env, &interface_docs(&prog), selected, service)?;
        Ok(CandidRendering {
            text,
            methods: Some(covered),
            best_effort,
            method_count,
            oql,
            api_doc_available,
        })
    });
    match rendered {
        Some(rendering) => rendering,
        // No parse thread could be spawned (resource exhaustion): the text is
        // already in hand, so the verbatim read degrades exactly as `has_oql`
        // and `api_doc_method` do, and only a restricted read fails.
        None if verbatim => Ok(unparsed()),
        None => Err(only_verbatim("no thread could be spawned to parse it".into())),
    }
}

/// The `.did` of a service reduced to `methods`: those methods and every type
/// definition they use, transitively, and nothing else, printed with the
/// comments `docs` carries for them — or, when that comes to more than
/// [`MAX_SERVICE_SUBSET_BYTES`], refused for several methods (the error lists
/// every method `service` declares) and, for one, printed WITHOUT its comments
/// as a best effort (`true` in the result) when it has any, and as it is
/// (`false`) when it has none: one method is always answered. Must run on the
/// deep stack — it walks and prints the parsed, untrusted interface (CWE-674).
fn restricted_did(
    env: &TypeEnv,
    docs: &InterfaceDocs,
    methods: Vec<(String, Type)>,
    service: &[(String, Type)],
) -> Result<(String, bool), String> {
    let requested = methods.len();
    let projected: Type = TypeInner::Service(methods.clone()).into();
    // Every type definition reachable from the projected service's signatures:
    // the same closure the binding generators use, so a recursive or mutually
    // recursive definition is chased exactly once.
    let needed: BTreeSet<&str> = candid_parser::bindings::analysis::chase_actor(env, &projected)
        .map_err(|e| format!("could not resolve the types those methods use: {}", quoted_error(e)))?
        .into_iter()
        .collect();
    // In the interface's own order. A name the syntax tree does not declare
    // (there is none in a type-checked interface) would go last, not missing.
    let mut order: Vec<&str> =
        docs.order.iter().map(String::as_str).filter(|name| needed.contains(name)).collect();
    for name in &needed {
        if !order.contains(name) {
            order.push(name);
        }
    }
    let commented = print_subset(env, &order, docs, &methods);
    if commented.len() <= MAX_SERVICE_SUBSET_BYTES {
        return Ok((commented, false));
    }
    if requested == 1 {
        // One method is always answered. Its comments go when it has any — the
        // best effort the flag reports — and a method whose rendering has none
        // is returned as it is, not flagged: nothing was stripped from it, and
        // the flag says what was done, not what size resulted.
        let stripped = print_subset(env, &order, &InterfaceDocs::default(), &methods);
        return Ok(if stripped == commented { (commented, false) } else { (stripped, true) });
    }
    Err(format!(
        "the {requested} methods asked for come to {} bytes with the types they use and their \
         comments, over the {MAX_SERVICE_SUBSET_BYTES}-byte limit a reply keeps to: ask for \
         fewer at a time — a single method is always answered, with its comments stripped if \
         that is what it takes. The service declares {}",
        commented.len(),
        declared_methods_list(service)
    ))
}

/// The comments an interface carries, collected from its syntax tree for
/// [`print_subset`]: on its type definitions and their fields — down through
/// nested records and variants, inside an `opt` or `vec` as well — on its
/// service's methods, and on the service itself; plus the order it declares
/// its types in, so a sub-service reads in the author's order. The parser
/// attaches a `//` comment to the declaration, method or field that directly
/// follows it — not one it is separated from by a blank line, and not one
/// trailing a line — and these are the "API-level" comments an interface
/// author writes for a caller.
#[derive(Debug, Default)]
struct InterfaceDocs {
    /// Type names, in declaration order.
    order: Vec<String>,
    /// By type name.
    types: BTreeMap<String, TypeDoc>,
    /// By method name.
    methods: BTreeMap<String, Vec<String>>,
    /// On the `service` declaration itself.
    service: Vec<String>,
    /// Inside the inline records and variants of a method's arguments and
    /// results, by method name — one doc per argument, one per result — for the
    /// methods that have any.
    signatures: BTreeMap<String, (Vec<TypeDoc>, Vec<TypeDoc>)>,
}

fn interface_docs(prog: &IDLProg) -> InterfaceDocs {
    let mut docs = InterfaceDocs::default();
    for dec in &prog.decs {
        if let Dec::TypD(binding) = dec {
            docs.order.push(binding.id.clone());
            docs.types.insert(binding.id.clone(), type_doc(&binding.typ, &binding.docs));
        }
    }
    if let Some(actor) = &prog.actor {
        docs.service = actor.docs.clone();
        // An alias chain in a type-checked interface is acyclic, so it is at
        // most as long as the declaration list: that, plus the constructor
        // hop, bounds the walk on any input without cutting a valid chain short.
        for binding in service_bindings(prog, &actor.typ, prog.decs.len() + 1) {
            docs.methods.insert(binding.id.clone(), binding.docs.clone());
            if let IDLType::FuncT(func) = &binding.typ {
                let args: Vec<TypeDoc> =
                    func.args.iter().map(|ty| type_doc(&ty.typ, &[])).collect();
                let rets: Vec<TypeDoc> =
                    func.rets.iter().map(|ty| type_doc(&ty.typ, &[])).collect();
                if args.iter().chain(&rets).any(|doc| !doc.fields.is_empty()) {
                    docs.signatures.insert(binding.id.clone(), (args, rets));
                }
            }
        }
    }
    docs
}

/// The method bindings of a service type in the syntax tree: declared inline,
/// or through a constructor (`service : (Init) -> { … }`), or by name
/// (`service : S` with `type S = service { … }`), followed through declarations
/// for at most `hops` steps.
fn service_bindings<'a>(prog: &'a IDLProg, ty: &'a IDLType, hops: usize) -> &'a [Binding] {
    match ty {
        IDLType::ServT(bindings) => bindings,
        IDLType::ClassT(_, inner) if hops > 0 => service_bindings(prog, inner, hops - 1),
        IDLType::VarT(name) if hops > 0 => prog
            .decs
            .iter()
            .find_map(|dec| match dec {
                Dec::TypD(binding) if &binding.id == name => {
                    Some(service_bindings(prog, &binding.typ, hops - 1))
                }
                _ => None,
            })
            .unwrap_or(&[]),
        _ => &[],
    }
}

/// A type's comments: its own, then its fields' — keyed by field id — with a
/// nested record's or variant's fields recursively, and through an `opt` or
/// `vec` as well: the field comments of `opt record { … }` are the record's.
fn type_doc(ty: &IDLType, docs: &[String]) -> TypeDoc {
    let mut doc = TypeDoc { docs: docs.to_vec(), fields: Default::default() };
    match ty {
        IDLType::RecordT(fields) | IDLType::VariantT(fields) => {
            for field in fields {
                let nested = type_doc(&field.typ, &[]);
                let field_doc = FieldDoc {
                    docs: field.docs.clone(),
                    ty: (!nested.is_empty()).then(|| Box::new(nested)),
                };
                if !field_doc.is_empty() {
                    doc.fields.insert(field.label.get_id(), field_doc);
                }
            }
        }
        IDLType::OptT(inner) | IDLType::VecT(inner) => doc.fields = type_doc(inner, &[]).fields,
        _ => {}
    }
    doc
}

/// The width candid's printer lays a signature or a comment-less type out at:
/// its own default, so those parts read exactly as candid would print them.
const DID_LINE_WIDTH: usize = 80;

/// The sub-service as `.did` text: the type definitions named in `order` (the
/// interface's own order), then `service : { … }` with `methods`, each with
/// the comments `docs` carries for it. A record's or variant's field comments
/// are printed through `opt` and `vec` wrappers too, which candid's own
/// `compile_with_docs` cannot (it descends into a record that sits directly in
/// a type or a field only); everything carrying no field comment is laid out
/// by candid's printer, so the text is the Candid it would print. The
/// service's init arguments are left out: they are not needed to call a method.
fn print_subset(
    env: &TypeEnv,
    order: &[&str],
    docs: &InterfaceDocs,
    methods: &[(String, Type)],
) -> String {
    use candid::pretty::candid::{pp_function, pp_text, pp_ty};
    let mut out = String::new();
    for name in order {
        let Ok(ty) = env.find_type(name) else { continue };
        let doc = docs.types.get(*name);
        push_comment_lines(&mut out, doc.map(|doc| doc.docs.as_slice()), "");
        let ident = pp_text(name).pretty(DID_LINE_WIDTH).to_string();
        let ty = type_text(ty, doc, "");
        out.push_str(&format!("type {ident} = {ty};\n"));
    }
    push_comment_lines(&mut out, Some(&docs.service), "");
    out.push_str("service : {\n");
    for (name, ty) in methods {
        push_comment_lines(&mut out, docs.methods.get(name).map(Vec::as_slice), "  ");
        let ident = pp_text(name).pretty(DID_LINE_WIDTH).to_string();
        // A method declared through a named function type keeps that name.
        let signature = match (ty.as_ref(), docs.signatures.get(name)) {
            (TypeInner::Func(func), Some((args, rets))) => signature_text(func, args, rets),
            (TypeInner::Func(func), None) => pp_function(func).pretty(DID_LINE_WIDTH).to_string(),
            _ => pp_ty(ty).pretty(DID_LINE_WIDTH).to_string(),
        };
        out.push_str(&format!("  {ident} : {};\n", reindent(&signature, "  ")));
    }
    out.push('}');
    out
}

/// A method's signature with the field comments its inline argument and result
/// records carry (`args` and `rets` hold one doc per type), laid out for the
/// service body, two spaces in; the modes as candid prints them.
fn signature_text(func: &Function, args: &[TypeDoc], rets: &[TypeDoc]) -> String {
    use candid::pretty::candid::pp_modes;
    let list = |types: &[Type], docs: &[TypeDoc]| {
        types
            .iter()
            .enumerate()
            .map(|(i, ty)| type_text(ty, docs.get(i), "  "))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "({}) -> ({}){}",
        list(&func.args, args),
        list(&func.rets, rets),
        pp_modes(&func.modes).pretty(DID_LINE_WIDTH)
    )
}

/// `// line` per comment line, at `indent`.
fn push_comment_lines(out: &mut String, lines: Option<&[String]>, indent: &str) {
    for line in lines.unwrap_or_default() {
        out.push_str(indent);
        out.push_str("// ");
        out.push_str(line);
        out.push('\n');
    }
}

/// A multi-line layout from candid's printer, re-indented to sit at `indent`.
fn reindent(text: &str, indent: &str) -> String {
    text.replace('\n', &format!("\n{indent}"))
}

/// A type as `.did` text at `indent`, with the field comments `doc` carries: a
/// record or variant with any is laid out one field per line, comments above,
/// nested ones recursively and through `opt` and `vec`; anything else is laid
/// out by candid's printer.
fn type_text(ty: &Type, doc: Option<&TypeDoc>, indent: &str) -> String {
    use candid::pretty::candid::{pp_label_raw, pp_ty};
    let field_docs = doc.filter(|doc| !doc.fields.is_empty());
    match ty.as_ref() {
        TypeInner::Record(fields) | TypeInner::Variant(fields) if field_docs.is_some() => {
            let is_variant = matches!(ty.as_ref(), TypeInner::Variant(_));
            let inner = format!("{indent}  ");
            let mut out = String::from(if is_variant { "variant {\n" } else { "record {\n" });
            for field in fields {
                let field_doc = field_docs.and_then(|doc| doc.fields.get(&field.id.get_id()));
                push_comment_lines(&mut out, field_doc.map(|doc| doc.docs.as_slice()), &inner);
                out.push_str(&inner);
                out.push_str(&pp_label_raw(&field.id).pretty(DID_LINE_WIDTH).to_string());
                // A variant's `null` case is written as its label alone.
                if !(is_variant && *field.ty == TypeInner::Null) {
                    out.push_str(" : ");
                    let nested = field_doc.and_then(|doc| doc.ty.as_deref());
                    out.push_str(&type_text(&field.ty, nested, &inner));
                }
                out.push_str(";\n");
            }
            out.push_str(indent);
            out.push('}');
            out
        }
        TypeInner::Opt(inner) if field_docs.is_some() => {
            format!("opt {}", type_text(inner, doc, indent))
        }
        TypeInner::Vec(inner)
            if field_docs.is_some() && !matches!(inner.as_ref(), TypeInner::Nat8) =>
        {
            format!("vec {}", type_text(inner, doc, indent))
        }
        _ => reindent(&pp_ty(ty).pretty(DID_LINE_WIDTH).to_string(), indent),
    }
}

/// Budget for the unknown names an error echoes back: the caller's own input,
/// so a small share of the limit — the declared names are what helps.
const MAX_UNKNOWN_NAMES_BYTES: usize = 1024;

/// The most of a library's error message a restricted read's error repeats.
/// The Candid parser and type checker quote what they could not read — the
/// token, the unbound name, the whole type — so repeated whole, the message
/// grows with the canister's interface: a dangling text token of U+0001s comes
/// back at five bytes per character (`\u{1}`), up to several MB from the 1 MiB
/// [`guard_candid_text`] admits, in the one reply `methods` promises to keep
/// small. The head and the tail of the message are kept: where the parser
/// says what it found and, after the quote, where it stopped and what it
/// expected.
const MAX_QUOTED_ERROR_BYTES: usize = 512;

/// `message` as a restricted read's error repeats it: whole when it keeps to
/// [`MAX_QUOTED_ERROR_BYTES`], else its head and tail, cut on character
/// boundaries, around a count of the bytes left out.
fn quoted_error(message: impl std::fmt::Display) -> String {
    let message = message.to_string();
    if message.len() <= MAX_QUOTED_ERROR_BYTES {
        return message;
    }
    let half = MAX_QUOTED_ERROR_BYTES / 2;
    let mut head = half;
    while !message.is_char_boundary(head) {
        head -= 1;
    }
    let mut tail = message.len() - half;
    while !message.is_char_boundary(tail) {
        tail += 1;
    }
    format!("{} […{} bytes left out…] {}", &message[..head], tail - head, &message[tail..])
}

/// The error for `methods` naming what the service does not declare: the
/// unknown names (as many as fit a small budget, the rest counted), then every
/// declared one, so the caller can correct the name without a second read.
fn unknown_methods_error(unknown: &[&String], service: &[(String, Type)]) -> String {
    let quoted: Vec<String> = unknown.iter().map(|m| format!("`{m}`")).collect();
    let (listed, omitted) =
        budgeted_names(quoted.iter().map(String::as_str), MAX_UNKNOWN_NAMES_BYTES);
    let declared = declared_methods_list(service);
    match (listed.is_empty(), omitted) {
        (false, 0) => {
            format!("the service declares no method named {listed}; it declares {declared}")
        }
        (false, more) => format!(
            "the service declares no method named {listed}, and {more} more; it declares {declared}"
        ),
        (true, count) => {
            let plural = if count == 1 { "" } else { "s" };
            format!(
                "the service declares none of the {count} method{plural} asked for (the name{plural} \
                 too long to repeat here); it declares {declared}"
            )
        }
    }
}

/// `N methods: a, b, c` — every name the service declares, for the errors that
/// send the caller back to choose. The list itself keeps to
/// [`MAX_SERVICE_SUBSET_BYTES`]: past that it is cut and the rest counted, so a
/// service with thousands of methods cannot turn the error into the very reply
/// size the limit exists to avoid.
fn declared_methods_list(service: &[(String, Type)]) -> String {
    let count = service.len();
    let plural = if count == 1 { "" } else { "s" };
    let names = service.iter().map(|(name, _)| name.as_str());
    let (listed, omitted) = budgeted_names(names, MAX_SERVICE_SUBSET_BYTES);
    match omitted {
        0 => format!("{count} method{plural}: {listed}"),
        omitted if listed.is_empty() => format!(
            "{count} method{plural}, none of whose names fits in a \
             {MAX_SERVICE_SUBSET_BYTES}-byte list ({omitted} omitted)"
        ),
        omitted => format!("{count} method{plural}: {listed}, and {omitted} more"),
    }
}

/// `names` joined by `, `, as many as fit `budget` bytes — every name held to
/// it, the first included: an identifier can be tens of KB on its own within
/// the input guard — and how many did not fit.
fn budgeted_names<'a>(names: impl IntoIterator<Item = &'a str>, budget: usize) -> (String, usize) {
    let mut listed = String::new();
    let mut omitted = 0;
    for name in names {
        let separator = if listed.is_empty() { 0 } else { 2 };
        if listed.len() + separator + name.len() > budget {
            omitted += 1;
            continue;
        }
        if separator > 0 {
            listed.push_str(", ");
        }
        listed.push_str(name);
    }
    (listed, omitted)
}

/// Every method name the service in `did` declares — read from the actor through
/// `TypeEnv::as_service`, which resolves a service CONSTRUCTOR
/// (`service : (InitArgs) -> { … }`, the form every real ledger publishes) and a
/// `type S = service { … }; service : S` alias as well as a bare
/// `service : { … }`. `None` when the interface cannot be read: it trips
/// [`guard_candid_text`] (CWE-674), does not parse, or declares no actor (types
/// only) — `canister_update_call` then refuses the call
/// (`compliance::unchecked_update_refusal`), since an update needs a readable
/// published interface. `Some(empty)` is a service that declares no methods.
///
/// Name-based only, like [`has_oql`]: the names are collected INSIDE the
/// deep-stack closure (the AST is `!Send`, and its recursive `Drop` stays on that
/// stack), and nothing about modes or signatures crosses back. Takes its own
/// [`on_deep_stack`], so it must not be called from inside another.
pub fn declared_methods(did: &str) -> Option<BTreeSet<String>> {
    if guard_candid_text("the `candid` interface", did).is_err() {
        return None;
    }
    on_deep_stack(|| {
        let (env, actor) = candid_parser::utils::CandidSource::Text(did).load().ok()?;
        let actor = actor?;
        let methods = env.as_service(&actor).ok()?;
        Some(methods.iter().map(|(name, _)| name.clone()).collect())
    })
    .flatten()
}

/// Whether `method` is callable as a Candid `query` in `did`: `Some(true)` for a
/// query (or composite-query) method, `Some(false)` for an update method, `None`
/// when the interface can't be parsed or the method isn't declared. Used by
/// `canister_query` to reject a Candid `method` query on an UPDATE method up front
/// (the replica rejects a query call to a non-query method) with a clear pointer to
/// `canister_update_call`, instead of an opaque runtime error.
///
/// `None` means "can't tell" — the caller fails OPEN (proceeds and lets the IC
/// decide), so an unreadable/over-limit interface never blocks a call. Guarded
/// (CWE-674) and fail-closed like [`has_oql`]: untrusted `.did` text runs through
/// [`guard_candid_text`] before `candid_parser` parses it.
pub fn is_query_method(did: &str, method: &str) -> Option<bool> {
    if guard_candid_text("the `candid` interface", did).is_err() {
        return None;
    }
    on_deep_stack(|| {
        let (env, actor) = candid_parser::utils::CandidSource::Text(did).load().ok()?;
        let actor = actor?;
        let func = env.get_method(&actor, method).ok()?;
        Some(func.is_query())
    })
    .flatten()
}

/// Enforce "prefer OQL": when a canister exposes an OQL query surface, its data
/// must be READ with an OQL query (`canister_query`'s `oql` argument), not a raw
/// Candid `method` query call. Returns the guidance message to hand back when a
/// Candid `method` query should be redirected, or `None` when it may proceed.
///
/// Called only from `canister_query`'s Candid-`method` path — OQL is read-only, so
/// update calls (`canister_update_call`) never reach here and always pass through.
/// When no interface text is available (`did == None` — neither the canister's own
/// `candid:service` metadata nor a caller-supplied `candid`), OQL can't be
/// detected, so the call passes through too (fail open: never block a call we
/// can't classify).
///
/// `not_in_oql` is the caller's assertion that the OQL surface does not cover this
/// method, and lets it through. An OQL surface is a view of a canister's *data*,
/// and nothing requires it to be total: a canister may model its records as
/// entities while leaving reads that are not records — the caller's own role, a
/// canister's logs or metrics — reachable only as Candid methods. Refusing those
/// outright made them unreachable through this server at all, which is worse than
/// a caller occasionally taking the Candid path where OQL would have served. The
/// default is unchanged, so the steer still lands on every caller that has not
/// looked at the schema; the refusal below names the flag and what to check first.
///
/// [`OQL_SURFACE_METHODS`] are the exception the flag cannot open: they *are* the
/// OQL surface, so the assertion is false for them by construction, and taking
/// them down the Candid path would walk around the OQL tools themselves — the
/// origin they require (an anonymous OQL read is refused) and, for `execute`, the
/// decode that turns a reply into rows. They stay redirected whatever the flag
/// says.
pub fn oql_query_redirect(did: Option<&str>, method: &str, not_in_oql: bool) -> Option<String> {
    if !did.is_some_and(has_oql) {
        return None;
    }
    if OQL_SURFACE_METHODS.contains(&method) {
        return Some(format!(
            "`{method}` IS this canister's OQL surface, so it is read through the OQL tools and \
             not as a Candid `method` query — `not_in_oql` does not apply to it and does not \
             change this. Use `get_canister_oql_schema` for the entity and field names, then \
             `canister_query` with the `oql` argument, which wraps `execute` and does the Candid \
             escaping and the row decoding for you. That path REQUIRES the app's \
             `derivation_origin` (from open_app); an anonymous OQL read is refused. Set \
             `not_in_oql` only for a method whose data the OQL surface does not model at all."
        ));
    }
    if not_in_oql {
        return None;
    }
    Some(
        "this canister exposes an OQL query surface, so its data is READ with an OQL query, \
         NOT a raw Candid `method` query call. Do this instead, in order: (1) `icp_oql_guide` \
         for the JSON dialect (once), (2) `get_canister_oql_schema` for the entity and field \
         names, (3) call `canister_query` again with the `oql` argument (a JSON query object) \
         instead of `method`. This canister gates data by the caller's principal, so pass the \
         app's `derivation_origin` (from open_app) — an anonymous read is rejected. \
         UPDATE calls (state changes) go through `canister_update_call`. If NO entity answers \
         this question — reads such as the caller's own role, or a canister's logs or metrics, \
         often have none — then this method is outside the OQL surface: call `canister_query` \
         again with the same `method` plus `not_in_oql: true`, which runs it as a Candid query. \
         Establish that from the schema in step (2) where you can read it; a caller reading \
         anonymously cannot (the schema needs an origin), so go by the canister's own API \
         documentation (`get_canister_api_doc`) or its Candid interface instead."
            .to_string(),
    )
}

/// The two methods that constitute an OQL surface. They are what
/// [`oql_declared`] detects, what `get_canister_oql_schema` and `canister_query`'s
/// `oql` argument wrap, and the one thing `not_in_oql` may not reach: asserting
/// that the OQL surface does not cover `schema` or `execute` is a contradiction.
pub(crate) const OQL_SURFACE_METHODS: [&str; 2] = ["schema", "execute"];

// ===========================================================================
// Empty-read auth signal (#1) + OQL `start` validation (#7) + per-entity
// examples (#8). Per-app data is gated by the CALLER's principal, so a read made
// anonymously usually returns empty — with no signal that authentication is the
// missing ingredient. These helpers turn a silent empty into an actionable one,
// computed ONLY from local facts (anonymous + empty), never by probing whether
// authenticated data exists.
// ===========================================================================

/// The most examples/entities we enumerate in `get_canister_oql_schema` (#8) and
/// in the `valid_entities` list (#7) — a schema with a huge entity count would
/// otherwise bloat the reply.
pub(crate) const MAX_OQL_ENTITIES: usize = 40;

/// Widest and tallest table [`rows_to_table`] will materialize from a reply
/// before it signals truncation (folded into `has_more`). Their product bounds
/// the dense `Vec<Vec<String>>` it builds: without a cap, a compact reply whose
/// first row declares tens of thousands of columns and that then carries
/// thousands of (even empty) rows densifies to `cols × rows` owned `String`s —
/// hundreds of MB out of an ~80 KB reply (ICPBB-384/385). The decode quota
/// (#132) does not catch this: the decoded tree stays small; the blow-up is in
/// OUR alignment loop, not candid's decoder. Real OQL pages are far smaller; a
/// larger result set is paged through `has_more` + offset, not widened here.
pub(crate) const MAX_OQL_COLUMNS: usize = 256;
pub(crate) const MAX_OQL_ROWS: usize = 1_000;

/// The #1 remediation note for a per-app read that came back EMPTY while
/// ANONYMOUS. Empty almost always means "not authenticated as your account", not
/// "no data", because the canister gates data by caller principal. `what` names
/// the empty thing ("the schema", "this query", "this query call"); `add_hint`
/// names the argument to add (a placeholder the agent fills — we NEVER bake in an
/// origin the tool guessed via app_url_default).
pub fn anonymous_empty_note(what: &str, add_hint: &str) -> String {
    format!(
        "Read anonymously (as principal 2vxsx-fae) and {what} came back empty. This canister \
         gates data by the CALLER's principal, so empty here most likely means \"not authenticated \
         as your account\", NOT \"no data\". Re-run this exact call adding {add_hint} to read as \
         your account — if you don't have it yet, open_app resolves it from the app's \
         URL or name."
    )
}

/// The `entities` array of a parsed OQL `schema` JSON: how many elements it
/// declares, and the string `name`s extracted from them (in order, de-duplicated,
/// capped at [`MAX_OQL_ENTITIES`]). The count is kept apart from the names so
/// "declares no entities" (`declared == 0`) is never confused with "declares
/// entities in a shape we can't read" (`declared > 0`, no names).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SchemaEntities {
    declared: usize,
    names: Vec<String>,
}

/// The `entities` of a parsed OQL `schema` JSON, or `None` when the document has
/// no `entities` array at all (an unrecognized shape, kept apart from "an empty
/// list" so callers never raise the auth hint on it). Feeds `start` validation
/// (#7) and the per-entity examples (#8) through [`DecodedSchema`]; the one place
/// the schema tree is walked, so a schema is parsed exactly once.
fn schema_entities(v: &serde_json::Value) -> Option<SchemaEntities> {
    let arr = v.get("entities").and_then(|e| e.as_array())?;
    let mut names: Vec<String> = Vec::new();
    for e in arr {
        if let Some(name) = e.get("name").and_then(|n| n.as_str()) {
            if !names.iter().any(|n| n == name) {
                names.push(name.to_string());
                if names.len() >= MAX_OQL_ENTITIES {
                    break;
                }
            }
        }
    }
    Some(SchemaEntities { declared: arr.len(), names })
}

/// The `start` entity of a normalized OQL query JSON, if present. Used to
/// hard-validate `start` (only) against the schema on an empty result (#7).
pub fn oql_query_start(query_json: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(query_json)
        .ok()
        .and_then(|v| v.get("start").and_then(|s| s.as_str()).map(str::to_string))
}

/// Longest name the fuzzy (edit-distance) repair will run its `O(m·n)` DP over.
/// A "did you mean?" repair only makes sense for identifier-length names, so a
/// `start` — or a (malicious) schema entity name — far longer than that is never
/// a near-miss and is skipped before the DP runs. Without this bound, an
/// attacker-sized `start` (the `oql` argument is agent-controlled) would run
/// Levenshtein against every entity and stall the async worker with pure CPU.
const MAX_FUZZY_NAME_LEN: usize = 128;

/// The closest entity name to `start`, for a "did you mean?" repair — a
/// case-insensitive exact match first, then a plural/singular flip
/// (`booking`↔`bookings`), then the smallest Levenshtein distance within a small
/// length-scaled threshold. `None` when nothing is close enough (so we never
/// suggest an unrelated entity).
pub fn closest_entity(start: &str, entities: &[String]) -> Option<String> {
    let lc = start.to_lowercase();
    // Exact, case-insensitive.
    if let Some(e) = entities.iter().find(|e| e.to_lowercase() == lc) {
        return Some((*e).clone());
    }
    // Plural/singular flip.
    if let Some(e) = entities.iter().find(|e| {
        let el = e.to_lowercase();
        el == format!("{lc}s") || format!("{el}s") == lc
    }) {
        return Some((*e).clone());
    }
    // Fuzzy phase is bounded (CWE-770 / worker stall): an over-long `start` can't
    // be a typo of a short entity name, so skip the DP entirely rather than run it
    // against every entity. The exact/plural checks above already ran.
    if lc.len() > MAX_FUZZY_NAME_LEN {
        return None;
    }
    // Small edit distance, scaled to the shorter of the two names so short names
    // demand a tighter match. Pick the nearest; ties keep the first (schema order).
    let lc_chars = lc.chars().count();
    let mut best: Option<(usize, &String)> = None;
    for e in entities {
        let el = e.to_lowercase();
        let bound = (lc.len().min(el.len()) / 3).clamp(1, 3);
        // Edit distance is at least the CHARACTER-length difference, so a name
        // whose char count differs from `start` by more than the bound can never
        // qualify — skip the O(m·n) DP for it (this also caps a malicious schema's
        // over-long entity name: it can't be within `bound` of a start that passed
        // the length cap). The difference must be counted in `char`s, not bytes:
        // `levenshtein` works on `char`s, so a byte-length difference (inflated by
        // multi-byte chars) would wrongly prune a genuine near-miss.
        if lc_chars.abs_diff(el.chars().count()) > bound {
            continue;
        }
        let d = levenshtein(&lc, &el);
        if d <= bound && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, e));
        }
    }
    best.map(|(_, e)| e.clone())
}

/// Levenshtein edit distance (two-row DP). Small helper for [`closest_entity`];
/// inputs are short entity names, so the O(mn) cost is trivial.
fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// One ready-to-run `canister_query` invocation per entity (#8) — a COMPLETE call
/// (canister_id + a minimal `{"start":<entity>,"limit":10}` OQL query in the `oql`
/// argument) that PRESERVES both halves of the call the schema was read under:
/// the identity (the same `derivation_origin` / `account`), so copying an example
/// doesn't silently drop back to anonymous, and the AUTHORIZATION (`app_url` —
/// the origin whose manifest declared this canister), so it doesn't fall back to
/// checking the manifest at the derivation origin. Those two differ for most apps
/// (13 of 17 in the built-in registry), and an example missing `app_url` is one
/// that gets refused for the very apps the fallback was meant to cover (per
/// review). Read-only. Empty when the schema exposes no entities. Each line is
/// `canister_query <compact-json-args>`.
pub fn oql_query_examples(
    canister_id: &str,
    entities: &[String],
    app_url: Option<&str>,
    derivation_origin: Option<&str>,
    account: Option<&str>,
) -> Vec<String> {
    entities
        .iter()
        .map(|entity| {
            let mut args = serde_json::Map::new();
            args.insert("canister_id".into(), serde_json::Value::String(canister_id.to_string()));
            // `oql` is a JSON-object STRING (that's what the tool takes). Build it
            // via serde_json (not format!) so an entity name containing a quote or
            // backslash — the schema is canister-supplied, hence untrusted — is
            // escaped and the example stays valid JSON.
            let query = serde_json::json!({ "start": entity, "limit": 10 }).to_string();
            args.insert("oql".into(), serde_json::Value::String(query));
            if let Some(u) = app_url {
                args.insert("app_url".into(), serde_json::Value::String(u.to_string()));
            }
            if let Some(o) = derivation_origin {
                args.insert("derivation_origin".into(), serde_json::Value::String(o.to_string()));
            }
            if let Some(a) = account {
                args.insert("account".into(), serde_json::Value::String(a.to_string()));
            }
            format!("canister_query {}", serde_json::Value::Object(args))
        })
        .collect()
}

/// Whether a decoded textual-Candid `reply` LOOKS empty — used only to attach the
/// #1 anonymous-read auth hint to a `canister_query` (Candid `method`) result, so it
/// must be conservative (a false "empty" would raise a spurious auth hint). Recognizes the
/// unambiguous empties only: the unit tuple `()`, an empty/none `opt` (`(null)`),
/// an empty vector (`(vec {})` / `(opt vec {})`), and a `variant { none }` arm.
/// Anything else — including an explicit `variant { err = … }` (which is a real
/// error, not "empty") or any reply with content — returns false.
pub fn candid_reply_is_empty(reply: &str) -> bool {
    let t = reply.trim();
    // Unit / empty tuple.
    if t == "()" {
        return true;
    }
    // Strip one layer of the outer `( … )` tuple wrapper if present.
    let inner = t.strip_prefix('(').and_then(|s| s.strip_suffix(')')).map(str::trim).unwrap_or(t);
    match inner {
        "" | "null" | "none" => true,
        _ => {
            // Whitespace-insensitive matches for the common empty shapes: an empty
            // vector `vec {}`, an opt wrapping one `opt vec {}`, and a "none" variant.
            let no_ws: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
            matches!(no_ws.as_str(), "vec{}" | "optvec{}")
                || no_ws.eq_ignore_ascii_case("variant{none}")
        }
    }
}

// ===========================================================================
// OQL execute/schema support (for `canister_query`'s `oql` path and the
// `get_canister_oql_schema` tool). The server does not model the OQL query
// language — it wraps the JSON query as the single `text` argument `execute`
// expects (so the model never hand-escapes JSON inside a Candid text literal) and
// decodes the tabular reply.
// ===========================================================================

/// Validate that an OQL `query` is a JSON object and return it re-serialized
/// compactly. `execute` takes one JSON object as text; validating here catches
/// malformed input before the call and normalizes formatting.
pub fn normalize_oql_query(query: &str) -> Result<String, String> {
    if query.len() > MAX_CANDID_TEXT_BYTES {
        return Err(format!(
            "the OQL query is too large ({} bytes; limit {MAX_CANDID_TEXT_BYTES})",
            query.len()
        ));
    }
    let value: serde_json::Value =
        serde_json::from_str(query).map_err(|e| format!("`query` must be valid JSON: {e}"))?;
    if !value.is_object() {
        return Err(
            "`query` must be a JSON object, e.g. {\"start\":\"employee\",\"limit\":10}".to_string()
        );
    }
    Ok(value.to_string())
}

/// Encode a single `text` argument (the OQL query JSON) for `execute` — built as
/// a typed Candid value, so there is no textual escaping to get wrong.
pub fn encode_text_arg(text: &str) -> Result<Vec<u8>, String> {
    IDLArgs::new(&[IDLValue::Text(text.to_string())])
        .to_bytes()
        .map_err(|e| format!("could not encode the query argument: {e}"))
}

/// Encode the empty argument tuple `()` for `schema`.
pub fn encode_unit_arg() -> Result<Vec<u8>, String> {
    IDLArgs::new(&[]).to_bytes().map_err(|e| format!("could not encode arguments: {e}"))
}

/// The parsed outcome of an OQL `execute` reply.
pub enum OqlResult {
    /// A decoded table: column names, string-rendered rows, and the paging flag.
    Table { columns: Vec<String>, rows: Vec<Vec<String>>, has_more: bool },
    /// The canister returned its error arm (e.g. `variant { err = "…" }`).
    QueryError(String),
    /// The reply's first row declared MORE than [`MAX_OQL_COLUMNS`] columns, so we
    /// refuse to densify a table that wide (unbounded `cols × rows` allocation,
    /// ICPBB-384/385). Distinct from row truncation on purpose: the dropped
    /// columns are chosen by the query's `select`, not by `offset`, so this is NOT
    /// pageable and must never be surfaced as `has_more`. The caller turns it into
    /// guidance to narrow `select`. Carries the actual column count for that hint.
    TooManyColumns { column_count: usize },
    /// The reply didn't match a recognizable OQL result shape; carries the raw
    /// decoded textual Candid so the caller can still surface the data.
    Unrecognized(String),
}

/// What [`rows_to_table`] made of a `rows : vec vec Cell` value. Keeps the two
/// truncation reasons apart so the caller can treat them differently: only ROW
/// truncation is pageable (→ `has_more`); a too-wide first row is refused.
enum TableOutcome {
    /// A densified table (at most [`MAX_OQL_ROWS`] rows). `rows_truncated` is true
    /// when rows past the cap were dropped — recoverable via a higher `offset`.
    Table { columns: Vec<String>, rows: Vec<Vec<String>>, rows_truncated: bool },
    /// The first row declared `column_count` (> [`MAX_OQL_COLUMNS`]) columns.
    TooWide { column_count: usize },
}

/// Decode an `execute` reply into a table. `did` (the canister interface) is used
/// to recover field names — without it the wire format hashes them and the shape
/// generally can't be recognized, so we fall back to `Unrecognized` with the raw
/// reply rather than guessing.
pub fn parse_execute_reply(did: Option<&str>, reply: &[u8]) -> OqlResult {
    // Decode the attacker-controlled reply AND walk/render the decoded tree on the
    // deep stack (CWE-674). candid's `from_bytes*` decode recurses per nesting
    // level but is depth-bounded by candid's own `stacker::remaining_stack()` guard
    // (an over-deep reply returns "undecodable", NOT a process abort — see
    // `decode_reply_rejects_a_deep_opt_chain_instead_of_aborting`). The imcp2 walks
    // that follow — the recursive `extract_oql`/`cell_scalar`, the `Display`
    // fallback, and the tree's recursive `Drop` — recurse per level too, but only
    // over that already depth-bounded tree, with the deep stack as headroom. The
    // whole thing (creation through drop of the `IDLArgs`) stays on the deep stack;
    // only the rendered `OqlResult` (owned strings) crosses back. One
    // `on_deep_stack`, never nested: `decode_args_with_did` decodes in place.
    on_deep_stack(move || {
        let decoded = match did.and_then(|d| decode_args_with_did(d, "execute", reply)) {
            Some(args) => args,
            None => match IDLArgs::from_bytes_with_config(reply, &reply_decoder_config()) {
                Ok(args) => args,
                Err(e) => return OqlResult::Unrecognized(format!("(undecodable reply: {e})")),
            },
        };
        match decoded.args.into_iter().next() {
            Some(val) => {
                extract_oql(&val).unwrap_or_else(|| OqlResult::Unrecognized(val.to_string()))
            }
            None => OqlResult::Unrecognized("(empty reply)".to_string()),
        }
    })
    .unwrap_or_else(|| {
        OqlResult::Unrecognized("(could not spawn a thread to decode the reply)".to_string())
    })
}

/// Decode a reply that is a single `text` value (e.g. `schema` or the API-doc
/// method): the bare string. A non-text single value falls back to its type-less
/// rendering; a reply with MORE than one value renders the whole `IDLArgs` tuple
/// (so nothing is silently dropped, even though these methods return one value by
/// contract); an undecodable reply yields an explanatory string.
pub fn decode_text_reply(reply: &[u8]) -> String {
    try_decode_text_reply(reply).unwrap_or_else(|explanation| explanation)
}

/// [`decode_text_reply`] with the two outcomes kept apart: `Ok` is the rendered
/// reply (the bare text, or the rendering of a non-text value / tuple), `Err` the
/// explanatory string for a reply that could not be decoded at all.
fn try_decode_text_reply(reply: &[u8]) -> Result<String, String> {
    // Decode, match, render, and drop the attacker-controlled reply on the deep
    // stack (CWE-674). candid's `from_bytes` decode recurses per nesting level but
    // is depth-bounded by candid's own `stacker::remaining_stack()` guard (an
    // over-deep reply returns "undecodable", NOT a process abort). The `Display` of
    // a non-text single value / the whole tuple and the tree's recursive `Drop`
    // recurse per level too, but only over that already depth-bounded tree, with
    // the deep stack as headroom. Only the resulting `String` crosses back.
    on_deep_stack(|| {
        let args = match IDLArgs::from_bytes_with_config(reply, &reply_decoder_config()) {
            Ok(a) => a,
            Err(e) => return Err(format!("(undecodable reply: {e})")),
        };
        Ok(match args.args.as_slice() {
            [] => "(empty reply)".to_string(),
            [IDLValue::Text(s)] => s.clone(),
            [single] => single.to_string(),
            _ => args.to_string(),
        })
    })
    .unwrap_or_else(|| Err("(could not spawn a thread to decode the reply)".to_string()))
}

/// Largest `schema` reply text this server hands onward. A real OQL catalogue
/// (at most [`MAX_OQL_ENTITIES`] entities are ever enumerated, each with a handful
/// of fields and edges) is a few KB; the IC lets a reply carry ~2 MiB. Everything
/// downstream of [`decode_schema_reply`] — the JSON parse, the text block, the
/// structured content, the response body — is a small multiple of this bound.
/// The reply is decoded against its declared `(text)` type first (see
/// [`try_decode_schema_text`]) so that this cap, not candid's decoding quota, is
/// the operative bound on the schema's size.
pub(crate) const MAX_OQL_SCHEMA_BYTES: usize = 256 * 1024;

/// A canister's decoded OQL `schema` reply: the text to hand onward plus the
/// entity names extracted from the one JSON parse [`decode_schema_reply`] does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSchema {
    /// The reply text, verbatim, whether or not it parsed as JSON. Never
    /// re-rendered: the consumer is a model, compact JSON is fewer tokens, and
    /// indented output grows with depth × lines (a nest of `d` arrays renders to
    /// `2·d²` bytes from `2·d`), so passing the bytes through is both the cheapest
    /// and the only size-linear rendering.
    pub text: String,
    /// `Some` when the JSON carries an `entities` array (possibly empty); `None`
    /// when it doesn't parse or lacks the key (an unrecognized shape).
    entities: Option<SchemaEntities>,
}

impl DecodedSchema {
    /// The declared entity names (see [`schema_entities`]) — empty for an
    /// unparseable/unrecognized schema as well as for one that lists none.
    pub fn entity_names(&self) -> &[String] {
        self.entities.as_ref().map(|e| e.names.as_slice()).unwrap_or(&[])
    }

    /// The entity names, or `None` when the schema was NOT recognized: no
    /// `entities` array (unparseable text, or a document without the key), or an
    /// array whose elements carry no string `name` at all. `Some(&[])` therefore
    /// means exactly "declares zero entities" — the one case a caller may report as
    /// "this account sees no entities" rather than leave undiagnosed.
    pub fn recognized_entity_names(&self) -> Option<&[String]> {
        match &self.entities {
            Some(e) if e.declared == 0 || !e.names.is_empty() => Some(e.names.as_slice()),
            _ => None,
        }
    }

    /// Whether the schema declares NO entities (an `entities` array with zero
    /// elements) — the caller-gated "empty schema" an anonymous read yields when
    /// the app shows a principal only the entities it may see. Conservative: a
    /// schema that doesn't parse as the expected `{"entities":[...]}` shape, or
    /// whose elements we can't read names from, is NOT empty (so we never raise a
    /// false auth hint on an unrecognized shape).
    pub fn is_empty(&self) -> bool {
        self.entities.as_ref().is_some_and(|e| e.declared == 0)
    }
}

/// Decode a `schema` reply — a single `text` (the JSON catalogue) — into a
/// [`DecodedSchema`]. `Err` when the text exceeds [`MAX_OQL_SCHEMA_BYTES`]: an
/// over-large schema is refused up front rather than parsed, copied and
/// serialized several times over. Text that isn't JSON is passed through verbatim (with no entities) — as is the explanatory
/// string for a reply that doesn't decode at all (linear in the reply, and what
/// every text-reply tool surfaces for one).
pub fn decode_schema_reply(reply: &[u8]) -> Result<DecodedSchema, String> {
    match try_decode_schema_text(reply) {
        Ok(text) => schema_from_text(text),
        Err(explanation) => Ok(DecodedSchema { text: explanation, entities: None }),
    }
}

/// The text of a `schema` reply, decoded as its declared `(text)` return type
/// straight into a `String`. Decoding into a concrete Rust type charges
/// [`REPLY_DECODING_QUOTA`] once per byte, whereas decoding into a dynamic
/// `IDLValue` (what [`decode_text_reply`] does — candid costs that as "untyped"
/// even when a type is supplied) charges 50× and so calls any text over ~60 KB
/// "undecodable", which would make [`MAX_OQL_SCHEMA_BYTES`] unreachable and hand a
/// merely large schema on as an error dump. A reply that isn't exactly one `text`
/// falls back to the rendering every text-reply tool gives (so a
/// contract-violating reply still surfaces as before).
fn try_decode_schema_text(reply: &[u8]) -> Result<String, String> {
    let typed = on_deep_stack(|| {
        let mut de =
            candid::de::IDLDeserialize::new_with_config(reply, &reply_decoder_config()).ok()?;
        let text: String = de.get_value().ok()?;
        de.done().ok()?;
        Some(text)
    })
    .flatten();
    match typed {
        Some(text) => Ok(text),
        // Sequential, not nested: the typed decode's deep-stack call has returned.
        None => try_decode_text_reply(reply),
    }
}

/// The bounded, parse-once half of [`decode_schema_reply`], over the decoded text.
pub(crate) fn schema_from_text(text: String) -> Result<DecodedSchema, String> {
    if text.len() > MAX_OQL_SCHEMA_BYTES {
        return Err(format!(
            "the OQL schema reply is too large to process ({} bytes; limit {MAX_OQL_SCHEMA_BYTES})",
            text.len()
        ));
    }
    // One parse, for the entity extraction only — the text itself is handed on
    // untouched. The tree is bounded by the byte cap above and by serde_json's
    // recursion limit.
    let entities =
        serde_json::from_str::<serde_json::Value>(&text).ok().and_then(|v| schema_entities(&v));
    Ok(DecodedSchema { text, entities })
}

/// The canister's API-documentation method name, if it declares one — `getApiDoc`
/// or `get_api_doc`, checked in that order (a canister uses one naming style).
/// Guarded (CWE-674) and fail-closed like the OQL detection: `None` if the
/// interface can't be parsed or declares neither.
pub fn api_doc_method(did: &str) -> Option<&'static str> {
    if guard_candid_text("the `candid` interface", did).is_err() {
        return None;
    }
    on_deep_stack(|| {
        let Ok((env, Some(actor))) = candid_parser::utils::CandidSource::Text(did).load() else {
            return None;
        };
        api_doc_declared(&env, &actor)
    })
    .flatten()
}

/// Decode a reply against the declared return types of `method` in `did`,
/// returning the structured `IDLArgs` (field names recovered). None on any
/// guard/parse/decode failure.
///
/// MUST run on the deep stack: it parses the untrusted `.did` and decodes the reply,
/// both of which recurse unguarded (CWE-674), and the returned `IDLArgs` is later
/// walked and dropped by the caller. Its sole caller ([`parse_execute_reply`]) wraps
/// the whole decode-and-render in one [`on_deep_stack`], so this must NOT take its own
/// (a nested `on_deep_stack` could exhaust the parse permits and wait on itself).
fn decode_args_with_did(did: &str, method: &str, bytes: &[u8]) -> Option<IDLArgs> {
    guard_candid_text("the `candid` interface", did).ok()?;
    let (env, actor) = candid_parser::utils::CandidSource::Text(did).load().ok()?;
    let actor = actor?;
    let func = env.get_method(&actor, method).ok()?;
    IDLArgs::from_bytes_with_types_with_config(bytes, &env, &func.rets, &reply_decoder_config())
        .ok()
}

/// Recognize an OQL result value: a `record { hasMore; rows }`, optionally
/// wrapped in a `variant { ok = … }` / `variant { err = … }`.
fn extract_oql(val: &IDLValue) -> Option<OqlResult> {
    match val {
        IDLValue::Record(fields) => {
            let rows_val = field_by_name(fields, "rows")?;
            let has_more = matches!(field_by_name(fields, "hasMore"), Some(IDLValue::Bool(true)));
            match rows_to_table(rows_val)? {
                TableOutcome::Table { columns, rows, rows_truncated } => Some(OqlResult::Table {
                    columns,
                    rows,
                    // Only ROW truncation is pageable, so only it may raise
                    // `has_more` (whose contract is "more rows — page with a higher
                    // `offset`"). Column truncation becomes TooManyColumns below:
                    // paging can't recover dropped columns, so conflating it with
                    // `has_more` would loop the agent forever on a wide final page.
                    has_more: has_more || rows_truncated,
                }),
                TableOutcome::TooWide { column_count } => {
                    Some(OqlResult::TooManyColumns { column_count })
                }
            }
        }
        IDLValue::Variant(var) => {
            let arm = &var.0;
            let name = label_name(&arm.id);
            if name.eq_ignore_ascii_case("ok") || name.eq_ignore_ascii_case("success") {
                // Known success arm — descend into the wrapped record.
                extract_oql(&arm.val)
            } else if name.eq_ignore_ascii_case("err") || name.eq_ignore_ascii_case("error") {
                Some(OqlResult::QueryError(cell_scalar(&arm.val)))
            } else {
                // Any other arm: don't assume it's an OQL result — fail closed to
                // Unrecognized (the caller surfaces the raw reply) rather than
                // recursing into an arbitrary variant.
                None
            }
        }
        _ => None,
    }
}

/// Turn the `rows : vec vec Cell` value into a [`TableOutcome`]. The column set
/// is the first row's distinct cell names; every row is then aligned to it by
/// name (per the primer: read cells by name, never by position).
///
/// Two independent bounds cap the dense `cols × rows` allocation an
/// attacker-controlled reply could otherwise force (ICPBB-384/385), reported
/// SEPARATELY because they page differently:
///
///   * **width** — if the first row declares more than [`MAX_OQL_COLUMNS`]
///     distinct columns the table is refused ([`TableOutcome::TooWide`]). The
///     column set is chosen by the query's `select`, not by `offset`, so a
///     truncated-wide table is not recoverable by paging; the caller asks the
///     agent to narrow `select`. Refusing at the first row also bounds the dense
///     table before any row is materialized.
///   * **height** — rows past [`MAX_OQL_ROWS`] are not materialized and
///     `rows_truncated` is set, which the caller folds into `has_more` (a higher
///     `offset` DOES page these).
///
/// EVERY row's intermediate allocation is bounded to `O(columns)` too, not just
/// the final table: a row is aligned by rendering ONLY the cells whose name is a
/// known column (a `col_pos` lookup), so a reply with a narrow first row and a
/// later row carrying tens of thousands of junk cells cannot force a large
/// transient `Vec` before alignment. The per-cell scan is O(1)-space; a row's
/// junk cells cost a lookup each but allocate nothing. (This keeps the bound
/// local, rather than leaning on the decode quota to size intermediates.)
///
/// Fail-closed: `None` (→ Unrecognized) if the value isn't a vec, if any row
/// isn't a vec, or if the first row yields no named cells — so a malformed /
/// non-OQL reply degrades to the raw Candid rather than a bogus "0 columns"
/// table. An empty `rows` (a query that matched nothing) is the one legitimate
/// zero-column case and returns an empty table.
fn rows_to_table(rows_val: &IDLValue) -> Option<TableOutcome> {
    let IDLValue::Vec(rows) = rows_val else {
        return None;
    };
    if rows.is_empty() {
        return Some(TableOutcome::Table {
            columns: Vec::new(),
            rows: Vec::new(),
            rows_truncated: false,
        });
    }
    let mut columns: Vec<String> = Vec::new();
    // Column name → its position in `columns` (first occurrence). Owned keys so
    // the map does not borrow `columns` (which is moved into the result), and
    // bounded to at most MAX_OQL_COLUMNS entries.
    let mut col_pos: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut out_rows: Vec<Vec<String>> = Vec::new();
    let mut rows_truncated = false;
    for row in rows {
        // Stop materializing once the row cap is hit; the remainder is `has_more`.
        if out_rows.len() >= MAX_OQL_ROWS {
            rows_truncated = true;
            break;
        }
        let IDLValue::Vec(cells) = row else {
            return None;
        };

        if columns.is_empty() {
            // First row establishes the columns (distinct names, first-occurrence
            // order). Count named cells with a plain counter — no allocation — so a
            // too-wide row is detected without ever building a full-width `Vec`.
            let mut named = 0usize;
            let mut over_wide = false;
            for cell in cells {
                if let IDLValue::Record(cf) = cell {
                    if let Some(IDLValue::Text(name)) = field_by_name(cf, "name") {
                        named += 1;
                        if !col_pos.contains_key(name.as_str()) {
                            if columns.len() == MAX_OQL_COLUMNS {
                                // A distinct name beyond the cap: refuse (keep
                                // scanning only to count, `col_pos` stays capped).
                                over_wide = true;
                            } else {
                                col_pos.insert(name.clone(), columns.len());
                                columns.push(name.clone());
                            }
                        }
                    }
                }
            }
            if named == 0 {
                // First row carried no named cells — not a recognizable OQL row.
                return None;
            }
            if over_wide {
                // Refuse rather than silently drop columns the query asked for; the
                // dropped set is chosen by `select`, not `offset`, so paging can't
                // recover it. `named` is the declared cell count (== column count
                // for a well-formed reply with no duplicate names).
                return Some(TableOutcome::TooWide { column_count: named });
            }
        }

        // Align this row to `columns`, rendering ONLY cells whose name is a known
        // column (first occurrence wins). Allocates O(columns), never O(cells).
        let mut aligned = vec![String::new(); columns.len()];
        let mut filled = vec![false; columns.len()];
        for cell in cells {
            if let IDLValue::Record(cf) = cell {
                if let Some(IDLValue::Text(name)) = field_by_name(cf, "name") {
                    if let Some(&pos) = col_pos.get(name.as_str()) {
                        if !filled[pos] {
                            filled[pos] = true;
                            aligned[pos] =
                                field_by_name(cf, "value").map(cell_scalar).unwrap_or_default();
                        }
                    }
                }
            }
        }
        out_rows.push(aligned);
    }
    Some(TableOutcome::Table { columns, rows: out_rows, rows_truncated })
}

/// Render one OQL cell value as a scalar string. Cell values are wrapped in a
/// `variant` (per the primer), so unwrap one level; text/principal are shown bare
/// and everything else falls back to Candid's own `Display`.
fn cell_scalar(v: &IDLValue) -> String {
    match v {
        IDLValue::Variant(var) => cell_scalar(&var.0.val),
        IDLValue::Opt(inner) => cell_scalar(inner),
        IDLValue::Text(s) => s.clone(),
        IDLValue::Principal(p) => p.to_text(),
        other => other.to_string(),
    }
}

/// Look up a record field by its (named) label. Matches `Label::Named` directly
/// so the hot decode loop doesn't allocate a `String` per field just to compare
/// against a constant key. The typed decode path recovers `Label::Named` for the
/// OQL fields we ask for ("rows", "hasMore", "name", "value"); a hashed
/// (`Label::Id`) label never equals a non-numeric key anyway.
fn field_by_name<'a>(fields: &'a [IDLField], name: &str) -> Option<&'a IDLValue> {
    fields.iter().find(|f| matches!(&f.id, Label::Named(n) if n == name)).map(|f| &f.val)
}

fn label_name(l: &Label) -> String {
    match l {
        Label::Named(s) => s.clone(),
        Label::Id(n) | Label::Unnamed(n) => n.to_string(),
    }
}

/// Render a decoded OQL table as GitHub-flavored markdown, with a trailing
/// row-count / paging note.
pub fn render_table(columns: &[String], rows: &[Vec<String>], has_more: bool) -> String {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('|', "\\|").replace('\n', " ");
    if columns.is_empty() {
        return format!(
            "0 columns / {} row(s){}.",
            rows.len(),
            if has_more { " — more available" } else { "" }
        );
    }
    let mut out = String::new();
    out.push_str("| ");
    out.push_str(&columns.iter().map(|c| esc(c)).collect::<Vec<_>>().join(" | "));
    out.push_str(" |\n|");
    for _ in columns {
        out.push_str(" --- |");
    }
    out.push('\n');
    for row in rows {
        let cells: Vec<String> =
            (0..columns.len()).map(|i| esc(row.get(i).map(String::as_str).unwrap_or(""))).collect();
        out.push_str("| ");
        out.push_str(&cells.join(" | "));
        out.push_str(" |\n");
    }
    out.push_str(&format!(
        "\n{} row(s){}.",
        rows.len(),
        if has_more { " — more available; re-query with a higher `offset` to page" } else { "" }
    ));
    out
}

/// Perform a query or update call and return the raw Candid reply bytes.
pub async fn raw_call(
    agent: &Agent,
    canister: Principal,
    method: &str,
    arg: Vec<u8>,
    is_query: bool,
) -> Result<Vec<u8>, ic_agent::AgentError> {
    if is_query {
        agent.query(&canister, method).with_arg(arg).call().await
    } else {
        agent.update(&canister, method).with_arg(arg).call_and_wait().await
    }
}

#[cfg(test)]
mod tests {
    // CWE-789 (ICPBB-438): a ~13-byte reply declaring 40M zero-byte `vec null`
    // elements would, without a decoding quota, drive a multi-GB allocation and an
    // uncatchable abort. The `reply_decoder_config` quota bounds it, so the decode
    // returns the ordinary "not decodable" error instead of killing the process.
    #[test]
    fn decode_reply_rejects_a_vec_null_bomb_instead_of_aborting() {
        fn uleb128(mut n: u64) -> Vec<u8> {
            let mut out = Vec::new();
            loop {
                let b = (n & 0x7f) as u8;
                n >>= 7;
                if n == 0 {
                    out.push(b);
                    break;
                }
                out.push(b | 0x80);
            }
            out
        }
        // DIDL | one type T0 = vec (6d) null (7f) | one arg of T0 (01 00) | count.
        let mut bomb = vec![0x44, 0x49, 0x44, 0x4c, 0x01, 0x6d, 0x7f, 0x01, 0x00];
        bomb.extend(uleb128(40_000_000));
        assert!(bomb.len() <= 16, "the bomb is tiny on the wire: {} bytes", bomb.len());
        // Type-less path (did = None). Must return the decode-error string, not abort.
        let out = super::decode_reply(None, "m", &bomb);
        assert!(out.contains("not decodable"), "expected the decode-error path, got: {out:.120}");
    }

    // CWE-674 DEPTH counterpart to the breadth bomb above. A compact reply can
    // nest hundreds of thousands of `opt` levels (`type t = opt t`, one wire byte
    // per level), and candid's decoder, `IDLArgs`' `Display`, and the tree's
    // recursive `Drop` each recurse once per level — so without a depth bound a
    // ~300 KB reply would overflow the deep-stack thread and abort the process,
    // dropping every session. `REPLY_DECODING_QUOTA` bounds BREADTH, not depth;
    // DEPTH is bounded by candid's own `stacker::remaining_stack()` recursion
    // guard, which returns a decode error before the stack is exhausted (on any
    // stack size). This pins that: a 300k-deep `opt` reply must degrade to the
    // ordinary "not decodable" error, never a crash. It regression-guards against
    // a candid downgrade/regression that would drop the recursion guard.
    #[test]
    fn decode_reply_rejects_a_deep_opt_chain_instead_of_aborting() {
        // DIDL | 1 type: T0 = opt(6e) T0(00) | 1 arg of T0 (01 00) | value bytes.
        let mut deep = vec![0x44, 0x49, 0x44, 0x4c, 0x01, 0x6e, 0x00, 0x01, 0x00];
        deep.extend(std::iter::repeat_n(0x01u8, 300_000)); // 300k `opt` present tags
        deep.push(0x00); // a final null (opt absent) terminates the chain
        assert!(deep.len() < 350_000, "compact on the wire: {} bytes", deep.len());
        // Type-less path (did = None): decode + render + drop on the deep stack.
        // Require the genuine decode-error string: candid's recursion guard MUST
        // have run and rejected the chain. Accepting the "(could not spawn …)"
        // fallback would let a thread-spawn failure — which never reaches the
        // guard — pass the test, defeating its purpose.
        let out = super::decode_reply(None, "m", &deep);
        assert!(
            out.contains("not decodable"),
            "deep opt chain must reach candid's guard and decode-error gracefully, got: {out:.120}"
        );
    }

    // CWE-674: the pre-parse guard rejects over-deep / oversized textual Candid
    // (which would otherwise stack-overflow candid_parser and abort the process),
    // without false-positiving on realistic values.
    #[test]
    fn candid_guard_rejects_deep_and_oversized() {
        use super::{guard_candid_text, MAX_CANDID_TEXT_BYTES};
        // Realistic, shallow values/interfaces pass.
        assert!(guard_candid_text("v", "()").is_ok());
        assert!(guard_candid_text("v", "(record { a = opt 1; b = vec { 1; 2; 3 } })").is_ok());
        // The finding's exact vector: keyword nesting with NO brackets is caught.
        let deep_opt = format!("{}1", "opt ".repeat(5000));
        assert!(guard_candid_text("v", &deep_opt).is_err(), "deep opt-chain must be refused");
        // Bracket nesting is caught too.
        assert!(guard_candid_text("v", &"{".repeat(200)).is_err(), "deep brackets must be refused");
        // Mixed prefix+group nesting must count BOTH levels per step (each
        // `opt record {` is depth 2), so the `opt` prefix isn't lost to the
        // following `record` keyword. 100 levels ⇒ ~200 frames ⇒ refused.
        let deep_mixed = format!("{}1{}", "opt record { a = ".repeat(100), " }".repeat(100),);
        assert!(
            guard_candid_text("v", &deep_mixed).is_err(),
            "deep opt-record nesting must be refused (no prefix under-count)"
        );
        // ...but a shallow mixed value stays well under the limit.
        assert!(
            guard_candid_text("v", "(opt record { a = opt variant { b = vec { 1; 2 } } })").is_ok()
        );
        // Oversized-but-shallow input is caught by the byte cap.
        let big = "0,".repeat(MAX_CANDID_TEXT_BYTES);
        assert!(guard_candid_text("v", &big).is_err(), "oversized input must be refused");
        // No false positives: brackets inside a STRING don't count, and many
        // SIBLING (non-nested) opts stay shallow.
        assert!(guard_candid_text("v", &format!("\"{}\"", "(".repeat(10_000))).is_ok());
        assert!(guard_candid_text("v", &format!("(record {{ {} }})", "a = opt 1; ".repeat(1000)))
            .is_ok());
    }

    // CWE-674, comment-hidden quote: `candid_parser`'s lexer drops `//` and
    // `/* */` comments (block comments NEST) in both grammars, so the guard must
    // too. A `"` inside a comment used to look like the start of a string literal
    // to the scanner, which then swallowed every following byte at depth 0 and
    // returned Ok — while the parser, seeing only a comment, went on to parse the
    // arbitrarily deep value behind it and overflowed the stack.
    #[test]
    fn candid_guard_is_comment_aware() {
        use super::guard_candid_text;
        // The premise, straight from the parser: a quote inside a comment is not
        // a string, and the value AFTER the comment is parsed normally. That is
        // exactly what a comment-blind guard would fail to account for.
        for hidden in ["//\"\n", "/*\"*/", "/* /* \" */ */"] {
            assert!(
                candid_parser::parse_idl_args(&format!("({hidden}opt opt 0)")).is_ok(),
                "candid_parser is expected to skip {hidden:?} and parse what follows"
            );
        }
        let deep = format!("{}0", "opt ".repeat(5000));
        // Every way of hiding a quote in a CLOSED comment must still be refused.
        for hidden in [
            "//\"\n",
            "// \" trailing text\n",
            "/*\"*/",
            "/* \" */",
            "/* /* \" */ */", // block comments nest, exactly as the lexer counts them
            "//\"\n//\"\n",
        ] {
            let attack = format!("({hidden}{deep})");
            assert!(
                guard_candid_text("v", &attack).is_err(),
                "quote hidden in {hidden:?} must not disable the depth scan"
            );
            // The same holds for the `.did` path and for bracket-only nesting.
            assert!(
                guard_candid_text("v", &format!("{hidden}{}", "{".repeat(200))).is_err(),
                "quote hidden in {hidden:?} must not disable bracket counting"
            );
        }
        // A comment may also sit BETWEEN a prefix and the group it wraps: the
        // `opt` must survive the comment and still outlive `record`'s braces.
        let deep_commented =
            format!("{}1{}", "opt /* c */ record // c\n { a = ".repeat(100), " }".repeat(100),);
        assert!(
            guard_candid_text("v", &deep_commented).is_err(),
            "a comment between `opt` and `record {{` must not drop the prefix"
        );

        // No false positives: comments are trivia, and `//` or `/*` INSIDE a
        // string is ordinary string content, not a comment.
        assert!(guard_candid_text(
            "v",
            "// the service\nservice : { /* a method */ f : (nat) -> (nat) query; }"
        )
        .is_ok());
        assert!(guard_candid_text("v", "(opt /* c */ record /* c */ { a = opt 1 })").is_ok());
        assert!(guard_candid_text("v", &format!("(\"// {}\")", "(".repeat(10_000))).is_ok());
        assert!(guard_candid_text("v", &format!("(\"/* {}\")", "{".repeat(10_000))).is_ok());
        // A lone `/` is not a comment (nor any Candid token) — it must not stall
        // the scan or hide the nesting that follows it.
        assert!(guard_candid_text("v", &format!("/{}", "(".repeat(200))).is_err());
    }

    // End to end: the guard is what stands between a hostile `args` value and an
    // unrecoverable stack-overflow abort, so the comment-hidden vector must come
    // back as an ordinary error — while a legitimately nested value still encodes.
    #[test]
    fn encode_args_refuses_comment_hidden_deep_nesting() {
        use super::{encode_args, MAX_CANDID_DEPTH};
        let attack = format!("(//\"\n{}0)", "opt ".repeat(20_000));
        let err = encode_args(None, "m", &attack).expect_err("must be refused, not parsed");
        assert!(err.contains("nested too deeply"), "unexpected error: {err}");
        // Well under the limit: still parses and encodes (on the deep stack).
        let ok = format!("({}0)", "opt ".repeat(MAX_CANDID_DEPTH / 2));
        assert!(encode_args(None, "m", &ok).is_ok(), "legitimate nesting must still encode");
    }

    // CWE-674, flat alias chain: `type t0 = opt t1; type t1 = opt t2; …` is
    // INLINE-shallow — every alias is depth 1 and its prefix frame pops at the
    // `;` — so the depth scan alone never trips no matter how long the chain is.
    // Resolving `t0` still recurses once per link, and both `candid_parser`'s
    // type checker and `candid`'s type-table serializer follow it with no depth
    // limit, so the byte cap was the only thing bounding the recursion. The
    // declaration count is what actually bounds the chain.
    #[test]
    fn candid_guard_bounds_type_alias_chains() {
        use super::{guard_candid_text, MAX_CANDID_TYPE_DECLS};
        let chain = |n: usize, rhs: &dyn Fn(usize) -> String| {
            let mut s = String::new();
            for i in 0..n {
                s.push_str(&format!("type t{i}={};", rhs(i)));
            }
            s.push_str(&format!("type t{n}=nat;service:{{m:(t0)->(t0)}}"));
            s
        };
        // The reported vector, and the bare-`Var` chain that is even cheaper to
        // pack. Both stay at inline depth 1, so only the decl cap can catch them.
        let opt_link = |i: usize| format!("opt t{}", i + 1);
        let var_link = |i: usize| format!("t{}", i + 1);
        let links: [&dyn Fn(usize) -> String; 2] = [&opt_link, &var_link];
        for rhs in links {
            let attack = chain(20_000, rhs);
            assert!(attack.len() < super::MAX_CANDID_TEXT_BYTES, "vector must fit the byte cap");
            let err = guard_candid_text("d", &attack).expect_err("alias chain must be refused");
            assert!(err.contains("too many types"), "unexpected error: {err}");
        }
        // The cap is the thing being enforced, exactly: at the limit, through.
        let at_limit = chain(MAX_CANDID_TYPE_DECLS - 1, &|i| format!("opt t{}", i + 1));
        assert!(
            guard_candid_text("d", &at_limit).is_ok(),
            "an interface at the declaration limit must still be accepted"
        );
        let over = chain(MAX_CANDID_TYPE_DECLS, &|i| format!("opt t{}", i + 1));
        assert!(guard_candid_text("d", &over).is_err(), "one past the limit must be refused");

        // No false positives. `type` is a keyword, never an identifier, so it
        // cannot be a field name — but the QUOTED form is a legal field name, and
        // lives inside a string literal the scan skips. Thousands of those must
        // not be mistaken for declarations.
        let quoted = format!("service:{{m:(record{{{}}})->()}}", "\"type\":nat;".repeat(5_000));
        assert!(
            guard_candid_text("d", &quoted).is_ok(),
            "`\"type\"` field names are string content, not declarations"
        );
        // A realistic interface is nowhere near the cap.
        let realistic = format!(
            "{}service:{{ get:(t0)->(t0) query; set:(t0)->() }}",
            (0..180).map(|i| format!("type t{i}=record{{a:nat;b:opt text}};")).collect::<String>()
        );
        assert!(guard_candid_text("d", &realistic).is_ok(), "real interfaces must pass");
    }

    // `candid`'s subtype check is the upgrade compatibility check a deploy runs
    // between a bundle's interface and the deployed one, both the caller's to
    // write. Before 0.10.39 it retried a failed `opt` both ways with no memory
    // of what it had refuted, so two dozen alias links whose leaves differ —
    // half a kilobyte, well inside the guard — ran for minutes on a thread
    // nothing can interrupt. The workspace floor on `candid` is what this
    // pins. With the floor the check is polynomial in the resolved depth, not
    // instant: a chain at the declaration limit still costs seconds.
    #[test]
    fn the_subtype_check_remembers_what_it_refuted() {
        use super::guard_candid_text;
        use candid::types::subtype::{subtype_with_config, OptReport};
        use candid_parser::utils::CandidSource;

        let chain = |links: usize, leaf: &str| {
            let mut s = String::new();
            for i in 0..links {
                s.push_str(&format!("type t{i}=opt t{};", i + 1));
            }
            s.push_str(&format!("type t{links}={leaf};service:{{m:(t0)->(t0)}}"));
            s
        };
        for links in [24, 64] {
            let (new, old) = (chain(links, "nat"), chain(links, "int"));
            guard_candid_text("new", &new).expect("the guard admits the new interface");
            guard_candid_text("old", &old).expect("the guard admits the old interface");
            let (done, finished) = std::sync::mpsc::channel();
            // Its own thread, so that a check that runs away fails the test
            // rather than hanging it.
            std::thread::spawn(move || {
                let load = |text: &str| match CandidSource::Text(text).load() {
                    Ok((env, Some(service))) => (env, service),
                    other => panic!("the interface does not load: {:?}", other.err()),
                };
                let (mut env, new) = load(&new);
                let (old_env, old) = load(&old);
                let old = env.merge_type(old_env, old);
                let mut gamma = std::collections::HashSet::new();
                let verdict = subtype_with_config(OptReport::Error, &mut gamma, &env, &new, &old);
                let _ = done.send(verdict.is_ok());
            });
            let compatible = finished
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("the subtype check answers, and soon");
            assert!(!compatible, "an argument narrowed from int to nat is not an upgrade");
        }
    }

    // The alias chain arrives through the caller-supplied `candid` argument, so
    // every entry point that parses interface text must refuse it — and refuse it
    // the way each already handles interfaces it cannot parse, never by erroring
    // out a call that would otherwise work.
    #[test]
    fn interface_entry_points_refuse_alias_chains() {
        use super::{
            api_doc_method, declared_methods, decode_bytes_with_did, encode_args, has_oql,
            is_query_method, MAX_CANDID_TYPE_DECLS,
        };
        // Just past the cap: cheap to check even if the guard ever stopped firing,
        // so a regression here shows up as a failure rather than a hung CI job.
        let n = MAX_CANDID_TYPE_DECLS + 100;
        let mut did = String::new();
        for i in 0..n {
            did.push_str(&format!("type t{i}=opt t{};", i + 1));
        }
        did.push_str(&format!(
            "type t{n}=nat;service:{{m:(t0)->(t0) query;schema:()->(text) query;\
             execute:(text)->(text) query;getApiDoc:()->(text) query}}"
        ));

        // Fail-closed detection paths: no OQL surface, no API doc, no verdict on
        // query-vs-update (the caller then fails open and lets the IC decide).
        assert!(!has_oql(&did), "an unparseable interface must not advertise OQL");
        assert_eq!(api_doc_method(&did), None);
        assert_eq!(declared_methods(&did), None, "an unparseable interface declares nothing");
        assert_eq!(is_query_method(&did, "m"), None);
        // Decode falls back to type-less rather than erroring.
        assert_eq!(decode_bytes_with_did(&did, "m", &[]), None);
        // An over-limit `candid` is non-fatal for encoding: the typed path is
        // skipped and the args still encode type-lessly.
        let encoded = encode_args(Some(&did), "m", "(42 : nat)");
        assert!(encoded.is_ok(), "an over-limit interface must not fail the call: {encoded:?}");
    }

    // Untrusted traffic must not be able to multiply 64 MiB parse threads with
    // request concurrency, so `on_deep_stack` holds a per-core permit — but a cap
    // that can deadlock or lose work would be worse than none. Far more callers
    // than permits must all still make progress, and every one must get its own
    // closure's result back.
    #[test]
    fn deep_stack_parses_are_capped_but_all_complete() {
        use super::on_deep_stack;
        let callers: Vec<_> =
            (0..64u32).map(|i| std::thread::spawn(move || on_deep_stack(|| i * 2))).collect();
        let got: Vec<_> =
            callers.into_iter().map(|c| c.join().expect("caller must not panic or hang")).collect();
        assert_eq!(got, (0..64u32).map(|i| Some(i * 2)).collect::<Vec<_>>());
        // Permits are returned, so a later call still runs rather than blocking.
        assert_eq!(on_deep_stack(|| "after"), Some("after"));
        // A panicking parse must surface on the caller's thread AND hand its
        // permit back; leaking one would wedge a slot for the process's lifetime.
        // (The parse thread's panic message on stderr here is expected.)
        let boom = std::panic::catch_unwind(|| on_deep_stack(|| panic!("parser blew up")));
        assert!(boom.is_err(), "a panic inside the parse must reach the caller");
        assert_eq!(on_deep_stack(|| "after panic"), Some("after panic"));
    }

    // OQL detection is name-based (both `schema` and `execute` must be present),
    // fail-closed (unparseable / over-limit interfaces yield `false`, never a
    // panic), so the untrusted candid:service text can't crash detection.
    #[test]
    fn has_oql_detects_schema_and_execute() {
        use super::has_oql;
        // Both methods present → OQL.
        let oql = r#"
            service : {
                schema : () -> (text) query;
                execute : (text) -> (variant { ok : text; err : text }) query;
                unrelated : (nat) -> (nat) query;
            }
        "#;
        assert!(has_oql(oql), "schema + execute should be detected as OQL");

        // Missing `execute` → not OQL.
        let only_schema = "service : { schema : () -> (text) query; }";
        assert!(!has_oql(only_schema), "schema alone is not OQL");

        // Missing `schema` → not OQL.
        let only_execute = "service : { execute : (text) -> (text) query; }";
        assert!(!has_oql(only_execute), "execute alone is not OQL");

        // A plain canister with neither method → not OQL.
        let plain = "service : { greet : (text) -> (text) query; }";
        assert!(!has_oql(plain), "unrelated interface is not OQL");

        // Name-based, not signature-based: differing arg/return types still count
        // (matches the reference connector; OQL is a recommended convention).
        let loose = "service : { schema : () -> (blob); execute : (blob) -> (nat); }";
        assert!(has_oql(loose), "detection is by method name, not signature");

        // Fail-closed: garbage / non-service text is not OQL (no panic).
        assert!(!has_oql("not a candid interface at all"), "garbage is not OQL");
        assert!(!has_oql(""), "empty is not OQL");

        // Fail-closed: an over-nested interface trips the CWE-674 guard BEFORE
        // parsing, so it degrades to `false` rather than aborting the process.
        // BOTH methods are present and the deep nesting is only in `schema`'s
        // return type, so the guard is the ONLY reason this returns false — were
        // the guard removed and parsing to succeed, detection would return true
        // and this assertion would fail (it can't pass by "missing execute").
        let over_deep = format!(
            "service : {{ schema : () -> ({}nat) query; execute : (text) -> (text) query; }}",
            "vec ".repeat(5000),
        );
        assert!(!has_oql(&over_deep), "over-limit interface must fail closed to false");
        // Positive control: the SAME two-method interface without the deep
        // nesting IS detected, so the false above is provably the guard (depth),
        // not the interface shape.
        let shallow_twin =
            "service : { schema : () -> (nat) query; execute : (text) -> (text) query; }";
        assert!(
            has_oql(shallow_twin),
            "shallow twin should be detected — isolates the guard as the cause"
        );
    }

    // The declared method set is what the financial guard's interface scope
    // reads: every name on the actor, through whichever form the `.did` uses — a
    // bare service, a service CONSTRUCTOR (what real ledgers publish), or an
    // alias — with a quoted name normalized to the bare identifier. Anything that
    // is not a readable service is `None`, never a panic.
    #[test]
    fn declared_methods_lists_the_actor_methods() {
        use super::declared_methods;
        let names =
            |did: &str| declared_methods(did).map(|set| set.into_iter().collect::<Vec<_>>());
        assert_eq!(
            names("service : { greet : (text) -> (text) query; set_message : (text) -> (text); }"),
            Some(vec!["greet".to_string(), "set_message".to_string()])
        );
        // A service constructor (init arguments) is unwrapped to its methods —
        // the form the ICP ledger and every ic-icrc1 ledger publish.
        assert_eq!(
            names("service : (nat) -> { icrc1_transfer : (text) -> (text); }"),
            Some(vec!["icrc1_transfer".to_string()]),
            "a service constructor must resolve to its methods"
        );
        // An aliased actor resolves through the alias.
        assert_eq!(
            names("type S = service { a : () -> (); b : () -> () query; }; service : S"),
            Some(vec!["a".to_string(), "b".to_string()])
        );
        // A quoted method name is the bare identifier once parsed.
        assert_eq!(
            names("service : { \"icrc1_transfer\" : (text) -> (text); }"),
            Some(vec!["icrc1_transfer".to_string()])
        );
        // No actor at all (types only), garbage, and empty text are unreadable.
        assert_eq!(names("type T = record { x : nat };"), None);
        assert_eq!(names("not a candid interface at all"), None);
        assert_eq!(names(""), None);
        // A service declaring no methods is readable, and empty.
        assert_eq!(names("service : {}"), Some(vec![]));
    }

    // An over-limit interface is unreadable, never parsed: the CWE-674 guard
    // trips BEFORE parsing and the caller gets `None` rather than a verdict
    // (which the update path turns into a refusal) — and the shallow twin
    // proves the guard, not the shape, is why.
    #[test]
    fn declared_methods_is_none_for_an_over_limit_interface() {
        use super::declared_methods;
        let over_deep = format!(
            "service : {{ icrc1_balance_of : (text) -> ({}nat) query; set_message : (text) -> (text); }}",
            "vec ".repeat(5000),
        );
        assert_eq!(declared_methods(&over_deep), None, "an over-limit interface is unreadable");
        let shallow_twin =
            "service : { icrc1_balance_of : (text) -> (nat) query; set_message : (text) -> (text); }";
        assert_eq!(declared_methods(shallow_twin).map(|set| set.len()), Some(2));
    }

    // What a candid:service read establishes, from the agent's result: only a
    // certified absence means the canister publishes none; every other error is
    // a FAILED read. The update path refuses both, with a different message for
    // each (publish it / retry), so the two must not be confused. Bytes that are
    // not text are published and unreadable — a property of the canister, like
    // unparseable text, not of the read — and get their own outcome.
    #[test]
    fn a_candid_service_read_distinguishes_absent_from_failed() {
        use super::{classify_candid_service_read as classify, CandidServiceRead::*};
        use ic_agent::{agent_error::HttpErrorPayload, AgentError};
        assert_eq!(classify(Ok(b"service : {}".to_vec())), Published("service : {}".to_string()));
        assert_eq!(classify(Ok(vec![0xff, 0xfe])), NotText, "published, but not text");
        assert_eq!(
            classify(Err(AgentError::LookupPathAbsent(vec![]))),
            NotPublished,
            "a certified absence is the one error that means 'publishes none'"
        );
        for error in [
            AgentError::HttpError(HttpErrorPayload {
                status: 502,
                content_type: None,
                content: b"bad gateway".to_vec(),
            }),
            AgentError::TimeoutWaitingForResponse(),
            AgentError::CertificateVerificationFailed(),
            AgentError::LookupPathUnknown(vec![]),
            AgentError::LookupPathError(vec![]),
            AgentError::InvalidReplicaUrl("x".into()),
        ] {
            let text = error.to_string();
            assert_eq!(classify(Err(error)), Failed(text.clone()), "{text}");
        }
    }

    // The interface to encode against on a read-only path: the published text
    // wins; a caller-supplied text stands in when the canister publishes none —
    // and when the read failed too. (The update path never falls back: it
    // refuses unless the read is Published.)
    #[test]
    fn or_provided_falls_back_for_absent_and_failed_reads() {
        use super::CandidServiceRead::*;
        assert_eq!(Published("a".into()).or_provided(Some("b")), Some("a".to_string()));
        assert_eq!(NotPublished.or_provided(Some("b")), Some("b".to_string()));
        assert_eq!(NotPublished.or_provided(None), None);
        assert_eq!(NotText.or_provided(Some("b")), Some("b".to_string()));
        assert_eq!(NotText.published(), None);
        assert_eq!(Failed("boom".into()).or_provided(Some("b")), Some("b".to_string()));
        assert_eq!(Failed("boom".into()).or_provided(None), None);
        assert_eq!(Failed("boom".into()).published(), None);
    }

    // is_query_method classifies a method by its Candid mode so canister_query can
    // reject a query call to an UPDATE method up front: Some(true) for a query AND a
    // composite_query, Some(false) for an update, None when the method isn't declared
    // or the interface can't be parsed (fail-open, like has_oql).
    #[test]
    fn is_query_method_classifies_by_candid_mode() {
        use super::is_query_method;
        let did = "service : { \
            balance : (principal) -> (nat) query; \
            stats : () -> (text) composite_query; \
            transfer : (principal, nat) -> (nat); \
        }";
        assert_eq!(is_query_method(did, "balance"), Some(true), "query method → Some(true)");
        assert_eq!(is_query_method(did, "stats"), Some(true), "composite_query → Some(true)");
        assert_eq!(is_query_method(did, "transfer"), Some(false), "update method → Some(false)");
        assert_eq!(is_query_method(did, "missing"), None, "undeclared method → None (fail open)");
        assert_eq!(
            is_query_method("not a candid interface", "x"),
            None,
            "unparseable → None (fail open)"
        );
        // Fail-open on an over-limit interface (CWE-674 guard), like has_oql.
        let over_deep = format!("service : {{ f : () -> ({}nat) query; }}", "vec ".repeat(5000));
        assert_eq!(
            is_query_method(&over_deep, "f"),
            None,
            "over-limit interface → None (fail open)"
        );
    }

    // "Prefer OQL": canister_query must reject a Candid `method` query on an OQL
    // canister (so reads go through the `oql` path) while letting any query on a
    // non-OQL / unreadable interface pass through. Update calls never reach here
    // (canister_update_call doesn't call this).
    #[test]
    fn oql_query_redirect_blocks_candid_query_on_oql_canisters() {
        use super::oql_query_redirect;
        let oql = "service : { schema : () -> (text) query; execute : (text) -> (text) query; }";
        let plain = "service : { stats : () -> (text) query; }";

        // Candid `method` query on an OQL canister → redirected, and the message
        // names the full guide→schema→query path (#5) plus the auth hint.
        let msg = oql_query_redirect(Some(oql), "stats", false)
            .expect("query on OQL canister must be redirected");
        assert!(msg.contains("icp_oql_guide"), "message must point to the OQL guide: {msg}");
        assert!(
            msg.contains("get_canister_oql_schema"),
            "message must point to the OQL schema tool: {msg}"
        );
        assert!(
            msg.contains("canister_query"),
            "message must point to canister_query's oql path: {msg}"
        );
        assert!(msg.contains("`oql`"), "message must name the oql argument: {msg}");
        assert!(
            msg.contains("derivation_origin"),
            "message must carry the auth hint (pass the origin): {msg}"
        );

        // Query on a non-OQL canister proceeds.
        assert!(
            oql_query_redirect(Some(plain), "stats", false).is_none(),
            "non-OQL query must pass through"
        );

        // Unknown / unreadable interface can't be classified → fail open (no block).
        assert!(
            oql_query_redirect(None, "stats", false).is_none(),
            "unreadable interface must not block"
        );

        // The refusal must advertise the escape, or a caller facing a method the OQL
        // surface does not model has no way back and the read is unreachable here.
        assert!(
            msg.contains("not_in_oql"),
            "message must name the escape for a partial OQL surface: {msg}"
        );

        // `not_in_oql` lets the Candid query through on an OQL canister: an OQL
        // surface is a view of a canister's data and need not be total.
        assert!(
            oql_query_redirect(Some(oql), "stats", true).is_none(),
            "not_in_oql must let a Candid query past the OQL steer"
        );
        // ...and is inert where there was nothing to redirect anyway (checked below).
        assert!(
            oql_query_redirect(Some(plain), "stats", true).is_none(),
            "non-OQL stays unblocked"
        );
        assert!(oql_query_redirect(None, "stats", true).is_none(), "unreadable stays unblocked");
    }

    // `not_in_oql` must not reach `schema`/`execute`. They ARE the OQL surface, so
    // the assertion is false for them by construction, and letting them down the
    // Candid path would walk around the OQL tools themselves: the origin they
    // require (an anonymous OQL read is refused) and, for `execute`, the decode
    // that turns a reply into rows.
    #[test]
    fn not_in_oql_cannot_reach_the_oql_surface_methods() {
        use super::{oql_query_redirect, OQL_SURFACE_METHODS};
        let oql = "service : { schema : () -> (text) query; execute : (text) -> (text) query; }";
        let plain = "service : { schema : () -> (text) query; }";

        for method in OQL_SURFACE_METHODS {
            let msg = oql_query_redirect(Some(oql), method, true)
                .unwrap_or_else(|| panic!("`{method}` must stay redirected even with not_in_oql"));
            assert!(msg.contains(method), "the refusal must name the method: {msg}");
            assert!(
                msg.contains("not_in_oql"),
                "the refusal must say why the flag did not apply: {msg}"
            );
            assert!(
                msg.contains("derivation_origin"),
                "the refusal must carry the origin requirement it is protecting: {msg}"
            );
            // Redirected with the flag unset too, by the ordinary rule.
            assert!(oql_query_redirect(Some(oql), method, false).is_some(), "{method} default");
        }

        // The carve-out is scoped to canisters that actually declare a surface: a
        // method merely NAMED `schema` on a non-OQL canister is an ordinary read.
        assert!(
            oql_query_redirect(Some(plain), "schema", false).is_none(),
            "no OQL surface declared -> nothing to redirect"
        );
        assert!(oql_query_redirect(None, "execute", true).is_none(), "unreadable stays unblocked");
    }

    // The escape is only usable if a client can SEE it: `not_in_oql` must reach the
    // generated tool input schema. Without it the refusal names an argument the
    // caller cannot pass, and a method outside the OQL surface stays unreachable.
    #[test]
    fn not_in_oql_is_exposed_in_the_canister_query_schema() {
        let schema = rmcp::schemars::schema_for!(super::CanisterQueryArgs);
        let json = serde_json::to_value(&schema).expect("schema serializes");
        let props = json.get("properties").and_then(|p| p.as_object()).expect("properties");
        let field = props.get("not_in_oql").expect("not_in_oql must be in the input schema");
        let desc = field.get("description").and_then(|d| d.as_str()).unwrap_or_default();
        assert!(
            desc.contains("get_canister_oql_schema"),
            "the description must tell the caller what to check before setting it: {desc}"
        );
        // Optional: a caller that never heard of it must still be able to call the tool.
        let required: Vec<&str> = json
            .get("required")
            .and_then(|r| r.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        assert!(!required.contains(&"not_in_oql"), "not_in_oql must stay optional: {required:?}");
    }

    // Encode a Candid reply of `ty` from its textual form, so parse_execute_reply
    // can be exercised end-to-end against a realistic `execute` return type.
    #[cfg(test)]
    fn encode_reply(did: &str, method: &str, textual: &str) -> Vec<u8> {
        let (env, actor) = candid_parser::utils::CandidSource::Text(did).load().expect("parse did");
        let actor = actor.expect("service");
        let func = env.get_method(&actor, method).expect("method");
        candid_parser::parse_idl_args(textual)
            .expect("parse value")
            .to_bytes_with_types(&env, &func.rets)
            .expect("encode value")
    }

    // OQL execute decoding: a `variant { ok = record { hasMore; rows } }` reply with
    // variant-wrapped cell values decodes into ordered columns + string rows, the
    // paging flag is read, an `err` arm surfaces as a QueryError, and a
    // non-conforming reply degrades to Unrecognized (never a panic).
    #[test]
    fn parse_execute_reply_builds_table() {
        use super::{parse_execute_reply, OqlResult};
        let did = "service : { \
            execute : (text) -> (variant { \
                ok : record { hasMore : bool; rows : vec vec record { name : text; value : variant { text : text; num : int } } }; \
                err : text \
            }) query; \
        }";

        // A two-row, two-column result with hasMore = true.
        let ok_reply = encode_reply(
            did,
            "execute",
            "(variant { ok = record { \
                hasMore = true; \
                rows = vec { \
                    vec { \
                        record { name = \"firstName\"; value = variant { text = \"Ada\" } }; \
                        record { name = \"lastName\"; value = variant { text = \"Lovelace\" } } \
                    }; \
                    vec { \
                        record { name = \"firstName\"; value = variant { text = \"Alan\" } }; \
                        record { name = \"lastName\"; value = variant { text = \"Turing\" } } \
                    } \
                } \
            } })",
        );
        match parse_execute_reply(Some(did), &ok_reply) {
            OqlResult::Table { columns, rows, has_more } => {
                assert_eq!(columns, vec!["firstName", "lastName"]);
                assert_eq!(
                    rows,
                    vec![
                        vec!["Ada".to_string(), "Lovelace".to_string()],
                        vec!["Alan".to_string(), "Turing".to_string()],
                    ]
                );
                assert!(has_more, "hasMore = true must be read");
            }
            _ => panic!("expected a Table"),
        }

        // The error arm surfaces as QueryError.
        let err_reply = encode_reply(did, "execute", "(variant { err = \"bad query\" })");
        match parse_execute_reply(Some(did), &err_reply) {
            OqlResult::QueryError(msg) => assert_eq!(msg, "bad query"),
            _ => panic!("expected a QueryError"),
        }

        // Without the interface, field names are hashed on the wire, so the shape
        // isn't recognized — degrade to Unrecognized rather than guess/panic.
        assert!(matches!(parse_execute_reply(None, &ok_reply), OqlResult::Unrecognized(_)));

        // A query that matched nothing (`rows = vec {}`) is a legitimate empty
        // table, NOT an error or Unrecognized.
        let empty = encode_reply(
            did,
            "execute",
            "(variant { ok = record { hasMore = false; rows = vec {} } })",
        );
        match parse_execute_reply(Some(did), &empty) {
            OqlResult::Table { columns, rows, has_more } => {
                assert!(
                    columns.is_empty() && rows.is_empty() && !has_more,
                    "empty result is a 0-row table"
                );
            }
            _ => panic!("empty rows should be a Table, not an error/Unrecognized"),
        }
    }

    /// One named `record { name; value }` OQL cell.
    #[cfg(test)]
    fn oql_cell(name: &str, val: &str) -> super::IDLValue {
        use super::{IDLField, IDLValue, Label};
        IDLValue::Record(vec![
            IDLField { id: Label::Named("name".into()), val: IDLValue::Text(name.into()) },
            IDLField { id: Label::Named("value".into()), val: IDLValue::Text(val.into()) },
        ])
    }

    /// Wrap a `rows : vec vec Cell` value in the `record { hasMore; rows }` shape
    /// that `extract_oql` recognizes, with the given `hasMore`.
    #[cfg(test)]
    fn oql_record(rows: Vec<super::IDLValue>, has_more: bool) -> super::IDLValue {
        use super::{IDLField, IDLValue, Label};
        IDLValue::Record(vec![
            IDLField { id: Label::Named("hasMore".into()), val: IDLValue::Bool(has_more) },
            IDLField { id: Label::Named("rows".into()), val: IDLValue::Vec(rows) },
        ])
    }

    // A first row wider than MAX_OQL_COLUMNS is REFUSED, not truncated: the
    // dropped columns are chosen by `select`, not `offset`, so a truncated-wide
    // table can't be paged. `rows_to_table` reports it as TooWide and `extract_oql`
    // maps that to TooManyColumns — crucially NOT to a `has_more` table, which
    // would loop the agent forever (ICPBB-384/385 + PR #136 review).
    #[test]
    fn rows_to_table_refuses_a_too_wide_first_row() {
        use super::{
            extract_oql, rows_to_table, IDLValue, OqlResult, TableOutcome, MAX_OQL_COLUMNS,
        };

        let wide: Vec<IDLValue> =
            (0..MAX_OQL_COLUMNS + 44).map(|c| oql_cell(&format!("c{c}"), "x")).collect();
        let width = wide.len();
        // Extra rows after the wide first row must NOT flip this into a row-paged
        // table: width is decided at the first row, before any row is materialized.
        let mut rows: Vec<IDLValue> = vec![IDLValue::Vec(wide)];
        rows.extend((0..5).map(|_| IDLValue::Vec(Vec::new())));

        match rows_to_table(&IDLValue::Vec(rows.clone())).expect("recognizable") {
            TableOutcome::TooWide { column_count } => assert_eq!(column_count, width),
            TableOutcome::Table { .. } => {
                panic!("an over-wide first row must be refused, not capped")
            }
        }

        // Through the public mapping: TooManyColumns, and never a has_more table.
        match extract_oql(&oql_record(rows, false)).expect("recognizable") {
            OqlResult::TooManyColumns { column_count } => assert_eq!(column_count, width),
            other => {
                panic!("expected TooManyColumns, got a different arm: {}", oql_variant_name(&other))
            }
        }
    }

    // A NARROW reply taller than MAX_OQL_ROWS is capped to the row limit and
    // reports the remainder as `has_more` (a higher `offset` DOES page these),
    // even when the canister itself said hasMore = false.
    #[test]
    fn rows_to_table_caps_tall_replies_as_pageable() {
        use super::{extract_oql, rows_to_table, IDLValue, OqlResult, TableOutcome, MAX_OQL_ROWS};

        // Two columns (well within the width cap), MAX_OQL_ROWS + 100 rows.
        let make_rows = || {
            (0..MAX_OQL_ROWS + 100)
                .map(|r| {
                    IDLValue::Vec(vec![oql_cell("id", &format!("{r}")), oql_cell("name", "x")])
                })
                .collect::<Vec<_>>()
        };

        match rows_to_table(&IDLValue::Vec(make_rows())).expect("recognizable") {
            TableOutcome::Table { columns, rows, rows_truncated } => {
                assert_eq!(columns, vec!["id".to_string(), "name".to_string()]);
                assert_eq!(rows.len(), MAX_OQL_ROWS, "materialized rows capped");
                assert!(rows_truncated, "dropped rows must be flagged");
                assert!(rows.iter().all(|r| r.len() == 2), "no ragged rows");
            }
            TableOutcome::TooWide { .. } => panic!("a narrow reply must not be refused"),
        }

        // The canister said hasMore = false, but we dropped rows, so the mapping
        // must still report has_more = true (offset paging recovers them).
        match extract_oql(&oql_record(make_rows(), false)).expect("recognizable") {
            OqlResult::Table { has_more, rows, .. } => {
                assert!(has_more, "row truncation must raise has_more even over canister's false");
                assert_eq!(rows.len(), MAX_OQL_ROWS);
            }
            other => panic!("expected a Table, got: {}", oql_variant_name(&other)),
        }
    }

    // The column cap is EXCLUSIVE: exactly MAX_OQL_COLUMNS distinct columns is
    // accepted; one more is refused. (Guards the `columns.len() == MAX_OQL_COLUMNS`
    // boundary against an off-by-one.)
    #[test]
    fn rows_to_table_column_cap_is_exclusive() {
        use super::{rows_to_table, IDLValue, TableOutcome, MAX_OQL_COLUMNS};

        let row_of =
            |n: usize| IDLValue::Vec((0..n).map(|c| oql_cell(&format!("c{c}"), "x")).collect());

        // Exactly at the cap → a normal table with all columns.
        match rows_to_table(&IDLValue::Vec(vec![row_of(MAX_OQL_COLUMNS)])).expect("recognizable") {
            TableOutcome::Table { columns, .. } => assert_eq!(columns.len(), MAX_OQL_COLUMNS),
            TableOutcome::TooWide { .. } => panic!("exactly MAX_OQL_COLUMNS must be accepted"),
        }
        // One over the cap → refused.
        match rows_to_table(&IDLValue::Vec(vec![row_of(MAX_OQL_COLUMNS + 1)]))
            .expect("recognizable")
        {
            TableOutcome::TooWide { column_count } => assert_eq!(column_count, MAX_OQL_COLUMNS + 1),
            TableOutcome::Table { .. } => panic!("MAX_OQL_COLUMNS + 1 must be refused"),
        }
    }

    // The row cap is EXCLUSIVE: exactly MAX_OQL_ROWS rows materialize and are NOT
    // flagged; one more row is dropped and flags rows_truncated.
    #[test]
    fn rows_to_table_row_cap_is_exclusive() {
        use super::{rows_to_table, IDLValue, TableOutcome, MAX_OQL_ROWS};

        let rows_of = |n: usize| {
            IDLValue::Vec((0..n).map(|_| IDLValue::Vec(vec![oql_cell("id", "x")])).collect())
        };

        match rows_to_table(&rows_of(MAX_OQL_ROWS)).expect("recognizable") {
            TableOutcome::Table { rows, rows_truncated, .. } => {
                assert_eq!(rows.len(), MAX_OQL_ROWS);
                assert!(!rows_truncated, "exactly MAX_OQL_ROWS must not be flagged truncated");
            }
            TableOutcome::TooWide { .. } => panic!("a 1-column table is never too wide"),
        }
        match rows_to_table(&rows_of(MAX_OQL_ROWS + 1)).expect("recognizable") {
            TableOutcome::Table { rows, rows_truncated, .. } => {
                assert_eq!(rows.len(), MAX_OQL_ROWS, "the extra row is not materialized");
                assert!(rows_truncated, "one row over the cap must flag truncation");
            }
            TableOutcome::TooWide { .. } => panic!("a 1-column table is never too wide"),
        }
    }

    // A narrow first row followed by a row carrying a huge number of junk cells
    // must NOT blow up intermediate allocation: only cells whose name matches an
    // established column are rendered, so the wide junk row aligns to the 1-column
    // set and its unknown cells are skipped (PR #136 review, r3803651957).
    #[test]
    fn rows_to_table_bounds_a_wide_later_row() {
        use super::{rows_to_table, IDLValue, TableOutcome};

        // Row 0 establishes a single column "id"; row 1 carries "id" plus 5_000
        // junk cells with names that are NOT columns.
        let first = IDLValue::Vec(vec![oql_cell("id", "1")]);
        let mut wide_cells = vec![oql_cell("id", "2")];
        wide_cells.extend((0..5_000).map(|j| oql_cell(&format!("junk{j}"), "z")));
        let second = IDLValue::Vec(wide_cells);

        match rows_to_table(&IDLValue::Vec(vec![first, second])).expect("recognizable") {
            TableOutcome::Table { columns, rows, .. } => {
                assert_eq!(columns, vec!["id".to_string()], "later row can't add columns");
                assert_eq!(rows, vec![vec!["1".to_string()], vec!["2".to_string()]]);
                assert!(rows.iter().all(|r| r.len() == 1), "junk cells dropped, width stays 1");
            }
            TableOutcome::TooWide { .. } => panic!("a 1-column table is never too wide"),
        }
    }

    /// Name of an `OqlResult` arm, for assertion failure messages.
    #[cfg(test)]
    fn oql_variant_name(r: &super::OqlResult) -> &'static str {
        use super::OqlResult::*;
        match r {
            Table { .. } => "Table",
            QueryError(_) => "QueryError",
            TooManyColumns { .. } => "TooManyColumns",
            Unrecognized(_) => "Unrecognized",
        }
    }

    // Fail-closed decoding (per review): a variant reply whose arm is neither a
    // known success nor error arm, and a record whose rows carry no named cells,
    // both degrade to Unrecognized rather than being passed off as a table.
    #[test]
    fn parse_execute_reply_fails_closed_on_non_oql_shapes() {
        use super::{parse_execute_reply, OqlResult};

        // Unknown variant arm (not ok/success/err) → Unrecognized.
        let weird_did = "service : { execute : (text) -> (variant { weird : text }) query; }";
        let weird = encode_reply(weird_did, "execute", "(variant { weird = \"z\" })");
        assert!(
            matches!(parse_execute_reply(Some(weird_did), &weird), OqlResult::Unrecognized(_)),
            "an unknown variant arm must not be treated as an OQL table"
        );

        // A record with `rows`, but rows whose cells have no `name` field → the
        // first row yields no columns → Unrecognized (not a bogus 0-column table).
        let noname_did = "service : { execute : (text) -> (record { hasMore : bool; rows : vec vec record { foo : text } }) query; }";
        let noname = encode_reply(
            noname_did,
            "execute",
            "(record { hasMore = false; rows = vec { vec { record { foo = \"x\" } } } })",
        );
        assert!(
            matches!(parse_execute_reply(Some(noname_did), &noname), OqlResult::Unrecognized(_)),
            "rows without named cells must degrade to Unrecognized"
        );
    }

    // normalize_oql_query accepts a JSON object, rejects non-objects / invalid
    // JSON / oversized input (so a bad query fails before the canister call).
    #[test]
    fn normalize_oql_query_validates() {
        use super::{normalize_oql_query, MAX_CANDID_TEXT_BYTES};
        assert!(normalize_oql_query(r#"{"start":"employee","limit":10}"#).is_ok());
        assert!(normalize_oql_query(r#"["not","an","object"]"#).is_err(), "array is not an object");
        assert!(normalize_oql_query("not json").is_err(), "invalid JSON is rejected");
        let huge = format!("{{\"x\":\"{}\"}}", "a".repeat(MAX_CANDID_TEXT_BYTES));
        assert!(normalize_oql_query(&huge).is_err(), "oversized query is rejected");
    }

    // schema decoding: the single `text` reply is returned exactly as sent (never
    // re-rendered), and its entities come from the same parse.
    #[test]
    fn decode_schema_reply_passes_json_through_verbatim() {
        use super::decode_schema_reply;
        let did = "service : { schema : () -> (text) query; }";
        let reply = encode_reply(did, "schema", "(\"{\\\"entities\\\":[]}\")");
        let out = decode_schema_reply(&reply).expect("small schema is accepted");
        assert_eq!(out.text, r#"{"entities":[]}"#, "schema JSON is surfaced byte-for-byte");
        assert!(out.is_empty(), "an empty entities list is detected from the single parse");
        assert!(out.entity_names().is_empty());
    }

    /// Encode a `schema`-shaped reply carrying `text` directly (no textual-Candid
    /// round trip, so a multi-hundred-KB payload encodes instantly).
    fn encode_text_reply(text: &str) -> Vec<u8> {
        super::IDLArgs::new(&[super::IDLValue::Text(text.to_string())])
            .to_bytes()
            .expect("encode text reply")
    }

    // The entity names come out of the SAME parse as the text (no re-parse), with
    // the same de-duplication/cap semantics as `schema_entities`; a shape without
    // `entities` is "unrecognized", not empty.
    #[test]
    fn decode_schema_reply_extracts_entities_once() {
        use super::decode_schema_reply;
        let out = decode_schema_reply(&encode_text_reply(
            r#"{"entities":[{"name":"bookings"},{"name":"users"},{"name":"bookings"}]}"#,
        ))
        .expect("accepted");
        assert_eq!(out.entity_names(), ["bookings".to_string(), "users".to_string()]);
        assert!(!out.is_empty());

        assert_eq!(
            out.recognized_entity_names(),
            Some(&["bookings".to_string(), "users".to_string()][..])
        );

        let unrecognized = decode_schema_reply(&encode_text_reply("{}")).expect("accepted");
        assert!(unrecognized.entity_names().is_empty());
        assert!(!unrecognized.is_empty(), "no entities key → not treated as empty");
        assert_eq!(unrecognized.recognized_entity_names(), None, "no entities key → unrecognized");

        // An `entities` array whose elements carry no string `name` declares
        // entities we can't read: NOT empty (no false auth hint), and unrecognized
        // for the diagnosis — only a zero-element array is "declares no entities".
        let nameless =
            decode_schema_reply(&encode_text_reply(r#"{"entities":[{}]}"#)).expect("accepted");
        assert!(nameless.entity_names().is_empty());
        assert!(!nameless.is_empty(), "elements without names → not treated as empty");
        assert_eq!(
            nameless.recognized_entity_names(),
            None,
            "elements without names → unrecognized"
        );
        let empty =
            decode_schema_reply(&encode_text_reply(r#"{"entities":[]}"#)).expect("accepted");
        assert!(empty.is_empty());
        assert_eq!(
            empty.recognized_entity_names(),
            Some(&[][..]),
            "zero elements → recognized as empty"
        );

        let not_json = decode_schema_reply(&encode_text_reply("not json")).expect("accepted");
        assert_eq!(not_json.text, "not json", "non-JSON text passes through verbatim");
        assert!(not_json.entity_names().is_empty());
        assert!(!not_json.is_empty());
        assert_eq!(not_json.recognized_entity_names(), None);
    }

    // A `schema` reply of deeply nested arrays is handed on byte-for-byte —
    // re-rendering it with indentation would expand it ~2·depth× (a 2 MiB reply
    // of 126-deep nests would render to ~255 MiB) — and a text over
    // MAX_OQL_SCHEMA_BYTES is refused outright. All of it end-to-end through the
    // reply decoder: the schema is decoded against its `(text)` type, so a reply
    // up to the cap gets through the candid quota (the untyped decode would call
    // anything over ~60 KB undecodable).
    #[test]
    fn decode_schema_reply_bounds_expansion_and_size() {
        use super::{decode_schema_reply, MAX_OQL_SCHEMA_BYTES};
        // 126-deep nests inside one outer array: the shape indentation would
        // expand the most, just under the byte cap.
        let nest = format!("{}{}", "[".repeat(126), "]".repeat(126));
        let nests: Vec<&str> = std::iter::repeat_n(nest.as_str(), 1000).collect();
        let deep = format!("[{}]", nests.join(","));
        assert!(deep.len() < MAX_OQL_SCHEMA_BYTES, "input must fit the byte cap: {}", deep.len());
        let out =
            decode_schema_reply(&encode_text_reply(&deep)).expect("within the byte cap → accepted");
        assert_eq!(out.text, deep, "deep JSON is passed through verbatim, never re-rendered");
        assert!(out.entity_names().is_empty());

        // Shallow and wide, larger than the untyped decode would admit: accepted,
        // entities extracted, and passed through verbatim.
        let wide = format!(
            "{{\"entities\":[{}]}}",
            (0..3000)
                .map(|i| format!("{{\"name\":\"entity_{i:04}\"}}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(wide.len() > 60_000 && wide.len() < MAX_OQL_SCHEMA_BYTES, "{}", wide.len());
        let out = decode_schema_reply(&encode_text_reply(&wide)).expect("accepted");
        assert_eq!(out.text, wide, "large JSON is passed through verbatim");
        assert_eq!(out.entity_names().len(), super::MAX_OQL_ENTITIES, "entity list is capped");

        // Over the byte cap: refused before any parse, as an error (not handed on
        // as an explanatory "schema").
        let huge = format!("[{}]", "0,".repeat(MAX_OQL_SCHEMA_BYTES / 2));
        let err =
            decode_schema_reply(&encode_text_reply(&huge)).expect_err("over the cap → refused");
        assert!(err.contains("too large"), "{err}");

        // A reply that doesn't decode at all is surfaced as before (its explanation,
        // no entities), not refused as "too large".
        let out = decode_schema_reply(b"not candid").expect("undecodable → explanatory text");
        assert!(out.text.starts_with("(undecodable reply:"), "{}", out.text);
        assert!(out.entity_names().is_empty() && !out.is_empty());
    }

    // api_doc_method finds either naming (getApiDoc / get_api_doc), prefers
    // getApiDoc when both exist, and is None for a canister that has neither /
    // an unparseable interface (fail-closed, like has_oql).
    #[test]
    fn api_doc_method_detection() {
        use super::api_doc_method;
        assert_eq!(
            api_doc_method("service : { getApiDoc : () -> (text) query; }"),
            Some("getApiDoc")
        );
        assert_eq!(
            api_doc_method("service : { get_api_doc : () -> (text) query; }"),
            Some("get_api_doc")
        );
        assert_eq!(
            api_doc_method(
                "service : { getApiDoc : () -> (text) query; get_api_doc : () -> (text) query; }"
            ),
            Some("getApiDoc"),
            "prefers getApiDoc when both are declared"
        );
        assert_eq!(api_doc_method("service : { greet : (text) -> (text) query; }"), None);
        assert_eq!(api_doc_method("not a candid interface"), None);
    }

    // decode_text_reply returns the single `text` value verbatim (markdown doc),
    // just as decode_schema_reply does for the schema text.
    #[test]
    fn decode_text_reply_returns_text_verbatim() {
        use super::decode_text_reply;
        let did = "service : { getApiDoc : () -> (text) query; }";
        let reply = encode_reply(did, "getApiDoc", "(\"# API\\nHow this app behaves.\")");
        assert_eq!(decode_text_reply(&reply), "# API\nHow this app behaves.");

        // A multi-value reply keeps ALL values (renders the tuple) instead of
        // silently dropping the tail.
        let multi_did = "service : { foo : () -> (text, nat) query; }";
        let multi = encode_reply(multi_did, "foo", "(\"a\", 5 : nat)");
        let out = decode_text_reply(&multi);
        assert!(
            out.contains("a") && out.contains('5'),
            "multi-value reply keeps all values: {out}"
        );
    }

    // Every type-less reply-decode path runs on the guarded deep stack (CWE-674). The
    // finding's repro is a recursive `opt` chain: a few KB on the wire, but it decodes
    // to a tree whose `from_bytes` / `Display` / recursive `Drop` (and the OQL walk)
    // recurse once per level. At attacker scale that overflows the ~2 MiB worker stack
    // and aborts the process; the fix decodes/renders/drops on the 64 MiB stack. This
    // exercises those paths end-to-end on a deeply-nested reply and asserts they return
    // a rendered value rather than erroring or mishandling it. DEPTH is kept modest so
    // CI stays fast (candid's decode/Display is superlinear in depth); it is not sized
    // to trigger an abort, which is uncatchable and cannot be asserted on anyway.
    #[test]
    fn typeless_reply_paths_bound_deep_nesting() {
        use super::{
            decode_reply, decode_text_reply, on_deep_stack, parse_execute_reply, OqlResult,
        };
        use candid::{IDLArgs, IDLValue};
        // ~DEPTH-deep `opt opt … opt null`. Build, encode, AND drop the input tree on
        // the deep stack too, so the test harness thread (also ~2 MiB) can't overflow
        // while preparing the input.
        const DEPTH: usize = 2_000;
        let bytes = on_deep_stack(|| {
            let mut val = IDLValue::Null;
            for _ in 0..DEPTH {
                val = IDLValue::Opt(Box::new(val));
            }
            IDLArgs::new(&[val]).to_bytes().expect("encode nested opt reply")
        })
        .expect("spawn deep stack to encode");
        assert!(bytes.len() < 100_000, "nested opt is compact on the wire: {} bytes", bytes.len());

        // Type-less fallback (no `.did`): decodes + renders on the deep stack.
        assert!(decode_reply(None, "m", &bytes).contains("opt"));
        assert!(decode_text_reply(&bytes).contains("opt"));
        // The OQL path walks + renders the decoded tree; a non-OQL shape degrades to
        // Unrecognized, but crucially without overflowing.
        assert!(matches!(parse_execute_reply(None, &bytes), OqlResult::Unrecognized(_)));
    }

    // #1: the anonymous-empty auth note names the missing-auth diagnosis and the
    // fix (add the origin), carries the `add_hint` verbatim, and does NOT bake in a
    // concrete origin the tool guessed — it stays a placeholder the agent fills.
    #[test]
    fn anonymous_empty_note_is_actionable_and_origin_free() {
        use super::anonymous_empty_note;
        let note = anonymous_empty_note("this query", "the app's `derivation_origin`");
        assert!(note.contains("anonymous"), "must name the anonymous read: {note}");
        assert!(
            note.to_lowercase().contains("not authenticated"),
            "must name the likely cause: {note}"
        );
        assert!(note.contains("this query"), "must echo `what`: {note}");
        assert!(note.contains("the app's `derivation_origin`"), "must echo `add_hint`: {note}");
        // Never a fabricated origin — only the placeholder hint.
        assert!(!note.contains("https://"), "must not bake in a concrete origin: {note}");
    }

    // #1: an anonymous OQL schema with no entities is recognized as empty (an auth
    // artifact), while a populated schema and an unrecognizable shape are NOT (so we
    // never raise a false auth hint).
    #[test]
    fn oql_schema_is_empty_detects_only_empty_entities() {
        assert!(schema_is_empty(r#"{"entities":[]}"#), "empty entities → empty");
        assert!(
            schema_is_empty("{\n  \"entities\": []\n}"),
            "pretty-printed empty entities → empty"
        );
        assert!(!schema_is_empty(r#"{"entities":[{"name":"bookings"}]}"#), "populated → not empty");
        assert!(!schema_is_empty("not json"), "unparseable → not treated as empty");
        assert!(!schema_is_empty("{}"), "no entities key → not treated as empty");
    }

    /// The entity names `schema_from_text` extracts from a schema text.
    fn entity_names(schema_json: &str) -> Vec<String> {
        super::schema_from_text(schema_json.to_string())
            .expect("small schema")
            .entity_names()
            .to_vec()
    }

    /// Whether `schema_from_text` reads a schema text as "no entities".
    fn schema_is_empty(schema_json: &str) -> bool {
        super::schema_from_text(schema_json.to_string()).expect("small schema").is_empty()
    }

    // #7/#8: entity names are extracted in order, de-duplicated, and capped; a
    // missing/garbage schema yields none.
    #[test]
    fn oql_entity_names_extracts_dedups_and_caps() {
        use super::MAX_OQL_ENTITIES;
        let names = entity_names(
            r#"{"entities":[{"name":"bookings"},{"name":"users"},{"name":"bookings"}]}"#,
        );
        assert_eq!(names, vec!["bookings", "users"], "in order, de-duplicated");
        assert!(entity_names("garbage").is_empty(), "garbage → none");
        assert!(entity_names("{}").is_empty(), "no entities → none");
        // Cap: a schema with more entities than the cap is trimmed.
        let many: String = (0..(MAX_OQL_ENTITIES + 10))
            .map(|i| format!("{{\"name\":\"e{i}\"}}"))
            .collect::<Vec<_>>()
            .join(",");
        let capped = entity_names(&format!("{{\"entities\":[{many}]}}"));
        assert_eq!(capped.len(), MAX_OQL_ENTITIES, "entity list is capped");
    }

    // #7: the query's `start` entity is extracted for validation.
    #[test]
    fn oql_query_start_extracts_start() {
        use super::oql_query_start;
        assert_eq!(
            oql_query_start(r#"{"start":"bookings","limit":10}"#).as_deref(),
            Some("bookings")
        );
        assert_eq!(oql_query_start(r#"{"limit":10}"#), None, "no start → None");
        assert_eq!(oql_query_start("not json"), None, "garbage → None");
    }

    // #7: "did you mean?" resolves case, plural/singular, and small typos — and
    // refuses to suggest an unrelated entity.
    #[test]
    fn closest_entity_repairs_near_misses_only() {
        use super::closest_entity;
        let entities =
            vec!["bookings".to_string(), "users".to_string(), "appointments".to_string()];
        // The motivating case: singular guess → plural entity.
        assert_eq!(closest_entity("booking", &entities).as_deref(), Some("bookings"));
        // Case-insensitive exact.
        assert_eq!(closest_entity("Users", &entities).as_deref(), Some("users"));
        // Small typo within threshold.
        assert_eq!(closest_entity("userz", &entities).as_deref(), Some("users"));
        // Nothing close → no suggestion (don't send the agent to a wrong entity).
        assert_eq!(closest_entity("invoices", &entities), None);
    }

    // The fuzzy phase is length-bounded so an attacker-sized `start` (or entity
    // name) can't stall the worker with an O(m·n) Levenshtein sweep. An over-long
    // `start` yields no suggestion (it isn't a typo of any short entity), while a
    // still-exact/plural match of any length is unaffected.
    #[test]
    fn closest_entity_bounds_the_fuzzy_phase() {
        use super::{closest_entity, MAX_FUZZY_NAME_LEN};
        let entities = vec!["bookings".to_string(), "users".to_string()];

        // A start longer than the cap is not fuzzy-matched (no near-miss possible).
        let huge = "u".repeat(MAX_FUZZY_NAME_LEN + 1);
        assert_eq!(closest_entity(&huge, &entities), None);

        // The cap is INCLUSIVE: a genuine near-miss whose length is EXACTLY the cap
        // is still repaired. This pins the boundary — flipping the guard to
        // `>= MAX_FUZZY_NAME_LEN` would drop this suggestion and fail the test.
        let at_cap_entity = "a".repeat(MAX_FUZZY_NAME_LEN); // len == cap
        let at_cap_typo = format!("{}b", "a".repeat(MAX_FUZZY_NAME_LEN - 1)); // one edit away, len == cap
        assert_eq!(
            closest_entity(&at_cap_typo, std::slice::from_ref(&at_cap_entity)).as_deref(),
            Some(at_cap_entity.as_str()),
            "a near-miss exactly at the cap length must still be suggested"
        );
        // One char OVER the cap: the same near-miss is dropped (fuzzy phase skipped).
        let over_cap_typo = format!("{}b", "a".repeat(MAX_FUZZY_NAME_LEN));
        let over_cap_entity = "a".repeat(MAX_FUZZY_NAME_LEN + 1);
        assert_eq!(closest_entity(&over_cap_typo, &[over_cap_entity]), None);

        // Exact and plural repairs bypass the DP, so length never blocks them: a
        // huge entity name still matches its exact/plural `start`.
        let long_entity = "a".repeat(MAX_FUZZY_NAME_LEN * 4);
        let big = vec![long_entity.clone()];
        assert_eq!(closest_entity(&long_entity, &big).as_deref(), Some(long_entity.as_str()));
        assert_eq!(
            closest_entity(&format!("{long_entity}s"), &big).as_deref(),
            Some(long_entity.as_str())
        );

        // Unicode: the length-difference pruning counts chars, not bytes, so a
        // multi-byte near-miss (1 edit) is NOT wrongly pruned by a larger byte diff.
        let unicode_entities = vec!["abcde\u{1F4A9}".to_string()]; // 6 chars, 9 bytes
        assert_eq!(
            closest_entity("abcdeX", &unicode_entities).as_deref(), // 6 chars, 6 bytes; 1 edit away
            Some("abcde\u{1F4A9}"),
            "a 1-char edit must survive pruning even when the byte-length diff exceeds the bound"
        );
    }

    // #8: one COMPLETE canister_query per entity, each preserving BOTH halves of
    // the call the schema was read under — the identity (derivation_origin +
    // account), so copying an example doesn't drop back to anonymous, and the
    // authorizing `app_url`, so it doesn't get refused by the discoverability
    // gate. The two are different origins for most apps, so an example carrying
    // only the identity would fail exactly where the fallback was supposed to help.
    #[test]
    fn oql_query_examples_are_complete_and_preserve_identity_and_authorization() {
        use super::oql_query_examples;
        let schema = entity_names(r#"{"entities":[{"name":"bookings"},{"name":"users"}]}"#);
        let ex = oql_query_examples(
            "aaaaa-aa",
            &schema,
            Some("https://nns.internetcomputer.org"),
            Some("https://nns.ic0.app"),
            Some("work"),
        );
        assert_eq!(ex.len(), 2, "one example per entity");
        assert!(ex[0].starts_with("canister_query "), "names the tool: {}", ex[0]);
        assert!(ex[0].contains("aaaaa-aa"), "carries the canister id: {}", ex[0]);
        assert!(ex[0].contains("bookings"), "uses the entity as start: {}", ex[0]);
        assert!(ex[0].contains("https://nns.ic0.app"), "preserves derivation_origin: {}", ex[0]);
        assert!(ex[0].contains("work"), "preserves account: {}", ex[0]);
        // The authorizing origin travels too, and as its OWN argument — the whole
        // point is that it is not the derivation origin.
        let args_json = ex[0].strip_prefix("canister_query ").expect("tool prefix");
        let args: serde_json::Value = serde_json::from_str(args_json).expect("valid JSON args");
        assert_eq!(
            args.get("app_url").and_then(|u| u.as_str()),
            Some("https://nns.internetcomputer.org"),
            "the example must carry the origin that authorized the schema read: {}",
            ex[0]
        );
        // Anonymous schema read → examples carry no identity args (stay anonymous).
        let anon = oql_query_examples("aaaaa-aa", &schema, None, None, None);
        assert!(
            !anon[0].contains("derivation_origin"),
            "no origin when read anonymously: {}",
            anon[0]
        );
        assert!(!anon[0].contains("app_url"), "and no app_url when none was used: {}", anon[0]);
        // No entities → no examples.
        assert!(oql_query_examples("aaaaa-aa", &entity_names("{}"), None, None, None).is_empty());

        // Escaping: an entity name with a quote/backslash (the schema is
        // canister-supplied, hence untrusted) must still yield a VALID-JSON example.
        // The example line is `canister_query <json-args>`; the `oql` arg is itself a
        // JSON-object string — both must parse.
        let weird = entity_names(r#"{"entities":[{"name":"we\"ird"}]}"#);
        let wex = oql_query_examples("aaaaa-aa", &weird, None, None, None);
        assert_eq!(wex.len(), 1);
        let args_json = wex[0].strip_prefix("canister_query ").expect("tool prefix");
        let args: serde_json::Value =
            serde_json::from_str(args_json).expect("args must be valid JSON");
        let query = args.get("oql").and_then(|q| q.as_str()).expect("oql string");
        let parsed: serde_json::Value =
            serde_json::from_str(query).expect("oql must be valid JSON");
        assert_eq!(
            parsed.get("start").and_then(|s| s.as_str()),
            Some("we\"ird"),
            "entity name round-trips"
        );
    }

    // #1: the conservative empty-reply detector recognizes the unambiguous empties
    // (used only to attach the anonymous-read auth hint on a canister_query Candid
    // `method` result), and never flags a reply with real content.
    #[test]
    fn candid_reply_is_empty_is_conservative() {
        use super::candid_reply_is_empty;
        assert!(candid_reply_is_empty("()"));
        assert!(candid_reply_is_empty("(null)"));
        assert!(candid_reply_is_empty("(vec {})"));
        assert!(candid_reply_is_empty("(vec{})"));
        assert!(candid_reply_is_empty("(opt vec {})"));
        assert!(candid_reply_is_empty("(variant { none })"));
        // Real content is never "empty".
        assert!(!candid_reply_is_empty("(vec { record { id = 1 } })"));
        assert!(!candid_reply_is_empty("(record { balance = 5 : nat })"));
        assert!(!candid_reply_is_empty("(opt record { a = 1 })"));
        assert!(!candid_reply_is_empty("(\"some text\")"));
        // An explicit error variant is a real error, NOT "empty" — so it must not
        // trip the anonymous-read auth hint (only `variant { none }` counts).
        assert!(!candid_reply_is_empty("(variant { err = \"not found\" })"));
        assert!(!candid_reply_is_empty("(variant { error = \"nope\" })"));
    }

    // An interface with the shapes a restricted read has to get right: comments
    // on a type, on fields (one nested a record deep), on methods and on the
    // service; a comment a blank line separates from what follows (which the
    // parser does not attach); a recursive type; a type reachable only through
    // another; an unused type; a method declared through a named function
    // type; every call mode; an OQL pair; an API-doc method; and a service
    // constructor whose init argument type nothing else uses.
    const SUBSET_DID: &str = "// Registry interface.\n\
        \n\
        // Where a listing starts and how far it goes.\n\
        type Page = record {\n  \
          // Zero-based.\n  \
          offset : nat;\n  \
          limit : nat;\n\
        };\n\
        type Engine = record {\n  \
          id : nat;\n  \
          name : text;\n  \
          // Operator-set knobs.\n  \
          settings : record {\n    \
            // Nodes to keep warm.\n    \
            replicas : nat;\n  \
          };\n  \
          children : vec Engine;\n\
        };\n\
        type ListResult = variant { ok : vec Engine; err : Error };\n\
        type Error = variant { NotFound; Unauthorized : text };\n\
        type Unused = record { x : nat };\n\
        type Callback = func (nat) -> (text) query;\n\
        type InitArgs = record { admin : principal };\n\
        type Batch = record {\n  \
          // Rows in request order.\n  \
          rows : vec record {\n    \
            // Unit: e8s.\n    \
            amount : nat;\n  \
          };\n  \
          // Set once the batch is paid.\n  \
          paid : opt record {\n    \
            // Transfer index.\n    \
            index : nat;\n  \
          };\n\
        };\n\
        // The registry.\n\
        service : (InitArgs) -> {\n  \
          // Engines the caller may see, a page at a time.\n  \
          listVisibleEngines : (Page) -> (ListResult) query;\n  \
          batch : (Batch) -> () query;\n  \
          // Credits the caller.\n  \
          credit : (record {\n    \
            // Unit: e8s.\n    \
            amount : nat;\n  \
          }) -> (record {\n    \
            // The new balance, in e8s.\n    \
            balance : nat;\n  \
          });\n  \
          createEngine : (text) -> (Engine);\n  \
          notify : (text) -> () oneway;\n  \
          subscribe : Callback;\n  \
          schema : () -> (text) query;\n  \
          execute : (text) -> (text) query;\n  \
          get_api_doc : () -> (text) query;\n\
        }\n";

    // The default read hands back the published text byte for byte — never a
    // re-print, which would drop the free-standing comment and reorder the
    // declarations — and the facts the structured output states come from the
    // same parse the capability flags always came from.
    #[test]
    fn render_candid_without_methods_is_the_published_text_verbatim() {
        use super::{api_doc_method, has_oql, render_candid};
        let r = render_candid(SUBSET_DID, None).expect("renders");
        assert_eq!(r.text, SUBSET_DID, "the complete interface is the published text itself");
        assert_eq!(r.methods, None, "nothing restricts it");
        assert!(!r.best_effort);
        assert_eq!(r.method_count, Some(9));
        assert!(r.oql, "schema + execute are declared");
        assert_eq!(r.oql, has_oql(SUBSET_DID), "the flag is the one has_oql reports");
        assert!(r.api_doc_available);
        assert_eq!(r.api_doc_available, api_doc_method(SUBSET_DID).is_some());

        // Without the pair / the doc method, both flags are false on the same path.
        let plain = "service : { greet : (text) -> (text) query }";
        let r = render_candid(plain, None).expect("renders");
        assert!(!r.oql && !r.api_doc_available);
        assert_eq!(r.method_count, Some(1));
    }

    // `methods` yields a `.did` that is complete for exactly those methods —
    // every type definition they use, transitively (through a variant into a
    // recursive record, here), none they don't, no init arguments — WITH the
    // interface's own comments on the method, the types and their fields, a
    // nested record's included. It parses, resolves the methods, and encodes
    // their arguments exactly as the full interface does, so it serves as
    // canister_query's `candid` fallback.
    #[test]
    fn render_candid_methods_keep_the_comments_and_only_the_types_they_use() {
        use super::{encode_args, render_candid};
        let names = ["listVisibleEngines".to_string()];
        let r = render_candid(SUBSET_DID, Some(&names)).expect("renders");
        assert_eq!(r.methods.as_deref(), Some(&names[..]));
        assert!(!r.best_effort, "small enough to keep its comments: {}", r.text);
        assert_eq!(r.method_count, Some(9));
        for present in [
            "// Where a listing starts and how far it goes.",
            "type Page =",
            "// Zero-based.",
            "type Engine =",
            "// Operator-set knobs.",
            "// Nodes to keep warm.",
            "type ListResult =",
            "type Error =",
            "// Engines the caller may see, a page at a time.",
            "listVisibleEngines : (Page) -> (ListResult) query",
            "// The registry.\nservice : {",
        ] {
            assert!(r.text.contains(present), "{present:?} must be carried:\n{}", r.text);
        }
        for absent in ["Unused", "Callback", "InitArgs", "Batch", "createEngine", "schema"] {
            assert!(!r.text.contains(absent), "{absent:?} must not be carried:\n{}", r.text);
        }
        assert!(!r.text.contains("Registry interface"), "blank-line separated: {}", r.text);
        // In the interface's own order, not the printer's alphabetical one.
        let at = |needle: &str| r.text.find(needle).unwrap_or_else(|| panic!("{needle}"));
        assert!(at("type Page") < at("type Engine") && at("type Engine") < at("type ListResult"));
        assert!(at("type ListResult") < at("type Error"), "{}", r.text);
        assert!(r.text.contains("service : {"), "a plain service, no constructor: {}", r.text);
        assert!(r.text.len() < SUBSET_DID.len(), "smaller than the interface: {}", r.text);
        assert!(r.oql && r.api_doc_available, "the flags describe the whole canister");

        let (env, actor) =
            candid_parser::utils::CandidSource::Text(&r.text).load().expect("valid .did");
        let actor = actor.expect("declares a service");
        let func = env.get_method(&actor, "listVisibleEngines").expect("the method is declared");
        assert!(func.is_query());
        assert!(env.get_method(&actor, "createEngine").is_err(), "no other method");
        let args = "(record { offset = 0; limit = 10 })";
        assert_eq!(
            encode_args(Some(&r.text), "listVisibleEngines", args).expect("encodes"),
            encode_args(Some(SUBSET_DID), "listVisibleEngines", args).expect("encodes"),
            "the restricted .did types the arguments exactly as the full one does"
        );

        // Several methods, asked in any order, come back sorted by name with the
        // union of their types; a method declared through a named function type
        // carries that definition.
        let names = ["subscribe".to_string(), " createEngine ".into(), "subscribe".into()];
        let r = render_candid(SUBSET_DID, Some(&names)).expect("renders");
        assert_eq!(
            r.methods.as_deref(),
            Some(&["createEngine".to_string(), "subscribe".into()][..])
        );
        assert!(
            r.text.contains("type Callback =") && r.text.contains("type Engine ="),
            "{}",
            r.text
        );
        assert!(!r.text.contains("Page") && !r.text.contains("Error"), "{}", r.text);
        let (env, actor) =
            candid_parser::utils::CandidSource::Text(&r.text).load().expect("valid .did");
        let actor = actor.expect("declares a service");
        assert!(env.get_method(&actor, "subscribe").expect("declared").is_query());
        assert!(!env.get_method(&actor, "createEngine").expect("declared").is_query());

        // A method using no named type at all is a `.did` with no definitions.
        let names = ["notify".to_string()];
        let r = render_candid(SUBSET_DID, Some(&names)).expect("renders");
        assert!(!r.text.contains("type "), "{}", r.text);
        assert!(r.text.contains("notify : (text) -> () oneway"), "{}", r.text);

        // Field comments inside a `vec record` and an `opt record` are carried
        // too — the case candid's own doc-aware printer drops — and the text
        // still parses.
        let names = ["batch".to_string()];
        let r = render_candid(SUBSET_DID, Some(&names)).expect("renders");
        for present in [
            "// Rows in request order.",
            "rows : vec record {",
            "// Unit: e8s.",
            "amount : nat;",
            "// Set once the batch is paid.",
            "paid : opt record {",
            "// Transfer index.",
            "index : nat;",
        ] {
            assert!(r.text.contains(present), "{present:?} must be carried:\n{}", r.text);
        }
        let (env, actor) =
            candid_parser::utils::CandidSource::Text(&r.text).load().expect("valid .did");
        assert!(env.get_method(&actor.expect("service"), "batch").is_ok(), "{}", r.text);

        // Field comments inside a method's own inline argument and result
        // records are carried as well, and the text still parses.
        let names = ["credit".to_string()];
        let r = render_candid(SUBSET_DID, Some(&names)).expect("renders");
        for present in [
            "// Credits the caller.",
            "credit : (record {",
            "// Unit: e8s.",
            "amount : nat;",
            "}) -> (record {",
            "// The new balance, in e8s.",
            "balance : nat;",
        ] {
            assert!(r.text.contains(present), "{present:?} must be carried:\n{}", r.text);
        }
        let (env, actor) =
            candid_parser::utils::CandidSource::Text(&r.text).load().expect("valid .did");
        let actor = actor.expect("service");
        let func = env.get_method(&actor, "credit").expect("declared");
        assert_eq!((func.args.len(), func.rets.len()), (1, 1), "{}", r.text);
    }

    // A service declared through a chain of aliases keeps its method comments
    // however long the chain — bounded by the declaration count, which a
    // type-checked (acyclic) chain cannot exceed — not by a fixed depth.
    #[test]
    fn render_candid_follows_an_alias_chain_to_the_method_comments() {
        use super::render_candid;
        let mut did =
            String::from("type S12 = service {\n  // Answers.\n  ping : () -> () query;\n};\n");
        for i in (0..12).rev() {
            did.push_str(&format!("type S{i} = S{};\n", i + 1));
        }
        did.push_str("service : S0");
        let r = render_candid(&did, Some(&["ping".to_string()])).expect("renders");
        assert!(r.text.contains("// Answers.\n  ping : () -> () query;"), "{}", r.text);
        assert!(!r.best_effort);
    }

    // An interface whose one documented type is far over the limit with its
    // comments and under it without them — what a chatty record looks like.
    fn chatty_did(methods: &str) -> String {
        let fields = (0..120)
            .map(|i| format!("  // Field {i}: what it holds, in what unit, and when it is set.\n  f{i} : nat;\n"))
            .collect::<String>();
        format!("type Chatty = record {{\n{fields}}};\nservice : {{ {methods} }}")
    }

    // The reply keeps to the byte limit, comments included. Over it, several
    // methods are refused — with every declared method listed, so the caller
    // can choose fewer — and one method is answered with its comments stripped
    // as a best effort, flagged as such — or whole and unflagged when it has
    // none to strip: the flag says what was done, not what size resulted.
    #[test]
    fn render_candid_keeps_to_the_limit_by_refusing_several_or_stripping_one() {
        use super::{render_candid, MAX_SERVICE_SUBSET_BYTES};
        let did = chatty_did("a : (Chatty) -> () query; b : (Chatty) -> (); c : () -> ()");
        // The complete interface is over the limit too: refused, with the size,
        // the limit, the way out, and every method — rather than returned whole
        // to be cut short by the client.
        let e = render_candid(&did, None).expect_err("over the limit");
        assert!(e.contains(&format!("the complete interface is {} bytes", did.len())), "{e}");
        assert!(e.contains(&format!("over the {MAX_SERVICE_SUBSET_BYTES}-byte limit")), "{e}");
        assert!(e.contains("pass `methods`") && e.contains("get_canister_api_doc"), "{e}");
        assert!(e.contains("The service declares 3 methods: a, b, c"), "{e}");
        // Two methods sharing the chatty type: refused, naming the limit, the
        // size, the way out, and every method.
        let names = ["a".to_string(), "b".into()];
        let e = render_candid(&did, Some(&names)).expect_err("over the limit");
        assert!(e.contains("the 2 methods asked for come to"), "{e}");
        assert!(e.contains(&format!("over the {MAX_SERVICE_SUBSET_BYTES}-byte limit")), "{e}");
        assert!(e.contains("ask for fewer at a time"), "{e}");
        assert!(e.contains("The service declares 3 methods: a, b, c"), "{e}");
        // One of them: answered without the comments, and said to be.
        let names = ["a".to_string()];
        let r = render_candid(&did, Some(&names)).expect("best effort");
        assert!(r.best_effort, "comments stripped: {}", r.text);
        assert!(!r.text.contains("//"), "no comment survives: {}", r.text);
        assert!(
            r.text.contains("f119 : nat") && r.text.contains("a : (Chatty) -> () query"),
            "{}",
            r.text
        );
        assert!(r.text.len() <= MAX_SERVICE_SUBSET_BYTES, "{} bytes", r.text.len());
        // A method that does not touch the chatty type keeps its (absent)
        // comments and is not a best effort.
        let names = ["c".to_string()];
        let r = render_candid(&did, Some(&names)).expect("renders");
        assert!(!r.best_effort && !r.text.contains("Chatty"), "{}", r.text);
        // A single method that is over the limit without a comment to strip is
        // still answered, whole and as it is — the smallest complete answer
        // there is for it — and NOT flagged: nothing was stripped from it.
        let huge = {
            let fields = (0..400)
                .map(|i| format!("  f{i} : opt vec record {{ x : nat; y : text }};\n"))
                .collect::<String>();
            format!("type Huge = record {{\n{fields}}};\nservice : {{ m : (Huge) -> () }}")
        };
        let names = ["m".to_string()];
        let whole = render_candid(&huge, Some(&names)).expect("answered whole");
        assert!(!whole.best_effort, "nothing to strip: {}", whole.text);
        assert!(whole.text.len() > MAX_SERVICE_SUBSET_BYTES, "{} bytes", whole.text.len());
        assert!(
            whole.text.contains("f399 : opt vec record { x : nat; y : text }"),
            "{}",
            whole.text
        );
        // Comments on another method, not this one: nothing of this method's is
        // stripped, so the same whole, unflagged answer.
        let elsewhere = huge
            .replace("service : { m", "service : {\n  // The other one.\n  other : () -> ();\n  m");
        let r = render_candid(&elsewhere, Some(&names)).expect("answered whole");
        assert!(!r.best_effort && r.text == whole.text, "{}", r.text);
        // Nor is a comment on a type the method does not use: that type is
        // left out of the sub-service, comment and all.
        let unused = format!("// Unused.\ntype Other = nat;\n{huge}");
        let r = render_candid(&unused, Some(&names)).expect("answered whole");
        assert!(!r.best_effort && r.text == whole.text, "{}", r.text);
        // With comments of its own that it cannot shed enough of: stripped — to
        // exactly the comment-free text — and flagged, though still over the limit.
        let commented = huge.replace(
            "type Huge = record {\n",
            "// Everything.\ntype Huge = record {\n  // The first.\n",
        );
        let r = render_candid(&commented, Some(&names)).expect("best effort");
        assert!(r.best_effort, "comments stripped: {}", r.text);
        assert_eq!(r.text, whole.text, "the comment-free text, byte for byte");
    }

    // A selection the service cannot satisfy is an error the caller repairs in
    // one step: it names the unknown methods and lists every declared one —
    // the list itself kept to the byte limit, with the rest counted, so a
    // service with thousands of methods cannot turn the error into the very
    // reply size the limit exists to avoid.
    #[test]
    fn render_candid_rejects_unknown_and_empty_selections_listing_every_method() {
        use super::{render_candid, MAX_SERVICE_SUBSET_BYTES};
        let names = ["listEngines".to_string(), "createEngine".into(), "nope".into()];
        let e = render_candid(SUBSET_DID, Some(&names)).expect_err("unknown methods");
        assert!(e.contains("`listEngines`") && e.contains("`nope`"), "{e}");
        assert!(!e.contains("`createEngine`"), "a declared method is not 'unknown': {e}");
        assert!(
            e.contains(
                "it declares 9 methods: batch, createEngine, credit, execute, get_api_doc, \
                 listVisibleEngines, notify, schema, subscribe"
            ),
            "{e}"
        );
        assert!(!e.contains("more"), "all nine fit the list: {e}");
        // An empty selection — or one that is empty once trimmed — is refused too,
        // rather than silently widening to the whole (possibly huge) interface.
        for empty in [vec![], vec!["  ".to_string(), String::new()]] {
            let e = render_candid(SUBSET_DID, Some(&empty)).expect_err("names nothing");
            assert!(e.contains("names no method; omit `methods`"), "{e}");
            assert!(!e.contains("  "), "one continuous sentence: {e}");
        }
        // Thousands of methods: the list is cut at the limit and the rest counted.
        // (Zero-padded names, so the by-name order the parser imposes is the
        // numeric one.)
        let many = format!(
            "service : {{ {} }}",
            (0..2000).map(|i| format!("m{i:04} : () -> ()")).collect::<Vec<_>>().join("; ")
        );
        let e = render_candid(&many, Some(&["zzz".to_string()])).expect_err("unknown method");
        assert!(e.contains("it declares 2000 methods: m0000, m0001,"), "{e}");
        assert!(e.len() < MAX_SERVICE_SUBSET_BYTES + 200, "kept to the limit: {} bytes", e.len());
        assert!(e.contains(" more"), "the rest is counted: {}", &e[e.len() - 60..]);
        // A name that does not fit the budget on its own — the first one
        // included — is counted as omitted, not listed; the rest still are.
        let wide = format!(
            "service : {{ {} : () -> (); b : () -> (); c : () -> () }}",
            "a".repeat(MAX_SERVICE_SUBSET_BYTES + 1)
        );
        let e = render_candid(&wide, Some(&["zzz".to_string()])).expect_err("unknown method");
        assert!(e.contains("it declares 3 methods: b, c, and 1 more"), "{e:.200}");
        assert!(e.len() < MAX_SERVICE_SUBSET_BYTES, "kept to the limit: {} bytes", e.len());
        let only_wide =
            format!("service : {{ {} : () -> () }}", "a".repeat(MAX_SERVICE_SUBSET_BYTES + 1));
        let e = render_candid(&only_wide, Some(&["zzz".to_string()])).expect_err("unknown method");
        assert!(e.contains("1 method, none of whose names fits"), "{e:.200}");
        // The unknown names are the caller's own input and are budgeted too, so
        // a flood of them — or one huge one — cannot push the declared names,
        // the useful part, out of the error.
        let flood: Vec<String> = (0..500).map(|i| format!("unknown_method_{i:03}")).collect();
        let e = render_candid(SUBSET_DID, Some(&flood)).expect_err("unknown methods");
        assert!(
            e.starts_with("the service declares no method named `unknown_method_000`, "),
            "{e:.200}"
        );
        assert!(e.contains(" more; it declares 9 methods: batch, createEngine"), "{e:.400}");
        assert!(e.len() < 2 * MAX_SERVICE_SUBSET_BYTES, "kept small: {} bytes", e.len());
        let huge = ["x".repeat(2 * MAX_SERVICE_SUBSET_BYTES)];
        let e = render_candid(SUBSET_DID, Some(&huge)).expect_err("unknown method");
        assert!(
            e.starts_with("the service declares none of the 1 method asked for (the name too long"),
            "{e:.200}"
        );
        assert!(e.contains("it declares 9 methods: batch"), "{e:.400}");
        assert!(e.len() < MAX_SERVICE_SUBSET_BYTES, "kept small: {} bytes", e.len());
    }

    // A restricted read needs the interface parsed. An interface that cannot be —
    // it trips the CWE-674 guard, does not parse, or declares no service — still
    // comes back verbatim from the default read, with the flags false and no
    // method count (exactly how has_oql/api_doc_method degrade), while a
    // restricted read says so and names the read that works.
    #[test]
    fn render_candid_needs_a_parseable_interface_only_for_a_restricted_read() {
        use super::{
            render_candid, CandidRendering, MAX_CANDID_TYPE_DECLS, MAX_QUOTED_ERROR_BYTES,
        };
        let too_many_types = format!(
            "{}service : {{ m : () -> () }}",
            (0..=MAX_CANDID_TYPE_DECLS).map(|i| format!("type t{i} = nat; ")).collect::<String>()
        );
        let unparseable = "service : { greet : (text) -> (text) query; !!!";
        let no_service = "type A = record { x : nat };";
        let names = ["m".to_string()];
        // `too_many_types` is far over the limit as well: an interface that
        // cannot be parsed has no method list to offer, so it comes back whole.
        assert!(too_many_types.len() > super::MAX_SERVICE_SUBSET_BYTES);
        for did in [too_many_types.as_str(), unparseable, no_service] {
            assert_eq!(
                render_candid(did, None).expect("verbatim"),
                CandidRendering {
                    text: did.to_string(),
                    methods: None,
                    best_effort: false,
                    method_count: None,
                    oql: false,
                    api_doc_available: false,
                },
                "the verbatim read survives an interface that cannot be parsed"
            );
            let e = render_candid(did, Some(&names)).expect_err("needs a parse");
            assert!(e.contains("only the complete interface can be read"), "{e}");
            assert!(e.contains(&format!("({} bytes)", did.len())), "says its size: {e}");
            assert!(e.contains("omit `methods`"), "names the read that works: {e}");
        }
        // What the parser and type checker quote in their messages is the
        // canister's own text: a dangling text token (five bytes per U+0001, as
        // the token is printed), an unbound name, a whole type declared as the
        // service. Repeated whole, the error would grow with the interface — up
        // to several MB from the 1 MiB the guard admits — in the one reply
        // `methods` keeps small; it is bounded instead — keeping the words that
        // say what went wrong, at the start of the message and at its end —
        // while the verbatim read of the same text still comes back whole.
        let dangling_text = format!("service : {{ m : () -> () }} \"{}\"", "\u{1}".repeat(100_000));
        let unbound_name = format!("service : {{ m : ({}) -> () }}", "a".repeat(100_000));
        let not_a_service = format!(
            "type T = record {{ {} }}; service : T",
            (0..10_000).map(|i| format!("f{i} : nat")).collect::<Vec<_>>().join("; ")
        );
        for (did, head, tail) in [
            (&dangling_text, "Unrecognized token `Text(\"\\u{1}", "found at"),
            (&unbound_name, "Unbound type identifier aaaa", "aaaa"),
            (&not_a_service, "not a service type: record {", "f9999 : nat;"),
        ] {
            let e = render_candid(did, Some(&names)).expect_err("needs a parse");
            assert!(
                e.len() < MAX_QUOTED_ERROR_BYTES + 256,
                "{} bytes of error for a {}-byte interface: {}",
                e.len(),
                did.len(),
                &e[..e.len().min(300)]
            );
            let (before, after) = e.split_once("bytes left out…]").expect("says what was cut");
            assert!(before.contains(head), "the start of the message survives: {e}");
            assert!(after.contains(tail), "the end of the message survives: {e}");
            assert!(e.contains("only the complete interface can be read"), "{e}");
            assert!(e.contains(&format!("({} bytes)", did.len())), "says its size: {e}");
            assert_eq!(
                &render_candid(did, None).expect("verbatim").text,
                did,
                "whole, as published"
            );
        }
    }

    // A library message a restricted read's error repeats is cut to its head
    // and tail on character boundaries, with the bytes left out counted; a
    // short one is repeated as it is.
    #[test]
    fn quoted_error_keeps_the_head_and_tail_of_a_long_message() {
        use super::{quoted_error, MAX_QUOTED_ERROR_BYTES};
        assert_eq!(quoted_error("Unbound type identifier T"), "Unbound type identifier T");
        let exact = "x".repeat(MAX_QUOTED_ERROR_BYTES);
        assert_eq!(quoted_error(&exact), exact, "the limit itself is kept whole");
        // Three-byte characters, then two-byte ones, so the kept text is seen
        // to be the START and the END: 256 is not a boundary among the first,
        // so the head cut moves back to 255 (85 characters); 2,244 is one among
        // the second, so the tail keeps 256 bytes (128 characters).
        let long = format!("{}{}", "€".repeat(500), "£".repeat(500));
        assert_eq!(long.len(), 2_500);
        assert_eq!(
            quoted_error(&long),
            format!("{} […1989 bytes left out…] {}", "€".repeat(85), "£".repeat(128))
        );
        // Three-byte characters throughout: the tail cut, at 2,744, is not a
        // boundary either and moves forward to 2,745 — nothing is split.
        let long = "€".repeat(1_000);
        assert_eq!(
            quoted_error(&long),
            format!("{} […2490 bytes left out…] {}", "€".repeat(85), "€".repeat(85))
        );
    }
}
