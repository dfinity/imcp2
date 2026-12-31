# ICP MCP Privacy Policy (source text)

> This is the source text for the page served at
> `https://internetcomputer.org/icp-mcp/privacy-policy/`
> (dfinity/internetcomputer-org, `public/icp-mcp/privacy-policy/index.html`;
> the old `https://mcp.internetcomputer.org/privacy-policy` permanently
> redirects there). Keep the two in sync: the served page is
> what users and directory reviews actually see. Technical claims are drawn
> from this repository's behaviour; re-verify them against the deployed
> release whenever the policy is republished (and update section 3 if the
> hosting region ever changes). Operational and review notes are maintained
> outside this repository.
>
> **Pending legal review (2026-09-01, #174):** two write-gate wording updates
> below bring this source text up to #166's behaviour — every state-changing
> call now fetches the target application's published declarations first.
> They are the widened trigger "Websites you ask the Service to look up, or
> act on" (section 2) and the action-reach clarification under "The
> authorization is not restricted to particular applications". Both replace
> legally reviewed sentences, so the served page must not be updated to them
> until legal signs them off.
>
> **Hosting model to re-verify before the next republication (2026-09-01,
> #122):** the public origin `mcp.internetcomputer.org` is now fronted by
> Internet Computer HTTP-gateway infrastructure, which terminates TLS for
> client connections (observed 2026-09-01: the origin resolves to
> gateway-fleet addresses registered to DFINITY Stiftung and serves the
> gateway fleet's certificate; only the MCP and OAuth paths reach the
> application, other paths answer with redirects at that edge). Sections 2
> ("Our hosting provider"), 3 and 5 still describe the application host alone
> (Amazon Web Services in Frankfurt, our web server's logging posture, the
> hosts' journal). Whether the application host itself moved, and what the
> fronting layer logs and where, is operator knowledge this repository does
> not hold — reconcile those sections with the operators and legal before
> republishing.
> a deployment can now share sign-ins through an Internet Computer canister the
> deployment operates, across several servers or for one
> (`docs/scoping-shared-sessions.md`). With it enabled, an encrypted session
> record (the session signing key, sealed under a key only the deployment's
> operators hold, on its servers and in a protected master copy, and which the
> canister never receives; no user principal, anchor, client identifier or redirect
> address) is stored in that canister until the grant expires (at most 30
> days) or the configured idle purge removes it (each at the canister's next
> cleanup after that point, normally within minutes), and sessions survive restarts
> of the Service. Sections "How signing in works", 1, 2, 3 and 4 carry proposed
> wording for that case, each passage marked "NEEDS LEGAL/PRODUCT SIGN-OFF".
> Decide with legal and product whether the policy describes it before any
> deployment the policy covers enables it, and keep the served page unchanged
> until then. Facts for the review: the canister keeps one pre-upgrade
> snapshot, a copy of the records present when it was taken: every attempt to
> upgrade the canister that reaches its install takes one, whether the upgrade
> then succeeds or fails, replacing the one before. An operator may also take a
> snapshot by hand for maintenance, which holds the records present then until
> it is deleted, by the next upgrade at the latest (an upgrade either replaces
> it or refuses to run beside it). A deleted record leaves a marker without the
> encrypted content (record identifier, timestamps, reason) until ten minutes
> after the grant's expiry; and the records sit on the nodes of one Internet
> Computer subnet, whose locations the network's governance sets.
>
> **Deploy records to review before any deployment enables them (2026-12-28):**
> a deployment that shares sign-ins can also share its deploys through the same
> canister (`IMCP2_DEPLOY_SHARED_RECORDS`, off by default;
> `docs/scoping-shared-deploys.md` §7.10). With that on, an encrypted record of
> each deploy a user runs through the Service is stored in the canister: the
> identifiers of the canisters the deploy was given and created, the last lines
> of its log, its result, which server ran it and the folder it worked in there,
> and one-way values derived from the session and from the principal the deploy
> acted as. A failed deploy's result can name that principal in the clear inside
> the record (the message that asks the user to fund it does). It is sealed
> under the same key as a session record, kept for one day after the deploy ends
> (26 hours at the most) and then deleted at the canister's next cleanup. It
> cannot be deleted earlier, and the pre-upgrade snapshot described above holds
> a copy of the records present when it was taken. Unencrypted, the canister
> holds a record identifier (a one-way value), which server stored the record,
> when it was created, last written and expires, and its size. Separately, an
> uploaded project bundle then stays on the server's disk across a restart of
> the Service, for what is left of its time (five minutes from upload, and five
> more after each deploy that did not succeed, five deploys at the most), where
> a restart deleted it before. Sections 1 and 4 carry proposed wording, marked
> "NEEDS LEGAL/PRODUCT SIGN-OFF: deploy records". Note for the review: this text
> does not yet describe the deploy tools' data at all (the uploaded bundle on
> the server's disk for minutes, the record of each deploy on that disk for a
> day, the canister identifiers of an interrupted deploy for seven days), and
> section 4 still says that requests and results are not retained after a call.
> That baseline needs wording of its own before these additions can stand.

---

## ICP MCP Privacy Policy

**Effective Date: August 28, 2026**

We, DFINITY Stiftung, Genferstrasse 11, 8002 Zürich, Switzerland ("DFINITY
Foundation") disclose in this ICP MCP Privacy Policy ("Privacy Policy") how we
process personal data in connection with the ICP MCP server (the "Service"),
which lets an AI assistant interact with the Internet Computer and its
ecosystem of applications on your behalf.

This Privacy Policy covers the Service at `mcp.internetcomputer.org`,
together with any pre-release deployments of the same software that we
operate. It covers both authenticated use, where you have signed in with Internet
Identity, and unauthenticated use: browsing the Service's public pages or
using the tools that read public network information generates requests and
technical logs even when you never sign in.

This Privacy Policy does not apply to other data processing, including:
processing by your AI assistant's provider (for example, Anthropic for
Claude), under its own terms and privacy policy; processing by Internet
Identity, which is covered by the
[Internet Identity Privacy Policy](https://identitysupport.dfinity.org/hc/en-us/articles/36662081856148-DFINITY-Internet-Identity-Privacy-Policy);
and processing by the applications you choose to interact with through the
Service, which are operated by third parties under their own policies.

### How signing in works, and what the Service holds

The Internet Computer is a public network that runs applications reliably
using a consensus protocol. The Service lets an AI assistant read public
information from it without any sign-in.

For an assistant to act on your behalf, you sign in once with Internet
Identity. **Your long-term credentials are never sent to the Service.**
Passkey private keys remain with your authenticator, recovery material
remains with you, and linked-account credentials remain with their
respective providers; none of them are entered into the chat or shared with
the Service.

What the Service does hold, once you approve a connection, is a **delegated
session signing key that the Service generates itself**, inside the server.
No secret key crosses a network in either direction: your credentials stay
where they already live, and the Service's key never leaves the Service. What
travels is only the key's public half, which Internet Identity signs,
issuing a time-limited, scope-limited authorization for that key to act as
you. The Service uses the session key with Internet Identity to obtain, for
each application you interact with, a further short-lived authorization and
per-application key (the connection material described in section 1), and
those per-application keys are what actually sign your requests. All of
these are signing credentials the Service generated itself, so it is worth
being precise about their limits: none of them is your Internet Identity
key, none can be used to sign in as you anywhere else, and revoking the
connection stops them in the two steps described in section 7. Separately,
your AI assistant holds an OAuth access token that lets it reach the
Service; that token's lifetime is capped by the same authorization.

<!-- NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions. Proposed paragraph qualifying "the Service's key never leaves the Service" above. -->
**[NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions]** Where the Service shares
sign-ins through a canister ("shared sessions", whether it runs one server or
several), the session signing key also leaves the server that generated it,
but only encrypted, with a key that only we hold (on the Service's servers,
with a protected master copy) and that the canister never receives: it is
stored in an Internet Computer canister we operate, so that your session
survives restarts and any of the Service's servers can serve it (see "Session
and authorization data" in section 1).

On the Internet Identity consent screen you make two explicit choices: how
long the connection lasts (from 10 minutes up to 30 days), and its access
level:

- **"Questions only"** lets the assistant read. Read access is not the same as
  harmless: acting as you, the Service can retrieve data that applications
  show only to you, including account balances, holdings, and activity
  history, and those results are returned to your assistant. What this level
  prevents is *changing* anything.
- **"Actions & questions"** additionally lets the assistant submit actions
  that change state.

For a "Questions only" connection, the Internet Computer network itself
rejects action requests; the restriction does not depend on the Service alone.

**The authorization is not restricted to particular applications.** Whichever
level you choose applies to any application your assistant is directed to: the
Service derives a per-application identity on demand for whichever application
is named at the time. That describes the credential, not an unlimited reach
for actions: an action that changes state reaches only an application whose
operator has published the standard declaration naming the services it exposes
(see "Websites you ask the Service to look up, or act on" in section 2), and
it is signed with the identity derived for that application alone. Even so,
combined with a duration of up to 30 days the authorization is a broad
credential, so choose the shortest duration that suits your task, and
revoke connections you are no longer using at
[id.ai/manage/settings](https://id.ai/manage/settings).

The Service does not profile individual users, does not use advertising, and
does not use tracking cookies. It sets one transient, security-purpose cookie
during sign-in, described below.

### 1. Data Categories Processed, Purposes, and Legal Bases

We process the following categories, solely to provide, secure, and improve
the Service.

**Session and authorization data**: the delegated session signing key and
the session duration and access level you chose. Purpose: performing the
requests your assistant makes. Legal basis: performance of the service you
requested.
During sign-in the Service also sets one transient cookie (`mcp_connect`;
HttpOnly, Secure, SameSite=Lax), set and read by the server only and not
accessible to scripts in web pages. It binds the sign-in to the browser that
started it, protecting you against session-fixation attacks, and is not used
for tracking. Legal basis: our legitimate interest in securing the sign-in,
and it is strictly necessary for a function you requested.

<!-- NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions. Proposed paragraph; the facts are in docs/scoping-shared-sessions.md, 9.1. -->
**[NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions]** Where the Service shares
sign-ins through a canister ("shared sessions", whether it runs one server or
several), each session is also stored as an encrypted record in a canister (an application on the Internet
Computer) that we operate for the Service. The record holds the session
signing key with the session's identifier, its expiry, its access level and
when it was created, encrypted with a key that only we hold, on the
Service's servers and in a protected master copy; the canister and the
network's nodes never receive that key, and cannot read the record. It does not
contain your Internet Identity anchor, your identity at any application, or
anything about your assistant (no client identifier and no redirect
address). Alongside it the canister keeps unencrypted technical data: a
random record identifier, timestamps (created, used to complete the sign-in,
expiry, and, only if an inactivity limit is configured, approximate last
activity), one-way values that make each authorization code single-use,
and which of our servers stored it. Because the sessions live there, they
survive restarts of the Service. Purpose and legal basis: as above.

<!-- NEEDS LEGAL/PRODUCT SIGN-OFF: deploy records. Proposed paragraph; the facts are in docs/scoping-shared-sessions.md 4.11 and 9.1, and docs/scoping-shared-deploys.md §7.10. This text does not yet describe the deploy tools' own data: see the note at the top. -->
**[NEEDS LEGAL/PRODUCT SIGN-OFF: deploy records]** Where the Service shares
sign-ins through a canister and is set to share deploys through it too, each
deploy you run through the Service is also recorded in that canister: the
identifiers of the canisters the deploy was given and created, the last lines
of its log, its result, and which of our servers ran it, encrypted with the
same key that only we hold. The record does not contain your Internet Identity
anchor, your session's identifier or the project you uploaded; it is found by
a one-way value derived from your session and from what you asked to deploy.
The log and the result can contain the identity (principal) the deploy acted
as where it deployed, for instance in a message asking you to fund it, and
they contain the canister identifiers, which are public on the Internet
Computer. Alongside it the canister keeps unencrypted
technical data: that record identifier, timestamps (created, last written,
expiry), the record's size, and which of our servers stored it. We keep it so
that any of our servers can tell your assistant what became of a deploy, and
so that a deploy is not run twice. For two hours after a deploy succeeds the
canister also holds an encrypted note that the bundle it deployed has been
used, found by a one-way value derived from that upload's identifier; the
note holds nothing but a reference to the deploy's record. In the same mode the project bundle you
upload for a deploy stays on our server's disk across a restart of the
Service, for the rest of the few minutes it is kept. Purpose and legal basis:
performance of the service you requested.

<!-- NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions. Proposed sentence on what the cookie carries in that mode. -->
**[NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions]** With shared sessions the
cookie carries the pending sign-in itself, encrypted (including your
assistant's redirect address and a secret the sign-in is derived from), for
at most ten minutes, and is cleared when the sign-in completes.

**Requests and their results**: the requests your assistant makes
(application and canister identifiers, method names, query and call
arguments) and **the results returned for them**. Both can contain arbitrary
personal data: your own, and data about third parties held by the
applications you query. Depending on what you ask for, results may include
account names and numbers, balances and holdings, activity and timestamps,
identifiers, web addresses, and application-specific records. The Service
encodes, signs, forwards, and returns this data; it processes it transiently
to execute each call and does not store it after the call completes, with
one exception, the per-application connection material described below. It
does not store conversation content. Legal basis: performance of the service
you requested.

**Account information**: when your assistant uses tools that list your
Internet Identity accounts at an application, or that ask which identity you
use there, the Service processes those account names, numbers, and last-used
timestamps, and the per-application identity in question. A per-application
identity is a pseudonym specific to that application; depending on how you use
that application, you may consider it private. Not stored after the session;
the account number and application used for an authenticated call are kept
during the session as part of the connection material described next. Legal
basis: performance of the service you requested.

**Per-application connection material**: the first time your assistant acts
at a given application, the Service derives the identity you use there and
keeps, for the remainder of the session: the application's domain, the
account number used, the per-application key it generated, and Internet
Identity's signed authorization for that application (itself valid for at
most five minutes). Keeping this avoids re-deriving an authorization on every
call to the same application. All of this is
held in memory only, bounded in size, and discarded when the session ends or
the Service restarts. Legal basis: performance of the service you requested.

**Connection (OAuth) data**: when an assistant connects, the Service stores
its registration: a generated client identifier, the assistant's redirect
address, and a last-used timestamp, plus short-lived authorization codes and
access tokens. A registration describes assistant software rather than you,
but we treat it as pseudonymous personal data, because a redirect address can
identify an organisation, a deployment, or a device. Legal basis: performance
of the service you requested.
<!-- NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions. Proposed sentence; registrations are not stored in that mode. A code is not stored durably: the server that ran the sign-in keeps the redirect carrying it (encrypted code, redirect URI, client state) in memory for ten minutes from the sign-in step, until its next minute's cleanup (the redeem cache, `RedemptionState::Minted` in src/auth/shared_flow.rs). An issued access token stays in the issuing server's memory for about seven minutes (the token exchange's replay cache, docs/scoping-shared-sessions.md 6.7): CACHE_TTL plus a cleanup interval, plus the cleanup's own delays (the server's scheduling and canister calls, a backward clock step, and a full fetch of the session feed that server runs meanwhile, its start or a resync after a snapshot load, about 2 s per 1000 stored sessions). -->
**[NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions]** With shared sessions, a
new registration is not stored: the client identifier the Service returns
carries the redirect address itself, unencrypted. Authorization codes and
access tokens are encrypted values your assistant holds. Neither is stored
durably, but each is kept briefly in the memory of the server that issued
it, so that a repeated step gets the same answer. A code is kept within the
address the server sent your assistant back to (with that redirect address
and your assistant's state value) for about ten minutes after the sign-in
step. An access token is kept, still encrypted, for about seven minutes
(somewhat longer if that server is slow to clean up, for instance while it
rebuilds its copy of the session records). Both are then discarded.

**Technical logs**: see section 5 for exactly what these contain. Purposes:
operating, securing, and debugging the Service, and abuse prevention. Legal
basis: our legitimate interest in keeping the Service available, secure, and
free of abuse.

**Aggregated operational metrics**: counts such as how many connections are
active and how often errors occur. These are aggregates and do not identify
individual users. Purpose: operating and improving the Service. Legal basis:
our legitimate interest in understanding and improving how the Service
performs.

### 2. Who Receives Data

Using the Service necessarily sends data to others. In order of how directly
each one is involved:

**Your AI assistant, and its provider.** Everything the Service returns goes
back to the assistant that asked for it. That includes results you requested
that contain private, account-specific data, your account names, and your
per-application identities. Your assistant's provider (for example, Anthropic
for Claude) processes that data under its own terms and privacy policy, not
this one. This is inherent to using an AI assistant as the interface.

**The Internet Computer network.** Your requests are executed by the network's
nodes, which are operated by independent node providers in a number of
countries, and reach it through public API boundary nodes (`icp-api.io`).
Internet Identity (`id.ai`) authenticates you. These are part of the Internet
Computer and are governed by its DAO, the Network Nervous System, rather than
operated by DFINITY Foundation.
<!-- NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions. Proposed sentence; the canister's node operators are a new holder of (encrypted) session data. -->
**[NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions]** With shared sessions,
the nodes of the network's subnet that hosts our session canister also hold
the encrypted session records described in section 1. Their operators cannot
read them without the key, which we hold and the canister never receives.

**The applications you choose.** A question or action you direct at an
application carries your request and your per-application identity to that
application and its operator, who may be anyone. What an application records,
retains, or publishes is governed by that application, not by this Privacy
Policy, and may be publicly accessible. Actions that change state become part
of that application's state on a public network.

**Websites you ask the Service to look up, or act on.** When you ask it to
find the application behind a web address, and again when you ask it to act
at an application, the Service fetches metadata from that application's web
address — for an action, the application's published service declarations
and identity configuration, read before the action is submitted — which
discloses the request to whoever runs that site.

**A service DFINITY Foundation operates**: the public canister-metadata
service at `dashboard.internetcomputer.org`.

**Our hosting provider.** The Service runs on servers we rent from Amazon Web
Services, which processes data on our behalf as a processor under its
data-processing terms. We use no other infrastructure processors today; if an
observability or error-reporting provider is ever introduced, it will be
named here first.

**Public authorities, where the law requires it.** If we are legally obliged
to disclose personal data, for example by a court order or a binding request
from a competent authority, we disclose the minimum required.

We do not sell personal data or disclose it for advertising. We disclose it
only to the recipients described above, as necessary to perform your
requests, secure the Service, or comply with law.

### 3. International Transfers

The Service's servers, and the technical logs they hold, are located in
**Germany** (Amazon Web Services' Frankfurt region). Germany is a member of
the European Economic Area, whose countries are recognised by the Swiss
Federal Council as providing adequate data protection, so no additional
transfer safeguard is required for this hosting. Amazon Web Services may
have limited remote access from other countries for support and operations;
that access is governed by the AWS Data Processing Addendum, which
incorporates the EU Standard Contractual Clauses, as extended to Swiss
transfers in line with the FDPIC's guidance, for any processing from a
country without an adequate level of data protection.

Separately, the Internet Computer is a global public network: its nodes are
operated by independent providers in many countries, whose locations are set
by the network's governance, not by us, and can include countries that
Switzerland and the EEA do not recognise as providing adequate data
protection. When you direct the Service to read from or act on an
application, the Service submits that request to the network deliberately,
on your instruction, and the network processes it internationally to execute
what you asked. What travels is the content of your request and its results
(section 1). Authenticated requests also carry the pseudonymous
per-application identifier described in section 6; unauthenticated public
reads use the Internet Computer's shared anonymous principal, which
identifies no one. This processing is inherent to the network's design and
applies to every request, so take it into account when deciding which
applications to direct the Service at.
<!-- NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions. Proposed paragraph; a transfer we choose (where the canister runs), unlike requests the user directs. -->
**[NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions]** With shared sessions, the
encrypted session records of section 1 are held by the nodes of one Internet
Computer subnet, chosen by us, whose locations the network's governance sets
and which may include countries without an adequate level of data
protection. The records are encrypted with a key that we hold (on the
Service's servers, with a protected master copy) and that never reaches the
canister or its subnet's nodes.

### 4. Data Retention

| Category | Retained |
|---|---|
| Session and authorization data (signing key, access level, duration) | In volatile memory only, never written to disk. Discarded when the duration you chose elapses (at most 30 days) or when the Service restarts, whichever comes first. **[NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions]** With shared sessions, see the next row instead: a restart no longer discards a session. |
| **[NEEDS LEGAL/PRODUCT SIGN-OFF]** Encrypted session records (shared sessions only; section 1) <!-- NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions. Proposed row; facts in docs/scoping-shared-sessions.md 4.6, 6.2, 13 item 16. --> | In our session canister on the Internet Computer, encrypted. Due for deletion when the duration you chose elapses (at most 30 days), or earlier if an inactivity limit is configured and the session goes unused for that long plus a margin, because activity is recorded coarsely: about 2% of the limit, but at least five and at most 360 minutes, and five minutes more (a one-hour limit falls due after 70 minutes). A sign-in that is never completed is due after six minutes. The canister deletes what is due at its next cleanup, normally within minutes, later while a backlog or an outage of the canister holds cleanup up. A session deleted before its expiry leaves a marker without its encrypted content (record identifier, timestamps, reason) until ten minutes after that expiry. A copy of the canister's state, taken before each attempt to upgrade its software (whether or not the upgrade then succeeds), is kept until the next such attempt replaces it, and includes the records present then. A copy an operator takes by hand for maintenance is kept until it is deleted, by the next upgrade at the latest. Each of our servers also keeps a copy of the records in memory, encrypted. A server decrypts each record it copies, to check it, then erases the decrypted signing key at once and keeps only the session's identifier, its expiry, its access level and a one-way value derived from the key; it keeps the signing key itself, in memory, only for a session used there. The copy and that key go at the session's expiry, when the server restarts, or, for a session deleted earlier, once that server learns of the deletion from the canister: normally within minutes, but a server that cannot reach the canister keeps them until the session's expiry. One exception: when you approve a connection but your assistant never completes it, the canister deletes the incomplete sign-in after six minutes without telling the servers, and the server that handled your approval keeps the signing key in memory until the duration you chose elapses or it restarts. |
| **[NEEDS LEGAL/PRODUCT SIGN-OFF]** Encrypted deploy records (only where deploys are shared through the canister; section 1) <!-- NEEDS LEGAL/PRODUCT SIGN-OFF: deploy records. Proposed row; facts in docs/scoping-shared-sessions.md 4.11 and 13 item 20. --> | In our session canister on the Internet Computer, encrypted. Due for deletion one day after the deploy ends (26 hours after it was last written at the most); the canister deletes what is due at its next cleanup, normally within minutes. A record cannot be deleted earlier. The canister's pre-upgrade snapshot keeps a copy of the records present when it was taken, as for session records. |
| **[NEEDS LEGAL/PRODUCT SIGN-OFF]** Uploaded project bundles (same mode) <!-- NEEDS LEGAL/PRODUCT SIGN-OFF: deploy records. Proposed row; facts in docs/scoping-shared-deploys.md §7.10. The policy has no row yet for bundles outside this mode. --> | On our server's disk until five minutes after the upload, and five minutes more after each deploy that did not succeed (five deploys at the most); deleted when a deploy succeeds. In this mode a restart of the Service no longer deletes a bundle sooner. |
| Requests and results | Processed transiently; not retained after the call completes. |
| Per-application connection material (application domain, account number, per-application key, signed authorization) | In memory, per session; an entry is replaced when refreshed and all are discarded when the session ends or the Service restarts. The signed authorization itself expires at most five minutes after issue. |
| Authorization codes and access tokens | In memory only; codes expire after two minutes, tokens no later than the session duration you chose. **[NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions]** With shared sessions neither is stored durably. A code is kept only in the memory of the server that ran the sign-in, within the redirect that carried it (with the redirect address and the assistant's state value), for about ten minutes after the sign-in step; an access token only in the memory of the server that issued it, still encrypted, for about seven minutes after issue (somewhat longer if that server is slow to clean up, for instance while it rebuilds its copy of the session records). Both so that a repeated step gets the same answer, and both go sooner if that server restarts; the same expiries apply. |
| Connection (OAuth) registrations | Stored on disk so an assistant can reconnect across restarts. There is currently **no time limit**: a registration is kept until it is displaced once the store reaches its cap of 10,000, which for a rarely-used deployment can mean indefinitely. **[NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions]** With shared sessions, new registrations are not stored (section 1). |
| Technical logs | Up to three months, then deleted. |
| Aggregated operational metrics | Held in memory only, never written to disk: gauges are computed on demand, and the status dashboard keeps its most recent health report in memory until the next one replaces it or the process restarts. |

Revoking a connection takes effect in the two steps described in section 7.
Revocation does not by itself erase the session record: the delegated
signing key and the per-application connection material stay in memory until
the duration you originally chose elapses or the Service restarts. We intend
to discard them as soon as a revocation is observed; until that ships, the
table above describes the actual behaviour.
<!-- NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions. Proposed sentence; a restart no longer discards the record in that mode. -->
**[NEEDS LEGAL/PRODUCT SIGN-OFF: shared sessions]** With shared sessions, the
encrypted session record also stays in our canister until that duration
elapses (or an inactivity limit removes it), whatever restarts happen.

### 5. What Our Logs Contain

We would rather be specific than make sweeping promises, so:

- Every request that reaches the Service's application produces one log line
  with the HTTP method, the path, the response status, and how long it took.
  Query strings and request bodies are never included, which keeps
  single-use codes and delegations out of these logs. Requests to the status
  dashboard (`/status/`) bypass the application and produce no routine log
  line at all.
- Sign-in and session events log the session identifier, a per-connection
  identifier derived from that connection's key, the access level, and expiry
  times. The per-connection identifier is new for every connection, so log
  entries from different sessions cannot be linked to each other through it.
- **No log line records the applications or canisters you interact with, the
  arguments you send, or the results you receive.** The parts of the Service
  that perform tool calls do no logging at all.
- Our web server is configured without access logging, so client IP addresses
  and browser user agents are not recorded as a matter of course. They are
  unavoidably processed in transit in order to serve a request, and its
  diagnostics for failed requests can include connection details and the
  requested address, including any query string, when something goes wrong.
- Logs are held by the operating system's journal on our hosts, subject to the
  retention bound above.

### 6. Identifiers, and What They Could Link

Internet Identity gives each application a different identity for you, so
applications cannot recognise you across applications. The Service is a
participant in that design and we want to be plain about what it can see.
While a session is live it holds, in memory, the per-application identities
it has derived for you. Internet Identity derives the same identity each time
for a given application and account, so software holding one of them could in
principle tell that two separate sessions visiting that application belong to
the same user. Three things limit what the Service could link
in practice: none of these identifiers is
written to logs, which carry only a per-connection identifier that is new
for every connection (section 5); the applications you visit are not written
to logs either; and nothing the Service discloses to an application lets
that application recognise you anywhere else.

### 7. Your Rights

Subject to the conditions in applicable law, you have the right to **access**
the personal data we hold about you, to have inaccurate data **rectified**, to
have data **erased**, to **restrict** or **object to** processing (including
processing based on our legitimate interests), and to receive data you
provided in a portable form. To exercise any of these, email
<mcp@dfinity.org>.

You can also act directly, without contacting us:

- **Disconnect** the connector in your assistant. This stops that assistant
  using the connection, but does not by itself end the underlying
  authorization.
- **Revoke** the authorization at
  [id.ai/manage/settings](https://id.ai/manage/settings), which lists every active
  connection for your Internet Identity so you can review and revoke access
  even if you no longer remember which assistant sessions are active.
  Revocation is carried out by Internet Identity and takes effect in two
  steps: immediately, Internet Identity stops honouring the connection, so
  the Service can no longer obtain authorizations for any application;
  authorizations already issued for particular applications remain usable
  until they expire, at most five minutes after they were issued. The
  practical worst case between revoking and all activity stopping is
  therefore about five minutes.

If you believe we have handled your personal data unlawfully, you may lodge a
complaint with the Swiss Federal Data Protection and Information Commissioner
(FDPIC), and, where the GDPR applies to you, with the supervisory authority of
your EU or EEA country of residence or workplace.
Data you have submitted to applications on the Internet Computer through your
own requests is held by those applications, not by the Service; requests about
it should be directed to the relevant application operator.

### 8. Changes to This Policy

We may update this Privacy Policy. When we do, we will change the effective
date at the top of this page. For changes that materially affect how we use
your data or what an authorization permits, we will give reasonable advance
notice before the change takes effect, and will not apply them retroactively
to data already collected.

### 9. Contact

For questions about this Privacy Policy or the Service, or to exercise any of
the rights in section 7, email <mcp@dfinity.org>.
