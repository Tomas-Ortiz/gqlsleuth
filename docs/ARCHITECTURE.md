# GQLSleuth — Project Specification

## 1. Project overview

GQLSleuth is an open-source Python CLI for authorized GraphQL security discovery and analysis.

The project is designed to help security professionals understand GraphQL applications by automating the initial investigation workflow:

- Discovering possible GraphQL endpoints.
- Confirming whether an endpoint behaves like GraphQL.
- Retrieving and parsing the schema when introspection is available.
- Identifying security-relevant types, fields and operations.
- Generating minimal GraphQL queries.
- Executing read-only queries in safe mode.
- Producing structured evidence and reports.
- Optionally using a local AI model to assist with interpretation and prioritization.

GQLSleuth is not intended to be a generic vulnerability scanner that blindly launches payloads or exploits.

Its primary purpose is to automate the investigative process normally performed manually by an application security professional when reviewing an unknown GraphQL implementation.

## 2. Motivation

GraphQL security assessments often require several manual steps:

- Finding the GraphQL endpoint.
- Confirming that the endpoint actually processes GraphQL.
- Testing whether introspection is enabled.
- Reading and understanding the schema.
- Identifying interesting queries, mutations, types and fields.
- Constructing syntactically valid requests.
- Prioritizing operations related to authentication, authorization, tokens, users, administrative functionality or sensitive information.
- Preserving evidence for later analysis and reporting.

Existing tools often focus on a single part of this process or provide large amounts of raw schema information without helping the tester understand what should be reviewed first.

GQLSleuth aims to combine endpoint discovery, schema analysis, query generation, controlled execution and reporting in a single workflow.

## 3. Project goals

The main goals of GQLSleuth are:

- Provide a professional CLI for GraphQL security discovery.
- Automate repetitive GraphQL reconnaissance tasks.
- Preserve a deterministic and auditable analysis process.
- Prioritize security-relevant schema elements.
- Generate valid minimal GraphQL queries automatically.
- Operate safely by default.
- Require explicit authorization before active testing.
- Produce reusable evidence and reports.
- Maintain a modular architecture that can be extended over time.
- Serve as a serious cybersecurity and software engineering portfolio project.

## 4. Non-goals

The initial versions of GQLSleuth will not attempt to:

- Become a general-purpose web vulnerability scanner.
- Automatically exploit every possible GraphQL vulnerability.
- Perform denial-of-service testing.
- Perform brute-force attacks.
- Automatically bypass authentication or authorization.
- Execute destructive mutations by default.
- Compare multiple authorization contexts in the MVP.
- Provide a SaaS platform.
- Provide a graphical web interface.
- Replace manual security analysis.
- Guarantee that a detected behavior is exploitable.
- Automatically publish findings to external platforms.

The tool should assist the tester, not replace professional judgment.

## 5. Legal and ethical use

GQLSleuth must only be used against systems for which the operator has explicit authorization.

The tool must clearly communicate this requirement in:

- The README.
- CLI help text.
- Active-mode confirmation messages.
- Generated reports.

The project must not encourage unauthorized access, destructive testing or disruption.

Active functionality must require explicit acknowledgement from the user.

Example:

```bash
gqlsleuth scan https://example.com/graphql --mode active
```

Selecting `--mode active` explicitly acknowledges entry into active capabilities for an
authorized target. No Mutation executes without explicit selection and one final batch
confirmation. There is no `--authorized` flag or automatic-confirmation option.

## 6. Operating modes

GQLSleuth has two operating modes.

### 6.1 Safe mode

Safe mode is the default.

It is intended for non-destructive discovery and read-only analysis.

Safe mode may perform:

- GraphQL endpoint discovery.
- GraphQL behavior confirmation.
- Introspection requests.
- Schema retrieval.
- Schema parsing.
- Query and mutation classification.
- Security-relevant keyword analysis.
- Minimal read-only query generation.
- Read-only GraphQL query execution.
- Evidence collection.
- Report generation.

Safe mode must not:

- Execute mutations.
- Modify application state.
- Perform brute-force attacks.
- Perform denial-of-service testing.
- Flood the target with requests.
- Execute destructive or high-risk operations.

Example:

```bash
gqlsleuth scan https://example.com
```

Equivalent explicit form:

```bash
gqlsleuth scan https://example.com --mode safe
```

### 6.2 Active mode

Active mode enables functionality that may modify application state or produce a higher level of interaction with the target.

It requires explicit `--mode active` selection:

```bash
gqlsleuth scan https://example.com/graphql --mode active
```

Phase 10 supports controlled Mutation execution after the complete existing safe Query workflow.
ACTIVE alone executes zero Mutations. SAFE never generates Mutation documents, enters Mutation
selection/confirmation UI, executes Mutations, or creates Mutation execution evidence.

Even in active mode, the tool must:

- Block clearly destructive primary Mutation-name action tokens with no override.
- Show the operation before executing it.
- For generic Mutations, require explicit individual-index batch selection and one final
  confirmation, default NO. Mutation authorization uses its own exact case and confirmation.
- Preserve the exact request and response as evidence.
- Apply request limits and timeouts.
- Clearly label active results in reports.

There are no per-Mutation confirmation prompts. Non-interactive stdin never prompts, selects,
or confirms: previews are retained, a clear message is printed, and zero Mutations execute.
Generic Mutation execution has a hard limit of five attempted requests per scan. Phase 23 has
an independent one-attempt budget and consent boundary. Phase 30 separately gates one bounded
Subscription behind `--subscription-review`, individual selection and its own default-NO consent.

Phase 22 adds a separate read-only ACTIVE capability behind `--idor-discovery` and explicit
numeric `--idor-seed` values. Its own default-NO confirmation permits only a seed baseline and
fixed immediate neighbors, with a six-request hard budget. It does not alter Mutation gates or
SAFE named-context restrictions. See the Phase 22 roadmap entry for exact bounds and semantics.

Phase 25 composes those bounded object primitives behind `--idor-review`. It adds explicit
anonymous DENY or supplied-context ALLOW-baseline/DENY-alternate policy and evidence-linked
IDOR/BOLA Findings. A narrow ACTIVE exception permits one header-bearing named context for
this capability only. Normal Phase 15 restrictions remain intact; see the Phase 25 entry.

## 7. Accepted input

GQLSleuth accepts either:

**Application base URL** — e.g. `https://example.com`. When a base URL is provided, the tool attempts to discover the GraphQL endpoint.

**Direct GraphQL endpoint** — e.g. `https://example.com/graphql`. When a direct endpoint is provided, the tool tests it directly before attempting additional discovery.

Phase 1 parses and validates input URLs while preserving:

- Original URL.
- Scheme.
- Host.
- Port.
- Path.
- Query.

Only HTTP and HTTPS URLs are initially supported.

URL normalization is a separate Phase 3 responsibility. Phase 1 does not normalize trailing
slashes, remove default ports, canonicalize hosts, resolve DNS, check reachability, generate
endpoint candidates or deduplicate URLs.

## 8. High-level workflow

The expected workflow is:

```text
Input URL
    ↓
URL normalization
    ↓
GraphQL endpoint discovery
    ↓
GraphQL behavior confirmation
    ↓
Introspection test
    ↓
Schema retrieval
    ↓
Schema parsing
    ↓
Operation and field classification
    ↓
Security prioritization
    ↓
Minimal query generation
    ↓
Safe execution
    ↓
ACTIVE only: Mutation generation → validation → safety classification → preview
    ↓
ACTIVE only: explicit batch selection → one final confirmation → sequential execution
    ↓
ACTIVE only: Query-Shape preview → explicit selection → default-NO confirmation → bounded probes
    ↓
ACTIVE only: Query-Depth preview → explicit selection → separate confirmation → bounded probe
    ↓
Optional ACTIVE Phase 22: supplied seeds → local preview → separate confirmation → baseline/adjacent probes
    ↓
Evidence collection
    ↓
Optional AI-assisted interpretation of the completed result
    ↓
Report generation (deterministic facts plus optional labeled AI interpretation)
```

Each stage must be independently testable and should not depend directly on CLI presentation code.

## 9. GraphQL endpoint discovery

When the user supplies only an application base URL, GQLSleuth attempts to identify possible GraphQL endpoints.

Phase 3 identifies endpoint candidates only. It does not submit GraphQL payloads or determine
whether a response is GraphQL; that distinction belongs to Phase 4.

The bundled inventory has exactly 27 unique executable endpoint candidates. Stage A retains
the original 10 core paths in their original order:

```text
/graphql
/api/graphql
/gql
/api/gql
/v1/graphql
/v2/graphql
/graphql/v1
/graphql/v2
/query
/api/query
```

Stage B adds exactly these 17 extended paths, in order:

```text
/___graphql
/api
/graphql/api
/graphql/graphql
/server/api/graphql
/je/graphql
/graph
/v1/api/graphql
/v1/graph
/v2/api/graphql
/v2/graph
/v3/graphql
/v3/api/graphql
/v3/graph
/v4/graphql
/v4/api/graphql
/v4/graph
```

This is not generic directory crawling: no static assets, PHP, consoles or subscription-only
paths are bundled. Explicitly supplied valid target URLs are not restricted by those exclusions.

Discovery normalizes scheme and host casing, removes default HTTP and HTTPS ports, preserves
non-default ports, and removes trailing path slashes for stable deduplication. It does not
resolve DNS or otherwise check reachability during normalization. If the supplied target has a
meaningful path, that normalized URL is probed first. The bundled paths are then generated from
the same origin without recursively combining them with the supplied path.

Before discovery, `Target.parse` rejects URL user information identified by the standard URL
parser, including username-only and percent-encoded credentials. Errors do not echo the URL or
credentials. Authentication remains explicit through `--header` or supported `--auth-context`
options; embedded credentials are never converted to headers or silently stripped to proceed.

Application input mapping also checks the target with HTTPX's URL parser through the infrastructure
adapter, without changing retained URL components or discovery normalization. The CLI performs this
local check before starting scan workflows or creating target clients. Transport-incompatible input
(including unsupported IDNA hostnames or HTTPX's URL-length restriction) produces a value-free
invalid-input error and exit code 2; there is no additional project-defined URL-length limit.
The domain parser remains independent of HTTPX. Invalid request URLs reaching the adapter, including
malformed server redirect destinations, use normalized transport failures rather than target-input
errors; no supplied URL or header values are included in those messages.

Candidates are deduplicated in their stable generation order and probed with safe HTTP GET
requests through the centralized HTTP client. All HTTP status responses are retained. A
normalized transport failure is recorded for its candidate without preventing later candidates
from being probed. Each outcome creates `ENDPOINT_CANDIDATE` evidence; no GraphQL confirmation,
observation, finding, or confidence score is produced in this phase.

Discovery GET probes default to an eight-second per-request timeout (an explicit Phase 14
`--timeout` overrides this). The preferred candidate is requested
alone first. In the complete scan workflow, Phase 4 immediately analyzes and, when needed, probes
that result before additional discovery begins. If it reaches `CONFIRMED` or `PROBABLE`, remaining
candidates are never requested or represented in results. Otherwise, the remaining core candidates
are probed and confirmed before deciding whether to start Stage B. Any qualifying core result
skips Stage B. If needed, the first unattempted extended candidate is checked alone with the same
preferred-candidate early stop, followed by the remaining extended candidates. Supplied URLs
are deduplicated across stages. Both stages reuse the existing synchronous probe with at most
four workers; no stage runs in the background or concurrently with another stage. Completion order does not affect the
stable candidate, result, or evidence order, and one candidate failure does not stop the others.
The standalone Phase 3 GET-only service still probes the generated inventory without making
Phase 4 confirmation decisions; the complete scan uses the staged confirmation workflow.
A root target with no qualifying endpoint can consume 27 GETs and up to 27 eligible confirmation
POSTs, plus HTTPX redirects. A distinct supplied endpoint can add one candidate. Failed GETs
do not receive a fallback POST. All dispatched candidates remain in evidence; early-stop skips
create no request evidence. Generic JSON/HTML and HTTP 200 do not qualify a stage for early stopping.

Human discovery-scope disclosure is derived from retained `ENDPOINT_CANDIDATE` evidence, never
from the list of candidates that could have been requested. Console (including pre-ACTIVE
context), Markdown and HTML distinguish the supplied target from retained confirmed/probable
candidate URLs and list actual additional same-origin paths, using the existing human-detail
budget. No expansion notice is emitted when only the normalized supplied candidate was probed.
Root targets start with `/graphql`; the root itself is not a discovery candidate. A supplied
non-root candidate preserves its query string; bundled paths do not inherit that query string.
The disclosure explicitly distinguishes same-origin candidate generation (scheme, host, effective
port) from followed redirects, which require explicit destination/credential-forwarding consent
before crossing origins. Retained endpoint URLs remain candidate URLs, not rewritten redirect
destinations.
This projection changes neither canonical JSON schema version 2 nor evidence or request behavior.

Future versions may support:

- Custom wordlists.
- JavaScript endpoint extraction.

## 10. GraphQL confirmation

An HTTP 200 response is not sufficient to confirm GraphQL. The tool must use multiple signals.

Possible confirmation signals include:

- A valid response to a minimal GraphQL query, such as:

  ```graphql
  query {
    __typename
  }
  ```
- GraphQL-style JSON containing `data`.
- GraphQL-style JSON containing `errors`.
- GraphQL parser error messages.
- Validation errors referencing fields or operations.
- GraphQL-specific content types.
- Different behavior when a GraphQL payload is submitted.
- Introspection-related responses.
- Known GraphQL server headers or error formats.

The detector should assign a confidence level rather than relying on a single Boolean condition. Possible confidence levels:

- Confirmed.
- Probable.
- Possible.
- Not detected.

The evidence used to reach the conclusion must be preserved.

Phase 4 first analyzes each response already collected by Phase 3. HTTP status is never a
GraphQL signal. Generic JSON, generic HTML, malformed bodies, and arbitrary uses of words such
as `query`, `schema`, or `graphql` do not produce confidence by themselves.

The initial deterministic signals are:

- The exact GraphQL response media types `application/graphql-response+json`,
  `application/graphql+json`, and `application/graphql`.
- A JSON `data` object.
- A valid GraphQL name string in `data.__typename`.
- A non-empty `errors` array containing objects with string `message` values.
- Clear parser or validation phrases inside that errors structure: `Must provide query string`,
  `Syntax error`, `Cannot query field`, `Unknown operation named`, `Operation name is required`,
  or the anonymous-operation exclusivity error.
- The exact error extension codes `GRAPHQL_PARSE_FAILED` and `GRAPHQL_VALIDATION_FAILED`.

The exact confidence rules are:

- `CONFIRMED`: `data.__typename` contains a valid GraphQL name string.
- `PROBABLE`: a GraphQL-shaped errors array contains one of the clear parser or validation
  phrases or exact error codes above, or a GraphQL-specific media type accompanies a JSON
  `data` object or GraphQL-shaped errors array.
- `POSSIBLE`: only a GraphQL-specific media type, JSON `data` object, or GraphQL-shaped errors
  array is present.
- `NOT_DETECTED`: none of the signals above are present.

`CONFIRMED` and `PROBABLE` GET results require no duplicate request. When Phase 3 retained an
HTTP response, `POSSIBLE` and `NOT_DETECTED` results receive one fallback POST to the same
candidate with the static JSON body `{"query": "query { __typename }"}`. When the discovery GET
failed with a normalized transport error and produced no HTTP response, Phase 4 does not repeat
the unavailable request as a POST. The failure remains represented and processing continues with
other candidates. The final confidence is the stronger explicit classification from the GET and
POST analyses. A normalized POST failure is retained for that candidate and does not stop later
candidates. No introspection fields or arbitrary operations are sent during Phase 4.

The preferred candidate is fully classified before concurrent GET discovery begins for remaining
paths. A final preferred-candidate classification of `CONFIRMED` or `PROBABLE`, whether obtained
from its retained GET or single fallback POST, ends discovery early. `POSSIBLE`, `NOT_DETECTED`,
or an unavailable preferred GET continues with the remaining candidates. An unavailable GET does
not itself trigger a fallback POST.

## 11. HTTP behavior

The HTTP layer must be centralized. It is responsible for:

- Request execution.
- Timeouts.
- Redirect handling.
- TLS verification options.
- Proxy configuration.
- Custom headers.
- Authentication headers.
- User-Agent configuration.
- Request limits.
- Response size limits.
- Error normalization.
- Evidence capture.

The initial HTTP client will use HTTPX. No networking logic should be duplicated across discovery, introspection or execution modules.

Phase 2 provides one reusable synchronous `httpx.Client` adapter with GQLSleuth-owned request
and response models. It streams response bodies while enforcing the configured size limit,
returns HTTP 4xx and 5xx responses normally, and normalizes HTTPX request failures into
project-specific exceptions. It does not parse JSON or GraphQL response content.

The body limit counts HTTPX-decoded bytes separately for each response, including every
intermediate redirect. A response hook uses the same bounded reader before HTTPX's automatic
redirect read; an oversized body stops the chain before another request is sent. Under-limit
bytes are retained in HTTPX's `Response._content` cache (the public content property has no
setter), preserving its history/read behavior without replacing redirect handling or decoding.
HTTPX closes the response on hook failure. Tests cover this narrow cache dependency, early
stream termination, compressed bodies and unchanged consent/method/header behavior. The first
chunk establishing an excess may already have been decoded; subsequent chunks are not consumed.

Phase 2 does not expose HTTP options through the CLI. Beginning in Phase 3, the `scan` command
uses this client for safe GET-only endpoint candidate probes. Discovery uses bounded synchronous
concurrency; retries, rate limiting, and caching remain unimplemented.

The Phase 2 defaults are:

- TLS verification enabled.
- Redirects enabled.
- Maximum redirects set to 5.
- Timeout set to 10 seconds (discovery GET overrides this to 8 seconds).
- Maximum response body set to 5 MiB.
- No proxy.
- Environment-derived HTTP configuration disabled with `trust_env=False`.
- User-Agent set to `GQLSleuth/<current version>`.

Without an explicit timeout, the normal ten-second client timeout remains in effect for Phase 4
fallback POST requests and all Phase 5 minimal/full introspection requests. Only Phase 3 discovery GET requests override it with
the shorter eight-second timeout.

Phase 14 exposes the existing target HTTP adapter through repeated `--header` / `-H`,
`--timeout`, `--proxy`, and `--verify-tls` / `--no-verify-tls`. The application input mapper
builds one immutable `HttpClientSettings` value and passes it through the existing scan entry
points and ACTIVE execution. Existing client lifetimes remain; there is no phase-specific
header merging, new credential-validation request, or duplication of networking logic.

An explicit finite positive timeout sets both normal and discovery timeouts; omission retains
10/8 seconds. TLS verification stays enabled unless explicitly disabled, with one CLI warning
and no insecure retry. Only explicit HTTP(S) proxy origins are accepted (optional credentials
and port, no path except `/`, query, or fragment). SOCKS requires no new dependency because it
is not supported. `trust_env=False` remains authoritative; there is no environment/config-file
discovery. None of these settings affect the separate local Ollama adapter.

Custom headers split at the first colon; name/value boundary spaces and tabs are trimmed.
HTTP token names and ASCII text values are validated; CR/LF, other controls except internal
horizontal tabs, empty names, and missing separators fail before scanning. Errors identify
the argument number without echoing its value. Duplicate names retain separate fields in
supplied order rather than being comma-joined. Explicit User-Agent overrides the default.
Scanner-owned request fields take precedence case-insensitively; HTTPX supplies JSON POST
Content-Type and body length, ignoring supplied Content-Type on those requests. Custom Host,
Content-Length, Transfer-Encoding, Connection, Keep-Alive, Proxy-Connection, Proxy-Authorization,
TE, Trailer, and Upgrade are rejected as transport-controlled fields.

The centralized adapter gates every redirected request before transport, including requests
with no explicit headers that acquire HTTPX-managed cookies. Same origin means equal scheme,
normalized hostname and effective port. Same-origin redirects are automatic. A new destination
origin requires one main-thread interactive confirmation, default NO; YES authorizes both the
destination and forwarding the originating request context's eligible credentials/custom
headers and HTTPX-preserved body. The notice uses origins/boolean metadata only, never header
values, URL paths/query strings or bodies. HTTPS-to-HTTP adds a plaintext warning; HTTP-to-HTTPS,
related subdomains and different ports also require consent. Non-interactive/default API use
denies without prompting. ACTIVE acknowledgement is not redirect consent.

Per-scan `RedirectConsent` runtime state caches decisions by exact destination origin, excluded
from settings serialization/repr and never persisted in reports or AI. Named contexts share
decisions but maintain independent headers, clients and cookie jars. Each send retains only its
own caller headers; after approval the request hook restores headers HTTPX removed, including
Authorization and explicit Cookie. Explicit Cookie takes precedence over jar-generated Cookie
without duplicate headers. Learned cookies remain subject to HTTPX domain/path/Secure selection;
the jar is never copied wholesale. Transport-controlled framing/proxy headers are not restored.
Returning to the original request origin requires no new decision; another hop does.

Discovery retains its four-worker synchronous executor and stable result order. Workers publish
one safe pending notice per origin and wait on a condition; the main-thread future wait services
notices without polling, additional pools or worker input. Pending notices are bounded by the
worker count. Prompting pauses the CLI spinner. Cancellation notifies all waiters, cancels queued
work before executor shutdown, prevents subsequent sends and retains CLI exit 130. Already-sent
requests cannot be withdrawn; transport timeouts still bound their completion.

Denied redirects produce `HttpRedirectDeniedError` before destination transmission, preserving
the original attempted-request failure through existing evidence/results; no remote response or
Finding is fabricated. Independent work may continue. HTTPX still owns allowed redirect method/
body changes (301/302/303 versus 307/308), limits, timeout and body-size handling. No new request,
retry or redirect crawl is added. ACTIVE selection/confirmation and existing post-response
origin checks remain independent. WebSocket and Ollama behavior is unchanged. Canonical report
schema 2 and AI contract 2 are unchanged.

## 12. Introspection

After confirming a probable GraphQL endpoint, GQLSleuth tests whether introspection is available.

The tool should first attempt a minimal introspection request. If supported, it may retrieve the complete schema using the standard introspection query.

The tool must distinguish between:

- Introspection enabled.
- Introspection disabled.
- Authentication required.
- Authorization denied.
- Endpoint error.
- Invalid or incomplete response.
- Network failure.

The raw introspection response should be optionally preserved as evidence.

Failure to retrieve the schema must not terminate the entire scan abruptly. The tool should still report the endpoint and available evidence.

Phase 5 attempts introspection only for Phase 4 `CONFIRMED` and `PROBABLE` candidates. Requests
remain sequential, and a failure for one endpoint does not stop other eligible endpoints. The
minimal availability query is:

```graphql
{
  __schema {
    queryType {
      name
    }
  }
}
```

Both the minimal request and the full static introspection query use anonymous operations for
compatibility with endpoints that reject named operations.

The initial deterministic status rules, applied in this order, are:

- `AUTHENTICATION_REQUIRED`: HTTP 401.
- `AUTHORIZATION_DENIED`: HTTP 403.
- `ENABLED`: a JSON response contains a `data.__schema` object.
- `DISABLED`: a GraphQL `errors` message clearly states that introspection or `__schema` access
  is disabled, forbidden, or not allowed, including the common `Cannot query field "__schema"`
  response.
- `ENDPOINT_ERROR`: another GraphQL error prevents the operation, or another HTTP status of 400
  or greater prevents introspection.
- `INVALID_RESPONSE`: a non-error HTTP response is malformed or lacks both a `data.__schema`
  object and an interpretable GraphQL error.
- `NETWORK_FAILURE`: the centralized HTTP client raises a normalized transport failure.

Only an `ENABLED` minimal result triggers one full static introspection query. That query asks
for schema roots, types, fields, field arguments, interfaces, enum values, possible types, input
fields, nested list/non-null type references, directives, descriptions, and deprecation metadata.
The full response is classified using the same rules. A full-retrieval transport or response
failure becomes the endpoint's final status while the successful minimal response remains
preserved.

SCHEMA-001 permits exactly one static reduced query after an `ENABLED` minimal probe and an
explicit GraphQL depth/complexity/cost rejection of the full query. A small pure matcher accepts
bounded query-limit phrases and the codes `QUERY_TOO_DEEP`, `MAX_DEPTH_EXCEEDED`,
`QUERY_TOO_COMPLEX`, `COMPLEXITY_LIMIT_EXCEEDED` and `COST_LIMIT_EXCEEDED`. Only HTTP 2xx,
400, 413 or 422 responses are eligible; every returned error must identify a recognized restriction.
HTTP 413 alone is insufficient: a JSON object with a nonempty GraphQL errors array is required,
with no existing `data.__schema` object. Generic payload-size errors, CDN/WAF HTML and invalid
JSON remain ineligible.
Authentication/authorization/disabled-introspection denials take precedence, including mixed
errors. Generic errors, 401/403, 429, 5xx, malformed responses and transport failures never
trigger the fallback. Parsing or later analysis failures cannot trigger it either.

The initial eligible endpoint path has three introspection requests: minimal, full, reduced.
Successful full/reduced retrieval stops there. If reduced retrieval receives the same class of
eligible restriction, progressive recovery described below can add up to 32 requests.
This is compatibility with a demonstrated enabled introspection service, not a disabled-
introspection/auth/authz bypass or Clairvoyance/error-oracle recovery.

`REDUCED_INTROSPECTION_QUERY` is anonymous and omits descriptions. It retains roots, named
types, fields/arguments, defaults, input fields, enum names, interfaces/possible types and minimal
directive structure. Field/enum deprecation facts remain available to deterministic review.
Its TypeRef has three `ofType` relationships instead of seven (supporting `[String!]!`);
expanded selection depth is nine rather than thirteen. It is never adapted to a response.
Measured UTF-8 document sizes are 53 bytes (minimal, depth 3), 1,187 bytes (full, depth 13)
and 799 bytes (reduced, depth 9), counting fields after fragment expansion. Three `ofType`
relationships cannot represent deeper wrappers such as `[[String!]!]!`; parser validation
rejects incomplete references instead of guessing them. The existing HTTP adapter retains
its default 10-second timeout per request (overridden by explicit target `--timeout`), 5 MiB
response-body limit and maximum five redirect hops, including body-limit enforcement on
intermediate responses. Request ceilings count introspection POSTs, not redirect hops.
Existing per-request transport timeout semantics remain unchanged.

### Bounded progressive recovery

`application/progressive_introspection.py` coordinates sequential recovery only after enabled
minimal introspection and recognized full **and** reduced restrictions. The existing depth/
complexity/cost eligibility matcher remains unchanged. Progressive requests additionally recognize
the exact optional-argument incompatibilities described below. Denied access, mixed/unrelated
errors, invalid JSON, 429, 5xx and transport failures stop further dispatch. No names are guessed,
no identical requests are retried and no
concurrency or arbitrary depth search is introduced. The shared HTTP client retains redirect
consent, credential isolation, TLS, timeout and body-limit enforcement.

`graphql/progressive_introspection.py` owns six fixed anonymous selections:

- Catalogue: root identities and `types { name kind }`, expanded depth 3.
- Root inventory: identity and `fields(includeDeprecated: true) { name }` only, depth 3;
  no input-field or enum selections.
- Detailed `__type(name: $name)`: fields, arguments, defaults, input fields, enum values,
  relationships and three `ofType` relationships, expanded depth 8.
- Shallower type selection: the same facts with one `ofType` relationship, depth 6.
- Type inventory: identity and field/input/enum names only, depth 3.
- Directives: names, locations, repeatability and typed arguments/defaults, depth 8.

Measured UTF-8 document sizes in that order are 129, 101, 618, 492, 192 and 199 bytes (before JSON
transport encoding). Type names are variables, never interpolated into a query document.

Roots use the dedicated depth-3 root inventory **before** detailed retrieval (Query, Mutation,
Subscription using actual server names). A successful inventory records names only; it does not
make the type complete. Detailed retrieval then tries depth 8, with depth 6 permitted only by
an eligible rejection. The already-attempted root inventory is never repeated. If the shallowest
root inventory itself is rejected by an eligible restriction, that root remains unknown and no
deeper query is attempted for it. Genuine denials/unrelated failures always stop globally.

Non-root types retain the depth-8, depth-6, depth-3 sequence, advancing only after eligible
restrictions. Successful incomplete details are retained without further probing. Exhausting all
eligible alternatives for a type is local, not a global denial: other known types may continue,
and a processed-name set prevents repeats. Roots are followed by known input/output references;
remaining catalogued types follow in stable name order when budget permits, to establish
completeness. Introspection system types are not fetched. A name/shape pair is never requested
twice. The directives selection is attempted only after complete type coverage. All attempts
share the unchanged 32-request budget; successful full reconstruction now costs one inventory
request per distinct declared root in addition to detailed retrieval. No independent budget resets.

Hard budgets per endpoint are 32 additional requests (including rejected selections, catalogue
and directives), 128 catalogue entries examined, 256 fields/input fields/enum values per type,
64 arguments per field/directive, 128 relationship entries, 256 directives and 255-character
GraphQL names. Static query documents are capped at 2,048 UTF-8 bytes and depth 8. Existing
5 MiB per-response limits apply; at most 16 MiB of raw progressive response bodies are retained.
Before each request, reserve the configured per-response maximum from that aggregate budget;
large configured limits can therefore stop recovery early. Parsed objects/local assembly also
consume memory but remain bounded by these byte and structure limits. No request starts after
60 seconds of recovery elapsed time; an in-flight request retains its normal timeout and can
finish after that dispatch window. Thus 60 seconds is not an absolute wall-clock deadline.

`RecoveryCatalogue` and `RecoveredType` retain verified identities, definitions, known field
names, completeness and references separately from raw `RecoveryAttempt` responses. Malformed
catalogue entries are ignored and mark coverage incomplete; contradictory identities or duplicate
definitions stop recovery. A valid modern root field-name list inventories the exposed root at
that moment; a legacy list may omit deprecated fields. The overall schema can remain partial.
Missing/invalid inventories
are unknown. A later conflicting root field list invalidates the derived count (both original
responses remain evidence); the engine never chooses one inconsistent count as authoritative.
If later details explicitly omit `__Type.fields.includeDeprecated` and return a strict subset of
previously observed names, those earlier names remain known, without fabricated definitions or
type completeness. Other contradictory inventories still invalidate the count.
Exact LIST/NON_NULL wrappers are required: missing `ofType` data is
unresolved, never replaced with a guessed scalar or weakened nullability. Deeper wrappers than
three relationships remain partial. Descriptions are omitted, as with reduced retrieval.

Local assembly requires the complete catalogue, all catalogued non-system types, declared roots,
resolved named references, consistent field/argument/default and deprecation metadata, interface/
union relationships and directive definitions. The existing strict `parse_introspection_response`
(`build_client_schema` / `assert_valid_schema`) must accept the assembly; interface membership is
also checked against observed possible types. No second schema parser or relaxed validation is
introduced. `AssembledSchema` is an explicitly local source, never an `HttpResponse`.

Partial recovery preserves root identities, known operation names/counts, observed definitions
and unresolved references. It does not enter schema-dependent analysis, prioritization, Query
generation/execution or ACTIVE candidate generation. Known zero roots are distinguished from
unknown counts. Complete recovery with no legacy coverage omission enables the unchanged downstream pipeline, subject
to all normal safety controls. Completeness describes the server's exposed catalogue, not hidden
operations or security assurance. Offline fixtures do not prove recovery against a public API.

### Optional introspection argument compatibility

The former broad root inventory could fail on `inputFields(includeDeprecated: true)` even though
root names required only `fields`. The dedicated root selection avoids that unrelated requirement.
Full/reduced queries already omit `includeDeprecated` on input fields and arguments and are
unchanged; normal success still sends no progressive requests. The catalogue has no optional
arguments. Progressive detail/shallow selections request deprecated fields, input fields, enum
values and field arguments; the directives selection requests deprecated directive arguments.

`graphql/introspection_compatibility.py` recognizes only `includeDeprecated` rejections tied to
`__Type.fields`, `__Type.inputFields`, `__Type.enumValues`, `__Field.args` or `__Directive.args`.
Accepted messages identify both field and owner, either `on field "inputFields" of type "__Type"`
or `on field "__Type.inputFields"` (single/double quotes and whitespace variants). The response
must be a GraphQL error object without non-null data, on HTTP 2xx/400/413/422. Every error must
identify an argument actually present in the request and a known compatible alternative. Optional
extension codes must be absent or recognized GraphQL validation codes. Mixed errors, application
fields, unknown operation names, unknown introspection fields, malformed JSON, HTML, generic HTTP
errors, denials, throttling and server/transport failures never authorize compatibility fallback.
Depth/complexity/cost errors remain governed separately by the unchanged restriction classifier.

Fixed templates retain all selections except the exactly rejected argument. A local capability
set records at most five unsupported locations for one endpoint recovery invocation. Multiple
eligible errors are applied together; there is no proactive probing or combinatorial variant search.
Only a newly established omission can cause another request, within the existing shared budgets.
Later type selections use that omission directly. Rejection of an already omitted argument stops
conservatively. State is never persisted or shared between endpoints, scans or authentication
contexts; redirects still use the existing consent/credential-isolation transport.

Each actual attempt retains its exact variant, identified unsupported arguments and applied
omissions. Existing `INTROSPECTION_RESULT` evidence preserves original errors and compatible
request/response facts. The recovery summary and structured human detail record which deprecated
elements may be missing. No new canonical report fields, Evidence types or AI inputs are added.
An omission is reported as used only after its request is attempted; budget exhaustion before
dispatch does not falsely report a legacy request.

Strict reconstruction still runs when the returned structure permits it. Parser success is recorded
separately from exhaustive coverage: any applied legacy omission conservatively keeps recovery
`PARTIAL`, with no selected schema source, no automatic Query execution and no ACTIVE candidates.
Omitted elements are never invented. These five argument alternatives do not support arbitrary
older introspection field layouts (for example missing `isRepeatable` or deprecation metadata),
localized/ambiguous error messages, or optional-argument rejection during full/reduced retrieval.
Those cases stop or remain partial under existing rules; live compatibility requires operator
validation and is not established by offline fixtures.

### Retrieval provenance and coverage

The endpoint retains minimal, full and reduced responses/errors independently. `minimal_result`,
`full_result` and `reduced_result` classify each retained stage locally. The legacy `status`
still describes the minimal/full path, even when fallback succeeds. `fallback_reason` holds only
the normalized restriction category; the rejected full response is never discarded.
`schema_retrieval_status` distinguishes `RETRIEVED` (full or validated progressive assembly),
`PARTIAL` (reduced source selected or verified progressive inventory without complete assembly),
`BLOCKED` (rejection without a selected response), `FAILED` (transport/invalid response) and
`NOT_ATTEMPTED`. Retrieval does not prove successful parsing; Phase 6 validates the source.
`selected_schema_response` still supplies only an actual retained full/reduced response.
`selected_schema_source` supplies that response or a validated `AssembledSchema` to schema consumers;
it is null for incomplete progressive recovery.

Human console/reports use the minimal probe for availability. Successful fallback displays
introspection `ENABLED` and retrieval `PARTIAL`, with an incomplete-coverage limitation and
concise provenance in compact output and details. A rejected fallback displays `BLOCKED` and
explicitly identifies the one reduced attempt, rejection and lack of a selected schema when
progressive recovery cannot retain a catalogue. GraphQL Overview uses only `PROGRESSIVE — status`.
The Introspection section has structured rows for method, declared roots, known operation counts,
incomplete types, request count, stop reason and last request shape/HTTP status/classification.
Known non-absent-root counts carry `partial coverage` until assembly succeeds; missing or
contradictory inventory counts remain `Unknown`. Details include up to eight sorted field names
per root and concise execution availability. Errors and Limitations retains technical retrieval
context without repeating the complete narrative in Overview and Introspection. Multi-endpoint
summaries remain endpoint-scoped. When
full retrieval fails without an eligible fallback, output says the reduced fallback was not
attempted (including the full HTTP status when available). Normal full success has no fallback
message. These summaries derive from retained stage outcomes, without raw response text.
It is not a vulnerability or Finding. Counts describe retrieved content, not complete server
coverage. Human overview and executive-summary operation totals show `Not assessed` when no
schema parsed successfully, even if retrieval returned a schema object. With reduced retrieval
or a missing confirmed/probable endpoint schema, known totals are labeled `partial coverage`.
A fully parsed schema can still truthfully report zero Mutations or Subscriptions. Canonical
counts remain numeric and unchanged. Canonical JSON retains legacy `introspection_status`
alongside `minimal_introspection_status`, `schema_retrieval_status`, `schema_retrieval_category`
and `schema_retrieval_reason`. An additive optional `schema_retrieval_summary` projects the concise
retrieval path for human presentation; it is null for normal full success or no full attempt.
Report schema v2 is unchanged: `partial` is an additive value in
the existing status field, not a new report structure. The category classifies the final retrieval
attempt; the reason explains the fallback when attempted, or explicitly records non-attempt
after unsuccessful full retrieval. Bounded target failure reasons remain in details.
Progressive information uses these existing summary/reason fields and Evidence notes, without new
canonical fields or an AI contract change. `EndpointReport.recovery` is a transient typed human
projection explicitly excluded by the canonical serializer; it is built from structured recovery
facts, never parsed from console prose. Complete per-request progressive facts remain in the
canonical Evidence collection; human output does not dump all bodies. Safety Notice remains final once.

Phase 5 retains the existing `HttpResponse` objects for attempted stages, including the raw full
introspection body. Progressive recovery additionally retains parsed facts and calls the existing
strict parser locally to establish assembly eligibility; Phase 6 still owns downstream schema
models. Each processed endpoint creates aggregate `INTROSPECTION_RESULT` evidence. Each progressive
attempt additionally creates that existing Evidence type with exact document, variables, timestamp,
method, response status/headers/body/duration or normalized transport failure. Assembly is not a
new HTTP attempt. The later `SCHEMA_ARTIFACT` identifies local assembly and references source
request Evidence IDs. No new Evidence type or fabricated server response is introduced.

### Progressive stop diagnosis

The Phase 1B sequence was catalogue, detailed root, shallower root, root inventory. All three
type shapes already used the same restriction matcher as full/reduced retrieval, including HTTP
413. A reproduced four-request stop used two eligible depth rejections followed by an unrelated
inventory error: the global noneligible branch was correct. A four-request console result alone
does not establish the live response cause; no live-server fix is claimed from that reproduction.

Global stops cover request/time/aggregate-body budgets, transport/response-size errors, denied or
noneligible responses, malformed/missing data, inconsistent schema facts and cancellation.
Catalogue rejection stops without probing other shapes. Recognized type-specific restrictions
alone can exhaust fixed alternatives without cancelling other known types. Root inventory now
runs first to retain useful names before later global stops, without relaxing eligibility.

`ProgressiveRecoveryResult.stop_reason` distinguishes request budget, recovery time budget,
aggregate response budget, response-size limit, transport failure, HTTP access denial, rate
limiting, server error, disabled introspection, malformed response/schema data, noneligible
response, depth/complexity/cost limitation, incomplete references, deprecated-element coverage
incompleteness and complete reconstruction.
The last response classification is separate: `data_received` describes an envelope, not proof
of a valid or complete schema. Original GraphQL errors remain available in canonical response
bodies. Each progressive Evidence record retains shape/classification in notes; the aggregate
record retains the stop reason. JSON evidence supplies endpoint, exact query/variables, HTTP
status and base64 response bytes for local diagnosis. Outgoing credential headers are not copied.

## 13. Schema parsing

Schema parsing must be deterministic. The project will use `graphql-core` when the schema functionality is introduced.

The parser should model:

- Query root.
- Mutation root.
- Subscription root.
- Object types.
- Input types.
- Scalar types.
- Enumeration types.
- Interfaces.
- Unions.
- Fields.
- Arguments.
- Return types.
- Nullability.
- Lists.
- Nested relationships.
- Deprecation metadata.
- Descriptions when available.

The internal representation must be independent from the raw introspection JSON so it can later support additional schema sources.

Phase 6 consumes Phase 5's selected full/reduced response or explicitly local validated progressive
assembly. It sends no HTTP requests. All use the same parser: graphql-core accepts omitted descriptions.
The response JSON `data` object is passed to
`graphql-core` for client-schema construction and schema validation, then mapped into immutable
GQLSleuth-owned models. Neither raw introspection dictionaries nor `graphql-core` objects are
exposed as the project representation.

`EndpointSchemaResult.schema_retrieval_status` preserves full/partial provenance without copying
the introspection graph. Missing application structure or type references deeper than the static
query can represent produce controlled parse failures; no types/fields are guessed. A valid
partial schema enters the existing analysis, generation, SAFE execution and structural capability
gates. No execution authority or request budget beyond the one retrieval fallback is changed.
Named contexts retain independent retrievals. Differential root/nested visibility comparisons
do not treat missing partial-schema elements as absent; they report a scope limitation instead.
Observed execution outcomes for common known Queries remain comparable.

AI receives only `AISchemaSummary.schema_retrieval` (`retrieved` or `partial`) as extra safe
input metadata. Partial counts describe retrieved content, and omissions do not establish absence.
Raw restriction text/responses/URLs are excluded. AI output contract v2, quality codes,
regeneration, token limits and 12-operation/12,000-byte caps are unchanged. Shared prose
withholding follows the grounding contract in Section 22.

The Phase 6 representation includes named object, input-object, scalar, enum, interface, and
union types; fields; arguments; input fields; enum values; directives; descriptions;
deprecation metadata; implemented interfaces; possible types; and references between types by
name. Recursive type references preserve named, list, and non-null nodes independently, allowing
structures such as `[User!]!` to retain outer nullability and list-item nullability while still
exposing the base named type.

Application-facing types are ordered deterministically and exclude introspection system types
whose names begin with `__`. Referenced built-in scalars remain available, and application-defined
custom scalars are preserved. The summary records root names; total, object, input-object,
scalar, custom-scalar, enum, interface, union, and directive counts; and field counts for the
query, mutation, and subscription roots.

An invalid or incomplete full response produces a controlled per-endpoint parsing failure and
does not stop another eligible endpoint. Successful parsing creates `SCHEMA_ARTIFACT` evidence
with roots and structural counts. Schema parsing itself does not classify, prioritize, or
execute any operation; Phase 7 consumes its project-owned result locally.

## 14. Operation classification

GQLSleuth should classify GraphQL operations based on their likely purpose. Example categories:

- Authentication.
- Authorization.
- User management.
- Administrative functionality.
- Tokens and sessions.
- Password management.
- Account recovery.
- Identity providers.
- Files and uploads.
- Integrations.
- Billing and payments.
- Personal information.
- Secrets and credentials.
- Configuration.
- Debugging.
- Internal functionality.
- Search.
- Reporting.
- Read-only business data.
- State-changing business operations.

The initial Phase 7 implementation is deterministic and rule-based. It analyzes Query and
Mutation root fields according to their actual schema roots; subscriptions are not analyzed.
Its shallow analysis surface uses:

- Operation names.
- Field names.
- Argument names.
- Return type names.
- Descriptions.
- One direct level of input-object fields and returned object/interface fields.
- Known security-sensitive keywords.

Examples of interesting terms include:

```text
admin
administrator
auth
authenticate
authorization
credential
debug
delete
download
email
export
file
impersonate
internal
invite
login
logout
password
permission
privilege
recover
reset
role
secret
session
sharepoint
token
upload
user
```

This list is illustrative. Phase 7 groups a curated subset into an auditable bundled YAML rule
file loaded with `importlib.resources`, so loading does not depend on the current working
directory. The loader also accepts an explicit local path for programmatic use, but no custom
rule CLI option exists yet.

Identifiers and descriptions are tokenized case-insensitively across camelCase, PascalCase,
snake_case, kebab-case, and normal text. Keywords match complete normalized tokens, not arbitrary
substrings. Each bundled rule explicitly declares whether it applies to primary operation
surfaces, input surfaces, output/context surfaces, or a combination. Functional-purpose rules,
including authentication, authorization, password management, account recovery, administrative
functionality, and user management, require primary or input evidence. Output context may support
data-oriented categories such as tokens and sessions, personal information, secrets and
credentials, files and downloads, billing, configuration, debugging, internal functionality,
and reporting. Accepting a password or passcode is classified as credential handling; password
management requires an explicit action such as reset, change, update, forgot, or recover on a
primary operation surface. Generic `flag` fields do not imply configuration, while explicit
feature-flag terminology may still match. A rule contributes its weight at most once per operation
while retaining every matched keyword and surface location for explanation. Different rules
contribute independently.
For root-operation prioritization, generic search terms (`filter`, `search`, `find`, `lookup`,
and `query` if configured) found only in descriptions retain their matches but contribute zero.
The same terms in permitted operation/argument/input-field/type names still contribute normally.
Bare `hidden` matches also contribute zero to internal functionality; an `internal` or `private`
match can still give that rule its normal once-per-operation contribution. More specific terms,
including credential terminology in descriptions, retain their existing weights. Context-only
matches explicitly report contribution zero and are excluded from score-bearing categories.
This refinement applies to root review interest, not the separate nested-authorization terminal
field matcher. It does not change keyword lists, candidate thresholds, or execution policies.
When no semantic rule contributes, Query fields receive the `READ_ONLY_BUSINESS_DATA` fallback and
Mutation fields receive `STATE_CHANGING_BUSINESS_OPERATION`; both remain informational unless a
configured rule contributes a score.

## 15. Security prioritization

The tool should assign a priority or score to operations and fields. The purpose of the score is to help the tester decide what to review first. The score must not be presented as a vulnerability severity.

Phase 7 uses these project-owned priority levels:

- Critical interest.
- High interest.
- Medium interest.
- Low interest.
- Informational.

Factors may include:

- Presence of authentication-related keywords.
- Token or credential return types.
- Administrative terminology.
- Mutations affecting users, roles or permissions.
- Operations returning large or sensitive object graphs.
- Operations with no required arguments.
- Operations exposing internal identifiers.
- Deprecated but still accessible functionality.
- Debug or internal schema descriptions.
- File retrieval or export operations.
- Identity provider integrations.
- Connections to external services.

The bundled YAML defines the initial score thresholds: critical at 8, high at 5, medium at 3,
and low at 1; score zero is informational. Results are sorted by explicit priority rank, score
descending, then stable operation kind and name ordering. The numeric interest score and review
priority are not CVSS, vulnerability severity, exploitability, or proof of impact.

Only non-zero rule matches create `INTERESTING_OPERATION` evidence. The evidence records the
endpoint, actual Query or Mutation kind, operation name, categories, interest score, review
priority, matched rule IDs, and deterministic reasons. Phase 7 sends no HTTP request, generates
no GraphQL query, and executes no schema operation.

Reports must clearly state that prioritization identifies areas for manual review and does not prove exploitability.

## 16. Query generation

GQLSleuth should generate syntactically valid minimal GraphQL queries from the schema. The generator must:

- Select required arguments.
- Generate placeholder values based on scalar type.
- Select minimal response fields.
- Avoid excessive nesting.
- Avoid recursive type expansion.
- Apply a configurable depth limit.
- Handle lists and non-null types.
- Support custom scalars conservatively.
- Identify operations that cannot be generated automatically.
- Preserve the generated query as evidence.

Example:

```graphql
query {
  currentUser {
    id
    username
  }
}
```

For operations with required arguments:

```graphql
query ($id: ID!) {
  user(id: $id) {
    id
    username
  }
}
```

Variables:

```json
{
  "id": "1"
}
```

Generated values are placeholders and must not be assumed to be valid for the target application.

The initial Phase 8 implementation consumes only the project-owned Phase 6 schema and Phase 7
operation-analysis results and sends no HTTP requests. It attempts generation for every actual
Query-root field, normally omits optional arguments and non-null arguments with defaults, and creates
variables for outer-non-null arguments without defaults. Operations are anonymous and do not
use `operationName`.

Built-in placeholders default to `"test"` for String, `"1"` for ID, `1` for Int, `1.0` for Float, and
`false` for Boolean. Enum generation chooses the alphabetically first non-deprecated value, lists
contain one recursively generated item, and input objects contain required fields only. Custom
scalars receive the conservative string `"test"` plus a manual-adjustment note. Cyclic required
input objects produce an isolated generation failure. Shared input generation is also bounded
to 64 type-traversal levels (including non-null and list wrappers) and 2,048 placeholder visits
across an operation's arguments, including attempted optional quantity bounds. These internal
limits prevent deep acyclic recursion and branching expansion; they are independent of output
selection depth. Required-input exhaustion produces an isolated generation failure with no
partial document or execution. Unsafe optional bounds remain omitted. Mutation generation and
explicit input-path generation use the same bounds; ordinary supported placeholders are unchanged.

For collection Queries only, generation may additionally populate one recognized schema quantity
bound with `1`. The shared pure `graphql/collection_schema.py` inspection serves Phase 8 and
Phase 16: direct composite lists or one high-signal page/connection wrapper, exact normalized
`first`, `last`, `limit`, `take`, `size`, `pageSize`, `perPage`, `maxResults` names, and cycle-safe
breadth-first input inspection capped at three input-object levels. Generation requires a
non-list `Int` leaf reached through non-list input objects, populating only its path plus required
siblings. It tries controls in deterministic discovery order and retains the original generation
if none can be safely populated. Required business arguments remain intact. It does not inject
optional bounds for Mutations, auto-paginate, retry, or validate runtime enforcement. Phase 16
continues to assess schema signals independently of generated documents and response sizes.

String-only semantic placeholders use exact normalized name tuples from the existing identifier
tokenizer. Email/mail and emailAddress/mailAddress use `"test@example.com"`; password/passwd/passcode
use `"TestPass123!"`; username/userName/loginName use `"testuser"`; name/fullName/displayName use
`"Test User"`; firstName/lastName use `"Test"`/`"User"`; url/uri/website/websiteUrl/callbackUrl/redirectUrl
use `"https://example.com"`; phone/phoneNumber/telephone use `"+15555550100"`. CamelCase, PascalCase
and snake_case are supported. Unmatched names such as passwordHint retain `"test"`. Direct
arguments, lists and nested inputs use the actual leaf input name. Type semantics take precedence;
custom scalars retain their existing fallback and note. The shared Query/Mutation generator
does not infer valid target data, and placeholders may require manual adjustment.

For object results, generation prefers a direct non-deprecated scalar/enum `id` field, then the
first deterministic eligible leaf, then one minimal nested child path. Nested fields requiring
arguments are skipped. Interface and union results use `__typename`; output recursion or the
internal default selection depth of three also falls back to `__typename`, keeping the document
valid and finite. Final documents are syntax-checked with `graphql-core`. Successful artifacts
create `GENERATED_QUERY` evidence containing the exact query and placeholder variables. Failed
generation creates no successful evidence and does not stop other operations or endpoints.

The CLI shows a generation count by default; Phase 13 verbose output shows retained artifacts
and adjustment notes while structured results retain every Query outcome. Phase 8 does not generate Mutations or Subscriptions and never executes any
generated operation; execution begins only in Phase 9.

## 17. Safe query execution

Safe mode may execute generated read-only queries. The executor must verify that the selected operation belongs to the query root and is not a mutation.

It must preserve:

- Endpoint.
- HTTP method.
- Request headers.
- GraphQL query.
- Variables.
- Timestamp.
- Response status.
- Response headers when relevant.
- Response body.
- Execution duration.
- Error information.
- Classification and priority.

The initial Phase 9 implementation executes only successful Phase 8 artifacts. Before HTTP, it
verifies that artifact metadata is Query, the operation exists on the retained parsed Query root,
the document parses, contains exactly one Query and no Mutation or Subscription, and selects
exactly the expected top-level Query field. An invalid artifact is skipped without a request.

A separate conservative name-only safety rule tokenizes the primary Query field name and skips
exact action tokens including `create`, `update`, `delete`, `remove`, `burn`, `write`, `set`,
`change`, `reset`, `revoke`, `invalidate`, `logout`, `upload`, `import`, `send`, `trigger`,
`execute`, and `consume`. It does not inspect arguments or return fields and does not reuse Phase 7
interest scoring. Matching Query operations are retained as `SKIPPED_SAFETY`.

Eligible artifacts are executed sequentially in existing Phase 7 priority order, with a hard
internal maximum of 20 requests per scan. Remaining safe artifacts become `SKIPPED_LIMIT` and are
never requested. Each execution sends exactly one POST through the centralized HTTP client using
`{"query": "...", "variables": {...}}`, without `operationName`, retries, batching, or
concurrency.

Statuses are `SUCCESS` for GraphQL JSON containing `data` without non-empty interpretable errors,
`GRAPHQL_ERROR` for GraphQL-shaped errors (including partial data), `HTTP_ERROR` for HTTP 4xx/5xx
without interpretable GraphQL errors, `INVALID_RESPONSE` for non-error non-GraphQL responses,
`NETWORK_FAILURE` for normalized transport failures, plus the two skipped statuses above. One
result never stops later eligible operations.

`SUCCESS` checks for the presence of the `data` key, not its value: top-level `data: null` and
`data: {}` remain SUCCESS when HTTP is below 400 and no interpretable GraphQL errors exist.
Interpretable errors are entries with a string `message` in a non-empty `errors` list and take
precedence even over HTTP errors. Missing `data`, non-object or invalid JSON without such errors
is INVALID_RESPONSE below HTTP 400. Transport failures are classified separately.

Human presentation qualifies attempted SUCCESS responses with top-level `data: null` beside
the operation and aggregates them in Important Limitations, using existing display budgets.
Nested nulls and falsey/empty values are not treated as top-level null data. The qualification
does not create an error code, Finding, policy violation, review candidate or extra Evidence;
canonical JSON/schema version 2 and classifications remain unchanged. SUCCESS describes a
classified execution outcome, not meaningful application data or business success. AI receives
the existing allowlisted status/attempt metadata only, not response bodies or new data fields;
prompt guidance explicitly forbids inferring non-null/meaningful data from SUCCESS. Existing
AI grounding validation and eligibility are unchanged.

Every attempted request creates `QUERY_EXECUTION` evidence retaining the POST method, exact query
and variables, HTTP response status/headers/body/duration when available, normalized transport
failure details, and the associated classification and review priority. Skipped operations create
no fabricated HTTP evidence. Execution results are observations, not vulnerability confirmation.
SAFE and ACTIVE use the same Query-only behavior through Phase 9.

Phase 23 adds optional Mutation authorization in a single ordinary HTTP context. The operator
supplies one exact Mutation/ID and asserts DENY; full request preview and independent default-NO
confirmation are mandatory. No cross-context Mutation replay is supported. See its roadmap entry.

Phase 24 adds zero-request Sensitive Input Review and a separate opt-in Sensitive Input Validation
stage. The operator supplies one exact field/value and any required target ID. Its one-attempt
budget and default-NO confirmation are independent from all other ACTIVE capabilities.

### 17.1 Controlled active Mutation execution (Phase 10)

The application API separates local preparation from selected execution:

```python
safe_result = run_safe_execution_scan(target, mode=ScanMode.ACTIVE)
preview = prepare_active_mutations(safe_result)
# CLI renders previews, reads explicit indices, renders the exact selected batch,
# and asks one final confirmation, default NO.
result = execute_selected_mutations(
    preview,
    selected_indices=selected_indices,
    confirmed=confirmed,
)
```

`ActiveMutationPreviewResult` composes the complete `SafeExecutionScanResult` with ordered
`MutationPreview` candidates. Each candidate contains a `MutationGenerationResult`, decision,
and reason. Query and Mutation generation results share the project-owned
`OperationGenerationResult` representation: Phase 7 analysis (including endpoint), exact
document in `query_text`, exact variables, manual-adjustment notes, and optional generation
failure. No earlier scan data is flattened or duplicated.

Generation uses the shared Phase 8 input-placeholder, required-argument, minimal-output,
recursion, depth-limit, and syntax-validation implementation. The existing `generate_query`
API remains Query-only; `generate_mutation` accepts Mutation metadata and resolves the actual
parsed Mutation root. Mutation operations are anonymous. Optional/default arguments stay omitted,
custom scalars retain manual-adjustment warnings, and one generation failure does not stop others.
Preparation makes no HTTP requests and returns no candidates in SAFE mode.

Defensive validation independently checks metadata kind, retained Mutation-root membership,
GraphQL syntax, exactly one operation of type Mutation with no Query or Subscription, and
exactly one top-level field matching the expected Mutation. Named Mutations and top-level aliases
are rejected. Query and Mutation validation share these structural checks without weakening
Phase 9. Execution revalidates artifacts and their retained Phase 7 metadata instead of trusting
preview eligibility flags; forged, duplicate, or inconsistent candidates never execute.

Safety uses only exact tokens in the primary Mutation field name. The blocked action tokens are
`delete`, `remove`, `destroy`, `purge`, `drop`, `wipe`, `erase`, `burn`, and `truncate`. Existing
camelCase/PascalCase/snake_case/kebab-case tokenization is reused, with no arbitrary substring
matches. Arguments, output fields, and Phase 7 interest scores do not determine safety.
`createUser`, `updateProfile`, and `setPreference` can remain executable; `deleteUser` and
`purgeAuditLog` cannot. There is no destructive-operation override.

The CLI previews all candidates, showing blocked/failed reasons. Executable previews include
endpoint, name, priority, categories, exact Mutation, variables, and adjustment warnings. Selection
accepts comma-separated individual executable indices only, with no default, `all`, wildcard,
or ranges. Duplicates are deduplicated. Invalid or blocked indices cause a concise error and
another selection attempt. Enter selects none. At most five unique candidates can be selected
in the CLI. After showing the exact selected batch, one final `[y/N]` confirmation authorizes it.
Cancellation or declining executes none; non-interactive input is never consumed for approval.

`ActiveExecutionScanResult` composes the preview with selection indices, strict Boolean
confirmation state, ordered `MutationExecutionResult` decisions, and actual execution evidence.
Decisions include `EXECUTABLE`, `BLOCKED_SAFETY`, `GENERATION_FAILED`, `INVALID_ARTIFACT`,
`NOT_SELECTED`, `DECLINED`, `MODE_DISABLED`, `SKIPPED_LIMIT`, and `EXECUTED`. Response status is
separate and reuses `QueryExecutionStatus` and the exact Phase 9 classifier. `data: null` without
interpretable non-empty errors remains `SUCCESS`; partial data plus errors is `GRAPHQL_ERROR`.

The application independently enforces ACTIVE mode, selection, strict `confirmed=True`, current
validity/safety, and at most five attempted requests. Selected candidates run in retained Phase 7
order regardless of index-input order. Unknown indices raise a controlled project exception;
blocked/invalid selections stay structured non-execution decisions. Only attempted requests count,
and excess valid selections are `SKIPPED_LIMIT`. Execution is sequential, one POST per Mutation
with `query` and `variables` only, through the existing synchronous `HttpClient`. TLS, timeout,
redirects, size limits, and normalized failures are preserved. There are no retries, concurrency,
GraphQL batching, aliases, `operationName`, pagination, or semantic placeholder retries.

Only attempted requests create `MutationExecutionEvidence` with type `MUTATION_EXECUTION` and
mode ACTIVE. It retains the exact document/variables, endpoint, POST method, request timestamp,
HTTP status/headers/body when available, duration (including transport failures), normalized error,
response classification, and composed Phase 7 analysis (priority, categories, score). All prior
Phase 3–9 evidence remains intact. Other decisions create no fabricated execution evidence.
Phase 13.1 displays bounded attempted Mutation responses in default console output and Query
responses with verbose output. Mutation success is execution evidence, never
automatically a vulnerability, Finding, authorization bypass, or proof of impact.

## 18. Authentication support

Phase 14 supports one user-supplied authentication/request context per scan:

```bash
gqlsleuth scan https://example.com/graphql --header "Authorization: Bearer TOKEN"
gqlsleuth scan https://example.com/graphql -H "Cookie: session=test-session"
gqlsleuth scan https://example.com/graphql -H "X-API-Key: test-api-key" -H "X-Tenant-ID: 123"
```

Headers apply to every target stage: discovery GET, fallback confirmation POST, both
introspection requests, safe Queries, and explicitly selected/confirmed ACTIVE Mutations.
This also applies to direct endpoints. No `--token` or separate User-Agent option is added.

The tool never obtains credentials, logs in, refreshes tokens, reads browser cookies, or performs
OAuth/OIDC flows automatically. Phase 15 adds generic named SAFE contexts below; it does not
infer identities or roles. SAFE and ACTIVE safety gates, validation, limits, and classifications
are unchanged.

Custom header values and proxy credentials are excluded from console/configuration errors and
are hidden in settings representations. They are not added to human reports or AI context.
There is no generic redaction subsystem. Existing canonical evidence does not record request
headers or target HTTP settings; Phase 14 does not add or remove evidence fields. Canonical JSON
still preserves exact variables and observed response headers/bodies, which may contain secrets
or echoed request configuration. Handle all reports securely as potentially sensitive pentest
artifacts; existing human-response sensitivity warnings remain applicable.

### Named contexts and differential authorization review (Phase 15)

GraphQL does not prescribe an authentication mechanism. `--auth-context LABEL[=NAME: VALUE]`
is repeatable and supports 2–3 unique user-defined, case-sensitive labels in first-seen order.
Names contain 1–64 ASCII letters/digits/dots/underscores/hyphens and start with a letter or digit.
The first `=` separates the label; repeated names accumulate headers through the existing Phase 14
first-colon parser. A bare label contributes no headers and never clears accumulated headers.
Bearer, Cookie, API key, tenant, and proprietary headers are examples; none receives role semantics.
No fixed names, hierarchy, JWT claims, or automatic authentication acquisition are inferred.

The CLI rejects fewer than two/more than three unique labels, invalid syntax, `--header` mixed
with contexts, ACTIVE mode, and `--ai` before starting work. Common timeout/proxy/TLS settings
are validated as usual. The application also enforces SAFE, valid context counts, independent
validated settings, and no common headers. Each context gets a distinct immutable settings value
and fresh clients through `run_safe_execution_scan`; no cookie jar or header state is reused across
contexts. The normal 20-Query attempt limit applies independently to each SAFE scan.

`DifferentialScanResult` composes ordered `ContextScanResult` objects (label plus the complete
existing `SafeExecutionScanResult`, or a controlled failure code) and `ContextPairReview` objects.
Settings and header values are not part of this result. A normalized failure in one context
does not cancel later contexts. The existing per-context evidence remains unchanged.

After scanning, `compare_context_scans` performs local symmetric comparisons for every unique pair
in input order. Matching uses exact candidate URLs and parsed root-field names, without consulting
response bodies. Candidate categories are `ENDPOINT_ACCESS_DIFFERENCE` (recorded GraphQL
confidence/HTTP outcome), `INTROSPECTION_DIFFERENCE`, `OPERATION_VISIBILITY_DIFFERENCE` (Query and
Mutation roots only), and `EXECUTION_OUTCOME_DIFFERENCE` (existing Query classification, attempt
state, HTTP status). Source evidence IDs belong to the respective named result; comparisons
create no HTTP evidence and send zero requests.

Visibility is compared only when both parsed schemas exist. Missing endpoint probes (including
preferred-endpoint short circuit), unavailable introspection/schema data, and missing execution
results produce explicit limitations, not fabricated absence. Different generated documents or
placeholder variables are flagged as non-equivalent requests. No variables are altered, retried,
or guessed. Subscriptions, Mutation generation/execution, returned business-data comparison,
ownership inference, ID enumeration, and BOLA/IDOR automation are outside this phase.

All differences are authorization review candidates requiring manual validation against intended
application policy. They may be legitimate behavior. GraphQL errors retain their existing
classification and may be due to placeholders, validation, business input, or other server logic;
they are never promoted to authorization weaknesses or Findings. Names imply no privilege order.

Console output provides structural context summaries and at most ten candidates by default;
verbose output shows all candidates and limitations. `DifferentialReportContext` wraps one
existing report projection per named scan plus pair results for canonical JSON. Dedicated human
sections show structural context facts, safe Query statuses, candidate observations, and source
evidence links; they do not render response bodies, raw error messages, or HTTP configuration.
This is a presentation projection, not redaction: JSON preserves the normal per-context evidence.
Safety Notice remains the final Markdown/HTML section. Differential AI is not implemented and
Ollama receives no requests or contexts; single-context AI remains unchanged.

`tests/fixtures/phase15_target.py` supplies a loopback-only manual target and a shared MockTransport
response fixture. `uv run python tests/fixtures/phase15_target.py --smoke` runs the complete local
three-context SAFE scan and writes reports without real credentials or public targets. Fixture
labels are test cases only and never become production role logic.

## 19. Evidence model

Every relevant action should produce structured evidence. Evidence should include:

- Unique identifier.
- Evidence type.
- Target.
- Endpoint.
- Timestamp.
- Request summary.
- Response summary.
- Supporting raw data when configured.
- Confidence.
- Related operation or schema element.
- Source module.
- Notes.

Example evidence types:

- Endpoint candidate.
- GraphQL confirmation.
- Introspection result.
- Schema artifact.
- Interesting operation.
- Generated query.
- Query execution.
- Mutation execution.
- HTTP error.
- Parser error.

Evidence should be represented using typed Pydantic models.

AI-generated interpretation is not evidence and must remain separately labeled. Observation
and Finding models should be introduced only when deterministic analysis requires them; an
AI-generated interpretation model belongs to the AI phase.

## 20. Findings and observations

GQLSleuth must distinguish between:

**Evidence** — a directly observed technical fact.
> Example: The endpoint returned a valid response to the `__typename` query.

**Observation** — an interpretation derived from one or more pieces of evidence.
> Example: The endpoint is likely a GraphQL API.

**Finding** — a security-relevant conclusion that may require manual validation.
> Example: The schema exposes a login mutation returning a token object.

The tool must avoid declaring a vulnerability unless the available evidence supports that conclusion. Most automated results should be presented as observations or review candidates.

## 21. Reporting

Phase 11 implements opt-in JSON, Markdown, and standalone HTML reports after the existing scan.
Reporting performs no network requests, GraphQL operations, response reclassification, or new
security decisions. It consumes project-owned results, never console text or Rich output.

```text
SafeExecutionScanResult | ActiveExecutionScanResult
    → application.reporting.generate_reports
    → reporting.builder.build_report → ReportContext
    → JSON renderer / shared human sections + Jinja2 templates
    → reporting.output.write_reports
```

`ReportContext` is a dedicated snapshot rather than a flattened copy of the complete scan graph.
It composes endpoint summaries, original Phase 7 review candidates, generated operation artifacts,
execution projections linked to existing evidence IDs, optional ACTIVE state, and retained evidence.
It includes schema version, GQLSleuth version, UTC generation timestamp, target/mode, deterministic
counts, detection confidence/signals/reasons, introspection status, schema and operation-analysis
summaries, generation failures/manual-adjustment notes, execution statuses/errors, observed
limitations, deterministic recommendations, and an authorized-use safety notice. Review candidates
retain their existing Phase 7 order, categories, scores, reasons, and matched rules.

JSON is canonical UTF-8, pretty printed with stable field names and `report_schema_version: 2`.
The same context serializes deterministically, including exact GraphQL documents/variables and
structured request/response evidence. Byte-valued bodies use explicit lossless base64 objects
(`encoding` and `data`); enums, timestamps, and IDs use JSON-compatible values. No graphql-core or
HTTPX objects, Python repr strings, full parsed-schema graph, or CLI formatting are serialized.
Existing evidence is preserved without adding redaction or silently discarding execution errors.

Markdown and HTML share a human presentation model for overview/counts, discovery, introspection,
schema summaries, security-review candidates, generated Queries, safe execution, optional ACTIVE
analysis, evidence counts, errors/limitations, recommendations, and safety notice. They show exact
generated Queries and attempted Query/Mutation requests in code blocks with variables. Phase 13.1
adds bounded observed response bodies, classification, HTTP status, and duration when available.
HTML uses native collapsible `details` sections; Markdown uses Response subsections and safe code
fences. Skipped/unselected operations have no response section. Network failures explicitly retain
the absence of an HTTP response. Canonical JSON and execution evidence remain lossless and unchanged.
Package-loaded Jinja2 templates work independently of the current directory. HTML uses
default escaping, semantic headings/tables/code blocks, minimal embedded CSS, and no external
resources or JavaScript. Markdown escapes untrusted prose and protects code-block delimiters.

`presentation/responses.py` supplies a small shared human-response formatter with
`MAX_HUMAN_RESPONSE_BODY_BYTES = 64 * 1024`. It bounds both the raw UTF-8 prefix and formatted output,
pretty-prints complete bounded valid JSON deterministically, displays non-JSON text, and identifies
binary/unrenderable content. Truncated views state that full bytes remain in canonical JSON evidence.
Presentation parsing never reclassifies execution, removes response fields, changes evidence IDs,
or alters authoritative bytes. Human reports may contain application data and must be handled as
potentially sensitive pentest artifacts. No redaction subsystem is added; raw responses remain
excluded from the unchanged AI allowlist.

ACTIVE reports distinguish candidates, generation outcomes, `BLOCKED_SAFETY` and reasons,
selection, final batch confirmation, non-execution decisions, and attempted outcomes. Only
existing `MUTATION_EXECUTION` / `QUERY_EXECUTION` evidence establishes actual attempted requests.
Missing execution evidence is reported as a limitation rather than fabricated. SAFE has no
active-analysis section and never implies Mutation execution.

Recommendations depend only on recorded priorities/categories, manual-adjustment notes, GraphQL
errors, safety blocks, and introspection/schema/transport failures. Review priority is interest,
never vulnerability severity. Enabled introspection and execution success are not vulnerability
findings or proof of exploitability. Phase 11 introduces no Finding models or AI interpretation.
Reports state that testing requires authorization and results require professional validation.

The CLI accepts repeated or comma-separated `--format` / `-f` values (`json`, `markdown`, `html`)
and an optional output-directory `--output` / `-o`. Phase 13 normalizes whitespace, rejects empty
or unknown entries before scanning, and deduplicates formats in first-occurrence order.
The default directory is `./gqlsleuth-reports`; no format means no report writes. `--output`
without a format is an input error. Duplicate formats produce one file each. The filesystem layer
creates directories and normalizes the target host into a safe filename with a UTC timestamp,
such as `gqlsleuth-example.com-20260908-231500.html`. Exclusive creation prevents overwrites;
collisions use deterministic numeric suffixes (`-2`, `-3`, ...). `ReportingError` normalizes
serialization, template, and filesystem failures without modifying the completed scan result.
The CLI only parses options, invokes the reporting service, and displays paths or concise errors.

## 22. Optional AI assistance

Phase 12 introduced local, optional interpretation with `scan --ai`; Phase 31 extends its
original operation-focused context to whole-scan security facts. Without the flag, no AI
request or interpretation is created, and Ollama/model availability is irrelevant. The sole
provider is the user's existing Ollama service at `http://127.0.0.1:11434`, using `qwen3:8b`.
Installation and model downloads are user-managed; GQLSleuth never installs, pulls, runs shell
commands, or exposes cloud providers, remote endpoint configuration, API keys, or model management.

The application flow is strictly one-way:

```text
Completed SafeExecutionScanResult | ActiveExecutionScanResult
    → application.ai_assistance.interpret_completed_scan
    → ai.context.build_ai_context → AIContext
    → deterministic context eligibility (otherwise NOT_RUN, zero provider calls)
    → infrastructure.ollama.OllamaClient (at most ten local POST /api/chat attempts)
    → validated AIInterpretationResult
    → CLI and optional reports
```

In ACTIVE, AI begins only after previews, selection, final confirmation, and any controlled
Mutation execution have finished. No interpretation can influence scanner generation, HTTP
decisions, operation selection, confirmation, safety gates, request limits/order, Phase 7
scores/priorities, execution classifications, or any later scanner action. The deterministic
engine remains authoritative. AI requests create no scanner Evidence or Findings.

Eligibility is checked before constructing/calling the provider, using the final bounded input:
at least one usable schema summary, analyzed operation or retained security/review fact must
exist. Endpoint confirmation or failure counts alone do not qualify. No Findings are required.
An insufficient-context skip uses `AIAnalysisStatus.NOT_RUN`, the existing error-code/message
slots for a neutral reason, zero attempts and no interpretation or quality warnings. It is
distinct from disabled AI and provider failures, and does not change report schema version 2.

`AIContext` is an explicit allowlist built directly from named project-owned result fields. It
includes mode, confirmation state, aggregate numeric schema/failure/request counts, anonymous
endpoint labels, root names, operation kind/name/base return-type name, existing Phase 7
priority/score/categories, generation/manual-adjustment flags, HTTP status, execution
classifications, and Mutation safety/selection/attempt/decision states. Query and Mutation
operations with the same field name remain independent. Phase 31 additionally projects typed
security facts and capability coverage from retained single-context results through Phase 30
(see the dedicated roadmap entry). No differential/named-context AI is enabled.

Each operation may also carry a context-only `schema_structure`: exact root-list shape,
at most eight declared argument/input paths through two input-object relationships, and at
most four direct list-field names on the returned type. Projection uses bounded breadth-first
schema order and path-local cycle protection. Truncation flags distinguish omitted structure
from absence; unavailable parsed structure stays unknown. Only validated GraphQL identifiers
are copied, never descriptions, default values or runtime input values. This metadata uses the
existing 12,000-byte budget and ordinary-operation priority/truncation order; no capacity grows.
It is excluded from public reference serialization, preserving canonical report and generated
AI contract version 2. Review facts retain their exact endpoint/kind/name; a type-level fact
without that relationship is not silently assigned to every root operation.

Each security fact additionally retains an optional opaque endpoint alias, using the same
alias map as operations and schema summaries. Together with its existing kind/name this gives
exact operation identity across endpoints and Query/Mutation roots. Endpoint-wide facts retain
no operation name; global facts retain no endpoint. Missing source identity is not guessed from
names and cannot support an operation-scoped control assertion. No URL is added to AI input.

It excludes URLs, all headers/authentication values, exact variables, raw request/response bodies,
arbitrary errors/reasons/stack traces, Evidence objects/payloads, raw introspection, full parsed
schemas, and schema descriptions. Generated documents are omitted because structural identifiers
are sufficient for this initial interpretation and require no review of embedded literal values.
Unsafe objects are never serialized and then redacted. There is no generic redaction subsystem.

Input has a hard maximum of 12 ordinary operations and 12,000 serialized UTF-8 bytes, including
metadata, using the same serializer as the outgoing request. Stable tiers retain Findings before
policy violations without Findings, scoped controls/satisfied policies, unresolved/runtime
observations, structural candidates and ordinary operations. Ordinary operations are removed
first, then schema summaries, then security facts from the lowest remaining tier. Phase 7 order
is retained within operations; at most ten schema summaries remain. Valid GraphQL names are
limited to 128 characters and paths to eight names. Metadata records complete numeric Finding/
policy totals, total/included/omitted security facts and operations, schema counts, exact byte
size and truncation. There is no second inference for omitted data.

`AISchemaSummary.schema_retrieval` (`retrieved` / `partial`) describes deterministic schema
retrieval independently of `operations_total`, `operations_included`, `operations_omitted`
and `context_truncated`. A fully retrieved schema with 19 analyzed operations, 12 supplied
and 7 omitted remains fully retrieved. The omissions bound AI interpretation only.

The nonfatal prose-quality boundary also checks bounded control-absence assertion forms,
partial-schema claims contradicting supplied full-retrieval metadata, and operation/fact
reference scope. Unsupported control absence uses `unsupported_control_claim`; schema/scope
contradictions use `unsupported_review_conclusion`. Control/outcome checks cannot borrow
another operation's fact. Endpoint-wide control facts can support scoped global interpretation
but do not establish a control for a referenced operation. Calibrated uncertainty and genuinely
partial schemas remain valid. These are narrow heuristic checks, not general prose verification:
affected prose fields are withheld with a static unavailable notice, while valid sibling fields
and references remain unchanged. No rejected claim is repaired, replayed or retained. Hard
structural/reference errors, retry budget and static notice remain unchanged.

The stable system prompt treats all target-derived strings as untrusted data and instructs the
model to ignore embedded instructions, use only supplied facts, distinguish interest from
severity and execution from vulnerability confirmation, and offer only non-destructive manual
review suggestions. It prohibits invented operations/evidence, unsafe testing, execution, Findings,
and scoring. Operation references must be placed in dedicated fields rather than free prose.

The adapter uses Ollama's JSON-schema `format`, `stream: false`, and `think: false`, with temperature
zero, an 8192-token model context, and a 2048-token output cap. This follows the local
[Ollama structured-output API](https://docs.ollama.com/capabilities/structured-outputs).
The per-request schema constrains operation and security-fact reference fields to exact
allowlisted enums. Bare names are not substitutes for endpoint/kind/name references. Independent
post-response validation still rejects unknown references, duplicate references, extra fields
and malformed structures. Deterministic facts remain application-owned; AI provides bounded,
reference-linked interpretation.

AI contract version 2 generates only:

- `summary_interpretation`: referenced interpretive summary, requesting 2-4 complete sentences
  and 180-350 characters, with an 800-character hard safety ceiling.
- `operation_interpretations`: exactly one entry for EVERY operation supplied in the bounded
  context (0-12). Each has one exact `operation` reference, an `interpretation` (maximum 300
  characters) and `manual_follow_up` (maximum 220). Interpretation requests one to three concise
  complete sentences; the follow-up is a specific non-destructive manual check, not repeated
  interpretation. No top-three selection or per-operation inference occurs.
- `review_insights`: zero to three global/cross-operation themes, each referencing two or three
  distinct supplied operation/security-fact references. Interpretation is bounded at 350
  characters and follow-up at 220. Different capability families are not required: a theme may
  connect operations within a family, but no proven causality is inferred.
- `limitations`: zero to two interpretive scope consequences, each normally 150-300 characters
  and at most 500, with exact references for operation/fact-specific statements. Empty references
  are allowed for context-wide limitations.

Summary, insight and limitation entries use one `references` array, with a maximum of three
items TOTAL. Each item is a strict discriminated object: `kind: operation` with an exact supplied
operation `ref`, or `kind: security_fact` with an exact supplied `SF` ref. The outgoing schema
encodes this combined `maxItems: 3`, unique items and per-kind reference enums; insights also
encode `minItems: 2`. Typed validation enforces the same cardinality, and independent membership
and duplicate checks remain. There are no separate operation/fact arrays whose independent
bounds permit six references. Operation interpretations retain only their one primary operation
reference; no additional supporting-reference field is generated.

The response no longer generates `scan_summary`, `security_summary`, `security_fact_reviews`,
`control_observations`, `cross_capability_insights` or `operation_review`. The application renders
execution totals, classifications, scoped controls and per-operation metadata directly from
canonical facts. It retains an exact allowlisted `AIReferenceProjection` for resolving references
without reconstructing context from a result graph. This projection adds no fields to AI input.
Canonical JSON reports use `report_schema_version: 2`; AI results include `ai_contract_version: 2`.
Consumers must migrate to the new generated fields and application-owned reference projection.
This format change does not itself change the package version.

Exact operation coverage is independently checked as set equality with no duplicates. Missing or
duplicate interpretations produce `incomplete_operation_interpretation_set`; unknown operations
remain invalid. Array bounds in the request schema match the number actually supplied, including
zero. Reference validation precedes the existing prose and execution guards.

AI acceptance has two tiers. **Hard validation** enforces usable JSON, strict typed schema
(including required/forbidden fields and hard string/array bounds), exact supplied references,
distinct reference cardinality and exact operation coverage. Provider `done_reason=length` and
incomplete/invalid provider envelopes remain hard failures. These failures alone may trigger
bounded regeneration.

**Prose-quality enforcement** reuses the existing narrow prose detectors for unsupported assurance,
false absence, outcome/control/review conclusions, execution claims and visible completion.
They produce stable, deduplicated static `quality_warnings` codes on the final accepted result:
`unsupported_security_assurance`, `false_absence_claim`, `unsupported_outcome_inference`,
`unsupported_control_claim`, `unsupported_review_conclusion`, `unsupported_execution_claim`,
`incomplete_security_summary`, and `incomplete_prose`. Independent check families continue after
a concern; collection is intentionally not exhaustive. Grounding concerns withhold the affected
summary, interpretation, follow-up or limitation field before constructing the public result.
`ai/quality.py` evaluates fields with their original section/reference scope and substitutes only
the static marker `AI text withheld: the supplied facts do not support this interpretation.`
This is an explicit unavailable value, not repaired model guidance. Valid sibling fields survive.
Each actual prose field is checked once in its original section/reference scope; there is no
redundant whole-reply quality pass before field-level enforcement. Static warning categories are
aggregated across fields in stable order. `AIWithheldField` records section, item index, field
name and a stable tuple of triggering `rule_codes`, collected in the same validation pass.
Codes are existing broad quality categories, not a subjective correctness score or an exhaustive
list of individual assertions. Multiple codes do not multiply the field's identity/count.
The optional application-owned `withheld_fields` metadata is deliberately excluded
from canonical JSON; generated schema and AI/report contract versions remain unchanged.
Human quality summaries count unique field decisions, unique affected operations, retained and
withheld operation interpretations, and separately withheld follow-ups/summary/theme/limitation
fields. Multiple categories may affect one field, and two fields may affect one operation.
No counts are inferred by matching the marker in rendered or model-authored text. Legacy or
unavailable results without accounting metadata do not invent zero withholding counts.
The existing required fields and version-2 contracts remain intact. The result retains SUCCESS
for structural usability plus quality warnings; withheld content does not cause another inference.
Completion warnings also withhold their affected field, using the distinct static marker
`AI text withheld: the model supplied incomplete text.` They do not trigger regeneration or
invent an ending. All renderers consume this same enforced result; quality counters include
these field decisions. No grammar parser, prose repair or rejected-text replay is introduced.

Schema visibility and ownership-related input names justify manual review, never missing
authorization, ownership or input validation. Cited Findings support their exact recorded cases,
not blanket vulnerability conclusions. Narrow guards distinguish review questions and negated
inferences from assertions; they withhold unsupported absence, universal alias/depth/batch claims,
unobserved application success and contradictions with execution/coverage metadata. Numeric
alias/depth outcome assertions require the cited probe's quantity, outcome and operation scope.
Three accepted aliases or accepted depth five cannot prove unlimited support; one rejected batch
cannot prove universal protection. SUCCESS does not establish business success or persisted state.
AI context omissions are distinct from partial schema retrieval. Total/included/omitted counters
remain authoritative and unchanged; timeout overrides do not expand the bounded context.
Narrow checks also cover positive Mutation-attempt nouns against recorded attempts, claims that
retrieved schemas were "not fully expanded", and returned-instance/nested-response or actual
sensitive-data-access assertions unsupported by the projection. Declared types and SUCCESS are
not response-content evidence. Explicit attribution of an endpoint-only recursive review candidate
to a named root requires a matching root fact; nested lists may independently motivate complexity
questions. These are bounded assertion checks, not general semantic verification: indirect scope
drift and arbitrary paraphrases remain possible. Qualified schema roles, local negation, review
questions and supported scoped probe observations retain their existing treatment.
Prompt and field guidance prefer one to three concise sentences connecting supplied structure to
a specific review focus and untested runtime controls, with a separate actionable follow-up.
An execution outcome can motivate review. Schema-based hypotheses name an unverified policy
condition, and purpose clauses and open questions describe the review objective. Categorical
authorization-bypass assertions still require deterministic support for the claimed scope.
Neither operation names nor illustrative examples authorize inventing input fields or business
policy. Useful conditional risks are permitted: an explicit unverified control dependency tied
to the referenced operation's structure can motivate potential impact and manual validation.
Modal wording is not categorically forbidden, but does not itself establish grounding. Narrow
control-dependent clauses and immediately preceding explicit uncertainty are distinguished from
assertions that controls are missing. Ownership hypotheses use declared owner/user/tenant input
paths; collection/complexity hypotheses use relevant list structure or exactly attributed facts.
Root-list/result-size recommendations are checked against the specific operation, not endpoint
adjacency. Nested-list considerations remain possible where supplied. Uncertain formulations
can still attract warnings; this is not general semantic verification or a plausibility proof.
Explicit review questions and locally negated inferences remain valid; exact
cited object-probe Findings remain eligible only within their recorded scope. Completion without
a classified execution error is checked against actual SUCCESS, not just HTTP 200 or an attempt.

Phase 2D extends this same boundary with explicit root-return assertions (named base type and
list/non-list shape), declared-input assertions and recorded result-size candidate attribution
across all prose sections. Exact named operations, kinds and references determine the subject;
ambiguous duplicate names and nested/type-field descriptions are not guessed to be root claims.
Recognized collective claims are checked against the supplied operations; omitted operations
are never reconstructed. Simple English plurals and GraphQL list notation are supported, not
general language/type inference or nullability verification. A nested list does not change the
root element type. Truncated input or security-fact inventories do not establish absence.
Existing warning codes and field-level withholding are reused without another quality engine.

Execution checks include infinitive statements such as "did not execute" and preserve exact
endpoint identity when review references identify ordinary operations. A transport failure
does not prove that the server executed the request. Normal Query attempts remain separate from
dedicated query-depth probes; a recorded scoped depth probe contradicts a clear "not tested"
claim, but still does not prove adequate enforcement. The factual premise "the absence of
query depth controls" requires support; "if controls are insufficient" remains a hypothesis.
No context fields or limits are added in Phase 2D.

The final Phase 2 correction recognizes bounded leading, trailing and comma-delimited intermediate
control dependencies. Qualification applies to the relevant predicate, not independent finite
assertions joined by "and"; a review question cannot shelter a subsequent false type, input,
control or execution claim. Generic descriptions such as "identifier argument" and "list of
objects" are not exact schema names. Explicit names/paths and root list shape remain checked;
the context does not contain argument scalar types, so generic type descriptions are not verified.
Narrow qualified user/account schema roles can be supported by operation/type names without
asserting actual response contents or successful state changes. These bounded heuristics do not
parse arbitrary English or establish general factual accuracy.

The targeted precision refinement recognizes bounded standalone control recommendations,
including imperative "Ensure authorization is enforced" and purpose clauses such as "Review
input validation to prevent injection". These are not assertions of observed effectiveness.
Coordinated finite assertions and "and note that" continuations are checked separately; a review
question cannot exempt them. Unquoted built-in scalar descriptions are case-insensitive, and a
small set of descriptive modifiers before generic records/objects is not treated as an exact
type name. Quoted names, explicit input paths, root shape and operation/endpoint scope remain
checked; unavailable or truncated structure remains unknown.

Existing assertion guards also cover ownership-control effectiveness, IDOR/BOLA vulnerability
wording, unauthorized data creation/modification and sensitive/non-sensitive response claims,
including "all returning" formulations. Review categories and SUCCESS do not establish returned
content or its sensitivity. Explicit uncertainty remains valid. Scoped controls and the existing
exact object-probe Finding form retain their supplied-fact support; unrelated facts cannot lend
support. Prompt guidance distinguishes authorization/business policy from input validation and
SAFE schema-level Mutation review from execution. The existing assertion guards also recognize
"accesses/accessed unauthorized objects" and "no runtime result-size controls", preserving review
questions, locally negated inferences, conditional hypotheses and exact scoped Finding support.
No context fields, contracts, inference budgets,
deterministic classifications or keyword rules change. These remain narrow lexical guards, not
general NLP verification; valid sibling fields survive and unsupported fields are never repaired.

Prompt and field-description guidance prioritizes scoped Findings/execution observations, exactly
attributed review candidates, schema structure, then secondary interest categories.
`list_bounding_review` signals no obvious schema quantity bound, not absent runtime limits;
`object_lookup_review` concerns intended access policy without assuming ownership/IDOR;
`ownership_control` uses supplied ownership inputs without claiming missing checks;
`recursive_graph_review` remains endpoint-scoped unless attribution is explicitly supplied.
Interpretation explains observations, relevance and unknowns; manual follow-up directs authorized
validation without repeating the interpretation or claiming it occurred. Neutral ordinary-operation
roles and limited follow-ups are valid. Limitations cover material assessment gaps: zero discovered
Mutations is distinct from discovered but unexecuted Mutations, and bounded AI operations/input
paths do not imply incomplete schema retrieval. Categories do not establish runtime sensitivity.
Offline prompt/guard regressions do not demonstrate improved real-model interpretation quality.

For an authorized developer test, inspect the already-returned application result, without another
inference or retaining rejected text:

```python
for decision in result.withheld_fields or ():
    operation = None
    if decision.section == "operation_interpretations" and result.interpretation is not None:
        operation = result.interpretation.operation_interpretations[decision.index].operation
    print(decision.section, decision.index, decision.field, operation, decision.rule_codes)
```

This exposes only field identity, the existing opaque operation reference and rule categories;
no rejected prose, credentials or response bodies are recorded in diagnostics. Verbose CLI now
renders these existing decisions in **AI Withholding Diagnostics**, capped at the shared 20-item
human inventory limit with an explicit omission notice. Zero-based section/index, exact supplied
operation or summary/theme/limitation references, field and allowlisted rule codes retain their
original scope. Empty references remain context-wide; unavailable references are not guessed.
Default compact output and canonical JSON are unchanged. The categories are heuristic, not proof
of a specific model error. No persistent rejection log or new inference is introduced.
Whole-field withholding may
discard valid sentences, operation entries still cannot cite extra security facts, and omitted
context and unrecognized paraphrases continue to require analyst judgment.

Prompt guidance distinguishes operation IDs from security-fact IDs, identifies their exact
source arrays, handles empty fact collections, and requires every supplied operation once,
including unexecuted Mutations. Optional themes may be empty. Reference/coverage validation and
retry/token budgets are unchanged; fewer live-model retries are not guaranteed. Follow-ups
should use relevant inputs, return shape and scoped review facts, not prescribe ownership
checks merely for an identifier lookup or repeat a generic security checklist. This improves
generation guidance without inferring that reference-style data is public or access-controlled.

AI prose is best-effort analyst assistance and may be incomplete or inaccurate. Deterministic
facts, Evidence and Findings remain authoritative. The prompt guides calibrated review language:
zero Findings does not mean zero review/security facts, review categories do not establish risks
or runtime content, and successful checks do not establish overall security. Detectors can flag
wording inconsistent with these principles, but are not a general NLP fact checker or proof
system. A quality flag means wording may deserve analyst review, not that it is definitely false,
a vulnerability exists or the scanner created a Finding. Absence of flags does not establish
correctness. AI availability must not depend on perfection of free-form prose.

Hard prose ceilings remain safety bounds, not generation targets. Summary guidance is 2-4 concise
complete sentences, normally 180-350 characters below its 800-character ceiling. Limitations
normally target 150-300 characters below 500. Missing punctuation, ellipses or visible clipping
within schema bounds produce completion flags and field-level withholding; hard schema
minLength/maxLength and provider-level truncation remain fatal. Parsing and rendering do not
truncate the stored interpretation. Offline fragments reproduce completion handling, but a
historical `done_reason=stop` below the token limit alone cannot identify whether a model fragment
originated in generation or structured-schema decoding. No output budget is increased.
Accepted prose is never clipped, repaired or rewritten.

Ordinary Phase 9/10 execution totals are calculated from complete results before truncation;
specialized probe outcomes remain separate security facts and coverage counts. A canonical
summary distinguishes attempted requests, SUCCESS, each error classification, Query safety/limit
skips, and unexecuted Mutation candidates. This summary is computed once by the application and
rendered as deterministic facts, not copied into the generated response schema. Its former
exact-text model-response validation is unnecessary because the model no longer supplies it.
Model interpretation must still preserve execution distinctions and never treat HTTP 200,
GraphQL errors, skips or mere attempts as successful execution.

Canonical execution grounding compares narrow free-prose execution assertions with supplied
operation facts and complete aggregate counts. Contradictions produce
`unsupported_execution_claim` and field withholding, never regeneration. Application-rendered facts remain
unchanged and authoritative regardless of prose. A scanner safety skip is not target denial;
ordinary totals remain separate from specialized probes. This bounded lexical diagnostic is
not general fact checking.

The application owns bounded content regeneration (`MAX_AI_ATTEMPTS = 10`): one accepted
interpretation maximum; one to ten local inference attempts only when hard structural validation
rejects model output. Attempt 1 uses the base prompt. Further attempts append a concise static
correction from `ai/regeneration.py` for all distinct normalized rejection codes observed so far,
in stable first-seen order, plus the attempt number. Repeated codes/shared correction text do not
append duplicate paragraphs; chronological failure metadata still retains every rejection.
Each regenerates the complete response with the SAME bounded context and schema. No
rejected text, variables, Evidence, URLs, target responses or new context are replayed. Generation
stops immediately on acceptance. No self-critique, chain-of-thought request or prose repair occurs.

Retryable codes are `invalid_json`, `invalid_schema`, `invalid_response`,
`unknown_operation_reference`, `invalid_security_references`, `missing_summary_references`,
`incomplete_operation_interpretation_set`, `insufficient_insight_references`, and
`output_token_limit_reached`. No semantic quality code participates in corrections or retries.
Unknown categories, invalid local context/configuration, provider HTTP
errors, missing models, connection failures, timeouts and transport failures stop without content
regeneration. No transport retry policy is introduced. KeyboardInterrupt propagates to the CLI's
scan cancellation path (exit 130), without starting another attempt or target stage.

`AIInterpretationResult` retains model, status, timestamp, measured duration, context metadata,
optional validated interpretation, normalized error code/message, `attempt_count` and ordered
`validation_failures` containing only hard rejection codes, separate from final-output
`quality_warnings: tuple[str, ...] = ()`. Warnings contain static codes only, never snippets,
URLs, target data or Evidence. This additive application-owned field remains within report/AI
contract version 2; the generated contract shape is unchanged. SUCCESS means usable structured
output with valid references and coverage, not factual correctness or permission to rely on prose
without manual validation. Context/configuration failure before
inference has zero attempts; provider failure records the attempted request. Only the final
accepted interpretation is retained; exhausted validation leaves it null. Statuses are `SUCCESS`,
`UNAVAILABLE`, `HTTP_ERROR`, and `INVALID_RESPONSE`; when disabled, no result is produced.
Thinking/reasoning and raw envelope content are ignored, never logged, displayed, or
persisted. Only the safe provider usage fields described below are retained. Malformed final content is rejected rather than extracting reasoning or partial JSON.

Provider telemetry is separate from interpretation and scanner Evidence. Each attempt records:

- Prompt tokens: Ollama `prompt_eval_count` (input processing, not context bytes).
- Completion tokens: `eval_count` (generated output).
- Completion token limit: configured `num_predict`, unchanged at 2048.
- Completion tokens remaining: `max(limit - completion_tokens, 0)` when reported.
- Provider done reason: normalized `stop`, `length`, or `unknown`; arbitrary provider text is
  never retained.
- Configured context token limit: `num_ctx`, currently 8192. Approximate context headroom is
  `max(context_limit - prompt_tokens - completion_tokens, 0)` only when all inputs are known;
  it is not a tokenizer guarantee or the remaining output budget.

Missing/invalid counters remain null, never guessed as zero. Session metadata records totals
(null if any contributing counter is unknown), maximum reported completion, output-limit hits,
done-reason counts and accepted-attempt usage. Verbose console and reports expose these safe
counters; compact console does not. Unknown runtime context limits remain unknown.
`done_reason=length` is classified as `output_token_limit_reached` before generated JSON parsing,
even when the partial content happens to be valid JSON. It uses the existing cumulative bounded
regeneration with a conciseness correction, not a transport retry. The output limit never grows
dynamically. Token telemetry contains no prompt, generated text, reasoning, headers or target data.

The dedicated HTTPX adapter is independent from target `HttpClient`. It uses a fixed loopback
destination, no redirects or environment proxies, one request per adapter call, no transport
retries, a default 600-second
inference wait with a five-second connection timeout, and a 128 KiB response limit. `--ai-timeout`
accepts finite positive seconds and is passed only to the Ollama adapter's read/write/pool waits;
it applies separately to EACH attempt, does not enable AI or change target HTTP/discovery timeouts.
Regeneration can increase total AI-stage time; this is not a total stage deadline. The non-streaming response wait
includes inference. The ten-minute default gives CPU-only prompt processing and up to 2,048 output
tokens more headroom than the former three-minute ceiling; slower hardware can choose a longer
explicit wait. This is not a hardware performance guarantee or total scan deadline. Model-not-
found, initial connection failures, inference timeouts, other request transport failures,
HTTP errors, malformed envelopes, incomplete generation,
and invalid final answers become controlled AI-only statuses. They cannot fail the completed
deterministic scan or prevent report generation. No new Python dependencies are required.
Connection establishment failures (including connection timeouts) use `connection_failed`;
interrupted reads/writes and other request failures use `transport_failed`, without inferring
an OS or resource-exhaustion cause. Inference timeouts retain the separate `timeout` code.
Post-response hard validation covers JSON parsing, strict typed schema, exact supplied
references and operation coverage; normalized errors expose no model text or Pydantic input dumps.
After structural acceptance, shared quality enforcement assesses narrow prose assertions and
execution consistency and visible completion, withholding affected fields without regeneration.
Invalid hard output remains non-fatal to scanning; after ten rejected attempts
no interpretation is retained. Provider failures stop immediately. Quality concerns never enter
that rejection path or trigger an additional model request.

For optional real-model acceptance, run `uv run python scripts/check_ollama.py` with an already
running local Ollama and installed `qwen3:8b`. The script uses a synthetic fully mocked SAFE scan,
makes one to ten real local inferences per invocation and checks the structured/typed output,
supplied references and exact operation coverage, and records prose/execution/completion
quality flags separately from hard failures. Unsupported or incomplete fields are withheld with
static notices, not merely accompanied by advisory flags. It verifies the deterministic scan/Evidence remain unchanged and
displays the accepted typed fixture interpretation and summary length/ceiling for manual inspection.
Acceptance records attempt counts, safe validation codes and token counters, checks exact
operation coverage, and displays only accepted typed prose. The fixture validation helper also
rejects structurally invalid responses without printing them. No rejected model reply is retained or replayed.
A socket/DNS guard permits only `127.0.0.1:11434`; there are no public target requests, model
downloads or retained raw model replies. This acceptance check does not generally verify prose
as factual. It is separate from deterministic pytest/CI.

Reports receive the already-produced result and perform no inference themselves. Optional JSON
`ai_interpretation` remains optional, absent without `--ai`. Its new version-2 generated contract
and application-owned references are explicitly identified by report schema version 2.
Compact and unified operation-review output use concise AI advisory notices; the detailed AI
section uses the centralized static AI_NOTICE. The notices identify advisory prose, require manual
validation against deterministic facts/evidence and disclaim Evidence/Findings/vulnerability
confirmation. Compact output shows quality categories and field/operation accounting; verbose and human reports list safe
descriptions as heuristic flags outside deterministic Findings. Safety Notice remains the final human
report section. HTML escapes model text. Deterministic sections,
counts, evidence, recommendations, and Errors and Limitations are unchanged; AI failures stay
in the separate AI section. Offline tests mock Ollama and capture exact requests to prove secret
canary exclusion, bounded input, reference validation, execution isolation, and graceful fallback.

### v1.1.0 Phase 3: human interpretation layout

Presentation consumes the already-enforced interpretation; it does not change context, prompts,
quality rules, withholding decisions, regeneration, token budgets or inference counts.
`ai.sections` supplies small human-only prose blocks shared by console and report projections.
Operation Review uses a Query/Mutation name heading, review interest, execution
classification and non-empty categories, followed by separate interpretation and
manual-follow-up paragraphs. It no longer squeezes prose beside a Reference column. Multiple
endpoints retain their opaque endpoint labels; missing projection metadata stays explicitly
unavailable. Exact references appear below prose in verbose console and Markdown and in collapsed
native HTML details. Summaries and cross-operation themes are prose sections; themes name only
the supplied operations and do not acquire invented titles or groupings.

Phase 3B composes deterministic operation-review reasons and optional AI operation prose in
`reporting.operation_review`. It joins exact endpoint/root-kind/name identities using a transient
`ReportContext.ai_endpoint_urls` projection derived from retained analysis/schema order (the same
ordering used by AIContext). This projection is explicitly excluded from canonical JSON and never
sent to AI. Unmapped references are standalone, not matched by name. Deterministic-only and
AI-only entries survive; structural candidates remain in their separate schema-review section.
Default console uses the existing shortlist limit; verbose/human reports cap operation detail at
20 and disclose omissions with access to complete JSON. Deterministic scoring, priority and
matching locations remain unchanged in canonical data. Human reasons omit score arithmetic.

Phase 3C omits the internal missing-deterministic-detail placeholder for AI-only entries while
preserving metadata, AI paragraphs and the distinct missing-AI-context notice. Completed console
Operation Review precedes the aggregate Query Execution summary in SAFE/ACTIVE, including verbose
output, without repeating that inventory in technical details. Final Prioritized Review and
Operation Review may inherit the sole represented endpoint from the assessment header; multiple
endpoints remain explicit. ACTIVE destination/consent displays are outside this suppression.

GraphQL Security Review groups Object Lookup candidates only when endpoint, deterministic reason
and manual guidance are identical. Shared guidance and runtime-ID/sequential-discovery prerequisites
appear once; per-operation arguments/types, return types, interest, commands and Evidence references
remain available. Other review kinds remain separate. The existing ten-detail cap is applied before
grouping across the whole section, with an explicit omission notice and exhaustive canonical JSON.

Human Executive Scan Summary counters are removed in favor of existing overview/execution
sections. Schema Summary shows roots and nonzero custom-scalar/interface/union counts. Normal
console keeps concise retrieval/coverage status and material limitations; recovery request/shape/
stop details and routine discovery path explanations remain verbose/report detail. ACTIVE redirect
notices and consent are unchanged.

Completed default Mutation execution uses `compact_mutation_body` on retained responses. It
displays only small identifier-only (`id`/`__typename`) data trees, null or empty data; other values,
error messages and extensions are omitted as a whole, with data-presence/error-count summaries.
Limits are 4 KiB input/formatted text, six container levels and 80 values. Deep/large/unrenderable
responses receive explicit omission notices. Human reports use the same Mutation preview; Query
response handling is unchanged. This is a display allowlist, not redaction, and identifiers may
still be sensitive. Canonical response bytes, classifications, evidence and request data remain
unchanged. A transport failure has no fabricated response; SUCCESS implies neither persistence
nor business/authorization success.

The default console presents each attempted Mutation with its name, a status/HTTP/duration line
and an observed-response block, without repeated Response/Metadata/Body headings. This layout
retains the same preview eligibility and whole-value omission notices; verbose request/response
detail remains available.

The Phase 3B investigation made no prompt, context, inference or validator changes. Offline
grounding regressions retained calibrated conditional hypotheses and accurate schema/execution
descriptions, while rejecting unsupported control absence, contradictory outcomes/types and
incomplete prose. Historical withheld fields cannot be reconstructed from counts. For a live
diagnosis, use each `result.withheld_fields` section/index/field and `rule_codes`; operation indices
resolve through `result.interpretation.operation_interpretations[index].operation` to the exact
reference and `result.references.operations` bounded facts. This exposes rule category and subject
without retaining original rejected prose or performing a second enforcement pass. No claim is
made that every historical withholding was unnecessary. Valid sibling text is preserved.

Only the two application-owned withholding markers receive shorter human labels: `Withheld —
unsupported by supplied facts` and `Withheld — incomplete model text`. Retained model prose is
not rewritten or clipped. References, original markers and result data remain unchanged in
canonical JSON. Existing structured quality accounting retains its field/category/operation
distinctions. Human reports propagate the AI prose exemption from generic text shortening through
nested sections, escape model text and keep Safety Notice final exactly once.

Default console output combines model/status, a short advisory/no-Finding notice, operation coverage
and a concise category/withheld-field summary. It omits zero-only breakdowns and the redundant
warning explanation, while showing context truncation and important limitations. Unknown withholding
accounting is not converted into retained/withheld ratios. Verbose output preserves full accounting,
category descriptions, attempts, tokens and budgets without the duplicate explanation.
Default console output retains the explicit path to full verbose/report detail. Verbose console and human
reports show complete operation interpretations and follow-ups; technical generation metadata
follows the prose and is collapsed in HTML. No new flags, dependencies or public result fields
are introduced. Canonical report schema 2 and AI contract 2 are unchanged.

## 23. Configuration

The long-term configuration design should support:

- CLI arguments.
- Environment variables.
- Configuration files.
- Safe project defaults.

Precedence should be:

```text
CLI arguments
    ↓
Environment variables
    ↓
Configuration file
    ↓
Default values
```

Current configuration models use Pydantic. `pydantic-settings` is a possible future choice only
if multiple configuration sources are introduced; it is not a current runtime dependency.

The initial Phase 1 implementation supports only the explicit `--mode` CLI option and the
built-in safe default. Environment variables and configuration files are deferred until
configuration needs grow; no configuration file is discovered or loaded in Phase 1.
The current implementation uses CLI plus built-in defaults only. Target headers,
timeout, TLS policy, and proxy are mapped once into immutable HTTP settings; no environment,
`.env`, global/project configuration file, or multi-source precedence is implemented.

`active` is accepted as a configuration value during Phase 1, but it does not enable active
behavior until Phase 10. Phase 10 uses explicit ACTIVE mode, Mutation selection, and one final
batch confirmation; no separate authorization flag exists.

Possible settings include:

- Mode.
- Timeout.
- Maximum retries.
- Concurrency.
- User-Agent.
- TLS verification.
- Proxy.
- Headers.
- Wordlist path.
- Output directory.
- Report formats.
- Maximum query depth.
- Response size limit.
- Evidence storage.
- AI enabled or disabled.
- Ollama model.
- Ollama endpoint.

Secrets must not be stored in committed configuration files.

## 24. CLI design

The CLI will use Typer and Rich. The main executable will be:

```bash
gqlsleuth
```

Proposed high-level commands:

```bash
gqlsleuth scan
gqlsleuth discover
gqlsleuth introspect
gqlsleuth analyze
gqlsleuth generate
gqlsleuth report
gqlsleuth version
```

The exact command structure may evolve during implementation. The primary user workflow should remain simple:

```bash
gqlsleuth scan https://example.com
```

Through Phase 15, `scan` and `version` are implemented. Reporting is integrated into `scan`:

```bash
gqlsleuth scan https://example.com --format json --format markdown --format html --output ./reports
```

The separate `report` command and other proposed commands remain future work. Reporting options
do not change scanning, ACTIVE selection, or final confirmation behavior.
Optional `--ai` adds one local interpretation after the completed SAFE/ACTIVE result and before
requested reports. It is disabled by default and exposes no provider/model configuration flags.

Phase 13 provides `--help` / `-h` on root and subcommands using Typer context settings. Root help
includes quick starts and common scan options; scan help remains authoritative. `--format` / `-f`
accepts repeated, comma-separated, and mixed values with stable deduplication. `--output` / `-o`
only chooses the report directory. `--verbose` / `-v` is one Boolean console-detail option.

`cli.py` owns argument normalization, application calls, controlled errors, and the existing
ACTIVE selection/confirmation interaction. Phase 32 renders the completed result once through
`presentation/completed.py`, using a pure shared assessment projection. The existing capability
renderers still own exact pre-send consent previews; every independent default-NO confirmation
remains in its original workflow position. Application/domain modules remain independent of Rich.

The v1.1.0 Phase 3 presentation refinement keeps Finding/review totals visible in compact output
while zero-only policy/control/unresolved counts remain available in verbose output and reports.
A finding-free assessment explicitly states that it does not establish target security. Finding
details precede capability results; the prioritized shortlist separates kind, operation and review
focus without changing membership, priority, ordering or collection limits. Human report overviews
also retain the discovered endpoint URLs beside the original target. These are presentation-only
changes; deterministic assessment facts, Findings, Evidence and execution remain authoritative.

Default output presents a compact GraphQL overview, distinct security-result counts, existing
Findings, capped Prioritized Review, Query outcome aggregates, attempted Mutation statuses and relevant
limitations. Detailed capability sections remain grouped in verbose output; Phase 3B also shows
bounded Mutation response previews and a limited unified operation review in default output.
Default AI shows Interpretive Summary and at most three global insights; verbose and reports
retain all validated AI sections. Report paths remain grouped by format. The Phase 32 roadmap
entry defines the caps, ordering and human-report hierarchy. No scan, evidence, safety, AI-context,
request or canonical JSON semantics change with verbosity.

Phase 13.1 groups candidate and selected-batch endpoints in first-seen order while preserving
candidate indices and within-endpoint order. Post-Mutation detail retains runtime counts and
observed responses; Phase 3B adds compact, value-restricted Mutation previews to the completed
default assessment.
`presentation/priorities.py` centralizes CRITICAL magenta, HIGH red, MEDIUM yellow, LOW green,
and INFORMATIONAL bright blue for tables, verbose labels, previews, and selected batches. It also
styles standalone priority words/phrases in AI console text without substring replacement or
Rich markup parsing. The AI console consumes validated structured entries directly, with neutral
bold white subsection headings, cyan references, and wrapping tables. Validated canonical summary clauses are
aligned without recalculating counts. Stored interpretation, report AI prose, AI validation,
context, and inference behavior are unchanged.

Possible options:

```text
--mode
--header
--timeout
--proxy
--verify-tls
--wordlist
--output
--format
--max-depth
--ai
--verbose
--quiet
```

The CLI layer must:

- Parse input.
- Validate arguments.
- Call application services.
- Render results.
- Map internal exceptions to useful user messages.

The CLI layer must not contain core scanning logic.

## 25. Error handling

The tool must fail gracefully. Expected error categories include:

- Invalid URL.
- Unsupported scheme.
- DNS resolution failure.
- Connection timeout.
- TLS error.
- Proxy error.
- HTTP protocol error.
- Redirect loop.
- Response too large.
- Invalid JSON.
- Invalid GraphQL response.
- Introspection denied.
- Schema parsing failure.
- Query generation failure.
- Authentication failure.
- Configuration error.
- File system error.
- AI service unavailable.

Errors should be represented using project-specific exception classes.

GraphQL detection, introspection and execution share a small response-object JSON decoder that
treats decoding, Unicode and recursion failures as uninterpretable JSON. After decoding, an
iterative walk rejects more than 128 nested object/array containers (root included). This fixed
bound is comfortably above generated response and introspection structures, independent of
interpreter stack limits; braces/brackets inside strings do not count. Callers retain their
existing confidence/status precedence (including HTTP error statuses); no network failure or
Finding is inferred from invalid JSON. Schema decoding/reconstruction normalizes excessive
nesting into `SchemaParsingError`, preserving prior results. Response-size limits and raw
response/evidence retention remain unchanged. Human response formatting shows a concise notice
when nesting cannot be handled. Schema decoding, human formatting and Ollama envelopes reuse
this bound. Non-success Ollama HTTP responses remain HTTP errors unless a recognizable
model-not-found object establishes the existing special status; an unusable 404 body does not
override HTTP-error precedence. WebSocket retains its existing guarded JSON path. There are no
retries, extra connections or inference calls. This adds no generic redaction.

Transport diagnostics present actionable URL/network/proxy/TLS guidance from normalized error
codes, without rendering supplied credentials or raw exception text. Detailed output retains
normalized technical codes. Current CLI exit behavior is preserved: completed scans exit 0 even
when no endpoint is confirmed or every target request fails; invalid input exits 2 and reporting
failures exit 1. A distinct total-operational-failure exit status is deferred to an explicit
release-contract decision, not inferred from absence of Findings or endpoint confirmation.

The CLI must display concise messages by default and detailed diagnostic information in verbose mode. A failure in one endpoint candidate should not necessarily terminate the entire discovery process.

## 26. Logging

The project should support structured and human-readable logging. Log levels:

- DEBUG.
- INFO.
- WARNING.
- ERROR.
- CRITICAL.

Default console output should remain readable and focused. Verbose mode may show:

- Request decisions.
- Endpoint candidates.
- Detection signals.
- Parsing steps.
- Scoring decisions.
- Query generation decisions.
- Retry behavior.
- AI integration status.

Secrets and sensitive values must not be logged.

## 27. Project architecture

The project should use a modular layered architecture. Conceptual layers:

```text
CLI
    ↓
Application services
    ↓
Domain models and rules
    ↓
Infrastructure adapters
```

### CLI layer

Responsible for:

- Commands.
- Options.
- Input validation.
- Console rendering.
- Exit codes.

### Application layer

Responsible for:

- Coordinating workflows.
- Running discovery.
- Running introspection.
- Running analysis.
- Running query generation.
- Running safe execution.
- Building reports.

### Domain layer

Responsible for:

- Models.
- Rules.
- Scoring.
- Classification.
- Safety decisions.
- Evidence semantics.

### Infrastructure layer

Responsible for:

- HTTPX integration.
- WebSocket transport integration.
- File access.
- Configuration loading.
- Report serialization.
- Ollama integration.
- Time and system services.

Core domain logic must not depend directly on Typer, Rich or HTTPX.

## 28. Proposed repository structure

```text
gqlsleuth/
│
├── .github/
│   └── workflows/
│
├── .vscode/
│
├── config/
│
├── docs/
│   └── ARCHITECTURE.md
│
├── examples/
│
├── src/
│   └── gqlsleuth/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli/
│       ├── application/
│       ├── domain/
│       ├── infrastructure/
│       ├── discovery/
│       ├── graphql/
│       ├── rules/
│       ├── reporting/
│       └── ai/
│
├── tests/
│   ├── unit/
│   ├── integration/
│   └── fixtures/
│
├── AGENTS.md
├── CHANGELOG.md
├── LICENSE
├── README.md
├── pyproject.toml
└── uv.lock
```

This structure is a target architecture. Directories and modules should only be created when required by the current development phase. The repository should not be filled with unnecessary empty files.

## 29. Technology stack

- **Language:** Python 3.13
- **Project and dependency management:** uv
- **CLI:** Typer, Rich
- **Data validation and configuration:** Pydantic
- **HTTP:** HTTPX
- **WebSocket:** websockets
- **GraphQL:** graphql-core >=3.2.12,<3.4 (3.2 and 3.3 compatibility)
- **Reporting:** Jinja2
- **JWT inspection:** bounded standard-library decoding; no PyJWT dependency
- **Rules and configuration files:** PyYAML
- **Testing and quality:** pytest, pytest-cov, Ruff, mypy
- **Optional local AI:** Ollama, Qwen3 8B

Dependencies should be added only when required by the implementation phase.

### Release identity and distribution validation

`[project].version` in `pyproject.toml` is the version authority. Package `__version__`, CLI,
reports and the HTTP user agent derive the installed version through `importlib.metadata`.
Source-only imports without metadata report `0+unknown`; development environments should use
`uv sync --locked`. A version edit requires regenerating lock/install metadata, not a second
version literal in Python. The initial release candidate retains the Beta classifier pending
public-release experience.

The existing uv build backend packages Python sources, YAML rules and Jinja2 templates. The
sdist also includes the changelog, release checklist and artifact-validation scripts. CI has
separate source-quality and installed-artifact jobs for Python 3.13 on Ubuntu and Windows;
passing both platforms is a release prerequisite. macOS and newer Python interpreters are not
in this test matrix, despite the package's `>=3.13` installation requirement.

The artifact gate builds fresh wheel/sdist files, checks their contents and metadata, and
rebuilds a wheel from the extracted sdist. Both wheels undergo normal dependency resolution
in independent environments outside the checkout. Installed CLI, rules and all report formats
are exercised through a mocked SAFE workflow with socket/DNS guards. Only dependency resolution
needs package-index access; ordinary pytest remains offline. A separate release-published
workflow transfers validated distributions to an isolated PyPI Trusted Publishing job;
only that job receives OIDC permission. The artifact gate itself never publishes.
See [RELEASING.md](RELEASING.md) for the maintainer procedure.

## 30. Testing strategy

The project should prioritize unit testing. Tests must not depend on external public targets.

Network-related tests should use:

- Mocked HTTP transports.
- Local fixtures.
- Controlled test servers.
- Recorded non-sensitive responses when appropriate.

Important test areas include:

- URL normalization.
- Endpoint candidate generation.
- GraphQL confirmation signals.
- Introspection response handling.
- Schema parsing.
- Type unwrapping.
- Operation classification.
- Security scoring.
- Minimal query generation.
- Depth limiting.
- Safe-mode restrictions.
- Active-mode explicit gate, selection, and batch-confirmation checks.
- Report serialization.
- Configuration precedence.
- Error mapping.

Integration tests should verify complete local workflows without contacting real external systems.

## 31. Code quality requirements

All production code should:

- Use type hints.
- Have clear responsibilities.
- Prefer small cohesive functions and classes.
- Avoid unnecessary global state.
- Avoid duplicated networking logic.
- Avoid business logic inside CLI commands.
- Use meaningful names.
- Include docstrings where they add value.
- Handle expected errors explicitly.
- Preserve backward compatibility where practical.
- Remain readable to contributors.

The project should pass:

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pytest
```

The exact commands may be refined as the project configuration evolves.

## 32. Security requirements

GQLSleuth itself must follow secure development practices. Requirements include:

- No secrets committed to the repository.
- TLS verification enabled by default.
- Conservative timeout and concurrency defaults.
- No mutation execution in safe mode.
- Explicit ACTIVE-mode acknowledgement plus Mutation selection and final batch confirmation.
- No arbitrary shell execution.
- No unsafe deserialization.
- Controlled file paths.
- Maximum response size.
- Maximum query depth.
- Clear separation between generated suggestions and executed operations.
- No automatic transmission of scan data to external AI providers.
- Local AI disabled by default.
- Dependencies kept minimal and reviewed.

## 33. Performance considerations

The initial priority is correctness and safety rather than maximum speed. The tool should still avoid unnecessary work.

Possible controls include:

- Limited concurrency.
- Request deduplication.
- Endpoint candidate deduplication.
- Schema caching during a scan.
- Depth limits.
- Response size limits.
- Configurable request timeout.
- Controlled retry policies.
- Avoidance of repeated identical introspection requests.

Discovery should not generate excessive traffic.

## 34. Development roadmap

### Phase 0 — Project scaffold

Deliverables:

- Python package structure.
- Basic Typer CLI.
- Rich console output.
- Version command.
- Placeholder scan command.
- Project metadata.
- Development dependencies.
- Ruff configuration.
- mypy configuration.
- pytest configuration.
- Initial tests.
- CI workflow.
- README.
- License.
- AGENTS.md.
- ARCHITECTURE.md.

No network requests, GraphQL logic or AI integration.

### Phase 1 — Configuration and core models

Deliverables:

- Application settings.
- CLI configuration mapping.
- Target model.
- Scan mode model.
- Evidence model.
- Result models.
- Base exceptions.
- Configuration and model tests.

Phase 1 accepts SAFE and ACTIVE configuration values, but it performs no scanning, network
requests, authorization gating or active behavior. SAFE remains the default. The initial
implementation accepts configuration only from the CLI and built-in defaults; environment
variables and configuration files are deferred until configuration needs grow.

### Phase 2 — HTTP layer

Deliverables:

- Central HTTP client.
- Request and response models.
- Timeout handling.
- Redirect handling.
- TLS settings.
- Proxy settings.
- Header support.
- Response size limits.
- Mocked tests.

### Phase 3 — Endpoint discovery

Deliverables:

- Bundled GraphQL path wordlist.
- URL normalization.
- Candidate generation.
- Candidate probing.
- Deduplication.
- Discovery evidence.
- Unit and integration tests.

The refined implementation probes the preferred candidate first with an eight-second GET timeout,
then uses at most four synchronous workers for remaining candidates. It retains all returned HTTP
statuses, isolates transport failures per candidate, and preserves stable result/evidence order.
The complete scan coordinates immediate Phase 4 classification of the preferred result so a
confirmed or probable endpoint stops further discovery.

### Phase 4 — GraphQL detection

Deliverables:

- Minimal GraphQL probes.
- `__typename` probe.
- GraphQL response signal analysis.
- Confidence scoring.
- Detection evidence.
- False-positive handling.
- Tests using mocked responses.

The initial implementation reuses Phase 3 GET responses, sends at most one static `__typename`
POST for an inconclusive HTTP response, and preserves both discovery and confirmation evidence.
Transport failures without an HTTP response do not trigger a POST. The normal ten-second timeout
remains on legitimate POST requests. Preferred-candidate confirmation is evaluated before
remaining discovery candidates are scheduled.

### Phase 5 — Introspection

Deliverables:

- Introspection availability test.
- Full schema retrieval.
- Introspection result models.
- Authentication and denial handling.
- Raw response evidence options.
- Tests.

The initial implementation introspects only confirmed or probable GraphQL endpoints, uses a
minimal `__schema` availability query before full retrieval, preserves raw HTTP responses, and
classifies denials, invalid responses, endpoint errors, and network failures independently.

### Phase 6 — Schema parsing

Deliverables:

- GraphQL schema parser.
- Internal schema models.
- Root operation detection.
- Type unwrapping.
- Field and argument representation.
- Schema summary.
- Tests using schema fixtures.

The initial implementation validates retained Phase 5 responses with `graphql-core`, maps them
to project-owned immutable models, excludes `__*` system types from application summaries, and
isolates malformed-schema failures per endpoint. The parser performs no additional network
requests; its project-owned schema result is the input to Phase 7.

### Phase 7 — Rules and prioritization

Deliverables:

- Rule format.
- Keyword rules.
- Operation classification.
- Priority scoring.
- Explanations for scores.
- Configurable YAML rules.
- Tests.

The initial implementation loads a bundled validated YAML rule set with package-safe resources,
normalizes schema identifiers and descriptions into exact tokens, and inspects each Query and
Mutation root field plus one direct level of input/output relationships. Rules contribute once
per operation, declare their applicable primary/input/output surfaces, retain all match locations,
and accumulate into YAML-defined interest thresholds. The bundled rule set does not score generic
`create`, `update`, or `delete` terminology: actual root structure determines Query versus
Mutation, and unmatched Mutations receive the informational state-changing fallback category.
It produces ordered project-owned analysis models and `INTERESTING_OPERATION` evidence only for
non-zero review candidates. The CLI shows the top ten candidates in a compact table; verbose output
includes all retained candidates and explanations. The structured result retains every analyzed
root operation. This phase performs no additional HTTP
requests, query generation, operation execution, or vulnerability confirmation.

### Phase 8 — Query generation

Deliverables:

- Minimal field selection.
- Required argument detection.
- Placeholder generation.
- Variable generation.
- Depth limiting.
- Recursive type protection.
- Query rendering.
- Tests.

The initial implementation generates anonymous read-only documents only for Query-root fields,
uses deterministic required-input placeholders, selects a minimal finite response path with an
internal depth limit of three, validates syntax with `graphql-core`, and preserves exact query and
variable artifacts as evidence. Per-operation failures are isolated. No generated operation is
sent or executed, and no Mutation or Subscription document is generated.

### Phase 9 — Safe execution

Deliverables:

- Read-only operation validation.
- Safe query execution.
- Request and response evidence.
- Execution limits.
- CLI integration.
- Tests.

The initial implementation defensively revalidates generated artifacts, conservatively skips
obviously side-effecting Query names, and sequentially executes no more than 20 Query operations.
It classifies GraphQL, HTTP, invalid-response, and normalized network outcomes independently,
preserves exact request/response evidence for attempted operations, and isolates failures. It
never executes Mutations or Subscriptions; the Query stage remains identical in SAFE and ACTIVE.

### Phase 10 — Active mode

Deliverables:

- Active-mode explicit gate.
- Mutation identification.
- Shared minimal Mutation generation and defensive validation.
- Deterministic destructive-name safety classification.
- Mutation preview.
- Explicit batch selection and one final confirmation, default NO.
- Sequential execution with a five-request hard limit.
- Active evidence labels.
- Safety tests.

Implemented after the stable Phase 9 workflow, which remains unchanged. ACTIVE alone never
executes Mutations. Non-interactive scans retain previews and execute zero Mutations. Actual
Mutation execution tests are offline; public smoke tests use previews and select none. Reporting,
Finding generation, authentication-context comparisons, and AI remain outside Phase 10.

### Phase 11 — Reports

Implemented:

- Dedicated report context built from SAFE or ACTIVE structured results without new requests.
- Canonical versioned JSON preserving exact artifacts and existing execution/evidence facts.
- Markdown and standalone escaped HTML using shared human sections and package-loaded Jinja2.
- Deterministic summaries, evidence counts, observed limitations, and manual-review recommendations.
- Separate Mutation generation, safety, selection, confirmation, and execution reporting states.
- Opt-in repeated `scan --format` options, output directories, safe filenames, and no overwrites.
- Controlled reporting errors and offline report/CLI regression tests.

Reporting creates no Findings, vulnerability severities, AI summaries, or new security decisions.
Optional AI interpretations are produced separately by Phase 12 and passed into reporting.

### Phase 12 — AI assistance

Implemented originally as operation-focused assistance. Phase 31 extends its safe context and
structured output; the provider and optional behavior remain. AI-008 replaces the original
single-inference boundary with the bounded regeneration contract in Section 22.

Original deliverables:

- Opt-in `--ai`, after the complete deterministic SAFE/ACTIVE workflow and before reports.
- Fixed local Ollama adapter using installed `qwen3:8b`, originally one structured inference;
  now at most ten attempts after content validation failures, with one accepted interpretation.
- Explicit allowlisted context, maximum 20 operations and 12,000 serialized UTF-8 bytes.
- Strict typed output and supplied-operation reference validation across all sections.
- Separate AI interpretation/status models, with no Evidence or Findings.
- Ignored thinking/reasoning metadata and escaped, clearly labeled CLI/report presentation.
- Non-fatal connection, timeout, model-not-found, HTTP, and invalid-response handling.
- Offline privacy-canary, boundary, failure, reporting, and SAFE/ACTIVE regression tests.

AI cannot control the scanner. No installation/download automation, remote providers, generic
redaction, tool calls, feedback loops, or future-roadmap features are implemented.

### Phase 13 — CLI & Console UX Overhaul

Implemented:

- Root/scan help aliases, concise quick starts, and common scan options in root help.
- `-f` / `--format`: repeated, comma-separated, and mixed formats, trimming and stable deduplication.
- Controlled errors for empty/unknown formats and output directories without formats.
- `-o` / `--output` for directories; independent `-v` / `--verbose` for detailed console output.
- Compact default Rich summaries and detailed verbose output in a dedicated console presentation layer.
- Complete ACTIVE previews/selected batches and unchanged explicit selection/default-NO confirmation.
- Separate labeled AI subsections and grouped report paths, preserving existing result semantics.
- Offline CLI parsing, rendering, narrow-terminal, ACTIVE/AI, and report-equivalence regression tests.

No new dependencies, scanner requests, generation/execution behavior, scores, evidence, AI context,
AI validation, report semantics, or future-roadmap capabilities are introduced.

### Phase 13.1 — Execution Evidence & Console Presentation Polish

Implemented:

- Shared bounded human response formatting for attempted Queries and Mutations.
- Exact requests/variables and observed response details in Markdown and collapsible HTML.
- Verbose Query responses and default ACTIVE Mutation responses, preserving compact SAFE output.
- One 64 KiB human presentation limit, clear truncation/binary notices, and lossless canonical JSON.
- Central priority colors, grouped Mutation endpoints, and concise runtime-only Mutation summaries.
- Structured AI console tables with safe priority-term spans and consistent informational styling.
- Offline evidence, escaping, size-boundary, priority, grouping, AI immutability, and safety regressions.

No scanner, safety, execution, evidence, canonical JSON, AI context/validation/call-count, dependency,
or Phase 14+ changes are introduced.

### Phase 14 — Target HTTP Configuration & Authentication Support

Implemented:

- One immutable target HTTP settings value, mapped once from CLI plus built-in defaults.
- Repeated `-H` / `--header`, first-colon parsing, duplicate preservation, and controlled validation.
- User-supplied authentication throughout discovery, confirmation, introspection, Query and
  separately confirmed Mutation execution; one request context per scan.
- Explicit finite positive `--timeout` for all target stages, preserving omitted 8/10-second defaults.
- HTTP(S) `--proxy`, no environment proxies, and secure-default target TLS Boolean options.
- Central header merge/framing rules and same-origin/cross-origin redirect protection.
- Secret-free configuration presentation and unchanged evidence/report/AI allowlist boundaries.
- Offline propagation, redirect, transport, secret-canary, CLI, and Ollama-isolation tests.

No dependencies, credential preflights, authentication acquisition, retries, multiple identities,
configuration sources, authorization comparison, generic redaction, or Phase 15+ behavior added.

### Phase 15 — Named Authentication Contexts & Differential Authorization Review

Implemented:

- Repeatable `--auth-context LABEL[=NAME: VALUE]`, 2–3 opaque labels, ordered aggregation,
  and reuse of Phase 14 header parsing and validation.
- Independent immutable HTTP settings and complete SAFE pipelines per context, including
  isolated clients/cookie jars, common transport policy, and unchanged Query validation/limits.
- Pre-scan rejection of common headers, ACTIVE, and AI combined with named contexts.
- Local symmetric pairwise endpoint, introspection, Query/Mutation visibility, and Query outcome
  comparisons; explicit missing-data/non-equivalent-request limitations and source evidence IDs.
- Composed per-context results and conservative authorization review candidates, never Findings.
- Compact/verbose console summaries and deterministic JSON/Markdown/HTML reports, with no
  configuration values in result projections and Safety Notice last in human reports.
- Offline tests for isolation, redirects, cookies, secret canaries, failures, exact SAFE request
  equivalence, local-only comparison/reporting, and Windows console compatibility.
- A test-only loopback target and reproducible manual smoke with three contexts, six review
  candidates, 13 normal target requests, and zero Mutation requests.

No dependencies, AI differential interpretation, hierarchy inference, automatic authentication,
BOLA/IDOR automation, variable substitution, business-data comparison, or Phase 16+ behavior added.

### Phase 16 — Deterministic GraphQL Security Analysis

Implemented as a local stage in `generate_analyzed_queries`, after retained Phase 6/7 data exists
and before the unchanged generation loop. `QueryGenerationScanResult.security_review` composes
a `GraphQLSecurityReviewResult` with immutable candidates, limitations, and analyzed endpoints.
`application.security_review` coordinates retained schemas and schema-evidence references;
`rules.security_review` and `rules.schema_graph` consume project-owned metadata only. Neither
analysis module depends on HTTPX, Rich, Typer, Jinja2, or Ollama. No new Evidence or Finding type
is created. Schema artifact IDs remain source references; related `OperationAnalysis` preserves
its existing priority, categories, score, and matches without modification.

Implemented candidates and conservative rules:

- `FILE_UPLOAD_SURFACE`: exact custom scalar `Upload`; one Mutation candidate when reachable
  directly or through input objects, otherwise one declaration-only candidate. String filenames
  or upload terminology alone do not qualify; runtime support remains unverified.
- `FEDERATION_SURFACE`: `_service` returning an object `_Service` with `sdl: String`, or a list
  `_entities(representations: [_Any])` returning union `_Entity` with scalar `_Any`. Coherent
  structures qualify, not arbitrary underscore names. No vendor inference or new probes.
- `SUBSCRIPTION_SURFACE`: a retained Subscription root with exposed fields. No WebSockets or
  subscription requests are introduced.
- `OBJECT_LOOKUP_REVIEW`: top-level Query returns object/interface/union (possibly list-wrapped),
  with an argument typed `ID` and normalized final identifier token `id` or `ids`. No substring
  matching, guessed identifier scalar semantics, ID changes, ownership inference or exploitation.
- `LIST_BOUNDING_REVIEW`: top-level Query returns a composite list directly or through one
  high-signal wrapper level, with no obvious quantity control in its schema inputs. A wrapper
  qualifies through an exact normalized direct list-field name (`data`, `items`, `nodes`, `edges`,
  `results`, `records`, `entries`) OR a normalized type suffix (`Page`, `Connection`, `Collection`,
  `Results`, `ResultSet`). List elements must be objects, interfaces or unions. There is no
  arbitrary substring matching, deeper output traversal, scalar-list detection or generic
  incidental-list rule (for example, `User.roles` alone does not qualify).
  Quantity names are exactly normalized `first`, `last`, `limit`, `take`, `size`, `pageSize`,
  `perPage`, and `maxResults`, including snake-case equivalents. Position/filter/sort names
  (`page`, `offset`, `after`, `before`, `cursor`, `search`, `filter`, `sort`) alone do not qualify.
  Inspect root arguments first, then input objects breadth-first at up to three levels, counting
  the root argument's object as level one. Visit each type once at its shortest depth, with the
  existing 512-type/4,096-relationship budgets. Optional/defaulted inputs count as exposed controls;
  cycles terminate, and bounds beyond the depth limit are not inferred. One candidate per root
  Query retains up to three collection paths/element types in sorted field order and the count of
  additional qualifying fields. No candidate is created when an obvious bound is found.
  Generated Queries normally omit optional arguments, except recognized quantity bounds. Phase 16 inspects schema arguments rather than
  generated documents when determining whether an obvious bounding mechanism exists.
  Pagination/bounding arguments are schema signals only; presence does not prove runtime
  enforcement, and absence does not prove unlimited results. Runtime response sizes are never input.
- `RECURSIVE_GRAPH_REVIEW`: Query-reachable output cycle containing a list-valued composite
  edge. Object/interface fields and abstract possible-type relationships are represented. One
  deterministic cycle witness per strongly connected component avoids equivalent-path noise.
- `FLEXIBLE_SCALAR_INPUT_REVIEW`: exact `JSON`, `JSONObject`, `Any`, or `Map` used directly or
  indirectly as Query/Mutation input. Other custom scalars and output-only uses do not qualify.
- `COMPLEX_INPUT_REVIEW`: reachable recursive input-object relationships, or more than four
  required input objects starting at a required root argument. Defaults/optional edges break
  required chains; ordinary nesting alone does not qualify. One candidate per root operation.
- `DEPRECATED_SECURITY_RELEVANT_OPERATION`: deprecated root Query/Mutation with existing
  non-zero Phase 7 interest. Retains deprecation reason; no new score or priority.

Each input/output graph admits at most 512 relevant types and inspects at most 4,096 relationships
(including leaf fields). Truncation records a partial-analysis limitation. Graph construction and
iterative strongly connected component passes avoid recursive Python traversal and exponential
path enumeration. Breadth-first witnesses visit each type once; required-depth states are capped
at five input objects. Scalar paths retain the first deterministic witness per scalar and operation.
Candidate identity is type/endpoint/subject, ordered by enum declaration rank (the list above),
then exact endpoint and subject. Sets never determine output ordering. No parsed schema produces
an explicit unassessed result, not an empty-schema or absence-of-risk conclusion.

SAFE/ACTIVE and named-context scans retain identical generation, request order/counts, validation,
execution limits and classifications. Phase 15 compares the same original observations, without
new pairwise candidate-set comparisons. AI allowlisting and single-context inference counts are
unchanged; differential AI remains unsupported. Phase 16 adds zero HTTP requests and zero GraphQL
operations. It does not generate payloads, test IDOR/BOLA, perform cost/depth/DoS attacks, upload
files, execute subscriptions, or add federation/subgraph probes.

Console adds **GraphQL Security Review** for observed candidates/partial analysis, bounded to ten
rows by default, with supporting facts and manual guidance in verbose output. Canonical JSON adds
`graphql_security_review` to each existing scan report (additive schema version 1). Human reports
use shared projections, bounded supporting facts and collapsed HTML source references; named
contexts retain their own review sections. Safety Notice remains final. Review candidates are
not vulnerabilities; schema absence of a control is not proof of absent runtime enforcement.

`tests/fixtures/phase16_schema.graphql` and the metadata-only command
`uv run python tests/fixtures/phase16_smoke.py --output ./reports/phase16-smoke` demonstrate all
nine types with no target requests, no executed operations, and JSON/Markdown/HTML output.
Offline tests also compare complete SAFE/ACTIVE request sequences with local review omitted,
verify immutable evidence/Phase 7/AI input, and retain all Phase 14/15 regression checks.
Phase 16 itself adds no runtime requests or dependencies.

#### Object Lookup follow-up guidance (presentation enhancement)

This is a Phase 16 UX/integration refinement, not a new roadmap phase. The pure
`presentation/object_lookup.py` projection combines existing OBJECT_LOOKUP_REVIEW candidates
with retained ParsedSchema objects. It calls `graphql.object_authorization.object_fields`, the
same structural gate used by both Phase 20 and Phase 22 through `build_object_query`. No separate
compatibility algorithm, network call, Query generation, execution or Evidence is introduced.

Each root argument is checked through that gate. Exactly one accepted argument yields a hint;
zero accepted arguments or multiple equally eligible arguments omit guidance rather than guess.
Runtime callers still explicitly choose their argument and their eligibility is unchanged.
Compatibility describes structure only: later runtime identifiers, artifact validation, context
configuration and consent remain necessary. Sequential compatibility is valid because both
current capabilities use this same gate, not because object authorization implies it in general.

The projection preserves endpoint, root/argument and rendered types, capability-named compatibility
fields and literal templates `operation:argument=<ID>`, `<CONTEXT>:operation:argument=<ID>` and
`operation:argument=<NUMERIC_ID>`. No Phase 8 value or response data is consulted. Neither valid
IDs nor numeric/sequential identity semantics, object ownership or intended policy are inferred.

Compact console output remains unchanged. Verbose review shows Suggested follow-up with short
CLI fragments and a reminder to supply known identifiers. Markdown/HTML share the same projection
and templates. Report schema version 1 gains optional `object_lookup_follow_up` metadata, omitted
when empty; named-context reports derive it separately for each retained schema. The original
candidate objects, ordering, scores, facts, evidence references and canonical review data remain
unchanged. Safety Notice stays final once; AIContext and inference counts remain unchanged.

Human terminology deliberately uses **Object authorization**, **Differential object authorization**,
**Authorization policy validation**, and **Sequential object discovery**, never roadmap numbers.
Legacy stage labels in related human notices/reasons are translated only at presentation boundaries;
canonical retained results/evidence keep their original text. README usage follows capability names;
architecture/developer history may continue using phase numbers. No Phase 23+ behavior is added.

### Phase 17 — Controlled GraphQL Multiplicity Validation

Implemented as a separate ACTIVE-only stage after ordinary Phase 9 Queries and before the
unchanged Phase 10 Mutation interaction. SAFE and ACTIVE without explicit selection/confirmation
send no Phase 17 requests. Non-interactive scans may show previews but cannot select or confirm.
Named HTTP contexts do not enter multiplicity analysis, including the separate Phase 25 exception.

`application/multiplicity.py` composes the retained safe scan with local previews, selects one
representative attempted valid Query per endpoint (SUCCESS first, then retained Phase 7 order),
and coordinates sequential requests through the existing `HttpClient`. No new interest scoring
is introduced. Missing eligible Queries produce structured limitations.

`graphql/multiplicity.py` reuses Phase 9 structural/name-only safety validation and graphql-core
ASTs. It rejects ambiguous existing aliases, named operations and extra definitions. Alias
generation constructs three copies of the exact top-level field as `gqlsleuthAlias1` through
`gqlsleuthAlias3`, preserving arguments, directives, nested selections and variable definitions.
AST changes use constructor-based replacement and rebuild changed ancestors, supporting both
mutable 3.2 nodes and frozen 3.3 nodes without post-construction assignments.
Batching sends two exact existing Query/variables objects in one JSON array. Neither operation
regenerates inputs, removes bounds, changes business values, or increases nested selection depth.
The central HTTP model already supports top-level JSON arrays; transport settings and redirect
credential protection remain unchanged.

Hard constants are `ALIAS_COUNT=3`, `BATCH_SIZE=2`, and `MAX_PHASE17_REQUESTS=2`. The execution
service independently checks ACTIVE, selected indices, strict `confirmed is True`, exact candidate
identity against locally rebuilt previews, and at most one attempt per type across all endpoints.
Duplicate selected indices are deduplicated; excess requests are skipped deterministically. There
are no retries, concurrency, count options, threshold searches or Mutation probes. CLI interaction
uses explicit comma-separated indices, Enter for none, and one final default-NO batch confirmation
separate from the existing Mutation batch confirmation.

Immutable project-owned preview, decision, observation and validation models live in
`domain/multiplicity.py`. Decisions distinguish NOT_SELECTED, DECLINED, MODE_DISABLED,
INVALID_ARTIFACT, SKIPPED_LIMIT and EXECUTED. Observations distinguish ACCEPTED, REJECTED,
INDETERMINATE and NETWORK_FAILURE. Alias acceptance requires a successful GraphQL-shaped data
object containing all three alias keys. Batch acceptance requires exactly two GraphQL-shaped
objects in a successful HTTP array response, allowing per-entry GraphQL errors. Explicit
shape-related rejection messages establish REJECTED; generic errors or incomplete shapes are
INDETERMINATE. No business response values are compared. Normal Phase 9/10 object-response
classification remains unchanged.

Every attempted request creates `GRAPHQL_BEHAVIOR_PROBE` evidence: ACTIVE mode, representative
operation, probe type/count, timestamp, POST, exact document/variables/JSON request, response status,
headers/bytes/duration, normalized error and observation. No unexecuted decision creates evidence.
`ActiveExecutionScanResult.multiplicity` retains the new result without duplicating the safe scan;
its evidence property preserves safe, probe and Mutation evidence in stage order.

Console previews/results use neutral headings and cyan references. An additive `multiplicity`
report field follows report schema version 1's optional-field convention, absent when irrelevant.
Markdown/HTML show Controlled GraphQL Multiplicity Validation and reuse bounded response display;
Safety Notice remains final. Evidence is canonical and lossless in JSON. These observations are
not Findings or vulnerability claims and cannot establish higher limits or global resolver policy.
Phase 31 projects only safe probe types/counts/outcomes into the existing bounded AI stage. Phase
16 remains solely schema-derived.

`tests/fixtures/phase17_target.py` is a loopback-only development target sharing deterministic
accepted/rejected/ambiguous handlers with offline MockTransport tests. Its `--smoke` exercises
real local HTTP and CLI confirmation with exactly two probes per run and no Mutations. No public
target is required for testing or CI, and no runtime dependency was added.

Phase 18 adds the separate bounded depth check below. General cost/complexity analysis remains
future work. Separate bounded rate, upload, federation and Subscription capabilities are documented
in Phases 27–30; none are part of these multiplicity probes.

### Phase 18 — Controlled Query Depth Validation

Implemented as an independent ACTIVE stage: Phase 9 → Phase 17 → Phase 18 → Phase 10 Mutation
interaction. Each active stage has separate selections, default-NO confirmations, results and
budgets. SAFE, unselected, declined and non-interactive scans issue no Phase 18 requests. Named
contexts do not enter depth validation. No public target is needed for development or acceptance.

`application/query_depth.py` composes a retained safe scan with immutable previews. Preparation
is local: recover the same typed cycle witnesses using the existing Phase 16 `schema_graph`
helpers, requiring a matching retained RECURSIVE_GRAPH_REVIEW subject and cycle fact. No second
recursion detector is introduced and Phase 16 candidate semantics remain unchanged. Per endpoint,
choose at most one attempted representative in retained Query order, preferring SUCCESS, with a
structurally valid GRAPHQL_ERROR attempt as a conservative fallback. Unsupported schemas, missing
retained introspection, missing attempts and unsafe paths become structured limitations.

`graphql/query_depth.py` parses and validates the baseline, rotates one retained cycle to its
closest reachable entry, and extends only that path using graphql-core AST nodes. It keeps the
original root, arguments, variables, semantic placeholders and collection bounds intact, and
ends with `__typename`. The validated native schema is rebuilt locally from already-retained
introspection via the shared Phase 6 loader; no native objects enter domain models or reports.
Phase 8's existing bound-generation helper is exposed for reuse without changing its algorithm.
New optional bounds must be a minimal input-object path ending in integer 1, without unrelated
inputs or adjustment notes. Existing bound values are never changed. Required nested business
arguments, deprecated/unsafe field names, unsupported abstract edges and new unbounded composite
lists decline generation. No HTTP occurs during preparation.

Internal constants are `MAX_PHASE18_REQUESTS=1`, `MAX_LIST_EDGES=1`, and
`MAX_CONSTRUCTED_SELECTION_DEPTH=6`. Selection depth counts every root-to-leaf field node,
including the terminal scalar/`__typename`. This is GQLSleuth's metric, not a claim about a server
framework's depth metric. The list budget conservatively counts the entire constructed document,
including a list root, and distinguishes nested list wrappers from non-null wrappers. One cycle
is traversed once: no repeated fan-out, added collection branches, progressive-depth search,
threshold discovery, retries, batching, aliases or concurrency. No additional baseline is sent.

Before any request, the application rebuilds candidates and independently verifies ACTIVE mode,
explicit valid indices, `confirmed is True`, exact candidate/source/variables/path identity and
all AST bounds. Duplicate indices are deduplicated. Selections execute in retained order, and
only one attempted request (including transport failures) consumes the separate global Phase 18
budget; remaining eligible selections are SKIPPED_LIMIT. The existing synchronous HttpClient
retains target headers, timeouts, proxy/TLS, trust_env=False, redirect protection and response
limits. No HTTP or Mutation execution logic changes are introduced.

`domain/query_depth.py` contains preview, decision, observation, execution and aggregate models.
Decisions distinguish NOT_SELECTED, DECLINED, MODE_DISABLED, INVALID_ARTIFACT, SKIPPED_LIMIT and
EXECUTED. ACCEPTED requires successful GraphQL-shaped data containing the expected root key.
REJECTED requires explicit normalized depth/complexity/query-cost rule language and no partial
data. Generic validation/business/HTTP errors and malformed responses are INDETERMINATE;
normalized transport failures are NETWORK_FAILURE. Neither observation establishes a target-wide
policy, vulnerability, absence of controls or resource-exhaustion risk. No response business
values, durations or thresholds are compared.

Only attempts produce typed GRAPHQL_BEHAVIOR_PROBE evidence with probe type
`controlled_query_depth`: ACTIVE mode, source evidence IDs, representative operation, baseline
outcome/depth, constructed depth/path/list count, exact Query/variables, POST, timestamp,
response status/headers/bytes/duration, normalized error and observation.
`ActiveExecutionScanResult.query_depth` composes this result; all previous evidence is preserved
in workflow order. JSON schema version 1 gains an optional `query_depth` field (omitted when
absent), preserving exact bytes through the existing serializer. Markdown/HTML add Controlled
Query Depth Validation and reuse bounded human response rendering only for attempts. Safety
Notice is still the final section exactly once. Console previews use neutral headings and cyan
references; verbose results include bounded responses. No Findings are created.

Phase 31 projects only safe depth numbers/outcomes into the existing bounded AI stage. Phase 9,
Mutation controls and the Phase 17 two-request budget
remain independent. `tests/fixtures/phase18_target.py --smoke` provides deterministic loopback
accepted/rejected/indeterminate and unselected runs; MockTransport covers network failure and
request isolation. No dependencies were added in Phase 18. General cost analysis remains
unimplemented; bounded rate, upload, federation and Subscription capabilities are separate Phases 27–30.
Phase 19's separate SAFE named-context
workflow is described below.

### Phase 19 — Nested Authorization Review

Implemented as an explicit `--nested-auth-review` extension to the SAFE named-context workflow:
independent Phase 15 scans → unchanged Phase 15 pair comparisons → optional nested review →
differential reports. It does not follow Phase 18 at runtime. The flag requires 2–3 named contexts
and preserves all existing pre-network rejection of ACTIVE, common headers and differential AI.
No flag means the previous request sequence, comparisons, evidence and serialized fields remain
unchanged. The flag itself opts in; no interactive prompts are added.

`application/nested_authorization.py` consumes retained per-context SAFE results. Runtime paths
require the root in every schema, attempted SUCCESS baselines everywhere, structurally equivalent
generated documents and type-sensitive identical variables. It sends no new baseline. Candidate
preparation and pairwise comparison perform zero HTTP. Missing schemas or unsuccessful/different
baselines produce limitations; missing introspection never implies absent nested fields.

`graphql/nested_authorization.py` performs deterministic breadth-first inspection of project-owned
Phase 6 output types. A path must include a composite relationship before its terminal scalar/enum.
The small `match_output_field` API reuses Phase 7's existing tokenizer, OUTPUT applicability,
keyword matching and bundled rules without changing root scores/priorities or allowing input-only
rules on output. Candidate ordering is root Phase 7 priority rank, strongest applicable output-rule
weight, endpoint, root name and nested path. Traversal avoids revisiting a type within a path,
stops at constructed depth five, and shares the 4,096-relationship work cap; skipped paths are
recorded. Abstract type resolution is deliberately unsupported rather than guessed.

`graphql/selection_paths.py` extracts the existing Phase 18 AST path extension and structural
helpers without changing its six-level wrapper API or behavior. Phase 19 uses the same extension,
Phase 9 Query validation and Phase 8 quantity-bound helper. One Query is constructed once from
compatible retained data and validated against every context's retained native schema. Coerced
inputs, including input defaults, must agree. Root arguments, exact variables, placeholders and
existing selections/bounds remain intact; only the selected path is added. Required nested
business inputs, deprecated/unsafe names, aliases, fragments, multiple roots and unbounded new
lists are rejected. A new optional bound must be a minimal single input path ending at integer 1,
without unrelated optional inputs. No IDs are learned or substituted.

Hard bounds are `MAX_PHASE19_CANDIDATES=3` globally, `MAX_NESTED_AUTH_SELECTION_DEPTH=5`,
`MAX_NESTED_AUTH_LIST_EDGES=1` across the complete document, and `MAX_PHASE19_REQUESTS=9`.
Each candidate/context attempt is revalidated against locally rebuilt candidates, strict explicit
enablement, SAFE source mode, context identity/count/order, exact document/variables and all
structural bounds. Execution is candidate order then context input order. Every attempt uses a
fresh HttpClient/session/cookie jar with independently validated context settings and unchanged
Phase 14 timeout/TLS/proxy/redirect/header policy. Transport failures count and do not cancel later
contexts. No retries, concurrency, fallback values, response-derived requests or new baseline.

Immutable `domain/nested_authorization.py` models retain candidate paths, matched rules, source
references, exact documents/variables, attempted state, per-context outcomes, pair reviews and
limitations. RETURNED means a non-null terminal occurrence was reached, respecting JSON presence
semantics rather than truthiness. Empty parent collections and null terminals are INDETERMINATE.
EXPLICIT_DENIAL requires HTTP 401/403 or exact normalized authorization codes/phrases applicable
to the tested path (numeric list indices are removed for structural matching). Unrelated error
paths, generic errors and ambiguous partial data are INDETERMINATE. NETWORK_FAILURE preserves
normalized transport state. Human reasons do not echo raw server messages.

Local comparison uses outcome enums and source IDs only. RETURNED ↔ EXPLICIT_DENIAL produces
NESTED_ACCESS_DIFFERENCE. Other outcome combinations never imply an authorization weakness.
Compatible missing nested paths may produce NESTED_FIELD_VISIBILITY_DIFFERENCE without requests,
linked to existing schema evidence. Contexts are symmetric opaque labels. No returned scalar
values, IDs, list sizes, hashes or ownership assumptions enter comparison logic. All candidates
require manual validation against intended policy and are not Findings.

Only attempted requests produce SAFE `NESTED_AUTHORIZATION_PROBE` evidence with context label,
root/path/rules/categories, timestamp, exact Query/variables, POST, response status/headers/bytes,
duration, normalized transport error and outcome. No outgoing authentication headers, proxy
credentials or settings objects are stored. The additive optional `nested_authorization_review`
field on DifferentialScanResult and DifferentialReportContext follows schema version 1, omitted
when disabled. JSON retains exact response evidence; console/Markdown/HTML present structural
outcomes and never raw business responses from these probes. Safety Notice remains final once.

The loopback-only `tests/fixtures/phase19_target.py` provides successful common baselines, returned,
explicitly forbidden, null/empty-list and nested-visibility cases using fake headers. Its smoke
compares opt-in and ordinary request sequences and validates all report formats. Offline tests
cover transport failure, canaries, client/cookie isolation, redirect scope, candidate tampering,
exact input preservation and prior-phase regressions. No dependencies, differential AI, Mutation
execution, role hierarchy, ownership inference, object substitution, ID enumeration or Phase 20+
functionality are introduced. Phases 16/17/18 and existing single-context AI remain independent.

### Phase 20 ? Controlled Object Authorization Validation

Implemented as a separate opt-in SAFE stage, never as a Phase 17/18 ACTIVE probe:

- Single SAFE scan ? Phase 16 local analysis ? optional object review ? optional existing AI ? reports.
- Named SAFE scans ? Phase 15 comparison ? optional Phase 19 ? optional object review ? reports.

`--object-auth-review` requires repeated `--object-auth-case` values. Anonymous-only syntax is
`OPERATION:ARGUMENT=VALUE`, with no named contexts or common headers. Exactly one bare context is
also accepted only through the Phase 20 entry point; ordinary Phase 15 cardinality remains 2?3.
Differential syntax requires `DECLARED_CONTEXT:OPERATION:ARGUMENT=VALUE` for 2?3 named contexts.
That label is an operator declaration of expected legitimate access, not discovered ownership.
Context names are opaque; only a safe `has_supplied_context_headers` Boolean describes supplied
material. Bare labels never imply server policy, and no anonymous context is added automatically.

Examples (only authorized targets and exact known IDs):

```bash
gqlsleuth scan https://example.com/graphql --object-auth-review --object-auth-case "order:id=123"
gqlsleuth scan https://example.com/graphql --auth-context public --object-auth-review --object-auth-case "order:id=123"
gqlsleuth scan https://example.com/graphql --auth-context "clienteA=Authorization: Bearer TOKEN_A" --auth-context "clienteB=Cookie: session=TOKEN_B" --auth-context public --object-auth-review --object-auth-case "clienteA:order:id=123"
```

`domain/object_authorization.py` owns frozen cases/probes/executions/candidates, outcome enums and
hard limits: `MAX_PHASE20_CASES=3`, `MAX_PHASE20_CONTEXTS=3`, `MAX_PHASE20_REQUESTS=9`. Anonymous-only
maximum is three requests. Parsing partitions on the first `=` before splitting the left side;
values remain textual, non-empty, at most 256 UTF-8 bytes, without unsafe controls. Exact duplicates
are deduplicated in first-seen order. Invalid input errors identify the argument index without
echoing IDs. CLI and application independently validate operating forms and limits before HTTP.
ACTIVE, common headers and missing flag/case combinations are rejected. Existing named-context AI
restrictions remain. Phase 31 allows safe single-context object outcome facts in AI without IDs.

`application/object_authorization.py` composes existing SAFE/DifferentialScanResult instances with
an optional `object_authorization_review`; it does not implement another scanner. Preparation is
local and requires a retained OBJECT_LOOKUP_REVIEW source, the exact Query root/argument, direct
ID or ID! input, one concrete non-list object, and direct scalar id:ID/ID! output. Nested ID inputs,
ID lists, abstract output resolution, unsafe Query names and alternate identity fields are skipped.
Missing/incompatible schemas and ambiguous endpoints produce structured limitations. An artifact
at the exact normalized target URL is preferred; otherwise one unambiguous artifact is required.
No Phase 9 placeholder SUCCESS is required; unsuccessful/null synthetic IDs are not evidence about
operator-supplied objects. Phase 16 detection, rankings and zero-request semantics are unchanged.

`graphql/object_authorization.py` builds the Query once using graphql-core AST nodes. It resolves
the selected root argument's actual variable name and changes only that value. Shared variable
uses are rejected to avoid changing unrelated inputs. Literal/omitted optional IDs receive one
deterministic collision-free variable with the schema ID type. Existing inputs, bounds, selections
and directives remain; only a missing direct id selection may be appended. Conditional identity
fields are unsupported. Final documents must validate locally against every participating schema,
including compatible effective coerced inputs, with exactly one anonymous Query/root, no aliases,
fragments, unexpected definitions or unsafe fields. No operationName is sent.

Anonymous-only execution makes one POST per eligible case. Differential execution first attempts
the operator-declared context; only TARGET_RETURNED permits remaining contexts in their original
order. The exact same Query and variables are reused. Owner denial/ambiguity/transport failure
records skipped outcomes and a limitation, never an ownership claim. Later non-owner failures do
not prevent remaining contexts. Every attempt rebuilds/compares the canonical probe, rechecks
SAFE inputs, explicit enablement, exact variables/case identity and the independent hard budget.
Clients/cookie jars are fresh per request, with immutable independent Phase 14 settings, existing
TLS/proxy/timeouts/trust_env=False and same-/cross-origin header protections. No retries or fallbacks.

TARGET_RETURNED requires a GraphQL data object with the tested root object and direct id matching
the supplied text. Only strings and integers (decimal text) qualify; Boolean, float, null, missing
or mismatched IDs are indeterminate. No whitespace, leading-zero, case or Unicode normalization.
The unchanged Phase 19 exact code/phrase/path denial helper is extracted into
`graphql/authorization_response.py`. HTTP 401/403 or unambiguous applicable authorization errors
produce EXPLICIT_DENIAL; generic errors, 404, malformed responses and ambiguous partial data remain
INDETERMINATE. Normalized transport errors are NETWORK_FAILURE. No unrelated business values,
list lengths, response sizes/hashes, roles or ownership claims enter classification.

Only confirmed matching access creates UNAUTHENTICATED_OBJECT_ACCESS for a context without supplied
headers, or CROSS_CONTEXT_OBJECT_ACCESS for an additional header-bearing context after the declared
context returns the object. Supplied material does not prove authentication. Candidates require
manual validation against intended policy; they are not Findings, BOLA/IDOR or vulnerability proof.
Denial does not establish global protection. The sole business-value comparison is returned root ID
against the exact operator input. Cases are never derived from responses, Phase 9/19 evidence or
other cases: no ID discovery, harvesting, enumeration, increment/decrement, randomization, UUID
mutation, automatic swapping, nested ID substitution, tenant/role/ownership inference or threshold
search. No Mutation, Subscription, alias, batching, concurrency, AI extension or Phase 21+ behavior.

Actual attempts alone create SAFE OBJECT_AUTHORIZATION_PROBE evidence with context labels, safe
supplied-material metadata, operator declarations, exact ID/Query/variables, source IDs, timestamp,
POST, response status/headers/bytes/duration, normalized error and identity/outcome state. Outgoing
authentication settings are not stored. Raw target responses remain potentially sensitive canonical
evidence. Optional report fields are omitted when disabled, preserving existing JSON semantics.
Human reports add Controlled Object Authorization Validation after nested review when present,
without dumping business response bodies. Safety Notice remains final exactly once. Phase 31
adds safe single-context operation/argument/outcome facts, never object IDs or business responses.

`tests/fixtures/phase20_target.py --smoke` provides anonymous returns/denials, shared exact objects,
enforced policy, owner-null short circuit, mismatched IDs and unrelated varying business data on
loopback only. Offline tests cover parsing, AST identity, compatibility, tampering, isolation,
redirects, lossless evidence, report privacy and separate Phase 19/20 request budgets. No dependency
is added. The default-off path retains previous scanner, request, evidence and presentation behavior.

### Phase 21 — Explicit Authorization Policy Validation

Implemented as an opt-in **local-only** stage over retained Phase 20 outcomes:

- Anonymous: normal SAFE scan → Phase 16 → optional Phase 20 → optional Phase 21 → reports.
- Named: independent SAFE scans → Phase 15 → optional Phase 19 → optional Phase 20 →
  optional Phase 21 local evaluation → reports.

**Phase 21 target request count = 0.** It creates no operations, retries or Evidence objects,
does not rerun Phase 20, and never changes/discovers identifiers. The exact target request
sequence remains identical with and without policy evaluation for identical Phase 20 inputs.
Phase 19/20 budgets and all Phase 20 classifications, candidates and source evidence stay intact.

`--auth-policy-review` requires `--object-auth-review` plus at least one repeated `--expect-deny`.
Anonymous syntax is `CASE_INDEX`; named syntax is `CASE_INDEX:CONTEXT_LABEL`. A sole bare context
also accepts the unambiguous compact index. Zero-context mode rejects explicit label syntax.
References use Phase 20's normalized 1-based case order, including existing duplicate-case
normalization, and exact case-sensitive Phase 15 labels. They do not repeat object identifiers.

```bash
gqlsleuth scan https://example.com/graphql --object-auth-review --object-auth-case "order:id=123" --auth-policy-review --expect-deny "1"
gqlsleuth scan https://example.com/graphql --auth-context "clienteA=Authorization: Bearer TOKEN_A" --auth-context "clienteB=Cookie: session=TOKEN_B" --object-auth-review --object-auth-case "clienteA:order:id=123" --auth-policy-review --expect-deny "1:clienteB"
```

`domain/authorization_policy.py` owns frozen assertion, evaluation, violation and aggregate models
and input normalization. Assertions record stable index, case reference, target context, explicit
implicit-anonymous metadata, expected DENY and OPERATOR_SUPPLIED provenance. The hard ceiling is
`MAX_PHASE21_ASSERTIONS=9`; duplicates are rejected, including equivalent decimal spellings or
compact/explicit sole-context references. Zero/negative/nondecimal indices, ranges, wildcards,
comma-packed lists, missing cases/contexts, absent required flags and DENY against the same case's
operator-declared authorized context fail before scanning. Errors never echo raw supplied values.

`application/authorization_policy.py` is a pure evaluator with only standard-library and domain
dependencies. It independently checks explicit Phase 20/21 enablement, SAFE mode, typed DENY and
OPERATOR_SUPPLIED fields, limits, normalized case/assertion identity and contradiction rules.
For each assertion it verifies retained probe/context identity, execution accounting, unique
Phase 20 evidence association, SAFE evidence type, exact case/operation/identifier, request
association and normalized outcome agreement. Differential attempts also require a valid retained
declared-context TARGET_RETURNED baseline. Missing/inconsistent retained sources produce controlled
UNRESOLVED limitations without fabricated outcomes or requests. It does not read raw response
bodies, recalculate authorization denial, regenerate documents or compare business values.

The complete local outcome matrix is:

- DENY + TARGET_RETURNED: VIOLATED, with AUTHORIZATION_POLICY_VIOLATION.
- DENY + EXPLICIT_DENIAL: SATISFIED for that exact object/context/request only.
- DENY + INDETERMINATE or NETWORK_FAILURE: UNRESOLVED.
- DENY + unattempted context (including owner short-circuit): UNRESOLVED, no evidence reference.
- Missing/inconsistent source: UNRESOLVED with a limitation, never a new target request.

Violations compose the evaluation's case identity, target context, expected policy, observed
outcome, source IDs and deterministic wording. Their precise meaning is that observed access
contradicts **operator-supplied DENY policy**, whose correctness is not independently established.
Phase 20 CROSS_CONTEXT_OBJECT_ACCESS/UNAUTHENTICATED_OBJECT_ACCESS results are preserved alongside
the stronger explicit-policy result. Neither violations nor satisfaction introduce vulnerability
Findings, taxonomy, severity, CVSS/CWE, BOLA/IDOR confirmation or global enforcement conclusions.
No ownership, privilege order, role, tenant or intended-policy inference occurs.

SAFE and differential results/report contexts gain optional `authorization_policy_validation`,
omitted from canonical JSON when disabled. Existing evidence properties remain unchanged. Policy
JSON retains references rather than copying Phase 20 response bytes. Console and shared human
report presentation add Authorization Policy Validation immediately after object review; reports
keep Safety Notice final exactly once. Authentication values/configuration and raw business bodies
are absent from policy projections. Phase 31 projects single-context policy enums/provenance
without identifiers. Named-context AI stays unsupported; the same bounded AI stage is reused. The disabled
path retains previous behavior.

`tests/fixtures/phase21_smoke.py` reuses the existing Phase 20 loopback server. Offline tests and
local smoke compare exact request sequences for anonymous, single bare, two/three named contexts,
owner short-circuit and combined Phase 19/20/21. They cover the outcome matrix, source tampering,
duplicate/owner assertions, privacy, raw-body independence and all report formats. No dependency
is added. ALLOW, policy files/DSLs, role/tenant matrices, nested-path or Mutation policies,
enumeration/harvesting and automatic remediation remain outside Phase 21. Phase 22 is independent;
it never creates Phase 20 cases or Phase 21 assertions automatically.

### Phase 22 — Bounded Sequential Object Discovery

Implemented as a separate, default-off, read-only ACTIVE stage:

`Phase 9 → Phase 17 → Phase 18 → optional Phase 22 → optional Phase 23 → Phase 10 Mutations → optional AI/reports`.

CLI requires `--mode active --idor-discovery` and one or two repeated
`--idor-seed OPERATION:ARGUMENT=VALUE` entries. Names are GraphQL identifiers. Parsing splits on
the first `=`, with exactly two colon components on the left and the complete remainder as the
value. Only canonical unsigned ASCII decimals `0` or `[1-9][0-9]*`, in `0..2^63-1`, are accepted.
This range is below the 64-byte input ceiling. Whitespace is never trimmed; signs, leading zeroes,
controls, UUIDs, encoded/prefixed IDs, decimals and overflow fail before scanning with indexed
errors that do not echo values. Original seed order is preserved; no configurable range or radius.

```bash
gqlsleuth scan https://example.com/graphql --mode active --idor-discovery --idor-seed "order:id=123"
gqlsleuth scan https://example.com/graphql --mode active -H "Authorization: Bearer TOKEN" --idor-discovery --idor-seed "order:id=123"
```

`domain/sequential_discovery.py` contains frozen seed, prepared probe, execution, candidate and
aggregate models, plus dedicated ACTIVE `SequentialDiscoveryEvidence`. Hard constants are
`MAX_PHASE22_SEEDS=2`, `MAX_PHASE22_NEIGHBORS_PER_SEED=2`, `MAX_PHASE22_REQUESTS=6`,
`MAX_PHASE22_IDENTIFIER=2**63-1`, and `PHASE22_OFFSETS=(-1, 1)`. Numeric boundaries omit invalid
neighbors without wraparound: zero plans only `0,1`, the maximum only `max,max-1`.

`application/sequential_discovery.py` prepares locally from retained Phase 8/schema/Phase 16
data. Shared `application/object_lookup.py` selects the exact target artifact or one unambiguous
endpoint and its OBJECT_LOOKUP_REVIEW source, preserving Phase 20 selection semantics.
The existing pure `graphql/object_authorization.py` helpers supply structural eligibility,
AST substitution, schema/input validation and response classification. No Phase 20 scan is run
or result manufactured; only its pure helper input shape is adapted internally.

Eligibility requires one safe Query root, the requested direct ID/ID! argument, a concrete
non-list object and direct output id:ID/ID!. ID lists, nested inputs, custom scalars, abstract
type guessing, Mutation/Subscription roots and missing identity fields produce limitations.
The actual argument-to-variable mapping is recovered from the AST. Other variables, arguments,
directives, selections, placeholders and bounds remain unchanged; an omitted ID input or direct
id selection may be added by the existing helper. All variants validate locally, with one
anonymous Query/root and no aliases, fragments, batching or unexpected definitions. Preparation
sends zero requests; SAFE/disabled callers derive no adjacent identifiers.

Console previews show operator seed, root/argument, baseline and generated IDs, offsets and
maximum planned requests. ONE separate `Execute bounded sequential object discovery? [y/N]`
confirmation is required. Non-interactive runs retain previews but send zero Phase 22 requests.
Phase 17/18 and Mutation consent/budgets are independent. Declining or a normalized failure in
this stage does not cancel later Mutation interaction.

For each seed, the baseline runs first. Only TARGET_RETURNED permits seed−1 then seed+1; denial,
ambiguity or network failure skips neighbors with structured reasons and no HTTP evidence. A
neighbor failure does not cancel the other neighbor or a later seed. Every request independently
rebuilds the complete local plan and checks strict ACTIVE enablement/confirmation, typed seed
identity/count/range, exact offset/origin, endpoint/root/schema/AST/variable mapping and budget.
Caller-mutated/reordered/duplicated previews cannot select new requests. Only canonical rebuilt
requests are sent. The hard six-request budget counts attempted sends, including transport
failures, with no retries/concurrency/fallbacks. Existing centralized redirect handling is retained.

The ordinary Phase 14 HTTP context is reused (no supplied headers or repeated `-H`), with a fresh
isolated client/cookie jar per attempt. TLS, timeout, proxy, trust_env=False, response limits,
same-origin credentials and consent-gated cross-origin forwarding apply. Supplied headers are
described as request context, not proof of authentication. Named auth contexts cannot
be combined with Phase 22. No outgoing header values or settings objects enter its result models.

Classifications are exactly Phase 20's TARGET_RETURNED / EXPLICIT_DENIAL / INDETERMINATE /
NETWORK_FAILURE. Direct returned root.id must match the requested text (JSON integers use decimal
text; Boolean, float, missing/null/mismatched IDs do not establish identity). Only that identity
and existing authorization/error shape affect outcomes, never unrelated business values, response
size, ownership, roles or tenants. Neighbor TARGET_RETURNED creates ADJACENT_OBJECT_ACCESS,
referencing its seed, generated ID/offset, context metadata and structural/baseline/attempt IDs.
This is a manual-review candidate, not BOLA/IDOR confirmation, a Finding or severity assignment.
Predictable IDs alone do not establish an authorization weakness.

Only attempted requests create `SEQUENTIAL_OBJECT_PROBE` evidence: ACTIVE, endpoint, root/argument,
operator seed, actual requested ID/offset, exact Query/variables, POST, timestamp, response status,
headers/bytes, duration, normalized transport failure, outcome and identity-match state. Canonical
response evidence remains potentially sensitive. Results retain configured seeds, exact plans,
confirmation, executions, candidates, limitations and attempted count. Active results compose this
as optional `sequential_object_discovery`, with evidence ordered after Phase 18 and before Mutations.
JSON omits the field when disabled; human reports distinguish supplied/generated IDs without raw
business-body dumps. Safety Notice remains final once. Phase 31 includes bounded counts/outcomes
in the existing AI inference, never seeds, neighbors or returned IDs.

There is no recursive expansion (a returned 124 never yields 125 from seed 123), response-ID
harvesting, random/UUID mutation, range scanning, business-value comparison or automatic follow-up.
The intentional boundary is: Phase 22 observes adjacent 124 → tester explicitly supplies 124 to a
separate SAFE Phase 20 scan → optional Phase 21 DENY assertion. Phase 21 still consumes only Phase 20.
No cross-context probing, case creation, policy creation, ownership inference or nested policies
are triggered by discovery. All prior requests, evidence ordering, console/report fields and AI
behavior remain unchanged with Phase 22 disabled.

`tests/fixtures/phase22_target.py --smoke` runs only on loopback, with fake headers and fixed
returned/null/denied/zero-boundary cases; transport failure uses MockTransport. Offline tests cover
exact request IDs/counts, no recursive expansion/harvesting, AST preservation, strict consent,
tampering, context isolation, report/privacy boundaries and prior-phase regressions. No dependency
is added. Configurable windows/ranges, enumeration/harvesting, automatic Phase 20/21 handoffs,
Mutation IDOR checks, BOLA/IDOR Findings, CWE/CVSS and severity remain outside Phase 22. Phase 23
requires its own operator-supplied case; discovered IDs are never transferred automatically.

### Phase 23 — Controlled Mutation Authorization Validation

Implemented as a separate opt-in ACTIVE capability in one ordinary current HTTP context:
`Phase 9 → Phase 17 → Phase 18 → optional Phase 22 → optional Phase 23 → Phase 10 → AI/reports`.
CLI requires `--mode active --mutation-auth-review --mutation-auth-case OPERATION:ARGUMENT=ID`.
The flag intrinsically asserts **operator-supplied DENY** for that exact Mutation/object. There is
no ALLOW policy or extra `--expect-deny` requirement. Anonymous requests and Phase 14 `-H` headers
are supported; named `--auth-context` remains SAFE-only and is rejected before scanning.

`domain/mutation_authorization.py` owns frozen cases, prepared probes, executions, evaluations,
violations and aggregate results. `MAX_PHASE23_CASES=1` and `MAX_PHASE23_REQUESTS=1` are hard limits.
The parser reuses Phase 20 textual ID validation, but rejects a second entry even if identical.
It partitions on the first `=`, requires exactly two GraphQL names on the left, and retains the
exact non-empty ID (maximum 256 UTF-8 bytes, no controls). UUID/string IDs are accepted without
numeric conversion, normalization or expansion. Invalid input errors never echo supplied values.

`application/mutation_authorization.py` prepares locally from retained Phase 7 Mutation analysis
and matching parsed/raw introspection schema. It prefers the exact target endpoint or requires one
unambiguous alternative. It calls the existing `generate_mutation`, preserving all required
business inputs and semantic/nested placeholders. The new pure Mutation eligibility adapter
requires direct ID/ID!, one concrete non-list output and direct output id:ID/ID! without arguments.
Interfaces/unions, nested/list IDs, guessed scalars and destructive primary-name tokens are
unsupported. Destructive-name classification and artifact validation reuse Phase 10 helpers.
Phase 16 sources/scores are not eligibility prerequisites and remain unchanged.

The existing Phase 20 AST identifier substitution is extracted as `substitute_object_identifier`.
Both callers preserve actual argument-to-variable mappings and reject a variable reused by
unrelated inputs. Only the selected ID changes; an omitted ID argument or output id selection may
be added. Shared schema/input validation defaults to its unchanged Query behavior; Mutation callers
explicitly request Mutation validation. One anonymous operation/root, no aliases/fragments,
no conditional Mutation selections, valid variables and exact schema membership are checked.
No regex replacement, second generator, baseline, no-op guessing or read-before-write is added.

`MutationAuthorizationSession` owns the application-level request budget, separate from immutable
report data and HTTP configuration. Its preview is copied for the CLI. Immediately before sending,
it rebuilds the entire plan, rechecks ACTIVE/explicit enablement, typed DENY case/count, schema,
generator, AST, destructive safety and exact variables (including JSON types). A missing/altered
preview, declined/non-Boolean confirmation, unavailable structure or changed retained data sends
nothing. Only the canonical rebuilt request is sent. The attempt is reserved before transport;
repeated execution calls on the session return its existing result, including after transport
failure. No caller-supplied result count can reset the budget.

The CLI shows the full exact Mutation and all variables, identifier, DENY expectation, safe
current-context description, one-request maximum and state-change warning, then asks one dedicated
`Execute mutation authorization validation? [y/N]`. Non-interactive stdin retains the preview and
never confirms. Generic Mutation and sequential-discovery approvals do not authorize this stage;
declining it still permits later generic Mutation interaction. Existing five-Mutation budget and
selection semantics remain intact and independent.

One POST contains only `query` and `variables`, using the centralized HttpClient and unchanged
Phase 14 TLS/proxy/timeout/redirect/header/cookie/size-limit protections. There is no retry, fallback,
second context, second identifier or compensating write. The existing conservative object-response
classifier supplies exact-ID and explicit-denial semantics; only TARGET_RETURNED is renamed
TARGET_MUTATION_RETURNED. JSON integers compare through decimal text; Boolean/float, missing/null,
mismatched ID, business errors, partial data and generic HTTP errors cannot confirm the object.

- DENY + TARGET_MUTATION_RETURNED → VIOLATED and MUTATION_AUTHORIZATION_POLICY_VIOLATION.
- DENY + EXPLICIT_DENIAL → SATISFIED for the exact request only.
- DENY + INDETERMINATE / NETWORK_FAILURE / no attempt → UNRESOLVED.

The violation means the Mutation returned the exact target object in a context for which the
operator asserted DENY. It does not prove every intended side effect occurred or independently
verify the policy. Manual state/policy validation is required. No ownership, identity, roles,
hierarchy, tenants, BOLA/IDOR taxonomy, vulnerability Findings, severity, CVSS or CWE are inferred.

Only actual attempts create typed ACTIVE `MUTATION_AUTHORIZATION_PROBE` evidence: endpoint, root,
argument, exact supplied ID/document/variables, DENY policy, POST, timestamp, bounded raw response
bytes/status/headers/duration, normalized transport error, outcome, ID-match state and schema source
references. The violation references this evidence, not new fabricated HTTP evidence. Unsupported,
declined and preview-only results retain limitations without request evidence. Outgoing header
values/settings never enter new domain models or presentation; exact Mutation variables are
intentionally fully visible for consent and remain potentially sensitive scan data.

Active scan/report results compose optional `mutation_authorization`, omitted from JSON when
disabled. Evidence order is previous SAFE/probes → sequential discovery → Mutation authorization
→ generic Mutation executions. Console and Markdown/HTML use capability names, preserve complete
request facts without unrelated raw business bodies, and keep Safety Notice final exactly once.
Phase 31 adds safe policy/outcome facts without IDs/variables to the same AI stage. Phase 20/21
cases/policies and Phase 22 discovered IDs are never automatically consumed.

`tests/fixtures/phase23_target.py --smoke` validates loopback success, explicit denial, business
rejection, mismatched ID, declined consent and destructive rejection, plus mocked transport failure.
Tests cover strict independent gates, one-attempt enforcement, AST/preview/schema tampering,
exact request/evidence, secret canaries, reports, AI exclusion and disabled-path regressions.
No public target or new dependency is required. Automatic Mutation follow-up hints are deferred.
Differential Mutation replay, delete testing, rollback and automatic baseline/ID handoff remain
out of scope. Phase 24 adds only explicit, single-field/value validation; no automatic field/value
exploration or role changes are introduced.

### Phase 24 — Sensitive Input Discovery and Controlled Validation

Implemented as two separate result paths: **Sensitive Input Review** (always local) and optional
ACTIVE **Sensitive Input Validation**. The runtime order is Phase 9 → Phase 17 → Phase 18 →
optional Phase 22 → optional Phase 23 → optional Phase 24 validation → generic Mutations → AI/reports.
All ACTIVE consent boundaries and budgets are independent. Earlier cases, assertions, discovered
IDs and Mutation authorization targets are never consumed automatically.

`application/sensitive_input_review.py` runs with existing local analysis/query generation,
retaining an immutable candidate tuple separately from Phase 16's unchanged candidates. It walks
only Mutation-root direct non-list input-object arguments and their direct scalar/enum leaves.
It does not traverse nested input objects, inspect runtime bodies, generate values or add HTTP
Evidence. Ordering is endpoint, operation, input argument, then leaf name. Query inputs are excluded.

`rules/sensitive_input.py` uses the entire token tuple returned by Phase 7 `normalize_terms`, with
no substring/partial-token match. The bundled exact names (including equivalent normalized casing
and separators) are:

- PRIVILEGE_CONTROL: admin, isAdmin, staff, isStaff, role, roles, permission, permissions,
  privilege, privileges, accessLevel.
- OWNERSHIP_CONTROL: ownerId, userId, accountId.
- TENANCY_CONTROL: tenantId, organizationId, orgId.
- TRUST_STATE: verified, isVerified, approved, isApproved, enabled, isEnabled.

Generic status/type/level and longer identifiers such as administratorEmail, roleDescription and
ownershipNote do not match. Categories are review concepts, not severity. Candidates retain
endpoint, Mutation, argument/leaf, rendered input type, category, deterministic reason and schema
facts. A shared pure structural gate adds only literal `<VALUE>`/`<ID>` follow-up templates when
compatible. This is a schema hint, not proof of valid runtime data or a generated executable plan.

CLI validation requires `--mode active --sensitive-input-review` with exactly one repeated-option
entry `--sensitive-input-case OPERATION:ARGUMENT.FIELD=VALUE`, optionally accompanied by
`--sensitive-input-target ARGUMENT=ID`. The flag intrinsically asserts operator-supplied DENY for
control of that exact field/value. Parsing splits on the first `=`, validates exactly one dotted
field level and GraphQL names, and reuses the object-case text bounds (non-empty, at most 256 UTF-8
bytes, no control characters). Error messages omit malformed values. Repeated cases, deeper/indexed
paths, SAFE enablement, missing flags/cases and named contexts are rejected before scanning.
Schema-dependent eligibility failures are controlled preparation limitations after schema discovery.

Initial ACTIVE validation intentionally supports **detected fields only**, with provenance
`detected_sensitive_input`; arbitrary operator-selected non-rule fields are deferred. Supported
types are Boolean (`true`/`false` only), Int (canonical signed 32-bit decimal, no -0/leading zero/+),
String and ID (exact text), and exact enum members. Float, lists, nested objects and custom scalar
inference are unsupported. The concrete non-list output must expose a direct, argument-free field
with the same name and named scalar/enum type. Nullability may differ. No mapping is guessed.

Exactly one direct root ID/ID! argument requires the operator to supply that target, even when
optional. Multiple possible ID arguments and ID-list targets are rejected; no direct ID means
no target may be supplied. A target also requires direct output id:ID/ID! without arguments.
The current destructive-name helper rejects destructive Mutations without changing generic rules.

`application/mutation_preparation.py` extracts Phase 23's existing exact-endpoint/unambiguous
Mutation selection and parsed/raw schema consistency checks, shared by both capabilities.
Both still call the current deterministic Mutation generator. The Phase 20 AST root-argument
substitution and direct-output selection helpers are shared without changing Query defaults.
`graphql/sensitive_input.py` preserves the actual input argument's variable mapping, updates just
the selected leaf, substitutes only an explicit target, and adds required confirmation selections.
Unrelated generated inputs, optional omissions, semantic placeholders and selections remain.
An omitted optional input object is supported only if the minimal inserted object validates;
the stage does not invent missing unrelated required siblings. Inline/default inputs retain their
effective schema values. Variables reused by unrelated arguments, aliases, fragments, conditional
selections, extra operations/roots and invalid input types are rejected locally.

`SensitiveInputSession` independently rebuilds the canonical plan before its one POST. It checks
ACTIVE/enablement, typed case/DENY, exact path/value/target, schema/generator/AST, output compatibility,
destructive safety, exact variables including JSON types, strict confirmation and available budget.
Prepared snapshots cannot change unrelated inputs or reset the budget. `MAX_PHASE24_CASES=1` and
`MAX_PHASE24_REQUESTS=1` are not configurable. Attempts are reserved before transport; repeated
session execution returns the retained result, including after transport failure. No alternate
field/value, baseline, re-fetch, persistence Query, rollback or second context is attempted.

The preview prints the complete final GraphQL and all variables, exact field/value/target,
operator DENY assertion, context description, one-request maximum, state-change warning and
persistence limitation. `Execute sensitive input validation? [y/N]` defaults to NO. Non-interactive
input never confirms. Declining does not cancel generic Mutation interaction and no prior consent
can authorize this stage. The centralized HttpClient retains all Phase 14 settings/credential and
redirect protections; HTTP configuration is never stored in the new result models.

Outcomes inspect only the expected root, selected output leaf and optional target identity:

- TARGET_VALUE_RETURNED requires a successful GraphQL response without non-empty errors, exact
  type-aware selected-value equality, and exact target ID match when configured.
- EXPLICIT_DENIAL reuses the existing conservative HTTP 401/403 and scoped normalized GraphQL
  authorization signal helper. Ambiguous partial data never confirms acceptance.
- INDETERMINATE includes wrong/missing ID/value, null, unsupported forms, business/validation
  errors and generic HTTP failures. NETWORK_FAILURE uses normalized transport failures.

Boolean/Int equality distinguishes JSON types; String/Enum equality is exact, and ID comparison
reuses the extracted Phase 20 exact textual/integer-JSON helper. Unrelated business values and
response size never influence decisions. DENY plus TARGET_VALUE_RETURNED produces VIOLATED and
SENSITIVE_INPUT_POLICY_VIOLATION; explicit denial is SATISFIED for that request; all other/unattempted
states are UNRESOLVED. A violation only states that the response returned the supplied value under
an operator DENY assertion. Persistence, prior value, privilege change and broader impact are not
verified. No mass-assignment/privilege-escalation classification, Findings, CWE/CVSS or severity.

Only attempts create ACTIVE `SENSITIVE_INPUT_PROBE` evidence with endpoint/Mutation/input path,
typed supplied value, optional target, exact document/variables, POST/timestamp, bounded raw response
bytes/status/headers/duration, normalized transport error, ID/value match states, outcome, DENY and
schema source references. Local detection/unsupported/declined results create no network Evidence.
Frozen capability models compose case, prepared request, execution evidence, local evaluation,
violation, consent, limitations and attempt count. Outgoing Authorization/Cookie/API-key/proxy
configuration is excluded; canonical business response data follows existing evidence semantics.

Reports add `sensitive_input_review` only when candidates exist and `sensitive_input_validation`
only when enabled. Named SAFE reports retain local review per context without ACTIVE validation.
Human output uses capability names and keeps Safety Notice final exactly once. Phase 31 includes
safe input paths/categories and policy/outcome facts, never supplied or business values. Existing
request sequences, Phase
16 semantics and all authorization/discovery behavior remain unchanged when validation is disabled.

`tests/fixtures/phase24_target.py --smoke` is loopback-only with fake headers; it covers Boolean/enum
returns, current-object Mutation, denial, business error, mismatched value/ID, declined confirmation,
destructive rejection and mocked transport failure. Offline tests cover exact matching/typing,
single-field scope, AST/preview tampering, independent consent, no exploration/read-after-write,
evidence/privacy, AI isolation, reports and prior-capability regressions. No dependency is added.
Recursive input fuzzing, automatic value guessing, enum exploration, multiple fields/
cases/requests, differential input testing, automatic ID/target handoff, rollback and persistence
verification remain out of scope.

### Phase 25 — End-to-End IDOR / BOLA Detection

Implemented as a separate opt-in ACTIVE policy workflow, composing existing object lookup and
bounded sequential primitives. It does not replace Phase 20, Phase 21 or Phase 22, manufacture
their result graphs, or transfer identifiers into Mutation Authorization/Sensitive Input Validation.

CLI requires `--mode active --idor-review --idor-seed OPERATION:ARGUMENT=VALUE`. The unchanged
Phase 22 seed parser accepts one or two canonical unsigned decimal IDs in `0..2^63-1`, preserving
input order. Fixed plans are seed, seed-1, seed+1, omitting invalid numeric neighbors without
wraparound. No larger window, radius, ranges, recursive expansion, response-derived identifiers,
UUID/random mutation, retries or concurrency exist. `--idor-review` and `--idor-discovery` are
mutually exclusive; both reuse the same bounds and six-attempt maximum.

Policy is explicit and capability-specific:

- No supplied target headers: anonymous seed and alternates are expected DENY.
- Supplied target headers: seed is an expected ALLOW baseline; alternates are expected DENY.
- Header presence selects the supplied-context policy, not proof of valid server authentication.
  There is no token inspection, authentication mechanism inference, role order or ownership model.
- Exact TARGET_RETURNED on the seed gates neighbors in both modes. Authenticated seed success
  is BASELINE_CONFIRMED only. Denied/ambiguous/failed authenticated baselines are BASELINE_UNUSABLE,
  with zero neighbors and no Finding. Anonymous denial is SATISFIED; ambiguity/failure UNRESOLVED.
- DENY + TARGET_RETURNED produces VIOLATED and a focused immutable
  OBJECT_LEVEL_AUTHORIZATION_FAILURE Finding classified IDOR / BOLA. DENY + EXPLICIT_DENIAL is
  SATISFIED. INDETERMINATE/NETWORK_FAILURE/skipped requests remain UNRESOLVED without Findings.

Findings explicitly depend on operator policy. Anonymous wording says the exact object was
returned without supplied authentication contrary to DENY. Authenticated wording says the exact
alternate object was returned under the current supplied context contrary to DENY. No ownership,
other-user identity, tenancy or independently verified business policy is claimed. Intentionally
public or legitimately shared objects invalidate the operator assumption. No severity/CVSS/CWE,
exploitability score, business-impact score or generic vulnerability hierarchy is introduced.

`map_auth_context_inputs` reuses its existing grouping/name/header validation with a narrow
`idor_review is True` + ACTIVE exception for exactly one unique header-bearing context. Repeated
entries for that label accumulate headers. Bare labels are rejected with guidance to omit the
option for anonymous testing. Mixing `-H` with named contexts remains invalid. Normal Phase 15
still requires 2–3 SAFE contexts; normal Phase 20's existing bare-context exception is unchanged.
The single named IDOR route uses immutable settings carrying only that context's headers for the
normal safe scan and IDOR probes. It creates no DifferentialScanResult, runs no pairwise analysis,
does not enter Phase 17/18 or generic Mutations, and rejects incompatible named-context stages.
Named-context AI remains rejected. Ordinary `-H` ACTIVE orchestration remains available.

`application/bounded_object.py` extracts the existing Phase 22 pure plan construction, seed
validation, fresh-client single-probe transport and baseline/request accounting. Phase 22 retains
its public preparation/execution API, evidence, decisions and classifications. Phase 25 reuses
the same `SequentialDiscoverySeed`/`SequentialDiscoveryProbe` value types and constants, without
fabricating SequentialDiscoveryResult objects. Existing `retained_object_lookup` selects the
unambiguous artifact and OBJECT_LOOKUP_REVIEW source. Existing Phase 20 `build_object_query`
enforces direct ID, safe concrete output, direct output id, native schema validation and actual
AST argument-to-variable mapping. Unrelated variables, directives, fields, placeholders and
collection bounds remain intact. No second Query generator or response classifier is introduced.

`IdorSession` owns the attempt budget and snapshots its preview. Immediately before each send it
rebuilds the complete canonical plan and compares strict enablement/ACTIVE mode, seed identity,
context metadata, ordering, offsets, document, variables (including JSON types), retained schema
and structural source. Strict `confirmed is True`, baseline eligibility and the shared remaining
budget are required. Only freshly rebuilt requests are transmitted. Caller-edited previews cannot
choose IDs or alter policy. Repeated calls on a used session return the retained result without
more HTTP. Failures consume attempts; failed neighbors do not cancel later eligible neighbors.

Preview shows context type/opaque label, operator policy, seed and planned baseline/alternate IDs,
maximum requests, returned-data notice and policy limitation. Separate default-NO
`Execute IDOR / BOLA detection?` consent cannot be substituted by any other confirmation.
Non-interactive, declined, disabled and unsupported cases add zero IDOR probes.

HTTP uses the centralized client unchanged: timeout/proxy/TLS, trust_env=False, response limits,
same-origin credentials and consent-gated cross-origin forwarding apply. Each probe has a fresh
client and cookie state. Phase 20 exact root-ID classification is reused: matching text/integer JSON can
confirm access; Boolean/float/missing/null/mismatched IDs cannot. No business-body comparisons.

Frozen project-owned models in `domain/idor.py` retain context, seeds, bounded plans, confirmation,
executions, policies, findings, limits and counts. Attempt-only `IDOR_BOLA_PROBE` evidence retains
ACTIVE, endpoint, context metadata, root/argument, seed/requested ID, offset, role, expected policy,
policy result, source references, exact Query/variables and complete existing bounded HTTP facts.
No evidence is fabricated for previews or skips. Findings reference the exact causing attempt;
authenticated Findings also reference their successful baseline. Outgoing headers/settings/proxy
credentials are never serialized into these models. No generic redaction is added.

`ActiveExecutionScanResult.idor_bola_detection` composes the result. Existing evidence ordering
is preserved, adding IDOR evidence before later Mutation capabilities when enabled. Canonical
JSON omits the field when disabled. Shared human presentation adds IDOR / BOLA Detection and
conditional IDOR / BOLA Findings, without raw business-body dumps. Safety Notice remains final
once and qualifies policy-backed Findings when this capability is present. Renderers create no
Findings or new classifications. Phase 31 projects existing IDOR Finding types, context mode and
policy outcomes, never identifiers or ownership data, within the same bounded AI stage.

`tests/fixtures/phase25_target.py --smoke` reuses the Phase 22 schema/loopback server infrastructure
with explicit test scenarios and fake headers. It covers anonymous/supplied-context success,
denial, unusable baseline, mismatched alternate ID, failed baseline/neighbor transport, zero
boundary, disabled and declined execution. Offline tests cover strict consent, forged plans,
revalidation between sends, prior workflow preservation, narrow context scope, cookie/redirect
isolation, evidence provenance, reporting, AI exclusion and secret canaries. No external target,
runtime dependency or later vulnerability family is introduced.

### Phase 26 — Authentication & Token Security

Implemented as one opt-in ACTIVE capability: `--auth-security-review`, using exactly one existing
Phase 14 `Authorization: Bearer TOKEN` header. Carrier errors are controlled and never echo values.
Opaque tokens are supported for the generic control. Named contexts are rejected for this
capability without changing Phase 15 cardinality or the narrow Phase 25 exception. No new runtime
dependency, token option, credential source or configuration system is introduced.

`rules/token_security.py` performs bounded stdlib-only, unverified JWT structural inspection.
It accepts canonical three-segment base64url JSON objects, rejects ambiguous duplicate keys and
unsupported JWS extensions, and falls back to opaque tokens. Safe metadata consists of recognized
algorithm labels (other text becomes `unrecognized`), presence-only header/claim facts and temporal
states. NumericDate requires finite, supported numeric UTC timestamps, excluding booleans and
strings. The skew is 60 seconds. Key-reference presence, absent claims and common algorithms
produce no Findings by themselves. No signing keys are fetched or verified locally.

`application/authentication.py` composes immutable project-owned Phase 26 results with the existing
Phase 9 results. Candidate order follows retained execution order. Eligibility requires an actual
SUCCESS Query, matching request/response evidence, native schema/variable validation, Phase 9 safe
artifact validation, and an unambiguous non-null result for the expected root field. The latter
does not change Phase 9's existing `data:null` SUCCESS classification. Queries with missing,
inconsistent, cross-origin or ambiguous baseline data are ineligible. There is no Query generation
or extra authenticated-baseline request.

CLI selection declares one exact Query expected to require Bearer authentication. Optional JWT
probes are selected upfront, conditional on later control denial, so the single default-NO
`Execute authentication and token security probes?` confirmation precedes every Phase 26 request.
The preview displays the exact Query/variables, operator policy, retained baseline, hidden carrier,
selected probes and maximum request count. No selection, non-interactive execution or declined
confirmation sends a Phase 26 request. Other capability confirmations cannot authorize this stage.
It runs after Phase 9 and before unrelated ACTIVE Query/object/Mutation stages.

`AuthenticationSecuritySession` owns the canonical selection, settings and three-attempt budget.
It revalidates the current retained baseline, exact request, metadata, selection, ACTIVE/enablement
gates and literal `confirmed=True` immediately before each send. Caller-edited previews cannot
supply request/token material. One mandatory Authorization-removed control executes first, retaining
every other supplied header. This is not necessarily anonymous access. Only EXPLICIT_DENIAL permits
selected JWT probes: deterministic one-character signature tampering with byte-identical original
header/payload, and `alg=none` with copied header and exact original payload plus empty signature.
An originally unsigned token needs no equivalent replay. Claims are never modified. No retries,
concurrency, alternate operations, claim fuzzing or token discovery occurs.

Fresh centralized HttpClient instances preserve all existing timeout, TLS, proxy, trust_env=False,
body limits and redirect/header protections. Generated variants require explicit destination/
credential-forwarding consent to cross origins. Cross-origin final responses remain INDETERMINATE.
Transport failures consume attempts;
the session cannot replay attempted work. Control failure/access/ambiguity skips selected variants.
A failed optional probe does not prevent a later independently eligible selected probe.

`graphql/authentication.py` reuses the existing Phase 9 classifier and exact Phase 19 authorization
error helper. Existing `NestedOutcome.RETURNED` is displayed as ACCESS_RETURNED. Null/ambiguous
states, generic GraphQL errors and non-authorization HTTP failures are INDETERMINATE. HTTP 401/403
and applicable exact authorization errors are EXPLICIT_DENIAL; normalized transport errors are
NETWORK_FAILURE. The existing DENY policy matrix is VIOLATED/SATISFIED/UNRESOLVED respectively.

Five scoped Finding conditions are supported:

- AUTHENTICATION_ENFORCEMENT_FAILURE: successful baseline and Authorization-removed access.
- JWT_SIGNATURE_VALIDATION_FAILURE: denied control and altered-signature access.
- JWT_NONE_ALGORITHM_ACCEPTED: denied control and unsigned variant access, or an already unsigned
  original token accepted in the baseline.
- EXPIRED_JWT_ACCEPTED: original token expired before baseline start beyond skew, plus denied control.
- NOT_YET_VALID_JWT_ACCEPTED: original nbf later than baseline completion plus skew, plus denied control.

The baseline request interval is reconstructed from retained evidence completion timestamp and
duration. Conservative interval edges avoid borderline temporal claims. Missing/malformed claims
never create temporal Findings. Each Finding retains endpoint, operation, condition, operator-policy
provenance and baseline/control/probe evidence references. Its exact Query/variables are retained
once in the selected candidate and actual probe evidence. No severity, CVSS/CWE, role hierarchy,
application-wide compromise or business-impact inference is added.

Only attempted requests create `AUTHENTICATION_SECURITY_PROBE` evidence, with exact Query/variables,
POST, UTC timestamp, safe JWT metadata, baseline reference, HTTP status, duration, normalized errors,
outcome and policy. Outgoing Authorization, tokens/variants, Cookie values and proxy credentials
are transient private request material, never normal Phase 26 models. This capability explicitly
withholds a whole response body containing known supplied/generated credential material, records
`response_material_withheld`, and allowlists non-credential response metadata. It introduces no
generic redaction and does not rewrite prior evidence. Normal baseline response bytes are referenced
only, not duplicated into the Phase 26 projection.

`ActiveExecutionScanResult.authentication_token_security` and the additive report field preserve
local metadata, selection, consent, attempted counts, decisions and Findings. Disabled reports omit
the field. Shared human presentation adds Authentication & Token Security and conditional
Authentication & Token Findings before the final single Safety Notice. Phase 31 projects safe
token kind/algorithm/presence/temporal enums and outcomes/Findings, never token/claim values.
The local provider and one-accepted-interpretation boundary remain; Section 22 defines bounded regeneration.

Offline tests use mock transports and `tests/fixtures/phase26_target.py --smoke`, a loopback-only
target with fake signing material. Coverage includes strict consent, exact replay, canonical-plan
revalidation, all probe/Finding gates, temporal boundaries, unsupported tokens, redirect/cookie
isolation, request limits, privacy canaries, CLI and reports. No external target, login flow, key
attack, OAuth/OIDC, password/account-recovery testing or future vulnerability family is implemented.

### Phase 27 — Rate Limiting & Abuse Controls

Implemented as optional `--rate-limit-review` in ACTIVE mode, with anonymous or existing `-H`
headers. Named authentication contexts and SAFE mode are rejected before scanning. Disabled
scans preserve their workflow, requests, reports and AI behavior. This is bounded validation of
one operator policy, not threshold discovery, brute force, denial-of-service testing or evasion.

`application/abuse_controls.py` builds candidates locally from actual ordinary Phase 9 Query and
generic Phase 10 Mutation execution containers, never the aggregated security-probe evidence.
It matches the exact retained request and response provenance, native schema/variables, Phase 7
metadata, parsed root, source EvidenceType and application source. It reuses existing artifact,
Query side-effect, destructive-Mutation and Phase 20 document validators. No operations are
generated for this stage. Unexecuted or unsafe Mutations never qualify. Usable SUCCESS,
application/authentication/business GRAPHQL_ERROR outcomes (including invalid-login outcomes),
and structured HTTP 401/403 error baselines can qualify. GRAPHQL_ERROR alone is insufficient:
every error must have a recognized application/authentication extension code or a narrow exact
normalized message such as invalid credentials, access denied or session expired. Explicit
GraphQL parse/validation codes and structural messages (including variable/argument validation,
operation selection and resolver invocation/signature errors) take precedence. BAD_USER_INPUT
alone proves neither category; a meaningful message may still qualify. Unknown/ambiguous errors
are conservatively ineligible. This small deterministic filter does not infer credential validity
or authentication policy and does not change ordinary execution classification.
Missing/malformed responses, transport errors, outages, cross-origin baselines and
already-observed control signals are ineligible. Baseline selection sends zero requests.

Immutable domain models compose OperationAnalysis and retain exact request material, source
evidence reference, baseline classification/status and fixed planned count. Existing authentication,
password-management, recovery and token/session categories take precedence, followed by existing
interest priority and stable Phase 7 order; there is no new score or vulnerability severity.

The CLI runs this stage after generic Mutation execution. One explicit index (Enter for none),
an exact selected preview, operator-policy declaration and one separate default-NO
`Execute rate limiting / abuse-control validation?` confirmation are required. The preview warns
that a Mutation may cause repeated side effects without rollback or deduplication. Other ACTIVE
confirmations do not authorize Phase 27. Non-interactive, declined or unselected runs send zero
repeats. All input interaction remains in the CLI.

`AbuseControlSession` owns one canonical selection and a terminal fixed budget: at most five
additional Query attempts or three additional Mutation attempts. Before every send it revalidates
enablement, ACTIVE mode, current eligible ordinary baseline, exact typed variables/document,
selection, safety and unchanged target settings. Caller-modified previews cannot expand the plan.
Literal confirmation is required; a completed or declined session cannot restart. Requests are
sequential identical POST payloads without operationName. Fresh centralized clients prevent
response Cookies from changing the next request context. Phase 14 timeouts, proxy, TLS,
trust_env=False, body limits, redirect consent and context-specific header forwarding apply.
Cross-origin final responses are indeterminate. Network attempts consume the budget. No retries, replacement
attempts, sleeps, concurrency, additional operations, credential guesses, header/token rotation,
automatic login, threshold ramps or changed variables are supported.

`graphql/abuse_controls.py` reuses Phase 9 execution classification. Explicit signals are HTTP 429
or exact normalized GraphQL extension codes RATE_LIMITED / TOO_MANY_REQUESTS / THROTTLED,
ACCOUNT_LOCKED / USER_LOCKED, and CAPTCHA_REQUIRED / CHALLENGE_REQUIRED. Exact whole-message
fallbacks without an explicit code are: too many requests, rate limit exceeded, too many attempts,
try again later, account locked, temporarily locked, captcha required. Existing identifier
normalization handles spelling separators/case without arbitrary substring matching. Retry-After
alone, timing, body sizes/hashes and returned business data are never detection inputs.

Repeat outcomes are CONTROL_SIGNAL_OBSERVED, NO_CONTROL_SIGNAL, INDETERMINATE or NETWORK_FAILURE.
Without an explicit signal, a usable response must preserve the baseline HTTP status and execution
classification to count as NO_CONTROL_SIGNAL, and GraphQL errors must still meet the same
meaningful-application-outcome check. Structural/ambiguous errors or a material status/shape
change are indeterminate, even when the HTTP/execution classifications match the baseline.
The first signal satisfies the policy and stops; ambiguity or transport failure stops unresolved.
Only a full consistent fixed sequence without a signal violates the operator expectation and
creates ABUSE_CONTROL_POLICY_VIOLATION. Findings reference the baseline, all actual attempts,
policy and planned/actual count, with no CVSS, CWE, severity or global-security conclusion.
Mandatory limitations explain higher thresholds/other windows were not tested, earlier scan
requests may affect server state and a signal's attempt index is not the server threshold.

Only actual attempts create ABUSE_CONTROL_PROBE evidence: exact document/variables, POST,
timestamp, duration, bounded response/status/allowlisted headers, normalized transport error,
baseline reference, execution classification, signal and operator policy reference. No evidence
is fabricated for selection, decline or unsent repeats. The existing Phase 26 privacy capture
boundary is shared in `infrastructure/probe_evidence.py`: no outgoing request-header values or
proxy credentials are persisted; a response containing known request-secret material is withheld
whole with an explicit marker. This is not generic redaction and does not rewrite prior evidence.
Exact GraphQL variables and existing baseline artifacts remain potentially sensitive.

`ActiveExecutionScanResult.rate_limiting_abuse_controls` and the optional canonical report field
retain candidates, selection, confirmation, attempt results, first-signal index, scoped Findings
and limitations. Disabled JSON omits the field. Console and human reports add Rate Limiting &
Abuse Controls and conditional Rate Limiting / Abuse-Control Findings, before the final single
Safety Notice. Phase 31 projects safe counts/control types/policy outcomes and Findings into the
same AI stage, never credentials, variables or response messages.

Offline mock tests and `tests/fixtures/phase27_target.py --smoke` cover exact replay, independent
consent, strict budgets and canonical-plan checks, prior-probe exclusion, all control classes,
invalid-login baselines, early stops, secret canaries, redirects, unchanged cookie/header context,
CLI and all reports. The loopback-only fixture uses fake inputs and no real accounts or external
target. No later vulnerability families or unbounded abuse automation are included.

### Phase 28 — File Upload Security

Implemented as opt-in ACTIVE `--file-upload-review`, requiring exactly one strict
`--upload-case OPERATION:ARGUMENT[.FIELD...]` and one `--upload-file PATH`. At most three nested
field levels follow the root argument; arrays, wildcards, ranges, alternate grammar and whitespace
normalization are unsupported. Optional `--upload-content-type` accepts a plain MIME type/subtype.
Named authentication contexts are rejected; ordinary anonymous/Phase 14 header contexts are reused.
Invalid CLI combinations and unusable/oversized local files fail before scanning.

`application/file_upload.py` composes an immutable upload plan/result and owns a terminal session.
It selects the existing retained Mutation/schema through the Phase 23/24 helper, requires retained
Phase 16 FILE_UPLOAD_SURFACE provenance for that operation, and independently resolves the exact
non-list Upload scalar path. Phase 16 semantics and zero-request analysis are unchanged. Lists,
multiple populated Upload leaves, non-Upload custom scalars and Query/Subscription roots are
unsupported. Optional unrelated Upload inputs remain absent.

Phase 10 generation supplies required business inputs, deterministic semantic placeholders and
minimal output selection. A small shared Phase 8 input-path helper uses the existing placeholder
algorithm for the selected optional path and any required siblings. No second Mutation generator
is introduced. The Phase 20 AST substitution helper recovers actual variable names, rejects shared
variables and preserves unrelated values/types. Existing anonymous single-Mutation/root, native
schema validation and destructive-name safety checks apply. No aliases, fragments, directives,
unexpected definitions or roots are accepted. The selected placeholder alone becomes null for
multipart mapping; native validation occurs on the canonical placeholder representation before
that protocol-required substitution.

`infrastructure/upload_file.py` reads only regular readable nonempty files, with a fixed 1 MiB
ceiling and at most limit+1 bytes read. MIME inference uses Python's built-in filename mappings
without platform-specific MIME overrides; fallback is application/octet-stream. Basenames are
unchanged for baseline requests; path separators, control characters and encoded separators are
rejected. Full paths and bytes remain runtime-only. Persistent metadata is basename, MIME, size
and SHA-256. The operator supplies a known-valid benign file; this is not a malware-analysis engine.

The target HTTP adapter gains only `SingleFileMultipart`: text fields and one binary file part,
restricted to POST without a JSON body. HTTPX frames the multipart boundary/content length/type;
caller Content-Type cannot override it. Logical GraphQL `operations` and `map` JSON plus file part
`0` follow the multipart convention, without operationName. Existing JSON requests are unchanged.
TLS, timeout, proxy, trust_env=False, User-Agent, custom headers, body limits, redirect limits,
same-origin credentials and consent-gated cross-origin forwarding remain centralized. Cross-origin
final upload responses are indeterminate. No upload-response URL or ID causes additional requests.

The ACTIVE CLI inserts File Upload Security after generic Mutation interaction and before the
existing abuse-control stage. Generic Mutation execution is not a prerequisite. A local plan
preview, explicit variant selection and one separate default-NO `Execute file upload security
validation?` confirmation are required. Enter selects baseline only; comma-separated 1/2/3 indices
are deduplicated and ordered canonically. No earlier confirmation authorizes uploads. The final
plan shows the logical request/map, safe file metadata, policies, selected probes and maximum count,
with an explicit warning about Mutation side effects and absent cleanup/rollback. Non-interactive
or declined execution adds zero uploads.

The fixed sequence is one ALLOW baseline followed, only when confirmed, by selected DENY variants:

- CONTENT_MISMATCH: identical filename/MIME, fixed benign text plus newline.
- MIME_MISMATCH: identical bytes/filename, text/plain or application/octet-stream alternate.
- EXTENSION_MISMATCH: identical bytes/MIME, safe .txt or .bin extension, no double extensions.

Maximum four attempts, sequentially, no retries or fallback. Size/hash, current schema/provenance,
generator output, destructive safety, exact variables/map, selected probes, settings and strict
confirmation are revalidated before every send against the original approved plan. Changed files
or caller-edited previews cannot supply new request material. Session completion/decline is terminal.
Failures consume attempts. A baseline rejection, ambiguity or transport failure stops all variants.
After a confirmed baseline, independently selected variants continue after an ambiguous/failed
variant, within the original budget; the failed probe is never retried.

The upload-specific classifier accepts only successful HTTP/GraphQL responses containing the
selected non-null Mutation root without nonempty errors. Explicit rejection uses HTTP 413/415
or normalized exact INVALID_FILE_TYPE, FILE_TYPE_NOT_ALLOWED, UNSUPPORTED_FILE_TYPE,
UNSUPPORTED_MEDIA_TYPE, INVALID_UPLOAD, FILE_EXTENSION_NOT_ALLOWED codes on this single-file request.
An unrelated error path never qualifies. Exact message fallback (without an explicit code) requires
the selected root or Upload input path: unsupported file type, file type not allowed, invalid file
type, unsupported media type, file extension not allowed, invalid file extension. Partial non-null
data/errors, generic authorization/business errors, null/missing roots and malformed responses
remain INDETERMINATE. Normalized transport errors are NETWORK_FAILURE. Authorization denial
semantics are not repurposed for file validation.

Baseline evaluations are BASELINE_CONFIRMED or BASELINE_UNUSABLE, with NOT_EXECUTED before attempts.
DENY variants use existing PolicyStatus: acceptance VIOLATED, explicit file rejection SATISFIED,
otherwise UNRESOLVED. FILE_UPLOAD_VALIDATION_POLICY_VIOLATION Findings require both a confirmed
baseline and an accepted selected DENY variant. They retain operation/path, subtype, operator-policy
provenance and baseline/variant evidence references. Every Finding states that application policy
was operator supplied, and persistence/retrieval/rendering/execution were not verified. No severity,
CVSS/CWE, executable-upload, stored-XSS or global-validation inference is introduced.

Only attempted requests create FILE_UPLOAD_PROBE evidence. It preserves ACTIVE mode, exact logical
document/operations/map, variable path, file metadata/hash, schema source IDs, probe/policy, timestamp,
HTTP status, bounded response/header facts, duration, normalized error and outcome/evaluation. It
does not serialize multipart boundaries, raw file bytes, full local paths or outgoing headers/settings.
The shared probe capture boundary withholds whole responses echoing known supplied file/path or
credential material and marks the omission; this is not generic redaction and does not alter prior
evidence. Remaining response artifacts may still be sensitive.

`ActiveExecutionScanResult.file_upload_security` and the optional report projection are additive;
disabled JSON omits the field. Human sections are File Upload Security and conditional File Upload
Findings, before the final single Safety Notice. Phase 31 adds safe paths, variant enums, baseline
and policy outcomes/Findings, excluding files, MIME values, hashes, variables and responses. Phase
27 consumes only ordinary
execution containers, so upload probes cannot become repetition baselines. No cross-capability
handoff, authentication change, response-derived file fetch, dangerous payload generation, filename
traversal, overwrite/polyglot/archive/size abuse or later upload family is implemented.

Tests use MockTransport and a stdlib multipart-parsing loopback fixture:
`uv run python tests/fixtures/phase28_target.py --smoke`. It handles a tiny PNG entirely in memory,
with fake headers, deterministic baseline and variant acceptance/rejection, ambiguity, exact budgets,
changed files and independent consent. No public target, real credentials or new dependency is needed.

### Phase 29 — Federation Security

Implemented as an opt-in ACTIVE capability. `--federation-review` uses existing Phase 16
`FEDERATION_SURFACE` candidates, schema evidence and retained introspection. The shared pure
`federation_surfaces` helper preserves Phase 16 detection facts and ordering; runtime compatibility
checks validate the exact fixed requests against that schema. No second name/vendor heuristic is
introduced. Preparation and canonical revalidation are local and send no requests.

The CLI requires explicit selection of one retained endpoint (including a single available endpoint)
and explicit service/entity probe indices, followed by a separate default-NO
`Execute federation security validation?` confirmation. Empty selection, non-interactive execution,
decline or disabled capability sends zero Phase 29 requests. Ordinary anonymous and Phase 14
header contexts are supported; named contexts and SAFE mode are rejected for this opt-in capability.

`domain/federation.py` owns typed candidates, plans, outcomes, policies, evidence and scoped Findings.
`graphql/federation.py` builds anonymous documents using graphql-core AST nodes and validates them
against the native retained schema. The application-owned terminal `FederationSecuritySession`
rebuilds selected canonical plans before every send and checks schema/source provenance, request
settings, strict variables, selection and its hard two-attempt budget. Caller previews cannot
introduce additional fields/types/representations or documents. A finished session cannot run again.

The service probe is exactly `query { _service { sdl } }`, without variables or operationName.
Default OBSERVE never evaluates DENY or creates a Finding. `--federation-sdl-expect-deny` explicitly
asserts DENY. SDL_RETURNED requires successful HTTP/GraphQL, no errors and nonempty String SDL;
EXPLICIT_DENIAL reuses exact authorization signals; null/empty/missing/malformed/generic-error
responses are INDETERMINATE; normalized transport failure is NETWORK_FAILURE. Semantic metadata
retains only returned state, UTF-8 byte length and SHA-256. Full SDL remains only in bounded response
evidence; it is not parsed for keys, URLs, subgraphs or further requests.

`--federation-entity-case` accepts exactly one 1024-byte UTF-8 JSON object: valid GraphQL `__typename`
and one to three flat direct string/integer/Boolean keys; no duplicate keys, floats, nulls, lists
or nested values. It carries explicit operator DENY. The typename must be a concrete retained
`_Entity` member. Keys must be direct argument-free ID/String/Int/Boolean/Enum output fields and
schema-compatible values. Int is signed 32-bit excluding bool, String and Enum use exact matching,
and ID reuses Phase 20 textual identity (`001` is distinct from `1`). Custom scalars and composite,
list, Float or argument-bearing key fields are not supported. The tool does not discover `@key`.

The entity probe uses the actual schema representations argument type, a one-element variables
array and one inline fragment selecting `__typename` plus every supplied key in deterministic
order. Successful HTTP/GraphQL without errors, a one-element non-null entity array, exact typename
and every typed key match are required for ENTITY_RETURNED. Mismatched/missing keys or typename,
wrong scalar types, unexpected array sizes and generic business errors are INDETERMINATE.
Applicable explicit authorization signals reuse the existing denial helper.

DENY plus returned SDL/entity is VIOLATED; explicit denial is SATISFIED; other outcomes UNRESOLVED.
Only those violations produce `FEDERATION_SDL_POLICY_VIOLATION` (Federation service metadata exposure)
or `FEDERATION_ENTITY_AUTHORIZATION_FAILURE` (Federation entity authorization weakness). Policies are
operator supplied and need independent validation. No ownership, tenant, role hierarchy, cross-user
policy, privacy assumption, IDOR/BOLA label, severity/CVSS/CWE or federation-wide claim is inferred.

The centralized HttpClient sends at most one service and one entity JSON POST, sequentially in that
order. Attempts include failures; one failed probe does not prevent the other selected probe. There
are no retries, concurrency, enumeration, key guessing, ID mutation, multi-representation requests,
response-derived IDs, SDL-driven follow-ups, subgraph discovery or vendor-specific checks. Existing
timeout, proxy, TLS, redirect and response bounds remain intact. Cross-origin final responses cannot
establish access; centralized redirect consent and request-context response capture are reused.

Only attempted requests create `FEDERATION_SECURITY_PROBE` Evidence with ACTIVE mode, selected
endpoint/probe, Phase 16 and schema source references, exact query/variables, timestamp, POST,
bounded response/status/headers/duration, normalized error, outcome, policy and optional evaluation.
Entity keys are deliberate operator request data; outgoing auth headers and proxy credentials are
not persisted. Known credential echoes are withheld by the existing probe-specific capture boundary,
without generic redaction or changes to earlier evidence.

`ActiveExecutionScanResult.federation_security` and reporting composition are additive and omitted
from canonical JSON when disabled. The stage follows earlier independently consented active stages;
evidence ordering for those stages is preserved. Human sections are Federation Security and
conditional Federation Security Findings, always before the final single Safety Notice. Phase 31
projects safe service/entity policy facts, typename/key names and Findings, never SDL/key values.
Phase 27
continues consuming only ordinary execution containers, never federation probes.

MockTransport tests and `uv run python tests/fixtures/phase29_target.py --smoke` exercise only loopback
with fake headers: observation, DENY violations, denials, null/wrong identity, independent network
failure, exact budgets and zero-request disabled/declined/non-interactive paths. No dependency,
public target or real credentials are required. Apollo-specific functionality, query-cost analysis
and other future federation families remain out of scope. Phase 30 independently introduces bounded
Subscription/WebSocket validation.

### Phase 30 — Subscriptions & GraphQL over WebSocket Security

Implemented as an additive ACTIVE capability, disabled by default. `--subscription-review` requires
ordinary anonymous or Phase 14 header context; named authentication contexts are rejected. Dependent
options are `--subscription-expect-deny`, `--subscription-variables`, `--subscription-init-payload`
and `--subscription-ws-url`. The CLI explicitly selects one eligible retained Subscription and shows
its exact document, variables, policy, endpoint, protocol offers and bounds before the independent
**Execute subscription / WebSocket security validation? [y/N]** prompt. Non-interactive, empty,
declined and disabled paths open zero connections. Other phases' consent never authorizes Phase 30.

`graphql/subscriptions.py` validates local inputs/documents; `application/subscriptions.py` composes
the existing safe result into a terminal `SubscriptionSecuritySession`. Candidate sources are exact
retained Phase 16 `SUBSCRIPTION_SURFACE` records, rechecked against the Phase 6 parsed schema and raw
introspection. Query/Mutation fields cannot become candidates and Phase 7 interest rules are unchanged.
The shared Phase 8 field-document generator handles required inputs, semantic placeholders, minimal
selections and recursion guards. Subscription generation is local, independent per field and never
adds collection bounds. Native schema validation checks exactly one anonymous Subscription root.

Variables overrides replace only existing generated keys after selection. Native input coercion is
used for validation; original valid JSON types/values remain the transmitted request. Variables and
init inputs each accept one object, at most 4096 UTF-8 bytes, without duplicate keys or non-finite
values. Init values remain private session state and appear only in `connection_init.payload`.
No default auth keys are invented and headers are not copied into init. Public models retain only
the presence/byte count of init material. Handshake headers remain private under Phase 14 rules.

WebSocket URLs derive by http→ws / https→wss with the retained port/path/query. Explicit overrides
must match the selected HTTP credential origin (host, effective port and security scheme), with no
userinfo or fragment. No endpoint/path discovery, cross-origin forwarding or redirect following is
allowed. Origin and WebSocket negotiation headers supplied through `-H` are rejected before connect;
this phase is not Origin/CSWSH testing. The centralized `infrastructure/websocket.py` adapter uses
the synchronous `websockets` API, the only added dependency, rather than custom WebSocket framing.
It offers `graphql-transport-ws`, then `graphql-ws`, in one handshake, honors explicit HTTP(S) proxy,
TLS and headers, disables environment proxies, compression and periodic client pings, and uses a
private non-propagating logger. Unsupported/no protocol terminates without fallback or reconnect.

The modern sequence is init → ACK → subscribe (`id=1`) → next/error/complete; supported JSON pings
receive canonical empty pong responses and terminal cleanup sends complete. Legacy uses init → ACK
→ start (`id=1`) → data/error/complete, counts keepalives and cleans up with stop/connection_terminate.
Both send the exact document and variables without operationName. Hard budgets are one connection,
one selected Subscription, one start and at most one application event. Twenty inbound frames,
including transport controls/keepalives, and a maximum 1 MiB message size bound the exchange. Excess
traffic terminates as indeterminate. Handshake, ACK and first-event waits are capped at 10 seconds
each or the smaller target timeout; an 11-second socket write guard avoids an unbounded send while
allowing application receive deadlines to classify silence. Close has a one-second timeout.

Canonical schema/provenance/plan/variables/private init/settings are rebuilt and compared immediately
before connection and again after ACK before start. A changed plan or request context cannot obtain
an additional start. The session is terminal even after decline/failure; no retries, concurrency,
reconnects, multiplexing or downstream stage handoffs exist. It never triggers a Mutation/event,
enumerates subscriptions/IDs, or derives follow-ups from response data.

`EVENT_RETURNED` requires GraphQL data containing the selected root with a non-null value and no
errors. ACK alone, start alone, null, complete-before-event, malformed frames and generic errors do
not establish access. `EXPLICIT_DENIAL` requires HTTP 401/403, modern protocol close 4401/4403, or the
existing exact authorization-error classifier. Generic legacy close codes aren't promoted to denial.
`NO_EVENT_BEFORE_TIMEOUT` means no event was observed, never protection; protocol ambiguity is
`INDETERMINATE` and normalized transport failure is `NETWORK_FAILURE`.

Default OBSERVE retains observations without policy evaluation or Findings. Explicit operator DENY
plus EVENT_RETURNED is VIOLATED and produces only `SUBSCRIPTION_AUTHORIZATION_FAILURE`, human label
**Subscription authorization weakness**. Explicit denial satisfies DENY; other outcomes remain
UNRESOLVED. Wording is scoped to the selected endpoint/field/current supplied context and operator
expectation, without inferred ownership, identity, tenancy, roles or global subscription policy.
No severity/CVSS/CWE is assigned.

Only an actual connection attempt creates `SUBSCRIPTION_SECURITY_PROBE`, preserving exact query and
variables, source schema references, time/duration, safe handshake status, negotiated protocol,
ACK/start/event/frame counts, close code, outcome/evaluation and one bounded terminal frame. Init,
handshake credentials and arbitrary wire logs are excluded; the established explicit request-secret
boundary withholds a complete echoed frame rather than editing its contents. Prior evidence remains
unchanged. `ActiveExecutionScanResult.subscription_security` and its report counterpart are omitted
when disabled. Console/Markdown/HTML add **Subscriptions & GraphQL over WebSocket**, with conditional
**Subscription Security Findings**; Safety Notice remains last and appears once. Phase 31 includes
safe protocol/presence/ACK/event-count/outcome/policy facts and Findings, never URLs, variables,
init values or frames. Inference count and Phase 27 HTTP baselines remain unchanged.

Offline tests combine mocked transports with `tests/fixtures/phase30_target.py`, which mocks HTTP
schema acquisition and serves real loopback WebSockets. Its `--smoke` path exercises both protocols,
OBSERVE, DENY violation, explicit denial, null/error/malformed/timeout/disconnect/unsupported protocol
and private init/header authentication, plus zero-connection disabled/declined/non-interactive cases.
No public target or real credentials are needed. Origin attacks, protocol fuzzing, duplicate init,
ID collisions, flooding, cross-user comparisons, JWT mutation, event triggering and general
WebSocket scanning remain future work.

### Phase 31 — Whole-Scan AI Security Interpretation

Implemented as an additive interpretation-only extension of optional `--ai`, after all
single-context deterministic work. It adds no target HTTP/WebSocket activity, probes, payloads,
Findings, Evidence, scores or security decisions. The deterministic engine remains authoritative.
Named-context/differential AI (including Phase 19 and the special named IDOR route) remains
unsupported. No new dependency or command/option is introduced.

`ai/security_context.py` explicitly reads named project-owned fields into typed `AISecurityFact`
and `AICapabilityCoverage` models. It never serializes a result graph/report/Evidence and redacts
it afterward. `ai/context.py` composes these with existing operation/schema context. Safe fields
are enums, validated GraphQL identifiers/paths, bounded counts, presence Booleans, operator-policy
provenance and local references. Structural reason prose and target values are excluded.

| Source | Safe semantic projection |
| --- | --- |
| Phase 16 | All nine candidate enums, related operation kind/name/type; review candidates only |
| Phase 17/18 | Probe type, fixed multiplicity/depth/list-edge counts, classified outcome |
| Phase 20/21/22 | Operation/argument, object outcome, expected policy/evaluation/provenance, seed/attempt/candidate counts |
| Phase 23/24 | Mutation/input path/category, expected DENY and outcome/evaluation; no automatic Finding |
| Phase 25 | Existing IDOR Finding type, anonymous/supplied-context mode, baseline/policy outcomes |
| Phase 26 | JWT/opaque kind, allowlisted algorithm, presence-only header/claim names, temporal enums, probe outcomes/Findings |
| Phase 27 | Ordinary baseline classification, fixed planned/actual counts, scoped control type, policy and Finding |
| Phase 28 | Mutation/Upload path, variant, baseline state, policy outcome/Finding |
| Phase 29 | Service SDL-returned Boolean/policy; entity typename/key names, outcome/policy/Findings |
| Phase 30 | Subscription name/protocol, header/init presence, ACK/start Booleans, event count, outcome/policy/Finding |
| Ordinary Phase 9/10 | Existing priorities/categories, generation, selection, decision and exact execution classification |

Coverage distinguishes not_enabled, not_present, prepared, partial, executed and local_only.
No unsupported differential coverage is manufactured. AI fact categories are FINDING,
POLICY_VIOLATION, POLICY_SATISFIED, SECURITY_OBSERVATION, UNRESOLVED and REVIEW_CANDIDATE, not
severities. Tier assignment only arranges existing classifications for presentation; it does not
reevaluate policies or create Findings. Existing Finding references are used locally to avoid
prioritizing the same associated violation twice. Policy counts count evaluations, not their
accompanying Finding twice.

Each fact receives a stable locally generated `SF1`, `SF2`, ... reference after deterministic
tier ordering. Findings precede unaccompanied policy violations, explicit controls/satisfied
policies, unresolved/runtime observations, structural reviews and ordinary operations. Retained
workflow order is stable within each tier; ordinary operations retain Phase 7 ordering. Reduction
removes operations first, schema summaries second, lowest-tier facts last. Exact outgoing UTF-8
serialization, including self-counting metadata, must be at most **12,000 bytes**, with at most
**12 ordinary operations**. The unchanged 8192-token context/2048-token output settings are kept;
the original byte cap is deliberately not increased while prompt/schema grow. Bytes are a hard
payload bound, not an exact tokenizer measurement. Oversized context is reduced deterministically
rather than sent; truncated model output is rejected and may trigger bounded regeneration (Section 22).

AI-014 replaces generated fact restatements with the version-2 referenced interpretation contract
specified in Section 22. Application code renders execution totals, per-operation metadata and
scoped control facts. The model generates only an interpretive summary (2-4 sentences,
180-350-character guidance, 800-character ceiling), exactly one interpretation/follow-up for
each supplied operation (300/220 characters, at most 12 operations), up to three global insights
(350/220 characters, each with 2-3 distinct references), and up to two limitations (150-300-character
guidance, 500-character ceiling). Context reduction and its privacy allowlist are unchanged.
Exact operation coverage and strict schema/reference requirements remain hard gates. Provider
output-limit termination remains hard and retryable. Existing prose/execution/completion checks
now use shared field-level withholding for unsupported/contradictory assertions and visibly
incomplete fragments, with distinct notices. Safe deduplicated quality_warnings accompany usable interpretations and
never trigger regeneration. SUCCESS means structural usability, not factual correctness. AI prose
may be inaccurate and requires manual validation against authoritative deterministic facts.
A shared static warning precedes every human AI result. No general NLP proof system is introduced.
The fixed 2048-token output budget and cumulative ten-attempt hard-failure limit are unchanged.
See Section 22 for the hard/advisory boundary and quality-warning semantics.

AI receives no credentials, tokens/claim values/signatures, object or neighbor IDs, business
values, variables/documents, upload paths/names/bytes/hashes, federation SDL, target/WebSocket
URLs, init/event/frame values, raw responses/errors, schema descriptions or Evidence UUIDs/objects.
GraphQL names remain untrusted data. The local-only Ollama adapter uses
stream=false, think=false, temperature=0, no transport retries, per-request finite timeout and no tools.
The application allows at most ten attempts only after hard structural validation failure, with
safe category corrections and one accepted interpretation maximum (Section 22). Invalid
projection, unavailable provider or invalid output is non-fatal to scanning and reporting.
Hard-rejected output is not rewritten, repaired, replayed or retained in results.
Unflagged prose is retained unchanged; unsupported assertions are withheld with a static notice
before the result reaches console or canonical/human reports. The local
`scripts/check_ollama.py` acceptance path described in Section 22 exercises this same contract
with mocked target requests and bounded loopback regeneration; it downloads no model and retains
no raw model reply. No generic redaction is introduced.

Shared `ai/sections.py` supplies only the existing AI section in console and human reports:
application-owned execution facts and scoped controls, Interpretive Summary, Operation Analysis,
Cross-Operation Review Themes and Limitations. JSON persists validated interpretation
and safe context metadata under optional `ai_interpretation`; raw AI input/result graphs are not
persisted there. Report schema version is 2; only the bounded allowlisted reference projection
and safe usage metadata/quality-warning codes accompany the interpretation. The additive warning
field keeps report/AI version 2 unchanged. Safety Notice stays final exactly once.

Offline `tests/fixtures/whole_scan_ai.py` composes real project-owned results with fake canaries;
`tests/unit/test_whole_scan_ai.py` captures the exact mocked Ollama request and exercises all
supported capabilities, privacy, stable truncation, scoped outcomes, reference rejection and
report/isolation behavior. CLI regressions cover disabled AI, bounded regeneration and identical
scanner request sequences. No public target or real credentials are used. Phase 32 changes only the human presentation described below; no future vulnerability
functionality is implemented.

### Phase 32 — CLI & Human Reporting UX Simplification

Implemented as a presentation-only progressive-disclosure layer. `build_assessment` consumes the
existing report-facing projection of completed project-owned results and returns one immutable
`AssessmentPresentationSummary`. It holds small labels, counts and scoped references, never raw
Evidence, transport objects or copied capability graphs. It does not inspect response bodies,
evaluate policy, reinterpret schemas/JWTs/frames, or call AI. Existing report projections provide
technical details; no second capability analysis is introduced.

Every CLI invocation first renders a compact GQLSleuth header with the installed package version
and author attribution. The root Typer group's argument-parsing hook covers eager help, bare
commands, and future subcommands; a per-context marker prevents duplicate headers, including
nested groups. Resilient parsing for completion remains quiet. The version command retains its
ordinary version line below the common header. A transient Rich status runs during deterministic
scanning, stops before
ACTIVE previews/prompts, and resumes with a separate interpretation message during optional local
AI inference. ASCII spinner frames support legacy terminals; redirected output receives one
plain status line per stage. Status contexts close on failure and before final assessment/report
output. These indicators neither initiate work nor change request ordering or inference counts.

Findings count only retained Finding objects. Additional violations exclude policy events already
represented by those Findings. Scoped controls come from existing satisfied policies, explicit
denials or supported rejection/control outcomes. Unresolved includes enabled checks with existing
unresolved/indeterminate/network/timeout/baseline-unusable outcomes, not disabled capabilities or
schema review candidates. No severity, grade, score or global protection conclusion is created.

Capability order is explicit: Authentication & Tokens, Object Authorization, IDOR / BOLA, Mutation
Authorization, Sensitive Inputs, Rate Limiting & Abuse Controls, File Upload Security, Federation
Security, Subscriptions & WebSocket, Query Multiplicity, Query Depth, Sequential Object Discovery.
Within each source, retained result order is preserved. Structural candidates appear in Prioritized
Review. Default caps are 10 Findings, 8 Prioritized Review items, 5 limitations and 3 AI insights;
omissions are counted explicitly. Verbose summary collections are capped at 20 items. Prioritized Review prioritizes
additional policy violations, unresolved attempted checks, structural candidates, then ordinary
CRITICAL/HIGH-interest operations not already represented more strongly. Findings preserve
workflow/source order rather than receiving a new severity ranking.

The human metric **Prioritized review items** counts structural/sensitive-input items plus
unrepresented CRITICAL/HIGH-interest operations; it excludes policy-violation and attempted
unresolved rows also shown in that view. **Operation Review Candidates** contains the complete
positive-score operation set, while **Structural review candidates** counts the separate
schema-derived set. These collections can overlap and their counts are not additive. Human
labels do not rename canonical `security_review_candidate_count` or change report schema version 2.

Verbose output and human reports group Discovery & Schema, Attack Surface, Operations & Execution,
Authentication & Authorization, GraphQL Runtime Controls, Specialized Surfaces and Evidence /
Errors / Limitations. Existing privacy-aware technical projections and bounded response displays
are reused. Human reports lead with Assessment Summary, GraphQL Attack Surface and existing
Security Findings, followed by validation/review and full AI interpretation when present, then
technical groups. HTML uses native closed `details`; Markdown uses nested headings. Safety Notice
is final exactly once. Named-context differential presentation remains pairwise.

Human console and Markdown/HTML sections show shared endpoint context once per group,
rather than on every child item. Multiple endpoints use first-seen group order and retain
item order within each group; differential context labels and exceptional endpoint references
remain explicit. Shared human-only projections handle this grouping without removing endpoint
fields from canonical JSON, domain records or Evidence. Interactive ACTIVE consent previews
retain explicit target context before selection and confirmation.

Post-scan human views use shared collection budgets: 20 inventory rows and 10 detailed blocks
per technical section, applied before endpoint grouping. Generated Queries and SAFE executions
lead with counts and compact tables. Routine SUCCESS bodies are omitted; errors, safety/limit
skips and unresolved outcomes remain detail candidates, except routine SAFE per-scan budget
skips, which use counts and a concise aggregate statement rather than individual detail blocks.
Human limitations group matching endpoint/stage/code/whitespace-normalized messages with a
record count; material limitations precede routine SAFE budget groups. Distinct limit reasons
remain separate, and canonical records are never grouped or removed. Retained Finding/capability references
keep supporting executions eligible for detail, and selected/attempted support receives space
before ordinary exceptions without changing operation scores or retained ordering. Unselected
Mutation and capability candidates use inventories; selected/attempted and blocked cases retain
bounded detail. Every collection limit states how many items are shown and points to exhaustive
canonical JSON. Verbose means more analyst detail, not an evidence dump. AI presentation and
exact ACTIVE consent previews are outside these post-scan collection limits. Rendering does
not mutate records, reclassify results, or alter report schema version 2.

Important Limitations uses a shared human-only summary in compact/verbose console and
Markdown/HTML. Execution outcomes count affected query/mutation executions rather than individual
GraphQL error objects, naming at most three affected operations. Larger sets refer to detailed
results. Standard SAFE budget reasons retain their recorded limit and aggregate skip count;
state-changing-name safety skips may share that known cause, while distinct safety reasons remain
separate. Transport diagnostics are not counted again alongside their primary network outcome.
Discovery failures count probed paths within each origin; operation summaries preserve endpoint
scope when multiple endpoints are present. Arbitrary application error prose stays in technical
details. Existing 5/20 summary limits and 20/10 technical scaling budgets are unchanged, and
canonical operation-level errors/limitations remain exhaustive.

Completed console output separates major sections with width-aware Rich rules. Endpoint
subheadings and operation blocks use whitespace rather than nested boxes. Console structural
headings are uppercase; operation names, context labels and request content retain their casing.
EXECUTION, REQUEST and RESPONSE share one heading style; internal labels are subordinate.
Operation titles directly precede EXECUTION, with one blank line between operation blocks.
Priority fields in tables and detail rows reuse the existing semantic priority palette, retaining
their text when color is disabled. These console conventions do not change report heading casing.
Human execution
details distinguish Execution, Request (GraphQL document and Variables), and Response (Metadata
and Body); unattempted operations do not gain empty request/response blocks. Markdown preserves
heading depth, using bold subsection labels beyond six levels; HTML uses semantic groups,
subheadings and self-contained CSS. Methodology, empty states and collection notices are secondary
to results. Detail-section totals describe rendered entries, not structural-candidate totals.
Human schema-review wording explains result-limit inputs and object-relationship loops while
retaining qualifications about runtime controls. Canonical candidate names, facts, request
artifacts and ACTIVE consent previews are unchanged.

Human views use shared readable category labels and schema-review titles (Result Size Limit,
Complex / Nested Input, and Recursive Relationship Review). Rule explanations describe matched
schema locations in plain language before retaining exact technical paths, keywords and score
contributions. Query safety skips explain precautionary avoidance of actions that may modify data.
"Execution attempted" means a matching retained execution-evidence record exists; transport
failures count as attempts and do not guarantee that a server received the request. Internal
category/rule identifiers, canonical reasons, scoring and JSON remain unchanged. These wording
projections do not alter console/report layout, scaling, or AI input and interpretation behavior.

Canonical JSON/model/evidence relationships and Phase 31 AIContext, prompts, validation, serialized
Ollama request and inference count are unchanged. No new networking or dependencies. Exact selected
ACTIVE requests remain visible before each separate default-NO consent, even without verbose.
Ctrl+C at any ACTIVE prompt ends the entire scan interaction with `Scan cancelled by user.`
and exit code 130, without later stages or target requests. Terminal input aborts (including EOF)
also terminate the interaction. Enter retains each prompt's stated default/skip behavior, and
declining confirmation still declines only that capability's batch.
After the SAFE workflow and before any ACTIVE preview or prompt, a compact **Pre-ACTIVE Context**
shows the target, ACTIVE mode, confirmed/probable endpoints, separate introspection/retrieval
states, and per-endpoint schema operation counts. Missing schema counts remain unavailable.
Surface-supported groups use retained Query attempts, recursive-graph candidates and Mutation
counts, and list Mutations before Query-Shape and Query-Depth to match the interactive order;
explicitly requested optional groups are labeled separately. These are context, not
eligibility guarantees or Findings/control conclusions: existing previews still validate requests
and require the same selections/confirmations. No probe is prepared by this view, and the final
assessment remains after ACTIVE execution. SAFE mode receives no additional summary.
Offline tests preserve request traces, privacy canaries, source data, report JSON and AI payloads;
`uv run python tests/fixtures/phase32_smoke.py` creates eight representative presentation artifacts
under ignored `reports/phase32`, using only mocked transports and fake data. No Phase 33 scope.

## 35. MVP definition

The first meaningful MVP should be able to:

- Accept a base URL or direct endpoint.
- Discover common GraphQL endpoint paths.
- Confirm probable GraphQL behavior.
- Test introspection.
- Retrieve and parse an available schema.
- List queries and mutations.
- Prioritize security-relevant operations.
- Generate minimal read-only queries.
- Execute selected safe queries.
- Preserve structured evidence.
- Generate a JSON or Markdown report.
- Operate without AI.
- Prevent mutation execution in safe mode.

The MVP does not require active mutation testing or AI integration.

## 36. Future possibilities

Potential future improvements include:

- Custom endpoint wordlists.
- JavaScript endpoint extraction.
- Persisted authentication context profiles (CLI-only named contexts are implemented in Phase 15).
- General query-cost/complexity analysis beyond the single bounded Phase 18 depth probe.
- Broader rate-limit analysis beyond the fixed operator-policy sequence implemented in Phase 27.
- Further Subscription security checks beyond the single bounded Phase 30 policy probe.
- Further file-upload checks beyond the benign, bounded policy validation implemented in Phase 28.
- Further federation checks beyond the bounded SDL/entity policy probes implemented in Phase 29.
- Apollo-specific checks.
- Further WebSocket-specific security testing beyond Phase 30's two supported GraphQL protocols.
- Burp Suite integration.
- SARIF output.
- Plugin system.
- Custom rule packs.
- External asset discovery integrations.
- Docker distribution.
- PyPI publication.
- Web interface.
- Collaborative reporting.
- CI/CD security testing mode.

These features are outside the initial scope and must not be implemented prematurely.

## 37. Key design decisions

### Deterministic engine first

The core scanner must work without AI.

### AI as an assistant

AI may interpret and prioritize but must not become the source of truth.

### Safe by default

Read-only behavior is the default. Active functionality requires explicit authorization.

### Evidence over claims

The tool should preserve what it observed and avoid unsupported vulnerability declarations.

### Modular architecture

HTTP, GraphQL parsing, rules, reporting, AI and CLI concerns must remain separated.

### Incremental implementation

Only the current roadmap phase should be implemented at a given time.

### Professional reporting

Results should be understandable by both technical reviewers and security stakeholders.

### Authorized testing only

The project must consistently communicate its intended lawful and ethical use.

## 38. Success criteria

GQLSleuth will be considered successful when it can reduce the time required to move from an unknown application URL to a prioritized and documented view of its GraphQL attack surface.

A successful result should help a tester answer:

- Is GraphQL present?
- Where is the endpoint?
- Is introspection available?
- What operations are exposed?
- Which operations deserve attention first?
- What valid minimal queries can be generated?
- What was actually observed?
- What requires manual validation?
- What actions were performed in safe or active mode?

The final tool should demonstrate both cybersecurity knowledge and professional software engineering practices.
