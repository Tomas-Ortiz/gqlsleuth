# GQLSleuth

**GQLSleuth** is an open-source Python CLI for **authorized GraphQL security assessments**. It helps security testers discover GraphQL endpoints, inspect schemas and operations, run controlled checks, and review evidence-backed results.

**SAFE is the default · Explicitly confirmed ACTIVE testing · Optional local AI**

[PyPI](https://pypi.org/project/gqlsleuth/) · [Releases](https://github.com/Tomas-Ortiz/gqlsleuth/releases) · [Detailed user guide](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/docs/USER_GUIDE.md)

> **Authorized testing only.** GQLSleuth sends real requests to the target. ACTIVE operations can change application state; review each preview before confirming execution.

## Demo

![GQLSleuth demo — ACTIVE assessment with local AI](https://raw.githubusercontent.com/Tomas-Ortiz/gqlsleuth/main/assets/gqlsleuth-demo.gif)

*ACTIVE + AI demonstration against an intentionally vulnerable GraphQL training application (DVGA on Pentest Ground).*

## What it does

- **Endpoint discovery and schema inspection:** Finds common GraphQL paths, confirms endpoints, performs introspection, and handles certain depth/complexity restrictions with bounded fallbacks.
- **Operation inventory and prioritization:** Lists Queries, Mutations and Subscriptions with stable IDs; highlights operations and schema structures worth reviewing based on deterministic signals.
- **SAFE scanning:** Generates and executes conservative read-only Queries. Inspect retained Query responses without repeating requests.
- **Controlled ACTIVE testing:** Select and confirm eligible Mutations or other bounded security checks. Destructive Mutation names are blocked; ACTIVE never executes everything automatically.
- **Security review:** Supports authorization, authentication, sensitive input, IDOR/BOLA, rate limiting, file upload, federation, Query shape/depth and WebSocket Subscription assessments, subject to capability-specific options and limits.
- **Optional local AI and reports:** Uses Ollama to interpret completed scans (advisory only) and exports JSON, Markdown or standalone HTML reports.

GQLSleuth **supports the analyst; it does not replace manual security testing or automatically prove that an operation is vulnerable**.

## Installation

Requires **Python >=3.13**. CI currently validates Python 3.13 on Windows and Ubuntu; macOS is not part of the CI matrix.

Create and activate a virtual environment:

**Windows (PowerShell)**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS (shell)**

```bash
python3.13 -m venv .venv
source .venv/bin/activate
```

Install the published package from PyPI:

```bash
pip install gqlsleuth
gqlsleuth version
gqlsleuth --help
```

To upgrade an existing installation, run `pip install --upgrade gqlsleuth`.

The virtual environment avoids modifying system-managed Python installations (especially on Kali Linux). If the shell cannot locate `gqlsleuth`, use the activated environment or run `python -m gqlsleuth`.

For repository development, use `uv` as documented in [CONTRIBUTING.md](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/CONTRIBUTING.md).

## Quick Start

Replace `https://authorized.example/graphql` with an **endpoint you are authorized to test**. The example domain is a placeholder.

**Default SAFE scan** — discovers, inspects and executes conservative Queries:

```bash
gqlsleuth scan https://authorized.example/graphql
```

**More technical output:**

```bash
gqlsleuth scan https://authorized.example/graphql --verbose
```

**Controlled ACTIVE scan** — prompts for selection and explicit confirmation before eligible actions:

```bash
gqlsleuth scan https://authorized.example/graphql --mode active
```

**Add local AI interpretation** — requires an existing [Ollama](https://ollama.com/) installation with `qwen3:8b`:

```bash
ollama pull qwen3:8b
gqlsleuth scan https://authorized.example/graphql --mode active --ai
```

**Generate reports:**

```bash
gqlsleuth scan https://authorized.example/graphql -f json,markdown,html -o ./reports
```

**Supply an authentication header:**

```bash
gqlsleuth scan https://authorized.example/graphql -H "Authorization: Bearer TOKEN"
```

AI is optional and uses the local Ollama service at `http://127.0.0.1:11434` when enabled.

For named-context comparisons, transport options and dedicated checks, see the [detailed user guide](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/docs/USER_GUIDE.md).

## Capability reference

In addition to generic SAFE/ACTIVE scanning, GQLSleuth offers opt-in workflows for specific checks:

| Area | Capabilities |
| --- | --- |
| **Authorization** | Object and nested authorization review, named-context differential review, explicit DENY-policy validation, IDOR/BOLA discovery and validation, Mutation authorization, sensitive input validation |
| **Query behavior** | Alias/batch multiplicity, bounded Query depth, rate limiting and abuse controls |
| **Authentication** | Bearer-token and authentication-control checks |
| **GraphQL features** | File uploads, federation and WebSocket Subscriptions |

Most dedicated tests need explicit flags, known inputs and/or confirmation; **they are not automatically executed by `--mode active`**. See the [capability reference](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/docs/USER_GUIDE.md#capability-reference) for prerequisites, exact CLI syntax, limits and interpretation.

## Understanding the results

GQLSleuth distinguishes several kinds of output:

- **Findings:** Deterministic, evidence-linked conclusions; some depend on an explicit expectation supplied by the tester.
- **Prioritized Review / candidates:** Operations and structures worth investigating, **not confirmed vulnerabilities**. CRITICAL/HIGH indicate review interest, not CVSS severity.
- **Controls observed and unresolved checks:** Results of the exact requests or policies evaluated, not assurance about the entire application.
- **AI-assisted interpretation:** Optional advisory hypotheses and next steps based on bounded scan facts. AI neither executes target requests nor creates Findings or Evidence.

A completed scan exits 0 even if target requests fail or no endpoint is confirmed; inspect the results and limitations rather than treating the exit code as a security verdict.

A successful GraphQL operation, HTTP 200, or enabled introspection alone does **not** prove a security vulnerability. Likewise, zero Findings does not establish that a target is secure.

## Safety and limitations

- SAFE never executes Mutations or Subscriptions. Read-only GraphQL Queries still reach the application; assess their potential effects and testing authorization.
- ACTIVE requires explicit entry and separate confirmations. Generic Mutations use generated placeholder inputs that may not be valid for a specific application; they are not automatically retried with guessed values.
- Cross-origin redirects require explicit consent before transmission; approval can forward configured authentication headers, cookies and request bodies. Read the CLI warning before approving.
- Reports can contain exact GraphQL variables and raw application responses, including sensitive data. Review and protect them before sharing.
- Local AI is optional. Its conclusions require analyst validation and cannot override deterministic results or consent decisions.

See [Security policy](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/SECURITY.md) for privately reporting vulnerabilities **in GQLSleuth itself**.

## Documentation

- [Detailed user guide](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/docs/USER_GUIDE.md) — CLI options, introspection behavior, output, security capabilities, constraints and AI.
- [Architecture and project specification](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/docs/ARCHITECTURE.md) — design decisions and technical internals.
- [Contributing](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/CONTRIBUTING.md) — development environment and validation.
- [Changelog](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/CHANGELOG.md) — version-by-version changes.
- [Release procedure](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/docs/RELEASING.md) — packaging, validation and PyPI publishing.
- [Local demonstration](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/examples/README.md) — test without an external target.

## License

GQLSleuth is released under the [MIT License](https://github.com/Tomas-Ortiz/gqlsleuth/blob/main/LICENSE).
