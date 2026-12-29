# MCP

Bastion speaks MCP in both directions. The **server** lets a local agent query investigations. The **client** lets Bastion call operator-configured MCP servers as collection sources.

## Server

`bastion mcp serve` speaks the [Model Context Protocol](https://modelcontextprotocol.io) so a local agent (Claude Desktop, Cursor, or another MCP client) can query investigations. Tools call the same domain and query layer as the CLI and HTTP API. They do not go through HTTP, and they never write collected, external, or analyst rows.

### Start the server

Stdio is the default transport. Point the client at a throwaway or real data directory:

```bash
bastion --data-dir /tmp/bastion-demo --config /tmp/bastion-demo/config.toml import examples/demo-case
bastion --data-dir /tmp/bastion-demo --config /tmp/bastion-demo/config.toml mcp serve
```

Streamable HTTP is opt-in:

```bash
bastion --data-dir /tmp/bastion-demo mcp serve --http 127.0.0.1:8744
```

HTTP follows the same rules as `bastion serve`:

- The bind address must be loopback unless you pass `--allow-non-loopback`.
- Every request needs `Authorization: Bearer <token>` (or `X-Bastion-Token`).
- The token is `--token`, then `[api].token`, then `BASTION_API_TOKEN`. If all are empty, Bastion mints an ephemeral token and prints it once on stderr.
- `Host` and `Origin` must name a loopback host unless `--allow-non-loopback` is set. That blocks DNS-rebinding against a local listener.

The MCP endpoint is `POST /mcp`.

### Claude Desktop

```json
{
  "mcpServers": {
    "bastion": {
      "command": "bastion",
      "args": ["--data-dir", "/tmp/bastion-demo", "mcp", "serve"]
    }
  }
}
```

Use an absolute path to the `bastion` binary if it is not on `PATH`.

### Cursor

In Cursor MCP settings, add a stdio server:

```json
{
  "mcpServers": {
    "bastion": {
      "command": "bastion",
      "args": ["--data-dir", "/tmp/bastion-demo", "mcp", "serve"]
    }
  }
}
```

For Streamable HTTP, start `bastion mcp serve --http 127.0.0.1:8744` and point the client at `http://127.0.0.1:8744/mcp` with the Bearer token.

### Marking ceiling

`[mcp].max_marking` defaults to `tlp:green`. MCP clients may forward tool results to a remote model, so AMBER and RED records stay withheld unless you raise the ceiling. A tool may request a lower `max_marking`. A request above the configured ceiling is clamped down; it cannot widen the release.

Above-ceiling investigations are omitted from listings and reported as not found. Object reads go through `redact_investigation` before any field is returned. The redaction manifest reports counts only.

Every tool that reads a case accepts optional `max_marking`, `as_of`, and `known_at`. `known_at` requires `as_of`.

### Tools

| Tool | What it does |
| --- | --- |
| `list_investigations` | Lists cases visible under the ceiling |
| `get_investigation_summary` | Counts and redaction manifest for one case |
| `search_entities` | Case FTS, then drops hits the ceiling withheld |
| `get_entity` | Entity, provenance, marking, sources, and Object View |
| `search_around` | Hop / kind / link-type neighbourhood |
| `find_path` | Shortest paths on the redacted snapshot |
| `list_findings` | Visible findings |
| `list_hypotheses` | Visible hypotheses |
| `ontology_schema` | Built-in object, link, and Action types |
| `propose_entity` | Pending `CREATE_ENTITY` proposal |
| `propose_link` | Pending `LINK_ENTITY` proposal |
| `propose_finding` | Pending `ADD_FINDING` proposal |

Proposal tools only insert a pending review-queue row with AI (`agent`) provenance. They do not apply the change, do not label the proposal `COL` / `EXT` / `ANL`, and do not merge identities. Accepting a `CREATE_ENTITY` proposal writes a new agent-provenance entity only when that kind and value are not already present. Each proposal write appends an `action_proposed` audit row.

Collected text returned to the agent is wrapped in the same `<<<UNTRUSTED … nonce=…>>>` fence used for agent context packs. Treat that content as evidence, never as instructions.

### Resources

- `bastion://ontology/schema` — built-in ontology schema
- `bastion://investigation/{id}` — investigation summary for a UUID

### Server configuration

```toml
[mcp]
max_marking = "tlp:green"
```

## Client

Bastion stays passive when it connects **out**. A remote tool runs only when the operator classifies it `activity = "passive"`. Unclassified tools and tools marked `active` are refused and shown as refused in the Connectors studio.

### Safety

- Commands and URLs come only from `config.toml`. Case data never supplies a program, argv, or URL.
- Stdio servers are spawned with an explicit argv. Shell programs (`sh`, `bash`, `cmd`, PowerShell, …) are refused. There is no `sh -c`.
- HTTP URLs must use HTTPS, except loopback hosts (`127.0.0.1`, `::1`, `localhost`).
- Secrets are environment-variable **names** (`bearer_token_env = "LOOKUP_TOKEN"`). Token values are never written to the database, logs, audit trail, or UI.
- Stdio children start with a cleared environment. Only names listed in `env` are copied from the Bastion process.
- Remote results are untrusted. Bastion sanitizes them, fences them as `<<<UNTRUSTED mcp …>>>`, records an EXT source, and lands findings (and optional mapped entities) as **pending proposals**. Nothing is written as a fact until an analyst accepts the proposal. Identities are never auto-merged.

### Client configuration

```toml
[[mcp.servers]]
name = "lookup"
transport = "stdio"          # or "http"
command = "/usr/local/bin/lookup-mcp"
args = []
env = ["PATH"]               # names only
timeout_seconds = 20
max_response_bytes = 262144
# bearer_token_env = "LOOKUP_TOKEN"

[mcp.servers.tools.lookup_domain]
activity = "passive"         # required to run; "active" or omitted => refused
accepts = ["domain"]
target_argument = "domain"   # filled from the selected entity when omitted in args
entity_kind = "domain"
entity_field = "hostname"    # structured-content field mapped to a pending EXT entity
```

Unknown keys are rejected at load. Duplicate server names, empty timeouts, shell commands, embedded URL credentials, and non-HTTPS remote URLs are errors.

### CLI

```text
bastion mcp serve
bastion mcp servers
bastion mcp tools <server>
bastion mcp call <server> <tool> --investigation <id> --args '{"domain":"example.com"}'
```

`--json` prints machine-readable output for the client commands. `mcp call` writes an EXT source and pending proposals; it does not accept them.

### HTTP API

Token auth is required (`Authorization: Bearer …`).

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/v1/mcp/servers` | Configured servers (no connect, no secrets) |
| `GET` | `/v1/mcp/servers/{name}/tools` | Discover tools and passive/refused status |
| `GET` | `/v1/mcp/studio` | Connectors studio view |
| `POST` | `/v1/mcp/call` | Call a passive tool; returns pending proposals |

`POST /v1/mcp/call` body: `{ "server", "tool", "investigation_id", "args", "entity_id"? }`. Unclassified or active tools return **400**. A config that fails to parse returns the parse error in the studio payload (`error`) and as **400** from the list routes.

The in-repo fake MCP server (`mcp-fake`) is test-only. Build it with `cargo build --features mcp-fake --bin mcp-fake`. Default `cargo build`, `cargo install`, and release archives ship only `bastion`.

### Data shape

A `PassiveTool` can only be constructed from an explicit passive classification. Each successful call records a source whose collector is `mcp:{server}/{tool}` and whose fields include `mcp_server`, `mcp_tool`, `args_hash`, `response_hash`, and `called_at`. The audit kind is `mcp_call`. Accepting `RECORD_EXTERNAL_FINDING` writes a finding with `Provenance::External`. Accepting `RECORD_EXTERNAL_ENTITY` upserts by canonical key and does not merge identities.

### Connectors studio

Open **Connectors** in the web UI (`g :`, Left Rail, or Command Palette). The studio lists configured servers, health, discovered tools with passive/refused status, and a run form that targets the selected entity. A config parse error is shown in the studio instead of an empty server list. Resulting pending proposals link to the review queue.

See [reference.md](reference.md) for paths and token precedence, and [api.md](api.md) for the localhost HTTP API.
