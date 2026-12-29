# MCP server

`bastion mcp serve` speaks the [Model Context Protocol](https://modelcontextprotocol.io) so a local agent (Claude Desktop, Cursor, or another MCP client) can query investigations. Tools call the same domain and query layer as the CLI and HTTP API. They do not go through HTTP, and they never write collected, external, or analyst rows.

This page covers the MCP **server**. Connecting Bastion to other MCP servers is a separate client path.

## Start the server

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
- Every request needs `Authorization: Bearer <token>` (or `X-Osint-Token`).
- The token is `--token`, then `[api].token`, then `BASTION_API_TOKEN`, then `OS_INT_API_TOKEN`. If all are empty, Bastion mints an ephemeral token and prints it once on stderr.
- `Host` and `Origin` must name a loopback host unless `--allow-non-loopback` is set. That blocks DNS-rebinding against a local listener.

The MCP endpoint is `POST /mcp`.

## Claude Desktop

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

## Cursor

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

## Marking ceiling

`[mcp].max_marking` defaults to `tlp:green`. MCP clients may forward tool results to a remote model, so AMBER and RED records stay withheld unless you raise the ceiling. A tool may request a lower `max_marking`. A request above the configured ceiling is clamped down; it cannot widen the release.

Above-ceiling investigations are omitted from listings and reported as not found. Object reads go through `redact_investigation` before any field is returned. The redaction manifest reports counts only.

Every tool that reads a case accepts optional `max_marking`, `as_of`, and `known_at`. `known_at` requires `as_of`.

## Tools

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

## Resources

- `bastion://ontology/schema` — built-in ontology schema
- `bastion://investigation/{id}` — investigation summary for a UUID

## Configuration

```toml
[mcp]
max_marking = "tlp:green"
```

See [reference.md](reference.md) for paths and token precedence, and [api.md](api.md) for the localhost HTTP API.
