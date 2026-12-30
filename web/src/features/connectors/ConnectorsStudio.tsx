import { useCallback, useEffect, useMemo, useState } from "react";
import type { ApiClient } from "../../api/client";
import type {
  Entity,
  McpCallOutcome,
  McpConnectorsStudioView,
  McpStudioServerRow,
  McpStudioToolRow,
} from "../../api/types";

type Props = {
  client: ApiClient;
  caseId?: string | null;
  entities?: Entity[];
  selectedEntityId?: string | null;
  onOpenReview?: () => void;
};

export function ConnectorsStudio({
  client,
  caseId = null,
  entities = [],
  selectedEntityId = null,
  onOpenReview,
}: Props) {
  const [view, setView] = useState<McpConnectorsStudioView | null>(null);
  const [busy, setBusy] = useState(false);
  const [runBusy, setRunBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [serverName, setServerName] = useState("");
  const [toolName, setToolName] = useState("");
  const [argsText, setArgsText] = useState("{}");
  const [outcome, setOutcome] = useState<McpCallOutcome | null>(null);

  const reload = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const next = await client.getMcpStudio();
      setView(next);
      setError(next.error ?? null);
      setServerName((current) => current || next.servers[0]?.name || "");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load connectors studio");
    } finally {
      setBusy(false);
    }
  }, [client]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const selectedServer: McpStudioServerRow | undefined = useMemo(
    () => view?.servers.find((server) => server.name === serverName),
    [serverName, view],
  );
  const selectedTool: McpStudioToolRow | undefined = useMemo(
    () => selectedServer?.tools.find((tool) => tool.name === toolName),
    [selectedServer, toolName],
  );
  const selectedEntity = entities.find((entity) => entity.id === selectedEntityId) ?? null;

  const runCall = async () => {
    if (!caseId || !serverName || !toolName) {
      setError("Select a case, server, and passive tool before running.");
      return;
    }
    if (selectedTool?.refused) {
      setError(selectedTool.refusal_reason ?? "This tool is refused.");
      return;
    }
    setRunBusy(true);
    setError(null);
    try {
      const args = JSON.parse(argsText) as Record<string, unknown>;
      const next = await client.callMcpTool({
        server: serverName,
        tool: toolName,
        investigationId: caseId,
        args,
        entityId: selectedEntityId ?? undefined,
      });
      setOutcome(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : "MCP call failed");
    } finally {
      setRunBusy(false);
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col animate-fade-rise" data-testid="connectors-studio">
      <header
        className="flex flex-wrap items-end justify-between gap-3 border-b px-4 py-3"
        style={{ borderColor: "var(--border)", background: "var(--bg-1)" }}
      >
        <div>
          <div
            className="text-[10px] font-semibold uppercase tracking-[0.16em]"
            style={{ color: "var(--text-faint)" }}
          >
            Passive Collection
          </div>
          <h2 className="text-[15px] font-semibold tracking-tight">Connectors Studio</h2>
          <p className="mt-0.5 text-[12px]" style={{ color: "var(--text-muted)" }}>
            Outbound MCP servers. Tools run only when classified passive; results land as pending
            EXT proposals for review.
          </p>
        </div>
        <button
          type="button"
          className="rounded-[3px] border px-3 py-1.5 text-[11px]"
          style={{ borderColor: "var(--border)", color: "var(--text)" }}
          onClick={() => void reload()}
          data-testid="connectors-refresh"
        >
          {busy ? "Refreshing…" : "Refresh"}
        </button>
      </header>
      {error ? (
        <div
          className="border-b px-4 py-2 text-[12px]"
          style={{ borderColor: "var(--border)", color: "var(--danger)" }}
          data-testid="connectors-error"
        >
          {error}
        </div>
      ) : null}
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 overflow-auto p-4 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <section
          className="rounded-[3px] border p-3"
          style={{ borderColor: "var(--border)", background: "var(--bg-1)" }}
        >
          <h3 className="text-[12px] font-semibold">Configured servers</h3>
          <ul className="mt-2 space-y-2" data-testid="connectors-server-list">
            {(view?.servers ?? []).map((server) => (
              <li key={server.name}>
                <button
                  type="button"
                  className="w-full rounded-[3px] border px-2 py-2 text-left"
                  style={{
                    borderColor: server.name === serverName ? "var(--accent)" : "var(--border)",
                    background: "var(--bg-2)",
                  }}
                  onClick={() => {
                    setServerName(server.name);
                    setToolName("");
                    setOutcome(null);
                  }}
                  data-testid={`connectors-server-${server.name}`}
                >
                  <div className="flex items-center justify-between gap-2 text-[12px]">
                    <span className="font-medium">{server.name}</span>
                    <span style={{ color: server.health.ok ? "var(--col)" : "var(--danger)" }}>
                      {server.health.ok ? "healthy" : "unreachable"}
                    </span>
                  </div>
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    {server.transport} · {server.health.detail}
                  </div>
                </button>
              </li>
            ))}
            {view && !view.error && view.servers.length === 0 ? (
              <li className="text-[12px]" style={{ color: "var(--text-muted)" }}>
                No MCP servers in config.toml. Add `[[mcp.servers]]` to connect.
              </li>
            ) : null}
          </ul>
          <h3 className="mt-4 text-[12px] font-semibold">Discovered tools</h3>
          <table className="mt-2 w-full text-left text-[12px]" data-testid="connectors-tool-table">
            <thead style={{ color: "var(--text-faint)" }}>
              <tr>
                <th className="py-1 font-medium">Tool</th>
                <th className="py-1 font-medium">Status</th>
              </tr>
            </thead>
            <tbody>
              {(selectedServer?.tools ?? []).map((tool) => (
                <tr key={tool.name}>
                  <td className="py-1">
                    <button
                      type="button"
                      className="text-left"
                      style={{ color: tool.refused ? "var(--text-muted)" : "var(--text)" }}
                      onClick={() => setToolName(tool.name)}
                      data-testid={`connectors-tool-${tool.name}`}
                    >
                      {tool.name}
                    </button>
                  </td>
                  <td
                    className="py-1"
                    data-testid={`connectors-tool-status-${tool.name}`}
                    style={{ color: tool.refused ? "var(--danger)" : "var(--col)" }}
                  >
                    {tool.refused ? "refused" : "passive"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
        <section
          className="rounded-[3px] border p-3"
          style={{ borderColor: "var(--border)", background: "var(--bg-1)" }}
        >
          <h3 className="text-[12px] font-semibold">Run passive tool</h3>
          <p className="mt-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
            Target:{" "}
            {selectedEntity
              ? `${typeof selectedEntity.kind === "string" ? selectedEntity.kind : selectedEntity.kind.other} ${selectedEntity.value}`
              : "none selected"}
          </p>
          <label className="mt-2 flex flex-col gap-1 text-[11px]" style={{ color: "var(--text-faint)" }}>
            Arguments (JSON object)
            <textarea
              className="min-h-[88px] rounded-[3px] border bg-transparent px-2 py-1 font-mono text-[11px]"
              style={{ borderColor: "var(--border)", color: "var(--text)" }}
              value={argsText}
              onChange={(event) => setArgsText(event.target.value)}
              data-testid="connectors-args"
            />
          </label>
          <button
            type="button"
            className="mt-2 rounded-[3px] border px-3 py-1.5 text-[11px]"
            style={{ borderColor: "var(--accent)", color: "var(--accent-text)" }}
            onClick={() => void runCall()}
            disabled={runBusy || !selectedTool || selectedTool.refused}
            data-testid="connectors-run"
          >
            {runBusy ? "Calling…" : "Call tool"}
          </button>
          {selectedTool?.refused ? (
            <p className="mt-2 text-[11px]" style={{ color: "var(--danger)" }} data-testid="connectors-refused">
              {selectedTool.refusal_reason}
            </p>
          ) : null}
          {outcome ? (
            <div className="mt-3 space-y-2" data-testid="connectors-outcome">
              <div className="text-[12px]">
                Source {outcome.source_ref} · {outcome.proposals.length} pending proposal
                {outcome.proposals.length === 1 ? "" : "s"}
              </div>
              <pre
                className="max-h-40 overflow-auto rounded-[3px] border p-2 text-[10px]"
                style={{ borderColor: "var(--border)", background: "var(--bg-inset)" }}
                data-testid="connectors-fenced-preview"
              >
                {outcome.fenced_preview}
              </pre>
              <ul className="text-[11px]" data-testid="connectors-proposals">
                {outcome.proposals.map((proposal) => (
                  <li key={proposal.id}>
                    {proposal.status} · {proposal.action.action}
                  </li>
                ))}
              </ul>
              {onOpenReview ? (
                <button
                  type="button"
                  className="rounded-[3px] border px-3 py-1.5 text-[11px]"
                  style={{ borderColor: "var(--border)", color: "var(--text)" }}
                  onClick={onOpenReview}
                  data-testid="connectors-open-review"
                >
                  Open review queue
                </button>
              ) : null}
            </div>
          ) : null}
        </section>
      </div>
    </div>
  );
}
