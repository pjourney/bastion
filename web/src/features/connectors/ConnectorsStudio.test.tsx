import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import type { McpCallOutcome, McpConnectorsStudioView } from "../../api/types";
import { ConnectorsStudio } from "./ConnectorsStudio";

const studioView: McpConnectorsStudioView = {
  safety: {
    passive_only: true,
    unclassified_refused: true,
    active_refused: true,
    no_shell: true,
    secrets_env_only: true,
    proposals_pending: true,
    never_auto_merge: true,
  },
  error: null,
  servers: [
    {
      name: "lookup",
      transport: "stdio",
      health: { ok: true, detail: "connected" },
      tools: [
        {
          name: "lookup_domain",
          description: "Passive domain lookup",
          status: "passive",
          refused: false,
          refusal_reason: null,
        },
        {
          name: "active_scan",
          description: "Active scan",
          status: "refused",
          refused: true,
          refusal_reason: "mcp tool lookup/active_scan is marked active and refused",
        },
      ],
    },
  ],
};

const outcome: McpCallOutcome = {
  record: {
    server: "lookup",
    tool: "lookup_domain",
    args_hash: "abc",
    response_hash: "def",
    called_at: "2026-12-29T00:00:00Z",
  },
  source_id: "src-1",
  source_ref: "S-1",
  fenced_preview: "<<<UNTRUSTED mcp server=lookup tool=lookup_domain nonce=1>>>\nexample.com\n<<<END UNTRUSTED nonce=1>>>",
  proposals: [
    {
      id: "p-1",
      investigation_id: "case-1",
      agent_run_id: "run-1",
      seq: 1,
      action: {
        action: "RECORD_EXTERNAL_FINDING",
        title: "MCP lookup/lookup_domain",
        details: "fenced",
        sources: ["S-1"],
      },
      status: "pending",
      created_at: "2026-12-29T00:00:00Z",
    },
  ],
};

function mockClient(): ApiClient {
  return {
    getMcpStudio: vi.fn().mockResolvedValue(studioView),
    callMcpTool: vi.fn().mockResolvedValue(outcome),
  } as unknown as ApiClient;
}

describe("ConnectorsStudio", () => {
  it("lists servers, marks refused tools, and shows pending proposals after a passive call", async () => {
    const user = userEvent.setup();
    const client = mockClient();
    const onOpenReview = vi.fn();
    render(
      <ConnectorsStudio
        client={client}
        caseId="case-1"
        selectedEntityId="ent-1"
        entities={[
          {
            id: "ent-1",
            investigation_id: "case-1",
            seq: 1,
            kind: "domain",
            value: "example.com",
            label: "",
            notes: "",
            provenance: "collected",
            fields: [],
            source_ids: [],
            created_at: "2026-12-29T00:00:00Z",
            updated_at: "2026-12-29T00:00:00Z",
          },
        ]}
        onOpenReview={onOpenReview}
      />,
    );
    expect(await screen.findByTestId("connectors-studio")).toBeInTheDocument();
    expect(screen.getByTestId("connectors-server-lookup")).toHaveTextContent("lookup");
    expect(screen.getByTestId("connectors-tool-status-lookup_domain")).toHaveTextContent("passive");
    expect(screen.getByTestId("connectors-tool-status-active_scan")).toHaveTextContent("refused");
    await user.click(screen.getByTestId("connectors-tool-lookup_domain"));
    await user.click(screen.getByTestId("connectors-run"));
    await waitFor(() => {
      expect(client.callMcpTool).toHaveBeenCalled();
    });
    expect(screen.getByTestId("connectors-outcome")).toHaveTextContent("S-1");
    expect(screen.getByTestId("connectors-fenced-preview")).toHaveTextContent("UNTRUSTED");
    expect(screen.getByTestId("connectors-proposals")).toHaveTextContent("pending");
    await user.click(screen.getByTestId("connectors-open-review"));
    expect(onOpenReview).toHaveBeenCalledTimes(1);
  });

  it("shows the MCP config parse error instead of an empty server list", async () => {
    const client = {
      getMcpStudio: vi.fn().mockResolvedValue({
        ...studioView,
        servers: [],
        error: 'mcp stdio command "bash" is a shell and is refused',
      }),
      callMcpTool: vi.fn(),
    } as unknown as ApiClient;
    render(<ConnectorsStudio client={client} caseId="case-1" />);
    expect(await screen.findByTestId("connectors-error")).toHaveTextContent("shell");
    expect(screen.queryByText(/No MCP servers in config.toml/)).not.toBeInTheDocument();
  });
});
