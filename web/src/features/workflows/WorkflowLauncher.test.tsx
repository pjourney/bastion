import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { WorkflowLauncher } from "./WorkflowLauncher";

describe("WorkflowLauncher", () => {
  it("asks what the analyst is trying to accomplish and lists the six workflows", () => {
    render(
      <WorkflowLauncher open onClose={() => undefined} onStartWorkflow={() => undefined} />,
    );
    expect(screen.getByTestId("workflow-launcher")).toBeInTheDocument();
    expect(screen.getByText("What are you trying to accomplish?")).toBeInTheDocument();
    expect(screen.getByTestId("workflow-card-triage-new-target")).toBeInTheDocument();
    expect(screen.getByTestId("workflow-card-resolve-duplicate-identities")).toBeInTheDocument();
    expect(screen.getByTestId("workflow-card-trace-infrastructure-links")).toBeInTheDocument();
    expect(screen.getByTestId("workflow-card-test-hypotheses-gaps")).toBeInTheDocument();
    expect(screen.getByTestId("workflow-card-scrub-tlp-release-brief")).toBeInTheDocument();
    expect(screen.getByTestId("workflow-card-cross-case-investigation-sweep")).toBeInTheDocument();
    expect(screen.getByTestId("workflow-card-triage-new-target")).toHaveTextContent("Collect");
    expect(screen.getByTestId("workflow-card-triage-new-target")).toHaveTextContent("Dossier 360");
    expect(screen.getByTestId("workflow-card-triage-new-target")).toHaveTextContent("Map & Graph");
    expect(screen.getByTestId("workflow-card-triage-new-target")).toHaveTextContent("Brief");
  });

  it("starts a workflow from the one-click action", async () => {
    const user = userEvent.setup();
    const onStartWorkflow = vi.fn();
    const onClose = vi.fn();
    render(<WorkflowLauncher open onClose={onClose} onStartWorkflow={onStartWorkflow} />);
    await user.click(screen.getByTestId("workflow-start-resolve-duplicate-identities"));
    expect(onStartWorkflow).toHaveBeenCalledWith("resolve-duplicate-identities");
    expect(onClose).toHaveBeenCalled();
  });

  it("renders nothing when closed", () => {
    render(
      <WorkflowLauncher open={false} onClose={() => undefined} onStartWorkflow={() => undefined} />,
    );
    expect(screen.queryByTestId("workflow-launcher")).not.toBeInTheDocument();
  });
});
