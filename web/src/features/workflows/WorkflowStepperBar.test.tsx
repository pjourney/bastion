import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { createWorkflowSession, nextWorkflowStep } from "./workflowState";
import { WorkflowStepperBar } from "./WorkflowStepperBar";

describe("WorkflowStepperBar", () => {
  it("shows numbered steps, the current instruction, and navigation actions", async () => {
    const user = userEvent.setup();
    const session = createWorkflowSession("triage-new-target")!;
    const onBack = vi.fn();
    const onNext = vi.fn();
    const onExit = vi.fn();
    const onSelectStep = vi.fn();
    render(
      <WorkflowStepperBar
        session={session}
        onBack={onBack}
        onNext={onNext}
        onExit={onExit}
        onSelectStep={onSelectStep}
      />,
    );
    expect(screen.getByTestId("workflow-stepper")).toBeInTheDocument();
    expect(screen.getByText("Triage a New Target")).toBeInTheDocument();
    expect(screen.getByTestId("workflow-step-0")).toHaveTextContent("1. Collect");
    expect(screen.getByTestId("workflow-step-1")).toHaveTextContent("2. Dossier 360");
    expect(screen.getByTestId("workflow-step-2")).toHaveTextContent("3. Map & Graph");
    expect(screen.getByTestId("workflow-step-3")).toHaveTextContent("4. Brief");
    expect(screen.getByTestId("workflow-step-instruction")).toHaveTextContent(
      "Run or review passive collection",
    );
    expect(screen.getByTestId("workflow-next")).toHaveTextContent("Next Step");
    await user.click(screen.getByTestId("workflow-step-2"));
    expect(onSelectStep).toHaveBeenCalledWith(2);
    await user.click(screen.getByTestId("workflow-next"));
    expect(onNext).toHaveBeenCalled();
    await user.click(screen.getByTestId("workflow-exit"));
    expect(onExit).toHaveBeenCalled();
  });

  it("labels the final action Finish and marks earlier steps complete", () => {
    const started = createWorkflowSession("resolve-duplicate-identities")!;
    const second = nextWorkflowStep(started)!;
    const finalStep = nextWorkflowStep(second)!;
    render(
      <WorkflowStepperBar
        session={finalStep}
        onBack={() => undefined}
        onNext={() => undefined}
        onExit={() => undefined}
        onSelectStep={() => undefined}
      />,
    );
    expect(screen.getByTestId("workflow-next")).toHaveTextContent("Finish");
    expect(screen.getByTestId("workflow-step-0")).toHaveAttribute("data-state", "complete");
    expect(screen.getByTestId("workflow-step-2")).toHaveAttribute("data-state", "active");
  });
});
