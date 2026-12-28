import { describe, expect, it } from "vitest";
import {
  createWorkflowSession,
  currentWorkflowStep,
  goToWorkflowStep,
  isFinalWorkflowStep,
  nextWorkflowStep,
  previousWorkflowStep,
} from "./workflowState";

describe("workflow session state", () => {
  it("starts on the first step of a known workflow", () => {
    const session = createWorkflowSession("triage-new-target");
    expect(session).toEqual({
      workflowId: "triage-new-target",
      stepIndex: 0,
      completedStepIds: [],
    });
    expect(currentWorkflowStep(session!)?.studioId).toBe("playbooks");
  });

  it("returns null for an unknown workflow", () => {
    expect(createWorkflowSession("missing-workflow")).toBeNull();
  });

  it("advances, marks the previous step complete, and stops on the final step", () => {
    const started = createWorkflowSession("resolve-duplicate-identities");
    expect(started).not.toBeNull();
    const second = nextWorkflowStep(started!);
    expect(second?.stepIndex).toBe(1);
    expect(second?.completedStepIds).toEqual(["resolution"]);
    expect(currentWorkflowStep(second!)?.studioId).toBe("dossier360");
    const third = nextWorkflowStep(second!);
    expect(isFinalWorkflowStep(third!)).toBe(true);
    expect(nextWorkflowStep(third!)).toBeNull();
  });

  it("moves backward without dropping later completed marks", () => {
    const started = createWorkflowSession("triage-new-target")!;
    const second = nextWorkflowStep(started)!;
    const back = previousWorkflowStep(second);
    expect(back.stepIndex).toBe(0);
    expect(back.completedStepIds).toEqual(["collect"]);
    expect(previousWorkflowStep(back).stepIndex).toBe(0);
  });

  it("jumps to a clicked step and marks earlier steps complete", () => {
    const started = createWorkflowSession("scrub-tlp-release-brief")!;
    const jumped = goToWorkflowStep(started, 2);
    expect(jumped.stepIndex).toBe(2);
    expect(jumped.completedStepIds).toEqual(["gaps", "gate"]);
    expect(currentWorkflowStep(jumped)?.studioId).toBe("briefing");
  });
});
