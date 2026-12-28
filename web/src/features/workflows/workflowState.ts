import { workflowById, type GuidedWorkflow, type WorkflowStep } from "./workflowCatalog";

export type WorkflowSession = {
  workflowId: string;
  stepIndex: number;
  completedStepIds: readonly string[];
};

export function createWorkflowSession(workflowId: string): WorkflowSession | null {
  const workflow = workflowById(workflowId);
  if (!workflow) {
    return null;
  }
  return {
    workflowId,
    stepIndex: 0,
    completedStepIds: [],
  };
}

export function workflowForSession(session: WorkflowSession): GuidedWorkflow | undefined {
  return workflowById(session.workflowId);
}

export function currentWorkflowStep(session: WorkflowSession): WorkflowStep | undefined {
  return workflowForSession(session)?.steps[session.stepIndex];
}

export function isFinalWorkflowStep(session: WorkflowSession): boolean {
  const workflow = workflowForSession(session);
  if (!workflow) {
    return false;
  }
  return session.stepIndex >= workflow.steps.length - 1;
}

function withCompletedThrough(session: WorkflowSession, lastCompletedIndex: number): readonly string[] {
  const workflow = workflowForSession(session);
  if (!workflow) {
    return session.completedStepIds;
  }
  const completed = new Set(session.completedStepIds);
  for (let index = 0; index <= lastCompletedIndex; index += 1) {
    const step = workflow.steps[index];
    if (step) {
      completed.add(step.id);
    }
  }
  return workflow.steps.filter((step) => completed.has(step.id)).map((step) => step.id);
}

export function goToWorkflowStep(session: WorkflowSession, stepIndex: number): WorkflowSession {
  const workflow = workflowForSession(session);
  if (!workflow) {
    return session;
  }
  const bounded = Math.min(Math.max(stepIndex, 0), workflow.steps.length - 1);
  const completedStepIds =
    bounded > session.stepIndex
      ? withCompletedThrough(session, bounded - 1)
      : session.completedStepIds;
  return {
    workflowId: session.workflowId,
    stepIndex: bounded,
    completedStepIds,
  };
}

export function nextWorkflowStep(session: WorkflowSession): WorkflowSession | null {
  if (isFinalWorkflowStep(session)) {
    return null;
  }
  return goToWorkflowStep(session, session.stepIndex + 1);
}

export function previousWorkflowStep(session: WorkflowSession): WorkflowSession {
  return goToWorkflowStep(session, session.stepIndex - 1);
}
