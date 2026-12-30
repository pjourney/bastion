import { currentWorkflowStep, isFinalWorkflowStep, workflowForSession, type WorkflowSession } from "./workflowState";

type Props = {
  session: WorkflowSession;
  onBack: () => void;
  onNext: () => void;
  onExit: () => void;
  onSelectStep: (stepIndex: number) => void;
};

function stepState(
  session: WorkflowSession,
  stepId: string,
  stepIndex: number,
): "complete" | "active" | "pending" {
  if (stepIndex === session.stepIndex) {
    return "active";
  }
  if (session.completedStepIds.includes(stepId) || stepIndex < session.stepIndex) {
    return "complete";
  }
  return "pending";
}

export function WorkflowStepperBar({ session, onBack, onNext, onExit, onSelectStep }: Props) {
  const workflow = workflowForSession(session);
  const current = currentWorkflowStep(session);
  if (!workflow || !current) {
    return null;
  }
  const finalStep = isFinalWorkflowStep(session);

  return (
    <div
      className="flex flex-wrap items-center gap-2 border-b px-3 py-2"
      style={{ borderColor: "var(--border)", background: "var(--bg-1)" }}
      data-testid="workflow-stepper"
    >
      <div className="min-w-0">
        <div className="truncate text-[12px] font-semibold">{workflow.title}</div>
        <div
          className="truncate text-[11px]"
          style={{ color: "var(--text-muted)" }}
          data-testid="workflow-step-instruction"
        >
          {current.instruction}
        </div>
      </div>
      <ol className="flex min-w-0 flex-1 flex-wrap items-center gap-1">
        {workflow.steps.map((step, index) => {
          const state = stepState(session, step.id, index);
          return (
            <li key={step.id}>
              <button
                type="button"
                className="rounded-[2px] border px-1.5 py-0.5 text-[10px]"
                style={{
                  borderColor: state === "active" ? "var(--accent)" : "var(--border)",
                  background: state === "active" ? "var(--accent-soft)" : "transparent",
                  color: state === "pending" ? "var(--text-faint)" : "var(--text)",
                }}
                data-testid={`workflow-step-${index}`}
                data-state={state}
                onClick={() => onSelectStep(index)}
              >
                {index + 1}. {step.title}
              </button>
            </li>
          );
        })}
      </ol>
      <div className="ml-auto flex items-center gap-1">
        <button
          type="button"
          className="rounded-[3px] border px-2 py-1 text-[11px]"
          style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
          data-testid="workflow-back"
          onClick={onBack}
          disabled={session.stepIndex === 0}
        >
          ← Back
        </button>
        <button
          type="button"
          className="rounded-[3px] px-2 py-1 text-[11px] font-semibold"
          style={{ background: "var(--accent-fill)", color: "var(--on-accent)" }}
          data-testid="workflow-next"
          onClick={onNext}
        >
          {finalStep ? "Finish" : "Next Step →"}
        </button>
        <button
          type="button"
          className="rounded-[3px] px-2 py-1 text-[11px]"
          style={{ color: "var(--text-muted)" }}
          data-testid="workflow-exit"
          onClick={onExit}
        >
          Exit
        </button>
      </div>
    </div>
  );
}
