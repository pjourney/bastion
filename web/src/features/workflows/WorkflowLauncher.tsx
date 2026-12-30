import { useRef } from "react";
import { useDialogFocus } from "../../lib/dialogFocus";
import { GUIDED_WORKFLOWS } from "./workflowCatalog";

type Props = {
  open: boolean;
  onClose: () => void;
  onStartWorkflow: (workflowId: string) => void;
};

export function WorkflowLauncher({ open, onClose, onStartWorkflow }: Props) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  useDialogFocus({
    open,
    containerRef: dialogRef,
    onClose,
    initialFocusRef: closeRef,
  });

  if (!open) {
    return null;
  }

  return (
    <div
      className="overlay-backdrop fixed inset-0 z-50 flex items-start justify-center px-4 pt-[10vh]"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          onClose();
        }
      }}
      data-testid="workflow-launcher"
    >
      <div
        ref={dialogRef}
        className="overlay-panel w-full max-w-3xl overflow-hidden rounded-[4px] border shadow-2xl animate-rise"
        style={{ background: "var(--bg-1)", borderColor: "var(--border-strong)" }}
        role="dialog"
        aria-modal="true"
        aria-labelledby="workflow-launcher-title"
      >
        <div className="border-b px-5 py-4" style={{ borderColor: "var(--border)" }}>
          <h2 id="workflow-launcher-title" className="text-[16px] font-semibold">
            What are you trying to accomplish?
          </h2>
          <p className="mt-1 text-[12px]" style={{ color: "var(--text-muted)" }}>
            Start a guided investigation. Each step opens the studio that fits the goal and keeps the
            current case and selected entity.
          </p>
        </div>
        <ul className="scroll-thin grid max-h-[min(640px,70vh)] gap-2 overflow-auto p-4 md:grid-cols-2">
          {GUIDED_WORKFLOWS.map((workflow) => (
            <li
              key={workflow.id}
              className="flex flex-col rounded-[4px] border p-3"
              style={{ borderColor: "var(--border)", background: "var(--bg-2)" }}
              data-testid={`workflow-card-${workflow.id}`}
            >
              <div className="text-[13px] font-semibold">{workflow.title}</div>
              <p className="mt-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
                {workflow.whenToUse}
              </p>
              <ol className="mt-2 flex flex-wrap gap-1">
                {workflow.steps.map((step, index) => (
                  <li
                    key={step.id}
                    className="rounded-[2px] border px-1.5 py-0.5 text-[10px]"
                    style={{ borderColor: "var(--border)", color: "var(--text-muted)" }}
                  >
                    {index + 1}. {step.title}
                  </li>
                ))}
              </ol>
              <button
                type="button"
                className="mt-3 self-start rounded-[3px] px-2.5 py-1 text-[11px] font-semibold"
                style={{ background: "var(--accent-fill)", color: "var(--on-accent)" }}
                data-testid={`workflow-start-${workflow.id}`}
                onClick={() => {
                  onStartWorkflow(workflow.id);
                  onClose();
                }}
              >
                Start Workflow
              </button>
            </li>
          ))}
        </ul>
        <div className="flex justify-end border-t px-4 py-2" style={{ borderColor: "var(--border)" }}>
          <button
            ref={closeRef}
            type="button"
            className="rounded-[3px] px-2 py-1 text-[11px]"
            style={{ color: "var(--text-muted)" }}
            onClick={onClose}
            data-testid="workflow-launcher-close"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
